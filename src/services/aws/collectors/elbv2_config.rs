use std::collections::BTreeMap;

use async_trait::async_trait;
use aws_sdk_elasticloadbalancingv2::{
    Client,
    types::{Action, Listener, Rule, TargetGroup},
};
use serde_json::json;

use crate::services::aws::collector::{
    CollectContext, CollectError, CollectResult, Collector, NewResource, name_from_tags, tags_from,
};

const DESCRIBE_TAGS_BATCH: usize = 20;

pub struct Elbv2Config;

fn actions_json(actions: &[Action]) -> Vec<serde_json::Value> {
    actions
        .iter()
        .map(|a| {
            json!({
                "type": a.r#type().map(aws_sdk_elasticloadbalancingv2::types::ActionTypeEnum::as_str),
                "target_group_arn": a.target_group_arn(),
            })
        })
        .collect()
}

#[must_use]
pub fn target_group_resource(
    group: &TargetGroup,
    tags: BTreeMap<String, String>,
    region: &str,
) -> Option<NewResource> {
    let arn = group.target_group_arn()?;
    Some(NewResource {
        arn: arn.to_string(),
        region: region.to_string(),
        resource_type: "target-group",
        name: group
            .target_group_name()
            .map(ToString::to_string)
            .or_else(|| name_from_tags(&tags)),
        tags,
        metadata: json!({
            "protocol": group.protocol().map(aws_sdk_elasticloadbalancingv2::types::ProtocolEnum::as_str),
            "port": group.port(),
            "target_type": group.target_type().map(aws_sdk_elasticloadbalancingv2::types::TargetTypeEnum::as_str),
            "vpc_id": group.vpc_id(),
            "health_check_path": group.health_check_path(),
            "load_balancer_arns": group.load_balancer_arns(),
        }),
    })
}

#[must_use]
pub fn listener_resource(listener: &Listener, region: &str) -> Option<NewResource> {
    let arn = listener.listener_arn()?;
    Some(NewResource {
        arn: arn.to_string(),
        region: region.to_string(),
        resource_type: "listener",
        name: None,
        tags: BTreeMap::new(),
        metadata: json!({
            "load_balancer_arn": listener.load_balancer_arn(),
            "port": listener.port(),
            "protocol": listener.protocol().map(aws_sdk_elasticloadbalancingv2::types::ProtocolEnum::as_str),
            "ssl_policy": listener.ssl_policy(),
            "certificate_arns": listener
                .certificates()
                .iter()
                .filter_map(|c| c.certificate_arn())
                .collect::<Vec<_>>(),
            "default_actions": actions_json(listener.default_actions()),
        }),
    })
}

#[must_use]
pub fn rule_resource(rule: &Rule, region: &str) -> Option<NewResource> {
    let arn = rule.rule_arn()?;
    Some(NewResource {
        arn: arn.to_string(),
        region: region.to_string(),
        resource_type: "listener-rule",
        name: rule.priority().map(|p| format!("priority-{p}")),
        tags: BTreeMap::new(),
        metadata: json!({
            "priority": rule.priority(),
            "conditions": rule
                .conditions()
                .iter()
                .map(|c| c.field())
                .collect::<Vec<_>>(),
            "actions": actions_json(rule.actions()),
        }),
    })
}

async fn target_group_tags(
    client: &Client,
    groups: &[TargetGroup],
) -> Result<BTreeMap<String, BTreeMap<String, String>>, CollectError> {
    let mut by_arn = BTreeMap::new();
    let arns: Vec<String> = groups
        .iter()
        .filter_map(|g| g.target_group_arn().map(ToString::to_string))
        .collect();
    for batch in arns.chunks(DESCRIBE_TAGS_BATCH) {
        let out = client
            .describe_tags()
            .set_resource_arns(Some(batch.to_vec()))
            .send()
            .await
            .map_err(|e| CollectError::api("elasticloadbalancing:DescribeTags", &e))?;
        for description in out.tag_descriptions() {
            if let Some(resource) = description.resource_arn() {
                by_arn.insert(
                    resource.to_string(),
                    tags_from(description.tags(), |t| (t.key(), t.value())),
                );
            }
        }
    }
    Ok(by_arn)
}

#[async_trait]
impl Collector for Elbv2Config {
    fn service(&self) -> &'static str {
        "elbv2-config"
    }

    async fn collect(&self, ctx: &CollectContext<'_>) -> CollectResult {
        let client = Client::new(ctx.config);
        let mut found = Vec::new();

        let mut groups = Vec::new();
        let mut pages = client.describe_target_groups().into_paginator().send();
        while let Some(page) = pages
            .try_next()
            .await
            .map_err(|e| CollectError::api("elasticloadbalancing:DescribeTargetGroups", &e))?
        {
            groups.extend(page.target_groups().iter().cloned());
        }
        let tags = target_group_tags(&client, &groups).await?;
        found.extend(groups.iter().filter_map(|g| {
            let tags = g
                .target_group_arn()
                .and_then(|a| tags.get(a).cloned())
                .unwrap_or_default();
            target_group_resource(g, tags, ctx.region)
        }));

        let mut load_balancers = Vec::new();
        let mut pages = client.describe_load_balancers().into_paginator().send();
        while let Some(page) = pages
            .try_next()
            .await
            .map_err(|e| CollectError::api("elasticloadbalancing:DescribeLoadBalancers", &e))?
        {
            load_balancers.extend(
                page.load_balancers()
                    .iter()
                    .filter_map(|lb| lb.load_balancer_arn().map(ToString::to_string)),
            );
        }

        for lb_arn in &load_balancers {
            let mut listeners = Vec::new();
            let mut pages = client
                .describe_listeners()
                .load_balancer_arn(lb_arn)
                .into_paginator()
                .send();
            while let Some(page) = pages
                .try_next()
                .await
                .map_err(|e| CollectError::api("elasticloadbalancing:DescribeListeners", &e))?
            {
                listeners.extend(page.listeners().iter().cloned());
            }

            for listener in &listeners {
                found.extend(listener_resource(listener, ctx.region));
                let Some(listener_arn) = listener.listener_arn() else {
                    continue;
                };
                let rules = client
                    .describe_rules()
                    .listener_arn(listener_arn)
                    .send()
                    .await
                    .map_err(|e| CollectError::api("elasticloadbalancing:DescribeRules", &e))?;
                found.extend(
                    rules
                        .rules()
                        .iter()
                        .filter(|r| r.is_default() != Some(true))
                        .filter_map(|r| rule_resource(r, ctx.region)),
                );
            }
        }

        Ok(found)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn listener_keeps_its_default_action_target() {
        let listener = Listener::builder()
            .listener_arn(
                "arn:aws:elasticloadbalancing:eu-central-1:123456789012:listener/app/web/abc/def",
            )
            .port(443)
            .default_actions(
                Action::builder()
                    .r#type(aws_sdk_elasticloadbalancingv2::types::ActionTypeEnum::Forward)
                    .target_group_arn("tg-arn")
                    .build(),
            )
            .build();
        let r = listener_resource(&listener, "eu-central-1").unwrap();
        assert_eq!(r.metadata["default_actions"][0]["type"], "forward");
        assert_eq!(r.metadata["port"], 443);
    }
}
