use std::collections::BTreeMap;

use async_trait::async_trait;
use aws_sdk_eventbridge::{
    Client,
    types::{ApiDestination, Connection, Rule, Target},
};
use serde_json::json;

use crate::services::aws::collector::{
    CollectContext, CollectError, CollectResult, Collector, NewResource, name_from_tags,
};

pub struct EventBridge;

#[must_use]
pub fn rule_resource(
    rule: &Rule,
    targets: &[Target],
    tags: BTreeMap<String, String>,
    region: &str,
) -> Option<NewResource> {
    let arn = rule.arn()?;
    Some(NewResource {
        arn: arn.to_string(),
        region: region.to_string(),
        resource_type: "rule",
        name: rule
            .name()
            .map(ToString::to_string)
            .or_else(|| name_from_tags(&tags)),
        tags,
        metadata: json!({
            "state": rule.state().map(aws_sdk_eventbridge::types::RuleState::as_str),
            "schedule_expression": rule.schedule_expression(),
            "event_bus": rule.event_bus_name(),
            "event_pattern": rule.event_pattern(),
            "targets": targets.iter().map(|t| json!({
                "id": t.id(),
                "arn": t.arn(),
                "role_arn": t.role_arn(),
            })).collect::<Vec<_>>(),
        }),
    })
}

#[must_use]
pub fn connection_resource(c: &Connection, region: &str) -> Option<NewResource> {
    let arn = c.connection_arn()?;
    Some(NewResource {
        arn: arn.to_string(),
        region: region.to_string(),
        resource_type: "connection",
        name: c.name().map(ToString::to_string),
        tags: BTreeMap::new(),
        metadata: json!({
            "authorization_type": c
                .authorization_type()
                .map(aws_sdk_eventbridge::types::ConnectionAuthorizationType::as_str),
            "state": c.connection_state().map(aws_sdk_eventbridge::types::ConnectionState::as_str),
        }),
    })
}

#[must_use]
pub fn api_destination_resource(d: &ApiDestination, region: &str) -> Option<NewResource> {
    let arn = d.api_destination_arn()?;
    Some(NewResource {
        arn: arn.to_string(),
        region: region.to_string(),
        resource_type: "api-destination",
        name: d.name().map(ToString::to_string),
        tags: BTreeMap::new(),
        metadata: json!({
            "connection_arn": d.connection_arn(),
            "http_method": d.http_method().map(aws_sdk_eventbridge::types::ApiDestinationHttpMethod::as_str),
            "invocation_endpoint": d.invocation_endpoint(),
            "invocation_rate_limit_per_second": d.invocation_rate_limit_per_second(),
            "state": d.api_destination_state().map(aws_sdk_eventbridge::types::ApiDestinationState::as_str),
        }),
    })
}

#[async_trait]
impl Collector for EventBridge {
    fn service(&self) -> &'static str {
        "events"
    }

    async fn collect(&self, ctx: &CollectContext<'_>) -> CollectResult {
        let client = Client::new(ctx.config);
        let mut found = Vec::new();

        let mut next = None;
        loop {
            let page = client
                .list_rules()
                .set_next_token(next.take())
                .send()
                .await
                .map_err(|e| CollectError::api("events:ListRules", &e))?;
            for rule in page.rules() {
                let Some(name) = rule.name() else { continue };
                let targets = list_targets(&client, name).await?;
                let tags = match rule.arn() {
                    Some(arn) => client
                        .list_tags_for_resource()
                        .resource_arn(arn)
                        .send()
                        .await
                        .map_err(|e| CollectError::api("events:ListTagsForResource", &e))?
                        .tags()
                        .iter()
                        .map(|t| (t.key().to_string(), t.value().to_string()))
                        .collect(),
                    None => BTreeMap::new(),
                };
                found.extend(rule_resource(rule, &targets, tags, ctx.region));
            }
            match page.next_token() {
                Some(token) => next = Some(token.to_string()),
                None => break,
            }
        }

        let mut next = None;
        loop {
            let page = client
                .list_connections()
                .set_next_token(next.take())
                .send()
                .await
                .map_err(|e| CollectError::api("events:ListConnections", &e))?;
            found.extend(
                page.connections()
                    .iter()
                    .filter_map(|c| connection_resource(c, ctx.region)),
            );
            match page.next_token() {
                Some(token) => next = Some(token.to_string()),
                None => break,
            }
        }

        let mut next = None;
        loop {
            let page = client
                .list_api_destinations()
                .set_next_token(next.take())
                .send()
                .await
                .map_err(|e| CollectError::api("events:ListApiDestinations", &e))?;
            found.extend(
                page.api_destinations()
                    .iter()
                    .filter_map(|d| api_destination_resource(d, ctx.region)),
            );
            match page.next_token() {
                Some(token) => next = Some(token.to_string()),
                None => break,
            }
        }

        Ok(found)
    }
}

async fn list_targets(client: &Client, rule: &str) -> Result<Vec<Target>, CollectError> {
    let mut targets = Vec::new();
    let mut next = None;
    loop {
        let page = client
            .list_targets_by_rule()
            .rule(rule)
            .set_next_token(next.take())
            .send()
            .await
            .map_err(|e| CollectError::api("events:ListTargetsByRule", &e))?;
        targets.extend(page.targets().iter().cloned());
        match page.next_token() {
            Some(token) => next = Some(token.to_string()),
            None => break,
        }
    }
    Ok(targets)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rule_lists_targets_without_their_inputs() {
        let rule = Rule::builder()
            .name("nightly")
            .arn("arn:aws:events:eu-central-1:123456789012:rule/nightly")
            .schedule_expression("cron(0 2 * * ? *)")
            .build();
        let target = Target::builder()
            .id("job")
            .arn("arn:aws:ecs:eu-central-1:123456789012:cluster/app")
            .input("{\"secret\":\"do-not-store\"}")
            .build()
            .unwrap();
        let r = rule_resource(&rule, &[target], BTreeMap::new(), "eu-central-1").unwrap();
        assert_eq!(r.metadata["targets"][0]["id"], "job");
        assert!(!r.metadata.to_string().contains("do-not-store"));
    }
}
