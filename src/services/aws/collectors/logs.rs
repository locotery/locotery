use std::collections::BTreeMap;

use async_trait::async_trait;
use aws_sdk_cloudwatchlogs::{Client, types::LogGroup};
use serde_json::json;

use crate::services::aws::collector::{
    CollectContext, CollectError, CollectResult, Collector, NewResource, arn, name_from_tags,
};

const LOG_GROUP_ARN_SUFFIX: &str = ":*";

pub struct Logs;

#[must_use]
pub fn log_group_resource(
    group: &LogGroup,
    tags: BTreeMap<String, String>,
    region: &str,
) -> Option<NewResource> {
    let arn = group
        .log_group_arn()?
        .trim_end_matches(LOG_GROUP_ARN_SUFFIX);
    Some(NewResource {
        arn: arn.to_string(),
        region: region.to_string(),
        resource_type: "log-group",
        name: group
            .log_group_name()
            .map(ToString::to_string)
            .or_else(|| name_from_tags(&tags)),
        tags,
        metadata: json!({
            "retention_days": group.retention_in_days(),
            "kms_key_id": group.kms_key_id(),
            "stored_bytes": group.stored_bytes(),
            "created_at": group.creation_time(),
        }),
    })
}

#[must_use]
pub fn resource_policy_resource(
    name: &str,
    document: Option<&str>,
    account_id: &str,
    region: &str,
) -> NewResource {
    NewResource {
        arn: arn(
            "logs",
            region,
            account_id,
            &format!("resource-policy/{name}"),
        ),
        region: region.to_string(),
        resource_type: "resource-policy",
        name: Some(name.to_string()),
        tags: BTreeMap::new(),
        metadata: json!({ "policy_document": document }),
    }
}

#[async_trait]
impl Collector for Logs {
    fn service(&self) -> &'static str {
        "logs"
    }

    async fn collect(&self, ctx: &CollectContext<'_>) -> CollectResult {
        let client = Client::new(ctx.config);
        let mut found = Vec::new();

        let mut pages = client.describe_log_groups().into_paginator().send();
        while let Some(page) = pages
            .try_next()
            .await
            .map_err(|e| CollectError::api("logs:DescribeLogGroups", &e))?
        {
            for group in page.log_groups() {
                let Some(group_arn) = group.log_group_arn() else {
                    continue;
                };
                let tags = client
                    .list_tags_for_resource()
                    .resource_arn(group_arn.trim_end_matches(LOG_GROUP_ARN_SUFFIX))
                    .send()
                    .await
                    .map_err(|e| CollectError::api("logs:ListTagsForResource", &e))?;
                found.extend(log_group_resource(
                    group,
                    tags.tags().map_or_default(|t| {
                        t.iter().map(|(k, v)| (k.clone(), v.clone())).collect()
                    }),
                    ctx.region,
                ));
            }
        }

        let mut next = None;
        loop {
            let page = client
                .describe_resource_policies()
                .set_next_token(next.take())
                .send()
                .await
                .map_err(|e| CollectError::api("logs:DescribeResourcePolicies", &e))?;
            found.extend(page.resource_policies().iter().filter_map(|p| {
                p.policy_name().map(|name| {
                    resource_policy_resource(name, p.policy_document(), ctx.account_id, ctx.region)
                })
            }));
            match page.next_token() {
                Some(token) => next = Some(token.to_string()),
                None => break,
            }
        }

        Ok(found)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_the_wildcard_suffix_from_the_log_group_arn() {
        let group = LogGroup::builder()
            .log_group_name("/ecs/app")
            .log_group_arn("arn:aws:logs:eu-central-1:123456789012:log-group:/ecs/app:*")
            .retention_in_days(30)
            .build();
        let r = log_group_resource(&group, BTreeMap::new(), "eu-central-1").unwrap();
        assert_eq!(
            r.arn,
            "arn:aws:logs:eu-central-1:123456789012:log-group:/ecs/app"
        );
        assert_eq!(r.metadata["retention_days"], 30);
    }

    #[test]
    fn resource_policy_is_keyed_by_its_name() {
        let r = resource_policy_resource("eventbridge", Some("{}"), "123456789012", "eu-central-1");
        assert_eq!(
            r.arn,
            "arn:aws:logs:eu-central-1:123456789012:resource-policy/eventbridge"
        );
    }
}
