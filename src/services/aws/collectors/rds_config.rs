use std::collections::BTreeMap;

use async_trait::async_trait;
use aws_sdk_rds::{
    Client,
    types::{DbParameterGroup, DbSubnetGroup},
};
use serde_json::json;

use crate::services::aws::collector::{
    CollectContext, CollectError, CollectResult, Collector, NewResource, name_from_tags, tags_from,
};

pub struct RdsConfig;

#[must_use]
pub fn parameter_group_resource(
    group: &DbParameterGroup,
    tags: BTreeMap<String, String>,
    region: &str,
) -> Option<NewResource> {
    let arn = group.db_parameter_group_arn()?;
    Some(NewResource {
        arn: arn.to_string(),
        region: region.to_string(),
        resource_type: "parameter-group",
        name: group
            .db_parameter_group_name()
            .map(ToString::to_string)
            .or_else(|| name_from_tags(&tags)),
        tags,
        metadata: json!({
            "family": group.db_parameter_group_family(),
            "description": group.description(),
        }),
    })
}

#[must_use]
pub fn subnet_group_resource(
    group: &DbSubnetGroup,
    tags: BTreeMap<String, String>,
    region: &str,
) -> Option<NewResource> {
    let arn = group.db_subnet_group_arn()?;
    Some(NewResource {
        arn: arn.to_string(),
        region: region.to_string(),
        resource_type: "subnet-group",
        name: group
            .db_subnet_group_name()
            .map(ToString::to_string)
            .or_else(|| name_from_tags(&tags)),
        tags,
        metadata: json!({
            "vpc_id": group.vpc_id(),
            "status": group.subnet_group_status(),
            "description": group.db_subnet_group_description(),
            "subnet_ids": group
                .subnets()
                .iter()
                .filter_map(|s| s.subnet_identifier())
                .collect::<Vec<_>>(),
        }),
    })
}

async fn resource_tags(
    client: &Client,
    arn: &str,
) -> Result<BTreeMap<String, String>, CollectError> {
    let out = client
        .list_tags_for_resource()
        .resource_name(arn)
        .send()
        .await
        .map_err(|e| CollectError::api("rds:ListTagsForResource", &e))?;
    Ok(tags_from(out.tag_list(), |t| (t.key(), t.value())))
}

#[async_trait]
impl Collector for RdsConfig {
    fn service(&self) -> &'static str {
        "rds-config"
    }

    async fn collect(&self, ctx: &CollectContext<'_>) -> CollectResult {
        let client = Client::new(ctx.config);
        let mut found = Vec::new();

        let mut pages = client
            .describe_db_parameter_groups()
            .into_paginator()
            .send();
        while let Some(page) = pages
            .try_next()
            .await
            .map_err(|e| CollectError::api("rds:DescribeDBParameterGroups", &e))?
        {
            for group in page.db_parameter_groups() {
                let Some(arn) = group.db_parameter_group_arn() else {
                    continue;
                };
                let tags = resource_tags(&client, arn).await?;
                found.extend(parameter_group_resource(group, tags, ctx.region));
            }
        }

        let mut pages = client.describe_db_subnet_groups().into_paginator().send();
        while let Some(page) = pages
            .try_next()
            .await
            .map_err(|e| CollectError::api("rds:DescribeDBSubnetGroups", &e))?
        {
            for group in page.db_subnet_groups() {
                let Some(arn) = group.db_subnet_group_arn() else {
                    continue;
                };
                let tags = resource_tags(&client, arn).await?;
                found.extend(subnet_group_resource(group, tags, ctx.region));
            }
        }

        Ok(found)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_a_subnet_group_with_its_subnets() {
        let group = DbSubnetGroup::builder()
            .db_subnet_group_name("db")
            .db_subnet_group_arn("arn:aws:rds:eu-central-1:123456789012:subgrp:db")
            .vpc_id("vpc-1")
            .subnets(
                aws_sdk_rds::types::Subnet::builder()
                    .subnet_identifier("subnet-1")
                    .build(),
            )
            .build();
        let r = subnet_group_resource(&group, BTreeMap::new(), "eu-central-1").unwrap();
        assert_eq!(r.metadata["subnet_ids"][0], "subnet-1");
        assert_eq!(r.metadata["vpc_id"], "vpc-1");
    }
}
