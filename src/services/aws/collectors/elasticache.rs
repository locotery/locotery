use std::collections::BTreeMap;

use async_trait::async_trait;
use aws_sdk_elasticache::{
    types::{CacheCluster, ReplicationGroup},
    Client,
};
use futures::stream::{self, StreamExt, TryStreamExt};
use serde_json::json;

use crate::services::aws::collector::{
    name_from_tags, CollectContext, CollectError, CollectResult, Collector, NewResource,
};

const TAG_LOOKUP_CONCURRENCY: usize = 5;

pub struct ElastiCache;

#[must_use]
pub fn replication_group_resource(g: &ReplicationGroup, region: &str) -> Option<NewResource> {
    Some(NewResource {
        arn: g.arn()?.to_string(),
        region: region.to_string(),
        resource_type: "replication-group",
        name: g.replication_group_id().map(ToString::to_string),
        tags: BTreeMap::new(),
        metadata: json!({
            "description": g.description(),
            "status": g.status(),
            "node_type": g.cache_node_type(),
            "at_rest_encryption": g.at_rest_encryption_enabled(),
            "transit_encryption": g.transit_encryption_enabled(),
            "multi_az": g.multi_az().map(aws_sdk_elasticache::types::MultiAzStatus::as_str),
            "automatic_failover": g.automatic_failover().map(aws_sdk_elasticache::types::AutomaticFailoverStatus::as_str),
            "cluster_mode_enabled": g.cluster_enabled(),
            "members": g.member_clusters(),
        }),
    })
}

/// A standalone cache cluster. Members of a replication group are covered by
/// the group, so they are skipped.
#[must_use]
pub fn cache_cluster_resource(c: &CacheCluster, region: &str) -> Option<NewResource> {
    if c.replication_group_id().is_some() {
        return None;
    }
    Some(NewResource {
        arn: c.arn()?.to_string(),
        region: region.to_string(),
        resource_type: "cache-cluster",
        name: c.cache_cluster_id().map(ToString::to_string),
        tags: BTreeMap::new(),
        metadata: json!({
            "engine": c.engine(),
            "engine_version": c.engine_version(),
            "node_type": c.cache_node_type(),
            "status": c.cache_cluster_status(),
            "num_nodes": c.num_cache_nodes(),
            "at_rest_encryption": c.at_rest_encryption_enabled(),
            "transit_encryption": c.transit_encryption_enabled(),
        }),
    })
}

#[async_trait]
impl Collector for ElastiCache {
    fn service(&self) -> &'static str {
        "elasticache"
    }

    async fn collect(&self, ctx: &CollectContext<'_>) -> CollectResult {
        let client = Client::new(ctx.config);
        let mut found = Vec::new();

        let mut pages = client.describe_replication_groups().into_paginator().send();
        while let Some(page) = pages
            .try_next()
            .await
            .map_err(|e| CollectError::api("elasticache:DescribeReplicationGroups", &e))?
        {
            found.extend(
                page.replication_groups()
                    .iter()
                    .filter_map(|g| replication_group_resource(g, ctx.region)),
            );
        }
        let mut pages = client.describe_cache_clusters().into_paginator().send();
        while let Some(page) = pages
            .try_next()
            .await
            .map_err(|e| CollectError::api("elasticache:DescribeCacheClusters", &e))?
        {
            found.extend(
                page.cache_clusters()
                    .iter()
                    .filter_map(|c| cache_cluster_resource(c, ctx.region)),
            );
        }

        stream::iter(found)
            .map(|mut resource| {
                let client = client.clone();
                async move {
                    let out = client
                        .list_tags_for_resource()
                        .resource_name(&resource.arn)
                        .send()
                        .await
                        .map_err(|e| CollectError::api("elasticache:ListTagsForResource", &e))?;
                    resource.tags = out
                        .tag_list()
                        .iter()
                        .filter_map(|t| {
                            Some((
                                t.key()?.to_string(),
                                t.value().unwrap_or_default().to_string(),
                            ))
                        })
                        .collect();
                    if resource.name.is_none() {
                        resource.name = name_from_tags(&resource.tags);
                    }
                    Ok::<_, CollectError>(resource)
                }
            })
            .buffer_unordered(TAG_LOOKUP_CONCURRENCY)
            .try_collect()
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn group_members_are_not_listed_separately() {
        let member = CacheCluster::builder()
            .arn("arn:aws:elasticache:eu-central-1:123456789012:cluster:redis-001")
            .replication_group_id("redis")
            .build();
        assert!(cache_cluster_resource(&member, "eu-central-1").is_none());

        let standalone = CacheCluster::builder()
            .arn("arn:aws:elasticache:eu-central-1:123456789012:cluster:memcache")
            .cache_cluster_id("memcache")
            .build();
        assert_eq!(
            cache_cluster_resource(&standalone, "eu-central-1")
                .unwrap()
                .name
                .as_deref(),
            Some("memcache")
        );
    }

    #[test]
    fn maps_replication_group_encryption() {
        let group = ReplicationGroup::builder()
            .arn("arn:aws:elasticache:eu-central-1:123456789012:replicationgroup:redis")
            .replication_group_id("redis")
            .at_rest_encryption_enabled(true)
            .transit_encryption_enabled(false)
            .build();
        let r = replication_group_resource(&group, "eu-central-1").unwrap();
        assert_eq!(r.metadata["at_rest_encryption"], true);
        assert_eq!(r.metadata["transit_encryption"], false);
    }
}
