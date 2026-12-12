use std::collections::BTreeMap;

use async_trait::async_trait;
use aws_sdk_elasticache::{
    Client,
    types::{
        CacheCluster, ReplicationGroup, ServiceUpdateStatus, UpdateAction, UpdateActionStatus,
    },
};
use futures::stream::{self, StreamExt, TryStreamExt};
use serde_json::{Value, json};

use crate::services::aws::collector::{
    CollectContext, CollectError, CollectResult, Collector, NewResource, name_from_tags,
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
            "engine": g.engine(),
            "engine_version": serde_json::Value::Null,
            "pending_updates": [],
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
            "pending_updates": [],
        }),
    })
}

/// A replication group has no version of its own; it runs the version of its
/// member clusters.
fn apply_member_versions(found: &mut [NewResource], versions: &BTreeMap<String, String>) {
    for resource in found
        .iter_mut()
        .filter(|r| r.resource_type == "replication-group")
    {
        if let Some(version) = resource.name.as_ref().and_then(|id| versions.get(id)) {
            resource.metadata["engine_version"] = json!(version);
        }
    }
}

/// Update actions that have been offered but are not finished.
const UNAPPLIED: [UpdateActionStatus; 4] = [
    UpdateActionStatus::NotApplied,
    UpdateActionStatus::WaitingToStart,
    UpdateActionStatus::Scheduling,
    UpdateActionStatus::Scheduled,
];

/// One service update `ElastiCache` has offered a group or cluster.
#[must_use]
pub fn update_action_json(action: &UpdateAction) -> Value {
    json!({
        "service_update": action.service_update_name(),
        "severity": action
            .service_update_severity()
            .map(aws_sdk_elasticache::types::ServiceUpdateSeverity::as_str),
        "type": action
            .service_update_type()
            .map(aws_sdk_elasticache::types::ServiceUpdateType::as_str),
        "status": action
            .update_action_status()
            .map(aws_sdk_elasticache::types::UpdateActionStatus::as_str),
        "available_date": action.update_action_available_date().map(ToString::to_string),
        "recommended_apply_by": action
            .service_update_recommended_apply_by_date()
            .map(ToString::to_string),
    })
}

/// Records each group's and cluster's unapplied updates, matched by id.
fn apply_updates(found: &mut [NewResource], updates: &BTreeMap<String, Vec<Value>>) {
    for resource in found
        .iter_mut()
        .filter(|r| matches!(r.resource_type, "replication-group" | "cache-cluster"))
    {
        if let Some(actions) = resource.name.as_ref().and_then(|id| updates.get(id)) {
            resource.metadata["pending_updates"] = Value::Array(actions.clone());
        }
    }
}

/// Service updates are an extra: they need a permission the inventory role may
/// not have, and its absence must not stop the cache inventory.
async fn fetch_updates(client: &Client) -> Result<BTreeMap<String, Vec<Value>>, CollectError> {
    let mut updates: BTreeMap<String, Vec<Value>> = BTreeMap::new();
    let mut request = client
        .describe_update_actions()
        .service_update_status(ServiceUpdateStatus::Available);
    for status in UNAPPLIED {
        request = request.update_action_status(status);
    }
    let mut pages = request.into_paginator().send();
    while let Some(page) = pages
        .try_next()
        .await
        .map_err(|e| CollectError::api("elasticache:DescribeUpdateActions", &e))?
    {
        for action in page.update_actions() {
            if let Some(id) = action
                .replication_group_id()
                .or_else(|| action.cache_cluster_id())
            {
                updates
                    .entry(id.to_string())
                    .or_default()
                    .push(update_action_json(action));
            }
        }
    }
    Ok(updates)
}

/// `null`, not `[]`: it was not possible to ask, which is not the same as
/// there being nothing to apply.
fn mark_updates_unknown(found: &mut [NewResource]) {
    for resource in found
        .iter_mut()
        .filter(|r| matches!(r.resource_type, "replication-group" | "cache-cluster"))
    {
        resource.metadata["pending_updates"] = Value::Null;
    }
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
        let mut member_versions = BTreeMap::new();
        let mut pages = client.describe_cache_clusters().into_paginator().send();
        while let Some(page) = pages
            .try_next()
            .await
            .map_err(|e| CollectError::api("elasticache:DescribeCacheClusters", &e))?
        {
            for cluster in page.cache_clusters() {
                if let Some((group, version)) =
                    cluster.replication_group_id().zip(cluster.engine_version())
                {
                    member_versions
                        .entry(group.to_string())
                        .or_insert_with(|| version.to_string());
                }
            }
            found.extend(
                page.cache_clusters()
                    .iter()
                    .filter_map(|c| cache_cluster_resource(c, ctx.region)),
            );
        }
        apply_member_versions(&mut found, &member_versions);

        match fetch_updates(&client).await {
            Ok(updates) => apply_updates(&mut found, &updates),
            Err(err) => {
                tracing::warn!(region = ctx.region, %err, "service updates unavailable");
                mark_updates_unknown(&mut found);
            }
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
    fn replication_group_takes_the_version_of_its_members() {
        let group = ReplicationGroup::builder()
            .arn("arn:aws:elasticache:eu-central-1:123456789012:replicationgroup:redis")
            .replication_group_id("redis")
            .engine("valkey")
            .build();
        let mut found = vec![replication_group_resource(&group, "eu-central-1").unwrap()];
        let versions = BTreeMap::from([("redis".to_string(), "8.0.1".to_string())]);
        apply_member_versions(&mut found, &versions);
        assert_eq!(found[0].metadata["engine"], "valkey");
        assert_eq!(found[0].metadata["engine_version"], "8.0.1");
    }

    #[test]
    fn updates_attach_to_the_group_or_cluster_they_name() {
        let group = ReplicationGroup::builder()
            .arn("arn:aws:elasticache:eu-central-1:123456789012:replicationgroup:redis")
            .replication_group_id("redis")
            .build();
        let cluster = CacheCluster::builder()
            .arn("arn:aws:elasticache:eu-central-1:123456789012:cluster:memcache")
            .cache_cluster_id("memcache")
            .build();
        let mut found = vec![
            replication_group_resource(&group, "eu-central-1").unwrap(),
            cache_cluster_resource(&cluster, "eu-central-1").unwrap(),
        ];
        assert_eq!(found[0].metadata["pending_updates"], json!([]));

        let action = UpdateAction::builder()
            .replication_group_id("redis")
            .service_update_name("elasticache-20260101")
            .service_update_severity(aws_sdk_elasticache::types::ServiceUpdateSeverity::Important)
            .update_action_status(UpdateActionStatus::NotApplied)
            .service_update_recommended_apply_by_date(
                aws_sdk_elasticache::primitives::DateTime::from_secs(1_798_761_600),
            )
            .build();
        let updates = BTreeMap::from([("redis".to_string(), vec![update_action_json(&action)])]);
        apply_updates(&mut found, &updates);

        let applied = &found[0].metadata["pending_updates"][0];
        assert_eq!(applied["service_update"], "elasticache-20260101");
        assert_eq!(applied["severity"], "important");
        assert_eq!(applied["status"], "not-applied");
        assert_eq!(applied["recommended_apply_by"], "2027-01-01T00:00:00Z");
        assert_eq!(found[1].metadata["pending_updates"], json!([]));
    }

    #[test]
    fn unavailable_updates_are_unknown_not_empty() {
        let group = ReplicationGroup::builder()
            .arn("arn:aws:elasticache:eu-central-1:123456789012:replicationgroup:redis")
            .replication_group_id("redis")
            .build();
        let mut found = vec![replication_group_resource(&group, "eu-central-1").unwrap()];
        mark_updates_unknown(&mut found);
        assert_eq!(found[0].metadata["pending_updates"], Value::Null);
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
