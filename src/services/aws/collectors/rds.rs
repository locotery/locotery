use std::collections::BTreeMap;

use async_trait::async_trait;
use aws_sdk_rds::{
    Client,
    types::{DbCluster, DbInstance, PendingMaintenanceAction, Tag},
};
use serde_json::{Value, json};

use crate::services::aws::collector::{
    CollectContext, CollectError, CollectResult, Collector, NewResource, name_from_tags, tags_from,
};

pub struct Rds;

fn tag_map(tags: &[Tag]) -> std::collections::BTreeMap<String, String> {
    tags_from(tags, |t| (t.key(), t.value()))
}

#[must_use]
pub fn instance_resource(i: &DbInstance, region: &str) -> Option<NewResource> {
    let arn = i.db_instance_arn()?;
    let tags = tag_map(i.tag_list());
    Some(NewResource {
        arn: arn.to_string(),
        region: region.to_string(),
        resource_type: "db-instance",
        name: i
            .db_instance_identifier()
            .map(ToString::to_string)
            .or_else(|| name_from_tags(&tags)),
        tags,
        metadata: json!({
            "engine": i.engine(),
            "engine_version": i.engine_version(),
            "instance_class": i.db_instance_class(),
            "status": i.db_instance_status(),
            "allocated_storage_gib": i.allocated_storage(),
            "storage_encrypted": i.storage_encrypted(),
            "kms_key_id": i.kms_key_id(),
            "multi_az": i.multi_az(),
            "publicly_accessible": i.publicly_accessible(),
            "deletion_protection": i.deletion_protection(),
            "backup_retention_days": i.backup_retention_period(),
            "endpoint": i.endpoint().and_then(|e| e.address()),
            "port": i.endpoint().and_then(aws_sdk_rds::types::Endpoint::port),
            "vpc_id": i.db_subnet_group().and_then(|g| g.vpc_id()),
            "cluster_identifier": i.db_cluster_identifier(),
            "auto_minor_version_upgrade": i.auto_minor_version_upgrade(),
            "pending_maintenance": [],
        }),
    })
}

#[must_use]
pub fn cluster_resource(c: &DbCluster, region: &str) -> Option<NewResource> {
    let arn = c.db_cluster_arn()?;
    let tags = tag_map(c.tag_list());
    Some(NewResource {
        arn: arn.to_string(),
        region: region.to_string(),
        resource_type: "db-cluster",
        name: c
            .db_cluster_identifier()
            .map(ToString::to_string)
            .or_else(|| name_from_tags(&tags)),
        tags,
        metadata: json!({
            "engine": c.engine(),
            "engine_version": c.engine_version(),
            "status": c.status(),
            "storage_encrypted": c.storage_encrypted(),
            "kms_key_id": c.kms_key_id(),
            "multi_az": c.multi_az(),
            "deletion_protection": c.deletion_protection(),
            "backup_retention_days": c.backup_retention_period(),
            "endpoint": c.endpoint(),
            "reader_endpoint": c.reader_endpoint(),
            "pending_maintenance": [],
        }),
    })
}

/// One update RDS has announced for a resource and not yet applied.
#[must_use]
pub fn pending_action_json(action: &PendingMaintenanceAction) -> Value {
    json!({
        "action": action.action(),
        "description": action.description(),
        "opt_in_status": action.opt_in_status(),
        "current_apply_date": action.current_apply_date().map(ToString::to_string),
        "auto_applied_after": action.auto_applied_after_date().map(ToString::to_string),
        "forced_apply_date": action.forced_apply_date().map(ToString::to_string),
    })
}

/// Records each resource's pending maintenance, matched by ARN.
fn apply_pending_maintenance(found: &mut [NewResource], pending: &BTreeMap<String, Vec<Value>>) {
    for resource in found {
        if let Some(actions) = pending.get(&resource.arn) {
            resource.metadata["pending_maintenance"] = Value::Array(actions.clone());
        }
    }
}

/// Pending maintenance is an extra: it needs a permission the inventory role
/// may not have, and its absence must not stop the database inventory.
async fn fetch_pending_maintenance(
    client: &Client,
) -> Result<BTreeMap<String, Vec<Value>>, CollectError> {
    let mut pending: BTreeMap<String, Vec<Value>> = BTreeMap::new();
    let mut pages = client
        .describe_pending_maintenance_actions()
        .into_paginator()
        .send();
    while let Some(page) = pages
        .try_next()
        .await
        .map_err(|e| CollectError::api("rds:DescribePendingMaintenanceActions", &e))?
    {
        for entry in page.pending_maintenance_actions() {
            if let Some(arn) = entry.resource_identifier() {
                pending.entry(arn.to_string()).or_default().extend(
                    entry
                        .pending_maintenance_action_details()
                        .iter()
                        .map(pending_action_json),
                );
            }
        }
    }
    Ok(pending)
}

/// `null`, not `[]`: it was not possible to ask, which is not the same as
/// there being nothing pending.
fn mark_pending_maintenance_unknown(found: &mut [NewResource]) {
    for resource in found {
        resource.metadata["pending_maintenance"] = Value::Null;
    }
}

#[async_trait]
impl Collector for Rds {
    fn service(&self) -> &'static str {
        "rds"
    }

    async fn collect(&self, ctx: &CollectContext<'_>) -> CollectResult {
        let client = Client::new(ctx.config);
        let mut found = Vec::new();

        let mut pages = client.describe_db_instances().into_paginator().send();
        while let Some(page) = pages
            .try_next()
            .await
            .map_err(|e| CollectError::api("rds:DescribeDBInstances", &e))?
        {
            found.extend(
                page.db_instances()
                    .iter()
                    .filter_map(|i| instance_resource(i, ctx.region)),
            );
        }

        let mut pages = client.describe_db_clusters().into_paginator().send();
        while let Some(page) = pages
            .try_next()
            .await
            .map_err(|e| CollectError::api("rds:DescribeDBClusters", &e))?
        {
            found.extend(
                page.db_clusters()
                    .iter()
                    .filter_map(|c| cluster_resource(c, ctx.region)),
            );
        }

        match fetch_pending_maintenance(&client).await {
            Ok(pending) => apply_pending_maintenance(&mut found, &pending),
            Err(err) => {
                tracing::warn!(region = ctx.region, %err, "pending maintenance unavailable");
                mark_pending_maintenance_unknown(&mut found);
            }
        }
        Ok(found)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_instance_security_relevant_fields() {
        let instance = DbInstance::builder()
            .db_instance_arn("arn:aws:rds:eu-central-1:123456789012:db:main")
            .db_instance_identifier("main")
            .engine("postgres")
            .storage_encrypted(false)
            .publicly_accessible(true)
            .tag_list(Tag::builder().key("Environment").value("prod").build())
            .build();
        let r = instance_resource(&instance, "eu-central-1").unwrap();
        assert_eq!(r.name.as_deref(), Some("main"));
        assert_eq!(r.metadata["storage_encrypted"], false);
        assert_eq!(r.metadata["publicly_accessible"], true);
        assert_eq!(r.tags["Environment"], "prod");
        assert!(instance_resource(&DbInstance::builder().build(), "r").is_none());
        assert!(cluster_resource(&DbCluster::builder().build(), "r").is_none());
    }

    #[test]
    fn pending_maintenance_is_attached_to_the_resource_it_names() {
        let arn = "arn:aws:rds:eu-central-1:123456789012:db:main";
        let instance = DbInstance::builder().db_instance_arn(arn).build();
        let other = DbInstance::builder()
            .db_instance_arn("arn:aws:rds:eu-central-1:123456789012:db:other")
            .build();
        let mut found = vec![
            instance_resource(&instance, "eu-central-1").unwrap(),
            instance_resource(&other, "eu-central-1").unwrap(),
        ];
        assert_eq!(found[0].metadata["pending_maintenance"], json!([]));

        let action = PendingMaintenanceAction::builder()
            .action("system-update")
            .description("New OS patch")
            .opt_in_status("next-maintenance")
            .forced_apply_date(aws_sdk_rds::primitives::DateTime::from_secs(1_798_761_600))
            .build();
        let pending = BTreeMap::from([(arn.to_string(), vec![pending_action_json(&action)])]);
        apply_pending_maintenance(&mut found, &pending);

        let applied = &found[0].metadata["pending_maintenance"][0];
        assert_eq!(applied["action"], "system-update");
        assert_eq!(applied["opt_in_status"], "next-maintenance");
        assert_eq!(applied["forced_apply_date"], "2027-01-01T00:00:00Z");
        assert_eq!(applied["current_apply_date"], Value::Null);
        assert_eq!(found[1].metadata["pending_maintenance"], json!([]));
    }

    #[test]
    fn unavailable_pending_maintenance_is_unknown_not_empty() {
        let instance = DbInstance::builder()
            .db_instance_arn("arn:aws:rds:eu-central-1:123456789012:db:main")
            .build();
        let mut found = vec![instance_resource(&instance, "eu-central-1").unwrap()];
        mark_pending_maintenance_unknown(&mut found);
        assert_eq!(found[0].metadata["pending_maintenance"], Value::Null);
    }
}
