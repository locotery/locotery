use async_trait::async_trait;
use aws_sdk_rds::{
    types::{DbCluster, DbInstance, Tag},
    Client,
};
use serde_json::json;

use crate::services::aws::collector::{
    name_from_tags, tags_from, CollectContext, CollectError, CollectResult, Collector, NewResource,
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
        }),
    })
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
}
