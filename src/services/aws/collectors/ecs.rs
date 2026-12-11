use async_trait::async_trait;
use aws_sdk_ecs::{
    Client,
    types::{Cluster, ClusterField, Service, ServiceField, Tag},
};
use serde_json::json;

use crate::services::aws::collector::{
    CollectContext, CollectError, CollectResult, Collector, NewResource, name_from_tags, tags_from,
};

pub struct Ecs;

fn tag_map(tags: &[Tag]) -> std::collections::BTreeMap<String, String> {
    tags_from(tags, |t| (t.key(), t.value()))
}

#[must_use]
pub fn cluster_resource(c: &Cluster, region: &str) -> Option<NewResource> {
    let arn = c.cluster_arn()?;
    Some(NewResource {
        arn: arn.to_string(),
        region: region.to_string(),
        resource_type: "cluster",
        name: c.cluster_name().map(ToString::to_string),
        tags: tag_map(c.tags()),
        metadata: json!({
            "status": c.status(),
            "running_tasks": c.running_tasks_count(),
            "pending_tasks": c.pending_tasks_count(),
            "active_services": c.active_services_count(),
            "container_instances": c.registered_container_instances_count(),
            "capacity_providers": c.capacity_providers(),
        }),
    })
}

#[must_use]
pub fn service_resource(s: &Service, region: &str) -> Option<NewResource> {
    let arn = s.service_arn()?;
    let tags = tag_map(s.tags());
    Some(NewResource {
        arn: arn.to_string(),
        region: region.to_string(),
        resource_type: "service",
        name: s
            .service_name()
            .map(ToString::to_string)
            .or_else(|| name_from_tags(&tags)),
        tags,
        metadata: json!({
            "cluster_arn": s.cluster_arn(),
            "status": s.status(),
            "desired_count": s.desired_count(),
            "running_count": s.running_count(),
            "pending_count": s.pending_count(),
            "launch_type": s.launch_type().map(aws_sdk_ecs::types::LaunchType::as_str),
            "scheduling_strategy": s.scheduling_strategy().map(aws_sdk_ecs::types::SchedulingStrategy::as_str),
            "task_definition": s.task_definition(),
            "platform_version": s.platform_version(),
        }),
    })
}

#[async_trait]
impl Collector for Ecs {
    fn service(&self) -> &'static str {
        "ecs"
    }

    async fn collect(&self, ctx: &CollectContext<'_>) -> CollectResult {
        let client = Client::new(ctx.config);
        let region = ctx.region;
        let mut found = Vec::new();

        let mut cluster_arns = Vec::new();
        let mut pages = client.list_clusters().into_paginator().send();
        while let Some(page) = pages
            .try_next()
            .await
            .map_err(|e| CollectError::api("ecs:ListClusters", &e))?
        {
            cluster_arns.extend(page.cluster_arns().iter().cloned());
        }

        for chunk in cluster_arns.chunks(100) {
            let out = client
                .describe_clusters()
                .set_clusters(Some(chunk.to_vec()))
                .include(ClusterField::Tags)
                .send()
                .await
                .map_err(|e| CollectError::api("ecs:DescribeClusters", &e))?;
            found.extend(
                out.clusters()
                    .iter()
                    .filter_map(|c| cluster_resource(c, region)),
            );
        }

        for cluster in &cluster_arns {
            let mut service_arns = Vec::new();
            let mut pages = client
                .list_services()
                .cluster(cluster)
                .into_paginator()
                .send();
            while let Some(page) = pages
                .try_next()
                .await
                .map_err(|e| CollectError::api("ecs:ListServices", &e))?
            {
                service_arns.extend(page.service_arns().iter().cloned());
            }
            for chunk in service_arns.chunks(10) {
                let out = client
                    .describe_services()
                    .cluster(cluster)
                    .set_services(Some(chunk.to_vec()))
                    .include(ServiceField::Tags)
                    .send()
                    .await
                    .map_err(|e| CollectError::api("ecs:DescribeServices", &e))?;
                found.extend(
                    out.services()
                        .iter()
                        .filter_map(|s| service_resource(s, region)),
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
    fn maps_cluster_and_service_with_tags() {
        let cluster = Cluster::builder()
            .cluster_arn("arn:aws:ecs:eu-central-1:123456789012:cluster/app")
            .cluster_name("app")
            .running_tasks_count(4)
            .tags(Tag::builder().key("Owner").value("platform").build())
            .build();
        let r = cluster_resource(&cluster, "eu-central-1").unwrap();
        assert_eq!(r.name.as_deref(), Some("app"));
        assert_eq!(r.metadata["running_tasks"], 4);
        assert_eq!(r.tags["Owner"], "platform");

        let service = Service::builder()
            .service_arn("arn:aws:ecs:eu-central-1:123456789012:service/app/web")
            .service_name("web")
            .desired_count(3)
            .build();
        let r = service_resource(&service, "eu-central-1").unwrap();
        assert_eq!(r.resource_type, "service");
        assert_eq!(r.metadata["desired_count"], 3);
        assert!(service_resource(&Service::builder().build(), "r").is_none());
    }
}
