use std::collections::BTreeMap;

use async_trait::async_trait;
use aws_sdk_ecs::{
    Client,
    types::{CapacityProvider, CapacityProviderField, Tag, TaskDefinition, TaskDefinitionField},
};
use serde_json::json;

use crate::services::aws::collector::{
    CollectContext, CollectError, CollectResult, Collector, NewResource, name_from_tags, tags_from,
};

pub struct EcsConfig;

fn tag_map(tags: &[Tag]) -> BTreeMap<String, String> {
    tags_from(tags, |t| (t.key(), t.value()))
}

#[must_use]
pub fn task_definition_resource(
    definition: &TaskDefinition,
    tags: &[Tag],
    region: &str,
) -> Option<NewResource> {
    let arn = definition.task_definition_arn()?;
    let tags = tag_map(tags);
    Some(NewResource {
        arn: arn.to_string(),
        region: region.to_string(),
        resource_type: "task-definition",
        name: definition
            .family()
            .map(ToString::to_string)
            .or_else(|| name_from_tags(&tags)),
        tags,
        metadata: json!({
            "revision": definition.revision(),
            "cpu": definition.cpu(),
            "memory": definition.memory(),
            "network_mode": definition.network_mode().map(aws_sdk_ecs::types::NetworkMode::as_str),
            "requires_compatibilities": definition
                .requires_compatibilities()
                .iter()
                .map(aws_sdk_ecs::types::Compatibility::as_str)
                .collect::<Vec<_>>(),
            "task_role_arn": definition.task_role_arn(),
            "execution_role_arn": definition.execution_role_arn(),
            "containers": definition
                .container_definitions()
                .iter()
                .map(|c| json!({ "name": c.name(), "image": c.image() }))
                .collect::<Vec<_>>(),
        }),
    })
}

#[must_use]
pub fn capacity_provider_resource(
    provider: &CapacityProvider,
    region: &str,
) -> Option<NewResource> {
    let arn = provider.capacity_provider_arn()?;
    let tags = tag_map(provider.tags());
    let asg = provider.auto_scaling_group_provider();
    Some(NewResource {
        arn: arn.to_string(),
        region: region.to_string(),
        resource_type: "capacity-provider",
        name: provider
            .name()
            .map(ToString::to_string)
            .or_else(|| name_from_tags(&tags)),
        tags,
        metadata: json!({
            "status": provider.status().map(aws_sdk_ecs::types::CapacityProviderStatus::as_str),
            "auto_scaling_group_arn": asg.map(aws_sdk_ecs::types::AutoScalingGroupProvider::auto_scaling_group_arn),
            "managed_scaling_status": asg
                .and_then(|a| a.managed_scaling())
                .and_then(|m| m.status())
                .map(aws_sdk_ecs::types::ManagedScalingStatus::as_str),
            "managed_termination_protection": asg
                .and_then(|a| a.managed_termination_protection())
                .map(aws_sdk_ecs::types::ManagedTerminationProtection::as_str),
        }),
    })
}

#[async_trait]
impl Collector for EcsConfig {
    fn service(&self) -> &'static str {
        "ecs-config"
    }

    async fn collect(&self, ctx: &CollectContext<'_>) -> CollectResult {
        let client = Client::new(ctx.config);
        let mut found = Vec::new();

        let mut pages = client
            .list_task_definition_families()
            .status(aws_sdk_ecs::types::TaskDefinitionFamilyStatus::Active)
            .into_paginator()
            .send();
        while let Some(page) = pages
            .try_next()
            .await
            .map_err(|e| CollectError::api("ecs:ListTaskDefinitionFamilies", &e))?
        {
            for family in page.families() {
                let described = client
                    .describe_task_definition()
                    .task_definition(family)
                    .include(TaskDefinitionField::Tags)
                    .send()
                    .await
                    .map_err(|e| CollectError::api("ecs:DescribeTaskDefinition", &e))?;
                if let Some(definition) = described.task_definition() {
                    found.extend(task_definition_resource(
                        definition,
                        described.tags(),
                        ctx.region,
                    ));
                }
            }
        }

        let mut next = None;
        loop {
            let page = client
                .describe_capacity_providers()
                .include(CapacityProviderField::Tags)
                .set_next_token(next.take())
                .send()
                .await
                .map_err(|e| CollectError::api("ecs:DescribeCapacityProviders", &e))?;
            found.extend(
                page.capacity_providers()
                    .iter()
                    .filter_map(|p| capacity_provider_resource(p, ctx.region)),
            );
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
    fn task_definition_keeps_images_but_not_environment() {
        let definition = TaskDefinition::builder()
            .task_definition_arn("arn:aws:ecs:eu-central-1:123456789012:task-definition/app:7")
            .family("app")
            .revision(7)
            .container_definitions(
                aws_sdk_ecs::types::ContainerDefinition::builder()
                    .name("web")
                    .image("ecr/app:1")
                    .environment(
                        aws_sdk_ecs::types::KeyValuePair::builder()
                            .name("DB_PASSWORD")
                            .value("hunter2")
                            .build(),
                    )
                    .build(),
            )
            .build();
        let r = task_definition_resource(&definition, &[], "eu-central-1").unwrap();
        assert_eq!(r.name.as_deref(), Some("app"));
        assert_eq!(r.metadata["containers"][0]["image"], "ecr/app:1");
        assert!(!r.metadata.to_string().contains("hunter2"));
    }
}
