use async_trait::async_trait;
use aws_sdk_autoscaling::{Client as AutoScalingClient, types::AutoScalingGroup};
use aws_sdk_ec2::{Client as Ec2Client, types::LaunchTemplate};
use serde_json::json;

use crate::services::aws::collector::{
    CollectContext, CollectError, CollectResult, Collector, NewResource, arn, name_from_tags,
    tags_from,
};

pub struct AutoScaling;

#[must_use]
pub fn auto_scaling_group_resource(g: &AutoScalingGroup, region: &str) -> Option<NewResource> {
    let group_arn = g.auto_scaling_group_arn()?;
    let tags = tags_from(g.tags(), |t| (t.key(), t.value()));
    let launch_template = g.launch_template();
    Some(NewResource {
        arn: group_arn.to_string(),
        region: region.to_string(),
        resource_type: "auto-scaling-group",
        name: g
            .auto_scaling_group_name()
            .map(ToString::to_string)
            .or_else(|| name_from_tags(&tags)),
        tags,
        metadata: json!({
            "min_size": g.min_size(),
            "max_size": g.max_size(),
            "desired_capacity": g.desired_capacity(),
            "instance_count": g.instances().len(),
            "health_check_type": g.health_check_type(),
            "launch_template_id": launch_template.and_then(|t| t.launch_template_id()),
            "launch_template_name": launch_template.and_then(|t| t.launch_template_name()),
            "launch_template_version": launch_template.and_then(|t| t.version()),
            "mixed_instances_policy": g.mixed_instances_policy().is_some(),
            "vpc_zone_identifier": g.vpc_zone_identifier(),
            "target_group_arns": g.target_group_arns(),
            "availability_zones": g.availability_zones(),
        }),
    })
}

#[must_use]
pub fn launch_template_resource(
    t: &LaunchTemplate,
    account_id: &str,
    region: &str,
) -> Option<NewResource> {
    let id = t.launch_template_id()?;
    let tags = tags_from(t.tags(), |tag| (tag.key(), tag.value()));
    Some(NewResource {
        arn: arn("ec2", region, account_id, &format!("launch-template/{id}")),
        region: region.to_string(),
        resource_type: "launch-template",
        name: t
            .launch_template_name()
            .map(ToString::to_string)
            .or_else(|| name_from_tags(&tags)),
        tags,
        metadata: json!({
            "launch_template_id": id,
            "default_version": t.default_version_number(),
            "latest_version": t.latest_version_number(),
            "created_at": t.create_time().map(ToString::to_string),
        }),
    })
}

#[async_trait]
impl Collector for AutoScaling {
    fn service(&self) -> &'static str {
        "autoscaling"
    }

    async fn collect(&self, ctx: &CollectContext<'_>) -> CollectResult {
        let scaling = AutoScalingClient::new(ctx.config);
        let ec2 = Ec2Client::new(ctx.config);
        let mut found = Vec::new();

        let mut pages = scaling
            .describe_auto_scaling_groups()
            .into_paginator()
            .send();
        while let Some(page) = pages
            .try_next()
            .await
            .map_err(|e| CollectError::api("autoscaling:DescribeAutoScalingGroups", &e))?
        {
            found.extend(
                page.auto_scaling_groups()
                    .iter()
                    .filter_map(|g| auto_scaling_group_resource(g, ctx.region)),
            );
        }

        let mut pages = ec2.describe_launch_templates().into_paginator().send();
        while let Some(page) = pages
            .try_next()
            .await
            .map_err(|e| CollectError::api("ec2:DescribeLaunchTemplates", &e))?
        {
            found.extend(
                page.launch_templates()
                    .iter()
                    .filter_map(|t| launch_template_resource(t, ctx.account_id, ctx.region)),
            );
        }

        Ok(found)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_a_group_with_its_launch_template_and_capacity() {
        let group = AutoScalingGroup::builder()
            .auto_scaling_group_name("ecs-spot")
            .auto_scaling_group_arn(
                "arn:aws:autoscaling:eu-central-1:123456789012:autoScalingGroup:1:autoScalingGroupName/ecs-spot",
            )
            .min_size(0)
            .max_size(4)
            .desired_capacity(2)
            .launch_template(
                aws_sdk_autoscaling::types::LaunchTemplateSpecification::builder()
                    .launch_template_id("lt-1")
                    .version("$Latest")
                    .build(),
            )
            .build();
        let r = auto_scaling_group_resource(&group, "eu-central-1").unwrap();
        assert_eq!(r.name.as_deref(), Some("ecs-spot"));
        assert_eq!(r.metadata["desired_capacity"], 2);
        assert_eq!(r.metadata["launch_template_id"], "lt-1");
    }

    #[test]
    fn maps_a_launch_template_by_id() {
        let template = LaunchTemplate::builder()
            .launch_template_id("lt-1")
            .launch_template_name("ecs-spot")
            .latest_version_number(3)
            .build();
        let r = launch_template_resource(&template, "123456789012", "eu-central-1").unwrap();
        assert_eq!(
            r.arn,
            "arn:aws:ec2:eu-central-1:123456789012:launch-template/lt-1"
        );
        assert_eq!(r.metadata["latest_version"], 3);
    }
}
