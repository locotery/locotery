use std::collections::BTreeMap;

use async_trait::async_trait;
use aws_sdk_ec2::{
    Client,
    types::{Instance, IpPermission, SecurityGroup, Tag, Volume, Vpc},
};
use serde_json::{Value, json};

use crate::services::aws::collector::{
    CollectContext, CollectError, CollectResult, Collector, NewResource, arn, name_from_tags,
    tags_from,
};

pub struct Ec2;

fn tag_map(tags: &[Tag]) -> BTreeMap<String, String> {
    tags_from(tags, |t| (t.key(), t.value()))
}

#[must_use]
pub fn instance_resource(i: &Instance, account_id: &str, region: &str) -> Option<NewResource> {
    let id = i.instance_id()?;
    let state = i
        .state()
        .and_then(|s| s.name())
        .map(aws_sdk_ec2::types::InstanceStateName::as_str);
    if state == Some("terminated") {
        return None;
    }
    let tags = tag_map(i.tags());
    Some(NewResource {
        arn: arn("ec2", region, account_id, &format!("instance/{id}")),
        region: region.to_string(),
        resource_type: "instance",
        name: name_from_tags(&tags),
        tags,
        metadata: json!({
            "instance_id": id,
            "instance_type": i.instance_type().map(aws_sdk_ec2::types::InstanceType::as_str),
            "state": state,
            "availability_zone": i.placement().and_then(|p| p.availability_zone()),
            "vpc_id": i.vpc_id(),
            "subnet_id": i.subnet_id(),
            "private_ip": i.private_ip_address(),
            "public_ip": i.public_ip_address(),
            "image_id": i.image_id(),
            "architecture": i.architecture().map(aws_sdk_ec2::types::ArchitectureValues::as_str),
            "platform": i.platform_details(),
            "launch_time": i.launch_time().map(ToString::to_string),
            "iam_instance_profile": i.iam_instance_profile().and_then(|p| p.arn()),
            "imds_v2_required": i.metadata_options().and_then(|m| m.http_tokens()).map(|t| t.as_str() == "required"),
            "security_groups": i.security_groups().iter().filter_map(|g| g.group_id()).collect::<Vec<_>>(),
        }),
    })
}

fn permissions(perms: &[IpPermission]) -> Vec<Value> {
    perms
        .iter()
        .map(|p| {
            json!({
                "protocol": p.ip_protocol(),
                "from_port": p.from_port(),
                "to_port": p.to_port(),
                "ipv4": p.ip_ranges().iter().filter_map(|r| r.cidr_ip()).collect::<Vec<_>>(),
                "ipv6": p.ipv6_ranges().iter().filter_map(|r| r.cidr_ipv6()).collect::<Vec<_>>(),
                "security_groups": p.user_id_group_pairs().iter().filter_map(|g| g.group_id()).collect::<Vec<_>>(),
            })
        })
        .collect()
}

#[must_use]
pub fn security_group_resource(
    g: &SecurityGroup,
    account_id: &str,
    region: &str,
) -> Option<NewResource> {
    let id = g.group_id()?;
    Some(NewResource {
        arn: arn("ec2", region, account_id, &format!("security-group/{id}")),
        region: region.to_string(),
        resource_type: "security-group",
        name: g.group_name().map(ToString::to_string),
        tags: tag_map(g.tags()),
        metadata: json!({
            "group_id": id,
            "group_name": g.group_name(),
            "description": g.description(),
            "vpc_id": g.vpc_id(),
            "ingress": permissions(g.ip_permissions()),
            "egress": permissions(g.ip_permissions_egress()),
        }),
    })
}

#[must_use]
pub fn volume_resource(v: &Volume, account_id: &str, region: &str) -> Option<NewResource> {
    let id = v.volume_id()?;
    let tags = tag_map(v.tags());
    Some(NewResource {
        arn: arn("ec2", region, account_id, &format!("volume/{id}")),
        region: region.to_string(),
        resource_type: "volume",
        name: name_from_tags(&tags),
        tags,
        metadata: json!({
            "volume_id": id,
            "size_gib": v.size(),
            "volume_type": v.volume_type().map(aws_sdk_ec2::types::VolumeType::as_str),
            "state": v.state().map(aws_sdk_ec2::types::VolumeState::as_str),
            "encrypted": v.encrypted(),
            "kms_key_id": v.kms_key_id(),
            "iops": v.iops(),
            "availability_zone": v.availability_zone(),
            "attached_instances": v.attachments().iter().filter_map(|a| a.instance_id()).collect::<Vec<_>>(),
        }),
    })
}

#[must_use]
pub fn vpc_resource(v: &Vpc, account_id: &str, region: &str) -> Option<NewResource> {
    let id = v.vpc_id()?;
    let tags = tag_map(v.tags());
    Some(NewResource {
        arn: arn("ec2", region, account_id, &format!("vpc/{id}")),
        region: region.to_string(),
        resource_type: "vpc",
        name: name_from_tags(&tags),
        tags,
        metadata: json!({
            "vpc_id": id,
            "cidr_block": v.cidr_block(),
            "is_default": v.is_default(),
            "state": v.state().map(aws_sdk_ec2::types::VpcState::as_str),
        }),
    })
}

#[async_trait]
impl Collector for Ec2 {
    fn service(&self) -> &'static str {
        "ec2"
    }

    async fn collect(&self, ctx: &CollectContext<'_>) -> CollectResult {
        let client = Client::new(ctx.config);
        let (account, region) = (ctx.account_id, ctx.region);
        let mut found = Vec::new();

        let mut pages = client.describe_instances().into_paginator().send();
        while let Some(page) = pages
            .try_next()
            .await
            .map_err(|e| CollectError::api("ec2:DescribeInstances", &e))?
        {
            for reservation in page.reservations() {
                found.extend(
                    reservation
                        .instances()
                        .iter()
                        .filter_map(|i| instance_resource(i, account, region)),
                );
            }
        }

        let mut pages = client.describe_security_groups().into_paginator().send();
        while let Some(page) = pages
            .try_next()
            .await
            .map_err(|e| CollectError::api("ec2:DescribeSecurityGroups", &e))?
        {
            found.extend(
                page.security_groups()
                    .iter()
                    .filter_map(|g| security_group_resource(g, account, region)),
            );
        }

        let mut pages = client.describe_volumes().into_paginator().send();
        while let Some(page) = pages
            .try_next()
            .await
            .map_err(|e| CollectError::api("ec2:DescribeVolumes", &e))?
        {
            found.extend(
                page.volumes()
                    .iter()
                    .filter_map(|v| volume_resource(v, account, region)),
            );
        }

        let mut pages = client.describe_vpcs().into_paginator().send();
        while let Some(page) = pages
            .try_next()
            .await
            .map_err(|e| CollectError::api("ec2:DescribeVpcs", &e))?
        {
            found.extend(
                page.vpcs()
                    .iter()
                    .filter_map(|v| vpc_resource(v, account, region)),
            );
        }

        Ok(found)
    }
}

#[cfg(test)]
mod tests {
    use aws_sdk_ec2::types::{InstanceState, InstanceStateName, IpRange, Placement};

    use super::*;

    fn tag(k: &str, v: &str) -> Tag {
        Tag::builder().key(k).value(v).build()
    }

    #[test]
    fn maps_an_instance_and_names_it_from_the_name_tag() {
        let instance = Instance::builder()
            .instance_id("i-0abc")
            .state(
                InstanceState::builder()
                    .name(InstanceStateName::Running)
                    .build(),
            )
            .placement(
                Placement::builder()
                    .availability_zone("eu-central-1a")
                    .build(),
            )
            .tags(tag("Name", "web-1"))
            .tags(tag("Environment", "prod"))
            .build();

        let r = instance_resource(&instance, "123456789012", "eu-central-1").unwrap();
        assert_eq!(
            r.arn,
            "arn:aws:ec2:eu-central-1:123456789012:instance/i-0abc"
        );
        assert_eq!(r.name.as_deref(), Some("web-1"));
        assert_eq!(r.tags.get("Environment").map(String::as_str), Some("prod"));
        assert_eq!(r.metadata["state"], "running");
        assert_eq!(r.metadata["availability_zone"], "eu-central-1a");
    }

    #[test]
    fn terminated_instances_are_not_inventoried() {
        let instance = Instance::builder()
            .instance_id("i-gone")
            .state(
                InstanceState::builder()
                    .name(InstanceStateName::Terminated)
                    .build(),
            )
            .build();
        assert!(instance_resource(&instance, "123456789012", "eu-central-1").is_none());
    }

    #[test]
    fn security_group_keeps_ingress_rules_for_later_checks() {
        let group = SecurityGroup::builder()
            .group_id("sg-1")
            .group_name("open")
            .ip_permissions(
                IpPermission::builder()
                    .ip_protocol("tcp")
                    .from_port(22)
                    .to_port(22)
                    .ip_ranges(IpRange::builder().cidr_ip("0.0.0.0/0").build())
                    .build(),
            )
            .build();

        let r = security_group_resource(&group, "123456789012", "eu-central-1").unwrap();
        assert_eq!(r.name.as_deref(), Some("open"));
        assert_eq!(r.metadata["ingress"][0]["ipv4"][0], "0.0.0.0/0");
        assert_eq!(r.metadata["ingress"][0]["from_port"], 22);
    }

    #[test]
    fn resources_without_ids_are_skipped() {
        assert!(instance_resource(&Instance::builder().build(), "1", "r").is_none());
        assert!(volume_resource(&Volume::builder().build(), "1", "r").is_none());
        assert!(vpc_resource(&Vpc::builder().build(), "1", "r").is_none());
    }
}
