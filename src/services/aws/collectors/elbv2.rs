use std::collections::BTreeMap;

use async_trait::async_trait;
use aws_sdk_elasticloadbalancingv2::{types::LoadBalancer, Client};
use serde_json::json;

use crate::services::aws::collector::{
    name_from_tags, CollectContext, CollectError, CollectResult, Collector, NewResource,
};

const DESCRIBE_TAGS_BATCH: usize = 20;

pub struct Elbv2;

#[must_use]
pub fn load_balancer_resource(lb: &LoadBalancer, region: &str) -> Option<NewResource> {
    Some(NewResource {
        arn: lb.load_balancer_arn()?.to_string(),
        region: region.to_string(),
        resource_type: "load-balancer",
        name: lb.load_balancer_name().map(ToString::to_string),
        tags: BTreeMap::new(),
        metadata: json!({
            "type": lb.r#type().map(aws_sdk_elasticloadbalancingv2::types::LoadBalancerTypeEnum::as_str),
            "scheme": lb.scheme().map(aws_sdk_elasticloadbalancingv2::types::LoadBalancerSchemeEnum::as_str),
            "dns_name": lb.dns_name(),
            "vpc_id": lb.vpc_id(),
            "state": lb.state().and_then(|s| s.code()).map(aws_sdk_elasticloadbalancingv2::types::LoadBalancerStateEnum::as_str),
            "ip_address_type": lb.ip_address_type().map(aws_sdk_elasticloadbalancingv2::types::IpAddressType::as_str),
            "security_groups": lb.security_groups(),
            "availability_zones": lb.availability_zones().iter().filter_map(|z| z.zone_name()).collect::<Vec<_>>(),
        }),
    })
}

#[async_trait]
impl Collector for Elbv2 {
    fn service(&self) -> &'static str {
        "elbv2"
    }

    async fn collect(&self, ctx: &CollectContext<'_>) -> CollectResult {
        let client = Client::new(ctx.config);
        let mut found = Vec::new();

        let mut pages = client.describe_load_balancers().into_paginator().send();
        while let Some(page) = pages
            .try_next()
            .await
            .map_err(|e| CollectError::api("elasticloadbalancing:DescribeLoadBalancers", &e))?
        {
            found.extend(
                page.load_balancers()
                    .iter()
                    .filter_map(|lb| load_balancer_resource(lb, ctx.region)),
            );
        }

        let mut tags_by_arn: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
        for batch in found.chunks(DESCRIBE_TAGS_BATCH) {
            let arns: Vec<String> = batch.iter().map(|r| r.arn.clone()).collect();
            let out = client
                .describe_tags()
                .set_resource_arns(Some(arns))
                .send()
                .await
                .map_err(|e| CollectError::api("elasticloadbalancing:DescribeTags", &e))?;
            for description in out.tag_descriptions() {
                if let Some(arn) = description.resource_arn() {
                    tags_by_arn.insert(
                        arn.to_string(),
                        description
                            .tags()
                            .iter()
                            .filter_map(|t| {
                                Some((
                                    t.key()?.to_string(),
                                    t.value().unwrap_or_default().to_string(),
                                ))
                            })
                            .collect(),
                    );
                }
            }
        }
        for resource in &mut found {
            resource.tags = tags_by_arn.remove(&resource.arn).unwrap_or_default();
            if resource.name.is_none() {
                resource.name = name_from_tags(&resource.tags);
            }
        }
        Ok(found)
    }
}

#[cfg(test)]
mod tests {
    use aws_sdk_elasticloadbalancingv2::types::{LoadBalancerSchemeEnum, LoadBalancerTypeEnum};

    use super::*;

    #[test]
    fn maps_load_balancer() {
        let lb = LoadBalancer::builder()
            .load_balancer_arn(
                "arn:aws:elasticloadbalancing:eu-central-1:123456789012:loadbalancer/app/web/abc",
            )
            .load_balancer_name("web")
            .r#type(LoadBalancerTypeEnum::Application)
            .scheme(LoadBalancerSchemeEnum::InternetFacing)
            .security_groups("sg-1")
            .build();
        let r = load_balancer_resource(&lb, "eu-central-1").unwrap();
        assert_eq!(r.name.as_deref(), Some("web"));
        assert_eq!(r.metadata["scheme"], "internet-facing");
        assert_eq!(r.metadata["security_groups"][0], "sg-1");
        assert!(load_balancer_resource(&LoadBalancer::builder().build(), "r").is_none());
    }
}
