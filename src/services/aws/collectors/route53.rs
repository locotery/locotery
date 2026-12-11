use std::collections::BTreeMap;

use async_trait::async_trait;
use aws_sdk_route53::{
    Client,
    types::{HostedZone, HostedZoneConfig, TagResourceType},
};
use futures::stream::{self, StreamExt, TryStreamExt};
use serde_json::json;

use crate::services::aws::collector::{
    CollectContext, CollectError, CollectResult, Collector, GLOBAL_REGION, NewResource,
    name_from_tags, tags_from,
};

const TAG_LOOKUP_CONCURRENCY: usize = 8;
const HOSTED_ZONE_ID_PREFIX: &str = "/hostedzone/";

pub struct Route53;

#[must_use]
pub fn hosted_zone_resource(
    zone: &HostedZone,
    tags: BTreeMap<String, String>,
) -> Option<NewResource> {
    let id = zone.id().trim_start_matches(HOSTED_ZONE_ID_PREFIX);
    if id.is_empty() {
        return None;
    }
    let domain = zone.name().trim_end_matches('.');
    let config = zone.config();
    Some(NewResource {
        arn: format!("arn:aws:route53:::hostedzone/{id}"),
        region: GLOBAL_REGION.to_string(),
        resource_type: "hosted-zone",
        name: name_from_tags(&tags).or_else(|| Some(domain.to_string())),
        tags,
        metadata: json!({
            "zone_id": id,
            "domain": domain,
            "private": config.map(HostedZoneConfig::private_zone),
            "record_count": zone.resource_record_set_count(),
            "comment": config.and_then(|c| c.comment()),
        }),
    })
}

#[async_trait]
impl Collector for Route53 {
    fn service(&self) -> &'static str {
        "route53"
    }

    fn is_global(&self) -> bool {
        true
    }

    async fn collect(&self, ctx: &CollectContext<'_>) -> CollectResult {
        let client = Client::new(ctx.config);

        let mut zones = Vec::new();
        let mut pages = client.list_hosted_zones().into_paginator().send();
        while let Some(page) = pages
            .try_next()
            .await
            .map_err(|e| CollectError::api("route53:ListHostedZones", &e))?
        {
            zones.extend(page.hosted_zones().iter().cloned());
        }

        let described: Vec<Option<NewResource>> = stream::iter(zones)
            .map(|zone| {
                let client = &client;
                async move {
                    let id = zone.id().trim_start_matches(HOSTED_ZONE_ID_PREFIX);
                    let tags = zone_tags(client, id).await?;
                    Ok::<_, CollectError>(hosted_zone_resource(&zone, tags))
                }
            })
            .buffer_unordered(TAG_LOOKUP_CONCURRENCY)
            .try_collect()
            .await?;
        Ok(described.into_iter().flatten().collect())
    }
}

async fn zone_tags(
    client: &Client,
    zone_id: &str,
) -> Result<BTreeMap<String, String>, CollectError> {
    let out = client
        .list_tags_for_resource()
        .resource_type(TagResourceType::Hostedzone)
        .resource_id(zone_id)
        .send()
        .await
        .map_err(|e| CollectError::api("route53:ListTagsForResource", &e))?;
    Ok(out.resource_tag_set().map_or_else(BTreeMap::new, |set| {
        tags_from(set.tags(), |t| (t.key(), t.value()))
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_zone_and_strips_prefix_and_trailing_dot() {
        let zone = HostedZone::builder()
            .id("/hostedzone/Z123")
            .name("example.com.")
            .caller_reference("ref")
            .config(
                HostedZoneConfig::builder()
                    .private_zone(true)
                    .comment("internal")
                    .build(),
            )
            .resource_record_set_count(7)
            .build()
            .unwrap();
        let r = hosted_zone_resource(&zone, BTreeMap::new()).unwrap();
        assert_eq!(r.arn, "arn:aws:route53:::hostedzone/Z123");
        assert_eq!(r.region, "global");
        assert_eq!(r.name.as_deref(), Some("example.com"));
        assert_eq!(r.metadata["private"], true);
        assert_eq!(r.metadata["record_count"], 7);
        assert_eq!(r.metadata["comment"], "internal");
    }

    #[test]
    fn name_tag_overrides_domain_name() {
        let zone = HostedZone::builder()
            .id("/hostedzone/Z9")
            .name("example.org.")
            .caller_reference("ref")
            .build()
            .unwrap();
        let tags = BTreeMap::from([("Name".to_string(), "public-dns".to_string())]);
        assert_eq!(
            hosted_zone_resource(&zone, tags).unwrap().name.as_deref(),
            Some("public-dns")
        );
    }
}
