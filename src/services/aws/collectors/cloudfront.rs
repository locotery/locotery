use std::collections::BTreeMap;

use async_trait::async_trait;
use aws_sdk_cloudfront::{types::DistributionSummary, Client};
use futures::stream::{self, StreamExt, TryStreamExt};
use serde_json::json;

use crate::services::aws::collector::{
    name_from_tags, CollectContext, CollectError, CollectResult, Collector, NewResource,
    GLOBAL_REGION,
};

const TAG_LOOKUP_CONCURRENCY: usize = 5;

pub struct CloudFront;

#[must_use]
pub fn distribution_resource(d: &DistributionSummary) -> NewResource {
    let aliases: Vec<&str> = d
        .aliases()
        .map_or_default(|a| a.items().iter().map(String::as_str).collect());
    let origins: Vec<&str> = d.origins().map_or_default(|o| {
        o.items()
            .iter()
            .map(aws_sdk_cloudfront::types::Origin::domain_name)
            .collect()
    });
    NewResource {
        arn: d.arn().to_string(),
        region: GLOBAL_REGION.to_string(),
        resource_type: "distribution",
        name: aliases
            .first()
            .map(ToString::to_string)
            .or_else(|| Some(d.domain_name().to_string())),
        tags: BTreeMap::new(),
        metadata: json!({
            "id": d.id(),
            "domain_name": d.domain_name(),
            "status": d.status(),
            "enabled": d.enabled(),
            "aliases": aliases,
            "origins": origins,
            "price_class": d.price_class().as_str(),
            "http_version": d.http_version().as_str(),
            "web_acl_id": d.web_acl_id(),
            "comment": d.comment(),
        }),
    }
}

#[async_trait]
impl Collector for CloudFront {
    fn service(&self) -> &'static str {
        "cloudfront"
    }

    fn is_global(&self) -> bool {
        true
    }

    async fn collect(&self, ctx: &CollectContext<'_>) -> CollectResult {
        let client = Client::new(ctx.config);
        let mut found = Vec::new();

        let mut pages = client.list_distributions().into_paginator().send();
        while let Some(page) = pages
            .try_next()
            .await
            .map_err(|e| CollectError::api("cloudfront:ListDistributions", &e))?
        {
            if let Some(list) = page.distribution_list() {
                found.extend(list.items().iter().map(distribution_resource));
            }
        }

        stream::iter(found)
            .map(|mut resource| {
                let client = client.clone();
                async move {
                    let out = client
                        .list_tags_for_resource()
                        .resource(&resource.arn)
                        .send()
                        .await
                        .map_err(|e| CollectError::api("cloudfront:ListTagsForResource", &e))?;
                    resource.tags = out.tags().map_or_default(|t| {
                        t.items()
                            .iter()
                            .map(|t| {
                                (
                                    t.key().to_string(),
                                    t.value().unwrap_or_default().to_string(),
                                )
                            })
                            .collect()
                    });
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
