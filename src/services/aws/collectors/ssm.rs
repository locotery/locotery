use std::collections::BTreeMap;

use async_trait::async_trait;
use aws_sdk_ssm::{
    types::{ParameterMetadata, ResourceTypeForTagging},
    Client,
};
use futures::stream::{self, StreamExt, TryStreamExt};
use serde_json::json;

use crate::services::aws::collector::{
    tags_from, CollectContext, CollectError, CollectResult, Collector, NewResource,
};

const TAG_LOOKUP_CONCURRENCY: usize = 8;

pub struct Ssm;

/// Metadata only. Parameter values are never requested, so `SecureString`
/// contents never leave AWS.
#[must_use]
pub fn parameter_resource(
    parameter: &ParameterMetadata,
    tags: BTreeMap<String, String>,
    region: &str,
) -> Option<NewResource> {
    Some(NewResource {
        arn: parameter.arn()?.to_string(),
        region: region.to_string(),
        resource_type: "parameter",
        name: parameter.name().map(ToString::to_string),
        tags,
        metadata: json!({
            "type": parameter.r#type().map(aws_sdk_ssm::types::ParameterType::as_str),
            "tier": parameter.tier().map(aws_sdk_ssm::types::ParameterTier::as_str),
            "data_type": parameter.data_type(),
            "key_id": parameter.key_id(),
            "version": parameter.version(),
            "last_modified": parameter.last_modified_date().map(ToString::to_string),
        }),
    })
}

#[async_trait]
impl Collector for Ssm {
    fn service(&self) -> &'static str {
        "ssm"
    }

    async fn collect(&self, ctx: &CollectContext<'_>) -> CollectResult {
        let client = Client::new(ctx.config);

        let mut parameters = Vec::new();
        let mut pages = client.describe_parameters().into_paginator().send();
        while let Some(page) = pages
            .try_next()
            .await
            .map_err(|e| CollectError::api("ssm:DescribeParameters", &e))?
        {
            parameters.extend(page.parameters().iter().cloned());
        }

        let described: Vec<Option<NewResource>> = stream::iter(parameters)
            .map(|parameter| {
                let client = &client;
                async move {
                    let tags = match parameter.name() {
                        Some(name) => parameter_tags(client, name).await?,
                        None => BTreeMap::new(),
                    };
                    Ok::<_, CollectError>(parameter_resource(&parameter, tags, ctx.region))
                }
            })
            .buffer_unordered(TAG_LOOKUP_CONCURRENCY)
            .try_collect()
            .await?;
        Ok(described.into_iter().flatten().collect())
    }
}

async fn parameter_tags(
    client: &Client,
    name: &str,
) -> Result<BTreeMap<String, String>, CollectError> {
    let out = client
        .list_tags_for_resource()
        .resource_type(ResourceTypeForTagging::Parameter)
        .resource_id(name)
        .send()
        .await
        .map_err(|e| CollectError::api("ssm:ListTagsForResource", &e))?;
    Ok(tags_from(out.tag_list(), |t| {
        (Some(t.key()), Some(t.value()))
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_parameter_metadata_without_a_value() {
        let p = ParameterMetadata::builder()
            .name("/app/db/password")
            .arn("arn:aws:ssm:eu-central-1:123456789012:parameter/app/db/password")
            .r#type(aws_sdk_ssm::types::ParameterType::SecureString)
            .tier(aws_sdk_ssm::types::ParameterTier::Standard)
            .version(3)
            .build();
        let r = parameter_resource(&p, BTreeMap::new(), "eu-central-1").unwrap();
        assert_eq!(r.name.as_deref(), Some("/app/db/password"));
        assert_eq!(r.resource_type, "parameter");
        assert_eq!(r.metadata["type"], "SecureString");
        assert_eq!(r.metadata["version"], 3);
        assert!(r.metadata.get("value").is_none());
    }

    #[test]
    fn parameter_without_arn_is_skipped() {
        assert!(
            parameter_resource(&ParameterMetadata::builder().build(), BTreeMap::new(), "r")
                .is_none()
        );
    }
}
