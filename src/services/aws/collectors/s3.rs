use std::collections::BTreeMap;

use async_trait::async_trait;
use aws_sdk_s3::{
    config::Region,
    error::ProvideErrorMetadata,
    types::{Bucket, PublicAccessBlockConfiguration},
    Client,
};
use futures::stream::{self, StreamExt, TryStreamExt};
use serde_json::{json, Value};

use crate::services::aws::collector::{
    CollectContext, CollectError, CollectResult, Collector, NewResource,
};

const PER_BUCKET_CONCURRENCY: usize = 8;
const FALLBACK_BUCKET_REGION: &str = "us-east-1";

pub struct S3;

fn public_access_block(c: Option<&PublicAccessBlockConfiguration>) -> Value {
    c.map_or(Value::Null, |c| {
        json!({
            "block_public_acls": c.block_public_acls(),
            "ignore_public_acls": c.ignore_public_acls(),
            "block_public_policy": c.block_public_policy(),
            "restrict_public_buckets": c.restrict_public_buckets(),
        })
    })
}

#[must_use]
pub fn bucket_resource(
    name: &str,
    region: &str,
    created: Option<&str>,
    tags: BTreeMap<String, String>,
    public_access_block: &Value,
) -> NewResource {
    NewResource {
        arn: format!("arn:aws:s3:::{name}"),
        region: region.to_string(),
        resource_type: "bucket",
        name: Some(name.to_string()),
        tags,
        metadata: json!({
            "created": created,
            "public_access_block": public_access_block,
        }),
    }
}

/// `Ok(None)` when the call fails only because the bucket has no such setting.
fn missing_is_none<T, E: ProvideErrorMetadata + std::error::Error + 'static>(
    result: Result<T, aws_sdk_s3::error::SdkError<E>>,
    missing_code: &str,
    operation: &str,
) -> Result<Option<T>, CollectError> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(err) if err.code() == Some(missing_code) => Ok(None),
        Err(err) => Err(CollectError::api(operation, &err)),
    }
}

fn client_for(base: &aws_config::SdkConfig, region: &str) -> Client {
    Client::from_conf(
        aws_sdk_s3::config::Builder::from(base)
            .region(Region::new(region.to_string()))
            .build(),
    )
}

/// A region name as S3 reports it: lowercase letters, digits and dashes.
fn valid_region(value: Option<&str>) -> Option<String> {
    value
        .map(str::trim)
        .filter(|v| {
            !v.is_empty()
                && v.chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        })
        .map(ToString::to_string)
}

/// The bucket's real region, when `err` is S3's `PermanentRedirect`.
fn redirect_region<E: ProvideErrorMetadata>(
    err: &aws_sdk_s3::error::SdkError<E>,
) -> Option<String> {
    if err.code() != Some("PermanentRedirect") {
        return None;
    }
    valid_region(err.raw_response()?.headers().get("x-amz-bucket-region"))
}

async fn describe_bucket(
    base: &aws_config::SdkConfig,
    bucket: &Bucket,
) -> Result<Option<NewResource>, CollectError> {
    let Some(name) = bucket.name() else {
        return Ok(None);
    };
    let mut region = bucket
        .bucket_region()
        .unwrap_or(FALLBACK_BUCKET_REGION)
        .to_string();
    let mut client = client_for(base, &region);

    let mut tagging = client.get_bucket_tagging().bucket(name).send().await;
    // `ListBuckets` does not always say where a bucket lives. S3 answers a request
    // to the wrong region with a redirect that names the right one, and following
    // it needs no extra permission (unlike GetBucketLocation).
    if let Some(actual) = tagging.as_ref().err().and_then(redirect_region) {
        region = actual;
        client = client_for(base, &region);
        tagging = client.get_bucket_tagging().bucket(name).send().await;
    }
    let region = region.as_str();

    let tags =
        missing_is_none(tagging, "NoSuchTagSet", "s3:GetBucketTagging")?.map_or_default(|out| {
            out.tag_set()
                .iter()
                .map(|t| (t.key().to_string(), t.value().to_string()))
                .collect()
        });

    let block = missing_is_none(
        client.get_public_access_block().bucket(name).send().await,
        "NoSuchPublicAccessBlockConfiguration",
        "s3:GetPublicAccessBlock",
    )?;

    Ok(Some(bucket_resource(
        name,
        region,
        bucket.creation_date().map(ToString::to_string).as_deref(),
        tags,
        &public_access_block(
            block
                .as_ref()
                .and_then(|b| b.public_access_block_configuration()),
        ),
    )))
}

#[async_trait]
impl Collector for S3 {
    fn service(&self) -> &'static str {
        "s3"
    }

    fn is_global(&self) -> bool {
        true
    }

    async fn collect(&self, ctx: &CollectContext<'_>) -> CollectResult {
        let client = Client::new(ctx.config);
        let mut buckets = Vec::new();
        let mut pages = client.list_buckets().into_paginator().send();
        while let Some(page) = pages
            .try_next()
            .await
            .map_err(|e| CollectError::api("s3:ListAllMyBuckets", &e))?
        {
            buckets.extend(page.buckets().iter().cloned());
        }

        let config = ctx.config;
        let described: Vec<Option<NewResource>> = stream::iter(buckets)
            .map(|bucket| async move { describe_bucket(config, &bucket).await })
            .buffer_unordered(PER_BUCKET_CONCURRENCY)
            .try_collect()
            .await?;
        Ok(described.into_iter().flatten().collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bucket_arn_has_no_region_or_account() {
        let r = bucket_resource("logs", "eu-west-1", None, BTreeMap::new(), &Value::Null);
        assert_eq!(r.arn, "arn:aws:s3:::logs");
        assert_eq!(r.region, "eu-west-1");
        assert_eq!(r.name.as_deref(), Some("logs"));
    }

    #[test]
    fn redirect_region_is_taken_from_the_header_only_when_it_looks_like_a_region() {
        assert_eq!(
            valid_region(Some("eu-central-1")),
            Some("eu-central-1".to_string())
        );
        assert_eq!(
            valid_region(Some(" us-gov-west-1 ")),
            Some("us-gov-west-1".to_string())
        );
        for bad in [
            None,
            Some(""),
            Some("EU-West-1"),
            Some("eu west"),
            Some("a/b"),
            Some("x.evil.com"),
        ] {
            assert_eq!(valid_region(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn public_access_block_is_null_when_unset() {
        assert_eq!(public_access_block(None), Value::Null);
        let cfg = PublicAccessBlockConfiguration::builder()
            .block_public_acls(true)
            .build();
        assert_eq!(public_access_block(Some(&cfg))["block_public_acls"], true);
    }
}
