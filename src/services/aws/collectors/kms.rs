use std::collections::BTreeMap;

use async_trait::async_trait;
use aws_sdk_kms::{
    Client,
    types::{KeyManagerType, KeyMetadata},
};
use futures::stream::{self, StreamExt, TryStreamExt};
use serde_json::json;

use crate::services::aws::collector::{
    CollectContext, CollectError, CollectResult, Collector, NewResource, name_from_tags,
};

const DESCRIBE_CONCURRENCY: usize = 8;
const ALIAS_PREFIX: &str = "alias/";
const AWS_MANAGED_ALIAS_PREFIX: &str = "alias/aws/";

pub struct Kms;

#[must_use]
pub fn key_resource(
    key: &KeyMetadata,
    aliases: &[String],
    tags: BTreeMap<String, String>,
    region: &str,
) -> Option<NewResource> {
    let name = aliases
        .first()
        .map(|alias| alias.trim_start_matches(ALIAS_PREFIX).to_string())
        .or_else(|| name_from_tags(&tags));
    Some(NewResource {
        arn: key.arn()?.to_string(),
        region: region.to_string(),
        resource_type: "key",
        name,
        tags,
        metadata: json!({
            "key_id": key.key_id(),
            "state": key.key_state().map(aws_sdk_kms::types::KeyState::as_str),
            "enabled": key.enabled(),
            "manager": key.key_manager().map(KeyManagerType::as_str),
            "usage": key.key_usage().map(aws_sdk_kms::types::KeyUsageType::as_str),
            "spec": key.key_spec().map(aws_sdk_kms::types::KeySpec::as_str),
            "origin": key.origin().map(aws_sdk_kms::types::OriginType::as_str),
            "multi_region": key.multi_region(),
            "aliases": aliases,
            "deletion_date": key.deletion_date().map(ToString::to_string),
        }),
    })
}

fn is_customer_managed(key: &KeyMetadata) -> bool {
    key.key_manager() == Some(&KeyManagerType::Customer)
}

#[async_trait]
impl Collector for Kms {
    fn service(&self) -> &'static str {
        "kms"
    }

    async fn collect(&self, ctx: &CollectContext<'_>) -> CollectResult {
        let client = Client::new(ctx.config);

        let mut aliases_by_key: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut alias_pages = client.list_aliases().into_paginator().send();
        while let Some(page) = alias_pages
            .try_next()
            .await
            .map_err(|e| CollectError::api("kms:ListAliases", &e))?
        {
            for alias in page.aliases() {
                let (Some(name), Some(target)) = (alias.alias_name(), alias.target_key_id()) else {
                    continue;
                };
                if name.starts_with(AWS_MANAGED_ALIAS_PREFIX) {
                    continue;
                }
                aliases_by_key
                    .entry(target.to_string())
                    .or_default()
                    .push(name.to_string());
            }
        }

        let mut key_ids = Vec::new();
        let mut key_pages = client.list_keys().into_paginator().send();
        while let Some(page) = key_pages
            .try_next()
            .await
            .map_err(|e| CollectError::api("kms:ListKeys", &e))?
        {
            key_ids.extend(
                page.keys()
                    .iter()
                    .filter_map(|k| k.key_id().map(ToString::to_string)),
            );
        }

        let keys: Vec<Option<NewResource>> = stream::iter(key_ids)
            .map(|key_id| {
                let client = &client;
                let aliases = aliases_by_key.get(&key_id).cloned().unwrap_or_default();
                async move { describe_key(client, &key_id, &aliases, ctx.region).await }
            })
            .buffer_unordered(DESCRIBE_CONCURRENCY)
            .try_collect()
            .await?;
        Ok(keys.into_iter().flatten().collect())
    }
}

async fn describe_key(
    client: &Client,
    key_id: &str,
    aliases: &[String],
    region: &str,
) -> Result<Option<NewResource>, CollectError> {
    let described = client
        .describe_key()
        .key_id(key_id)
        .send()
        .await
        .map_err(|e| CollectError::api("kms:DescribeKey", &e))?;
    let Some(metadata) = described.key_metadata() else {
        return Ok(None);
    };

    let tags = if is_customer_managed(metadata) {
        client
            .list_resource_tags()
            .key_id(key_id)
            .send()
            .await
            .map_err(|e| CollectError::api("kms:ListResourceTags", &e))?
            .tags()
            .iter()
            .map(|t| (t.tag_key().to_string(), t.tag_value().to_string()))
            .collect()
    } else {
        BTreeMap::new()
    };

    Ok(key_resource(metadata, aliases, tags, region))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn metadata(manager: KeyManagerType) -> KeyMetadata {
        KeyMetadata::builder()
            .key_id("1234abcd")
            .arn("arn:aws:kms:eu-central-1:123456789012:key/1234abcd")
            .key_manager(manager)
            .build()
            .unwrap()
    }

    #[test]
    fn alias_wins_over_name_tag_and_drops_the_prefix() {
        let tags = BTreeMap::from([("Name".to_string(), "from-tag".to_string())]);
        let aliases = vec!["alias/app-secrets".to_string()];
        let r = key_resource(
            &metadata(KeyManagerType::Customer),
            &aliases,
            tags,
            "eu-central-1",
        )
        .unwrap();
        assert_eq!(r.name.as_deref(), Some("app-secrets"));
        assert_eq!(r.arn, "arn:aws:kms:eu-central-1:123456789012:key/1234abcd");
        assert_eq!(r.metadata["manager"], "CUSTOMER");
    }

    #[test]
    fn falls_back_to_name_tag_without_an_alias() {
        let tags = BTreeMap::from([("Name".to_string(), "from-tag".to_string())]);
        let r = key_resource(
            &metadata(KeyManagerType::Customer),
            &[],
            tags,
            "eu-central-1",
        )
        .unwrap();
        assert_eq!(r.name.as_deref(), Some("from-tag"));
    }

    #[test]
    fn only_customer_keys_are_tagged_candidates() {
        assert!(is_customer_managed(&metadata(KeyManagerType::Customer)));
        assert!(!is_customer_managed(&metadata(KeyManagerType::Aws)));
    }

    #[test]
    fn key_without_arn_is_skipped() {
        let no_arn = KeyMetadata::builder().key_id("k").build().unwrap();
        assert!(key_resource(&no_arn, &[], BTreeMap::new(), "r").is_none());
    }
}
