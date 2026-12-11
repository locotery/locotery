use std::collections::BTreeMap;

use async_trait::async_trait;
use aws_sdk_ecr::{Client, error::ProvideErrorMetadata, types::Repository};
use futures::stream::{self, StreamExt, TryStreamExt};
use serde_json::json;

use crate::services::aws::collector::{
    CollectContext, CollectError, CollectResult, Collector, NewResource, name_from_tags, tags_from,
};

const DETAIL_CONCURRENCY: usize = 8;
const NO_LIFECYCLE_POLICY: &str = "LifecyclePolicyNotFoundException";
const NO_REPOSITORY_POLICY: &str = "RepositoryPolicyNotFoundException";

pub struct Ecr;

pub struct RepositoryDetails {
    pub tags: BTreeMap<String, String>,
    pub lifecycle_policy: bool,
    pub repository_policy: bool,
}

#[must_use]
pub fn repository_resource(
    repository: &Repository,
    details: RepositoryDetails,
    region: &str,
) -> Option<NewResource> {
    let arn = repository.repository_arn()?;
    let encryption = repository.encryption_configuration();
    let name = repository
        .repository_name()
        .map(ToString::to_string)
        .or_else(|| name_from_tags(&details.tags));
    Some(NewResource {
        arn: arn.to_string(),
        region: region.to_string(),
        resource_type: "repository",
        name,
        tags: details.tags,
        metadata: json!({
            "repository_uri": repository.repository_uri(),
            "image_tag_mutability": repository
                .image_tag_mutability()
                .map(aws_sdk_ecr::types::ImageTagMutability::as_str),
            "scan_on_push": repository
                .image_scanning_configuration()
                .map(aws_sdk_ecr::types::ImageScanningConfiguration::scan_on_push),
            "encryption_type": encryption
                .map(|e| e.encryption_type().as_str()),
            "kms_key": encryption.and_then(aws_sdk_ecr::types::EncryptionConfiguration::kms_key),
            "lifecycle_policy": details.lifecycle_policy,
            "repository_policy": details.repository_policy,
            "created_at": repository.created_at().map(ToString::to_string),
        }),
    })
}

async fn repository_details(
    client: &Client,
    repository: &Repository,
) -> Result<RepositoryDetails, CollectError> {
    let name = repository.repository_name().unwrap_or_default();
    let arn = repository.repository_arn().unwrap_or_default();

    let tags = client
        .list_tags_for_resource()
        .resource_arn(arn)
        .send()
        .await
        .map_err(|e| CollectError::api("ecr:ListTagsForResource", &e))?;

    let lifecycle_policy = match client
        .get_lifecycle_policy()
        .repository_name(name)
        .send()
        .await
    {
        Ok(_) => true,
        Err(e) if e.code() == Some(NO_LIFECYCLE_POLICY) => false,
        Err(e) => return Err(CollectError::api("ecr:GetLifecyclePolicy", &e)),
    };
    let repository_policy = match client
        .get_repository_policy()
        .repository_name(name)
        .send()
        .await
    {
        Ok(_) => true,
        Err(e) if e.code() == Some(NO_REPOSITORY_POLICY) => false,
        Err(e) => return Err(CollectError::api("ecr:GetRepositoryPolicy", &e)),
    };

    Ok(RepositoryDetails {
        tags: tags_from(tags.tags(), |t| (Some(t.key()), Some(t.value()))),
        lifecycle_policy,
        repository_policy,
    })
}

#[async_trait]
impl Collector for Ecr {
    fn service(&self) -> &'static str {
        "ecr"
    }

    async fn collect(&self, ctx: &CollectContext<'_>) -> CollectResult {
        let client = Client::new(ctx.config);

        let mut repositories = Vec::new();
        let mut pages = client.describe_repositories().into_paginator().send();
        while let Some(page) = pages
            .try_next()
            .await
            .map_err(|e| CollectError::api("ecr:DescribeRepositories", &e))?
        {
            repositories.extend(page.repositories().iter().cloned());
        }

        let described: Vec<Option<NewResource>> = stream::iter(repositories)
            .map(|repository| {
                let client = &client;
                async move {
                    let details = repository_details(client, &repository).await?;
                    Ok::<_, CollectError>(repository_resource(&repository, details, ctx.region))
                }
            })
            .buffer_unordered(DETAIL_CONCURRENCY)
            .try_collect()
            .await?;
        Ok(described.into_iter().flatten().collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_a_repository_with_its_policy_state() {
        let repository = Repository::builder()
            .repository_name("app")
            .repository_arn("arn:aws:ecr:eu-central-1:123456789012:repository/app")
            .repository_uri("123456789012.dkr.ecr.eu-central-1.amazonaws.com/app")
            .image_tag_mutability(aws_sdk_ecr::types::ImageTagMutability::Immutable)
            .build();
        let details = RepositoryDetails {
            tags: BTreeMap::new(),
            lifecycle_policy: true,
            repository_policy: false,
        };
        let r = repository_resource(&repository, details, "eu-central-1").unwrap();
        assert_eq!(r.name.as_deref(), Some("app"));
        assert_eq!(r.metadata["image_tag_mutability"], "IMMUTABLE");
        assert_eq!(r.metadata["lifecycle_policy"], true);
        assert_eq!(r.metadata["repository_policy"], false);
    }

    #[test]
    fn repository_without_arn_is_skipped() {
        let details = RepositoryDetails {
            tags: BTreeMap::new(),
            lifecycle_policy: false,
            repository_policy: false,
        };
        assert!(repository_resource(&Repository::builder().build(), details, "r").is_none());
    }
}
