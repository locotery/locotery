use std::collections::BTreeMap;

use async_trait::async_trait;
use aws_sdk_iam::{types::Role, Client};
use futures::stream::{self, StreamExt, TryStreamExt};
use serde_json::json;

use crate::services::aws::collector::{
    CollectContext, CollectError, CollectResult, Collector, NewResource, GLOBAL_REGION,
};

const TAG_LOOKUP_CONCURRENCY: usize = 5;
const SERVICE_LINKED_PATH_PREFIX: &str = "/aws-service-role/";

pub struct Iam;

/// Service-linked roles are created and owned by AWS, so they are noise in an
/// inventory and can never carry the team's tags.
#[must_use]
pub fn role_resource(r: &Role) -> Option<NewResource> {
    if r.path().starts_with(SERVICE_LINKED_PATH_PREFIX) {
        return None;
    }
    Some(NewResource {
        arn: r.arn().to_string(),
        region: GLOBAL_REGION.to_string(),
        resource_type: "role",
        name: Some(r.role_name().to_string()),
        tags: BTreeMap::new(),
        metadata: json!({
            "path": r.path(),
            "created": r.create_date().to_string(),
            "description": r.description(),
            "max_session_duration_seconds": r.max_session_duration(),
            "permissions_boundary": r.permissions_boundary().and_then(|b| b.permissions_boundary_arn()),
        }),
    })
}

#[async_trait]
impl Collector for Iam {
    fn service(&self) -> &'static str {
        "iam"
    }

    fn is_global(&self) -> bool {
        true
    }

    async fn collect(&self, ctx: &CollectContext<'_>) -> CollectResult {
        let client = Client::new(ctx.config);
        let mut found = Vec::new();

        let mut pages = client.list_roles().into_paginator().send();
        while let Some(page) = pages
            .try_next()
            .await
            .map_err(|e| CollectError::api("iam:ListRoles", &e))?
        {
            found.extend(page.roles().iter().filter_map(role_resource));
        }

        stream::iter(found)
            .map(|mut resource| {
                let client = client.clone();
                async move {
                    let name = resource.name.clone().unwrap_or_default();
                    let out = client
                        .list_role_tags()
                        .role_name(&name)
                        .send()
                        .await
                        .map_err(|e| CollectError::api("iam:ListRoleTags", &e))?;
                    resource.tags = out
                        .tags()
                        .iter()
                        .map(|t| (t.key().to_string(), t.value().to_string()))
                        .collect();
                    Ok::<_, CollectError>(resource)
                }
            })
            .buffer_unordered(TAG_LOOKUP_CONCURRENCY)
            .try_collect()
            .await
    }
}

#[cfg(test)]
mod tests {
    use aws_sdk_iam::primitives::DateTime;

    use super::*;

    fn role(path: &str) -> Role {
        Role::builder()
            .path(path)
            .role_name("app")
            .role_id("AROA")
            .arn(format!("arn:aws:iam::123456789012:role{path}app"))
            .create_date(DateTime::from_secs(0))
            .build()
            .unwrap()
    }

    #[test]
    fn skips_service_linked_roles_only() {
        assert!(role_resource(&role("/aws-service-role/ecs.amazonaws.com/")).is_none());
        let r = role_resource(&role("/")).unwrap();
        assert_eq!(r.arn, "arn:aws:iam::123456789012:role/app");
        assert_eq!(r.region, "global");
    }
}
