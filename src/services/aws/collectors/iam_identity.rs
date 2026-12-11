use async_trait::async_trait;
use aws_sdk_iam::{
    Client,
    types::{InstanceProfile, Policy, PolicyScopeType, User},
};
use serde_json::json;

use crate::services::aws::collector::{
    CollectContext, CollectError, CollectResult, Collector, GLOBAL_REGION, NewResource,
    name_from_tags, tags_from,
};

pub struct IamIdentity;

#[must_use]
pub fn user_resource(
    user: &User,
    access_keys: &[aws_sdk_iam::types::AccessKeyMetadata],
    inline_policies: &[String],
    attached_policy_arns: &[String],
    tags: std::collections::BTreeMap<String, String>,
) -> Option<NewResource> {
    let arn = user.arn();
    Some(NewResource {
        arn: arn.to_string(),
        region: GLOBAL_REGION.to_string(),
        resource_type: "user",
        name: Some(user.user_name().to_string()).or_else(|| name_from_tags(&tags)),
        tags,
        metadata: json!({
            "user_id": user.user_id(),
            "path": user.path(),
            "created_at": user.create_date().to_string(),
            "password_last_used": user.password_last_used().map(ToString::to_string),
            "access_keys": access_keys.iter().map(|k| json!({
                "access_key_id": k.access_key_id(),
                "status": k.status().map(aws_sdk_iam::types::StatusType::as_str),
                "created_at": k.create_date().map(ToString::to_string),
            })).collect::<Vec<_>>(),
            "inline_policies": inline_policies,
            "attached_policy_arns": attached_policy_arns,
        }),
    })
}

#[must_use]
pub fn managed_policy_resource(p: &Policy) -> Option<NewResource> {
    let arn = p.arn()?;
    Some(NewResource {
        arn: arn.to_string(),
        region: GLOBAL_REGION.to_string(),
        resource_type: "managed-policy",
        name: p.policy_name().map(ToString::to_string),
        tags: std::collections::BTreeMap::new(),
        metadata: json!({
            "attachment_count": p.attachment_count(),
            "default_version_id": p.default_version_id(),
            "is_attachable": p.is_attachable(),
            "description": p.description(),
            "created_at": p.create_date().map(ToString::to_string),
            "updated_at": p.update_date().map(ToString::to_string),
        }),
    })
}

#[must_use]
pub fn instance_profile_resource(p: &InstanceProfile) -> Option<NewResource> {
    let tags = tags_from(p.tags(), |t| (Some(t.key()), Some(t.value())));
    Some(NewResource {
        arn: p.arn().to_string(),
        region: GLOBAL_REGION.to_string(),
        resource_type: "instance-profile",
        name: Some(p.instance_profile_name().to_string()).or_else(|| name_from_tags(&tags)),
        tags,
        metadata: json!({
            "path": p.path(),
            "roles": p.roles().iter().map(aws_sdk_iam::types::Role::role_name).collect::<Vec<_>>(),
        }),
    })
}

#[async_trait]
impl Collector for IamIdentity {
    fn service(&self) -> &'static str {
        "iam-identity"
    }

    fn is_global(&self) -> bool {
        true
    }

    async fn collect(&self, ctx: &CollectContext<'_>) -> CollectResult {
        let client = Client::new(ctx.config);
        let mut found = Vec::new();

        let mut pages = client.list_users().into_paginator().send();
        while let Some(page) = pages
            .try_next()
            .await
            .map_err(|e| CollectError::api("iam:ListUsers", &e))?
        {
            for user in page.users() {
                let name = user.user_name();
                let keys = client
                    .list_access_keys()
                    .user_name(name)
                    .send()
                    .await
                    .map_err(|e| CollectError::api("iam:ListAccessKeys", &e))?;
                let inline = client
                    .list_user_policies()
                    .user_name(name)
                    .send()
                    .await
                    .map_err(|e| CollectError::api("iam:ListUserPolicies", &e))?;
                let attached = client
                    .list_attached_user_policies()
                    .user_name(name)
                    .send()
                    .await
                    .map_err(|e| CollectError::api("iam:ListAttachedUserPolicies", &e))?;
                let tags = client
                    .list_user_tags()
                    .user_name(name)
                    .send()
                    .await
                    .map_err(|e| CollectError::api("iam:ListUserTags", &e))?;

                let attached_arns: Vec<String> = attached
                    .attached_policies()
                    .iter()
                    .filter_map(|p| p.policy_arn().map(ToString::to_string))
                    .collect();
                found.extend(user_resource(
                    user,
                    keys.access_key_metadata(),
                    inline.policy_names(),
                    &attached_arns,
                    tags_from(tags.tags(), |t| (Some(t.key()), Some(t.value()))),
                ));
            }
        }

        let mut pages = client
            .list_policies()
            .scope(PolicyScopeType::Local)
            .into_paginator()
            .send();
        while let Some(page) = pages
            .try_next()
            .await
            .map_err(|e| CollectError::api("iam:ListPolicies", &e))?
        {
            found.extend(page.policies().iter().filter_map(managed_policy_resource));
        }

        let mut pages = client.list_instance_profiles().into_paginator().send();
        while let Some(page) = pages
            .try_next()
            .await
            .map_err(|e| CollectError::api("iam:ListInstanceProfiles", &e))?
        {
            found.extend(
                page.instance_profiles()
                    .iter()
                    .filter_map(instance_profile_resource),
            );
        }

        let providers = client
            .list_open_id_connect_providers()
            .send()
            .await
            .map_err(|e| CollectError::api("iam:ListOpenIDConnectProviders", &e))?;
        for provider in providers.open_id_connect_provider_list() {
            let Some(arn) = provider.arn() else { continue };
            let detail = client
                .get_open_id_connect_provider()
                .open_id_connect_provider_arn(arn)
                .send()
                .await
                .map_err(|e| CollectError::api("iam:GetOpenIDConnectProvider", &e))?;
            found.push(NewResource {
                arn: arn.to_string(),
                region: GLOBAL_REGION.to_string(),
                resource_type: "oidc-provider",
                name: detail.url().map(ToString::to_string),
                tags: tags_from(detail.tags(), |t| (Some(t.key()), Some(t.value()))),
                metadata: json!({
                    "url": detail.url(),
                    "client_ids": detail.client_id_list(),
                    "thumbprints": detail.thumbprint_list(),
                }),
            });
        }

        Ok(found)
    }
}
