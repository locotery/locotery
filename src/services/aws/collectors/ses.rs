use async_trait::async_trait;
use aws_sdk_sesv2::{Client, types::IdentityInfo};
use serde_json::json;

use crate::services::aws::collector::{
    CollectContext, CollectError, CollectResult, Collector, NewResource, arn,
};

pub struct Ses;

#[must_use]
pub fn identity_resource(
    info: &IdentityInfo,
    account_id: &str,
    region: &str,
) -> Option<NewResource> {
    let name = info.identity_name()?;
    Some(NewResource {
        arn: arn("ses", region, account_id, &format!("identity/{name}")),
        region: region.to_string(),
        resource_type: "email-identity",
        name: Some(name.to_string()),
        tags: std::collections::BTreeMap::new(),
        metadata: json!({
            "identity_type": info.identity_type().map(aws_sdk_sesv2::types::IdentityType::as_str),
            "sending_enabled": info.sending_enabled(),
            "verification_status": info
                .verification_status()
                .map(aws_sdk_sesv2::types::VerificationStatus::as_str),
        }),
    })
}

#[async_trait]
impl Collector for Ses {
    fn service(&self) -> &'static str {
        "ses"
    }

    async fn collect(&self, ctx: &CollectContext<'_>) -> CollectResult {
        let client = Client::new(ctx.config);
        let mut found = Vec::new();

        let mut pages = client.list_email_identities().into_paginator().send();
        while let Some(page) = pages
            .try_next()
            .await
            .map_err(|e| CollectError::api("ses:ListEmailIdentities", &e))?
        {
            found.extend(
                page.email_identities()
                    .iter()
                    .filter_map(|info| identity_resource(info, ctx.account_id, ctx.region)),
            );
        }

        Ok(found)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_an_identity_from_the_listing() {
        let info = IdentityInfo::builder()
            .identity_name("example.com")
            .identity_type(aws_sdk_sesv2::types::IdentityType::Domain)
            .sending_enabled(true)
            .build();
        let r = identity_resource(&info, "123456789012", "eu-central-1").unwrap();
        assert_eq!(
            r.arn,
            "arn:aws:ses:eu-central-1:123456789012:identity/example.com"
        );
        assert_eq!(r.metadata["identity_type"], "DOMAIN");
    }
}
