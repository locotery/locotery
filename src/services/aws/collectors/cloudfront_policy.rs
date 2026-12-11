use std::collections::BTreeMap;

use async_trait::async_trait;
use aws_sdk_cloudfront::{
    Client,
    types::{CachePolicyType, OriginRequestPolicyType},
};
use serde_json::json;

use crate::services::aws::collector::{
    CollectContext, CollectError, CollectResult, Collector, GLOBAL_REGION, NewResource,
};

pub struct CloudFrontPolicy;

fn policy_resource(
    kind: &'static str,
    id: &str,
    name: Option<&str>,
    account_id: &str,
) -> NewResource {
    NewResource {
        arn: format!("arn:aws:cloudfront::{account_id}:{kind}/{id}"),
        region: GLOBAL_REGION.to_string(),
        resource_type: kind,
        name: name.map(ToString::to_string),
        tags: BTreeMap::new(),
        metadata: json!({ "id": id }),
    }
}

#[must_use]
pub fn cache_policy_resource(id: &str, name: Option<&str>, account_id: &str) -> NewResource {
    policy_resource("cache-policy", id, name, account_id)
}

#[must_use]
pub fn origin_request_policy_resource(
    id: &str,
    name: Option<&str>,
    account_id: &str,
) -> NewResource {
    policy_resource("origin-request-policy", id, name, account_id)
}

#[async_trait]
impl Collector for CloudFrontPolicy {
    fn service(&self) -> &'static str {
        "cloudfront-policy"
    }

    fn is_global(&self) -> bool {
        true
    }

    async fn collect(&self, ctx: &CollectContext<'_>) -> CollectResult {
        let client = Client::new(ctx.config);
        let mut found = Vec::new();

        let mut marker = None;
        loop {
            let out = client
                .list_cache_policies()
                .r#type(CachePolicyType::Custom)
                .set_marker(marker.take())
                .send()
                .await
                .map_err(|e| CollectError::api("cloudfront:ListCachePolicies", &e))?;
            if let Some(list) = out.cache_policy_list() {
                for summary in list.items() {
                    if let Some(policy) = summary.cache_policy() {
                        let name = policy
                            .cache_policy_config()
                            .map(aws_sdk_cloudfront::types::CachePolicyConfig::name);
                        found.push(cache_policy_resource(policy.id(), name, ctx.account_id));
                    }
                }
            }
            match out.cache_policy_list().and_then(|l| l.next_marker()) {
                Some(next) => marker = Some(next.to_string()),
                None => break,
            }
        }

        let mut marker = None;
        loop {
            let out = client
                .list_origin_request_policies()
                .r#type(OriginRequestPolicyType::Custom)
                .set_marker(marker.take())
                .send()
                .await
                .map_err(|e| CollectError::api("cloudfront:ListOriginRequestPolicies", &e))?;
            if let Some(list) = out.origin_request_policy_list() {
                for summary in list.items() {
                    if let Some(policy) = summary.origin_request_policy() {
                        let name = policy
                            .origin_request_policy_config()
                            .map(aws_sdk_cloudfront::types::OriginRequestPolicyConfig::name);
                        found.push(origin_request_policy_resource(
                            policy.id(),
                            name,
                            ctx.account_id,
                        ));
                    }
                }
            }
            match out
                .origin_request_policy_list()
                .and_then(|l| l.next_marker())
            {
                Some(next) => marker = Some(next.to_string()),
                None => break,
            }
        }

        Ok(found)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy_arn_is_global_and_keyed_by_id() {
        let r = cache_policy_resource("abc-123", Some("static"), "123456789012");
        assert_eq!(
            r.arn,
            "arn:aws:cloudfront::123456789012:cache-policy/abc-123"
        );
        assert_eq!(r.region, GLOBAL_REGION);
        assert_eq!(r.name.as_deref(), Some("static"));
    }
}
