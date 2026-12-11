use std::collections::BTreeMap;

use async_trait::async_trait;
use aws_sdk_wafv2::{
    Client,
    config::Region,
    types::{IpSetSummary, Scope, Tag, WebAclSummary},
};
use serde_json::json;

use crate::services::aws::collector::{
    CollectContext, CollectError, CollectResult, Collector, NewResource, name_from_tags, tags_from,
};

const CLOUDFRONT_SCOPE_REGION: &str = "us-east-1";

pub struct WafRegional;
pub struct WafCloudFront;

fn tag_map(tags: &[Tag]) -> BTreeMap<String, String> {
    tags_from(tags, |t| (Some(t.key()), Some(t.value())))
}

const fn scope_name(scope: &Scope) -> &'static str {
    match scope {
        Scope::Cloudfront => "CLOUDFRONT",
        _ => "REGIONAL",
    }
}

#[must_use]
pub fn web_acl_resource(
    acl: &WebAclSummary,
    scope: &Scope,
    tags: BTreeMap<String, String>,
    region: &str,
) -> Option<NewResource> {
    let arn = acl.arn()?;
    Some(NewResource {
        arn: arn.to_string(),
        region: region.to_string(),
        resource_type: "web-acl",
        name: acl
            .name()
            .map(ToString::to_string)
            .or_else(|| name_from_tags(&tags)),
        tags,
        metadata: json!({
            "scope": scope_name(scope),
            "id": acl.id(),
            "description": acl.description(),
        }),
    })
}

#[must_use]
pub fn ip_set_resource(
    set: &IpSetSummary,
    scope: &Scope,
    tags: BTreeMap<String, String>,
    region: &str,
) -> Option<NewResource> {
    let arn = set.arn()?;
    Some(NewResource {
        arn: arn.to_string(),
        region: region.to_string(),
        resource_type: "ip-set",
        name: set
            .name()
            .map(ToString::to_string)
            .or_else(|| name_from_tags(&tags)),
        tags,
        metadata: json!({
            "scope": scope_name(scope),
            "id": set.id(),
            "description": set.description(),
        }),
    })
}

async fn list_resources(
    client: &Client,
    scope: &Scope,
    region: &str,
) -> Result<Vec<NewResource>, CollectError> {
    let mut found = Vec::new();

    let mut marker = None;
    loop {
        let page = client
            .list_web_acls()
            .scope(scope.clone())
            .set_next_marker(marker.take())
            .send()
            .await
            .map_err(|e| CollectError::api("wafv2:ListWebACLs", &e))?;
        for acl in page.web_acls() {
            let tags = resource_tags(client, acl.arn()).await?;
            found.extend(web_acl_resource(acl, scope, tags, region));
        }
        match page.next_marker() {
            Some(next) => marker = Some(next.to_string()),
            None => break,
        }
    }

    let mut marker = None;
    loop {
        let page = client
            .list_ip_sets()
            .scope(scope.clone())
            .set_next_marker(marker.take())
            .send()
            .await
            .map_err(|e| CollectError::api("wafv2:ListIPSets", &e))?;
        for set in page.ip_sets() {
            let tags = resource_tags(client, set.arn()).await?;
            found.extend(ip_set_resource(set, scope, tags, region));
        }
        match page.next_marker() {
            Some(next) => marker = Some(next.to_string()),
            None => break,
        }
    }

    Ok(found)
}

async fn resource_tags(
    client: &Client,
    arn: Option<&str>,
) -> Result<BTreeMap<String, String>, CollectError> {
    let Some(arn) = arn else {
        return Ok(BTreeMap::new());
    };
    let out = client
        .list_tags_for_resource()
        .resource_arn(arn)
        .send()
        .await
        .map_err(|e| CollectError::api("wafv2:ListTagsForResource", &e))?;
    Ok(out
        .tag_info_for_resource()
        .map_or_default(|info| tag_map(info.tag_list())))
}

#[async_trait]
impl Collector for WafRegional {
    fn service(&self) -> &'static str {
        "wafv2"
    }

    async fn collect(&self, ctx: &CollectContext<'_>) -> CollectResult {
        let client = Client::new(ctx.config);
        list_resources(&client, &Scope::Regional, ctx.region).await
    }
}

#[async_trait]
impl Collector for WafCloudFront {
    fn service(&self) -> &'static str {
        "wafv2-cloudfront"
    }

    fn is_global(&self) -> bool {
        true
    }

    async fn collect(&self, ctx: &CollectContext<'_>) -> CollectResult {
        let config = aws_sdk_wafv2::config::Builder::from(ctx.config)
            .region(Region::new(CLOUDFRONT_SCOPE_REGION))
            .build();
        let client = Client::from_conf(config);
        list_resources(&client, &Scope::Cloudfront, CLOUDFRONT_SCOPE_REGION).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_a_regional_web_acl_by_name() {
        let acl = WebAclSummary::builder()
            .name("app")
            .id("abc")
            .arn("arn:aws:wafv2:eu-central-1:123456789012:regional/webacl/app/abc")
            .build();
        let r = web_acl_resource(&acl, &Scope::Regional, BTreeMap::new(), "eu-central-1").unwrap();
        assert_eq!(r.name.as_deref(), Some("app"));
        assert_eq!(r.metadata["scope"], "REGIONAL");
    }

    #[test]
    fn cloudfront_scope_is_labelled_as_such() {
        let set = IpSetSummary::builder()
            .name("blocked")
            .arn("arn:aws:wafv2:us-east-1:123456789012:global/ipset/blocked/x")
            .build();
        let r = ip_set_resource(
            &set,
            &Scope::Cloudfront,
            BTreeMap::new(),
            CLOUDFRONT_SCOPE_REGION,
        )
        .unwrap();
        assert_eq!(r.metadata["scope"], "CLOUDFRONT");
    }
}
