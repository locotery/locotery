use async_trait::async_trait;
use std::collections::BTreeMap;

use aws_sdk_acm::{Client, types::CertificateSummary};
use serde_json::json;

use crate::services::aws::collector::{
    CollectContext, CollectError, CollectResult, Collector, NewResource, tags_from,
};

pub struct Acm;

#[must_use]
pub fn certificate_resource(
    c: &CertificateSummary,
    tags: BTreeMap<String, String>,
    region: &str,
) -> Option<NewResource> {
    let arn = c.certificate_arn()?;
    Some(NewResource {
        arn: arn.to_string(),
        region: region.to_string(),
        resource_type: "certificate",
        name: c.domain_name().map(ToString::to_string),
        tags,
        metadata: json!({
            "status": c.status().map(aws_sdk_acm::types::CertificateStatus::as_str),
            "not_after": c.not_after().map(ToString::to_string),
            "in_use": c.in_use(),
            "renewal_eligibility": c
                .renewal_eligibility()
                .map(aws_sdk_acm::types::RenewalEligibility::as_str),
            "key_algorithm": c.key_algorithm().map(aws_sdk_acm::types::KeyAlgorithm::as_str),
            "managed_by": c.managed_by().map(aws_sdk_acm::types::CertificateManagedBy::as_str),
            "subject_alternative_names": c.subject_alternative_name_summaries(),
        }),
    })
}

#[async_trait]
impl Collector for Acm {
    fn service(&self) -> &'static str {
        "acm"
    }

    async fn collect(&self, ctx: &CollectContext<'_>) -> CollectResult {
        let client = Client::new(ctx.config);
        let mut found = Vec::new();

        let mut pages = client.list_certificates().into_paginator().send();
        while let Some(page) = pages
            .try_next()
            .await
            .map_err(|e| CollectError::api("acm:ListCertificates", &e))?
        {
            for certificate in page.certificate_summary_list() {
                let Some(arn) = certificate.certificate_arn() else {
                    continue;
                };
                let tags = client
                    .list_tags_for_certificate()
                    .certificate_arn(arn)
                    .send()
                    .await
                    .map_err(|e| CollectError::api("acm:ListTagsForCertificate", &e))?;
                found.extend(certificate_resource(
                    certificate,
                    tags_from(tags.tags(), |t| (Some(t.key()), t.value())),
                    ctx.region,
                ));
            }
        }

        Ok(found)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_a_certificate_by_its_domain() {
        let summary = CertificateSummary::builder()
            .certificate_arn("arn:aws:acm:eu-central-1:123456789012:certificate/abc")
            .domain_name("app.example.com")
            .status(aws_sdk_acm::types::CertificateStatus::Issued)
            .in_use(true)
            .build();
        let r = certificate_resource(&summary, BTreeMap::new(), "eu-central-1").unwrap();
        assert_eq!(r.name.as_deref(), Some("app.example.com"));
        assert_eq!(r.metadata["status"], "ISSUED");
        assert_eq!(r.metadata["in_use"], true);
    }
}
