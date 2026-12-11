use std::collections::BTreeMap;

use async_trait::async_trait;
use aws_sdk_guardduty::Client;
use serde_json::json;

use crate::services::aws::collector::{
    CollectContext, CollectError, CollectResult, Collector, NewResource, name_from_tags,
};

pub struct GuardDuty;

fn tag_map(tags: Option<&std::collections::HashMap<String, String>>) -> BTreeMap<String, String> {
    tags.map_or_default(|t| t.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
}

#[must_use]
pub fn malware_plan_resource(
    arn: &str,
    bucket: Option<&str>,
    role: &str,
    status: Option<&str>,
    tags: BTreeMap<String, String>,
    region: &str,
) -> NewResource {
    NewResource {
        arn: arn.to_string(),
        region: region.to_string(),
        resource_type: "malware-protection-plan",
        name: bucket
            .map(ToString::to_string)
            .or_else(|| name_from_tags(&tags)),
        tags,
        metadata: json!({
            "protected_bucket": bucket,
            "role_arn": role,
            "status": status,
        }),
    }
}

#[async_trait]
impl Collector for GuardDuty {
    fn service(&self) -> &'static str {
        "guardduty"
    }

    async fn collect(&self, ctx: &CollectContext<'_>) -> CollectResult {
        let client = Client::new(ctx.config);
        let mut found = Vec::new();

        let mut next = None;
        loop {
            let page = client
                .list_malware_protection_plans()
                .set_next_token(next.take())
                .send()
                .await
                .map_err(|e| CollectError::api("guardduty:ListMalwareProtectionPlans", &e))?;
            for summary in page.malware_protection_plans() {
                let Some(id) = summary.malware_protection_plan_id() else {
                    continue;
                };
                let plan = client
                    .get_malware_protection_plan()
                    .malware_protection_plan_id(id)
                    .send()
                    .await
                    .map_err(|e| CollectError::api("guardduty:GetMalwareProtectionPlan", &e))?;
                let Some(arn) = plan.arn() else { continue };
                let bucket = plan
                    .protected_resource()
                    .and_then(|r| r.s3_bucket())
                    .and_then(|b| b.bucket_name());
                found.push(malware_plan_resource(
                    arn,
                    bucket,
                    plan.role().unwrap_or_default(),
                    plan.status()
                        .map(aws_sdk_guardduty::types::MalwareProtectionPlanStatus::as_str),
                    tag_map(plan.tags()),
                    ctx.region,
                ));
            }
            match page.next_token() {
                Some(token) => next = Some(token.to_string()),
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
    fn names_a_malware_plan_after_its_protected_bucket() {
        let r = malware_plan_resource(
            "arn:aws:guardduty:eu-central-1:123456789012:malware-protection-plan/abc",
            Some("app-storage"),
            "arn:aws:iam::123456789012:role/gd",
            Some("ACTIVE"),
            BTreeMap::new(),
            "eu-central-1",
        );
        assert_eq!(r.name.as_deref(), Some("app-storage"));
        assert_eq!(r.metadata["status"], "ACTIVE");
    }
}
