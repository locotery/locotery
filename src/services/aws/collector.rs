use std::{collections::BTreeMap, fmt};

use async_trait::async_trait;
use aws_config::SdkConfig;
use serde_json::Value;

pub const GLOBAL_REGION: &str = "global";

/// One resource as a collector saw it. The account, stack and scope come from
/// the sync, not from the collector.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewResource {
    pub arn: String,
    pub region: String,
    pub resource_type: &'static str,
    pub name: Option<String>,
    pub tags: BTreeMap<String, String>,
    pub metadata: Value,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CollectError(pub String);

impl CollectError {
    pub fn api(operation: &str, err: &(impl std::error::Error + 'static)) -> Self {
        Self(format!(
            "{operation}: {}",
            aws_sdk_sts::error::DisplayErrorContext(err)
        ))
    }
}

impl fmt::Display for CollectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for CollectError {}

pub type CollectResult = Result<Vec<NewResource>, CollectError>;

pub struct CollectContext<'a> {
    pub config: &'a SdkConfig,
    pub account_id: &'a str,
    /// The region being scanned; [`GLOBAL_REGION`] for global services.
    pub region: &'a str,
}

/// Lists every resource of one AWS service in one account and region, with
/// free `Describe*`/`List*` calls only.
#[async_trait]
pub trait Collector: Send + Sync {
    fn service(&self) -> &'static str;

    /// Global services are listed once per account, not once per region.
    fn is_global(&self) -> bool {
        false
    }

    async fn collect(&self, ctx: &CollectContext<'_>) -> CollectResult;
}

/// The `Name` tag, which is how people name most AWS resources.
#[must_use]
pub fn name_from_tags(tags: &BTreeMap<String, String>) -> Option<String> {
    tags.get("Name").filter(|n| !n.is_empty()).cloned()
}

#[must_use]
pub fn arn(service: &str, region: &str, account_id: &str, resource: &str) -> String {
    format!("arn:aws:{service}:{region}:{account_id}:{resource}")
}

pub fn tags_from<'a, T: 'a>(
    items: impl IntoIterator<Item = &'a T>,
    key_value: impl Fn(&'a T) -> (Option<&'a str>, Option<&'a str>),
) -> BTreeMap<String, String> {
    items
        .into_iter()
        .filter_map(|item| match key_value(item) {
            (Some(k), v) => Some((k.to_string(), v.unwrap_or_default().to_string())),
            _ => None,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn name_tag_wins_only_when_non_empty() {
        let mut tags = BTreeMap::new();
        assert_eq!(name_from_tags(&tags), None);
        tags.insert("Name".to_string(), String::new());
        assert_eq!(name_from_tags(&tags), None);
        tags.insert("Name".to_string(), "web".to_string());
        assert_eq!(name_from_tags(&tags), Some("web".to_string()));
    }

    #[test]
    fn builds_arns() {
        assert_eq!(
            arn("ec2", "eu-central-1", "123456789012", "instance/i-1"),
            "arn:aws:ec2:eu-central-1:123456789012:instance/i-1"
        );
    }
}
