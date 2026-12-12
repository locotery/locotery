//! Posture checks over the stored inventory. Each rule is a pure function of
//! one resource's metadata, so it can be tested without a database or AWS.

pub mod encryption;
pub mod exposure;
pub mod store;
pub mod updates;

use chrono::{DateTime, Utc};
use serde_json::Value;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }

    /// One step more severe, for what is overdue.
    #[must_use]
    pub const fn raised(self) -> Self {
        match self {
            Self::Low => Self::Medium,
            Self::Medium => Self::High,
            Self::High | Self::Critical => Self::Critical,
        }
    }
}

/// What a rule gets to look at: one stored resource.
#[derive(Debug, Clone, Copy)]
pub struct Subject<'a> {
    pub service: &'a str,
    pub resource_type: &'a str,
    pub metadata: &'a Value,
    pub now: DateTime<Utc>,
}

impl Subject<'_> {
    pub(crate) fn is(&self, service: &str, resource_types: &[&str]) -> bool {
        self.service == service && resource_types.contains(&self.resource_type)
    }
}

/// A rule matched: how bad it is, a sentence for people, and the raw facts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hit {
    pub severity: Severity,
    pub detail: String,
    pub evidence: Value,
}

/// When a rule cannot judge a resource because the facts it needs were never
/// collected, for instance because the inventory role may not read them.
pub struct Blind {
    pub when: fn(&Subject<'_>) -> bool,
    /// What to grant so the rule can see.
    pub permission: &'static str,
}

pub struct Rule {
    pub id: &'static str,
    pub title: &'static str,
    /// The service whose resources the rule reads. Findings of a rule are only
    /// resolved when that service's resources were loaded.
    pub service: &'static str,
    pub check: fn(&Subject<'_>) -> Option<Hit>,
    /// Unknown is not the same as fine: a rule that is blind to a resource
    /// leaves that resource's findings as they were.
    pub blind: Option<Blind>,
}

pub const ALL: &[Rule] = &[
    exposure::SECURITY_GROUP_OPEN,
    exposure::RDS_PUBLIC,
    exposure::S3_PUBLIC_ACCESS_NOT_BLOCKED,
    encryption::RDS_UNENCRYPTED,
    encryption::EBS_UNENCRYPTED,
    encryption::ELASTICACHE_UNENCRYPTED,
    updates::RDS_PENDING_MAINTENANCE,
    updates::ELASTICACHE_PENDING_UPDATE,
];

/// The distinct services the rules read.
#[must_use]
pub fn services() -> Vec<&'static str> {
    let mut services: Vec<&'static str> = ALL.iter().map(|rule| rule.service).collect();
    services.sort_unstable();
    services.dedup();
    services
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rule_ids_are_unique_and_severity_orders_and_raises() {
        let mut ids: Vec<&str> = ALL.iter().map(|r| r.id).collect();
        ids.sort_unstable();
        let total = ids.len();
        ids.dedup();
        assert_eq!(ids.len(), total, "two rules share an id");

        assert!(Severity::Critical > Severity::High && Severity::Low < Severity::Medium);
        assert_eq!(Severity::Medium.raised(), Severity::High);
        assert_eq!(Severity::Critical.raised(), Severity::Critical);
        assert_eq!(services(), vec!["ec2", "elasticache", "rds", "s3"]);
    }
}
