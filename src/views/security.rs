use std::collections::HashMap;

use serde::Serialize;

use super::inventory::utc;
use crate::{
    models::{
        findings::{Counts, Row},
        rule_findings, scan_runs,
    },
    services::security::rules::store::Gap,
};

const SUMMARY_CHARS: usize = 240;

fn shorten(text: &str) -> String {
    if text.chars().count() <= SUMMARY_CHARS {
        return text.to_string();
    }
    let cut: String = text.chars().take(SUMMARY_CHARS).collect();
    format!("{}…", cut.trim_end())
}

#[derive(Debug, Serialize)]
pub struct FindingRowView {
    pub cve_id: String,
    pub nvd_url: String,
    pub summary: String,
    pub severity: String,
    pub cvss: Option<String>,
    pub known_exploited: bool,
    pub kev_due_date: Option<String>,
    pub ransomware: bool,
    pub resource_id: i64,
    pub resource_name: String,
    pub stack: String,
    pub stack_color: String,
    pub component: String,
    pub source: String,
    pub basis: String,
    pub first_seen: String,
    pub resolved_at: Option<String>,
}

impl FindingRowView {
    #[must_use]
    pub fn new(row: &Row, colors: &HashMap<String, String>) -> Self {
        let cve = row.cve.as_ref();
        Self {
            cve_id: row.finding.cve_id.clone(),
            nvd_url: format!("https://nvd.nist.gov/vuln/detail/{}", row.finding.cve_id),
            summary: cve.map_or_default(|c| shorten(&c.description)),
            severity: row.severity().to_string(),
            cvss: cve
                .and_then(|c| c.cvss_score)
                .map(|score| format!("{score:.1}")),
            known_exploited: row.known_exploited(),
            kev_due_date: cve.and_then(|c| c.kev_due_date.clone()),
            ransomware: cve.is_some_and(|c| c.kev_ransomware),
            resource_id: row.resource.id,
            resource_name: row.resource.name.clone().unwrap_or_else(|| {
                row.resource
                    .arn
                    .rsplit(['/', ':'])
                    .next()
                    .unwrap_or(&row.resource.arn)
                    .to_string()
            }),
            stack: row.resource.stack.clone(),
            stack_color: colors
                .get(&row.resource.stack)
                .cloned()
                .unwrap_or_else(|| "#6b7280".to_string()),
            component: format!("{} {}", row.finding.product, row.finding.version),
            source: row.finding.source.clone(),
            basis: row.finding.basis.clone(),
            first_seen: utc(row.finding.first_seen_at),
            resolved_at: row.finding.resolved_at.map(utc),
        }
    }
}

#[derive(Debug, Serialize)]
pub struct RuleRowView {
    pub rule_id: String,
    pub title: String,
    pub severity: String,
    pub detail: String,
    pub evidence: String,
    pub resource_id: i64,
    pub resource_name: String,
    pub resource_type: String,
    pub stack: String,
    pub stack_color: String,
    pub first_seen: String,
    pub resolved_at: Option<String>,
}

impl RuleRowView {
    #[must_use]
    pub fn new(row: &rule_findings::Row, colors: &HashMap<String, String>) -> Self {
        let resource = &row.resource;
        Self {
            rule_id: row.finding.rule_id.clone(),
            title: row.finding.title.clone(),
            severity: row.finding.severity.clone(),
            detail: row.finding.detail.clone(),
            evidence: serde_json::to_string_pretty(&row.finding.evidence).unwrap_or_default(),
            resource_id: resource.id,
            resource_name: resource.name.clone().unwrap_or_else(|| {
                resource
                    .arn
                    .rsplit(['/', ':'])
                    .next()
                    .unwrap_or(&resource.arn)
                    .to_string()
            }),
            resource_type: format!("{} / {}", resource.service, resource.resource_type),
            stack: resource.stack.clone(),
            stack_color: colors
                .get(&resource.stack)
                .cloned()
                .unwrap_or_else(|| "#6b7280".to_string()),
            first_seen: utc(row.finding.first_seen_at),
            resolved_at: row.finding.resolved_at.map(utc),
        }
    }
}

/// A check that cannot see some resources, and what would let it.
#[derive(Debug, Serialize)]
pub struct GapView {
    pub title: &'static str,
    pub permission: &'static str,
    pub resources: usize,
}

impl From<&Gap> for GapView {
    fn from(gap: &Gap) -> Self {
        Self {
            title: gap.title,
            permission: gap.permission,
            resources: gap.resources,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct RuleCountsView {
    pub total: usize,
    pub critical: usize,
    pub high: usize,
    pub medium: usize,
    pub low: usize,
}

impl From<&rule_findings::Counts> for RuleCountsView {
    fn from(counts: &rule_findings::Counts) -> Self {
        Self {
            total: counts.total,
            critical: counts.critical,
            high: counts.high,
            medium: counts.medium,
            low: counts.low,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct ScanRunView {
    pub id: i64,
    pub status: String,
    pub active: bool,
    pub trigger: String,
    pub started: String,
    pub finished: Option<String>,
    pub components: i64,
    pub refreshed: i64,
    pub opened: i64,
    pub reopened: i64,
    pub resolved: i64,
    pub errors: Vec<String>,
}

impl From<&scan_runs::Model> for ScanRunView {
    fn from(run: &scan_runs::Model) -> Self {
        Self {
            id: run.id,
            status: run.status.clone(),
            active: run.is_active(),
            trigger: run.trigger.clone(),
            started: utc(run.started_at),
            finished: run.finished_at.map(utc),
            components: run.components,
            refreshed: run.components_refreshed,
            opened: run.opened,
            reopened: run.reopened,
            resolved: run.resolved,
            errors: run.error_messages(),
        }
    }
}

#[derive(Debug, Serialize)]
pub struct CountsView {
    pub total: usize,
    pub known_exploited: usize,
    pub critical: usize,
    pub high: usize,
    pub medium: usize,
    pub low: usize,
    pub unknown: usize,
}

impl From<&Counts> for CountsView {
    fn from(counts: &Counts) -> Self {
        Self {
            total: counts.total,
            known_exploited: counts.known_exploited,
            critical: counts.critical,
            high: counts.high,
            medium: counts.medium,
            low: counts.low,
            unknown: counts.unknown,
        }
    }
}
