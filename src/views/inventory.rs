use std::collections::HashMap;

use serde::Serialize;

use crate::{
    extractors::StackFilter,
    models::{
        accounts,
        resource_snapshots::{ChangeEntry, FieldChange},
        resources::{self, Model, missing_required_tags},
        sync_runs,
    },
    settings::Settings,
};

#[must_use]
pub fn utc(at: chrono::DateTime<chrono::FixedOffset>) -> String {
    at.to_utc().format("%Y-%m-%d %H:%M UTC").to_string()
}

fn display_name(resource: &Model) -> String {
    resource.name.clone().unwrap_or_else(|| {
        resource
            .arn
            .rsplit(['/', ':'])
            .next()
            .unwrap_or(&resource.arn)
            .to_string()
    })
}

#[derive(Debug, Serialize)]
pub struct ResourceRowView {
    pub id: i64,
    pub name: String,
    pub arn: String,
    pub stack: String,
    pub stack_color: String,
    pub service: String,
    pub resource_type: String,
    pub region: String,
    pub missing_tags: Vec<String>,
    pub deleted: bool,
    pub last_seen: String,
}

impl ResourceRowView {
    #[must_use]
    pub fn new(resource: &Model, settings: &Settings, colors: &HashMap<String, String>) -> Self {
        Self {
            id: resource.id,
            name: display_name(resource),
            arn: resource.arn.clone(),
            stack: resource.stack.clone(),
            stack_color: colors
                .get(&resource.stack)
                .cloned()
                .unwrap_or_else(|| "#6b7280".to_string()),
            service: resource.service.clone(),
            resource_type: resource.resource_type.clone(),
            region: resource.region.clone(),
            missing_tags: missing_required_tags(&resource.tags, &settings.aws.required_tags)
                .into_iter()
                .map(ToString::to_string)
                .collect(),
            deleted: resource.deleted_at.is_some(),
            last_seen: utc(resource.last_seen_at),
        }
    }
}

#[derive(Debug, Serialize)]
pub struct ChangeView {
    pub kind: String,
    pub at: String,
    pub changes: Vec<FieldChange>,
}

impl From<&ChangeEntry> for ChangeView {
    fn from(entry: &ChangeEntry) -> Self {
        Self {
            kind: entry.snapshot.change_kind.clone(),
            at: utc(entry.snapshot.captured_at),
            changes: entry.changes.clone(),
        }
    }
}

#[derive(Debug, Serialize)]
pub struct TagView {
    pub key: String,
    pub value: String,
}

#[derive(Debug, Serialize)]
pub struct MissingTagView {
    pub tag: String,
    pub count: usize,
}

#[derive(Debug, Serialize)]
pub struct ResourceDetailView {
    pub row: ResourceRowView,
    pub account_id: String,
    pub first_seen: String,
    pub deleted_at: Option<String>,
    pub tags: Vec<TagView>,
    pub metadata: String,
    pub history: Vec<ChangeView>,
}

impl ResourceDetailView {
    #[must_use]
    pub fn new(
        resource: &Model,
        history: &[ChangeEntry],
        settings: &Settings,
        colors: &HashMap<String, String>,
    ) -> Self {
        let mut tags: Vec<TagView> = resource.tags.as_object().map_or_default(|m| {
            m.iter()
                .map(|(k, v)| TagView {
                    key: k.clone(),
                    value: v.as_str().unwrap_or_default().to_string(),
                })
                .collect()
        });
        tags.sort_by(|a, b| a.key.cmp(&b.key));
        Self {
            row: ResourceRowView::new(resource, settings, colors),
            account_id: resource.account_id.clone(),
            first_seen: utc(resource.first_seen_at),
            deleted_at: resource.deleted_at.map(utc),
            tags,
            metadata: serde_json::to_string_pretty(&resource.metadata).unwrap_or_default(),
            history: history.iter().map(ChangeView::from).collect(),
        }
    }
}

#[derive(Debug, Serialize)]
pub struct FacetOption {
    pub value: String,
    pub count: i64,
    pub selected: bool,
}

impl FacetOption {
    #[must_use]
    pub fn list(counts: &[(String, i64)], selected: Option<&str>) -> Vec<Self> {
        counts
            .iter()
            .map(|(value, count)| Self {
                value: value.clone(),
                count: *count,
                selected: selected == Some(value.as_str()),
            })
            .collect()
    }
}

#[derive(Debug, Serialize)]
pub struct StackLink {
    pub name: String,
    pub color: Option<String>,
    pub url: String,
    pub selected: bool,
}

impl StackLink {
    #[must_use]
    pub fn list(
        accounts: &[accounts::Model],
        filter: &StackFilter,
        url_for: impl Fn(&str) -> String,
    ) -> Vec<Self> {
        let all = Self {
            name: "All stacks".to_string(),
            color: None,
            url: url_for("all"),
            selected: *filter == StackFilter::All,
        };
        std::iter::once(all)
            .chain(accounts.iter().map(|stack| Self {
                name: stack.name.clone(),
                color: Some(stack.color.clone()),
                url: url_for(&stack.name),
                selected: filter.includes(&stack.name) && *filter != StackFilter::All,
            }))
            .collect()
    }
}

#[derive(Debug, Serialize)]
pub struct ComplianceView {
    pub total: usize,
    pub compliant: usize,
    pub percent: usize,
    pub missing_by_tag: Vec<MissingTagView>,
}

impl From<resources::Compliance> for ComplianceView {
    fn from(c: resources::Compliance) -> Self {
        let percent = (c.compliant * 100).checked_div(c.total).unwrap_or(100);
        Self {
            total: c.total,
            compliant: c.compliant,
            percent,
            missing_by_tag: c
                .missing_by_tag
                .into_iter()
                .map(|(tag, count)| MissingTagView { tag, count })
                .collect(),
        }
    }
}

#[derive(Debug, Serialize)]
pub struct SyncRunView {
    pub id: i64,
    pub status: String,
    pub active: bool,
    pub trigger: String,
    pub started: String,
    pub finished: Option<String>,
    pub percent: i64,
    pub scopes_done: i64,
    pub scopes_total: i64,
    pub resources_seen: i64,
    pub created: i64,
    pub changed: i64,
    pub deleted: i64,
    pub error_count: usize,
    pub errors: Vec<sync_runs::ScopeError>,
    pub more_errors: usize,
}

const SHOWN_ERRORS: usize = 10;

impl From<&sync_runs::Model> for SyncRunView {
    fn from(run: &sync_runs::Model) -> Self {
        let all = run.scope_errors();
        let percent = (run.scopes_done * 100)
            .checked_div(run.scopes_total)
            .unwrap_or(0);
        Self {
            id: run.id,
            status: run.status.clone(),
            active: run.is_active(),
            trigger: run.trigger.clone(),
            started: utc(run.started_at),
            finished: run.finished_at.map(utc),
            percent,
            scopes_done: run.scopes_done,
            scopes_total: run.scopes_total,
            resources_seen: run.resources_seen,
            created: run.created_count,
            changed: run.changed_count,
            deleted: run.deleted_count,
            error_count: all.len(),
            more_errors: all.len().saturating_sub(SHOWN_ERRORS),
            errors: all.into_iter().take(SHOWN_ERRORS).collect(),
        }
    }
}
