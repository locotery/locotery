use std::collections::BTreeMap;

use chrono::{DateTime, FixedOffset, Utc};
use loco_rs::prelude::*;
use sea_orm::TransactionTrait;

use super::{ALL, Hit, Subject, services};
use crate::models::_entities::{resources, rule_findings};

const ID_CHUNK: usize = 500;

/// One rule matching one resource.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    pub resource_id: i64,
    pub rule_id: &'static str,
    pub title: &'static str,
    pub hit: Hit,
}

/// Runs every rule over `resources`.
#[must_use]
pub fn evaluate(resources: &[resources::Model], now: DateTime<Utc>) -> Vec<Found> {
    let mut found = Vec::new();
    for resource in resources {
        let subject = Subject {
            service: &resource.service,
            resource_type: &resource.resource_type,
            metadata: &resource.metadata,
            now,
        };
        for rule in ALL.iter().filter(|rule| rule.service == resource.service) {
            if let Some(hit) = (rule.check)(&subject) {
                found.push(Found {
                    resource_id: resource.id,
                    rule_id: rule.id,
                    title: rule.title,
                    hit,
                });
            }
        }
    }
    found
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Plan {
    pub insert: Vec<Found>,
    /// Existing findings whose facts changed, or that are open again.
    pub update: Vec<(i64, bool, Found)>,
    /// Existing, unchanged findings that are still true.
    pub touch: Vec<i64>,
    pub resolve: Vec<i64>,
}

/// Decides what to write. Every current resource was evaluated, so an open
/// finding that no rule reports any more is resolved: the problem was fixed or
/// the resource is gone.
#[must_use]
pub fn plan(existing: &[rule_findings::Model], found: Vec<Found>) -> Plan {
    let by_key: BTreeMap<(i64, &str), &rule_findings::Model> = existing
        .iter()
        .map(|f| ((f.resource_id, f.rule_id.as_str()), f))
        .collect();
    let still_true: std::collections::BTreeSet<(i64, &str)> =
        found.iter().map(|f| (f.resource_id, f.rule_id)).collect();

    let mut plan = Plan::default();
    for f in found {
        match by_key.get(&(f.resource_id, f.rule_id)) {
            None => plan.insert.push(f),
            Some(old) => {
                let reopened = old.resolved_at.is_some();
                let unchanged = !reopened
                    && old.severity == f.hit.severity.as_str()
                    && old.detail == f.hit.detail
                    && old.evidence == f.hit.evidence;
                if unchanged {
                    plan.touch.push(old.id);
                } else {
                    plan.update.push((old.id, reopened, f));
                }
            }
        }
    }
    plan.resolve = existing
        .iter()
        .filter(|f| {
            f.resolved_at.is_none() && !still_true.contains(&(f.resource_id, f.rule_id.as_str()))
        })
        .map(|f| f.id)
        .collect();
    plan
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Outcome {
    pub opened: usize,
    pub reopened: usize,
    pub resolved: usize,
    pub open_total: usize,
}

/// Evaluates every rule over the current inventory and brings `rule_findings`
/// in line.
///
/// # Errors
///
/// On a DB error.
pub async fn reconcile(db: &DatabaseConnection, at: DateTime<FixedOffset>) -> Result<Outcome> {
    let current = resources::Entity::find()
        .filter(resources::Column::DeletedAt.is_null())
        .filter(resources::Column::Service.is_in(services()))
        .all(db)
        .await?;
    let found = evaluate(&current, at.to_utc());
    let existing = rule_findings::Entity::find().all(db).await?;
    let plan = plan(&existing, found);

    let outcome = Outcome {
        opened: plan.insert.len(),
        reopened: plan
            .update
            .iter()
            .filter(|(_, reopened, _)| *reopened)
            .count(),
        resolved: plan.resolve.len(),
        open_total: 0,
    };
    apply(db, at, plan).await?;
    let open_total = rule_findings::Entity::find()
        .filter(rule_findings::Column::ResolvedAt.is_null())
        .count(db)
        .await?;
    Ok(Outcome {
        open_total: usize::try_from(open_total).unwrap_or(usize::MAX),
        ..outcome
    })
}

async fn apply(db: &DatabaseConnection, at: DateTime<FixedOffset>, plan: Plan) -> Result<()> {
    let txn = db.begin().await?;
    for f in plan.insert {
        rule_findings::ActiveModel {
            resource_id: ActiveValue::Set(f.resource_id),
            rule_id: ActiveValue::Set(f.rule_id.to_string()),
            severity: ActiveValue::Set(f.hit.severity.as_str().to_string()),
            title: ActiveValue::Set(f.title.to_string()),
            detail: ActiveValue::Set(f.hit.detail),
            evidence: ActiveValue::Set(f.hit.evidence),
            first_seen_at: ActiveValue::Set(at),
            last_seen_at: ActiveValue::Set(at),
            resolved_at: ActiveValue::Set(None),
            ..Default::default()
        }
        .insert(&txn)
        .await?;
    }
    for (id, _, f) in plan.update {
        rule_findings::ActiveModel {
            id: ActiveValue::Unchanged(id),
            severity: ActiveValue::Set(f.hit.severity.as_str().to_string()),
            title: ActiveValue::Set(f.title.to_string()),
            detail: ActiveValue::Set(f.hit.detail),
            evidence: ActiveValue::Set(f.hit.evidence),
            last_seen_at: ActiveValue::Set(at),
            resolved_at: ActiveValue::Set(None),
            updated_at: ActiveValue::Set(at),
            ..Default::default()
        }
        .update(&txn)
        .await?;
    }
    for ids in plan.touch.chunks(ID_CHUNK) {
        rule_findings::Entity::update_many()
            .col_expr(rule_findings::Column::LastSeenAt, Expr::value(at))
            .filter(rule_findings::Column::Id.is_in(ids.to_vec()))
            .exec(&txn)
            .await?;
    }
    for ids in plan.resolve.chunks(ID_CHUNK) {
        rule_findings::Entity::update_many()
            .col_expr(rule_findings::Column::ResolvedAt, Expr::value(at))
            .col_expr(rule_findings::Column::UpdatedAt, Expr::value(at))
            .filter(rule_findings::Column::Id.is_in(ids.to_vec()))
            .exec(&txn)
            .await?;
    }
    txn.commit().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::services::security::rules::Severity;

    fn found(resource_id: i64, rule_id: &'static str, detail: &str) -> Found {
        Found {
            resource_id,
            rule_id,
            title: "title",
            hit: Hit {
                severity: Severity::Medium,
                detail: detail.to_string(),
                evidence: json!({"k": detail}),
            },
        }
    }

    fn stored(
        id: i64,
        resource_id: i64,
        rule_id: &str,
        detail: &str,
        resolved: bool,
    ) -> rule_findings::Model {
        let at = Utc::now().fixed_offset();
        rule_findings::Model {
            created_at: at,
            updated_at: at,
            id,
            rule_id: rule_id.to_string(),
            severity: "medium".to_string(),
            title: "title".to_string(),
            detail: detail.to_string(),
            evidence: json!({"k": detail}),
            first_seen_at: at,
            last_seen_at: at,
            resolved_at: resolved.then_some(at),
            resource_id,
        }
    }

    #[test]
    fn new_findings_open_unchanged_ones_are_touched_and_changed_ones_update() {
        let existing = vec![
            stored(1, 7, "a", "same", false),
            stored(2, 7, "b", "old text", false),
        ];
        let plan = plan(
            &existing,
            vec![
                found(7, "a", "same"),
                found(7, "b", "new text"),
                found(8, "a", "x"),
            ],
        );
        assert_eq!(plan.touch, vec![1]);
        assert_eq!(plan.update.len(), 1);
        assert_eq!((plan.update[0].0, plan.update[0].1), (2, false));
        assert_eq!(plan.insert, vec![found(8, "a", "x")]);
        assert_eq!(plan.resolve, Vec::<i64>::new());
    }

    #[test]
    fn a_finding_no_rule_reports_resolves_and_a_returning_one_reopens() {
        let existing = vec![
            stored(1, 7, "a", "x", false),
            stored(2, 7, "b", "y", true),
            stored(3, 7, "c", "z", true),
        ];
        let plan = plan(&existing, vec![found(7, "b", "y")]);
        assert_eq!(plan.resolve, vec![1], "open and no longer reported");
        assert_eq!(plan.update.len(), 1);
        assert_eq!((plan.update[0].0, plan.update[0].1), (2, true), "reopened");
    }
}
