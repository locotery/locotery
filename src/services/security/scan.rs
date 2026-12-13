use std::collections::{BTreeMap, BTreeSet, btree_map::Entry};

use chrono::{DateTime, Duration, FixedOffset, Utc};
use loco_rs::prelude::*;
use sea_orm::{DatabaseTransaction, TransactionTrait};

use super::{
    component::{Component, Source, components_for},
    kev::{self, KevEntry},
    nvd::{CveRecord, NvdClient},
    rules,
    version::{Basis, Range, Version},
};
use crate::{
    models::{
        _entities::{component_lookups, cve_ranges, cve_records, findings, resources},
        scan_runs::{self, Totals},
        sync_runs::RunStatus,
    },
    settings::{SecurityConfig, Settings},
};

const SCANNED_SERVICES: [&str; 3] = ["rds", "elasticache", "ecs"];
const ID_CHUNK: usize = 500;
const ROW_CHUNK: usize = 200;

/// Whether a scan refetches every component from NVD or only those whose
/// lookup is older than `refresh_hours`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum NvdRefresh {
    #[default]
    RespectAge,
    Force,
}

type ComponentKey = (String, String, String);
/// A resource and the product running on it; findings are resolved per scope.
type Scope = (i64, String, String);

fn component_key(component: &Component) -> ComponentKey {
    (
        component.vendor.to_string(),
        component.product.to_string(),
        component.version.clone(),
    )
}

fn now() -> DateTime<FixedOffset> {
    Utc::now().fixed_offset()
}

/// What a scan did.
#[derive(Debug, Default)]
pub struct Summary {
    pub resources_scanned: usize,
    pub components: usize,
    pub components_refreshed: usize,
    pub kev_updated: usize,
    pub opened: usize,
    pub reopened: usize,
    pub resolved: usize,
    pub open_total: usize,
    pub rules: super::rules::store::Outcome,
    pub errors: Vec<String>,
}

/// One CVE that applies to one resource.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Desired {
    pub resource_id: i64,
    pub cve_id: String,
    pub vendor: String,
    pub product: String,
    pub version: String,
    pub source: Source,
    pub basis: Basis,
}

impl Desired {
    fn key(&self) -> (i64, &str, &str, &str) {
        (self.resource_id, &self.cve_id, &self.vendor, &self.product)
    }
}

/// The CVEs whose ranges contain `version`, each with its strongest basis.
#[must_use]
pub fn matching_cves(version: &Version, ranges: &[cve_ranges::Model]) -> BTreeMap<String, Basis> {
    let mut matches = BTreeMap::new();
    for row in ranges {
        let range = Range {
            exact: row.exact.clone(),
            start_including: row.start_including.clone(),
            start_excluding: row.start_excluding.clone(),
            end_including: row.end_including.clone(),
            end_excluding: row.end_excluding.clone(),
        };
        if let Some(basis) = range.matches(version) {
            matches
                .entry(row.cve_id.clone())
                .and_modify(|best: &mut Basis| *best = (*best).min(basis))
                .or_insert(basis);
        }
    }
    matches
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Plan {
    pub insert: Vec<Desired>,
    /// Existing findings whose details changed or that are open again.
    pub update: Vec<(i64, bool, Desired)>,
    /// Existing, unchanged findings that are still true.
    pub touch: Vec<i64>,
    pub resolve: Vec<i64>,
}

/// Decides what to write.
///
/// A finding is resolved only when the software is gone from the resource or
/// was evaluated against fresh data and no longer matches. A component whose
/// CVE lookup failed keeps its findings untouched.
#[must_use]
pub fn plan(
    existing: &[findings::Model],
    desired: Vec<Desired>,
    current: &BTreeSet<Scope>,
    evaluated: &BTreeSet<Scope>,
) -> Plan {
    let by_key: BTreeMap<(i64, &str, &str, &str), &findings::Model> = existing
        .iter()
        .map(|f| {
            (
                (
                    f.resource_id,
                    f.cve_id.as_str(),
                    f.vendor.as_str(),
                    f.product.as_str(),
                ),
                f,
            )
        })
        .collect();
    let desired_keys: BTreeSet<(i64, String, String, String)> = desired
        .iter()
        .map(|d| {
            (
                d.resource_id,
                d.cve_id.clone(),
                d.vendor.clone(),
                d.product.clone(),
            )
        })
        .collect();

    let mut plan = Plan::default();
    for d in desired {
        match by_key.get(&d.key()) {
            None => plan.insert.push(d),
            Some(f) => {
                let reopened = f.resolved_at.is_some();
                let unchanged = !reopened
                    && f.version == d.version
                    && f.source == d.source.as_str()
                    && f.basis == d.basis.as_str();
                if unchanged {
                    plan.touch.push(f.id);
                } else {
                    plan.update.push((f.id, reopened, d));
                }
            }
        }
    }
    for f in existing.iter().filter(|f| f.resolved_at.is_none()) {
        let scope = (f.resource_id, f.vendor.clone(), f.product.clone());
        let key = (
            f.resource_id,
            f.cve_id.clone(),
            f.vendor.clone(),
            f.product.clone(),
        );
        let gone = !current.contains(&scope);
        let no_longer_matches = evaluated.contains(&scope) && !desired_keys.contains(&key);
        if gone || no_longer_matches {
            plan.resolve.push(f.id);
        }
    }
    plan
}

async fn resource_components<C: ConnectionTrait>(db: &C) -> Result<(usize, Vec<(i64, Component)>)> {
    let rows = resources::Entity::find()
        .filter(resources::Column::DeletedAt.is_null())
        .filter(resources::Column::Service.is_in(SCANNED_SERVICES))
        .all(db)
        .await?;
    let components = rows
        .iter()
        .flat_map(|r| {
            components_for(&r.service, &r.resource_type, &r.metadata)
                .into_iter()
                .map(|c| (r.id, c))
        })
        .collect();
    Ok((rows.len(), components))
}

async fn store_cves(txn: &DatabaseTransaction, records: &[CveRecord]) -> Result<()> {
    for record in records {
        let existing = cve_records::Entity::find()
            .filter(cve_records::Column::CveId.eq(&record.id))
            .one(txn)
            .await?;
        let mut row = existing.map_or_else(
            || cve_records::ActiveModel {
                cve_id: ActiveValue::Set(record.id.clone()),
                kev: ActiveValue::Set(false),
                kev_ransomware: ActiveValue::Set(false),
                ..Default::default()
            },
            Into::into,
        );
        row.description = ActiveValue::Set(record.description.clone());
        row.cvss_score = ActiveValue::Set(record.cvss_score);
        row.severity = ActiveValue::Set(record.severity.clone());
        row.published_at = ActiveValue::Set(record.published_at);
        row.modified_at = ActiveValue::Set(record.modified_at);
        row.save(txn).await?;

        cve_ranges::Entity::delete_many()
            .filter(cve_ranges::Column::CveId.eq(&record.id))
            .exec(txn)
            .await?;
        let rows: Vec<cve_ranges::ActiveModel> = record
            .affected
            .iter()
            .map(|a| cve_ranges::ActiveModel {
                cve_id: ActiveValue::Set(record.id.clone()),
                vendor: ActiveValue::Set(a.vendor.clone()),
                product: ActiveValue::Set(a.product.clone()),
                exact: ActiveValue::Set(a.range.exact.clone()),
                start_including: ActiveValue::Set(a.range.start_including.clone()),
                start_excluding: ActiveValue::Set(a.range.start_excluding.clone()),
                end_including: ActiveValue::Set(a.range.end_including.clone()),
                end_excluding: ActiveValue::Set(a.range.end_excluding.clone()),
                ..Default::default()
            })
            .collect();
        for chunk in rows.chunks(ROW_CHUNK) {
            cve_ranges::Entity::insert_many(chunk.to_vec())
                .exec_without_returning(txn)
                .await?;
        }
    }
    Ok(())
}

async fn record_lookup(
    txn: &DatabaseTransaction,
    component: &Component,
    candidates: usize,
    at: DateTime<FixedOffset>,
) -> Result<()> {
    let existing = component_lookups::Entity::find()
        .filter(component_lookups::Column::Vendor.eq(component.vendor))
        .filter(component_lookups::Column::Product.eq(component.product))
        .filter(component_lookups::Column::Version.eq(&component.version))
        .one(txn)
        .await?;
    let mut row = existing.map_or_else(
        || component_lookups::ActiveModel {
            vendor: ActiveValue::Set(component.vendor.to_string()),
            product: ActiveValue::Set(component.product.to_string()),
            version: ActiveValue::Set(component.version.clone()),
            ..Default::default()
        },
        Into::into,
    );
    row.fetched_at = ActiveValue::Set(at);
    row.candidate_count = ActiveValue::Set(i64::try_from(candidates).unwrap_or(i64::MAX));
    row.save(txn).await?;
    Ok(())
}

struct Refresh {
    refreshed: usize,
    failed: BTreeSet<ComponentKey>,
    errors: Vec<String>,
}

async fn refresh_components(
    db: &DatabaseConnection,
    config: &SecurityConfig,
    distinct: &BTreeMap<ComponentKey, Component>,
    policy: NvdRefresh,
) -> Result<Refresh> {
    let fresh_after = now() - Duration::hours(config.refresh_hours);
    let looked_up: BTreeMap<ComponentKey, DateTime<FixedOffset>> =
        component_lookups::Entity::find()
            .all(db)
            .await?
            .into_iter()
            .map(|l| ((l.vendor, l.product, l.version), l.fetched_at))
            .collect();
    let is_stale = |key: &ComponentKey| match policy {
        NvdRefresh::Force => true,
        NvdRefresh::RespectAge => looked_up.get(key).is_none_or(|at| *at < fresh_after),
    };
    let stale: Vec<&Component> = distinct
        .iter()
        .filter(|(key, _)| is_stale(key))
        .map(|(_, component)| component)
        .collect();

    let mut outcome = Refresh {
        refreshed: 0,
        failed: BTreeSet::new(),
        errors: Vec::new(),
    };
    if stale.is_empty() {
        return Ok(outcome);
    }
    let client = NvdClient::new(config).map_err(|e| Error::string(&e.to_string()))?;
    for (index, component) in stale.iter().enumerate() {
        if index > 0 {
            client.rest().await;
        }
        match client.candidates(component).await {
            Ok(records) => {
                let txn = db.begin().await?;
                store_cves(&txn, &records).await?;
                record_lookup(&txn, component, records.len(), now()).await?;
                txn.commit().await?;
                outcome.refreshed += 1;
            }
            Err(e) => {
                outcome.failed.insert(component_key(component));
                outcome
                    .errors
                    .push(format!("{}: {e}", component.cpe_name()));
            }
        }
    }
    Ok(outcome)
}

async fn apply_kev(db: &DatabaseConnection, catalog: &BTreeMap<String, KevEntry>) -> Result<usize> {
    let mut updated = 0;
    for row in cve_records::Entity::find().all(db).await? {
        let entry = catalog.get(&row.cve_id);
        let kev = entry.is_some();
        let due = entry.and_then(|e| e.due_date.clone());
        let ransomware = entry.is_some_and(|e| e.ransomware);
        if (row.kev, &row.kev_due_date, row.kev_ransomware) == (kev, &due, ransomware) {
            continue;
        }
        let mut active: cve_records::ActiveModel = row.into();
        active.kev = ActiveValue::Set(kev);
        active.kev_due_date = ActiveValue::Set(due);
        active.kev_ransomware = ActiveValue::Set(ransomware);
        active.update(db).await?;
        updated += 1;
    }
    Ok(updated)
}

#[derive(Debug, Default)]
pub struct Reconciled {
    pub opened: usize,
    pub reopened: usize,
    pub resolved: usize,
    pub open_total: usize,
}

/// Matches every stored component against the stored CVE ranges and brings the
/// `findings` table in line. Components in `failed` had no fresh data, so
/// their findings are neither added to nor resolved.
///
/// # Errors
///
/// On a DB error.
pub async fn reconcile(
    db: &DatabaseConnection,
    at: DateTime<FixedOffset>,
    failed: &BTreeSet<ComponentKey>,
) -> Result<Reconciled> {
    let (_, components) = resource_components(db).await?;
    let current: BTreeSet<Scope> = components
        .iter()
        .map(|(id, c)| (*id, c.vendor.to_string(), c.product.to_string()))
        .collect();

    let mut ranges: BTreeMap<(&'static str, &'static str), Vec<cve_ranges::Model>> =
        BTreeMap::new();
    let mut evaluated = BTreeSet::new();
    let mut desired = Vec::new();
    for (resource_id, component) in &components {
        if failed.contains(&component_key(component)) {
            continue;
        }
        let Some(version) = Version::parse(&component.version) else {
            continue;
        };
        let product_key = (component.vendor, component.product);
        let product_ranges = match ranges.entry(product_key) {
            Entry::Occupied(known) => known.into_mut(),
            Entry::Vacant(slot) => slot.insert(
                cve_ranges::Entity::find()
                    .filter(cve_ranges::Column::Vendor.eq(component.vendor))
                    .filter(cve_ranges::Column::Product.eq(component.product))
                    .all(db)
                    .await?,
            ),
        };
        evaluated.insert((
            *resource_id,
            component.vendor.to_string(),
            component.product.to_string(),
        ));
        for (cve_id, basis) in matching_cves(&version, product_ranges) {
            desired.push(Desired {
                resource_id: *resource_id,
                cve_id,
                vendor: component.vendor.to_string(),
                product: component.product.to_string(),
                version: component.version.clone(),
                source: component.source,
                basis,
            });
        }
    }

    let existing = findings::Entity::find().all(db).await?;
    let plan = plan(&existing, desired, &current, &evaluated);
    let reopened = plan
        .update
        .iter()
        .filter(|(_, reopened, _)| *reopened)
        .count();
    let summary = Reconciled {
        opened: plan.insert.len(),
        reopened,
        resolved: plan.resolve.len(),
        open_total: 0,
    };
    apply(db, at, plan).await?;
    let open_total = findings::Entity::find()
        .filter(findings::Column::ResolvedAt.is_null())
        .count(db)
        .await?;
    Ok(Reconciled {
        open_total: usize::try_from(open_total).unwrap_or(usize::MAX),
        ..summary
    })
}

async fn apply(db: &DatabaseConnection, at: DateTime<FixedOffset>, plan: Plan) -> Result<()> {
    let txn = db.begin().await?;
    for d in plan.insert {
        findings::ActiveModel {
            resource_id: ActiveValue::Set(d.resource_id),
            cve_id: ActiveValue::Set(d.cve_id),
            vendor: ActiveValue::Set(d.vendor),
            product: ActiveValue::Set(d.product),
            version: ActiveValue::Set(d.version),
            source: ActiveValue::Set(d.source.as_str().to_string()),
            basis: ActiveValue::Set(d.basis.as_str().to_string()),
            first_seen_at: ActiveValue::Set(at),
            last_seen_at: ActiveValue::Set(at),
            resolved_at: ActiveValue::Set(None),
            ..Default::default()
        }
        .insert(&txn)
        .await?;
    }
    for (id, _, d) in plan.update {
        findings::ActiveModel {
            id: ActiveValue::Unchanged(id),
            version: ActiveValue::Set(d.version),
            source: ActiveValue::Set(d.source.as_str().to_string()),
            basis: ActiveValue::Set(d.basis.as_str().to_string()),
            last_seen_at: ActiveValue::Set(at),
            resolved_at: ActiveValue::Set(None),
            updated_at: ActiveValue::Set(at),
            ..Default::default()
        }
        .update(&txn)
        .await?;
    }
    for ids in plan.touch.chunks(ID_CHUNK) {
        findings::Entity::update_many()
            .col_expr(findings::Column::LastSeenAt, Expr::value(at))
            .filter(findings::Column::Id.is_in(ids.to_vec()))
            .exec(&txn)
            .await?;
    }
    for ids in plan.resolve.chunks(ID_CHUNK) {
        findings::Entity::update_many()
            .col_expr(findings::Column::ResolvedAt, Expr::value(at))
            .col_expr(findings::Column::UpdatedAt, Expr::value(at))
            .filter(findings::Column::Id.is_in(ids.to_vec()))
            .exec(&txn)
            .await?;
    }
    txn.commit().await?;
    Ok(())
}

/// Refreshes CVE data for every component in the inventory, then matches the
/// inventory against it.
///
/// # Errors
///
/// When scanning is disabled or on a DB error. Feed failures do not fail the
/// scan; they are listed in [`Summary::errors`] and leave the affected
/// findings as they were.
pub async fn execute(ctx: &AppContext, policy: NvdRefresh) -> Result<Summary> {
    let settings = Settings::from_context(ctx)?;
    if !settings.security.enabled {
        return Err(Error::string(
            "security scanning is disabled (settings.security.enabled)",
        ));
    }
    let db = &ctx.db;
    let rules = rules::store::reconcile(db, now()).await?;
    let (resources_scanned, components) = resource_components(db).await?;
    let distinct: BTreeMap<ComponentKey, Component> = components
        .iter()
        .map(|(_, c)| (component_key(c), c.clone()))
        .collect();

    let refresh = refresh_components(db, &settings.security, &distinct, policy).await?;
    let mut errors = refresh.errors;
    let kev_updated = match kev::fetch(&settings.security).await {
        Ok(catalog) => apply_kev(db, &catalog).await?,
        Err(e) => {
            errors.push(format!("CISA KEV: {e}"));
            0
        }
    };
    let reconciled = reconcile(db, now(), &refresh.failed).await?;
    Ok(Summary {
        resources_scanned,
        components: distinct.len(),
        components_refreshed: refresh.refreshed,
        kev_updated,
        opened: reconciled.opened,
        reopened: reconciled.reopened,
        resolved: reconciled.resolved,
        open_total: reconciled.open_total,
        rules,
        errors,
    })
}

impl From<&Summary> for Totals {
    fn from(summary: &Summary) -> Self {
        Self {
            components: summary.components,
            components_refreshed: summary.components_refreshed,
            kev_updated: summary.kev_updated,
            opened: summary.opened,
            reopened: summary.reopened,
            resolved: summary.resolved,
            open_total: summary.open_total,
        }
    }
}

/// Runs queued scan `run_id` and records the outcome on it. A scan whose feeds
/// partly failed finishes as `partial`; its other findings are still current.
///
/// A run that is no longer active is left alone, so a redelivered job cannot
/// scan twice.
///
/// # Errors
///
/// When the run cannot be loaded or the scan itself fails. The run is marked
/// failed first.
pub async fn run(ctx: &AppContext, run_id: i64, policy: NvdRefresh) -> Result<()> {
    let db = &ctx.db;
    let run = scan_runs::Model::find_by_id(db, run_id).await?;
    if !run.is_active() {
        return Ok(());
    }
    let running = run.into_active_model().mark_running(db).await?;
    match execute(ctx, policy).await {
        Ok(summary) => {
            let status = if summary.errors.is_empty() {
                RunStatus::Succeeded
            } else {
                RunStatus::Partial
            };
            tracing::info!(
                run_id,
                status = status.as_str(),
                opened = summary.opened,
                resolved = summary.resolved,
                feed_errors = summary.errors.len(),
                "security scan finished"
            );
            running
                .into_active_model()
                .finish(db, status, Totals::from(&summary), &summary.errors)
                .await?;
            Ok(())
        }
        Err(err) => {
            running
                .into_active_model()
                .finish(db, RunStatus::Failed, Totals::default(), &[err.to_string()])
                .await?;
            Err(err)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn range(
        cve: &str,
        start: Option<&str>,
        end_excl: Option<&str>,
        exact: Option<&str>,
    ) -> cve_ranges::Model {
        let at = now();
        cve_ranges::Model {
            created_at: at,
            updated_at: at,
            id: 0,
            cve_id: cve.to_string(),
            vendor: "postgresql".to_string(),
            product: "postgresql".to_string(),
            exact: exact.map(str::to_string),
            start_including: start.map(str::to_string),
            start_excluding: None,
            end_including: None,
            end_excluding: end_excl.map(str::to_string),
        }
    }

    fn finding(id: i64, resource_id: i64, cve: &str, resolved: bool) -> findings::Model {
        let at = now();
        findings::Model {
            created_at: at,
            updated_at: at,
            id,
            cve_id: cve.to_string(),
            vendor: "postgresql".to_string(),
            product: "postgresql".to_string(),
            version: "16.2".to_string(),
            source: "engine".to_string(),
            basis: "range".to_string(),
            first_seen_at: at,
            last_seen_at: at,
            resolved_at: resolved.then_some(at),
            resource_id,
        }
    }

    fn desired(resource_id: i64, cve: &str) -> Desired {
        Desired {
            resource_id,
            cve_id: cve.to_string(),
            vendor: "postgresql".to_string(),
            product: "postgresql".to_string(),
            version: "16.2".to_string(),
            source: Source::Engine,
            basis: Basis::Range,
        }
    }

    fn scope(resource_id: i64) -> Scope {
        (
            resource_id,
            "postgresql".to_string(),
            "postgresql".to_string(),
        )
    }

    #[test]
    fn only_ranges_containing_the_version_match_and_the_strongest_basis_wins() {
        let version = Version::parse("16.2").unwrap();
        let ranges = vec![
            range("CVE-A", Some("16.0"), Some("16.14"), None),
            range("CVE-B", Some("15.0"), Some("15.9"), None),
            range("CVE-C", None, None, Some("16.2")),
            range("CVE-C", Some("16.0"), Some("17.0"), None),
            range("CVE-D", None, None, None),
        ];
        let matches = matching_cves(&version, &ranges);
        assert_eq!(matches.get("CVE-A"), Some(&Basis::Range));
        assert_eq!(matches.get("CVE-B"), None);
        assert_eq!(matches.get("CVE-C"), Some(&Basis::Exact));
        assert_eq!(matches.get("CVE-D"), Some(&Basis::AllVersions));
    }

    #[test]
    fn new_cves_open_and_known_ones_are_only_touched() {
        let existing = vec![finding(1, 7, "CVE-A", false)];
        let current = BTreeSet::from([scope(7)]);
        let plan = plan(
            &existing,
            vec![desired(7, "CVE-A"), desired(7, "CVE-B")],
            &current,
            &current,
        );
        assert_eq!(plan.insert, vec![desired(7, "CVE-B")]);
        assert_eq!(plan.touch, vec![1]);
        assert!(plan.update.is_empty() && plan.resolve.is_empty());
    }

    #[test]
    fn a_version_change_updates_and_a_returning_cve_reopens() {
        let existing = vec![finding(1, 7, "CVE-A", false), finding(2, 7, "CVE-B", true)];
        let current = BTreeSet::from([scope(7)]);
        let mut newer = desired(7, "CVE-A");
        newer.version = "16.3".to_string();
        let plan = plan(
            &existing,
            vec![newer, desired(7, "CVE-B")],
            &current,
            &current,
        );
        let updated: Vec<(i64, bool)> = plan.update.iter().map(|(id, re, _)| (*id, *re)).collect();
        assert_eq!(updated, vec![(1, false), (2, true)]);
        assert_eq!(plan.touch, Vec::<i64>::new());
    }

    #[test]
    fn a_fixed_cve_resolves_only_when_the_component_was_evaluated() {
        let existing = vec![finding(1, 7, "CVE-A", false), finding(2, 8, "CVE-A", false)];
        let current = BTreeSet::from([scope(7), scope(8)]);
        let evaluated = BTreeSet::from([scope(7)]);
        let plan = plan(&existing, Vec::new(), &current, &evaluated);
        assert_eq!(
            plan.resolve,
            vec![1],
            "resource 8's lookup failed, so it keeps its finding"
        );
    }

    #[test]
    fn findings_of_software_that_left_the_inventory_resolve() {
        let existing = vec![finding(1, 7, "CVE-A", false), finding(2, 9, "CVE-A", true)];
        let plan = plan(&existing, Vec::new(), &BTreeSet::new(), &BTreeSet::new());
        assert_eq!(
            plan.resolve,
            vec![1],
            "an already resolved finding is left alone"
        );
    }
}
