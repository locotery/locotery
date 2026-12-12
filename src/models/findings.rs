use std::collections::BTreeMap;

use chrono::{DateTime, FixedOffset};
use loco_rs::prelude::*;

pub use super::_entities::findings::{ActiveModel, Column, Entity, Model};
use super::_entities::{component_lookups, cve_records, resources};

pub type Findings = Entity;

pub const PAGE_SIZE: u64 = 25;
const ID_CHUNK: usize = 500;

#[async_trait::async_trait]
impl ActiveModelBehavior for ActiveModel {
    async fn before_save<C>(self, _db: &C, insert: bool) -> std::result::Result<Self, DbErr>
    where
        C: ConnectionTrait,
    {
        if !insert && self.updated_at.is_unchanged() {
            let mut this = self;
            this.updated_at = sea_orm::ActiveValue::Set(chrono::Utc::now().into());
            Ok(this)
        } else {
            Ok(self)
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Filter {
    pub stack: Option<String>,
    /// `critical`, `high`, `medium`, `low` or `unknown`.
    pub severity: Option<String>,
    pub known_exploited_only: bool,
    /// Matches the CVE id, the resource name or ARN, and the product.
    pub q: Option<String>,
    pub include_resolved: bool,
}

/// A finding with the resource it is on and what NVD says about the CVE.
#[derive(Debug, Clone)]
pub struct Row {
    pub finding: Model,
    pub resource: resources::Model,
    pub cve: Option<cve_records::Model>,
}

impl Row {
    #[must_use]
    pub fn severity(&self) -> &str {
        self.cve
            .as_ref()
            .and_then(|cve| cve.severity.as_deref())
            .filter(|severity| ["critical", "high", "medium", "low"].contains(severity))
            .unwrap_or("unknown")
    }

    #[must_use]
    pub fn known_exploited(&self) -> bool {
        self.cve.as_ref().is_some_and(|cve| cve.kev)
    }

    fn cvss(&self) -> f64 {
        self.cve
            .as_ref()
            .and_then(|cve| cve.cvss_score)
            .unwrap_or(-1.0)
    }

    fn matches_query(&self, query: &str) -> bool {
        let query = query.to_lowercase();
        [
            Some(self.finding.cve_id.as_str()),
            Some(self.finding.product.as_str()),
            self.resource.name.as_deref(),
            Some(self.resource.arn.as_str()),
        ]
        .into_iter()
        .flatten()
        .any(|field| field.to_lowercase().contains(&query))
    }
}

/// How many open findings sit at each severity, before the severity, exploited
/// and text filters are applied.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Counts {
    pub total: usize,
    pub known_exploited: usize,
    pub critical: usize,
    pub high: usize,
    pub medium: usize,
    pub low: usize,
    pub unknown: usize,
}

impl Counts {
    fn of(rows: &[Row]) -> Self {
        let mut counts = Self {
            total: rows.len(),
            ..Self::default()
        };
        for row in rows {
            if row.known_exploited() {
                counts.known_exploited += 1;
            }
            match row.severity() {
                "critical" => counts.critical += 1,
                "high" => counts.high += 1,
                "medium" => counts.medium += 1,
                "low" => counts.low += 1,
                _ => counts.unknown += 1,
            }
        }
        counts
    }
}

#[derive(Debug)]
pub struct FindingsPage {
    pub rows: Vec<Row>,
    pub page: u64,
    pub total: u64,
    pub counts: Counts,
}

impl FindingsPage {
    #[must_use]
    pub const fn pages(&self) -> u64 {
        self.total.div_ceil(PAGE_SIZE)
    }
}

/// Exploited first, then by CVSS, so the list opens on what to fix first.
fn rank(rows: &mut [Row]) {
    rows.sort_by(|a, b| {
        b.known_exploited()
            .cmp(&a.known_exploited())
            .then_with(|| b.cvss().total_cmp(&a.cvss()))
            .then_with(|| a.finding.cve_id.cmp(&b.finding.cve_id))
            .then_with(|| a.resource.id.cmp(&b.resource.id))
    });
}

fn keep(row: &Row, filter: &Filter) -> bool {
    filter
        .severity
        .as_deref()
        .is_none_or(|severity| row.severity() == severity)
        && (!filter.known_exploited_only || row.known_exploited())
        && filter
            .q
            .as_deref()
            .map(str::trim)
            .filter(|q| !q.is_empty())
            .is_none_or(|q| row.matches_query(q))
}

impl Model {
    /// The findings visible under `filter`, ranked, with one page of them.
    ///
    /// # Errors
    ///
    /// On a DB error.
    pub async fn search(
        db: &DatabaseConnection,
        filter: &Filter,
        page: u64,
    ) -> ModelResult<FindingsPage> {
        let mut condition = Condition::all().add(resources::Column::DeletedAt.is_null());
        if !filter.include_resolved {
            condition = condition.add(Column::ResolvedAt.is_null());
        }
        if let Some(stack) = &filter.stack {
            condition = condition.add(resources::Column::Stack.eq(stack.as_str()));
        }
        let pairs = Entity::find()
            .find_also_related(resources::Entity)
            .filter(condition)
            .all(db)
            .await?;

        let mut cve_ids: Vec<&str> = pairs.iter().map(|(f, _)| f.cve_id.as_str()).collect();
        cve_ids.sort_unstable();
        cve_ids.dedup();
        let mut cves = BTreeMap::new();
        for chunk in cve_ids.chunks(ID_CHUNK) {
            for cve in cve_records::Entity::find()
                .filter(cve_records::Column::CveId.is_in(chunk.to_vec()))
                .all(db)
                .await?
            {
                cves.insert(cve.cve_id.clone(), cve);
            }
        }

        let all: Vec<Row> = pairs
            .into_iter()
            .filter_map(|(finding, resource)| {
                let cve = cves.get(&finding.cve_id).cloned();
                resource.map(|resource| Row {
                    finding,
                    resource,
                    cve,
                })
            })
            .collect();
        let counts = Counts::of(&all);

        let mut rows: Vec<Row> = all.into_iter().filter(|row| keep(row, filter)).collect();
        rank(&mut rows);
        let total = rows.len() as u64;
        let page = page.max(1);
        let skip = usize::try_from((page - 1) * PAGE_SIZE).unwrap_or(usize::MAX);
        let rows = rows
            .into_iter()
            .skip(skip)
            .take(usize::try_from(PAGE_SIZE).unwrap_or(usize::MAX))
            .collect();
        Ok(FindingsPage {
            rows,
            page,
            total,
            counts,
        })
    }

    /// How many findings are open on live resources, optionally in one stack.
    ///
    /// # Errors
    ///
    /// On a DB error.
    pub async fn open_count(db: &DatabaseConnection, stack: Option<&str>) -> ModelResult<u64> {
        let mut query = Entity::find()
            .inner_join(resources::Entity)
            .filter(Column::ResolvedAt.is_null())
            .filter(resources::Column::DeletedAt.is_null());
        if let Some(stack) = stack {
            query = query.filter(resources::Column::Stack.eq(stack));
        }
        Ok(query.count(db).await?)
    }

    /// When CVE data for any component was last fetched, or `None` when no
    /// scan has run yet.
    ///
    /// # Errors
    ///
    /// On a DB error.
    pub async fn last_scanned(
        db: &DatabaseConnection,
    ) -> ModelResult<Option<DateTime<FixedOffset>>> {
        Ok(component_lookups::Entity::find()
            .order_by_desc(component_lookups::Column::FetchedAt)
            .one(db)
            .await?
            .map(|lookup| lookup.fetched_at))
    }
}
