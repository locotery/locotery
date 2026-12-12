use loco_rs::prelude::*;

use super::_entities::resources;
pub use super::_entities::rule_findings::{ActiveModel, Column, Entity, Model};
use crate::services::security::rules::Severity;

pub type RuleFindings = Entity;

pub const PAGE_SIZE: u64 = 25;
const SEVERITIES: [&str; 4] = ["critical", "high", "medium", "low"];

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
    /// `critical`, `high`, `medium` or `low`.
    pub severity: Option<String>,
    /// Matches the rule id or title, and the resource name or ARN.
    pub q: Option<String>,
    pub include_resolved: bool,
}

/// A finding with the resource it is on.
#[derive(Debug, Clone)]
pub struct Row {
    pub finding: Model,
    pub resource: resources::Model,
}

impl Row {
    fn rank(&self) -> u8 {
        SEVERITIES
            .iter()
            .position(|s| *s == self.finding.severity)
            .and_then(|i| u8::try_from(i).ok())
            .unwrap_or(u8::MAX)
    }

    fn matches_query(&self, query: &str) -> bool {
        let query = query.to_lowercase();
        [
            Some(self.finding.rule_id.as_str()),
            Some(self.finding.title.as_str()),
            self.resource.name.as_deref(),
            Some(self.resource.arn.as_str()),
        ]
        .into_iter()
        .flatten()
        .any(|field| field.to_lowercase().contains(&query))
    }
}

/// How many open findings sit at each severity, before the severity and text
/// filters are applied.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Counts {
    pub total: usize,
    pub critical: usize,
    pub high: usize,
    pub medium: usize,
    pub low: usize,
}

impl Counts {
    fn of(rows: &[Row]) -> Self {
        let mut counts = Self {
            total: rows.len(),
            ..Self::default()
        };
        for row in rows {
            match row.finding.severity.as_str() {
                "critical" => counts.critical += 1,
                "high" => counts.high += 1,
                "medium" => counts.medium += 1,
                _ => counts.low += 1,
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

/// Most severe first, then grouped by rule so like problems sit together.
fn order(rows: &mut [Row]) {
    rows.sort_by(|a, b| {
        a.rank()
            .cmp(&b.rank())
            .then_with(|| a.finding.rule_id.cmp(&b.finding.rule_id))
            .then_with(|| a.resource.name.cmp(&b.resource.name))
            .then_with(|| a.resource.id.cmp(&b.resource.id))
    });
}

fn keep(row: &Row, filter: &Filter) -> bool {
    filter
        .severity
        .as_deref()
        .is_none_or(|severity| row.finding.severity == severity)
        && filter
            .q
            .as_deref()
            .map(str::trim)
            .filter(|q| !q.is_empty())
            .is_none_or(|q| row.matches_query(q))
}

impl Model {
    /// The findings visible under `filter`, ordered, with one page of them.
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
        let all: Vec<Row> = Entity::find()
            .find_also_related(resources::Entity)
            .filter(condition)
            .all(db)
            .await?
            .into_iter()
            .filter_map(|(finding, resource)| resource.map(|resource| Row { finding, resource }))
            .collect();
        let counts = Counts::of(
            &all.iter()
                .filter(|row| row.finding.resolved_at.is_none())
                .cloned()
                .collect::<Vec<_>>(),
        );

        let mut rows: Vec<Row> = all.into_iter().filter(|row| keep(row, filter)).collect();
        order(&mut rows);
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
}

/// The severities a filter accepts, most severe first.
#[must_use]
pub fn severities() -> Vec<&'static str> {
    [
        Severity::Critical,
        Severity::High,
        Severity::Medium,
        Severity::Low,
    ]
    .into_iter()
    .map(Severity::as_str)
    .collect()
}
