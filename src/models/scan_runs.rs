use chrono::Duration;
use loco_rs::prelude::*;

pub use super::_entities::scan_runs::{self, ActiveModel, Column, Entity, Model};
use super::sync_runs::{RunStatus, now};

pub type ScanRuns = Entity;

const ACTIVE_GUARD: &str = "active";
/// A scan that has been queued or running this long is presumed dead (a
/// crashed worker never clears the guard) and is failed so a new one can start.
const STALE_AFTER: Duration = Duration::hours(1);
const MAX_STORED_ERRORS: usize = 50;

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

#[derive(Debug, Clone)]
pub enum StartOutcome {
    Started(Model),
    AlreadyActive(Model),
}

/// What a finished scan reports.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Totals {
    pub components: usize,
    pub components_refreshed: usize,
    pub kev_updated: usize,
    pub opened: usize,
    pub reopened: usize,
    pub resolved: usize,
    pub open_total: usize,
}

/// A count for a `BIGINT` column; saturates rather than wrapping.
fn count(n: usize) -> i64 {
    i64::try_from(n).unwrap_or(i64::MAX)
}

impl Model {
    #[must_use]
    pub const fn is_active(&self) -> bool {
        self.active_guard.is_some()
    }

    #[must_use]
    pub fn error_messages(&self) -> Vec<String> {
        serde_json::from_value(self.errors.clone()).unwrap_or_default()
    }

    /// # Errors
    ///
    /// On a DB error.
    pub async fn latest(db: &DatabaseConnection) -> ModelResult<Option<Self>> {
        Ok(Entity::find().order_by_desc(Column::Id).one(db).await?)
    }

    /// # Errors
    ///
    /// `EntityNotFound` for an unknown id, or a DB error.
    pub async fn find_by_id(db: &DatabaseConnection, id: i64) -> ModelResult<Self> {
        Entity::find_by_id(id)
            .one(db)
            .await?
            .ok_or(ModelError::EntityNotFound)
    }

    async fn find_active<C: ConnectionTrait>(db: &C) -> ModelResult<Option<Self>> {
        Ok(Entity::find()
            .filter(Column::ActiveGuard.eq(ACTIVE_GUARD))
            .one(db)
            .await?)
    }

    /// Queues a scan unless one is already queued or running. The unique index
    /// on `active_guard` is what makes this race-free.
    ///
    /// # Errors
    ///
    /// On a DB error that is not a lost race.
    pub async fn start(
        db: &DatabaseConnection,
        trigger: &str,
        requested_by: Option<i64>,
    ) -> ModelResult<StartOutcome> {
        if let Some(active) = Self::find_active(db).await? {
            if now() - active.started_at < STALE_AFTER {
                return Ok(StartOutcome::AlreadyActive(active));
            }
            tracing::warn!(run_id = active.id, "failing abandoned security scan");
            active
                .into_active_model()
                .finish(
                    db,
                    RunStatus::Failed,
                    Totals::default(),
                    &["abandoned: the worker stopped before finishing".to_string()],
                )
                .await?;
        }

        let inserted = ActiveModel {
            status: ActiveValue::Set(RunStatus::Queued.as_str().to_string()),
            trigger: ActiveValue::Set(trigger.to_string()),
            requested_by: ActiveValue::Set(requested_by),
            started_at: ActiveValue::Set(now()),
            components: ActiveValue::Set(0),
            components_refreshed: ActiveValue::Set(0),
            kev_updated: ActiveValue::Set(0),
            opened: ActiveValue::Set(0),
            reopened: ActiveValue::Set(0),
            resolved: ActiveValue::Set(0),
            open_total: ActiveValue::Set(0),
            errors: ActiveValue::Set(serde_json::json!([])),
            active_guard: ActiveValue::Set(Some(ACTIVE_GUARD.to_string())),
            ..Default::default()
        }
        .insert(db)
        .await;

        match inserted {
            Ok(run) => Ok(StartOutcome::Started(run)),
            Err(err) => Self::find_active(db).await?.map_or_else(
                || Err(err.into()),
                |active| Ok(StartOutcome::AlreadyActive(active)),
            ),
        }
    }
}

impl ActiveModel {
    /// # Errors
    ///
    /// On a DB error.
    pub async fn mark_running(mut self, db: &DatabaseConnection) -> ModelResult<Model> {
        self.status = ActiveValue::Set(RunStatus::Running.as_str().to_string());
        Ok(self.update(db).await?)
    }

    /// Ends the run, records what it did and releases the guard.
    ///
    /// # Errors
    ///
    /// On a DB error.
    pub async fn finish(
        mut self,
        db: &DatabaseConnection,
        status: RunStatus,
        totals: Totals,
        errors: &[String],
    ) -> ModelResult<Model> {
        self.status = ActiveValue::Set(status.as_str().to_string());
        self.finished_at = ActiveValue::Set(Some(now()));
        self.components = ActiveValue::Set(count(totals.components));
        self.components_refreshed = ActiveValue::Set(count(totals.components_refreshed));
        self.kev_updated = ActiveValue::Set(count(totals.kev_updated));
        self.opened = ActiveValue::Set(count(totals.opened));
        self.reopened = ActiveValue::Set(count(totals.reopened));
        self.resolved = ActiveValue::Set(count(totals.resolved));
        self.open_total = ActiveValue::Set(count(totals.open_total));
        let kept: Vec<&String> = errors.iter().take(MAX_STORED_ERRORS).collect();
        self.errors =
            ActiveValue::Set(serde_json::to_value(kept).unwrap_or_else(|_| serde_json::json!([])));
        self.active_guard = ActiveValue::Set(None);
        Ok(self.update(db).await?)
    }
}
