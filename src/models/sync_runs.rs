use chrono::{DateTime, Duration, FixedOffset, Local};
use loco_rs::prelude::*;
use serde::{Deserialize, Serialize};

pub use super::_entities::sync_runs::{self, ActiveModel, Entity, Model};
use super::resources::ScanOutcome;

pub type SyncRuns = Entity;

const ACTIVE_GUARD: &str = "active";
/// A run that has been queued or running this long is presumed dead (a crashed
/// worker never clears the guard), and is failed so the next sync can start.
const STALE_AFTER: Duration = Duration::hours(1);
const MAX_STORED_ERRORS: usize = 200;

#[async_trait::async_trait]
impl ActiveModelBehavior for ActiveModel {
    async fn before_save<C>(self, _db: &C, insert: bool) -> std::result::Result<Self, DbErr>
    where
        C: ConnectionTrait,
    {
        if !insert && self.updated_at.is_unchanged() {
            let mut this = self;
            this.updated_at = ActiveValue::Set(chrono::Utc::now().into());
            Ok(this)
        } else {
            Ok(self)
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunStatus {
    Queued,
    Running,
    Succeeded,
    Partial,
    Failed,
}

impl RunStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Running => "running",
            Self::Succeeded => "succeeded",
            Self::Partial => "partial",
            Self::Failed => "failed",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopeError {
    pub scope: String,
    pub message: String,
}

#[derive(Debug, Clone)]
pub enum StartOutcome {
    Started(Model),
    AlreadyActive(Model),
}

#[must_use]
pub fn now() -> DateTime<FixedOffset> {
    Local::now().into()
}

/// The status a finished run gets: clean, degraded, or nothing worked.
#[must_use]
pub const fn final_status(scopes_total: usize, error_count: usize) -> RunStatus {
    if error_count == 0 {
        RunStatus::Succeeded
    } else if error_count >= scopes_total {
        RunStatus::Failed
    } else {
        RunStatus::Partial
    }
}

impl Model {
    #[must_use]
    pub const fn is_active(&self) -> bool {
        self.active_guard.is_some()
    }

    #[must_use]
    pub fn scope_errors(&self) -> Vec<ScopeError> {
        serde_json::from_value(self.errors.clone()).unwrap_or_default()
    }

    /// # Errors
    ///
    /// On a DB error.
    pub async fn latest(db: &DatabaseConnection) -> ModelResult<Option<Self>> {
        Ok(Entity::find()
            .order_by_desc(sync_runs::Column::Id)
            .one(db)
            .await?)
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
            .filter(sync_runs::Column::ActiveGuard.eq(ACTIVE_GUARD))
            .one(db)
            .await?)
    }

    /// Queues a run unless one is already queued or running. The unique index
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
            tracing::warn!(run_id = active.id, "failing abandoned sync run");
            active
                .into_active_model()
                .finish(
                    RunStatus::Failed,
                    &[ScopeError {
                        scope: "run".to_string(),
                        message: "abandoned: the worker stopped before finishing".to_string(),
                    }],
                )
                .await_with(db)
                .await?;
        }

        let inserted = ActiveModel {
            status: ActiveValue::Set(RunStatus::Queued.as_str().to_string()),
            trigger: ActiveValue::Set(trigger.to_string()),
            requested_by: ActiveValue::Set(requested_by),
            started_at: ActiveValue::Set(now()),
            resources_seen: ActiveValue::Set(0),
            created_count: ActiveValue::Set(0),
            changed_count: ActiveValue::Set(0),
            deleted_count: ActiveValue::Set(0),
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

/// A finishing update that still needs a connection, so `start` can build it
/// without borrowing `db` twice.
pub struct PendingUpdate(ActiveModel);

impl PendingUpdate {
    /// # Errors
    ///
    /// On a DB error.
    pub async fn await_with(self, db: &DatabaseConnection) -> ModelResult<Model> {
        Ok(self.0.update(db).await?)
    }
}

impl ActiveModel {
    /// # Errors
    ///
    /// On a DB error.
    pub async fn mark_running(
        mut self,
        db: &DatabaseConnection,
        scopes_total: usize,
    ) -> ModelResult<Model> {
        self.status = ActiveValue::Set(RunStatus::Running.as_str().to_string());
        self.scopes_total = ActiveValue::Set(count(scopes_total));
        self.scopes_done = ActiveValue::Set(0);
        Ok(self.update(db).await?)
    }

    /// Records the totals so far, for the polling progress bar.
    ///
    /// # Errors
    ///
    /// On a DB error.
    pub async fn record_progress(
        mut self,
        db: &DatabaseConnection,
        scopes_done: usize,
        totals: ScanOutcome,
        errors: &[ScopeError],
    ) -> ModelResult<Model> {
        self.scopes_done = ActiveValue::Set(count(scopes_done));
        self.resources_seen = ActiveValue::Set(count(totals.seen));
        self.created_count = ActiveValue::Set(count(totals.created + totals.restored));
        self.changed_count = ActiveValue::Set(count(totals.changed));
        self.deleted_count = ActiveValue::Set(count(totals.deleted));
        self.errors = ActiveValue::Set(errors_json(errors));
        Ok(self.update(db).await?)
    }

    /// Ends the run and releases the guard.
    #[must_use]
    pub fn finish(mut self, status: RunStatus, errors: &[ScopeError]) -> PendingUpdate {
        self.status = ActiveValue::Set(status.as_str().to_string());
        self.finished_at = ActiveValue::Set(Some(now()));
        self.errors = ActiveValue::Set(errors_json(errors));
        self.active_guard = ActiveValue::Set(None);
        PendingUpdate(self)
    }
}

/// A count for a `BIGINT` column; saturates rather than wrapping.
fn count(n: usize) -> i64 {
    i64::try_from(n).unwrap_or(i64::MAX)
}

fn errors_json(errors: &[ScopeError]) -> serde_json::Value {
    let kept: Vec<&ScopeError> = errors.iter().take(MAX_STORED_ERRORS).collect();
    serde_json::to_value(kept).unwrap_or_else(|_| serde_json::json!([]))
}

impl Entity {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn final_status_distinguishes_clean_degraded_and_dead() {
        assert_eq!(final_status(10, 0), RunStatus::Succeeded);
        assert_eq!(final_status(10, 3), RunStatus::Partial);
        assert_eq!(final_status(10, 10), RunStatus::Failed);
        assert_eq!(final_status(0, 0), RunStatus::Succeeded);
    }
}
