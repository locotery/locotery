use loco_rs::prelude::*;
use serde::{Deserialize, Serialize};

use crate::{
    models::{
        scan_runs::{self, StartOutcome, Totals},
        sync_runs::{self, RunStatus},
    },
    services::security::scan::{self, NvdRefresh},
    settings::Settings,
};

pub struct Worker {
    pub ctx: AppContext,
}

#[derive(Deserialize, Debug, Serialize)]
pub struct WorkerArgs {
    pub run_id: i64,
    #[serde(default)]
    pub nvd: NvdRefresh,
}

#[async_trait]
impl BackgroundWorker<WorkerArgs> for Worker {
    fn build(ctx: &AppContext) -> Self {
        Self { ctx: ctx.clone() }
    }

    fn class_name() -> String {
        "SecurityScan".to_string()
    }

    async fn perform(&self, args: WorkerArgs) -> Result<()> {
        scan::run(&self.ctx, args.run_id, args.nvd).await
    }
}

/// Hands an already started scan to the queue. When it cannot be queued the
/// run is failed, so its guard does not block the next scan.
///
/// # Errors
///
/// On a DB error while recording the failure.
pub async fn enqueue(ctx: &AppContext, run: scan_runs::Model, nvd: NvdRefresh) -> Result<()> {
    let run_id = run.id;
    if let Err(err) = Worker::perform_later(ctx, WorkerArgs { run_id, nvd }).await {
        tracing::error!(run_id, %err, "could not queue the security scan");
        let current = scan_runs::Model::find_by_id(&ctx.db, run_id).await?;
        if current.is_active() {
            current
                .into_active_model()
                .finish(
                    &ctx.db,
                    RunStatus::Failed,
                    Totals::default(),
                    &[format!("could not queue the scan: {err}")],
                )
                .await?;
        }
    }
    Ok(())
}

/// A sync that failed outright changed nothing, so there is nothing new to
/// scan; a partial one did, and the data it did collect is worth checking.
async fn scan_follows(ctx: &AppContext, sync_run_id: i64) -> bool {
    let enabled = Settings::from_context(ctx).is_ok_and(|s| s.security.enabled);
    enabled
        && sync_runs::Model::find_by_id(&ctx.db, sync_run_id)
            .await
            .is_ok_and(|run| run.status != RunStatus::Failed.as_str())
}

/// Queues a scan after sync `sync_run_id`, for the inventory worker, whose
/// process stays alive to pick the job up. Problems are logged, never raised:
/// they must not fail the sync that just succeeded.
pub async fn queue_after_sync(ctx: &AppContext, sync_run_id: i64) {
    if !scan_follows(ctx, sync_run_id).await {
        return;
    }
    match scan_runs::Model::start(&ctx.db, "after-sync", None).await {
        Ok(StartOutcome::Started(run)) => {
            if let Err(err) = enqueue(ctx, run, NvdRefresh::RespectAge).await {
                tracing::error!(%err, "could not record the failed security scan queueing");
            }
        }
        Ok(StartOutcome::AlreadyActive(run)) => {
            tracing::info!(run_id = run.id, "a security scan is already active");
        }
        Err(err) => tracing::error!(%err, "could not start the security scan after a sync"),
    }
}

/// Scans in this process after sync `sync_run_id`.
///
/// For the CLI task, which exits as soon as it returns and so cannot leave the
/// scan to a queue. Returns the finished run, or `None` when no scan was due or
/// one is already active.
///
/// # Errors
///
/// On a DB error starting the run. A scan that itself fails is recorded on the
/// run and reported through it.
pub async fn run_after_sync(
    ctx: &AppContext,
    sync_run_id: i64,
) -> Result<Option<scan_runs::Model>> {
    if !scan_follows(ctx, sync_run_id).await {
        return Ok(None);
    }
    let StartOutcome::Started(run) = scan_runs::Model::start(&ctx.db, "after-sync", None).await?
    else {
        return Ok(None);
    };
    let run_id = run.id;
    if let Err(err) = scan::run(ctx, run_id, NvdRefresh::RespectAge).await {
        tracing::error!(run_id, %err, "security scan after a sync failed");
    }
    Ok(Some(scan_runs::Model::find_by_id(&ctx.db, run_id).await?))
}
