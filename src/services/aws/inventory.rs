//! Runs an inventory sync: every collector, in every configured region of
//! every stack, each applied to the database as one independent scope.
//!
//! A scope whose collector fails is recorded as an error and **not applied**:
//! applying an incomplete listing would soft-delete everything it missed.

use std::{collections::HashMap, time::Duration};

use futures::{StreamExt, future::BoxFuture, stream};
use loco_rs::prelude::*;

use super::{
    access::{AccountAccess, base_config},
    collector::{CollectContext, CollectError, CollectResult, Collector, GLOBAL_REGION},
    collectors,
};
use crate::{
    models::{
        accounts,
        resources::{self, ScanOutcome, ScanScope},
        sync_runs::{self, RunStatus, ScopeError, final_status, now},
    },
    settings::Settings,
};

const COLLECTOR_TIMEOUT: Duration = Duration::from_mins(5);

/// One collector against one account and region.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopeJob {
    pub stack: String,
    pub account_id: String,
    /// `None` for a global service.
    pub region: Option<String>,
    pub service: &'static str,
}

impl ScopeJob {
    #[must_use]
    pub fn label(&self) -> String {
        format!(
            "{}/{}/{}",
            self.stack,
            self.region.as_deref().unwrap_or(GLOBAL_REGION),
            self.service
        )
    }
}

#[must_use]
pub fn plan(accounts: &[accounts::Model], collectors: &[Box<dyn Collector>]) -> Vec<ScopeJob> {
    let mut jobs = Vec::new();
    for stack in accounts.iter().filter(|a| a.enabled) {
        for collector in collectors {
            let regions: Vec<Option<String>> = if collector.is_global() {
                vec![None]
            } else {
                stack.region_list().into_iter().map(Some).collect()
            };
            jobs.extend(regions.into_iter().map(|region| ScopeJob {
                stack: stack.name.clone(),
                account_id: stack.account_id.clone(),
                region,
                service: collector.service(),
            }));
        }
    }
    jobs
}

/// Fetches one scope's resources. Boxed so the sync can be driven by a fake in
/// tests.
pub type Fetch<'a> = dyn Fn(ScopeJob) -> BoxFuture<'a, CollectResult> + Send + Sync + 'a;

/// Applies every scope's result and finishes `run`.
///
/// # Errors
///
/// On a DB error updating the run itself. A scope's DB error is recorded on
/// the run instead, so one bad scope does not end the sync.
pub async fn run_scopes(
    db: &DatabaseConnection,
    run: sync_runs::Model,
    jobs: Vec<ScopeJob>,
    concurrency: usize,
    fetch: &Fetch<'_>,
) -> ModelResult<sync_runs::Model> {
    let total = jobs.len();
    let run = run.into_active_model().mark_running(db, total).await?;
    let run_id = run.id;

    let mut results = stream::iter(jobs)
        .map(|job| async move {
            let outcome = fetch(job.clone()).await;
            (job, outcome)
        })
        .buffer_unordered(concurrency.max(1));

    let mut totals = ScanOutcome::default();
    let mut errors: Vec<ScopeError> = Vec::new();
    let mut done = 0;
    let mut latest = run;

    while let Some((job, outcome)) = results.next().await {
        done += 1;
        let applied = match outcome {
            Ok(found) => {
                let scope = ScanScope {
                    account_id: &job.account_id,
                    stack: &job.stack,
                    region: job.region.as_deref(),
                    service: job.service,
                };
                resources::Model::apply_scan(db, Some(run_id), scope, found, now())
                    .await
                    .map_err(|e| e.to_string())
            }
            Err(err) => Err(err.to_string()),
        };
        match applied {
            Ok(scan) => totals.add(scan),
            Err(message) => {
                tracing::warn!(scope = %job.label(), %message, "inventory scope failed");
                errors.push(ScopeError {
                    scope: job.label(),
                    message,
                });
            }
        }
        latest = latest
            .into_active_model()
            .record_progress(db, done, totals, &errors)
            .await?;
    }

    let status = final_status(total, errors.len());
    tracing::info!(
        run_id,
        status = status.as_str(),
        seen = totals.seen,
        errors = errors.len(),
        "inventory sync finished"
    );
    latest
        .into_active_model()
        .finish(status, &errors)
        .await_with(db)
        .await
}

async fn fail_run(db: &DatabaseConnection, run_id: i64, message: &str) {
    let result = async {
        let run = sync_runs::Model::find_by_id(db, run_id).await?;
        run.into_active_model()
            .finish(
                RunStatus::Failed,
                &[ScopeError {
                    scope: "run".to_string(),
                    message: message.to_string(),
                }],
            )
            .await_with(db)
            .await
    }
    .await;
    if let Err(err) = result {
        tracing::error!(run_id, %err, "could not mark the sync run as failed");
    }
}

/// Runs queued sync `run_id` against the real AWS accounts.
///
/// # Errors
///
/// When the run cannot be loaded or its bookkeeping cannot be written. The run
/// is marked failed on a best-effort basis first.
pub async fn run(ctx: &AppContext, run_id: i64) -> Result<()> {
    let outcome = execute(ctx, run_id).await;
    if let Err(err) = &outcome {
        fail_run(&ctx.db, run_id, &err.to_string()).await;
    }
    outcome
}

async fn execute(ctx: &AppContext, run_id: i64) -> Result<()> {
    let settings = Settings::from_context(ctx)?;
    if !settings.aws.enabled {
        return Err(Error::string(
            "AWS inventory is disabled (settings.aws.enabled is false)",
        ));
    }
    let run = sync_runs::Model::find_by_id(&ctx.db, run_id).await?;
    let accounts = accounts::Model::list_enabled(&ctx.db).await?;
    if accounts.is_empty() {
        return Err(Error::string(
            "no accounts to sync: add one under Admin > Accounts",
        ));
    }
    let collectors = collectors::all();
    let jobs = plan(&accounts, &collectors);

    let base = base_config(&settings.aws.sts_region).await;
    let mut accesses: HashMap<String, AccountAccess> = HashMap::new();
    for stack in &accounts {
        accesses.insert(
            stack.name.clone(),
            AccountAccess::assume(&base, &settings.aws, stack).await,
        );
    }
    let by_service: HashMap<&str, &dyn Collector> = collectors
        .iter()
        .map(|c| (c.service(), c.as_ref()))
        .collect();
    let sts_region = settings.aws.sts_region.clone();

    let fetch = |job: ScopeJob| -> BoxFuture<'_, CollectResult> {
        let access = accesses.get(&job.stack);
        let collector = by_service.get(job.service).copied();
        let (base, sts_region) = (&base, &sts_region);
        Box::pin(async move {
            let (Some(access), Some(collector)) = (access, collector) else {
                return Err(CollectError(
                    "scope has no account access or collector".to_string(),
                ));
            };
            let region = job.region.as_deref().unwrap_or(GLOBAL_REGION);
            let config = access.sdk_config(base, job.region.as_deref().unwrap_or(sts_region));
            let scan = CollectContext {
                config: &config,
                account_id: &job.account_id,
                region,
            };
            tokio::time::timeout(COLLECTOR_TIMEOUT, collector.collect(&scan))
                .await
                .unwrap_or_else(|_| {
                    Err(CollectError(format!(
                        "timed out after {COLLECTOR_TIMEOUT:?}"
                    )))
                })
        })
    };

    run_scopes(&ctx.db, run, jobs, settings.aws.max_concurrency, &fetch).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn account(
        id: i64,
        name: &str,
        account_id: &str,
        regions: &[&str],
        enabled: bool,
    ) -> accounts::Model {
        let now = chrono::Utc::now().into();
        accounts::Model {
            created_at: now,
            updated_at: now,
            id,
            name: name.to_string(),
            account_id: account_id.to_string(),
            color: "#000000".to_string(),
            regions: serde_json::json!(regions),
            enabled,
            discovered_from: None,
        }
    }

    fn accounts() -> Vec<accounts::Model> {
        vec![
            account(
                1,
                "dev",
                "111111111111",
                &["eu-central-1", "eu-west-1"],
                true,
            ),
            account(2, "prod", "222222222222", &["eu-central-1"], true),
            account(3, "retired", "333333333333", &["eu-central-1"], false),
        ]
    }

    #[test]
    fn plan_scans_regional_services_per_region_and_global_ones_once() {
        let collectors = collectors::all();
        let global = collectors.iter().filter(|c| c.is_global()).count();
        let regional = collectors.len() - global;
        let jobs = plan(&accounts(), &collectors);
        // dev: 2 regions, prod: 1 region; the disabled account is skipped.
        assert_eq!(jobs.len(), (global * 2) + regional * 3);

        let iam: Vec<_> = jobs.iter().filter(|j| j.service == "iam").collect();
        assert_eq!(iam.len(), 2);
        assert!(iam.iter().all(|j| j.region.is_none()));
        assert_eq!(iam[0].label(), "dev/global/iam");
        assert!(jobs.iter().any(|j| j.label() == "dev/eu-west-1/ec2"));
        assert!(jobs.iter().all(|j| j.stack != "retired"));
        assert_eq!(plan(&[], &collectors), Vec::new());
    }
}
