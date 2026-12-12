use loco_rs::prelude::*;

use crate::{
    models::sync_runs::{self, StartOutcome},
    services::aws::inventory,
    workers::security_scan,
};

pub struct InventorySync;
#[async_trait]
impl Task for InventorySync {
    fn task(&self) -> TaskInfo {
        TaskInfo {
            name: "inventory:sync".to_string(),
            detail: "Sync the AWS inventory of every stack now, in this process. Exits 0 if a sync is already running.\nUsage:\ncargo loco task inventory:sync [trigger:schedule]".to_string(),
        }
    }

    async fn run(&self, ctx: &AppContext, vars: &task::Vars) -> Result<()> {
        let trigger = vars.cli_arg("trigger").unwrap_or("cli");
        match sync_runs::Model::start(&ctx.db, trigger, None).await? {
            StartOutcome::AlreadyActive(run) => {
                println!(
                    "A sync is already {} (run {}); nothing to do.",
                    run.status, run.id
                );
            }
            StartOutcome::Started(run) => {
                let id = run.id;
                inventory::run(ctx, id).await?;
                let run = sync_runs::Model::find_by_id(&ctx.db, id).await?;
                println!(
                    "Run {id}: {} - {} resources seen, {} created, {} changed, {} deleted, {} scope errors",
                    run.status,
                    run.resources_seen,
                    run.created_count,
                    run.changed_count,
                    run.deleted_count,
                    run.scope_errors().len()
                );
                for error in run.scope_errors().iter().take(10) {
                    println!("  ! {}: {}", error.scope, error.message);
                }
                if let Some(scan) = security_scan::run_after_sync(ctx, id).await? {
                    println!(
                        "Security scan {}: {} - {} opened, {} resolved, {} open in total",
                        scan.id, scan.status, scan.opened, scan.resolved, scan.open_total
                    );
                    for error in scan.error_messages() {
                        println!("  ! {error}");
                    }
                }
            }
        }
        Ok(())
    }
}
