use loco_rs::prelude::*;

use crate::{
    models::scan_runs::{self, StartOutcome},
    services::security::scan::{self, NvdRefresh},
};

pub struct SecurityScan;
#[async_trait]
impl Task for SecurityScan {
    fn task(&self) -> TaskInfo {
        TaskInfo {
            name: "security:scan".to_string(),
            detail: "Refresh CVE data from NVD and CISA KEV, then match it against the inventory, in this process. Exits 0 if a scan is already running.\nA scan also runs after every inventory sync.\nUsage:\ncargo loco task security:scan".to_string(),
        }
    }

    async fn run(&self, ctx: &AppContext, _vars: &task::Vars) -> Result<()> {
        match scan_runs::Model::start(&ctx.db, "cli", None).await? {
            StartOutcome::AlreadyActive(run) => {
                println!(
                    "A scan is already {} (run {}); nothing to do.",
                    run.status, run.id
                );
            }
            StartOutcome::Started(run) => {
                let id = run.id;
                let outcome = scan::run(ctx, id, NvdRefresh::RespectAge).await;
                let run = scan_runs::Model::find_by_id(&ctx.db, id).await?;
                println!(
                    "Scan {id}: {} - {} components ({} refreshed from NVD), {} KEV flags changed",
                    run.status, run.components, run.components_refreshed, run.kev_updated
                );
                println!(
                    "Findings: {} opened, {} reopened, {} resolved, {} open in total",
                    run.opened, run.reopened, run.resolved, run.open_total
                );
                for error in run.error_messages() {
                    println!("  ! {error}");
                }
                outcome?;
            }
        }
        Ok(())
    }
}
