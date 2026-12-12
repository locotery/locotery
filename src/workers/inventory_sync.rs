use loco_rs::prelude::*;
use serde::{Deserialize, Serialize};

use crate::services::aws::inventory;

pub struct Worker {
    pub ctx: AppContext,
}

#[derive(Deserialize, Debug, Serialize)]
pub struct WorkerArgs {
    pub run_id: i64,
}

#[async_trait]
impl BackgroundWorker<WorkerArgs> for Worker {
    fn build(ctx: &AppContext) -> Self {
        Self { ctx: ctx.clone() }
    }

    fn class_name() -> String {
        "InventorySync".to_string()
    }

    async fn perform(&self, args: WorkerArgs) -> Result<()> {
        inventory::run(&self.ctx, args.run_id).await?;
        super::security_scan::queue_after_sync(&self.ctx, args.run_id).await;
        Ok(())
    }
}
