use async_trait::async_trait;
use loco_rs::{
    Result,
    app::{AppContext, Hooks, Initializer},
    bgworker::{BackgroundWorker, Queue},
    boot::{BootResult, StartMode, create_app},
    config::Config,
    controller::AppRoutes,
    db::{self, truncate_table},
    environment::Environment,
    task::Tasks,
};
use migration::Migrator;
use std::path::Path;

use std::sync::Arc;

use crate::{
    controllers, initializers,
    models::_entities::{
        component_lookups, cve_ranges, cve_records, findings, resource_snapshots, resources,
        rule_findings, scan_runs, sync_runs, users,
    },
    services::auth::entra::EntraClient,
    settings::Settings,
    tasks,
};

pub struct App;
#[async_trait]
impl Hooks for App {
    fn app_name() -> &'static str {
        env!("CARGO_CRATE_NAME")
    }

    fn app_version() -> String {
        format!(
            "{} ({})",
            env!("CARGO_PKG_VERSION"),
            option_env!("BUILD_SHA")
                .or(option_env!("GITHUB_SHA"))
                .unwrap_or("dev")
        )
    }

    async fn boot(
        mode: StartMode,
        environment: &Environment,
        config: Config,
    ) -> Result<BootResult> {
        Box::pin(create_app::<Self, Migrator>(mode, environment, config)).await
    }

    async fn after_context(ctx: AppContext) -> Result<AppContext> {
        let settings = Settings::from_config(&ctx.config)?;
        if let Some(entra) = settings.enabled_entra() {
            let client = EntraClient::new(entra.clone())
                .map_err(|e| loco_rs::Error::string(&e.to_string()))?;
            ctx.shared_store.insert(Arc::new(client));
        }
        ctx.shared_store.insert(settings);
        Ok(ctx)
    }

    async fn initializers(_ctx: &AppContext) -> Result<Vec<Box<dyn Initializer>>> {
        Ok(vec![Box::new(
            initializers::view_engine::ViewEngineInitializer,
        )])
    }

    fn routes(_ctx: &AppContext) -> AppRoutes {
        AppRoutes::with_default_routes() // controller routes below
            .add_route(controllers::admin_accounts::routes())
            .add_route(controllers::inventory::routes())
            .add_route(controllers::security::routes())
            .add_route(controllers::admin_users::routes())
            .add_route(controllers::dashboard::routes())
            .add_route(controllers::passwords::routes())
            .add_route(controllers::entra::routes())
            .add_route(controllers::sessions::routes())
    }
    async fn connect_workers(ctx: &AppContext, queue: &Queue) -> Result<()> {
        queue
            .register(crate::workers::inventory_sync::Worker::build(ctx))
            .await?;
        queue
            .register(crate::workers::security_scan::Worker::build(ctx))
            .await?;
        Ok(())
    }

    #[allow(unused_variables)]
    fn register_tasks(tasks: &mut Tasks) {
        tasks.register(tasks::user_role::UserRole);
        tasks.register(tasks::inventory_sync::InventorySync);
        tasks.register(tasks::security_scan::SecurityScan);
        // tasks-inject (do not remove)
        tasks.register(tasks::user_create::UserCreate);
        tasks.register(tasks::user_delete::UserDelete);
    }
    async fn truncate(ctx: &AppContext) -> Result<()> {
        truncate_table(&ctx.db, rule_findings::Entity).await?;
        truncate_table(&ctx.db, scan_runs::Entity).await?;
        truncate_table(&ctx.db, findings::Entity).await?;
        truncate_table(&ctx.db, component_lookups::Entity).await?;
        truncate_table(&ctx.db, cve_ranges::Entity).await?;
        truncate_table(&ctx.db, cve_records::Entity).await?;
        truncate_table(&ctx.db, resource_snapshots::Entity).await?;
        truncate_table(&ctx.db, resources::Entity).await?;
        truncate_table(&ctx.db, sync_runs::Entity).await?;
        truncate_table(&ctx.db, users::Entity).await?;
        Ok(())
    }
    async fn seed(ctx: &AppContext, base: &Path) -> Result<()> {
        db::seed::<users::ActiveModel>(&ctx.db, &base.join("users.yaml").display().to_string())
            .await?;
        Ok(())
    }
}
