#![allow(elided_lifetimes_in_paths)]
#![allow(clippy::wildcard_imports)]
pub use sea_orm_migration::prelude::*;
mod m20220101_000001_users;

mod m20261210_122012_resources;
mod m20261210_122058_sync_runs;
mod m20261210_122149_resource_snapshots;
mod m20261210_150258_accounts;
mod m20261212_180000_security;
mod m20261212_200000_scan_runs;
mod m20261213_090000_rule_findings;
pub struct Migrator;

#[async_trait::async_trait]
impl MigratorTrait for Migrator {
    fn migrations() -> Vec<Box<dyn MigrationTrait>> {
        vec![
            Box::new(m20220101_000001_users::Migration),
            Box::new(m20261210_122012_resources::Migration),
            Box::new(m20261210_122058_sync_runs::Migration),
            Box::new(m20261210_122149_resource_snapshots::Migration),
            Box::new(m20261210_150258_accounts::Migration),
            Box::new(m20261212_180000_security::Migration),
            Box::new(m20261212_200000_scan_runs::Migration),
            Box::new(m20261213_090000_rule_findings::Migration),
            // inject-above (do not remove this comment)
        ]
    }
}
