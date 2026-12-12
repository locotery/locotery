use loco_rs::schema::*;
use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, m: &SchemaManager) -> Result<(), DbErr> {
        create_table(
            m,
            "scan_runs",
            &[
                ("id", ColType::PkAuto),
                ("status", ColType::String),
                ("trigger", ColType::String),
                ("requested_by", ColType::BigIntegerNull),
                ("started_at", ColType::TimestampWithTimeZone),
                ("finished_at", ColType::TimestampWithTimeZoneNull),
                ("components", ColType::BigIntegerWithDefault(0)),
                ("components_refreshed", ColType::BigIntegerWithDefault(0)),
                ("kev_updated", ColType::BigIntegerWithDefault(0)),
                ("opened", ColType::BigIntegerWithDefault(0)),
                ("reopened", ColType::BigIntegerWithDefault(0)),
                ("resolved", ColType::BigIntegerWithDefault(0)),
                ("open_total", ColType::BigIntegerWithDefault(0)),
                ("errors", ColType::Json),
                ("active_guard", ColType::StringNull),
            ],
            &[],
        )
        .await?;

        // Same race-free "one active run" guard as `sync_runs`: a constant
        // while queued or running, NULL afterwards, and NULLs never collide.
        m.create_index(
            Index::create()
                .name("idx-scan_runs-active_guard")
                .table(Alias::new("scan_runs"))
                .col(Alias::new("active_guard"))
                .unique()
                .to_owned(),
        )
        .await
    }

    async fn down(&self, m: &SchemaManager) -> Result<(), DbErr> {
        drop_table(m, "scan_runs").await
    }
}
