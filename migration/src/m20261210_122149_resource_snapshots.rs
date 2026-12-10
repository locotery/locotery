use loco_rs::schema::*;
use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, m: &SchemaManager) -> Result<(), DbErr> {
        create_table(
            m,
            "resource_snapshots",
            &[
                ("id", ColType::PkAuto),
                ("sync_run_id", ColType::BigIntegerNull),
                ("change_kind", ColType::String),
                ("name", ColType::StringNull),
                ("tags", ColType::Json),
                ("metadata", ColType::Json),
                ("metadata_hash", ColType::String),
                ("captured_at", ColType::TimestampWithTimeZone),
            ],
            &[("resource", "")],
        )
        .await?;

        m.create_index(
            Index::create()
                .name("idx-resource_snapshots-resource_captured")
                .table(Alias::new("resource_snapshots"))
                .col(Alias::new("resource_id"))
                .col(Alias::new("captured_at"))
                .to_owned(),
        )
        .await?;
        Ok(())
    }

    async fn down(&self, m: &SchemaManager) -> Result<(), DbErr> {
        drop_table(m, "resource_snapshots").await
    }
}
