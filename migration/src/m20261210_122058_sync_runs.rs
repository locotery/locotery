use loco_rs::schema::*;
use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, m: &SchemaManager) -> Result<(), DbErr> {
        create_table(
            m,
            "sync_runs",
            &[
                ("id", ColType::PkAuto),
                ("status", ColType::String),
                ("trigger", ColType::String),
                ("requested_by", ColType::BigIntegerNull),
                ("started_at", ColType::TimestampWithTimeZone),
                ("finished_at", ColType::TimestampWithTimeZoneNull),
                ("resources_seen", ColType::BigInteger),
                ("created_count", ColType::BigInteger),
                ("changed_count", ColType::BigInteger),
                ("deleted_count", ColType::BigInteger),
                ("errors", ColType::Json),
                ("scopes_total", ColType::BigIntegerWithDefault(0)),
                ("scopes_done", ColType::BigIntegerWithDefault(0)),
                ("active_guard", ColType::StringNull),
            ],
            &[],
        )
        .await?;

        // `active_guard` holds a constant while a run is queued or running and
        // NULL once it finishes. Both SQLite and Postgres allow many NULLs under
        // a unique index, so this admits at most one active run, race-free.
        m.create_index(
            Index::create()
                .name("idx-sync_runs-active_guard")
                .table(Alias::new("sync_runs"))
                .col(Alias::new("active_guard"))
                .unique()
                .to_owned(),
        )
        .await
    }

    async fn down(&self, m: &SchemaManager) -> Result<(), DbErr> {
        drop_table(m, "sync_runs").await
    }
}
