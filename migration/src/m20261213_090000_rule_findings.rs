use loco_rs::schema::*;
use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, m: &SchemaManager) -> Result<(), DbErr> {
        create_table(
            m,
            "rule_findings",
            &[
                ("id", ColType::PkAuto),
                ("rule_id", ColType::String),
                ("severity", ColType::String),
                ("title", ColType::String),
                ("detail", ColType::Text),
                ("evidence", ColType::Json),
                ("first_seen_at", ColType::TimestampWithTimeZone),
                ("last_seen_at", ColType::TimestampWithTimeZone),
                ("resolved_at", ColType::TimestampWithTimeZoneNull),
            ],
            &[("resource", "")],
        )
        .await?;
        m.create_index(
            Index::create()
                .name("idx-rule_findings-identity")
                .table(Alias::new("rule_findings"))
                .col(Alias::new("resource_id"))
                .col(Alias::new("rule_id"))
                .unique()
                .to_owned(),
        )
        .await?;
        m.create_index(
            Index::create()
                .name("idx-rule_findings-resolved_at")
                .table(Alias::new("rule_findings"))
                .col(Alias::new("resolved_at"))
                .to_owned(),
        )
        .await
    }

    async fn down(&self, m: &SchemaManager) -> Result<(), DbErr> {
        drop_table(m, "rule_findings").await
    }
}
