use loco_rs::schema::*;
use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, m: &SchemaManager) -> Result<(), DbErr> {
        create_table(
            m,
            "resources",
            &[
                ("id", ColType::PkAuto),
                ("account_id", ColType::String),
                ("stack", ColType::String),
                ("region", ColType::String),
                ("service", ColType::String),
                ("resource_type", ColType::String),
                ("arn", ColType::StringUniq),
                ("name", ColType::StringNull),
                ("tags", ColType::Json),
                ("metadata", ColType::Json),
                ("metadata_hash", ColType::String),
                ("first_seen_at", ColType::TimestampWithTimeZone),
                ("last_seen_at", ColType::TimestampWithTimeZone),
                ("deleted_at", ColType::TimestampWithTimeZoneNull),
            ],
            &[],
        )
        .await?;

        m.create_index(
            Index::create()
                .name("idx-resources-stack")
                .table(Alias::new("resources"))
                .col(Alias::new("stack"))
                .to_owned(),
        )
        .await?;

        m.create_index(
            Index::create()
                .name("idx-resources-service")
                .table(Alias::new("resources"))
                .col(Alias::new("service"))
                .to_owned(),
        )
        .await?;

        m.create_index(
            Index::create()
                .name("idx-resources-resource_type")
                .table(Alias::new("resources"))
                .col(Alias::new("resource_type"))
                .to_owned(),
        )
        .await?;

        m.create_index(
            Index::create()
                .name("idx-resources-scope")
                .table(Alias::new("resources"))
                .col(Alias::new("account_id"))
                .col(Alias::new("region"))
                .col(Alias::new("service"))
                .to_owned(),
        )
        .await?;

        m.create_index(
            Index::create()
                .name("idx-resources-deleted_at")
                .table(Alias::new("resources"))
                .col(Alias::new("deleted_at"))
                .to_owned(),
        )
        .await?;
        Ok(())
    }

    async fn down(&self, m: &SchemaManager) -> Result<(), DbErr> {
        drop_table(m, "resources").await
    }
}
