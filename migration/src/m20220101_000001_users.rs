use loco_rs::schema::*;
use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, m: &SchemaManager) -> Result<(), DbErr> {
        create_table(
            m,
            "users",
            &[
                ("id", ColType::PkAuto),
                ("pid", ColType::UuidUniq),
                ("email", ColType::StringUniq),
                ("username", ColType::StringNull),
                ("name", ColType::String),
                ("password_hash", ColType::StringNull),
                ("role", ColType::StringWithDefault("viewer".to_string())),
                ("entra_oid", ColType::StringNull),
                ("entra_tid", ColType::StringNull),
                ("reset_token", ColType::StringNull),
                ("reset_sent_at", ColType::TimestampWithTimeZoneNull),
                ("last_sign_in_at", ColType::TimestampWithTimeZoneNull),
                ("disabled_at", ColType::TimestampWithTimeZoneNull),
            ],
            &[],
        )
        .await?;

        // Nullable unique columns: both SQLite and Postgres allow many NULLs
        // under a unique index, which is what SSO-only and local-only users need.
        for column in ["username", "entra_oid", "reset_token"] {
            m.create_index(
                Index::create()
                    .name(format!("idx-users-{column}"))
                    .table(Alias::new("users"))
                    .col(Alias::new(column))
                    .unique()
                    .to_owned(),
            )
            .await?;
        }
        Ok(())
    }

    async fn down(&self, m: &SchemaManager) -> Result<(), DbErr> {
        drop_table(m, "users").await?;
        Ok(())
    }
}
