use loco_rs::schema::*;
use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

async fn create_cve_records(m: &SchemaManager<'_>) -> Result<(), DbErr> {
    create_table(
        m,
        "cve_records",
        &[
            ("id", ColType::PkAuto),
            ("cve_id", ColType::StringUniq),
            ("description", ColType::Text),
            ("cvss_score", ColType::DoubleNull),
            ("severity", ColType::StringNull),
            ("published_at", ColType::TimestampWithTimeZoneNull),
            ("modified_at", ColType::TimestampWithTimeZoneNull),
            ("kev", ColType::BooleanWithDefault(false)),
            ("kev_due_date", ColType::StringNull),
            ("kev_ransomware", ColType::BooleanWithDefault(false)),
        ],
        &[],
    )
    .await
}

/// Named `cve_ranges` because `create_table` pluralizes: a singular name would
/// create a table that the index statements below do not find.
async fn create_cve_ranges(m: &SchemaManager<'_>) -> Result<(), DbErr> {
    create_table(
        m,
        "cve_ranges",
        &[
            ("id", ColType::PkAuto),
            ("cve_id", ColType::String),
            ("vendor", ColType::String),
            ("product", ColType::String),
            ("exact", ColType::StringNull),
            ("start_including", ColType::StringNull),
            ("start_excluding", ColType::StringNull),
            ("end_including", ColType::StringNull),
            ("end_excluding", ColType::StringNull),
        ],
        &[],
    )
    .await?;
    m.create_index(
        Index::create()
            .name("idx-cve_ranges-product")
            .table(Alias::new("cve_ranges"))
            .col(Alias::new("vendor"))
            .col(Alias::new("product"))
            .to_owned(),
    )
    .await?;
    m.create_index(
        Index::create()
            .name("idx-cve_ranges-cve_id")
            .table(Alias::new("cve_ranges"))
            .col(Alias::new("cve_id"))
            .to_owned(),
    )
    .await
}

async fn create_component_lookups(m: &SchemaManager<'_>) -> Result<(), DbErr> {
    create_table(
        m,
        "component_lookups",
        &[
            ("id", ColType::PkAuto),
            ("vendor", ColType::String),
            ("product", ColType::String),
            ("version", ColType::String),
            ("fetched_at", ColType::TimestampWithTimeZone),
            ("candidate_count", ColType::BigInteger),
        ],
        &[],
    )
    .await?;
    m.create_index(
        Index::create()
            .name("idx-component_lookups-component")
            .table(Alias::new("component_lookups"))
            .col(Alias::new("vendor"))
            .col(Alias::new("product"))
            .col(Alias::new("version"))
            .unique()
            .to_owned(),
    )
    .await
}

async fn create_findings(m: &SchemaManager<'_>) -> Result<(), DbErr> {
    create_table(
        m,
        "findings",
        &[
            ("id", ColType::PkAuto),
            ("cve_id", ColType::String),
            ("vendor", ColType::String),
            ("product", ColType::String),
            ("version", ColType::String),
            ("source", ColType::String),
            ("basis", ColType::String),
            ("first_seen_at", ColType::TimestampWithTimeZone),
            ("last_seen_at", ColType::TimestampWithTimeZone),
            ("resolved_at", ColType::TimestampWithTimeZoneNull),
        ],
        &[("resource", "")],
    )
    .await?;
    m.create_index(
        Index::create()
            .name("idx-findings-identity")
            .table(Alias::new("findings"))
            .col(Alias::new("resource_id"))
            .col(Alias::new("cve_id"))
            .col(Alias::new("vendor"))
            .col(Alias::new("product"))
            .unique()
            .to_owned(),
    )
    .await?;
    m.create_index(
        Index::create()
            .name("idx-findings-cve_id")
            .table(Alias::new("findings"))
            .col(Alias::new("cve_id"))
            .to_owned(),
    )
    .await?;
    m.create_index(
        Index::create()
            .name("idx-findings-resolved_at")
            .table(Alias::new("findings"))
            .col(Alias::new("resolved_at"))
            .to_owned(),
    )
    .await
}

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, m: &SchemaManager) -> Result<(), DbErr> {
        create_cve_records(m).await?;
        create_cve_ranges(m).await?;
        create_component_lookups(m).await?;
        create_findings(m).await
    }

    async fn down(&self, m: &SchemaManager) -> Result<(), DbErr> {
        drop_table(m, "findings").await?;
        drop_table(m, "component_lookups").await?;
        drop_table(m, "cve_ranges").await?;
        drop_table(m, "cve_records").await
    }
}
