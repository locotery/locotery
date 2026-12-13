use std::collections::BTreeSet;

use chrono::{DateTime, FixedOffset, Utc};
use loco_rs::testing::prelude::*;
use locotery_lib::{
    app::App,
    models::_entities::{cve_ranges, cve_records, findings, resources},
    services::security::scan,
};
use sea_orm::{ActiveModelTrait, ActiveValue::Set, ColumnTrait, EntityTrait, QueryFilter};
use serde_json::{Value, json};
use serial_test::serial;

fn now() -> DateTime<FixedOffset> {
    Utc::now().fixed_offset()
}

async fn seed_resource(
    db: &sea_orm::DatabaseConnection,
    arn: &str,
    service: &str,
    resource_type: &str,
    metadata: Value,
) -> i64 {
    resources::ActiveModel {
        account_id: Set("111111111111".to_string()),
        stack: Set("dev".to_string()),
        region: Set("eu-central-1".to_string()),
        service: Set(service.to_string()),
        resource_type: Set(resource_type.to_string()),
        arn: Set(arn.to_string()),
        name: Set(Some(arn.to_string())),
        tags: Set(json!({})),
        metadata: Set(metadata),
        metadata_hash: Set("h".to_string()),
        first_seen_at: Set(now()),
        last_seen_at: Set(now()),
        ..Default::default()
    }
    .insert(db)
    .await
    .unwrap()
    .id
}

async fn seed_cve(
    db: &sea_orm::DatabaseConnection,
    cve: &str,
    vendor: &str,
    product: &str,
    start: Option<&str>,
    end_excluding: Option<&str>,
    exact: Option<&str>,
) {
    cve_records::ActiveModel {
        cve_id: Set(cve.to_string()),
        description: Set("test".to_string()),
        kev: Set(false),
        kev_ransomware: Set(false),
        ..Default::default()
    }
    .insert(db)
    .await
    .unwrap();
    cve_ranges::ActiveModel {
        cve_id: Set(cve.to_string()),
        vendor: Set(vendor.to_string()),
        product: Set(product.to_string()),
        exact: Set(exact.map(str::to_string)),
        start_including: Set(start.map(str::to_string)),
        end_excluding: Set(end_excluding.map(str::to_string)),
        ..Default::default()
    }
    .insert(db)
    .await
    .unwrap();
}

async fn open_cves(db: &sea_orm::DatabaseConnection) -> Vec<String> {
    let mut ids: Vec<String> = findings::Entity::find()
        .filter(findings::Column::ResolvedAt.is_null())
        .all(db)
        .await
        .unwrap()
        .into_iter()
        .map(|f| f.cve_id)
        .collect();
    ids.sort();
    ids
}

async fn set_engine_version(db: &sea_orm::DatabaseConnection, id: i64, version: &str) {
    let mut row: resources::ActiveModel = resources::Entity::find_by_id(id)
        .one(db)
        .await
        .unwrap()
        .unwrap()
        .into();
    row.metadata = Set(json!({"engine": "postgres", "engine_version": version}));
    row.update(db).await.unwrap();
}

#[tokio::test]
#[serial]
async fn findings_follow_the_inventory_and_the_cve_data() {
    let boot = boot_test::<App>().await.unwrap();
    let db = &boot.app_context.db;

    let database = seed_resource(
        db,
        "arn:aws:rds:eu-central-1:111111111111:db:main",
        "rds",
        "db-instance",
        json!({"engine": "postgres", "engine_version": "16.2"}),
    )
    .await;
    seed_resource(
        db,
        "arn:aws:ecs:eu-central-1:111111111111:task-definition/cache:1",
        "ecs",
        "task-definition",
        json!({"containers": [{"name": "cache", "image": "redis:7.2.4-alpine"}]}),
    )
    .await;
    seed_resource(
        db,
        "arn:aws:ec2:eu-central-1:111111111111:instance/i-1",
        "ec2",
        "instance",
        json!({"image_id": "ami-1"}),
    )
    .await;

    seed_cve(
        db,
        "CVE-PG-HIT",
        "postgresql",
        "postgresql",
        Some("16.0"),
        Some("16.14"),
        None,
    )
    .await;
    seed_cve(
        db,
        "CVE-PG-OLD",
        "postgresql",
        "postgresql",
        Some("15.0"),
        Some("15.9"),
        None,
    )
    .await;
    seed_cve(db, "CVE-REDIS", "redis", "redis", None, None, Some("7.2.4")).await;

    let first = scan::reconcile(db, now(), &BTreeSet::new()).await.unwrap();
    assert_eq!((first.opened, first.reopened, first.resolved), (2, 0, 0));
    assert_eq!(open_cves(db).await, vec!["CVE-PG-HIT", "CVE-REDIS"]);

    let image_finding = findings::Entity::find()
        .filter(findings::Column::CveId.eq("CVE-REDIS"))
        .one(db)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (image_finding.source.as_str(), image_finding.basis.as_str()),
        ("image-tag", "exact")
    );

    let again = scan::reconcile(db, now(), &BTreeSet::new()).await.unwrap();
    assert_eq!((again.opened, again.reopened, again.resolved), (0, 0, 0));
    assert_eq!(again.open_total, 2);

    set_engine_version(db, database, "16.14").await;
    let lookup_failed = BTreeSet::from([(
        "postgresql".to_string(),
        "postgresql".to_string(),
        "16.14".to_string(),
    )]);
    let kept = scan::reconcile(db, now(), &lookup_failed).await.unwrap();
    assert_eq!(kept.resolved, 0, "no fresh CVE data, so the finding stays");
    assert_eq!(open_cves(db).await, vec!["CVE-PG-HIT", "CVE-REDIS"]);

    let fixed = scan::reconcile(db, now(), &BTreeSet::new()).await.unwrap();
    assert_eq!(fixed.resolved, 1);
    assert_eq!(open_cves(db).await, vec!["CVE-REDIS"]);

    set_engine_version(db, database, "16.3").await;
    let regressed = scan::reconcile(db, now(), &BTreeSet::new()).await.unwrap();
    assert_eq!((regressed.opened, regressed.reopened), (0, 1));
    assert_eq!(open_cves(db).await, vec!["CVE-PG-HIT", "CVE-REDIS"]);
}

#[tokio::test]
#[serial]
async fn findings_of_a_deleted_resource_resolve() {
    let boot = boot_test::<App>().await.unwrap();
    let db = &boot.app_context.db;
    let id = seed_resource(
        db,
        "arn:aws:rds:eu-central-1:111111111111:db:gone",
        "rds",
        "db-instance",
        json!({"engine": "postgres", "engine_version": "16.2"}),
    )
    .await;
    seed_cve(
        db,
        "CVE-PG-HIT",
        "postgresql",
        "postgresql",
        Some("16.0"),
        Some("16.14"),
        None,
    )
    .await;
    scan::reconcile(db, now(), &BTreeSet::new()).await.unwrap();
    assert_eq!(open_cves(db).await.len(), 1);

    let mut row: resources::ActiveModel = resources::Entity::find_by_id(id)
        .one(db)
        .await
        .unwrap()
        .unwrap()
        .into();
    row.deleted_at = Set(Some(now()));
    row.update(db).await.unwrap();

    let summary = scan::reconcile(db, now(), &BTreeSet::new()).await.unwrap();
    assert_eq!(summary.resolved, 1);
    assert_eq!(open_cves(db).await, Vec::<String>::new());
}
