use chrono::{DateTime, FixedOffset, Utc};
use loco_rs::testing::prelude::*;
use locotery_lib::{
    app::App,
    models::{
        _entities::{resources, rule_findings},
        rule_findings::{Filter, Model as RuleFinding},
    },
    services::security::rules::store,
};
use sea_orm::{ActiveModelTrait, ActiveValue::Set, ColumnTrait, EntityTrait, QueryFilter};
use serde_json::{Value, json};
use serial_test::serial;

fn now() -> DateTime<FixedOffset> {
    Utc::now().fixed_offset()
}

async fn seed(
    db: &sea_orm::DatabaseConnection,
    name: &str,
    stack: &str,
    service: &str,
    kind: &str,
    metadata: Value,
) -> i64 {
    resources::ActiveModel {
        account_id: Set("111111111111".to_string()),
        stack: Set(stack.to_string()),
        region: Set("eu-central-1".to_string()),
        service: Set(service.to_string()),
        resource_type: Set(kind.to_string()),
        arn: Set(format!(
            "arn:aws:{service}:eu-central-1:111111111111:{kind}/{name}"
        )),
        name: Set(Some(name.to_string())),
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

async fn set_metadata(db: &sea_orm::DatabaseConnection, id: i64, metadata: Value) {
    let mut row: resources::ActiveModel = resources::Entity::find_by_id(id)
        .one(db)
        .await
        .unwrap()
        .unwrap()
        .into();
    row.metadata = Set(metadata);
    row.update(db).await.unwrap();
}

async fn open(db: &sea_orm::DatabaseConnection) -> Vec<String> {
    let mut rules: Vec<String> = rule_findings::Entity::find()
        .filter(rule_findings::Column::ResolvedAt.is_null())
        .all(db)
        .await
        .unwrap()
        .into_iter()
        .map(|f| f.rule_id)
        .collect();
    rules.sort();
    rules
}

fn open_ssh() -> Value {
    json!({"ingress": [{"protocol": "tcp", "from_port": 22, "to_port": 22,
                        "ipv4": ["0.0.0.0/0"], "ipv6": [], "security_groups": []}]})
}

#[tokio::test]
#[serial]
async fn rules_open_update_resolve_and_reopen_with_the_inventory() {
    let boot = boot_test::<App>().await.unwrap();
    let db = &boot.app_context.db;

    let group = seed(db, "web", "prod", "ec2", "security-group", open_ssh()).await;
    let database = seed(
        db,
        "main",
        "prod",
        "rds",
        "db-instance",
        json!({"publicly_accessible": true, "storage_encrypted": false,
               "cluster_identifier": null, "pending_maintenance": [
                 {"action": "system-update", "opt_in_status": "next-maintenance"}]}),
    )
    .await;
    seed(
        db,
        "cache",
        "dev",
        "elasticache",
        "replication-group",
        json!({"at_rest_encryption": true, "transit_encryption": true,
               "pending_updates": [{"service_update": "u1", "severity": "important"}]}),
    )
    .await;
    seed(
        db,
        "fine",
        "dev",
        "ec2",
        "volume",
        json!({"encrypted": true}),
    )
    .await;
    seed(
        db,
        "unrelated",
        "dev",
        "ecs",
        "cluster",
        json!({"anything": 1}),
    )
    .await;

    let first = store::reconcile(db, now()).await.unwrap();
    assert_eq!((first.opened, first.reopened, first.resolved), (5, 0, 0));
    assert_eq!(
        open(db).await,
        vec![
            "elasticache-pending-update",
            "rds-pending-maintenance",
            "rds-publicly-accessible",
            "rds-storage-unencrypted",
            "sg-open-to-internet",
        ]
    );

    let again = store::reconcile(db, now()).await.unwrap();
    assert_eq!((again.opened, again.reopened, again.resolved), (0, 0, 0));
    assert_eq!(again.open_total, 5);

    set_metadata(db, group, json!({"ingress": []})).await;
    set_metadata(
        db,
        database,
        json!({"publicly_accessible": false, "storage_encrypted": false,
               "cluster_identifier": null, "pending_maintenance": []}),
    )
    .await;
    let fixed = store::reconcile(db, now()).await.unwrap();
    assert_eq!(
        fixed.resolved, 3,
        "the open group, public access and pending maintenance"
    );
    assert_eq!(
        open(db).await,
        vec!["elasticache-pending-update", "rds-storage-unencrypted"]
    );

    set_metadata(db, group, open_ssh()).await;
    let regressed = store::reconcile(db, now()).await.unwrap();
    assert_eq!((regressed.opened, regressed.reopened), (0, 1));
}

#[tokio::test]
#[serial]
async fn findings_of_a_deleted_resource_resolve_and_search_orders_by_severity() {
    let boot = boot_test::<App>().await.unwrap();
    let db = &boot.app_context.db;
    let group = seed(
        db,
        "all-open",
        "prod",
        "ec2",
        "security-group",
        json!({"ingress": [{"protocol": "-1", "from_port": null, "to_port": null,
                            "ipv4": ["0.0.0.0/0"], "ipv6": [], "security_groups": []}]}),
    )
    .await;
    seed(
        db,
        "vol",
        "dev",
        "ec2",
        "volume",
        json!({"encrypted": false}),
    )
    .await;
    store::reconcile(db, now()).await.unwrap();

    let page = RuleFinding::search(db, &Filter::default(), 1)
        .await
        .unwrap();
    let severities: Vec<&str> = page
        .rows
        .iter()
        .map(|r| r.finding.severity.as_str())
        .collect();
    assert_eq!(severities, vec!["critical", "medium"], "most severe first");
    assert_eq!(page.counts.total, 2);
    assert_eq!((page.counts.critical, page.counts.medium), (1, 1));

    let dev_only = Filter {
        stack: Some("dev".to_string()),
        ..Filter::default()
    };
    assert_eq!(
        RuleFinding::search(db, &dev_only, 1).await.unwrap().total,
        1
    );
    assert_eq!(RuleFinding::open_count(db, Some("prod")).await.unwrap(), 1);

    let mut row: resources::ActiveModel = resources::Entity::find_by_id(group)
        .one(db)
        .await
        .unwrap()
        .unwrap()
        .into();
    row.deleted_at = Set(Some(now()));
    row.update(db).await.unwrap();
    let gone = store::reconcile(db, now()).await.unwrap();
    assert_eq!(gone.resolved, 1);
    assert_eq!(open(db).await, vec!["ebs-volume-unencrypted"]);
}

#[tokio::test]
#[serial]
async fn unreadable_updates_keep_their_findings_and_are_reported_as_a_gap() {
    let boot = boot_test::<App>().await.unwrap();
    let db = &boot.app_context.db;
    let database = seed(
        db,
        "main",
        "prod",
        "rds",
        "db-instance",
        json!({"publicly_accessible": false, "storage_encrypted": true, "cluster_identifier": null,
               "pending_maintenance": [{"action": "system-update", "opt_in_status": "next-maintenance"}]}),
    )
    .await;
    let cache = seed(
        db,
        "cache",
        "dev",
        "elasticache",
        "replication-group",
        json!({"at_rest_encryption": true, "transit_encryption": true, "pending_updates": []}),
    )
    .await;

    let first = store::reconcile(db, now()).await.unwrap();
    assert_eq!((first.opened, first.gaps.len()), (1, 0));
    assert_eq!(open(db).await, vec!["rds-pending-maintenance"]);

    set_metadata(
        db,
        database,
        json!({"publicly_accessible": false, "storage_encrypted": true,
               "cluster_identifier": null, "pending_maintenance": null}),
    )
    .await;
    set_metadata(
        db,
        cache,
        json!({"at_rest_encryption": true, "transit_encryption": true, "pending_updates": null}),
    )
    .await;
    let blind = store::reconcile(db, now()).await.unwrap();
    assert_eq!(
        blind.resolved, 0,
        "not being able to look is not the same as fixed"
    );
    assert_eq!(open(db).await, vec!["rds-pending-maintenance"]);
    let mut permissions: Vec<&str> = blind.gaps.iter().map(|g| g.permission).collect();
    permissions.sort_unstable();
    assert_eq!(
        permissions,
        vec![
            "elasticache:DescribeUpdateActions",
            "rds:DescribePendingMaintenanceActions"
        ]
    );
    assert_eq!(store::coverage_gaps(db, Utc::now()).await.unwrap().len(), 2);

    set_metadata(
        db,
        database,
        json!({"publicly_accessible": false, "storage_encrypted": true,
               "cluster_identifier": null, "pending_maintenance": []}),
    )
    .await;
    let fixed = store::reconcile(db, now()).await.unwrap();
    assert_eq!(
        fixed.resolved, 1,
        "once the permission works and nothing is pending"
    );
    assert_eq!(open(db).await, Vec::<String>::new());
}
