use std::collections::BTreeMap;

use chrono::{DateTime, Duration, FixedOffset, Utc};
use loco_rs::testing::prelude::*;
use locotery_lib::{
    app::App,
    models::_entities::{resource_snapshots as snapshot_entity, resources as entity},
    models::{
        resource_snapshots,
        resources::{self, Filter, ScanScope},
    },
    services::aws::collector::NewResource,
};
use sea_orm::{ColumnTrait, EntityTrait, QueryFilter};
use serde_json::json;
use serial_test::serial;

const ACCOUNT: &str = "111111111111";

fn at(minutes: i64) -> DateTime<FixedOffset> {
    (Utc::now() + Duration::minutes(minutes)).into()
}

fn instance(id: &str, state: &str, tags: &[(&str, &str)]) -> NewResource {
    NewResource {
        arn: format!("arn:aws:ec2:eu-central-1:{ACCOUNT}:instance/{id}"),
        region: "eu-central-1".to_string(),
        resource_type: "instance",
        name: Some(id.to_string()),
        tags: tags
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect::<BTreeMap<_, _>>(),
        metadata: json!({ "state": state }),
    }
}

fn ec2_scope() -> ScanScope<'static> {
    ScanScope {
        account_id: ACCOUNT,
        stack: "dev",
        region: Some("eu-central-1"),
        service: "ec2",
    }
}

async fn snapshots(db: &sea_orm::DatabaseConnection, resource_id: i64) -> Vec<String> {
    let mut rows = snapshot_entity::Entity::find()
        .filter(snapshot_entity::Column::ResourceId.eq(resource_id))
        .all(db)
        .await
        .unwrap();
    rows.sort_by_key(|r| r.id);
    rows.into_iter().map(|r| r.change_kind).collect()
}

async fn by_arn(db: &sea_orm::DatabaseConnection, id: &str) -> resources::Model {
    entity::Entity::find()
        .filter(entity::Column::Arn.eq(format!("arn:aws:ec2:eu-central-1:{ACCOUNT}:instance/{id}")))
        .one(db)
        .await
        .unwrap()
        .unwrap()
}

#[tokio::test]
#[serial]
async fn scan_creates_then_skips_unchanged_then_records_changes() {
    let boot = boot_test::<App>().await.unwrap();
    let db = &boot.app_context.db;

    let first = resources::Model::apply_scan(
        db,
        None,
        ec2_scope(),
        vec![instance("i-1", "running", &[("Owner", "a")])],
        at(0),
    )
    .await
    .unwrap();
    assert_eq!(
        (first.seen, first.created, first.changed, first.unchanged),
        (1, 1, 0, 0)
    );
    let row = by_arn(db, "i-1").await;
    assert_eq!(snapshots(db, row.id).await, vec!["created"]);

    let second = resources::Model::apply_scan(
        db,
        None,
        ec2_scope(),
        vec![instance("i-1", "running", &[("Owner", "a")])],
        at(5),
    )
    .await
    .unwrap();
    assert_eq!(
        (second.created, second.changed, second.unchanged),
        (0, 0, 1)
    );
    let unchanged = by_arn(db, "i-1").await;
    assert_eq!(
        snapshots(db, unchanged.id).await,
        vec!["created"],
        "no snapshot without a change"
    );
    assert_eq!(unchanged.metadata_hash, row.metadata_hash);
    assert!(
        unchanged.last_seen_at > row.last_seen_at,
        "last_seen_at is still stamped"
    );
    assert_eq!(unchanged.first_seen_at, row.first_seen_at);

    let third = resources::Model::apply_scan(
        db,
        None,
        ec2_scope(),
        vec![instance("i-1", "stopped", &[("Owner", "b")])],
        at(10),
    )
    .await
    .unwrap();
    assert_eq!((third.changed, third.unchanged), (1, 0));
    let changed = by_arn(db, "i-1").await;
    assert_ne!(changed.metadata_hash, row.metadata_hash);
    assert_eq!(snapshots(db, changed.id).await, vec!["created", "changed"]);

    let history = resource_snapshots::Model::history(db, changed.id, 10)
        .await
        .unwrap();
    assert_eq!(history.len(), 2);
    let fields: Vec<&str> = history[0]
        .changes
        .iter()
        .map(|c| c.field.as_str())
        .collect();
    assert_eq!(fields, vec!["tag:Owner", "state"]);
    assert!(
        history[1].changes.is_empty(),
        "the first entry has nothing before it"
    );
}

#[tokio::test]
#[serial]
async fn vanished_resources_are_soft_deleted_and_can_come_back() {
    let boot = boot_test::<App>().await.unwrap();
    let db = &boot.app_context.db;

    resources::Model::apply_scan(
        db,
        None,
        ec2_scope(),
        vec![
            instance("i-1", "running", &[]),
            instance("i-2", "running", &[]),
        ],
        at(0),
    )
    .await
    .unwrap();

    let gone = resources::Model::apply_scan(
        db,
        None,
        ec2_scope(),
        vec![instance("i-1", "running", &[])],
        at(5),
    )
    .await
    .unwrap();
    assert_eq!(gone.deleted, 1);
    let deleted = by_arn(db, "i-2").await;
    assert!(deleted.deleted_at.is_some());
    assert_eq!(snapshots(db, deleted.id).await, vec!["created", "deleted"]);

    let again = resources::Model::apply_scan(
        db,
        None,
        ec2_scope(),
        vec![instance("i-1", "running", &[])],
        at(8),
    )
    .await
    .unwrap();
    assert_eq!(
        again.deleted, 0,
        "an already-deleted row is not deleted twice"
    );

    let back = resources::Model::apply_scan(
        db,
        None,
        ec2_scope(),
        vec![
            instance("i-1", "running", &[]),
            instance("i-2", "running", &[]),
        ],
        at(10),
    )
    .await
    .unwrap();
    assert_eq!(back.restored, 1);
    let restored = by_arn(db, "i-2").await;
    assert!(restored.deleted_at.is_none());
    assert_eq!(
        snapshots(db, restored.id).await,
        vec!["created", "deleted", "restored"]
    );
}

#[tokio::test]
#[serial]
async fn prune_removes_only_soft_deleted_rows_and_their_history() {
    let boot = boot_test::<App>().await.unwrap();
    let db = &boot.app_context.db;

    resources::Model::apply_scan(
        db,
        None,
        ec2_scope(),
        vec![
            instance("i-1", "running", &[]),
            instance("i-2", "running", &[]),
        ],
        at(0),
    )
    .await
    .unwrap();
    resources::Model::apply_scan(
        db,
        None,
        ec2_scope(),
        vec![instance("i-1", "running", &[])],
        at(5),
    )
    .await
    .unwrap();
    let gone_id = by_arn(db, "i-2").await.id;
    let kept_id = by_arn(db, "i-1").await.id;

    let pruned = resources::Model::prune_deleted(db).await.unwrap();
    assert_eq!(pruned, 1);
    assert!(
        entity::Entity::find_by_id(gone_id)
            .one(db)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(snapshots(db, gone_id).await, Vec::<String>::new());
    assert!(
        entity::Entity::find_by_id(kept_id)
            .one(db)
            .await
            .unwrap()
            .is_some()
    );
    assert_eq!(snapshots(db, kept_id).await, vec!["created"]);

    assert_eq!(resources::Model::prune_deleted(db).await.unwrap(), 0);
}

#[tokio::test]
#[serial]
async fn a_scan_never_touches_rows_outside_its_scope() {
    let boot = boot_test::<App>().await.unwrap();
    let db = &boot.app_context.db;

    let other_region = NewResource {
        arn: format!("arn:aws:ec2:eu-west-1:{ACCOUNT}:instance/i-west"),
        region: "eu-west-1".to_string(),
        ..instance("i-west", "running", &[])
    };
    let rds = NewResource {
        arn: format!("arn:aws:rds:eu-central-1:{ACCOUNT}:db:main"),
        resource_type: "db-instance",
        ..instance("main", "available", &[])
    };
    let west_scope = ScanScope {
        region: Some("eu-west-1"),
        ..ec2_scope()
    };
    let rds_scope = ScanScope {
        service: "rds",
        ..ec2_scope()
    };
    resources::Model::apply_scan(db, None, west_scope, vec![other_region], at(0))
        .await
        .unwrap();
    resources::Model::apply_scan(db, None, rds_scope, vec![rds], at(0))
        .await
        .unwrap();
    resources::Model::apply_scan(
        db,
        None,
        ec2_scope(),
        vec![instance("i-1", "running", &[])],
        at(1),
    )
    .await
    .unwrap();

    let empty = resources::Model::apply_scan(db, None, ec2_scope(), vec![], at(5))
        .await
        .unwrap();
    assert_eq!(empty.deleted, 1, "only the in-scope instance goes");

    let active = entity::Entity::find()
        .filter(entity::Column::DeletedAt.is_null())
        .all(db)
        .await
        .unwrap();
    let mut arns: Vec<_> = active
        .iter()
        .map(|r| r.service.as_str().to_string() + "/" + &r.region)
        .collect();
    arns.sort();
    assert_eq!(arns, vec!["ec2/eu-west-1", "rds/eu-central-1"]);
}

#[tokio::test]
#[serial]
async fn global_scope_covers_every_region_and_moves_arns_between_accounts() {
    let boot = boot_test::<App>().await.unwrap();
    let db = &boot.app_context.db;

    let bucket = |name: &str, region: &str| NewResource {
        arn: format!("arn:aws:s3:::{name}"),
        region: region.to_string(),
        resource_type: "bucket",
        name: Some(name.to_string()),
        tags: BTreeMap::new(),
        metadata: json!({}),
    };
    let dev = ScanScope {
        account_id: ACCOUNT,
        stack: "dev",
        region: None,
        service: "s3",
    };
    resources::Model::apply_scan(
        db,
        None,
        dev,
        vec![bucket("a", "eu-central-1"), bucket("b", "eu-west-1")],
        at(0),
    )
    .await
    .unwrap();
    let out = resources::Model::apply_scan(db, None, dev, vec![bucket("a", "eu-central-1")], at(1))
        .await
        .unwrap();
    assert_eq!(out.deleted, 1, "a global scope deletes across regions");

    let stg = ScanScope {
        account_id: "222222222222",
        stack: "stg",
        region: None,
        service: "s3",
    };
    let moved =
        resources::Model::apply_scan(db, None, stg, vec![bucket("a", "eu-central-1")], at(2))
            .await
            .unwrap();
    assert_eq!(
        moved.changed, 1,
        "the same ARN in another account re-homes the row, not a unique violation"
    );
    let row = entity::Entity::find()
        .filter(entity::Column::Arn.eq("arn:aws:s3:::a"))
        .one(db)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (row.account_id.as_str(), row.stack.as_str()),
        ("222222222222", "stg")
    );
}

#[tokio::test]
#[serial]
async fn search_filters_paginates_and_evaluates_tags() {
    let boot = boot_test::<App>().await.unwrap();
    let db = &boot.app_context.db;
    let required = vec!["Owner".to_string(), "Environment".to_string()];

    let mut found = Vec::new();
    for n in 0..30 {
        let tags: &[(&str, &str)] = if n % 2 == 0 {
            &[("Owner", "platform"), ("Environment", "dev")]
        } else {
            &[("Owner", "platform")]
        };
        found.push(instance(&format!("i-{n:02}"), "running", tags));
    }
    resources::Model::apply_scan(db, None, ec2_scope(), found, at(0))
        .await
        .unwrap();
    resources::Model::apply_scan(
        db,
        None,
        ScanScope {
            stack: "prod",
            account_id: "999999999999",
            ..ec2_scope()
        },
        vec![NewResource {
            arn: "arn:aws:ec2:eu-central-1:999999999999:instance/i-prod".to_string(),
            ..instance("i-prod", "running", &[])
        }],
        at(0),
    )
    .await
    .unwrap();

    let all = resources::Model::search(db, &Filter::default(), &required, 1)
        .await
        .unwrap();
    assert_eq!((all.total, all.items.len(), all.pages()), (31, 25, 2));
    let page_two = resources::Model::search(db, &Filter::default(), &required, 2)
        .await
        .unwrap();
    assert_eq!(page_two.items.len(), 6);

    let dev = Filter {
        stack: Some("dev".into()),
        ..Filter::default()
    };
    assert_eq!(
        resources::Model::search(db, &dev, &required, 1)
            .await
            .unwrap()
            .total,
        30
    );

    let by_name = Filter {
        q: Some("  I-0 ".into()),
        ..Filter::default()
    };
    assert_eq!(
        resources::Model::search(db, &by_name, &required, 1)
            .await
            .unwrap()
            .total,
        10
    );
    let wildcard = Filter {
        q: Some("%".into()),
        ..Filter::default()
    };
    assert_eq!(
        resources::Model::search(db, &wildcard, &required, 1)
            .await
            .unwrap()
            .total,
        0,
        "% is literal"
    );

    let noncompliant = Filter {
        stack: Some("dev".into()),
        missing_required_tags: true,
        ..Filter::default()
    };
    assert_eq!(
        resources::Model::search(db, &noncompliant, &required, 1)
            .await
            .unwrap()
            .total,
        15
    );

    let tagged = Filter {
        tag_key: Some("Environment".into()),
        tag_value: Some("DEV".into()),
        ..Filter::default()
    };
    assert_eq!(
        resources::Model::search(db, &tagged, &required, 1)
            .await
            .unwrap()
            .total,
        15
    );

    let compliance = resources::Model::tag_compliance(db, &dev, &required)
        .await
        .unwrap();
    assert_eq!((compliance.total, compliance.compliant), (30, 15));
    assert_eq!(
        compliance.missing_by_tag,
        vec![("Environment".to_string(), 15)]
    );

    let dev = resources::Filter {
        stack: Some("dev".to_string()),
        ..resources::Filter::default()
    };
    let facets = resources::Model::facets(db, &dev).await.unwrap();
    assert_eq!(facets.services, vec![("ec2".to_string(), 30)]);
    let counts = resources::Model::counts_by_stack(db).await.unwrap();
    assert_eq!((counts["dev"], counts["prod"]), (30, 1));
}
