use std::collections::BTreeMap;

use chrono::Utc;
use loco_rs::testing::prelude::*;
use locotery_lib::{
    app::App,
    models::_entities::{resource_snapshots, resources as resource_entity},
    models::{
        accounts::{self, AccountChanges, Invalid, NameSource, NewAccount},
        resources::{self, ScanScope},
    },
    services::aws::collector::NewResource,
};
use sea_orm::{EntityTrait, PaginatorTrait};
use serde_json::json;
use serial_test::serial;

fn new(name: &str, account_id: &str) -> NewAccount {
    NewAccount {
        name: name.to_string(),
        account_id: account_id.to_string(),
        regions: vec!["eu-central-1".to_string()],
        color: None,
        source: NameSource::Manual,
    }
}

#[tokio::test]
#[serial]
async fn add_normalises_validates_and_rejects_duplicates() {
    let boot = boot_test::<App>().await.unwrap();
    let db = &boot.app_context.db;
    assert_eq!(
        accounts::Model::list_all(db).await.unwrap(),
        Vec::new(),
        "a fresh install has no accounts"
    );

    let first = accounts::Model::add(db, &new(" Maprium Prod (EU) ", " 712789089326 "))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (first.name.as_str(), first.account_id.as_str()),
        ("maprium-prod-eu", "712789089326")
    );
    assert!(first.enabled);
    assert_eq!(first.region_list(), vec!["eu-central-1"]);
    assert_eq!(first.discovered_from.as_deref(), Some("manual"));

    let second = accounts::Model::add(db, &new("dev", "971598352467"))
        .await
        .unwrap()
        .unwrap();
    assert_ne!(first.color, second.color, "colours are assigned in turn");

    let cases = [
        (new("other", "712789089326"), Invalid::Taken("account ID")),
        (
            new("MAPRIUM prod eu", "111111111111"),
            Invalid::Taken("name"),
        ),
        (new("x", "12345"), Invalid::AccountId),
        (
            new("all", "222222222222"),
            Invalid::Name("`all` is reserved.".to_string()),
        ),
    ];
    for (account, expected) in cases {
        assert_eq!(
            accounts::Model::add(db, &account)
                .await
                .unwrap()
                .unwrap_err(),
            expected
        );
    }
    let no_regions = NewAccount {
        regions: vec![],
        ..new("z", "333333333333")
    };
    assert!(matches!(
        accounts::Model::add(db, &no_regions).await.unwrap(),
        Err(Invalid::Regions(_))
    ));
    let bad_color = NewAccount {
        color: Some("red".into()),
        ..new("z", "333333333333")
    };
    assert_eq!(
        accounts::Model::add(db, &bad_color)
            .await
            .unwrap()
            .unwrap_err(),
        Invalid::Color
    );
    assert_eq!(
        accounts::Model::list_all(db).await.unwrap().len(),
        2,
        "rejected accounts leave nothing behind"
    );
}

#[tokio::test]
#[serial]
async fn disabled_accounts_are_not_listed_as_enabled() {
    let boot = boot_test::<App>().await.unwrap();
    let db = &boot.app_context.db;
    let a = accounts::Model::add(db, &new("a", "111111111111"))
        .await
        .unwrap()
        .unwrap();
    accounts::Model::add(db, &new("b", "222222222222"))
        .await
        .unwrap()
        .unwrap();

    a.set_enabled(db, false).await.unwrap();
    let enabled = accounts::Model::list_enabled(db).await.unwrap();
    assert_eq!(
        enabled.iter().map(|a| a.name.as_str()).collect::<Vec<_>>(),
        vec!["b"]
    );
    assert_eq!(accounts::Model::list_all(db).await.unwrap().len(), 2);
}

fn bucket(name: &str, account: &str) -> NewResource {
    NewResource {
        arn: format!("arn:aws:s3:::{name}-{account}"),
        region: "eu-central-1".to_string(),
        resource_type: "bucket",
        name: Some(name.to_string()),
        tags: BTreeMap::new(),
        metadata: json!({}),
    }
}

async fn inventory(db: &sea_orm::DatabaseConnection, stack: &str, account: &str) {
    let scope = ScanScope {
        account_id: account,
        stack,
        region: None,
        service: "s3",
    };
    resources::Model::apply_scan(
        db,
        None,
        scope,
        vec![bucket("logs", account), bucket("data", account)],
        Utc::now().into(),
    )
    .await
    .unwrap();
}

#[tokio::test]
#[serial]
async fn renaming_an_account_relabels_its_inventory_only() {
    let boot = boot_test::<App>().await.unwrap();
    let db = &boot.app_context.db;
    let dev = accounts::Model::add(db, &new("dev", "111111111111"))
        .await
        .unwrap()
        .unwrap();
    accounts::Model::add(db, &new("prod", "222222222222"))
        .await
        .unwrap()
        .unwrap();
    inventory(db, "dev", "111111111111").await;
    inventory(db, "prod", "222222222222").await;

    let changes = AccountChanges {
        name: "Dev Account".into(),
        regions: vec!["eu-west-1".into()],
        color: "#123456".into(),
    };
    let renamed = dev.clone().change(db, &changes).await.unwrap().unwrap();
    assert_eq!(
        (renamed.name.as_str(), renamed.color.as_str()),
        ("dev-account", "#123456")
    );
    assert_eq!(renamed.region_list(), vec!["eu-west-1"]);

    let stacks: Vec<String> = resource_entity::Entity::find()
        .all(db)
        .await
        .unwrap()
        .into_iter()
        .map(|r| r.stack)
        .collect();
    assert_eq!(stacks.iter().filter(|s| *s == "dev-account").count(), 2);
    assert_eq!(stacks.iter().filter(|s| *s == "prod").count(), 2);

    let clash = AccountChanges {
        name: "prod".into(),
        ..changes.clone()
    };
    assert_eq!(
        renamed
            .clone()
            .change(db, &clash)
            .await
            .unwrap()
            .unwrap_err(),
        Invalid::Taken("name")
    );
    let unchanged = accounts::Model::find_by_id(db, dev.id).await.unwrap();
    assert_eq!(
        unchanged.name, "dev-account",
        "a rejected change writes nothing"
    );
    let same_name = AccountChanges {
        name: "dev-account".into(),
        ..changes
    };
    assert!(
        renamed.change(db, &same_name).await.unwrap().is_ok(),
        "keeping its own name is not a clash"
    );
}

#[tokio::test]
#[serial]
async fn removing_an_account_deletes_its_inventory_and_history_only() {
    let boot = boot_test::<App>().await.unwrap();
    let db = &boot.app_context.db;
    let dev = accounts::Model::add(db, &new("dev", "111111111111"))
        .await
        .unwrap()
        .unwrap();
    accounts::Model::add(db, &new("prod", "222222222222"))
        .await
        .unwrap()
        .unwrap();
    inventory(db, "dev", "111111111111").await;
    inventory(db, "prod", "222222222222").await;
    assert_eq!(
        resource_snapshots::Entity::find().count(db).await.unwrap(),
        4
    );

    assert_eq!(dev.remove(db).await.unwrap(), 2);
    assert_eq!(accounts::Model::list_all(db).await.unwrap().len(), 1);
    let left = resource_entity::Entity::find().all(db).await.unwrap();
    assert!(left.iter().all(|r| r.account_id == "222222222222") && left.len() == 2);
    assert_eq!(
        resource_snapshots::Entity::find().count(db).await.unwrap(),
        2,
        "history goes with the resources"
    );
}
