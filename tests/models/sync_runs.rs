use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

use chrono::{Duration, Utc};
use futures::FutureExt;
use loco_rs::testing::prelude::*;
use locotery_lib::{
    app::App,
    models::_entities::resources as entity,
    models::sync_runs::{self, StartOutcome},
    services::aws::{
        collector::{CollectError, NewResource},
        inventory::{Fetch, ScopeJob, run_scopes},
    },
};
use sea_orm::{
    ActiveModelTrait, ActiveValue, ColumnTrait, EntityTrait, IntoActiveModel, PaginatorTrait,
    QueryFilter,
};
use serde_json::json;
use serial_test::serial;

const ACCOUNT: &str = "111111111111";

fn job(service: &'static str, region: &str) -> ScopeJob {
    ScopeJob {
        stack: "dev".into(),
        account_id: ACCOUNT.into(),
        region: Some(region.into()),
        service,
    }
}

fn vpc(region: &str) -> NewResource {
    NewResource {
        arn: format!("arn:aws:ec2:{region}:{ACCOUNT}:vpc/vpc-1"),
        region: region.to_string(),
        resource_type: "vpc",
        name: Some("main".into()),
        tags: std::collections::BTreeMap::default(),
        metadata: json!({}),
    }
}

async fn started(db: &sea_orm::DatabaseConnection) -> sync_runs::Model {
    match sync_runs::Model::start(db, "test", None).await.unwrap() {
        StartOutcome::Started(run) => run,
        StartOutcome::AlreadyActive(_) => panic!("expected a new run"),
    }
}

#[tokio::test]
#[serial]
async fn only_one_run_is_active_until_it_finishes() {
    let boot = boot_test::<App>().await.unwrap();
    let db = &boot.app_context.db;

    let first = started(db).await;
    assert_eq!(first.status, "queued");
    match sync_runs::Model::start(db, "test", None).await.unwrap() {
        StartOutcome::AlreadyActive(active) => assert_eq!(active.id, first.id),
        StartOutcome::Started(_) => panic!("a second run must not start"),
    }

    first
        .into_active_model()
        .finish(sync_runs::RunStatus::Succeeded, &[])
        .await_with(db)
        .await
        .unwrap();
    assert!(matches!(
        sync_runs::Model::start(db, "test", None).await.unwrap(),
        StartOutcome::Started(_)
    ));
}

#[tokio::test]
#[serial]
async fn an_abandoned_run_is_failed_so_a_new_one_can_start() {
    let boot = boot_test::<App>().await.unwrap();
    let db = &boot.app_context.db;

    let stuck = started(db).await;
    let mut old = stuck.clone().into_active_model();
    old.started_at = ActiveValue::Set((Utc::now() - Duration::hours(2)).into());
    old.update(db).await.unwrap();

    let StartOutcome::Started(fresh) = sync_runs::Model::start(db, "test", None).await.unwrap()
    else {
        panic!("a stale run must not block");
    };
    assert_ne!(fresh.id, stuck.id);
    let stuck = sync_runs::Model::find_by_id(db, stuck.id).await.unwrap();
    assert_eq!(stuck.status, "failed");
    assert!(!stuck.is_active());
    assert!(stuck.scope_errors()[0].message.contains("abandoned"));
}

#[tokio::test]
#[serial]
async fn a_failed_scope_is_reported_and_deletes_nothing() {
    let boot = boot_test::<App>().await.unwrap();
    let db = &boot.app_context.db;

    let calls = Arc::new(AtomicUsize::new(0));
    let healthy: Box<Fetch<'_>> =
        Box::new(|j: ScopeJob| async move { Ok(vec![vpc(j.region.as_deref().unwrap())]) }.boxed());
    let run = started(db).await;
    let jobs = vec![job("ec2", "eu-central-1"), job("ec2", "eu-west-1")];
    let done = run_scopes(db, run, jobs.clone(), 4, &*healthy)
        .await
        .unwrap();
    assert_eq!(
        (
            done.status.as_str(),
            done.created_count,
            done.resources_seen
        ),
        ("succeeded", 2, 2)
    );
    assert_eq!((done.scopes_total, done.scopes_done), (2, 2));
    assert!(!done.is_active());

    let counter = Arc::clone(&calls);
    let flaky: Box<Fetch<'_>> = Box::new(move |j: ScopeJob| {
        let counter = Arc::clone(&counter);
        async move {
            counter.fetch_add(1, Ordering::SeqCst);
            if j.region.as_deref() == Some("eu-west-1") {
                Err(CollectError("ec2:DescribeVpcs: AccessDenied".into()))
            } else {
                Ok(vec![])
            }
        }
        .boxed()
    });
    let run = started(db).await;
    let partial = run_scopes(db, run, jobs.clone(), 4, &*flaky).await.unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    assert_eq!(partial.status, "partial");
    assert_eq!(
        partial.deleted_count, 1,
        "the healthy empty scope deletes its own vpc"
    );
    let errors = partial.scope_errors();
    assert_eq!(errors.len(), 1);
    assert_eq!(errors[0].scope, "dev/eu-west-1/ec2");
    assert!(errors[0].message.contains("AccessDenied"));

    let still_active = entity::Entity::find()
        .filter(entity::Column::DeletedAt.is_null())
        .count(db)
        .await
        .unwrap();
    assert_eq!(still_active, 1, "the failing scope's resource survives");

    let broken: Box<Fetch<'_>> =
        Box::new(|_| async { Err(CollectError("sts:AssumeRole: denied".into())) }.boxed());
    let run = started(db).await;
    let failed = run_scopes(db, run, jobs, 4, &*broken).await.unwrap();
    assert_eq!(failed.status, "failed");
    let still_active = entity::Entity::find()
        .filter(entity::Column::DeletedAt.is_null())
        .count(db)
        .await
        .unwrap();
    assert_eq!(still_active, 1);
}
