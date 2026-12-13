use loco_rs::testing::prelude::*;
use locotery_lib::{
    app::App,
    models::{
        scan_runs::{self, StartOutcome, Totals},
        sync_runs::RunStatus,
    },
};
use sea_orm::{ActiveModelTrait, ActiveValue::Set, IntoActiveModel};
use serial_test::serial;

async fn start(db: &sea_orm::DatabaseConnection) -> StartOutcome {
    scan_runs::Model::start(db, "test", None).await.unwrap()
}

#[tokio::test]
#[serial]
async fn only_one_scan_can_be_active_and_finishing_frees_the_slot() {
    let boot = boot_test::<App>().await.unwrap();
    let db = &boot.app_context.db;

    let StartOutcome::Started(first) = start(db).await else {
        panic!("expected a new scan");
    };
    assert!(first.is_active());
    let StartOutcome::AlreadyActive(blocked) = start(db).await else {
        panic!("a second scan must not start");
    };
    assert_eq!(blocked.id, first.id);

    let totals = Totals {
        components: 3,
        opened: 7,
        resolved: 2,
        open_total: 5,
        ..Totals::default()
    };
    let done = first
        .into_active_model()
        .finish(
            db,
            RunStatus::Partial,
            totals,
            &["CISA KEV: down".to_string()],
        )
        .await
        .unwrap();
    assert!(!done.is_active());
    assert_eq!(
        (
            done.status.as_str(),
            done.opened,
            done.resolved,
            done.open_total
        ),
        ("partial", 7, 2, 5)
    );
    assert_eq!(done.error_messages(), vec!["CISA KEV: down".to_string()]);
    assert!(done.finished_at.is_some());

    let StartOutcome::Started(next) = start(db).await else {
        panic!("the slot is free again");
    };
    assert!(next.id > done.id);
    assert_eq!(
        scan_runs::Model::latest(db).await.unwrap().unwrap().id,
        next.id
    );
}

#[tokio::test]
#[serial]
async fn an_abandoned_scan_is_failed_so_a_new_one_can_start() {
    let boot = boot_test::<App>().await.unwrap();
    let db = &boot.app_context.db;
    let StartOutcome::Started(stuck) = start(db).await else {
        panic!("expected a new scan");
    };

    let mut old = stuck.clone().into_active_model();
    old.started_at = Set((chrono::Utc::now() - chrono::Duration::hours(2)).into());
    old.update(db).await.unwrap();

    let StartOutcome::Started(fresh) = start(db).await else {
        panic!("a dead scan must not block forever");
    };
    assert_ne!(fresh.id, stuck.id);
    let failed = scan_runs::Model::find_by_id(db, stuck.id).await.unwrap();
    assert_eq!(failed.status, "failed");
    assert!(!failed.is_active());
    assert!(failed.error_messages()[0].contains("abandoned"));
}
