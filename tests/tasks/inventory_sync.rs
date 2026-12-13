use loco_rs::{boot::run_task, task, testing::prelude::*};
use locotery_lib::{
    app::App,
    models::sync_runs::{self, StartOutcome},
};
use sea_orm::{EntityTrait, PaginatorTrait};
use serial_test::serial;

/// With a sync already active the task must exit cleanly without starting a
/// second one, which also keeps this test off the network.
#[tokio::test]
#[serial]
async fn does_nothing_while_a_sync_is_already_running() {
    let boot = boot_test::<App>().await.unwrap();
    let db = &boot.app_context.db;
    let StartOutcome::Started(active) = sync_runs::Model::start(db, "test", None).await.unwrap()
    else {
        panic!("expected a new run");
    };

    run_task::<App>(
        &boot.app_context,
        Some(&"inventory:sync".to_string()),
        &task::Vars::default(),
    )
    .await
    .unwrap();

    let runs = locotery_lib::models::_entities::sync_runs::Entity::find()
        .count(db)
        .await
        .unwrap();
    assert_eq!(runs, 1);
    let unchanged = sync_runs::Model::find_by_id(db, active.id).await.unwrap();
    assert_eq!(unchanged.status, "queued");
}
