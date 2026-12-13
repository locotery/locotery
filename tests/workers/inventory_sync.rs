use loco_rs::bgworker::BackgroundWorker;
use loco_rs::testing::prelude::*;
use locotery_lib::{
    app::App,
    models::sync_runs,
    workers::inventory_sync::{Worker, WorkerArgs},
};
use serial_test::serial;

/// Runs against an unknown run id, so it fails on the database lookup before
/// any AWS call is made.
#[tokio::test]
#[serial]
async fn unknown_run_id_is_an_error_not_a_panic() {
    let boot = boot_test::<App>().await.unwrap();
    let result = Worker::perform_later(&boot.app_context, WorkerArgs { run_id: 424_242 }).await;
    assert!(result.is_err());
    assert!(
        sync_runs::Model::latest(&boot.app_context.db)
            .await
            .unwrap()
            .is_none()
    );
}
