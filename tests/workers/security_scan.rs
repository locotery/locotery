use loco_rs::{app::AppContext, testing::prelude::*};
use locotery_lib::{
    app::App,
    models::{
        scan_runs::{self, StartOutcome},
        sync_runs::{self, RunStatus},
    },
    services::security::scan::{self, NvdRefresh},
    settings::Settings,
    workers::security_scan,
};
use sea_orm::IntoActiveModel;
use serial_test::serial;

/// Scanning on, with a CISA URL that cannot connect, so a scan runs without
/// touching the network: it has no components and its only problem is the feed.
fn enable_scanning(ctx: &AppContext) {
    let mut settings = Settings::from_context(ctx).unwrap();
    settings.security.enabled = true;
    settings.security.kev_url = "http://127.0.0.1:1/kev.json".to_string();
    ctx.shared_store.insert(settings);
}

async fn finished_sync(ctx: &AppContext, status: RunStatus) -> i64 {
    let sync_runs::StartOutcome::Started(run) = sync_runs::Model::start(&ctx.db, "test", None)
        .await
        .unwrap()
    else {
        panic!("expected a new sync");
    };
    let id = run.id;
    run.into_active_model()
        .finish(status, &[])
        .await_with(&ctx.db)
        .await
        .unwrap();
    id
}

#[tokio::test]
#[serial]
async fn a_finished_sync_is_followed_by_a_scan_that_records_feed_problems() {
    let boot = boot_test::<App>().await.unwrap();
    let ctx = &boot.app_context;
    enable_scanning(ctx);
    let sync = finished_sync(ctx, RunStatus::Succeeded).await;

    security_scan::queue_after_sync(ctx, sync).await;

    let run = scan_runs::Model::latest(&ctx.db).await.unwrap().unwrap();
    assert_eq!(run.trigger, "after-sync");
    assert_eq!(run.status, "partial", "the feed failed, nothing else did");
    assert!(!run.is_active());
    assert!(run.error_messages()[0].starts_with("CISA KEV"));
}

#[tokio::test]
#[serial]
async fn no_scan_follows_a_failed_sync_or_a_disabled_scanner() {
    let boot = boot_test::<App>().await.unwrap();
    let ctx = &boot.app_context;

    enable_scanning(ctx);
    let failed = finished_sync(ctx, RunStatus::Failed).await;
    security_scan::queue_after_sync(ctx, failed).await;
    assert!(scan_runs::Model::latest(&ctx.db).await.unwrap().is_none());

    let mut settings = Settings::from_context(ctx).unwrap();
    settings.security.enabled = false;
    ctx.shared_store.insert(settings);
    let ok = finished_sync(ctx, RunStatus::Succeeded).await;
    security_scan::queue_after_sync(ctx, ok).await;
    assert!(scan_runs::Model::latest(&ctx.db).await.unwrap().is_none());
}

#[tokio::test]
#[serial]
async fn the_inline_variant_returns_the_finished_scan_and_skips_when_one_is_active() {
    let boot = boot_test::<App>().await.unwrap();
    let ctx = &boot.app_context;
    enable_scanning(ctx);
    let sync = finished_sync(ctx, RunStatus::Succeeded).await;

    let run = security_scan::run_after_sync(ctx, sync)
        .await
        .unwrap()
        .expect("a scan was due");
    assert_eq!(
        (run.status.as_str(), run.trigger.as_str()),
        ("partial", "after-sync")
    );

    let StartOutcome::Started(_) = scan_runs::Model::start(&ctx.db, "manual", None)
        .await
        .unwrap()
    else {
        panic!("expected a new scan");
    };
    assert!(
        security_scan::run_after_sync(ctx, sync)
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
#[serial]
async fn a_disabled_scanner_fails_the_run_and_a_finished_run_is_not_rerun() {
    let boot = boot_test::<App>().await.unwrap();
    let ctx = &boot.app_context;
    let StartOutcome::Started(run) = scan_runs::Model::start(&ctx.db, "manual", None)
        .await
        .unwrap()
    else {
        panic!("expected a new scan");
    };

    let err = scan::run(ctx, run.id, NvdRefresh::RespectAge)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("disabled"));
    let failed = scan_runs::Model::find_by_id(&ctx.db, run.id).await.unwrap();
    assert_eq!(failed.status, "failed");
    assert!(failed.error_messages()[0].contains("settings.security.enabled"));

    enable_scanning(ctx);
    scan::run(ctx, run.id, NvdRefresh::RespectAge)
        .await
        .unwrap();
    let again = scan_runs::Model::find_by_id(&ctx.db, run.id).await.unwrap();
    assert_eq!(
        again.status, "failed",
        "a redelivered job does not rerun it"
    );
}

#[tokio::test]
#[serial]
async fn rules_are_checked_even_when_the_feeds_fail() {
    use locotery_lib::models::_entities::{resources, rule_findings};
    use sea_orm::{ActiveModelTrait, ActiveValue::Set, EntityTrait};

    let boot = boot_test::<App>().await.unwrap();
    let ctx = &boot.app_context;
    enable_scanning(ctx);
    let now = chrono::Utc::now().fixed_offset();
    resources::ActiveModel {
        account_id: Set("111111111111".to_string()),
        stack: Set("dev".to_string()),
        region: Set("eu-central-1".to_string()),
        service: Set("ec2".to_string()),
        resource_type: Set("volume".to_string()),
        arn: Set("arn:aws:ec2:eu-central-1:111111111111:volume/vol-1".to_string()),
        name: Set(Some("vol-1".to_string())),
        tags: Set(serde_json::json!({})),
        metadata: Set(serde_json::json!({"encrypted": false})),
        metadata_hash: Set("h".to_string()),
        first_seen_at: Set(now),
        last_seen_at: Set(now),
        ..Default::default()
    }
    .insert(&ctx.db)
    .await
    .unwrap();
    let sync = finished_sync(ctx, RunStatus::Succeeded).await;

    let run = security_scan::run_after_sync(ctx, sync)
        .await
        .unwrap()
        .expect("a scan was due");
    assert_eq!(run.status, "partial", "the CISA feed was unreachable");

    let stored = rule_findings::Entity::find().all(&ctx.db).await.unwrap();
    assert_eq!(stored.len(), 1);
    assert_eq!(stored[0].rule_id, "ebs-volume-unencrypted");
}
