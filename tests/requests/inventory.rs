use chrono::Utc;
use loco_rs::{app::AppContext, testing::prelude::*};
use locotery_lib::{
    app::App,
    models::{
        resources::{self, ScanScope},
        sync_runs::{self, StartOutcome},
    },
    services::aws::collector::NewResource,
};
use sea_orm::{ColumnTrait, EntityTrait, QueryFilter};
use serde_json::json;
use serial_test::serial;

use super::prepare_data::{
    ADMIN_EMAIL, VIEWER_EMAIL, csrf_from, seed_accounts, sign_in_as, with_cookies,
};

fn resource(
    account: &str,
    region: &str,
    kind: &'static str,
    name: &str,
    tags: &[(&str, &str)],
) -> NewResource {
    NewResource {
        arn: format!("arn:aws:ec2:{region}:{account}:{kind}/{name}"),
        region: region.to_string(),
        resource_type: kind,
        name: Some(name.to_string()),
        tags: tags
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect(),
        metadata: json!({ "state": "running" }),
    }
}

async fn seed_inventory(ctx: &AppContext) {
    seed::<App>(ctx).await.unwrap();
    seed_accounts(ctx).await;
    let dev = ScanScope {
        account_id: "000000000002",
        stack: "dev",
        region: Some("eu-central-1"),
        service: "ec2",
    };
    let prod = ScanScope {
        account_id: "000000000004",
        stack: "prod",
        region: Some("eu-central-1"),
        service: "ec2",
    };
    let mut dev_found: Vec<_> = (0..27)
        .map(|n| {
            resource(
                "000000000002",
                "eu-central-1",
                "instance",
                &format!("web-{n:02}"),
                &[
                    ("Owner", "platform"),
                    ("environment", "dev"),
                    ("application", "app"),
                ],
            )
        })
        .collect();
    dev_found.push(resource(
        "000000000002",
        "eu-central-1",
        "instance",
        "untagged",
        &[],
    ));
    let now = Utc::now().into();
    resources::Model::apply_scan(&ctx.db, None, dev, dev_found, now)
        .await
        .unwrap();
    resources::Model::apply_scan(
        &ctx.db,
        None,
        prod,
        vec![resource(
            "000000000004",
            "eu-central-1",
            "instance",
            "db-proxy",
            &[("Owner", "dba")],
        )],
        now,
    )
    .await
    .unwrap();
}

#[tokio::test]
#[serial]
async fn signed_out_users_are_sent_to_login() {
    request::<App, _, _>(|request, _ctx| async move {
        let res = request
            .get("/inventory")
            .add_header("accept", "text/html")
            .await;
        res.assert_status_see_other();
        let res = request
            .get("/inventory")
            .add_header("hx-request", "true")
            .await;
        res.assert_status_unauthorized();
        assert_eq!(res.header("hx-redirect"), "/login");
    })
    .await;
}

#[tokio::test]
#[serial]
async fn lists_filters_and_paginates_with_the_right_fragment_per_hx_target() {
    request::<App, _, _>(|mut request, ctx| async move {
        seed_inventory(&ctx).await;
        sign_in_as(&mut request, &ctx, VIEWER_EMAIL).await;

        let full = request.get("/inventory").await;
        full.assert_status_ok();
        let body = full.text();
        assert!(body.contains("<html"));
        assert!(body.contains(r#"id="filters""#));
        assert!(body.contains("29 resources"));
        assert!(body.contains("Page 1 of 2"));
        assert!(body.contains("No sync has run yet."));
        assert!(!body.contains("Sync now"), "viewers cannot start a sync");
        assert!(body.contains("untagged"));

        let results = request
            .get("/inventory?stack=dev&q=WEB-0")
            .add_header("hx-request", "true")
            .add_header("hx-target", "inventory-results")
            .await;
        let body = results.text();
        assert!(!body.contains("<html") && !body.contains(r#"id="filters""#));
        assert!(body.contains("10 resources"));
        assert!(body.contains("web-05") && !body.contains("db-proxy"));

        let main = request
            .get("/inventory?stack=prod")
            .add_header("hx-request", "true")
            .add_header("hx-target", "inventory-main")
            .await;
        let body = main.text();
        assert!(!body.contains("<html"));
        assert!(body.contains(r#"id="filters""#) && body.contains("db-proxy"));
        assert!(
            !body.contains(r#"<option value="ec2" selected>"#),
            "no service chosen yet"
        );
        assert!(body.contains(r#"name="stack" value="prod""#));

        let page_two = request
            .get("/inventory?stack=dev&page=2")
            .add_header("hx-request", "true")
            .add_header("hx-target", "inventory-results")
            .await;
        let body = page_two.text();
        assert!(body.contains("Page 2 of 2"));
        assert!(body.contains("Previous"));
        assert!(
            body.contains("/inventory?stack=dev"),
            "pagination keeps the stack"
        );

        let missing = request
            .get("/inventory?tags=missing&stack=all")
            .add_header("hx-request", "true")
            .add_header("hx-target", "inventory-results")
            .await
            .text();
        assert!(
            missing.contains("2 resources"),
            "the untagged dev instance and the prod one lacking tags: {missing}"
        );
        assert!(missing.contains("Tag compliance"));

        let by_tag = request
            .get("/inventory?tag=Owner:dba")
            .add_header("hx-request", "true")
            .add_header("hx-target", "inventory-results")
            .await
            .text();
        assert!(by_tag.contains("1 resource") && by_tag.contains("db-proxy"));
    })
    .await;
}

#[tokio::test]
#[serial]
async fn unknown_stack_is_rejected_and_empty_filters_mean_any() {
    request::<App, _, _>(|mut request, ctx| async move {
        seed_inventory(&ctx).await;
        sign_in_as(&mut request, &ctx, VIEWER_EMAIL).await;
        request
            .get("/inventory?stack=qa")
            .await
            .assert_status_bad_request();
        let res = request
            .get("/inventory?stack=all&q=&service=&type=&region=&tag=")
            .await;
        res.assert_status_ok();
        assert!(res.text().contains("29 resources"));
    })
    .await;
}

#[tokio::test]
#[serial]
async fn region_and_type_filters_narrow_the_results() {
    request::<App, _, _>(|mut request, ctx| async move {
        seed_inventory(&ctx).await;
        let east = ScanScope {
            account_id: "000000000002",
            stack: "dev",
            region: Some("us-east-1"),
            service: "ec2",
        };
        resources::Model::apply_scan(
            &ctx.db,
            None,
            east,
            vec![resource(
                "000000000002",
                "us-east-1",
                "instance",
                "east-only",
                &[],
            )],
            Utc::now().into(),
        )
        .await
        .unwrap();
        sign_in_as(&mut request, &ctx, VIEWER_EMAIL).await;

        let by_region = request
            .get("/inventory?stack=all&region=us-east-1")
            .add_header("hx-request", "true")
            .add_header("hx-target", "inventory-results")
            .await
            .text();
        assert!(by_region.contains("1 resource"), "{by_region}");
        assert!(by_region.contains("east-only") && !by_region.contains("web-05"));
        assert!(by_region.contains(r#"id="inventory-facets" class="facets" hx-swap-oob"#));
        assert!(
            by_region.contains("ec2 (1)"),
            "service counts follow the region: {by_region}"
        );
        assert!(
            by_region.contains("eu-central-1 ("),
            "region list keeps every region"
        );

        let by_type = request
            .get("/inventory?stack=all&type=bucket")
            .add_header("hx-request", "true")
            .add_header("hx-target", "inventory-results")
            .await
            .text();
        assert!(by_type.contains("0 resources"), "{by_type}");
    })
    .await;
}

#[tokio::test]
#[serial]
async fn detail_renders_as_drawer_or_page_with_history() {
    request::<App, _, _>(|mut request, ctx| async move {
        seed_inventory(&ctx).await;
        let scope = ScanScope {
            account_id: "000000000004",
            stack: "prod",
            region: Some("eu-central-1"),
            service: "ec2",
        };
        let mut changed = resource(
            "000000000004",
            "eu-central-1",
            "instance",
            "db-proxy",
            &[("Owner", "sre")],
        );
        changed.metadata = json!({ "state": "stopped" });
        resources::Model::apply_scan(
            &ctx.db,
            None,
            scope,
            vec![changed],
            (Utc::now() + chrono::Duration::minutes(5)).into(),
        )
        .await
        .unwrap();
        sign_in_as(&mut request, &ctx, VIEWER_EMAIL).await;

        let id = locotery_lib::models::_entities::resources::Entity::find()
            .filter(
                locotery_lib::models::_entities::resources::Column::Arn
                    .eq("arn:aws:ec2:eu-central-1:000000000004:instance/db-proxy"),
            )
            .one(&ctx.db)
            .await
            .unwrap()
            .unwrap()
            .id;

        let drawer = request
            .get(&format!("/inventory/{id}"))
            .add_header("hx-request", "true")
            .await;
        drawer.assert_status_ok();
        let body = drawer.text();
        assert!(!body.contains("<html") && body.contains("data-close-drawer"));
        assert!(
            body.contains("tag:Owner")
                && body.contains("<del>dba</del>")
                && body.contains("<ins>sre</ins>")
        );
        assert!(body.contains("<del>running</del>") && body.contains("<ins>stopped</ins>"));
        assert!(body.contains("Missing required: environment, application"));

        let page = request.get(&format!("/inventory/{id}")).await;
        assert!(page.text().contains("<html"));
        request
            .get("/inventory/999999")
            .await
            .assert_status_not_found();
    })
    .await;
}

#[tokio::test]
#[serial]
async fn sync_is_admin_only_and_reports_progress_and_failure() {
    request_with_config::<App, _, _>(with_cookies(), |mut request, ctx| async move {
        seed::<App>(&ctx).await.unwrap();
        seed_accounts(&ctx).await;

        sign_in_as(&mut request, &ctx, VIEWER_EMAIL).await;
        let token = csrf_from(&request, "/inventory").await;
        request
            .post("/inventory/sync")
            .add_header("x-csrf-token", token.as_str())
            .await
            .assert_status_forbidden();
        assert!(sync_runs::Model::latest(&ctx.db).await.unwrap().is_none());

        sign_in_as(&mut request, &ctx, ADMIN_EMAIL).await;
        let page = request.get("/inventory").await.text();
        assert!(page.contains("Sync now"));
        let token = csrf_from(&request, "/inventory").await;

        let res = request
            .post("/inventory/sync")
            .add_header("hx-request", "true")
            .add_header("x-csrf-token", token.as_str())
            .await;
        res.assert_status_ok();
        let body = res.text();
        assert!(
            body.contains("sync-failed"),
            "AWS is disabled in tests, so the run fails at once: {body}"
        );
        assert!(body.contains("settings.aws.enabled"));
        assert_eq!(
            res.header("hx-trigger"),
            "inventory-synced",
            "a finished run tells the table to refresh"
        );
        assert!(!body.contains("every 2s"), "a finished run stops polling");

        let run = sync_runs::Model::latest(&ctx.db).await.unwrap().unwrap();
        assert!(!run.is_active());
        let status = request.get(&format!("/inventory/sync/{}", run.id)).await;
        status.assert_status_ok();
        assert!(status.text().contains("sync-failed"));
    })
    .await;
}

#[tokio::test]
#[serial]
async fn an_active_run_polls_and_blocks_a_second_start() {
    request_with_config::<App, _, _>(with_cookies(), |mut request, ctx| async move {
        seed::<App>(&ctx).await.unwrap();
        seed_accounts(&ctx).await;
        let StartOutcome::Started(active) = sync_runs::Model::start(&ctx.db, "manual", None)
            .await
            .unwrap()
        else {
            panic!("expected a new run");
        };
        sign_in_as(&mut request, &ctx, ADMIN_EMAIL).await;

        let page = request.get("/inventory").await.text();
        assert!(page.contains(&format!(r#"hx-get="/inventory/sync/{}""#, active.id)));
        assert!(page.contains(r#"hx-trigger="every 2s""#));

        let token = csrf_from(&request, "/inventory").await;
        let res = request
            .post("/inventory/sync")
            .add_header("x-csrf-token", token.as_str())
            .await;
        let body = res.text();
        assert!(body.contains("A sync is already running."));
        assert!(body.contains("disabled"));
        assert!(
            res.maybe_header("hx-trigger").is_none(),
            "nothing finished, so no table refresh"
        );
    })
    .await;
}

#[tokio::test]
#[serial]
async fn dashboard_shows_resource_counts_per_stack() {
    request::<App, _, _>(|mut request, ctx| async move {
        seed_inventory(&ctx).await;
        sign_in_as(&mut request, &ctx, VIEWER_EMAIL).await;
        let body = request.get("/").await.text();
        assert!(body.contains("<strong>28</strong> resources"));
        assert!(body.contains(r#"href="/inventory?stack=prod""#));
        assert!(body.contains("<strong>1</strong> resource<"));
    })
    .await;
}

#[tokio::test]
#[serial]
async fn without_accounts_sync_asks_for_one_and_the_table_explains() {
    request_with_config::<App, _, _>(with_cookies(), |mut request, ctx| async move {
        seed::<App>(&ctx).await.unwrap();
        sign_in_as(&mut request, &ctx, ADMIN_EMAIL).await;

        let page = request.get("/inventory").await.text();
        assert!(page.contains("Add an AWS account"), "{page}");
        assert!(page.contains(r#"href="/admin/accounts""#));

        let token = csrf_from(&request, "/inventory").await;
        let res = request
            .post("/inventory/sync")
            .add_header("hx-request", "true")
            .add_header("x-csrf-token", token.as_str())
            .await;
        assert!(res.text().contains("Add an account first"));
        assert!(
            sync_runs::Model::latest(&ctx.db).await.unwrap().is_none(),
            "no run is created"
        );
    })
    .await;
}
