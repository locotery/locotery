use chrono::Utc;
use loco_rs::{app::AppContext, testing::prelude::*};
use locotery_lib::{
    app::App,
    models::{
        _entities::{component_lookups, cve_records, findings, resources, rule_findings},
        scan_runs::{self, StartOutcome},
    },
};
use sea_orm::{ActiveModelTrait, ActiveValue::Set};
use serde_json::json;
use serial_test::serial;

use super::prepare_data::{
    ADMIN_EMAIL, VIEWER_EMAIL, csrf_from, seed_accounts, sign_in_as, with_cookies,
};

async fn resource(ctx: &AppContext, stack: &str, name: &str) -> i64 {
    let now = Utc::now().fixed_offset();
    resources::ActiveModel {
        account_id: Set("000000000002".to_string()),
        stack: Set(stack.to_string()),
        region: Set("eu-central-1".to_string()),
        service: Set("rds".to_string()),
        resource_type: Set("db-instance".to_string()),
        arn: Set(format!("arn:aws:rds:eu-central-1:000000000002:db:{name}")),
        name: Set(Some(name.to_string())),
        tags: Set(json!({})),
        metadata: Set(json!({"engine": "postgres", "engine_version": "16.2"})),
        metadata_hash: Set("h".to_string()),
        first_seen_at: Set(now),
        last_seen_at: Set(now),
        ..Default::default()
    }
    .insert(&ctx.db)
    .await
    .unwrap()
    .id
}

async fn cve(ctx: &AppContext, id: &str, severity: &str, score: f64, kev: bool) {
    cve_records::ActiveModel {
        cve_id: Set(id.to_string()),
        description: Set(format!("Description of {id}")),
        cvss_score: Set(Some(score)),
        severity: Set(Some(severity.to_string())),
        kev: Set(kev),
        kev_due_date: Set(kev.then(|| "2026-12-31".to_string())),
        kev_ransomware: Set(false),
        ..Default::default()
    }
    .insert(&ctx.db)
    .await
    .unwrap();
}

async fn finding(ctx: &AppContext, resource_id: i64, cve_id: &str, resolved: bool) {
    let now = Utc::now().fixed_offset();
    findings::ActiveModel {
        resource_id: Set(resource_id),
        cve_id: Set(cve_id.to_string()),
        vendor: Set("postgresql".to_string()),
        product: Set("postgresql".to_string()),
        version: Set("16.2".to_string()),
        source: Set("engine".to_string()),
        basis: Set("range".to_string()),
        first_seen_at: Set(now),
        last_seen_at: Set(now),
        resolved_at: Set(resolved.then_some(now)),
        ..Default::default()
    }
    .insert(&ctx.db)
    .await
    .unwrap();
}

async fn scanned(ctx: &AppContext) {
    component_lookups::ActiveModel {
        vendor: Set("postgresql".to_string()),
        product: Set("postgresql".to_string()),
        version: Set("16.2".to_string()),
        fetched_at: Set(Utc::now().fixed_offset()),
        candidate_count: Set(3),
        ..Default::default()
    }
    .insert(&ctx.db)
    .await
    .unwrap();
}

async fn seed_findings(ctx: &AppContext) {
    seed::<App>(ctx).await.unwrap();
    seed_accounts(ctx).await;
    let dev = resource(ctx, "dev", "dev-db").await;
    let prod = resource(ctx, "prod", "prod-db").await;
    cve(ctx, "CVE-2026-0003", "medium", 5.0, false).await;
    cve(ctx, "CVE-2026-0002", "critical", 9.8, false).await;
    cve(ctx, "CVE-2026-0001", "high", 7.5, true).await;
    cve(ctx, "CVE-2026-0004", "low", 2.0, false).await;
    finding(ctx, dev, "CVE-2026-0003", false).await;
    finding(ctx, dev, "CVE-2026-0002", false).await;
    finding(ctx, dev, "CVE-2026-0001", false).await;
    finding(ctx, prod, "CVE-2026-0002", false).await;
    finding(ctx, dev, "CVE-2026-0004", true).await;
    scanned(ctx).await;
}

#[tokio::test]
#[serial]
async fn signed_out_visitors_are_sent_to_login() {
    request::<App, _, _>(|request, _ctx| async move {
        let res = request
            .get("/security")
            .add_header("accept", "text/html")
            .await;
        res.assert_status_see_other();
        assert!(
            res.header("location")
                .to_str()
                .unwrap()
                .starts_with("/login?return_to=")
        );
    })
    .await;
}

#[tokio::test]
#[serial]
async fn exploited_cves_come_first_then_by_cvss_and_resolved_ones_are_hidden() {
    request::<App, _, _>(|mut request, ctx| async move {
        seed_findings(&ctx).await;
        sign_in_as(&mut request, &ctx, VIEWER_EMAIL).await;

        let page = request.get("/security").await;
        page.assert_status_ok();
        let body = page.text();
        assert!(body.contains("<html"));
        assert!(body.contains(r#"href="/security""#), "nav link");
        let position = |needle: &str| body.find(needle).unwrap_or_else(|| panic!("no {needle}"));
        assert!(
            position("CVE-2026-0001") < position("CVE-2026-0002"),
            "exploited first"
        );
        assert!(
            position("CVE-2026-0002") < position("CVE-2026-0003"),
            "then by CVSS"
        );
        assert!(
            !body.contains("CVE-2026-0004"),
            "resolved findings are hidden"
        );
        assert!(body.contains("4 findings"));
        assert!(body.contains("1 actively exploited"));

        let with_resolved = request.get("/security?resolved=1").await.text();
        assert!(with_resolved.contains("CVE-2026-0004"));
    })
    .await;
}

#[tokio::test]
#[serial]
async fn filters_narrow_the_list_and_htmx_gets_only_the_results() {
    request::<App, _, _>(|mut request, ctx| async move {
        seed_findings(&ctx).await;
        sign_in_as(&mut request, &ctx, VIEWER_EMAIL).await;

        let critical = request.get("/security?severity=critical").await.text();
        assert!(critical.contains("CVE-2026-0002") && !critical.contains("CVE-2026-0003"));
        assert!(critical.contains("2 findings"));

        let exploited = request.get("/security?kev=1").await.text();
        assert!(exploited.contains("CVE-2026-0001") && !exploited.contains("CVE-2026-0002"));

        let nothing = request.get("/security?q=no-such-thing").await.text();
        assert!(nothing.contains("No findings match the filters"));

        let searched = request.get("/security?q=prod-db").await.text();
        assert!(searched.contains("prod-db") && !searched.contains("dev-db"));

        let dev = request.get("/security?stack=dev").await.text();
        assert!(dev.contains("dev-db") && !dev.contains("prod-db"));

        let partial = request
            .get("/security?severity=high")
            .add_header("hx-request", "true")
            .add_header("hx-target", "security-results")
            .await;
        partial.assert_status_ok();
        let body = partial.text();
        assert!(!body.contains("<html") && !body.contains(r#"id="filters""#));
        assert!(body.contains("CVE-2026-0001"));
    })
    .await;
}

#[tokio::test]
#[serial]
async fn before_any_scan_the_page_says_so() {
    request::<App, _, _>(|mut request, ctx| async move {
        seed::<App>(&ctx).await.unwrap();
        seed_accounts(&ctx).await;
        sign_in_as(&mut request, &ctx, VIEWER_EMAIL).await;

        let body = request.get("/security").await.text();
        assert!(body.contains("No scan has run yet"));
        assert!(body.contains("security:scan"));
    })
    .await;
}

#[tokio::test]
#[serial]
async fn scan_now_is_admin_only_and_reports_progress_and_failure() {
    request_with_config::<App, _, _>(with_cookies(), |mut request, ctx| async move {
        seed::<App>(&ctx).await.unwrap();
        seed_accounts(&ctx).await;

        sign_in_as(&mut request, &ctx, VIEWER_EMAIL).await;
        let page = request.get("/security").await.text();
        assert!(!page.contains("Force NVD refresh"));
        let token = csrf_from(&request, "/security").await;
        request
            .post("/security/scan")
            .add_header("x-csrf-token", token.as_str())
            .await
            .assert_status_forbidden();
        assert!(scan_runs::Model::latest(&ctx.db).await.unwrap().is_none());

        sign_in_as(&mut request, &ctx, ADMIN_EMAIL).await;
        let page = request.get("/security").await.text();
        assert!(page.contains("Force NVD refresh"));
        assert!(page.contains("No scan has run yet"));
        let token = csrf_from(&request, "/security").await;

        let res = request
            .post("/security/scan")
            .add_header("hx-request", "true")
            .add_header("x-csrf-token", token.as_str())
            .await;
        res.assert_status_ok();
        let body = res.text();
        assert!(
            body.contains("sync-failed"),
            "scanning is disabled in tests, so the run fails at once: {body}"
        );
        assert!(body.contains("settings.security.enabled"));
        assert!(!body.contains("every 2s"), "a finished run stops polling");

        let run = scan_runs::Model::latest(&ctx.db).await.unwrap().unwrap();
        assert_eq!((run.trigger.as_str(), run.is_active()), ("manual", false));
        let status = request.get(&format!("/security/scan/{}", run.id)).await;
        status.assert_status_ok();
        assert!(status.text().contains("sync-failed"));
        assert_eq!(
            status.header("hx-refresh"),
            "true",
            "the poll that sees it finish reloads the page"
        );
    })
    .await;
}

#[tokio::test]
#[serial]
async fn an_active_scan_polls_and_blocks_a_second_start() {
    request_with_config::<App, _, _>(with_cookies(), |mut request, ctx| async move {
        seed::<App>(&ctx).await.unwrap();
        seed_accounts(&ctx).await;
        let StartOutcome::Started(active) = scan_runs::Model::start(&ctx.db, "after-sync", None)
            .await
            .unwrap()
        else {
            panic!("expected a new scan");
        };
        sign_in_as(&mut request, &ctx, ADMIN_EMAIL).await;

        let page = request.get("/security").await.text();
        assert!(page.contains(&format!(r#"hx-get="/security/scan/{}""#, active.id)));

        let token = csrf_from(&request, "/security").await;
        let res = request
            .post("/security/scan")
            .add_header("hx-request", "true")
            .add_header("x-csrf-token", token.as_str())
            .await;
        res.assert_status_ok();
        assert!(res.text().contains("already running"));

        let poll = request.get(&format!("/security/scan/{}", active.id)).await;
        assert!(poll.maybe_header("hx-refresh").is_none(), "still running");
    })
    .await;
}

async fn rule_finding(
    ctx: &AppContext,
    resource_id: i64,
    rule_id: &str,
    severity: &str,
    detail: &str,
    resolved: bool,
) {
    let now = Utc::now().fixed_offset();
    rule_findings::ActiveModel {
        resource_id: Set(resource_id),
        rule_id: Set(rule_id.to_string()),
        severity: Set(severity.to_string()),
        title: Set(format!("Title of {rule_id}")),
        detail: Set(detail.to_string()),
        evidence: Set(json!({"k": rule_id})),
        first_seen_at: Set(now),
        last_seen_at: Set(now),
        resolved_at: Set(resolved.then_some(now)),
        ..Default::default()
    }
    .insert(&ctx.db)
    .await
    .unwrap();
}

#[tokio::test]
#[serial]
async fn the_rules_view_lists_misconfigurations_and_updates_most_severe_first() {
    request::<App, _, _>(|mut request, ctx| async move {
        seed_findings(&ctx).await;
        let dev = resource(&ctx, "dev", "dev-cache").await;
        let prod = resource(&ctx, "prod", "prod-cache").await;
        rule_finding(
            &ctx,
            dev,
            "elasticache-pending-update",
            "medium",
            "1 unapplied service update: u1",
            false,
        )
        .await;
        rule_finding(
            &ctx,
            prod,
            "sg-open-to-internet",
            "critical",
            "Open to the internet: all traffic",
            false,
        )
        .await;
        rule_finding(
            &ctx,
            dev,
            "ebs-volume-unencrypted",
            "medium",
            "The volume is not encrypted",
            true,
        )
        .await;
        sign_in_as(&mut request, &ctx, VIEWER_EMAIL).await;

        let default = request.get("/security").await.text();
        assert!(
            default.contains("CVE-2026-0001"),
            "the default view is vulnerabilities"
        );
        assert!(default.contains("Misconfigurations &amp; updates"));

        let page = request.get("/security?view=rules").await;
        page.assert_status_ok();
        let body = page.text();
        assert!(!body.contains("CVE-2026-0001"));
        let position = |needle: &str| body.find(needle).unwrap_or_else(|| panic!("no {needle}"));
        assert!(
            position("Open to the internet: all traffic") < position("1 unapplied service update"),
            "critical before medium"
        );
        assert!(
            !body.contains("The volume is not encrypted"),
            "resolved is hidden"
        );
        assert!(body.contains("2 findings"));
        assert!(
            body.contains(r#"name="view" value="rules""#),
            "filters keep the view"
        );
        assert!(!body.contains("Actively exploited only"));

        let resolved = request.get("/security?view=rules&resolved=1").await.text();
        assert!(resolved.contains("The volume is not encrypted"));

        let critical = request
            .get("/security?view=rules&severity=critical")
            .await
            .text();
        assert!(
            critical.contains("sg-open-to-internet")
                && !critical.contains("elasticache-pending-update")
        );

        let dev_only = request.get("/security?view=rules&stack=dev").await.text();
        assert!(dev_only.contains("dev-cache") && !dev_only.contains("prod-cache"));

        let partial = request
            .get("/security?view=rules&q=elasticache")
            .add_header("hx-request", "true")
            .add_header("hx-target", "security-results")
            .await;
        partial.assert_status_ok();
        let body = partial.text();
        assert!(!body.contains("<html") && body.contains("elasticache-pending-update"));
        assert!(!body.contains("sg-open-to-internet"));

        let nothing = request.get("/security?view=rules&q=zzz").await.text();
        assert!(nothing.contains("No findings match the filters"));
    })
    .await;
}

#[tokio::test]
#[serial]
async fn the_rules_view_names_the_permission_a_blind_check_needs() {
    request::<App, _, _>(|mut request, ctx| async move {
        seed::<App>(&ctx).await.unwrap();
        seed_accounts(&ctx).await;
        let now = Utc::now().fixed_offset();
        resources::ActiveModel {
            account_id: Set("000000000002".to_string()),
            stack: Set("dev".to_string()),
            region: Set("eu-central-1".to_string()),
            service: Set("rds".to_string()),
            resource_type: Set("db-instance".to_string()),
            arn: Set("arn:aws:rds:eu-central-1:000000000002:db:blind".to_string()),
            name: Set(Some("blind".to_string())),
            tags: Set(json!({})),
            metadata: Set(json!({"pending_maintenance": null})),
            metadata_hash: Set("h".to_string()),
            first_seen_at: Set(now),
            last_seen_at: Set(now),
            ..Default::default()
        }
        .insert(&ctx.db)
        .await
        .unwrap();
        sign_in_as(&mut request, &ctx, VIEWER_EMAIL).await;

        let rules = request.get("/security?view=rules").await.text();
        assert!(rules.contains("cannot see every resource"));
        assert!(rules.contains("rds:DescribePendingMaintenanceActions"));
        assert!(rules.contains("RDS has unapplied maintenance: 1 resource;"));

        let vulnerabilities = request.get("/security").await.text();
        assert!(!vulnerabilities.contains("cannot see every resource"));
    })
    .await;
}
