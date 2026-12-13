use loco_rs::testing::prelude::*;
use locotery_lib::app::App;
use serial_test::serial;

use super::prepare_data::{VIEWER_EMAIL, seed_accounts, sign_in_as};

#[tokio::test]
#[serial]
async fn signed_out_browser_is_sent_to_login_and_htmx_gets_hx_redirect() {
    request::<App, _, _>(|request, _ctx| async move {
        let res = request
            .get("/?stack=prod")
            .add_header("accept", "text/html")
            .await;
        res.assert_status_see_other();
        let location = res.header("location");
        assert!(location.to_str().unwrap().starts_with("/login?return_to="));

        let res = request.get("/").add_header("hx-request", "true").await;
        res.assert_status_unauthorized();
        assert_eq!(res.header("hx-redirect"), "/login");
    })
    .await;
}

#[tokio::test]
#[serial]
async fn renders_full_page_or_partial_and_filters_by_stack() {
    request::<App, _, _>(|mut request, ctx| async move {
        seed::<App>(&ctx).await.unwrap();
        seed_accounts(&ctx).await;
        sign_in_as(&mut request, &ctx, VIEWER_EMAIL).await;

        let full = request.get("/").await;
        full.assert_status_ok();
        let body = full.text();
        assert!(body.contains("<html"));
        assert!(body.contains(r#"hx-push-url="true""#));
        for stack in ["backplane", "dev", "stg", "prod"] {
            assert!(
                body.contains(&format!("<strong>{stack}</strong>")),
                "missing {stack}"
            );
        }

        let partial = request
            .get("/?stack=prod")
            .add_header("hx-request", "true")
            .await;
        partial.assert_status_ok();
        let body = partial.text();
        assert!(!body.contains("<html"));
        assert!(body.contains("<strong>prod</strong>"));
        assert!(!body.contains("<strong>dev</strong>"));

        let restore = request
            .get("/?stack=prod")
            .add_header("hx-request", "true")
            .add_header("hx-history-restore-request", "true")
            .await;
        assert!(restore.text().contains("<html"));
    })
    .await;
}

#[tokio::test]
#[serial]
async fn unknown_stack_is_a_bad_request() {
    request::<App, _, _>(|mut request, ctx| async move {
        seed::<App>(&ctx).await.unwrap();
        seed_accounts(&ctx).await;
        sign_in_as(&mut request, &ctx, VIEWER_EMAIL).await;
        request.get("/?stack=qa").await.assert_status_bad_request();
    })
    .await;
}

#[tokio::test]
#[serial]
async fn a_fresh_install_has_no_accounts_and_says_how_to_add_one() {
    request::<App, _, _>(|mut request, ctx| async move {
        seed::<App>(&ctx).await.unwrap();

        sign_in_as(&mut request, &ctx, VIEWER_EMAIL).await;
        let body = request.get("/").await.text();
        assert!(body.contains("No AWS accounts yet"));
        assert!(body.contains("An admin needs to add"));
        assert!(!body.contains("Add an account"));
        request
            .get("/?stack=prod")
            .await
            .assert_status_bad_request();

        sign_in_as(&mut request, &ctx, super::prepare_data::ADMIN_EMAIL).await;
        let body = request.get("/").await.text();
        assert!(body.contains(r#"href="/admin/accounts""#) && body.contains("Add an account"));
    })
    .await;
}
