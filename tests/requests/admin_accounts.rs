// axum-test's request builder is not `Send`; these helpers only run on the test runtime.
#![allow(clippy::future_not_send)]

use loco_rs::testing::prelude::*;
use locotery_lib::{
    app::App,
    models::{
        accounts,
        resources::{self, ScanScope},
    },
    services::aws::collector::NewResource,
};
use serde_json::json;
use serial_test::serial;

use super::prepare_data::{ADMIN_EMAIL, VIEWER_EMAIL, csrf_from, sign_in_as, with_cookies};

async fn admin_session(
    request: &mut loco_rs::TestServer,
    ctx: &loco_rs::app::AppContext,
) -> String {
    seed::<App>(ctx).await.unwrap();
    sign_in_as(request, ctx, ADMIN_EMAIL).await;
    csrf_from(request, "/admin/accounts").await
}

macro_rules! hx {
    ($request:expr, $token:expr) => {
        $request
            .add_header("hx-request", "true")
            .add_header("x-csrf-token", $token.as_str())
    };
}

#[tokio::test]
#[serial]
async fn only_admins_manage_accounts() {
    request_with_config::<App, _, _>(with_cookies(), |mut request, ctx| async move {
        seed::<App>(&ctx).await.unwrap();
        request
            .get("/admin/accounts")
            .add_header("accept", "text/html")
            .await
            .assert_status_see_other();

        sign_in_as(&mut request, &ctx, VIEWER_EMAIL).await;
        let token = csrf_from(&request, "/").await;
        request
            .get("/admin/accounts")
            .await
            .assert_status_forbidden();
        for path in ["/admin/accounts", "/admin/accounts/lookup"] {
            hx!(request.post(path), token)
                .form(&[
                    ("account_id", "123456789012"),
                    ("name", "x"),
                    ("regions", "eu-central-1"),
                ])
                .await
                .assert_status_forbidden();
        }
        assert_eq!(
            accounts::Model::list_all(&ctx.db).await.unwrap(),
            Vec::new()
        );
    })
    .await;
}

#[tokio::test]
#[serial]
async fn a_fresh_install_lists_no_accounts_and_defaults_the_regions() {
    request_with_config::<App, _, _>(with_cookies(), |mut request, ctx| async move {
        admin_session(&mut request, &ctx).await;
        let page = request.get("/admin/accounts").await;
        page.assert_status_ok();
        let body = page.text();
        assert!(body.contains("No accounts yet"));
        assert!(
            body.contains(r#"value="eu-central-1""#),
            "the default region is prefilled"
        );
        assert!(body.contains("InfraInventoryReadOnlyRole"));
        assert!(
            !body.contains("Look up name in AWS"),
            "no lookup button when AWS is disabled"
        );
    })
    .await;
}

#[tokio::test]
#[serial]
async fn admin_adds_edits_pauses_and_removes_an_account() {
    request_with_config::<App, _, _>(with_cookies(), |mut request, ctx| async move {
        let token = admin_session(&mut request, &ctx).await;

        let res = hx!(request.post("/admin/accounts"), token)
            .form(&[
                ("account_id", " 971598352467 "),
                ("name", "Maprium Dev"),
                ("regions", "eu-central-1, EU-WEST-1"),
            ])
            .await;
        res.assert_status_ok();
        let body = res.text();
        assert!(
            !body.contains("<html"),
            "an HTMX request gets just the panel"
        );
        assert!(body.contains("Added maprium-dev (971598352467)."));
        assert!(body.contains("eu-central-1, eu-west-1"));

        let account = accounts::Model::list_all(&ctx.db).await.unwrap().remove(0);
        assert_eq!(
            (account.name.as_str(), account.enabled),
            ("maprium-dev", true)
        );

        let sidebar = request.get("/").await.text();
        assert!(
            sidebar.contains("<strong>maprium-dev</strong>"),
            "the new stack appears on the dashboard"
        );
        request.get("/?stack=maprium-dev").await.assert_status_ok();

        let scope = ScanScope {
            account_id: "971598352467",
            stack: "maprium-dev",
            region: None,
            service: "s3",
        };
        let bucket = NewResource {
            arn: "arn:aws:s3:::logs".into(),
            region: "eu-central-1".into(),
            resource_type: "bucket",
            name: Some("logs".into()),
            tags: std::collections::BTreeMap::default(),
            metadata: json!({}),
        };
        resources::Model::apply_scan(
            &ctx.db,
            None,
            scope,
            vec![bucket],
            chrono::Utc::now().into(),
        )
        .await
        .unwrap();

        let res = hx!(
            request.post(&format!("/admin/accounts/{}", account.id)),
            token
        )
        .form(&[
            ("name", "dev"),
            ("regions", "eu-central-1"),
            ("color", "#abcdef"),
        ])
        .await;
        assert!(res.text().contains("Saved dev."));
        request.get("/?stack=dev").await.assert_status_ok();
        request
            .get("/?stack=maprium-dev")
            .await
            .assert_status_bad_request();

        let res = hx!(
            request.post(&format!("/admin/accounts/{}/enabled", account.id)),
            token
        )
        .form(&[("enabled", "false")])
        .await;
        assert!(
            res.text()
                .contains("no longer be synced; its inventory is kept")
        );
        assert_eq!(
            accounts::Model::list_enabled(&ctx.db).await.unwrap(),
            Vec::new()
        );

        let res = hx!(
            request.post(&format!("/admin/accounts/{}/delete", account.id)),
            token
        )
        .await;
        assert!(
            res.text()
                .contains("Removed dev and 1 inventoried resources.")
        );
        assert_eq!(
            accounts::Model::list_all(&ctx.db).await.unwrap(),
            Vec::new()
        );
        request.get("/?stack=dev").await.assert_status_bad_request();
    })
    .await;
}

#[tokio::test]
#[serial]
async fn invalid_and_duplicate_accounts_are_explained_and_kept_in_the_form() {
    request_with_config::<App, _, _>(with_cookies(), |mut request, ctx| async move {
        let token = admin_session(&mut request, &ctx).await;
        let add = |id: &'static str, name: &'static str, regions: &'static str| {
            hx!(request.post("/admin/accounts"), token).form(&[
                ("account_id", id),
                ("name", name),
                ("regions", regions),
            ])
        };

        let res = add("12345", "dev", "eu-central-1").await;
        res.assert_status(axum::http::StatusCode::UNPROCESSABLE_ENTITY);
        let body = res.text();
        assert!(body.contains("must be exactly 12 digits"));
        assert!(
            body.contains(r#"value="12345""#) && body.contains(r#"value="dev""#),
            "typed values survive"
        );

        let res = add("123456789012", "dev", "mars-1").await;
        res.assert_status(axum::http::StatusCode::UNPROCESSABLE_ENTITY);
        assert!(res.text().contains("is not an AWS region"));

        add("123456789012", "dev", "eu-central-1")
            .await
            .assert_status_ok();
        let res = add("123456789012", "other", "eu-central-1").await;
        assert!(res.text().contains("That account ID is already added."));
        let res = add("999999999999", "DEV", "eu-central-1").await;
        assert!(res.text().contains("That name is already added."));
        assert_eq!(accounts::Model::list_all(&ctx.db).await.unwrap().len(), 1);

        let id = accounts::Model::list_all(&ctx.db).await.unwrap()[0].id;
        let res = hx!(request.post(&format!("/admin/accounts/{id}")), token)
            .form(&[("name", "dev"), ("regions", ""), ("color", "#abcdef")])
            .await;
        res.assert_status(axum::http::StatusCode::UNPROCESSABLE_ENTITY);
        assert!(res.text().contains("Add at least one region."));
    })
    .await;
}

#[tokio::test]
#[serial]
async fn lookup_validates_the_id_and_reports_when_aws_is_off() {
    request_with_config::<App, _, _>(with_cookies(), |mut request, ctx| async move {
        let token = admin_session(&mut request, &ctx).await;

        let res = hx!(request.post("/admin/accounts/lookup"), token)
            .form(&[
                ("account_id", "nope"),
                ("name", ""),
                ("regions", "eu-central-1"),
            ])
            .await;
        res.assert_status(axum::http::StatusCode::UNPROCESSABLE_ENTITY);

        let res = hx!(request.post("/admin/accounts/lookup"), token)
            .form(&[
                ("account_id", "123456789012"),
                ("name", "typed"),
                ("regions", "eu-central-1"),
            ])
            .await;
        res.assert_status_ok();
        let body = res.text();
        assert!(body.contains("AWS access is disabled here; enter the name by hand."));
        assert!(body.contains(r#"value="typed""#));
        assert_eq!(
            accounts::Model::list_all(&ctx.db).await.unwrap(),
            Vec::new(),
            "lookup never saves"
        );
    })
    .await;
}

#[tokio::test]
#[serial]
async fn without_javascript_the_pages_still_work() {
    request_with_config::<App, _, _>(with_cookies(), |mut request, ctx| async move {
        admin_session(&mut request, &ctx).await;
        let token = csrf_from(&request, "/admin/accounts").await;
        let res = request
            .post("/admin/accounts")
            .add_header("x-csrf-token", token.as_str())
            .form(&[
                ("account_id", "123456789012"),
                ("name", "plain"),
                ("regions", "eu-central-1"),
            ])
            .await;
        res.assert_status_ok();
        assert!(
            res.text().contains("<html"),
            "a plain form post gets the whole page"
        );
    })
    .await;
}
