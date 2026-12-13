use loco_rs::testing::prelude::*;
use locotery_lib::{app::App, models::users};
use serial_test::serial;

use super::prepare_data::{ADMIN_EMAIL, FIXTURE_PASSWORD, VIEWER_EMAIL, csrf_from, with_cookies};

#[tokio::test]
#[serial]
async fn login_page_renders_form_without_entra_button_when_disabled() {
    request::<App, _, _>(|request, _ctx| async move {
        let res = request.get("/login").await;
        res.assert_status_ok();
        let body = res.text();
        assert!(body.contains(r#"name="authenticity_token""#));
        assert!(body.contains(r#"action="/login""#));
        assert!(!body.contains("/auth/entra"));
    })
    .await;
}

#[tokio::test]
#[serial]
async fn signs_in_with_email_or_username_and_lands_on_return_to() {
    request_with_config::<App, _, _>(with_cookies(), |request, ctx| async move {
        seed::<App>(&ctx).await.unwrap();

        let token = csrf_from(&request, "/login?return_to=/admin/users").await;
        let res = request
            .post("/login")
            .form(&[
                ("authenticity_token", token.as_str()),
                ("login", "ADMIN"),
                ("password", FIXTURE_PASSWORD),
                ("return_to", "/admin/users"),
            ])
            .await;
        res.assert_status_see_other();
        assert_eq!(res.header("location"), "/admin/users");
        request.get("/admin/users").await.assert_status_ok();

        let user = users::Model::find_by_email(&ctx.db, ADMIN_EMAIL)
            .await
            .unwrap();
        assert!(user.last_sign_in_at.is_some());
    })
    .await;

    request_with_config::<App, _, _>(with_cookies(), |request, ctx| async move {
        seed::<App>(&ctx).await.unwrap();
        let token = csrf_from(&request, "/login").await;
        let res = request
            .post("/login")
            .form(&[
                ("authenticity_token", token.as_str()),
                ("login", " Viewer@Example.com "),
                ("password", FIXTURE_PASSWORD),
            ])
            .await;
        res.assert_status_see_other();
        assert_eq!(res.header("location"), "/");
        request.get("/").await.assert_status_ok();
    })
    .await;
}

#[tokio::test]
#[serial]
async fn rejects_wrong_password_and_open_redirects() {
    request_with_config::<App, _, _>(with_cookies(), |request, ctx| async move {
        seed::<App>(&ctx).await.unwrap();

        let token = csrf_from(&request, "/login").await;
        let res = request
            .post("/login")
            .form(&[
                ("authenticity_token", token.as_str()),
                ("login", VIEWER_EMAIL),
                ("password", "wrong-password"),
            ])
            .await;
        res.assert_status(axum::http::StatusCode::UNPROCESSABLE_ENTITY);
        assert!(res.text().contains("Invalid email/username or password."));

        let token = csrf_from(&request, "/login").await;
        let res = request
            .post("/login")
            .form(&[
                ("authenticity_token", token.as_str()),
                ("login", VIEWER_EMAIL),
                ("password", FIXTURE_PASSWORD),
                ("return_to", "//evil.example/phish"),
            ])
            .await;
        res.assert_status_see_other();
        assert_eq!(res.header("location"), "/");
    })
    .await;
}

#[tokio::test]
#[serial]
async fn post_without_csrf_token_is_refused() {
    request::<App, _, _>(|request, ctx| async move {
        seed::<App>(&ctx).await.unwrap();
        let res = request
            .post("/login")
            .form(&[("login", VIEWER_EMAIL), ("password", FIXTURE_PASSWORD)])
            .await;
        res.assert_status_forbidden();
    })
    .await;
}

#[tokio::test]
#[serial]
async fn disabled_user_cannot_sign_in() {
    request_with_config::<App, _, _>(with_cookies(), |request, ctx| async move {
        seed::<App>(&ctx).await.unwrap();
        let viewer = users::Model::find_by_email(&ctx.db, VIEWER_EMAIL)
            .await
            .unwrap();
        sea_orm::IntoActiveModel::into_active_model(viewer)
            .set_disabled(&ctx.db, true)
            .await
            .unwrap();

        let token = csrf_from(&request, "/login").await;
        let res = request
            .post("/login")
            .form(&[
                ("authenticity_token", token.as_str()),
                ("login", VIEWER_EMAIL),
                ("password", FIXTURE_PASSWORD),
            ])
            .await;
        res.assert_status(axum::http::StatusCode::UNPROCESSABLE_ENTITY);
    })
    .await;
}

#[tokio::test]
#[serial]
async fn sign_out_ends_the_session() {
    request_with_config::<App, _, _>(with_cookies(), |mut request, ctx| async move {
        seed::<App>(&ctx).await.unwrap();
        super::prepare_data::sign_in_as(&mut request, &ctx, VIEWER_EMAIL).await;

        let token = csrf_from(&request, "/").await;
        let res = request
            .post("/logout")
            .form(&[("authenticity_token", token.as_str())])
            .await;
        res.assert_status_see_other();
        assert_eq!(res.header("location"), "/login?notice=signed_out");

        let res = request.get("/").add_header("accept", "text/html").await;
        res.assert_status_see_other();
    })
    .await;
}
