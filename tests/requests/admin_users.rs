use loco_rs::testing::prelude::*;
use locotery_lib::{app::App, models::users};
use serial_test::serial;

use super::prepare_data::{ADMIN_EMAIL, VIEWER_EMAIL, csrf_from, sign_in_as, with_cookies};

#[tokio::test]
#[serial]
async fn viewers_are_forbidden() {
    request::<App, _, _>(|mut request, ctx| async move {
        seed::<App>(&ctx).await.unwrap();
        sign_in_as(&mut request, &ctx, VIEWER_EMAIL).await;
        request.get("/admin/users").await.assert_status_forbidden();
    })
    .await;
}

#[tokio::test]
#[serial]
async fn admin_changes_role_and_access_via_htmx_row_swap() {
    request_with_config::<App, _, _>(with_cookies(), |mut request, ctx| async move {
        seed::<App>(&ctx).await.unwrap();
        sign_in_as(&mut request, &ctx, ADMIN_EMAIL).await;
        let viewer = users::Model::find_by_email(&ctx.db, VIEWER_EMAIL)
            .await
            .unwrap();

        let page = request.get("/admin/users").await;
        page.assert_status_ok();
        assert!(page.text().contains(VIEWER_EMAIL));
        let token = csrf_from(&request, "/admin/users").await;

        let res = request
            .post(&format!("/admin/users/{}/role", viewer.pid))
            .add_header("hx-request", "true")
            .add_header("x-csrf-token", token.as_str())
            .form(&[("role", "admin")])
            .await;
        res.assert_status_ok();
        assert!(res.text().trim_start().starts_with("<tr"));
        let updated = users::Model::find_by_email(&ctx.db, VIEWER_EMAIL)
            .await
            .unwrap();
        assert!(updated.is_admin());

        let res = request
            .post(&format!("/admin/users/{}/active", viewer.pid))
            .add_header("hx-request", "true")
            .add_header("x-csrf-token", token.as_str())
            .form(&[("active", "false")])
            .await;
        res.assert_status_ok();
        let updated = users::Model::find_by_email(&ctx.db, VIEWER_EMAIL)
            .await
            .unwrap();
        assert!(!updated.is_active());
    })
    .await;
}

#[tokio::test]
#[serial]
async fn admin_cannot_demote_themselves() {
    request_with_config::<App, _, _>(with_cookies(), |mut request, ctx| async move {
        seed::<App>(&ctx).await.unwrap();
        let admin = sign_in_as(&mut request, &ctx, ADMIN_EMAIL).await;
        let token = csrf_from(&request, "/admin/users").await;
        request
            .post(&format!("/admin/users/{}/role", admin.pid))
            .add_header("x-csrf-token", token.as_str())
            .form(&[("role", "viewer")])
            .await
            .assert_status_bad_request();
    })
    .await;
}

#[tokio::test]
#[serial]
async fn admin_deletes_another_user_and_the_row_disappears() {
    request_with_config::<App, _, _>(with_cookies(), |mut request, ctx| async move {
        seed::<App>(&ctx).await.unwrap();
        let admin = sign_in_as(&mut request, &ctx, ADMIN_EMAIL).await;
        let viewer = users::Model::find_by_email(&ctx.db, VIEWER_EMAIL)
            .await
            .unwrap();
        let token = csrf_from(&request, "/admin/users").await;

        request
            .post(&format!("/admin/users/{}/delete", admin.pid))
            .add_header("x-csrf-token", token.as_str())
            .await
            .assert_status_bad_request();

        let res = request
            .post(&format!("/admin/users/{}/delete", viewer.pid))
            .add_header("hx-request", "true")
            .add_header("x-csrf-token", token.as_str())
            .await;
        res.assert_status_ok();
        assert_eq!(res.text().trim(), "");
        assert!(
            users::Model::find_by_email(&ctx.db, VIEWER_EMAIL)
                .await
                .is_err()
        );
    })
    .await;
}

const NEW_PASSWORD: &str = "correct horse battery";

#[tokio::test]
#[serial]
async fn viewers_cannot_create_users() {
    request_with_config::<App, _, _>(with_cookies(), |mut request, ctx| async move {
        seed::<App>(&ctx).await.unwrap();
        let token = csrf_from(&request, "/login").await;
        sign_in_as(&mut request, &ctx, VIEWER_EMAIL).await;
        request
            .post("/admin/users")
            .add_header("x-csrf-token", token.as_str())
            .form(&[
                ("name", "Jane"),
                ("email", "jane@example.com"),
                ("role", "admin"),
                ("password", NEW_PASSWORD),
                ("confirm_password", NEW_PASSWORD),
            ])
            .await
            .assert_status_forbidden();
        assert!(
            users::Model::find_by_email(&ctx.db, "jane@example.com")
                .await
                .is_err()
        );
    })
    .await;
}

#[tokio::test]
#[serial]
async fn admin_creates_user_with_chosen_role_over_htmx() {
    request_with_config::<App, _, _>(with_cookies(), |mut request, ctx| async move {
        seed::<App>(&ctx).await.unwrap();
        sign_in_as(&mut request, &ctx, ADMIN_EMAIL).await;
        let token = csrf_from(&request, "/admin/users").await;

        let res = request
            .post("/admin/users")
            .add_header("hx-request", "true")
            .add_header("x-csrf-token", token.as_str())
            .form(&[
                ("name", "  Jane Doe "),
                ("email", " Jane@Example.com "),
                ("username", ""),
                ("role", "admin"),
                ("password", NEW_PASSWORD),
                ("confirm_password", NEW_PASSWORD),
            ])
            .await;
        res.assert_status_ok();
        let body = res.text();
        assert!(body.contains("Added jane@example.com as admin."));
        assert!(body.contains(r#"hx-swap-oob="beforeend""#));
        assert!(body.contains("user-"));
        assert!(!body.contains(NEW_PASSWORD));

        let created = users::Model::find_by_email(&ctx.db, "jane@example.com")
            .await
            .unwrap();
        assert!(created.is_admin());
        assert_eq!(created.name, "Jane Doe");
        assert!(created.username.is_none());
        assert!(
            users::Model::authenticate(&ctx.db, "jane@example.com", NEW_PASSWORD)
                .await
                .unwrap()
                .is_some()
        );
    })
    .await;
}

#[tokio::test]
#[serial]
async fn mismatched_password_creates_nothing() {
    request_with_config::<App, _, _>(with_cookies(), |mut request, ctx| async move {
        seed::<App>(&ctx).await.unwrap();
        sign_in_as(&mut request, &ctx, ADMIN_EMAIL).await;
        let token = csrf_from(&request, "/admin/users").await;

        let res = request
            .post("/admin/users")
            .add_header("hx-request", "true")
            .add_header("x-csrf-token", token.as_str())
            .form(&[
                ("name", "Jane"),
                ("email", "jane@example.com"),
                ("role", "viewer"),
                ("password", NEW_PASSWORD),
                ("confirm_password", "something else entirely"),
            ])
            .await;
        res.assert_status_unprocessable_entity();
        assert!(res.text().contains("Passwords do not match."));
        assert!(
            users::Model::find_by_email(&ctx.db, "jane@example.com")
                .await
                .is_err()
        );
    })
    .await;
}

#[tokio::test]
#[serial]
async fn duplicate_email_is_rejected() {
    request_with_config::<App, _, _>(with_cookies(), |mut request, ctx| async move {
        seed::<App>(&ctx).await.unwrap();
        sign_in_as(&mut request, &ctx, ADMIN_EMAIL).await;
        let token = csrf_from(&request, "/admin/users").await;

        let res = request
            .post("/admin/users")
            .add_header("hx-request", "true")
            .add_header("x-csrf-token", token.as_str())
            .form(&[
                ("name", "Someone"),
                ("email", VIEWER_EMAIL),
                ("role", "viewer"),
                ("password", NEW_PASSWORD),
                ("confirm_password", NEW_PASSWORD),
            ])
            .await;
        res.assert_status_unprocessable_entity();
        assert!(res.text().contains("already exists"));
    })
    .await;
}
