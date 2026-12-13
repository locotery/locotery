use loco_rs::testing::prelude::*;
use locotery_lib::{app::App, models::users};
use serial_test::serial;

use super::prepare_data::{VIEWER_EMAIL, csrf_from, with_cookies};

#[tokio::test]
#[serial]
async fn forgot_password_sends_mail_only_for_real_local_accounts() {
    request_with_config::<App, _, _>(with_cookies(), |request, ctx| async move {
        seed::<App>(&ctx).await.unwrap();

        for email in [VIEWER_EMAIL, "nobody@example.com"] {
            let token = csrf_from(&request, "/password/forgot").await;
            let res = request
                .post("/password/forgot")
                .form(&[("authenticity_token", token.as_str()), ("email", email)])
                .await;
            res.assert_status_ok();
            assert!(res.text().contains("a reset link is on its way"));
        }

        let deliveries = ctx.mailer.as_ref().unwrap().deliveries();
        assert_eq!(deliveries.count, 1);
        let user = users::Model::find_by_email(&ctx.db, VIEWER_EMAIL)
            .await
            .unwrap();
        assert!(user.reset_token.is_some_and(|t| !t.is_empty()));
        assert!(deliveries.messages[0].contains(VIEWER_EMAIL));
        assert!(deliveries.messages[0].contains("Reset your Locotery password"));
    })
    .await;
}

#[tokio::test]
#[serial]
async fn reset_password_enforces_rules_then_burns_the_token() {
    request_with_config::<App, _, _>(with_cookies(), |request, ctx| async move {
        seed::<App>(&ctx).await.unwrap();
        let user = users::Model::find_by_email(&ctx.db, VIEWER_EMAIL)
            .await
            .unwrap();
        let user = sea_orm::IntoActiveModel::into_active_model(user)
            .set_forgot_password_sent(&ctx.db)
            .await
            .unwrap();
        let reset_token = user.reset_token.clone().unwrap();

        request
            .get("/password/reset?token=bogus")
            .await
            .assert_status_not_found();

        let page = format!("/password/reset?token={reset_token}");
        let csrf = csrf_from(&request, &page).await;
        let res = request
            .post("/password/reset")
            .form(&[
                ("authenticity_token", csrf.as_str()),
                ("token", reset_token.as_str()),
                ("password", "short"),
                ("password_confirmation", "short"),
            ])
            .await;
        res.assert_status(axum::http::StatusCode::UNPROCESSABLE_ENTITY);

        let csrf = csrf_from(&request, &page).await;
        let res = request
            .post("/password/reset")
            .form(&[
                ("authenticity_token", csrf.as_str()),
                ("token", reset_token.as_str()),
                ("password", "a-long-new-password"),
                ("password_confirmation", "a-long-new-password"),
            ])
            .await;
        res.assert_status_see_other();
        assert_eq!(res.header("location"), "/login?notice=password_reset");

        let authenticated =
            users::Model::authenticate(&ctx.db, VIEWER_EMAIL, "a-long-new-password")
                .await
                .unwrap();
        assert!(authenticated.is_some());
        request.get(&page).await.assert_status_not_found();
    })
    .await;
}
