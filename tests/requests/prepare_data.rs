// axum-test's request builder is not `Send`; these helpers only run on the test runtime.
#![allow(clippy::future_not_send)]

use loco_rs::{app::AppContext, testing::prelude::*, TestServer};
use locotery::models::users;

pub const ADMIN_EMAIL: &str = "admin@example.com";
pub const VIEWER_EMAIL: &str = "viewer@example.com";
pub const FIXTURE_PASSWORD: &str = "12341234";

pub fn with_cookies() -> RequestConfig {
    RequestConfigBuilder::new().save_cookies(true).build()
}

/// The masked authenticity token from a rendered page's `csrf_field()`.
pub fn csrf_token(html: &str) -> String {
    let marker = r#"name="authenticity_token" value=""#;
    let start = html.find(marker).expect("page should contain a CSRF field") + marker.len();
    let len = html[start..].find('"').expect("unterminated CSRF value");
    html[start..start + len].to_string()
}

/// GETs `page` and returns the CSRF token it embeds; the request's cookie jar
/// keeps the matching cookie.
pub async fn csrf_from(request: &TestServer, page: &str) -> String {
    csrf_token(&request.get(page).await.text())
}

pub async fn sign_in_as(request: &mut TestServer, ctx: &AppContext, email: &str) -> users::Model {
    let user = users::Model::find_by_email(&ctx.db, email)
        .await
        .expect("fixture user should exist");
    sign_in(request, ctx, user.pid.to_string())
        .await
        .expect("sign in should succeed");
    user
}
