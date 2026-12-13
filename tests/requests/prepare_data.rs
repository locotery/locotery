// axum-test's request builder is not `Send`; these helpers only run on the test runtime.
#![allow(clippy::future_not_send)]

use loco_rs::{TestServer, app::AppContext, testing::prelude::*};
use locotery_lib::models::{
    accounts::{self, NameSource, NewAccount},
    users,
};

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

pub const STACKS: [(&str, &str); 4] = [
    ("backplane", "000000000001"),
    ("dev", "000000000002"),
    ("stg", "000000000003"),
    ("prod", "000000000004"),
];

/// The four accounts the app used to have hard-coded. Installs now start empty,
/// so tests that need accounts add them the way an admin would.
pub async fn seed_accounts(ctx: &AppContext) {
    for (name, account_id) in STACKS {
        accounts::Model::add(
            &ctx.db,
            &NewAccount {
                name: name.to_string(),
                account_id: account_id.to_string(),
                regions: vec!["eu-central-1".to_string()],
                color: None,
                source: NameSource::Manual,
            },
        )
        .await
        .expect("db")
        .expect("valid account");
    }
}
