#![allow(clippy::missing_errors_doc)]

use loco_rs::{auth::session_store, prelude::*};
use serde::Deserialize;

use crate::{
    mailers::auth::AuthMailer,
    models::users::{self, check_new_password},
};

#[derive(Debug, Deserialize)]
pub struct ForgotForm {
    email: String,
}

#[derive(Debug, Deserialize)]
pub struct ResetParams {
    token: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct ResetForm {
    token: String,
    password: String,
    password_confirmation: String,
}

fn page(v: &TeraView, status: u16, template: &str, data: serde_json::Value) -> Result<Response> {
    format::render().status(status).view(v, template, data)
}

#[debug_handler]
pub async fn forgot(
    ViewEngine(v): ViewEngine<TeraView>,
    State(_ctx): State<AppContext>,
) -> Result<Response> {
    page(
        &v,
        200,
        "passwords/forgot.html",
        data!({ "current_user": null, "sent": false }),
    )
}

#[debug_handler]
pub async fn send_reset(
    ViewEngine(v): ViewEngine<TeraView>,
    State(ctx): State<AppContext>,
    Form(form): Form<ForgotForm>,
) -> Result<Response> {
    match users::Model::find_by_email(&ctx.db, &form.email).await {
        Ok(user) if user.has_local_password() && user.is_active() => {
            let user = user
                .into_active_model()
                .set_forgot_password_sent(&ctx.db)
                .await?;
            AuthMailer::forgot_password(&ctx, &user).await?;
        }
        Ok(_) | Err(ModelError::EntityNotFound) => {}
        Err(err) => return Err(err.into()),
    }
    // Same answer whether or not the account exists: no user enumeration.
    page(
        &v,
        200,
        "passwords/forgot.html",
        data!({ "current_user": null, "sent": true }),
    )
}

#[debug_handler]
pub async fn edit(
    ViewEngine(v): ViewEngine<TeraView>,
    State(ctx): State<AppContext>,
    Query(params): Query<ResetParams>,
) -> Result<Response> {
    let token = params.token.unwrap_or_default();
    let valid = users::Model::find_by_reset_token(&ctx.db, &token)
        .await
        .is_ok();
    page(
        &v,
        if valid { 200 } else { 404 },
        "passwords/reset.html",
        data!({ "current_user": null, "token": token, "valid": valid, "error": null }),
    )
}

#[debug_handler]
pub async fn update(
    ViewEngine(v): ViewEngine<TeraView>,
    State(ctx): State<AppContext>,
    Form(form): Form<ResetForm>,
) -> Result<Response> {
    let Ok(user) = users::Model::find_by_reset_token(&ctx.db, &form.token).await else {
        return page(
            &v,
            404,
            "passwords/reset.html",
            data!({ "current_user": null, "token": "", "valid": false, "error": null }),
        );
    };
    if let Err(message) = check_new_password(&form.password, &form.password_confirmation) {
        return page(
            &v,
            422,
            "passwords/reset.html",
            data!({ "current_user": null, "token": form.token, "valid": true, "error": message }),
        );
    }
    let user = user
        .into_active_model()
        .reset_password(&ctx.db, &form.password)
        .await?;
    session_store::sign_out_everywhere(&ctx, &user.pid.to_string()).await?;
    format::redirect("/login?notice=password_reset")
}

pub fn routes() -> Routes {
    Routes::new()
        .prefix("/password")
        .add("/forgot", get(forgot))
        .add("/forgot", post(send_reset))
        .add("/reset", get(edit))
        .add("/reset", post(update))
}
