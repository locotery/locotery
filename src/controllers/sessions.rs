#![allow(clippy::missing_errors_doc)]

use loco_rs::{auth::session, prelude::*};
use serde::Deserialize;

use crate::{models::users, services::auth::safe_return_to, settings::Settings};

const NOTICES: &[(&str, &str)] = &[
    ("signed_out", "You have been signed out."),
    (
        "password_reset",
        "Your password has been changed. Sign in with the new one.",
    ),
];

#[derive(Debug, Deserialize)]
pub struct LoginPageParams {
    return_to: Option<String>,
    notice: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct LoginForm {
    login: String,
    password: String,
    return_to: Option<String>,
    remember: Option<String>,
}

fn render_login(
    v: &TeraView,
    ctx: &AppContext,
    status: u16,
    login: &str,
    return_to: Option<&str>,
    error: Option<&str>,
    notice: Option<&str>,
) -> Result<Response> {
    let settings = Settings::from_context(ctx)?;
    let return_to = safe_return_to(return_to);
    let entra_url = settings.enabled_entra().map(|_| {
        return_to.as_deref().map_or_else(
            || "/auth/entra".to_string(),
            |path| format!("/auth/entra?return_to={}", session::encode(path)),
        )
    });
    format::render().status(status).view(
        v,
        "sessions/new.html",
        data!({
            "current_user": null,
            "login": login,
            "return_to": return_to,
            "error": error,
            "notice": notice,
            "entra_url": entra_url,
        }),
    )
}

#[debug_handler]
pub async fn new(
    MaybeCurrentUser(user): MaybeCurrentUser<users::Model>,
    ViewEngine(v): ViewEngine<TeraView>,
    State(ctx): State<AppContext>,
    Query(params): Query<LoginPageParams>,
) -> Result<Response> {
    if user.is_some() {
        return format::redirect(
            &safe_return_to(params.return_to.as_deref()).unwrap_or_else(|| "/".into()),
        );
    }
    let notice = params
        .notice
        .as_deref()
        .and_then(|key| NOTICES.iter().find(|(k, _)| *k == key).map(|(_, m)| *m));
    render_login(&v, &ctx, 200, "", params.return_to.as_deref(), None, notice)
}

#[debug_handler]
pub async fn create(
    session: Session,
    ViewEngine(v): ViewEngine<TeraView>,
    State(ctx): State<AppContext>,
    Form(form): Form<LoginForm>,
) -> Result<Response> {
    let Some(user) = users::Model::authenticate(&ctx.db, &form.login, &form.password).await? else {
        tracing::info!(login = %form.login.trim(), "failed password sign-in");
        return render_login(
            &v,
            &ctx,
            422,
            form.login.trim(),
            form.return_to.as_deref(),
            Some("Invalid email/username or password."),
            None,
        );
    };
    let user = user.into_active_model().record_sign_in(&ctx.db).await?;
    let mut session = session.renew().set_user_id(user.pid.to_string());
    if form.remember.is_some() {
        session = session.remember()?;
    }
    let destination = safe_return_to(form.return_to.as_deref()).unwrap_or_else(|| "/".into());
    Ok((session, format::redirect(&destination)?).into_response())
}

#[debug_handler]
pub async fn destroy(session: Session, State(_ctx): State<AppContext>) -> Result<Response> {
    Ok((
        session.clear(),
        format::redirect("/login?notice=signed_out")?,
    )
        .into_response())
}

pub fn routes() -> Routes {
    Routes::new()
        .add("/login", get(new))
        .add("/login", post(create))
        .add("/logout", post(destroy))
}
