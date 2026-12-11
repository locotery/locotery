#![allow(clippy::missing_errors_doc)]

use loco_rs::{auth::session_store, prelude::*};
use serde::Deserialize;

use crate::{
    extractors::RequireAdmin,
    models::users::{self, Role},
    views::{layout::CurrentUserView, users::UserRowView},
};

#[derive(Debug, Deserialize)]
pub struct RoleForm {
    role: Role,
}

#[derive(Debug, Deserialize)]
pub struct ActiveForm {
    active: bool,
}

fn row(v: &TeraView, user: &users::Model, viewer: &users::Model) -> Result<Response> {
    format::render().view(
        v,
        "admin_users/_row.html",
        data!({ "user": UserRowView::new(user, viewer) }),
    )
}

async fn load_other_user(
    ctx: &AppContext,
    pid: &str,
    viewer: &users::Model,
) -> Result<users::Model> {
    let user = users::Model::find_by_pid(&ctx.db, pid).await?;
    if user.id == viewer.id {
        return Err(Error::BadRequest(
            "You cannot change your own role or access.".to_string(),
        ));
    }
    Ok(user)
}

#[debug_handler]
pub async fn index(
    RequireAdmin(admin): RequireAdmin,
    ViewEngine(v): ViewEngine<TeraView>,
    State(ctx): State<AppContext>,
) -> Result<Response> {
    let rows: Vec<UserRowView> = users::Model::list_all(&ctx.db)
        .await?
        .iter()
        .map(|user| UserRowView::new(user, &admin))
        .collect();
    format::render().view(
        &v,
        "admin_users/index.html",
        data!({ "current_user": CurrentUserView::from(&admin), "users": rows }),
    )
}

#[debug_handler]
pub async fn update_role(
    RequireAdmin(admin): RequireAdmin,
    ViewEngine(v): ViewEngine<TeraView>,
    State(ctx): State<AppContext>,
    Path(pid): Path<String>,
    Form(form): Form<RoleForm>,
) -> Result<Response> {
    let user = load_other_user(&ctx, &pid, &admin).await?;
    let user = user
        .into_active_model()
        .set_role(&ctx.db, form.role)
        .await?;
    tracing::info!(admin = %admin.pid, user_pid = %user.pid, role = %user.role, "role changed");
    row(&v, &user, &admin)
}

#[debug_handler]
pub async fn update_active(
    RequireAdmin(admin): RequireAdmin,
    ViewEngine(v): ViewEngine<TeraView>,
    State(ctx): State<AppContext>,
    Path(pid): Path<String>,
    Form(form): Form<ActiveForm>,
) -> Result<Response> {
    let user = load_other_user(&ctx, &pid, &admin).await?;
    let user = user
        .into_active_model()
        .set_disabled(&ctx.db, !form.active)
        .await?;
    if !form.active {
        session_store::sign_out_everywhere(&ctx, &user.pid.to_string()).await?;
    }
    tracing::info!(admin = %admin.pid, user_pid = %user.pid, active = form.active, "access changed");
    row(&v, &user, &admin)
}

#[debug_handler]
pub async fn destroy(
    RequireAdmin(admin): RequireAdmin,
    State(ctx): State<AppContext>,
    Path(pid): Path<String>,
) -> Result<Response> {
    let user = load_other_user(&ctx, &pid, &admin).await?;
    let user_pid = user.pid.to_string();
    let email = user.email.clone();
    session_store::sign_out_everywhere(&ctx, &user_pid).await?;
    user.into_active_model().delete(&ctx.db).await?;
    tracing::info!(admin = %admin.pid, user_pid, email, "user deleted");
    format::empty()
}

pub fn routes() -> Routes {
    Routes::new()
        .prefix("/admin/users")
        .add("/", get(index))
        .add("/{pid}/role", post(update_role))
        .add("/{pid}/active", post(update_active))
        .add("/{pid}/delete", post(destroy))
}
