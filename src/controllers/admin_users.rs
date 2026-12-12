#![allow(clippy::missing_errors_doc)]

use loco_rs::{auth::session_store, prelude::*};
use serde::Deserialize;

use crate::{
    extractors::{HxRequest, RequireAdmin},
    models::users::{self, NewLocalUser, Role},
    views::{
        layout::CurrentUserView,
        users::{AddUserView, UserRowView},
    },
};

#[derive(Debug, Deserialize)]
pub struct RoleForm {
    role: Role,
}

#[derive(Debug, Deserialize)]
pub struct ActiveForm {
    active: bool,
}

#[derive(Debug, Default, Deserialize)]
pub struct CreateForm {
    #[serde(default)]
    name: String,
    #[serde(default)]
    email: String,
    #[serde(default)]
    username: String,
    #[serde(default)]
    role: String,
    #[serde(default)]
    password: String,
    #[serde(default)]
    confirm_password: String,
}

impl CreateForm {
    fn new_user(&self) -> Result<NewLocalUser, String> {
        let role = self
            .role
            .parse::<Role>()
            .map_err(|_| "Choose a role.".to_string())?;
        let params = NewLocalUser {
            email: self.email.trim().to_string(),
            username: Some(self.username.trim().to_string()).filter(|u| !u.is_empty()),
            name: self.name.trim().to_string(),
            password: self.password.clone(),
            role,
        };
        users::validate_new_local_user(&params, &self.confirm_password)?;
        Ok(params)
    }

    fn view(&self, error: Option<String>) -> AddUserView {
        AddUserView {
            name: self.name.trim().to_string(),
            email: self.email.trim().to_string(),
            username: self.username.trim().to_string(),
            role: self.role.clone(),
            error,
            notice: None,
        }
    }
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

async fn user_rows(ctx: &AppContext, viewer: &users::Model) -> Result<Vec<UserRowView>> {
    Ok(users::Model::list_all(&ctx.db)
        .await?
        .iter()
        .map(|user| UserRowView::new(user, viewer))
        .collect())
}

/// Over HTMX this returns the form panel, plus the new row appended to the
/// table out of band. A plain request gets the full page.
async fn render_add(
    v: &TeraView,
    ctx: &AppContext,
    admin: &users::Model,
    hx: bool,
    add: AddUserView,
    status: u16,
    created: Option<&users::Model>,
) -> Result<Response> {
    let render = format::render().status(status).header("vary", "HX-Request");
    if hx {
        let created_row = created.map(|user| UserRowView::new(user, admin));
        render.view(
            v,
            "admin_users/_add_response.html",
            data!({ "add": add, "created": created_row }),
        )
    } else {
        let rows = user_rows(ctx, admin).await?;
        render.view(
            v,
            "admin_users/index.html",
            data!({ "current_user": CurrentUserView::from(admin), "users": rows, "add": add }),
        )
    }
}

#[debug_handler]
pub async fn index(
    RequireAdmin(admin): RequireAdmin,
    HxRequest(hx): HxRequest,
    ViewEngine(v): ViewEngine<TeraView>,
    State(ctx): State<AppContext>,
) -> Result<Response> {
    render_add(&v, &ctx, &admin, hx, AddUserView::default(), 200, None).await
}

#[debug_handler]
pub async fn create(
    RequireAdmin(admin): RequireAdmin,
    HxRequest(hx): HxRequest,
    ViewEngine(v): ViewEngine<TeraView>,
    State(ctx): State<AppContext>,
    Form(form): Form<CreateForm>,
) -> Result<Response> {
    let params = match form.new_user() {
        Ok(params) => params,
        Err(message) => {
            return render_add(&v, &ctx, &admin, hx, form.view(Some(message)), 422, None).await;
        }
    };
    match users::Model::create_local(&ctx.db, &params).await {
        Ok(user) => {
            tracing::info!(admin = %admin.pid, user_pid = %user.pid, role = %user.role, "user created");
            let add = AddUserView {
                notice: Some(format!("Added {} as {}.", user.email, user.role)),
                ..AddUserView::default()
            };
            render_add(&v, &ctx, &admin, hx, add, 200, Some(&user)).await
        }
        Err(ModelError::EntityAlreadyExists) => {
            let message = "A user with that email or username already exists.".to_string();
            render_add(&v, &ctx, &admin, hx, form.view(Some(message)), 422, None).await
        }
        Err(err) => Err(err.into()),
    }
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
        .add("/", post(create))
        .add("/{pid}/role", post(update_role))
        .add("/{pid}/active", post(update_active))
        .add("/{pid}/delete", post(destroy))
}
