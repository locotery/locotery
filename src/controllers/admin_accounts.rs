#![allow(clippy::missing_errors_doc)]

use loco_rs::prelude::*;
use serde::Deserialize;

use crate::{
    extractors::{HxRequest, RequireAdmin},
    models::{
        accounts::{self, AccountChanges, NameSource, NewAccount, parse_regions},
        resources, users,
    },
    services::aws::discovery,
    settings::Settings,
    views::{
        accounts::{AccountRowView, AddFormView},
        layout::CurrentUserView,
    },
};

#[derive(Debug, Deserialize)]
pub struct AddForm {
    #[serde(default)]
    account_id: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    regions: String,
    #[serde(default)]
    source: String,
}

#[derive(Debug, Deserialize)]
pub struct EditForm {
    name: String,
    regions: String,
    color: String,
}

#[derive(Debug, Deserialize)]
pub struct EnabledForm {
    enabled: bool,
}

impl AddForm {
    fn view(&self) -> AddFormView {
        AddFormView {
            account_id: self.account_id.trim().to_string(),
            name: self.name.trim().to_string(),
            regions: self.regions.trim().to_string(),
            source: self.source.trim().to_string(),
            ..AddFormView::default()
        }
    }

    fn source(&self) -> NameSource {
        match self.source.trim() {
            "organizations" => NameSource::Organizations,
            "alias" => NameSource::Alias,
            _ => NameSource::Manual,
        }
    }
}

struct Page<'a> {
    hx: bool,
    ctx: &'a AppContext,
    viewer: &'a users::Model,
    form: AddFormView,
    notice: Option<String>,
    row_error: Option<(i64, String)>,
    status: u16,
}

impl<'a> Page<'a> {
    fn new(hx: bool, ctx: &'a AppContext, viewer: &'a users::Model) -> Self {
        Self {
            hx,
            ctx,
            viewer,
            form: AddFormView::default(),
            notice: None,
            row_error: None,
            status: 200,
        }
    }

    fn form(mut self, form: AddFormView) -> Self {
        self.form = form;
        self
    }

    fn notice(mut self, notice: impl Into<String>) -> Self {
        self.notice = Some(notice.into());
        self
    }

    fn row_error(mut self, id: i64, message: impl Into<String>) -> Self {
        self.row_error = Some((id, message.into()));
        self.status = 422;
        self
    }

    const fn status(mut self, status: u16) -> Self {
        self.status = status;
        self
    }

    async fn render(mut self, v: &TeraView) -> Result<Response> {
        let settings = Settings::from_context(self.ctx)?;
        let accounts = accounts::Model::list_all(&self.ctx.db).await?;
        let counts = resources::Model::counts_by_stack(&self.ctx.db).await?;
        let rows: Vec<AccountRowView> = accounts
            .iter()
            .map(|a| AccountRowView::new(a, counts.get(&a.name).copied().unwrap_or(0)))
            .collect();
        if self.form.regions.is_empty() {
            self.form.regions = settings.aws.default_regions.join(", ");
        }
        let template = if self.hx {
            "admin_accounts/_panel.html"
        } else {
            "admin_accounts/index.html"
        };
        format::render()
            .status(self.status)
            .header("vary", "HX-Request")
            .view(
                v,
                template,
                data!({
                    "current_user": CurrentUserView::from(self.viewer),
                    "accounts": rows,
                    "form": self.form,
                    "notice": self.notice,
                    "row_error_id": self.row_error.as_ref().map(|(id, _)| *id),
                    "row_error": self.row_error.map(|(_, m)| m),
                    "aws_enabled": settings.aws.enabled,
                    "role_name": settings.aws.role_name,
                }),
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
    Page::new(hx, &ctx, &admin).render(&v).await
}

/// Looks the account up in AWS and fills in what it finds. Never saves.
#[debug_handler]
pub async fn lookup(
    RequireAdmin(admin): RequireAdmin,
    HxRequest(hx): HxRequest,
    ViewEngine(v): ViewEngine<TeraView>,
    State(ctx): State<AppContext>,
    Form(form): Form<AddForm>,
) -> Result<Response> {
    let page = Page::new(hx, &ctx, &admin);
    let account_id = match accounts::validate_account_id(&form.account_id) {
        Ok(id) => id,
        Err(invalid) => {
            let view = form.view().with_error(&invalid);
            return page.form(view).status(422).render(&v).await;
        }
    };
    let settings = Settings::from_context(&ctx)?;
    let found = discovery::discover(&settings, &account_id).await;
    tracing::info!(admin = %admin.pid, %account_id, name = ?found.name, role = ?found.role, "account lookup");
    page.form(form.view().with_discovery(&found))
        .render(&v)
        .await
}

#[debug_handler]
pub async fn create(
    RequireAdmin(admin): RequireAdmin,
    HxRequest(hx): HxRequest,
    ViewEngine(v): ViewEngine<TeraView>,
    State(ctx): State<AppContext>,
    Form(form): Form<AddForm>,
) -> Result<Response> {
    let page = Page::new(hx, &ctx, &admin);
    let regions = match parse_regions(&form.regions) {
        Ok(regions) => regions,
        Err(invalid) => {
            return page
                .form(form.view().with_error(&invalid))
                .status(422)
                .render(&v)
                .await;
        }
    };
    let new = NewAccount {
        name: form.name.clone(),
        account_id: form.account_id.clone(),
        regions,
        color: None,
        source: form.source(),
    };
    match accounts::Model::add(&ctx.db, &new).await? {
        Ok(account) => {
            tracing::info!(admin = %admin.pid, account = %account.name, account_id = %account.account_id, "account added");
            page.notice(format!("Added {} ({}).", account.name, account.account_id))
                .render(&v)
                .await
        }
        Err(invalid) => {
            page.form(form.view().with_error(&invalid))
                .status(422)
                .render(&v)
                .await
        }
    }
}

#[debug_handler]
pub async fn update(
    RequireAdmin(admin): RequireAdmin,
    HxRequest(hx): HxRequest,
    ViewEngine(v): ViewEngine<TeraView>,
    State(ctx): State<AppContext>,
    Path(id): Path<i64>,
    Form(form): Form<EditForm>,
) -> Result<Response> {
    let page = Page::new(hx, &ctx, &admin);
    let account = accounts::Model::find_by_id(&ctx.db, id).await?;
    let regions = match parse_regions(&form.regions) {
        Ok(regions) => regions,
        Err(invalid) => return page.row_error(id, invalid.to_string()).render(&v).await,
    };
    let changes = AccountChanges {
        name: form.name,
        regions,
        color: form.color,
    };
    match account.change(&ctx.db, &changes).await? {
        Ok(account) => {
            tracing::info!(admin = %admin.pid, account = %account.name, "account changed");
            page.notice(format!("Saved {}.", account.name))
                .render(&v)
                .await
        }
        Err(invalid) => page.row_error(id, invalid.to_string()).render(&v).await,
    }
}

#[debug_handler]
pub async fn set_enabled(
    RequireAdmin(admin): RequireAdmin,
    HxRequest(hx): HxRequest,
    ViewEngine(v): ViewEngine<TeraView>,
    State(ctx): State<AppContext>,
    Path(id): Path<i64>,
    Form(form): Form<EnabledForm>,
) -> Result<Response> {
    let account = accounts::Model::find_by_id(&ctx.db, id).await?;
    let account = account.set_enabled(&ctx.db, form.enabled).await?;
    tracing::info!(admin = %admin.pid, account = %account.name, enabled = form.enabled, "account sync toggled");
    let verb = if form.enabled {
        "will be synced again"
    } else {
        "will no longer be synced; its inventory is kept"
    };
    Page::new(hx, &ctx, &admin)
        .notice(format!("{} {verb}.", account.name))
        .render(&v)
        .await
}

#[debug_handler]
pub async fn destroy(
    RequireAdmin(admin): RequireAdmin,
    HxRequest(hx): HxRequest,
    ViewEngine(v): ViewEngine<TeraView>,
    State(ctx): State<AppContext>,
    Path(id): Path<i64>,
) -> Result<Response> {
    let account = accounts::Model::find_by_id(&ctx.db, id).await?;
    let name = account.name.clone();
    let removed = account.remove(&ctx.db).await?;
    tracing::info!(admin = %admin.pid, account = %name, removed, "account removed");
    Page::new(hx, &ctx, &admin)
        .notice(format!(
            "Removed {name} and {removed} inventoried resources."
        ))
        .render(&v)
        .await
}

pub fn routes() -> Routes {
    Routes::new()
        .prefix("/admin/accounts")
        .add("/", get(index))
        .add("/", post(create))
        .add("/lookup", post(lookup))
        .add("/{id}", post(update))
        .add("/{id}/enabled", post(set_enabled))
        .add("/{id}/delete", post(destroy))
}
