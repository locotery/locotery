#![allow(clippy::missing_errors_doc)]

use axum::http::{HeaderMap, HeaderValue};
use loco_rs::prelude::*;
use serde::Deserialize;

use crate::{
    extractors::{HxRequest, RequireAdmin, StackFilter},
    models::{
        accounts, resource_snapshots,
        resources::{self, Filter},
        sync_runs::{self, StartOutcome},
        users,
    },
    settings::Settings,
    views::{
        inventory::{
            ComplianceView, FacetOption, ResourceDetailView, ResourceRowView, StackLink,
            SyncRunView,
        },
        layout::CurrentUserView,
    },
    workers::inventory_sync::{Worker, WorkerArgs},
};

const HISTORY_LIMIT: u64 = 15;

/// Filter-form fields. Selects submit `""` for "any", so empty means unset.
#[derive(Debug, Default, Clone, Deserialize)]
pub struct InventoryParams {
    q: Option<String>,
    service: Option<String>,
    region: Option<String>,
    #[serde(rename = "type")]
    resource_type: Option<String>,
    /// `Key` or `Key:value`.
    tag: Option<String>,
    /// `missing` keeps only resources lacking a required tag.
    tags: Option<String>,
    deleted: Option<String>,
    page: Option<u64>,
}

fn non_empty(value: Option<&str>) -> Option<&str> {
    value.map(str::trim).filter(|v| !v.is_empty())
}

impl InventoryParams {
    fn filter(&self, stack: &StackFilter) -> Filter {
        let (tag_key, tag_value) = non_empty(self.tag.as_deref()).map_or((None, None), |tag| {
            tag.split_once(':').map_or_else(
                || (Some(tag.to_string()), None),
                |(k, v)| {
                    (
                        Some(k.trim().to_string()),
                        Some(v.trim().to_string()).filter(|v| !v.is_empty()),
                    )
                },
            )
        });
        Filter {
            stack: match stack {
                StackFilter::All => None,
                StackFilter::Stack(name) => Some(name.clone()),
            },
            service: non_empty(self.service.as_deref()).map(ToString::to_string),
            region: non_empty(self.region.as_deref()).map(ToString::to_string),
            resource_type: non_empty(self.resource_type.as_deref()).map(ToString::to_string),
            q: non_empty(self.q.as_deref()).map(ToString::to_string),
            include_deleted: non_empty(self.deleted.as_deref()) == Some("1"),
            tag_key,
            tag_value,
            missing_required_tags: non_empty(self.tags.as_deref()) == Some("missing"),
        }
    }

    /// The filters as a query string, with `stack` and `page` set explicitly.
    fn query_string(&self, stack: &str, page: Option<u64>) -> String {
        let mut pairs: Vec<(&str, String)> = vec![("stack", stack.to_string())];
        for (key, value) in [
            ("q", self.q.as_deref()),
            ("service", self.service.as_deref()),
            ("region", self.region.as_deref()),
            ("type", self.resource_type.as_deref()),
            ("tag", self.tag.as_deref()),
            ("tags", self.tags.as_deref()),
            ("deleted", self.deleted.as_deref()),
        ] {
            if let Some(value) = non_empty(value) {
                pairs.push((key, value.to_string()));
            }
        }
        if let Some(page) = page.filter(|p| *p > 1) {
            pairs.push(("page", page.to_string()));
        }
        serde_urlencoded::to_string(pairs).unwrap_or_default()
    }
}

fn target(headers: &HeaderMap) -> Option<&str> {
    headers.get("hx-target").and_then(|v| v.to_str().ok())
}

#[debug_handler]
pub async fn index(
    CurrentUser(user): CurrentUser<users::Model>,
    stack: StackFilter,
    HxRequest(hx): HxRequest,
    headers: HeaderMap,
    Query(params): Query<InventoryParams>,
    ViewEngine(v): ViewEngine<TeraView>,
    State(ctx): State<AppContext>,
) -> Result<Response> {
    let settings = Settings::from_context(&ctx)?;
    let accounts = accounts::Model::list_all(&ctx.db).await?;
    let colors = accounts::Model::colors(&accounts);
    let filter = params.filter(&stack);
    let required = &settings.aws.required_tags;
    let page_number = params.page.unwrap_or(1);

    let page = resources::Model::search(&ctx.db, &filter, required, page_number).await?;
    let facets = resources::Model::facets(&ctx.db, &filter).await?;
    let compliance = if required.is_empty() {
        None
    } else {
        Some(ComplianceView::from(
            resources::Model::tag_compliance(&ctx.db, &filter, required).await?,
        ))
    };
    let latest_run = sync_runs::Model::latest(&ctx.db).await?;

    let template = match (hx, target(&headers)) {
        (true, Some("inventory-results")) => "inventory/_results.html",
        (true, Some("inventory-main")) => "inventory/_main.html",
        _ => "inventory/index.html",
    };
    let stack_param = stack.as_param().to_string();
    let rows: Vec<ResourceRowView> = page
        .items
        .iter()
        .map(|r| ResourceRowView::new(r, &settings, &colors))
        .collect();
    let current = page.page;
    let page_url = |n: u64| format!("/inventory?{}", params.query_string(&stack_param, Some(n)));

    format::render()
        .header("vary", "HX-Request, HX-Target")
        .view(
            &v,
            template,
            data!({
                "current_user": CurrentUserView::from(&user),
                "is_admin": user.is_admin(),
                "path": "/inventory",
                "stack_filter": stack_param,
                "stack_links": StackLink::list(&accounts, &stack, |name| {
                    format!("/inventory?{}", params.query_string(name, None))
                }),
                "params": {
                    "q": non_empty(params.q.as_deref()).unwrap_or_default(),
                    "tag": non_empty(params.tag.as_deref()).unwrap_or_default(),
                    "missing_tags": filter.missing_required_tags,
                    "deleted": filter.include_deleted,
                },
                "services": FacetOption::list(&facets.services, filter.service.as_deref()),
                "regions": FacetOption::list(&facets.regions, filter.region.as_deref()),
                "types": FacetOption::list(&facets.resource_types, filter.resource_type.as_deref()),
                "rows": rows,
                "total": page.total,
                "page": current,
                "pages": page.pages(),
                "prev_url": (current > 1).then(|| page_url(current - 1)),
                "next_url": (current < page.pages()).then(|| page_url(current + 1)),
                "compliance": compliance,
                "required_tags": required,
                "sync": latest_run.as_ref().map(SyncRunView::from),
                "has_deleted": resources::Model::any_deleted(&ctx.db).await?,
                "has_accounts": !accounts.is_empty(),
                "facets_oob": template == "inventory/_results.html",
            }),
        )
}

#[debug_handler]
pub async fn show(
    CurrentUser(user): CurrentUser<users::Model>,
    HxRequest(hx): HxRequest,
    Path(id): Path<i64>,
    ViewEngine(v): ViewEngine<TeraView>,
    State(ctx): State<AppContext>,
) -> Result<Response> {
    let settings = Settings::from_context(&ctx)?;
    let colors = accounts::Model::colors(&accounts::Model::list_all(&ctx.db).await?);
    let resource = resources::Model::find_by_id(&ctx.db, id).await?;
    let history = resource_snapshots::Model::history(&ctx.db, resource.id, HISTORY_LIMIT).await?;
    let template = if hx {
        "inventory/_drawer.html"
    } else {
        "inventory/show.html"
    };
    format::render().header("vary", "HX-Request").view(
        &v,
        template,
        data!({
            "current_user": CurrentUserView::from(&user),
            "resource": ResourceDetailView::new(&resource, &history, &settings, &colors),
        }),
    )
}

async fn sync_panel(
    v: &TeraView,
    db: &DatabaseConnection,
    viewer: &users::Model,
    run: Option<&sync_runs::Model>,
    notice: Option<&str>,
) -> Result<Response> {
    let finished = run.is_some_and(|r| !r.is_active());
    let mut response = format::render();
    if finished {
        response = response.header("hx-trigger", "inventory-synced");
    }
    response.view(
        v,
        "inventory/_sync.html",
        data!({
            "sync": run.map(SyncRunView::from),
            "is_admin": viewer.is_admin(),
            "has_deleted": resources::Model::any_deleted(db).await?,
            "notice": notice,
        }),
    )
}

/// Polled every two seconds while a sync is active; the response that sees it
/// finished also tells the results table to refresh.
#[debug_handler]
pub async fn sync_status(
    CurrentUser(user): CurrentUser<users::Model>,
    Path(id): Path<i64>,
    ViewEngine(v): ViewEngine<TeraView>,
    State(ctx): State<AppContext>,
) -> Result<Response> {
    let run = sync_runs::Model::find_by_id(&ctx.db, id).await?;
    sync_panel(&v, &ctx.db, &user, Some(&run), None).await
}

#[debug_handler]
pub async fn start_sync(
    RequireAdmin(admin): RequireAdmin,
    ViewEngine(v): ViewEngine<TeraView>,
    State(ctx): State<AppContext>,
) -> Result<Response> {
    if accounts::Model::list_enabled(&ctx.db).await?.is_empty() {
        let latest = sync_runs::Model::latest(&ctx.db).await?;
        return sync_panel(
            &v,
            &ctx.db,
            &admin,
            latest.as_ref(),
            Some("Add an account first (Accounts, in the menu)."),
        )
        .await;
    }
    match sync_runs::Model::start(&ctx.db, "manual", Some(admin.id)).await? {
        StartOutcome::AlreadyActive(run) => {
            sync_panel(
                &v,
                &ctx.db,
                &admin,
                Some(&run),
                Some("A sync is already running."),
            )
            .await
        }
        StartOutcome::Started(run) => {
            if let Err(err) = Worker::perform_later(&ctx, WorkerArgs { run_id: run.id }).await {
                tracing::error!(run_id = run.id, %err, "could not queue the sync");
                run.into_active_model()
                    .finish(
                        sync_runs::RunStatus::Failed,
                        &[sync_runs::ScopeError {
                            scope: "queue".into(),
                            message: err.to_string(),
                        }],
                    )
                    .await_with(&ctx.db)
                    .await?;
            }
            let run = sync_runs::Model::latest(&ctx.db).await?;
            sync_panel(&v, &ctx.db, &admin, run.as_ref(), None).await
        }
    }
}

#[debug_handler]
pub async fn prune_deleted(
    RequireAdmin(admin): RequireAdmin,
    ViewEngine(v): ViewEngine<TeraView>,
    State(ctx): State<AppContext>,
) -> Result<Response> {
    let pruned = resources::Model::prune_deleted(&ctx.db).await?;
    tracing::info!(admin = %admin.pid, pruned, "deleted resources pruned");
    let latest = sync_runs::Model::latest(&ctx.db).await?;
    let mut response = sync_panel(
        &v,
        &ctx.db,
        &admin,
        latest.as_ref(),
        Some(&format!("Pruned {pruned} deleted resources.")),
    )
    .await?;
    response
        .headers_mut()
        .insert("hx-trigger", HeaderValue::from_static("inventory-synced"));
    Ok(response)
}

pub fn routes() -> Routes {
    Routes::new()
        .prefix("/inventory")
        .add("/", get(index))
        .add("/sync", post(start_sync))
        .add("/sync/{id}", get(sync_status))
        .add("/prune", post(prune_deleted))
        .add("/{id}", get(show))
}
