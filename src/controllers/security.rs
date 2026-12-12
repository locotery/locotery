#![allow(clippy::missing_errors_doc)]

use axum::http::HeaderMap;
use loco_rs::prelude::*;
use serde::Deserialize;

use crate::{
    extractors::{HxRequest, RequireAdmin, StackFilter},
    models::{
        accounts,
        findings::{self, Filter},
        scan_runs::{self, StartOutcome},
        users,
    },
    views::{
        inventory::{StackLink, utc},
        layout::CurrentUserView,
        security::{CountsView, FindingRowView, ScanRunView},
    },
    workers::security_scan,
};

const SEVERITIES: [&str; 5] = ["critical", "high", "medium", "low", "unknown"];

/// Filter-form fields. Selects submit `""` for "any", so empty means unset.
#[derive(Debug, Default, Clone, Deserialize)]
pub struct SecurityParams {
    q: Option<String>,
    severity: Option<String>,
    /// `1` keeps only CVEs CISA lists as exploited.
    kev: Option<String>,
    /// `1` also lists findings that no longer apply.
    resolved: Option<String>,
    page: Option<u64>,
}

fn non_empty(value: Option<&str>) -> Option<&str> {
    value.map(str::trim).filter(|v| !v.is_empty())
}

impl SecurityParams {
    fn severity(&self) -> Option<&'static str> {
        let wanted = non_empty(self.severity.as_deref())?;
        SEVERITIES.into_iter().find(|s| *s == wanted)
    }

    fn filter(&self, stack: &StackFilter) -> Filter {
        Filter {
            stack: match stack {
                StackFilter::All => None,
                StackFilter::Stack(name) => Some(name.clone()),
            },
            severity: self.severity().map(ToString::to_string),
            known_exploited_only: non_empty(self.kev.as_deref()) == Some("1"),
            q: non_empty(self.q.as_deref()).map(ToString::to_string),
            include_resolved: non_empty(self.resolved.as_deref()) == Some("1"),
        }
    }

    /// The filters as a query string, with `stack` and `page` set explicitly.
    fn query_string(&self, stack: &str, page: Option<u64>) -> String {
        let mut pairs: Vec<(&str, String)> = vec![("stack", stack.to_string())];
        for (key, value) in [
            ("q", self.q.as_deref()),
            ("severity", self.severity.as_deref()),
            ("kev", self.kev.as_deref()),
            ("resolved", self.resolved.as_deref()),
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
    Query(params): Query<SecurityParams>,
    ViewEngine(v): ViewEngine<TeraView>,
    State(ctx): State<AppContext>,
) -> Result<Response> {
    let accounts = accounts::Model::list_all(&ctx.db).await?;
    let colors = accounts::Model::colors(&accounts);
    let filter = params.filter(&stack);
    let page = findings::Model::search(&ctx.db, &filter, params.page.unwrap_or(1)).await?;
    let last_scan = findings::Model::last_scanned(&ctx.db).await?;
    let latest_run = scan_runs::Model::latest(&ctx.db).await?;

    let template = match (hx, target(&headers)) {
        (true, Some("security-results")) => "security/_results.html",
        (true, Some("security-main")) => "security/_main.html",
        _ => "security/index.html",
    };
    let stack_param = stack.as_param().to_string();
    let rows: Vec<FindingRowView> = page
        .rows
        .iter()
        .map(|row| FindingRowView::new(row, &colors))
        .collect();
    let current = page.page;
    let page_url = |n: u64| format!("/security?{}", params.query_string(&stack_param, Some(n)));

    format::render()
        .header("vary", "HX-Request, HX-Target")
        .view(
            &v,
            template,
            data!({
                "current_user": CurrentUserView::from(&user),
                "is_admin": user.is_admin(),
                "path": "/security",
                "stack_filter": stack_param,
                "stack_links": StackLink::list(&accounts, &stack, |name| {
                    format!("/security?{}", params.query_string(name, None))
                }),
                "params": {
                    "q": non_empty(params.q.as_deref()).unwrap_or_default(),
                    "severity": params.severity(),
                    "kev": filter.known_exploited_only,
                    "resolved": filter.include_resolved,
                },
                "severities": SEVERITIES,
                "rows": rows,
                "total": page.total,
                "counts": CountsView::from(&page.counts),
                "page": current,
                "pages": page.pages(),
                "prev_url": (current > 1).then(|| page_url(current - 1)),
                "next_url": (current < page.pages()).then(|| page_url(current + 1)),
                "last_scan": last_scan.map(utc),
                "scan": latest_run.as_ref().map(ScanRunView::from),
                "has_accounts": !accounts.is_empty(),
            }),
        )
}

fn scan_panel(
    v: &TeraView,
    viewer: &users::Model,
    run: Option<&scan_runs::Model>,
    notice: Option<&str>,
    refresh_page: bool,
) -> Result<Response> {
    let mut response = format::render();
    if refresh_page && run.is_some_and(|r| !r.is_active()) {
        response = response.header("hx-refresh", "true");
    }
    response.view(
        v,
        "security/_scan.html",
        data!({
            "scan": run.map(ScanRunView::from),
            "is_admin": viewer.is_admin(),
            "notice": notice,
        }),
    )
}

/// Polled every two seconds while a scan is active; the response that sees it
/// finished also reloads the page so the table and counts show the result.
#[debug_handler]
pub async fn scan_status(
    CurrentUser(user): CurrentUser<users::Model>,
    Path(id): Path<i64>,
    ViewEngine(v): ViewEngine<TeraView>,
    State(ctx): State<AppContext>,
) -> Result<Response> {
    let run = scan_runs::Model::find_by_id(&ctx.db, id).await?;
    scan_panel(&v, &user, Some(&run), None, true)
}

#[debug_handler]
pub async fn start_scan(
    RequireAdmin(admin): RequireAdmin,
    ViewEngine(v): ViewEngine<TeraView>,
    State(ctx): State<AppContext>,
) -> Result<Response> {
    match scan_runs::Model::start(&ctx.db, "manual", Some(admin.id)).await? {
        StartOutcome::AlreadyActive(run) => scan_panel(
            &v,
            &admin,
            Some(&run),
            Some("A scan is already running."),
            false,
        ),
        StartOutcome::Started(run) => {
            security_scan::enqueue(&ctx, run).await?;
            let latest = scan_runs::Model::latest(&ctx.db).await?;
            scan_panel(&v, &admin, latest.as_ref(), None, false)
        }
    }
}

pub fn routes() -> Routes {
    Routes::new()
        .prefix("/security")
        .add("/", get(index))
        .add("/scan", post(start_scan))
        .add("/scan/{id}", get(scan_status))
}
