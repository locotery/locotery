#![allow(clippy::missing_errors_doc)]

use std::collections::HashMap;

use axum::http::HeaderMap;
use loco_rs::prelude::*;
use serde::{Deserialize, Serialize};

use crate::{
    extractors::{HxRequest, RequireAdmin, StackFilter},
    models::{
        accounts,
        findings::{self, Filter},
        rule_findings,
        scan_runs::{self, StartOutcome},
        users,
    },
    services::security::{rules::store, scan::NvdRefresh},
    views::{
        inventory::{StackLink, utc},
        layout::CurrentUserView,
        security::{CountsView, FindingRowView, GapView, RuleCountsView, RuleRowView, ScanRunView},
    },
    workers::security_scan,
};

const SEVERITIES: [&str; 5] = ["critical", "high", "medium", "low", "unknown"];

/// Which list the page shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum View {
    Vulnerabilities,
    Rules,
}

impl View {
    const fn as_param(self) -> &'static str {
        match self {
            Self::Vulnerabilities => "vulnerabilities",
            Self::Rules => "rules",
        }
    }

    const fn results_template(self) -> &'static str {
        match self {
            Self::Vulnerabilities => "security/_results.html",
            Self::Rules => "security/_rules_results.html",
        }
    }
}

/// Filter-form fields. Selects submit `""` for "any", so empty means unset.
#[derive(Debug, Default, Clone, Deserialize)]
pub struct SecurityParams {
    /// `rules` shows misconfigurations and unapplied updates; anything else
    /// shows CVE findings.
    view: Option<String>,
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
    fn view(&self) -> View {
        if non_empty(self.view.as_deref()) == Some("rules") {
            View::Rules
        } else {
            View::Vulnerabilities
        }
    }

    fn severity(&self, allowed: &[&'static str]) -> Option<&'static str> {
        let wanted = non_empty(self.severity.as_deref())?;
        allowed.iter().copied().find(|s| *s == wanted)
    }

    fn query(&self) -> Option<String> {
        non_empty(self.q.as_deref()).map(ToString::to_string)
    }

    fn include_resolved(&self) -> bool {
        non_empty(self.resolved.as_deref()) == Some("1")
    }

    fn known_exploited_only(&self) -> bool {
        non_empty(self.kev.as_deref()) == Some("1")
    }

    /// The filters as a query string, with `stack` and `page` set explicitly.
    fn query_string(&self, stack: &str, page: Option<u64>) -> String {
        let mut pairs: Vec<(&str, String)> = vec![("stack", stack.to_string())];
        if self.view() == View::Rules {
            pairs.push(("view", View::Rules.as_param().to_string()));
        }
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

#[derive(Debug, Serialize)]
struct TabView {
    name: &'static str,
    url: String,
    selected: bool,
    count: u64,
}

/// One page of whichever list is showing, ready for the template.
struct Listing {
    rows: serde_json::Value,
    counts: serde_json::Value,
    total: u64,
    page: u64,
    pages: u64,
    severities: Vec<&'static str>,
    severity: Option<&'static str>,
}

async fn vulnerability_listing(
    db: &DatabaseConnection,
    params: &SecurityParams,
    stack: Option<String>,
    colors: &HashMap<String, String>,
) -> Result<Listing> {
    let severity = params.severity(&SEVERITIES);
    let filter = Filter {
        stack,
        severity: severity.map(ToString::to_string),
        known_exploited_only: params.known_exploited_only(),
        q: params.query(),
        include_resolved: params.include_resolved(),
    };
    let page = findings::Model::search(db, &filter, params.page.unwrap_or(1)).await?;
    let rows: Vec<FindingRowView> = page
        .rows
        .iter()
        .map(|row| FindingRowView::new(row, colors))
        .collect();
    Ok(Listing {
        rows: serde_json::to_value(rows).unwrap_or_default(),
        counts: serde_json::to_value(CountsView::from(&page.counts)).unwrap_or_default(),
        total: page.total,
        page: page.page,
        pages: page.pages(),
        severities: SEVERITIES.to_vec(),
        severity,
    })
}

async fn rules_listing(
    db: &DatabaseConnection,
    params: &SecurityParams,
    stack: Option<String>,
    colors: &HashMap<String, String>,
) -> Result<Listing> {
    let allowed = rule_findings::severities();
    let severity = params.severity(&allowed);
    let filter = rule_findings::Filter {
        stack,
        severity: severity.map(ToString::to_string),
        q: params.query(),
        include_resolved: params.include_resolved(),
    };
    let page = rule_findings::Model::search(db, &filter, params.page.unwrap_or(1)).await?;
    let rows: Vec<RuleRowView> = page
        .rows
        .iter()
        .map(|row| RuleRowView::new(row, colors))
        .collect();
    Ok(Listing {
        rows: serde_json::to_value(rows).unwrap_or_default(),
        counts: serde_json::to_value(RuleCountsView::from(&page.counts)).unwrap_or_default(),
        total: page.total,
        page: page.page,
        pages: page.pages(),
        severities: allowed,
        severity,
    })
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
    let view = params.view();
    let stack_name = match &stack {
        StackFilter::All => None,
        StackFilter::Stack(name) => Some(name.clone()),
    };
    let listing = match view {
        View::Vulnerabilities => {
            vulnerability_listing(&ctx.db, &params, stack_name.clone(), &colors).await?
        }
        View::Rules => rules_listing(&ctx.db, &params, stack_name.clone(), &colors).await?,
    };

    let gaps: Vec<GapView> = if view == View::Rules {
        store::coverage_gaps(&ctx.db, chrono::Utc::now())
            .await?
            .iter()
            .map(GapView::from)
            .collect()
    } else {
        Vec::new()
    };
    let last_scan = findings::Model::last_scanned(&ctx.db).await?;
    let latest_run = scan_runs::Model::latest(&ctx.db).await?;
    let stack_param = stack.as_param().to_string();
    let tab_url = |tab: View| {
        let pairs = [("stack", stack_param.as_str()), ("view", tab.as_param())];
        format!(
            "/security?{}",
            serde_urlencoded::to_string(pairs).unwrap_or_default()
        )
    };
    let tabs = [
        TabView {
            name: "Vulnerabilities",
            url: tab_url(View::Vulnerabilities),
            selected: view == View::Vulnerabilities,
            count: findings::Model::open_count(&ctx.db, stack_name.as_deref()).await?,
        },
        TabView {
            name: "Misconfigurations & updates",
            url: tab_url(View::Rules),
            selected: view == View::Rules,
            count: rule_findings::Model::open_count(&ctx.db, stack_name.as_deref()).await?,
        },
    ];

    let template = match (hx, target(&headers)) {
        (true, Some("security-results")) => view.results_template(),
        (true, Some("security-main")) => "security/_main.html",
        _ => "security/index.html",
    };
    let current = listing.page;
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
                "view": view.as_param(),
                "results_template": view.results_template(),
                "tabs": tabs,
                "gaps": gaps,
                "stack_filter": stack_param,
                "stack_links": StackLink::list(&accounts, &stack, |name| {
                    format!("/security?{}", params.query_string(name, None))
                }),
                "params": {
                    "q": non_empty(params.q.as_deref()).unwrap_or_default(),
                    "severity": listing.severity,
                    "kev": params.known_exploited_only(),
                    "resolved": params.include_resolved(),
                },
                "severities": listing.severities,
                "rows": listing.rows,
                "total": listing.total,
                "counts": listing.counts,
                "page": current,
                "pages": listing.pages,
                "prev_url": (current > 1).then(|| page_url(current - 1)),
                "next_url": (current < listing.pages).then(|| page_url(current + 1)),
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
            security_scan::enqueue(&ctx, run, NvdRefresh::Force).await?;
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
