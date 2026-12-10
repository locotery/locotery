#![allow(clippy::missing_errors_doc)]

use loco_rs::prelude::*;

use crate::{
    extractors::{HxRequest, StackFilter},
    models::{accounts, resources, sync_runs, users},
    views::{
        inventory::SyncRunView,
        layout::{CurrentUserView, StackView},
    },
};

#[debug_handler]
pub async fn index(
    CurrentUser(user): CurrentUser<users::Model>,
    stack: StackFilter,
    HxRequest(hx): HxRequest,
    ViewEngine(v): ViewEngine<TeraView>,
    State(ctx): State<AppContext>,
) -> Result<Response> {
    let accounts = accounts::Model::list_all(&ctx.db).await?;
    let counts = resources::Model::counts_by_stack(&ctx.db).await?;
    let latest_sync = sync_runs::Model::latest(&ctx.db).await?;
    let template = if hx {
        "dashboard/_stacks.html"
    } else {
        "dashboard/index.html"
    };
    format::render().header("vary", "HX-Request").view(
        &v,
        template,
        data!({
            "current_user": CurrentUserView::from(&user),
            "stacks": StackView::list(&accounts, &stack, &counts),
            "is_admin": user.is_admin(),
            "sync": latest_sync.as_ref().map(SyncRunView::from),
            "stack_filter": stack.as_param(),
            "path": "/",
        }),
    )
}

pub fn routes() -> Routes {
    Routes::new().add("/", get(index))
}
