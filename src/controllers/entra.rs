#![allow(clippy::missing_errors_doc)]

use std::sync::Arc;

use loco_rs::prelude::*;
use serde::Deserialize;

use crate::{
    models::users::{self, EntraLinkRejection},
    services::auth::{
        entra::{EntraClient, PendingSignIn, PENDING_SIGN_IN_KEY},
        safe_return_to,
    },
};

#[derive(Debug, Deserialize)]
pub struct StartParams {
    return_to: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct CallbackParams {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
}

fn client(ctx: &AppContext) -> Result<Arc<EntraClient>> {
    ctx.shared_store
        .get::<Arc<EntraClient>>()
        .ok_or(Error::NotFound)
}

fn failure(v: &TeraView, status: u16, message: &str) -> Result<Response> {
    format::render().status(status).view(
        v,
        "sessions/failure.html",
        data!({ "current_user": null, "message": message }),
    )
}

#[debug_handler]
pub async fn start(
    session: Session,
    ViewEngine(v): ViewEngine<TeraView>,
    State(ctx): State<AppContext>,
    Query(params): Query<StartParams>,
) -> Result<Response> {
    let entra = client(&ctx)?;
    match entra
        .begin(safe_return_to(params.return_to.as_deref()))
        .await
    {
        Ok((authorize_url, pending)) => {
            let session = session.insert(PENDING_SIGN_IN_KEY, &pending)?;
            Ok((session, format::redirect(&authorize_url)?).into_response())
        }
        Err(err) => {
            tracing::error!(error = %err, "could not start Entra ID sign-in");
            failure(&v, 502, err.user_message())
        }
    }
}

#[debug_handler]
pub async fn callback(
    session: Session,
    ViewEngine(v): ViewEngine<TeraView>,
    State(ctx): State<AppContext>,
    Query(params): Query<CallbackParams>,
) -> Result<Response> {
    let entra = client(&ctx)?;
    let pending = session.get::<PendingSignIn>(PENDING_SIGN_IN_KEY);
    let session = session.remove(PENDING_SIGN_IN_KEY);

    if let Some(error) = params.error.as_deref() {
        tracing::info!(error, "Entra ID returned an error to the callback");
        let message = if error == "access_denied" {
            "Sign-in was cancelled."
        } else {
            "Microsoft could not complete the sign-in."
        };
        return Ok((session, failure(&v, 400, message)?).into_response());
    }
    let (Some(pending), Some(state), Some(code)) = (pending, params.state, params.code) else {
        return Ok((
            session,
            failure(&v, 400, "This sign-in link has expired. Start again.")?,
        )
            .into_response());
    };
    if !pending.state_matches(&state) {
        return Ok((
            session,
            failure(&v, 400, "This sign-in link has expired. Start again.")?,
        )
            .into_response());
    }

    let identity = match entra.complete(&pending, &code).await {
        Ok(identity) => identity,
        Err(err) => {
            tracing::warn!(error = %err, "Entra ID sign-in rejected");
            let status = if err.is_upstream_failure() { 502 } else { 403 };
            return Ok((session, failure(&v, status, err.user_message())?).into_response());
        }
    };

    let user = match users::Model::sign_in_with_entra(&ctx.db, &identity).await? {
        Ok(user) => user,
        Err(rejection) => {
            tracing::warn!(oid = %identity.oid, ?rejection, "Entra ID sign-in refused");
            let message = match rejection {
                EntraLinkRejection::Disabled => "This account is disabled.",
                EntraLinkRejection::EmailLinkedToOtherAccount => {
                    "Your email is already linked to a different Microsoft account. Ask a platform admin."
                }
            };
            return Ok((session, failure(&v, 403, message)?).into_response());
        }
    };

    tracing::info!(user_pid = %user.pid, role = %user.role, "Entra ID sign-in");
    let destination = pending.return_to.unwrap_or_else(|| "/".into());
    let session = session.renew().set_user_id(user.pid.to_string());
    Ok((session, format::redirect(&destination)?).into_response())
}

pub fn routes() -> Routes {
    Routes::new()
        .prefix("/auth/entra")
        .add("/", get(start))
        .add("/callback", get(callback))
}
