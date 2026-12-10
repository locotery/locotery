use axum::{
    extract::{FromRef, FromRequestParts, Query},
    http::{request::Parts, StatusCode},
    response::{IntoResponse, Response},
};
use loco_rs::app::AppContext;
use serde::Deserialize;

use crate::{models::accounts, settings::ALL_STACKS};

/// The `?stack=` filter: one configured stack, or every stack (`all`, also
/// the default when the parameter is absent or empty).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StackFilter {
    All,
    Stack(String),
}

#[derive(Deserialize)]
struct StackParams {
    stack: Option<String>,
}

impl StackFilter {
    #[must_use]
    pub fn as_param(&self) -> &str {
        match self {
            Self::All => ALL_STACKS,
            Self::Stack(name) => name,
        }
    }

    #[must_use]
    pub fn includes(&self, stack: &str) -> bool {
        match self {
            Self::All => true,
            Self::Stack(name) => name == stack,
        }
    }

    /// # Errors
    ///
    /// The name of an unknown stack.
    pub fn parse(accounts: &[accounts::Model], raw: Option<&str>) -> Result<Self, String> {
        match raw.map(str::trim).filter(|s| !s.is_empty()) {
            None | Some(ALL_STACKS) => Ok(Self::All),
            Some(name) if accounts.iter().any(|a| a.name == name) => {
                Ok(Self::Stack(name.to_string()))
            }
            Some(unknown) => Err(unknown.to_string()),
        }
    }
}

impl<S> FromRequestParts<S> for StackFilter
where
    AppContext: FromRef<S>,
    S: Send + Sync,
{
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let ctx = AppContext::from_ref(state);
        let accounts = accounts::Model::list_all(&ctx.db)
            .await
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())?;
        let Query(params) = Query::<StackParams>::try_from_uri(&parts.uri)
            .map_err(|_| (StatusCode::BAD_REQUEST, "Malformed query string.").into_response())?;
        Self::parse(&accounts, params.stack.as_deref()).map_err(|unknown| {
            (
                StatusCode::BAD_REQUEST,
                format!("Unknown stack `{unknown}`."),
            )
                .into_response()
        })
    }
}
