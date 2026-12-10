use std::convert::Infallible;

use axum::{extract::FromRequestParts, http::request::Parts};

/// Whether the request came from HTMX and wants a fragment rather than a full
/// page. A history-restore request (cache miss on back/forward) wants the full
/// page, so it counts as `false`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HxRequest(pub bool);

fn header_is_true(parts: &Parts, name: &str) -> bool {
    parts
        .headers
        .get(name)
        .is_some_and(|value| value.as_bytes().eq_ignore_ascii_case(b"true"))
}

impl<S: Send + Sync> FromRequestParts<S> for HxRequest {
    type Rejection = Infallible;

    #[allow(clippy::unused_async_trait_impl)]
    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        Ok(Self(
            header_is_true(parts, "hx-request")
                && !header_is_true(parts, "hx-history-restore-request"),
        ))
    }
}
