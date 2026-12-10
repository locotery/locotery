use axum::{
    extract::{FromRef, FromRequestParts},
    http::{request::Parts, StatusCode},
    response::{IntoResponse, Response},
};
use loco_rs::{app::AppContext, prelude::CurrentUser};

use crate::models::users;

/// The signed-in user, who must be an admin. Signed-out requests get the
/// usual sign-in redirect; signed-in non-admins get `403`.
#[derive(Debug, Clone)]
pub struct RequireAdmin(pub users::Model);

impl<S> FromRequestParts<S> for RequireAdmin
where
    AppContext: FromRef<S>,
    S: Send + Sync,
{
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let CurrentUser(user) =
            CurrentUser::<users::Model>::from_request_parts(parts, state).await?;
        if user.is_admin() {
            Ok(Self(user))
        } else {
            Err((StatusCode::FORBIDDEN, "Admins only.").into_response())
        }
    }
}
