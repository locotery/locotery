use serde::Serialize;

use crate::models::users;

#[derive(Debug, Default, Serialize)]
pub struct AddUserView {
    pub name: String,
    pub email: String,
    pub username: String,
    pub role: String,
    pub error: Option<String>,
    pub notice: Option<String>,
}

// A template row: each flag drives one badge or control.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Serialize)]
pub struct UserRowView {
    pub pid: String,
    pub email: String,
    pub username: Option<String>,
    pub name: String,
    pub role: String,
    pub sso_linked: bool,
    pub local_password: bool,
    pub active: bool,
    pub last_sign_in_at: Option<String>,
    pub is_self: bool,
}

impl UserRowView {
    #[must_use]
    pub fn new(user: &users::Model, viewer: &users::Model) -> Self {
        Self {
            pid: user.pid.to_string(),
            email: user.email.clone(),
            username: user.username.clone(),
            name: user.name.clone(),
            role: user.role().to_string(),
            sso_linked: user.is_sso_linked(),
            local_password: user.has_local_password(),
            active: user.is_active(),
            last_sign_in_at: user
                .last_sign_in_at
                .map(|at| at.to_utc().format("%Y-%m-%d %H:%M UTC").to_string()),
            is_self: user.id == viewer.id,
        }
    }
}
