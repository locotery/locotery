use serde::Serialize;

use crate::{
    extractors::StackFilter,
    models::{accounts, users},
};

/// What every signed-in page knows about the viewer. Never the entity itself:
/// that would put the password hash in the template context.
#[derive(Debug, Serialize)]
pub struct CurrentUserView {
    pub pid: String,
    pub name: String,
    pub email: String,
    pub role: String,
    pub is_admin: bool,
}

impl From<&users::Model> for CurrentUserView {
    fn from(user: &users::Model) -> Self {
        Self {
            pid: user.pid.to_string(),
            name: user.name.clone(),
            email: user.email.clone(),
            role: user.role().to_string(),
            is_admin: user.is_admin(),
        }
    }
}

#[derive(Debug, Serialize)]
pub struct StackView {
    pub name: String,
    pub account_id: String,
    pub color: String,
    pub regions: Vec<String>,
    pub enabled: bool,
    pub selected: bool,
    pub resources: i64,
}

impl StackView {
    #[must_use]
    pub fn list(
        accounts: &[accounts::Model],
        filter: &StackFilter,
        counts: &std::collections::HashMap<String, i64>,
    ) -> Vec<Self> {
        accounts
            .iter()
            .map(|stack| Self {
                name: stack.name.clone(),
                account_id: stack.account_id.clone(),
                color: stack.color.clone(),
                regions: stack.region_list(),
                enabled: stack.enabled,
                selected: matches!(filter, StackFilter::Stack(name) if *name == stack.name),
                resources: counts.get(&stack.name).copied().unwrap_or(0),
            })
            .collect()
    }
}
