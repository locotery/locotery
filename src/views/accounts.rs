use serde::Serialize;

use crate::{
    models::accounts::{self, Invalid},
    services::aws::discovery::{Discovery, RoleCheck},
};

#[derive(Debug, Serialize)]
pub struct AccountRowView {
    pub id: i64,
    pub name: String,
    pub account_id: String,
    pub color: String,
    pub regions: String,
    pub enabled: bool,
    pub resources: i64,
    pub discovered_from: Option<String>,
}

impl AccountRowView {
    #[must_use]
    pub fn new(account: &accounts::Model, resources: i64) -> Self {
        Self {
            id: account.id,
            name: account.name.clone(),
            account_id: account.account_id.clone(),
            color: account.color.clone(),
            regions: account.region_list().join(", "),
            enabled: account.enabled,
            resources,
            discovered_from: account.discovered_from.clone().filter(|s| s != "manual"),
        }
    }
}

/// What the "add account" form shows: the values typed so far plus the outcome
/// of the last discovery.
#[derive(Debug, Serialize, Default)]
pub struct AddFormView {
    pub account_id: String,
    pub name: String,
    pub regions: String,
    pub source: String,
    pub error: Option<String>,
    pub discovered: bool,
    pub role_ok: bool,
    pub role_problem: Option<String>,
    pub notes: Vec<String>,
}

impl AddFormView {
    #[must_use]
    pub fn with_error(mut self, invalid: &Invalid) -> Self {
        self.error = Some(invalid.to_string());
        self
    }

    #[must_use]
    pub fn with_discovery(mut self, discovery: &Discovery) -> Self {
        self.discovered = true;
        self.notes.clone_from(&discovery.notes);
        match &discovery.role {
            RoleCheck::Verified => self.role_ok = true,
            RoleCheck::Failed(problem) => self.role_problem = Some(problem.clone()),
            RoleCheck::Skipped => {}
        }
        if let (Some(name), true) = (&discovery.name, self.name.trim().is_empty()) {
            self.name.clone_from(name);
            self.source = discovery
                .source
                .map_or_else(String::new, |s| s.as_str().to_string());
        }
        self
    }
}
