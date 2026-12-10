use std::collections::{BTreeMap, BTreeSet};

use loco_rs::{app::AppContext, config::Config, Error, Result};
use serde::{Deserialize, Serialize};

use crate::models::users::Role;

pub const ALL_STACKS: &str = "all";

/// The typed `settings:` block of `config/<env>.yaml`, validated at boot and
/// kept in the shared store.
#[derive(Debug, Clone, Deserialize)]
pub struct Settings {
    pub stacks: Vec<StackConfig>,
    #[serde(default)]
    pub entra: Option<EntraConfig>,
    #[serde(default)]
    pub aws: AwsConfig,
}

/// How Locotery reaches each account: it runs in `backplane` with an IAM task
/// role and assumes this read-only role in every account, including its own.
#[derive(Debug, Clone, Deserialize)]
pub struct AwsConfig {
    /// When false, a sync fails at once instead of calling AWS. Tests and
    /// credential-less local development use this.
    #[serde(default = "default_enabled")]
    pub enabled: bool,
    #[serde(default = "default_role_name")]
    pub role_name: String,
    #[serde(default)]
    pub external_id: Option<String>,
    #[serde(default = "default_sts_region")]
    pub sts_region: String,
    #[serde(default = "default_max_concurrency")]
    pub max_concurrency: usize,
    /// Tag keys every inventoried resource should carry.
    #[serde(default)]
    pub required_tags: Vec<String>,
}

const fn default_enabled() -> bool {
    true
}

fn default_role_name() -> String {
    "InfraInventoryReadOnlyRole".to_string()
}

fn default_sts_region() -> String {
    "eu-central-1".to_string()
}

const fn default_max_concurrency() -> usize {
    8
}

impl Default for AwsConfig {
    fn default() -> Self {
        Self {
            enabled: default_enabled(),
            role_name: default_role_name(),
            external_id: None,
            sts_region: default_sts_region(),
            max_concurrency: default_max_concurrency(),
            required_tags: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StackConfig {
    pub name: String,
    pub account_id: String,
    pub color: String,
    #[serde(default)]
    pub regions: Vec<String>,
}

#[derive(Clone, Deserialize)]
pub struct EntraConfig {
    #[serde(default)]
    pub enabled: bool,
    pub tenant_id: String,
    pub client_id: String,
    pub client_secret: String,
    pub redirect_url: String,
    /// Entra App Role `value` -> Locotery role. Unmapped roles are ignored.
    pub role_map: BTreeMap<String, Role>,
}

impl std::fmt::Debug for EntraConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EntraConfig")
            .field("enabled", &self.enabled)
            .field("tenant_id", &self.tenant_id)
            .field("client_id", &self.client_id)
            .field("client_secret", &"<redacted>")
            .field("redirect_url", &self.redirect_url)
            .field("role_map", &self.role_map)
            .finish()
    }
}

impl Settings {
    /// Reads and validates the `settings:` block.
    ///
    /// # Errors
    ///
    /// When the block is missing, malformed or fails validation.
    pub fn from_config(config: &Config) -> Result<Self> {
        let settings: Self = config.settings()?;
        settings.validate()?;
        Ok(settings)
    }

    /// The settings stored at boot.
    ///
    /// # Errors
    ///
    /// When called before `Hooks::after_context` stored them.
    pub fn from_context(ctx: &AppContext) -> Result<Self> {
        ctx.shared_store
            .get::<Self>()
            .ok_or_else(|| Error::string("settings are not loaded"))
    }

    fn validate(&self) -> Result<()> {
        if self.stacks.is_empty() {
            return Err(Error::string(
                "settings.stacks must list at least one stack",
            ));
        }
        let mut seen = BTreeSet::new();
        for stack in &self.stacks {
            let valid_name = !stack.name.is_empty()
                && stack
                    .name
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-');
            if !valid_name || stack.name == ALL_STACKS {
                return Err(Error::string(&format!(
                    "settings.stacks: invalid stack name `{}` (lowercase letters, digits, `-`; not `{ALL_STACKS}`)",
                    stack.name
                )));
            }
            if !seen.insert(stack.name.as_str()) {
                return Err(Error::string(&format!(
                    "settings.stacks: duplicate stack `{}`",
                    stack.name
                )));
            }
        }
        if self.aws.max_concurrency == 0 {
            return Err(Error::string(
                "settings.aws.max_concurrency must be at least 1",
            ));
        }
        if self.aws.role_name.trim().is_empty() {
            return Err(Error::string("settings.aws.role_name must not be empty"));
        }
        for stack in &self.stacks {
            if stack.account_id.len() != 12 || !stack.account_id.chars().all(|c| c.is_ascii_digit())
            {
                return Err(Error::string(&format!(
                    "settings.stacks: `{}` account_id must be 12 digits",
                    stack.name
                )));
            }
        }
        if let Some(entra) = self.enabled_entra() {
            let blank = [
                ("tenant_id", &entra.tenant_id),
                ("client_id", &entra.client_id),
                ("client_secret", &entra.client_secret),
                ("redirect_url", &entra.redirect_url),
            ]
            .into_iter()
            .find(|(_, value)| value.trim().is_empty());
            if let Some((field, _)) = blank {
                return Err(Error::string(&format!(
                    "settings.entra.{field} is required when Entra ID sign-in is enabled"
                )));
            }
            if entra.role_map.is_empty() {
                return Err(Error::string(
                    "settings.entra.role_map must map at least one App Role",
                ));
            }
        }
        Ok(())
    }

    #[must_use]
    pub fn enabled_entra(&self) -> Option<&EntraConfig> {
        self.entra.as_ref().filter(|e| e.enabled)
    }

    #[must_use]
    pub fn stack(&self, name: &str) -> Option<&StackConfig> {
        self.stacks.iter().find(|s| s.name == name)
    }

    #[must_use]
    pub fn stack_for_account(&self, account_id: &str) -> Option<&StackConfig> {
        self.stacks.iter().find(|s| s.account_id == account_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stack(name: &str) -> StackConfig {
        StackConfig {
            name: name.to_string(),
            account_id: "111111111111".to_string(),
            color: "#000".to_string(),
            regions: vec!["eu-central-1".to_string()],
        }
    }

    fn settings(stacks: Vec<StackConfig>) -> Settings {
        Settings {
            stacks,
            entra: None,
            aws: AwsConfig::default(),
        }
    }

    #[test]
    fn rejects_reserved_duplicate_and_malformed_stack_names() {
        assert!(settings(vec![stack("all")]).validate().is_err());
        assert!(settings(vec![stack("prod"), stack("prod")])
            .validate()
            .is_err());
        assert!(settings(vec![stack("Prod")]).validate().is_err());
        assert!(settings(vec![]).validate().is_err());
        assert!(settings(vec![stack("prod"), stack("stg")])
            .validate()
            .is_ok());
    }

    #[test]
    fn enabled_entra_requires_every_field_and_a_role_map() {
        let mut s = settings(vec![stack("prod")]);
        s.entra = Some(EntraConfig {
            enabled: true,
            tenant_id: "tid".to_string(),
            client_id: "cid".to_string(),
            client_secret: String::new(),
            redirect_url: "http://localhost/cb".to_string(),
            role_map: BTreeMap::from([("Locotery.Admin".to_string(), Role::Admin)]),
        });
        assert!(s.validate().is_err());

        if let Some(entra) = s.entra.as_mut() {
            entra.client_secret = "secret".to_string();
        }
        assert!(s.validate().is_ok());

        if let Some(entra) = s.entra.as_mut() {
            entra.role_map.clear();
        }
        assert!(s.validate().is_err());

        if let Some(entra) = s.entra.as_mut() {
            entra.enabled = false;
        }
        assert!(s.validate().is_ok());
    }
}
