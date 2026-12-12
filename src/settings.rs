use std::collections::BTreeMap;

use loco_rs::{Error, Result, app::AppContext, config::Config};
use serde::Deserialize;

use crate::models::users::Role;

pub const ALL_STACKS: &str = "all";

/// The typed `settings:` block of `config/<env>.yaml`, validated at boot and
/// kept in the shared store.
#[derive(Debug, Clone, Deserialize)]
pub struct Settings {
    #[serde(default)]
    pub entra: Option<EntraConfig>,
    #[serde(default)]
    pub aws: AwsConfig,
    #[serde(default)]
    pub security: SecurityConfig,
}

/// Where vulnerability data comes from and how often it is refreshed.
#[derive(Clone, Deserialize)]
pub struct SecurityConfig {
    /// When false, a scan fails at once instead of calling NVD and CISA.
    #[serde(default = "default_enabled")]
    pub enabled: bool,
    /// Optional NVD API key; raises the rate limit from 5 to 50 requests per
    /// 30 seconds.
    #[serde(default)]
    pub nvd_api_key: Option<String>,
    #[serde(default = "default_nvd_url")]
    pub nvd_url: String,
    #[serde(default = "default_kev_url")]
    pub kev_url: String,
    /// A component's CVE list is re-fetched when older than this.
    #[serde(default = "default_refresh_hours")]
    pub refresh_hours: i64,
}

fn default_nvd_url() -> String {
    "https://services.nvd.nist.gov/rest/json/cves/2.0".to_string()
}

fn default_kev_url() -> String {
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
        .to_string()
}

const fn default_refresh_hours() -> i64 {
    24
}

impl Default for SecurityConfig {
    fn default() -> Self {
        Self {
            enabled: default_enabled(),
            nvd_api_key: None,
            nvd_url: default_nvd_url(),
            kev_url: default_kev_url(),
            refresh_hours: default_refresh_hours(),
        }
    }
}

impl std::fmt::Debug for SecurityConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecurityConfig")
            .field("enabled", &self.enabled)
            .field(
                "nvd_api_key",
                &self.nvd_api_key.as_ref().map(|_| "<redacted>"),
            )
            .field("nvd_url", &self.nvd_url)
            .field("kev_url", &self.kev_url)
            .field("refresh_hours", &self.refresh_hours)
            .finish()
    }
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
    /// Regions offered when an admin adds an account.
    #[serde(default = "default_regions")]
    pub default_regions: Vec<String>,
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

fn default_regions() -> Vec<String> {
    vec!["eu-central-1".to_string()]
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
            default_regions: default_regions(),
            sts_region: default_sts_region(),
            max_concurrency: default_max_concurrency(),
            required_tags: Vec::new(),
        }
    }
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
        if self.aws.max_concurrency == 0 {
            return Err(Error::string(
                "settings.aws.max_concurrency must be at least 1",
            ));
        }
        if self.aws.role_name.trim().is_empty() {
            return Err(Error::string("settings.aws.role_name must not be empty"));
        }
        if self.security.refresh_hours < 1 {
            return Err(Error::string(
                "settings.security.refresh_hours must be at least 1",
            ));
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
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings() -> Settings {
        Settings {
            entra: None,
            aws: AwsConfig::default(),
            security: SecurityConfig::default(),
        }
    }

    #[test]
    fn an_empty_install_is_valid_and_aws_settings_are_checked() {
        assert!(settings().validate().is_ok());
        let mut bad = settings();
        bad.aws.max_concurrency = 0;
        assert!(bad.validate().is_err());
        let mut bad = settings();
        bad.aws.role_name = "  ".to_string();
        assert!(bad.validate().is_err());
        assert_eq!(
            settings().aws.default_regions,
            vec!["eu-central-1".to_string()]
        );
    }

    #[test]
    fn enabled_entra_requires_every_field_and_a_role_map() {
        let mut s = settings();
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
