//! Looks up a name for an AWS account ID, and checks Locotery can reach it.
//!
//! Two sources, both free and both optional:
//! 1. **Organizations** `DescribeAccount`, using Locotery's own identity. It
//!    gives the real account name, but only works where that identity may read
//!    the organization (the management or a delegated-admin account).
//! 2. **Account alias**, read from inside the account through the inventory
//!    role. That also proves the role exists and trusts Locotery.
//!
//! Nothing here is required: an admin can always type the name.

use std::time::Duration;

use aws_config::Region;
use aws_sdk_iam::error::ProvideErrorMetadata;

use super::access::{assumed_credentials, base_config};
use crate::{models::accounts::NameSource, settings::Settings};

const ORGANIZATIONS_REGION: &str = "us-east-1";
const CALL_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RoleCheck {
    /// Assumed the role and the caller really is in this account.
    Verified,
    Failed(String),
    Skipped,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Discovery {
    pub name: Option<String>,
    pub source: Option<NameSource>,
    pub role: RoleCheck,
    pub notes: Vec<String>,
}

/// Organizations wins over the alias: it is the name people see in the
/// console's account list, whereas an alias is only a sign-in nickname.
#[must_use]
pub fn choose_name(
    org_name: Option<String>,
    alias: Option<String>,
) -> (Option<String>, Option<NameSource>) {
    let usable = |v: Option<String>| v.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
    match (usable(org_name), usable(alias)) {
        (Some(name), _) => (Some(name), Some(NameSource::Organizations)),
        (None, Some(alias)) => (Some(alias), Some(NameSource::Alias)),
        (None, None) => (None, None),
    }
}

/// An AWS error code, or (for failures before a request is even sent, such as
/// missing credentials) the error chain, truncated.
fn short<E>(err: &E) -> String
where
    E: ProvideErrorMetadata + std::error::Error + 'static,
{
    err.code().map_or_else(
        || {
            aws_sdk_sts::error::DisplayErrorContext(err)
                .to_string()
                .chars()
                .take(300)
                .collect()
        },
        ToString::to_string,
    )
}

async fn organizations_name(
    base: &aws_config::SdkConfig,
    account_id: &str,
    notes: &mut Vec<String>,
) -> Option<String> {
    let config = base
        .to_builder()
        .region(Region::new(ORGANIZATIONS_REGION))
        .build();
    let client = aws_sdk_organizations::Client::new(&config);
    let call = client.describe_account().account_id(account_id).send();
    match tokio::time::timeout(CALL_TIMEOUT, call).await {
        Ok(Ok(out)) => out
            .account()
            .and_then(|a| a.name())
            .map(ToString::to_string),
        Ok(Err(err)) => {
            notes.push(format!(
                "Organizations lookup not available ({}).",
                short(&err)
            ));
            None
        }
        Err(_) => {
            notes.push("Organizations lookup timed out.".to_string());
            None
        }
    }
}

async fn role_alias(
    base: &aws_config::SdkConfig,
    settings: &Settings,
    account_id: &str,
    notes: &mut Vec<String>,
) -> (RoleCheck, Option<String>) {
    let credentials = assumed_credentials(base, &settings.aws, account_id).await;
    let config = base
        .to_builder()
        .region(Region::new(settings.aws.sts_region.clone()))
        .credentials_provider(credentials)
        .build();

    let identity = aws_sdk_sts::Client::new(&config)
        .get_caller_identity()
        .send();
    match tokio::time::timeout(CALL_TIMEOUT, identity).await {
        Ok(Ok(out)) if out.account() == Some(account_id) => {}
        Ok(Ok(_)) => {
            return (
                RoleCheck::Failed("The role resolved to a different account.".to_string()),
                None,
            );
        }
        Ok(Err(err)) => {
            return (
                RoleCheck::Failed(format!(
                    "Could not assume {} in this account ({}).",
                    settings.aws.role_name,
                    short(&err)
                )),
                None,
            );
        }
        Err(_) => {
            return (
                RoleCheck::Failed("Assuming the role timed out.".to_string()),
                None,
            );
        }
    }

    let aliases = aws_sdk_iam::Client::new(&config)
        .list_account_aliases()
        .send();
    let alias = match tokio::time::timeout(CALL_TIMEOUT, aliases).await {
        Ok(Ok(out)) => out.account_aliases().first().cloned(),
        Ok(Err(err)) => {
            notes.push(format!(
                "Could not read the account alias ({}); the role may lack iam:ListAccountAliases.",
                short(&err)
            ));
            None
        }
        Err(_) => None,
    };
    (RoleCheck::Verified, alias)
}

/// Best-effort lookup; never fails, it reports what it could and could not do.
pub async fn discover(settings: &Settings, account_id: &str) -> Discovery {
    let mut notes = Vec::new();
    if !settings.aws.enabled {
        return Discovery {
            name: None,
            source: None,
            role: RoleCheck::Skipped,
            notes: vec!["AWS access is disabled here; enter the name by hand.".to_string()],
        };
    }
    let base = base_config(&settings.aws.sts_region).await;
    let org_name = organizations_name(&base, account_id, &mut notes).await;
    let (role, alias) = role_alias(&base, settings, account_id, &mut notes).await;
    let (name, source) = choose_name(org_name, alias);
    Discovery {
        name,
        source,
        role,
        notes,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[allow(clippy::unnecessary_wraps)]
    fn some(s: &str) -> Option<String> {
        Some(s.to_string())
    }

    #[test]
    fn organizations_name_beats_the_alias() {
        assert_eq!(
            choose_name(some("Maprium Prod"), some("maprium-prod-alias")),
            (some("Maprium Prod"), Some(NameSource::Organizations))
        );
        assert_eq!(
            choose_name(None, some("maprium-prod-alias")),
            (some("maprium-prod-alias"), Some(NameSource::Alias))
        );
    }

    #[test]
    fn blank_names_are_ignored() {
        assert_eq!(
            choose_name(some("   "), some(" dev ")),
            (some("dev"), Some(NameSource::Alias))
        );
        assert_eq!(choose_name(some(""), None), (None, None));
        assert_eq!(choose_name(None, None), (None, None));
    }
}
