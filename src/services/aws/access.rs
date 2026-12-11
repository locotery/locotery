use std::collections::BTreeMap;

use aws_config::{
    BehaviorVersion, Region, SdkConfig, meta::region::RegionProviderChain, sts::AssumeRoleProvider,
};
use aws_credential_types::provider::SharedCredentialsProvider;

use crate::{models::accounts, settings::AwsConfig};

/// Credentials for one account.
///
/// This is the read-only role assumed from the runtime identity (the backplane
/// task role, or a local profile in development). The provider caches and refreshes the temporary credentials, and is shared
/// by every region of the account.
#[derive(Clone)]
pub struct AccountAccess {
    pub stack: String,
    pub account_id: String,
    pub regions: Vec<String>,
    credentials: SharedCredentialsProvider,
}

#[must_use]
pub fn role_arn(account_id: &str, role_name: &str) -> String {
    format!("arn:aws:iam::{account_id}:role/{role_name}")
}

/// The lazy assume-role provider for `account_id`; nothing is called until the
/// first request.
pub async fn assumed_credentials(
    base: &SdkConfig,
    aws: &AwsConfig,
    account_id: &str,
) -> SharedCredentialsProvider {
    let mut provider = AssumeRoleProvider::builder(role_arn(account_id, &aws.role_name))
        .session_name("locotery-inventory")
        .region(Region::new(aws.sts_region.clone()));
    if let Some(external_id) = aws.external_id.as_deref().filter(|e| !e.trim().is_empty()) {
        provider = provider.external_id(external_id.trim());
    }
    SharedCredentialsProvider::new(provider.configure(base).build().await)
}

impl AccountAccess {
    pub async fn assume(base: &SdkConfig, aws: &AwsConfig, account: &accounts::Model) -> Self {
        Self {
            stack: account.name.clone(),
            account_id: account.account_id.clone(),
            regions: account.region_list(),
            credentials: assumed_credentials(base, aws, &account.account_id).await,
        }
    }

    #[must_use]
    pub fn sdk_config(&self, base: &SdkConfig, region: &str) -> SdkConfig {
        base.to_builder()
            .region(Region::new(region.to_string()))
            .credentials_provider(self.credentials.clone())
            .build()
    }
}

/// The runtime identity's configuration: the default credential chain.
pub async fn base_config(fallback_region: &str) -> SdkConfig {
    let region =
        RegionProviderChain::default_provider().or_else(Region::new(fallback_region.to_string()));
    aws_config::defaults(BehaviorVersion::latest())
        .region(region)
        .load()
        .await
}

#[must_use]
pub fn by_stack(accesses: &[AccountAccess]) -> BTreeMap<&str, &AccountAccess> {
    accesses.iter().map(|a| (a.stack.as_str(), a)).collect()
}

#[cfg(test)]
mod tests {
    use super::role_arn;

    #[test]
    fn role_arn_targets_the_account() {
        assert_eq!(
            role_arn("123456789012", "InfraInventoryReadOnlyRole"),
            "arn:aws:iam::123456789012:role/InfraInventoryReadOnlyRole"
        );
    }
}
