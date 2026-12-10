//! Microsoft Entra ID sign-in: OIDC authorization code flow with PKCE against
//! a single tenant.
//!
//! Loco's built-in OAuth reads the profile from the userinfo endpoint, which
//! for Entra carries neither `oid`, `tid` nor App Roles; those are only in the
//! ID token. So the token exchange and ID token verification (signature,
//! issuer, audience, expiry, nonce) are done here with `openidconnect`, and
//! the session itself is still Loco's.

use std::{
    collections::BTreeMap,
    fmt,
    time::{Duration, Instant},
};

use openidconnect::{
    core::{
        CoreAuthenticationFlow, CoreClient, CoreGenderClaim, CoreJweContentEncryptionAlgorithm,
        CoreJwsSigningAlgorithm, CoreProviderMetadata,
    },
    reqwest, AdditionalClaims, AuthorizationCode, ClaimsVerificationError, ClientId, ClientSecret,
    CsrfToken, EndpointMaybeSet, EndpointNotSet, EndpointSet, IdToken, IdTokenClaims, IssuerUrl,
    Nonce, PkceCodeChallenge, PkceCodeVerifier, RedirectUrl, Scope, TokenResponse,
};
use serde::{Deserialize, Serialize};
use tokio::sync::RwLock;

use crate::{
    models::users::{EntraIdentity, Role},
    settings::EntraConfig,
};

pub const PENDING_SIGN_IN_KEY: &str = "entra_pending_sign_in";
const METADATA_TTL: Duration = Duration::from_hours(1);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EntraClaims {
    pub oid: String,
    pub tid: String,
    #[serde(default)]
    pub roles: Vec<String>,
}

impl AdditionalClaims for EntraClaims {}

type EntraIdToken = IdToken<
    EntraClaims,
    CoreGenderClaim,
    CoreJweContentEncryptionAlgorithm,
    CoreJwsSigningAlgorithm,
>;
type EntraIdTokenClaims = IdTokenClaims<EntraClaims, CoreGenderClaim>;
type DiscoveredClient = CoreClient<
    EndpointSet,
    EndpointNotSet,
    EndpointNotSet,
    EndpointNotSet,
    EndpointMaybeSet,
    EndpointMaybeSet,
>;

/// What the start of the flow leaves in the (server-side) session for the
/// callback.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingSignIn {
    state: String,
    nonce: String,
    pkce_verifier: String,
    pub return_to: Option<String>,
}

impl PendingSignIn {
    #[must_use]
    pub fn state_matches(&self, candidate: &str) -> bool {
        let (a, b) = (self.state.as_bytes(), candidate.as_bytes());
        a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
    }
}

#[derive(Debug)]
pub enum EntraError {
    Discovery(String),
    TokenExchange(String),
    MissingIdToken,
    InvalidIdToken(String),
    WrongTenant,
    NoMappedRole,
    MissingEmail,
}

impl EntraError {
    /// A message safe to show the person signing in.
    #[must_use]
    pub const fn user_message(&self) -> &'static str {
        match self {
            Self::Discovery(_) | Self::TokenExchange(_) => {
                "Microsoft sign-in is unavailable right now. Try again shortly."
            }
            Self::MissingIdToken | Self::InvalidIdToken(_) => {
                "Microsoft returned a sign-in we could not verify. Try again."
            }
            Self::WrongTenant => "That Microsoft account is not part of this organisation.",
            Self::NoMappedRole => {
                "Your account has not been assigned a Locotery role. Ask a platform admin for access."
            }
            Self::MissingEmail => "Your Microsoft account has no email address to sign in with.",
        }
    }

    #[must_use]
    pub const fn is_upstream_failure(&self) -> bool {
        matches!(self, Self::Discovery(_) | Self::TokenExchange(_))
    }
}

impl fmt::Display for EntraError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Discovery(e) => write!(f, "OIDC discovery failed: {e}"),
            Self::TokenExchange(e) => write!(f, "token exchange failed: {e}"),
            Self::MissingIdToken => f.write_str("token response had no id_token"),
            Self::InvalidIdToken(e) => write!(f, "id_token rejected: {e}"),
            Self::WrongTenant => f.write_str("id_token tid is not the configured tenant"),
            Self::NoMappedRole => f.write_str("no App Role maps to a Locotery role"),
            Self::MissingEmail => f.write_str("id_token has neither email nor preferred_username"),
        }
    }
}

impl std::error::Error for EntraError {}

/// Highest-privilege Locotery role among the user's Entra App Roles.
#[must_use]
pub fn resolve_role(role_map: &BTreeMap<String, Role>, app_roles: &[String]) -> Option<Role> {
    app_roles
        .iter()
        .filter_map(|app_role| role_map.get(app_role).copied())
        .max()
}

/// Turns verified ID token claims into an identity, enforcing the tenant and
/// role rules.
///
/// # Errors
///
/// `WrongTenant`, `NoMappedRole` or `MissingEmail`.
pub fn identity_from_claims(
    config: &EntraConfig,
    tid: &str,
    oid: &str,
    app_roles: &[String],
    email: Option<&str>,
    display_name: Option<&str>,
) -> Result<EntraIdentity, EntraError> {
    if !tid.eq_ignore_ascii_case(config.tenant_id.trim()) {
        return Err(EntraError::WrongTenant);
    }
    let role = resolve_role(&config.role_map, app_roles).ok_or(EntraError::NoMappedRole)?;
    let email = email
        .map(str::trim)
        .filter(|e| e.contains('@'))
        .ok_or(EntraError::MissingEmail)?
        .to_lowercase();
    let name = display_name
        .map(str::trim)
        .filter(|n| !n.is_empty())
        .map_or_else(|| email.clone(), ToString::to_string);
    Ok(EntraIdentity {
        oid: oid.to_string(),
        tid: tid.to_string(),
        email,
        name,
        role,
    })
}

pub struct EntraClient {
    config: EntraConfig,
    http: reqwest::Client,
    metadata: RwLock<Option<(Instant, CoreProviderMetadata)>>,
}

impl EntraClient {
    /// # Errors
    ///
    /// When the HTTP client cannot be built.
    pub fn new(config: EntraConfig) -> Result<Self, EntraError> {
        let http = reqwest::ClientBuilder::new()
            // OIDC endpoints must not redirect; following one is an SSRF vector.
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(10))
            .build()
            .map_err(|e| EntraError::Discovery(e.to_string()))?;
        Ok(Self {
            config,
            http,
            metadata: RwLock::new(None),
        })
    }

    fn issuer(&self) -> String {
        format!(
            "https://login.microsoftonline.com/{}/v2.0",
            self.config.tenant_id.trim()
        )
    }

    async fn metadata(&self, force_refresh: bool) -> Result<CoreProviderMetadata, EntraError> {
        if !force_refresh {
            if let Some((fetched_at, metadata)) = self.metadata.read().await.as_ref() {
                if fetched_at.elapsed() < METADATA_TTL {
                    return Ok(metadata.clone());
                }
            }
        }
        let issuer =
            IssuerUrl::new(self.issuer()).map_err(|e| EntraError::Discovery(e.to_string()))?;
        let metadata = CoreProviderMetadata::discover_async(issuer, &self.http)
            .await
            .map_err(|e| EntraError::Discovery(e.to_string()))?;
        *self.metadata.write().await = Some((Instant::now(), metadata.clone()));
        Ok(metadata)
    }

    fn client(&self, metadata: CoreProviderMetadata) -> Result<DiscoveredClient, EntraError> {
        let redirect = RedirectUrl::new(self.config.redirect_url.clone())
            .map_err(|e| EntraError::Discovery(e.to_string()))?;
        Ok(CoreClient::from_provider_metadata(
            metadata,
            ClientId::new(self.config.client_id.clone()),
            Some(ClientSecret::new(self.config.client_secret.clone())),
        )
        .set_redirect_uri(redirect))
    }

    /// The Microsoft authorize URL to send the browser to, and the state the
    /// callback needs.
    ///
    /// # Errors
    ///
    /// When discovery fails.
    pub async fn begin(
        &self,
        return_to: Option<String>,
    ) -> Result<(String, PendingSignIn), EntraError> {
        let client = self.client(self.metadata(false).await?)?;
        let (pkce_challenge, pkce_verifier) = PkceCodeChallenge::new_random_sha256();
        let (url, state, nonce) = client
            .authorize_url(
                CoreAuthenticationFlow::AuthorizationCode,
                CsrfToken::new_random,
                Nonce::new_random,
            )
            .add_scope(Scope::new("email".to_string()))
            .add_scope(Scope::new("profile".to_string()))
            .set_pkce_challenge(pkce_challenge)
            .url();
        Ok((
            url.to_string(),
            PendingSignIn {
                state: state.secret().clone(),
                nonce: nonce.secret().clone(),
                pkce_verifier: pkce_verifier.secret().clone(),
                return_to,
            },
        ))
    }

    /// Exchanges the callback `code` and verifies the ID token.
    ///
    /// # Errors
    ///
    /// Any [`EntraError`].
    pub async fn complete(
        &self,
        pending: &PendingSignIn,
        code: &str,
    ) -> Result<EntraIdentity, EntraError> {
        let client = self.client(self.metadata(false).await?)?;
        let token_response = client
            .exchange_code(AuthorizationCode::new(code.to_string()))
            .map_err(|e| EntraError::TokenExchange(e.to_string()))?
            .set_pkce_verifier(PkceCodeVerifier::new(pending.pkce_verifier.clone()))
            .request_async(&self.http)
            .await
            .map_err(|e| EntraError::TokenExchange(e.to_string()))?;
        let raw_id_token = token_response
            .id_token()
            .ok_or(EntraError::MissingIdToken)?
            .to_string();
        let id_token: EntraIdToken = raw_id_token
            .parse()
            .map_err(|e: serde_json::Error| EntraError::InvalidIdToken(e.to_string()))?;
        let nonce = Nonce::new(pending.nonce.clone());

        let claims = match Self::verify(&client, &id_token, &nonce) {
            Err(ClaimsVerificationError::SignatureVerification(_)) => {
                // Entra rotates signing keys; refetch the JWKS once before giving up.
                let refreshed = self.client(self.metadata(true).await?)?;
                Self::verify(&refreshed, &id_token, &nonce)
            }
            other => other,
        }
        .map_err(|e| EntraError::InvalidIdToken(e.to_string()))?;

        let extra = claims.additional_claims();
        let email = claims
            .email()
            .map(|e| e.as_str())
            .or_else(|| claims.preferred_username().map(|u| u.as_str()));
        let name = claims.name().and_then(|n| n.get(None)).map(|n| n.as_str());
        identity_from_claims(
            &self.config,
            &extra.tid,
            &extra.oid,
            &extra.roles,
            email,
            name,
        )
    }

    fn verify(
        client: &DiscoveredClient,
        id_token: &EntraIdToken,
        nonce: &Nonce,
    ) -> Result<EntraIdTokenClaims, ClaimsVerificationError> {
        id_token.claims(&client.id_token_verifier(), nonce).cloned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> EntraConfig {
        EntraConfig {
            enabled: true,
            tenant_id: "11111111-2222-3333-4444-555555555555".to_string(),
            client_id: "client".to_string(),
            client_secret: "secret".to_string(),
            redirect_url: "http://localhost:5150/auth/entra/callback".to_string(),
            role_map: BTreeMap::from([
                ("Locotery.Admin".to_string(), Role::Admin),
                ("Locotery.Viewer".to_string(), Role::Viewer),
            ]),
        }
    }

    fn roles(values: &[&str]) -> Vec<String> {
        values.iter().map(ToString::to_string).collect()
    }

    #[test]
    fn highest_mapped_role_wins_and_unmapped_roles_are_ignored() {
        let map = config().role_map;
        assert_eq!(
            resolve_role(&map, &roles(&["Locotery.Viewer", "Locotery.Admin"])),
            Some(Role::Admin)
        );
        assert_eq!(
            resolve_role(&map, &roles(&["Other.Role", "Locotery.Viewer"])),
            Some(Role::Viewer)
        );
        assert_eq!(resolve_role(&map, &roles(&["Other.Role"])), None);
        assert_eq!(resolve_role(&map, &[]), None);
    }

    #[test]
    fn identity_requires_tenant_role_and_email() {
        let c = config();
        let tid = c.tenant_id.to_uppercase();
        let admin = roles(&["Locotery.Admin"]);

        let identity =
            identity_from_claims(&c, &tid, "oid-1", &admin, Some(" Jane@Example.COM "), None)
                .expect("valid identity");
        assert_eq!(identity.email, "jane@example.com");
        assert_eq!(identity.name, "jane@example.com");
        assert_eq!(identity.role, Role::Admin);

        assert!(matches!(
            identity_from_claims(&c, "other-tenant", "oid-1", &admin, Some("a@b.c"), None),
            Err(EntraError::WrongTenant)
        ));
        assert!(matches!(
            identity_from_claims(&c, &tid, "oid-1", &[], Some("a@b.c"), None),
            Err(EntraError::NoMappedRole)
        ));
        assert!(matches!(
            identity_from_claims(&c, &tid, "oid-1", &admin, Some("not-an-email"), None),
            Err(EntraError::MissingEmail)
        ));
    }

    #[test]
    fn state_comparison_is_exact() {
        let pending = PendingSignIn {
            state: "abc".to_string(),
            nonce: String::new(),
            pkce_verifier: String::new(),
            return_to: None,
        };
        assert!(pending.state_matches("abc"));
        assert!(!pending.state_matches("abd"));
        assert!(!pending.state_matches("ab"));
    }
}
