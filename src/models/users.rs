use std::{fmt, str::FromStr};

use async_trait::async_trait;
use chrono::{Duration, offset::Local};
use loco_rs::{auth::session, hash, prelude::*};
use sea_orm::{TryIntoModel, sea_query::IntoCondition};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub use super::_entities::users::{self, ActiveModel, Entity, Model};

pub const RESET_TOKEN_EXPIRATION_MIN: i64 = 30;
pub const MIN_PASSWORD_LENGTH: usize = 12;
const RESET_TOKEN_LENGTH: usize = 48;

// Verified against when no matching user exists, so a failed login costs the
// same Argon2 work whether or not the account is real.
const TIMING_EQUALIZER_HASH: &str = "$argon2id$v=19$m=19456,t=2,p=1$ETQBx4rTgNAZhSaeYZKOZg$eYTdH26CRT6nUJtacLDEboP0li6xUwUF/q5nSlQ8uuc";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Viewer,
    Admin,
}

impl Role {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Viewer => "viewer",
            Self::Admin => "admin",
        }
    }
}

impl fmt::Display for Role {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Role {
    type Err = ModelError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "viewer" => Ok(Self::Viewer),
            "admin" => Ok(Self::Admin),
            other => Err(ModelError::msg(&format!("unknown role `{other}`"))),
        }
    }
}

#[derive(Debug, Clone)]
pub struct NewLocalUser {
    pub email: String,
    pub username: Option<String>,
    pub name: String,
    pub password: String,
    pub role: Role,
}

/// Why a verified Entra identity may still not sign in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntraLinkRejection {
    Disabled,
    EmailLinkedToOtherAccount,
}

/// A user as Entra ID vouched for them in a verified ID token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntraIdentity {
    pub oid: String,
    pub tid: String,
    pub email: String,
    pub name: String,
    pub role: Role,
}

/// # Errors
///
/// A message fit to show the user when a field is invalid or the password
/// is too short or does not match its confirmation.
pub fn validate_new_local_user(params: &NewLocalUser, confirmation: &str) -> Result<(), String> {
    check_new_password(&params.password, confirmation)?;
    let validator = Validator {
        name: params.name.clone(),
        email: normalize_email(&params.email),
        username: params.username.as_deref().and_then(normalize_username),
    };
    validator::Validate::validate(&validator).map_err(|errors| {
        errors
            .field_errors()
            .values()
            .flat_map(|field| field.iter())
            .find_map(|error| error.message.as_ref().map(ToString::to_string))
            .unwrap_or_else(|| "Check the form and try again.".to_string())
    })
}

/// # Errors
///
/// A message fit to show the user when the password is too short or the
/// confirmation does not match.
pub fn check_new_password(password: &str, confirmation: &str) -> Result<(), String> {
    if password.chars().count() < MIN_PASSWORD_LENGTH {
        return Err(format!(
            "Password must be at least {MIN_PASSWORD_LENGTH} characters."
        ));
    }
    if password != confirmation {
        return Err("Passwords do not match.".to_string());
    }
    Ok(())
}

#[must_use]
pub fn normalize_email(email: &str) -> String {
    email.trim().to_lowercase()
}

fn normalize_username(username: &str) -> Option<String> {
    let trimmed = username.trim().to_lowercase();
    (!trimmed.is_empty()).then_some(trimmed)
}

#[derive(Debug, Validate, Deserialize)]
pub struct Validator {
    #[validate(length(min = 1, message = "Name must not be empty."))]
    pub name: String,
    #[validate(email(message = "invalid email"))]
    pub email: String,
    #[validate(length(min = 2, max = 64, message = "Username must be 2-64 characters."))]
    pub username: Option<String>,
}

impl Validatable for ActiveModel {
    fn validator(&self) -> Box<dyn Validate> {
        Box::new(Validator {
            name: self.name.try_as_ref().cloned().unwrap_or_default(),
            email: self.email.try_as_ref().cloned().unwrap_or_default(),
            username: self.username.try_as_ref().cloned().flatten(),
        })
    }
}

#[async_trait::async_trait]
impl ActiveModelBehavior for super::_entities::users::ActiveModel {
    async fn before_save<C>(mut self, _db: &C, insert: bool) -> Result<Self, DbErr>
    where
        C: ConnectionTrait,
    {
        if let ActiveValue::Set(email) = &self.email {
            self.email = ActiveValue::Set(normalize_email(email));
        }
        if let ActiveValue::Set(Some(username)) = &self.username {
            self.username = ActiveValue::Set(normalize_username(username));
        }
        self.validate()?;
        if insert {
            self.pid = ActiveValue::Set(Uuid::new_v4());
        }
        Ok(self)
    }
}

#[async_trait]
impl SessionUser for Model {
    async fn find_by_session_id(ctx: &AppContext, id: &str) -> Result<Option<Self>> {
        match Self::find_by_pid(&ctx.db, id).await {
            Ok(user) if user.is_active() => Ok(Some(user)),
            Ok(_) | Err(ModelError::EntityNotFound) => Ok(None),
            Err(err) => Err(err.into()),
        }
    }

    async fn on_signed_out(ctx: &AppContext, parts: &axum::http::request::Parts) -> Response {
        if parts.headers.contains_key("hx-request") {
            let sign_in = ctx
                .config
                .auth
                .as_ref()
                .and_then(|auth| auth.session.as_ref())
                .and_then(|s| s.sign_in_path.clone())
                .unwrap_or_else(|| "/login".to_string());
            return (
                axum::http::StatusCode::UNAUTHORIZED,
                [("HX-Redirect", sign_in)],
            )
                .into_response();
        }
        session::signed_out(parts, ctx)
    }
}

impl Model {
    async fn find_one<C: ConnectionTrait>(
        db: &C,
        condition: impl IntoCondition,
    ) -> ModelResult<Option<Self>> {
        Ok(users::Entity::find().filter(condition).one(db).await?)
    }

    /// # Errors
    ///
    /// `EntityNotFound` when no user has this email, or a DB error.
    pub async fn find_by_email(db: &DatabaseConnection, email: &str) -> ModelResult<Self> {
        Self::find_one(db, users::Column::Email.eq(normalize_email(email)))
            .await?
            .ok_or(ModelError::EntityNotFound)
    }

    /// Finds a user by email when `login` contains `@`, otherwise by username.
    ///
    /// # Errors
    ///
    /// `EntityNotFound` when nothing matches, or a DB error.
    pub async fn find_by_login(db: &DatabaseConnection, login: &str) -> ModelResult<Self> {
        let condition = if login.contains('@') {
            users::Column::Email.eq(normalize_email(login))
        } else {
            users::Column::Username.eq(normalize_username(login).unwrap_or_default())
        };
        Self::find_one(db, condition)
            .await?
            .ok_or(ModelError::EntityNotFound)
    }

    /// # Errors
    ///
    /// `EntityNotFound` for a malformed or unknown pid, or a DB error.
    pub async fn find_by_pid(db: &DatabaseConnection, pid: &str) -> ModelResult<Self> {
        let pid = Uuid::parse_str(pid).map_err(|_| ModelError::EntityNotFound)?;
        Self::find_one(db, users::Column::Pid.eq(pid))
            .await?
            .ok_or(ModelError::EntityNotFound)
    }

    /// Finds the user holding an unexpired reset token.
    ///
    /// # Errors
    ///
    /// `EntityNotFound` when the token is unknown or expired, or a DB error.
    pub async fn find_by_reset_token(db: &DatabaseConnection, token: &str) -> ModelResult<Self> {
        let user = Self::find_one(db, users::Column::ResetToken.eq(token))
            .await?
            .ok_or(ModelError::EntityNotFound)?;
        let fresh = user.reset_sent_at.is_some_and(|sent_at| {
            sent_at + Duration::minutes(RESET_TOKEN_EXPIRATION_MIN) >= Local::now()
        });
        if fresh && user.is_active() {
            Ok(user)
        } else {
            Err(ModelError::EntityNotFound)
        }
    }

    /// All users, newest first.
    ///
    /// # Errors
    ///
    /// On a DB error.
    pub async fn list_all(db: &DatabaseConnection) -> ModelResult<Vec<Self>> {
        Ok(users::Entity::find()
            .order_by_asc(users::Column::Email)
            .all(db)
            .await?)
    }

    /// Checks a local password login. Returns `None` for an unknown login, a
    /// wrong password, an SSO-only account or a disabled account, without
    /// saying which.
    ///
    /// # Errors
    ///
    /// On a DB error.
    pub async fn authenticate(
        db: &DatabaseConnection,
        login: &str,
        password: &str,
    ) -> ModelResult<Option<Self>> {
        let user = match Self::find_by_login(db, login).await {
            Ok(user) => Some(user),
            Err(ModelError::EntityNotFound) => None,
            Err(err) => return Err(err),
        };
        let stored_hash = user
            .as_ref()
            .and_then(|u| u.password_hash.as_deref())
            .unwrap_or(TIMING_EQUALIZER_HASH);
        let password_ok = hash::verify_password(password, stored_hash);
        Ok(user.filter(|u| password_ok && u.password_hash.is_some() && u.is_active()))
    }

    /// Creates a local (password) user.
    ///
    /// # Errors
    ///
    /// `EntityAlreadyExists` when the email or username is taken, a validation
    /// error, or a DB error.
    pub async fn create_local(db: &DatabaseConnection, params: &NewLocalUser) -> ModelResult<Self> {
        check_new_password(&params.password, &params.password).map_err(|e| ModelError::msg(&e))?;
        let email = normalize_email(&params.email);
        let username = params.username.as_deref().and_then(normalize_username);
        let txn = db.begin().await?;

        let mut taken = Condition::any().add(users::Column::Email.eq(&email));
        if let Some(username) = &username {
            taken = taken.add(users::Column::Username.eq(username));
        }
        if Self::find_one(&txn, taken).await?.is_some() {
            return Err(ModelError::EntityAlreadyExists {});
        }

        let password_hash =
            hash::hash_password(&params.password).map_err(|e| ModelError::Any(e.into()))?;
        let user = users::ActiveModel {
            email: ActiveValue::Set(email),
            username: ActiveValue::Set(username),
            name: ActiveValue::Set(params.name.trim().to_string()),
            password_hash: ActiveValue::Set(Some(password_hash)),
            role: ActiveValue::Set(params.role.to_string()),
            ..Default::default()
        }
        .insert(&txn)
        .await?;

        txn.commit().await?;
        Ok(user)
    }

    /// Finds or creates the user for a verified Entra identity and records the
    /// sign-in. Entra is the source of truth for the role, name and email of
    /// a linked account, so they are refreshed on every sign-in.
    ///
    /// Lookup order: `entra_oid`, then an unlinked local account with the
    /// same email (which gets linked), then a new SSO-only account.
    ///
    /// The inner `Err` is a refusal (disabled account, or the email belongs
    /// to a different Entra user); nothing is written in that case.
    ///
    /// # Errors
    ///
    /// On a DB error.
    pub async fn sign_in_with_entra(
        db: &DatabaseConnection,
        identity: &EntraIdentity,
    ) -> ModelResult<Result<Self, EntraLinkRejection>> {
        let email = normalize_email(&identity.email);
        let txn = db.begin().await?;

        let existing = match Self::find_one(&txn, users::Column::EntraOid.eq(&identity.oid)).await?
        {
            Some(user) => Some(user),
            None => match Self::find_one(&txn, users::Column::Email.eq(&email)).await? {
                Some(user) if user.entra_oid.is_some() => {
                    return Ok(Err(EntraLinkRejection::EmailLinkedToOtherAccount));
                }
                other => other,
            },
        };

        let mut active = match existing {
            Some(user) if !user.is_active() => return Ok(Err(EntraLinkRejection::Disabled)),
            Some(user) => user.into_active_model(),
            None => <ActiveModel as Default>::default(),
        };
        active.entra_oid = ActiveValue::Set(Some(identity.oid.clone()));
        active.entra_tid = ActiveValue::Set(Some(identity.tid.clone()));
        active.email = ActiveValue::Set(email);
        active.name = ActiveValue::Set(identity.name.clone());
        active.role = ActiveValue::Set(identity.role.to_string());
        active.last_sign_in_at = ActiveValue::Set(Some(Local::now().into()));

        let saved: users::ActiveModel = active.save(&txn).await?;
        let user = saved.try_into_model()?;
        txn.commit().await?;
        Ok(Ok(user))
    }

    #[must_use]
    pub fn role(&self) -> Role {
        self.role.parse().unwrap_or(Role::Viewer)
    }

    #[must_use]
    pub fn is_admin(&self) -> bool {
        self.role() == Role::Admin
    }

    #[must_use]
    pub const fn is_active(&self) -> bool {
        self.disabled_at.is_none()
    }

    #[must_use]
    pub const fn has_local_password(&self) -> bool {
        self.password_hash.is_some()
    }

    #[must_use]
    pub const fn is_sso_linked(&self) -> bool {
        self.entra_oid.is_some()
    }
}

impl ActiveModel {
    /// # Errors
    ///
    /// On a DB error.
    pub async fn record_sign_in(mut self, db: &DatabaseConnection) -> ModelResult<Model> {
        self.last_sign_in_at = ActiveValue::Set(Some(Local::now().into()));
        Ok(self.update(db).await?)
    }

    /// Issues a fresh password reset token.
    ///
    /// # Errors
    ///
    /// On a DB error.
    pub async fn set_forgot_password_sent(mut self, db: &DatabaseConnection) -> ModelResult<Model> {
        self.reset_sent_at = ActiveValue::Set(Some(Local::now().into()));
        self.reset_token = ActiveValue::Set(Some(hash::random_string(RESET_TOKEN_LENGTH)));
        Ok(self.update(db).await?)
    }

    /// Sets a new password and burns the reset token.
    ///
    /// # Errors
    ///
    /// When hashing fails, or on a DB error.
    pub async fn reset_password(
        mut self,
        db: &DatabaseConnection,
        password: &str,
    ) -> ModelResult<Model> {
        self.password_hash = ActiveValue::Set(Some(
            hash::hash_password(password).map_err(|e| ModelError::Any(e.into()))?,
        ));
        self.reset_token = ActiveValue::Set(None);
        self.reset_sent_at = ActiveValue::Set(None);
        Ok(self.update(db).await?)
    }

    /// # Errors
    ///
    /// On a DB error.
    pub async fn set_role(mut self, db: &DatabaseConnection, role: Role) -> ModelResult<Model> {
        self.role = ActiveValue::Set(role.to_string());
        Ok(self.update(db).await?)
    }

    /// # Errors
    ///
    /// On a DB error.
    pub async fn set_disabled(
        mut self,
        db: &DatabaseConnection,
        disabled: bool,
    ) -> ModelResult<Model> {
        self.disabled_at = ActiveValue::Set(disabled.then(|| Local::now().into()));
        Ok(self.update(db).await?)
    }
}
