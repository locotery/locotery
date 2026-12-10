#![allow(non_upper_case_globals)]

use loco_rs::prelude::*;
use serde_json::json;

use crate::models::users;

static forgot: Dir<'_> = include_dir!("src/mailers/auth/forgot");

#[allow(clippy::module_name_repetitions)]
pub struct AuthMailer {}
impl Mailer for AuthMailer {}
impl AuthMailer {
    /// Sends the password reset link.
    ///
    /// # Errors
    ///
    /// When the user has no reset token or sending fails.
    pub async fn forgot_password(ctx: &AppContext, user: &users::Model) -> Result<()> {
        let token = user
            .reset_token
            .as_deref()
            .or_err("user has no reset token")?;
        Self::mail_template(
            ctx,
            &forgot,
            mailer::Args {
                to: user.email.clone(),
                locals: json!({
                  "name": user.name,
                  "reset_url": format!("{}/password/reset?token={token}", ctx.config.server.full_url()),
                  "expires_in_minutes": users::RESET_TOKEN_EXPIRATION_MIN,
                }),
                ..Default::default()
            },
        )
        .await?;
        Ok(())
    }
}
