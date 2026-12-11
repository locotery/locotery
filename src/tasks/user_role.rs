use loco_rs::{auth::session_store, prelude::*};

use crate::models::users::{self, Role};

pub struct UserRole;
#[async_trait]
impl Task for UserRole {
    fn task(&self) -> TaskInfo {
        TaskInfo {
            name: "user:role".to_string(),
            detail: "Change a user's role and/or access. SSO users get their role from Entra on next sign-in.\nUsage:\ncargo loco task user:role email:jane@example.com [role:viewer|admin] [active:true|false]".to_string(),
        }
    }

    async fn run(&self, ctx: &AppContext, vars: &task::Vars) -> Result<()> {
        let email = vars
            .cli_arg("email")
            .map_err(|_| Error::string("email is mandatory"))?;
        let role = vars
            .cli_arg("role")
            .ok()
            .map(str::parse::<Role>)
            .transpose()?;
        let active = match vars.cli_arg("active").ok().map(str::trim) {
            None => None,
            Some("true") => Some(true),
            Some("false") => Some(false),
            Some(other) => {
                return Err(Error::string(&format!(
                    "active must be true or false, got `{other}`"
                )));
            }
        };
        if role.is_none() && active.is_none() {
            return Err(Error::string(
                "give role:<viewer|admin> and/or active:<true|false>",
            ));
        }

        let mut user = users::Model::find_by_email(&ctx.db, email).await?;
        if let Some(role) = role {
            user = user.into_active_model().set_role(&ctx.db, role).await?;
        }
        if let Some(active) = active {
            user = user
                .into_active_model()
                .set_disabled(&ctx.db, !active)
                .await?;
            if !active {
                session_store::sign_out_everywhere(ctx, &user.pid.to_string()).await?;
            }
        }
        tracing::info!(user_pid = %user.pid, role = %user.role, active = user.is_active(), "user updated via task");
        println!(
            "{}: role={} active={}",
            user.email,
            user.role,
            user.is_active()
        );
        Ok(())
    }
}
