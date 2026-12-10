use loco_rs::prelude::*;

use crate::models::users::{self, NewLocalUser, Role};

pub struct UserCreate;
#[async_trait]
impl Task for UserCreate {
    fn task(&self) -> TaskInfo {
        TaskInfo {
            name: "user:create".to_string(),
            detail: "Create a local (password) user.\nUsage:\ncargo loco task user:create email:jane@example.com name:\"Jane Doe\" password:\"...\" [username:jane] [role:viewer|admin]".to_string(),
        }
    }

    async fn run(&self, ctx: &AppContext, vars: &task::Vars) -> Result<()> {
        let required = |key: &str| {
            vars.cli_arg(key)
                .map(ToString::to_string)
                .map_err(|_| Error::string(&format!("{key} is mandatory")))
        };
        let role = match vars.cli_arg("role") {
            Ok(role) => role.parse::<Role>()?,
            Err(_) => Role::Viewer,
        };
        let params = NewLocalUser {
            email: required("email")?,
            username: vars.cli_arg("username").ok().map(ToString::to_string),
            name: required("name")?,
            password: required("password")?,
            role,
        };

        let user = users::Model::create_local(&ctx.db, &params).await?;
        tracing::info!(user_pid = %user.pid, role = %user.role, "user created via task");
        println!(
            "Created {} ({}) with role {} [pid {}]",
            user.email, user.name, user.role, user.pid
        );
        Ok(())
    }
}
