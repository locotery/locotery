use loco_rs::testing::prelude::*;
use locotery_lib::{
    app::App,
    models::users::{self, EntraIdentity, EntraLinkRejection, NewLocalUser, Role},
};
use sea_orm::{ActiveModelTrait, ActiveValue, IntoActiveModel};
use serial_test::serial;

const FIXTURE_PASSWORD: &str = "12341234";

fn identity(oid: &str, email: &str, role: Role) -> EntraIdentity {
    EntraIdentity {
        oid: oid.to_string(),
        tid: "tenant".to_string(),
        email: email.to_string(),
        name: "Entra Person".to_string(),
        role,
    }
}

#[tokio::test]
#[serial]
async fn rejects_invalid_email() {
    let boot = boot_test::<App>().await.unwrap();
    let res = users::ActiveModel {
        name: ActiveValue::set("x".to_string()),
        email: ActiveValue::set("invalid-email".to_string()),
        ..Default::default()
    }
    .insert(&boot.app_context.db)
    .await;
    assert!(res.is_err());
}

#[tokio::test]
#[serial]
async fn create_local_normalizes_and_rejects_duplicates_and_short_passwords() {
    let boot = boot_test::<App>().await.unwrap();
    let db = &boot.app_context.db;
    let params = NewLocalUser {
        email: "  Jane@Example.COM ".to_string(),
        username: Some(" Jane ".to_string()),
        name: "Jane".to_string(),
        password: "correct-horse-battery".to_string(),
        role: Role::Admin,
    };

    let user = users::Model::create_local(db, &params).await.unwrap();
    assert_eq!(user.email, "jane@example.com");
    assert_eq!(user.username.as_deref(), Some("jane"));
    assert_eq!(user.role(), Role::Admin);
    assert!(user.has_local_password());

    let duplicate = NewLocalUser {
        email: "other@example.com".to_string(),
        username: Some("JANE".to_string()),
        ..params.clone()
    };
    assert!(matches!(
        users::Model::create_local(db, &duplicate).await,
        Err(loco_rs::model::ModelError::EntityAlreadyExists)
    ));

    let short = NewLocalUser {
        email: "short@example.com".to_string(),
        username: None,
        password: "tooshort".to_string(),
        ..params
    };
    assert!(users::Model::create_local(db, &short).await.is_err());
}

#[tokio::test]
#[serial]
async fn authenticate_by_email_or_username_and_refuses_sso_only_and_disabled() {
    let boot = boot_test::<App>().await.unwrap();
    seed::<App>(&boot.app_context).await.unwrap();
    let db = &boot.app_context.db;

    assert!(
        users::Model::authenticate(db, "admin", FIXTURE_PASSWORD)
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        users::Model::authenticate(db, "ADMIN@example.com", FIXTURE_PASSWORD)
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        users::Model::authenticate(db, "admin", "nope")
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        users::Model::authenticate(db, "ghost", FIXTURE_PASSWORD)
            .await
            .unwrap()
            .is_none()
    );

    let sso =
        users::Model::sign_in_with_entra(db, &identity("oid-sso", "sso@example.com", Role::Viewer))
            .await
            .unwrap()
            .unwrap();
    assert!(!sso.has_local_password());
    assert!(
        users::Model::authenticate(db, "sso@example.com", "")
            .await
            .unwrap()
            .is_none()
    );

    let viewer = users::Model::find_by_email(db, "viewer@example.com")
        .await
        .unwrap();
    viewer
        .into_active_model()
        .set_disabled(db, true)
        .await
        .unwrap();
    assert!(
        users::Model::authenticate(db, "viewer", FIXTURE_PASSWORD)
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
#[serial]
async fn entra_sign_in_creates_then_updates_by_oid() {
    let boot = boot_test::<App>().await.unwrap();
    let db = &boot.app_context.db;

    let created = users::Model::sign_in_with_entra(
        db,
        &identity("oid-1", "New.Person@Example.com", Role::Viewer),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(created.email, "new.person@example.com");
    assert_eq!(created.entra_oid.as_deref(), Some("oid-1"));
    assert_eq!(created.entra_tid.as_deref(), Some("tenant"));
    assert_eq!(created.role(), Role::Viewer);
    assert!(created.last_sign_in_at.is_some());

    let renamed = users::Model::sign_in_with_entra(
        db,
        &identity("oid-1", "renamed@example.com", Role::Admin),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(renamed.id, created.id);
    assert_eq!(renamed.email, "renamed@example.com");
    assert_eq!(renamed.role(), Role::Admin);
}

#[tokio::test]
#[serial]
async fn entra_sign_in_links_unlinked_local_account_by_email() {
    let boot = boot_test::<App>().await.unwrap();
    seed::<App>(&boot.app_context).await.unwrap();
    let db = &boot.app_context.db;
    let local = users::Model::find_by_email(db, "viewer@example.com")
        .await
        .unwrap();

    let linked =
        users::Model::sign_in_with_entra(db, &identity("oid-v", "viewer@example.com", Role::Admin))
            .await
            .unwrap()
            .unwrap();
    assert_eq!(linked.id, local.id);
    assert!(linked.is_sso_linked());
    assert!(linked.has_local_password());
    assert_eq!(linked.role(), Role::Admin);
}

#[tokio::test]
#[serial]
async fn entra_sign_in_refuses_email_owned_by_other_oid_and_disabled_accounts() {
    let boot = boot_test::<App>().await.unwrap();
    let db = &boot.app_context.db;

    let first = users::Model::sign_in_with_entra(
        db,
        &identity("oid-a", "shared@example.com", Role::Viewer),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(
        users::Model::sign_in_with_entra(
            db,
            &identity("oid-b", "shared@example.com", Role::Viewer)
        )
        .await
        .unwrap()
        .unwrap_err(),
        EntraLinkRejection::EmailLinkedToOtherAccount
    );

    first
        .into_active_model()
        .set_disabled(db, true)
        .await
        .unwrap();
    assert_eq!(
        users::Model::sign_in_with_entra(db, &identity("oid-a", "shared@example.com", Role::Admin))
            .await
            .unwrap()
            .unwrap_err(),
        EntraLinkRejection::Disabled
    );
    let unchanged = users::Model::find_by_email(db, "shared@example.com")
        .await
        .unwrap();
    assert_eq!(unchanged.role(), Role::Viewer);
}

#[tokio::test]
#[serial]
async fn reset_token_expires_and_is_burned_on_use() {
    let boot = boot_test::<App>().await.unwrap();
    seed::<App>(&boot.app_context).await.unwrap();
    let db = &boot.app_context.db;

    let user = users::Model::find_by_email(db, "viewer@example.com")
        .await
        .unwrap();
    let user = user
        .into_active_model()
        .set_forgot_password_sent(db)
        .await
        .unwrap();
    let token = user.reset_token.clone().unwrap();
    assert!(users::Model::find_by_reset_token(db, &token).await.is_ok());

    let mut stale = user.clone().into_active_model();
    stale.reset_sent_at = ActiveValue::set(Some(
        (chrono::Local::now() - chrono::Duration::minutes(users::RESET_TOKEN_EXPIRATION_MIN + 1))
            .into(),
    ));
    let stale = stale.update(db).await.unwrap();
    assert!(users::Model::find_by_reset_token(db, &token).await.is_err());

    let user = stale
        .into_active_model()
        .set_forgot_password_sent(db)
        .await
        .unwrap();
    let token = user.reset_token.clone().unwrap();
    user.into_active_model()
        .reset_password(db, "a-long-new-password")
        .await
        .unwrap();
    assert!(users::Model::find_by_reset_token(db, &token).await.is_err());
}
