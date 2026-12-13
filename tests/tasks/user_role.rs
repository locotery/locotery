use loco_rs::{boot::run_task, task, testing::prelude::*};
use locotery_lib::{
    app::App,
    models::users::{self, Role},
};
use serial_test::serial;

#[tokio::test]
#[serial]
async fn promotes_and_disables_a_user() {
    let boot = boot_test::<App>().await.unwrap();
    seed::<App>(&boot.app_context).await.unwrap();

    let vars = task::Vars::from_cli_args(vec![
        ("email".to_string(), "viewer@example.com".to_string()),
        ("role".to_string(), "admin".to_string()),
        ("active".to_string(), "false".to_string()),
    ]);
    run_task::<App>(&boot.app_context, Some(&"user:role".to_string()), &vars)
        .await
        .unwrap();

    let user = users::Model::find_by_email(&boot.app_context.db, "viewer@example.com")
        .await
        .unwrap();
    assert_eq!(user.role(), Role::Admin);
    assert!(!user.is_active());
}

#[tokio::test]
#[serial]
async fn requires_a_change() {
    let boot = boot_test::<App>().await.unwrap();
    seed::<App>(&boot.app_context).await.unwrap();
    let vars = task::Vars::from_cli_args(vec![(
        "email".to_string(),
        "viewer@example.com".to_string(),
    )]);
    assert!(
        run_task::<App>(&boot.app_context, Some(&"user:role".to_string()), &vars)
            .await
            .is_err()
    );
}
