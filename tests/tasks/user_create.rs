use loco_rs::{boot::run_task, task, testing::prelude::*};
use locotery_lib::{
    app::App,
    models::users::{self, Role},
};
use serial_test::serial;

fn vars(pairs: &[(&str, &str)]) -> task::Vars {
    task::Vars::from_cli_args(
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect(),
    )
}

#[tokio::test]
#[serial]
async fn creates_a_local_user_with_the_requested_role() {
    let boot = boot_test::<App>().await.unwrap();
    let task = Some("user:create".to_string());

    run_task::<App>(
        &boot.app_context,
        task.as_ref(),
        &vars(&[
            ("email", "ops@example.com"),
            ("name", "Ops"),
            ("password", "correct-horse-battery"),
            ("role", "admin"),
        ]),
    )
    .await
    .unwrap();

    let user = users::Model::find_by_email(&boot.app_context.db, "ops@example.com")
        .await
        .unwrap();
    assert_eq!(user.role(), Role::Admin);
    assert!(
        users::Model::authenticate(
            &boot.app_context.db,
            "ops@example.com",
            "correct-horse-battery"
        )
        .await
        .unwrap()
        .is_some()
    );
}

#[tokio::test]
#[serial]
async fn refuses_missing_fields_unknown_roles_and_duplicates() {
    let boot = boot_test::<App>().await.unwrap();
    seed::<App>(&boot.app_context).await.unwrap();
    let task = Some("user:create".to_string());

    let missing = vars(&[("email", "a@example.com")]);
    assert!(
        run_task::<App>(&boot.app_context, task.as_ref(), &missing)
            .await
            .is_err()
    );

    let bad_role = vars(&[
        ("email", "b@example.com"),
        ("name", "B"),
        ("password", "correct-horse-battery"),
        ("role", "root"),
    ]);
    assert!(
        run_task::<App>(&boot.app_context, task.as_ref(), &bad_role)
            .await
            .is_err()
    );

    let duplicate = vars(&[
        ("email", "admin@example.com"),
        ("name", "Dup"),
        ("password", "correct-horse-battery"),
    ]);
    assert!(
        run_task::<App>(&boot.app_context, task.as_ref(), &duplicate)
            .await
            .is_err()
    );
}
