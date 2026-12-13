use loco_rs::testing::prelude::*;
use locotery_lib::app::App;
use serial_test::serial;

#[tokio::test]
#[serial]
async fn entra_routes_are_not_found_when_disabled() {
    request::<App, _, _>(|request, _ctx| async move {
        request.get("/auth/entra").await.assert_status_not_found();
        request
            .get("/auth/entra/callback?code=x&state=y")
            .await
            .assert_status_not_found();
    })
    .await;
}
