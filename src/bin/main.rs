use loco_rs::cli;
use locotery_lib::app::App;
use migration::Migrator;

#[tokio::main]
async fn main() -> loco_rs::Result<()> {
    Box::pin(cli::main::<App, Migrator>()).await
}
