use fluent_templates::{ArcLoader, FluentLoader};
use loco_rs::controller::views::engines;

/// Builds the view engine exactly as the app does at boot. Tera 2 parses every
/// template and resolves every filter and function reference on load, so a
/// syntax error or unknown filter in any view fails here.
#[test]
fn every_view_template_parses() {
    let loader = std::sync::Arc::new(
        ArcLoader::builder("assets/i18n", unic_langid::langid!("en-US"))
            .shared_resources(Some(&["assets/shared.ftl".into()]))
            .customize(|bundle| bundle.set_use_isolating(false))
            .build()
            .expect("locales should load"),
    );

    engines::TeraView::build_with_post_process(move |tera| {
        tera.register_function("t", FluentLoader::new(loader.clone()));
        Ok(())
    })
    .expect("every template should parse");
}
