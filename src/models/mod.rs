// sea-orm writes `pub enum Relation {}` for tables with no relations, and
// `cargo loco db entities` rewrites these files, so the allow lives here.
// `unknown_lints` keeps toolchains older than the `empty_enums` lint quiet.
#[allow(unknown_lints, clippy::empty_enums)]
pub mod _entities;
pub mod accounts;
pub mod component_lookups;
pub mod cve_ranges;
pub mod cve_records;
pub mod findings;
pub mod resource_snapshots;
pub mod resources;
pub mod rule_findings;
pub mod scan_runs;
pub mod sync_runs;
pub mod users;
