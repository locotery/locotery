use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fmt::Write,
};

use chrono::{DateTime, FixedOffset};
use loco_rs::prelude::*;
use sea_orm::{
    QuerySelect,
    sea_query::{ExprTrait, Func, LikeExpr},
};
use serde_json::Value;
use sha2::{Digest, Sha256};

use super::_entities::resource_snapshots;
pub use super::_entities::resources::{self, ActiveModel, Entity, Model};
use crate::services::aws::collector::NewResource;

pub type Resources = Entity;

const LOOKUP_CHUNK: usize = 500;
pub const PAGE_SIZE: u64 = 25;

#[async_trait::async_trait]
impl ActiveModelBehavior for ActiveModel {
    async fn before_save<C>(self, _db: &C, insert: bool) -> std::result::Result<Self, DbErr>
    where
        C: ConnectionTrait,
    {
        if !insert && self.updated_at.is_unchanged() {
            let mut this = self;
            this.updated_at = ActiveValue::Set(chrono::Utc::now().into());
            Ok(this)
        } else {
            Ok(self)
        }
    }
}

/// What a collector scan covered. A scan only ever creates, changes or deletes
/// rows inside its scope, so a failed collector leaves everything else alone.
#[derive(Debug, Clone, Copy)]
pub struct ScanScope<'a> {
    pub account_id: &'a str,
    pub stack: &'a str,
    /// `None` for a global service, listed once per account.
    pub region: Option<&'a str>,
    pub service: &'a str,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ScanOutcome {
    pub seen: usize,
    pub created: usize,
    pub changed: usize,
    pub restored: usize,
    pub deleted: usize,
    pub unchanged: usize,
}

impl ScanOutcome {
    pub const fn add(&mut self, other: Self) {
        self.seen += other.seen;
        self.created += other.created;
        self.changed += other.changed;
        self.restored += other.restored;
        self.deleted += other.deleted;
        self.unchanged += other.unchanged;
    }
}

/// Compact, key-sorted JSON, so equal values always hash equally whatever the
/// map implementation behind `serde_json::Value` is.
fn write_canonical(value: &Value, out: &mut String) {
    match value {
        Value::Object(map) => {
            let sorted: BTreeMap<_, _> = map.iter().collect();
            out.push('{');
            for (i, (key, val)) in sorted.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&Value::String(key.clone()).to_string());
                out.push(':');
                write_canonical(val, out);
            }
            out.push('}');
        }
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical(item, out);
            }
            out.push(']');
        }
        other => out.push_str(&other.to_string()),
    }
}

/// A stable fingerprint of everything about a resource that is worth a
/// history entry.
#[must_use]
pub fn metadata_hash(name: Option<&str>, tags: &Value, metadata: &Value) -> String {
    let mut canonical = String::new();
    write_canonical(
        &serde_json::json!({ "name": name, "tags": tags, "metadata": metadata }),
        &mut canonical,
    );
    let mut hex = String::with_capacity(64);
    for byte in Sha256::digest(canonical.as_bytes()) {
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Filter {
    pub stack: Option<String>,
    pub service: Option<String>,
    pub region: Option<String>,
    pub resource_type: Option<String>,
    pub q: Option<String>,
    pub include_deleted: bool,
    pub tag_key: Option<String>,
    pub tag_value: Option<String>,
    pub missing_required_tags: bool,
}

impl Filter {
    const fn needs_tag_evaluation(&self) -> bool {
        self.tag_key.is_some() || self.missing_required_tags
    }
}

#[derive(Debug)]
pub struct ResultPage {
    pub items: Vec<Model>,
    pub page: u64,
    pub per_page: u64,
    pub total: u64,
}

impl ResultPage {
    #[must_use]
    pub const fn pages(&self) -> u64 {
        self.total.div_ceil(self.per_page)
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Facets {
    pub services: Vec<(String, i64)>,
    pub regions: Vec<(String, i64)>,
    pub resource_types: Vec<(String, i64)>,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Compliance {
    pub total: usize,
    pub compliant: usize,
    pub missing_by_tag: Vec<(String, usize)>,
}

#[must_use]
pub fn tag_value<'a>(tags: &'a Value, key: &str) -> Option<&'a str> {
    let object = tags.as_object()?;
    object
        .get(key)
        .or_else(|| {
            object
                .iter()
                .find_map(|(name, value)| name.eq_ignore_ascii_case(key).then_some(value))
        })?
        .as_str()
}

/// Required tags the resource lacks. A tag with an empty value counts as
/// missing: it satisfies a checklist and tells nobody anything.
#[must_use]
pub fn missing_required_tags<'a>(tags: &Value, required: &'a [String]) -> Vec<&'a str> {
    required
        .iter()
        .filter(|key| tag_value(tags, key).is_none_or(str::is_empty))
        .map(String::as_str)
        .collect()
}

fn escape_like(raw: &str) -> String {
    raw.replace('\\', "\\\\")
        .replace('%', "\\%")
        .replace('_', "\\_")
}

fn base_condition(filter: &Filter) -> Condition {
    let mut cond = Condition::all();
    if !filter.include_deleted {
        cond = cond.add(resources::Column::DeletedAt.is_null());
    }
    let equals = [
        (resources::Column::Stack, &filter.stack),
        (resources::Column::Service, &filter.service),
        (resources::Column::Region, &filter.region),
        (resources::Column::ResourceType, &filter.resource_type),
    ];
    for (column, value) in equals {
        if let Some(value) = value {
            cond = cond.add(column.eq(value.as_str()));
        }
    }
    if let Some(q) = filter.q.as_deref().map(str::trim).filter(|q| !q.is_empty()) {
        let pattern = format!("%{}%", escape_like(&q.to_lowercase()));
        let like = |column: resources::Column| {
            Expr::expr(Func::lower(Expr::col(column)))
                .like(LikeExpr::new(pattern.clone()).escape('\\'))
        };
        cond = cond.add(
            Condition::any()
                .add(like(resources::Column::Name))
                .add(like(resources::Column::Arn)),
        );
    }
    cond
}

fn matches_tag_filters(row: &Model, filter: &Filter, required: &[String]) -> bool {
    if let Some(key) = &filter.tag_key {
        match (tag_value(&row.tags, key), &filter.tag_value) {
            (None, _) => return false,
            (Some(actual), Some(wanted)) if !actual.eq_ignore_ascii_case(wanted) => return false,
            _ => {}
        }
    }
    !filter.missing_required_tags || !missing_required_tags(&row.tags, required).is_empty()
}

fn snapshot_of(
    resource: &Model,
    kind: &str,
    run_id: Option<i64>,
    now: DateTime<FixedOffset>,
) -> resource_snapshots::ActiveModel {
    resource_snapshots::ActiveModel {
        resource_id: ActiveValue::Set(resource.id),
        sync_run_id: ActiveValue::Set(run_id),
        change_kind: ActiveValue::Set(kind.to_string()),
        name: ActiveValue::Set(resource.name.clone()),
        tags: ActiveValue::Set(resource.tags.clone()),
        metadata: ActiveValue::Set(resource.metadata.clone()),
        metadata_hash: ActiveValue::Set(resource.metadata_hash.clone()),
        captured_at: ActiveValue::Set(now),
        ..Default::default()
    }
}

/// Rows already stored for the scope, plus any row elsewhere that owns one of
/// the ARNs just found. ARNs are unique across accounts (an S3 bucket name can
/// move between accounts), so such a row must be re-homed, not duplicated.
async fn load_existing<C: ConnectionTrait>(
    txn: &C,
    scope: ScanScope<'_>,
    found: &HashMap<String, NewResource>,
) -> ModelResult<HashMap<String, Model>> {
    let mut scope_filter = Condition::all()
        .add(resources::Column::AccountId.eq(scope.account_id))
        .add(resources::Column::Service.eq(scope.service));
    if let Some(region) = scope.region {
        scope_filter = scope_filter.add(resources::Column::Region.eq(region));
    }
    let mut existing: HashMap<String, Model> = Entity::find()
        .filter(scope_filter)
        .all(txn)
        .await?
        .into_iter()
        .map(|row| (row.arn.clone(), row))
        .collect();

    let unseen: Vec<&String> = found
        .keys()
        .filter(|arn| !existing.contains_key(*arn))
        .collect();
    for chunk in unseen.chunks(LOOKUP_CHUNK) {
        let rows = Entity::find()
            .filter(resources::Column::Arn.is_in(chunk.iter().map(|a| a.as_str())))
            .all(txn)
            .await?;
        existing.extend(rows.into_iter().map(|row| (row.arn.clone(), row)));
    }
    Ok(existing)
}

async fn touch_last_seen<C: ConnectionTrait>(
    txn: &C,
    ids: &[i64],
    now: DateTime<FixedOffset>,
) -> ModelResult<()> {
    for chunk in ids.chunks(LOOKUP_CHUNK) {
        Entity::update_many()
            .col_expr(resources::Column::LastSeenAt, Expr::value(now))
            .filter(resources::Column::Id.is_in(chunk.iter().copied()))
            .exec(txn)
            .await?;
    }
    Ok(())
}

impl Model {
    /// # Errors
    ///
    /// `EntityNotFound` for an unknown id, or a DB error.
    pub async fn find_by_id(db: &DatabaseConnection, id: i64) -> ModelResult<Self> {
        Entity::find_by_id(id)
            .one(db)
            .await?
            .ok_or(ModelError::EntityNotFound)
    }

    /// Matching resources, a page at a time. Tag conditions cannot be written
    /// portably against a JSON column, so when one is set the SQL-filterable
    /// part runs first and the tags are evaluated in Rust.
    ///
    /// # Errors
    ///
    /// On a DB error.
    pub async fn search(
        db: &DatabaseConnection,
        filter: &Filter,
        required_tags: &[String],
        page: u64,
    ) -> ModelResult<ResultPage> {
        let page = std::cmp::max(page, 1);
        let ordered = Entity::find()
            .filter(base_condition(filter))
            .order_by_asc(resources::Column::Stack)
            .order_by_asc(resources::Column::Service)
            .order_by_asc(resources::Column::ResourceType)
            .order_by_asc(resources::Column::Name)
            .order_by_asc(resources::Column::Arn);

        if filter.needs_tag_evaluation() {
            let matching: Vec<Self> = ordered
                .all(db)
                .await?
                .into_iter()
                .filter(|row| matches_tag_filters(row, filter, required_tags))
                .collect();
            let total = matching.len() as u64;
            let skip = usize::try_from((page - 1) * PAGE_SIZE).unwrap_or(usize::MAX);
            let items = matching
                .into_iter()
                .skip(skip)
                .take(usize::try_from(PAGE_SIZE).unwrap_or(usize::MAX))
                .collect();
            return Ok(ResultPage {
                items,
                page,
                per_page: PAGE_SIZE,
                total,
            });
        }

        let paginator = ordered.paginate(db, PAGE_SIZE);
        let total = paginator.num_items().await?;
        let items = paginator.fetch_page(page - 1).await?;
        Ok(ResultPage {
            items,
            page,
            per_page: PAGE_SIZE,
            total,
        })
    }

    /// Counts for the filter dropdowns.
    ///
    /// Each dropdown counts under every active filter except its own, so
    /// choosing a region narrows the service and type counts while the region
    /// list still shows every region.
    ///
    /// # Errors
    ///
    /// On a DB error.
    pub async fn facets(db: &DatabaseConnection, filter: &Filter) -> ModelResult<Facets> {
        let count_by = |column: resources::Column, scope: Filter| async move {
            Entity::find()
                .select_only()
                .column(column)
                .column_as(Expr::col(resources::Column::Id).count(), "n")
                .filter(base_condition(&scope))
                .group_by(column)
                .order_by_asc(column)
                .into_tuple::<(String, i64)>()
                .all(db)
                .await
        };
        Ok(Facets {
            services: count_by(
                resources::Column::Service,
                Filter {
                    service: None,
                    ..filter.clone()
                },
            )
            .await?,
            regions: count_by(
                resources::Column::Region,
                Filter {
                    region: None,
                    ..filter.clone()
                },
            )
            .await?,
            resource_types: count_by(
                resources::Column::ResourceType,
                Filter {
                    resource_type: None,
                    ..filter.clone()
                },
            )
            .await?,
        })
    }

    /// Active resources per stack.
    ///
    /// # Errors
    ///
    /// On a DB error.
    pub async fn counts_by_stack(db: &DatabaseConnection) -> ModelResult<HashMap<String, i64>> {
        Ok(Entity::find()
            .select_only()
            .column(resources::Column::Stack)
            .column_as(Expr::col(resources::Column::Id).count(), "n")
            .filter(resources::Column::DeletedAt.is_null())
            .group_by(resources::Column::Stack)
            .into_tuple::<(String, i64)>()
            .all(db)
            .await?
            .into_iter()
            .collect())
    }

    /// How many active resources in `filter`'s SQL scope carry every required
    /// tag, and which tags are missing most.
    ///
    /// # Errors
    ///
    /// On a DB error.
    pub async fn tag_compliance(
        db: &DatabaseConnection,
        filter: &Filter,
        required_tags: &[String],
    ) -> ModelResult<Compliance> {
        let all_tags: Vec<Value> = Entity::find()
            .select_only()
            .column(resources::Column::Tags)
            .filter(base_condition(&Filter {
                include_deleted: false,
                tag_key: None,
                tag_value: None,
                missing_required_tags: false,
                ..filter.clone()
            }))
            .into_tuple::<Value>()
            .all(db)
            .await?;

        let mut missing_by_tag: BTreeMap<&str, usize> = BTreeMap::new();
        let mut compliant = 0;
        for tags in &all_tags {
            let missing = missing_required_tags(tags, required_tags);
            if missing.is_empty() {
                compliant += 1;
            }
            for key in missing {
                *missing_by_tag.entry(key).or_default() += 1;
            }
        }
        let mut missing_by_tag: Vec<(String, usize)> = missing_by_tag
            .into_iter()
            .map(|(k, n)| (k.to_string(), n))
            .collect();
        missing_by_tag.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        Ok(Compliance {
            total: all_tags.len(),
            compliant,
            missing_by_tag,
        })
    }

    /// Applies one collector's complete result for `scope`: inserts what is
    /// new, records a snapshot when a resource's fingerprint changed, restores
    /// resources that came back, and soft-deletes the ones that vanished.
    /// Resources whose fingerprint is unchanged are not rewritten; their
    /// `last_seen_at` is stamped with one bulk update.
    ///
    /// Call this only with a *complete* result. A partial listing would delete
    /// everything it missed.
    ///
    /// # Errors
    ///
    /// On a DB error; the transaction rolls back and nothing is applied.
    pub async fn apply_scan(
        db: &DatabaseConnection,
        run_id: Option<i64>,
        scope: ScanScope<'_>,
        found: Vec<NewResource>,
        now: DateTime<FixedOffset>,
    ) -> ModelResult<ScanOutcome> {
        let found: HashMap<String, NewResource> =
            found.into_iter().map(|r| (r.arn.clone(), r)).collect();
        let txn = db.begin().await?;
        let mut existing = load_existing(&txn, scope, &found).await?;

        let mut outcome = ScanOutcome {
            seen: found.len(),
            ..ScanOutcome::default()
        };
        let mut unchanged_ids = Vec::new();
        let mut matched: HashSet<String> = HashSet::new();

        for (arn, resource) in found {
            let tags =
                serde_json::to_value(&resource.tags).map_err(|e| ModelError::Any(e.into()))?;
            let hash = metadata_hash(resource.name.as_deref(), &tags, &resource.metadata);
            let mut row = ActiveModel {
                account_id: ActiveValue::Set(scope.account_id.to_string()),
                stack: ActiveValue::Set(scope.stack.to_string()),
                region: ActiveValue::Set(resource.region.clone()),
                service: ActiveValue::Set(scope.service.to_string()),
                resource_type: ActiveValue::Set(resource.resource_type.to_string()),
                arn: ActiveValue::Set(arn.clone()),
                name: ActiveValue::Set(resource.name.clone()),
                tags: ActiveValue::Set(tags),
                metadata: ActiveValue::Set(resource.metadata.clone()),
                metadata_hash: ActiveValue::Set(hash.clone()),
                last_seen_at: ActiveValue::Set(now),
                deleted_at: ActiveValue::Set(None),
                ..Default::default()
            };

            let kind = match existing.get(&arn) {
                None => {
                    row.first_seen_at = ActiveValue::Set(now);
                    outcome.created += 1;
                    "created"
                }
                Some(old) if old.deleted_at.is_some() => {
                    row.id = ActiveValue::Unchanged(old.id);
                    outcome.restored += 1;
                    "restored"
                }
                Some(old)
                    if old.metadata_hash != hash
                        || old.stack != scope.stack
                        || old.region != resource.region =>
                {
                    row.id = ActiveValue::Unchanged(old.id);
                    outcome.changed += 1;
                    "changed"
                }
                Some(old) => {
                    unchanged_ids.push(old.id);
                    outcome.unchanged += 1;
                    matched.insert(arn);
                    continue;
                }
            };

            let saved = if kind == "created" {
                row.insert(&txn).await?
            } else {
                row.update(&txn).await?
            };
            matched.insert(arn);
            snapshot_of(&saved, kind, run_id, now).insert(&txn).await?;
        }

        touch_last_seen(&txn, &unchanged_ids, now).await?;

        for (arn, old) in existing.drain() {
            if matched.contains(&arn) || old.deleted_at.is_some() {
                continue;
            }
            let gone = ActiveModel {
                id: ActiveValue::Unchanged(old.id),
                deleted_at: ActiveValue::Set(Some(now)),
                ..Default::default()
            }
            .update(&txn)
            .await?;
            snapshot_of(&gone, "deleted", run_id, now)
                .insert(&txn)
                .await?;
            outcome.deleted += 1;
        }

        txn.commit().await?;
        Ok(outcome)
    }

    /// Permanently removes every soft-deleted resource and its snapshot
    /// history. Returns the number of resource rows removed.
    ///
    /// # Errors
    ///
    /// On a DB error; nothing is removed in that case.
    pub async fn prune_deleted(db: &DatabaseConnection) -> ModelResult<u64> {
        let txn = db.begin().await?;
        let ids: Vec<i64> = Entity::find()
            .select_only()
            .column(resources::Column::Id)
            .filter(resources::Column::DeletedAt.is_not_null())
            .into_tuple()
            .all(&txn)
            .await?;

        let mut pruned = 0;
        for chunk in ids.chunks(LOOKUP_CHUNK) {
            resource_snapshots::Entity::delete_many()
                .filter(resource_snapshots::Column::ResourceId.is_in(chunk.iter().copied()))
                .exec(&txn)
                .await?;
            pruned += Entity::delete_many()
                .filter(resources::Column::Id.is_in(chunk.iter().copied()))
                .exec(&txn)
                .await?
                .rows_affected;
        }
        txn.commit().await?;
        Ok(pruned)
    }

    /// # Errors
    ///
    /// On a DB error.
    pub async fn any_deleted(db: &DatabaseConnection) -> ModelResult<bool> {
        Ok(Entity::find()
            .filter(resources::Column::DeletedAt.is_not_null())
            .one(db)
            .await?
            .is_some())
    }
}

impl ActiveModel {}

impl Entity {}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn hash_ignores_key_order_but_not_values() {
        let a = metadata_hash(
            Some("x"),
            &json!({"b": 1, "a": 2}),
            &json!({"z": [1, 2], "y": {"q": 1, "p": 2}}),
        );
        let b = metadata_hash(
            Some("x"),
            &json!({"a": 2, "b": 1}),
            &json!({"y": {"p": 2, "q": 1}, "z": [1, 2]}),
        );
        assert_eq!(a, b);
        assert_eq!(a.len(), 64);
        assert_ne!(
            a,
            metadata_hash(
                Some("x"),
                &json!({"a": 2, "b": 1}),
                &json!({"y": {"p": 2, "q": 1}, "z": [2, 1]})
            )
        );
        assert_ne!(
            a,
            metadata_hash(
                Some("y"),
                &json!({"a": 2, "b": 1}),
                &json!({"y": {"p": 2, "q": 1}, "z": [1, 2]})
            )
        );
    }

    #[test]
    fn empty_tag_values_count_as_missing() {
        let required = vec![
            "Owner".to_string(),
            "Environment".to_string(),
            "Application".to_string(),
        ];
        let tags = json!({"Owner": "platform", "Environment": ""});
        assert_eq!(
            missing_required_tags(&tags, &required),
            vec!["Environment", "Application"]
        );
        assert_eq!(
            missing_required_tags(
                &json!({"Owner": "a", "Environment": "b", "Application": "c"}),
                &required
            ),
            Vec::<&str>::new()
        );
    }

    #[test]
    fn tag_keys_match_regardless_of_case() {
        let required = vec!["environment".to_string(), "application".to_string()];
        let tags = json!({"Prefix": "x", "ENVIRONMENT": "prod", "Application": "app"});
        assert_eq!(tag_value(&tags, "environment"), Some("prod"));
        assert_eq!(tag_value(&tags, "PREFIX"), Some("x"));
        assert_eq!(missing_required_tags(&tags, &required), Vec::<&str>::new());
        assert_eq!(
            missing_required_tags(&json!({"ENVIRONMENT": ""}), &required),
            vec!["environment", "application"]
        );
    }

    #[test]
    fn exact_key_wins_over_a_differently_cased_one() {
        let tags = json!({"Owner": "upper", "owner": "lower"});
        assert_eq!(tag_value(&tags, "owner"), Some("lower"));
    }

    #[test]
    fn like_wildcards_are_escaped() {
        assert_eq!(escape_like("50%_off\\"), "50\\%\\_off\\\\");
    }
}
