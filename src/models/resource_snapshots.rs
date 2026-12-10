use std::collections::BTreeSet;

use loco_rs::prelude::*;
use sea_orm::QuerySelect;
use serde::Serialize;
use serde_json::Value;

pub use super::_entities::resource_snapshots::{self, ActiveModel, Entity, Model};

pub type ResourceSnapshots = Entity;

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

/// One field that differs between two recorded states.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FieldChange {
    pub field: String,
    pub before: Option<String>,
    pub after: Option<String>,
}

fn show(value: Option<&Value>) -> Option<String> {
    match value? {
        Value::Null => None,
        Value::String(s) => Some(s.clone()),
        other => Some(other.to_string()),
    }
}

fn diff_objects(prefix: &str, before: &Value, after: &Value, out: &mut Vec<FieldChange>) {
    let empty = serde_json::Map::new();
    let before = before.as_object().unwrap_or(&empty);
    let after = after.as_object().unwrap_or(&empty);
    let keys: BTreeSet<&String> = before.keys().chain(after.keys()).collect();
    for key in keys {
        let (old, new) = (show(before.get(key)), show(after.get(key)));
        if old != new {
            out.push(FieldChange {
                field: format!("{prefix}{key}"),
                before: old,
                after: new,
            });
        }
    }
}

/// What differs between two recorded states: the name, each tag (`tag:Key`) and
/// each top-level metadata key.
#[must_use]
pub fn diff_states(before: &Model, after: &Model) -> Vec<FieldChange> {
    let mut changes = Vec::new();
    if before.name != after.name {
        changes.push(FieldChange {
            field: "name".to_string(),
            before: before.name.clone(),
            after: after.name.clone(),
        });
    }
    diff_objects("tag:", &before.tags, &after.tags, &mut changes);
    diff_objects("", &before.metadata, &after.metadata, &mut changes);
    changes
}

/// A history entry with what changed since the state before it.
#[derive(Debug, Clone)]
pub struct ChangeEntry {
    pub snapshot: Model,
    pub changes: Vec<FieldChange>,
}

impl Model {
    /// The newest `limit` history entries of a resource, newest first, each
    /// diffed against the entry before it.
    ///
    /// # Errors
    ///
    /// On a DB error.
    pub async fn history(
        db: &DatabaseConnection,
        resource_id: i64,
        limit: u64,
    ) -> ModelResult<Vec<ChangeEntry>> {
        let rows = Entity::find()
            .filter(resource_snapshots::Column::ResourceId.eq(resource_id))
            .order_by_desc(resource_snapshots::Column::CapturedAt)
            .order_by_desc(resource_snapshots::Column::Id)
            .limit(limit + 1)
            .all(db)
            .await?;
        let mut entries = Vec::new();
        for (index, snapshot) in rows
            .iter()
            .enumerate()
            .take(usize::try_from(limit).unwrap_or(usize::MAX))
        {
            let changes = rows
                .get(index + 1)
                .map_or_default(|previous| diff_states(previous, snapshot));
            entries.push(ChangeEntry {
                snapshot: snapshot.clone(),
                changes,
            });
        }
        Ok(entries)
    }
}

#[cfg(test)]
mod tests {
    use chrono::Utc;
    use serde_json::json;

    use super::*;

    fn snapshot(name: Option<&str>, tags: Value, metadata: Value) -> Model {
        let now = Utc::now().into();
        Model {
            created_at: now,
            updated_at: now,
            id: 1,
            sync_run_id: None,
            change_kind: "changed".to_string(),
            name: name.map(ToString::to_string),
            tags,
            metadata,
            metadata_hash: String::new(),
            captured_at: now,
            resource_id: 1,
        }
    }

    #[test]
    fn diff_reports_name_tag_and_metadata_changes() {
        let before = snapshot(
            Some("web"),
            json!({"Owner": "a", "Gone": "x"}),
            json!({"state": "running", "type": "t3"}),
        );
        let after = snapshot(
            Some("web-2"),
            json!({"Owner": "b", "New": "y"}),
            json!({"state": "stopped", "type": "t3"}),
        );
        let changes = diff_states(&before, &after);
        let fields: Vec<&str> = changes.iter().map(|c| c.field.as_str()).collect();
        assert_eq!(
            fields,
            vec!["name", "tag:Gone", "tag:New", "tag:Owner", "state"]
        );
        let owner = changes.iter().find(|c| c.field == "tag:Owner").unwrap();
        assert_eq!(
            (owner.before.as_deref(), owner.after.as_deref()),
            (Some("a"), Some("b"))
        );
        let gone = changes.iter().find(|c| c.field == "tag:Gone").unwrap();
        assert_eq!(gone.after, None);
    }

    #[test]
    fn identical_states_have_no_diff() {
        let a = snapshot(None, json!({"k": "v"}), json!({"n": 1, "o": null}));
        assert_eq!(diff_states(&a, &a), Vec::new());
    }
}
