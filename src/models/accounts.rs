use std::collections::HashMap;

use loco_rs::prelude::*;
use serde_json::Value;

pub use super::_entities::accounts::{self, ActiveModel, Entity, Model};
use super::_entities::resources;
use crate::settings::ALL_STACKS;

pub type Accounts = Entity;

const MAX_NAME_LENGTH: usize = 40;
const MAX_REGIONS: usize = 20;
const PALETTE: [&str; 8] = [
    "#2563eb", "#16a34a", "#d97706", "#dc2626", "#7c3aed", "#0891b2", "#db2777", "#4b5563",
];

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

/// Where the account's name came from, for the audit trail in the UI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NameSource {
    Manual,
    Organizations,
    Alias,
}

impl NameSource {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Manual => "manual",
            Self::Organizations => "organizations",
            Self::Alias => "alias",
        }
    }
}

#[derive(Debug, Clone)]
pub struct NewAccount {
    pub name: String,
    pub account_id: String,
    pub regions: Vec<String>,
    pub color: Option<String>,
    pub source: NameSource,
}

/// What an admin may change on an existing account. The account ID is fixed:
/// a different ID is a different account.
#[derive(Debug, Clone)]
pub struct AccountChanges {
    pub name: String,
    pub regions: Vec<String>,
    pub color: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Invalid {
    AccountId,
    Name(String),
    Regions(String),
    Color,
    Taken(&'static str),
}

impl std::fmt::Display for Invalid {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::AccountId => f.write_str("The account ID must be exactly 12 digits."),
            Self::Name(reason) | Self::Regions(reason) => f.write_str(reason),
            Self::Color => f.write_str("The colour must look like #1a2b3c."),
            Self::Taken(what) => write!(f, "That {what} is already added."),
        }
    }
}

/// Turns a human account name into a stack name: lowercase letters, digits and
/// single dashes. `Maprium Prod (EU)` becomes `maprium-prod-eu`.
#[must_use]
pub fn slugify(raw: &str) -> String {
    let mut slug = String::new();
    for c in raw.trim().chars() {
        if c.is_ascii_alphanumeric() {
            slug.push(c.to_ascii_lowercase());
        } else if !slug.is_empty() && !slug.ends_with('-') {
            slug.push('-');
        }
    }
    slug.trim_end_matches('-')
        .chars()
        .take(MAX_NAME_LENGTH)
        .collect()
}

fn validate_name(raw: &str) -> Result<String, Invalid> {
    let name = slugify(raw);
    if name.is_empty() {
        return Err(Invalid::Name(
            "Give the account a name (letters, digits and dashes).".to_string(),
        ));
    }
    if name == ALL_STACKS {
        return Err(Invalid::Name(format!("`{ALL_STACKS}` is reserved.")));
    }
    Ok(name)
}

/// # Errors
///
/// [`Invalid::AccountId`] unless the input is 12 ASCII digits (spaces around it
/// are ignored).
pub fn validate_account_id(raw: &str) -> Result<String, Invalid> {
    let id = raw.trim();
    if id.len() == 12 && id.chars().all(|c| c.is_ascii_digit()) {
        Ok(id.to_string())
    } else {
        Err(Invalid::AccountId)
    }
}

fn is_region(value: &str) -> bool {
    let parts: Vec<&str> = value.split('-').collect();
    parts.len() >= 3
        && parts
            .last()
            .is_some_and(|n| !n.is_empty() && n.chars().all(|c| c.is_ascii_digit()))
        && parts[..parts.len() - 1]
            .iter()
            .all(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_lowercase()))
}

/// Splits `eu-central-1, eu-west-1` (commas, spaces or newlines), lowercases,
/// drops duplicates and checks the shape of each region.
///
/// # Errors
///
/// [`Invalid::Regions`] when nothing is given, a region is malformed, or there
/// are too many.
pub fn parse_regions(raw: &str) -> Result<Vec<String>, Invalid> {
    let mut regions: Vec<String> = Vec::new();
    for piece in raw.split(|c: char| c == ',' || c.is_whitespace()) {
        let region = piece.trim().to_lowercase();
        if region.is_empty() || regions.contains(&region) {
            continue;
        }
        if !is_region(&region) {
            return Err(Invalid::Regions(format!(
                "`{region}` is not an AWS region (like eu-central-1)."
            )));
        }
        regions.push(region);
    }
    if regions.is_empty() {
        return Err(Invalid::Regions("Add at least one region.".to_string()));
    }
    if regions.len() > MAX_REGIONS {
        return Err(Invalid::Regions(format!("At most {MAX_REGIONS} regions.")));
    }
    Ok(regions)
}

fn validate_color(raw: &str) -> Result<String, Invalid> {
    let color = raw.trim().to_lowercase();
    let hex = color.strip_prefix('#').unwrap_or("");
    if hex.len() == 6 && hex.chars().all(|c| c.is_ascii_hexdigit()) {
        Ok(color)
    } else {
        Err(Invalid::Color)
    }
}

/// A stable colour for the n-th account added, so the switcher is readable
/// without anyone choosing colours.
#[must_use]
pub fn palette_color(index: usize) -> String {
    PALETTE[index % PALETTE.len()].to_string()
}

impl Model {
    #[must_use]
    pub fn region_list(&self) -> Vec<String> {
        match &self.regions {
            Value::Array(items) => items
                .iter()
                .filter_map(|v| v.as_str().map(ToString::to_string))
                .collect(),
            _ => Vec::new(),
        }
    }

    /// All accounts, oldest first, so colours and the switcher stay stable.
    ///
    /// # Errors
    ///
    /// On a DB error.
    pub async fn list_all(db: &DatabaseConnection) -> ModelResult<Vec<Self>> {
        Ok(Entity::find()
            .order_by_asc(accounts::Column::Id)
            .all(db)
            .await?)
    }

    /// # Errors
    ///
    /// On a DB error.
    pub async fn list_enabled(db: &DatabaseConnection) -> ModelResult<Vec<Self>> {
        Ok(Entity::find()
            .filter(accounts::Column::Enabled.eq(true))
            .order_by_asc(accounts::Column::Id)
            .all(db)
            .await?)
    }

    /// # Errors
    ///
    /// `EntityNotFound` for an unknown id, or a DB error.
    pub async fn find_by_id(db: &DatabaseConnection, id: i64) -> ModelResult<Self> {
        Entity::find_by_id(id)
            .one(db)
            .await?
            .ok_or(ModelError::EntityNotFound)
    }

    /// Stack name to colour, for rendering resource rows.
    #[must_use]
    pub fn colors(accounts: &[Self]) -> HashMap<String, String> {
        accounts
            .iter()
            .map(|a| (a.name.clone(), a.color.clone()))
            .collect()
    }

    async fn taken<C: ConnectionTrait>(
        db: &C,
        name: &str,
        account_id: Option<&str>,
        except_id: Option<i64>,
    ) -> ModelResult<Option<Invalid>> {
        let mut by_name = Condition::all().add(accounts::Column::Name.eq(name));
        if let Some(id) = except_id {
            by_name = by_name.add(accounts::Column::Id.ne(id));
        }
        if Entity::find().filter(by_name).one(db).await?.is_some() {
            return Ok(Some(Invalid::Taken("name")));
        }
        if let Some(account_id) = account_id {
            if Entity::find()
                .filter(accounts::Column::AccountId.eq(account_id))
                .one(db)
                .await?
                .is_some()
            {
                return Ok(Some(Invalid::Taken("account ID")));
            }
        }
        Ok(None)
    }

    /// Adds an account after validating and normalising every field. The
    /// inner `Err` is something the admin can fix.
    ///
    /// # Errors
    ///
    /// On a DB error.
    pub async fn add(
        db: &DatabaseConnection,
        new: &NewAccount,
    ) -> ModelResult<Result<Self, Invalid>> {
        let validated = (|| {
            Ok::<_, Invalid>((
                validate_account_id(&new.account_id)?,
                validate_name(&new.name)?,
                new.color.as_deref().map(validate_color).transpose()?,
            ))
        })();
        let (account_id, name, color) = match validated {
            Ok(fields) => fields,
            Err(invalid) => return Ok(Err(invalid)),
        };
        if new.regions.is_empty() {
            return Ok(Err(Invalid::Regions(
                "Add at least one region.".to_string(),
            )));
        }

        let txn = db.begin().await?;
        if let Some(invalid) = Self::taken(&txn, &name, Some(&account_id), None).await? {
            return Ok(Err(invalid));
        }
        let color = if let Some(color) = color {
            color
        } else {
            let existing = Entity::find().count(&txn).await?;
            palette_color(usize::try_from(existing).unwrap_or(0))
        };
        let account = ActiveModel {
            name: ActiveValue::Set(name),
            account_id: ActiveValue::Set(account_id),
            color: ActiveValue::Set(color),
            regions: ActiveValue::Set(serde_json::json!(new.regions)),
            enabled: ActiveValue::Set(true),
            discovered_from: ActiveValue::Set(Some(new.source.as_str().to_string())),
            ..Default::default()
        }
        .insert(&txn)
        .await?;
        txn.commit().await?;
        Ok(Ok(account))
    }

    /// Renaming an account renames its stack, so its resources are re-labelled
    /// in the same transaction.
    ///
    /// # Errors
    ///
    /// On a DB error.
    pub async fn change(
        self,
        db: &DatabaseConnection,
        changes: &AccountChanges,
    ) -> ModelResult<Result<Self, Invalid>> {
        let validated = (|| {
            Ok::<_, Invalid>((
                validate_name(&changes.name)?,
                validate_color(&changes.color)?,
            ))
        })();
        let (name, color) = match validated {
            Ok(fields) => fields,
            Err(invalid) => return Ok(Err(invalid)),
        };
        if changes.regions.is_empty() {
            return Ok(Err(Invalid::Regions(
                "Add at least one region.".to_string(),
            )));
        }

        let txn = db.begin().await?;
        if let Some(invalid) = Self::taken(&txn, &name, None, Some(self.id)).await? {
            return Ok(Err(invalid));
        }
        if name != self.name {
            resources::Entity::update_many()
                .col_expr(resources::Column::Stack, Expr::value(name.clone()))
                .filter(resources::Column::AccountId.eq(self.account_id.as_str()))
                .exec(&txn)
                .await?;
        }
        let mut active = self.into_active_model();
        active.name = ActiveValue::Set(name);
        active.color = ActiveValue::Set(color);
        active.regions = ActiveValue::Set(serde_json::json!(changes.regions));
        let updated = active.update(&txn).await?;
        txn.commit().await?;
        Ok(Ok(updated))
    }

    /// Stops (or resumes) syncing the account. Its inventory is kept.
    ///
    /// # Errors
    ///
    /// On a DB error.
    pub async fn set_enabled(self, db: &DatabaseConnection, enabled: bool) -> ModelResult<Self> {
        let mut active = self.into_active_model();
        active.enabled = ActiveValue::Set(enabled);
        Ok(active.update(db).await?)
    }

    /// Removes the account and everything inventoried for it (history goes with
    /// the resources through the foreign key).
    ///
    /// # Errors
    ///
    /// On a DB error; nothing is removed in that case.
    pub async fn remove(self, db: &DatabaseConnection) -> ModelResult<u64> {
        let txn = db.begin().await?;
        let removed = resources::Entity::delete_many()
            .filter(resources::Column::AccountId.eq(self.account_id.as_str()))
            .exec(&txn)
            .await?
            .rows_affected;
        Entity::delete_by_id(self.id).exec(&txn).await?;
        txn.commit().await?;
        Ok(removed)
    }
}

impl ActiveModel {}

impl Entity {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slugify_makes_url_safe_stack_names() {
        assert_eq!(slugify("Maprium Prod (EU)"), "maprium-prod-eu");
        assert_eq!(slugify("  --dev__01--  "), "dev-01");
        assert_eq!(slugify("ÜberAccount"), "beraccount");
        assert_eq!(slugify("!!!"), "");
        assert_eq!(slugify(&"a".repeat(80)).len(), MAX_NAME_LENGTH);
    }

    #[test]
    fn account_ids_are_twelve_digits() {
        assert_eq!(
            validate_account_id(" 123456789012 "),
            Ok("123456789012".to_string())
        );
        for bad in [
            "12345678901",
            "1234567890123",
            "12345678901a",
            "",
            "１２３４５６７８９０１２",
        ] {
            assert_eq!(validate_account_id(bad), Err(Invalid::AccountId), "{bad}");
        }
    }

    #[test]
    fn regions_are_split_deduplicated_and_checked() {
        assert_eq!(
            parse_regions("eu-central-1, EU-WEST-1\nus-gov-east-1 eu-central-1"),
            Ok(vec![
                "eu-central-1".to_string(),
                "eu-west-1".to_string(),
                "us-gov-east-1".to_string()
            ])
        );
        assert!(parse_regions("  ,, ").is_err());
        assert!(parse_regions("europe").is_err());
        assert!(parse_regions("eu-central-x").is_err());
        assert!(parse_regions("eu--1").is_err());
    }

    #[test]
    fn reserved_and_empty_names_are_refused() {
        assert!(validate_name("all").is_err());
        assert!(validate_name("???").is_err());
        assert_eq!(validate_name("Dev 01"), Ok("dev-01".to_string()));
    }

    #[test]
    fn colors_cycle_through_the_palette() {
        assert_eq!(palette_color(0), palette_color(PALETTE.len()));
        assert_ne!(palette_color(0), palette_color(1));
        assert_eq!(validate_color(" #AABBCC "), Ok("#aabbcc".to_string()));
        assert!(validate_color("red").is_err());
        assert!(validate_color("#abc").is_err());
    }
}
