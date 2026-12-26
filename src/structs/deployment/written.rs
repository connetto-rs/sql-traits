//! A [`Deployment`] and its [`SessionSetting`]s as the keys a person writes
//! them with, read back through the constructors that validate them.

use alloc::{string::String, vec::Vec};
use core::fmt::Display;

use serde::{Deserialize, Deserializer, Serialize, Serializer, de::Error};
use sqlparser::ast::Expr;

use super::{
    Deployment, JsonField, RowImplication, SessionSetting, SettingContent, SettingPresence,
    SettingValue,
};

/// A [`Deployment`] as read, one key per input of [`Deployment::new`] and of
/// each builder method, a builder's key absent when it is not called.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReadDeployment {
    login_role: String,
    acting_roles: Vec<String>,
    #[serde(default)]
    settings: Vec<SessionSetting>,
    database: Option<String>,
    default_time_zone: Option<String>,
    search_path: Option<String>,
    #[serde(default)]
    acting_role_settings: bool,
    #[serde(default)]
    sets_within: Vec<(String, String)>,
    #[serde(default)]
    row_implications: Vec<ReadImplication>,
    #[serde(default)]
    set_together: Vec<Vec<String>>,
    #[serde(default)]
    functions_touching_no_table: Vec<String>,
}

/// A [`Deployment`] as written, with the keys of [`ReadDeployment`].
#[derive(Serialize)]
struct WrittenDeployment<'d> {
    login_role: &'d str,
    acting_roles: &'d [String],
    settings: &'d [SessionSetting],
    #[serde(skip_serializing_if = "Option::is_none")]
    database: Option<&'d str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    default_time_zone: Option<&'d str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    search_path: Option<&'d str>,
    #[serde(skip_serializing_if = "core::ops::Not::not")]
    acting_role_settings: bool,
    #[serde(skip_serializing_if = "<[_]>::is_empty", serialize_with = "spelled_pairs")]
    sets_within: &'d [(Expr, Expr)],
    #[serde(skip_serializing_if = "<[_]>::is_empty")]
    row_implications: &'d [RowImplication],
    #[serde(skip_serializing_if = "SetTogether::is_empty")]
    set_together: SetTogether<'d>,
    #[serde(skip_serializing_if = "<[_]>::is_empty")]
    functions_touching_no_table: &'d [String],
}

impl Serialize for Deployment {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        WrittenDeployment {
            login_role: &self.login_role,
            acting_roles: &self.acting_roles,
            settings: &self.settings,
            database: self.database(),
            default_time_zone: self.default_time_zone(),
            search_path: self.search_path(),
            acting_role_settings: self.acting_role_settings,
            sets_within: &self.sets_within,
            row_implications: &self.row_implications,
            set_together: SetTogether { settings: &self.settings, groups: &self.set_together },
            functions_touching_no_table: &self.functions_touching_no_table,
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for Deployment {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let read = ReadDeployment::deserialize(deserializer)?;
        let built = Deployment::new(read.login_role, read.acting_roles, read.settings);
        let mut deployment = built.map_err(D::Error::custom)?;
        if let Some(database) = read.database {
            deployment = deployment.connected_to(database);
        }
        if let Some(zone) = read.default_time_zone {
            deployment = deployment.with_default_time_zone(zone).map_err(D::Error::custom)?;
        }
        if let Some(path) = read.search_path {
            deployment = deployment.with_search_path(path).map_err(D::Error::custom)?;
        }
        if read.acting_role_settings {
            deployment = deployment.with_acting_role_settings();
        }
        for (narrower, wider) in &read.sets_within {
            deployment = deployment.with_set_within(narrower, wider).map_err(D::Error::custom)?;
        }
        for ReadImplication { schema, table, condition, implied } in read.row_implications {
            deployment = deployment
                .with_row_implication(schema, table, &condition, &implied)
                .map_err(D::Error::custom)?;
        }
        for names in read.set_together {
            deployment = deployment.with_settings_set_together(names).map_err(D::Error::custom)?;
        }
        Ok(deployment.with_functions_touching_no_table(read.functions_touching_no_table))
    }
}

/// A [`RowImplication`] as read, its conditions as SQL texts.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReadImplication {
    schema: String,
    table: String,
    condition: String,
    implied: String,
}

/// A [`RowImplication`] as written, with the keys of [`ReadImplication`].
#[derive(Serialize)]
struct WrittenImplication<'i> {
    schema: &'i str,
    table: &'i str,
    condition: Spelled<'i, Expr>,
    implied: Spelled<'i, Expr>,
}

impl Serialize for RowImplication {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        WrittenImplication {
            schema: &self.schema,
            table: &self.table,
            condition: Spelled(&self.condition),
            implied: Spelled(&self.implied),
        }
        .serialize(serializer)
    }
}

/// A [`SessionSetting`] as read, holding exactly one of `value` and `json`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReadSetting {
    name: String,
    value: Option<SettingValue>,
    json: Option<Vec<JsonField>>,
    #[serde(default)]
    may_be_unset: bool,
    absent_value: Option<String>,
}

/// A [`SessionSetting`] as written, with the keys of [`ReadSetting`].
#[derive(Serialize)]
struct WrittenSetting<'s> {
    name: &'s str,
    #[serde(skip_serializing_if = "Option::is_none")]
    value: Option<&'s SettingValue>,
    #[serde(skip_serializing_if = "Option::is_none")]
    json: Option<&'s [JsonField]>,
    #[serde(skip_serializing_if = "core::ops::Not::not")]
    may_be_unset: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    absent_value: Option<&'s str>,
}

impl Serialize for SessionSetting {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let (value, json) = match &self.content {
            SettingContent::Value(value) => (Some(value), None),
            SettingContent::Json(fields) => (None, Some(fields.as_slice())),
        };
        let may_be_unset = self.presence == SettingPresence::MayBeUnset;
        WrittenSetting {
            name: &self.name,
            value,
            json,
            may_be_unset,
            absent_value: self.absent_value.as_deref(),
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for SessionSetting {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let read = ReadSetting::deserialize(deserializer)?;
        let declared = match (read.value, read.json) {
            (Some(value), None) => SessionSetting::value(read.name, value),
            (None, Some(fields)) => SessionSetting::json(read.name, fields),
            _ => {
                return Err(D::Error::custom(format_args!(
                    "setting `{}` needs exactly one of `value` and `json`",
                    read.name
                )));
            }
        };
        let setting = declared.map_err(D::Error::custom)?;
        let setting = if read.may_be_unset { setting.may_be_unset() } else { setting };
        Ok(match read.absent_value {
            Some(text) => setting.with_absent_value(text),
            None => setting,
        })
    }
}

/// A [`JsonField`] as read.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReadField {
    path: Vec<String>,
    value: SettingValue,
}

/// A [`JsonField`] as written, with the keys of [`ReadField`].
#[derive(Serialize)]
struct WrittenField<'f> {
    path: &'f [String],
    value: &'f SettingValue,
}

impl Serialize for JsonField {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        WrittenField { path: &self.path, value: &self.value }.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for JsonField {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let read = ReadField::deserialize(deserializer)?;
        JsonField::new(read.path, read.value).map_err(D::Error::custom)
    }
}

/// The groups of settings set together, each written as its settings' names.
struct SetTogether<'d> {
    settings: &'d [SessionSetting],
    groups: &'d [Vec<usize>],
}

impl SetTogether<'_> {
    /// Whether no group is declared.
    fn is_empty(&self) -> bool {
        self.groups.is_empty()
    }
}

impl Serialize for SetTogether<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(
            self.groups.iter().map(|group| Group { settings: self.settings, positions: group }),
        )
    }
}

/// One group of settings set together, written as its settings' names.
struct Group<'d> {
    settings: &'d [SessionSetting],
    positions: &'d [usize],
}

impl Serialize for Group<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(self.positions.iter().map(|&position| &self.settings[position].name))
    }
}

/// Writes each declared pair of sets as the SQL texts of its expressions.
fn spelled_pairs<S: Serializer>(pairs: &&[(Expr, Expr)], serializer: S) -> Result<S::Ok, S::Error> {
    serializer
        .collect_seq(pairs.iter().map(|(narrower, wider)| (Spelled(narrower), Spelled(wider))))
}

/// A value written as its [`Display`] text.
struct Spelled<'v, T>(&'v T);

impl<T: Display> Serialize for Spelled<'_, T> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self.0)
    }
}
