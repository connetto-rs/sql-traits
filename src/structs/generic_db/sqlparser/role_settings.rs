//! `ALTER ROLE ... SET` and `RESET`, and the session settings `SET ... FROM
//! CURRENT` reads.
//!
//! PostgreSQL keeps one `pg_db_role_setting` row per role, or every role, and
//! database, or every database, holding each setting's value as text. A
//! session starts from those rows and `postgresql.conf`, which the input never
//! shows, so the only session values known here are the ones the input sets.

use alloc::{
    borrow::Cow,
    string::{String, ToString},
    vec::Vec,
};

use sql_values::postgres::PgTimeZone;
use sqlparser::ast::{
    AlterRoleOperation, ConfigurationSet, ContextModifier, DiscardObject, DollarQuotedString, Expr,
    FunctionDefinitionSetParam, FunctionSetValue, Ident, ObjectName, ObjectNamePart,
    ResetStatement, Set, SetSessionAuthorizationParamKind, Statement, Value as SqlValue, XmlOption,
};

use super::{ParserDBBuilder, SessionRoles, parse_options::WrittenTimeZone, stored_role_name};
use crate::{
    errors::Error,
    structs::{
        RoleSetting,
        role_setting::{setting_search_path, setting_zone},
    },
    utils::{
        identifier_resolution::{SessionPrincipal, session_principal, stored_identifier},
        object_name::{require_static_object_name, reset_parameter, setting_value},
        quote_identifier::quote_identifier,
        search_path_text::printed_search_path,
    },
};

/// One setting's value as the session holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Held {
    name: String,
    value: Value,
}

/// A setting's value, with the zone PostgreSQL reads from a `TimeZone` one
/// and the schemas it reads from a `search_path` one.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Value {
    text: String,
    zone: Option<PgTimeZone>,
    search_path: Option<Vec<(String, bool)>>,
}

/// The values a session's own `SET` statements leave, as `SET ... FROM
/// CURRENT` reads them.
///
/// A setting is absent while its value is not known, because neither the
/// input nor the session's start set it. A `SET LOCAL` holds until its
/// transaction ends, a plain `SET` lasts past it, a `RESET` returns to the
/// value the session started with, and a rollback restores the catalog copy
/// carrying this state.
#[derive(Debug, Clone, Default)]
pub(super) struct SessionSettings {
    started: Vec<Held>,
    committed: Vec<Held>,
    local: Option<Vec<Held>>,
}

/// What one statement does to the session's settings.
#[derive(Clone)]
enum Change {
    /// Sets `name` to a known value, or to one the input leaves unknown.
    Set { name: String, value: Option<Value> },
    /// Returns `name` to the value the session started with.
    Reset { name: String },
    /// Returns every setting to the value the session started with.
    ResetAll,
}

impl SessionSettings {
    /// A session starting in the `TimeZone` `zone` names, and with every
    /// other setting unknown.
    pub(super) fn starting_in(zone: Option<WrittenTimeZone>) -> Self {
        let started: Vec<Held> = zone
            .into_iter()
            .map(|WrittenTimeZone { written, zone }| {
                Held {
                    name: "timezone".to_string(),
                    value: Value { text: written, zone: Some(zone), search_path: None },
                }
            })
            .collect();
        Self { committed: started.clone(), started, local: None }
    }

    /// The value `name` holds now, compared without case.
    fn current(&self, name: &str) -> Option<&Value> {
        self.local
            .as_ref()
            .unwrap_or(&self.committed)
            .iter()
            .find(|held| held.name.eq_ignore_ascii_case(name))
            .map(|held| &held.value)
    }

    /// The `TimeZone` the session runs in now, when known.
    pub(super) fn time_zone(&self) -> Option<&PgTimeZone> {
        self.current("timezone").and_then(|value| value.zone.as_ref())
    }

    /// The `DateStyle` the session runs under now, as PostgreSQL prints it,
    /// when known.
    pub(super) fn date_style(&self) -> Option<&str> {
        self.current("datestyle").map(|value| value.text.as_str())
    }

    /// Applies what `statement` does to the session's settings. A `SET
    /// LOCAL` outside a transaction changes nothing, as PostgreSQL only warns
    /// about it.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidTimeZone`] for a `TimeZone` setting PostgreSQL
    /// refuses.
    pub(super) fn apply(
        &mut self,
        statement: &Statement,
        in_transaction: bool,
        hex_strings_may_be_integers: bool,
    ) -> Result<(), Error> {
        let Some((change, local)) = change_of(statement, hex_strings_may_be_integers)? else {
            return Ok(());
        };
        if local {
            if in_transaction {
                let mut overlay = self.local.take().unwrap_or_else(|| self.committed.clone());
                change.apply_to(&mut overlay, &self.started);
                self.local = Some(overlay);
            }
            return Ok(());
        }
        // A plain `SET` inside a transaction also replaces what a `SET LOCAL`
        // holds until the transaction ends.
        if let Some(overlay) = &mut self.local {
            change.clone().apply_to(overlay, &self.started);
        }
        change.apply_to(&mut self.committed, &self.started);
        Ok(())
    }

    /// Drops what a `SET LOCAL` held, at the end of its transaction.
    pub(super) fn end_transaction(&mut self) {
        self.local = None;
    }
}

/// The change `statement` makes to the session's settings and whether it
/// wrote `LOCAL`.
fn change_of(
    statement: &Statement,
    hex_strings_may_be_integers: bool,
) -> Result<Option<(Change, bool)>, Error> {
    let set = |name: String, values: &[Expr]| -> Result<Change, Error> {
        if let [value] = values
            && is_keyword(value, "DEFAULT")
        {
            return Ok(Change::Reset { name });
        }
        let value = printed(&name, values, hex_strings_may_be_integers);
        let value = value.map(|text| valued(&name, text)).transpose()?;
        Ok(Change::Set { name, value })
    };
    let change = match statement {
        Statement::Set(Set::SingleAssignment { scope, hivevar: false, variable, values }) => {
            (set(setting_name(variable)?, values)?, *scope == Some(ContextModifier::Local))
        }
        Statement::Set(Set::SetTimeZone { local, value }) => {
            let reset = is_keyword(value, "LOCAL") || is_keyword(value, "DEFAULT");
            let name = "timezone".to_string();
            let change = if reset {
                Change::Reset { name }
            } else {
                set(name, core::slice::from_ref(value))?
            };
            (change, *local)
        }
        Statement::Discard { object_type: DiscardObject::ALL } => (Change::ResetAll, false),
        Statement::Reset(ResetStatement { reset }) => {
            let change = match reset_parameter(reset) {
                None => Change::ResetAll,
                Some(name) => Change::Reset { name: setting_name(&name)? },
            };
            (change, false)
        }
        _ => return Ok(None),
    };
    if let (Change::Reset { name }, _) = &change {
        check_resettable(name)?;
    }
    Ok(Some(change))
}

const UNRESETTABLE_SETTINGS: [&str; 3] =
    ["transaction_isolation", "transaction_read_only", "transaction_deferrable"];

/// Refuses returning the setting `name` to its default, as PostgreSQL does
/// for the settings it never resets, by `RESET` or by `SET ... DEFAULT`.
///
/// # Errors
///
/// Returns [`Error::UnresettableSetting`] for such a setting.
fn check_resettable(name: &str) -> Result<(), Error> {
    match UNRESETTABLE_SETTINGS.into_iter().find(|setting| name.eq_ignore_ascii_case(setting)) {
        Some(setting) => Err(Error::UnresettableSetting { setting: setting.to_string() }),
        None => Ok(()),
    }
}

/// Refuses returning the parameter `name` to its default, as
/// [`check_resettable`] does.
///
/// # Errors
///
/// Returns [`Error::UnresettableSetting`] for a setting PostgreSQL never
/// resets.
pub(super) fn check_resettable_parameter(name: &ObjectName) -> Result<(), Error> {
    match name.0.as_slice() {
        [ObjectNamePart::Identifier(part)] => check_resettable(&part.value),
        _ => Ok(()),
    }
}

/// Whether `value` is the unquoted keyword `keyword`, which sqlparser reads
/// as a bare name.
fn is_keyword(value: &Expr, keyword: &str) -> bool {
    matches!(value, Expr::Identifier(ident)
        if ident.quote_style.is_none() && ident.value.eq_ignore_ascii_case(keyword))
}

/// What `ALTER ROLE ... SET` assigns to one setting.
enum Assignment<'a> {
    /// `DEFAULT`, or a keyword form returning the setting to it.
    Default,
    /// `FROM CURRENT`.
    FromCurrent,
    /// The value list as written.
    Values(&'a [Expr]),
    /// The text a keyword form stores.
    Text(String),
}

/// The setting `config` assigns and what it assigns, each keyword form under
/// the setting name and value PostgreSQL's grammar gives it.
///
/// # Errors
///
/// Returns [`Error::IdentifierLookupError`] for a name part built at run time
/// and [`Error::NonLiteralSetting`] for a `SCHEMA` naming no string.
fn assignment<'a>(
    config: &'a ConfigurationSet,
    statement: &Statement,
) -> Result<(String, Assignment<'a>), Error> {
    let written = |value| Assignment::Values(core::slice::from_ref(value));
    let role = |role: &Ident| {
        Assignment::Text(stored_identifier(&role.value, role.quote_style.is_some()).into_owned())
    };
    let (name, assignment) = match config {
        ConfigurationSet::Parameter(FunctionDefinitionSetParam { name, value }) => {
            let assignment = match value {
                FunctionSetValue::Default => Assignment::Default,
                FunctionSetValue::FromCurrent => Assignment::FromCurrent,
                FunctionSetValue::Values(values) => Assignment::Values(values),
            };
            return Ok((setting_name(name)?, assignment));
        }
        ConfigurationSet::TimeZone(zone)
            if is_keyword(zone, "LOCAL") || is_keyword(zone, "DEFAULT") =>
        {
            ("timezone", Assignment::Default)
        }
        ConfigurationSet::TimeZone(zone) => ("timezone", written(zone)),
        ConfigurationSet::Schema(schema) => {
            let (SqlValue::SingleQuotedString(text)
            | SqlValue::EscapedStringLiteral(text)
            | SqlValue::UnicodeStringLiteral(text)
            | SqlValue::DollarQuotedString(DollarQuotedString { value: text, .. })) = &schema.value
            else {
                return Err(Error::NonLiteralSetting {
                    statement: statement.to_string(),
                    written_token: schema.to_string(),
                });
            };
            ("search_path", Assignment::Text(quote_identifier(text)))
        }
        ConfigurationSet::Names(None) => ("client_encoding", Assignment::Default),
        ConfigurationSet::Names(Some(encoding)) if is_keyword(encoding, "DEFAULT") => {
            ("client_encoding", Assignment::Default)
        }
        ConfigurationSet::Names(Some(encoding)) => ("client_encoding", written(encoding)),
        ConfigurationSet::Role(name) => ("role", role(name)),
        ConfigurationSet::SessionAuthorization(SetSessionAuthorizationParamKind::Default) => {
            ("session_authorization", Assignment::Default)
        }
        ConfigurationSet::SessionAuthorization(SetSessionAuthorizationParamKind::User(user)) => {
            ("session_authorization", role(user))
        }
        ConfigurationSet::XmlOption(option) => {
            let option = match option {
                XmlOption::Document => "DOCUMENT",
                XmlOption::Content => "CONTENT",
            };
            ("xmloption", Assignment::Text(option.to_string()))
        }
    };
    Ok((name.to_string(), assignment))
}

/// The text `statement` stores for the setting `name` set to `values`.
///
/// # Errors
///
/// Returns [`Error::NonLiteralSetting`] for a value PostgreSQL's grammar
/// refuses and [`Error::UnmodelledSettingList`] for a list of any setting but
/// `search_path`.
fn stored_text(
    name: &str,
    values: &[Expr],
    statement: &Statement,
    hex_strings_may_be_integers: bool,
) -> Result<String, Error> {
    if let Some(text) = printed(name, values, hex_strings_may_be_integers) {
        return Ok(text);
    }
    match values.iter().find(|value| literal(value, hex_strings_may_be_integers).is_none()) {
        Some(value) => {
            Err(Error::NonLiteralSetting {
                statement: statement.to_string(),
                written_token: crate::utils::setting_syntax::setting_syntax_token(value),
            })
        }
        None => {
            Err(Error::UnmodelledSettingList {
                statement: statement.to_string(),
                setting: name.to_string(),
            })
        }
    }
}

impl Change {
    fn apply_to(self, held: &mut Vec<Held>, started: &[Held]) {
        let (name, value) = match self {
            Self::ResetAll => {
                held.clear();
                held.extend_from_slice(started);
                return;
            }
            Self::Set { name, value } => (name, value),
            Self::Reset { name } => {
                let value = started
                    .iter()
                    .find(|kept| kept.name.eq_ignore_ascii_case(&name))
                    .map(|kept| kept.value.clone());
                (name, value)
            }
        };
        let position = held.iter().position(|kept| kept.name.eq_ignore_ascii_case(&name));
        match (position, value) {
            (Some(position), Some(value)) => held[position].value = value,
            (Some(position), None) => {
                held.remove(position);
            }
            (None, Some(value)) => held.push(Held { name, value }),
            (None, None) => {}
        }
    }
}

/// A setting's or a database's name, each part folded as PostgreSQL folds an
/// identifier.
///
/// # Errors
///
/// Returns [`Error::IdentifierLookupError`] for a part built at run time.
fn setting_name(name: &ObjectName) -> Result<String, Error> {
    require_static_object_name(name)?;
    let mut parts = name
        .0
        .iter()
        .filter_map(ObjectNamePart::as_ident)
        .map(|part| stored_identifier(&part.value, part.quote_style.is_some()));
    let mut joined = parts.next().map(Cow::into_owned).unwrap_or_default();
    for part in parts {
        joined.push('.');
        joined.push_str(&part);
    }
    Ok(joined)
}

/// A setting's value as PostgreSQL prints it, or [`None`] for an expression
/// its grammar refuses. A bare name folds its ASCII letters, as PostgreSQL's
/// scanner downcases an identifier, and every other value stays as written.
fn literal(value: &Expr, hex_strings_may_be_integers: bool) -> Option<String> {
    setting_value(value, hex_strings_may_be_integers)
        .map(|(text, exact)| if exact { text.into_owned() } else { text.to_ascii_lowercase() })
}

/// The text PostgreSQL stores for the setting `name` set to `values`, or
/// [`None`] for a value its grammar refuses and for a list of any setting
/// but `search_path`, whose quoting rules are not modelled.
fn printed(name: &str, values: &[Expr], hex_strings_may_be_integers: bool) -> Option<String> {
    if name.eq_ignore_ascii_case("search_path") {
        return printed_search_path(values, hex_strings_may_be_integers);
    }
    match values {
        [value] => literal(value, hex_strings_may_be_integers),
        _ => None,
    }
}

/// `text` as the value of the setting `name`, carrying the zone of a
/// `TimeZone` setting, refused when PostgreSQL refuses that zone, and the
/// schemas of a `search_path` one.
fn valued(name: &str, text: String) -> Result<Value, Error> {
    Ok(Value {
        zone: setting_zone(name, &text)?,
        search_path: setting_search_path(name, &text)?,
        text,
    })
}

/// Records what an `ALTER ROLE ... SET` or `RESET` statement leaves in
/// `pg_db_role_setting`, returning whether `statement` was one.
///
/// `ALL` unquoted names every role, and `CURRENT_USER`, `CURRENT_ROLE` and
/// `SESSION_USER` the role the session runs as. A role the input never
/// created is kept under the name it was set on, as Supabase's platform roles
/// are.
///
/// # Errors
///
/// Returns [`Error::NonLiteralSetting`] for a value PostgreSQL's grammar
/// refuses, [`Error::UnknownCurrentSetting`] for `FROM CURRENT` on a value the
/// input leaves unknown, [`Error::InvalidTimeZone`] for a `TimeZone` setting
/// PostgreSQL refuses and [`Error::UnnamedSessionRoleSetting`] for a session
/// role the input never names.
pub(super) fn alter_role(
    builder: &mut ParserDBBuilder,
    session_roles: &SessionRoles,
    session_settings: &SessionSettings,
    statement: &Statement,
    hex_strings_may_be_integers: bool,
) -> Result<bool, Error> {
    let database = |in_database: &Option<ObjectName>| in_database.as_ref().map(setting_name);
    match statement {
        Statement::AlterRole {
            name: role,
            operation: AlterRoleOperation::Set { config, in_database },
        } => {
            let role = setting_role(role, session_roles, statement)?;
            let (name, assignment) = assignment(config, statement)?;
            let database = database(in_database).transpose()?;
            let value = match assignment {
                Assignment::Default => {
                    let entries = builder.role_settings_mut();
                    check_stored_resettable(entries, role.as_deref(), database.as_deref(), &name)?;
                    None
                }
                Assignment::FromCurrent => {
                    let Some(value) = session_settings.current(&name) else {
                        return Err(Error::UnknownCurrentSetting {
                            setting: name,
                            statement: statement.to_string(),
                        });
                    };
                    Some(value.clone())
                }
                Assignment::Values(values) => {
                    let text = stored_text(&name, values, statement, hex_strings_may_be_integers)?;
                    Some(valued(&name, text)?)
                }
                Assignment::Text(text) => Some(valued(&name, text)?),
            };
            let entries = builder.role_settings_mut();
            let position = entries.iter().position(|entry| {
                entry.is_keyed(role.as_deref(), database.as_deref()) && entry.is_named(&name)
            });
            match (position, value) {
                (Some(position), Some(Value { text, zone, search_path })) => {
                    let entry = &mut entries[position];
                    entry.value = text;
                    entry.zone = zone;
                    entry.search_path = search_path;
                }
                (Some(position), None) => {
                    entries.remove(position);
                }
                (None, Some(Value { text, zone, search_path })) => {
                    entries.push(RoleSetting {
                        role,
                        database,
                        name,
                        value: text,
                        zone,
                        search_path,
                    });
                }
                (None, None) => {}
            }
        }
        Statement::AlterRole {
            name: role,
            operation: AlterRoleOperation::Reset { config_name, in_database },
        } => {
            let role = setting_role(role, session_roles, statement)?;
            let database = database(in_database).transpose()?;
            let name = reset_parameter(config_name).map(|name| setting_name(&name)).transpose()?;
            let entries = builder.role_settings_mut();
            if let Some(name) = &name {
                check_stored_resettable(entries, role.as_deref(), database.as_deref(), name)?;
            }
            entries.retain(|entry| {
                !(entry.is_keyed(role.as_deref(), database.as_deref())
                    && name.as_deref().is_none_or(|name| entry.is_named(name)))
            });
        }
        _ => return Ok(false),
    }
    Ok(true)
}

/// Refuses returning the setting `name` of `role` in `database` to its
/// default where `pg_db_role_setting` holds a row for that role and database,
/// the one case in which PostgreSQL checks the setting.
///
/// # Errors
///
/// Returns [`Error::UnresettableSetting`] for a setting PostgreSQL never
/// resets.
fn check_stored_resettable(
    entries: &[RoleSetting],
    role: Option<&str>,
    database: Option<&str>,
    name: &str,
) -> Result<(), Error> {
    if entries.iter().any(|entry| entry.is_keyed(role, database)) {
        check_resettable(name)?;
    }
    Ok(())
}

/// The stored name of the role `ALTER ROLE` names, [`None`] for `ALL`.
fn setting_role(
    role: &Ident,
    session_roles: &SessionRoles,
    statement: &Statement,
) -> Result<Option<String>, Error> {
    let quoted = role.quote_style.is_some();
    if !quoted && role.value.eq_ignore_ascii_case("ALL") {
        return Ok(None);
    }
    let named = match session_principal(&role.value, quoted) {
        Some(SessionPrincipal::CurrentUser) => session_roles.creating_role(),
        Some(SessionPrincipal::SessionUser) => session_roles.session_role(),
        None => return Ok(Some(stored_role_name(role))),
    };
    named
        .map(|named| Some(named.to_string()))
        .ok_or_else(|| Error::UnnamedSessionRoleSetting { statement: statement.to_string() })
}

/// Moves the entries of the role stored as `old` to `new`, as PostgreSQL keys
/// them by the role's oid.
pub(super) fn rename_role(builder: &mut ParserDBBuilder, old: &Ident, new: &Ident) {
    let old = stored_role_name(old);
    let new = stored_role_name(new);
    for entry in builder.role_settings_mut() {
        if entry.role.as_deref() == Some(old.as_str()) {
            entry.role = Some(new.clone());
        }
    }
}

/// Removes the entries of a dropped role, as `DROP ROLE` deletes its rows.
pub(super) fn drop_role(builder: &mut ParserDBBuilder, role: &Ident) {
    let role = stored_role_name(role);
    builder.role_settings_mut().retain(|entry| entry.role.as_deref() != Some(role.as_str()));
}
