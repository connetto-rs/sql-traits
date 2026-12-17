//! One `ALTER ROLE ... SET` entry, keyed as `pg_db_role_setting` keys it.

use alloc::{string::String, vec::Vec};

use sql_values::postgres::PgTimeZone;

use crate::{errors::Error, utils::search_path_text::split_search_path};

/// The value a role, or every role, starts a session with in one database, or
/// in every database, as `ALTER ROLE { name | ALL } [IN DATABASE d] SET`
/// leaves it.
///
/// An entry for every role in one database is the one `ALTER DATABASE d SET`
/// writes too.
///
/// # Example
///
/// ```rust
/// use sql_traits::prelude::*;
/// use sqlparser::dialect::PostgreSqlDialect;
///
/// # fn main() -> Result<(), sql_traits::errors::Error> {
/// let db = ParserDB::parse(
///     &PostgreSqlDialect {},
///     "CREATE ROLE reader;
///      ALTER ROLE reader IN DATABASE app SET TimeZone = 'Europe/Rome';
///      ALTER ROLE ALL SET statement_timeout = '8s';",
/// )?;
/// let entries: Vec<_> = db.role_settings().collect();
///
/// assert_eq!(entries[0].role(), Some("reader"));
/// assert_eq!(entries[0].database(), Some("app"));
/// assert!(entries[0].is_named("timezone"));
/// assert_eq!(entries[0].value(), "Europe/Rome");
///
/// assert_eq!(entries[1].role(), None);
/// assert_eq!(entries[1].database(), None);
/// assert_eq!(entries[1].value(), "8s");
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RoleSetting {
    pub(crate) role: Option<String>,
    pub(crate) database: Option<String>,
    pub(crate) name: String,
    pub(crate) value: String,
    pub(crate) zone: Option<PgTimeZone>,
    pub(crate) search_path: Option<Vec<(String, bool)>>,
}

impl RoleSetting {
    /// The entry setting `name` to `value` for `role`, or every role when
    /// [`None`], in `database`, or every database when [`None`], as one
    /// `pg_db_role_setting` row holds it.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidTimeZone`] for a `TimeZone` entry whose value
    /// PostgreSQL refuses, as [`PgTimeZone::parse`] reads it, and
    /// [`Error::InvalidSearchPath`] for a `search_path` entry that is not a
    /// list of schemas as PostgreSQL prints one, such as `"$user", public`.
    ///
    /// # Example
    ///
    /// ```rust
    /// use sql_traits::prelude::*;
    ///
    /// # fn main() -> Result<(), sql_traits::errors::Error> {
    /// let setting = RoleSetting::new(Some("reader".into()), None, "TimeZone", "Europe/Rome")?;
    ///
    /// assert_eq!(setting.role(), Some("reader"));
    /// assert_eq!(setting.database(), None);
    /// assert!(setting.is_named("timezone"));
    /// assert!(RoleSetting::new(None, None, "TimeZone", "bogus").is_err());
    /// assert!(RoleSetting::new(None, None, "search_path", "\"$user\", public").is_ok());
    /// assert!(RoleSetting::new(None, None, "search_path", "api,").is_err());
    /// # Ok(())
    /// # }
    /// ```
    pub fn new(
        role: Option<String>,
        database: Option<String>,
        name: impl Into<String>,
        value: impl Into<String>,
    ) -> Result<Self, Error> {
        let (name, value) = (name.into(), value.into());
        let zone = setting_zone(&name, &value)?;
        let search_path = setting_search_path(&name, &value)?;
        Ok(Self { role, database, name, value, zone, search_path })
    }

    /// The role the entry applies to, by the name PostgreSQL stores, or
    /// [`None`] for every role.
    #[must_use]
    pub fn role(&self) -> Option<&str> {
        self.role.as_deref()
    }

    /// The database the entry applies in, by the name PostgreSQL stores, or
    /// [`None`] for every database.
    #[must_use]
    pub fn database(&self) -> Option<&str> {
        self.database.as_deref()
    }

    /// The setting's name, as [`RoleSetting::new`] was given it, or folded
    /// as PostgreSQL folds an identifier when read from SQL text.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Whether the entry sets `name`, compared without case as PostgreSQL
    /// compares setting names.
    #[must_use]
    pub fn is_named(&self, name: &str) -> bool {
        self.name.eq_ignore_ascii_case(name)
    }

    /// The value, as PostgreSQL prints it after `name=` in `setconfig`.
    #[must_use]
    pub fn value(&self) -> &str {
        &self.value
    }

    /// Whether the entry has the key of one `pg_db_role_setting` row.
    pub(crate) fn is_keyed(&self, role: Option<&str>, database: Option<&str>) -> bool {
        self.role.as_deref() == role && self.database.as_deref() == database
    }

    /// The zone a `TimeZone` entry sets, as [`PgTimeZone::parse`] reads its
    /// value, or [`None`] for an entry of another name.
    pub(crate) fn time_zone(&self) -> Option<&PgTimeZone> {
        self.zone.as_ref()
    }

    /// The schemas a `search_path` entry lists, each as stored and whether
    /// it was quoted, or [`None`] for an entry of another name.
    pub(crate) fn search_path(&self) -> Option<&[(String, bool)]> {
        self.search_path.as_deref()
    }
}

/// The zone PostgreSQL reads from `value` when `name` is `TimeZone`, or
/// [`None`] for a setting of another name.
///
/// # Errors
///
/// Returns [`Error::InvalidTimeZone`] for a zone PostgreSQL refuses.
pub(crate) fn setting_zone(name: &str, value: &str) -> Result<Option<PgTimeZone>, Error> {
    if !name.eq_ignore_ascii_case("timezone") {
        return Ok(None);
    }
    PgTimeZone::parse(value)
        .map(Some)
        .map_err(|reason| Error::InvalidTimeZone { value: value.into(), reason })
}

/// The schemas PostgreSQL reads from `value` when `name` is `search_path`, or
/// [`None`] for a setting of another name.
///
/// # Errors
///
/// Returns [`Error::InvalidSearchPath`] for a value PostgreSQL refuses as
/// list syntax.
pub(crate) fn setting_search_path(
    name: &str,
    value: &str,
) -> Result<Option<Vec<(String, bool)>>, Error> {
    if !name.eq_ignore_ascii_case("search_path") {
        return Ok(None);
    }
    split_search_path(value)
        .map(Some)
        .ok_or_else(|| Error::InvalidSearchPath { value: value.into() })
}
