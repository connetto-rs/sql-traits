//! Options controlling how SQL text is turned into a [`ParserDB`].

use alloc::{string::String, vec::Vec};
#[cfg(feature = "std")]
use std::path::Path;

use sql_values::postgres::PgTimeZone;
use sqlparser::ast::Statement;

use crate::{
    errors::Error,
    impls::ParserDialect,
    structs::{IdentifierCase, ParserDB, ParserDBIngestor, PostgresCatalog},
};

/// How an access control statement is resolved against the objects the parsed
/// input creates.
///
/// Governs `GRANT`, `REVOKE`, `CREATE POLICY` and the attribute forms of
/// `ALTER ROLE`, all of which name a role, and which a schema dump or a
/// migration against platform roles leaves unresolved for the same reason.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum AccessResolution {
    /// Every role and every access target must be created by the same input.
    ///
    /// A grant or a revoke naming an absent role or table, a policy applying
    /// to an absent role, and an `ALTER ROLE` changing the attributes of an
    /// absent role each abort the parse. This is the default.
    #[default]
    ClosedWorld,
    /// Grants, revokes, policies and `ALTER ROLE` attribute changes may name
    /// roles, and grants and revokes may name tables, that the input does not
    /// create.
    ///
    /// Roles are cluster objects that `pg_dump` does not emit, so a dump of a
    /// schema carrying a single grant or policy has no `CREATE ROLE` to resolve
    /// against. Under this setting the statement is recorded as written. Ask
    /// [`ParserDB::unresolved_access_references`] what failed to resolve, or
    /// [`ParserDB::validate_access_targets`] to enforce closure once the whole
    /// input is in.
    OpenWorld,
}

/// Configuration for the [`ParserDB`] constructors.
///
/// The defaults reproduce the plain [`ParserDB::parse`] behaviour, so an
/// option only ever has to be named to depart from it.
///
/// # Example
///
/// ```rust
/// use sql_traits::prelude::*;
/// use sqlparser::dialect::PostgreSqlDialect;
///
/// // `app` is provisioned outside this schema, so nothing creates it here.
/// let sql = "CREATE TABLE docs (id uuid PRIMARY KEY);
///            GRANT SELECT ON docs TO app;";
///
/// assert!(ParserDB::<PostgreSqlDialect>::parse(sql).is_err());
///
/// let db = ParseOptions::default()
///     .with_access_resolution(AccessResolution::OpenWorld)
///     .parse::<PostgreSqlDialect>(sql)?;
/// assert_eq!(db.table_grants().count(), 1);
/// # Ok::<(), sql_traits::errors::Error>(())
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ParseOptions {
    access_resolution: AccessResolution,
    postgres_catalog: PostgresCatalog,
    identifier_case: Option<IdentifierCase>,
    session_role: Option<String>,
    session_time_zone: Option<WrittenTimeZone>,
}

/// A `TimeZone` setting as written, with the zone PostgreSQL reads from it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) struct WrittenTimeZone {
    pub(super) written: String,
    pub(super) zone: PgTimeZone,
}

/// The settings of a [`ParseOptions`] that ingestion takes apart.
pub(super) struct IngestionParts {
    pub(super) access_resolution: AccessResolution,
    pub(super) postgres_catalog: PostgresCatalog,
    pub(super) identifier_case: Option<IdentifierCase>,
    pub(super) session_role: Option<String>,
    pub(super) session_time_zone: Option<WrittenTimeZone>,
}

impl Default for ParseOptions {
    fn default() -> Self {
        Self {
            access_resolution: AccessResolution::ClosedWorld,
            postgres_catalog: PostgresCatalog::default(),
            identifier_case: None,
            session_role: None,
            session_time_zone: None,
        }
    }
}

impl ParseOptions {
    /// Sets how grants resolve against the objects the input creates.
    #[must_use]
    #[inline]
    pub fn with_access_resolution(mut self, access_resolution: AccessResolution) -> Self {
        self.access_resolution = access_resolution;
        self
    }

    /// Sets the PostgreSQL catalog used for collation and type validation.
    #[must_use]
    #[inline]
    pub fn with_postgres_catalog(mut self, postgres_catalog: PostgresCatalog) -> Self {
        self.postgres_catalog = postgres_catalog;
        self
    }

    /// Sets the comparison deciding whether a creation takes a name the input
    /// already holds.
    ///
    /// Without one, a parse takes its dialect's engine's rule,
    /// [`IdentifierCase::Folded`] for SQLite and [`IdentifierCase::AsWritten`],
    /// PostgreSQL's, for every other dialect. This states the rule where a
    /// server setting no DDL carries decides it. [`IdentifierCase::Folded`] is
    /// MySQL's with `lower_case_table_names` at 1 or 2, and
    /// [`IdentifierCase::Exact`] is MySQL's with that setting at 0, where
    /// `docs` and `Docs` are two tables.
    ///
    /// # Example
    ///
    /// ```rust
    /// use sql_traits::prelude::*;
    /// use sqlparser::dialect::SQLiteDialect;
    ///
    /// let sql = "CREATE TABLE docs (id INT); CREATE TABLE \"Docs\" (id INT);";
    ///
    /// // SQLite reads them as one name and refuses the second.
    /// assert!(ParserDB::<SQLiteDialect>::parse(sql).is_err());
    ///
    /// // PostgreSQL keeps the quoted spelling apart, and accepts both.
    /// let db = ParseOptions::default()
    ///     .with_identifier_case(IdentifierCase::AsWritten)
    ///     .parse::<SQLiteDialect>(sql)?;
    /// assert_eq!(db.tables().count(), 2);
    /// # Ok::<(), sql_traits::errors::Error>(())
    /// ```
    #[must_use]
    #[inline]
    pub fn with_identifier_case(mut self, case: IdentifierCase) -> Self {
        self.identifier_case = Some(case);
        self
    }

    /// Sets the role the input runs as, by the name it is stored under.
    ///
    /// Migrations are applied as a role no statement names, so this states
    /// it. Every object created before a `SET ROLE` or `SET SESSION
    /// AUTHORIZATION` moves away from it is owned by this role and takes the
    /// defaults `ALTER DEFAULT PRIVILEGES FOR ROLE` gives it, a policy created
    /// `TO CURRENT_USER` or `TO SESSION_USER` then applies to this role, and
    /// `RESET SESSION AUTHORIZATION` comes back to it. Without one, that role
    /// is unnamed, what it creates has no owner and such a policy keeps its
    /// keyword.
    ///
    /// # Example
    ///
    /// ```rust
    /// use sql_traits::prelude::*;
    /// use sqlparser::dialect::PostgreSqlDialect;
    ///
    /// let sql = "CREATE ROLE postgres;
    ///            CREATE ROLE anon;
    ///            ALTER DEFAULT PRIVILEGES FOR ROLE postgres GRANT SELECT ON TABLES TO anon;
    ///            CREATE TABLE docs (id INT);";
    ///
    /// let db =
    ///     ParseOptions::default().with_session_role("postgres").parse::<PostgreSqlDialect>(sql)?;
    /// let docs =
    ///     db.table_by_target(TargetName::new("docs", false), IdentifierCase::AsWritten)?.unwrap();
    /// assert_eq!(docs.owner(&db)?, Some("postgres"));
    /// assert!(docs.privileges(db.role("anon").unwrap(), &db)?.select.on_table());
    /// # Ok::<(), Box<dyn core::error::Error>>(())
    /// ```
    #[must_use]
    #[inline]
    pub fn with_session_role(mut self, role: impl Into<String>) -> Self {
        self.session_role = Some(role.into());
        self
    }

    /// Sets the `TimeZone` the session running the input starts in, as
    /// PostgreSQL reads `zone`.
    ///
    /// A migration's session takes its zone from the server's configuration
    /// and the settings of the role it logs in as, which no statement shows,
    /// so this states it. PostgreSQL reads a `timestamptz` or `timetz` literal
    /// of a policy in that zone when it creates the policy, until a `SET TIME
    /// ZONE` of the input replaces it, and `RESET TIME ZONE` comes back to
    /// it. Without one, such a literal answers
    /// [`LookupError::PolicyLiteralUnreadable`](crate::errors::LookupError::PolicyLiteralUnreadable)
    /// until the input sets a zone.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidTimeZone`] for a zone PostgreSQL refuses.
    ///
    /// # Example
    ///
    /// ```rust
    /// use sql_traits::prelude::*;
    /// use sqlparser::dialect::PostgreSqlDialect;
    ///
    /// let sql = "CREATE TABLE docs (expires TIMESTAMPTZ);
    ///            CREATE POLICY current ON docs USING (expires > '2026-01-01 12:00');";
    ///
    /// let db = ParseOptions::default()
    ///     .with_session_time_zone("Europe/Rome")?
    ///     .parse::<PostgreSqlDialect>(sql)?;
    /// let policy = db.policies().next().unwrap();
    /// let using = policy.using_expression(&db)?.unwrap();
    /// assert_eq!(using.to_string(), "expires > '2026-01-01 11:00:00+00'::TIMESTAMP WITH TIME ZONE");
    /// # Ok::<(), sql_traits::errors::Error>(())
    /// ```
    pub fn with_session_time_zone(mut self, zone: impl Into<String>) -> Result<Self, Error> {
        let written = zone.into();
        match PgTimeZone::parse(&written) {
            Ok(zone) => {
                self.session_time_zone = Some(WrittenTimeZone { written, zone });
                Ok(self)
            }
            Err(reason) => Err(Error::InvalidTimeZone { value: written, reason }),
        }
    }

    /// Returns the comparison a creation takes a name under, [`None`] when
    /// the parse's dialect decides it.
    #[must_use]
    #[inline]
    pub const fn identifier_case(&self) -> Option<IdentifierCase> {
        self.identifier_case
    }

    /// Returns how grants resolve against the objects the input creates.
    #[must_use]
    #[inline]
    pub const fn access_resolution(&self) -> AccessResolution {
        self.access_resolution
    }

    /// Returns the PostgreSQL catalog used for collation and type validation.
    #[must_use]
    #[inline]
    pub const fn postgres_catalog(&self) -> &PostgresCatalog {
        &self.postgres_catalog
    }

    /// Returns the owned settings used during ingestion.
    pub(super) fn into_parts(self) -> IngestionParts {
        IngestionParts {
            access_resolution: self.access_resolution,
            postgres_catalog: self.postgres_catalog,
            identifier_case: self.identifier_case,
            session_role: self.session_role,
            session_time_zone: self.session_time_zone,
        }
    }

    /// Starts statement-by-statement ingestion under these options.
    ///
    /// # Example
    ///
    /// ```rust
    /// use sql_traits::prelude::*;
    /// use sqlparser::{dialect::PostgreSqlDialect, parser::Parser};
    ///
    /// let statements =
    ///     Parser::parse_sql(&PostgreSqlDialect {}, "CREATE TABLE docs (id uuid PRIMARY KEY);")?;
    /// let mut input = ParseOptions::default().ingestor::<PostgreSqlDialect>("docs".to_string());
    /// for statement in statements {
    ///     input = input.apply_statement(statement)?;
    /// }
    /// assert!(
    ///     input
    ///         .snapshot()
    ///         .table_by_target(TargetName::new("docs", false), IdentifierCase::AsWritten)?
    ///         .is_some()
    /// );
    /// # Ok::<(), sql_traits::errors::Error>(())
    /// ```
    #[must_use]
    pub fn ingestor<D: ParserDialect>(self, catalog_name: String) -> ParserDBIngestor<D> {
        self.ingestor_with_dialect(catalog_name, D::default())
    }

    /// Starts statement-by-statement ingestion under these options and the
    /// dialect value `dialect`.
    #[must_use]
    pub fn ingestor_with_dialect<D: ParserDialect>(
        self,
        catalog_name: String,
        dialect: D,
    ) -> ParserDBIngestor<D> {
        ParserDBIngestor::with_dialect(catalog_name, dialect, self)
    }

    /// Parses SQL under these options using the specified dialect.
    ///
    /// See [`ParserDB::parse`], which this method configures.
    ///
    /// # Errors
    ///
    /// Returns an error if the SQL cannot be parsed or if there are validation
    /// errors.
    ///
    /// # Example
    ///
    /// ```rust
    /// use sql_traits::prelude::*;
    /// use sqlparser::dialect::PostgreSqlDialect;
    ///
    /// // `pg_dump` emits a revoke like this for a function whose default
    /// // execute privilege was withdrawn, naming a role it never creates.
    /// let sql = "CREATE FUNCTION f() RETURNS integer AS $$ SELECT 1 $$ LANGUAGE sql;
    ///            REVOKE ALL ON FUNCTION f() FROM app;";
    ///
    /// assert!(ParserDB::<PostgreSqlDialect>::parse(sql).is_err());
    ///
    /// let db = ParseOptions::default()
    ///     .with_access_resolution(AccessResolution::OpenWorld)
    ///     .parse::<PostgreSqlDialect>(sql)?;
    /// // `app` held no grant of its own, so subtracting it changes nothing.
    /// let f = db.function_by_target(TargetName::new("f", false), IdentifierCase::AsWritten)?;
    /// assert_eq!(f.expect("f exists").is_executable_by_public(&db), Ok(true));
    /// # Ok::<(), sql_traits::errors::Error>(())
    /// ```
    pub fn parse<D: ParserDialect>(self, sql: &str) -> Result<ParserDB<D>, Error> {
        self.parse_with_dialect(sql, D::default())
    }

    /// Parses SQL under these options and the dialect value `dialect`.
    ///
    /// # Errors
    ///
    /// Returns an error if the SQL cannot be parsed or if there are validation
    /// errors.
    pub fn parse_with_dialect<D: ParserDialect>(
        self,
        sql: &str,
        dialect: D,
    ) -> Result<ParserDB<D>, Error> {
        ParserDB::<D>::parse_with_options(sql, dialect, self)
    }

    /// Builds a [`ParserDB`] from already parsed statements under these
    /// options.
    ///
    /// See [`ParserDB::from_statements`], which this method configures.
    ///
    /// # Errors
    ///
    /// Returns an error if validation fails.
    ///
    /// # Example
    ///
    /// ```rust
    /// use sql_traits::prelude::*;
    /// use sqlparser::{dialect::PostgreSqlDialect, parser::Parser};
    ///
    /// let statements = Parser::parse_sql(
    ///     &PostgreSqlDialect {},
    ///     "CREATE TABLE docs (id uuid PRIMARY KEY); GRANT SELECT ON docs TO app;",
    /// )?;
    ///
    /// assert!(
    ///     ParserDB::<PostgreSqlDialect>::from_statements(statements.clone(), "docs".to_string())
    ///         .is_err()
    /// );
    ///
    /// let db = ParseOptions::default()
    ///     .with_access_resolution(AccessResolution::OpenWorld)
    ///     .from_statements::<PostgreSqlDialect>(statements, "docs".to_string())?;
    /// assert_eq!(db.table_grants().count(), 1);
    /// # Ok::<(), sql_traits::errors::Error>(())
    /// ```
    pub fn from_statements<D: ParserDialect>(
        self,
        statements: Vec<Statement>,
        catalog_name: String,
    ) -> Result<ParserDB<D>, Error> {
        ParserDB::<D>::from_statements_with_options(statements, catalog_name, D::default(), self)
    }

    /// Builds a [`ParserDB`] from parsed statements with an explicit dialect.
    ///
    /// # Errors
    ///
    /// Returns an error if validation fails.
    pub fn from_statements_with_dialect<D: ParserDialect>(
        self,
        statements: Vec<Statement>,
        catalog_name: String,
        dialect: D,
    ) -> Result<ParserDB<D>, Error> {
        ParserDB::<D>::from_statements_with_options(statements, catalog_name, dialect, self)
    }

    /// Parses SQL from a file or directory path under these options.
    ///
    /// See [`ParserDB::from_path`], which this method configures.
    ///
    /// # Errors
    ///
    /// Returns an error if the path doesn't exist, files can't be read, or
    /// parsing fails.
    #[cfg(feature = "std")]
    pub fn from_path<D: ParserDialect>(self, path: &Path) -> Result<ParserDB<D>, Error> {
        self.from_paths::<D>(&[path])
    }

    /// Parses SQL from multiple file or directory paths under these options.
    ///
    /// See [`ParserDB::from_paths`], which this method configures.
    ///
    /// # Errors
    ///
    /// Returns an error if any path doesn't exist, files can't be read, or
    /// parsing fails.
    #[cfg(feature = "std")]
    pub fn from_paths<D: ParserDialect>(self, paths: &[&Path]) -> Result<ParserDB<D>, Error> {
        self.from_paths_with_dialect(paths, D::default())
    }

    /// Parses SQL from multiple file or directory paths under these options
    /// and the dialect value `dialect`.
    ///
    /// # Errors
    ///
    /// Returns an error if any path doesn't exist, files can't be read, or
    /// parsing fails.
    #[cfg(feature = "std")]
    pub fn from_paths_with_dialect<D: ParserDialect>(
        self,
        paths: &[&Path],
        dialect: D,
    ) -> Result<ParserDB<D>, Error> {
        ParserDB::<D>::from_paths_with_options(paths, dialect, self)
    }
}
