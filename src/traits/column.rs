//! Submodule providing a trait for describing SQL Column-like entities.

use alloc::{borrow::Cow, string::String, vec::Vec};
use core::{borrow::Borrow, fmt::Debug, hash::Hash};

use sqlparser::ast::{
    CastKind, Expr, GeneratedExpressionMode, ObjectName, Query, UnaryOperator, Value, ValueWithSpan,
};

use crate::{
    errors::LookupError,
    structs::{CheckedRows, TargetName, TextLengths, WrittenCall},
    traits::{
        CheckConstraintLike, DataTypeLike, DatabaseLike, ForeignKeyLike, IndexLike, Metadata,
        TableIndexLike, TableLike, check_constraint::non_tautological,
    },
    utils::{identifier_resolution::stored_identifier, object_name::target_name_of_object_name},
};

/// The padding rule MySQL exposes for a collation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum MySqlCollationPadding {
    /// Comparisons ignore trailing spaces.
    PadSpace,
    /// Comparisons keep trailing spaces significant.
    NoPad,
}

/// Collation metadata for one named comparison rule.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct NamedColumnCollation<'a> {
    name: TargetName<'a>,
    postgres_deterministic: Option<bool>,
    mysql_padding: Option<MySqlCollationPadding>,
    postgres_resolution: Option<TargetName<'a>>,
}

impl<'a> NamedColumnCollation<'a> {
    /// Creates named collation metadata from the SQL name.
    #[must_use]
    pub fn new(name: TargetName<'a>) -> Self {
        Self { name, postgres_deterministic: None, mysql_padding: None, postgres_resolution: None }
    }

    /// Stores PostgreSQL determinism, or `None` when it is unknown.
    #[must_use]
    pub fn with_postgres_deterministic(mut self, deterministic: Option<bool>) -> Self {
        self.postgres_deterministic = deterministic;
        self
    }

    /// Stores MySQL padding, or `None` when it is unknown.
    #[must_use]
    pub fn with_mysql_padding(mut self, padding: Option<MySqlCollationPadding>) -> Self {
        self.mysql_padding = padding;
        self
    }

    /// Stores the PostgreSQL identity the written name resolved to, or
    /// `None` when the name did not resolve to a stored schema and name.
    ///
    /// A database that parsed the name answers the schema and name its
    /// engine stores, with their quoting, which can differ from the
    /// spelling the SQL wrote, `COLLATE "C"` against the stored
    /// `pg_catalog."C"` among them.
    #[must_use]
    pub fn with_postgres_resolution(mut self, resolution: Option<TargetName<'a>>) -> Self {
        self.postgres_resolution = resolution;
        self
    }

    /// Returns the collation name.
    ///
    /// The name is lent, so a reader comparing its text allocates nothing
    /// even when the collation owns its parts. Use [`Self::into_name`] to
    /// take the name out, or clone it when the facts beside it are still
    /// needed.
    #[must_use]
    pub fn name(&self) -> &TargetName<'a> {
        &self.name
    }

    /// Returns PostgreSQL determinism, or `None` when it is unknown.
    #[must_use]
    pub fn postgres_deterministic(&self) -> Option<bool> {
        self.postgres_deterministic
    }

    /// Returns MySQL padding, or `None` when it is unknown.
    #[must_use]
    pub fn mysql_padding(&self) -> Option<MySqlCollationPadding> {
        self.mysql_padding
    }

    /// Returns the PostgreSQL identity the written name resolved to, the
    /// schema and name the engine stores with their quoting, or `None` when
    /// the name did not resolve to one.
    #[must_use]
    pub fn postgres_resolution(&self) -> Option<&TargetName<'a>> {
        self.postgres_resolution.as_ref()
    }

    /// Takes ownership of the collation name, so the metadata outlives the
    /// database it was resolved against.
    ///
    /// # Example
    ///
    /// ```rust
    /// use sql_traits::{prelude::*, traits::NamedColumnCollation};
    ///
    /// let owned = {
    ///     let text = String::from("ci");
    ///     NamedColumnCollation::new(TargetName::new(&text, false)).into_owned()
    /// };
    /// assert_eq!(owned.name().name(), "ci");
    /// ```
    #[must_use]
    pub fn into_owned(self) -> NamedColumnCollation<'static> {
        NamedColumnCollation {
            name: self.name.into_owned(),
            postgres_deterministic: self.postgres_deterministic,
            mysql_padding: self.mysql_padding,
            postgres_resolution: self.postgres_resolution.map(TargetName::into_owned),
        }
    }

    /// Takes the collation name out, dropping the catalog facts beside it.
    ///
    /// # Example
    ///
    /// ```rust
    /// use sql_traits::{prelude::*, traits::NamedColumnCollation};
    ///
    /// let name = NamedColumnCollation::new(TargetName::new("ci", false)).into_name();
    /// assert_eq!(name.name(), "ci");
    /// ```
    #[must_use]
    pub fn into_name(self) -> TargetName<'a> {
        self.name
    }
}

/// How a column resolves text comparison rules.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum ColumnCollation<'a> {
    /// No declared rule is present, so the database default applies.
    DatabaseDefault,
    /// A declared `COLLATE` names the rule, with catalog facts when known.
    Named(NamedColumnCollation<'a>),
    /// The source changes comparison rules without a resolved collation name.
    Unknown,
    /// Text carries no collation, as where the arms of a `UNION ALL` or the
    /// rows of a `VALUES` list carry different implicit ones, so another
    /// operand supplies the rule.
    Absent,
}

impl ColumnCollation<'_> {
    /// The collation `name` names, without the facts a catalog holds for it,
    /// which leaves its rules unknown.
    pub(crate) fn unresolved(name: &ObjectName) -> ColumnCollation<'_> {
        ColumnCollation::Named(NamedColumnCollation::new(target_name_of_object_name(name)))
    }

    /// Takes ownership of the declared name, so a resolved collation outlives
    /// the database borrow it came from.
    ///
    /// # Example
    ///
    /// ```rust
    /// # fn main() -> Result<(), sql_traits::errors::Error> {
    /// use sql_traits::prelude::*;
    /// use sqlparser::dialect::PostgreSqlDialect;
    ///
    /// let collation = {
    ///     let db = ParserDB::parse(
    ///         &PostgreSqlDialect {},
    ///         "CREATE TABLE t (name TEXT COLLATE \"und-x-icu\");",
    ///     )?;
    ///     let table =
    ///         db.table_by_target(TargetName::new("t", false), IdentifierCase::AsWritten)?.unwrap();
    ///     let column = table.column("name", &db, IdentifierCase::AsWritten)?.unwrap();
    ///     column.collation(&db)?.into_owned()
    /// };
    /// let ColumnCollation::Named(named) = collation else {
    ///     panic!("a declared COLLATE resolves to a named collation");
    /// };
    /// assert_eq!(named.name().name(), "und-x-icu");
    /// # Ok(())
    /// # }
    /// ```
    #[must_use]
    pub fn into_owned(self) -> ColumnCollation<'static> {
        match self {
            Self::DatabaseDefault => ColumnCollation::DatabaseDefault,
            Self::Named(named) => ColumnCollation::Named(named.into_owned()),
            Self::Unknown => ColumnCollation::Unknown,
            Self::Absent => ColumnCollation::Absent,
        }
    }
}

/// The outcome of comparing the rules two column collations name.
///
/// A drift check compares the collation a catalog writes for a column with
/// the collation a live read of the same column reports. The two sides spell
/// one rule in different ways, the catalog keeping a name as written while
/// the live read answers the schema and name the engine stores, so the
/// comparison settles on the rule each side resolves to and answers
/// [`Self::Undetermined`] where a side resolves to nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum CollationMatch {
    /// Both sides resolve to the same comparison rule.
    Same,
    /// Both sides resolve to different comparison rules.
    Different,
    /// A side resolves to no rule, so the comparison cannot settle.
    Undetermined,
}

/// Which values of an identity column the database supplies.
///
/// PostgreSQL records the mode in `pg_attribute.attidentity`, as `a` for
/// [`Self::Always`] and `d` for [`Self::ByDefault`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IdentityGeneration {
    /// `GENERATED ALWAYS AS IDENTITY`. The database supplies every value and
    /// refuses one an insert gives unless the insert overrides the identity.
    Always,
    /// `GENERATED BY DEFAULT AS IDENTITY`. The database supplies a value only
    /// when an insert gives none.
    ByDefault,
}

/// The output of a `CREATE TABLE … AS` query that defines a column, with the
/// catalog the query read, frozen as the statement saw it since PostgreSQL
/// keeps no link from the table to what its query read.
#[derive(Debug)]
pub struct CreatedFromQuery<'db, DB> {
    query: &'db Query,
    output_names: &'db [(String, bool)],
    catalog: &'db DB,
    ordinal: usize,
}

impl<'db, DB> CreatedFromQuery<'db, DB> {
    pub(crate) fn new(
        query: &'db Query,
        output_names: &'db [(String, bool)],
        catalog: &'db DB,
        ordinal: usize,
    ) -> Self {
        Self { query, output_names, catalog, ordinal }
    }

    /// The query, its relation names bound to the relations they reached.
    #[must_use]
    pub fn query(&self) -> &'db Query {
        self.query
    }

    /// The name of every output of the query and whether it is quoted, as
    /// PostgreSQL named it.
    #[must_use]
    pub fn output_names(&self) -> &'db [(String, bool)] {
        self.output_names
    }

    /// The relations the query read, to resolve [`Self::query`] against.
    #[must_use]
    pub fn catalog(&self) -> &'db DB {
        self.catalog
    }

    /// The position of the output among the query's outputs.
    #[must_use]
    pub fn ordinal(&self) -> usize {
        self.ordinal
    }
}

/// A trait for types that can be treated as SQL columns.
pub trait ColumnLike:
    Debug
    + Clone
    + Send
    + Sync
    + Hash
    + Eq
    + Ord
    + Metadata
    + Borrow<<<Self as ColumnLike>::DB as DatabaseLike>::Column>
{
    /// The type of the database that this column belongs to.
    type DB: DatabaseLike;

    /// Returns stored occurrence bindings, or `None` when unavailable.
    ///
    /// # Errors
    ///
    /// Returns errors resolving stored catalog selections.
    fn expression_bindings<'db>(
        &'db self,
        _database: &'db Self::DB,
    ) -> Result<Option<crate::structs::ExpressionBindings<'db, Self::DB>>, LookupError> {
        Ok(None)
    }

    /// Returns the name of the column.
    ///
    /// The name is the stored spelling, without the quotes a quoted
    /// identifier was written with.
    ///
    /// # Example
    ///
    /// ```rust
    /// #  fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    ///
    /// let db = ParserDB::parse(&GenericDialect {}, r#"CREATE TABLE t ("Id" INT);"#)?;
    /// let table =
    ///     db.table_by_target(TargetName::new("t", false), IdentifierCase::AsWritten)?.unwrap();
    /// let column = table.columns(&db)?.next().unwrap();
    /// assert_eq!(column.column_name(), "Id");
    /// assert!(column.column_name_is_quoted());
    /// # Ok(())
    /// # }
    /// ```
    fn column_name(&self) -> &str;

    /// Returns the name of the `NOT NULL` constraint the column holds: the one
    /// written, or on PostgreSQL 18 the one it was given when it arrived,
    /// which renaming the table or the column later leaves alone. A written
    /// name is returned as PostgreSQL stores it. [`None`] for a column without
    /// one.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold the table of this column.
    ///
    /// # Example
    ///
    /// ```rust
    /// #  fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::{errors::LookupError, prelude::*};
    /// use sqlparser::dialect::PostgreSqlDialect;
    ///
    /// let db = ParserDB::parse(
    ///     &PostgreSqlDialect {},
    ///     "CREATE TABLE users (id INT PRIMARY KEY, email TEXT NOT NULL, bio TEXT);",
    /// )?;
    /// let table =
    ///     db.table_by_target(TargetName::new("users", false), IdentifierCase::AsWritten)?.unwrap();
    /// let names = table
    ///     .columns(&db)?
    ///     .map(|column| Ok(column.not_null_constraint_name(&db)?.map(|name| name.into_owned())))
    ///     .collect::<Result<Vec<_>, LookupError>>()?;
    /// assert_eq!(
    ///     names,
    ///     [Some("users_id_not_null".to_owned()), Some("users_email_not_null".to_owned()), None]
    /// );
    /// # Ok(())
    /// # }
    /// ```
    fn not_null_constraint_name<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<Option<Cow<'db, str>>, LookupError>;

    /// Returns the documentation `COMMENT ON CONSTRAINT` gave the `NOT NULL`
    /// constraint of the column, reached by the name
    /// [`Self::not_null_constraint_name`] answers.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold the table this column belongs to.
    ///
    /// # Example
    ///
    /// ```rust
    /// # fn main() -> Result<(), sql_traits::errors::Error> {
    /// use sql_traits::prelude::*;
    /// use sqlparser::dialect::PostgreSqlDialect;
    ///
    /// let db = ParserDB::parse(
    ///     &PostgreSqlDialect {},
    ///     "CREATE TABLE users (id INT PRIMARY KEY, email TEXT NOT NULL);
    ///      COMMENT ON CONSTRAINT users_email_not_null ON users IS 'mail is how we reach them';",
    /// )?;
    /// let table =
    ///     db.table_by_target(TargetName::new("users", false), IdentifierCase::AsWritten)?.unwrap();
    /// let email = table.column("email", &db, IdentifierCase::AsWritten)?.unwrap();
    /// assert_eq!(email.not_null_constraint_doc(&db)?, Some("mail is how we reach them"));
    /// assert_eq!(email.column_doc(&db)?, None);
    /// # Ok(())
    /// # }
    /// ```
    fn not_null_constraint_doc<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<Option<&'db str>, LookupError>
    where
        Self: 'db;

    /// Returns whether the column identifier was quoted in SQL.
    ///
    /// Quoted identifiers are resolved case-sensitively in PostgreSQL.
    ///
    /// The default `false` folds every identifier to lowercase, so an
    /// implementation over a source that preserves quoting must override it.
    #[inline]
    fn column_name_is_quoted(&self) -> bool {
        false
    }

    /// Returns the name PostgreSQL stores for this column: an unquoted
    /// identifier folds to lowercase, a quoted one keeps its case.
    ///
    /// Prefer this over [`Self::column_name`] whenever the name is emitted into
    /// SQL or compared against a catalog, since the raw name alone is only
    /// correct for identifiers that were already lowercase.
    ///
    /// # Example
    ///
    /// ```rust
    /// # fn main() -> Result<(), sql_traits::errors::Error> {
    /// use sql_traits::prelude::*;
    /// use sqlparser::dialect::PostgreSqlDialect;
    ///
    /// let db = ParserDB::parse(&PostgreSqlDialect {}, "CREATE TABLE t (ID INT, \"Name\" TEXT);")?;
    /// let table =
    ///     db.table_by_target(TargetName::new("t", false), IdentifierCase::AsWritten)?.unwrap();
    /// let stored: Vec<_> = table.columns(&db)?.map(|col| col.stored_column_name()).collect();
    /// assert_eq!(stored, vec!["id", "Name"]);
    /// # Ok(())
    /// # }
    /// ```
    #[inline]
    fn stored_column_name(&self) -> Cow<'_, str> {
        stored_identifier(self.column_name(), self.column_name_is_quoted())
    }

    /// Returns the documentation of the column.
    ///
    /// The documentation starts as the text the column definition writes with
    /// `COMMENT`, or otherwise as the standalone comment block written above
    /// the column name, a blank line detaching the preceding comment group.
    /// `CHANGE` and `MODIFY` replace it with the `COMMENT` they write, keeping
    /// none when they write none, as MySQL applies them. A later
    /// `COMMENT ON COLUMN` replaces it, and `IS NULL` or an empty text removes
    /// it, as PostgreSQL applies them.
    ///
    /// # Arguments
    ///
    /// * `database` - A reference to the database instance to query the column
    ///   documentation from.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold the table this column belongs to.
    ///
    /// # Example
    ///
    /// ```rust
    /// #  fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    ///
    /// let db = ParserDB::parse(
    ///     &GenericDialect {},
    ///     "CREATE TABLE my_table (
    ///     -- the id of the table_row
    ///     id INT,
    ///     name TEXT,
    ///     mail TEXT
    /// );
    /// COMMENT ON COLUMN my_table.mail IS 'where to write';",
    /// )?;
    /// let table =
    ///     db.table_by_target(TargetName::new("my_table", false), IdentifierCase::AsWritten)?.unwrap();
    /// let column =
    ///     table.column("id", &db, IdentifierCase::AsWritten)?.expect("Column 'id' should exist");
    /// let column_name =
    ///     table.column("name", &db, IdentifierCase::AsWritten)?.expect("Column 'name' should exist");
    /// assert_eq!(column.column_doc(&db)?, Some("the id of the table_row"));
    /// assert!(column_name.column_doc(&db)?.is_none());
    /// let column_mail =
    ///     table.column("mail", &db, IdentifierCase::AsWritten)?.expect("Column 'mail' should exist");
    /// assert_eq!(column_mail.column_doc(&db)?, Some("where to write"));
    /// # Ok(())
    /// # }
    /// ```
    fn column_doc<'db>(&'db self, database: &'db Self::DB) -> Result<Option<&'db str>, LookupError>
    where
        Self: 'db;

    /// Returns the declared data type of the column.
    ///
    /// The returned [`DataTypeLike`] value answers every fact about the type,
    /// its name, family, scale, precision and array element among them.
    ///
    /// # Example
    ///
    /// ```rust
    /// # fn main() -> Result<(), sql_traits::errors::Error> {
    /// use sql_traits::prelude::*;
    ///
    /// let db = ParserDB::parse(
    ///     &GenericDialect {},
    ///     "CREATE TABLE my_table (id INT, name TEXT, score REAL);",
    /// )?;
    /// let table =
    ///     db.table_by_target(TargetName::new("my_table", false), IdentifierCase::AsWritten)?.unwrap();
    /// let name_column = table.column("name", &db, IdentifierCase::AsWritten)?.unwrap();
    /// assert_eq!(name_column.data_type(&db).name(&db), "TEXT");
    /// assert!(name_column.data_type(&db).is_textual(&db));
    /// # Ok(())
    /// # }
    /// ```
    fn data_type<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> &'db <Self::DB as DatabaseLike>::DataType;

    /// Returns the collation rule used for string comparison.
    ///
    /// A returned `Named` value always carries the declared `COLLATE` name,
    /// the last one written when SQLite accepts several. The
    /// backend-specific facts are `None` when the implementation has no catalog
    /// source for them. `ParserDB` fills PostgreSQL determinism from
    /// `CREATE COLLATION`, but it does not infer MySQL padding from a name.
    ///
    /// # Example
    ///
    /// ```rust
    /// # fn main() -> Result<(), sql_traits::errors::Error> {
    /// use sql_traits::prelude::*;
    /// use sqlparser::dialect::PostgreSqlDialect;
    ///
    /// let db = ParserDB::parse(
    ///     &PostgreSqlDialect {},
    ///     "
    ///     CREATE COLLATION ci (
    ///         provider = icu,
    ///         locale = 'und-u-ks-level2',
    ///         deterministic = false
    ///     );
    ///     CREATE TABLE t (name TEXT COLLATE ci);
    ///     ",
    /// )?;
    /// let table =
    ///     db.table_by_target(TargetName::new("t", false), IdentifierCase::AsWritten)?.unwrap();
    /// let column = table.column("name", &db, IdentifierCase::AsWritten)?.unwrap();
    /// let ColumnCollation::Named(collation) = column.collation(&db)? else {
    ///     panic!("expected a named collation");
    /// };
    /// assert_eq!(collation.name().name(), "ci");
    /// assert_eq!(collation.postgres_deterministic(), Some(false));
    /// assert_eq!(collation.mysql_padding(), None);
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold this column.
    fn collation<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<ColumnCollation<'db>, LookupError>;

    /// Returns the output of the `CREATE TABLE … AS` query that defines the
    /// column, for a column the crate could record no type for.
    ///
    /// An output reading a stored column gives the column that column's
    /// declared type. Any other output, an expression among them, leaves the
    /// declared type [`Unspecified`](sqlparser::ast::DataType::Unspecified),
    /// and the output answers for it until a declared type replaces it.
    /// [`ColumnScope`](crate::structs::ColumnScope) resolves such a column to
    /// the output's definition.
    ///
    /// # Example
    ///
    /// ```rust
    /// # fn main() -> Result<(), sql_traits::errors::Error> {
    /// use sql_traits::prelude::*;
    /// use sqlparser::dialect::PostgreSqlDialect;
    ///
    /// let db = ParserDB::parse(
    ///     &PostgreSqlDialect {},
    ///     "CREATE TABLE t (id INT);
    ///      CREATE TABLE c AS SELECT id, id + 1 AS next FROM t;",
    /// )?;
    /// let table =
    ///     db.table_by_target(TargetName::new("c", false), IdentifierCase::AsWritten)?.unwrap();
    /// let created = |name| {
    ///     table
    ///         .column(name, &db, IdentifierCase::AsWritten)
    ///         .map(|column| column.unwrap().created_from_query(&db).map(|output| output.ordinal()))
    /// };
    /// assert_eq!(created("id")?, None);
    /// assert_eq!(created("next")?, Some(1));
    /// # Ok(())
    /// # }
    /// ```
    fn created_from_query<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Option<CreatedFromQuery<'db, Self::DB>>;

    /// Returns which values the database supplies when the column is an
    /// identity column, or `None` when it is not one.
    ///
    /// A spelling that writes no mode, such as SQL Server's `IDENTITY(1, 1)`
    /// or Snowflake's `AUTOINCREMENT`, reports the mode its engine enforces.
    /// A `serial` column is not an identity, since its values come from a
    /// sequence named in its default (see [`Self::is_serial`]).
    ///
    /// # Arguments
    ///
    /// * `database` - A reference to the database instance the column belongs
    ///   to.
    ///
    /// # Example
    ///
    /// ```rust
    /// #  fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    /// use sqlparser::dialect::PostgreSqlDialect;
    ///
    /// let db = ParserDB::parse(
    ///     &PostgreSqlDialect {},
    ///     "CREATE TABLE t (
    ///          always INT GENERATED ALWAYS AS IDENTITY,
    ///          by_default INT GENERATED BY DEFAULT AS IDENTITY,
    ///          sequenced SERIAL,
    ///          plain INT
    ///      );",
    /// )?;
    /// let table =
    ///     db.table_by_target(TargetName::new("t", false), IdentifierCase::AsWritten)?.unwrap();
    /// let mode = |name| {
    ///     table
    ///         .column(name, &db, IdentifierCase::AsWritten)
    ///         .map(|column| column.expect("column exists").identity_generation(&db))
    /// };
    /// assert_eq!(mode("always")?, Some(IdentityGeneration::Always));
    /// assert_eq!(mode("by_default")?, Some(IdentityGeneration::ByDefault));
    /// assert_eq!(mode("sequenced")?, None);
    /// assert_eq!(mode("plain")?, None);
    /// # Ok(())
    /// # }
    /// ```
    fn identity_generation(&self, database: &Self::DB) -> Option<IdentityGeneration>;

    /// Returns whether the column is serial, an integer column whose default
    /// draws from a sequence the column owns.
    ///
    /// That is what PostgreSQL stores for a column declared with one of its
    /// serial pseudo-types, `smallserial`, `serial` or `bigserial`, or their
    /// aliases `serial2`, `serial4` and `serial8`. A catalog cannot tell such
    /// a declaration from the expansion PostgreSQL documents for it, a `NOT
    /// NULL` integer column defaulting to `nextval` of a sequence owned by the
    /// column, so both read as serial. A dialect creating no sequence for a
    /// serial pseudo-type, as MySQL's `SERIAL` gets its values from
    /// `AUTO_INCREMENT`, answers from the declared type instead.
    ///
    /// # Arguments
    ///
    /// * `database` - A reference to the database instance the column belongs
    ///   to.
    ///
    /// # Example
    ///
    /// ```rust
    /// #  fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    /// use sqlparser::dialect::PostgreSqlDialect;
    ///
    /// let db = ParserDB::parse(
    ///     &PostgreSqlDialect {},
    ///     "CREATE TABLE t (id serial, big BIGSERIAL, plain INT, spelled INT NOT NULL);
    ///      CREATE SEQUENCE t_spelled_seq OWNED BY t.spelled;
    ///      ALTER TABLE t ALTER COLUMN spelled SET DEFAULT nextval('t_spelled_seq');",
    /// )?;
    /// let table =
    ///     db.table_by_target(TargetName::new("t", false), IdentifierCase::AsWritten)?.unwrap();
    /// let serial = |name| {
    ///     table
    ///         .column(name, &db, IdentifierCase::AsWritten)
    ///         .map(|column| column.expect("column exists").is_serial(&db))
    /// };
    /// assert!(serial("id")?);
    /// assert!(serial("big")?);
    /// assert!(serial("spelled")?);
    /// assert!(!serial("plain")?);
    /// # Ok(())
    /// # }
    /// ```
    fn is_serial(&self, database: &Self::DB) -> bool;

    /// Returns whether the database supplies the values of the column, which
    /// it does for a serial column and for an identity column.
    ///
    /// A computed `GENERATED ALWAYS AS (expression)` column is not generated
    /// in this sense, since its value is derived from the rest of its row by
    /// [`Self::generation_expression`].
    ///
    /// # Arguments
    ///
    /// * `database` - A reference to the database instance the column belongs
    ///   to.
    ///
    /// # Example
    ///
    /// ```rust
    /// #  fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    /// use sqlparser::dialect::PostgreSqlDialect;
    ///
    /// let db = ParserDB::parse(
    ///     &PostgreSqlDialect {},
    ///     "CREATE TABLE t (
    ///          sequenced serial,
    ///          identity INT GENERATED ALWAYS AS IDENTITY,
    ///          computed INT GENERATED ALWAYS AS (1) STORED,
    ///          plain INT
    ///      );",
    /// )?;
    /// let table =
    ///     db.table_by_target(TargetName::new("t", false), IdentifierCase::AsWritten)?.unwrap();
    /// let generated = |name| {
    ///     table
    ///         .column(name, &db, IdentifierCase::AsWritten)
    ///         .map(|column| column.expect("column exists").is_generated(&db))
    /// };
    /// assert!(generated("sequenced")?);
    /// assert!(generated("identity")?);
    /// assert!(!generated("computed")?);
    /// assert!(!generated("plain")?);
    /// # Ok(())
    /// # }
    /// ```
    #[inline]
    fn is_generated(&self, database: &Self::DB) -> bool {
        self.is_serial(database) || self.identity_generation(database).is_some()
    }

    /// Returns whether every `INSERT` into the column's table takes the
    /// column's value from the database whatever value the statement gives,
    /// as [`TableLike::filled_on_insert_columns`] describes.
    ///
    /// # Errors
    ///
    /// Returns the errors [`TableLike::filled_on_insert_columns`] returns.
    ///
    /// # Example
    ///
    /// ```rust
    /// # fn main() -> Result<(), sql_traits::errors::Error> {
    /// use sql_traits::prelude::*;
    /// use sqlparser::dialect::PostgreSqlDialect;
    ///
    /// let db = ParserDB::parse(
    ///     &PostgreSqlDialect {},
    ///     "CREATE TABLE t (id INT, kind TEXT, parent_kind TEXT);
    ///      CREATE FUNCTION copy_kind() RETURNS TRIGGER LANGUAGE plpgsql AS $$
    ///      BEGIN
    ///        SELECT parent.kind INTO NEW.parent_kind FROM t parent WHERE parent.id = NEW.id;
    ///        RETURN NEW;
    ///      END $$;
    ///      CREATE TRIGGER copy_kind BEFORE INSERT ON t FOR EACH ROW EXECUTE FUNCTION copy_kind();",
    /// )?;
    /// let t = db.table_by_target(TargetName::new("t", false), IdentifierCase::AsWritten)?.unwrap();
    /// let filled = |name| -> Result<bool, sql_traits::errors::Error> {
    ///     Ok(t.column(name, &db, IdentifierCase::AsWritten)?.unwrap().is_filled_on_insert(&db)?)
    /// };
    /// assert!(filled("parent_kind")?);
    /// assert!(!filled("kind")?);
    /// assert!(!filled("id")?);
    /// # Ok(())
    /// # }
    /// ```
    #[inline]
    fn is_filled_on_insert(&self, database: &Self::DB) -> Result<bool, LookupError> {
        let table: &<Self::DB as DatabaseLike>::Table = ColumnLike::table(self, database);
        Ok(table.filled_on_insert_columns(database)?.any(|column| column == self.borrow()))
    }

    /// Returns whether the column is a hidden column of a SQLite virtual
    /// table, which `SELECT *` leaves out while a query naming it reads it.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold the table this column belongs to.
    ///
    /// # Example
    ///
    /// ```rust
    /// # fn main() -> Result<(), sql_traits::errors::Error> {
    /// use sql_traits::prelude::*;
    /// use sqlparser::dialect::SQLiteDialect;
    ///
    /// let db = ParserDB::parse(&SQLiteDialect {}, "CREATE VIRTUAL TABLE notes USING fts5(body);")?;
    /// let notes = db.virtual_tables().next().expect("notes is virtual");
    /// let hidden: Vec<(&str, bool)> = notes
    ///     .columns(&db)?
    ///     .map(|column| Ok((column.column_name(), column.is_hidden(&db)?)))
    ///     .collect::<Result<_, sql_traits::errors::LookupError>>()?;
    /// assert_eq!(hidden, [("body", false), ("notes", true), ("rank", true)]);
    /// # Ok(())
    /// # }
    /// ```
    #[inline]
    fn is_hidden(&self, _database: &Self::DB) -> Result<bool, LookupError> {
        Ok(false)
    }

    /// Returns the declared type text SQLite reports for the column in
    /// `pragma_table_xinfo.type`, empty for an untyped column.
    ///
    /// A standard type name such as `int` reads back as `INT`, a quoted name
    /// is unquoted, and any other spelling keeps its whitespace and comments,
    /// as SQLite stores the declaration. A virtual table's columns answer
    /// what their module declares.
    ///
    /// The answer is `None` for every other dialect, for a column whose
    /// statement was applied without its text, as
    /// [`ParserDBIngestor::apply_statement`] applies it, and for a column
    /// of `CREATE TABLE … AS`, whose type SQLite derives from the query.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold the column.
    ///
    /// # Example
    ///
    /// ```rust
    /// # fn main() -> Result<(), sql_traits::errors::Error> {
    /// use sql_traits::prelude::*;
    /// use sqlparser::dialect::SQLiteDialect;
    ///
    /// let db = ParserDB::parse(
    ///     &SQLiteDialect {},
    ///     "CREATE TABLE t (a integer, b VARCHAR( 10 ), c \"my  Type\", d);",
    /// )?;
    /// let t = db.table_by_target(TargetName::new("t", false), IdentifierCase::AsWritten)?.unwrap();
    /// let types: Vec<Option<&str>> = t
    ///     .columns(&db)?
    ///     .map(|column| column.declared_type_text(&db))
    ///     .collect::<Result<_, sql_traits::errors::LookupError>>()?;
    /// assert_eq!(types, [Some("INTEGER"), Some("VARCHAR( 10 )"), Some("my  Type"), Some("")]);
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// [`ParserDBIngestor::apply_statement`]: crate::structs::ParserDBIngestor::apply_statement
    #[inline]
    fn declared_type_text<'db>(
        &'db self,
        _database: &'db Self::DB,
    ) -> Result<Option<&'db str>, LookupError> {
        Ok(None)
    }

    /// Returns whether the column is the primary key of its table (not just
    /// part of it).
    ///
    /// # Arguments
    ///
    /// * `database` - A reference to the database instance to query the table
    ///   from.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold the table this column belongs to.
    ///
    /// # Example
    ///
    /// ```rust
    /// #  fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    ///
    /// let db = ParserDB::parse(
    ///     &GenericDialect {},
    ///     "CREATE TABLE my_table (id INT PRIMARY KEY, name TEXT, age INT);",
    /// )?;
    /// let table =
    ///     db.table_by_target(TargetName::new("my_table", false), IdentifierCase::AsWritten)?.unwrap();
    /// let id_column =
    ///     table.column("id", &db, IdentifierCase::AsWritten)?.expect("Column 'id' should exist");
    /// let name_column =
    ///     table.column("name", &db, IdentifierCase::AsWritten)?.expect("Column 'name' should exist");
    /// let age_column =
    ///     table.column("age", &db, IdentifierCase::AsWritten)?.expect("Column 'age' should exist");
    /// assert!(id_column.is_primary_key(&db)?, "id column should be primary key");
    /// assert!(!name_column.is_primary_key(&db)?, "name column should not be primary key");
    /// assert!(!age_column.is_primary_key(&db)?, "age column should not be primary key");
    /// # Ok(())
    /// # }
    /// ```
    #[inline]
    fn is_primary_key(&self, database: &Self::DB) -> Result<bool, LookupError> {
        let table: &<Self::DB as DatabaseLike>::Table = ColumnLike::table(self, database);
        table.is_primary_key_column(database, self.borrow())
    }

    /// Returns whether the column belongs to the primary key of its table and
    /// the database assigns that whole key, as
    /// [`TableLike::has_surrogate_primary_key`] tells.
    ///
    /// # Arguments
    ///
    /// * `database` - A reference to the database instance to query the table
    ///   from.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold the table this column belongs to.
    ///
    /// # Example
    ///
    /// ```rust
    /// # fn main() -> Result<(), sql_traits::errors::Error> {
    /// use sql_traits::prelude::*;
    /// use sqlparser::dialect::PostgreSqlDialect;
    ///
    /// let db = ParserDB::parse(&PostgreSqlDialect {},
    ///     "CREATE TABLE my_table (id SERIAL PRIMARY KEY, name TEXT, age INT);
    ///      CREATE TABLE computed (price INT, doubled INT GENERATED ALWAYS AS (price * 2) STORED PRIMARY KEY);",
    /// )?;
    /// let surrogate = |table: &str, column: &str| -> Result<bool, sql_traits::errors::Error> {
    ///     let table =
    ///         db.table_by_target(TargetName::new(table, false), IdentifierCase::AsWritten)?.unwrap();
    ///     Ok(table.column(column, &db, IdentifierCase::AsWritten)?.unwrap().is_surrogate_key(&db)?)
    /// };
    /// assert!(surrogate("my_table", "id")?);
    /// assert!(!surrogate("my_table", "name")?);
    /// assert!(!surrogate("my_table", "age")?);
    /// assert!(surrogate("computed", "doubled")?);
    /// assert!(!surrogate("computed", "price")?);
    /// # Ok(())
    /// # }
    /// ```
    #[inline]
    fn is_surrogate_key(&self, database: &Self::DB) -> Result<bool, LookupError> {
        let table: &<Self::DB as DatabaseLike>::Table = ColumnLike::table(self, database);
        Ok(table.has_surrogate_primary_key(database)? && self.is_primary_key(database)?)
    }

    /// Returns whether the column is nullable.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold the table this column belongs to.
    ///
    /// # Example
    ///
    /// ```rust
    /// #  fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    ///
    /// let db = ParserDB::parse(
    ///     &GenericDialect {},
    ///     "CREATE TABLE my_table (id INT NOT NULL, name TEXT, optional_field INT);",
    /// )?;
    /// let table =
    ///     db.table_by_target(TargetName::new("my_table", false), IdentifierCase::AsWritten)?.unwrap();
    /// let id_column =
    ///     table.column("id", &db, IdentifierCase::AsWritten)?.expect("Column 'id' should exist");
    /// let name_column =
    ///     table.column("name", &db, IdentifierCase::AsWritten)?.expect("Column 'name' should exist");
    /// let optional_column = table
    ///     .column("optional_field", &db, IdentifierCase::AsWritten)?
    ///     .expect("Column 'optional_field' should exist");
    /// assert!(!id_column.is_nullable(&db)?, "id column should not be nullable");
    /// assert!(name_column.is_nullable(&db)?, "name column should be nullable by default");
    /// assert!(
    ///     optional_column.is_nullable(&db)?,
    ///     "optional_field column should be nullable by default"
    /// );
    /// # Ok(())
    /// # }
    /// ```
    fn is_nullable(&self, database: &Self::DB) -> Result<bool, LookupError>;

    /// Returns the expression the column defaults to, if any.
    ///
    /// # Example
    ///
    /// ```rust
    /// # fn main() -> Result<(), sql_traits::errors::Error> {
    /// use sql_traits::prelude::*;
    ///
    /// let db = ParserDB::parse(
    ///     &GenericDialect {},
    ///     "CREATE TABLE my_table (id INT DEFAULT 0, name TEXT, created_at TIMESTAMP DEFAULT NOW());",
    /// )?;
    /// let table =
    ///     db.table_by_target(TargetName::new("my_table", false), IdentifierCase::AsWritten)?.unwrap();
    /// let default = |name| {
    ///     table.column(name, &db, IdentifierCase::AsWritten).map(|column| {
    ///         column.expect("column exists").default_expression().map(ToString::to_string)
    ///     })
    /// };
    /// assert_eq!(default("id")?.as_deref(), Some("0"));
    /// assert_eq!(default("name")?, None);
    /// assert_eq!(default("created_at")?.as_deref(), Some("NOW()"));
    /// # Ok(())
    /// # }
    /// ```
    fn default_expression(&self) -> Option<&Expr>;

    /// Returns whether the column has a default value.
    ///
    /// # Example
    ///
    /// ```rust
    /// #  fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    ///
    /// let db = ParserDB::parse(
    ///     &GenericDialect {},
    ///     "CREATE TABLE my_table (id INT DEFAULT 0, name TEXT, created_at TIMESTAMP DEFAULT NOW());",
    /// )?;
    /// let table =
    ///     db.table_by_target(TargetName::new("my_table", false), IdentifierCase::AsWritten)?.unwrap();
    /// let id_column =
    ///     table.column("id", &db, IdentifierCase::AsWritten)?.expect("Column 'id' should exist");
    /// let name_column =
    ///     table.column("name", &db, IdentifierCase::AsWritten)?.expect("Column 'name' should exist");
    /// let created_at_column = table
    ///     .column("created_at", &db, IdentifierCase::AsWritten)?
    ///     .expect("Column 'created_at' should exist");
    /// assert!(id_column.has_default(), "id column should have a default value");
    /// assert!(!name_column.has_default(), "name column should not have a default value");
    /// assert!(created_at_column.has_default(), "created_at column should have a default value");
    /// # Ok(())
    /// # }
    /// ```
    fn has_default(&self) -> bool {
        self.default_expression().is_some()
    }

    /// Returns the sequences the column's default calls `nextval` on, each
    /// once, in the order the default first calls them.
    ///
    /// PostgreSQL binds a default to the sequences it names when the default
    /// is created, so moving a sequence to another schema, or renaming its
    /// schema, leaves the column drawing from it. Only the default's own
    /// `nextval` calls draw. A sequence read through `currval`, `setval` or a
    /// bare `regclass` constant is not drawn from, and neither is a name cast
    /// to `text`, which PostgreSQL resolves anew on every call. An identity
    /// column draws through its identity rather than a default, and no
    /// dialect other than PostgreSQL binds a default to a sequence.
    ///
    /// # Example
    ///
    /// ```rust
    /// # fn main() -> Result<(), sql_traits::errors::Error> {
    /// use sql_traits::prelude::*;
    /// use sqlparser::dialect::PostgreSqlDialect;
    ///
    /// let db = ParserDB::parse(
    ///     &PostgreSqlDialect {},
    ///     "CREATE SEQUENCE a;
    ///      CREATE TABLE t (
    ///          id serial,
    ///          both_drawn BIGINT DEFAULT nextval('a') + nextval('t_id_seq'),
    ///          read BIGINT DEFAULT currval('a')
    ///      );",
    /// )?;
    /// let table =
    ///     db.table_by_target(TargetName::new("t", false), IdentifierCase::AsWritten)?.unwrap();
    /// let drawn = |name| {
    ///     table.column(name, &db, IdentifierCase::AsWritten).map(|column| {
    ///         let column = column.expect("column exists");
    ///         column.drawn_sequences(&db).map(|sequence| sequence.sequence_name()).collect::<Vec<_>>()
    ///     })
    /// };
    /// assert_eq!(drawn("id")?, ["t_id_seq"]);
    /// assert_eq!(drawn("both_drawn")?, ["a", "t_id_seq"]);
    /// assert_eq!(drawn("read")?, [] as [&str; 0]);
    /// # Ok(())
    /// # }
    /// ```
    fn drawn_sequences<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> impl Iterator<Item = &'db <Self::DB as DatabaseLike>::Sequence> + 'db;

    /// Returns the sequence an identity column owns, the one
    /// `pg_depend` ties to the column with `deptype = 'i'`.
    ///
    /// PostgreSQL creates it with the column, named `<table>_<column>_seq`
    /// unless the identity writes `SEQUENCE NAME`, and fills every option the
    /// identity leaves out with its default, so
    /// [`SequenceLike::parameters`](crate::traits::SequenceLike::parameters)
    /// answers alike for `(START WITH 1)` and no option list. A column of a
    /// partition inherits its parent's identity and draws from the parent's
    /// sequence while owning none, and a column that is no identity owns none
    /// either, a serial column included. No sequence privilege is checked when
    /// an identity draws, which is why
    /// [`drawn_sequences`](Self::drawn_sequences) leaves this sequence out.
    fn identity_sequence<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Option<&'db <Self::DB as DatabaseLike>::Sequence>;

    /// Returns the expression a computed column derives its value from, the
    /// one `GENERATED ALWAYS AS (expression)` writes, stored or virtual.
    ///
    /// An identity column has none, since a sequence supplies its values.
    ///
    /// # Example
    ///
    /// ```rust
    /// # fn main() -> Result<(), sql_traits::errors::Error> {
    /// use sql_traits::prelude::*;
    /// use sqlparser::dialect::PostgreSqlDialect;
    ///
    /// let db = ParserDB::parse(
    ///     &PostgreSqlDialect {},
    ///     "CREATE TABLE t (
    ///          price INT,
    ///          doubled INT GENERATED ALWAYS AS (price * 2) STORED,
    ///          identity INT GENERATED ALWAYS AS IDENTITY
    ///      );",
    /// )?;
    /// let table =
    ///     db.table_by_target(TargetName::new("t", false), IdentifierCase::AsWritten)?.unwrap();
    /// let generation = |name| {
    ///     table.column(name, &db, IdentifierCase::AsWritten).map(|column| {
    ///         column.expect("column exists").generation_expression().map(ToString::to_string)
    ///     })
    /// };
    /// assert_eq!(generation("doubled")?.as_deref(), Some("price * 2"));
    /// assert_eq!(generation("identity")?, None);
    /// assert_eq!(generation("price")?, None);
    /// # Ok(())
    /// # }
    /// ```
    fn generation_expression(&self) -> Option<&Expr>;

    /// Returns whether a computed column keeps its value in the row or
    /// derives it on every read, or `None` for any other column.
    ///
    /// A written `VIRTUAL` or `STORED` answers in every dialect. Without one
    /// the column is virtual in SQLite, MySQL, PostgreSQL and the generic
    /// dialect, and any other dialect answers `None`, which
    /// [`Self::generation_expression`] tells apart from a column computing
    /// nothing.
    ///
    /// # Arguments
    ///
    /// * `database` - A reference to the database instance the column belongs
    ///   to.
    ///
    /// # Example
    ///
    /// ```rust
    /// # fn main() -> Result<(), sql_traits::errors::Error> {
    /// use sql_traits::prelude::*;
    /// use sqlparser::{ast::GeneratedExpressionMode, dialect::SQLiteDialect};
    ///
    /// let db = ParserDB::parse(
    ///     &SQLiteDialect {},
    ///     "CREATE TABLE t (
    ///          base INT,
    ///          calculated INT AS (base + 1),
    ///          cached INT AS (base + 1) STORED
    ///      );",
    /// )?;
    /// let table =
    ///     db.table_by_target(TargetName::new("t", false), IdentifierCase::AsWritten)?.unwrap();
    /// let storage = |name| {
    ///     table
    ///         .column(name, &db, IdentifierCase::AsWritten)
    ///         .map(|column| column.expect("column exists").generation_storage(&db))
    /// };
    /// assert_eq!(storage("calculated")?, Some(GeneratedExpressionMode::Virtual));
    /// assert_eq!(storage("cached")?, Some(GeneratedExpressionMode::Stored));
    /// assert_eq!(storage("base")?, None);
    /// # Ok(())
    /// # }
    /// ```
    fn generation_storage(&self, database: &Self::DB) -> Option<GeneratedExpressionMode>;

    /// Returns the generation expression of a column generated as one
    /// literal other than `NULL`, under any parentheses, casts and sign, or
    /// `None` for any other column.
    ///
    /// Every row holds this same value, which makes such a column a
    /// [`Self::pinned_constant`].
    ///
    /// # Example
    ///
    /// ```rust
    /// # fn main() -> Result<(), sql_traits::errors::Error> {
    /// use sql_traits::prelude::*;
    /// use sqlparser::dialect::PostgreSqlDialect;
    ///
    /// let db = ParserDB::parse(
    ///     &PostgreSqlDialect {},
    ///     "CREATE TABLE t (
    ///          id INT,
    ///          kind TEXT GENERATED ALWAYS AS ('t'::text) STORED,
    ///          doubled INT GENERATED ALWAYS AS (id * 2) STORED,
    ///          nothing TEXT GENERATED ALWAYS AS (NULL) STORED
    ///      );",
    /// )?;
    /// let table =
    ///     db.table_by_target(TargetName::new("t", false), IdentifierCase::AsWritten)?.unwrap();
    /// let constant = |name| {
    ///     table.column(name, &db, IdentifierCase::AsWritten).map(|column| {
    ///         column.expect("column exists").generated_constant().map(ToString::to_string)
    ///     })
    /// };
    /// assert_eq!(constant("kind")?.as_deref(), Some("'t'::TEXT"));
    /// assert_eq!(constant("doubled")?, None);
    /// assert_eq!(constant("nothing")?, None);
    /// assert_eq!(constant("id")?, None);
    /// # Ok(())
    /// # }
    /// ```
    fn generated_constant(&self) -> Option<&Expr> {
        self.generation_expression().filter(|expression| is_literal(expression))
    }

    /// Returns the one literal other than `NULL` every row of the table holds
    /// in this column, or `None` when rows may differ in it.
    ///
    /// That is the [`Self::generated_constant`], or for a `NOT NULL` column
    /// the literal a top-level conjunct of a validated check holds it `=` to,
    /// in either operand order. A nullable column pins nothing to a check,
    /// since a check holding `NULL` passes.
    ///
    /// Such a column is the discriminator of a subtype keyed to its
    /// supertype, as [`ForeignKeyLike::is_extension_foreign_key`] and
    /// [`ForeignKeyLike::referenced_constants`] read it.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold the table this column belongs to.
    ///
    /// # Example
    ///
    /// ```rust
    /// # fn main() -> Result<(), sql_traits::errors::Error> {
    /// use sql_traits::prelude::*;
    /// use sqlparser::dialect::PostgreSqlDialect;
    ///
    /// let db = ParserDB::parse(
    ///     &PostgreSqlDialect {},
    ///     "CREATE TABLE t (
    ///          generated TEXT GENERATED ALWAYS AS ('t') STORED,
    ///          checked TEXT NOT NULL DEFAULT 't' CHECK (checked = 't'),
    ///          nullable TEXT CHECK (nullable = 't'),
    ///          listed TEXT NOT NULL CHECK (listed IN ('t', 'u'))
    ///      );",
    /// )?;
    /// let table =
    ///     db.table_by_target(TargetName::new("t", false), IdentifierCase::AsWritten)?.unwrap();
    /// let constant = |name| -> Result<Option<String>, sql_traits::errors::Error> {
    ///     let column = table.column(name, &db, IdentifierCase::AsWritten)?.expect("column exists");
    ///     Ok(column.pinned_constant(&db)?.map(ToString::to_string))
    /// };
    /// assert_eq!(constant("generated")?.as_deref(), Some("'t'"));
    /// assert_eq!(constant("checked")?.as_deref(), Some("'t'"));
    /// assert_eq!(constant("nullable")?, None);
    /// assert_eq!(constant("listed")?, None);
    /// # Ok(())
    /// # }
    /// ```
    fn pinned_constant<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<Option<&'db Expr>, LookupError> {
        if let Some(constant) = self.generated_constant() {
            return Ok(Some(constant));
        }
        Ok(crate::impls::checked_value_lists(database, self.borrow())?.into_iter().find_map(
            |values| {
                match values.as_slice() {
                    [value] if is_literal(value) => Some(*value),
                    _ => None,
                }
            },
        ))
    }

    /// Returns the functions one call in the column's default or generation
    /// expression may reach, resolved under the search path of the statement
    /// that wrote it.
    ///
    /// `call` is a [`WrittenCall`] of [`Self::default_expression`] or
    /// [`Self::generation_expression`] at any depth, subqueries included.
    /// Resolution follows the rules of
    /// [`PolicyLike::functions_reached_by`](crate::traits::PolicyLike::functions_reached_by).
    /// An expression PostgreSQL's grammar writes like a call, such as
    /// `COALESCE` or `CURRENT_USER`, reaches no function.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold this column, and [`LookupError::CallNotInExpression`] when `call`
    /// is not a node of its expressions, which is matched by address.
    ///
    /// # Example
    ///
    /// ```rust
    /// # fn main() -> Result<(), sql_traits::errors::Error> {
    /// use sql_traits::prelude::*;
    /// use sqlparser::{ast::Expr, dialect::PostgreSqlDialect};
    ///
    /// let db = ParserDB::parse(
    ///     &PostgreSqlDialect {},
    ///     "CREATE SCHEMA app;
    ///      CREATE FUNCTION app.twice(x INT) RETURNS INT LANGUAGE sql IMMUTABLE AS 'SELECT 2 * x';
    ///      SET search_path TO app, public;
    ///      CREATE TABLE public.t (x INT, y INT GENERATED ALWAYS AS (twice(x)) STORED);
    ///      SET search_path TO public;",
    /// )?;
    /// let table = db.tables().next().unwrap();
    /// let y = table.column("y", &db, IdentifierCase::AsWritten)?.unwrap();
    /// let Some(Expr::Function(call)) = y.generation_expression() else { panic!() };
    /// let reached: Vec<_> = y.functions_reached_by(call, &db)?.collect();
    /// assert_eq!(reached.len(), 1);
    /// assert_eq!(reached[0].target_name().to_string(), "app.twice");
    /// # Ok(())
    /// # }
    /// ```
    fn functions_reached_by<'db, 'call>(
        &'db self,
        call: impl Into<WrittenCall<'call>>,
        database: &'db Self::DB,
    ) -> Result<impl Iterator<Item = &'db <Self::DB as DatabaseLike>::Function> + 'db, LookupError>;

    /// Returns the options a foreign-data wrapper reads for the column, as
    /// PostgreSQL stores them in `pg_attribute.attfdwoptions`. Each key is
    /// folded to lowercase unless quoted and comes with its value as written,
    /// in the order written.
    ///
    /// Only a column of a foreign table carries any, and only the ones it
    /// declares itself, since an inheriting table takes none of them.
    ///
    /// # Example
    ///
    /// ```rust
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    /// use sqlparser::dialect::PostgreSqlDialect;
    ///
    /// let db = ParserDB::parse(
    ///     &PostgreSqlDialect {},
    ///     "CREATE FOREIGN TABLE sales (id INT OPTIONS (Column_Name 'sale_id'), note TEXT)
    ///      SERVER remote;",
    /// )?;
    /// let sales = db
    ///     .foreign_table_by_target(TargetName::new("sales", false), IdentifierCase::AsWritten)?
    ///     .expect("the foreign table is recorded");
    /// let id = sales.column("id", &db, IdentifierCase::AsWritten)?.expect("declared");
    /// let options: Vec<_> = id.foreign_options().collect();
    /// assert_eq!(options, [("column_name".into(), "sale_id")]);
    /// let note = sales.column("note", &db, IdentifierCase::AsWritten)?.expect("declared");
    /// assert_eq!(note.foreign_options().count(), 0);
    /// # Ok(())
    /// # }
    /// ```
    fn foreign_options(&self) -> impl Iterator<Item = (Cow<'_, str>, &str)>;

    /// Returns the table that this column belongs to.
    ///
    /// # Arguments
    ///
    /// * `database` - A reference to the database instance to query the table
    ///   from.
    ///
    /// # Example
    ///
    /// ```rust
    /// #  fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    ///
    /// let db = ParserDB::parse(&GenericDialect {}, "CREATE TABLE my_table (id INT, name TEXT);")?;
    /// let table =
    ///     db.table_by_target(TargetName::new("my_table", false), IdentifierCase::AsWritten)?.unwrap();
    /// let id_column =
    ///     table.column("id", &db, IdentifierCase::AsWritten)?.expect("Column 'id' should exist");
    /// let column_table = ColumnLike::table(id_column, &db);
    /// assert_eq!(column_table.table_name(), "my_table");
    /// # Ok(())
    /// # }
    /// ```
    fn table<'db>(&'db self, database: &'db Self::DB) -> &'db <Self::DB as DatabaseLike>::Table
    where
        Self: 'db;

    /// Returns the column ID according to its position in the table's column
    /// iterator.
    ///
    /// # Arguments
    ///
    /// * `database` - A reference to the database instance to which the table
    ///   belongs.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold the table this column belongs to.
    ///
    /// # Example
    ///
    /// ```rust
    /// #  fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    ///
    /// let db =
    ///     ParserDB::parse(&GenericDialect {}, "CREATE TABLE my_table (id INT, name TEXT, age INT);")?;
    /// let table =
    ///     db.table_by_target(TargetName::new("my_table", false), IdentifierCase::AsWritten)?.unwrap();
    /// let id_column =
    ///     table.column("id", &db, IdentifierCase::AsWritten)?.expect("Column 'id' should exist");
    /// let name_column =
    ///     table.column("name", &db, IdentifierCase::AsWritten)?.expect("Column 'name' should exist");
    /// let age_column =
    ///     table.column("age", &db, IdentifierCase::AsWritten)?.expect("Column 'age' should exist");
    /// assert_eq!(id_column.column_id(&db)?, Some(0));
    /// assert_eq!(name_column.column_id(&db)?, Some(1));
    /// assert_eq!(age_column.column_id(&db)?, Some(2));
    /// # Ok(())
    /// # }
    /// ```
    #[inline]
    fn column_id(&self, database: &Self::DB) -> Result<Option<usize>, LookupError> {
        let table = ColumnLike::table(self, database);
        Ok(table.columns(database)?.position(|column| column == self.borrow()))
    }

    /// Returns the foreign keys associated with this column.
    ///
    /// # Arguments
    ///
    /// * `database` - A reference to the database instance to query foreign
    ///   keys from.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold the table this column belongs to, and
    /// [`LookupError::TableNotFound`] or [`LookupError::ColumnNotFound`] when a
    /// foreign key reached from it names a table or a column `database` does
    /// not hold.
    ///
    /// # Example
    ///
    /// ```rust
    /// #  fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    ///
    /// let db = ParserDB::parse(
    ///     &GenericDialect {},
    ///     "
    /// CREATE TABLE referenced_table (id INT PRIMARY KEY);
    /// CREATE TABLE host_table (
    ///     id INT,
    ///     name TEXT,
    ///     FOREIGN KEY (id) REFERENCES referenced_table(id)
    /// );
    /// ",
    /// )?;
    /// let host_table = db
    ///     .table_by_target(TargetName::new("host_table", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// let id_column =
    ///     host_table.column("id", &db, IdentifierCase::AsWritten)?.expect("Column 'id' should exist");
    /// let name_column = host_table
    ///     .column("name", &db, IdentifierCase::AsWritten)?
    ///     .expect("Column 'name' should exist");
    /// let id_fks = id_column.foreign_keys(&db)?.collect::<Vec<_>>();
    /// let name_fks = name_column.foreign_keys(&db)?.collect::<Vec<_>>();
    /// assert_eq!(id_fks.len(), 1);
    /// assert_eq!(name_fks.len(), 0);
    /// # Ok(())
    /// # }
    /// ```
    fn foreign_keys<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<impl Iterator<Item = &'db <Self::DB as DatabaseLike>::ForeignKey>, LookupError>
    where
        Self: 'db,
    {
        let borrowed = self.borrow();
        let mut foreign_keys = Vec::new();
        for foreign_key in ColumnLike::table(self, database).foreign_keys(database)? {
            if foreign_key.host_columns(database)?.any(|col| col == borrowed) {
                foreign_keys.push(foreign_key);
            }
        }

        Ok(foreign_keys.into_iter())
    }

    /// Returns whether the column references the given table or any of its
    /// descendants.
    ///
    /// # Arguments
    ///
    /// * `database` - A reference to the database instance to query foreign
    ///   keys from.
    /// * `table` - A reference to the table to check references against.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold the table this column belongs to, and
    /// [`LookupError::TableNotFound`] or [`LookupError::ColumnNotFound`] when a
    /// foreign key reached from it names a table or a column `database` does
    /// not hold.
    ///
    /// # Example
    ///
    /// ```rust
    /// #  fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    ///
    /// let db = ParserDB::parse(
    ///     &GenericDialect {},
    ///     "
    /// CREATE TABLE parent (id INT PRIMARY KEY);
    /// CREATE TABLE child (
    ///     id INT PRIMARY KEY REFERENCES parent(id)
    /// );
    /// CREATE TABLE other (
    ///     id INT PRIMARY KEY,
    ///     child_id INT REFERENCES child(id)
    /// );
    /// ",
    /// )?;
    /// let parent_table =
    ///     db.table_by_target(TargetName::new("parent", false), IdentifierCase::AsWritten)?.unwrap();
    /// let child_table =
    ///     db.table_by_target(TargetName::new("child", false), IdentifierCase::AsWritten)?.unwrap();
    /// let other_table =
    ///     db.table_by_target(TargetName::new("other", false), IdentifierCase::AsWritten)?.unwrap();
    /// let child_id_column = other_table.column("child_id", &db, IdentifierCase::AsWritten)?.unwrap();
    /// assert!(
    ///     child_id_column.references_table_pk_or_descendant(&db, parent_table)?,
    ///     "child_id should reference parent or its descendant"
    /// );
    /// assert!(
    ///     child_id_column.references_table_pk_or_descendant(&db, child_table)?,
    ///     "child_id should reference child or its descendant"
    /// );
    /// assert!(
    ///     !child_id_column.references_table_pk_or_descendant(&db, other_table)?,
    ///     "child_id should not reference other or its descendant"
    /// );
    /// # Ok(())
    /// # }
    /// ```
    fn references_table_pk_or_descendant(
        &self,
        database: &Self::DB,
        table: &<Self::DB as DatabaseLike>::Table,
    ) -> Result<bool, LookupError> {
        for foreign_key in self.foreign_keys(database)? {
            if !foreign_key.is_referenced_primary_key(database)?
                || foreign_key.is_composite(database)?
            {
                continue;
            }
            let referenced_table = foreign_key.referenced_table(database)?;
            if referenced_table == table || referenced_table.is_descendant_of(database, table)? {
                return Ok(true);
            }
        }

        Ok(false)
    }

    /// Returns the extension foreign keys associated with this column.
    ///
    /// # Arguments
    ///
    /// * `database` - A reference to the database instance to query foreign
    ///   keys from.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold the table this column belongs to, and
    /// [`LookupError::TableNotFound`] or [`LookupError::ColumnNotFound`] when a
    /// foreign key reached from it names a table or a column `database` does
    /// not hold.
    ///
    /// # Example
    ///
    /// ```rust
    /// #  fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    ///
    /// let db = ParserDB::parse(
    ///     &GenericDialect {},
    ///     "
    /// CREATE TABLE parent (id INT PRIMARY KEY);
    /// CREATE TABLE child (
    ///     parent_id INT PRIMARY KEY REFERENCES parent(id)
    /// );
    /// ",
    /// )?;
    /// let parent_table =
    ///     db.table_by_target(TargetName::new("parent", false), IdentifierCase::AsWritten)?.unwrap();
    /// let child_table =
    ///     db.table_by_target(TargetName::new("child", false), IdentifierCase::AsWritten)?.unwrap();
    /// let parent_id_column = child_table
    ///     .column("parent_id", &db, IdentifierCase::AsWritten)?
    ///     .expect("Column 'parent_id' should exist");
    /// let ext_fks = parent_id_column.extension_foreign_keys(&db)?.collect::<Vec<_>>();
    /// assert_eq!(ext_fks.len(), 1);
    /// let id_column = parent_table
    ///     .column("id", &db, IdentifierCase::AsWritten)?
    ///     .expect("Column 'id' should exist");
    /// let id_fks = id_column.extension_foreign_keys(&db)?.collect::<Vec<_>>();
    /// assert_eq!(id_fks.len(), 0);
    /// # Ok(())
    /// # }
    /// ```
    fn extension_foreign_keys<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<impl Iterator<Item = &'db <Self::DB as DatabaseLike>::ForeignKey>, LookupError>
    where
        Self: 'db,
    {
        let mut foreign_keys = Vec::new();
        for foreign_key in self.foreign_keys(database)? {
            if foreign_key.is_extension_foreign_key(database)? {
                foreign_keys.push(foreign_key);
            }
        }

        Ok(foreign_keys.into_iter())
    }

    /// Returns whether the column is a foreign key, i.e. it is part of any
    /// foreign key constraint.
    ///
    /// # Arguments
    ///
    /// * `database` - A reference to the database instance to query foreign
    ///   keys from.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold the table this column belongs to, and
    /// [`LookupError::TableNotFound`] or [`LookupError::ColumnNotFound`] when a
    /// foreign key reached from it names a table or a column `database` does
    /// not hold.
    ///
    /// # Example
    ///
    /// ```rust
    /// #  fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    ///
    /// let db = ParserDB::parse(
    ///     &GenericDialect {},
    ///     "
    /// CREATE TABLE referenced_table (id INT PRIMARY KEY);
    /// CREATE TABLE host_table (
    ///    id INT REFERENCES referenced_table(id),
    ///    name TEXT
    /// );
    /// ",
    /// )?;
    /// let host_table = db
    ///     .table_by_target(TargetName::new("host_table", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// let id_column = host_table.column("id", &db, IdentifierCase::AsWritten)?.unwrap();
    /// let name_column = host_table.column("name", &db, IdentifierCase::AsWritten)?.unwrap();
    /// assert!(id_column.is_part_of_foreign_key(&db)?, "id column should be a foreign key");
    /// assert!(!name_column.is_part_of_foreign_key(&db)?, "name column should not be a foreign key");
    /// # Ok(())
    /// # }
    /// ```
    #[inline]
    fn is_part_of_foreign_key(&self, database: &Self::DB) -> Result<bool, LookupError> {
        Ok(self.foreign_keys(database)?.next().is_some())
    }

    /// Returns the non-composite foreign keys associated with this column.
    ///
    /// # Arguments
    ///
    /// * `database` - A reference to the database instance to query foreign
    ///   keys from.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold the table this column belongs to, and
    /// [`LookupError::TableNotFound`] or [`LookupError::ColumnNotFound`] when a
    /// foreign key reached from it names a table or a column `database` does
    /// not hold.
    ///
    /// # Example
    ///
    /// ```rust
    /// #  fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    ///
    /// let db = ParserDB::parse(
    ///     &GenericDialect {},
    ///     "
    /// CREATE TABLE referenced_table (id INT PRIMARY KEY);
    /// CREATE TABLE host_table (
    ///    id INT,
    ///    name TEXT,
    ///    FOREIGN KEY (id) REFERENCES referenced_table(id)
    /// );
    /// ",
    /// )?;
    /// let host_table = db
    ///     .table_by_target(TargetName::new("host_table", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// let id_column =
    ///     host_table.column("id", &db, IdentifierCase::AsWritten)?.expect("Column 'id' should exist");
    /// let name_column = host_table
    ///     .column("name", &db, IdentifierCase::AsWritten)?
    ///     .expect("Column 'name' should exist");
    /// let id_fks = id_column.non_composite_foreign_keys(&db)?.collect::<Vec<_>>();
    /// let name_fks = name_column.non_composite_foreign_keys(&db)?.collect::<Vec<_>>();
    /// assert_eq!(id_fks.len(), 1);
    /// assert_eq!(name_fks.len(), 0);
    /// # Ok(())
    /// # }
    /// ```
    fn non_composite_foreign_keys<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<impl Iterator<Item = &'db <Self::DB as DatabaseLike>::ForeignKey>, LookupError>
    where
        Self: 'db,
    {
        let mut foreign_keys = Vec::new();
        for foreign_key in self.foreign_keys(database)? {
            if !foreign_key.is_composite(database)? {
                foreign_keys.push(foreign_key);
            }
        }

        Ok(foreign_keys.into_iter())
    }

    /// Returns whether a foreign key may pair this column with `other`, the
    /// column it references at the same position.
    ///
    /// The two are compatible when they are the same column, or when they
    /// share a data type and the database does not supply the values of both.
    /// Whether the column's references name one entity is a property of the
    /// column alone, answered by [`ColumnLike::conflicting_references`].
    ///
    /// # Arguments
    ///
    /// * `database` - A reference to the database instance to which the table
    ///   belongs.
    /// * `other` - The column in the other table to check.
    ///
    /// # Example
    ///
    /// ```rust
    /// #  fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    /// let db = ParserDB::parse(
    ///     &GenericDialect {},
    ///     "
    /// CREATE TABLE parent (id SERIAL PRIMARY KEY, code SMALLINT UNIQUE);
    /// CREATE TABLE child (id SERIAL PRIMARY KEY, parent_id INT, code INT);
    /// ",
    /// )?;
    /// let column = |table: &str, column: &str| -> Result<_, Box<dyn std::error::Error>> {
    ///     Ok(db
    ///         .table_by_target(TargetName::new(table, false), IdentifierCase::AsWritten)?
    ///         .unwrap()
    ///         .column(column, &db, IdentifierCase::AsWritten)?
    ///         .unwrap())
    /// };
    /// assert!(column("child", "parent_id")?.is_compatible_with(&db, column("parent", "id")?));
    /// assert!(
    ///     !column("child", "code")?.is_compatible_with(&db, column("parent", "code")?),
    ///     "the two columns hold different data types"
    /// );
    /// assert!(
    ///     !column("child", "id")?.is_compatible_with(&db, column("parent", "id")?),
    ///     "both columns generate their own values"
    /// );
    /// # Ok(())
    /// # }
    /// ```
    fn is_compatible_with(&self, database: &Self::DB, other: &Self) -> bool {
        if self == other {
            return true;
        }

        // When the database supplies the values of both columns, the two
        // never hold the same value.
        if self.is_generated(database) && other.is_generated(database) {
            return false;
        }

        self.data_type(database).normalized_name(database)
            == other.data_type(database).normalized_name(database)
    }

    /// Returns the tables whose entity every value of this column is, sorted
    /// and without repeats.
    ///
    /// A column that alone is the primary key of its table, or the only
    /// column of a unique index covering every row of it, identifies one row
    /// of that table, so its values are that table's entity. A foreign key
    /// makes each value of its host column one of the column it references at
    /// the same position, whatever the key's width and whether it references
    /// a primary key or a unique key. The hierarchy is the column's own table
    /// when it identifies a row, together with the hierarchy of every column
    /// its foreign keys reference, followed through cycles of keys. A key from
    /// a primary key to the primary key it extends is one such reference, so
    /// an extension table's key carries every table it extends.
    ///
    /// # Arguments
    ///
    /// * `database` - A reference to the database instance to which the table
    ///   belongs.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold the table this column belongs to, and
    /// [`LookupError::TableNotFound`] or [`LookupError::ColumnNotFound`] when a
    /// foreign key reached from it names a table or a column `database` does
    /// not hold.
    ///
    /// # Example
    ///
    /// ```rust
    /// #  fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    /// let db = ParserDB::parse(
    ///     &GenericDialect {},
    ///     "
    /// CREATE TABLE organizations (id INT PRIMARY KEY);
    /// CREATE TABLE resources (
    ///     id INT PRIMARY KEY,
    ///     organization_id INT NOT NULL REFERENCES organizations (id),
    ///     UNIQUE (organization_id, id)
    /// );
    /// CREATE TABLE grants (
    ///     id INT PRIMARY KEY,
    ///     resource_id INT NOT NULL,
    ///     organization_id INT NOT NULL,
    ///     FOREIGN KEY (organization_id, resource_id) REFERENCES resources (organization_id, id)
    /// );
    /// ",
    /// )?;
    /// let grants =
    ///     db.table_by_target(TargetName::new("grants", false), IdentifierCase::AsWritten)?.unwrap();
    /// let hierarchy = |column: &str| -> Result<Vec<&str>, Box<dyn std::error::Error>> {
    ///     Ok(grants
    ///         .column(column, &db, IdentifierCase::AsWritten)?
    ///         .unwrap()
    ///         .extension_hierarchy(&db)?
    ///         .into_iter()
    ///         .map(TableLike::table_name)
    ///         .collect())
    /// };
    /// assert_eq!(hierarchy("organization_id")?, ["organizations"]);
    /// assert_eq!(hierarchy("resource_id")?, ["resources"]);
    /// assert_eq!(hierarchy("id")?, ["grants"]);
    /// # Ok(())
    /// # }
    /// ```
    fn extension_hierarchy<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<Vec<&'db <Self::DB as DatabaseLike>::Table>, LookupError>
    where
        Self: 'db,
    {
        let mut hierarchy = Vec::new();
        let start: &'db <Self::DB as DatabaseLike>::Column = self.borrow();
        let mut reached = vec![start];
        let mut pending = vec![start];
        while let Some(column) = pending.pop() {
            if identifies_row(column, database)? {
                hierarchy.push(ColumnLike::table(column, database));
            }
            for foreign_key in column.foreign_keys(database)? {
                for (host_column, referenced_column) in foreign_key
                    .host_columns(database)?
                    .zip(foreign_key.referenced_columns(database)?)
                {
                    if host_column == column && !reached.contains(&referenced_column) {
                        reached.push(referenced_column);
                        pending.push(referenced_column);
                    }
                }
            }
        }

        hierarchy.sort_unstable();
        hierarchy.dedup();

        Ok(hierarchy)
    }

    /// Returns the foreign keys of this column whose references name
    /// unrelated entities, each with the hierarchy it contributes.
    ///
    /// A foreign key contributes the
    /// [`extension_hierarchy`](ColumnLike::extension_hierarchy) of the column
    /// it references at this column's position. Two keys conflict when both
    /// contribute a hierarchy and the two share no table, since every value
    /// would then have to be an existing row of two unrelated entities. A key
    /// contributing no table constrains no entity and conflicts with nothing,
    /// and the column's own table is no contribution, so an extension table's
    /// key does not conflict with the key it extends. A key is returned when
    /// it conflicts with at least one other, so the result is empty or holds
    /// at least two keys.
    ///
    /// # Arguments
    ///
    /// * `database` - A reference to the database instance to which the table
    ///   belongs.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold the table this column belongs to, and
    /// [`LookupError::TableNotFound`] or [`LookupError::ColumnNotFound`] when a
    /// foreign key reached from it names a table or a column `database` does
    /// not hold.
    ///
    /// # Example
    ///
    /// ```rust
    /// #  fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    /// let db = ParserDB::parse(
    ///     &GenericDialect {},
    ///     "
    /// CREATE TABLE root (id INT PRIMARY KEY);
    /// CREATE TABLE left_root (id INT PRIMARY KEY REFERENCES root (id));
    /// CREATE TABLE right_root (id INT PRIMARY KEY REFERENCES root (id));
    /// CREATE TABLE a (id INT PRIMARY KEY);
    /// CREATE TABLE d (
    ///     id INT PRIMARY KEY,
    ///     x INT REFERENCES a (id),
    ///     y INT REFERENCES left_root (id),
    ///     FOREIGN KEY (x) REFERENCES root (id),
    ///     FOREIGN KEY (y) REFERENCES right_root (id)
    /// );
    /// ",
    /// )?;
    /// let d = db.table_by_target(TargetName::new("d", false), IdentifierCase::AsWritten)?.unwrap();
    /// let x = d.column("x", &db, IdentifierCase::AsWritten)?.unwrap();
    /// let mut conflicts = Vec::new();
    /// for (foreign_key, tables) in x.conflicting_references(&db)? {
    ///     let names: Vec<&str> = tables.into_iter().map(TableLike::table_name).collect();
    ///     conflicts.push((foreign_key.referenced_table(&db)?.table_name(), names));
    /// }
    /// conflicts.sort_unstable();
    /// assert_eq!(conflicts, [("a", vec!["a"]), ("root", vec!["root"])]);
    ///
    /// // Both extensions of `root` contain it, so `y` names one entity.
    /// let y = d.column("y", &db, IdentifierCase::AsWritten)?.unwrap();
    /// assert!(y.conflicting_references(&db)?.is_empty());
    /// # Ok(())
    /// # }
    /// ```
    #[expect(
        clippy::type_complexity,
        reason = "a foreign key paired with its hierarchy names two associated types"
    )]
    fn conflicting_references<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<
        Vec<(
            &'db <Self::DB as DatabaseLike>::ForeignKey,
            Vec<&'db <Self::DB as DatabaseLike>::Table>,
        )>,
        LookupError,
    >
    where
        Self: 'db,
    {
        let column: &'db <Self::DB as DatabaseLike>::Column = self.borrow();
        let mut contributions = Vec::new();
        for foreign_key in self.foreign_keys(database)? {
            let mut contribution = Vec::new();
            for (host_column, referenced_column) in
                foreign_key.host_columns(database)?.zip(foreign_key.referenced_columns(database)?)
            {
                if host_column == column {
                    contribution.extend(referenced_column.extension_hierarchy(database)?);
                }
            }
            if !contribution.is_empty() {
                contribution.sort_unstable();
                contribution.dedup();
                contributions.push((foreign_key, contribution));
            }
        }

        let mut conflicting = vec![false; contributions.len()];
        for (left_index, (_, left)) in contributions.iter().enumerate() {
            for (right_index, (_, right)) in contributions.iter().enumerate().skip(left_index + 1) {
                if !left.iter().any(|table| right.contains(table)) {
                    conflicting[left_index] = true;
                    conflicting[right_index] = true;
                }
            }
        }

        Ok(contributions
            .into_iter()
            .zip(conflicting)
            .filter_map(|(contribution, conflicts)| conflicts.then_some(contribution))
            .collect())
    }

    /// Iterates over the
    /// [`CheckConstraintLike`]s
    /// that involve this column within the table.
    ///
    /// # Arguments
    ///
    /// * `database` - A reference to the database instance to query check
    ///   constraints from.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold the table this column belongs to.
    ///
    /// # Example
    ///
    /// ```rust
    /// #  fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    ///
    /// let db = ParserDB::parse(&GenericDialect {}, "CREATE TABLE my_table (id INT, age INT CHECK (age >= 0), score INT CHECK (score BETWEEN 0 AND 100));")?;
    ///
    /// let table = db.table_by_target(TargetName::new("my_table", false), IdentifierCase::AsWritten)?.unwrap();
    /// let age_column = table.column("age", &db, IdentifierCase::AsWritten)?.expect("Column 'age' should exist");
    /// let score_column = table.column("score", &db, IdentifierCase::AsWritten)?.expect("Column 'score' should exist");
    ///
    /// let age_checks = age_column.check_constraints(&db)?.collect::<Vec<_>>();
    /// let score_checks = score_column.check_constraints(&db)?.collect::<Vec<_>>();
    ///
    /// assert_eq!(age_checks.len(), 1, "age column should have one check constraint");
    /// assert_eq!(score_checks.len(), 1, "score column should have one check constraint");
    /// # Ok(())
    /// # }
    /// ```
    fn check_constraints<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<
        impl Iterator<Item = &'db <Self::DB as DatabaseLike>::CheckConstraint> + 'db,
        LookupError,
    > {
        let table: &<Self::DB as DatabaseLike>::Table = ColumnLike::table(self, database);
        let mut check_constraints = Vec::new();
        for check in table.check_constraints(database)? {
            if check.involves_column(database, self.borrow())? {
                check_constraints.push(check);
            }
        }

        Ok(check_constraints.into_iter())
    }

    /// Returns an iterator over the indices that involve this column.
    ///
    /// # Arguments
    ///
    /// * `database` - The database containing the column.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold the table this column belongs to.
    ///
    /// # Example
    ///
    /// ```rust
    /// #  fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    ///
    /// let db = ParserDB::parse(
    ///     &GenericDialect {},
    ///     "CREATE TABLE my_table (id INT, name TEXT);CREATE INDEX idx_name ON my_table(name);",
    /// )?;
    ///
    /// let table =
    ///     db.table_by_target(TargetName::new("my_table", false), IdentifierCase::AsWritten)?.unwrap();
    /// let name_column =
    ///     table.column("name", &db, IdentifierCase::AsWritten)?.expect("Column 'name' should exist");
    /// let id_column =
    ///     table.column("id", &db, IdentifierCase::AsWritten)?.expect("Column 'id' should exist");
    ///
    /// let name_indices: Vec<_> = name_column.indices(&db)?.collect();
    /// let id_indices: Vec<_> = id_column.indices(&db)?.collect();
    ///
    /// assert_eq!(name_indices.len(), 1, "name column should have one index");
    /// assert_eq!(id_indices.len(), 0, "id column should have no indices");
    /// # Ok(())
    /// # }
    /// ```
    fn indices<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<impl Iterator<Item = &'db <Self::DB as DatabaseLike>::Index>, LookupError>
    where
        Self: 'db,
    {
        let table = self.table(database);
        let mut indices = Vec::new();
        for index in table.indices(database)? {
            if index.columns(database)?.any(|col| col == self.borrow()) {
                indices.push(index);
            }
        }

        Ok(indices.into_iter())
    }

    /// Returns whether the column has any check constraints.
    ///
    /// # Arguments
    ///
    /// * `database` - A reference to the database instance to query check
    ///   constraints from.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold the table this column belongs to.
    ///
    /// # Example
    ///
    /// ```rust
    /// #  fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    /// let db = ParserDB::parse(
    ///     &GenericDialect {},
    ///     "CREATE TABLE my_table (id INT, age INT CHECK (age >= 0), score INT);",
    /// )?;
    /// let table =
    ///     db.table_by_target(TargetName::new("my_table", false), IdentifierCase::AsWritten)?.unwrap();
    /// let age_column =
    ///     table.column("age", &db, IdentifierCase::AsWritten)?.expect("Column 'age' should exist");
    /// let score_column = table
    ///     .column("score", &db, IdentifierCase::AsWritten)?
    ///     .expect("Column 'score' should exist");
    /// assert!(age_column.has_check_constraints(&db)?, "age column should have check constraints");
    /// assert!(
    ///     !score_column.has_check_constraints(&db)?,
    ///     "score column should not have check constraints"
    /// );
    /// # Ok(())
    /// # }
    /// ```
    #[inline]
    fn has_check_constraints(&self, database: &Self::DB) -> Result<bool, LookupError> {
        Ok(self.check_constraints(database)?.next().is_some())
    }

    #[inline]
    /// Returns an iterator over the non-tautological
    /// [`CheckConstraintLike`]s
    /// that involve this column within the table.
    ///
    /// # Arguments
    ///
    /// * `database` - A reference to the database instance to query check
    ///   constraints from.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold the table this column belongs to.
    ///
    /// # Example
    ///
    /// ```rust
    /// #  fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    ///
    /// let db = ParserDB::parse(&GenericDialect {}, "CREATE TABLE my_table (id INT, age INT CHECK (age >= 0), score INT CHECK (score BETWEEN 0 AND 100));")?;
    /// let table = db.table_by_target(TargetName::new("my_table", false), IdentifierCase::AsWritten)?.unwrap();
    /// let age_column = table.column("age", &db, IdentifierCase::AsWritten)?.expect("Column 'age' should exist");
    /// let score_column = table.column("score", &db, IdentifierCase::AsWritten)?.expect("Column 'score' should exist");
    /// let age_non_tauto = age_column.non_tautological_check_constraints(&db)?.collect::<Vec<_>>();
    /// let score_non_tauto = score_column.non_tautological_check_constraints(&db)?.collect::<Vec<_>>();
    /// assert_eq!(age_non_tauto.len(), 1, "age column should have one non-tautological check constraint");
    /// assert_eq!(score_non_tauto.len(), 1, "score column should have one non-tautological check constraint");
    /// # Ok(())
    /// # }
    /// ```
    fn non_tautological_check_constraints<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<
        impl Iterator<Item = &'db <Self::DB as DatabaseLike>::CheckConstraint> + 'db,
        LookupError,
    > {
        Ok(non_tautological(self.check_constraints(database)?, database)?.into_iter())
    }

    #[inline]
    /// Returns whether the column has non-tautological check constraints.
    ///
    /// # Arguments
    ///
    /// * `database` - A reference to the database instance to query check
    ///   constraints from.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold the table this column belongs to.
    ///
    /// # Example
    ///
    /// ```rust
    /// #  fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    ///
    /// let db = ParserDB::parse(
    ///     &GenericDialect {},
    ///     "CREATE TABLE my_table (id INT, age INT CHECK (age >= 0), score INT);",
    /// )?;
    /// let table =
    ///     db.table_by_target(TargetName::new("my_table", false), IdentifierCase::AsWritten)?.unwrap();
    /// let age_column =
    ///     table.column("age", &db, IdentifierCase::AsWritten)?.expect("Column 'age' should exist");
    /// let score_column = table
    ///     .column("score", &db, IdentifierCase::AsWritten)?
    ///     .expect("Column 'score' should exist");
    /// assert!(
    ///     age_column.has_non_tautological_check_constraints(&db)?,
    ///     "age column should have non-tautological check constraints"
    /// );
    /// assert!(
    ///     !score_column.has_non_tautological_check_constraints(&db)?,
    ///     "score column should not have non-tautological check constraints"
    /// );
    /// # Ok(())
    /// # }
    /// ```
    fn has_non_tautological_check_constraints(
        &self,
        database: &Self::DB,
    ) -> Result<bool, LookupError> {
        Ok(self.non_tautological_check_constraints(database)?.next().is_some())
    }

    /// Returns the character lengths every text value of this column in
    /// `rows` lies between, read from its type and every check of its table
    /// that has checked `rows`, `None` when the column is not textual.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold the table this column belongs to, and the lookup errors reading
    /// its checks raises.
    ///
    /// # Example
    ///
    /// ```rust
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    /// use sqlparser::dialect::PostgreSqlDialect;
    ///
    /// let db = ParserDB::parse(
    ///     &PostgreSqlDialect {},
    ///     "CREATE TABLE t (
    ///         code VARCHAR(8) CHECK (code <> ''),
    ///         title TEXT NOT NULL CHECK (length(title) BETWEEN 3 AND 200),
    ///         label TEXT CHECK (length(label) < length(title)),
    ///         status TEXT CHECK (status IN ('open', 'closed')),
    ///         note TEXT,
    ///         amount INT,
    ///         CHECK (length(note) > 1 OR amount > 0)
    ///     );
    ///     ALTER TABLE t ADD CHECK (length(note) <= 500) NOT VALID;",
    /// )?;
    /// let table = db.tables().next().unwrap();
    /// let lengths = |name, rows| -> Result<_, Box<dyn std::error::Error>> {
    ///     let column = table.column(name, &db, IdentifierCase::AsWritten)?.unwrap();
    ///     Ok(column.text_lengths(&db, rows)?)
    /// };
    /// let stored = |name| lengths(name, CheckedRows::Stored);
    /// assert_eq!(stored("code")?, Some(TextLengths { shortest: 1, longest: Some(8) }));
    /// assert_eq!(stored("title")?, Some(TextLengths { shortest: 3, longest: Some(200) }));
    /// assert_eq!(stored("label")?, Some(TextLengths { shortest: 0, longest: Some(199) }));
    /// assert_eq!(stored("status")?, Some(TextLengths { shortest: 4, longest: Some(6) }));
    /// assert_eq!(stored("note")?, Some(TextLengths { shortest: 0, longest: None }));
    /// assert_eq!(stored("amount")?, None);
    /// assert_eq!(
    ///     lengths("note", CheckedRows::Written)?,
    ///     Some(TextLengths { shortest: 0, longest: Some(500) })
    /// );
    /// # Ok(())
    /// # }
    /// ```
    fn text_lengths(
        &self,
        database: &Self::DB,
        rows: CheckedRows,
    ) -> Result<Option<TextLengths>, LookupError> {
        crate::traits::check_constraint::column_text_lengths(self.borrow(), database, rows)
    }

    /// Iterates over the
    /// [`UniqueIndexLike`](crate::traits::UniqueIndexLike)s
    /// that involve this column within the table.
    ///
    /// # Arguments
    ///
    /// * `database` - A reference to the database instance to query unique
    ///   indices from.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold the table this column belongs to.
    ///
    /// # Example
    ///
    /// ```rust
    /// #  fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    ///
    /// let db = ParserDB::parse(&GenericDialect {}, "CREATE TABLE my_table (id INT PRIMARY KEY, other TEXT, age INT, score INT, UNIQUE (age, score));")?;
    ///
    /// let table = db.table_by_target(TargetName::new("my_table", false), IdentifierCase::AsWritten)?.unwrap();
    /// let id_column = table.column("id", &db, IdentifierCase::AsWritten)?.expect("Column 'id' should exist");
    /// let age_column = table.column("age", &db, IdentifierCase::AsWritten)?.expect("Column 'age' should exist");
    /// let score_column = table.column("score", &db, IdentifierCase::AsWritten)?.expect("Column 'score' should exist");
    /// let other_column = table.column("other", &db, IdentifierCase::AsWritten)?.expect("Column 'other' should exist");
    ///
    /// let id_unique = id_column.unique_indices(&db)?.collect::<Vec<_>>();
    /// let age_unique = age_column.unique_indices(&db)?.collect::<Vec<_>>();
    /// let score_unique = score_column.unique_indices(&db)?.collect::<Vec<_>>();
    /// let other_unique = other_column.unique_indices(&db)?.collect::<Vec<_>>();
    ///
    /// assert_eq!(id_unique.len(), 1, "id column should have one unique index");
    /// assert_eq!(age_unique.len(), 1, "age column should have one unique index");
    /// assert_eq!(score_unique.len(), 1, "score column should have one unique index");
    /// assert_eq!(other_unique.len(), 0, "other column should have no unique indices");
    /// # Ok(())
    /// # }
    /// ```
    fn unique_indices<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<impl Iterator<Item = &'db <Self::DB as DatabaseLike>::UniqueIndex>, LookupError>
    where
        Self: 'db,
    {
        let table = self.table(database);
        let mut unique_indices = Vec::new();
        for unique_index in table.unique_indices(database)? {
            if unique_index.columns(database)?.any(|col| col == self.borrow()) {
                unique_indices.push(unique_index);
            }
        }

        Ok(unique_indices.into_iter())
    }
}

/// Returns whether `column` alone is the primary key of its table, or the only
/// column of a unique index with no predicate and no expression, so that a
/// value of it identifies one row.
fn identifies_row<DB: DatabaseLike>(
    column: &DB::Column,
    database: &DB,
) -> Result<bool, LookupError> {
    let table = ColumnLike::table(column, database);

    let mut primary_key = table.primary_key_columns(database)?;
    if primary_key.next() == Some(column) && primary_key.next().is_none() {
        return Ok(true);
    }

    for index in table.unique_indices(database)? {
        if index.predicate().is_some() || !index.is_simple(database)? {
            continue;
        }
        let mut index_columns = index.columns(database)?;
        if index_columns.next() == Some(column) && index_columns.next().is_none() {
            return Ok(true);
        }
    }

    Ok(false)
}

/// Returns whether `expression` is one literal other than `NULL`, under any
/// parentheses, plain casts and sign.
fn is_literal(expression: &Expr) -> bool {
    match expression {
        Expr::Nested(inner)
        | Expr::Cast { kind: CastKind::Cast | CastKind::DoubleColon, expr: inner, .. } => {
            is_literal(inner)
        }
        Expr::UnaryOp { op: UnaryOperator::Plus | UnaryOperator::Minus, expr: inner } => {
            matches!(&**inner, Expr::Value(ValueWithSpan { value: Value::Number(..), .. }))
        }
        Expr::Value(ValueWithSpan { value, .. }) => {
            !matches!(value, Value::Null | Value::Placeholder(_))
        }
        Expr::TypedString(_) => true,
        _ => false,
    }
}

impl<C> ColumnLike for &C
where
    C: ColumnLike,
    Self: Borrow<<<C as ColumnLike>::DB as DatabaseLike>::Column>,
{
    type DB = C::DB;

    fn expression_bindings<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<Option<crate::structs::ExpressionBindings<'db, Self::DB>>, LookupError> {
        (*self).expression_bindings(database)
    }

    #[inline]
    fn column_name(&self) -> &str {
        (*self).column_name()
    }

    #[inline]
    fn column_name_is_quoted(&self) -> bool {
        (*self).column_name_is_quoted()
    }

    #[inline]
    fn column_doc<'db>(&'db self, database: &'db Self::DB) -> Result<Option<&'db str>, LookupError>
    where
        Self: 'db,
    {
        (*self).column_doc(database)
    }

    #[inline]
    fn data_type<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> &'db <Self::DB as DatabaseLike>::DataType {
        (*self).data_type(database)
    }

    #[inline]
    fn collation<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<ColumnCollation<'db>, LookupError> {
        (*self).collation(database)
    }

    #[inline]
    fn created_from_query<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Option<CreatedFromQuery<'db, Self::DB>> {
        (*self).created_from_query(database)
    }

    #[inline]
    fn identity_generation(&self, database: &Self::DB) -> Option<IdentityGeneration> {
        (*self).identity_generation(database)
    }

    #[inline]
    fn is_serial(&self, database: &Self::DB) -> bool {
        (*self).is_serial(database)
    }

    #[inline]
    fn is_generated(&self, database: &Self::DB) -> bool {
        (*self).is_generated(database)
    }

    #[inline]
    fn is_hidden(&self, database: &Self::DB) -> Result<bool, LookupError> {
        (*self).is_hidden(database)
    }

    #[inline]
    fn declared_type_text<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<Option<&'db str>, LookupError> {
        (*self).declared_type_text(database)
    }

    #[inline]
    fn is_nullable(&self, database: &Self::DB) -> Result<bool, LookupError> {
        (*self).is_nullable(database)
    }

    #[inline]
    fn not_null_constraint_name<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<Option<Cow<'db, str>>, LookupError> {
        (*self).not_null_constraint_name(database)
    }

    #[inline]
    fn not_null_constraint_doc<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<Option<&'db str>, LookupError>
    where
        Self: 'db,
    {
        (*self).not_null_constraint_doc(database)
    }

    #[inline]
    fn default_expression(&self) -> Option<&Expr> {
        (*self).default_expression()
    }

    #[inline]
    fn drawn_sequences<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> impl Iterator<Item = &'db <Self::DB as DatabaseLike>::Sequence> + 'db {
        (*self).drawn_sequences(database)
    }

    #[inline]
    fn identity_sequence<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Option<&'db <Self::DB as DatabaseLike>::Sequence> {
        (*self).identity_sequence(database)
    }

    #[inline]
    fn generation_expression(&self) -> Option<&Expr> {
        (*self).generation_expression()
    }

    #[inline]
    fn generation_storage(&self, database: &Self::DB) -> Option<GeneratedExpressionMode> {
        (*self).generation_storage(database)
    }

    #[inline]
    fn functions_reached_by<'db, 'call>(
        &'db self,
        call: impl Into<WrittenCall<'call>>,
        database: &'db Self::DB,
    ) -> Result<impl Iterator<Item = &'db <Self::DB as DatabaseLike>::Function> + 'db, LookupError>
    {
        (*self).functions_reached_by(call, database)
    }

    #[inline]
    fn foreign_options(&self) -> impl Iterator<Item = (Cow<'_, str>, &str)> {
        (*self).foreign_options()
    }

    #[inline]
    fn table<'db>(&'db self, database: &'db Self::DB) -> &'db <Self::DB as DatabaseLike>::Table
    where
        Self: 'db,
    {
        (*self).table(database)
    }
}

impl<C> ColumnLike for alloc::sync::Arc<C>
where
    C: ColumnLike<DB: DatabaseLike>,
    Self: Borrow<<<C as ColumnLike>::DB as DatabaseLike>::Column>,
{
    type DB = C::DB;

    fn expression_bindings<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<Option<crate::structs::ExpressionBindings<'db, Self::DB>>, LookupError> {
        (**self).expression_bindings(database)
    }

    #[inline]
    fn column_name(&self) -> &str {
        (**self).column_name()
    }

    #[inline]
    fn column_name_is_quoted(&self) -> bool {
        (**self).column_name_is_quoted()
    }

    #[inline]
    fn column_doc<'db>(&'db self, database: &'db Self::DB) -> Result<Option<&'db str>, LookupError>
    where
        Self: 'db,
    {
        (**self).column_doc(database)
    }

    #[inline]
    fn data_type<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> &'db <Self::DB as DatabaseLike>::DataType {
        (**self).data_type(database)
    }

    #[inline]
    fn collation<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<ColumnCollation<'db>, LookupError> {
        (**self).collation(database)
    }

    #[inline]
    fn created_from_query<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Option<CreatedFromQuery<'db, Self::DB>> {
        (**self).created_from_query(database)
    }

    #[inline]
    fn identity_generation(&self, database: &Self::DB) -> Option<IdentityGeneration> {
        (**self).identity_generation(database)
    }

    #[inline]
    fn is_serial(&self, database: &Self::DB) -> bool {
        (**self).is_serial(database)
    }

    #[inline]
    fn is_generated(&self, database: &Self::DB) -> bool {
        (**self).is_generated(database)
    }

    #[inline]
    fn is_hidden(&self, database: &Self::DB) -> Result<bool, LookupError> {
        (**self).is_hidden(database)
    }

    #[inline]
    fn declared_type_text<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<Option<&'db str>, LookupError> {
        (**self).declared_type_text(database)
    }

    #[inline]
    fn is_nullable(&self, database: &Self::DB) -> Result<bool, LookupError> {
        (**self).is_nullable(database)
    }

    #[inline]
    fn not_null_constraint_name<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<Option<Cow<'db, str>>, LookupError> {
        (**self).not_null_constraint_name(database)
    }

    #[inline]
    fn not_null_constraint_doc<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<Option<&'db str>, LookupError>
    where
        Self: 'db,
    {
        (**self).not_null_constraint_doc(database)
    }

    #[inline]
    fn default_expression(&self) -> Option<&Expr> {
        (**self).default_expression()
    }

    #[inline]
    fn drawn_sequences<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> impl Iterator<Item = &'db <Self::DB as DatabaseLike>::Sequence> + 'db {
        (**self).drawn_sequences(database)
    }

    #[inline]
    fn identity_sequence<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Option<&'db <Self::DB as DatabaseLike>::Sequence> {
        (**self).identity_sequence(database)
    }

    #[inline]
    fn generation_expression(&self) -> Option<&Expr> {
        (**self).generation_expression()
    }

    #[inline]
    fn generation_storage(&self, database: &Self::DB) -> Option<GeneratedExpressionMode> {
        (**self).generation_storage(database)
    }

    #[inline]
    fn functions_reached_by<'db, 'call>(
        &'db self,
        call: impl Into<WrittenCall<'call>>,
        database: &'db Self::DB,
    ) -> Result<impl Iterator<Item = &'db <Self::DB as DatabaseLike>::Function> + 'db, LookupError>
    {
        (**self).functions_reached_by(call, database)
    }

    #[inline]
    fn foreign_options(&self) -> impl Iterator<Item = (Cow<'_, str>, &str)> {
        (**self).foreign_options()
    }

    #[inline]
    fn table<'db>(&'db self, database: &'db Self::DB) -> &'db <Self::DB as DatabaseLike>::Table
    where
        Self: 'db,
    {
        (**self).table(database)
    }
}

#[cfg(test)]
mod tests {
    use alloc::sync::Arc;

    use sqlparser::dialect::GenericDialect;

    use super::*;
    use crate::prelude::*;

    /// A database holding `c.next`, a column created from the computed output
    /// of `CREATE TABLE … AS`.
    fn created_db() -> ParserDB {
        ParserDB::parse(
            &GenericDialect {},
            "CREATE TABLE t (id INT); CREATE TABLE c AS SELECT id, id + 1 AS next FROM t;",
        )
        .expect("Failed to parse SQL")
    }

    fn created_column(db: &ParserDB) -> &<ParserDB as DatabaseLike>::Column {
        db.table_by_target(TargetName::new("c", false), IdentifierCase::AsWritten)
            .expect("unambiguous lookup")
            .expect("Table not found")
            .column("next", db, IdentifierCase::AsWritten)
            .expect("table lookup")
            .expect("Column not found")
    }

    mod reference_impl {
        use super::*;

        #[test]
        fn test_all_methods() {
            let sql = "CREATE FUNCTION tag() RETURNS TEXT;
                       CREATE TABLE users (id INT PRIMARY KEY, name TEXT DEFAULT tag());";
            let db = ParserDB::parse(&GenericDialect {}, sql).expect("Failed to parse SQL");
            let table = db
                .table_by_target(TargetName::new("users", false), IdentifierCase::AsWritten)
                .expect("unambiguous lookup")
                .expect("Table not found");
            let column = table
                .column("name", &db, IdentifierCase::AsWritten)
                .expect("table lookup")
                .expect("Column not found");

            let col_ref = column;

            assert_eq!(<&_ as ColumnLike>::column_name(&col_ref), "name");
            assert_eq!(<&_ as ColumnLike>::data_type(&col_ref, &db).name(&db), "TEXT");
            assert!(<&_ as ColumnLike>::is_nullable(&col_ref, &db).expect("is_nullable failed"));
            let default = <&_ as ColumnLike>::default_expression(&col_ref);
            let Some(Expr::Function(call)) = default else { panic!("the default calls tag") };
            let reached: Vec<_> = <&_ as ColumnLike>::functions_reached_by(&col_ref, call, &db)
                .expect("the call is in the default")
                .map(|function| function.name().to_owned())
                .collect();
            assert_eq!(reached, ["tag"]);
            assert_eq!(<&_ as ColumnLike>::generation_expression(&col_ref), None);
            assert!(!<&_ as ColumnLike>::is_generated(&col_ref, &db));
            assert_eq!(<&_ as ColumnLike>::table(&col_ref, &db).table_name(), "users");
            assert_eq!(
                <&_ as ColumnLike>::column_id(&col_ref, &db).expect("column_id failed"),
                Some(1)
            );
            assert_eq!(
                <&_ as ColumnLike>::column_doc(&col_ref, &db).expect("column_doc failed"),
                None
            );

            let created = created_db();
            let next = created_column(&created);
            assert_eq!(
                <&_ as ColumnLike>::created_from_query(&next, &created)
                    .map(|output| output.ordinal()),
                Some(1)
            );
        }
    }

    mod arc_impl {
        use super::*;

        #[test]
        fn test_all_methods() {
            let sql = "CREATE FUNCTION zero() RETURNS INT;
                       CREATE TABLE products (id INT PRIMARY KEY, price INT DEFAULT zero());";
            let db = ParserDB::parse(&GenericDialect {}, sql).expect("Failed to parse SQL");
            let table = db
                .table_by_target(TargetName::new("products", false), IdentifierCase::AsWritten)
                .expect("unambiguous lookup")
                .expect("Table not found");
            let column = table
                .column("price", &db, IdentifierCase::AsWritten)
                .expect("table lookup")
                .expect("Column not found");

            let col_arc = Arc::new(column.clone());

            assert_eq!(<Arc<_> as ColumnLike>::column_name(&col_arc), "price");
            assert_eq!(<Arc<_> as ColumnLike>::data_type(&col_arc, &db).name(&db), "INT");
            assert!(
                <Arc<_> as ColumnLike>::is_nullable(&col_arc, &db).expect("is_nullable failed")
            );
            let default = <Arc<_> as ColumnLike>::default_expression(&col_arc);
            let Some(Expr::Function(call)) = default else { panic!("the default calls zero") };
            let reached: Vec<_> = <Arc<_> as ColumnLike>::functions_reached_by(&col_arc, call, &db)
                .expect("the call is in the default")
                .map(|function| function.name().to_owned())
                .collect();
            assert_eq!(reached, ["zero"]);
            assert_eq!(<Arc<_> as ColumnLike>::generation_expression(&col_arc), None);
            assert!(!<Arc<_> as ColumnLike>::is_generated(&col_arc, &db));
            assert_eq!(<Arc<_> as ColumnLike>::table(&col_arc, &db).table_name(), "products");
            assert_eq!(
                <Arc<_> as ColumnLike>::column_id(&col_arc, &db).expect("column_id failed"),
                Some(1)
            );
            assert_eq!(
                <Arc<_> as ColumnLike>::column_doc(&col_arc, &db).expect("column_doc failed"),
                None
            );

            let created = created_db();
            let next = Arc::new(created_column(&created).clone());
            assert_eq!(
                <Arc<_> as ColumnLike>::created_from_query(&next, &created)
                    .map(|output| output.ordinal()),
                Some(1)
            );
        }
    }

    mod is_textual_tests {
        use super::*;

        fn make_db(sql: &str) -> ParserDB {
            ParserDB::parse(&GenericDialect {}, sql).expect("parse")
        }

        #[test]
        fn textual_for_text_and_varchar() {
            let db = make_db("CREATE TABLE t (a TEXT, b VARCHAR, c CHAR);");
            let t = db
                .table_by_target(TargetName::new("t", false), IdentifierCase::AsWritten)
                .expect("unambiguous lookup")
                .unwrap();
            for col_name in &["a", "b", "c"] {
                let col = t.column(col_name, &db, IdentifierCase::AsWritten).unwrap().unwrap();
                assert!(col.data_type(&db).is_textual(&db), "{col_name} should be textual");
            }
        }

        #[test]
        fn textual_for_newly_classified_string_types() {
            let db =
                make_db("CREATE TABLE t (a TINYTEXT, b LONGTEXT, c CLOB, d NVARCHAR, e STRING);");
            let t = db
                .table_by_target(TargetName::new("t", false), IdentifierCase::AsWritten)
                .expect("unambiguous lookup")
                .unwrap();
            for col_name in &["a", "b", "c", "d", "e"] {
                let col = t.column(col_name, &db, IdentifierCase::AsWritten).unwrap().unwrap();
                assert!(col.data_type(&db).is_textual(&db), "{col_name} should be textual");
            }
        }

        #[test]
        fn not_textual_for_int_bytea_interval() {
            let db = make_db("CREATE TABLE t (a INT, b BYTEA, c INTERVAL);");
            let t = db
                .table_by_target(TargetName::new("t", false), IdentifierCase::AsWritten)
                .expect("unambiguous lookup")
                .unwrap();
            for col_name in &["a", "b", "c"] {
                let col = t.column(col_name, &db, IdentifierCase::AsWritten).unwrap().unwrap();
                assert!(!col.data_type(&db).is_textual(&db), "{col_name} should not be textual");
            }
        }
    }
}
