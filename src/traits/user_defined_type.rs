//! Submodule providing a trait for describing PostgreSQL user-defined types.

use alloc::borrow::Cow;
use core::fmt::Debug;

use crate::{
    errors::LookupError,
    traits::{DatabaseLike, Enumeration, EnumerationMember, Metadata, StructuredField},
    utils::identifier_resolution::stored_identifier,
};

/// The form a user-defined type takes, as `CREATE TYPE` writes it.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub enum UserDefinedTypeKind {
    /// A composite type, `CREATE TYPE name AS (attributes)`, whose name
    /// reaches both the pool of type names and the pool of relation names.
    Composite,
    /// An enum type, `CREATE TYPE name AS ENUM (labels)`.
    Enum,
    /// A range type, `CREATE TYPE name AS RANGE (options)`, which comes with
    /// a multirange of its own, named but not stored as a type of its own.
    Range,
    /// A base type, `CREATE TYPE name (options)`, defined over the functions
    /// its options name.
    Base,
    /// A shell, the bare `CREATE TYPE name;`, which holds a name until a
    /// later definition fills it or a relation or domain takes it over.
    Shell,
}

/// A trait for types that can be treated as PostgreSQL user-defined types,
/// the objects `CREATE TYPE` defines.
///
/// A user-defined type lands where a relation would, in the schema it names
/// or in the first schema on the search path the input creates. Its name
/// comes from the pool of type names of that schema, which holds every other
/// type of that schema, domain included, and the row type of every table,
/// view and materialized view. A composite type takes a relation name too,
/// which an enum, a range and a base type do not.
///
/// See the [PostgreSQL documentation](https://www.postgresql.org/docs/current/sql-createtype.html).
pub trait UserDefinedTypeLike: Clone + Debug + Metadata + Send + Sync {
    /// The database type the user-defined type belongs to.
    type DB: DatabaseLike;

    /// Returns the type's documentation.
    ///
    /// The `--` block above `CREATE TYPE` documents the type, and `COMMENT ON
    /// TYPE` replaces it. Empty text or `IS NULL` removes it, while a rename
    /// keeps it.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when the database does not
    /// hold this type.
    ///
    /// # Example
    ///
    /// ```rust
    /// # fn main() -> Result<(), sql_traits::errors::Error> {
    /// use sql_traits::prelude::*;
    /// use sqlparser::dialect::PostgreSqlDialect;
    /// let database =
    ///     ParserDB::parse(&PostgreSqlDialect {}, "-- Mood\nCREATE TYPE mood AS ENUM ('happy');")?;
    /// let user_type = database.user_defined_types().next().expect("the type is recorded");
    /// assert_eq!(user_type.type_doc(&database)?, Some("Mood"));
    /// # Ok(())
    /// # }
    /// ```
    fn type_doc<'db>(&self, database: &'db Self::DB) -> Result<Option<&'db str>, LookupError>;

    /// Returns the extension the type is a member of, or `None` for a type no
    /// extension owns.
    ///
    /// PostgreSQL refuses to drop such a type on its own, since it goes with
    /// the extension. A catalog reads the membership from the `pg_depend` rows
    /// with `deptype = 'e'`. [`ParserDB`](crate::structs::ParserDB) models no
    /// extension's members, so it answers `None` for every type it holds.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold this type.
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
    ///     "CREATE EXTENSION postgis; CREATE TYPE mood AS ENUM ('sad');",
    /// )?;
    /// let mood = db.user_defined_types().next().expect("the type is recorded");
    /// assert!(mood.extension(&db)?.is_none());
    /// # Ok(())
    /// # }
    /// ```
    fn extension<'db>(
        &self,
        database: &'db Self::DB,
    ) -> Result<Option<&'db <Self::DB as DatabaseLike>::Extension>, LookupError>;

    /// Returns the name of the type.
    ///
    /// # Example
    ///
    /// ```rust
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    ///
    /// let db = ParserDB::parse(&GenericDialect {}, "CREATE TYPE mood AS ENUM ('sad');")?;
    /// let type_ = db.user_defined_types().next().unwrap();
    /// assert_eq!(type_.name(), "mood");
    /// # Ok(())
    /// # }
    /// ```
    fn name(&self) -> &str;

    /// Returns whether the type name was quoted in SQL.
    ///
    /// An unquoted name folds to lowercase when it is stored, so an
    /// implementation over a source that preserves quoting answers it from
    /// the quoting its source kept.
    fn name_is_quoted(&self) -> bool;

    /// Returns the name PostgreSQL stores for this type: an unquoted
    /// identifier folds to lowercase, a quoted one keeps its case.
    #[inline]
    fn stored_name(&self) -> Cow<'_, str> {
        stored_identifier(self.name(), self.name_is_quoted())
    }

    /// Returns the schema the type was created in, or `None` for one created
    /// in the default schema without naming it.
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
    ///     "
    /// CREATE SCHEMA types;
    /// CREATE TYPE types.mood AS ENUM ('sad');
    /// CREATE TYPE mood AS ENUM ('sad');
    /// ",
    /// )?;
    /// let schema_of = |name: &str| {
    ///     db.user_defined_types()
    ///         .find(|type_| type_.name() == name && type_.schema().is_some())
    ///         .unwrap()
    ///         .schema()
    /// };
    /// assert_eq!(schema_of("mood"), Some("types"));
    /// # Ok(())
    /// # }
    /// ```
    fn schema(&self) -> Option<&str>;

    /// Returns whether the schema identifier was quoted in SQL.
    ///
    /// This only matters when [`Self::schema`] returns `Some`.
    fn schema_is_quoted(&self) -> bool;

    /// Returns the name PostgreSQL stores for this type's schema.
    #[inline]
    fn stored_schema(&self) -> Option<Cow<'_, str>> {
        self.schema().map(|schema| stored_identifier(schema, self.schema_is_quoted()))
    }

    /// Returns the form the type takes.
    ///
    /// # Example
    ///
    /// ```rust
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::{
    ///     prelude::*,
    ///     traits::{UserDefinedTypeKind, UserDefinedTypeLike},
    /// };
    ///
    /// let db = ParserDB::parse(
    ///     &GenericDialect {},
    ///     "
    /// CREATE TYPE point AS (x int, y int);
    /// CREATE TYPE mood AS ENUM ('sad');
    /// CREATE TYPE span AS RANGE (subtype = int);
    /// CREATE TYPE moodless;
    /// ",
    /// )?;
    /// let kinds: Vec<_> = db.user_defined_types().map(|type_| type_.kind()).collect();
    /// assert!(kinds.contains(&UserDefinedTypeKind::Composite));
    /// assert!(kinds.contains(&UserDefinedTypeKind::Enum));
    /// assert!(kinds.contains(&UserDefinedTypeKind::Range));
    /// assert!(kinds.contains(&UserDefinedTypeKind::Shell));
    /// # Ok(())
    /// # }
    /// ```
    fn kind(&self) -> UserDefinedTypeKind;

    /// Returns the labels of an enum type in their sort order, with every
    /// `ALTER TYPE ... ADD VALUE` applied, or `None` for every other kind.
    ///
    /// An enum type identifies a label by its position, so the labels answer
    /// as [`DataTypeLike::enumeration`](crate::traits::DataTypeLike::enumeration)
    /// answers a column of the type, without values or width. A catalog reads
    /// them from `pg_enum` ordered by `enumsortorder`.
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
    ///     "CREATE TYPE access_level AS ENUM ('read', 'admin');
    ///      ALTER TYPE access_level ADD VALUE 'write' BEFORE 'admin';
    ///      CREATE TYPE pair AS (x int, y int);",
    /// )?;
    /// let type_named = |name: &str| db.user_defined_types().find(|type_| type_.name() == name);
    /// let enumeration = type_named("access_level").unwrap().enumeration().unwrap();
    /// let labels: Vec<_> = enumeration.into_members().map(EnumerationMember::label).collect();
    /// assert_eq!(labels, ["read", "write", "admin"]);
    /// assert!(type_named("pair").unwrap().enumeration().is_none());
    /// # Ok(())
    /// # }
    /// ```
    fn enumeration(&self) -> Option<Enumeration<impl Iterator<Item = EnumerationMember<'_>>>>;

    /// Returns each attribute of a composite type as a field, in declaration
    /// order, or `None` for every other kind.
    ///
    /// A function returning the type outputs one column per attribute when
    /// called in `FROM`, as `pg_attribute` lists them for the type's
    /// `typrelid`. Each field names the attribute and carries its declared
    /// type and the collation it declares, with the facts that collation
    /// reached when the type was declared, the fields
    /// [`DataTypeLike::structured_fields`](crate::traits::DataTypeLike::structured_fields)
    /// answers for a column of the type.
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
    ///     "CREATE TYPE pair AS (left_side INT, \"Right\" VARCHAR(3) COLLATE \"C\");
    ///      CREATE TYPE mood AS ENUM ('sad');",
    /// )?;
    /// let type_named = |name: &str| db.user_defined_types().find(|type_| type_.name() == name);
    /// let attributes: Vec<_> = type_named("pair")
    ///     .unwrap()
    ///     .attributes(&db)
    ///     .unwrap()
    ///     .map(|field| {
    ///         let data_type = field.data_type();
    ///         (field.name(), field.name_is_quoted(), data_type.max_character_length(&db))
    ///     })
    ///     .collect();
    /// assert_eq!(attributes, [(Some("left_side"), false, None), (Some("Right"), true, Some(3))]);
    /// let right = type_named("pair").unwrap().attributes(&db).unwrap().nth(1).unwrap();
    /// let ColumnCollation::Named(collation) = right.collation() else {
    ///     panic!("a declared COLLATE names the collation");
    /// };
    /// assert_eq!(collation.name().name(), "C");
    /// assert!(type_named("mood").unwrap().attributes(&db).is_none());
    /// # Ok(())
    /// # }
    /// ```
    fn attributes<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Option<impl Iterator<Item = StructuredField<'db, <Self::DB as DatabaseLike>::DataType>>>;
}
