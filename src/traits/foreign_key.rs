//! Submodule definining the `ForeignKeyLike` trait for SQL referenced keys.

use alloc::{borrow::Cow, boxed::Box, vec::Vec};
use core::{borrow::Borrow, fmt::Debug};

use sqlparser::ast::{
    ConstraintReferenceMatchKind, Expr, Ident, IsNotNullSyntax, IsNullSyntax, ReferentialAction,
};

use crate::{
    errors::LookupError,
    structs::{Assumption, CheckedRows, ConstraintDeferral, Outcomes, TargetName, holding_checks},
    traits::{ColumnLike, DatabaseLike, Metadata, TableIndexLike, TableLike},
};

/// A foreign key constraint is a rule that specifies a relationship between
/// two tables. This trait represents such a foreign key constraint in a
/// database-agnostic way.
pub trait ForeignKeyLike:
    Debug
    + Clone
    + Send
    + Sync
    + Eq
    + Metadata
    + Ord
    + Borrow<<<Self as ForeignKeyLike>::DB as DatabaseLike>::ForeignKey>
{
    /// The database type associated with the foreign key.
    type DB: DatabaseLike<ForeignKey: Borrow<Self>>;

    /// Returns the name of the foreign key, if it has one.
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
    ///     CONSTRAINT fk_host_ref FOREIGN KEY (id) REFERENCES referenced_table(id),
    ///     FOREIGN KEY (id) REFERENCES referenced_table(id)
    /// );
    /// ",
    /// )?;
    /// let host_table = db
    ///     .table_by_target(TargetName::new("host_table", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// let foreign_keys: Vec<_> = host_table.foreign_keys(&db)?.collect();
    /// let named_fk = &foreign_keys[0];
    /// let unnamed_fk = &foreign_keys[1];
    /// assert_eq!(named_fk.foreign_key_name(), Some("fk_host_ref"));
    /// assert_eq!(unnamed_fk.foreign_key_name(), None);
    /// # Ok(())
    /// # }
    /// ```
    fn foreign_key_name(&self) -> Option<&str>;

    /// Returns the name the foreign key answers to: the one written, or on
    /// PostgreSQL the one it was given when it was created, which renaming
    /// the table or a column later leaves alone. A written name is returned as
    /// PostgreSQL stores it.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold the table of this foreign key.
    ///
    /// # Example
    ///
    /// ```rust
    /// #  fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::{errors::LookupError, prelude::*};
    /// use sqlparser::dialect::PostgreSqlDialect;
    ///
    /// let db = ParserDB::parse(&PostgreSqlDialect {},
    ///     "CREATE TABLE users (id INT PRIMARY KEY);
    ///      CREATE TABLE posts (author INT REFERENCES users, editor INT, FOREIGN KEY (editor) REFERENCES users);",
    /// )?;
    /// let table =
    ///     db.table_by_target(TargetName::new("posts", false), IdentifierCase::AsWritten)?.unwrap();
    /// let names = table
    ///     .foreign_keys(&db)?
    ///     .map(|key| Ok(key.constraint_name(&db)?.map(|name| name.into_owned())))
    ///     .collect::<Result<Vec<_>, LookupError>>()?;
    /// assert_eq!(names, [Some("posts_author_fkey".to_owned()), Some("posts_editor_fkey".to_owned())]);
    /// # Ok(())
    /// # }
    /// ```
    fn constraint_name<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<Option<Cow<'db, str>>, LookupError>;

    /// Returns the place of the foreign key in the order the database created
    /// its foreign keys in, comparable across tables.
    ///
    /// PostgreSQL runs the referential actions one change sets off in this
    /// order. Only the order of the numbers means anything.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold this foreign key.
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
    ///     "CREATE TABLE users (id INT PRIMARY KEY);
    ///      CREATE TABLE posts (author INT REFERENCES users);
    ///      CREATE TABLE likes (author INT REFERENCES users);",
    /// )?;
    /// let created = |name| {
    ///     let table = db.table_by_target(TargetName::new(name, false), IdentifierCase::AsWritten)?;
    ///     let key = table.unwrap().foreign_keys(&db)?.next().unwrap();
    ///     key.creation_order(&db)
    /// };
    /// assert!(created("posts")? < created("likes")?);
    /// # Ok(())
    /// # }
    /// ```
    fn creation_order(&self, database: &Self::DB) -> Result<u64, LookupError>;

    /// Returns the documentation `COMMENT ON CONSTRAINT` gave the foreign
    /// key, reached by the name [`Self::constraint_name`] answers.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold the table of this foreign key.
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
    ///     "CREATE TABLE users (id INT PRIMARY KEY);
    ///      CREATE TABLE posts (author INT REFERENCES users, editor INT REFERENCES users);
    ///      COMMENT ON CONSTRAINT posts_author_fkey ON posts IS 'writes';",
    /// )?;
    /// let table =
    ///     db.table_by_target(TargetName::new("posts", false), IdentifierCase::AsWritten)?.unwrap();
    /// let docs = table
    ///     .foreign_keys(&db)?
    ///     .map(|key| key.constraint_doc(&db))
    ///     .collect::<Result<Vec<_>, _>>()?;
    /// assert_eq!(docs, [Some("writes"), None]);
    /// # Ok(())
    /// # }
    /// ```
    fn constraint_doc<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<Option<&'db str>, LookupError>
    where
        Self: 'db;

    /// Returns the action the foreign key takes on its referencing rows when
    /// a referenced row is deleted, [`ReferentialAction::NoAction`] when the
    /// declaration writes no `ON DELETE` clause.
    ///
    /// # Example
    ///
    /// ```rust
    /// #  fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    /// use sqlparser::ast::ReferentialAction;
    ///
    /// let db = ParserDB::parse(
    ///     &GenericDialect {},
    ///     "
    /// CREATE TABLE referenced_table (id INT PRIMARY KEY);
    /// CREATE TABLE host_table (
    ///     id INT,
    ///     FOREIGN KEY (id) REFERENCES referenced_table(id) ON DELETE SET NULL,
    ///     FOREIGN KEY (id) REFERENCES referenced_table(id)
    /// );
    /// ",
    /// )?;
    /// let host_table = db
    ///     .table_by_target(TargetName::new("host_table", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// let foreign_keys: Vec<_> = host_table.foreign_keys(&db)?.collect();
    /// assert_eq!(foreign_keys[0].on_delete(&db), ReferentialAction::SetNull);
    /// assert_eq!(foreign_keys[1].on_delete(&db), ReferentialAction::NoAction);
    /// # Ok(())
    /// # }
    /// ```
    fn on_delete(&self, database: &Self::DB) -> ReferentialAction;

    /// Returns the action the foreign key takes on its referencing rows when
    /// a referenced key is updated, [`ReferentialAction::NoAction`] when the
    /// declaration writes no `ON UPDATE` clause.
    ///
    /// # Example
    ///
    /// ```rust
    /// #  fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    /// use sqlparser::ast::ReferentialAction;
    ///
    /// let db = ParserDB::parse(
    ///     &GenericDialect {},
    ///     "
    /// CREATE TABLE referenced_table (id INT PRIMARY KEY);
    /// CREATE TABLE host_table (
    ///     id INT,
    ///     FOREIGN KEY (id) REFERENCES referenced_table(id) ON UPDATE CASCADE,
    ///     FOREIGN KEY (id) REFERENCES referenced_table(id)
    /// );
    /// ",
    /// )?;
    /// let host_table = db
    ///     .table_by_target(TargetName::new("host_table", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// let foreign_keys: Vec<_> = host_table.foreign_keys(&db)?.collect();
    /// assert_eq!(foreign_keys[0].on_update(&db), ReferentialAction::Cascade);
    /// assert_eq!(foreign_keys[1].on_update(&db), ReferentialAction::NoAction);
    /// # Ok(())
    /// # }
    /// ```
    fn on_update(&self, database: &Self::DB) -> ReferentialAction;

    /// Returns the host table that contains the foreign key.
    ///
    /// # Arguments
    ///
    /// * `database` - A reference to the database instance to which the foreign
    ///   key belongs.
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
    ///     FOREIGN KEY (id) REFERENCES referenced_table(id)
    /// );
    /// ",
    /// )?;
    /// let host_table = db
    ///     .table_by_target(TargetName::new("host_table", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// let foreign_key = host_table.foreign_keys(&db)?.next().expect("Should have a foreign key");
    /// let fk_host_table = foreign_key.host_table(&db);
    /// assert_eq!(fk_host_table, host_table);
    /// # Ok(())
    /// # }
    /// ```
    fn host_table<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> &'db <Self::DB as DatabaseLike>::Table
    where
        Self: 'db;

    /// Returns the referenced table, the one the `REFERENCES` clause reached
    /// when the foreign key was declared.
    ///
    /// SQLite binds a key to no table, so under it this is whichever table
    /// holds the name now, in the schema of the host table.
    ///
    /// # Arguments
    ///
    /// * `database` - A reference to the database instance to which the foreign
    ///   key belongs.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError`] when `database` does not hold the host table of
    /// this foreign key, or when the table or column it references is
    /// absent, which under SQLite includes a target never created, dropped,
    /// or whose name a view holds.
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
    /// CREATE TABLE referenced_table (id INT PRIMARY KEY, name TEXT);
    /// CREATE TABLE host_table (
    ///     id INT,
    ///     FOREIGN KEY (id) REFERENCES referenced_table(id)
    /// );
    /// ",
    /// )?;
    /// let host_table = db
    ///     .table_by_target(TargetName::new("host_table", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// let foreign_key = host_table.foreign_keys(&db)?.next().expect("Should have a foreign key");
    /// let referenced_table = foreign_key.referenced_table(&db)?;
    /// assert_eq!(referenced_table.table_name(), "referenced_table");
    /// # Ok(())
    /// # }
    /// ```
    fn referenced_table<'db>(
        &self,
        database: &'db Self::DB,
    ) -> Result<&'db <Self::DB as DatabaseLike>::Table, LookupError>;

    /// Returns the table name the `REFERENCES` clause names, as ingestion
    /// bound it.
    ///
    /// The name carries the qualifier of the table it reached when the key was
    /// declared, or none for a table in the default schema, and keeps the
    /// quoting written on the table name. Unlike [`Self::referenced_table`]
    /// this applies no resolution and cannot fail, so a caller with its own
    /// resolution rules can read the target and resolve it itself.
    ///
    /// # Example
    ///
    /// ```rust
    /// # fn main() -> Result<(), sql_traits::errors::Error> {
    /// use sql_traits::prelude::*;
    ///
    /// let db = ParserDB::parse(
    ///     &GenericDialect {},
    ///     "
    /// CREATE SCHEMA app;
    /// CREATE TABLE app.\"Docs\" (id INT PRIMARY KEY);
    /// CREATE TABLE host_table (
    ///     id INT,
    ///     FOREIGN KEY (id) REFERENCES app.\"Docs\"(id)
    /// );
    /// ",
    /// )?;
    /// let host_table = db
    ///     .table_by_target(TargetName::new("host_table", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// let foreign_key = host_table.foreign_keys(&db)?.next().unwrap();
    /// let target = foreign_key.referenced_table_name();
    /// assert_eq!(target.name(), "Docs");
    /// assert!(target.name_is_quoted());
    /// assert_eq!(target.schema(), Some("app"));
    /// assert!(!target.schema_is_quoted());
    /// assert_eq!(target.to_string(), "app.\"Docs\"");
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// A reference to the default schema reads back with no qualifier:
    ///
    /// ```rust
    /// # fn main() -> Result<(), sql_traits::errors::Error> {
    /// use sql_traits::prelude::*;
    ///
    /// let db = ParserDB::parse(
    ///     &GenericDialect {},
    ///     "
    /// CREATE TABLE referenced_table (id INT PRIMARY KEY);
    /// CREATE TABLE host_table (
    ///     id INT,
    ///     FOREIGN KEY (id) REFERENCES referenced_table(id)
    /// );
    /// ",
    /// )?;
    /// let host_table = db
    ///     .table_by_target(TargetName::new("host_table", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// let foreign_key = host_table.foreign_keys(&db)?.next().unwrap();
    /// let target = foreign_key.referenced_table_name();
    /// assert_eq!(target.name(), "referenced_table");
    /// assert_eq!(target.schema(), None);
    /// # Ok(())
    /// # }
    /// ```
    fn referenced_table_name(&self) -> TargetName<'_>;

    /// Returns the names of the columns the `REFERENCES` clause names, as
    /// ingestion bound them, in the order written, each with whether it was
    /// quoted.
    ///
    /// Like [`Self::referenced_table_name`] this applies no resolution and
    /// cannot fail, so it reads a key whose target is absent or holds no
    /// matching key, which SQLite stores. A key naming no columns references
    /// the primary key of its target and reads back empty under a dialect
    /// binding keys on use. A dialect binding keys at declaration spells that
    /// primary key out, the way `confkey` does, so the key reads back with it.
    ///
    /// # Example
    ///
    /// ```rust
    /// # fn main() -> Result<(), sql_traits::errors::Error> {
    /// use sql_traits::prelude::*;
    /// use sqlparser::dialect::{PostgreSqlDialect, SQLiteDialect};
    ///
    /// let db = ParserDB::parse(
    ///     &SQLiteDialect {},
    ///     "CREATE TABLE named (a, b, FOREIGN KEY (a, b) REFERENCES absent (\"Code\", id));
    ///      CREATE TABLE implied (parent_id REFERENCES absent);",
    /// )?;
    /// let named =
    ///     db.table_by_target(TargetName::new("named", false), IdentifierCase::AsWritten)?.unwrap();
    /// let foreign_key = named.foreign_keys(&db)?.next().unwrap();
    /// let written: Vec<(&str, bool)> = foreign_key.referenced_column_names().collect();
    /// assert_eq!(written, [("Code", true), ("id", false)]);
    /// let implied =
    ///     db.table_by_target(TargetName::new("implied", false), IdentifierCase::AsWritten)?.unwrap();
    /// let foreign_key = implied.foreign_keys(&db)?.next().unwrap();
    /// assert_eq!(foreign_key.referenced_column_names().next(), None);
    ///
    /// let db = ParserDB::parse(
    ///     &PostgreSqlDialect {},
    ///     "CREATE TABLE parent (id INT PRIMARY KEY);
    ///      CREATE TABLE implied (parent_id INT REFERENCES parent);",
    /// )?;
    /// let implied =
    ///     db.table_by_target(TargetName::new("implied", false), IdentifierCase::AsWritten)?.unwrap();
    /// let foreign_key = implied.foreign_keys(&db)?.next().unwrap();
    /// let bound: Vec<(&str, bool)> = foreign_key.referenced_column_names().collect();
    /// assert_eq!(bound, [("id", false)]);
    /// # Ok(())
    /// # }
    /// ```
    fn referenced_column_names(&self) -> impl Iterator<Item = (&str, bool)>;

    /// Returns an iterator over the columns in the host table that are part of
    /// the foreign key.
    ///
    /// # Arguments
    ///
    /// * `database` - A reference to the database instance to which the foreign
    ///   key belongs.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError`] when `database` does not hold the host table of
    /// this foreign key, or when the host table does not declare one of the
    /// named columns.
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
    /// CREATE TABLE referenced_table (id1 INT, id2 INT, PRIMARY KEY (id1, id2));
    /// CREATE TABLE host_table (
    ///     ref_id1 INT,
    ///     ref_id2 INT,
    ///     FOREIGN KEY (ref_id1, ref_id2) REFERENCES referenced_table(id1, id2)
    /// );
    /// ",
    /// )?;
    /// let host_table = db
    ///     .table_by_target(TargetName::new("host_table", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// let foreign_key = host_table.foreign_keys(&db)?.next().expect("Should have a foreign key");
    /// let host_column_names: Vec<&str> =
    ///     foreign_key.host_columns(&db)?.map(|col| col.column_name()).collect();
    /// assert_eq!(host_column_names, vec!["ref_id1", "ref_id2"]);
    /// # Ok(())
    /// # }
    /// ```
    fn host_columns<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<impl Iterator<Item = &'db <Self::DB as DatabaseLike>::Column>, LookupError>
    where
        Self: 'db;

    /// Returns the host column associated with the foreign key if it consists
    /// of a single column; returns `None` if the foreign key is composite.
    ///
    /// # Arguments
    ///
    /// * `database` - A reference to the database instance to which the foreign
    ///   key belongs.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError`] when `database` does not hold the host table of
    /// this foreign key, or when the host table does not declare one of the
    /// named columns.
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
    ///   id INT,
    /// FOREIGN KEY (id) REFERENCES referenced_table(id)
    /// );
    /// CREATE TABLE composite_fk_table (
    /// ref_id1 INT,
    /// ref_id2 INT,
    /// PRIMARY KEY (ref_id1, ref_id2),
    /// FOREIGN KEY (ref_id1, ref_id2) REFERENCES composite_fk_table(ref_id1, ref_id2)
    /// );
    /// ",
    /// )?;
    ///
    /// let host_table = db
    ///     .table_by_target(TargetName::new("host_table", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// let foreign_key = host_table.foreign_keys(&db)?.next().expect("Should have a foreign key");
    /// let host_column = foreign_key.host_column(&db)?.expect("Should have a single host column");
    /// assert_eq!(host_column.column_name(), "id");
    /// let composite_fk_table = db
    ///     .table_by_target(TargetName::new("composite_fk_table", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// let composite_foreign_key =
    ///     composite_fk_table.foreign_keys(&db)?.next().expect("Should have a foreign key");
    /// assert!(
    ///     composite_foreign_key.host_column(&db)?.is_none(),
    ///     "Composite foreign key should not have a single host column"
    /// );
    /// # Ok(())
    /// # }
    /// ```
    #[inline]
    fn host_column<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<Option<&'db <Self::DB as DatabaseLike>::Column>, LookupError> {
        let mut host_columns = self.host_columns(database)?;
        let Some(first_column) = host_columns.next() else {
            return Ok(None);
        };
        Ok(if host_columns.next().is_none() { Some(first_column) } else { None })
    }

    /// Returns whether the current foreign key is the only key in the
    /// host table which employs the same set of host columns.
    ///
    /// # Arguments
    ///
    /// * `database` - A reference to the database instance to which the foreign
    ///   key belongs.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError`] when `database` does not hold the host table of
    /// this foreign key, or when the host table does not declare one of the
    /// named columns.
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
    /// CREATE TABLE grandparent_table (id INT PRIMARY KEY);
    /// CREATE TABLE parent_table (id INT PRIMARY KEY, FOREIGN KEY (id) REFERENCES grandparent_table(id));
    /// CREATE TABLE host_table (
    ///   id INT,
    ///   FOREIGN KEY (id) REFERENCES parent_table(id),
    ///   FOREIGN KEY (id) REFERENCES grandparent_table(id)
    /// );
    /// ",
    /// )?;
    /// let host_table = db
    ///     .table_by_target(TargetName::new("host_table", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// let host_columns = host_table.foreign_keys(&db)?.collect::<Vec<_>>();
    /// let [first_fk, second_fk] = host_columns.as_slice() else {
    ///     panic!("Expected two foreign keys");
    /// };
    /// assert!(first_fk.shares_host_tables(&db)?, "First foreign key should share host columns");
    /// assert!(second_fk.shares_host_tables(&db)?, "Second foreign key should share host columns");
    /// let parent_table = db
    ///     .table_by_target(TargetName::new("parent_table", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// let parent_fk = parent_table.foreign_keys(&db)?.next().expect("Should have a foreign key");
    /// assert!(
    ///     !parent_fk.shares_host_tables(&db)?,
    ///     "Parent foreign key should not share host columns"
    /// );
    /// # Ok(())
    /// # }
    /// ```
    #[inline]
    fn shares_host_tables(&self, database: &Self::DB) -> Result<bool, LookupError> {
        let mut host_columns: Vec<_> = self.host_columns(database)?.collect();
        host_columns.sort_unstable();
        let host_table = self.host_table(database);
        for fk in host_table.foreign_keys(database)? {
            let fk: &Self = fk.borrow();
            if fk == self {
                continue;
            }
            let mut fk_host_columns: Vec<_> = fk.host_columns(database)?.collect();
            fk_host_columns.sort_unstable();
            if fk_host_columns == host_columns {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Returns the number of host columns in the foreign key.
    ///
    /// # Arguments
    /// * `database` - A reference to the database instance to which the foreign
    ///   key belongs.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError`] when `database` does not hold the host table of
    /// this foreign key, or when the host table does not declare one of the
    /// named columns.
    ///
    /// # Example
    ///
    /// ```rust
    /// #  fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    /// let db = ParserDB::parse(
    ///     &GenericDialect {},
    ///     "
    /// CREATE TABLE referenced_table (id1 INT, id2 INT, PRIMARY KEY (id1, id2));
    /// CREATE TABLE host_table (
    ///     ref_id1 INT,
    ///     ref_id2 INT,
    ///     FOREIGN KEY (ref_id1, ref_id2) REFERENCES referenced_table(id1, id2)
    /// );
    /// ",
    /// )?;
    /// let host_table = db
    ///     .table_by_target(TargetName::new("host_table", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// let foreign_key = host_table.foreign_keys(&db)?.next().expect("Should have a foreign key");
    /// assert_eq!(foreign_key.number_of_host_columns(&db)?, 2);
    /// # Ok(())
    /// # }
    /// ```
    #[inline]
    fn number_of_host_columns(&self, database: &Self::DB) -> Result<usize, LookupError> {
        Ok(self.host_columns(database)?.count())
    }

    /// Returns whether the foreign key is composite (i.e., consists of more
    /// than one column).
    ///
    /// # Arguments
    ///
    /// * `database` - A reference to the database instance to which the foreign
    ///   key belongs.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError`] when `database` does not hold the host table of
    /// this foreign key, or when the host table does not declare one of the
    /// named columns.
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
    /// CREATE TABLE referenced_table (id1 INT, id2 INT, name TEXT UNIQUE, PRIMARY KEY (id1, id2));
    /// CREATE TABLE single_fk_table (
    ///     ref_name TEXT,
    ///     FOREIGN KEY (ref_name) REFERENCES referenced_table(name)
    /// );
    /// CREATE TABLE composite_fk_table (
    ///     ref_id1 INT,
    ///     ref_id2 INT,
    ///     FOREIGN KEY (ref_id1, ref_id2) REFERENCES referenced_table(id1, id2)
    /// );
    /// ",
    /// )?;
    /// let single_fk_table = db
    ///     .table_by_target(TargetName::new("single_fk_table", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// let composite_fk_table = db
    ///     .table_by_target(TargetName::new("composite_fk_table", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// let single_fk = single_fk_table.foreign_keys(&db)?.next().expect("Should have a foreign key");
    /// let composite_fk =
    ///     composite_fk_table.foreign_keys(&db)?.next().expect("Should have a foreign key");
    /// assert!(!single_fk.is_composite(&db)?);
    /// assert!(composite_fk.is_composite(&db)?);
    /// # Ok(())
    /// # }
    /// ```
    #[inline]
    fn is_composite(&self, database: &Self::DB) -> Result<bool, LookupError> {
        Ok(self.host_columns(database)?.nth(1).is_some())
    }

    /// Returns the match kind of the foreign key.
    ///
    /// # Example
    ///
    /// ```rust
    /// #  fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    /// use sqlparser::ast::ConstraintReferenceMatchKind;
    ///
    /// let db = ParserDB::parse(
    ///     &GenericDialect {},
    ///     "
    /// CREATE TABLE referenced_table (id INT PRIMARY KEY);
    /// CREATE TABLE host_table (
    ///     id INT,
    ///     FOREIGN KEY (id) REFERENCES referenced_table(id) MATCH FULL
    /// );
    /// ",
    /// )?;
    /// let host_table = db
    ///     .table_by_target(TargetName::new("host_table", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// let foreign_key = host_table.foreign_keys(&db)?.next().expect("Should have a foreign key");
    /// assert_eq!(foreign_key.match_kind(&db), ConstraintReferenceMatchKind::Full);
    /// # Ok(())
    /// # }
    /// ```
    fn match_kind(&self, database: &Self::DB) -> ConstraintReferenceMatchKind;

    /// Returns whether the foreign key is labelled with a `MATCH FULL` clause.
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
    /// CREATE TABLE full_match_table (
    ///     id INT,
    ///     FOREIGN KEY (id) REFERENCES referenced_table(id) MATCH FULL
    /// );
    /// CREATE TABLE normal_table (
    ///     id INT,
    ///     FOREIGN KEY (id) REFERENCES referenced_table(id)
    /// );
    /// ",
    /// )?;
    /// let full_match_table = db
    ///     .table_by_target(TargetName::new("full_match_table", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// let normal_table = db
    ///     .table_by_target(TargetName::new("normal_table", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// let full_match_fk =
    ///     full_match_table.foreign_keys(&db)?.next().expect("Should have a foreign key");
    /// let normal_fk = normal_table.foreign_keys(&db)?.next().expect("Should have a foreign key");
    /// assert!(full_match_fk.match_full(&db));
    /// assert!(!normal_fk.match_full(&db));
    /// # Ok(())
    /// # }
    /// ```
    #[inline]
    fn match_full(&self, database: &Self::DB) -> bool {
        matches!(self.match_kind(database), ConstraintReferenceMatchKind::Full)
    }

    /// Returns whether the rows the host table held when the foreign key
    /// arrived have been checked against it.
    ///
    /// False for a foreign key added `NOT VALID` until `ALTER TABLE ...
    /// VALIDATE CONSTRAINT` runs, and always false for a foreign key the
    /// database does not enforce, matching `pg_constraint.convalidated`. New
    /// rows are checked only when the key is enforced. Defaults to `true`,
    /// which is what every foreign key neither added `NOT VALID` nor written
    /// `NOT ENFORCED` means.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold the host table of this foreign key.
    ///
    /// # Example
    ///
    /// ```rust
    /// #  fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    /// use sqlparser::dialect::PostgreSqlDialect;
    ///
    /// let added = "CREATE TABLE customers (id INT PRIMARY KEY);
    ///     CREATE TABLE orders (customer INT);
    ///     ALTER TABLE orders ADD CONSTRAINT buyer FOREIGN KEY (customer) REFERENCES customers (id) NOT VALID;";
    /// for (sql, validated) in [
    ///     (added.to_owned(), false),
    ///     (format!("{added} ALTER TABLE orders VALIDATE CONSTRAINT buyer;"), true),
    /// ] {
    ///     let db = ParserDB::parse(&PostgreSqlDialect {}, &sql)?;
    ///     let table = db
    ///         .table_by_target(TargetName::new("orders", false), IdentifierCase::AsWritten)?
    ///         .unwrap();
    ///     let foreign_key = table.foreign_keys(&db)?.next().unwrap();
    ///     assert_eq!(foreign_key.is_validated(&db)?, validated);
    /// }
    /// # Ok(())
    /// # }
    /// ```
    #[inline]
    fn is_validated(&self, _database: &Self::DB) -> Result<bool, LookupError> {
        Ok(true)
    }

    /// Returns whether the database checks rows against the foreign key. A
    /// foreign key written `NOT ENFORCED` is never checked, matching
    /// `pg_constraint.conenforced`.
    ///
    /// Defaults to `true`, which is what every foreign key not spelling the
    /// attribute means.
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
    ///     "CREATE TABLE customers (id INT PRIMARY KEY);
    ///     CREATE TABLE orders (
    ///         buyer INT REFERENCES customers (id) NOT ENFORCED,
    ///         payer INT REFERENCES customers (id)
    ///     );",
    /// )?;
    /// let orders = db.table_by_target(TargetName::new("orders", false), IdentifierCase::AsWritten)?;
    /// let enforced: Vec<_> =
    ///     orders.unwrap().foreign_keys(&db)?.map(|key| key.is_enforced(&db)).collect();
    /// assert_eq!(enforced, [false, true]);
    /// # Ok(())
    /// # }
    /// ```
    #[inline]
    fn is_enforced(&self, _database: &Self::DB) -> bool {
        true
    }

    /// Returns when the foreign key is checked within a transaction,
    /// matching `pg_constraint.condeferrable` and `pg_constraint.condeferred`.
    ///
    /// # Example
    ///
    /// ```rust
    /// # fn main() -> Result<(), sql_traits::errors::Error> {
    /// use sql_traits::prelude::*;
    /// use sqlparser::dialect::PostgreSqlDialect;
    ///
    /// for (clause, deferral) in [
    ///     ("", ConstraintDeferral::NotDeferrable),
    ///     ("DEFERRABLE", ConstraintDeferral::InitiallyImmediate),
    ///     ("INITIALLY DEFERRED", ConstraintDeferral::InitiallyDeferred),
    /// ] {
    ///     let db = ParserDB::parse(
    ///         &PostgreSqlDialect {},
    ///         &format!(
    ///             "CREATE TABLE customers (id INT PRIMARY KEY);
    ///         CREATE TABLE orders (customer INT REFERENCES customers (id) {clause});"
    ///         ),
    ///     )?;
    ///     let orders =
    ///         db.table_by_target(TargetName::new("orders", false), IdentifierCase::AsWritten)?;
    ///     let foreign_key = orders.unwrap().foreign_keys(&db)?.next().unwrap();
    ///     assert_eq!(foreign_key.deferral(&db), deferral);
    /// }
    /// # Ok(())
    /// # }
    /// ```
    fn deferral(&self, database: &Self::DB) -> ConstraintDeferral;

    /// Returns whether the foreign key includes any host columns that are
    /// nullable.
    ///
    /// # Arguments
    ///
    /// * `database` - A reference to the database instance to which the foreign
    ///   key belongs.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError`] when `database` does not hold the host table of
    /// this foreign key, or when the host table does not declare one of the
    /// named columns.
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
    /// CREATE TABLE nullable_host_table (
    ///    id INT,
    ///   FOREIGN KEY (id) REFERENCES referenced_table(id)
    /// );
    /// CREATE TABLE not_null_host_table (
    ///   id INT NOT NULL,
    /// FOREIGN KEY (id) REFERENCES referenced_table(id)
    /// );
    /// ",
    /// )?;
    /// let nullable_host_table = db
    ///     .table_by_target(TargetName::new("nullable_host_table", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// let not_null_host_table = db
    ///     .table_by_target(TargetName::new("not_null_host_table", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// let nullable_fk =
    ///     nullable_host_table.foreign_keys(&db)?.next().expect("Should have a foreign key");
    /// let not_null_fk =
    ///     not_null_host_table.foreign_keys(&db)?.next().expect("Should have a foreign key");
    /// assert!(
    ///     nullable_fk.has_nullable_host_columns(&db)?,
    ///     "FK with nullable host columns should return true"
    /// );
    /// assert!(
    ///     !not_null_fk.has_nullable_host_columns(&db)?,
    ///     "FK with NOT NULL host columns should return false"
    /// );
    /// # Ok(())
    /// # }
    /// ```
    fn has_nullable_host_columns(&self, database: &Self::DB) -> Result<bool, LookupError> {
        for column in self.host_columns(database)? {
            if ColumnLike::is_nullable(column, database)? {
                return Ok(true);
            }
        }

        Ok(false)
    }

    /// Returns whether the foreign key is always enforced, i.e., it cannot be
    /// violated.
    ///
    /// # Implementation note
    ///
    /// A foreign key can be violated when the database does not enforce it,
    /// or when any of its columns is nullable and it is not labelled with a
    /// `MATCH FULL` clause.
    ///
    /// # Arguments
    ///
    /// * `database` - A reference to the database instance to which the foreign
    ///   key belongs.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError`] when `database` does not hold the host table of
    /// this foreign key, or when the host table does not declare one of the
    /// named columns.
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
    /// CREATE TABLE nullable_fk_table (
    ///     id INT NULL,
    ///     FOREIGN KEY (id) REFERENCES referenced_table(id)
    /// );
    /// CREATE TABLE not_null_fk_table (
    ///     id INT NOT NULL,
    ///     FOREIGN KEY (id) REFERENCES referenced_table(id)
    /// );
    /// CREATE TABLE nullable_match_full_table (
    ///     id INT NULL,
    ///     FOREIGN KEY (id) REFERENCES referenced_table(id) MATCH FULL
    /// );
    /// ",
    /// )?;
    /// let nullable_fk_table = db
    ///     .table_by_target(TargetName::new("nullable_fk_table", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// let not_null_fk_table = db
    ///     .table_by_target(TargetName::new("not_null_fk_table", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// let nullable_match_full_table = db
    ///     .table_by_target(
    ///         TargetName::new("nullable_match_full_table", false),
    ///         IdentifierCase::AsWritten,
    ///     )?
    ///     .unwrap();
    /// let nullable_fk =
    ///     nullable_fk_table.foreign_keys(&db)?.next().expect("Should have a foreign key");
    /// let not_null_fk =
    ///     not_null_fk_table.foreign_keys(&db)?.next().expect("Should have a foreign key");
    /// let nullable_match_full_fk =
    ///     nullable_match_full_table.foreign_keys(&db)?.next().expect("Should have a foreign key");
    /// assert!(
    ///     !nullable_fk.is_always_enforced(&db)?,
    ///     "Nullable FK without MATCH FULL should be nullable"
    /// );
    /// assert!(not_null_fk.is_always_enforced(&db)?, "NOT NULL FK should not be nullable");
    /// assert!(
    ///     nullable_match_full_fk.is_always_enforced(&db)?,
    ///     "Nullable FK with MATCH FULL should not be nullable"
    /// );
    /// # Ok(())
    /// # }
    /// ```
    fn is_always_enforced(&self, database: &Self::DB) -> Result<bool, LookupError> {
        Ok((!self.has_nullable_host_columns(database)? || self.match_full(database))
            && self.is_enforced(database))
    }

    /// Returns an iterator over the columns in the referenced table that are
    /// part of the foreign key, the referenced table's primary key in key
    /// order when the key was declared without a column list.
    ///
    /// # Arguments
    ///
    /// * `database` - A reference to the database instance to which the foreign
    ///   key belongs.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError`] when `database` does not hold the host table of
    /// this foreign key, or when the table or column it references is
    /// absent. SQLite checks nothing about the target when the key is
    /// declared, so under it this also reports what SQLite calls a foreign
    /// key mismatch, as [`LookupError::ReferencedColumnsNotUnique`],
    /// [`LookupError::ReferencedPrimaryKeyNotFound`] or
    /// [`LookupError::ForeignKeyColumnCountMismatch`].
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
    /// CREATE TABLE referenced_table (id1 INT, id2 INT, name TEXT, PRIMARY KEY (id1, id2));
    /// CREATE TABLE host_table (
    ///     ref_id1 INT,
    ///     ref_id2 INT,
    ///     FOREIGN KEY (ref_id1, ref_id2) REFERENCES referenced_table(id1, id2)
    /// );
    /// ",
    /// )?;
    /// let host_table = db
    ///     .table_by_target(TargetName::new("host_table", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// let foreign_key = host_table.foreign_keys(&db)?.next().expect("Should have a foreign key");
    /// let referenced_column_names: Vec<&str> =
    ///     foreign_key.referenced_columns(&db)?.map(|col| col.column_name()).collect();
    /// assert_eq!(referenced_column_names, vec!["id1", "id2"]);
    /// # Ok(())
    /// # }
    /// ```
    fn referenced_columns<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<impl Iterator<Item = &'db <Self::DB as DatabaseLike>::Column>, LookupError>
    where
        Self: 'db;

    /// Returns the referenced column associated with the foreign key if it
    /// consists of a single column; returns `None` if the foreign key is
    /// composite.
    ///
    /// # Arguments
    ///
    /// * `database` - A reference to the database instance to which the foreign
    ///   key belongs.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError`] when `database` does not hold the host table of
    /// this foreign key, or when the table or column it references is
    /// absent.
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
    ///   ref_id INT,
    ///   FOREIGN KEY (ref_id) REFERENCES referenced_table(id)
    /// );
    /// CREATE TABLE composite_fk_table (
    ///   ref_id1 INT,
    ///   ref_id2 INT,
    ///   PRIMARY KEY (ref_id1, ref_id2),
    ///   FOREIGN KEY (ref_id1, ref_id2) REFERENCES composite_fk_table(ref_id1, ref_id2)
    /// );
    /// ",
    /// )?;
    ///
    /// let host_table = db
    ///     .table_by_target(TargetName::new("host_table", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// let foreign_key = host_table.foreign_keys(&db)?.next().expect("Should have a foreign key");
    /// let referenced_column =
    ///     foreign_key.referenced_column(&db)?.expect("Should have a single referenced column");
    /// assert_eq!(referenced_column.column_name(), "id");
    /// let composite_fk_table = db
    ///     .table_by_target(TargetName::new("composite_fk_table", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// let composite_foreign_key =
    ///     composite_fk_table.foreign_keys(&db)?.next().expect("Should have a foreign key");
    /// assert!(
    ///     composite_foreign_key.referenced_column(&db)?.is_none(),
    ///     "Composite foreign key should not have a single referenced column"
    /// );
    /// # Ok(())
    /// # }
    /// ```
    fn referenced_column<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<Option<&'db <Self::DB as DatabaseLike>::Column>, LookupError> {
        let mut referenced_columns = self.referenced_columns(database)?;
        let Some(first_column) = referenced_columns.next() else {
            return Ok(None);
        };
        Ok(if referenced_columns.next().is_none() { Some(first_column) } else { None })
    }

    /// Returns whether the foreign key is self-referential, i.e., the host
    /// table is the same as the referenced table.
    ///
    /// # Arguments
    ///
    /// * `database` - A reference to the database instance to which the foreign
    ///   key belongs.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError`] when `database` does not hold the host table of
    /// this foreign key, or when the table or column it references is
    /// absent.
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
    /// CREATE TABLE self_ref_table (
    ///     id INT PRIMARY KEY,
    ///     parent_id INT,
    ///     FOREIGN KEY (parent_id) REFERENCES self_ref_table(id)
    /// );
    /// CREATE TABLE other_table (id INT PRIMARY KEY);
    /// CREATE TABLE normal_ref_table (
    ///     id INT,
    ///     other_id INT,
    ///     FOREIGN KEY (other_id) REFERENCES other_table(id)
    /// );
    /// ",
    /// )?;
    /// let self_ref_table = db
    ///     .table_by_target(TargetName::new("self_ref_table", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// let normal_ref_table = db
    ///     .table_by_target(TargetName::new("normal_ref_table", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// let self_ref_fk = self_ref_table.foreign_keys(&db)?.next().expect("Should have a foreign key");
    /// let normal_ref_fk =
    ///     normal_ref_table.foreign_keys(&db)?.next().expect("Should have a foreign key");
    /// assert!(self_ref_fk.is_self_referential(&db)?);
    /// assert!(!normal_ref_fk.is_self_referential(&db)?);
    /// # Ok(())
    /// # }
    /// ```
    fn is_self_referential(&self, database: &Self::DB) -> Result<bool, LookupError> {
        Ok(self.host_table(database) == self.referenced_table(database)?)
    }

    /// Returns whether the foreign key references any of the ancestor tables
    /// of the host table in the given database schema.
    ///
    /// # Arguments
    ///
    /// * `database` - A reference to the database instance to which the foreign
    ///   key belongs.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError`] when `database` does not hold the host table of
    /// this foreign key, or when the table or column it references is
    /// absent.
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
    /// CREATE TABLE grandparent (id INT PRIMARY KEY);
    /// CREATE TABLE parent (id INT PRIMARY KEY, FOREIGN KEY (id) REFERENCES grandparent(id));
    /// CREATE TABLE child (
    ///     id INT PRIMARY KEY,
    ///     other_id INT,
    ///     FOREIGN KEY (id) REFERENCES parent(id),
    ///     FOREIGN KEY (other_id) REFERENCES grandparent(id)
    /// );
    /// CREATE TABLE other (id INT PRIMARY KEY);
    /// CREATE TABLE child_other (
    ///     id INT PRIMARY KEY,
    ///     other_id INT,
    ///     FOREIGN KEY (id) REFERENCES parent(id),
    ///     FOREIGN KEY (other_id) REFERENCES other(id)
    /// );
    /// ",
    /// )?;
    /// let child_table =
    ///     db.table_by_target(TargetName::new("child", false), IdentifierCase::AsWritten)?.unwrap();
    /// let foreign_keys: Vec<_> = child_table.foreign_keys(&db)?.collect();
    /// let parent_fk = foreign_keys
    ///     .iter()
    ///     .find(|fk| fk.referenced_table(&db).is_ok_and(|t| t.table_name() == "parent"))
    ///     .unwrap();
    /// let grandparent_fk = foreign_keys
    ///     .iter()
    ///     .find(|fk| fk.referenced_table(&db).is_ok_and(|t| t.table_name() == "grandparent"))
    ///     .unwrap();
    ///
    /// assert!(parent_fk.references_ancestor_table(&db)?);
    /// assert!(grandparent_fk.references_ancestor_table(&db)?);
    ///
    /// let child_other_table = db
    ///     .table_by_target(TargetName::new("child_other", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// let other_fk = child_other_table
    ///     .foreign_keys(&db)?
    ///     .find(|fk| fk.referenced_table(&db).is_ok_and(|t| t.table_name() == "other"))
    ///     .unwrap();
    /// assert!(!other_fk.references_ancestor_table(&db)?);
    /// # Ok(())
    /// # }
    /// ```
    fn references_ancestor_table(&self, database: &Self::DB) -> Result<bool, LookupError> {
        let host_table = self.host_table(database);
        let referenced_table = self.referenced_table(database)?;
        Ok(host_table.ancestral_extended_tables(database)?.contains(&referenced_table))
    }

    /// Returns whether the foreign key references the primary key of the
    /// referenced table.
    ///
    /// # Arguments
    ///
    /// * `database` - A reference to the database instance to which the foreign
    ///   key belongs.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError`] when `database` does not hold the host table of
    /// this foreign key, or when the table or column it references is
    /// absent.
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
    /// CREATE TABLE referenced_table (id INT PRIMARY KEY, name TEXT UNIQUE);
    /// CREATE TABLE pk_ref_table (
    ///     ref_id INT,
    ///     FOREIGN KEY (ref_id) REFERENCES referenced_table(id)
    /// );
    /// CREATE TABLE non_pk_ref_table (
    ///     ref_name TEXT,
    ///     FOREIGN KEY (ref_name) REFERENCES referenced_table(name)
    /// );
    /// ",
    /// )?;
    /// let pk_ref_table = db
    ///     .table_by_target(TargetName::new("pk_ref_table", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// let non_pk_ref_table = db
    ///     .table_by_target(TargetName::new("non_pk_ref_table", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// let pk_ref_fk = pk_ref_table.foreign_keys(&db)?.next().expect("Should have a foreign key");
    /// let non_pk_ref_fk =
    ///     non_pk_ref_table.foreign_keys(&db)?.next().expect("Should have a foreign key");
    /// assert!(pk_ref_fk.is_referenced_primary_key(&db)?);
    /// assert!(!non_pk_ref_fk.is_referenced_primary_key(&db)?);
    /// # Ok(())
    /// # }
    /// ```
    fn is_referenced_primary_key(&self, database: &Self::DB) -> Result<bool, LookupError> {
        let referenced_table = self.referenced_table(database)?;
        let mut pk_columns = referenced_table.primary_key_columns(database)?.peekable();
        let mut fk_columns = self.referenced_columns(database)?.peekable();

        while let (Some(fk_col), Some(pk_col)) = (fk_columns.peek(), pk_columns.peek()) {
            if fk_col != pk_col {
                return Ok(false);
            }
            fk_columns.next();
            pk_columns.next();
        }

        // We check that there are no remaining columns in either iterator.
        Ok(fk_columns.next().is_none() && pk_columns.next().is_none())
    }

    /// Returns the unique index in the referenced table that the foreign key
    /// references, if any, as the foreign key might reference the primary key
    /// of the referenced table.
    ///
    /// # Arguments
    ///
    /// * `database` - A reference to the database instance to which the foreign
    ///   key belongs.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError`] when `database` does not hold the host table of
    /// this foreign key, or when the table or column it references is
    /// absent.
    ///
    /// # Example
    ///
    /// ```rust
    /// #  fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    ///
    /// let db = ParserDB::parse(&GenericDialect {},
    ///     "
    /// CREATE TABLE referenced_table (id INT PRIMARY KEY, name TEXT);
    /// CREATE TABLE referenced_table_with_unique (id INT PRIMARY KEY, name TEXT, UNIQUE(name), UNIQUE(id, name));
    /// CREATE TABLE pk_ref_table (
    ///     ref_id INT,
    ///     FOREIGN KEY (ref_id) REFERENCES referenced_table(id)
    /// );
    /// CREATE TABLE non_pk_ref_table (
    ///     ref_name TEXT,
    ///     referenced_table_with_unique_id INT,
    ///     FOREIGN KEY (ref_name) REFERENCES referenced_table_with_unique(name),
    ///     FOREIGN KEY (referenced_table_with_unique_id, ref_name) REFERENCES referenced_table_with_unique(id, name)
    /// );
    /// ",
    /// )?;
    /// let pk_ref_table = db
    ///     .table_by_target(TargetName::new("pk_ref_table", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// let non_pk_ref_table = db
    ///     .table_by_target(TargetName::new("non_pk_ref_table", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// let pk_ref_fk = pk_ref_table.foreign_keys(&db)?.next().expect("Should have a foreign key");
    /// let [non_pk_ref_fk, another_non_pk_ref_fk] =
    ///     non_pk_ref_table.foreign_keys(&db)?.collect::<Vec<_>>()[..]
    /// else {
    ///     panic!("Should have two foreign keys");
    /// };
    /// assert!(pk_ref_fk.is_referenced_primary_key(&db)?);
    /// assert!(!non_pk_ref_fk.is_referenced_primary_key(&db)?);
    /// assert!(non_pk_ref_fk.is_referenced_unique_key(&db)?.is_some());
    /// assert!(pk_ref_fk.is_referenced_unique_key(&db)?.is_some());
    /// assert!(!another_non_pk_ref_fk.is_referenced_primary_key(&db)?);
    /// assert!(another_non_pk_ref_fk.is_referenced_unique_key(&db)?.is_some());
    /// # Ok(())
    /// # }
    /// ```
    fn is_referenced_unique_key<'db>(
        &self,
        database: &'db Self::DB,
    ) -> Result<Option<&'db <Self::DB as DatabaseLike>::UniqueIndex>, LookupError>
    where
        Self: 'db,
    {
        let referenced_table = self.referenced_table(database)?;
        let referenced_columns: Vec<_> = self.referenced_columns(database)?.collect();
        for index in referenced_table.unique_indices(database)? {
            let index_columns: Vec<_> = index.columns(database)?.collect();
            if index_columns.len() == referenced_columns.len()
                && index_columns.iter().all(|col| referenced_columns.contains(col))
            {
                return Ok(Some(index));
            }
        }

        Ok(None)
    }

    /// Returns whether the foreign key locally matches the primary key of the
    /// host table.
    ///
    /// # Arguments
    ///
    /// * `database` - A reference to the database instance to which the foreign
    ///   key belongs.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError`] when `database` does not hold the host table of
    /// this foreign key, or when the table or column it references is
    /// absent.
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
    /// CREATE TABLE pk_host_table (
    ///     id INT PRIMARY KEY,
    ///     FOREIGN KEY (id) REFERENCES referenced_table(id)
    /// );
    /// CREATE TABLE non_pk_host_table (
    ///     id INT PRIMARY KEY,
    ///     ref_id INT,
    ///     FOREIGN KEY (ref_id) REFERENCES referenced_table(id)
    /// );
    /// ",
    /// )?;
    /// let pk_host_table = db
    ///     .table_by_target(TargetName::new("pk_host_table", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// let non_pk_host_table = db
    ///     .table_by_target(TargetName::new("non_pk_host_table", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// let pk_fk = pk_host_table.foreign_keys(&db)?.next().expect("Should have a foreign key");
    /// let non_pk_fk = non_pk_host_table.foreign_keys(&db)?.next().expect("Should have a foreign key");
    /// assert!(pk_fk.is_host_primary_key(&db)?);
    /// assert!(!non_pk_fk.is_host_primary_key(&db)?);
    /// # Ok(())
    /// # }
    /// ```
    fn is_host_primary_key(&self, database: &Self::DB) -> Result<bool, LookupError> {
        let mut pk_columns = self.host_table(database).primary_key_columns(database)?.peekable();
        let mut fk_columns = self.host_columns(database)?.peekable();

        while let (Some(fk_col), Some(pk_col)) = (fk_columns.peek(), pk_columns.peek()) {
            if fk_col != pk_col {
                return Ok(false);
            }
            fk_columns.next();
            pk_columns.next();
        }

        // We check that there are no remaining columns in either iterator.
        Ok(fk_columns.next().is_none() && pk_columns.next().is_none())
    }

    /// Returns whether the foreign key includes (but does not necessarily
    /// match) all the primary key columns of the host table.
    ///
    /// # Arguments
    ///
    /// * `database` - A reference to the database instance to which the foreign
    ///   key belongs.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError`] when `database` does not hold the host table of
    /// this foreign key, or when the table or column it references is
    /// absent.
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
    /// CREATE TABLE composite_pk_table (
    ///     id INT,
    ///     other_id INT,
    ///     PRIMARY KEY (id, other_id),
    ///     FOREIGN KEY (id) REFERENCES referenced_table(id)
    /// );
    /// CREATE TABLE single_pk_table (
    ///     id INT PRIMARY KEY,
    ///     FOREIGN KEY (id) REFERENCES referenced_table(id)
    /// );
    /// ",
    /// )?;
    /// let composite_pk_table = db
    ///     .table_by_target(TargetName::new("composite_pk_table", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// let single_pk_table = db
    ///     .table_by_target(TargetName::new("single_pk_table", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// let composite_fk =
    ///     composite_pk_table.foreign_keys(&db)?.next().expect("Should have a foreign key");
    /// let single_fk = single_pk_table.foreign_keys(&db)?.next().expect("Should have a foreign key");
    /// assert!(!composite_fk.includes_host_primary_key(&db)?, "FK does not include all PK columns");
    /// assert!(single_fk.includes_host_primary_key(&db)?, "FK includes all PK columns");
    /// # Ok(())
    /// # }
    /// ```
    fn includes_host_primary_key(&self, database: &Self::DB) -> Result<bool, LookupError> {
        let pk_columns: Vec<_> = self.host_table(database).primary_key_columns(database)?.collect();
        let fk_columns: Vec<_> = self.host_columns(database)?.collect();
        Ok(pk_columns.iter().all(|pk| fk_columns.contains(pk)))
    }

    /// Returns whether the foreign key includes (but does not necessarily
    /// match) all the primary key columns of the referenced table.
    ///
    /// # Arguments
    ///
    /// * `database` - A reference to the database instance to which the foreign
    ///   key belongs.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError`] when `database` does not hold the host table of
    /// this foreign key, or when the table or column it references is
    /// absent.
    ///
    /// # Example
    ///
    /// ```rust
    /// #  fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    ///
    /// let db = ParserDB::parse(&GenericDialect {},
    ///     "
    /// CREATE TABLE referenced_composite_pk_table (id1 INT, id2 INT, name TEXT UNIQUE, PRIMARY KEY (id1, id2));
    /// CREATE TABLE full_ref_table (
    ///     ref_id1 INT,
    ///     ref_id2 INT,
    ///     FOREIGN KEY (ref_id1, ref_id2) REFERENCES referenced_composite_pk_table(id1, id2)
    /// );
    /// CREATE TABLE other_key_ref_table (
    ///     ref_name TEXT,
    ///     FOREIGN KEY (ref_name) REFERENCES referenced_composite_pk_table(name)
    /// );
    /// ",
    /// )?;
    /// let full_ref_table = db
    ///     .table_by_target(TargetName::new("full_ref_table", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// let other_key_ref_table = db
    ///     .table_by_target(TargetName::new("other_key_ref_table", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// let full_fk = full_ref_table.foreign_keys(&db)?.next().expect("Should have a foreign key");
    /// let other_key_fk =
    ///     other_key_ref_table.foreign_keys(&db)?.next().expect("Should have a foreign key");
    /// assert!(full_fk.includes_referenced_primary_key(&db)?, "FK includes all referenced PK columns");
    /// assert!(
    ///     !other_key_fk.includes_referenced_primary_key(&db)?,
    ///     "a FK onto another unique key includes no PK column"
    /// );
    /// # Ok(())
    /// # }
    /// ```
    fn includes_referenced_primary_key(&self, database: &Self::DB) -> Result<bool, LookupError> {
        let referenced_table = self.referenced_table(database)?;
        let pk_columns: Vec<_> = referenced_table.primary_key_columns(database)?.collect();
        let fk_columns: Vec<_> = self.referenced_columns(database)?.collect();
        Ok(pk_columns.iter().all(|pk| fk_columns.contains(pk)))
    }

    /// Returns whether the foreign key is an "extension" foreign key, keying
    /// a subtype to its supertype, so that every row of the host table is a
    /// row of the referenced table too.
    ///
    /// The host primary key lands on the referenced primary key column for
    /// column, in any order, and every other host column holds a constant, a
    /// [`ColumnLike::pinned_constant`] discriminator generated or checked to
    /// it, landing outside the referenced primary key. A self-reference is no
    /// extension.
    ///
    /// # Arguments
    ///
    /// * `database` - A reference to the database instance to which the foreign
    ///   key belongs.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError`] when `database` does not hold the host table of
    /// this foreign key, or when the table or column it references is
    /// absent.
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
    /// CREATE TABLE parent_table (id INT PRIMARY KEY, kind TEXT NOT NULL, UNIQUE (id, kind));
    /// CREATE TABLE extension_table (
    ///     id INT PRIMARY KEY,
    ///     extra_field TEXT,
    ///     FOREIGN KEY (id) REFERENCES parent_table(id)
    /// );
    /// CREATE TABLE discriminated_table (
    ///     id INT PRIMARY KEY,
    ///     kind TEXT GENERATED ALWAYS AS ('discriminated') STORED,
    ///     FOREIGN KEY (id, kind) REFERENCES parent_table(id, kind)
    /// );
    /// CREATE TABLE reference_table (
    ///     id INT PRIMARY KEY,
    ///     parent_id INT,
    ///     FOREIGN KEY (parent_id) REFERENCES parent_table(id)
    /// );
    /// CREATE TABLE checked_table (
    ///     id INT PRIMARY KEY,
    ///     kind TEXT NOT NULL DEFAULT 'checked' CHECK (kind = 'checked'),
    ///     FOREIGN KEY (id, kind) REFERENCES parent_table(id, kind)
    /// );
    /// CREATE TABLE written_kind_table (
    ///     id INT PRIMARY KEY,
    ///     kind TEXT NOT NULL,
    ///     FOREIGN KEY (id, kind) REFERENCES parent_table(id, kind)
    /// );
    /// CREATE TABLE self_ref_table (
    ///     id INT PRIMARY KEY,
    ///     FOREIGN KEY (id) REFERENCES self_ref_table(id)
    /// );
    /// ",
    /// )?;
    /// let is_extension = |name| -> Result<bool, sql_traits::errors::Error> {
    ///     let table =
    ///         db.table_by_target(TargetName::new(name, false), IdentifierCase::AsWritten)?.unwrap();
    ///     let foreign_key = table.foreign_keys(&db)?.next().expect("Should have a foreign key");
    ///     Ok(foreign_key.is_extension_foreign_key(&db)?)
    /// };
    /// assert!(is_extension("extension_table")?);
    /// assert!(is_extension("discriminated_table")?, "kind is a generated constant");
    /// assert!(is_extension("checked_table")?, "kind is checked to a constant");
    /// assert!(!is_extension("reference_table")?, "parent_id is not the primary key");
    /// assert!(!is_extension("written_kind_table")?, "kind is written by each row");
    /// assert!(!is_extension("self_ref_table")?, "a self-reference extends nothing");
    /// # Ok(())
    /// # }
    /// ```
    fn is_extension_foreign_key(&self, database: &Self::DB) -> Result<bool, LookupError> {
        database.is_extension_foreign_key(self.borrow())
    }

    /// Iterates over the referenced columns the row this foreign key
    /// references holds at a constant, each with the
    /// [`ColumnLike::pinned_constant`] of the host column that fills it.
    ///
    /// These come from the host columns of this key, then from those of every
    /// other key of the host table that reaches the same row. Such a key
    /// references the same table, pairs each host column of this key with the
    /// same referenced column, is validated, and has no nullable host column,
    /// since a `NULL` in one would let a row skip it. Each referenced column
    /// comes once, with the first constant found for it.
    ///
    /// On an [extension key](Self::is_extension_foreign_key) these are the
    /// supertype's discriminators, the values a writer of the subtype puts in
    /// the supertype's row.
    ///
    /// # Arguments
    ///
    /// * `database` - A reference to the database instance to which the foreign
    ///   key belongs.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError`] when `database` does not hold the host table of
    /// this foreign key, or when the table or column it references is
    /// absent.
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
    /// CREATE TABLE resources (
    ///     id INT PRIMARY KEY,
    ///     kind TEXT NOT NULL,
    ///     archived BOOLEAN NOT NULL,
    ///     UNIQUE (id, kind),
    ///     UNIQUE (id, kind, archived)
    /// );
    /// CREATE TABLE ownables (
    ///     id INT PRIMARY KEY,
    ///     kind TEXT GENERATED ALWAYS AS ('ownable') STORED,
    ///     FOREIGN KEY (id, kind) REFERENCES resources (id, kind)
    /// );
    /// CREATE TABLE projects (
    ///     id INT PRIMARY KEY REFERENCES resources (id),
    ///     kind TEXT NOT NULL DEFAULT 'project' CHECK (kind = 'project'),
    ///     archived BOOLEAN NOT NULL,
    ///     FOREIGN KEY (id, kind, archived) REFERENCES resources (id, kind, archived)
    /// );
    /// ",
    /// )?;
    /// let constants = |name| -> Result<Vec<(String, String)>, sql_traits::errors::Error> {
    ///     let table =
    ///         db.table_by_target(TargetName::new(name, false), IdentifierCase::AsWritten)?.unwrap();
    ///     let foreign_key = table.foreign_keys(&db)?.next().expect("Should have a foreign key");
    ///     Ok(foreign_key
    ///         .referenced_constants(&db)?
    ///         .map(|(column, constant)| (column.column_name().to_owned(), constant.to_string()))
    ///         .collect())
    /// };
    /// assert_eq!(constants("ownables")?, [("kind".to_owned(), "'ownable'".to_owned())]);
    /// assert_eq!(constants("projects")?, [("kind".to_owned(), "'project'".to_owned())]);
    /// # Ok(())
    /// # }
    /// ```
    fn referenced_constants<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<
        impl Iterator<Item = (&'db <Self::DB as DatabaseLike>::Column, &'db Expr)>,
        LookupError,
    >
    where
        Self: 'db,
    {
        let pairs: Vec<_> =
            self.host_columns(database)?.zip(self.referenced_columns(database)?).collect();
        let referenced_table = self.referenced_table(database)?;
        let mut reaching_siblings = Vec::new();
        for sibling in self.host_table(database).foreign_keys(database)? {
            let sibling: &'db Self = sibling.borrow();
            if sibling == self
                || sibling.referenced_table(database)? != referenced_table
                || !sibling.is_validated(database)?
            {
                continue;
            }
            let sibling_pairs: Vec<_> = sibling
                .host_columns(database)?
                .zip(sibling.referenced_columns(database)?)
                .collect();
            if !pairs.iter().all(|pair| sibling_pairs.contains(pair)) {
                continue;
            }
            let mut skippable = false;
            for (host_column, _) in &sibling_pairs {
                skippable |= host_column.is_nullable(database)?;
            }
            if !skippable {
                reaching_siblings.push(sibling_pairs);
            }
        }

        let mut constants: Vec<(_, &'db Expr)> = Vec::new();
        for (host_column, referenced_column) in
            core::iter::once(pairs).chain(reaching_siblings).flatten()
        {
            if constants.iter().any(|(collected, _)| *collected == referenced_column) {
                continue;
            }
            if let Some(constant) = host_column.pinned_constant(database)? {
                constants.push((referenced_column, constant));
            }
        }
        Ok(constants.into_iter())
    }

    /// Returns whether the key is a singleton foreign key, i.e. it is the only
    /// foreign key to refer to a particular foreign table within the context
    /// of its table of definition.
    ///
    /// # Arguments
    ///
    /// * `database` - A reference to the database instance to which the foreign
    ///   key belongs.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError`] when `database` does not hold the host table of
    /// this foreign key, or when the table or column it references is
    /// absent.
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
    /// CREATE TABLE referenced_table (id INT PRIMARY KEY, name TEXT);
    /// CREATE TABLE host_table (
    ///     id1 INT,
    ///     id2 INT,
    ///     FOREIGN KEY (id1) REFERENCES referenced_table(id),
    ///     FOREIGN KEY (id2) REFERENCES referenced_table(id)
    /// );
    /// CREATE TABLE singleton_table (
    ///     id INT,
    ///     FOREIGN KEY (id) REFERENCES referenced_table(id)
    /// );
    /// ",
    /// )?;
    /// let host_table = db
    ///     .table_by_target(TargetName::new("host_table", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// let singleton_table = db
    ///     .table_by_target(TargetName::new("singleton_table", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// let fks: Vec<_> = host_table.foreign_keys(&db)?.collect();
    /// let fk1 = &fks[0];
    /// let fk2 = &fks[1];
    /// let singleton_fk =
    ///     singleton_table.foreign_keys(&db)?.next().expect("Should have a foreign key");
    /// assert!(!fk1.is_singleton(&db)?, "Not a singleton FK");
    /// assert!(!fk2.is_singleton(&db)?, "Not a singleton FK");
    /// assert!(singleton_fk.is_singleton(&db)?, "Should be a singleton FK");
    /// # Ok(())
    /// # }
    /// ```
    fn is_singleton(&self, database: &Self::DB) -> Result<bool, LookupError> {
        if self.is_self_referential(database)? {
            return Ok(false);
        }
        if self.is_composite(database)? {
            return Ok(false);
        }
        let foreign_table = self.referenced_table(database)?;
        for foreign_key in self.host_table(database).foreign_keys(database)? {
            let foreign_key: &Self = foreign_key.borrow();
            if foreign_key != self && foreign_key.referenced_table(database)? == foreign_table {
                return Ok(false);
            }
        }

        Ok(true)
    }

    /// Returns the referenced column curresponding to the given host column in
    /// the foreign key, or `None` when `host_column` is not one of this foreign
    /// key's host columns.
    ///
    /// # Arguments
    ///
    /// * `database` - A reference to the database instance to which the foreign
    ///   key belongs.
    /// * `host_column` - The host column for which to find the corresponding
    ///   referenced column.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError`] when `database` does not hold the host table of
    /// this foreign key, or when the table or column it references is
    /// absent.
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
    /// CREATE TABLE referenced_table (id INT PRIMARY KEY, name TEXT, UNIQUE(id, name));
    /// CREATE TABLE host_table (
    ///     ref_id INT,
    ///     ref_name TEXT,
    ///     FOREIGN KEY (ref_id, ref_name) REFERENCES referenced_table(id, name)
    /// );
    /// ",
    /// )?;
    /// let host_table = db
    ///     .table_by_target(TargetName::new("host_table", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// let foreign_key = host_table.foreign_keys(&db)?.next().expect("Should have a foreign key");
    /// let ref_id_col = host_table
    ///     .column("ref_id", &db, IdentifierCase::AsWritten)?
    ///     .expect("Should have ref_id column");
    /// let ref_name_col = host_table
    ///     .column("ref_name", &db, IdentifierCase::AsWritten)?
    ///     .expect("Should have ref_name column");
    /// let referenced_id_col = foreign_key
    ///     .referenced_column_for_host_column(&db, &ref_id_col)?
    ///     .expect("ref_id is a key column");
    /// let referenced_name_col = foreign_key
    ///     .referenced_column_for_host_column(&db, &ref_name_col)?
    ///     .expect("ref_name is a key column");
    /// assert_eq!(referenced_id_col.column_name(), "id");
    /// assert_eq!(referenced_name_col.column_name(), "name");
    ///
    /// // A column that is not part of the foreign key has no counterpart.
    /// let unrelated = db
    ///     .table_by_target(TargetName::new("referenced_table", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// let unrelated_col =
    ///     unrelated.column("name", &db, IdentifierCase::AsWritten)?.expect("Should have name column");
    /// assert!(foreign_key.referenced_column_for_host_column(&db, unrelated_col)?.is_none());
    /// # Ok(())
    /// # }
    /// ```
    fn referenced_column_for_host_column<'db>(
        &'db self,
        database: &'db Self::DB,
        host_column: &'db <Self::DB as DatabaseLike>::Column,
    ) -> Result<Option<&'db <Self::DB as DatabaseLike>::Column>, LookupError>
    where
        Self: 'db,
    {
        Ok(self
            .host_columns(database)?
            .zip(self.referenced_columns(database)?)
            .find_map(|(hc, rc)| if hc == host_column { Some(rc) } else { None }))
    }
}

/// Whether `foreign_key` extends the table it references, as
/// [`ForeignKeyLike::is_extension_foreign_key`] describes, read afresh.
///
/// # Errors
///
/// Returns the errors [`ForeignKeyLike::is_extension_foreign_key`] returns.
pub(crate) fn is_extension_foreign_key<DB: DatabaseLike>(
    database: &DB,
    foreign_key: &DB::ForeignKey,
) -> Result<bool, LookupError> {
    if foreign_key.is_self_referential(database)? {
        return Ok(false);
    }
    let host_primary_key: Vec<_> =
        foreign_key.host_table(database).primary_key_columns(database)?.collect();
    let referenced_primary_key: Vec<_> =
        foreign_key.referenced_table(database)?.primary_key_columns(database)?.collect();
    if host_primary_key.is_empty() || host_primary_key.len() != referenced_primary_key.len() {
        return Ok(false);
    }

    let mut primary_key_pairs = 0;
    for (host_column, referenced_column) in
        foreign_key.host_columns(database)?.zip(foreign_key.referenced_columns(database)?)
    {
        if let Some(position) = host_primary_key.iter().position(|key| *key == host_column) {
            if referenced_primary_key.get(position) != Some(&referenced_column) {
                return Ok(false);
            }
            primary_key_pairs += 1;
        } else if host_column.pinned_constant(database)?.is_none()
            || referenced_primary_key.contains(&referenced_column)
        {
            return Ok(false);
        }
    }

    Ok(primary_key_pairs == host_primary_key.len())
}

/// Whether `foreign_key` checks every one of `rows` of its host table in
/// which each of `columns` holds a value, matching `FULL` or holding a value
/// in each other host column on every such row, as `NOT NULL` or the table's
/// checks that checked `rows` require. `MATCH SIMPLE` skips a row with a
/// `NULL` in its key.
///
/// # Errors
///
/// Returns the lookup errors reading the host columns and checks raises.
pub(crate) fn checks_rows_holding<DB: DatabaseLike>(
    foreign_key: &DB::ForeignKey,
    columns: &[&DB::Column],
    rows: CheckedRows,
    database: &DB,
) -> Result<bool, LookupError> {
    if foreign_key.match_full(database) {
        return Ok(true);
    }
    let mut nullable = Vec::new();
    for host in foreign_key.host_columns(database)? {
        if !columns.iter().any(|column| core::ptr::eq(host, *column))
            && host.is_nullable(database)?
        {
            nullable.push(host);
        }
    }
    if nullable.is_empty() {
        return Ok(true);
    }
    let set: Vec<Expr> = columns
        .iter()
        .map(|column| Expr::IsNotNull { expr: named(column), syntax: IsNotNullSyntax::IsNotNull })
        .collect();
    let table = foreign_key.host_table(database);
    let mut assumptions: Vec<_> =
        holding_checks(table, database, rows, None)?.into_iter().map(Assumption::Check).collect();
    assumptions.extend(
        set.iter()
            .map(|expression| Assumption::Expression { expression, outcomes: Outcomes::TRUE }),
    );
    let case = database.identifier_case();
    for host in nullable {
        let unset = Expr::IsNull { expr: named(host), syntax: IsNullSyntax::IsNull };
        if table.truth_under(database, &unset, case, &assumptions)?.outcomes.truth {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Whether every one of `rows` of the host table of `foreign_key` in which
/// one of `others`, the host columns beside `column`, is `NULL` holds
/// `column` `NULL`, as matching `FULL` requires and as the table's checks
/// that checked `rows` may prove for each of `others` that is nullable.
///
/// # Errors
///
/// Returns the lookup errors reading the host columns and checks raises.
pub(crate) fn checks_null_where_unset<DB: DatabaseLike>(
    foreign_key: &DB::ForeignKey,
    column: &DB::Column,
    others: &[&DB::Column],
    rows: CheckedRows,
    database: &DB,
) -> Result<bool, LookupError> {
    if foreign_key.match_full(database) {
        return Ok(true);
    }
    let mut unset = Vec::new();
    for other in others {
        if other.is_nullable(database)? {
            unset.push(Expr::IsNull { expr: named(other), syntax: IsNullSyntax::IsNull });
        }
    }
    if unset.is_empty() {
        return Ok(true);
    }
    let set = Expr::IsNotNull { expr: named(column), syntax: IsNotNullSyntax::IsNotNull };
    let table = foreign_key.host_table(database);
    let mut assumptions: Vec<_> =
        holding_checks(table, database, rows, None)?.into_iter().map(Assumption::Check).collect();
    let case = database.identifier_case();
    for expression in &unset {
        assumptions.push(Assumption::Expression { expression, outcomes: Outcomes::TRUE });
        if table.truth_under(database, &set, case, &assumptions)?.outcomes.truth {
            return Ok(false);
        }
        assumptions.pop();
    }
    Ok(true)
}

/// `column` as an identifier, quoted as it was written.
fn named<C: ColumnLike>(column: &C) -> Box<Expr> {
    Box::new(Expr::Identifier(Ident {
        quote_style: column.column_name_is_quoted().then_some('"'),
        ..Ident::new(column.column_name())
    }))
}
