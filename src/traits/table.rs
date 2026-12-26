//! Submodule providing a trait for describing SQL Table-like entities.

#[cfg(test)]
use alloc::string::ToString;
use alloc::{borrow::Cow, collections::BTreeSet, vec, vec::Vec};
use core::{borrow::Borrow, fmt::Debug, hash::Hash};

use crate::{
    errors::{Error, HelperSetError, LookupError, ObjectKind, RowSecurityError},
    impls::{
        assigned_column_keys, setting_comparison, trigger_assigned_columns, trigger_filled_columns,
    },
    structs::{
        ActingRole, AssignedColumnKey, Assumption, Deployment, ExpressionTruth, ExtensionGrant,
        ForeignTableSource, HeldPrivileges, IdentifierCase, PartitionBound, ReplicaIdentity,
        RowSecurity, RowStatement, RowWrite, SchemaFingerprint, SettingComparison, TablePrivileges,
        TriggerAssignments, TruthMemo, VirtualTableSource,
        fingerprint::{FingerprintError, compute_persistence_v1},
    },
    traits::{
        ColumnGrantLike, ColumnLike, DataTypeLike, DatabaseLike, ForeignKeyLike,
        IdentityGeneration, Metadata, PolicyLike, Relation, RoleLike, RuleLike, TriggerLike,
        check_constraint::non_tautological, role::privilege_holders,
    },
    utils::identifier_resolution::{identifiers_match, is_temporary_schema, stored_identifier},
};

/// How a partitioned table routes a row to one of its partitions.
///
/// PostgreSQL requires one of these three words after `PARTITION BY`. A table
/// that declares one holds no rows of its own, even before a partition is
/// attached to it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PartitionStrategy {
    /// Each partition takes a contiguous span of the key.
    Range,
    /// Each partition takes an enumerated set of key values.
    List,
    /// Each partition takes a remainder class of the key.
    Hash,
}

/// A trait for types that can be treated as SQL tables.
pub trait TableLike:
    Debug
    + Clone
    + Send
    + Sync
    + Hash
    + Ord
    + Eq
    + Metadata
    + Borrow<<<Self as TableLike>::DB as DatabaseLike>::Table>
{
    /// The database type the table belongs to.
    type DB: DatabaseLike;

    /// Returns the name of the table.
    ///
    /// # Example
    ///
    /// ```rust
    /// #  fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    ///
    /// let db = ParserDB::parse(&GenericDialect {}, "CREATE TABLE mytable (id INT);")?;
    /// let table =
    ///     db.table_by_target(TargetName::new("mytable", false), IdentifierCase::AsWritten)?.unwrap();
    /// assert_eq!(table.table_name(), "mytable");
    /// # Ok(())
    /// # }
    /// ```
    fn table_name(&self) -> &str;

    /// Returns whether the table identifier was quoted in SQL.
    ///
    /// Quoted identifiers are resolved case-sensitively in PostgreSQL.
    ///
    /// The default `false` folds every identifier to lowercase, so an
    /// implementation over a source that preserves quoting must override it.
    #[inline]
    fn table_name_is_quoted(&self) -> bool {
        false
    }

    /// Returns the name PostgreSQL stores for this table: an unquoted
    /// identifier folds to lowercase, a quoted one keeps its case.
    ///
    /// Prefer this over [`Self::table_name`] whenever the name is emitted into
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
    /// let db = ParserDB::parse(
    ///     &PostgreSqlDialect {},
    ///     "CREATE TABLE Docs (id INT); CREATE TABLE \"Docs2\" (id INT);",
    /// )?;
    /// assert_eq!(
    ///     db.table_by_target(TargetName::new("docs", false), IdentifierCase::AsWritten)?
    ///         .unwrap()
    ///         .stored_table_name(),
    ///     "docs"
    /// );
    /// assert_eq!(
    ///     db.table_by_target(TargetName::new("Docs2", true), IdentifierCase::AsWritten)?
    ///         .unwrap()
    ///         .stored_table_name(),
    ///     "Docs2"
    /// );
    /// # Ok(())
    /// # }
    /// ```
    #[inline]
    fn stored_table_name(&self) -> Cow<'_, str> {
        stored_identifier(self.table_name(), self.table_name_is_quoted())
    }

    /// Returns whether the table has a snake_case name.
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
    /// CREATE TABLE my_table (id INT);
    /// CREATE TABLE MyTable (id INT);
    /// ",
    /// )?;
    /// let snake_case_table =
    ///     db.table_by_target(TargetName::new("my_table", false), IdentifierCase::AsWritten)?.unwrap();
    /// assert!(snake_case_table.is_snake_case());
    /// let non_snake_case_table =
    ///     db.table_by_target(TargetName::new("MyTable", false), IdentifierCase::AsWritten)?.unwrap();
    /// assert!(!non_snake_case_table.is_snake_case());
    /// # Ok(())
    /// # }
    /// ```
    fn is_snake_case(&self) -> bool {
        let name = self.table_name();
        name.chars().all(|c| c.is_lowercase() || c == '_')
    }

    /// Returns the triggers associated with the table.
    ///
    /// # Arguments
    ///
    /// * `database` - A reference to the database instance to query the
    ///   triggers from.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold this table.
    ///
    /// # Example
    ///
    /// ```rust
    /// #  fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    /// let db = ParserDB::parse(
    ///     &GenericDialect {},
    ///     "
    /// CREATE TABLE my_table (id INT, name TEXT);
    /// CREATE FUNCTION my_func() RETURNS TRIGGER AS $$ BEGIN END; $$ LANGUAGE plpgsql;
    /// CREATE TRIGGER my_trigger BEFORE INSERT ON my_table FOR EACH ROW EXECUTE FUNCTION my_func();
    /// ",
    /// )?;
    /// let table =
    ///     db.table_by_target(TargetName::new("my_table", false), IdentifierCase::AsWritten)?.unwrap();
    /// let triggers: Vec<&str> = table.triggers(&db)?.map(|t| t.name()).collect();
    /// assert_eq!(triggers, vec!["my_trigger"]);
    /// # Ok(())
    /// # }
    /// ```
    fn triggers<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<impl Iterator<Item = &'db <Self::DB as DatabaseLike>::Trigger>, LookupError>
    where
        Self: 'db,
    {
        self.require_in_database(database)?;

        Ok(database.triggers().filter(move |trigger| {
            matches!(
                trigger.relation(database),
                Ok(Relation::Table(table) | Relation::ForeignTable(table))
                    if table.borrow() == self.borrow()
            )
        }))
    }

    /// Returns the columns whose value every `INSERT` into the table takes
    /// from the database whatever value the statement gives, in declaration
    /// order.
    ///
    /// Those are the computed columns, `GENERATED ALWAYS AS (expression)`
    /// stored or virtual, the `GENERATED ALWAYS AS IDENTITY` columns, which
    /// take a given value only under `OVERRIDING SYSTEM VALUE`, and the
    /// columns the `BEFORE INSERT` row triggers overwrite before anything
    /// reads the value given.
    ///
    /// The triggers are those firing for a session whose
    /// `session_replication_role` is `origin`, taken in the byte order of
    /// their names as PostgreSQL fires them. One without `WHEN` fills a
    /// column when its PL/pgSQL body assigns that field of `NEW` on every
    /// path returning `NEW`, by `:=` or by `SELECT … INTO`, and nothing
    /// before the assignment names the field or the whole of `NEW`, whether
    /// an earlier trigger, an earlier `WHEN` condition or an earlier part of
    /// the body. A path that raises or returns `NULL` inserts nothing. A
    /// body this cannot read, such as one in another language, may read
    /// every field, and a body returning anything but `NEW` or `NULL` fills
    /// nothing. A rule on `INSERT` keeps every given value, and a
    /// partitioned table with partitions answers what every partition
    /// fills.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold this table, and the [`LookupError`] that reading the
    /// `search_path` setting of a trigger's function raises.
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
    ///     "CREATE TABLE notes (
    ///          id INT GENERATED ALWAYS AS IDENTITY,
    ///          body TEXT,
    ///          slug TEXT,
    ///          edited_at TIMESTAMPTZ,
    ///          length INT GENERATED ALWAYS AS (length(body)) STORED
    ///      );
    ///      CREATE FUNCTION stamp() RETURNS TRIGGER LANGUAGE plpgsql AS $$
    ///      BEGIN
    ///        NEW.edited_at := now();
    ///        NEW.slug := lower(NEW.slug);
    ///        RETURN NEW;
    ///      END $$;
    ///      CREATE TRIGGER stamp BEFORE INSERT ON notes FOR EACH ROW EXECUTE FUNCTION stamp();",
    /// )?;
    /// let notes =
    ///     db.table_by_target(TargetName::new("notes", false), IdentifierCase::AsWritten)?.unwrap();
    /// let filled: Vec<&str> =
    ///     notes.filled_on_insert_columns(&db)?.map(ColumnLike::column_name).collect();
    /// // `slug` keeps a lowered copy of the given value
    /// assert_eq!(filled, ["id", "edited_at", "length"]);
    /// # Ok(())
    /// # }
    /// ```
    fn filled_on_insert_columns<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<impl Iterator<Item = &'db <Self::DB as DatabaseLike>::Column>, LookupError>
    where
        Self: 'db,
    {
        let triggered = trigger_filled_columns(self.borrow(), database)?;
        Ok(self.columns(database)?.filter(move |column| {
            column.generation_expression().is_some()
                || column.identity_generation(database) == Some(IdentityGeneration::Always)
                || triggered.contains(column.stored_column_name().as_ref())
        }))
    }

    /// Returns the columns the `BEFORE` row triggers firing for `write` may
    /// assign on some path of their bodies, [`None`] when they may assign
    /// every column.
    ///
    /// PostgreSQL checks a policy's `WITH CHECK` and the table's constraints
    /// on the row those triggers leave, so a column they may assign may hold
    /// another value than the write gives it. The triggers are the enabled
    /// `BEFORE … FOR EACH ROW` triggers on the write's event that fire for a
    /// session whose `session_replication_role` is `origin`, an `UPDATE OF`
    /// trigger only when the update sets one of the columns it lists or a
    /// column a listed generated column reads. A `WHEN` condition may hold,
    /// so it narrows nothing. A trigger whose function has no readable
    /// PL/pgSQL body, may write `NEW` as a whole or may return a row other
    /// than `NEW` or `NULL` may assign every column. A `CALL` passing a field
    /// of `NEW` may assign it.
    ///
    /// A row inserted into a partitioned table fires the triggers of the
    /// partition it lands in, and an `UPDATE` of a partitioned table may move
    /// a row to another partition, firing that partition's `BEFORE INSERT`
    /// triggers too, so a partitioned table with partitions answers what
    /// some partition's triggers may assign. An `UPDATE` reaches the rows of
    /// the tables inheriting from this one and fires their triggers.
    ///
    /// [`TriggerAssignments::keys`] tells, for each assigned column, the
    /// foreign keys that may fix its value from the columns the row carries.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold this table, and the [`LookupError`] that reading its triggers,
    /// partitions, inheritors or columns, or a trigger function's body,
    /// raises.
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
    ///     "CREATE TABLE notes (id INT PRIMARY KEY, owner TEXT NOT NULL, body TEXT);
    ///      CREATE FUNCTION stamp_owner() RETURNS TRIGGER LANGUAGE plpgsql AS $$
    ///      BEGIN NEW.owner := current_setting('app.user'); RETURN NEW; END $$;
    ///      CREATE TRIGGER stamp BEFORE INSERT OR UPDATE OF body ON notes
    ///        FOR EACH ROW EXECUTE FUNCTION stamp_owner();",
    /// )?;
    /// let notes =
    ///     db.table_by_target(TargetName::new("notes", false), IdentifierCase::AsWritten)?.unwrap();
    /// let names = |write| -> Result<Vec<&str>, sql_traits::errors::Error> {
    ///     let assigned = notes.trigger_assigned_columns(write, &db)?.unwrap();
    ///     Ok(assigned.columns().iter().map(|&column| column.column_name()).collect())
    /// };
    /// let id = [notes.column("id", &db, IdentifierCase::AsWritten)?.unwrap()];
    /// let body = [notes.column("body", &db, IdentifierCase::AsWritten)?.unwrap()];
    /// assert_eq!(names(RowWrite::Insert)?, ["owner"]);
    /// assert_eq!(names(RowWrite::Update(&body))?, ["owner"]);
    /// // `UPDATE OF body` does not fire for an update setting `id` alone
    /// assert!(names(RowWrite::Update(&id))?.is_empty());
    /// # Ok(())
    /// # }
    /// ```
    fn trigger_assigned_columns<'db>(
        &'db self,
        write: RowWrite<'_, Self::DB>,
        database: &'db Self::DB,
    ) -> Result<Option<TriggerAssignments<'db, Self::DB>>, LookupError>
    where
        Self: 'db,
    {
        self.require_in_database(database)?;
        trigger_assigned_columns(self.borrow(), write, database)
    }

    /// Returns the enforced foreign keys of the table that hold `column`
    /// beside other referencing columns, none of them among `assigned` or
    /// generated, in the order the table declares them. `assigned` names the
    /// columns `BEFORE` row triggers may assign, and `column` need not be
    /// among them. Each key tells whether it fixes the value of `column`
    /// from the values the other columns carry, through
    /// [`AssignedColumnKey::fixes`].
    ///
    /// The keys of this table do not check the rows an `UPDATE` reaches in
    /// the tables inheriting from it, so reading a key as fixing `column` on
    /// such a row is the caller's to rule out.
    /// [`TriggerAssignments::keys`] does so for the columns
    /// [`Self::trigger_assigned_columns`] answers.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold this table, and the [`LookupError`] that reading its foreign
    /// keys, their columns, the unique keys of the tables they reference or
    /// the table's checks raises.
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
    ///     "CREATE TABLE parents (id INT PRIMARY KEY, kind TEXT NOT NULL, UNIQUE (id, kind));
    ///      CREATE TABLE children (
    ///        id INT, parent_id INT NOT NULL, parent_kind TEXT NOT NULL,
    ///        FOREIGN KEY (parent_id, parent_kind) REFERENCES parents (id, kind)
    ///      );",
    /// )?;
    /// let children =
    ///     db.table_by_target(TargetName::new("children", false), IdentifierCase::AsWritten)?.unwrap();
    /// let column = |name| children.column(name, &db, IdentifierCase::AsWritten);
    /// let parent_kind = column("parent_kind")?.unwrap();
    /// let parent_id = column("parent_id")?.unwrap();
    /// let keys = children.assigned_column_keys(parent_kind, &[parent_kind], &db)?;
    /// // `parent_id` picks one parent, whose `kind` the key makes `parent_kind` hold
    /// assert!(keys.len() == 1 && keys[0].fixes());
    /// // a key whose other column the triggers assign too fixes nothing
    /// assert!(children.assigned_column_keys(parent_kind, &[parent_id], &db)?.is_empty());
    /// # Ok(())
    /// # }
    /// ```
    fn assigned_column_keys<'db>(
        &'db self,
        column: &'db <Self::DB as DatabaseLike>::Column,
        assigned: &[&'db <Self::DB as DatabaseLike>::Column],
        database: &'db Self::DB,
    ) -> Result<Vec<AssignedColumnKey<'db, Self::DB>>, LookupError>
    where
        Self: 'db,
    {
        self.require_in_database(database)?;
        assigned_column_keys(self.borrow(), column, assigned, database)
    }

    /// Returns the rewrite rules defined on the table.
    ///
    /// # Arguments
    ///
    /// * `database` - A reference to the database instance to query the rules
    ///   from.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold this table.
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
    /// CREATE TABLE orders (id INT);
    /// CREATE TABLE audit (id INT);
    /// CREATE RULE log_orders AS ON INSERT TO orders DO ALSO INSERT INTO audit VALUES (new.id);
    /// ",
    /// )?;
    /// let orders =
    ///     db.table_by_target(TargetName::new("orders", false), IdentifierCase::AsWritten)?.unwrap();
    /// let rules: Vec<&str> = orders.rules(&db)?.map(|rule| rule.name()).collect();
    /// assert_eq!(rules, vec!["log_orders"]);
    /// let audit =
    ///     db.table_by_target(TargetName::new("audit", false), IdentifierCase::AsWritten)?.unwrap();
    /// assert_eq!(audit.rules(&db)?.count(), 0);
    /// # Ok(())
    /// # }
    /// ```
    fn rules<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<impl Iterator<Item = &'db <Self::DB as DatabaseLike>::Rule>, LookupError>
    where
        Self: 'db,
    {
        self.require_in_database(database)?;

        Ok(database.rules().filter(move |rule| {
            matches!(
                rule.relation(database),
                Ok(Relation::Table(table)) if table.borrow() == self.borrow()
            )
        }))
    }

    /// Returns the documentation of the table.
    ///
    /// The documentation starts as the text the `CREATE TABLE` statement
    /// writes with its `COMMENT` option, or otherwise as the standalone
    /// comment block written above `CREATE`, a blank line detaching the
    /// preceding comment group. A later `COMMENT ON TABLE`, or
    /// `COMMENT ON FOREIGN TABLE` for a foreign table, replaces it, and
    /// `IS NULL` or an empty text removes it, as PostgreSQL applies them.
    ///
    /// # Arguments
    ///
    /// * `database` - A reference to the database instance to query the table
    ///   documentation from.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold this table.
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
    ///     CREATE TABLE my_table (id INT);
    ///     -- the next table to create
    ///     CREATE TABLE my_next_table (id INT);
    ///     CREATE TABLE commented (id INT);
    ///     COMMENT ON TABLE commented IS 'documented by the catalog';
    /// ",
    /// )?;
    /// let table =
    ///     db.table_by_target(TargetName::new("my_table", false), IdentifierCase::AsWritten)?.unwrap();
    /// let table_next = db
    ///     .table_by_target(TargetName::new("my_next_table", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// assert_eq!(table.table_doc(&db)?, None); // No documentation available
    /// assert_eq!(table_next.table_doc(&db)?, Some("the next table to create"));
    /// let commented = db
    ///     .table_by_target(TargetName::new("commented", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// assert_eq!(commented.table_doc(&db)?, Some("documented by the catalog"));
    /// # Ok(())
    /// # }
    /// ```
    fn table_doc<'db>(&'db self, database: &'db Self::DB) -> Result<Option<&'db str>, LookupError>
    where
        Self: 'db;

    /// The schema name of the table, if it has one.
    ///
    /// # Example
    ///
    /// ```rust
    /// #  fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    /// let db = ParserDB::parse(
    ///     &GenericDialect {},
    ///     "CREATE SCHEMA my_schema;
    /// CREATE TABLE my_schema.my_table_with_schema (id INT);
    /// CREATE TABLE my_table (id INT);",
    /// )?;
    /// let table_no_schema =
    ///     db.table_by_target(TargetName::new("my_table", false), IdentifierCase::AsWritten)?.unwrap();
    /// assert_eq!(table_no_schema.table_schema(), None);
    /// let table_with_schema = db
    ///     .table_by_target(
    ///         TargetName::new("my_table_with_schema", false).with_schema("my_schema", false),
    ///         IdentifierCase::AsWritten,
    ///     )?
    ///     .unwrap();
    /// assert_eq!(table_with_schema.table_schema(), Some("my_schema"));
    /// # Ok(())
    /// # }
    /// ```
    fn table_schema(&self) -> Option<&str>;

    /// Returns whether the schema identifier of this table was quoted in SQL.
    ///
    /// This only matters when [`Self::table_schema`] returns `Some`.
    ///
    /// The default `false` folds every identifier to lowercase, so an
    /// implementation over a source that preserves quoting must override it.
    #[inline]
    fn table_schema_is_quoted(&self) -> bool {
        false
    }

    /// Returns the schema name PostgreSQL stores for this table, or `None` when
    /// the table declares no schema.
    ///
    /// An unquoted identifier folds to lowercase, a quoted one keeps its case.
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
    ///     "CREATE SCHEMA My_Schema;
    /// CREATE SCHEMA \"Other\";
    /// CREATE TABLE My_Schema.t (id INT);
    /// CREATE TABLE \"Other\".u (id INT);
    /// CREATE TABLE v (id INT);",
    /// )?;
    /// assert_eq!(
    ///     db.table_by_target(
    ///         TargetName::new("t", false).with_schema("my_schema", false),
    ///         IdentifierCase::AsWritten
    ///     )?
    ///     .unwrap()
    ///     .stored_table_schema()
    ///     .as_deref(),
    ///     Some("my_schema")
    /// );
    /// assert_eq!(
    ///     db.table_by_target(
    ///         TargetName::new("u", false).with_schema("Other", true),
    ///         IdentifierCase::AsWritten
    ///     )?
    ///     .unwrap()
    ///     .stored_table_schema()
    ///     .as_deref(),
    ///     Some("Other")
    /// );
    /// assert_eq!(
    ///     db.table_by_target(TargetName::new("v", false), IdentifierCase::AsWritten)?
    ///         .unwrap()
    ///         .stored_table_schema(),
    ///     None
    /// );
    /// # Ok(())
    /// # }
    /// ```
    #[inline]
    fn stored_table_schema(&self) -> Option<Cow<'_, str>> {
        self.table_schema().map(|schema| stored_identifier(schema, self.table_schema_is_quoted()))
    }

    /// Returns whether this table lives in the session's temporary schema.
    ///
    /// PostgreSQL keeps every temporary relation in `pg_temp`, whether the
    /// statement wrote `TEMP`, qualified the name with `pg_temp`, or created
    /// it while the search path began there. The model records each of those
    /// in `pg_temp`, so this reads the stored schema.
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
    ///     "CREATE TABLE docs (id INT); CREATE TEMP TABLE docs (id INT, draft TEXT);",
    /// )?;
    /// let lookup = |target| db.table_by_target(target, IdentifierCase::AsWritten);
    /// let permanent = lookup(TargetName::new("docs", false))?.unwrap();
    /// let temporary = lookup(TargetName::new("docs", false).with_schema("pg_temp", false))?.unwrap();
    /// assert!(!permanent.is_temporary());
    /// assert!(temporary.is_temporary());
    /// # Ok(())
    /// # }
    /// ```
    #[inline]
    fn is_temporary(&self) -> bool {
        self.table_schema()
            .is_some_and(|schema| is_temporary_schema(schema, self.table_schema_is_quoted()))
    }

    /// Returns whether this table is unlogged.
    ///
    /// PostgreSQL writes no WAL for an unlogged table, so it truncates the
    /// table after a crash, does not replicate it to standbys and does not
    /// publish it through logical replication. A table is unlogged when
    /// `CREATE UNLOGGED TABLE` created it or the last `ALTER TABLE ... SET
    /// UNLOGGED` or `SET LOGGED` naming it made it so. A temporary table is
    /// never unlogged.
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
    /// CREATE UNLOGGED TABLE cache (id INT);
    /// CREATE TABLE staging (id INT);
    /// ALTER TABLE staging SET UNLOGGED;
    /// CREATE UNLOGGED TABLE events (id INT);
    /// ALTER TABLE events SET LOGGED;
    /// ",
    /// )?;
    /// let lookup = |name| db.table_by_target(TargetName::new(name, false), IdentifierCase::AsWritten);
    /// assert!(lookup("cache")?.unwrap().is_unlogged());
    /// assert!(lookup("staging")?.unwrap().is_unlogged());
    /// assert!(!lookup("events")?.unwrap().is_unlogged());
    /// # Ok(())
    /// # }
    /// ```
    fn is_unlogged(&self) -> bool;

    /// Returns whether this table declares SQLite's `STRICT` option, which
    /// `pragma_table_list` reports in its `strict` column.
    ///
    /// A `STRICT` table refuses a value that its column's declared type cannot
    /// hold, and every key column but the rowid alias is `NOT NULL`. The
    /// option holds however it is spelled, ordered or repeated. A table of any
    /// other dialect never declares it, so the default answers `false`.
    /// <https://www.sqlite.org/stricttables.html>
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
    ///     "CREATE TABLE typed (k TEXT PRIMARY KEY) STRICT;
    ///      CREATE TABLE loose (k TEXT PRIMARY KEY);",
    /// )?;
    /// let lookup = |name| db.table_by_target(TargetName::new(name, false), IdentifierCase::AsWritten);
    /// assert!(lookup("typed")?.unwrap().is_strict());
    /// assert!(!lookup("loose")?.unwrap().is_strict());
    /// # Ok(())
    /// # }
    /// ```
    fn is_strict(&self) -> bool {
        false
    }

    /// Returns whether this table declares SQLite's `WITHOUT ROWID` option,
    /// which `pragma_table_list` reports in its `wr` column.
    ///
    /// A `WITHOUT ROWID` table stores its rows by its primary key, which it
    /// must declare and whose columns are `NOT NULL`. The option holds however
    /// it is spelled, ordered or repeated. A table of any other dialect never
    /// declares it, so the default answers `false`.
    /// <https://www.sqlite.org/withoutrowid.html>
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
    ///     "CREATE TABLE keyed (k TEXT PRIMARY KEY) WITHOUT ROWID, STRICT;
    ///      CREATE TABLE typed (k TEXT PRIMARY KEY) STRICT;",
    /// )?;
    /// let lookup = |name| db.table_by_target(TargetName::new(name, false), IdentifierCase::AsWritten);
    /// assert!(lookup("keyed")?.unwrap().is_without_rowid());
    /// assert!(!lookup("typed")?.unwrap().is_without_rowid());
    /// # Ok(())
    /// # }
    /// ```
    fn is_without_rowid(&self) -> bool {
        false
    }

    /// Iterates over this table's storage parameters (`pg_class.reloptions`)
    /// as name and value, after every `ALTER TABLE ... SET (...)` and
    /// `ALTER TABLE ... RESET (...)` naming it.
    ///
    /// Names fold to lowercase unless quoted. Values read as written, with
    /// string literals unquoted and unquoted words folded to lowercase. A
    /// parameter named without a value reads `true`, as PostgreSQL stores it.
    /// A parameter written under the `toast` namespace, as in
    /// `toast.autovacuum_enabled`, belongs to the table's TOAST relation and
    /// is reported by [`TableLike::toast_storage_parameters`] instead.
    ///
    /// # Example
    ///
    /// ```rust
    /// # fn main() -> Result<(), sql_traits::errors::Error> {
    /// use sql_traits::prelude::*;
    /// use sqlparser::dialect::PostgreSqlDialect;
    ///
    /// let db = ParserDB::parse(&PostgreSqlDialect {},
    ///     "
    /// CREATE TABLE staging (id INT) WITH (AUTOVACUUM_ENABLED = FALSE, fillfactor = 70, toast_tuple_target = 256);
    /// ALTER TABLE staging SET (autovacuum_enabled), RESET (toast_tuple_target);
    /// ",
    /// )?;
    /// let staging =
    ///     db.table_by_target(TargetName::new("staging", false), IdentifierCase::AsWritten)?.unwrap();
    /// let parameters: Vec<_> = staging.storage_parameters().collect();
    /// assert_eq!(
    ///     parameters,
    ///     [("fillfactor".into(), "70".into()), ("autovacuum_enabled".into(), "true".into())]
    /// );
    /// # Ok(())
    /// # }
    /// ```
    fn storage_parameters(&self) -> impl Iterator<Item = (Cow<'_, str>, Cow<'_, str>)>;

    /// Returns the value of the storage parameter stored under `name`, as
    /// [`TableLike::storage_parameters`] names it.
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
    ///     "CREATE TABLE staging (id INT) WITH (Autovacuum_Enabled = false);",
    /// )?;
    /// let staging =
    ///     db.table_by_target(TargetName::new("staging", false), IdentifierCase::AsWritten)?.unwrap();
    /// assert_eq!(staging.storage_parameter("autovacuum_enabled").as_deref(), Some("false"));
    /// assert_eq!(staging.storage_parameter("fillfactor"), None);
    /// # Ok(())
    /// # }
    /// ```
    fn storage_parameter(&self, name: &str) -> Option<Cow<'_, str>> {
        self.storage_parameters().find_map(|(stored, value)| (stored == name).then_some(value))
    }

    /// Iterates over the storage parameters of this table's TOAST relation,
    /// those written under the `toast` namespace, as name and value without
    /// the namespace, after every `ALTER TABLE ... SET (...)` and
    /// `ALTER TABLE ... RESET (...)` naming them.
    ///
    /// Names and values read as [`TableLike::storage_parameters`] reads them,
    /// the namespace folding like any unquoted name. PostgreSQL discards these
    /// parameters for a table whose columns need no TOAST relation, which is
    /// not modelled here.
    ///
    /// # Example
    ///
    /// ```rust
    /// # fn main() -> Result<(), sql_traits::errors::Error> {
    /// use sql_traits::prelude::*;
    /// use sqlparser::dialect::PostgreSqlDialect;
    ///
    /// let db = ParserDB::parse(&PostgreSqlDialect {},
    ///     "
    /// CREATE TABLE docs (id INT, body TEXT) WITH (autovacuum_enabled = true, TOAST.Autovacuum_Enabled = false);
    /// ALTER TABLE docs SET (toast.vacuum_truncate);
    /// ",
    /// )?;
    /// let docs =
    ///     db.table_by_target(TargetName::new("docs", false), IdentifierCase::AsWritten)?.unwrap();
    /// let parameters: Vec<_> = docs.toast_storage_parameters().collect();
    /// assert_eq!(
    ///     parameters,
    ///     [("autovacuum_enabled".into(), "false".into()), ("vacuum_truncate".into(), "true".into())]
    /// );
    /// assert_eq!(docs.storage_parameter("autovacuum_enabled").as_deref(), Some("true"));
    /// # Ok(())
    /// # }
    /// ```
    fn toast_storage_parameters(&self) -> impl Iterator<Item = (Cow<'_, str>, Cow<'_, str>)>;

    /// Returns the value of the TOAST relation's storage parameter stored
    /// under `name`, as [`TableLike::toast_storage_parameters`] names it.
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
    ///     "CREATE TABLE docs (id INT, body TEXT) WITH (toast.autovacuum_enabled = false);",
    /// )?;
    /// let docs =
    ///     db.table_by_target(TargetName::new("docs", false), IdentifierCase::AsWritten)?.unwrap();
    /// assert_eq!(docs.toast_storage_parameter("autovacuum_enabled").as_deref(), Some("false"));
    /// assert_eq!(docs.storage_parameter("autovacuum_enabled"), None);
    /// # Ok(())
    /// # }
    /// ```
    fn toast_storage_parameter(&self, name: &str) -> Option<Cow<'_, str>> {
        self.toast_storage_parameters()
            .find_map(|(stored, value)| (stored == name).then_some(value))
    }

    /// Returns the server and options this table reads its rows through when
    /// it is a foreign table, or [`None`] for an ordinary table.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError`] when the database does not hold this table.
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
    ///     "CREATE TABLE local (id INT);
    ///      CREATE FOREIGN TABLE remote (id INT) SERVER warehouse OPTIONS (table_name 'sales');",
    /// )?;
    /// let local = db.tables().next().unwrap();
    /// let remote = db.foreign_tables().next().unwrap();
    /// assert!(local.foreign_source(&db)?.is_none());
    /// let source = remote.foreign_source(&db)?.unwrap();
    /// assert_eq!(source.server_name(), "warehouse");
    /// assert_eq!(source.options(), &[("table_name".to_string(), "sales".to_string())]);
    /// # Ok(())
    /// # }
    /// ```
    fn foreign_source<'db>(
        &self,
        database: &'db Self::DB,
    ) -> Result<Option<&'db ForeignTableSource>, LookupError>;

    /// Returns whether this table is a foreign table, whose rows live behind a
    /// foreign server.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError`] when the database does not hold this table.
    #[inline]
    fn is_foreign(&self, database: &Self::DB) -> Result<bool, LookupError> {
        Ok(self.foreign_source(database)?.is_some())
    }

    /// Returns the module and arguments this table runs on when it is a
    /// SQLite virtual table, or [`None`] for any other table.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError`] when the database does not hold this table.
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
    ///     "CREATE TABLE plain (id INT);
    ///      CREATE VIRTUAL TABLE places USING rtree(id, min_x, max_x);",
    /// )?;
    /// let plain = db.table_by_target(TargetName::new("plain", false), IdentifierCase::AsWritten)?;
    /// assert!(plain.unwrap().virtual_source(&db)?.is_none());
    /// let places = db.table_by_target(TargetName::new("places", false), IdentifierCase::AsWritten)?;
    /// let source = places.unwrap().virtual_source(&db)?.unwrap();
    /// assert_eq!(source.module_name(), "rtree");
    /// assert_eq!(source.arguments(), ["id", "min_x", "max_x"]);
    /// # Ok(())
    /// # }
    /// ```
    #[inline]
    fn virtual_source<'db>(
        &self,
        database: &'db Self::DB,
    ) -> Result<Option<&'db VirtualTableSource>, LookupError> {
        self.require_in_database(database)?;
        Ok(None)
    }

    /// Returns whether this table is a SQLite virtual table, whose rows a
    /// module serves.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError`] when the database does not hold this table.
    #[inline]
    fn is_virtual(&self, database: &Self::DB) -> Result<bool, LookupError> {
        Ok(self.virtual_source(database)?.is_some())
    }

    /// Returns the virtual table this table stores data for when it is one of
    /// the shadow tables a SQLite module keeps, or [`None`] for any other
    /// table.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError`] when the database does not hold this table.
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
    ///     "CREATE VIRTUAL TABLE notes USING fts5(body);
    ///      CREATE TABLE notes_data (id INTEGER PRIMARY KEY, block BLOB);
    ///      CREATE TABLE notes_archive (id INTEGER PRIMARY KEY);",
    /// )?;
    /// let table = |name| db.table_by_target(TargetName::new(name, false), IdentifierCase::AsWritten);
    /// let owner = table("notes_data")?.unwrap().shadow_owner(&db)?;
    /// assert_eq!(owner.map(TableLike::table_name), Some("notes"));
    /// assert!(table("notes_archive")?.unwrap().shadow_owner(&db)?.is_none());
    /// # Ok(())
    /// # }
    /// ```
    #[inline]
    fn shadow_owner<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<Option<&'db <Self::DB as DatabaseLike>::Table>, LookupError>
    where
        Self: 'db,
    {
        self.require_in_database(database)?;
        Ok(None)
    }

    /// Returns the table ID according to its position in the database's table
    /// iterator.
    ///
    /// # Arguments
    ///
    /// * `database` - A reference to the database instance to which the table
    ///   belongs.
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
    /// CREATE TABLE table1 (id INT);
    /// CREATE TABLE table2 (name TEXT);
    /// CREATE TABLE table3 (score DECIMAL);
    /// ",
    /// )?;
    /// let table2 = db
    ///     .table_by_target(TargetName::new("table2", false), IdentifierCase::AsWritten)?
    ///     .expect("Table 'table2' should exist");
    /// assert_eq!(table2.table_id(&db), Some(1));
    /// # Ok(())
    /// # }
    /// ```
    #[inline]
    fn table_id(&self, database: &Self::DB) -> Option<usize> {
        database.table_id(self.borrow())
    }

    /// Confirms that `database` holds this table.
    ///
    /// Most accessors resolve the table's own metadata and so report an absent
    /// receiver as a side effect. The ones that answer from the tables
    /// `database` holds, comparing this table by identity, would otherwise
    /// answer as though it were simply unrelated to everything. They call this
    /// first so that an absent receiver is reported rather than answered.
    ///
    /// # Arguments
    ///
    /// * `database` - A reference to the database instance to which the table
    ///   belongs.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold this table.
    ///
    /// # Example
    ///
    /// ```rust
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    ///
    /// let db = ParserDB::parse(&GenericDialect {}, "CREATE TABLE t (id INT);")?;
    /// let table =
    ///     db.table_by_target(TargetName::new("t", false), IdentifierCase::AsWritten)?.unwrap();
    /// assert!(table.require_in_database(&db).is_ok());
    /// # Ok(())
    /// # }
    /// ```
    #[inline]
    fn require_in_database(&self, database: &Self::DB) -> Result<(), LookupError> {
        // The iterator is the probe, not the answer: resolving it is what
        // establishes that `database` holds this table.
        drop(TableLike::columns(self, database)?);
        Ok(())
    }

    /// Iterates over the columns of the table using the provided schema.
    ///
    /// # Arguments
    ///
    /// * `database` - A reference to the database instance to which the table
    ///   belongs.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold this table.
    ///
    /// # Example
    ///
    /// ```rust
    /// #  fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    /// let db = ParserDB::parse(&GenericDialect {}, "CREATE TABLE my_table (id INT, name TEXT);")?;
    /// let table =
    ///     db.table_by_target(TargetName::new("my_table", false), IdentifierCase::AsWritten)?.unwrap();
    /// let column_names: Vec<&str> = table.columns(&db)?.map(|col| col.column_name()).collect();
    /// assert_eq!(column_names, vec!["id", "name"]);
    /// # Ok(())
    /// # }
    /// ```
    fn columns<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<impl Iterator<Item = &'db <Self::DB as DatabaseLike>::Column>, LookupError>
    where
        Self: 'db;

    /// Answers what an expression can evaluate to on the rows of this table.
    ///
    /// The expression is read through
    /// [`sqlparser-expr-eval`](https://docs.rs/sqlparser-expr-eval) under
    /// what the table guarantees of every row, which is each column's type
    /// and nullability, the checks of the domains its columns use, the
    /// value each generated column computes and its validated `CHECK`
    /// constraints. A PostgreSQL database folds with
    /// PostgreSQL's types, casts, overflow and built-ins. Other dialects
    /// decide comparisons of numeric and boolean columns and three-valued
    /// logic, and a SQLite column's type constrains no value it stores.
    /// Calls resolve through the database's functions, and whatever does not
    /// resolve may take any outcome.
    ///
    /// A `CHECK` admits a row when the expression is true or `NULL`, and a
    /// policy's `USING` only when it is true, so the two ask different
    /// questions of the same [`ExpressionTruth`].
    ///
    /// `case` controls identifier matching.
    ///
    /// # Errors
    ///
    /// Returns membership, resolution, and nullability lookup errors.
    ///
    /// # Examples
    ///
    /// ```
    /// use sql_traits::prelude::*;
    /// use sqlparser::dialect::PostgreSqlDialect;
    ///
    /// let db = ParserDB::parse(
    ///     &PostgreSqlDialect {},
    ///     "CREATE TABLE invoices (id INT NOT NULL, tenant_id INT);
    ///      CREATE POLICY public_rows ON invoices USING (id > 5 OR id <= 5)
    ///          WITH CHECK (tenant_id > 5 OR tenant_id <= 5);",
    /// )?;
    /// let policy = db.policies().next().unwrap();
    /// let table = policy.table(&db)?;
    /// let case = IdentifierCase::AsWritten;
    /// let using = table.expression_truth(&db, policy.using_expression(&db)?.unwrap(), case)?;
    /// assert_eq!(using.outcomes, Outcomes::TRUE);
    /// assert_eq!(using.raising, Raising::Never);
    /// // A `NULL` tenant_id makes both comparisons `NULL`.
    /// let check = table.expression_truth(&db, policy.check_expression(&db)?.unwrap(), case)?;
    /// assert_eq!(check.outcomes, Outcomes::NOT_FALSE);
    /// # Ok::<(), sql_traits::errors::Error>(())
    /// ```
    fn expression_truth(
        &self,
        database: &Self::DB,
        expression: &sqlparser::ast::Expr,
        case: IdentifierCase,
    ) -> Result<ExpressionTruth, LookupError> {
        self.require_in_database(database)?;
        let checks = crate::structs::stored_check_assumptions(self.borrow(), database)?;
        self.truth_under(database, expression, case, &checks)
    }

    /// [`Self::expression_truth`], sharing what the reads made through `memo`
    /// left there, as [`Self::truth_under_memoized`] does.
    ///
    /// # Errors
    ///
    /// Returns the errors [`Self::expression_truth`] returns.
    ///
    /// # Examples
    ///
    /// ```
    /// use sql_traits::prelude::*;
    /// use sqlparser::{dialect::PostgreSqlDialect, parser::Parser};
    ///
    /// let db = ParserDB::parse(&PostgreSqlDialect {}, "CREATE TABLE u (y INT, CHECK (y > 0));")?;
    /// let table = db.tables().next().unwrap();
    /// let above = Parser::new(&PostgreSqlDialect {}).try_with_sql("y > 0")?.parse_expr()?;
    /// let memo = TruthMemo::new();
    /// let truth = table.expression_truth_memoized(&db, &above, IdentifierCase::AsWritten, &memo)?;
    /// assert_eq!(truth.outcomes, Outcomes::NOT_FALSE);
    /// # Ok::<(), sql_traits::errors::Error>(())
    /// ```
    fn expression_truth_memoized<'d>(
        &self,
        database: &'d Self::DB,
        expression: &sqlparser::ast::Expr,
        case: IdentifierCase,
        memo: &TruthMemo<'d>,
    ) -> Result<ExpressionTruth, LookupError> {
        self.require_in_database(database)?;
        let checks = crate::structs::stored_check_assumptions(self.borrow(), database)?;
        self.truth_under_memoized(database, expression, case, &checks, memo)
    }

    /// Answers what an expression can evaluate to on the rows of this table,
    /// under `assumptions` beside the column types, `NOT NULL`, the domain
    /// checks and the generated columns.
    ///
    /// The expression is read as [`Self::expression_truth`] reads it, which
    /// is this method under the table's validated checks. Assumptions that
    /// admit no row together leave no outcome and no error.
    ///
    /// `case` controls identifier matching in `expression` and in the
    /// assumed expressions.
    ///
    /// # Errors
    ///
    /// Returns membership, resolution, and nullability lookup errors, and
    /// [`LookupError::CheckNotOfTable`] when an assumed check is not one of
    /// this table's.
    ///
    /// # Examples
    ///
    /// ```
    /// use sql_traits::prelude::*;
    /// use sqlparser::{dialect::PostgreSqlDialect, parser::Parser};
    ///
    /// let db = ParserDB::parse(
    ///     &PostgreSqlDialect {},
    ///     "CREATE TABLE u (y INT, CHECK (y > 0), CHECK (y < 0));",
    /// )?;
    /// let table = db.tables().next().unwrap();
    /// let &[positive, negative] = &table.check_constraints(&db)?.collect::<Vec<_>>()[..] else {
    ///     unreachable!()
    /// };
    /// let parse = |sql| Parser::new(&PostgreSqlDialect {}).try_with_sql(sql)?.parse_expr();
    /// let (is_null, not_null) = (parse("y IS NULL")?, parse("y IS NOT NULL")?);
    /// let case = IdentifierCase::AsWritten;
    /// // Only a NULL y satisfies both checks.
    /// let both = [Assumption::Check(positive), Assumption::Check(negative)];
    /// let truth = table.truth_under(&db, &is_null, case, &both)?;
    /// assert_eq!(truth, ExpressionTruth { outcomes: Outcomes::TRUE, raising: Raising::Never });
    /// // Assuming y is not NULL as well leaves no row.
    /// let not_null = Assumption::Expression { expression: &not_null, outcomes: Outcomes::TRUE };
    /// let truth = table.truth_under(&db, &is_null, case, &[both[0], both[1], not_null])?;
    /// assert_eq!(truth, ExpressionTruth { outcomes: Outcomes::NONE, raising: Raising::Never });
    /// # Ok::<(), sql_traits::errors::Error>(())
    /// ```
    fn truth_under(
        &self,
        database: &Self::DB,
        expression: &sqlparser::ast::Expr,
        case: IdentifierCase,
        assumptions: &[Assumption<'_, Self::DB>],
    ) -> Result<ExpressionTruth, LookupError> {
        self.require_in_database(database)?;
        crate::structs::table_truth(
            self.borrow(),
            database,
            expression,
            case,
            None,
            assumptions,
            None,
        )
    }

    /// [`Self::truth_under`], answering a read made before through `memo`
    /// from it, and leaving a new one there. A new read takes the guarantees
    /// another read of this table seeded under the same assumptions, unless
    /// its expression or an assumed expression nests a query.
    ///
    /// # Errors
    ///
    /// Returns the errors [`Self::truth_under`] returns.
    ///
    /// # Examples
    ///
    /// ```
    /// use sql_traits::prelude::*;
    /// use sqlparser::{dialect::PostgreSqlDialect, parser::Parser};
    ///
    /// let db = ParserDB::parse(&PostgreSqlDialect {}, "CREATE TABLE u (y INT, CHECK (y > 0));")?;
    /// let table = db.tables().next().unwrap();
    /// let positive = table.check_constraints(&db)?.next().unwrap();
    /// let parse = |sql| Parser::new(&PostgreSqlDialect {}).try_with_sql(sql)?.parse_expr();
    /// let (above, below) = (parse("y > 0")?, parse("y < 0")?);
    /// let (case, checked) = (IdentifierCase::AsWritten, [Assumption::Check(positive)]);
    /// let memo = TruthMemo::new();
    /// // The second read takes the guarantees the first seeded, and a third
    /// // like either would take its answer.
    /// let truth = table.truth_under_memoized(&db, &above, case, &checked, &memo)?;
    /// assert_eq!(truth, ExpressionTruth { outcomes: Outcomes::NOT_FALSE, raising: Raising::Never });
    /// let truth = table.truth_under_memoized(&db, &below, case, &checked, &memo)?;
    /// assert_eq!(truth, ExpressionTruth { outcomes: Outcomes::NOT_TRUE, raising: Raising::Never });
    /// # Ok::<(), sql_traits::errors::Error>(())
    /// ```
    fn truth_under_memoized<'d>(
        &self,
        database: &'d Self::DB,
        expression: &sqlparser::ast::Expr,
        case: IdentifierCase,
        assumptions: &[Assumption<'_, Self::DB>],
        memo: &TruthMemo<'d>,
    ) -> Result<ExpressionTruth, LookupError> {
        self.require_in_database(database)?;
        crate::structs::table_truth(
            self.borrow(),
            database,
            expression,
            case,
            None,
            assumptions,
            Some(memo),
        )
    }

    /// Returns the comparison of a column of this table with a value of the
    /// request that `conjunct` writes, if it writes one, under
    /// `deployment`.
    ///
    /// `conjunct` is one conjunct of a condition on this table's rows, such
    /// as a policy's `USING` clause or the `WHERE` of a subquery reading
    /// the table, and it is read with every spelling a grant arm of
    /// [`FunctionLike::helper_set`](crate::traits::FunctionLike::helper_set)
    /// is read with (see [`SettingComparison`]). A column is
    /// named bare or qualified by the table's name, and either side of `=`
    /// may name it. A conjunct comparing anything else, two columns among
    /// them, answers `None`.
    ///
    /// The condition runs as `role`, the acting role for a policy or the
    /// owner where a `SECURITY DEFINER` body reads it. An unqualified call
    /// resolves on [`DatabaseLike::search_path`] among the schemas `role`
    /// holds `USAGE` on, `role` calls each function the conjunct reaches,
    /// and an accessor running as its caller runs as `role`. The conjunct
    /// need not be a node of a stored policy.
    ///
    /// # Errors
    ///
    /// Returns the [`HelperSetError`] a grant arm writing `conjunct` is
    /// refused with, its subject the
    /// [`ReadSubject::Condition`](crate::errors::ReadSubject::Condition) on
    /// this table. A setting the deployment does not declare, a setting
    /// compared other than as the deployment declares it, such as a set
    /// compared with `=`, and a cast to another type than the declared one
    /// are refused, as are an accessor PostgreSQL does not run as its read
    /// and a function `role` cannot call.
    ///
    /// # Example
    ///
    /// ```rust
    /// use sql_traits::{errors::HelperSetError, prelude::*};
    /// use sqlparser::{
    ///     ast::{DataType, Expr},
    ///     dialect::PostgreSqlDialect,
    ///     parser::Parser,
    /// };
    ///
    /// # fn main() -> Result<(), HelperSetError> {
    /// let db = ParserDB::parse(
    ///     &PostgreSqlDialect {},
    ///     "CREATE ROLE app;
    ///      CREATE TABLE docs (id INT PRIMARY KEY, owner TEXT NOT NULL, editor TEXT);
    ///      CREATE TABLE members (group_id TEXT, doc_id INT);
    ///      ALTER TABLE docs ENABLE ROW LEVEL SECURITY;
    ///      CREATE POLICY docs_read ON docs FOR SELECT TO app
    ///          USING (owner = current_setting('app.user_id', true));",
    /// )
    /// .expect("the schema parses");
    /// let caller = SessionSetting::value("app.user_id", SettingValue::Caller(DataType::Text))
    ///     .expect("a custom setting name");
    /// let subjects = SessionSetting::value(
    ///     "app.subjects",
    ///     SettingValue::Set { element: DataType::Text, packing: SetPacking::Delimited(",".into()) },
    /// )
    /// .expect("a custom setting name");
    /// let deployment =
    ///     Deployment::new("app", ["app"], [caller, subjects]).expect("a valid deployment");
    /// let app = db.role("app").expect("the role exists");
    /// let table = |name| {
    ///     db.table_by_target(TargetName::new(name, false), IdentifierCase::AsWritten)
    ///         .map(|found| found.expect("the table exists"))
    /// };
    ///
    /// let docs = table("docs")?;
    /// let policy = docs.policies(&db)?.next().expect("the policy exists");
    /// let condition = policy.using_expression(&db)?.expect("the policy filters rows");
    /// let compared = docs
    ///     .setting_comparison(&db, &deployment, app, condition)?
    ///     .expect("the owner is compared with the caller");
    /// let ComparisonOperands::Caller { column, .. } = compared.operands() else {
    ///     panic!("the column is compared with the caller")
    /// };
    /// assert_eq!(column.column_name(), "owner");
    /// assert!(!compared.raises_when_unset());
    ///
    /// let parse = |sql: &str| -> Expr {
    ///     Parser::new(&PostgreSqlDialect {})
    ///         .try_with_sql(sql)
    ///         .and_then(|mut parser| parser.parse_expr())
    ///         .expect("the conjunct parses")
    /// };
    /// let members = table("members")?;
    /// let member = parse(
    ///     "members.group_id = ANY (string_to_array(current_setting('app.subjects', true), ','))",
    /// );
    /// let compared = members
    ///     .setting_comparison(&db, &deployment, app, &member)?
    ///     .expect("the group is compared with each subject");
    /// let ComparisonOperands::Set { column, .. } = compared.operands() else {
    ///     panic!("the column is compared with the subject set")
    /// };
    /// assert_eq!(column.column_name(), "group_id");
    ///
    /// assert!(docs.setting_comparison(&db, &deployment, app, &parse("owner = editor"))?.is_none());
    /// # Ok(())
    /// # }
    /// ```
    fn setting_comparison<'db>(
        &'db self,
        database: &'db Self::DB,
        deployment: &'db Deployment,
        role: &'db <Self::DB as DatabaseLike>::Role,
        conjunct: &sqlparser::ast::Expr,
    ) -> Result<Option<SettingComparison<'db, Self::DB>>, HelperSetError>
    where
        Self: 'db,
    {
        self.require_in_database(database)?;
        setting_comparison(self.borrow(), conjunct, role, deployment, database)
    }

    /// Iterates over the columns the table declares itself.
    ///
    /// A table that inherits carries its parents' columns beside its own, and
    /// this answers only those written in its own definition. A column both
    /// the table and a parent declare counts as the table's own, which is
    /// what PostgreSQL records.
    ///
    /// # Arguments
    ///
    /// * `database` - A reference to the database instance to which the table
    ///   belongs.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold this table.
    ///
    /// # Example
    ///
    /// ```rust
    /// #  fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    /// let db = ParserDB::parse(
    ///     &GenericDialect {},
    ///     "CREATE TABLE docs (id INT, owner_id TEXT);
    ///      CREATE TABLE secret_docs (classification TEXT) INHERITS (docs);",
    /// )?;
    /// let child = db
    ///     .table_by_target(TargetName::new("secret_docs", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// let all: Vec<&str> = child.columns(&db)?.map(|column| column.column_name()).collect();
    /// assert_eq!(all, vec!["id", "owner_id", "classification"]);
    /// let own: Vec<&str> = child.local_columns(&db)?.map(|column| column.column_name()).collect();
    /// assert_eq!(own, vec!["classification"]);
    /// # Ok(())
    /// # }
    /// ```
    fn local_columns<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<impl Iterator<Item = &'db <Self::DB as DatabaseLike>::Column>, LookupError>
    where
        Self: 'db;

    /// Iterates over the tables this one inherits from.
    ///
    /// Only `INHERITS` parents, and only direct ones, so a grandparent is
    /// answered by the parent rather than here. A partition answers nothing
    /// here: the table it belongs to is [`TableLike::partition_root`], which
    /// PostgreSQL records the same way but which passes down its keys as well
    /// as its columns and which holds no rows of its own.
    ///
    /// # Arguments
    ///
    /// * `database` - A reference to the database instance to which the table
    ///   belongs.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold this table.
    ///
    /// # Example
    ///
    /// ```rust
    /// #  fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    /// let db = ParserDB::parse(
    ///     &GenericDialect {},
    ///     "CREATE TABLE docs (id INT);
    ///      CREATE TABLE secret_docs (classification TEXT) INHERITS (docs);
    ///      CREATE TABLE evt (id INT) PARTITION BY RANGE (id);
    ///      CREATE TABLE evt_low PARTITION OF evt FOR VALUES FROM (1) TO (9);",
    /// )?;
    /// let child = db
    ///     .table_by_target(TargetName::new("secret_docs", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// let parents: Vec<&str> = child.inherits_from(&db)?.map(|p| p.table_name()).collect();
    /// assert_eq!(parents, vec!["docs"]);
    ///
    /// let parent =
    ///     db.table_by_target(TargetName::new("docs", false), IdentifierCase::AsWritten)?.unwrap();
    /// assert_eq!(parent.inherits_from(&db)?.count(), 0);
    ///
    /// // A partition belongs to its root, it does not inherit from it.
    /// let part =
    ///     db.table_by_target(TargetName::new("evt_low", false), IdentifierCase::AsWritten)?.unwrap();
    /// assert_eq!(part.inherits_from(&db)?.count(), 0);
    /// # Ok(())
    /// # }
    /// ```
    fn inherits_from<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<impl Iterator<Item = &'db <Self::DB as DatabaseLike>::Table>, LookupError>
    where
        Self: 'db;

    /// Iterates over the tables that inherit from this one.
    ///
    /// The inverse of [`TableLike::inherits_from`], so a partition is answered
    /// by [`TableLike::partitions`] instead, and likewise only one step deep,
    /// so a grandchild is answered by the child rather than here.
    ///
    /// # Arguments
    ///
    /// * `database` - A reference to the database instance to which the table
    ///   belongs.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold this table or one of the tables it checks.
    ///
    /// # Example
    ///
    /// ```rust
    /// #  fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    /// let db = ParserDB::parse(
    ///     &GenericDialect {},
    ///     "CREATE TABLE docs (id INT);
    ///      CREATE TABLE secret_docs (classification TEXT) INHERITS (docs);
    ///      CREATE TABLE evt (id INT) PARTITION BY RANGE (id);
    ///      CREATE TABLE evt_low PARTITION OF evt FOR VALUES FROM (1) TO (9);",
    /// )?;
    /// let parent =
    ///     db.table_by_target(TargetName::new("docs", false), IdentifierCase::AsWritten)?.unwrap();
    /// let children: Vec<&str> = parent.inheritors(&db)?.map(|c| c.table_name()).collect();
    /// assert_eq!(children, vec!["secret_docs"]);
    ///
    /// // A root has partitions, not inheritors.
    /// assert_eq!(
    ///     db.table_by_target(TargetName::new("evt", false), IdentifierCase::AsWritten)?
    ///         .unwrap()
    ///         .inheritors(&db)?
    ///         .count(),
    ///     0
    /// );
    /// # Ok(())
    /// # }
    /// ```
    fn inheritors<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<impl Iterator<Item = &'db <Self::DB as DatabaseLike>::Table>, LookupError>
    where
        Self: 'db,
    {
        self.require_in_database(database)?;
        database.tables_inheriting(self.borrow())
    }

    /// Returns the partitioned table this one is a partition of.
    ///
    /// A partition is written `PARTITION OF` and receives the root's keys,
    /// unique constraints and foreign keys along with its columns, none of
    /// which an `INHERITS` child receives. Only the direct root is answered,
    /// so a partition of a partition answers the one it names.
    ///
    /// # Arguments
    ///
    /// * `database` - A reference to the database instance to which the table
    ///   belongs.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold this table.
    ///
    /// # Example
    ///
    /// ```rust
    /// #  fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    /// let db = ParserDB::parse(
    ///     &GenericDialect {},
    ///     "CREATE TABLE evt (id INT) PARTITION BY RANGE (id);
    ///      CREATE TABLE evt_low PARTITION OF evt FOR VALUES FROM (1) TO (9);",
    /// )?;
    /// let part =
    ///     db.table_by_target(TargetName::new("evt_low", false), IdentifierCase::AsWritten)?.unwrap();
    /// assert_eq!(part.partition_root(&db)?.map(|root| root.table_name()), Some("evt"));
    /// assert!(
    ///     db.table_by_target(TargetName::new("evt", false), IdentifierCase::AsWritten)?
    ///         .unwrap()
    ///         .partition_root(&db)?
    ///         .is_none()
    /// );
    /// # Ok(())
    /// # }
    /// ```
    fn partition_root<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<Option<&'db <Self::DB as DatabaseLike>::Table>, LookupError>
    where
        Self: 'db;

    /// Returns the composite type a typed table, written
    /// `CREATE TABLE name OF type`, takes its columns from.
    ///
    /// The table keeps one column per attribute of the type for as long as it
    /// stays typed. A partition of a typed table, an `INHERITS` child of one
    /// and a table created `LIKE` one are not typed.
    ///
    /// # Arguments
    ///
    /// * `database` - A reference to the database instance to which the table
    ///   belongs.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold this table.
    ///
    /// # Example
    ///
    /// ```rust
    /// #  fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    /// use sqlparser::dialect::PostgreSqlDialect;
    /// let db = ParserDB::parse(
    ///     &PostgreSqlDialect {},
    ///     "CREATE TYPE point2 AS (x INT, y INT);
    ///      CREATE TABLE points OF point2 (x WITH OPTIONS NOT NULL);",
    /// )?;
    /// let points =
    ///     db.table_by_target(TargetName::new("points", false), IdentifierCase::AsWritten)?.unwrap();
    /// assert_eq!(points.of_type(&db)?.map(|type_| type_.name()), Some("point2"));
    /// let columns: Vec<&str> = points.columns(&db)?.map(|column| column.column_name()).collect();
    /// assert_eq!(columns, ["x", "y"]);
    /// # Ok(())
    /// # }
    /// ```
    fn of_type<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<Option<&'db <Self::DB as DatabaseLike>::UserDefinedType>, LookupError>
    where
        Self: 'db;

    /// Returns how this table routes rows to its partitions, or [`None`] when
    /// it is not partitioned.
    ///
    /// # Example
    ///
    /// ```rust
    /// #  fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    /// let db = ParserDB::parse(
    ///     &GenericDialect {},
    ///     "CREATE TABLE evt (id INT, region TEXT) PARTITION BY LIST (region);
    ///      CREATE TABLE docs (id INT);",
    /// )?;
    /// assert_eq!(
    ///     db.table_by_target(TargetName::new("evt", false), IdentifierCase::AsWritten)?
    ///         .unwrap()
    ///         .partition_strategy(),
    ///     Some(PartitionStrategy::List)
    /// );
    /// assert_eq!(
    ///     db.table_by_target(TargetName::new("docs", false), IdentifierCase::AsWritten)?
    ///         .unwrap()
    ///         .partition_strategy(),
    ///     None
    /// );
    /// # Ok(())
    /// # }
    /// ```
    fn partition_strategy(&self) -> Option<PartitionStrategy>;

    /// Returns the bound this table takes as a partition, or [`None`] when it
    /// is not a partition.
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
    ///     "CREATE TABLE evt (id INT, region TEXT) PARTITION BY LIST (region);
    ///      CREATE TABLE evt_eu PARTITION OF evt FOR VALUES IN ('eu', NULL);
    ///      CREATE TABLE evt_rest PARTITION OF evt DEFAULT;",
    /// )?;
    /// let bound = |name| {
    ///     db.table_by_target(TargetName::new(name, false), IdentifierCase::AsWritten)
    ///         .map(|table| table.and_then(TableLike::partition_bound))
    /// };
    /// assert_eq!(
    ///     bound("evt_eu")?,
    ///     Some(PartitionBound::List {
    ///         values: vec![ListDatum::Value("'eu'".to_string()), ListDatum::Null],
    ///     })
    /// );
    /// assert_eq!(bound("evt_rest")?, Some(PartitionBound::Default));
    /// assert_eq!(bound("evt")?, None);
    /// # Ok(())
    /// # }
    /// ```
    fn partition_bound(&self) -> Option<PartitionBound>;

    /// Iterates over the partitions of this table.
    ///
    /// The inverse of [`TableLike::partition_root`], one step deep, so a
    /// partition that is itself partitioned answers its own. A foreign table
    /// attached as a partition is listed too.
    ///
    /// # Arguments
    ///
    /// * `database` - A reference to the database instance to which the table
    ///   belongs.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold this table or one of the tables it checks.
    ///
    /// # Example
    ///
    /// ```rust
    /// #  fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    /// let db = ParserDB::parse(
    ///     &GenericDialect {},
    ///     "CREATE TABLE evt (id INT) PARTITION BY RANGE (id);
    ///      CREATE TABLE evt_low PARTITION OF evt FOR VALUES FROM (1) TO (9);",
    /// )?;
    /// let root =
    ///     db.table_by_target(TargetName::new("evt", false), IdentifierCase::AsWritten)?.unwrap();
    /// let parts: Vec<&str> = root.partitions(&db)?.map(|p| p.table_name()).collect();
    /// assert_eq!(parts, vec!["evt_low"]);
    /// # Ok(())
    /// # }
    /// ```
    fn partitions<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<impl Iterator<Item = &'db <Self::DB as DatabaseLike>::Table>, LookupError>
    where
        Self: 'db,
    {
        self.require_in_database(database)?;
        let schema = self.table_schema();
        let name = self.table_name();
        let mut partitions = Vec::new();
        for candidate in database.tables_and_foreign_tables() {
            if candidate
                .partition_root(database)?
                .is_some_and(|root| root.table_schema() == schema && root.table_name() == name)
            {
                partitions.push(candidate);
            }
        }
        Ok(partitions.into_iter())
    }

    /// Whether this table is a partition of another.
    ///
    /// # Arguments
    ///
    /// * `database` - A reference to the database instance to which the table
    ///   belongs.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold this table.
    fn is_partition(&self, database: &Self::DB) -> Result<bool, LookupError> {
        Ok(self.partition_root(database)?.is_some())
    }

    /// Whether this table is partitioned, and so holds no rows of its own.
    ///
    /// True from the moment `PARTITION BY` is written, which is also when
    /// PostgreSQL starts refusing rows into the table, so a root with no
    /// partitions yet still answers `true`.
    ///
    /// # Example
    ///
    /// ```rust
    /// #  fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    /// let db = ParserDB::parse(
    ///     &GenericDialect {},
    ///     "CREATE TABLE evt (id INT) PARTITION BY RANGE (id);
    ///      CREATE TABLE docs (id INT);",
    /// )?;
    /// let root =
    ///     db.table_by_target(TargetName::new("evt", false), IdentifierCase::AsWritten)?.unwrap();
    /// assert!(root.is_partitioned());
    /// assert_eq!(root.partitions(&db)?.count(), 0);
    /// assert!(
    ///     !db.table_by_target(TargetName::new("docs", false), IdentifierCase::AsWritten)?
    ///         .unwrap()
    ///         .is_partitioned()
    /// );
    /// # Ok(())
    /// # }
    /// ```
    fn is_partitioned(&self) -> bool {
        self.partition_strategy().is_some()
    }

    /// Returns a deterministic SHA-256 fingerprint of the table's schema.
    ///
    /// The fingerprint is stable across Rust versions and suitable for
    /// persistence. It encodes the schema name, table name, columns
    /// (ordinal, name, canonical type token, nullability, generated flag),
    /// and primary-key ordinals using a versioned binary format.
    ///
    /// Returns [`FingerprintError`] if the canonical model is malformed
    /// (non-contiguous column ordinals, duplicate primary-key ordinals, or
    /// primary-key ordinals out of range). See FINGERPRINT_SPEC §10.2.
    ///
    /// # Arguments
    ///
    /// * `database` - A reference to the database instance to which the table
    ///   belongs.
    ///
    /// # Errors
    ///
    /// Returns [`FingerprintError`], and produces no digest, when the input
    /// table fails validation or when `database` does not hold it.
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
    /// CREATE TABLE users (id INT PRIMARY KEY, name TEXT);
    /// CREATE TABLE users_archive (id INT PRIMARY KEY, name TEXT);
    /// ",
    /// )?;
    ///
    /// let users = db
    ///     .table_by_target(TargetName::new("users", false), IdentifierCase::AsWritten)?
    ///     .expect("users table should exist");
    /// let users_archive = db
    ///     .table_by_target(TargetName::new("users_archive", false), IdentifierCase::AsWritten)?
    ///     .expect("users_archive table should exist");
    ///
    /// // Different table names produce different fingerprints.
    /// assert_ne!(users.schema_fingerprint(&db)?, users_archive.schema_fingerprint(&db)?);
    ///
    /// // Same SQL produces the same fingerprint (deterministic).
    /// let db2 =
    ///     ParserDB::parse(&GenericDialect {}, "CREATE TABLE users (id INT PRIMARY KEY, name TEXT);")?;
    /// let users2 =
    ///     db2.table_by_target(TargetName::new("users", false), IdentifierCase::AsWritten)?.unwrap();
    /// assert_eq!(users.schema_fingerprint(&db)?, users2.schema_fingerprint(&db2)?);
    /// # Ok(())
    /// # }
    /// ```
    fn schema_fingerprint(
        &self,
        database: &Self::DB,
    ) -> Result<SchemaFingerprint, FingerprintError> {
        compute_persistence_v1(self, database)
    }

    /// Returns whether any of the columns of the table are generated.
    ///
    /// # Arguments
    ///
    /// * `database` - A reference to the database instance to which the table
    ///   belongs.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold this table.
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
    /// CREATE TABLE my_table (id SERIAL PRIMARY KEY, name TEXT);
    /// CREATE TABLE my_other_table (id INT PRIMARY KEY, name TEXT);
    /// ",
    /// )?;
    ///
    /// let table =
    ///     db.table_by_target(TargetName::new("my_table", false), IdentifierCase::AsWritten)?.unwrap();
    /// assert!(table.has_generated_columns(&db)?);
    /// let other_table = db
    ///     .table_by_target(TargetName::new("my_other_table", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// assert!(!other_table.has_generated_columns(&db)?);
    /// # Ok(())
    /// # }
    /// ```
    #[inline]
    fn has_generated_columns(&self, database: &Self::DB) -> Result<bool, LookupError> {
        Ok(self.columns(database)?.any(|column| column.is_generated(database)))
    }

    /// Returns the number of columns in the table.
    ///
    /// # Arguments
    ///
    /// * `database` - A reference to the database instance to which the table
    ///   belongs.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold this table.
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
    /// assert_eq!(table.number_of_columns(&db)?, 3);
    /// # Ok(())
    /// # }
    /// ```
    #[inline]
    fn number_of_columns(&self, database: &Self::DB) -> Result<usize, LookupError> {
        Ok(self.columns(database)?.count())
    }

    /// Returns the corresponding column by name, if it exists.
    ///
    /// # Arguments
    ///
    /// * `name` - The name of the column to retrieve.
    /// * `database` - A reference to the database instance to which the table
    ///   belongs.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold this table.
    ///
    /// # Example
    /// ```rust
    /// #  fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    /// let db = ParserDB::parse(&GenericDialect {}, "CREATE TABLE my_table (id INT, name TEXT);")?;
    /// let table =
    ///     db.table_by_target(TargetName::new("my_table", false), IdentifierCase::AsWritten)?.unwrap();
    /// let id_column =
    ///     table.column("id", &db, IdentifierCase::AsWritten)?.expect("Column 'id' should exist");
    /// assert_eq!(id_column.column_name(), "id");
    /// let non_existent_column = table.column("non_existent", &db, IdentifierCase::AsWritten)?;
    /// assert!(non_existent_column.is_none());
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// PostgreSQL-style identifier resolution is applied:
    ///
    /// - Unquoted lookup names are case-insensitive.
    /// - Quoted lookup names are case-sensitive.
    ///
    /// ```rust
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    /// use sqlparser::dialect::PostgreSqlDialect;
    ///
    /// let db = ParserDB::parse(
    ///     &PostgreSqlDialect {},
    ///     r#"
    ///     CREATE TABLE t (
    ///         Foo INT,
    ///         "ColA" INT
    ///     );
    ///     "#,
    /// )?;
    /// let table = db
    ///     .table_by_target(TargetName::new("t", false), IdentifierCase::AsWritten)?
    ///     .expect("Table should exist");
    ///
    /// assert!(table.column("foo", &db, IdentifierCase::AsWritten)?.is_some());
    /// assert!(table.column("\"foo\"", &db, IdentifierCase::AsWritten)?.is_some());
    /// assert!(table.column("\"Foo\"", &db, IdentifierCase::AsWritten)?.is_none());
    ///
    /// assert!(table.column("\"ColA\"", &db, IdentifierCase::AsWritten)?.is_some());
    /// assert!(table.column("cola", &db, IdentifierCase::AsWritten)?.is_none());
    /// # Ok(())
    /// # }
    /// ```
    #[inline]
    fn column<'db>(
        &'db self,
        name: &str,
        database: &'db Self::DB,
        case: IdentifierCase,
    ) -> Result<Option<&'db <Self::DB as DatabaseLike>::Column>, LookupError>
    where
        Self: 'db,
    {
        Ok(TableLike::columns(self, database)?
            .find(|col| case.names_stored(col.column_name(), col.column_name_is_quoted(), name)))
    }

    /// Returns the position of the named column in the table's column
    /// iterator, if the table declares it.
    ///
    /// # Arguments
    ///
    /// * `name` - The name of the column to locate, quoted as SQL quotes it.
    /// * `database` - A reference to the database instance to which the table
    ///   belongs.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold this table.
    ///
    /// # Example
    ///
    /// ```rust
    /// #  fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    ///
    /// let db = ParserDB::parse(&GenericDialect {}, "CREATE TABLE t (\"ID\" INT, id INT);")?;
    /// let table =
    ///     db.table_by_target(TargetName::new("t", false), IdentifierCase::AsWritten)?.unwrap();
    ///
    /// assert_eq!(table.column_id_by_name("\"ID\"", &db, IdentifierCase::AsWritten)?, Some(0));
    /// assert_eq!(table.column_id_by_name("ID", &db, IdentifierCase::AsWritten)?, Some(1));
    /// assert_eq!(table.column_id_by_name("absent", &db, IdentifierCase::AsWritten)?, None);
    /// # Ok(())
    /// # }
    /// ```
    #[inline]
    fn column_id_by_name(
        &self,
        name: &str,
        database: &Self::DB,
        case: IdentifierCase,
    ) -> Result<Option<usize>, LookupError> {
        Ok(TableLike::columns(self, database)?.position(|column| {
            case.names_stored(column.column_name(), column.column_name_is_quoted(), name)
        }))
    }

    /// Returns the corresponding column by ID position in the table's column
    /// iterator, if it exists.
    ///
    /// # Arguments
    ///
    /// * `column_id` - The position of the column to retrieve.
    /// * `database` - A reference to the database instance to which the table
    ///   belongs.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold this table.
    ///
    /// # Example
    /// ```rust
    /// #  fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    ///
    /// let db =
    ///     ParserDB::parse(&GenericDialect {}, "CREATE TABLE my_table (id INT, name TEXT, age INT);")?;
    /// let table =
    ///     db.table_by_target(TargetName::new("my_table", false), IdentifierCase::AsWritten)?.unwrap();
    ///
    /// let name_column = table.column_by_id(1, &db)?.expect("Column at position 1 should exist");
    /// assert_eq!(name_column.column_name(), "name");
    /// assert!(table.column_by_id(3, &db)?.is_none());
    /// # Ok(())
    /// # }
    /// ```
    #[inline]
    fn column_by_id<'db>(
        &'db self,
        column_id: usize,
        database: &'db Self::DB,
    ) -> Result<Option<&'db <Self::DB as DatabaseLike>::Column>, LookupError>
    where
        Self: 'db,
    {
        Ok(TableLike::columns(self, database)?.nth(column_id))
    }

    /// Returns the name of the column at the given position in the table's
    /// column iterator, if the position names one.
    ///
    /// # Arguments
    ///
    /// * `column_id` - The position of the column to name.
    /// * `database` - A reference to the database instance to which the table
    ///   belongs.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold this table.
    ///
    /// # Example
    ///
    /// ```rust
    /// #  fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    ///
    /// let db = ParserDB::parse(&GenericDialect {}, "CREATE TABLE t (id INT, name TEXT);")?;
    /// let table =
    ///     db.table_by_target(TargetName::new("t", false), IdentifierCase::AsWritten)?.unwrap();
    ///
    /// assert_eq!(table.column_name_by_id(1, &db)?, Some("name"));
    /// assert_eq!(table.column_name_by_id(2, &db)?, None);
    /// # Ok(())
    /// # }
    /// ```
    #[inline]
    fn column_name_by_id<'db>(
        &'db self,
        column_id: usize,
        database: &'db Self::DB,
    ) -> Result<Option<&'db str>, LookupError>
    where
        Self: 'db,
    {
        Ok(TableLike::column_by_id(self, column_id, database)?.map(ColumnLike::column_name))
    }

    /// Returns whether the provided column belongs to this table.
    ///
    /// # Arguments
    ///
    /// * `column` - The column to check.
    /// * `database` - A reference to the database instance to which the table
    ///   belongs.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold this table.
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
    /// CREATE TABLE table1 (id INT, name TEXT);
    /// CREATE TABLE table2 (id INT, description TEXT);
    /// ",
    /// )?;
    /// let table1 =
    ///     db.table_by_target(TargetName::new("table1", false), IdentifierCase::AsWritten)?.unwrap();
    /// let table2 =
    ///     db.table_by_target(TargetName::new("table2", false), IdentifierCase::AsWritten)?.unwrap();
    /// let table1_id = table1
    ///     .column("id", &db, IdentifierCase::AsWritten)?
    ///     .expect("Column 'id' should exist in table1");
    /// let table2_id = table2
    ///     .column("id", &db, IdentifierCase::AsWritten)?
    ///     .expect("Column 'id' should exist in table2");
    /// assert!(table1.has_column(table1_id, &db)?);
    /// assert!(!table1.has_column(table2_id, &db)?);
    /// assert!(table2.has_column(table2_id, &db)?);
    /// assert!(!table2.has_column(table1_id, &db)?);
    /// # Ok(())
    /// # }
    /// ```
    #[inline]
    fn has_column(
        &self,
        column: &<Self::DB as DatabaseLike>::Column,
        database: &Self::DB,
    ) -> Result<bool, LookupError> {
        Ok(TableLike::columns(self, database)?.any(|col| col == column))
    }

    /// Iterates over the primary key columns of the table using the provided
    /// schema.
    ///
    /// # Arguments
    ///
    /// * `database` - A reference to the database instance to which the table
    ///   belongs.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold this table.
    ///
    /// # Example
    ///
    /// ```rust
    /// #  fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    /// let db = ParserDB::parse(
    ///     &GenericDialect {},
    ///     "
    /// CREATE TABLE my_table (id INT PRIMARY KEY, name TEXT);
    /// CREATE TABLE my_composite_pk_table (id1 INT, id2 INT, name TEXT, PRIMARY KEY (id1, id2));
    /// CREATE TABLE my_no_pk_table (id INT, name TEXT);
    /// ",
    /// )?;
    /// let table =
    ///     db.table_by_target(TargetName::new("my_table", false), IdentifierCase::AsWritten)?.unwrap();
    /// let pk_columns: Vec<&str> =
    ///     table.primary_key_columns(&db)?.map(|col| col.column_name()).collect();
    /// assert_eq!(pk_columns, vec!["id"]);
    /// let composite_pk_table = db
    ///     .table_by_target(
    ///         TargetName::new("my_composite_pk_table", false),
    ///         IdentifierCase::AsWritten,
    ///     )?
    ///     .unwrap();
    /// let composite_pk_columns: Vec<&str> =
    ///     composite_pk_table.primary_key_columns(&db)?.map(|col| col.column_name()).collect();
    /// assert_eq!(composite_pk_columns, vec!["id1", "id2"]);
    /// let no_pk_table = db
    ///     .table_by_target(TargetName::new("my_no_pk_table", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// let no_pk_columns: Vec<&str> =
    ///     no_pk_table.primary_key_columns(&db)?.map(|col| col.column_name()).collect();
    /// assert_eq!(no_pk_columns, Vec::<&str>::new());
    /// # Ok(())
    /// # }
    /// ```
    fn primary_key_columns<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<impl Iterator<Item = &'db <Self::DB as DatabaseLike>::Column>, LookupError>
    where
        Self: 'db;

    /// Returns the positions of the primary key columns in the table's column
    /// iterator, in the order the key declares them.
    ///
    /// The columns are walked once for the whole key, so the cost is flat from
    /// a key of two columns upward, and a single column key stores nothing of
    /// its own and costs less still.
    ///
    /// # Arguments
    ///
    /// * `database` - A reference to the database instance to which the table
    ///   belongs.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold this table, and [`LookupError::ColumnNotFound`] when a key column
    /// is not among the table's own columns, which a shorter key would hide.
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
    /// CREATE TABLE composite (a INT, b INT, c INT, PRIMARY KEY (c, a));
    /// CREATE TABLE keyless (a INT);
    /// ",
    /// )?;
    /// let composite = db
    ///     .table_by_target(TargetName::new("composite", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// assert_eq!(composite.primary_key_column_ids(&db)?, vec![2, 0]);
    ///
    /// let keyless =
    ///     db.table_by_target(TargetName::new("keyless", false), IdentifierCase::AsWritten)?.unwrap();
    /// assert_eq!(keyless.primary_key_column_ids(&db)?, Vec::<usize>::new());
    /// # Ok(())
    /// # }
    /// ```
    fn primary_key_column_ids(&self, database: &Self::DB) -> Result<Vec<usize>, LookupError> {
        let mut declared = TableLike::primary_key_columns(self, database)?;
        let Some(first_key_column) = declared.next() else {
            return Ok(Vec::new());
        };
        // A single column key leaves this empty, and collecting an exhausted
        // iterator allocates nothing.
        let remaining_key_columns: Vec<&<Self::DB as DatabaseLike>::Column> = declared.collect();
        let key_columns =
            || core::iter::once(first_key_column).chain(remaining_key_columns.iter().copied());

        // No ordinal can be `usize::MAX`, so it stands for a key column the
        // walk below has not reached yet.
        let mut column_ids = alloc::vec![usize::MAX; remaining_key_columns.len() + 1];
        for (position, column) in TableLike::columns(self, database)?.enumerate() {
            for (ordinal, key_column) in column_ids.iter_mut().zip(key_columns()) {
                if *ordinal == usize::MAX
                    && identifiers_match(
                        column.column_name(),
                        column.column_name_is_quoted(),
                        key_column.column_name(),
                        key_column.column_name_is_quoted(),
                    )
                {
                    *ordinal = position;
                }
            }
        }

        if let Some(unresolved) = column_ids.iter().position(|ordinal| *ordinal == usize::MAX) {
            let key_column = if unresolved == 0 {
                first_key_column
            } else {
                remaining_key_columns[unresolved - 1]
            };
            return Err(LookupError::ColumnNotFound {
                table_name: crate::impls::SqlparserDialect::for_error_names(database.dialect())
                    .stored_spelling(self.table_name(), self.table_name_is_quoted()),
                column_name: crate::impls::SqlparserDialect::for_error_names(database.dialect())
                    .stored_spelling(key_column.column_name(), key_column.column_name_is_quoted()),
                site: crate::errors::ColumnLookupSite::Key,
            });
        }
        Ok(column_ids)
    }

    /// Returns the single primary key column of the table, if it exists and is
    /// non-composite.
    ///
    /// Returns `None` if the table has no primary key or if the primary key is
    /// composite.
    ///
    /// # Arguments
    ///
    /// * `database` - A reference to the database instance to which the table
    ///   belongs.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold this table.
    ///
    /// # Example
    ///
    /// ```rust
    /// #  fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    /// let db = ParserDB::parse(
    ///     &GenericDialect {},
    ///     "
    /// CREATE TABLE my_table (id INT PRIMARY KEY, name TEXT);
    /// CREATE TABLE composite_pk (id1 INT, id2 INT, PRIMARY KEY (id1, id2));
    /// ",
    /// )?;
    /// let table =
    ///     db.table_by_target(TargetName::new("my_table", false), IdentifierCase::AsWritten)?.unwrap();
    /// let pk_column = table.primary_key_column(&db)?.unwrap();
    /// assert_eq!(pk_column.column_name(), "id");
    ///
    /// let composite_table = db
    ///     .table_by_target(TargetName::new("composite_pk", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// assert!(composite_table.primary_key_column(&db)?.is_none());
    /// # Ok(())
    /// # }
    /// ```
    fn primary_key_column<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<Option<&'db <Self::DB as DatabaseLike>::Column>, LookupError> {
        let mut pk_columns = self.primary_key_columns(database)?;
        let Some(pk_column) = pk_columns.next() else {
            return Ok(None);
        };
        if pk_columns.next().is_some() {
            // Composite primary key
            return Ok(None);
        }
        Ok(Some(pk_column))
    }

    /// Returns whether the primary key of the table is a surrogate key, one
    /// whose every column the database assigns, so that an insert leaves the
    /// key out and reads it back.
    ///
    /// The database assigns a serial or identity column, which it generates,
    /// and a computed column, which it derives from its row through
    /// [`ColumnLike::generation_expression`]. A table without a primary key
    /// has no surrogate key.
    ///
    /// # Arguments
    ///
    /// * `database` - A reference to the database instance to which the table
    ///   belongs.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold this table.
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
    ///     "CREATE TABLE serial_key (id SERIAL PRIMARY KEY);
    ///      CREATE TABLE identity_key (id INT GENERATED ALWAYS AS IDENTITY PRIMARY KEY);
    ///      CREATE TABLE computed_key (
    ///          price INT NOT NULL,
    ///          doubled INT GENERATED ALWAYS AS (price * 2) STORED PRIMARY KEY
    ///      );
    ///      CREATE TABLE mixed_key (
    ///          price INT NOT NULL,
    ///          doubled INT GENERATED ALWAYS AS (price * 2) STORED,
    ///          PRIMARY KEY (price, doubled)
    ///      );
    ///      CREATE TABLE natural_key (id INT PRIMARY KEY);
    ///      CREATE TABLE keyless (id SERIAL);",
    /// )?;
    /// let surrogate = |name| -> Result<bool, sql_traits::errors::Error> {
    ///     let table =
    ///         db.table_by_target(TargetName::new(name, false), IdentifierCase::AsWritten)?.unwrap();
    ///     Ok(table.has_surrogate_primary_key(&db)?)
    /// };
    /// assert!(surrogate("serial_key")?);
    /// assert!(surrogate("identity_key")?);
    /// assert!(surrogate("computed_key")?);
    /// assert!(!surrogate("mixed_key")?, "the caller sets price");
    /// assert!(!surrogate("natural_key")?);
    /// assert!(!surrogate("keyless")?);
    /// # Ok(())
    /// # }
    /// ```
    fn has_surrogate_primary_key(&self, database: &Self::DB) -> Result<bool, LookupError> {
        Ok(self.primary_key_columns(database)?.all(|column| {
            column.is_generated(database) || column.generation_expression().is_some()
        }) && self.has_primary_key(database)?)
    }

    /// Returns a vector with the normalized data types of the primary key
    ///
    /// # Arguments
    ///
    /// * `database` - A reference to the database instance to which the table
    ///   belongs.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold this table.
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
    /// CREATE TABLE my_table (id SERIAL PRIMARY KEY, name TEXT);
    /// CREATE TABLE my_composite_pk_table (id1 INT, id2 BIGSERIAL, name TEXT, PRIMARY KEY (id1, id2));
    /// ",
    /// )?;
    /// let table =
    ///     db.table_by_target(TargetName::new("my_table", false), IdentifierCase::AsWritten)?.unwrap();
    /// let pk_types = table.primary_key_type(&db)?;
    /// assert_eq!(pk_types, vec!["INT"]);
    /// let composite_pk_table = db
    ///     .table_by_target(
    ///         TargetName::new("my_composite_pk_table", false),
    ///         IdentifierCase::AsWritten,
    ///     )?
    ///     .unwrap();
    /// let composite_pk_types = composite_pk_table.primary_key_type(&db)?;
    /// assert_eq!(composite_pk_types, vec!["INT", "BIGINT"]);
    /// # Ok(())
    /// # }
    /// ```
    fn primary_key_type<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<Vec<Cow<'db, str>>, LookupError> {
        Ok(self
            .primary_key_columns(database)?
            .map(|col| col.data_type(database).normalized_name(database))
            .collect())
    }

    /// Returns whether the provided column is the primary key column of the
    /// table.
    ///
    /// # Arguments
    ///
    /// * `database` - A reference to the database instance to which the table
    ///   belongs.
    /// * `column` - A reference to the column to check.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold this table.
    ///
    /// # Example
    ///
    /// ```rust
    /// #  fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    /// let db = ParserDB::parse(
    ///     &GenericDialect {},
    ///     "
    /// CREATE TABLE my_table (id INT PRIMARY KEY, name TEXT);
    /// ",
    /// )?;
    /// let table =
    ///     db.table_by_target(TargetName::new("my_table", false), IdentifierCase::AsWritten)?.unwrap();
    /// let id_column =
    ///     table.column("id", &db, IdentifierCase::AsWritten)?.expect("Column 'id' should exist");
    /// let name_column =
    ///     table.column("name", &db, IdentifierCase::AsWritten)?.expect("Column 'name' should exist");
    /// assert!(table.is_primary_key_column(&db, id_column)?);
    /// assert!(!table.is_primary_key_column(&db, name_column)?);
    ///
    /// // Every column of a composite key is one of its columns.
    /// let db = ParserDB::parse(
    ///     &GenericDialect {},
    ///     "
    /// CREATE TABLE pair (a INT, b INT, c INT, PRIMARY KEY (a, b));
    /// ",
    /// )?;
    /// let pair =
    ///     db.table_by_target(TargetName::new("pair", false), IdentifierCase::AsWritten)?.unwrap();
    /// for name in ["a", "b"] {
    ///     let column = pair.column(name, &db, IdentifierCase::AsWritten)?.expect("column exists");
    ///     assert!(pair.is_primary_key_column(&db, column)?);
    /// }
    /// let c = pair.column("c", &db, IdentifierCase::AsWritten)?.expect("column exists");
    /// assert!(!pair.is_primary_key_column(&db, c)?);
    /// # Ok(())
    /// # }
    /// ```
    fn is_primary_key_column(
        &self,
        database: &Self::DB,
        column: &<Self::DB as DatabaseLike>::Column,
    ) -> Result<bool, LookupError> {
        // Any of the key's columns, not all of them: asking `all` answered
        // false for every column of a composite key, and true for a table with
        // no key at all, which is what the emptiness guard was covering up.
        Ok(self.primary_key_columns(database)?.any(|col| col == column))
    }

    /// Returns whether the table has a primary key.
    ///
    /// # Arguments
    /// * `database` - A reference to the database instance to which the table
    ///   belongs.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold this table.
    ///
    /// # Example
    /// ```rust
    /// #  fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    /// let db = ParserDB::parse(
    ///     &GenericDialect {},
    ///     "
    /// CREATE TABLE my_table (id INT PRIMARY KEY, name TEXT);
    /// CREATE TABLE my_no_pk_table (id INT, name TEXT);
    /// ",
    /// )?;
    /// let table =
    ///     db.table_by_target(TargetName::new("my_table", false), IdentifierCase::AsWritten)?.unwrap();
    /// assert!(table.has_primary_key(&db)?);
    /// let no_pk_table = db
    ///     .table_by_target(TargetName::new("my_no_pk_table", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// assert!(!no_pk_table.has_primary_key(&db)?);
    /// # Ok(())
    /// # }
    /// ```
    #[inline]
    fn has_primary_key(&self, database: &Self::DB) -> Result<bool, LookupError> {
        Ok(self.primary_key_columns(database)?.next().is_some())
    }

    /// Returns an iterator over the non-primary key columns of the table.
    ///
    /// # Arguments
    ///
    /// * `database` - A reference to the database instance to which the table
    ///   belongs.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold this table.
    ///
    /// # Example
    ///
    /// ```rust
    /// #  fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    /// let db = ParserDB::parse(
    ///     &GenericDialect {},
    ///     "
    /// CREATE TABLE my_table (id INT PRIMARY KEY, name TEXT, age INT);
    /// ",
    /// )?;
    /// let table =
    ///     db.table_by_target(TargetName::new("my_table", false), IdentifierCase::AsWritten)?.unwrap();
    /// let non_pk_columns: Vec<&str> =
    ///     table.non_primary_key_columns(&db)?.map(|col| col.column_name()).collect();
    /// assert_eq!(non_pk_columns, vec!["name", "age"]);
    /// # Ok(())
    /// # }
    /// ```
    fn non_primary_key_columns<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<impl Iterator<Item = &'db <Self::DB as DatabaseLike>::Column>, LookupError>
    where
        Self: 'db,
    {
        let primary_key_column_names: Vec<&<Self::DB as DatabaseLike>::Column> =
            self.primary_key_columns(database)?.collect();

        Ok(self.columns(database)?.filter(move |col| !primary_key_column_names.contains(col)))
    }

    /// Returns whether the table has non-primary key columns.
    ///
    /// # Arguments
    ///
    /// * `database` - A reference to the database instance to which the table
    ///   belongs.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold this table.
    ///
    /// # Example
    ///
    /// ```rust
    /// #  fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    /// let db = ParserDB::parse(
    ///     &GenericDialect {},
    ///     "
    /// CREATE TABLE my_table (id INT PRIMARY KEY, name TEXT);
    /// CREATE TABLE my_pk_only_table (id INT PRIMARY KEY);
    /// ",
    /// )?;
    /// let table =
    ///     db.table_by_target(TargetName::new("my_table", false), IdentifierCase::AsWritten)?.unwrap();
    /// assert!(table.has_non_primary_key_columns(&db)?);
    /// let pk_only_table = db
    ///     .table_by_target(TargetName::new("my_pk_only_table", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// assert!(!pk_only_table.has_non_primary_key_columns(&db)?);
    /// # Ok(())
    /// # }
    /// ```
    #[inline]
    fn has_non_primary_key_columns(&self, database: &Self::DB) -> Result<bool, LookupError> {
        Ok(self.non_primary_key_columns(database)?.next().is_some())
    }

    /// Returns whether the table has a composite primary key.
    ///
    /// # Arguments
    /// * `database` - A reference to the database instance to which the table
    ///   belongs.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold this table.
    ///
    /// # Example
    /// ```rust
    /// #  fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    /// let db = ParserDB::parse(
    ///     &GenericDialect {},
    ///     "
    /// CREATE TABLE my_table (id INT PRIMARY KEY, name TEXT);
    /// CREATE TABLE my_composite_pk_table (id1 INT, id2 INT, name TEXT, PRIMARY KEY (id1, id2));
    /// ",
    /// )?;
    /// let table =
    ///     db.table_by_target(TargetName::new("my_table", false), IdentifierCase::AsWritten)?.unwrap();
    /// assert!(!table.has_composite_primary_key(&db)?);
    /// let composite_pk_table = db
    ///     .table_by_target(
    ///         TargetName::new("my_composite_pk_table", false),
    ///         IdentifierCase::AsWritten,
    ///     )?
    ///     .unwrap();
    /// assert!(composite_pk_table.has_composite_primary_key(&db)?);
    /// # Ok(())
    /// # }
    /// ```
    fn has_composite_primary_key(&self, database: &Self::DB) -> Result<bool, LookupError> {
        Ok(self.primary_key_columns(database)?.nth(1).is_some())
    }

    /// Iterates over the check constraints of the table using the provided
    /// schema.
    ///
    /// # Arguments
    ///
    /// * `database` - A reference to the database instance to which the table
    ///   belongs.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold this table.
    ///
    /// # Example
    ///
    /// ```rust
    /// #  fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    /// let db = ParserDB::parse(
    ///     &GenericDialect {},
    ///     "
    /// CREATE TABLE my_table (id INT CHECK (id > 0), name TEXT, CHECK (length(name) > 0));
    /// ",
    /// )?;
    /// let table =
    ///     db.table_by_target(TargetName::new("my_table", false), IdentifierCase::AsWritten)?.unwrap();
    /// let check_constraints: Vec<_> =
    ///     table.check_constraints(&db)?.map(|cc| cc.expression(&db).to_string()).collect();
    /// assert_eq!(check_constraints, vec!["id > 0", "length(name) > 0"]);
    /// # Ok(())
    /// # }
    /// ```
    fn check_constraints<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<impl Iterator<Item = &'db <Self::DB as DatabaseLike>::CheckConstraint>, LookupError>
    where
        Self: 'db;

    /// Iterates over the non-tautological check constraints of the table using
    /// the provided schema.
    ///
    /// # Arguments
    ///
    /// * `database` - A reference to the database instance to which the table
    ///   belongs.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold this table.
    ///
    /// # Example
    ///
    /// ```rust
    /// #  fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    /// let db = ParserDB::parse(
    ///     &GenericDialect {},
    ///     "
    /// CREATE TABLE my_table (id INT CHECK (TRUE), name TEXT, CHECK (length(name) > 0));
    /// ",
    /// )?;
    /// let table =
    ///     db.table_by_target(TargetName::new("my_table", false), IdentifierCase::AsWritten)?.unwrap();
    /// let non_tautological_ccs: Vec<_> = table
    ///     .non_tautological_check_constraints(&db)?
    ///     .map(|cc| cc.expression(&db).to_string())
    ///     .collect();
    /// assert_eq!(non_tautological_ccs, vec!["length(name) > 0"]);
    /// # Ok(())
    /// # }
    /// ```
    fn non_tautological_check_constraints<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<impl Iterator<Item = &'db <Self::DB as DatabaseLike>::CheckConstraint>, LookupError>
    where
        Self: 'db,
    {
        Ok(non_tautological(self.check_constraints(database)?, database)?.into_iter())
    }

    /// Returns whether the table has any check constraints.
    ///
    /// # Arguments
    ///
    /// * `database` - A reference to the database instance to which the table
    ///   belongs.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold this table.
    ///
    /// # Example
    ///
    /// ```rust
    /// #  fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    /// let db = ParserDB::parse(
    ///     &GenericDialect {},
    ///     "
    /// CREATE TABLE my_table_with_cc (id INT CHECK (id > 0), name TEXT);
    /// CREATE TABLE my_table_without_cc (id INT, name TEXT);
    /// ",
    /// )?;
    /// let table_with_cc = db
    ///     .table_by_target(TargetName::new("my_table_with_cc", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// assert!(table_with_cc.has_check_constraints(&db)?);
    /// let table_without_cc = db
    ///     .table_by_target(TargetName::new("my_table_without_cc", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// assert!(!table_without_cc.has_check_constraints(&db)?);
    /// # Ok(())
    /// # }
    /// ```
    #[inline]
    fn has_check_constraints(&self, database: &Self::DB) -> Result<bool, LookupError> {
        Ok(self.check_constraints(database)?.next().is_some())
    }

    /// Returns whether the table has any non-tautological check constraints.
    ///
    /// # Arguments
    ///
    /// * `database` - A reference to the database instance to which the table
    ///   belongs.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold this table.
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
    /// CREATE TABLE my_table_with_non_tautological_cc (id INT CHECK (id > 0), name TEXT);
    /// CREATE TABLE my_table_with_only_tautological_cc (id INT CHECK (TRUE), name TEXT);
    /// ",
    /// )?;
    /// let table_with_non_tautological_cc = db
    ///     .table_by_target(
    ///         TargetName::new("my_table_with_non_tautological_cc", false),
    ///         IdentifierCase::AsWritten,
    ///     )?
    ///     .unwrap();
    /// assert!(table_with_non_tautological_cc.has_non_tautological_check_constraints(&db)?);
    /// let table_with_only_tautological_cc = db
    ///     .table_by_target(
    ///         TargetName::new("my_table_with_only_tautological_cc", false),
    ///         IdentifierCase::AsWritten,
    ///     )?
    ///     .unwrap();
    /// assert!(!table_with_only_tautological_cc.has_non_tautological_check_constraints(&db)?);
    /// # Ok(())
    /// # }
    /// ```
    #[inline]
    fn has_non_tautological_check_constraints(
        &self,
        database: &Self::DB,
    ) -> Result<bool, LookupError> {
        Ok(self.non_tautological_check_constraints(database)?.next().is_some())
    }

    /// Returns whether the table or any of its ancestral extended tables have
    /// non-tautological check constraints.
    ///
    /// # Arguments
    ///
    /// * `database` - A reference to the database instance to which the table
    ///   belongs.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold this table, and [`LookupError::TableNotFound`] or
    /// [`LookupError::ColumnNotFound`] when a foreign key reached from it names
    /// a table or a column `database` does not hold.
    ///
    /// # Example
    ///
    /// ```rust
    /// #  fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    /// let db = ParserDB::parse(
    ///     &GenericDialect {},
    ///     "
    /// CREATE TABLE parent_table (id INT PRIMARY KEY, age INT CHECK (age > 0));
    /// CREATE TABLE child_table (id INT PRIMARY KEY REFERENCES parent_table(id), salary INT);
    /// CREATE TABLE another_table (id INT PRIMARY KEY, value INT CHECK (TRUE));
    /// ",
    /// )?;
    /// let parent_table = db
    ///     .table_by_target(TargetName::new("parent_table", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// assert!(parent_table.has_non_tautological_check_constraints_in_hierarchy(&db)?);
    /// let child_table = db
    ///     .table_by_target(TargetName::new("child_table", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// assert!(child_table.has_non_tautological_check_constraints_in_hierarchy(&db)?);
    /// let another_table = db
    ///     .table_by_target(TargetName::new("another_table", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// assert!(!another_table.has_non_tautological_check_constraints_in_hierarchy(&db)?);
    /// # Ok(())
    /// # }
    /// ```
    #[inline]
    fn has_non_tautological_check_constraints_in_hierarchy(
        &self,
        database: &Self::DB,
    ) -> Result<bool, LookupError> {
        if self.has_non_tautological_check_constraints(database)? {
            return Ok(true);
        }
        for table in self.ancestral_extended_tables(database)? {
            if table.has_non_tautological_check_constraints(database)? {
                return Ok(true);
            }
        }

        Ok(false)
    }

    /// Iterates over the indices associated with the table.
    ///
    /// # Arguments
    ///
    /// * `database` - A reference to the database instance to which the table
    ///   belongs.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold this table.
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
    /// CREATE TABLE my_table (id INT, name TEXT);
    /// CREATE INDEX my_index ON my_table (name);
    /// ",
    /// )?;
    /// let table =
    ///     db.table_by_target(TargetName::new("my_table", false), IdentifierCase::AsWritten)?.unwrap();
    /// let indices: Vec<_> = table.indices(&db)?.collect();
    /// assert_eq!(indices.len(), 1);
    /// # Ok(())
    /// # }
    /// ```
    fn indices<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<impl Iterator<Item = &'db <Self::DB as DatabaseLike>::Index>, LookupError>
    where
        Self: 'db;

    /// Iterates over the unique indices of the table using the provided schema.
    ///
    /// # Arguments
    ///
    /// * `database` - A reference to the database instance to which the table
    ///   belongs.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold this table.
    ///
    /// # Example
    ///
    /// ```rust
    /// #  fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    /// let db = ParserDB::parse(
    ///     &GenericDialect {},
    ///     "
    /// CREATE TABLE my_table (id INT UNIQUE, name TEXT, UNIQUE (name));
    /// ",
    /// )?;
    /// let table =
    ///     db.table_by_target(TargetName::new("my_table", false), IdentifierCase::AsWritten)?.unwrap();
    /// let unique_indices: Vec<_> = table
    ///     .unique_indices(&db)?
    ///     .map(|ui| ui.columns(&db).map(|iter| iter.map(|col| col.column_name()).collect::<Vec<_>>()))
    ///     .collect::<Result<Vec<_>, _>>()?;
    /// assert_eq!(unique_indices, vec![vec!["id"], vec!["name"]]);
    /// # Ok(())
    /// # }
    /// ```
    fn unique_indices<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<impl Iterator<Item = &'db <Self::DB as DatabaseLike>::UniqueIndex>, LookupError>
    where
        Self: 'db;

    /// Iterates over the indexes the table's exclusion constraints build, one
    /// per `EXCLUDE` constraint, as `pg_index` lists them with
    /// `indisexclusion` set.
    ///
    /// Such an index never makes its keys unique, so [`Self::unique_indices`]
    /// leaves it out, and [`Self::indices`] lists only the indexes
    /// `CREATE INDEX` builds.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold this table.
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
    ///     "CREATE TABLE reserved (period INT4RANGE, EXCLUDE USING gist (period WITH &&));",
    /// )?;
    /// let table =
    ///     db.table_by_target(TargetName::new("reserved", false), IdentifierCase::AsWritten)?.unwrap();
    /// let index = table.exclusion_indices(&db)?.next().unwrap();
    /// assert_eq!(index.backing_index_name(&db)?.as_deref(), Some("reserved_period_excl"));
    /// assert!(!index.is_unique());
    /// # Ok(())
    /// # }
    /// ```
    fn exclusion_indices<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<impl Iterator<Item = &'db <Self::DB as DatabaseLike>::ExclusionIndex>, LookupError>
    where
        Self: 'db;

    /// Returns whether the table has an exclusion constraint.
    ///
    /// ```
    /// # fn main() -> Result<(), sql_traits::errors::Error> {
    /// use sql_traits::prelude::*;
    /// use sqlparser::dialect::PostgreSqlDialect;
    /// let database = ParserDB::parse(
    ///     &PostgreSqlDialect {},
    ///     "CREATE TABLE reserved (period INT4RANGE, EXCLUDE USING gist (period WITH &&));
    ///      CREATE TABLE unrestricted (period INT4RANGE);",
    /// )?;
    /// for table in database.tables() {
    ///     assert_eq!(table.has_exclusion_constraints(&database)?, table.table_name() == "reserved");
    /// }
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # Errors
    ///
    /// Returns a lookup error when the database does not hold the table.
    #[inline]
    fn has_exclusion_constraints(&self, database: &Self::DB) -> Result<bool, LookupError> {
        Ok(self.exclusion_indices(database)?.next().is_some())
    }

    /// Iterates over the foreign keys of the table using the provided schema.
    ///
    /// # Arguments
    /// * `database` - A reference to the database instance to which the table
    ///   belongs.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold this table.
    ///
    /// # Example
    /// ```
    /// #  fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    /// let db = ParserDB::parse(
    ///     &GenericDialect {},
    ///     "
    /// CREATE TABLE referenced_table (id INT PRIMARY KEY, name TEXT);
    /// CREATE TABLE host_table (id INT, name TEXT, FOREIGN KEY (id) REFERENCES referenced_table(id));
    /// ",
    /// )?;
    /// let host_table = db
    ///     .table_by_target(TargetName::new("host_table", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// let foreign_keys = host_table.foreign_keys(&db)?.collect::<Vec<_>>();
    /// assert_eq!(foreign_keys.len(), 1);
    /// # Ok(())
    /// # }
    /// ```
    fn foreign_keys<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<impl Iterator<Item = &'db <Self::DB as DatabaseLike>::ForeignKey>, LookupError>
    where
        Self: 'db;

    /// Returns whether the table has any foreign keys.
    ///
    /// # Arguments
    ///
    /// * `database` - A reference to the database instance to which the table
    ///   belongs.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold this table.
    ///
    /// # Example
    ///
    /// ```rust
    /// #  fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    /// let db = ParserDB::parse(&GenericDialect {},
    ///     "
    /// CREATE TABLE referenced_table (id INT PRIMARY KEY, name TEXT);
    /// CREATE TABLE host_table_with_fk (id INT, name TEXT, FOREIGN KEY (id) REFERENCES referenced_table(id));
    /// CREATE TABLE host_table_without_fk (id INT, name TEXT);
    /// ",
    /// )?;
    /// let referenced_table = db
    ///     .table_by_target(TargetName::new("referenced_table", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// assert!(!referenced_table.has_foreign_keys(&db)?);
    /// let host_table_with_fk = db
    ///     .table_by_target(TargetName::new("host_table_with_fk", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// assert!(host_table_with_fk.has_foreign_keys(&db)?);
    /// let host_table_without_fk = db
    ///     .table_by_target(
    ///         TargetName::new("host_table_without_fk", false),
    ///         IdentifierCase::AsWritten,
    ///     )?
    ///     .unwrap();
    /// assert!(!host_table_without_fk.has_foreign_keys(&db)?);
    /// # Ok(())
    /// # }
    /// ```
    #[inline]
    fn has_foreign_keys(&self, database: &Self::DB) -> Result<bool, LookupError> {
        Ok(self.foreign_keys(database)?.next().is_some())
    }

    /// Returns whether the table has non-self-referential foreign keys.
    ///
    /// # Arguments
    ///
    /// * `database` - A reference to the database instance to which the table
    ///   belongs.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold this table, and [`LookupError::TableNotFound`] or
    /// [`LookupError::ColumnNotFound`] when a foreign key reached from it names
    /// a table or a column `database` does not hold.
    ///
    /// # Example
    ///
    /// ```rust
    /// #  fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    /// let db = ParserDB::parse(
    ///     &GenericDialect {},
    ///     "
    /// CREATE TABLE parent_table (id INT PRIMARY KEY);
    /// CREATE TABLE child_table (id INT PRIMARY KEY, parent_id INT REFERENCES parent_table(id));
    /// CREATE TABLE self_ref_table (id INT PRIMARY KEY, parent_id INT REFERENCES self_ref_table(id));
    /// ",
    /// )?;
    /// let child_table = db
    ///     .table_by_target(TargetName::new("child_table", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// assert!(child_table.has_non_self_referential_foreign_keys(&db)?);
    /// let self_ref_table = db
    ///     .table_by_target(TargetName::new("self_ref_table", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// assert!(!self_ref_table.has_non_self_referential_foreign_keys(&db)?);
    /// # Ok(())
    /// # }
    /// ```
    #[inline]
    fn has_non_self_referential_foreign_keys(
        &self,
        database: &Self::DB,
    ) -> Result<bool, LookupError> {
        for foreign_key in self.foreign_keys(database)? {
            if !foreign_key.is_self_referential(database)? {
                return Ok(true);
            }
        }

        Ok(false)
    }

    /// Iterates over the foreign keys in the current table which refer to
    /// ancestors of the provided table.
    ///
    /// # Arguments
    ///
    /// * `database` - A reference to the database instance to which the table
    ///   belongs.
    /// * `table` - A reference to the table whose ancestors are to be
    ///   considered.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold this table, and [`LookupError::TableNotFound`] or
    /// [`LookupError::ColumnNotFound`] when a foreign key reached from it names
    /// a table or a column `database` does not hold. The same applies to
    /// `table`.
    ///
    /// # Example
    ///
    /// ```rust
    /// #  fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    /// let db = ParserDB::parse(
    ///     &GenericDialect {},
    ///     "
    /// CREATE TABLE grandparent_table (id INT PRIMARY KEY);
    /// CREATE TABLE parent_table (id INT PRIMARY KEY REFERENCES grandparent_table(id));
    /// CREATE TABLE child_table (id INT PRIMARY KEY REFERENCES parent_table(id));
    /// CREATE TABLE other_table (id INT PRIMARY KEY);
    /// CREATE TABLE host_table (
    ///     id INT PRIMARY KEY,
    ///     parent_id INT REFERENCES parent_table(id),
    ///     grandparent_id INT REFERENCES grandparent_table(id),
    ///     other_id INT REFERENCES other_table(id)
    /// );
    /// ",
    /// )?;
    ///
    /// let host_table = db
    ///     .table_by_target(TargetName::new("host_table", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// let child_table = db
    ///     .table_by_target(TargetName::new("child_table", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// let fks_to_ancestors = host_table.foreign_keys_to_ancestors_of(&db, child_table)?;
    /// assert_eq!(fks_to_ancestors.count(), 2);
    /// # Ok(())
    /// # }
    /// ```
    fn foreign_keys_to_ancestors_of<'db>(
        &'db self,
        database: &'db Self::DB,
        table: &'db Self,
    ) -> Result<impl Iterator<Item = &'db <Self::DB as DatabaseLike>::ForeignKey>, LookupError>
    where
        Self: 'db,
    {
        let ancestors = table.ancestral_extended_tables(database)?;
        let mut foreign_keys = Vec::new();
        for foreign_key in self.foreign_keys(database)? {
            let referenced_table = foreign_key.referenced_table(database)?;
            if ancestors.iter().any(|ancestor| (*ancestor).borrow() == referenced_table)
                && foreign_key.is_referenced_primary_key(database)?
            {
                foreign_keys.push(foreign_key);
            }
        }

        Ok(foreign_keys.into_iter())
    }

    /// Returns a vector with the (deduplicated) tables which are referenced by
    /// the current table via foreign keys.
    ///
    /// # Arguments
    ///
    /// * `database` - A reference to the database instance to which the table
    ///   belongs.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold this table, and [`LookupError::TableNotFound`] or
    /// [`LookupError::ColumnNotFound`] when a foreign key reached from it names
    /// a table or a column `database` does not hold.
    ///
    /// # Example
    ///
    /// ```rust
    /// #  fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    /// let db = ParserDB::parse(
    ///     &GenericDialect {},
    ///     "
    /// CREATE TABLE referenced_table1 (id INT PRIMARY KEY, name TEXT);
    /// CREATE TABLE referenced_table2 (id INT PRIMARY KEY, name TEXT);
    /// CREATE TABLE host_table (id INT, name TEXT,
    ///     FOREIGN KEY (id) REFERENCES referenced_table1(id),
    ///     FOREIGN KEY (id) REFERENCES referenced_table2(id));
    /// ",
    /// )?;
    /// let host_table = db
    ///     .table_by_target(TargetName::new("host_table", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// let referenced_tables = host_table.referenced_tables(&db)?;
    /// assert_eq!(referenced_tables.len(), 2);
    /// # Ok(())
    /// # }
    /// ```
    fn referenced_tables<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<Vec<&'db <Self::DB as DatabaseLike>::Table>, LookupError>
    where
        Self: 'db,
    {
        let mut referenced_tables = Vec::new();

        for foreign_key in self.foreign_keys(database)? {
            referenced_tables.push(foreign_key.referenced_table(database)?);
        }

        referenced_tables.sort_unstable();
        referenced_tables.dedup();

        Ok(referenced_tables)
    }

    /// Returns a vector with the (deduplicated) tables which are referenced by
    /// the current table via foreign keys, and which are not the table itself.
    ///
    /// # Arguments
    ///
    /// * `database` - A reference to the database instance to which the table
    ///   belongs.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold this table, and [`LookupError::TableNotFound`] or
    /// [`LookupError::ColumnNotFound`] when a foreign key reached from it names
    /// a table or a column `database` does not hold.
    ///
    /// # Example
    ///
    /// ```rust
    /// #  fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    /// let db = ParserDB::parse(
    ///     &GenericDialect {},
    ///     "
    /// CREATE TABLE referenced_table (id INT PRIMARY KEY, name TEXT);
    /// CREATE TABLE host_table (
    ///     id INT PRIMARY KEY,
    ///     parent_id INT REFERENCES host_table(id),
    ///     other_id INT REFERENCES referenced_table(id)
    /// );
    /// ",
    /// )?;
    /// let host_table = db
    ///     .table_by_target(TargetName::new("host_table", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// let non_self_refs = host_table.non_self_referenced_tables(&db)?;
    /// assert_eq!(non_self_refs.len(), 1);
    /// assert_eq!(non_self_refs[0].table_name(), "referenced_table");
    /// # Ok(())
    /// # }
    /// ```
    fn non_self_referenced_tables<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<Vec<&'db <Self::DB as DatabaseLike>::Table>, LookupError>
    where
        Self: 'db,
    {
        let mut referenced_tables = self.referenced_tables(database)?;
        referenced_tables.retain(|&table| table != self.borrow());
        Ok(referenced_tables)
    }

    /// Returns the foreign keys which are used to define extensions.
    ///
    /// # Arguments
    ///
    /// * `database` - A reference to the database instance to which the table
    ///   belongs.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold this table, and [`LookupError::TableNotFound`] or
    /// [`LookupError::ColumnNotFound`] when a foreign key reached from it names
    /// a table or a column `database` does not hold.
    ///
    /// # Example
    ///
    /// ```rust
    /// #  fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    /// let db = ParserDB::parse(
    ///     &GenericDialect {},
    ///     "
    /// CREATE TABLE referenced_table (id INT PRIMARY KEY, name TEXT);
    /// CREATE TABLE host_table (id INT PRIMARY KEY REFERENCES referenced_table(id), name TEXT);
    /// ",
    /// )?;
    /// let host_table = db
    ///     .table_by_target(TargetName::new("host_table", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// let extension_fks = host_table.extension_foreign_keys(&db)?.collect::<Vec<_>>();
    /// assert_eq!(extension_fks.len(), 1);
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

    /// Returns the tables which are extended by the current table via foreign
    /// keys.
    ///
    /// # Arguments
    ///
    /// * `database` - A reference to the database instance to which the table
    ///   belongs.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold this table, and [`LookupError::TableNotFound`] or
    /// [`LookupError::ColumnNotFound`] when a foreign key reached from it names
    /// a table or a column `database` does not hold.
    ///
    /// # Example
    ///
    /// ```rust
    /// #  fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    /// let db = ParserDB::parse(
    ///     &GenericDialect {},
    ///     "
    /// CREATE TABLE extended_table (id INT PRIMARY KEY);
    /// CREATE TABLE referenced_table (id INT PRIMARY KEY);
    /// CREATE TABLE host_table (
    ///     id INT PRIMARY KEY,
    ///     other_id INT,
    ///     FOREIGN KEY (other_id) REFERENCES referenced_table(id),
    ///     FOREIGN KEY (id) REFERENCES extended_table(id)
    /// );
    /// ",
    /// )?;
    /// let host_table = db
    ///     .table_by_target(TargetName::new("host_table", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// let extended_tables = host_table.extended_tables(&db)?;
    /// assert_eq!(extended_tables.count(), 1);
    /// # Ok(())
    /// # }
    /// ```
    fn extended_tables<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<impl Iterator<Item = &'db <Self::DB as DatabaseLike>::Table>, LookupError>
    where
        Self: 'db,
    {
        let mut extended_tables = Vec::new();
        for foreign_key in self.extension_foreign_keys(database)? {
            extended_tables.push(foreign_key.referenced_table(database)?);
        }

        Ok(extended_tables.into_iter())
    }

    /// Returns the root table of the extension hierarchy for the current
    /// table, if any. If the table is not extending any other table, returns
    /// `None`.
    ///
    /// The root is the first table reached that extends no other, following
    /// each table's extension keys in order. When every table reached extends
    /// another, as when two tables extend only each other, there is no root.
    ///
    /// # Arguments
    ///
    /// * `database` - A reference to the database instance to which the table
    ///   belongs.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold this table, and [`LookupError::TableNotFound`] or
    /// [`LookupError::ColumnNotFound`] when a foreign key reached from it names
    /// a table or a column `database` does not hold.
    ///
    /// # Example
    ///
    /// ```rust
    /// #  fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    /// let db = ParserDB::parse(
    ///     &GenericDialect {},
    ///     "
    /// CREATE TABLE grandparent_table (id INT PRIMARY KEY);
    /// CREATE TABLE parent_table (id INT PRIMARY KEY REFERENCES grandparent_table(id));
    /// CREATE TABLE child_table (id INT PRIMARY KEY REFERENCES parent_table(id));
    /// ",
    /// )?;
    /// let child_table = db
    ///     .table_by_target(TargetName::new("child_table", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// let root_table = child_table.extension_root_table(&db)?.unwrap();
    /// let grandparent_table = db
    ///     .table_by_target(TargetName::new("grandparent_table", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// assert_eq!(root_table, grandparent_table);
    /// let parent_table = db
    ///     .table_by_target(TargetName::new("parent_table", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// let parent_root_table = parent_table.extension_root_table(&db)?.unwrap();
    /// assert_eq!(parent_root_table, grandparent_table);
    /// let grandparent_root_table = grandparent_table.extension_root_table(&db)?;
    /// assert!(grandparent_root_table.is_none());
    /// # Ok(())
    /// # }
    /// ```
    fn extension_root_table<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<Option<&'db <Self::DB as DatabaseLike>::Table>, LookupError>
    where
        Self: 'db,
    {
        let mut walk = ExtensionWalk::new(database, self.borrow());
        while let Some(table) = walk.next_table() {
            if !walk.follow(table)? {
                return Ok((table != self.borrow()).then_some(table));
            }
        }

        Ok(None)
    }

    /// Returns the tables which extend the current table.
    ///
    /// # Arguments
    ///
    /// * `database` - A reference to the database instance to which the table
    ///   belongs.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold this table, and [`LookupError::TableNotFound`] or
    /// [`LookupError::ColumnNotFound`] when a foreign key reached from it names
    /// a table or a column `database` does not hold.
    ///
    /// # Example
    ///
    /// ```rust
    /// #  fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    /// let db = ParserDB::parse(
    ///     &GenericDialect {},
    ///     "
    /// CREATE TABLE parent_table (id INT PRIMARY KEY);
    /// CREATE TABLE child_table (id INT PRIMARY KEY REFERENCES parent_table(id));
    /// ",
    /// )?;
    /// let parent_table = db
    ///     .table_by_target(TargetName::new("parent_table", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// let extending_tables = parent_table.extending_tables(&db)?;
    /// assert_eq!(extending_tables.count(), 1);
    /// # Ok(())
    /// # }
    /// ```
    fn extending_tables<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<impl Iterator<Item = &'db <Self::DB as DatabaseLike>::Table>, LookupError>
    where
        Self: 'db,
    {
        self.require_in_database(database)?;

        let mut extending_tables = Vec::new();
        for table in database.tables() {
            if table.is_descendant_of(database, self.borrow())? {
                extending_tables.push(table);
            }
        }

        Ok(extending_tables.into_iter())
    }

    /// Returns whether the current table is extended by any other table.
    ///
    /// # Arguments
    ///
    /// * `database` - A reference to the database instance to which the table
    ///   belongs.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold this table, and [`LookupError::TableNotFound`] or
    /// [`LookupError::ColumnNotFound`] when a foreign key reached from it names
    /// a table or a column `database` does not hold.
    ///
    /// # Example
    ///
    /// ```rust
    /// #  fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    /// let db = ParserDB::parse(
    ///     &GenericDialect {},
    ///     "
    /// CREATE TABLE parent_table (id INT PRIMARY KEY);
    /// CREATE TABLE child_table (id INT PRIMARY KEY REFERENCES parent_table(id));
    /// ",
    /// )?;
    /// let parent_table = db
    ///     .table_by_target(TargetName::new("parent_table", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// assert!(parent_table.is_extended(&db)?);
    /// let child_table = db
    ///     .table_by_target(TargetName::new("child_table", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// assert!(!child_table.is_extended(&db)?);
    /// # Ok(())
    /// # }
    /// ```
    #[inline]
    fn is_extended(&self, database: &Self::DB) -> Result<bool, LookupError> {
        Ok(self.extending_tables(database)?.next().is_some())
    }

    /// Returns the first extension foreign key found in the current table which
    /// references to the provided table or any of its descendants, `None` when
    /// the provided table is the current one.
    ///
    /// # Arguments
    ///
    /// * `database` - A reference to the database instance to which the table
    ///   belongs.
    /// * `table` - A reference to the table to check for extensions.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold this table, and [`LookupError::TableNotFound`] or
    /// [`LookupError::ColumnNotFound`] when a foreign key reached from it names
    /// a table or a column `database` does not hold.
    ///
    /// # Example
    ///
    /// ```rust
    /// #  fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    /// let db = ParserDB::parse(
    ///     &GenericDialect {},
    ///     "
    /// CREATE TABLE grandparent_table (id INT PRIMARY KEY);
    /// CREATE TABLE father_table (id INT PRIMARY KEY REFERENCES grandparent_table(id));
    /// CREATE TABLE mother_table (id INT PRIMARY KEY REFERENCES grandparent_table(id));
    /// CREATE TABLE child_table (
    ///     id INT PRIMARY KEY,
    ///     FOREIGN KEY (id) REFERENCES father_table(id),
    ///     FOREIGN KEY (id) REFERENCES mother_table(id)
    /// );
    /// ",
    /// )?;
    /// let child_table = db
    ///     .table_by_target(TargetName::new("child_table", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// let father_table = db
    ///     .table_by_target(TargetName::new("father_table", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// let mother_table = db
    ///     .table_by_target(TargetName::new("mother_table", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// let grandparent_table = db
    ///     .table_by_target(TargetName::new("grandparent_table", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// let extension_fks = child_table.extension_foreign_keys(&db)?.collect::<Vec<_>>();
    /// let [father_extension_fk, mother_extension_fk] = extension_fks.as_slice() else {
    ///     panic!("Expected two extension foreign keys");
    /// };
    /// let extension_fk_to_father = child_table.extension_foreign_key_to(&db, father_table)?;
    /// assert_eq!(extension_fk_to_father, Some(*father_extension_fk));
    /// let extension_fk_to_mother = child_table.extension_foreign_key_to(&db, mother_table)?;
    /// assert_eq!(extension_fk_to_mother, Some(*mother_extension_fk));
    /// let extension_fk_to_grandparent =
    ///     child_table.extension_foreign_key_to(&db, grandparent_table)?;
    /// assert_eq!(extension_fk_to_grandparent, Some(*father_extension_fk));
    /// assert!(child_table.extension_foreign_key_to(&db, child_table)?.is_none());
    /// # Ok(())
    /// # }
    /// ```
    fn extension_foreign_key_to<'db>(
        &'db self,
        database: &'db Self::DB,
        table: &'db <Self::DB as DatabaseLike>::Table,
    ) -> Result<Option<&'db <Self::DB as DatabaseLike>::ForeignKey>, LookupError>
    where
        Self: 'db,
    {
        let foreign_keys = self.extension_foreign_keys(database)?;
        if self.borrow() == table {
            return Ok(None);
        }
        for foreign_key in foreign_keys {
            let referenced_table: &<Self::DB as DatabaseLike>::Table =
                foreign_key.referenced_table(database)?;
            if referenced_table == table || referenced_table.is_descendant_of(database, table)? {
                return Ok(Some(foreign_key));
            }
        }

        Ok(None)
    }

    /// Returns the first extended table found in the current table which
    /// matches the provided table or is its descendants.
    ///
    /// # Arguments
    ///
    /// * `database` - A reference to the database instance to which the table
    ///   belongs.
    /// * `table` - A reference to the table to check for extensions.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold this table, and [`LookupError::TableNotFound`] or
    /// [`LookupError::ColumnNotFound`] when a foreign key reached from it names
    /// a table or a column `database` does not hold.
    ///
    /// # Example
    ///
    /// ```rust
    /// #  fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    /// let db = ParserDB::parse(
    ///     &GenericDialect {},
    ///     "
    /// CREATE TABLE grandparent_table (id INT PRIMARY KEY);
    /// CREATE TABLE father_table (id INT PRIMARY KEY REFERENCES grandparent_table(id));
    /// CREATE TABLE mother_table (id INT PRIMARY KEY REFERENCES grandparent_table(id));
    /// CREATE TABLE child_table (
    ///     id INT PRIMARY KEY,
    ///     FOREIGN KEY (id) REFERENCES father_table(id),
    ///     FOREIGN KEY (id) REFERENCES mother_table(id)
    /// );
    /// ",
    /// )?;
    /// let child_table = db
    ///     .table_by_target(TargetName::new("child_table", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// let father_table = db
    ///     .table_by_target(TargetName::new("father_table", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// let mother_table = db
    ///     .table_by_target(TargetName::new("mother_table", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// let grandparent_table = db
    ///     .table_by_target(TargetName::new("grandparent_table", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// let extended_table_to_father = child_table.extended_table_to(&db, father_table)?;
    /// assert_eq!(extended_table_to_father, Some(father_table));
    /// let extended_table_to_mother = child_table.extended_table_to(&db, mother_table)?;
    /// assert_eq!(extended_table_to_mother, Some(mother_table));
    /// let extended_table_to_grandparent = child_table.extended_table_to(&db, grandparent_table)?;
    /// assert_eq!(extended_table_to_grandparent, Some(father_table));
    /// assert!(child_table.extended_table_to(&db, child_table)?.is_none());
    /// # Ok(())
    /// # }
    /// ```
    fn extended_table_to<'db>(
        &'db self,
        database: &'db Self::DB,
        table: &'db <Self::DB as DatabaseLike>::Table,
    ) -> Result<Option<&'db <Self::DB as DatabaseLike>::Table>, LookupError>
    where
        Self: 'db,
    {
        match self.extension_foreign_key_to(database, table)? {
            Some(foreign_key) => Ok(Some(foreign_key.referenced_table(database)?)),
            None => Ok(None),
        }
    }

    /// Returns the unique tables which are extended by either the current
    /// table or any of the tables it extends via foreign keys, leaving out the
    /// current table when it is reached again.
    ///
    /// # Arguments
    ///
    /// * `database` - A reference to the database instance to which the table
    ///   belongs.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold this table, and [`LookupError::TableNotFound`] or
    /// [`LookupError::ColumnNotFound`] when a foreign key reached from it names
    /// a table or a column `database` does not hold.
    ///
    /// # Example
    ///
    /// ```rust
    /// #  fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    /// let db = ParserDB::parse(
    ///     &GenericDialect {},
    ///     "
    /// CREATE TABLE grandparent_table (id INT PRIMARY KEY, name TEXT);
    /// CREATE TABLE parent_table (id INT PRIMARY KEY, name TEXT,
    ///     FOREIGN KEY (id) REFERENCES grandparent_table(id));
    /// CREATE TABLE child_table (id INT PRIMARY KEY, name TEXT,
    ///     FOREIGN KEY (id) REFERENCES parent_table(id));
    /// ",
    /// )?;
    /// let child_table = db
    ///     .table_by_target(TargetName::new("child_table", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// let ancestral_tables = child_table.ancestral_extended_tables(&db)?;
    /// assert_eq!(ancestral_tables.len(), 2);
    /// # Ok(())
    /// # }
    /// ```
    fn ancestral_extended_tables<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<Vec<&'db <Self::DB as DatabaseLike>::Table>, LookupError>
    where
        Self: 'db,
    {
        Ok(database.ancestral_extended_tables(self.borrow())?.collect())
    }

    /// Returns the unique tables which are extended by either the current
    /// table or any of the tables it extends via foreign keys, sorted by
    /// topological order.
    ///
    /// # Arguments
    ///
    /// * `database` - A reference to the database instance to which the table
    ///   belongs.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold this table, and [`LookupError::TableNotFound`] or
    /// [`LookupError::ColumnNotFound`] when a foreign key reached from it names
    /// a table or a column `database` does not hold.
    ///
    /// # Example
    ///
    /// ```rust
    /// #  fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    /// let db = ParserDB::parse(
    ///     &GenericDialect {},
    ///     "
    /// CREATE TABLE grandparent_table (id INT PRIMARY KEY, name TEXT);
    /// CREATE TABLE parent_table (id INT PRIMARY KEY, name TEXT,
    ///     FOREIGN KEY (id) REFERENCES grandparent_table(id));
    /// CREATE TABLE child_table (id INT PRIMARY KEY, name TEXT,
    ///     FOREIGN KEY (id) REFERENCES parent_table(id));
    /// ",
    /// )?;
    /// let grandparent_table = db
    ///     .table_by_target(TargetName::new("grandparent_table", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// let parent_table = db
    ///     .table_by_target(TargetName::new("parent_table", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// let child_table = db
    ///     .table_by_target(TargetName::new("child_table", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// let ancestral_tables = child_table.ancestral_extended_tables_topological(&db)?;
    /// assert_eq!(ancestral_tables, vec![grandparent_table, parent_table]);
    /// # Ok(())
    /// # }
    /// ```
    fn ancestral_extended_tables_topological<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<Vec<&'db <Self::DB as DatabaseLike>::Table>, Error>
    where
        Self: 'db,
    {
        let ancestral_extended_tables = self.ancestral_extended_tables(database)?;

        if ancestral_extended_tables.len() <= 1 {
            return Ok(ancestral_extended_tables);
        }

        let sorted_dag = database.table_dag()?;

        let mut ordered = Vec::with_capacity(ancestral_extended_tables.len());
        for table in ancestral_extended_tables {
            let position = sorted_dag
                .iter()
                .position(|candidate| *candidate == table)
                .ok_or_else(|| ObjectKind::Table.not_in_database(table.table_name()))?;
            ordered.push((position, table));
        }
        ordered.sort_unstable_by_key(|&(position, _)| position);

        Ok(ordered.into_iter().map(|(_, table)| table).collect())
    }

    /// Returns whether the table extends any other table.
    ///
    /// The PostgreSQL extension owning the table is [`Self::extension`].
    ///
    /// # Arguments
    ///
    /// * `database` - A reference to the database instance to which the table
    ///   belongs.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold this table, and [`LookupError::TableNotFound`] or
    /// [`LookupError::ColumnNotFound`] when a foreign key reached from it names
    /// a table or a column `database` does not hold.
    ///
    /// # Example
    ///
    /// ```rust
    /// #  fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    /// let db = ParserDB::parse(
    ///     &GenericDialect {},
    ///     "
    /// CREATE TABLE parent_table (id INT PRIMARY KEY, name TEXT);
    /// CREATE TABLE child_table (id INT PRIMARY KEY, name TEXT,
    ///     FOREIGN KEY (id) REFERENCES parent_table(id));
    /// ",
    /// )?;
    /// let child_table = db
    ///     .table_by_target(TargetName::new("child_table", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// let parent_table = db
    ///     .table_by_target(TargetName::new("parent_table", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// assert!(child_table.is_extension(&db)?);
    /// assert!(!parent_table.is_extension(&db)?);
    /// # Ok(())
    /// # }
    /// ```
    fn is_extension(&self, database: &Self::DB) -> Result<bool, LookupError> {
        Ok(self.extension_foreign_keys(database)?.next().is_some())
    }

    /// Returns whether the table is a descendant of another table, i.e., if it
    /// extends the other table either directly or some other table which
    /// extends the other table.
    ///
    /// # Arguments
    ///
    /// * `database` - A reference to the database instance to which the table
    ///   belongs.
    /// * `other` - The other table to check against.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold this table, and [`LookupError::TableNotFound`] or
    /// [`LookupError::ColumnNotFound`] when a foreign key reached from it names
    /// a table or a column `database` does not hold.
    ///
    /// # Example
    ///
    /// ```rust
    /// #  fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    /// let db = ParserDB::parse(
    ///     &GenericDialect {},
    ///     "
    /// CREATE TABLE parent_table (id INT PRIMARY KEY, name TEXT);
    /// CREATE TABLE child_table (id INT PRIMARY KEY, name TEXT,
    ///     FOREIGN KEY (id) REFERENCES parent_table(id));
    /// ",
    /// )?;
    /// let child_table = db
    ///     .table_by_target(TargetName::new("child_table", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// let parent_table = db
    ///     .table_by_target(TargetName::new("parent_table", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// assert!(child_table.is_descendant_of(&db, parent_table)?);
    /// assert!(!parent_table.is_descendant_of(&db, child_table)?);
    /// # Ok(())
    /// # }
    /// ```
    fn is_descendant_of(
        &self,
        database: &Self::DB,
        other: &<Self::DB as DatabaseLike>::Table,
    ) -> Result<bool, LookupError> {
        Ok(database.ancestral_extended_tables(self.borrow())?.any(|ancestor| ancestor == other))
    }

    /// Returns whether the table shares any ancestor with the given table.
    ///
    /// # Arguments
    ///
    /// * `database` - A reference to the database instance to which the table
    ///   belongs.
    /// * `other` - The other table to check against.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold this table, and [`LookupError::TableNotFound`] or
    /// [`LookupError::ColumnNotFound`] when a foreign key reached from it names
    /// a table or a column `database` does not hold. The same applies to
    /// `other`.
    ///
    /// # Example
    ///
    /// ```rust
    /// #  fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    /// let db = ParserDB::parse(
    ///     &GenericDialect {},
    ///     "
    /// CREATE TABLE grandparent_table (id INT PRIMARY KEY, name TEXT);
    /// CREATE TABLE parent_table (id INT PRIMARY KEY, name TEXT,
    ///     FOREIGN KEY (id) REFERENCES grandparent_table(id));
    /// CREATE TABLE child_table (id INT PRIMARY KEY, name TEXT,
    ///     FOREIGN KEY (id) REFERENCES parent_table(id));
    /// CREATE TABLE unrelated_table (id INT PRIMARY KEY, name TEXT);
    /// ",
    /// )?;
    /// let child_table = db
    ///     .table_by_target(TargetName::new("child_table", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// let parent_table = db
    ///     .table_by_target(TargetName::new("parent_table", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// let grandparent_table = db
    ///     .table_by_target(TargetName::new("grandparent_table", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// let unrelated_table = db
    ///     .table_by_target(TargetName::new("unrelated_table", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// assert!(
    ///     child_table.shares_ancestors_with(&db, parent_table)?,
    ///     "Child should share ancestors with parent"
    /// );
    /// assert!(
    ///     child_table.shares_ancestors_with(&db, grandparent_table)?,
    ///     "Child should share ancestors with grandparent"
    /// );
    /// assert!(
    ///     !child_table.shares_ancestors_with(&db, unrelated_table)?,
    ///     "Child should not share ancestors with unrelated"
    /// );
    /// # Ok(())
    /// # }
    /// ```
    fn shares_ancestors_with(
        &self,
        database: &Self::DB,
        other: &<Self::DB as DatabaseLike>::Table,
    ) -> Result<bool, LookupError> {
        let self_ancestors = self.ancestral_extended_tables(database)?;
        let other_ancestors = other.ancestral_extended_tables(database)?;

        Ok(self_ancestors.iter().any(|table| other_ancestors.contains(table))
            || self.borrow() == other
            || self_ancestors.contains(&other)
            || other_ancestors.contains(&self.borrow()))
    }

    /// Returns the table singleton foreign keys.
    ///
    /// # Arguments
    ///
    /// * `database` - A reference to the database instance to which the table
    ///   belongs.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold this table, and [`LookupError::TableNotFound`] or
    /// [`LookupError::ColumnNotFound`] when a foreign key reached from it names
    /// a table or a column `database` does not hold.
    ///
    /// # Example
    ///
    /// ```rust
    /// #  fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    /// let db = ParserDB::parse(
    ///     &GenericDialect {},
    ///     "
    /// CREATE TABLE referenced_table (id INT PRIMARY KEY, name TEXT);
    /// CREATE TABLE host_table (id INT UNIQUE, name TEXT,
    ///     FOREIGN KEY (id) REFERENCES referenced_table(id));
    /// ",
    /// )?;
    /// let host_table = db
    ///     .table_by_target(TargetName::new("host_table", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// let singleton_fks = host_table.singleton_foreign_keys(&db)?.collect::<Vec<_>>();
    /// assert_eq!(singleton_fks.len(), 1);
    /// # Ok(())
    /// # }
    /// ```
    fn singleton_foreign_keys<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<impl Iterator<Item = &'db <Self::DB as DatabaseLike>::ForeignKey>, LookupError>
    where
        Self: 'db,
    {
        let mut foreign_keys = Vec::new();
        for foreign_key in self.foreign_keys(database)? {
            if foreign_key.is_singleton(database)? {
                foreign_keys.push(foreign_key);
            }
        }

        Ok(foreign_keys.into_iter())
    }

    /// Returns the table singleton foreign keys which are not self-referential.
    ///
    /// # Arguments
    ///
    /// * `database` - A reference to the database instance to which the table
    ///   belongs.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold this table, and [`LookupError::TableNotFound`] or
    /// [`LookupError::ColumnNotFound`] when a foreign key reached from it names
    /// a table or a column `database` does not hold.
    ///
    /// # Example
    ///
    /// ```rust
    /// #  fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    /// let db = ParserDB::parse(
    ///     &GenericDialect {},
    ///     "
    /// CREATE TABLE referenced_table (id INT PRIMARY KEY, name TEXT);
    /// CREATE TABLE host_table (
    ///     id INT PRIMARY KEY,
    ///     name TEXT,
    ///     FOREIGN KEY (id) REFERENCES referenced_table(id),
    ///     FOREIGN KEY (id) REFERENCES host_table(id)
    /// );
    /// ",
    /// )?;
    /// let host_table = db
    ///     .table_by_target(TargetName::new("host_table", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// let non_self_referential_singleton_fks =
    ///     host_table.non_self_referential_singleton_foreign_keys(&db)?.collect::<Vec<_>>();
    /// assert_eq!(non_self_referential_singleton_fks.len(), 1);
    /// assert!(non_self_referential_singleton_fks[0].is_singleton(&db)?);
    /// assert!(!non_self_referential_singleton_fks[0].is_self_referential(&db)?);
    /// # Ok(())
    /// # }
    /// ```
    fn non_self_referential_singleton_foreign_keys<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<impl Iterator<Item = &'db <Self::DB as DatabaseLike>::ForeignKey>, LookupError>
    where
        Self: 'db,
    {
        let mut foreign_keys = Vec::new();
        for foreign_key in self.singleton_foreign_keys(database)? {
            if !foreign_key.is_self_referential(database)? {
                foreign_keys.push(foreign_key);
            }
        }

        Ok(foreign_keys.into_iter())
    }

    /// Returns whether the table has singleton foreign keys.
    ///
    /// # Arguments
    ///
    /// * `database` - A reference to the database instance to which the table
    ///   belongs.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold this table, and [`LookupError::TableNotFound`] or
    /// [`LookupError::ColumnNotFound`] when a foreign key reached from it names
    /// a table or a column `database` does not hold.
    ///
    /// # Example
    ///
    /// ```rust
    /// #  fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    /// let db = ParserDB::parse(
    ///     &GenericDialect {},
    ///     "
    /// CREATE TABLE referenced_table (id INT PRIMARY KEY, name TEXT);
    /// CREATE TABLE host_table (id INT UNIQUE, name TEXT,
    ///     FOREIGN KEY (id) REFERENCES referenced_table(id));
    /// ",
    /// )?;
    /// let host_table = db
    ///     .table_by_target(TargetName::new("host_table", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// assert!(host_table.has_singleton_foreign_keys(&db)?);
    /// # Ok(())
    /// # }
    /// ```
    fn has_singleton_foreign_keys(&self, database: &Self::DB) -> Result<bool, LookupError> {
        Ok(self.singleton_foreign_keys(database)?.next().is_some())
    }

    /// Returns whether the table has non-self-referential singleton foreign
    /// keys.
    ///
    /// # Arguments
    ///
    /// * `database` - A reference to the database instance to which the table
    ///   belongs.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold this table, and [`LookupError::TableNotFound`] or
    /// [`LookupError::ColumnNotFound`] when a foreign key reached from it names
    /// a table or a column `database` does not hold.
    ///
    /// # Example
    ///
    /// ```rust
    /// #  fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    /// let db = ParserDB::parse(
    ///     &GenericDialect {},
    ///     "
    /// CREATE TABLE referenced_table (id INT PRIMARY KEY, name TEXT);
    /// CREATE TABLE host_table (
    ///     id INT PRIMARY KEY,
    ///     name TEXT,
    ///     FOREIGN KEY (id) REFERENCES referenced_table(id),
    ///     FOREIGN KEY (id) REFERENCES host_table(id)
    /// );
    /// ",
    /// )?;
    /// let referenced_table = db
    ///     .table_by_target(TargetName::new("referenced_table", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// assert!(!referenced_table.has_non_self_referential_singleton_foreign_keys(&db)?);
    /// let host_table = db
    ///     .table_by_target(TargetName::new("host_table", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// assert!(host_table.has_non_self_referential_singleton_foreign_keys(&db)?);
    /// # Ok(())
    /// # }
    /// ```
    fn has_non_self_referential_singleton_foreign_keys(
        &self,
        database: &Self::DB,
    ) -> Result<bool, LookupError> {
        Ok(self.non_self_referential_singleton_foreign_keys(database)?.next().is_some())
    }

    /// Returns whether the table depends directly or indirectly on another
    /// table via foreign keys.
    ///
    /// # Arguments
    ///
    /// * `database` - A reference to the database instance to which the table
    ///   and the other table belong.
    /// * `other` - The other table to check against.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold this table, and [`LookupError::TableNotFound`] or
    /// [`LookupError::ColumnNotFound`] when a foreign key reached from it names
    /// a table or a column `database` does not hold.
    ///
    /// # Example
    ///
    /// ```rust
    /// #  fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    /// let db = ParserDB::parse(
    ///     &GenericDialect {},
    ///     "
    /// CREATE TABLE grandparent_table (id INT PRIMARY KEY, name TEXT);
    /// CREATE TABLE parent_table (id INT PRIMARY KEY, name TEXT,
    ///     FOREIGN KEY (id) REFERENCES grandparent_table(id));
    /// CREATE TABLE child_table (id INT PRIMARY KEY, name TEXT,
    ///     FOREIGN KEY (id) REFERENCES parent_table(id));
    /// ",
    /// )?;
    /// let child_table = db
    ///     .table_by_target(TargetName::new("child_table", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// let parent_table = db
    ///     .table_by_target(TargetName::new("parent_table", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// let grandparent_table = db
    ///     .table_by_target(TargetName::new("grandparent_table", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// assert!(child_table.depends_on(&db, parent_table)?);
    /// assert!(child_table.depends_on(&db, grandparent_table)?);
    /// assert!(!parent_table.depends_on(&db, child_table)?);
    /// assert!(!grandparent_table.depends_on(&db, child_table)?);
    /// assert!(parent_table.depends_on(&db, grandparent_table)?);
    /// assert!(!grandparent_table.depends_on(&db, parent_table)?);
    /// assert!(child_table.depends_on(&db, child_table)?);
    /// assert!(parent_table.depends_on(&db, parent_table)?);
    /// assert!(grandparent_table.depends_on(&db, grandparent_table)?);
    /// # Ok(())
    /// # }
    /// ```
    fn depends_on(
        &self,
        database: &Self::DB,
        other: &<Self::DB as DatabaseLike>::Table,
    ) -> Result<bool, LookupError> {
        let start: &<Self::DB as DatabaseLike>::Table = self.borrow();
        if start == other {
            return Ok(true);
        }
        let mut visited = BTreeSet::from([start]);
        let mut walks = vec![start.foreign_keys(database)?];
        while let Some(foreign_keys) = walks.last_mut() {
            let Some(foreign_key) = foreign_keys.next() else {
                walks.pop();
                continue;
            };
            let referenced_table = foreign_key.referenced_table(database)?;
            if referenced_table == other {
                return Ok(true);
            }
            if visited.insert(referenced_table) {
                walks.push(referenced_table.foreign_keys(database)?);
            }
        }

        Ok(false)
    }

    /// Returns whether the table contains a foreign key referring to
    /// the provided table.
    ///
    /// # Arguments
    ///
    /// * `database` - A reference to the database instance to which the table
    ///   and the other table belong.
    /// * `other` - The other table to check against.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold this table, and [`LookupError::TableNotFound`] or
    /// [`LookupError::ColumnNotFound`] when a foreign key reached from it names
    /// a table or a column `database` does not hold.
    ///
    /// # Example
    ///
    /// ```rust
    /// #  fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    /// let db = ParserDB::parse(&GenericDialect {},
    ///     "
    /// CREATE TABLE grandparent_table (id INT PRIMARY KEY, name TEXT, ancestor_id INT REFERENCES grandparent_table(id));
    /// CREATE TABLE parent_table (id INT PRIMARY KEY, name TEXT,
    ///     FOREIGN KEY (id) REFERENCES grandparent_table(id));
    /// CREATE TABLE child_table (id INT PRIMARY KEY, name TEXT,
    ///     FOREIGN KEY (id) REFERENCES parent_table(id));
    /// ",
    /// )?;
    /// let child_table = db
    ///     .table_by_target(TargetName::new("child_table", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// let parent_table = db
    ///     .table_by_target(TargetName::new("parent_table", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// let grandparent_table = db
    ///     .table_by_target(TargetName::new("grandparent_table", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// assert!(child_table.refers_to(&db, parent_table)?);
    /// assert!(!child_table.refers_to(&db, grandparent_table)?);
    /// assert!(!parent_table.refers_to(&db, child_table)?);
    /// assert!(!grandparent_table.refers_to(&db, child_table)?);
    /// assert!(parent_table.refers_to(&db, grandparent_table)?);
    /// assert!(!grandparent_table.refers_to(&db, parent_table)?);
    /// assert!(!child_table.refers_to(&db, child_table)?);
    /// assert!(!parent_table.refers_to(&db, parent_table)?);
    /// assert!(grandparent_table.refers_to(&db, grandparent_table)?);
    /// # Ok(())
    /// # }
    /// ```
    fn refers_to(
        &self,
        database: &Self::DB,
        other: &<Self::DB as DatabaseLike>::Table,
    ) -> Result<bool, LookupError> {
        for foreign_key in self.foreign_keys(database)? {
            if foreign_key.referenced_table(database)? == other {
                return Ok(true);
            }
        }

        Ok(false)
    }

    /// Returns an iterator over all tables that depend directly or indirectly
    /// via foreign keys (including extensions) on the current table, excluding
    /// itself.
    ///
    /// # Arguments
    ///
    /// * `database` - A reference to the database instance to which the table
    ///   belongs.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold this table, and [`LookupError::TableNotFound`] or
    /// [`LookupError::ColumnNotFound`] when a foreign key reached from it names
    /// a table or a column `database` does not hold.
    ///
    /// # Example
    ///
    /// ```rust
    /// #  fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    /// let db = ParserDB::parse(
    ///     &GenericDialect {},
    ///     "
    /// CREATE TABLE grandparent_table (id INT PRIMARY KEY, name TEXT);
    /// CREATE TABLE parent_table (id INT PRIMARY KEY, name TEXT,
    ///     FOREIGN KEY (id) REFERENCES grandparent_table(id));
    /// CREATE TABLE child_table (id INT PRIMARY KEY, name TEXT,
    ///     FOREIGN KEY (id) REFERENCES parent_table(id));
    /// ",
    /// )?;
    /// let grandparent_table = db
    ///     .table_by_target(TargetName::new("grandparent_table", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// let dependent_tables: Vec<&str> =
    ///     grandparent_table.dependent_tables(&db)?.map(|t| t.table_name()).collect();
    /// assert_eq!(dependent_tables, vec!["child_table", "parent_table"]);
    /// # Ok(())
    /// # }
    /// ```
    fn dependent_tables<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<impl Iterator<Item = &'db <Self::DB as DatabaseLike>::Table>, LookupError>
    where
        Self: 'db,
    {
        self.require_in_database(database)?;

        let mut dependent_tables = Vec::new();
        for table in database.tables() {
            if table != self.borrow() && table.depends_on(database, self.borrow())? {
                dependent_tables.push(table);
            }
        }

        Ok(dependent_tables.into_iter())
    }

    /// Returns whether the table has any dependent tables.
    ///
    /// # Arguments
    ///
    /// * `database` - A reference to the database instance to which the table
    ///   belongs.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold this table, and [`LookupError::TableNotFound`] or
    /// [`LookupError::ColumnNotFound`] when a foreign key reached from it names
    /// a table or a column `database` does not hold.
    ///
    /// # Example
    ///
    /// ```rust
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    /// let db = ParserDB::parse(
    ///     &GenericDialect {},
    ///     "
    /// CREATE TABLE parent_table (id INT PRIMARY KEY, name TEXT);
    /// CREATE TABLE child_table (id INT PRIMARY KEY, name TEXT,
    ///     FOREIGN KEY (id) REFERENCES parent_table(id));
    /// ",
    /// )?;
    /// let parent_table = db
    ///     .table_by_target(TargetName::new("parent_table", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// let child_table = db
    ///     .table_by_target(TargetName::new("child_table", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// assert!(parent_table.has_dependent_tables(&db)?);
    /// assert!(!child_table.has_dependent_tables(&db)?);
    /// # Ok(())
    /// # }
    /// ```
    fn has_dependent_tables(&self, database: &Self::DB) -> Result<bool, LookupError> {
        Ok(self.dependent_tables(database)?.next().is_some())
    }

    /// Returns the most recent common ancestor table between the current table
    /// and all of the provided tables, if any.
    ///
    /// # Arguments
    ///
    /// * `database` - A reference to the database instance to which the table
    ///   belongs.
    /// * `others` - A slice of other tables to check against.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold this table, and [`LookupError::TableNotFound`] or
    /// [`LookupError::ColumnNotFound`] when a foreign key reached from it names
    /// a table or a column `database` does not hold. The same applies to each
    /// entry of `others`.
    ///
    /// # Example
    ///
    /// ```rust
    /// #  fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    /// let db = ParserDB::parse(
    ///     &GenericDialect {},
    ///     "
    /// CREATE TABLE grandparent_table (id INT PRIMARY KEY, name TEXT);
    /// CREATE TABLE parent_table (id INT PRIMARY KEY, name TEXT,
    ///     FOREIGN KEY (id) REFERENCES grandparent_table(id));
    /// CREATE TABLE child_table1 (id INT PRIMARY KEY, name TEXT,
    ///     FOREIGN KEY (id) REFERENCES parent_table(id));
    /// CREATE TABLE child_table2 (id INT PRIMARY KEY, name TEXT,
    ///     FOREIGN KEY (id) REFERENCES parent_table(id));
    /// CREATE TABLE unrelated_table (id INT PRIMARY KEY, name TEXT);
    /// ",
    /// )?;
    /// let child_table1 = db
    ///     .table_by_target(TargetName::new("child_table1", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// let child_table2 = db
    ///     .table_by_target(TargetName::new("child_table2", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// let parent_table = db
    ///     .table_by_target(TargetName::new("parent_table", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// let grandparent_table = db
    ///     .table_by_target(TargetName::new("grandparent_table", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// let unrelated_table = db
    ///     .table_by_target(TargetName::new("unrelated_table", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// assert_eq!(child_table1.most_recent_common_ancestor(&db, &[child_table2])?, Some(parent_table));
    /// assert_eq!(child_table1.most_recent_common_ancestor(&db, &[parent_table])?, Some(parent_table));
    /// assert_eq!(
    ///     child_table1.most_recent_common_ancestor(&db, &[grandparent_table])?,
    ///     Some(grandparent_table)
    /// );
    /// assert_eq!(child_table1.most_recent_common_ancestor(&db, &[unrelated_table])?, None);
    /// assert_eq!(
    ///     child_table1.most_recent_common_ancestor(&db, &[child_table2, parent_table])?,
    ///     Some(parent_table)
    /// );
    /// assert_eq!(
    ///     child_table1.most_recent_common_ancestor(&db, &[child_table2, grandparent_table])?,
    ///     Some(grandparent_table)
    /// );
    /// assert_eq!(child_table1.most_recent_common_ancestor(&db, &[])?, Some(child_table1));
    /// # Ok(())
    /// # }
    /// ```
    fn most_recent_common_ancestor<'db>(
        &'db self,
        database: &'db Self::DB,
        others: &[&'db <Self::DB as DatabaseLike>::Table],
    ) -> Result<Option<&'db <Self::DB as DatabaseLike>::Table>, LookupError>
    where
        Self: 'db,
    {
        let mut walk = ExtensionWalk::new(database, self.borrow());
        while let Some(candidate) = walk.next_table() {
            let mut covers_every_other = true;
            for &other in others {
                if other != candidate && !other.is_descendant_of(database, candidate)? {
                    covers_every_other = false;
                    break;
                }
            }
            if covers_every_other {
                return Ok(Some(candidate));
            }
            walk.follow(candidate)?;
        }

        Ok(None)
    }

    /// Returns a sorted vector of the table's spouses.
    ///
    /// The spouses of a table `t` are the set of tables which are:
    /// 1. NOT ancestors of `t`.
    /// 2. NOT equal to `t`.
    /// 3. Ancestors of some table that descends from `t`.
    ///
    /// # Arguments
    ///
    /// * `database` - A reference to the database instance to which the table
    ///   belongs.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold this table, and [`LookupError::TableNotFound`] or
    /// [`LookupError::ColumnNotFound`] when a foreign key reached from it names
    /// a table or a column `database` does not hold.
    ///
    /// # Example
    ///
    /// ```rust
    /// #  fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    /// let db = ParserDB::parse(
    ///     &GenericDialect {},
    ///     "
    /// CREATE TABLE root (id INT PRIMARY KEY, name TEXT);
    /// CREATE TABLE spouse_table (
    ///     id INT PRIMARY KEY REFERENCES root(id),
    ///     name TEXT
    /// );
    /// CREATE TABLE my_table (
    ///     id INT PRIMARY KEY REFERENCES root(id),
    ///     name TEXT
    /// );
    /// CREATE TABLE child_table (
    ///     id INT PRIMARY KEY,
    ///     FOREIGN KEY (id) REFERENCES my_table(id),
    ///     FOREIGN KEY (id) REFERENCES spouse_table(id)
    /// );
    /// ",
    /// )?;
    /// let root =
    ///     db.table_by_target(TargetName::new("root", false), IdentifierCase::AsWritten)?.unwrap();
    /// let child_table = db
    ///     .table_by_target(TargetName::new("child_table", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// let my_table =
    ///     db.table_by_target(TargetName::new("my_table", false), IdentifierCase::AsWritten)?.unwrap();
    /// let spouse_table = db
    ///     .table_by_target(TargetName::new("spouse_table", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// assert_eq!(my_table.spouses(&db)?.next(), Some(spouse_table));
    /// assert_eq!(spouse_table.spouses(&db)?.next(), Some(my_table));
    /// assert!(root.spouses(&db)?.next().is_none());
    /// assert!(child_table.spouses(&db)?.next().is_none());
    /// # Ok(())
    /// # }
    /// ```
    fn spouses<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<impl Iterator<Item = &'db <Self::DB as DatabaseLike>::Table>, LookupError>
    where
        Self: 'db,
    {
        let descendants: Vec<&<Self::DB as DatabaseLike>::Table> =
            self.extending_tables(database)?.collect();

        let mut spouses = Vec::new();
        for candidate in database.tables() {
            if candidate == self.borrow()
                || descendants.contains(&candidate)
                || self.is_descendant_of(database, candidate)?
            {
                continue;
            }
            let mut shares_descendant = false;
            for descendant in &descendants {
                if descendant.is_descendant_of(database, candidate)? {
                    shares_descendant = true;
                    break;
                }
            }
            if shares_descendant {
                spouses.push(candidate);
            }
        }

        Ok(spouses.into_iter())
    }

    /// Returns whether the table's columns share a snake_case prefix.
    ///
    /// # Arguments
    ///
    /// * `database` - A reference to the database instance to which the table
    ///   belongs.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold this table.
    ///
    /// # Example
    ///
    /// ```rust
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    ///
    /// let db = ParserDB::parse(
    ///     &GenericDialect {},
    ///     "CREATE TABLE my_table (user_id INT, user_name TEXT, user_email TEXT);
    ///      CREATE TABLE no_snake_prefix_table (user_id INT, username TEXT);",
    /// )?;
    ///
    /// let table =
    ///     db.table_by_target(TargetName::new("my_table", false), IdentifierCase::AsWritten)?.unwrap();
    /// let no_snake_prefix_table = db
    ///     .table_by_target(
    ///         TargetName::new("no_snake_prefix_table", false),
    ///         IdentifierCase::AsWritten,
    ///     )?
    ///     .unwrap();
    ///
    /// assert!(table.has_common_column_name_snake_prefix(&db)?);
    /// assert!(!no_snake_prefix_table.has_common_column_name_snake_prefix(&db)?);
    /// # Ok(())
    /// # }
    /// ```
    #[inline]
    fn has_common_column_name_snake_prefix(
        &self,
        database: &Self::DB,
    ) -> Result<bool, LookupError> {
        Ok(self.common_column_name_snake_prefix(database)?.is_some())
    }

    /// Returns the shared snake_case prefix across the table's columns.
    ///
    /// The returned prefix ends at the last `_` boundary within the common
    /// prefix. If no `_` boundary exists in the common prefix, returns
    /// `None`.
    ///
    /// # Arguments
    ///
    /// * `database` - A reference to the database instance to which the table
    ///   belongs.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold this table.
    ///
    /// # Example
    ///
    /// ```rust
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    ///
    /// let db = ParserDB::parse(
    ///     &GenericDialect {},
    ///     "CREATE TABLE my_table (user_id INT, user_name TEXT, user_email TEXT);
    ///      CREATE TABLE other_table (id INT, name TEXT);
    ///      CREATE TABLE another_table (user_id INT, username TEXT, email TEXT);",
    /// )?;
    ///
    /// let my_table =
    ///     db.table_by_target(TargetName::new("my_table", false), IdentifierCase::AsWritten)?.unwrap();
    /// let other_table = db
    ///     .table_by_target(TargetName::new("other_table", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// let another_table = db
    ///     .table_by_target(TargetName::new("another_table", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    ///
    /// assert_eq!(my_table.common_column_name_snake_prefix(&db)?, Some("user_"));
    /// assert_eq!(other_table.common_column_name_snake_prefix(&db)?, None);
    /// assert_eq!(another_table.common_column_name_snake_prefix(&db)?, None);
    /// # Ok(())
    /// # }
    /// ```
    #[inline]
    fn common_column_name_snake_prefix<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<Option<&'db str>, LookupError>
    where
        Self: 'db,
    {
        Ok(crate::utils::common_column_name_snake_prefix(
            self.columns(database)?.map(ColumnLike::column_name),
        ))
    }

    /// Returns whether the table's columns share a snake_case suffix.
    ///
    /// # Arguments
    ///
    /// * `database` - A reference to the database instance to which the table
    ///   belongs.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold this table.
    ///
    /// # Example
    ///
    /// ```rust
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    ///
    /// let db = ParserDB::parse(
    ///     &GenericDialect {},
    ///     "CREATE TABLE my_table (user_id INT, group_id INT, team_id INT);
    ///      CREATE TABLE other_table (userid INT, group_id INT, id_team INT);",
    /// )?;
    ///
    /// let table =
    ///     db.table_by_target(TargetName::new("my_table", false), IdentifierCase::AsWritten)?.unwrap();
    /// let other_table = db
    ///     .table_by_target(TargetName::new("other_table", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    ///
    /// assert!(table.has_common_column_name_snake_suffix(&db)?);
    /// assert!(!other_table.has_common_column_name_snake_suffix(&db)?);
    /// # Ok(())
    /// # }
    /// ```
    #[inline]
    fn has_common_column_name_snake_suffix(
        &self,
        database: &Self::DB,
    ) -> Result<bool, LookupError> {
        Ok(self.common_column_name_snake_suffix(database)?.is_some())
    }

    /// Returns the shared snake_case suffix across the table's columns.
    ///
    /// The returned suffix starts at the first `_` boundary within the common
    /// suffix. If no `_` boundary exists in the common suffix, returns
    /// `None`.
    ///
    /// # Arguments
    ///
    /// * `database` - A reference to the database instance to which the table
    ///   belongs.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold this table.
    ///
    /// # Example
    ///
    /// ```rust
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    ///
    /// let db = ParserDB::parse(
    ///     &GenericDialect {},
    ///     "CREATE TABLE my_table (user_id INT, group_id INT, team_id INT);
    ///      CREATE TABLE other_table (user_id INT, groupid INT, teamid INT);
    ///      CREATE TABLE another_table (id INT, name TEXT);",
    /// )?;
    ///
    /// let my_table =
    ///     db.table_by_target(TargetName::new("my_table", false), IdentifierCase::AsWritten)?.unwrap();
    /// let other_table = db
    ///     .table_by_target(TargetName::new("other_table", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// let another_table = db
    ///     .table_by_target(TargetName::new("another_table", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    ///
    /// assert_eq!(my_table.common_column_name_snake_suffix(&db)?, Some("_id"));
    /// assert_eq!(other_table.common_column_name_snake_suffix(&db)?, None);
    /// assert_eq!(another_table.common_column_name_snake_suffix(&db)?, None);
    /// # Ok(())
    /// # }
    /// ```
    #[inline]
    fn common_column_name_snake_suffix<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<Option<&'db str>, LookupError>
    where
        Self: 'db,
    {
        Ok(crate::utils::common_column_name_snake_suffix(
            self.columns(database)?.map(ColumnLike::column_name),
        ))
    }
    /// Returns whether the table has Row Level Security (RLS) enabled.
    ///
    /// # Arguments
    ///
    /// * `database` - A reference to the database instance to which the table
    ///   belongs.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold this table.
    ///
    /// # Example
    ///
    /// ```rust
    /// #  fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    /// let db = ParserDB::parse(
    ///     &GenericDialect {},
    ///     "
    /// CREATE TABLE my_table (id INT);
    /// ALTER TABLE my_table ENABLE ROW LEVEL SECURITY;
    /// CREATE TABLE my_other_table (id INT);
    /// ",
    /// )?;
    /// let table =
    ///     db.table_by_target(TargetName::new("my_table", false), IdentifierCase::AsWritten)?.unwrap();
    /// assert!(table.has_row_level_security(&db)?);
    /// let other_table = db
    ///     .table_by_target(TargetName::new("my_other_table", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// assert!(!other_table.has_row_level_security(&db)?);
    /// # Ok(())
    /// # }
    /// ```
    fn has_row_level_security(&self, database: &Self::DB) -> Result<bool, LookupError>;

    /// Returns whether the table has forced Row Level Security (RLS).
    ///
    /// When RLS is forced, the security policies apply even to the table owner,
    /// who would normally bypass RLS policies. This is useful when the table
    /// owner should also be subject to the same row-level restrictions as
    /// other users.
    ///
    /// # Arguments
    ///
    /// * `database` - A reference to the database instance to which the table
    ///   belongs.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold this table.
    ///
    /// # Example
    ///
    /// ```rust
    /// #  fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    /// let db = ParserDB::parse(
    ///     &GenericDialect {},
    ///     "
    /// CREATE TABLE forced_table (id INT);
    /// ALTER TABLE forced_table ENABLE ROW LEVEL SECURITY;
    /// ALTER TABLE forced_table FORCE ROW LEVEL SECURITY;
    /// CREATE TABLE normal_rls_table (id INT);
    /// ALTER TABLE normal_rls_table ENABLE ROW LEVEL SECURITY;
    /// CREATE TABLE no_rls_table (id INT);
    /// ",
    /// )?;
    /// let forced = db
    ///     .table_by_target(TargetName::new("forced_table", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// assert!(forced.has_row_level_security(&db)?);
    /// assert!(forced.has_forced_row_level_security(&db)?);
    ///
    /// let normal_rls = db
    ///     .table_by_target(TargetName::new("normal_rls_table", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// assert!(normal_rls.has_row_level_security(&db)?);
    /// assert!(!normal_rls.has_forced_row_level_security(&db)?);
    ///
    /// let no_rls = db
    ///     .table_by_target(TargetName::new("no_rls_table", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// assert!(!no_rls.has_row_level_security(&db)?);
    /// assert!(!no_rls.has_forced_row_level_security(&db)?);
    /// # Ok(())
    /// # }
    /// ```
    fn has_forced_row_level_security(&self, database: &Self::DB) -> Result<bool, LookupError>;

    /// Returns what this table's `UPDATE` and `DELETE` write to the logical
    /// replication stream to identify the old row, as
    /// `pg_class.relreplident` and `pg_index.indisreplident` record it.
    ///
    /// A table starts at [`ReplicaIdentity::Default`] and each `ALTER TABLE
    /// ... REPLICA IDENTITY` moves it. A foreign table holds
    /// [`ReplicaIdentity::Nothing`], which no statement moves. `USING INDEX`
    /// resolves to the index while the table holds it, through its renames,
    /// and to [`ReplicaIdentity::Index`] holding [`None`] once it is dropped,
    /// which PostgreSQL reads as `NOTHING`.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold this table.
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
    /// CREATE TABLE notes (id UUID PRIMARY KEY, body TEXT);
    /// ALTER TABLE notes REPLICA IDENTITY NOTHING;
    /// CREATE TABLE events (id UUID PRIMARY KEY);
    /// ALTER TABLE events REPLICA IDENTITY USING INDEX events_pkey;
    /// CREATE TABLE tags (name TEXT NOT NULL);
    /// CREATE UNIQUE INDEX tags_name ON tags (name);
    /// ALTER TABLE tags REPLICA IDENTITY USING INDEX tags_name;
    /// DROP INDEX tags_name;
    /// ",
    /// )?;
    /// let lookup = |name| db.table_by_target(TargetName::new(name, false), IdentifierCase::AsWritten);
    /// let notes = lookup("notes")?.unwrap();
    /// assert!(matches!(notes.replica_identity(&db)?, ReplicaIdentity::Nothing));
    /// let events = lookup("events")?.unwrap();
    /// assert!(matches!(
    ///     events.replica_identity(&db)?,
    ///     ReplicaIdentity::Index(Some(ReplicaIdentityIndex::UniqueIndex(_)))
    /// ));
    /// let tags = lookup("tags")?.unwrap();
    /// assert!(matches!(tags.replica_identity(&db)?, ReplicaIdentity::Index(None)));
    /// # Ok(())
    /// # }
    /// ```
    fn replica_identity<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<ReplicaIdentity<'db, Self::DB>, LookupError>
    where
        Self: 'db;

    /// Returns the role the input names as the table's owner.
    ///
    /// A table owner bypasses every policy on the table unless the table also
    /// has forced Row Level Security, so a caller reporting that exemption
    /// needs the role's name to say who is exempt.
    ///
    /// The owner is the role the table was created under, as `SET ROLE` and
    /// `SET SESSION AUTHORIZATION` leave it, until `ALTER TABLE ... OWNER TO
    /// <role>` hands it to another. A table created while the input had set no
    /// role has none, and neither has one handed to `CURRENT_ROLE`,
    /// `CURRENT_USER` or `SESSION_USER`, which name whoever runs the statement
    /// rather than a role the input declares.
    ///
    /// The role is reported as the statement spelled it, with no case folding,
    /// which is how [`DatabaseLike::role`] stores the names it matches against.
    ///
    /// # Arguments
    ///
    /// * `database` - A reference to the database instance to which the table
    ///   belongs.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold this table.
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
    ///     "
    /// CREATE ROLE app_owner;
    /// CREATE ROLE app_writer;
    /// CREATE TABLE docs (id INT);
    /// ALTER TABLE docs OWNER TO app_owner;
    /// CREATE TABLE notes (id INT);
    /// SET ROLE app_writer;
    /// CREATE TABLE drafts (id INT);
    /// ",
    /// )?;
    /// let docs =
    ///     db.table_by_target(TargetName::new("docs", false), IdentifierCase::AsWritten)?.unwrap();
    /// assert_eq!(docs.owner(&db)?, Some("app_owner"));
    ///
    /// let drafts =
    ///     db.table_by_target(TargetName::new("drafts", false), IdentifierCase::AsWritten)?.unwrap();
    /// assert_eq!(drafts.owner(&db)?, Some("app_writer"));
    ///
    /// let notes =
    ///     db.table_by_target(TargetName::new("notes", false), IdentifierCase::AsWritten)?.unwrap();
    /// assert_eq!(notes.owner(&db)?, None);
    /// # Ok(())
    /// # }
    /// ```
    fn owner<'db>(&self, database: &'db Self::DB) -> Result<Option<&'db str>, LookupError>;

    /// Returns the extension the table is a member of, or `None` for a table
    /// no extension owns.
    ///
    /// PostgreSQL refuses to drop such a table on its own, since it goes with
    /// the extension. A catalog reads the membership from the `pg_depend` rows
    /// with `deptype = 'e'`. [`ParserDB`](crate::structs::ParserDB) models no
    /// extension's members, so it answers `None` for every table it holds.
    ///
    /// [`Self::is_extension`] answers another question, whether the table
    /// extends another table through a foreign key.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold this table.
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
    ///     "CREATE EXTENSION postgis; CREATE TABLE docs (id INT);",
    /// )?;
    /// let docs = db.tables().next().expect("the table is recorded");
    /// assert!(docs.extension(&db)?.is_none());
    /// # Ok(())
    /// # }
    /// ```
    fn extension<'db>(
        &self,
        database: &'db Self::DB,
    ) -> Result<Option<&'db <Self::DB as DatabaseLike>::Extension>, LookupError>;

    /// Returns the privileges each holder had on the table and its columns
    /// once the [`extension`](Self::extension) owning it was installed.
    ///
    /// A privilege held now and missing here was granted by the schema. The
    /// owner's own privileges are listed too. A table no extension owns lists
    /// nothing.
    ///
    /// A catalog reads the `pg_init_privs` row with `privtype = 'e'`, which
    /// PostgreSQL writes when the install script grants or revokes on the
    /// table, and `acldefault` for a table without one.
    /// [`ParserDB`](crate::structs::ParserDB) models no extension's grants, so
    /// it lists nothing for every table it holds.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold this table.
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
    ///     "CREATE TABLE docs (id INT); GRANT SELECT ON docs TO PUBLIC;",
    /// )?;
    /// let docs = db.tables().next().expect("the table is recorded");
    /// // The schema made the grant, so no installation did.
    /// assert_eq!(docs.extension_privileges(&db)?.count(), 0);
    /// # Ok(())
    /// # }
    /// ```
    fn extension_privileges<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<impl Iterator<Item = ExtensionGrant<'db>>, LookupError>;

    /// Iterates over the table-level privileges the owner's own entry holds.
    ///
    /// PostgreSQL gives the owner every table privilege when it creates the
    /// table, through an entry the owner can revoke and grant back like any
    /// other. A `REVOKE` naming the [`owner`](Self::owner) takes from it, and
    /// an owner change hands it to the new owner as it stands. The entry is
    /// kept while no owner is recorded, since the role that ran `CREATE
    /// TABLE` holds it then.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold this table.
    ///
    /// # Example
    ///
    /// ```rust
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    /// use sqlparser::{ast::Action, dialect::PostgreSqlDialect};
    ///
    /// let db = ParserDB::parse(
    ///     &PostgreSqlDialect {},
    ///     "
    /// CREATE ROLE app_owner;
    /// CREATE TABLE docs (id INT);
    /// ALTER TABLE docs OWNER TO app_owner;
    /// REVOKE TRUNCATE, TRIGGER ON docs FROM app_owner;
    /// ",
    /// )?;
    /// let docs =
    ///     db.table_by_target(TargetName::new("docs", false), IdentifierCase::AsWritten)?.unwrap();
    /// let held: Vec<_> = docs.owner_privileges(&db)?.map(ToString::to_string).collect();
    /// assert_eq!(held, ["SELECT", "INSERT", "UPDATE", "DELETE", "REFERENCES", "MAINTAIN"]);
    /// assert!(!docs.owner_privileges(&db)?.any(|privilege| matches!(privilege, Action::Truncate)));
    /// # Ok(())
    /// # }
    /// ```
    fn owner_privileges<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<impl Iterator<Item = &'db sqlparser::ast::Action>, LookupError>;

    /// Iterates over the policies associated with the table.
    ///
    /// # Arguments
    ///
    /// * `database` - A reference to the database instance to query the
    ///   policies from.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold this table.
    ///
    /// # Example
    ///
    /// ```rust
    /// #  fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    /// use sqlparser::ast::CreatePolicyCommand;
    ///
    /// let db = ParserDB::parse(
    ///     &GenericDialect {},
    ///     "
    /// CREATE TABLE my_table (id INT);
    /// CREATE POLICY select_policy ON my_table FOR SELECT USING (id > 0);
    /// CREATE POLICY insert_policy ON my_table FOR INSERT WITH CHECK (id > 0);
    /// CREATE POLICY all_policy ON my_table TO public USING (true);
    /// CREATE TABLE other_table (id INT);
    /// CREATE POLICY other_policy ON other_table USING (true);
    /// ",
    /// )?;
    ///
    /// let table =
    ///     db.table_by_target(TargetName::new("my_table", false), IdentifierCase::AsWritten)?.unwrap();
    /// let mut policies: Vec<_> = table.policies(&db)?.collect();
    /// policies.sort_by(|a, b| a.name().cmp(b.name()));
    ///
    /// assert_eq!(policies.len(), 3);
    /// assert_eq!(policies[0].name(), "all_policy");
    /// assert_eq!(policies[1].name(), "insert_policy");
    /// assert_eq!(policies[2].name(), "select_policy");
    ///
    /// assert_eq!(policies[0].command(), CreatePolicyCommand::All);
    /// assert_eq!(policies[1].command(), CreatePolicyCommand::Insert);
    /// assert_eq!(policies[2].command(), CreatePolicyCommand::Select);
    ///
    /// let other_table = db
    ///     .table_by_target(TargetName::new("other_table", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// let other_policies: Vec<_> = other_table.policies(&db)?.collect();
    /// assert_eq!(other_policies.len(), 1);
    /// assert_eq!(other_policies[0].name(), "other_policy");
    /// # Ok(())
    /// # }
    /// ```
    fn policies<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<impl Iterator<Item = &'db <Self::DB as DatabaseLike>::Policy>, LookupError>
    where
        Self: 'db,
    {
        self.require_in_database(database)?;

        Ok(database.policies().filter(move |policy| {
            policy.table(database).is_ok_and(|t| t.borrow() == self.borrow())
        }))
    }

    /// What row-level security applies to `statement` on this table when
    /// `role` runs it, as PostgreSQL's table "Policies Applied by Command
    /// Type" in `CREATE POLICY` lays it out.
    ///
    /// `role` is a declared role, or [`ActingRole::Public`] for a caller
    /// holding none. A policy applies when its `TO` list reaches `role` through
    /// inheriting memberships. A table or view is owned by the role `OWNER TO`
    /// names, else by the role that created it, which
    /// [`ParseOptions::with_session_role`](crate::structs::ParseOptions::with_session_role)
    /// names for a migration. One with no owner at all is taken to be owned by
    /// a role other than `role`. Where expanding the applied policies loops
    /// back into a table still being expanded, the answer is
    /// [`RowSecurity::InfiniteRecursion`], as PostgreSQL refuses the statement.
    /// A policy clause holding a literal whose stored value is not known here
    /// stays in its gate as
    /// [`PolicyExpression::Written`](crate::structs::PolicyExpression::Written),
    /// so every other term is answered as usual.
    ///
    /// # Errors
    ///
    /// Returns [`RowSecurityError::Lookup`] when the table is not in
    /// `database`, [`RowSecurityError::RoleRequired`] when a policy gating the
    /// statement is scoped to a role and `role` is [`ActingRole::Public`],
    /// [`RowSecurityError::UnsettledRole`] when a policy's `TO` list cannot be
    /// settled for `role` from the schema, and
    /// [`RowSecurityError::UnsettledViewOwner`] when the policies read a plain
    /// view with no owner.
    ///
    /// # Example
    ///
    /// ```rust
    /// use sql_traits::prelude::*;
    /// use sqlparser::dialect::PostgreSqlDialect;
    ///
    /// # fn main() -> Result<(), Box<dyn core::error::Error>> {
    /// let db = ParserDB::parse(
    ///     &PostgreSqlDialect {},
    ///     "CREATE ROLE reader NOLOGIN;
    ///      CREATE TABLE docs (id INT PRIMARY KEY, owner TEXT);
    ///      ALTER TABLE docs ENABLE ROW LEVEL SECURITY;
    ///      CREATE POLICY own ON docs USING (owner = current_user);",
    /// )?;
    /// let docs =
    ///     db.table_by_target(TargetName::new("docs", false), IdentifierCase::AsWritten)?.unwrap();
    /// let reader = db.role("reader").unwrap();
    ///
    /// // An UPDATE whose WHERE reads a column checks the updated row against
    /// // the SELECT policies too, and raises when it would leave them.
    /// let security = docs.row_security(RowStatement::Update { reads: true }, reader, &db)?;
    /// let raised =
    ///     security.gates().unwrap().iter().filter(|gate| {
    ///         gate.row() == RowVersion::Updated && gate.failure() == GateFailure::Raise
    ///     });
    /// let commands: Vec<GatedCommand> = raised.map(RowGate::command).collect();
    /// assert_eq!(commands, [GatedCommand::Update, GatedCommand::Select]);
    /// # Ok(())
    /// # }
    /// ```
    fn row_security<'db>(
        &'db self,
        statement: RowStatement,
        role: impl Into<ActingRole<'db, <Self::DB as DatabaseLike>::Role>>,
        database: &'db Self::DB,
    ) -> Result<RowSecurity<'db, <Self::DB as DatabaseLike>::Policy>, RowSecurityError>
    where
        Self: 'db,
    {
        crate::traits::row_security::row_security(self, statement, role.into(), database)
    }

    /// Returns an iterator over the grants that apply to this table.
    ///
    /// This includes grants naming the table (`GRANT ... ON table_name`) and
    /// those sweeping its schema (`GRANT ... ON ALL TABLES IN SCHEMA`) while
    /// the table existed. A privilege on some of the table's columns is read
    /// from [`DatabaseLike::column_grants`] instead.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold this table.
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
    /// CREATE TABLE my_table (id INT);
    /// CREATE TABLE other_table (id INT);
    /// CREATE ROLE reader;
    /// CREATE ROLE writer;
    /// CREATE ROLE admin;
    /// GRANT SELECT ON my_table TO reader;
    /// GRANT INSERT ON my_table TO writer;
    /// GRANT DELETE ON other_table TO admin;
    /// ",
    /// )?;
    /// let table =
    ///     db.table_by_target(TargetName::new("my_table", false), IdentifierCase::AsWritten)?.unwrap();
    /// let grants: Vec<_> = table.grants(&db)?.collect();
    /// assert_eq!(grants.len(), 2);
    /// # Ok(())
    /// # }
    /// ```
    fn grants<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<impl Iterator<Item = &'db <Self::DB as DatabaseLike>::TableGrant>, LookupError>
    where
        Self: 'db,
    {
        self.require_in_database(database)?;

        Ok(database.table_grants_on(self.borrow()))
    }

    /// Returns the privileges `role` holds on this table, per command and per
    /// column, as PostgreSQL's `has_table_privilege`, `has_column_privilege`
    /// and `has_any_column_privilege` answer them.
    ///
    /// A privilege reaches `role` through a grant naming the role itself,
    /// `PUBLIC`, or one of the
    /// [`inherited_roles`](crate::traits::RoleLike::inherited_roles) of the
    /// role, and through the owner's own entry, as
    /// [`owner_privileges`](Self::owner_privileges) reports it, when the role
    /// or one it inherits from is the table's [`owner`](Self::owner). What a
    /// `REVOKE` took is gone from those entries already. A table-level
    /// privilege holds on every column. A column grant never holds on the
    /// table. Its privilege holds on the columns it lists, or on the
    /// grant's [`columns`](crate::traits::ColumnGrantLike::columns) when it
    /// lists none, and `ALL PRIVILEGES` gives those columns every privilege
    /// a column can carry. A superuser holds every privilege, and a role that
    /// is a member of a superuser does not.
    /// [`ActingRole::Public`], a caller holding no role, holds what `PUBLIC`
    /// holds.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold this table.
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
    /// CREATE TABLE profiles (id INT, display_name TEXT, is_admin BOOL);
    /// CREATE ROLE app_user;
    /// GRANT SELECT ON profiles TO app_user;
    /// GRANT UPDATE (display_name) ON profiles TO app_user;
    /// ",
    /// )?;
    /// let profiles =
    ///     db.table_by_target(TargetName::new("profiles", false), IdentifierCase::AsWritten)?.unwrap();
    /// let column = |name| profiles.columns(&db).unwrap().find(|c| c.column_name() == name).unwrap();
    /// let held = profiles.privileges(db.role("app_user").unwrap(), &db)?;
    ///
    /// assert!(held.select.on_table());
    /// assert!(!held.update.on_table());
    /// assert!(held.update.on_column(column("display_name")));
    /// assert!(!held.update.on_column(column("is_admin")));
    /// assert!(!held.delete);
    /// # Ok(())
    /// # }
    /// ```
    fn privileges<'db>(
        &'db self,
        role: impl Into<ActingRole<'db, <Self::DB as DatabaseLike>::Role>>,
        database: &'db Self::DB,
    ) -> Result<TablePrivileges<&'db <Self::DB as DatabaseLike>::Column>, LookupError>
    where
        Self: 'db,
    {
        let holders: Vec<&<Self::DB as DatabaseLike>::Role> = match role.into() {
            ActingRole::Declared(role) if role.is_superuser() => {
                self.require_in_database(database)?;
                return Ok(TablePrivileges::all());
            }
            ActingRole::Declared(role) => privilege_holders(role, database).collect(),
            ActingRole::Public => Vec::new(),
        };
        let columns: Vec<&'db <Self::DB as DatabaseLike>::Column> =
            self.columns(database)?.collect();
        let names: Vec<(&str, bool)> = columns
            .iter()
            .map(|column| (column.column_name(), column.column_name_is_quoted()))
            .collect();
        let mut held = HeldPrivileges::new(&names);

        if let Some(owner) = self.owner(database)?
            && holders.iter().any(|holder| holder.stored_name() == owner)
        {
            for privilege in self.owner_privileges(database)? {
                held.take(privilege, None);
            }
        }
        for grant in self.grants(database)? {
            held.take_grant(grant, &holders, None, database);
        }
        let table: &<Self::DB as DatabaseLike>::Table = self.borrow();
        for grant in database.column_grants_on(table) {
            let granted: Vec<&<Self::DB as DatabaseLike>::Column> =
                grant.columns(table, database)?.collect();
            let covered: Vec<bool> = columns
                .iter()
                .map(|column| granted.iter().any(|granted| core::ptr::eq(*granted, *column)))
                .collect();
            held.take_grant(grant, &holders, Some(&covered), database);
        }
        Ok(held.answer(&columns))
    }

    /// Returns the privileges `role` may hold on this table as far as this
    /// source can tell, in the shape [`privileges`](Self::privileges)
    /// answers. A privilege missing here is one the source proves `role`
    /// lacks.
    ///
    /// A source holding the complete access control list, as a live catalog
    /// does, answers what [`privileges`](Self::privileges) answers. A parsed
    /// schema is open-world. A platform may grant privileges through defaults
    /// the statements never spell, so a privilege no statement granted may
    /// still be held, and only an explicit `REVOKE` shows that it is gone. A
    /// [`ParserDB`](crate::structs::ParserDB) table leaves a privilege out
    /// only when a table-level `REVOKE` of it names `role` itself, with no
    /// `GRANTED BY` or with `GRANTED BY` naming the table's
    /// [`owner`](Self::owner), the grantor of the privileges PostgreSQL
    /// creates for a table. It then keeps what
    /// [`privileges`](Self::privileges) finds `role` still holding, through a
    /// grant reaching it directly, through `PUBLIC` or through a role it
    /// inherits from, or through the owner's own entry. A `REVOKE` from
    /// `PUBLIC` or from a role `role` inherits from proves nothing about
    /// `role`, and neither does a column `REVOKE`, which leaves a table-level
    /// privilege in place. A superuser holds every privilege, so nothing is
    /// left out for one. For [`ActingRole::Public`] the role itself is
    /// `PUBLIC`.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold this table.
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
    /// CREATE TABLE profiles (id INT, display_name TEXT, is_admin BOOL);
    /// CREATE ROLE app_user;
    /// CREATE ROLE auditor;
    /// REVOKE UPDATE ON profiles FROM app_user;
    /// GRANT UPDATE (display_name) ON profiles TO app_user;
    /// ",
    /// )?;
    /// let profiles =
    ///     db.table_by_target(TargetName::new("profiles", false), IdentifierCase::AsWritten)?.unwrap();
    /// let column = |name| profiles.columns(&db).unwrap().find(|c| c.column_name() == name).unwrap();
    ///
    /// // No statement granted `auditor` anything, and none took anything away.
    /// let auditor = profiles.possible_privileges(db.role("auditor").unwrap(), &db)?;
    /// assert!(auditor.update.on_column(column("is_admin")));
    ///
    /// let app_user = profiles.possible_privileges(db.role("app_user").unwrap(), &db)?;
    /// assert!(app_user.update.on_column(column("display_name")));
    /// assert!(!app_user.update.on_column(column("is_admin")));
    /// assert!(app_user.delete);
    /// # Ok(())
    /// # }
    /// ```
    fn possible_privileges<'db>(
        &'db self,
        role: impl Into<ActingRole<'db, <Self::DB as DatabaseLike>::Role>>,
        database: &'db Self::DB,
    ) -> Result<TablePrivileges<&'db <Self::DB as DatabaseLike>::Column>, LookupError>
    where
        Self: 'db;
}

/// The tables naming `table` in an `INHERITS` list, as
/// [`TableLike::inheritors`] describes, read afresh.
///
/// # Errors
///
/// Returns the errors [`TableLike::inherits_from`] returns.
pub(crate) fn tables_inheriting<'db, DB: DatabaseLike>(
    database: &'db DB,
    table: &DB::Table,
) -> Result<Vec<&'db DB::Table>, LookupError> {
    let schema = table.table_schema();
    let name = table.table_name();
    let mut children = Vec::new();
    for candidate in database.tables_and_foreign_tables() {
        let mut parents = candidate.inherits_from(database)?;
        if parents.any(|parent| parent.table_schema() == schema && parent.table_name() == name) {
            children.push(candidate);
        }
    }
    Ok(children)
}

/// A walk from a table over those it extends, directly or through another,
/// depth first and reaching each table once.
struct ExtensionWalk<'db, DB: DatabaseLike> {
    database: &'db DB,
    reached: BTreeSet<&'db DB::Table>,
    pending: Vec<&'db DB::Table>,
}

impl<'db, DB: DatabaseLike> ExtensionWalk<'db, DB> {
    fn new(database: &'db DB, start: &'db DB::Table) -> Self {
        Self { database, reached: BTreeSet::new(), pending: vec![start] }
    }

    /// The next table not reached before, the start first.
    fn next_table(&mut self) -> Option<&'db DB::Table> {
        while let Some(table) = self.pending.pop() {
            if self.reached.insert(table) {
                return Some(table);
            }
        }
        None
    }

    /// Continues the walk with the tables `table` extends, answering whether
    /// it extends any.
    fn follow(&mut self, table: &'db DB::Table) -> Result<bool, LookupError> {
        let held = self.pending.len();
        self.pending.extend(table.extended_tables(self.database)?);
        self.pending[held..].reverse();
        Ok(self.pending.len() > held)
    }
}

/// The tables `table` extends, directly or through another, as
/// [`TableLike::ancestral_extended_tables`] describes, read afresh.
///
/// # Errors
///
/// Returns the errors [`TableLike::ancestral_extended_tables`] returns.
pub(crate) fn ancestral_extended_tables<'db, DB: DatabaseLike>(
    database: &'db DB,
    table: &'db DB::Table,
) -> Result<Vec<&'db DB::Table>, LookupError> {
    let mut walk = ExtensionWalk::new(database, table);
    while let Some(reached) = walk.next_table() {
        walk.follow(reached)?;
    }
    walk.reached.remove(table);
    Ok(walk.reached.into_iter().collect())
}

impl<T: TableLike> TableLike for &T
where
    Self: Borrow<<<T as TableLike>::DB as DatabaseLike>::Table>,
{
    type DB = T::DB;

    fn table_name(&self) -> &str {
        T::table_name(self)
    }

    fn table_name_is_quoted(&self) -> bool {
        T::table_name_is_quoted(self)
    }

    fn table_doc<'db>(&'db self, database: &'db Self::DB) -> Result<Option<&'db str>, LookupError>
    where
        Self: 'db,
    {
        T::table_doc(self, database)
    }

    fn table_schema(&self) -> Option<&str> {
        T::table_schema(self)
    }

    fn table_schema_is_quoted(&self) -> bool {
        T::table_schema_is_quoted(self)
    }

    fn is_unlogged(&self) -> bool {
        T::is_unlogged(self)
    }

    fn is_strict(&self) -> bool {
        T::is_strict(self)
    }

    fn is_without_rowid(&self) -> bool {
        T::is_without_rowid(self)
    }

    fn storage_parameters(&self) -> impl Iterator<Item = (Cow<'_, str>, Cow<'_, str>)> {
        T::storage_parameters(self)
    }

    fn storage_parameter(&self, name: &str) -> Option<Cow<'_, str>> {
        T::storage_parameter(self, name)
    }

    fn toast_storage_parameters(&self) -> impl Iterator<Item = (Cow<'_, str>, Cow<'_, str>)> {
        T::toast_storage_parameters(self)
    }

    fn toast_storage_parameter(&self, name: &str) -> Option<Cow<'_, str>> {
        T::toast_storage_parameter(self, name)
    }

    fn foreign_source<'db>(
        &self,
        database: &'db Self::DB,
    ) -> Result<Option<&'db ForeignTableSource>, LookupError> {
        T::foreign_source(self, database)
    }

    fn virtual_source<'db>(
        &self,
        database: &'db Self::DB,
    ) -> Result<Option<&'db VirtualTableSource>, LookupError> {
        T::virtual_source(self, database)
    }

    fn shadow_owner<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<Option<&'db <Self::DB as DatabaseLike>::Table>, LookupError>
    where
        Self: 'db,
    {
        T::shadow_owner(self, database)
    }

    fn table_id(&self, database: &Self::DB) -> Option<usize> {
        T::table_id(self, database)
    }

    fn columns<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<impl Iterator<Item = &'db <Self::DB as DatabaseLike>::Column>, LookupError>
    where
        Self: 'db,
    {
        T::columns(self, database)
    }

    fn local_columns<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<impl Iterator<Item = &'db <Self::DB as DatabaseLike>::Column>, LookupError>
    where
        Self: 'db,
    {
        T::local_columns(self, database)
    }

    fn inherits_from<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<impl Iterator<Item = &'db <Self::DB as DatabaseLike>::Table>, LookupError>
    where
        Self: 'db,
    {
        T::inherits_from(self, database)
    }

    fn inheritors<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<impl Iterator<Item = &'db <Self::DB as DatabaseLike>::Table>, LookupError>
    where
        Self: 'db,
    {
        T::inheritors(self, database)
    }

    fn partition_root<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<Option<&'db <Self::DB as DatabaseLike>::Table>, LookupError>
    where
        Self: 'db,
    {
        T::partition_root(self, database)
    }

    fn of_type<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<Option<&'db <Self::DB as DatabaseLike>::UserDefinedType>, LookupError>
    where
        Self: 'db,
    {
        T::of_type(self, database)
    }

    fn partition_strategy(&self) -> Option<PartitionStrategy> {
        T::partition_strategy(self)
    }

    fn partition_bound(&self) -> Option<PartitionBound> {
        T::partition_bound(self)
    }

    fn partitions<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<impl Iterator<Item = &'db <Self::DB as DatabaseLike>::Table>, LookupError>
    where
        Self: 'db,
    {
        T::partitions(self, database)
    }

    fn is_partition(&self, database: &Self::DB) -> Result<bool, LookupError> {
        T::is_partition(self, database)
    }

    fn is_partitioned(&self) -> bool {
        T::is_partitioned(self)
    }

    fn column_by_id<'db>(
        &'db self,
        column_id: usize,
        database: &'db Self::DB,
    ) -> Result<Option<&'db <Self::DB as DatabaseLike>::Column>, LookupError>
    where
        Self: 'db,
    {
        T::column_by_id(self, column_id, database)
    }

    fn column_id_by_name(
        &self,
        name: &str,
        database: &Self::DB,
        case: IdentifierCase,
    ) -> Result<Option<usize>, LookupError> {
        T::column_id_by_name(self, name, database, case)
    }

    fn column_name_by_id<'db>(
        &'db self,
        column_id: usize,
        database: &'db Self::DB,
    ) -> Result<Option<&'db str>, LookupError>
    where
        Self: 'db,
    {
        T::column_name_by_id(self, column_id, database)
    }

    fn has_row_level_security(&self, database: &Self::DB) -> Result<bool, LookupError> {
        T::has_row_level_security(self, database)
    }

    fn has_forced_row_level_security(&self, database: &Self::DB) -> Result<bool, LookupError> {
        T::has_forced_row_level_security(self, database)
    }

    fn replica_identity<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<ReplicaIdentity<'db, Self::DB>, LookupError>
    where
        Self: 'db,
    {
        T::replica_identity(self, database)
    }

    fn owner<'db>(&self, database: &'db Self::DB) -> Result<Option<&'db str>, LookupError> {
        T::owner(self, database)
    }

    fn extension<'db>(
        &self,
        database: &'db Self::DB,
    ) -> Result<Option<&'db <Self::DB as DatabaseLike>::Extension>, LookupError> {
        T::extension(self, database)
    }

    fn extension_privileges<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<impl Iterator<Item = ExtensionGrant<'db>>, LookupError> {
        T::extension_privileges(self, database)
    }

    fn owner_privileges<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<impl Iterator<Item = &'db sqlparser::ast::Action>, LookupError> {
        T::owner_privileges(self, database)
    }

    fn possible_privileges<'db>(
        &'db self,
        role: impl Into<ActingRole<'db, <Self::DB as DatabaseLike>::Role>>,
        database: &'db Self::DB,
    ) -> Result<TablePrivileges<&'db <Self::DB as DatabaseLike>::Column>, LookupError>
    where
        Self: 'db,
    {
        T::possible_privileges(self, role, database)
    }

    fn primary_key_columns<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<impl Iterator<Item = &'db <Self::DB as DatabaseLike>::Column>, LookupError>
    where
        Self: 'db,
    {
        T::primary_key_columns(self, database)
    }

    fn primary_key_column_ids(&self, database: &Self::DB) -> Result<Vec<usize>, LookupError> {
        T::primary_key_column_ids(self, database)
    }

    fn check_constraints<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<impl Iterator<Item = &'db <Self::DB as DatabaseLike>::CheckConstraint>, LookupError>
    where
        Self: 'db,
    {
        T::check_constraints(self, database)
    }

    fn unique_indices<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<impl Iterator<Item = &'db <Self::DB as DatabaseLike>::UniqueIndex>, LookupError>
    where
        Self: 'db,
    {
        T::unique_indices(self, database)
    }

    fn exclusion_indices<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<impl Iterator<Item = &'db <Self::DB as DatabaseLike>::ExclusionIndex>, LookupError>
    where
        Self: 'db,
    {
        T::exclusion_indices(self, database)
    }

    fn indices<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<impl Iterator<Item = &'db <Self::DB as DatabaseLike>::Index>, LookupError>
    where
        Self: 'db,
    {
        T::indices(self, database)
    }

    fn foreign_keys<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<impl Iterator<Item = &'db <Self::DB as DatabaseLike>::ForeignKey>, LookupError>
    where
        Self: 'db,
    {
        T::foreign_keys(self, database)
    }
}

#[cfg(test)]
mod tests {
    use sqlparser::dialect::GenericDialect;

    use super::*;
    use crate::{
        prelude::*,
        structs::{IdentifierCase, TargetName},
    };

    mod identifier_resolution {
        use sqlparser::{dialect::PostgreSqlDialect, parser::Parser};

        use super::*;

        fn parse_postgres(sql: &str) -> Result<ParserDB, crate::errors::Error> {
            let dialect = PostgreSqlDialect {};
            let statements = Parser::parse_sql(&dialect, sql)?;
            ParserDB::from_statements(statements, "test".to_string())
        }

        #[test]
        fn test_table_lookup_unquoted_identifier_is_case_insensitive() {
            let db = parse_postgres("CREATE TABLE Foo (id INT);").expect("Failed to parse SQL");

            assert!(
                db.table_by_target(TargetName::new("foo", false), IdentifierCase::AsWritten)
                    .expect("unambiguous lookup")
                    .is_some()
            );
            assert!(
                db.table_by_target(TargetName::new("FOO", false), IdentifierCase::AsWritten)
                    .expect("unambiguous lookup")
                    .is_some()
            );
            assert!(
                db.table_by_target(TargetName::new("foo", true), IdentifierCase::AsWritten)
                    .expect("unambiguous lookup")
                    .is_some()
            );
            assert!(
                db.table_by_target(TargetName::new("Foo", true), IdentifierCase::AsWritten)
                    .expect("unambiguous lookup")
                    .is_none()
            );
        }

        #[test]
        fn test_table_lookup_quoted_identifier_is_case_sensitive() {
            let db = parse_postgres("CREATE TABLE \"Foo\" (id INT);").expect("Failed to parse SQL");

            assert!(
                db.table_by_target(TargetName::new("Foo", true), IdentifierCase::AsWritten)
                    .expect("unambiguous lookup")
                    .is_some()
            );
            assert!(
                db.table_by_target(TargetName::new("foo", true), IdentifierCase::AsWritten)
                    .expect("unambiguous lookup")
                    .is_none()
            );
            assert!(
                db.table_by_target(TargetName::new("foo", false), IdentifierCase::AsWritten)
                    .expect("unambiguous lookup")
                    .is_none()
            );
            assert!(
                db.table_by_target(TargetName::new("FOO", false), IdentifierCase::AsWritten)
                    .expect("unambiguous lookup")
                    .is_none()
            );
        }

        #[test]
        fn test_column_lookup_respects_quoted_and_unquoted_rules() {
            let db = parse_postgres(
                "
                CREATE TABLE t (
                    Foo INT,
                    \"ColA\" INT
                );
                ",
            )
            .expect("Failed to parse SQL");
            let table = db
                .table_by_target(TargetName::new("t", false), IdentifierCase::AsWritten)
                .expect("unambiguous lookup")
                .expect("Table 't' should exist");

            // Unquoted column created as Foo resolves as lowercase identifier.
            assert!(
                table
                    .column("foo", &db, IdentifierCase::AsWritten)
                    .expect("column lookup")
                    .is_some()
            );
            assert!(
                table
                    .column("FOO", &db, IdentifierCase::AsWritten)
                    .expect("column lookup")
                    .is_some()
            );
            assert!(
                table
                    .column("\"foo\"", &db, IdentifierCase::AsWritten)
                    .expect("column lookup")
                    .is_some()
            );
            assert!(
                table
                    .column("\"Foo\"", &db, IdentifierCase::AsWritten)
                    .expect("column lookup")
                    .is_none()
            );

            // Quoted column keeps exact case.
            assert!(
                table
                    .column("\"ColA\"", &db, IdentifierCase::AsWritten)
                    .expect("column lookup")
                    .is_some()
            );
            assert!(
                table
                    .column("\"cola\"", &db, IdentifierCase::AsWritten)
                    .expect("column lookup")
                    .is_none()
            );
            assert!(
                table
                    .column("cola", &db, IdentifierCase::AsWritten)
                    .expect("column lookup")
                    .is_none()
            );
            assert!(
                table
                    .column("COLA", &db, IdentifierCase::AsWritten)
                    .expect("column lookup")
                    .is_none()
            );
        }
    }

    mod reference_impl {
        use super::*;

        #[test]
        fn test_all_methods() {
            let sql = "
                CREATE TABLE users (
                    id INT PRIMARY KEY,
                    name TEXT CHECK (length(name) > 0),
                    UNIQUE(name)
                );
            ";
            let db = ParserDB::parse(&GenericDialect {}, sql).expect("Failed to parse SQL");
            let table = db
                .table_by_target(TargetName::new("users", false), IdentifierCase::AsWritten)
                .expect("unambiguous lookup")
                .expect("Table not found");

            let table_ref = &table;

            assert_eq!(<&_ as TableLike>::table_name(table_ref), table.table_name());
            assert_eq!(<&_ as TableLike>::table_doc(table_ref, &db), table.table_doc(&db));
            assert_eq!(<&_ as TableLike>::table_schema(table_ref), table.table_schema());
            assert_eq!(<&_ as TableLike>::table_id(table_ref, &db), table.table_id(&db));

            assert_eq!(
                <&_ as TableLike>::columns(table_ref, &db).expect("columns on &T").count(),
                table.columns(&db).expect("columns").count()
            );
            assert_eq!(
                <&_ as TableLike>::column_by_id(table_ref, 0, &db)
                    .expect("column_by_id on &T")
                    .map(ColumnLike::column_name),
                table.column_by_id(0, &db).expect("column_by_id").map(ColumnLike::column_name)
            );
            assert_eq!(
                <&_ as TableLike>::primary_key_columns(table_ref, &db)
                    .expect("pk_columns on &T")
                    .count(),
                table.primary_key_columns(&db).expect("pk_columns").count()
            );
            assert_eq!(
                <&_ as TableLike>::check_constraints(table_ref, &db)
                    .expect("check_constraints on &T")
                    .count(),
                table.check_constraints(&db).expect("check_constraints").count()
            );
            assert_eq!(
                <&_ as TableLike>::unique_indices(table_ref, &db)
                    .expect("unique_indices on &T")
                    .count(),
                table.unique_indices(&db).expect("unique_indices").count()
            );
            assert_eq!(
                <&_ as TableLike>::foreign_keys(table_ref, &db)
                    .expect("foreign_keys on &T")
                    .count(),
                table.foreign_keys(&db).expect("foreign_keys").count()
            );
            assert_eq!(
                <&_ as TableLike>::schema_fingerprint(table_ref, &db),
                table.schema_fingerprint(&db)
            );
            assert!(
                <&_ as TableLike>::owner_privileges(table_ref, &db)
                    .expect("owner_privileges on &T")
                    .eq(table.owner_privileges(&db).expect("owner_privileges"))
            );
        }

        #[test]
        fn test_dependent_tables() {
            let sql = "
                CREATE TABLE parent (id INT PRIMARY KEY);
                CREATE TABLE child (id INT PRIMARY KEY, parent_id INT, FOREIGN KEY (parent_id) REFERENCES parent(id));
            ";
            let db = ParserDB::parse(&GenericDialect {}, sql).expect("Failed to parse SQL");
            let parent = db
                .table_by_target(TargetName::new("parent", false), IdentifierCase::AsWritten)
                .expect("unambiguous lookup")
                .expect("Parent not found");
            let child = db
                .table_by_target(TargetName::new("child", false), IdentifierCase::AsWritten)
                .expect("unambiguous lookup")
                .expect("Child not found");

            let parent_ref = &parent;

            // calling dependent_tables on &parent
            // parent has 'child' depending on it
            let deps: Vec<_> = <&_ as TableLike>::dependent_tables(parent_ref, &db)
                .expect("dependent_tables on &T")
                .map(TableLike::table_name)
                .collect();
            assert!(deps.contains(&"child"));
            assert!(!deps.contains(&"parent"));

            // calling on &child - nothing depends on child
            let child_ref = &child;
            let child_deps: Vec<_> = <&_ as TableLike>::dependent_tables(child_ref, &db)
                .expect("dependent_tables on &T")
                .map(TableLike::table_name)
                .collect();
            assert_eq!(child_deps, Vec::<&str>::new());
        }

        #[test]
        fn test_table_id_matches_global_table_ordering() {
            let sql = "
                CREATE SCHEMA z_schema;
                CREATE SCHEMA a_schema;
                CREATE TABLE z_schema.table_z (id INT PRIMARY KEY);
                CREATE TABLE table_without_schema (id INT PRIMARY KEY);
                CREATE TABLE a_schema.table_a (id INT PRIMARY KEY);
            ";
            let db = ParserDB::parse(&GenericDialect {}, sql).expect("Failed to parse SQL");

            for (expected_id, table) in db.tables().enumerate() {
                assert_eq!(table.table_id(&db), Some(expected_id));
                assert_eq!(table.table_id(&db), db.table_id(table));
                assert_eq!(db.table_by_id(expected_id), Some(table));
            }

            assert_eq!(db.table_by_id(db.number_of_tables()), None);
        }

        #[test]
        fn test_column_id_matches_table_column_ordering() {
            let sql = "
                CREATE TABLE users (
                    id INT PRIMARY KEY,
                    name TEXT,
                    age INT
                );
            ";
            let db = ParserDB::parse(&GenericDialect {}, sql).expect("Failed to parse SQL");
            let table = db
                .table_by_target(TargetName::new("users", false), IdentifierCase::AsWritten)
                .expect("unambiguous lookup")
                .expect("Table not found");

            for (expected_id, column) in table.columns(&db).expect("columns").enumerate() {
                assert_eq!(column.column_id(&db).expect("column_id"), Some(expected_id));
                assert_eq!(
                    table.column_by_id(expected_id, &db).expect("column_by_id"),
                    Some(column)
                );
            }

            assert_eq!(
                table
                    .column_by_id(table.number_of_columns(&db).expect("number_of_columns"), &db)
                    .expect("column_by_id"),
                None
            );
        }
    }

    mod schema_fingerprint {
        use super::*;

        #[test]
        fn test_determinism() {
            let sql = "CREATE TABLE users (id INT PRIMARY KEY, name TEXT);";
            let db_a = ParserDB::parse(&GenericDialect {}, sql).expect("parse A");
            let db_b = ParserDB::parse(&GenericDialect {}, sql).expect("parse B");

            let table_a = db_a
                .table_by_target(TargetName::new("users", false), IdentifierCase::AsWritten)
                .expect("unambiguous lookup")
                .unwrap();
            let table_b = db_b
                .table_by_target(TargetName::new("users", false), IdentifierCase::AsWritten)
                .expect("unambiguous lookup")
                .unwrap();

            assert_eq!(table_a.schema_fingerprint(&db_a), table_b.schema_fingerprint(&db_b));
        }

        #[test]
        fn test_sensitivity_column_order() {
            let sql_a = "CREATE TABLE users (id INT PRIMARY KEY, name TEXT);";
            let sql_b = "CREATE TABLE users (name TEXT, id INT PRIMARY KEY);";

            let db_a = ParserDB::parse(&GenericDialect {}, sql_a).expect("parse A");
            let db_b = ParserDB::parse(&GenericDialect {}, sql_b).expect("parse B");

            let fp_a = db_a
                .table_by_target(TargetName::new("users", false), IdentifierCase::AsWritten)
                .expect("unambiguous lookup")
                .unwrap()
                .schema_fingerprint(&db_a)
                .expect("fingerprint");
            let fp_b = db_b
                .table_by_target(TargetName::new("users", false), IdentifierCase::AsWritten)
                .expect("unambiguous lookup")
                .unwrap()
                .schema_fingerprint(&db_b)
                .expect("fingerprint");

            assert_ne!(fp_a, fp_b);
        }

        #[test]
        fn test_sensitivity_column_type() {
            let sql_a = "CREATE TABLE users (id INT PRIMARY KEY, score INT);";
            let sql_b = "CREATE TABLE users (id INT PRIMARY KEY, score TEXT);";

            let db_a = ParserDB::parse(&GenericDialect {}, sql_a).expect("parse A");
            let db_b = ParserDB::parse(&GenericDialect {}, sql_b).expect("parse B");

            let fp_a = db_a
                .table_by_target(TargetName::new("users", false), IdentifierCase::AsWritten)
                .expect("unambiguous lookup")
                .unwrap()
                .schema_fingerprint(&db_a)
                .expect("fingerprint");
            let fp_b = db_b
                .table_by_target(TargetName::new("users", false), IdentifierCase::AsWritten)
                .expect("unambiguous lookup")
                .unwrap()
                .schema_fingerprint(&db_b)
                .expect("fingerprint");

            assert_ne!(fp_a, fp_b);
        }

        #[test]
        fn test_sensitivity_pk_membership() {
            let sql_a = "CREATE TABLE users (id INT PRIMARY KEY, ext_id INT, name TEXT);";
            let sql_b = "CREATE TABLE users (id INT, ext_id INT PRIMARY KEY, name TEXT);";

            let db_a = ParserDB::parse(&GenericDialect {}, sql_a).expect("parse A");
            let db_b = ParserDB::parse(&GenericDialect {}, sql_b).expect("parse B");

            let fp_a = db_a
                .table_by_target(TargetName::new("users", false), IdentifierCase::AsWritten)
                .expect("unambiguous lookup")
                .unwrap()
                .schema_fingerprint(&db_a)
                .expect("fingerprint");
            let fp_b = db_b
                .table_by_target(TargetName::new("users", false), IdentifierCase::AsWritten)
                .expect("unambiguous lookup")
                .unwrap()
                .schema_fingerprint(&db_b)
                .expect("fingerprint");

            assert_ne!(fp_a, fp_b);
        }

        #[test]
        fn test_sensitivity_table_name() {
            let sql = "
                CREATE TABLE users (id INT PRIMARY KEY, name TEXT);
                CREATE TABLE users_archive (id INT PRIMARY KEY, name TEXT);
            ";
            let db = ParserDB::parse(&GenericDialect {}, sql).expect("parse");

            let fp_users = db
                .table_by_target(TargetName::new("users", false), IdentifierCase::AsWritten)
                .expect("unambiguous lookup")
                .unwrap()
                .schema_fingerprint(&db)
                .expect("fingerprint");
            let fp_archive = db
                .table_by_target(TargetName::new("users_archive", false), IdentifierCase::AsWritten)
                .expect("unambiguous lookup")
                .unwrap()
                .schema_fingerprint(&db)
                .expect("fingerprint");

            assert_ne!(fp_users, fp_archive);
        }

        #[test]
        fn test_sensitivity_nullability() {
            let sql_a = "CREATE TABLE users (id INT PRIMARY KEY, name TEXT NOT NULL);";
            let sql_b = "CREATE TABLE users (id INT PRIMARY KEY, name TEXT);";

            let db_a = ParserDB::parse(&GenericDialect {}, sql_a).expect("parse A");
            let db_b = ParserDB::parse(&GenericDialect {}, sql_b).expect("parse B");

            let fp_a = db_a
                .table_by_target(TargetName::new("users", false), IdentifierCase::AsWritten)
                .expect("unambiguous lookup")
                .unwrap()
                .schema_fingerprint(&db_a)
                .expect("fingerprint");
            let fp_b = db_b
                .table_by_target(TargetName::new("users", false), IdentifierCase::AsWritten)
                .expect("unambiguous lookup")
                .unwrap()
                .schema_fingerprint(&db_b)
                .expect("fingerprint");

            assert_ne!(fp_a, fp_b);
        }

        #[test]
        fn test_truncation_fingerprint128() {
            let sql = "CREATE TABLE users (id INT PRIMARY KEY, name TEXT);";
            let db = ParserDB::parse(&GenericDialect {}, sql).expect("parse");
            let fp = db
                .table_by_target(TargetName::new("users", false), IdentifierCase::AsWritten)
                .expect("unambiguous lookup")
                .unwrap()
                .schema_fingerprint(&db)
                .expect("fingerprint");

            let full = fp.fingerprint256();
            let truncated = fp.fingerprint128();
            assert_eq!(&full[..16], &truncated);
        }

        #[test]
        fn test_truncation_fingerprint64() {
            let sql = "CREATE TABLE users (id INT PRIMARY KEY, name TEXT);";
            let db = ParserDB::parse(&GenericDialect {}, sql).expect("parse");
            let fp = db
                .table_by_target(TargetName::new("users", false), IdentifierCase::AsWritten)
                .expect("unambiguous lookup")
                .unwrap()
                .schema_fingerprint(&db)
                .expect("fingerprint");

            let full = fp.fingerprint256();
            let expected = u64::from_be_bytes(full[..8].try_into().unwrap());
            assert_eq!(fp.fingerprint64(), expected);
        }

        #[test]
        fn test_comparability() {
            let sql = "CREATE TABLE users (id INT PRIMARY KEY, name TEXT);";
            let db = ParserDB::parse(&GenericDialect {}, sql).expect("parse");

            let fp_a = db
                .table_by_target(TargetName::new("users", false), IdentifierCase::AsWritten)
                .expect("unambiguous lookup")
                .unwrap()
                .schema_fingerprint(&db)
                .expect("fingerprint");
            let fp_b = db
                .table_by_target(TargetName::new("users", false), IdentifierCase::AsWritten)
                .expect("unambiguous lookup")
                .unwrap()
                .schema_fingerprint(&db)
                .expect("fingerprint");

            assert!(fp_a.is_comparable_to(&fp_b));
        }

        #[test]
        fn test_hex_length() {
            let sql = "CREATE TABLE users (id INT PRIMARY KEY, name TEXT);";
            let db = ParserDB::parse(&GenericDialect {}, sql).expect("parse");
            let fp = db
                .table_by_target(TargetName::new("users", false), IdentifierCase::AsWritten)
                .expect("unambiguous lookup")
                .unwrap()
                .schema_fingerprint(&db)
                .expect("fingerprint");

            let hex = fp.to_hex();
            assert_eq!(hex.len(), 64);
            assert!(hex.chars().all(|c| c.is_ascii_hexdigit()));
        }

        #[test]
        fn test_version() {
            let sql = "CREATE TABLE users (id INT PRIMARY KEY, name TEXT);";
            let db = ParserDB::parse(&GenericDialect {}, sql).expect("parse");
            let fp = db
                .table_by_target(TargetName::new("users", false), IdentifierCase::AsWritten)
                .expect("unambiguous lookup")
                .unwrap()
                .schema_fingerprint(&db)
                .expect("fingerprint");

            assert_eq!(fp.canonicalization_version(), 1);
        }

        #[test]
        fn test_golden_vector() {
            let sql = "CREATE TABLE users (id INT PRIMARY KEY, name TEXT);";
            let db = ParserDB::parse(&GenericDialect {}, sql).expect("parse");
            let fp = db
                .table_by_target(TargetName::new("users", false), IdentifierCase::AsWritten)
                .expect("unambiguous lookup")
                .unwrap()
                .schema_fingerprint(&db)
                .expect("fingerprint");

            // Pin the hex digest so any encoding change is caught.
            let hex = fp.to_hex();
            assert_eq!(
                hex, "961dddeb22561e74e0e58c55b43afd875c5eb6b1b030facb48ec1237acf6f9d3",
                "Golden vector mismatch — the fingerprint encoding has changed!"
            );
        }

        #[test]
        fn test_display_format() {
            let sql = "CREATE TABLE users (id INT PRIMARY KEY, name TEXT);";
            let db = ParserDB::parse(&GenericDialect {}, sql).expect("parse");
            let fp = db
                .table_by_target(TargetName::new("users", false), IdentifierCase::AsWritten)
                .expect("unambiguous lookup")
                .unwrap()
                .schema_fingerprint(&db)
                .expect("fingerprint");

            let display = format!("{fp}");
            // Format: "<algorithm>:v<canonicalization_version>:p<profile_id>:
            // <hex>"
            assert!(display.starts_with("sha2-256:v1:p1:"));
            assert!(display.ends_with(&fp.to_hex()));
            // "sha2-256" (8) + ":" + "v1" (2) + ":" + "p1" (2) + ":" + 64 hex
            // chars
            assert_eq!(display.len(), 8 + 1 + 2 + 1 + 2 + 1 + 64);
        }

        #[test]
        fn test_sensitivity_schema_name() {
            let sql = "
                CREATE SCHEMA schema_a;
                CREATE SCHEMA schema_b;
                CREATE TABLE schema_a.users (id INT PRIMARY KEY, name TEXT);
                CREATE TABLE schema_b.users (id INT PRIMARY KEY, name TEXT);
            ";
            let db = ParserDB::parse(&GenericDialect {}, sql).expect("parse");

            let fp_a = db
                .table_by_target(
                    TargetName::new("users", false).with_schema("schema_a", false),
                    IdentifierCase::AsWritten,
                )
                .expect("unambiguous lookup")
                .unwrap()
                .schema_fingerprint(&db)
                .expect("fingerprint");
            let fp_b = db
                .table_by_target(
                    TargetName::new("users", false).with_schema("schema_b", false),
                    IdentifierCase::AsWritten,
                )
                .expect("unambiguous lookup")
                .unwrap()
                .schema_fingerprint(&db)
                .expect("fingerprint");

            assert_ne!(fp_a, fp_b);
        }

        #[test]
        fn test_type_canonicalization() {
            // VARCHAR and TEXT both map to STRING, so these tables should
            // produce the same fingerprint.
            let sql_a = "CREATE TABLE t (id INT PRIMARY KEY, val VARCHAR);";
            let sql_b = "CREATE TABLE t (id INT PRIMARY KEY, val TEXT);";

            let db_a = ParserDB::parse(&GenericDialect {}, sql_a).expect("parse A");
            let db_b = ParserDB::parse(&GenericDialect {}, sql_b).expect("parse B");

            let fp_a = db_a
                .table_by_target(TargetName::new("t", false), IdentifierCase::AsWritten)
                .expect("unambiguous lookup")
                .unwrap()
                .schema_fingerprint(&db_a)
                .expect("fingerprint");
            let fp_b = db_b
                .table_by_target(TargetName::new("t", false), IdentifierCase::AsWritten)
                .expect("unambiguous lookup")
                .unwrap()
                .schema_fingerprint(&db_b)
                .expect("fingerprint");

            assert_eq!(fp_a, fp_b);
        }

        #[test]
        fn test_no_primary_key() {
            let sql = "CREATE TABLE t (id INT, name TEXT);";
            let db = ParserDB::parse(&GenericDialect {}, sql).expect("parse");
            let fp = db
                .table_by_target(TargetName::new("t", false), IdentifierCase::AsWritten)
                .expect("unambiguous lookup")
                .unwrap()
                .schema_fingerprint(&db)
                .expect("fingerprint");

            // Should produce a valid fingerprint with 64 hex chars.
            assert_eq!(fp.to_hex().len(), 64);
            assert_eq!(fp.canonicalization_version(), 1);
        }

        #[test]
        fn test_eq_hash_contract() {
            use std::hash::{DefaultHasher, Hash, Hasher};

            let sql = "CREATE TABLE users (id INT PRIMARY KEY, name TEXT);";
            let db = ParserDB::parse(&GenericDialect {}, sql).expect("parse");

            let fp_a = db
                .table_by_target(TargetName::new("users", false), IdentifierCase::AsWritten)
                .expect("unambiguous lookup")
                .unwrap()
                .schema_fingerprint(&db)
                .expect("fingerprint");
            let fp_b = db
                .table_by_target(TargetName::new("users", false), IdentifierCase::AsWritten)
                .expect("unambiguous lookup")
                .unwrap()
                .schema_fingerprint(&db)
                .expect("fingerprint");

            assert_eq!(fp_a, fp_b);

            let hash_of = |fp: &crate::structs::SchemaFingerprint| {
                let mut h = DefaultHasher::new();
                fp.hash(&mut h);
                h.finish()
            };

            assert_eq!(hash_of(&fp_a), hash_of(&fp_b));
        }

        // ---------------------------------------------------------------
        // Spec §10.1 envelope-layout tests (audit §3, P-04 / P-05).
        //
        // These tests pin the canonical byte layout of the v1 envelope so
        // that any future encoding drift is caught before SHA-256 hides it.
        // ---------------------------------------------------------------

        /// Inline-construct the canonical bytes for `users(id INT PRIMARY KEY,
        /// name TEXT)` per FINGERPRINT_SPEC §10.1 and assert that
        /// SHA-256 of those bytes equals `schema_fingerprint(...).
        /// fingerprint256()`.
        ///
        /// Envelope:
        ///   bytes[4]  magic = "SFP1"
        ///   u16       canonicalization_version (big-endian)
        ///   u16       profile_id               (big-endian)
        ///   str       schema_name_norm         (u32 BE length, then bytes)
        ///   str       table_name_norm
        ///   u32       column_count
        ///   repeat:
        ///     u32   ordinal
        ///     str   column_name_norm
        ///     str   canonical_type_token
        ///     u8    nullable_flag
        ///     u8    generated_flag
        ///   u32       pk_count
        ///   repeat:
        ///     u32   pk_ordinal
        #[test]
        fn test_envelope_layout_spec_10_1() {
            use sha2::{Digest, Sha256};

            let sql = "CREATE TABLE users (id INT PRIMARY KEY, name TEXT);";
            let db = ParserDB::parse(&GenericDialect {}, sql).expect("parse");
            let fp = db
                .table_by_target(TargetName::new("users", false), IdentifierCase::AsWritten)
                .expect("unambiguous lookup")
                .unwrap()
                .schema_fingerprint(&db)
                .expect("fingerprint");

            let mut buf: Vec<u8> = Vec::new();
            buf.extend_from_slice(b"SFP1");
            buf.extend_from_slice(&1u16.to_be_bytes()); // canonicalization_version
            buf.extend_from_slice(&1u16.to_be_bytes()); // profile_id

            // schema_name_norm = "" (no schema qualifier)
            buf.extend_from_slice(&0u32.to_be_bytes());

            // table_name_norm = "users"
            buf.extend_from_slice(&5u32.to_be_bytes());
            buf.extend_from_slice(b"users");

            // column_count = 2
            buf.extend_from_slice(&2u32.to_be_bytes());

            // col 0: id INT PRIMARY KEY (nullable=0, generated=0)
            buf.extend_from_slice(&0u32.to_be_bytes());
            buf.extend_from_slice(&2u32.to_be_bytes());
            buf.extend_from_slice(b"id");
            buf.extend_from_slice(&3u32.to_be_bytes());
            buf.extend_from_slice(b"INT");
            buf.push(0); // nullable
            buf.push(0); // generated

            // col 1: name TEXT (nullable=1, generated=0)
            buf.extend_from_slice(&1u32.to_be_bytes());
            buf.extend_from_slice(&4u32.to_be_bytes());
            buf.extend_from_slice(b"name");
            buf.extend_from_slice(&6u32.to_be_bytes());
            buf.extend_from_slice(b"STRING");
            buf.push(1); // nullable
            buf.push(0); // generated

            // pk_count = 1, pk_ordinal = 0
            buf.extend_from_slice(&1u32.to_be_bytes());
            buf.extend_from_slice(&0u32.to_be_bytes());

            let expected: [u8; 32] = Sha256::digest(&buf).into();
            assert_eq!(
                fp.fingerprint256(),
                expected,
                "fingerprint encoding diverges from FINGERPRINT_SPEC §10.1"
            );
        }

        /// `is_generated` participates in the envelope: SERIAL and plain INT
        /// produce the same canonical type token (`INT`) and the same
        /// nullability (NOT NULL — both are primary keys), so the only field
        /// distinguishing them is `generated_flag`. Their fingerprints MUST
        /// therefore differ. (Audit §3.3.)
        #[test]
        fn test_sensitivity_generated_flag() {
            let sql_serial = "CREATE TABLE users (id SERIAL PRIMARY KEY, name TEXT);";
            let sql_plain = "CREATE TABLE users (id INT PRIMARY KEY, name TEXT);";

            let db_serial = ParserDB::parse(&GenericDialect {}, sql_serial).expect("parse serial");
            let db_plain = ParserDB::parse(&GenericDialect {}, sql_plain).expect("parse plain");

            let fp_serial = db_serial
                .table_by_target(TargetName::new("users", false), IdentifierCase::AsWritten)
                .expect("unambiguous lookup")
                .unwrap()
                .schema_fingerprint(&db_serial)
                .expect("fingerprint");
            let fp_plain = db_plain
                .table_by_target(TargetName::new("users", false), IdentifierCase::AsWritten)
                .expect("unambiguous lookup")
                .unwrap()
                .schema_fingerprint(&db_plain)
                .expect("fingerprint");

            assert_ne!(fp_serial, fp_plain, "generated/identity flag must affect the fingerprint");
        }

        /// A `pg_catalog`-qualified builtin and `bpchar` fingerprint as the
        /// family [`DataTypeLike::scalar_family`] answers, so each spelling of
        /// one type yields one fingerprint.
        #[test]
        fn test_type_spellings_of_one_family_fingerprint_alike() {
            let fingerprint = |sql: &str| {
                let db = ParserDB::parse(&sqlparser::dialect::PostgreSqlDialect {}, sql)
                    .expect("the table parses");
                db.table_by_target(TargetName::new("t", false), IdentifierCase::AsWritten)
                    .expect("unambiguous lookup")
                    .expect("the DDL declares the table")
                    .schema_fingerprint(&db)
                    .expect("fingerprint")
            };
            assert_eq!(
                fingerprint(
                    "CREATE TABLE t (a pg_catalog.timestamptz, b pg_catalog.int4, c bpchar);"
                ),
                fingerprint("CREATE TABLE t (a timestamptz, b int4, c char(3));"),
            );
        }

        // ---------------------------------------------------------------
        // Spec §12 envelope-aware comparability tests (audit §7, P-13).
        //
        // Two fingerprints are comparable only if their (algorithm_id,
        // canonicalization_version, profile_id) triple matches. Equality
        // requires comparability AND digest match — comparing across
        // envelopes is a category error.
        // ---------------------------------------------------------------

        /// MIG-001: identical digest under different `canonicalization_version`
        /// values is not comparable and not equal.
        #[test]
        fn test_mig_001_canonicalization_version_mismatch() {
            use crate::structs::{SchemaFingerprint, fingerprint::AlgorithmId};

            let digest = [0u8; 32];
            let fp_v1 = SchemaFingerprint::new(AlgorithmId::Sha2_256, 1, 1, digest);
            let fp_v2 = SchemaFingerprint::new(AlgorithmId::Sha2_256, 2, 1, digest);

            assert!(
                !fp_v1.is_comparable_to(&fp_v2),
                "different canonicalization_version must not be comparable",
            );
            assert_ne!(
                fp_v1, fp_v2,
                "PartialEq must require comparability — cross-version equality is a category error",
            );
        }

        /// MIG-002: identical digest under different `profile_id` values is
        /// not comparable and not equal.
        #[test]
        fn test_mig_002_profile_id_mismatch() {
            use crate::structs::{SchemaFingerprint, fingerprint::AlgorithmId};

            let digest = [0u8; 32];
            let fp_p1 = SchemaFingerprint::new(AlgorithmId::Sha2_256, 1, 1, digest);
            let fp_p2 = SchemaFingerprint::new(AlgorithmId::Sha2_256, 1, 2, digest);

            assert!(!fp_p1.is_comparable_to(&fp_p2), "different profile_id must not be comparable");
            assert_ne!(
                fp_p1, fp_p2,
                "PartialEq must require comparability — cross-profile equality is a category error",
            );
        }

        /// MIG-003: identical digest under different `algorithm_id` values is
        /// not comparable and not equal.
        #[test]
        fn test_mig_003_algorithm_id_mismatch() {
            use crate::structs::{SchemaFingerprint, fingerprint::AlgorithmId};

            let digest = [0u8; 32];
            let fp_sha2 = SchemaFingerprint::new(AlgorithmId::Sha2_256, 1, 1, digest);
            let fp_sha3 = SchemaFingerprint::new(AlgorithmId::Sha3_256, 1, 1, digest);

            assert!(
                !fp_sha2.is_comparable_to(&fp_sha3),
                "different algorithm_id must not be comparable",
            );
            assert_ne!(
                fp_sha2, fp_sha3,
                "PartialEq must require comparability — cross-algorithm equality is a category error",
            );
        }

        /// Envelope accessors expose the metadata used for comparability.
        #[test]
        fn test_envelope_accessors() {
            use crate::structs::fingerprint::AlgorithmId;

            let sql = "CREATE TABLE users (id INT PRIMARY KEY, name TEXT);";
            let db = ParserDB::parse(&GenericDialect {}, sql).expect("parse");
            let fp = db
                .table_by_target(TargetName::new("users", false), IdentifierCase::AsWritten)
                .expect("unambiguous lookup")
                .unwrap()
                .schema_fingerprint(&db)
                .expect("fingerprint");

            assert_eq!(fp.algorithm_id(), AlgorithmId::Sha2_256);
            assert_eq!(fp.canonicalization_version(), 1);
            assert_eq!(fp.profile_id(), 1);
        }

        /// `TableLike::schema_fingerprint` must propagate the validator's
        /// errors (audit §4, P-12). This test pins the API shape: the
        /// return type is `Result<SchemaFingerprint, FingerprintError>`.
        /// For a well-formed table it must return `Ok`.
        #[test]
        fn test_schema_fingerprint_is_fallible() {
            use crate::structs::{SchemaFingerprint, fingerprint::FingerprintError};

            let sql = "CREATE TABLE users (id INT PRIMARY KEY, name TEXT);";
            let db = ParserDB::parse(&GenericDialect {}, sql).expect("parse");
            let table = db
                .table_by_target(TargetName::new("users", false), IdentifierCase::AsWritten)
                .expect("unambiguous lookup")
                .unwrap();

            let fp_result: Result<SchemaFingerprint, FingerprintError> =
                table.schema_fingerprint(&db);
            assert!(fp_result.is_ok(), "well-formed table must produce a fingerprint");
        }

        /// SEN-007 (audit §8): composite-PK column order matters. Two
        /// tables with identical columns but PK declared as `(a, b)` vs
        /// `(b, a)` produce PK-ordinal lists `[0, 1]` vs `[1, 0]` and so
        /// must yield distinct fingerprints. This regression-guards any
        /// future "sort PK ordinals for stability" refactor that would
        /// silently collapse the two.
        #[test]
        fn test_sen_007_pk_order_sensitivity() {
            let sql_ab = "CREATE TABLE t (a INT, b INT, PRIMARY KEY (a, b));";
            let sql_ba = "CREATE TABLE t (a INT, b INT, PRIMARY KEY (b, a));";

            let db_ab = ParserDB::parse(&GenericDialect {}, sql_ab).expect("parse ab");
            let db_ba = ParserDB::parse(&GenericDialect {}, sql_ba).expect("parse ba");

            let fp_ab = db_ab
                .table_by_target(TargetName::new("t", false), IdentifierCase::AsWritten)
                .expect("unambiguous lookup")
                .unwrap()
                .schema_fingerprint(&db_ab)
                .expect("fingerprint");
            let fp_ba = db_ba
                .table_by_target(TargetName::new("t", false), IdentifierCase::AsWritten)
                .expect("unambiguous lookup")
                .unwrap()
                .schema_fingerprint(&db_ba)
                .expect("fingerprint");

            assert_ne!(fp_ab, fp_ba, "composite-PK declaration order must affect the fingerprint");
        }

        // ---------------------------------------------------------------
        // Audit §10 conformance gap fill (Step 7).
        //
        // These tests close the §13 conformance matrix entries listed
        // in the audit as "No" or "Partial" and that don't require
        // a CI-matrix harness or a second `DatabaseLike` impl. With the
        // earlier steps in place they all pass against the current
        // encoding; their role is regression coverage.
        //
        // Out-of-scope here (require external infrastructure — see
        // TODO block at the end of this module):
        //   • DET-002 (cross-process)
        //   • DET-003 (cross-platform)
        //   • DET-004 (cross-toolchain)
        //   • DIFF-001 (parser vs DB-introspection parity)
        //   • COL-001 (1 M random corpus collision smoke)
        // ---------------------------------------------------------------

        /// INV-003: source-statement order does not affect any individual
        /// table's fingerprint. Reordering `CREATE TABLE` statements
        /// rearranges the database's table iteration but each per-table
        /// digest depends only on that table's own canonical model.
        #[test]
        fn test_inv_003_source_ordering_invariance() {
            let sql_a = "
                CREATE TABLE t1 (id INT PRIMARY KEY, name TEXT);
                CREATE TABLE t2 (id INT PRIMARY KEY, value INT);
                CREATE TABLE t3 (id INT, x TEXT);
            ";
            let sql_b = "
                CREATE TABLE t3 (id INT, x TEXT);
                CREATE TABLE t1 (id INT PRIMARY KEY, name TEXT);
                CREATE TABLE t2 (id INT PRIMARY KEY, value INT);
            ";

            let db_a = ParserDB::parse(&GenericDialect {}, sql_a).expect("parse A");
            let db_b = ParserDB::parse(&GenericDialect {}, sql_b).expect("parse B");

            for name in ["t1", "t2", "t3"] {
                let fp_a = db_a
                    .table_by_target(TargetName::new(name, false), IdentifierCase::AsWritten)
                    .expect("unambiguous lookup")
                    .unwrap()
                    .schema_fingerprint(&db_a)
                    .expect("fingerprint");
                let fp_b = db_b
                    .table_by_target(TargetName::new(name, false), IdentifierCase::AsWritten)
                    .expect("unambiguous lookup")
                    .unwrap()
                    .schema_fingerprint(&db_b)
                    .expect("fingerprint");
                assert_eq!(fp_a, fp_b, "fingerprint for `{name}` must be source-order-invariant");
            }
        }

        /// SEN-001a: adding a column changes the fingerprint.
        #[test]
        fn test_sen_001_column_add_changes_fingerprint() {
            let sql_a = "CREATE TABLE users (id INT PRIMARY KEY, name TEXT);";
            let sql_b = "CREATE TABLE users (id INT PRIMARY KEY, name TEXT, email TEXT);";

            let db_a = ParserDB::parse(&GenericDialect {}, sql_a).expect("parse A");
            let db_b = ParserDB::parse(&GenericDialect {}, sql_b).expect("parse B");

            let fp_a = db_a
                .table_by_target(TargetName::new("users", false), IdentifierCase::AsWritten)
                .expect("unambiguous lookup")
                .unwrap()
                .schema_fingerprint(&db_a)
                .expect("fingerprint");
            let fp_b = db_b
                .table_by_target(TargetName::new("users", false), IdentifierCase::AsWritten)
                .expect("unambiguous lookup")
                .unwrap()
                .schema_fingerprint(&db_b)
                .expect("fingerprint");

            assert_ne!(fp_a, fp_b, "adding a column must change the fingerprint");
        }

        /// SEN-001b: dropping a column changes the fingerprint.
        #[test]
        fn test_sen_001_column_drop_changes_fingerprint() {
            let sql_a = "CREATE TABLE users (id INT PRIMARY KEY, name TEXT, email TEXT);";
            let sql_b = "CREATE TABLE users (id INT PRIMARY KEY, name TEXT);";

            let db_a = ParserDB::parse(&GenericDialect {}, sql_a).expect("parse A");
            let db_b = ParserDB::parse(&GenericDialect {}, sql_b).expect("parse B");

            let fp_a = db_a
                .table_by_target(TargetName::new("users", false), IdentifierCase::AsWritten)
                .expect("unambiguous lookup")
                .unwrap()
                .schema_fingerprint(&db_a)
                .expect("fingerprint");
            let fp_b = db_b
                .table_by_target(TargetName::new("users", false), IdentifierCase::AsWritten)
                .expect("unambiguous lookup")
                .unwrap()
                .schema_fingerprint(&db_b)
                .expect("fingerprint");

            assert_ne!(fp_a, fp_b, "dropping a column must change the fingerprint");
        }

        /// SEN-002: renaming a column (with type and position unchanged)
        /// changes the fingerprint, because column names participate in
        /// the canonical encoding.
        #[test]
        fn test_sen_002_column_rename_changes_fingerprint() {
            let sql_a = "CREATE TABLE users (id INT PRIMARY KEY, name TEXT);";
            let sql_b = "CREATE TABLE users (id INT PRIMARY KEY, full_name TEXT);";

            let db_a = ParserDB::parse(&GenericDialect {}, sql_a).expect("parse A");
            let db_b = ParserDB::parse(&GenericDialect {}, sql_b).expect("parse B");

            let fp_a = db_a
                .table_by_target(TargetName::new("users", false), IdentifierCase::AsWritten)
                .expect("unambiguous lookup")
                .unwrap()
                .schema_fingerprint(&db_a)
                .expect("fingerprint");
            let fp_b = db_b
                .table_by_target(TargetName::new("users", false), IdentifierCase::AsWritten)
                .expect("unambiguous lookup")
                .unwrap()
                .schema_fingerprint(&db_b)
                .expect("fingerprint");

            assert_ne!(fp_a, fp_b, "renaming a column must change the fingerprint");
        }

        /// DIFF-002: a SQL identifier wrapped in matching-case double
        /// quotes is canonically equivalent to its unquoted form
        /// (post-NFC, post-lowercase-fold). Their fingerprints must
        /// match. (Quoted identifiers whose case differs from the
        /// folded form are NOT equivalent — that's the Postgres
        /// semantics already covered by other tests.)
        #[test]
        fn test_diff_002_quoted_unquoted_equivalence() {
            let sql_unq = "CREATE TABLE users (id INT PRIMARY KEY, name TEXT);";
            let sql_qtd = "CREATE TABLE \"users\" (\"id\" INT PRIMARY KEY, \"name\" TEXT);";

            let db_unq = ParserDB::parse(&GenericDialect {}, sql_unq).expect("parse unquoted");
            let db_qtd = ParserDB::parse(&GenericDialect {}, sql_qtd).expect("parse quoted");

            let fp_unq = db_unq
                .table_by_target(TargetName::new("users", false), IdentifierCase::AsWritten)
                .expect("unambiguous lookup")
                .unwrap()
                .schema_fingerprint(&db_unq)
                .expect("fingerprint");
            let fp_qtd = db_qtd
                .table_by_target(TargetName::new("users", false), IdentifierCase::AsWritten)
                .expect("unambiguous lookup")
                .unwrap()
                .schema_fingerprint(&db_qtd)
                .expect("fingerprint");

            assert_eq!(
                fp_unq, fp_qtd,
                "quoted-lowercase identifiers must fingerprint identically to unquoted",
            );
        }

        /// DET-001: in-process repeatability. Bumped from the legacy
        /// 2-iteration smoke (`test_determinism`) to the spec-mandated
        /// 1000 iterations.
        #[test]
        fn test_det_001_repeatability_in_process() {
            let sql = "
                CREATE TABLE users (id INT PRIMARY KEY, name TEXT);
                CREATE TABLE products (id INT PRIMARY KEY, price INT, sku TEXT);
            ";

            let baseline = {
                let db = ParserDB::parse(&GenericDialect {}, sql).expect("baseline parse");
                (
                    db.table_by_target(TargetName::new("users", false), IdentifierCase::AsWritten)
                        .expect("unambiguous lookup")
                        .unwrap()
                        .schema_fingerprint(&db)
                        .expect("fingerprint"),
                    db.table_by_target(
                        TargetName::new("products", false),
                        IdentifierCase::AsWritten,
                    )
                    .expect("unambiguous lookup")
                    .unwrap()
                    .schema_fingerprint(&db)
                    .expect("fingerprint"),
                )
            };

            for i in 0..1000 {
                let db = ParserDB::parse(&GenericDialect {}, sql).expect("iter parse");
                let users_fp = db
                    .table_by_target(TargetName::new("users", false), IdentifierCase::AsWritten)
                    .expect("unambiguous lookup")
                    .unwrap()
                    .schema_fingerprint(&db)
                    .expect("fingerprint");
                let products_fp = db
                    .table_by_target(TargetName::new("products", false), IdentifierCase::AsWritten)
                    .expect("unambiguous lookup")
                    .unwrap()
                    .schema_fingerprint(&db)
                    .expect("fingerprint");
                assert_eq!(users_fp, baseline.0, "iter {i}: users fingerprint diverged");
                assert_eq!(products_fp, baseline.1, "iter {i}: products fingerprint diverged");
            }
        }

        /// COL-002: per-field near-neighbor adversarial coverage. For each
        /// mutable field of the v1 canonical envelope, mutate ONLY that
        /// field while holding the others identical, and assert the
        /// resulting fingerprint differs from the baseline. SHA-256
        /// avalanche guarantees any one-bit canonical-byte difference
        /// propagates to the digest, so this proves the encoding has no
        /// "absorbing" field whose mutation is silently lost.
        ///
        /// Field coverage:
        /// - `schema_name`     → `schema_name_norm`
        /// - `table_name`      → `table_name_norm`
        /// - `column_count_*`  → `column_count`
        /// - `column_name`     → per-column name
        /// - `column_type`     → per-column canonical type token
        /// - `nullable_flag`   → per-column nullable byte
        /// - `generated_flag`  → per-column generated byte
        /// - `column_ordinal`  → per-column ordinal (column reorder)
        /// - `pk_count`        → `pk_count`
        /// - `pk_order`        → `pk_ordinal` slot ordering
        ///
        /// `magic`, `canonicalization_version`, and `profile_id` are
        /// constants in v1 — already covered by MIG-001/002.
        #[test]
        fn test_col_002_per_field_adversarial() {
            let baseline_sql =
                "CREATE TABLE users (id INT PRIMARY KEY, name TEXT, score INT NOT NULL);";

            // (mutated_field_label, mutated_sql, lookup_schema,
            // lookup_table_name)
            let mutations: &[(&str, &str, Option<&str>, &str)] = &[
                (
                    "schema_name",
                    "CREATE SCHEMA myschema; CREATE TABLE myschema.users (id INT PRIMARY KEY, name TEXT, score INT NOT NULL);",
                    Some("myschema"),
                    "users",
                ),
                (
                    "table_name",
                    "CREATE TABLE u (id INT PRIMARY KEY, name TEXT, score INT NOT NULL);",
                    None,
                    "u",
                ),
                (
                    "column_count_drop",
                    "CREATE TABLE users (id INT PRIMARY KEY, name TEXT);",
                    None,
                    "users",
                ),
                (
                    "column_count_add",
                    "CREATE TABLE users (id INT PRIMARY KEY, name TEXT, score INT NOT NULL, extra INT);",
                    None,
                    "users",
                ),
                (
                    "column_name",
                    "CREATE TABLE users (id INT PRIMARY KEY, full_name TEXT, score INT NOT NULL);",
                    None,
                    "users",
                ),
                (
                    "column_type",
                    "CREATE TABLE users (id INT PRIMARY KEY, name INT, score INT NOT NULL);",
                    None,
                    "users",
                ),
                (
                    "nullable_flag",
                    "CREATE TABLE users (id INT PRIMARY KEY, name TEXT NOT NULL, score INT NOT NULL);",
                    None,
                    "users",
                ),
                (
                    "generated_flag",
                    "CREATE TABLE users (id SERIAL PRIMARY KEY, name TEXT, score INT NOT NULL);",
                    None,
                    "users",
                ),
                (
                    "column_ordinal",
                    "CREATE TABLE users (name TEXT, id INT PRIMARY KEY, score INT NOT NULL);",
                    None,
                    "users",
                ),
                (
                    "pk_count",
                    "CREATE TABLE users (id INT, name TEXT, score INT NOT NULL, PRIMARY KEY (id, name));",
                    None,
                    "users",
                ),
                (
                    "pk_order",
                    "CREATE TABLE users (id INT, name TEXT, score INT NOT NULL, PRIMARY KEY (name, id));",
                    None,
                    "users",
                ),
            ];

            let baseline_db =
                ParserDB::parse(&GenericDialect {}, baseline_sql).expect("baseline parse");
            let baseline_fp = baseline_db
                .table_by_target(TargetName::new("users", false), IdentifierCase::AsWritten)
                .expect("unambiguous lookup")
                .unwrap()
                .schema_fingerprint(&baseline_db)
                .expect("baseline fingerprint");

            for (field, sql, schema, name) in mutations {
                let db = ParserDB::parse(&GenericDialect {}, sql)
                    .unwrap_or_else(|e| panic!("[{field}] parse failed: {e:?}"));
                let target = match schema {
                    Some(schema) => TargetName::new(name, false).with_schema(schema, false),
                    None => TargetName::new(name, false),
                };
                let fp = db
                    .table_by_target(target, IdentifierCase::AsWritten)
                    .expect("unambiguous lookup")
                    .unwrap_or_else(|| panic!("[{field}] table `{name}` not found"))
                    .schema_fingerprint(&db)
                    .expect("fingerprint");
                assert_ne!(fp, baseline_fp, "mutation of `{field}` left fingerprint unchanged");
            }
        }

        // ---------------------------------------------------------------
        // Out-of-scope conformance gates (audit §10).
        //
        // The following test gates from FINGERPRINT_SPEC §13 are NOT
        // covered by in-process unit tests because they require
        // external infrastructure beyond this crate's scope:
        //
        //   • DET-002 (cross-process determinism): needs a small CLI
        //     harness that emits hex digests; verify two separate
        //     processes agree on the digest for a fixed fixture.
        //
        //   • DET-003 (cross-platform determinism): CI matrix gate —
        //     run the existing fingerprint tests on Linux + macOS +
        //     Windows and compare golden hex.
        //
        //   • DET-004 (cross-toolchain determinism): CI matrix gate —
        //     stable / beta / nightly / MSRV.
        //
        //   • DIFF-001 (parser vs DB-introspection parity): requires a
        //     second `DatabaseLike` implementation (e.g. live PostgreSQL
        //     introspection) to compare against `ParserDB` output for
        //     the same schema. Tracked downstream in `pg_diesel`.
        //
        //   • COL-001 (1 M random-corpus collision smoke): scheduled CI
        //     job, not a per-PR unit test. Generates 1 M synthetic
        //     schemas via `arbitrary` and verifies that
        //     `fingerprint64` collisions remain below the birthday
        //     bound for SHA-256-truncated digests.
        // ---------------------------------------------------------------
    }

    mod drop_table_tests {
        use sqlparser::dialect::GenericDialect;

        use crate::{
            structs::{IdentifierCase, ParserDB, TargetName},
            traits::{DatabaseLike, TableLike},
        };

        #[test]
        fn test_drop_table_basic() {
            let sql = r"
                CREATE TABLE my_table (id INT PRIMARY KEY);
                DROP TABLE my_table;
            ";
            let db = ParserDB::parse(&GenericDialect {}, sql).expect("Failed to parse SQL");

            // Table should be removed
            assert!(
                db.table_by_target(TargetName::new("my_table", false), IdentifierCase::AsWritten)
                    .expect("unambiguous lookup")
                    .is_none()
            );
            assert_eq!(db.tables().count(), 0);
        }

        #[test]
        fn test_drop_table_if_exists_when_exists() {
            let sql = r"
                CREATE TABLE my_table (id INT PRIMARY KEY);
                DROP TABLE IF EXISTS my_table;
            ";
            let db = ParserDB::parse(&GenericDialect {}, sql).expect("Failed to parse SQL");

            // Table should be removed
            assert!(
                db.table_by_target(TargetName::new("my_table", false), IdentifierCase::AsWritten)
                    .expect("unambiguous lookup")
                    .is_none()
            );
        }

        #[test]
        fn test_drop_table_if_exists_when_not_exists() {
            let sql = r"
                DROP TABLE IF EXISTS nonexistent_table;
            ";
            let db =
                ParserDB::parse(&GenericDialect {}, sql).expect("Should not error with IF EXISTS");

            // No tables
            assert_eq!(db.tables().count(), 0);
        }

        #[test]
        fn test_drop_table_not_found() {
            let sql = r"
                DROP TABLE nonexistent_table;
            ";
            let result = ParserDB::parse(&GenericDialect {}, sql);

            // Should fail because table doesn't exist
            assert!(result.is_err());
            if let Err(e) = result {
                let error_msg = format!("{e}");
                assert!(error_msg.contains("nonexistent_table"));
            }
        }

        #[test]
        fn test_drop_table_referenced_by_foreign_key_fails() {
            let sql = r"
                CREATE TABLE parent (id INT PRIMARY KEY);
                CREATE TABLE child (id INT, parent_id INT REFERENCES parent(id));
                DROP TABLE parent;
            ";
            let result = ParserDB::parse(&GenericDialect {}, sql);

            // Should fail because parent is referenced by child
            assert!(result.is_err());
            if let Err(e) = result {
                let error_msg = format!("{e}");
                assert!(error_msg.contains("parent"));
                assert!(error_msg.contains("referenced"));
            }
        }

        #[test]
        fn test_drop_table_with_cascade_succeeds() {
            let sql = r"
                CREATE TABLE parent (id INT PRIMARY KEY);
                CREATE TABLE child (id INT, parent_id INT REFERENCES parent(id));
                DROP TABLE parent CASCADE;
            ";
            let db = ParserDB::parse(&GenericDialect {}, sql).expect("CASCADE should allow drop");

            // Parent should be removed
            assert!(
                db.table_by_target(TargetName::new("parent", false), IdentifierCase::AsWritten)
                    .expect("unambiguous lookup")
                    .is_none()
            );

            // Child should still exist
            assert!(
                db.table_by_target(TargetName::new("child", false), IdentifierCase::AsWritten)
                    .expect("unambiguous lookup")
                    .is_some()
            );
        }

        #[test]
        fn test_drop_table_self_referential_succeeds() {
            let sql = r"
                CREATE TABLE tree (id INT PRIMARY KEY, parent_id INT REFERENCES tree(id));
                DROP TABLE tree;
            ";
            let db = ParserDB::parse(&GenericDialect {}, sql)
                .expect("Self-referential table should be droppable");

            // Table should be removed
            assert!(
                db.table_by_target(TargetName::new("tree", false), IdentifierCase::AsWritten)
                    .expect("unambiguous lookup")
                    .is_none()
            );
        }

        #[test]
        fn test_drop_table_removes_associated_objects() {
            let sql = r"
                CREATE TABLE my_table (
                    id INT PRIMARY KEY,
                    name TEXT CHECK (length(name) > 0)
                );
                CREATE INDEX my_idx ON my_table (name);
                DROP TABLE my_table;
            ";
            let db = ParserDB::parse(&GenericDialect {}, sql).expect("Failed to parse SQL");

            // Table should be removed
            assert!(
                db.table_by_target(TargetName::new("my_table", false), IdentifierCase::AsWritten)
                    .expect("unambiguous lookup")
                    .is_none()
            );

            // No tables, columns, indices should remain
            assert_eq!(db.tables().count(), 0);
        }

        #[test]
        fn test_drop_table_keeps_other_tables() {
            let sql = r"
                CREATE TABLE table1 (id INT PRIMARY KEY);
                CREATE TABLE table2 (id INT PRIMARY KEY);
                CREATE TABLE table3 (id INT PRIMARY KEY);
                DROP TABLE table2;
            ";
            let db = ParserDB::parse(&GenericDialect {}, sql).expect("Failed to parse SQL");

            // table2 should be removed
            assert!(
                db.table_by_target(TargetName::new("table2", false), IdentifierCase::AsWritten)
                    .expect("unambiguous lookup")
                    .is_none()
            );

            // table1 and table3 should still exist
            assert!(
                db.table_by_target(TargetName::new("table1", false), IdentifierCase::AsWritten)
                    .expect("unambiguous lookup")
                    .is_some()
            );
            assert!(
                db.table_by_target(TargetName::new("table3", false), IdentifierCase::AsWritten)
                    .expect("unambiguous lookup")
                    .is_some()
            );
            assert_eq!(db.tables().count(), 2);
        }

        #[test]
        fn test_drop_table_then_recreate() {
            let sql = r"
                CREATE TABLE my_table (id INT PRIMARY KEY);
                DROP TABLE my_table;
                CREATE TABLE my_table (id INT, name TEXT);
            ";
            let db = ParserDB::parse(&GenericDialect {}, sql).expect("Failed to parse SQL");

            // Table should exist with new schema
            let table = db
                .table_by_target(TargetName::new("my_table", false), IdentifierCase::AsWritten)
                .expect("unambiguous lookup")
                .expect("Table should exist");
            assert_eq!(table.columns(&db).expect("columns").count(), 2);
        }

        #[test]
        fn test_drop_table_unquoted_name_is_case_insensitive() {
            let sql = r"
                CREATE TABLE Foo (id INT PRIMARY KEY);
                DROP TABLE foo;
            ";
            let db = ParserDB::parse(&GenericDialect {}, sql).expect("Failed to parse SQL");
            assert!(
                db.table_by_target(TargetName::new("foo", false), IdentifierCase::AsWritten)
                    .expect("unambiguous lookup")
                    .is_none()
            );
        }

        #[test]
        fn test_drop_table_quoted_name_is_case_sensitive() {
            let sql = r#"
                CREATE TABLE Foo (id INT PRIMARY KEY);
                DROP TABLE "Foo";
            "#;
            let result = ParserDB::parse(&GenericDialect {}, sql);
            assert!(result.is_err());
            let err = result.unwrap_err();
            assert!(
                matches!(err, crate::errors::Error::DropTableNotFound { table_name } if table_name == "Foo")
            );
        }
    }

    mod rename_table {
        use super::*;

        #[test]
        fn test_rename_table() {
            let sql = r"
                CREATE TABLE old_name (id INT PRIMARY KEY);
                RENAME TABLE old_name TO new_name;
            ";
            let db = ParserDB::parse(&GenericDialect {}, sql).expect("Failed to parse SQL");

            assert!(
                db.table_by_target(TargetName::new("old_name", false), IdentifierCase::AsWritten)
                    .expect("unambiguous lookup")
                    .is_none()
            );
            let table = db
                .table_by_target(TargetName::new("new_name", false), IdentifierCase::AsWritten)
                .expect("unambiguous lookup")
                .expect("new_name should exist");
            assert_eq!(table.table_name(), "new_name");
        }

        #[test]
        fn test_rename_nonexistent_table_fails() {
            let sql = r"RENAME TABLE nonexistent TO other;";
            let result = ParserDB::parse(&GenericDialect {}, sql);

            assert!(result.is_err());
            let err = result.unwrap_err();
            assert!(
                matches!(err, crate::errors::Error::RenameTableNotFound { table_name } if table_name == "nonexistent")
            );
        }

        #[test]
        fn test_rename_multiple_tables() {
            let sql = r"
                CREATE TABLE table_a (id INT);
                CREATE TABLE table_b (id INT);
                RENAME TABLE table_a TO new_a, table_b TO new_b;
            ";
            let db = ParserDB::parse(&GenericDialect {}, sql).expect("Failed to parse SQL");

            assert!(
                db.table_by_target(TargetName::new("table_a", false), IdentifierCase::AsWritten)
                    .expect("unambiguous lookup")
                    .is_none()
            );
            assert!(
                db.table_by_target(TargetName::new("table_b", false), IdentifierCase::AsWritten)
                    .expect("unambiguous lookup")
                    .is_none()
            );
            assert!(
                db.table_by_target(TargetName::new("new_a", false), IdentifierCase::AsWritten)
                    .expect("unambiguous lookup")
                    .is_some()
            );
            assert!(
                db.table_by_target(TargetName::new("new_b", false), IdentifierCase::AsWritten)
                    .expect("unambiguous lookup")
                    .is_some()
            );
        }

        #[test]
        fn test_rename_preserves_columns() {
            let sql = r"
                CREATE TABLE old_name (id INT PRIMARY KEY, name TEXT);
                RENAME TABLE old_name TO new_name;
            ";
            let db = ParserDB::parse(&GenericDialect {}, sql).expect("Failed to parse SQL");

            let table = db
                .table_by_target(TargetName::new("new_name", false), IdentifierCase::AsWritten)
                .expect("unambiguous lookup")
                .expect("Table should exist");
            assert_eq!(table.columns(&db).expect("columns").count(), 2);
        }

        #[test]
        fn test_rename_to_existing_semantic_name_fails() {
            let sql = r"
                CREATE TABLE foo (id INT);
                CREATE TABLE bar (id INT);
                RENAME TABLE bar TO foo;
            ";
            let result = ParserDB::parse(&GenericDialect {}, sql);

            assert!(matches!(
                result,
                Err(crate::errors::Error::IdentifierLookupError(
                    crate::errors::LookupError::TableLookupConflict {
                        table,
                        conflicting_table,
                        ..
                    }
                )) if table == "foo" && conflicting_table == "foo"
            ));
        }

        #[test]
        fn test_rename_introducing_unqualified_public_ambiguity_fails() {
            let sql = r"
                CREATE TABLE t (id INT);
                CREATE TABLE other (id INT);
                RENAME TABLE other TO public.t;
            ";
            let result = ParserDB::parse(&GenericDialect {}, sql);

            assert!(matches!(
                result,
                Err(crate::errors::Error::IdentifierLookupError(
                    crate::errors::LookupError::TableLookupConflict {
                        table,
                        conflicting_table,
                        ..
                    }
                )) if table == "t" && conflicting_table == "t"
            ));
        }

        #[test]
        fn test_rename_quoted_unquoted_equivalent_fails() {
            let sql = r#"
                CREATE TABLE foo (id INT);
                CREATE TABLE bar (id INT);
                RENAME TABLE bar TO "foo";
            "#;
            let result = ParserDB::parse(&GenericDialect {}, sql);

            assert!(matches!(
                result,
                Err(crate::errors::Error::IdentifierLookupError(
                    crate::errors::LookupError::TableLookupConflict {
                        table,
                        conflicting_table,
                        ..
                    }
                )) if table == "foo" && conflicting_table == "foo"
            ));
        }

        #[test]
        fn test_alter_table_rename_table() {
            let sql = r"
                CREATE TABLE old_name (id INT PRIMARY KEY);
                ALTER TABLE old_name RENAME TO new_name;
            ";
            let db = ParserDB::parse(&GenericDialect {}, sql).expect("Failed to parse SQL");

            assert!(
                db.table_by_target(TargetName::new("old_name", false), IdentifierCase::AsWritten)
                    .expect("unambiguous lookup")
                    .is_none()
            );
            let table = db
                .table_by_target(TargetName::new("new_name", false), IdentifierCase::AsWritten)
                .expect("unambiguous lookup")
                .expect("new_name should exist");
            assert_eq!(table.table_name(), "new_name");
        }

        #[test]
        fn test_alter_table_rename_nonexistent_table_fails() {
            let sql = r"ALTER TABLE nonexistent RENAME TO other;";
            let result = ParserDB::parse(&GenericDialect {}, sql);

            assert!(result.is_err());
            let err = result.unwrap_err();
            assert!(
                matches!(err, crate::errors::Error::RenameTableNotFound { table_name } if table_name == "nonexistent")
            );
        }

        #[test]
        fn test_alter_table_if_exists_rename_nonexistent_table_is_noop() {
            let sql = r"
                CREATE TABLE existing (id INT);
                ALTER TABLE IF EXISTS nonexistent RENAME TO other;
            ";
            let db = ParserDB::parse(&GenericDialect {}, sql).expect("Failed to parse SQL");

            assert!(
                db.table_by_target(TargetName::new("existing", false), IdentifierCase::AsWritten)
                    .expect("unambiguous lookup")
                    .is_some()
            );
            assert!(
                db.table_by_target(TargetName::new("other", false), IdentifierCase::AsWritten)
                    .expect("unambiguous lookup")
                    .is_none()
            );
        }

        #[test]
        fn test_alter_table_rename_to_existing_semantic_name_fails() {
            let sql = r"
                CREATE TABLE foo (id INT);
                CREATE TABLE bar (id INT);
                ALTER TABLE bar RENAME TO foo;
            ";
            let result = ParserDB::parse(&GenericDialect {}, sql);

            assert!(matches!(
                result,
                Err(crate::errors::Error::IdentifierLookupError(
                    crate::errors::LookupError::TableLookupConflict {
                        table,
                        conflicting_table,
                        ..
                    }
                )) if table == "foo" && conflicting_table == "foo"
            ));
        }

        #[test]
        fn test_alter_table_rename_introducing_unqualified_public_ambiguity_fails() {
            let sql = r"
                CREATE TABLE t (id INT);
                CREATE TABLE other (id INT);
                ALTER TABLE other RENAME TO public.t;
            ";
            let result = ParserDB::parse(&GenericDialect {}, sql);

            assert!(matches!(
                result,
                Err(crate::errors::Error::IdentifierLookupError(
                    crate::errors::LookupError::TableLookupConflict {
                        table,
                        conflicting_table,
                        ..
                    }
                )) if table == "t" && conflicting_table == "t"
            ));
        }

        #[test]
        fn test_alter_table_rename_quoted_unquoted_equivalent_fails() {
            let sql = r#"
                CREATE TABLE foo (id INT);
                CREATE TABLE bar (id INT);
                ALTER TABLE bar RENAME TO "foo";
            "#;
            let result = ParserDB::parse(&GenericDialect {}, sql);

            assert!(matches!(
                result,
                Err(crate::errors::Error::IdentifierLookupError(
                    crate::errors::LookupError::TableLookupConflict {
                        table,
                        conflicting_table,
                        ..
                    }
                )) if table == "foo" && conflicting_table == "foo"
            ));
        }
    }
}
