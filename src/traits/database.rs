//! Submodule providing a trait for describing SQL Database-like entities.

use alloc::{borrow::Cow, string::ToString, vec::Vec};
use core::{borrow::Borrow, fmt::Debug, hash::Hash};

use geometric_traits::{
    impls::CSR2D,
    prelude::{GenericEdgesBuilder, Kahn, SquareCSR2D},
    traits::EdgesBuilder,
};
use sqlparser::ast::{Action, DataType, Function, ObjectName};

use super::{
    foreign_key::is_extension_foreign_key,
    table::{ancestral_extended_tables, tables_inheriting},
};
use crate::{
    errors::{Error, LookupError},
    impls::{cascade_fired, parse_body, policy_admits_every_row, write_link},
    structs::{
        CallResolution, CatalogType, DefaultGrantee, DefaultPrivilege, DefaultPrivilegeKind,
        FunctionKind, IdentifierCase, OperandType, OperatorResolution, OperatorsByName, ParsedBody,
        RoleSetting, StoredColumnValues, TargetName, TypeFacts, WriteLink, WrittenCall,
        stored_column_values,
    },
    traits::{
        CastLike, CheckConstraintLike, ColumnCollation, ColumnGrantLike, ColumnLike, DataTypeLike,
        DialectLike, DomainLike, ExtensionLike, ForeignKeyLike, FunctionLike, IndexLike,
        OperatorLike, PolicyLike, RoleLike, RoleMembershipLike, RuleLike, SchemaLike, SequenceLike,
        TableGrantLike, TableIndexLike, TableLike, TriggerLike, UniqueIndexLike,
        UserDefinedTypeLike, ViewLike,
    },
    utils::{
        call_sites::{expression_form, zero_argument_function},
        call_typing::{
            Called, Selection, called_object_name, declared_argument_types, expression_result,
            reached_functions, resolve_call, typed_call,
        },
        coercion::common_type_name,
        identifier_resolution::stored_identifier_matches_lookup,
        object_name::{
            Namespaces, RelationKey, RoutinePath, function_has_stored_identity,
            function_search_path, relation_name_is_claimed, resolve_function_in_iter,
            resolve_function_on_search_path_in_iter, resolve_one_function,
            resolve_sequence_in_iter, resolve_sequence_on_search_path_in_iter,
            resolve_target_in_iter, resolve_target_on_search_path_in_iter, resolve_view_in_iter,
            resolve_view_on_search_path_in_iter,
        },
        operator_typing::resolve_operator,
        postgres_types::PgType,
    },
};

/// A trait for types that can be treated as SQL databases.
pub trait DatabaseLike: Clone + Debug + Send + Sync + 'static {
    /// Type of the tables in the schema.
    type Table: TableLike<DB = Self>;
    /// Type of the plain views in the schema.
    type View: ViewLike<DB = Self>;
    /// Type of the materialized views in the schema.
    type MaterializedView: ViewLike<DB = Self>;
    /// Type of the sequences in the schema.
    type Sequence: SequenceLike<DB = Self>;
    /// Type of the columns in the schema.
    type Column: ColumnLike<DB = Self>;
    /// Type of the declared data types of the columns in the schema.
    type DataType: DataTypeLike<DB = Self> + Clone;
    /// Type of the indices on tables in the schema.
    type Index: TableIndexLike<DB = Self>;
    /// Type of the indices on materialized views in the schema.
    type MaterializedViewIndex: IndexLike<DB = Self>;
    /// Type of the foreign keys in the schema.
    type ForeignKey: ForeignKeyLike<DB = Self>;
    /// Type of the functions in the schema.
    type Function: FunctionLike<DB = Self>;
    /// Type of the operators in the catalog.
    type Operator: OperatorLike<DB = Self>;
    /// Type of the casts in the catalog.
    type Cast: CastLike<DB = Self>;
    /// Type of the triggers in the schema.
    type Trigger: TriggerLike<DB = Self>;
    /// Type of the rewrite rules in the schema.
    type Rule: RuleLike<DB = Self>;
    /// Type of the extensions in the database.
    type Extension: ExtensionLike<DB = Self>;
    /// Type of the domains in the schema.
    type Domain: DomainLike<DB = Self>;
    /// Type of the user-defined types in the schema.
    type UserDefinedType: UserDefinedTypeLike<DB = Self>;
    /// Type of the unique indexes in the schema.
    type UniqueIndex: UniqueIndexLike<DB = Self>;
    /// Type of the indexes the exclusion constraints in the schema build.
    type ExclusionIndex: TableIndexLike<DB = Self>;
    /// Type of the check constraints in the schema.
    type CheckConstraint: CheckConstraintLike<DB = Self>;
    /// Type of the policies in the schema.
    type Policy: PolicyLike<DB = Self>;
    /// Type of the roles in the schema.
    type Role: RoleLike<DB = Self>;
    /// Type of the role memberships in the database.
    type RoleMembership: RoleMembershipLike<DB = Self>;
    /// Type of the table grants in the schema.
    type TableGrant: TableGrantLike<DB = Self>;
    /// Type of the column grants in the schema.
    type ColumnGrant: ColumnGrantLike<DB = Self>;
    /// Type of the schemas in the database.
    type Schema: SchemaLike<DB = Self>;
    /// SQL dialect this database is expressed in.
    ///
    /// The dialect owns per-column type predicates (`is_bool`, `is_uuid`,
    /// …) so dialect-specific quirks like MySQL's `TINYINT(1)` boolean and
    /// SQL Server's `UNIQUEIDENTIFIER` never leak into the generic column
    /// trait. See [`DialectLike`].
    type Dialect: DialectLike<DB = Self>;
    /// Identity of a table, foreign table, view or materialized view, which
    /// the relation keeps for as long as it exists, through its renames and
    /// rebuilds.
    type RelationId: Copy + Eq + Ord + Hash + Debug + Send + Sync;
    /// Identity of a table column, on the terms of [`Self::RelationId`].
    type ColumnId: Copy + Eq + Ord + Hash + Debug + Send + Sync;

    /// Returns the SQL dialect this database is expressed in.
    fn dialect(&self) -> &Self::Dialect;

    /// Returns all modeled operators, including shells, or `None` when the
    /// catalog is unavailable.
    fn operators(&self) -> Option<impl Iterator<Item = &Self::Operator>> {
        None::<core::iter::Empty<&Self::Operator>>
    }

    /// Returns the index of [`Self::operators`] this database keeps, which
    /// [`Self::resolve_operator`] reads instead of the whole catalog, or
    /// `None` when it keeps none and each resolution files the operators of
    /// the invoked name anew.
    fn operators_by_name(&self) -> Option<&OperatorsByName> {
        None
    }

    /// Returns all modeled casts, or `None` when the catalog is unavailable.
    fn casts(&self) -> Option<impl Iterator<Item = &Self::Cast>> {
        None::<core::iter::Empty<&Self::Cast>>
    }

    /// Returns the first of [`Self::casts`] converting `source` to `target`,
    /// comparing each cast's endpoints as this database canonically spells
    /// them, which is the row PostgreSQL's `find_coercion_pathway` reads.
    fn cast_between(
        &self,
        source: &sqlparser_expr_eval::Type<crate::structs::CatalogType>,
        target: &sqlparser_expr_eval::Type<crate::structs::CatalogType>,
    ) -> Option<&Self::Cast>
    where
        Self: Sized,
    {
        crate::utils::coercion::scanned_cast(
            self,
            &crate::structs::CatalogType::to_pg_type(source),
            &crate::structs::CatalogType::to_pg_type(target),
        )
    }

    /// Returns the conversion facts of the type `type_name` names, or `None`
    /// when the database holds no facts for it.
    fn type_facts(&self, _type_name: TargetName<'_>) -> Option<TypeFacts<'_>> {
        None
    }

    /// Returns the type `written`, as statement text spells it in a cast or a
    /// declaration, names along `search_path`.
    ///
    /// [`ParserDB`](crate::structs::ParserDB) answers the written node itself,
    /// whatever the path.
    ///
    /// # Example
    ///
    /// ```rust
    /// # extern crate alloc;
    /// # fn main() -> Result<(), sql_traits::errors::Error> {
    /// use alloc::borrow::Cow;
    ///
    /// use sql_traits::prelude::*;
    /// use sqlparser::{dialect::PostgreSqlDialect, parser::Parser};
    ///
    /// let db = ParserDB::parse(&PostgreSqlDialect {}, "CREATE DOMAIN score AS NUMERIC(5, 2);")?;
    /// let written = Parser::new(&PostgreSqlDialect {}).try_with_sql("score")?.parse_data_type()?;
    /// let answer = db.written_data_type(&written, &[("public", false)]);
    /// assert!(matches!(answer, Cow::Borrowed(node) if core::ptr::eq(node, &raw const written)));
    /// assert_eq!(answer.base_type(&db).and_then(|base| base.numeric_precision(&db)), Some(5));
    /// # Ok(())
    /// # }
    /// ```
    fn written_data_type<'a, S: AsRef<str>>(
        &'a self,
        written: &'a DataType,
        search_path: &[(S, bool)],
    ) -> Cow<'a, Self::DataType>;

    /// Returns the collation `name` names in an expression's `COLLATE`, with
    /// the facts the database holds for the collation it resolves to along
    /// [`Self::search_path`]. The default holds no facts, which leaves the
    /// rules of the collation unknown.
    fn collation_named<'a>(&'a self, name: &'a ObjectName) -> ColumnCollation<'a> {
        ColumnCollation::unresolved(name)
    }

    /// Returns the name of the database.
    ///
    /// # Example
    ///
    /// ```rust
    /// #  fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    ///
    /// let db = ParserDB::parse(&GenericDialect {}, "CREATE TABLE t (id INT);")?;
    /// assert_eq!(db.catalog_name(), "unknown_catalog");
    /// # Ok(())
    /// # }
    /// ```
    fn catalog_name(&self) -> &str;

    /// Returns the number of tables in the database.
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
    /// CREATE TABLE t1 (id INT);
    /// CREATE TABLE t2 (id INT);
    /// ",
    /// )?;
    /// assert_eq!(db.number_of_tables(), 2);
    /// # Ok(())
    /// # }
    /// ```
    fn number_of_tables(&self) -> usize;

    /// Iterates over the tables defined in the schema.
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
    /// let table_names: Vec<&str> = db.tables().map(|t| t.table_name()).collect();
    /// assert_eq!(table_names, vec!["table1", "table2", "table3"]);
    /// # Ok(())
    /// # }
    /// ```
    fn tables(&self) -> impl Iterator<Item = &Self::Table>;

    /// Iterates over the triggers defined in the schema.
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
    /// CREATE TABLE t (id INT);
    /// CREATE FUNCTION f() RETURNS TRIGGER AS 'BEGIN END;' LANGUAGE plpgsql;
    /// CREATE TRIGGER my_trigger AFTER INSERT ON t FOR EACH ROW EXECUTE PROCEDURE f();
    /// ",
    /// )?;
    /// let triggers: Vec<&str> = db.triggers().map(|t| t.name()).collect();
    /// assert_eq!(triggers, vec!["my_trigger"]);
    /// # Ok(())
    /// # }
    /// ```
    fn triggers(&self) -> impl Iterator<Item = &Self::Trigger>;

    /// Iterates over the rewrite rules defined in the schema, on tables and
    /// views alike.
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
    /// CREATE TABLE t (id INT);
    /// CREATE VIEW v AS SELECT id FROM t;
    /// CREATE RULE keep_rows AS ON DELETE TO t DO INSTEAD NOTHING;
    /// CREATE RULE v_insert AS ON INSERT TO v DO INSTEAD INSERT INTO t VALUES (new.id);
    /// ",
    /// )?;
    /// let mut rules: Vec<&str> = db.rules().map(|rule| rule.name()).collect();
    /// rules.sort_unstable();
    /// assert_eq!(rules, vec!["keep_rows", "v_insert"]);
    /// # Ok(())
    /// # }
    /// ```
    fn rules(&self) -> impl Iterator<Item = &Self::Rule>;

    /// Iterates over the extensions installed in the database.
    ///
    /// A PostgreSQL database always holds `plpgsql`, so one parsed under the
    /// PostgreSQL dialect starts with it in `pg_catalog`.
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
    /// CREATE SCHEMA exts;
    /// CREATE EXTENSION pgcrypto WITH SCHEMA exts;
    /// ",
    /// )?;
    /// let mut extensions: Vec<(&str, Option<&str>)> =
    ///     db.extensions().map(|extension| (extension.name(), extension.schema())).collect();
    /// extensions.sort_unstable();
    /// assert_eq!(extensions, vec![("pgcrypto", Some("exts")), ("plpgsql", Some("pg_catalog"))]);
    /// # Ok(())
    /// # }
    /// ```
    fn extensions(&self) -> impl Iterator<Item = &Self::Extension>;

    /// Iterates over the domains defined in the schema.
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
    /// CREATE DOMAIN span AS interval;
    /// CREATE DOMAIN ratio AS real CHECK (VALUE BETWEEN 0 AND 1);
    /// ",
    /// )?;
    /// let mut domains: Vec<&str> = db.domains().map(|domain| domain.name()).collect();
    /// domains.sort_unstable();
    /// assert_eq!(domains, vec!["ratio", "span"]);
    /// # Ok(())
    /// # }
    /// ```
    fn domains(&self) -> impl Iterator<Item = &Self::Domain>;

    /// Iterates over the user-defined types defined in the schema.
    ///
    /// # Example
    ///
    /// ```rust
    /// # fn main() -> Result<(), sql_traits::errors::Error> {
    /// use sql_traits::{prelude::*, traits::UserDefinedTypeKind};
    ///
    /// let db = ParserDB::parse(
    ///     &GenericDialect {},
    ///     "
    /// CREATE TYPE point AS (x int, y int);
    /// CREATE TYPE mood AS ENUM ('sad', 'ok');
    /// ",
    /// )?;
    /// let mut kinds: Vec<UserDefinedTypeKind> =
    ///     db.user_defined_types().map(|type_| type_.kind()).collect();
    /// kinds.sort_by_key(|kind| format!("{kind:?}"));
    /// assert_eq!(kinds, vec![UserDefinedTypeKind::Composite, UserDefinedTypeKind::Enum]);
    /// # Ok(())
    /// # }
    /// ```
    fn user_defined_types(&self) -> impl Iterator<Item = &Self::UserDefinedType>;

    /// Iterates over the indexes defined on the tables of the schema.
    ///
    /// An index on a materialized view is listed by
    /// [`Self::materialized_view_indexes`] instead.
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
    /// CREATE TABLE users (id INT, name TEXT);
    /// CREATE INDEX idx_name ON users (name);
    /// ",
    /// )?;
    /// let index_names: Vec<String> =
    ///     db.indexes().filter_map(|i| i.name().map(ToString::to_string)).collect();
    /// assert_eq!(index_names, vec!["idx_name"]);
    /// # Ok(())
    /// # }
    /// ```
    fn indexes(&self) -> impl Iterator<Item = &Self::Index>;

    /// Iterates over the indexes defined on the materialized views of the
    /// schema.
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
    ///     "CREATE TABLE documents (id int PRIMARY KEY, title text);
    ///      CREATE MATERIALIZED VIEW titles AS SELECT id, title FROM documents;
    ///      CREATE UNIQUE INDEX titles_id ON titles (id);",
    /// )?;
    /// let names: Vec<_> = db.materialized_view_indexes().map(|index| index.name()).collect();
    /// assert_eq!(names, [Some("titles_id")]);
    /// assert_eq!(db.indexes().count(), 0);
    /// # Ok(())
    /// # }
    /// ```
    fn materialized_view_indexes(&self) -> impl Iterator<Item = &Self::MaterializedViewIndex>;

    /// Iterates over the indexes defined on `view`, a materialized view this
    /// database holds.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when this database does
    /// not hold `view`.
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
    ///     "CREATE TABLE documents (id int PRIMARY KEY, title text);
    ///      CREATE MATERIALIZED VIEW titles AS SELECT id, title FROM documents;
    ///      CREATE MATERIALIZED VIEW ids AS SELECT id FROM documents;
    ///      CREATE INDEX titles_title ON titles (title);
    ///      CREATE INDEX ids_id ON ids (id);",
    /// )?;
    /// let titles = db
    ///     .materialized_view_by_target(TargetName::new("titles", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// let names: Vec<_> =
    ///     db.indexes_on_materialized_view(titles)?.map(|index| index.name()).collect();
    /// assert_eq!(names, [Some("titles_title")]);
    /// # Ok(())
    /// # }
    /// ```
    fn indexes_on_materialized_view<'db>(
        &'db self,
        view: &'db Self::MaterializedView,
    ) -> Result<impl Iterator<Item = &'db Self::MaterializedViewIndex>, LookupError> {
        let identity = self.materialized_view_identity(view).ok_or_else(|| {
            crate::errors::ObjectKind::MaterializedView.not_in_database(view.view_name())
        })?;
        Ok(self.materialized_view_indexes().filter(move |index| {
            matches!(
                index.relation(self),
                Ok(Relation::MaterializedView(indexed))
                    if self.materialized_view_identity(indexed) == Some(identity)
            )
        }))
    }

    /// Returns whether the database has at least one table.
    ///
    /// # Example
    ///
    /// ```rust
    /// #  fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    ///
    /// let db_with_tables = ParserDB::parse(
    ///     &GenericDialect {},
    ///     "
    /// CREATE TABLE table1 (id INT);
    /// ",
    /// )?;
    /// assert!(db_with_tables.has_tables());
    ///
    /// let db_without_tables = ParserDB::parse(
    ///     &GenericDialect {},
    ///     "
    /// -- No tables defined
    /// ",
    /// )?;
    /// assert!(!db_without_tables.has_tables());
    /// # Ok(())
    /// # }
    /// ```
    #[inline]
    fn has_tables(&self) -> bool {
        self.tables().next().is_some()
    }

    /// Returns an iterator over the root tables in the database,
    /// i.e., tables which are extended by some other table and
    /// do not extend any other table. Tables which are not involved
    /// in any extension relationship are not considered root tables.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::TableNotFound`] or
    /// [`LookupError::ColumnNotFound`] when a foreign key in this database
    /// names a table or a column it does not hold, since the extension
    /// relationships are read from the foreign keys.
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
    /// CREATE TABLE base_table (id INT PRIMARY KEY);
    /// CREATE TABLE extended_table1 (id INT PRIMARY KEY REFERENCES base_table(id));
    /// CREATE TABLE extended_table2 (id INT PRIMARY KEY REFERENCES base_table(id));
    /// CREATE TABLE independent_table (id INT PRIMARY KEY);
    /// ",
    /// )?;
    ///
    /// let root_table_names: Vec<&str> = db.root_tables()?.map(|t| t.table_name()).collect();
    /// assert_eq!(root_table_names, vec!["base_table"]);
    /// # Ok(())
    /// # }
    /// ```
    fn root_tables(&self) -> Result<impl Iterator<Item = &Self::Table>, LookupError> {
        let mut tables = Vec::new();
        for table in self.tables() {
            if !table.is_extension(self)? && table.is_extended(self)? {
                tables.push(table);
            }
        }

        Ok(tables.into_iter())
    }

    /// Returns the maximum number of columns found in any table in the
    /// database.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError`] when the metadata of one of the tables this
    /// database reports cannot be resolved.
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
    /// CREATE TABLE table2 (score DECIMAL, level INT, active BOOLEAN);
    /// ",
    /// )?;
    /// assert_eq!(db.maximum_number_of_columns()?, 3);
    /// # Ok(())
    /// # }
    /// ```
    fn maximum_number_of_columns(&self) -> Result<usize, LookupError> {
        let mut maximum = 0;
        for table in self.tables() {
            maximum = maximum.max(table.columns(self)?.count());
        }

        Ok(maximum)
    }

    /// Returns tables as a Kahn's ordering based on foreign key dependencies,
    /// ignoring potential self-references which would create cycles.
    ///
    /// # Errors
    ///
    /// Returns [`Error`] when a foreign key references a table this database
    /// does not hold, when the dependency graph cannot be assembled, or
    /// when the foreign keys form a cycle.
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
    /// CREATE TABLE users (
    ///    id SERIAL PRIMARY KEY,
    ///   name TEXT NOT NULL
    /// );
    /// CREATE TABLE comments (
    ///   id SERIAL PRIMARY KEY,
    /// name TEXT NOT NULL,
    /// user_id INT REFERENCES users(id)
    /// );
    /// CREATE TABLE extended_comments (
    ///  id INT PRIMARY KEY REFERENCES comments(id),
    /// extra_info TEXT
    /// );
    /// ",
    /// )?;
    /// let user_table =
    ///     db.table_by_target(TargetName::new("users", false), IdentifierCase::AsWritten)?.unwrap();
    /// let comment_table =
    ///     db.table_by_target(TargetName::new("comments", false), IdentifierCase::AsWritten)?.unwrap();
    /// let extended_comment_table = db
    ///     .table_by_target(TargetName::new("extended_comments", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// let ordered_tables = db.table_dag()?;
    /// assert_eq!(ordered_tables, vec![user_table, comment_table, extended_comment_table]);
    /// # Ok(())
    /// # }
    /// ```
    fn table_dag(&self) -> Result<Vec<&Self::Table>, Error> {
        let tables = self.tables().collect::<Vec<&Self::Table>>();

        let mut edges = Vec::new();
        for (table_number, table) in tables.iter().enumerate() {
            for foreign_key in table.foreign_keys(self)? {
                let foreign_key: &Self::ForeignKey = foreign_key.borrow();
                let referenced_table: &Self::Table = foreign_key.referenced_table(self)?.borrow();
                // We ignore self-references to avoid cycles in the DAG.
                if referenced_table == *table {
                    continue;
                }
                let referenced_table_number = self.table_id(referenced_table).ok_or_else(|| {
                    Error::ReferencedTableNotFoundForForeignKey {
                        referenced_table: if self
                            .dialect()
                            .sqlparser_dialect()
                            .is::<sqlparser::dialect::PostgreSqlDialect>()
                        {
                            referenced_table.stored_table_name().into_owned()
                        } else {
                            referenced_table.table_name().to_string()
                        },
                        host_table: if self
                            .dialect()
                            .sqlparser_dialect()
                            .is::<sqlparser::dialect::PostgreSqlDialect>()
                        {
                            table.stored_table_name().into_owned()
                        } else {
                            table.table_name().to_string()
                        },
                    }
                })?;
                edges.push((referenced_table_number, table_number));
            }
        }

        // There is no guarantee that the foreign keys in a table are ordered,
        // so it is necessary to sort and deduplicate the edges.
        edges.sort_unstable();
        // Furthermore, there is no guarantee that there are no foreign keys
        // referencing the same table, so we deduplicate the edges as well.
        edges.dedup();

        let dag: SquareCSR2D<CSR2D<usize, usize, usize>> = GenericEdgesBuilder::default()
            .expected_shape(tables.len())
            .edges(edges)
            .build()
            .map_err(|error| {
                Error::TableDependencyGraph {
                    catalog_name: self.catalog_name().to_string(),
                    reason: error.to_string(),
                }
            })?;
        let dag_ordering = dag.kahn().map_err(|_| {
            Error::CyclicTableDependencies { catalog_name: self.catalog_name().to_string() }
        })?;

        let mut ordered_tables = tables.clone();
        for (table_index, table) in dag_ordering.into_iter().zip(tables.iter()) {
            ordered_tables[table_index] = table;
        }

        Ok(ordered_tables)
    }

    /// Iterates over the functions created in the database, and under
    /// PostgreSQL every function `pg_catalog` provides.
    ///
    /// # Example
    ///
    /// ```rust
    /// #  fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    /// use sqlparser::dialect::PostgreSqlDialect;
    ///
    /// let sql = "
    /// CREATE FUNCTION add_one(x INT) RETURNS INT LANGUAGE sql AS 'SELECT x + 1;';
    /// CREATE FUNCTION greet(name TEXT) RETURNS TEXT LANGUAGE sql AS 'SELECT \"Hello, \" || name;';
    /// ";
    /// let db = ParserDB::parse(&GenericDialect {}, sql)?;
    /// let function_names: Vec<&str> = db.functions().map(|f| f.name()).collect();
    /// assert_eq!(function_names, ["add_one", "greet"]);
    ///
    /// // PostgreSQL also provides `pg_catalog.generate_series` and the rest.
    /// let db = ParserDB::parse(&PostgreSqlDialect {}, sql)?;
    /// assert!(db.functions().any(|f| f.name() == "generate_series"));
    /// # Ok(())
    /// # }
    /// ```
    fn functions(&self) -> impl Iterator<Item = &Self::Function>;

    /// Iterates over the functions whose stored name folds to what `name`
    /// folds to, in every schema.
    ///
    /// Every lookup of `name`, whatever its quoting, schema and comparison,
    /// reaches a subset of these, so a caller narrows them under its own
    /// rule instead of walking [`Self::functions`].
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
    ///     "CREATE FUNCTION \"Series\"() RETURNS INT LANGUAGE sql AS 'SELECT 1';",
    /// )?;
    /// // The overloads PostgreSQL provides in `pg_catalog`.
    /// assert_eq!(db.functions_named("generate_series").count(), 9);
    /// assert_eq!(db.functions_named("SERIES").count(), 1);
    /// assert_eq!(db.functions_named("absent").count(), 0);
    /// # Ok(())
    /// # }
    /// ```
    fn functions_named<'db>(&'db self, name: &str) -> impl Iterator<Item = &'db Self::Function> {
        self.functions().filter(move |function| {
            IdentifierCase::Folded.identifiers_match(function.name(), false, name, false)
        })
    }

    /// Returns the body `function` runs, parsed under the dialect of this
    /// database, which [`FunctionLike::parsed_body`] answers with.
    ///
    /// The body here parses the text again on every call.
    /// [`GenericDB`](crate::structs::GenericDB) overrides it to parse each
    /// body of a function it holds once, whatever type the function is.
    ///
    /// # Errors
    ///
    /// Returns the errors [`FunctionLike::parsed_body`] describes.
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
    ///     "CREATE FUNCTION one() RETURNS INT LANGUAGE sql AS 'SELECT 1';",
    /// )?;
    /// let one = db.functions_named("one").next().expect("Function should exist");
    /// let ParsedBody::Statements(statements) = db.parsed_function_body(one)? else {
    ///     panic!("an SQL body parses into statements");
    /// };
    /// assert_eq!(statements[0].to_string(), "SELECT 1");
    /// # Ok(())
    /// # }
    /// ```
    fn parsed_function_body<'f>(
        &'f self,
        function: &'f Self::Function,
    ) -> Result<ParsedBody<'f>, LookupError> {
        parse_body(function, self)
    }

    /// Returns what `function` writes and the functions it starts, one link
    /// of the chains [`TriggerLike::unconfined_definer_read`] follows, or
    /// [`None`] when its body, a table it writes, a call or a trigger its
    /// writes fire cannot be read.
    ///
    /// A call to a function whose body cannot be read may change
    /// `search_path` for the names after it. Where such a name keeps the body
    /// from being read, the link is the one that holds when those functions
    /// keep the path, and [`WriteLink::trusted_functions`] names them.
    ///
    /// The body here reads the function again on every call.
    /// [`GenericDB`](crate::structs::GenericDB) overrides it to read each
    /// function it holds once.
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
    ///     "CREATE TABLE audit (id INT PRIMARY KEY);
    ///      CREATE TABLE line (audit_id INT REFERENCES audit (id) ON DELETE CASCADE);
    ///      CREATE FUNCTION check_audit() RETURNS TRIGGER LANGUAGE plpgsql AS $$
    ///      BEGIN RETURN NEW; END $$;
    ///      CREATE TRIGGER checked BEFORE INSERT ON audit
    ///          FOR EACH ROW EXECUTE FUNCTION check_audit();
    ///      CREATE FUNCTION log_change() RETURNS VOID LANGUAGE sql AS
    ///          'INSERT INTO audit (id) VALUES (1)';",
    /// )?;
    /// let log = db.functions_named("log_change").next().expect("Function should exist");
    /// let link = db.write_link(log).expect("the body reads");
    /// assert_eq!(link.written_tables()[0].table_name(), "audit");
    /// assert_eq!(link.cascaded_tables()[0].table_name(), "line");
    /// let started: Vec<_> = link.started_functions().map(FunctionLike::name).collect();
    /// assert_eq!(started, ["check_audit"]);
    /// # Ok(())
    /// # }
    /// ```
    fn write_link<'db>(&'db self, function: &'db Self::Function) -> Option<WriteLink<'db, Self>> {
        write_link(self, function)
    }

    /// Returns the triggers that execute `function`, in the order of
    /// [`Self::triggers`], as [`FunctionLike::triggers`] answers them.
    ///
    /// The body here asks every trigger on each call.
    /// [`GenericDB`](crate::structs::GenericDB) overrides it to file the
    /// triggers it holds by function once.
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
    ///     "CREATE TABLE a (id INT);
    ///      CREATE FUNCTION touch() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RETURN NEW; END $$;
    ///      CREATE TRIGGER on_a BEFORE INSERT ON a FOR EACH ROW EXECUTE FUNCTION touch();",
    /// )?;
    /// let touch = db.functions_named("touch").next().expect("Function should exist");
    /// let names: Vec<&str> = db.triggers_executing(touch).map(TriggerLike::name).collect();
    /// assert_eq!(names, ["on_a"]);
    /// # Ok(())
    /// # }
    /// ```
    fn triggers_executing<'db>(
        &'db self,
        function: &'db Self::Function,
    ) -> impl Iterator<Item = &'db Self::Trigger> {
        self.triggers().filter(move |trigger| {
            trigger.function(self).is_some_and(|executed| core::ptr::eq(executed, function))
        })
    }

    /// Returns the triggers a referential action of a foreign key can fire, in
    /// the order of [`Self::triggers`], which PostgreSQL then runs as the
    /// owner of the table. A trigger that cannot be read is an error in its
    /// place.
    ///
    /// The body here reads the foreign keys behind every trigger on every
    /// call. [`GenericDB`](crate::structs::GenericDB) overrides it to read
    /// those of each trigger it holds once.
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
    ///     "CREATE TABLE audit (id INT PRIMARY KEY);
    ///      CREATE TABLE line (audit_id INT REFERENCES audit (id) ON DELETE CASCADE);
    ///      CREATE FUNCTION note() RETURNS TRIGGER LANGUAGE plpgsql AS 'BEGIN RETURN OLD; END';
    ///      CREATE TRIGGER audit_gone AFTER DELETE ON audit FOR EACH ROW EXECUTE FUNCTION note();
    ///      CREATE TRIGGER line_gone AFTER DELETE ON line FOR EACH ROW EXECUTE FUNCTION note();",
    /// )?;
    /// let fired: Vec<_> = db.cascade_fired_triggers().collect::<Result<_, _>>()?;
    /// assert_eq!(fired.iter().map(|trigger| trigger.name()).collect::<Vec<_>>(), ["line_gone"]);
    /// # Ok(())
    /// # }
    /// ```
    fn cascade_fired_triggers(&self) -> impl Iterator<Item = Result<&Self::Trigger, LookupError>> {
        self.triggers().filter_map(|trigger| {
            cascade_fired(self, trigger).map(|fired| fired.then_some(trigger)).transpose()
        })
    }

    /// Returns whether PostgreSQL evaluates the `USING` clause of `policy`
    /// to true, raising nothing, on every row its table can store, and false
    /// wherever that is not certain and for a policy without the clause.
    ///
    /// The body here reads the clause again on every call.
    /// [`GenericDB`](crate::structs::GenericDB) overrides it to read that of
    /// each policy it holds once.
    ///
    /// # Errors
    ///
    /// Returns the lookup errors finding the table of the policy and
    /// resolving what its clause and the checks of the table name.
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
    ///     "CREATE TABLE a (id INT NOT NULL CHECK (id > 0));
    ///      CREATE POLICY every ON a USING (id > 0);
    ///      CREATE POLICY some ON a USING (id > 1);",
    /// )?;
    /// for policy in db.policies() {
    ///     assert_eq!(db.policy_admits_every_row(policy)?, policy.name() == "every");
    /// }
    /// # Ok(())
    /// # }
    /// ```
    fn policy_admits_every_row(&self, policy: &Self::Policy) -> Result<bool, LookupError> {
        policy_admits_every_row(self, policy)
    }

    /// Returns what `column` can hold on a row its table stores, under its
    /// type, `NOT NULL`, the checks of its domain, its stored generation
    /// expression and the validated checks of the table reading it alone.
    ///
    /// The body here reads the checks again on every call.
    /// [`GenericDB`](crate::structs::GenericDB) overrides it to read those
    /// of each column it holds once.
    ///
    /// # Errors
    ///
    /// Returns the lookup errors resolving what the checks and the
    /// generation expression name.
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
    ///     "CREATE TABLE a (free INT, checked INT CHECK (checked > 0));",
    /// )?;
    /// let table = db.tables().next().expect("Table should exist");
    /// let values = table
    ///     .columns(&db)?
    ///     .map(|column| db.stored_column_values(column))
    ///     .collect::<Result<Vec<_>, _>>()?;
    /// assert_ne!(values[0], values[1]);
    /// # Ok(())
    /// # }
    /// ```
    fn stored_column_values<'db>(
        &'db self,
        column: &'db Self::Column,
    ) -> Result<Cow<'db, StoredColumnValues>, LookupError> {
        stored_column_values(self, column).map(Cow::Owned)
    }

    /// Returns whether `foreign_key` extends the table it references, as
    /// [`ForeignKeyLike::is_extension_foreign_key`] answers it.
    ///
    /// The body here reads the key again on every call.
    /// [`GenericDB`](crate::structs::GenericDB) overrides it to read each key
    /// it holds once.
    ///
    /// # Errors
    ///
    /// Returns the lookup errors finding the tables and columns the key names
    /// and reading the checks of its host columns.
    ///
    /// # Example
    ///
    /// ```rust
    /// # fn main() -> Result<(), sql_traits::errors::Error> {
    /// use sql_traits::prelude::*;
    ///
    /// let db = ParserDB::parse(
    ///     &GenericDialect {},
    ///     "CREATE TABLE parent (id INT PRIMARY KEY);
    ///      CREATE TABLE child (id INT PRIMARY KEY REFERENCES parent (id));",
    /// )?;
    /// let child = db.table_by_stored_identity(None, "child").expect("Table should exist");
    /// let key = child.foreign_keys(&db)?.next().expect("Key should exist");
    /// assert!(db.is_extension_foreign_key(key)?);
    /// # Ok(())
    /// # }
    /// ```
    fn is_extension_foreign_key(
        &self,
        foreign_key: &Self::ForeignKey,
    ) -> Result<bool, LookupError> {
        is_extension_foreign_key(self, foreign_key)
    }

    /// Returns the tables `table` extends, directly or through another, each
    /// once and in their order, as
    /// [`TableLike::ancestral_extended_tables`] answers them.
    ///
    /// The body here follows the foreign keys again on every call.
    /// [`GenericDB`](crate::structs::GenericDB) overrides it to follow those
    /// of each table it holds once.
    ///
    /// # Errors
    ///
    /// Returns the errors [`TableLike::ancestral_extended_tables`] returns.
    ///
    /// # Example
    ///
    /// ```rust
    /// # fn main() -> Result<(), sql_traits::errors::Error> {
    /// use sql_traits::prelude::*;
    ///
    /// let db = ParserDB::parse(
    ///     &GenericDialect {},
    ///     "CREATE TABLE a (id INT PRIMARY KEY);
    ///      CREATE TABLE b (id INT PRIMARY KEY REFERENCES a (id));
    ///      CREATE TABLE c (id INT PRIMARY KEY REFERENCES b (id));",
    /// )?;
    /// let table = db.table_by_stored_identity(None, "c").expect("Table should exist");
    /// let names: Vec<&str> =
    ///     db.ancestral_extended_tables(table)?.map(TableLike::table_name).collect();
    /// assert_eq!(names, ["a", "b"]);
    /// # Ok(())
    /// # }
    /// ```
    fn ancestral_extended_tables<'db>(
        &'db self,
        table: &'db Self::Table,
    ) -> Result<impl Iterator<Item = &'db Self::Table>, LookupError> {
        ancestral_extended_tables(self, table).map(Vec::into_iter)
    }

    /// Returns the tables and foreign tables naming `table` in an `INHERITS`
    /// list, in the order of [`Self::tables_and_foreign_tables`], as
    /// [`TableLike::inheritors`] answers them.
    ///
    /// The body here reads the parents of every table on every call.
    /// [`GenericDB`](crate::structs::GenericDB) overrides it to read them
    /// once.
    ///
    /// # Errors
    ///
    /// Returns the errors [`TableLike::inherits_from`] returns for any table
    /// of the database.
    ///
    /// # Example
    ///
    /// ```rust
    /// # fn main() -> Result<(), sql_traits::errors::Error> {
    /// use sql_traits::prelude::*;
    ///
    /// let db = ParserDB::parse(
    ///     &GenericDialect {},
    ///     "CREATE TABLE docs (id INT);
    ///      CREATE TABLE secret_docs (classification TEXT) INHERITS (docs);",
    /// )?;
    /// let docs = db.table_by_stored_identity(None, "docs").expect("Table should exist");
    /// let names: Vec<&str> = db.tables_inheriting(docs)?.map(TableLike::table_name).collect();
    /// assert_eq!(names, ["secret_docs"]);
    /// # Ok(())
    /// # }
    /// ```
    fn tables_inheriting<'db>(
        &'db self,
        table: &'db Self::Table,
    ) -> Result<impl Iterator<Item = &'db Self::Table>, LookupError> {
        tables_inheriting(self, table).map(Vec::into_iter)
    }

    /// Returns the type of the catalog each argument of `function` is
    /// declared with, in the order of [`FunctionLike::argument_types`], or
    /// `None` for a declaration naming no type.
    ///
    /// The body here reads the declarations again on every call.
    /// [`GenericDB`](crate::structs::GenericDB) overrides it to read those
    /// of a function it holds once.
    ///
    /// # Example
    ///
    /// ```rust
    /// # fn main() -> Result<(), sql_traits::errors::Error> {
    /// use sql_traits::{prelude::*, structs::CatalogType};
    /// use sqlparser::dialect::PostgreSqlDialect;
    ///
    /// let db = ParserDB::parse(
    ///     &PostgreSqlDialect {},
    ///     "CREATE TYPE mood AS ENUM ('calm');
    ///      CREATE FUNCTION f(m mood) RETURNS INT LANGUAGE sql AS 'SELECT 1';",
    /// )?;
    /// let f = db.functions_named("f").next().expect("Function should exist");
    /// let mood = TargetName::new("mood", false).with_schema("public", false);
    /// assert_eq!(*db.argument_catalog_types(f), [Some(CatalogType::new(&mood))]);
    /// # Ok(())
    /// # }
    /// ```
    fn argument_catalog_types<'f>(
        &'f self,
        function: &'f Self::Function,
    ) -> Cow<'f, [Option<CatalogType>]> {
        Cow::Owned(declared_argument_types(function, self))
    }

    /// Returns the table stored under exactly this identity.
    ///
    /// Both parts are read as the catalog holds them, the form
    /// [`TableLike::stored_table_schema`] and [`TableLike::stored_table_name`]
    /// report: nothing folds, no quoting is interpreted, so a quote character
    /// stands for itself and matches only a stored name carrying one, and a
    /// table stored without a schema is not reached by a `public` qualifier.
    /// A caller that normalized a name once asks for that name back this way.
    ///
    /// [`Self::table_by_target`] answers the other question, what a written
    /// reference denotes, so it folds an unquoted name and reads no schema and
    /// `public` as one place.
    ///
    /// The body here scans [`Self::tables`], which an implementation holding
    /// an index of its own overrides, as [`GenericDB`] does.
    ///
    /// [`GenericDB`]: crate::structs::GenericDB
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
    ///     "CREATE TABLE \"Docs\" (id INT); CREATE TABLE plain (id INT);",
    /// )?;
    ///
    /// assert!(db.table_by_stored_identity(None, "Docs").is_some());
    /// assert!(db.table_by_stored_identity(None, "docs").is_none());
    /// assert!(db.table_by_stored_identity(Some("public"), "plain").is_none());
    /// assert!(db.table_by_stored_identity(None, "plain").is_some());
    ///
    /// // A written reference folds an unquoted name, and either spelling of
    /// // the default schema reaches a table stored in it.
    /// assert!(
    ///     db.table_by_target(TargetName::new("PLAIN", false), IdentifierCase::AsWritten)?.is_some()
    /// );
    /// assert!(
    ///     db.table_by_target(
    ///         TargetName::new("plain", false).with_schema("public", false),
    ///         IdentifierCase::AsWritten
    ///     )?
    ///     .is_some()
    /// );
    /// # Ok(())
    /// # }
    /// ```
    #[inline]
    fn table_by_stored_identity(&self, schema: Option<&str>, name: &str) -> Option<&Self::Table> {
        self.tables().find(|table| {
            table.stored_table_schema().as_deref() == schema && table.stored_table_name() == name
        })
    }

    /// Iterates over the plain views defined in the schema.
    ///
    /// Views are listed apart from tables rather than mixed in, because a view
    /// has no columns of its own and, unlike a table, cannot be written to in
    /// general.
    ///
    /// ```rust
    /// #  fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    ///
    /// let db = ParserDB::parse(
    ///     &GenericDialect {},
    ///     "CREATE TABLE t (id INT);
    ///      CREATE VIEW v AS SELECT id FROM t;
    ///      CREATE MATERIALIZED VIEW m AS SELECT id FROM t;",
    /// )?;
    /// assert_eq!(db.views().count(), 1);
    /// assert_eq!(db.tables().count(), 1);
    /// # Ok(())
    /// # }
    /// ```
    fn views(&self) -> impl Iterator<Item = &Self::View>;

    /// Iterates over the materialized views defined in the schema.
    ///
    /// ```rust
    /// #  fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    ///
    /// let db = ParserDB::parse(
    ///     &GenericDialect {},
    ///     "CREATE TABLE t (id INT); CREATE MATERIALIZED VIEW m AS SELECT id FROM t;",
    /// )?;
    /// assert_eq!(db.materialized_views().count(), 1);
    /// assert!(db.views().next().is_none());
    /// # Ok(())
    /// # }
    /// ```
    fn materialized_views(&self) -> impl Iterator<Item = &Self::MaterializedView>;

    /// Iterates over the sequences defined in the schema.
    ///
    /// ```rust
    /// #  fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    /// use sqlparser::dialect::PostgreSqlDialect;
    ///
    /// let db = ParserDB::parse(
    ///     &PostgreSqlDialect {},
    ///     "CREATE SEQUENCE ticket_seq;
    ///      GRANT USAGE ON SEQUENCE ticket_seq TO PUBLIC;",
    /// )?;
    /// assert_eq!(db.sequences().count(), 1);
    /// assert!(db.tables().next().is_none());
    /// # Ok(())
    /// # }
    /// ```
    fn sequences(&self) -> impl Iterator<Item = &Self::Sequence>;

    /// Iterates over the foreign tables, which [`Self::tables`] leaves out
    /// since their rows live behind a foreign server.
    ///
    /// ```rust
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    /// use sqlparser::dialect::PostgreSqlDialect;
    ///
    /// let db = ParserDB::parse(
    ///     &PostgreSqlDialect {},
    ///     "CREATE TABLE local (id INT);
    ///      CREATE FOREIGN TABLE remote (id INT, amount INT) SERVER warehouse;",
    /// )?;
    /// assert_eq!(db.tables().count(), 1);
    /// let remote = db.foreign_tables().next().expect("the foreign table is recorded");
    /// assert_eq!(remote.table_name(), "remote");
    /// assert_eq!(remote.columns(&db)?.count(), 2);
    /// assert!(remote.is_foreign(&db)?);
    /// # Ok(())
    /// # }
    /// ```
    fn foreign_tables(&self) -> impl Iterator<Item = &Self::Table>;

    /// Iterates over the tables and then the foreign tables.
    #[inline]
    fn tables_and_foreign_tables(&self) -> impl Iterator<Item = &Self::Table> {
        self.tables().chain(self.foreign_tables())
    }

    /// Iterates over the SQLite virtual tables, which [`Self::tables`] also
    /// lists.
    ///
    /// ```rust
    /// # fn main() -> Result<(), sql_traits::errors::Error> {
    /// use sql_traits::prelude::*;
    /// use sqlparser::dialect::SQLiteDialect;
    ///
    /// let db = ParserDB::parse(
    ///     &SQLiteDialect {},
    ///     "CREATE TABLE notes_log (id INT);
    ///      CREATE VIRTUAL TABLE notes USING fts5(body);",
    /// )?;
    /// assert_eq!(db.tables().count(), 2);
    /// let names: Vec<&str> = db.virtual_tables().map(TableLike::table_name).collect();
    /// assert_eq!(names, ["notes"]);
    /// # Ok(())
    /// # }
    /// ```
    #[inline]
    fn virtual_tables(&self) -> impl Iterator<Item = &Self::Table> {
        self.tables().filter(|table| matches!(table.is_virtual(self), Ok(true)))
    }

    /// Resolves a name a statement wrote into the table it denotes, comparing
    /// identifiers as `case` says the engine does.
    ///
    /// An unqualified name resolves through the first schema holding it, with
    /// the temporary schema `pg_temp` searched before [`Self::search_path`]
    /// unless the path names it, and a table stored without a schema resides
    /// in the default schema `public`. Under SQLite the path lists `temp`,
    /// `main` and the attached databases, and the default is `main`. What
    /// `case` decides is the comparison of each part, both the name and any
    /// qualifier, and of the schemas on the search path:
    /// [`IdentifierCase::AsWritten`] lets quoting decide, which is
    /// PostgreSQL's rule, [`IdentifierCase::Folded`] folds both sides, which
    /// is SQLite's, and [`IdentifierCase::Exact`] folds neither, which is
    /// MySQL with `lower_case_table_names = 0`.
    ///
    /// This is how PostgreSQL reads a name a query writes now. Unlike
    /// [`Self::table_by_target`], this walks the search path, and either
    /// reports an ambiguous name rather than picking a winner: two tables
    /// differing only in case are one name under folding.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::AmbiguousTableLookup`] when the name matches more
    /// than one table. A name matching none is `Ok(None)`.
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
    /// SET search_path TO app;
    /// CREATE TABLE app.docs (id INT);
    /// CREATE TEMP TABLE notes (id INT);
    /// ",
    /// )?;
    /// let resolve =
    ///     |name| db.resolve_target_table(TargetName::new(name, false), IdentifierCase::AsWritten);
    /// // The search path carries the bare name into `app`.
    /// assert_eq!(resolve("docs")?.unwrap().table_schema(), Some("app"));
    /// // The temporary schema is searched first.
    /// assert!(resolve("notes")?.unwrap().is_temporary());
    /// # Ok(())
    /// # }
    /// ```
    #[inline]
    fn resolve_target_table(
        &self,
        target: TargetName<'_>,
        case: IdentifierCase,
    ) -> Result<Option<&Self::Table>, LookupError> {
        resolve_target_on_search_path_in_iter(
            crate::impls::SqlparserDialect::for_error_names(self.dialect()),
            Namespaces::of_database(self),
            self.tables(),
            &target,
            || self.search_path(),
            case,
            |key| relation_name_is_claimed(self, key, case),
        )
    }

    /// Resolves a name a statement wrote into the plain view it denotes,
    /// applying the same rules as [`Self::resolve_target_table`].
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::AmbiguousTableLookup`] when the name matches more
    /// than one view, and [`LookupError::InvalidObjectName`] when the name is
    /// malformed.
    #[inline]
    fn resolve_target_view(
        &self,
        target: TargetName<'_>,
        case: IdentifierCase,
    ) -> Result<Option<&Self::View>, LookupError> {
        resolve_view_on_search_path_in_iter(
            crate::impls::SqlparserDialect::for_error_names(self.dialect()),
            Namespaces::of_database(self),
            self.views(),
            &target,
            || self.search_path(),
            case,
            |key| relation_name_is_claimed(self, key, case),
        )
    }

    /// Resolves a name a statement wrote into the materialized view it denotes,
    /// applying the same rules as [`Self::resolve_target_table`].
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::AmbiguousTableLookup`] when the name matches more
    /// than one materialized view, and [`LookupError::InvalidObjectName`] when
    /// the name is malformed.
    #[inline]
    fn resolve_target_materialized_view(
        &self,
        target: TargetName<'_>,
        case: IdentifierCase,
    ) -> Result<Option<&Self::MaterializedView>, LookupError> {
        resolve_view_on_search_path_in_iter(
            crate::impls::SqlparserDialect::for_error_names(self.dialect()),
            Namespaces::of_database(self),
            self.materialized_views(),
            &target,
            || self.search_path(),
            case,
            |key| relation_name_is_claimed(self, key, case),
        )
    }

    /// Resolves a name a statement wrote into the relation it denotes,
    /// whether table, foreign table, plain view, materialized view or
    /// sequence, applying the same rules as [`Self::resolve_target_table`].
    ///
    /// The five kinds share one pool of names, so at most one kind answers a
    /// name and the kind that holds it is the answer.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::AmbiguousTableLookup`] when the name matches
    /// more than one relation, and [`LookupError::InvalidObjectName`] when
    /// the name is malformed.
    ///
    /// # Example
    ///
    /// ```rust
    /// # fn main() -> Result<(), sql_traits::errors::Error> {
    /// use sql_traits::prelude::*;
    ///
    /// let db = ParserDB::parse(&GenericDialect {},
    ///     "
    /// CREATE SCHEMA app;
    /// SET search_path TO app;
    /// CREATE TABLE app.docs (id INT);
    /// CREATE VIEW app.indexed AS SELECT id FROM docs;
    /// ",
    /// )?;
    /// let resolve = |name| db.resolve_target_relation(TargetName::new(name, false), IdentifierCase::AsWritten);
    /// assert!(matches!(
    ///     resolve("docs")?,
    ///     Some(Relation::Table(table)) if table.table_name() == "docs"
    /// ));
    /// assert!(matches!(
    ///     resolve("indexed")?,
    ///     Some(Relation::View(view)) if view.view_name() == "indexed"
    /// ));
    /// # Ok(())
    /// # }
    /// ```
    #[inline]
    fn resolve_target_relation(
        &self,
        target: TargetName<'_>,
        case: IdentifierCase,
    ) -> Result<Option<Relation<'_, Self>>, LookupError> {
        if let Some(table) = self.resolve_target_table(target.clone(), case)? {
            return Ok(Some(Relation::Table(table)));
        }
        if let Some(table) = self.resolve_target_foreign_table(target.clone(), case)? {
            return Ok(Some(Relation::ForeignTable(table)));
        }
        if let Some(view) = self.resolve_target_view(target.clone(), case)? {
            return Ok(Some(Relation::View(view)));
        }
        if let Some(view) = self.resolve_target_materialized_view(target.clone(), case)? {
            return Ok(Some(Relation::MaterializedView(view)));
        }
        Ok(self.resolve_target_sequence(target, case)?.map(Relation::Sequence))
    }

    /// Resolves a name a statement wrote into the relation it denotes when the
    /// statement runs under `search_path` rather than under
    /// [`Self::search_path`], applying every other rule of
    /// [`Self::resolve_target_relation`].
    ///
    /// A function that sets its own `search_path` runs a string body under
    /// that path, whatever the caller's session holds, which is what this
    /// answers for. The temporary schema `pg_temp` is still searched first
    /// unless `search_path` names it.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::AmbiguousTableLookup`] when the name matches
    /// more than one relation. A name matching none is `Ok(None)`.
    ///
    /// # Example
    ///
    /// ```rust
    /// # fn main() -> Result<(), sql_traits::errors::Error> {
    /// use sql_traits::prelude::*;
    ///
    /// let db = ParserDB::parse(
    ///     &GenericDialect {},
    ///     "CREATE SCHEMA app; CREATE VIEW app.docs AS SELECT 1 AS id; CREATE TABLE docs (id INT);",
    /// )?;
    /// let docs = || TargetName::new("docs", false);
    /// let case = IdentifierCase::AsWritten;
    /// let on_app = db.resolve_target_relation_on_path(docs(), &[("app", false)], case)?;
    /// assert!(matches!(on_app, Some(Relation::View(_))));
    /// let on_public = db.resolve_target_relation_on_path(docs(), &[("public", false)], case)?;
    /// assert!(matches!(on_public, Some(Relation::Table(_))));
    /// // An emptied path reaches no unqualified name.
    /// assert!(db.resolve_target_relation_on_path(docs(), &[("", false)], case)?.is_none());
    /// # Ok(())
    /// # }
    /// ```
    #[inline]
    fn resolve_target_relation_on_path<S: AsRef<str>>(
        &self,
        target: TargetName<'_>,
        search_path: &[(S, bool)],
        case: IdentifierCase,
    ) -> Result<Option<Relation<'_, Self>>, LookupError> {
        let path = || search_path.iter().map(|(schema, quoted)| (schema.as_ref(), *quoted));
        let claimed = |key: &RelationKey| relation_name_is_claimed(self, key, case);
        if let Some(table) = resolve_target_on_search_path_in_iter(
            crate::impls::SqlparserDialect::for_error_names(self.dialect()),
            Namespaces::of_database(self),
            self.tables(),
            &target,
            path,
            case,
            claimed,
        )? {
            return Ok(Some(Relation::Table(table)));
        }
        if let Some(table) = resolve_target_on_search_path_in_iter(
            crate::impls::SqlparserDialect::for_error_names(self.dialect()),
            Namespaces::of_database(self),
            self.foreign_tables(),
            &target,
            path,
            case,
            claimed,
        )? {
            return Ok(Some(Relation::ForeignTable(table)));
        }
        if let Some(view) = resolve_view_on_search_path_in_iter(
            crate::impls::SqlparserDialect::for_error_names(self.dialect()),
            Namespaces::of_database(self),
            self.views(),
            &target,
            path,
            case,
            claimed,
        )? {
            return Ok(Some(Relation::View(view)));
        }
        if let Some(view) = resolve_view_on_search_path_in_iter(
            crate::impls::SqlparserDialect::for_error_names(self.dialect()),
            Namespaces::of_database(self),
            self.materialized_views(),
            &target,
            path,
            case,
            claimed,
        )? {
            return Ok(Some(Relation::MaterializedView(view)));
        }
        resolve_sequence_on_search_path_in_iter(
            crate::impls::SqlparserDialect::for_error_names(self.dialect()),
            Namespaces::of_database(self),
            self.sequences(),
            &target,
            path,
            case,
            claimed,
        )
        .map(|sequence| sequence.map(Relation::Sequence))
    }

    /// Resolves a reference a stored object carries into the relation it
    /// names, of whatever kind, reading the name the way ingestion bound it.
    ///
    /// Ingestion rewrites every stored reference to the qualifier of the
    /// relation it reached when the object was created, leaving it bare only
    /// for a relation stored bare. So the name is read with no search path,
    /// comparing under [`Self::identifier_case`], the rule it was bound
    /// under, and neither a later path nor a later temporary relation of the
    /// same name reaches it, exactly as PostgreSQL keeps the object it bound.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::AmbiguousTableLookup`] when the name matches
    /// more than one relation, and [`LookupError::InvalidObjectName`] when
    /// the name is malformed.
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
    /// CREATE TABLE docs (id INT);
    /// CREATE VIEW indexed AS SELECT id FROM docs;
    /// ",
    /// )?;
    /// // The bound name reads without a search path, bare for the default
    /// // schema.
    /// assert!(matches!(
    ///     db.resolve_bound_relation(TargetName::new("docs", false))?,
    ///     Some(Relation::Table(_))
    /// ));
    /// assert!(matches!(
    ///     db.resolve_bound_relation(TargetName::new("indexed", false))?,
    ///     Some(Relation::View(_))
    /// ));
    /// # Ok(())
    /// # }
    /// ```
    #[inline]
    fn resolve_bound_relation(
        &self,
        target: TargetName<'_>,
    ) -> Result<Option<Relation<'_, Self>>, LookupError> {
        let case = self.identifier_case();
        if let Some(table) = self.table_by_target(target.clone(), case)? {
            return Ok(Some(Relation::Table(table)));
        }
        if let Some(table) = self.foreign_table_by_target(target.clone(), case)? {
            return Ok(Some(Relation::ForeignTable(table)));
        }
        if let Some(view) = self.view_by_target(target.clone(), case)? {
            return Ok(Some(Relation::View(view)));
        }
        if let Some(view) = self.materialized_view_by_target(target.clone(), case)? {
            return Ok(Some(Relation::MaterializedView(view)));
        }
        self.sequence_by_target(target, case).map(|sequence| sequence.map(Relation::Sequence))
    }

    /// Resolves a name a statement wrote into the sequence it denotes,
    /// applying the same rules as [`Self::resolve_target_table`].
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::AmbiguousTableLookup`] when the name matches more
    /// than one sequence, and [`LookupError::InvalidObjectName`] when the name
    /// is malformed.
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
    ///     "CREATE SCHEMA app;
    ///      CREATE SEQUENCE app.ticket_seq;
    ///      SET search_path = app, public;",
    /// )?;
    /// let sequence = db
    ///     .resolve_target_sequence(TargetName::new("ticket_seq", false), IdentifierCase::AsWritten)?
    ///     .expect("the path reaches `app`");
    /// assert_eq!(sequence.sequence_schema(), Some("app"));
    /// # Ok(())
    /// # }
    /// ```
    #[inline]
    fn resolve_target_sequence(
        &self,
        target: TargetName<'_>,
        case: IdentifierCase,
    ) -> Result<Option<&Self::Sequence>, LookupError> {
        resolve_sequence_on_search_path_in_iter(
            crate::impls::SqlparserDialect::for_error_names(self.dialect()),
            Namespaces::of_database(self),
            self.sequences(),
            &target,
            || self.search_path(),
            case,
            |key| relation_name_is_claimed(self, key, case),
        )
    }

    /// Resolves a name a statement wrote into the foreign table it denotes,
    /// applying the same rules as [`Self::resolve_target_table`].
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::AmbiguousTableLookup`] when the name matches more
    /// than one foreign table.
    #[inline]
    fn resolve_target_foreign_table(
        &self,
        target: TargetName<'_>,
        case: IdentifierCase,
    ) -> Result<Option<&Self::Table>, LookupError> {
        resolve_target_on_search_path_in_iter(
            crate::impls::SqlparserDialect::for_error_names(self.dialect()),
            Namespaces::of_database(self),
            self.foreign_tables(),
            &target,
            || self.search_path(),
            case,
            |key| relation_name_is_claimed(self, key, case),
        )
    }

    /// Returns the table an identifier and its optional qualifier name,
    /// comparing them as `case` says the engine does and consulting no search
    /// path, so an unqualified target names the default schema, `public` or
    /// SQLite's `main`, and a qualifier naming it reaches a table stored
    /// without one.
    ///
    /// Takes the name in parts, which is what a caller holding identifier
    /// values rather than written SQL has, so a table really called
    /// `my.table` or `we"ird` is reachable. Read written text into parts with
    /// [`TargetName::parse`], which keeps a dot or a doubled quote inside the
    /// identifier it belongs to.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::AmbiguousTableLookup`] when the name matches
    /// more than one table, which folding can make of two stored spellings.
    ///
    /// # Example
    ///
    /// ```rust
    /// # fn main() -> Result<(), sql_traits::errors::Error> {
    /// use sql_traits::prelude::*;
    ///
    /// let db = ParserDB::parse(
    ///     &GenericDialect {},
    ///     "CREATE SCHEMA app;
    ///      CREATE TABLE app.docs (id INT);
    ///      CREATE TABLE plain (id INT);
    ///      CREATE TABLE \"Mixed\" (id INT);
    ///      CREATE TABLE \"my.table\" (id INT);",
    /// )?;
    /// let case = IdentifierCase::AsWritten;
    /// let docs = TargetName::new("docs", false).with_schema("app", false);
    /// assert_eq!(db.table_by_target(docs, case)?.and_then(TableLike::table_schema), Some("app"));
    ///
    /// // Either spelling of the default schema names one place, and an
    /// // unquoted name folds while a quoted one stands as written.
    /// let plain = TargetName::new("PLAIN", false).with_schema("public", false);
    /// assert!(db.table_by_target(plain, case)?.is_some());
    /// assert!(db.table_by_target(TargetName::new("Mixed", true), case)?.is_some());
    /// assert!(db.table_by_target(TargetName::new("mixed", false), case)?.is_none());
    ///
    /// // A dot inside an identifier is part of it, which no text lookup can say.
    /// assert!(db.table_by_target(TargetName::new("my.table", true), case)?.is_some());
    /// let parsed = TargetName::parse("\"my.table\"").expect("one identifier");
    /// assert!(db.table_by_target(parsed, case)?.is_some());
    /// # Ok(())
    /// # }
    /// ```
    #[inline]
    fn table_by_target(
        &self,
        target: TargetName<'_>,
        case: IdentifierCase,
    ) -> Result<Option<&Self::Table>, LookupError> {
        resolve_target_in_iter(
            crate::impls::SqlparserDialect::for_error_names(self.dialect()),
            Namespaces::of_database(self),
            self.tables(),
            &target,
            case,
        )
    }

    /// Returns the foreign table a name in parts denotes, applying the same
    /// rules as [`Self::table_by_target`].
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::AmbiguousTableLookup`] when the name matches
    /// more than one foreign table.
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
    ///     "CREATE FOREIGN TABLE remote (id INT) SERVER warehouse;",
    /// )?;
    /// let target = || TargetName::new("remote", false);
    /// assert!(db.foreign_table_by_target(target(), IdentifierCase::AsWritten)?.is_some());
    /// // A foreign table is no table, so the table lookup does not reach it.
    /// assert!(db.table_by_target(target(), IdentifierCase::AsWritten)?.is_none());
    /// # Ok(())
    /// # }
    /// ```
    #[inline]
    fn foreign_table_by_target(
        &self,
        target: TargetName<'_>,
        case: IdentifierCase,
    ) -> Result<Option<&Self::Table>, LookupError> {
        resolve_target_in_iter(
            crate::impls::SqlparserDialect::for_error_names(self.dialect()),
            Namespaces::of_database(self),
            self.foreign_tables(),
            &target,
            case,
        )
    }

    /// Returns the plain view a name in parts denotes, applying the same rules
    /// as [`Self::table_by_target`].
    ///
    /// A materialized view of that name answers [`None`] here: ask
    /// [`Self::materialized_view_by_target`] for those.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::AmbiguousTableLookup`] when the name matches
    /// more than one view.
    ///
    /// # Example
    ///
    /// ```rust
    /// # fn main() -> Result<(), sql_traits::errors::Error> {
    /// use sql_traits::prelude::*;
    ///
    /// let db = ParserDB::parse(
    ///     &GenericDialect {},
    ///     "CREATE TABLE t (id INT);
    ///      CREATE SCHEMA app;
    ///      CREATE VIEW app.v AS SELECT id FROM t;",
    /// )?;
    /// let case = IdentifierCase::AsWritten;
    /// let qualified = || TargetName::new("v", false).with_schema("app", false);
    /// assert!(db.view_by_target(qualified(), case)?.is_some());
    /// assert!(db.view_by_target(TargetName::new("v", false), case)?.is_none());
    /// assert!(db.materialized_view_by_target(qualified(), case)?.is_none());
    /// # Ok(())
    /// # }
    /// ```
    #[inline]
    fn view_by_target(
        &self,
        target: TargetName<'_>,
        case: IdentifierCase,
    ) -> Result<Option<&Self::View>, LookupError> {
        resolve_view_in_iter(
            crate::impls::SqlparserDialect::for_error_names(self.dialect()),
            Namespaces::of_database(self),
            self.views(),
            &target,
            case,
        )
    }

    /// Returns the materialized view a name in parts denotes, applying the
    /// same rules as [`Self::table_by_target`].
    ///
    /// A plain view of that name answers [`None`] here: ask
    /// [`Self::view_by_target`] for those.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::AmbiguousTableLookup`] when the name matches
    /// more than one materialized view.
    ///
    /// # Example
    ///
    /// ```rust
    /// # fn main() -> Result<(), sql_traits::errors::Error> {
    /// use sql_traits::prelude::*;
    ///
    /// let db = ParserDB::parse(
    ///     &GenericDialect {},
    ///     "CREATE TABLE t (id INT); CREATE MATERIALIZED VIEW m AS SELECT id FROM t;",
    /// )?;
    /// let case = IdentifierCase::AsWritten;
    /// assert!(db.materialized_view_by_target(TargetName::new("m", false), case)?.is_some());
    /// assert!(db.view_by_target(TargetName::new("m", false), case)?.is_none());
    /// # Ok(())
    /// # }
    /// ```
    #[inline]
    fn materialized_view_by_target(
        &self,
        target: TargetName<'_>,
        case: IdentifierCase,
    ) -> Result<Option<&Self::MaterializedView>, LookupError> {
        resolve_view_in_iter(
            crate::impls::SqlparserDialect::for_error_names(self.dialect()),
            Namespaces::of_database(self),
            self.materialized_views(),
            &target,
            case,
        )
    }

    /// Returns the sequence a name in parts denotes, applying the same rules
    /// as [`Self::table_by_target`].
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::AmbiguousTableLookup`] when the name matches
    /// more than one sequence.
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
    ///     "CREATE SCHEMA app; CREATE SEQUENCE app.ticket_seq;",
    /// )?;
    /// let case = IdentifierCase::AsWritten;
    /// let qualified = TargetName::new("ticket_seq", false).with_schema("app", false);
    /// assert!(db.sequence_by_target(qualified, case)?.is_some());
    /// assert!(db.sequence_by_target(TargetName::new("ticket_seq", false), case)?.is_none());
    /// # Ok(())
    /// # }
    /// ```
    #[inline]
    fn sequence_by_target(
        &self,
        target: TargetName<'_>,
        case: IdentifierCase,
    ) -> Result<Option<&Self::Sequence>, LookupError> {
        resolve_sequence_in_iter(
            crate::impls::SqlparserDialect::for_error_names(self.dialect()),
            Namespaces::of_database(self),
            self.sequences(),
            &target,
            case,
        )
    }

    /// Returns the function a name in parts denotes, applying the same rules
    /// as [`Self::table_by_target`].
    ///
    /// A registered builtin lives in `pg_catalog`, so it is asked for by that
    /// schema. Use [`Self::resolve_target_function`] to have the search path
    /// applied.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::AmbiguousFunctionLookup`] when the name carries
    /// more than one declaration, since resolution by name alone cannot
    /// choose between argument lists.
    ///
    /// # Example
    ///
    /// ```rust
    /// # fn main() -> Result<(), sql_traits::errors::Error> {
    /// use sql_traits::prelude::*;
    ///
    /// let db = ParserDB::parse(
    ///     &GenericDialect {},
    ///     "CREATE SCHEMA app;
    ///      CREATE FUNCTION add_one(x INT) RETURNS INT AS 'SELECT x + 1;';
    ///      CREATE FUNCTION app.touch() RETURNS INT AS 'SELECT 1;';",
    /// )?;
    /// let case = IdentifierCase::AsWritten;
    /// assert_eq!(
    ///     db.function_by_target(TargetName::new("add_one", false), case)?.map(FunctionLike::name),
    ///     Some("add_one")
    /// );
    /// let touch = TargetName::new("touch", false).with_schema("app", false);
    /// assert!(db.function_by_target(touch, case)?.is_some());
    /// assert!(db.function_by_target(TargetName::new("touch", false), case)?.is_none());
    /// # Ok(())
    /// # }
    /// ```
    #[inline]
    fn function_by_target(
        &self,
        target: TargetName<'_>,
        case: IdentifierCase,
    ) -> Result<Option<&Self::Function>, LookupError> {
        resolve_function_in_iter(
            Namespaces::of_database(self),
            self.functions(),
            &target,
            case,
            crate::impls::SqlparserDialect::for_error_names(self.dialect()),
        )
    }

    /// Returns the table ID for the given table object according to its
    /// position in the database's table iterator.
    ///
    /// # Arguments
    ///
    /// * `table` - Table object to get the ID for.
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
    /// let table2_id = db.table_id(table2).expect("Table ID for 'table2' should exist");
    /// assert_eq!(table2_id, 1);
    /// # Ok(())
    /// # }
    /// ```
    fn table_id(&self, table: &Self::Table) -> Option<usize>;

    /// Returns the table at the given table ID according to the database's
    /// table iterator ordering.
    ///
    /// # Arguments
    ///
    /// * `table_id` - Table ID to look up.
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
    /// ",
    /// )?;
    /// let table = db.table_by_id(1).expect("Table at ID 1 should exist");
    /// assert_eq!(table.table_name(), "table2");
    /// assert!(db.table_by_id(2).is_none());
    /// # Ok(())
    /// # }
    /// ```
    fn table_by_id(&self, table_id: usize) -> Option<&Self::Table> {
        self.tables().nth(table_id)
    }

    /// Returns the identity of a table or foreign table this database holds,
    /// or `None` for one it does not hold.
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
    ///     "CREATE TABLE t (id INT); DROP TABLE t; CREATE TABLE t (id INT);",
    /// )?;
    /// let table = db
    ///     .table_by_target(TargetName::new("t", false), IdentifierCase::AsWritten)?
    ///     .expect("the table exists");
    /// let identity = db.table_identity(table).expect("the table is held here");
    /// assert_eq!(db.table_by_identity(identity), Some(table));
    /// # Ok(())
    /// # }
    /// ```
    fn table_identity(&self, table: &Self::Table) -> Option<Self::RelationId>;

    /// Returns the identity of a plain view this database holds, or `None`
    /// for a view it does not hold.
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
    ///     "CREATE TABLE t (id INT); CREATE VIEW v AS SELECT id FROM t;
    ///      ALTER TABLE v RENAME TO w;",
    /// )?;
    /// let view = db.views().next().expect("one view");
    /// let identity = db.view_identity(view).expect("the view is held here");
    /// assert_eq!(db.view_by_identity(identity).map(ViewLike::view_name), Some("w"));
    /// # Ok(())
    /// # }
    /// ```
    fn view_identity(&self, view: &Self::View) -> Option<Self::RelationId>;

    /// Returns the identity of a materialized view this database holds, or
    /// `None` for one it does not hold.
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
    ///     "CREATE TABLE t (id INT); CREATE MATERIALIZED VIEW m AS SELECT id FROM t;",
    /// )?;
    /// let view = db.materialized_views().next().expect("one materialized view");
    /// let identity = db.materialized_view_identity(view).expect("the view is held here");
    /// assert_eq!(db.materialized_view_by_identity(identity), Some(view));
    /// assert_eq!(db.view_by_identity(identity), None);
    /// # Ok(())
    /// # }
    /// ```
    fn materialized_view_identity(&self, view: &Self::MaterializedView)
    -> Option<Self::RelationId>;

    /// Returns the identity of a table column this database holds, or `None`
    /// for a column it does not hold.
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
    ///     "CREATE TABLE t (a INT); ALTER TABLE t RENAME COLUMN a TO b;",
    /// )?;
    /// let table = db.tables().next().expect("one table");
    /// let column = table.columns(&db)?.next().expect("one column");
    /// let identity = db.column_identity(column).expect("the column is held here");
    /// assert_eq!(db.column_by_identity(identity).map(ColumnLike::column_name), Some("b"));
    /// # Ok(())
    /// # }
    /// ```
    fn column_identity(&self, column: &Self::Column) -> Option<Self::ColumnId>;

    /// Returns the table holding `identity`, or `None` when no table here
    /// holds it, because it was dropped, never created, or names a foreign
    /// table or a view.
    ///
    /// # Example
    ///
    /// ```rust
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    /// use sqlparser::{dialect::PostgreSqlDialect, parser::Parser};
    ///
    /// let ingestor = ParserDBIngestor::new(&PostgreSqlDialect {}, "catalog".to_owned());
    /// let mut ingestor = Parser::parse_sql(&PostgreSqlDialect {}, "CREATE TABLE t (id INT);")?
    ///     .into_iter()
    ///     .try_fold(ingestor, ParserDBIngestor::apply_statement)?;
    /// let before = ingestor.snapshot();
    /// let identity = before
    ///     .table_identity(before.tables().next().expect("one table"))
    ///     .expect("the table is held here");
    /// for statement in Parser::parse_sql(&PostgreSqlDialect {}, "ALTER TABLE t RENAME TO u;")? {
    ///     ingestor = ingestor.apply_statement(statement)?;
    /// }
    /// let after = ingestor.finish();
    /// assert_eq!(after.table_by_identity(identity).map(TableLike::table_name), Some("u"));
    /// # Ok(())
    /// # }
    /// ```
    fn table_by_identity(&self, identity: Self::RelationId) -> Option<&Self::Table> {
        self.tables().find(|table| self.table_identity(table) == Some(identity))
    }

    /// Returns the foreign table holding `identity`, or `None` when no foreign
    /// table here holds it.
    fn foreign_table_by_identity(&self, identity: Self::RelationId) -> Option<&Self::Table> {
        self.foreign_tables().find(|table| self.table_identity(table) == Some(identity))
    }

    /// Returns the plain view holding `identity`, or `None` when no plain
    /// view here holds it.
    fn view_by_identity(&self, identity: Self::RelationId) -> Option<&Self::View> {
        self.views().find(|view| self.view_identity(view) == Some(identity))
    }

    /// Returns the materialized view holding `identity`, or `None` when no
    /// materialized view here holds it.
    fn materialized_view_by_identity(
        &self,
        identity: Self::RelationId,
    ) -> Option<&Self::MaterializedView> {
        self.materialized_views()
            .find(|view| self.materialized_view_identity(view) == Some(identity))
    }

    /// Returns the table column holding `identity` with whatever name
    /// renames gave it, or `None` when no column here holds it, because it
    /// or its table was dropped.
    fn column_by_identity(&self, identity: Self::ColumnId) -> Option<&Self::Column> {
        self.tables_and_foreign_tables()
            .filter_map(|table| table.columns(self).ok())
            .flatten()
            .find(|column| self.column_identity(column) == Some(identity))
    }

    /// Returns the function stored under exactly this identity.
    ///
    /// Both parts are read as the catalog holds them, so nothing folds and a
    /// function stored without a schema is not reached by a `public`
    /// qualifier. This is the counterpart of
    /// [`Self::table_by_stored_identity`] for functions.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::AmbiguousFunctionLookup`] when the identity
    /// carries several declarations differing in their arguments, which this
    /// surface cannot choose between.
    ///
    /// # Example
    ///
    /// ```rust
    /// # fn main() -> Result<(), sql_traits::errors::Error> {
    /// use sql_traits::prelude::*;
    ///
    /// let db = ParserDB::parse(
    ///     &GenericDialect {},
    ///     "CREATE SCHEMA app; CREATE FUNCTION app.Touch() RETURNS INT AS 'SELECT 1;';",
    /// )?;
    ///
    /// assert!(db.function_by_stored_identity(Some("app"), "touch")?.is_some());
    /// assert!(db.function_by_stored_identity(Some("app"), "Touch")?.is_none());
    /// assert!(db.function_by_stored_identity(None, "touch")?.is_none());
    /// # Ok(())
    /// # }
    /// ```
    fn function_by_stored_identity(
        &self,
        schema: Option<&str>,
        name: &str,
    ) -> Result<Option<&Self::Function>, LookupError> {
        let candidates: Vec<&Self::Function> = self
            .functions()
            .filter(|function| function_has_stored_identity(*function, schema, name))
            .collect();
        resolve_one_function(
            &TargetName::new(name, true),
            &candidates,
            crate::impls::SqlparserDialect::for_error_names(self.dialect()),
        )
    }

    /// Resolves a name a statement wrote into the function it denotes,
    /// applying the same rules as [`Self::resolve_target_table`]: a qualified
    /// name matches in its own schema, an unqualified one resolves through the
    /// first schema holding it, and quoting decides case sensitivity on both
    /// parts. As in PostgreSQL, an unqualified name searches `pg_catalog`
    /// before [`Self::search_path`] unless the path names it, so a builtin is
    /// reached by its bare name.
    ///
    /// Resolution is by name only, so a name carrying several declarations
    /// is reported as ambiguous here rather than resolved. A written call is
    /// resolved by its arguments, the way PostgreSQL resolves it, by
    /// [`Self::functions_reached_by`] and [`Self::resolve_call`].
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::AmbiguousFunctionLookup`] when the name carries
    /// several declarations in the schema that wins.
    ///
    /// # Example
    ///
    /// ```rust
    /// # fn main() -> Result<(), sql_traits::errors::Error> {
    /// use sql_traits::{prelude::*, structs::TargetName};
    /// use sqlparser::dialect::PostgreSqlDialect;
    ///
    /// let db = ParserDB::parse(
    ///     &PostgreSqlDialect {},
    ///     "CREATE SCHEMA app;
    ///      CREATE FUNCTION app.touch() RETURNS INT LANGUAGE sql AS 'SELECT 1;';
    ///      SET search_path TO app;",
    /// )?;
    ///
    /// let touch = db
    ///     .resolve_target_function(TargetName::new("touch", false), IdentifierCase::AsWritten)?
    ///     .expect("the path carries `app`");
    /// assert_eq!(touch.name(), "touch");
    /// let qualified = TargetName::new("touch", false).with_schema("app", false);
    /// assert!(db.resolve_target_function(qualified, IdentifierCase::AsWritten)?.is_some());
    /// let builtin = TargetName::new("gen_random_uuid", false);
    /// let builtin = db.resolve_target_function(builtin, IdentifierCase::AsWritten)?;
    /// assert_eq!(
    ///     builtin.and_then(|f| f.target_name().schema().map(str::to_owned)).as_deref(),
    ///     Some("pg_catalog")
    /// );
    /// let absent = TargetName::new("absent", false);
    /// assert!(db.resolve_target_function(absent, IdentifierCase::AsWritten)?.is_none());
    /// # Ok(())
    /// # }
    /// ```
    fn resolve_target_function(
        &self,
        target: TargetName<'_>,
        case: IdentifierCase,
    ) -> Result<Option<&Self::Function>, LookupError> {
        resolve_function_on_search_path_in_iter(
            Namespaces::of_database(self),
            self.functions(),
            &target,
            function_search_path(|| self.search_path()),
            case,
            crate::impls::SqlparserDialect::for_error_names(self.dialect()),
        )
    }

    /// Resolves the name a trigger's `EXECUTE FUNCTION` writes into the
    /// function PostgreSQL binds the trigger to, the one its zero-argument
    /// lookup finds.
    ///
    /// The arguments a trigger writes reach the function as `TG_ARGV` and
    /// take no part in the lookup, so only a function taking no input
    /// arguments counts, and a name whose other declarations all take some,
    /// such as `log`, is not ambiguous here as it is for
    /// [`Self::resolve_target_function`]. A qualified name reaches its own
    /// schema. An unqualified one reaches the first schema holding such a
    /// function among `pg_catalog`, unless [`Self::search_path`] names it, and
    /// the schemas of the path. A procedure found there is no function a
    /// trigger runs, so the name then reaches nothing.
    ///
    /// A stored trigger names its function already bound, which
    /// [`TriggerLike::function`] reads, so this lookup serves a name read
    /// from a statement.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::InvalidObjectName`] when the name has more than
    /// two parts or a part built at run time.
    ///
    /// # Example
    ///
    /// ```rust
    /// # fn main() -> Result<(), sql_traits::errors::Error> {
    /// use sql_traits::prelude::*;
    /// use sqlparser::{
    ///     ast::{Ident, ObjectName},
    ///     dialect::PostgreSqlDialect,
    /// };
    ///
    /// let db = ParserDB::parse(
    ///     &PostgreSqlDialect {},
    ///     "CREATE FUNCTION log() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RETURN NEW; END $$;",
    /// )?;
    /// // `pg_catalog` declares `log` three times, each taking arguments.
    /// let log = TargetName::new("log", false);
    /// assert!(db.resolve_target_function(log, IdentifierCase::AsWritten).is_err());
    ///
    /// let called = ObjectName::from(vec![Ident::new("log")]);
    /// let function = db
    ///     .resolve_trigger_function(&called, IdentifierCase::AsWritten)?
    ///     .expect("the declared `log` takes no arguments");
    /// assert_eq!(function.argument_modes().count(), 0);
    /// # Ok(())
    /// # }
    /// ```
    fn resolve_trigger_function(
        &self,
        called: &ObjectName,
        case: IdentifierCase,
    ) -> Result<Option<&Self::Function>, LookupError> {
        let target = called_object_name(called)?;
        let Some(function) = zero_argument_function(
            self.functions_named(target.name()),
            called,
            || self.search_path(),
            case,
        ) else {
            return Ok(None);
        };
        Ok((function.kind(self)? != FunctionKind::Procedure).then_some(function))
    }

    /// Returns the functions a call written in any statement may run, as
    /// PostgreSQL gathers them before it weighs argument types.
    ///
    /// `call` is a function expression or a `FROM` item written as a call,
    /// as [`WrittenCall`] takes either.
    ///
    /// A qualified name reaches its own schema. An unqualified one reaches
    /// `pg_catalog`, unless [`Self::search_path`] names it, and every schema
    /// of the path, a function hidden by one taking the same arguments in a
    /// schema searched earlier left out. Only the functions taking the call's
    /// arguments count, as many as it passes with the trailing ones a default
    /// fills left out, a `VARIADIC` argument collecting the rest, and the
    /// names it passes under named notation. A function stored without a
    /// schema is in `public`.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::InvalidObjectName`] when the called name has
    /// more than two parts or a part built at run time.
    ///
    /// # Example
    ///
    /// ```rust
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    /// use sqlparser::{
    ///     ast::{Expr, SelectItem, SetExpr, Statement},
    ///     dialect::PostgreSqlDialect,
    ///     parser::Parser,
    /// };
    ///
    /// let db = ParserDB::parse(&PostgreSqlDialect {}, "")?;
    /// let Statement::Query(query) =
    ///     Parser::parse_sql(&PostgreSqlDialect {}, "SELECT array_agg(1)")?.remove(0)
    /// else {
    ///     unreachable!()
    /// };
    /// let SetExpr::Select(select) = *query.body else { unreachable!() };
    /// let SelectItem::UnnamedExpr(Expr::Function(call)) = &select.projection[0] else {
    ///     unreachable!()
    /// };
    /// // `array_agg` takes a scalar or an array, and both take one argument.
    /// let mut reached: Vec<_> = db
    ///     .functions_reached_by(call, IdentifierCase::AsWritten)?
    ///     .map(|function| function.argument_type_names(&db).collect::<Vec<_>>().join(", "))
    ///     .collect();
    /// reached.sort_unstable();
    /// assert_eq!(reached, ["anyarray", "anynonarray"]);
    /// # Ok(())
    /// # }
    /// ```
    fn functions_reached_by<'db, 'call>(
        &'db self,
        call: impl Into<WrittenCall<'call>>,
        case: IdentifierCase,
    ) -> Result<impl Iterator<Item = &'db Self::Function>, LookupError> {
        Ok(reached_functions(self, call.into(), case)?.into_iter().map(|(function, _)| function))
    }

    /// Returns what PostgreSQL does with a call written in any statement,
    /// given the type of each argument it writes, as its `func_get_detail`
    /// picks the function among [`Self::functions_reached_by`]. Of the
    /// functions whose parameters take the argument types by an implicit
    /// cast or a consistent polymorphic binding, an exact match wins, then
    /// the one with the most exact matches, then the one taking preferred
    /// types where a conversion is needed, then the one taking the
    /// categories untyped literals lean towards.
    ///
    /// Each entry of `argument_types` names a type, `unknown` for an untyped
    /// literal such as `NULL` or `'abc'`, or is [`None`] for an argument whose
    /// type the caller does not know. The answer is
    /// [`CallResolution::NotFound`] when PostgreSQL refuses the call as
    /// matching no function, `42883`, [`CallResolution::Ambiguous`] when it
    /// refuses it as matching several alike, `42725`, and
    /// [`CallResolution::Cast`] when it reads the call as a cast, which runs
    /// no function: a call of one unnamed argument named after a type that
    /// no function takes exactly, as `int8('5')`. When an argument type or
    /// a fact the selection needs is not known,
    /// [`CallResolution::Undetermined`] holds the functions still possible.
    /// Only the selection is judged, and the clauses the call writes, such
    /// as `DISTINCT` or `OVER`, are not.
    ///
    /// Answers [`None`] for a call PostgreSQL's grammar reads as an
    /// expression, such as `COALESCE` or `ROW`, and for one naming an
    /// argument by something other than an identifier.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::InvalidObjectName`] when the called name has
    /// more than two parts or a part built at run time, and
    /// [`LookupError::ArgumentTypeCount`] when `argument_types` does not hold
    /// one entry per argument `call` writes.
    ///
    /// # Example
    ///
    /// ```rust
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    /// use sqlparser::{
    ///     ast::{Expr, SelectItem, SetExpr, Statement},
    ///     dialect::PostgreSqlDialect,
    ///     parser::Parser,
    /// };
    ///
    /// let db = ParserDB::parse(
    ///     &PostgreSqlDialect {},
    ///     "CREATE FUNCTION f(x INT) RETURNS INT LANGUAGE sql AS 'SELECT x';
    ///      CREATE FUNCTION f(x BYTEA) RETURNS BYTEA LANGUAGE sql AS 'SELECT x';",
    /// )?;
    /// let Statement::Query(query) =
    ///     Parser::parse_sql(&PostgreSqlDialect {}, "SELECT f(b)")?.remove(0)
    /// else {
    ///     unreachable!()
    /// };
    /// let SetExpr::Select(select) = *query.body else { unreachable!() };
    /// let SelectItem::UnnamedExpr(Expr::Function(call)) = &select.projection[0] else {
    ///     unreachable!()
    /// };
    /// let case = IdentifierCase::AsWritten;
    /// let Some(CallResolution::Selected(chosen)) = db.resolve_call(call, &[Some("BYTEA")], case)?
    /// else {
    ///     unreachable!()
    /// };
    /// assert_eq!(chosen.function().argument_type_names(&db).next().as_deref(), Some("BYTEA"));
    /// // `boolean` converts to neither parameter type.
    /// assert!(matches!(
    ///     db.resolve_call(call, &[Some("boolean")], case)?,
    ///     Some(CallResolution::NotFound)
    /// ));
    /// // Either declaration may run when the argument's type is not known.
    /// let Some(CallResolution::Undetermined(possible)) = db.resolve_call(call, &[None], case)? else {
    ///     unreachable!()
    /// };
    /// assert_eq!(possible.len(), 2);
    /// # Ok(())
    /// # }
    /// ```
    fn resolve_call<'db>(
        &'db self,
        call: &Function,
        argument_types: &[Option<&str>],
        case: IdentifierCase,
    ) -> Result<Option<CallResolution<'db, Self>>, LookupError> {
        typed_call(self, call, argument_types, case)
    }

    /// Returns the type a call written in any statement returns, given the
    /// type of each argument it writes. It is the result of the function
    /// [`Self::resolve_call`] picks, as
    /// [`FunctionLike::call_result_type_name`] answers it for the call, or
    /// the type a call PostgreSQL reads as a cast converts to.
    ///
    /// When the arguments whose types the caller does not know leave several
    /// functions possible, the answer is the type they all return, if they
    /// agree. Answers [`None`] when PostgreSQL would refuse the call, and
    /// when the result depends on a type nobody knows.
    ///
    /// An expression PostgreSQL's grammar writes like a call reaches no
    /// function and answers its own type. `COALESCE`, `GREATEST` and `LEAST`
    /// answer the common type of their arguments, `NULLIF` the type of its
    /// first as the `=` it applies converts it, and a SQL value function such
    /// as `CURRENT_DATE` its fixed type.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::InvalidObjectName`] when the called name has
    /// more than two parts or a part built at run time, and
    /// [`LookupError::ArgumentTypeCount`] when `argument_types` does not hold
    /// one entry per argument `call` writes.
    ///
    /// # Example
    ///
    /// ```rust
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    /// use sqlparser::{
    ///     ast::{Expr, SelectItem, SetExpr, Statement},
    ///     dialect::PostgreSqlDialect,
    ///     parser::Parser,
    /// };
    ///
    /// let db = ParserDB::parse(&PostgreSqlDialect {}, "CREATE TABLE t (b BYTEA);")?;
    /// let Statement::Query(query) =
    ///     Parser::parse_sql(&PostgreSqlDialect {}, "SELECT array_agg(b), decode(x, 'hex') FROM t")?
    ///         .remove(0)
    /// else {
    ///     unreachable!()
    /// };
    /// let SetExpr::Select(select) = *query.body else { unreachable!() };
    /// let calls: Vec<_> = select
    ///     .projection
    ///     .iter()
    ///     .map(|item| {
    ///         match item {
    ///             SelectItem::UnnamedExpr(Expr::Function(call)) => call,
    ///             _ => unreachable!(),
    ///         }
    ///     })
    ///     .collect();
    /// let case = IdentifierCase::AsWritten;
    /// assert_eq!(
    ///     db.call_result_type_name(calls[0], &[Some("BYTEA")], case)?.as_deref(),
    ///     Some("BYTEA[]")
    /// );
    /// // `decode` returns `bytea` whatever text it decodes.
    /// assert_eq!(
    ///     db.call_result_type_name(calls[1], &[None, Some("unknown")], case)?.as_deref(),
    ///     Some("BYTEA")
    /// );
    /// # Ok(())
    /// # }
    /// ```
    fn call_result_type_name<'db>(
        &'db self,
        call: &Function,
        argument_types: &[Option<&'db str>],
        case: IdentifierCase,
    ) -> Result<Option<Cow<'db, str>>, LookupError> {
        if let Some(form) = expression_form(&call.name) {
            return expression_result(self, form, call, argument_types, case);
        }
        Ok(match resolve_call(self, call, argument_types, case)? {
            Called::Cast(target) => Some(target.spelling()),
            Called::Function(Selection::Chosen((_, result))) => result,
            Called::Function(Selection::Refused) => None,
            Called::Function(Selection::Undetermined(possible)) => {
                let mut results = possible.into_iter().map(|(_, result)| result);
                let first = results.next().flatten();
                let agreed = first.as_ref().and_then(|first| PgType::parse(first));
                agreed
                    .filter(|agreed| {
                        results.all(|result| {
                            result.and_then(|result| PgType::parse(&result)).as_ref()
                                == Some(agreed)
                        })
                    })
                    .and(first)
            }
        })
    }

    /// Returns the type PostgreSQL gives a set of values that must share
    /// one, as in `COALESCE`, `CASE`, `ARRAY[...]`, `VALUES` and `UNION`, by
    /// `select_common_type`.
    ///
    /// Each entry is a type name, `unknown` for an untyped literal such as
    /// `NULL` or `'abc'`, or [`None`] for a value whose type the caller does
    /// not know. The answer is the winning name as given, the base type of a
    /// domain when values of several types meet one, and `TEXT` when every
    /// value is an untyped literal. It is [`None`] when a value's type is not
    /// known, when no common type exists and PostgreSQL refuses the
    /// statement, and when the casts or type facts the database answers do
    /// not settle the type.
    ///
    /// # Example
    ///
    /// ```rust
    /// # fn main() -> Result<(), sql_traits::errors::Error> {
    /// use sql_traits::prelude::*;
    /// use sqlparser::dialect::{PostgreSqlDialect, SQLiteDialect};
    ///
    /// let db = ParserDB::parse(&PostgreSqlDialect {}, "CREATE DOMAIN code AS VARCHAR(3);")?;
    /// assert_eq!(db.common_type_name(&[Some("BYTEA"), Some("unknown")]).as_deref(), Some("BYTEA"));
    /// assert_eq!(db.common_type_name(&[Some("INT"), Some("BIGINT")]).as_deref(), Some("BIGINT"));
    /// // `double precision` is the preferred numeric type.
    /// assert_eq!(db.common_type_name(&[Some("FLOAT8"), Some("NUMERIC")]).as_deref(), Some("FLOAT8"));
    /// assert_eq!(db.common_type_name(&[Some("unknown"), Some("unknown")]).as_deref(), Some("TEXT"));
    /// // A domain meeting another value takes part as its base type.
    /// assert_eq!(
    ///     db.common_type_name(&[Some("code"), Some("unknown")]).as_deref(),
    ///     Some("character varying")
    /// );
    /// assert_eq!(db.common_type_name(&[Some("code"), Some("code")]).as_deref(), Some("code"));
    /// // Binary strings and text belong to different categories.
    /// assert_eq!(db.common_type_name(&[Some("BYTEA"), Some("TEXT")]), None);
    /// assert_eq!(db.common_type_name(&[Some("INT"), None]), None);
    ///
    /// // A database answering no casts proves no conversion.
    /// let sqlite = ParserDB::parse(&SQLiteDialect {}, "")?;
    /// assert_eq!(sqlite.common_type_name(&[Some("INT"), Some("unknown")]).as_deref(), Some("INT"));
    /// assert_eq!(sqlite.common_type_name(&[Some("INT"), Some("BIGINT")]), None);
    /// # Ok(())
    /// # }
    /// ```
    fn common_type_name<'a>(&self, types: &[Option<&'a str>]) -> Option<Cow<'a, str>> {
        common_type_name(self, types)
    }

    /// Returns what PostgreSQL does with the operator `operator` applied to
    /// `right`, and to `left` for a binary operator, as its `oper` and
    /// `oper_select_candidate` decide.
    ///
    /// An operator declaring the operand types exactly wins, an untyped
    /// operand read as the other operand's type and then as that type's
    /// domain base type. Otherwise the operators whose operands the
    /// arguments reach by an implicit conversion or a consistent polymorphic
    /// binding are ranked as [`Self::resolve_call`] ranks functions. A
    /// qualified name searches its schema only, and an unqualified one
    /// `pg_catalog` and the search path, keeping the earliest of operators
    /// with identical operand types.
    ///
    /// Each operand of the selected operator carries the steps PostgreSQL
    /// applies to it, as `coerce_type` builds them. A domain operand is read
    /// as its base type, a cast relabels or converts it, an array converts
    /// element by element, and a domain target ends with the length coercion
    /// its modifier needs and its check. An operand's modifier, as
    /// `pg_attribute.atttypmod` stores it, decides whether that length
    /// coercion applies.
    ///
    /// The answer is [`OperatorResolution::Undetermined`] when the database
    /// answers no operators, an operand type is unknown or the casts and type
    /// facts it answers leave the choice or a conversion open.
    ///
    /// # Example
    ///
    /// ```rust
    /// # fn main() -> Result<(), sql_traits::errors::Error> {
    /// use sql_traits::prelude::*;
    /// use sqlparser::dialect::{PostgreSqlDialect, SQLiteDialect};
    /// use sqlparser_expr_eval::CoercionStep;
    ///
    /// let db = ParserDB::parse(&PostgreSqlDialect {}, "")?;
    /// let pg = |name| OperandType::Known { type_name: TargetName::new(name, false), typmod: None };
    /// let case = IdentifierCase::AsWritten;
    ///
    /// // `int4 > numeric` converts the left operand to `numeric`.
    /// let greater = TargetName::new(">", false);
    /// let OperatorResolution::Selected(selected) =
    ///     db.resolve_operator(greater, Some(pg("int4")), pg("numeric"), case)
    /// else {
    ///     unreachable!()
    /// };
    /// assert_eq!(selected.left().map(|left| left.target().name()), Some("numeric"));
    /// assert_eq!(selected.right().target().name(), "numeric");
    /// // A cast function carries the `int4` operand there, and the other
    /// // operand needs nothing.
    /// let conversion = selected.left().map(OperandEvidence::conversion);
    /// assert!(matches!(conversion, Some([CoercionStep::Function(cast)])
    ///     if db.casts().expect("catalog casts").any(|catalog_cast|
    ///         catalog_cast.source_type(&db).name() == "int4"
    ///             && CastHandle::new(catalog_cast, &db) == *cast)));
    /// assert!(selected.right().conversion().is_empty());
    ///
    /// // An untyped literal takes the other operand's type.
    /// let equals = TargetName::new("=", false);
    /// let OperatorResolution::Selected(selected) =
    ///     db.resolve_operator(equals, Some(pg("text")), OperandType::UntypedLiteral, case)
    /// else {
    ///     unreachable!()
    /// };
    /// assert_eq!(selected.right().target().name(), "text");
    ///
    /// // A database answering no operators leaves every invocation open.
    /// let sqlite = ParserDB::parse(&SQLiteDialect {}, "")?;
    /// let equals = TargetName::new("=", false);
    /// assert!(matches!(
    ///     sqlite.resolve_operator(equals, Some(pg("int4")), pg("int4"), case),
    ///     OperatorResolution::Undetermined
    /// ));
    /// # Ok(())
    /// # }
    /// ```
    fn resolve_operator<'db>(
        &'db self,
        operator: TargetName<'_>,
        left: Option<OperandType<'_>>,
        right: OperandType<'_>,
        case: IdentifierCase,
    ) -> OperatorResolution<'db, Self> {
        resolve_operator(
            self,
            &operator,
            left.as_ref(),
            &right,
            RoutinePath::Database,
            case,
            &|_| true,
        )
    }

    /// Iterates over the policies defined in the schema.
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
    /// CREATE TABLE t (id INT);
    /// CREATE POLICY my_policy ON t USING (id > 0);
    /// ",
    /// )?;
    /// let policies: Vec<&str> = db.policies().map(|p| p.name()).collect();
    /// assert_eq!(policies, vec!["my_policy"]);
    /// # Ok(())
    /// # }
    /// ```
    fn policies(&self) -> impl Iterator<Item = &Self::Policy>;

    /// Returns whether the datavase has policies defined.
    ///
    /// # Example
    ///
    /// ```rust
    /// #  fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    ///
    /// let db_with_policies = ParserDB::parse(
    ///     &GenericDialect {},
    ///     "
    /// CREATE TABLE t (id INT);
    /// CREATE POLICY my_policy ON t USING (id > 0);
    /// ",
    /// )?;
    /// assert!(db_with_policies.has_policies());
    ///
    /// let db_without_policies = ParserDB::parse(
    ///     &GenericDialect {},
    ///     "
    /// CREATE TABLE t (id INT);
    /// ",
    /// )?;
    /// assert!(!db_without_policies.has_policies());
    /// # Ok(())
    /// # }
    /// ```
    #[inline]
    fn has_policies(&self) -> bool {
        self.policies().next().is_some()
    }

    /// Iterates over the roles defined in the database.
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
    /// CREATE ROLE admin;
    /// CREATE ROLE user1;
    /// ",
    /// )?;
    ///
    /// let roles: Vec<_> = db.roles().collect();
    /// assert_eq!(roles.len(), 2);
    /// # Ok(())
    /// # }
    /// ```
    fn roles(&self) -> impl Iterator<Item = &Self::Role>;

    /// Returns a role by canonical stored name, if it exists.
    ///
    /// # Example
    ///
    /// ```rust
    /// #  fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    /// use sqlparser::dialect::PostgreSqlDialect;
    ///
    /// let db = ParserDB::parse(&PostgreSqlDialect {}, "CREATE ROLE admin SUPERUSER;")?;
    ///
    /// let admin = db.role("admin");
    /// assert!(admin.is_some());
    /// assert!(admin.unwrap().is_superuser());
    ///
    /// let nonexistent = db.role("nonexistent");
    /// assert!(nonexistent.is_none());
    /// # Ok(())
    /// # }
    /// ```
    fn role(&self, name: &str) -> Option<&Self::Role> {
        self.roles().find(|role| role.stored_name().as_ref() == name)
    }

    /// Iterates over the role memberships recorded in the database, from
    /// `GRANT role TO role` and from the membership clauses of `CREATE ROLE`,
    /// one for each granted role and member that `REVOKE role FROM role` has
    /// not taken away.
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
    /// CREATE ROLE parent;
    /// CREATE ROLE child IN ROLE parent;
    /// CREATE ROLE other;
    /// GRANT parent TO other WITH SET FALSE;
    /// ",
    /// )?;
    ///
    /// let members: Vec<_> = db.role_memberships().map(RoleMembershipLike::member_name).collect();
    /// assert_eq!(members, ["child", "other"]);
    /// # Ok(())
    /// # }
    /// ```
    fn role_memberships(&self) -> impl Iterator<Item = &Self::RoleMembership>;

    /// Iterates over the `ALTER ROLE ... SET` entries, one per role,
    /// database and setting, in the order they were first set.
    ///
    /// [`RoleSetting`] shows them read from a schema.
    fn role_settings(&self) -> impl Iterator<Item = &RoleSetting>;

    /// Returns whether the database has any roles defined.
    ///
    /// # Example
    ///
    /// ```rust
    /// #  fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    ///
    /// let db_with_roles = ParserDB::parse(&GenericDialect {}, "CREATE ROLE admin;")?;
    /// assert!(db_with_roles.has_roles());
    ///
    /// let db_without_roles = ParserDB::parse(&GenericDialect {}, "CREATE TABLE t (id INT);")?;
    /// assert!(!db_without_roles.has_roles());
    /// # Ok(())
    /// # }
    /// ```
    #[inline]
    fn has_roles(&self) -> bool {
        self.roles().next().is_some()
    }

    /// Iterates over tables that have Row Level Security (RLS) enabled.
    ///
    /// This includes tables with either regular RLS or forced RLS.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError`] when the metadata of one of the tables this
    /// database reports cannot be resolved.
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
    /// CREATE TABLE rls_table (id INT);
    /// ALTER TABLE rls_table ENABLE ROW LEVEL SECURITY;
    /// CREATE TABLE forced_rls_table (id INT);
    /// ALTER TABLE forced_rls_table ENABLE ROW LEVEL SECURITY;
    /// ALTER TABLE forced_rls_table FORCE ROW LEVEL SECURITY;
    /// CREATE TABLE no_rls_table (id INT);
    /// ",
    /// )?;
    ///
    /// let rls_table_names: Vec<&str> = db.rls_tables()?.map(|t| t.table_name()).collect();
    /// assert_eq!(rls_table_names.len(), 2);
    /// assert!(rls_table_names.contains(&"rls_table"));
    /// assert!(rls_table_names.contains(&"forced_rls_table"));
    /// assert!(!rls_table_names.contains(&"no_rls_table"));
    /// # Ok(())
    /// # }
    /// ```
    fn rls_tables(&self) -> Result<impl Iterator<Item = &Self::Table>, LookupError> {
        let mut tables = Vec::new();
        for table in self.tables() {
            if table.has_row_level_security(self)? {
                tables.push(table);
            }
        }

        Ok(tables.into_iter())
    }

    /// Iterates over tables that have forced Row Level Security (RLS) enabled.
    ///
    /// Forced RLS means that even the table owner is subject to RLS policies.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError`] when the metadata of one of the tables this
    /// database reports cannot be resolved.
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
    /// CREATE TABLE rls_table (id INT);
    /// ALTER TABLE rls_table ENABLE ROW LEVEL SECURITY;
    /// CREATE TABLE forced_rls_table (id INT);
    /// ALTER TABLE forced_rls_table ENABLE ROW LEVEL SECURITY;
    /// ALTER TABLE forced_rls_table FORCE ROW LEVEL SECURITY;
    /// CREATE TABLE no_rls_table (id INT);
    /// ",
    /// )?;
    ///
    /// let forced_rls_table_names: Vec<&str> =
    ///     db.forced_rls_tables()?.map(|t| t.table_name()).collect();
    /// assert_eq!(forced_rls_table_names.len(), 1);
    /// assert_eq!(forced_rls_table_names[0], "forced_rls_table");
    /// # Ok(())
    /// # }
    /// ```
    fn forced_rls_tables(&self) -> Result<impl Iterator<Item = &Self::Table>, LookupError> {
        let mut tables = Vec::new();
        for table in self.tables() {
            if table.has_forced_row_level_security(self)? {
                tables.push(table);
            }
        }

        Ok(tables.into_iter())
    }

    /// Returns whether the database has any tables with Row Level Security
    /// enabled.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError`] when the metadata of one of the tables this
    /// database reports cannot be resolved.
    ///
    /// # Example
    ///
    /// ```rust
    /// #  fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    ///
    /// let db_with_rls = ParserDB::parse(
    ///     &GenericDialect {},
    ///     "
    /// CREATE TABLE t (id INT);
    /// ALTER TABLE t ENABLE ROW LEVEL SECURITY;
    /// ",
    /// )?;
    /// assert!(db_with_rls.has_rls_tables()?);
    ///
    /// let db_without_rls = ParserDB::parse(&GenericDialect {}, "CREATE TABLE t (id INT);")?;
    /// assert!(!db_without_rls.has_rls_tables()?);
    /// # Ok(())
    /// # }
    /// ```
    #[inline]
    fn has_rls_tables(&self) -> Result<bool, LookupError> {
        Ok(self.rls_tables()?.next().is_some())
    }

    /// Returns the number of tables with Row Level Security enabled.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError`] when the metadata of one of the tables this
    /// database reports cannot be resolved.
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
    /// CREATE TABLE t1 (id INT);
    /// ALTER TABLE t1 ENABLE ROW LEVEL SECURITY;
    /// CREATE TABLE t2 (id INT);
    /// ALTER TABLE t2 ENABLE ROW LEVEL SECURITY;
    /// CREATE TABLE t3 (id INT);
    /// ",
    /// )?;
    /// assert_eq!(db.number_of_rls_tables()?, 2);
    /// # Ok(())
    /// # }
    /// ```
    #[inline]
    fn number_of_rls_tables(&self) -> Result<usize, LookupError> {
        Ok(self.rls_tables()?.count())
    }

    /// Iterates over the table grants defined in the database.
    ///
    /// Table grants apply privileges to entire relations. A parsed database
    /// records one per relation a statement reached, so `GRANT ... ON t1, t2`
    /// yields two and `GRANT ... ON ALL TABLES IN SCHEMA` yields one for each
    /// relation the schema held when it ran. A privilege written with a
    /// column list covers those columns only and comes from
    /// [`Self::column_grants`] instead, so a statement mixing both kinds
    /// yields its whole-table part here and its column part there.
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
    /// CREATE TABLE users (id INT, name TEXT);
    /// CREATE ROLE app_user;
    /// CREATE ROLE admin;
    /// GRANT SELECT ON users TO app_user;
    /// GRANT INSERT, UPDATE (name) ON users TO admin;
    /// ",
    /// )?;
    /// let grants: Vec<String> = db.table_grants().map(ToString::to_string).collect();
    /// assert_eq!(grants, ["GRANT SELECT ON users TO app_user", "GRANT INSERT ON users TO admin"]);
    /// # Ok(())
    /// # }
    /// ```
    fn table_grants(&self) -> impl Iterator<Item = &Self::TableGrant>;

    /// Returns whether the database has any table grants defined.
    ///
    /// # Example
    ///
    /// ```rust
    /// #  fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    ///
    /// let db_with_grants = ParserDB::parse(
    ///     &GenericDialect {},
    ///     "
    /// CREATE TABLE t (id INT);
    /// CREATE ROLE app_user;
    /// GRANT SELECT ON t TO app_user;
    /// ",
    /// )?;
    /// assert!(db_with_grants.has_table_grants());
    ///
    /// let db_without_grants = ParserDB::parse(&GenericDialect {}, "CREATE TABLE t (id INT);")?;
    /// assert!(!db_without_grants.has_table_grants());
    /// # Ok(())
    /// # }
    /// ```
    #[inline]
    fn has_table_grants(&self) -> bool {
        self.table_grants().next().is_some()
    }

    /// Iterates over the column grants defined in the database.
    ///
    /// Column grants apply privileges to specific columns within tables.
    /// This allows fine-grained access control at the column level. Each
    /// one holds only the privileges written with a column list, and the
    /// whole-table privileges of the same statement come from
    /// [`Self::table_grants`].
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
    /// CREATE TABLE users (id INT, name TEXT, secret TEXT);
    /// CREATE ROLE app_user;
    /// GRANT INSERT, SELECT (id, name) ON users TO app_user;
    /// ",
    /// )?;
    /// let column_grants: Vec<String> = db.column_grants().map(ToString::to_string).collect();
    /// assert_eq!(column_grants, ["GRANT SELECT (id, name) ON users TO app_user"]);
    /// # Ok(())
    /// # }
    /// ```
    fn column_grants(&self) -> impl Iterator<Item = &Self::ColumnGrant>;

    /// Returns whether the database has any column grants defined.
    ///
    /// # Example
    ///
    /// ```rust
    /// #  fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    /// use sqlparser::dialect::PostgreSqlDialect;
    ///
    /// let db_with_column_grants = ParserDB::parse(
    ///     &PostgreSqlDialect {},
    ///     "
    /// CREATE TABLE t (id INT, name TEXT);
    /// CREATE ROLE app_user;
    /// GRANT SELECT (id) ON t TO app_user;
    /// ",
    /// )?;
    /// assert!(db_with_column_grants.has_column_grants());
    ///
    /// let db_without_column_grants = ParserDB::parse(&GenericDialect {}, "CREATE TABLE t (id INT);")?;
    /// assert!(!db_without_column_grants.has_column_grants());
    /// # Ok(())
    /// # }
    /// ```
    #[inline]
    fn has_column_grants(&self) -> bool {
        self.column_grants().next().is_some()
    }

    /// Iterates over the table grants that apply to `table`, in the order
    /// [`Self::table_grants`] yields them.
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
    /// CREATE TABLE users (id INT);
    /// CREATE TABLE posts (id INT);
    /// CREATE ROLE app_user;
    /// GRANT SELECT ON users, posts TO app_user;
    /// GRANT INSERT ON posts TO app_user;
    /// ",
    /// )?;
    /// let posts =
    ///     db.table_by_target(TargetName::new("posts", false), IdentifierCase::AsWritten)?.unwrap();
    /// let grants: Vec<String> = db.table_grants_on(posts).map(ToString::to_string).collect();
    /// assert_eq!(grants, ["GRANT SELECT ON posts TO app_user", "GRANT INSERT ON posts TO app_user"]);
    /// # Ok(())
    /// # }
    /// ```
    fn table_grants_on<'db>(
        &'db self,
        table: &'db Self::Table,
    ) -> impl Iterator<Item = &'db Self::TableGrant> {
        self.table_grants().filter(move |grant| grant.applies_to_table(table, self))
    }

    /// Iterates over the column grants whose
    /// [`relation`](ColumnGrantLike::relation) is `table`, in the order
    /// [`Self::column_grants`] yields them.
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
    /// CREATE TABLE users (id INT, name TEXT);
    /// CREATE TABLE posts (id INT, title TEXT);
    /// CREATE ROLE app_user;
    /// GRANT SELECT (id) ON users TO app_user;
    /// GRANT UPDATE (title) ON posts TO app_user;
    /// ",
    /// )?;
    /// let posts =
    ///     db.table_by_target(TargetName::new("posts", false), IdentifierCase::AsWritten)?.unwrap();
    /// let grants: Vec<String> = db.column_grants_on(posts).map(ToString::to_string).collect();
    /// assert_eq!(grants, ["GRANT UPDATE (title) ON posts TO app_user"]);
    /// # Ok(())
    /// # }
    /// ```
    fn column_grants_on<'db>(
        &'db self,
        table: &'db Self::Table,
    ) -> impl Iterator<Item = &'db Self::ColumnGrant> {
        self.column_grants().filter(move |grant| {
            matches!(
                grant.relation(self),
                Some(Relation::Table(granted) | Relation::ForeignTable(granted))
                    if core::ptr::eq(granted, table)
            )
        })
    }

    /// Returns the standing defaults `ALTER DEFAULT PRIVILEGES` recorded, as
    /// `pg_default_acl` lists them, or `None` when the database does not know
    /// its defaults.
    ///
    /// Each [`DefaultPrivilege`] belongs to the role that will create the
    /// object and names the kind of object it reaches and, optionally, the one
    /// schema it is limited to. Nothing lists a default PostgreSQL would not
    /// store, such as one an input granted and then revoked.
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
    /// CREATE SCHEMA api;
    /// ALTER DEFAULT PRIVILEGES IN SCHEMA api GRANT SELECT, INSERT ON TABLES TO PUBLIC;
    /// ",
    /// )?;
    /// let public_tables: Vec<Option<String>> = db
    ///     .default_privileges()
    ///     .unwrap()
    ///     .filter(|entry| {
    ///         entry.kind() == DefaultPrivilegeKind::Tables
    ///             && entry.grant_to(&DefaultGrantee::Public).is_some()
    ///     })
    ///     .map(|entry| entry.schema().map(String::from))
    ///     .collect();
    /// assert_eq!(public_tables, [Some(String::from("api"))]);
    /// # Ok(())
    /// # }
    /// ```
    #[inline]
    fn default_privileges(&self) -> Option<impl Iterator<Item = DefaultPrivilege<'_>>> {
        None::<core::iter::Empty<DefaultPrivilege<'_>>>
    }

    /// Returns whether `PUBLIC` would hold `EXECUTE` on a function `owner`
    /// created now in `schema`, or `None` when the database does not know the
    /// defaults it would start with.
    ///
    /// PostgreSQL gives `PUBLIC` `EXECUTE` on every new function unless the
    /// creating role's `ALTER DEFAULT PRIVILEGES` say otherwise. The role's
    /// default without `IN SCHEMA` replaces that built-in grant, and a default
    /// limited to the schema can only add to it, so `ALTER DEFAULT PRIVILEGES
    /// IN SCHEMA s REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC` leaves `PUBLIC`
    /// holding `EXECUTE` on the next function in `s`. The next function
    /// `owner` creates in `schema` answers
    /// [`FunctionLike::is_executable_by_public`] the same until a `GRANT` or
    /// `REVOKE` reaches it. The answer is read from
    /// [`default_privileges`](Self::default_privileges).
    ///
    /// # Arguments
    ///
    /// * `owner` - The role creating the function, named as
    ///   [`FunctionLike::owner`] names it, `None` for the role an input runs as
    ///   without naming it.
    /// * `schema` - The name PostgreSQL stores for the schema the function
    ///   would be created in.
    ///
    /// # Example
    ///
    /// ```rust
    /// # fn main() -> Result<(), sql_traits::errors::Error> {
    /// use sql_traits::prelude::*;
    /// use sqlparser::dialect::PostgreSqlDialect;
    ///
    /// let builtin = ParserDB::parse(&PostgreSqlDialect {}, "CREATE SCHEMA api;")?;
    /// assert_eq!(builtin.new_function_executable_by_public(None, "api"), Some(true));
    ///
    /// let revoked = ParserDB::parse(
    ///     &PostgreSqlDialect {},
    ///     "
    /// CREATE SCHEMA api;
    /// ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
    /// ",
    /// )?;
    /// assert_eq!(revoked.new_function_executable_by_public(None, "api"), Some(false));
    ///
    /// let schema_only = ParserDB::parse(
    ///     &PostgreSqlDialect {},
    ///     "
    /// CREATE SCHEMA api;
    /// ALTER DEFAULT PRIVILEGES IN SCHEMA api REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
    /// ",
    /// )?;
    /// assert_eq!(schema_only.new_function_executable_by_public(None, "api"), Some(true));
    /// # Ok(())
    /// # }
    /// ```
    fn new_function_executable_by_public(&self, owner: Option<&str>, schema: &str) -> Option<bool> {
        let mut global = None;
        let mut in_schema = None;
        for entry in self.default_privileges()? {
            if entry.kind() != DefaultPrivilegeKind::Functions || entry.role() != owner {
                continue;
            }
            match entry.schema() {
                None => global = Some(entry),
                Some(limited) if limited == schema => in_schema = Some(entry),
                Some(_) => {}
            }
        }
        let public_executes = |entry: &DefaultPrivilege<'_>| {
            entry.grant_to(&DefaultGrantee::Public).is_some_and(|grant| {
                grant
                    .privileges()
                    .iter()
                    .any(|privilege| matches!(privilege, Action::Execute { .. }))
            })
        };
        Some(match (global, in_schema) {
            // PostgreSQL stores an empty merge as no list, which reads as the
            // built-in grant.
            (Some(global), None) if global.grants().is_empty() => true,
            (global, in_schema) => {
                global.as_ref().is_none_or(public_executes)
                    || in_schema.as_ref().is_some_and(public_executes)
            }
        })
    }

    /// Iterates over the schemas the database holds, `public` among them while
    /// it exists. Under SQLite they are `main` and each attached database.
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
    /// CREATE ROLE admin;
    /// CREATE SCHEMA my_schema;
    /// CREATE SCHEMA other_schema AUTHORIZATION admin;
    /// ",
    /// )?;
    /// let names: Vec<&str> = DatabaseLike::schemas(&db).map(SchemaLike::name).collect();
    /// assert_eq!(names, ["my_schema", "other_schema", "public"]);
    /// # Ok(())
    /// # }
    /// ```
    fn schemas(&self) -> impl Iterator<Item = &Self::Schema>;

    /// Returns the schemas an unqualified name resolves against, in order,
    /// each with whether it was quoted.
    ///
    /// This is PostgreSQL's `search_path`. A backend reading a live database
    /// answers with the session's, and one reading SQL text answers with
    /// whatever the text last set. The default is `public` alone, which is what
    /// PostgreSQL falls back to once the entry naming the connected user is
    /// discounted.
    ///
    /// The path also decides where a statement creating a permanent table
    /// without a schema puts it: the first schema on the path that exists, or
    /// no schema at all when that is the default one, which this model already
    /// spells without the prefix.
    ///
    /// Under SQLite the schemas are the databases of the connection, and the
    /// path lists them in the order SQLite searches them, `temp`, `main`,
    /// then each attached database in attach order. A statement creating a
    /// permanent object without a database puts it in `main` whatever the
    /// path holds.
    ///
    /// # Example
    ///
    /// ```rust
    /// # fn main() -> Result<(), sql_traits::errors::Error> {
    /// use sql_traits::prelude::*;
    ///
    /// let db =
    ///     ParserDB::parse(&GenericDialect {}, "CREATE SCHEMA app; SET search_path TO app, public;")?;
    /// let path: Vec<_> = db.search_path().collect();
    /// assert_eq!(path, [("app", false), ("public", false)]);
    ///
    /// let created = ParserDB::parse(
    ///     &GenericDialect {},
    ///     "CREATE SCHEMA app; SET search_path TO app; CREATE TABLE docs (id INT);",
    /// )?;
    /// assert_eq!(
    ///     created
    ///         .table_by_target(
    ///             TargetName::new("docs", false).with_schema("app", false),
    ///             IdentifierCase::AsWritten
    ///         )?
    ///         .map(TableLike::table_name),
    ///     Some("docs")
    /// );
    /// assert!(
    ///     created
    ///         .table_by_target(TargetName::new("docs", false), IdentifierCase::AsWritten)?
    ///         .is_none()
    /// );
    /// # Ok(())
    /// # }
    /// ```
    #[inline]
    fn search_path(&self) -> impl Iterator<Item = (&str, bool)> {
        Namespaces::of_database(self).initial_search_path().iter().copied()
    }

    /// Returns the comparison the catalog's names were taken under, which is
    /// also the one a stored definition's names are read back under.
    ///
    /// A view, a foreign key or a trigger bound its references when it was
    /// created, under the engine's rule, so reading one back compares under
    /// that rule whatever comparison the caller states for its own query. The
    /// default is the dialect's engine's rule, [`IdentifierCase::Folded`] for
    /// SQLite and [`IdentifierCase::AsWritten`], PostgreSQL's, for every other
    /// dialect.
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
    ///     r#"CREATE TABLE "T" (x INT); CREATE VIEW v AS SELECT x FROM t;"#,
    /// )?;
    /// assert_eq!(db.identifier_case(), IdentifierCase::Folded);
    /// // The view's `t` binds to `"T"` the way SQLite binds it.
    /// assert!(matches!(
    ///     db.resolve_bound_relation(TargetName::new("t", false))?,
    ///     Some(Relation::Table(_))
    /// ));
    /// # Ok(())
    /// # }
    /// ```
    #[inline]
    fn identifier_case(&self) -> IdentifierCase {
        Namespaces::of_database(self).identifier_case()
    }

    /// Returns the schema with the given name, if it exists.
    ///
    /// # Arguments
    ///
    /// * `name` - Name of the schema to retrieve.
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
    ///     r#"
    ///     CREATE SCHEMA Foo;
    ///     CREATE SCHEMA "Bar";
    ///     "#,
    /// )?;
    ///
    /// assert!(db.schema("foo").is_some());
    /// assert!(db.schema("\"foo\"").is_some());
    /// assert!(db.schema("\"Foo\"").is_none());
    ///
    /// assert!(db.schema("\"Bar\"").is_some());
    /// assert!(db.schema("bar").is_none());
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// For identifier-aware lookup from parsed SQL AST, use
    /// [`ParserDB::resolve_schema_ident`](crate::structs::ParserDB::resolve_schema_ident).
    fn schema(&self, name: &str) -> Option<&Self::Schema> {
        self.schemas()
            .find(|s| stored_identifier_matches_lookup(s.name(), s.name_is_quoted(), name))
    }

    /// Returns whether the database holds any schema.
    #[inline]
    fn has_schemas(&self) -> bool {
        self.schemas().next().is_some()
    }
}

/// One relation a database holds, tagged with the kind it is.
///
/// Tables, foreign tables, plain views, materialized views and sequences share
/// one pool of names, so a name resolves to at most one of them. A reader that
/// needs to say which kind a lookup reached, whether from a grant, a rule or a
/// statement's reads, handles this enum one variant at a time.
///
/// # Example
///
/// ```rust
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// use sql_traits::prelude::*;
///
/// let db = ParserDB::parse(&GenericDialect {},
///     "CREATE TABLE t (id INT); CREATE VIEW v AS SELECT id FROM t;",
/// )?;
/// assert!(matches!(
///     db.resolve_target_relation(TargetName::new("t", false), IdentifierCase::AsWritten)?,
///     Some(Relation::Table(table)) if table.table_name() == "t"
/// ));
/// assert!(matches!(
///     db.resolve_target_relation(TargetName::new("v", false), IdentifierCase::AsWritten)?,
///     Some(Relation::View(view)) if view.view_name() == "v"
/// ));
/// # Ok(())
/// # }
/// ```
#[derive(Clone)]
pub enum Relation<'a, DB: DatabaseLike> {
    /// A table.
    Table(&'a DB::Table),
    /// A foreign table, whose rows live behind a foreign server, so a read or
    /// a grant reaches the remote relation with no row-level security between.
    ForeignTable(&'a DB::Table),
    /// A plain view.
    View(&'a DB::View),
    /// A materialized view.
    MaterializedView(&'a DB::MaterializedView),
    /// A sequence.
    Sequence(&'a DB::Sequence),
}

impl<DB: DatabaseLike> Copy for Relation<'_, DB> {}

impl<DB: DatabaseLike> Debug for Relation<'_, DB> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Table(table) => f.debug_tuple("Table").field(table).finish(),
            Self::ForeignTable(table) => f.debug_tuple("ForeignTable").field(table).finish(),
            Self::View(view) => f.debug_tuple("View").field(view).finish(),
            Self::MaterializedView(view) => f.debug_tuple("MaterializedView").field(view).finish(),
            Self::Sequence(sequence) => f.debug_tuple("Sequence").field(sequence).finish(),
        }
    }
}

impl<DB: DatabaseLike> Relation<'_, DB> {
    /// Whether `self` and `other` are the same relation, compared by the
    /// address the database hands back for it.
    pub(crate) fn is_same(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Table(left), Self::Table(right))
            | (Self::ForeignTable(left), Self::ForeignTable(right)) => core::ptr::eq(*left, *right),
            (Self::View(left), Self::View(right)) => core::ptr::eq(*left, *right),
            (Self::MaterializedView(left), Self::MaterializedView(right)) => {
                core::ptr::eq(*left, *right)
            }
            (Self::Sequence(left), Self::Sequence(right)) => core::ptr::eq(*left, *right),
            _ => false,
        }
    }
}
