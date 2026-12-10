//! Generic database schema representations and utilities.

mod builder;
pub(crate) mod builtin_functions;
mod database;
mod profile;
mod sqlparser;
mod stored_operations;

use alloc::{collections::BTreeMap, string::String, sync::Arc, vec::Vec};
use core::fmt::Debug;

pub use builder::GenericDBBuilder;
use once_cell::race::OnceBox;
pub(crate) use profile::{Identified, Stored};
pub use profile::{Meta, SchemaProfile};
pub use sqlparser::{
    AccessResolution, ParseOptions, ParserDB, ParserDBBuilder, ParserDBIngestor, ParserIngestion,
    PostgresCatalog, PostgresCatalogCast, PostgresCatalogCollation, PostgresCatalogOperator,
    PostgresCatalogType, SqlparserProfile, UnresolvedAccessReference,
};
pub(crate) use sqlparser::{
    ConstraintObject, InstalledForeignKey, OperatorRow, ResolvedForeignKey, SqliteAutoindex,
    constraint_index_record, created_index_record, is_candidate_key, key_excludes_null,
    table_not_null,
};

use crate::{
    structs::{
        CatalogType, ColumnIdentity, IdentifierCase, IdentityCounter, RelationIdentity, RoleSetting,
    },
    traits::{DialectLike, PolicyLike, Relation, RoleLike, SchemaLike, TableLike, TriggerLike},
    utils::{
        identifier_resolution::stored_identifier_matches_lookup,
        object_name::{Namespaces, RelationKey, stored_view_key},
    },
};

/// Where the relation holding a shared name lives: which kind it is, and its
/// position in that kind's collection.
///
/// PostgreSQL keeps tables, foreign tables, views, materialized views and
/// sequences in one pool of names, so one index answers all five and a lookup
/// for a kind keeps only the slots of that kind. Crate-private: it names
/// positions inside private collections, which no caller outside can hold or
/// use.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum RelationSlot {
    /// A table, at this position in the table collection.
    Table(usize),
    /// A foreign table, at this position in the foreign table collection.
    ForeignTable(usize),
    /// A plain view, at this position in the view collection.
    View(usize),
    /// A materialized view, at this position in its collection.
    MaterializedView(usize),
    /// A sequence, at this position in the sequence collection.
    Sequence(usize),
}

/// A generic representation of a database schema.
pub struct GenericDB<P: SchemaProfile> {
    /// SQL dialect of the database.
    dialect: P::Dialect,
    /// Catalog name of the database.
    catalog_name: String,
    /// The `ALTER ROLE ... SET` entries, in the order they were first set.
    role_settings: Vec<RoleSetting>,
    /// List of tables in the database.
    tables: Vec<Identified<P::Table, RelationIdentity>>,
    /// List of foreign tables in the database, the same kind of node as a
    /// table and kept apart so [`tables`](crate::traits::DatabaseLike::tables)
    /// answers only for relations holding rows of their own.
    foreign_tables: Vec<Identified<P::Table, RelationIdentity>>,
    /// List of plain views in the database.
    views: Vec<Identified<P::View, RelationIdentity>>,
    /// List of materialized views in the database.
    materialized_views: Vec<Identified<P::MaterializedView, RelationIdentity>>,
    /// List of sequences in the database.
    sequences: Vec<Stored<P::Sequence>>,
    /// Relations by normalized `(schema, name)`, values their storage slots.
    ///
    /// PostgreSQL keeps tables, foreign tables, views, materialized views and
    /// sequences in one pool of names, so all five share this index and a
    /// creation collides with whichever kind already holds the name. Lists
    /// hold every relation a key matched, ascending within a kind, so lookup
    /// answers and ambiguity reporting agree with scanning the list.
    relation_index: BTreeMap<RelationKey, Vec<RelationSlot>>,
    /// Folded key of each stored relation to the keys it is indexed under,
    /// holding only the keys that differ from it, so a catalog of lowercase
    /// names within 63 bytes stores nothing here.
    folded_relation_index: BTreeMap<RelationKey, Vec<RelationKey>>,
    /// List of columns in the database.
    columns: Vec<Identified<P::Column, ColumnIdentity>>,
    /// Every relation identity held, ascending, with the slot holding it.
    relation_identities: Vec<(RelationIdentity, RelationSlot)>,
    /// Every column identity held, ascending, with the column's position.
    column_identities: Vec<(ColumnIdentity, usize)>,
    /// Where the next identity is drawn from, carried so a reopened
    /// ingestion never hands out one this database has already used.
    identities: IdentityCounter,
    /// List of indices in the database.
    indices: Vec<Stored<P::Index>>,
    /// List of indices on materialized views in the database.
    materialized_view_indices: Vec<Stored<P::MaterializedViewIndex>>,
    /// List of unique indices in the database.
    unique_indices: Vec<Stored<P::UniqueIndex>>,
    /// List of the indexes exclusion constraints build in the database.
    exclusion_indices: Vec<Stored<P::ExclusionIndex>>,
    /// List of foreign keys in the database.
    foreign_keys: Vec<Stored<P::ForeignKey>>,
    /// PostgreSQL foreign keys with resolved columns and assigned names.
    installed_foreign_keys: Vec<Arc<InstalledForeignKey>>,
    /// List of functions created in the database.
    functions: Vec<Stored<P::Function>>,
    /// Functions by normalized `(schema, name)`, values their storage slots.
    ///
    /// Functions have their own pool of names, apart from relations, and a
    /// name carrying several argument lists holds several functions, so the
    /// slots of one key stay ascending and lookup answers agree with scanning
    /// the list.
    function_index: BTreeMap<RelationKey, Vec<usize>>,
    /// Folded key to the stored function keys reaching it, on the terms of
    /// [`Self::folded_relation_index`].
    folded_function_index: BTreeMap<RelationKey, Vec<RelationKey>>,
    /// The functions the engine provides without a declaration, less those
    /// [`Self::functions`] took over or the input dropped.
    builtins: builtin_functions::Builtins<P::Function>,
    /// List of triggers created in the database.
    triggers: Vec<Stored<P::Trigger>>,
    /// List of rewrite rules created in the database.
    rules: Vec<Stored<P::Rule>>,
    /// List of extensions installed in the database.
    extensions: Vec<Stored<P::Extension>>,
    /// List of domains created in the database.
    domains: Vec<Stored<P::Domain>>,
    /// List of user-defined types created in the database.
    user_defined_types: Vec<Stored<P::UserDefinedType>>,
    /// List of policies created in the database.
    policies: Vec<Stored<P::Policy>>,
    /// List of check constraints in the database.
    check_constraints: Vec<Stored<P::CheckConstraint>>,
    /// List of roles in the database.
    roles: Vec<Stored<P::Role>>,
    /// List of role memberships in the database, in the order granted.
    role_memberships: Vec<Stored<P::RoleMembership>>,
    /// List of table grants in the database.
    table_grants: Vec<Stored<P::TableGrant>>,
    /// List of column grants in the database.
    column_grants: Vec<Stored<P::ColumnGrant>>,
    /// List of schemas in the database.
    schemas: Vec<Stored<P::Schema>>,
    /// Schemas an unqualified name resolves against, in order.
    search_path: Vec<(String, bool)>,
    /// Comparison the creations in this catalog were taken under, which each
    /// engine answers its own way. A lookup takes its own comparison.
    identifier_case: IdentifierCase,
    /// Continuation state a resumed ingestion needs beyond the objects.
    ingestion: P::Ingestion,
    /// The catalog selections of each stored expression, kept by the first
    /// query asking for them.
    stored_operations: stored_operations::StoredOperations,
    /// The position of the first cast between each pair of canonical types,
    /// built by the first lookup.
    cast_index: OnceBox<BTreeMap<(CatalogType, CatalogType), usize>>,
}

impl<P: SchemaProfile> Debug for GenericDB<P> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("GenericDB")
            .field("dialect", &self.dialect)
            .field("catalog_name", &self.catalog_name)
            .field("role_settings", &self.role_settings)
            .field("tables", &self.tables.len())
            .field("foreign_tables", &self.foreign_tables.len())
            .field("views", &self.views.len())
            .field("materialized_views", &self.materialized_views.len())
            .field("sequences", &self.sequences.len())
            .field("columns", &self.columns.len())
            .field("relation_identities", &self.relation_identities.len())
            .field("column_identities", &self.column_identities.len())
            .field("indices", &self.indices.len())
            .field("materialized_view_indices", &self.materialized_view_indices.len())
            .field("unique_indices", &self.unique_indices.len())
            .field("exclusion_indices", &self.exclusion_indices.len())
            .field("foreign_keys", &self.foreign_keys.len())
            .field("installed_foreign_keys", &self.installed_foreign_keys.len())
            .field("functions", &self.functions.len())
            .field("builtins", &self.builtins.len())
            .field("triggers", &self.triggers.len())
            .field("rules", &self.rules.len())
            .field("extensions", &self.extensions.len())
            .field("domains", &self.domains.len())
            .field("user_defined_types", &self.user_defined_types.len())
            .field("policies", &self.policies.len())
            .field("check_constraints", &self.check_constraints.len())
            .field("roles", &self.roles.len())
            .field("role_memberships", &self.role_memberships.len())
            .field("table_grants", &self.table_grants.len())
            .field("column_grants", &self.column_grants.len())
            .field("schemas", &self.schemas.len())
            .field("search_path", &self.search_path)
            .field("identifier_case", &self.identifier_case)
            .field("ingestion", &self.ingestion)
            .field("relation_index", &self.relation_index.len())
            .field("function_index", &self.function_index.len())
            .field("folded_relation_index", &self.folded_relation_index.len())
            .field("folded_function_index", &self.folded_function_index.len())
            .field("identities", &self.identities)
            .field("stored_operations", &self.stored_operations)
            .field("cast_index", &self.cast_index.get().map(BTreeMap::len))
            .finish()
    }
}

impl<P: SchemaProfile> Clone for GenericDB<P> {
    fn clone(&self) -> Self {
        Self {
            dialect: self.dialect.clone(),
            catalog_name: self.catalog_name.clone(),
            role_settings: self.role_settings.clone(),
            tables: self.tables.clone(),
            foreign_tables: self.foreign_tables.clone(),
            views: self.views.clone(),
            materialized_views: self.materialized_views.clone(),
            sequences: self.sequences.clone(),
            columns: self.columns.clone(),
            relation_identities: self.relation_identities.clone(),
            column_identities: self.column_identities.clone(),
            identities: self.identities,
            indices: self.indices.clone(),
            materialized_view_indices: self.materialized_view_indices.clone(),
            unique_indices: self.unique_indices.clone(),
            exclusion_indices: self.exclusion_indices.clone(),
            foreign_keys: self.foreign_keys.clone(),
            installed_foreign_keys: self.installed_foreign_keys.clone(),
            functions: self.functions.clone(),
            triggers: self.triggers.clone(),
            rules: self.rules.clone(),
            extensions: self.extensions.clone(),
            domains: self.domains.clone(),
            user_defined_types: self.user_defined_types.clone(),
            policies: self.policies.clone(),
            check_constraints: self.check_constraints.clone(),
            roles: self.roles.clone(),
            role_memberships: self.role_memberships.clone(),
            table_grants: self.table_grants.clone(),
            column_grants: self.column_grants.clone(),
            schemas: self.schemas.clone(),
            search_path: self.search_path.clone(),
            identifier_case: self.identifier_case,
            ingestion: self.ingestion.clone(),
            relation_index: self.relation_index.clone(),
            function_index: self.function_index.clone(),
            folded_relation_index: self.folded_relation_index.clone(),
            folded_function_index: self.folded_function_index.clone(),
            builtins: self.builtins.clone(),
            stored_operations: stored_operations::StoredOperations::new(
                self.check_constraints.len(),
                self.columns.len(),
                self.domains.len(),
            ),
            cast_index: OnceBox::new(),
        }
    }
}

impl<P: SchemaProfile> GenericDB<P> {
    /// Creates a new `GenericDBBuilder` instance.
    #[must_use]
    #[allow(clippy::type_complexity)]
    pub fn new(catalog_name: String, dialect: P::Dialect) -> GenericDBBuilder<P> {
        GenericDBBuilder::new(catalog_name, dialect)
    }

    /// Returns the profile's ingestion metadata.
    ///
    /// ```
    /// use sql_traits::prelude::*;
    ///
    /// let database =
    ///     ParserDB::parse::<GenericDialect>("CREATE TABLE t (id INT);").expect("schema parses");
    /// let metadata = database.ingestion();
    /// assert!(core::ptr::eq(metadata, database.ingestion()));
    /// ```
    #[must_use]
    pub const fn ingestion(&self) -> &P::Ingestion {
        &self.ingestion
    }

    /// How this catalog's dialect names schemas and resolves an unqualified
    /// name.
    pub(crate) fn namespaces(&self) -> Namespaces {
        Namespaces::of(self.dialect.sqlparser_dialect())
    }
    /// Returns a reference to the metadata of the specified table, if it exists
    /// in the database.
    ///
    /// # Example
    ///
    /// ```rust
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    ///
    /// let db = ParserDB::parse::<GenericDialect>(
    ///     "
    ///     -- This is a test table
    ///     CREATE TABLE test_table (id INT);
    ///     ",
    /// )?;
    /// let table = db
    ///     .table_by_target(TargetName::new("test_table", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// let metadata = db.table_metadata(table).unwrap();
    /// assert_eq!(metadata.documentation(), Some("This is a test table"));
    /// # Ok(())
    /// # }
    /// ```
    pub fn table_metadata(&self, table: &P::Table) -> Option<&Meta<P::Table>> {
        let key = (table.table_schema(), table.table_name());
        [&self.tables, &self.foreign_tables].into_iter().find_map(|pool| {
            pool.binary_search_by_key(&key, |(stored, _, _)| {
                (stored.table_schema(), stored.table_name())
            })
            .ok()
            .map(|index| pool[index].1.as_ref())
        })
    }

    /// Returns a reference to the metadata of the specified view, if it exists
    /// in the database.
    ///
    /// # Example
    ///
    /// ```rust
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    ///
    /// let db = ParserDB::parse::<GenericDialect>(
    ///     "CREATE TABLE t (id INT); CREATE VIEW v AS SELECT id FROM t;",
    /// )?;
    /// let view = db
    ///     .view_by_target(TargetName::new("v", false), IdentifierCase::AsWritten)?
    ///     .expect("the view is recorded");
    /// assert!(db.view_metadata(view).is_some());
    /// # Ok(())
    /// # }
    /// ```
    pub fn view_metadata(&self, view: &P::View) -> Option<&Meta<P::View>> {
        self.views
            .binary_search_by(|(candidate, _, _)| {
                stored_view_key(self.namespaces(), candidate.as_ref(), IdentifierCase::AsWritten)
                    .cmp(&stored_view_key(self.namespaces(), view, IdentifierCase::AsWritten))
            })
            .ok()
            .map(|index| self.views[index].1.as_ref())
    }

    /// Returns the provenance of a function held by this database.
    pub(crate) fn function_origin(&self, function: &P::Function) -> crate::traits::CatalogOrigin {
        if self.builtins.contains_original(function) {
            crate::traits::CatalogOrigin::Builtin
        } else if self
            .functions
            .iter()
            .any(|(candidate, _)| core::ptr::eq(candidate.as_ref(), function))
        {
            crate::traits::CatalogOrigin::Declared
        } else {
            crate::traits::CatalogOrigin::Unknown
        }
    }

    /// Returns a reference to the metadata of the specified materialized view,
    /// if it exists in the database.
    ///
    /// # Example
    ///
    /// ```rust
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    ///
    /// let db = ParserDB::parse::<GenericDialect>(
    ///     "CREATE TABLE t (id INT); CREATE MATERIALIZED VIEW m AS SELECT id FROM t;",
    /// )?;
    /// let view = db
    ///     .materialized_view_by_target(TargetName::new("m", false), IdentifierCase::AsWritten)?
    ///     .expect("the view is recorded");
    /// assert!(db.materialized_view_metadata(view).is_some());
    /// # Ok(())
    /// # }
    /// ```
    pub fn materialized_view_metadata(
        &self,
        view: &P::MaterializedView,
    ) -> Option<&Meta<P::MaterializedView>> {
        self.materialized_views
            .binary_search_by(|(candidate, _, _)| {
                stored_view_key(self.namespaces(), candidate.as_ref(), IdentifierCase::AsWritten)
                    .cmp(&stored_view_key(self.namespaces(), view, IdentifierCase::AsWritten))
            })
            .ok()
            .map(|index| self.materialized_views[index].1.as_ref())
    }

    /// Returns a reference to the metadata of the specified column, if it
    /// exists in the database.
    ///
    /// # Example
    ///
    /// ```rust
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    ///
    /// let db = ParserDB::parse::<GenericDialect>("CREATE TABLE t (id INT);")?;
    /// let table =
    ///     db.table_by_target(TargetName::new("t", false), IdentifierCase::AsWritten)?.unwrap();
    /// let column = table.column("id", &db, IdentifierCase::AsWritten)?.unwrap();
    /// let metadata = db.column_metadata(column).unwrap();
    /// assert_eq!(metadata.postgres_deterministic(), None);
    /// # Ok(())
    /// # }
    /// ```
    pub fn column_metadata(&self, column: &P::Column) -> Option<&Meta<P::Column>> {
        self.columns
            .binary_search_by(|(c, _, _)| c.as_ref().cmp(column))
            .ok()
            .map(|index| self.columns[index].1.as_ref())
    }

    /// Returns a reference to the metadata of the specified unique index, if it
    /// exists in the database.
    ///
    /// # Example
    ///
    /// ```rust
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    ///
    /// let db = ParserDB::parse::<GenericDialect>("CREATE TABLE t (id INT UNIQUE);")?;
    /// let table =
    ///     db.table_by_target(TargetName::new("t", false), IdentifierCase::AsWritten)?.unwrap();
    /// let index = table.unique_indices(&db)?.next().unwrap();
    /// // The metadata for unique indices in ParserDB is currently unit ()
    /// // (actually it might be struct depending on impl, let's just check existence)
    /// assert!(db.unique_index_metadata(index).is_some());
    /// # Ok(())
    /// # }
    /// ```
    pub fn unique_index_metadata(&self, index: &P::UniqueIndex) -> Option<&Meta<P::UniqueIndex>> {
        self.unique_indices
            .binary_search_by(|(i, _)| i.as_ref().cmp(index))
            .ok()
            .map(|index| self.unique_indices[index].1.as_ref())
    }

    /// Returns a reference to the metadata of the index an exclusion
    /// constraint builds, if it exists in the database.
    ///
    /// # Example
    ///
    /// ```rust
    /// # fn main() -> Result<(), sql_traits::errors::Error> {
    /// use sql_traits::prelude::*;
    /// use sqlparser::dialect::PostgreSqlDialect;
    ///
    /// let db = ParserDB::parse::<PostgreSqlDialect>("CREATE TABLE t (id INT, EXCLUDE (id WITH =));")?;
    /// let table =
    ///     db.table_by_target(TargetName::new("t", false), IdentifierCase::AsWritten)?.unwrap();
    /// let index = table.exclusion_indices(&db)?.next().unwrap();
    /// assert_eq!(db.exclusion_index_metadata(index).unwrap().expression().to_string(), "(id)");
    /// # Ok(())
    /// # }
    /// ```
    pub fn exclusion_index_metadata(
        &self,
        index: &P::ExclusionIndex,
    ) -> Option<&Meta<P::ExclusionIndex>> {
        self.exclusion_indices
            .binary_search_by(|(held, _)| held.as_ref().cmp(index))
            .ok()
            .map(|position| self.exclusion_indices[position].1.as_ref())
    }

    /// Returns a reference to the metadata of the specified check constraint,
    /// if it exists in the database.
    ///
    /// # Example
    ///
    /// ```rust
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    ///
    /// let db = ParserDB::parse::<GenericDialect>("CREATE TABLE t (id INT CHECK (id > 0));")?;
    /// let table =
    ///     db.table_by_target(TargetName::new("t", false), IdentifierCase::AsWritten)?.unwrap();
    /// let check = table.check_constraints(&db)?.next().unwrap();
    /// assert!(db.check_constraint_metadata(check).is_some());
    /// # Ok(())
    /// # }
    /// ```
    pub fn check_constraint_metadata(
        &self,
        constraint: &P::CheckConstraint,
    ) -> Option<&Meta<P::CheckConstraint>> {
        self.check_constraints
            .binary_search_by(|(c, _)| c.as_ref().cmp(constraint))
            .ok()
            .map(|index| self.check_constraints[index].1.as_ref())
    }

    /// Returns a reference to the metadata of the specified foreign key, if it
    /// exists in the database.
    ///
    /// # Example
    ///
    /// ```rust
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    ///
    /// let db = ParserDB::parse::<GenericDialect>(
    ///     "
    ///     CREATE TABLE parent (id INT PRIMARY KEY);
    ///     CREATE TABLE child (id INT PRIMARY KEY, parent_id INT REFERENCES parent(id));
    ///     ",
    /// )?;
    /// let child =
    ///     db.table_by_target(TargetName::new("child", false), IdentifierCase::AsWritten)?.unwrap();
    /// let fk = child.foreign_keys(&db)?.next().unwrap();
    /// assert!(db.foreign_key_metadata(fk).is_some());
    /// # Ok(())
    /// # }
    /// ```
    pub fn foreign_key_metadata(&self, key: &P::ForeignKey) -> Option<&Meta<P::ForeignKey>> {
        self.foreign_keys
            .binary_search_by(|(k, _)| k.as_ref().cmp(key))
            .ok()
            .map(|index| self.foreign_keys[index].1.as_ref())
    }

    /// Returns a reference to the metadata of the specified index, if it exists
    /// in the database.
    ///
    /// # Example
    ///
    /// ```rust
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    ///
    /// let db = ParserDB::parse::<GenericDialect>(
    ///     "CREATE TABLE t (id INT); CREATE INDEX my_idx ON t(id);",
    /// )?;
    /// let table =
    ///     db.table_by_target(TargetName::new("t", false), IdentifierCase::AsWritten)?.unwrap();
    /// let index = table.indices(&db)?.next().expect("index should exist");
    /// assert!(db.index_metadata(index).is_some());
    /// # Ok(())
    /// # }
    /// ```
    pub fn index_metadata(&self, index: &P::Index) -> Option<&Meta<P::Index>> {
        self.indices
            .binary_search_by(|(i, _)| i.as_ref().cmp(index))
            .ok()
            .map(|index| self.indices[index].1.as_ref())
    }

    /// Returns a reference to the metadata of the specified index on a
    /// materialized view, if it exists in the database.
    ///
    /// # Example
    ///
    /// ```rust
    /// # fn main() -> Result<(), sql_traits::errors::Error> {
    /// use sql_traits::prelude::*;
    /// use sqlparser::dialect::PostgreSqlDialect;
    ///
    /// let db = ParserDB::parse::<PostgreSqlDialect>(
    ///     "CREATE TABLE t (id INT);
    ///      CREATE MATERIALIZED VIEW m AS SELECT id FROM t;
    ///      CREATE INDEX m_id ON m (id);",
    /// )?;
    /// let index = db.materialized_view_indexes().next().expect("index should exist");
    /// assert_eq!(
    ///     db.materialized_view_index_metadata(index).unwrap().expression().to_string(),
    ///     "(id)"
    /// );
    /// # Ok(())
    /// # }
    /// ```
    pub fn materialized_view_index_metadata(
        &self,
        index: &P::MaterializedViewIndex,
    ) -> Option<&Meta<P::MaterializedViewIndex>> {
        self.materialized_view_indices
            .binary_search_by(|(i, _)| i.as_ref().cmp(index))
            .ok()
            .map(|index| self.materialized_view_indices[index].1.as_ref())
    }

    /// Returns a reference to the metadata of the specified function, if it
    /// exists in the database.
    ///
    /// # Arguments
    ///
    /// * `function` - The function to retrieve metadata for.
    ///
    /// # Example
    ///
    /// ```rust
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    ///
    /// let db =
    ///     ParserDB::parse::<GenericDialect>("CREATE FUNCTION my_func() RETURNS INT AS 'SELECT 1';")?;
    /// let func = db
    ///     .function_by_target(TargetName::new("my_func", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// assert!(db.function_metadata(func).is_some());
    /// # Ok(())
    /// # }
    /// ```
    pub fn function_metadata(&self, function: &P::Function) -> Option<&Meta<P::Function>> {
        self.functions
            .iter()
            .find_map(|(candidate, metadata)| {
                core::ptr::eq(candidate.as_ref(), function).then_some(metadata.as_ref())
            })
            .or_else(|| self.builtins.metadata(function))
            .or_else(|| {
                self.functions.iter().find_map(|(candidate, metadata)| {
                    (candidate.as_ref() == function).then_some(metadata.as_ref())
                })
            })
    }

    /// Returns the trigger of the given name on `table`. A trigger name is
    /// unique per table, so the same name may name a trigger on another table.
    ///
    /// # Arguments
    ///
    /// * `name` - The name of the trigger to retrieve.
    /// * `table` - The table carrying the trigger.
    ///
    /// # Example
    ///
    /// ```rust
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    ///
    /// let db = ParserDB::parse::<GenericDialect>(
    ///     "
    ///     CREATE TABLE t (id INT);
    ///     CREATE TABLE u (id INT);
    ///     CREATE FUNCTION f() RETURNS TRIGGER AS 'BEGIN END' LANGUAGE plpgsql;
    ///     CREATE TRIGGER my_trigger AFTER INSERT ON t FOR EACH ROW EXECUTE PROCEDURE f();
    ///     ",
    /// )?;
    /// let t = db.table_by_target(TargetName::new("t", false), IdentifierCase::AsWritten)?.unwrap();
    /// let u = db.table_by_target(TargetName::new("u", false), IdentifierCase::AsWritten)?.unwrap();
    /// let trigger = db.trigger("my_trigger", t).unwrap();
    /// assert_eq!(trigger.name(), "my_trigger");
    /// assert!(db.trigger("my_trigger", u).is_none());
    /// assert!(db.trigger("non_existent", t).is_none());
    /// # Ok(())
    /// # }
    /// ```
    #[must_use]
    pub fn trigger(&self, name: &str, table: &P::Table) -> Option<&P::Trigger> {
        let first = self.triggers.partition_point(|(t, _)| t.name() < name);
        self.triggers[first..]
            .iter()
            .map(|(t, _)| t.as_ref())
            .take_while(|t| t.name() == name)
            .find(|t| {
                matches!(
                    t.relation(self),
                    Ok(Relation::Table(on) | Relation::ForeignTable(on)) if on == table
                )
            })
    }

    /// Returns a reference to the metadata of the specified trigger, if it
    /// exists in the database.
    ///
    /// # Arguments
    ///
    /// * `trigger` - The trigger to retrieve metadata for.
    ///
    /// # Example
    ///
    /// ```rust
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    ///
    /// let db = ParserDB::parse::<GenericDialect>(
    ///     "
    ///     CREATE TABLE t (id INT);
    ///     CREATE FUNCTION f() RETURNS TRIGGER AS 'BEGIN END' LANGUAGE plpgsql;
    ///     CREATE TRIGGER my_trigger AFTER INSERT ON t FOR EACH ROW EXECUTE PROCEDURE f();
    ///     ",
    /// )?;
    /// let trigger = db.triggers().next().unwrap();
    /// assert!(db.trigger_metadata(trigger).is_some());
    /// # Ok(())
    /// # }
    /// ```
    pub fn trigger_metadata(&self, trigger: &P::Trigger) -> Option<&Meta<P::Trigger>> {
        self.triggers
            .binary_search_by(|(t, _)| {
                t.name()
                    .cmp(trigger.name())
                    .then_with(|| t.target_relation_name().cmp(&trigger.target_relation_name()))
            })
            .ok()
            .map(|index| self.triggers[index].1.as_ref())
    }

    /// Returns a reference to the metadata of the specified domain, if it
    /// exists in the database.
    ///
    /// # Example
    ///
    /// ```rust
    /// # fn main() -> Result<(), sql_traits::errors::Error> {
    /// use sql_traits::prelude::*;
    /// use sqlparser::dialect::PostgreSqlDialect;
    ///
    /// let db = ParserDB::parse::<PostgreSqlDialect>("CREATE DOMAIN code AS TEXT;")?;
    /// let domain = db.domains().next().expect("the domain is recorded");
    /// assert!(db.domain_metadata(domain).is_some());
    /// # Ok(())
    /// # }
    /// ```
    pub fn domain_metadata(&self, domain: &P::Domain) -> Option<&Meta<P::Domain>> {
        self.domains
            .iter()
            .find(|(candidate, _)| core::ptr::eq(candidate.as_ref(), domain))
            .map(|(_, metadata)| metadata.as_ref())
    }

    /// Returns the metadata of a sequence in this database.
    ///
    /// # Example
    ///
    /// ```rust
    /// use sql_traits::prelude::*;
    /// use sqlparser::dialect::PostgreSqlDialect;
    ///
    /// let database =
    ///     ParserDB::parse::<PostgreSqlDialect>("CREATE SEQUENCE tickets;").expect("schema builds");
    /// let sequence = database.sequences().next().expect("sequence exists");
    /// assert!(database.sequence_metadata(sequence).is_some());
    /// ```
    pub fn sequence_metadata(&self, sequence: &P::Sequence) -> Option<&Meta<P::Sequence>> {
        self.sequences
            .iter()
            .find(|(candidate, _)| core::ptr::eq(candidate.as_ref(), sequence))
            .map(|(_, metadata)| metadata.as_ref())
    }

    /// Returns the metadata of a user-defined type in this database.
    ///
    /// # Example
    ///
    /// ```rust
    /// # fn main() -> Result<(), sql_traits::errors::Error> {
    /// use sql_traits::prelude::*;
    /// use sqlparser::dialect::PostgreSqlDialect;
    /// let database =
    ///     ParserDB::parse::<PostgreSqlDialect>("-- Mood\nCREATE TYPE mood AS ENUM ('happy');")?;
    /// let user_type = database.user_defined_types().next().expect("the type is recorded");
    /// let metadata = database.user_defined_type_metadata(user_type).expect("metadata is recorded");
    /// assert_eq!(metadata.documentation(), Some("Mood"));
    /// # Ok(())
    /// # }
    /// ```
    pub fn user_defined_type_metadata(
        &self,
        user_type: &P::UserDefinedType,
    ) -> Option<&Meta<P::UserDefinedType>> {
        self.user_defined_types
            .iter()
            .find(|(candidate, _)| core::ptr::eq(candidate.as_ref(), user_type))
            .map(|(_, metadata)| metadata.as_ref())
    }

    /// Returns a reference to the metadata of the specified policy, if it
    /// exists in the database.
    ///
    /// # Example
    ///
    /// ```rust
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    ///
    /// let db = ParserDB::parse::<GenericDialect>(
    ///     "
    ///     CREATE TABLE t (id INT);
    ///     CREATE POLICY my_policy ON t USING (id > 0);
    ///     ",
    /// )?;
    /// let policy = db.policies().next().expect("policy should exist");
    /// assert!(db.policy_metadata(policy).is_some());
    /// # Ok(())
    /// # }
    /// ```
    pub fn policy_metadata(&self, policy: &P::Policy) -> Option<&Meta<P::Policy>> {
        self.policies
            .binary_search_by(|(p, _)| {
                p.name()
                    .cmp(policy.name())
                    .then_with(|| p.target_table_name().cmp(&policy.target_table_name()))
            })
            .ok()
            .map(|index| self.policies[index].1.as_ref())
    }

    /// Returns a reference to the role with the canonical stored name.
    ///
    /// # Arguments
    ///
    /// * `name` - The canonical stored name of the role to retrieve.
    ///
    /// # Example
    ///
    /// ```rust
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    /// use sqlparser::dialect::PostgreSqlDialect;
    ///
    /// let db = ParserDB::parse::<PostgreSqlDialect>("CREATE ROLE admin SUPERUSER;")?;
    /// let role = db.role("admin").unwrap();
    /// assert_eq!(role.name(), "admin");
    /// assert!(role.is_superuser());
    /// assert!(db.role("non_existent").is_none());
    /// # Ok(())
    /// # }
    /// ```
    #[must_use]
    pub fn role(&self, name: &str) -> Option<&P::Role> {
        self.roles
            .binary_search_by(|(role, _)| role.stored_name().as_ref().cmp(name))
            .ok()
            .map(|index| self.roles[index].0.as_ref())
    }

    /// Returns a reference to the metadata of the specified role, if it
    /// exists in the database.
    ///
    /// # Arguments
    ///
    /// * `role` - The role to retrieve metadata for.
    ///
    /// # Example
    ///
    /// ```rust
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    ///
    /// let db = ParserDB::parse::<GenericDialect>("CREATE ROLE admin;")?;
    /// let role = db.role("admin").unwrap();
    /// assert!(db.role_metadata(role).is_some());
    /// # Ok(())
    /// # }
    /// ```
    pub fn role_metadata(&self, role: &P::Role) -> Option<&Meta<P::Role>> {
        let stored_name = role.stored_name();
        self.roles
            .binary_search_by(|(candidate, _)| candidate.stored_name().cmp(&stored_name))
            .ok()
            .map(|index| self.roles[index].1.as_ref())
    }

    /// Returns a reference to the catalog name.
    ///
    /// The name is the one the schema was started with, and no statement in
    /// the input changes it.
    ///
    /// # Example
    ///
    /// ```rust
    /// use sql_traits::prelude::*;
    ///
    /// let db = ParserDBIngestor::new::<GenericDialect>("analytics".to_string()).finish();
    /// assert_eq!(db.catalog_name(), "analytics");
    /// ```
    #[must_use]
    #[inline]
    pub fn catalog_name(&self) -> &str {
        &self.catalog_name
    }

    /// Iterates over the table and metadata
    ///
    /// # Example
    ///
    /// ```rust
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    ///
    /// let db = ParserDB::parse::<GenericDialect>(
    ///     "
    /// -- table b
    /// CREATE TABLE b (id INT);
    /// -- table a
    /// CREATE TABLE a (id INT);",
    /// )?;
    ///
    /// let mut parsed: Vec<(&str, Option<&str>)> =
    ///     db.tables_metadata().map(|(t, meta)| (t.table_name(), meta.documentation())).collect();
    ///
    /// parsed.sort_by(|(a, _), (b, _)| a.cmp(b));
    /// assert_eq!(parsed, vec![("a", Some("table a")), ("b", Some("table b"))]);
    /// # Ok(())
    /// # }
    /// ```
    pub fn tables_metadata(&self) -> impl Iterator<Item = (&P::Table, &Meta<P::Table>)> {
        self.tables.iter().map(|(table, metadata, _)| (table.as_ref(), metadata.as_ref()))
    }

    /// Iterates mutably over the table and metadata
    ///
    /// # Example
    ///
    /// ```rust
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    /// let mut db = ParserDB::parse::<GenericDialect>(
    ///     "
    ///     -- original doc a
    ///     CREATE TABLE a (id INT);
    ///     -- original doc b
    ///     CREATE TABLE b (id INT);
    ///     ",
    /// )?;
    /// let metadata = db.tables_metadata_mut().collect::<Vec<_>>();
    /// assert_eq!(metadata.len(), db.number_of_tables());
    /// # Ok(())
    /// # }
    /// ```
    pub fn tables_metadata_mut(
        &mut self,
    ) -> impl Iterator<Item = (&P::Table, &mut Meta<P::Table>)> {
        self.tables
            .iter_mut()
            .map(|(table, metadata, _)| ((*table).as_ref(), Arc::make_mut(metadata)))
    }

    /// Returns a reference to the metadata of the specified table grant, if it
    /// exists in the database.
    ///
    /// # Example
    ///
    /// ```rust
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    ///
    /// let db = ParserDB::parse::<GenericDialect>(
    ///     "
    ///     CREATE ROLE admin;
    ///     CREATE TABLE users (id INT);
    ///     GRANT SELECT ON users TO admin;
    ///     ",
    /// )?;
    /// let grant = db.table_grants().next().unwrap();
    /// assert!(db.table_grant_metadata(grant).is_some());
    /// # Ok(())
    /// # }
    /// ```
    pub fn table_grant_metadata(&self, grant: &P::TableGrant) -> Option<&Meta<P::TableGrant>> {
        self.table_grants
            .iter()
            .find(|(candidate, _)| candidate.as_ref() == grant)
            .map(|(_, metadata)| metadata.as_ref())
    }

    /// Returns a reference to the metadata of the specified column grant, if it
    /// exists in the database.
    ///
    /// # Example
    ///
    /// ```rust
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    ///
    /// let db = ParserDB::parse::<GenericDialect>(
    ///     "
    ///     CREATE ROLE admin;
    ///     CREATE TABLE users (id INT, name TEXT);
    ///     GRANT SELECT (name) ON users TO admin;
    ///     ",
    /// )?;
    /// let grant = db.column_grants().next().unwrap();
    /// assert!(db.column_grant_metadata(grant).is_some());
    /// # Ok(())
    /// # }
    /// ```
    pub fn column_grant_metadata(&self, grant: &P::ColumnGrant) -> Option<&Meta<P::ColumnGrant>> {
        self.column_grants
            .iter()
            .find(|(candidate, _)| candidate.as_ref() == grant)
            .map(|(_, metadata)| metadata.as_ref())
    }

    /// Returns a reference to the schema by name.
    ///
    /// # Arguments
    ///
    /// * `name` - The name of the schema to retrieve.
    ///
    /// # Example
    ///
    /// ```rust
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    /// use sqlparser::dialect::PostgreSqlDialect;
    ///
    /// let db = ParserDB::parse::<PostgreSqlDialect>(r#"CREATE SCHEMA "Bar";"#)?;
    ///
    /// assert_eq!(db.schema("\"Bar\"").map(SchemaLike::name), Some("Bar"));
    /// assert!(db.schema("bar").is_none());
    /// # Ok(())
    /// # }
    /// ```
    #[must_use]
    pub fn schema(&self, name: &str) -> Option<&P::Schema> {
        self.schemas.iter().find_map(|(s, _)| {
            stored_identifier_matches_lookup(s.name(), s.name_is_quoted(), name)
                .then_some(s.as_ref())
        })
    }

    /// Returns a reference to the metadata of the specified schema, if it
    /// exists in the database.
    ///
    /// # Arguments
    ///
    /// * `schema` - The schema to retrieve metadata for.
    ///
    /// # Example
    ///
    /// ```rust
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    ///
    /// let db = ParserDB::parse::<GenericDialect>("CREATE SCHEMA my_schema;")?;
    /// let schema = db.schema("my_schema").expect("schema should exist");
    /// assert!(db.schema_metadata(schema).is_some());
    /// # Ok(())
    /// # }
    /// ```
    pub fn schema_metadata(&self, schema: &P::Schema) -> Option<&Meta<P::Schema>> {
        self.schemas
            .binary_search_by(|(s, _)| s.name().cmp(schema.name()))
            .ok()
            .map(|index| self.schemas[index].1.as_ref())
    }

    /// Iterates over the schemas and their metadata, `public` among them while
    /// it exists.
    ///
    /// # Example
    ///
    /// ```rust
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    ///
    /// let db = ParserDB::parse::<GenericDialect>("CREATE SCHEMA a; CREATE SCHEMA b;")?;
    /// let names: Vec<&str> = db.schemas().map(|(s, _)| s.name()).collect();
    /// assert_eq!(names, ["a", "b", "public"]);
    /// # Ok(())
    /// # }
    /// ```
    pub fn schemas(&self) -> impl Iterator<Item = (&P::Schema, &Meta<P::Schema>)> {
        self.schemas.iter().map(|(schema, metadata)| (schema.as_ref(), metadata.as_ref()))
    }
}
