//! Generic database schema representations and utilities.

mod argument_types;
mod builder;
pub(crate) mod builtin_functions;
mod database;
mod function_slots;
mod kept;
mod profile;
mod pvec;
mod sqlparser;
mod store;
mod stored_operations;
mod table_answers;
mod trigger_answers;
mod write_links;

use alloc::{boxed::Box, collections::BTreeMap, string::String, sync::Arc, vec::Vec};
use core::fmt::Debug;

pub use builder::GenericDBBuilder;
use kept::{ArgumentTypes, Kept};
use once_cell::race::OnceBox;
pub(crate) use profile::{Identified, Stored};
pub use profile::{Meta, OwnedObject, SchemaProfile};
use sqlparser::KeptConstraintNames;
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
pub(crate) use store::NameBucket;
use store::Store;

use crate::{
    structs::{
        CatalogType, ColumnIdentity, IdentifierCase, IdentityCounter, OperatorsByName,
        RelationIdentity, RoleSetting,
    },
    traits::{
        DialectLike, FunctionLike, Metadata, PolicyLike, Relation, RoleLike, SchemaLike, TableLike,
        TriggerLike,
    },
    utils::{
        identifier_resolution::stored_identifier_matches_lookup,
        object_name::{Namespaces, stored_view_key},
    },
};

/// A generic representation of a database schema.
///
/// Proving it `Send` and `Sync` stops at this type, so a crate holding one
/// in a future needs no raised `recursion_limit`.
///
/// ```rust
/// #![recursion_limit = "32"]
/// fn thread_safe<T: Send + Sync>() {}
/// thread_safe::<sql_traits::prelude::ParserDB>();
/// ```
pub struct GenericDB<P: SchemaProfile> {
    /// SQL dialect of the database.
    dialect: P::Dialect,
    /// Catalog name of the database.
    catalog_name: String,
    /// The `ALTER ROLE ... SET` entries, in the order they were first set.
    role_settings: Vec<RoleSetting>,
    /// The tables, followed by the foreign tables, the same kind of node as a
    /// table and kept apart so [`tables`](crate::traits::DatabaseLike::tables)
    /// answers only for relations holding rows of their own.
    ///
    /// PostgreSQL keeps tables, foreign tables, views, materialized views and
    /// sequences in one pool of names, so a lookup walks the relations of
    /// every kind filed under the name it looks for.
    tables: Store<Identified<P::Table, RelationIdentity>>,
    /// List of plain views in the database.
    views: Store<Identified<P::View, RelationIdentity>>,
    /// List of materialized views in the database.
    materialized_views: Store<Identified<P::MaterializedView, RelationIdentity>>,
    /// List of sequences in the database.
    sequences: Store<Stored<P::Sequence>>,
    /// List of columns in the database.
    columns: Store<Identified<P::Column, ColumnIdentity>>,
    /// Where the next identity is drawn from, carried so a reopened
    /// ingestion never hands out one this database has already used.
    identities: IdentityCounter,
    /// List of indices in the database.
    indices: Store<Stored<P::Index>>,
    /// List of indices on materialized views in the database.
    materialized_view_indices: Store<Stored<P::MaterializedViewIndex>>,
    /// List of unique indices in the database.
    unique_indices: Store<Stored<P::UniqueIndex>>,
    /// List of the indexes exclusion constraints build in the database.
    exclusion_indices: Store<Stored<P::ExclusionIndex>>,
    /// List of foreign keys in the database.
    foreign_keys: Store<Stored<P::ForeignKey>>,
    /// PostgreSQL foreign keys with resolved columns and assigned names.
    installed_foreign_keys: Store<Arc<InstalledForeignKey>>,
    /// List of functions created in the database.
    functions: Store<Stored<P::Function>>,
    /// The body each stored function parses to, kept by its first reader.
    function_bodies: Arc<function_slots::FunctionBodies>,
    /// The catalog type of each argument of each stored function, kept by
    /// the first call reading them.
    argument_types: Arc<ArgumentTypes>,
    /// What each stored function writes and starts, kept by its first reader.
    write_links: write_links::WriteLinks,
    /// What the proofs over trigger functions ask again, kept by its first
    /// reader.
    trigger_answers: trigger_answers::TriggerAnswers,
    /// What the readers of tables and foreign keys ask again, kept by its
    /// first reader.
    table_answers: table_answers::TableAnswers,
    /// The functions the engine provides without a declaration, less those
    /// [`Self::functions`] took over or the input dropped.
    builtins: builtin_functions::Builtins<P::Function>,
    /// List of triggers created in the database.
    triggers: Store<Stored<P::Trigger>>,
    /// List of rewrite rules created in the database.
    rules: Store<Stored<P::Rule>>,
    /// List of extensions installed in the database.
    extensions: Store<Stored<P::Extension>>,
    /// List of domains created in the database.
    domains: Store<Stored<P::Domain>>,
    /// List of user-defined types created in the database.
    user_defined_types: Store<Stored<P::UserDefinedType>>,
    /// List of policies created in the database.
    policies: Store<Stored<P::Policy>>,
    /// List of check constraints in the database.
    check_constraints: Store<Stored<P::CheckConstraint>>,
    /// List of roles in the database.
    roles: Store<Stored<P::Role>>,
    /// List of role memberships in the database, in the order granted.
    role_memberships: Store<Stored<P::RoleMembership>>,
    /// List of table grants in the database, in the order granted.
    table_grants: Store<Stored<P::TableGrant>>,
    /// List of column grants in the database, in the order granted.
    column_grants: Store<Stored<P::ColumnGrant>>,
    /// The positions of the table grants ordered by the grants they hold,
    /// built by the first metadata lookup.
    table_grant_order: OnceBox<Box<[usize]>>,
    /// The positions of the column grants ordered by the grants they hold,
    /// built by the first metadata lookup.
    column_grant_order: OnceBox<Box<[usize]>>,
    /// List of schemas in the database.
    schemas: Store<Stored<P::Schema>>,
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
    /// The operators filed by name and kind, built by the first resolution.
    operators_by_name: OnceBox<OperatorsByName>,
    /// The constraint names of each table, kept by the first lookup on it.
    constraint_names: KeptConstraintNames,
}

// SAFETY: `fields_are_thread_safe` proves every field `Send` under every
// profile, so this is the impl the compiler derives, without its deep walk.
unsafe impl<P: SchemaProfile> Send for GenericDB<P> {}
// SAFETY: `fields_are_thread_safe` proves every field `Sync` under every
// profile, so this is the impl the compiler derives, without its deep walk.
unsafe impl<P: SchemaProfile> Sync for GenericDB<P> {}

/// Compiles only while every field of a [`GenericDB`] is `Send` and `Sync`
/// under any profile, and names each field so a new one cannot skip it.
#[expect(dead_code, reason = "type-checking the body is the proof")]
#[cfg_attr(coverage_nightly, coverage(off))]
fn fields_are_thread_safe<P: SchemaProfile>(database: &GenericDB<P>) {
    fn thread_safe<T: Send + Sync>(_: &T) {}
    macro_rules! every_field {
        ($($field:ident),* $(,)?) => {
            let GenericDB { $($field),* } = database;
            $(thread_safe($field);)*
        };
    }
    every_field!(
        dialect,
        catalog_name,
        role_settings,
        tables,
        views,
        materialized_views,
        sequences,
        columns,
        identities,
        indices,
        materialized_view_indices,
        unique_indices,
        exclusion_indices,
        foreign_keys,
        installed_foreign_keys,
        functions,
        function_bodies,
        argument_types,
        write_links,
        trigger_answers,
        table_answers,
        builtins,
        triggers,
        rules,
        extensions,
        domains,
        user_defined_types,
        policies,
        check_constraints,
        roles,
        role_memberships,
        table_grants,
        column_grants,
        table_grant_order,
        column_grant_order,
        schemas,
        search_path,
        identifier_case,
        ingestion,
        stored_operations,
        cast_index,
        operators_by_name,
        constraint_names,
    );
}

impl<P: SchemaProfile> Debug for GenericDB<P> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("GenericDB")
            .field("dialect", &self.dialect)
            .field("catalog_name", &self.catalog_name)
            .field("role_settings", &self.role_settings)
            .field("tables", &self.regular_tables().len())
            .field("foreign_tables", &self.stored_foreign_tables().len())
            .field("views", &self.views.len())
            .field("materialized_views", &self.materialized_views.len())
            .field("sequences", &self.sequences.len())
            .field("columns", &self.columns.len())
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
            .field("function_bodies", &self.function_bodies)
            .field("argument_types", &self.argument_types)
            .field("write_links", &self.write_links)
            .field("trigger_answers", &self.trigger_answers)
            .field("table_answers", &self.table_answers)
            .field("identities", &self.identities)
            .field("stored_operations", &self.stored_operations)
            .field("cast_index", &self.cast_index.get().map(BTreeMap::len))
            .field("operators_by_name", &self.operators_by_name.get().is_some())
            .field("table_grant_order", &self.table_grant_order.get().is_some())
            .field("column_grant_order", &self.column_grant_order.get().is_some())
            .field("constraint_names", &self.constraint_names)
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
            views: self.views.clone(),
            materialized_views: self.materialized_views.clone(),
            sequences: self.sequences.clone(),
            columns: self.columns.clone(),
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
            function_bodies: Arc::default(),
            argument_types: Arc::default(),
            write_links: write_links::WriteLinks::default(),
            trigger_answers: trigger_answers::TriggerAnswers::default(),
            table_answers: table_answers::TableAnswers::default(),
            builtins: self.builtins.clone(),
            stored_operations: stored_operations::StoredOperations::default(),
            cast_index: OnceBox::new(),
            operators_by_name: OnceBox::new(),
            table_grant_order: OnceBox::new(),
            column_grant_order: OnceBox::new(),
            constraint_names: KeptConstraintNames::default(),
        }
    }
}

/// The first entry of `grants` holding a grant equal to `grant`, found
/// through `order`, the positions of `grants` ordered by the grants they
/// hold, which the first lookup builds.
fn stored_grant<'db, G: Ord + Metadata>(
    grants: &'db Store<Stored<G>>,
    order: &OnceBox<Box<[usize]>>,
    grant: &G,
) -> Option<&'db Stored<G>> {
    let order = order.get_or_init(|| {
        let mut ordered: Vec<(&G, usize)> = grants
            .iter()
            .enumerate()
            .map(|(position, (held, _))| (held.as_ref(), position))
            .collect();
        ordered.sort_unstable();
        Box::new(ordered.into_iter().map(|(_, position)| position).collect())
    });
    let first = order.partition_point(|position| {
        grants.get(*position).is_some_and(|(held, _)| held.as_ref() < grant)
    });
    grants.get(*order.get(first)?).filter(|(held, _)| held.as_ref() == grant)
}

impl<P: SchemaProfile> GenericDB<P> {
    /// The position of the first foreign table among the tables.
    fn foreign_start(&self) -> usize {
        self.tables.partition_point(|(_, metadata, _)| !P::is_foreign_table(metadata))
    }

    /// The position of the table or foreign table stored under the schema
    /// and name of `table`.
    fn table_position(&self, table: &P::Table) -> Option<usize> {
        let key = (table.table_schema(), table.table_name());
        [false, true].into_iter().find_map(|foreign| {
            self.tables
                .binary_search_by(|(stored, metadata, _)| {
                    P::is_foreign_table(metadata)
                        .cmp(&foreign)
                        .then_with(|| (stored.table_schema(), stored.table_name()).cmp(&key))
                })
                .ok()
        })
    }

    /// The tables holding rows of their own, with their metadata and
    /// identities.
    pub(crate) fn regular_tables(
        &self,
    ) -> impl ExactSizeIterator<Item = &Identified<P::Table, RelationIdentity>> + Clone {
        self.tables.iter().take(self.foreign_start())
    }

    /// The tables and foreign tables holding a constraint or naming a parent
    /// whose name some comparison rule reads as `name`, in storage order,
    /// among others the caller still compares.
    pub(crate) fn tables_holding<'db>(
        &'db self,
        name: &str,
    ) -> impl Iterator<Item = &'db Identified<P::Table, RelationIdentity>> + use<'db, P> {
        self.tables.holding(name)
    }

    /// The foreign tables, with their metadata and identities.
    pub(crate) fn stored_foreign_tables(
        &self,
    ) -> impl ExactSizeIterator<Item = &Identified<P::Table, RelationIdentity>> + Clone {
        self.tables.iter_from(self.foreign_start())
    }
}

/// The positions and entries of `store` belonging to the relation `relation`
/// names.
pub(crate) fn owned_run<'store, 'relation, P: SchemaProfile, T, E: Clone>(
    store: &'store Store<E>,
    relation: Option<(Option<&'relation str>, &'relation str)>,
    node: fn(&E) -> &T,
    owned: fn(&T) -> OwnedObject<'_, P>,
) -> impl Iterator<Item = (usize, &'store E)> + Clone + use<'store, 'relation, P, T, E> {
    let first = store.partition_point(|entry| P::owner(owned(node(entry))) < relation);
    store
        .iter_from(first)
        .take_while(move |entry| P::owner(owned(node(entry))) == relation)
        .enumerate()
        .map(move |(offset, entry)| (first + offset, entry))
}

/// The entry of `store` holding `sought` itself, else one holding an equal
/// node, among the entries of the relation `sought` belongs to.
pub(crate) fn owned_entry<'store, P: SchemaProfile, T: PartialEq, E: Clone>(
    store: &'store Store<E>,
    sought: &T,
    node: fn(&E) -> &T,
    owned: fn(&T) -> OwnedObject<'_, P>,
) -> Option<&'store E> {
    let run = owned_run(store, P::owner(owned(sought)), node, owned);
    run.clone()
        .find(|(_, entry)| core::ptr::eq(node(entry), sought))
        .or_else(|| run.into_iter().find(|(_, entry)| node(entry) == sought))
        .map(|(_, entry)| entry)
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
    ///     ParserDB::parse(&GenericDialect {}, "CREATE TABLE t (id INT);").expect("schema parses");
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
    /// let db = ParserDB::parse(
    ///     &GenericDialect {},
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
        self.table_position(table).map(|position| self.tables[position].1.as_ref())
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
    /// let db = ParserDB::parse(
    ///     &GenericDialect {},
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
        } else if self.function_position(function).is_some() {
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
    /// let db = ParserDB::parse(
    ///     &GenericDialect {},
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
    /// let db = ParserDB::parse(&GenericDialect {}, "CREATE TABLE t (id INT);")?;
    /// let table =
    ///     db.table_by_target(TargetName::new("t", false), IdentifierCase::AsWritten)?.unwrap();
    /// let column = table.column("id", &db, IdentifierCase::AsWritten)?.unwrap();
    /// let metadata = db.column_metadata(column).unwrap();
    /// assert_eq!(metadata.postgres_deterministic(), None);
    /// # Ok(())
    /// # }
    /// ```
    pub fn column_metadata(&self, column: &P::Column) -> Option<&Meta<P::Column>> {
        owned_entry(
            &self.columns,
            column,
            |(held, _, _)| held.as_ref(),
            |held| OwnedObject::<P>::Column(held),
        )
        .map(|(_, metadata, _)| metadata.as_ref())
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
    /// let db = ParserDB::parse(&GenericDialect {}, "CREATE TABLE t (id INT UNIQUE);")?;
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
        owned_entry(
            &self.unique_indices,
            index,
            |(held, _)| held.as_ref(),
            |held| OwnedObject::<P>::UniqueIndex(held),
        )
        .map(|(_, metadata)| metadata.as_ref())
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
    /// let db =
    ///     ParserDB::parse(&PostgreSqlDialect {}, "CREATE TABLE t (id INT, EXCLUDE (id WITH =));")?;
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
        owned_entry(
            &self.exclusion_indices,
            index,
            |(held, _)| held.as_ref(),
            |held| OwnedObject::<P>::ExclusionIndex(held),
        )
        .map(|(_, metadata)| metadata.as_ref())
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
    /// let db = ParserDB::parse(&GenericDialect {}, "CREATE TABLE t (id INT CHECK (id > 0));")?;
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
        owned_entry(
            &self.check_constraints,
            constraint,
            |(held, _)| held.as_ref(),
            |held| OwnedObject::<P>::CheckConstraint(held),
        )
        .map(|(_, metadata)| metadata.as_ref())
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
    /// let db = ParserDB::parse(
    ///     &GenericDialect {},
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
        owned_entry(
            &self.foreign_keys,
            key,
            |(held, _)| held.as_ref(),
            |held| OwnedObject::<P>::ForeignKey(held),
        )
        .map(|(_, metadata)| metadata.as_ref())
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
    /// let db = ParserDB::parse(
    ///     &GenericDialect {},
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
        owned_entry(
            &self.indices,
            index,
            |(held, _)| held.as_ref(),
            |held| OwnedObject::<P>::Index(held),
        )
        .map(|(_, metadata)| metadata.as_ref())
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
    /// let db = ParserDB::parse(
    ///     &PostgreSqlDialect {},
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
        owned_entry(
            &self.materialized_view_indices,
            index,
            |(held, _)| held.as_ref(),
            |held| OwnedObject::<P>::MaterializedViewIndex(held),
        )
        .map(|(_, metadata)| metadata.as_ref())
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
    /// let db = ParserDB::parse(
    ///     &GenericDialect {},
    ///     "CREATE FUNCTION my_func() RETURNS INT AS 'SELECT 1';",
    /// )?;
    /// let func = db
    ///     .function_by_target(TargetName::new("my_func", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// assert!(db.function_metadata(func).is_some());
    /// # Ok(())
    /// # }
    /// ```
    pub fn function_metadata(&self, function: &P::Function) -> Option<&Meta<P::Function>> {
        self.function_position(function)
            .map(|position| self.functions[position].1.as_ref())
            .or_else(|| self.builtins.metadata(function))
            .or_else(|| {
                self.functions
                    .binary_search_by(|(candidate, _)| {
                        candidate
                            .name()
                            .cmp(function.name())
                            .then_with(|| candidate.as_ref().cmp(function))
                    })
                    .ok()
                    .map(|position| self.functions[position].1.as_ref())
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
    /// let db = ParserDB::parse(
    ///     &GenericDialect {},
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
        self.triggers
            .iter_from(first)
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
    /// let db = ParserDB::parse(
    ///     &GenericDialect {},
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
    /// let db = ParserDB::parse(&PostgreSqlDialect {}, "CREATE DOMAIN code AS TEXT;")?;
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
    ///     ParserDB::parse(&PostgreSqlDialect {}, "CREATE SEQUENCE tickets;").expect("schema builds");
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
    ///     ParserDB::parse(&PostgreSqlDialect {}, "-- Mood\nCREATE TYPE mood AS ENUM ('happy');")?;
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
    /// let db = ParserDB::parse(
    ///     &GenericDialect {},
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
    /// let db = ParserDB::parse(&PostgreSqlDialect {}, "CREATE ROLE admin SUPERUSER;")?;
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
    /// let db = ParserDB::parse(&GenericDialect {}, "CREATE ROLE admin;")?;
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
    /// let db = ParserDBIngestor::new(&GenericDialect {}, "analytics".to_string()).finish();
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
    /// let db = ParserDB::parse(
    ///     &GenericDialect {},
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
        self.regular_tables().map(|(table, metadata, _)| (table.as_ref(), metadata.as_ref()))
    }

    /// Iterates mutably over the table and metadata
    ///
    /// # Example
    ///
    /// ```rust
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    /// let mut db = ParserDB::parse(
    ///     &GenericDialect {},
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
        // The metadata holds the foreign keys the links and the tables
        // extended follow, and the checks the values of a column meet.
        self.write_links = write_links::WriteLinks::default();
        self.trigger_answers = trigger_answers::TriggerAnswers::default();
        self.table_answers = table_answers::TableAnswers::default();
        let regular = self.foreign_start();
        self.tables
            .metadata_mut()
            .take(regular)
            .map(|(table, metadata, _)| (table.as_ref(), Arc::make_mut(metadata)))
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
    /// let db = ParserDB::parse(
    ///     &GenericDialect {},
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
        stored_grant(&self.table_grants, &self.table_grant_order, grant)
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
    /// let db = ParserDB::parse(
    ///     &GenericDialect {},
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
        stored_grant(&self.column_grants, &self.column_grant_order, grant)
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
    /// let db = ParserDB::parse(&PostgreSqlDialect {}, r#"CREATE SCHEMA "Bar";"#)?;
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
    /// let db = ParserDB::parse(&GenericDialect {}, "CREATE SCHEMA my_schema;")?;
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
    /// let db = ParserDB::parse(&GenericDialect {}, "CREATE SCHEMA a; CREATE SCHEMA b;")?;
    /// let names: Vec<&str> = db.schemas().map(|(s, _)| s.name()).collect();
    /// assert_eq!(names, ["a", "b", "public"]);
    /// # Ok(())
    /// # }
    /// ```
    pub fn schemas(&self) -> impl Iterator<Item = (&P::Schema, &Meta<P::Schema>)> {
        self.schemas.iter().map(|(schema, metadata)| (schema.as_ref(), metadata.as_ref()))
    }
}
