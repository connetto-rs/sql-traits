//! Builder for constructing a `GenericDB` instance.

use alloc::{
    collections::BTreeMap,
    string::{String, ToString},
    sync::Arc,
    vec::Vec,
};

use crate::{
    errors::LookupError,
    structs::{
        ColumnIdentity, GenericDB, IdentifierCase, IdentityCounter, KeyIdentity, Meta,
        RelationIdentity, RoleSetting, SchemaProfile,
        generic_db::{
            Identified, InstalledForeignKey, RelationSlot, Stored,
            builtin_functions::{BuiltinTable, Builtins},
        },
    },
    traits::{
        DialectLike, DomainLike, ExtensionLike, FunctionLike, PolicyLike, RoleLike, RuleLike,
        SchemaLike, TableLike, TriggerLike, UserDefinedTypeLike, ViewLike,
    },
    utils::object_name::{
        Namespaces, RelationKey, stored_function_key, stored_sequence_key, stored_table_key,
        stored_view_key, table_matches_key, view_matches_key,
    },
};

fn table_names_match<T: TableLike>(left: &T, right: &T, case: IdentifierCase) -> bool {
    case.identifiers_match(
        left.table_name(),
        left.table_name_is_quoted(),
        right.table_name(),
        right.table_name_is_quoted(),
    )
}

fn table_schema_is_default<T: TableLike>(
    namespaces: Namespaces,
    table: &T,
    case: IdentifierCase,
) -> bool {
    table.table_schema().is_some_and(|schema_name| {
        case.identifiers_match(
            schema_name,
            table.table_schema_is_quoted(),
            namespaces.default_schema(),
            false,
        )
    })
}

fn tables_share_identity<T: TableLike>(left: &T, right: &T, case: IdentifierCase) -> bool {
    table_names_match(left, right, case)
        && match (left.table_schema(), right.table_schema()) {
            (None, None) => true,
            (Some(left_schema), Some(right_schema)) => {
                case.identifiers_match(
                    left_schema,
                    left.table_schema_is_quoted(),
                    right_schema,
                    right.table_schema_is_quoted(),
                )
            }
            _ => false,
        }
}

fn creates_implicit_default_ambiguity<T: TableLike>(
    namespaces: Namespaces,
    left: &T,
    right: &T,
    case: IdentifierCase,
) -> bool {
    table_names_match(left, right, case)
        && ((left.table_schema().is_none() && table_schema_is_default(namespaces, right, case))
            || (right.table_schema().is_none() && table_schema_is_default(namespaces, left, case)))
}

/// The stored views one of `keys` names under the catalog's identifier case.
fn views_named_by<V: ViewLike>(
    namespaces: Namespaces,
    views: &[Identified<V, RelationIdentity>],
    keys: &[RelationKey],
    case: IdentifierCase,
) -> Vec<Identified<V, RelationIdentity>> {
    views
        .iter()
        .filter(|(view, _, _)| {
            keys.iter().any(|key| view_matches_key(namespaces, view.as_ref(), key, case))
        })
        .cloned()
        .collect()
}

/// The search path a database of `dialect` starts with.
fn initial_search_path<D: DialectLike>(dialect: &D) -> Vec<(String, bool)> {
    Namespaces::of(dialect.sqlparser_dialect())
        .initial_search_path()
        .iter()
        .map(|&(schema, quoted)| (schema.to_string(), quoted))
        .collect()
}

/// Builder for constructing a `GenericDB` instance.
pub struct GenericDBBuilder<P: SchemaProfile> {
    /// SQL dialect of the database.
    dialect: P::Dialect,
    /// Catalog name of the database.
    catalog_name: String,
    /// The `ALTER ROLE ... SET` entries, in the order they were first set.
    role_settings: Vec<RoleSetting>,
    /// List of tables in the database.
    tables: Vec<Identified<P::Table, RelationIdentity>>,
    /// List of plain views in the database.
    views: Vec<Identified<P::View, RelationIdentity>>,
    /// List of materialized views in the database.
    materialized_views: Vec<Identified<P::MaterializedView, RelationIdentity>>,
    /// List of sequences in the database.
    sequences: Vec<Stored<P::Sequence>>,
    /// Sequences the statement being applied has dropped, kept until the
    /// column defaults still drawing from them are settled.
    dropped_sequences: Vec<Arc<P::Sequence>>,
    /// List of columns in the database.
    columns: Vec<Identified<P::Column, ColumnIdentity>>,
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
    /// The functions the engine provides without a declaration, less those
    /// [`Self::functions`] took over or the input dropped.
    builtins: Builtins<P::Function>,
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
    /// List of schemas in the database.
    schemas: Vec<Stored<P::Schema>>,
    /// List of table grants in the database.
    table_grants: Vec<Stored<P::TableGrant>>,
    /// List of column grants in the database.
    column_grants: Vec<Stored<P::ColumnGrant>>,
    /// Schemas an unqualified name is resolved against, in order.
    ///
    /// Defaults to `public` alone, and `SET search_path` replaces it wholesale
    /// rather than extending it, which is what the database does.
    search_path: Vec<(String, bool)>,
    /// Comparison deciding whether a creation takes a name something already
    /// holds, which each engine answers its own way.
    identifier_case: IdentifierCase,
    /// Where the next identity is drawn from.
    identities: IdentityCounter,
}

impl<P: SchemaProfile> Clone for GenericDBBuilder<P> {
    fn clone(&self) -> Self {
        Self {
            dialect: self.dialect.clone(),
            catalog_name: self.catalog_name.clone(),
            role_settings: self.role_settings.clone(),
            tables: self.tables.clone(),
            views: self.views.clone(),
            materialized_views: self.materialized_views.clone(),
            sequences: self.sequences.clone(),
            dropped_sequences: self.dropped_sequences.clone(),
            columns: self.columns.clone(),
            indices: self.indices.clone(),
            materialized_view_indices: self.materialized_view_indices.clone(),
            unique_indices: self.unique_indices.clone(),
            exclusion_indices: self.exclusion_indices.clone(),
            foreign_keys: self.foreign_keys.clone(),
            installed_foreign_keys: self.installed_foreign_keys.clone(),
            functions: self.functions.clone(),
            builtins: self.builtins.clone(),
            triggers: self.triggers.clone(),
            rules: self.rules.clone(),
            extensions: self.extensions.clone(),
            domains: self.domains.clone(),
            user_defined_types: self.user_defined_types.clone(),
            policies: self.policies.clone(),
            check_constraints: self.check_constraints.clone(),
            roles: self.roles.clone(),
            role_memberships: self.role_memberships.clone(),
            schemas: self.schemas.clone(),
            table_grants: self.table_grants.clone(),
            column_grants: self.column_grants.clone(),
            search_path: self.search_path.clone(),
            identifier_case: self.identifier_case,
            identities: self.identities,
        }
    }
}

impl<P: SchemaProfile> GenericDBBuilder<P> {
    /// Returns a database carrying the given ingestion state, without
    /// consuming the current builder.
    pub(crate) fn snapshot_with(&self, ingestion: P::Ingestion) -> GenericDB<P> {
        self.clone().into_database(ingestion)
    }

    /// Returns a database holding only the tables, views and materialized
    /// views `keys` names, and their columns, `column_table` naming each
    /// column's table.
    pub(crate) fn relations_database(
        &self,
        keys: &[RelationKey],
        column_table: impl Fn(&P::Column) -> &P::Table,
    ) -> GenericDB<P> {
        let case = self.identifier_case();
        let namespaces = self.namespaces();
        let tables: Vec<_> = self
            .tables
            .iter()
            .filter(|(table, _, _)| {
                keys.iter().any(|key| table_matches_key(namespaces, table.as_ref(), key, case))
            })
            .cloned()
            .collect();
        let columns = self
            .columns
            .iter()
            .filter(|(column, _, _)| {
                let owner = column_table(column);
                tables.iter().any(|(table, _, _)| core::ptr::eq(table.as_ref(), owner))
            })
            .cloned()
            .collect();
        Self {
            dialect: self.dialect.clone(),
            catalog_name: self.catalog_name.clone(),
            role_settings: Vec::new(),
            views: views_named_by(namespaces, &self.views, keys, case),
            materialized_views: views_named_by(namespaces, &self.materialized_views, keys, case),
            sequences: Vec::new(),
            dropped_sequences: Vec::new(),
            tables,
            columns,
            indices: Vec::new(),
            materialized_view_indices: Vec::new(),
            unique_indices: Vec::new(),
            exclusion_indices: Vec::new(),
            foreign_keys: Vec::new(),
            installed_foreign_keys: Vec::new(),
            functions: Vec::new(),
            builtins: Builtins::none(),
            triggers: Vec::new(),
            rules: Vec::new(),
            extensions: Vec::new(),
            domains: Vec::new(),
            user_defined_types: Vec::new(),
            policies: Vec::new(),
            check_constraints: Vec::new(),
            roles: Vec::new(),
            role_memberships: Vec::new(),
            schemas: self.schemas.clone(),
            table_grants: Vec::new(),
            column_grants: Vec::new(),
            search_path: self.search_path.clone(),
            identifier_case: self.identifier_case,
            identities: self.identities,
        }
        .into_database(P::default_ingestion(&self.dialect))
    }

    /// Builds a database containing the types needed for coercion.
    pub(crate) fn types_database(&self, ingestion: P::Ingestion) -> GenericDB<P> {
        self.types_builder().into_database(ingestion)
    }

    /// Builds a database holding the types and the functions an expression
    /// reading no relation is typed against.
    pub(crate) fn routines_database(&self, ingestion: P::Ingestion) -> GenericDB<P> {
        Self {
            functions: self.functions.clone(),
            builtins: self.builtins.clone(),
            ..self.types_builder()
        }
        .into_database(ingestion)
    }

    /// This builder with only its types, schemas and search path.
    fn types_builder(&self) -> Self {
        Self {
            dialect: self.dialect.clone(),
            catalog_name: self.catalog_name.clone(),
            role_settings: Vec::new(),
            views: Vec::new(),
            materialized_views: Vec::new(),
            sequences: Vec::new(),
            dropped_sequences: Vec::new(),
            tables: Vec::new(),
            columns: Vec::new(),
            indices: Vec::new(),
            materialized_view_indices: Vec::new(),
            unique_indices: Vec::new(),
            exclusion_indices: Vec::new(),
            foreign_keys: Vec::new(),
            installed_foreign_keys: Vec::new(),
            functions: Vec::new(),
            builtins: Builtins::none(),
            triggers: Vec::new(),
            rules: Vec::new(),
            extensions: Vec::new(),
            domains: self.domains.clone(),
            user_defined_types: self.user_defined_types.clone(),
            policies: Vec::new(),
            check_constraints: Vec::new(),
            roles: Vec::new(),
            role_memberships: Vec::new(),
            schemas: self.schemas.clone(),
            table_grants: Vec::new(),
            column_grants: Vec::new(),
            search_path: self.search_path.clone(),
            identifier_case: self.identifier_case,
            identities: self.identities,
        }
    }

    /// Returns a mutable reference to the tables list.
    pub(crate) fn tables_mut(&mut self) -> &mut Vec<Identified<P::Table, RelationIdentity>> {
        &mut self.tables
    }

    /// Returns a mutable reference to the plain views list.
    pub(crate) fn views_mut(&mut self) -> &mut Vec<Identified<P::View, RelationIdentity>> {
        &mut self.views
    }

    /// Returns the plain views recorded so far, with their metadata.
    pub(crate) fn views(&self) -> &[Identified<P::View, RelationIdentity>] {
        &self.views
    }

    /// Returns a mutable reference to the materialized views list.
    pub(crate) fn materialized_views_mut(
        &mut self,
    ) -> &mut Vec<Identified<P::MaterializedView, RelationIdentity>> {
        &mut self.materialized_views
    }

    /// Returns the materialized views recorded so far, with their metadata.
    pub(crate) fn materialized_views(
        &self,
    ) -> &[Identified<P::MaterializedView, RelationIdentity>] {
        &self.materialized_views
    }

    /// Returns the sequences recorded so far, with their metadata.
    pub(crate) fn sequences(&self) -> &[Stored<P::Sequence>] {
        &self.sequences
    }

    /// Returns a mutable reference to the sequences list.
    pub(crate) fn sequences_mut(&mut self) -> &mut Vec<Stored<P::Sequence>> {
        &mut self.sequences
    }

    /// Records sequences the statement being applied dropped.
    pub(crate) fn record_dropped_sequences(
        &mut self,
        dropped: impl IntoIterator<Item = Arc<P::Sequence>>,
    ) {
        self.dropped_sequences.extend(dropped);
    }

    /// Hands over the sequences dropped since the last call.
    pub(crate) fn take_dropped_sequences(&mut self) -> Vec<Arc<P::Sequence>> {
        core::mem::take(&mut self.dropped_sequences)
    }

    /// Returns how many relations hold a name in some schema's pool: tables,
    /// views of both kinds, sequences and indexes.
    pub(crate) fn relation_count(&self) -> usize {
        self.tables.len()
            + self.views.len()
            + self.materialized_views.len()
            + self.sequences.len()
            + self.indices.len()
            + self.materialized_view_indices.len()
            + self.unique_indices.len()
            + self.exclusion_indices.len()
    }

    /// Returns `saved` as the builder a rollback leaves, keeping this
    /// builder's identity counter so no identity is handed out twice.
    ///
    /// SQLite's `ATTACH DATABASE` takes effect outside the transaction, so a
    /// database attached since `saved` stays attached, with its place on the
    /// search path, while the objects created in it are rolled back.
    pub(crate) fn rolled_back_to(&self, mut saved: Self) -> Self {
        saved.identities = self.identities;
        let namespaces = self.namespaces();
        if namespaces != Namespaces::Sqlite {
            return saved;
        }
        let case = self.identifier_case;
        let held = |schemas: &[Stored<P::Schema>], name: &str, quoted: bool| {
            schemas.iter().position(|(schema, _)| {
                namespaces.schemas_match(
                    (schema.name(), schema.name_is_quoted()),
                    (name, quoted),
                    case,
                )
            })
        };
        for (name, quoted) in &self.search_path {
            if held(&saved.schemas, name, *quoted).is_some() {
                continue;
            }
            if let Some(position) = held(&self.schemas, name, *quoted) {
                saved.schemas.push(self.schemas[position].clone());
                saved.search_path.push((name.clone(), *quoted));
            }
        }
        saved
    }

    /// Hands out a relation identity no object of this ingestion has held.
    pub(crate) fn draw_relation_identity(&mut self) -> RelationIdentity {
        self.identities.relation()
    }

    /// Hands out a column identity no object of this ingestion has held.
    pub(crate) fn draw_column_identity(&mut self) -> ColumnIdentity {
        self.identities.column()
    }

    /// Hands out a key identity after every one this ingestion has handed
    /// out.
    pub(crate) fn draw_key_identity(&mut self) -> KeyIdentity {
        self.identities.key()
    }

    /// Returns the schemas an unqualified name resolves against, in order,
    /// each with whether it was quoted.
    pub(crate) fn search_path(&self) -> impl Iterator<Item = (&str, bool)> {
        self.search_path.iter().map(|(name, quoted)| (name.as_str(), *quoted))
    }

    /// Returns the SQL dialect recorded for this builder.
    pub(crate) fn dialect(&self) -> &P::Dialect {
        &self.dialect
    }

    /// Returns how this builder's dialect names schemas and resolves an
    /// unqualified name.
    pub(crate) fn namespaces(&self) -> Namespaces {
        Namespaces::of(self.dialect.sqlparser_dialect())
    }

    /// Returns the catalog this builder is filling, which a qualified
    /// reference may name outermost.
    pub(crate) fn catalog_name(&self) -> &str {
        &self.catalog_name
    }

    /// Returns the path a database starts with, and the one `RESET` restores.
    pub(crate) fn default_search_path(&self) -> Vec<(String, bool)> {
        initial_search_path(&self.dialect)
    }

    /// Returns a mutable reference to the table grants list.
    pub(crate) fn table_grants_mut(&mut self) -> &mut Vec<Stored<P::TableGrant>> {
        &mut self.table_grants
    }

    /// Returns a mutable reference to the column grants list.
    pub(crate) fn column_grants_mut(&mut self) -> &mut Vec<Stored<P::ColumnGrant>> {
        &mut self.column_grants
    }

    /// Returns a mutable reference to the functions list.
    pub(crate) fn functions_mut(&mut self) -> &mut Vec<Stored<P::Function>> {
        &mut self.functions
    }

    /// Returns a slice of check constraint Arc references with their metadata.
    pub(crate) fn check_constraints(&self) -> &[Stored<P::CheckConstraint>] {
        &self.check_constraints
    }

    /// Returns a slice of policy Arc references with their metadata.
    pub(crate) fn policies(&self) -> &[Stored<P::Policy>] {
        &self.policies
    }

    /// Returns a slice of trigger Arc references with their metadata.
    pub(crate) fn triggers(&self) -> &[Stored<P::Trigger>] {
        &self.triggers
    }

    /// Returns a slice of rule Arc references with their metadata.
    pub(crate) fn rules(&self) -> &[Stored<P::Rule>] {
        &self.rules
    }

    /// Returns a slice of extension Arc references with their metadata.
    pub(crate) fn extensions(&self) -> &[Stored<P::Extension>] {
        &self.extensions
    }

    /// Returns a slice of domain Arc references with their metadata.
    pub(crate) fn domains(&self) -> &[Stored<P::Domain>] {
        &self.domains
    }

    /// Returns a slice of user-defined type Arc references with their metadata.
    pub(crate) fn user_defined_types(&self) -> &[Stored<P::UserDefinedType>] {
        &self.user_defined_types
    }

    /// Returns a slice of foreign key Arc references with their metadata.
    pub(crate) fn foreign_keys(&self) -> &[Stored<P::ForeignKey>] {
        &self.foreign_keys
    }

    /// Returns a slice of index Arc references with their metadata.
    pub(crate) fn indices(&self) -> &[Stored<P::Index>] {
        &self.indices
    }

    /// Returns the indices on materialized views with their metadata.
    pub(crate) fn materialized_view_indices(&self) -> &[Stored<P::MaterializedViewIndex>] {
        &self.materialized_view_indices
    }

    /// Returns a slice of unique index Arc references with their metadata.
    pub(crate) fn unique_indices(&self) -> &[Stored<P::UniqueIndex>] {
        &self.unique_indices
    }

    /// Returns a slice of the indexes exclusion constraints build, with their
    /// metadata.
    pub(crate) fn exclusion_indices(&self) -> &[Stored<P::ExclusionIndex>] {
        &self.exclusion_indices
    }

    /// Returns a slice of function Arc references with their metadata.
    pub(crate) fn functions(&self) -> &[Stored<P::Function>] {
        &self.functions
    }

    /// Returns the functions the engine provides that this builder still
    /// reaches through the shared table.
    pub(crate) fn builtins(&self) -> &Builtins<P::Function> {
        &self.builtins
    }

    /// Moves the provided functions named as `name` folds into the builder's
    /// own store, where a statement naming one of them can alter or drop it.
    pub(crate) fn take_builtins_named(&mut self, name: &str) {
        let taken = self.builtins.take_named(name);
        self.functions.extend(taken);
    }

    /// Moves every provided function into the builder's own store, as
    /// [`Self::take_builtins_named`] does for one name.
    pub(crate) fn take_all_builtins(&mut self) {
        let taken = self.builtins.take_all();
        self.functions.extend(taken);
    }

    /// Returns a slice of table grant Arc references with their metadata.
    pub(crate) fn table_grants(&self) -> &[Stored<P::TableGrant>] {
        &self.table_grants
    }

    /// Returns a slice of column grant Arc references with their metadata.
    pub(crate) fn column_grants(&self) -> &[Stored<P::ColumnGrant>] {
        &self.column_grants
    }

    /// Returns a slice of column Arc references with their metadata.
    pub(crate) fn columns(&self) -> &[Identified<P::Column, ColumnIdentity>] {
        &self.columns
    }

    /// Returns a mutable reference to the columns list.
    pub(crate) fn columns_mut(&mut self) -> &mut Vec<Identified<P::Column, ColumnIdentity>> {
        &mut self.columns
    }

    /// Returns a mutable reference to the indices list.
    pub(crate) fn indices_mut(&mut self) -> &mut Vec<Stored<P::Index>> {
        &mut self.indices
    }

    /// Returns a mutable reference to the list of indices on materialized
    /// views.
    pub(crate) fn materialized_view_indices_mut(
        &mut self,
    ) -> &mut Vec<Stored<P::MaterializedViewIndex>> {
        &mut self.materialized_view_indices
    }

    /// Returns a mutable reference to the unique indices list.
    pub(crate) fn unique_indices_mut(&mut self) -> &mut Vec<Stored<P::UniqueIndex>> {
        &mut self.unique_indices
    }

    /// Returns a mutable reference to the list of the indexes exclusion
    /// constraints build.
    pub(crate) fn exclusion_indices_mut(&mut self) -> &mut Vec<Stored<P::ExclusionIndex>> {
        &mut self.exclusion_indices
    }

    /// Returns a mutable reference to the foreign keys list.
    pub(crate) fn foreign_keys_mut(&mut self) -> &mut Vec<Stored<P::ForeignKey>> {
        &mut self.foreign_keys
    }

    /// Returns the installed PostgreSQL foreign keys.
    pub(crate) fn installed_foreign_keys(&self) -> &[Arc<InstalledForeignKey>] {
        &self.installed_foreign_keys
    }

    /// Returns the installed PostgreSQL foreign keys for binding updates.
    pub(crate) fn installed_foreign_keys_mut(&mut self) -> &mut Vec<Arc<InstalledForeignKey>> {
        &mut self.installed_foreign_keys
    }

    /// Returns a mutable reference to the check constraints list.
    pub(crate) fn check_constraints_mut(&mut self) -> &mut Vec<Stored<P::CheckConstraint>> {
        &mut self.check_constraints
    }

    /// Returns a mutable reference to the triggers list.
    pub(crate) fn triggers_mut(&mut self) -> &mut Vec<Stored<P::Trigger>> {
        &mut self.triggers
    }

    /// Returns a mutable reference to the rules list.
    pub(crate) fn rules_mut(&mut self) -> &mut Vec<Stored<P::Rule>> {
        &mut self.rules
    }

    /// Returns a mutable reference to the extensions list.
    pub(crate) fn extensions_mut(&mut self) -> &mut Vec<Stored<P::Extension>> {
        &mut self.extensions
    }

    /// Returns a mutable reference to the domains list.
    pub(crate) fn domains_mut(&mut self) -> &mut Vec<Stored<P::Domain>> {
        &mut self.domains
    }

    /// Returns a mutable reference to the user-defined types list.
    pub(crate) fn user_defined_types_mut(&mut self) -> &mut Vec<Stored<P::UserDefinedType>> {
        &mut self.user_defined_types
    }

    /// Returns a mutable reference to the policies list.
    pub(crate) fn policies_mut(&mut self) -> &mut Vec<Stored<P::Policy>> {
        &mut self.policies
    }

    /// Returns a mutable reference to the roles list.
    pub(crate) fn roles_mut(&mut self) -> &mut Vec<Stored<P::Role>> {
        &mut self.roles
    }

    /// Returns a slice of role membership Arc references with their metadata,
    /// in the order granted.
    #[must_use]
    pub fn role_memberships(&self) -> &[Stored<P::RoleMembership>] {
        &self.role_memberships
    }

    /// Returns a mutable reference to the role memberships list.
    pub(crate) fn role_memberships_mut(&mut self) -> &mut Vec<Stored<P::RoleMembership>> {
        &mut self.role_memberships
    }

    /// Returns a slice of schema Arc references with their metadata.
    pub(crate) fn schemas(&self) -> &[Stored<P::Schema>] {
        &self.schemas
    }

    /// Returns a mutable reference to the schemas list.
    pub(crate) fn schemas_mut(&mut self) -> &mut Vec<Stored<P::Schema>> {
        &mut self.schemas
    }

    #[must_use]
    /// Creates a new `GenericDBBuilder` instance.
    pub fn new(catalog_name: String, dialect: P::Dialect) -> Self {
        let schemas = P::initial_schemas(&dialect)
            .into_iter()
            .map(|(schema, metadata)| (schema, Arc::new(metadata)))
            .collect();
        let search_path = initial_search_path(&dialect);
        let identifier_case = Namespaces::of(dialect.sqlparser_dialect()).identifier_case();
        Self {
            dialect,
            catalog_name,
            role_settings: Vec::new(),
            tables: Vec::new(),
            views: Vec::new(),
            materialized_views: Vec::new(),
            sequences: Vec::new(),
            dropped_sequences: Vec::new(),
            columns: Vec::new(),
            indices: Vec::new(),
            materialized_view_indices: Vec::new(),
            unique_indices: Vec::new(),
            exclusion_indices: Vec::new(),
            foreign_keys: Vec::new(),
            installed_foreign_keys: Vec::new(),
            functions: Vec::new(),
            builtins: Builtins::none(),
            triggers: Vec::new(),
            rules: Vec::new(),
            extensions: Vec::new(),
            domains: Vec::new(),
            user_defined_types: Vec::new(),
            policies: Vec::new(),
            check_constraints: Vec::new(),
            roles: Vec::new(),
            role_memberships: Vec::new(),
            schemas,
            table_grants: Vec::new(),
            column_grants: Vec::new(),
            search_path,
            identifier_case,
            identities: IdentityCounter::default(),
        }
    }
}

impl<P: SchemaProfile> GenericDBBuilder<P> {
    /// The comparison this input takes a name under.
    pub(crate) const fn identifier_case(&self) -> IdentifierCase {
        self.identifier_case
    }

    /// Sets the comparison deciding whether a creation takes a name already
    /// held, which is the dialect's own rule unless the caller says otherwise.
    #[must_use]
    #[inline]
    pub fn with_identifier_case(mut self, case: IdentifierCase) -> Self {
        self.identifier_case = case;
        self
    }

    /// Sets the schemas an unqualified name resolves against, in order, each
    /// with whether it was quoted, replacing the path wholesale as `SET
    /// search_path` does.
    ///
    /// A profile loading a live session passes that session's path, so the
    /// database resolves a bare name where the session would. Each schema is
    /// spelled as stored and marked quoted, which keeps it from folding.
    #[must_use]
    #[inline]
    pub fn with_search_path(
        mut self,
        search_path: impl IntoIterator<Item = (String, bool)>,
    ) -> Self {
        self.search_path = search_path.into_iter().collect();
        self
    }

    /// Reaches the functions `table` provides without a declaration.
    #[must_use]
    pub(crate) fn with_builtins(mut self, table: &'static dyn BuiltinTable<P::Function>) -> Self {
        self.builtins = Builtins::of(table);
        self
    }

    /// Checks that adding `table` leaves every table lookup unambiguous.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::TableLookupConflict`] when `table` shares its
    /// identity with a stored table, or would make a bare name reach two.
    pub(crate) fn ensure_table_lookup_invariants(
        &self,
        table: &P::Table,
    ) -> Result<(), LookupError> {
        let case = self.identifier_case;
        let namespaces = self.namespaces();
        for (existing, _, _) in self.tables() {
            let existing = existing.as_ref();
            if tables_share_identity(existing, table, case)
                || creates_implicit_default_ambiguity(namespaces, existing, table, case)
            {
                let dialect = crate::impls::SqlparserDialect::for_error_names(self.dialect());
                return Err(LookupError::TableLookupConflict {
                    table: dialect
                        .stored_spelling(table.table_name(), table.table_name_is_quoted()),
                    conflicting_table: dialect
                        .stored_spelling(existing.table_name(), existing.table_name_is_quoted()),
                    case,
                    same_stored_identity: stored_table_key(
                        namespaces,
                        table,
                        IdentifierCase::AsWritten,
                    ) == stored_table_key(
                        namespaces,
                        existing,
                        IdentifierCase::AsWritten,
                    ),
                });
            }
        }
        Ok(())
    }

    /// Mutable access to the `ALTER ROLE ... SET` entries.
    pub(crate) fn role_settings_mut(&mut self) -> &mut Vec<RoleSetting> {
        &mut self.role_settings
    }

    /// Adds a table with its metadata to the builder, under an identity no
    /// object of this builder has held.
    ///
    /// # Errors
    ///
    /// Returns an error if adding the table would introduce semantic lookup
    /// ambiguity.
    pub fn add_table(
        mut self,
        table: Arc<P::Table>,
        metadata: Meta<P::Table>,
    ) -> Result<Self, LookupError> {
        self.ensure_table_lookup_invariants(table.as_ref())?;
        let identity = self.draw_relation_identity();
        Ok(self.insert_table_with_identity(table, metadata, identity))
    }

    /// Inserts after [`Self::ensure_table_lookup_invariants`] succeeds.
    pub(crate) fn insert_table_with_identity(
        mut self,
        table: Arc<P::Table>,
        metadata: Meta<P::Table>,
        identity: RelationIdentity,
    ) -> Self {
        self.tables.push((table, Arc::new(metadata), identity));
        self
    }

    /// Adds multiple tables with their metadata to the builder.
    ///
    /// # Errors
    ///
    /// Returns an error as soon as one of the tables would introduce semantic
    /// lookup ambiguity.
    pub fn add_tables(
        self,
        tables: impl IntoIterator<Item = (Arc<P::Table>, Meta<P::Table>)>,
    ) -> Result<Self, LookupError> {
        tables
            .into_iter()
            .try_fold(self, |builder, (table, metadata)| builder.add_table(table, metadata))
    }

    /// Adds a column with its metadata to the builder, under an identity no
    /// object of this builder has held.
    #[must_use]
    #[inline]
    pub fn add_column(mut self, column: Arc<P::Column>, metadata: Meta<P::Column>) -> Self {
        let identity = self.draw_column_identity();
        self.add_column_with_identity(column, metadata, identity)
    }

    /// Adds a column under the identity it already holds, for a statement
    /// that replaces its table's node.
    #[must_use]
    pub(crate) fn add_column_with_identity(
        mut self,
        column: Arc<P::Column>,
        metadata: Meta<P::Column>,
        identity: ColumnIdentity,
    ) -> Self {
        self.columns.push((column, Arc::new(metadata), identity));
        self
    }

    /// Adds multiple columns with their metadata to the builder.
    #[must_use]
    #[inline]
    pub fn add_columns(
        self,
        columns: impl IntoIterator<Item = (Arc<P::Column>, Meta<P::Column>)>,
    ) -> Self {
        columns
            .into_iter()
            .fold(self, |builder, (column, metadata)| builder.add_column(column, metadata))
    }

    /// Adds an index with its metadata to the builder.
    #[must_use]
    #[inline]
    pub fn add_index(mut self, index: Arc<P::Index>, metadata: Meta<P::Index>) -> Self {
        self.indices.push((index, Arc::new(metadata)));
        self
    }

    /// Adds multiple indices with their metadata to the builder.
    #[must_use]
    #[inline]
    pub fn add_indices(
        mut self,
        indices: impl IntoIterator<Item = (Arc<P::Index>, Meta<P::Index>)>,
    ) -> Self {
        self.indices
            .extend(indices.into_iter().map(|(index, metadata)| (index, Arc::new(metadata))));
        self
    }

    /// Adds an index on a materialized view with its metadata to the builder.
    #[must_use]
    #[inline]
    pub fn add_materialized_view_index(
        mut self,
        index: Arc<P::MaterializedViewIndex>,
        metadata: Meta<P::MaterializedViewIndex>,
    ) -> Self {
        self.materialized_view_indices.push((index, Arc::new(metadata)));
        self
    }

    /// Adds a unique index with its metadata to the builder.
    #[must_use]
    #[inline]
    pub fn add_unique_index(
        mut self,
        index: Arc<P::UniqueIndex>,
        metadata: Meta<P::UniqueIndex>,
    ) -> Self {
        self.unique_indices.push((index, Arc::new(metadata)));
        self
    }

    /// Adds multiple unique indices with their metadata to the builder.
    #[must_use]
    #[inline]
    pub fn add_unique_indices(
        mut self,
        indices: impl IntoIterator<Item = (Arc<P::UniqueIndex>, Meta<P::UniqueIndex>)>,
    ) -> Self {
        self.unique_indices
            .extend(indices.into_iter().map(|(index, metadata)| (index, Arc::new(metadata))));
        self
    }

    /// Adds the index an exclusion constraint builds, with its metadata, to
    /// the builder.
    #[must_use]
    #[inline]
    pub fn add_exclusion_index(
        mut self,
        index: Arc<P::ExclusionIndex>,
        metadata: Meta<P::ExclusionIndex>,
    ) -> Self {
        self.exclusion_indices.push((index, Arc::new(metadata)));
        self
    }

    /// Adds a foreign key with its metadata to the builder.
    #[must_use]
    #[inline]
    pub fn add_foreign_key(
        mut self,
        key: Arc<P::ForeignKey>,
        metadata: Meta<P::ForeignKey>,
    ) -> Self {
        self.foreign_keys.push((key, Arc::new(metadata)));
        self
    }

    /// Adds multiple foreign keys with their metadata to the builder.
    #[must_use]
    #[inline]
    pub fn add_foreign_keys(
        mut self,
        keys: impl IntoIterator<Item = (Arc<P::ForeignKey>, Meta<P::ForeignKey>)>,
    ) -> Self {
        self.foreign_keys.extend(keys.into_iter().map(|(key, metadata)| (key, Arc::new(metadata))));
        self
    }

    /// Adds a function with its metadata to the builder.
    #[must_use]
    #[inline]
    pub fn add_function(mut self, function: Arc<P::Function>, metadata: Meta<P::Function>) -> Self {
        self.functions.push((function, Arc::new(metadata)));
        self
    }

    /// Adds a trigger with its metadata to the builder.
    #[must_use]
    #[inline]
    pub fn add_trigger(mut self, trigger: Arc<P::Trigger>, metadata: Meta<P::Trigger>) -> Self {
        self.triggers.push((trigger, Arc::new(metadata)));
        self
    }

    /// Adds a rewrite rule with its metadata to the builder.
    #[must_use]
    #[inline]
    pub fn add_rule(mut self, rule: Arc<P::Rule>, metadata: Meta<P::Rule>) -> Self {
        self.rules.push((rule, Arc::new(metadata)));
        self
    }

    /// Adds an extension with its metadata to the builder.
    #[must_use]
    #[inline]
    pub fn add_extension(
        mut self,
        extension: Arc<P::Extension>,
        metadata: Meta<P::Extension>,
    ) -> Self {
        self.extensions.push((extension, Arc::new(metadata)));
        self
    }

    /// Adds a domain with its metadata to the builder.
    #[must_use]
    #[inline]
    pub fn add_domain(mut self, domain: Arc<P::Domain>, metadata: Meta<P::Domain>) -> Self {
        self.domains.push((domain, Arc::new(metadata)));
        self
    }

    /// Adds a user-defined type with its metadata to the builder.
    #[must_use]
    #[inline]
    pub fn add_user_defined_type(
        mut self,
        type_: Arc<P::UserDefinedType>,
        metadata: Meta<P::UserDefinedType>,
    ) -> Self {
        self.user_defined_types.push((type_, Arc::new(metadata)));
        self
    }

    /// Adds a policy with its metadata to the builder.
    #[must_use]
    #[inline]
    pub fn add_policy(mut self, policy: Arc<P::Policy>, metadata: Meta<P::Policy>) -> Self {
        self.policies.push((policy, Arc::new(metadata)));
        self
    }

    /// Adds multiple policies with their metadata to the builder.
    #[must_use]
    #[inline]
    pub fn add_policies(
        mut self,
        policies: impl IntoIterator<Item = (Arc<P::Policy>, Meta<P::Policy>)>,
    ) -> Self {
        self.policies
            .extend(policies.into_iter().map(|(policy, metadata)| (policy, Arc::new(metadata))));
        self
    }

    /// Adds multiple functions with their metadata to the builder.
    #[must_use]
    #[inline]
    pub fn add_functions(
        mut self,
        functions: impl IntoIterator<Item = (Arc<P::Function>, Meta<P::Function>)>,
    ) -> Self {
        self.functions.extend(
            functions.into_iter().map(|(function, metadata)| (function, Arc::new(metadata))),
        );
        self
    }

    /// Returns a vector of function Arc references.
    #[must_use]
    pub fn function_arc_vec(&self) -> Vec<Arc<P::Function>> {
        self.functions.iter().map(|(func_arc, _)| func_arc.clone()).collect()
    }

    /// Returns a slice of table Arc references with their metadata and
    /// identities.
    #[must_use]
    pub fn tables(&self) -> &[Identified<P::Table, RelationIdentity>] {
        &self.tables
    }

    /// Returns a slice of role Arc references with their metadata.
    #[must_use]
    pub fn roles(&self) -> &[Stored<P::Role>] {
        &self.roles
    }

    /// Adds a check constraint with its metadata to the builder.
    #[must_use]
    pub fn add_check_constraint(
        mut self,
        constraint: Arc<P::CheckConstraint>,
        metadata: Meta<P::CheckConstraint>,
    ) -> Self {
        self.check_constraints.push((constraint, Arc::new(metadata)));
        self
    }

    /// Adds a role with its metadata to the builder.
    #[must_use]
    #[inline]
    pub fn add_role(mut self, role: Arc<P::Role>, metadata: Meta<P::Role>) -> Self {
        self.roles.push((role, Arc::new(metadata)));
        self
    }

    /// Adds multiple roles with their metadata to the builder.
    #[must_use]
    #[inline]
    pub fn add_roles(
        mut self,
        roles: impl IntoIterator<Item = (Arc<P::Role>, Meta<P::Role>)>,
    ) -> Self {
        self.roles.extend(roles.into_iter().map(|(role, metadata)| (role, Arc::new(metadata))));
        self
    }

    /// Adds a role membership with its metadata to the builder, after the
    /// memberships already granted.
    #[must_use]
    #[inline]
    pub fn add_role_membership(
        mut self,
        membership: Arc<P::RoleMembership>,
        metadata: Meta<P::RoleMembership>,
    ) -> Self {
        self.role_memberships.push((membership, Arc::new(metadata)));
        self
    }

    /// Adds multiple role memberships with their metadata to the builder, in
    /// the order given.
    #[must_use]
    #[inline]
    pub fn add_role_memberships(
        mut self,
        memberships: impl IntoIterator<Item = (Arc<P::RoleMembership>, Meta<P::RoleMembership>)>,
    ) -> Self {
        self.role_memberships.extend(
            memberships.into_iter().map(|(membership, metadata)| (membership, Arc::new(metadata))),
        );
        self
    }

    /// Adds an `ALTER ROLE ... SET` entry to the builder, after the entries
    /// already added.
    #[must_use]
    #[inline]
    pub fn add_role_setting(mut self, setting: RoleSetting) -> Self {
        self.role_settings.push(setting);
        self
    }

    /// Adds multiple `ALTER ROLE ... SET` entries to the builder, in the
    /// order given.
    #[must_use]
    #[inline]
    pub fn add_role_settings(mut self, settings: impl IntoIterator<Item = RoleSetting>) -> Self {
        self.role_settings.extend(settings);
        self
    }

    /// Adds a schema with its metadata to the builder.
    #[must_use]
    #[inline]
    pub fn add_schema(mut self, schema: Arc<P::Schema>, metadata: Meta<P::Schema>) -> Self {
        self.schemas.push((schema, Arc::new(metadata)));
        self
    }

    /// Adds multiple schemas with their metadata to the builder.
    #[must_use]
    #[inline]
    pub fn add_schemas(
        mut self,
        schemas: impl IntoIterator<Item = (Arc<P::Schema>, Meta<P::Schema>)>,
    ) -> Self {
        self.schemas
            .extend(schemas.into_iter().map(|(schema, metadata)| (schema, Arc::new(metadata))));
        self
    }

    /// Adds a table grant with its metadata to the builder.
    #[must_use]
    #[inline]
    pub fn add_table_grant(
        mut self,
        grant: Arc<P::TableGrant>,
        metadata: Meta<P::TableGrant>,
    ) -> Self {
        self.table_grants.push((grant, Arc::new(metadata)));
        self
    }

    /// Adds multiple table grants with their metadata to the builder.
    #[must_use]
    #[inline]
    pub fn add_table_grants(
        mut self,
        grants: impl IntoIterator<Item = (Arc<P::TableGrant>, Meta<P::TableGrant>)>,
    ) -> Self {
        self.table_grants
            .extend(grants.into_iter().map(|(grant, metadata)| (grant, Arc::new(metadata))));
        self
    }

    /// Adds a column grant with its metadata to the builder.
    #[must_use]
    #[inline]
    pub fn add_column_grant(
        mut self,
        grant: Arc<P::ColumnGrant>,
        metadata: Meta<P::ColumnGrant>,
    ) -> Self {
        self.column_grants.push((grant, Arc::new(metadata)));
        self
    }

    /// Adds multiple column grants with their metadata to the builder.
    #[must_use]
    #[inline]
    pub fn add_column_grants(
        mut self,
        grants: impl IntoIterator<Item = (Arc<P::ColumnGrant>, Meta<P::ColumnGrant>)>,
    ) -> Self {
        self.column_grants
            .extend(grants.into_iter().map(|(grant, metadata)| (grant, Arc::new(metadata))));
        self
    }

    /// Adds a plain view with its metadata to the builder, under an identity
    /// no object of this builder has held.
    #[must_use]
    #[inline]
    pub fn add_view(mut self, view: Arc<P::View>, metadata: Meta<P::View>) -> Self {
        let identity = self.draw_relation_identity();
        self.add_view_with_identity(view, metadata, identity)
    }

    /// Adds a plain view under the identity it already holds, for a statement
    /// that replaces the view.
    #[must_use]
    pub(crate) fn add_view_with_identity(
        mut self,
        view: Arc<P::View>,
        metadata: Meta<P::View>,
        identity: RelationIdentity,
    ) -> Self {
        self.views.push((view, Arc::new(metadata), identity));
        self
    }

    /// Adds multiple plain views with their metadata to the builder.
    #[must_use]
    #[inline]
    pub fn add_views(self, views: impl IntoIterator<Item = (Arc<P::View>, Meta<P::View>)>) -> Self {
        views.into_iter().fold(self, |builder, (view, metadata)| builder.add_view(view, metadata))
    }

    /// Adds a materialized view with its metadata to the builder, under an
    /// identity no object of this builder has held.
    #[must_use]
    #[inline]
    pub fn add_materialized_view(
        mut self,
        view: Arc<P::MaterializedView>,
        metadata: Meta<P::MaterializedView>,
    ) -> Self {
        let identity = self.draw_relation_identity();
        self.materialized_views.push((view, Arc::new(metadata), identity));
        self
    }

    /// Adds multiple materialized views with their metadata to the builder.
    #[must_use]
    #[inline]
    pub fn add_materialized_views(
        self,
        views: impl IntoIterator<Item = (Arc<P::MaterializedView>, Meta<P::MaterializedView>)>,
    ) -> Self {
        views
            .into_iter()
            .fold(self, |builder, (view, metadata)| builder.add_materialized_view(view, metadata))
    }

    /// Adds a sequence with its metadata to the builder.
    #[must_use]
    #[inline]
    pub fn add_sequence(mut self, sequence: Arc<P::Sequence>, metadata: Meta<P::Sequence>) -> Self {
        self.sequences.push((sequence, Arc::new(metadata)));
        self
    }

    /// Reopens a built database for further ingestion, handing its
    /// continuation state back beside the builder.
    ///
    /// The relation and identity indexes are dropped and rebuilt when the
    /// builder finishes again, while the identity counter carries on.
    pub(crate) fn from_database(database: GenericDB<P>) -> (Self, P::Ingestion) {
        let GenericDB {
            dialect,
            catalog_name,
            role_settings,
            mut tables,
            foreign_tables,
            views,
            materialized_views,
            sequences,
            relation_index: _,
            folded_relation_index: _,
            columns,
            relation_identities: _,
            column_identities: _,
            identities,
            indices,
            materialized_view_indices,
            unique_indices,
            exclusion_indices,
            foreign_keys,
            installed_foreign_keys,
            functions,
            builtins,
            function_index: _,
            folded_function_index: _,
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
            schemas,
            search_path,
            identifier_case,
            ingestion,
            stored_operations: _,
            cast_index: _,
        } = database;
        // Ingestion keeps both kinds of table in one store, since most
        // statements treat them alike.
        tables.extend(foreign_tables);
        let builder = Self {
            dialect,
            catalog_name,
            role_settings,
            tables,
            views,
            materialized_views,
            sequences,
            dropped_sequences: Vec::new(),
            columns,
            indices,
            materialized_view_indices,
            unique_indices,
            exclusion_indices,
            foreign_keys,
            installed_foreign_keys,
            functions,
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
            schemas,
            table_grants,
            column_grants,
            search_path,
            identifier_case,
            identities,
        };
        (builder, ingestion)
    }

    /// Sorts every store into the order lookups on the built database rely
    /// on.
    fn sort_stores(&mut self) {
        self.tables.sort_unstable_by_key(|(table, _, _)| {
            (
                table.table_schema().map(alloc::string::ToString::to_string),
                table.table_name().to_string(),
            )
        });

        self.columns.sort_unstable_by(|(a, _, _), (b, _, _)| a.as_ref().cmp(b.as_ref()));
        self.indices.sort_unstable_by(|(a, _), (b, _)| a.cmp(b));
        self.materialized_view_indices.sort_unstable_by(|(a, _), (b, _)| a.cmp(b));
        self.unique_indices.sort_unstable_by(|(a, _), (b, _)| a.cmp(b));
        self.exclusion_indices.sort_unstable_by(|(a, _), (b, _)| a.cmp(b));
        self.foreign_keys.sort_unstable_by(|(a, _), (b, _)| a.cmp(b));
        // Same-named declarations differ only in their arguments, so the node
        // itself breaks the tie and a lookup answers the same one every time.
        self.functions.sort_unstable_by(|(a, _), (b, _)| {
            a.name().cmp(b.name()).then_with(|| a.as_ref().cmp(b.as_ref()))
        });
        // A trigger name is unique per relation, so the relation breaks the
        // tie.
        self.triggers.sort_unstable_by(|(a, _), (b, _)| {
            a.name()
                .cmp(b.name())
                .then_with(|| a.target_relation_name().cmp(&b.target_relation_name()))
        });
        // A rule name is unique per relation, so the relation breaks the tie.
        self.rules.sort_unstable_by(|(a, _), (b, _)| {
            a.name()
                .cmp(b.name())
                .then_with(|| a.target_relation_name().cmp(&b.target_relation_name()))
        });
        // An extension name is unique in the database.
        self.extensions.sort_unstable_by(|(a, _), (b, _)| a.stored_name().cmp(&b.stored_name()));
        // A domain name is unique in its schema.
        self.domains.sort_unstable_by(|(a, _), (b, _)| {
            (a.stored_schema(), a.stored_name()).cmp(&(b.stored_schema(), b.stored_name()))
        });
        // A user-defined type name is unique in its schema.
        self.user_defined_types.sort_unstable_by(|(a, _), (b, _)| {
            (a.stored_schema(), a.stored_name()).cmp(&(b.stored_schema(), b.stored_name()))
        });
        // A policy name is unique per table, so the table breaks the tie.
        self.policies.sort_unstable_by(|(a, _), (b, _)| {
            a.name().cmp(b.name()).then_with(|| a.target_table_name().cmp(&b.target_table_name()))
        });
        self.check_constraints.sort_unstable_by(|(a, _), (b, _)| a.as_ref().cmp(b.as_ref()));
        self.roles
            .sort_unstable_by(|(left, _), (right, _)| left.stored_name().cmp(&right.stored_name()));
        self.schemas.sort_unstable_by(|(a, _), (b, _)| a.name().cmp(b.name()));
        let namespaces = self.namespaces();
        let case = IdentifierCase::AsWritten;
        self.views.sort_unstable_by(|(a, _, _), (b, _, _)| {
            stored_view_key(namespaces, a.as_ref(), case).cmp(&stored_view_key(
                namespaces,
                b.as_ref(),
                case,
            ))
        });
        self.materialized_views.sort_unstable_by(|(a, _, _), (b, _, _)| {
            stored_view_key(namespaces, a.as_ref(), case).cmp(&stored_view_key(
                namespaces,
                b.as_ref(),
                case,
            ))
        });
        self.sequences.sort_unstable_by(|(a, _), (b, _)| {
            stored_sequence_key(namespaces, a.as_ref(), case).cmp(&stored_sequence_key(
                namespaces,
                b.as_ref(),
                case,
            ))
        });
        // Grants are not sorted as their order may be significant
    }

    /// Sorts, indexes, and seals the built objects into a database carrying
    /// the given profile state.
    ///
    /// The state is where [`SchemaProfile::operators`] reads the operator
    /// catalog from, so a profile that loads its catalog outside the parser
    /// hands the loaded catalog here and keeps its dialect stateless.
    /// Converting the builder with [`From`] seals it under
    /// [`SchemaProfile::default_ingestion`] instead.
    #[must_use]
    pub fn into_database(mut self, ingestion: P::Ingestion) -> GenericDB<P> {
        self.sort_stores();
        let namespaces = self.namespaces();
        let catalog_name = self.catalog_name;
        let (foreign_tables, tables): (Vec<_>, Vec<_>) =
            self.tables.into_iter().partition(|(_, metadata, _)| P::is_foreign_table(metadata));

        // Tables, foreign tables, views, materialized views and sequences share
        // one pool of names, so one index answers all five. Slots of a kind
        // stay ascending because each kind is walked in storage order.
        let mut relations = KeyIndex::default();
        let mut relation_identities = Vec::with_capacity(
            tables.len() + foreign_tables.len() + self.views.len() + self.materialized_views.len(),
        );
        for (position, (table, _, identity)) in tables.iter().enumerate() {
            relations.file(RelationSlot::Table(position), |case| {
                stored_table_key(namespaces, table.as_ref(), case)
            });
            relation_identities.push((*identity, RelationSlot::Table(position)));
        }
        for (position, (table, _, identity)) in foreign_tables.iter().enumerate() {
            relations.file(RelationSlot::ForeignTable(position), |case| {
                stored_table_key(namespaces, table.as_ref(), case)
            });
            relation_identities.push((*identity, RelationSlot::ForeignTable(position)));
        }
        for (position, (view, _, identity)) in self.views.iter().enumerate() {
            relations.file(RelationSlot::View(position), |case| {
                stored_view_key(namespaces, view.as_ref(), case)
            });
            relation_identities.push((*identity, RelationSlot::View(position)));
        }
        for (position, (view, _, identity)) in self.materialized_views.iter().enumerate() {
            relations.file(RelationSlot::MaterializedView(position), |case| {
                stored_view_key(namespaces, view.as_ref(), case)
            });
            relation_identities.push((*identity, RelationSlot::MaterializedView(position)));
        }
        for (position, (sequence, _)) in self.sequences.iter().enumerate() {
            relations.file(RelationSlot::Sequence(position), |case| {
                stored_sequence_key(namespaces, sequence.as_ref(), case)
            });
        }
        let (relation_index, folded_relation_index) = relations.finish();
        relation_identities.sort_unstable_by_key(|(identity, _)| *identity);
        let mut column_identities: Vec<_> = self
            .columns
            .iter()
            .enumerate()
            .map(|(position, (_, _, identity))| (*identity, position))
            .collect();
        column_identities.sort_unstable_by_key(|(identity, _)| *identity);

        // Functions keep their own pool of names, and a name carrying several
        // argument lists holds several slots, ascending in storage order.
        let mut functions = KeyIndex::default();
        for (position, (function, _)) in self.functions.iter().enumerate() {
            functions
                .file(position, |case| stored_function_key(namespaces, function.as_ref(), case));
        }
        let (function_index, folded_function_index) = functions.finish();

        GenericDB {
            stored_operations: super::stored_operations::StoredOperations::new(
                self.check_constraints.len(),
                self.columns.len(),
                self.domains.len(),
            ),
            cast_index: once_cell::race::OnceBox::new(),
            dialect: self.dialect,
            catalog_name,
            role_settings: self.role_settings,
            tables,
            foreign_tables,
            views: self.views,
            materialized_views: self.materialized_views,
            sequences: self.sequences,
            relation_index,
            folded_relation_index,
            columns: self.columns,
            relation_identities,
            column_identities,
            identities: self.identities,
            indices: self.indices,
            materialized_view_indices: self.materialized_view_indices,
            unique_indices: self.unique_indices,
            exclusion_indices: self.exclusion_indices,
            foreign_keys: self.foreign_keys,
            installed_foreign_keys: self.installed_foreign_keys,
            functions: self.functions,
            builtins: self.builtins,
            function_index,
            folded_function_index,
            triggers: self.triggers,
            rules: self.rules,
            extensions: self.extensions,
            domains: self.domains,
            user_defined_types: self.user_defined_types,
            policies: self.policies,
            check_constraints: self.check_constraints,
            roles: self.roles,
            role_memberships: self.role_memberships,
            schemas: self.schemas,
            table_grants: self.table_grants,
            column_grants: self.column_grants,
            search_path: self.search_path,
            identifier_case: self.identifier_case,
            ingestion,
        }
    }
}

/// Slots by their key under PostgreSQL's rule, with the keys a folded lookup
/// reaches them by.
struct KeyIndex<S> {
    /// Slots by key under PostgreSQL's rule.
    slots: BTreeMap<RelationKey, Vec<S>>,
    /// Folded key of each object to its key in `slots`, when the two differ.
    aliases: BTreeMap<RelationKey, Vec<RelationKey>>,
}

impl<S> Default for KeyIndex<S> {
    fn default() -> Self {
        Self { slots: BTreeMap::new(), aliases: BTreeMap::new() }
    }
}

impl<S> KeyIndex<S> {
    /// Files `slot` under the object's key under PostgreSQL's rule.
    ///
    /// The folded alias is read from the object rather than from that key,
    /// because PostgreSQL's rule cuts a name to 63 bytes and folding does not.
    fn file(&mut self, slot: S, key_under: impl Fn(IdentifierCase) -> RelationKey) {
        let key = key_under(IdentifierCase::AsWritten);
        let folded = key_under(IdentifierCase::Folded);
        if folded != key {
            self.aliases.entry(folded).or_default().push(key.clone());
        }
        self.slots.entry(key).or_default().push(slot);
    }

    /// The slots and the aliases, each alias list ordered and without the
    /// repeats several objects of one key leave.
    fn finish(
        mut self,
    ) -> (BTreeMap<RelationKey, Vec<S>>, BTreeMap<RelationKey, Vec<RelationKey>>) {
        for keys in self.aliases.values_mut() {
            keys.sort_unstable();
            keys.dedup();
        }
        (self.slots, self.aliases)
    }
}

impl<P: SchemaProfile> From<GenericDBBuilder<P>> for GenericDB<P> {
    /// Seals the builder under its dialect's default ingestion state, the
    /// state a database built without [`ParseOptions`] resumes from.
    ///
    /// [`ParseOptions`]: crate::structs::ParseOptions
    fn from(builder: GenericDBBuilder<P>) -> Self {
        let ingestion = P::default_ingestion(&builder.dialect);
        builder.into_database(ingestion)
    }
}

#[cfg(test)]
mod tests {
    use alloc::{sync::Arc, vec, vec::Vec};

    use sqlparser::{ast::Ident, dialect::PostgreSqlDialect};

    use crate::{
        impls::SqlparserDialect,
        structs::{
            Deployment, ParserDB, ParserDBBuilder, RoleSetting, SqlparserProfile, TimeZoneSource,
            role_membership::{MembershipGrant, RoleMembership},
        },
        traits::{DatabaseLike, RoleLike},
    };

    /// A membership of `member` in `role` under one grant without a
    /// grantor, inheriting and settable.
    fn membership(role: &str, member: &str) -> Arc<RoleMembership> {
        Arc::new(RoleMembership {
            role: Ident::new(role),
            member: Ident::new(member),
            grants: vec![MembershipGrant { grantor: None, admin: false, inherit: true, set: true }],
        })
    }

    /// The memberships a builder is handed reach the roles of the database
    /// it builds, in the order they were added.
    #[test]
    fn added_role_memberships_reach_the_member_role() {
        let database = ParserDB::parse::<PostgreSqlDialect>(
            "CREATE ROLE reader; CREATE ROLE auditor; CREATE ROLE app_user;",
        )
        .expect("the roles parse");
        let (builder, ingestion) = ParserDBBuilder::from_database(database);
        let database = builder
            .add_role_membership(membership("reader", "app_user"), ())
            .add_role_memberships([(membership("auditor", "app_user"), ())])
            .into_database(ingestion);

        let app_user = database.role("app_user").expect("the member role is held");
        let parents: Vec<_> = app_user.member_of(&database).map(RoleLike::name).collect();
        assert_eq!(parents, ["reader", "auditor"]);
    }

    /// The entries a builder is handed answer `role_settings` in the order
    /// they were added, and a `TimeZone` entry sets the zone a request runs
    /// in as `ALTER ROLE ... SET` does.
    #[test]
    fn added_role_settings_set_the_request_time_zone() {
        let database = ParserDB::parse::<PostgreSqlDialect>("CREATE ROLE l; CREATE ROLE a;")
            .expect("the roles parse");
        let (builder, ingestion) = ParserDBBuilder::from_database(database);
        let setting = |role: Option<&str>, database: Option<&str>, name, value| {
            RoleSetting::new(role.map(Into::into), database.map(Into::into), name, value)
                .expect("PostgreSQL accepts every value")
        };
        let database = builder
            .add_role_setting(setting(Some("l"), Some("d"), "TimeZone", "Asia/Tokyo"))
            .add_role_settings([
                setting(None, None, "TimeZone", "Europe/Rome"),
                setting(Some("l"), None, "work_mem", "64MB"),
            ])
            .into_database(ingestion);

        let entries: Vec<_> = database
            .role_settings()
            .map(|setting| (setting.role(), setting.database(), setting.name(), setting.value()))
            .collect();
        assert_eq!(
            entries,
            [
                (Some("l"), Some("d"), "TimeZone", "Asia/Tokyo"),
                (None, None, "TimeZone", "Europe/Rome"),
                (Some("l"), None, "work_mem", "64MB"),
            ]
        );

        let zone = |connected: &str| {
            let deployment = Deployment::new("l", ["a"], [])
                .expect("a valid description")
                .connected_to(connected);
            let resolved = deployment.resolve(&database).expect("the login role is declared");
            resolved.login_time_zone().map(|zone| (zone.name().to_owned(), zone.source()))
        };
        assert_eq!(zone("d"), Ok(("Asia/Tokyo".to_owned(), TimeZoneSource::LoginRoleInDatabase)));
        assert_eq!(zone("other"), Ok(("Europe/Rome".to_owned(), TimeZoneSource::AllRoles)));
    }

    #[test]
    fn empty_bulk_additions_preserve_every_collection() {
        let builder = ParserDBBuilder::new("catalog".to_string(), SqlparserDialect::Generic)
            .add_tables(core::iter::empty())
            .expect("empty tables are accepted")
            .add_columns(core::iter::empty())
            .add_indices(core::iter::empty())
            .add_unique_indices(core::iter::empty())
            .add_foreign_keys(core::iter::empty())
            .add_policies(core::iter::empty())
            .add_functions(core::iter::empty())
            .add_roles(core::iter::empty())
            .add_role_memberships(core::iter::empty())
            .add_role_settings(core::iter::empty())
            .add_schemas(core::iter::empty())
            .add_table_grants(core::iter::empty())
            .add_column_grants(core::iter::empty());

        let _: super::GenericDB<SqlparserProfile> = builder.into();
    }
}
