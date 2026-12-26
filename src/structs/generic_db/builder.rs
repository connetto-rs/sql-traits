//! Builder for constructing a `GenericDB` instance.

use alloc::{
    string::{String, ToString},
    sync::Arc,
    vec::Vec,
};
use core::{cmp::Ordering, ops::Range};

use crate::{
    errors::LookupError,
    structs::{
        ColumnIdentity, GenericDB, IdentifierCase, IdentityCounter, KeyIdentity, Meta,
        RelationIdentity, RoleSetting, SchemaProfile, TargetName,
        generic_db::{
            Identified, InstalledForeignKey, Stored,
            builtin_functions::{BuiltinTable, Builtins},
            kept::CarriedAnswers,
            owned_run,
            profile::OwnedObject,
            store::{Order, Store},
        },
    },
    traits::{
        DialectLike, DomainLike, ExtensionLike, FunctionLike, PolicyLike, RoleLike, RuleLike,
        SchemaLike, SequenceLike, TableLike, TriggerLike, UserDefinedTypeLike, ViewLike,
    },
    utils::object_name::{
        Namespaces, RelationKey, stored_sequence_key, stored_table_key, stored_view_key,
        table_matches_key, view_matches_key,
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
    views: &Store<Identified<V, RelationIdentity>>,
    keys: &[RelationKey],
    case: IdentifierCase,
) -> Store<Identified<V, RelationIdentity>> {
    let positions = positions_named_by(views, keys);
    let named: Vec<_> = positions
        .into_iter()
        .map(|position| &views[position])
        .filter(|(view, _, _)| {
            keys.iter().any(|key| view_matches_key(namespaces, view.as_ref(), key, case))
        })
        .cloned()
        .collect();
    views.emptied().filled(named)
}

/// The ascending positions of the entries of `store` filed under the name of
/// one of `keys`.
fn positions_named_by<E: Clone>(store: &Store<E>, keys: &[RelationKey]) -> Vec<usize> {
    let mut positions: Vec<usize> =
        keys.iter().flat_map(|key| store.positions_named(&key.name)).collect();
    positions.sort_unstable();
    positions.dedup();
    positions
}

/// Orders tables before foreign tables, each kind by schema and name.
fn table_order<P: SchemaProfile>(
    left: &Identified<P::Table, RelationIdentity>,
    right: &Identified<P::Table, RelationIdentity>,
) -> Ordering {
    P::is_foreign_table(&left.1).cmp(&P::is_foreign_table(&right.1)).then_with(|| {
        (left.0.table_schema(), left.0.table_name())
            .cmp(&(right.0.table_schema(), right.0.table_name()))
    })
}

/// Orders views of either kind by the key PostgreSQL's rule stores them
/// under.
fn view_order<V: ViewLike>(namespaces: Namespaces, left: &V, right: &V) -> Ordering {
    stored_view_key(namespaces, left, IdentifierCase::AsWritten).cmp(&stored_view_key(
        namespaces,
        right,
        IdentifierCase::AsWritten,
    ))
}

/// Orders sequences by the key PostgreSQL's rule stores them under.
fn sequence_order<S: SequenceLike>(namespaces: Namespaces, left: &S, right: &S) -> Ordering {
    stored_sequence_key(namespaces, left, IdentifierCase::AsWritten).cmp(&stored_sequence_key(
        namespaces,
        right,
        IdentifierCase::AsWritten,
    ))
}

/// Orders objects by the relation they belong to, the store keeping those of
/// one relation in the order they were stored.
fn owner_order<P: SchemaProfile>(left: OwnedObject<'_, P>, right: OwnedObject<'_, P>) -> Ordering {
    P::owner(left).cmp(&P::owner(right))
}

/// Orders two nodes, one shared node being equal to itself without a walk of
/// its tree.
fn shared_node_order<K: Ord>(left: &K, right: &K) -> Ordering {
    if core::ptr::eq(left, right) { Ordering::Equal } else { left.cmp(right) }
}

/// Orders functions by name, the node breaking the tie between same-named
/// declarations, which differ only in their arguments, so a lookup answers
/// the same one every time.
fn function_order<F: FunctionLike>(left: &F, right: &F) -> Ordering {
    left.name().cmp(right.name()).then_with(|| shared_node_order(left, right))
}

/// Orders triggers by name, the relation breaking the tie, since a trigger
/// name is unique per relation.
fn trigger_order<T: TriggerLike>(left: &T, right: &T) -> Ordering {
    left.name()
        .cmp(right.name())
        .then_with(|| left.target_relation_name().cmp(&right.target_relation_name()))
}

/// Orders rules by name, the relation breaking the tie, since a rule name is
/// unique per relation.
fn rule_order<R: RuleLike>(left: &R, right: &R) -> Ordering {
    left.name()
        .cmp(right.name())
        .then_with(|| left.target_relation_name().cmp(&right.target_relation_name()))
}

/// Orders policies by name, the table breaking the tie, since a policy name
/// is unique per table.
fn policy_order<T: PolicyLike>(left: &T, right: &T) -> Ordering {
    left.name()
        .cmp(right.name())
        .then_with(|| left.target_table_name().cmp(&right.target_table_name()))
}

/// Orders extensions by their name, unique in the database.
fn extension_order<X: ExtensionLike>(left: &Stored<X>, right: &Stored<X>) -> Ordering {
    left.0.stored_name().cmp(&right.0.stored_name())
}

/// Orders domains by schema and name, unique together.
fn domain_order<D: DomainLike>(left: &D, right: &D) -> Ordering {
    (left.stored_schema(), left.stored_name()).cmp(&(right.stored_schema(), right.stored_name()))
}

/// Orders user-defined types by schema and name, unique together.
fn user_defined_type_order<U: UserDefinedTypeLike>(left: &U, right: &U) -> Ordering {
    (left.stored_schema(), left.stored_name()).cmp(&(right.stored_schema(), right.stored_name()))
}

/// Orders roles by their name.
fn role_order<R: RoleLike>(left: &R, right: &R) -> Ordering {
    left.stored_name().cmp(&right.stored_name())
}

/// Orders schemas by their name.
fn schema_order<S: SchemaLike>(left: &Stored<S>, right: &Stored<S>) -> Ordering {
    left.0.name().cmp(right.0.name())
}

/// Removes the entry of `store` holding `sought` itself, found among the
/// entries `order` calls equal to it, and answers whether there was one.
fn remove_ordered<T, E: Clone>(
    store: &mut Store<E>,
    sought: &T,
    node: fn(&E) -> &T,
    order: impl Fn(&E) -> Ordering,
) -> bool {
    let first = store.partition_point(|entry| order(entry).is_lt());
    let offset = store
        .iter_from(first)
        .take_while(|entry| order(entry).is_eq())
        .position(|entry| core::ptr::eq(node(entry), sought));
    offset.map(|offset| store.remove(first + offset)).is_some()
}

/// Removes the entry of `store` holding `sought` itself, found among the
/// entries of the relation it belongs to, and answers whether there was one.
fn remove_owned<P: SchemaProfile, T, E: Clone>(
    store: &mut Store<E>,
    sought: &T,
    node: fn(&E) -> &T,
    owned: fn(&T) -> OwnedObject<'_, P>,
) -> bool {
    let position = owned_run(store, P::owner(owned(sought)), node, owned)
        .find(|(_, entry)| core::ptr::eq(node(entry), sought))
        .map(|(position, _)| position);
    position.map(|position| store.remove(position)).is_some()
}

/// The name `table` is stored under.
fn table_target_name<T: TableLike>(table: &T) -> TargetName<'_> {
    let name = TargetName::new(table.table_name(), table.table_name_is_quoted());
    match table.table_schema() {
        Some(schema) => name.with_schema(schema, table.table_schema_is_quoted()),
        None => name,
    }
}

/// The empty stores of a database, each in the order lookups on the built
/// database rely on, filed under the names a statement finds its objects by.
pub(super) mod layout {
    use alloc::sync::Arc;

    use super::{
        ColumnIdentity, Identified, InstalledForeignKey, Namespaces, Order, OwnedObject,
        RelationIdentity, SchemaProfile, Store, Stored, domain_order, extension_order,
        function_order, owner_order, policy_order, role_order, rule_order, schema_order,
        sequence_order, table_order, trigger_order, user_defined_type_order, view_order,
    };
    use crate::traits::{
        DomainLike, ExtensionLike, FunctionLike, PolicyLike, RoleLike, RuleLike, SchemaLike,
        SequenceLike, TableLike, TriggerLike, UserDefinedTypeLike, ViewLike,
    };

    /// The order `$order` gives the nodes of stored entries of kind `$node`.
    macro_rules! by_node {
        ($node:ty, $order:path) => {
            Order::By(|(left, _): &Stored<$node>, (right, _): &Stored<$node>| {
                $order(left.as_ref(), right.as_ref())
            })
        };
    }

    pub(in crate::structs::generic_db) fn extensions<X: ExtensionLike>() -> Store<Stored<X>> {
        Store::new(Order::By(extension_order::<X>))
    }

    pub(in crate::structs::generic_db) fn domains<D: DomainLike>() -> Store<Stored<D>> {
        Store::new(by_node!(D, domain_order)).with_journal()
    }

    pub(in crate::structs::generic_db) fn user_defined_types<U: UserDefinedTypeLike>()
    -> Store<Stored<U>> {
        Store::new(by_node!(U, user_defined_type_order))
    }

    pub(in crate::structs::generic_db) fn roles<R: RoleLike>() -> Store<Stored<R>> {
        Store::new(by_node!(R, role_order))
    }

    pub(in crate::structs::generic_db) fn role_memberships<M>() -> Store<Stored<M>>
    where
        M: crate::traits::Metadata,
    {
        Store::new(Order::Appended)
    }

    pub(in crate::structs::generic_db) fn schemas<S: SchemaLike>() -> Store<Stored<S>> {
        Store::new(Order::By(schema_order::<S>))
    }

    pub(in crate::structs::generic_db) fn tables<P: SchemaProfile>()
    -> Store<Identified<P::Table, RelationIdentity>> {
        Store::new(Order::By(table_order::<P>))
            .with_names(|(table, _, _), sink| sink(table.table_name()))
            .with_identities(|(_, _, identity)| identity.number())
            .with_held_names(|(table, metadata, _), sink| P::held_names(table, metadata, sink))
            .with_journal()
    }

    pub(in crate::structs::generic_db) fn views<V: ViewLike>(
        namespaces: Namespaces,
    ) -> Store<Identified<V, RelationIdentity>> {
        Store::new(Order::InNamespaces(
            namespaces,
            |namespaces,
             (left, _, _): &Identified<V, RelationIdentity>,
             (right, _, _): &Identified<V, RelationIdentity>| {
                view_order(namespaces, left.as_ref(), right.as_ref())
            },
        ))
        .with_names(|(view, _, _), sink| sink(view.view_name()))
        .with_identities(|(_, _, identity)| identity.number())
        .with_journal()
    }

    pub(in crate::structs::generic_db) fn sequences<S: SequenceLike>(
        namespaces: Namespaces,
    ) -> Store<Stored<S>> {
        Store::new(Order::InNamespaces(
            namespaces,
            |namespaces, (left, _): &Stored<S>, (right, _): &Stored<S>| {
                sequence_order(namespaces, left.as_ref(), right.as_ref())
            },
        ))
        .with_names(|(sequence, _), sink| sink(sequence.sequence_name()))
    }

    pub(in crate::structs::generic_db) fn columns<P: SchemaProfile>()
    -> Store<Identified<P::Column, ColumnIdentity>> {
        Store::new(Order::By(
            |(left, _, _): &Identified<P::Column, ColumnIdentity>,
             (right, _, _): &Identified<P::Column, ColumnIdentity>| {
                owner_order::<P>(
                    OwnedObject::Column(left.as_ref()),
                    OwnedObject::Column(right.as_ref()),
                )
            },
        ))
        .with_names(|(column, _, _), sink| {
            P::owner_names(OwnedObject::Column(column.as_ref()), sink);
        })
        .with_identities(|(_, _, identity)| identity.number())
        .with_journal()
    }

    pub(in crate::structs::generic_db) fn indices<P: SchemaProfile>() -> Store<Stored<P::Index>> {
        Store::new(Order::By(|(left, _): &Stored<P::Index>, (right, _): &Stored<P::Index>| {
            owner_order::<P>(OwnedObject::Index(left.as_ref()), OwnedObject::Index(right.as_ref()))
        }))
        .with_names(|(index, _), sink| P::owner_names(OwnedObject::Index(index.as_ref()), sink))
        .with_journal()
    }

    pub(in crate::structs::generic_db) fn materialized_view_indices<P: SchemaProfile>()
    -> Store<Stored<P::MaterializedViewIndex>> {
        Store::new(Order::By(
            |(left, _): &Stored<P::MaterializedViewIndex>,
             (right, _): &Stored<P::MaterializedViewIndex>| {
                owner_order::<P>(
                    OwnedObject::MaterializedViewIndex(left.as_ref()),
                    OwnedObject::MaterializedViewIndex(right.as_ref()),
                )
            },
        ))
        .with_names(|(index, _), sink| {
            P::owner_names(OwnedObject::MaterializedViewIndex(index.as_ref()), sink);
        })
        .with_journal()
    }

    pub(in crate::structs::generic_db) fn unique_indices<P: SchemaProfile>()
    -> Store<Stored<P::UniqueIndex>> {
        Store::new(Order::By(
            |(left, _): &Stored<P::UniqueIndex>, (right, _): &Stored<P::UniqueIndex>| {
                owner_order::<P>(
                    OwnedObject::UniqueIndex(left.as_ref()),
                    OwnedObject::UniqueIndex(right.as_ref()),
                )
            },
        ))
        .with_names(|(index, _), sink| {
            P::owner_names(OwnedObject::UniqueIndex(index.as_ref()), sink);
        })
        .with_journal()
    }

    pub(in crate::structs::generic_db) fn exclusion_indices<P: SchemaProfile>()
    -> Store<Stored<P::ExclusionIndex>> {
        Store::new(Order::By(
            |(left, _): &Stored<P::ExclusionIndex>, (right, _): &Stored<P::ExclusionIndex>| {
                owner_order::<P>(
                    OwnedObject::ExclusionIndex(left.as_ref()),
                    OwnedObject::ExclusionIndex(right.as_ref()),
                )
            },
        ))
        .with_names(|(index, _), sink| {
            P::owner_names(OwnedObject::ExclusionIndex(index.as_ref()), sink);
        })
        .with_journal()
    }

    pub(in crate::structs::generic_db) fn foreign_keys<P: SchemaProfile>()
    -> Store<Stored<P::ForeignKey>> {
        Store::new(Order::By(
            |(left, _): &Stored<P::ForeignKey>, (right, _): &Stored<P::ForeignKey>| {
                owner_order::<P>(
                    OwnedObject::ForeignKey(left.as_ref()),
                    OwnedObject::ForeignKey(right.as_ref()),
                )
            },
        ))
        .with_names(|(key, _), sink| P::owner_names(OwnedObject::ForeignKey(key.as_ref()), sink))
    }

    pub(in crate::structs::generic_db) fn installed_foreign_keys() -> Store<Arc<InstalledForeignKey>>
    {
        Store::new(Order::Appended).with_names(|key, sink| {
            sink(key.owner_name());
            sink(key.target_name());
        })
    }

    pub(in crate::structs::generic_db) fn check_constraints<P: SchemaProfile>()
    -> Store<Stored<P::CheckConstraint>> {
        Store::new(Order::By(
            |(left, _): &Stored<P::CheckConstraint>, (right, _): &Stored<P::CheckConstraint>| {
                owner_order::<P>(
                    OwnedObject::CheckConstraint(left.as_ref()),
                    OwnedObject::CheckConstraint(right.as_ref()),
                )
            },
        ))
        .with_names(|(constraint, _), sink| {
            P::owner_names(OwnedObject::CheckConstraint(constraint.as_ref()), sink);
        })
        .with_journal()
    }

    pub(in crate::structs::generic_db) fn functions<F: FunctionLike>() -> Store<Stored<F>> {
        Store::new(by_node!(F, function_order))
            .with_names(|(function, _), sink| sink(function.name()))
            .with_journal()
    }

    pub(in crate::structs::generic_db) fn triggers<T: TriggerLike>() -> Store<Stored<T>> {
        Store::new(by_node!(T, trigger_order))
            .with_names(|(trigger, _), sink| sink(trigger.target_relation_name().name()))
            .with_journal()
    }

    pub(in crate::structs::generic_db) fn rules<R: RuleLike>() -> Store<Stored<R>> {
        Store::new(by_node!(R, rule_order))
            .with_names(|(rule, _), sink| sink(rule.target_relation_name().name()))
            .with_journal()
    }

    pub(in crate::structs::generic_db) fn policies<T: PolicyLike>() -> Store<Stored<T>> {
        Store::new(by_node!(T, policy_order))
            .with_names(|(policy, _), sink| sink(policy.target_table_name().name()))
            .with_journal()
    }

    pub(in crate::structs::generic_db) fn table_grants<P: SchemaProfile>()
    -> Store<Stored<P::TableGrant>> {
        Store::new(Order::Appended).with_names(|(grant, _), sink| {
            P::owner_names(OwnedObject::TableGrant(grant.as_ref()), sink);
        })
    }

    pub(in crate::structs::generic_db) fn column_grants<P: SchemaProfile>()
    -> Store<Stored<P::ColumnGrant>> {
        Store::new(Order::Appended).with_names(|(grant, _), sink| {
            P::owner_names(OwnedObject::ColumnGrant(grant.as_ref()), sink);
        })
    }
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
    /// The tables and foreign tables in the database.
    tables: Store<Identified<P::Table, RelationIdentity>>,
    /// List of plain views in the database.
    views: Store<Identified<P::View, RelationIdentity>>,
    /// List of materialized views in the database.
    materialized_views: Store<Identified<P::MaterializedView, RelationIdentity>>,
    /// List of sequences in the database.
    sequences: Store<Stored<P::Sequence>>,
    /// Sequences the statement being applied has dropped, kept until the
    /// column defaults still drawing from them are settled.
    dropped_sequences: Vec<Arc<P::Sequence>>,
    /// The tables created since the last pass naming their constraints.
    tables_awaiting_names: Vec<RelationIdentity>,
    /// List of columns in the database.
    columns: Store<Identified<P::Column, ColumnIdentity>>,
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
    /// The functions the engine provides without a declaration, less those
    /// [`Self::functions`] took over or the input dropped.
    builtins: Builtins<P::Function>,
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
    /// List of schemas in the database.
    schemas: Store<Stored<P::Schema>>,
    /// List of table grants in the database, in the order granted.
    table_grants: Store<Stored<P::TableGrant>>,
    /// List of column grants in the database, in the order granted.
    column_grants: Store<Stored<P::ColumnGrant>>,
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
    /// The answers of the database [`GenericDB::reopen`] opened this builder
    /// from, until a change its public methods make may alter them all.
    carried: Option<CarriedAnswers>,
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
            tables_awaiting_names: self.tables_awaiting_names.clone(),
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
            carried: self.carried.clone(),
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
        self.relations_builder(keys, column_table)
            .into_database(P::default_ingestion(&self.dialect))
    }

    /// [`Self::relations_database`] with every type and function beside the
    /// relations, which the calls over their rows are typed against.
    pub(crate) fn typed_relations_database(
        &self,
        keys: &[RelationKey],
        column_table: impl Fn(&P::Column) -> &P::Table,
    ) -> GenericDB<P> {
        Self {
            functions: self.functions.clone(),
            builtins: self.builtins.clone(),
            domains: self.domains.clone(),
            user_defined_types: self.user_defined_types.clone(),
            ..self.relations_builder(keys, column_table)
        }
        .into_database(P::default_ingestion(&self.dialect))
    }

    /// This builder with only the relations `keys` names and their columns,
    /// as [`Self::relations_database`] holds them.
    fn relations_builder(
        &self,
        keys: &[RelationKey],
        column_table: impl Fn(&P::Column) -> &P::Table,
    ) -> Self {
        let case = self.identifier_case();
        let namespaces = self.namespaces();
        let tables: Vec<_> = positions_named_by(&self.tables, keys)
            .into_iter()
            .map(|position| &self.tables[position])
            .filter(|(table, _, _)| {
                keys.iter().any(|key| table_matches_key(namespaces, table.as_ref(), key, case))
            })
            .cloned()
            .collect();
        let mut columns = Vec::new();
        for (table, _, _) in &tables {
            columns.extend(
                self.columns
                    .named(table.table_name())
                    .filter(|(column, _, _)| core::ptr::eq(table.as_ref(), column_table(column)))
                    .cloned(),
            );
        }
        Self {
            views: views_named_by(namespaces, &self.views, keys, case),
            materialized_views: views_named_by(namespaces, &self.materialized_views, keys, case),
            tables: self.tables.emptied().filled(tables),
            columns: self.columns.emptied().filled(columns),
            schemas: self.schemas.clone(),
            search_path: self.search_path.clone(),
            identifier_case: self.identifier_case,
            identities: self.identities,
            ..Self::empty(self.catalog_name.clone(), self.dialect.clone())
        }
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
            domains: self.domains.clone(),
            user_defined_types: self.user_defined_types.clone(),
            schemas: self.schemas.clone(),
            search_path: self.search_path.clone(),
            identifier_case: self.identifier_case,
            identities: self.identities,
            ..Self::empty(self.catalog_name.clone(), self.dialect.clone())
        }
    }

    /// A builder for `dialect` holding nothing, with the dialect's search
    /// path and identifier case.
    fn empty(catalog_name: String, dialect: P::Dialect) -> Self {
        let namespaces = Namespaces::of(dialect.sqlparser_dialect());
        Self {
            catalog_name,
            role_settings: Vec::new(),
            tables: layout::tables::<P>(),
            views: layout::views(namespaces),
            materialized_views: layout::views(namespaces),
            sequences: layout::sequences(namespaces),
            dropped_sequences: Vec::new(),
            tables_awaiting_names: Vec::new(),
            columns: layout::columns::<P>(),
            indices: layout::indices::<P>(),
            materialized_view_indices: layout::materialized_view_indices::<P>(),
            unique_indices: layout::unique_indices::<P>(),
            exclusion_indices: layout::exclusion_indices::<P>(),
            foreign_keys: layout::foreign_keys::<P>(),
            installed_foreign_keys: layout::installed_foreign_keys(),
            functions: layout::functions(),
            builtins: Builtins::none(),
            triggers: layout::triggers(),
            rules: layout::rules(),
            extensions: layout::extensions(),
            domains: layout::domains(),
            user_defined_types: layout::user_defined_types(),
            policies: layout::policies(),
            check_constraints: layout::check_constraints::<P>(),
            roles: layout::roles(),
            role_memberships: layout::role_memberships(),
            schemas: layout::schemas(),
            table_grants: layout::table_grants::<P>(),
            column_grants: layout::column_grants::<P>(),
            search_path: initial_search_path(&dialect),
            identifier_case: namespaces.identifier_case(),
            identities: IdentityCounter::default(),
            carried: None,
            dialect,
        }
    }

    /// Returns the tables, open to change.
    pub(crate) fn tables_mut(&mut self) -> &mut Store<Identified<P::Table, RelationIdentity>> {
        &mut self.tables
    }

    /// Returns the tables holding a constraint or naming a parent whose name
    /// some comparison rule reads as `name`, in storage order, among others
    /// the caller still compares.
    pub(crate) fn tables_holding<'builder>(
        &'builder self,
        name: &str,
    ) -> impl Iterator<Item = &'builder Identified<P::Table, RelationIdentity>> + use<'builder, P>
    {
        self.tables.holding(name)
    }

    /// Returns the tables whose name some comparison rule reads as `name`, in
    /// storage order, among others the caller still compares.
    pub(crate) fn tables_named<'builder>(
        &'builder self,
        name: &str,
    ) -> impl Iterator<Item = &'builder Identified<P::Table, RelationIdentity>> + use<'builder, P>
    {
        self.tables.named(name)
    }

    /// The positions of the tables [`Self::tables_named`] yields.
    pub(crate) fn table_positions_named(&self, name: &str) -> Vec<usize> {
        self.tables.positions_named(name)
    }

    /// The table at `position` with its metadata and identity.
    ///
    /// # Panics
    ///
    /// Panics when `position` is past the last table.
    pub(crate) fn table_at(&self, position: usize) -> &Identified<P::Table, RelationIdentity> {
        &self.tables[position]
    }

    /// The positions of the tables stored or changed since the journal of
    /// the tables last kept only some.
    pub(crate) fn journaled_table_positions(&self) -> Vec<usize> {
        self.tables.journaled_positions()
    }

    /// Returns the plain views, open to change.
    pub(crate) fn views_mut(&mut self) -> &mut Store<Identified<P::View, RelationIdentity>> {
        &mut self.views
    }

    /// Returns the plain views recorded so far, with their metadata.
    pub(crate) fn views(&self) -> &Store<Identified<P::View, RelationIdentity>> {
        &self.views
    }

    /// Returns the plain views whose name some comparison rule reads as
    /// `name`, in storage order, among others the caller still compares.
    pub(crate) fn views_named<'builder>(
        &'builder self,
        name: &str,
    ) -> impl Iterator<Item = &'builder Identified<P::View, RelationIdentity>> + use<'builder, P>
    {
        self.views.named(name)
    }

    /// Returns the materialized views, open to change.
    pub(crate) fn materialized_views_mut(
        &mut self,
    ) -> &mut Store<Identified<P::MaterializedView, RelationIdentity>> {
        &mut self.materialized_views
    }

    /// Returns the materialized views whose name some comparison rule reads
    /// as `name`, in storage order, among others the caller still compares.
    pub(crate) fn materialized_views_named<'builder>(
        &'builder self,
        name: &str,
    ) -> impl Iterator<Item = &'builder Identified<P::MaterializedView, RelationIdentity>>
    + use<'builder, P> {
        self.materialized_views.named(name)
    }

    /// Returns the materialized views recorded so far, with their metadata.
    pub(crate) fn materialized_views(
        &self,
    ) -> &Store<Identified<P::MaterializedView, RelationIdentity>> {
        &self.materialized_views
    }

    /// Returns the sequences recorded so far, with their metadata.
    pub(crate) fn sequences(&self) -> &Store<Stored<P::Sequence>> {
        &self.sequences
    }

    /// Returns the sequences, open to change.
    pub(crate) fn sequences_mut(&mut self) -> &mut Store<Stored<P::Sequence>> {
        &mut self.sequences
    }

    /// Returns the sequences whose name some comparison rule reads as `name`,
    /// in storage order, among others the caller still compares.
    pub(crate) fn sequences_named<'builder>(
        &'builder self,
        name: &str,
    ) -> impl Iterator<Item = &'builder Stored<P::Sequence>> + use<'builder, P> {
        self.sequences.named(name)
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

    /// Records that the table stored under `identity` waits for its
    /// constraint names.
    pub(crate) fn await_names(&mut self, identity: RelationIdentity) {
        self.tables_awaiting_names.push(identity);
    }

    /// Hands over the tables recorded as waiting for their constraint names
    /// since the last call.
    pub(crate) fn take_tables_awaiting_names(&mut self) -> Vec<RelationIdentity> {
        core::mem::take(&mut self.tables_awaiting_names)
    }

    /// The position of the table stored under `identity`.
    pub(crate) fn table_position_of_identity(&self, identity: RelationIdentity) -> Option<usize> {
        self.tables.position_of_identity(identity.number())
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
        let held = |schemas: &Store<Stored<P::Schema>>, name: &str, quoted: bool| {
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
    pub(crate) fn table_grants_mut(&mut self) -> &mut Store<Stored<P::TableGrant>> {
        &mut self.table_grants
    }

    /// Returns a mutable reference to the column grants list.
    pub(crate) fn column_grants_mut(&mut self) -> &mut Store<Stored<P::ColumnGrant>> {
        &mut self.column_grants
    }

    /// Returns a mutable reference to the functions list.
    pub(crate) fn functions_mut(&mut self) -> &mut Store<Stored<P::Function>> {
        &mut self.functions
    }

    /// Returns a slice of check constraint Arc references with their metadata.
    pub(crate) fn check_constraints(&self) -> &Store<Stored<P::CheckConstraint>> {
        &self.check_constraints
    }

    /// Returns a slice of policy Arc references with their metadata.
    pub(crate) fn policies(&self) -> &Store<Stored<P::Policy>> {
        &self.policies
    }

    /// Returns a slice of trigger Arc references with their metadata.
    pub(crate) fn triggers(&self) -> &Store<Stored<P::Trigger>> {
        &self.triggers
    }

    /// Returns a slice of rule Arc references with their metadata.
    pub(crate) fn rules(&self) -> &Store<Stored<P::Rule>> {
        &self.rules
    }

    /// Returns a slice of extension Arc references with their metadata.
    pub(crate) fn extensions(&self) -> &Store<Stored<P::Extension>> {
        &self.extensions
    }

    /// Returns a slice of domain Arc references with their metadata.
    pub(crate) fn domains(&self) -> &Store<Stored<P::Domain>> {
        &self.domains
    }

    /// Returns a slice of user-defined type Arc references with their metadata.
    pub(crate) fn user_defined_types(&self) -> &Store<Stored<P::UserDefinedType>> {
        &self.user_defined_types
    }

    /// Returns a slice of foreign key Arc references with their metadata.
    pub(crate) fn foreign_keys(&self) -> &Store<Stored<P::ForeignKey>> {
        &self.foreign_keys
    }

    /// Returns a slice of index Arc references with their metadata.
    pub(crate) fn indices(&self) -> &Store<Stored<P::Index>> {
        &self.indices
    }

    /// Returns the indices on materialized views with their metadata.
    pub(crate) fn materialized_view_indices(&self) -> &Store<Stored<P::MaterializedViewIndex>> {
        &self.materialized_view_indices
    }

    /// Returns a slice of unique index Arc references with their metadata.
    pub(crate) fn unique_indices(&self) -> &Store<Stored<P::UniqueIndex>> {
        &self.unique_indices
    }

    /// Returns a slice of the indexes exclusion constraints build, with their
    /// metadata.
    pub(crate) fn exclusion_indices(&self) -> &Store<Stored<P::ExclusionIndex>> {
        &self.exclusion_indices
    }

    /// Returns a slice of function Arc references with their metadata.
    pub(crate) fn functions(&self) -> &Store<Stored<P::Function>> {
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
    pub(crate) fn table_grants(&self) -> &Store<Stored<P::TableGrant>> {
        &self.table_grants
    }

    /// Returns a slice of column grant Arc references with their metadata.
    pub(crate) fn column_grants(&self) -> &Store<Stored<P::ColumnGrant>> {
        &self.column_grants
    }

    /// Returns a slice of column Arc references with their metadata.
    pub(crate) fn columns(&self) -> &Store<Identified<P::Column, ColumnIdentity>> {
        &self.columns
    }

    /// Returns a mutable reference to the columns list.
    pub(crate) fn columns_mut(&mut self) -> &mut Store<Identified<P::Column, ColumnIdentity>> {
        &mut self.columns
    }

    /// Returns a mutable reference to the indices list.
    pub(crate) fn indices_mut(&mut self) -> &mut Store<Stored<P::Index>> {
        &mut self.indices
    }

    /// Returns a mutable reference to the list of indices on materialized
    /// views.
    pub(crate) fn materialized_view_indices_mut(
        &mut self,
    ) -> &mut Store<Stored<P::MaterializedViewIndex>> {
        &mut self.materialized_view_indices
    }

    /// Returns a mutable reference to the unique indices list.
    pub(crate) fn unique_indices_mut(&mut self) -> &mut Store<Stored<P::UniqueIndex>> {
        &mut self.unique_indices
    }

    /// Returns a mutable reference to the list of the indexes exclusion
    /// constraints build.
    pub(crate) fn exclusion_indices_mut(&mut self) -> &mut Store<Stored<P::ExclusionIndex>> {
        &mut self.exclusion_indices
    }

    /// Returns a mutable reference to the foreign keys list.
    pub(crate) fn foreign_keys_mut(&mut self) -> &mut Store<Stored<P::ForeignKey>> {
        &mut self.foreign_keys
    }

    /// Returns the installed PostgreSQL foreign keys.
    pub(crate) fn installed_foreign_keys(&self) -> &Store<Arc<InstalledForeignKey>> {
        &self.installed_foreign_keys
    }

    /// Returns the installed PostgreSQL foreign keys for binding updates.
    pub(crate) fn installed_foreign_keys_mut(&mut self) -> &mut Store<Arc<InstalledForeignKey>> {
        &mut self.installed_foreign_keys
    }

    /// Returns a mutable reference to the check constraints list.
    pub(crate) fn check_constraints_mut(&mut self) -> &mut Store<Stored<P::CheckConstraint>> {
        &mut self.check_constraints
    }

    /// Returns a mutable reference to the triggers list.
    pub(crate) fn triggers_mut(&mut self) -> &mut Store<Stored<P::Trigger>> {
        &mut self.triggers
    }

    /// Returns a mutable reference to the rules list.
    pub(crate) fn rules_mut(&mut self) -> &mut Store<Stored<P::Rule>> {
        &mut self.rules
    }

    /// Returns a mutable reference to the extensions list.
    pub(crate) fn extensions_mut(&mut self) -> &mut Store<Stored<P::Extension>> {
        &mut self.extensions
    }

    /// Returns a mutable reference to the domains list.
    pub(crate) fn domains_mut(&mut self) -> &mut Store<Stored<P::Domain>> {
        &mut self.domains
    }

    /// Returns a mutable reference to the user-defined types list.
    pub(crate) fn user_defined_types_mut(&mut self) -> &mut Store<Stored<P::UserDefinedType>> {
        &mut self.user_defined_types
    }

    /// Returns a mutable reference to the policies list.
    pub(crate) fn policies_mut(&mut self) -> &mut Store<Stored<P::Policy>> {
        &mut self.policies
    }

    /// Returns a mutable reference to the roles list.
    pub(crate) fn roles_mut(&mut self) -> &mut Store<Stored<P::Role>> {
        &mut self.roles
    }

    /// Returns the role memberships with their metadata, in the order
    /// granted.
    pub fn role_memberships(
        &self,
    ) -> impl ExactSizeIterator<Item = &Stored<P::RoleMembership>> + Clone {
        self.role_memberships.iter()
    }

    /// Returns a mutable reference to the role memberships list.
    pub(crate) fn role_memberships_mut(&mut self) -> &mut Store<Stored<P::RoleMembership>> {
        &mut self.role_memberships
    }

    /// Returns a slice of schema Arc references with their metadata.
    pub(crate) fn schemas(&self) -> &Store<Stored<P::Schema>> {
        &self.schemas
    }

    /// Returns a mutable reference to the schemas list.
    pub(crate) fn schemas_mut(&mut self) -> &mut Store<Stored<P::Schema>> {
        &mut self.schemas
    }

    #[must_use]
    /// Creates a new `GenericDBBuilder` instance.
    pub fn new(catalog_name: String, dialect: P::Dialect) -> Self {
        let schemas: Vec<_> = P::initial_schemas(&dialect)
            .into_iter()
            .map(|(schema, metadata)| (schema, Arc::new(metadata)))
            .collect();
        let mut builder = Self::empty(catalog_name, dialect);
        builder.schemas.extend(schemas);
        builder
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
        self.carried = None;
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
        self.carried = None;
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
        for (existing, _, _) in self.tables_named(table.table_name()) {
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
        metadata: impl Into<Arc<Meta<P::Table>>>,
    ) -> Result<Self, LookupError> {
        self.ensure_table_lookup_invariants(table.as_ref())?;
        let identity = self.draw_relation_identity();
        Ok(self.insert_table_with_identity(table, metadata, identity))
    }

    /// Inserts after [`Self::ensure_table_lookup_invariants`] succeeds.
    pub(crate) fn insert_table_with_identity(
        mut self,
        table: Arc<P::Table>,
        metadata: impl Into<Arc<Meta<P::Table>>>,
        identity: RelationIdentity,
    ) -> Self {
        self.count_relation(&table_target_name(table.as_ref()), 1);
        self.tables.push((table, metadata.into(), identity));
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
    pub fn add_column(
        mut self,
        column: Arc<P::Column>,
        metadata: impl Into<Arc<Meta<P::Column>>>,
    ) -> Self {
        let identity = self.draw_column_identity();
        self.add_column_with_identity(column, metadata, identity)
    }

    /// Adds a column under the identity it already holds, for a statement
    /// that replaces its table's node.
    #[must_use]
    pub(crate) fn add_column_with_identity(
        mut self,
        column: Arc<P::Column>,
        metadata: impl Into<Arc<Meta<P::Column>>>,
        identity: ColumnIdentity,
    ) -> Self {
        self.columns.push((column, metadata.into(), identity));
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
    pub fn add_index(
        mut self,
        index: Arc<P::Index>,
        metadata: impl Into<Arc<Meta<P::Index>>>,
    ) -> Self {
        self.indices.push((index, metadata.into()));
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
        metadata: impl Into<Arc<Meta<P::MaterializedViewIndex>>>,
    ) -> Self {
        self.materialized_view_indices.push((index, metadata.into()));
        self
    }

    /// Adds a unique index with its metadata to the builder.
    #[must_use]
    #[inline]
    pub fn add_unique_index(
        mut self,
        index: Arc<P::UniqueIndex>,
        metadata: impl Into<Arc<Meta<P::UniqueIndex>>>,
    ) -> Self {
        self.unique_indices.push((index, metadata.into()));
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
        metadata: impl Into<Arc<Meta<P::ExclusionIndex>>>,
    ) -> Self {
        self.exclusion_indices.push((index, metadata.into()));
        self
    }

    /// Adds a foreign key with its metadata to the builder.
    #[must_use]
    #[inline]
    pub fn add_foreign_key(
        mut self,
        key: Arc<P::ForeignKey>,
        metadata: impl Into<Arc<Meta<P::ForeignKey>>>,
    ) -> Self {
        self.foreign_keys.push((key, metadata.into()));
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
    pub fn add_function(
        mut self,
        function: Arc<P::Function>,
        metadata: impl Into<Arc<Meta<P::Function>>>,
    ) -> Self {
        self.functions.push((function, metadata.into()));
        self.carried = None;
        self
    }

    /// Adds a trigger with its metadata to the builder.
    #[must_use]
    #[inline]
    pub fn add_trigger(
        mut self,
        trigger: Arc<P::Trigger>,
        metadata: impl Into<Arc<Meta<P::Trigger>>>,
    ) -> Self {
        self.triggers.push((trigger, metadata.into()));
        self
    }

    /// Adds a rewrite rule with its metadata to the builder.
    #[must_use]
    #[inline]
    pub fn add_rule(mut self, rule: Arc<P::Rule>, metadata: impl Into<Arc<Meta<P::Rule>>>) -> Self {
        self.rules.push((rule, metadata.into()));
        self
    }

    /// Adds an extension with its metadata to the builder.
    #[must_use]
    #[inline]
    pub fn add_extension(
        mut self,
        extension: Arc<P::Extension>,
        metadata: impl Into<Arc<Meta<P::Extension>>>,
    ) -> Self {
        self.extensions.push((extension, metadata.into()));
        self
    }

    /// Adds a domain with its metadata to the builder.
    #[must_use]
    #[inline]
    pub fn add_domain(
        mut self,
        domain: Arc<P::Domain>,
        metadata: impl Into<Arc<Meta<P::Domain>>>,
    ) -> Self {
        self.domains.push((domain, metadata.into()));
        self.carried = None;
        self
    }

    /// Adds a user-defined type with its metadata to the builder.
    #[must_use]
    #[inline]
    pub fn add_user_defined_type(
        mut self,
        type_: Arc<P::UserDefinedType>,
        metadata: impl Into<Arc<Meta<P::UserDefinedType>>>,
    ) -> Self {
        self.user_defined_types.push((type_, metadata.into()));
        self.carried = None;
        self
    }

    /// Adds a policy with its metadata to the builder.
    #[must_use]
    #[inline]
    pub fn add_policy(
        mut self,
        policy: Arc<P::Policy>,
        metadata: impl Into<Arc<Meta<P::Policy>>>,
    ) -> Self {
        self.policies.push((policy, metadata.into()));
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
        self.carried = None;
        self
    }

    /// Returns a vector of function Arc references.
    #[must_use]
    pub fn function_arc_vec(&self) -> Vec<Arc<P::Function>> {
        self.functions.iter().map(|(func_arc, _)| func_arc.clone()).collect()
    }

    /// Returns the tables and foreign tables with their metadata and
    /// identities, ordered by schema and name within each kind.
    pub fn tables(
        &self,
    ) -> impl ExactSizeIterator<Item = &Identified<P::Table, RelationIdentity>> + Clone {
        self.tables.iter()
    }

    /// Returns the roles with their metadata, ordered by name.
    pub fn roles(&self) -> impl ExactSizeIterator<Item = &Stored<P::Role>> + Clone {
        self.roles.iter()
    }

    /// Adds a check constraint with its metadata to the builder.
    #[must_use]
    pub fn add_check_constraint(
        mut self,
        constraint: Arc<P::CheckConstraint>,
        metadata: impl Into<Arc<Meta<P::CheckConstraint>>>,
    ) -> Self {
        self.check_constraints.push((constraint, metadata.into()));
        self
    }

    /// Adds a role with its metadata to the builder.
    #[must_use]
    #[inline]
    pub fn add_role(mut self, role: Arc<P::Role>, metadata: impl Into<Arc<Meta<P::Role>>>) -> Self {
        self.roles.push((role, metadata.into()));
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
        metadata: impl Into<Arc<Meta<P::RoleMembership>>>,
    ) -> Self {
        self.role_memberships.push((membership, metadata.into()));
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
    pub fn add_schema(
        mut self,
        schema: Arc<P::Schema>,
        metadata: impl Into<Arc<Meta<P::Schema>>>,
    ) -> Self {
        self.schemas.push((schema, metadata.into()));
        self.carried = None;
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
        self.carried = None;
        self
    }

    /// Adds a table grant with its metadata to the builder.
    #[must_use]
    #[inline]
    pub fn add_table_grant(
        mut self,
        grant: Arc<P::TableGrant>,
        metadata: impl Into<Arc<Meta<P::TableGrant>>>,
    ) -> Self {
        self.table_grants.push((grant, metadata.into()));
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
        metadata: impl Into<Arc<Meta<P::ColumnGrant>>>,
    ) -> Self {
        self.column_grants.push((grant, metadata.into()));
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
    pub fn add_view(mut self, view: Arc<P::View>, metadata: impl Into<Arc<Meta<P::View>>>) -> Self {
        let identity = self.draw_relation_identity();
        self.add_view_with_identity(view, metadata, identity)
    }

    /// Adds a plain view under the identity it already holds, for a statement
    /// that replaces the view.
    #[must_use]
    pub(crate) fn add_view_with_identity(
        mut self,
        view: Arc<P::View>,
        metadata: impl Into<Arc<Meta<P::View>>>,
        identity: RelationIdentity,
    ) -> Self {
        self.count_relation(&view.target_name(), 1);
        self.views.push((view, metadata.into(), identity));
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
        metadata: impl Into<Arc<Meta<P::MaterializedView>>>,
    ) -> Self {
        let identity = self.draw_relation_identity();
        self.count_relation(&view.target_name(), 1);
        self.materialized_views.push((view, metadata.into(), identity));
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
    pub fn add_sequence(
        mut self,
        sequence: Arc<P::Sequence>,
        metadata: impl Into<Arc<Meta<P::Sequence>>>,
    ) -> Self {
        self.sequences.push((sequence, metadata.into()));
        self
    }

    /// Removes the table or foreign table the builder holds at the address of
    /// `table`, answering whether it held one.
    ///
    /// The columns, constraints, indexes, triggers, rules, policies and
    /// grants of the table stay until they are removed themselves.
    pub fn remove_table(&mut self, table: &P::Table) -> bool {
        let key = (table.table_schema(), table.table_name());
        let removed = [false, true].into_iter().any(|foreign| {
            remove_ordered(
                &mut self.tables,
                table,
                |(held, _, _)| held.as_ref(),
                |(held, metadata, _)| {
                    P::is_foreign_table(metadata)
                        .cmp(&foreign)
                        .then_with(|| (held.table_schema(), held.table_name()).cmp(&key))
                },
            )
        });
        if removed {
            self.count_relation(&table_target_name(table), -1);
        }
        removed
    }

    /// Removes the plain view the builder holds at the address of `view`,
    /// answering whether it held one.
    pub fn remove_view(&mut self, view: &P::View) -> bool {
        let namespaces = self.namespaces();
        let removed = remove_ordered(
            &mut self.views,
            view,
            |(held, _, _)| held.as_ref(),
            |(held, _, _)| view_order(namespaces, held.as_ref(), view),
        );
        if removed {
            self.count_relation(&view.target_name(), -1);
        }
        removed
    }

    /// Removes the materialized view the builder holds at the address of
    /// `view`, answering whether it held one.
    pub fn remove_materialized_view(&mut self, view: &P::MaterializedView) -> bool {
        let namespaces = self.namespaces();
        let removed = remove_ordered(
            &mut self.materialized_views,
            view,
            |(held, _, _)| held.as_ref(),
            |(held, _, _)| view_order(namespaces, held.as_ref(), view),
        );
        if removed {
            self.count_relation(&view.target_name(), -1);
        }
        removed
    }

    /// Removes the sequence the builder holds at the address of `sequence`,
    /// answering whether it held one.
    pub fn remove_sequence(&mut self, sequence: &P::Sequence) -> bool {
        let namespaces = self.namespaces();
        remove_ordered(
            &mut self.sequences,
            sequence,
            |(held, _)| held.as_ref(),
            |(held, _)| sequence_order(namespaces, held.as_ref(), sequence),
        )
    }

    /// Removes the column the builder holds at the address of `column`,
    /// answering whether it held one.
    pub fn remove_column(&mut self, column: &P::Column) -> bool {
        remove_owned(
            &mut self.columns,
            column,
            |(held, _, _)| held.as_ref(),
            |held| OwnedObject::<P>::Column(held),
        )
    }

    /// Removes the index on a table the builder holds at the address of
    /// `index`, answering whether it held one.
    pub fn remove_index(&mut self, index: &P::Index) -> bool {
        remove_owned(
            &mut self.indices,
            index,
            |(held, _)| held.as_ref(),
            |held| OwnedObject::<P>::Index(held),
        )
    }

    /// Removes the index on a materialized view the builder holds at the
    /// address of `index`, answering whether it held one.
    pub fn remove_materialized_view_index(&mut self, index: &P::MaterializedViewIndex) -> bool {
        remove_owned(
            &mut self.materialized_view_indices,
            index,
            |(held, _)| held.as_ref(),
            |held| OwnedObject::<P>::MaterializedViewIndex(held),
        )
    }

    /// Removes the unique index the builder holds at the address of `index`,
    /// answering whether it held one.
    pub fn remove_unique_index(&mut self, index: &P::UniqueIndex) -> bool {
        remove_owned(
            &mut self.unique_indices,
            index,
            |(held, _)| held.as_ref(),
            |held| OwnedObject::<P>::UniqueIndex(held),
        )
    }

    /// Removes the index of an exclusion constraint the builder holds at the
    /// address of `index`, answering whether it held one.
    pub fn remove_exclusion_index(&mut self, index: &P::ExclusionIndex) -> bool {
        remove_owned(
            &mut self.exclusion_indices,
            index,
            |(held, _)| held.as_ref(),
            |held| OwnedObject::<P>::ExclusionIndex(held),
        )
    }

    /// Removes the foreign key the builder holds at the address of `key`,
    /// answering whether it held one.
    pub fn remove_foreign_key(&mut self, key: &P::ForeignKey) -> bool {
        remove_owned(
            &mut self.foreign_keys,
            key,
            |(held, _)| held.as_ref(),
            |held| OwnedObject::<P>::ForeignKey(held),
        )
    }

    /// Removes the check constraint the builder holds at the address of
    /// `constraint`, answering whether it held one.
    pub fn remove_check_constraint(&mut self, constraint: &P::CheckConstraint) -> bool {
        remove_owned(
            &mut self.check_constraints,
            constraint,
            |(held, _)| held.as_ref(),
            |held| OwnedObject::<P>::CheckConstraint(held),
        )
    }

    /// Removes the function the builder holds at the address of `function`,
    /// answering whether it held one.
    pub fn remove_function(&mut self, function: &P::Function) -> bool {
        if self.builtins.row_of(function).is_some() {
            self.take_builtins_named(function.name());
        }
        let removed = remove_ordered(
            &mut self.functions,
            function,
            |(held, _)| held.as_ref(),
            |(held, _)| function_order(held.as_ref(), function),
        );
        if removed {
            self.carried = None;
        }
        removed
    }

    /// Removes the trigger the builder holds at the address of `trigger`,
    /// answering whether it held one.
    pub fn remove_trigger(&mut self, trigger: &P::Trigger) -> bool {
        remove_ordered(
            &mut self.triggers,
            trigger,
            |(held, _)| held.as_ref(),
            |(held, _)| trigger_order(held.as_ref(), trigger),
        )
    }

    /// Removes the rewrite rule the builder holds at the address of `rule`,
    /// answering whether it held one.
    pub fn remove_rule(&mut self, rule: &P::Rule) -> bool {
        remove_ordered(
            &mut self.rules,
            rule,
            |(held, _)| held.as_ref(),
            |(held, _)| rule_order(held.as_ref(), rule),
        )
    }

    /// Removes the policy the builder holds at the address of `policy`,
    /// answering whether it held one.
    pub fn remove_policy(&mut self, policy: &P::Policy) -> bool {
        remove_ordered(
            &mut self.policies,
            policy,
            |(held, _)| held.as_ref(),
            |(held, _)| policy_order(held.as_ref(), policy),
        )
    }

    /// Removes the domain the builder holds at the address of `domain`,
    /// answering whether it held one.
    pub fn remove_domain(&mut self, domain: &P::Domain) -> bool {
        let removed = remove_ordered(
            &mut self.domains,
            domain,
            |(held, _)| held.as_ref(),
            |(held, _)| domain_order(held.as_ref(), domain),
        );
        if removed {
            self.carried = None;
        }
        removed
    }

    /// Removes the user-defined type the builder holds at the address of
    /// `type_`, answering whether it held one.
    pub fn remove_user_defined_type(&mut self, type_: &P::UserDefinedType) -> bool {
        let removed = remove_ordered(
            &mut self.user_defined_types,
            type_,
            |(held, _)| held.as_ref(),
            |(held, _)| user_defined_type_order(held.as_ref(), type_),
        );
        if removed {
            self.carried = None;
        }
        removed
    }

    /// Removes the role the builder holds at the address of `role`, answering
    /// whether it held one.
    pub fn remove_role(&mut self, role: &P::Role) -> bool {
        remove_ordered(
            &mut self.roles,
            role,
            |(held, _)| held.as_ref(),
            |(held, _)| role_order(held.as_ref(), role),
        )
    }

    /// Replaces the table grants at the positions `range` of the order they
    /// are listed in with `grants`, as [`Vec::splice`] does.
    ///
    /// # Panics
    ///
    /// Panics when `range` starts after its end or ends past the last grant.
    pub fn splice_table_grants(
        &mut self,
        range: Range<usize>,
        grants: impl IntoIterator<Item = (Arc<P::TableGrant>, Meta<P::TableGrant>)>,
    ) {
        let grants =
            grants.into_iter().map(|(grant, metadata)| (grant, Arc::new(metadata))).collect();
        self.table_grants.splice_range(range, grants);
    }

    /// Replaces the column grants at the positions `range` of the order they
    /// are listed in with `grants`, as [`Vec::splice`] does.
    ///
    /// # Panics
    ///
    /// Panics when `range` starts after its end or ends past the last grant.
    pub fn splice_column_grants(
        &mut self,
        range: Range<usize>,
        grants: impl IntoIterator<Item = (Arc<P::ColumnGrant>, Meta<P::ColumnGrant>)>,
    ) {
        let grants =
            grants.into_iter().map(|(grant, metadata)| (grant, Arc::new(metadata))).collect();
        self.column_grants.splice_range(range, grants);
    }

    /// Counts `by` more relations stored under `name` than the database this
    /// builder was reopened from holds.
    fn count_relation(&mut self, name: &TargetName<'_>, by: i32) {
        if let Some(carried) = &mut self.carried {
            carried.count_relation(name, by);
        }
    }

    /// Reopens a built database for further ingestion, handing its
    /// continuation state back beside the builder.
    ///
    /// The stores move back as they are, while the identity counter carries
    /// on.
    pub(crate) fn from_database(database: GenericDB<P>) -> (Self, P::Ingestion) {
        let GenericDB {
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
            builtins,
            function_bodies: _,
            argument_types: _,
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
            operators_by_name: _,
            table_grant_order: _,
            column_grant_order: _,
            constraint_names: _,
            write_links: _,
            trigger_answers: _,
            table_answers: _,
        } = database;
        let builder = Self {
            dialect,
            catalog_name,
            role_settings,
            tables,
            views,
            materialized_views,
            sequences,
            dropped_sequences: Vec::new(),
            tables_awaiting_names: Vec::new(),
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
            carried: None,
        };
        (builder, ingestion)
    }

    /// Seals the built objects into a database carrying the given profile
    /// state.
    ///
    /// The state is where [`SchemaProfile::operators`] reads the operator
    /// catalog from, so a profile that loads its catalog outside the parser
    /// hands the loaded catalog here and keeps its dialect stateless.
    /// Converting the builder with [`From`] seals it under
    /// [`SchemaProfile::default_ingestion`] instead.
    #[must_use]
    pub fn into_database(self, ingestion: P::Ingestion) -> GenericDB<P> {
        let (function_bodies, argument_types) =
            self.carried.map(CarriedAnswers::into_answers).unwrap_or_default();
        GenericDB {
            function_bodies,
            argument_types,
            write_links: super::write_links::WriteLinks::default(),
            trigger_answers: super::trigger_answers::TriggerAnswers::default(),
            table_answers: super::table_answers::TableAnswers::default(),
            stored_operations: super::stored_operations::StoredOperations::default(),
            cast_index: once_cell::race::OnceBox::new(),
            operators_by_name: once_cell::race::OnceBox::new(),
            table_grant_order: once_cell::race::OnceBox::new(),
            column_grant_order: once_cell::race::OnceBox::new(),
            constraint_names: super::KeptConstraintNames::default(),
            dialect: self.dialect,
            catalog_name: self.catalog_name,
            role_settings: self.role_settings,
            tables: self.tables,
            views: self.views,
            materialized_views: self.materialized_views,
            sequences: self.sequences,
            columns: self.columns,
            identities: self.identities,
            indices: self.indices,
            materialized_view_indices: self.materialized_view_indices,
            unique_indices: self.unique_indices,
            exclusion_indices: self.exclusion_indices,
            foreign_keys: self.foreign_keys,
            installed_foreign_keys: self.installed_foreign_keys,
            functions: self.functions,
            builtins: self.builtins,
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

impl<P: SchemaProfile> GenericDB<P> {
    /// Opens a builder holding every object of this database, which stays as
    /// it is and shares the objects neither changes.
    ///
    /// The `remove_*` and `add_*` methods of the builder replace the objects
    /// that changed. An object is removed alone, so those belonging to it are
    /// removed one by one.
    ///
    /// The argument types and the bodies this database already parsed carry
    /// over while no change to the builder can alter them. The builder cannot
    /// see the types the ingestion given to
    /// [`into_database`](GenericDBBuilder::into_database) holds, so when that
    /// ingestion changes the name, the schema or the array element of a type,
    /// the functions naming the type have to be replaced.
    ///
    /// # Example
    ///
    /// ```rust
    /// use sql_traits::prelude::*;
    ///
    /// let first = ParserDB::parse(
    ///     &GenericDialect {},
    ///     "CREATE TABLE t (id INT); CREATE POLICY own ON t USING (id > 0);",
    /// )?;
    /// let policy = first.policies().next().expect("the policy is recorded");
    ///
    /// let mut builder = first.reopen();
    /// assert!(builder.remove_policy(policy));
    /// assert!(!builder.remove_policy(policy));
    /// let second = builder.into_database(first.ingestion().clone());
    ///
    /// assert_eq!(second.policies().count(), 0);
    /// assert_eq!(first.policies().count(), 1);
    /// # Ok::<(), sql_traits::errors::Error>(())
    /// ```
    #[must_use]
    pub fn reopen(&self) -> GenericDBBuilder<P> {
        GenericDBBuilder {
            dialect: self.dialect.clone(),
            catalog_name: self.catalog_name.clone(),
            role_settings: self.role_settings.clone(),
            tables: self.tables.reopened(),
            dropped_sequences: Vec::new(),
            tables_awaiting_names: Vec::new(),
            views: self.views.reopened(),
            materialized_views: self.materialized_views.reopened(),
            sequences: self.sequences.reopened(),
            columns: self.columns.reopened(),
            indices: self.indices.reopened(),
            materialized_view_indices: self.materialized_view_indices.reopened(),
            unique_indices: self.unique_indices.reopened(),
            exclusion_indices: self.exclusion_indices.reopened(),
            foreign_keys: self.foreign_keys.reopened(),
            installed_foreign_keys: self.installed_foreign_keys.reopened(),
            functions: self.functions.reopened(),
            triggers: self.triggers.reopened(),
            rules: self.rules.reopened(),
            extensions: self.extensions.reopened(),
            domains: self.domains.reopened(),
            user_defined_types: self.user_defined_types.reopened(),
            policies: self.policies.reopened(),
            check_constraints: self.check_constraints.reopened(),
            roles: self.roles.reopened(),
            role_memberships: self.role_memberships.reopened(),
            schemas: self.schemas.reopened(),
            table_grants: self.table_grants.reopened(),
            column_grants: self.column_grants.reopened(),
            builtins: self.builtins.clone(),
            search_path: self.search_path.clone(),
            identifier_case: self.identifier_case,
            identities: self.identities,
            carried: Some(CarriedAnswers::new(
                Arc::clone(&self.function_bodies),
                Arc::clone(&self.argument_types),
            )),
        }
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
        impls::ParserDBDialect,
        structs::{
            Deployment, ParsedBody, ParserDB, ParserDBBuilder, RoleSetting, SqlparserProfile,
            TimeZoneSource,
            role_membership::{MembershipGrant, RoleMembership},
        },
        traits::{DatabaseLike, FunctionLike, RoleLike, TableLike},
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
        let database = ParserDB::parse(
            &PostgreSqlDialect {},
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
        let database = ParserDB::parse(&PostgreSqlDialect {}, "CREATE ROLE l; CREATE ROLE a;")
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
        let builder = ParserDBBuilder::new("catalog".to_string(), ParserDBDialect::default())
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

    /// A schema holding at least two objects of every kind a builder removes
    /// but the exclusion index, and overloads of one function name.
    const SCHEMA: &str = "
        CREATE ROLE reader; CREATE ROLE writer;
        CREATE DOMAIN code AS TEXT; CREATE DOMAIN label AS TEXT;
        CREATE TYPE mood AS ENUM ('ok'); CREATE TYPE size AS ENUM ('big');
        CREATE SEQUENCE tickets; CREATE SEQUENCE orders;
        CREATE TABLE a (id INT PRIMARY KEY, n INT UNIQUE CHECK (n > 0), CHECK (id > 0));
        CREATE TABLE b (
            id INT PRIMARY KEY, a INT REFERENCES a (id), c INT REFERENCES a (n),
            EXCLUDE (a WITH =)
        );
        CREATE SERVER s FOREIGN DATA WRAPPER w;
        CREATE FOREIGN TABLE f (id INT) SERVER s;
        CREATE INDEX a_n ON a (n); CREATE INDEX a_id ON a (id); CREATE INDEX b_a ON b (a);
        CREATE VIEW v AS SELECT id FROM a; CREATE VIEW w AS SELECT id FROM b;
        CREATE MATERIALIZED VIEW m AS SELECT id FROM a;
        CREATE MATERIALIZED VIEW k AS SELECT id FROM b;
        CREATE INDEX m_id ON m (id); CREATE INDEX k_id ON k (id);
        CREATE FUNCTION g(x a) RETURNS INT LANGUAGE sql AS 'SELECT 1';
        CREATE FUNCTION g(x INT) RETURNS INT LANGUAGE sql AS 'SELECT 2';
        CREATE FUNCTION t() RETURNS TRIGGER LANGUAGE plpgsql AS 'BEGIN RETURN NEW; END';
        CREATE TRIGGER same BEFORE INSERT ON a FOR EACH ROW EXECUTE FUNCTION t();
        CREATE TRIGGER same BEFORE INSERT ON b FOR EACH ROW EXECUTE FUNCTION t();
        CREATE RULE same AS ON DELETE TO a DO INSTEAD NOTHING;
        CREATE RULE same AS ON DELETE TO b DO INSTEAD NOTHING;
        CREATE POLICY same ON a USING (id > 0); CREATE POLICY same ON b USING (id > 0);
        GRANT SELECT ON a TO reader; GRANT INSERT ON a TO reader; GRANT SELECT ON b TO writer;
        GRANT SELECT (id) ON a TO writer; GRANT SELECT (id) ON b TO writer;";

    fn schema() -> ParserDB {
        ParserDB::parse(&PostgreSqlDialect {}, SCHEMA).expect("the schema parses")
    }

    /// Each object of every kind leaves a reopened builder through its own
    /// `remove_*`, and comes back through its `add_*`, as in a database built
    /// from empty, while the first database keeps listing what it did.
    #[test]
    fn a_reopened_database_changes_as_one_built_from_empty() {
        macro_rules! check {
            ($first:ident, $($field:ident, $remove:ident, |$builder:ident, $node:ident, $metadata:ident| $add:expr;)*) => {$({
                let nodes = |database: &ParserDB| {
                    database.$field.iter().map(|entry| Arc::as_ptr(&entry.0)).collect::<Vec<_>>()
                };
                let from_empty = |entries: &[_]| {
                    let empty =
                        ParserDBBuilder::new("catalog".to_string(), $first.dialect.clone());
                    let built = entries.iter().fold(empty, |$builder, (node, metadata)| {
                        let ($node, $metadata) = (Arc::clone(node), Arc::clone(metadata));
                        $add
                    });
                    built.into_database($first.ingestion.clone())
                };
                let held: Vec<_> = $first
                    .$field
                    .iter()
                    .map(|entry| (Arc::clone(&entry.0), Arc::clone(&entry.1)))
                    .collect();
                assert!(!held.is_empty(), stringify!($field));
                let listed = nodes(&$first);
                for position in 0..held.len() {
                    let mut entries = held.clone();
                    let (removed, metadata) = entries.remove(position);
                    let equal = Arc::new((*removed).clone());
                    let mut $builder = $first.reopen();
                    assert!(!$builder.$remove(&equal), "an equal object is not the one held");
                    assert!($builder.$remove(&removed), stringify!($remove));
                    assert!(!$builder.$remove(&removed), stringify!($remove));
                    let without = $builder.clone().into_database($first.ingestion.clone());
                    assert_eq!(nodes(&without), nodes(&from_empty(&entries)), stringify!($field));

                    let ($node, $metadata) = (Arc::clone(&equal), Arc::clone(&metadata));
                    let replaced = $add.into_database($first.ingestion.clone());
                    entries.push((equal, metadata));
                    assert_eq!(nodes(&replaced), nodes(&from_empty(&entries)), stringify!($field));
                }
                assert_eq!(nodes(&$first), listed, stringify!($field));
            })*};
        }

        let first = schema();
        check!(first,
            tables, remove_table, |builder, node, metadata| builder.add_table(node, metadata).expect("the name is free");
            views, remove_view, |builder, node, metadata| builder.add_view(node, metadata);
            materialized_views, remove_materialized_view, |builder, node, metadata| builder.add_materialized_view(node, metadata);
            sequences, remove_sequence, |builder, node, metadata| builder.add_sequence(node, metadata);
            columns, remove_column, |builder, node, metadata| builder.add_column(node, metadata);
            indices, remove_index, |builder, node, metadata| builder.add_index(node, metadata);
            materialized_view_indices, remove_materialized_view_index, |builder, node, metadata| builder.add_materialized_view_index(node, metadata);
            unique_indices, remove_unique_index, |builder, node, metadata| builder.add_unique_index(node, metadata);
            exclusion_indices, remove_exclusion_index, |builder, node, metadata| builder.add_exclusion_index(node, metadata);
            foreign_keys, remove_foreign_key, |builder, node, metadata| builder.add_foreign_key(node, metadata);
            check_constraints, remove_check_constraint, |builder, node, metadata| builder.add_check_constraint(node, metadata);
            functions, remove_function, |builder, node, metadata| builder.add_function(node, metadata);
            triggers, remove_trigger, |builder, node, metadata| builder.add_trigger(node, metadata);
            rules, remove_rule, |builder, node, metadata| builder.add_rule(node, metadata);
            policies, remove_policy, |builder, node, metadata| builder.add_policy(node, metadata);
            domains, remove_domain, |builder, node, metadata| builder.add_domain(node, metadata);
            user_defined_types, remove_user_defined_type, |builder, node, metadata| builder.add_user_defined_type(node, metadata);
            roles, remove_role, |builder, node, metadata| builder.add_role(node, metadata);
        );
    }

    /// A function the engine provides leaves the reopened database alone.
    #[test]
    fn a_builtin_function_is_removed_from_the_reopened_database_alone() {
        let first = schema();
        let builtin = first.functions_named("lower").next().expect("the engine provides it");
        let count = first.functions_named("lower").count();
        let mut builder = first.reopen();
        assert!(builder.remove_function(builtin));
        assert!(!builder.remove_function(builtin));
        let second = builder.into_database(first.ingestion.clone());
        assert_eq!(second.functions_named("lower").count(), count - 1);
        assert_eq!(first.functions_named("lower").count(), count);
    }

    /// New grants take the place of the ones at their positions, an empty
    /// range placing them between two.
    #[test]
    fn spliced_grants_take_the_place_of_the_ones_they_replace() {
        let first = schema();
        let tables: Vec<_> =
            first.table_grants.iter().map(|(grant, _)| Arc::clone(grant)).collect();
        let columns: Vec<_> =
            first.column_grants.iter().map(|(grant, _)| Arc::clone(grant)).collect();
        let [select_a, insert_a, select_b] = tables.as_slice() else { panic!("three grants") };
        let [on_a, on_b] = columns.as_slice() else { panic!("two grants") };

        let mut builder = first.reopen();
        builder.splice_table_grants(0..2, [(Arc::clone(insert_a), ())]);
        builder.splice_table_grants(1..1, [(Arc::clone(select_a), ()), (Arc::clone(insert_a), ())]);
        builder.splice_table_grants(4..4, [(Arc::clone(select_a), ())]);
        builder.splice_column_grants(0..1, []);
        builder.splice_column_grants(0..0, [(Arc::clone(on_b), ()), (Arc::clone(on_a), ())]);
        let second = builder.into_database(first.ingestion.clone());

        assert!(
            second
                .table_grants()
                .eq([insert_a, select_a, insert_a, select_b, select_a].map(AsRef::as_ref))
        );
        assert!(second.column_grants().eq([on_b, on_a, on_b].map(AsRef::as_ref)));
        assert!(first.table_grants().eq(tables.iter().map(AsRef::as_ref)));
    }

    /// The answers read of a function carry over to the next database until a
    /// change may alter them, and a carried answer is the one a database built
    /// without it gives.
    #[test]
    fn kept_answers_carry_over_until_a_change_may_alter_them() {
        let first = schema();
        let g = first
            .functions()
            .find(|function| {
                function.name() == "g"
                    && first.argument_catalog_types(function)[0]
                        .as_ref()
                        .is_some_and(|declared| format!("{declared:?}").contains("public"))
            })
            .expect("the function takes a row of a table");
        let body = |database: &ParserDB| {
            assert!(matches!(
                database.parsed_function_body(g),
                Ok(ParsedBody::Statements(alloc::borrow::Cow::Borrowed(_)))
            ));
            Arc::as_ptr(&database.function_bodies)
        };
        let types = |database: &ParserDB| database.argument_catalog_types(g).as_ptr();
        let kept = |builder: ParserDBBuilder| {
            let second = builder.into_database(first.ingestion.clone());
            let fresh = second.clone();
            assert_eq!(second.argument_catalog_types(g), fresh.argument_catalog_types(g));
            (body(&second) == body(&first), types(&second) == types(&first))
        };
        let (a, a_metadata, _) = first
            .tables
            .iter()
            .find(|(table, _, _)| table.table_name() == "a")
            .expect("the table is held");

        assert_eq!(kept(first.reopen()), (true, true));

        let mut policy_dropped = first.reopen();
        assert!(policy_dropped.remove_policy(first.policies().next().expect("a policy")));
        assert_eq!(kept(policy_dropped), (true, true));

        let mut table_dropped = first.reopen();
        assert!(table_dropped.remove_table(a));
        assert_eq!(kept(table_dropped.clone()), (true, false));
        let replaced = table_dropped
            .add_table(Arc::new((**a).clone()), Arc::clone(a_metadata))
            .expect("the name is free");
        assert_eq!(kept(replaced), (true, true));

        let view = first.views().next().expect("a view");
        let mut view_dropped = first.reopen();
        assert!(view_dropped.remove_view(view));
        assert_eq!(kept(view_dropped), (true, false));

        let (function, function_metadata) =
            first.functions.iter().find(|(function, _)| function.name() == "t").expect("held");
        let mut function_dropped = first.reopen();
        assert!(function_dropped.remove_function(function));
        assert_eq!(kept(function_dropped), (false, false));
        assert_eq!(
            kept(first.reopen().add_function(Arc::clone(function), Arc::clone(function_metadata))),
            (false, false)
        );

        let mut domain_dropped = first.reopen();
        assert!(domain_dropped.remove_domain(first.domains().next().expect("a domain")));
        assert_eq!(kept(domain_dropped), (false, false));

        let mut type_dropped = first.reopen();
        assert!(
            type_dropped
                .remove_user_defined_type(first.user_defined_types().next().expect("a type"))
        );
        assert_eq!(kept(type_dropped), (false, false));

        assert_eq!(kept(first.reopen().with_search_path([])), (false, false));
    }
}
