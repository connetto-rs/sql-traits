//! Implementation of the `DatabaseLike` trait for `GenericDB`.

use alloc::{boxed::Box, collections::BTreeMap, string::String, vec::Vec};

use crate::{
    errors::LookupError,
    structs::{
        CatalogType, ColumnIdentity, DefaultPrivilege, GenericDB, IdentifierCase, RelationIdentity,
        RoleSetting, SchemaProfile, TargetName, TypeFacts,
        generic_db::{Identified, RelationSlot},
    },
    traits::{CastLike, ColumnCollation, DatabaseLike, FunctionLike, Relation, TableLike},
    utils::{
        coercion::cast_endpoint,
        object_name::{
            Namespaces, RelationKey, function_has_stored_identity, function_search_path,
            render_relation, render_sequence_candidate, render_table_candidate,
            render_view_candidate, resolve_one_function, resolve_one_relation,
            resolve_target_from_candidates, stored_function_key, stored_identity_key,
            stored_sequence_key, stored_table_key, stored_view_key,
        },
    },
};

impl<P: SchemaProfile> DatabaseLike for GenericDB<P> {
    type Table = P::Table;
    type View = P::View;
    type MaterializedView = P::MaterializedView;
    type Sequence = P::Sequence;
    type Column = P::Column;
    type DataType = P::DataType;
    type Index = P::Index;
    type MaterializedViewIndex = P::MaterializedViewIndex;
    type ForeignKey = P::ForeignKey;
    type Function = P::Function;
    type Operator = P::Operator;
    type Cast = P::Cast;
    type UniqueIndex = P::UniqueIndex;
    type ExclusionIndex = P::ExclusionIndex;
    type CheckConstraint = P::CheckConstraint;
    type Trigger = P::Trigger;
    type Rule = P::Rule;
    type Extension = P::Extension;
    type Domain = P::Domain;
    type UserDefinedType = P::UserDefinedType;
    type Policy = P::Policy;
    type Role = P::Role;
    type RoleMembership = P::RoleMembership;
    type TableGrant = P::TableGrant;
    type ColumnGrant = P::ColumnGrant;
    type Schema = P::Schema;
    type Dialect = P::Dialect;
    type RelationId = RelationIdentity;
    type ColumnId = ColumnIdentity;

    #[inline]
    fn dialect(&self) -> &Self::Dialect {
        &self.dialect
    }

    fn operators(&self) -> Option<impl Iterator<Item = &Self::Operator>> {
        P::operators(&self.dialect, &self.ingestion)
    }

    fn casts(&self) -> Option<impl Iterator<Item = &Self::Cast>> {
        P::casts(&self.dialect, &self.ingestion)
    }

    fn cast_between(
        &self,
        source: &sqlparser_expr_eval::Type<CatalogType>,
        target: &sqlparser_expr_eval::Type<CatalogType>,
    ) -> Option<&Self::Cast> {
        let index = self.cast_index.get_or_init(|| {
            let mut index = BTreeMap::new();
            for (position, cast) in self.casts().into_iter().flatten().enumerate() {
                let endpoints = (
                    CatalogType::from(cast_endpoint(self, &cast.source_type(self))),
                    CatalogType::from(cast_endpoint(self, &cast.target_type(self))),
                );
                index.entry(endpoints).or_insert(position);
            }
            Box::new(index)
        });
        let endpoints = (
            CatalogType::from(CatalogType::to_pg_type(source)),
            CatalogType::from(CatalogType::to_pg_type(target)),
        );
        self.casts()?.nth(*index.get(&endpoints)?)
    }

    fn type_facts(&self, type_name: TargetName<'_>) -> Option<TypeFacts<'_>> {
        P::type_facts(self, &self.ingestion, type_name)
    }

    fn collation_named<'a>(&'a self, name: &'a sqlparser::ast::ObjectName) -> ColumnCollation<'a> {
        P::collation_named(self, &self.ingestion, name)
    }

    fn default_privileges(&self) -> Option<impl Iterator<Item = DefaultPrivilege<'_>>> {
        P::default_privileges(&self.ingestion)
    }

    #[inline]
    fn catalog_name(&self) -> &str {
        &self.catalog_name
    }

    #[inline]
    fn number_of_tables(&self) -> usize {
        self.tables.len()
    }

    #[inline]
    fn search_path(&self) -> impl Iterator<Item = (&str, bool)> {
        self.search_path.iter().map(|(name, quoted)| (name.as_str(), *quoted))
    }

    #[inline]
    fn identifier_case(&self) -> IdentifierCase {
        self.identifier_case
    }

    fn table_by_stored_identity(&self, schema: Option<&str>, name: &str) -> Option<&Self::Table> {
        // One bucket holds both spellings of the default schema, so the probe
        // narrows to a name and the comparison decides the identity.
        self.indexed_tables(&stored_identity_key(self.namespaces(), schema, name)).find(|table| {
            table.stored_table_schema().as_deref() == schema && table.stored_table_name() == name
        })
    }

    fn views(&self) -> impl Iterator<Item = &Self::View> {
        self.views.iter().map(|(view, _, _)| view.as_ref())
    }

    fn materialized_views(&self) -> impl Iterator<Item = &Self::MaterializedView> {
        self.materialized_views.iter().map(|(view, _, _)| view.as_ref())
    }

    fn sequences(&self) -> impl Iterator<Item = &Self::Sequence> {
        self.sequences.iter().map(|(sequence, _)| sequence.as_ref())
    }

    #[inline]
    fn foreign_tables(&self) -> impl Iterator<Item = &Self::Table> {
        self.foreign_tables.iter().map(|(table, _, _)| table.as_ref())
    }

    fn table_id(&self, table: &Self::Table) -> Option<usize> {
        self.tables
            .binary_search_by_key(&(table.table_schema(), table.table_name()), |(t, _, _)| {
                (t.table_schema(), t.table_name())
            })
            .ok()
    }

    fn table_identity(&self, table: &Self::Table) -> Option<Self::RelationId> {
        let key = (table.table_schema(), table.table_name());
        [&self.tables, &self.foreign_tables].into_iter().find_map(|pool| {
            pool.binary_search_by_key(&key, |(stored, _, _)| {
                (stored.table_schema(), stored.table_name())
            })
            .ok()
            .map(|position| pool[position].2)
        })
    }

    fn view_identity(&self, view: &Self::View) -> Option<Self::RelationId> {
        let key = stored_view_key(self.namespaces(), view, IdentifierCase::AsWritten);
        self.views
            .binary_search_by(|(candidate, _, _)| {
                stored_view_key(self.namespaces(), candidate.as_ref(), IdentifierCase::AsWritten)
                    .cmp(&key)
            })
            .ok()
            .map(|position| self.views[position].2)
    }

    fn materialized_view_identity(
        &self,
        view: &Self::MaterializedView,
    ) -> Option<Self::RelationId> {
        let key = stored_view_key(self.namespaces(), view, IdentifierCase::AsWritten);
        self.materialized_views
            .binary_search_by(|(candidate, _, _)| {
                stored_view_key(self.namespaces(), candidate.as_ref(), IdentifierCase::AsWritten)
                    .cmp(&key)
            })
            .ok()
            .map(|position| self.materialized_views[position].2)
    }

    fn column_identity(&self, column: &Self::Column) -> Option<Self::ColumnId> {
        self.columns
            .binary_search_by(|(candidate, _, _)| candidate.as_ref().cmp(column))
            .ok()
            .map(|position| self.columns[position].2)
    }

    fn table_by_identity(&self, identity: Self::RelationId) -> Option<&Self::Table> {
        match self.relation_slot(identity)? {
            RelationSlot::Table(position) => Some(self.tables[position].0.as_ref()),
            RelationSlot::ForeignTable(_)
            | RelationSlot::View(_)
            | RelationSlot::MaterializedView(_)
            | RelationSlot::Sequence(_) => None,
        }
    }

    fn foreign_table_by_identity(&self, identity: Self::RelationId) -> Option<&Self::Table> {
        match self.relation_slot(identity)? {
            RelationSlot::ForeignTable(position) => Some(self.foreign_tables[position].0.as_ref()),
            RelationSlot::Table(_)
            | RelationSlot::View(_)
            | RelationSlot::MaterializedView(_)
            | RelationSlot::Sequence(_) => None,
        }
    }

    fn view_by_identity(&self, identity: Self::RelationId) -> Option<&Self::View> {
        match self.relation_slot(identity)? {
            RelationSlot::View(position) => Some(self.views[position].0.as_ref()),
            RelationSlot::Table(_)
            | RelationSlot::ForeignTable(_)
            | RelationSlot::MaterializedView(_)
            | RelationSlot::Sequence(_) => None,
        }
    }

    fn materialized_view_by_identity(
        &self,
        identity: Self::RelationId,
    ) -> Option<&Self::MaterializedView> {
        match self.relation_slot(identity)? {
            RelationSlot::MaterializedView(position) => {
                Some(self.materialized_views[position].0.as_ref())
            }
            RelationSlot::Table(_)
            | RelationSlot::ForeignTable(_)
            | RelationSlot::View(_)
            | RelationSlot::Sequence(_) => None,
        }
    }

    fn column_by_identity(&self, identity: Self::ColumnId) -> Option<&Self::Column> {
        self.column_identities
            .binary_search_by_key(&identity, |(held, _)| *held)
            .ok()
            .map(|index| self.columns[self.column_identities[index].1].0.as_ref())
    }

    fn resolve_target_table(
        &self,
        target: TargetName<'_>,
        case: IdentifierCase,
    ) -> Result<Option<&Self::Table>, LookupError> {
        self.resolve_relation_on_path(
            &target,
            || self.search_path(),
            case,
            Self::probed_tables,
            render_table_candidate,
        )
    }

    fn resolve_target_relation_on_path<S: AsRef<str>>(
        &self,
        target: TargetName<'_>,
        search_path: &[(S, bool)],
        case: IdentifierCase,
    ) -> Result<Option<Relation<'_, Self>>, LookupError> {
        self.resolve_relation_on_path_any(
            &target,
            || search_path.iter().map(|(schema, quoted)| (schema.as_ref(), *quoted)),
            case,
        )
    }

    fn resolve_target_foreign_table(
        &self,
        target: TargetName<'_>,
        case: IdentifierCase,
    ) -> Result<Option<&Self::Table>, LookupError> {
        self.resolve_relation_on_path(
            &target,
            || self.search_path(),
            case,
            Self::probed_foreign_tables,
            render_table_candidate,
        )
    }

    fn resolve_target_view(
        &self,
        target: TargetName<'_>,
        case: IdentifierCase,
    ) -> Result<Option<&Self::View>, LookupError> {
        self.resolve_relation_on_path(
            &target,
            || self.search_path(),
            case,
            Self::probed_views,
            render_view_candidate,
        )
    }

    fn resolve_target_materialized_view(
        &self,
        target: TargetName<'_>,
        case: IdentifierCase,
    ) -> Result<Option<&Self::MaterializedView>, LookupError> {
        self.resolve_relation_on_path(
            &target,
            || self.search_path(),
            case,
            Self::probed_materialized_views,
            render_view_candidate,
        )
    }

    fn resolve_target_relation(
        &self,
        target: TargetName<'_>,
        case: IdentifierCase,
    ) -> Result<Option<Relation<'_, Self>>, LookupError> {
        self.resolve_relation_on_path_any(&target, || self.search_path(), case)
    }

    fn resolve_bound_relation(
        &self,
        target: TargetName<'_>,
    ) -> Result<Option<Relation<'_, Self>>, LookupError> {
        let probe = IndexProbe::new(self.namespaces(), &target, self.identifier_case, None);
        self.resolve_probed_relation(&probe, &target)
    }

    fn resolve_target_sequence(
        &self,
        target: TargetName<'_>,
        case: IdentifierCase,
    ) -> Result<Option<&Self::Sequence>, LookupError> {
        self.resolve_relation_on_path(
            &target,
            || self.search_path(),
            case,
            Self::probed_sequences,
            render_sequence_candidate,
        )
    }

    fn table_by_target(
        &self,
        target: TargetName<'_>,
        case: IdentifierCase,
    ) -> Result<Option<&Self::Table>, LookupError> {
        self.resolve_target_table_strict(&target, case)
    }

    fn foreign_table_by_target(
        &self,
        target: TargetName<'_>,
        case: IdentifierCase,
    ) -> Result<Option<&Self::Table>, LookupError> {
        let probe = IndexProbe::new(self.namespaces(), &target, case, None);
        resolve_target_from_candidates(
            crate::impls::SqlparserDialect::for_error_names(self.dialect()),
            &target,
            &self.probed_foreign_tables(&probe),
        )
    }

    fn view_by_target(
        &self,
        target: TargetName<'_>,
        case: IdentifierCase,
    ) -> Result<Option<&Self::View>, LookupError> {
        let probe = IndexProbe::new(self.namespaces(), &target, case, None);
        resolve_one_relation(
            crate::impls::SqlparserDialect::for_error_names(self.dialect()),
            &target,
            &self.probed_views(&probe),
            render_view_candidate,
        )
    }

    fn materialized_view_by_target(
        &self,
        target: TargetName<'_>,
        case: IdentifierCase,
    ) -> Result<Option<&Self::MaterializedView>, LookupError> {
        let probe = IndexProbe::new(self.namespaces(), &target, case, None);
        resolve_one_relation(
            crate::impls::SqlparserDialect::for_error_names(self.dialect()),
            &target,
            &self.probed_materialized_views(&probe),
            render_view_candidate,
        )
    }

    fn sequence_by_target(
        &self,
        target: TargetName<'_>,
        case: IdentifierCase,
    ) -> Result<Option<&Self::Sequence>, LookupError> {
        let probe = IndexProbe::new(self.namespaces(), &target, case, None);
        resolve_one_relation(
            crate::impls::SqlparserDialect::for_error_names(self.dialect()),
            &target,
            &self.probed_sequences(&probe),
            render_sequence_candidate,
        )
    }

    fn function_by_target(
        &self,
        target: TargetName<'_>,
        case: IdentifierCase,
    ) -> Result<Option<&Self::Function>, LookupError> {
        let probe = IndexProbe::new(self.namespaces(), &target, case, None);
        resolve_one_function(
            &target,
            &self.probed_functions(probe).collect::<Vec<_>>(),
            crate::impls::SqlparserDialect::for_error_names(self.dialect()),
        )
    }

    fn table_by_id(&self, table_id: usize) -> Option<&Self::Table> {
        self.tables.get(table_id).map(|(table, _, _)| table.as_ref())
    }

    #[inline]
    fn tables(&self) -> impl Iterator<Item = &Self::Table> {
        self.tables.iter().map(|(table, _, _)| table.as_ref())
    }

    #[inline]
    fn triggers(&self) -> impl Iterator<Item = &Self::Trigger> {
        self.triggers.iter().map(|(trigger, _)| trigger.as_ref())
    }

    #[inline]
    fn rules(&self) -> impl Iterator<Item = &Self::Rule> {
        self.rules.iter().map(|(rule, _)| rule.as_ref())
    }

    #[inline]
    fn extensions(&self) -> impl Iterator<Item = &Self::Extension> {
        self.extensions.iter().map(|(extension, _)| extension.as_ref())
    }

    #[inline]
    fn domains(&self) -> impl Iterator<Item = &Self::Domain> {
        self.domains.iter().map(|(domain, _)| domain.as_ref())
    }

    #[inline]
    fn user_defined_types(&self) -> impl Iterator<Item = &Self::UserDefinedType> {
        self.user_defined_types.iter().map(|(type_, _)| type_.as_ref())
    }

    #[inline]
    fn indexes(&self) -> impl Iterator<Item = &Self::Index> {
        self.indices.iter().map(|(index, _)| index.as_ref())
    }

    #[inline]
    fn materialized_view_indexes(&self) -> impl Iterator<Item = &Self::MaterializedViewIndex> {
        self.materialized_view_indices.iter().map(|(index, _)| index.as_ref())
    }

    #[inline]
    fn functions(&self) -> impl Iterator<Item = &Self::Function> {
        self.functions
            .iter()
            .chain(self.builtins.functions())
            .map(|(function, _)| function.as_ref())
    }

    fn functions_named<'db>(&'db self, name: &str) -> impl Iterator<Item = &'db Self::Function> {
        self.functions
            .iter()
            .filter(move |(function, _)| {
                IdentifierCase::Folded.identifiers_match(function.name(), false, name, false)
            })
            .chain(self.builtins.named(name))
            .map(|(function, _)| function.as_ref())
    }

    fn function_by_stored_identity(
        &self,
        schema: Option<&str>,
        name: &str,
    ) -> Result<Option<&Self::Function>, LookupError> {
        // One bucket holds both spellings of the default schema, so the probe
        // narrows by name and the comparison decides the identity.
        let candidates: Vec<&P::Function> = self
            .indexed_functions(&stored_identity_key(self.namespaces(), schema, name))
            .filter(|function| function_has_stored_identity(*function, schema, name))
            .collect();
        resolve_one_function(
            &TargetName::new(name, true),
            &candidates,
            crate::impls::SqlparserDialect::for_error_names(self.dialect()),
        )
    }

    fn resolve_target_function(
        &self,
        target: TargetName<'_>,
        case: IdentifierCase,
    ) -> Result<Option<&Self::Function>, LookupError> {
        self.resolve_target_function_on_path(&target, case)
    }

    fn policies(&self) -> impl Iterator<Item = &Self::Policy> {
        self.policies.iter().map(|(p, _)| p.as_ref())
    }

    fn roles(&self) -> impl Iterator<Item = &Self::Role> {
        self.roles.iter().map(|(r, _)| r.as_ref())
    }

    fn role_memberships(&self) -> impl Iterator<Item = &Self::RoleMembership> {
        self.role_memberships.iter().map(|(membership, _)| membership.as_ref())
    }

    fn role_settings(&self) -> impl Iterator<Item = &RoleSetting> {
        self.role_settings.iter()
    }

    fn table_grants(&self) -> impl Iterator<Item = &Self::TableGrant> {
        self.table_grants.iter().map(|(g, _)| g.as_ref())
    }

    fn column_grants(&self) -> impl Iterator<Item = &Self::ColumnGrant> {
        self.column_grants.iter().map(|(g, _)| g.as_ref())
    }

    fn schemas(&self) -> impl Iterator<Item = &Self::Schema> {
        self.schemas.iter().map(|(s, _)| s.as_ref())
    }
}

/// How a lookup reaches the index, and which of the relations it reaches the
/// lookup then accepts.
///
/// The index is keyed by PostgreSQL's rule, so a folding lookup probes the
/// folded key and follows the aliases each stored object registered under its
/// own folded key. PostgreSQL's rule cuts a name to 63 bytes, so a bucket can
/// hold relations whose full names differ, and a folding or exact lookup
/// keeps only the candidates whose stored key it compares equal to.
struct IndexProbe {
    /// Key whose bucket, with `aliases` when they are consulted, holds every
    /// candidate.
    key: RelationKey,
    /// Whether the folded aliases of `key` are consulted.
    aliases: bool,
    /// Comparison the lookup states.
    case: IdentifierCase,
    /// Stored key a candidate of an exact lookup must equal.
    exact: Option<RelationKey>,
}

/// Case the index is probed under for a lookup comparing under `case`.
fn probing_case(case: IdentifierCase) -> IdentifierCase {
    match case {
        IdentifierCase::AsWritten => IdentifierCase::AsWritten,
        IdentifierCase::Folded | IdentifierCase::Exact => IdentifierCase::Folded,
    }
}

impl IndexProbe {
    /// Probe for `target` under `case`, aimed at `entry` when the search path
    /// supplies the schema rather than the target's own qualifier.
    fn new(
        namespaces: Namespaces,
        target: &TargetName<'_>,
        case: IdentifierCase,
        entry: Option<(&str, bool)>,
    ) -> Self {
        let name = |under: IdentifierCase| {
            under.compared_form(target.name(), target.name_is_quoted()).into_owned()
        };
        let schema = |under: IdentifierCase| {
            match entry {
                Some((entry, quoted)) => under.compared_form(entry, quoted).into_owned(),
                None => {
                    target.schema().map_or_else(
                        || String::from(namespaces.default_schema()),
                        |schema| {
                            under.compared_form(schema, target.schema_is_quoted()).into_owned()
                        },
                    )
                }
            }
        };
        let probing = probing_case(case);
        Self {
            key: RelationKey { schema: schema(probing), name: name(probing) },
            aliases: case != IdentifierCase::AsWritten,
            case,
            exact: (case == IdentifierCase::Exact).then(|| {
                RelationKey {
                    schema: schema(IdentifierCase::Exact),
                    name: name(IdentifierCase::Exact),
                }
            }),
        }
    }

    /// Whether a relation whose stored key under a case is `stored` is one
    /// this probe accepts.
    fn accepts(&self, stored: impl FnOnce(IdentifierCase) -> RelationKey) -> bool {
        match self.case {
            IdentifierCase::AsWritten => true,
            IdentifierCase::Folded => stored(IdentifierCase::Folded) == self.key,
            IdentifierCase::Exact => {
                self.exact.as_ref().is_some_and(|exact| stored(IdentifierCase::Exact) == *exact)
            }
        }
    }
}

impl<P: SchemaProfile> GenericDB<P> {
    /// Slots of every relation whose stored identity equals `key`.
    fn indexed_relation_slots(&self, key: &RelationKey) -> &[RelationSlot] {
        self.relation_index.get(key).map_or(&[][..], Vec::as_slice)
    }

    /// Slots a probe reaches, its own bucket first and its folded aliases
    /// after, in storage order within each.
    fn probed_relation_slots<'db>(
        &'db self,
        probe: &IndexProbe,
    ) -> impl Iterator<Item = &'db RelationSlot> {
        let aliases: &[RelationKey] = if probe.aliases {
            self.folded_relation_index.get(&probe.key).map_or(&[][..], Vec::as_slice)
        } else {
            &[]
        };
        self.indexed_relation_slots(&probe.key)
            .iter()
            .chain(aliases.iter().flat_map(|key| self.indexed_relation_slots(key)))
    }

    /// Tables a probe accepts, in storage order.
    fn probed_tables<'db>(&'db self, probe: &IndexProbe) -> Vec<&'db P::Table> {
        self.probed_table_pool(probe, |slot| {
            match slot {
                RelationSlot::Table(position) => self.tables.get(position),
                RelationSlot::ForeignTable(_)
                | RelationSlot::View(_)
                | RelationSlot::MaterializedView(_)
                | RelationSlot::Sequence(_) => None,
            }
        })
    }

    /// Foreign tables a probe accepts, in storage order.
    fn probed_foreign_tables<'db>(&'db self, probe: &IndexProbe) -> Vec<&'db P::Table> {
        self.probed_table_pool(probe, |slot| {
            match slot {
                RelationSlot::ForeignTable(position) => self.foreign_tables.get(position),
                RelationSlot::Table(_)
                | RelationSlot::View(_)
                | RelationSlot::MaterializedView(_)
                | RelationSlot::Sequence(_) => None,
            }
        })
    }

    /// The table nodes a probe accepts among the slots `stored` keeps, in
    /// storage order.
    fn probed_table_pool<'db>(
        &'db self,
        probe: &IndexProbe,
        stored: impl Fn(RelationSlot) -> Option<&'db Identified<P::Table, RelationIdentity>>,
    ) -> Vec<&'db P::Table> {
        self.probed_relation_slots(probe)
            .filter_map(|slot| stored(*slot))
            .map(|(table, _, _)| table.as_ref())
            .filter(|table| probe.accepts(|case| stored_table_key(self.namespaces(), *table, case)))
            .collect()
    }

    /// Plain views a probe accepts, in storage order.
    fn probed_views<'db>(&'db self, probe: &IndexProbe) -> Vec<&'db P::View> {
        self.probed_relation_slots(probe)
            .filter_map(|slot| {
                match slot {
                    RelationSlot::View(position) => self.views.get(*position),
                    RelationSlot::Table(_)
                    | RelationSlot::ForeignTable(_)
                    | RelationSlot::MaterializedView(_)
                    | RelationSlot::Sequence(_) => None,
                }
            })
            .map(|(view, _, _)| view.as_ref())
            .filter(|view| probe.accepts(|case| stored_view_key(self.namespaces(), *view, case)))
            .collect()
    }

    /// Materialized views a probe accepts, in storage order.
    fn probed_materialized_views<'db>(
        &'db self,
        probe: &IndexProbe,
    ) -> Vec<&'db P::MaterializedView> {
        self.probed_relation_slots(probe)
            .filter_map(|slot| {
                match slot {
                    RelationSlot::MaterializedView(position) => {
                        self.materialized_views.get(*position)
                    }
                    RelationSlot::Table(_)
                    | RelationSlot::ForeignTable(_)
                    | RelationSlot::View(_)
                    | RelationSlot::Sequence(_) => None,
                }
            })
            .map(|(view, _, _)| view.as_ref())
            .filter(|view| probe.accepts(|case| stored_view_key(self.namespaces(), *view, case)))
            .collect()
    }

    /// Sequences a probe accepts, in storage order.
    fn probed_sequences<'db>(&'db self, probe: &IndexProbe) -> Vec<&'db P::Sequence> {
        self.probed_relation_slots(probe)
            .filter_map(|slot| {
                match slot {
                    RelationSlot::Sequence(position) => self.sequences.get(*position),
                    RelationSlot::Table(_)
                    | RelationSlot::ForeignTable(_)
                    | RelationSlot::View(_)
                    | RelationSlot::MaterializedView(_) => None,
                }
            })
            .map(|(sequence, _)| sequence.as_ref())
            .filter(|sequence| {
                probe.accepts(|case| stored_sequence_key(self.namespaces(), *sequence, case))
            })
            .collect()
    }

    /// Whether any relation of any kind answers a probe.
    ///
    /// Tables, foreign tables, views, materialized views and sequences share
    /// one pool of names, so a schema holding the name under any kind ends a
    /// search-path walk, as PostgreSQL's own name resolution does.
    fn probed_name_is_taken(&self, probe: &IndexProbe) -> bool {
        self.probed_relation_slots(probe).any(|slot| {
            match slot {
                RelationSlot::Table(position) => {
                    self.tables.get(*position).is_some_and(|(table, _, _)| {
                        probe.accepts(|case| {
                            stored_table_key(self.namespaces(), table.as_ref(), case)
                        })
                    })
                }
                RelationSlot::ForeignTable(position) => {
                    self.foreign_tables.get(*position).is_some_and(|(table, _, _)| {
                        probe.accepts(|case| {
                            stored_table_key(self.namespaces(), table.as_ref(), case)
                        })
                    })
                }
                RelationSlot::View(position) => {
                    self.views.get(*position).is_some_and(|(view, _, _)| {
                        probe
                            .accepts(|case| stored_view_key(self.namespaces(), view.as_ref(), case))
                    })
                }
                RelationSlot::MaterializedView(position) => {
                    self.materialized_views.get(*position).is_some_and(|(view, _, _)| {
                        probe
                            .accepts(|case| stored_view_key(self.namespaces(), view.as_ref(), case))
                    })
                }
                RelationSlot::Sequence(position) => {
                    self.sequences.get(*position).is_some_and(|(sequence, _)| {
                        probe.accepts(|case| {
                            stored_sequence_key(self.namespaces(), sequence.as_ref(), case)
                        })
                    })
                }
            }
        })
    }

    /// Functions whose stored identity equals `key`, the database's own in
    /// storage order before the provided ones.
    pub(super) fn indexed_functions<'db, 'key>(
        &'db self,
        key: &'key RelationKey,
    ) -> impl Iterator<Item = &'db P::Function> + use<'db, 'key, P> {
        self.function_index
            .get(key)
            .map_or(&[][..], Vec::as_slice)
            .iter()
            .filter_map(|position| self.functions.get(*position))
            .chain(self.builtins.keyed(key, false))
            .map(|(function, _)| function.as_ref())
    }

    /// Functions a probe accepts, the database's own in storage order before
    /// the provided ones.
    fn probed_functions(
        &self,
        probe: IndexProbe,
    ) -> impl Iterator<Item = &P::Function> + use<'_, P> {
        let aliases: &[RelationKey] = if probe.aliases {
            self.folded_function_index.get(&probe.key).map_or(&[][..], Vec::as_slice)
        } else {
            &[]
        };
        let own = move |key: &RelationKey| {
            self.function_index
                .get(key)
                .map_or(&[][..], Vec::as_slice)
                .iter()
                .filter_map(move |position| self.functions.get(*position))
        };
        let namespaces = self.namespaces();
        own(&probe.key)
            .chain(aliases.iter().flat_map(own))
            .chain(self.builtins.keyed(&probe.key, probe.aliases))
            .map(|(function, _)| function.as_ref())
            .filter(move |function| {
                probe.accepts(|case| stored_function_key(namespaces, *function, case))
            })
    }

    /// Functions stored under the identity `target` names when compared
    /// under `case`, every overload of the name, the database's own before
    /// the provided ones.
    ///
    /// An unqualified `target` names the default schema, with no walk of
    /// the search path.
    pub(crate) fn functions_by_target<'db>(
        &'db self,
        target: &TargetName<'_>,
        case: IdentifierCase,
    ) -> impl Iterator<Item = &'db P::Function> + use<'db, P> {
        self.probed_functions(IndexProbe::new(self.namespaces(), target, case, None))
    }

    /// Resolves a written function reference through the index, walking
    /// `pg_catalog` and then the search path for an unqualified name.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::AmbiguousFunctionLookup`] when the name carries
    /// several declarations in the schema that wins.
    fn resolve_target_function_on_path(
        &self,
        target: &TargetName<'_>,
        case: IdentifierCase,
    ) -> Result<Option<&P::Function>, LookupError> {
        if target.schema().is_some() {
            let probe = IndexProbe::new(self.namespaces(), target, case, None);
            return resolve_one_function(
                target,
                &self.probed_functions(probe).collect::<Vec<_>>(),
                crate::impls::SqlparserDialect::for_error_names(self.dialect()),
            );
        }

        let path = || self.search_path.iter().map(|(schema, quoted)| (schema.as_str(), *quoted));
        for entry in function_search_path(path) {
            let probe = IndexProbe::new(self.namespaces(), target, case, Some(entry));
            let candidates: Vec<_> = self.probed_functions(probe).collect();
            if !candidates.is_empty() {
                return resolve_one_function(
                    target,
                    &candidates,
                    crate::impls::SqlparserDialect::for_error_names(self.dialect()),
                );
            }
        }

        Ok(None)
    }

    /// Tables whose stored identity equals `key`, in storage order.
    pub(super) fn indexed_tables(&self, key: &RelationKey) -> impl Iterator<Item = &P::Table> {
        self.indexed_relation_slots(key)
            .iter()
            .filter_map(|slot| {
                match slot {
                    RelationSlot::Table(position) => self.tables.get(*position),
                    RelationSlot::ForeignTable(_)
                    | RelationSlot::View(_)
                    | RelationSlot::MaterializedView(_)
                    | RelationSlot::Sequence(_) => None,
                }
            })
            .map(|(table, _, _)| table.as_ref())
    }

    /// The slot of the relation holding `identity`, of whichever kind.
    fn relation_slot(&self, identity: RelationIdentity) -> Option<RelationSlot> {
        self.relation_identities
            .binary_search_by_key(&identity, |(held, _)| *held)
            .ok()
            .map(|index| self.relation_identities[index].1)
    }

    /// Resolves a written target against the index, ignoring any search path.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::AmbiguousTableLookup`] when the name matches
    /// more than one table.
    pub(super) fn resolve_target_table_strict(
        &self,
        target: &TargetName<'_>,
        case: IdentifierCase,
    ) -> Result<Option<&P::Table>, LookupError> {
        let probe = IndexProbe::new(self.namespaces(), target, case, None);
        resolve_target_from_candidates(
            crate::impls::SqlparserDialect::for_error_names(self.dialect()),
            target,
            &self.probed_tables(&probe),
        )
    }

    /// Resolves a written target to one relation of a kind, walking
    /// `search_path` for an unqualified name, with the temporary schema first
    /// unless the path names it.
    fn resolve_relation_on_path<'db, 'path, R, I>(
        &'db self,
        target: &TargetName<'_>,
        search_path: impl Fn() -> I,
        case: IdentifierCase,
        candidates_of: impl for<'probe> Fn(&'db Self, &'probe IndexProbe) -> Vec<&'db R>,
        render: impl Fn(&R) -> String,
    ) -> Result<Option<&'db R>, LookupError>
    where
        I: Iterator<Item = (&'path str, bool)>,
    {
        if target.schema().is_some() {
            let probe = IndexProbe::new(self.namespaces(), target, case, None);
            return resolve_one_relation(
                crate::impls::SqlparserDialect::for_error_names(self.dialect()),
                target,
                &candidates_of(self, &probe),
                render,
            );
        }

        for (entry_schema, entry_quoted) in self.namespaces().relation_search_path(search_path) {
            let probe = IndexProbe::new(
                self.namespaces(),
                target,
                case,
                Some((entry_schema, entry_quoted)),
            );
            if self.probed_name_is_taken(&probe) {
                // Reported under the written name: the entry qualifier is
                // resolution machinery, not something the statement spelled.
                return resolve_one_relation(
                    crate::impls::SqlparserDialect::for_error_names(self.dialect()),
                    target,
                    &candidates_of(self, &probe),
                    render,
                );
            }
        }

        Ok(None)
    }

    /// Resolves a written target to the relation of any kind it denotes,
    /// walking `search_path` for an unqualified name exactly as a table lookup
    /// does, with the temporary schema first unless the path names it.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::AmbiguousTableLookup`] when the name matches
    /// more than one relation in the schema that wins.
    fn resolve_relation_on_path_any<'db, 'path, I>(
        &'db self,
        target: &TargetName<'_>,
        search_path: impl Fn() -> I,
        case: IdentifierCase,
    ) -> Result<Option<Relation<'db, Self>>, LookupError>
    where
        I: Iterator<Item = (&'path str, bool)>,
    {
        if target.schema().is_some() {
            let probe = IndexProbe::new(self.namespaces(), target, case, None);
            return self.resolve_probed_relation(&probe, target);
        }

        for (entry_schema, entry_quoted) in self.namespaces().relation_search_path(search_path) {
            let probe = IndexProbe::new(
                self.namespaces(),
                target,
                case,
                Some((entry_schema, entry_quoted)),
            );
            if self.probed_name_is_taken(&probe) {
                return self.resolve_probed_relation(&probe, target);
            }
        }

        Ok(None)
    }

    /// Resolves the relation a probe answers, of whichever kind holds it.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::AmbiguousTableLookup`] when the name matches
    /// more than one relation, reported under the stored name.
    fn resolve_probed_relation<'db>(
        &'db self,
        probe: &IndexProbe,
        target: &TargetName<'_>,
    ) -> Result<Option<Relation<'db, Self>>, LookupError> {
        let mut candidates: Vec<Relation<'db, Self>> = self
            .probed_tables(probe)
            .into_iter()
            .map(Relation::Table)
            .chain(self.probed_foreign_tables(probe).into_iter().map(Relation::ForeignTable))
            .chain(self.probed_views(probe).into_iter().map(Relation::View))
            .chain(
                self.probed_materialized_views(probe).into_iter().map(Relation::MaterializedView),
            )
            .chain(self.probed_sequences(probe).into_iter().map(Relation::Sequence))
            .collect();
        if candidates.len() > 1 {
            let mut rendered: Vec<String> = candidates.iter().map(render_relation).collect();
            rendered.sort_unstable();
            rendered.dedup();
            return Err(LookupError::AmbiguousTableLookup {
                object_name: crate::impls::SqlparserDialect::for_error_names(self.dialect())
                    .stored_target_name(target),
                candidates: rendered,
                site: crate::errors::AmbiguousLookupSite::Relation,
            });
        }
        Ok(candidates.pop())
    }
}
