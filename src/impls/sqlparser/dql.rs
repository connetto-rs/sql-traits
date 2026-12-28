//! Implementation of [`DQLLike`] for sqlparser's `Query` node.
//!
//! The `FROM` scope of a query's outer `SELECT` resolves each base-table
//! relation and derives the output columns of CTE references and derived
//! subqueries from their own definitions, since the projection that produces
//! them sits in the same statement. `projection_source_table` then resolves
//! each projected item to the base table it comes from. A derived relation
//! only feeds that row-identity answer when its body preserves row identity
//! (no grouping, deduplication, or window filtering), so a consumer
//! re-executing rows against the source table is never handed a computed or
//! collapsed row. It is deliberately strict: anything it cannot prove comes
//! from a single base table yields `Ok(None)`, and a table function, an
//! unresolvable name, or a body whose columns cannot be enumerated (a
//! projection item whose name is not modeled, a nested join) stays opaque.

use alloc::{
    borrow::ToOwned,
    collections::BTreeMap,
    format,
    string::{String, ToString},
    vec,
    vec::Vec,
};
use core::{mem, ops::ControlFlow, ptr, slice};

use sqlparser::ast::{
    AccessExpr, CaseWhen, ConnectByKind, Cte, DictionaryField, Distinct, Expr, ExprWithAlias,
    Function, FunctionArg, FunctionArgExpr, FunctionArgumentClause, FunctionArguments, GroupByExpr,
    Ident, InTarget, Join, JoinConstraint, JoinOperator, JsonPathElem, LimitClause, MapEntry,
    Measure, NamedWindowExpr, ObjectName, OrderBy, OrderByExpr, OrderByKind, PipeOperator,
    PivotValueSource, Query, Select, SelectItem, SelectItemQualifiedWildcardKind, SetExpr,
    SetOperator, SetQuantifier, Statement, Subscript, SymbolDefinition, TableAlias,
    TableAliasColumnDef, TableFactor, TableFunctionArgs, TableInheritance, TableSample,
    TableSampleKind, TableVersion, TableWithJoins, TopQuantity, Values, Visitor,
    WildcardAdditionalOptions, WindowFrameBound, WindowSpec, WindowType, With,
    XmlNamespaceDefinition, XmlPassingClause, XmlTableColumn, XmlTableColumnOption,
};

use crate::{
    errors::{JoinSide, LookupError},
    structs::{IdentifierCase, TargetName},
    traits::{ColumnLike, DQLLike, DatabaseLike, FunctionLike, Relation, TableLike, ViewLike},
    utils::{
        call_sites::call_reaches,
        figured_names::figured_output_name,
        object_name::{
            Namespaces, PG_CATALOG, Qualifier, object_name_last_part, qualifier_of,
            render_table_candidate, resolve_bound_table_or_foreign_table,
            resolve_relation_object_name, target_name_from_object_name, target_name_of_view,
        },
        walk::walk,
    },
};

pub(crate) mod call_nodes;
pub(crate) mod definition_graph;
mod function_results;
pub(crate) mod modifying;
pub(crate) mod scoped_roots;

use definition_graph::{AstRef, DefinitionDerivation, ScopeCursor, StoredQuery};
use function_results::{ResultColumnType, collect_function_call};

/// A view whose definition is being derived right now.
///
/// A `FROM` reference reaching one of these is a cycle, which PostgreSQL
/// accepts at creation and only refuses when the view is read, so the model
/// has to terminate on it rather than assume it cannot happen. The reference
/// stays opaque, exactly as a recursive CTE's self-reference does.
#[derive(Clone)]
enum DerivingView<'db, DB: DatabaseLike> {
    /// A plain view.
    Plain(&'db DB::View),
    /// A materialized view.
    Materialized(&'db DB::MaterializedView),
}

impl<DB: DatabaseLike> Copy for DerivingView<'_, DB> {}

impl<DB: DatabaseLike> DerivingView<'_, DB> {
    /// Whether both name the same recorded view.
    ///
    /// Compared by identity rather than by name, since a view's address in the
    /// database it was read from is what makes it that view.
    fn is(self, other: Self) -> bool {
        match (self, other) {
            (Self::Plain(left), Self::Plain(right)) => core::ptr::eq(left, right),
            (Self::Materialized(left), Self::Materialized(right)) => core::ptr::eq(left, right),
            _ => false,
        }
    }

    /// Where the recorded view sits in memory, which [`Self::is`] compares.
    fn address(self) -> usize {
        match self {
            Self::Plain(view) => ptr::from_ref(view).addr(),
            Self::Materialized(view) => ptr::from_ref(view).addr(),
        }
    }
}

impl<'db, DB: DatabaseLike> DerivingView<'db, DB> {
    /// The view's own declared name and quoting, read the way a base
    /// table's `table_name` is.
    fn view_identity(self) -> (&'db str, bool) {
        match self {
            Self::Plain(view) => (view.view_name(), view.view_name_is_quoted()),
            Self::Materialized(view) => (view.view_name(), view.view_name_is_quoted()),
        }
    }

    /// The name of the row type the view creates.
    fn row_type(self) -> TargetName<'db> {
        match self {
            Self::Plain(view) => target_name_of_view(view),
            Self::Materialized(view) => target_name_of_view(view),
        }
    }
}

/// One view on the chain a derivation is currently inside, linked to the one
/// that reached it.
///
/// A frame lives in the stack of the call that pushed it, which outlives every
/// call it makes, so extending the chain costs nothing. Holding the chain as a
/// slice instead meant copying it to a fresh allocation for every view
/// reference a query resolves.
struct DerivingFrame<'s, 'db, DB: DatabaseLike> {
    /// The view this frame stands for.
    view: DerivingView<'db, DB>,
    /// How many frames reach it.
    depth: usize,
    /// The frame that reached it, if any.
    parent: Option<&'s DerivingFrame<'s, 'db, DB>>,
}

/// The database a derivation reads, and the views whose definitions it is
/// already inside.
#[derive(Clone)]
struct Deriving<'s, 'db, DB: DatabaseLike> {
    /// The database every relation name resolves against.
    database: &'db DB,
    /// The comparison a written relation or column name is read under: the
    /// caller's outside a view, and inside a stored view's definition the
    /// catalog's [`DatabaseLike::identifier_case`], the rule ingestion bound
    /// that definition under.
    case: IdentifierCase,
    /// The innermost view being derived right now, if any.
    views: Option<&'s DerivingFrame<'s, 'db, DB>>,
    /// Whether written relation names were bound when a stored definition
    /// was created, so they resolve with no search path.
    bound: bool,
    /// Whether a call in `FROM` reaching several functions that name the same
    /// columns outputs those columns, with opaque definitions, rather than
    /// staying opaque whole.
    overloads: bool,
}

impl<DB: DatabaseLike> Copy for Deriving<'_, '_, DB> {}

impl<'db, DB: DatabaseLike> Deriving<'_, 'db, DB> {
    /// A derivation of `database` that is inside no view, comparing written
    /// names under `case`.
    fn of(database: &'db DB, case: IdentifierCase) -> Self {
        Self { database, case, views: None, bound: false, overloads: false }
    }

    /// A derivation of a stored view definition `database` holds, reading
    /// its names as bound at creation under the catalog's comparison.
    fn stored(database: &'db DB) -> Self {
        Self {
            database,
            case: database.identifier_case(),
            views: None,
            bound: true,
            overloads: false,
        }
    }

    /// The depth of the frame deriving `view`, `None` when a reference to it
    /// closes no cycle.
    ///
    /// Walks the chain, whose length is the view nesting depth: a view appears
    /// on it at most once, since the second appearance is what this reports.
    fn deriving_depth(&self, view: DerivingView<'db, DB>) -> Option<usize> {
        let mut frame = self.views;
        while let Some(entry) = frame {
            if entry.view.is(view) {
                return Some(entry.depth);
            }
            frame = entry.parent;
        }
        None
    }

    /// The base table or foreign table a written relation name denotes here.
    ///
    /// A query handed in by a caller resolves through the session's search
    /// path. A stored view's definition was bound when the view was created,
    /// so inside one the name is read with no search path instead, which
    /// keeps it on the relation it reached then.
    fn table(&self, name: &ObjectName) -> Result<Option<&'db DB::Table>, LookupError> {
        if self.bound {
            return resolve_bound_table_or_foreign_table(name, self.database);
        }
        Ok(match resolve_relation_object_name(name, self.database, self.case)? {
            Some(Relation::Table(table) | Relation::ForeignTable(table)) => Some(table),
            _ => None,
        })
    }

    /// The plain view a written name denotes here, read the way
    /// [`Self::table`] reads a table.
    fn view(&self, target: TargetName<'_>) -> Result<Option<&'db DB::View>, LookupError> {
        if self.bound {
            self.database.view_by_target(target, self.case)
        } else {
            self.database.resolve_target_view(target, self.case)
        }
    }

    /// The materialized view a written name denotes here, read the way
    /// [`Self::table`] reads a table.
    fn materialized_view(
        &self,
        target: TargetName<'_>,
    ) -> Result<Option<&'db DB::MaterializedView>, LookupError> {
        if self.bound {
            self.database.materialized_view_by_target(target, self.case)
        } else {
            self.database.resolve_target_materialized_view(target, self.case)
        }
    }
}

/// One output column of a base relation.
struct BaseColumnRef<D: Copy> {
    name: String,
    quoted: bool,
    /// Whether a wildcard leaves the column out, as one SQLite hides.
    hidden: bool,
    definition: D,
}

type BaseColumns<D> = Vec<BaseColumnRef<D>>;

#[derive(Clone, Copy)]
struct RelationKey<'query, 'db> {
    value: AstRef<'query, 'db, str>,
    quoted: bool,
}

struct FromTableRef<'query, 'db, DB: DatabaseLike, D: Copy> {
    key: RelationKey<'query, 'db>,
    schema_key: Option<RelationKey<'query, 'db>>,
    table: &'db DB::Table,
    /// Whether the `FROM` item carries an explicit `AS` alias, so a resolved
    /// reference through it exposes the alias rather than the table's own
    /// declared name.
    has_alias: bool,
    nullable: bool,
    /// Whether the table's constraints may fail on a row the item yields
    /// that no outer join extends, as on a row the statement builds, such
    /// as a trigger's `NEW`, or on a row of a table inheriting from it.
    unconstrained: bool,
    /// Whether the item reads `table` without `ONLY` while other tables
    /// inherit from it, so its rows include theirs, which do not carry
    /// `table`'s keys.
    reads_inheritors: bool,
    entry_index: usize,
    output_columns: BaseColumns<D>,
    /// The address of the `FROM` item, see [`factor_address`].
    factor: usize,
}

impl<DB: DatabaseLike, D: Copy> FromTableRef<'_, '_, DB, D> {
    /// Whether every row the item yields is a row of `table` itself, which a
    /// null-extended join side or a read reaching inheriting tables breaks.
    fn yields_source_rows(&self) -> bool {
        !self.nullable && !self.reads_inheritors
    }

    /// The relation the item is at `index` among its scope's stored tables.
    fn local_relation(&self, index: usize) -> LocalRelation {
        LocalRelation {
            table: true,
            index,
            null_extended: self.nullable,
            constrained: !self.unconstrained && !self.reads_inheritors,
        }
    }
}

/// One output column of a derivable relation.
struct DerivedColumn<'query, 'db, DB: DatabaseLike, D: Copy> {
    name: String,
    quoted: bool,
    source: Option<&'db DB::Table>,
    definition: D,
    marker: core::marker::PhantomData<&'query ()>,
}

impl<DB: DatabaseLike, D: Copy> Clone for DerivedColumn<'_, '_, DB, D> {
    fn clone(&self) -> Self {
        Self {
            name: self.name.clone(),
            quoted: self.quoted,
            source: self.source,
            definition: self.definition,
            marker: core::marker::PhantomData,
        }
    }
}

enum OutputNameSource<'names, 'query, 'db, DB: DatabaseLike, D: Copy> {
    Columns(&'names [DerivedColumn<'query, 'db, DB, D>]),
    AliasColumns(AstRef<'query, 'db, [TableAliasColumnDef]>),
    Declared(&'names [(String, bool)]),
}

impl<'names, DB: DatabaseLike, D: Copy> OutputNameSource<'names, '_, '_, DB, D> {
    fn from_alias<'query, 'db>(
        alias: AstRef<'query, 'db, TableAlias>,
    ) -> Option<OutputNameSource<'names, 'query, 'db, DB, D>>
    where
        'query: 'names,
        'db: 'names,
    {
        (!alias.get().columns.is_empty())
            .then_some(OutputNameSource::AliasColumns(alias.map(|alias| alias.columns.as_slice())))
    }

    fn get(&self, ordinal: usize) -> Option<(String, bool)> {
        match self {
            Self::Columns(columns) => {
                columns.get(ordinal).map(|column| (column.name.clone(), column.quoted))
            }
            Self::AliasColumns(columns) => {
                columns
                    .get()
                    .get(ordinal)
                    .map(|column| (column.name.value.clone(), column.name.quote_style.is_some()))
            }
            Self::Declared(names) => names.get(ordinal).cloned(),
        }
    }
}

/// The derivable output shape of a relation.
struct DerivedShape<'query, 'db, DB: DatabaseLike, D: Copy> {
    columns: Vec<DerivedColumn<'query, 'db, DB, D>>,
    row_preserving: bool,
}

impl<DB: DatabaseLike, D: Copy> Clone for DerivedShape<'_, '_, DB, D> {
    fn clone(&self) -> Self {
        Self { columns: self.columns.clone(), row_preserving: self.row_preserving }
    }
}

/// The output shapes of the stored views a derivation has read, so a view
/// read twice is derived once.
struct ViewShapes<'query, 'db, DB: DatabaseLike, D: Copy> {
    /// The shape of each view, by its address and that of the database its
    /// names are bound in, two databases being able to share a view.
    shapes: BTreeMap<(usize, usize), Option<DerivedShape<'query, 'db, DB, D>>>,
    /// The depth of the outermost view a reference inside the view being
    /// derived closed a cycle on. The shape of a view below that depth holds
    /// only where the cycle was entered, so it is not kept.
    cycle: Option<usize>,
}

impl<DB: DatabaseLike, D: Copy> ViewShapes<'_, '_, DB, D> {
    const fn new() -> Self {
        Self { shapes: BTreeMap::new(), cycle: None }
    }

    /// Notes that a reference closed a cycle on the view at `depth`.
    fn close_cycle(&mut self, depth: usize) {
        self.cycle = Some(self.cycle.map_or(depth, |outermost| outermost.min(depth)));
    }
}

struct DerivedRelationRef<'query, 'db, DB: DatabaseLike, D: Copy> {
    key: Option<RelationKey<'query, 'db>>,
    /// The identity a resolved reference through this relation exposes. It
    /// is the alias when one was given, or the view's or CTE's own declared
    /// name when it was referenced bare, which can differ in case from `key`
    /// under a folding engine. `None` for an anonymous derived subquery.
    identity: Option<RelationKey<'query, 'db>>,
    shape: DerivedShape<'query, 'db, DB, D>,
    nullable: bool,
    entry_index: usize,
    /// What the relation's columns are read from.
    origin: RelationOrigin,
    /// The view whose rows the relation yields, `None` for one the query
    /// builds.
    view: Option<DerivingView<'db, DB>>,
}

/// What the columns of a derived relation are read from.
#[derive(Clone, Copy)]
enum RelationOrigin {
    /// The `FROM` item at this address, see [`factor_address`].
    Factor(usize),
    /// The merged columns of the join a `USING (...) AS alias` names, which
    /// no `FROM` item is.
    Merge(JoinSite),
    /// The input parameters of the function whose body is resolved.
    Parameters,
}

/// Where a `FROM` item sits in memory, which identifies it among the items
/// of the query being resolved while that query is borrowed.
fn factor_address(factor: &TableFactor) -> usize {
    core::ptr::from_ref(factor).addr()
}

/// Where a join sits in memory, on the terms of [`factor_address`].
fn join_address(join: &Join) -> usize {
    core::ptr::from_ref(join).addr()
}

/// Where a join tree, a `FROM` item with the joins it carries, sits in
/// memory, on the terms of [`factor_address`].
fn join_tree_address(tree: &TableWithJoins) -> usize {
    core::ptr::from_ref(tree).addr()
}

/// One join of a join tree, by the address of the tree, see
/// [`join_tree_address`], and the join's position among its joins.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct JoinSite {
    tree: usize,
    join: usize,
}

/// What a resolved column reference or clause key reached.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ColumnOrigin {
    /// Output column `ordinal` of the `FROM` item at address `factor`,
    /// counted before any alias column list renames it.
    Entry {
        /// The address of the `FROM` item, see [`factor_address`].
        factor: usize,
        /// The position of the column among the item's output columns.
        ordinal: usize,
    },
    /// Column `ordinal` of the columns the `USING` or `NATURAL` join `join`
    /// merged, reached unqualified or through the join's alias.
    Merged {
        /// The join whose merge the column is.
        join: JoinSite,
        /// The position of the column among the join's merged columns.
        ordinal: usize,
    },
    /// An input parameter of the function whose body holds the reference.
    Parameter,
    /// A select-list output a clause key named.
    Output,
    /// Nothing certain, because an opaque relation could have answered or the
    /// reference was ambiguous.
    Unknown,
}

/// The relation of one scope a resolved reference reached, which tells two
/// readings of one table apart.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct LocalRelation {
    /// Whether the relation reads a stored table directly, rather than
    /// through a view, a CTE, a subquery, a function or a merge.
    pub(crate) table: bool,
    /// The relation's position among the scope's stored tables when it reads
    /// one, and otherwise among its other relations.
    pub(crate) index: usize,
    /// Whether an outer join of the scope extends the relation with rows of
    /// `NULL`s.
    pub(crate) null_extended: bool,
    /// Whether the table's constraints hold on every row the relation yields.
    pub(crate) constrained: bool,
}

/// A [`LocalRelation`] and the scope holding it, which together name one
/// relation of a query.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RelationSlot {
    /// The position of the scope among the scopes of its graph.
    pub(crate) scope: usize,
    /// The relation within the scope.
    pub(crate) relation: LocalRelation,
}

struct CteShape<'query, 'db, DB: DatabaseLike, D: Copy> {
    name: RelationKey<'query, 'db>,
    shape: Option<DerivedShape<'query, 'db, DB, D>>,
}

impl<DB: DatabaseLike, D: Copy> Clone for CteShape<'_, '_, DB, D> {
    fn clone(&self) -> Self {
        Self { name: self.name, shape: self.shape.clone() }
    }
}

enum OpaqueIdentity<'query, 'db> {
    Known { key: RelationKey<'query, 'db>, schema: Option<RelationKey<'query, 'db>> },
    Anonymous,
}

struct OpaqueRelation<'query, 'db> {
    identity: OpaqueIdentity<'query, 'db>,
    entry_index: usize,
}

struct CteDependencyVisitor<'a> {
    candidates: &'a [Cte],
    shadowed: Vec<Vec<Ident>>,
    dependencies: Vec<bool>,
    case: IdentifierCase,
}

impl Visitor for CteDependencyVisitor<'_> {
    type Break = ();

    fn pre_visit_query(&mut self, query: &Query) -> ControlFlow<Self::Break> {
        self.shadowed.push(query.with.as_ref().map_or_else(Vec::new, |with| {
            with.cte_tables.iter().map(|cte| cte.alias.name.clone()).collect()
        }));
        ControlFlow::Continue(())
    }

    fn post_visit_query(&mut self, _query: &Query) -> ControlFlow<Self::Break> {
        self.shadowed.truncate(self.shadowed.len().saturating_sub(1));
        ControlFlow::Continue(())
    }

    fn pre_visit_relation(&mut self, relation: &ObjectName) -> ControlFlow<Self::Break> {
        if relation.0.len() != 1 {
            return ControlFlow::Continue(());
        }
        let Some((value, quoted)) = object_name_last_part(relation) else {
            return ControlFlow::Continue(());
        };
        if self.shadowed.iter().rev().flatten().any(|ident| {
            self.case.identifiers_match(&ident.value, ident.quote_style.is_some(), value, quoted)
        }) {
            return ControlFlow::Continue(());
        }
        if let Some(position) = self.candidates.iter().position(|cte| {
            self.case.identifiers_match(
                &cte.alias.name.value,
                cte.alias.name.quote_style.is_some(),
                value,
                quoted,
            )
        }) {
            self.dependencies[position] = true;
        }
        ControlFlow::Continue(())
    }
}

fn cte_dependencies(cte: &Cte, candidates: &[Cte], case: IdentifierCase) -> Vec<bool> {
    let mut visitor = CteDependencyVisitor {
        candidates,
        shadowed: Vec::new(),
        dependencies: vec![false; candidates.len()],
        case,
    };
    let _: ControlFlow<()> = walk(&cte.query, &mut visitor);
    visitor.dependencies
}

fn cte_reaches(adjacency: &[Vec<bool>], from: usize, target: usize) -> bool {
    let mut visited = vec![false; adjacency.len()];
    let mut pending = vec![from];
    visited[from] = true;
    while let Some(current) = pending.pop() {
        for (next, follows) in adjacency[current].iter().copied().enumerate() {
            if !follows || visited[next] {
                continue;
            }
            if next == target {
                return true;
            }
            visited[next] = true;
            pending.push(next);
        }
    }
    false
}

/// Which CTEs of `with` reach one another in a cycle, which PostgreSQL
/// refuses, and which read themselves, the recursive CTEs, in their order.
fn recursive_ctes(with: &With, case: IdentifierCase) -> (Vec<bool>, Vec<bool>) {
    let adjacency: Vec<Vec<bool>> =
        with.cte_tables.iter().map(|cte| cte_dependencies(cte, &with.cte_tables, case)).collect();
    let mutually = (0..adjacency.len())
        .map(|left| {
            (0..adjacency.len()).any(|right| {
                left != right
                    && cte_reaches(&adjacency, left, right)
                    && cte_reaches(&adjacency, right, left)
            })
        })
        .collect();
    let reading_itself =
        (0..adjacency.len()).map(|position| adjacency[position][position]).collect();
    (mutually, reading_itself)
}
/// A column name merged by a `USING` or `NATURAL` join. The merge consumed
/// the `FROM` entries from `start` up to `subsumed`, the entries of its own
/// join tree: those relations pass their exposure of the name into the
/// merged column and no longer count individually, while relations outside
/// that range collide with it, as PostgreSQL reports for a bare reference.
struct MergedName<D> {
    name: String,
    quoted: bool,
    start: usize,
    subsumed: usize,
    /// The join that merged the name.
    join: JoinSite,
    /// The position of the name among the names that join merged.
    ordinal: usize,
    /// The merged column's definition.
    definition: D,
}

/// A `USING` column the side `side` of the join at address `join` does not
/// output, though its columns could be enumerated.
struct MissingMerge {
    join: usize,
    name: String,
    quoted: bool,
    side: JoinSide,
}

/// One output position of a `FROM` item's join chain as a `*` projection
/// sees it: a base relation (index into `FromScope::bases`), a derived
/// relation (index into `FromScope::derived`), or a column merged by a
/// `USING` or `NATURAL` join.
enum WildcardEntry<D> {
    Base(usize),
    Derived(usize),
    Merged {
        name: String,
        quoted: bool,
        /// The name of the relation the value is read from, as a qualifier
        /// spells it, when one side of the join provides it.
        provider: Option<(String, bool)>,
        /// The join that merged the column.
        join: JoinSite,
        /// The position of the column among the columns that join merged.
        ordinal: usize,
        /// The merged column's definition.
        definition: D,
    },
}

struct FromScope<'query, 'db, DB: DatabaseLike, D: Copy> {
    bases: Vec<FromTableRef<'query, 'db, DB, D>>,
    derived: Vec<DerivedRelationRef<'query, 'db, DB, D>>,
    merged: Vec<MergedName<D>>,
    wildcard_plans: Vec<Vec<WildcardEntry<D>>>,
    /// The names each `NATURAL` join merged, by the join's address, for the
    /// joins whose sides' columns could be enumerated.
    natural_merges: Vec<(usize, Vec<(String, bool)>)>,
    /// The first `USING` column of each join that a side does not output.
    missing_merges: Vec<MissingMerge>,
    opaque: Vec<OpaqueRelation<'query, 'db>>,
    from_entry_count: usize,
    unqualified_poison: bool,
    /// Whether only a reference qualified by a relation's name reaches the
    /// scope's relations, as with the `old` and `new` rows of a `RETURNING`
    /// list, so a bare column name passes it by.
    qualified_only: bool,
    /// The comparison a written column, relation or output name is read
    /// under, fixed for the whole scope at the moment it is built.
    case: IdentifierCase,
    dialect: crate::impls::SqlparserDialect,
}

impl<DB: DatabaseLike, D: Copy> FromScope<'_, '_, DB, D> {
    fn new(case: IdentifierCase, dialect: crate::impls::SqlparserDialect) -> Self {
        Self {
            bases: Vec::new(),
            derived: Vec::new(),
            merged: Vec::new(),
            wildcard_plans: Vec::new(),
            natural_merges: Vec::new(),
            missing_merges: Vec::new(),
            opaque: Vec::new(),
            from_entry_count: 0,
            unqualified_poison: false,
            qualified_only: false,
            case,
            dialect,
        }
    }

    fn has_opaque(&self) -> bool {
        self.unqualified_poison || !self.opaque.is_empty()
    }
}

trait DerivationProfile<'query, 'db, DB: DatabaseLike> {
    type Definition: Copy;
    type Scope;
    /// Where a clause is read, a scope that exists or none at all, as for the
    /// outermost query.
    type Cursor: Copy;
    /// A position in a scope that exists, which every clause of a `SELECT`
    /// is read at.
    type Location: Copy + Into<Self::Cursor>;
    type Checkpoint: Copy;

    const INDEX_NESTED_QUERIES: bool;

    fn no_parent(&self) -> Self::Cursor;
    /// The shapes of the views derived so far.
    fn view_shapes(&mut self) -> &mut ViewShapes<'query, 'db, DB, Self::Definition>;
    /// Runs `derive`, the derivation of `query`, a stored query, so that
    /// the scopes it opens are known to belong to that query.
    fn derive_stored<T>(
        &mut self,
        query: StoredQuery<'db, DB>,
        derive: impl FnOnce(&mut Self) -> T,
    ) -> T {
        let _ = query;
        derive(self)
    }
    fn begin_scope(
        &mut self,
        select: AstRef<'query, 'db, Select>,
        parent: Self::Cursor,
    ) -> Self::Scope;
    /// Opens the scope the items of `join`, a parenthesized join under an
    /// alias, resolve in, under `parent`.
    fn begin_join_scope(
        &mut self,
        join: AstRef<'query, 'db, TableFactor>,
        parent: Self::Cursor,
    ) -> Self::Scope;
    fn scope<'scope>(
        &'scope self,
        scope: &'scope Self::Scope,
    ) -> &'scope FromScope<'query, 'db, DB, Self::Definition>;
    fn scope_mut<'scope>(
        &'scope mut self,
        scope: &'scope mut Self::Scope,
    ) -> &'scope mut FromScope<'query, 'db, DB, Self::Definition>;
    fn location(&self, scope: &Self::Scope) -> Self::Location;
    fn location_of_select(&self, select: AstRef<'query, 'db, Select>) -> Option<Self::Location>;
    fn set_scope_owners_since(
        &mut self,
        checkpoint: Self::Checkpoint,
        inherited: Self::Cursor,
        owner: Self::Cursor,
    );
    fn opaque_definition(&self) -> Self::Definition;
    /// The definitions of the `width` columns of `values`, every row as
    /// wide, each column the cells the rows hold at its position read under
    /// `parent`. Every column is a node of its own, so two columns are two
    /// values even where their cells read alike.
    ///
    /// # Errors
    ///
    /// Returns the lookup errors resolving a cell runs into.
    fn values_definitions(
        &mut self,
        values: AstRef<'query, 'db, Values>,
        width: usize,
        parent: Self::Cursor,
    ) -> Result<Vec<Self::Definition>, LookupError>;
    /// The definition of a stored column, which for a column created from the
    /// query of `CREATE TABLE … AS` is that query's output.
    fn column_definition(
        &mut self,
        table: &'db DB::Table,
        column: &'db DB::Column,
        database: &'db DB,
    ) -> Self::Definition;
    fn expression_definition(
        &mut self,
        expression: AstRef<'query, 'db, Expr>,
        scope: Self::Location,
    ) -> Result<Self::Definition, LookupError>;
    /// The definitions of the columns an `unnest` in `FROM` outputs, the
    /// elements of each of `arguments` read under `scope`, then the row
    /// number `WITH ORDINALITY` adds. `None` when an argument is not shown
    /// to be an array, its calls looked up in `database`, which a profile
    /// that resolves no column never shows.
    fn unnest_definitions(
        &mut self,
        arguments: &[AstRef<'query, 'db, Expr>],
        with_ordinality: bool,
        scope: Self::Location,
        database: &'db DB,
    ) -> Result<Option<Vec<Self::Definition>>, LookupError>;
    /// The definition of a column of the result `function`, called in
    /// `FROM`, returns, its type declared by `data_type`.
    fn function_result_definition(
        &mut self,
        function: &'db DB::Function,
        data_type: ResultColumnType<'query, 'db, DB, Self::Definition, Self::Location>,
    ) -> Self::Definition;
    /// The definition of the `bigint` row number `WITH ORDINALITY` adds
    /// after the columns of a function in `FROM`.
    fn ordinality_definition(&mut self) -> Self::Definition;
    fn set_definition(
        &mut self,
        operator: SetOperator,
        quantifier: SetQuantifier,
        left: Self::Definition,
        right: Self::Definition,
    ) -> Self::Definition;
    fn recursive_definition(
        &mut self,
        anchor: Self::Definition,
        recursive: Self::Definition,
    ) -> Self::Definition;
    /// The definition of the column the join `join` merges at position
    /// `ordinal` under `name`, from the columns `left` and `right` of its
    /// two sides.
    fn merged_definition(
        &mut self,
        join: AstRef<'query, 'db, Join>,
        ordinal: usize,
        name: (&str, bool),
        left: Self::Definition,
        right: Self::Definition,
    ) -> Self::Definition;
    /// Notes that `body` is the union of a CTE that reads itself, which
    /// PostgreSQL evaluates as a recursive union.
    fn recursive_union(&mut self, body: AstRef<'query, 'db, SetExpr>) {
        let _ = body;
    }
    fn checkpoint(&self) -> Self::Checkpoint;
    /// The columns the `RETURNING` list of `statement`, a data-modifying
    /// statement a query body holds, outputs, its clauses resolved under
    /// `parent` with `cte_scope` in reach, or `None` for a profile that
    /// reads no data-modifying statement or a statement returning nothing.
    fn modifying_shape(
        &mut self,
        statement: &'query Statement,
        cte_scope: &[CteShape<'query, 'db, DB, Self::Definition>],
        deriving: Deriving<'_, 'db, DB>,
        parent: Self::Cursor,
    ) -> Result<Option<DerivedShape<'query, 'db, DB, Self::Definition>>, LookupError> {
        let _ = (statement, cte_scope, deriving, parent);
        Ok(None)
    }
}

/// The profile that finds the relations a query's `FROM` clause reads,
/// comparing every name under the catalog's
/// [`DatabaseLike::identifier_case`].
struct SourceDerivation<'query, 'db, DB: DatabaseLike> {
    case: IdentifierCase,
    dialect: crate::impls::SqlparserDialect,
    views: ViewShapes<'query, 'db, DB, ()>,
}

impl<'query, 'db, DB> DerivationProfile<'query, 'db, DB> for SourceDerivation<'query, 'db, DB>
where
    DB: DatabaseLike,
    DB::Table: 'db,
{
    type Definition = ();
    type Scope = FromScope<'query, 'db, DB, ()>;
    type Cursor = ();
    type Location = ();
    type Checkpoint = ();

    const INDEX_NESTED_QUERIES: bool = false;

    fn no_parent(&self) {}

    fn view_shapes(&mut self) -> &mut ViewShapes<'query, 'db, DB, Self::Definition> {
        &mut self.views
    }

    fn begin_scope(
        &mut self,
        _select: AstRef<'query, 'db, Select>,
        _parent: Self::Cursor,
    ) -> Self::Scope {
        FromScope::new(self.case, self.dialect)
    }

    fn begin_join_scope(
        &mut self,
        _join: AstRef<'query, 'db, TableFactor>,
        _parent: Self::Cursor,
    ) -> Self::Scope {
        FromScope::new(self.case, self.dialect)
    }

    fn scope<'scope>(
        &'scope self,
        scope: &'scope Self::Scope,
    ) -> &'scope FromScope<'query, 'db, DB, Self::Definition> {
        scope
    }

    fn scope_mut<'scope>(
        &'scope mut self,
        scope: &'scope mut Self::Scope,
    ) -> &'scope mut FromScope<'query, 'db, DB, Self::Definition> {
        scope
    }

    fn location(&self, _scope: &Self::Scope) {}

    fn location_of_select(&self, _select: AstRef<'query, 'db, Select>) -> Option<Self::Location> {
        None
    }

    fn set_scope_owners_since(
        &mut self,
        _checkpoint: Self::Checkpoint,
        _inherited: Self::Cursor,
        _owner: Self::Cursor,
    ) {
    }

    fn opaque_definition(&self) {}

    fn values_definitions(
        &mut self,
        _values: AstRef<'query, 'db, Values>,
        width: usize,
        _parent: Self::Cursor,
    ) -> Result<Vec<Self::Definition>, LookupError> {
        Ok(vec![(); width])
    }

    fn column_definition(
        &mut self,
        _table: &'db DB::Table,
        _column: &'db DB::Column,
        _database: &'db DB,
    ) {
    }

    fn expression_definition(
        &mut self,
        _expression: AstRef<'query, 'db, Expr>,
        _scope: Self::Location,
    ) -> Result<Self::Definition, LookupError> {
        Ok(())
    }

    fn unnest_definitions(
        &mut self,
        _arguments: &[AstRef<'query, 'db, Expr>],
        _with_ordinality: bool,
        _scope: Self::Location,
        _database: &'db DB,
    ) -> Result<Option<Vec<Self::Definition>>, LookupError> {
        Ok(None)
    }

    fn function_result_definition(
        &mut self,
        _function: &'db DB::Function,
        _data_type: ResultColumnType<'query, 'db, DB, Self::Definition, Self::Location>,
    ) {
    }

    fn ordinality_definition(&mut self) {}

    fn set_definition(
        &mut self,
        _operator: SetOperator,
        _quantifier: SetQuantifier,
        _left: Self::Definition,
        _right: Self::Definition,
    ) {
    }

    fn recursive_definition(&mut self, _anchor: Self::Definition, _recursive: Self::Definition) {}

    fn merged_definition(
        &mut self,
        _join: AstRef<'query, 'db, Join>,
        _ordinal: usize,
        _name: (&str, bool),
        _left: Self::Definition,
        _right: Self::Definition,
    ) {
    }

    fn checkpoint(&self) {}
}

enum RelationContribution<'query, 'db, DB: DatabaseLike, D: Copy> {
    Base(FromTableRef<'query, 'db, DB, D>),
    Derived(DerivedRelationRef<'query, 'db, DB, D>),
    Opaque(OpaqueIdentity<'query, 'db>),
}

/// What one `FROM` factor contributes: the output names it exposes and the
/// wildcard plan entry naming what it pushed.
struct FactorContribution<'query, 'db, DB: DatabaseLike, D: Copy> {
    relation: RelationContribution<'query, 'db, DB, D>,
    names: Option<Vec<(String, bool)>>,
}

type FactorOutput<D> = (Vec<(String, bool)>, Vec<WildcardEntry<D>>);

fn append_factor<'query, 'db, DB, P>(
    profile: &mut P,
    scope: &mut P::Scope,
    contribution: FactorContribution<'query, 'db, DB, P::Definition>,
) -> Option<FactorOutput<P::Definition>>
where
    DB: DatabaseLike,
    P: DerivationProfile<'query, 'db, DB>,
{
    let data = profile.scope_mut(scope);
    let entry_index = data.from_entry_count;
    data.from_entry_count += 1;
    let entry = match contribution.relation {
        RelationContribution::Base(mut relation) => {
            relation.entry_index = entry_index;
            let entry = WildcardEntry::Base(data.bases.len());
            data.bases.push(relation);
            Some(entry)
        }
        RelationContribution::Derived(mut relation) => {
            relation.entry_index = entry_index;
            let entry = WildcardEntry::Derived(data.derived.len());
            data.derived.push(relation);
            Some(entry)
        }
        RelationContribution::Opaque(identity) => {
            data.opaque.push(OpaqueRelation { identity, entry_index });
            None
        }
    };
    contribution.names.map(|names| (names, entry.into_iter().collect()))
}

fn collect_source_from_clause<'query, 'db, DB: DatabaseLike>(
    query: &'query Query,
    database: &'db DB,
) -> Result<Option<FromScope<'query, 'db, DB, ()>>, LookupError> {
    let SetExpr::Select(select) = query.body.as_ref() else {
        return Ok(None);
    };
    let case = database.identifier_case();
    let deriving = Deriving::of(database, case);
    let mut profile = SourceDerivation {
        case,
        dialect: crate::impls::SqlparserDialect::for_error_names(database.dialect()),
        views: ViewShapes::new(),
    };
    let parent = ();
    let cte_scope = match &query.with {
        Some(with) => derive_cte_shapes(AstRef::Query(with), &[], deriving, parent, &mut profile)?,
        None => Vec::new(),
    };
    collect_select_from(AstRef::Query(select), &cte_scope, deriving, parent, &mut profile).map(Some)
}

fn collect_select_from<'query, 'db, DB, P>(
    select: AstRef<'query, 'db, Select>,
    cte_scope: &[CteShape<'query, 'db, DB, P::Definition>],
    deriving: Deriving<'_, 'db, DB>,
    parent: P::Cursor,
    profile: &mut P,
) -> Result<P::Scope, LookupError>
where
    DB: DatabaseLike,
    P: DerivationProfile<'query, 'db, DB>,
{
    let mut scope = profile.begin_scope(select, parent);
    collect_from_items(
        select.map(|select| select.from.as_slice()),
        &mut scope,
        cte_scope,
        deriving,
        parent,
        profile,
    )?;
    Ok(append_unmodeled_relations(select, profile, scope))
}

/// Appends `factor` to `scope` as the next `FROM` entry, reading the queries
/// nested in it under `parent`, and answers the names it outputs and its
/// wildcard plan, `None` when its columns cannot be enumerated. The items of
/// a parenthesized join without an alias become entries of `scope` in turn.
fn collect_entry_factor<'query, 'db, DB, P>(
    factor: AstRef<'query, 'db, TableFactor>,
    scope: &mut P::Scope,
    cte_scope: &[CteShape<'query, 'db, DB, P::Definition>],
    deriving: Deriving<'_, 'db, DB>,
    parent: P::Cursor,
    profile: &mut P,
) -> Result<Option<FactorOutput<P::Definition>>, LookupError>
where
    DB: DatabaseLike,
    P: DerivationProfile<'query, 'db, DB>,
{
    if let Some(table) = factor.try_map(|factor| {
        match factor {
            TableFactor::NestedJoin { table_with_joins, .. } => Some(table_with_joins.as_ref()),
            _ => None,
        }
    }) {
        let Some(alias) = factor_alias(factor) else {
            return collect_joined(table, scope, cte_scope, deriving, parent, profile);
        };
        let local_parent = profile.location(scope).into();
        let join = AliasedJoin { factor, table, alias };
        let contribution =
            collect_aliased_join(join, deriving, cte_scope, parent, local_parent, profile)?;
        return Ok(append_factor(profile, scope, contribution));
    }
    let local_parent = profile.location(scope);
    if P::INDEX_NESTED_QUERIES {
        index_table_factor_expression_queries(
            factor,
            cte_scope,
            deriving,
            parent,
            local_parent.into(),
            profile,
        )?;
    }
    let contribution = collect_factor(factor, deriving, cte_scope, parent, local_parent, profile)?;
    Ok(append_factor(profile, scope, contribution))
}

/// Appends `factor` to `scope` as a `FROM` entry joined to nothing, as a
/// `MERGE` target or source stands.
fn collect_lone_factor<'query, 'db, DB, P>(
    factor: AstRef<'query, 'db, TableFactor>,
    scope: &mut P::Scope,
    cte_scope: &[CteShape<'query, 'db, DB, P::Definition>],
    deriving: Deriving<'_, 'db, DB>,
    parent: P::Cursor,
    profile: &mut P,
) -> Result<(), LookupError>
where
    DB: DatabaseLike,
    P: DerivationProfile<'query, 'db, DB>,
{
    let plan = collect_entry_factor(factor, scope, cte_scope, deriving, parent, profile)?;
    let plan = plan.map(|(_, entries)| entries).unwrap_or_default();
    profile.scope_mut(scope).wildcard_plans.push(plan);
    Ok(())
}

/// Appends the `FROM` items `from` lists to `scope`, each with the joins it
/// carries, reading the queries nested in them under `parent`.
fn collect_from_items<'query, 'db, DB, P>(
    from: AstRef<'query, 'db, [TableWithJoins]>,
    scope: &mut P::Scope,
    cte_scope: &[CteShape<'query, 'db, DB, P::Definition>],
    deriving: Deriving<'_, 'db, DB>,
    parent: P::Cursor,
    profile: &mut P,
) -> Result<(), LookupError>
where
    DB: DatabaseLike,
    P: DerivationProfile<'query, 'db, DB>,
{
    for table_with_joins in from.iter() {
        let plan = collect_joined(table_with_joins, scope, cte_scope, deriving, parent, profile)?;
        let plan = plan.map(|(_, entries)| entries).unwrap_or_default();
        profile.scope_mut(scope).wildcard_plans.push(plan);
    }
    Ok(())
}

/// Appends the relation of `table` and the relations it joins to `scope`,
/// reading the queries nested in them under `parent`, and answers the names
/// the joined relation outputs and its wildcard plan, `None` when its columns
/// cannot be enumerated. A merge among these joins absorbs only the entries
/// `table` itself appended.
#[cfg_attr(feature = "std", recursive::recursive)]
fn collect_joined<'query, 'db, DB, P>(
    table: AstRef<'query, 'db, TableWithJoins>,
    scope: &mut P::Scope,
    cte_scope: &[CteShape<'query, 'db, DB, P::Definition>],
    deriving: Deriving<'_, 'db, DB>,
    parent: P::Cursor,
    profile: &mut P,
) -> Result<Option<FactorOutput<P::Definition>>, LookupError>
where
    DB: DatabaseLike,
    P: DerivationProfile<'query, 'db, DB>,
{
    let (entry_start, entry_bases, entry_derived) = {
        let data = profile.scope(scope);
        (data.from_entry_count, data.bases.len(), data.derived.len())
    };
    let left = collect_entry_factor(
        table.map(|table| &table.relation),
        scope,
        cte_scope,
        deriving,
        parent,
        profile,
    )?;
    let (mut accumulated, mut plan) = left.unzip();
    let tree = join_tree_address(table.get());
    for (position, join) in table.map(|table| table.joins.as_slice()).iter().enumerate() {
        let site = JoinSite { tree, join: position };
        let (bases_before, derived_before) = {
            let data = profile.scope(scope);
            (data.bases.len(), data.derived.len())
        };
        let right = collect_entry_factor(
            join.map(|join| &join.relation),
            scope,
            cte_scope,
            deriving,
            parent,
            profile,
        )?;
        let (right_names, right_entries) = right.unzip();
        if P::INDEX_NESTED_QUERIES {
            let local_parent = profile.location(scope).into();
            index_join_expression_queries(join, cte_scope, deriving, local_parent, profile)?;
        }
        let (left_nullable, right_nullable) = nullable_sides(&join.get().join_operator);
        let names = merge_names(
            &join.get().join_operator,
            accumulated.as_deref(),
            right_names.as_deref(),
            profile.scope(scope).case,
        );
        let sides = (plan.as_deref(), right_entries.as_deref());
        let (definitions, missing) =
            merged_definitions(join, names.as_deref().unwrap_or_default(), sides, scope, profile);
        let data = profile.scope_mut(scope);
        data.missing_merges.extend(missing);
        mark_nullable_sides(
            data,
            left_nullable,
            right_nullable,
            entry_bases..bases_before,
            entry_derived..derived_before,
            bases_before,
            derived_before,
        );
        let merged = if let Some(names) = names {
            record_merge(data, join.get(), site, &names, &definitions, entry_start);
            names
        } else {
            data.unqualified_poison = true;
            Vec::new()
        };
        if let Some(alias) = join.try_map(|join| using_alias(&join.join_operator)) {
            let entry_index = data.from_entry_count - 1;
            let relation = using_alias_relation(alias, &merged, &definitions, site, entry_index);
            data.derived.push(relation);
        }
        let operator = &join.get().join_operator;
        plan = merge_plans(plan, right_entries, &merged, &definitions, site, operator, data);
        accumulated = merge_output_names(accumulated, right_names, &merged, data.case);
    }
    Ok(accumulated.zip(plan))
}

/// Makes lookups opaque where `LATERAL VIEW` relations or `CONNECT BY`
/// pseudo-columns could answer.
fn append_unmodeled_relations<'query, 'db, DB, P>(
    select: AstRef<'query, 'db, Select>,
    profile: &mut P,
    mut scope: P::Scope,
) -> P::Scope
where
    DB: DatabaseLike,
    DB::Table: 'db,
    P: DerivationProfile<'query, 'db, DB>,
{
    for view in select.map(|select| select.lateral_views.as_slice()).iter() {
        let identity = object_name_key(view.map(|view| &view.lateral_view_name))
            .map_or(OpaqueIdentity::Anonymous, |key| OpaqueIdentity::Known { key, schema: None });
        append_factor(profile, &mut scope, opaque_factor(identity));
    }
    if !select.get().connect_by.is_empty() {
        profile.scope_mut(&mut scope).unqualified_poison = true;
    }
    scope
}

/// Whether each side of a join can be null-extended: `(left, right)`. An
/// inner, cross, semi, or anti join extends nothing. `LEFT` null-extends the
/// joined relation, `RIGHT` the accumulated relation, `FULL` both, and
/// `OUTER APPLY` the applied relation.
fn nullable_sides(operator: &JoinOperator) -> (bool, bool) {
    match operator {
        JoinOperator::Left(_) | JoinOperator::LeftOuter(_) | JoinOperator::OuterApply => {
            (false, true)
        }
        JoinOperator::Right(_) | JoinOperator::RightOuter(_) => (true, false),
        JoinOperator::FullOuter(_) => (true, true),
        _ => (false, false),
    }
}

/// Marks the bases and derived relations a join's nullable sides collected,
/// per [`nullable_sides`]. `left_bases`/`left_derived` are the ranges
/// collected before the join, and `bases_before`/`derived_before` the
/// starting index of what it itself collected.
fn mark_nullable_sides<DB: DatabaseLike, D: Copy>(
    data: &mut FromScope<'_, '_, DB, D>,
    left_nullable: bool,
    right_nullable: bool,
    left_bases: core::ops::Range<usize>,
    left_derived: core::ops::Range<usize>,
    bases_before: usize,
    derived_before: usize,
) {
    if left_nullable {
        for base in &mut data.bases[left_bases] {
            base.nullable = true;
        }
        for relation in &mut data.derived[left_derived] {
            relation.nullable = true;
        }
    }
    if right_nullable {
        for base in &mut data.bases[bases_before..] {
            base.nullable = true;
        }
        for relation in &mut data.derived[derived_before..] {
            relation.nullable = true;
        }
    }
}

/// The column names a join merges: a `USING` list directly, a `NATURAL`
/// join as the intersection of the two sides' output names, each name once.
/// A `NATURAL` join whose sides' columns cannot be enumerated reports `None`
/// so the caller marks the scope opaque rather than guessing that a shared
/// name is unmerged.
fn merge_names(
    operator: &JoinOperator,
    left: Option<&[(String, bool)]>,
    right: Option<&[(String, bool)]>,
    case: IdentifierCase,
) -> Option<Vec<(String, bool)>> {
    let mut merged: Vec<(String, bool)> = Vec::new();
    match join_constraint(operator) {
        None | Some(JoinConstraint::On(_) | JoinConstraint::None) => {}
        Some(JoinConstraint::Using(names) | JoinConstraint::UsingAlias(names, _)) => {
            for name in names {
                if let Some((value, quoted)) = object_name_last_part(name) {
                    push_unseen(&mut merged, value, quoted, case);
                }
            }
        }
        Some(JoinConstraint::Natural) => {
            let (Some(left_names), Some(right_names)) = (left, right) else {
                return None;
            };
            for (name, quoted) in left_names {
                if right_names.iter().any(|(other, other_quoted)| {
                    case.identifiers_match(other, *other_quoted, name, *quoted)
                }) {
                    push_unseen(&mut merged, name, *quoted, case);
                }
            }
        }
    }
    Some(merged)
}

/// Appends an identifier unless the list already carries it.
fn push_unseen(names: &mut Vec<(String, bool)>, value: &str, quoted: bool, case: IdentifierCase) {
    if !names.iter().any(|(name, known)| case.identifiers_match(name, *known, value, quoted)) {
        names.push((value.to_string(), quoted));
    }
}

/// The wildcard plan after one join, in PostgreSQL's join output order: the
/// columns `join` merged (in list order), each with its definition among
/// `definitions`, then the accumulated plan's entries that are not an earlier
/// `Merged` entry of the same name, then the joined relation's. A re-merge
/// of a name therefore drops the older merged entry and re-prepends it at the
/// latest join's position. A poisoned side poisons the item's whole plan.
///
/// A merged column of a join other than `FULL` takes its value from one side,
/// the joined relation for `RIGHT` and the accumulated one otherwise, and
/// remembers the name that side's column is reached by.
fn merge_plans<DB: DatabaseLike, D: Copy>(
    left: Option<Vec<WildcardEntry<D>>>,
    right: Option<Vec<WildcardEntry<D>>>,
    merged: &[(String, bool)],
    definitions: &[D],
    join: JoinSite,
    operator: &JoinOperator,
    data: &FromScope<'_, '_, DB, D>,
) -> Option<Vec<WildcardEntry<D>>> {
    let (left, right) = (left?, right?);
    let case = data.case;
    let source = match operator {
        JoinOperator::FullOuter(_) => None,
        JoinOperator::Right(_) | JoinOperator::RightOuter(_) => Some(&right),
        _ => Some(&left),
    };
    let mut next: Vec<WildcardEntry<D>> = merged
        .iter()
        .zip(definitions)
        .enumerate()
        .map(|(ordinal, ((name, quoted), definition))| {
            WildcardEntry::Merged {
                name: name.clone(),
                quoted: *quoted,
                provider: source.and_then(|entries| merged_provider(entries, data, name, *quoted)),
                join,
                ordinal,
                definition: *definition,
            }
        })
        .collect();
    let remerged = |entry: &WildcardEntry<D>| {
        matches!(entry, WildcardEntry::Merged { name, quoted, .. }
        if merged.iter().any(|(merged, merged_quoted)| {
            case.identifiers_match(merged, *merged_quoted, name, *quoted)
        }))
    };
    next.extend(left.into_iter().filter(|entry| !remerged(entry)));
    next.extend(right.into_iter().filter(|entry| !remerged(entry)));
    Some(next)
}

/// The columns one side of a join was planned to output, `None` when they
/// cannot be enumerated.
type SidePlan<'plan, D> = Option<&'plan [WildcardEntry<D>]>;

/// The definition of each column `join` merges under `names`, from the
/// column of that name the left and the right side of `sides`, as each is
/// planned, output, a side that outputs no single column of the name
/// standing opaque, with the first name a side does not output.
fn merged_definitions<'query, 'db, DB, P>(
    join: AstRef<'query, 'db, Join>,
    names: &[(String, bool)],
    sides: (SidePlan<'_, P::Definition>, SidePlan<'_, P::Definition>),
    scope: &P::Scope,
    profile: &mut P,
) -> (Vec<P::Definition>, Option<MissingMerge>)
where
    DB: DatabaseLike,
    DB::Table: 'db,
    P: DerivationProfile<'query, 'db, DB>,
{
    let opaque = profile.opaque_definition();
    let mut missing = None;
    let columns: Vec<_> = {
        let data = profile.scope(scope);
        let mut definition = |entries, name: &str, quoted, side| {
            match side_column(entries, data, name, quoted) {
                SideColumn::One(definition) => definition,
                SideColumn::Uncertain => opaque,
                SideColumn::Missing => {
                    missing.get_or_insert_with(|| {
                        MissingMerge {
                            join: join_address(join.get()),
                            name: name.to_owned(),
                            quoted,
                            side,
                        }
                    });
                    opaque
                }
            }
        };
        names
            .iter()
            .map(|(name, quoted)| {
                let left = definition(sides.0, name, *quoted, JoinSide::Left);
                (left, definition(sides.1, name, *quoted, JoinSide::Right))
            })
            .collect()
    };
    let definitions = names
        .iter()
        .zip(columns)
        .enumerate()
        .map(|(ordinal, ((name, quoted), (left, right)))| {
            profile.merged_definition(join, ordinal, (name, *quoted), left, right)
        })
        .collect();
    (definitions, missing)
}

/// What one side of a join outputs under a name.
enum SideColumn<D> {
    /// One column, by its definition.
    One(D),
    /// No column.
    Missing,
    /// Several columns, or columns that cannot be enumerated.
    Uncertain,
}

/// What the join side planned as `entries` outputs under `name`.
fn side_column<DB: DatabaseLike, D: Copy>(
    entries: Option<&[WildcardEntry<D>]>,
    data: &FromScope<'_, '_, DB, D>,
    name: &str,
    quoted: bool,
) -> SideColumn<D> {
    let Some(entries) = entries else { return SideColumn::Uncertain };
    let case = data.case;
    let named = |column: &str, column_quoted: bool| {
        case.identifiers_match(column, column_quoted, name, quoted)
    };
    let exposed = |entry_index| !subsumed_exposure(&data.merged, entry_index, name, quoted, case);
    let mut found = Vec::new();
    for entry in entries {
        match entry {
            WildcardEntry::Base(index) => {
                let base = &data.bases[*index];
                if exposed(base.entry_index) {
                    found.extend(
                        base.output_columns
                            .iter()
                            .filter(|column| named(&column.name, column.quoted))
                            .map(|column| column.definition),
                    );
                }
            }
            WildcardEntry::Derived(index) => {
                let relation = &data.derived[*index];
                if exposed(relation.entry_index) {
                    found.extend(
                        relation
                            .shape
                            .columns
                            .iter()
                            .filter(|column| named(&column.name, column.quoted))
                            .map(|column| column.definition),
                    );
                }
            }
            WildcardEntry::Merged { name: merged, quoted: merged_quoted, definition, .. } => {
                if named(merged, *merged_quoted) {
                    found.push(*definition);
                }
            }
        }
    }
    match found.as_slice() {
        [definition] => SideColumn::One(*definition),
        [] => SideColumn::Missing,
        _ => SideColumn::Uncertain,
    }
}

/// The name the relation one side of a join reads column `name` from is
/// reached by, if a single named relation provides it.
fn merged_provider<DB: DatabaseLike, D: Copy>(
    entries: &[WildcardEntry<D>],
    data: &FromScope<'_, '_, DB, D>,
    name: &str,
    quoted: bool,
) -> Option<(String, bool)> {
    let case = data.case;
    entries.iter().find_map(|entry| {
        match entry {
            WildcardEntry::Base(index) => {
                let base = &data.bases[*index];
                base.output_columns
                    .iter()
                    .any(|column| case.identifiers_match(&column.name, column.quoted, name, quoted))
                    .then(|| (base.key.value.get().to_owned(), base.key.quoted))
            }
            WildcardEntry::Derived(index) => {
                let relation = &data.derived[*index];
                relation
                    .shape
                    .columns
                    .iter()
                    .any(|column| case.identifiers_match(&column.name, column.quoted, name, quoted))
                    .then_some(relation.key)
                    .flatten()
                    .map(|key| (key.value.get().to_owned(), key.quoted))
            }
            WildcardEntry::Merged { name: merged, quoted: merged_quoted, provider, .. } => {
                case.identifiers_match(merged, *merged_quoted, name, quoted)
                    .then(|| provider.clone())
                    .flatten()
            }
        }
    })
}

/// The accumulated output names after one join: the merged names first, then
/// each side's names that are not merged. Membership matches the names before
/// the join (a merged name still stands, as the join's own coalesced column),
/// so `NATURAL` intersections are unchanged. Only the order follows the
/// output. A poisoned side poisons the accumulated list.
fn merge_output_names(
    left: Option<Vec<(String, bool)>>,
    right: Option<Vec<(String, bool)>>,
    merged: &[(String, bool)],
    case: IdentifierCase,
) -> Option<Vec<(String, bool)>> {
    let (left, right) = (left?, right?);
    let unmerged = |entry: &&(String, bool)| {
        !merged.iter().any(|(merged, merged_quoted)| {
            case.identifiers_match(merged, *merged_quoted, &entry.0, entry.1)
        })
    };
    let mut names: Vec<(String, bool)> = merged.to_vec();
    names.extend(left.iter().filter(unmerged).cloned());
    names.extend(right.iter().filter(unmerged).cloned());
    Some(names)
}

/// The constraint carried by the join operator `$operator`, borrowed as
/// `$operator` is, so the shared and the mutable accessor list the variants
/// carrying one in a single place.
macro_rules! join_operator_constraint {
    ($operator:expr) => {
        match $operator {
            sqlparser::ast::JoinOperator::Join(constraint)
            | sqlparser::ast::JoinOperator::Inner(constraint)
            | sqlparser::ast::JoinOperator::Left(constraint)
            | sqlparser::ast::JoinOperator::LeftOuter(constraint)
            | sqlparser::ast::JoinOperator::Right(constraint)
            | sqlparser::ast::JoinOperator::RightOuter(constraint)
            | sqlparser::ast::JoinOperator::FullOuter(constraint)
            | sqlparser::ast::JoinOperator::CrossJoin(constraint)
            | sqlparser::ast::JoinOperator::Semi(constraint)
            | sqlparser::ast::JoinOperator::LeftSemi(constraint)
            | sqlparser::ast::JoinOperator::RightSemi(constraint)
            | sqlparser::ast::JoinOperator::Anti(constraint)
            | sqlparser::ast::JoinOperator::LeftAnti(constraint)
            | sqlparser::ast::JoinOperator::RightAnti(constraint) => Some(constraint),
            _ => None,
        }
    };
}
pub(crate) use join_operator_constraint;

/// The constraint carried by a join operator, if it carries one.
pub(crate) fn join_constraint(operator: &JoinOperator) -> Option<&JoinConstraint> {
    join_operator_constraint!(operator)
}

/// The name a `USING (...) AS alias` constraint gives its join's merged
/// columns.
fn using_alias(operator: &JoinOperator) -> Option<&Ident> {
    match join_constraint(operator)? {
        JoinConstraint::UsingAlias(_, alias) => Some(alias),
        _ => None,
    }
}

/// The relation a `USING (...) AS alias` join names. It exposes only the
/// columns `join` merged, each coalesced from both sides and therefore
/// sourceless, with its definition among `definitions`, and shares the
/// joined relation's entry index so it is visible exactly where the join
/// is. Naming the merged columns leaves the join's rows as they are, so the
/// relation is row-preserving.
fn using_alias_relation<'query, 'db, DB: DatabaseLike, D: Copy>(
    alias: AstRef<'query, 'db, Ident>,
    merged: &[(String, bool)],
    definitions: &[D],
    join: JoinSite,
    entry_index: usize,
) -> DerivedRelationRef<'query, 'db, DB, D> {
    let key = ident_key(alias);
    let columns = merged
        .iter()
        .zip(definitions)
        .map(|((name, quoted), definition)| {
            DerivedColumn {
                name: name.clone(),
                quoted: *quoted,
                source: None,
                definition: *definition,
                marker: core::marker::PhantomData,
            }
        })
        .collect();
    DerivedRelationRef {
        key: Some(key),
        identity: Some(key),
        shape: DerivedShape { columns, row_preserving: true },
        nullable: false,
        entry_index,
        origin: RelationOrigin::Merge(join),
        view: None,
    }
}

/// Records the names `join`, whose tree starts at entry `start`, merged,
/// each with its definition among `definitions`, remembering the ones a
/// `NATURAL` join merged so the join can be spelled out.
fn record_merge<DB: DatabaseLike, D: Copy>(
    data: &mut FromScope<'_, '_, DB, D>,
    join: &Join,
    site: JoinSite,
    names: &[(String, bool)],
    definitions: &[D],
    start: usize,
) {
    let subsumed = data.from_entry_count;
    for (ordinal, ((name, quoted), definition)) in names.iter().zip(definitions).enumerate() {
        let name = MergedName {
            name: name.clone(),
            quoted: *quoted,
            start,
            subsumed,
            join: site,
            ordinal,
            definition: *definition,
        };
        merge_name(&mut data.merged, name, data.case);
    }
    if matches!(join_constraint(&join.join_operator), Some(JoinConstraint::Natural)) {
        data.natural_merges.push((join_address(join), names.to_vec()));
    }
}

/// Records a merged name, replacing the merges of that name it covers, as a
/// chained join merging the name again does.
fn merge_name<D>(merged: &mut Vec<MergedName<D>>, name: MergedName<D>, case: IdentifierCase) {
    merged.retain(|merged| {
        merged.start < name.start
            || !case.identifiers_match(&merged.name, merged.quoted, &name.name, name.quoted)
    });
    merged.push(name);
}

/// Whether the merge `merged` absorbs the copy of its name the relation at
/// `entry_index` exposes.
fn absorbs<D>(merged: &MergedName<D>, entry_index: usize) -> bool {
    (merged.start..merged.subsumed).contains(&entry_index)
}

/// Whether a relation's own copy of this column name is absorbed into a
/// merged join column: true when a merge of that name covers the relation's
/// entry.
fn subsumed_exposure<D>(
    merged: &[MergedName<D>],
    entry_index: usize,
    name: &str,
    quoted: bool,
    case: IdentifierCase,
) -> bool {
    merged.iter().any(|merged| {
        absorbs(merged, entry_index)
            && case.identifiers_match(&merged.name, merged.quoted, name, quoted)
    })
}

/// Derives the shapes of a `WITH` clause's CTEs in order. A recursive list
/// binds every name before any body is resolved. Multi-CTE cycles and forward
/// references stay opaque, while a self-recursive CTE is seeded from its
/// nonrecursive term. A non-recursive list registers names one by one.
fn derive_cte_shapes<'query, 'db, DB, P>(
    with: AstRef<'query, 'db, With>,
    outer: &[CteShape<'query, 'db, DB, P::Definition>],
    deriving: Deriving<'_, 'db, DB>,
    parent: P::Cursor,
    profile: &mut P,
) -> Result<Vec<CteShape<'query, 'db, DB, P::Definition>>, LookupError>
where
    DB: DatabaseLike,
    P: DerivationProfile<'query, 'db, DB>,
{
    let mut shapes = outer.to_vec();
    #[cfg(test)]
    tests::record_cte_shape_derivation();
    let base = shapes.len();
    let (mutually_recursive, reading_itself) = if with.get().recursive {
        recursive_ctes(with.get(), deriving.case)
    } else {
        let none = vec![false; with.get().cte_tables.len()];
        (none.clone(), none)
    };
    if with.get().recursive {
        for cte in with.map(|with| with.cte_tables.as_slice()).iter() {
            let alias = cte.map(|cte| &cte.alias);
            shapes.push(CteShape {
                name: RelationKey {
                    value: alias.map(|alias| alias.name.value.as_str()),
                    quoted: alias.get().name.quote_style.is_some(),
                },
                shape: None,
            });
        }
    }
    for (index, cte) in with.map(|with| with.cte_tables.as_slice()).iter().enumerate() {
        let position = if with.get().recursive { base + index } else { shapes.len() };
        if with.get().recursive {
            if mutually_recursive[index] {
                if P::INDEX_NESTED_QUERIES {
                    index_nested_query_scopes(
                        cte.map(|cte| cte.query.as_ref()),
                        &shapes,
                        deriving,
                        parent,
                        profile,
                    )?;
                }
                continue;
            }
            let body = derive_recursive_cte_query_shape(
                cte.map(|cte| cte.query.as_ref()),
                &mut shapes,
                (position, reading_itself[index]),
                cte.map(|cte| &cte.alias),
                deriving,
                parent,
                profile,
            )?;
            shapes[position].shape = apply_alias_columns(body, &cte.get().alias);
        } else {
            let alias = cte.map(|cte| &cte.alias);
            shapes.push(CteShape {
                name: RelationKey {
                    value: alias.map(|alias| alias.name.value.as_str()),
                    quoted: alias.get().name.quote_style.is_some(),
                },
                shape: None,
            });
            let body = derive_query_shape(
                cte.map(|cte| cte.query.as_ref()),
                &shapes,
                OutputNameSource::from_alias(alias),
                deriving,
                parent,
                profile,
            )?;
            shapes[position].shape = apply_alias_columns(body, alias.get());
        }
    }
    Ok(shapes)
}

enum SetExprRef<'query, 'db> {
    Select(AstRef<'query, 'db, Select>),
    Query(AstRef<'query, 'db, Query>),
    Values(AstRef<'query, 'db, Values>),
    SetOperation {
        operator: SetOperator,
        quantifier: SetQuantifier,
        left: AstRef<'query, 'db, SetExpr>,
        right: AstRef<'query, 'db, SetExpr>,
    },
    /// A data-modifying statement a query the caller wrote holds. A stored
    /// definition holds none, since PostgreSQL refuses one in a view.
    Modifying(&'query Statement),
    Other,
}

fn set_expr_ref<'query, 'db>(body: AstRef<'query, 'db, SetExpr>) -> SetExprRef<'query, 'db> {
    match body {
        AstRef::Query(SetExpr::Select(select)) => SetExprRef::Select(AstRef::Query(select)),
        AstRef::Database(SetExpr::Select(select)) => SetExprRef::Select(AstRef::Database(select)),
        AstRef::Query(SetExpr::Query(query)) => SetExprRef::Query(AstRef::Query(query)),
        AstRef::Database(SetExpr::Query(query)) => SetExprRef::Query(AstRef::Database(query)),
        AstRef::Query(SetExpr::SetOperation { op, set_quantifier, left, right }) => {
            SetExprRef::SetOperation {
                operator: *op,
                quantifier: *set_quantifier,
                left: AstRef::Query(left),
                right: AstRef::Query(right),
            }
        }
        AstRef::Database(SetExpr::SetOperation { op, set_quantifier, left, right }) => {
            SetExprRef::SetOperation {
                operator: *op,
                quantifier: *set_quantifier,
                left: AstRef::Database(left),
                right: AstRef::Database(right),
            }
        }
        AstRef::Query(SetExpr::Values(values)) => SetExprRef::Values(AstRef::Query(values)),
        AstRef::Database(SetExpr::Values(values)) => SetExprRef::Values(AstRef::Database(values)),
        AstRef::Query(
            SetExpr::Insert(statement)
            | SetExpr::Update(statement)
            | SetExpr::Delete(statement)
            | SetExpr::Merge(statement),
        ) => SetExprRef::Modifying(statement),
        AstRef::Query(SetExpr::Table(_))
        | AstRef::Database(
            SetExpr::Insert(_)
            | SetExpr::Update(_)
            | SetExpr::Delete(_)
            | SetExpr::Merge(_)
            | SetExpr::Table(_),
        ) => SetExprRef::Other,
    }
}

fn derived_body_cursor<'query, 'db, DB, P>(
    body: AstRef<'query, 'db, SetExpr>,
    parent: P::Cursor,
    profile: &P,
) -> P::Cursor
where
    DB: DatabaseLike,
    P: DerivationProfile<'query, 'db, DB>,
{
    match set_expr_ref(body) {
        SetExprRef::Select(select) => profile.location_of_select(select).map_or(parent, Into::into),
        SetExprRef::Query(query) => {
            derived_body_cursor(query.map(|query| query.body.as_ref()), parent, profile)
        }
        SetExprRef::Values(_)
        | SetExprRef::SetOperation { .. }
        | SetExprRef::Modifying(_)
        | SetExprRef::Other => parent,
    }
}

/// Derives the shape of the query of the CTE at `position` of `cte_scope`
/// in a `WITH RECURSIVE`, its union recursive when the CTE reads itself.
fn derive_recursive_cte_query_shape<'query, 'db, DB, P>(
    query: AstRef<'query, 'db, Query>,
    cte_scope: &mut Vec<CteShape<'query, 'db, DB, P::Definition>>,
    (position, reading_itself): (usize, bool),
    alias: AstRef<'query, 'db, TableAlias>,
    deriving: Deriving<'_, 'db, DB>,
    parent: P::Cursor,
    profile: &mut P,
) -> Result<Option<DerivedShape<'query, 'db, DB, P::Definition>>, LookupError>
where
    DB: DatabaseLike,
    P: DerivationProfile<'query, 'db, DB>,
{
    let mut scoped;
    let scope = if let Some(with) = query.try_map(|query| query.with.as_ref()) {
        scoped = derive_cte_shapes(with, cte_scope, deriving, parent, profile)?;
        &mut scoped
    } else {
        cte_scope
    };
    let shape = derive_recursive_cte_set_expr_shape(
        query.map(|query| query.body.as_ref()),
        scope,
        (position, reading_itself),
        alias,
        deriving,
        parent,
        profile,
    )?;
    if P::INDEX_NESTED_QUERIES {
        let cursor = derived_body_cursor(query.map(|query| query.body.as_ref()), parent, profile);
        index_query_expression_queries(query, scope, deriving, cursor, profile)?;
    }
    Ok(shape)
}

fn derive_recursive_cte_set_expr_shape<'query, 'db, DB, P>(
    body: AstRef<'query, 'db, SetExpr>,
    cte_scope: &mut Vec<CteShape<'query, 'db, DB, P::Definition>>,
    (position, reading_itself): (usize, bool),
    alias: AstRef<'query, 'db, TableAlias>,
    deriving: Deriving<'_, 'db, DB>,
    parent: P::Cursor,
    profile: &mut P,
) -> Result<Option<DerivedShape<'query, 'db, DB, P::Definition>>, LookupError>
where
    DB: DatabaseLike,
    P: DerivationProfile<'query, 'db, DB>,
{
    let output_names = OutputNameSource::from_alias(alias);
    match set_expr_ref(body) {
        SetExprRef::Query(query) => {
            derive_recursive_cte_query_shape(
                query,
                cte_scope,
                (position, reading_itself),
                alias,
                deriving,
                parent,
                profile,
            )
        }
        SetExprRef::SetOperation { operator: SetOperator::Union, quantifier, left, right } => {
            let left_shape =
                derive_set_expr_shape(left, cte_scope, output_names, deriving, parent, profile)?;
            cte_scope[position].shape = apply_alias_columns(left_shape, alias.get());
            if cte_scope[position].shape.is_none() && !P::INDEX_NESTED_QUERIES {
                return Ok(None);
            }
            let right_names = cte_scope[position]
                .shape
                .as_ref()
                .map(|left_shape| OutputNameSource::Columns(&left_shape.columns));
            let right_shape =
                derive_set_expr_shape(right, cte_scope, right_names, deriving, parent, profile)?;
            let (Some(left_shape), Some(right_shape)) =
                (cte_scope[position].shape.take(), right_shape)
            else {
                return Ok(None);
            };
            if reading_itself {
                profile.recursive_union(body);
            }
            Ok(merge_set_operation_shapes(
                left_shape,
                right_shape,
                SetOperator::Union,
                quantifier,
                reading_itself,
                deriving,
                profile,
            ))
        }
        _ => derive_set_expr_shape(body, cte_scope, output_names, deriving, parent, profile),
    }
}

/// Derives the output shape of a query used as a relation body. Returns
/// `Ok(None)` when the columns cannot be enumerated.
#[cfg_attr(feature = "std", recursive::recursive)]
fn derive_query_shape<'query, 'db, DB, P>(
    query: AstRef<'query, 'db, Query>,
    cte_scope: &[CteShape<'query, 'db, DB, P::Definition>],
    output_names: Option<OutputNameSource<'_, 'query, 'db, DB, P::Definition>>,
    deriving: Deriving<'_, 'db, DB>,
    parent: P::Cursor,
    profile: &mut P,
) -> Result<Option<DerivedShape<'query, 'db, DB, P::Definition>>, LookupError>
where
    DB: DatabaseLike,
    P: DerivationProfile<'query, 'db, DB>,
{
    let scoped;
    let scope = if let Some(with) = query.try_map(|query| query.with.as_ref()) {
        scoped = derive_cte_shapes(with, cte_scope, deriving, parent, profile)?;
        &scoped
    } else {
        cte_scope
    };
    let shape = derive_set_expr_shape(
        query.map(|query| query.body.as_ref()),
        scope,
        output_names,
        deriving,
        parent,
        profile,
    )?;
    if P::INDEX_NESTED_QUERIES {
        let cursor = derived_body_cursor(query.map(|query| query.body.as_ref()), parent, profile);
        index_query_expression_queries(query, scope, deriving, cursor, profile)?;
    }
    Ok(shape)
}

/// Derives the output shape of a body. A set operation merges its arms by
/// ordinal position: names come from the left arm (as in PostgreSQL) and a
/// column keeps a source only while the arms agree on one.
#[cfg_attr(feature = "std", recursive::recursive)]
fn derive_set_expr_shape<'query, 'db, DB, P>(
    body: AstRef<'query, 'db, SetExpr>,
    cte_scope: &[CteShape<'query, 'db, DB, P::Definition>],
    output_names: Option<OutputNameSource<'_, 'query, 'db, DB, P::Definition>>,
    deriving: Deriving<'_, 'db, DB>,
    parent: P::Cursor,
    profile: &mut P,
) -> Result<Option<DerivedShape<'query, 'db, DB, P::Definition>>, LookupError>
where
    DB: DatabaseLike,
    P: DerivationProfile<'query, 'db, DB>,
{
    match set_expr_ref(body) {
        SetExprRef::Select(select) => {
            derive_select_shape(select, cte_scope, output_names.as_ref(), deriving, parent, profile)
        }
        SetExprRef::Query(query) => {
            derive_query_shape(query, cte_scope, output_names, deriving, parent, profile)
        }
        SetExprRef::SetOperation { operator, quantifier, left, right } => {
            let left_shape =
                derive_set_expr_shape(left, cte_scope, output_names, deriving, parent, profile)?;
            if left_shape.is_none() && !P::INDEX_NESTED_QUERIES {
                return Ok(None);
            }
            let right_names = left_shape
                .as_ref()
                .map(|left_shape| OutputNameSource::Columns(&left_shape.columns));
            let right_shape =
                derive_set_expr_shape(right, cte_scope, right_names, deriving, parent, profile)?;
            let (Some(left_shape), Some(right_shape)) = (left_shape, right_shape) else {
                return Ok(None);
            };
            Ok(merge_set_operation_shapes(
                left_shape,
                right_shape,
                operator,
                quantifier,
                false,
                deriving,
                profile,
            ))
        }
        SetExprRef::Values(values) => {
            if P::INDEX_NESTED_QUERIES {
                index_values_expression_queries(values, cte_scope, deriving, parent, profile)?;
            }
            values_shape(values, parent, profile)
        }
        SetExprRef::Modifying(statement) => {
            profile.modifying_shape(statement, cte_scope, deriving, parent)
        }
        SetExprRef::Other => Ok(None),
    }
}

/// The shape of a `VALUES` list, with its columns named `column1`,
/// `column2`, … as PostgreSQL names them, each defined by the cells the rows
/// hold at its position read under `parent`. No column carries a source and
/// no output row is a stored row. `None` when the rows differ in length,
/// which PostgreSQL rejects, or the list is wider than
/// [`MAX_DERIVED_COLUMNS`].
fn values_shape<'query, 'db, DB, P>(
    values: AstRef<'query, 'db, Values>,
    parent: P::Cursor,
    profile: &mut P,
) -> Result<Option<DerivedShape<'query, 'db, DB, P::Definition>>, LookupError>
where
    DB: DatabaseLike,
    P: DerivationProfile<'query, 'db, DB>,
{
    let rows = &values.get().rows;
    let width = rows.first().map_or(0, |row| row.len());
    if width > MAX_DERIVED_COLUMNS || rows.iter().any(|row| row.len() != width) {
        return Ok(None);
    }
    let columns = profile
        .values_definitions(values, width, parent)?
        .into_iter()
        .zip(1..)
        .map(|(definition, position)| {
            DerivedColumn {
                name: format!("column{position}"),
                quoted: true,
                source: None,
                definition,
                marker: core::marker::PhantomData,
            }
        })
        .collect();
    Ok(Some(DerivedShape { columns, row_preserving: false }))
}

fn merge_set_operation_shapes<'query, 'db, DB, P>(
    left: DerivedShape<'query, 'db, DB, P::Definition>,
    right: DerivedShape<'query, 'db, DB, P::Definition>,
    operator: SetOperator,
    set_quantifier: SetQuantifier,
    recursive: bool,
    deriving: Deriving<'_, 'db, DB>,
    profile: &mut P,
) -> Option<DerivedShape<'query, 'db, DB, P::Definition>>
where
    DB: DatabaseLike,
    P: DerivationProfile<'query, 'db, DB>,
{
    if left.columns.len() != right.columns.len() {
        return None;
    }
    let row_preserving =
        matches!(set_quantifier, SetQuantifier::All) && left.row_preserving && right.row_preserving;
    let columns = left
        .columns
        .into_iter()
        .zip(right.columns)
        .map(|(left, right)| {
            let definition = if recursive {
                profile.recursive_definition(left.definition, right.definition)
            } else {
                profile.set_definition(operator, set_quantifier, left.definition, right.definition)
            };
            DerivedColumn {
                name: left.name,
                quoted: left.quoted,
                source: match (left.source, right.source) {
                    (Some(left_table), Some(right_table))
                        if deriving.database.table_id(left_table)
                            == deriving.database.table_id(right_table) =>
                    {
                        Some(left_table)
                    }
                    _ => None,
                },
                definition,
                marker: core::marker::PhantomData,
            }
        })
        .collect();
    Some(DerivedShape { columns, row_preserving })
}

/// One column a `*` over a scope lists: output column `ordinal` of a base or
/// derived relation, or a column a join merged.
enum WildcardColumn<'scope, 'query, 'db, DB: DatabaseLike, D: Copy> {
    Base(&'scope FromTableRef<'query, 'db, DB, D>, usize),
    Derived(&'scope DerivedRelationRef<'query, 'db, DB, D>, usize),
    Merged { name: &'scope str, quoted: bool, join: JoinSite, ordinal: usize, definition: D },
}

impl<'scope, 'query, 'db, DB: DatabaseLike, D: Copy> WildcardColumn<'scope, 'query, 'db, DB, D> {
    /// The column as the relation listing it derives it, a merged column
    /// carrying no source.
    fn column(&self) -> DerivedColumn<'query, 'db, DB, D> {
        let (name, quoted) = self.name();
        DerivedColumn {
            name: name.to_owned(),
            quoted,
            source: self.source(),
            definition: self.definition(),
            marker: core::marker::PhantomData,
        }
    }

    /// The name the column is exposed under and whether it is quoted.
    fn name(&self) -> (&'scope str, bool) {
        match self {
            Self::Base(base, ordinal) => {
                let column = &base.output_columns[*ordinal];
                (&column.name, column.quoted)
            }
            Self::Derived(relation, ordinal) => {
                let column = &relation.shape.columns[*ordinal];
                (&column.name, column.quoted)
            }
            Self::Merged { name, quoted, .. } => (name, *quoted),
        }
    }

    /// The table the column passes through unchanged, `None` for a merged
    /// column.
    fn source(&self) -> Option<&'db DB::Table> {
        match self {
            Self::Base(base, _) => Some(base.table),
            Self::Derived(relation, ordinal) => relation.shape.columns[*ordinal].source,
            Self::Merged { .. } => None,
        }
    }

    /// The column's definition.
    fn definition(&self) -> D {
        match self {
            Self::Base(base, ordinal) => base.output_columns[*ordinal].definition,
            Self::Derived(relation, ordinal) => relation.shape.columns[*ordinal].definition,
            Self::Merged { definition, .. } => *definition,
        }
    }

    /// The relation a qualified reference reaches the column through, or
    /// `None` for a column a join merged and for one of an anonymous
    /// subquery.
    fn relation(&self) -> Option<RelationKey<'query, 'db>> {
        match self {
            Self::Base(base, _) => Some(base_relation_key(base)),
            Self::Derived(relation, _) => relation.identity,
            Self::Merged { .. } => None,
        }
    }

    /// What the column reads.
    fn origin(&self) -> ColumnOrigin {
        match self {
            Self::Base(base, ordinal) => {
                ColumnOrigin::Entry { factor: base.factor, ordinal: *ordinal }
            }
            Self::Derived(relation, ordinal) => derived_origin(relation, *ordinal),
            Self::Merged { join, ordinal, .. } => {
                ColumnOrigin::Merged { join: *join, ordinal: *ordinal }
            }
        }
    }
}

/// Calls `visit` with each column a `*` over `scope` lists, materializing
/// each `FROM` item's plan in PostgreSQL's join output order. A relation
/// contributes its own columns except those a merge absorbed (relations
/// collected before that name's merge). A merged name stands once per join,
/// and a repeated merge of the same name stands once at its latest position.
fn each_wildcard_column<'scope, 'query, 'db, DB: DatabaseLike, D: Copy>(
    scope: &'scope FromScope<'query, 'db, DB, D>,
    mut visit: impl FnMut(WildcardColumn<'scope, 'query, 'db, DB, D>),
) {
    let kept = |entry_index: usize, name: &str, quoted: bool| {
        !subsumed_exposure(&scope.merged, entry_index, name, quoted, scope.case)
    };
    for entry in scope.wildcard_plans.iter().flatten() {
        match entry {
            WildcardEntry::Base(index) => {
                let base = &scope.bases[*index];
                for (ordinal, column) in base.output_columns.iter().enumerate() {
                    if !column.hidden && kept(base.entry_index, &column.name, column.quoted) {
                        visit(WildcardColumn::Base(base, ordinal));
                    }
                }
            }
            WildcardEntry::Derived(index) => {
                let relation = &scope.derived[*index];
                for (ordinal, column) in relation.shape.columns.iter().enumerate() {
                    if kept(relation.entry_index, &column.name, column.quoted) {
                        visit(WildcardColumn::Derived(relation, ordinal));
                    }
                }
            }
            WildcardEntry::Merged { name, quoted, join, ordinal, definition, .. } => {
                visit(WildcardColumn::Merged {
                    name,
                    quoted: *quoted,
                    join: *join,
                    ordinal: *ordinal,
                    definition: *definition,
                });
            }
        }
    }
}

/// Expands a `*` projection over `scope`, a merged column with no source.
fn push_wildcard_columns<'query, 'db, DB: DatabaseLike, D: Copy>(
    scope: &FromScope<'query, 'db, DB, D>,
    columns: &mut Vec<DerivedColumn<'query, 'db, DB, D>>,
) {
    each_wildcard_column(scope, |column| columns.push(column.column()));
}

/// What each column a `*` over `scope` lists reads, in the order it lists
/// them.
fn wildcard_origins<DB: DatabaseLike, D: Copy>(
    scope: &FromScope<'_, '_, DB, D>,
) -> Vec<ColumnOrigin> {
    let mut origins = Vec::new();
    each_wildcard_column(scope, |column| origins.push(column.origin()));
    origins
}

/// Resource guard for pathological `SELECT *` chains: a derivation whose
/// output exceeds this width becomes opaque rather than materializing more
/// columns. Without it, sibling `WITH` items that each reference the previous
/// one twice double the width every level. No ordinary query comes close:
/// PostgreSQL itself refuses target lists beyond roughly 1600 entries.
const MAX_DERIVED_COLUMNS: usize = 4096;

/// Whether a wildcard carries options that change what it outputs: `EXCLUDE`,
/// `EXCEPT` and `ILIKE` drop columns, `RENAME` relabels them, `REPLACE`
/// substitutes a computed value for one, and Redshift's trailing alias names
/// the expansion. None of those output sets are enumerated here, so a body
/// projecting such a wildcard stays opaque rather than claiming columns the
/// relation does not output.
pub(crate) fn wildcard_reshapes_output(options: &WildcardAdditionalOptions) -> bool {
    options.opt_ilike.is_some()
        || options.opt_exclude.is_some()
        || options.opt_except.is_some()
        || options.opt_replace.is_some()
        || options.opt_rename.is_some()
        || options.opt_alias.is_some()
}

/// Whether a wildcard substitutes a computed value for one of the columns it
/// expands (`REPLACE`). Such an output row is no longer a row of the source
/// table, so it carries no row identity, whereas dropping or relabelling
/// columns leaves the rows themselves intact.
fn wildcard_replaces_values(options: &WildcardAdditionalOptions) -> bool {
    options.opt_replace.is_some()
}

/// The name PostgreSQL gives an unaliased projection, with a declared name
/// standing in where that name is not modeled.
fn projection_output_name<DB: DatabaseLike, D: Copy>(
    expr: &Expr,
    bases: &[FromTableRef<'_, '_, DB, D>],
    output_names: Option<&OutputNameSource<'_, '_, '_, DB, D>>,
    ordinal: usize,
    case: IdentifierCase,
) -> Option<(String, bool)> {
    match expr {
        Expr::CompoundIdentifier(parts) if parts.len() > 2 => {
            three_part_output_name(parts, bases, case)
        }
        _ => figured_output_name(expr),
    }
    .or_else(|| output_names.and_then(|names| names.get(ordinal)))
}

fn projection_definition<'query, 'db, DB, P>(
    expression: AstRef<'query, 'db, Expr>,
    scope: P::Location,
    profile: &mut P,
) -> Result<P::Definition, LookupError>
where
    DB: DatabaseLike,
    P: DerivationProfile<'query, 'db, DB>,
{
    profile.expression_definition(expression, scope)
}

#[cfg_attr(feature = "std", recursive::recursive)]
fn index_nested_query_scopes<'query, 'db, DB, P>(
    query: AstRef<'query, 'db, Query>,
    outer_ctes: &[CteShape<'query, 'db, DB, P::Definition>],
    deriving: Deriving<'_, 'db, DB>,
    parent: P::Cursor,
    profile: &mut P,
) -> Result<P::Cursor, LookupError>
where
    DB: DatabaseLike,
    P: DerivationProfile<'query, 'db, DB>,
{
    let scoped_ctes;
    let cte_scope = if let Some(with) = query.try_map(|query| query.with.as_ref()) {
        scoped_ctes = derive_cte_shapes(with, outer_ctes, deriving, parent, profile)?;
        &scoped_ctes
    } else {
        outer_ctes
    };
    let cursor = index_nested_set_scopes(
        query.map(|query| query.body.as_ref()),
        cte_scope,
        deriving,
        parent,
        profile,
    )?;
    index_query_expression_queries(query, cte_scope, deriving, cursor, profile)?;
    Ok(cursor)
}

#[cfg_attr(feature = "std", recursive::recursive)]
fn index_nested_set_scopes<'query, 'db, DB, P>(
    body: AstRef<'query, 'db, SetExpr>,
    cte_scope: &[CteShape<'query, 'db, DB, P::Definition>],
    deriving: Deriving<'_, 'db, DB>,
    parent: P::Cursor,
    profile: &mut P,
) -> Result<P::Cursor, LookupError>
where
    DB: DatabaseLike,
    P: DerivationProfile<'query, 'db, DB>,
{
    match set_expr_ref(body) {
        SetExprRef::Select(select) => {
            let scope = collect_select_from(select, cte_scope, deriving, parent, profile)?;
            let cursor = profile.location(&scope).into();
            index_select_expression_queries(select, cte_scope, deriving, cursor, profile)?;
            Ok(cursor)
        }
        SetExprRef::Query(query) => {
            index_nested_query_scopes(query, cte_scope, deriving, parent, profile)
        }
        SetExprRef::Values(values) => {
            index_values_expression_queries(values, cte_scope, deriving, parent, profile)?;
            values_shape(values, parent, profile)?;
            Ok(parent)
        }
        SetExprRef::SetOperation { left, right, .. } => {
            index_nested_set_scopes(left, cte_scope, deriving, parent, profile)?;
            index_nested_set_scopes(right, cte_scope, deriving, parent, profile)?;
            Ok(parent)
        }
        SetExprRef::Modifying(statement) => {
            profile.modifying_shape(statement, cte_scope, deriving, parent)?;
            Ok(parent)
        }
        SetExprRef::Other => Ok(parent),
    }
}

fn select_item_expression<'query, 'db>(
    item: AstRef<'query, 'db, SelectItem>,
) -> Option<AstRef<'query, 'db, Expr>> {
    item.try_map(|item| match item {
        SelectItem::UnnamedExpr(expression)
        | SelectItem::ExprWithAlias { expr: expression, .. }
        | SelectItem::ExprWithAliases { expr: expression, .. }
        | SelectItem::QualifiedWildcard(
            SelectItemQualifiedWildcardKind::Expr(expression),
            _,
        ) => Some(expression),
        SelectItem::QualifiedWildcard(SelectItemQualifiedWildcardKind::ObjectName(_), _)
        | SelectItem::Wildcard(_) => None,
    })
}

fn index_query_expression_queries<'query, 'db, DB, P>(
    query: AstRef<'query, 'db, Query>,
    cte_scope: &[CteShape<'query, 'db, DB, P::Definition>],
    deriving: Deriving<'_, 'db, DB>,
    parent: P::Cursor,
    profile: &mut P,
) -> Result<(), LookupError>
where
    DB: DatabaseLike,
    P: DerivationProfile<'query, 'db, DB>,
{
    match query {
        AstRef::Query(query) => {
            NestedQueryWalker {
                query: |query| {
                    index_nested_query_scopes(
                        AstRef::Query(query),
                        cte_scope,
                        deriving,
                        parent,
                        profile,
                    )
                    .map(|_| ())
                },
            }
            .query_expressions(query)
        }
        AstRef::Database(query) => {
            NestedQueryWalker {
                query: |query| {
                    index_nested_query_scopes(
                        AstRef::Database(query),
                        cte_scope,
                        deriving,
                        parent,
                        profile,
                    )
                    .map(|_| ())
                },
            }
            .query_expressions(query)
        }
    }
}

fn index_select_expression_queries<'query, 'db, DB, P>(
    select: AstRef<'query, 'db, Select>,
    cte_scope: &[CteShape<'query, 'db, DB, P::Definition>],
    deriving: Deriving<'_, 'db, DB>,
    parent: P::Cursor,
    profile: &mut P,
) -> Result<(), LookupError>
where
    DB: DatabaseLike,
    P: DerivationProfile<'query, 'db, DB>,
{
    match select {
        AstRef::Query(select) => {
            NestedQueryWalker {
                query: |query| {
                    index_nested_query_scopes(
                        AstRef::Query(query),
                        cte_scope,
                        deriving,
                        parent,
                        profile,
                    )
                    .map(|_| ())
                },
            }
            .select(select)
        }
        AstRef::Database(select) => {
            NestedQueryWalker {
                query: |query| {
                    index_nested_query_scopes(
                        AstRef::Database(query),
                        cte_scope,
                        deriving,
                        parent,
                        profile,
                    )
                    .map(|_| ())
                },
            }
            .select(select)
        }
    }
}

fn index_values_expression_queries<'query, 'db, DB, P>(
    values: AstRef<'query, 'db, Values>,
    cte_scope: &[CteShape<'query, 'db, DB, P::Definition>],
    deriving: Deriving<'_, 'db, DB>,
    parent: P::Cursor,
    profile: &mut P,
) -> Result<(), LookupError>
where
    DB: DatabaseLike,
    P: DerivationProfile<'query, 'db, DB>,
{
    match values {
        AstRef::Query(values) => {
            NestedQueryWalker {
                query: |query| {
                    index_nested_query_scopes(
                        AstRef::Query(query),
                        cte_scope,
                        deriving,
                        parent,
                        profile,
                    )
                    .map(|_| ())
                },
            }
            .values(values)
        }
        AstRef::Database(values) => {
            NestedQueryWalker {
                query: |query| {
                    index_nested_query_scopes(
                        AstRef::Database(query),
                        cte_scope,
                        deriving,
                        parent,
                        profile,
                    )
                    .map(|_| ())
                },
            }
            .values(values)
        }
    }
}

fn index_table_factor_expression_queries<'query, 'db, DB, P>(
    factor: AstRef<'query, 'db, TableFactor>,
    cte_scope: &[CteShape<'query, 'db, DB, P::Definition>],
    deriving: Deriving<'_, 'db, DB>,
    inherited_parent: P::Cursor,
    visible_parent: P::Cursor,
    profile: &mut P,
) -> Result<(), LookupError>
where
    DB: DatabaseLike,
    P: DerivationProfile<'query, 'db, DB>,
{
    match factor {
        AstRef::Query(factor) => {
            NestedQueryWalker {
                query: |query| {
                    let checkpoint = profile.checkpoint();
                    index_nested_query_scopes(
                        AstRef::Query(query),
                        cte_scope,
                        deriving,
                        inherited_parent,
                        profile,
                    )?;
                    profile.set_scope_owners_since(checkpoint, inherited_parent, visible_parent);
                    Ok(())
                },
            }
            .factor_relation_inputs(factor)?;
            NestedQueryWalker {
                query: |query| {
                    index_nested_query_scopes(
                        AstRef::Query(query),
                        cte_scope,
                        deriving,
                        visible_parent,
                        profile,
                    )
                    .map(|_| ())
                },
            }
            .factor_visible_expressions(factor)
        }
        AstRef::Database(factor) => {
            NestedQueryWalker {
                query: |query| {
                    let checkpoint = profile.checkpoint();
                    index_nested_query_scopes(
                        AstRef::Database(query),
                        cte_scope,
                        deriving,
                        inherited_parent,
                        profile,
                    )?;
                    profile.set_scope_owners_since(checkpoint, inherited_parent, visible_parent);
                    Ok(())
                },
            }
            .factor_relation_inputs(factor)?;
            NestedQueryWalker {
                query: |query| {
                    index_nested_query_scopes(
                        AstRef::Database(query),
                        cte_scope,
                        deriving,
                        visible_parent,
                        profile,
                    )
                    .map(|_| ())
                },
            }
            .factor_visible_expressions(factor)
        }
    }
}

fn index_join_expression_queries<'query, 'db, DB, P>(
    join: AstRef<'query, 'db, Join>,
    cte_scope: &[CteShape<'query, 'db, DB, P::Definition>],
    deriving: Deriving<'_, 'db, DB>,
    parent: P::Cursor,
    profile: &mut P,
) -> Result<(), LookupError>
where
    DB: DatabaseLike,
    P: DerivationProfile<'query, 'db, DB>,
{
    match join {
        AstRef::Query(join) => {
            NestedQueryWalker {
                query: |query| {
                    index_nested_query_scopes(
                        AstRef::Query(query),
                        cte_scope,
                        deriving,
                        parent,
                        profile,
                    )
                    .map(|_| ())
                },
            }
            .join_operator(&join.join_operator)
        }
        AstRef::Database(join) => {
            NestedQueryWalker {
                query: |query| {
                    index_nested_query_scopes(
                        AstRef::Database(query),
                        cte_scope,
                        deriving,
                        parent,
                        profile,
                    )
                    .map(|_| ())
                },
            }
            .join_operator(&join.join_operator)
        }
    }
}

/// What a [`NestedQueryWalker`] hands the queries and expressions it meets.
pub(super) trait NestedNodes<'source> {
    /// Takes a query nested in the walked clause, which the walker does not
    /// enter.
    ///
    /// # Errors
    ///
    /// Returns the error that stops the walk.
    fn query(&mut self, query: &'source Query) -> Result<(), LookupError>;

    /// Takes an expression the walker enters, before its parts.
    ///
    /// # Errors
    ///
    /// Returns the error that stops the walk.
    fn expression(&mut self, _expression: &'source Expr) -> Result<(), LookupError> {
        Ok(())
    }
}

impl<'source, F> NestedNodes<'source> for F
where
    F: FnMut(&'source Query) -> Result<(), LookupError>,
{
    fn query(&mut self, query: &'source Query) -> Result<(), LookupError> {
        self(query)
    }
}

struct NestedQueryWalker<F> {
    query: F,
}

impl<'source, F> NestedQueryWalker<F>
where
    F: NestedNodes<'source>,
{
    fn query(&mut self, query: &'source Query) -> Result<(), LookupError> {
        self.query.query(query)
    }

    fn query_expressions(&mut self, query: &'source Query) -> Result<(), LookupError> {
        let Query {
            with: _,
            body: _,
            order_by,
            limit_clause,
            fetch,
            locks: _,
            for_clause: _,
            settings,
            format_clause: _,
            pipe_operators,
        } = query;
        if let Some(order_by) = order_by {
            self.order_by_clause(order_by)?;
        }
        if let Some(limit_clause) = limit_clause {
            self.limit_clause(limit_clause)?;
        }
        if let Some(fetch) = fetch {
            self.optional_expression(fetch.quantity.as_ref())?;
        }
        if let Some(settings) = settings {
            for setting in settings {
                self.expression(&setting.value)?;
            }
        }
        for operator in pipe_operators {
            self.pipe_operator(operator)?;
        }
        Ok(())
    }

    fn select(&mut self, select: &'source Select) -> Result<(), LookupError> {
        let Select {
            select_token: _,
            flavor: _,
            distinct,
            select_modifiers: _,
            optimizer_hints: _,
            top,
            top_before_distinct: _,
            projection,
            exclude: _,
            into: _,
            from: _,
            lateral_views,
            prewhere,
            selection,
            connect_by,
            group_by,
            cluster_by,
            distribute_by,
            sort_by,
            having,
            named_window,
            qualify,
            window_before_qualify: _,
            value_table_mode: _,
        } = select;
        if let Some(Distinct::On(expressions)) = distinct {
            self.expressions(expressions)?;
        }
        if let Some(top) = top
            && let Some(TopQuantity::Expr(expression)) = &top.quantity
        {
            self.expression(expression)?;
        }
        for item in projection {
            self.select_item(item)?;
        }
        for view in lateral_views {
            self.expression(&view.lateral_view)?;
        }
        for expression in [prewhere.as_ref(), selection.as_ref(), having.as_ref(), qualify.as_ref()]
            .into_iter()
            .flatten()
        {
            self.expression(expression)?;
        }
        for clause in connect_by {
            match clause {
                ConnectByKind::ConnectBy { relationships, .. } => {
                    self.expressions(relationships)?;
                }
                ConnectByKind::StartWith { condition, .. } => {
                    self.expression(condition)?;
                }
            }
        }
        if let GroupByExpr::Expressions(expressions, _) = group_by {
            self.expressions(expressions)?;
        }
        self.expressions(cluster_by)?;
        self.expressions(distribute_by)?;
        for order in sort_by {
            self.order_by(order)?;
        }
        for definition in named_window {
            if let NamedWindowExpr::WindowSpec(specification) = &definition.1 {
                self.window_spec(specification)?;
            }
        }
        Ok(())
    }

    fn select_item(&mut self, item: &'source SelectItem) -> Result<(), LookupError> {
        match item {
            SelectItem::UnnamedExpr(expression)
            | SelectItem::ExprWithAlias { expr: expression, .. }
            | SelectItem::ExprWithAliases { expr: expression, .. } => self.expression(expression),
            SelectItem::QualifiedWildcard(
                SelectItemQualifiedWildcardKind::Expr(expression),
                options,
            ) => {
                self.expression(expression)?;
                self.wildcard_options(options)
            }
            SelectItem::QualifiedWildcard(
                SelectItemQualifiedWildcardKind::ObjectName(_),
                options,
            )
            | SelectItem::Wildcard(options) => self.wildcard_options(options),
        }
    }

    fn values(&mut self, values: &'source Values) -> Result<(), LookupError> {
        for row in &values.rows {
            self.expressions(row)?;
        }
        Ok(())
    }

    fn order_by_clause(&mut self, order_by: &'source OrderBy) -> Result<(), LookupError> {
        match &order_by.kind {
            OrderByKind::Expressions(expressions) => {
                for expression in expressions {
                    self.order_by(expression)?;
                }
            }
            OrderByKind::All(_) => {}
        }
        if let Some(interpolate) = &order_by.interpolate
            && let Some(expressions) = &interpolate.exprs
        {
            for expression in expressions {
                self.optional_expression(expression.expr.as_ref())?;
            }
        }
        Ok(())
    }

    fn limit_clause(&mut self, limit: &'source LimitClause) -> Result<(), LookupError> {
        match limit {
            LimitClause::LimitOffset { limit, offset, limit_by } => {
                self.optional_expression(limit.as_ref())?;
                if let Some(offset) = offset {
                    self.expression(&offset.value)?;
                }
                self.expressions(limit_by)
            }
            LimitClause::OffsetCommaLimit { offset, limit } => self.expression_pair(offset, limit),
        }
    }

    fn pipe_operator(&mut self, operator: &'source PipeOperator) -> Result<(), LookupError> {
        match operator {
            PipeOperator::Limit { expr, offset } => {
                self.expression(expr)?;
                self.optional_expression(offset.as_ref())
            }
            PipeOperator::Where { expr } => self.expression(expr),
            PipeOperator::OrderBy { exprs } => {
                for order in exprs {
                    self.order_by(order)?;
                }
                Ok(())
            }
            PipeOperator::Select { exprs } | PipeOperator::Extend { exprs } => {
                for item in exprs {
                    self.select_item(item)?;
                }
                Ok(())
            }
            PipeOperator::Set { assignments } => {
                for assignment in assignments {
                    self.expression(&assignment.value)?;
                }
                Ok(())
            }
            PipeOperator::Aggregate { full_table_exprs, group_by_expr } => {
                for expression in full_table_exprs.iter().chain(group_by_expr) {
                    self.expression(&expression.expr.expr)?;
                }
                Ok(())
            }
            PipeOperator::Join(join) => {
                self.factor_relation_inputs(&join.relation)?;
                self.factor_visible_expressions(&join.relation)?;
                self.join_operator(&join.join_operator)
            }
            PipeOperator::TableSample { sample } => self.table_sample(sample),
            PipeOperator::Call { function, alias: _ } => self.function(function),
            PipeOperator::Pivot {
                aggregate_functions,
                value_column: _,
                value_source,
                alias: _,
            } => {
                for aggregate in aggregate_functions {
                    self.expression(&aggregate.expr)?;
                }
                self.pivot_value_source(value_source)
            }
            PipeOperator::Union { set_quantifier: _, queries }
            | PipeOperator::Intersect { set_quantifier: _, queries }
            | PipeOperator::Except { set_quantifier: _, queries } => {
                for query in queries {
                    self.query(query)?;
                }
                Ok(())
            }
            PipeOperator::Unpivot {
                value_column: _,
                name_column: _,
                unpivot_columns: _,
                alias: _,
            }
            | PipeOperator::Drop { columns: _ }
            | PipeOperator::As { alias: _ }
            | PipeOperator::Rename { mappings: _ } => Ok(()),
        }
    }

    fn optional_expression(
        &mut self,
        expression: Option<&'source Expr>,
    ) -> Result<(), LookupError> {
        if let Some(expression) = expression {
            self.expression(expression)?;
        }
        Ok(())
    }

    fn expressions(&mut self, expressions: &'source [Expr]) -> Result<(), LookupError> {
        for expression in expressions {
            self.expression(expression)?;
        }
        Ok(())
    }

    fn expression_pair(
        &mut self,
        left: &'source Expr,
        right: &'source Expr,
    ) -> Result<(), LookupError> {
        self.expression(left)?;
        self.expression(right)
    }

    #[cfg_attr(feature = "std", recursive::recursive)]
    fn factor_relation_inputs(&mut self, factor: &'source TableFactor) -> Result<(), LookupError> {
        match factor {
            TableFactor::Table {
                name: _,
                alias: _,
                args: _,
                with_hints,
                version,
                with_ordinality: _,
                partitions: _,
                json_path,
                sample,
                index_directives: _,
                inheritance: _,
            } => {
                self.expressions(with_hints)?;
                if let Some(version) = version {
                    self.table_version(version)?;
                }
                if let Some(path) = json_path {
                    for element in &path.path {
                        self.json_path_element(element)?;
                    }
                }
                if let Some(sample) = sample {
                    self.table_sample_kind(sample)?;
                }
                Ok(())
            }
            TableFactor::Derived { lateral: _, subquery: _, alias: _, sample } => {
                if let Some(sample) = sample {
                    self.table_sample_kind(sample)?;
                }
                Ok(())
            }
            TableFactor::TableFunction { expr: _, alias: _ }
            | TableFactor::Function {
                lateral: _,
                name: _,
                args: _,
                alias: _,
                with_ordinality: _,
            }
            | TableFactor::UNNEST {
                alias: _,
                array_exprs: _,
                with_offset: _,
                with_offset_alias: _,
                with_ordinality: _,
            }
            | TableFactor::JsonTable { json_expr: _, json_path: _, columns: _, alias: _ }
            | TableFactor::OpenJsonTable { json_expr: _, json_path: _, columns: _, alias: _ }
            | TableFactor::XmlTable {
                namespaces: _,
                row_expression: _,
                passing: _,
                columns: _,
                alias: _,
            }
            | TableFactor::SemanticView {
                name: _,
                dimensions: _,
                metrics: _,
                facts: _,
                where_clause: _,
                alias: _,
            }
            | TableFactor::UnpivotExpr { expression: _, value_alias: _, attribute_alias: _ } => {
                Ok(())
            }
            TableFactor::NestedJoin { table_with_joins, alias: _ } => {
                self.table_with_joins_relation_inputs(table_with_joins)
            }
            TableFactor::Pivot { table, .. }
            | TableFactor::Unpivot { table, .. }
            | TableFactor::MatchRecognize { table, .. } => self.factor_relation_inputs(table),
        }
    }

    fn table_with_joins_relation_inputs(
        &mut self,
        table: &'source sqlparser::ast::TableWithJoins,
    ) -> Result<(), LookupError> {
        self.factor_relation_inputs(&table.relation)?;
        for join in &table.joins {
            self.factor_relation_inputs(&join.relation)?;
        }
        Ok(())
    }

    #[cfg_attr(feature = "std", recursive::recursive)]
    fn factor_visible_expressions(
        &mut self,
        factor: &'source TableFactor,
    ) -> Result<(), LookupError> {
        match factor {
            TableFactor::Table {
                name: _,
                alias: _,
                args,
                with_hints: _,
                version: _,
                with_ordinality: _,
                partitions: _,
                json_path: _,
                sample: _,
                index_directives: _,
                inheritance: _,
            } => {
                if let Some(arguments) = args {
                    self.table_function_args(arguments)?;
                }
                Ok(())
            }
            TableFactor::Derived { lateral: _, subquery: _, alias: _, sample: _ } => Ok(()),
            TableFactor::TableFunction { expr, alias: _ } => self.expression(expr),
            TableFactor::Function { lateral: _, name: _, args, alias: _, with_ordinality: _ } => {
                self.function_argument_list(args)
            }
            TableFactor::UNNEST {
                alias: _,
                array_exprs,
                with_offset: _,
                with_offset_alias: _,
                with_ordinality: _,
            } => self.expressions(array_exprs),
            TableFactor::JsonTable { json_expr, json_path: _, columns: _, alias: _ }
            | TableFactor::OpenJsonTable { json_expr, json_path: _, columns: _, alias: _ } => {
                self.expression(json_expr)
            }
            TableFactor::NestedJoin { table_with_joins, alias: _ } => {
                self.nested_join_visible_expressions(table_with_joins)
            }
            TableFactor::Pivot {
                table,
                aggregate_functions,
                value_column,
                value_source,
                default_on_null,
                alias: _,
            } => {
                self.pivot_expressions(
                    table,
                    aggregate_functions,
                    value_column,
                    value_source,
                    default_on_null.as_ref(),
                )
            }
            TableFactor::Unpivot {
                table,
                value,
                name: _,
                columns,
                alias: _,
                null_inclusion: _,
            } => {
                self.factor_visible_expressions(table)?;
                self.expression(value)?;
                for column in columns {
                    self.expression(&column.expr)?;
                }
                Ok(())
            }
            TableFactor::UnpivotExpr { expression, value_alias: _, attribute_alias: _ } => {
                self.expression(expression)
            }
            TableFactor::MatchRecognize {
                table,
                partition_by,
                order_by,
                measures,
                rows_per_match: _,
                after_match_skip: _,
                pattern: _,
                symbols,
                alias: _,
            } => self.match_recognize_expressions(table, partition_by, order_by, measures, symbols),
            TableFactor::XmlTable { namespaces, row_expression, passing, columns, alias: _ } => {
                self.xml_table_expressions(namespaces, row_expression, passing, columns)
            }
            TableFactor::SemanticView {
                name: _,
                dimensions,
                metrics,
                facts,
                where_clause,
                alias: _,
            } => {
                self.expressions(dimensions)?;
                self.expressions(metrics)?;
                self.expressions(facts)?;
                self.optional_expression(where_clause.as_ref())
            }
        }
    }

    fn nested_join_visible_expressions(
        &mut self,
        table: &'source TableWithJoins,
    ) -> Result<(), LookupError> {
        self.factor_visible_expressions(&table.relation)?;
        for join in &table.joins {
            self.factor_visible_expressions(&join.relation)?;
            self.join_operator(&join.join_operator)?;
        }
        Ok(())
    }

    fn pivot_expressions(
        &mut self,
        table: &'source TableFactor,
        aggregates: &'source [ExprWithAlias],
        values: &'source [Expr],
        source: &'source PivotValueSource,
        default: Option<&'source Expr>,
    ) -> Result<(), LookupError> {
        self.factor_visible_expressions(table)?;
        for aggregate in aggregates {
            self.expression(&aggregate.expr)?;
        }
        self.expressions(values)?;
        self.pivot_value_source(source)?;
        self.optional_expression(default)
    }

    fn match_recognize_expressions(
        &mut self,
        table: &'source TableFactor,
        partition_by: &'source [Expr],
        order_by: &'source [OrderByExpr],
        measures: &'source [Measure],
        symbols: &'source [SymbolDefinition],
    ) -> Result<(), LookupError> {
        self.factor_visible_expressions(table)?;
        self.expressions(partition_by)?;
        for order in order_by {
            self.order_by(order)?;
        }
        for measure in measures {
            self.expression(&measure.expr)?;
        }
        for symbol in symbols {
            self.expression(&symbol.definition)?;
        }
        Ok(())
    }

    fn xml_table_expressions(
        &mut self,
        namespaces: &'source [XmlNamespaceDefinition],
        row_expression: &'source Expr,
        passing: &'source XmlPassingClause,
        columns: &'source [XmlTableColumn],
    ) -> Result<(), LookupError> {
        for namespace in namespaces {
            self.expression(&namespace.uri)?;
        }
        self.expression(row_expression)?;
        for argument in &passing.arguments {
            self.expression(&argument.expr)?;
        }
        for column in columns {
            self.xml_table_column(&column.option)?;
        }
        Ok(())
    }

    fn function_argument_list(
        &mut self,
        arguments: &'source [FunctionArg],
    ) -> Result<(), LookupError> {
        for argument in arguments {
            self.function_argument(argument)?;
        }
        Ok(())
    }

    fn table_function_args(
        &mut self,
        arguments: &'source TableFunctionArgs,
    ) -> Result<(), LookupError> {
        for argument in &arguments.args {
            self.function_argument(argument)?;
        }
        if let Some(settings) = &arguments.settings {
            for setting in settings {
                self.expression(&setting.value)?;
            }
        }
        Ok(())
    }

    fn table_sample_kind(&mut self, sample: &'source TableSampleKind) -> Result<(), LookupError> {
        match sample {
            TableSampleKind::BeforeTableAlias(sample)
            | TableSampleKind::AfterTableAlias(sample) => self.table_sample(sample),
        }
    }

    fn table_sample(&mut self, sample: &'source TableSample) -> Result<(), LookupError> {
        if let Some(quantity) = &sample.quantity {
            self.expression(&quantity.value)?;
        }
        if let Some(bucket) = &sample.bucket {
            self.optional_expression(bucket.on.as_ref())?;
        }
        self.optional_expression(sample.offset.as_ref())
    }

    fn table_version(&mut self, version: &'source TableVersion) -> Result<(), LookupError> {
        match version {
            TableVersion::ForSystemTimeAsOf(expression)
            | TableVersion::TimestampAsOf(expression)
            | TableVersion::VersionAsOf(expression)
            | TableVersion::Function(expression) => self.expression(expression),
            TableVersion::Changes { changes, at, end } => {
                self.expression(changes)?;
                self.expression(at)?;
                self.optional_expression(end.as_ref())
            }
        }
    }

    fn pivot_value_source(&mut self, source: &'source PivotValueSource) -> Result<(), LookupError> {
        match source {
            PivotValueSource::List(values) => {
                for value in values {
                    self.expression(&value.expr)?;
                }
                Ok(())
            }
            PivotValueSource::Any(orders) => {
                for order in orders {
                    self.order_by(order)?;
                }
                Ok(())
            }
            PivotValueSource::Subquery(query) => self.query(query),
        }
    }

    fn join_operator(&mut self, operator: &'source JoinOperator) -> Result<(), LookupError> {
        match operator {
            JoinOperator::Join(constraint)
            | JoinOperator::Inner(constraint)
            | JoinOperator::Left(constraint)
            | JoinOperator::LeftOuter(constraint)
            | JoinOperator::Right(constraint)
            | JoinOperator::RightOuter(constraint)
            | JoinOperator::FullOuter(constraint)
            | JoinOperator::CrossJoin(constraint)
            | JoinOperator::Semi(constraint)
            | JoinOperator::LeftSemi(constraint)
            | JoinOperator::RightSemi(constraint)
            | JoinOperator::Anti(constraint)
            | JoinOperator::LeftAnti(constraint)
            | JoinOperator::RightAnti(constraint)
            | JoinOperator::StraightJoin(constraint) => self.join_constraint(constraint),
            JoinOperator::AsOf { match_condition, constraint } => {
                self.expression(match_condition)?;
                self.join_constraint(constraint)
            }
            JoinOperator::CrossApply
            | JoinOperator::OuterApply
            | JoinOperator::ArrayJoin
            | JoinOperator::LeftArrayJoin
            | JoinOperator::InnerArrayJoin => Ok(()),
        }
    }

    fn join_constraint(&mut self, constraint: &'source JoinConstraint) -> Result<(), LookupError> {
        match constraint {
            JoinConstraint::On(expression) => self.expression(expression),
            JoinConstraint::Using(_)
            | JoinConstraint::UsingAlias(..)
            | JoinConstraint::Natural
            | JoinConstraint::None => Ok(()),
        }
    }

    fn xml_table_column(
        &mut self,
        option: &'source XmlTableColumnOption,
    ) -> Result<(), LookupError> {
        match option {
            XmlTableColumnOption::NamedInfo { r#type: _, path, default, nullable: _ } => {
                self.optional_expression(path.as_ref())?;
                self.optional_expression(default.as_ref())
            }
            XmlTableColumnOption::ForOrdinality => Ok(()),
        }
    }

    fn access(&mut self, access: &'source AccessExpr) -> Result<(), LookupError> {
        match access {
            AccessExpr::Dot(expression) => self.expression(expression),
            AccessExpr::Subscript(subscript) => self.subscript(subscript),
        }
    }

    fn subscript(&mut self, subscript: &'source Subscript) -> Result<(), LookupError> {
        match subscript {
            Subscript::Index { index } => self.expression(index),
            Subscript::Slice { lower_bound, upper_bound, stride } => {
                self.optional_expression(lower_bound.as_ref())?;
                self.optional_expression(upper_bound.as_ref())?;
                self.optional_expression(stride.as_ref())
            }
        }
    }

    fn json_path_element(&mut self, element: &'source JsonPathElem) -> Result<(), LookupError> {
        match element {
            JsonPathElem::Bracket { key } | JsonPathElem::ColonBracket { key } => {
                self.expression(key)
            }
            JsonPathElem::Dot { .. } => Ok(()),
        }
    }

    fn function_argument_expression(
        &mut self,
        argument: &'source FunctionArgExpr,
    ) -> Result<(), LookupError> {
        match argument {
            FunctionArgExpr::Expr(expression) => self.expression(expression),
            FunctionArgExpr::WildcardWithOptions(options) => self.wildcard_options(options),
            FunctionArgExpr::QualifiedWildcard(_) | FunctionArgExpr::Wildcard => Ok(()),
        }
    }

    fn function_argument(&mut self, argument: &'source FunctionArg) -> Result<(), LookupError> {
        match argument {
            FunctionArg::Named { arg, .. } | FunctionArg::Unnamed(arg) => {
                self.function_argument_expression(arg)
            }
            FunctionArg::ExprNamed { name, arg, .. } => {
                self.expression(name)?;
                self.function_argument_expression(arg)
            }
        }
    }

    fn order_by(&mut self, order: &'source OrderByExpr) -> Result<(), LookupError> {
        self.expression(&order.expr)?;
        if let Some(fill) = &order.with_fill {
            self.optional_expression(fill.from.as_ref())?;
            self.optional_expression(fill.to.as_ref())?;
            self.optional_expression(fill.step.as_ref())?;
        }
        Ok(())
    }

    fn window_bound(&mut self, bound: &'source WindowFrameBound) -> Result<(), LookupError> {
        match bound {
            WindowFrameBound::Preceding(value) | WindowFrameBound::Following(value) => {
                self.optional_expression(value.as_deref())
            }
            WindowFrameBound::CurrentRow => Ok(()),
        }
    }

    fn window(&mut self, window: &'source WindowType) -> Result<(), LookupError> {
        match window {
            WindowType::NamedWindow(_) => Ok(()),
            WindowType::WindowSpec(specification) => self.window_spec(specification),
        }
    }

    fn window_spec(&mut self, specification: &'source WindowSpec) -> Result<(), LookupError> {
        self.expressions(&specification.partition_by)?;
        for order in &specification.order_by {
            self.order_by(order)?;
        }
        if let Some(frame) = &specification.window_frame {
            self.window_bound(&frame.start_bound)?;
            if let Some(bound) = &frame.end_bound {
                self.window_bound(bound)?;
            }
        }
        Ok(())
    }

    fn function_clause(
        &mut self,
        clause: &'source FunctionArgumentClause,
    ) -> Result<(), LookupError> {
        match clause {
            FunctionArgumentClause::Where(expression)
            | FunctionArgumentClause::Limit(expression) => self.expression(expression),
            FunctionArgumentClause::OrderBy(orders) => {
                for order in orders {
                    self.order_by(order)?;
                }
                Ok(())
            }
            FunctionArgumentClause::OnOverflow(sqlparser::ast::ListAggOnOverflow::Truncate {
                filler,
                ..
            }) => self.optional_expression(filler.as_deref()),
            FunctionArgumentClause::Having(bound) => self.expression(&bound.1),
            FunctionArgumentClause::OnOverflow(_)
            | FunctionArgumentClause::IgnoreOrRespectNulls(_)
            | FunctionArgumentClause::Separator(_)
            | FunctionArgumentClause::JsonNullClause(_)
            | FunctionArgumentClause::JsonReturningClause(_) => Ok(()),
        }
    }

    fn function_arguments(
        &mut self,
        arguments: &'source FunctionArguments,
    ) -> Result<(), LookupError> {
        match arguments {
            FunctionArguments::None => Ok(()),
            FunctionArguments::Subquery(query) => self.query(query),
            FunctionArguments::List(list) => {
                for argument in &list.args {
                    self.function_argument(argument)?;
                }
                for clause in &list.clauses {
                    self.function_clause(clause)?;
                }
                Ok(())
            }
        }
    }

    fn function(&mut self, function: &'source Function) -> Result<(), LookupError> {
        self.function_arguments(&function.parameters)?;
        self.function_arguments(&function.args)?;
        self.optional_expression(function.filter.as_deref())?;
        if let Some(window) = &function.over {
            self.window(window)?;
        }
        for order in &function.within_group {
            self.order_by(order)?;
        }
        if let Some(keep) = &function.keep {
            for order in &keep.order_by {
                self.order_by(order)?;
            }
        }
        Ok(())
    }

    fn wildcard_options(
        &mut self,
        options: &'source WildcardAdditionalOptions,
    ) -> Result<(), LookupError> {
        if let Some(replace) = &options.opt_replace {
            for item in &replace.items {
                self.expression(&item.expr)?;
            }
        }
        Ok(())
    }

    fn case_when(&mut self, case: &'source CaseWhen) -> Result<(), LookupError> {
        self.expression(&case.condition)?;
        self.expression(&case.result)
    }

    fn dictionary_field(&mut self, field: &'source DictionaryField) -> Result<(), LookupError> {
        self.expression(&field.value)
    }

    fn map_entry(&mut self, entry: &'source MapEntry) -> Result<(), LookupError> {
        self.expression(&entry.key)?;
        self.expression(&entry.value)
    }

    fn expression_with_many(
        &mut self,
        expression: &'source Expr,
        expressions: &'source [Expr],
    ) -> Result<(), LookupError> {
        self.expression(expression)?;
        self.expressions(expressions)
    }

    fn expression_triple(
        &mut self,
        first: &'source Expr,
        second: &'source Expr,
        third: &'source Expr,
    ) -> Result<(), LookupError> {
        self.expression(first)?;
        self.expression(second)?;
        self.expression(third)
    }

    fn trim_expression(
        &mut self,
        expression: &'source Expr,
        trim_what: Option<&'source Expr>,
        trim_characters: Option<&'source [Expr]>,
    ) -> Result<(), LookupError> {
        self.expression(expression)?;
        self.optional_expression(trim_what)?;
        if let Some(characters) = trim_characters {
            self.expressions(characters)?;
        }
        Ok(())
    }

    fn case_expression(
        &mut self,
        operand: Option<&'source Expr>,
        conditions: &'source [CaseWhen],
        else_result: Option<&'source Expr>,
    ) -> Result<(), LookupError> {
        self.optional_expression(operand)?;
        for case in conditions {
            self.case_when(case)?;
        }
        self.optional_expression(else_result)
    }

    fn expression_groups(&mut self, groups: &'source [Vec<Expr>]) -> Result<(), LookupError> {
        for group in groups {
            self.expressions(group)?;
        }
        Ok(())
    }

    fn dictionary_fields(&mut self, fields: &'source [DictionaryField]) -> Result<(), LookupError> {
        for field in fields {
            self.dictionary_field(field)?;
        }
        Ok(())
    }

    fn map_entries(&mut self, entries: &'source [MapEntry]) -> Result<(), LookupError> {
        for entry in entries {
            self.map_entry(entry)?;
        }
        Ok(())
    }

    fn in_target(&mut self, target: &'source InTarget) -> Result<(), LookupError> {
        match target {
            InTarget::List(list) => self.expressions(list),
            InTarget::Subquery(subquery) => self.query(subquery),
            InTarget::Unnest(array_expr) => self.expression(array_expr),
            InTarget::Table { name: _, args } => {
                if let Some(arguments) = args {
                    self.function_argument_list(arguments)?;
                }
                Ok(())
            }
        }
    }

    #[cfg_attr(feature = "std", recursive::recursive)]
    fn expression(&mut self, expression: &'source Expr) -> Result<(), LookupError> {
        self.query.expression(expression)?;
        match expression {
            Expr::In { expr, target, .. } => {
                self.expression(expr)?;
                self.in_target(target)
            }
            Expr::Exists { subquery, .. } | Expr::Subquery(subquery) => self.query(subquery),
            Expr::CompoundFieldAccess { root, access_chain, .. } => {
                self.expression(root)?;
                for access in access_chain {
                    self.access(access)?;
                }
                Ok(())
            }
            Expr::JsonAccess { value, path } => {
                self.expression(value)?;
                for element in &path.path {
                    self.json_path_element(element)?;
                }
                Ok(())
            }
            Expr::IsFalse(expression)
            | Expr::IsNotFalse(expression)
            | Expr::IsTrue(expression)
            | Expr::IsNotTrue(expression)
            | Expr::IsNull { expr: expression, .. }
            | Expr::IsNotNull { expr: expression, .. }
            | Expr::IsUnknown(expression)
            | Expr::IsNotUnknown(expression)
            | Expr::Nested(expression)
            | Expr::OuterJoin(expression)
            | Expr::Prior(expression)
            | Expr::IsJson { expr: expression, .. }
            | Expr::IsNormalized { expr: expression, .. }
            | Expr::UnaryOp { expr: expression, .. }
            | Expr::Cast { expr: expression, .. }
            | Expr::Extract { expr: expression, .. }
            | Expr::Ceil { expr: expression, .. }
            | Expr::Floor { expr: expression, .. }
            | Expr::Collate { expr: expression, .. }
            | Expr::Named { expr: expression, .. }
            | Expr::Prefixed { value: expression, .. } => self.expression(expression),
            Expr::Interval(interval) => self.expression(&interval.value),
            Expr::Lambda(lambda) => self.expression(&lambda.body),
            Expr::IsDistinctFrom(left, right)
            | Expr::IsNotDistinctFrom(left, right)
            | Expr::BinaryOp { left, right, .. }
            | Expr::AnyOp { left, right, .. }
            | Expr::AllOp { left, right, .. } => self.expression_pair(left, right),
            Expr::Like { expr, pattern, .. }
            | Expr::ILike { expr, pattern, .. }
            | Expr::SimilarTo { expr, pattern, .. }
            | Expr::RLike { expr, pattern, .. } => self.expression_pair(expr, pattern),
            Expr::AtTimeZone { timestamp, time_zone } => self.expression_pair(timestamp, time_zone),
            Expr::Position { expr, r#in } => self.expression_pair(expr, r#in),
            Expr::MemberOf(member) => self.expression_pair(&member.value, &member.array),
            Expr::Between { expr, low, high, .. } => self.expression_triple(expr, low, high),
            Expr::Convert { expr, styles, .. } => self.expression_with_many(expr, styles),
            Expr::Substring { expr, substring_from, substring_for, .. } => {
                self.expression(expr)?;
                self.optional_expression(substring_from.as_deref())?;
                self.optional_expression(substring_for.as_deref())
            }
            Expr::Trim { expr, trim_what, trim_characters, .. } => {
                self.trim_expression(expr, trim_what.as_deref(), trim_characters.as_deref())
            }
            Expr::Overlay { expr, overlay_what, overlay_from, overlay_for } => {
                self.expression(expr)?;
                self.expression(overlay_what)?;
                self.expression(overlay_from)?;
                self.optional_expression(overlay_for.as_deref())
            }
            Expr::Function(function) => self.function(function),
            Expr::Case { operand, conditions, else_result, .. } => {
                self.case_expression(operand.as_deref(), conditions, else_result.as_deref())
            }
            Expr::GroupingSets(groups) | Expr::Cube(groups) | Expr::Rollup(groups) => {
                self.expression_groups(groups)
            }
            Expr::Tuple(expressions) => self.expressions(expressions),
            Expr::Struct { values, .. } => self.expressions(values),
            Expr::Array(array) => self.expressions(&array.elem),
            Expr::Dictionary(fields) => self.dictionary_fields(fields),
            Expr::Map(map) => self.map_entries(&map.entries),
            Expr::Identifier(_)
            | Expr::CompoundIdentifier(_)
            | Expr::Value(_)
            | Expr::TypedString(_)
            | Expr::MatchAgainst { .. }
            | Expr::Wildcard(_)
            | Expr::QualifiedWildcard(_, _) => Ok(()),
        }
    }
}

fn derived_projection_source<'db, DB: DatabaseLike, D: Copy>(
    expression: &Expr,
    scope: &FromScope<'_, 'db, DB, D>,
    opaque: D,
) -> Result<Option<&'db DB::Table>, LookupError> {
    match column_source(expression, scope, scope.from_entry_count, opaque, false) {
        Ok(source) => Ok(source),
        Err(LookupError::AmbiguousTableLookup { .. }) => Ok(None),
        Err(error) => Err(error),
    }
}

fn append_select_item<'query, 'db, DB, P>(
    item: AstRef<'query, 'db, SelectItem>,
    scope: &P::Scope,
    location: P::Location,
    output_names: Option<&OutputNameSource<'_, 'query, 'db, DB, P::Definition>>,
    profile: &mut P,
    columns: &mut Vec<DerivedColumn<'query, 'db, DB, P::Definition>>,
) -> Result<bool, LookupError>
where
    DB: DatabaseLike,
    P: DerivationProfile<'query, 'db, DB>,
{
    match item.get() {
        SelectItem::UnnamedExpr(_) => {
            let Some(expression) = select_item_expression(item) else {
                return Ok(false);
            };
            let opaque = profile.opaque_definition();
            let (named, source) = {
                let data = profile.scope(scope);
                (
                    projection_output_name(
                        expression.get(),
                        &data.bases,
                        output_names,
                        columns.len(),
                        data.case,
                    ),
                    derived_projection_source(expression.get(), data, opaque)?,
                )
            };
            let Some((name, quoted)) = named else {
                return Ok(false);
            };
            let definition = projection_definition(expression, location, profile)?;
            columns.push(DerivedColumn {
                name,
                quoted,
                source,
                definition,
                marker: core::marker::PhantomData,
            });
            Ok(true)
        }
        SelectItem::ExprWithAlias { alias, .. } => {
            let Some(expression) = select_item_expression(item) else {
                return Ok(false);
            };
            let opaque = profile.opaque_definition();
            let source = derived_projection_source(expression.get(), profile.scope(scope), opaque)?;
            let definition = projection_definition(expression, location, profile)?;
            columns.push(DerivedColumn {
                name: alias.value.clone(),
                quoted: alias.quote_style.is_some(),
                source,
                definition,
                marker: core::marker::PhantomData,
            });
            Ok(true)
        }
        SelectItem::ExprWithAliases { .. }
        | SelectItem::QualifiedWildcard(SelectItemQualifiedWildcardKind::Expr(_), _) => Ok(false),
        SelectItem::Wildcard(options) => {
            let data = profile.scope(scope);
            if data.has_opaque() || wildcard_reshapes_output(options) {
                return Ok(false);
            }
            push_wildcard_columns(data, columns);
            Ok(true)
        }
        SelectItem::QualifiedWildcard(
            SelectItemQualifiedWildcardKind::ObjectName(object_name),
            options,
        ) => {
            if wildcard_reshapes_output(options) {
                return Ok(false);
            }
            let data = profile.scope(scope);
            let Some(expansion) =
                qualified_wildcard_columns(&data.bases, &data.derived, object_name, data.case)
            else {
                return Ok(false);
            };
            columns.extend(expansion.map(|column| column.column()));
            Ok(true)
        }
    }
}

/// Derives the output shape of a plain `SELECT`: each projected column's name
/// and pass-through source, enumerated from the projection (wildcards expand
/// over the `FROM` relations they stand for).
fn derive_select_shape<'query, 'db, DB, P>(
    select: AstRef<'query, 'db, Select>,
    cte_scope: &[CteShape<'query, 'db, DB, P::Definition>],
    output_names: Option<&OutputNameSource<'_, 'query, 'db, DB, P::Definition>>,
    deriving: Deriving<'_, 'db, DB>,
    parent: P::Cursor,
    profile: &mut P,
) -> Result<Option<DerivedShape<'query, 'db, DB, P::Definition>>, LookupError>
where
    DB: DatabaseLike,
    P: DerivationProfile<'query, 'db, DB>,
{
    let unsupported = !select.get().lateral_views.is_empty()
        || select.get().exclude.is_some()
        || select.get().value_table_mode.is_some()
        || !select.get().connect_by.is_empty();
    if unsupported && !P::INDEX_NESTED_QUERIES {
        return Ok(None);
    }
    let scope = collect_select_from(select, cte_scope, deriving, parent, profile)?;
    let location = profile.location(&scope);
    if P::INDEX_NESTED_QUERIES {
        index_select_expression_queries(select, cte_scope, deriving, location.into(), profile)?;
    }
    if unsupported {
        return Ok(None);
    }
    let mut columns = Vec::new();
    for item in select.map(|select| select.projection.as_slice()).iter() {
        if !append_select_item(item, &scope, location, output_names, profile, &mut columns)? {
            return Ok(None);
        }
    }
    let grouped = match &select.get().group_by {
        GroupByExpr::All(_) => true,
        GroupByExpr::Expressions(expressions, _) => !expressions.is_empty(),
    };
    let outer_join = has_outer_join(&select.get().from);
    let reads_non_preserving =
        profile.scope(&scope).derived.iter().any(|relation| !relation.shape.row_preserving);
    let row_preserving = select.get().distinct.is_none()
        && select.get().having.is_none()
        && select.get().qualify.is_none()
        && !grouped
        && !outer_join
        && !reads_non_preserving;
    if columns.len() > MAX_DERIVED_COLUMNS {
        return Ok(None);
    }
    Ok(Some(DerivedShape { columns, row_preserving }))
}

/// The output name a `schema.table.column` projection writes: PostgreSQL
/// labels such a column with the trailing name, but only when the reference
/// names a base table in that schema. An unresolvable reference belongs to a
/// statement PostgreSQL would reject, so it yields no name and the body
/// stays opaque rather than inventing an output column. A longer reference
/// has no name derived here.
fn three_part_output_name<DB: DatabaseLike, D: Copy>(
    parts: &[Ident],
    bases: &[FromTableRef<'_, '_, DB, D>],
    case: IdentifierCase,
) -> Option<(String, bool)> {
    let [schema, table, column] = parts else {
        return None;
    };
    let base = base_for_qualified_name(
        bases,
        (schema.value.as_str(), schema.quote_style.is_some()),
        (table.value.as_str(), table.quote_style.is_some()),
        false,
        usize::MAX,
        case,
    )?;
    base_exposes_column(base, column, case)
        .then(|| (column.value.clone(), column.quote_style.is_some()))
}

/// The relation a qualifier names.
enum QualifiedRelation<'scope, 'query, 'db, DB: DatabaseLike, D: Copy> {
    Base(&'scope FromTableRef<'query, 'db, DB, D>),
    Derived(&'scope DerivedRelationRef<'query, 'db, DB, D>),
}

/// One written identifier and whether it was quoted.
type NamePart<'name> = (&'name str, bool);

fn ident_part(ident: &Ident) -> NamePart<'_> {
    (ident.value.as_str(), ident.quote_style.is_some())
}

/// The optional schema and the relation a one- or two-part name writes.
fn object_name_qualifier(name: &ObjectName) -> Option<(Option<NamePart<'_>>, NamePart<'_>)> {
    match name.0.as_slice() {
        [table] => Some((None, ident_part(table.as_ident()?))),
        [schema, table] => {
            Some((Some(ident_part(schema.as_ident()?)), ident_part(table.as_ident()?)))
        }
        _ => None,
    }
}

/// Finds the visible relation a qualifier names, reading a bare name against
/// base relations before derived ones and a schema-qualified name against
/// base relations only.
fn qualified_relation<'scope, 'query, 'db, DB: DatabaseLike, D: Copy>(
    bases: &'scope [FromTableRef<'query, 'db, DB, D>],
    derived: &'scope [DerivedRelationRef<'query, 'db, DB, D>],
    (schema, (value, quoted)): (Option<NamePart<'_>>, NamePart<'_>),
    require_row_identity: bool,
    visible_entries: usize,
    case: IdentifierCase,
) -> Option<QualifiedRelation<'scope, 'query, 'db, DB, D>> {
    match schema {
        None => {
            base_for_qualifier(bases, value, quoted, require_row_identity, visible_entries, case)
                .map(QualifiedRelation::Base)
                .or_else(|| {
                    derived_for_qualifier(
                        derived,
                        value,
                        quoted,
                        require_row_identity,
                        visible_entries,
                        case,
                    )
                    .map(QualifiedRelation::Derived)
                })
        }
        Some(schema) => {
            base_for_qualified_name(
                bases,
                schema,
                (value, quoted),
                require_row_identity,
                visible_entries,
                case,
            )
            .map(QualifiedRelation::Base)
        }
    }
}

fn resolve_wildcard_target<'scope, 'query, 'db, DB: DatabaseLike, D: Copy>(
    bases: &'scope [FromTableRef<'query, 'db, DB, D>],
    derived: &'scope [DerivedRelationRef<'query, 'db, DB, D>],
    qualifier: &ObjectName,
    require_row_identity: bool,
    case: IdentifierCase,
) -> Option<QualifiedRelation<'scope, 'query, 'db, DB, D>> {
    qualified_relation(
        bases,
        derived,
        object_name_qualifier(qualifier)?,
        require_row_identity,
        usize::MAX,
        case,
    )
}

/// Each column a qualified `t.*` over `bases` and `derived` lists, a base
/// relation's in declaration order without the hidden ones, under the names
/// an alias column list gives them, or `None` when the qualifier names no
/// relation whose columns are known.
fn qualified_wildcard_columns<'scope, 'query, 'db, DB: DatabaseLike, D: Copy>(
    bases: &'scope [FromTableRef<'query, 'db, DB, D>],
    derived: &'scope [DerivedRelationRef<'query, 'db, DB, D>],
    qualifier: &ObjectName,
    case: IdentifierCase,
) -> Option<impl Iterator<Item = WildcardColumn<'scope, 'query, 'db, DB, D>>> {
    Some(relation_columns(&resolve_wildcard_target(bases, derived, qualifier, false, case)?))
}

/// Each column `relation` lists for a qualified `t.*`, a base relation's in
/// declaration order without the hidden ones, under the names an alias
/// column list gives them.
fn relation_columns<'scope, 'query, 'db, DB: DatabaseLike, D: Copy>(
    relation: &QualifiedRelation<'scope, 'query, 'db, DB, D>,
) -> impl Iterator<Item = WildcardColumn<'scope, 'query, 'db, DB, D>> + use<'scope, 'query, 'db, DB, D>
{
    let (base, relation) = match *relation {
        QualifiedRelation::Base(base) => (Some(base), None),
        QualifiedRelation::Derived(relation) => (None, Some(relation)),
    };
    let base_columns = base.into_iter().flat_map(|base| {
        (0..base.output_columns.len())
            .filter(move |&ordinal| !base.output_columns[ordinal].hidden)
            .map(move |ordinal| WildcardColumn::Base(base, ordinal))
    });
    let derived_columns = relation.into_iter().flat_map(|relation| {
        (0..relation.shape.columns.len())
            .map(move |ordinal| WildcardColumn::Derived(relation, ordinal))
    });
    base_columns.chain(derived_columns)
}

fn apply_alias_columns<'query, 'db, DB: DatabaseLike, D: Copy>(
    shape: Option<DerivedShape<'query, 'db, DB, D>>,
    alias: &TableAlias,
) -> Option<DerivedShape<'query, 'db, DB, D>> {
    let mut shape = shape?;
    if alias.columns.is_empty() {
        return Some(shape);
    }
    if alias.columns.len() > shape.columns.len() {
        return None;
    }
    for (column, alias_column) in shape.columns.iter_mut().zip(&alias.columns) {
        alias_column.name.value.clone_into(&mut column.name);
        column.quoted = alias_column.name.quote_style.is_some();
    }
    Some(shape)
}

fn find_cte<'query, 'db, 'scope, DB: DatabaseLike, D: Copy>(
    name: &ObjectName,
    cte_scope: &'scope [CteShape<'query, 'db, DB, D>],
    case: IdentifierCase,
) -> Option<&'scope CteShape<'query, 'db, DB, D>> {
    if name.0.len() != 1 {
        return None;
    }
    let (value, quoted) = object_name_last_part(name)?;
    cte_scope
        .iter()
        .rev()
        .find(|cte| case.identifiers_match(cte.name.value.get(), cte.name.quoted, value, quoted))
}

fn base_exposes_column<DB: DatabaseLike, D: Copy>(
    base: &FromTableRef<'_, '_, DB, D>,
    column: &Ident,
    case: IdentifierCase,
) -> bool {
    base.output_columns.iter().any(|candidate| {
        case.identifiers_match(
            &candidate.name,
            candidate.quoted,
            column.value.as_str(),
            column.quote_style.is_some(),
        )
    })
}

/// The column of a base relation a name reaches, with its position among the
/// relation's output columns.
fn find_base_column<'scope, DB: DatabaseLike, D: Copy>(
    base: &'scope FromTableRef<'_, '_, DB, D>,
    column: &Ident,
    case: IdentifierCase,
) -> Option<(usize, &'scope BaseColumnRef<D>)> {
    base.output_columns.iter().enumerate().find(|(_, candidate)| {
        case.identifiers_match(
            &candidate.name,
            candidate.quoted,
            column.value.as_str(),
            column.quote_style.is_some(),
        )
    })
}

fn key_matches(key: RelationKey<'_, '_>, value: &str, quoted: bool, case: IdentifierCase) -> bool {
    case.identifiers_match(key.value.get(), key.quoted, value, quoted)
}

fn base_for_qualifier<'scope, 'query, 'db, DB: DatabaseLike, D: Copy>(
    bases: &'scope [FromTableRef<'query, 'db, DB, D>],
    value: &str,
    quoted: bool,
    require_row_identity: bool,
    visible_entries: usize,
    case: IdentifierCase,
) -> Option<&'scope FromTableRef<'query, 'db, DB, D>> {
    bases
        .iter()
        .filter(|base| base.entry_index < visible_entries)
        .filter(|base| !require_row_identity || base.yields_source_rows())
        .find(|base| key_matches(base.key, value, quoted, case))
}

fn base_for_qualified_name<'scope, 'query, 'db, DB: DatabaseLike, D: Copy>(
    bases: &'scope [FromTableRef<'query, 'db, DB, D>],
    schema: (&str, bool),
    table_part: (&str, bool),
    require_row_identity: bool,
    visible_entries: usize,
    case: IdentifierCase,
) -> Option<&'scope FromTableRef<'query, 'db, DB, D>> {
    bases
        .iter()
        .filter(|base| base.entry_index < visible_entries)
        .filter(|base| !require_row_identity || base.yields_source_rows())
        .find(|base| {
            base.schema_key.is_some_and(|stored| {
                key_matches(stored, schema.0, schema.1, case)
                    && key_matches(base.key, table_part.0, table_part.1, case)
            })
        })
}

fn derived_for_qualifier<'scope, 'query, 'db, DB: DatabaseLike, D: Copy>(
    derived: &'scope [DerivedRelationRef<'query, 'db, DB, D>],
    value: &str,
    quoted: bool,
    require_row_identity: bool,
    visible_entries: usize,
    case: IdentifierCase,
) -> Option<&'scope DerivedRelationRef<'query, 'db, DB, D>> {
    derived
        .iter()
        .filter(|relation| relation.entry_index < visible_entries)
        .find(|relation| relation.key.is_some_and(|key| key_matches(key, value, quoted, case)))
        .filter(|relation| {
            !require_row_identity || (relation.shape.row_preserving && !relation.nullable)
        })
}

enum DerivedMatch<'scope, 'query, 'db, DB: DatabaseLike, D: Copy> {
    /// The one column the name reaches, with its position in the shape.
    Column(usize, &'scope DerivedColumn<'query, 'db, DB, D>),
    Ambiguous,
}

fn find_derived_column<'scope, 'query, 'db, DB: DatabaseLike, D: Copy>(
    columns: &'scope [DerivedColumn<'query, 'db, DB, D>],
    column: &Ident,
    case: IdentifierCase,
) -> Option<DerivedMatch<'scope, 'query, 'db, DB, D>> {
    let mut matches = columns.iter().enumerate().filter(|(_, candidate)| {
        case.identifiers_match(
            &candidate.name,
            candidate.quoted,
            column.value.as_str(),
            column.quote_style.is_some(),
        )
    });
    let (position, first) = matches.next()?;
    if matches.next().is_some() {
        return Some(DerivedMatch::Ambiguous);
    }
    Some(DerivedMatch::Column(position, first))
}

/// The origin of column `ordinal` of a derived relation, which is its `FROM`
/// item, the join whose merged columns a `USING (...) AS alias` names, or a
/// parameter of the function whose body is resolved.
fn derived_origin<DB: DatabaseLike, D: Copy>(
    relation: &DerivedRelationRef<'_, '_, DB, D>,
    ordinal: usize,
) -> ColumnOrigin {
    match relation.origin {
        RelationOrigin::Factor(factor) => ColumnOrigin::Entry { factor, ordinal },
        RelationOrigin::Merge(join) => ColumnOrigin::Merged { join, ordinal },
        RelationOrigin::Parameters => ColumnOrigin::Parameter,
    }
}

fn single_source_relation<'db, DB: DatabaseLike, D: Copy>(
    relation: &DerivedRelationRef<'_, 'db, DB, D>,
    database: &DB,
) -> Option<&'db DB::Table> {
    if !relation.shape.row_preserving {
        return None;
    }
    let first = relation.shape.columns.first()?.source?;
    relation
        .shape
        .columns
        .iter()
        .all(|column| {
            column.source.is_some_and(|table| database.table_id(table) == database.table_id(first))
        })
        .then_some(first)
}

fn relation_key_display<DB: DatabaseLike, D: Copy>(
    relation: &DerivedRelationRef<'_, '_, DB, D>,
) -> String {
    match relation.key {
        Some(key) if key.quoted => format!("\"{}\"", key.value.get()),
        Some(key) => key.value.get().to_string(),
        None => "(subquery)".to_string(),
    }
}

struct ResolvedColumn<'scope, 'db, DB: DatabaseLike, D: Copy> {
    source: Option<&'db DB::Table>,
    definition: D,
    /// The relation alias or CTE name a qualifier matched, or the stored
    /// table's own declared name when the reference reached it unaliased.
    /// `None` when no single relation stands behind the match, as for an
    /// unqualified reference through a `USING`/`NATURAL` merge, or an
    /// anonymous derived relation.
    relation: Option<(&'scope str, bool)>,
    /// The name this reference is exposed under at the binding it matched.
    /// This is a `SELECT` list alias, a `WITH` column list alias, or the
    /// stored column name, and is `None` only alongside an opaque or
    /// ambiguous match, where no single declared name answers for it.
    exposed: Option<(&'scope str, bool)>,
    /// The `FROM` item and column the reference reached.
    origin: ColumnOrigin,
    /// The relation of the scope the reference reached, `None` for a merged,
    /// opaque or ambiguous match.
    reached: Option<LocalRelation>,
}

impl<DB: DatabaseLike, D: Copy> ResolvedColumn<'_, '_, DB, D> {
    /// A match no single column stands behind, reading `opaque`.
    fn unknown(opaque: D) -> Self {
        Self {
            source: None,
            definition: opaque,
            relation: None,
            exposed: None,
            origin: ColumnOrigin::Unknown,
            reached: None,
        }
    }
}

enum LookupOutcome<T> {
    Found(T),
    SearchParent,
    Stop,
}

/// The merges of a column name that are complete among the first
/// `visible_entries` entries.
fn visible_merges<'scope, D>(
    merged: &'scope [MergedName<D>],
    column: &Ident,
    visible_entries: usize,
    case: IdentifierCase,
) -> impl Iterator<Item = &'scope MergedName<D>> + Clone {
    merged.iter().filter(move |merged| {
        merged.subsumed <= visible_entries
            && case.identifiers_match(
                &merged.name,
                merged.quoted,
                column.value.as_str(),
                column.quote_style.is_some(),
            )
    })
}

fn opaque_qualifier_matches_key(
    key: RelationKey<'_, '_>,
    schema: Option<RelationKey<'_, '_>>,
    (schema_part, (table, quoted)): (Option<NamePart<'_>>, NamePart<'_>),
    case: IdentifierCase,
) -> bool {
    key_matches(key, table, quoted, case)
        && schema_part.is_none_or(|(value, quoted)| {
            schema.is_some_and(|schema| key_matches(schema, value, quoted, case))
        })
}

fn opaque_qualifier_matches(
    identity: &OpaqueIdentity<'_, '_>,
    qualifier: (Option<NamePart<'_>>, NamePart<'_>),
    case: IdentifierCase,
) -> bool {
    match identity {
        OpaqueIdentity::Known { key, schema } => {
            opaque_qualifier_matches_key(*key, *schema, qualifier, case)
        }
        OpaqueIdentity::Anonymous => false,
    }
}

/// The identity a resolved reference exposes for a base relation. It is the
/// declared alias when the `FROM` item carries one, or the table's own
/// declared name otherwise, so an unaliased reference exposes the name
/// PostgreSQL stores it under rather than whatever case the caller wrote.
fn base_relation_identity<'scope, DB: DatabaseLike, D: Copy>(
    base: &'scope FromTableRef<'_, '_, DB, D>,
) -> (&'scope str, bool) {
    if base.has_alias {
        (base.key.value.get(), base.key.quoted)
    } else {
        (base.table.table_name(), base.table.table_name_is_quoted())
    }
}

/// The relation key behind [`base_relation_identity`], held for as long as
/// the query and the database are borrowed.
fn base_relation_key<'query, 'db, DB: DatabaseLike, D: Copy>(
    base: &FromTableRef<'query, 'db, DB, D>,
) -> RelationKey<'query, 'db> {
    if base.has_alias {
        base.key
    } else {
        RelationKey {
            value: AstRef::Database(base.table.table_name()),
            quoted: base.table.table_name_is_quoted(),
        }
    }
}

fn unqualified_definition_local<'scope, 'db, DB: DatabaseLike, D: Copy>(
    scope: &'scope FromScope<'_, 'db, DB, D>,
    visible_entries: usize,
    opaque: D,
    column: &Ident,
    require_row_identity: bool,
    case: IdentifierCase,
) -> Result<LookupOutcome<ResolvedColumn<'scope, 'db, DB, D>>, LookupError> {
    if scope.qualified_only {
        return Ok(LookupOutcome::SearchParent);
    }
    if scope.unqualified_poison
        || scope.opaque.iter().any(|entry| entry.entry_index < visible_entries)
    {
        return Ok(LookupOutcome::Found(ResolvedColumn::unknown(opaque)));
    }
    let mut definitions = Vec::new();
    let mut candidates = Vec::new();
    let merges = visible_merges(&scope.merged, column, visible_entries, case);
    for merged in merges.clone() {
        definitions.push(ResolvedColumn {
            source: None,
            definition: merged.definition,
            relation: None,
            exposed: Some((merged.name.as_str(), merged.quoted)),
            origin: ColumnOrigin::Merged { join: merged.join, ordinal: merged.ordinal },
            reached: None,
        });
    }
    let exposed = |entry_index: usize| {
        entry_index < visible_entries && !merges.clone().any(|merged| absorbs(merged, entry_index))
    };
    for (index, base) in
        scope.bases.iter().enumerate().filter(|(_, base)| exposed(base.entry_index))
    {
        if let Some((ordinal, base_column)) = find_base_column(base, column, case) {
            definitions.push(ResolvedColumn {
                source: (!require_row_identity || base.yields_source_rows()).then_some(base.table),
                definition: base_column.definition,
                relation: Some(base_relation_identity(base)),
                exposed: Some((base_column.name.as_str(), base_column.quoted)),
                origin: ColumnOrigin::Entry { factor: base.factor, ordinal },
                reached: Some(base.local_relation(index)),
            });
            candidates.push(render_table_candidate(base.table));
        }
    }
    for (index, relation) in
        scope.derived.iter().enumerate().filter(|(_, relation)| exposed(relation.entry_index))
    {
        match find_derived_column(&relation.shape.columns, column, case) {
            Some(DerivedMatch::Column(ordinal, found)) => {
                definitions.push(ResolvedColumn {
                    source: (!require_row_identity || !relation.nullable)
                        .then_some(found.source)
                        .flatten(),
                    definition: found.definition,
                    relation: relation.identity.as_ref().map(|key| (key.value.get(), key.quoted)),
                    exposed: Some((found.name.as_str(), found.quoted)),
                    origin: derived_origin(relation, ordinal),
                    reached: Some(LocalRelation {
                        table: false,
                        index,
                        null_extended: relation.nullable,
                        constrained: false,
                    }),
                });
                candidates.push(relation_key_display(relation));
            }
            Some(DerivedMatch::Ambiguous) => {
                definitions.push(ResolvedColumn::unknown(opaque));
                definitions.push(ResolvedColumn::unknown(opaque));
                candidates.push(relation_key_display(relation));
            }
            None => {}
        }
    }
    match definitions.len() {
        0 => Ok(LookupOutcome::SearchParent),
        1 => Ok(LookupOutcome::Found(definitions.swap_remove(0))),
        _ => {
            candidates.sort_unstable();
            candidates.dedup();
            Err(LookupError::AmbiguousTableLookup {
                object_name: scope.dialect.stored_name(column),
                candidates,
                site: crate::errors::AmbiguousLookupSite::Column,
            })
        }
    }
}

/// What a relation qualifier reaches in one scope.
enum QualifierMatch<'scope, 'query, 'db, DB: DatabaseLike, D: Copy> {
    Relation(QualifiedRelation<'scope, 'query, 'db, DB, D>),
    Opaque,
}

fn qualifier_local<'scope, 'query, 'db, DB: DatabaseLike, D: Copy>(
    scope: &'scope FromScope<'query, 'db, DB, D>,
    visible_entries: usize,
    qualifier: (Option<NamePart<'_>>, NamePart<'_>),
    require_row_identity: bool,
    case: IdentifierCase,
) -> Option<QualifierMatch<'scope, 'query, 'db, DB, D>> {
    if let Some(relation) = qualified_relation(
        &scope.bases,
        &scope.derived,
        qualifier,
        require_row_identity,
        visible_entries,
        case,
    ) {
        return Some(QualifierMatch::Relation(relation));
    }
    scope
        .opaque
        .iter()
        .any(|entry| {
            entry.entry_index < visible_entries
                && opaque_qualifier_matches(&entry.identity, qualifier, case)
        })
        .then_some(QualifierMatch::Opaque)
}

/// The identity a reference through a qualified relation exposes.
fn qualified_relation_identity<'scope, DB: DatabaseLike, D: Copy>(
    relation: &QualifiedRelation<'scope, '_, '_, DB, D>,
) -> Option<(&'scope str, bool)> {
    match relation {
        QualifiedRelation::Base(base) => Some(base_relation_identity(base)),
        QualifiedRelation::Derived(relation) => {
            relation.identity.as_ref().map(|key| (key.value.get(), key.quoted))
        }
    }
}

/// Resolves a relation qualifier with no column in one scope, answering the
/// identity it matched, or `None` for an opaque relation.
fn resolve_relation_local<'scope, DB: DatabaseLike, D: Copy>(
    scope: &'scope FromScope<'_, '_, DB, D>,
    visible_entries: usize,
    qualifier: &ObjectName,
) -> LookupOutcome<Option<(&'scope str, bool)>> {
    let Some(qualifier) = object_name_qualifier(qualifier) else {
        return LookupOutcome::Stop;
    };
    match qualifier_local(scope, visible_entries, qualifier, false, scope.case) {
        Some(QualifierMatch::Relation(relation)) => {
            LookupOutcome::Found(qualified_relation_identity(&relation))
        }
        Some(QualifierMatch::Opaque) => LookupOutcome::Found(None),
        None => LookupOutcome::SearchParent,
    }
}

fn resolve_qualified_definition<'scope, 'db, DB: DatabaseLike, D: Copy>(
    scope: &'scope FromScope<'_, 'db, DB, D>,
    visible_entries: usize,
    opaque: D,
    qualifier: (Option<NamePart<'_>>, NamePart<'_>),
    column: &Ident,
    require_row_identity: bool,
    case: IdentifierCase,
) -> Result<LookupOutcome<ResolvedColumn<'scope, 'db, DB, D>>, LookupError> {
    let Some(matched) =
        qualifier_local(scope, visible_entries, qualifier, require_row_identity, case)
    else {
        return Ok(LookupOutcome::SearchParent);
    };
    let relation = match matched {
        QualifierMatch::Relation(relation) => relation,
        QualifierMatch::Opaque => {
            return Ok(LookupOutcome::Found(ResolvedColumn::unknown(opaque)));
        }
    };
    let identity = qualified_relation_identity(&relation);
    match relation {
        QualifiedRelation::Base(base) => {
            Ok(match find_base_column(base, column, case) {
                Some((ordinal, column)) => {
                    LookupOutcome::Found(ResolvedColumn {
                        source: Some(base.table),
                        definition: column.definition,
                        relation: identity,
                        exposed: Some((column.name.as_str(), column.quoted)),
                        origin: ColumnOrigin::Entry { factor: base.factor, ordinal },
                        reached: Some(base.local_relation(position_of(&scope.bases, base))),
                    })
                }
                None => LookupOutcome::Stop,
            })
        }
        QualifiedRelation::Derived(relation) => {
            match find_derived_column(&relation.shape.columns, column, case) {
                Some(DerivedMatch::Column(ordinal, column)) => {
                    Ok(LookupOutcome::Found(ResolvedColumn {
                        source: column.source,
                        definition: column.definition,
                        relation: identity,
                        exposed: Some((column.name.as_str(), column.quoted)),
                        origin: derived_origin(relation, ordinal),
                        reached: Some(LocalRelation {
                            table: false,
                            index: position_of(&scope.derived, relation),
                            null_extended: relation.nullable,
                            constrained: false,
                        }),
                    }))
                }
                Some(DerivedMatch::Ambiguous) => {
                    Err(LookupError::AmbiguousTableLookup {
                        object_name: scope.dialect.stored_name(column),
                        site: crate::errors::AmbiguousLookupSite::Column,
                        candidates: vec![relation_key_display(relation)],
                    })
                }
                None => Ok(LookupOutcome::Stop),
            }
        }
    }
}

/// The position of `item` among `items`, which hold it.
fn position_of<T>(items: &[T], item: &T) -> usize {
    items.iter().position(|held| core::ptr::eq(held, item)).unwrap_or_default()
}

fn resolve_definition_local<'scope, 'db, DB: DatabaseLike, D: Copy>(
    scope: &'scope FromScope<'_, 'db, DB, D>,
    visible_entries: usize,
    opaque: D,
    expression: &Expr,
    require_row_identity: bool,
    case: IdentifierCase,
) -> Result<LookupOutcome<ResolvedColumn<'scope, 'db, DB, D>>, LookupError> {
    match expression {
        Expr::Identifier(column) => {
            unqualified_definition_local(
                scope,
                visible_entries,
                opaque,
                column,
                require_row_identity,
                case,
            )
        }
        Expr::CompoundIdentifier(parts) => {
            let (qualifier, column) = match parts.as_slice() {
                [table, column] => ((None, ident_part(table)), column),
                [schema, table, column] => ((Some(ident_part(schema)), ident_part(table)), column),
                _ => return Ok(LookupOutcome::Stop),
            };
            resolve_qualified_definition(
                scope,
                visible_entries,
                opaque,
                qualifier,
                column,
                require_row_identity,
                case,
            )
        }
        _ => Ok(LookupOutcome::Stop),
    }
}

fn column_source<'db, DB: DatabaseLike, D: Copy>(
    expression: &Expr,
    scope: &FromScope<'_, 'db, DB, D>,
    visible_entries: usize,
    opaque: D,
    require_row_identity: bool,
) -> Result<Option<&'db DB::Table>, LookupError> {
    if require_row_identity
        && scope
            .derived
            .iter()
            .filter(|relation| relation.entry_index < visible_entries)
            .any(|relation| !relation.shape.row_preserving)
    {
        return Ok(None);
    }
    match resolve_definition_local(
        scope,
        visible_entries,
        opaque,
        expression,
        require_row_identity,
        scope.case,
    )? {
        LookupOutcome::Found(column) => Ok(column.source),
        LookupOutcome::SearchParent | LookupOutcome::Stop => Ok(None),
    }
}

/// A base table's output names with the alias column list applied
/// positionally. PostgreSQL replaces the originals with the aliases (a
/// partial list keeps the tail's own names). More aliases than columns is a
/// mismatch PostgreSQL rejects, reported here as `None` so the relation
/// stays opaque.
fn aliased_output_columns<'query, 'db, DB, P>(
    table: &'db DB::Table,
    alias: Option<AstRef<'query, 'db, TableAlias>>,
    database: &'db DB,
    profile: &mut P,
) -> Result<Option<BaseColumns<P::Definition>>, LookupError>
where
    DB: DatabaseLike,
    P: DerivationProfile<'query, 'db, DB>,
{
    let mut output_columns = table
        .columns(database)?
        .map(|column| {
            Ok(BaseColumnRef {
                name: column.column_name().to_string(),
                quoted: column.column_name_is_quoted(),
                hidden: column.is_hidden(database)?,
                definition: profile.column_definition(table, column, database),
            })
        })
        .collect::<Result<Vec<_>, LookupError>>()?;
    if let Some(table_alias) = alias
        && !table_alias.get().columns.is_empty()
    {
        if table_alias.get().columns.len() > output_columns.len() {
            return Ok(None);
        }
        for (column, alias_column) in output_columns.iter_mut().zip(&table_alias.get().columns) {
            alias_column.name.value.clone_into(&mut column.name);
            column.quoted = alias_column.name.quote_style.is_some();
        }
    }
    Ok(Some(output_columns))
}

/// Records a `FROM` relation that names a view, deriving its output columns
/// from the definition the database holds.
///
/// A view's definition is resolved in its own context, so the enclosing
/// statement's `WITH` items are not in scope inside it. Its own column list
/// renames what the definition produces, positionally, and the `FROM` alias's
/// column list then renames again on top, both as PostgreSQL applies them.
///
/// A materialized view answers column references the same way, because a
/// column's declared type is inherited from what it reads and cannot go stale.
/// Its rows, though, are a snapshot taken when it was last populated rather
/// than the current rows of anything, so its shape never preserves row
/// identity and the row-identity question stops there.
///
/// A reference reaching a view already being derived closes a cycle, which
/// PostgreSQL accepts at creation and refuses only on read, so the reference
/// stays opaque rather than recursing.
fn collect_view_factor<'query, 'db, DB, P>(
    name: AstRef<'query, 'db, ObjectName>,
    alias: Option<AstRef<'query, 'db, TableAlias>>,
    key: RelationKey<'query, 'db>,
    schema: Option<RelationKey<'query, 'db>>,
    factor: usize,
    deriving: Deriving<'_, 'db, DB>,
    profile: &mut P,
) -> Result<FactorContribution<'query, 'db, DB, P::Definition>, LookupError>
where
    DB: DatabaseLike,
    P: DerivationProfile<'query, 'db, DB>,
{
    let Some(target) = target_name_from_object_name(name.get()) else {
        return Ok(opaque_factor(OpaqueIdentity::Known { key, schema }));
    };
    let (view, row_preserving) = if let Some(view) = deriving.view(target.clone())? {
        (DerivingView::Plain(view), true)
    } else if let Some(view) = deriving.materialized_view(target)? {
        (DerivingView::Materialized(view), false)
    } else {
        return Ok(opaque_factor(OpaqueIdentity::Known { key, schema }));
    };
    let shape = derive_view_shape(view, row_preserving, deriving, profile)?;
    let shape = match alias {
        Some(table_alias) => apply_alias_columns(shape, table_alias.get()),
        None => shape,
    };
    let Some(shape) = shape else {
        return Ok(opaque_factor(OpaqueIdentity::Known { key, schema }));
    };
    let names = derived_column_names(&shape.columns);
    let identity = Some(alias.map_or_else(
        || {
            let (view_name, view_quoted) = view.view_identity();
            RelationKey { value: AstRef::Database(view_name), quoted: view_quoted }
        },
        alias_key,
    ));
    Ok(FactorContribution {
        relation: RelationContribution::Derived(DerivedRelationRef {
            key: Some(key),
            identity,
            shape,
            nullable: false,
            entry_index: 0,
            origin: RelationOrigin::Factor(factor),
            view: Some(view),
        }),
        names: Some(names),
    })
}

/// The output shape of a view's definition, with the view's own column list
/// applied, or [`None`] when the definition's columns cannot be enumerated or
/// the reference closes a cycle. Every reading of a view shares the
/// definitions of its columns.
fn derive_view_shape<'query, 'db, DB, P>(
    view: DerivingView<'db, DB>,
    row_preserving: bool,
    deriving: Deriving<'_, 'db, DB>,
    profile: &mut P,
) -> Result<Option<DerivedShape<'query, 'db, DB, P::Definition>>, LookupError>
where
    DB: DatabaseLike,
    P: DerivationProfile<'query, 'db, DB>,
{
    if let Some(depth) = deriving.deriving_depth(view) {
        profile.view_shapes().close_cycle(depth);
        return Ok(None);
    }
    let key = (view.address(), ptr::from_ref(deriving.database).addr());
    let known = profile.view_shapes().shapes.get(&key).cloned();
    let mut shape = if let Some(known) = known {
        known
    } else {
        let depth = deriving.views.map_or(0, |frame| frame.depth + 1);
        let enclosing = mem::take(&mut profile.view_shapes().cycle);
        let shape = derive_definition_shape(view, depth, deriving, profile)?;
        let views = profile.view_shapes();
        if views.cycle.is_none_or(|outermost| outermost >= depth) {
            views.shapes.insert(key, shape.clone());
            views.cycle = enclosing;
        } else if let Some(enclosing) = enclosing {
            views.close_cycle(enclosing);
        }
        shape
    };
    if let Some(shape) = &mut shape {
        shape.row_preserving &= row_preserving;
    }
    Ok(shape)
}

/// Derives the shape [`derive_view_shape`] answers for a view at `depth` in
/// the chain, as though every read of the view preserved its rows.
fn derive_definition_shape<'query, 'db, DB, P>(
    view: DerivingView<'db, DB>,
    depth: usize,
    deriving: Deriving<'_, 'db, DB>,
    profile: &mut P,
) -> Result<Option<DerivedShape<'query, 'db, DB, P::Definition>>, LookupError>
where
    DB: DatabaseLike,
    P: DerivationProfile<'query, 'db, DB>,
{
    let (definition, declared) = match view {
        DerivingView::Plain(view) => (view.definition(), view.declared_column_names()),
        DerivingView::Materialized(view) => (view.definition(), view.declared_column_names()),
    };
    let frame = DerivingFrame { view, depth, parent: deriving.views };
    let inner = Deriving { views: Some(&frame), ..Deriving::stored(deriving.database) };
    let output_names = (!declared.is_empty()).then_some(OutputNameSource::Declared(declared));
    let parent = profile.no_parent();
    let stored = StoredQuery::View { query: definition, database: deriving.database };
    let Some(mut shape) = profile.derive_stored(stored, |profile| {
        derive_query_shape(AstRef::Database(definition), &[], output_names, inner, parent, profile)
    })?
    else {
        return Ok(None);
    };
    if declared.len() > shape.columns.len() {
        return Ok(None);
    }
    for (column, (declared_name, declared_quoted)) in shape.columns.iter_mut().zip(declared.iter())
    {
        declared_name.clone_into(&mut column.name);
        column.quoted = *declared_quoted;
    }
    Ok(Some(shape))
}

fn derived_column_names<DB: DatabaseLike, D: Copy>(
    columns: &[DerivedColumn<'_, '_, DB, D>],
) -> Vec<(String, bool)> {
    columns.iter().map(|column| (column.name.clone(), column.quoted)).collect()
}

fn alias_key<'query, 'db>(alias: AstRef<'query, 'db, TableAlias>) -> RelationKey<'query, 'db> {
    ident_key(alias.map(|alias| &alias.name))
}

fn ident_key<'query, 'db>(ident: AstRef<'query, 'db, Ident>) -> RelationKey<'query, 'db> {
    RelationKey {
        value: ident.map(|ident| ident.value.as_str()),
        quoted: ident.get().quote_style.is_some(),
    }
}

fn object_name_key<'query, 'db>(
    name: AstRef<'query, 'db, ObjectName>,
) -> Option<RelationKey<'query, 'db>> {
    match name {
        AstRef::Query(name) => {
            let part = name.0.last()?.as_ident()?;
            Some(RelationKey {
                value: AstRef::Query(part.value.as_str()),
                quoted: part.quote_style.is_some(),
            })
        }
        AstRef::Database(name) => {
            let part = name.0.last()?.as_ident()?;
            Some(RelationKey {
                value: AstRef::Database(part.value.as_str()),
                quoted: part.quote_style.is_some(),
            })
        }
    }
}

fn object_name_schema<'query, 'db>(
    name: AstRef<'query, 'db, ObjectName>,
) -> Option<RelationKey<'query, 'db>> {
    match name {
        AstRef::Query(name) if name.0.len() == 2 => {
            let part = name.0.first()?.as_ident()?;
            Some(RelationKey {
                value: AstRef::Query(part.value.as_str()),
                quoted: part.quote_style.is_some(),
            })
        }
        AstRef::Database(name) if name.0.len() == 2 => {
            let part = name.0.first()?.as_ident()?;
            Some(RelationKey {
                value: AstRef::Database(part.value.as_str()),
                quoted: part.quote_style.is_some(),
            })
        }
        AstRef::Query(_) | AstRef::Database(_) => None,
    }
}

/// The key of the schema `table` lives in, the default schema for one stored
/// without a qualifier.
fn stored_schema_key<'query, DB: DatabaseLike>(
    namespaces: Namespaces,
    table: &DB::Table,
) -> RelationKey<'query, '_> {
    RelationKey {
        value: AstRef::Database(table.table_schema().unwrap_or(namespaces.default_schema())),
        quoted: table.table_schema().is_some() && table.table_schema_is_quoted(),
    }
}

fn opaque_factor<'query, 'db, DB: DatabaseLike, D: Copy>(
    identity: OpaqueIdentity<'query, 'db>,
) -> FactorContribution<'query, 'db, DB, D> {
    FactorContribution { relation: RelationContribution::Opaque(identity), names: None }
}

fn factor_alias<'query, 'db>(
    factor: AstRef<'query, 'db, TableFactor>,
) -> Option<AstRef<'query, 'db, TableAlias>> {
    factor.try_map(|factor| {
        match factor {
            TableFactor::Table { alias, .. }
            | TableFactor::Derived { alias, .. }
            | TableFactor::TableFunction { alias, .. }
            | TableFactor::Function { alias, .. }
            | TableFactor::UNNEST { alias, .. }
            | TableFactor::JsonTable { alias, .. }
            | TableFactor::OpenJsonTable { alias, .. }
            | TableFactor::NestedJoin { alias, .. }
            | TableFactor::Pivot { alias, .. }
            | TableFactor::Unpivot { alias, .. }
            | TableFactor::MatchRecognize { alias, .. }
            | TableFactor::XmlTable { alias, .. }
            | TableFactor::SemanticView { alias, .. } => alias.as_ref(),
            TableFactor::UnpivotExpr { .. } => None,
        }
    })
}

fn factor_name<'query, 'db>(
    factor: AstRef<'query, 'db, TableFactor>,
) -> Option<AstRef<'query, 'db, ObjectName>> {
    factor.try_map(|factor| {
        match factor {
            TableFactor::Table { name, .. } | TableFactor::Function { name, .. } => Some(name),
            _ => None,
        }
    })
}

fn derived_factor_query<'query, 'db>(
    factor: AstRef<'query, 'db, TableFactor>,
) -> Option<AstRef<'query, 'db, Query>> {
    factor.try_map(|factor| {
        match factor {
            TableFactor::Derived { subquery, .. } => Some(subquery.as_ref()),
            _ => None,
        }
    })
}

fn table_function_expression<'query, 'db>(
    factor: AstRef<'query, 'db, TableFactor>,
) -> Option<AstRef<'query, 'db, Expr>> {
    factor.try_map(|factor| {
        match factor {
            TableFactor::TableFunction { expr, .. } => Some(expr),
            _ => None,
        }
    })
}

fn table_function_name<'query, 'db>(
    factor: AstRef<'query, 'db, TableFactor>,
) -> Option<AstRef<'query, 'db, ObjectName>> {
    match table_function_expression(factor)? {
        AstRef::Query(Expr::Function(function)) => Some(AstRef::Query(&function.name)),
        AstRef::Database(Expr::Function(function)) => Some(AstRef::Database(&function.name)),
        AstRef::Query(_) | AstRef::Database(_) => None,
    }
}

fn opaque_identity_from_alias<'query, 'db>(
    alias: Option<AstRef<'query, 'db, TableAlias>>,
) -> OpaqueIdentity<'query, 'db> {
    alias.map_or(OpaqueIdentity::Anonymous, |alias| {
        OpaqueIdentity::Known { key: alias_key(alias), schema: None }
    })
}

fn collect_table_factor<'query, 'db, DB, P>(
    factor: AstRef<'query, 'db, TableFactor>,
    has_arguments: bool,
    deriving: Deriving<'_, 'db, DB>,
    cte_scope: &[CteShape<'query, 'db, DB, P::Definition>],
    profile: &mut P,
) -> Result<FactorContribution<'query, 'db, DB, P::Definition>, LookupError>
where
    DB: DatabaseLike,
    P: DerivationProfile<'query, 'db, DB>,
{
    let Some(name) = factor_name(factor) else {
        return Ok(opaque_factor(OpaqueIdentity::Anonymous));
    };
    let alias = factor_alias(factor);
    let Some(key) = alias.map(alias_key).or_else(|| object_name_key(name)) else {
        return Ok(opaque_factor(OpaqueIdentity::Anonymous));
    };
    let schema = alias.is_none().then(|| object_name_schema(name)).flatten();
    let address = factor_address(factor.get());
    if has_arguments {
        return Ok(opaque_factor(OpaqueIdentity::Known { key, schema: None }));
    }
    if let Some(cte) = find_cte(name.get(), cte_scope, deriving.case) {
        let shape = match (cte.shape.clone(), alias) {
            (Some(shape), Some(table_alias)) => apply_alias_columns(Some(shape), table_alias.get()),
            (shape, _) => shape,
        };
        let Some(shape) = shape else {
            return Ok(opaque_factor(OpaqueIdentity::Known { key, schema: None }));
        };
        let names = derived_column_names(&shape.columns);
        return Ok(FactorContribution {
            relation: RelationContribution::Derived(DerivedRelationRef {
                key: Some(key),
                identity: Some(alias.map_or(cte.name, alias_key)),
                shape,
                nullable: false,
                entry_index: 0,
                origin: RelationOrigin::Factor(address),
                view: None,
            }),
            names: Some(names),
        });
    }
    let database = deriving.database;
    let Some(table) = deriving.table(name.get())? else {
        return collect_view_factor(name, alias, key, schema, address, deriving, profile);
    };
    let Some(output_columns) = aliased_output_columns(table, alias, database, profile)? else {
        return Ok(opaque_factor(OpaqueIdentity::Known { key, schema }));
    };
    let names = output_columns.iter().map(|column| (column.name.clone(), column.quoted)).collect();
    let only = matches!(
        factor.get(),
        TableFactor::Table { inheritance: Some(TableInheritance::Only { .. }), .. }
    );
    let reads_inheritors = !only && table.inheritors(database)?.next().is_some();
    Ok(FactorContribution {
        relation: RelationContribution::Base(FromTableRef {
            key,
            schema_key: alias
                .is_none()
                .then(|| stored_schema_key::<DB>(Namespaces::of_database(database), table)),
            table,
            has_alias: alias.is_some(),
            nullable: false,
            unconstrained: false,
            reads_inheritors,
            entry_index: 0,
            output_columns,
            factor: address,
        }),
        names: Some(names),
    })
}

/// An `unnest` call in `FROM`: its arguments, whether `WITH ORDINALITY`
/// follows it, and the name it calls, `None` for the `UNNEST` keyword form.
struct UnnestCall<'query, 'db> {
    arguments: Vec<AstRef<'query, 'db, Expr>>,
    with_ordinality: bool,
    name: Option<AstRef<'query, 'db, ObjectName>>,
}

/// The `unnest` call `factor` writes, unqualified or in `pg_catalog`, `None`
/// for any other item, for one passing a named argument or `WITH OFFSET`,
/// and for a qualified call of several arguments, which PostgreSQL does not
/// expand.
fn unnest_call<'query, 'db>(
    factor: AstRef<'query, 'db, TableFactor>,
    case: IdentifierCase,
) -> Option<UnnestCall<'query, 'db>> {
    if let Some(arguments) = factor.try_map(|factor| {
        match factor {
            TableFactor::UNNEST { array_exprs, with_offset: false, .. } => {
                Some(array_exprs.as_slice())
            }
            _ => None,
        }
    }) {
        let TableFactor::UNNEST { with_ordinality, .. } = factor.get() else { return None };
        return Some(UnnestCall {
            arguments: arguments.iter().collect(),
            with_ordinality: *with_ordinality,
            name: None,
        });
    }
    let mut with_ordinality = false;
    let listed = factor.try_map(|factor| {
        match factor {
            TableFactor::Table {
                args: Some(TableFunctionArgs { args, .. }),
                with_ordinality: ordinality,
                ..
            }
            | TableFactor::Function { args, with_ordinality: ordinality, .. } => {
                with_ordinality = *ordinality;
                Some(args.as_slice())
            }
            _ => None,
        }
    })?;
    let name = factor_name(factor)?;
    let (called, quoted) = object_name_last_part(name.get())?;
    if name.get().0.len() > 2 || !case.identifiers_match(called, quoted, "unnest", true) {
        return None;
    }
    let arguments = listed
        .iter()
        .map(|argument| {
            argument.try_map(|argument| {
                match argument {
                    FunctionArg::Unnamed(FunctionArgExpr::Expr(expression)) => Some(expression),
                    _ => None,
                }
            })
        })
        .collect::<Option<Vec<_>>>()?;
    let qualified = match qualifier_of(name.get()) {
        Qualifier::Absent => false,
        Qualifier::Named(schema, quoted)
            if case.identifiers_match(schema, quoted, PG_CATALOG, true) =>
        {
            true
        }
        Qualifier::Named(..) | Qualifier::RunTime => return None,
    };
    if qualified && arguments.len() > 1 {
        return None;
    }
    Some(UnnestCall { arguments, with_ordinality, name: Some(name) })
}

/// What `call`, the `unnest` call `factor` writes, contributes: one element
/// column per argument, then the `bigint` column `WITH ORDINALITY` adds,
/// named as PostgreSQL names them, its arguments read under `local_parent`.
///
/// `None` when an argument is not shown to be an array, since each argument
/// is unnested by a call of its own and `unnest(tsvector)` outputs three
/// columns, when a function of the database's own may answer that call, and
/// when the alias names more columns than the call outputs.
fn collect_unnest<'query, 'db, DB, P>(
    factor: AstRef<'query, 'db, TableFactor>,
    call: &UnnestCall<'query, 'db>,
    deriving: Deriving<'_, 'db, DB>,
    local_parent: P::Location,
    profile: &mut P,
) -> Result<Option<FactorContribution<'query, 'db, DB, P::Definition>>, LookupError>
where
    DB: DatabaseLike,
    P: DerivationProfile<'query, 'db, DB>,
{
    let width = call.arguments.len() + usize::from(call.with_ordinality);
    if call.arguments.is_empty() || width > MAX_DERIVED_COLUMNS {
        return Ok(None);
    }
    let database = deriving.database;
    let keyword;
    let called = if let Some(name) = &call.name {
        name.get()
    } else {
        keyword = ObjectName::from(vec![Ident::new("unnest")]);
        &keyword
    };
    if database.functions_named("unnest").any(|function| {
        function.target_name().schema() != Some(PG_CATALOG)
            && call_reaches(function, called, 1, || database.search_path(), deriving.case)
    }) {
        return Ok(None);
    }
    let Some(definitions) = profile.unnest_definitions(
        &call.arguments,
        call.with_ordinality,
        local_parent,
        database,
    )?
    else {
        return Ok(None);
    };
    let alias = factor_alias(factor);
    let (element_name, element_quoted) = match &alias {
        Some(alias) if call.arguments.len() == 1 => {
            (alias.get().name.value.as_str(), alias.get().name.quote_style.is_some())
        }
        _ => ("unnest", true),
    };
    let columns = definitions
        .into_iter()
        .enumerate()
        .map(|(position, definition)| {
            let (name, quoted) = if position < call.arguments.len() {
                (element_name, element_quoted)
            } else {
                ("ordinality", true)
            };
            DerivedColumn {
                name: name.to_owned(),
                quoted,
                source: None,
                definition,
                marker: core::marker::PhantomData,
            }
        })
        .collect();
    let shape = DerivedShape { columns, row_preserving: false };
    let shape = match alias {
        Some(alias) => apply_alias_columns(Some(shape), alias.get()),
        None => Some(shape),
    };
    let Some(shape) = shape else { return Ok(None) };
    let names = derived_column_names(&shape.columns);
    let key = alias
        .map(alias_key)
        .or_else(|| call.name.and_then(object_name_key))
        .unwrap_or(RelationKey { value: factor.map(|_| "unnest"), quoted: true });
    Ok(Some(FactorContribution {
        relation: RelationContribution::Derived(DerivedRelationRef {
            key: Some(key),
            identity: Some(key),
            shape,
            nullable: false,
            entry_index: 0,
            origin: RelationOrigin::Factor(factor_address(factor.get())),
            view: None,
        }),
        names: Some(names),
    }))
}

/// Records a single `FROM` table factor into the scope, returning the output
/// column names it contributes and the wildcard plan entry naming what it
/// pushed, or `None` when the factor is opaque.
fn collect_factor<'query, 'db, DB, P>(
    factor: AstRef<'query, 'db, TableFactor>,
    deriving: Deriving<'_, 'db, DB>,
    cte_scope: &[CteShape<'query, 'db, DB, P::Definition>],
    inherited_parent: P::Cursor,
    local_parent: P::Location,
    profile: &mut P,
) -> Result<FactorContribution<'query, 'db, DB, P::Definition>, LookupError>
where
    DB: DatabaseLike,
    P: DerivationProfile<'query, 'db, DB>,
{
    if let Some(call) = unnest_call(factor, deriving.case)
        && let Some(contribution) = collect_unnest(factor, &call, deriving, local_parent, profile)?
    {
        return Ok(contribution);
    }
    if let Some(contribution) = collect_function_call(factor, deriving, local_parent, profile)? {
        return Ok(contribution);
    }
    match factor.get() {
        TableFactor::Table { args, .. } => {
            collect_table_factor(factor, args.is_some(), deriving, cte_scope, profile)
        }
        TableFactor::Derived { lateral, .. } => {
            let Some(subquery) = derived_factor_query(factor) else {
                return Ok(opaque_factor(OpaqueIdentity::Anonymous));
            };
            let alias = factor_alias(factor);
            let output_names = alias.and_then(OutputNameSource::from_alias);
            let parent = if *lateral { local_parent.into() } else { inherited_parent };
            let body =
                derive_query_shape(subquery, cte_scope, output_names, deriving, parent, profile)?;
            let shape = match alias {
                Some(table_alias) => apply_alias_columns(body, table_alias.get()),
                None => body,
            };
            let Some(shape) = shape else {
                return Ok(opaque_factor(opaque_identity_from_alias(alias)));
            };
            let names = derived_column_names(&shape.columns);
            let key = alias.map(alias_key);
            Ok(FactorContribution {
                relation: RelationContribution::Derived(DerivedRelationRef {
                    key,
                    identity: key,
                    shape,
                    nullable: false,
                    entry_index: 0,
                    origin: RelationOrigin::Factor(factor_address(factor.get())),
                    view: None,
                }),
                names: Some(names),
            })
        }
        TableFactor::TableFunction { .. } => {
            let alias = factor_alias(factor);
            let key = alias
                .map(alias_key)
                .or_else(|| table_function_name(factor).and_then(object_name_key));
            Ok(opaque_factor(key.map_or(OpaqueIdentity::Anonymous, |key| {
                OpaqueIdentity::Known { key, schema: None }
            })))
        }
        TableFactor::Function { .. } => {
            let Some(name) = factor_name(factor) else {
                return Ok(opaque_factor(OpaqueIdentity::Anonymous));
            };
            let alias = factor_alias(factor);
            let key = alias.map(alias_key).or_else(|| object_name_key(name));
            Ok(opaque_factor(key.map_or(OpaqueIdentity::Anonymous, |key| {
                OpaqueIdentity::Known { key, schema: None }
            })))
        }
        _ => Ok(opaque_factor(opaque_identity_from_alias(factor_alias(factor)))),
    }
}

/// A parenthesized join under an alias, with the item and joins it holds.
#[derive(Clone, Copy)]
struct AliasedJoin<'query, 'db> {
    factor: AstRef<'query, 'db, TableFactor>,
    table: AstRef<'query, 'db, TableWithJoins>,
    alias: AstRef<'query, 'db, TableAlias>,
}

/// What `join` contributes: the columns a `*` over its items lists, renamed
/// by the alias column list, under the alias alone. Its items resolve in a
/// scope of their own under `local_parent`, so a `LATERAL` item among them
/// reaches the items before the join while the alias hides their names from
/// everything outside.
fn collect_aliased_join<'query, 'db, DB, P>(
    join: AliasedJoin<'query, 'db>,
    deriving: Deriving<'_, 'db, DB>,
    cte_scope: &[CteShape<'query, 'db, DB, P::Definition>],
    inherited_parent: P::Cursor,
    local_parent: P::Cursor,
    profile: &mut P,
) -> Result<FactorContribution<'query, 'db, DB, P::Definition>, LookupError>
where
    DB: DatabaseLike,
    P: DerivationProfile<'query, 'db, DB>,
{
    let opaque_join = || opaque_factor(opaque_identity_from_alias(Some(join.alias)));
    let mut scope = profile.begin_join_scope(join.factor, local_parent);
    let plan =
        collect_joined(join.table, &mut scope, cte_scope, deriving, inherited_parent, profile)?;
    let data = profile.scope_mut(&mut scope);
    data.wildcard_plans.push(plan.map(|(_, entries)| entries).unwrap_or_default());
    if data.has_opaque() {
        return Ok(opaque_join());
    }
    let mut columns = Vec::new();
    push_wildcard_columns(data, &mut columns);
    let row_preserving = !has_outer_join(slice::from_ref(join.table.get()))
        && data.derived.iter().all(|relation| relation.shape.row_preserving);
    let shape = DerivedShape { columns, row_preserving };
    let Some(shape) = apply_alias_columns(Some(shape), join.alias.get()) else {
        return Ok(opaque_join());
    };
    let names = derived_column_names(&shape.columns);
    let key = Some(alias_key(join.alias));
    Ok(FactorContribution {
        relation: RelationContribution::Derived(DerivedRelationRef {
            key,
            identity: key,
            shape,
            nullable: false,
            entry_index: 0,
            origin: RelationOrigin::Factor(factor_address(join.factor.get())),
            view: None,
        }),
        names: Some(names),
    })
}

/// Whether a join among `tables`, those inside parenthesized joins included,
/// can null-extend one of its sides.
fn has_outer_join(tables: &[TableWithJoins]) -> bool {
    tables.iter().any(|table| {
        core::iter::once(&table.relation).chain(table.joins.iter().map(|join| &join.relation)).any(
            |factor| {
                matches!(factor, TableFactor::NestedJoin { table_with_joins, .. }
                    if has_outer_join(slice::from_ref(table_with_joins.as_ref())))
            },
        ) || table.joins.iter().any(|join| {
            let (left_nullable, right_nullable) = nullable_sides(&join.join_operator);
            left_nullable || right_nullable
        })
    })
}

/// The names `query` outputs, in order, named the way PostgreSQL names an
/// unaliased select-list item, or `None` when some output cannot be named,
/// as for a wildcard over an opaque relation.
///
/// # Errors
///
/// Returns the relation-name lookup errors resolving the query runs into.
pub(crate) fn query_output_names<DB: DatabaseLike>(
    query: &Query,
    database: &DB,
    case: IdentifierCase,
) -> Result<Option<Vec<(String, bool)>>, LookupError> {
    let (graph, _) = build_definition_graph(query, database, case)?;
    Ok(graph.query_id(query).and_then(|query| graph.query_output_names(query)))
}

pub(crate) fn build_definition_graph<'query, 'db, DB: DatabaseLike>(
    query: &'query Query,
    database: &'db DB,
    case: IdentifierCase,
) -> Result<(definition_graph::DefinitionGraph<'query, 'db, DB>, ScopeCursor), LookupError> {
    build_graph(query, Deriving::of(database, case))
}

/// [`build_definition_graph`] naming the columns of a call in `FROM` that
/// reaches several functions when they all name the same ones.
fn build_name_graph<'query, 'db, DB: DatabaseLike>(
    query: &'query Query,
    database: &'db DB,
    case: IdentifierCase,
) -> Result<(definition_graph::DefinitionGraph<'query, 'db, DB>, ScopeCursor), LookupError> {
    build_graph(query, Deriving { overloads: true, ..Deriving::of(database, case) })
}

/// Builds the graph of `query`, the definition of a view `database` stores,
/// reading its relation names as bound when the view was created.
pub(crate) fn build_stored_definition_graph<'query, 'db, DB: DatabaseLike>(
    query: &'query Query,
    database: &'db DB,
) -> Result<(definition_graph::DefinitionGraph<'query, 'db, DB>, ScopeCursor), LookupError> {
    build_graph(query, Deriving::stored(database))
}

fn build_graph<'query, 'db, DB: DatabaseLike>(
    query: &'query Query,
    deriving: Deriving<'_, 'db, DB>,
) -> Result<(definition_graph::DefinitionGraph<'query, 'db, DB>, ScopeCursor), LookupError> {
    let mut profile = DefinitionDerivation::new(deriving.database, deriving.case);
    let parent = profile.no_parent();
    let root =
        index_nested_query_scopes(AstRef::Query(query), &[], deriving, parent, &mut profile)?;
    profile.record_outputs(query)?;
    Ok(match root {
        Some(cursor) if matches!(query.body.as_ref(), SetExpr::Select(_)) => {
            profile.finish(cursor.scope)
        }
        _ => profile.empty_scope(),
    })
}

impl<DB: DatabaseLike> DQLLike<DB> for Query {
    fn projection_source_table<'db>(
        &self,
        database: &'db DB,
    ) -> Result<Option<&'db DB::Table>, LookupError> {
        // Only a plain SELECT body has a single projection to analyze.
        let SetExpr::Select(select) = self.body.as_ref() else {
            return Ok(None);
        };

        // DISTINCT and GROUP BY collapse rows, so the output is not keyed by a
        // base table's primary key.
        if select.distinct.is_some() {
            return Ok(None);
        }
        match &select.group_by {
            GroupByExpr::All(_) => return Ok(None),
            GroupByExpr::Expressions(expressions, _) if !expressions.is_empty() => {
                return Ok(None);
            }
            GroupByExpr::Expressions(_, _) => {}
        }

        let Some(scope) = collect_source_from_clause(self, database)? else {
            return Ok(None);
        };

        let mut source: Option<&'db DB::Table> = None;
        for item in &select.projection {
            let item_source = match item {
                // `*` is a single base-table row only when the FROM is exactly
                // that one base table, or exactly one row-preserving derived
                // relation whose every column passes through the same table.
                // `REPLACE` substitutes a computed value for one of the
                // columns, so the output is no longer a source row, while
                // `EXCLUDE`, `EXCEPT`, `ILIKE` and `RENAME` only drop or
                // relabel columns and leave the rows themselves intact.
                SelectItem::Wildcard(options) => {
                    if wildcard_replaces_values(options) {
                        None
                    } else if scope.from_entry_count == 1 && scope.bases.len() == 1 {
                        let base = &scope.bases[0];
                        base.yields_source_rows().then_some(base.table)
                    } else if scope.from_entry_count == 1 && scope.derived.len() == 1 {
                        single_source_relation(&scope.derived[0], database)
                    } else {
                        None
                    }
                }
                SelectItem::QualifiedWildcard(_, options) if wildcard_replaces_values(options) => {
                    None
                }
                SelectItem::QualifiedWildcard(kind, _) => {
                    match kind {
                        SelectItemQualifiedWildcardKind::ObjectName(object_name) => {
                            match resolve_wildcard_target(
                                &scope.bases,
                                &scope.derived,
                                object_name,
                                true,
                                scope.case,
                            ) {
                                Some(QualifiedRelation::Base(base)) => Some(base.table),
                                Some(QualifiedRelation::Derived(relation)) => {
                                    single_source_relation(relation, database)
                                }
                                None => None,
                            }
                        }
                        SelectItemQualifiedWildcardKind::Expr(_) => None,
                    }
                }
                SelectItem::UnnamedExpr(expr) | SelectItem::ExprWithAlias { expr, .. } => {
                    column_source(expr, &scope, scope.from_entry_count, (), true)?
                }
                // Spark's `expr AS (a, b)` names several outputs for one
                // expression, which is not a single pass-through column.
                SelectItem::ExprWithAliases { .. } => None,
            };

            match item_source {
                None => return Ok(None),
                Some(table) => {
                    match source {
                        None => source = Some(table),
                        Some(existing) => {
                            if database.table_id(existing) != database.table_id(table) {
                                return Ok(None);
                            }
                        }
                    }
                }
            }
        }

        // A foreign table's rows live behind its server.
        match source {
            Some(table) if table.is_foreign(database)? => Ok(None),
            source => Ok(source),
        }
    }
}

#[cfg(test)]
mod tests {
    use sqlparser::{
        ast::{Expr, Ident, ObjectName, SelectItem, SetExpr, Statement, Table},
        dialect::{BigQueryDialect, Dialect, GenericDialect},
        parser::Parser,
    };

    use super::{
        AstRef, DerivationProfile, OpaqueIdentity, RelationKey, SourceDerivation, ViewShapes,
        cte_dependencies, object_name_qualifier, opaque_qualifier_matches,
        opaque_qualifier_matches_key, set_expr_ref,
    };
    use crate::{
        errors::LookupError,
        prelude::ParserDB,
        structs::{ColumnDefinition, ColumnScope, IdentifierCase},
        traits::{ColumnLike, DQLLike, TableLike},
    };

    std::thread_local! {
        static CTE_SHAPE_DERIVATIONS: core::cell::Cell<usize> =
            const { core::cell::Cell::new(0) };
    }

    pub(super) fn record_cte_shape_derivation() {
        CTE_SHAPE_DERIVATIONS.with(|count| count.set(count.get() + 1));
    }

    fn reset_cte_shape_derivations() {
        CTE_SHAPE_DERIVATIONS.with(|count| count.set(0));
    }

    fn cte_shape_derivations() -> usize {
        CTE_SHAPE_DERIVATIONS.with(core::cell::Cell::get)
    }

    const SCHEMA: &str = "
        CREATE TABLE users (id INT PRIMARY KEY, name TEXT);
        CREATE TABLE orders (id INT PRIMARY KEY, user_id INT, total INT);
    ";

    fn schema_db() -> ParserDB {
        ParserDB::parse(&GenericDialect {}, SCHEMA).expect("schema parses")
    }

    fn query_of_with<D: Dialect>(dialect: &D, sql: &str) -> sqlparser::ast::Query {
        let mut statements = Parser::parse_sql(dialect, sql).expect("query parses");
        match statements.pop().expect("one statement") {
            Statement::Query(query) => *query,
            other => panic!("expected a query, got {other:?}"),
        }
    }

    fn query_of(sql: &str) -> sqlparser::ast::Query {
        query_of_with(&GenericDialect {}, sql)
    }

    fn source_name(sql: &str, db: &ParserDB) -> Option<String> {
        query_of(sql)
            .projection_source_table(db)
            .expect("projection_source_table succeeds")
            .map(|table| table.table_name().to_string())
    }

    /// A foreign table's rows live behind its server, so they are no rows of
    /// a base table even though its columns resolve.
    #[test]
    fn a_foreign_table_is_no_projection_source() {
        let db = ParserDB::parse(&GenericDialect {},
            "CREATE FOREIGN DATA WRAPPER wrapper; CREATE SERVER server FOREIGN DATA WRAPPER wrapper;
             CREATE FOREIGN TABLE remote (id INT) SERVER server;",
        )
        .expect("schema parses");
        assert_eq!(source_name("SELECT id FROM remote", &db), None);
        assert_eq!(source_name("SELECT * FROM remote", &db), None);
    }

    fn nested_recursive_cte_body(depth: usize) -> String {
        if depth == 0 {
            return "SELECT id FROM users UNION ALL SELECT t0.id FROM t0 WHERE false".to_string();
        }
        let inner = depth - 1;
        format!(
            "WITH RECURSIVE t{inner} AS ({}) SELECT id FROM t{inner} \
             UNION ALL SELECT t{depth}.id FROM t{depth} WHERE false",
            nested_recursive_cte_body(inner)
        )
    }

    #[test]
    fn source_profile_and_non_select_bodies_take_their_explicit_fallbacks() {
        fn exercise_source_profile<'query, 'db>(
            select: &'query sqlparser::ast::Select,
            database: &'db ParserDB,
        ) {
            let mut profile = SourceDerivation {
                case: IdentifierCase::AsWritten,
                dialect: crate::impls::SqlparserDialect::for_error_names(
                    crate::traits::DatabaseLike::dialect(database),
                ),
                views: ViewShapes::<'query, 'db, ParserDB, ()>::new(),
            };
            assert!(profile.location_of_select(AstRef::Query(select)).is_none());
            profile.set_scope_owners_since((), (), ());
        }

        let database = schema_db();
        let select_query = query_of("SELECT id FROM users");
        let SetExpr::Select(select) = select_query.body.as_ref() else {
            panic!("expected a select body")
        };
        exercise_source_profile(select, &database);

        let mut table_query = query_of("SELECT id FROM users");
        *table_query.body = SetExpr::Table(Box::new(Table {
            table_name: Some(Ident::new("users")),
            schema_name: None,
        }));
        assert!(matches!(
            set_expr_ref(AstRef::Query(table_query.body.as_ref())),
            super::SetExprRef::Other
        ));
        assert!(matches!(
            set_expr_ref(AstRef::Database(table_query.body.as_ref())),
            super::SetExprRef::Other
        ));
        assert!(
            super::collect_source_from_clause(&table_query, &database)
                .expect("source collection succeeds")
                .is_none()
        );
    }

    #[test]
    fn qualified_expression_wildcards_are_walked_before_the_shape_stays_opaque() {
        let database = schema_db();
        let query = query_of_with(
            &BigQueryDialect {},
            "SELECT d.x FROM (\
                 SELECT f((SELECT id FROM users)).field.*, id AS x FROM users\
             ) AS d",
        );
        let scope = ColumnScope::from_query(&query, &database, IdentifierCase::AsWritten)
            .expect("scope builds");
        let SetExpr::Select(select) = query.body.as_ref() else { panic!("expected a select body") };
        let SelectItem::UnnamedExpr(reference) = &select.projection[0] else {
            panic!("expected an expression projection")
        };
        assert!(matches!(
            scope.resolve_column_definition(reference).expect("definition resolves"),
            Some(ColumnDefinition::Opaque)
        ));
    }

    #[test]
    fn private_fallback_helpers_reject_unrepresentable_names() {
        let key = RelationKey { value: AstRef::Query("table"), quoted: false };
        let three_parts = sqlparser::ast::ObjectName::from(vec![
            Ident::new("catalog"),
            Ident::new("schema"),
            Ident::new("table"),
        ]);
        assert!(object_name_qualifier(&three_parts).is_none());
        let qualifier = (Some(("schema", false)), ("table", false));
        assert!(!opaque_qualifier_matches_key(key, None, qualifier, IdentifierCase::AsWritten));
        assert!(!opaque_qualifier_matches(
            &OpaqueIdentity::Anonymous,
            qualifier,
            IdentifierCase::AsWritten
        ));

        let ast = AstRef::Query("value");
        assert_eq!(ast.clone().get(), "value");

        let cte = &query_of("WITH c AS (SELECT 1 FROM schema.c) SELECT * FROM c")
            .with
            .expect("with clause")
            .cte_tables[0];
        assert_eq!(cte_dependencies(cte, &[], IdentifierCase::AsWritten), Vec::<bool>::new());
        let empty = sqlparser::ast::ObjectName(Vec::new());
        let mut visitor = super::CteDependencyVisitor {
            candidates: &[],
            shadowed: Vec::new(),
            dependencies: Vec::new(),
            case: IdentifierCase::AsWritten,
        };
        assert!(matches!(
            sqlparser::ast::Visitor::pre_visit_relation(&mut visitor, &empty),
            core::ops::ControlFlow::Continue(())
        ));
    }

    #[test]
    fn nested_recursive_ctes_derive_each_with_once() {
        let depth = 6;
        let db = schema_db();
        let sql = format!(
            "WITH RECURSIVE t{depth} AS ({}) SELECT t{depth}.id FROM t{depth}",
            nested_recursive_cte_body(depth)
        );
        reset_cte_shape_derivations();
        assert_eq!(source_name(&sql, &db), Some("users".to_string()));
        assert_eq!(cte_shape_derivations(), depth + 1);
    }

    #[test]
    fn single_table_columns() {
        let db = schema_db();
        assert_eq!(source_name("SELECT id, name FROM users", &db), Some("users".to_string()));
    }

    #[test]
    fn single_table_wildcard() {
        let db = schema_db();
        assert_eq!(source_name("SELECT * FROM users", &db), Some("users".to_string()));
    }

    #[test]
    fn join_qualified_single_table_columns() {
        let db = schema_db();
        assert_eq!(
            source_name("SELECT o.id, o.total FROM orders o JOIN users u ON o.user_id = u.id", &db),
            Some("orders".to_string())
        );
    }

    #[test]
    fn join_qualified_wildcard() {
        let db = schema_db();
        assert_eq!(
            source_name("SELECT o.* FROM orders o JOIN users u ON o.user_id = u.id", &db),
            Some("orders".to_string())
        );
    }

    #[test]
    fn join_multi_table_projection_is_none() {
        let db = schema_db();
        assert_eq!(
            source_name("SELECT o.id, u.name FROM orders o JOIN users u ON o.user_id = u.id", &db),
            None
        );
    }

    #[test]
    fn wildcard_over_join_is_none() {
        let db = schema_db();
        assert_eq!(
            source_name("SELECT * FROM orders o JOIN users u ON o.user_id = u.id", &db),
            None
        );
    }

    #[test]
    fn computed_projection_is_none() {
        let db = schema_db();
        assert_eq!(source_name("SELECT o.id + 1 FROM orders o", &db), None);
    }

    #[test]
    fn aggregate_projection_is_none() {
        let db = schema_db();
        assert_eq!(source_name("SELECT COUNT(*) FROM users", &db), None);
    }

    #[test]
    fn group_by_is_none() {
        let db = schema_db();
        assert_eq!(source_name("SELECT user_id FROM orders GROUP BY user_id", &db), None);
    }

    #[test]
    fn distinct_is_none() {
        let db = schema_db();
        assert_eq!(source_name("SELECT DISTINCT user_id FROM orders", &db), None);
    }

    #[test]
    fn subquery_in_where_keeps_single_table() {
        let db = schema_db();
        assert_eq!(
            source_name("SELECT id, name FROM users WHERE id IN (SELECT user_id FROM orders)", &db),
            Some("users".to_string())
        );
    }

    #[test]
    fn set_operation_is_none() {
        let db = schema_db();
        assert_eq!(source_name("SELECT id FROM users UNION SELECT id FROM orders", &db), None);
    }

    #[test]
    fn cte_reference_resolves_through_a_row_preserving_body() {
        let db = schema_db();
        // `users` here is the CTE, not the base table. The CTE renames one
        // table's rows, so the projection is still rows of `orders`.
        assert_eq!(
            source_name("WITH users AS (SELECT id FROM orders) SELECT id FROM users", &db),
            Some("orders".to_string())
        );
    }

    #[test]
    fn derived_table_projection_resolves_through_the_body() {
        let db = schema_db();
        assert_eq!(
            source_name("SELECT total FROM (SELECT total FROM orders) d", &db),
            Some("orders".to_string())
        );
    }

    #[test]
    fn grouped_cte_body_refuses_the_row_identity_answer() {
        let db = schema_db();
        // The CTE column passes through `orders`, but grouped rows are not
        // orders rows, so the row-identity answer must stay nothing.
        assert_eq!(
            source_name(
                "WITH s AS (SELECT user_id, count(*) AS n FROM orders GROUP BY user_id) \
                 SELECT user_id FROM s",
                &db
            ),
            None
        );
        assert_eq!(
            source_name(
                "WITH s AS (SELECT user_id, count(*) AS n FROM orders GROUP BY user_id) \
                 SELECT s.user_id FROM s",
                &db
            ),
            None
        );
    }

    #[test]
    fn distinct_cte_body_refuses_the_row_identity_answer() {
        let db = schema_db();
        assert_eq!(
            source_name("WITH v AS (SELECT DISTINCT name FROM users) SELECT name FROM v", &db),
            None
        );
    }

    #[test]
    fn wildcard_over_row_preserving_cte_resolves() {
        let db = schema_db();
        assert_eq!(
            source_name("WITH v AS (SELECT id, total FROM orders) SELECT * FROM v", &db),
            Some("orders".to_string())
        );
        assert_eq!(
            source_name("WITH v AS (SELECT id, total FROM orders) SELECT v.* FROM v", &db),
            Some("orders".to_string())
        );
    }

    // A wildcard over a relation whose body collapses rows is not rows of the
    // base table, even though every output column passes through it, so the
    // row-identity question answers nothing. The qualified path refuses such
    // a relation earlier, so only a wildcard reaches this rule.
    #[test]
    fn wildcard_over_collapsing_body_is_none() {
        let db = schema_db();
        assert_eq!(source_name("SELECT * FROM (SELECT DISTINCT total FROM orders) s", &db), None);
        assert_eq!(
            source_name(
                "WITH v AS (SELECT total FROM orders UNION SELECT total FROM orders) \
                 SELECT * FROM v",
                &db
            ),
            None
        );
        assert_eq!(
            source_name("SELECT * FROM (SELECT total FROM orders) s", &db),
            Some("orders".to_string())
        );
    }

    #[test]
    fn wildcard_over_cte_with_a_computed_column_is_none() {
        let db = schema_db();
        assert_eq!(
            source_name(
                "WITH s AS (SELECT user_id, count(*) AS n FROM orders GROUP BY user_id) \
                 SELECT * FROM s",
                &db
            ),
            None
        );
    }

    #[test]
    fn ambiguous_unqualified_column_errors() {
        let db = schema_db();
        let result = query_of("SELECT id FROM users JOIN orders ON users.id = orders.user_id")
            .projection_source_table(&db);
        assert!(matches!(result, Err(LookupError::AmbiguousTableLookup { .. })), "got {result:?}");
    }

    #[test]
    fn self_join_unqualified_column_is_ambiguous() {
        let db = schema_db();
        let result = query_of("SELECT name FROM users a JOIN users b ON a.id = b.id")
            .projection_source_table(&db);
        assert!(matches!(result, Err(LookupError::AmbiguousTableLookup { .. })), "got {result:?}");
    }

    #[test]
    fn self_join_qualified_wildcard_picks_one_alias() {
        let db = schema_db();
        assert_eq!(
            source_name("SELECT a.* FROM users a JOIN users b ON a.id = b.id", &db),
            Some("users".to_string())
        );
    }

    #[test]
    fn aliased_projection_columns_keep_single_table() {
        let db = schema_db();
        assert_eq!(
            source_name("SELECT o.id AS oid, o.total AS amount FROM orders o", &db),
            Some("orders".to_string()),
        );
    }

    #[test]
    fn qualified_column_with_unknown_qualifier_is_none() {
        let db = schema_db();
        assert_eq!(source_name("SELECT x.id FROM orders o", &db), None);
    }

    #[test]
    fn qualified_column_absent_from_table_is_none() {
        let db = schema_db();
        assert_eq!(source_name("SELECT o.nope FROM orders o", &db), None);
    }

    #[test]
    fn unknown_from_table_is_opaque_and_not_eligible() {
        let db = schema_db();
        assert_eq!(source_name("SELECT anything FROM does_not_exist", &db), None);
    }

    #[test]
    fn two_part_public_name_matches_schemaless_table() {
        let db = schema_db();
        // A schema-less table resides in `public`, so both spellings reach it.
        assert_eq!(source_name("SELECT id FROM public.users", &db), Some("users".to_string()));
        // Any other schema stays a miss, and the relation is treated as opaque.
        assert_eq!(source_name("SELECT id FROM app.users", &db), None);
    }

    #[test]
    fn group_by_all_is_none() {
        let db = schema_db();
        assert_eq!(source_name("SELECT id FROM users GROUP BY ALL", &db), None);
    }

    #[test]
    fn overqualified_from_name_errors() {
        let db = schema_db();
        let result = query_of("SELECT * FROM a.b.c").projection_source_table(&db);
        assert!(matches!(result, Err(LookupError::InvalidObjectName { .. })), "got {result:?}");
    }

    // Measured on PostgreSQL 18.4: `UNION ALL` keeps every input row, while a
    // deduplicating `UNION` does not, so only the `ALL` form carries rows
    // through for the row-identity question.
    #[test]
    fn union_without_all_is_not_row_preserving() {
        let db = schema_db();
        assert_eq!(
            source_name(
                "WITH v AS (SELECT id FROM users UNION SELECT id FROM users) \
                 SELECT v.id FROM v",
                &db
            ),
            None
        );
        assert_eq!(
            source_name(
                "WITH v AS (SELECT id FROM users UNION ALL SELECT id FROM users) \
                 SELECT v.id FROM v",
                &db
            ),
            Some("users".to_string())
        );
    }

    #[test]
    fn outer_join_body_is_not_row_preserving() {
        let db = schema_db();
        assert_eq!(
            source_name(
                "WITH v AS (SELECT u.id FROM users u LEFT JOIN orders o ON o.user_id = u.id) \
                 SELECT v.id FROM v",
                &db
            ),
            None
        );
    }

    #[test]
    fn null_extended_side_refuses_row_identity() {
        let db = schema_db();
        assert_eq!(
            source_name("SELECT u.id FROM users u LEFT JOIN orders o ON o.user_id = u.id", &db),
            Some("users".to_string())
        );
        assert_eq!(
            source_name("SELECT o.total FROM users u LEFT JOIN orders o ON o.user_id = u.id", &db),
            None
        );
        // The null-extended side's name exposure still collides with the
        // other side's under a bare reference, matching PostgreSQL.
        assert!(matches!(
            query_of("SELECT id FROM users u LEFT JOIN orders o ON o.user_id = u.id")
                .projection_source_table(&db),
            Err(LookupError::AmbiguousTableLookup { .. })
        ));
    }

    #[test]
    fn multi_name_alias_projection_is_none() {
        let db = schema_db();
        assert_eq!(source_name("SELECT id AS (x, y) FROM users", &db), None);
    }

    // Measured on PostgreSQL 18.4: the merged `USING` column stands once in
    // the join output and its coalesced value belongs to neither table.
    #[test]
    fn using_merged_column_refuses_row_identity() {
        let db = schema_db();
        assert_eq!(source_name("SELECT id FROM users JOIN orders USING (id)", &db), None);
        assert_eq!(
            source_name("SELECT total FROM users JOIN orders USING (id)", &db),
            Some("orders".to_string())
        );
    }

    fn compound(parts: &[&str]) -> Expr {
        Expr::CompoundIdentifier(parts.iter().copied().map(Ident::new).collect())
    }

    fn describe_definition(definition: &ColumnDefinition<'_, '_, '_, ParserDB>) -> String {
        match definition {
            ColumnDefinition::Base { table, column, .. } => {
                format!("{}.{}", table.table_name(), column.column_name())
            }
            ColumnDefinition::Merged { left, right, .. } => {
                format!(
                    "merged({}, {})",
                    describe_definition(&left.definition()),
                    describe_definition(&right.definition())
                )
            }
            ColumnDefinition::Opaque => "opaque".to_string(),
            _ => "other".to_string(),
        }
    }

    fn definition_of(scope: &ColumnScope<'_, '_, ParserDB>, parts: &[&str]) -> Option<String> {
        let definition =
            scope.resolve_column_definition(&compound(parts)).expect("lookup succeeds");
        definition.as_ref().map(describe_definition)
    }

    // Measured on PostgreSQL 18.4: `USING (...) AS j` names only the merged
    // columns, so `j.id` reads the coalesced column and `j.total` does not
    // exist, while the joined tables keep their own names.
    #[test]
    fn using_alias_names_only_the_merged_columns() {
        let db = schema_db();
        let sql = "SELECT j.id FROM users JOIN orders USING (id) AS j";
        let query = query_of(sql);
        let scope =
            ColumnScope::from_query(&query, &db, IdentifierCase::AsWritten).expect("scope builds");
        let (definition, binding) = scope
            .resolve_column_binding(&compound(&["j", "id"]))
            .expect("lookup succeeds")
            .expect("j.id resolves");
        assert_eq!(describe_definition(&definition), "merged(users.id, orders.id)");
        assert_eq!(binding.relation(), Some(("j", false)));
        assert_eq!(binding.exposed(), Some(("id", false)));
        assert_eq!(definition_of(&scope, &["j", "total"]), None);
        assert_eq!(definition_of(&scope, &["orders", "total"]).as_deref(), Some("orders.total"));
        assert_eq!(
            scope
                .resolve_relation_binding(&ObjectName::from(vec![Ident::new("j")]))
                .and_then(|binding| binding.relation()),
            Some(("j", false))
        );
        assert_eq!(
            scope
                .resolve_column_definition(&Expr::Identifier(Ident::new("id")))
                .expect("the merged column is not ambiguous")
                .as_ref()
                .map(describe_definition)
                .as_deref(),
            Some("merged(users.id, orders.id)")
        );
        assert_eq!(source_name(sql, &db), None);
        assert_eq!(
            source_name("SELECT orders.total FROM users JOIN orders USING (id) AS j", &db),
            Some("orders".to_string())
        );
    }

    // Measured on PostgreSQL 18.4: an inner `USING (...) AS j` hides an outer
    // relation named `j`, so `j.name` inside it is an error instead of the
    // outer table's column.
    #[test]
    fn using_alias_shadows_an_outer_relation() {
        let db = schema_db();
        let query = query_of(
            "SELECT (SELECT j.name FROM users JOIN orders USING (id) AS j) FROM users AS j",
        );
        let scope =
            ColumnScope::from_query(&query, &db, IdentifierCase::AsWritten).expect("scope builds");
        let SetExpr::Select(outer) = query.body.as_ref() else { panic!("expected a select body") };
        let SelectItem::UnnamedExpr(Expr::Subquery(inner)) = &outer.projection[0] else {
            panic!("expected a scalar subquery")
        };
        let SetExpr::Select(inner) = inner.body.as_ref() else { panic!("expected a select body") };
        let inner_scope = scope.scope_for_select(inner).expect("the subquery is indexed");
        assert!(
            inner_scope
                .resolve_column_definition(&compound(&["j", "name"]))
                .expect("lookup succeeds")
                .is_none()
        );
    }

    // Measured on PostgreSQL 18.4: `j.*` expands to the merged columns alone,
    // while `*` lists the join output as it does without the alias.
    #[test]
    fn using_alias_wildcard_expands_to_the_merged_columns() {
        let db = schema_db();
        let query = query_of(
            "WITH c AS (SELECT j.* FROM users JOIN orders USING (id) AS j), \
                  s AS (SELECT * FROM users JOIN orders USING (id) AS j) \
             SELECT c.id FROM c, s",
        );
        let scope =
            ColumnScope::from_query(&query, &db, IdentifierCase::AsWritten).expect("scope builds");
        assert_eq!(
            definition_of(&scope, &["c", "id"]).as_deref(),
            Some("merged(users.id, orders.id)")
        );
        assert_eq!(definition_of(&scope, &["c", "total"]), None);
        assert_eq!(definition_of(&scope, &["s", "total"]).as_deref(), Some("orders.total"));
    }

    /// A side outputting several columns of a merged name stands opaque, and
    /// a side reading a derived column keeps that column's definition.
    #[test]
    fn merged_sides_keep_the_definition_each_side_outputs() {
        let db = schema_db();
        let query = query_of(
            "SELECT j.id, k.id \
             FROM (users JOIN orders AS o ON true JOIN orders USING (id) AS j), \
                  ((SELECT id + 1 AS id FROM users) AS s JOIN orders USING (id) AS k)",
        );
        let scope =
            ColumnScope::from_query(&query, &db, IdentifierCase::AsWritten).expect("scope builds");
        assert_eq!(
            definition_of(&scope, &["j", "id"]).as_deref(),
            Some("merged(opaque, orders.id)")
        );
        assert_eq!(
            definition_of(&scope, &["k", "id"]).as_deref(),
            Some("merged(other, orders.id)")
        );
    }

    // Measured on PostgreSQL 18.4: a parenthesized join keeps its `USING`
    // alias visible outside the parentheses unless they carry an alias.
    #[test]
    fn nested_join_exposes_its_using_alias() {
        let db = schema_db();
        let nested =
            query_of("SELECT 1 FROM users AS u0 JOIN (users JOIN orders USING (id) AS j) ON true");
        let scope =
            ColumnScope::from_query(&nested, &db, IdentifierCase::AsWritten).expect("scope builds");
        assert_eq!(
            definition_of(&scope, &["j", "id"]).as_deref(),
            Some("merged(users.id, orders.id)")
        );
        let aliased = query_of(
            "SELECT 1 FROM users AS u0 JOIN (users JOIN orders USING (id) AS j) AS x ON true",
        );
        let scope = ColumnScope::from_query(&aliased, &db, IdentifierCase::AsWritten)
            .expect("scope builds");
        assert_eq!(definition_of(&scope, &["j", "id"]), None);
    }

    // Measured on PostgreSQL 18.4: a three-part reference resolves when the
    // leading part is the base table's own schema, and never for a CTE or a
    // schema mismatch.
    #[test]
    fn three_part_reference_resolves_for_matching_schema() {
        let db = schema_db();
        // A bare table lives in `public`, so `public.` names it.
        assert_eq!(
            source_name("SELECT public.users.id FROM users", &db),
            Some("users".to_string())
        );
        // An alias shadows the qualified name, matching PostgreSQL's
        // `invalid reference to FROM-clause entry`.
        assert_eq!(source_name("SELECT public.users.id FROM users AS u", &db), None);
        // Quoted schema identifiers stay case-sensitive.
        assert_eq!(source_name("SELECT \"Public\".users.id FROM users", &db), None);
        // The leading part must be the table's own schema.
        assert_eq!(source_name("SELECT other.users.id FROM users", &db), None);
        assert_eq!(source_name("SELECT public.orders.id FROM users", &db), None);
        // A column the table does not have answers nothing.
        assert_eq!(source_name("SELECT public.users.nope FROM users", &db), None);
        // An alias on the projection keeps the source.
        assert_eq!(
            source_name("SELECT public.users.id AS x FROM users", &db),
            Some("users".to_string())
        );
        // The database part is not modeled.
        assert_eq!(source_name("SELECT postgres.public.users.id FROM users", &db), None);
        // A null-extended side never answers the row-identity question.
        assert_eq!(
            source_name("SELECT public.orders.id FROM users LEFT JOIN orders ON true", &db),
            None
        );
    }

    #[test]
    fn unqualified_reference_under_outer_join_still_errors_when_ambiguous() {
        let db = schema_db();
        // The nullable side still counts toward ambiguity: PostgreSQL
        // rejects the bare name, the scope must not silently pick a side.
        let error = query_of("SELECT id FROM users LEFT JOIN orders ON true")
            .projection_source_table(&db)
            .expect_err("ambiguous");
        assert!(matches!(error, LookupError::AmbiguousTableLookup { .. }));
    }

    // A body that reads a relation whose rows are not source rows (a grouped
    // or deduplicated body) is itself not row preserving, one nesting level
    // deep or many.
    #[test]
    fn row_preserving_is_transitive_through_relations() {
        let db = schema_db();
        assert_eq!(
            source_name(
                "WITH g AS (SELECT user_id, count(*) AS n FROM orders \
                 GROUP BY user_id), v AS (SELECT g.user_id FROM g) \
                 SELECT v.user_id FROM v",
                &db
            ),
            None
        );
        assert_eq!(
            source_name(
                "WITH d AS (SELECT DISTINCT id FROM users), \
                 v AS (SELECT d.id FROM d) SELECT v.id FROM v",
                &db
            ),
            None
        );
        assert_eq!(
            source_name(
                "WITH f AS (SELECT id FROM users), v AS (SELECT f.id FROM f) \
                 SELECT v.id FROM v",
                &db
            ),
            Some("users".to_string())
        );
    }

    #[test]
    fn right_and_full_outer_join_nullability() {
        let db = schema_db();
        assert_eq!(source_name("SELECT users.id FROM users RIGHT JOIN orders ON true", &db), None);
        assert_eq!(
            source_name("SELECT orders.id FROM users RIGHT JOIN orders ON true", &db),
            Some("orders".to_string())
        );
        assert_eq!(source_name("SELECT users.id FROM users FULL JOIN orders ON true", &db), None);
        assert_eq!(source_name("SELECT orders.id FROM users FULL JOIN orders ON true", &db), None);
    }

    // A comma is a cross join: an outer join inside one `FROM` item
    // null-extends only that item's own relations.
    #[test]
    fn comma_from_item_keeps_identity_across_outer_join() {
        let db = ParserDB::parse(
            &GenericDialect {},
            "CREATE TABLE a(id INT); CREATE TABLE b(id INT); CREATE TABLE c(id INT);",
        )
        .expect("schema parses");
        assert_eq!(
            source_name("SELECT a.id FROM a, b RIGHT JOIN c ON true", &db),
            Some("a".to_string())
        );
        assert_eq!(source_name("SELECT b.id FROM a, b RIGHT JOIN c ON true", &db), None);
        assert_eq!(
            source_name("SELECT c.id FROM a, b RIGHT JOIN c ON true", &db),
            Some("c".to_string())
        );
    }

    #[test]
    fn having_and_qualify_poison_the_body() {
        let db = schema_db();
        assert_eq!(
            source_name(
                "WITH v AS (SELECT id FROM users HAVING count(*) > 1) \
                 SELECT v.id FROM v",
                &db
            ),
            None
        );
        assert_eq!(
            source_name(
                "WITH v AS (SELECT id FROM users QUALIFY count(*) OVER () > 1) \
                 SELECT v.id FROM v",
                &db
            ),
            None
        );
    }

    #[test]
    fn intersect_and_except_poison_row_identity_without_all() {
        let db = schema_db();
        assert_eq!(
            source_name(
                "WITH v AS (SELECT id FROM users INTERSECT SELECT id FROM users) \
                 SELECT v.id FROM v",
                &db
            ),
            None
        );
        assert_eq!(
            source_name(
                "WITH v AS (SELECT id FROM users INTERSECT ALL SELECT id FROM users) \
                 SELECT v.id FROM v",
                &db
            ),
            Some("users".to_string())
        );
        assert_eq!(
            source_name(
                "WITH v AS (SELECT id FROM users EXCEPT SELECT id FROM orders) \
                 SELECT v.id FROM v",
                &db
            ),
            None
        );
    }

    // Sibling `WITH` items that each reference the previous one twice double
    // the width every level. The width cap turns the over-wide relation
    // opaque rather than letting materialization explode.
    // The lint's suggestion (`push_fmt`) is nightly-only, and CI gates on
    // stable.
    #[allow(clippy::format_push_string)]
    #[test]
    fn doubling_wildcard_chain_becomes_opaque_at_the_cap() {
        let db = ParserDB::parse(&GenericDialect {}, "CREATE TABLE t(x INT, y INT);")
            .expect("schema parses");
        let mut sql = String::from("WITH a1 AS (SELECT * FROM t t1, t t2)");
        for level in 2..=30 {
            sql.push_str(&format!(
                ", a{level} AS (SELECT * FROM a{} x, a{} y)",
                level - 1,
                level - 1
            ));
        }
        sql.push_str(" SELECT z.x FROM a30 z");
        assert_eq!(source_name(&sql, &db), None);
    }

    // The second `USING` on the same name moves the subsumption boundary, so
    // the bare name is still one merged column (source-less), not ambiguous
    // against the third relation.
    #[test]
    fn second_using_on_the_same_name_stays_sourceless() {
        let db = ParserDB::parse(
            &GenericDialect {},
            "CREATE TABLE a(id INT); CREATE TABLE b(id INT); CREATE TABLE c(id INT);",
        )
        .expect("schema parses");
        assert_eq!(source_name("SELECT id FROM a JOIN b USING (id) JOIN c USING (id)", &db), None);
    }

    // A body-internal ambiguity degrades to a source-less output column: the
    // name is still exposed, and asking about it answers nothing rather than
    // failing the whole derivation.
    #[test]
    fn body_internal_ambiguity_degrades_to_sourceless_column() {
        let db = schema_db();
        assert_eq!(
            source_name(
                "WITH v AS (SELECT id FROM users JOIN orders \
                 ON users.id = orders.user_id) SELECT v.id FROM v",
                &db
            ),
            None
        );
    }

    #[test]
    fn qualified_wildcard_in_body_passes_through() {
        let db = schema_db();
        assert_eq!(
            source_name("WITH v AS (SELECT u.* FROM users u) SELECT v.name FROM v", &db),
            Some("users".to_string())
        );
    }

    // Set-operation arms pair by ordinal, naming the output from the left
    // arm: a right arm written in a different column order pairs `name`
    // against a foreign source and answers nothing.
    #[test]
    fn set_operation_projection_pairs_arms_by_ordinal() {
        let db = schema_db();
        assert_eq!(
            source_name(
                "WITH v AS (SELECT u.name FROM users u JOIN orders o ON u.id = o.user_id \
                 UNION ALL SELECT o.total FROM users u JOIN orders o ON u.id = o.user_id) \
                 SELECT v.name FROM v",
                &db
            ),
            None
        );
        assert_eq!(
            source_name(
                "WITH v AS (SELECT u.name FROM users u JOIN orders o ON u.id = o.user_id \
                 UNION ALL SELECT u.name FROM users u JOIN orders o ON u.id = o.user_id) \
                 SELECT v.name FROM v",
                &db
            ),
            Some("users".to_string())
        );
    }

    // A base-table alias column list renames the exposed columns: the new
    // name answers, the replaced one stops answering, and the tail keeps
    // its own name. More aliases than columns is a mismatch PostgreSQL
    // rejects, so the relation stays opaque.
    #[test]
    fn base_alias_list_renames_under_projection_identity() {
        let db = schema_db();
        assert_eq!(source_name("SELECT u.n FROM users u(n)", &db), Some("users".to_string()));
        assert_eq!(source_name("SELECT u.id FROM users u(n)", &db), None);
        assert_eq!(source_name("SELECT u.name FROM users u(n)", &db), Some("users".to_string()));
        assert_eq!(source_name("SELECT id FROM users u(a,b,c)", &db), None);
    }

    // A qualified wildcard's prefix resolves by the column reference rules
    // (see the type docs): a one-part prefix matches aliases and keys, a
    // two-part prefix must match a base relation's own schema, and three
    // parts match nothing because the database name is not modeled.
    #[test]
    fn qualified_wildcard_prefix_follows_column_rules_under_identity() {
        let db = schema_db();
        assert_eq!(source_name("SELECT public.users.* FROM users", &db), Some("users".to_string()));
        assert_eq!(source_name("SELECT nosch.users.* FROM users", &db), None);
        assert_eq!(
            source_name("WITH cv AS (SELECT name FROM users) SELECT sch.cv.* FROM cv", &db),
            None
        );
        assert_eq!(source_name("SELECT probe.public.users.* FROM users", &db), None);
    }

    // A wildcard carrying `EXCLUDE`, `EXCEPT`, `ILIKE`, `RENAME`, `REPLACE`
    // or a trailing alias does not output the columns a bare `*` would, so a
    // body projecting one is not enumerated and a reference through it
    // answers nothing rather than claiming a column the relation dropped,
    // renamed or replaced.
    #[test]
    fn reshaped_wildcard_leaves_the_body_opaque() {
        let db = schema_db();
        for body in [
            "SELECT * EXCLUDE (name) FROM users",
            "SELECT * EXCEPT (name) FROM users",
            "SELECT * ILIKE 'id%' FROM users",
            "SELECT * RENAME (name AS handle) FROM users",
            "SELECT * REPLACE ('x' AS name) FROM users",
            "SELECT users.* EXCLUDE (name) FROM users",
        ] {
            let sql = format!("WITH v AS ({body}) SELECT v.name FROM v");
            assert_eq!(source_name(&sql, &db), None, "{body}");
        }
        // A plain wildcard body still resolves.
        assert_eq!(
            source_name("WITH v AS (SELECT * FROM users) SELECT v.name FROM v", &db),
            Some("users".to_string())
        );
    }

    // Every join spelling the resolver models routes through the same
    // nullability rules: the accumulated side keeps row identity unless the
    // operator null-extends it, and `APPLY` carries no join constraint at all.
    #[test]
    fn join_spellings_share_the_nullability_rules() {
        let db = schema_db();
        for (sql, expected) in [
            ("SELECT u.id FROM users u INNER JOIN orders o ON u.id = o.user_id", Some("users")),
            (
                "SELECT u.id FROM users u LEFT OUTER JOIN orders o ON u.id = o.user_id",
                Some("users"),
            ),
            ("SELECT u.id FROM users u RIGHT OUTER JOIN orders o ON u.id = o.user_id", None),
            ("SELECT u.id FROM users u CROSS JOIN orders o", Some("users")),
            ("SELECT u.id FROM users u CROSS APPLY orders o", Some("users")),
            ("SELECT u.id FROM users u OUTER APPLY orders o", Some("users")),
            ("SELECT u.id FROM users u SEMI JOIN orders o ON u.id = o.user_id", Some("users")),
            ("SELECT u.id FROM users u LEFT ANTI JOIN orders o ON u.id = o.user_id", Some("users")),
            ("SELECT u.id FROM users u LEFT SEMI JOIN orders o ON u.id = o.user_id", Some("users")),
            (
                "SELECT u.id FROM users u RIGHT SEMI JOIN orders o ON u.id = o.user_id",
                Some("users"),
            ),
            ("SELECT u.id FROM users u ANTI JOIN orders o ON u.id = o.user_id", Some("users")),
        ] {
            assert_eq!(source_name(sql, &db), expected.map(str::to_string), "{sql}");
        }
    }

    // A `NATURAL` join needs both sides' columns to know what it merges, so an
    // unresolvable side leaves the scope opaque instead of guessing that a
    // shared name is unmerged.
    #[test]
    fn natural_join_with_an_unenumerable_side_is_opaque() {
        let db = schema_db();
        assert_eq!(source_name("SELECT id FROM users NATURAL JOIN absent_table", &db), None);
    }

    // Bodies whose output columns follow rules this resolver does not model
    // stay opaque: a `VALUES` list names columns positionally, a nested join
    // factor is not a relation with a key, and `GROUP BY ALL` collapses rows.
    #[test]
    fn unmodeled_from_and_group_forms_stay_opaque() {
        let db = schema_db();
        assert_eq!(source_name("WITH v AS (VALUES (1)) SELECT * FROM v", &db), None);
        assert_eq!(
            source_name("SELECT * FROM (users JOIN orders ON users.id = orders.user_id)", &db),
            None
        );
        assert_eq!(
            source_name(
                "WITH v AS (SELECT name FROM users GROUP BY ALL) SELECT v.name FROM v",
                &db
            ),
            None
        );
        // A hierarchical query names output columns by rules this resolver
        // does not model.
        assert_eq!(
            source_name(
                "WITH v AS (SELECT name FROM users CONNECT BY id = 1) SELECT v.name FROM v",
                &db
            ),
            None
        );
    }

    // `REPLACE` substitutes a computed value for one of the expanded columns,
    // so the output row is no longer a row of the source table and carries no
    // row identity. Dropping columns (`EXCLUDE`, `EXCEPT`, `ILIKE`) or
    // relabelling them (`RENAME`) leaves the rows intact, so those still
    // answer.
    #[test]
    fn replacing_wildcard_carries_no_row_identity() {
        let db = schema_db();
        assert_eq!(source_name("SELECT * REPLACE ('x' AS name) FROM users", &db), None);
        assert_eq!(source_name("SELECT users.* REPLACE ('x' AS name) FROM users", &db), None);
        for sql in [
            "SELECT * EXCLUDE (name) FROM users",
            "SELECT * EXCEPT (name) FROM users",
            "SELECT * ILIKE 'id%' FROM users",
            "SELECT * RENAME (name AS handle) FROM users",
            "SELECT users.* EXCLUDE (name) FROM users",
        ] {
            assert_eq!(source_name(sql, &db), Some("users".to_string()), "{sql}");
        }
    }
}
