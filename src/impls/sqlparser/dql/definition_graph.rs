use alloc::{
    borrow::{Cow, ToOwned},
    string::String,
    vec::Vec,
};
use core::{marker::PhantomData, ops::Range, slice};

use sqlparser::ast::{
    CastKind, Expr, Function, FunctionArguments, Ident, Join, ObjectName, ObjectNamePart, Query,
    Select, SelectItem, SetExpr, SetOperator, SetQuantifier, Statement, TableFactor,
    TableWithJoins, Values,
};

use super::{
    BaseColumnRef, ColumnOrigin, CteShape, DerivationProfile, DerivedShape, Deriving, DerivingView,
    FromScope, LocalRelation, LookupOutcome, OutputNameSource, QualifiedRelation, QualifierMatch,
    RelationKey, RelationOrigin, RelationSlot, ResolvedColumn, ResultColumnType, ViewShapes,
    WildcardEntry, derive_query_shape, factor_address, ident_part, join_address, join_tree_address,
    modifying::{self, ModifyingScopes},
    object_name_qualifier, qualified_relation_identity, qualifier_local, relation_columns,
    resolve_definition_local, resolve_relation_local,
    scoped_roots::is_input,
};
use crate::{
    errors::LookupError,
    structs::{
        ColumnBinding, ColumnDefinition, ColumnDefinitionList, ColumnDefinitionRef,
        ColumnDefinitionScope, FunctionResultType, IdentifierCase, MergedColumn, RangeTableEntry,
        RelationBinding, TargetName, plain_arguments,
    },
    traits::{ColumnLike, CreatedFromQuery, DataTypeLike, DatabaseLike, FunctionLike, TableLike},
    utils::{
        call_sites::{ExpressionForm, call_reaches, expression_form},
        object_name::{Namespaces, object_name_last_part, target_name_of_table},
        postgres_types::{PgType, Polymorphic},
    },
};

/// A resolved column's definition and the names it matched.
pub(crate) type Bound<'scope, 'query, 'db, DB> =
    (ColumnDefinition<'scope, 'query, 'db, DB>, ColumnBinding<'scope>);

/// A resolved column with the scope it binds in.
type FoundIn<'scope, 'db, DB> = (ResolvedColumn<'scope, 'db, DB, DefinitionId>, ScopeId);

mod output_columns;
pub(crate) mod reference_sites;

pub(crate) use output_columns::QueryId;
use output_columns::{OutputEntry, QueryNode};

pub(super) enum AstRef<'query, 'db, T: ?Sized> {
    Query(&'query T),
    Database(&'db T),
}

impl<T: ?Sized> Copy for AstRef<'_, '_, T> {}

impl<T: ?Sized> Clone for AstRef<'_, '_, T> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<'query, 'db, T: ?Sized> AstRef<'query, 'db, T> {
    #[expect(clippy::match_same_arms, reason = "the variants carry independent lifetimes")]
    pub(super) fn get(&self) -> &T {
        match self {
            Self::Query(value) => value,
            Self::Database(value) => value,
        }
    }

    pub(super) fn map<U: ?Sized>(
        self,
        map: impl for<'source> FnOnce(&'source T) -> &'source U,
    ) -> AstRef<'query, 'db, U> {
        match self {
            Self::Query(value) => AstRef::Query(map(value)),
            Self::Database(value) => AstRef::Database(map(value)),
        }
    }

    pub(super) fn try_map<U: ?Sized>(
        self,
        map: impl for<'source> FnOnce(&'source T) -> Option<&'source U>,
    ) -> Option<AstRef<'query, 'db, U>> {
        match self {
            Self::Query(value) => map(value).map(AstRef::Query),
            Self::Database(value) => map(value).map(AstRef::Database),
        }
    }
}

pub(super) enum AstRefIter<'query, 'db, T> {
    Query(slice::Iter<'query, T>),
    Database(slice::Iter<'db, T>),
}

impl<'query, 'db, T> Iterator for AstRefIter<'query, 'db, T> {
    type Item = AstRef<'query, 'db, T>;

    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Query(iter) => iter.next().map(AstRef::Query),
            Self::Database(iter) => iter.next().map(AstRef::Database),
        }
    }
}

impl<'query, 'db, T> AstRef<'query, 'db, [T]> {
    pub(super) fn iter(self) -> AstRefIter<'query, 'db, T> {
        match self {
            Self::Query(values) => AstRefIter::Query(values.iter()),
            Self::Database(values) => AstRefIter::Database(values.iter()),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct DefinitionId(usize);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct ScopeId(usize);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ScopeCursor {
    pub(super) scope: ScopeId,
    pub(super) visible_entries: usize,
}

impl ScopeCursor {
    /// The position of the scope the cursor stands in among the scopes of its
    /// graph, as a [`RelationSlot`] names it.
    pub(crate) fn scope_index(self) -> usize {
        self.scope.0
    }
}

/// A query stored in the catalog that a derivation reads, whose nodes only
/// a context over that query types.
pub(crate) enum StoredQuery<'db, DB: DatabaseLike> {
    /// The definition of a view or a materialized view `database` holds,
    /// its relation names bound when it was created.
    View { query: &'db Query, database: &'db DB },
    /// The query of a `CREATE TABLE … AS`, read against `catalog`, the
    /// relations as that statement saw them, under `case`.
    Created { query: &'db Query, catalog: &'db DB, case: IdentifierCase },
}

#[derive(Clone, Copy)]
pub(super) struct GraphCheckpoint {
    scopes: usize,
}

enum DefinitionNode<'query, 'db, DB: DatabaseLike> {
    Base {
        table: &'db DB::Table,
        column: &'db DB::Column,
        database: &'db DB,
    },
    Expression {
        expression: AstRef<'query, 'db, Expr>,
        scope: ScopeCursor,
    },
    ArrayElement {
        array: AstRef<'query, 'db, Expr>,
        scope: ScopeCursor,
    },
    Ordinality,
    FunctionResult {
        function: &'db DB::Function,
        data_type: ResultColumnType<'query, 'db, DB, DefinitionId, ScopeCursor>,
    },
    SetOperation {
        operator: SetOperator,
        quantifier: SetQuantifier,
        left: DefinitionId,
        right: DefinitionId,
    },
    /// Input parameter `ordinal` of the function whose body is resolved.
    Parameter {
        function: &'db DB::Function,
        ordinal: usize,
    },
    RecursiveUnion {
        anchor: DefinitionId,
        recursive: DefinitionId,
    },
    /// A column of a `VALUES` list, the definitions of its cells in row
    /// order at this range of [`DefinitionGraph::lists`].
    Values {
        cells: Range<usize>,
    },
    /// A column the join `join` merged from its `left` and `right` sides.
    Merged {
        join: AstRef<'query, 'db, Join>,
        left: DefinitionId,
        right: DefinitionId,
    },
    Opaque,
}

struct ScopeNode<'query, 'db, DB: DatabaseLike> {
    select: Option<AstRef<'query, 'db, Select>>,
    parent: Option<ScopeCursor>,
    owner: Option<ScopeId>,
    /// Whether the scope belongs to the query level of the scope owning it,
    /// as the items of a parenthesized join under an alias and the `old` and
    /// `new` rows of a `RETURNING` list do.
    owner_level: bool,
    /// The `RETURNING` list of the data-modifying statement whose relations
    /// the scope holds.
    returning: Option<&'query [SelectItem]>,
    data: FromScope<'query, 'db, DB, DefinitionId>,
    outputs: Vec<OutputEntry<'query, 'db>>,
    /// The position in [`DefinitionGraph::stored_queries`] of the stored
    /// query the scope belongs to, `None` for a scope of the query the graph
    /// was built over.
    stored: Option<usize>,
}

struct SelectIndex {
    address: usize,
    scope: ScopeId,
}

/// A `VALUES` list the graph derived columns for.
struct ValuesList {
    /// The address of the list.
    address: usize,
    /// Its column definitions, at this range of [`DefinitionGraph::lists`].
    columns: Range<usize>,
    /// The scope its cells are read in.
    cells: ScopeCursor,
}

/// A column of the relation a data-modifying statement writes.
pub(crate) struct WrittenColumn<'db> {
    /// The column's name, as stored.
    pub(crate) name: Cow<'db, str>,
    /// Whether the name is quoted.
    pub(crate) quoted: bool,
    /// What declares the column's type.
    pub(crate) definition: DefinitionId,
}

fn select_address(select: &Select) -> usize {
    core::ptr::from_ref(select).addr()
}

/// The items of the join tree `tree`, its first `FROM` item and the item of
/// each of its joins.
fn join_tree_items<'query, 'db>(
    tree: AstRef<'query, 'db, TableWithJoins>,
) -> impl Iterator<Item = AstRef<'query, 'db, TableFactor>> {
    core::iter::once(tree.map(|tree| &tree.relation)).chain(
        tree.map(|tree| tree.joins.as_slice()).iter().map(|join| join.map(|join| &join.relation)),
    )
}

/// One column a `USING` or `NATURAL` join merged.
struct JoinMerge {
    /// The address of the join.
    join: usize,
    /// The position of the column among the columns the join merged.
    ordinal: usize,
    /// The column's name and whether it is quoted.
    name: (String, bool),
    /// The definitions of the column of the join's left and right sides.
    sides: (DefinitionId, DefinitionId),
}

/// The name and quoting of a column a join merged, with the definitions of
/// the column of the join's left and right sides.
pub(crate) type MergedSides<'scope, 'query, 'db, DB> = (
    &'scope str,
    bool,
    ColumnDefinitionRef<'scope, 'query, 'db, DB>,
    ColumnDefinitionRef<'scope, 'query, 'db, DB>,
);

/// The columns of the left and right operands of a set operation.
struct SetOperationColumns {
    /// The address of the operation.
    address: usize,
    /// Whether the operation is the union of a CTE that reads itself.
    recursive: bool,
    /// The definitions of the left and right operands' columns, position
    /// by position.
    columns: Vec<(DefinitionId, DefinitionId)>,
}

/// The definitions of a column of a set operation's left and right
/// operands.
pub(crate) type SetOperands<'scope, 'query, 'db, DB> =
    (ColumnDefinition<'scope, 'query, 'db, DB>, ColumnDefinition<'scope, 'query, 'db, DB>);

pub(crate) struct DefinitionGraph<'query, 'db, DB: DatabaseLike> {
    definitions: Vec<DefinitionNode<'query, 'db, DB>>,
    scopes: Vec<ScopeNode<'query, 'db, DB>>,
    select_index: Vec<SelectIndex>,
    /// Every `FROM` item of every scope, which a binding's origin names by
    /// address.
    from_items: Vec<AstRef<'query, 'db, TableFactor>>,
    /// Every join tree of every scope, those inside parenthesized joins
    /// included, which the origin of a merged column names by address.
    join_trees: Vec<AstRef<'query, 'db, TableWithJoins>>,
    queries: Vec<QueryNode<'query, 'db>>,
    /// The scopes the clauses of every data-modifying statement resolve in,
    /// by the statement's address.
    modifying: Vec<(usize, ModifyingScopes)>,
    /// The columns of the relation every `INSERT`, `UPDATE` and `MERGE`
    /// writes, in order, by the statement's address.
    written: Vec<(usize, Vec<WrittenColumn<'db>>)>,
    /// The scope of every parenthesized join under an alias, by the join's
    /// address.
    joins: Vec<(usize, ScopeId)>,
    /// The definition lists the nodes of `VALUES` columns and
    /// [`Self::values`] name by range.
    lists: Vec<DefinitionId>,
    /// Every `VALUES` list derived.
    values: Vec<ValuesList>,
    /// The address of the union of every CTE that reads itself, sorted.
    recursive_unions: Vec<usize>,
    /// Every set operation whose operands output as many enumerated
    /// columns, sorted by address.
    set_operations: Vec<SetOperationColumns>,
    /// Every stored query derived, once for every relation reading it unless
    /// it stands on a cycle of views.
    stored_queries: Vec<StoredQuery<'db, DB>>,
    /// Every column a `USING` or `NATURAL` join merged, by the join's
    /// address, in the order the joins were derived.
    merges: Vec<JoinMerge>,
    case: IdentifierCase,
    dialect: crate::impls::SqlparserDialect,
}

impl<'query, 'db, DB: DatabaseLike> DefinitionGraph<'query, 'db, DB> {
    /// The scopes the clauses of the data-modifying statement `statement`
    /// resolve in, `None` for a statement the graph was not built over.
    pub(crate) fn modifying_scopes(&self, statement: &Statement) -> Option<ModifyingScopes> {
        let address = core::ptr::from_ref(statement).addr();
        self.modifying.iter().find(|(held, _)| *held == address).map(|(_, scopes)| *scopes)
    }

    /// The columns of the relation the data-modifying statement `statement`
    /// writes, in order, `None` for a statement the graph was not built over
    /// or whose target it does not know.
    pub(crate) fn written_columns(&self, statement: &Statement) -> Option<&[WrittenColumn<'db>]> {
        let address = core::ptr::from_ref(statement).addr();
        self.written.iter().find(|(held, _)| *held == address).map(|(_, columns)| &**columns)
    }

    /// The stored query the scope `cursor` names belongs to, `None` for a
    /// scope of the query the graph was built over.
    pub(crate) fn stored_query(&self, cursor: ScopeCursor) -> Option<&StoredQuery<'db, DB>> {
        self.scopes[cursor.scope.0].stored.map(|position| &self.stored_queries[position])
    }

    pub(crate) fn definition<'scope>(
        &'scope self,
        id: DefinitionId,
    ) -> ColumnDefinition<'scope, 'query, 'db, DB> {
        match &self.definitions[id.0] {
            DefinitionNode::Base { table, column, database } => {
                ColumnDefinition::Base { table, column, database }
            }
            DefinitionNode::Expression { expression, scope } => {
                ColumnDefinition::Expression {
                    expression: expression.get(),
                    scope: ColumnDefinitionScope::new(self, *scope),
                }
            }
            DefinitionNode::ArrayElement { array, scope } => {
                ColumnDefinition::ArrayElement {
                    array: array.get(),
                    scope: ColumnDefinitionScope::new(self, *scope),
                }
            }
            DefinitionNode::Ordinality => ColumnDefinition::Ordinality,
            DefinitionNode::FunctionResult { function, data_type } => {
                ColumnDefinition::FunctionResult {
                    function,
                    data_type: match data_type {
                        ResultColumnType::Signature(name) => FunctionResultType::Signature(name),
                        ResultColumnType::Scalar { name, arguments, scope } => {
                            FunctionResultType::Scalar {
                                name,
                                arguments: arguments.get(),
                                scope: ColumnDefinitionScope::new(self, *scope),
                            }
                        }
                        ResultColumnType::RowType(column) => {
                            FunctionResultType::RowType(ColumnDefinitionRef::new(self, *column))
                        }
                        ResultColumnType::Attribute(field, database) => {
                            FunctionResultType::Attribute { field, database }
                        }
                        ResultColumnType::DefinitionList(data_type) => {
                            FunctionResultType::DefinitionList(data_type.get())
                        }
                    },
                }
            }
            DefinitionNode::SetOperation { operator, quantifier, left, right } => {
                ColumnDefinition::SetOperation {
                    operator: *operator,
                    quantifier: *quantifier,
                    left: ColumnDefinitionRef::new(self, *left),
                    right: ColumnDefinitionRef::new(self, *right),
                }
            }
            DefinitionNode::RecursiveUnion { anchor, recursive } => {
                ColumnDefinition::RecursiveUnion {
                    anchor: ColumnDefinitionRef::new(self, *anchor),
                    recursive: ColumnDefinitionRef::new(self, *recursive),
                }
            }
            DefinitionNode::Values { cells } => {
                ColumnDefinition::Values {
                    rows: ColumnDefinitionList::new(self, &self.lists[cells.start..cells.end]),
                }
            }
            DefinitionNode::Parameter { function, ordinal } => {
                ColumnDefinition::Parameter { function, ordinal: *ordinal }
            }
            DefinitionNode::Merged { join, left, right } => {
                ColumnDefinition::Merged {
                    join: join.get(),
                    left: ColumnDefinitionRef::new(self, *left),
                    right: ColumnDefinitionRef::new(self, *right),
                }
            }
            DefinitionNode::Opaque => ColumnDefinition::Opaque,
        }
    }

    /// Whether the set operation `operation` is a recursive union, with the
    /// definitions of the columns of its left and right operands it combines,
    /// position by position, `None` for a node the graph has no columns for.
    pub(crate) fn set_operation_columns<'scope>(
        &'scope self,
        operation: &SetExpr,
    ) -> Option<(bool, impl ExactSizeIterator<Item = SetOperands<'scope, 'query, 'db, DB>>)> {
        let address = core::ptr::from_ref(operation).addr();
        let position =
            self.set_operations.binary_search_by_key(&address, |held| held.address).ok()?;
        let held = &self.set_operations[position];
        Some((
            held.recursive,
            held.columns
                .iter()
                .map(|(left, right)| (self.definition(*left), self.definition(*right))),
        ))
    }

    /// Each column the join `join` merged, in the order the join outputs
    /// them, `None` for a join of no join tree the graph holds.
    pub(crate) fn merged_columns<'scope>(
        &'scope self,
        join: &Join,
    ) -> Option<Vec<MergedSides<'scope, 'query, 'db, DB>>> {
        self.join_trees
            .iter()
            .any(|tree| tree.get().joins.iter().any(|held| core::ptr::eq(held, join)))
            .then(|| {
                let address = join_address(join);
                self.merges
                    .iter()
                    .filter(|merge| merge.join == address)
                    .map(|merge| {
                        let (left, right) = merge.sides;
                        (
                            &*merge.name.0,
                            merge.name.1,
                            ColumnDefinitionRef::new(self, left),
                            ColumnDefinitionRef::new(self, right),
                        )
                    })
                    .collect()
            })
    }

    /// The column definitions of `values`, `None` for a list the graph did
    /// not enumerate.
    pub(super) fn values_columns(&self, values: &Values) -> Option<&[DefinitionId]> {
        self.values_list(values).map(|list| &self.lists[list.columns.start..list.columns.end])
    }

    /// The scope the cells of `values` are read in, `None` for a list the
    /// graph did not enumerate.
    pub(super) fn values_cursor(&self, values: &Values) -> Option<ScopeCursor> {
        self.values_list(values).map(|list| list.cells)
    }

    fn values_list(&self, values: &Values) -> Option<&ValuesList> {
        let address = core::ptr::from_ref(values).addr();
        self.values.iter().find(|list| list.address == address)
    }

    fn resolve_definition_id<'scope>(
        &'scope self,
        cursor: ScopeCursor,
        reference: &Expr,
    ) -> Result<Option<ResolvedColumn<'scope, 'db, DB, DefinitionId>>, LookupError> {
        Ok(self.resolve_definition_in(cursor, reference)?.map(|(resolved, _)| resolved))
    }

    /// Resolves `reference` from the scope `cursor` names outwards, with the
    /// scope it binds in.
    fn resolve_definition_in<'scope>(
        &'scope self,
        mut cursor: ScopeCursor,
        reference: &Expr,
    ) -> Result<Option<FoundIn<'scope, 'db, DB>>, LookupError> {
        loop {
            match resolve_definition_local(
                &self.scopes[cursor.scope.0].data,
                cursor.visible_entries,
                DefinitionId(0),
                reference,
                false,
                self.scopes[cursor.scope.0].data.case,
            )? {
                LookupOutcome::Found(resolved) => return Ok(Some((resolved, cursor.scope))),
                LookupOutcome::Stop => return Ok(None),
                LookupOutcome::SearchParent => {
                    let Some(parent) = self.scopes[cursor.scope.0].parent else {
                        return Ok(None);
                    };
                    cursor = parent;
                }
            }
        }
    }

    /// Whether `reference`, sitting in the scope `cursor` names, binds in the
    /// query `levels_up` query levels out from that scope, [`None`] when it
    /// binds nothing.
    pub(crate) fn binds_levels_up(
        &self,
        cursor: ScopeCursor,
        reference: &Expr,
        levels_up: usize,
    ) -> Result<Option<bool>, LookupError> {
        let level = self.level_scope(cursor.scope).and_then(|start| {
            (0..levels_up).try_fold(start, |scope, _| self.level_scope(self.scopes[scope.0].owner?))
        });
        Ok(self
            .resolve_definition_in(cursor, reference)?
            .zip(level)
            .map(|((_, found), level)| self.level_scope(found) == Some(level)))
    }

    /// The scope standing for the query level `scope` belongs to: `scope`
    /// itself, or for a scope of its owner's level, such as a parenthesized
    /// join's, the scope of that level.
    fn level_scope(&self, mut scope: ScopeId) -> Option<ScopeId> {
        while self.scopes[scope.0].owner_level {
            scope = self.scopes[scope.0].owner?;
        }
        Some(scope)
    }

    /// The scope the items of `join`, a parenthesized join under an alias,
    /// resolve in, among the joins of the scope `enclosing`.
    pub(super) fn join_scope(&self, join: &TableFactor, enclosing: ScopeId) -> Option<ScopeId> {
        let address = factor_address(join);
        self.joins.iter().find_map(|(held, scope)| {
            (*held == address && self.scopes[scope.0].owner == Some(enclosing)).then_some(*scope)
        })
    }

    pub(crate) fn resolve_definition<'scope>(
        &'scope self,
        cursor: ScopeCursor,
        reference: &Expr,
    ) -> Result<Option<ColumnDefinition<'scope, 'query, 'db, DB>>, LookupError> {
        Ok(self
            .resolve_definition_id(cursor, reference)?
            .map(|resolved| self.definition(resolved.definition)))
    }

    /// The definition and binding `resolved` names, `scope` holding the
    /// relation it reached.
    fn bound<'scope>(
        &'scope self,
        resolved: &ResolvedColumn<'scope, 'db, DB, DefinitionId>,
        scope: ScopeId,
    ) -> Bound<'scope, 'query, 'db, DB> {
        let binding = self.binding(resolved.relation, resolved.exposed, resolved.origin);
        let reached = resolved.reached.map(|relation| RelationSlot { scope: scope.0, relation });
        (self.definition(resolved.definition), binding.reaching(reached))
    }

    /// The binding to the column `origin` names, exposed under `exposed`
    /// through `relation`, with the `FROM` item or join it reaches.
    pub(super) fn binding<'scope>(
        &'scope self,
        relation: Option<(&'scope str, bool)>,
        exposed: Option<(&'scope str, bool)>,
        origin: ColumnOrigin,
    ) -> ColumnBinding<'scope> {
        let (entry, merge) = match origin {
            ColumnOrigin::Entry { factor, ordinal } => {
                let entry = self
                    .from_items
                    .iter()
                    .find(|item| factor_address(item.get()) == factor)
                    .map(|item| RangeTableEntry::new(item.get(), ordinal));
                (entry, None)
            }
            ColumnOrigin::Merged { join, ordinal } => {
                let merge = self
                    .join_trees
                    .iter()
                    .find(|tree| join_tree_address(tree.get()) == join.tree)
                    .map(|tree| MergedColumn::new(tree.get(), join.join, ordinal));
                (None, merge)
            }
            ColumnOrigin::Parameter | ColumnOrigin::Output | ColumnOrigin::Unknown => (None, None),
        };
        ColumnBinding::new(relation, exposed, origin, entry, merge)
    }

    pub(crate) fn resolve_binding<'scope>(
        &'scope self,
        cursor: ScopeCursor,
        reference: &Expr,
    ) -> Result<Option<Bound<'scope, 'query, 'db, DB>>, LookupError> {
        Ok(self
            .resolve_definition_in(cursor, reference)?
            .map(|(resolved, scope)| self.bound(&resolved, scope)))
    }

    pub(crate) fn resolve_relation<'scope>(
        &'scope self,
        mut cursor: ScopeCursor,
        qualifier: &ObjectName,
    ) -> Option<RelationBinding<'scope>> {
        loop {
            let scope = &self.scopes[cursor.scope.0];
            match resolve_relation_local(&scope.data, cursor.visible_entries, qualifier) {
                LookupOutcome::Found(relation) => return Some(RelationBinding::new(relation)),
                LookupOutcome::Stop => return None,
                LookupOutcome::SearchParent => cursor = scope.parent?,
            }
        }
    }

    /// The columns of the relation the qualifier of a whole-row reference
    /// names, read from the scope `cursor` names outwards, each with the
    /// binding a reference to it reaches, as a qualified `t.*` lists them.
    /// `None` when the qualifier names no relation in reach or an opaque one.
    pub(crate) fn whole_row_columns<'scope>(
        &'scope self,
        mut cursor: ScopeCursor,
        qualifier: &ObjectName,
    ) -> Option<Vec<(DefinitionId, ColumnBinding<'scope>)>> {
        let qualifier = object_name_qualifier(qualifier)?;
        loop {
            let scope = &self.scopes[cursor.scope.0];
            let data = &scope.data;
            match qualifier_local(data, cursor.visible_entries, qualifier, false, data.case) {
                Some(QualifierMatch::Relation(relation)) => {
                    let identity = qualified_relation_identity(&relation);
                    return Some(
                        relation_columns(&relation)
                            .map(|column| {
                                let binding =
                                    self.binding(identity, Some(column.name()), column.origin());
                                (column.definition(), binding)
                            })
                            .collect(),
                    );
                }
                Some(QualifierMatch::Opaque) => return None,
                None => cursor = scope.parent?,
            }
        }
    }

    /// The relation `schema`.`relation` names from the scope `cursor` names
    /// outwards, `None` when it names none in reach or an opaque one.
    fn whole_row_relation(
        &self,
        mut cursor: ScopeCursor,
        schema: Option<&Ident>,
        relation: &Ident,
    ) -> Option<QualifiedRelation<'_, 'query, 'db, DB, DefinitionId>> {
        let qualifier = (schema.map(ident_part), ident_part(relation));
        loop {
            let scope = &self.scopes[cursor.scope.0];
            let data = &scope.data;
            match qualifier_local(data, cursor.visible_entries, qualifier, false, data.case) {
                Some(QualifierMatch::Relation(relation)) => return Some(relation),
                Some(QualifierMatch::Opaque) => return None,
                None => cursor = scope.parent?,
            }
        }
    }

    /// The stored table whose rows the relation `schema`.`relation` names
    /// yields, read from the scope `cursor` names outwards, `None` when it
    /// names no relation in reach, an opaque one, a view or one built by the
    /// query.
    fn whole_row_table(
        &self,
        cursor: ScopeCursor,
        schema: Option<&Ident>,
        relation: &Ident,
    ) -> Option<&'db DB::Table> {
        match self.whole_row_relation(cursor, schema, relation)? {
            QualifiedRelation::Base(base) => Some(base.table),
            QualifiedRelation::Derived(_) => None,
        }
    }

    /// The row type of the stored table or view the relation
    /// `schema`.`relation` names, read from the scope `cursor` names outwards,
    /// `None` when it names no relation in reach, an opaque one or one built
    /// by the query.
    pub(crate) fn whole_row_type(
        &self,
        cursor: ScopeCursor,
        schema: Option<&Ident>,
        relation: &Ident,
    ) -> Option<TargetName<'db>> {
        match self.whole_row_relation(cursor, schema, relation)? {
            QualifiedRelation::Base(base) => Some(target_name_of_table(base.table)),
            QualifiedRelation::Derived(derived) => derived.view.map(DerivingView::row_type),
        }
    }

    pub(crate) fn resolve_source(
        &self,
        cursor: ScopeCursor,
        reference: &Expr,
    ) -> Result<Option<&'db DB::Table>, LookupError> {
        match resolve_definition_local(
            &self.scopes[cursor.scope.0].data,
            cursor.visible_entries,
            DefinitionId(0),
            reference,
            false,
            self.scopes[cursor.scope.0].data.case,
        )? {
            LookupOutcome::Found(column) => Ok(column.source),
            LookupOutcome::SearchParent | LookupOutcome::Stop => Ok(None),
        }
    }

    /// The relation the `FROM` item `factor` adds to the scope holding it,
    /// with the table it reads when it reads a stored table directly, `None`
    /// for an item no scope holds as a relation of its own.
    pub(crate) fn factor_relation(
        &self,
        factor: &TableFactor,
    ) -> Option<(RelationSlot, Option<&'db DB::Table>)> {
        let address = factor_address(factor);
        self.scopes.iter().enumerate().find_map(|(scope, node)| {
            if let Some((index, base)) =
                node.data.bases.iter().enumerate().find(|(_, base)| base.factor == address)
            {
                let slot = RelationSlot { scope, relation: base.local_relation(index) };
                return Some((slot, Some(base.table)));
            }
            node.data.derived.iter().enumerate().find_map(|(index, derived)| {
                matches!(derived.origin, RelationOrigin::Factor(held) if held == address).then(
                    || {
                        let relation = LocalRelation {
                            table: false,
                            index,
                            null_extended: derived.nullable,
                            constrained: false,
                        };
                        (RelationSlot { scope, relation }, None)
                    },
                )
            })
        })
    }

    pub(crate) fn scope_for_select<'scope>(
        &'scope self,
        origin: Option<ScopeCursor>,
        select: &Select,
    ) -> Option<ColumnDefinitionScope<'scope, 'query, 'db, DB>> {
        let address = select_address(select);
        let start = self.select_index.partition_point(|entry| entry.address < address);
        let end = self.select_index.partition_point(|entry| entry.address <= address);
        self.select_index[start..end]
            .iter()
            .find(|entry| {
                self.scopes[entry.scope.0]
                    .select
                    .is_some_and(|recorded| core::ptr::eq(recorded.get(), select))
                    && origin.is_none_or(|origin| self.descends_from(entry.scope, origin.scope))
            })
            .map(|entry| {
                let scope = &self.scopes[entry.scope.0];
                ColumnDefinitionScope::new(
                    self,
                    ScopeCursor {
                        scope: entry.scope,
                        visible_entries: scope.data.from_entry_count,
                    },
                )
            })
    }

    fn descends_from(&self, mut candidate: ScopeId, ancestor: ScopeId) -> bool {
        loop {
            let Some(owner) = self.scopes[candidate.0].owner else {
                return false;
            };
            if owner == ancestor {
                return true;
            }
            candidate = owner;
        }
    }

    /// Whether `expression`, read in the scope `cursor` names, is shown to
    /// be an array: an `ARRAY` constructor, a cast to an array type, a call
    /// whose every reachable function returns an array, a `COALESCE`,
    /// `GREATEST` or `LEAST` with an argument shown to be one, a `NULLIF`
    /// whose first argument is, or a column whose definition is shown to be
    /// one. Function calls are looked up in `database`.
    ///
    /// A value of the common type of several inputs is an array when any
    /// input is, since PostgreSQL rejects an array beside a scalar of a
    /// known type and reads an untyped literal as the array type.
    fn proves_array(
        &self,
        cursor: ScopeCursor,
        expression: &Expr,
        database: &'db DB,
    ) -> Result<bool, LookupError> {
        Ok(match expression {
            Expr::Nested(inner) => self.proves_array(cursor, inner, database)?,
            Expr::Array(_) => true,
            Expr::Cast { kind: CastKind::Cast | CastKind::DoubleColon, data_type, .. } => {
                PgType::of(data_type).element().is_some()
            }
            Expr::Function(call) => {
                match expression_form(&call.name) {
                    Some(ExpressionForm::CommonType) => {
                        let inputs = plain_arguments(call).unwrap_or_default();
                        self.any_proves_array(cursor, inputs.into_iter(), database)?
                    }
                    Some(ExpressionForm::NullIf) => {
                        let inputs = plain_arguments(call).unwrap_or_default();
                        self.any_proves_array(cursor, inputs.into_iter().take(1), database)?
                    }
                    Some(ExpressionForm::Value(_)) => false,
                    None => {
                        call_returns_array(call, database, self.scopes[cursor.scope.0].data.case)
                    }
                }
            }
            Expr::Identifier(_) | Expr::CompoundIdentifier(_) => {
                let resolved = match self.resolve_definition_id(cursor, expression) {
                    Err(LookupError::AmbiguousTableLookup { .. }) => None,
                    resolved => resolved?,
                };
                match resolved {
                    Some(resolved) => self.defines_array(resolved.definition, database)?,
                    None => false,
                }
            }
            _ => false,
        })
    }

    /// Whether any of `expressions`, read in the scope `cursor` names, is
    /// shown to be an array, on the terms of [`Self::proves_array`].
    fn any_proves_array<'expression>(
        &self,
        cursor: ScopeCursor,
        expressions: impl Iterator<Item = &'expression Expr>,
        database: &'db DB,
    ) -> Result<bool, LookupError> {
        for expression in expressions {
            if self.proves_array(cursor, expression, database)? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Whether any of `definitions` defines values shown to be arrays, on
    /// the terms of [`Self::proves_array`].
    fn any_defines_array(
        &self,
        definitions: &[DefinitionId],
        database: &'db DB,
    ) -> Result<bool, LookupError> {
        for definition in definitions {
            if self.defines_array(*definition, database)? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Whether the values `definition` defines are shown to be arrays, on the
    /// terms of [`Self::proves_array`].
    fn defines_array(
        &self,
        definition: DefinitionId,
        database: &'db DB,
    ) -> Result<bool, LookupError> {
        Ok(match &self.definitions[definition.0] {
            DefinitionNode::Base { column, database, .. } => {
                column.data_type(database).array_element(database).is_some()
            }
            DefinitionNode::Expression { expression, scope } => {
                self.proves_array(*scope, expression.get(), database)?
            }
            DefinitionNode::Parameter { function, ordinal } => {
                function
                    .argument_modes()
                    .zip(function.argument_type_names(database))
                    .filter(|(mode, _)| is_input(mode))
                    .nth(*ordinal)
                    .and_then(|(_, name)| PgType::parse(&name))
                    .is_some_and(|declared| names_array(&declared))
            }
            DefinitionNode::SetOperation { left, right, .. }
            | DefinitionNode::Merged { left, right, .. } => {
                self.any_defines_array(&[*left, *right], database)?
            }
            DefinitionNode::RecursiveUnion { anchor, .. } => {
                self.defines_array(*anchor, database)?
            }
            DefinitionNode::Values { cells } => {
                self.any_defines_array(&self.lists[cells.start..cells.end], database)?
            }
            DefinitionNode::FunctionResult { data_type, .. } => {
                match data_type {
                    ResultColumnType::Signature(name) | ResultColumnType::Scalar { name, .. } => {
                        PgType::parse(name).is_some_and(|declared| names_array(&declared))
                    }
                    ResultColumnType::RowType(column) => self.defines_array(*column, database)?,
                    ResultColumnType::Attribute(field, database) => {
                        field.data_type().array_element(database).is_some()
                    }
                    ResultColumnType::DefinitionList(data_type) => {
                        PgType::of(data_type.get()).element().is_some()
                    }
                }
            }
            DefinitionNode::ArrayElement { .. }
            | DefinitionNode::Ordinality
            | DefinitionNode::Opaque => false,
        })
    }
}

/// Whether `declared` is an array type or a pseudo-type standing for one.
fn names_array(declared: &PgType) -> bool {
    declared.element().is_some()
        || matches!(declared.polymorphic(), Some(Polymorphic::Array | Polymorphic::CompatibleArray))
}

/// Whether `call`, which [`expression_form`] reads as no expression, is
/// shown to return an array: an `ARRAY(subquery)` constructor, or a call
/// whose name reaches at least one function of `database` under `case`,
/// each returning one array rather than a set.
fn call_returns_array<DB: DatabaseLike>(
    call: &Function,
    database: &DB,
    case: IdentifierCase,
) -> bool {
    let FunctionArguments::List(list) = &call.args else {
        return matches!(call.args, FunctionArguments::Subquery(_))
            && matches!(
                call.name.0.as_slice(),
                [ObjectNamePart::Identifier(Ident { value, quote_style: None, .. })]
                    if value.eq_ignore_ascii_case("array")
            );
    };
    let arguments = list.args.len();
    let Some((called, _)) = object_name_last_part(&call.name) else { return false };
    let mut reached = database
        .functions_named(called)
        .filter(|function| {
            call_reaches(*function, &call.name, arguments, || database.search_path(), case)
        })
        .peekable();
    reached.peek().is_some()
        && reached.all(|function| {
            !function.returns_set()
                && function
                    .return_type_name(database)
                    .and_then(|name| PgType::parse(&name))
                    .is_some_and(|returned| names_array(&returned))
        })
}

pub(super) struct DefinitionDerivation<'query, 'db, DB: DatabaseLike> {
    graph: DefinitionGraph<'query, 'db, DB>,
    /// The comparison a stored definition's names are read under, the
    /// catalog's [`DatabaseLike::identifier_case`].
    catalog_case: IdentifierCase,
    /// The output definitions of every `CREATE TABLE … AS` query derived so
    /// far, by the query's address, so a table read twice derives it once.
    created: Vec<(usize, Vec<DefinitionId>)>,
    /// The shapes of the views derived so far.
    views: ViewShapes<'query, 'db, DB, DefinitionId>,
    /// The position in [`DefinitionGraph::stored_queries`] of each stored
    /// query being derived right now, innermost last.
    stored: Vec<usize>,
    marker: PhantomData<(&'query (), &'db ())>,
}

impl<'query, 'db, DB: DatabaseLike> DefinitionDerivation<'query, 'db, DB> {
    /// A derivation reading the caller's names under `case` and the stored
    /// definitions of `database` under its own comparison.
    pub(super) fn new(database: &DB, case: IdentifierCase) -> Self {
        let dialect = crate::impls::SqlparserDialect::for_error_names(database.dialect());
        Self {
            graph: DefinitionGraph {
                definitions: alloc::vec![DefinitionNode::Opaque],
                scopes: Vec::new(),
                select_index: Vec::new(),
                from_items: Vec::new(),
                join_trees: Vec::new(),
                queries: Vec::new(),
                modifying: Vec::new(),
                written: Vec::new(),
                joins: Vec::new(),
                lists: Vec::new(),
                values: Vec::new(),
                recursive_unions: Vec::new(),
                set_operations: Vec::new(),
                stored_queries: Vec::new(),
                merges: Vec::new(),
                case,
                dialect,
            },
            catalog_case: database.identifier_case(),
            created: Vec::new(),
            views: ViewShapes::new(),
            stored: Vec::new(),
            marker: PhantomData,
        }
    }

    fn push_definition(&mut self, node: DefinitionNode<'query, 'db, DB>) -> DefinitionId {
        let id = DefinitionId(self.graph.definitions.len());
        self.graph.definitions.push(node);
        id
    }

    /// The definition of the output a column was created from, derived
    /// against the catalog its query read, or opaque when it cannot be.
    fn created_definition(&mut self, created: &CreatedFromQuery<'db, DB>) -> DefinitionId {
        let address = core::ptr::from_ref(created.query()).addr();
        if !self.created.iter().any(|(derived, _)| *derived == address) {
            let deriving = Deriving::of(created.catalog(), self.catalog_case);
            let parent = self.no_parent();
            let stored = StoredQuery::Created {
                query: created.query(),
                catalog: created.catalog(),
                case: self.catalog_case,
            };
            // Reading the same query against the same catalog succeeded when
            // the table was created, so a lookup error cannot arise here.
            let definitions = self
                .derive_stored(stored, |derivation| {
                    derive_query_shape(
                        AstRef::Database(created.query()),
                        &[],
                        Some(OutputNameSource::Declared(created.output_names())),
                        deriving,
                        parent,
                        derivation,
                    )
                })
                .ok()
                .flatten()
                .map(|shape| shape.columns.iter().map(|column| column.definition).collect())
                .unwrap_or_default();
            self.created.push((address, definitions));
        }
        self.created
            .iter()
            .find(|(derived, _)| *derived == address)
            .and_then(|(_, definitions)| definitions.get(created.ordinal()).copied())
            .unwrap_or(DefinitionId(0))
    }

    pub(super) fn finish(
        mut self,
        scope: ScopeId,
    ) -> (DefinitionGraph<'query, 'db, DB>, ScopeCursor) {
        self.graph.select_index.sort_unstable_by_key(|entry| entry.address);
        let visible_entries = self.graph.scopes[scope.0].data.from_entry_count;
        (self.graph, ScopeCursor { scope, visible_entries })
    }

    pub(super) fn empty_scope(mut self) -> (DefinitionGraph<'query, 'db, DB>, ScopeCursor) {
        let scope = self.begin_unowned_scope(None);
        self.finish(scope)
    }

    /// Opens a scope no `SELECT` owns, under `parent`: the names an
    /// expression outside a query reaches, or a data-modifying statement's
    /// relations.
    pub(super) fn begin_unowned_scope(&mut self, parent: Option<ScopeCursor>) -> ScopeId {
        let scope = ScopeId(self.graph.scopes.len());
        self.graph.scopes.push(ScopeNode {
            select: None,
            parent,
            owner: parent.map(|parent| parent.scope),
            owner_level: false,
            returning: None,
            data: FromScope::new(self.graph.case, self.graph.dialect),
            outputs: Vec::new(),
            stored: self.stored.last().copied(),
        });
        scope
    }

    /// Opens a scope under `parent`, of its query level, whose relations
    /// only a qualified reference reaches: the `old` and `new` rows of a
    /// `RETURNING` list.
    pub(super) fn begin_qualified_scope(&mut self, parent: ScopeCursor) -> ScopeId {
        let scope = ScopeId(self.graph.scopes.len());
        let mut data = FromScope::new(self.graph.case, self.graph.dialect);
        data.qualified_only = true;
        self.graph.scopes.push(ScopeNode {
            select: None,
            parent: Some(parent),
            owner: Some(parent.scope),
            owner_level: true,
            returning: None,
            data,
            outputs: Vec::new(),
            stored: self.stored.last().copied(),
        });
        scope
    }

    /// Records `items` as the `RETURNING` list reading the relations of
    /// `scope`.
    pub(super) fn record_returning(&mut self, scope: ScopeId, items: &'query [SelectItem]) {
        self.graph.scopes[scope.0].returning = Some(items);
    }

    /// Records the `FROM` items of a data-modifying statement and their join
    /// trees, which a binding's origin names.
    pub(super) fn record_from_items(&mut self, tables: &'query [TableWithJoins]) {
        self.record_join_trees(AstRef::Query(tables));
    }

    /// Records a `MERGE` target or source, and the items and join trees
    /// inside a parenthesized join source, which a binding's origin names.
    pub(super) fn record_factor(&mut self, factor: &'query TableFactor) {
        self.record_item(AstRef::Query(factor));
    }

    /// Records the join trees `tables` lists and everything inside them.
    fn record_join_trees(&mut self, tables: AstRef<'query, 'db, [TableWithJoins]>) {
        for tree in tables.iter() {
            self.graph.join_trees.push(tree);
            for item in join_tree_items(tree) {
                self.record_item(item);
            }
        }
    }

    /// Records the `FROM` item `item` and, for a parenthesized join, the join
    /// tree inside it.
    fn record_item(&mut self, item: AstRef<'query, 'db, TableFactor>) {
        self.graph.from_items.push(item);
        if let Some(tree) = item.try_map(|item| {
            match item {
                TableFactor::NestedJoin { table_with_joins, .. } => Some(table_with_joins.as_ref()),
                _ => None,
            }
        }) {
            self.record_join_trees(tree.map(slice::from_ref));
        }
    }

    /// Records the scopes the clauses of `statement` resolve in.
    pub(super) fn record_modifying(&mut self, statement: &Statement, scopes: ModifyingScopes) {
        self.graph.modifying.push((core::ptr::from_ref(statement).addr(), scopes));
    }

    /// Records the columns of the relation `statement` writes.
    pub(super) fn record_written(
        &mut self,
        statement: &Statement,
        columns: Vec<WrittenColumn<'db>>,
    ) {
        self.graph.written.push((core::ptr::from_ref(statement).addr(), columns));
    }

    /// Whether a relation named `name`, unquoted, is in reach from `cursor`.
    pub(super) fn reaches_relation(&self, cursor: ScopeCursor, name: &str) -> bool {
        let qualifier = ObjectName::from(alloc::vec![Ident::new(name)]);
        self.graph.resolve_relation(cursor, &qualifier).is_some()
    }

    /// The definition of input parameter `ordinal` of `function`.
    pub(super) fn parameter_definition(
        &mut self,
        function: &'db DB::Function,
        ordinal: usize,
    ) -> DefinitionId {
        self.push_definition(DefinitionNode::Parameter { function, ordinal })
    }

    /// Appends `table` to `scope` as its next `FROM` entry, exposed under
    /// the alias `alias` names with its quoting when one is given, and
    /// otherwise under its own schema and name. A `built_row` entry reads a
    /// row the statement builds rather than one the table stores.
    pub(super) fn push_table_entry(
        &mut self,
        scope: ScopeId,
        table: &'db DB::Table,
        database: &'db DB,
        alias: Option<(&'query str, bool)>,
        built_row: bool,
    ) {
        let output_columns: Vec<_> = table
            .columns(database)
            .into_iter()
            .flatten()
            .map(|column| {
                BaseColumnRef {
                    name: column.column_name().to_owned(),
                    quoted: column.column_name_is_quoted(),
                    hidden: matches!(column.is_hidden(database), Ok(true)),
                    definition: self.column_definition(table, column, database),
                }
            })
            .collect();
        let (key, schema_key) = if let Some((alias, quoted)) = alias {
            (RelationKey { value: AstRef::Query(alias), quoted }, None)
        } else {
            let schema = table.table_schema().map_or(
                RelationKey {
                    value: AstRef::Database(Namespaces::of_database(database).default_schema()),
                    quoted: false,
                },
                |schema| {
                    RelationKey {
                        value: AstRef::Database(schema),
                        quoted: table.table_schema_is_quoted(),
                    }
                },
            );
            let name = RelationKey {
                value: AstRef::Database(table.table_name()),
                quoted: table.table_name_is_quoted(),
            };
            (name, Some(schema))
        };
        let data = &mut self.graph.scopes[scope.0].data;
        data.wildcard_plans.push(alloc::vec![WildcardEntry::Base(data.bases.len())]);
        data.bases.push(super::FromTableRef {
            key,
            schema_key,
            table,
            has_alias: alias.is_some(),
            nullable: false,
            unconstrained: built_row
                || table
                    .inheritors(database)
                    .map_or(true, |mut inheritors| inheritors.next().is_some()),
            reads_inheritors: false,
            entry_index: data.from_entry_count,
            output_columns,
            factor: 0,
        });
        data.from_entry_count += 1;
    }

    /// Appends a view of output columns `shape` to `scope` as its next
    /// `FROM` entry, exposed under `key`.
    pub(super) fn push_view_entry(
        &mut self,
        scope: ScopeId,
        shape: DerivedShape<'query, 'db, DB, DefinitionId>,
        key: RelationKey<'query, 'db>,
    ) {
        let data = &mut self.graph.scopes[scope.0].data;
        data.wildcard_plans.push(alloc::vec![WildcardEntry::Derived(data.derived.len())]);
        data.derived.push(super::DerivedRelationRef {
            key: Some(key),
            identity: Some(key),
            shape,
            nullable: false,
            entry_index: data.from_entry_count,
            origin: RelationOrigin::Factor(0),
            view: None,
        });
        data.from_entry_count += 1;
    }
}

impl<'query, 'db, DB: DatabaseLike> DerivationProfile<'query, 'db, DB>
    for DefinitionDerivation<'query, 'db, DB>
{
    type Definition = DefinitionId;
    type Scope = ScopeId;
    type Cursor = Option<ScopeCursor>;
    type Location = ScopeCursor;
    type Checkpoint = GraphCheckpoint;

    const INDEX_NESTED_QUERIES: bool = true;

    fn no_parent(&self) -> Self::Cursor {
        None
    }

    fn view_shapes(&mut self) -> &mut ViewShapes<'query, 'db, DB, Self::Definition> {
        &mut self.views
    }

    fn derive_stored<T>(
        &mut self,
        query: StoredQuery<'db, DB>,
        derive: impl FnOnce(&mut Self) -> T,
    ) -> T {
        self.stored.push(self.graph.stored_queries.len());
        self.graph.stored_queries.push(query);
        let derived = derive(self);
        self.stored.pop();
        derived
    }

    fn begin_scope(
        &mut self,
        select: AstRef<'query, 'db, Select>,
        parent: Self::Cursor,
    ) -> Self::Scope {
        let scope = ScopeId(self.graph.scopes.len());
        let owner = parent.map(|parent| parent.scope);
        self.graph.scopes.push(ScopeNode {
            select: Some(select),
            parent,
            owner,
            owner_level: false,
            returning: None,
            data: FromScope::new(
                match select {
                    AstRef::Query(_) => self.graph.case,
                    AstRef::Database(_) => self.catalog_case,
                },
                self.graph.dialect,
            ),
            outputs: Vec::new(),
            stored: self.stored.last().copied(),
        });
        self.graph.select_index.push(SelectIndex { address: select_address(select.get()), scope });
        self.record_join_trees(select.map(|select| select.from.as_slice()));
        scope
    }

    fn begin_join_scope(
        &mut self,
        join: AstRef<'query, 'db, TableFactor>,
        parent: Self::Cursor,
    ) -> Self::Scope {
        let scope = ScopeId(self.graph.scopes.len());
        self.graph.scopes.push(ScopeNode {
            select: None,
            parent,
            owner: parent.map(|parent| parent.scope),
            owner_level: true,
            returning: None,
            data: FromScope::new(
                match join {
                    AstRef::Query(_) => self.graph.case,
                    AstRef::Database(_) => self.catalog_case,
                },
                self.graph.dialect,
            ),
            outputs: Vec::new(),
            stored: self.stored.last().copied(),
        });
        self.graph.joins.push((factor_address(join.get()), scope));
        scope
    }

    fn scope<'scope>(
        &'scope self,
        scope: &'scope Self::Scope,
    ) -> &'scope FromScope<'query, 'db, DB, Self::Definition> {
        &self.graph.scopes[scope.0].data
    }

    fn scope_mut<'scope>(
        &'scope mut self,
        scope: &'scope mut Self::Scope,
    ) -> &'scope mut FromScope<'query, 'db, DB, Self::Definition> {
        &mut self.graph.scopes[scope.0].data
    }

    fn location(&self, scope: &Self::Scope) -> Self::Location {
        ScopeCursor {
            scope: *scope,
            visible_entries: self.graph.scopes[scope.0].data.from_entry_count,
        }
    }

    fn location_of_select(&self, select: AstRef<'query, 'db, Select>) -> Option<Self::Location> {
        let address = select_address(select.get());
        self.graph.select_index.iter().rev().find(|entry| entry.address == address).map(|entry| {
            ScopeCursor {
                scope: entry.scope,
                visible_entries: self.graph.scopes[entry.scope.0].data.from_entry_count,
            }
        })
    }

    fn set_scope_owners_since(
        &mut self,
        checkpoint: Self::Checkpoint,
        inherited: Self::Cursor,
        owner: Self::Cursor,
    ) {
        let inherited = inherited.map(|cursor| cursor.scope);
        let owner = owner.map(|cursor| cursor.scope);
        for scope in &mut self.graph.scopes[checkpoint.scopes..] {
            if scope.owner == inherited {
                scope.owner = owner;
            }
        }
    }

    fn opaque_definition(&self) -> Self::Definition {
        DefinitionId(0)
    }

    fn values_definitions(
        &mut self,
        values: AstRef<'query, 'db, Values>,
        width: usize,
        parent: Self::Cursor,
    ) -> Result<Vec<Self::Definition>, LookupError> {
        let scope = parent.unwrap_or_else(|| {
            let scope = self.begin_unowned_scope(None);
            self.graph.select_cursor(scope)
        });
        let rows = values.map(|values| values.rows.as_slice());
        let mut columns = Vec::with_capacity(width);
        for position in 0..width {
            let start = self.graph.lists.len();
            for row in rows.iter() {
                let cell = self.expression_definition(row.map(|row| &row[position]), scope)?;
                self.graph.lists.push(cell);
            }
            let cells = start..self.graph.lists.len();
            columns.push(self.push_definition(DefinitionNode::Values { cells }));
        }
        let start = self.graph.lists.len();
        self.graph.lists.extend_from_slice(&columns);
        let address = core::ptr::from_ref(values.get()).addr();
        self.graph.values.push(ValuesList {
            address,
            columns: start..self.graph.lists.len(),
            cells: scope,
        });
        Ok(columns)
    }

    fn column_definition(
        &mut self,
        table: &'db DB::Table,
        column: &'db DB::Column,
        database: &'db DB,
    ) -> Self::Definition {
        match column.created_from_query(database) {
            Some(created) => self.created_definition(&created),
            None => self.push_definition(DefinitionNode::Base { table, column, database }),
        }
    }

    fn expression_definition(
        &mut self,
        expression: AstRef<'query, 'db, Expr>,
        scope: Self::Location,
    ) -> Result<Self::Definition, LookupError> {
        match self.graph.resolve_definition_id(scope, expression.get()) {
            Ok(Some(resolved)) => Ok(resolved.definition),
            Ok(None) => Ok(self.push_definition(DefinitionNode::Expression { expression, scope })),
            Err(LookupError::AmbiguousTableLookup { .. }) => Ok(DefinitionId(0)),
            Err(error) => Err(error),
        }
    }

    fn unnest_definitions(
        &mut self,
        arguments: &[AstRef<'query, 'db, Expr>],
        with_ordinality: bool,
        scope: Self::Location,
        database: &'db DB,
    ) -> Result<Option<Vec<Self::Definition>>, LookupError> {
        for array in arguments {
            if !self.graph.proves_array(scope, array.get(), database)? {
                return Ok(None);
            }
        }
        let mut definitions = Vec::with_capacity(arguments.len() + usize::from(with_ordinality));
        for &array in arguments {
            definitions.push(self.push_definition(DefinitionNode::ArrayElement { array, scope }));
        }
        if with_ordinality {
            definitions.push(self.ordinality_definition());
        }
        Ok(Some(definitions))
    }

    fn function_result_definition(
        &mut self,
        function: &'db DB::Function,
        data_type: ResultColumnType<'query, 'db, DB, Self::Definition, Self::Location>,
    ) -> Self::Definition {
        self.push_definition(DefinitionNode::FunctionResult { function, data_type })
    }

    fn ordinality_definition(&mut self) -> Self::Definition {
        self.push_definition(DefinitionNode::Ordinality)
    }

    fn set_definition(
        &mut self,
        operator: SetOperator,
        quantifier: SetQuantifier,
        left: Self::Definition,
        right: Self::Definition,
    ) -> Self::Definition {
        self.push_definition(DefinitionNode::SetOperation { operator, quantifier, left, right })
    }

    fn recursive_definition(
        &mut self,
        anchor: Self::Definition,
        recursive: Self::Definition,
    ) -> Self::Definition {
        self.push_definition(DefinitionNode::RecursiveUnion { anchor, recursive })
    }

    fn merged_definition(
        &mut self,
        join: AstRef<'query, 'db, Join>,
        ordinal: usize,
        name: (&str, bool),
        left: Self::Definition,
        right: Self::Definition,
    ) -> Self::Definition {
        let definition = self.push_definition(DefinitionNode::Merged { join, left, right });
        let address = join_address(join.get());
        // A join derived again merges the same columns, listed once.
        if !self.graph.merges.iter().any(|merge| merge.join == address && merge.ordinal == ordinal)
        {
            self.graph.merges.push(JoinMerge {
                join: address,
                ordinal,
                name: (name.0.to_owned(), name.1),
                sides: (left, right),
            });
        }
        definition
    }

    fn recursive_union(&mut self, body: AstRef<'query, 'db, SetExpr>) {
        self.graph.recursive_unions.push(core::ptr::from_ref(body.get()).addr());
    }

    fn checkpoint(&self) -> Self::Checkpoint {
        GraphCheckpoint { scopes: self.graph.scopes.len() }
    }

    fn modifying_shape(
        &mut self,
        statement: &'query Statement,
        cte_scope: &[CteShape<'query, 'db, DB, Self::Definition>],
        deriving: Deriving<'_, 'db, DB>,
        parent: Self::Cursor,
    ) -> Result<Option<DerivedShape<'query, 'db, DB, Self::Definition>>, LookupError> {
        modifying::derive(self, statement, cte_scope, deriving, parent)
    }
}

pub(crate) fn table_graph<'db, DB: DatabaseLike>(
    table: &'db DB::Table,
    database: &'db DB,
    case: IdentifierCase,
) -> (DefinitionGraph<'db, 'db, DB>, ScopeCursor) {
    let mut profile = DefinitionDerivation::new(database, case);
    let scope = profile.begin_unowned_scope(None);
    profile.push_table_entry(scope, table, database, None, false);
    profile.finish(scope)
}
