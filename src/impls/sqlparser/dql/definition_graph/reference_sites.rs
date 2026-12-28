//! The column references of a query, each with what it reaches, and how its
//! wildcards and `NATURAL` joins would be spelled out.

use alloc::vec::Vec;
use core::ops::ControlFlow;

use sqlparser::ast::{
    Assignment, AssignmentTarget, ConflictTarget, Delete, Distinct, DoUpdate, Expr, FromTable,
    Function, FunctionArg, FunctionArgExpr, FunctionArguments, GroupByExpr, Ident, Insert,
    JoinConstraint, LimitClause, LockClause, Merge, MergeAction, MergeClause, MergeInsertExpr,
    MergeUpdateExpr, MergeUpdateKind, NamedWindowDefinition, NamedWindowExpr, ObjectName,
    ObjectNamePart, OnConflict, OnConflictAction, OnInsert, OrderByKind, OutputClause, Query,
    Select, SelectItem, SelectItemQualifiedWildcardKind, SetExpr, Statement, TableFactor,
    TableObject, TableWithJoins, Update, UpdateTableFromKind, Visitor, WindowType,
};
use sqlparser_expr_eval::syntax::unnest;

use super::{
    super::{
        ColumnOrigin, FromScope, MissingMerge, QualifiedRelation, QualifierMatch, RelationKey,
        RelationOrigin, WildcardEntry, build_definition_graph, build_name_graph, factor_address,
        factor_alias, factor_name, join_address, join_constraint, nullable_sides,
        object_name_last_part, object_name_qualifier, qualified_wildcard_columns, qualifier_local,
        subsumed_exposure, using_alias, wildcard_origins, wildcard_reshapes_output,
    },
    AstRef, Bound, DefinitionGraph, DefinitionId, ScopeCursor, ScopeId, WrittenColumn,
    output_columns::QueryId,
};
use crate::{
    errors::{ColumnLookupSite, ColumnReference, Error, LookupError},
    impls::dql::{
        modifying::ModifyingScopes,
        scoped_roots::{NameScope, ScopedRoot, scoped_name_graph},
    },
    structs::IdentifierCase,
    traits::{DatabaseLike, TableLike},
    utils::{
        columns_in_expression::Labels,
        identifier_resolution::{identifiers_match, name_parts},
        walk::{self, walk, walk_expressions},
    },
};

/// What one column reference reached.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SiteOutcome {
    /// Output column `ordinal` of the `FROM` item at position `factor` of
    /// [`QueryReferences::factors`], counted before any alias column list.
    Entry {
        /// The position of the `FROM` item among the query's items.
        factor: usize,
        /// The position of the column among the item's output columns.
        ordinal: usize,
    },
    /// A column a `USING` or `NATURAL` join merged.
    Merged,
    /// A select-list output a clause key named.
    Output,
    /// Nothing in reach exposes the name, as for a parameter.
    Absent,
    /// Nothing certain, because an opaque relation could have answered, the
    /// reference was ambiguous, or it sits where no scope was derived.
    Unknown,
}

/// Where one column reference sits and what it reached.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ReferenceSite {
    /// The address of the reference's expression in the walked query.
    pub(crate) expression: usize,
    /// What the reference reached.
    pub(crate) outcome: SiteOutcome,
}

/// Every column reference of a query and how its wildcards and `NATURAL`
/// joins would be spelled out.
#[derive(Debug, Default)]
pub(crate) struct QueryReferences {
    /// The address of every `FROM` item, nested queries included, in walk
    /// order.
    pub(crate) factors: Vec<usize>,
    /// Every column reference, in walk order.
    pub(crate) sites: Vec<ReferenceSite>,
    /// Each select-list wildcard whose columns could be enumerated, by the
    /// address of its item, with the items listing them.
    pub(crate) wildcards: Vec<(usize, Vec<SelectItem>)>,
    /// Each `NATURAL` join whose sides' columns could be enumerated, by the
    /// address of the join, with the names it merges.
    pub(crate) natural_joins: Vec<(usize, Vec<Ident>)>,
    /// Each parenthesized join under an alias whose columns could be
    /// enumerated, by its position in [`QueryReferences::factors`], with what
    /// each of its output columns reads.
    pub(crate) joins: Vec<(usize, Vec<SiteOutcome>)>,
}

impl QueryReferences {
    /// Whether every reference reached something certain.
    pub(crate) fn certain(&self) -> bool {
        self.sites.iter().all(|site| site.outcome != SiteOutcome::Unknown)
    }

    /// What output column `ordinal` of the `FROM` item at position `factor`
    /// reads, when the item is a parenthesized join under an alias.
    pub(crate) fn join_column(&self, factor: usize, ordinal: usize) -> Option<SiteOutcome> {
        self.joins
            .iter()
            .find(|(join, _)| *join == factor)
            .and_then(|(_, origins)| origins.get(ordinal).copied())
    }
}

/// How the clause holding a column reference resolves it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SiteRule {
    /// Through the scope the cursor names, as an ordinary reference.
    Scope(ScopeCursor),
    /// As an `ORDER BY` key of the query, a select-list output first.
    OrderBy(QueryId),
    /// A select-list output first, then the input, as a `DISTINCT ON` key.
    OutputFirst(ScopeCursor),
    /// The input first, then a select-list output, as a `GROUP BY` key.
    InputFirst(ScopeCursor),
}

/// The rule resolving each column reference of a root, by the address of its
/// expression, and the scope the qualifier of each `relation.*` names its
/// relation in, by the qualifier's address, each `None` where no scope was
/// derived.
#[derive(Debug, Default)]
pub(crate) struct SiteRules {
    /// The rule resolving each column reference.
    pub(crate) columns: Vec<(usize, Option<SiteRule>)>,
    /// The scope each whole-row reference's qualifier is read in.
    pub(crate) whole_rows: Vec<(usize, Option<ScopeCursor>)>,
}

impl SiteRules {
    fn take(&mut self, site: NameSite<'_>) {
        match site {
            NameSite::Column(expression, rule) => {
                self.columns.push((expression_address(expression), rule));
            }
            NameSite::WholeRow(qualifier, cursor) => {
                self.whole_rows.push((core::ptr::from_ref(qualifier).addr(), cursor));
            }
            NameSite::Wildcard(..)
            | NameSite::MissingMerge(_)
            | NameSite::MissingWindow(_)
            | NameSite::MissingLocked(..)
            | NameSite::MissingArbiter(_)
            | NameSite::MissingWritten { .. } => {}
        }
    }
}

/// A name the walk of a query meets.
#[derive(Clone, Copy)]
enum NameSite<'n> {
    /// A column reference with the rule its clause resolves it by.
    Column(&'n Expr, Option<SiteRule>),
    /// The qualifier of a `relation.*` outside a select list, with the scope
    /// its clause reads relations in.
    WholeRow(&'n ObjectName, Option<ScopeCursor>),
    /// The qualifier of a `relation.*` of a select list, with the scope of
    /// the `SELECT`.
    Wildcard(&'n ObjectName, Option<ScopeCursor>),
    /// A `USING` column a side of its join does not output.
    MissingMerge(&'n MissingMerge),
    /// A window its `SELECT` does not define.
    MissingWindow(&'n Ident),
    /// A relation a locking clause names and its query's `FROM` does not.
    MissingLocked(&'n LockClause, &'n Ident),
    /// A column `ON CONFLICT` names and its target does not have.
    MissingArbiter(&'n Ident),
    /// A column a data-modifying statement writes and its target does not
    /// have.
    MissingWritten {
        /// The relation the statement writes, as it names it.
        relation: &'n ObjectName,
        /// The missing column.
        column: &'n Ident,
    },
}

impl<'query, 'db, DB: DatabaseLike> DefinitionGraph<'query, 'db, DB> {
    /// The `SELECT` whose clauses the scope `scope` reads, `None` when it
    /// belongs to none.
    fn owning_select(&self, mut scope: usize) -> Option<&Select> {
        while self.scopes[scope].owner_level
            && let Some(owner) = self.scopes[scope].owner
        {
            scope = owner.0;
        }
        self.scopes[scope].select.as_ref().map(AstRef::get)
    }

    /// Resolves `reference` as `rule` says its clause resolves it.
    pub(crate) fn resolve_site<'scope>(
        &'scope self,
        rule: SiteRule,
        reference: &Expr,
    ) -> Result<Option<Bound<'scope, 'query, 'db, DB>>, LookupError> {
        match rule {
            SiteRule::Scope(cursor) => self.resolve_binding(cursor, reference),
            SiteRule::OrderBy(query) => self.resolve_order_by(query, reference),
            SiteRule::OutputFirst(cursor) => {
                self.resolve_output_first(
                    cursor,
                    reference,
                    crate::errors::AmbiguousLookupSite::DistinctOn,
                )
            }
            SiteRule::InputFirst(cursor) => self.resolve_input_first(cursor, reference),
        }
    }

    /// Whether `reference`, sitting where `rule` resolves it and binding a
    /// relation of the scope `bound` names, or of its own scope when `None`,
    /// reads rows the query builds rather than the relation's own. These are
    /// the rows grouping sets build, on which a grouped column is `NULL` for
    /// the sets leaving it out, read anywhere in a `SELECT` grouping by
    /// `ROLLUP`, `CUBE`, `GROUPING SETS` or a `WITH` modifier outside its
    /// `FROM`, `WHERE` and `GROUP BY`, and the rows a `RETURNING` list reads,
    /// which the statement writes. A reference in an `ORDER BY` may sort
    /// grouped rows too.
    pub(crate) fn reads_built_rows(
        &self,
        rule: SiteRule,
        bound: Option<usize>,
        reference: &Expr,
    ) -> bool {
        let cursor = match rule {
            SiteRule::OrderBy(_) => return true,
            SiteRule::Scope(cursor)
            | SiteRule::OutputFirst(cursor)
            | SiteRule::InputFirst(cursor) => cursor,
        };
        let mut scope = bound.unwrap_or(cursor.scope.0);
        while self.scopes[scope].owner_level
            && let Some(owner) = self.scopes[scope].owner
        {
            scope = owner.0;
        }
        let address = core::ptr::from_ref(reference).addr();
        let holds = |node: &Expr| {
            if core::ptr::from_ref(node).addr() == address {
                ControlFlow::Break(())
            } else {
                ControlFlow::Continue(())
            }
        };
        if self.scopes[scope]
            .returning
            .is_some_and(|items| items.iter().any(|item| walk_expressions(item, holds).is_break()))
        {
            return true;
        }
        let Some(select) = self.scopes[scope].select.as_ref().map(super::AstRef::get) else {
            return false;
        };
        let (keys, modifiers) = match &select.group_by {
            GroupByExpr::All(modifiers) => (&[][..], modifiers),
            GroupByExpr::Expressions(keys, modifiers) => (keys.as_slice(), modifiers),
        };
        let by_sets = !modifiers.is_empty()
            || keys
                .iter()
                .any(|key| matches!(key, Expr::Rollup(_) | Expr::Cube(_) | Expr::GroupingSets(_)));
        by_sets
            && !(walk_expressions(&select.from, holds).is_break()
                || walk_expressions(&select.selection, holds).is_break()
                || walk_expressions(&select.group_by, holds).is_break())
    }

    /// Whether the `FROM` item at `factor`, a relation of the scope `bound`
    /// names, may be null-extended where `reference` sits, `None` unless the
    /// reference sits in the `ON` of a join of that scope's `SELECT` with the
    /// item on one of its sides. Such an `ON` reads the rows of its sides
    /// before any later join extends them.
    pub(crate) fn null_extended_in_join(
        &self,
        bound: usize,
        factor: usize,
        reference: &Expr,
    ) -> Option<bool> {
        let select = self.owning_select(bound)?;
        let reference = core::ptr::from_ref(reference).addr();
        select.from.iter().find_map(|tree| join_site_nulls(tree, factor, reference))
    }

    /// The rule resolving each column reference of `query` and the scope of
    /// each whole-row argument's qualifier.
    pub(crate) fn site_rules(&self, query: &Query) -> SiteRules {
        let mut rules = SiteRules::default();
        Walk {
            graph: self,
            references: QueryReferences::default(),
            sink: &mut |site| rules.take(site),
            modifying_bodies: true,
        }
        .query(query);
        rules
    }

    /// The rule resolving each column reference of `root` and the scope of
    /// each whole-row argument's qualifier, `outer` naming the scope
    /// [`scoped_graph`] filled with what the root reaches.
    ///
    /// [`scoped_graph`]: crate::impls::dql::scoped_roots::scoped_graph
    pub(crate) fn root_site_rules(&self, root: ScopedRoot<'_>, outer: ScopeCursor) -> SiteRules {
        let mut rules = SiteRules::default();
        Walk {
            graph: self,
            references: QueryReferences::default(),
            sink: &mut |site| rules.take(site),
            modifying_bodies: true,
        }
        .root(root, outer);
        rules
    }
}

/// Walks `query` against `database`, or answers `None` when the query's
/// scopes cannot be derived at all.
pub(crate) fn query_references<DB: DatabaseLike>(
    query: &Query,
    database: &DB,
    case: IdentifierCase,
) -> Option<QueryReferences> {
    let (graph, _) = build_definition_graph(query, database, case).ok()?;
    let mut origins = Vec::new();
    let mut sink = |site: NameSite<'_>| {
        let NameSite::Column(expression, rule) = site else { return };
        let reached = match rule {
            Some(rule) => Reached::of(&graph.resolve_site(rule, expression)),
            None => Reached::Unknown,
        };
        origins.push((expression_address(expression), reached));
    };
    // A data-modifying body respells through the statement holding it, so
    // its clauses stay out of the references a respelling reads.
    let mut walk = Walk {
        graph: &graph,
        references: QueryReferences::default(),
        sink: &mut sink,
        modifying_bodies: false,
    };
    walk.query(query);
    let mut references = walk.references;
    let outcome = |origin: Reached, factors: &[usize]| {
        match origin {
            Reached::Origin(ColumnOrigin::Entry { factor, ordinal }) => {
                factors
                    .iter()
                    .position(|address| *address == factor)
                    .map_or(SiteOutcome::Unknown, |factor| SiteOutcome::Entry { factor, ordinal })
            }
            Reached::Origin(ColumnOrigin::Merged { .. }) => SiteOutcome::Merged,
            Reached::Origin(ColumnOrigin::Parameter) | Reached::Absent => SiteOutcome::Absent,
            Reached::Origin(ColumnOrigin::Output) => SiteOutcome::Output,
            Reached::Origin(ColumnOrigin::Unknown) | Reached::Unknown => SiteOutcome::Unknown,
        }
    };
    references.sites = origins
        .into_iter()
        .map(|(expression, origin)| {
            ReferenceSite { expression, outcome: outcome(origin, &references.factors) }
        })
        .collect();
    references.joins = references
        .factors
        .iter()
        .enumerate()
        .filter_map(|(position, address)| {
            let (_, scope) = graph.joins.iter().find(|(held, _)| held == address)?;
            let data = &graph.scopes[scope.0].data;
            (!data.has_opaque()).then(|| {
                let columns = wildcard_origins(data)
                    .into_iter()
                    .map(|origin| outcome(Reached::Origin(origin), &references.factors))
                    .collect();
                (position, columns)
            })
        })
        .collect();
    Some(references)
}

/// The refusal of the first name of `query` that reaches nothing PostgreSQL
/// accepts, or `None` when each one reaches something or the query's scopes
/// cannot be derived. The names are the column references, the `USING`
/// columns, the qualifier of each `relation.*`, the windows and the relations
/// a locking clause names.
///
/// A name no column holds is still read the ways PostgreSQL's
/// `transformColumnRef` reads it. A relation in reach named alone is its
/// whole row, a system column every table carries reads that column, a column
/// a shorter prefix names holds the field the rest names, a reference of four
/// parts may lead with the catalog's name, and a relation followed by a name
/// `applies` accepts for the table holding its rows, `None` for a relation
/// the query builds, applies a function or cast to the row. A reference an
/// opaque relation or an ambiguity leaves uncertain and one sitting where no
/// scope was derived are not judged, and neither are the clauses of a
/// data-modifying statement the query holds.
pub(crate) fn first_unknown_name<DB: DatabaseLike>(
    query: &Query,
    database: &DB,
    case: IdentifierCase,
    applies: &dyn Fn(Option<&DB::Table>, &Ident) -> bool,
) -> Option<Error> {
    let (graph, _) = build_name_graph(query, database, case).ok()?;
    graph.first_unknown(database.catalog_name(), applies, false, |walk| walk.query(query))
}

/// The refusal of the first name of `root` that reaches nothing PostgreSQL
/// accepts under the names `scope` reaches, as [`first_unknown_name`] tells,
/// the clauses of a data-modifying statement and the columns it writes
/// included.
pub(crate) fn first_unknown_name_in<DB: DatabaseLike>(
    root: ScopedRoot<'_>,
    scope: &NameScope<'_, '_, DB>,
    database: &DB,
    case: IdentifierCase,
    applies: &dyn Fn(Option<&DB::Table>, &Ident) -> bool,
) -> Option<Error> {
    let (graph, outer) = scoped_name_graph(root, scope, database, case).ok()??;
    graph.first_unknown(database.catalog_name(), applies, true, |walk| walk.root(root, outer))
}

/// What a name no column holds stands for where it is no whole row, system
/// column or field of a column.
pub(crate) enum UnheldName {
    /// Nothing, so PostgreSQL refuses it.
    Missing(ColumnReference),
    /// A function or cast that may apply to the row its qualifier names.
    Routine,
}

impl<'query, 'db, DB: DatabaseLike> DefinitionGraph<'query, 'db, DB> {
    /// The refusal of the first name `walk` meets that reaches nothing, with
    /// the clauses of the data-modifying statements a query holds judged when
    /// `modifying_bodies`.
    fn first_unknown(
        &self,
        catalog: &str,
        applies: &dyn Fn(Option<&DB::Table>, &Ident) -> bool,
        modifying_bodies: bool,
        walk: impl FnOnce(&mut Walk<'_, '_, 'query, 'db, DB>),
    ) -> Option<Error> {
        let mut unknown = None;
        let mut sink = |site: NameSite<'_>| {
            if unknown.is_some() {
                return;
            }
            let reference = match site {
                NameSite::Column(expression, rule) => {
                    let (Some(rule), Some(parts)) = (rule, name_parts(expression)) else { return };
                    if !matches!(self.resolve_site(rule, expression), Ok(None)) {
                        return;
                    }
                    match self.unheld_name(rule, parts, catalog, applies) {
                        Some(UnheldName::Missing(reference)) => Some(reference),
                        Some(UnheldName::Routine) | None => None,
                    }
                }
                NameSite::WholeRow(qualifier, cursor) | NameSite::Wildcard(qualifier, cursor) => {
                    cursor.and_then(|cursor| self.unknown_relation(cursor, qualifier, catalog))
                }
                NameSite::MissingMerge(merge) => {
                    Some(ColumnReference::Using {
                        column_name: self.dialect.stored_spelling(&merge.name, merge.quoted),
                        side: merge.side,
                    })
                }
                NameSite::MissingWindow(window) => {
                    unknown = Some(Error::UnknownWindow {
                        window_name: self.dialect.stored_name(window),
                    });
                    return;
                }
                NameSite::MissingLocked(lock, relation) => {
                    unknown = Some(Error::LockedRelationNotInFrom {
                        relation_name: self.dialect.stored_name(relation),
                        lock_type: lock.lock_type,
                    });
                    return;
                }
                NameSite::MissingArbiter(column) => {
                    Some(ColumnReference::Column {
                        column_name: self.dialect.stored_name(column),
                        relation_name: None,
                    })
                }
                NameSite::MissingWritten { relation, column } => {
                    unknown = Some(Error::from(LookupError::ColumnNotFound {
                        table_name: self.dialect.stored_object_name_last(relation),
                        column_name: self.dialect.stored_name(column),
                        site: ColumnLookupSite::Relation,
                    }));
                    return;
                }
            };
            unknown = reference.map(|reference| Error::UnknownColumn { reference });
        };
        walk(&mut Walk {
            graph: self,
            references: QueryReferences::default(),
            sink: &mut sink,
            modifying_bodies,
        });
        unknown
    }

    /// What the reference written as `parts`, which `rule` resolves to no
    /// column, stands for, `None` when it reads something else
    /// [`first_unknown_name`] describes. `catalog` is the catalog a
    /// reference of four parts may lead with.
    pub(crate) fn unheld_name(
        &self,
        rule: SiteRule,
        parts: &[Ident],
        catalog: &str,
        applies: &dyn Fn(Option<&DB::Table>, &Ident) -> bool,
    ) -> Option<UnheldName> {
        if self.reads_otherwise(rule, parts, catalog) {
            None
        } else if self.applies_to_row(rule, parts, catalog, applies) {
            Some(UnheldName::Routine)
        } else {
            Some(UnheldName::Missing(self.unknown_column(rule, parts, catalog)))
        }
    }

    /// The scope `rule` reads names in, `None` for a sort key of a query with
    /// none.
    fn rule_cursor(&self, rule: SiteRule) -> Option<ScopeCursor> {
        match rule {
            SiteRule::Scope(cursor)
            | SiteRule::OutputFirst(cursor)
            | SiteRule::InputFirst(cursor) => Some(cursor),
            SiteRule::OrderBy(query) => self.order_by_cursor(query),
        }
    }

    /// Whether `parts` name a relation `cursor` reaches. The name of a
    /// function qualifies its parameters and names no relation.
    fn names_relation(&self, cursor: ScopeCursor, parts: &[Ident], catalog: &str) -> bool {
        let Some(name) =
            without_catalog(parts, catalog).map(|parts| ObjectName::from(parts.to_vec()))
        else {
            return false;
        };
        let Some(qualifier) = object_name_qualifier(&name) else { return false };
        let mut scope = Some(cursor);
        while let Some(cursor) = scope {
            let node = &self.scopes[cursor.scope.0];
            let data = &node.data;
            match qualifier_local(data, cursor.visible_entries, qualifier, false, data.case) {
                Some(QualifierMatch::Relation(QualifiedRelation::Derived(relation))) => {
                    return !matches!(relation.origin, RelationOrigin::Parameters);
                }
                Some(_) => return true,
                None => scope = node.parent,
            }
        }
        false
    }

    /// The refusal of the `qualifier` of a `relation.*` read in the scope
    /// `cursor` names, `None` when it names a relation in reach.
    fn unknown_relation(
        &self,
        cursor: ScopeCursor,
        qualifier: &ObjectName,
        catalog: &str,
    ) -> Option<ColumnReference> {
        let mut parts: Vec<Ident> =
            qualifier.0.iter().filter_map(ObjectNamePart::as_ident).cloned().collect();
        if self.names_relation(cursor, &parts, catalog) {
            return None;
        }
        parts.push(Ident::new("*"));
        Some(self.unknown_column(SiteRule::Scope(cursor), &parts, catalog))
    }

    /// Records the missing column or inaccessible relation in its lexical
    /// scope.
    fn unknown_column(&self, rule: SiteRule, parts: &[Ident], catalog: &str) -> ColumnReference {
        let cursor = self.rule_cursor(rule);
        let qualifier = &parts[..parts.len().saturating_sub(1)];
        let relation_found = cursor
            .is_some_and(|cursor| self.names_relation(cursor, qualifier, catalog))
            || (parts.len() == 4
                && cursor.is_some_and(|cursor| {
                    self.resolve_relation(cursor, &ObjectName::from(parts[1..3].to_vec())).is_some()
                }));
        let mut inaccessible = false;
        let mut scope = cursor;
        while let Some(cursor) = scope {
            let current = &self.scopes[cursor.scope.0];
            if let Some(name) = qualifier.last() {
                inaccessible |= current.data.bases.iter().any(|base| {
                    base.entry_index < cursor.visible_entries
                        && identifiers_match(
                            base.table.table_name(),
                            base.table.table_name_is_quoted(),
                            &name.value,
                            name.quote_style.is_some(),
                        )
                });
            }
            scope = current.parent;
        }
        ColumnReference::unresolved(self.dialect, parts, catalog, relation_found, inaccessible)
    }

    /// Whether the reference written as `parts`, which `rule` resolves to no
    /// column, applies a function or cast to a row, as `applies` tells.
    fn applies_to_row(
        &self,
        rule: SiteRule,
        parts: &[Ident],
        catalog: &str,
        applies: &dyn Fn(Option<&DB::Table>, &Ident) -> bool,
    ) -> bool {
        let Some(cursor) = self.rule_cursor(rule) else { return false };
        let Some((name, qualifier)) = parts.split_last() else { return false };
        let schema = qualifier.iter().rev().nth(1);
        qualifier.last().is_some_and(|relation| {
            self.names_relation(cursor, qualifier, catalog)
                && applies(self.whole_row_table(cursor, schema, relation), name)
        })
    }

    /// Whether the reference written as `parts`, which `rule` resolves to no
    /// column, reads a whole row, a system column or a field of a column, as
    /// [`first_unknown_name`] describes, `catalog` naming the catalog a
    /// reference of four parts may lead with.
    fn reads_otherwise(&self, rule: SiteRule, parts: &[Ident], catalog: &str) -> bool {
        let Some(cursor) = self.rule_cursor(rule) else { return false };
        let relation = |parts: &[Ident]| self.names_relation(cursor, parts, catalog);
        let column = |parts: &[Ident]| {
            without_catalog(parts, catalog).is_some_and(|parts| {
                let reference = Expr::CompoundIdentifier(parts.to_vec());
                parts.len() <= 3 && !matches!(self.resolve_binding(cursor, &reference), Ok(None))
            })
        };
        let Some((last, qualifier)) = parts.split_last() else { return true };
        if qualifier.is_empty() {
            return is_system_column(last) || relation(parts);
        }
        (parts.len() == 4 && column(parts))
            || (2..parts.len().min(5)).any(|end| column(&parts[..end]))
            || (is_system_column(last) && relation(qualifier))
    }
}

/// `parts` without the catalog a name of four parts leads with, `None` when
/// that part names another catalog than `catalog`, and `parts` whole for any
/// other length.
fn without_catalog<'parts>(parts: &'parts [Ident], catalog: &str) -> Option<&'parts [Ident]> {
    match parts {
        [catalog_part, rest @ ..] if rest.len() == 3 => {
            identifiers_match(
                &catalog_part.value,
                catalog_part.quote_style.is_some(),
                catalog,
                false,
            )
            .then_some(rest)
        }
        _ => Some(parts),
    }
}

/// Whether `name` spells one of the system columns PostgreSQL gives every
/// table, which no declared column may take.
pub(crate) fn is_system_column(name: &Ident) -> bool {
    ["tableoid", "xmin", "cmin", "xmax", "cmax", "ctid"]
        .into_iter()
        .any(|system| identifiers_match(system, false, &name.value, name.quote_style.is_some()))
}

/// What a resolver answered for one reference, before `FROM` item addresses
/// are turned into positions.
#[derive(Clone, Copy)]
enum Reached {
    Origin(ColumnOrigin),
    Absent,
    Unknown,
}

impl Reached {
    fn of<DB: DatabaseLike>(resolved: &Result<Option<Bound<'_, '_, '_, DB>>, LookupError>) -> Self {
        match resolved {
            Ok(Some((_, binding))) => Self::Origin(binding.origin()),
            Ok(None) => Self::Absent,
            Err(_) => Self::Unknown,
        }
    }
}

struct Walk<'graph, 'sink, 'query, 'db, DB: DatabaseLike> {
    graph: &'graph DefinitionGraph<'query, 'db, DB>,
    references: QueryReferences,
    /// Takes each name the walk meets.
    sink: &'sink mut dyn FnMut(NameSite<'_>),
    /// Whether the clauses of a data-modifying statement a query body holds
    /// are walked.
    modifying_bodies: bool,
}

fn expression_address(expression: &Expr) -> usize {
    core::ptr::from_ref(expression).addr()
}

fn item_address(item: &SelectItem) -> usize {
    core::ptr::from_ref(item).addr()
}

/// Whether an expression names a column by itself, which the clause-key
/// resolvers read whole.
fn is_column_name(expression: &Expr) -> bool {
    matches!(expression, Expr::Identifier(_) | Expr::CompoundIdentifier(_))
}

impl<DB: DatabaseLike> Walk<'_, '_, '_, '_, DB> {
    fn record(&mut self, expression: &Expr, rule: Option<SiteRule>) {
        (self.sink)(NameSite::Column(expression, rule));
    }

    /// Records the window `name`, read in the scope `cursor` names, when the
    /// `SELECT` of that scope does not define it.
    fn window(&mut self, name: &Ident, cursor: ScopeCursor) {
        if let Some(select) = self.graph.owning_select(cursor.scope.0)
            && !defines_window(&select.named_window, name)
        {
            (self.sink)(NameSite::MissingWindow(name));
        }
    }

    fn cursor(&self, scope: Option<ScopeId>) -> Option<ScopeCursor> {
        scope.map(|scope| self.graph.select_cursor(scope))
    }

    /// Walks `root`, `outer` naming the scope of what it reaches outside
    /// itself.
    fn root(&mut self, root: ScopedRoot<'_>, outer: ScopeCursor) {
        match root.unwrapped() {
            ScopedRoot::Expression(expression) => self.node(expression, Some(outer)),
            ScopedRoot::Query(query) => self.query(query),
            ScopedRoot::Statement(Statement::Call(function)) => self.node(function, Some(outer)),
            ScopedRoot::Statement(statement) => self.modifying(statement),
        }
    }

    /// Records each of `columns`, a dot starting a field, that `statement`
    /// writes and its target does not have. PostgreSQL refuses the
    /// system columns of `assigned` columns on other grounds.
    fn written<'n>(
        &mut self,
        statement: &'n Statement,
        columns: impl IntoIterator<Item = &'n ObjectName>,
        assigned: bool,
    ) {
        let (Some(written), Some(relation)) =
            (self.graph.written_columns(statement), written_relation(statement))
        else {
            return;
        };
        for name in columns {
            if let Some(ObjectNamePart::Identifier(column)) = name.0.first()
                && !holds_column(written, column)
                && !(assigned && is_system_column(column))
            {
                (self.sink)(NameSite::MissingWritten { relation, column });
            }
        }
    }

    /// Walks the references of any node with a select's scope, entering the
    /// queries nested in it on their own terms.
    fn node<N: walk::Walk + ?Sized>(&mut self, node: &N, cursor: Option<ScopeCursor>) {
        let mut sites = Sites { walk: self, cursor, depth: 0, labels: Labels::default() };
        let walked = walk(node, &mut sites);
        debug_assert!(walked.is_continue(), "the site visitor never breaks");
    }

    fn query(&mut self, query: &Query) {
        let Query {
            with,
            body,
            order_by,
            limit_clause,
            fetch,
            locks,
            for_clause,
            settings,
            format_clause,
            pipe_operators,
        } = query;
        if let Some(with) = with {
            for cte in &with.cte_tables {
                self.query(&cte.query);
            }
        }
        self.set_expr(body);
        let body_cursor = match body.as_ref() {
            SetExpr::Select(select) => self.cursor(self.graph.select_scope(select)),
            _ => None,
        };
        if let Some(order_by) = order_by {
            if let OrderByKind::Expressions(keys) = &order_by.kind {
                let query_id = self.graph.query_id(query);
                for key in keys {
                    let bare = unnest(&key.expr);
                    match query_id {
                        Some(query_id) if is_column_name(bare) => {
                            self.record(bare, Some(SiteRule::OrderBy(query_id)));
                        }
                        _ => self.node(&key.expr, body_cursor),
                    }
                    self.node(&key.with_fill, body_cursor);
                }
            }
            self.node(&order_by.interpolate, body_cursor);
        }
        let counted = self.count_cursor(body);
        match limit_clause {
            Some(LimitClause::LimitOffset { limit, offset, limit_by }) => {
                self.node(limit, counted);
                self.node(offset, counted);
                self.node(limit_by, None);
            }
            Some(LimitClause::OffsetCommaLimit { offset, limit }) => {
                self.node(offset, counted);
                self.node(limit, counted);
            }
            None => {}
        }
        self.node(fetch, counted);
        for lock in locks {
            if let Some(of) = &lock.of
                && let [ObjectNamePart::Identifier(relation)] = of.0.as_slice()
                && let Some(select) = limited_select(body)
                && !names_from_item(&select.from, relation)
            {
                (self.sink)(NameSite::MissingLocked(lock, relation));
            }
        }
        self.node(for_clause, None);
        self.node(settings, None);
        self.node(format_clause, None);
        self.node(pipe_operators, None);
    }

    /// The scope the row counts of a query with body `body` are read in.
    /// PostgreSQL reads them in the scope of the `SELECT` they limit, whose
    /// columns it then refuses there, and those of a set operation outside
    /// its operands.
    fn count_cursor(&self, body: &SetExpr) -> Option<ScopeCursor> {
        match body {
            SetExpr::Select(select) => self.cursor(self.graph.select_scope(select)),
            SetExpr::Query(query) => self.count_cursor(&query.body),
            _ => self.outer_cursor(body),
        }
    }

    /// The scope a query with body `body` reads outer references from, the
    /// parent of the scope of its first `SELECT` or the scope the cells of
    /// its first `VALUES` list are read in, `None` for a body with neither
    /// and for a `SELECT` nothing encloses.
    fn outer_cursor(&self, body: &SetExpr) -> Option<ScopeCursor> {
        match body {
            SetExpr::Select(select) => {
                self.graph.select_scope(select).and_then(|scope| self.graph.scopes[scope.0].parent)
            }
            SetExpr::Values(values) => self.graph.values_cursor(values),
            SetExpr::Query(query) => self.outer_cursor(&query.body),
            SetExpr::SetOperation { left, .. } => self.outer_cursor(left),
            _ => None,
        }
    }

    fn set_expr(&mut self, body: &SetExpr) {
        match body {
            SetExpr::Select(select) => self.select(select),
            SetExpr::Query(query) => self.query(query),
            SetExpr::SetOperation { left, right, .. } => {
                self.set_expr(left);
                self.set_expr(right);
            }
            SetExpr::Insert(statement)
            | SetExpr::Update(statement)
            | SetExpr::Delete(statement)
            | SetExpr::Merge(statement) => {
                if self.modifying_bodies {
                    self.modifying(statement);
                }
            }
            SetExpr::Values(values) => self.node(values, self.graph.values_cursor(values)),
            SetExpr::Table(table) => self.node(table, None),
        }
    }

    fn select(&mut self, select: &Select) {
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
            from,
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
        let scope = self.graph.select_scope(select);
        let cursor = self.cursor(scope);

        self.relations(&[from], scope);

        if let Some(Distinct::On(keys)) = distinct {
            for key in keys {
                let bare = unnest(key);
                match cursor {
                    Some(cursor) if is_column_name(bare) => {
                        self.record(bare, Some(SiteRule::OutputFirst(cursor)));
                    }
                    _ => self.node(key, cursor),
                }
            }
        }
        self.node(top, cursor);
        for item in projection {
            if let SelectItem::QualifiedWildcard(
                SelectItemQualifiedWildcardKind::ObjectName(qualifier),
                _,
            ) = item
            {
                (self.sink)(NameSite::Wildcard(qualifier, cursor));
            }
            self.node(item, cursor);
        }
        if let Some(scope) = scope {
            let graph = self.graph;
            self.spell_out(projection, &graph.scopes[scope.0].data);
        }
        self.node(lateral_views, cursor);
        self.node(prewhere, cursor);
        self.node(selection, cursor);
        self.node(connect_by, cursor);
        if let GroupByExpr::Expressions(keys, modifiers) = group_by {
            for key in keys {
                let bare = unnest(key);
                match cursor {
                    Some(cursor) if is_column_name(bare) => {
                        self.record(bare, Some(SiteRule::InputFirst(cursor)));
                    }
                    _ => self.node(key, cursor),
                }
            }
            self.node(modifiers, cursor);
        }
        self.node(cluster_by, cursor);
        self.node(distribute_by, cursor);
        self.node(sort_by, cursor);
        self.node(having, cursor);
        for (position, NamedWindowDefinition(_, window)) in named_window.iter().enumerate() {
            if let NamedWindowExpr::WindowSpec(window) = window
                && let Some(name) = &window.window_name
                && !defines_window(&named_window[..position], name)
            {
                (self.sink)(NameSite::MissingWindow(name));
            }
        }
        self.node(named_window, cursor);
        self.node(qualify, cursor);
    }

    /// Records a `FROM` item and walks what it holds as the entries of
    /// `scope` from `entries` on, counting them into `entries`. The items
    /// before it are what a function argument may read.
    fn factor(&mut self, factor: &TableFactor, scope: Option<ScopeId>, entries: &mut usize) {
        self.references.factors.push(factor_address(factor));
        match factor {
            TableFactor::NestedJoin { table_with_joins, alias: None } => {
                self.joined(table_with_joins, scope, entries);
                return;
            }
            TableFactor::NestedJoin { table_with_joins, alias: Some(_) } => {
                let inner = scope.and_then(|scope| self.graph.join_scope(factor, scope));
                self.joined(table_with_joins, inner, &mut 0);
                let graph = self.graph;
                if let Some(inner) = inner
                    && !graph.scopes[inner.0].data.has_opaque()
                {
                    self.natural_joins(&graph.scopes[inner.0].data);
                }
            }
            TableFactor::Derived { subquery, .. } => self.query(subquery),
            other => {
                let preceding = scope.map(|scope| ScopeCursor { scope, visible_entries: *entries });
                self.node(other, preceding);
            }
        }
        *entries += 1;
    }

    /// Walks `table` and the relations it joins, with their join
    /// constraints, as the entries of `scope` from `entries` on.
    fn joined(&mut self, table: &TableWithJoins, scope: Option<ScopeId>, entries: &mut usize) {
        self.factor(&table.relation, scope, entries);
        for join in &table.joins {
            self.factor(&join.relation, scope, entries);
            if let Some(constraint) = join_constraint(&join.join_operator) {
                let graph = self.graph;
                if let Some(scope) = scope {
                    let address = join_address(join);
                    let missing = &graph.scopes[scope.0].data.missing_merges;
                    if let Some(missing) = missing.iter().find(|merge| merge.join == address) {
                        (self.sink)(NameSite::MissingMerge(missing));
                    }
                }
                let joined = scope.map(|scope| ScopeCursor { scope, visible_entries: *entries });
                self.node(constraint, joined);
            }
        }
    }

    /// Records the `FROM` items `lists` name, in order, as the entries of
    /// `scope`, and walks what they and their join constraints hold.
    fn relations(&mut self, lists: &[&[TableWithJoins]], scope: Option<ScopeId>) {
        let mut entries = 0;
        for table in lists.iter().copied().flatten() {
            self.joined(table, scope, &mut entries);
        }
    }

    /// Walks a data-modifying statement, each clause in the scope it reads,
    /// and anything else with no scope.
    fn modifying(&mut self, statement: &Statement) {
        let scopes = self.graph.modifying_scopes(statement).unwrap_or_default();
        let cursor = scopes.relations;
        let scope = cursor.map(|cursor| cursor.scope);
        match statement {
            Statement::Update(Update {
                table, from, assignments, selection, returning, ..
            }) => {
                let from = match from {
                    Some(
                        UpdateTableFromKind::BeforeSet(from) | UpdateTableFromKind::AfterSet(from),
                    ) => from.as_slice(),
                    None => &[],
                };
                self.relations(&[core::slice::from_ref(table), from], scope);
                for assignment in assignments {
                    self.node(&assignment.value, cursor);
                }
                self.node(selection, cursor);
                self.node(returning, scopes.returning);
                self.written(statement, assigned(assignments), true);
            }
            Statement::Delete(Delete { from, using, selection, returning, .. }) => {
                let (FromTable::WithFromKeyword(from) | FromTable::WithoutKeyword(from)) = from;
                self.relations(&[from, using.as_deref().unwrap_or_default()], scope);
                self.node(selection, cursor);
                self.node(returning, scopes.returning);
            }
            Statement::Insert(Insert { columns, source, returning, on, .. }) => {
                self.written(statement, columns, false);
                if let Some(source) = source {
                    self.query(source);
                }
                if let Some(OnInsert::OnConflict(conflict)) = on {
                    self.conflict(statement, conflict, scopes);
                }
                self.node(returning, scopes.returning);
            }
            Statement::Merge(Merge { table, source, on, clauses, output, .. }) => {
                let mut entries = 0;
                self.factor(source, scope, &mut entries);
                self.factor(table, scope, &mut entries);
                self.node(on, cursor);
                for MergeClause { clause_kind, predicate, action, .. } in clauses {
                    let clause = scopes.clause(*clause_kind);
                    self.node(predicate, clause);
                    self.merge_action(statement, action, clause);
                }
                match output {
                    Some(OutputClause::Returning { select_items, .. }) => {
                        self.node(select_items, scopes.returning);
                    }
                    other => self.node(other, None),
                }
            }
            other => self.node(other, None),
        }
    }

    /// Walks the `ON CONFLICT` clause of the `INSERT` `statement`.
    fn conflict(&mut self, statement: &Statement, conflict: &OnConflict, scopes: ModifyingScopes) {
        if let Some(ConflictTarget::Columns { columns, predicate }) = &conflict.conflict_target {
            let written = self.graph.written_columns(statement);
            for column in columns {
                if written.is_some_and(|written| !holds_column(written, column))
                    && !is_system_column(column)
                {
                    (self.sink)(NameSite::MissingArbiter(column));
                }
            }
            self.node(predicate, scopes.returning);
        }
        if let OnConflictAction::DoUpdate(DoUpdate { assignments, selection }) = &conflict.action {
            for assignment in assignments {
                self.node(&assignment.value, scopes.conflict);
            }
            self.written(statement, assigned(assignments), true);
            self.node(selection, scopes.conflict);
        }
    }

    /// Walks the action of a clause of the `MERGE` `statement`, what it
    /// computes read in the scope `cursor` names.
    fn merge_action(
        &mut self,
        statement: &Statement,
        action: &MergeAction,
        cursor: Option<ScopeCursor>,
    ) {
        match action {
            MergeAction::Insert(MergeInsertExpr { columns, kind, .. }) => {
                self.written(statement, columns, false);
                self.node(kind, cursor);
            }
            MergeAction::Update(MergeUpdateExpr {
                kind,
                update_predicate,
                delete_predicate,
                ..
            }) => {
                if let MergeUpdateKind::Set(assignments) = kind {
                    for assignment in assignments {
                        self.node(&assignment.value, cursor);
                    }
                    self.written(statement, assigned(assignments), true);
                }
                self.node(update_predicate, cursor);
                self.node(delete_predicate, cursor);
            }
            MergeAction::Delete { .. } | MergeAction::DoNothing { .. } => {}
        }
    }

    /// Records how each wildcard of a select list and each `NATURAL` join of
    /// its `FROM` clause would be spelled out. Nothing is recorded for a scope
    /// an opaque relation reaches, whose columns cannot all be named.
    fn spell_out(&mut self, projection: &[SelectItem], data: &FromScope<'_, '_, DB, DefinitionId>) {
        if data.has_opaque() {
            return;
        }
        for item in projection {
            let spelled = match item {
                SelectItem::Wildcard(options) if !wildcard_reshapes_output(options) => {
                    unqualified_wildcard_items(data)
                }
                SelectItem::QualifiedWildcard(
                    SelectItemQualifiedWildcardKind::ObjectName(qualifier),
                    options,
                ) if !wildcard_reshapes_output(options) => {
                    qualified_wildcard_items(data, qualifier)
                }
                _ => None,
            };
            if let Some(items) = spelled {
                self.references.wildcards.push((item_address(item), items));
            }
        }
        self.natural_joins(data);
    }

    /// Records how each `NATURAL` join of a scope would be spelled out.
    fn natural_joins(&mut self, data: &FromScope<'_, '_, DB, DefinitionId>) {
        for (join, names) in &data.natural_merges {
            if !names.is_empty() {
                self.references.natural_joins.push((
                    *join,
                    names.iter().map(|(name, quoted)| identifier(name, *quoted)).collect(),
                ));
            }
        }
    }
}

/// The relation the data-modifying statement `statement` names as the one it
/// writes.
fn written_relation(statement: &Statement) -> Option<&ObjectName> {
    match statement {
        Statement::Insert(Insert { table: TableObject::TableName(name), .. })
        | Statement::Update(Update {
            table: TableWithJoins { relation: TableFactor::Table { name, .. }, .. },
            ..
        })
        | Statement::Merge(Merge { table: TableFactor::Table { name, .. }, .. }) => Some(name),
        _ => None,
    }
}

/// The columns `assignments` write.
fn assigned(assignments: &[Assignment]) -> impl Iterator<Item = &ObjectName> {
    assignments.iter().flat_map(|assignment| {
        match &assignment.target {
            AssignmentTarget::ColumnName(name) => core::slice::from_ref(name),
            AssignmentTarget::Tuple(names) => names,
        }
    })
}

/// Whether `columns` hold one named `name`.
fn holds_column(columns: &[WrittenColumn<'_>], name: &Ident) -> bool {
    columns.iter().any(|column| {
        identifiers_match(&column.name, column.quoted, &name.value, name.quote_style.is_some())
    })
}

/// Whether two identifiers spell one name.
fn idents_match(left: &Ident, right: &Ident) -> bool {
    identifiers_match(
        &left.value,
        left.quote_style.is_some(),
        &right.value,
        right.quote_style.is_some(),
    )
}

/// Whether `windows` defines the window `name`.
fn defines_window(windows: &[NamedWindowDefinition], name: &Ident) -> bool {
    windows.iter().any(|NamedWindowDefinition(window, _)| idents_match(window, name))
}

/// The `SELECT` the locking clause of a query with body `body` reads, `None`
/// for a set operation and a body reading no relation.
fn limited_select(body: &SetExpr) -> Option<&Select> {
    match body {
        SetExpr::Select(select) => Some(select),
        SetExpr::Query(query) => limited_select(&query.body),
        _ => None,
    }
}

/// Whether an item of `from`, one inside a parenthesized join included, goes
/// by `name`. An item whose own name is not modelled may.
#[cfg_attr(feature = "std", recursive::recursive)]
fn names_from_item(from: &[TableWithJoins], name: &Ident) -> bool {
    let matches = |factor: &TableFactor| {
        if let Some(alias) = factor_alias(AstRef::Query(factor)) {
            if idents_match(&alias.get().name, name) {
                return true;
            }
        } else if let Some(written) = factor_name(AstRef::Query(factor)) {
            return object_name_last_part(written.get()).is_none_or(|(value, quoted)| {
                identifiers_match(value, quoted, &name.value, name.quote_style.is_some())
            });
        }
        match factor {
            TableFactor::NestedJoin { table_with_joins, .. } => {
                names_from_item(core::slice::from_ref(table_with_joins), name)
            }
            TableFactor::Derived { .. } => false,
            other => factor_alias(AstRef::Query(other)).is_none(),
        }
    };
    from.iter().any(|tree| {
        matches(&tree.relation)
            || tree.joins.iter().any(|join| {
                matches(&join.relation)
                    || using_alias(&join.join_operator)
                        .is_some_and(|alias| idents_match(alias, name))
            })
    })
}

/// An identifier as a statement would write it.
fn identifier(name: &str, quoted: bool) -> Ident {
    if quoted { Ident::with_quote('"', name) } else { Ident::new(name) }
}

fn key_identifier(key: RelationKey<'_, '_>) -> Ident {
    identifier(key.value.get(), key.quoted)
}

/// A select-list item reading one column, under `qualifier` when given.
fn column_item(qualifier: Option<&[Ident]>, name: &str, quoted: bool) -> SelectItem {
    let column = identifier(name, quoted);
    SelectItem::UnnamedExpr(match qualifier {
        None => Expr::Identifier(column),
        Some(qualifier) => {
            let mut parts = qualifier.to_vec();
            parts.push(column);
            Expr::CompoundIdentifier(parts)
        }
    })
}

/// The items a bare `*` stands for, in PostgreSQL's join output order. A
/// column is written bare when a single `FROM` item reaches the scope, and
/// under the name its item is reached by otherwise. A column a join merged is
/// written under the name of the side it is read from, and bare after a `FULL`
/// join, which reads it from both. A `FROM` item reached by no name among
/// several leaves the wildcard as written, since its columns could not be
/// told apart.
fn unqualified_wildcard_items<DB: DatabaseLike>(
    data: &FromScope<'_, '_, DB, DefinitionId>,
) -> Option<Vec<SelectItem>> {
    let single = data.from_entry_count == 1;
    let mut items = Vec::new();
    for entry in data.wildcard_plans.iter().flatten() {
        match entry {
            WildcardEntry::Base(index) => {
                let base = &data.bases[*index];
                let qualifier = (!single).then(|| [key_identifier(base.key)]);
                push_exposed_columns(
                    &mut items,
                    data,
                    base.entry_index,
                    qualifier.as_ref().map(<[Ident; 1]>::as_slice),
                    base.output_columns
                        .iter()
                        .filter(|column| !column.hidden)
                        .map(|column| (&*column.name, column.quoted)),
                );
            }
            WildcardEntry::Derived(index) => {
                let relation = &data.derived[*index];
                let qualifier = match (single, relation.key) {
                    (true, _) => None,
                    (false, Some(key)) => Some([key_identifier(key)]),
                    (false, None) => return None,
                };
                push_exposed_columns(
                    &mut items,
                    data,
                    relation.entry_index,
                    qualifier.as_ref().map(<[Ident; 1]>::as_slice),
                    relation.shape.columns.iter().map(|column| (&*column.name, column.quoted)),
                );
            }
            WildcardEntry::Merged { name, quoted, provider, .. } => {
                let qualifier =
                    provider.as_ref().map(|(provider, quoted)| [identifier(provider, *quoted)]);
                items.push(column_item(
                    qualifier.as_ref().map(<[Ident; 1]>::as_slice),
                    name,
                    *quoted,
                ));
            }
        }
    }
    (!items.is_empty()).then_some(items)
}

/// Pushes an item for each of `columns` that no join merged away from the
/// `FROM` item at `entry_index`, under `qualifier` when given.
fn push_exposed_columns<'c, DB: DatabaseLike>(
    items: &mut Vec<SelectItem>,
    data: &FromScope<'_, '_, DB, DefinitionId>,
    entry_index: usize,
    qualifier: Option<&[Ident]>,
    columns: impl Iterator<Item = (&'c str, bool)>,
) {
    for (name, quoted) in columns {
        if !subsumed_exposure(&data.merged, entry_index, name, quoted, data.case) {
            items.push(column_item(qualifier, name, quoted));
        }
    }
}

/// The items a qualified `t.*` stands for, each under the qualifier as
/// written.
fn qualified_wildcard_items<DB: DatabaseLike>(
    data: &FromScope<'_, '_, DB, DefinitionId>,
    qualifier: &ObjectName,
) -> Option<Vec<SelectItem>> {
    let parts = qualifier
        .0
        .iter()
        .map(|part| {
            match part {
                ObjectNamePart::Identifier(ident) => Some(ident.clone()),
                ObjectNamePart::Function(_) => None,
            }
        })
        .collect::<Option<Vec<_>>>()?;
    let items: Vec<SelectItem> =
        qualified_wildcard_columns(&data.bases, &data.derived, qualifier, data.case)?
            .map(|column| {
                let (name, quoted) = column.name();
                column_item(Some(&parts), name, quoted)
            })
            .collect();
    (!items.is_empty()).then_some(items)
}

/// Records every column reference a node holds outside nested queries, and
/// hands each nested query to the walk whole.
struct Sites<'walk, 'graph, 'sink, 'query, 'db, DB: DatabaseLike> {
    walk: &'walk mut Walk<'graph, 'sink, 'query, 'db, DB>,
    cursor: Option<ScopeCursor>,
    /// How many queries deep the visitor stands below the node it started
    /// from, whose references the nested walk records instead.
    depth: usize,
    /// The expressions standing in a name position, a named argument's label
    /// or a field after a dot, which reference no column.
    labels: Labels,
}

impl<DB: DatabaseLike> Visitor for Sites<'_, '_, '_, '_, '_, DB> {
    type Break = ();

    fn pre_visit_query(&mut self, query: &Query) -> ControlFlow<Self::Break> {
        if self.depth == 0 {
            self.walk.query(query);
        }
        self.depth += 1;
        ControlFlow::Continue(())
    }

    fn post_visit_query(&mut self, _query: &Query) -> ControlFlow<Self::Break> {
        self.depth -= 1;
        ControlFlow::Continue(())
    }

    fn pre_visit_expr(&mut self, expression: &Expr) -> ControlFlow<Self::Break> {
        if self.depth > 0 || self.labels.holds(expression) {
            return ControlFlow::Continue(());
        }
        self.labels.enter(expression);
        match expression {
            Expr::Identifier(_) | Expr::CompoundIdentifier(_) => {
                self.walk.record(expression, self.cursor.map(SiteRule::Scope));
            }
            // A whole-row reference names a relation, which the column
            // resolver does not follow.
            Expr::QualifiedWildcard(qualifier, _) => {
                self.walk.record(expression, None);
                (self.walk.sink)(NameSite::WholeRow(qualifier, self.cursor));
            }
            Expr::Function(Function { args, over, .. }) => {
                if let FunctionArguments::List(list) = args {
                    for argument in &list.args {
                        let (FunctionArg::Unnamed(argument)
                        | FunctionArg::Named { arg: argument, .. }
                        | FunctionArg::ExprNamed { arg: argument, .. }) = argument;
                        if let FunctionArgExpr::QualifiedWildcard(qualifier) = argument {
                            (self.walk.sink)(NameSite::WholeRow(qualifier, self.cursor));
                        }
                    }
                }
                let window = over.as_ref().and_then(|over| {
                    match over {
                        WindowType::NamedWindow(name) => Some(name),
                        WindowType::WindowSpec(window) => window.window_name.as_ref(),
                    }
                });
                if let (Some(window), Some(cursor)) = (window, self.cursor) {
                    self.walk.window(window, cursor);
                }
            }
            _ => {}
        }
        ControlFlow::Continue(())
    }
}

/// Whether the item at `factor` is null-extended where the `ON` of a join of
/// `tree` holding the expression at `reference` reads it, the innermost such
/// join counting, `None` when no `ON` holds the reference or the item is on
/// neither side of that join.
#[cfg_attr(feature = "std", recursive::recursive)]
fn join_site_nulls(tree: &TableWithJoins, factor: usize, reference: usize) -> Option<bool> {
    let relations =
        core::iter::once(&tree.relation).chain(tree.joins.iter().map(|join| &join.relation));
    for relation in relations {
        if let TableFactor::NestedJoin { table_with_joins, .. } = relation
            && let Some(answer) = join_site_nulls(table_with_joins, factor, reference)
        {
            return Some(answer);
        }
    }
    let holds = |node: &Expr| {
        if core::ptr::from_ref(node).addr() == reference {
            ControlFlow::Break(())
        } else {
            ControlFlow::Continue(())
        }
    };
    let position = tree.joins.iter().position(|join| {
        matches!(
            join_constraint(&join.join_operator),
            Some(JoinConstraint::On(on)) if walk_expressions(on, holds).is_break()
        )
    })?;
    nulled_among(tree, position + 2, position, factor)
}

/// Whether the item at `factor`, among the first `items` items of `tree`, is
/// null-extended once the first `applied` joins of `tree` and every join
/// nested in the item have run, `None` when it is not among those items.
fn nulled_among(
    tree: &TableWithJoins,
    items: usize,
    applied: usize,
    factor: usize,
) -> Option<bool> {
    let (index, inner) = core::iter::once(&tree.relation)
        .chain(tree.joins.iter().map(|join| &join.relation))
        .take(items)
        .enumerate()
        .find_map(|(index, relation)| Some((index, nulled_in_factor(relation, factor)?)))?;
    let outer = tree.joins[..applied].iter().enumerate().any(|(position, join)| {
        let (left, right) = nullable_sides(&join.join_operator);
        (left && index <= position) || (right && index == position + 1)
    });
    Some(inner || outer)
}

/// Whether the item at `factor`, `relation` itself or an item nested in it,
/// is null-extended by the joins nested in `relation`, `None` when it is
/// neither.
#[cfg_attr(feature = "std", recursive::recursive)]
fn nulled_in_factor(relation: &TableFactor, factor: usize) -> Option<bool> {
    if factor_address(relation) == factor {
        return Some(false);
    }
    let TableFactor::NestedJoin { table_with_joins, .. } = relation else { return None };
    nulled_among(table_with_joins, usize::MAX, table_with_joins.joins.len(), factor)
}
