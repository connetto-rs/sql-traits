//! The reads of a PL/pgSQL body whose rows decide nothing but refusals that
//! more rows can only add to.
//!
//! A condition guarding a branch that only raises an exception refuses no
//! more on fewer rows when every value it reads from them rises with the
//! rows, as `EXISTS` over a query that more rows only add to does, and as
//! `bool_or`, `max` or `count` over one compared upward do. A `SELECT ...
//! INTO` of such aggregates rises the same way when only such conditions,
//! and exception messages, read the variables it assigns.

use alloc::{borrow::ToOwned, string::String, vec::Vec};
use core::{ops::ControlFlow, ptr};

use sqlparser::ast::{
    ArgMode, BinaryOperator, Distinct, Expr, FunctionArg, FunctionArgExpr, FunctionArguments,
    GroupByExpr, Ident, JoinConstraint, JoinOperator, ObjectName, Query, Select, SelectItem,
    SetExpr, SetOperator, Statement, TableFactor, TableWithJoins, UnaryOperator, Value, Visitor,
    With,
};

use super::sites::Kinds;
use crate::{
    errors::LookupError,
    structs::{
        CallResolution, DefinitionSource, EmbeddedSql, ExpressionContext, FunctionKind,
        IdentifierCase, OperandType, OperatorResolution, Output, PlPgSqlScope, PlPgSqlSite,
        Reaching, Rows, VariableRead,
    },
    traits::{DatabaseLike, FunctionLike, OperatorLike},
    utils::walk::walk,
};

/// The built-in number types `+`, `>` and `>=` compare as `max` orders them.
const NUMBERS: [&str; 6] = ["int2", "int4", "int8", "numeric", "float4", "float8"];

/// How a value read from rows moves as the rows grow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Rise {
    /// A truth more rows can only turn true.
    Truth,
    /// A number more rows can only raise, never below its floor.
    Number(Floor),
}

/// The bound below which a number that rises with the rows never falls.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Floor {
    /// No bound is known.
    Unknown,
    /// The number is never below this one.
    AtLeast(i64),
}

impl Floor {
    /// The floor `bound` gives, when one is known.
    fn of(bound: Option<i64>) -> Self {
        bound.map_or(Self::Unknown, Self::AtLeast)
    }
}

/// What a name a body reads says of the rows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Named {
    /// The name cannot be read.
    Unreadable,
    /// The name is no variable, or one keeping its value.
    Fixed,
    /// The name is a variable rising with the rows.
    Rising(Rise),
}

impl Rise {
    /// How a value that either of `self` and `other` may give moves, when
    /// both move alike.
    fn join(self, other: Self) -> Option<Self> {
        match (self, other) {
            (Self::Truth, Self::Truth) => Some(Self::Truth),
            (Self::Number(Floor::AtLeast(left)), Self::Number(Floor::AtLeast(right))) => {
                Some(Self::Number(Floor::AtLeast(left.min(right))))
            }
            (Self::Number(_), Self::Number(_)) => Some(Self::Number(Floor::Unknown)),
            _ => None,
        }
    }
}

/// The reads of a PL/pgSQL body whose rows can only add refusals, among its
/// raising conditions, `SELECT ... INTO` statements, `PERFORM` statements
/// and the values of `RETURN`s no caller uses.
pub(super) struct Refusals {
    conditions: Vec<*const Query>,
    statements: Vec<*const Statement>,
}

impl Refusals {
    /// The refusing reads among `sites`, the sites of the body of
    /// `function` `kinds` classifies, in `database`. The body reads `FOUND`
    /// or `GET DIAGNOSTICS` after a statement when `found` says, and every
    /// caller discards the value it returns when `discarded` says.
    pub(super) fn of<DB: DatabaseLike>(
        function: &DB::Function,
        sites: &[PlPgSqlSite<'_, '_, DB>],
        kinds: &Kinds,
        database: &DB,
        found: bool,
        discarded: bool,
    ) -> Result<Self, LookupError> {
        let case = IdentifierCase::AsWritten;
        let mut contexts = Vec::with_capacity(sites.len());
        let mut reads = Vec::with_capacity(sites.len());
        for site in sites {
            contexts.push(site.context(case)?);
            reads.push(site.reads(case)?);
        }
        // A function returning a set or `OUT` parameters returns variables
        // no site reads.
        let outputs = function.returns_set()
            || function.argument_modes().any(|mode| matches!(mode, ArgMode::Out | ArgMode::InOut));
        let mut assignments: Vec<(*const Statement, Vec<Option<Rise>>)> = Vec::new();
        let mut performed = Vec::new();
        let mut returned = Vec::new();
        for (site, context) in sites.iter().zip(&contexts) {
            let sql = site.sql();
            let shape = Shape { context, database, rising: &[] };
            match sql {
                EmbeddedSql::Statement(statement @ Statement::Query(query))
                    if !outputs && kinds.selected_targets(sql).is_some() =>
                {
                    // An aggregate without grouping yields exactly one row,
                    // so the rows decide neither `FOUND` nor `STRICT`.
                    if let Some(targets) = kinds.selected_targets(sql)
                        && let Some(rises) = shape.aggregates(query)
                        && rises.iter().any(Option::is_some)
                        && let SetExpr::Select(select) = query.body.as_ref()
                        && select.projection.len() == targets.len()
                        && select.projection.iter().zip(targets).all(|(item, target)| {
                            takes_into(shape.takes(item), target, site.plpgsql_scope())
                        })
                    {
                        assignments.push((ptr::from_ref(statement), rises));
                    }
                }
                EmbeddedSql::Statement(statement @ Statement::Query(query))
                    if kinds.performs(sql) && !found && shape.query(query) =>
                {
                    performed.push(ptr::from_ref(statement));
                }
                EmbeddedSql::Expression(query)
                    if discarded && kinds.returns(sql) && shape.aggregated(query) =>
                {
                    returned.push(ptr::from_ref(query));
                }
                _ => {}
            }
        }
        loop {
            let mut dropped = Vec::new();
            for ((site, context), reads) in sites.iter().zip(&contexts).zip(&reads) {
                let sql = site.sql();
                let raises = kinds.raises(sql);
                let mut rising = Vec::new();
                for read in reads {
                    let fed = fed(read, &assignments);
                    if fed.is_empty() {
                        continue;
                    }
                    match rise_of(read, &assignments) {
                        Some(rise) if raises => rising.push((read.variable().id(), rise)),
                        _ if kinds.quiet(sql) => {}
                        _ => dropped.extend(fed),
                    }
                }
                if raises
                    && let EmbeddedSql::Expression(query) = sql
                    && !(Shape { context, database, rising: &rising }).condition_query(query)
                {
                    for read in reads {
                        dropped.extend(fed(read, &assignments));
                    }
                }
            }
            if dropped.is_empty() {
                break;
            }
            assignments.retain(|(statement, _)| !dropped.contains(statement));
        }
        let mut conditions = returned;
        for ((site, context), reads) in sites.iter().zip(&contexts).zip(&reads) {
            let sql = site.sql();
            let EmbeddedSql::Expression(query) = sql else { continue };
            if !kinds.raises(sql) {
                continue;
            }
            let rising: Vec<_> = reads
                .iter()
                .filter_map(|read| Some((read.variable().id(), rise_of(read, &assignments)?)))
                .collect();
            if (Shape { context, database, rising: &rising }).condition_query(query) {
                conditions.push(ptr::from_ref(query));
            }
        }
        let mut statements = performed;
        statements.extend(assignments.into_iter().map(|(statement, _)| statement));
        Ok(Self { conditions, statements })
    }

    /// Whether the rows `sql` reads can only add refusals.
    pub(super) fn forgives(&self, sql: EmbeddedSql<'_>) -> bool {
        match sql {
            EmbeddedSql::Expression(query) => {
                self.conditions.iter().any(|condition| ptr::eq(*condition, query))
            }
            EmbeddedSql::Statement(statement) => {
                self.statements.iter().any(|forgiven| ptr::eq(*forgiven, statement))
            }
        }
    }
}

/// The types a target takes the value of an aggregate output as, without a
/// cast that fewer rows alone may fail.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Takes {
    /// Any type, for a `count` or `bool_or` that fewer rows only lower.
    Any,
    /// Only this type, by name and modifier, for a value such as a `max`
    /// that fewer rows may lower below what a narrower type holds.
    Only(String, Option<i32>),
}

/// Whether the variable `target` names in `scope` takes a value `takes`
/// describes without a cast fewer rows alone may fail.
fn takes_into<DB: DatabaseLike>(
    takes: Option<Takes>,
    target: &ObjectName,
    scope: &PlPgSqlScope<'_, '_, DB>,
) -> bool {
    let (name, typmod) = match takes {
        Some(Takes::Any) => return true,
        Some(Takes::Only(name, typmod)) => (name, typmod),
        None => return false,
    };
    let Some(parts) =
        target.0.iter().map(|part| part.as_ident().cloned()).collect::<Option<Vec<_>>>()
    else {
        return false;
    };
    scope.variable(&parts).is_some_and(|variable| {
        matches!(variable.data_type(), Ok(OperandType::Known { type_name, typmod: held })
            if type_name.name() == name && *held == typmod)
    })
}

/// The statements among `assignments` whose definitions may reach `read`.
fn fed<DB: DatabaseLike>(
    read: &VariableRead<'_, '_, DB>,
    assignments: &[(*const Statement, Vec<Option<Rise>>)],
) -> Vec<*const Statement> {
    let Reaching::Definitions(definitions) = read.reaching() else { return Vec::new() };
    definitions
        .iter()
        .filter_map(|definition| {
            let DefinitionSource::QueryOutput { statement, .. } = definition.source() else {
                return None;
            };
            let statement = ptr::from_ref(*statement);
            assignments.iter().any(|(assigned, _)| *assigned == statement).then_some(statement)
        })
        .collect()
}

/// How the value `read` reads moves with the rows, when every definition
/// reaching it is the null a declaration starts with or a whole output of
/// one of `assignments` that rises, at least one of them.
fn rise_of<DB: DatabaseLike>(
    read: &VariableRead<'_, '_, DB>,
    assignments: &[(*const Statement, Vec<Option<Rise>>)],
) -> Option<Rise> {
    let Reaching::Definitions(definitions) = read.reaching() else { return None };
    let mut rise = None;
    for definition in definitions {
        if !definition.part().is_empty() {
            return None;
        }
        match definition.source() {
            DefinitionSource::Null => {}
            DefinitionSource::QueryOutput {
                statement,
                output: Output::Ordinal(position),
                rows: Rows::First { .. },
            } => {
                let (_, rises) =
                    assignments.iter().find(|(assigned, _)| ptr::eq(*assigned, *statement))?;
                let next = (*rises.get(*position)?)?;
                rise = Some(match rise {
                    None => next,
                    Some(previous) => Rise::join(previous, next)?,
                });
            }
            _ => return None,
        }
    }
    rise
}

/// Reads the shape of the expressions of one site, knowing which variables
/// it reads rise with the rows.
struct Shape<'s, 'q, 'db, DB: DatabaseLike> {
    context: &'s ExpressionContext<'q, 'db, DB>,
    database: &'db DB,
    /// The variables the site reads that rise with the rows, by id.
    rising: &'s [(usize, Rise)],
}

impl<DB: DatabaseLike> Shape<'_, '_, '_, DB> {
    /// Whether `query`, the `SELECT` evaluating a value, is one scalar
    /// subquery of `bool_or` and `count` alone, which reads every row of a
    /// query [`Self::query`] admits whatever it finds and which fewer rows
    /// only lower, so no cast to the type returned fails on fewer rows alone.
    fn aggregated(&self, query: &Query) -> bool {
        let SetExpr::Select(select) = query.body.as_ref() else { return false };
        let [SelectItem::UnnamedExpr(value)] = select.projection.as_slice() else { return false };
        let Expr::Subquery(subquery) = unnested(value) else { return false };
        let SetExpr::Select(aggregating) = subquery.body.as_ref() else { return false };
        query.with.is_none()
            && unbounded(query)
            && select.from.is_empty()
            && select.selection.is_none()
            && self.rows_alike(select)
            && self.aggregates(subquery).is_some_and(|rises| rises.iter().all(Option::is_some))
            && aggregating.projection.iter().all(|item| self.takes(item) == Some(Takes::Any))
    }

    /// What a target takes the aggregate `item` outputs as, and none for a
    /// value of a type unknown.
    fn takes(&self, item: &SelectItem) -> Option<Takes> {
        let (SelectItem::UnnamedExpr(expression)
        | SelectItem::ExprWithAlias { expr: expression, .. }) = item
        else {
            return None;
        };
        if let Ok(Some(call)) = self.context.call(expression)
            && let CallResolution::Selected(selected) = call.resolution()
            && selected.function().target_name().schema() == Some("pg_catalog")
            && matches!(selected.function().name(), "count" | "bool_or")
        {
            return Some(Takes::Any);
        }
        match self.context.type_of(expression).ok()? {
            OperandType::Known { type_name, typmod } => {
                Some(Takes::Only(type_name.name().to_owned(), typmod))
            }
            _ => None,
        }
    }

    /// Whether `query`, the `SELECT` evaluating a condition, can only turn
    /// true as the rows grow.
    fn condition_query(&self, query: &Query) -> bool {
        let SetExpr::Select(select) = query.body.as_ref() else { return false };
        match select.projection.as_slice() {
            [SelectItem::UnnamedExpr(condition)] => {
                query.with.is_none()
                    && unbounded(query)
                    && select.from.is_empty()
                    && select.selection.is_none()
                    && self.rows_alike(select)
                    && self.condition(condition)
            }
            _ => false,
        }
    }

    /// Whether `condition` can only turn true as the rows grow.
    fn condition(&self, condition: &Expr) -> bool {
        if self.fixed(condition) {
            return true;
        }
        match unnested(condition) {
            Expr::BinaryOp { left, op: BinaryOperator::And | BinaryOperator::Or, right } => {
                self.condition(left) && self.condition(right)
            }
            Expr::Exists { subquery, negated: false } => self.query(subquery),
            Expr::Subquery(query) => {
                self.aggregates(query).as_deref() == Some(&[Some(Rise::Truth)])
            }
            Expr::BinaryOp { left, op: BinaryOperator::Gt | BinaryOperator::GtEq, right } => {
                self.numbers(condition) && self.number(left).is_some() && self.fixed(right)
            }
            Expr::BinaryOp { left, op: BinaryOperator::Lt | BinaryOperator::LtEq, right } => {
                self.numbers(condition) && self.fixed(left) && self.number(right).is_some()
            }
            named @ (Expr::Identifier(_) | Expr::CompoundIdentifier(_)) => {
                self.named(named) == Named::Rising(Rise::Truth)
            }
            _ => false,
        }
    }

    /// The floor of a number that rises with the rows, and none for a
    /// number that does not rise.
    fn number(&self, number: &Expr) -> Option<Floor> {
        match unnested(number) {
            named @ (Expr::Identifier(_) | Expr::CompoundIdentifier(_)) => {
                match self.named(named) {
                    Named::Rising(Rise::Number(floor)) => Some(floor),
                    _ => None,
                }
            }
            Expr::Subquery(query) => {
                match self.aggregates(query)?.as_slice() {
                    [Some(Rise::Number(floor))] => Some(*floor),
                    _ => None,
                }
            }
            Expr::BinaryOp { left, op: BinaryOperator::Plus, right } => {
                if !self.numbers(number) {
                    return None;
                }
                match (self.number(left), self.number(right)) {
                    (Some(_), Some(_)) => Some(Floor::Unknown),
                    (Some(_), None) if self.fixed(right) => Some(Floor::Unknown),
                    (None, Some(_)) if self.fixed(left) => Some(Floor::Unknown),
                    _ => None,
                }
            }
            Expr::Function(function)
                if function.over.is_none()
                    && function.filter.is_none()
                    && function.within_group.is_empty()
                    && matches!(function.name.0.as_slice(),
                    [part] if part.as_ident().is_some_and(|name| {
                        name.quote_style.is_none() && name.value.eq_ignore_ascii_case("coalesce")
                    })) =>
            {
                let FunctionArguments::List(list) = &function.args else { return None };
                let [
                    FunctionArg::Unnamed(FunctionArgExpr::Expr(value)),
                    FunctionArg::Unnamed(FunctionArgExpr::Expr(default)),
                ] = list.args.as_slice()
                else {
                    return None;
                };
                let default = integer(default)?;
                let Floor::AtLeast(floor) = self.number(value)? else { return None };
                (floor >= default).then_some(Floor::AtLeast(default))
            }
            _ => None,
        }
    }

    /// Whether `operation`, a binary operator, runs a built-in operator on
    /// built-in numbers.
    fn numbers(&self, operation: &Expr) -> bool {
        let Ok(Some(applications)) = self.context.operators(operation) else { return false };
        let [application] = applications.as_slice() else { return false };
        let OperatorResolution::Selected(selected) = application.resolution() else {
            return false;
        };
        let number = |name: &str| NUMBERS.contains(&name);
        selected.operator().target_name().schema() == Some("pg_catalog")
            && selected.left().is_some_and(|left| number(left.target().name()))
            && number(selected.right().target().name())
    }

    /// Whether `expression` reads no rows and no variable rising with them.
    fn fixed(&self, expression: &Expr) -> bool {
        /// Stops at a query or a name that is no variable keeping its value.
        struct Fixed<'f, 's, 'q, 'db, DB: DatabaseLike> {
            shape: &'f Shape<'s, 'q, 'db, DB>,
        }
        impl<DB: DatabaseLike> Visitor for Fixed<'_, '_, '_, '_, DB> {
            type Break = ();

            fn pre_visit_query(&mut self, _query: &Query) -> ControlFlow<()> {
                ControlFlow::Break(())
            }

            fn pre_visit_expr(&mut self, expression: &Expr) -> ControlFlow<()> {
                match expression {
                    Expr::Identifier(_) | Expr::CompoundIdentifier(_)
                        if self.shape.named(expression) != Named::Fixed =>
                    {
                        ControlFlow::Break(())
                    }
                    _ => ControlFlow::Continue(()),
                }
            }
        }
        walk(expression, &mut Fixed { shape: self }).is_continue()
    }

    /// What the name `name` says of the rows.
    fn named(&self, name: &Expr) -> Named {
        let Ok(variable) = self.context.variable(name) else { return Named::Unreadable };
        variable
            .and_then(|variable| {
                self.rising.iter().find(|(id, _)| *id == variable.id()).map(|(_, rise)| *rise)
            })
            .map_or(Named::Fixed, Named::Rising)
    }

    /// Whether every row of `query` on fewer rows is one of it on more.
    fn query(&self, query: &Query) -> bool {
        unbounded(query) && self.with(query.with.as_ref()) && self.set(&query.body)
    }

    /// Whether every item of `with` is a query [`Self::query`] admits.
    fn with(&self, with: Option<&With>) -> bool {
        with.is_none_or(|with| {
            with.cte_tables.iter().all(|item| item.from.is_none() && self.query(&item.query))
        })
    }

    /// [`Self::query`] for a set expression.
    fn set(&self, body: &SetExpr) -> bool {
        match body {
            SetExpr::Select(select) => {
                self.rows_alike(select)
                    && select.distinct.as_ref().is_none_or(|distinct| {
                        matches!(distinct, Distinct::Distinct | Distinct::All)
                    })
                    && select.projection.iter().all(|item| {
                        match item {
                            SelectItem::UnnamedExpr(expression)
                            | SelectItem::ExprWithAlias { expr: expression, .. }
                            | SelectItem::ExprWithAliases { expr: expression, .. } => {
                                self.row(expression)
                            }
                            SelectItem::Wildcard(_) | SelectItem::QualifiedWildcard(..) => true,
                        }
                    })
            }
            SetExpr::SetOperation {
                op: SetOperator::Union | SetOperator::Intersect,
                left,
                right,
                ..
            } => self.set(left) && self.set(right),
            SetExpr::Query(query) => self.query(query),
            SetExpr::Values(values) => {
                values
                    .rows
                    .iter()
                    .flat_map(|row| &row.content)
                    .all(|expression| self.row(expression))
            }
            _ => false,
        }
    }

    /// Whether `select`, its projection aside, keeps every row of its
    /// sources it keeps on fewer rows, grouping, windowing and every clause
    /// beyond joins without an outer side and a filter on each row aside.
    fn rows_alike(&self, select: &Select) -> bool {
        select.select_modifiers.is_none()
            && select.top.is_none()
            && select.exclude.is_none()
            && select.into.is_none()
            && select.lateral_views.is_empty()
            && select.prewhere.is_none()
            && select.connect_by.is_empty()
            && matches!(&select.group_by,
                GroupByExpr::Expressions(expressions, modifiers)
                    if expressions.is_empty() && modifiers.is_empty())
            && select.cluster_by.is_empty()
            && select.distribute_by.is_empty()
            && select.sort_by.is_empty()
            && select.having.is_none()
            && select.named_window.is_empty()
            && select.qualify.is_none()
            && select.value_table_mode.is_none()
            && select.selection.as_ref().is_none_or(|selection| self.row(selection))
            && select.from.iter().all(|from| self.from(from))
    }

    /// Whether `from` joins its relations without an outer side, on
    /// conditions of each row.
    fn from(&self, from: &TableWithJoins) -> bool {
        self.factor(&from.relation)
            && from.joins.iter().all(|join| {
                let (JoinOperator::Join(constraint)
                | JoinOperator::Inner(constraint)
                | JoinOperator::CrossJoin(constraint)) = &join.join_operator
                else {
                    return false;
                };
                let on = match constraint {
                    JoinConstraint::On(condition) => self.row(condition),
                    JoinConstraint::Using(_)
                    | JoinConstraint::UsingAlias(..)
                    | JoinConstraint::Natural
                    | JoinConstraint::None => true,
                };
                on && self.factor(&join.relation)
            })
    }

    /// Whether `factor` is a relation by name or a query [`Self::query`]
    /// admits.
    fn factor(&self, factor: &TableFactor) -> bool {
        match factor {
            TableFactor::Table { args: None, sample: None, version: None, .. } => true,
            TableFactor::Derived { subquery, .. } => self.query(subquery),
            TableFactor::NestedJoin { table_with_joins, .. } => self.from(table_with_joins),
            _ => false,
        }
    }

    /// Whether `expression` is computed from one row alone, reading no
    /// query, calling no aggregate or window and reading no variable rising
    /// with the rows.
    fn row(&self, expression: &Expr) -> bool {
        /// Stops at what reads more than one row.
        struct Row<'f, 's, 'q, 'db, DB: DatabaseLike> {
            shape: &'f Shape<'s, 'q, 'db, DB>,
        }
        impl<DB: DatabaseLike> Visitor for Row<'_, '_, '_, '_, DB> {
            type Break = ();

            fn pre_visit_query(&mut self, _query: &Query) -> ControlFlow<()> {
                ControlFlow::Break(())
            }

            fn pre_visit_expr(&mut self, expression: &Expr) -> ControlFlow<()> {
                let reads_rows = match expression {
                    Expr::Identifier(_) | Expr::CompoundIdentifier(_) => {
                        self.shape.named(expression) != Named::Fixed
                    }
                    Expr::Function(function) => {
                        function.over.is_some()
                            || function.filter.is_some()
                            || !function.within_group.is_empty()
                            || self.shape.aggregate_named(function.name.0.last())
                    }
                    _ => false,
                };
                if reads_rows { ControlFlow::Break(()) } else { ControlFlow::Continue(()) }
            }
        }
        walk(expression, &mut Row { shape: self }).is_continue()
    }

    /// Whether a built-in aggregate or window function has the name `last`
    /// ends with.
    fn aggregate_named(&self, last: Option<&sqlparser::ast::ObjectNamePart>) -> bool {
        let Some(name) = last.and_then(|part| part.as_ident()) else { return true };
        self.database.functions().any(|function| {
            function.name().eq_ignore_ascii_case(&name.value)
                && !matches!(function.kind(self.database), Ok(FunctionKind::Normal))
        })
    }

    /// How each output of `query`, an aggregation over a query
    /// [`Self::query`] admits, moves as the rows grow, `None` in an output
    /// that does not rise.
    fn aggregates(&self, query: &Query) -> Option<Vec<Option<Rise>>> {
        let SetExpr::Select(select) = query.body.as_ref() else { return None };
        if !unbounded(query)
            || !self.with(query.with.as_ref())
            || select.distinct.is_some()
            || !self.rows_alike(select)
        {
            return None;
        }
        Some(
            select
                .projection
                .iter()
                .map(|item| {
                    match item {
                        SelectItem::UnnamedExpr(expression)
                        | SelectItem::ExprWithAlias { expr: expression, .. } => {
                            self.aggregate(expression, select, query.with.as_ref())
                        }
                        _ => None,
                    }
                })
                .collect(),
        )
    }

    /// How `expression`, an output of `select` under `with`, moves as the
    /// rows grow when it is a built-in `bool_or`, `max` or `count`.
    fn aggregate(&self, expression: &Expr, select: &Select, with: Option<&With>) -> Option<Rise> {
        let Expr::Function(function) = unnested(expression) else { return None };
        if function.over.is_some()
            || !function.within_group.is_empty()
            || function.null_treatment.is_some()
            || !matches!(function.parameters, FunctionArguments::None)
            || function.filter.as_ref().is_some_and(|filter| !self.row(filter))
        {
            return None;
        }
        let FunctionArguments::List(list) = &function.args else { return None };
        let mut arguments = Vec::new();
        for argument in &list.args {
            match argument {
                FunctionArg::Unnamed(FunctionArgExpr::Expr(argument)) if self.row(argument) => {
                    arguments.push(argument);
                }
                FunctionArg::Unnamed(FunctionArgExpr::Wildcard) => {}
                _ => return None,
            }
        }
        if !list.clauses.is_empty() {
            return None;
        }
        let call = self.context.call(expression).ok()??;
        let CallResolution::Selected(selected) = call.resolution() else { return None };
        let called = selected.function();
        if called.target_name().schema() != Some("pg_catalog")
            || called.kind(self.database).ok()? != FunctionKind::Aggregate
        {
            return None;
        }
        match called.name() {
            "bool_or" => Some(Rise::Truth),
            "count" => Some(Rise::Number(Floor::AtLeast(0))),
            "max" => {
                match arguments.as_slice() {
                    [argument] => Some(Rise::Number(Floor::of(floor(argument, select, with)))),
                    _ => None,
                }
            }
            _ => None,
        }
    }
}

/// Whether `query` keeps every row its body yields, with no `LIMIT`,
/// `OFFSET`, `FETCH` or clause of another dialect.
fn unbounded(query: &Query) -> bool {
    query.limit_clause.is_none()
        && query.fetch.is_none()
        && query.for_clause.is_none()
        && query.settings.is_none()
        && query.format_clause.is_none()
        && query.pipe_operators.is_empty()
}

/// The bound below which `value`, aggregated over the rows of `select`
/// under `with`, never falls. A literal is its own bound, and so is the
/// literal the first arm of a recursive `WITH` item selects in the column
/// `value` reads when the recursive arm adds a literal no less than zero to
/// that same column.
fn floor(value: &Expr, select: &Select, with: Option<&With>) -> Option<i64> {
    if let Some(literal) = integer(value) {
        return Some(literal);
    }
    let Expr::CompoundIdentifier(parts) = unnested(value) else { return None };
    let [relation, column] = parts.as_slice() else { return None };
    let item = named_relation(&select.from, relation)?;
    let item = with?.cte_tables.iter().find(|candidate| same(&candidate.alias.name, item))?;
    let position = item.alias.columns.iter().position(|defined| same(&defined.name, column))?;
    let output = |select| projected(select, position);
    if item.query.with.is_some() {
        return None;
    }
    match item.query.body.as_ref() {
        SetExpr::Select(only) => integer(output(only)?),
        SetExpr::SetOperation { op: SetOperator::Union, left, right, .. } => {
            let (SetExpr::Select(first), SetExpr::Select(recursive)) =
                (left.as_ref(), right.as_ref())
            else {
                return None;
            };
            let start = integer(output(first)?)?;
            let Expr::BinaryOp { left, op: BinaryOperator::Plus, right } =
                unnested(output(recursive)?)
            else {
                return None;
            };
            let (carried, step) = match (integer(left), integer(right)) {
                (None, Some(step)) => (left, step),
                (Some(step), None) => (right, step),
                _ => return None,
            };
            let Expr::CompoundIdentifier(carried) = unnested(carried) else { return None };
            let [from, carried] = carried.as_slice() else { return None };
            let source = named_relation(&recursive.from, from)?;
            (step >= 0 && same(source, &item.alias.name) && same(carried, column)).then_some(start)
        }
        _ => None,
    }
}

/// The expression `select` outputs at `position`.
fn projected(select: &Select, position: usize) -> Option<&Expr> {
    match select.projection.get(position)? {
        SelectItem::UnnamedExpr(expression)
        | SelectItem::ExprWithAlias { expr: expression, .. } => Some(expression),
        _ => None,
    }
}

/// The name of the relation `from` reads by plain name under `name`, its
/// alias or its own one-part name.
fn named_relation<'f>(from: &'f [TableWithJoins], name: &Ident) -> Option<&'f Ident> {
    from.iter()
        .flat_map(|from| {
            core::iter::once(&from.relation).chain(from.joins.iter().map(|join| &join.relation))
        })
        .find_map(|factor| {
            let TableFactor::Table { name: relation, alias, args: None, .. } = factor else {
                return None;
            };
            let [part] = relation.0.as_slice() else { return None };
            let relation = part.as_ident()?;
            match alias {
                Some(alias) if alias.columns.is_empty() => {
                    same(&alias.name, name).then_some(relation)
                }
                Some(_) => None,
                None => same(relation, name).then_some(relation),
            }
        })
}

/// Whether `left` and `right` name alike, as PostgreSQL folds an unquoted
/// name.
fn same(left: &Ident, right: &Ident) -> bool {
    match (left.quote_style, right.quote_style) {
        (None, None) => left.value.eq_ignore_ascii_case(&right.value),
        (None, Some(_)) => left.value.to_ascii_lowercase() == right.value,
        (Some(_), None) => left.value == right.value.to_ascii_lowercase(),
        (Some(_), Some(_)) => left.value == right.value,
    }
}

/// The integer `expression` writes as a literal, a negated one included.
fn integer(expression: &Expr) -> Option<i64> {
    match unnested(expression) {
        Expr::Value(value) => {
            match &value.value {
                Value::Number(digits, _) => digits.parse().ok(),
                _ => None,
            }
        }
        Expr::UnaryOp { op: UnaryOperator::Minus, expr } => integer(expr)?.checked_neg(),
        _ => None,
    }
}

/// `expression` without the parentheses around it.
fn unnested(mut expression: &Expr) -> &Expr {
    while let Expr::Nested(inner) = expression {
        expression = inner;
    }
    expression
}
