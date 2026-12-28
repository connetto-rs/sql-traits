//! Refuses a column, a field, a relation or a window that reaches nothing, as
//! PostgreSQL refuses one when the statement storing it runs, in the query of
//! a view or of `CREATE TABLE … AS`, an index expression or predicate, a
//! trigger's `WHEN` condition, a policy's clauses, a function's parameter
//! defaults and bound body and a rule. A check constraint and a generated
//! column read their table's columns through
//! [`columns_in_expression`](crate::utils::columns_in_expression::columns_in_expression)
//! instead.

use alloc::vec::Vec;
use core::ops::ControlFlow;

use sqlparser::ast::{
    AccessExpr, CreateFunction, CreateFunctionBody, CreateRule, CreateTable, DataType, Expr, Ident,
    ObjectName, ObjectNamePart, Query, SelectItem, Statement, TableAlias, TableFactor,
    TableWithJoins, Visitor,
};

use super::{
    ParserDB, ParserDBBuilder, case_idents_match,
    function_bodies::{wrapping_from, wrapping_query, wrapping_select},
    rules::action_statements,
    view_rewrites, views,
};
use crate::{
    errors::{ColumnReference, Error},
    impls::{
        SqlparserDialect,
        dql::{
            definition_graph::reference_sites::{
                first_unknown_name, first_unknown_name_in, is_system_column,
            },
            scoped_roots::{NameScope, ScopedRoot},
        },
    },
    structs::{ExpressionContext, ExpressionScope, TableAttribute, TargetName},
    traits::{DatabaseLike, RuleLike},
    utils::{
        call_typing::{reached_by_name, takes_row},
        columns_in_expression::visit_columns,
        object_name::{RoutinePath, target_name_of_object_name},
        walk::{Walk, walk, walk_expressions},
    },
};

/// Whether `builder` models PostgreSQL, the engine whose refusal this is.
fn postgres(builder: &ParserDBBuilder) -> bool {
    matches!(builder.dialect().variant(), SqlparserDialect::PostgreSql)
}

/// Whether `expression` reads a field after a dot.
fn reads_field(expression: &Expr) -> bool {
    matches!(expression, Expr::CompoundFieldAccess { access_chain, .. }
        if access_chain.iter().any(|access| matches!(access, AccessExpr::Dot(_))))
}

/// Breaks on the first node whose columns only the types and functions of
/// the catalog tell.
struct ReadsTypes;

impl Visitor for ReadsTypes {
    type Break = ();

    fn pre_visit_table_factor(&mut self, factor: &TableFactor) -> ControlFlow<()> {
        match factor {
            TableFactor::Table { args: Some(_), .. } | TableFactor::Function { .. } => {
                ControlFlow::Break(())
            }
            _ => ControlFlow::Continue(()),
        }
    }

    fn pre_visit_expr(&mut self, expression: &Expr) -> ControlFlow<()> {
        if reads_field(expression) { ControlFlow::Break(()) } else { ControlFlow::Continue(()) }
    }
}

/// Refuses the first field `node`, which `context` types, reads after a dot
/// from a value without it.
///
/// # Errors
///
/// Returns [`Error::UnknownColumn`] naming the field, and the lookup errors
/// typing the value before it runs into.
pub(super) fn refuse_fields<N: Walk + ?Sized>(
    context: &ExpressionContext<'_, '_, ParserDB>,
    node: &N,
) -> Result<(), Error> {
    let refused = walk_expressions(node, |expression| {
        let Expr::CompoundFieldAccess { root, access_chain } = expression else {
            return ControlFlow::Continue(());
        };
        match context.unknown_field(root, access_chain) {
            Ok(None) => ControlFlow::Continue(()),
            Ok(Some(reference)) => ControlFlow::Break(Error::UnknownColumn { reference }),
            Err(error) => ControlFlow::Break(error.into()),
        }
    });
    match refused {
        ControlFlow::Break(error) => Err(error),
        ControlFlow::Continue(()) => Ok(()),
    }
}

/// Refuses the first field `expression`, which a constraint of `table` holds,
/// reads after a dot from a value without it.
///
/// # Errors
///
/// Returns the errors [`refuse_fields`] returns.
pub(super) fn refuse_fields_in_constraint(
    builder: &ParserDBBuilder,
    table: &CreateTable,
    expression: &Expr,
) -> Result<(), Error> {
    if !postgres(builder) || walk(expression, &mut ReadsTypes).is_continue() {
        return Ok(());
    }
    let typed = builder.typed_relations_database(&[], TableAttribute::table);
    let case = builder.identifier_case();
    let context =
        ExpressionContext::for_declared_columns(expression, &table.columns, &typed, case)?;
    refuse_fields(&context, expression)
}

/// Refuses the first field `check`, a check of a domain over `data_type`,
/// reads after a dot from a value without it.
///
/// # Errors
///
/// Returns the errors [`refuse_fields`] returns.
pub(super) fn refuse_fields_in_domain_check(
    builder: &ParserDBBuilder,
    data_type: &DataType,
    check: &Expr,
) -> Result<(), Error> {
    if !postgres(builder) || walk(check, &mut ReadsTypes).is_continue() {
        return Ok(());
    }
    let typed = builder.typed_relations_database(&[], TableAttribute::table);
    let scope = ExpressionScope::DomainValue(data_type);
    let context =
        ExpressionContext::for_expression(check, &scope, &typed, builder.identifier_case())?;
    refuse_fields(&context, check)
}

/// Refuses the first column `expression`, which a constraint of `table`
/// holds, reads that the table does not hold. The name of the table itself
/// reads its whole row.
///
/// # Errors
///
/// Returns [`Error::UnknownColumn`] for a missing column and
/// [`Error::ForeignColumnReference`] for one of another relation.
pub(super) fn refuse_columns_in_constraint(
    builder: &ParserDBBuilder,
    table: &CreateTable,
    expression: &Expr,
) -> Result<(), Error> {
    let case = builder.identifier_case();
    let target = target_name_of_object_name(&table.name);
    visit_columns(
        expression,
        builder.catalog_name(),
        &target,
        case,
        builder.dialect().variant(),
        |name| {
            table.columns.iter().any(|column| case_idents_match(&column.name, name, case))
                || is_system_column(name)
                || case.identifiers_match(
                    target.name(),
                    target.name_is_quoted(),
                    &name.value,
                    name.quote_style.is_some(),
                )
        },
    )
}

/// The refusal of `expression` in the check of a domain when it is a column
/// reference other than `VALUE`, the one name such a check reads.
pub(super) fn unknown_in_domain_check(
    builder: &ParserDBBuilder,
    expression: &Expr,
) -> Option<Error> {
    let parts = match expression {
        Expr::Identifier(name) => {
            let value = builder.identifier_case().identifiers_match(
                "value",
                false,
                &name.value,
                name.quote_style.is_some(),
            );
            if value {
                return None;
            }
            core::slice::from_ref(name)
        }
        Expr::CompoundIdentifier(parts) => parts,
        _ => return None,
    };
    Some(Error::UnknownColumn {
        reference: ColumnReference::unresolved(
            builder.dialect().variant(),
            parts,
            builder.catalog_name(),
            false,
            false,
        ),
    })
}

/// Refuses the first name of `query`, a definition whose names are bound,
/// that reaches nothing in the relations it reads.
///
/// # Errors
///
/// Returns [`Error::UnknownColumn`], [`Error::UnknownWindow`] or
/// [`Error::LockedRelationNotInFrom`] naming what reaches nothing.
pub(super) fn refuse_in_query(builder: &ParserDBBuilder, query: &Query) -> Result<(), Error> {
    if !postgres(builder) {
        return Ok(());
    }
    let reads_types = walk(query, &mut ReadsTypes).is_break();
    let read = if reads_types {
        view_rewrites::typed_catalog(builder, query)
    } else {
        view_rewrites::catalog(builder, core::iter::once(query))
    };
    let case = builder.identifier_case();
    let applies = |table: Option<&CreateTable>, name: &Ident| {
        applies(&view_rewrites::typed_catalog(builder, query), table, name)
    };
    if let Some(refused) = first_unknown_name(query, &read, case, &applies) {
        return Err(refused);
    }
    if reads_types {
        refuse_fields(&ExpressionContext::new(query, &read, case)?, query)
    } else {
        Ok(())
    }
}

/// Refuses the first name of `expressions` that reaches nothing, each read as
/// an output of a query over the relation `relation` binds to, once under
/// each of `aliases`, its own name for `None`.
///
/// # Errors
///
/// Returns the errors [`refuse_in_query`] returns, and the refusals of
/// [`views::bind_definition`] for a subquery.
pub(super) fn refuse_in_expressions<'e>(
    builder: &ParserDBBuilder,
    relation: &ObjectName,
    aliases: &[Option<&str>],
    expressions: impl IntoIterator<Item = &'e Expr>,
) -> Result<(), Error> {
    if !postgres(builder) {
        return Ok(());
    }
    let projection: Vec<SelectItem> = expressions
        .into_iter()
        .map(|expression| SelectItem::UnnamedExpr(expression.clone()))
        .collect();
    if projection.is_empty() {
        return Ok(());
    }
    let from: Vec<TableWithJoins> = aliases
        .iter()
        .map(|alias| {
            wrapping_from(
                relation.clone(),
                alias.map(|alias| {
                    TableAlias {
                        explicit: true,
                        name: Ident::new(alias),
                        columns: Vec::new(),
                        at: None,
                    }
                }),
            )
        })
        .collect();
    let mut query = wrapping_query(wrapping_select(projection, from, None));
    views::bind_definition(builder, &mut query)?;
    refuse_in_query(builder, &query)
}

/// The name of the function or rule a statement stores, whose names
/// PostgreSQL resolves then.
pub(super) enum StoredBody {
    /// A function or a procedure.
    Function(Ident),
    /// A rule.
    Rule(Ident),
}

impl StoredBody {
    /// What `statement` stores, `None` when it stores no function or rule or
    /// a function with no default and no body bound at creation.
    pub(super) fn of(statement: &Statement) -> Option<Self> {
        let name = match statement {
            Statement::CreateRule(rule) => return Some(Self::Rule(rule.name.clone())),
            Statement::CreateFunction(function) if holds_bound_names(function) => &function.name,
            Statement::CreateProcedure { name, .. } => name,
            _ => return None,
        };
        name.0.last().and_then(ObjectNamePart::as_ident).cloned().map(Self::Function)
    }
}

/// Whether PostgreSQL resolves a name of `function` when it is created.
fn holds_bound_names(function: &CreateFunction) -> bool {
    parameter_defaults(function).next().is_some()
        || matches!(
            function.function_body,
            Some(CreateFunctionBody::Return(_) | CreateFunctionBody::BeginAtomic(_))
        )
}

/// The defaults of the parameters of `function`.
fn parameter_defaults(function: &CreateFunction) -> impl Iterator<Item = &Expr> {
    function.args.iter().flatten().filter_map(|argument| argument.default_expr.as_ref())
}

/// Refuses the first name of the function or rule `body` that reaches
/// nothing in `database`, the catalog its statement left.
///
/// # Errors
///
/// Returns [`Error::UnknownColumn`], [`Error::UnknownWindow`],
/// [`Error::LockedRelationNotInFrom`] or
/// [`LookupError::ColumnNotFound`](crate::errors::LookupError::ColumnNotFound)
/// naming what reaches nothing, and the refusal of a call in a parameter's
/// default.
pub(super) fn refuse_in_body(
    builder: &ParserDBBuilder,
    body: &StoredBody,
    database: &ParserDB,
) -> Result<(), Error> {
    let case = builder.identifier_case();
    match body {
        StoredBody::Function(name) => {
            for position in builder.functions().journaled_positions() {
                let (function, _) = &builder.functions()[position];
                let stored = function.name.0.last().and_then(ObjectNamePart::as_ident);
                if stored.is_some_and(|stored| case_idents_match(stored, name, case)) {
                    refuse_in_function(builder, function, database)?;
                }
            }
        }
        StoredBody::Rule(name) => {
            for position in builder.rules().journaled_positions() {
                let (rule, _) = &builder.rules()[position];
                if case_idents_match(&rule.name, name, case) {
                    refuse_in_rule(rule, database)?;
                }
            }
        }
    }
    Ok(())
}

/// Refuses the first name of `function` that reaches nothing, its defaults
/// before its body.
///
/// # Errors
///
/// Returns the errors [`refuse_in_body`] returns.
fn refuse_in_function(
    builder: &ParserDBBuilder,
    function: &CreateFunction,
    database: &ParserDB,
) -> Result<(), Error> {
    for default in parameter_defaults(function) {
        let scope = NameScope::Expression(ExpressionScope::Empty);
        refuse_in_root(ScopedRoot::Expression(default), &scope, database)?;
        builder.refuse_calls_in_default(default, database)?;
    }
    let scope = NameScope::Expression(ExpressionScope::FunctionBody(function));
    match &function.function_body {
        Some(CreateFunctionBody::Return(expression)) => {
            refuse_in_root(ScopedRoot::Expression(expression), &scope, database)
        }
        Some(CreateFunctionBody::BeginAtomic(block)) => {
            block.statements.iter().try_for_each(|statement| {
                refuse_in_root(ScopedRoot::Statement(statement), &scope, database)
            })
        }
        _ => Ok(()),
    }
}

/// Refuses the first name of `rule` that reaches nothing, its condition
/// before its actions.
///
/// # Errors
///
/// Returns the errors [`refuse_in_body`] returns.
fn refuse_in_rule(rule: &CreateRule, database: &ParserDB) -> Result<(), Error> {
    let relation = rule.relation(database)?;
    if let Some(condition) = &rule.condition {
        let scope = NameScope::Rule { relation, action: false };
        refuse_in_root(ScopedRoot::Expression(condition), &scope, database)?;
    }
    let scope = NameScope::Rule { relation, action: true };
    action_statements(&rule.action)
        .iter()
        .try_for_each(|action| refuse_in_root(ScopedRoot::Statement(action), &scope, database))
}

/// Refuses the first name of `root` that reaches nothing under `scope`.
///
/// # Errors
///
/// Returns the errors [`refuse_in_body`] returns for a name.
fn refuse_in_root(
    root: ScopedRoot<'_>,
    scope: &NameScope<'_, '_, ParserDB>,
    database: &ParserDB,
) -> Result<(), Error> {
    let case = database.identifier_case();
    let applies = |table: Option<&CreateTable>, name: &Ident| applies(database, table, name);
    first_unknown_name_in(root, scope, database, case, &applies).map_or(Ok(()), Err)
}

/// Whether a function or cast of `database` named `name` applies to a row of
/// `table`, `None` for a row a query builds.
fn applies(database: &ParserDB, table: Option<&CreateTable>, name: &Ident) -> bool {
    let target = TargetName::new(&name.value, name.quote_style.is_some());
    let case = database.identifier_case();
    let reached = reached_by_name(database, &target, &[None], RoutinePath::Database, case);
    takes_row(database, &reached, table, &target)
}
