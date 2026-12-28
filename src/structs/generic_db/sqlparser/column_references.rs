//! Refuses a column, a field, a relation or a window that reaches nothing, as
//! PostgreSQL refuses one when the statement storing it runs, in the query of
//! a view or of `CREATE TABLE … AS`, an index expression or predicate, a
//! trigger's `WHEN` condition and a policy's clauses. A check constraint and a
//! generated column read their table's columns through
//! [`columns_in_expression`](crate::utils::columns_in_expression::columns_in_expression)
//! instead.

use alloc::vec::Vec;
use core::ops::ControlFlow;

use sqlparser::ast::{
    AccessExpr, CreateTable, Expr, Ident, ObjectName, Query, SelectItem, TableAlias, TableFactor,
    TableWithJoins, Visitor,
};

use super::{
    ParserDB, ParserDBBuilder,
    function_bodies::{wrapping_from, wrapping_query, wrapping_select},
    view_rewrites, views,
};
use crate::{
    errors::Error,
    impls::{SqlparserDialect, dql::definition_graph::reference_sites::first_unknown_name},
    structs::{ExpressionContext, TableAttribute, TargetName},
    utils::{
        call_typing::{reached_by_name, takes_row},
        object_name::RoutinePath,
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

/// Refuses the first field `check`, a check of `table`, reads after a dot
/// from a value without it.
///
/// # Errors
///
/// Returns the errors [`refuse_fields`] returns.
pub(super) fn refuse_fields_in_check(
    builder: &ParserDBBuilder,
    table: &CreateTable,
    check: &Expr,
) -> Result<(), Error> {
    if !postgres(builder) || walk(check, &mut ReadsTypes).is_continue() {
        return Ok(());
    }
    let typed = builder.typed_relations_database(&[], TableAttribute::table);
    let case = builder.identifier_case();
    let context = ExpressionContext::for_declared_columns(check, &table.columns, &typed, case)?;
    refuse_fields(&context, check)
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
        let typed = view_rewrites::typed_catalog(builder, query);
        let target = TargetName::new(&name.value, name.quote_style.is_some());
        let reached = reached_by_name(&typed, &target, &[None], RoutinePath::Database, case);
        takes_row(&typed, &reached, table, &target)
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
