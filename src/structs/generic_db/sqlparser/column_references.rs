//! Refuses a column, a relation or a window that reaches nothing, as
//! PostgreSQL refuses one when the statement storing it runs, in the query of
//! a view or of `CREATE TABLE … AS`, an index expression or predicate, a
//! trigger's `WHEN` condition and a policy's clauses. A check constraint and a
//! generated column read their table's columns through
//! [`columns_in_expression`](crate::utils::columns_in_expression::columns_in_expression)
//! instead.

use alloc::vec::Vec;
use core::ops::ControlFlow;

use sqlparser::ast::{
    CreateTable, Expr, Ident, ObjectName, Query, SelectItem, TableAlias, TableFactor,
    TableWithJoins, Visitor,
};

use super::{
    ParserDBBuilder,
    function_bodies::{wrapping_from, wrapping_query, wrapping_select},
    view_rewrites, views,
};
use crate::{
    errors::Error,
    impls::{SqlparserDialect, dql::definition_graph::reference_sites::first_unknown_name},
    structs::TargetName,
    utils::{
        call_typing::{reached_by_name, takes_row},
        object_name::RoutinePath,
        walk::walk,
    },
};

/// Whether `builder` models PostgreSQL, the engine whose refusal this is.
fn postgres(builder: &ParserDBBuilder) -> bool {
    matches!(builder.dialect().variant(), SqlparserDialect::PostgreSql)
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
    let read = if walk(query, &mut ReadsTypes).is_break() {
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
    first_unknown_name(query, &read, case, &applies).map_or(Ok(()), Err)
}

/// Refuses the first name of `expressions` that reaches nothing, each read as
/// an output of a query over the relation `relation` binds to, once under
/// each of `aliases`, its own name for `None`.
///
/// # Errors
///
/// Returns the errors [`refuse_in_query`] returns.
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
    views::bind_definition(builder, &mut query);
    refuse_in_query(builder, &query)
}
