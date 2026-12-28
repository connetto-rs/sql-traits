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
    AccessExpr, CreateTable, DataType, Expr, Ident, ObjectName, Query, SelectItem, TableAlias,
    TableFactor, TableWithJoins, Visitor,
};

use super::{
    ParserDB, ParserDBBuilder, case_idents_match,
    function_bodies::{wrapping_from, wrapping_query, wrapping_select},
    view_rewrites, views,
};
use crate::{
    errors::{ColumnReference, Error},
    impls::{
        SqlparserDialect,
        dql::definition_graph::reference_sites::{first_unknown_name, is_system_column},
    },
    structs::{ExpressionContext, ExpressionScope, TableAttribute, TargetName},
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
