//! Rows of other tables a write policy finds among those the writer's own
//! `SELECT` policies show, through a membership `key IN (SELECT t.key FROM t)`
//! PostgreSQL evaluates as the writing role.

use alloc::{borrow::Cow, boxed::Box, vec, vec::Vec};
use core::{convert::Infallible, ops::ControlFlow, ptr};

use sqlparser::ast::{
    BinaryOperator, Expr, InTarget, Query, SelectItem, SetExpr, TableFactor, Value,
};
use sqlparser_expr_eval::{predicate::is_column, syntax::unnest};

use super::{
    identity::{same_identity, stored_name},
    keys::equality_keys,
    record::{Facts, Row, gate_facts},
    writes::{OwnerEffects, changes_columns, deletes_rows, table_family},
};
use crate::{
    errors::LookupError,
    structs::{ActingRole, Deployment, RowStatement},
    traits::{ColumnLike, DatabaseLike, Relation, TableLike},
    utils::{
        identifier_resolution::normalize_identifier, object_name::resolve_relation_object_name,
        walk::walk_expressions,
    },
};

/// The row of `table` a fact of the trigger's `row` found through the
/// writer's `SELECT` policies of `table`, which met each of `conditions` as
/// the writer when the fact held. A unique key of `table` among the
/// columns of `key` picks it out, no write the role reaches changes the
/// key, and none changes a column a kept condition reads.
pub(super) struct Credit<'a, DB: DatabaseLike> {
    /// The row of the firing whose fields name the credited row.
    pub(super) row: Row,
    /// The table holding the credited row.
    pub(super) table: &'a DB::Table,
    /// The stored name of each field of `row` with the column of `table`
    /// the membership holds equal to it.
    pub(super) key: Vec<(Cow<'a, str>, &'a DB::Column)>,
    /// The restrictive terms of each `SELECT` gate of `table` for the role
    /// and the `OR` of its permissive ones, each kept when no write the role
    /// reaches changes a column it reads.
    pub(super) conditions: Facts<'a>,
    /// The `AND` of the conditions the role's insert policies of `table` hold
    /// of a row it inserts, `TRUE` for none, when a write it reaches may
    /// delete the credited row and the role may insert another holding its
    /// key.
    pub(super) reinserted: Option<Expr>,
}

impl<'a, DB: DatabaseLike> Credit<'a, DB> {
    /// The credit `condition`, a fact of `row` that write policies of `host`
    /// for `role` hold, gives, when it is a membership of the row's columns
    /// in a subquery projecting a unique key of one other row-secured table
    /// its `FROM` reads alone. `relatives` holds `host` and its partition and
    /// inheritance relatives.
    pub(super) fn of(
        database: &'a DB,
        deployment: &Deployment,
        host: &'a DB::Table,
        relatives: &[&'a DB::Table],
        role: ActingRole<'a, DB::Role>,
        row: Row,
        condition: &'a Expr,
    ) -> Result<Option<Self>, LookupError> {
        let Expr::In { expr, target: InTarget::Subquery(query), negated: false, .. } =
            unnest(condition)
        else {
            return Ok(None);
        };
        let fields = match unnest(expr) {
            Expr::Tuple(fields) => fields.iter().collect(),
            field => vec![field],
        };
        let Some((table, projected)) = projected_columns(database, query)? else {
            return Ok(None);
        };
        if fields.len() != projected.len()
            || relatives.iter().any(|relative| ptr::eq(*relative, table))
            || table_family(database, &table)?.len() > 1
        {
            return Ok(None);
        }
        let mut key = Vec::with_capacity(fields.len());
        for (field, column) in fields.into_iter().zip(&projected) {
            let Some(name) = stored_name(field).filter(|_| is_column(field)) else {
                return Ok(None);
            };
            let Some(field) =
                host.columns(database)?.find(|held| held.stored_column_name() == name)
            else {
                return Ok(None);
            };
            if !same_identity(database, field, column)? {
                return Ok(None);
            }
            key.push((field.stored_column_name(), *column));
        }
        if !equality_keys(database, table)?.iter().any(|unique| {
            unique.iter().all(|column| projected.iter().any(|held| ptr::eq(*held, *column)))
        }) {
            return Ok(None);
        }
        if changes_columns(database, deployment, table, &projected, role, &mut Vec::new())? {
            return Ok(None);
        }
        let (new, old) = gate_facts(database, table, RowStatement::Select, role)?;
        let columns: Vec<&'a DB::Column> = table.columns(database)?.collect();
        let mut conditions: Facts<'a> = Vec::new();
        for condition in new.into_iter().chain(old) {
            let mut read: Vec<&'a DB::Column> = Vec::new();
            match walk_expressions(condition.as_ref(), |reference| {
                if is_column(reference)
                    && let Some(name) = stored_name(reference)
                    && let Some(&column) =
                        columns.iter().find(|column| column.stored_column_name() == name)
                    && !read.iter().any(|held| ptr::eq(*held, column))
                {
                    read.push(column);
                }
                ControlFlow::<Infallible>::Continue(())
            }) {
                ControlFlow::Continue(()) => {}
                ControlFlow::Break(never) => match never {},
            }
            if !changes_columns(database, deployment, table, &read, role, &mut Vec::new())? {
                conditions.push(condition);
            }
        }
        if conditions.is_empty() {
            return Ok(None);
        }
        let reinserted = if deletes_rows(database, deployment, table, role, &mut Vec::new())? {
            if OwnerEffects::of(database, deployment, table, role)?.inserts {
                return Ok(None);
            }
            if table.privileges(role, database)?.insert.on_any_column() {
                let (inserted, _) =
                    gate_facts(database, table, RowStatement::Insert { returning: false }, role)?;
                Some(
                    inserted
                        .into_iter()
                        .map(Cow::into_owned)
                        .reduce(|left, right| {
                            Expr::BinaryOp {
                                left: Box::new(left),
                                op: BinaryOperator::And,
                                right: Box::new(right),
                            }
                        })
                        .unwrap_or(Expr::Value(Value::Boolean(true).into())),
                )
            } else {
                None
            }
        } else {
            None
        };
        Ok(Some(Self { row, table, key, conditions, reinserted }))
    }
}

/// A table with the columns of it a `SELECT` projects, in order.
type Projection<'a, DB> = (&'a <DB as DatabaseLike>::Table, Vec<&'a <DB as DatabaseLike>::Column>);

/// The table the plain `SELECT` of `query` reads alone, its `FROM` naming it
/// once with no join, a call or column aliases, and the column of it each
/// output column of the `SELECT` names, bare or qualified by the name the
/// `FROM` gives it.
fn projected_columns<'a, DB: DatabaseLike>(
    database: &'a DB,
    query: &Query,
) -> Result<Option<Projection<'a, DB>>, LookupError> {
    let SetExpr::Select(select) = query.body.as_ref() else {
        return Ok(None);
    };
    let ([from], None) = (select.from.as_slice(), &query.with) else {
        return Ok(None);
    };
    let TableFactor::Table { name, alias, args: None, .. } = &from.relation else {
        return Ok(None);
    };
    if !from.joins.is_empty() || alias.as_ref().is_some_and(|alias| !alias.columns.is_empty()) {
        return Ok(None);
    }
    let Some(Relation::Table(table)) =
        resolve_relation_object_name(name, database, database.identifier_case())?
    else {
        return Ok(None);
    };
    let qualifier = match alias {
        Some(alias) => normalize_identifier(&alias.name.value, alias.name.quote_style.is_some()),
        None => normalize_identifier(table.table_name(), table.table_name_is_quoted()),
    };
    let mut columns = Vec::with_capacity(select.projection.len());
    for item in &select.projection {
        let (SelectItem::UnnamedExpr(expression)
        | SelectItem::ExprWithAlias { expr: expression, .. }) = item
        else {
            return Ok(None);
        };
        let in_scope = match unnest(expression) {
            Expr::Identifier(_) => true,
            Expr::CompoundIdentifier(parts) => {
                matches!(parts.as_slice(), [named, _]
                    if normalize_identifier(&named.value, named.quote_style.is_some()) == qualifier)
            }
            _ => false,
        };
        let Some(name) = stored_name(expression).filter(|_| in_scope) else {
            return Ok(None);
        };
        let Some(column) = table.columns(database)?.find(|held| held.stored_column_name() == name)
        else {
            return Ok(None);
        };
        columns.push(column);
    }
    Ok(Some((table, columns)))
}
