//! Rows of other tables a policy finds among those the role's own `SELECT`
//! policies show, through a membership `key IN (SELECT t.key FROM t)`
//! PostgreSQL evaluates as the role.

use alloc::{borrow::Cow, boxed::Box, vec, vec::Vec};
use core::{convert::Infallible, ops::ControlFlow, ptr};

use sqlparser::ast::{
    BinaryOperator, Expr, InTarget, Query, SelectItem, SetExpr, TableFactor, TableInheritance,
    Value,
};
use sqlparser_expr_eval::{
    predicate::{is_column, limits_nothing},
    syntax::unnest,
};

use super::{
    identity::{same_identity, stored_name},
    keys::{KeyPairs, equality_keys},
    ladders::plain,
    record::{Facts, Row, gate_facts},
    writes::{OwnerEffects, changes_columns, deletes_rows, table_family},
};
use crate::{
    errors::LookupError,
    structs::{ActingRole, Deployment, RowStatement},
    traits::{ColumnLike, DatabaseLike, PolicyLike, Relation, TableLike},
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
        let Some((table, pairs)) = tested_columns(database, host, condition)? else {
            return Ok(None);
        };
        if relatives.iter().any(|relative| ptr::eq(*relative, table))
            || table_family(database, &table)?.len() > 1
        {
            return Ok(None);
        }
        let (key, projected): (Vec<_>, Vec<_>) = pairs
            .into_iter()
            .map(|(field, column)| ((field.stored_column_name(), column), column))
            .unzip();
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

/// A table with the columns of a row tested against columns of it.
type TestedColumns<'a, DB> = (&'a <DB as DatabaseLike>::Table, KeyPairs<'a, DB>);

/// The table the subquery of `condition`, a membership `IN` tests of columns
/// of a row of `host`, reads alone, with each column tested beside the column
/// of the table it is held equal to, when `=` holds between each two only for
/// identical values.
fn tested_columns<'a, DB: DatabaseLike>(
    database: &'a DB,
    host: &'a DB::Table,
    condition: &Expr,
) -> Result<Option<TestedColumns<'a, DB>>, LookupError> {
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
    let mut pairs = Vec::with_capacity(fields.len());
    for (field, column) in fields.into_iter().zip(projected) {
        let Some(name) = stored_name(field).filter(|_| is_column(field)) else {
            return Ok(None);
        };
        let Some(field) = host.columns(database)?.find(|held| held.stored_column_name() == name)
        else {
            return Ok(None);
        };
        if !same_identity(database, field, column)? {
            return Ok(None);
        }
        pairs.push((field, column));
    }
    Ok(Some((table, pairs)))
}

/// A membership of columns of a row in the rows of one table, all those the
/// reading role sees.
pub(super) struct Membership<'a, DB: DatabaseLike> {
    /// The membership as the policy states it.
    pub(super) condition: Expr,
    /// The table the subquery reads every visible row of.
    pub(super) table: &'a DB::Table,
    /// Each column tested with the column of `table` held equal to it.
    pub(super) pairs: KeyPairs<'a, DB>,
}

/// The memberships the policies of `host` state in their `USING` whose
/// subquery yields a row for every row of one table the role sees, so that
/// each holds of a row matching one of those.
pub(super) fn policy_memberships<'a, DB: DatabaseLike>(
    database: &'a DB,
    host: &'a DB::Table,
) -> Result<Vec<Membership<'a, DB>>, LookupError> {
    let mut conditions: Vec<Expr> = Vec::new();
    for policy in host.policies(database)? {
        let Some(using) = policy.using_clause(database)? else {
            continue;
        };
        let _ = walk_expressions(using.expression(), |expression| {
            if matches!(expression, Expr::In { target: InTarget::Subquery(query), negated: false, .. }
                if yields_every_row(query))
                && !conditions.contains(expression)
            {
                conditions.push(expression.clone());
            }
            ControlFlow::<Infallible>::Continue(())
        });
    }
    let mut memberships = Vec::with_capacity(conditions.len());
    for condition in conditions {
        if let Some((table, pairs)) = tested_columns(database, host, &condition)? {
            memberships.push(Membership { condition, table, pairs });
        }
    }
    Ok(memberships)
}

/// Whether `query` yields the values of every row its `FROM` names, those of
/// inheriting tables included, leaving out only repeated ones.
fn yields_every_row(query: &Query) -> bool {
    let SetExpr::Select(select) = query.body.as_ref() else {
        return false;
    };
    limits_nothing(query)
        && query.locks.is_empty()
        && plain(select)
        && select.selection.is_none()
        && select.from.iter().all(|from| {
            matches!(
                from.relation,
                TableFactor::Table {
                    sample: None,
                    inheritance: None | Some(TableInheritance::IncludeDescendants),
                    ..
                }
            )
        })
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
