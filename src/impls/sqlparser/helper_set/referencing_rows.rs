//! The rows of another table an arm keeps its rows by, named through `IN
//! (SELECT ...)` rather than joined.

use alloc::{boxed::Box, vec::Vec};

use sqlparser::ast::{
    BinaryOperator, Expr, InTarget, Join, JoinConstraint, JoinOperator, Select, SelectItem, SetExpr,
};
use sqlparser_expr_eval::syntax::unnest;

use super::{Scope, conjoined, conjunction, plain_query, plain_select, plain_table};
use crate::traits::DatabaseLike;

/// `select` with the first conjunct of its condition written `(<operands>)
/// IN (SELECT <columns> FROM <table> [<alias>] [WHERE <conditions>])`,
/// `<table>` naming no item of the body's `WITH`, rewritten as `JOIN <table>
/// [<alias>] ON <operand> = <column> AND ...`, its conditions in the place of
/// the conjunct. An inner join keeps every row of the arm some row of the
/// table equals, once per such row, and the membership keeps it once, which
/// is the same set of rows. PostgreSQL resolves a bare name in the subquery
/// on `<table>` first, which the join reads as ambiguous where the arm's rows
/// hold it too, and `<alias>` hides an arm's row of its name, which the join
/// refuses as the name written twice. `None` where no conjunct is so written.
pub(super) fn referencing_join<DB: DatabaseLike>(
    scope: &Scope<'_, DB>,
    select: &Select,
) -> Option<Select> {
    let [from] = select.from.as_slice() else { return None };
    let mut conjuncts = Vec::new();
    conjunction(select.selection.as_ref()?, &mut conjuncts);
    let (position, (join, conditions)) = conjuncts
        .iter()
        .enumerate()
        .find_map(|(position, conjunct)| Some((position, referenced_subquery(scope, conjunct)?)))?;
    let (before, after) = conjuncts.split_at(position);
    let terms = before.iter().copied().chain(conditions).chain(after.iter().skip(1).copied());
    let mut from = from.clone();
    from.joins.push(join);
    Some(Select { from: Vec::from([from]), selection: conjoined(terms), ..select.clone() })
}

/// The join `conjunct` writes where it compares its operands with the rows
/// of a table, `(<operands>) IN (SELECT <columns> FROM <table> [WHERE
/// <conditions>])`, beside the conjuncts of its conditions.
fn referenced_subquery<'q, DB: DatabaseLike>(
    scope: &Scope<'_, DB>,
    conjunct: &'q Expr,
) -> Option<(Join, Vec<&'q Expr>)> {
    let Expr::In { expr, target: InTarget::Subquery(query), negated: false, .. } = conjunct else {
        return None;
    };
    let SetExpr::Select(inner) = query.body.as_ref() else { return None };
    if !plain_query(query) || !plain_select(inner) {
        return None;
    }
    let [inner_from] = inner.from.as_slice() else { return None };
    let (name, _) = plain_table(&inner_from.relation)?;
    if !inner_from.joins.is_empty() || scope.item_named(name).is_some() {
        return None;
    }
    let operands = match unnest(expr) {
        Expr::Tuple(operands) => operands.as_slice(),
        operand => core::slice::from_ref(operand),
    };
    if operands.len() != inner.projection.len() {
        return None;
    }
    let mut equalities = Vec::with_capacity(operands.len());
    for (operand, item) in operands.iter().zip(&inner.projection) {
        let (SelectItem::UnnamedExpr(column) | SelectItem::ExprWithAlias { expr: column, .. }) =
            item
        else {
            return None;
        };
        equalities.push(Expr::BinaryOp {
            left: Box::new(operand.clone()),
            op: BinaryOperator::Eq,
            right: Box::new(column.clone()),
        });
    }
    let on = conjoined(equalities.iter())?;
    let mut conditions = Vec::new();
    if let Some(selection) = &inner.selection {
        conjunction(selection, &mut conditions);
    }
    let join = Join {
        relation: inner_from.relation.clone(),
        global: false,
        join_operator: JoinOperator::Join(JoinConstraint::On(on)),
    };
    Some((join, conditions))
}
