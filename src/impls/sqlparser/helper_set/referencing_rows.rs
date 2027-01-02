//! The rows of another table an arm keeps its rows by, named through `IN
//! (SELECT ...)` or `EXISTS (SELECT ...)` rather than joined.

use alloc::{boxed::Box, vec::Vec};

use sqlparser::ast::{
    BinaryOperator, Expr, InTarget, Join, JoinConstraint, JoinOperator, Select, SelectItem,
    SetExpr, TableFactor,
};
use sqlparser_expr_eval::syntax::unnest;

use super::{
    ArmTable, Reader, Scope, Tested, conjoined, conjunction, correlation, plain_query,
    plain_select, plain_table, tested_rows,
};
use crate::{
    errors::HelperSetError,
    traits::{DatabaseLike, Relation},
};

impl<'db, DB: DatabaseLike> Reader<'db, DB> {
    /// `select`, an arm reading `table`, with the first conjunct of its
    /// condition written `EXISTS (SELECT 1 FROM <joined> [<alias>] WHERE
    /// <correlations> [AND <conditions>])`, each correlation equating a
    /// column of `<joined>` with one of `table`, rewritten as `JOIN <joined>
    /// [<alias>] ON <correlations>`, its conditions in the place of the
    /// conjunct, which keeps the same set of rows. Refused where the arm
    /// names a column of `<joined>` outside the subquery, where the name
    /// stands for something else the join would hide. `None` where no
    /// conjunct is so written.
    pub(super) fn existing_join(
        &self,
        scope: &Scope<'db, DB>,
        select: &Select,
        table: &ArmTable<'_, 'db, DB>,
    ) -> Result<Option<Select>, HelperSetError> {
        let ([from], Some(selection)) = (select.from.as_slice(), &select.selection) else {
            return Ok(None);
        };
        let mut conjuncts = Vec::new();
        conjunction(selection, &mut conjuncts);
        for (position, conjunct) in conjuncts.iter().enumerate() {
            let Expr::Exists { subquery, negated: false } = conjunct else { continue };
            let Some(Tested { relation, selection, reads_every_column, .. }) =
                tested_rows(subquery)
            else {
                continue;
            };
            let Some((name, _)) = plain_table(relation) else { continue };
            if scope.item_named(name).is_some()
                || !matches!(self.relation(scope, name)?, Some(Relation::Table(_)))
            {
                continue;
            }
            let refuse = || scope.irreducible(conjunct);
            let joined = self.arm_table(scope, relation, true, refuse)?;
            let mut tested = Vec::new();
            conjunction(selection, &mut tested);
            let (correlations, conditions): (Vec<&Expr>, Vec<&Expr>) =
                tested.into_iter().partition(|term| correlation(table, &joined, term).is_some());
            let Some(on) = conjoined(correlations.into_iter()) else { continue };
            let (before, after) = conjuncts.split_at(position);
            let others = before.iter().chain(after.iter().skip(1)).copied();
            let mut arm = Select { selection: conjoined(others.clone()), ..select.clone() };
            if !joined.columns_read(&arm).is_empty() {
                return Err(refuse());
            }
            if reads_every_column {
                self.require_select(scope, joined.table, || joined.columns.clone())?;
            }
            let mut from = from.clone();
            from.joins.push(inner_join(relation, on));
            arm.from = Vec::from([from]);
            arm.selection = conjoined(others.chain(conditions));
            return Ok(Some(arm));
        }
        Ok(None)
    }
}

/// `JOIN <relation> ON <on>`.
fn inner_join(relation: &TableFactor, on: Expr) -> Join {
    Join {
        relation: relation.clone(),
        global: false,
        join_operator: JoinOperator::Join(JoinConstraint::On(on)),
    }
}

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
    Some((inner_join(&inner_from.relation, on), conditions))
}
