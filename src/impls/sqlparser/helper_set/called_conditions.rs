//! The conditions an arm reading another helper's set or an item of the
//! body's `WITH` sets on the set's rows and on the labels it crosses them
//! with.

use alloc::{vec, vec::Vec};
use core::ops::ControlFlow;

use sqlparser::ast::{
    BinaryOperator, Expr, FunctionArg, FunctionArgExpr, InTarget, Query, Select, SelectItem,
    SetExpr, WildcardAdditionalOptions,
};
use sqlparser_expr_eval::syntax::unnest;
use sqlparser_walk::walk_expressions;

use super::{
    ArmTable, Call, Called, Held, Kept, LabelList, Literal, Named, Operand, Passed, ReadArm,
    Reader, Scope, cap_shape, conjunction, excluded_operands, helper_function, holds_key,
    named_twice, not_exists, plain_query, plain_select, returned_type, same_ident, set_call,
};
use crate::{
    errors::{HelperSetError, LookupError},
    structs::{
        AntiJoin, ArmCondition, CalledArm, Correlation, ExcludedSet, HelperArm, JoinKey, JoinedRow,
        RequestCondition, Restriction, Returned, RowCap, SetCapOperand, SetColumn, TableTest,
    },
    traits::{DatabaseLike, TableLike},
};

/// The row an arm reading a set keeps before it returns it, a row of the set
/// taken with a label of each list it crosses the rows with.
pub(super) struct SetRow<'r, 'q, F> {
    /// The names of the set's columns.
    pub(super) named: &'r Named<'q>,
    pub(super) lists: &'r [LabelList<'q>],
    /// What the arm returns, which names each list where it returns it.
    pub(super) projection: &'r [SelectItem],
    /// Whether the arm returns the set's columns with `*`.
    pub(super) every_column: bool,
    /// The helper the arm calls, none for an item of the body's `WITH`.
    pub(super) callee: Option<F>,
}

impl<F> SetRow<'_, '_, F> {
    /// The column of the row `expression` names, none where it names none or
    /// a name the set and a list both hold.
    fn column(&self, expression: &Expr) -> Option<SetColumn> {
        let set = self.named.position(expression).map(SetColumn::Set);
        let mut naming = self.lists.iter().filter(|list| list.named.position(expression).is_some());
        match (set, naming.next(), naming.next()) {
            (Some(column), None, None) => Some(column),
            (None, Some(list), None) => self
                .projection
                .iter()
                .position(|item| {
                    matches!(
                        item,
                        SelectItem::UnnamedExpr(item) | SelectItem::ExprWithAlias { expr: item, .. }
                            if list.named.position(item).is_some()
                    )
                })
                .map(SetColumn::Labels),
            _ => None,
        }
    }

    /// Whether `expression` is a name a column of the row holds.
    fn names(&self, expression: &Expr) -> bool {
        self.named.position(expression).is_some()
            || self.lists.iter().any(|list| list.named.position(expression).is_some())
    }

    /// Whether `node` names a column of the row anywhere.
    fn named_in(&self, node: &Expr) -> bool {
        walk_expressions(node, |expression| {
            if self.names(expression) { ControlFlow::Break(()) } else { ControlFlow::Continue(()) }
        })
        .is_break()
    }

    /// Whether an argument of `call` names a column of the row, which takes
    /// the name before a parameter does.
    fn named_in_call(&self, call: &Call<'_>) -> bool {
        call.arguments.into_iter().flatten().any(|argument| {
            matches!(
                argument,
                FunctionArg::Unnamed(FunctionArgExpr::Expr(argument)) if self.named_in(argument)
            )
        })
    }

    /// Whether `node`, written in a subquery reading `tested`, names a
    /// column of the row anywhere, a name `tested` holds naming its column.
    fn named_beside<DB: DatabaseLike>(&self, tested: &ArmTable<'_, '_, DB>, node: &Expr) -> bool {
        walk_expressions(node, |expression| {
            if tested.column(expression).is_none() && self.names(expression) {
                ControlFlow::Break(())
            } else {
                ControlFlow::Continue(())
            }
        })
        .is_break()
    }

    /// The equality `conjunct` writes between a column of `tested` and a
    /// column of the row, either way round, the column of the row first. A
    /// name both hold names the column of `tested`, as PostgreSQL resolves
    /// it in the subquery.
    fn correlation<'db, DB: DatabaseLike>(
        &self,
        tested: &ArmTable<'_, 'db, DB>,
        conjunct: &Expr,
    ) -> Option<(SetColumn, &'db DB::Column)> {
        let Expr::BinaryOp { left, op: BinaryOperator::Eq, right } = unnest(conjunct) else {
            return None;
        };
        [(left, right), (right, left)].into_iter().find_map(|(tested_side, row_side)| {
            let tested_column = tested.column(tested_side)?;
            let row_column = self.column(row_side).filter(|_| tested.column(row_side).is_none())?;
            Some((row_column, tested_column))
        })
    }
}

/// A row of another table an arm reading a set tests for, `None` in place of
/// the test where the subquery's conditions keep no row of the table.
enum SetJoin<'db, DB: DatabaseLike> {
    /// `EXISTS (...)`.
    Joined(Option<JoinedRow<'db, DB, SetColumn>>),
    /// `NOT EXISTS (...)`.
    Blocked(Option<AntiJoin<'db, DB, SetColumn>>),
}

/// What the conditions of an arm reading a set hold its rows to.
struct SetConditions<'db, DB: DatabaseLike> {
    kept: Kept<SetColumn>,
    exclusions: Vec<ExcludedSet<'db, DB, SetColumn>>,
    caps: Vec<RowCap<'db, DB, SetCapOperand>>,
    joined_rows: Vec<JoinedRow<'db, DB, SetColumn>>,
    anti_joins: Vec<AntiJoin<'db, DB, SetColumn>>,
    request_conditions: Vec<RequestCondition<'db>>,
    table_tests: Vec<TableTest<'db, DB>>,
}

impl<'db, DB: DatabaseLike> Reader<'db, DB> {
    /// Reads an arm whose `FROM` reads a set, the helper `call` calls or the
    /// item it names, crossed with the lists `row` holds, into `read`, one
    /// arm per disjunct where its condition is an `OR` it reads as no one
    /// condition.
    pub(super) fn set_arm(
        &mut self,
        scope: &Scope<'db, DB>,
        select: &Select,
        call: &Call<'_>,
        row: &SetRow<'_, '_, &'db DB::Function>,
        arity: usize,
        read: &mut Vec<ReadArm<'db, DB>>,
    ) -> Result<(), HelperSetError> {
        // `*` returns the columns of every list crossed as well.
        if (row.every_column && (!row.lists.is_empty() || row.named.columns.len() != arity))
            || named_twice([row.named.qualifier.as_ref()], row.lists)
        {
            return Err(scope.arm_shape(select));
        }
        let disjuncts = Self::disjunct_arms(select, |disjunction| {
            self.reads_set_disjunction(scope, row, disjunction)
        })?;
        if let Some(disjuncts) = disjuncts {
            return self.arms(scope, &disjuncts, arity, read);
        }
        read.push(self.called_arm(scope, select, call, row)?);
        Ok(())
    }

    /// Reads an arm whose `FROM` reads a set, the helper `call` calls or the
    /// item it names, crossed with the lists `row` holds, keeping the rows
    /// its conditions keep.
    fn called_arm(
        &mut self,
        scope: &Scope<'db, DB>,
        select: &Select,
        call: &Call<'_>,
        row: &SetRow<'_, '_, &'db DB::Function>,
    ) -> Result<ReadArm<'db, DB>, HelperSetError> {
        let set_arity = row.named.columns.len();
        let mut returned = if row.every_column {
            (0..set_arity).map(Returned::Read).collect()
        } else {
            self.returned(scope, select, row.lists, |returned| {
                (row.named.position(returned), false)
            })?
        };
        let mut conjuncts = Vec::new();
        if let Some(selection) = &select.selection {
            conjunction(selection, &mut conjuncts);
        }
        if let Some(conjunct) = conjuncts.first() {
            self.require_read(scope, conjunct, ArmCondition::CalledCondition)?;
        }
        let Called { source, set } = self.called_set(scope, select, &[], call, set_arity)?;
        let keyed = match returned[..] {
            [Returned::Read(0)] if set_arity == 1 => set.covered_table(),
            _ => None,
        };
        let keyed = keyed
            .map(|table| {
                Ok::<_, LookupError>((table, table.primary_key_columns(self.database)?.collect()))
            })
            .transpose()?;
        let Some(conditions) = self.set_conditions(scope, select, row, conjuncts)? else {
            return Ok((keyed, Vec::new()));
        };
        let Some(restrictions) = narrowed(conditions.kept, &mut returned) else {
            return Ok((keyed, Vec::new()));
        };
        let arm = CalledArm {
            returned,
            source,
            set,
            restrictions,
            exclusions: conditions.exclusions,
            caps: conditions.caps,
            joined_rows: conditions.joined_rows,
            anti_joins: conditions.anti_joins,
            request_conditions: conditions.request_conditions,
            table_tests: conditions.table_tests,
        };
        Ok((keyed, vec![HelperArm::Called(arm)]))
    }

    /// Whether an arm reading `row` reads `disjunction`, a conjunct joining
    /// terms by `OR`, as one condition, a lifted cap, a condition on the
    /// request alone or a restriction of one column of the row.
    pub(super) fn reads_set_disjunction(
        &self,
        scope: &Scope<'db, DB>,
        row: &SetRow<'_, '_, &'db DB::Function>,
        disjunction: &Expr,
    ) -> Result<bool, HelperSetError> {
        if cap_shape(disjunction).is_some() {
            return Ok(true);
        }
        if !row.named_in(disjunction) && self.request_condition(scope, &[], disjunction)?.is_some()
        {
            return Ok(true);
        }
        Ok(self.set_reduce(scope, row, disjunction)?.is_some())
    }

    /// What `conjuncts` hold the rows of an arm reading `row` to, `None`
    /// where they keep no row. An exclusion of a set holding no arm takes no
    /// row away and is left out, as is an anti-join whose own conditions
    /// keep no blocking row.
    fn set_conditions(
        &mut self,
        scope: &Scope<'db, DB>,
        select: &Select,
        row: &SetRow<'_, '_, &'db DB::Function>,
        conjuncts: Vec<&Expr>,
    ) -> Result<Option<SetConditions<'db, DB>>, HelperSetError> {
        let mut conditions = SetConditions {
            kept: Kept::All,
            exclusions: Vec::new(),
            caps: Vec::new(),
            joined_rows: Vec::new(),
            anti_joins: Vec::new(),
            request_conditions: Vec::new(),
            table_tests: Vec::new(),
        };
        let mut keeps_nothing = false;
        for conjunct in conjuncts {
            if let Some(cap) = self.set_cap(scope, select, row, conjunct)? {
                conditions.caps.push(cap);
                continue;
            }
            if let Some(exclusion) = self.set_exclusion(scope, select, row, conjunct)? {
                // `NOT IN` an empty set holds for every row, `NULL` too.
                if !exclusion.set.arms.is_empty() {
                    conditions.exclusions.push(exclusion);
                }
                continue;
            }
            let tested = exists_test(conjunct);
            if let Some((subquery, exists)) = tested
                && let Some(join) = self.set_join(scope, row, conjunct, subquery, exists)?
            {
                match join {
                    SetJoin::Joined(Some(joined)) => conditions.joined_rows.push(joined),
                    SetJoin::Joined(None) => keeps_nothing = true,
                    SetJoin::Blocked(blocked) => conditions.anti_joins.extend(blocked),
                }
                continue;
            }
            // A test of a table naming no column of the row reads the
            // table's columns alone.
            if (tested.is_some() || !row.named_in(conjunct))
                && let Some(holds) = self.request_conjunct(
                    scope,
                    &[],
                    conjunct,
                    &mut conditions.request_conditions,
                    &mut conditions.table_tests,
                )?
            {
                keeps_nothing |= !holds;
                continue;
            }
            let reduced = self
                .set_reduce(scope, row, conjunct)?
                .ok_or_else(|| scope.irreducible(conjunct))?;
            conditions.kept = conditions.kept.and(reduced);
        }
        Ok((!keeps_nothing).then_some(conditions))
    }

    /// The cap `conjunct` writes on the rows of an arm reading `row`, if it
    /// writes one, read as [`cap`](Self::cap) reads one on a table's row,
    /// each operand a column of the row or a value.
    fn set_cap(
        &mut self,
        scope: &Scope<'db, DB>,
        select: &Select,
        row: &SetRow<'_, '_, &'db DB::Function>,
        conjunct: &Expr,
    ) -> Result<Option<RowCap<'db, DB, SetCapOperand>>, HelperSetError> {
        let Some((lifted, expr, subquery)) = cap_shape(conjunct) else { return Ok(None) };
        // Comparing the rows of a setting names a grantee.
        if self.row_set(scope, subquery)?.is_some() {
            return Ok(None);
        }
        let lift = match lifted {
            Some(lifted) => {
                // A name of the row in the lift is a column, never a setting.
                if row.named_in(lifted) {
                    return Ok(None);
                }
                let Some(lift) = self.unset_setting(scope, None, lifted)? else {
                    return Ok(None);
                };
                Some(lift)
            }
            None => None,
        };
        self.require_read(scope, conjunct, ArmCondition::Cap)?;
        let shape = || scope.arm_shape(select);
        let items = match unnest(expr) {
            Expr::Tuple(items) => items.as_slice(),
            item => core::slice::from_ref(item),
        };
        let call = set_call(subquery, items.len())
            .filter(|call| !row.named_in_call(call))
            .ok_or_else(shape)?;
        let Called { source, set } = self.called_set(scope, select, &[], &call, items.len())?;
        let database = self.database;
        let mut operands = Vec::with_capacity(items.len());
        for (index, item) in items.iter().enumerate() {
            if let Some(column) = row.column(item) {
                operands.push(SetCapOperand::Column(column));
                continue;
            }
            if row.named_in(item) {
                return Err(shape());
            }
            operands.push(match self.operand(scope, None, item)? {
                Operand::Passed(passed) => SetCapOperand::Value(passed.value),
                Operand::CastPassed { passed, cast, .. }
                    if helper_function(&source).is_some_and(|function| {
                        returned_type(function, database, index)
                            .is_some_and(|declared| self.is_declared_type(scope, cast, &declared))
                    }) =>
                {
                    SetCapOperand::Value(passed.value)
                }
                _ => return Err(shape()),
            });
        }
        Ok(Some(RowCap { operands, source, set, lift }))
    }

    /// The exclusion `conjunct` writes on the rows of an arm reading `row`,
    /// if it writes one, read as [`exclusion`](Self::exclusion) reads one on
    /// a table's row.
    fn set_exclusion(
        &mut self,
        scope: &Scope<'db, DB>,
        select: &Select,
        row: &SetRow<'_, '_, &'db DB::Function>,
        conjunct: &Expr,
    ) -> Result<Option<ExcludedSet<'db, DB, SetColumn>>, HelperSetError> {
        let Some((compared, subquery)) = excluded_operands(conjunct) else { return Ok(None) };
        let items = match unnest(compared) {
            Expr::Tuple(items) => items.as_slice(),
            item => core::slice::from_ref(item),
        };
        let Some(columns) = items.iter().map(|item| row.column(item)).collect::<Option<Vec<_>>>()
        else {
            return Ok(None);
        };
        let Some(call) = set_call(subquery, items.len())
            .filter(|call| call.arguments.is_some() || scope.item_named(call.name).is_some())
        else {
            return Ok(None);
        };
        if self.set_elements(scope, subquery)?.is_some() || self.row_set(scope, subquery)?.is_some()
        {
            return Ok(None);
        }
        self.require_read(scope, conjunct, ArmCondition::Exclusion)?;
        if row.named_in_call(&call) {
            return Err(scope.arm_shape(select));
        }
        let Called { source, set } = self.called_set(scope, select, &[], &call, columns.len())?;
        Ok(Some(ExcludedSet { columns, source, set }))
    }

    /// The row of another table `conjunct`, `EXISTS (<subquery>)` where
    /// `exists` holds and `NOT EXISTS` otherwise, tests an arm reading `row`
    /// for, `SELECT 1 FROM <table> WHERE <correlations> [AND <conditions>]`
    /// with at least one correlation (see [`AntiJoin`]). `None` where the
    /// subquery names no column of the row, which makes it a test of the
    /// table alone, or is written in any other shape.
    fn set_join(
        &self,
        scope: &Scope<'db, DB>,
        row: &SetRow<'_, '_, &'db DB::Function>,
        conjunct: &Expr,
        subquery: &Query,
        exists: bool,
    ) -> Result<Option<SetJoin<'db, DB>>, HelperSetError> {
        let database = self.database;
        let shape = || scope.irreducible(conjunct);
        let SetExpr::Select(select) = subquery.body.as_ref() else { return Ok(None) };
        let ([item], [from], Some(selection)) =
            (select.projection.as_slice(), select.from.as_slice(), &select.selection)
        else {
            return Ok(None);
        };
        // `EXISTS` reads no value of a row, but `*` still needs every column.
        let reads_every_column = match item {
            SelectItem::UnnamedExpr(Expr::Value(value)) if Literal::of(&value.value).is_some() => {
                false
            }
            SelectItem::Wildcard(options) if *options == WildcardAdditionalOptions::default() => {
                true
            }
            _ => return Ok(None),
        };
        if !plain_query(subquery) || !plain_select(select) || !from.joins.is_empty() {
            return Ok(None);
        }
        let tested = self.arm_table(scope, &from.relation, true, shape)?;
        // The tested table's name hides the row's, and a bare name of the
        // row's columns then still reads them, as PostgreSQL resolves it.
        let hides_row = core::iter::once(&row.named.qualifier)
            .chain(row.lists.iter().map(|list| &list.named.qualifier))
            .any(|qualifier| same_ident(qualifier, &tested.qualifier));
        if hides_row {
            return Err(shape());
        }
        if !row.named_beside(&tested, selection) {
            return Ok(None);
        }
        let mut conjuncts = Vec::new();
        conjunction(selection, &mut conjuncts);
        let mut columns: Vec<(SetColumn, &'db DB::Column)> = Vec::new();
        let mut filters = Vec::new();
        for conjunct in conjuncts {
            if let Some((row_column, tested_column)) = row.correlation(&tested, conjunct) {
                if !columns.iter().any(|(seen_row, seen_tested)| {
                    *seen_row == row_column && core::ptr::eq(*seen_tested, tested_column)
                }) {
                    columns.push((row_column, tested_column));
                }
            } else if row.named_beside(&tested, conjunct) {
                return Err(scope.irreducible(conjunct));
            } else {
                filters.push(conjunct);
            }
        }
        self.require_select(scope, tested.table, || {
            if reads_every_column { tested.columns.clone() } else { tested.columns_read(select) }
        })?;
        let (kept, time_bounds) = self.filter(scope, &tested, filters)?;
        let restrictions = kept.restrictions();
        if exists {
            return Ok(Some(SetJoin::Joined(restrictions.map(|restrictions| {
                JoinedRow {
                    table: tested.table,
                    key: JoinKey::Columns,
                    columns,
                    restrictions,
                    time_bounds,
                }
            }))));
        }
        let Some(restrictions) = restrictions else { return Ok(Some(SetJoin::Blocked(None))) };
        let correlated: Vec<_> = columns.iter().map(|(_, column)| *column).collect();
        let keyed = holds_key(tested.table, &correlated, database)?;
        let correlations = columns
            .into_iter()
            .map(|(arm_column, blocking_column)| Correlation { blocking_column, arm_column })
            .collect();
        Ok(Some(SetJoin::Blocked(Some(AntiJoin {
            table: tested.table,
            correlations,
            keyed,
            restrictions,
            time_bounds,
        }))))
    }

    /// What `condition` keeps of the rows of an arm reading `row`, `None`
    /// where it reduces to no restriction of the row's columns: `AND` and
    /// `OR` of `<column> = <value>`, `<column> IN (<values>)`, `<column> IS
    /// [NOT] NULL` and constants.
    fn set_reduce(
        &self,
        scope: &Scope<'db, DB>,
        row: &SetRow<'_, '_, &'db DB::Function>,
        condition: &Expr,
    ) -> Result<Option<Kept<SetColumn>>, HelperSetError> {
        let condition = unnest(condition);
        match condition {
            Expr::BinaryOp { left, op: op @ (BinaryOperator::And | BinaryOperator::Or), right } => {
                let (Some(left), Some(right)) =
                    (self.set_reduce(scope, row, left)?, self.set_reduce(scope, row, right)?)
                else {
                    return Ok(None);
                };
                Ok(if *op == BinaryOperator::And { Some(left.and(right)) } else { left.or(right) })
            }
            Expr::BinaryOp { left, op: BinaryOperator::Eq, right } => {
                let (column, compared) = match (row.column(left), row.column(right)) {
                    (Some(column), None) => (column, right),
                    (None, Some(column)) => (column, left),
                    (None, None) if !row.named_in(left) && !row.named_in(right) => {
                        let sides =
                            (self.operand(scope, None, left)?, self.operand(scope, None, right)?);
                        let (Operand::Passed(_), Operand::Passed(_)) = sides else {
                            return Ok(None);
                        };
                        return Ok(scope.truth(self.database, condition)?.map(Kept::of));
                    }
                    _ => return Ok(None),
                };
                let values = match self.set_value(scope, row, column, compared)? {
                    Some(passed) if passed.literal != Literal::Null => vec![passed],
                    Some(_) => Vec::new(),
                    None => return Ok(None),
                };
                Ok(Some(Kept::values(column, values)))
            }
            Expr::In { expr, target: InTarget::List(list), negated: false, .. } => {
                let Some(column) = row.column(expr) else { return Ok(None) };
                let mut values = Vec::with_capacity(list.len());
                for item in list {
                    let Some(passed) = self.set_value(scope, row, column, item)? else {
                        return Ok(None);
                    };
                    values.push(passed);
                }
                Ok(Some(Kept::listed(column, values)))
            }
            tested @ (Expr::IsNull { expr: operand, .. }
            | Expr::IsNotNull { expr: operand, .. }) => {
                let Some(column) = row.column(operand) else { return Ok(None) };
                let held =
                    if matches!(tested, Expr::IsNull { .. }) { Held::Null } else { Held::NotNull };
                Ok(Some(Kept::In(vec![(column, held)])))
            }
            expression if !row.named_in(expression) => {
                Ok(match self.operand(scope, None, expression)? {
                    Operand::Passed(_) => scope.truth(self.database, expression)?.map(Kept::of),
                    _ => None,
                })
            }
            _ => Ok(None),
        }
    }

    /// The value `compared` holds `column` of an arm reading `row` to, a
    /// value the body passes or a string literal or `NULL` cast to the type
    /// the column is declared in, `None` for anything else. A column of the
    /// set is declared in the type the helper the arm calls declares it in,
    /// and none for an item of the body's `WITH`, and a list in the type the
    /// helper answered declares the column returning it in.
    fn set_value(
        &self,
        scope: &Scope<'db, DB>,
        row: &SetRow<'_, '_, &'db DB::Function>,
        column: SetColumn,
        compared: &Expr,
    ) -> Result<Option<Passed>, HelperSetError> {
        if row.named_in(compared) {
            return Ok(None);
        }
        Ok(match self.operand(scope, None, compared)? {
            Operand::Passed(passed) => Some(passed),
            Operand::CastPassed { passed, cast, literal: true }
                if matches!(passed.literal, Literal::Text(_) | Literal::Null) =>
            {
                let declared = match column {
                    SetColumn::Set(index) => {
                        row.callee.and_then(|callee| returned_type(callee, self.database, index))
                    }
                    SetColumn::Labels(position) => {
                        self.answering
                            .last()
                            .and_then(|helper| returned_type(*helper, self.database, position))
                    }
                };
                declared
                    .is_some_and(|declared| self.is_declared_type(scope, cast, &declared))
                    .then_some(passed)
            }
            _ => None,
        })
    }
}

/// `EXISTS (<query>)` or `NOT EXISTS (<query>)`, the query beside whether
/// the test is `EXISTS`.
fn exists_test(conjunct: &Expr) -> Option<(&Query, bool)> {
    if let Some(subquery) = not_exists(conjunct) {
        return Some((subquery, false));
    }
    let Expr::Exists { subquery, negated: false } = unnest(conjunct) else { return None };
    Some((subquery, true))
}

/// The restrictions `kept` sets on the columns of the set, each named by its
/// position, its restrictions on the labels of a list applied to the labels
/// `returned` lists. `None` where it keeps no row or no label of a list.
fn narrowed(
    kept: Kept<SetColumn>,
    returned: &mut [Returned<usize>],
) -> Option<Vec<Restriction<usize>>> {
    let sets = match kept {
        Kept::All => return Some(Vec::new()),
        Kept::Nothing => return None,
        Kept::In(sets) => sets,
    };
    let mut columns = Vec::with_capacity(sets.len());
    for (column, held) in sets {
        match column {
            SetColumn::Set(index) => columns.push((index, held)),
            SetColumn::Labels(position) => {
                let Some(Returned::Labels(labels)) = returned.get_mut(position) else { continue };
                match held {
                    // No label is `NULL`.
                    Held::NotNull => {}
                    Held::Null => return None,
                    Held::Values(values) => {
                        labels.retain(|label| {
                            Literal::of(label).is_some_and(|label| {
                                values.iter().any(|value| value.literal == label)
                            })
                        });
                        if labels.is_empty() {
                            return None;
                        }
                    }
                }
            }
        }
    }
    Kept::In(columns).restrictions()
}
