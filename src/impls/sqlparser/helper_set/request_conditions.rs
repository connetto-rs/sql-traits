//! The conditions an arm or a walk's edge writes on request settings and
//! constants alone, read as written, and the tests of a table's rows beside
//! them.

use alloc::{boxed::Box, vec, vec::Vec};

use sqlparser::ast::{
    BinaryOperator, CaseWhen, Expr, Function, FunctionArg, FunctionArgExpr, FunctionArguments,
    FunctionBehavior, InTarget, Query, SelectItem, SetExpr, UnaryOperator, Value,
    WildcardAdditionalOptions,
};
use sqlparser_expr_eval::syntax::unnest;

use super::{
    ArmTable, Folded, Literal, Reader, Scope, conjunction, not_exists, plain_arguments,
    plain_query, plain_select, projected, reads_arm,
};
use crate::{
    errors::HelperSetError,
    structs::{
        ArmCondition, ExpressionContext, ExpressionScope, Outcomes, Raising, RequestCondition,
        SessionSetting, TableTest,
    },
    traits::{DatabaseLike, FunctionLike},
    utils::{
        call_sites::{ExpressionForm, call_reaches, expression_form},
        object_name::object_name_last_part,
    },
};

/// What a conjunct on request settings and constants alone reads as.
pub(super) enum RequestReading<'db> {
    /// The constant it folds to.
    Decided(Outcomes),
    /// The condition it carries, which reads a setting.
    Condition(Box<RequestCondition<'db>>),
}

/// What a conjunct on the request alone reads as, beside the tests of a
/// table's rows it writes as its own conjuncts.
type RequestRead<'db, DB> = (RequestReading<'db>, Vec<TableTest<'db, DB>>);

/// What an expression on the request alone reads beside constants.
struct RequestReads<'db, DB: DatabaseLike> {
    /// The settings it reads, each once, in the order it first reads them.
    settings: Vec<&'db SessionSetting>,
    /// The tests of a table's rows it writes as its own conjuncts, in the
    /// order it writes them.
    table_tests: Vec<TableTest<'db, DB>>,
    /// Whether it keeps an operand that may raise beside the constant a
    /// connective's other operand was rewritten to, which no later read
    /// folds, since the operand it stands for is not a constant to the
    /// planner.
    keeps_raising: bool,
}

impl<DB: DatabaseLike> RequestReads<'_, DB> {
    fn new() -> Self {
        Self { settings: Vec::new(), table_tests: Vec::new(), keeps_raising: false }
    }

    /// Adds what `other` reads.
    fn add(&mut self, other: Self) {
        for setting in other.settings {
            add_setting(&mut self.settings, setting);
        }
        self.table_tests.extend(other.table_tests);
        self.keeps_raising |= other.keeps_raising;
    }
}

/// What a test of a table's rows reads as.
enum TableReading<'db, DB: DatabaseLike> {
    /// It names a column of a row of the arm.
    Correlated,
    /// Its conditions keep no row, so it folds to this constant.
    Decided(bool),
    /// The test.
    Test(TableTest<'db, DB>),
}

impl<'db, DB: DatabaseLike> Reader<'db, DB> {
    /// What `conjunct`, written in `scope` by an arm reading `rows`, reads as
    /// where it reads request settings, constants and tests of a table's rows
    /// alone, rewritten as [`RequestCondition::condition`] describes. That is
    /// the constant it folds to, or the condition where it reads a setting,
    /// beside the tests it writes as its own conjuncts, which it reads in
    /// place of each as `TRUE`, none where it folds to `FALSE` or `NULL`.
    /// `None` where it reads anything else, or folds to no constant and
    /// reads no setting.
    pub(super) fn request_condition(
        &self,
        scope: &Scope<'db, DB>,
        rows: &[ArmTable<'_, 'db, DB>],
        conjunct: &Expr,
    ) -> Result<Option<RequestRead<'db, DB>>, HelperSetError> {
        let mut condition = conjunct.clone();
        let mut reads = RequestReads::new();
        if !self.request_expression(scope, rows, &mut condition, &mut reads, true)?
            || !boolean_operand(&condition)
        {
            return Ok(None);
        }
        let RequestReads { settings, table_tests, keeps_raising } = reads;
        if !keeps_raising && let Some(decided) = scope.truth(self.database, &condition)? {
            let table_tests = if decided == Outcomes::TRUE { table_tests } else { Vec::new() };
            return Ok(Some((RequestReading::Decided(decided), table_tests)));
        }
        while let Expr::Nested(inner) = condition {
            condition = *inner;
        }
        Ok((!settings.is_empty()).then(|| {
            let condition = RequestCondition { condition, settings };
            (RequestReading::Condition(Box::new(condition)), table_tests)
        }))
    }

    /// Reads `conjunct` as [`request_condition`](Self::request_condition)
    /// does, adding the condition it keeps to `conditions` and its tests to
    /// `tests`, each refused where the reading leaves it unread. Whether the
    /// conjunct may hold, `false` where it folds to `FALSE` or `NULL`, and
    /// `None` where it reads anything but the request.
    pub(super) fn request_conjunct(
        &self,
        scope: &Scope<'db, DB>,
        rows: &[ArmTable<'_, 'db, DB>],
        conjunct: &Expr,
        conditions: &mut Vec<RequestCondition<'db>>,
        tests: &mut Vec<TableTest<'db, DB>>,
    ) -> Result<Option<bool>, HelperSetError> {
        let Some((reading, table_tests)) = self.request_condition(scope, rows, conjunct)? else {
            return Ok(None);
        };
        let holds = match reading {
            RequestReading::Decided(decided) => decided == Outcomes::TRUE,
            RequestReading::Condition(condition) => {
                self.require_read(scope, conjunct, ArmCondition::RequestCondition)?;
                conditions.push(*condition);
                true
            }
        };
        if !table_tests.is_empty() {
            self.require_read(scope, conjunct, ArmCondition::TableTest)?;
            tests.extend(table_tests);
        }
        Ok(Some(holds))
    }

    /// Rewrites `expression`, a conjunct of the arm's condition, in place
    /// where it is `[NOT] EXISTS (<query>)`, as the constant its
    /// [`TableTest`] decides or as `TRUE`, the test added to `reads`.
    /// `Some(false)` where the query names a column of `rows`, and `None`
    /// where `expression` is no such test.
    fn request_table_test(
        &self,
        scope: &Scope<'db, DB>,
        rows: &[ArmTable<'_, 'db, DB>],
        expression: &mut Expr,
        reads: &mut RequestReads<'db, DB>,
    ) -> Result<Option<bool>, HelperSetError> {
        let tested = match &*expression {
            Expr::Exists { subquery, negated } => Some((subquery.as_ref(), !*negated)),
            written => not_exists(written).map(|subquery| (subquery, false)),
        };
        let Some((subquery, exists)) = tested else { return Ok(None) };
        let decided = match self.table_test(scope, rows, expression, subquery, exists)? {
            TableReading::Correlated => return Ok(Some(false)),
            TableReading::Decided(holds) => holds,
            TableReading::Test(test) => {
                reads.table_tests.push(test);
                true
            }
        };
        *expression = Expr::value(Value::Boolean(decided));
        Ok(Some(true))
    }

    /// Rewrites `expression`, written in `scope` by an arm reading `rows`, in
    /// place as [`RequestCondition::condition`] describes, adding what it
    /// reads to `reads`. `false` where it reads anything but request
    /// settings and constants, such as a column of `rows`, a name no
    /// parameter takes, a subquery other than `(SELECT <expression>)`, a call
    /// the condition may not make, or a number or text where a `boolean` is
    /// read, which PostgreSQL refuses. Where `conjunct` holds, the expression
    /// is a conjunct of the arm's condition, and `[NOT] EXISTS (<query>)`
    /// naming no column of `rows` reads as a [`TableTest`] in its place.
    fn request_expression(
        &self,
        scope: &Scope<'db, DB>,
        rows: &[ArmTable<'_, 'db, DB>],
        expression: &mut Expr,
        reads: &mut RequestReads<'db, DB>,
        conjunct: bool,
    ) -> Result<bool, HelperSetError> {
        // A column takes the name before a parameter does.
        if rows.iter().any(|row| row.column(expression).is_some()) {
            return Ok(false);
        }
        if let Some((passed, _)) = scope.parameter(expression) {
            *expression = Expr::value(passed.value.clone());
            return Ok(true);
        }
        if conjunct && let Some(read) = self.request_table_test(scope, rows, expression, reads)? {
            return Ok(read);
        }
        let (operands, booleans): (Vec<&mut Expr>, bool) = match expression {
            Expr::Value(value) => return Ok(!matches!(value.value, Value::Placeholder(_))),
            Expr::TypedString(_) => return Ok(true),
            Expr::Function(_) => {
                return self.request_call(scope, rows, expression, reads, conjunct);
            }
            Expr::BinaryOp { op: BinaryOperator::And | BinaryOperator::Or, .. } => {
                return self.request_connective(scope, rows, expression, reads, conjunct);
            }
            Expr::Nested(operand) => {
                return self.request_expression(scope, rows, operand, reads, conjunct);
            }
            Expr::Subquery(query) => {
                let Some(selected) = projected(query) else { return Ok(false) };
                *expression = parenthesized(selected.clone());
                return self.request_expression(scope, rows, expression, reads, conjunct);
            }
            Expr::Case { operand, conditions, else_result, .. } => {
                if !self.request_case(scope, rows, operand, conditions, else_result, reads)? {
                    return Ok(false);
                }
                if !conditions.is_empty() {
                    return Ok(true);
                }
                *expression = else_result
                    .take()
                    .map_or_else(|| Expr::value(Value::Null), |picked| parenthesized(*picked));
                return self.request_expression(scope, rows, expression, reads, conjunct);
            }
            Expr::UnaryOp { op, expr } => (vec![expr.as_mut()], *op == UnaryOperator::Not),
            Expr::BinaryOp { left, op, right } => {
                if custom(op) {
                    return Ok(false);
                }
                (vec![left.as_mut(), right.as_mut()], false)
            }
            Expr::AnyOp { left, compare_op, right, .. }
            | Expr::AllOp { left, compare_op, right } => {
                if custom(compare_op) {
                    return Ok(false);
                }
                (vec![left.as_mut(), right.as_mut()], false)
            }
            Expr::IsNull { expr: operand, .. }
            | Expr::IsNotNull { expr: operand, .. }
            | Expr::Cast { expr: operand, format: None, .. } => (vec![operand.as_mut()], false),
            Expr::IsTrue(operand)
            | Expr::IsNotTrue(operand)
            | Expr::IsFalse(operand)
            | Expr::IsNotFalse(operand)
            | Expr::IsUnknown(operand)
            | Expr::IsNotUnknown(operand) => (vec![operand.as_mut()], true),
            Expr::IsDistinctFrom(left, right) | Expr::IsNotDistinctFrom(left, right) => {
                (vec![left.as_mut(), right.as_mut()], false)
            }
            Expr::In { expr, target: InTarget::List(list), .. } => {
                (core::iter::once(expr.as_mut()).chain(list).collect(), false)
            }
            Expr::Between { expr, low, high, .. } => {
                (vec![expr.as_mut(), low.as_mut(), high.as_mut()], false)
            }
            Expr::Like { expr, pattern, escape_char, any: false, .. }
            | Expr::ILike { expr, pattern, escape_char, any: false, .. }
            | Expr::SimilarTo { expr, pattern, escape_char, .. } => {
                let escape = escape_char.iter_mut().map(Box::as_mut);
                ([expr.as_mut(), pattern.as_mut()].into_iter().chain(escape).collect(), false)
            }
            Expr::Array(array) => (array.elem.iter_mut().collect(), false),
            _ => return Ok(false),
        };
        for operand in operands {
            if !self.request_expression(scope, rows, operand, reads, false)?
                || (booleans && !boolean_operand(operand))
            {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Rewrites a `CASE` of `operand`, `conditions` and `else_result` as
    /// [`request_expression`](Self::request_expression) does. PostgreSQL
    /// tries the tests in order and evaluates the branch of the first that
    /// holds alone, so a branch whose test folds to `FALSE` or `NULL` is
    /// left out unread, and the branch of the first test folding to `TRUE`
    /// is read as the `ELSE`, the branches after it left out unread. Where no
    /// test is left, `else_result` holds the branch the `CASE` picks, unread,
    /// or nothing where it picks none.
    fn request_case(
        &self,
        scope: &Scope<'db, DB>,
        rows: &[ArmTable<'_, 'db, DB>],
        operand: &mut Option<Box<Expr>>,
        conditions: &mut Vec<CaseWhen>,
        else_result: &mut Option<Box<Expr>>,
        reads: &mut RequestReads<'db, DB>,
    ) -> Result<bool, HelperSetError> {
        let mut read = RequestReads::new();
        if let Some(operand) = operand
            && !self.request_expression(scope, rows, operand, &mut read, false)?
        {
            return Ok(false);
        }
        let operand_keeps_raising = read.keeps_raising;
        let mut kept = Vec::with_capacity(conditions.len());
        let mut picked = None;
        for CaseWhen { mut condition, mut result } in core::mem::take(conditions) {
            let mut tested = RequestReads::new();
            if !self.request_expression(scope, rows, &mut condition, &mut tested, false)?
                || (operand.is_none() && !boolean_operand(&condition))
            {
                return Ok(false);
            }
            let holds = match operand.as_deref() {
                _ if operand_keeps_raising || tested.keeps_raising => None,
                Some(operand) => scope.compared(self.database, operand, &condition)?,
                None => scope.truth(self.database, &condition)?,
            };
            match holds {
                Some(Outcomes::TRUE) => {
                    picked = Some(Box::new(result));
                    break;
                }
                Some(_) => {}
                None => {
                    read.add(tested);
                    if !self.request_expression(scope, rows, &mut result, &mut read, false)? {
                        return Ok(false);
                    }
                    kept.push(CaseWhen { condition, result });
                }
            }
        }
        let mut last = picked.or_else(|| else_result.take());
        if kept.is_empty() {
            *else_result = last;
            return Ok(true);
        }
        if let Some(last) = &mut last
            && !self.request_expression(scope, rows, last, &mut read, false)?
        {
            return Ok(false);
        }
        *conditions = kept;
        *else_result = last;
        reads.add(read);
        Ok(true)
    }

    /// What `<subquery>`, tested by `EXISTS` where `exists` holds and by
    /// `NOT EXISTS` otherwise in `condition`, written in `scope` by an arm
    /// reading `rows`, reads as, its conditions read as [`TableTest`]
    /// describes, the table resolved and checked as an arm's.
    fn table_test(
        &self,
        scope: &Scope<'db, DB>,
        rows: &[ArmTable<'_, 'db, DB>],
        condition: &Expr,
        subquery: &Query,
        exists: bool,
    ) -> Result<TableReading<'db, DB>, HelperSetError> {
        let shape = || scope.irreducible(condition);
        let SetExpr::Select(select) = subquery.body.as_ref() else { return Err(shape()) };
        let ([item], [from]) = (select.projection.as_slice(), select.from.as_slice()) else {
            return Err(shape());
        };
        // `EXISTS` reads no value of a row, but `*` still needs every column.
        let reads_every_column = match item {
            SelectItem::UnnamedExpr(Expr::Value(value)) if Literal::of(&value.value).is_some() => {
                false
            }
            SelectItem::Wildcard(options) if *options == WildcardAdditionalOptions::default() => {
                true
            }
            _ => return Err(shape()),
        };
        if !plain_query(subquery) || !plain_select(select) {
            return Err(shape());
        }
        let tested = self.arm_table(scope, &from.relation, from.joins.is_empty(), shape)?;
        let mut conjuncts = Vec::new();
        if let Some(selection) = &select.selection {
            if rows.iter().any(|row| reads_arm(row, &tested, selection)) {
                return Ok(TableReading::Correlated);
            }
            conjunction(selection, &mut conjuncts);
        }
        self.require_select(scope, tested.table, || {
            if reads_every_column { tested.columns.clone() } else { tested.columns_read(select) }
        })?;
        let mut comparisons = Vec::new();
        let mut filters = Vec::new();
        for conjunct in conjuncts {
            match self.setting_comparison(scope, &tested, conjunct)? {
                Some(comparison) => comparisons.push(comparison),
                None => filters.push(conjunct),
            }
        }
        let (kept, time_bounds) = self.filter(scope, &tested, filters)?;
        let Some(restrictions) = kept.restrictions() else {
            return Ok(TableReading::Decided(!exists));
        };
        Ok(TableReading::Test(TableTest {
            table: tested.table,
            exists,
            comparisons,
            restrictions,
            time_bounds,
        }))
    }

    /// Rewrites `expression`, an `AND` or an `OR`, as
    /// [`request_expression`](Self::request_expression) does. Where its left
    /// operand folds to the constant deciding it, the `FALSE` of an `AND` or
    /// the `TRUE` of an `OR`, it reads as that constant when the right
    /// operand never raises as [`ExpressionContext::truth_under`] reads it,
    /// and where either operand folds to the other one as the other operand.
    /// PostgreSQL evaluates the operands in no fixed order and may skip
    /// either, so a right operand that may raise stays beside the deciding
    /// constant. The operands of an `AND` are conjuncts where it is one.
    fn request_connective(
        &self,
        scope: &Scope<'db, DB>,
        rows: &[ArmTable<'_, 'db, DB>],
        expression: &mut Expr,
        reads: &mut RequestReads<'db, DB>,
        conjunct: bool,
    ) -> Result<bool, HelperSetError> {
        let Expr::BinaryOp { left, op, right } = expression else { return Ok(false) };
        // The outcome that decides the connective, and the one that leaves it
        // to its other operand.
        let (deciding, yielding, conjunct) = if *op == BinaryOperator::Or {
            (Outcomes::TRUE, Outcomes::FALSE, false)
        } else {
            (Outcomes::FALSE, Outcomes::TRUE, conjunct)
        };
        let mut left_read = RequestReads::new();
        if !self.request_expression(scope, rows, left, &mut left_read, conjunct)?
            || !boolean_operand(left)
        {
            return Ok(false);
        }
        let left_keeps_raising = left_read.keeps_raising;
        reads.add(left_read);
        let mut read = RequestReads::new();
        if !self.request_expression(scope, rows, right, &mut read, conjunct)?
            || !boolean_operand(right)
        {
            return Ok(false);
        }
        let truth = if left_keeps_raising { None } else { scope.truth(self.database, left)? };
        if truth == Some(deciding) {
            let decided = Expr::value(Value::Boolean(deciding == Outcomes::TRUE));
            if !read.keeps_raising && self.never_raises(right)? {
                *expression = decided;
                return Ok(true);
            }
            **left = decided;
            read.keeps_raising = true;
        }
        let right_folds = !read.keeps_raising;
        reads.add(read);
        let kept = if truth == Some(yielding) {
            right
        } else if right_folds && scope.truth(self.database, right)? == Some(yielding) {
            left
        } else {
            return Ok(true);
        };
        *expression = core::mem::replace(kept.as_mut(), Expr::value(Value::Null));
        Ok(true)
    }

    /// Whether `operand`, rewritten as
    /// [`request_expression`](Self::request_expression) rewrites it, never
    /// raises as [`ExpressionContext::truth_under`] reads it.
    fn never_raises(&self, operand: &Expr) -> Result<bool, HelperSetError> {
        let database = self.database;
        let context = ExpressionContext::for_expression(
            operand,
            &ExpressionScope::Empty,
            database,
            database.identifier_case(),
        )?;
        Ok(context.truth_under(operand, &[])?.raising == Raising::Never)
    }

    /// Rewrites `expression`, a call, as
    /// [`request_expression`](Self::request_expression) does. A setting read
    /// names a setting the deployment declares, or `role`, which reads as
    /// the acting role. `COALESCE`, `NULLIF`, `GREATEST`, `LEAST` and
    /// PostgreSQL's own `IMMUTABLE` functions keep their arguments rewritten,
    /// and a call of a `sql` helper returning one value, each argument bound
    /// (see [`bound_argument`](Self::bound_argument)), reads as what its body
    /// selects, a `CASE` folded where its tests fold, read in turn. A helper
    /// that is `IMMUTABLE`, sets a setting the body reads, or may reach a
    /// function the role running its body may not call refuses the answer,
    /// as an accessor's does.
    fn request_call(
        &self,
        scope: &Scope<'db, DB>,
        rows: &[ArmTable<'_, 'db, DB>],
        expression: &mut Expr,
        reads: &mut RequestReads<'db, DB>,
        conjunct: bool,
    ) -> Result<bool, HelperSetError> {
        let Expr::Function(call) = expression else { return Ok(false) };
        if let Some(read) = self.setting_read(scope, call) {
            if read.name.eq_ignore_ascii_case("role") {
                let role = self.selected_role(scope, expression)?;
                *expression = Expr::value(role);
                return Ok(true);
            }
            let (setting, _) = self.declared_setting(scope, &read.name)?;
            add_setting(&mut reads.settings, setting);
            return Ok(true);
        }
        let Some(arguments) = plain_arguments(call).map(|list| list.args.len()) else {
            return Ok(false);
        };
        let keeps_arguments = match expression_form(&call.name) {
            Some(ExpressionForm::CommonType | ExpressionForm::NullIf) => true,
            Some(ExpressionForm::Value(_)) => return Ok(false),
            None => self.immutable_catalog_call(scope, call, arguments),
        };
        if keeps_arguments {
            let FunctionArguments::List(list) = &mut call.args else { return Ok(false) };
            for argument in &mut list.args {
                let FunctionArg::Unnamed(FunctionArgExpr::Expr(argument)) = argument else {
                    return Ok(false);
                };
                if !self.request_expression(scope, rows, argument, reads, false)? {
                    return Ok(false);
                }
            }
            return Ok(true);
        }
        let inlined = self.scalar_helper(scope, rows, call, |body, helper, returned| {
            let mut inlined = match returned {
                None => Expr::value(Value::Null),
                Some(returned) => {
                    self.require_helper_reached_callable(scope, helper)?;
                    match body.folded(self.database, returned)? {
                        Some(Folded::Null) => Expr::value(Value::Null),
                        Some(Folded::Expr(folded)) => folded.clone(),
                        None => returned.clone(),
                    }
                }
            };
            let mut read = RequestReads::new();
            if !self.request_expression(body, &[], &mut inlined, &mut read, conjunct)? {
                return Ok(None);
            }
            let compared = read.table_tests.iter().flat_map(|test| &test.comparisons);
            let settings =
                read.settings.iter().copied().chain(compared.map(|comparison| comparison.setting));
            for setting in settings {
                Self::accessor_refusal(scope, helper, None, setting.name(), true)?;
            }
            Ok(Some((inlined, read)))
        })?;
        let Some((inlined, read)) = inlined else { return Ok(false) };
        reads.add(read);
        *expression = parenthesized(inlined);
        Ok(true)
    }

    /// Whether `call`, passing `arguments` arguments, calls PostgreSQL's own
    /// function of its name, and every overload of it the call may reach is
    /// `IMMUTABLE`.
    fn immutable_catalog_call(
        &self,
        scope: &Scope<'db, DB>,
        call: &Function,
        arguments: usize,
    ) -> bool {
        let database = self.database;
        let Some((name, _)) = object_name_last_part(&call.name) else { return false };
        if !self.reaches_catalog(scope, &call.name, name, arguments) {
            return false;
        }
        let path = || scope.usable_path.iter().map(|(schema, quoted)| (schema.as_ref(), *quoted));
        let mut reached = database
            .functions_named(name)
            .filter(|function| {
                call_reaches(*function, &call.name, arguments, path, database.identifier_case())
            })
            .peekable();
        reached.peek().is_some()
            && reached.all(|function| function.volatility() == FunctionBehavior::Immutable)
    }
}

/// Adds `setting` to `settings` where they do not hold it yet.
fn add_setting<'db>(settings: &mut Vec<&'db SessionSetting>, setting: &'db SessionSetting) {
    if !settings.iter().any(|seen| core::ptr::eq(*seen, setting)) {
        settings.push(setting);
    }
}

/// Whether PostgreSQL reads `operand` where it reads a `boolean`, which no
/// number and no text literal is.
fn boolean_operand(operand: &Expr) -> bool {
    !matches!(
        unnest(operand),
        Expr::Value(value)
            if matches!(Literal::of(&value.value), Some(Literal::Text(_) | Literal::Number(_)))
    )
}

/// `expression` in parentheses where it reads otherwise in the place of an
/// operand, alone where nothing binds into it.
fn parenthesized(expression: Expr) -> Expr {
    match expression {
        Expr::Nested(_)
        | Expr::Value(_)
        | Expr::TypedString(_)
        | Expr::Function(_)
        | Expr::Case { .. }
        | Expr::Array(_) => expression,
        expression => Expr::Nested(Box::new(expression)),
    }
}

/// Whether `op` is an operator a schema declares, which the reading does not
/// resolve.
fn custom(op: &BinaryOperator) -> bool {
    matches!(op, BinaryOperator::Custom(_) | BinaryOperator::PGCustomBinaryOperator(_))
}
