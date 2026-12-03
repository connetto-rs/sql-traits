//! The conditions a grant arm writes on request settings and constants
//! alone, read as written.

use alloc::{boxed::Box, vec, vec::Vec};

use sqlparser::ast::{
    BinaryOperator, CaseWhen, Expr, Function, FunctionArg, FunctionArgExpr, FunctionArguments,
    FunctionBehavior, InTarget, UnaryOperator, Value,
};

use super::{
    ArmTable, Equality, Folded, Literal, Reader, Scope, plain_arguments, projected, unnest,
};
use crate::{
    errors::HelperSetError,
    structs::{ExpressionContext, ExpressionScope, Raising, RequestCondition, SessionSetting},
    traits::{DatabaseLike, FunctionLike},
    utils::{
        call_sites::{ExpressionForm, call_reaches, expression_form},
        object_name::object_name_last_part,
    },
};

/// What a conjunct on request settings and constants alone reads as.
pub(super) enum RequestReading<'db> {
    /// The constant it folds to.
    Decided(Equality),
    /// The condition it carries, which reads a setting.
    Condition(Box<RequestCondition<'db>>),
}

impl<'db, DB: DatabaseLike> Reader<'db, DB> {
    /// What `conjunct`, written in `scope` by an arm reading `rows`, reads as
    /// where it reads request settings and constants alone, rewritten as
    /// [`RequestCondition::condition`] describes. That is the constant it
    /// folds to, or the condition where it reads a setting. `None` where it
    /// reads anything else, or folds to no constant and reads no setting.
    pub(super) fn request_condition(
        &self,
        scope: &Scope<'db, DB>,
        rows: &[ArmTable<'_, 'db, DB>],
        conjunct: &Expr,
    ) -> Result<Option<RequestReading<'db>>, HelperSetError> {
        let mut condition = conjunct.clone();
        let mut settings = Vec::new();
        if !self.request_expression(scope, rows, &mut condition, &mut settings)?
            || !boolean_operand(&condition)
        {
            return Ok(None);
        }
        if let Some(decided) = scope.truth(&condition) {
            return Ok(Some(RequestReading::Decided(decided)));
        }
        while let Expr::Nested(inner) = condition {
            condition = *inner;
        }
        Ok((!settings.is_empty()).then_some(RequestReading::Condition(Box::new(
            RequestCondition { condition, settings },
        ))))
    }

    /// Rewrites `expression`, written in `scope` by an arm reading `rows`, in
    /// place as [`RequestCondition::condition`] describes, adding each
    /// setting it reads to `settings` once. `false` where it reads anything
    /// but request settings and constants, such as a column of `rows`, a name
    /// no parameter takes, a subquery other than `(SELECT <expression>)`, a
    /// call the condition may not make, or a number or text where a `boolean`
    /// is read, which PostgreSQL refuses.
    fn request_expression(
        &self,
        scope: &Scope<'db, DB>,
        rows: &[ArmTable<'_, 'db, DB>],
        expression: &mut Expr,
        settings: &mut Vec<&'db SessionSetting>,
    ) -> Result<bool, HelperSetError> {
        // A column takes the name before a parameter does.
        if rows.iter().any(|row| row.column(expression).is_some()) {
            return Ok(false);
        }
        if let Some((passed, _)) = scope.parameter(expression) {
            *expression = Expr::value(passed.value.clone());
            return Ok(true);
        }
        let (operands, booleans): (Vec<&mut Expr>, bool) = match expression {
            Expr::Value(value) => return Ok(!matches!(value.value, Value::Placeholder(_))),
            Expr::TypedString(_) => return Ok(true),
            Expr::Function(_) => return self.request_call(scope, rows, expression, settings),
            Expr::BinaryOp { op: BinaryOperator::And | BinaryOperator::Or, .. } => {
                return self.request_connective(scope, rows, expression, settings);
            }
            Expr::Subquery(query) => {
                let Some(selected) = projected(query) else { return Ok(false) };
                *expression = parenthesized(selected.clone());
                return self.request_expression(scope, rows, expression, settings);
            }
            Expr::Case { operand, conditions, else_result, .. } => {
                if !self.request_case(scope, rows, operand, conditions, else_result, settings)? {
                    return Ok(false);
                }
                if !conditions.is_empty() {
                    return Ok(true);
                }
                *expression = else_result
                    .take()
                    .map_or_else(|| Expr::value(Value::Null), |picked| parenthesized(*picked));
                return self.request_expression(scope, rows, expression, settings);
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
            Expr::Nested(operand)
            | Expr::IsNull { expr: operand, .. }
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
            if !self.request_expression(scope, rows, operand, settings)?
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
        settings: &mut Vec<&'db SessionSetting>,
    ) -> Result<bool, HelperSetError> {
        let mut read = Vec::new();
        if let Some(operand) = operand
            && !self.request_expression(scope, rows, operand, &mut read)?
        {
            return Ok(false);
        }
        let mut kept = Vec::with_capacity(conditions.len());
        let mut picked = None;
        for CaseWhen { mut condition, mut result } in core::mem::take(conditions) {
            let mut tested = Vec::new();
            if !self.request_expression(scope, rows, &mut condition, &mut tested)?
                || (operand.is_none() && !boolean_operand(&condition))
            {
                return Ok(false);
            }
            let holds = match operand.as_deref() {
                Some(operand) => {
                    let compared = scope.bound_literal(operand);
                    let listed = scope.bound_literal(&condition);
                    compared.zip(listed).and_then(|(compared, listed)| compared.equals(&listed))
                }
                None => scope.truth(&condition),
            };
            match holds {
                Some(Equality::Holds) => {
                    picked = Some(Box::new(result));
                    break;
                }
                Some(Equality::Fails | Equality::Null) => {}
                None => {
                    for setting in tested {
                        add_setting(&mut read, setting);
                    }
                    if !self.request_expression(scope, rows, &mut result, &mut read)? {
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
            && !self.request_expression(scope, rows, last, &mut read)?
        {
            return Ok(false);
        }
        *conditions = kept;
        *else_result = last;
        for setting in read {
            add_setting(settings, setting);
        }
        Ok(true)
    }

    /// Rewrites `expression`, an `AND` or an `OR`, as
    /// [`request_expression`](Self::request_expression) does. Where its left
    /// operand folds to the constant deciding it, the `FALSE` of an `AND` or
    /// the `TRUE` of an `OR`, it reads as that constant when the right
    /// operand never raises as [`ExpressionContext::truth_under`] reads it,
    /// and where either operand folds to the other one as the other operand.
    /// PostgreSQL evaluates the operands in no fixed order and may skip
    /// either, so a right operand that may raise stays beside the deciding
    /// constant.
    fn request_connective(
        &self,
        scope: &Scope<'db, DB>,
        rows: &[ArmTable<'_, 'db, DB>],
        expression: &mut Expr,
        settings: &mut Vec<&'db SessionSetting>,
    ) -> Result<bool, HelperSetError> {
        let Expr::BinaryOp { left, op, right } = expression else { return Ok(false) };
        let deciding = if *op == BinaryOperator::Or { Equality::Holds } else { Equality::Fails };
        if !self.request_expression(scope, rows, left, settings)? || !boolean_operand(left) {
            return Ok(false);
        }
        let mut read = Vec::new();
        if !self.request_expression(scope, rows, right, &mut read)? || !boolean_operand(right) {
            return Ok(false);
        }
        let truth = scope.truth(left);
        if truth == Some(deciding) {
            let decided = Expr::value(Value::Boolean(deciding == Equality::Holds));
            if self.never_raises(right)? {
                *expression = decided;
                return Ok(true);
            }
            **left = decided;
        }
        for setting in read {
            add_setting(settings, setting);
        }
        let kept = if truth == Some(deciding.negated()) {
            right
        } else if scope.truth(right) == Some(deciding.negated()) {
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
        settings: &mut Vec<&'db SessionSetting>,
    ) -> Result<bool, HelperSetError> {
        let Expr::Function(call) = expression else { return Ok(false) };
        if let Some(read) = self.setting_read(scope, call) {
            if read.name.eq_ignore_ascii_case("role") {
                let role = self.selected_role(scope, expression)?;
                *expression = Expr::value(role);
                return Ok(true);
            }
            let (setting, _) = self.declared_setting(scope, &read.name)?;
            add_setting(settings, setting);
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
                if !self.request_expression(scope, rows, argument, settings)? {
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
                    match body.folded(returned) {
                        Some(Folded::Null) => Expr::value(Value::Null),
                        Some(Folded::Expr(folded)) => folded.clone(),
                        None => returned.clone(),
                    }
                }
            };
            let mut read = Vec::new();
            if !self.request_expression(body, &[], &mut inlined, &mut read)? {
                return Ok(None);
            }
            for setting in read {
                Self::accessor_refusal(scope, helper, None, setting.name(), true)?;
                add_setting(settings, setting);
            }
            Ok(Some(inlined))
        })?;
        let Some(inlined) = inlined else { return Ok(false) };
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
