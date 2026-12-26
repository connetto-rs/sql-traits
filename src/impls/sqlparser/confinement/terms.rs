//! Expressions and SQL function bodies used by confinement proofs.

use alloc::{boxed::Box, string::ToString};

use sqlparser::ast::{BinaryOperator, Expr, Function, FunctionArguments, Value};
use sqlparser_expr_eval::predicate::literal;

use crate::{
    errors::LookupError,
    structs::{ExpressionTruth, IdentifierCase, Outcomes, Raising, TargetName},
    traits::{DatabaseLike, FunctionLike, PolicyLike, TableLike, UserDefinedTypeLike},
};

/// `operands` joined by `operator`, or `None` for no operand.
pub(super) fn joined(
    operands: impl IntoIterator<Item = Expr>,
    operator: &BinaryOperator,
) -> Option<Expr> {
    operands.into_iter().reduce(|left, right| {
        Expr::BinaryOp { left: Box::new(left), op: operator.clone(), right: Box::new(right) }
    })
}

/// Whether `function` sets no configuration parameter besides
/// `search_path`.
pub(super) fn sets_only_search_path<F: FunctionLike>(function: &F) -> bool {
    function
        .configuration_parameters()
        .iter()
        .all(|parameter| parameter.name.to_string().eq_ignore_ascii_case("search_path"))
}

/// Whether the expression reads the current or session role, `user` being
/// PostgreSQL's spelling of `current_user`.
pub(super) fn is_role_read(function: &Function) -> bool {
    matches!(function.args, FunctionArguments::None)
        && function.name.0.last().and_then(|part| part.as_ident()).is_some_and(|ident| {
            ["current_user", "current_role", "session_user", "user"]
                .iter()
                .any(|name| ident.value.eq_ignore_ascii_case(name))
        })
}

/// Returns whether PostgreSQL can prove the expression true for every row.
pub(super) fn is_tautology<DB: DatabaseLike>(
    database: &DB,
    table: &DB::Table,
    expression: &Expr,
) -> Result<bool, LookupError> {
    Ok(admits_every_row(table.expression_truth(database, expression, IdentifierCase::AsWritten)?))
}

/// Reads anew whether the `USING` clause of `policy` admits every row, as
/// [`DatabaseLike::policy_admits_every_row`] describes.
pub(crate) fn policy_admits_every_row<DB: DatabaseLike>(
    database: &DB,
    policy: &DB::Policy,
) -> Result<bool, LookupError> {
    let Some(clause) = policy.using_clause(database)? else { return Ok(false) };
    is_tautology(database, policy.table(database)?, clause.expression())
}

/// Whether a policy clause of this truth admits every row, being true
/// without raising.
fn admits_every_row(truth: ExpressionTruth) -> bool {
    truth.outcomes == Outcomes::TRUE && truth.raising == Raising::Never
}

/// The text of a string literal, in any quoting PostgreSQL accepts.
pub(super) fn string_value(value: &Value) -> Option<&str> {
    match value {
        Value::SingleQuotedString(text)
        | Value::EscapedStringLiteral(text)
        | Value::UnicodeStringLiteral(text)
        | Value::NationalStringLiteral(text) => Some(text),
        Value::DollarQuotedString(quoted) => Some(&quoted.value),
        _ => None,
    }
}

/// The text of the string literal `expression` is under parentheses and
/// casts.
pub(super) fn text_literal(expression: &Expr) -> Option<&str> {
    literal(expression).and_then(string_value)
}

/// The user-defined type `type_name` names, as a typed operand names it,
/// with the schema it omits taken as `public`.
pub(super) fn user_type_named<'db, DB: DatabaseLike>(
    database: &'db DB,
    type_name: &TargetName<'_>,
) -> Option<&'db DB::UserDefinedType> {
    database.user_defined_types().find(|user_type| {
        user_type.stored_name() == type_name.name()
            && type_name.schema().is_none_or(|schema| {
                user_type.stored_schema().as_deref().unwrap_or("public") == schema
            })
    })
}

/// Whether a function body cannot be read as resolvable SQL.
pub(super) fn unreadable_body(error: &LookupError) -> bool {
    matches!(
        error,
        LookupError::FunctionBodyNotSql { .. }
            | LookupError::FunctionBodyUnavailable { .. }
            | LookupError::FunctionBodyUnresolvable { .. }
            | LookupError::FunctionBodyUnparsable { .. }
    )
}
