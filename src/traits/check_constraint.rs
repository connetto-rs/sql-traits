//! Submodule definining the `CheckConstraintLike` trait for SQL check
//! constraints.

use alloc::{
    borrow::Cow,
    string::{String, ToString},
    vec::Vec,
};
use core::{borrow::Borrow, fmt::Debug};

use sqlparser::{
    ast::{
        ArrayElemTypeDef, BinaryOperator, CastKind, DataType, Expr, Function, FunctionArg,
        FunctionArgExpr, FunctionArguments, Ident, InTarget, ObjectName, Value,
    },
    dialect::SQLiteDialect,
};

use crate::{
    errors::LookupError,
    structs::{Assumption, ExpressionTruth, IdentifierCase, Raising, WrittenCall},
    traits::{
        ColumnCollation, DataTypeLike, DatabaseLike, DialectLike, Metadata, MySqlCollationPadding,
        TableLike, column::ColumnLike, function_like::FunctionLike,
    },
};

/// Strips the parentheses around an expression.
pub(crate) fn unnested(mut expr: &Expr) -> &Expr {
    while let Expr::Nested(inner) = expr {
        expr = inner;
    }
    expr
}

/// Helper to extract column names from nullability checks in an AND chain
fn extract_null_columns(expr: &Expr, is_null: bool) -> Option<Vec<&Ident>> {
    use sqlparser::ast::BinaryOperator;
    match expr {
        Expr::IsNull { expr: col_expr, .. } if is_null => {
            if let Expr::Identifier(ident) = col_expr.as_ref() { Some(vec![ident]) } else { None }
        }
        Expr::IsNotNull { expr: col_expr, .. } if !is_null => {
            if let Expr::Identifier(ident) = col_expr.as_ref() { Some(vec![ident]) } else { None }
        }
        Expr::BinaryOp { left, op: BinaryOperator::And, right } => {
            let mut left_cols = extract_null_columns(left, is_null)?;
            left_cols.extend(extract_null_columns(right, is_null)?);
            left_cols.sort_unstable();
            left_cols.dedup();
            Some(left_cols)
        }
        Expr::Nested(inner) => extract_null_columns(inner, is_null),
        _ => None,
    }
}

/// Helper to swap comparison operators
fn swap_cmp_op(op: &BinaryOperator) -> BinaryOperator {
    match op {
        BinaryOperator::Lt => BinaryOperator::Gt,
        BinaryOperator::LtEq => BinaryOperator::GtEq,
        BinaryOperator::Gt => BinaryOperator::Lt,
        BinaryOperator::GtEq => BinaryOperator::LtEq,
        _ => op.clone(),
    }
}

/// The character lengths of the shortest and longest string a check admits,
/// `longest` being `None` when it admits strings of any length.
#[derive(Clone, Copy)]
struct TextLengths {
    shortest: usize,
    longest: Option<usize>,
}

impl TextLengths {
    fn of(literal: &str) -> Self {
        let length = literal.chars().count();
        Self { shortest: length, longest: Some(length) }
    }

    fn union(self, other: Self) -> Self {
        Self {
            shortest: core::cmp::min(self.shortest, other.shortest),
            longest: self
                .longest
                .zip(other.longest)
                .map(|(left, right)| core::cmp::max(left, right)),
        }
    }
}

/// Whether a cast to `data_type` keeps every character of a string.
fn keeps_characters(data_type: &DataType) -> bool {
    matches!(
        data_type,
        DataType::Text
            | DataType::Varchar(None)
            | DataType::CharacterVarying(None)
            | DataType::CharVarying(None)
            | DataType::NationalCharacterVarying(None)
            | DataType::NationalCharVarying(None)
            | DataType::NcharVarying(None)
    )
}

/// The operand of `expr` when it is a cast keeping every character of a
/// string, or of a string array when `array` is set.
fn character_keeping_cast(expr: &Expr, array: bool) -> Option<&Expr> {
    let Expr::Cast { kind: CastKind::Cast | CastKind::DoubleColon, expr, data_type, format: None } =
        expr
    else {
        return None;
    };
    let keeps = if array {
        matches!(
            data_type,
            DataType::Array(
                ArrayElemTypeDef::SquareBracket(element, _)
                    | ArrayElemTypeDef::Qualified(element, _)
            ) if keeps_characters(element)
        )
    } else {
        keeps_characters(data_type)
    };
    keeps.then_some(expr)
}

/// The column `expr` reads, seen through casts keeping its characters.
fn listed_column(expr: &Expr) -> Option<&Ident> {
    match unnested(expr) {
        Expr::Identifier(ident) => Some(ident),
        cast => listed_column(character_keeping_cast(cast, false)?),
    }
}

/// The string `expr` spells, seen through casts keeping its characters.
fn text_literal(expr: &Expr) -> Option<&str> {
    match unnested(expr) {
        Expr::Value(value) => {
            match &value.value {
                Value::SingleQuotedString(literal) => Some(literal),
                _ => None,
            }
        }
        cast => text_literal(character_keeping_cast(cast, false)?),
    }
}

/// The elements of the array `expr` builds, seen through casts keeping their
/// characters.
fn array_elements(expr: &Expr) -> Option<&[Expr]> {
    match unnested(expr) {
        Expr::Array(array) => Some(&array.elem),
        cast => array_elements(character_keeping_cast(cast, true)?),
    }
}

/// The lengths of `literals` when every one of them is a string literal.
fn literal_lengths(literals: &[Expr]) -> Option<TextLengths> {
    let (first, rest) = literals.split_first()?;
    rest.iter().try_fold(TextLengths::of(text_literal(first)?), |lengths, literal| {
        Some(lengths.union(TextLengths::of(text_literal(literal)?)))
    })
}

/// The column `expr` holds to listed string literals, with their lengths,
/// when `expr` is `col IN (...)`, `col = ANY (ARRAY[...])` or an `OR` of
/// equalities between the column and a literal.
fn listed_literal_lengths(expr: &Expr) -> Option<(&Ident, TextLengths)> {
    match unnested(expr) {
        Expr::In { expr, target: InTarget::List(list), negated: false, .. } => {
            Some((listed_column(expr)?, literal_lengths(list)?))
        }
        Expr::AnyOp { left, compare_op: BinaryOperator::Eq, right, .. } => {
            Some((listed_column(left)?, literal_lengths(array_elements(right)?)?))
        }
        Expr::BinaryOp { left, op: BinaryOperator::Eq, right } => {
            let (column, literal) = listed_column(left)
                .zip(text_literal(right))
                .or_else(|| listed_column(right).zip(text_literal(left)))?;
            Some((column, TextLengths::of(literal)))
        }
        Expr::BinaryOp { left, op: BinaryOperator::Or, right } => {
            let (column, left) = listed_literal_lengths(left)?;
            let (other, right) = listed_literal_lengths(right)?;
            (column == other).then(|| (column, left.union(right)))
        }
        _ => None,
    }
}

/// The lengths of the strings the `LIKE` pattern `pattern` matches, `escape`
/// being the character its `ESCAPE` clause names, when every dialect reads
/// the pattern alike.
fn like_pattern_lengths(pattern: &str, escape: Option<char>) -> Option<TextLengths> {
    let mut characters = pattern.chars();
    let mut fixed = 0;
    let mut open = false;
    while let Some(character) = characters.next() {
        match character {
            _ if Some(character) == escape => {
                characters.next()?;
            }
            '%' => {
                open = true;
                continue;
            }
            // PostgreSQL and MySQL escape with a backslash by default, which
            // SQLite and SQL Server read as itself.
            '\\' if escape.is_none() => return None,
            // SQL Server reads a bracket expression as one character.
            '[' => return None,
            _ => {}
        }
        fixed += 1;
    }
    Some(TextLengths { shortest: fixed, longest: (!open).then_some(fixed) })
}

/// The lengths of the strings the SQLite `GLOB` pattern `pattern` matches,
/// when each of its bracket expressions closes.
fn glob_pattern_lengths(pattern: &str) -> Option<TextLengths> {
    let mut characters = pattern.chars();
    let mut fixed = 0;
    let mut open = false;
    while let Some(character) = characters.next() {
        match character {
            '*' => {
                open = true;
                continue;
            }
            '[' => {
                // The first member of a set, `]` included, never closes it.
                if characters.next()? == '^' {
                    characters.next()?;
                }
                characters.find(|&member| member == ']')?;
            }
            _ => {}
        }
        fixed += 1;
    }
    Some(TextLengths { shortest: fixed, longest: (!open).then_some(fixed) })
}

/// The column `expr` matches against a `LIKE` or `GLOB` pattern literal, with
/// the lengths of the strings that pattern matches.
fn pattern_lengths(expr: &Expr) -> Option<(&Ident, TextLengths)> {
    match unnested(expr) {
        Expr::Like { negated: false, any: false, expr, pattern, escape_char } => {
            let escape = match escape_char.as_deref() {
                Some(escape) => {
                    let mut characters = text_literal(escape)?.chars();
                    let escape = characters.next()?;
                    if characters.next().is_some() {
                        return None;
                    }
                    Some(escape)
                }
                None => None,
            };
            Some((listed_column(expr)?, like_pattern_lengths(text_literal(pattern)?, escape)?))
        }
        Expr::BinaryOp { left, op: BinaryOperator::Glob, right } => {
            Some((listed_column(left)?, glob_pattern_lengths(text_literal(right)?)?))
        }
        _ => None,
    }
}

/// The lengths of the text SQLite's one-argument `date`, `time` or `datetime`
/// call `call` answers, a year before 1 taking a leading `-`.
fn formatted_lengths(call: &Expr) -> Option<TextLengths> {
    let Expr::Function(Function { name, args: FunctionArguments::List(list), .. }) = unnested(call)
    else {
        return None;
    };
    if list.args.len() != 1 {
        return None;
    }
    let name = name.to_string();
    let (shortest, longest) = if name.eq_ignore_ascii_case("date") {
        (10, 11)
    } else if name.eq_ignore_ascii_case("time") {
        (8, 8)
    } else if name.eq_ignore_ascii_case("datetime") {
        (19, 20)
    } else {
        return None;
    };
    Some(TextLengths { shortest, longest: Some(longest) })
}

/// The column `expr` holds to the text a SQLite `date`, `time` or
/// `datetime` call answers, with the lengths of that text, when `expr` is
/// `col IS call` or `col IS NOT DISTINCT FROM call`, either way around.
///
/// `=` admits any string the call answers `NULL` for, so it bounds nothing.
fn formatted_column_lengths(expr: &Expr) -> Option<(&Ident, TextLengths)> {
    let (Expr::BinaryOp { left, op: BinaryOperator::Is, right }
    | Expr::IsNotDistinctFrom(left, right)) = unnested(expr)
    else {
        return None;
    };
    listed_column(left)
        .zip(formatted_lengths(right))
        .or_else(|| listed_column(right).zip(formatted_lengths(left)))
}

/// Whether equality under `collation` holds only between identical strings,
/// so a listed literal fixes the characters of the value equal to it.
fn equality_is_identity(collation: &ColumnCollation<'_>, sqlite: bool) -> bool {
    match collation {
        ColumnCollation::DatabaseDefault => true,
        ColumnCollation::Named(named) => {
            named.postgres_deterministic() != Some(false)
                && named.mysql_padding() != Some(MySqlCollationPadding::PadSpace)
                && !(sqlite && named.name().name().eq_ignore_ascii_case("rtrim"))
        }
        ColumnCollation::Unknown => false,
    }
}

/// The textual column of `check_constraint` that `expr` holds to listed string
/// literals, to a `LIKE` or `GLOB` pattern, or to the text a SQLite `date`,
/// `time` or `datetime` call answers, with the lengths of the strings it
/// admits, limited to `target_col` when given.
fn admitted_lengths<'expr, C>(
    database: &C::DB,
    expr: &'expr Expr,
    check_constraint: &C,
    target_col: Option<&str>,
) -> Result<Option<(&'expr Ident, TextLengths)>, LookupError>
where
    C: CheckConstraintLike,
{
    let sqlite = database.dialect().sqlparser_dialect().is::<SQLiteDialect>();
    let Some((column, lengths)) = listed_literal_lengths(expr)
        .or_else(|| pattern_lengths(expr))
        .or_else(|| sqlite.then(|| formatted_column_lengths(expr)).flatten())
    else {
        return Ok(None);
    };
    if target_col.is_some_and(|target| column.value != target) {
        return Ok(None);
    }
    let Some(checked) = check_constraint
        .columns(database)?
        .find(|candidate| {
            database.identifier_case().identifiers_match(
                candidate.column_name(),
                candidate.column_name_is_quoted(),
                &column.value,
                column.quote_style.is_some(),
            )
        })
        .filter(|candidate| candidate.data_type(database).is_textual(database))
    else {
        return Ok(None);
    };
    Ok(equality_is_identity(&checked.collation(database)?, sqlite).then_some((column, lengths)))
}

/// The direction of the length bound we are checking for.
#[derive(Clone, Copy, PartialEq, Eq)]
enum BoundDirection {
    /// Inclusive minimum length (e.g. `LEN > 5` -> 6)
    Lower,
    /// Strict maximum length (e.g. `LEN < 5` -> 5)
    Upper,
}

/// A length bound a check holds one column to.
#[derive(Clone, Copy)]
struct ColumnBound<'expr> {
    column: &'expr Ident,
    limit: usize,
}

/// Whether `left` and `right` name one column.
fn same_column(left: &Ident, right: &Ident, case: IdentifierCase) -> bool {
    case.identifiers_match(
        &left.value,
        left.quote_style.is_some(),
        &right.value,
        right.quote_style.is_some(),
    )
}

impl BoundDirection {
    /// The bound left when both `left` and `right` hold.
    fn tighter<'expr>(
        self,
        left: ColumnBound<'expr>,
        right: ColumnBound<'expr>,
    ) -> ColumnBound<'expr> {
        match self {
            Self::Upper => core::cmp::min_by_key(left, right, |bound| bound.limit),
            Self::Lower => core::cmp::max_by_key(left, right, |bound| bound.limit),
        }
    }

    /// The bound left when either `left` or `right` holds.
    fn looser<'expr>(
        self,
        left: ColumnBound<'expr>,
        right: ColumnBound<'expr>,
    ) -> ColumnBound<'expr> {
        match self {
            Self::Upper => core::cmp::max_by_key(left, right, |bound| bound.limit),
            Self::Lower => core::cmp::min_by_key(left, right, |bound| bound.limit),
        }
    }

    /// The bound a length comparison against `value` sets, `inclusive` when
    /// the comparison admits `value` itself.
    fn limit(self, value: usize, inclusive: bool) -> usize {
        match (self, inclusive) {
            (Self::Upper, true) | (Self::Lower, false) => value + 1,
            (Self::Upper, false) | (Self::Lower, true) => value,
        }
    }
}

/// Helper to resolve the global bound for a column.
/// This prevents infinite recursion by tracking visited columns.
fn resolve_global_bound<C>(
    database: &C::DB,
    table: &<C::DB as DatabaseLike>::Table,
    target_col: &str,
    visited_cols: &mut Vec<String>,
    direction: BoundDirection,
) -> Result<Option<usize>, LookupError>
where
    C: CheckConstraintLike,
{
    visited_cols.push(target_col.to_string());

    let mut bound_agg = None;

    for constraint in table.check_constraints(database)? {
        let cc: &C = constraint.borrow();
        let expr = cc.expression(database);
        if let Some(bound) = check_text_length_bound_recursive(
            database,
            expr,
            cc,
            Some(target_col),
            visited_cols,
            direction,
        )? {
            bound_agg = match (bound_agg, direction) {
                (Some(current), BoundDirection::Upper) => {
                    Some(core::cmp::min(current, bound.limit))
                }
                (Some(current), BoundDirection::Lower) => {
                    Some(core::cmp::max(current, bound.limit))
                }
                (None, _) => Some(bound.limit),
            };
        }
    }

    visited_cols.pop();
    Ok(bound_agg)
}

/// Helper to extract length limit from an expression
#[allow(clippy::too_many_arguments)]
fn get_length_bound<'expr, C>(
    database: &C::DB,
    func_expr: &'expr Expr,
    op: &BinaryOperator,
    val_expr: &Expr,
    check_constraint: &C,
    target_col: Option<&str>,
    visited_cols: &mut Vec<String>,
    direction: BoundDirection,
) -> Result<Option<ColumnBound<'expr>>, LookupError>
where
    C: CheckConstraintLike,
{
    // Check Operator matches direction
    let is_inclusive = match (direction, op) {
        (BoundDirection::Upper, BinaryOperator::Lt)
        | (BoundDirection::Lower, BinaryOperator::Gt) => false,
        (BoundDirection::Upper, BinaryOperator::LtEq)
        | (BoundDirection::Lower, BinaryOperator::GtEq)
        | (_, BinaryOperator::Eq) => true,
        _ => return Ok(None),
    };

    // Parse Left Side: Function(col_ident)
    let Expr::Function(Function { name, args, .. }) = func_expr else {
        return Ok(None);
    };

    let name_str = name.to_string();
    let valid_funcs = ["length", "len", "char_length", "character_length", "octet_length"];
    if !valid_funcs.iter().any(|&f| name_str.eq_ignore_ascii_case(f)) {
        return Ok(None);
    }

    let args_list = match args {
        FunctionArguments::List(list) => &list.args,
        _ => return Ok(None),
    };
    if args_list.len() != 1 {
        return Ok(None);
    }
    let FunctionArg::Unnamed(FunctionArgExpr::Expr(Expr::Identifier(col_ident))) = &args_list[0]
    else {
        return Ok(None);
    };

    // Check if col_ident matches target_col if specified
    if target_col.is_some_and(|target| col_ident.value != target) {
        return Ok(None);
    }

    // Verify it's a textual column
    if !check_constraint
        .column(database, &col_ident.value, database.identifier_case())?
        .is_some_and(|c| c.data_type(database).is_textual(database))
    {
        return Ok(None);
    }

    // A character takes one to four bytes in every server encoding, so a
    // byte count bounds the characters from above as it stands and from
    // below only at a quarter of itself.
    let counted = |limit: usize| {
        if counts_bytes(name) && direction == BoundDirection::Lower {
            limit.div_ceil(4)
        } else {
            limit
        }
    };

    // Check Right Side
    // Case 1: Constant Number
    if let Expr::Value(val) = val_expr
        && let Value::Number(num_str, _) = &val.value
        && let Ok(limit) = num_str.parse::<usize>()
    {
        return Ok(Some(ColumnBound {
            column: col_ident,
            limit: counted(direction.limit(limit, is_inclusive)),
        }));
    }

    // Case 2: Another Function Call (Transitive Check)
    if let Expr::Function(Function { name: inner_name, args: inner_args, .. }) = val_expr {
        let inner_name_str = inner_name.to_string();
        if valid_funcs.iter().any(|&f| inner_name_str.eq_ignore_ascii_case(f)) {
            let inner_args_list = match inner_args {
                FunctionArguments::List(list) => &list.args,
                _ => return Ok(None),
            };
            if inner_args_list.len() == 1
                && let FunctionArg::Unnamed(FunctionArgExpr::Expr(Expr::Identifier(
                    inner_col_ident,
                ))) = &inner_args_list[0]
            {
                // We need to resolve the bound for `inner_col` with the SAME
                // direction. len(A) < len(B) AND len(B) < 10 =>
                // len(A) < 10 (Upper transitive)
                // len(A) > len(B) AND len(B) > 10 => len(A) > 10 (Lower
                // transitive)

                // Avoid cycles
                if visited_cols.contains(&inner_col_ident.value) {
                    return Ok(None);
                }

                let table = check_constraint.table(database)?;
                if let Some(limit) = resolve_global_bound::<C>(
                    database,
                    table,
                    &inner_col_ident.value,
                    visited_cols,
                    direction,
                )? {
                    // Below `limit` characters a column holds at most four
                    // bytes for each character it may hold.
                    let limit = if counts_bytes(inner_name) && direction == BoundDirection::Upper {
                        limit.saturating_sub(1).saturating_mul(4).saturating_add(1)
                    } else {
                        limit
                    };
                    return Ok(Some(ColumnBound {
                        column: col_ident,
                        limit: counted(direction.limit(limit, is_inclusive)),
                    }));
                }
            }
        }
    }

    Ok(None)
}

/// Whether the length function `name` counts bytes rather than characters.
fn counts_bytes(name: &ObjectName) -> bool {
    name.to_string().eq_ignore_ascii_case("octet_length")
}

/// Helper function to recursively determine the bound of a text length
/// constraint.
fn check_text_length_bound_recursive<'expr, C>(
    database: &C::DB,
    expr: &'expr Expr,
    check_constraint: &C,
    target_col: Option<&str>,
    visited_cols: &mut Vec<String>,
    direction: BoundDirection,
) -> Result<Option<ColumnBound<'expr>>, LookupError>
where
    C: CheckConstraintLike,
{
    if let Some((column, lengths)) = admitted_lengths(database, expr, check_constraint, target_col)?
    {
        let limit = match direction {
            BoundDirection::Upper => lengths.longest.map(|longest| longest + 1),
            BoundDirection::Lower => Some(lengths.shortest),
        };
        return Ok(limit.map(|limit| ColumnBound { column, limit }));
    }
    match expr {
        Expr::BinaryOp { left, op, right } => {
            // Check direct comparison: func(col) <op> right
            if let Some(bound) = get_length_bound(
                database,
                left,
                op,
                right,
                check_constraint,
                target_col,
                visited_cols,
                direction,
            )? {
                return Ok(Some(bound));
            }
            // Check reversed comparison: right <op> func(col)
            // If checking Upper Bound (func(col) < N), we might see N >
            // func(col). N > func(col) is equivalent to func(col) <
            // N. If `op` is Gt, `swap` is Lt. `get_length_bound`
            // accepts `Lt` for `Upper`.
            if let Some(bound) = get_length_bound(
                database,
                right,
                &swap_cmp_op(op),
                left,
                check_constraint,
                target_col,
                visited_cols,
                direction,
            )? {
                return Ok(Some(bound));
            }

            if matches!(op, BinaryOperator::And | BinaryOperator::Or) {
                let left = check_text_length_bound_recursive(
                    database,
                    left,
                    check_constraint,
                    target_col,
                    visited_cols,
                    direction,
                )?;
                let right = check_text_length_bound_recursive(
                    database,
                    right,
                    check_constraint,
                    target_col,
                    visited_cols,
                    direction,
                )?;
                return Ok(match (op, left, right) {
                    (BinaryOperator::And, Some(left), Some(right)) => {
                        Some(direction.tighter(left, right))
                    }
                    (BinaryOperator::And, bound, None) | (BinaryOperator::And, None, bound) => {
                        bound
                    }
                    (BinaryOperator::Or, Some(left), Some(right))
                        if same_column(left.column, right.column, database.identifier_case()) =>
                    {
                        Some(direction.looser(left, right))
                    }
                    _ => None,
                });
            }
            Ok(None)
        }
        Expr::Nested(inner) => {
            check_text_length_bound_recursive(
                database,
                inner,
                check_constraint,
                target_col,
                visited_cols,
                direction,
            )
        }
        Expr::Between { expr, negated: false, low, high } => {
            let (op, limit) = match direction {
                BoundDirection::Upper => (BinaryOperator::LtEq, high),
                BoundDirection::Lower => (BinaryOperator::GtEq, low),
            };
            get_length_bound(
                database,
                expr,
                &op,
                limit,
                check_constraint,
                target_col,
                visited_cols,
                direction,
            )
        }
        _ => Ok(None),
    }
}

/// The textual column of `check_constraint` that `length <op> limit` holds to
/// a length of at least one, `limit` being a number literal.
fn nonzero_length_column<'expr, C>(
    database: &C::DB,
    length: &'expr Expr,
    op: &BinaryOperator,
    limit: &Expr,
    check_constraint: &C,
) -> Result<Option<&'expr Ident>, LookupError>
where
    C: CheckConstraintLike,
{
    if !matches!(limit, Expr::Value(_)) {
        return Ok(None);
    }
    Ok(get_length_bound(
        database,
        length,
        op,
        limit,
        check_constraint,
        None,
        &mut Vec::new(),
        BoundDirection::Lower,
    )?
    .filter(|bound| bound.limit >= 1)
    .map(|bound| bound.column))
}

/// The textual column of `check_constraint` for which `expr` rejects the
/// empty string.
fn not_empty_text_column<'expr, C>(
    database: &C::DB,
    expr: &'expr Expr,
    check_constraint: &C,
) -> Result<Option<&'expr Ident>, LookupError>
where
    C: CheckConstraintLike,
{
    if let Some((column, lengths)) = admitted_lengths(database, expr, check_constraint, None)?
        && lengths.shortest > 0
    {
        return Ok(Some(column));
    }
    match expr {
        Expr::BinaryOp { left, op, right } => {
            if matches!(op, BinaryOperator::NotEq) {
                for (col_expr, val_expr) in
                    [(left.as_ref(), right.as_ref()), (right.as_ref(), left.as_ref())]
                {
                    if let (Expr::Identifier(ident), Expr::Value(val_wrapper)) =
                        (col_expr, val_expr)
                        && let Value::SingleQuotedString(s) = &val_wrapper.value
                        && s.is_empty()
                        && check_constraint
                            .column(database, &ident.value, database.identifier_case())?
                            .is_some_and(|c| c.data_type(database).is_textual(database))
                    {
                        return Ok(Some(ident));
                    }
                }
            }

            if let Some(column) =
                nonzero_length_column(database, left, op, right, check_constraint)?
            {
                return Ok(Some(column));
            }
            if let Some(column) =
                nonzero_length_column(database, right, &swap_cmp_op(op), left, check_constraint)?
            {
                return Ok(Some(column));
            }

            match op {
                BinaryOperator::And => {
                    if let Some(column) = not_empty_text_column(database, left, check_constraint)? {
                        return Ok(Some(column));
                    }
                    not_empty_text_column(database, right, check_constraint)
                }
                BinaryOperator::Or => {
                    let left = not_empty_text_column(database, left, check_constraint)?;
                    let right = not_empty_text_column(database, right, check_constraint)?;
                    Ok(left
                        .zip(right)
                        .filter(|(left, right)| {
                            same_column(left, right, database.identifier_case())
                        })
                        .map(|(left, _)| left))
                }
                _ => Ok(None),
            }
        }
        Expr::Nested(inner) => not_empty_text_column(database, inner, check_constraint),
        Expr::Between { expr, negated: false, low, .. } => {
            nonzero_length_column(database, expr, &BinaryOperator::GtEq, low, check_constraint)
        }
        _ => Ok(None),
    }
}

/// The constraints among `checks` that are not tautologies, in order.
pub(crate) fn non_tautological<'db, C: CheckConstraintLike>(
    checks: impl Iterator<Item = &'db C>,
    database: &C::DB,
) -> Result<Vec<&'db C>, LookupError> {
    let mut kept = Vec::new();
    for check in checks {
        if !check.is_tautology(database)? {
            kept.push(check);
        }
    }
    Ok(kept)
}

/// A check constraint is a rule that specifies a condition that must be met
/// for data to be inserted or updated in a table. This trait represents such
/// a check constraint in a database-agnostic way.
pub trait CheckConstraintLike:
    Clone
    + Send
    + Sync
    + Eq
    + Ord
    + Debug
    + Metadata
    + Borrow<<<Self as CheckConstraintLike>::DB as DatabaseLike>::CheckConstraint>
{
    /// The type of the database that this column belongs to.
    type DB: DatabaseLike<CheckConstraint: Borrow<Self>>;

    /// Returns stored occurrence bindings, or `None` when unavailable.
    ///
    /// # Errors
    ///
    /// Returns errors resolving stored catalog selections.
    fn expression_bindings<'db>(
        &'db self,
        _database: &'db Self::DB,
    ) -> Result<Option<crate::structs::ExpressionBindings<'db, Self::DB>>, LookupError> {
        Ok(None)
    }

    /// Returns the expression of the check constraint as an SQL AST node.
    ///
    /// # Arguments
    ///
    /// * `database` - A reference to the database instance to query the check
    ///   constraint from.
    ///
    /// # Example
    ///
    /// ```rust
    /// #  fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    ///
    /// let db = ParserDB::parse::<GenericDialect>(
    ///     "CREATE TABLE my_table (id INT CHECK (id > 0), name TEXT CHECK (length(name) > 0));",
    /// )?;
    /// let table =
    ///     db.table_by_target(TargetName::new("my_table", false), IdentifierCase::AsWritten)?.unwrap();
    /// let check_constraints: Vec<_> =
    ///     table.check_constraints(&db)?.map(|cc| cc.expression(&db).to_string()).collect();
    /// assert_eq!(check_constraints, vec!["id > 0", "length(name) > 0"]);
    /// # Ok(())
    /// # }
    /// ```
    fn expression<'db>(&'db self, database: &'db Self::DB) -> &'db Expr;

    /// Returns whether the check was written `NO INHERIT`, staying on the
    /// table declaring it rather than passing to the tables inheriting from
    /// it.
    ///
    /// Defaults to `false`, which is what every check not spelling the
    /// attribute means.
    ///
    /// # Example
    ///
    /// ```rust
    /// #  fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    /// use sqlparser::dialect::PostgreSqlDialect;
    ///
    /// let db = ParserDB::parse::<PostgreSqlDialect>(
    ///     "CREATE TABLE par (id INT, CONSTRAINT own CHECK (id > 0) NO INHERIT, CHECK (id < 9));",
    /// )?;
    /// let table =
    ///     db.table_by_target(TargetName::new("par", false), IdentifierCase::AsWritten)?.unwrap();
    /// let check_constraints: Vec<_> = table.check_constraints(&db)?.collect();
    /// let [own, passed] = &check_constraints.as_slice() else {
    ///     panic!("Expected two check constraints");
    /// };
    /// assert!(own.no_inherit());
    /// assert!(!passed.no_inherit());
    /// # Ok(())
    /// # }
    /// ```
    #[inline]
    fn no_inherit(&self) -> bool {
        false
    }

    /// Returns whether the database checks rows against the constraint. A
    /// check written `NOT ENFORCED` is never checked.
    ///
    /// Defaults to `true`, which is what every check not spelling the
    /// attribute means.
    ///
    /// # Example
    ///
    /// ```rust
    /// # fn main() -> Result<(), sql_traits::errors::Error> {
    /// use sql_traits::prelude::*;
    /// use sqlparser::dialect::PostgreSqlDialect;
    ///
    /// let db = ParserDB::parse::<PostgreSqlDialect>(
    ///     "CREATE TABLE orders (amount INT, CHECK (amount > 0) NOT ENFORCED, CHECK (amount < 9));",
    /// )?;
    /// let table = db.tables().next().unwrap();
    /// let enforced: Vec<_> = table.check_constraints(&db)?.map(|check| check.is_enforced()).collect();
    /// assert_eq!(enforced, [false, true]);
    /// # Ok(())
    /// # }
    /// ```
    #[inline]
    fn is_enforced(&self) -> bool {
        true
    }

    /// Returns whether the rows the table held when the check arrived have
    /// been checked against it.
    ///
    /// False for a check added `NOT VALID` until `ALTER TABLE ... VALIDATE
    /// CONSTRAINT` runs, and always false for a check written `NOT
    /// ENFORCED`, matching `pg_constraint.convalidated`. New rows are checked
    /// only when the check is enforced. Defaults to `true`, which is what
    /// every check neither added `NOT VALID` nor written `NOT ENFORCED` means.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold the table of this check constraint.
    ///
    /// # Example
    ///
    /// ```rust
    /// #  fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    /// use sqlparser::dialect::PostgreSqlDialect;
    ///
    /// let added = "CREATE TABLE orders (amount INT);
    ///     ALTER TABLE orders ADD CONSTRAINT positive CHECK (amount > 0) NOT VALID;";
    /// for (sql, validated) in [
    ///     (added.to_owned(), false),
    ///     (format!("{added} ALTER TABLE orders VALIDATE CONSTRAINT positive;"), true),
    /// ] {
    ///     let db = ParserDB::parse::<PostgreSqlDialect>(&sql)?;
    ///     let table = db
    ///         .table_by_target(TargetName::new("orders", false), IdentifierCase::AsWritten)?
    ///         .unwrap();
    ///     let check = table.check_constraints(&db)?.next().unwrap();
    ///     assert_eq!(check.is_validated(&db)?, validated);
    /// }
    /// # Ok(())
    /// # }
    /// ```
    #[inline]
    fn is_validated(&self, _database: &Self::DB) -> Result<bool, LookupError> {
        Ok(true)
    }

    /// Returns the name the check answers to: the one written, or on
    /// PostgreSQL the one it was given when it was created, which renaming
    /// the table or a column later leaves alone. A written name is returned as
    /// PostgreSQL stores it.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold the table of this check constraint.
    ///
    /// # Example
    ///
    /// ```rust
    /// #  fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::{errors::LookupError, prelude::*};
    /// use sqlparser::dialect::PostgreSqlDialect;
    ///
    /// let db = ParserDB::parse::<PostgreSqlDialect>(
    ///     "CREATE TABLE orders (amount INT CHECK (amount > 0), CONSTRAINT Capped CHECK (amount < 99));
    ///      ALTER TABLE orders RENAME TO purchases;",
    /// )?;
    /// let table = db
    ///     .table_by_target(TargetName::new("purchases", false), IdentifierCase::AsWritten)?
    ///     .unwrap();
    /// let names = table
    ///     .check_constraints(&db)?
    ///     .map(|check| Ok(check.constraint_name(&db)?.map(|name| name.into_owned())))
    ///     .collect::<Result<Vec<_>, LookupError>>()?;
    /// assert_eq!(names, [Some("orders_amount_check".to_owned()), Some("capped".to_owned())]);
    /// # Ok(())
    /// # }
    /// ```
    fn constraint_name<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<Option<Cow<'db, str>>, LookupError>;

    /// Returns the documentation `COMMENT ON CONSTRAINT` gave the check,
    /// reached by the name [`Self::constraint_name`] answers.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold the table of this check constraint.
    ///
    /// # Example
    ///
    /// ```rust
    /// # fn main() -> Result<(), sql_traits::errors::Error> {
    /// use sql_traits::prelude::*;
    /// use sqlparser::dialect::PostgreSqlDialect;
    ///
    /// let db = ParserDB::parse::<PostgreSqlDialect>(
    ///     "CREATE TABLE orders (amount INT CHECK (amount > 0));
    ///      COMMENT ON CONSTRAINT orders_amount_check ON orders IS 'never free';",
    /// )?;
    /// let table =
    ///     db.table_by_target(TargetName::new("orders", false), IdentifierCase::AsWritten)?.unwrap();
    /// let check = table.check_constraints(&db)?.next().unwrap();
    /// assert_eq!(check.constraint_doc(&db)?, Some("never free"));
    /// # Ok(())
    /// # }
    /// ```
    fn constraint_doc<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<Option<&'db str>, LookupError>
    where
        Self: 'db;

    /// Returns a reference to the table that the check constraint is defined
    /// on.
    ///
    /// # Arguments
    ///
    /// * `database` - A reference to the database instance to query the table
    ///   from.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold this check constraint.
    ///
    /// # Example
    ///
    /// ```rust
    /// #  fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    ///
    /// let db = ParserDB::parse::<GenericDialect>("CREATE TABLE my_table (id INT, CHECK (id > 0));")?;
    /// let table =
    ///     db.table_by_target(TargetName::new("my_table", false), IdentifierCase::AsWritten)?.unwrap();
    /// let check_constraints: Vec<_> = table.check_constraints(&db)?.collect();
    /// let cc = check_constraints[0];
    /// let table_ref = CheckConstraintLike::table(cc, &db)?;
    /// assert_eq!(table_ref, table);
    /// # Ok(())
    /// # }
    /// ```
    fn table<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<&'db <Self::DB as DatabaseLike>::Table, LookupError>;

    /// Iterates over the columns involved in the check constraint.
    ///
    /// # Arguments
    ///
    /// * `database` - A reference to the database instance to query the columns
    ///   from.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold this check constraint.
    ///
    /// # Example
    ///
    /// ```rust
    /// #  fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    ///
    /// let db = ParserDB::parse::<GenericDialect>("CREATE TABLE my_table (id INT, name TEXT, CHECK ((id, name) = (1, 'test')), CHECK (length(name) > 0), CHECK (id BETWEEN 1 AND 10), CHECK (id IS NOT NULL));")?;
    /// let table = db.table_by_target(TargetName::new("my_table", false), IdentifierCase::AsWritten)?.unwrap();
    /// let columns = table.columns(&db)?.collect::<Vec<_>>();
    /// let [id, name] = &columns.as_slice() else {
    ///     panic!("Expected two columns");
    /// };
    /// let check_constraints: Vec<_> = table.check_constraints(&db)?.collect();
    /// let [cc1, cc2, cc3, cc4] = &check_constraints.as_slice() else {
    ///     panic!("Expected four check constraints");
    /// };
    /// assert_eq!(cc1.columns(&db)?.collect::<Vec<_>>(), vec![*id, *name]);
    /// assert_eq!(cc2.columns(&db)?.collect::<Vec<_>>(), vec![*name]);
    /// assert_eq!(cc3.columns(&db)?.collect::<Vec<_>>(), vec![*id]);
    /// assert_eq!(cc4.columns(&db)?.collect::<Vec<_>>(), vec![*id]);
    /// # Ok(())
    /// # }
    /// ```
    fn columns<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<impl Iterator<Item = &'db <Self::DB as DatabaseLike>::Column>, LookupError>;

    /// Returns the number of columns involved in the check constraint.
    ///
    /// # Arguments
    ///
    /// * `database` - A reference to the database instance to query the columns
    ///   from.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold this check constraint.
    ///
    /// # Example
    ///
    /// ```rust
    /// #  fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    ///
    /// let db = ParserDB::parse::<GenericDialect>(
    ///     "CREATE TABLE my_table (id INT CHECK (id > 0), name TEXT CHECK (length(name) > 0));",
    /// )?;
    /// let table =
    ///     db.table_by_target(TargetName::new("my_table", false), IdentifierCase::AsWritten)?.unwrap();
    /// let check_constraints: Vec<_> = table.check_constraints(&db)?.collect();
    /// let [cc1, cc2] = &check_constraints.as_slice() else {
    ///     panic!("Expected two check constraints");
    /// };
    /// assert_eq!(cc1.number_of_columns(&db)?, 1);
    /// assert_eq!(cc2.number_of_columns(&db)?, 1);
    /// # Ok(())
    /// # }
    /// ```
    #[inline]
    fn number_of_columns(&self, database: &Self::DB) -> Result<usize, LookupError> {
        Ok(self.columns(database)?.count())
    }

    /// Returns a reference to the requested column by name, if any.
    ///
    /// # Arguments
    ///
    /// * `database` - A reference to the database instance to query the columns
    ///   from.
    /// * `name` - The name of the column to retrieve.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold this check constraint.
    ///
    /// # Example
    ///
    /// ```rust
    /// #  fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    ///
    /// let db = ParserDB::parse::<GenericDialect>(
    ///     "CREATE TABLE my_table (id INT CHECK (id > 0), name TEXT CHECK (length(name) > 0));",
    /// )?;
    ///
    /// let table =
    ///     db.table_by_target(TargetName::new("my_table", false), IdentifierCase::AsWritten)?.unwrap();
    /// let columns = table.columns(&db)?.collect::<Vec<_>>();
    /// let [id, name] = &columns.as_slice() else {
    ///     panic!("Expected two columns");
    /// };
    /// let check_constraints: Vec<_> = table.check_constraints(&db)?.collect();
    /// let [cc1, cc2] = &check_constraints.as_slice() else {
    ///     panic!("Expected two check constraints");
    /// };
    /// let col = cc1.column(&db, "id", IdentifierCase::AsWritten)?.unwrap();
    /// assert_eq!(col, *id);
    /// assert!(cc2.column(&db, "id", IdentifierCase::AsWritten)?.is_none());
    /// # Ok(())
    /// # }
    /// ```
    #[inline]
    fn column<'db>(
        &'db self,
        database: &'db Self::DB,
        name: &str,
        case: IdentifierCase,
    ) -> Result<Option<&'db <Self::DB as DatabaseLike>::Column>, LookupError> {
        Ok(self.columns(database)?.find(|column| {
            case.names_stored(column.column_name(), column.column_name_is_quoted(), name)
        }))
    }

    /// Iterates over the functions used in the check constraint.
    ///
    /// # Arguments
    ///
    /// * `database` - A reference to the database instance to query the
    ///   functions from.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold this check constraint.
    ///
    /// # Example
    ///
    /// ```rust
    /// #  fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    ///
    /// let db = ParserDB::parse::<GenericDialect>(
    ///     "CREATE FUNCTION is_positive(INT) RETURNS BOOLEAN;
    ///        CREATE TABLE my_table (id INT CHECK (is_positive(id)));",
    /// )?;
    /// let table =
    ///     db.table_by_target(TargetName::new("my_table", false), IdentifierCase::AsWritten)?.unwrap();
    /// let check_constraints: Vec<_> = table.check_constraints(&db)?.collect();
    /// let [cc] = &check_constraints.as_slice() else {
    ///     panic!("Expected one check constraint");
    /// };
    /// let functions: Vec<_> = cc.functions(&db)?.collect();
    /// assert_eq!(functions.len(), 1);
    /// assert_eq!(functions[0].name(), "is_positive");
    /// # Ok(())
    /// # }
    /// ```
    fn functions<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<impl Iterator<Item = &'db <Self::DB as DatabaseLike>::Function> + 'db, LookupError>;

    /// Returns the functions one call in the constraint's expression may
    /// reach, resolved under the search path of the statement that wrote it.
    ///
    /// `call` is a [`WrittenCall`] of [`Self::expression`] at any depth,
    /// subqueries included. Resolution follows the rules of
    /// [`PolicyLike::functions_reached_by`](crate::traits::PolicyLike::functions_reached_by).
    /// An expression PostgreSQL's grammar writes like a call, such as
    /// `COALESCE` or `CURRENT_USER`, reaches no function.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold this check constraint, and [`LookupError::CallNotInExpression`]
    /// when `call` is not a node of its expression, which is matched by
    /// address.
    ///
    /// # Example
    ///
    /// ```rust
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    /// use sqlparser::{ast::Expr, dialect::PostgreSqlDialect};
    ///
    /// let db = ParserDB::parse::<PostgreSqlDialect>(
    ///     "CREATE TABLE users (name TEXT CHECK (initcap(name) = name));",
    /// )?;
    /// let table = db.tables().next().unwrap();
    /// let check = table.check_constraints(&db)?.next().unwrap();
    /// let Expr::BinaryOp { left, .. } = check.expression(&db) else { panic!() };
    /// let Expr::Function(call) = left.as_ref() else { panic!() };
    /// let reached: Vec<_> = check.functions_reached_by(call, &db)?.collect();
    /// assert_eq!(reached.len(), 1);
    /// assert_eq!(reached[0].target_name().to_string(), "pg_catalog.initcap");
    /// # Ok(())
    /// # }
    /// ```
    fn functions_reached_by<'db, 'call>(
        &'db self,
        call: impl Into<WrittenCall<'call>>,
        database: &'db Self::DB,
    ) -> Result<impl Iterator<Item = &'db <Self::DB as DatabaseLike>::Function> + 'db, LookupError>;

    /// Returns a reference to the requested function by name, if any.
    ///
    /// # Arguments
    ///
    /// * `database` - A reference to the database instance to query the
    ///   functions from.
    /// * `name` - The name of the function to retrieve.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold this check constraint.
    ///
    /// # Example
    ///
    /// ```rust
    /// #  fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    ///
    /// let db = ParserDB::parse::<GenericDialect>(
    ///     "CREATE FUNCTION is_positive(INT) RETURNS BOOLEAN;
    ///        CREATE TABLE my_table (id INT CHECK (is_positive(id)), age INT CHECK (age > 0));",
    /// )?;
    /// let table =
    ///     db.table_by_target(TargetName::new("my_table", false), IdentifierCase::AsWritten)?.unwrap();
    /// let check_constraints: Vec<_> = table.check_constraints(&db)?.collect();
    /// let [cc1, cc2] = &check_constraints.as_slice() else {
    ///     panic!("Expected two check constraints");
    /// };
    /// let func = cc1.function(&db, "is_positive")?.unwrap();
    /// assert_eq!(func.name(), "is_positive");
    /// assert!(cc2.function(&db, "is_positive")?.is_none());
    /// # Ok(())
    /// # }
    /// ```
    fn function<'db>(
        &'db self,
        database: &'db Self::DB,
        name: &str,
    ) -> Result<Option<&'db <Self::DB as DatabaseLike>::Function>, LookupError> {
        Ok(self.functions(database)?.find(|f| {
            crate::utils::identifier_resolution::stored_identifier_matches_lookup(
                f.name(),
                f.name_is_quoted(),
                name,
            )
        }))
    }

    /// Returns whether the check constraint involves any functions.
    ///
    /// # Arguments
    ///
    /// * `database` - A reference to the database instance to query the
    ///   functions from.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold this check constraint.
    ///
    /// # Example
    ///
    /// ```rust
    /// #  fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    ///
    /// let db = ParserDB::parse::<GenericDialect>(
    ///     "CREATE FUNCTION is_positive(INT) RETURNS BOOLEAN;
    ///        CREATE TABLE my_table (id INT CHECK (is_positive(id)), age INT CHECK (age > 0));",
    /// )?;
    /// let table =
    ///     db.table_by_target(TargetName::new("my_table", false), IdentifierCase::AsWritten)?.unwrap();
    /// let check_constraints: Vec<_> = table.check_constraints(&db)?.collect();
    /// let [cc1, cc2] = &check_constraints.as_slice() else {
    ///     panic!("Expected two check constraints");
    /// };
    /// assert!(cc1.has_functions(&db)?);
    /// assert!(!cc2.has_functions(&db)?);
    /// # Ok(())
    /// # }
    /// ```
    #[inline]
    fn has_functions(&self, database: &Self::DB) -> Result<bool, LookupError> {
        Ok(self.functions(database)?.next().is_some())
    }

    /// Returns whether the check constraint involves a specific column.
    ///
    /// # Arguments
    ///
    /// * `database` - A reference to the database instance to query the table
    ///   from.
    /// * `column` - A reference to the column to check for involvement.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold this check constraint.
    ///
    /// # Example
    ///
    /// ```rust
    /// #  fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    ///
    /// let db = ParserDB::parse::<GenericDialect>(
    ///     "CREATE TABLE my_table (id INT CHECK (id > 0), name TEXT CHECK (length(name) > 0));",
    /// )?;
    /// let table =
    ///     db.table_by_target(TargetName::new("my_table", false), IdentifierCase::AsWritten)?.unwrap();
    /// let columns = table.columns(&db)?.collect::<Vec<_>>();
    /// let [id, name] = &columns.as_slice() else {
    ///     panic!("Expected two columns");
    /// };
    /// let check_constraints: Vec<_> = table.check_constraints(&db)?.collect();
    /// let [cc1, cc2] = &check_constraints.as_slice() else {
    ///     panic!("Expected two check constraints");
    /// };
    /// assert!(cc1.involves_column(&db, id)?);
    /// assert!(!cc1.involves_column(&db, name)?);
    /// assert!(!cc2.involves_column(&db, id)?);
    /// assert!(cc2.involves_column(&db, name)?);
    /// # Ok(())
    /// # }
    /// ```
    fn involves_column(
        &self,
        database: &Self::DB,
        column: &<Self::DB as DatabaseLike>::Column,
    ) -> Result<bool, LookupError> {
        Ok(self.columns(database)?.any(|col| col == column))
    }

    /// Returns whether the check constraint admits every row on its own,
    /// its expression never false and never raising.
    ///
    /// The expression is read as [`Self::truth_under`] reads it under no
    /// assumption, so a check made redundant by another is no tautology here.
    /// [`Self::truth_under_other_checks`] answers that question.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold this check constraint.
    ///
    /// # Example
    ///
    /// ```rust
    /// # fn main() -> Result<(), sql_traits::errors::Error> {
    /// use sql_traits::prelude::*;
    /// use sqlparser::dialect::PostgreSqlDialect;
    ///
    /// let db = ParserDB::parse::<PostgreSqlDialect>(
    ///     "CREATE TABLE my_table (
    ///         col1 INT NOT NULL,
    ///         col2 INT,
    ///         CHECK (col1 IS NOT NULL),
    ///         CHECK (col2 > 5 OR col2 <= 5),
    ///         CHECK (col2 IS NOT NULL)
    ///     );",
    /// )?;
    /// let table =
    ///     db.table_by_target(TargetName::new("my_table", false), IdentifierCase::AsWritten)?.unwrap();
    /// let tautologies = table
    ///     .check_constraints(&db)?
    ///     .map(|check| check.is_tautology(&db))
    ///     .collect::<Result<Vec<_>, _>>()?;
    /// // A NULL col2 makes the second check NULL, which a CHECK admits.
    /// assert_eq!(tautologies, [true, true, false]);
    /// # Ok(())
    /// # }
    /// ```
    fn is_tautology(&self, database: &Self::DB) -> Result<bool, LookupError> {
        let truth = self.truth_under(database, &[])?;
        Ok(!truth.outcomes.falsity && truth.raising == Raising::Never)
    }

    /// Returns whether the check constraint admits no row on its own, its
    /// expression never true and never `NULL`.
    ///
    /// The expression is read as [`Self::is_tautology`] reads it. A check
    /// that is never true but may be `NULL` admits the rows where it is
    /// `NULL`, so it is no negation.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold this check constraint.
    ///
    /// # Example
    ///
    /// ```rust
    /// # fn main() -> Result<(), sql_traits::errors::Error> {
    /// use sql_traits::prelude::*;
    /// use sqlparser::dialect::PostgreSqlDialect;
    ///
    /// let db = ParserDB::parse::<PostgreSqlDialect>(
    ///     "CREATE TABLE my_table (
    ///         col1 INT NOT NULL,
    ///         col2 INT,
    ///         s1 TEXT NOT NULL CHECK (length(s1) < 5 AND length(s1) > 10),
    ///         s2 TEXT CHECK (length(s2) < 5 AND length(s2) > 10),
    ///         CHECK (col1 IS NULL),
    ///         CHECK (col1 > 10 AND col1 < 5),
    ///         CHECK (col2 IS NULL)
    ///     );",
    /// )?;
    /// let table =
    ///     db.table_by_target(TargetName::new("my_table", false), IdentifierCase::AsWritten)?.unwrap();
    /// let negations = table
    ///     .check_constraints(&db)?
    ///     .map(|check| check.is_negation(&db))
    ///     .collect::<Result<Vec<_>, _>>()?;
    /// // A NULL s2 makes its check NULL, which a CHECK admits.
    /// assert_eq!(negations, [true, false, true, true, false]);
    /// # Ok(())
    /// # }
    /// ```
    fn is_negation(&self, database: &Self::DB) -> Result<bool, LookupError> {
        let truth = self.truth_under(database, &[])?;
        Ok(!truth.outcomes.truth && !truth.outcomes.null)
    }

    /// Returns what the check constraint's expression can evaluate to on the
    /// rows of its table, under `assumptions` beside the column types,
    /// `NOT NULL`, the domain checks and the generated columns.
    ///
    /// The expression is read as [`TableLike::expression_truth`] reads it,
    /// its calls resolved under the path the check was created with. Under
    /// no assumption it answers what the check does on its own. Assumptions
    /// that admit no row together leave no outcome and no error.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold this check constraint, and [`LookupError::CheckNotOfTable`] when
    /// an assumed check is not one of its table's.
    ///
    /// # Example
    ///
    /// ```rust
    /// # fn main() -> Result<(), sql_traits::errors::Error> {
    /// use sql_traits::prelude::*;
    /// use sqlparser::dialect::PostgreSqlDialect;
    ///
    /// let db = ParserDB::parse::<PostgreSqlDialect>(
    ///     "CREATE TABLE u (y INT, CHECK (1 / 0 = 1), CHECK (y > 0), CHECK (y < 0));",
    /// )?;
    /// let table =
    ///     db.table_by_target(TargetName::new("u", false), IdentifierCase::AsWritten)?.unwrap();
    /// let &[raising, positive, negative] = &table.check_constraints(&db)?.collect::<Vec<_>>()[..]
    /// else {
    ///     unreachable!()
    /// };
    /// let on_its_own = raising.truth_under(&db, &[])?;
    /// assert_eq!(on_its_own, ExpressionTruth { outcomes: Outcomes::NONE, raising: Raising::Always });
    /// // A NULL y satisfies both y > 0 and y < 0.
    /// let beside = positive.truth_under(&db, &[Assumption::Check(negative)])?;
    /// assert_eq!(beside, ExpressionTruth { outcomes: Outcomes::NOT_TRUE, raising: Raising::Never });
    /// # Ok(())
    /// # }
    /// ```
    fn truth_under(
        &self,
        database: &Self::DB,
        assumptions: &[Assumption<'_, Self::DB>],
    ) -> Result<ExpressionTruth, LookupError> {
        crate::structs::table_truth(
            self.table(database)?,
            database,
            self.expression(database),
            database.identifier_case(),
            Some(self.borrow()),
            assumptions,
            None,
        )
    }

    /// Returns what the check constraint's expression can evaluate to on the
    /// rows every other validated check of its table admits, which is
    /// [`Self::truth_under`] those checks.
    ///
    /// A check that is never false and never raises here is redundant
    /// beside the others. Two checks may each be redundant beside the other,
    /// as a check written twice is, so dropping every redundant check at once
    /// may drop a constraint.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold this check constraint.
    ///
    /// # Example
    ///
    /// ```rust
    /// # fn main() -> Result<(), sql_traits::errors::Error> {
    /// use sql_traits::prelude::*;
    /// use sqlparser::dialect::PostgreSqlDialect;
    ///
    /// let db = ParserDB::parse::<PostgreSqlDialect>(
    ///     "CREATE TABLE my_table (tenant_id INT, CHECK (tenant_id > 0), CHECK (tenant_id > -5));",
    /// )?;
    /// let table =
    ///     db.table_by_target(TargetName::new("my_table", false), IdentifierCase::AsWritten)?.unwrap();
    /// let [positive, above] = &table.check_constraints(&db)?.collect::<Vec<_>>()[..] else {
    ///     unreachable!()
    /// };
    /// assert!(!above.is_tautology(&db)?);
    /// assert_eq!(above.truth_under_other_checks(&db)?.outcomes, Outcomes::NOT_FALSE);
    /// assert_eq!(positive.truth_under_other_checks(&db)?.outcomes, Outcomes::ANY);
    /// # Ok(())
    /// # }
    /// ```
    fn truth_under_other_checks(
        &self,
        database: &Self::DB,
    ) -> Result<ExpressionTruth, LookupError> {
        let others: Vec<_> =
            crate::structs::validated_checks(self.table(database)?, database, Some(self.borrow()))?
                .into_iter()
                .map(Assumption::Check)
                .collect();
        self.truth_under(database, &others)
    }

    /// Returns whether the check constraint is a mutual nullability constraint.
    ///
    /// # Arguments
    ///
    /// * `database` - A reference to the database instance to query the table
    ///   from.
    ///
    /// # Example
    ///
    /// ```rust
    /// #  fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    ///
    /// let db = ParserDB::parse::<GenericDialect>(
    ///     "CREATE TABLE my_table (
    ///         col1 INT,
    ///         col2 INT,
    ///         col3 INT,
    ///         CHECK ((col1 IS NULL AND col2 IS NULL) OR (col2 IS NOT NULL AND col1 IS NOT NULL)),
    ///         CHECK ((col1 IS NULL AND col2 IS NULL AND col3 IS NULL) OR (col1 IS NOT NULL AND col3 IS NOT NULL AND col2 IS NOT NULL)),
    ///         CHECK ((col3 IS NULL OR col3 IS NULL) OR (col3 IS NOT NULL AND col1 IS NOT NULL)),
    ///         CHECK (col1 IS NOT NULL),
    ///         CHECK (col1 > 0),
    ///         CHECK (col2 < 100)
    ///     );",
    /// )?;
    /// let table =
    ///     db.table_by_target(TargetName::new("my_table", false), IdentifierCase::AsWritten)?.unwrap();
    /// let check_constraints: Vec<_> = table.check_constraints(&db)?.collect();
    /// let [cc1, cc2, cc3, cc4, cc5, cc6] = &check_constraints.as_slice() else {
    ///     panic!("Expected six check constraints");
    /// };
    /// assert!(cc1.is_mutual_nullability_constraint(&db));
    /// assert!(cc2.is_mutual_nullability_constraint(&db));
    /// assert!(!cc3.is_mutual_nullability_constraint(&db));
    /// assert!(!cc4.is_mutual_nullability_constraint(&db));
    /// assert!(!cc5.is_mutual_nullability_constraint(&db));
    /// assert!(!cc6.is_mutual_nullability_constraint(&db));
    /// # Ok(())
    /// # }
    /// ```
    fn is_mutual_nullability_constraint(&self, database: &Self::DB) -> bool {
        use sqlparser::ast::{BinaryOperator, Expr};

        let expr = self.expression(database);

        // Must be an OR expression
        let Expr::BinaryOp { left, op: BinaryOperator::Or, right } = expr else {
            return false;
        };

        // Left side should be all NULL checks, right side all NOT NULL checks
        // (or vice versa)
        if let (Some(null_cols), Some(not_null_cols)) =
            (extract_null_columns(left, true), extract_null_columns(right, false))
        {
            null_cols == not_null_cols && null_cols.len() >= 2
        } else if let (Some(not_null_cols), Some(null_cols)) =
            (extract_null_columns(left, false), extract_null_columns(right, true))
        {
            null_cols == not_null_cols && null_cols.len() >= 2
        } else {
            false
        }
    }

    /// Returns whether the check constraint checks that a textual column is not
    /// empty (i.e., `col <> ''` or `col != ''`), holds its length to at least
    /// one by a number literal (`length(col) >= 1`, `length(col) > 0`,
    /// `length(col) = n` or `length(col) BETWEEN 1 AND n`), holds it to listed
    /// string literals none of which is `''`, or matches it against a pattern
    /// needing at least one character. An `OR` rejects the empty string when
    /// each of its arms rejects it for the same column.
    ///
    /// The listed forms are `col IN ('x', ...)`, `col = ANY (ARRAY['x', ...])`
    /// and an `OR` of `col = 'x'` equalities. The patterns are `col LIKE 'p'`,
    /// with an optional one-character `ESCAPE`, and SQLite's `col GLOB 'p'`. A
    /// `LIKE` pattern counts only without a `[` and, lacking an `ESCAPE`,
    /// without a backslash, since dialects read those characters differently.
    /// Under SQLite, `col IS date(...)` or `col IS NOT DISTINCT FROM
    /// date(...)` holds the column to what a one-argument `date`, `time` or
    /// `datetime` call answers, 10 or 11, 8, and 19 or 20 characters, a year
    /// before 1 taking a leading `-`. All of them are read through casts to
    /// `TEXT` or to a `VARCHAR` without a length, and without a `COLLATE`.
    /// They count only when the column's collation equates identical strings
    /// alone, so not under a PostgreSQL collation known to be
    /// nondeterministic, a MySQL `PAD SPACE` collation, SQLite's `RTRIM`, or
    /// a comparison rule the column changes without naming it.
    ///
    /// # Arguments
    ///
    /// * `database` - A reference to the database instance to query the table
    ///   from.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold this check constraint.
    ///
    /// # Example
    ///
    /// ```rust
    /// #  fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    ///
    /// let db = ParserDB::parse::<GenericDialect>(
    ///     "CREATE TABLE my_table (
    ///         text_col TEXT CHECK (text_col <> ''),
    ///         int_col INT CHECK (int_col <> 0),
    ///         desc TEXT CHECK (desc != ''),
    ///         chained TEXT CHECK (chained <> '' AND chained IS NOT NULL),
    ///         chained_or TEXT CHECK (chained_or <> '' OR chained_or = 'default'),
    ///         listed TEXT CHECK (listed IN ('read', 'write')),
    ///         listed_empty TEXT CHECK (listed_empty IN ('read', '')),
    ///         sized TEXT CHECK (length(sized) BETWEEN 1 AND 200)
    ///     );",
    /// )?;
    /// let table =
    ///     db.table_by_target(TargetName::new("my_table", false), IdentifierCase::AsWritten)?.unwrap();
    /// let check_constraints: Vec<_> = table.check_constraints(&db)?.collect();
    /// let [cc1, cc2, cc3, cc4, cc5, cc6, cc7, cc8] = &check_constraints.as_slice() else {
    ///     panic!("Expected eight check constraints");
    /// };
    /// assert!(cc1.is_not_empty_text_constraint(&db)?);
    /// assert!(!cc2.is_not_empty_text_constraint(&db)?);
    /// assert!(cc3.is_not_empty_text_constraint(&db)?);
    /// assert!(cc4.is_not_empty_text_constraint(&db)?);
    /// assert!(cc5.is_not_empty_text_constraint(&db)?);
    /// assert!(cc6.is_not_empty_text_constraint(&db)?);
    /// assert!(!cc7.is_not_empty_text_constraint(&db)?);
    /// assert!(cc8.is_not_empty_text_constraint(&db)?);
    /// # Ok(())
    /// # }
    /// ```
    fn is_not_empty_text_constraint(&self, database: &Self::DB) -> Result<bool, LookupError> {
        let expr = self.expression(database);
        Ok(not_empty_text_column(database, expr, self)?.is_some())
    }

    /// Returns the upper bound of a text length constraint if the constraint
    /// enforces one.
    ///
    /// The returned value is the first non-accepted length (i.e., the strict
    /// upper bound).
    /// - `length(col) < N` returns `Some(N)`
    /// - `length(col) <= N` and `length(col) = N` return `Some(N + 1)`
    /// - `length(col) BETWEEN M AND N` returns `Some(N + 1)`
    /// - `col IN ('ab', 'abc')` returns `Some(4)`, one past the longest listed
    ///   literal in characters
    /// - `col LIKE 'a_c'` and `col GLOB '[0-9]?c'` return `Some(4)`, one past
    ///   the width of a pattern holding no `%` or `*`
    /// - under SQLite, `col IS date(...)` returns `Some(12)`, one past the
    ///   longest text the call answers
    /// - an `OR` returns the largest bound of its arms when each arm bounds the
    ///   same column
    ///
    /// Listed literals and patterns count under the forms and collations
    /// [`Self::is_not_empty_text_constraint`] reads.
    ///
    /// # Arguments
    ///
    /// * `database` - A reference to the database instance to query the table
    ///   from.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold this check constraint.
    ///
    /// # Example
    ///
    /// ```rust
    /// #  fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    ///
    /// let db = ParserDB::parse::<GenericDialect>(
    ///     "CREATE TABLE my_table (
    ///         s1 TEXT CHECK (length(s1) < 10),
    ///         s2 TEXT CHECK (length(s2) <= 10),
    ///         s3 TEXT CHECK (10 > length(s3)),
    ///         s4 TEXT CHECK (10 >= length(s4)),
    ///         s5 TEXT CHECK (len(s5) < 10 AND len(s5) < 5),
    ///         s6 INT CHECK (s6 < 10),
    ///         s7 TEXT CHECK (length(s7) < length(s1)),
    ///         s8 TEXT CHECK (length(s8) < 10 OR length(s8) < 5),
    ///         s9 TEXT CHECK (length(s9) < length(s10)),
    ///         s10 TEXT CHECK (length(s10) < length(s9)),
    ///         s11 TEXT CHECK (length(s11) < length(s12)),
    ///         s12 TEXT CHECK (length(s12) < length(s13)),
    ///         s13 TEXT CHECK (length(s13) < 10)
    ///     );",
    /// )?;
    /// let table =
    ///     db.table_by_target(TargetName::new("my_table", false), IdentifierCase::AsWritten)?.unwrap();
    /// let check_constraints: Vec<_> = table.check_constraints(&db)?.collect();
    /// let [cc1, cc2, cc3, cc4, cc5, cc6, cc7, cc8, cc9, cc10, cc11, cc12, cc13] =
    ///     &check_constraints.as_slice()
    /// else {
    ///     panic!("Expected thirteen check constraints");
    /// };
    /// assert_eq!(cc1.is_upper_bounded_text_constraint(&db)?, Some(10));
    /// assert_eq!(cc2.is_upper_bounded_text_constraint(&db)?, Some(11));
    /// assert_eq!(cc3.is_upper_bounded_text_constraint(&db)?, Some(10));
    /// assert_eq!(cc4.is_upper_bounded_text_constraint(&db)?, Some(11));
    /// assert_eq!(cc5.is_upper_bounded_text_constraint(&db)?, Some(5));
    /// assert_eq!(cc6.is_upper_bounded_text_constraint(&db)?, None);
    /// assert_eq!(cc7.is_upper_bounded_text_constraint(&db)?, Some(10));
    /// assert_eq!(cc8.is_upper_bounded_text_constraint(&db)?, Some(10));
    /// assert_eq!(cc9.is_upper_bounded_text_constraint(&db)?, None);
    /// assert_eq!(cc10.is_upper_bounded_text_constraint(&db)?, None);
    /// assert_eq!(cc11.is_upper_bounded_text_constraint(&db)?, Some(10));
    /// # Ok(())
    /// # }
    /// ```
    fn is_upper_bounded_text_constraint(
        &self,
        database: &Self::DB,
    ) -> Result<Option<usize>, LookupError> {
        let expr = self.expression(database);
        let mut visited_cols = Vec::new();
        Ok(check_text_length_bound_recursive(
            database,
            expr,
            self,
            None,
            &mut visited_cols,
            BoundDirection::Upper,
        )?
        .map(|bound| bound.limit))
    }

    /// Returns the lower bound of a text length constraint if the constraint
    /// enforces one.
    ///
    /// The returned value is the inclusive lower bound (i.e., the minimum
    /// accepted length).
    /// - `length(col) > N` returns `Some(N + 1)`
    /// - `length(col) >= N` and `length(col) = N` return `Some(N)`
    /// - `length(col) BETWEEN N AND M` returns `Some(N)`
    /// - `col IN ('ab', 'abc')` returns `Some(2)`, the shortest listed literal
    ///   in characters
    /// - `col LIKE 'ab%'` and `col GLOB 'ab*'` return `Some(2)`, the characters
    ///   the pattern needs
    /// - under SQLite, `col IS date(...)` returns `Some(10)`, the shortest text
    ///   the call answers
    /// - an `OR` returns the smallest bound of its arms when each arm bounds
    ///   the same column
    ///
    /// Listed literals and patterns count under the forms and collations
    /// [`Self::is_not_empty_text_constraint`] reads.
    ///
    /// # Arguments
    ///
    /// * `database` - A reference to the database instance to query the table
    ///   from.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold this check constraint.
    ///
    /// # Example
    ///
    /// ```rust
    /// #  fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    ///
    /// let db = ParserDB::parse::<GenericDialect>(
    ///     "CREATE TABLE my_table (
    ///         s1 TEXT CHECK (length(s1) > 10),
    ///         s2 TEXT CHECK (length(s2) >= 10),
    ///         s3 TEXT CHECK (10 < length(s3)),
    ///         s4 TEXT CHECK (10 <= length(s4)),
    ///         s5 TEXT CHECK (len(s5) > 10 AND len(s5) > 5),
    ///         s6 INT CHECK (s6 > 10),
    ///         s7 TEXT CHECK (length(s7) > length(s1)),
    ///         s8 TEXT CHECK (length(s8) > 10 OR length(s8) > 5)
    ///     );",
    /// )?;
    /// let table =
    ///     db.table_by_target(TargetName::new("my_table", false), IdentifierCase::AsWritten)?.unwrap();
    /// let check_constraints: Vec<_> = table.check_constraints(&db)?.collect();
    /// let [cc1, cc2, cc3, cc4, cc5, cc6, cc7, cc8] = &check_constraints.as_slice() else {
    ///     panic!("Expected eight check constraints");
    /// };
    /// assert_eq!(cc1.is_lower_bounded_text_constraint(&db)?, Some(11));
    /// assert_eq!(cc2.is_lower_bounded_text_constraint(&db)?, Some(10));
    /// assert_eq!(cc3.is_lower_bounded_text_constraint(&db)?, Some(11));
    /// assert_eq!(cc4.is_lower_bounded_text_constraint(&db)?, Some(10));
    /// assert_eq!(cc5.is_lower_bounded_text_constraint(&db)?, Some(11));
    /// assert_eq!(cc6.is_lower_bounded_text_constraint(&db)?, None);
    /// assert_eq!(cc7.is_lower_bounded_text_constraint(&db)?, Some(12));
    /// assert_eq!(cc8.is_lower_bounded_text_constraint(&db)?, Some(6));
    /// # Ok(())
    /// # }
    /// ```
    fn is_lower_bounded_text_constraint(
        &self,
        database: &Self::DB,
    ) -> Result<Option<usize>, LookupError> {
        let expr = self.expression(database);
        let mut visited_cols = Vec::new();
        Ok(check_text_length_bound_recursive(
            database,
            expr,
            self,
            None,
            &mut visited_cols,
            BoundDirection::Lower,
        )?
        .map(|bound| bound.limit))
    }
}

#[cfg(test)]
mod tests {
    use sqlparser::dialect::GenericDialect;

    use crate::prelude::*;

    #[test]
    fn test_built_in_functions_in_check_constraint() {
        let sql = "CREATE TABLE t (col TEXT CHECK (length(col) > 0));";
        let db = ParserDB::parse::<sqlparser::dialect::PostgreSqlDialect>(sql)
            .expect("Failed to parse SQL");
        let table = db
            .table_by_target(TargetName::new("t", false), IdentifierCase::AsWritten)
            .expect("unambiguous lookup")
            .expect("Table 't' not found");
        let constraints: Vec<_> =
            table.check_constraints(&db).expect("check_constraints").collect();

        assert_eq!(constraints.len(), 1);

        let functions_length: Vec<_> = constraints[0]
            .functions(&db)
            .expect("functions")
            .map(|f| f.name().to_string())
            .collect();
        assert!(
            functions_length.contains(&"length".to_string()),
            "Function 'length' not found. Found: {functions_length:?}"
        );

        // PostgreSQL provides no `len`.
        let refused = ParserDB::parse::<sqlparser::dialect::PostgreSqlDialect>(
            "CREATE TABLE t (col2 TEXT CHECK (len(col2) > 0));",
        );
        assert!(
            matches!(&refused, Err(crate::errors::Error::UnresolvedCall { function_name, .. })
                if function_name == "len"),
            "got {refused:?}"
        );
    }

    #[test]
    fn test_extended_built_in_functions() {
        let sql = r"
            CREATE TABLE t (
                c1 TIMESTAMP CHECK (c1 <= now()),
                c2 TEXT CHECK (coalesce(c2, 'default') = 'default'),
                c3 INT CHECK (c3 > 0)
            );
        ";
        let db = ParserDB::parse::<sqlparser::dialect::PostgreSqlDialect>(sql)
            .expect("Failed to parse SQL");
        let table = db
            .table_by_target(TargetName::new("t", false), IdentifierCase::AsWritten)
            .expect("unambiguous lookup")
            .expect("Table 't' not found");
        let constraints: Vec<_> =
            table.check_constraints(&db).expect("check_constraints").collect();

        // Find constraint with 'now'
        let has_now = constraints
            .iter()
            .any(|cc| cc.functions(&db).expect("functions").any(|f| f.name() == "now"));
        assert!(has_now, "Function 'now' not found in constraints");

        // `COALESCE` is an expression, which calls no function.
        let has_coalesce = constraints
            .iter()
            .any(|cc| cc.functions(&db).expect("functions").any(|f| f.name() == "coalesce"));
        assert!(!has_coalesce, "'coalesce' reached a function");
    }

    #[test]
    fn test_uuid_functions() {
        let sql = r"
            CREATE TABLE t (
                c1 UUID CHECK (c1 = gen_random_uuid()),
                c2 UUID CHECK (c2 = uuidv4()),
                c3 UUID CHECK (c3 = uuidv7()),
                c4 UUID CHECK (c4 = uuidv7('10 minutes'::INTERVAL))
            );
        ";
        let db = ParserDB::parse::<sqlparser::dialect::PostgreSqlDialect>(sql)
            .expect("Failed to parse SQL");
        let table = db
            .table_by_target(TargetName::new("t", false), IdentifierCase::AsWritten)
            .expect("unambiguous lookup")
            .expect("Table 't' not found");
        let constraints: Vec<_> =
            table.check_constraints(&db).expect("check_constraints").collect();
        assert_eq!(constraints.len(), 4);

        let functions: Vec<_> = constraints
            .iter()
            .flat_map(|cc| cc.functions(&db).expect("functions").map(|f| f.name().to_string()))
            .collect();

        assert!(functions.contains(&"gen_random_uuid".to_string()));
        assert!(functions.contains(&"uuidv4".to_string()));
        assert!(functions.contains(&"uuidv7".to_string()));
    }

    #[test]
    fn test_check_constraint_function_lookup_respects_quoted_identifiers() {
        let sql = r#"
            CREATE FUNCTION "FooBar"(x INT) RETURNS BOOLEAN AS 'SELECT x > 0;';
            CREATE TABLE t (id INT CHECK ("FooBar"(id)));
        "#;
        let db = ParserDB::parse::<GenericDialect>(sql).expect("Failed to parse SQL");
        let table = db
            .table_by_target(TargetName::new("t", false), IdentifierCase::AsWritten)
            .expect("unambiguous lookup")
            .expect("Table 't' not found");
        let constraint = table
            .check_constraints(&db)
            .expect("check_constraints")
            .next()
            .expect("Expected one check constraint on table 't'");

        assert!(constraint.function(&db, "\"FooBar\"").expect("function lookup").is_some());
        assert!(constraint.function(&db, "foobar").expect("function lookup").is_none());
        assert!(constraint.function(&db, "\"foobar\"").expect("function lookup").is_none());
    }

    #[test]
    fn test_check_constraint_function_lookup_respects_unquoted_folding() {
        let sql = r"
            CREATE FUNCTION foobar(x INT) RETURNS BOOLEAN AS 'SELECT x > 0;';
            CREATE TABLE t (id INT CHECK (foobar(id)));
        ";
        let db = ParserDB::parse::<GenericDialect>(sql).expect("Failed to parse SQL");
        let table = db
            .table_by_target(TargetName::new("t", false), IdentifierCase::AsWritten)
            .expect("unambiguous lookup")
            .expect("Table 't' not found");
        let constraint = table
            .check_constraints(&db)
            .expect("check_constraints")
            .next()
            .expect("Expected one check constraint on table 't'");

        assert!(constraint.function(&db, "foobar").expect("function lookup").is_some());
        assert!(constraint.function(&db, "FOOBAR").expect("function lookup").is_some());
        assert!(constraint.function(&db, "\"FOOBAR\"").expect("function lookup").is_none());
    }
}
