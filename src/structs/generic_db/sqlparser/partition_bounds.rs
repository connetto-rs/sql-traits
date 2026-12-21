//! What PostgreSQL requires of the bound a partition takes, alone and against
//! the bounds of its sibling partitions.
//!
//! Every check that needs no value comparison is exact. Values are compared
//! only when every value involved is a literal the model can read as the type
//! of its key column without the database's locale: an integer type, an
//! unconstrained `numeric`, a `date`, a `timestamp` without time zone or
//! precision, and text under an explicit `"C"` or `"POSIX"` collation. Any
//! other key or bound expression leaves the comparison undecided, and an
//! undecided comparison accepts.

use alloc::{
    string::{String, ToString},
    vec::Vec,
};
use core::ops::ControlFlow;

use sql_values::postgres::{
    BuiltinType, CastError, CastValue, InputContext, Literal, PgDate, PgNumeric, PgTimestamp,
    cast_literal, number_constant,
};
use sqlparser::ast::{
    ColumnDef, ColumnOption, CreateTable, DataType, ExactNumberInfo, Expr, ForValues,
    ObjectNamePart, PartitionBoundValue, TimezoneInfo, UnaryOperator, Value, ValueWithSpan,
    Visitor,
};

use super::{ParserDB, ParserDBBuilder, StoredTable, inheritance, partition_keys};
use crate::{
    errors::{Error, InvalidBound},
    traits::PartitionStrategy,
    utils::{postgres_format_type::format_type, postgres_types::PgType, walk::walk},
};

/// The type a key column's values are read as, for the types the model can
/// order on its own.
#[derive(Clone, Copy)]
enum KeyKind {
    /// An integer type.
    Integer(BuiltinType),
    /// An unconstrained `numeric`.
    Numeric,
    /// A `date`.
    Date,
    /// A `timestamp` without time zone or precision.
    Timestamp,
    /// Text under a collation ordering it by byte.
    Text,
}

/// A bound value read as the type of its key column.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Datum {
    /// An integer.
    Integer(i128),
    /// A decimal number.
    Numeric(PgNumeric),
    /// A date.
    Date(PgDate),
    /// A timestamp.
    Timestamp(PgTimestamp),
    /// Text, compared by byte.
    Text(String),
}

/// How a bound value reads as its key column's type.
enum Reading {
    /// A value the model orders.
    Known(Datum),
    /// A value the model cannot order, or an expression it does not evaluate.
    Undecided,
    /// A literal PostgreSQL refuses to read as the type.
    Invalid,
}

/// The kind a key column's values are read as, or `None` for a type the
/// model leaves undecided.
fn key_kind(column: &ColumnDef) -> Option<KeyKind> {
    match &column.data_type {
        DataType::SmallInt(_) | DataType::Int2(_) => Some(KeyKind::Integer(BuiltinType::Smallint)),
        DataType::Int(_) | DataType::Integer(_) | DataType::Int4(_) => {
            Some(KeyKind::Integer(BuiltinType::Integer))
        }
        DataType::BigInt(_) | DataType::Int8(_) => Some(KeyKind::Integer(BuiltinType::Bigint)),
        DataType::Numeric(ExactNumberInfo::None)
        | DataType::Decimal(ExactNumberInfo::None)
        | DataType::Dec(ExactNumberInfo::None) => Some(KeyKind::Numeric),
        DataType::Date => Some(KeyKind::Date),
        DataType::Timestamp(None, TimezoneInfo::None | TimezoneInfo::WithoutTimeZone) => {
            Some(KeyKind::Timestamp)
        }
        DataType::Text
        | DataType::Varchar(None)
        | DataType::CharacterVarying(None)
        | DataType::CharVarying(None)
        | DataType::NationalCharacterVarying(None)
        | DataType::NationalCharVarying(None)
        | DataType::NcharVarying(None) => orders_by_byte(column).then_some(KeyKind::Text),
        _ => None,
    }
}

/// Whether the column is written with the `"C"` or `"POSIX"` collation, which
/// order text by byte whatever the database's locale.
fn orders_by_byte(column: &ColumnDef) -> bool {
    column.options.iter().any(|option| {
        let ColumnOption::Collation(name) = &option.option else {
            return false;
        };
        matches!(
            name.0.last(),
            Some(ObjectNamePart::Identifier(ident))
                if ident.quote_style.is_some() && matches!(ident.value.as_str(), "C" | "POSIX")
        )
    })
}

/// The literal a bound value writes, with a leading sign applied to a number,
/// or `None` for anything else.
fn literal(expr: &Expr) -> Option<(bool, &Value)> {
    match expr {
        Expr::Value(ValueWithSpan { value, .. }) => Some((false, value)),
        Expr::UnaryOp { op: UnaryOperator::Minus, expr } => {
            literal(expr)
                .filter(|(_, value)| matches!(value, Value::Number(..)))
                .map(|(negated, value)| (!negated, value))
        }
        Expr::UnaryOp { op: UnaryOperator::Plus, expr } => {
            literal(expr).filter(|(_, value)| matches!(value, Value::Number(..)))
        }
        Expr::Nested(inner) => literal(inner),
        _ => None,
    }
}

/// Reads a bound value as `kind`.
fn read(kind: KeyKind, expr: &Expr) -> Reading {
    let Some((negated, value)) = literal(expr) else {
        return Reading::Undecided;
    };
    let target = match kind {
        KeyKind::Integer(target) => target,
        KeyKind::Numeric => BuiltinType::Numeric(None),
        KeyKind::Text => BuiltinType::Text,
        KeyKind::Date => BuiltinType::Date,
        KeyKind::Timestamp => BuiltinType::Timestamp(None),
    };
    let converted = match (kind, value) {
        (KeyKind::Date, Value::SingleQuotedString(text)) => {
            return match PgDate::parse(text, InputContext::new()) {
                Ok(date) => Reading::Known(Datum::Date(date)),
                Err(error) if error.sqlstate().is_some() => Reading::Invalid,
                Err(_) => Reading::Undecided,
            };
        }
        (KeyKind::Timestamp, Value::SingleQuotedString(text)) => {
            return match PgTimestamp::parse(text, InputContext::new()) {
                Ok(timestamp) => Reading::Known(Datum::Timestamp(timestamp)),
                Err(error) if error.sqlstate().is_some() => Reading::Invalid,
                Err(_) => Reading::Undecided,
            };
        }
        // Assignment coercion excludes explicit boolean and numeric casts.
        (
            KeyKind::Integer(_) | KeyKind::Numeric | KeyKind::Date | KeyKind::Timestamp,
            Value::Boolean(_),
        )
        | (KeyKind::Date | KeyKind::Timestamp, Value::Number(..)) => {
            return Reading::Invalid;
        }
        (KeyKind::Text, Value::Boolean(flag)) => {
            return Reading::Known(Datum::Text(if *flag { "true" } else { "false" }.to_string()));
        }
        (_, Value::SingleQuotedString(text)) => cast_literal(Literal::Quoted(text), target),
        (_, Value::Number(text, _)) => {
            let signed;
            let text = if negated {
                signed = alloc::format!("-{text}");
                signed.as_str()
            } else {
                text.as_str()
            };
            if matches!(kind, KeyKind::Text) {
                number_constant(text).map(|value| CastValue::Text(value.to_string()))
            } else {
                cast_literal(Literal::Number(text), target)
            }
        }
        _ => return Reading::Undecided,
    };
    match converted {
        Ok(CastValue::Smallint(value)) => Reading::Known(Datum::Integer(i128::from(value))),
        Ok(CastValue::Integer(value)) => Reading::Known(Datum::Integer(i128::from(value))),
        Ok(CastValue::Bigint(value)) => Reading::Known(Datum::Integer(i128::from(value))),
        Ok(CastValue::Numeric(value)) => Reading::Known(Datum::Numeric(value)),
        Ok(CastValue::Text(value)) => Reading::Known(Datum::Text(value)),
        Err(error) if error.sqlstate().is_some() => Reading::Invalid,
        Ok(_) | Err(_) => Reading::Undecided,
    }
}

/// One entry of a range bound once read.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
enum RangeEntry {
    /// `MINVALUE`.
    MinValue,
    /// A value.
    Value(Datum),
    /// `MAXVALUE`.
    MaxValue,
}

/// The bound of a partition read as the key's types, with every comparison it
/// needs decided, or `None` where one stays undecided.
enum ReadBound {
    /// `FOR VALUES FROM ... TO ...`.
    Range { from: Option<Vec<RangeEntry>>, to: Option<Vec<RangeEntry>> },
    /// `FOR VALUES IN ...`: whether it lists `NULL`, and each value read.
    List { null: bool, values: Vec<Option<Datum>> },
    /// `FOR VALUES WITH ...`.
    Hash { modulus: u64, remainder: u64 },
    /// `DEFAULT`.
    Default,
}

/// Whether the expression reads a column.
fn reads_column(expr: &Expr) -> bool {
    struct Columns;
    impl Visitor for Columns {
        type Break = ();
        fn pre_visit_expr(&mut self, expr: &Expr) -> ControlFlow<()> {
            if matches!(expr, Expr::Identifier(_) | Expr::CompoundIdentifier(_)) {
                ControlFlow::Break(())
            } else {
                ControlFlow::Continue(())
            }
        }
    }
    walk(expr, &mut Columns).is_break()
}

/// Whether the expression is a `NULL` literal.
fn is_null(expr: &Expr) -> bool {
    matches!(literal(expr), Some((_, Value::Null)))
}

/// Reads one side of a range bound, refusing `NULL`, a column reference and a
/// value after an infinity, or answering `None` when a value stays undecided.
fn read_range_side(
    kinds: &[Option<KeyKind>],
    columns: &[Option<&ColumnDef>],
    side: &[PartitionBoundValue],
    upper: bool,
    dialect: crate::impls::SqlparserDialect,
) -> Result<Option<Vec<RangeEntry>>, InvalidBound> {
    if side.len() != kinds.len() {
        return Err(InvalidBound::ValueCount { expected: kinds.len(), found: side.len(), upper });
    }
    let mut entries = Some(Vec::with_capacity(side.len()));
    let mut infinity = None;
    for (at, value) in side.iter().enumerate() {
        let entry = match value {
            PartitionBoundValue::MinValue => Some(RangeEntry::MinValue),
            PartitionBoundValue::MaxValue => Some(RangeEntry::MaxValue),
            PartitionBoundValue::Expr(expr) => {
                if reads_column(expr) {
                    return Err(InvalidBound::ColumnReference);
                }
                if is_null(expr) {
                    return Err(InvalidBound::NullInRange);
                }
                if infinity.is_some() {
                    return Err(InvalidBound::ValueAfterInfinity {
                        maximum: matches!(infinity, Some(PartitionBoundValue::MaxValue)),
                    });
                }
                read_value(kinds[at], columns[at], expr, dialect)?.map(RangeEntry::Value)
            }
        };
        match (&infinity, value) {
            (Some(PartitionBoundValue::MinValue), PartitionBoundValue::MaxValue)
            | (Some(PartitionBoundValue::MaxValue), PartitionBoundValue::MinValue) => {
                return Err(InvalidBound::ValueAfterInfinity {
                    maximum: matches!(infinity, Some(PartitionBoundValue::MaxValue)),
                });
            }
            (None, PartitionBoundValue::MinValue | PartitionBoundValue::MaxValue) => {
                infinity = Some(value.clone());
            }
            _ => {}
        }
        entries = entries.zip(entry).map(|(mut entries, entry)| {
            entries.push(entry);
            entries
        });
    }
    Ok(entries)
}

/// Reads one value as its key column's kind, refusing a literal PostgreSQL
/// cannot read as the column's type, or answering `None` when undecided.
fn read_value(
    kind: Option<KeyKind>,
    column: Option<&ColumnDef>,
    expr: &Expr,
    dialect: crate::impls::SqlparserDialect,
) -> Result<Option<Datum>, InvalidBound> {
    let (Some(kind), Some(column)) = (kind, column) else {
        return Ok(None);
    };
    match read(kind, expr) {
        Reading::Known(datum) => Ok(Some(datum)),
        Reading::Undecided => Ok(None),
        Reading::Invalid => Err(invalid_value(kind, column, expr, dialect)),
    }
}

fn invalid_value(
    kind: KeyKind,
    column: &ColumnDef,
    expr: &Expr,
    dialect: crate::impls::SqlparserDialect,
) -> InvalidBound {
    let type_name = format_type(&PgType::of(&column.data_type));
    let value = literal(expr).map(|(_, value)| value);
    let Value::SingleQuotedString(text) = value.unwrap_or(&Value::Null) else {
        return if matches!(value, Some(Value::Boolean(_)))
            || matches!(kind, KeyKind::Date | KeyKind::Timestamp)
        {
            InvalidBound::ValueCannotCast {
                type_name,
                column_name: dialect.stored_name(&column.name),
            }
        } else {
            InvalidBound::ValueOutOfRange { value: expr.to_string(), type_name, quoted: false }
        };
    };
    if matches!(kind, KeyKind::Date | KeyKind::Timestamp) {
        return InvalidBound::DateTimeOutOfRange { value: text.clone() };
    }
    if let KeyKind::Integer(target) = kind
        && matches!(
            cast_literal(Literal::Quoted(text), target),
            Err(CastError::ValueOutOfRange(_) | CastError::OutOfRange(_))
        )
    {
        return InvalidBound::ValueOutOfRange { value: text.clone(), type_name, quoted: true };
    }
    InvalidBound::ValueNotOfKeyType { value: text.clone(), type_name }
}

/// Reads a bound as the key of a table partitioned by `strategy`, refusing
/// what PostgreSQL refuses of the bound alone.
fn read_bound(
    strategy: PartitionStrategy,
    columns: &[Option<&ColumnDef>],
    bound: &ForValues,
    dialect: crate::impls::SqlparserDialect,
) -> Result<ReadBound, InvalidBound> {
    let kinds: Vec<Option<KeyKind>> =
        columns.iter().map(|column| column.and_then(key_kind)).collect();
    match (strategy, bound) {
        (PartitionStrategy::Hash, ForValues::Default) => Err(InvalidBound::DefaultOnHash),
        (_, ForValues::Default) => Ok(ReadBound::Default),
        (PartitionStrategy::Range, ForValues::From { from, to }) => {
            let from = read_range_side(&kinds, columns, from, false, dialect)?;
            let to = read_range_side(&kinds, columns, to, true, dialect)?;
            if let (Some(from), Some(to)) = (&from, &to)
                && from >= to
            {
                return Err(InvalidBound::EmptyRange);
            }
            Ok(ReadBound::Range { from, to })
        }
        (PartitionStrategy::List, ForValues::In(values)) => {
            let mut null = false;
            let mut read = Vec::with_capacity(values.len());
            for value in values {
                if reads_column(value) {
                    return Err(InvalidBound::ColumnReference);
                }
                if is_null(value) {
                    null = true;
                    continue;
                }
                read.push(read_value(
                    kinds.first().copied().flatten(),
                    columns.first().copied().flatten(),
                    value,
                    dialect,
                )?);
            }
            Ok(ReadBound::List { null, values: read })
        }
        (PartitionStrategy::Hash, ForValues::With { modulus, remainder }) => {
            if *modulus == 0 {
                return Err(InvalidBound::ModulusNotPositive);
            }
            if remainder >= modulus {
                return Err(InvalidBound::RemainderNotBelowModulus);
            }
            Ok(ReadBound::Hash { modulus: *modulus, remainder: *remainder })
        }
        (strategy, _) => Err(InvalidBound::StrategyMismatch { strategy }),
    }
}

/// How a bound meets a sibling's.
enum Clash {
    /// Both take some rows.
    Overlap,
    /// Both are the default.
    SecondDefault,
    /// Their hash moduli do not divide one another.
    ModulusNotFactor,
}

/// Whether two bounds of one table take some row in common, as far as the
/// model can tell.
fn clash(new: &ReadBound, sibling: &ReadBound) -> Option<Clash> {
    match (new, sibling) {
        (ReadBound::Default, ReadBound::Default) => Some(Clash::SecondDefault),
        (
            ReadBound::Range { from: Some(from), to: Some(to) },
            ReadBound::Range { from: Some(other_from), to: Some(other_to) },
        ) => (from < other_to && other_from < to).then_some(Clash::Overlap),
        (
            ReadBound::List { null, values },
            ReadBound::List { null: other_null, values: other_values },
        ) => {
            let shared = values
                .iter()
                .flatten()
                .any(|value| other_values.iter().flatten().any(|other| other == value));
            (*null && *other_null || shared).then_some(Clash::Overlap)
        }
        (
            ReadBound::Hash { modulus, remainder },
            ReadBound::Hash { modulus: other_modulus, remainder: other_remainder },
        ) => {
            let (low, high) = (*modulus.min(other_modulus), *modulus.max(other_modulus));
            if high % low != 0 {
                return Some(Clash::ModulusNotFactor);
            }
            (remainder % low == other_remainder % low).then_some(Clash::Overlap)
        }
        _ => None,
    }
}

/// Refuses the bound `partition_name` would take in `root` when PostgreSQL
/// refuses it, alone or against a partition `root` already has. A root whose
/// partition clause names no PostgreSQL strategy has no key to check against.
pub(super) fn validate_bound(
    builder: &ParserDBBuilder,
    root: &CreateTable,
    partition_name: &str,
    bound: &ForValues,
) -> Result<(), Error> {
    partition_keys::key_columns(root, builder.identifier_case()).map_or(
        Ok(()),
        |(strategy, columns)| {
            validate_against_key(builder, root, partition_name, bound, strategy, &columns)
        },
    )
}

/// Refuses the bound against the key `root` partitions by.
fn validate_against_key(
    builder: &ParserDBBuilder,
    root: &CreateTable,
    partition_name: &str,
    bound: &ForValues,
    strategy: PartitionStrategy,
    columns: &[Option<&ColumnDef>],
) -> Result<(), Error> {
    let invalid = |reason| {
        Error::PartitionBoundInvalid {
            table_name: builder.dialect().stored_object_name_last(&root.name),
            partition_name: partition_name.to_string(),
            reason,
        }
    };
    let new = read_bound(strategy, columns, bound, builder.dialect().variant()).map_err(invalid)?;
    let partitions = inheritance::direct_children(builder, &StoredTable::of(root))
        .into_iter()
        .filter(|(kind, _)| *kind == inheritance::ParentKind::PartitionOf);
    for (_, sibling) in partitions {
        let sibling_node = ParserDB::stored_node(builder, &sibling)?;
        // A sibling's bound was checked when it was given, so it reads.
        let sibling_read = sibling_node.for_values.as_ref().and_then(|sibling_bound| {
            read_bound(strategy, columns, sibling_bound, builder.dialect().variant()).ok()
        });
        let other_partition = builder.dialect().stored_object_name_last(&sibling_node.name);
        match sibling_read.and_then(|sibling_read| clash(&new, &sibling_read)) {
            Some(Clash::Overlap) => {
                return Err(Error::PartitionBoundOverlaps {
                    table_name: builder.dialect().stored_object_name_last(&root.name),
                    partition_name: partition_name.to_string(),
                    other_partition,
                });
            }
            Some(Clash::SecondDefault) => {
                return Err(invalid(InvalidBound::DefaultExists {
                    default_partition: other_partition,
                }));
            }
            Some(Clash::ModulusNotFactor) => {
                return Err(invalid(InvalidBound::ModulusNotFactor { other_partition }));
            }
            None => {}
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use sqlparser::ast::{Expr, Value};

    use super::{KeyKind, Reading, read};

    #[test]
    fn decimals_order_as_the_numbers_they_spell() {
        let number = |text: &str| {
            let expression = Expr::Value(Value::SingleQuotedString(text.to_string()).into());
            read(KeyKind::Numeric, &expression)
        };
        let ascending =
            ["-12.5", "-1.5", "-1", "-0.25", "0", "1e-2", "0.25", "1", "1.5", "15", "1e3"];
        for pair in ascending.windows(2) {
            assert!(
                matches!(
                    (number(pair[0]), number(pair[1])),
                    (Reading::Known(left), Reading::Known(right)) if left < right
                ),
                "{} < {}",
                pair[0],
                pair[1]
            );
        }
        for (left, right) in [("1.50", "1.5"), ("-0", "0.000"), ("150e-2", "1.5"), ("+7", "007")] {
            assert!(
                matches!(
                    (number(left), number(right)),
                    (Reading::Known(left), Reading::Known(right)) if left == right
                ),
                "{left} = {right}"
            );
        }
    }
}
