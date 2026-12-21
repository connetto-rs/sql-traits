//! The type modifier a declared type applies, as `pg_attribute.atttypmod`
//! stores it.

use alloc::{boxed::Box, string::ToString, vec, vec::Vec};
use core::num::NonZeroU32;

use sqlparser::ast::{
    ArrayElemTypeDef, CharacterLength, DataType, ExactNumberInfo, Ident, IntervalFields, ObjectName,
};

use crate::{
    traits::{
        DataTypeLike, TypeModifier,
        TypeModifier::{Modified, Unmodified},
        VectorType,
    },
    utils::postgres_types::{PgType, parse_data_type},
};

/// `VARHDRSZ`, the header length a variable-length typmod counts.
const VARHDRSZ: u64 = 4;

/// The modifier `data_type` declares, or `None` for one this model does not
/// encode.
pub(crate) fn declared(data_type: &DataType) -> Option<TypeModifier> {
    if let Some(builtin) = sqlparser_expr_eval::builtin_type(data_type) {
        return Some(match builtin.typmod() {
            -1 => Unmodified,
            modifier => Modified(modifier),
        });
    }
    let length = |length: &Option<CharacterLength>, default: Option<u64>| {
        match length {
            Some(CharacterLength::IntegerLength { length, unit: Some(_) }) => {
                modified(length.checked_add(VARHDRSZ)?)
            }
            Some(CharacterLength::Max) => {
                default.map_or(Some(Unmodified), |length| modified(length + VARHDRSZ))
            }
            _ => None,
        }
    };
    match data_type {
        DataType::Varchar(declared)
        | DataType::CharacterVarying(declared)
        | DataType::CharVarying(declared)
        | DataType::NationalCharacterVarying(declared)
        | DataType::NationalCharVarying(declared)
        | DataType::NcharVarying(declared) => length(declared, None),
        // A `char` without a length holds one character.
        DataType::Char(declared)
        | DataType::Character(declared)
        | DataType::NationalCharacter(declared)
        | DataType::NationalChar(declared)
        | DataType::Nchar(declared) => length(declared, Some(1)),
        DataType::Numeric(_)
        | DataType::Decimal(_)
        | DataType::Dec(_)
        | DataType::Bit(_)
        | DataType::BitVarying(_)
        | DataType::VarBit(_)
        | DataType::Time(_, _)
        | DataType::Timestamp(_, _)
        | DataType::Interval { .. } => None,
        // An array declaration applies its element's modifier.
        DataType::Array(
            ArrayElemTypeDef::AngleBracket(element)
            | ArrayElemTypeDef::SquareBracket(element, _)
            | ArrayElemTypeDef::Parenthesis(element)
            | ArrayElemTypeDef::ParenthesisNotNull(element)
            | ArrayElemTypeDef::Qualified(element, _),
        ) => declared(element),
        // A type the model does not know may read its modifiers its own way.
        DataType::Custom(_, modifiers) if !modifiers.is_empty() => None,
        _ => Some(TypeModifier::Unmodified),
    }
}

/// The modifier `data_type` applies, read from the parameters it reports
/// where they tell it apart, or `None`.
pub(crate) fn derived<T: DataTypeLike + ?Sized>(
    data_type: &T,
    database: &T::DB,
) -> Option<TypeModifier> {
    if let Some(element) = data_type.array_element(database) {
        return derived(element, database);
    }
    let PgType::Catalog(name) = PgType::parse(&data_type.normalized_name(database))? else {
        return None;
    };
    match name.catalog_name() {
        "bpchar" | "varchar" => {
            declared(&DataType::Varchar(
                data_type
                    .max_character_length(database)
                    .map(|length| CharacterLength::IntegerLength { length, unit: None }),
            ))
        }
        "bit" | "varbit" => declared(&DataType::VarBit(data_type.max_bit_length(database))),
        "numeric" => {
            match data_type.numeric_precision(database) {
                Some(precision) => {
                    declared(&DataType::Numeric(ExactNumberInfo::PrecisionAndScale(
                        precision,
                        data_type.numeric_scale(database).unwrap_or(0),
                    )))
                }
                None => Some(TypeModifier::Unmodified),
            }
        }
        // The precision reported is the one values keep, which a declaration
        // may leave implicit.
        "time" | "timetz" | "timestamp" | "timestamptz" | "interval" => None,
        _ => Some(TypeModifier::Unmodified),
    }
}

/// The node `format_type` prints for `data_type` under the modifier it
/// applies, as [`DataTypeLike::spelled`] answers it by default.
pub(crate) fn spelled<T: DataTypeLike + ?Sized>(data_type: &T, database: &T::DB) -> DataType {
    if let Some(element) = data_type.array_element(database) {
        let dimensions = data_type.array_dimensions(database).map_or(1, NonZeroU32::get);
        return (0..dimensions).fold(element.spelled(database).into_owned(), |inner, _| {
            DataType::Array(ArrayElemTypeDef::SquareBracket(Box::new(inner), None))
        });
    }
    let name = data_type.name(database);
    let Some(parsed) = parse_data_type(&name) else {
        return DataType::Custom(ObjectName::from(vec![Ident::new(name)]), Vec::new());
    };
    // Each modified arm prints the parameters the `typmodout` of the type's
    // `pg_catalog` type prints.
    match (parsed, data_type.typmod(database)) {
        (DataType::Custom(name, modifiers), _) if modifiers.is_empty() => {
            let modifiers = data_type
                .vector(database)
                .and_then(VectorType::dimensions)
                .map(|dimensions| {
                    vec![sqlparser::ast::TypeModifier::Number(dimensions.to_string(), false)]
                })
                .unwrap_or_default();
            DataType::Custom(name, modifiers)
        }
        (DataType::Varchar(_), Some(Modified(typmod))) => {
            DataType::Varchar(character_length(typmod))
        }
        (DataType::CharacterVarying(_), Some(Modified(typmod))) => {
            DataType::CharacterVarying(character_length(typmod))
        }
        (DataType::CharVarying(_), Some(Modified(typmod))) => {
            DataType::CharVarying(character_length(typmod))
        }
        (DataType::NationalCharacterVarying(_), Some(Modified(typmod))) => {
            DataType::NationalCharacterVarying(character_length(typmod))
        }
        (DataType::NationalCharVarying(_), Some(Modified(typmod))) => {
            DataType::NationalCharVarying(character_length(typmod))
        }
        (DataType::NcharVarying(_), Some(Modified(typmod))) => {
            DataType::NcharVarying(character_length(typmod))
        }
        (DataType::Char(_), Some(Modified(typmod))) => DataType::Char(character_length(typmod)),
        (DataType::Character(_), Some(Modified(typmod))) => {
            DataType::Character(character_length(typmod))
        }
        (DataType::NationalCharacter(_), Some(Modified(typmod))) => {
            DataType::NationalCharacter(character_length(typmod))
        }
        (DataType::NationalChar(_), Some(Modified(typmod))) => {
            DataType::NationalChar(character_length(typmod))
        }
        (DataType::Nchar(_), Some(Modified(typmod))) => DataType::Nchar(character_length(typmod)),
        (DataType::Numeric(_), Some(Modified(typmod))) => {
            DataType::Numeric(numeric_parameters(typmod))
        }
        (DataType::Decimal(_), Some(Modified(typmod))) => {
            DataType::Decimal(numeric_parameters(typmod))
        }
        (DataType::Dec(_), Some(Modified(typmod))) => DataType::Dec(numeric_parameters(typmod)),
        (DataType::Bit(_), Some(Modified(typmod))) => DataType::Bit(u64::try_from(typmod).ok()),
        (DataType::BitVarying(_), Some(Modified(typmod))) => {
            DataType::BitVarying(u64::try_from(typmod).ok())
        }
        (DataType::VarBit(_), Some(Modified(typmod))) => {
            DataType::VarBit(u64::try_from(typmod).ok())
        }
        (DataType::Time(_, zone), Some(Modified(typmod))) => {
            DataType::Time(u64::try_from(typmod).ok(), zone)
        }
        (DataType::Timestamp(_, zone), Some(Modified(typmod))) => {
            DataType::Timestamp(u64::try_from(typmod).ok(), zone)
        }
        (DataType::Interval { .. }, Some(Modified(typmod))) => interval_parameters(typmod),
        (
            DataType::Char(None)
            | DataType::Character(None)
            | DataType::NationalCharacter(None)
            | DataType::NationalChar(None)
            | DataType::Nchar(None),
            Some(Unmodified),
        ) => DataType::Custom(ObjectName::from(vec![Ident::new("bpchar")]), Vec::new()),
        (parsed, _) => parsed,
    }
}

/// The length a character type's `typmod` encodes.
fn character_length(typmod: i32) -> Option<CharacterLength> {
    without_header(typmod).map(|length| CharacterLength::IntegerLength { length, unit: None })
}

/// The precision and scale `make_numeric_typmod` encodes in `typmod`.
fn numeric_parameters(typmod: i32) -> ExactNumberInfo {
    without_header(typmod).map_or(ExactNumberInfo::None, |value| {
        ExactNumberInfo::PrecisionAndScale(
            (value >> 16) & 0xffff,
            i64::try_from(value & 0x7ff).map_or(0, |scale| (scale ^ 1024) - 1024),
        )
    })
}

/// `typmod` less the `VARHDRSZ` header a variable-length typmod counts, or
/// `None` for a typmod shorter than the header.
fn without_header(typmod: i32) -> Option<u64> {
    u64::try_from(typmod).ok().and_then(|value| value.checked_sub(VARHDRSZ))
}

/// The interval fields and precision `INTERVAL_TYPMOD` encodes in `typmod`,
/// a full range naming no fields and a full precision naming none.
fn interval_parameters(typmod: i32) -> DataType {
    let range = (typmod >> 16) & FULL_RANGE;
    let fields = INTERVAL_RANGES.iter().find(|(_, held)| *held == range).map(|(fields, _)| *fields);
    let precision = typmod & FULL_PRECISION;
    DataType::Interval {
        fields,
        precision: (precision != FULL_PRECISION).then(|| u64::from(precision.unsigned_abs())),
    }
}

/// A plain length or precision modifier.
fn modified(value: u64) -> Option<TypeModifier> {
    i32::try_from(value).ok().map(TypeModifier::Modified)
}

const MONTH: i32 = 1 << 1;
const YEAR: i32 = 1 << 2;
const DAY: i32 = 1 << 3;
const HOUR: i32 = 1 << 10;
const MINUTE: i32 = 1 << 11;
const SECOND: i32 = 1 << 12;
const FULL_RANGE: i32 = 0x7fff;
const FULL_PRECISION: i32 = 0xffff;

const INTERVAL_RANGES: [(IntervalFields, i32); 13] = [
    (IntervalFields::Year, YEAR),
    (IntervalFields::Month, MONTH),
    (IntervalFields::Day, DAY),
    (IntervalFields::Hour, HOUR),
    (IntervalFields::Minute, MINUTE),
    (IntervalFields::Second, SECOND),
    (IntervalFields::YearToMonth, YEAR | MONTH),
    (IntervalFields::DayToHour, DAY | HOUR),
    (IntervalFields::DayToMinute, DAY | HOUR | MINUTE),
    (IntervalFields::DayToSecond, DAY | HOUR | MINUTE | SECOND),
    (IntervalFields::HourToMinute, HOUR | MINUTE),
    (IntervalFields::HourToSecond, HOUR | MINUTE | SECOND),
    (IntervalFields::MinuteToSecond, MINUTE | SECOND),
];
