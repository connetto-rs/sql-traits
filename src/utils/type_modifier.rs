//! The type modifier a declared type applies, as `pg_attribute.atttypmod`
//! stores it.

use alloc::{boxed::Box, string::ToString, vec, vec::Vec};
use core::num::NonZeroU32;

use sqlparser::ast::{
    ArrayElemTypeDef, CharacterLength, DataType, DateTimeField, ExactNumberInfo, Ident, Interval,
    IntervalFields, ObjectName,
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
    // A length without a modifier, `VARCHAR(MAX)` included, declares none.
    let length = |length: &Option<CharacterLength>, default: Option<u64>| {
        match length {
            Some(CharacterLength::IntegerLength { length, .. }) => modified(*length + VARHDRSZ),
            Some(CharacterLength::Max) | None => {
                default.map_or(Some(TypeModifier::Unmodified), |length| modified(length + VARHDRSZ))
            }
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
        DataType::Numeric(info) | DataType::Decimal(info) | DataType::Dec(info) => {
            match info {
                ExactNumberInfo::None => Some(TypeModifier::Unmodified),
                ExactNumberInfo::Precision(precision) => numeric(*precision, 0),
                ExactNumberInfo::PrecisionAndScale(precision, scale) => numeric(*precision, *scale),
            }
        }
        // A `bit` without a length holds one bit.
        DataType::Bit(declared) => modified(declared.unwrap_or(1)),
        DataType::BitVarying(declared) | DataType::VarBit(declared) => {
            declared.map_or(Some(TypeModifier::Unmodified), modified)
        }
        DataType::Time(precision, _) | DataType::Timestamp(precision, _) => {
            precision.map_or(Some(TypeModifier::Unmodified), modified)
        }
        DataType::Interval { fields, precision } => interval(*fields, *precision),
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
    let length = |length: Option<u64>, header: u64| {
        length.map_or(Some(TypeModifier::Unmodified), |length| modified(length + header))
    };
    match name.catalog_name() {
        "bpchar" | "varchar" => length(data_type.max_character_length(database), VARHDRSZ),
        "bit" | "varbit" => length(data_type.max_bit_length(database), 0),
        "numeric" => {
            match data_type.numeric_precision(database) {
                Some(precision) => {
                    numeric(precision, data_type.numeric_scale(database).unwrap_or(0))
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

/// `numeric(precision, scale)` as `make_numeric_typmod` encodes it.
fn numeric(precision: u64, scale: i64) -> Option<TypeModifier> {
    let precision = i32::try_from(precision).ok()?;
    let scale = i32::try_from(scale).ok()?;
    let header = i32::try_from(VARHDRSZ).ok()?;
    Some(TypeModifier::Modified(((precision << 16) | (scale & 0x7ff)) + header))
}

const MONTH: i32 = 1 << 1;
const YEAR: i32 = 1 << 2;
const DAY: i32 = 1 << 3;
const HOUR: i32 = 1 << 10;
const MINUTE: i32 = 1 << 11;
const SECOND: i32 = 1 << 12;
const FULL_RANGE: i32 = 0x7fff;
const FULL_PRECISION: i32 = 0xffff;
const MAX_INTERVAL_PRECISION: u64 = 6;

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

/// An interval's fields and precision as `INTERVAL_TYPMOD` encodes them,
/// a precision above six reduced to six as `intervaltypmodin` reduces it.
fn interval(fields: Option<IntervalFields>, precision: Option<u64>) -> Option<TypeModifier> {
    let range = match fields {
        None if precision.is_none() => return Some(TypeModifier::Unmodified),
        None => FULL_RANGE,
        Some(fields) => {
            INTERVAL_RANGES.iter().find(|(held, _)| *held == fields).map(|(_, range)| *range)?
        }
    };
    let precision = match precision {
        Some(precision) => i32::try_from(precision.min(MAX_INTERVAL_PRECISION)).ok()?,
        None => FULL_PRECISION,
    };
    Some(TypeModifier::Modified((range << 16) | precision))
}

/// The type PostgreSQL's grammar gives the interval literal `interval`,
/// `interval` carrying the fields and the precision its qualifier names, or
/// `None` for a qualifier the grammar refuses.
pub(crate) fn interval_literal_type(interval: &Interval) -> Option<DataType> {
    use DateTimeField as Field;
    // sqlparser reads the precision of `SECOND(p)` as a leading one.
    let precision = match (
        &interval.leading_field,
        interval.leading_precision,
        interval.fractional_seconds_precision,
    ) {
        (Some(Field::Second), precision, None) if interval.last_field.is_none() => precision,
        (_, None, precision) => precision,
        _ => return None,
    };
    let fields = match (&interval.leading_field, &interval.last_field) {
        (None, None) => None,
        (Some(Field::Year), None) => Some(IntervalFields::Year),
        (Some(Field::Month), None) => Some(IntervalFields::Month),
        (Some(Field::Day), None) => Some(IntervalFields::Day),
        (Some(Field::Hour), None) => Some(IntervalFields::Hour),
        (Some(Field::Minute), None) => Some(IntervalFields::Minute),
        (Some(Field::Second), None) => Some(IntervalFields::Second),
        (Some(Field::Year), Some(Field::Month)) => Some(IntervalFields::YearToMonth),
        (Some(Field::Day), Some(Field::Hour)) => Some(IntervalFields::DayToHour),
        (Some(Field::Day), Some(Field::Minute)) => Some(IntervalFields::DayToMinute),
        (Some(Field::Day), Some(Field::Second)) => Some(IntervalFields::DayToSecond),
        (Some(Field::Hour), Some(Field::Minute)) => Some(IntervalFields::HourToMinute),
        (Some(Field::Hour), Some(Field::Second)) => Some(IntervalFields::HourToSecond),
        (Some(Field::Minute), Some(Field::Second)) => Some(IntervalFields::MinuteToSecond),
        _ => return None,
    };
    Some(DataType::Interval { fields, precision })
}
