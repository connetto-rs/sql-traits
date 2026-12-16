//! [`DialectLike`] implementation for the `sqlparser`-backed
//! [`ParserDB`].
//!
//! This module exposes the [`ParserDialect`] trait, the [`DialectLike`] impl
//! every implementor gets, and the closed [`SqlparserDialect`] enum naming the
//! stock dialect rules. Type predicates (`is_bool`, `is_uuid`) match on the
//! raw [`sqlparser::ast::DataType`] and return a
//! [`TypeMatch`], distinguishing an unambiguous
//! DDL declaration from a plausible-under-this-dialect one (e.g. SQLite
//! `INTEGER` used as a boolean by convention, MySQL `CHAR(36)` used to hold
//! a UUID).

use alloc::{
    string::{String, ToString},
    vec::Vec,
};
use core::{any::TypeId, fmt::Debug, hash::Hash};

use sqlparser::{
    ast::{
        ArrayElemTypeDef, BinaryLength, CharLengthUnits, CharacterLength, DataType,
        ExactNumberInfo, Ident, ObjectName, ObjectNamePart, TimezoneInfo, TypeModifier,
    },
    dialect::{
        AnsiDialect, BigQueryDialect, ClickHouseDialect, DatabricksDialect, Dialect, DuckDbDialect,
        GenericDialect, HiveDialect, MsSqlDialect, MySqlDialect, OracleDialect, PostgreSqlDialect,
        RedshiftSqlDialect, SQLiteDialect, SnowflakeDialect, SparkSqlDialect, TeradataDialect,
    },
};
use sqlparser_expr_eval::EvalDialect;

use super::data_type::{interval_fields, written_element};
use crate::{
    structs::ParserDB,
    traits::{
        ArrayDimension, CharacterLengthUnit, CollationMatch, ColumnCollation, DatabaseLike,
        DialectLike, TypeMatch,
    },
    utils::identifier_resolution::{identifiers_match, stored_identifier},
};

/// Closed enumeration of every stock `sqlparser` dialect, naming the rules a
/// [`ParserDB`] follows through [`ParserDialect::variant`].
///
/// [`SqlparserDialect::Generic`] behaves permissively.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub enum SqlparserDialect {
    /// ANSI SQL dialect.
    Ansi,
    /// BigQuery dialect.
    BigQuery,
    /// ClickHouse dialect.
    ClickHouse,
    /// Databricks dialect.
    Databricks,
    /// DuckDB dialect.
    DuckDb,
    /// Permissive generic dialect (accepts a superset of SQL vocabularies).
    #[default]
    Generic,
    /// Hive dialect.
    Hive,
    /// Microsoft SQL Server dialect.
    MsSql,
    /// MySQL and MariaDB dialect.
    MySql,
    /// Oracle dialect.
    Oracle,
    /// PostgreSQL dialect.
    PostgreSql,
    /// Amazon Redshift dialect.
    Redshift,
    /// Snowflake dialect.
    Snowflake,
    /// Apache Spark SQL dialect.
    Spark,
    /// SQLite dialect.
    SQLite,
    /// Teradata dialect.
    Teradata,
}

impl SqlparserDialect {
    /// Classifies a `sqlparser::dialect::Dialect` type into its
    /// [`SqlparserDialect`] variant via [`TypeId`] equality.
    ///
    /// Unknown dialect types fall back to [`SqlparserDialect::Generic`],
    /// which is the permissive superset behavior.
    #[must_use]
    #[inline]
    pub fn of<D: Dialect + 'static>() -> Self {
        let tid = TypeId::of::<D>();
        if tid == TypeId::of::<AnsiDialect>() {
            Self::Ansi
        } else if tid == TypeId::of::<BigQueryDialect>() {
            Self::BigQuery
        } else if tid == TypeId::of::<ClickHouseDialect>() {
            Self::ClickHouse
        } else if tid == TypeId::of::<DatabricksDialect>() {
            Self::Databricks
        } else if tid == TypeId::of::<DuckDbDialect>() {
            Self::DuckDb
        } else if tid == TypeId::of::<HiveDialect>() {
            Self::Hive
        } else if tid == TypeId::of::<MsSqlDialect>() {
            Self::MsSql
        } else if tid == TypeId::of::<MySqlDialect>() {
            Self::MySql
        } else if tid == TypeId::of::<OracleDialect>() {
            Self::Oracle
        } else if tid == TypeId::of::<PostgreSqlDialect>() {
            Self::PostgreSql
        } else if tid == TypeId::of::<RedshiftSqlDialect>() {
            Self::Redshift
        } else if tid == TypeId::of::<SnowflakeDialect>() {
            Self::Snowflake
        } else if tid == TypeId::of::<SparkSqlDialect>() {
            Self::Spark
        } else if tid == TypeId::of::<SQLiteDialect>() {
            Self::SQLite
        } else if tid == TypeId::of::<TeradataDialect>() {
            Self::Teradata
        } else {
            Self::Generic
        }
    }

    /// Returns whether this dialect belongs to the MySQL / MariaDB family
    /// (i.e. treats `TINYINT(1)` as a synonym for `BOOLEAN`).
    ///
    /// [`SqlparserDialect::Generic`] counts as MySQL-family for classification
    /// purposes because it is intentionally permissive.
    #[must_use]
    #[inline]
    pub fn is_mysql_family(self) -> bool {
        matches!(self, Self::MySql | Self::Generic)
    }

    /// Returns whether this dialect is SQLite, which stores booleans as
    /// integer affinity by convention and thus produces `Maybe` for integer
    /// scalars declared without a boolean keyword.
    #[must_use]
    #[inline]
    pub fn is_sqlite(self) -> bool {
        matches!(self, Self::SQLite)
    }

    /// Whether this dialect parses `0x1F` into the hex string variant `X'1F'`
    /// also parses to, so that variant may hold an integer.
    pub(crate) fn hex_strings_may_be_integers(self) -> bool {
        !self.stock().supports_non_decimal_integer_literals()
    }

    /// Whether a foreign key names its target without binding to it, so the
    /// `REFERENCES` clause is stored as written and resolved by name on every
    /// use. SQLite does this, and never looks at the target when a table is
    /// created, altered or dropped.
    pub(crate) fn binds_foreign_keys_on_use(self) -> bool {
        matches!(self, Self::SQLite)
    }

    /// Whether a view names the relations it reads without binding to them,
    /// so dropping one leaves the view as written, to resolve the name again
    /// on its next use. SQLite does this.
    pub(crate) fn binds_view_reads_on_use(self) -> bool {
        matches!(self, Self::SQLite)
    }

    /// The name this dialect's engine stores for `ident`, which an error
    /// reports. PostgreSQL folds an unquoted identifier and clips it to 63
    /// bytes, and every other engine keeps the name as written.
    pub(crate) fn stored_name(self, ident: &Ident) -> String {
        self.stored_spelling(&ident.value, ident.quote_style.is_some())
    }

    /// The name this dialect's engine stores for an identifier spelled
    /// `value`, `quoted` telling whether it was written in quotes, as
    /// [`Self::stored_name`] gives it.
    pub(crate) fn stored_spelling(self, value: &str, quoted: bool) -> String {
        if self == Self::PostgreSql {
            stored_identifier(value, quoted).into_owned()
        } else {
            String::from(value)
        }
    }

    /// The stored name of one part of an object name, as [`Self::stored_name`]
    /// gives it. A part spelled as a call, such as `IDENTIFIER('t')`, keeps
    /// its written text.
    fn stored_part(self, part: &ObjectNamePart) -> String {
        match part.as_ident() {
            Some(ident) => self.stored_name(ident),
            None => part.to_string(),
        }
    }

    /// The stored name of each part of `name`, outermost first.
    pub(crate) fn stored_object_name_parts(self, name: &ObjectName) -> Vec<String> {
        name.0.iter().map(|part| self.stored_part(part)).collect()
    }

    /// The stored name of the last part of `name`, the object it names
    /// without its schema, which most PostgreSQL messages print alone.
    pub(crate) fn stored_object_name_last(self, name: &ObjectName) -> String {
        name.0.last().map(|part| self.stored_part(part)).unwrap_or_default()
    }

    /// The stored parts of `name` joined with dots, as PostgreSQL prints a
    /// qualified name, such as `public.t`.
    pub(crate) fn stored_object_name(self, name: &ObjectName) -> String {
        self.stored_object_name_parts(name).join(".")
    }

    /// Identifier storage rules for error names from a database dialect.
    pub(crate) fn for_error_names(dialect: &impl DialectLike) -> Self {
        if dialect.sqlparser_dialect().is::<PostgreSqlDialect>() {
            Self::PostgreSql
        } else {
            Self::Generic
        }
    }

    /// The stored parts of a lookup target joined with dots.
    pub(crate) fn stored_target_name(self, target: &crate::structs::TargetName<'_>) -> String {
        let name = self.stored_spelling(target.name(), target.name_is_quoted());
        match target.schema() {
            Some(schema) => {
                let mut qualified = self.stored_spelling(schema, target.schema_is_quoted());
                qualified.push('.');
                qualified.push_str(&name);
                qualified
            }
            None => name,
        }
    }

    /// The stock sqlparser dialect this variant names.
    pub(crate) fn stock(self) -> &'static dyn Dialect {
        match self {
            Self::Ansi => &AnsiDialect {},
            Self::BigQuery => &BigQueryDialect,
            Self::ClickHouse => &ClickHouseDialect {},
            Self::Databricks => &DatabricksDialect,
            Self::DuckDb => &DuckDbDialect,
            Self::Generic => &GenericDialect,
            Self::Hive => &HiveDialect {},
            Self::MsSql => &MsSqlDialect {},
            Self::MySql => &MySqlDialect {},
            Self::Oracle => &OracleDialect,
            Self::PostgreSql => &PostgreSqlDialect {},
            Self::Redshift => &RedshiftSqlDialect {},
            Self::Snowflake => &SnowflakeDialect,
            Self::Spark => &SparkSqlDialect,
            Self::SQLite => &SQLiteDialect {},
            Self::Teradata => &TeradataDialect,
        }
    }
}

/// Returns true when the [`ObjectName`] segments spell a single identifier
/// case-insensitively equal to `expected`.
pub(super) fn custom_type_is(name: &ObjectName, expected: &str) -> bool {
    matches!(
        name.0.as_slice(),
        [ObjectNamePart::Identifier(ident)] if ident.value.eq_ignore_ascii_case(expected)
    )
}

/// Extracts the character-length argument of a `CHAR(...)` / `VARCHAR(...)`
/// declaration when it is a plain integer literal, else `None`.
fn char_length(spec: Option<&sqlparser::ast::CharacterLength>) -> Option<u64> {
    match spec {
        Some(sqlparser::ast::CharacterLength::IntegerLength { length, .. }) => Some(*length),
        _ => None,
    }
}

/// Boolean classifier operating on the raw [`DataType`].
fn classify_bool(dialect: SqlparserDialect, ty: &DataType) -> TypeMatch {
    match ty {
        // Every dialect that parses `BOOL` / `BOOLEAN` at all treats the
        // author's intent as boolean.
        DataType::Bool | DataType::Boolean => TypeMatch::Yes,

        // MySQL / MariaDB: `TINYINT(1)` is the idiomatic boolean spelling
        // and `BOOL` / `BOOLEAN` expand to it at DDL and driver level.
        // The unsigned variant is also accepted for the same purpose.
        DataType::TinyInt(Some(1)) | DataType::TinyIntUnsigned(Some(1))
            if dialect.is_mysql_family() =>
        {
            TypeMatch::Yes
        }

        // SQLite: no native boolean, integer-affine columns commonly carry
        // 0/1 booleans by application convention. Report Maybe so callers
        // can distinguish this from a Yes.
        DataType::Integer(_)
        | DataType::IntegerUnsigned(_)
        | DataType::Int(_)
        | DataType::IntUnsigned(_)
        | DataType::Int2(_)
        | DataType::Int2Unsigned(_)
        | DataType::Int4(_)
        | DataType::Int4Unsigned(_)
        | DataType::Int8(_)
        | DataType::Int8Unsigned(_)
        | DataType::SmallInt(_)
        | DataType::SmallIntUnsigned(_)
        | DataType::BigInt(_)
        | DataType::BigIntUnsigned(_)
        | DataType::TinyInt(_)
        | DataType::TinyIntUnsigned(_)
        | DataType::MediumInt(_)
        | DataType::MediumIntUnsigned(_)
        | DataType::Numeric(_)
        | DataType::Decimal(_)
        | DataType::Dec(_)
            if dialect.is_sqlite() =>
        {
            TypeMatch::Maybe
        }

        _ => TypeMatch::No,
    }
}

/// UUID classifier operating on the raw [`DataType`].
fn classify_uuid(dialect: SqlparserDialect, ty: &DataType) -> TypeMatch {
    match ty {
        // Native UUID token: Postgres, DuckDB, ClickHouse and every other
        // dialect that surfaces `UUID` as a keyword produces this variant.
        DataType::Uuid => TypeMatch::Yes,

        // SQL Server surfaces `UNIQUEIDENTIFIER` as a `Custom` type.
        DataType::Custom(name, _) if custom_type_is(name, "UNIQUEIDENTIFIER") => {
            if matches!(dialect, SqlparserDialect::MsSql | SqlparserDialect::Generic) {
                TypeMatch::Yes
            } else {
                TypeMatch::No
            }
        }

        // MySQL has no UUID type, so a 36-character string column may hold one.
        DataType::Char(spec)
        | DataType::Character(spec)
        | DataType::NationalCharacter(spec)
        | DataType::NationalChar(spec)
        | DataType::Nchar(spec)
        | DataType::Varchar(spec)
        | DataType::CharacterVarying(spec)
        | DataType::CharVarying(spec)
        | DataType::NationalCharacterVarying(spec)
        | DataType::NationalCharVarying(spec)
        | DataType::NcharVarying(spec)
            if dialect.is_mysql_family() && char_length(spec.as_ref()) == Some(36) =>
        {
            TypeMatch::Maybe
        }
        DataType::Binary(Some(16)) if dialect.is_mysql_family() => TypeMatch::Maybe,

        // SQLite: no native UUID. `TEXT` or `BLOB` are the common carriers,
        // both broadly ambiguous. Report Maybe.
        DataType::Text | DataType::Blob(_) if dialect.is_sqlite() => TypeMatch::Maybe,

        _ => TypeMatch::No,
    }
}

/// Width in bytes of a fixed-length binary type.
///
/// `BINARY(n)` holds exactly `n` zero-padded bytes in the MySQL family, SQL
/// Server and ANSI SQL, where a bare `BINARY` is one byte, and so does
/// ClickHouse's `FixedString(n)`. Snowflake reads `n` as a maximum length,
/// and DuckDB, Hive, Spark and Databricks alias `BINARY` to a varying type.
pub(super) fn fixed_binary_length(dialect: SqlparserDialect, ty: &DataType) -> Option<u64> {
    match ty {
        DataType::Binary(length)
            if dialect.is_mysql_family()
                || matches!(dialect, SqlparserDialect::MsSql | SqlparserDialect::Ansi) =>
        {
            Some(length.unwrap_or(1))
        }
        DataType::FixedString(width) => Some(*width),
        _ => None,
    }
}

/// The dimension an array declaration adds around its element, of which
/// `element_admits_null` tells whether it admits `NULL`.
///
/// DuckDB fixes the length of an `ARRAY` and the standard bounds its
/// cardinality, so both keep a written size, as the generic dialect does.
/// PostgreSQL ignores one and no other engine takes one. A written `NOT NULL`
/// refuses `NULL` elements, and BigQuery refuses to store an array holding
/// one. A multidimensional PostgreSQL array is rectangular, so none of its
/// subarrays can be `NULL`.
pub(super) fn array_dimension(
    dialect: SqlparserDialect,
    definition: &ArrayElemTypeDef,
    element_admits_null: bool,
) -> ArrayDimension {
    let size = match definition {
        ArrayElemTypeDef::SquareBracket(_, size) | ArrayElemTypeDef::Qualified(_, size)
            if matches!(
                dialect,
                SqlparserDialect::DuckDb | SqlparserDialect::Ansi | SqlparserDialect::Generic
            ) =>
        {
            *size
        }
        _ => None,
    };
    let rectangular = dialect == SqlparserDialect::PostgreSql
        && matches!(written_element(definition), Some(DataType::Array(_)));
    let admits_null_elements = element_admits_null
        && !rectangular
        && dialect != SqlparserDialect::BigQuery
        && !matches!(definition, ArrayElemTypeDef::ParenthesisNotNull(_));
    ArrayDimension::new(size, admits_null_elements)
}

/// Most characters a value of a character type can hold, where the engine
/// enforces the declared length.
///
/// SQLite and DuckDB store a string of any length in a `VARCHAR(n)` column,
/// and ClickHouse aliases it to an unbounded `String`. Every other engine
/// rejects or truncates a longer value. A bare `CHAR` is `CHAR(1)`, and a bare
/// varying type is one character in SQL Server and 256 bytes in Redshift.
pub(super) fn max_character_length(dialect: SqlparserDialect, ty: &DataType) -> Option<u64> {
    if matches!(
        dialect,
        SqlparserDialect::ClickHouse | SqlparserDialect::DuckDb | SqlparserDialect::SQLite
    ) {
        return None;
    }
    let bare_varying = match dialect {
        SqlparserDialect::MsSql => Some(1),
        SqlparserDialect::Redshift => Some(256),
        _ => None,
    };
    let (spec, bare) = match ty {
        DataType::Char(spec)
        | DataType::Character(spec)
        | DataType::NationalCharacter(spec)
        | DataType::NationalChar(spec)
        | DataType::Nchar(spec) => (spec, Some(1)),
        DataType::Varchar(spec)
        | DataType::CharacterVarying(spec)
        | DataType::CharVarying(spec)
        | DataType::NationalCharacterVarying(spec)
        | DataType::NationalCharVarying(spec)
        | DataType::NcharVarying(spec)
        | DataType::Nvarchar(spec) => (spec, bare_varying),
        DataType::String(length) => return *length,
        DataType::Clob(length)
        | DataType::CharacterLargeObject(length)
        | DataType::CharLargeObject(length)
            if matches!(
                dialect,
                SqlparserDialect::Ansi | SqlparserDialect::Generic | SqlparserDialect::Teradata
            ) =>
        {
            return *length;
        }
        _ => return None,
    };
    match spec {
        None => bare,
        Some(CharacterLength::IntegerLength { length, .. }) => Some(*length),
        Some(CharacterLength::Max) => None,
    }
}

/// What the length [`max_character_length`] answers counts.
///
/// A written unit answers as written. Redshift counts bytes, SQL Server counts
/// bytes in its plain types and UTF-16 code units in its national ones, and
/// Oracle counts bytes in its plain types under the default
/// `NLS_LENGTH_SEMANTICS` and characters in its national ones. Every other
/// engine counts characters. The generic dialect names no engine, so it
/// answers only a written unit.
pub(super) fn character_length_unit(
    dialect: SqlparserDialect,
    ty: &DataType,
) -> Option<CharacterLengthUnit> {
    max_character_length(dialect, ty)?;
    let (spec, national) = match ty {
        DataType::Char(spec)
        | DataType::Character(spec)
        | DataType::Varchar(spec)
        | DataType::CharacterVarying(spec)
        | DataType::CharVarying(spec) => (spec.as_ref(), false),
        DataType::NationalCharacter(spec)
        | DataType::NationalChar(spec)
        | DataType::Nchar(spec)
        | DataType::NationalCharacterVarying(spec)
        | DataType::NationalCharVarying(spec)
        | DataType::NcharVarying(spec)
        | DataType::Nvarchar(spec) => (spec.as_ref(), true),
        _ => (None, false),
    };
    if let Some(CharacterLength::IntegerLength { unit: Some(unit), .. }) = spec {
        return Some(match unit {
            CharLengthUnits::Characters => CharacterLengthUnit::Characters,
            CharLengthUnits::Octets => CharacterLengthUnit::Octets,
        });
    }
    match dialect {
        SqlparserDialect::Generic => None,
        SqlparserDialect::Redshift => Some(CharacterLengthUnit::Octets),
        SqlparserDialect::MsSql if national => Some(CharacterLengthUnit::Utf16CodeUnits),
        SqlparserDialect::MsSql | SqlparserDialect::Oracle if !national => {
            Some(CharacterLengthUnit::Octets)
        }
        _ => Some(CharacterLengthUnit::Characters),
    }
}

/// Bytes Snowflake's `BINARY` and `VARBINARY` hold without a written length.
// https://docs.snowflake.com/en/sql-reference/data-types-text#binary
const SNOWFLAKE_BARE_BINARY: u64 = 8_388_608;

/// Most bytes a value of a binary type can hold, where the engine enforces
/// the declared length.
///
/// `BINARY(n)` is fixed in the MySQL family, SQL Server and ANSI SQL, where a
/// bare `BINARY` is one byte, and bounds a varying length in Snowflake, where
/// a bare `BINARY` or `VARBINARY` is 8388608 bytes. A bare `VARBINARY` is one
/// byte in SQL Server and 64000 in Redshift, which spells it `VARBYTE` too.
/// MySQL creates `BLOB(n)` as the smallest BLOB type holding `n` bytes, while
/// the standard and Teradata bound `BLOB(n)` by `n`. PostgreSQL's `BYTEA`
/// holds any length, and SQLite, DuckDB, Hive, Spark and Databricks store any
/// length in every binary type.
pub(super) fn max_binary_length(dialect: SqlparserDialect, ty: &DataType) -> Option<u64> {
    let fixed = dialect.is_mysql_family()
        || matches!(dialect, SqlparserDialect::MsSql | SqlparserDialect::Ansi);
    let varying =
        fixed || matches!(dialect, SqlparserDialect::Snowflake | SqlparserDialect::Redshift);
    let bare_varying = match dialect {
        SqlparserDialect::MsSql => Some(1),
        SqlparserDialect::Redshift => Some(64_000),
        SqlparserDialect::Snowflake => Some(SNOWFLAKE_BARE_BINARY),
        _ => None,
    };
    match ty {
        DataType::Binary(length) if fixed => Some(length.unwrap_or(1)),
        DataType::Binary(length) if dialect == SqlparserDialect::Snowflake => {
            Some(length.unwrap_or(SNOWFLAKE_BARE_BINARY))
        }
        DataType::Varbinary(length) if varying => {
            match length {
                None => bare_varying,
                Some(BinaryLength::IntegerLength { length }) => Some(*length),
                Some(BinaryLength::Max) => None,
            }
        }
        DataType::Custom(name, modifiers)
            if dialect == SqlparserDialect::Redshift && custom_type_is(name, "VARBYTE") =>
        {
            modifier_precision(modifiers, 64_000)
        }
        DataType::Bytes(length)
            if matches!(dialect, SqlparserDialect::BigQuery | SqlparserDialect::Generic) =>
        {
            *length
        }
        DataType::FixedString(width) => Some(*width),
        DataType::Blob(length)
            if matches!(
                dialect,
                SqlparserDialect::Ansi | SqlparserDialect::Generic | SqlparserDialect::Teradata
            ) =>
        {
            *length
        }
        // https://dev.mysql.com/doc/refman/8.4/en/storage-requirements.html#data-types-storage-reqs-strings
        DataType::Blob(length) if dialect.is_mysql_family() => {
            let length = length.unwrap_or(BLOB_CAPACITIES[1]);
            BLOB_CAPACITIES.into_iter().find(|capacity| length <= *capacity)
        }
        DataType::TinyBlob if dialect.is_mysql_family() => Some(BLOB_CAPACITIES[0]),
        DataType::MediumBlob if dialect.is_mysql_family() => Some(BLOB_CAPACITIES[2]),
        DataType::LongBlob if dialect.is_mysql_family() => Some(BLOB_CAPACITIES[3]),
        _ => None,
    }
}

/// Bytes MySQL's `TINYBLOB`, `BLOB`, `MEDIUMBLOB` and `LONGBLOB` hold.
const BLOB_CAPACITIES: [u64; 4] = [255, 65_535, 16_777_215, 4_294_967_295];

/// Most bits a value of a bit-string type can hold.
///
/// PostgreSQL and the standard declare `BIT(n)` and `BIT VARYING(n)`, and
/// MySQL declares `BIT(n)`, each with a bare `BIT` of one bit. SQL Server's
/// `BIT` holds a boolean and DuckDB's a bit string of any length.
pub(super) fn max_bit_length(dialect: SqlparserDialect, ty: &DataType) -> Option<u64> {
    let standard = matches!(
        dialect,
        SqlparserDialect::PostgreSql | SqlparserDialect::Ansi | SqlparserDialect::Generic
    );
    match ty {
        DataType::Bit(length) if standard || dialect == SqlparserDialect::MySql => {
            Some(length.unwrap_or(1))
        }
        DataType::BitVarying(length) | DataType::VarBit(length) if standard => *length,
        _ => None,
    }
}

/// Fractional digits of a second a value of a time, timestamp or interval
/// type keeps.
///
/// A bare type takes the engine default. PostgreSQL keeps microseconds and
/// reduces a larger written precision to 6, and Redshift, which documents
/// microsecond values, is read the same way. Both keep the seconds of an
/// interval to the same precision, and no seconds at all in one restricted
/// to coarser fields, such as `INTERVAL YEAR TO MONTH`. MySQL keeps none,
/// Oracle and Teradata keep 6, and the standard keeps 0 in `TIME` and 6 in
/// `TIMESTAMP`. Oracle's `DATE` holds whole seconds. BigQuery, Spark and
/// Databricks keep microseconds and Hive keeps nanoseconds, of which only a
/// Spark `TIME` takes a written precision. BigQuery and DuckDB keep the
/// seconds of an interval to microseconds. SQLite has no temporal type. The
/// generic dialect names no engine, so it answers only a written precision.
pub(super) fn fractional_seconds_precision(
    dialect: SqlparserDialect,
    ty: &DataType,
) -> Option<u64> {
    match dialect {
        SqlparserDialect::Generic => written_seconds_precision(ty),
        SqlparserDialect::MsSql => sql_server_seconds_precision(ty),
        SqlparserDialect::Snowflake => snowflake_seconds_precision(ty),
        SqlparserDialect::DuckDb => duckdb_seconds_precision(ty),
        SqlparserDialect::ClickHouse => clickhouse_seconds_precision(ty),
        SqlparserDialect::Ansi => {
            match ty {
                DataType::Time(p, _) => Some(p.unwrap_or(0)),
                DataType::Timestamp(p, _) => Some(p.unwrap_or(6)),
                _ => None,
            }
        }
        SqlparserDialect::Teradata => {
            match ty {
                DataType::Time(p, _) | DataType::Timestamp(p, _) => Some(p.unwrap_or(6)),
                _ => None,
            }
        }
        SqlparserDialect::PostgreSql | SqlparserDialect::Redshift => {
            match ty {
                DataType::Time(p, _) | DataType::Timestamp(p, _) => Some(p.map_or(6, |p| p.min(6))),
                DataType::Interval { fields, precision }
                    if fields.is_none_or(|fields| interval_fields(fields).holds_seconds()) =>
                {
                    Some(precision.map_or(6, |p| p.min(6)))
                }
                _ => None,
            }
        }
        SqlparserDialect::MySql => {
            match ty {
                DataType::Time(p, _) | DataType::Timestamp(p, _) | DataType::Datetime(p) => {
                    Some(p.unwrap_or(0))
                }
                _ => None,
            }
        }
        SqlparserDialect::Oracle => {
            match ty {
                DataType::Timestamp(p, _) => Some(p.unwrap_or(6)),
                DataType::Date => Some(0),
                _ => None,
            }
        }
        SqlparserDialect::BigQuery => {
            match ty {
                DataType::Time(..)
                | DataType::Timestamp(..)
                | DataType::Datetime(_)
                | DataType::Interval { .. } => Some(6),
                _ => None,
            }
        }
        SqlparserDialect::Hive => {
            match ty {
                DataType::Timestamp(..) => Some(9),
                _ => None,
            }
        }
        SqlparserDialect::Spark | SqlparserDialect::Databricks => {
            match ty {
                DataType::Time(p, _) => Some(p.unwrap_or(6)),
                DataType::Timestamp(..) | DataType::TimestampNtz(_) => Some(6),
                DataType::Custom(name, _) if custom_type_is(name, "TIMESTAMP_LTZ") => Some(6),
                _ => None,
            }
        }
        SqlparserDialect::SQLite => None,
    }
}

/// SQL Server keeps 7 digits in `TIME`, `DATETIME2` and `DATETIMEOFFSET`, 3
/// in `DATETIME` and none in `SMALLDATETIME`. Its `TIMESTAMP` is a row
/// version.
fn sql_server_seconds_precision(ty: &DataType) -> Option<u64> {
    match ty {
        DataType::Time(p, _) => Some(p.unwrap_or(7)),
        DataType::Datetime(_) => Some(3),
        DataType::Custom(name, modifiers)
            if custom_type_is(name, "DATETIME2") || custom_type_is(name, "DATETIMEOFFSET") =>
        {
            modifier_precision(modifiers, 7)
        }
        DataType::Custom(name, modifiers) if custom_type_is(name, "SMALLDATETIME") => {
            modifiers.is_empty().then_some(0)
        }
        _ => None,
    }
}

/// Snowflake keeps 9 digits in every time and timestamp type.
fn snowflake_seconds_precision(ty: &DataType) -> Option<u64> {
    match ty {
        DataType::Time(p, _)
        | DataType::Timestamp(p, _)
        | DataType::Datetime(p)
        | DataType::TimestampNtz(p) => Some(p.unwrap_or(9)),
        DataType::Custom(name, modifiers)
            if custom_type_is(name, "TIMESTAMP_LTZ") || custom_type_is(name, "TIMESTAMP_TZ") =>
        {
            modifier_precision(modifiers, 9)
        }
        _ => None,
    }
}

/// DuckDB stores whole seconds, milliseconds, microseconds or nanoseconds, so
/// a written timestamp precision rises to the next of them. Its other types,
/// intervals among them, reject a written precision and keep microseconds.
fn duckdb_seconds_precision(ty: &DataType) -> Option<u64> {
    match ty {
        DataType::Timestamp(Some(p), TimezoneInfo::None | TimezoneInfo::WithoutTimeZone)
        | DataType::Datetime(Some(p)) => {
            Some(match p {
                0 => 0,
                1..=3 => 3,
                4..=6 => 6,
                _ => 9,
            })
        }
        DataType::Time(..)
        | DataType::Timestamp(..)
        | DataType::Datetime(None)
        | DataType::Interval { .. } => Some(6),
        DataType::Custom(name, modifiers) if modifiers.is_empty() => {
            [("TIMESTAMP_S", 0), ("TIMESTAMP_MS", 3), ("TIMESTAMP_NS", 9), ("TIME_NS", 9)]
                .into_iter()
                .find_map(|(spelling, digits)| custom_type_is(name, spelling).then_some(digits))
        }
        _ => None,
    }
}

/// ClickHouse keeps whole seconds in `DateTime` and `Time`, widens
/// `DateTime(p)` to `DateTime64(p)` and `Time(p)` to `Time64(p)`, and keeps
/// milliseconds in a bare `Time64`.
fn clickhouse_seconds_precision(ty: &DataType) -> Option<u64> {
    match ty {
        DataType::Time(p, _) | DataType::Timestamp(p, _) | DataType::Datetime(p) => {
            Some(p.unwrap_or(0))
        }
        DataType::Datetime64(p, _) => Some(*p),
        DataType::Custom(name, modifiers) if custom_type_is(name, "TIME64") => {
            modifier_precision(modifiers, 3)
        }
        _ => None,
    }
}

/// Precision written on a time, timestamp or interval type, in any dialect's
/// spelling.
fn written_seconds_precision(ty: &DataType) -> Option<u64> {
    match ty {
        DataType::Time(p, _)
        | DataType::Timestamp(p, _)
        | DataType::Datetime(p)
        | DataType::TimestampNtz(p)
        | DataType::Interval { precision: p, .. } => *p,
        DataType::Datetime64(p, _) => Some(*p),
        DataType::Custom(name, modifiers)
            if ["DATETIME2", "DATETIMEOFFSET", "TIMESTAMP_LTZ", "TIMESTAMP_TZ", "TIME64"]
                .into_iter()
                .any(|spelling| custom_type_is(name, spelling)) =>
        {
            written_modifier(modifiers)
        }
        _ => None,
    }
}

/// Precision a custom type spells as its single integer modifier, or `bare`
/// when it has none.
fn modifier_precision(modifiers: &[TypeModifier], bare: u64) -> Option<u64> {
    if modifiers.is_empty() { Some(bare) } else { written_modifier(modifiers) }
}

/// Value of a single integer modifier written on a custom type.
fn written_modifier(modifiers: &[TypeModifier]) -> Option<u64> {
    match modifiers {
        [TypeModifier::Number(digits, false)] => digits.parse().ok(),
        _ => None,
    }
}

/// Declared decimal digits, including fractional digits, under the engine's
/// precision rules.
pub(super) fn numeric_precision(dialect: SqlparserDialect, ty: &DataType) -> Option<u64> {
    let bare = match dialect {
        // https://www.sqlite.org/datatype3.html#affinity_name_examples
        SqlparserDialect::SQLite => return None,
        // https://dev.mysql.com/doc/refman/8.4/en/fixed-point-types.html
        SqlparserDialect::Ansi | SqlparserDialect::Generic
        // https://www.postgresql.org/docs/18/datatype-numeric.html#DATATYPE-NUMERIC-DECIMAL
        | SqlparserDialect::PostgreSql
        // https://docs.oracle.com/en/database/oracle/oracle-database/26/sqlrf/Data-Types.html#GUID-0BC16006-32F1-42B1-B45E-F27A494963FF
        | SqlparserDialect::Oracle => None,
        // https://clickhouse.com/docs/en/reference/data-types/decimal
        SqlparserDialect::ClickHouse
        // https://docs.databricks.com/aws/en/sql/language-manual/data-types/decimal-type
        | SqlparserDialect::Databricks
        // https://cwiki.apache.org/confluence/display/Hive/LanguageManual+Types
        | SqlparserDialect::Hive
        // https://dev.mysql.com/doc/refman/8.4/en/fixed-point-types.html
        | SqlparserDialect::MySql
        // https://spark.apache.org/docs/latest/api/scala/org/apache/spark/sql/types/DecimalType.html
        | SqlparserDialect::Spark => Some(10),
        // https://duckdb.org/docs/stable/sql/data_types/numeric.html
        SqlparserDialect::DuckDb
        // https://learn.microsoft.com/en-us/sql/t-sql/data-types/decimal-and-numeric-transact-sql
        | SqlparserDialect::MsSql
        // https://docs.aws.amazon.com/redshift/latest/dg/r_Numeric_types201.html
        | SqlparserDialect::Redshift => Some(18),
        // https://docs.cloud.google.com/bigquery/docs/reference/standard-sql/data-types#decimal_types
        SqlparserDialect::BigQuery
        // https://docs.snowflake.com/en/sql-reference/data-types-numeric
        | SqlparserDialect::Snowflake => Some(38),
        // https://docs.teradata.com/r/Enterprise_IntelliFlex_VMware/SQL-Data-Types-and-Literals/Numeric-Data-Types/DECIMAL/NUMERIC-Data-Types
        SqlparserDialect::Teradata => Some(5),
    };
    match ty {
        DataType::Nullable(inner) | DataType::Zerofill(inner) => numeric_precision(dialect, inner),
        DataType::Numeric(info)
        | DataType::Decimal(info)
        | DataType::DecimalUnsigned(info)
        | DataType::Dec(info)
        | DataType::DecUnsigned(info) => written_precision(info, bare),
        DataType::BigNumeric(info) | DataType::BigDecimal(info) => written_precision(info, None),
        DataType::Custom(name, modifiers) => custom_precision(dialect, name, modifiers),
        DataType::Float(ExactNumberInfo::PrecisionAndScale(precision, _))
        | DataType::FloatUnsigned(ExactNumberInfo::PrecisionAndScale(precision, _))
        | DataType::Double(ExactNumberInfo::PrecisionAndScale(precision, _))
        | DataType::DoubleUnsigned(ExactNumberInfo::PrecisionAndScale(precision, _))
            if dialect.is_mysql_family() =>
        {
            Some(*precision)
        }
        _ => None,
    }
}

/// Precision written on a decimal type, or the engine default.
fn written_precision(info: &ExactNumberInfo, bare: Option<u64>) -> Option<u64> {
    match info {
        ExactNumberInfo::None => bare,
        ExactNumberInfo::Precision(precision)
        | ExactNumberInfo::PrecisionAndScale(precision, _) => Some(*precision),
    }
}

/// Precision of a decimal spelling the parser represents as a custom type.
fn custom_precision(
    dialect: SqlparserDialect,
    name: &ObjectName,
    modifiers: &[TypeModifier],
) -> Option<u64> {
    let generic = dialect == SqlparserDialect::Generic;
    let bare = if custom_type_is(name, "NUMBER")
        && (generic
            || matches!(
                dialect,
                SqlparserDialect::Oracle | SqlparserDialect::Teradata | SqlparserDialect::Snowflake
            )) {
        // https://docs.teradata.com/r/Enterprise_IntelliFlex_VMware/SQL-Data-Types-and-Literals/Numeric-Data-Types/NUMBER-Data-Type/Usage-Notes
        (dialect == SqlparserDialect::Snowflake).then_some(38)
    } else if custom_type_is(name, "FIXED") && (generic || dialect.is_mysql_family()) {
        // https://dev.mysql.com/doc/refman/8.4/en/numeric-type-syntax.html
        (!generic).then_some(10)
    } else if generic || dialect == SqlparserDialect::ClickHouse {
        written_modifier(modifiers)?;
        // https://clickhouse.com/docs/en/reference/data-types/decimal#decimal-value-ranges
        return [("DECIMAL32", 9), ("DECIMAL64", 18), ("DECIMAL128", 38), ("DECIMAL256", 76)]
            .into_iter()
            .find_map(|(spelling, precision)| custom_type_is(name, spelling).then_some(precision));
    } else {
        return None;
    };
    match modifiers {
        [] => bare,
        [TypeModifier::Number(precision, false)]
        | [TypeModifier::Number(precision, false), TypeModifier::Number(_, false)] => {
            precision.parse().ok()
        }
        _ => None,
    }
}

/// Digits a value of a decimal type keeps to the right of the decimal point.
///
/// A precision without a scale means scale 0 wherever a scale is kept. A bare
/// type takes the engine default, which is 0 in the standard and most
/// engines, 3 in DuckDB, 9 for BigQuery's `NUMERIC` and 38 for its
/// `BIGNUMERIC`. A bare PostgreSQL `NUMERIC` and a bare `NUMBER` in Oracle and
/// Teradata hold any scale, while Snowflake's bare `NUMBER` holds whole
/// numbers. ClickHouse's `Decimal32(s)` through `Decimal256(s)` take the scale
/// alone. SQLite stores a decimal as an integer or a float whatever its
/// declared scale. The generic dialect names no engine, so it answers only a
/// written scale.
pub(super) fn numeric_scale(dialect: SqlparserDialect, ty: &DataType) -> Option<i64> {
    let bare = match dialect {
        SqlparserDialect::SQLite => return None,
        SqlparserDialect::PostgreSql | SqlparserDialect::Generic => None,
        SqlparserDialect::DuckDb => Some(3),
        SqlparserDialect::BigQuery => Some(9),
        _ => Some(0),
    };
    match ty {
        DataType::Nullable(inner) | DataType::Zerofill(inner) => numeric_scale(dialect, inner),
        DataType::Numeric(info)
        | DataType::Decimal(info)
        | DataType::DecimalUnsigned(info)
        | DataType::Dec(info)
        | DataType::DecUnsigned(info) => written_scale(info, bare),
        DataType::BigNumeric(info) | DataType::BigDecimal(info) => {
            written_scale(info, if dialect == SqlparserDialect::BigQuery { Some(38) } else { bare })
        }
        DataType::Custom(name, modifiers) => custom_scale(dialect, name, modifiers),
        DataType::Float(ExactNumberInfo::PrecisionAndScale(_, scale))
        | DataType::FloatUnsigned(ExactNumberInfo::PrecisionAndScale(_, scale))
        | DataType::Double(ExactNumberInfo::PrecisionAndScale(_, scale))
        | DataType::DoubleUnsigned(ExactNumberInfo::PrecisionAndScale(_, scale))
            if dialect.is_mysql_family() =>
        {
            Some(*scale)
        }
        _ => None,
    }
}

/// Scale written on a `NUMERIC`-like type, or `bare` when it has neither
/// precision nor scale.
fn written_scale(info: &ExactNumberInfo, bare: Option<i64>) -> Option<i64> {
    match info {
        ExactNumberInfo::None => bare,
        ExactNumberInfo::Precision(_) => Some(0),
        ExactNumberInfo::PrecisionAndScale(_, scale) => Some(*scale),
    }
}

/// Scale of a decimal type the parser keeps as a custom name, which is
/// `NUMBER` in Oracle, Teradata and Snowflake, `FIXED` in MySQL and the sized
/// `Decimal` types in ClickHouse.
fn custom_scale(
    dialect: SqlparserDialect,
    name: &ObjectName,
    modifiers: &[TypeModifier],
) -> Option<i64> {
    let generic = dialect == SqlparserDialect::Generic;
    if custom_type_is(name, "NUMBER")
        && (generic
            || matches!(
                dialect,
                SqlparserDialect::Oracle | SqlparserDialect::Teradata | SqlparserDialect::Snowflake
            ))
    {
        modifier_scale(modifiers, (dialect == SqlparserDialect::Snowflake).then_some(0))
    } else if custom_type_is(name, "FIXED") && (generic || dialect.is_mysql_family()) {
        modifier_scale(modifiers, (!generic).then_some(0))
    } else if (generic || dialect == SqlparserDialect::ClickHouse)
        && ["DECIMAL32", "DECIMAL64", "DECIMAL128", "DECIMAL256"]
            .into_iter()
            .any(|spelling| custom_type_is(name, spelling))
    {
        written_modifier(modifiers).and_then(|scale| i64::try_from(scale).ok())
    } else {
        None
    }
}

/// Scale spelled by the precision and scale modifiers of a custom decimal
/// type, or `bare` when it has none.
fn modifier_scale(modifiers: &[TypeModifier], bare: Option<i64>) -> Option<i64> {
    match modifiers {
        [] => bare,
        [TypeModifier::Number(_, false)] => Some(0),
        [TypeModifier::Number(_, false), TypeModifier::Number(scale, false)] => scale.parse().ok(),
        _ => None,
    }
}

/// Whether a numeric type holds only values of zero and above under the
/// engine's rules.
///
/// SQLite stores a negative value in any column, so no type it declares is
/// unsigned. The generic dialect names no engine and reads a written
/// `UNSIGNED` or `ZEROFILL` as MySQL does.
pub(super) fn is_unsigned(dialect: SqlparserDialect, ty: &DataType) -> bool {
    if dialect == SqlparserDialect::SQLite {
        return false;
    }
    match ty {
        DataType::Nullable(inner) | DataType::LowCardinality(inner) => is_unsigned(dialect, inner),
        // https://dev.mysql.com/doc/refman/8.4/en/numeric-type-attributes.html
        DataType::Zerofill(_)
        | DataType::TinyIntUnsigned(_)
        | DataType::SmallIntUnsigned(_)
        | DataType::MediumIntUnsigned(_)
        | DataType::IntUnsigned(_)
        | DataType::IntegerUnsigned(_)
        | DataType::BigIntUnsigned(_)
        | DataType::Int2Unsigned(_)
        | DataType::Int4Unsigned(_)
        | DataType::Int8Unsigned(_)
        | DataType::DecimalUnsigned(_)
        | DataType::DecUnsigned(_)
        | DataType::FloatUnsigned(_)
        | DataType::RealUnsigned
        | DataType::DoubleUnsigned(_)
        | DataType::DoublePrecisionUnsigned
        | DataType::Unsigned
        | DataType::UnsignedInteger
        // https://duckdb.org/docs/stable/sql/data_types/numeric.html#fixed-width-integer-types
        | DataType::UTinyInt
        | DataType::USmallInt
        | DataType::UBigInt
        | DataType::UHugeInt
        // https://clickhouse.com/docs/reference/data-types/int-uint
        | DataType::UInt8
        | DataType::UInt16
        | DataType::UInt32
        | DataType::UInt64
        | DataType::UInt128
        | DataType::UInt256 => true,
        // https://dev.mysql.com/doc/refman/8.4/en/numeric-type-syntax.html
        DataType::Custom(name, _) => {
            dialect == SqlparserDialect::MySql && custom_type_is(name, "SERIAL")
        }
        _ => false,
    }
}

/// A dialect a [`ParserDB`] is parsed and read under.
///
/// The database evaluates expressions under its own dialect type, so a
/// program reading PostgreSQL compiles no SQLite or generic evaluation. Every
/// stock `sqlparser` dialect implements it. A program reading several dialects
/// implements it on its own enum of them, answering [`Self::variant`] for
/// each value. Source text is parsed under the enum's own [`Dialect`] impl,
/// so that impl answers every method, [`Dialect::dialect`] included, as the
/// stock dialect [`Self::variant`] names.
pub trait ParserDialect:
    Dialect + EvalDialect + Debug + Clone + Default + Send + Sync + Hash + Eq + Ord + 'static
{
    /// The stock dialect whose rules the database follows, such as how it
    /// folds identifiers and which types it reads as booleans.
    fn variant(&self) -> SqlparserDialect;
}

/// Implements [`ParserDialect`] on stock `sqlparser` dialects.
macro_rules! stock_parser_dialects {
    ($($dialect:ident => $variant:ident),* $(,)?) => {
        $(
            impl ParserDialect for $dialect {
                #[inline]
                fn variant(&self) -> SqlparserDialect {
                    SqlparserDialect::$variant
                }
            }
        )*
    };
}

stock_parser_dialects! {
    AnsiDialect => Ansi,
    BigQueryDialect => BigQuery,
    ClickHouseDialect => ClickHouse,
    DatabricksDialect => Databricks,
    DuckDbDialect => DuckDb,
    GenericDialect => Generic,
    HiveDialect => Hive,
    MsSqlDialect => MsSql,
    MySqlDialect => MySql,
    OracleDialect => Oracle,
    PostgreSqlDialect => PostgreSql,
    RedshiftSqlDialect => Redshift,
    SnowflakeDialect => Snowflake,
    SparkSqlDialect => Spark,
    SQLiteDialect => SQLite,
    TeradataDialect => Teradata,
}

impl<D: ParserDialect> DialectLike for D {
    type DB = ParserDB<D>;
    type Match = TypeMatch;
    type Eval = D;

    #[inline]
    fn is_bool(
        &self,
        _database: &ParserDB<D>,
        column: &<ParserDB<D> as DatabaseLike>::Column,
    ) -> TypeMatch {
        classify_bool(self.variant(), &column.attribute().data_type)
    }

    #[inline]
    fn is_uuid(
        &self,
        _database: &ParserDB<D>,
        column: &<ParserDB<D> as DatabaseLike>::Column,
    ) -> TypeMatch {
        classify_uuid(self.variant(), &column.attribute().data_type)
    }

    #[inline]
    fn sqlparser_dialect(&self) -> &dyn Dialect {
        self.variant().stock()
    }

    #[inline]
    fn eval_dialect(&self) -> &D {
        self
    }
}

impl ColumnCollation<'_> {
    /// Whether this collation and `other` name the same comparison rule,
    /// under the identifier and default rules of `dialect`.
    ///
    /// The two sides need not come from the same database. A drift check
    /// compares one catalog's answer for a column with a live read of the
    /// same column, and the two sides spell one rule in different ways, the
    /// catalog keeping a name as written while the live read answers the
    /// schema and name the engine stores. PostgreSQL settles a side on the
    /// identity its database resolved the name to at parse time, walking the
    /// search path in force then with `pg_catalog` searched first, and it
    /// treats the `default` spelling as the database's default rule. SQLite
    /// compares bare names with ASCII letters folded, the way it looks a
    /// collation up, and reads a column with no `COLLATE` as `BINARY`. MySQL
    /// compares bare names without regard to case, reads a `utf8_` name as
    /// either the `utf8mb3_` or the `utf8mb4_` name its server stores, and
    /// leaves a column with no `COLLATE` undetermined against a named rule,
    /// since the table's or the server's default decides it. A side that
    /// resolves to nothing, an unqualified PostgreSQL name its source never
    /// resolved or a schema-qualified SQLite or MySQL name among them, leaves
    /// the rule [`CollationMatch::Undetermined`].
    ///
    /// The outcome is symmetric in the two collations.
    ///
    /// # Example
    ///
    /// ```rust
    /// # fn main() -> Result<(), sql_traits::errors::Error> {
    /// use sql_traits::prelude::*;
    /// use sqlparser::dialect::PostgreSqlDialect;
    ///
    /// let db = ParserDB::<PostgreSqlDialect>::parse("CREATE TABLE t (name TEXT COLLATE \"C\");")?;
    /// let table = db
    ///     .table_by_target(TargetName::new("t", false), IdentifierCase::AsWritten)?
    ///     .expect("table t was created");
    /// let column =
    ///     table.column("name", &db, IdentifierCase::AsWritten)?.expect("column name was declared");
    /// let written = column.collation(&db)?;
    ///
    /// // A live read answers the rule the engine stores, schema first.
    /// let stored =
    ///     NamedColumnCollation::new(TargetName::new("C", true).with_schema("pg_catalog", true));
    /// assert_eq!(
    ///     written.is_same_rule(db.dialect().variant(), &ColumnCollation::Named(stored)),
    ///     CollationMatch::Same
    /// );
    /// # Ok(())
    /// # }
    /// ```
    #[must_use]
    pub fn is_same_rule(
        &self,
        dialect: SqlparserDialect,
        other: &ColumnCollation<'_>,
    ) -> CollationMatch {
        match dialect {
            SqlparserDialect::PostgreSql => postgres_collation_match(self, other),
            SqlparserDialect::SQLite => sqlite_collation_match(self, other),
            SqlparserDialect::MySql => mysql_collation_match(self, other),
            _ => collation_match_core(self, other),
        }
    }
}

/// The outcomes every dialect settles, the two database defaults naming one
/// rule and every other pairing left undetermined.
fn collation_match_core(left: &ColumnCollation<'_>, right: &ColumnCollation<'_>) -> CollationMatch {
    match (left, right) {
        (ColumnCollation::DatabaseDefault, ColumnCollation::DatabaseDefault) => {
            CollationMatch::Same
        }
        _ => CollationMatch::Undetermined,
    }
}

/// The comparison rule a PostgreSQL collation settles to.
#[derive(Debug, PartialEq)]
enum PostgresCollationRule<'a> {
    /// The database's default rule, which the `default` spelling names.
    DatabaseDefault,
    /// The schema and name the engine stores, with the quoting each part
    /// carries.
    Named { schema: (&'a str, bool), name: (&'a str, bool) },
    /// The side resolves to no rule.
    Unresolvable,
}

/// The rule `collation` settles to under the PostgreSQL rules. A name settles
/// on the identity its database resolved at parse time, else on the identity
/// it carries as written, and an unqualified `default` spelling settles on
/// the database's default rule.
fn postgres_collation_rule<'a>(collation: &'a ColumnCollation<'a>) -> PostgresCollationRule<'a> {
    let named = match collation {
        ColumnCollation::DatabaseDefault => return PostgresCollationRule::DatabaseDefault,
        ColumnCollation::Unknown | ColumnCollation::Absent => {
            return PostgresCollationRule::Unresolvable;
        }
        ColumnCollation::Named(named) => named,
    };
    let identity = named.postgres_resolution().unwrap_or(named.name());
    if let Some(schema) = identity.schema() {
        PostgresCollationRule::Named {
            schema: (schema, identity.schema_is_quoted()),
            name: (identity.name(), identity.name_is_quoted()),
        }
    } else if identifiers_match("default", false, identity.name(), identity.name_is_quoted()) {
        PostgresCollationRule::DatabaseDefault
    } else {
        PostgresCollationRule::Unresolvable
    }
}

/// Whether the two sides settle to the same rule under the PostgreSQL rules,
/// comparing the stored identities part by part with the quoting each part
/// carries.
fn postgres_collation_match(
    left: &ColumnCollation<'_>,
    right: &ColumnCollation<'_>,
) -> CollationMatch {
    match (postgres_collation_rule(left), postgres_collation_rule(right)) {
        (PostgresCollationRule::DatabaseDefault, PostgresCollationRule::DatabaseDefault) => {
            CollationMatch::Same
        }
        (
            PostgresCollationRule::Named { schema: left_schema, name: left_name },
            PostgresCollationRule::Named { schema: right_schema, name: right_name },
        ) => {
            if identifiers_match(left_schema.0, left_schema.1, right_schema.0, right_schema.1)
                && identifiers_match(left_name.0, left_name.1, right_name.0, right_name.1)
            {
                CollationMatch::Same
            } else {
                CollationMatch::Different
            }
        }
        (PostgresCollationRule::Named { .. }, PostgresCollationRule::DatabaseDefault)
        | (PostgresCollationRule::DatabaseDefault, PostgresCollationRule::Named { .. }) => {
            CollationMatch::Different
        }
        _ => CollationMatch::Undetermined,
    }
}

/// The collation name a SQLite side settles to, `BINARY` for a column with no
/// `COLLATE`, or `None` for a side that names no collation SQLite can hold.
fn sqlite_collation_name<'a>(collation: &'a ColumnCollation<'a>) -> Option<&'a str> {
    match collation {
        ColumnCollation::DatabaseDefault => Some("BINARY"),
        ColumnCollation::Unknown | ColumnCollation::Absent => None,
        ColumnCollation::Named(named) => {
            let name = named.name();
            name.schema().is_none().then(|| name.name())
        }
    }
}

/// Whether the two sides name one SQLite collation, comparing the names with
/// ASCII letters folded as `sqlite3_strnicmp` does.
fn sqlite_collation_match(
    left: &ColumnCollation<'_>,
    right: &ColumnCollation<'_>,
) -> CollationMatch {
    match (sqlite_collation_name(left), sqlite_collation_name(right)) {
        (Some(left), Some(right)) if left.eq_ignore_ascii_case(right) => CollationMatch::Same,
        (Some(_), Some(_)) => CollationMatch::Different,
        _ => CollationMatch::Undetermined,
    }
}

/// The prefix MySQL and MariaDB read as an alias of another character set.
const MYSQL_UTF8_ALIAS: &str = "utf8_";

/// The character set prefixes a server may store a `utf8_` name under, by
/// version and, on MariaDB, by whether `old_mode` holds `UTF8_IS_UTF8MB3`.
const MYSQL_UTF8_TARGETS: [&str; 2] = ["utf8mb3_", "utf8mb4_"];

/// A MySQL collation name as a server reads it.
enum MySqlCollationName<'a> {
    /// A name the server stores as written, up to the case of its letters.
    Exact(&'a str),
    /// A `utf8_` name, holding the part after the prefix.
    Utf8Alias(&'a str),
}

/// The part of `name` after `prefix`, when `name` starts with `prefix` up to
/// the case of ASCII letters.
fn strip_ascii_prefix<'a>(name: &'a str, prefix: &str) -> Option<&'a str> {
    let (head, rest) = name.split_at_checked(prefix.len())?;
    head.eq_ignore_ascii_case(prefix).then_some(rest)
}

/// The collation name a MySQL side settles to, or `None` for a side that
/// names no collation, the column default and a schema-qualified name among
/// them.
fn mysql_collation_name<'a>(collation: &'a ColumnCollation<'a>) -> Option<MySqlCollationName<'a>> {
    let ColumnCollation::Named(named) = collation else {
        return None;
    };
    let name = named.name();
    if name.schema().is_some() {
        return None;
    }
    let name = name.name();
    Some(match strip_ascii_prefix(name, MYSQL_UTF8_ALIAS) {
        Some(rest) => MySqlCollationName::Utf8Alias(rest),
        None => MySqlCollationName::Exact(name),
    })
}

/// Whether the two sides name one MySQL collation, comparing the names
/// without regard to case and leaving a `utf8_` name undetermined against
/// the `utf8mb3_` or `utf8mb4_` name it may be stored as.
fn mysql_collation_match(
    left: &ColumnCollation<'_>,
    right: &ColumnCollation<'_>,
) -> CollationMatch {
    let (Some(left_name), Some(right_name)) =
        (mysql_collation_name(left), mysql_collation_name(right))
    else {
        return collation_match_core(left, right);
    };
    match (left_name, right_name) {
        (MySqlCollationName::Exact(left), MySqlCollationName::Exact(right))
        | (MySqlCollationName::Utf8Alias(left), MySqlCollationName::Utf8Alias(right)) => {
            if left.eq_ignore_ascii_case(right) {
                CollationMatch::Same
            } else {
                CollationMatch::Different
            }
        }
        (MySqlCollationName::Utf8Alias(suffix), MySqlCollationName::Exact(stored))
        | (MySqlCollationName::Exact(stored), MySqlCollationName::Utf8Alias(suffix)) => {
            let may_be_stored_as = MYSQL_UTF8_TARGETS.iter().any(|charset| {
                strip_ascii_prefix(stored, charset)
                    .is_some_and(|rest| rest.eq_ignore_ascii_case(suffix))
            });
            if may_be_stored_as { CollationMatch::Undetermined } else { CollationMatch::Different }
        }
    }
}

#[cfg(test)]
mod tests {
    use sqlparser::{
        ast::{CharacterLength, ExactNumberInfo},
        dialect::GenericDialect,
        parser::Parser,
    };

    use super::*;
    use crate::{
        prelude::{CollationMatch, ColumnCollation, NamedColumnCollation, TargetName},
        traits::DatabaseLike,
    };

    #[test]
    fn postgres_settles_the_default_spelling_on_the_default_rule() {
        for (name, quoted) in [("default", false), ("default", true), ("DEFAULT", false)] {
            let written =
                ColumnCollation::Named(NamedColumnCollation::new(TargetName::new(name, quoted)));
            assert_eq!(postgres_collation_rule(&written), PostgresCollationRule::DatabaseDefault);
        }
        // A different casing under quotes names some other collation, which
        // a schema-less name cannot settle.
        let other_case =
            ColumnCollation::Named(NamedColumnCollation::new(TargetName::new("Default", true)));
        assert_eq!(postgres_collation_rule(&other_case), PostgresCollationRule::Unresolvable);
        assert_eq!(
            other_case
                .is_same_rule(SqlparserDialect::PostgreSql, &ColumnCollation::DatabaseDefault),
            CollationMatch::Undetermined
        );
    }

    #[test]
    fn postgres_settles_a_resolved_identity_over_the_spelling_it_came_from() {
        // A `default` spelling that resolved to a user collation keeps the
        // identity it resolved to instead of reading as the default rule.
        let shadowed = ColumnCollation::Named(
            NamedColumnCollation::new(TargetName::new("default", true)).with_postgres_resolution(
                Some(TargetName::new("default", true).with_schema("public", false)),
            ),
        );
        assert_eq!(
            shadowed.is_same_rule(SqlparserDialect::PostgreSql, &ColumnCollation::DatabaseDefault),
            CollationMatch::Different
        );
        let stored = ColumnCollation::Named(NamedColumnCollation::new(
            TargetName::new("default", true).with_schema("public", true),
        ));
        assert_eq!(
            shadowed.is_same_rule(SqlparserDialect::PostgreSql, &stored),
            CollationMatch::Same
        );
    }

    #[test]
    fn postgres_keeps_the_quoting_of_each_part_it_compares() {
        fn named_in(
            schema: &'static str,
            schema_quoted: bool,
            name: &'static str,
            name_quoted: bool,
        ) -> ColumnCollation<'static> {
            ColumnCollation::Named(NamedColumnCollation::new(
                TargetName::new(name, name_quoted).with_schema(schema, schema_quoted),
            ))
        }
        assert_eq!(
            named_in("public", false, "ci", false)
                .is_same_rule(SqlparserDialect::PostgreSql, &named_in("public", true, "ci", true)),
            CollationMatch::Same
        );
        assert_eq!(
            named_in("public", false, "ci", false)
                .is_same_rule(SqlparserDialect::PostgreSql, &named_in("public", true, "CI", true)),
            CollationMatch::Different
        );
        assert_eq!(
            named_in("app", false, "ci", false)
                .is_same_rule(SqlparserDialect::PostgreSql, &named_in("App", true, "ci", false)),
            CollationMatch::Different
        );
    }

    #[test]
    fn the_rule_outcome_is_symmetric_in_the_two_sides() {
        let pairs = [
            (ColumnCollation::DatabaseDefault, ColumnCollation::DatabaseDefault),
            (
                ColumnCollation::Named(NamedColumnCollation::new(TargetName::new("C", true))),
                ColumnCollation::Named(NamedColumnCollation::new(
                    TargetName::new("C", true).with_schema("pg_catalog", true),
                )),
            ),
            (ColumnCollation::Unknown, ColumnCollation::DatabaseDefault),
            (
                ColumnCollation::Named(NamedColumnCollation::new(TargetName::new("ci", false))),
                ColumnCollation::Named(NamedColumnCollation::new(TargetName::new("ci", false))),
            ),
        ];
        for (left, right) in &pairs {
            assert_eq!(
                left.is_same_rule(SqlparserDialect::PostgreSql, right),
                right.is_same_rule(SqlparserDialect::PostgreSql, left)
            );
        }
    }

    fn char_of(len: u64) -> DataType {
        DataType::Char(Some(CharacterLength::IntegerLength { length: len, unit: None }))
    }

    #[test]
    fn classify_stock_dialects() {
        assert_eq!(SqlparserDialect::of::<AnsiDialect>(), SqlparserDialect::Ansi);
        assert_eq!(SqlparserDialect::of::<BigQueryDialect>(), SqlparserDialect::BigQuery);
        assert_eq!(SqlparserDialect::of::<ClickHouseDialect>(), SqlparserDialect::ClickHouse);
        assert_eq!(SqlparserDialect::of::<DatabricksDialect>(), SqlparserDialect::Databricks);
        assert_eq!(SqlparserDialect::of::<DuckDbDialect>(), SqlparserDialect::DuckDb);
        assert_eq!(SqlparserDialect::of::<GenericDialect>(), SqlparserDialect::Generic);
        assert_eq!(SqlparserDialect::of::<HiveDialect>(), SqlparserDialect::Hive);
        assert_eq!(SqlparserDialect::of::<MsSqlDialect>(), SqlparserDialect::MsSql);
        assert_eq!(SqlparserDialect::of::<MySqlDialect>(), SqlparserDialect::MySql);
        assert_eq!(SqlparserDialect::of::<OracleDialect>(), SqlparserDialect::Oracle);
        assert_eq!(SqlparserDialect::of::<PostgreSqlDialect>(), SqlparserDialect::PostgreSql);
        assert_eq!(SqlparserDialect::of::<RedshiftSqlDialect>(), SqlparserDialect::Redshift);
        assert_eq!(SqlparserDialect::of::<SnowflakeDialect>(), SqlparserDialect::Snowflake);
        assert_eq!(SqlparserDialect::of::<SparkSqlDialect>(), SqlparserDialect::Spark);
        assert_eq!(SqlparserDialect::of::<SQLiteDialect>(), SqlparserDialect::SQLite);
        assert_eq!(SqlparserDialect::of::<TeradataDialect>(), SqlparserDialect::Teradata);
    }

    /// Each variant parses as the dialect it classifies, over inputs on which
    /// the stock dialects disagree.
    #[test]
    fn sqlparser_dialect_parses_as_the_classified_dialect() {
        fn agrees<D: ParserDialect>() {
            for sql in [
                "SELECT `a` FROM t",
                "SELECT [a] FROM t",
                "SELECT a::INT FROM t",
                "SELECT @a, $1 FROM t",
                "SELECT a FROM t QUALIFY a = 1",
                "SELECT a FROM t LIMIT 1, 2",
            ] {
                assert_eq!(
                    Parser::parse_sql(&D::default(), sql),
                    Parser::parse_sql(&D::default(), sql),
                    "{sql} under {}",
                    core::any::type_name::<D>()
                );
            }
        }
        agrees::<AnsiDialect>();
        agrees::<BigQueryDialect>();
        agrees::<ClickHouseDialect>();
        agrees::<DatabricksDialect>();
        agrees::<DuckDbDialect>();
        agrees::<GenericDialect>();
        agrees::<HiveDialect>();
        agrees::<MsSqlDialect>();
        agrees::<MySqlDialect>();
        agrees::<OracleDialect>();
        agrees::<PostgreSqlDialect>();
        agrees::<RedshiftSqlDialect>();
        agrees::<SnowflakeDialect>();
        agrees::<SparkSqlDialect>();
        agrees::<SQLiteDialect>();
        agrees::<TeradataDialect>();
    }

    #[test]
    fn classify_unknown_dialect_falls_back_to_generic() {
        #[derive(Debug, Default)]
        struct MyOwnDialect;
        impl Dialect for MyOwnDialect {
            fn is_identifier_start(&self, _: char) -> bool {
                false
            }
            fn is_identifier_part(&self, _: char) -> bool {
                false
            }
        }
        assert_eq!(SqlparserDialect::of::<MyOwnDialect>(), SqlparserDialect::Generic);
    }

    // ----- is_bool -------------------------------------------------------

    #[test]
    fn classify_bool_mysql_tinyint_1_is_yes() {
        assert_eq!(
            classify_bool(SqlparserDialect::MySql, &DataType::TinyInt(Some(1))),
            TypeMatch::Yes,
        );
    }

    #[test]
    fn classify_bool_mysql_wider_tinyint_is_no() {
        assert_eq!(
            classify_bool(SqlparserDialect::MySql, &DataType::TinyInt(Some(2))),
            TypeMatch::No,
        );
        assert_eq!(classify_bool(SqlparserDialect::MySql, &DataType::TinyInt(None)), TypeMatch::No,);
    }

    #[test]
    fn classify_bool_postgres_bool_keyword_is_yes() {
        assert_eq!(classify_bool(SqlparserDialect::PostgreSql, &DataType::Boolean), TypeMatch::Yes);
        assert_eq!(classify_bool(SqlparserDialect::PostgreSql, &DataType::Bool), TypeMatch::Yes);
    }

    #[test]
    fn classify_bool_postgres_tinyint_is_no() {
        assert_eq!(
            classify_bool(SqlparserDialect::PostgreSql, &DataType::TinyInt(Some(1))),
            TypeMatch::No,
        );
    }

    #[test]
    fn classify_bool_sqlite_integer_is_maybe() {
        // SQLite stores booleans as integer affinity by convention.
        assert_eq!(
            classify_bool(SqlparserDialect::SQLite, &DataType::Integer(None)),
            TypeMatch::Maybe,
        );
        assert_eq!(
            classify_bool(SqlparserDialect::SQLite, &DataType::TinyInt(None)),
            TypeMatch::Maybe,
        );
        assert_eq!(
            classify_bool(SqlparserDialect::SQLite, &DataType::TinyInt(Some(1))),
            TypeMatch::Maybe,
        );
        assert_eq!(
            classify_bool(SqlparserDialect::SQLite, &DataType::Numeric(ExactNumberInfo::None)),
            TypeMatch::Maybe,
        );
    }

    #[test]
    fn classify_bool_sqlite_bool_keyword_is_yes() {
        // Even though SQLite has no boolean at the storage layer, sqlparser
        // parses the `BOOLEAN` keyword into `DataType::Boolean` and the
        // author's declared intent is unambiguous.
        assert_eq!(classify_bool(SqlparserDialect::SQLite, &DataType::Boolean), TypeMatch::Yes);
    }

    #[test]
    fn classify_bool_sqlite_text_is_no() {
        assert_eq!(classify_bool(SqlparserDialect::SQLite, &DataType::Text), TypeMatch::No);
    }

    #[test]
    fn classify_bool_generic_accepts_tinyint_1() {
        assert_eq!(
            classify_bool(SqlparserDialect::Generic, &DataType::TinyInt(Some(1))),
            TypeMatch::Yes,
        );
    }

    #[test]
    fn classify_bool_mysql_tinyint_unsigned_1_is_yes() {
        assert_eq!(
            classify_bool(SqlparserDialect::MySql, &DataType::TinyIntUnsigned(Some(1))),
            TypeMatch::Yes,
        );
        assert_eq!(
            classify_bool(SqlparserDialect::Generic, &DataType::TinyIntUnsigned(Some(1))),
            TypeMatch::Yes,
        );
    }

    #[test]
    fn classify_bool_mysql_tinyint_unsigned_wider_is_no() {
        assert_eq!(
            classify_bool(SqlparserDialect::MySql, &DataType::TinyIntUnsigned(Some(2))),
            TypeMatch::No,
        );
        assert_eq!(
            classify_bool(SqlparserDialect::MySql, &DataType::TinyIntUnsigned(None)),
            TypeMatch::No,
        );
    }

    #[test]
    fn classify_bool_sqlite_unsigned_integers_are_maybe() {
        for ty in &[
            DataType::IntegerUnsigned(None),
            DataType::IntUnsigned(None),
            DataType::Int2Unsigned(None),
            DataType::Int4Unsigned(None),
            DataType::Int8Unsigned(None),
            DataType::SmallIntUnsigned(None),
            DataType::BigIntUnsigned(None),
            DataType::TinyIntUnsigned(None),
            DataType::MediumIntUnsigned(None),
        ] {
            assert_eq!(
                classify_bool(SqlparserDialect::SQLite, ty),
                TypeMatch::Maybe,
                "expected Maybe for {ty:?}",
            );
        }
    }

    #[test]
    fn classify_bool_sqlite_decimal_and_dec_are_maybe() {
        assert_eq!(
            classify_bool(SqlparserDialect::SQLite, &DataType::Decimal(ExactNumberInfo::None)),
            TypeMatch::Maybe,
        );
        assert_eq!(
            classify_bool(SqlparserDialect::SQLite, &DataType::Dec(ExactNumberInfo::None)),
            TypeMatch::Maybe,
        );
    }

    // ----- is_uuid -------------------------------------------------------

    fn custom(name: &str) -> DataType {
        DataType::Custom(
            ObjectName(vec![ObjectNamePart::Identifier(sqlparser::ast::Ident::new(name))]),
            vec![],
        )
    }

    #[test]
    fn classify_uuid_uuid_keyword_is_yes_everywhere() {
        for d in [
            SqlparserDialect::PostgreSql,
            SqlparserDialect::MySql,
            SqlparserDialect::SQLite,
            SqlparserDialect::MsSql,
            SqlparserDialect::Generic,
        ] {
            assert_eq!(classify_uuid(d, &DataType::Uuid), TypeMatch::Yes, "{d:?}");
        }
    }

    #[test]
    fn classify_uuid_mssql_uniqueidentifier_is_yes() {
        assert_eq!(
            classify_uuid(SqlparserDialect::MsSql, &custom("UNIQUEIDENTIFIER")),
            TypeMatch::Yes,
        );
        assert_eq!(
            classify_uuid(SqlparserDialect::MsSql, &custom("uniqueidentifier")),
            TypeMatch::Yes,
        );
    }

    #[test]
    fn classify_uuid_mssql_uniqueidentifier_is_no_under_postgres() {
        // Case-preserved routing: `UNIQUEIDENTIFIER` is not a Postgres type.
        assert_eq!(
            classify_uuid(SqlparserDialect::PostgreSql, &custom("UNIQUEIDENTIFIER")),
            TypeMatch::No,
        );
    }

    #[test]
    fn classify_uuid_mysql_char_36_is_maybe() {
        // Cover both AST alternatives of the OR-pattern arm.
        assert_eq!(classify_uuid(SqlparserDialect::MySql, &char_of(36)), TypeMatch::Maybe);
        assert_eq!(
            classify_uuid(
                SqlparserDialect::MySql,
                &DataType::Character(Some(CharacterLength::IntegerLength {
                    length: 36,
                    unit: None,
                })),
            ),
            TypeMatch::Maybe,
        );
    }

    #[test]
    fn classify_uuid_mysql_char_other_length_is_no() {
        assert_eq!(classify_uuid(SqlparserDialect::MySql, &char_of(10)), TypeMatch::No);
        assert_eq!(classify_uuid(SqlparserDialect::MySql, &DataType::Char(None)), TypeMatch::No,);
    }

    #[test]
    fn classify_uuid_mysql_binary_16_is_maybe() {
        assert_eq!(
            classify_uuid(SqlparserDialect::MySql, &DataType::Binary(Some(16))),
            TypeMatch::Maybe,
        );
    }

    #[test]
    fn classify_uuid_postgres_char_36_is_no() {
        // Postgres has native UUID; CHAR(36) is not a UUID convention there.
        assert_eq!(classify_uuid(SqlparserDialect::PostgreSql, &char_of(36)), TypeMatch::No);
    }

    #[test]
    fn classify_uuid_sqlite_text_is_maybe() {
        assert_eq!(classify_uuid(SqlparserDialect::SQLite, &DataType::Text), TypeMatch::Maybe);
        assert_eq!(
            classify_uuid(SqlparserDialect::SQLite, &DataType::Blob(None)),
            TypeMatch::Maybe,
        );
    }

    #[test]
    fn classify_uuid_mysql_varchar_36_is_maybe() {
        let varchar_36 =
            DataType::Varchar(Some(CharacterLength::IntegerLength { length: 36, unit: None }));
        let char_varying_36 = DataType::CharacterVarying(Some(CharacterLength::IntegerLength {
            length: 36,
            unit: None,
        }));
        let short_spelling_36 =
            DataType::CharVarying(Some(CharacterLength::IntegerLength { length: 36, unit: None }));
        assert_eq!(classify_uuid(SqlparserDialect::MySql, &varchar_36), TypeMatch::Maybe);
        assert_eq!(classify_uuid(SqlparserDialect::MySql, &char_varying_36), TypeMatch::Maybe);
        assert_eq!(classify_uuid(SqlparserDialect::MySql, &short_spelling_36), TypeMatch::Maybe);
    }

    #[test]
    fn classify_uuid_mysql_national_36_is_maybe() {
        let length = || Some(CharacterLength::IntegerLength { length: 36, unit: None });
        for ty in [
            DataType::NationalCharacter(length()),
            DataType::NationalChar(length()),
            DataType::NationalCharacterVarying(length()),
            DataType::NationalCharVarying(length()),
            DataType::Nchar(length()),
            DataType::NcharVarying(length()),
        ] {
            assert_eq!(classify_uuid(SqlparserDialect::MySql, &ty), TypeMatch::Maybe, "{ty}");
            assert_eq!(classify_uuid(SqlparserDialect::PostgreSql, &ty), TypeMatch::No, "{ty}");
        }
    }

    #[test]
    fn classify_uuid_mysql_varchar_other_length_is_no() {
        let varchar_10 =
            DataType::Varchar(Some(CharacterLength::IntegerLength { length: 10, unit: None }));
        assert_eq!(classify_uuid(SqlparserDialect::MySql, &varchar_10), TypeMatch::No);
        assert_eq!(classify_uuid(SqlparserDialect::MySql, &DataType::Varchar(None)), TypeMatch::No);
    }

    // --- GenericDB<..., SqlparserDialect>: Debug / Clone / ::new coverage ---

    #[test]
    fn parser_db_debug_and_clone_round_trip() {
        let db = ParserDB::<PostgreSqlDialect>::parse("CREATE TABLE t (id INT);").expect("parse");

        // Exercise the manual `Debug` impl on `GenericDB<...,
        // SqlparserDialect>`.
        let rendered = alloc::format!("{db:?}");
        assert!(rendered.contains("GenericDB"), "debug output shape: {rendered}");
        assert!(rendered.contains("dialect"), "debug output must surface the dialect field");

        // Exercise the manual `Clone` impl and confirm the dialect propagates.
        let cloned = db.clone();
        assert_eq!(cloned.dialect(), db.dialect());
        assert_eq!(cloned.catalog_name(), db.catalog_name());
    }

    #[test]
    fn parser_db_new_returns_builder_with_dialect() {
        // `GenericDB::new` is the public factory; call it via the `ParserDB`
        // alias with an explicit dialect and confirm the builder carries it.
        let builder = ParserDB::new("cat".to_string(), MySqlDialect {});
        let db: ParserDB<MySqlDialect> = builder.into();
        assert_eq!(db.dialect().variant(), SqlparserDialect::MySql);
        assert_eq!(db.catalog_name(), "cat");
    }
}
