//! PostgreSQL catalog handles and built-in identities from `sql_values`.

use alloc::{
    borrow::Cow,
    boxed::Box,
    format,
    string::{String, ToString},
    vec::Vec,
};

use sql_values::postgres::BuiltinType;
use sqlparser::{
    ast::{ArrayElemTypeDef, DataType, ExactNumberInfo, Ident, ObjectName, TimezoneInfo},
    dialect::PostgreSqlDialect,
    parser::Parser,
    tokenizer::{Location, Span},
};

use crate::{
    structs::TargetName,
    utils::{identifier_resolution::stored_identifier, object_name::PG_CATALOG},
};

/// One `pg_type` row, with the type's name, `typcategory` and `typispreferred`.
struct TypeRow(&'static str, u8, bool);

/// Catalog category and preference facts, sorted by name.
static TYPES: &[TypeRow] = &[
    TypeRow("_record", b'P', false),
    TypeRow("aclitem", b'U', false),
    TypeRow("any", b'P', false),
    TypeRow("anyarray", b'P', false),
    TypeRow("anycompatible", b'P', false),
    TypeRow("anycompatiblearray", b'P', false),
    TypeRow("anycompatiblemultirange", b'P', false),
    TypeRow("anycompatiblenonarray", b'P', false),
    TypeRow("anycompatiblerange", b'P', false),
    TypeRow("anyelement", b'P', false),
    TypeRow("anyenum", b'P', false),
    TypeRow("anymultirange", b'P', false),
    TypeRow("anynonarray", b'P', false),
    TypeRow("anyrange", b'P', false),
    TypeRow("bit", b'V', false),
    TypeRow("bool", b'B', true),
    TypeRow("box", b'G', false),
    TypeRow("bpchar", b'S', false),
    TypeRow("bytea", b'U', false),
    TypeRow("char", b'Z', false),
    TypeRow("cid", b'U', false),
    TypeRow("cidr", b'I', false),
    TypeRow("circle", b'G', false),
    TypeRow("cstring", b'P', false),
    TypeRow("date", b'D', false),
    TypeRow("datemultirange", b'R', false),
    TypeRow("daterange", b'R', false),
    TypeRow("event_trigger", b'P', false),
    TypeRow("fdw_handler", b'P', false),
    TypeRow("float4", b'N', false),
    TypeRow("float8", b'N', true),
    TypeRow("gtsvector", b'U', false),
    TypeRow("index_am_handler", b'P', false),
    TypeRow("inet", b'I', true),
    TypeRow("int2", b'N', false),
    TypeRow("int2vector", b'A', false),
    TypeRow("int4", b'N', false),
    TypeRow("int4multirange", b'R', false),
    TypeRow("int4range", b'R', false),
    TypeRow("int8", b'N', false),
    TypeRow("int8multirange", b'R', false),
    TypeRow("int8range", b'R', false),
    TypeRow("internal", b'P', false),
    TypeRow("interval", b'T', true),
    TypeRow("json", b'U', false),
    TypeRow("jsonb", b'U', false),
    TypeRow("jsonpath", b'U', false),
    TypeRow("language_handler", b'P', false),
    TypeRow("line", b'G', false),
    TypeRow("lseg", b'G', false),
    TypeRow("macaddr", b'U', false),
    TypeRow("macaddr8", b'U', false),
    TypeRow("money", b'N', false),
    TypeRow("name", b'S', false),
    TypeRow("numeric", b'N', false),
    TypeRow("nummultirange", b'R', false),
    TypeRow("numrange", b'R', false),
    TypeRow("oid", b'N', true),
    TypeRow("oidvector", b'A', false),
    TypeRow("path", b'G', false),
    TypeRow("pg_attribute", b'C', false),
    TypeRow("pg_auth_members", b'C', false),
    TypeRow("pg_authid", b'C', false),
    TypeRow("pg_brin_bloom_summary", b'Z', false),
    TypeRow("pg_brin_minmax_multi_summary", b'Z', false),
    TypeRow("pg_class", b'C', false),
    TypeRow("pg_database", b'C', false),
    TypeRow("pg_ddl_command", b'P', false),
    TypeRow("pg_dependencies", b'Z', false),
    TypeRow("pg_lsn", b'U', false),
    TypeRow("pg_mcv_list", b'Z', false),
    TypeRow("pg_ndistinct", b'Z', false),
    TypeRow("pg_node_tree", b'Z', false),
    TypeRow("pg_proc", b'C', false),
    TypeRow("pg_shseclabel", b'C', false),
    TypeRow("pg_snapshot", b'U', false),
    TypeRow("pg_subscription", b'C', false),
    TypeRow("pg_type", b'C', false),
    TypeRow("point", b'G', false),
    TypeRow("polygon", b'G', false),
    TypeRow("record", b'P', false),
    TypeRow("refcursor", b'U', false),
    TypeRow("regclass", b'N', false),
    TypeRow("regcollation", b'N', false),
    TypeRow("regconfig", b'N', false),
    TypeRow("regdictionary", b'N', false),
    TypeRow("regnamespace", b'N', false),
    TypeRow("regoper", b'N', false),
    TypeRow("regoperator", b'N', false),
    TypeRow("regproc", b'N', false),
    TypeRow("regprocedure", b'N', false),
    TypeRow("regrole", b'N', false),
    TypeRow("regtype", b'N', false),
    TypeRow("table_am_handler", b'P', false),
    TypeRow("text", b'S', true),
    TypeRow("tid", b'U', false),
    TypeRow("time", b'D', false),
    TypeRow("timestamp", b'D', false),
    TypeRow("timestamptz", b'D', true),
    TypeRow("timetz", b'D', false),
    TypeRow("trigger", b'P', false),
    TypeRow("tsm_handler", b'P', false),
    TypeRow("tsmultirange", b'R', false),
    TypeRow("tsquery", b'U', false),
    TypeRow("tsrange", b'R', false),
    TypeRow("tstzmultirange", b'R', false),
    TypeRow("tstzrange", b'R', false),
    TypeRow("tsvector", b'U', false),
    TypeRow("txid_snapshot", b'U', false),
    TypeRow("unknown", b'X', false),
    TypeRow("uuid", b'U', false),
    TypeRow("varbit", b'V', true),
    TypeRow("varchar", b'S', false),
    TypeRow("void", b'P', false),
    TypeRow("xid", b'U', false),
    TypeRow("xid8", b'U', false),
    TypeRow("xml", b'U', false),
];

/// The types of PostgreSQL 18's `pg_type` whose `typsend` is unset, sorted.
static WITHOUT_SEND: &[&str] = &[
    "aclitem",
    "any",
    "anycompatible",
    "anycompatiblemultirange",
    "anycompatiblenonarray",
    "anycompatiblerange",
    "anyelement",
    "anyenum",
    "anymultirange",
    "anynonarray",
    "anyrange",
    "event_trigger",
    "fdw_handler",
    "gtsvector",
    "index_am_handler",
    "internal",
    "language_handler",
    "table_am_handler",
    "trigger",
    "tsm_handler",
];

/// The types of PostgreSQL 18's `pg_type` whose `typstorage` is `p`, sorted.
static PLAIN_STORAGE: &[&str] = &[
    "aclitem",
    "any",
    "anycompatible",
    "anycompatiblenonarray",
    "anyelement",
    "anyenum",
    "anynonarray",
    "bool",
    "box",
    "char",
    "cid",
    "circle",
    "cstring",
    "date",
    "event_trigger",
    "fdw_handler",
    "float4",
    "float8",
    "gtsvector",
    "index_am_handler",
    "int2",
    "int2vector",
    "int4",
    "int8",
    "internal",
    "interval",
    "language_handler",
    "line",
    "lseg",
    "macaddr",
    "macaddr8",
    "money",
    "name",
    "oid",
    "oidvector",
    "pg_ddl_command",
    "pg_lsn",
    "point",
    "regclass",
    "regcollation",
    "regconfig",
    "regdictionary",
    "regnamespace",
    "regoper",
    "regoperator",
    "regproc",
    "regprocedure",
    "regrole",
    "regtype",
    "table_am_handler",
    "tid",
    "time",
    "timestamp",
    "timestamptz",
    "timetz",
    "trigger",
    "tsm_handler",
    "tsquery",
    "unknown",
    "uuid",
    "void",
    "xid",
    "xid8",
];

/// A type as PostgreSQL identifies it, without the length, precision or
/// dimensions a declaration may add.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PgType {
    /// A fixed built-in PostgreSQL type.
    Catalog(BuiltinType),
    /// The array type over an element type. PostgreSQL has one array type per
    /// element type whatever the dimensions.
    Array(Box<PgType>),
    /// A type of one or two name parts the catalog tables do not hold, by
    /// its stored name, compared exactly.
    Named(TargetName<'static>),
    /// A type sqlparser names that no stored name spells.
    Other(String),
}

/// The polymorphic pseudo-types a function may declare in place of a
/// concrete type, which bind to the types of the arguments they take.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Polymorphic {
    /// `anyelement`, `anynonarray` and `anyenum`.
    Element(ElementForm),
    /// `anyarray`.
    Array,
    /// `anycompatible` and `anycompatiblenonarray`.
    Compatible { nonarray: bool },
    /// `anycompatiblearray`.
    CompatibleArray,
    /// `anyrange`, `anymultirange` and their `anycompatible` forms, which
    /// need range types this model does not hold.
    Range,
}

/// What a pseudo-type of the `anyelement` family demands of the type its
/// family binds, ordered so each form demands all an earlier one does, since
/// no enum is an array.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum ElementForm {
    /// `anyelement`, any type.
    Any,
    /// `anynonarray`, a type that is neither an array nor a domain over one.
    NonArray,
    /// `anyenum`, an enum type, a domain over one refused.
    Enum,
}

impl PgType {
    /// The unknown type of an untyped literal such as `NULL` or `'text'`.
    pub(crate) const UNKNOWN: Self = Self::Catalog(BuiltinType::Unknown);
    /// `text`, what PostgreSQL makes of arguments that are all unknown.
    pub(crate) const TEXT: Self = Self::Catalog(BuiltinType::Text);
    /// `record`, the row type of no table in particular.
    pub(crate) const RECORD: Self = Self::Catalog(BuiltinType::Record);
    /// `record[]`, which `pg_type` holds as the pseudo-type `_record`.
    pub(crate) const RECORD_ARRAY: Self = Self::Catalog(BuiltinType::RecordArray);

    /// The type `name` denotes, or [`None`] for a name that does not parse as
    /// a type.
    pub(crate) fn parse(name: &str) -> Option<Self> {
        let data_type = parse_data_type(name)?;
        Some(Self::of(&data_type))
    }

    /// The type a parsed declaration denotes.
    pub(crate) fn of(data_type: &DataType) -> Self {
        if let Some(builtin) = sqlparser_expr_eval::builtin_type(data_type) {
            return Self::from_builtin(builtin);
        }
        match data_type {
            DataType::Array(
                ArrayElemTypeDef::AngleBracket(element)
                | ArrayElemTypeDef::SquareBracket(element, _)
                | ArrayElemTypeDef::Parenthesis(element)
                | ArrayElemTypeDef::ParenthesisNotNull(element)
                | ArrayElemTypeDef::Qualified(element, _),
            ) => Self::of(element).array(),
            DataType::Custom(name, _) => Self::named(name),
            other => Self::Other(crate::utils::normalize_sqlparser_type(other).into_owned()),
        }
    }

    /// A catalog identity without declaration modifiers.
    fn from_builtin(builtin: BuiltinType) -> Self {
        let builtin = builtin.pg_type();
        if builtin != BuiltinType::RecordArray
            && let Some(element) = builtin.catalog_name().strip_prefix('_').and_then(catalog_type)
        {
            return Self::Catalog(element).array();
        }
        Self::Catalog(builtin)
    }

    /// The type a written name denotes, the catalog's when it holds the name
    /// in `pg_catalog`.
    fn named(name: &ObjectName) -> Self {
        let stored: Option<Vec<Cow<'_, str>>> = name
            .0
            .iter()
            .map(|part| {
                part.as_ident()
                    .map(|ident| stored_identifier(&ident.value, ident.quote_style.is_some()))
            })
            .collect();
        match stored.as_deref() {
            Some([name]) => Self::stored(None, name),
            Some([schema, name]) => Self::stored(Some(schema), name),
            _ => Self::Other(name.to_string()),
        }
    }

    /// The type a database names `name`.
    pub(crate) fn from_target(name: &TargetName<'_>) -> Self {
        let schema = name.schema().map(|schema| stored_identifier(schema, name.schema_is_quoted()));
        Self::stored(schema.as_deref(), &stored_identifier(name.name(), name.name_is_quoted()))
    }

    /// The type the stored `name` denotes in `schema`, or on the search path.
    fn stored(schema: Option<&str>, name: &str) -> Self {
        if schema.is_none_or(|schema| schema == PG_CATALOG)
            && let Some(builtin) = catalog_type(serial_type(name).unwrap_or(name))
        {
            return Self::from_builtin(builtin);
        }
        let name = TargetName::new(name, true);
        let name = match schema {
            Some(schema) => name.with_schema(schema, true),
            None => name,
        };
        Self::Named(name.into_owned())
    }

    /// The array type over this one. An array's array is the array itself,
    /// since PostgreSQL gives dimensions no type of their own.
    pub(crate) fn array(self) -> Self {
        match self {
            Self::Array(_) => self,
            element if element == Self::RECORD => Self::RECORD_ARRAY,
            element => Self::Array(Box::new(element)),
        }
    }

    /// The element type of an array type.
    pub(crate) fn element(&self) -> Option<&Self> {
        match self {
            Self::Array(element) => Some(element),
            _ if *self == Self::RECORD_ARRAY => Some(&RECORD),
            Self::Catalog(_) | Self::Named(_) | Self::Other(_) => None,
        }
    }

    /// Moves out the element type of an array type.
    pub(crate) fn into_element(self) -> Option<Self> {
        match self {
            Self::Array(element) => Some(*element),
            _ if self == Self::RECORD_ARRAY => Some(Self::RECORD),
            Self::Catalog(_) | Self::Named(_) | Self::Other(_) => None,
        }
    }

    /// The polymorphic pseudo-type this is, when a declaration uses it to
    /// stand for the type of an argument.
    pub(crate) fn polymorphic(&self) -> Option<Polymorphic> {
        let Self::Catalog(name) = self else { return None };
        Some(match name.catalog_name() {
            "anyelement" => Polymorphic::Element(ElementForm::Any),
            "anynonarray" => Polymorphic::Element(ElementForm::NonArray),
            "anyenum" => Polymorphic::Element(ElementForm::Enum),
            "anyarray" => Polymorphic::Array,
            "anycompatible" => Polymorphic::Compatible { nonarray: false },
            "anycompatiblenonarray" => Polymorphic::Compatible { nonarray: true },
            "anycompatiblearray" => Polymorphic::CompatibleArray,
            "anyrange" | "anymultirange" | "anycompatiblerange" | "anycompatiblemultirange" => {
                Polymorphic::Range
            }
            _ => return None,
        })
    }

    /// Whether this is `"any"`, which takes a value of any type as it is and
    /// binds nothing.
    pub(crate) fn is_any(&self) -> bool {
        *self == Self::Catalog(BuiltinType::Any)
    }

    /// Whether this is the unknown type of an untyped literal.
    pub(crate) fn is_unknown(&self) -> bool {
        *self == Self::UNKNOWN
    }

    /// A spelling that reads back as this type with the PostgreSQL dialect.
    pub(crate) fn spelling(&self) -> Cow<'static, str> {
        match self {
            Self::Catalog(builtin) => Cow::Owned(builtin.to_string()),
            Self::Array(element) => Cow::Owned(format!("{}[]", element.spelling())),
            Self::Named(name) => Cow::Owned(name.to_string()),
            Self::Other(name) => Cow::Owned(name.clone()),
        }
    }

    /// Whether a value of this type is an array, which `anynonarray` refuses.
    pub(crate) fn is_array(&self) -> bool {
        matches!(self, Self::Array(_))
    }

    /// Whether the type has a binary send function of its own, or `None` for a
    /// type the catalog tables do not hold.
    pub(crate) fn send_function(&self) -> Option<bool> {
        match self {
            Self::Catalog(name) => Some(WITHOUT_SEND.binary_search(&name.catalog_name()).is_err()),
            Self::Array(_) => Some(true),
            Self::Named(_) | Self::Other(_) => None,
        }
    }

    /// Whether PostgreSQL keeps every value of the type inline and
    /// uncompressed, so a column of it takes no storage mode but `PLAIN`, or
    /// `None` for a type the catalog tables do not hold.
    pub(crate) fn stores_plain(&self) -> Option<bool> {
        match self {
            Self::Catalog(name) => Some(PLAIN_STORAGE.binary_search(&name.catalog_name()).is_ok()),
            Self::Array(_) => Some(false),
            Self::Named(_) | Self::Other(_) => None,
        }
    }
}

/// The element of `record[]`.
static RECORD: PgType = PgType::RECORD;

/// The fixed built-in with this stored catalog name.
fn catalog_type(name: &str) -> Option<BuiltinType> {
    BuiltinType::from_catalog_name(name)
}

/// The catalog row named `name`.
fn catalog_row(name: &str) -> Option<&'static TypeRow> {
    TYPES.binary_search_by(|row| row.0.cmp(name)).ok().and_then(|index| TYPES.get(index))
}

/// The stored name, `typcategory` and `typispreferred` of the PostgreSQL 18
/// type stored as `name` in `pg_catalog`.
pub(crate) fn built_in_type(name: &str) -> Option<(&'static str, u8, bool)> {
    catalog_row(name).map(|row| (row.0, row.1, row.2))
}

/// The integer type a `serial` spelling declares.
pub(crate) fn serial_type(name: &str) -> Option<&'static str> {
    match name {
        "smallserial" | "serial2" => Some("int2"),
        "serial" | "serial4" => Some("int4"),
        "bigserial" | "serial8" => Some("int8"),
        _ => None,
    }
}

/// Whether an unqualified type name, as PostgreSQL stores it, reaches a type
/// of `pg_catalog`, which an unqualified name finds before any schema on the
/// path that does not list `pg_catalog` itself. A `serial` spelling counts,
/// since `CREATE TABLE` reads it before looking for a type of that name.
pub(crate) fn names_catalog_type(name: &str) -> bool {
    catalog_type(serial_type(name).unwrap_or(name)).is_some()
}

/// The built-in types sqlparser reads from keywords, by their lower-case
/// spelling without modifiers, sorted.
static KEYWORD_TYPES: [(&str, DataType); 40] = [
    ("bigint", DataType::BigInt(None)),
    ("bit", DataType::Bit(None)),
    ("bit varying", DataType::BitVarying(None)),
    ("bool", DataType::Bool),
    ("boolean", DataType::Boolean),
    ("bytea", DataType::Bytea),
    ("char", DataType::Char(None)),
    ("character", DataType::Character(None)),
    ("character varying", DataType::CharacterVarying(None)),
    ("date", DataType::Date),
    ("double precision", DataType::DoublePrecision),
    ("float4", DataType::Float4),
    ("float8", DataType::Float8),
    ("int", DataType::Int(None)),
    ("int2", DataType::Int2(None)),
    ("int4", DataType::Int4(None)),
    ("int8", DataType::Int8(None)),
    ("integer", DataType::Integer(None)),
    ("interval", DataType::Interval { fields: None, precision: None }),
    ("json", DataType::JSON),
    ("jsonb", DataType::JSONB),
    ("numeric", DataType::Numeric(ExactNumberInfo::None)),
    ("real", DataType::Real),
    ("regclass", DataType::Regclass),
    ("smallint", DataType::SmallInt(None)),
    ("text", DataType::Text),
    ("time", DataType::Time(None, TimezoneInfo::None)),
    ("time with time zone", DataType::Time(None, TimezoneInfo::WithTimeZone)),
    ("time without time zone", DataType::Time(None, TimezoneInfo::WithoutTimeZone)),
    ("timestamp", DataType::Timestamp(None, TimezoneInfo::None)),
    ("timestamp with time zone", DataType::Timestamp(None, TimezoneInfo::WithTimeZone)),
    ("timestamp without time zone", DataType::Timestamp(None, TimezoneInfo::WithoutTimeZone)),
    ("timestamptz", DataType::Timestamp(None, TimezoneInfo::Tz)),
    ("timetz", DataType::Time(None, TimezoneInfo::Tz)),
    ("trigger", DataType::Trigger),
    ("tsquery", DataType::TsQuery),
    ("tsvector", DataType::TsVector),
    ("uuid", DataType::Uuid),
    ("varbit", DataType::VarBit(None)),
    ("varchar", DataType::Varchar(None)),
];

/// The type `name` spells when it is a keyword spelling in any case or a stored
/// catalog name, exactly as [`parsed_data_type`] answers it.
fn known_data_type(name: &str) -> Option<DataType> {
    let folded = || name.bytes().map(|byte| byte.to_ascii_lowercase());
    if let Ok(index) =
        KEYWORD_TYPES.binary_search_by(|(spelling, _)| spelling.bytes().cmp(folded()))
    {
        return KEYWORD_TYPES.get(index).map(|(_, data_type)| data_type.clone());
    }
    let (name, ..) = built_in_type(name)?;
    // A catalog name is ASCII, so its length counts its columns.
    let end = u64::try_from(name.len()).ok()? + 1;
    let span = Span::new(Location::new(1, 1), Location::new(1, end));
    Some(DataType::Custom(ObjectName::from(Vec::from([Ident::with_span(span, name)])), Vec::new()))
}

/// Reads `name` as a type with the PostgreSQL dialect, refusing trailing text.
pub(crate) fn parse_data_type(name: &str) -> Option<DataType> {
    known_data_type(name).or_else(|| parsed_data_type(name))
}

/// Runs the parser over `name`, for a type [`known_data_type`] does not hold.
fn parsed_data_type(name: &str) -> Option<DataType> {
    let mut parser = Parser::new(&PostgreSqlDialect {}).try_with_sql(name).ok()?;
    let data_type = parser.parse_data_type().ok()?;
    matches!(parser.peek_token_ref().token, sqlparser::tokenizer::Token::EOF).then_some(data_type)
}

#[cfg(test)]
mod tests {
    use sqlparser::ast::{
        DataType, GeometricTypeKind, Ident, ObjectName, ObjectNamePart, ObjectNamePartFunction,
    };

    use super::PgType;

    /// A type answered without the parser is the one the parser answers, spans
    /// included, which `Debug` writes and equality ignores.
    #[test]
    fn known_types_are_the_ones_the_parser_reads() {
        assert!(super::KEYWORD_TYPES.is_sorted_by_key(|(spelling, _)| *spelling));
        let keywords = super::KEYWORD_TYPES
            .iter()
            .flat_map(|(spelling, _)| [(*spelling).to_owned(), spelling.to_uppercase()]);
        for name in keywords.chain(super::TYPES.iter().map(|row| row.0.to_owned())) {
            let known = super::known_data_type(&name).expect("known");
            let parsed = super::parsed_data_type(&name).expect("parses");
            assert_eq!(format!("{known:?}"), format!("{parsed:?}"), "{name}");
        }
    }

    /// A name that only resembles a known one goes to the parser.
    #[test]
    fn other_spellings_are_not_known() {
        for name in ["", "RECORD", "\"char\"", "text ", "double  precision", "varchar(3)", "uuid[]"]
        {
            assert_eq!(super::known_data_type(name), None, "{name:?}");
        }
        assert_eq!(super::parse_data_type(""), None);
    }

    #[test]
    fn trigger_identity_matches_postgres_18() {
        let declaration = super::parse_data_type("trigger").expect("parses");
        assert_eq!(
            sqlparser_expr_eval::builtin_type(&declaration),
            Some(sql_values::postgres::BuiltinType::Trigger)
        );
    }

    #[test]
    fn invalid_builtin_declarations_are_not_catalog_types() {
        for declaration in ["float(0)", "float(54)", "integer(3)", "numeric(0)", "char(0)"] {
            assert!(
                !matches!(PgType::parse(declaration), Some(PgType::Catalog(_))),
                "{declaration}"
            );
        }
        assert!(matches!(PgType::parse("_any"), Some(PgType::Named(_))));
    }

    #[test]
    fn fixed_system_row_types_have_catalog_identity() {
        for name in [
            "pg_type",
            "pg_attribute",
            "pg_proc",
            "pg_class",
            "pg_database",
            "pg_authid",
            "pg_auth_members",
            "pg_shseclabel",
            "pg_subscription",
        ] {
            let identity = PgType::parse(&format!("pg_catalog.{name}")).expect("parses");
            assert!(matches!(identity, PgType::Catalog(_)), "{name}");
            assert_eq!(super::built_in_type(name), Some((name, b'C', false)));
            assert_eq!(identity.send_function(), Some(true));
            assert_eq!(identity.stores_plain(), Some(false));
        }
    }

    #[test]
    fn fixed_catalog_identities_round_trip() {
        for builtin in sql_values::postgres::BuiltinType::ALL {
            let identity = PgType::from_builtin(*builtin);
            assert_eq!(
                PgType::parse(&format!("pg_catalog.{}", builtin.catalog_name())).as_ref(),
                Some(&identity),
                "{builtin:?}"
            );
            assert_eq!(PgType::parse(&identity.spelling()), Some(identity), "{builtin:?}");
        }
    }

    #[test]
    fn builtin_spellings_match_postgres_18_format_type() {
        for (name, spelling) in [
            ("int4", "integer"),
            ("\"char\"", "\"char\""),
            ("\"any\"", "\"any\""),
            ("\"bit\"", "\"bit\""),
        ] {
            assert_eq!(PgType::parse(name).expect("parses").spelling(), spelling);
        }
    }

    /// Every spelling PostgreSQL accepts for a catalog type denotes its row.
    #[test]
    fn spellings_denote_their_catalog_types() {
        for (spelling, catalog) in [
            ("FLOAT(10)", "float4"),
            ("FLOAT(30)", "float8"),
            ("BOOL", "bool"),
            ("CHAR(3)", "bpchar"),
            ("NATIONAL CHARACTER(3)", "bpchar"),
            ("NATIONAL CHAR", "bpchar"),
            ("NATIONAL CHARACTER VARYING(3)", "varchar"),
            ("NATIONAL CHAR VARYING", "varchar"),
            ("NCHAR(3)", "bpchar"),
            ("NCHAR VARYING(3)", "varchar"),
            ("TIME", "time"),
            ("TIME WITH TIME ZONE", "timetz"),
            ("TIMETZ", "timetz"),
            ("TIMESTAMP(3)", "timestamp"),
            ("JSON", "json"),
            ("JSONB", "jsonb"),
            ("BIT(3)", "bit"),
            ("BIT VARYING(3)", "varbit"),
            ("REGCLASS", "regclass"),
            ("TSVECTOR", "tsvector"),
            ("TSQUERY", "tsquery"),
            ("TRIGGER", "trigger"),
            ("SMALLSERIAL", "int2"),
            ("SERIAL", "int4"),
            ("BIGSERIAL", "int8"),
            ("pg_catalog.int4", "int4"),
            ("anycompatiblenonarray", "anycompatiblenonarray"),
            ("anyrange", "anyrange"),
        ] {
            assert_eq!(
                PgType::parse(spelling),
                super::catalog_type(catalog).map(PgType::Catalog),
                "{spelling}"
            );
        }
        let int4_array = Some(PgType::Catalog(sql_values::postgres::BuiltinType::Integer).array());
        assert_eq!(PgType::parse("_int4"), int4_array);
        assert_eq!(PgType::parse("INT[][]"), int4_array);
        assert_eq!(PgType::parse("TINYINT"), Some(PgType::Other("TINYINT".to_owned())));
        assert_eq!(PgType::parse("not a type ("), None);
    }

    /// The geometric types sqlparser names by kind are the catalog's.
    #[test]
    fn geometric_kinds_denote_their_catalog_types() {
        for (kind, catalog) in [
            (GeometricTypeKind::Point, "point"),
            (GeometricTypeKind::Line, "line"),
            (GeometricTypeKind::LineSegment, "lseg"),
            (GeometricTypeKind::GeometricBox, "box"),
            (GeometricTypeKind::GeometricPath, "path"),
            (GeometricTypeKind::Polygon, "polygon"),
            (GeometricTypeKind::Circle, "circle"),
        ] {
            assert_eq!(
                Some(PgType::of(&DataType::GeometricType(kind))),
                super::catalog_type(catalog).map(PgType::Catalog)
            );
        }
    }

    /// A name part built at run time names a type of its own.
    #[test]
    fn a_run_time_name_part_is_a_type_of_its_own() {
        let name = ObjectName(vec![ObjectNamePart::Function(ObjectNamePartFunction {
            name: Ident::new("identifier"),
            args: vec![],
        })]);
        assert!(matches!(PgType::of(&DataType::Custom(name, vec![])), PgType::Other(_)));
    }

    /// The send facts agree with PostgreSQL 18's `pg_type.typsend`.
    #[test]
    fn catalog_types_answer_their_send_function() {
        assert!(super::WITHOUT_SEND.is_sorted());
        for (spelling, send) in [
            ("aclitem", Some(false)),
            ("gtsvector", Some(false)),
            ("pg_catalog.aclitem", Some(false)),
            ("_aclitem", Some(true)),
            ("aclitem[]", Some(true)),
            ("INT", Some(true)),
            ("int4range", Some(true)),
            ("LINE", Some(true)),
            ("box2d", None),
            ("TINYINT", None),
        ] {
            let pg_type = PgType::parse(spelling).expect("parses");
            assert_eq!(pg_type.send_function(), send, "{spelling}");
        }
    }

    /// The storage facts agree with PostgreSQL 18's `pg_type.typstorage`.
    #[test]
    fn catalog_types_answer_their_storage() {
        assert!(super::PLAIN_STORAGE.is_sorted());
        for (spelling, plain) in [
            ("INT", Some(true)),
            ("\"char\"", Some(true)),
            ("TIMESTAMPTZ", Some(true)),
            ("gtsvector", Some(true)),
            ("TEXT", Some(false)),
            ("NUMERIC", Some(false)),
            ("_int4", Some(false)),
            ("INT[]", Some(false)),
            ("int4range", Some(false)),
            ("TINYINT", None),
        ] {
            let pg_type = PgType::parse(spelling).expect("parses");
            assert_eq!(pg_type.stores_plain(), plain, "{spelling}");
        }
    }

    /// Every type's spelling reads back as the type, a catalog name sqlparser
    /// reads as another type included.
    #[test]
    fn spellings_read_back_as_their_types() {
        for spelling in ["int4", "\"char\"", "_int4", "app.\"Mood\"", "app.mood[]", "TINYINT"] {
            let pg_type = PgType::parse(spelling).expect("parses");
            assert_eq!(PgType::parse(&pg_type.spelling()).as_ref(), Some(&pg_type), "{spelling}");
        }
        assert_eq!(PgType::parse("\"char\"").expect("parses").spelling(), "\"char\"");
    }

    /// `record[]` is the catalog's own `_record`, whose element is `record`.
    #[test]
    fn record_arrays_are_the_catalog_record_array() {
        let record_array = PgType::parse("record[]").expect("parses");
        assert_eq!(Some(&record_array), PgType::parse("_record").as_ref());
        assert_eq!(record_array.element(), PgType::parse("record").as_ref());
    }
}
