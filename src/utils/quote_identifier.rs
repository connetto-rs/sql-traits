//! PostgreSQL identifier spelling.

use alloc::{
    borrow::Cow,
    format,
    string::{String, ToString},
};

use crate::{
    traits::{FunctionLike, TableLike, ViewLike},
    utils::identifier_resolution::stored_identifier,
};

/// PostgreSQL keywords requiring identifier quotes.
const QUOTED_KEYWORDS: [&str; 164] = [
    "all",
    "analyse",
    "analyze",
    "and",
    "any",
    "array",
    "as",
    "asc",
    "asymmetric",
    "authorization",
    "between",
    "bigint",
    "binary",
    "bit",
    "boolean",
    "both",
    "case",
    "cast",
    "char",
    "character",
    "check",
    "coalesce",
    "collate",
    "collation",
    "column",
    "concurrently",
    "constraint",
    "create",
    "cross",
    "current_catalog",
    "current_date",
    "current_role",
    "current_schema",
    "current_time",
    "current_timestamp",
    "current_user",
    "dec",
    "decimal",
    "default",
    "deferrable",
    "desc",
    "distinct",
    "do",
    "else",
    "end",
    "except",
    "exists",
    "extract",
    "false",
    "fetch",
    "float",
    "for",
    "foreign",
    "freeze",
    "from",
    "full",
    "grant",
    "greatest",
    "group",
    "grouping",
    "having",
    "ilike",
    "in",
    "initially",
    "inner",
    "inout",
    "int",
    "integer",
    "intersect",
    "interval",
    "into",
    "is",
    "isnull",
    "join",
    "json",
    "json_array",
    "json_arrayagg",
    "json_exists",
    "json_object",
    "json_objectagg",
    "json_query",
    "json_scalar",
    "json_serialize",
    "json_table",
    "json_value",
    "lateral",
    "leading",
    "least",
    "left",
    "like",
    "limit",
    "localtime",
    "localtimestamp",
    "merge_action",
    "national",
    "natural",
    "nchar",
    "none",
    "normalize",
    "not",
    "notnull",
    "null",
    "nullif",
    "numeric",
    "offset",
    "on",
    "only",
    "or",
    "order",
    "out",
    "outer",
    "overlaps",
    "overlay",
    "placing",
    "position",
    "precision",
    "primary",
    "real",
    "references",
    "returning",
    "right",
    "row",
    "select",
    "session_user",
    "setof",
    "similar",
    "smallint",
    "some",
    "substring",
    "symmetric",
    "system_user",
    "table",
    "tablesample",
    "then",
    "time",
    "timestamp",
    "to",
    "trailing",
    "treat",
    "trim",
    "true",
    "union",
    "unique",
    "user",
    "using",
    "values",
    "varchar",
    "variadic",
    "verbose",
    "when",
    "where",
    "window",
    "with",
    "xmlattributes",
    "xmlconcat",
    "xmlelement",
    "xmlexists",
    "xmlforest",
    "xmlnamespaces",
    "xmlparse",
    "xmlpi",
    "xmlroot",
    "xmlserialize",
    "xmltable",
];

/// `name` as PostgreSQL's `quote_identifier` prints it, bare when it is a
/// lowercase identifier and no keyword outside the unreserved ones, and
/// otherwise in double quotes with every double quote it holds doubled.
#[must_use]
pub fn quote_identifier(name: &str) -> String {
    let bare = name.starts_with(|first: char| first.is_ascii_lowercase() || first == '_')
        && name.bytes().all(|byte| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'_'))
        && QUOTED_KEYWORDS.binary_search(&name).is_err();
    if bare { name.to_string() } else { format!("\"{}\"", name.replace('"', "\"\"")) }
}

/// `function` as PostgreSQL displays its stored name, qualified by its
/// schema, `public` for one declared without a qualifier.
pub(crate) fn function_identity<F: FunctionLike>(function: &F) -> String {
    let target = function.target_name();
    let schema = target.schema().map_or(Cow::Borrowed("public"), |schema| {
        stored_identifier(schema, target.schema_is_quoted())
    });
    format!("{}.{}", quote_identifier(&schema), quote_identifier(&function.stored_name()))
}

/// `view` as PostgreSQL displays its stored name, qualified as
/// [`table_identity`] qualifies a table.
pub(crate) fn view_identity<V: ViewLike>(view: &V) -> String {
    let schema = view.stored_view_schema().unwrap_or(Cow::Borrowed("public"));
    format!("{}.{}", quote_identifier(&schema), quote_identifier(&view.stored_view_name()))
}

/// `table` as PostgreSQL displays its stored name, qualified by its schema,
/// `public` for one declared without a qualifier.
pub(crate) fn table_identity<T: TableLike>(table: &T) -> String {
    let schema = table.stored_table_schema().unwrap_or(Cow::Borrowed("public"));
    format!("{}.{}", quote_identifier(&schema), quote_identifier(&table.stored_table_name()))
}
