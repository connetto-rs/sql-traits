//! A string literal passed where PostgreSQL reads `text`, written bare or
//! cast to `text` as PostgreSQL deparses a string constant.

use sqlparser::ast::{CastKind, DataType, Expr, TypedString, Value};
use sqlparser_expr_eval::syntax::unnest;

use crate::{
    structs::TargetName,
    traits::{DatabaseLike, TypeModifier},
    utils::{
        coercion::canonical_owned,
        identifier_resolution::identifiers_match,
        object_name::{PG_CATALOG, type_search_path},
        postgres_types::PgType,
        type_modifier,
    },
};

/// The string literal `expression` passes where PostgreSQL reads `text`,
/// written bare or cast to `text` with no modifier, as `pg_get_expr` writes
/// every string constant, the cast resolved along `search_path`.
pub(crate) fn text_literal<'e, 'path, DB, I>(
    database: &DB,
    search_path: impl Fn() -> I,
    expression: &'e Expr,
) -> Option<&'e str>
where
    DB: DatabaseLike,
    I: Iterator<Item = (&'path str, bool)>,
{
    let value = match unnest(expression) {
        Expr::Value(value) => &value.value,
        expression => {
            let (value, cast) = cast_literal(expression)?;
            if type_modifier::declared(cast) != Some(TypeModifier::Unmodified)
                || cast_type(database, search_path, cast) != Some(PgType::TEXT)
            {
                return None;
            }
            value
        }
    };
    match value {
        Value::SingleQuotedString(text) => Some(text),
        Value::DollarQuotedString(text) => Some(&text.value),
        _ => None,
    }
}

/// The literal `expression` casts with `CAST`, `::` or a type name before
/// it, beside the type it is cast to.
pub(crate) fn cast_literal(expression: &Expr) -> Option<(&Value, &DataType)> {
    match expression {
        Expr::Cast {
            kind: CastKind::Cast | CastKind::DoubleColon,
            expr,
            data_type,
            format: None,
        } => {
            let Expr::Value(value) = unnest(expr) else { return None };
            Some((&value.value, data_type))
        }
        Expr::TypedString(TypedString { data_type, value, uses_odbc_syntax: false }) => {
            Some((&value.value, data_type))
        }
        _ => None,
    }
}

/// The type a cast to `written` reaches on `search_path`, as
/// [`canonical_owned`] names it, `None` where an unqualified name reaches no
/// type.
pub(crate) fn cast_type<'path, DB, I>(
    database: &DB,
    search_path: impl Fn() -> I,
    written: &DataType,
) -> Option<PgType>
where
    DB: DatabaseLike,
    I: Iterator<Item = (&'path str, bool)>,
{
    let pg_type = PgType::of(written);
    let qualified = matches!(written, DataType::Custom(name, _) if name.0.len() > 1);
    let reached = |name: &str, quoted: bool, (schema, schema_quoted): (&str, bool)| {
        let target = || TargetName::new(name, quoted).with_schema(schema, schema_quoted);
        database
            .type_facts(target())
            .map(|_| canonical_owned(database, PgType::from_target(&target())))
    };
    match &pg_type {
        // A type of that name in a schema before `pg_catalog` is the one the
        // cast reaches.
        PgType::Catalog(name) if !qualified => {
            let shadowing = type_search_path(search_path)
                .take_while(|(schema, quoted)| {
                    !identifiers_match(schema, *quoted, PG_CATALOG, false)
                })
                .find_map(|schema| reached(name.catalog_name(), false, schema));
            Some(shadowing.unwrap_or(pg_type))
        }
        PgType::Named(name) if name.schema().is_none() => {
            type_search_path(search_path)
                .find_map(|schema| reached(name.name(), name.name_is_quoted(), schema))
        }
        _ => Some(canonical_owned(database, pg_type)),
    }
}
