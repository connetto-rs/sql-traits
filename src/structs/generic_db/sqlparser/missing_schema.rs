//! Stored names of explicitly referenced schemas absent from the model.

use alloc::string::String;

use sqlparser::ast::ObjectName;

use super::{ParserDBBuilder, extensions::holds_only_plpgsql};
use crate::{
    errors::Error,
    impls::SqlparserDialect,
    structs::{
        IdentifierCase, Schema,
        generic_db::{Store, Stored},
    },
    utils::{
        identifier_resolution::identifiers_match,
        object_name::{Namespaces, PG_CATALOG, object_name_last_part, qualifier_of},
    },
};

/// Whether `name` is a schema PostgreSQL creates itself.
pub(super) fn is_system_schema((name, quoted): (&str, bool)) -> bool {
    [PG_CATALOG, "information_schema", "pg_toast"]
        .iter()
        .any(|system| identifiers_match(name, quoted, system, false))
}

/// Whether a database holding `schemas` has one by this name, the schemas
/// PostgreSQL creates itself and the session's temporary schema included.
pub(super) fn schema_exists(
    schemas: &Store<Stored<Schema>>,
    namespaces: Namespaces,
    case: IdentifierCase,
    (name, quoted): (&str, bool),
) -> bool {
    is_system_schema((name, quoted))
        || namespaces.is_temporary((name, quoted), case)
        || schemas.iter().any(|(schema, _)| {
            namespaces.schemas_match((schema.name(), schema.is_quoted()), (name, quoted), case)
        })
}

/// The stored name of an explicitly referenced schema that does not exist.
pub(super) fn missing_schema_name(builder: &ParserDBBuilder, name: &ObjectName) -> Option<String> {
    missing(builder, qualifier_of(name).named()?)
}

/// The stored name of the schema `schema` when it does not exist.
fn missing(builder: &ParserDBBuilder, schema: (&str, bool)) -> Option<String> {
    let exists =
        schema_exists(builder.schemas(), builder.namespaces(), builder.identifier_case(), schema);
    (!exists).then(|| builder.dialect().stored_spelling(schema.0, schema.1))
}

/// Refuses the first of `schemas` PostgreSQL finds no schema for, unless an
/// extension the database holds may have created it.
///
/// # Errors
///
/// Returns [`Error::SchemaNotFound`] naming that schema.
pub(super) fn refuse_missing_schemas(
    builder: &ParserDBBuilder,
    schemas: &[ObjectName],
) -> Result<(), Error> {
    if builder.dialect().variant() != SqlparserDialect::PostgreSql
        || !holds_only_plpgsql(builder.extensions())
    {
        return Ok(());
    }
    let absent = schemas
        .iter()
        .filter_map(object_name_last_part)
        .find_map(|schema| missing(builder, schema));
    match absent {
        Some(schema_name) => Err(Error::SchemaNotFound { schema_name }),
        None => Ok(()),
    }
}
