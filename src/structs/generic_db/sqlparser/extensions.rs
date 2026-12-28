//! Records `CREATE EXTENSION` with the schema the extension lands in, and
//! keeps that schema current through `ALTER SCHEMA ... RENAME` and the drops
//! that take the extension along.
//!
//! What an extension's install script creates is not in SQL text, so none of
//! it is recorded and a name only the script defines resolves to nothing.
//! The requirements an extension's control file declares, which `CASCADE`
//! installs alongside it, are not visible in SQL text and are not recorded.

use alloc::{sync::Arc, vec::Vec};

use sqlparser::ast::{CreateExtension, DropExtension, Ident, ObjectName};

use super::{
    ParserDBBuilder, case_idents_match, declared_schema, object_name_last_identifier, stored_ident,
};
use crate::{
    errors::{Error, ObjectKind},
    structs::{
        generic_db::{Store, Stored},
        metadata::FunctionMetadata,
    },
    utils::{
        identifier_resolution::{identifiers_match, is_temporary_schema, stored_identifier},
        object_name::{PG_CATALOG, TEMPORARY_SCHEMA},
    },
};

/// The extension every PostgreSQL database is created with: PL/pgSQL in
/// `pg_catalog`, at the only version it has shipped since PostgreSQL 9.0,
/// spelled with `WITH` as `pg_dump` writes it.
pub(super) fn plpgsql() -> CreateExtension {
    CreateExtension {
        name: Ident::new("plpgsql"),
        if_not_exists: false,
        with_keyword: true,
        cascade: false,
        schema: Some(Ident::new(PG_CATALOG)),
        version: Some(Ident::with_quote('\'', "1.0")),
    }
}

/// Whether `extensions` holds none but PL/pgSQL, which supplies no operator,
/// no function an expression calls, no schema and no relation.
pub(super) fn holds_only_plpgsql(extensions: &Store<Stored<CreateExtension>>) -> bool {
    extensions.iter().all(|(extension, _)| {
        stored_identifier(&extension.name.value, extension.name.quote_style.is_some()) == "plpgsql"
    })
}

/// Drops the functions made to depend on the extension called `name`, which
/// PostgreSQL drops with it whatever the statement says about `CASCADE`.
///
/// # Errors
///
/// Returns [`Error::FunctionReferenced`] when something still calls one, as
/// dropping the function itself does.
fn drop_dependent_functions(builder: &mut ParserDBBuilder, name: &Ident) -> Result<(), Error> {
    let case = builder.identifier_case();
    let depends = |metadata: &FunctionMetadata| {
        metadata
            .extension_dependencies()
            .iter()
            .any(|extension| case_idents_match(extension, name, case))
    };
    let held = builder.functions().iter().find_map(|(function, metadata)| {
        depends(metadata).then(|| builder.function_dependent(function, &[])).flatten().map(
            |dependent| {
                super::function_dependents::referenced(
                    builder,
                    function,
                    metadata.kind() == crate::structs::FunctionKind::Procedure,
                    Some(crate::errors::FunctionOwner::Extension {
                        extension_name: builder.dialect().stored_name(name),
                    }),
                    dependent,
                )
            },
        )
    });
    if let Some(error) = held {
        return Err(error);
    }
    builder.functions_mut().retain(|(_, metadata)| !depends(metadata));
    Ok(())
}

/// Records a `CREATE EXTENSION`, bound to the schema it lands in.
///
/// # Errors
///
/// Returns [`Error::UnnamedObject`] for an empty name,
/// [`Error::SchemaNotFoundForExtension`] when `WITH SCHEMA` names a schema
/// the input never creates, [`Error::NoSchemaSelectedForExtension`] when no
/// schema is named and the search path selects none, and
/// [`Error::ExtensionAlreadyExists`] when the database holds the name and the
/// statement wrote no `IF NOT EXISTS`.
pub(super) fn create_extension(
    builder: ParserDBBuilder,
    mut extension: CreateExtension,
) -> Result<ParserDBBuilder, Error> {
    if extension.name.value.is_empty() {
        return Err(Error::UnnamedObject { object_kind: ObjectKind::Extension });
    }
    // PostgreSQL looks for the name before it resolves the schema, so a
    // repeated name is skipped or refused whatever schema it asks for.
    let case = builder.identifier_case();
    if builder
        .extensions()
        .iter()
        .any(|(existing, _)| case_idents_match(&existing.name, &extension.name, case))
    {
        if extension.if_not_exists {
            return Ok(builder);
        }
        return Err(Error::ExtensionAlreadyExists {
            extension_name: builder.dialect().stored_name(&extension.name),
        });
    }
    extension.schema = match extension.schema.take() {
        Some(schema) => Some(named_schema(&builder, schema, &extension.name)?),
        None => search_path_schema(&builder, &extension.name)?,
    };
    Ok(builder.add_extension(Arc::new(extension), ()))
}

/// Applies a `DROP EXTENSION` to every extension it names, dropping the
/// functions made to depend on each.
///
/// What reaches such a function refuses the drop, as it refuses
/// `DROP FUNCTION`, so `CASCADE` and `RESTRICT` drop the same.
///
/// # Errors
///
/// Returns [`Error::DropExtensionNotFound`] for a name the database does not
/// hold, unless the statement wrote `IF EXISTS`, and
/// [`Error::FunctionReferenced`] when something still reaches a function that
/// depends on the extension.
pub(super) fn drop_extensions(
    mut builder: ParserDBBuilder,
    drop: DropExtension,
) -> Result<ParserDBBuilder, Error> {
    let case = builder.identifier_case();
    for name in drop.names {
        let position = builder
            .extensions()
            .iter()
            .position(|(extension, _)| case_idents_match(&extension.name, &name, case));
        match position {
            Some(position) => {
                let (extension, _) = builder.extensions_mut().remove(position);
                drop_dependent_functions(&mut builder, &extension.name)?;
            }
            None if drop.if_exists => {}
            None => {
                return Err(Error::DropExtensionNotFound {
                    extension_name: builder.dialect().stored_name(&name),
                });
            }
        }
    }
    Ok(builder)
}

/// Makes the stored function at `position` depend on the extension
/// `extension_name` names, or stop depending on it when `depends` is `false`,
/// as `ALTER FUNCTION ... [NO] DEPENDS ON EXTENSION` does.
///
/// # Errors
///
/// Returns [`Error::AlterFunctionExtensionNotFound`] for an extension the
/// database does not hold, which PostgreSQL refuses for both forms.
pub(super) fn set_function_dependency(
    builder: &mut ParserDBBuilder,
    position: usize,
    extension_name: &ObjectName,
    depends: bool,
) -> Result<(), Error> {
    let case = builder.identifier_case();
    let extension = builder
        .extensions()
        .iter()
        .map(|(extension, _)| &extension.name)
        .find(|held| {
            object_name_last_identifier(extension_name)
                .is_some_and(|named| case_idents_match(held, named, case))
        })
        .cloned();
    let dialect = builder.dialect().variant();
    let mut entry = builder.functions_mut().entry_mut(position);
    let (function, metadata) = &mut *entry;
    let Some(extension) = extension else {
        return Err(Error::AlterFunctionExtensionNotFound {
            extension_name: dialect.stored_object_name_last(extension_name),
            function_name: dialect.stored_object_name_last(&function.name),
        });
    };
    Arc::make_mut(metadata).set_extension_dependency(&extension, depends, |held, named| {
        case_idents_match(held, named, case)
    });
    Ok(())
}

/// Whether the extension was created in this schema, one created without a
/// schema sitting in `public`.
fn created_in(extension: &CreateExtension, schema_name: &str, schema_quoted: bool) -> bool {
    let (stored, stored_quoted) = extension
        .schema
        .as_ref()
        .map_or(("public", false), |schema| (schema.value.as_str(), schema.quote_style.is_some()));
    identifiers_match(stored, stored_quoted, schema_name, schema_quoted)
}

/// Whether any extension was created in this schema, which keeps a `DROP
/// SCHEMA` without `CASCADE` from removing it.
pub(super) fn schema_holds_extension(
    builder: &ParserDBBuilder,
    schema_name: &str,
    schema_quoted: bool,
) -> bool {
    builder
        .extensions()
        .iter()
        .any(|(extension, _)| created_in(extension, schema_name, schema_quoted))
}

/// Drops the extensions created in a schema a `DROP SCHEMA ... CASCADE`
/// removes, with the functions made to depend on them.
///
/// # Errors
///
/// Returns [`Error::FunctionReferenced`] when something still reaches a
/// function that depends on one of them.
pub(super) fn drop_extensions_in(
    builder: &mut ParserDBBuilder,
    schema_name: &str,
    schema_quoted: bool,
) -> Result<(), Error> {
    let doomed: Vec<_> = builder
        .extensions()
        .iter()
        .filter(|(extension, _)| created_in(extension, schema_name, schema_quoted))
        .cloned()
        .collect();
    builder
        .extensions_mut()
        .retain(|(extension, _)| !created_in(extension, schema_name, schema_quoted));
    for (extension, _) in doomed {
        drop_dependent_functions(builder, &extension.name)?;
    }
    Ok(())
}

/// Points the extensions created in a renamed schema at its new name.
pub(super) fn follow_schema_rename(
    builder: &mut ParserDBBuilder,
    (from, from_quoted): (&str, bool),
    (to, to_quoted): (&str, bool),
) {
    builder.extensions_mut().edit_each(|entries| {
        for (extension, _) in entries {
            if created_in(extension, from, from_quoted) {
                Arc::make_mut(extension).schema = Some(stored_ident(to, to_quoted));
            }
        }
    });
}

/// Checks the schema `WITH SCHEMA` names, keeping it as written.
///
/// `pg_catalog` exists in every database. `pg_temp` is refused, since
/// PostgreSQL resolves the spelling to no schema here.
fn named_schema(
    builder: &ParserDBBuilder,
    schema: Ident,
    extension_name: &Ident,
) -> Result<Ident, Error> {
    let (name, quoted) = (schema.value.as_str(), schema.quote_style.is_some());
    if identifiers_match(name, quoted, PG_CATALOG, false)
        || declared_schema(builder, name, quoted).is_some()
    {
        return Ok(schema);
    }
    Err(Error::SchemaNotFoundForExtension {
        schema_name: builder.dialect().stored_name(&schema),
        extension_name: builder.dialect().stored_name(extension_name),
    })
}

/// The schema the search path selects for an extension naming none, or
/// [`None`] for the default schema, which this model leaves unwritten.
///
/// PostgreSQL takes the first schema on the path that exists, and unlike a
/// relation an extension may land in `pg_catalog` when the path names it.
fn search_path_schema(
    builder: &ParserDBBuilder,
    extension_name: &Ident,
) -> Result<Option<Ident>, Error> {
    for (entry, quoted) in builder.search_path().filter(|(entry, _)| !entry.is_empty()) {
        if identifiers_match(entry, quoted, "public", false) {
            if builder.has_public_schema() {
                return Ok(None);
            }
            continue;
        }
        if is_temporary_schema(entry, quoted) {
            return Ok(Some(Ident::new(TEMPORARY_SCHEMA)));
        }
        if identifiers_match(entry, quoted, PG_CATALOG, false) {
            return Ok(Some(Ident::new(PG_CATALOG)));
        }
        // The catalog spelling wins over the one the path used, since the two
        // only differ where quoting makes them the same name anyway.
        if let Some(schema) = declared_schema(builder, entry, quoted) {
            return Ok(Some(stored_ident(schema.name(), schema.is_quoted())));
        }
    }
    Err(Error::NoSchemaSelectedForExtension {
        extension_name: builder.dialect().stored_name(extension_name),
    })
}
