//! The refusal of a column whose type holds the row type of its own table or
//! view.
//!
//! Every rule here was measured against PostgreSQL 18.7 in Docker rather than
//! read from documentation.
//!
//! A type holds the types of its array elements, of a domain's base, of a
//! range's subtype, of a composite's attributes, and of the columns of the
//! table, foreign table, view or materialized view whose row type it is.

use alloc::{string::ToString, sync::Arc, vec::Vec};
use core::{ops::Range, ptr};

use sqlparser::ast::{DataType, Ident, ObjectName, Query};

use super::{
    ParserDB, ParserDBBuilder, PostgresCatalog, StoredTable,
    domains::{self, Reached},
    generated_expressions,
    type_arrays::TypeArrays,
    views,
};
use crate::{
    errors::{Error, ObjectKind},
    impls::SqlparserDialect,
    structs::{ExpressionContext, TargetName, View},
    traits::{TableLike, ViewLike},
    utils::{
        call_typing::typed_input, object_name::object_name_identifiers, postgres_types::PgType,
    },
};

/// Refuses giving `table`, then each of `inheritors`, a column of
/// `data_type` when the type holds the row type of that table.
///
/// # Errors
///
/// Returns [`Error::RowTypeContainsItself`] naming the first such table, and
/// the lookup errors typing the columns of a view runs into.
pub(super) fn refuse_containing_itself(
    builder: &ParserDBBuilder,
    table: &StoredTable,
    inheritors: &[StoredTable],
    data_type: &DataType,
    context: (&Arc<PostgresCatalog>, &Arc<TypeArrays>),
) -> Result<(), Error> {
    if !matches!(builder.dialect().variant(), SqlparserDialect::PostgreSql) {
        return Ok(());
    }
    let Some(name) = domains::custom_name(data_type) else {
        return Ok(());
    };
    let held = types_held(builder, alloc::vec![name.clone()], None, context)?;
    // The inheritors come children first, and PostgreSQL checks parents first.
    for receiving in core::iter::once(table).chain(inheritors.iter().rev()) {
        let node = ParserDB::stored_node(builder, receiving)?;
        if held.contains(&ptr::from_ref(node).addr()) {
            let (schema, name) = (node.stored_table_schema(), node.stored_table_name());
            return Err(containing_itself(builder, schema.as_deref(), &name));
        }
    }
    Ok(())
}

/// Refuses replacing `view`, which `builder` still holds, by the view of
/// `definition` when a column it outputs at a position in `appended` holds the
/// row type of the view.
///
/// # Errors
///
/// Returns [`Error::RowTypeContainsItself`] naming the view, and the lookup
/// errors typing the columns of a view runs into.
pub(super) fn refuse_view_containing_itself(
    builder: &ParserDBBuilder,
    view: &View,
    definition: &Query,
    appended: Range<usize>,
    (catalog, arrays): (&Arc<PostgresCatalog>, &Arc<TypeArrays>),
) -> Result<(), Error> {
    if !matches!(builder.dialect().variant(), SqlparserDialect::PostgreSql) {
        return Ok(());
    }
    let database = generated_expressions::database(builder, catalog, arrays);
    let names = output_type_names(definition, appended, &database)?;
    let held = types_held(builder, names, Some(database), (catalog, arrays))?;
    if !held.contains(&ptr::from_ref(view.definition()).addr()) {
        return Ok(());
    }
    let schema = view.stored_view_schema();
    Err(containing_itself(builder, schema.as_deref(), &view.stored_view_name()))
}

/// The refusal of a column holding the row type of its own relation, stored
/// under `name` in `schema`.
fn containing_itself(builder: &ParserDBBuilder, schema: Option<&str>, name: &str) -> Error {
    let row_type = TargetName::new(name, true)
        .with_schema(schema.unwrap_or(domains::DEFAULT_SCHEMA), true)
        .into_owned();
    Error::RowTypeContainsItself {
        type_name: domains::format_type_for_builder(builder, &PgType::Named(row_type)),
    }
}

/// The addresses of the types the types `pending` names hold, themselves
/// included: a domain, a user-defined type or a table by its node, and a view
/// by its definition. `database` is that of `builder` when already built.
fn types_held(
    builder: &ParserDBBuilder,
    mut pending: Vec<ObjectName>,
    mut database: Option<ParserDB>,
    (catalog, arrays): (&Arc<PostgresCatalog>, &Arc<TypeArrays>),
) -> Result<Vec<usize>, Error> {
    let mut held: Vec<usize> = Vec::new();
    let mut first_visit = |address| {
        let first = !held.contains(&address);
        if first {
            held.push(address);
        }
        first
    };
    while let Some(name) = pending.pop() {
        let Some((reached, name)) = reach(builder, &name) else { continue };
        let definition = match reached {
            Reached::Catalog => continue,
            Reached::Domain(position) => {
                let domain = builder.domains()[position].0.as_ref();
                if first_visit(ptr::from_ref(domain).addr()) {
                    pending.extend(domains::custom_name(&domain.data_type).cloned());
                }
                continue;
            }
            Reached::UserType(position, _) => {
                let type_ = builder.user_defined_types()[position].0.as_ref();
                if first_visit(ptr::from_ref(type_).addr()) {
                    let attributes = type_.composite_attributes().unwrap_or_default();
                    pending.extend(
                        attributes
                            .iter()
                            .map(|attribute| &attribute.data_type)
                            .chain(type_.range_subtype())
                            .filter_map(domains::custom_name)
                            .cloned(),
                    );
                }
                continue;
            }
            Reached::RowType(ObjectKind::View) => {
                views::plain_view_position(builder, &name)
                    .map(|position| builder.views()[position].0.definition())
            }
            Reached::RowType(ObjectKind::MaterializedView) => {
                views::materialized_view_position(builder, &name)
                    .map(|position| builder.materialized_views()[position].0.definition())
            }
            Reached::RowType(_) => {
                if let Some(table) = builder.resolve_table_object_name(&name)?
                    && first_visit(ptr::from_ref(table).addr())
                {
                    pending.extend(
                        table
                            .columns
                            .iter()
                            .filter_map(|column| domains::custom_name(&column.data_type))
                            .cloned(),
                    );
                }
                continue;
            }
        };
        if let Some(definition) = definition
            && first_visit(ptr::from_ref(definition).addr())
        {
            let database = database
                .get_or_insert_with(|| generated_expressions::database(builder, catalog, arrays));
            pending.extend(output_type_names(definition, 0..usize::MAX, database)?);
        }
    }
    Ok(held)
}

/// What the type `name` reaches, with the name qualified by the schema
/// holding it.
fn reach(builder: &ParserDBBuilder, name: &ObjectName) -> Option<(Reached, ObjectName)> {
    let (schema, ident) = object_name_identifiers(name).ok()?;
    let (reached, schema) = if let Some(schema) = schema {
        let parts = (schema.value.as_str(), schema.quote_style.is_some());
        (domains::reach_in_schema(builder, ident, parts)?, schema.clone())
    } else {
        let (reached, (schema, quoted)) = domains::reach_type_in(builder, ident)?;
        (reached, domains::schema_ident(schema, quoted))
    };
    Some((reached, ObjectName::from(alloc::vec![schema, ident.clone()])))
}

/// The user types naming the columns the view defined by `definition` outputs
/// at `positions`, or their innermost array elements.
fn output_type_names(
    definition: &Query,
    positions: Range<usize>,
    database: &ParserDB,
) -> Result<Vec<ObjectName>, Error> {
    let context = ExpressionContext::for_stored_definition(definition, database)?;
    let outputs = context.output_types(definition)?;
    Ok(outputs
        .iter()
        .skip(positions.start)
        .take(positions.len())
        .filter_map(|output| {
            let (mut data_type, _) = typed_input(database, output)?;
            while let PgType::Array(element) = data_type {
                data_type = *element;
            }
            let PgType::Named(name) = data_type else { return None };
            let quoted = |part: &str| Ident::with_quote('"', part.to_string());
            Some(ObjectName::from(
                name.schema().into_iter().chain([name.name()]).map(quoted).collect::<Vec<_>>(),
            ))
        })
        .collect())
}
