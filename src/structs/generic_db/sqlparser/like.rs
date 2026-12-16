//! The columns a table copies from another with `LIKE`.
//!
//! `CREATE TABLE copy (LIKE original)` duplicates the original's columns at
//! the point the statement runs and links nothing, so the copy is an ordinary
//! table afterwards and a later change to the original does not reach it.
//! That is what separates it from `INHERITS`, which keeps a lasting edge.
//!
//! Measured against PostgreSQL 18.4 rather than read from documentation: the
//! copy receives each column's name, type, collation and `NOT NULL`, and
//! nothing else. The `NOT NULL` keeps the name it holds on the original,
//! whichever table that name was made for. A default arrives only under
//! `INCLUDING DEFAULTS`. Primary keys, unique constraints, checks, foreign
//! keys, identities, stored generated expressions, indexes and comments all
//! stay with the original, while the `NOT NULL` that a primary key or an
//! identity implied is kept.
//! A serial column arrives as its integer type, drawing from the original's
//! sequence only under `INCLUDING DEFAULTS`.

use alloc::vec::Vec;

use sqlparser::ast::{
    ColumnDef, ColumnOption, ColumnOptionDef, CreateTable, CreateTableLikeDefaults,
    CreateTableLikeKind, DataType, Ident, ObjectName, TableConstraint,
};

use super::{ParserDBBuilder, column_copy::copy_column};
use crate::{
    errors::Error,
    impls::ParserDialect,
    structs::{TableAttribute, metadata::ColumnCreation},
};

/// The table a `LIKE` clause copies from, and whether it asks for defaults.
fn source(create_table: &CreateTable) -> Option<(&ObjectName, bool)> {
    let (CreateTableLikeKind::Parenthesized(like) | CreateTableLikeKind::Plain(like)) =
        create_table.like.as_ref()?;
    Some((&like.name, matches!(like.defaults, Some(CreateTableLikeDefaults::Including))))
}

/// Whether the option describes the column itself rather than a constraint,
/// a sequence or a comment the copy does not receive.
///
/// An allow list rather than a deny list, because a copy keeps very little
/// and an unfamiliar option is far more likely to be something the original
/// owns than something the copy should carry.
fn is_copied_option(option: &ColumnOption, with_defaults: bool) -> bool {
    match option {
        ColumnOption::NotNull | ColumnOption::Collation(_) | ColumnOption::CharacterSet(_) => true,
        ColumnOption::Default(_) => with_defaults,
        _ => false,
    }
}

/// The output a column of `table` without a declared type was created from.
fn creation_of<D: ParserDialect>(
    builder: &ParserDBBuilder<D>,
    table: &CreateTable,
    column: &ColumnDef,
) -> Option<ColumnCreation<D>> {
    if column.data_type != DataType::Unspecified {
        return None;
    }
    builder
        .columns()
        .iter()
        .find(|(held, _, _)| {
            core::ptr::addr_eq(TableAttribute::table(held.as_ref()), table)
                && held.attribute().name == column.name
        })
        .and_then(|(_, metadata, _)| metadata.creation().cloned())
}

/// Gives the node the columns it copies from the table its `LIKE` names,
/// answering by name the query output each copy without a declared type was
/// created from.
///
/// Runs while the `CREATE TABLE` statement is applied, which is when
/// PostgreSQL performs the copy. The copied columns become the table's own,
/// so a `LIKE` inside a table that also inherits contributes to the columns
/// the child declares rather than to the ones it receives from a parent.
///
/// # Errors
///
/// Returns [`Error::CopiedTableNotFound`] when the `LIKE` names a table the
/// input never created, which PostgreSQL refuses too.
pub(super) fn apply_like<D: ParserDialect>(
    builder: &ParserDBBuilder<D>,
    create_table: &mut CreateTable,
) -> Result<Vec<(Ident, ColumnCreation<D>)>, Error> {
    let Some((source_name, with_defaults)) = source(create_table) else {
        return Ok(Vec::new());
    };

    let Some(copied) = builder.resolve_table_object_name(source_name)? else {
        if let Some(schema_name) = super::missing_schema::missing_schema_name(builder, source_name)
        {
            return Err(Error::SchemaNotFound { schema_name });
        }
        let object_kind = builder.relation_reached(source_name).map(|(kind, _)| kind);
        return Err(Error::CopiedTableNotFound {
            copied_table: if object_kind.is_some() {
                builder.variant().stored_object_name_last(source_name)
            } else {
                builder.variant().stored_object_name(source_name)
            },
            object_kind,
            table_name: builder.variant().stored_object_name_last(&create_table.name),
        });
    };

    let mut creations = Vec::new();
    let case = builder.identifier_case();
    let not_null_names = super::constraint_names::answers(builder, copied);
    let mut columns: Vec<ColumnDef> = copied
        .columns
        .iter()
        .map(|column| {
            let mut copy = copy_column(column, |option| is_copied_option(option, with_defaults));
            // A `NOT NULL` the source spells on the table states a
            // requirement the copy's column carries the way the option would.
            if copied.constraints.iter().any(|constraint| {
                matches!(constraint, TableConstraint::NotNull(not_null)
                    if super::case_idents_match(&not_null.column, &copy.name, case))
            }) && !copy.options.iter().any(|held| matches!(held.option, ColumnOption::NotNull))
            {
                copy.options.push(ColumnOptionDef { name: None, option: ColumnOption::NotNull });
            }
            // PostgreSQL hands the copy the name the original's `NOT NULL`
            // answers to as if the statement wrote it.
            let source_name = not_null_names
                .iter()
                .find(|(slot, _)| {
                    slot.not_null_of()
                        .is_some_and(|held| super::case_idents_match(held, &copy.name, case))
                })
                .and_then(|(_, name)| name.as_deref());
            if let (Some(name), Some(held)) = (
                source_name,
                copy.options.iter_mut().find(|held| matches!(held.option, ColumnOption::NotNull)),
            ) {
                held.name = Some(Ident::with_quote('"', name));
            }
            if let Some(creation) = creation_of(builder, copied, column) {
                creations.push((copy.name.clone(), creation));
            }
            copy
        })
        .collect();

    // The clause sits among the column list, so anything written beside it
    // keeps its place relative to the copy. Only the parenthesized spelling
    // can share the list, and upstream does not parse that combination yet,
    // so in practice this appends to nothing.
    columns.append(&mut create_table.columns);
    create_table.columns = columns;

    Ok(creations)
}
