//! Adoption of standalone indexes by key constraints.

use alloc::{string::String, sync::Arc};

use sqlparser::ast::{CreateIndex, Ident, KeyOrIndexDisplay, NullsDistinctOption};

use super::{
    IndexSlot, ParserDB, ParserDBBuilder, PrimaryKeyConstraint, StoredTable, TableConstraint,
    UniqueConstraint, constraint_names, index_holds_name, replica_identity, table_schema_qualifier,
};
use crate::{errors::Error, impls::ParserDialect, utils::identifier_resolution::stored_ident_name};

/// Checks an adopted index without detaching it from the catalog.
pub(super) fn validate_adoption<D: ParserDialect>(
    builder: &ParserDBBuilder<D>,
    stored: &StoredTable,
    index_name: &Ident,
) -> Result<usize, Error> {
    let table = ParserDB::stored_node(builder, stored)?;
    let schema = table_schema_qualifier(table);
    let stored_index_name = builder.variant().stored_name(index_name);
    if constraint_names::index_name_held(builder, index_name, schema)
        || super::index_name_holder(builder, index_name, schema)
            == Some(super::ObjectKind::UniqueIndex)
    {
        return Err(Error::AdoptedIndexAlreadyConstrained { index_name: stored_index_name });
    }
    let position = builder
        .indices()
        .iter()
        .position(|(index, _)| {
            index_holds_name(
                index,
                index_name,
                schema,
                builder.namespaces(),
                builder.identifier_case(),
            )
        })
        .ok_or_else(|| Error::AdoptedIndexNotFound { index_name: stored_index_name.clone() })?;
    let (index, metadata) = &builder.indices()[position];
    if !stored.matches(index.table(), builder.identifier_case()) {
        return Err(Error::AdoptedIndexWrongTable {
            index_name: stored_index_name,
            table_name: builder.variant().stored_spelling(&stored.name, stored.name_quoted),
        });
    }
    if !metadata.is_valid() {
        return Err(Error::AdoptedIndexInvalid { index_name: stored_index_name });
    }
    let index = index.attribute();
    validate(index, stored_index_name)?;
    if table.partition_by.is_some() {
        return Err(Error::AdoptedIndexOnPartitionedTable);
    }
    Ok(position)
}

/// Materializes an adopted index as an ordinary key constraint.
pub(super) fn adopt<D: ParserDialect>(
    builder: &mut ParserDBBuilder<D>,
    stored: &StoredTable,
    constraint: &mut TableConstraint,
) -> Result<Option<String>, Error> {
    let primary = matches!(constraint, TableConstraint::PrimaryKeyUsingIndex(_));
    let (TableConstraint::PrimaryKeyUsingIndex(adoption)
    | TableConstraint::UniqueUsingIndex(adoption)) = constraint
    else {
        return Ok(None);
    };
    let index_name = &adoption.index_name;
    let position = validate_adoption(builder, stored, index_name)?;
    let documentation =
        Arc::make_mut(builder.indices_mut().metadata_at_mut(position).1).take_documentation();
    let index = builder.indices()[position].0.attribute();
    let key = adoption.name.as_ref().unwrap_or(index_name);
    let identity = replica_identity::created_index_name(index)
        .map(|adopted| (adopted.into_owned(), stored_ident_name(key).into_owned()));
    let name = Some(key.clone());
    *constraint = if primary {
        TableConstraint::PrimaryKey(PrimaryKeyConstraint {
            name,
            index_name: None,
            index_type: index.using.clone(),
            columns: index.columns.clone(),
            include: index.include.clone(),
            index_options: index.index_options.clone(),
            characteristics: adoption.characteristics,
            on_conflict: None,
        })
    } else {
        TableConstraint::Unique(UniqueConstraint {
            name,
            index_name: None,
            index_type_display: KeyOrIndexDisplay::None,
            index_type: index.using.clone(),
            columns: index.columns.clone(),
            include: index.include.clone(),
            index_options: index.index_options.clone(),
            characteristics: adoption.characteristics,
            nulls_distinct: match index.nulls_distinct {
                Some(true) => NullsDistinctOption::Distinct,
                Some(false) => NullsDistinctOption::NotDistinct,
                None => NullsDistinctOption::None,
            },
            on_conflict: None,
        })
    };
    builder.detach_index_at(IndexSlot::Table(position));
    // PostgreSQL keeps the replica identity on the index under its new name.
    if let Some((adopted, key)) = &identity {
        for (_, metadata, _) in builder.stored_table_metadata_mut(stored) {
            replica_identity::follow_rename(Arc::make_mut(metadata), adopted, key);
        }
    }
    Ok(documentation)
}

/// Refuses index definitions that cannot back a key constraint, naming the
/// index by its stored `index_name`.
fn validate(index: &CreateIndex, index_name: String) -> Result<(), Error> {
    if !index.unique {
        return Err(Error::AdoptedIndexNotUnique { index_name });
    }
    if index
        .columns
        .iter()
        .any(|column| !matches!(column.column.expr, sqlparser::ast::Expr::Identifier(_)))
    {
        return Err(Error::AdoptedIndexExpressions { index_name });
    }
    if index.predicate.is_some() {
        return Err(Error::AdoptedIndexPartial { index_name });
    }
    if let Some(position) = index.columns.iter().position(|column| {
        matches!(column.column.options.sort, Some(sqlparser::ast::OrderBySort::Desc))
            || column.column.options.nulls_first == Some(true)
    }) {
        return Err(Error::AdoptedIndexSorting { index_name, column_number: position + 1 });
    }
    Ok(())
}
