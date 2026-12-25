//! The columns the `BEFORE` row triggers firing for a write may assign, and
//! the foreign keys that fix the values of those columns.

use alloc::{string::String, vec::Vec};
use core::{ptr, slice};

use sqlparser::ast::{Ident, TriggerEvent, TriggerPeriod};

use super::{
    keys::{equality_keys, key_pairs, no_inheritors},
    record::fires_per_row,
    sites::Kinds,
    terms::unreadable_body,
};
use crate::{
    errors::LookupError,
    structs::{AssignedColumnKey, CheckedRows, RowWrite, TriggerAssignments, TriggerEnablement},
    traits::{
        ColumnLike, DatabaseLike, DialectLike, ForeignKeyLike, FunctionLike, TableLike,
        TriggerLike,
        foreign_key::{checks_null_where_unset, checks_rows_holding},
    },
    utils::{
        columns_in_expression::columns_in_expression, identifier_resolution::normalize_identifier,
        object_name::target_name_of_table,
    },
};

/// The columns of `table` the `BEFORE` row triggers firing for `write` may
/// assign, `None` for every column, as
/// [`TableLike::trigger_assigned_columns`] describes.
pub(crate) fn trigger_assigned_columns<'db, DB: DatabaseLike>(
    table: &'db DB::Table,
    write: RowWrite<'_, DB>,
    database: &'db DB,
) -> Result<Option<TriggerAssignments<'db, DB>>, LookupError> {
    let mut names = Vec::new();
    if !gather(table, write, database, &mut names)? {
        return Ok(None);
    }
    let columns = table
        .columns(database)?
        .filter(|column| names.iter().any(|name| *name == column.stored_column_name()))
        .collect();
    let keys_hold = matches!(write, RowWrite::Insert) || no_inheritors(database, table)?;
    Ok(Some(TriggerAssignments { table, columns, keys_hold }))
}

/// Adds to `names` the stored names of the fields of `NEW` the `BEFORE` row
/// triggers firing for `write` on rows of `table` may assign, answering
/// `false` when they may assign every column.
///
/// A row written to a partitioned table lands in one of its partitions,
/// whose triggers fire, and an `UPDATE` of it may move a row to another
/// partition, firing that partition's `BEFORE INSERT` triggers. An `UPDATE`
/// also reaches the rows of the tables inheriting from `table`.
fn gather<DB: DatabaseLike>(
    table: &DB::Table,
    write: RowWrite<'_, DB>,
    database: &DB,
    names: &mut Vec<String>,
) -> Result<bool, LookupError> {
    if table.is_partitioned() {
        let mut partitioned = false;
        for partition in table.partitions(database)? {
            partitioned = true;
            if !gather(partition, write, database, names)?
                || (matches!(write, RowWrite::Update(_))
                    && !gather(partition, RowWrite::Insert, database, names)?)
            {
                return Ok(false);
            }
        }
        if partitioned {
            return Ok(true);
        }
    }
    for trigger in table.triggers(database)? {
        if !fires(table, trigger, write, database)? {
            continue;
        }
        let Some(fields) = assigned_fields(trigger, database)? else { return Ok(false) };
        for field in fields {
            if !names.contains(&field) {
                names.push(field);
            }
        }
    }
    if matches!(write, RowWrite::Update(_)) {
        for inheritor in table.inheritors(database)? {
            if !gather(inheritor, write, database, names)? {
                return Ok(false);
            }
        }
    }
    Ok(true)
}

/// Whether `trigger` of `table` fires as a `BEFORE` row trigger for `write` in
/// a session whose `session_replication_role` is `origin`.
fn fires<DB: DatabaseLike>(
    table: &DB::Table,
    trigger: &DB::Trigger,
    write: RowWrite<'_, DB>,
    database: &DB,
) -> Result<bool, LookupError> {
    if trigger.timing() != Some(TriggerPeriod::Before) || !fires_per_row(trigger.orientation()) {
        return Ok(false);
    }
    if !matches!(
        trigger.enablement(database)?,
        TriggerEnablement::Origin | TriggerEnablement::Always
    ) {
        return Ok(false);
    }
    for event in trigger.events() {
        let fires = match (event, write) {
            (TriggerEvent::Insert, RowWrite::Insert) => true,
            (TriggerEvent::Update(listed), RowWrite::Update(set)) => {
                update_fires(database, slice::from_ref(&table), listed, set)?
            }
            _ => false,
        };
        if fires {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Whether an `UPDATE` setting the columns `set` fires a trigger whose
/// `UPDATE OF` list is `listed`, empty for a trigger without one, on a row of
/// one of `tables`.
///
/// PostgreSQL fires it when the list names a set column or a column generated
/// from one. A generation expression that cannot be read counts as reading a
/// set column.
pub(super) fn update_fires<DB: DatabaseLike>(
    database: &DB,
    tables: &[&DB::Table],
    listed: &[Ident],
    set: &[&DB::Column],
) -> Result<bool, LookupError> {
    if listed.is_empty() {
        return Ok(true);
    }
    let is_listed = |column: &DB::Column| {
        let name = column.stored_column_name();
        listed
            .iter()
            .any(|ident| normalize_identifier(&ident.value, ident.quote_style.is_some()) == name)
    };
    if set.iter().any(|column| is_listed(column)) {
        return Ok(true);
    }
    for table in tables {
        for column in table.columns(database)? {
            let Some(expression) = column.generation_expression() else { continue };
            if !is_listed(column) {
                continue;
            }
            let columns: Vec<&DB::Column> = table.columns(database)?.collect();
            let read = columns_in_expression(
                expression,
                database.catalog_name(),
                &target_name_of_table(*table),
                &columns,
                database.identifier_case(),
                database.dialect().sqlparser_dialect(),
            );
            if read.map_or(true, |read| {
                read.iter().any(|read| {
                    set.iter().any(|set| set.stored_column_name() == read.stored_column_name())
                })
            }) {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

/// The stored names of the fields of `NEW` the function of `trigger` may
/// assign, `None` for every field. A function with no readable PL/pgSQL
/// body, a body that may write `NEW` as a whole, or one returning a row
/// other than `NEW` or `NULL`, may change every field.
fn assigned_fields<DB: DatabaseLike>(
    trigger: &DB::Trigger,
    database: &DB,
) -> Result<Option<Vec<String>>, LookupError> {
    let Some(function) = trigger.function(database) else { return Ok(None) };
    let body = match function.plpgsql_sites(database) {
        Err(error) if unreadable_body(&error) => return Ok(None),
        sites => sites?,
    };
    let Some(kinds) = body.block().map(Kinds::of) else { return Ok(None) };
    Ok(kinds.rewritten.filter(|_| kinds.returns_new_or_null))
}

/// The enforced foreign keys of `table` holding `column` beside other
/// referencing columns, none of them among `assigned` or generated, each with
/// what decides whether it fixes `column`, as
/// [`TableLike::assigned_column_keys`] describes.
pub(crate) fn assigned_column_keys<'db, DB: DatabaseLike>(
    table: &'db DB::Table,
    column: &'db DB::Column,
    assigned: &[&'db DB::Column],
    database: &'db DB,
) -> Result<Vec<AssignedColumnKey<'db, DB>>, LookupError> {
    let mut keys = Vec::new();
    for foreign_key in table.foreign_keys(database)? {
        if !foreign_key.is_enforced(database) {
            continue;
        }
        let pairs = key_pairs(database, foreign_key)?;
        if !pairs.iter().any(|(host, _)| ptr::eq(*host, column)) {
            continue;
        }
        let (carried, picked): (Vec<&DB::Column>, Vec<&DB::Column>) =
            pairs.iter().filter(|(host, _)| !ptr::eq(*host, column)).copied().unzip();
        if carried.iter().any(|host| {
            host.generation_expression().is_some()
                || assigned.iter().any(|assigned| ptr::eq(*assigned, *host))
        }) {
            continue;
        }
        let determines_referenced_row = !picked.is_empty()
            && equality_keys(database, foreign_key.referenced_table(database)?)?.iter().any(
                |unique| {
                    unique
                        .iter()
                        .all(|key_column| picked.iter().any(|picked| ptr::eq(*picked, *key_column)))
                },
            );
        let proves_non_null =
            checks_rows_holding(foreign_key, &carried, CheckedRows::Written, database)?;
        keys.push(AssignedColumnKey {
            foreign_key,
            deferral: foreign_key.deferral(database),
            pairs,
            determines_referenced_row,
            proves_non_null,
            proves_null_when_unset: checks_null_where_unset(
                foreign_key,
                column,
                &carried,
                CheckedRows::Written,
                database,
            )?,
        });
    }
    Ok(keys)
}
