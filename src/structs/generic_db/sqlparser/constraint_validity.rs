//! Whether each constraint a table holds has been checked against the rows the
//! table held when the constraint arrived.
//!
//! `ALTER TABLE ... ADD ... NOT VALID` adds a check or a foreign key without
//! reading the rows already present, and `ALTER TABLE ... VALIDATE CONSTRAINT`
//! reads them later. PostgreSQL records the difference in
//! `pg_constraint.convalidated`, and every rule here was measured against
//! PostgreSQL 18 by reading that column after each statement.
//!
//! A copy passed down by an `ALTER TABLE` carries the state the statement
//! asked for, since the rows already below were not read either. A table
//! created below an unvalidated check holds no rows, so its copy starts
//! validated, while a partition's copy of an unvalidated foreign key starts
//! unvalidated, as the server leaves it.

use alloc::{
    string::{String, ToString},
    sync::Arc,
    vec::Vec,
};

use sqlparser::ast::{ColumnOption, Ident, ObjectName, TableConstraint};

use super::{
    AlterTableScope, ParserDB, ParserDBBuilder, StoredTable,
    constraint_names::{self, Position},
    inheritance::{self, ParentKind},
};
use crate::{
    errors::{Error, InheritedChange, KeyConstraint},
    impls::{ParserDialect, SqlparserDialect, check_enforced, foreign_key_enforced},
};

/// Whether the kind can be added `NOT VALID` and validated afterwards.
fn takes_validation(constraint: &TableConstraint) -> bool {
    matches!(
        constraint,
        TableConstraint::Check(_) | TableConstraint::ForeignKey(_) | TableConstraint::NotNull(_)
    )
}

/// Refuses `NOT VALID` on a kind PostgreSQL always checks on arrival.
///
/// PostgreSQL refuses it while reading the statement, so this runs before the
/// table is looked up and `IF EXISTS` excuses nothing.
pub(super) fn refuse_not_valid(
    dialect: SqlparserDialect,
    table_name: &ObjectName,
    constraint: &TableConstraint,
) -> Result<(), Error> {
    if takes_validation(constraint) {
        return Ok(());
    }
    Err(Error::NotValidRefused {
        table_name: dialect.stored_object_name_last(table_name),
        constraint: constraint.to_string(),
        kind: match constraint {
            TableConstraint::PrimaryKey(_) => Some(KeyConstraint::PrimaryKey),
            TableConstraint::Unique(_) => Some(KeyConstraint::Unique),
            TableConstraint::Exclude(_) => Some(KeyConstraint::Exclusion),
            _ => None,
        },
    })
}

/// Whether the table holds `constraint` validated.
pub(super) fn is_validated<D: ParserDialect>(
    builder: &ParserDBBuilder<D>,
    table: &StoredTable,
    constraint: &TableConstraint,
) -> bool {
    let rendered = constraint.to_string();
    !builder
        .tables_named(&table.name)
        .find(|(stored, _, _)| table.matches(stored, builder.identifier_case()))
        .is_some_and(|(_, metadata, _)| metadata.unvalidated_constraints().contains(&rendered))
}

/// Records whether the table holds `constraint` validated.
pub(super) fn record<D: ParserDialect>(
    builder: &mut ParserDBBuilder<D>,
    table: &StoredTable,
    constraint: &TableConstraint,
    validated: bool,
) {
    for (_, metadata, _) in builder.stored_table_metadata_mut(table) {
        Arc::make_mut(metadata).set_constraint_validated(constraint.to_string(), validated);
    }
}

/// The rendering of each copy a newly created table receives unvalidated.
///
/// The new table holds no rows, so a check arrives validated. A foreign key
/// only reaches a partition, whose one parent passes down the state it holds
/// the key in.
pub(super) fn unvalidated_copies<D: ParserDialect>(
    builder: &ParserDBBuilder<D>,
    parents: &[(ParentKind, ObjectName)],
    copies: &[TableConstraint],
) -> Vec<String> {
    copies
        .iter()
        .filter(|copy| matches!(copy, TableConstraint::ForeignKey(_)))
        .filter(|copy| {
            parents.iter().any(|(_, name)| {
                builder
                    .resolve_bound_table_name(name)
                    .ok()
                    .flatten()
                    .is_some_and(|parent| !is_validated(builder, &StoredTable::of(parent), copy))
            })
        })
        .map(ToString::to_string)
        .collect()
}

/// Whether a table already holding its own copy of an arriving constraint
/// holds it validated once the two merge.
///
/// A check keeps the table's own state, except that an unvalidated one cannot
/// take a validated one from a parent, which PostgreSQL refuses. A foreign key
/// is validated when either side was.
///
/// # Errors
///
/// Returns [`Error::NotValidConstraintConflict`] for the refused check.
pub(super) fn merged_copy_validated<D: ParserDialect>(
    builder: &ParserDBBuilder<D>,
    table: &StoredTable,
    held: &TableConstraint,
    arriving_validated: bool,
) -> Result<bool, Error> {
    let held_validated = is_validated(builder, table, held);
    match held {
        TableConstraint::Check(check) if arriving_validated && !held_validated => {
            Err(Error::NotValidConstraintConflict {
                table_name: builder.variant().stored_spelling(&table.name, table.name_quoted),
                constraint: held.to_string(),
                constraint_name: constraint_names::check_name(
                    builder,
                    ParserDB::stored_node(builder, table)?,
                    check,
                )
                .unwrap_or_default(),
            })
        }
        TableConstraint::ForeignKey(_) => Ok(held_validated || arriving_validated),
        _ => Ok(held_validated),
    }
}

/// Applies `ALTER TABLE ... VALIDATE CONSTRAINT`.
///
/// The name is looked up among the table's constraints first and among the
/// constraints written on its columns after, as `DROP CONSTRAINT` does. One
/// written on a column was checked when the column arrived, so it is already
/// validated, and only a key, which never carries the state at all, is
/// refused. A check or foreign key written `NOT ENFORCED` is refused wherever
/// it was written, before its state is read.
///
/// # Errors
///
/// Returns [`Error::AlterTableNotFound`] for an absent table without `IF
/// EXISTS`, [`Error::ValidateConstraintNotFound`] for a name the table does
/// not hold, [`Error::ConstraintNotValidatable`] for a key,
/// [`Error::NotEnforcedNotValidatable`] for a `NOT ENFORCED` check or foreign
/// key, and [`Error::OnlyRefusedWithChildren`] when `ONLY` would leave an
/// unvalidated check's copies below unread.
pub(super) fn validate_constraint<D: ParserDialect>(
    builder: ParserDBBuilder<D>,
    table_name: &ObjectName,
    scope: AlterTableScope,
    name: &Ident,
) -> Result<ParserDBBuilder<D>, Error> {
    let Some(stored) = ParserDB::alter_table_target(&builder, table_name, scope)? else {
        return Ok(builder);
    };
    let node = ParserDB::stored_node(&builder, &stored)?;
    let not_validatable = || {
        Error::ConstraintNotValidatable {
            table_name: builder.variant().stored_spelling(&stored.name, stored.name_quoted),
            constraint_name: builder.variant().stored_name(name),
        }
    };
    let not_enforced = || {
        Error::NotEnforcedNotValidatable {
            table_name: builder.variant().stored_spelling(&stored.name, stored.name_quoted),
            constraint_name: builder.variant().stored_name(name),
        }
    };

    let located = constraint_names::locate(
        node,
        super::recorded_constraint_names(&builder, &stored),
        name,
        builder.identifier_case(),
    );
    if let Some(Position::Table(position)) = located {
        let held = &node.constraints[position];
        if !takes_validation(held) {
            return Err(not_validatable());
        }
        let enforced = match held {
            TableConstraint::Check(check) => check_enforced(check),
            TableConstraint::ForeignKey(key) => foreign_key_enforced(key),
            _ => true,
        };
        if !enforced {
            return Err(not_enforced());
        }
        if is_validated(&builder, &stored, held) {
            return Ok(builder);
        }
        // A foreign key on a partitioned table is validated on every partition
        // whatever the statement says, while a check and a not-null refuse
        // `ONLY` outright.
        let only_refused = match held {
            TableConstraint::Check(check) => !check.no_inherit,
            TableConstraint::NotNull(not_null) => !not_null.no_inherit,
            _ => false,
        };
        if only_refused {
            ParserDB::refuse_only_with_children(
                &builder,
                &stored,
                scope,
                InheritedChange::ValidateConstraint,
                None,
            )?;
        }
        let held = held.clone();
        return Ok(validate_down(builder, stored, &held));
    }

    if let Some(Position::Column(column, option)) = located {
        return match &node.columns[column].options[option].option {
            ColumnOption::Check(check) if !check_enforced(check) => Err(not_enforced()),
            ColumnOption::ForeignKey(key) if !foreign_key_enforced(key) => Err(not_enforced()),
            ColumnOption::Check(_) | ColumnOption::ForeignKey(_) | ColumnOption::NotNull => {
                Ok(builder)
            }
            _ => Err(not_validatable()),
        };
    }

    Err(Error::ValidateConstraintNotFound {
        table_name: builder.variant().stored_spelling(&stored.name, stored.name_quoted),
        constraint_name: builder.variant().stored_name(name),
    })
}

/// Validates `constraint` on the table and on every table below it.
///
/// A check or foreign key reaches a table below unrenamed, so each copy is the
/// constraint itself, and PostgreSQL reads the rows of every table holding one
/// at any depth.
fn validate_down<D: ParserDialect>(
    mut builder: ParserDBBuilder<D>,
    stored: StoredTable,
    constraint: &TableConstraint,
) -> ParserDBBuilder<D> {
    record(&mut builder, &stored, constraint, true);
    let mut frontier = alloc::vec![stored];
    let mut reached: Vec<StoredTable> = Vec::new();

    while let Some(current) = frontier.pop() {
        for (kind, child) in inheritance::direct_children(&builder, &current) {
            if !inheritance::passes_down(kind, constraint) || reached.contains(&child) {
                continue;
            }
            reached.push(child.clone());
            record(&mut builder, &child, constraint, true);
            frontier.push(child);
        }
    }

    builder
}
