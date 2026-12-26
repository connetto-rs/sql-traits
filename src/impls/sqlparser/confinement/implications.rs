//! What the row implications a deployment declares tell of the rows a read
//! reaches.

use alloc::{borrow::ToOwned, string::String, vec::Vec};
use core::ptr;

use sqlparser::ast::{BinaryOperator, Expr};
use sqlparser_expr_eval::predicate::{
    Columns, Condition, Term, clause_implies, conjuncts, disjuncts, membership, renamed,
};

use super::{
    identity::{same_identity, stored_name},
    keys::{binds_holding, key_pairs},
    terms::joined,
};
use crate::{
    errors::LookupError,
    structs::{Deployment, IdentifierCase, RowImplication, TargetName},
    traits::{ColumnLike, DatabaseLike, ForeignKeyLike, TableLike},
};

/// Two conditions over the stored names of a table's columns, the second
/// true of every row of the table meeting the first.
pub(super) struct Implication {
    condition: Expr,
    implied: Expr,
}

impl Implication {
    /// `declared` with each column it names written as `rename` gives it, or
    /// `None` when `rename` gives none for one of them.
    fn of(declared: &RowImplication, rename: impl Fn(&str) -> Option<String>) -> Option<Self> {
        let read = |condition: &Expr| {
            renamed(
                condition,
                |reference| rename(&stored_name(reference)?).map(Term::Column),
                |_| None,
                |_| None,
                |_| None,
            )
        };
        Some(Self { condition: read(declared.condition())?, implied: read(declared.implied())? })
    }
}

/// The implications `deployment` declares that hold of every row of `table`:
/// those of `table`, and those of each table a foreign key makes every row
/// that meets the condition reference, when the key holds every column the
/// two conditions name.
pub(super) fn implications_on<DB: DatabaseLike>(
    database: &DB,
    deployment: &Deployment,
    table: &DB::Table,
) -> Result<Vec<Implication>, LookupError> {
    let mut found = Vec::new();
    for declared in deployment.row_implications() {
        let Some(target) = target(database, declared)? else {
            continue;
        };
        if ptr::eq(target, table) {
            let columns: Vec<_> =
                table.columns(database)?.map(ColumnLike::stored_column_name).collect();
            found.extend(Implication::of(declared, |name| {
                columns.iter().any(|column| column == name).then(|| name.to_owned())
            }));
        }
        for foreign_key in table.foreign_keys(database)? {
            if !ptr::eq(foreign_key.referenced_table(database)?, target) {
                continue;
            }
            let mut pairs = Vec::new();
            for (host, referenced) in key_pairs(database, foreign_key)? {
                if same_identity(database, host, referenced)? {
                    pairs.push((host, referenced.stored_column_name()));
                }
            }
            let Some(implication) = Implication::of(declared, |name| {
                pairs
                    .iter()
                    .find(|(_, referenced)| referenced == name)
                    .map(|(host, _)| host.stored_column_name().into_owned())
            }) else {
                continue;
            };
            let tested: Vec<&DB::Column> = conjuncts(&implication.condition)
                .into_iter()
                .filter_map(membership)
                .flat_map(|(row, _)| row)
                .filter_map(stored_name)
                .filter_map(|name| {
                    pairs
                        .iter()
                        .find(|(host, _)| host.stored_column_name() == name)
                        .map(|(host, _)| *host)
                })
                .collect();
            if !tested.is_empty() && binds_holding(database, foreign_key, &tested)? {
                found.push(implication);
            }
        }
    }
    Ok(found)
}

/// The table `declared` speaks of.
fn target<'db, DB: DatabaseLike>(
    database: &'db DB,
    declared: &RowImplication,
) -> Result<Option<&'db DB::Table>, LookupError> {
    let target = TargetName::new(declared.table(), true).with_schema(declared.schema(), true);
    database.table_by_target(target, IdentifierCase::AsWritten)
}

/// The implications `deployment` declares of the rows of `joined`, over the
/// columns `read` gives as held equal to its columns.
pub(super) fn implications_joined<DB: DatabaseLike>(
    database: &DB,
    deployment: &Deployment,
    joined: &DB::Table,
    read: impl Fn(&str) -> Option<String>,
) -> Result<Vec<Implication>, LookupError> {
    let mut found = Vec::new();
    for declared in deployment.row_implications() {
        if target(database, declared)?.is_some_and(|target| ptr::eq(target, joined)) {
            found.extend(Implication::of(declared, &read));
        }
    }
    Ok(found)
}

/// `clause` with what `implications` tell of the rows meeting it, and of
/// those meeting each arm of its disjunctions, added beside. Implications
/// compose, each used once along a chain.
pub(super) fn strengthened<C: Columns>(
    columns: &C,
    clause: &Expr,
    implications: &[&Implication],
) -> Result<Expr, C::Error> {
    if implications.is_empty() {
        return Ok(clause.clone());
    }
    let mut stated = Vec::new();
    for conjunct in conjuncts(clause) {
        let arms = disjuncts(conjunct);
        if arms.len() < 2 {
            stated.push(conjunct.clone());
            continue;
        }
        let arms = arms
            .into_iter()
            .map(|arm| strengthened(columns, arm, implications))
            .collect::<Result<Vec<_>, _>>()?;
        stated.extend(joined(arms, &BinaryOperator::Or));
    }
    for (index, implication) in implications.iter().enumerate() {
        let condition = Condition::new(columns, &implication.condition);
        if clause_implies(columns, clause, &condition, &[])? {
            let mut others = implications.to_vec();
            others.remove(index);
            stated.push(strengthened(columns, &implication.implied, &others)?);
        }
    }
    Ok(joined(stated, &BinaryOperator::And).unwrap_or_else(|| clause.clone()))
}
