//! Admission through row-security policy gates.

use alloc::vec::Vec;

use sqlparser::ast::Expr;
use sqlparser_expr_eval::predicate::{Columns, Condition};

use super::terms::is_tautology;
use crate::{
    errors::LookupError,
    structs::{GateTerm, RowGate},
    traits::DatabaseLike,
};

/// The policies of a gate no accepted condition implies.
pub(super) enum Refused<'p, P> {
    /// A restrictive term not implied.
    Restrictive(&'p P),
    /// The permissive terms, none implied, empty when the gate has none.
    Permissive(Vec<&'p P>),
}

/// What keeps `gates` from admitting every row of `table` that meets each
/// condition `implied` accepts, or `None` when they admit them all, which
/// holds when every restrictive term and one permissive term of each gate is
/// a tautology or accepted.
///
/// # Errors
///
/// Returns the lookup error reading a policy or `implied` raised.
pub(super) fn admits<'p, DB: DatabaseLike, C: Columns<Error = LookupError>>(
    database: &DB,
    table: &DB::Table,
    gates: &[RowGate<'p, DB::Policy>],
    columns: &C,
    implied: impl Fn(&Condition<'_, C::Tested>) -> Result<bool, LookupError>,
) -> Result<Option<Refused<'p, DB::Policy>>, LookupError> {
    let holds = |condition: &Expr| -> Result<bool, LookupError> {
        Ok(is_tautology(database, table, condition)?
            || implied(&Condition::new(columns, condition))?)
    };
    for gate in gates {
        for term in gate.restrictive() {
            if !holds(term.expression().expression())? {
                return Ok(Some(Refused::Restrictive(term.policy())));
            }
        }
        let mut admitted = false;
        for term in gate.permissive() {
            if holds(term.expression().expression())? {
                admitted = true;
                break;
            }
        }
        if !admitted {
            return Ok(Some(Refused::Permissive(
                gate.permissive().iter().map(GateTerm::policy).collect(),
            )));
        }
    }
    Ok(None)
}
