//! Admission of rows through row-security policy gates.

use alloc::{boxed::Box, vec::Vec};
use core::iter;

use sqlparser::ast::{BinaryOperator, Expr};
use sqlparser_expr_eval::predicate::{Columns, Condition};

use crate::structs::{GateTerm, RowGate};

/// The policies of a gate [`admits`] finds refusing a row.
#[derive(Debug, PartialEq, Eq)]
pub enum Refused<'p, P> {
    /// A restrictive term not accepted.
    Restrictive(&'p P),
    /// The permissive terms, none accepted, empty when the gate has none.
    Permissive(Vec<&'p P>),
}

/// What keeps `gates` from admitting every row that meets each condition
/// `implied` accepts, or `None` when they admit them all. A gate admits them
/// when `tautology` or `implied` accepts every restrictive term and one
/// permissive term, one of `readable`, conditions whose rows the permissive
/// terms of a gate holding any are declared to admit, or the `OR` of them all.
///
/// # Errors
///
/// Returns the error `tautology` or `implied` raised.
pub fn admits<'g, 'p: 'g, P: 'p, C: Columns, E>(
    gates: impl IntoIterator<Item = &'g RowGate<'p, P>>,
    columns: &C,
    readable: &[&Expr],
    tautology: impl Fn(&Expr) -> Result<bool, E>,
    implied: impl Fn(&Condition<'_, C::Tested>) -> Result<bool, E>,
) -> Result<Option<Refused<'p, P>>, E> {
    let holds = |condition: &Expr| -> Result<bool, E> {
        Ok(tautology(condition)? || implied(&Condition::new(columns, condition))?)
    };
    for gate in gates {
        for term in gate.restrictive() {
            if !holds(term.expression().expression())? {
                return Ok(Some(Refused::Restrictive(term.policy())));
            }
        }
        if !admits_permissive(gate.permissive(), readable, holds)? {
            return Ok(Some(Refused::Permissive(
                gate.permissive().iter().map(GateTerm::policy).collect(),
            )));
        }
    }
    Ok(None)
}

/// Whether there is any term and `holds` accepts one of `terms`, one of
/// `readable`, or the `OR` of them all.
fn admits_permissive<P, E>(
    terms: &[GateTerm<'_, P>],
    readable: &[&Expr],
    holds: impl Fn(&Expr) -> Result<bool, E>,
) -> Result<bool, E> {
    let [first, rest @ ..] = terms else {
        return Ok(false);
    };
    let first = first.expression().expression();
    let others =
        rest.iter().map(|term| term.expression().expression()).chain(readable.iter().copied());
    for condition in iter::once(first).chain(others.clone()) {
        if holds(condition)? {
            return Ok(true);
        }
    }
    if rest.is_empty() && readable.is_empty() {
        return Ok(false);
    }
    let union = others.fold(first.clone(), |left, condition| {
        Expr::BinaryOp {
            left: Box::new(left),
            op: BinaryOperator::Or,
            right: Box::new(condition.clone()),
        }
    });
    holds(&union)
}
