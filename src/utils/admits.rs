//! Admission of rows through row-security policy gates.

use alloc::{boxed::Box, vec::Vec};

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
/// permissive term, the `OR` of the permissive terms, which holds the rows
/// PostgreSQL admits, or one of `readable`, conditions whose rows the
/// permissive terms of a gate holding any are declared to admit.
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

/// Whether `holds` accepts one of `terms`, their `OR`, or, when there is any
/// term, one of `readable`.
fn admits_permissive<P, E>(
    terms: &[GateTerm<'_, P>],
    readable: &[&Expr],
    holds: impl Fn(&Expr) -> Result<bool, E>,
) -> Result<bool, E> {
    let [first, rest @ ..] = terms else {
        return Ok(false);
    };
    for term in terms {
        if holds(term.expression().expression())? {
            return Ok(true);
        }
    }
    if !rest.is_empty() {
        let union = rest.iter().fold(first.expression().expression().clone(), |left, term| {
            Expr::BinaryOp {
                left: Box::new(left),
                op: BinaryOperator::Or,
                right: Box::new(term.expression().expression().clone()),
            }
        });
        if holds(&union)? {
            return Ok(true);
        }
    }
    for condition in readable {
        if holds(condition)? {
            return Ok(true);
        }
    }
    Ok(false)
}
