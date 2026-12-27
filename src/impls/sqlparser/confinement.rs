//! Whether the reads a `SECURITY DEFINER` function makes as its owner reach
//! only rows the roles it runs for read themselves.

mod assigned;
mod credits;
mod identity;
mod implications;
mod keys;
mod ladders;
mod prover;
mod record;
mod refusals;
mod relations;
mod sites;
mod terms;
mod writes;

use alloc::vec::Vec;

pub(crate) use self::{
    assigned::{assigned_column_keys, trigger_assigned_columns},
    identity::checked_value_lists,
    terms::policy_admits_every_row,
    writes::{cascade_fired, write_link},
};
use self::{prover::Confinement, record::Record, sites::Kinds};
use crate::{
    errors::LookupError,
    structs::{
        ActingRole, DefinerReading, Deployment, TriggerFacts, TriggerOperation, UnconfinedRead,
    },
    traits::{DatabaseLike, FunctionLike},
};

/// The first read `function`, executed by each of `callers`, makes as the
/// owner of a `SECURITY DEFINER` function that may reach a row the caller
/// cannot read, as
/// [`FunctionLike::unconfined_definer_read`] describes.
pub(crate) fn unconfined_function_read<'a, DB: DatabaseLike>(
    database: &'a DB,
    deployment: &'a Deployment,
    function: &'a DB::Function,
    callers: &[ActingRole<'a, DB::Role>],
) -> Result<Option<UnconfinedRead<'a, DB>>, LookupError> {
    if callers.is_empty() {
        return Ok(None);
    }
    let mut confinement = Confinement::new(database, deployment, callers.to_vec(), function, None);
    Ok((!confinement.confines_trigger(function, None, None, false)?).then(|| refused(&confinement)))
}

/// The first read the function of `trigger`, firing on a write of `role`,
/// makes as the owner of a `SECURITY DEFINER` function that may reach a row
/// the role cannot read, as
/// [`crate::traits::TriggerLike::unconfined_definer_read`] describes, each
/// operation the trigger fires on judged in turn.
pub(crate) fn unconfined_trigger_read<'a, DB: DatabaseLike>(
    database: &'a DB,
    deployment: &'a Deployment,
    trigger: &TriggerFacts<'a, DB>,
    role: ActingRole<'a, DB::Role>,
    reading: DefinerReading,
) -> Result<Option<UnconfinedRead<'a, DB>>, LookupError> {
    let Some(function) = trigger.function else {
        return Ok(None);
    };
    let kinds = match function.plpgsql_sites(database) {
        Ok(body) => body.block().map(Kinds::of),
        Err(_) => None,
    };
    for operation in TriggerOperation::of_events(trigger.events) {
        let record = match &kinds {
            Some(kinds) => {
                Record::of(database, deployment, trigger, operation, role, reading, kinds)?
            }
            None => None,
        };
        let mut confinement =
            Confinement::new(database, deployment, Vec::from([role]), function, Some(reading));
        if !confinement.confines_trigger(function, record.as_ref(), Some(operation), false)? {
            return Ok(Some(refused(&confinement)));
        }
    }
    Ok(None)
}

/// The read `confinement` found unconfined.
fn refused<'a, DB: DatabaseLike>(confinement: &Confinement<'a, DB>) -> UnconfinedRead<'a, DB> {
    let refusal = confinement.take_refusal();
    UnconfinedRead {
        through: refusal.through,
        table: refusal.table,
        statement: refusal.statement,
        reason: refusal.reason,
    }
}
