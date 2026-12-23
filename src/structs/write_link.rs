//! What one function writes and the functions it starts, as
//! [`DatabaseLike::write_link`] answers.

use alloc::{borrow::Cow, string::String, vec::Vec};

use crate::traits::DatabaseLike;

/// What the statements of a body do to the rows of one table they write.
#[derive(Clone)]
pub(crate) struct WriteEffect {
    /// Whether they may insert rows.
    pub(crate) inserts: bool,
    /// The stored names of the columns their updates assign, `None` for
    /// every column.
    pub(crate) assigned: Option<Vec<String>>,
}

/// One function of a chain of writes, with the tables its statements write
/// and the functions it starts.
///
/// [`DatabaseLike::write_link`] answers it, with an example.
pub struct WriteLink<'db, DB: DatabaseLike> {
    /// The tables its statements write.
    pub(crate) tables: Vec<&'db DB::Table>,
    /// What its statements do to each table they insert into or update.
    pub(crate) effects: Vec<(&'db DB::Table, Cow<'db, WriteEffect>)>,
    /// The tables the referential actions of those writes reach.
    pub(crate) referencing: Vec<&'db DB::Table>,
    /// The functions it calls and those of the triggers its writes fire,
    /// each with whether a referential action fires it.
    pub(crate) next: Vec<(&'db DB::Function, bool)>,
}

impl<'db, DB: DatabaseLike> WriteLink<'db, DB> {
    /// The tables the statements of the function write, with their
    /// partition and inheritance relatives.
    #[must_use]
    pub fn written_tables(&self) -> &[&'db DB::Table] {
        &self.tables
    }

    /// The tables the referential actions of those writes may write in turn.
    #[must_use]
    pub fn cascaded_tables(&self) -> &[&'db DB::Table] {
        &self.referencing
    }

    /// The functions outside `pg_catalog` the function calls, then those of
    /// the triggers on the tables it writes, once for each call or trigger.
    pub fn started_functions(&self) -> impl Iterator<Item = &'db DB::Function> {
        self.next.iter().map(|(function, _)| *function)
    }
}
