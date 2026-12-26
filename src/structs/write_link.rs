//! What one function writes and the functions it starts, as
//! [`DatabaseLike::write_link`] answers.

use alloc::{borrow::Cow, string::String, vec::Vec};

use crate::traits::DatabaseLike;

/// What the statements of a body do to one table they write.
#[derive(Clone)]
pub(crate) struct WriteEffect {
    /// Whether they may insert rows.
    pub(crate) inserts: bool,
    /// Whether they may delete rows.
    pub(crate) deletes: bool,
    /// Whether they may truncate the table.
    pub(crate) truncates: bool,
    /// The stored names of the columns their updates assign, `None` for
    /// every column.
    pub(crate) assigned: Option<Vec<String>>,
}

impl WriteEffect {
    pub(crate) const fn none() -> Self {
        Self { inserts: false, deletes: false, truncates: false, assigned: Some(Vec::new()) }
    }
}

/// One function of a chain of writes, with the tables its statements write
/// and the functions it starts.
///
/// [`DatabaseLike::write_link`] answers it, with an example.
pub struct WriteLink<'db, DB: DatabaseLike> {
    /// The tables its statements write.
    pub(crate) tables: Vec<&'db DB::Table>,
    /// What its statements do to each of those tables.
    pub(crate) effects: Vec<(&'db DB::Table, Cow<'db, WriteEffect>)>,
    /// The tables the referential actions of those writes reach.
    pub(crate) referencing: Vec<&'db DB::Table>,
    /// The functions it calls and those of the triggers its writes fire,
    /// each with whether a referential action fires it.
    pub(crate) next: Vec<(&'db DB::Function, bool)>,
    /// The stored names of the functions with an unreadable body the link
    /// takes to keep the `search_path` of their caller.
    pub(crate) trusted: Cow<'db, [String]>,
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
    /// the triggers its writes and their referential actions fire, once for
    /// each call or trigger.
    pub fn started_functions(&self) -> impl Iterator<Item = &'db DB::Function> {
        self.next.iter().map(|(function, _)| *function)
    }

    /// The stored names of the functions whose body cannot be read and which
    /// the link takes to leave the `search_path` of their caller as it was,
    /// empty when the link holds whatever they do.
    #[must_use]
    pub fn trusted_functions(&self) -> &[String] {
        &self.trusted
    }
}
