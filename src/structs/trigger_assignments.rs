//! The columns the `BEFORE` row triggers of a write may assign, as
//! [`TableLike::trigger_assigned_columns`](crate::traits::TableLike::trigger_assigned_columns)
//! answers them, and the foreign keys that fix their values.

use alloc::vec::Vec;
use core::{fmt, ptr};

use crate::{
    errors::LookupError, impls::assigned_column_keys, structs::ConstraintDeferral,
    traits::DatabaseLike,
};

/// A write to a table, named for the `BEFORE` row triggers it fires.
pub enum RowWrite<'a, DB: DatabaseLike> {
    /// An `INSERT`, or the row an `INSERT … ON CONFLICT` proposes.
    Insert,
    /// An `UPDATE`, or the `DO UPDATE` of `ON CONFLICT`, whose `SET` targets
    /// these columns, which decide whether an `UPDATE OF` trigger fires.
    Update(&'a [&'a DB::Column]),
}

#[expect(clippy::expl_impl_clone_on_copy, reason = "derive would require DB: Clone")]
impl<DB: DatabaseLike> Clone for RowWrite<'_, DB> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<DB: DatabaseLike> Copy for RowWrite<'_, DB> {}

impl<DB: DatabaseLike> fmt::Debug for RowWrite<'_, DB> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Insert => formatter.write_str("Insert"),
            Self::Update(columns) => formatter.debug_tuple("Update").field(columns).finish(),
        }
    }
}

/// The columns of a table the `BEFORE` row triggers firing for one write may
/// assign on some path of their bodies.
#[derive(Debug)]
pub struct TriggerAssignments<'db, DB: DatabaseLike> {
    pub(crate) table: &'db DB::Table,
    pub(crate) columns: Vec<&'db DB::Column>,
    /// Whether the keys of the table check every row the write lands, which
    /// an `UPDATE` reaching the rows of an inheriting table does not.
    pub(crate) keys_hold: bool,
}

impl<'db, DB: DatabaseLike> TriggerAssignments<'db, DB> {
    /// The columns the triggers may assign, in declaration order.
    #[must_use]
    pub fn columns(&self) -> &[&'db DB::Column] {
        &self.columns
    }

    /// Whether the triggers may assign `column`.
    #[must_use]
    pub fn assigns(&self, column: &DB::Column) -> bool {
        self.columns.iter().any(|assigned| ptr::eq(*assigned, column))
    }

    /// The keys
    /// [`TableLike::assigned_column_keys`](crate::traits::TableLike::assigned_column_keys)
    /// answers for `column` when the triggers may assign it, with the
    /// columns they may assign.
    ///
    /// A column the triggers do not assign answers no key, and so does every
    /// column of an `UPDATE` reaching the rows of a table inheriting from
    /// this one, whose keys do not check those rows.
    ///
    /// # Errors
    ///
    /// Returns the [`LookupError`] that reading the table's foreign keys,
    /// their columns, the unique keys of the tables they reference or the
    /// table's checks raises.
    pub fn keys(
        &self,
        column: &'db DB::Column,
        database: &'db DB,
    ) -> Result<Vec<AssignedColumnKey<'db, DB>>, LookupError> {
        if !self.keys_hold || !self.assigns(column) {
            return Ok(Vec::new());
        }
        assigned_column_keys(self.table, column, &self.columns, database)
    }
}

/// An enforced foreign key holding a column the `BEFORE` row triggers of a
/// write may assign, beside other referencing columns the row carries as the
/// write gives them.
///
/// When [`Self::is_checked_per_statement`],
/// [`Self::determines_referenced_row`] and [`Self::proves_non_null`] all
/// hold, as [`Self::fixes`] answers, a statement writing a row in which every
/// other referencing column holds a value succeeds only with the assigned
/// column holding the value of its referenced column in the one row those
/// values pick.
#[derive(Debug)]
pub struct AssignedColumnKey<'db, DB: DatabaseLike> {
    pub(crate) foreign_key: &'db DB::ForeignKey,
    pub(crate) pairs: Vec<(&'db DB::Column, &'db DB::Column)>,
    pub(crate) deferral: ConstraintDeferral,
    pub(crate) determines_referenced_row: bool,
    pub(crate) proves_non_null: bool,
    pub(crate) proves_null_when_unset: bool,
}

impl<'db, DB: DatabaseLike> AssignedColumnKey<'db, DB> {
    /// The foreign key.
    #[must_use]
    pub fn foreign_key(&self) -> &'db DB::ForeignKey {
        self.foreign_key
    }

    /// The `(referencing column, referenced column)` pairs of the key, in key
    /// order.
    #[must_use]
    pub fn pairs(&self) -> &[(&'db DB::Column, &'db DB::Column)] {
        &self.pairs
    }

    /// When PostgreSQL checks the key.
    #[must_use]
    pub fn deferral(&self) -> ConstraintDeferral {
        self.deferral
    }

    /// Whether the key is `NOT DEFERRABLE`, so PostgreSQL checks it at the end
    /// of the statement writing the row. A deferrable key may hold another
    /// value until its check runs.
    #[must_use]
    pub fn is_checked_per_statement(&self) -> bool {
        self.deferral == ConstraintDeferral::NotDeferrable
    }

    /// Whether the referenced columns paired with the other referencing
    /// columns hold a unique key of the referenced table that is
    /// unconditional and `NOT DEFERRABLE`, so the values the row carries pick
    /// at most one referenced row.
    #[must_use]
    pub fn determines_referenced_row(&self) -> bool {
        self.determines_referenced_row
    }

    /// Whether the key checks every written row in which each other
    /// referencing column holds a value, as it does when it matches `FULL` or
    /// when `NOT NULL` or the table's enforced checks prove the assigned
    /// column non-`NULL` on such a row. A `MATCH SIMPLE` key skips a row with
    /// a `NULL` in any of its columns, so without this proof it fixes the
    /// assigned column only where that column is non-`NULL`.
    #[must_use]
    pub fn proves_non_null(&self) -> bool {
        self.proves_non_null
    }

    /// Whether every written row in which another referencing column is
    /// `NULL` holds the assigned column `NULL`, as the key proves when it
    /// matches `FULL` and the table's enforced checks prove for each other
    /// referencing column that is nullable. A key with no other referencing
    /// column has no such row.
    #[must_use]
    pub fn proves_null_when_unset(&self) -> bool {
        self.proves_null_when_unset
    }

    /// Whether the key fixes the assigned column on every written row in which
    /// each other referencing column holds a value.
    #[must_use]
    pub fn fixes(&self) -> bool {
        self.is_checked_per_statement() && self.determines_referenced_row && self.proves_non_null
    }
}
