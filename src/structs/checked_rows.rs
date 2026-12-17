//! The rows a reading relies on a check to have checked.

use crate::{errors::LookupError, traits::CheckConstraintLike};

/// The rows a reading relies on a check to have checked.
///
/// # Example
///
/// ```rust
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// use sql_traits::prelude::*;
/// use sqlparser::dialect::PostgreSqlDialect;
///
/// let db = ParserDB::parse(
///     &PostgreSqlDialect {},
///     "CREATE TABLE t (a TEXT);
///      ALTER TABLE t ADD CONSTRAINT short CHECK (length(a) <= 8) NOT VALID;",
/// )?;
/// let check = db.tables().next().unwrap().check_constraints(&db)?.next().unwrap();
/// assert!(CheckedRows::Written.checked_by(check, &db)?);
/// assert!(!CheckedRows::Stored.checked_by(check, &db)?);
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CheckedRows {
    /// The rows written from now on, which every enforced check checks.
    Written,
    /// Every stored row, which only an enforced and validated check has
    /// checked, since a `NOT VALID` check skips the rows that predate it.
    Stored,
}

impl CheckedRows {
    /// Whether `check` has checked these rows.
    ///
    /// # Errors
    ///
    /// Returns the lookup error reading whether `check` is validated raises.
    pub fn checked_by<C: CheckConstraintLike>(
        self,
        check: &C,
        database: &C::DB,
    ) -> Result<bool, LookupError> {
        match self {
            Self::Written => Ok(check.is_enforced()),
            Self::Stored => Ok(check.is_enforced() && check.is_validated(database)?),
        }
    }
}
