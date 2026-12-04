//! The character lengths the text values of a column lie between.

use alloc::string::String;
use core::ops::Bound;

use sqlparser_expr_eval::{Evaluation, Values, sql_values::postgres::PgValue};

/// The character lengths every text value of a column lies between, as
/// [`ColumnLike::text_lengths`](crate::traits::ColumnLike::text_lengths)
/// reads them, `shortest` possibly above `longest` when its checks admit no
/// text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TextLengths {
    /// The fewest characters a value holds.
    pub shortest: u64,
    /// The most characters a value holds, `None` when values may be of any
    /// length.
    pub longest: Option<u64>,
}

impl TextLengths {
    pub(crate) const ANY: Self = Self { shortest: 0, longest: None };

    /// The lengths of `literal` alone.
    pub(crate) fn of(literal: &str) -> Self {
        // A `usize` count fits a `u64` on every supported target.
        let length = u64::try_from(literal.chars().count()).unwrap_or(u64::MAX);
        Self { shortest: length, longest: Some(length) }
    }

    /// The lengths the text values of `evaluation` lie between, at least one
    /// when it excludes `''`.
    pub(crate) fn within<Handle: Clone + Ord + core::fmt::Debug>(
        evaluation: &Evaluation<Handle>,
    ) -> Self {
        let range = evaluation.length_range();
        let mut shortest = match range.low {
            Bound::Included(fewest) => fewest,
            Bound::Excluded(fewer) => fewer.saturating_add(1),
            Bound::Unbounded => 0,
        };
        let longest = match range.high {
            Bound::Included(most) => Some(most),
            Bound::Excluded(more) => Some(more.saturating_sub(1)),
            Bound::Unbounded => None,
        };
        if let Values::Unlisted(unlisted) = evaluation.values()
            && unlisted.excluded.contains(&PgValue::Text(String::new()))
        {
            shortest = shortest.max(1);
        }
        Self { shortest, longest }
    }

    /// The lengths of a value both `self` and `other` admit.
    #[must_use]
    pub(crate) fn meet(self, other: Self) -> Self {
        Self {
            shortest: self.shortest.max(other.shortest),
            longest: match (self.longest, other.longest) {
                (Some(left), Some(right)) => Some(left.min(right)),
                (bound, None) | (None, bound) => bound,
            },
        }
    }

    /// The lengths of a value either `self` or `other` admits.
    #[must_use]
    pub(crate) fn union(self, other: Self) -> Self {
        Self {
            shortest: self.shortest.min(other.shortest),
            longest: self.longest.zip(other.longest).map(|(left, right)| left.max(right)),
        }
    }
}
