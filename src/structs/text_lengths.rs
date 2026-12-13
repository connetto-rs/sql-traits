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
    const NONE: Self = Self { shortest: 1, longest: Some(0) };

    /// The lengths the text values of `evaluation` lie between, at least one
    /// when it excludes `''`, and none when it holds no value.
    pub(crate) fn within<Handle: Clone + Ord + core::fmt::Debug>(
        evaluation: &Evaluation<Handle>,
    ) -> Self {
        if matches!(evaluation.values(), Values::Listed(listed) if listed.is_empty()) {
            return Self::NONE;
        }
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
}
