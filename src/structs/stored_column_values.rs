//! What a stored column can hold, as [`DatabaseLike::stored_column_values`]
//! answers.
//!
//! [`DatabaseLike::stored_column_values`]: crate::traits::DatabaseLike::stored_column_values

use sqlparser_expr_eval::Evaluation;

use super::CatalogType;

/// The values a column can hold on a row its table stores, which the readers
/// of trigger bodies start from.
///
/// [`DatabaseLike::stored_column_values`](crate::traits::DatabaseLike::stored_column_values)
/// answers it, with an example.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredColumnValues(pub(crate) Evaluation<CatalogType>);
