//! A label naming the rows of a `VALUES` column.

use sql_traits::prelude::*;

/// Each row's definition as `render` labels it, in row order, inside
/// `values(…)`.
pub(crate) fn values_label<D: ParserDialect>(
    rows: ColumnDefinitionList<'_, '_, '_, ParserDB<D>>,
    render: impl Fn(&ColumnDefinition<'_, '_, '_, ParserDB<D>>) -> String,
) -> String {
    let rows = rows.iter().map(|row| render(&row.definition())).collect::<Vec<_>>();
    format!("values({})", rows.join(", "))
}
