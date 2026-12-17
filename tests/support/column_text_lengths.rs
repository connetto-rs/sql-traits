//! The text lengths the columns of a table hold.

use sql_traits::{errors::Error, prelude::*};
use sqlparser::dialect::PostgreSqlDialect;

/// A textual column's name with the shortest and longest length it holds.
pub(crate) type Lengths = (&'static str, u64, Option<u64>);

/// Asserts the lengths every stored row of every textual column of the first
/// table `sql` declares holds, in declaration order, parsing under
/// PostgreSQL.
pub(crate) fn assert_lengths(sql: &str, expected: &[Lengths]) -> Result<(), Error> {
    assert_row_lengths_in(&PostgreSqlDialect {}, sql, CheckedRows::Stored, expected)
}

/// Asserts the lengths every stored row of every textual column of the first
/// table `sql` declares holds, in declaration order, parsing under `D`.
pub(crate) fn assert_lengths_in(
    dialect: &'static dyn ParserDialect<ParserDB>,
    sql: &str,
    expected: &[Lengths],
) -> Result<(), Error> {
    assert_row_lengths_in(dialect, sql, CheckedRows::Stored, expected)
}

/// Asserts the lengths `rows` of every textual column of the first table
/// `sql` declares hold, in declaration order, parsing under PostgreSQL.
pub(crate) fn assert_row_lengths(
    sql: &str,
    rows: CheckedRows,
    expected: &[Lengths],
) -> Result<(), Error> {
    assert_row_lengths_in(&PostgreSqlDialect {}, sql, rows, expected)
}

/// Asserts the lengths `rows` of every textual column of the first table
/// `sql` declares hold, in declaration order, parsing under `D`.
fn assert_row_lengths_in(
    dialect: &'static dyn ParserDialect<ParserDB>,
    sql: &str,
    rows: CheckedRows,
    expected: &[Lengths],
) -> Result<(), Error> {
    let db = ParserDB::parse(dialect, sql)?;
    let table = db.tables().next().ok_or_else(|| std::io::Error::other("no table"))?;
    let mut actual = Vec::new();
    for column in table.columns(&db)? {
        if let Some(lengths) = column.text_lengths(&db, rows)? {
            actual.push((column.column_name().to_owned(), lengths.shortest, lengths.longest));
        }
    }
    let expected: Vec<_> = expected
        .iter()
        .map(|&(name, shortest, longest)| (name.to_owned(), shortest, longest))
        .collect();
    assert_eq!(actual, expected);
    Ok(())
}
