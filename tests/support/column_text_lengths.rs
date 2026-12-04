//! The text lengths the columns of a table hold.

use sql_traits::{errors::Error, prelude::*};
use sqlparser::dialect::{Dialect, PostgreSqlDialect};

/// A textual column's name with the shortest and longest length it holds.
pub(crate) type Lengths = (&'static str, u64, Option<u64>);

/// Asserts the lengths of every textual column of the first table `sql`
/// declares, in declaration order, parsing under PostgreSQL.
pub(crate) fn assert_lengths(sql: &str, expected: &[Lengths]) -> Result<(), Error> {
    assert_lengths_in::<PostgreSqlDialect>(sql, expected)
}

/// Asserts the lengths of every textual column of the first table `sql`
/// declares, in declaration order, parsing under `D`.
pub(crate) fn assert_lengths_in<D: Dialect + Default + 'static>(
    sql: &str,
    expected: &[Lengths],
) -> Result<(), Error> {
    let db = ParserDB::parse::<D>(sql)?;
    let table = db.tables().next().ok_or_else(|| std::io::Error::other("no table"))?;
    let mut actual = Vec::new();
    for column in table.columns(&db)? {
        if let Some(lengths) = column.text_lengths(&db)? {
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
