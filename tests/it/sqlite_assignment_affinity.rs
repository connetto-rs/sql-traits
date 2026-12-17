//! Tests that, under `SQLiteDialect`, a data-modifying statement answers each
//! value it stores in a column with the conversion the column's affinity
//! applies, as section 3 of <https://www.sqlite.org/datatype3.html> and
//! <https://www.sqlite.org/stricttables.html> define it.
#![expect(clippy::expect_used, clippy::panic, reason = "a test fails loudly on a broken premise")]

use sql_traits::prelude::*;
use sqlparser::{dialect::SQLiteDialect, parser::Parser};

const SCHEMA: &str =
    "CREATE TABLE t (i INTEGER, s TEXT, r REAL, n NUMERIC, x BLOB, d, v VARCHAR(5));
                      CREATE TABLE strict_t (i INT, r REAL, s TEXT, x BLOB, a ANY) STRICT;";

/// What each value the statement `sql` stores over [`SCHEMA`] answers, as
/// `column: conversion`, `-` standing for no conversion.
fn stored(sql: &str) -> Vec<String> {
    let db = ParserDB::parse(&SQLiteDialect {}, SCHEMA).expect("schema parses");
    let statement = Parser::parse_sql(&SQLiteDialect {}, sql).expect("statement parses").remove(0);
    let context = ExpressionContext::for_statement(
        &statement,
        &ExpressionScope::Empty,
        &db,
        IdentifierCase::Folded,
    )
    .expect("statement resolves");
    let assignments =
        context.assignments(&statement).expect("values type").expect("the target is known");
    assignments
        .iter()
        .map(|assignment| {
            let (column, _) = assignment.column();
            let answer = match assignment.resolution() {
                AssignmentResolution::Sqlite(Some(conversion)) => format!("{conversion:?}"),
                AssignmentResolution::Sqlite(None) => "-".to_owned(),
                AssignmentResolution::Refused => "refused".to_owned(),
                AssignmentResolution::Undetermined => "undetermined".to_owned(),
                AssignmentResolution::Converted(_) => {
                    panic!("SQLite answered a PostgreSQL coercion")
                }
            };
            format!("{column}: {answer}")
        })
        .collect()
}

/// The worked examples of the request, as the sqlite3 3.51 shell stores them.
#[test]
fn a_stored_value_takes_its_columns_affinity() {
    assert_eq!(
        stored("INSERT INTO t (i, s) VALUES ('5', 7)"),
        ["i: Affinity(Integer)", "s: Affinity(Text)"]
    );
    assert_eq!(stored("UPDATE t SET i = s, r = 1"), ["i: Affinity(Integer)", "r: Affinity(Real)"]);
    assert_eq!(stored("INSERT INTO t (i) VALUES (5)"), ["i: -"]);
}

/// `TEXT` affinity converts numbers, the numeric affinities convert `TEXT`
/// and a `REAL` holding an integer, `REAL` affinity converts an `INTEGER`,
/// and `BLOB` affinity, like a column declared without a type, converts
/// nothing.
#[test]
fn each_affinity_converts_the_classes_it_does_not_keep() {
    assert_eq!(
        stored("INSERT INTO t (i, n, r, s, v, x, d) VALUES (3.0, 3.0, '2', 7.5, 7, 'z', '5')"),
        [
            "i: Affinity(Integer)",
            "n: Affinity(Numeric)",
            "r: Affinity(Real)",
            "s: Affinity(Text)",
            "v: Affinity(Text)",
            "x: -",
            "d: -",
        ]
    );
    assert_eq!(
        stored("INSERT INTO t (i, n, r, s, x) VALUES (CAST(1 AS BLOB), 2, 1.5, 'a', 5)"),
        ["i: -", "n: -", "r: -", "s: -", "x: -"]
    );
}

/// A value whose classes the affinity converts only in part, `NULL` and a
/// placeholder record no conversion, as an operand does.
#[test]
fn a_value_not_every_class_of_which_converts_records_none() {
    assert_eq!(stored("UPDATE t SET i = NULL, s = ?, r = x'1F'"), ["i: -", "s: -", "r: -"]);
}

/// The affinity of the stored value plays no part, only its classes do.
#[test]
fn an_inserted_query_stores_its_outputs_under_the_columns_affinity() {
    assert_eq!(
        stored("INSERT INTO t (i, s, r) SELECT s, i, r FROM t"),
        ["i: Affinity(Integer)", "s: Affinity(Text)", "r: -"]
    );
}

/// A `STRICT` table converts as its affinity does, and refuses a value none
/// of whose classes its column ever holds, a `BLOB` outside a `BLOB` or
/// `ANY` column and anything but a `BLOB` in a `BLOB` column.
#[test]
fn a_strict_table_refuses_a_class_its_column_never_holds() {
    assert_eq!(
        stored("INSERT INTO strict_t VALUES ('5', 1, 7, x'00', '5')"),
        ["i: Affinity(Integer)", "r: Affinity(Real)", "s: Affinity(Text)", "x: -", "a: -"]
    );
    assert_eq!(
        stored("UPDATE strict_t SET i = x, r = x, s = x, x = 'z', a = x"),
        ["i: refused", "r: refused", "s: refused", "x: refused", "a: -"]
    );
    assert_eq!(
        stored("UPDATE strict_t SET x = 5, i = 3.5"),
        ["x: refused", "i: Affinity(Integer)"]
    );
}

/// A value of a type the context does not derive leaves the assignment
/// undetermined.
#[test]
fn an_untyped_value_is_undetermined() {
    assert_eq!(stored("UPDATE t SET i = no_such_function(1)"), ["i: undetermined"]);
}
