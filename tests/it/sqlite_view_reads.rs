//! Tests that a view under SQLite names the relations it reads without binding
//! to them. SQLite stores the view as written and resolves those names on every
//! use, so dropping a relation a view reads leaves the view in place.
//!
//! Every expectation below was read from sqlite3 3.51.1.
#![allow(clippy::expect_used)]

use sql_traits::{errors::Error, prelude::*};
use sqlparser::dialect::SQLiteDialect;

fn parse(sql: &str) -> Result<ParserDB<SQLiteDialect>, Error> {
    ParserDB::<SQLiteDialect>::parse(sql)
}

fn view_names(database: &ParserDB<SQLiteDialect>) -> Vec<String> {
    database.views().map(|view| view.view_name().to_owned()).collect()
}

#[test]
fn a_view_another_view_reads_drops_and_is_rebuilt() {
    let schema = "CREATE TABLE teams_rls (id INTEGER PRIMARY KEY);
         CREATE VIEW teams AS SELECT id FROM teams_rls;
         CREATE VIEW grantees AS SELECT id FROM teams;
         DROP VIEW teams;";

    let database = parse(schema).expect("SQLite drops a view another view reads");
    assert_eq!(view_names(&database), ["grantees"]);

    let database =
        parse(&format!("{schema} CREATE VIEW teams AS SELECT id FROM teams_rls WHERE id > 0;"))
            .expect("the name takes a new view");
    assert_eq!(view_names(&database), ["grantees", "teams"]);
}

#[test]
fn a_table_a_view_reads_drops_and_is_rebuilt() {
    let schema = "CREATE TABLE t (id);
         CREATE VIEW v AS SELECT id FROM t;
         DROP TABLE t;";

    let database = parse(schema).expect("SQLite drops a table a view reads");
    assert_eq!(view_names(&database), ["v"]);
    assert_eq!(database.tables().count(), 0);

    let database =
        parse(&format!("{schema} CREATE TABLE t (id, x);")).expect("the name takes a new table");
    assert_eq!(view_names(&database), ["v"]);
    assert_eq!(database.tables().count(), 1);
}
