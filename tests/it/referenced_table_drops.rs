//! Tests that one `DROP TABLE` naming several tables drops them together, so
//! that only a foreign key from a table it leaves behind refuses it. Every
//! expectation was measured against PostgreSQL 18.
#![allow(clippy::expect_used)]

use sql_traits::{errors::Error, prelude::*};
use sqlparser::dialect::PostgreSqlDialect;

const SCHEMA: &str = "CREATE TABLE parents (id INT PRIMARY KEY);
    CREATE TABLE children (id INT PRIMARY KEY, parent INT REFERENCES parents (id));";

fn parse(sql: &str) -> Result<ParserDB, Error> {
    ParserDB::parse(&PostgreSqlDialect {}, sql)
}

#[test]
fn a_key_between_tables_dropped_together_does_not_refuse_the_drop() {
    let database =
        parse(&format!("{SCHEMA} DROP TABLE parents, children;")).expect("both tables go together");

    assert_eq!(database.tables().count(), 0);
}

#[test]
fn a_key_from_a_partition_of_a_table_dropped_together_does_not_refuse_the_drop() {
    let database = parse(
        "CREATE TABLE r (id INT PRIMARY KEY);
         CREATE TABLE p (id INT, rid INT REFERENCES r (id)) PARTITION BY LIST (id);
         CREATE TABLE c PARTITION OF p FOR VALUES IN (1);
         DROP TABLE r, p;",
    )
    .expect("the partition goes with its root");

    assert_eq!(database.tables().count(), 0);
}

#[test]
fn a_key_from_a_table_left_behind_refuses_the_drop() {
    let result = parse(&format!(
        "{SCHEMA} CREATE TABLE others (child INT REFERENCES children (id));
         DROP TABLE parents, children;"
    ));

    assert!(
        matches!(&result, Err(Error::TableReferenced { table_name, .. }) if table_name == "children"),
        "got {result:?}"
    );
}
