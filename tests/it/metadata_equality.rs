//! Equality of the metadata two readings of one schema record.
#![allow(clippy::expect_used)]

use sql_traits::prelude::*;
use sqlparser::dialect::PostgreSqlDialect;

const SCHEMA: &str = "CREATE TABLE parents (id INT PRIMARY KEY);
CREATE TABLE children (id INT PRIMARY KEY, parent INT REFERENCES parents (id), CHECK (id > 0));";

fn parsed(schema: &str) -> ParserDB {
    ParserDB::parse(&PostgreSqlDialect {}, schema).expect("schema parses")
}

fn children(database: &ParserDB) -> &<ParserDB as DatabaseLike>::Table {
    database.tables().find(|table| table.table_name() == "children").expect("table exists")
}

#[test]
fn table_metadata_differs_only_with_what_it_records() {
    let first = parsed(SCHEMA);
    let second = parsed(SCHEMA);
    let secured = parsed(&format!("{SCHEMA} ALTER TABLE children ENABLE ROW LEVEL SECURITY;"));
    let [first, second, secured] = [&first, &second, &secured].map(|database| {
        let table = children(database);
        database.table_metadata(table).expect("table has metadata")
    });
    assert_eq!(first, second);
    assert_ne!(first, secured);
}

#[test]
fn check_metadata_differs_with_its_columns() {
    let first = parsed(SCHEMA);
    let second = parsed(SCHEMA);
    let other = parsed(&SCHEMA.replace("id > 0", "parent > 0"));
    let [first, second, other] = [&first, &second, &other].map(|database| {
        let table = children(database);
        let check = table.check_constraints(database).expect("table is held").next();
        database
            .check_constraint_metadata(check.expect("check exists"))
            .expect("check has metadata")
    });
    assert_eq!(first, second);
    assert_ne!(first, other);
}
