//! The `COMMENT` a column definition or a `CREATE TABLE` statement writes
//! inline documents the column or the table.
#![expect(clippy::expect_used, reason = "Tests require parsed schemas and valid lookups.")]

use sql_traits::prelude::*;
use sqlparser::dialect::{GenericDialect, HiveDialect, MySqlDialect, SnowflakeDialect};

use crate::support::table_lookup::table;

fn table_doc<'db>(db: &'db ParserDB, name: &str) -> Option<&'db str> {
    table(db, None, name).table_doc(db).expect("the table is in this database")
}

fn column_doc<'db>(db: &'db ParserDB, table_name: &str, column: &str) -> Option<&'db str> {
    table(db, None, table_name)
        .column(column, db, IdentifierCase::AsWritten)
        .expect("the table is in this database")
        .expect("the column exists")
        .column_doc(db)
        .expect("the column is in this database")
}

fn parse(dialect: &'static dyn ParserDialect<ParserDB>, sql: &str) -> ParserDB {
    ParserDB::parse(dialect, sql).expect("schema builds")
}

#[test]
fn an_inline_comment_documents_its_column_and_table() {
    let db = parse(
        &MySqlDialect {},
        "CREATE TABLE authors (
           id INT PRIMARY KEY,
           name VARCHAR(120) NOT NULL COMMENT 'Shown on the cover'
         ) COMMENT = 'People who write';
         CREATE TABLE books (title TEXT COMMENT 'As printed') COMMENT 'Printed works';",
    );
    assert_eq!(column_doc(&db, "authors", "name"), Some("Shown on the cover"));
    assert_eq!(column_doc(&db, "authors", "id"), None);
    assert_eq!(table_doc(&db, "authors"), Some("People who write"));
    assert_eq!(column_doc(&db, "books", "title"), Some("As printed"));
    assert_eq!(table_doc(&db, "books"), Some("Printed works"));
}

#[test]
fn an_empty_inline_comment_documents_nothing() {
    let db = parse(&MySqlDialect {}, "CREATE TABLE authors (name TEXT COMMENT '') COMMENT = '';");
    assert_eq!(column_doc(&db, "authors", "name"), None);
    assert_eq!(table_doc(&db, "authors"), None);
}

#[test]
fn a_later_comment_on_replaces_the_inline_comment() {
    let db = parse(
        &GenericDialect {},
        "CREATE TABLE authors (name TEXT COMMENT 'inline', bio TEXT COMMENT 'kept');
         COMMENT ON COLUMN authors.name IS 'x';",
    );
    assert_eq!(column_doc(&db, "authors", "name"), Some("x"));
    assert_eq!(column_doc(&db, "authors", "bio"), Some("kept"));
}

#[test]
fn the_inline_comment_wins_over_the_comment_block_above() {
    let db = parse(
        &MySqlDialect {},
        "-- the people
         CREATE TABLE authors (
           -- the pen name
           name TEXT COMMENT 'Shown on the cover',
           -- the birth name
           legal TEXT,
           -- the alias
           alias TEXT COMMENT ''
         ) COMMENT 'People who write';",
    );
    assert_eq!(table_doc(&db, "authors"), Some("People who write"));
    assert_eq!(column_doc(&db, "authors", "name"), Some("Shown on the cover"));
    assert_eq!(column_doc(&db, "authors", "legal"), Some("the birth name"));
    assert_eq!(column_doc(&db, "authors", "alias"), Some("the alias"));
}

#[test]
fn a_later_comment_on_replaces_both_the_inline_comment_and_the_block_above() {
    let db = parse(
        &GenericDialect {},
        "-- the people
         CREATE TABLE authors (
           -- the pen name
           name TEXT COMMENT 'inline'
         ) COMMENT = 'inline table';
         COMMENT ON TABLE authors IS 'y';
         COMMENT ON COLUMN authors.name IS 'x';",
    );
    assert_eq!(table_doc(&db, "authors"), Some("y"));
    assert_eq!(column_doc(&db, "authors", "name"), Some("x"));
}

#[test]
fn the_last_comment_option_documents() {
    let db = parse(
        &MySqlDialect {},
        "CREATE TABLE authors (name TEXT COMMENT 'first' COMMENT 'second') COMMENT 'a' COMMENT 'b';",
    );
    assert_eq!(column_doc(&db, "authors", "name"), Some("second"));
    assert_eq!(table_doc(&db, "authors"), Some("b"));
}

#[test]
fn hive_and_snowflake_spellings_document() {
    let hive = parse(
        &HiveDialect {},
        "CREATE TABLE authors (name STRING COMMENT 'Shown on the cover') COMMENT 'People who write';",
    );
    assert_eq!(column_doc(&hive, "authors", "name"), Some("Shown on the cover"));
    assert_eq!(table_doc(&hive, "authors"), Some("People who write"));

    let snowflake = parse(
        &SnowflakeDialect {},
        "CREATE TABLE authors (name TEXT COMMENT 'Shown on the cover') COMMENT = 'People who write';",
    );
    assert_eq!(column_doc(&snowflake, "authors", "name"), Some("Shown on the cover"));
    assert_eq!(table_doc(&snowflake, "authors"), Some("People who write"));
}

#[test]
fn inline_documentation_follows_a_renamed_table_and_column() {
    let db = parse(
        &MySqlDialect {},
        "CREATE TABLE authors (name TEXT COMMENT 'Shown on the cover') COMMENT 'People who write';
         ALTER TABLE authors RENAME COLUMN name TO pen_name;
         ALTER TABLE authors RENAME TO writers;",
    );
    assert_eq!(column_doc(&db, "writers", "pen_name"), Some("Shown on the cover"));
    assert_eq!(table_doc(&db, "writers"), Some("People who write"));
}

#[test]
fn an_added_column_takes_its_inline_comment() {
    let db = parse(
        &MySqlDialect {},
        "CREATE TABLE authors (name TEXT);
         ALTER TABLE authors ADD COLUMN bio TEXT COMMENT 'In their words', ADD COLUMN born DATE;",
    );
    assert_eq!(column_doc(&db, "authors", "bio"), Some("In their words"));
    assert_eq!(column_doc(&db, "authors", "born"), None);
}

#[test]
fn a_redeclared_column_keeps_only_the_comment_it_writes() {
    let db = parse(
        &MySqlDialect {},
        "CREATE TABLE authors (
           -- the pen name
           name TEXT,
           bio TEXT COMMENT 'old bio',
           born TEXT COMMENT 'old born',
           alias TEXT COMMENT 'old alias'
         );
         ALTER TABLE authors MODIFY name VARCHAR(120);
         ALTER TABLE authors MODIFY bio VARCHAR(500) COMMENT 'In their words';
         ALTER TABLE authors MODIFY born DATE;
         ALTER TABLE authors CHANGE alias pen_name VARCHAR(120) COMMENT 'Shown on the cover';",
    );
    assert_eq!(column_doc(&db, "authors", "name"), None);
    assert_eq!(column_doc(&db, "authors", "bio"), Some("In their words"));
    assert_eq!(column_doc(&db, "authors", "born"), None);
    assert_eq!(column_doc(&db, "authors", "pen_name"), Some("Shown on the cover"));
}

#[test]
fn redeclaring_a_column_of_an_absent_table_under_if_exists_changes_nothing() {
    let db = parse(
        &MySqlDialect {},
        "CREATE TABLE authors (name TEXT COMMENT 'Shown on the cover');
         ALTER TABLE IF EXISTS absent MODIFY name VARCHAR(120) COMMENT 'modified';
         ALTER TABLE IF EXISTS absent CHANGE name pen_name VARCHAR(120) COMMENT 'changed';",
    );
    assert_eq!(db.tables().count(), 1);
    assert_eq!(column_doc(&db, "authors", "name"), Some("Shown on the cover"));
}
