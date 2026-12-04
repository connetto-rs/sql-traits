//! Tests that stored references read back after ingestion compare under
//! the catalog's identifier case.

#![expect(clippy::expect_used, reason = "the fixtures declare every object a test reads")]

use sql_traits::{errors::Error, prelude::*};
use sqlparser::{
    ast::Statement,
    dialect::{PostgreSqlDialect, SQLiteDialect},
    parser::Parser,
};

fn as_written_options() -> ParseOptions {
    ParseOptions::default().with_identifier_case(IdentifierCase::AsWritten)
}

#[test]
fn folded_foreign_key_reaches_quoted_table() -> Result<(), Error> {
    let database = ParseOptions::default()
        .with_identifier_case(IdentifierCase::Folded)
        .parse::<SQLiteDialect>(
        "CREATE TABLE \"T\" (id INT PRIMARY KEY);
             CREATE TABLE child (parent INT REFERENCES t(id));",
    )?;
    let child = database
        .table_by_target(TargetName::new("child", false), IdentifierCase::Folded)?
        .expect("child exists");
    let foreign_key = child.foreign_keys(&database)?.next().expect("foreign key exists");
    assert_eq!(foreign_key.referenced_table(&database)?.table_name(), "T");
    Ok(())
}

#[test]
fn as_written_foreign_key_keeps_quoted_and_unquoted_tables_apart() -> Result<(), Error> {
    let database = as_written_options().parse::<SQLiteDialect>(
        "CREATE TABLE \"T\" (id INT PRIMARY KEY);
         CREATE TABLE t (id INT PRIMARY KEY);
         CREATE TABLE child (parent INT REFERENCES t(id));",
    )?;
    let child = database
        .table_by_target(TargetName::new("child", false), IdentifierCase::AsWritten)?
        .expect("child exists");
    let foreign_key = child.foreign_keys(&database)?.next().expect("foreign key exists");
    assert_eq!(foreign_key.referenced_table(&database)?.table_name(), "t");
    Ok(())
}

#[test]
fn folded_trigger_reaches_quoted_table() -> Result<(), Error> {
    let database = ParseOptions::default()
        .with_identifier_case(IdentifierCase::Folded)
        .parse::<SQLiteDialect>(
        "CREATE TABLE \"T\" (id INT);
             CREATE TRIGGER audit AFTER INSERT ON t BEGIN SELECT 1; END;",
    )?;
    let trigger = database.triggers().next().expect("trigger exists");
    assert!(matches!(
        trigger.relation(&database)?,
        Relation::Table(target) if target.table_name() == "T"
    ));
    let table = database
        .table_by_target(TargetName::new("t", false), IdentifierCase::Folded)?
        .expect("table exists");
    assert_eq!(table.triggers(&database)?.count(), 1);
    Ok(())
}

#[test]
fn as_written_trigger_keeps_quoted_and_unquoted_tables_apart() -> Result<(), Error> {
    let database = as_written_options().parse::<SQLiteDialect>(
        "CREATE TABLE \"T\" (id INT);
         CREATE TABLE t (id INT);
         CREATE TRIGGER audit AFTER INSERT ON t BEGIN SELECT 1; END;",
    )?;
    let trigger = database.triggers().next().expect("trigger exists");
    assert!(matches!(
        trigger.relation(&database)?,
        Relation::Table(target) if target.table_name() == "t"
    ));
    Ok(())
}

#[test]
fn folded_checks_reach_quoted_columns() -> Result<(), Error> {
    for (check, shortest, longest) in [
        ("x <> ''", 1, None),
        ("length(x) < 8", 0, Some(7)),
        ("x IN ('ab', 'cde')", 2, Some(3)),
        ("length(x) < 8 OR length(\"X\") < 12", 0, Some(11)),
        ("x <> '' OR \"X\" <> ''", 1, None),
    ] {
        let database = ParseOptions::default()
            .with_identifier_case(IdentifierCase::Folded)
            .parse::<SQLiteDialect>(&format!(
            "CREATE TABLE t (\"X\" TEXT, CHECK ({check}));"
        ))?;
        let table = database
            .table_by_target(TargetName::new("t", false), IdentifierCase::Folded)?
            .expect("table exists");
        let read = table.check_constraints(&database)?.next().expect("check exists");
        assert_eq!(read.columns(&database)?.next().expect("column exists").column_name(), "X");
        let column = table.columns(&database)?.next().expect("column exists");
        assert_eq!(
            column.text_lengths(&database, CheckedRows::Stored)?,
            Some(TextLengths { shortest, longest }),
            "{check}"
        );
    }
    Ok(())
}

#[test]
fn folded_checks_decide_truth_on_quoted_columns() -> Result<(), Error> {
    let database = ParseOptions::default()
        .with_identifier_case(IdentifierCase::Folded)
        .parse::<SQLiteDialect>(
        "CREATE TABLE t (\"X\" INT NOT NULL, CHECK (x IS NOT NULL), CHECK (x IS NULL));",
    )?;
    let table = database
        .table_by_target(TargetName::new("t", false), IdentifierCase::Folded)?
        .expect("table exists");
    let checks = table.check_constraints(&database)?.collect::<Vec<_>>();
    assert!(checks[0].is_tautology(&database)?);
    assert!(checks[1].is_negation(&database)?);
    Ok(())
}

#[test]
fn as_written_checks_reach_the_written_column() -> Result<(), Error> {
    let database = as_written_options()
        .parse::<SQLiteDialect>("CREATE TABLE t (\"X\" TEXT, CHECK (\"X\" IN ('ab', 'cde')));")?;
    let table = database
        .table_by_target(TargetName::new("t", false), IdentifierCase::AsWritten)?
        .expect("table exists");
    let check = table.check_constraints(&database)?.next().expect("check exists");
    let column = table.columns(&database)?.next().expect("column exists");
    assert_eq!(
        column.text_lengths(&database, CheckedRows::Stored)?,
        Some(TextLengths { shortest: 2, longest: Some(3) })
    );
    assert!(check.column(&database, "x", IdentifierCase::AsWritten)?.is_none());
    Ok(())
}

#[test]
fn dml_targets_take_the_catalog_case() -> Result<(), Error> {
    let folded = ParseOptions::default()
        .with_identifier_case(IdentifierCase::Folded)
        .parse::<SQLiteDialect>("CREATE TABLE \"T\" (id INT);")?;
    let as_written = as_written_options().parse::<SQLiteDialect>("CREATE TABLE \"T\" (id INT);")?;
    for statement in Parser::parse_sql(
        &SQLiteDialect {},
        "INSERT INTO t VALUES (1); UPDATE t SET id = 2; DELETE FROM t;",
    )
    .expect("DML parses")
    {
        let (resolved, missing) = match statement {
            Statement::Insert(insert) => {
                Some((insert.target_table(&folded), insert.target_table(&as_written)))
            }
            Statement::Update(update) => {
                Some((update.target_table(&folded), update.target_table(&as_written)))
            }
            Statement::Delete(delete) => {
                Some((delete.target_table(&folded), delete.target_table(&as_written)))
            }
            _ => None,
        }
        .expect("statement mutates a table");
        assert_eq!(resolved?.table_name(), "T");
        assert!(missing.is_err());
    }
    Ok(())
}

#[test]
fn folded_column_grants_read_back_quoted_columns() -> Result<(), Error> {
    let database = ParseOptions::default()
        .with_identifier_case(IdentifierCase::Folded)
        .parse::<SQLiteDialect>(
        "CREATE TABLE t (\"Body\" TEXT, other TEXT);
             CREATE ROLE reader;
             GRANT SELECT (body) ON t TO reader;",
    )?;
    let table = database
        .table_by_target(TargetName::new("t", false), IdentifierCase::Folded)?
        .expect("table exists");
    let grant = database.column_grants().next().expect("the column grant is stored");
    let granted: Vec<&str> =
        grant.columns(table, &database)?.map(ColumnLike::column_name).collect();
    assert_eq!(granted, ["Body"]);
    Ok(())
}

#[test]
fn folded_grant_targets_are_resolved() -> Result<(), Error> {
    let database = ParseOptions::default()
        .with_identifier_case(IdentifierCase::Folded)
        .parse::<SQLiteDialect>(
        "CREATE TABLE \"T\" (x INT); CREATE ROLE r; GRANT SELECT ON t TO r;",
    )?;
    assert_eq!(database.unresolved_access_references()?.count(), 0);
    Ok(())
}

#[test]
fn as_written_grant_targets_keep_quoted_tables_apart() -> Result<(), Error> {
    let database =
        as_written_options()
            .with_access_resolution(AccessResolution::OpenWorld)
            .parse::<SQLiteDialect>("CREATE TABLE \"T\" (x INT); GRANT SELECT ON t TO PUBLIC;")?;
    assert!(matches!(
        database.unresolved_access_references()?.collect::<Vec<_>>().as_slice(),
        [UnresolvedAccessReference::GrantTable(table)] if table.to_string() == "t"
    ));
    Ok(())
}

#[test]
fn folded_postgres_views_reach_quoted_columns() {
    let parsed = ParseOptions::default()
        .with_identifier_case(IdentifierCase::Folded)
        .parse::<PostgreSqlDialect>(
        "CREATE TABLE t (\"X\" INT); CREATE VIEW v AS SELECT x FROM t;",
    );
    assert!(parsed.is_ok(), "{:?}", parsed.err());
}
