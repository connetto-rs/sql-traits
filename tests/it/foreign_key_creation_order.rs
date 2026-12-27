//! Tests that foreign keys answer the order they were created in, the one
//! PostgreSQL's constraint identifiers give and its referential actions follow.

use sql_traits::{
    errors::{Error, LookupError},
    prelude::*,
};
use sqlparser::dialect::PostgreSqlDialect;

const SCHEMA: &str = "
CREATE TABLE p (id INT PRIMARY KEY, u INT UNIQUE);
CREATE TABLE z (a INT REFERENCES p);
CREATE TABLE m (
    a INT CONSTRAINT mt REFERENCES p,
    b INT,
    CONSTRAINT ma FOREIGN KEY (b) REFERENCES p,
    c INT CONSTRAINT mc REFERENCES p (u)
);
CREATE TABLE b (a INT REFERENCES p);
";

/// The names of the foreign keys of the schema once `changes` ran, oldest
/// first.
fn created(changes: &str) -> Result<Vec<String>, Error> {
    let database = ParserDB::parse(&PostgreSqlDialect {}, &format!("{SCHEMA}{changes}"))?;
    let mut keys = Vec::new();
    for table in database.tables() {
        for key in table.foreign_keys(&database)? {
            let name = key.constraint_name(&database)?.unwrap_or_default();
            keys.push((key.creation_order(&database)?, name.into_owned()));
        }
    }
    keys.sort();
    Ok(keys.into_iter().map(|(_, name)| name).collect())
}

#[test]
fn keys_follow_the_statements_and_the_order_each_writes_them() -> Result<(), Error> {
    assert_eq!(created("")?, ["z_a_fkey", "mt", "ma", "mc", "b_a_fkey"]);
    Ok(())
}

#[test]
fn a_key_added_later_comes_after_those_of_other_tables() -> Result<(), Error> {
    let changes = "ALTER TABLE b ADD CONSTRAINT b2 FOREIGN KEY (a) REFERENCES p;
        ALTER TABLE z ADD CONSTRAINT a2 FOREIGN KEY (a) REFERENCES p;";
    assert_eq!(created(changes)?, ["z_a_fkey", "mt", "ma", "mc", "b_a_fkey", "b2", "a2"]);
    Ok(())
}

#[test]
fn renames_and_unrelated_changes_keep_the_order() -> Result<(), Error> {
    let changes = "ALTER TABLE z ADD COLUMN d INT;
        ALTER TABLE z DROP COLUMN d;
        ALTER TABLE z RENAME TO zz;
        ALTER TABLE p RENAME TO pp;
        ALTER TABLE pp RENAME COLUMN id TO key;
        ALTER TABLE zz RENAME CONSTRAINT z_a_fkey TO last;";
    assert_eq!(created(changes)?, ["last", "mt", "ma", "mc", "b_a_fkey"]);
    Ok(())
}

#[test]
fn a_key_dropped_and_added_again_comes_last() -> Result<(), Error> {
    let changes = "ALTER TABLE m DROP CONSTRAINT mt;
        ALTER TABLE m ADD CONSTRAINT mt FOREIGN KEY (a) REFERENCES p;";
    assert_eq!(created(changes)?, ["z_a_fkey", "ma", "mc", "b_a_fkey", "mt"]);
    Ok(())
}

#[test]
fn retyping_the_referencing_column_creates_its_keys_again() -> Result<(), Error> {
    let changes = "ALTER TABLE z ADD CONSTRAINT a2 FOREIGN KEY (a) REFERENCES p;
        ALTER TABLE z ALTER COLUMN a TYPE BIGINT;";
    assert_eq!(created(changes)?, ["mt", "ma", "mc", "b_a_fkey", "z_a_fkey", "a2"]);
    Ok(())
}

#[test]
fn retyping_the_referenced_column_creates_the_keys_reading_it_again() -> Result<(), Error> {
    let changes = "ALTER TABLE z ADD CONSTRAINT a2 FOREIGN KEY (a) REFERENCES p;
        ALTER TABLE p ALTER COLUMN u TYPE BIGINT;";
    assert_eq!(created(changes)?, ["z_a_fkey", "mt", "ma", "b_a_fkey", "a2", "mc"]);
    Ok(())
}

#[test]
fn a_key_of_another_database_has_no_place() -> Result<(), Error> {
    let database = ParserDB::parse(&PostgreSqlDialect {}, SCHEMA)?;
    let other = ParserDB::parse(&PostgreSqlDialect {}, "CREATE TABLE p (id INT PRIMARY KEY);")?;
    for table in database.tables() {
        for key in table.foreign_keys(&database)? {
            assert!(matches!(
                key.creation_order(&other),
                Err(LookupError::ObjectNotInDatabase { .. })
            ));
        }
    }
    Ok(())
}
