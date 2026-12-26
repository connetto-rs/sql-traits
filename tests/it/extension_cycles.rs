//! Tests that the walks over extended tables end on tables extending each
//! other, which PostgreSQL accepts once an `ALTER TABLE` adds the key closing
//! the cycle.

use sql_traits::{errors::Error, prelude::*};
use sqlparser::dialect::PostgreSqlDialect;

use crate::support::table_lookup::table;

const SCHEMA: &str = "
CREATE TABLE a (id INT PRIMARY KEY);
CREATE TABLE b (id INT PRIMARY KEY REFERENCES a (id));
ALTER TABLE a ADD FOREIGN KEY (id) REFERENCES b (id) DEFERRABLE INITIALLY DEFERRED;
CREATE TABLE top (id INT PRIMARY KEY);
CREATE TABLE left_ring (id INT PRIMARY KEY);
CREATE TABLE right_ring (id INT PRIMARY KEY REFERENCES left_ring (id));
ALTER TABLE left_ring ADD FOREIGN KEY (id) REFERENCES right_ring (id) DEFERRABLE INITIALLY DEFERRED;
ALTER TABLE left_ring ADD FOREIGN KEY (id) REFERENCES top (id);
CREATE TABLE below (id INT PRIMARY KEY REFERENCES right_ring (id));
";

type Table = <ParserDB as DatabaseLike>::Table;

fn names<'db>(tables: impl IntoIterator<Item = &'db Table>) -> Vec<&'db str> {
    tables.into_iter().map(TableLike::table_name).collect()
}

#[test]
fn ancestors_through_a_cycle_leave_out_the_table_itself() -> Result<(), Error> {
    let database = ParserDB::parse(&PostgreSqlDialect {}, SCHEMA)?;
    for (name, expected) in [
        ("a", &["b"][..]),
        ("b", &["a"]),
        ("left_ring", &["right_ring", "top"]),
        ("right_ring", &["left_ring", "top"]),
        ("below", &["left_ring", "right_ring", "top"]),
    ] {
        let ancestors = table(&database, None, name).ancestral_extended_tables(&database)?;
        assert_eq!(names(ancestors), expected, "{name}");
    }
    Ok(())
}

#[test]
fn cycle_members_descend_from_each_other_and_not_from_themselves() -> Result<(), Error> {
    let database = ParserDB::parse(&PostgreSqlDialect {}, SCHEMA)?;
    let [a, b] = ["a", "b"].map(|name| table(&database, None, name));
    assert!(a.is_descendant_of(&database, b)?);
    assert!(b.is_descendant_of(&database, a)?);
    assert!(!a.is_descendant_of(&database, a)?);
    assert_eq!(names(a.extending_tables(&database)?), ["b"]);
    Ok(())
}

#[test]
fn the_root_is_the_table_a_cycle_leads_out_to() -> Result<(), Error> {
    let database = ParserDB::parse(&PostgreSqlDialect {}, SCHEMA)?;
    for (name, expected) in [
        ("a", None),
        ("top", None),
        ("left_ring", Some("top")),
        ("right_ring", Some("top")),
        ("below", Some("top")),
    ] {
        let root = table(&database, None, name).extension_root_table(&database)?;
        assert_eq!(root.map(TableLike::table_name), expected, "{name}");
    }
    Ok(())
}

#[test]
fn an_extension_key_leads_to_the_tables_descended_from() -> Result<(), Error> {
    let database = ParserDB::parse(&PostgreSqlDialect {}, SCHEMA)?;
    for host in database.tables() {
        for target in database.tables() {
            assert_eq!(
                host.extension_foreign_key_to(&database, target)?.is_some(),
                host.is_descendant_of(&database, target)?,
                "{} to {}",
                host.table_name(),
                target.table_name()
            );
        }
    }
    Ok(())
}

#[test]
fn a_common_ancestor_is_searched_past_a_cycle() -> Result<(), Error> {
    let database = ParserDB::parse(&PostgreSqlDialect {}, SCHEMA)?;
    for (name, other, expected) in [
        ("a", "b", Some("a")),
        ("a", "top", None),
        ("left_ring", "a", None),
        ("below", "left_ring", Some("right_ring")),
        ("below", "top", Some("top")),
    ] {
        let others = [table(&database, None, other)];
        let ancestor =
            table(&database, None, name).most_recent_common_ancestor(&database, &others)?;
        assert_eq!(ancestor.map(TableLike::table_name), expected, "{name} and {other}");
    }
    Ok(())
}
