//! Tests that a column type answers whether PostgreSQL hashes its `=`. Every
//! expected `Some` was measured on PostgreSQL 18.7 by whether the plan of
//! `NOT IN (subquery)` over a column of the type holds a hashed subplan.
#![allow(clippy::expect_used)]

use sql_traits::prelude::*;
use sqlparser::dialect::{MySqlDialect, PostgreSqlDialect};

/// Asserts the answer of each column of `t`, declared with the type each
/// case names, after `preamble`.
fn assert_hashes(preamble: &str, cases: &[(&str, Option<bool>)]) {
    let columns: Vec<String> = cases
        .iter()
        .enumerate()
        .map(|(index, (declared, _))| format!("c{index} {declared}"))
        .collect();
    let database = ParserDB::parse(
        &PostgreSqlDialect {},
        &format!("{preamble} CREATE TABLE t ({});", columns.join(", ")),
    )
    .expect("schema builds");
    let table = database
        .table_by_target(TargetName::new("t", false), IdentifierCase::AsWritten)
        .expect("unambiguous lookup")
        .expect("t is declared");
    for (index, (declared, expected)) in cases.iter().enumerate() {
        let column = table
            .column(&format!("c{index}"), &database, IdentifierCase::AsWritten)
            .expect("t is in this database")
            .expect("column is declared");
        assert_eq!(column.data_type(&database).hashes_equality(&database), *expected, "{declared}");
    }
}

/// A built-in answers as PostgreSQL's catalog does, whatever its modifier
/// and through its arrays and ranges.
#[test]
fn a_builtin_answers_through_arrays_and_modifiers() {
    assert_hashes(
        "",
        &[
            ("INT", Some(true)),
            ("NUMERIC(10, 2)", Some(true)),
            ("VARCHAR(5)", Some(true)),
            ("TEXT[]", Some(true)),
            ("INT[][]", Some(true)),
            ("JSONB", Some(true)),
            ("INT4RANGE", Some(true)),
            ("INT4RANGE[]", Some(true)),
            ("MONEY", Some(false)),
            ("pg_catalog.money", Some(false)),
            ("MONEY[]", Some(false)),
            ("BIT(3)", Some(false)),
            ("BIT VARYING(4)", Some(false)),
            ("VARBIT", Some(false)),
            ("TSVECTOR", Some(false)),
            ("JSON[]", Some(false)),
            ("POINT[]", Some(false)),
        ],
    );
}

/// A domain answers as its base, an enumeration hashes, a range answers as
/// its subtype and a composite hashes only when every field does.
#[test]
fn a_declared_type_answers_through_its_parts() {
    assert_hashes(
        "CREATE TYPE mood AS ENUM ('a', 'b');
         CREATE DOMAIN qty AS INT;
         CREATE DOMAIN cash AS MONEY;
         CREATE DOMAIN cashes AS MONEY[];
         CREATE TYPE plain AS (amount INT, label TEXT);
         CREATE TYPE pricey AS (amount MONEY);
         CREATE TYPE with_json AS (doc JSON);
         CREATE TYPE nested AS (inner_value pricey);
         CREATE TYPE qtyrange AS RANGE (subtype = qty);
         CREATE TYPE moneyrange AS RANGE (subtype = MONEY);
         CREATE TYPE bitrange AS RANGE (subtype = BIT);",
        &[
            ("mood", Some(true)),
            ("mood[]", Some(true)),
            ("qty", Some(true)),
            ("qty[]", Some(true)),
            ("cash", Some(false)),
            ("cash[]", Some(false)),
            ("cashes", Some(false)),
            ("plain", Some(true)),
            ("plain[]", Some(true)),
            ("pricey", Some(false)),
            ("pricey[]", Some(false)),
            ("with_json", Some(false)),
            ("nested", Some(false)),
            ("qtyrange", Some(true)),
            ("moneyrange", Some(false)),
            ("moneymultirange", Some(false)),
            ("bitrange", Some(false)),
        ],
    );
}

/// A type nothing in the schema declares answers `None`, and so does a
/// composite holding one, unless another field already refuses hashing.
#[test]
fn an_undeclared_type_is_unknown() {
    assert_hashes(
        "CREATE TYPE shaped AS (shape box2d);
         CREATE TYPE priced_shape AS (shape box2d, amount MONEY);",
        &[("box2d", None), ("box2d[]", None), ("shaped", None), ("priced_shape", Some(false))],
    );
}

/// A composite a schema makes hold itself, which PostgreSQL refuses, still
/// answers from its other fields.
#[test]
fn a_composite_holding_itself_answers_from_its_other_fields() {
    assert_hashes(
        "CREATE TYPE priced_loop AS (inner_value priced_loop, amount MONEY);
         CREATE TYPE counted_loop AS (inner_value counted_loop, amount INT);",
        &[("priced_loop", Some(false)), ("counted_loop", Some(true))],
    );
}

/// Only PostgreSQL hashes `=` this way.
#[test]
fn another_dialect_is_unknown() {
    let database =
        ParserDB::parse(&MySqlDialect {}, "CREATE TABLE t (n INT);").expect("schema builds");
    let column = database
        .table_by_target(TargetName::new("t", false), IdentifierCase::AsWritten)
        .expect("unambiguous lookup")
        .expect("t is declared")
        .column("n", &database, IdentifierCase::AsWritten)
        .expect("t is in this database")
        .expect("column is declared");
    assert_eq!(column.data_type(&database).hashes_equality(&database), None);
}
