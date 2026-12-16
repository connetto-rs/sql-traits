//! The body each function parses to, which a database parses once for every
//! reader asking about a function it holds.
#![allow(clippy::expect_used, clippy::panic)]

use core::ptr;

use sql_traits::{errors::LookupError, prelude::*};
use sqlparser::{ast::CreateFunction, dialect::PostgreSqlDialect};

fn postgres(sql: &str) -> ParserDB<PostgreSqlDialect> {
    ParserDB::<PostgreSqlDialect>::parse(sql).expect("schema parses")
}

fn function<'db>(
    database: &'db ParserDB<PostgreSqlDialect>,
    name: &str,
) -> &'db Node<CreateFunction, PostgreSqlDialect> {
    database
        .function_by_target(TargetName::new(name, false), IdentifierCase::AsWritten)
        .expect("unambiguous lookup")
        .expect("function exists")
}

/// Where the nodes of a body parsed from text live.
fn nodes(body: &ParsedBody<'_>) -> *const () {
    match body {
        ParsedBody::Statements(statements) => statements.as_ptr().cast(),
        ParsedBody::PlPgSql(block) => ptr::from_ref(block.as_ref()).cast(),
        other => panic!("{other:?} is not parsed from text"),
    }
}

#[test]
fn a_held_body_is_parsed_once() {
    let database = postgres(
        "CREATE FUNCTION one() RETURNS INT LANGUAGE sql AS 'SELECT 1';
         CREATE FUNCTION two() RETURNS INT LANGUAGE plpgsql AS $$BEGIN RETURN 2; END$$;",
    );
    for name in ["one", "two"] {
        let function = function(&database, name);
        let first = function.parsed_body(&database).expect("body parses");
        let second = function.parsed_body(&database).expect("body parses");
        assert_eq!(nodes(&first), nodes(&second), "{name}");
    }
}

#[test]
fn a_node_the_database_does_not_hold_parses_its_own_body() {
    let database = postgres("CREATE FUNCTION one() RETURNS INT LANGUAGE sql AS 'SELECT 1';");
    let held = function(&database, "one");
    let other = postgres("CREATE FUNCTION one() RETURNS INT LANGUAGE sql AS 'SELECT 2';");
    let stray = function(&other, "one");
    let ParsedBody::Statements(statements) = stray.parsed_body(&database).expect("body parses")
    else {
        panic!("an SQL body parses into statements");
    };
    assert_eq!(statements[0].to_string(), "SELECT 2");
    assert_ne!(held.parsed_body(&database), stray.parsed_body(&database));
}

#[test]
fn an_unparsable_body_fails_every_reader_alike() {
    let database = postgres("CREATE FUNCTION broken() RETURNS INT LANGUAGE sql AS 'SELEC 1';");
    let broken = function(&database, "broken");
    let Err(LookupError::FunctionBodyUnparsable { function, reason }) =
        broken.parsed_body(&database)
    else {
        panic!("the body does not parse");
    };
    assert_eq!(function, "broken");
    assert_eq!(
        broken.referenced_tables(&database).map(|_| ()),
        Err(LookupError::FunctionBodyUnparsable { function, reason })
    );
}

#[test]
fn functions_named_reaches_every_schema_and_overload_by_folded_name() {
    let database = postgres(
        "CREATE SCHEMA app;
         CREATE FUNCTION app.\"Twice\"(a INT) RETURNS INT LANGUAGE sql AS 'SELECT a * 2';
         CREATE FUNCTION twice(a INT) RETURNS INT LANGUAGE sql AS 'SELECT a * 2';
         CREATE FUNCTION twice(a INT, b INT) RETURNS INT LANGUAGE sql AS 'SELECT a * b';
         CREATE FUNCTION thrice(a INT) RETURNS INT LANGUAGE sql AS 'SELECT a * 3';",
    );
    for name in ["twice", "TWICE", "Twice"] {
        let found: Vec<_> = database
            .functions_named(name)
            .map(|function| {
                let schema = function.target_name().schema().unwrap_or("public").to_owned();
                (schema, function.name(), function.args.as_ref().map_or(0, Vec::len))
            })
            .collect();
        assert_eq!(
            found,
            [
                ("app".to_owned(), "Twice", 1),
                ("public".to_owned(), "twice", 1),
                ("public".to_owned(), "twice", 2)
            ],
            "{name}"
        );
    }
    assert_eq!(database.functions_named("absent").count(), 0);
}
