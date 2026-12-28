//! What resolving a call costs in the parameters of the functions it may run.
//!
//! A database keeps the types a function declares once a call has read them,
//! so a later call parses none of them again. Parsing a type allocates, so
//! these tests count allocations.
#![cfg(not(coverage))]
#![expect(clippy::expect_used, clippy::panic, reason = "a test fails loudly on a broken premise")]

use sql_traits::prelude::*;
use sqlparser::{
    ast::{Expr, Function},
    dialect::PostgreSqlDialect,
    parser::Parser,
};

use crate::support::counting_allocator::allocations_of;

/// The call `expression` writes.
fn call(expression: &str) -> Function {
    let parsed = Parser::new(&PostgreSqlDialect {})
        .try_with_sql(expression)
        .and_then(|mut parser| parser.parse_expr())
        .expect("expression parses");
    let Expr::Function(call) = parsed else { panic!("not a call") };
    call
}

/// How many allocations a repeated call of `name` over `arguments`
/// arguments of unknown types takes in `database`.
fn repeated(database: &ParserDB, name: &str, arguments: usize) -> usize {
    let call = call(&format!("{name}({})", vec!["x"; arguments].join(", ")));
    let types = vec![None; arguments];
    let resolve = || {
        database
            .call_result_type_name(&call, &types, IdentifierCase::AsWritten)
            .expect("call resolves")
    };
    assert!(resolve().is_some(), "{name} answers its result type");
    allocations_of(resolve)
}

#[test]
fn a_repeated_call_parses_no_declared_parameter_type() {
    let wide = vec!["TIMESTAMP WITH TIME ZONE"; 16].join(", ");
    let database = ParserDB::parse(
        &PostgreSqlDialect {},
        &format!(
            "CREATE FUNCTION bare() RETURNS INT LANGUAGE sql AS 'SELECT 1';
             CREATE FUNCTION wide({wide}) RETURNS INT LANGUAGE sql AS 'SELECT 1';"
        ),
    )
    .expect("schema parses");
    let (bare, wide) = (repeated(&database, "bare", 0), repeated(&database, "wide", 16));
    // The lists of a call grow by doubling, and a parse allocates per type.
    assert!(wide < bare + 16, "16 parameters took {wide} allocations and none took {bare}");
}

#[test]
fn a_call_parses_no_builtin_type_its_caller_names() {
    let parameters = vec!["TIMESTAMP WITH TIME ZONE"; 16].join(", ");
    let database = ParserDB::parse(
        &PostgreSqlDialect {},
        &format!("CREATE FUNCTION wide({parameters}) RETURNS INT LANGUAGE sql AS 'SELECT 1';"),
    )
    .expect("schema parses");
    let call = call(&format!("wide({})", vec!["x"; 16].join(", ")));
    let resolved = |given: Option<&str>| {
        let types = vec![given; 16];
        let resolve = || {
            database
                .call_result_type_name(&call, &types, IdentifierCase::AsWritten)
                .expect("call resolves")
        };
        assert!(resolve().is_some(), "wide answers its result type for {given:?}");
        allocations_of(resolve)
    };
    let untyped = resolved(None);
    for given in ["timestamp with time zone", "TIMESTAMPTZ"] {
        let typed = resolved(Some(given));
        assert!(typed < untyped + 16, "16 of {given} took {typed} allocations, not {untyped}");
    }
}

#[test]
fn a_repeated_builtin_call_costs_no_more_than_a_declared_one() {
    let database = ParserDB::parse(
        &PostgreSqlDialect {},
        "CREATE FUNCTION declared(INT, INT, INT, INT, INT, DOUBLE PRECISION)
         RETURNS TIMESTAMP WITHOUT TIME ZONE LANGUAGE sql AS 'SELECT now()::timestamp';",
    )
    .expect("schema parses");
    let builtin = repeated(&database, "make_timestamp", 6);
    let declared = repeated(&database, "declared", 6);
    assert!(builtin <= declared, "the builtin took {builtin} allocations, not {declared}");
}
