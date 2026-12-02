//! Tests that an `op ANY|SOME|ALL (array)` comparison and an `[NOT] IN`
//! list are refused where PostgreSQL 18 refuses them, when an operator they
//! apply returns no `boolean`.
#![expect(clippy::expect_used, clippy::panic, reason = "a test fails loudly on a broken premise")]

use sql_traits::{errors::Error, prelude::*};
use sqlparser::dialect::PostgreSqlDialect;

const SCHEMA: &str = "CREATE TABLE a(i INT4, t TEXT, arr INT4[]);
     CREATE FUNCTION f(int4, int4) RETURNS int4 LANGUAGE sql AS 'SELECT 1';
     CREATE OPERATOR ~~ (LEFTARG = int4, RIGHTARG = int4, FUNCTION = f);
     CREATE FUNCTION g(int4, bool) RETURNS int4 LANGUAGE sql AS 'SELECT 1';
     CREATE OPERATOR = (LEFTARG = int4, RIGHTARG = bool, FUNCTION = g);
     CREATE FUNCTION k(int4, bool) RETURNS text LANGUAGE sql AS 'SELECT 1';
     CREATE OPERATOR <> (LEFTARG = int4, RIGHTARG = bool, FUNCTION = k);
     CREATE TYPE c AS (x INT4);
     CREATE TABLE b(v c, w c);
     CREATE FUNCTION h(c, c) RETURNS int4 LANGUAGE sql AS 'SELECT 1';
     CREATE OPERATOR = (LEFTARG = c, RIGHTARG = c, FUNCTION = h);";

fn parse(sql: &str) -> Result<ParserDB, Error> {
    ParseOptions::default()
        .with_access_resolution(AccessResolution::OpenWorld)
        .parse::<PostgreSqlDialect>(sql)
}

fn view(expression: &str) -> String {
    let table = if expression.starts_with('v') { "b" } else { "a" };
    format!("{SCHEMA} CREATE VIEW q AS SELECT {expression} AS x FROM {table};")
}

/// The SQLSTATE and message PostgreSQL refuses `sql` with.
#[track_caller]
fn refusal(sql: &str) -> (String, String) {
    let error = parse(sql).expect_err(sql);
    let refused = error.postgres_error().unwrap_or_else(|| panic!("{sql}\nunmapped {error:?}"));
    (refused.sqlstate().to_string(), refused.message().to_string())
}

fn array_refusal() -> (String, String) {
    ("42809".into(), "op ANY/ALL (array) requires operator to yield boolean".into())
}

fn in_refusal(result_type: &str) -> (String, String) {
    ("42804".into(), format!("argument of IN must be type boolean, not type {result_type}"))
}

#[test]
fn a_built_in_operator_returning_no_boolean_over_an_array_is_refused() {
    for expression in [
        "i + ANY (arr)",
        "i + ALL (ARRAY[1])",
        "t || SOME (ARRAY['x'])",
        "i # ANY (arr)",
        "i + ANY (NULL)",
    ] {
        assert_eq!(refusal(&view(expression)), array_refusal(), "{expression}");
    }
    assert!(matches!(parse(&view("i + ANY (arr)")), Err(Error::NonBooleanArrayComparison)));
}

/// PostgreSQL collapses two or more `IN` elements holding no column of the
/// query into one array when they share a type with the tested value.
#[test]
fn a_created_operator_returning_no_boolean_over_an_array_is_refused() {
    for expression in [
        "i ~~ ANY (arr)",
        "i ~~ ALL (ARRAY[1, 2])",
        "i = ANY (ARRAY[true])",
        "v = ANY (ARRAY[w])",
        "v IN (ROW(1)::c, ROW(2)::c)",
    ] {
        assert_eq!(refusal(&view(expression)), array_refusal(), "{expression}");
    }
}

/// PostgreSQL compares every `IN` element it does not collapse on its own
/// and requires each comparison to return `boolean`.
#[test]
fn an_in_list_element_compared_to_no_boolean_is_refused() {
    for (expression, result_type) in [
        ("i IN (true, false)", "integer"),
        ("i IN (true)", "integer"),
        ("i IN (true, i > 0)", "integer"),
        ("i NOT IN (true, false)", "text"),
        ("v IN (w, w)", "integer"),
        ("v IN (ROW(1)::c, w)", "integer"),
        ("i IN (1, true)", "integer"),
    ] {
        assert_eq!(refusal(&view(expression)), in_refusal(result_type), "{expression}");
    }
    assert!(matches!(
        parse(&view("i IN (true)")),
        Err(Error::NonBooleanInComparison { result_type }) if &*result_type == "integer"
    ));
}

/// PostgreSQL builds the collapsed array comparison first and then compares
/// the remaining elements in written order, refusing the first that fails.
#[test]
fn in_list_refusals_follow_postgres_order() {
    assert_eq!(refusal(&view("v IN (w, ROW(1)::c, ROW(2)::c)")), array_refusal());
    assert_eq!(refusal(&view("i IN (true, 'x'::text)")), in_refusal("integer"));
    assert_eq!(
        refusal(&view("i IN ('x'::text, true)")),
        ("42883".into(), "operator does not exist: integer = text".into())
    );
}

#[test]
fn stored_expressions_are_refused_alike() {
    for (sql, refused) in [
        ("CREATE TABLE z(i INT4 CHECK (i + ANY (ARRAY[1])));".to_owned(), array_refusal()),
        (format!("{SCHEMA} CREATE TABLE z(i INT4 CHECK (i IN (true)));"), in_refusal("integer")),
        (
            format!(
                "{SCHEMA} ALTER TABLE a ENABLE ROW LEVEL SECURITY;
                 CREATE POLICY p ON a USING (i ~~ ALL (arr));"
            ),
            array_refusal(),
        ),
        (
            format!(
                "{SCHEMA} ALTER TABLE a ENABLE ROW LEVEL SECURITY;
                 CREATE POLICY p ON a USING (i IN (true, false));"
            ),
            in_refusal("integer"),
        ),
    ] {
        assert_eq!(refusal(&sql), refused, "{sql}");
    }
}

/// PostgreSQL resolves the operator before it tests what the operator
/// returns, and refuses a non-boolean comparison over a subquery as a row
/// comparison.
#[test]
fn other_refusals_come_first_or_stay_their_own() {
    assert_eq!(
        refusal(&view("i + ANY (ARRAY['x'])")),
        ("42883".into(), "operator does not exist: integer + text".into())
    );
    assert_eq!(
        refusal(&view("i + ANY (SELECT i FROM a)")),
        (
            "42804".into(),
            "row comparison operator must yield type boolean, not type integer".into()
        )
    );
}

#[test]
fn an_operator_returning_boolean_is_accepted() {
    for expression in [
        "i <> ALL (ARRAY[1])",
        "i OPERATOR(pg_catalog.=) ANY (arr)",
        "i OPERATOR(pg_catalog.<) ALL (ARRAY[1, 2])",
        "t ^@ ANY (ARRAY['a'])",
        "t LIKE ANY (ARRAY['a'])",
        "v NOT IN (ROW(1)::c, ROW(2)::c)",
        "v NOT IN (w, w)",
        "v = w",
        "i IN (1, 2)",
        "i IN (i, 1)",
        "i + 1",
    ] {
        let sql = view(expression);
        parse(&sql).unwrap_or_else(|error| panic!("{sql}\n{error}"));
    }
}
