//! Tests that an `IN`, `ANY`, `SOME` or `ALL` comparison over a subquery is
//! refused where PostgreSQL 18 refuses it, when the subquery outputs more or
//! fewer columns than the tested row has fields, or when the operator takes
//! no tested field and the output column it meets or returns no `boolean`.
#![expect(clippy::expect_used, clippy::panic, reason = "a test fails loudly on a broken premise")]

use sql_traits::{
    errors::{Error, Unresolved},
    prelude::*,
};
use sqlparser::dialect::PostgreSqlDialect;

fn parse(sql: &str) -> Result<ParserDB, Error> {
    ParseOptions::default()
        .with_access_resolution(AccessResolution::OpenWorld)
        .parse::<PostgreSqlDialect>(sql)
}

/// The policy on `teams` testing `tested IN (SELECT projection FROM members
/// WHERE ...)`.
fn policy(tested: &str, projection: &str) -> String {
    format!(
        "CREATE TABLE teams(id UUID PRIMARY KEY, name TEXT);
         CREATE TABLE members(id UUID PRIMARY KEY, team_id UUID REFERENCES teams(id), user_id TEXT);
         ALTER TABLE teams ENABLE ROW LEVEL SECURITY;
         CREATE POLICY teams_members ON teams FOR SELECT USING (
             {tested} IN (
                 SELECT {projection}
                 FROM members
                 WHERE user_id = current_setting('app.user_id', true)
             )
         );"
    )
}

/// The SQLSTATE and message PostgreSQL refuses `sql` with.
#[track_caller]
fn refusal(sql: &str) -> (String, String) {
    let error = parse(sql).expect_err(sql);
    let refused = error.postgres_error().unwrap_or_else(|| panic!("{sql}\nunmapped {error:?}"));
    (refused.sqlstate().to_string(), refused.message().to_string())
}

#[test]
fn an_output_no_equality_takes_is_refused() {
    assert_eq!(
        refusal(&policy("id", "team_id || ''")),
        ("42883".into(), "operator does not exist: uuid = text".into())
    );
    assert_eq!(
        refusal(&policy("id", "row_number() OVER (ORDER BY team_id)")),
        ("42883".into(), "operator does not exist: uuid = bigint".into())
    );
    assert!(matches!(
        parse(&policy("id", "team_id || ''")),
        Err(Error::UnresolvedOperator { operator_name, reason: Unresolved::DoesNotExist, .. })
            if &*operator_name == "="
    ));
}

#[test]
fn an_output_wider_than_the_tested_value_is_refused() {
    assert_eq!(
        refusal(&policy("id", "*")),
        ("42601".into(), "subquery has too many columns".into())
    );
    assert_eq!(
        refusal(&policy("(id, name)", "team_id, user_id, id")),
        ("42601".into(), "subquery has too many columns".into())
    );
    assert_eq!(
        refusal(&policy("ROW()", "team_id")),
        ("42601".into(), "subquery has too many columns".into())
    );
}

#[test]
fn an_output_narrower_than_the_tested_row_is_refused() {
    // An explicit `ROW(...)` splits into its fields as a parenthesized list
    // does.
    for tested in ["(id, name)", "ROW(id, name)"] {
        assert_eq!(
            refusal(&policy(tested, "team_id")),
            ("42601".into(), "subquery has too few columns".into()),
            "{tested}"
        );
    }
}

#[test]
fn a_row_field_no_equality_takes_is_refused() {
    assert_eq!(
        refusal(&policy("(id, name)", "team_id, id")),
        ("42883".into(), "operator does not exist: text = uuid".into())
    );
}

#[test]
fn a_negated_membership_is_refused_alike() {
    let sql = policy("id", "team_id || ''").replace(" IN (", " NOT IN (");
    assert_eq!(refusal(&sql), ("42883".into(), "operator does not exist: uuid = text".into()));
}

#[test]
fn a_view_membership_is_refused() {
    assert_eq!(
        refusal(
            "CREATE TABLE a(id UUID, n INT4);
             CREATE VIEW v AS SELECT id FROM a WHERE id IN (SELECT id, n FROM a);"
        ),
        ("42601".into(), "subquery has too many columns".into())
    );
}

#[test]
fn a_well_formed_membership_parses() {
    for (tested, projection) in [
        ("id", "team_id"),
        ("id", "members.team_id"),
        ("(id, name)", "team_id, user_id"),
        ("ROW(id, name)", "team_id, user_id"),
        // A correlated reference reads the tested row's own column.
        ("name", "user_id || teams.name"),
        ("id", "teams.id"),
        // An untyped literal output is `text`, and `text` meets `text`.
        ("name", "'x'"),
        // `int4` meets `int8` through the cross-type `=`.
        ("length(name)", "row_number() OVER (ORDER BY team_id)"),
    ] {
        let sql = policy(tested, projection);
        parse(&sql).unwrap_or_else(|error| panic!("{sql}\n{error}"));
    }
    parse(
        "CREATE TABLE a(id UUID); CREATE VIEW v AS SELECT id FROM a WHERE id IN (SELECT * FROM a);",
    )
    .expect("`*` expands to the one column `id`");
}

const A: &str = "CREATE TABLE a(i INT4, t TEXT, arr INT4[]);";

/// `op ANY|SOME|ALL` and `[NOT] [I]LIKE ANY` over a subquery compare with
/// its rows as `IN` does, even inside further parentheses, while over an
/// array they compare with its elements.
#[test]
fn a_quantified_subquery_is_checked_as_a_membership() {
    for (view, sqlstate, message) in [
        ("i = ANY (SELECT arr FROM a)", "42883", "operator does not exist: integer = integer[]"),
        ("i = ANY ((SELECT arr FROM a))", "42883", "operator does not exist: integer = integer[]"),
        ("i < ALL (SELECT i, i FROM a)", "42601", "subquery has too many columns"),
        ("(i, i) = SOME (SELECT i FROM a)", "42601", "subquery has too few columns"),
        ("t LIKE ANY (SELECT i FROM a)", "42883", "operator does not exist: text ~~ integer"),
    ] {
        let sql = format!("{A} CREATE VIEW v AS SELECT {view} AS x FROM a;");
        assert_eq!(refusal(&sql), (sqlstate.into(), message.into()), "{view}");
    }
    for view in [
        "i = ANY (arr)",
        "i = ANY (SELECT i FROM a)",
        "(i, t) = ANY (SELECT i, t FROM a)",
        "t LIKE ANY (SELECT t FROM a)",
        "t NOT ILIKE ANY (SELECT t FROM a)",
        "i <> ALL (SELECT i FROM a)",
        "(i, t) NOT IN (SELECT i, t FROM a)",
        "i IN (SELECT 1 UNION SELECT 2)",
        "i IN (WITH c AS (SELECT i FROM a) SELECT i FROM c)",
    ] {
        let sql = format!("{A} CREATE VIEW v AS SELECT {view} AS x FROM a;");
        parse(&sql).unwrap_or_else(|error| panic!("{sql}\n{error}"));
    }
}

/// The operator a subquery comparison applies must return `boolean`.
#[test]
fn a_comparison_returning_no_boolean_is_refused() {
    let sql = format!(
        "{A} CREATE FUNCTION f(int4, int4) RETURNS int4 LANGUAGE sql AS 'SELECT 1';
         CREATE OPERATOR ~~ (LEFTARG = int4, RIGHTARG = int4, FUNCTION = f);
         CREATE VIEW v AS SELECT i ~~ ANY (SELECT i FROM a) AS x FROM a;"
    );
    assert_eq!(
        refusal(&sql),
        (
            "42804".into(),
            "row comparison operator must yield type boolean, not type integer".into()
        )
    );
}

/// PostgreSQL types the subquery before the comparison over it, so a
/// refusal inside the subquery is the one reported.
#[test]
fn the_subquery_is_typed_before_the_comparison() {
    for projection in ["1", "t, t"] {
        let sql = format!(
            "{A} CREATE VIEW v AS SELECT i IN (SELECT {projection} FROM a WHERE t > 0) AS x FROM a;"
        );
        assert_eq!(
            refusal(&sql),
            ("42883".into(), "operator does not exist: text > integer".into()),
            "{projection}"
        );
    }
}
