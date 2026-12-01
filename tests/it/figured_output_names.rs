//! Tests that the name PostgreSQL figures for an unaliased select-list entry
//! is spelled as `pg_get_expr` prints it in a sub-select.
#![expect(clippy::panic, reason = "a test fails loudly on a broken premise")]

use sql_traits::utils::{
    figured_output_name, identifier_resolution::stored_identifier, quote_identifier,
};
use sqlparser::{
    ast::{SelectItem, SetExpr},
    dialect::PostgreSqlDialect,
};

use crate::support::query_parsing::query_with;

/// The name figured for the only select-list entry of `sql`.
fn figured(sql: &str) -> Option<(String, bool)> {
    let query = query_with(&PostgreSqlDialect {}, sql);
    let SetExpr::Select(select) = query.body.as_ref() else { panic!("a SELECT body") };
    let [SelectItem::UnnamedExpr(expression)] = select.projection.as_slice() else {
        panic!("one unaliased select-list entry")
    };
    figured_output_name(expression)
}

/// The alias `pg_get_expr` prints after the only select-list entry of `sql`
/// inside a sub-select, `None` for `?column?`, which it leaves unprinted.
fn printed_alias(sql: &str) -> Option<String> {
    let (name, quoted) =
        figured(sql).unwrap_or_else(|| panic!("the output name of `{sql}` is modeled"));
    let stored = stored_identifier(&name, quoted);
    (stored != "?column?").then(|| quote_identifier(&stored))
}

#[test]
fn sub_select_outputs_take_the_alias_postgres_prints() {
    for (sql, alias) in [
        ("SELECT f()", Some("f")),
        ("SELECT authz.Bare_Caller_Id()", Some("bare_caller_id")),
        ("SELECT 'a'::varchar", Some("\"varchar\"")),
        ("SELECT x.\"Weird\"::text FROM t x", Some("\"Weird\"")),
        ("SELECT coalesce(x.name, 'a') FROM t x", Some("\"coalesce\"")),
        ("SELECT CASE WHEN true THEN 'a' END FROM t x", Some("\"case\"")),
        ("SELECT current_user", Some("\"current_user\"")),
        ("SELECT EXISTS (SELECT 1)", Some("\"exists\"")),
        ("SELECT x.id FROM t x", Some("id")),
        ("SELECT x.id + 1 FROM t x", None),
    ] {
        assert_eq!(printed_alias(sql).as_deref(), alias, "{sql}");
    }
}

#[test]
fn an_unmodeled_output_name_is_unknown() {
    assert_eq!(figured("SELECT 'a' IS NORMALIZED"), None);
}

#[test]
fn identifiers_are_quoted_as_postgres_prints_them() {
    for (name, printed) in [
        ("plain_name1", "plain_name1"),
        ("_leading", "_leading"),
        ("Mixed", "\"Mixed\""),
        ("1st", "\"1st\""),
        ("with space", "\"with space\""),
        ("say\"hi", "\"say\"\"hi\""),
        ("user", "\"user\""),
        ("xmltable", "\"xmltable\""),
        ("name", "name"),
    ] {
        assert_eq!(quote_identifier(name), printed, "{name}");
    }
}
