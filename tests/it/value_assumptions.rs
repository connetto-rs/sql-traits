//! What an expression evaluates to where it is written, and under values
//! assumed of a reference or a call.
#![expect(
    clippy::unwrap_used,
    clippy::panic,
    reason = "Tests require parsed fixtures of a known shape."
)]

use sql_traits::{
    errors::{Error, LookupError},
    prelude::*,
};
use sqlparser::{
    ast::{Expr, LimitClause, Query, SelectItem, SetExpr},
    dialect::PostgreSqlDialect,
    parser::Parser,
};
use sqlparser_expr_eval::sql_values::postgres::PgValue;

use crate::support::query_parsing::query_with;

const UNDECIDED: Outcomes = Outcomes { truth: true, falsity: true, null: false };

const fn never_raising(outcomes: Outcomes) -> ExpressionTruth {
    ExpressionTruth { outcomes, raising: Raising::Never }
}

fn expression(sql: &str) -> Expr {
    Parser::new(&PostgreSqlDialect {}).try_with_sql(sql).unwrap().parse_expr().unwrap()
}

fn texts(values: &[&str]) -> Values {
    Values::Listed(values.iter().map(|value| PgValue::Text((*value).to_owned())).collect())
}

/// The condition the `WHERE` of the outer `SELECT` of `query` writes.
fn condition(query: &Query) -> &Expr {
    let SetExpr::Select(select) = query.body.as_ref() else { panic!("a SELECT body") };
    select.selection.as_ref().unwrap()
}

/// The truth of the condition of `sql` over `schema`, with `assumed` holding
/// `values`, and `NULL` too when `null`.
fn assumed_truth(
    schema: &str,
    sql: &str,
    assumed: &str,
    values: &Values,
    null: bool,
) -> Result<ExpressionTruth, Error> {
    let db = ParserDB::parse(&PostgreSqlDialect {}, schema)?;
    let query = query_with(&PostgreSqlDialect {}, sql);
    let context = ExpressionContext::new(&query, &db, IdentifierCase::Folded)?;
    let assumed = expression(assumed);
    let assumption = Assumption::Values { expression: &assumed, values, null };
    Ok(context.truth_under(condition(&query), &[assumption])?)
}

/// The truth of the condition of `sql` over `schema`, assuming nothing.
fn plain_truth(schema: &str, sql: &str) -> Result<ExpressionTruth, Error> {
    let db = ParserDB::parse(&PostgreSqlDialect {}, schema)?;
    let query = query_with(&PostgreSqlDialect {}, sql);
    let context = ExpressionContext::new(&query, &db, IdentifierCase::Folded)?;
    Ok(context.truth_under(condition(&query), &[])?)
}

#[test]
fn an_offset_reads_the_value_its_casts_fold_to() -> Result<(), Error> {
    let db = ParserDB::parse(&PostgreSqlDialect {}, "CREATE TABLE t (x INT);")?;
    for (sql, offset) in [
        ("SELECT x FROM t OFFSET CAST(0 AS bigint)", 0),
        ("SELECT x FROM t OFFSET 0::int8", 0),
        ("SELECT x FROM t OFFSET 1", 1),
    ] {
        let query = query_with(&PostgreSqlDialect {}, sql);
        let Some(LimitClause::LimitOffset { offset: Some(written), .. }) = &query.limit_clause
        else {
            panic!("an OFFSET")
        };
        let context = ExpressionContext::new(&query, &db, IdentifierCase::Folded)?;
        let evaluation = context.evaluation(&written.value, &[])?.unwrap();
        assert_eq!(evaluation.constant(), Some(&PgValue::Integer(offset)), "{sql}");
    }
    Ok(())
}

#[test]
fn assumptions_no_row_meets_leave_no_evaluation() -> Result<(), Error> {
    let db = ParserDB::parse(&PostgreSqlDialect {}, "CREATE TABLE t (x INT);")?;
    let query = query_with(&PostgreSqlDialect {}, "SELECT x FROM t WHERE x > 5 AND x < 3");
    let Expr::BinaryOp { left, right, .. } = condition(&query) else { panic!("an AND") };
    let context = ExpressionContext::new(&query, &db, IdentifierCase::Folded)?;
    let assumptions = [left, right]
        .map(|expression| Assumption::Expression { expression, outcomes: Outcomes::TRUE });
    assert_eq!(context.evaluation(left, &assumptions)?, None);
    Ok(())
}

#[test]
fn a_plpgsql_site_evaluates_what_its_variables_hold() -> Result<(), Error> {
    let db = ParserDB::parse(
        &PostgreSqlDialect {},
        "CREATE FUNCTION run() RETURNS integer LANGUAGE plpgsql AS $$
         DECLARE k integer := 4;
         BEGIN RETURN k + 1; END $$;",
    )?;
    let run = db.function_by_target(TargetName::new("run", false), IdentifierCase::AsWritten)?;
    let body = run.unwrap().plpgsql_sites(&db)?;
    let sites = body.sites()?;
    let returned = sites.iter().find(|site| site.role() == PlPgSqlSiteRole::Expression).unwrap();
    let EmbeddedSql::Expression(query) = returned.sql() else { panic!("RETURN k + 1") };
    let SetExpr::Select(select) = query.body.as_ref() else { panic!("a SELECT") };
    let [SelectItem::UnnamedExpr(sum)] = select.projection.as_slice() else { panic!("k + 1") };
    let evaluation = returned.evaluation(sum, IdentifierCase::Folded)?.unwrap();
    assert_eq!(evaluation.constant(), Some(&PgValue::Integer(5)));
    Ok(())
}

#[test]
fn a_trigger_timing_decides_the_conditions_reading_it() -> Result<(), Error> {
    let db = ParserDB::parse(
        &PostgreSqlDialect {},
        "CREATE FUNCTION timed() RETURNS trigger LANGUAGE plpgsql AS $$
         BEGIN
             IF TG_WHEN = 'AFTER' OR TG_WHEN IN ('INSTEAD OF') THEN RETURN NULL; END IF;
             IF NOT (tg_when <> 'BEFORE') THEN RETURN NEW; END IF;
             RETURN NULL;
         END $$;",
    )?;
    let timed =
        db.function_by_target(TargetName::new("timed", false), IdentifierCase::AsWritten)?;
    let body = timed.unwrap().plpgsql_sites(&db)?;
    let timing = expression("TG_WHEN");
    let before = texts(&["BEFORE"]);
    let assumed = [Assumption::Values { expression: &timing, values: &before, null: false }];
    let mut read = Vec::new();
    for site in body.sites()?.iter().filter(|site| site.role().is_condition()) {
        let EmbeddedSql::Expression(query) = site.sql() else { panic!("a condition") };
        let SetExpr::Select(select) = query.body.as_ref() else { panic!("a SELECT") };
        let [SelectItem::UnnamedExpr(condition)] = select.projection.as_slice() else {
            panic!("one condition")
        };
        let context = site.context(IdentifierCase::Folded)?;
        let unassumed = context.truth_under(condition, &[])?.outcomes;
        let assumed = context.truth_under(condition, &assumed)?.outcomes;
        read.push((condition.to_string(), unassumed == assumed, assumed));
    }
    assert_eq!(
        read,
        [
            ("TG_WHEN = 'AFTER' OR TG_WHEN IN ('INSTEAD OF')".to_owned(), false, Outcomes::FALSE),
            ("NOT (tg_when <> 'BEFORE')".to_owned(), false, Outcomes::TRUE),
        ]
    );
    Ok(())
}

#[test]
fn a_column_assumed_one_label_holds_it_in_every_reading() -> Result<(), Error> {
    let schema = "CREATE TABLE tagged (label TEXT);";
    let sql = "SELECT 1 FROM tagged WHERE label = 'a' AND tagged.label IN ('a', 'b')";
    let any = Outcomes { truth: true, falsity: true, null: true };
    assert_eq!(plain_truth(schema, sql)?.outcomes, any);
    let truth = assumed_truth(schema, sql, "label", &texts(&["a"]), false)?;
    assert_eq!(truth, never_raising(Outcomes::TRUE));
    let truth = assumed_truth(schema, sql, "LABEL", &texts(&["c", "b"]), false)?;
    assert_eq!(truth, never_raising(Outcomes::FALSE));
    Ok(())
}

#[test]
fn a_reference_assumed_null_alone_is_null() -> Result<(), Error> {
    let schema = "CREATE TABLE tagged (label TEXT);";
    let sql = "SELECT 1 FROM tagged WHERE label IS NULL";
    assert_eq!(plain_truth(schema, sql)?, never_raising(UNDECIDED));
    let truth = assumed_truth(schema, sql, "label", &Values::none(), true)?;
    assert_eq!(truth, never_raising(Outcomes::TRUE));
    Ok(())
}

#[test]
fn a_reference_the_expression_never_reads_assumes_nothing() -> Result<(), Error> {
    let schema = "CREATE TABLE tagged (label TEXT, kind TEXT);";
    let sql = "SELECT 1 FROM tagged WHERE label = 'a'";
    let truth = assumed_truth(schema, sql, "kind", &texts(&["a"]), false)?;
    assert_eq!(truth, plain_truth(schema, sql)?);
    Ok(())
}

#[test]
fn a_setting_assumed_one_value_folds_through_the_calls_over_it() -> Result<(), Error> {
    let schema = "CREATE TABLE t (x INT);";
    let sql = "SELECT 1 FROM t
         WHERE lower(current_setting('transaction_isolation') COLLATE \"C\") = 'serializable'";
    let read = "current_setting('transaction_isolation')";
    let truth = assumed_truth(schema, sql, read, &texts(&["serializable"]), false)?;
    assert_eq!(truth, never_raising(Outcomes::TRUE));
    let truth = assumed_truth(schema, sql, read, &texts(&["read committed"]), false)?;
    assert_eq!(truth, never_raising(Outcomes::FALSE));
    let spelled = "pg_catalog.CURRENT_SETTING('transaction_isolation')";
    let truth = assumed_truth(schema, sql, spelled, &texts(&["serializable"]), false)?;
    assert_eq!(truth, never_raising(Outcomes::TRUE));
    let other = "current_setting('default_transaction_isolation')";
    let truth = assumed_truth(schema, sql, other, &texts(&["serializable"]), false)?;
    assert_eq!(truth, plain_truth(schema, sql)?);
    Ok(())
}

#[test]
fn a_setting_assumed_holds_in_bodies_that_do_not_set_it() -> Result<(), Error> {
    let schema = "CREATE TABLE t (x INT);
         CREATE FUNCTION isolation() RETURNS text LANGUAGE sql STABLE
             AS $$ SELECT current_setting('transaction_isolation') $$;
         CREATE FUNCTION level() RETURNS text LANGUAGE sql STABLE SET app.level = 'low'
             AS $$ SELECT current_setting('app.level') $$;";
    let truth = assumed_truth(
        schema,
        "SELECT 1 FROM t WHERE isolation() = 'serializable'",
        "current_setting('transaction_isolation')",
        &texts(&["serializable"]),
        false,
    )?;
    assert_eq!(truth.outcomes, Outcomes::TRUE);
    let truth = assumed_truth(
        schema,
        "SELECT 1 FROM t WHERE current_setting('app.level') = 'high'",
        "current_setting('app.level')",
        &texts(&["high"]),
        false,
    )?;
    assert_eq!(truth.outcomes, Outcomes::TRUE);
    let sql = "SELECT 1 FROM t WHERE level() = 'high'";
    let truth =
        assumed_truth(schema, sql, "current_setting('app.level')", &texts(&["high"]), false)?;
    assert_eq!(truth, plain_truth(schema, sql)?);
    Ok(())
}

#[test]
fn a_volatile_call_assumes_nothing() -> Result<(), Error> {
    let schema = "CREATE TABLE t (x INT);
         CREATE FUNCTION toss() RETURNS text LANGUAGE sql VOLATILE AS $$ SELECT random()::text $$;";
    let sql = "SELECT 1 FROM t WHERE toss() = 'b'";
    let any = Outcomes { truth: true, falsity: true, null: true };
    assert_eq!(plain_truth(schema, sql)?.outcomes, any);
    let truth = assumed_truth(schema, sql, "toss()", &texts(&["b"]), false)?;
    assert_eq!(truth, plain_truth(schema, sql)?);
    Ok(())
}

#[test]
fn values_are_assumed_only_of_a_reference_or_a_call_reading_no_name() {
    let schema = "CREATE TABLE tagged (label TEXT);";
    let sql = "SELECT 1 FROM tagged WHERE label = 'a'";
    for assumed in ["label || 'b'", "lower(label)", "'a'"] {
        let refused = assumed_truth(schema, sql, assumed, &texts(&["a"]), false);
        assert!(
            matches!(
                refused,
                Err(Error::IdentifierLookupError(LookupError::ValueAssumptionSubject { .. }))
            ),
            "{assumed}: {refused:?}"
        );
    }
}
