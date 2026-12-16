//! Tests that the expression context answers, for each column a `USING` or
//! `NATURAL` join merges, the `=` comparing its two sides and the type the
//! merged column takes, as PostgreSQL 18's `transformJoinUsingClause` and
//! `buildMergedJoinVar` and SQLite 3.51 decide them.
#![expect(clippy::expect_used, clippy::panic, reason = "a test fails loudly on a broken premise")]

use sql_traits::{errors::LookupError, prelude::*};
use sqlparser::{
    ast::{Join, Query, SelectItem, SetExpr, TableFactor},
    dialect::{PostgreSqlDialect, SQLiteDialect},
};

use crate::support::query_parsing::query_with;

const SCHEMA: &str = "CREATE TABLE a (id INT4, at TIMESTAMP, n TEXT);
     CREATE TABLE b (id INT8, at DATE, total INT4);
     CREATE TABLE c (id NUMERIC);";

const SQLITE_SCHEMA: &str = "CREATE TABLE a (x TEXT, y INTEGER);
     CREATE TABLE b (x INTEGER, y TEXT);
     CREATE TABLE c (x);";

fn context_of<'q, D: ParserDialect>(
    db: &'q ParserDB<D>,
    query: &'q Query,
) -> ExpressionContext<'q, 'q, ParserDB<D>> {
    ExpressionContext::new(query, db, IdentifierCase::Folded).expect("query resolves")
}

/// The joins of the first `FROM` item of the `SELECT` `query`.
fn joins(query: &Query) -> &[Join] {
    let SetExpr::Select(select) = query.body.as_ref() else { panic!("a SELECT") };
    &select.from[0].joins
}

/// The joins of the parenthesized join the first `FROM` item of the
/// `SELECT` `query` is.
fn joins_of_nested(query: &Query) -> &[Join] {
    let SetExpr::Select(select) = query.body.as_ref() else { panic!("a SELECT") };
    let TableFactor::NestedJoin { table_with_joins, .. } = &select.from[0].relation else {
        panic!("a parenthesized join")
    };
    &table_with_joins.joins
}

/// The type `operand` names, its affinity for a SQLite type.
fn typed(operand: &OperandType<'_>) -> String {
    match operand {
        OperandType::Known { type_name, .. } => type_name.name().to_owned(),
        OperandType::Sqlite { affinity, .. } => format!("{affinity:?}"),
        OperandType::UntypedLiteral => "untyped".to_owned(),
        OperandType::Unknown => "unknown".to_owned(),
    }
}

/// Each comparison of `join`, spelled `name: left = right as operator, common`.
fn comparisons<D: ParserDialect>(
    context: &ExpressionContext<'_, '_, ParserDB<D>>,
    join: &Join,
) -> Vec<String> {
    let Some(comparisons) = context.join_comparisons(join).expect("a join of the query") else {
        return vec!["none".to_owned()];
    };
    comparisons
        .iter()
        .map(|comparison| {
            let operator = match comparison.operator() {
                OperatorResolution::Selected(selected) => {
                    let left = selected.left().map(|left| left.target().to_string());
                    format!("({},{})", left.unwrap_or_default(), selected.right().target())
                }
                OperatorResolution::Sqlite(operator) => {
                    format!("sqlite({:?},{:?})", operator.left(), operator.right())
                }
                other => format!("{other:?}"),
            };
            let common = match comparison.common_type() {
                CommonTypeResolution::Selected { common, .. } => common.name().to_owned(),
                CommonTypeResolution::Refused => "refused".to_owned(),
                CommonTypeResolution::Undetermined => "undetermined".to_owned(),
            };
            format!(
                "{}: {} = {} as {operator}, {common}",
                comparison.name().0,
                typed(comparison.left_type()),
                typed(comparison.right_type())
            )
        })
        .collect()
}

/// The type of each projected expression of `query`.
fn projected_types<D: ParserDialect>(
    context: &ExpressionContext<'_, '_, ParserDB<D>>,
    query: &Query,
) -> Vec<String> {
    let SetExpr::Select(select) = query.body.as_ref() else { panic!("a SELECT") };
    select
        .projection
        .iter()
        .map(|item| {
            let SelectItem::UnnamedExpr(expression) = item else { panic!("an expression") };
            typed(&context.type_of(expression).expect("a node of the query"))
        })
        .collect()
}

fn postgres() -> ParserDB<PostgreSqlDialect> {
    ParserDB::<PostgreSqlDialect>::parse(SCHEMA).expect("schema parses")
}

fn sqlite() -> ParserDB<SQLiteDialect> {
    ParserDB::<SQLiteDialect>::parse(SQLITE_SCHEMA).expect("schema parses")
}

// Read back from PostgreSQL 18: `a JOIN b USING (id)` compares
// `int4 = int8` and outputs `id` as `int8`, `USING (at)` compares
// `timestamp = date` and outputs `timestamp`.
#[test]
fn using_compares_both_sides_and_types_the_merged_column() {
    let db = postgres();
    let query = query_with(&PostgreSqlDialect {}, "SELECT id, at FROM a JOIN b USING (id, at)");
    let context = context_of(&db, &query);
    assert_eq!(
        comparisons(&context, &joins(&query)[0]),
        [
            "id: int4 = int8 as (pg_catalog.int4,pg_catalog.int8), int8",
            "at: timestamp = date as (pg_catalog.timestamp,pg_catalog.date), timestamp",
        ]
    );
    assert_eq!(projected_types(&context, &query), ["int8", "timestamp"]);
}

#[test]
fn natural_join_compares_the_shared_names() {
    let db = postgres();
    let query = query_with(&PostgreSqlDialect {}, "SELECT id, at FROM a NATURAL JOIN b");
    let context = context_of(&db, &query);
    assert_eq!(
        comparisons(&context, &joins(&query)[0]),
        [
            "id: int4 = int8 as (pg_catalog.int4,pg_catalog.int8), int8",
            "at: timestamp = date as (pg_catalog.timestamp,pg_catalog.date), timestamp",
        ]
    );
    assert_eq!(projected_types(&context, &query), ["int8", "timestamp"]);
}

// Read back from PostgreSQL 18: a `RIGHT` or `FULL` join merges at the
// same common type, and so does the `USING` alias, the column a
// parenthesized join outputs and the one a derived table reads.
#[test]
fn every_way_to_read_the_merged_column_takes_the_common_type() {
    let db = postgres();
    for sql in [
        "SELECT id FROM a RIGHT JOIN b USING (id)",
        "SELECT id FROM a FULL JOIN b USING (id)",
        "SELECT j.id FROM a JOIN b USING (id) AS j",
        "SELECT j.id FROM c JOIN (a JOIN b USING (id) AS j) ON true",
        "SELECT s.id FROM (SELECT * FROM a JOIN b USING (id)) AS s",
    ] {
        let query = query_with(&PostgreSqlDialect {}, sql);
        let context = context_of(&db, &query);
        assert_eq!(projected_types(&context, &query), ["int8"], "{sql}");
    }
}

// Read back from PostgreSQL 18: the second join of a chain compares the
// column the first merged, at the type it took.
#[test]
fn a_chained_join_compares_the_earlier_merged_column() {
    let db = postgres();
    let query =
        query_with(&PostgreSqlDialect {}, "SELECT id FROM a JOIN b USING (id) JOIN c USING (id)");
    let context = context_of(&db, &query);
    let [first, second] = joins(&query) else { panic!("two joins") };
    assert_eq!(
        comparisons(&context, first),
        ["id: int4 = int8 as (pg_catalog.int4,pg_catalog.int8), int8"]
    );
    assert_eq!(
        comparisons(&context, second),
        ["id: int8 = numeric as (pg_catalog.numeric,pg_catalog.numeric), numeric"]
    );
    let [comparison] = context
        .join_comparisons(second)
        .expect("a join of the query")
        .expect("a USING join")
        .try_into()
        .expect("one merged column");
    assert!(matches!(comparison.left().definition(), ColumnDefinition::Merged { .. }));
    assert!(matches!(
        comparison.right().definition(),
        ColumnDefinition::Base { table, .. } if table.table_name() == "c"
    ));
    assert_eq!(projected_types(&context, &query), ["numeric"]);
}

// A side outputting `id` twice, which PostgreSQL refuses, leaves the
// comparison and the merged column's type undetermined.
#[test]
fn a_side_with_two_columns_of_the_name_is_undetermined() {
    let db = postgres();
    let query = query_with(
        &PostgreSqlDialect {},
        "SELECT j.id FROM (a JOIN c ON true JOIN b USING (id) AS j)",
    );
    let context = context_of(&db, &query);
    assert_eq!(
        comparisons(&context, &joins_of_nested(&query)[1]),
        ["id: unknown = int8 as Undetermined, undetermined"]
    );
    assert_eq!(projected_types(&context, &query), ["unknown"]);
}

// A CTE read twice, and a view read twice, compare the columns of their
// join once.
#[test]
fn a_join_derived_twice_compares_once() {
    let db = ParserDB::<PostgreSqlDialect>::parse(&format!(
        "{SCHEMA} CREATE VIEW v AS SELECT id FROM a JOIN b USING (id);"
    ))
    .expect("schema parses");
    let expected = ["id: int4 = int8 as (pg_catalog.int4,pg_catalog.int8), int8"];
    let query = query_with(
        &PostgreSqlDialect {},
        "WITH m AS (SELECT * FROM a JOIN b USING (id)) SELECT 1 FROM m, m AS n",
    );
    let context = context_of(&db, &query);
    let with = query.with.as_ref().expect("a WITH clause");
    assert_eq!(comparisons(&context, &joins(&with.cte_tables[0].query)[0]), expected);
    let query = query_with(&PostgreSqlDialect {}, "SELECT 1 FROM v, v AS w");
    let context = context_of(&db, &query);
    let view = db.views().next().expect("the view").definition();
    assert_eq!(comparisons(&context, &joins(view)[0]), expected);
}

#[test]
fn a_join_merging_nothing_answers_none_and_another_query_errors() {
    let db = postgres();
    let query = query_with(&PostgreSqlDialect {}, "SELECT 1 FROM a JOIN b ON a.id = b.id");
    let context = context_of(&db, &query);
    assert_eq!(comparisons(&context, &joins(&query)[0]), ["none"]);
    let other = query_with(&PostgreSqlDialect {}, "SELECT 1 FROM a JOIN b USING (id)");
    assert!(matches!(
        context.join_comparisons(&joins(&other)[0]),
        Err(LookupError::ExpressionNotInQuery { .. })
    ));
}

// Read back from SQLite 3.51: `TEXT = INTEGER` applies numeric affinity to
// the text side. A chain compares the left-most column of the name, so the
// `TEXT` column of `a` meets the untyped `c.x` unconverted, where the
// `INTEGER` column of `b` would convert it. The merged column reads the left
// side, the right after a `RIGHT` join.
#[test]
fn sqlite_compares_with_affinity_and_reads_a_side() {
    let db = sqlite();
    let query =
        query_with(&SQLiteDialect {}, "SELECT x, y FROM a JOIN b USING (x, y) JOIN c USING (x)");
    let context = context_of(&db, &query);
    let [first, second] = joins(&query) else { panic!("two joins") };
    assert_eq!(
        comparisons(&context, first),
        [
            "x: Some(Text) = Some(Integer) as sqlite(Some(Affinity(Numeric)),None), undetermined",
            "y: Some(Integer) = Some(Text) as sqlite(None,Some(Affinity(Numeric))), undetermined",
        ]
    );
    assert_eq!(
        comparisons(&context, second),
        ["x: Some(Text) = Some(Blob) as sqlite(None,None), undetermined"]
    );
    assert_eq!(projected_types(&context, &query), ["Some(Text)", "Some(Integer)"]);
    let right = query_with(&SQLiteDialect {}, "SELECT x FROM a RIGHT JOIN b USING (x)");
    let right_context = context_of(&db, &right);
    assert_eq!(projected_types(&right_context, &right), ["Some(Integer)"]);
    let full = query_with(&SQLiteDialect {}, "SELECT x FROM a FULL JOIN b USING (x)");
    let full_context = context_of(&db, &full);
    let SetExpr::Select(select) = full.body.as_ref() else { panic!("a SELECT") };
    let SelectItem::UnnamedExpr(merged) = &select.projection[0] else { panic!("an expression") };
    let OperandType::Sqlite { affinity: None, storage } =
        full_context.type_of(merged).expect("a node of the query")
    else {
        panic!("a FULL join's merged column takes no affinity")
    };
    assert!(storage.contains(StorageClasses::TEXT) && storage.contains(StorageClasses::INTEGER));
}

// SQLite compares the left-most of two `x` columns of the left side, which
// the context leaves undetermined.
#[test]
fn sqlite_side_with_two_columns_of_the_name_is_undetermined() {
    let db = sqlite();
    let query = query_with(&SQLiteDialect {}, "SELECT 1 FROM a JOIN c ON 1 JOIN b USING (x)");
    let context = context_of(&db, &query);
    assert_eq!(
        comparisons(&context, &joins(&query)[1]),
        ["x: unknown = Some(Integer) as Undetermined, undetermined"]
    );
}
