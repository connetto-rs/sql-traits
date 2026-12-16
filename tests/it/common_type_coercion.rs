//! Tests that the sites where values meet at one type answer the type
//! PostgreSQL 18's `select_common_type` picks and how each value converts.
#![expect(clippy::expect_used, clippy::panic, reason = "a test fails loudly on a broken premise")]

use sql_traits::prelude::*;
use sqlparser::{
    ast::{Expr, SelectItem, SetExpr, Statement, TableFactor, Values},
    dialect::PostgreSqlDialect,
    parser::Parser,
};

use crate::support::coercion_steps::steps;

const SCHEMA: &str = "CREATE DOMAIN positive AS INT4 CHECK (VALUE > 0);
     CREATE DOMAIN ints AS INT4[];
     CREATE TABLE t (
         a INT4, b INT8, n NUMERIC, s TEXT, d DATE, v VARCHAR(5), c CHAR(3), p positive
     );";

fn schema() -> ParserDB<PostgreSqlDialect> {
    ParserDB::<PostgreSqlDialect>::parse(SCHEMA).expect("schema parses")
}

fn parse(sql: &str) -> Statement {
    Parser::parse_sql(&PostgreSqlDialect {}, sql).expect("statement parses").remove(0)
}

fn context_of<'q>(
    db: &'q ParserDB<PostgreSqlDialect>,
    statement: &'q Statement,
) -> ExpressionContext<'q, 'q, ParserDB<PostgreSqlDialect>> {
    ExpressionContext::for_statement(statement, &ExpressionScope::Empty, db, IdentifierCase::Folded)
        .expect("statement resolves")
}

/// The first output expression of the query `statement`.
fn projected(statement: &Statement) -> &Expr {
    let Statement::Query(query) = statement else { panic!("a query") };
    let SetExpr::Select(select) = query.body.as_ref() else { panic!("a SELECT") };
    let SelectItem::UnnamedExpr(expression) = &select.projection[0] else { panic!("an output") };
    expression
}

/// The `VALUES` list the first `FROM` item of the query `statement` reads.
fn derived_values(statement: &Statement) -> &Values {
    let Statement::Query(query) = statement else { panic!("a query") };
    let SetExpr::Select(select) = query.body.as_ref() else { panic!("a SELECT") };
    let TableFactor::Derived { subquery, .. } = &select.from[0].relation else {
        panic!("a derived table")
    };
    let SetExpr::Values(values) = subquery.body.as_ref() else { panic!("a VALUES list") };
    values
}

/// The common type and each input's steps, as `type: steps | steps`.
fn label(
    db: &ParserDB<PostgreSqlDialect>,
    application: &CommonTypeApplication<'_, '_, ParserDB<PostgreSqlDialect>>,
) -> String {
    match application.resolution() {
        CommonTypeResolution::Selected { common, inputs } => {
            let plans: Vec<String> =
                inputs.iter().map(|input| steps(db, input.conversion())).collect();
            format!("{}: {}", common.name(), plans.join(" | "))
        }
        CommonTypeResolution::Refused => "refused".to_owned(),
        CommonTypeResolution::Undetermined => "undetermined".to_owned(),
    }
}

/// The type a type answer names, with its modifier.
fn typed(answer: &OperandType<'_>) -> String {
    match answer {
        OperandType::Known { type_name, typmod: Some(typmod) } => {
            format!("{}({typmod})", type_name.name())
        }
        OperandType::Known { type_name, typmod: None } => type_name.name().to_owned(),
        OperandType::UntypedLiteral => "untyped".to_owned(),
        OperandType::Unknown => "unknown".to_owned(),
        OperandType::Sqlite { .. } => "sqlite".to_owned(),
    }
}

/// What the first output of `SELECT {expression} FROM t` answers, its
/// common type label and its type.
fn met(db: &ParserDB<PostgreSqlDialect>, expression: &str) -> (String, String) {
    let statement = parse(&format!("SELECT {expression} FROM t"));
    let context = context_of(db, &statement);
    let node = projected(&statement);
    let application = context.common_type(node).expect("inputs type").expect("a common-type site");
    (label(db, &application), typed(&context.type_of(node).expect("the node types")))
}

/// The worked examples of the request.
#[test]
fn results_and_arguments_meet_at_their_common_type() {
    let db = schema();
    assert_eq!(
        met(&db, "CASE WHEN true THEN a ELSE n END"),
        ("numeric: function int4->numeric | ".to_owned(), "numeric".to_owned())
    );
    assert_eq!(met(&db, "COALESCE(s, 'x')"), ("text:  | input text".to_owned(), "text".to_owned()));
    assert_eq!(
        met(&db, "GREATEST(a, b)"),
        ("int8: function int4->int8 | ".to_owned(), "int8".to_owned())
    );
}

/// A `CASE` weighs its `ELSE` result first, so of `varchar` and `bpchar`,
/// which convert to each other implicitly, the `ELSE` one wins, and a
/// missing `ELSE` is a `NULL` meeting the others.
#[test]
fn a_case_weighs_its_else_first_and_supplies_a_missing_one() {
    let db = schema();
    assert_eq!(
        met(&db, "CASE WHEN true THEN v ELSE c END"),
        ("bpchar: relabel varchar->bpchar | ".to_owned(), "bpchar".to_owned())
    );
    assert_eq!(met(&db, "COALESCE(v, c)").1, "varchar");
    let statement = parse("SELECT CASE WHEN true THEN 'x' END FROM t");
    let context = context_of(&db, &statement);
    let application =
        context.common_type(projected(&statement)).expect("inputs type").expect("a CASE");
    assert_eq!(label(&db, &application), "text: input text | input text");
    assert!(matches!(
        application.inputs(),
        [CommonTypeInput::Expression(_), CommonTypeInput::ImplicitElse]
    ));
}

/// Values of no common type, and an empty array, are refused.
#[test]
fn values_without_a_common_type_are_refused() {
    let db = schema();
    assert_eq!(met(&db, "COALESCE(a, d)"), ("refused".to_owned(), "unknown".to_owned()));
    assert_eq!(met(&db, "ARRAY[]"), ("refused".to_owned(), "unknown".to_owned()));
    // Two values of one domain keep it, a domain and its base meet at the base.
    assert_eq!(met(&db, "COALESCE(p, p)"), ("positive:  | ".to_owned(), "positive".to_owned()));
    assert_eq!(met(&db, "COALESCE(p, a)"), ("int4: base int4 | ".to_owned(), "int4".to_owned()));
}

/// The elements of an array meet at its element type, arrays building a
/// multidimensional one meet as arrays, and a cast written over the array
/// converts them itself.
#[test]
fn array_elements_meet_unless_a_cast_types_them() {
    let db = schema();
    assert_eq!(
        met(&db, "ARRAY[a, 2.5]"),
        ("numeric: function int4->numeric | ".to_owned(), "_numeric".to_owned())
    );
    assert_eq!(
        met(&db, "ARRAY[ARRAY[a], ARRAY[b]]"),
        ("_int8: array[function int4->int8] | ".to_owned(), "_int8".to_owned())
    );
    let statement = parse("SELECT ARRAY[a, 2.5]::INT8[] FROM t");
    let context = context_of(&db, &statement);
    let Expr::Cast { expr: array, .. } = projected(&statement) else { panic!("a cast") };
    assert!(context.common_type(array).expect("a node of the query").is_none());
    assert_eq!(typed(&context.type_of(array).expect("the array types")), "_int8");
}

/// The result keeps the modifier every value carries unconverted.
#[test]
fn the_result_keeps_a_modifier_every_value_carries() {
    let db = schema();
    assert_eq!(met(&db, "COALESCE(v, v)").1, "varchar(9)");
    assert_eq!(met(&db, "CASE WHEN true THEN v ELSE v END").1, "varchar(9)");
    assert_eq!(met(&db, "ARRAY[v, v]").1, "_varchar(9)");
    assert_eq!(met(&db, "COALESCE(v, 'x')").1, "varchar");
    assert_eq!(met(&db, "CASE WHEN true THEN v END").1, "varchar");
}

/// Each column of a `VALUES` list meets across its rows, which types the
/// column, but the `VALUES` of an `INSERT` stores its cells one by one.
#[test]
fn values_columns_meet_across_rows() {
    let db = schema();
    let statement = parse("SELECT x, y FROM (VALUES (1, 'a'), (2.5, 'b')) AS v(x, y)");
    let context = context_of(&db, &statement);
    let columns = context
        .values_common_types(derived_values(&statement))
        .expect("cells type")
        .expect("a VALUES list");
    let labels: Vec<String> = columns.iter().map(|column| label(&db, column)).collect();
    assert_eq!(labels, ["numeric: function int4->numeric | ", "text: input text | input text"]);
    assert_eq!(typed(&context.type_of(projected(&statement)).expect("x types")), "numeric");
    // A column whose rows share no type takes none.
    let statement = parse("SELECT x FROM (VALUES (1), (DATE '2026-01-01')) AS v(x)");
    let context = context_of(&db, &statement);
    assert_eq!(typed(&context.type_of(projected(&statement)).expect("x types")), "unknown");

    let statement = parse("INSERT INTO t (a) VALUES (1), (2)");
    let context = context_of(&db, &statement);
    let Statement::Insert(insert) = &statement else { panic!("an INSERT") };
    let source = insert.source.as_deref().expect("a source");
    let SetExpr::Values(values) = source.body.as_ref() else { panic!("a VALUES list") };
    assert!(context.values_common_types(values).expect("a list of the query").is_none());

    // A `VALUES` with a clause of a query is one, its literal resolved as
    // `text`, which no assignment converts to `date`.
    let statement = parse("INSERT INTO t (d) VALUES ('2026-01-01') ORDER BY 1");
    let context = context_of(&db, &statement);
    let assignments =
        context.assignments(&statement).expect("values type").expect("the target is known");
    assert!(matches!(assignments[0].resolution(), AssignmentResolution::Refused));
}

/// Only the sites PostgreSQL resolves a common type at answer, a cast over
/// an array answering for the array's type whatever it names.
#[test]
fn only_common_type_sites_answer() {
    let db = schema();
    assert_eq!(met(&db, "(COALESCE(a, b))").1, "int8");
    for expression in ["a", "COALESCE()", "COALESCE(x => 1)"] {
        let statement = parse(&format!("SELECT {expression} FROM t"));
        let context = context_of(&db, &statement);
        assert!(context.common_type(projected(&statement)).expect("a node").is_none());
    }
    // `NULLIF` takes exactly two values, and no function `nullif` takes one.
    let statement = parse("SELECT NULLIF(a) FROM t");
    let context = context_of(&db, &statement);
    assert_eq!(typed(&context.type_of(projected(&statement)).expect("a node")), "unknown");
    let cast_array = |sql: &str| {
        let statement = parse(&format!("SELECT {sql} FROM t"));
        let context = context_of(&db, &statement);
        let Expr::Cast { expr: array, .. } = projected(&statement) else { panic!("a cast") };
        let application = context.common_type(array).expect("a node");
        (
            application.map(|application| label(&db, &application)),
            typed(&context.type_of(array).expect("the array types")),
        )
    };
    assert_eq!(cast_array("ARRAY[a, 2.5]::ints"), (None, "_int4".to_owned()));
    assert_eq!(
        cast_array("ARRAY[a, 2.5]::TEXT"),
        (Some("numeric: function int4->numeric | ".to_owned()), "_numeric".to_owned())
    );
    assert_eq!(
        cast_array("ARRAY[a]::no_such[]"),
        (Some("undetermined".to_owned()), "unknown".to_owned())
    );
}

/// Values PostgreSQL refuses to build into an array or to list as `VALUES`
/// are refused, and values whose types or facts are missing undetermined.
#[test]
fn missing_facts_leave_the_common_type_undetermined() {
    let db = schema();
    assert_eq!(met(&db, "ARRAY[NULL::void]").0, "refused");
    assert_eq!(met(&db, "COALESCE(no_such_function(1), a)").0, "undetermined");
    let statement = parse("SELECT CASE WHEN true THEN a.b.c.f(1) END FROM t");
    let context = context_of(&db, &statement);
    assert!(context.common_type(projected(&statement)).is_err());
    let extension = ParserDB::<PostgreSqlDialect>::parse("CREATE TABLE t (a INT4, h hstore);")
        .expect("schema parses");
    assert_eq!(met(&extension, "ARRAY[h]"), ("undetermined".to_owned(), "unknown".to_owned()));
    assert_eq!(met(&extension, "COALESCE(h, a)").0, "undetermined");
    let statement = parse("SELECT * FROM (VALUES (1), (2, 3)) AS v");
    let context = context_of(&db, &statement);
    assert!(context.values_common_types(derived_values(&statement)).expect("a list").is_none());
}

/// The body of the query `statement`, or of its first CTE when `cte`.
fn body(statement: &Statement, cte: bool) -> &SetExpr {
    let Statement::Query(query) = statement else { panic!("a query") };
    if cte { &query.with.as_ref().expect("a WITH").cte_tables[0].query.body } else { &query.body }
}

/// Each column label of the set operation `sql` is, or its first CTE is
/// when `cte`, with the type the first output of `sql` takes.
fn set_met(db: &ParserDB<PostgreSqlDialect>, sql: &str, cte: bool) -> (Vec<String>, String) {
    let statement = parse(sql);
    let context = context_of(db, &statement);
    let columns = context
        .set_operation_common_types(body(&statement, cte))
        .expect("operands type")
        .expect("a set operation");
    let labels = columns.iter().map(|column| label(db, column)).collect();
    let output = match body(&statement, false) {
        SetExpr::Select(_) => typed(&context.type_of(projected(&statement)).expect("x types")),
        _ => String::new(),
    };
    (labels, output)
}

/// The columns of a set operation meet position by position, an untyped
/// literal reaching the operation untyped.
#[test]
fn set_operation_columns_meet_position_by_position() {
    let db = schema();
    assert_eq!(
        set_met(&db, "SELECT a, s FROM t UNION SELECT n, 'x' FROM t", false).0,
        ["numeric: function int4->numeric | ", "text:  | input text"]
    );
    assert_eq!(set_met(&db, "SELECT 1 UNION SELECT '2'", false).0, ["int4:  | input int4"]);
    assert_eq!(
        set_met(&db, "SELECT 'a' UNION SELECT 'b'", false).0,
        ["text: input text | input text"]
    );
    let statement = parse("SELECT a FROM t EXCEPT SELECT b FROM t");
    let context = context_of(&db, &statement);
    let columns = context
        .set_operation_common_types(body(&statement, false))
        .expect("operands type")
        .expect("an EXCEPT");
    assert!(matches!(
        columns[0].inputs(),
        [
            CommonTypeInput::SetOperand { operand: SetExpr::Select(_), column: 0 },
            CommonTypeInput::SetOperand { operand: SetExpr::Select(_), column: 0 },
        ]
    ));
}

/// An operand's `DISTINCT`, or a `GROUP BY`, `DISTINCT ON` or `ORDER BY` key
/// of its own naming an untyped literal it outputs, resolves the literal as
/// `text`, and so does a nested set operation or `VALUES` list of untyped
/// literals alone.
#[test]
fn an_operand_resolving_its_literal_hands_over_text() {
    let db = schema();
    for sql in [
        "SELECT DISTINCT 'a' UNION SELECT 1",
        "SELECT 'a' GROUP BY 1 UNION SELECT 1",
        "SELECT 'a' AS x GROUP BY x UNION SELECT 1",
        "SELECT DISTINCT ON (1) 'a' UNION SELECT 1",
        "SELECT DISTINCT ON (x) 'a' AS x UNION SELECT 1",
        "SELECT 'a' GROUP BY ROLLUP (1) UNION SELECT 1",
        "SELECT 'a' GROUP BY GROUPING SETS ((1), ()) UNION SELECT 1",
        "SELECT 1, 'a' FROM t GROUP BY 2 UNION SELECT 1, 2",
        "(SELECT 'a' ORDER BY 1) UNION SELECT 1",
        "((SELECT 'a' AS x) ORDER BY x) UNION SELECT 1",
        "(((SELECT 'a') ORDER BY 1)) UNION SELECT 1",
        "SELECT 'a' UNION SELECT 'b' UNION SELECT 1",
        "VALUES ('a') UNION SELECT 1",
    ] {
        assert_eq!(set_met(&db, sql, false).0.last().expect("a column"), "refused", "{sql}");
    }
    // A key naming another output, an input or a parameter leaves the literal
    // untyped.
    for sql in [
        "SELECT '1', 2 GROUP BY 2 UNION SELECT 1, 2",
        "SELECT '1', a FROM t GROUP BY a UNION SELECT 1, 2",
        "(SELECT '1', 2 FROM t ORDER BY a + 1) UNION SELECT 1, 2",
        "(SELECT '1', 2 FROM t ORDER BY $1) UNION SELECT 1, 2",
    ] {
        assert_eq!(set_met(&db, sql, false).0, ["int4: input int4 | ", "int4:  | "], "{sql}");
    }
    // A key the scope cannot resolve leaves the literal unknown.
    assert_eq!(
        set_met(&db, "SELECT 'a' AS x, 1 AS x GROUP BY x UNION SELECT 1, 2", false).0,
        ["undetermined", "int4:  | "]
    );
    // An unexpanded wildcard enumerates no columns to pair.
    let statement =
        parse("(SELECT g.*, 'a' FROM generate_series(1, 2) AS g ORDER BY 2) UNION SELECT 1, 2");
    let context = context_of(&db, &statement);
    assert!(context.set_operation_common_types(body(&statement, false)).expect("a node").is_none());
}

/// Readers of a set operation's column take the type its operands meet
/// at, with the modifier both carry unconverted.
#[test]
fn set_operation_columns_type_their_readers() {
    let db = schema();
    for (sql, expected) in [
        ("SELECT x FROM (SELECT a AS x FROM t UNION SELECT n FROM t) AS u", "numeric"),
        ("SELECT x FROM (SELECT v AS x FROM t UNION SELECT v FROM t) AS u", "varchar(9)"),
        ("SELECT x FROM (SELECT v AS x FROM t UNION SELECT s FROM t) AS u", "varchar"),
        ("SELECT x FROM (SELECT 1 AS x UNION SELECT '2') AS u", "int4"),
        ("SELECT (SELECT a FROM t UNION SELECT n FROM t) FROM t", "numeric"),
        ("SELECT x FROM (VALUES (1) UNION SELECT n FROM t) AS u(x)", "numeric"),
        ("WITH RECURSIVE r(x) AS (SELECT 1 UNION ALL SELECT 2.5) SELECT x FROM r", "numeric"),
    ] {
        let statement = parse(sql);
        let context = context_of(&db, &statement);
        let output = context.type_of(projected(&statement)).expect("the output types");
        assert_eq!(typed(&output), expected, "{sql}");
    }
}

/// The union of a CTE reading itself keeps the type and modifier its
/// non-recursive term outputs, an untyped literal there as `text`, and is
/// refused when its operands meet at another.
#[test]
fn a_recursive_union_keeps_its_non_recursive_type() {
    let db = schema();
    let recursive = |union: &str| {
        set_met(&db, &format!("WITH RECURSIVE r(x) AS ({union}) SELECT x FROM r"), true)
    };
    assert_eq!(
        recursive("SELECT b FROM t UNION ALL SELECT 1 FROM r WHERE false"),
        (vec!["int8:  | function int4->int8".to_owned()], "int8".to_owned())
    );
    assert_eq!(
        recursive("SELECT 1 UNION ALL SELECT '2' FROM r WHERE false"),
        (vec!["int4:  | input int4".to_owned()], "int4".to_owned())
    );
    assert_eq!(
        recursive("SELECT 'a' UNION ALL SELECT 'b' FROM r WHERE false"),
        (vec!["text: input text | input text".to_owned()], "text".to_owned())
    );
    for union in [
        "SELECT 1 UNION ALL SELECT x + 1.5 FROM r WHERE x < 3",
        "SELECT '1' UNION ALL SELECT 1 FROM r WHERE false",
        "SELECT v FROM t UNION ALL SELECT v::VARCHAR(3) FROM r, t",
    ] {
        assert_eq!(recursive(union), (vec!["refused".to_owned()], "unknown".to_owned()), "{union}");
    }
}

/// Only a set operation of the context's query whose operands output as
/// many columns answers.
#[test]
fn only_set_operations_of_the_query_answer() {
    let db = schema();
    let statement = parse("SELECT a, b FROM t UNION SELECT a FROM t");
    let context = context_of(&db, &statement);
    assert!(context.set_operation_common_types(body(&statement, false)).expect("a node").is_none());
    let statement = parse("SELECT a FROM t");
    let context = context_of(&db, &statement);
    assert!(context.set_operation_common_types(body(&statement, false)).expect("a node").is_none());
    let other = parse("SELECT a FROM t UNION SELECT b FROM t");
    assert!(matches!(
        context.set_operation_common_types(body(&other, false)),
        Err(sql_traits::errors::LookupError::ExpressionNotInQuery { .. })
    ));
}

/// A query in `FROM`, a CTE and a recursive CTE's non-recursive term output
/// an untyped literal as `text`, which a reader of the column then takes.
#[test]
fn a_read_untyped_output_is_text() {
    let db = schema();
    for sql in [
        "SELECT x FROM (SELECT 'a' AS x) AS s",
        "WITH c AS (SELECT 'a' AS x) SELECT x FROM c",
        "WITH RECURSIVE r(x) AS (SELECT 'a' UNION ALL SELECT x FROM r) SELECT x FROM r",
    ] {
        let statement = parse(sql);
        let context = context_of(&db, &statement);
        let output = context.type_of(projected(&statement)).expect("the output types");
        assert_eq!(typed(&output), "text", "{sql}");
    }
    for sql in [
        "WITH c AS (SELECT 'a' AS x) SELECT x FROM c UNION SELECT 1",
        "SELECT x FROM (SELECT '1' AS x) AS s UNION SELECT 1",
    ] {
        assert_eq!(set_met(&db, sql, false).0, ["refused"], "{sql}");
    }
    // The query an `INSERT` stores leaves its own literal to the column,
    // unless a key of its own resolves it, while a subquery of a multi-column
    // `SET` resolves it.
    for (sql, converted) in [
        ("INSERT INTO t (a) SELECT x FROM (SELECT '1' AS x) AS s", false),
        ("INSERT INTO t (a) SELECT '1' ORDER BY 1", false),
        ("UPDATE t SET (a) = (SELECT '1')", false),
        ("INSERT INTO t (a) SELECT '1'", true),
        ("INSERT INTO t (a) (SELECT '1')", true),
    ] {
        let statement = parse(sql);
        let context = context_of(&db, &statement);
        let assignments =
            context.assignments(&statement).expect("values type").expect("the target is known");
        let resolution = assignments[0].resolution();
        if converted {
            assert!(matches!(resolution, AssignmentResolution::Converted(_)), "{sql}");
        } else {
            assert!(matches!(resolution, AssignmentResolution::Refused), "{sql}");
        }
    }
}
