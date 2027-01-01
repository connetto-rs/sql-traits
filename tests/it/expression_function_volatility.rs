//! The most volatile function an expression may run, through calls,
//! operators spelled with symbols or keywords, and written casts.
#![expect(clippy::expect_used, clippy::panic, reason = "test fixtures must parse and resolve")]

use sql_traits::{errors::LookupError, prelude::*};
use sqlparser::{
    ast::{Expr, SetExpr, Statement},
    dialect::{GenericDialect, PostgreSqlDialect, SQLiteDialect},
    parser::Parser,
};
use sqlparser_expr_eval::Volatility;

/// Whether `expression`, written for PostgreSQL, may run a `VOLATILE`
/// function in `database`.
fn volatile(database: &ParserDB, expression: &str) -> bool {
    volatility(database, &ExpressionScope::Empty, expression) == Volatility::Volatile
}

/// The most volatile function `expression`, written for PostgreSQL and bound
/// under `scope`, may run in `database`.
fn volatility(
    database: &ParserDB,
    scope: &ExpressionScope<'_, '_, ParserDB>,
    expression: &str,
) -> Volatility {
    let expression = Parser::new(&PostgreSqlDialect {})
        .try_with_sql(expression)
        .and_then(|mut parser| parser.parse_expr())
        .expect("expression parses");
    let context =
        ExpressionContext::for_expression(&expression, scope, database, IdentifierCase::Folded)
            .expect("expression resolves");
    context.function_volatility(&expression).expect("expression reads")
}

fn postgres(schema: &str) -> ParserDB {
    ParserDB::parse(&PostgreSqlDialect {}, schema).expect("schema parses")
}

fn app(name: &str) -> TargetName<'_> {
    TargetName::new(name, false).with_schema("app", false)
}

fn int() -> TargetName<'static> {
    TargetName::new("int4", false).with_schema("pg_catalog", false)
}

#[test]
fn keyword_and_prefix_operators_reach_declared_volatile_implementations() {
    let moods = postgres(
        "CREATE TYPE mood AS ENUM ('a', 'b');
         CREATE FUNCTION toss(a mood, b TEXT) RETURNS BOOL LANGUAGE sql VOLATILE
             AS 'SELECT random() < 0.5';
         CREATE FUNCTION toss_pair(a mood, b mood) RETURNS BOOL LANGUAGE sql VOLATILE
             AS 'SELECT random() < 0.5';
         CREATE FUNCTION toss_one(a mood) RETURNS BOOL LANGUAGE sql VOLATILE
             AS 'SELECT random() < 0.5';
         CREATE OPERATOR ~~ (LEFTARG = mood, RIGHTARG = TEXT, FUNCTION = toss);
         CREATE OPERATOR !~~ (LEFTARG = mood, RIGHTARG = TEXT, FUNCTION = toss);
         CREATE OPERATOR ~~* (LEFTARG = mood, RIGHTARG = TEXT, FUNCTION = toss);
         CREATE OPERATOR !~~* (LEFTARG = mood, RIGHTARG = TEXT, FUNCTION = toss);
         CREATE OPERATOR ~ (LEFTARG = mood, RIGHTARG = TEXT, FUNCTION = toss);
         CREATE OPERATOR !~ (LEFTARG = mood, RIGHTARG = TEXT, FUNCTION = toss);
         CREATE OPERATOR = (LEFTARG = mood, RIGHTARG = mood, FUNCTION = toss_pair);
         CREATE OPERATOR <> (LEFTARG = mood, RIGHTARG = mood, FUNCTION = toss_pair);
         CREATE OPERATOR >= (LEFTARG = mood, RIGHTARG = mood, FUNCTION = toss_pair);
         CREATE OPERATOR <= (LEFTARG = mood, RIGHTARG = mood, FUNCTION = toss_pair);
         CREATE OPERATOR < (LEFTARG = mood, RIGHTARG = mood, FUNCTION = toss_pair);
         CREATE OPERATOR > (LEFTARG = mood, RIGHTARG = mood, FUNCTION = toss_pair);
         CREATE OPERATOR - (RIGHTARG = mood, FUNCTION = toss_one);",
    );
    for expression in [
        "'a'::mood LIKE 'a'",
        "'a'::mood NOT LIKE 'a'",
        "'a'::mood ILIKE 'a'",
        "'a'::mood NOT ILIKE 'a'",
        "'a'::mood SIMILAR TO 'a'",
        "'a'::mood NOT SIMILAR TO 'a'",
        "'a'::mood IN ('a'::mood)",
        "'a'::mood NOT IN ('a'::mood)",
        "'a'::mood BETWEEN 'a'::mood AND 'a'::mood",
        "'a'::mood NOT BETWEEN 'a'::mood AND 'a'::mood",
        "'a'::mood IS DISTINCT FROM 'a'::mood",
        "'a'::mood IS NOT DISTINCT FROM 'a'::mood",
        "CASE 'a'::mood WHEN 'a'::mood THEN true ELSE false END",
        "- 'a'::mood",
    ] {
        assert!(volatile(&moods, expression), "{expression}");
    }
    let plain = postgres("");
    for expression in [
        "'a' LIKE 'a'",
        "'a' SIMILAR TO 'a'",
        "1 IN (1, 2)",
        "1 NOT IN (1, 2)",
        "1 BETWEEN 0 AND 2",
        "1 IS DISTINCT FROM 2",
        "CASE 1 WHEN 1 THEN true ELSE false END",
        "-1 = -1",
    ] {
        assert!(!volatile(&plain, expression), "{expression}");
    }
}

/// A written cast runs the cast from its operand's type, so a literal read
/// by the type's input function runs none of the casts from other types.
#[test]
fn a_cast_to_a_user_type_or_its_arrays_reaches_its_volatile_function() {
    let database = ParseOptions::default()
        .with_postgres_catalog(PostgresCatalog::default().with_cast(
            PostgresCatalogCast::through_function(
                int(),
                app("coin"),
                CastContext::Explicit,
                app("flip"),
                [int()],
            ),
        ))
        .parse(
            &PostgreSqlDialect {},
            "CREATE SCHEMA app;
             CREATE TYPE app.coin AS (v INT);
             CREATE FUNCTION app.flip(INT) RETURNS app.coin LANGUAGE sql VOLATILE
                 AS 'SELECT ROW((random() < 0.5)::INT)::app.coin';",
        )
        .expect("schema parses");
    for expression in [
        "1::app.coin = '(1)'::app.coin",
        "((ARRAY[1]::app.coin[])[1]).v = 1",
        "((ARRAY[ARRAY[1]]::app.coin[][])[1][1]).v = 1",
        "((CAST(ARRAY[1] AS app.coin ARRAY))[1]).v = 1",
    ] {
        assert!(volatile(&database, expression), "{expression}");
    }
    for expression in ["1::BIGINT = 1", "(ARRAY[1]::BIGINT[])[1] = 1", "'(1)'::app.coin IS NULL"] {
        assert!(!volatile(&database, expression), "{expression}");
    }
}

#[test]
fn a_cast_to_an_array_type_itself_reaches_its_volatile_function() {
    let database = ParseOptions::default()
        .with_postgres_catalog(PostgresCatalog::default().with_cast(
            PostgresCatalogCast::through_function(
                app("coin"),
                TargetName::new("_bool", false).with_schema("pg_catalog", false),
                CastContext::Explicit,
                app("toss_all"),
                [app("coin")],
            ),
        ))
        .parse(
            &PostgreSqlDialect {},
            "CREATE SCHEMA app;
             CREATE TYPE app.coin AS (v INT);
             CREATE FUNCTION app.toss_all(app.coin) RETURNS BOOL[] LANGUAGE sql VOLATILE
                 AS 'SELECT ARRAY[random() < 0.5]';",
        )
        .expect("schema parses");
    for expression in
        ["('(1)'::app.coin::BOOL[])[1]", "(CAST('(1)'::app.coin AS BOOLEAN ARRAY))[1]"]
    {
        assert!(volatile(&database, expression), "{expression}");
    }
    assert!(!volatile(&database, "'t'::BOOL"));
}

#[test]
fn a_scalar_type_named_with_a_leading_underscore_is_no_array() {
    let database = ParseOptions::default()
        .with_postgres_catalog(PostgresCatalog::default().with_cast(
            PostgresCatalogCast::through_function(
                int(),
                app("_coin"),
                CastContext::Explicit,
                app("flip"),
                [int()],
            ),
        ))
        .parse(
            &PostgreSqlDialect {},
            "CREATE SCHEMA app;
             CREATE TYPE app._coin AS (v INT);
             CREATE FUNCTION app.flip(INT) RETURNS app._coin LANGUAGE sql VOLATILE
                 AS 'SELECT ROW((random() < 0.5)::INT)::app._coin';",
        )
        .expect("schema parses");
    assert!(volatile(&database, "(1::app._coin).v = 1"));
    assert!(!volatile(&database, "(ARRAY[1]::BIGINT[])[1] = 1"));
}

/// A comparison of two rows runs `record_eq` or `record_ne` between whole
/// rows and one comparison per field between row constructors, `=` for each
/// field of `IS [NOT] DISTINCT FROM`.
#[test]
fn row_comparisons_run_the_comparisons_of_their_fields() {
    let database = postgres(
        "CREATE TYPE mood AS ENUM ('a', 'b');
         CREATE FUNCTION toss_pair(a mood, b mood) RETURNS BOOL LANGUAGE sql VOLATILE
             AS 'SELECT random() < 0.5';
         CREATE OPERATOR = (LEFTARG = mood, RIGHTARG = mood, FUNCTION = toss_pair);
         CREATE TABLE notes (id INT PRIMARY KEY, body TEXT, feeling mood);",
    );
    let notes = database
        .table_by_target(TargetName::new("notes", false), IdentifierCase::Folded)
        .expect("lookup succeeds")
        .expect("notes exists");
    let scope = ExpressionScope::Trigger(notes);
    for expression in [
        "(OLD.*) IS NOT DISTINCT FROM (NEW.*)",
        "OLD.* IS DISTINCT FROM NEW.*",
        "OLD = NEW",
        "OLD <> NEW",
        "ROW(OLD.body) = ROW(NEW.body)",
        "ROW(OLD.body) IS NOT DISTINCT FROM ROW(NEW.body)",
        "(OLD.body, OLD.id) IS NOT DISTINCT FROM (NEW.body, NEW.id)",
        "(OLD.body, OLD.id) IS DISTINCT FROM (NEW.body, NEW.id)",
        "(OLD.body, OLD.id) = (NEW.body, NEW.id)",
        "OLD.body IS NOT DISTINCT FROM NEW.body",
    ] {
        assert_eq!(
            volatility(&database, &scope, expression),
            Volatility::Immutable,
            "{expression}"
        );
    }
    for expression in [
        "(OLD.feeling, OLD.id) IS NOT DISTINCT FROM (NEW.feeling, NEW.id)",
        "ROW(OLD.feeling, OLD.id) IS DISTINCT FROM ROW(NEW.feeling, NEW.id)",
        "(OLD.body, now()) IS NOT DISTINCT FROM (NEW.body, now())",
    ] {
        assert_ne!(
            volatility(&database, &scope, expression),
            Volatility::Immutable,
            "{expression}"
        );
    }
}

/// A row `<`, `<=`, `>` or `>=` runs the operator of that name on each
/// field pair, as PostgreSQL's `RowCompareExpr` compares them, so a check
/// PostgreSQL accepts in an index predicate runs nothing volatile.
#[test]
fn row_ordering_comparisons_run_the_ordering_operators_of_their_fields() {
    let database = postgres(
        "CREATE TYPE mood AS ENUM ('a', 'b');
         CREATE FUNCTION toss_pair(a mood, b mood) RETURNS BOOL LANGUAGE sql VOLATILE
             AS 'SELECT random() < 0.5';
         CREATE OPERATOR < (LEFTARG = mood, RIGHTARG = mood, FUNCTION = toss_pair);
         CREATE TABLE t (
             a INT, b INT, months INTERVAL, n INT, feeling mood,
             CHECK ((a, b) < (10, 20)),
             CHECK ((a, b) <= (b, a)),
             CHECK ((months, n) < (INTERVAL '30 days', 2))
         );",
    );
    let table = database
        .table_by_target(TargetName::new("t", false), IdentifierCase::Folded)
        .expect("lookup succeeds")
        .expect("t exists");
    let scope = ExpressionScope::Table(table);
    let checks = table.check_constraints(&database).expect("t is held").collect::<Vec<_>>();
    assert_eq!(checks.len(), 3);
    for check in checks {
        let expression = check.expression(&database);
        let context = ExpressionContext::for_expression(
            expression,
            &scope,
            &database,
            IdentifierCase::Folded,
        )
        .expect("check resolves");
        assert_eq!(
            context.function_volatility(expression).expect("check reads"),
            Volatility::Immutable,
            "{expression}"
        );
    }
    for expression in [
        "ROW(a, b) < ROW(10, 20)",
        "(a, b) >= (b, a)",
        "ROW(a, b) > (b, a)",
        "(a, feeling) <= (b, feeling)",
    ] {
        assert_eq!(
            volatility(&database, &scope, expression),
            Volatility::Immutable,
            "{expression}"
        );
    }
    for expression in ["(a, feeling) < (b, feeling)", "ROW(feeling) < ROW(feeling)"] {
        assert_eq!(volatility(&database, &scope, expression), Volatility::Volatile, "{expression}");
    }
}

#[test]
fn without_a_catalog_only_an_unknown_custom_operator_counts() {
    for database in [
        ParserDB::parse(&SQLiteDialect {}, "").expect("schema parses"),
        ParserDB::parse(&GenericDialect {}, "").expect("schema parses"),
    ] {
        assert!(volatile(&database, "1 OPERATOR(app.<?>) 1"));
        for expression in ["1 = 1", "CAST(1 AS INTEGER) = 1"] {
            assert!(!volatile(&database, expression), "{expression}");
        }
    }
}

/// An undeclared `$n` of a statement resolves as an unknown-type literal,
/// as PostgreSQL 18 resolves the parameters of a `PREPARE` naming no types,
/// so `lower($1)` selects the `IMMUTABLE` `lower(text)`.
#[test]
fn an_undeclared_statement_parameter_resolves_as_an_untyped_literal() {
    let database = postgres("CREATE TABLE notes (id INT PRIMARY KEY, body TEXT);");
    let text = OperandType::Known {
        type_name: TargetName::new("text", false).with_schema("pg_catalog", false),
        typmod: None,
    };
    for (condition, left_type) in [
        ("lower($1) = body", text.clone()),
        ("$1 = body", OperandType::UntypedLiteral),
        ("lower($1::text) = body", text.clone()),
        ("lower('x') = body", text),
        ("$1 = id", OperandType::UntypedLiteral),
    ] {
        let sql = format!("SELECT 1 FROM notes WHERE {condition}");
        let Statement::Query(query) =
            Parser::parse_sql(&PostgreSqlDialect {}, &sql).expect("statement parses").remove(0)
        else {
            panic!("{sql} is no query");
        };
        let SetExpr::Select(select) = query.body.as_ref() else { panic!("{sql} is no SELECT") };
        let Some(whole @ Expr::BinaryOp { left, .. }) = &select.selection else {
            panic!("{sql} compares nothing");
        };
        let context = ExpressionContext::new(&query, &database, IdentifierCase::Folded)
            .expect("statement resolves");
        for node in [whole, left.as_ref()] {
            assert_eq!(
                context.function_volatility(node).expect("node reads"),
                Volatility::Immutable,
                "{node} in {sql}"
            );
        }
        assert_eq!(context.type_of(left).expect("left operand types"), left_type, "{sql}");
    }
}

/// PostgreSQL picks the function a cast runs from the declared type of its
/// operand, whatever the checks of the tables and domains it reads leave the
/// operand to hold.
#[test]
fn checks_leave_the_functions_of_a_cast_alone() {
    let database = ParseOptions::default()
        .with_postgres_catalog(PostgresCatalog::default().with_cast(
            PostgresCatalogCast::through_function(
                int(),
                app("coin"),
                CastContext::Explicit,
                app("flip"),
                [int()],
            ),
        ))
        .parse(
            &PostgreSqlDialect {},
            "CREATE SCHEMA app;
             CREATE TYPE app.coin AS (v INT);
             CREATE FUNCTION app.flip(INT) RETURNS app.coin LANGUAGE sql VOLATILE
                 AS 'SELECT ROW((random() < 0.5)::INT)::app.coin';
             CREATE DOMAIN absent AS INT CHECK (VALUE IS NULL);
             CREATE TABLE free (x INT);
             CREATE TABLE nulled (x INT CHECK (x IS NULL));
             CREATE TABLE rowless (x INT NOT NULL CHECK (x IS NULL));
             CREATE TABLE typed (x absent);",
        )
        .expect("schema parses");
    for name in ["free", "nulled", "rowless", "typed"] {
        let table = database
            .table_by_target(TargetName::new(name, false), IdentifierCase::Folded)
            .expect("table resolves")
            .expect("table exists");
        let scope = ExpressionScope::Table(table);
        for expression in [
            "x::app.coin IS NULL".to_owned(),
            "ARRAY[x]::app.coin[] IS NULL".to_owned(),
            format!("(SELECT x FROM {name} LIMIT 1)::app.coin IS NULL"),
        ] {
            assert_eq!(
                volatility(&database, &scope, &expression),
                Volatility::Volatile,
                "{expression} over {name}"
            );
        }
        for expression in
            ["x::BIGINT > 0".to_owned(), format!("(SELECT x FROM {name} LIMIT 1)::BIGINT > 0")]
        {
            assert_eq!(
                volatility(&database, &scope, &expression),
                Volatility::Immutable,
                "{expression} over {name}"
            );
        }
    }
}

/// A function runs wherever in the expression it is written, so wrapping a
/// call, an operator or a cast in a query keeps its volatility.
#[test]
fn a_nested_query_runs_what_it_writes() {
    let database = postgres(
        "CREATE TABLE t (x INT, body TEXT);
         CREATE FUNCTION fixed() RETURNS BOOL LANGUAGE sql STABLE AS 'SELECT now() IS NOT NULL';
         CREATE FUNCTION pure(INT) RETURNS BOOL LANGUAGE sql IMMUTABLE AS 'SELECT $1 > 0';
         CREATE FUNCTION pure(TEXT) RETURNS BOOL LANGUAGE sql VOLATILE AS 'SELECT random() < 0.5';
         CREATE FUNCTION tossed() RETURNS BOOL LANGUAGE sql VOLATILE AS 'SELECT random() < 0.5';
         CREATE FUNCTION fixed_rows(INT) RETURNS SETOF INT LANGUAGE sql STABLE AS 'SELECT 1';
         CREATE FUNCTION tossed_rows(INT) RETURNS SETOF INT LANGUAGE sql VOLATILE
             AS 'SELECT 1 WHERE random() < 0.5';",
    );
    let table = database
        .table_by_target(TargetName::new("t", false), IdentifierCase::Folded)
        .expect("lookup succeeds")
        .expect("t exists");
    let scope = ExpressionScope::Table(table);
    for (expression, expected) in [
        ("(SELECT true)", Volatility::Immutable),
        ("(SELECT 1 + 1)", Volatility::Immutable),
        ("(SELECT x::BIGINT)", Volatility::Immutable),
        ("(SELECT pure(x))", Volatility::Immutable),
        ("(SELECT pure(body))", Volatility::Volatile),
        ("EXISTS (SELECT 1 FROM t AS inside WHERE inside.x = t.x + 1)", Volatility::Immutable),
        ("x IN (SELECT inside.x + 1 FROM t AS inside)", Volatility::Immutable),
        ("(SELECT inside.x::BIGINT FROM t AS inside LIMIT 1) > 0", Volatility::Immutable),
        ("(SELECT fixed())", Volatility::Stable),
        ("(SELECT (SELECT fixed()))", Volatility::Stable),
        ("(SELECT (SELECT fixed())::TEXT) = 'true'", Volatility::Stable),
        ("EXISTS (SELECT 1 WHERE fixed())", Volatility::Stable),
        ("EXISTS (WITH c AS (SELECT fixed() AS f) SELECT 1 FROM c WHERE c.f)", Volatility::Stable),
        ("(SELECT tossed())", Volatility::Volatile),
        ("(SELECT (SELECT tossed()))", Volatility::Volatile),
        ("fixed() AND (SELECT tossed())", Volatility::Volatile),
        ("(SELECT absent())", Volatility::Volatile),
        ("(SELECT (SELECT absent()))", Volatility::Volatile),
        ("EXISTS (SELECT 1 FROM fixed_rows(1))", Volatility::Stable),
        ("EXISTS (SELECT 1 FROM t AS a JOIN fixed_rows(1) AS b ON a.x = b)", Volatility::Stable),
        ("EXISTS (SELECT 1 FROM fixed_rows(x::SMALLINT))", Volatility::Stable),
        ("EXISTS (SELECT 1 FROM int4('1'))", Volatility::Immutable),
        ("EXISTS (SELECT 1 FROM generate_series(1, 3))", Volatility::Immutable),
        ("EXISTS (SELECT 1 FROM unnest(ARRAY[1, 2]))", Volatility::Immutable),
        ("EXISTS (SELECT 1 FROM fixed_rows((SELECT 1 + 1)))", Volatility::Stable),
        ("(SELECT 1 + 1 FROM tossed_rows(1))", Volatility::Volatile),
        ("EXISTS (SELECT 1 FROM tossed_rows(1))", Volatility::Volatile),
        ("EXISTS (SELECT 1 FROM t, LATERAL tossed_rows(t.x))", Volatility::Volatile),
        ("EXISTS (SELECT 1 FROM (SELECT 1 FROM tossed_rows(1)) AS a)", Volatility::Volatile),
        ("EXISTS (SELECT 1 FROM absent_rows(1))", Volatility::Volatile),
    ] {
        assert_eq!(volatility(&database, &scope, expression), expected, "{expression}");
    }
}

/// A call named through more parts than the lookup supports is an error at
/// any depth, and so is a node the context does not hold.
#[test]
fn a_name_the_lookup_refuses_fails_wherever_it_is_written() {
    let database = postgres("");
    let parse = |sql: &str| {
        Parser::new(&PostgreSqlDialect {})
            .try_with_sql(sql)
            .and_then(|mut parser| parser.parse_expr())
            .expect("expression parses")
    };
    let scope = ExpressionScope::Empty;
    for sql in ["a.b.c.f()", "(SELECT a.b.c.f())", "EXISTS (SELECT 1 FROM a.b.c.f(1))"] {
        let expression = parse(sql);
        let context = ExpressionContext::for_expression(
            &expression,
            &scope,
            &database,
            IdentifierCase::Folded,
        )
        .expect("expression binds");
        assert!(
            matches!(
                context.function_volatility(&expression),
                Err(LookupError::InvalidObjectName { .. })
            ),
            "{sql}"
        );
        assert!(
            matches!(
                context.function_volatility(&parse("1 + 1")),
                Err(LookupError::ExpressionNotInQuery { .. })
            ),
            "{sql}"
        );
    }
}
