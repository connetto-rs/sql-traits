//! The refusals PostgreSQL 18.7 reports while it parses an expression nesting
//! a query over tables `PUBLIC` holds no `SELECT` on, which PostgreSQL checks
//! once it runs the query.
#![cfg(feature = "canonicalize")]
#![expect(clippy::unwrap_used, reason = "Tests require parsed fixtures of a known shape.")]

use sql_traits::{
    prelude::*,
    structs::{ExpressionScope, SemanticProofs},
};
use sqlparser::{ast::DataType, dialect::PostgreSqlDialect, parser::Parser};
use sqlparser_expr_eval::{Guarantees, Raises, evaluate, sqlstate::pg};

const SCHEMA: &str = "CREATE TABLE t (id INT PRIMARY KEY, project_id INT, title TEXT);
     CREATE TABLE m (user_id TEXT, project_id INT);
     CREATE TABLE o (user_id INT, project_id INT);
     CREATE FUNCTION f(a INT) RETURNS SETOF INT LANGUAGE sql AS 'SELECT a';
     CREATE FUNCTION v(VARIADIC a INT[]) RETURNS SETOF INT LANGUAGE sql AS 'SELECT 1';
     CREATE FUNCTION w(b TEXT, VARIADIC a INT[]) RETURNS SETOF INT LANGUAGE sql AS 'SELECT 1';
     CREATE FUNCTION p(a ANYELEMENT) RETURNS SETOF INT LANGUAGE sql AS 'SELECT 1';
     CREATE DOMAIN positive AS INT CHECK (VALUE > 0);
     CREATE FUNCTION d(a positive) RETURNS SETOF INT LANGUAGE sql AS 'SELECT 1';
     CREATE FUNCTION misread() RETURNS INT LANGUAGE sql AS 'SELECT CAST(''x'' AS INT)';
     CREATE FUNCTION g(a INT, b INT) RETURNS SETOF INT LANGUAGE sql AS 'SELECT 1';
     CREATE FUNCTION grouped() RETURNS INT LANGUAGE sql
         AS 'SELECT (SELECT project_id FROM m GROUP BY project_id)';
     SET check_function_bodies = off;
     CREATE FUNCTION astray() RETURNS INT LANGUAGE sql AS 'SELECT nosuch FROM m';";

const MISSING: &str = "operator does not exist: text = integer";
const COMPARED: &str = "operator does not exist: text > numeric";
const UNTYPED: &str = "operator does not exist: integer = text";
const MISREAD: &str = "invalid input syntax for type integer: \"x\"";
const MISCOUNTED: &str = "invalid input syntax for type bigint: \"x\"";

/// What PostgreSQL raises while it parses each of `expressions`, written over
/// the rows of `t`, with its message.
fn refusals(expressions: &[&str]) -> Vec<(Option<Raises>, Option<String>)> {
    let dialect = &PostgreSqlDialect {};
    let database = ParserDB::parse(dialect, SCHEMA).unwrap();
    let table = database
        .table_by_target(TargetName::new("t", false), IdentifierCase::AsWritten)
        .unwrap()
        .unwrap();
    let scope = ExpressionScope::Table(table);
    let read = |sql: &&str| {
        let expression = Parser::new(dialect).try_with_sql(sql).unwrap().parse_expr().unwrap();
        let case = IdentifierCase::AsWritten;
        let mut proofs =
            SemanticProofs::for_expression(&expression, &scope, &database, case).unwrap();
        let read = evaluate(&expression, dialect, &mut proofs.view(), &Guarantees::new()).unwrap();
        (read.parse_refusal(), read.parse_refusal_message().map(str::to_owned))
    };
    expressions.iter().map(read).collect()
}

/// Asserts that PostgreSQL refuses each of `expressions` with `message`.
#[track_caller]
fn refuses(message: &str, expressions: &[&str]) {
    let sqlstate = if [MISREAD, MISCOUNTED].contains(&message) {
        pg::INVALID_TEXT_REPRESENTATION
    } else if message.starts_with("column") {
        pg::UNDEFINED_COLUMN
    } else if message.contains("FROM-clause entry") {
        pg::UNDEFINED_TABLE
    } else {
        pg::UNDEFINED_FUNCTION
    };
    let expected = (Some(Raises::Only(sqlstate)), Some(message.to_owned()));
    for (sql, refusal) in expressions.iter().zip(refusals(expressions)) {
        assert_eq!(refusal, expected, "{sql}");
    }
}

#[test]
fn a_query_that_parses_keeps_the_refusal_around_it() {
    refuses(
        MISSING,
        &[
            "title IN (SELECT project_id FROM m)",
            "title IN (SELECT project_id FROM m WHERE user_id = current_setting('app.u', true))",
            "title IN (SELECT project_id FROM m WHERE project_id / 0 > 1)",
            "title NOT IN (SELECT project_id FROM m WHERE project_id / 0 > 1)",
            "title IN (SELECT project_id FROM m WHERE NULL)",
            "EXISTS (SELECT 1 FROM m WHERE project_id = 1) OR title = project_id",
            "title IN (SELECT a.project_id FROM m AS a JOIN o AS b USING (project_id))",
            "title IN (SELECT o.project_id FROM m LEFT JOIN o ON o.project_id = m.project_id)",
            "title IN (SELECT project_id FROM m, f(m.project_id))",
            "title IN (SELECT p FROM f('1') AS p)",
            "title IN (SELECT p FROM f(1 / 0) AS p)",
            "title IN (SELECT p FROM g('1', 2) AS p)",
            "title IN (SELECT f(1))",
            "title IN (SELECT project_id AS x FROM m ORDER BY x)",
            "title IN (SELECT project_id FROM m ORDER BY 1 LIMIT 1 OFFSET 2)",
            "title IN (SELECT project_id FROM m LIMIT '1')",
            "title IN (SELECT project_id FROM m LIMIT -1)",
            "title IN (SELECT ALL project_id FROM m)",
            "title IN (SELECT DISTINCT project_id FROM m ORDER BY project_id)",
            "title IN (SELECT DISTINCT ON (project_id) project_id FROM m
                ORDER BY project_id, user_id)",
            "title IN (SELECT DISTINCT ON (project_id) project_id FROM m ORDER BY 1, user_id)",
            "title IN (SELECT DISTINCT ON ((project_id)) project_id AS x FROM m ORDER BY x, user_id)",
            "title IN (SELECT DISTINCT ON (1) project_id FROM m ORDER BY project_id, user_id)",
            "title IN (SELECT DISTINCT ON (project_id, project_id) project_id FROM m
                ORDER BY project_id, user_id)",
            "title IN (SELECT DISTINCT ON (project_id, user_id) project_id FROM m ORDER BY user_id)",
            "title IN (VALUES (1), (NULL) ORDER BY 1)",
            "title IN (VALUES (NULL), (1))",
            "title IN (VALUES (1), ('2'))",
            "title IN (VALUES ('1'), (1), (2))",
            "title IN (SELECT p FROM v('1') AS p)",
            "title IN (SELECT p FROM w('a', '1', '2') AS p)",
            "ARRAY(SELECT project_id FROM m) IS NULL OR title = project_id",
            "ARRAY(SELECT project_id FROM m WHERE project_id / 0 > 1) IS NULL OR title = project_id",
        ],
    );
}

#[test]
fn the_first_clause_postgresql_refuses_is_the_one_reported() {
    refuses(
        COMPARED,
        &[
            "title IN (SELECT project_id FROM m WHERE user_id > 1.5)",
            "(- title) IN (SELECT project_id FROM m WHERE user_id > 1.5)",
            "title IN (SELECT 'a' FROM m JOIN o ON m.user_id > 1.5 WHERE m.project_id = 'x')",
            "title IN (SELECT 'a' FROM m JOIN o ON m.user_id > 1.5, f('x'))",
            "title IN (SELECT 'a' FROM m JOIN o ON m.user_id > 1.5 JOIN f('x') ON true)",
            "title IN (SELECT user_id > 1.5 FROM m WHERE project_id = 'x')",
            "title IN (SELECT user_id > 1.5 FROM m ORDER BY project_id = 'x')",
            "title IN (SELECT 'a' FROM m ORDER BY user_id > 1.5 LIMIT 'x')",
            "title IN (SELECT DISTINCT ON (user_id > 1.5) 'a' FROM m LIMIT 'x')",
            "id = ANY (ARRAY(SELECT project_id FROM m WHERE user_id > 1.5))",
        ],
    );
    refuses(
        MISREAD,
        &[
            "title IN (SELECT 'a' FROM m WHERE project_id = 'x')",
            "title IN (SELECT 'a' FROM m WHERE project_id = 'x' ORDER BY user_id > 1.5)",
            "title IN (SELECT DISTINCT ON (user_id > 1.5) 'a' FROM m ORDER BY project_id = 'x')",
            "title IN (SELECT (SELECT project_id FROM o WHERE user_id > 'x') FROM m)",
            "title IN (VALUES (1), (true), (1 > 'x'))",
            "title IN (SELECT project_id FROM m LIMIT (1 > 'x'))",
            "id = ANY (ARRAY(SELECT project_id FROM m WHERE project_id = 'x'))",
            "title = ANY (ARRAY(SELECT project_id FROM m WHERE project_id = 'x'))",
            "ARRAY(SELECT project_id FROM m WHERE project_id = 'x') IS NULL OR title = project_id",
            "ARRAY(SELECT project_id, user_id FROM m WHERE project_id = 'x') IS NULL
                OR title = project_id",
            "ARRAY(SELECT * FROM m JOIN o USING (project_id) WHERE m.project_id = 'x') IS NULL
                OR title = project_id",
        ],
    );
}

/// PostgreSQL reads an untyped literal as the type its place gives it once it
/// parsed the clause, the arguments or the rows around it.
#[test]
fn a_literal_its_place_cannot_read_is_reported() {
    refuses(
        MISREAD,
        &[
            "title IN (SELECT project_id FROM m, f('x'))",
            "title IN (SELECT project_id FROM m, g('x', 'y'))",
            "title IN (SELECT project_id FROM m, g('y', CAST('x' AS INT)))",
            "title IN (SELECT p FROM v('1', 'x') AS p)",
            "title IN (SELECT p FROM w('a', '1', 'x') AS p)",
            "title IN (SELECT p FROM d('x') AS p)",
            "title IN (VALUES (1), ('x'))",
            "title IN (VALUES ('x'), (1))",
            "title IN (VALUES ('1'), ('x'), (1))",
            "(title, id) IN (VALUES (1, 'y'), ('x', 2))",
            "title IN (VALUES (1), ('x') ORDER BY 1 LIMIT 'y')",
        ],
    );
    refuses(
        MISCOUNTED,
        &[
            "title IN (SELECT project_id FROM m LIMIT 'x')",
            "title IN (SELECT project_id FROM m LIMIT 'y' OFFSET 'x')",
            "ARRAY(SELECT 'a' FROM m LIMIT 'x') IS NULL OR title = project_id",
        ],
    );
}

/// PostgreSQL makes an untyped literal `text` once it is an output column.
#[test]
fn an_untyped_output_is_text() {
    refuses(
        UNTYPED,
        &[
            "id IN (SELECT 'a' FROM m)",
            "id = (SELECT '1')",
            "id = (SELECT NULL)",
            "id IN (VALUES ('a'), ('b'))",
        ],
    );
}

/// PostgreSQL parses the body of a function apart from the call.
#[test]
fn a_function_body_hides_no_refusal() {
    refuses(
        MISSING,
        &[
            "title = grouped()",
            "title IN (SELECT x FROM grouped() AS x)",
            "title = misread()",
            "title = astray()",
            "title IN (SELECT x FROM misread() AS x)",
        ],
    );
}

#[test]
fn a_name_no_column_holds_is_the_refusal_reported() {
    refuses(
        "column \"nosuch\" does not exist",
        &[
            "nosuch IS NULL OR title = project_id",
            "nosuch = 1",
            "nosuch + 1 > 'x'",
            "title = nosuch",
            "lower(nosuch) = 'a'",
            "COALESCE(nosuch, title) = project_id",
            "nosuch IN (1, 2)",
            "CAST(nosuch AS INT) = 1",
            "title IN (SELECT project_id FROM m WHERE nosuch)",
            "title IN (SELECT project_id FROM m WHERE nosuch = 1)",
            "title IN (SELECT project_id FROM m WHERE nosuch IS NULL)",
            "title IN (SELECT project_id FROM m ORDER BY nosuch)",
            "title IN (SELECT m.project_id FROM m JOIN o ON nosuch IS NULL)",
            "EXISTS (SELECT nosuch FROM m) OR title = project_id",
            "EXISTS (VALUES (nosuch)) OR title = project_id",
            "EXISTS (SELECT nosuch FROM m WHERE user_id > 1.5)",
            "ARRAY(SELECT nosuch FROM m) IS NULL OR title = project_id",
        ],
    );
    refuses("column \"NoSuch\" does not exist", &["\"NoSuch\" IS NULL"]);
    refuses(
        "column t.nosuch does not exist",
        &[
            "t.nosuch IS NULL OR title = project_id",
            "public.t.nosuch IS NULL",
            "title IN (SELECT t.nosuch FROM m)",
        ],
    );
    refuses(
        "column m.nosuch does not exist",
        &["title IN (SELECT project_id FROM m WHERE m.nosuch IS NULL)"],
    );
    refuses("missing FROM-clause entry for table \"x\"", &["x.id IS NULL OR title = project_id"]);
    refuses(
        "missing FROM-clause entry for table \"o\"",
        &["title IN (SELECT o.project_id FROM m)"],
    );
}

#[test]
fn a_refusal_before_a_missing_column_is_the_one_reported() {
    refuses(MISSING, &["title = project_id OR nosuch IS NULL"]);
    refuses(MISREAD, &["1 > 'x' OR nosuch"]);
    refuses(
        COMPARED,
        &[
            "EXISTS (SELECT 1 FROM m WHERE user_id > 1.5 AND nosuch)",
            "EXISTS (SELECT nosuch FROM m JOIN o ON m.user_id > 1.5)",
        ],
    );
}

#[test]
fn a_whole_row_and_a_system_column_are_no_missing_column() {
    refuses(MISSING, &["t IS NULL OR title = project_id", "ctid IS NULL OR title = project_id"]);
}

/// The rows of a trigger, the parameters of a function and the value of a
/// domain are names their scope binds, beside which any other is missing.
#[test]
fn a_name_the_scope_binds_is_no_missing_column() {
    let dialect = &PostgreSqlDialect {};
    let database = ParserDB::parse(dialect, SCHEMA).unwrap();
    let case = IdentifierCase::AsWritten;
    let table = database.table_by_target(TargetName::new("t", false), case).unwrap().unwrap();
    let function = database.functions_named("g").next().unwrap();
    let integer = DataType::Integer(None);
    let read = |scope: &ExpressionScope<'_, '_, ParserDB>, sql: &str| {
        let expression = Parser::new(dialect).try_with_sql(sql).unwrap().parse_expr().unwrap();
        let mut proofs =
            SemanticProofs::for_expression(&expression, scope, &database, case).unwrap();
        let read = evaluate(&expression, dialect, &mut proofs.view(), &Guarantees::new()).unwrap();
        read.parse_refusal_message().map(str::to_owned)
    };
    let scopes = [
        (ExpressionScope::Trigger(table), "NEW.id IS NULL AND OLD.title IS NULL"),
        (ExpressionScope::FunctionBody(function), "a IS NULL AND g.b IS NULL AND $1 > 0"),
        (ExpressionScope::DomainValue(&integer), "VALUE > 0"),
    ];
    for (scope, bound) in &scopes {
        assert_eq!(read(scope, bound), None, "{bound}");
        assert_eq!(
            read(scope, &format!("{bound} AND nosuch IS NULL")).as_deref(),
            Some("column \"nosuch\" does not exist"),
            "{bound}"
        );
    }
}

/// PostgreSQL refuses each query, or accepts it where the read does not tell,
/// so the refusal around it is not known to be the one it reports.
#[test]
fn a_query_postgresql_may_refuse_hides_the_refusal_around_it() {
    let expressions = [
        "title IN (SELECT project_id FROM m WHERE user_id COLLATE \"C\" = user_id COLLATE \"POSIX\")",
        "title IN (SELECT project_id FROM m WHERE project_id)",
        "title IN (SELECT project_id FROM m WHERE count(*) > 1)",
        "title IN (SELECT project_id FROM m WHERE f(1) = 1)",
        "title IN (SELECT project_id FROM m WHERE row_number() OVER () = 1)",
        "title IN (SELECT project_id FROM m WHERE (SELECT max(m.project_id)) > 1)",
        "title IN (SELECT m.project_id FROM m JOIN o USING (user_id))",
        "title IN (SELECT m.project_id FROM m NATURAL JOIN o)",
        "title IN (SELECT a.project_id FROM m AS a, m AS a)",
        "title IN (SELECT m.project_id FROM m, m)",
        "title IN (SELECT project_id FROM m GROUP BY project_id)",
        "title IN (SELECT CASE WHEN true THEN f(1) END)",
        "title IN (SELECT count(count(*)) FROM m)",
        "title IN (SELECT count(*) + project_id FROM m)",
        "title IN (SELECT project_id FROM m ORDER BY count(*))",
        "title IN (SELECT row_number() OVER (ORDER BY user_id > 1.5) FROM m)",
        "title IN (SELECT project_id FROM m ORDER BY 2)",
        "title IN (SELECT project_id FROM m ORDER BY -1)",
        "title IN (SELECT project_id FROM m ORDER BY NULL)",
        "title IN (SELECT project_id FROM m ORDER BY ('x'))",
        "title IN (SELECT project_id FROM m ORDER BY '{}'::json)",
        "title IN (SELECT project_id FROM m ORDER BY project_id USING OPERATOR(pg_catalog.<))",
        "title IN (SELECT DISTINCT '{}'::json FROM m)",
        "title IN (SELECT DISTINCT project_id FROM m ORDER BY project_id + 1)",
        "title IN (SELECT DISTINCT ON (project_id) project_id FROM m ORDER BY user_id)",
        "title IN (SELECT DISTINCT ON (project_id) project_id FROM m ORDER BY 2)",
        "title IN (SELECT DISTINCT ON (user_id) project_id FROM m ORDER BY 1, user_id)",
        "EXISTS (SELECT DISTINCT ON (1) project_id, project_id FROM m ORDER BY 2)
            OR title = project_id",
        "title IN (SELECT DISTINCT ON (project_id, user_id) project_id FROM m
            ORDER BY project_id, project_id, user_id || 'a')",
        "title IN (SELECT project_id FROM m LIMIT true)",
        "title IN (SELECT project_id FROM m LIMIT m.project_id)",
        "title IN (SELECT project_id FROM m LIMIT CAST(m.project_id AS INT))",
        "title IN (SELECT project_id FROM m LIMIT project_id)",
        "title IN (SELECT project_id FROM m OFFSET project_id + 1)",
        "title IN (SELECT t.project_id FROM m AS t LIMIT t.project_id)",
        "title IN (SELECT project_id FROM m LIMIT t.id)",
        "title IN (SELECT project_id FROM m LIMIT f(1))",
        "title IN (SELECT project_id FROM m LIMIT nosuch)",
        "title IN (SELECT project_id FROM m, f(nosuch))",
        "EXISTS (SELECT 1 FROM nowhere) OR title = project_id",
        "EXISTS (SELECT nosuch FROM nowhere) OR title = project_id",
        "t.name IS NULL OR title = project_id",
        "CASE WHEN nosuch THEN true ELSE title = project_id END",
        "title IN (SELECT project_id FROM m LIMIT (SELECT 1))",
        "title IN (SELECT project_id FROM m ORDER BY ARRAY[project_id])",
        "EXISTS (SELECT *, project_id AS x FROM m ORDER BY x) OR title = project_id",
        "title IN (SELECT p FROM p('1') AS p)",
        "EXISTS (VALUES (1), ('x'), (true)) OR title = project_id",
        "EXISTS (VALUES (1), ('x'), (1.5)) OR title = project_id",
        "ARRAY(SELECT project_id, user_id FROM m) IS NULL OR title = project_id",
        "ARRAY(SELECT project_id FROM m WHERE project_id) IS NULL OR title = project_id",
        "ARRAY(SELECT project_id FROM m GROUP BY project_id) IS NULL OR title = project_id",
        "ARRAY(SELECT project_id FROM m
            WHERE user_id COLLATE \"C\" = user_id COLLATE \"POSIX\") IS NULL OR title = project_id",
        "title IN (VALUES (count(*)))",
        "title IN (VALUES (f(1)))",
    ];
    for (sql, refusal) in expressions.iter().zip(refusals(&expressions)) {
        assert_eq!(refusal, (Some(Raises::Any), None), "{sql}");
    }
}
