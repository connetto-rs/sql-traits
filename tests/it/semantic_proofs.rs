//! Canonical text of `CHECK` and policy expressions read through
//! [`SemanticProofs`] against the text PostgreSQL 18's `pg_get_constraintdef`
//! and `pg_get_expr` deparse them into.
#![expect(
    clippy::unwrap_used,
    clippy::unreachable,
    reason = "Fixtures must parse and hold the nodes they navigate to."
)]
#![expect(
    clippy::disallowed_methods,
    reason = "test code ships in no binary, so walking the tree directly costs nothing"
)]

use core::ops::ControlFlow;

use sql_traits::{errors::LookupError, prelude::*};
use sqlparser::{
    ast::{Expr, visit_expressions},
    dialect::PostgreSqlDialect,
    parser::Parser,
};
use sqlparser_canonicalize::{Canonicalizer, SemanticContext, Site};
use sqlparser_expr_eval::{
    Context, EvaluationSettings, Guarantees, QuantifiedCoercions, Type, evaluate,
    evaluate_with_facts,
};

const DDL: &str = "CREATE TYPE mood AS ENUM ('happy', 'sad');
CREATE DOMAIN dt AS TEXT;
CREATE DOMAIN dv AS VARCHAR(5);
CREATE TABLE u (x TEXT);
CREATE TABLE t (
    id INT PRIMARY KEY, s TEXT, i INT4, v VARCHAR(5), c CHAR(3), b INT8, h INT2, d dt, e dv,
    \"Mixed\" TEXT, m mood, n NUMERIC, day DATE, g UUID
);";

fn parse(sql: &str) -> Expr {
    Parser::new(&PostgreSqlDialect {}).try_with_sql(sql).unwrap().parse_expr().unwrap()
}

fn table(db: &ParserDB) -> &<ParserDB as DatabaseLike>::Table {
    db.table_by_target(TargetName::new("t", false), IdentifierCase::Folded).unwrap().unwrap()
}

/// The canonical text of `check`, read as a check constraint of `t`.
fn canonical(db: &ParserDB, check: &str) -> String {
    let expression = parse(check);
    let scope = ExpressionScope::Table(table(db));
    let mut proofs =
        SemanticProofs::for_expression(&expression, &scope, db, IdentifierCase::Folded).unwrap();
    Canonicalizer::normalize_with_context(
        &PostgreSqlDialect {},
        &expression,
        &mut proofs.view(),
        Site::Check,
    )
    .unwrap()
    .text()
    .to_string()
}

const USER_TYPES: &str = "CREATE SCHEMA app;
CREATE TYPE mood AS ENUM ('happy', 'sad');
CREATE TYPE app.tone AS ENUM ('low', 'high');
CREATE TYPE \"Mood\" AS ENUM ('a');
CREATE TYPE \"user\" AS ENUM ('a');
CREATE TYPE status AS ENUM ('a');
CREATE TYPE app.mood AS ENUM ('x');
CREATE TABLE t (m mood, ma mood[], o app.tone, q \"Mood\", u \"user\", st status);";

/// The canonical text of `check`, read as a check constraint of `t` by a
/// session whose `search_path` is `path`.
fn canonical_on_path(db: &ParserDB, check: &str, path: &[(&str, bool)]) -> String {
    let expression = parse(check);
    let scope = ExpressionScope::Table(table(db));
    let case = IdentifierCase::Folded;
    let mut proofs =
        SemanticProofs::for_expression_deparsed_on_path(&expression, &scope, db, case, path)
            .unwrap();
    Canonicalizer::normalize_with_context(
        &PostgreSqlDialect {},
        &expression,
        &mut proofs.view(),
        Site::Check,
    )
    .unwrap()
    .text()
    .to_string()
}

#[test]
fn user_types_read_as_the_reading_session_deparses_them() {
    let db = ParserDB::parse(&PostgreSqlDialect {}, USER_TYPES).unwrap();
    let public: &[(&str, bool)] = &[("public", false)];
    let app_first: &[(&str, bool)] = &[("app", false), ("public", false)];
    let empty: &[(&str, bool)] = &[];
    for (path, declared, deparsed) in [
        (public, "m <> 'sad'", "(m <> 'sad'::mood)"),
        (public, "m IN ('happy', 'sad')", "(m = ANY (ARRAY['happy'::mood, 'sad'::mood]))"),
        (public, "o = 'low'", "(o = 'low'::app.tone)"),
        (public, "q = 'a'", "(q = 'a'::\"Mood\")"),
        (public, "u = 'a'", "(u = 'a'::\"user\")"),
        (public, "st = 'a'", "(st = 'a'::status)"),
        (public, "ma = '{happy}'", "(ma = '{happy}'::mood[])"),
        (public, "o IN ('low', 'high')", "(o = ANY (ARRAY['low'::app.tone, 'high'::app.tone]))"),
        (public, "m::text = 'happy'", "((m)::text = 'happy'::text)"),
        (public, "m = 'happy'::text::mood", "(m = ('happy'::text)::mood)"),
        (app_first, "m <> 'sad'", "(m <> 'sad'::public.mood)"),
        (
            app_first,
            "m IN ('happy', 'sad')",
            "(m = ANY (ARRAY['happy'::public.mood, 'sad'::public.mood]))",
        ),
        (app_first, "o = 'low'", "(o = 'low'::tone)"),
        (app_first, "q = 'a'", "(q = 'a'::\"Mood\")"),
        (app_first, "ma = '{happy}'", "(ma = '{happy}'::public.mood[])"),
        (app_first, "o IN ('low', 'high')", "(o = ANY (ARRAY['low'::tone, 'high'::tone]))"),
        (empty, "m <> 'sad'", "(m <> 'sad'::public.mood)"),
        (empty, "o = 'low'", "(o = 'low'::app.tone)"),
        (empty, "q = 'a'", "(q = 'a'::public.\"Mood\")"),
        (empty, "u = 'a'", "(u = 'a'::public.\"user\")"),
        (empty, "st = 'a'", "(st = 'a'::public.status)"),
        (empty, "ma = '{happy}'", "(ma = '{happy}'::public.mood[])"),
        (empty, "m::text = 'happy'", "((m)::text = 'happy'::text)"),
    ] {
        assert_eq!(
            canonical_on_path(&db, declared, path),
            canonical_on_path(&db, deparsed, path),
            "{declared} on {path:?}"
        );
    }
}

#[test]
fn a_catalog_type_an_earlier_schema_hides_keeps_its_spelling() {
    let db = ParserDB::parse(
        &PostgreSqlDialect {},
        "CREATE TYPE text AS ENUM ('a'); CREATE TABLE t (s pg_catalog.text);",
    )
    .unwrap();
    let scope = ExpressionScope::Table(table(&db));
    let expression = parse("s <> ''");
    let case = IdentifierCase::Folded;
    for (path, proved) in
        [(&[("public", false)][..], true), (&[("public", false), ("pg_catalog", false)][..], false)]
    {
        let mut proofs =
            SemanticProofs::for_expression_deparsed_on_path(&expression, &scope, &db, case, path)
                .unwrap();
        let mut view = proofs.view();
        assert!(view.operator_coercions(&expression).unwrap().is_some(), "{path:?}");
        let spelling =
            view.type_spelling(&Type::Builtin(sql_values::postgres::BuiltinType::Text)).unwrap();
        assert_eq!(spelling.is_some(), proved, "{path:?}");
        if !proved {
            assert_eq!(canonical_on_path(&db, "s <> ''", path), "(s != '')", "{path:?}");
        }
    }
}

#[test]
fn declared_checks_read_as_postgresql_deparses_them() {
    let db = ParserDB::parse(&PostgreSqlDialect {}, DDL).unwrap();
    assert_eq!(canonical(&db, "s <> ''"), "(s != CAST('' AS TEXT))");
    assert_eq!(canonical(&db, "s IN ('a', 'b')"), "s = ANY(CAST('{a,b}' AS TEXT[]))");
    assert_eq!(canonical(&db, "i = '7'"), "(i = 7)");
    for (declared, deparsed) in [
        ("s <> ''", "(s <> ''::text)"),
        ("s IN ('a', 'b')", "(s = ANY (ARRAY['a'::text, 'b'::text]))"),
        ("i = '7'", "(i = 7)"),
        ("i = '007'", "(i = 7)"),
        ("i = ' 7'", "(i = 7)"),
        ("t.s <> ''", "(s <> ''::text)"),
        ("public.t.s <> ''", "(s <> ''::text)"),
        ("\"Mixed\" <> ''", "(\"Mixed\" <> ''::text)"),
        ("v = 'a'", "((v)::text = 'a'::text)"),
        (
            "v IN ('a', 'b')",
            "((v)::text = ANY ((ARRAY['a'::character varying, 'b'::character varying])::text[]))",
        ),
        ("i = '-7'", "(i = '-7'::integer)"),
        ("b = '7'", "(b = '7'::bigint)"),
        ("h = '07'", "(h = '7'::smallint)"),
        ("i = 1.5", "((i)::numeric = 1.5)"),
        ("c IN ('a', 'b')", "(c = ANY (ARRAY['a'::bpchar, 'b'::bpchar]))"),
        ("s IN ('a')", "(s = 'a'::text)"),
        ("i IN ('1', '2')", "(i = ANY (ARRAY[1, 2]))"),
        ("i IN (1, 2)", "(i = ANY (ARRAY[1, 2]))"),
        ("s = NULL", "(s = NULL::text)"),
        ("d = 'x'", "((d)::text = 'x'::text)"),
        ("e = 'a'", "((e)::text = 'a'::text)"),
        ("d IN ('a', 'b')", "((d)::text = ANY (ARRAY['a'::text, 'b'::text]))"),
        ("s NOT IN ('a', 'b')", "(s <> ALL (ARRAY['a'::text, 'b'::text]))"),
        (
            "s IN ('a', \"Mixed\", 'b')",
            "((s = ANY (ARRAY['a'::text, 'b'::text])) OR (s = \"Mixed\"))",
        ),
        ("s IN ('a', 'b') AND i > 0", "(((s = ANY (ARRAY['a'::text, 'b'::text])) AND (i > 0)))"),
        // A minus sign over a number is the one constant the grammar folds.
        ("i > -1", "(i > '-1'::integer)"),
        ("b > -1", "(b > '-1'::integer)"),
        ("h > -1", "(h > '-1'::integer)"),
        ("i > - (1)", "(i > '-1'::integer)"),
        ("i > -(-(1))", "(i > 1)"),
        ("i > -0", "(i > 0)"),
        ("i > -(-2147483648)", "(i > '2147483648'::bigint)"),
        ("b = -9223372036854775808", "(b = '-9223372036854775808'::bigint)"),
        ("b > -9223372036854775809", "((b)::numeric > '-9223372036854775809'::numeric)"),
        ("i IN (-1, -2)", "(i = ANY (ARRAY['-1'::integer, '-2'::integer]))"),
        ("h IN (-1, 2)", "(h = ANY (ARRAY['-1'::integer, 2]))"),
        ("n > -1.5", "(n > '-1.5'::numeric)"),
        ("n > -.5", "(n > '-0.5'::numeric)"),
        ("n > -00.50", "(n > '-0.50'::numeric)"),
        ("n > -5.", "(n > '-5'::numeric)"),
        ("n > -(-5.)", "(n > '5'::numeric)"),
        ("n > -(-1.5)", "(n > 1.5)"),
        ("n > -0.00", "(n > 0.00)"),
        ("n > -99999999999999999999", "(n > '-99999999999999999999'::numeric)"),
        // A conversion goes under a `COLLATE`, which a type without a
        // collation drops.
        ("s = 'a' COLLATE \"C\"", "(s = ('a'::text COLLATE \"C\"))"),
        ("v = 'a' COLLATE \"C\"", "((v)::text = ('a'::text COLLATE \"C\"))"),
        ("v COLLATE \"C\" = 'a'", "(((v)::text COLLATE \"C\") = 'a'::text)"),
        ("c = 'a' COLLATE \"C\"", "(c = ('a'::bpchar COLLATE \"C\"))"),
        ("d = 'x' COLLATE \"C\"", "((d)::text = ('x'::text COLLATE \"C\"))"),
        ("d COLLATE \"C\" = 'x'", "(((d)::text COLLATE \"C\") = 'x'::text)"),
        ("i = '1' COLLATE \"C\"", "(i = 1)"),
        ("i = '-1' COLLATE \"C\"", "(i = '-1'::integer)"),
        ("b = '7' COLLATE \"C\"", "(b = '7'::bigint)"),
        ("day = '2020-01-01' COLLATE \"C\"", "(day = '2020-01-01'::date)"),
        ("i = ('7')", "(i = 7)"),
        ("n = -1", "(n = ('-1'::integer)::numeric)"),
        ("h = -1", "(h = '-1'::integer)"),
        ("n IN (-1, 2)", "(n = ANY (ARRAY[('-1'::integer)::numeric, (2)::numeric]))"),
        ("b IN (-1, -2)", "(b = ANY (ARRAY[('-1'::integer)::bigint, ('-2'::integer)::bigint]))"),
        ("i IN ('1' COLLATE \"C\", '2')", "(i = ANY (ARRAY[1, 2]))"),
        // The array cast the deparse writes over the constructor is pushed
        // into its elements when PostgreSQL reads that deparse.
        (
            "v IN ('a', NULL)",
            "((v)::text = ANY ((ARRAY['a'::character varying, NULL::character varying])::text[]))",
        ),
        (
            "v IN ('a', NULL)",
            "((v)::text = ANY (ARRAY[('a'::character varying)::text, \
             (NULL::character varying)::text]))",
        ),
        // A policy, whose subquery keeps the qualified names it writes.
        (
            "EXISTS (SELECT 1 FROM u WHERE u.x = t.s AND u.x <> '')",
            "(EXISTS ( SELECT 1 FROM u WHERE ((u.x = t.s) AND (u.x <> ''::text))))",
        ),
    ] {
        assert_eq!(canonical(&db, declared), canonical(&db, deparsed), "{declared}");
    }
}

/// Every other binary operator, `LIKE`, `ILIKE` and `SIMILAR TO` read as the
/// operators and escape functions they become, and `BETWEEN` as its
/// comparisons with each bound.
#[test]
fn operators_matches_and_ranges_read_as_postgresql_deparses_them() {
    let db = ParserDB::parse(&PostgreSqlDialect {}, DDL).unwrap();
    for (declared, deparsed) in [
        ("s || 'x' <> ''", "(((s || 'x'::text) <> ''::text))"),
        ("v || 'x' <> ''", "((((v)::text || 'x'::text) <> ''::text))"),
        ("i + '1' > 0", "(((i + 1) > 0))"),
        ("n / 2 > 1", "(((n / (2)::numeric) > (1)::numeric))"),
        (
            "2 ^ i > 1",
            "((((2)::double precision ^ (i)::double precision) > (1)::double precision))",
        ),
        ("i % 2 = 0", "(((i % 2) = 0))"),
        ("s ~ '^a'", "((s ~ '^a'::text))"),
        ("s !~* '^a'", "((s !~* '^a'::text))"),
        ("s LIKE 'a%'", "((s ~~ 'a%'::text))"),
        ("s NOT LIKE 'a%'", "((s !~~ 'a%'::text))"),
        ("s ILIKE 'a%'", "((s ~~* 'a%'::text))"),
        ("s NOT ILIKE 'a%'", "((s !~~* 'a%'::text))"),
        ("s LIKE 'a!%' ESCAPE '!'", "((s ~~ like_escape('a!%'::text, '!'::text)))"),
        ("s SIMILAR TO 'a%'", "((s ~ similar_to_escape('a%'::text)))"),
        ("s NOT SIMILAR TO 'a%' ESCAPE '!'", "((s !~ similar_to_escape('a%'::text, '!'::text)))"),
        ("v LIKE 'a%'", "(((v)::text ~~ 'a%'::text))"),
        ("c LIKE 'a%'", "((c ~~ 'a%'::text))"),
        ("v SIMILAR TO 'a%'", "(((v)::text ~ similar_to_escape('a%'::text)))"),
        ("s LIKE s || '%'", "((s ~~ (s || '%'::text)))"),
        ("i BETWEEN 1 AND 10", "(((i >= 1) AND (i <= 10)))"),
        ("s BETWEEN 'a' AND 'z'", "(((s >= 'a'::text) AND (s <= 'z'::text)))"),
        ("i NOT BETWEEN '1' AND '10'", "(((i < 1) OR (i > 10)))"),
        ("v BETWEEN 'a' AND 'z'", "((((v)::text >= 'a'::text) AND ((v)::text <= 'z'::text)))"),
        ("n BETWEEN 1 AND 2.5", "(((n >= (1)::numeric) AND (n <= 2.5)))"),
        ("i BETWEEN -1 AND 1", "(((i >= '-1'::integer) AND (i <= 1)))"),
    ] {
        assert_eq!(canonical(&db, declared), canonical(&db, deparsed), "{declared}");
    }
}

/// `IN` list elements of another type than the array PostgreSQL builds read
/// as the casts the deparse writes, mixed fixed and varying character types
/// included, with the blanks of each constant kept as written.
#[test]
fn converted_list_elements_read_as_postgresql_deparses_them() {
    let db = ParserDB::parse(&PostgreSqlDialect {}, DDL).unwrap();
    for (declared, deparsed) in [
        ("c IN ('ab ', 'x'::text)", "(c = ANY (ARRAY['ab '::bpchar, ('x'::text)::bpchar]))"),
        (
            "c IN ('ab '::text, 'x'::text)",
            "(c = ANY (ARRAY[('ab '::text)::bpchar, ('x'::text)::bpchar]))",
        ),
        (
            "c IN ('ab '::text, 'ab '::text)",
            "(c = ANY (ARRAY[('ab '::text)::bpchar, ('ab '::text)::bpchar]))",
        ),
        ("c IN ('ab '::text)", "((c)::text = 'ab '::text)"),
        ("s IN ('ab ', 'x')", "(s = ANY (ARRAY['ab '::text, 'x'::text]))"),
        (
            "c IN ('x'::character(2), 'ab '::character varying)",
            "(c = ANY (ARRAY['x'::character(2), ('ab '::character varying)::bpchar]))",
        ),
        (
            "s IN ('ab '::character(3), 'x')",
            "(s = ANY (ARRAY[('ab '::character(3))::text, 'x'::text]))",
        ),
        (
            "s IN ('ab '::character varying, 'x'::character(2))",
            "(s = ANY (ARRAY[('ab '::character varying)::text, ('x'::character(2))::text]))",
        ),
        (
            "d IN ('a'::text, 'b'::character varying)",
            "((d)::text = ANY (ARRAY['a'::text, ('b'::character varying)::text]))",
        ),
        ("i IN (1, 2.5)", "((i)::numeric = ANY (ARRAY[(1)::numeric, 2.5]))"),
    ] {
        assert_eq!(canonical(&db, declared), canonical(&db, deparsed), "{declared}");
    }
}

/// `ANY`, `SOME` and `ALL` comparisons with arrays read as the conversions
/// PostgreSQL applies to the tested operand, the array and its elements.
#[test]
fn quantified_comparisons_read_as_postgresql_deparses_them() {
    let db = ParserDB::parse(&PostgreSqlDialect {}, DDL).unwrap();
    for (declared, deparsed) in [
        (
            "c = ANY (ARRAY['ab '::varchar, 'x'])",
            "(c = ANY ((ARRAY['ab '::character varying, 'x'::character varying])::bpchar[]))",
        ),
        (
            "c = ANY (ARRAY['x'::char(2), 'ab '::varchar])",
            "(c = ANY (ARRAY['x'::character(2), ('ab '::character varying)::bpchar]))",
        ),
        ("c = ANY (ARRAY['ab '::text])", "((c)::text = ANY (ARRAY['ab '::text]))"),
        ("c::text = ANY (ARRAY['ab ', 'x'])", "((c)::text = ANY (ARRAY['ab '::text, 'x'::text]))"),
        ("s = ANY (ARRAY['ab ', 'x'])", "(s = ANY (ARRAY['ab '::text, 'x'::text]))"),
        ("s = SOME (ARRAY['a'])", "(s = ANY (ARRAY['a'::text]))"),
        ("v = ANY (ARRAY['a', 'b'])", "((v)::text = ANY (ARRAY['a'::text, 'b'::text]))"),
        (
            "s <> ALL (ARRAY['a'::varchar, 'b'])",
            "(s <> ALL ((ARRAY['a'::character varying, 'b'::character varying])::text[]))",
        ),
        ("s = ANY (ARRAY['a', 'b']::text[])", "(s = ANY (ARRAY['a'::text, 'b'::text]))"),
        ("s = ANY ((ARRAY['a'])::text[])", "(s = ANY (ARRAY['a'::text]))"),
        (
            "s = ANY (ARRAY['a'::varchar]::text[])",
            "(s = ANY (ARRAY[('a'::character varying)::text]))",
        ),
        (
            "s = ANY (ARRAY['a'::varchar, 'b']::text[])",
            "(s = ANY (ARRAY[('a'::character varying)::text, 'b'::text]))",
        ),
        ("s = ANY (ARRAY['a'::text]::text[])", "(s = ANY (ARRAY['a'::text]))"),
        ("s = ANY (ARRAY[d, e]::text[])", "(s = ANY (ARRAY[(d)::text, (e)::text]))"),
        ("i = ANY (ARRAY['7'::int4]::int8[])", "(i = ANY (ARRAY[(7)::bigint]))"),
        ("(i > 0) = ANY (ARRAY[1]::bool[])", "((i > 0) = ANY (ARRAY[(1)::boolean]))"),
        ("s = ANY (ARRAY['a', 1]::text[])", "(s = ANY (ARRAY['a'::text, (1)::text]))"),
        ("s = ANY ('{a}'::varchar[])", "(s = ANY (('{a}'::character varying[])::text[]))"),
        ("n = ANY (ARRAY['1', '2']::int4[])", "(n = ANY ((ARRAY[1, 2])::numeric[]))"),
        ("i = ANY (ARRAY['1'::text]::int4[])", "(i = ANY (ARRAY[('1'::text)::integer]))"),
        ("n = ANY (ARRAY[-1, 2.5])", "(n = ANY (ARRAY[('-1'::integer)::numeric, 2.5]))"),
        ("b = ANY (ARRAY[-1, 2])", "(b = ANY (ARRAY['-1'::integer, 2]))"),
        ("i = ANY (ARRAY[-1]::int8[])", "(i = ANY (ARRAY[('-1'::integer)::bigint]))"),
        ("n = ANY (ARRAY[-1]::numeric(5,2)[])", "(n = ANY (ARRAY[('-1'::integer)::numeric(5,2)]))"),
        ("s = ANY (ARRAY[-1]::text[])", "(s = ANY (ARRAY[('-1'::integer)::text]))"),
        ("(i > 0) = ANY (ARRAY[-1]::bool[])", "((i > 0) = ANY (ARRAY[('-1'::integer)::boolean]))"),
        // A modifier applies to each element.
        ("c = ANY (ARRAY['ab ']::char(2)[])", "(c = ANY (ARRAY['ab '::character(2)]))"),
        (
            "c = ANY (ARRAY['a', NULL]::char(2)[])",
            "(c = ANY (ARRAY['a'::character(2), NULL::character(2)]))",
        ),
        ("c = ANY (ARRAY['x'::text]::char(2)[])", "(c = ANY (ARRAY[('x'::text)::character(2)]))"),
        (
            "c = ANY (ARRAY['ab '::char(3)]::char(2)[])",
            "(c = ANY (ARRAY[('ab '::character(3))::character(2)]))",
        ),
        (
            "c = ANY (ARRAY[c, v]::char(2)[])",
            "(c = ANY (ARRAY[(c)::character(2), (v)::character(2)]))",
        ),
        ("c = ANY (ARRAY[c]::char(3)[])", "(c = ANY (ARRAY[c]))"),
        (
            "v = ANY (ARRAY['abcdef']::varchar(2)[])",
            "((v)::text = ANY ((ARRAY['abcdef'::character varying(2)])::text[]))",
        ),
        (
            "c = ANY (ARRAY['a', NULL]::varchar[])",
            "(c = ANY (ARRAY[('a'::character varying)::bpchar, (NULL::character varying)::bpchar]))",
        ),
        ("n = ANY (ARRAY[1.5]::numeric(5,2)[])", "(n = ANY (ARRAY[1.5::numeric(5,2)]))"),
        ("n = ANY (ARRAY[1]::numeric(5,2)[])", "(n = ANY (ARRAY[(1)::numeric(5,2)]))"),
        // An untyped literal is the array of the operator's element type,
        // as `array_in` reads it and `array_out` writes it.
        ("s = ANY ('{a,b}')", "(s = ANY ('{a,b}'::text[]))"),
        ("s = ANY ('{ a , \"b c\" }')", "(s = ANY ('{a,\"b c\"}'::text[]))"),
        ("s = ANY ('{a,NULL,\"NULL\"}')", "(s = ANY ('{a,NULL,\"NULL\"}'::text[]))"),
        ("s = ANY ('{}')", "(s = ANY ('{}'::text[]))"),
        ("s = ANY ('[0:1]={a,b}')", "(s = ANY ('[0:1]={a,b}'::text[]))"),
        ("v = ANY ('{a}')", "((v)::text = ANY ('{a}'::text[]))"),
        ("n = ANY ('{01,2.50}')", "(n = ANY ('{1,2.50}'::numeric[]))"),
        ("i = ANY ('{1, 02}')", "(i = ANY ('{1,2}'::integer[]))"),
        ("i = ANY ('{{1,2},{3,4}}')", "(i = ANY ('{{1,2},{3,4}}'::integer[]))"),
        ("b <> ALL ('{1,2}')", "(b <> ALL ('{1,2}'::bigint[]))"),
        ("h = ANY ('{1}')", "(h = ANY ('{1}'::smallint[]))"),
        ("(i > 0) = ANY ('{t,FALSE}')", "((i > 0) = ANY ('{t,f}'::boolean[]))"),
        (
            "g = ANY ('{A0EEBC99-9C0B-4EF8-BB6D-6BB9BD380A11}')",
            "(g = ANY ('{a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11}'::uuid[]))",
        ),
        ("s = ANY (NULL)", "(s = ANY (NULL::text[]))"),
        (
            "'{\"b\": 1}'::jsonb = ANY ('{\"{\\\"b\\\":1,  \\\"a\\\":2}\"}')",
            "('{\"b\": 1}'::jsonb = ANY ('{\"{\\\"a\\\": 2, \\\"b\\\": 1}\"}'::jsonb[]))",
        ),
        ("day = ANY ('{2020-01-01}')", "(day = ANY ('{2020-01-01}'::date[]))"),
        ("s = ANY ('{ a }'::text[])", "(s = ANY ('{a}'::text[]))"),
        (
            "v = ANY ('{ab, c}'::varchar[])",
            "((v)::text = ANY (('{ab,c}'::character varying[])::text[]))",
        ),
    ] {
        assert_eq!(canonical(&db, declared), canonical(&db, deparsed), "{declared}");
    }
}

/// A value compared with each row of a subquery, by `[NOT] IN` or by `ANY`,
/// `SOME` or `ALL`, is converted as the operator PostgreSQL selects for it
/// and the subquery's output converts it, the subquery left as written.
#[test]
fn scalar_comparisons_with_subqueries_read_as_postgresql_deparses_them() {
    let db = ParserDB::parse(&PostgreSqlDialect {}, DDL).unwrap();
    let stored = "'a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11'::uuid";
    for (declared, deparsed) in [
        (
            "'A0EEBC99-9C0B-4EF8-BB6D-6BB9BD380A11' IN (SELECT g FROM t)",
            format!("({stored} IN (SELECT g FROM t))"),
        ),
        (
            "'A0EEBC99-9C0B-4EF8-BB6D-6BB9BD380A11' NOT IN (SELECT g FROM t)",
            format!("(NOT ({stored} IN (SELECT g FROM t)))"),
        ),
        ("'007' IN (SELECT i FROM t)", "(7 IN (SELECT i FROM t))".to_string()),
        ("v IN (SELECT s FROM t)", "((v)::text IN (SELECT s FROM t))".to_string()),
        (
            "'A0EEBC99-9C0B-4EF8-BB6D-6BB9BD380A11' = ANY (SELECT g FROM t)",
            format!("({stored} = ANY (SELECT g FROM t))"),
        ),
        (
            "'A0EEBC99-9C0B-4EF8-BB6D-6BB9BD380A11' = SOME ((SELECT g FROM t WHERE i > 0))",
            format!("({stored} = ANY (SELECT g FROM t WHERE i > 0))"),
        ),
        ("v = ANY (SELECT s FROM t)", "((v)::text = ANY (SELECT s FROM t))".to_string()),
        ("'007' <> ALL (SELECT i FROM t)", "(7 <> ALL (SELECT i FROM t))".to_string()),
    ] {
        assert_eq!(canonical(&db, declared), canonical(&db, &deparsed), "{declared}");
    }
}

/// A row compared with each row of a subquery, by `[NOT] IN` or by `ANY`,
/// `SOME` or `ALL`, converts each field as the operator PostgreSQL selects
/// between it and the output column at its position converts it, the row
/// spelled without `ROW` and a one-field row as its field alone.
#[test]
fn row_comparisons_with_subqueries_read_as_postgresql_deparses_them() {
    let db = ParserDB::parse(&PostgreSqlDialect {}, DDL).unwrap();
    let stored = "'a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11'::uuid";
    for (declared, deparsed) in [
        ("(v, i) IN (SELECT s, i FROM t)", "(((v)::text, i) IN (SELECT s, i FROM t))".to_string()),
        ("(i, v) IN (SELECT i, s FROM t)", "((i, (v)::text) IN (SELECT i, s FROM t))".to_string()),
        (
            "ROW(v, i) IN (SELECT s, i FROM t)",
            "(((v)::text, i) IN (SELECT s, i FROM t))".to_string(),
        ),
        (
            "(v, i) NOT IN (SELECT s, i FROM t)",
            "(NOT (((v)::text, i) IN (SELECT s, i FROM t)))".to_string(),
        ),
        (
            "(v, i) <> ALL (SELECT s, i FROM t)",
            "(((v)::text, i) <> ALL (SELECT s, i FROM t))".to_string(),
        ),
        (
            "(v, h) < ANY (SELECT s, i FROM t)",
            "(((v)::text, h) < ANY (SELECT s, i FROM t))".to_string(),
        ),
        (
            "(h, v) = SOME (SELECT i, s FROM t)",
            "((h, (v)::text) = ANY (SELECT i, s FROM t))".to_string(),
        ),
        (
            "('A0EEBC99-9C0B-4EF8-BB6D-6BB9BD380A11', '7') IN (SELECT g, b FROM t)",
            format!("(({stored}, '7'::bigint) IN (SELECT g, b FROM t))"),
        ),
        ("(h, '007') IN (SELECT b, i FROM t)", "((h, 7) IN (SELECT b, i FROM t))".to_string()),
        ("ROW(v) IN (SELECT s FROM t)", "((v)::text IN (SELECT s FROM t))".to_string()),
        ("ROW('007') = ANY (SELECT i FROM t)", "(7 = ANY (SELECT i FROM t))".to_string()),
        (
            "(v COLLATE \"C\", i) IN (SELECT s, i FROM t)",
            "((((v)::text COLLATE \"C\"), i) IN (SELECT s, i FROM t))".to_string(),
        ),
    ] {
        assert_eq!(canonical(&db, declared), canonical(&db, &deparsed), "{declared}");
    }
}

/// A row compared with the rows a set-returning function outputs converts
/// each field into the type of the function's output column at its
/// position.
#[test]
fn a_row_compared_with_function_rows_converts_each_field() {
    let db = ParserDB::parse(
        &PostgreSqlDialect {},
        "CREATE TABLE t (org UUID, kind VARCHAR(16));
        CREATE FUNCTION caps() RETURNS TABLE (org UUID, kind TEXT) LANGUAGE sql
            AS $$SELECT NULL::uuid, 'a'::text$$;",
    )
    .unwrap();
    let expression = parse("(org, kind) IN (SELECT * FROM caps())");
    let scope = ExpressionScope::Table(table(&db));
    let mut proofs =
        SemanticProofs::for_expression(&expression, &scope, &db, IdentifierCase::Folded).unwrap();
    let mut view = proofs.view();
    let coercions = view.quantified_coercions(&expression).unwrap().unwrap();
    let QuantifiedCoercions::Row(fields) = coercions else {
        unreachable!("expected row comparisons")
    };
    let spelled: Vec<Option<String>> = fields
        .iter()
        .map(|field| {
            let comparison = field.as_ref().unwrap();
            comparison.left.as_ref().filter(|conversion| !conversion.steps.is_empty()).map(
                |conversion| view.type_spelling(&conversion.target).unwrap().unwrap().to_string(),
            )
        })
        .collect();
    assert_eq!(spelled, [None, Some("TEXT".to_string())]);
}

/// Two row constructors compared by `=`, `<>`, `<`, `<=`, `>`, `>=` or
/// `IS [NOT] DISTINCT FROM` resolve one comparison per field pair, `=` for
/// the last, each operand converted as the same comparison written alone
/// converts it, and a pair no operator compares left unproved at its
/// position.
#[test]
fn row_comparisons_prove_each_field_comparison() {
    type Spelled = Option<Vec<Option<(Option<String>, Option<String>)>>>;
    let db = ParserDB::parse(&PostgreSqlDialect {}, DDL).unwrap();
    let scope = ExpressionScope::Table(table(&db));
    let text = || Some("TEXT".to_string());
    for (declared, expected) in [
        ("(v, i) = (s, b)", Some(vec![Some((text(), None)), Some((None, None))])),
        ("(v, i) <> (s, b)", Some(vec![Some((text(), None)), Some((None, None))])),
        ("ROW(v, i) = ROW(s, b)", Some(vec![Some((text(), None)), Some((None, None))])),
        ("(i, s) = (b, v)", Some(vec![Some((None, None)), Some((None, text()))])),
        ("(v, m) = (s, g)", Some(vec![Some((text(), None)), None])),
        ("(v, i) < (s, b)", Some(vec![Some((text(), None)), Some((None, None))])),
        ("(v, i) = (s, b, h)", None),
        (
            "(v, i) IS NOT DISTINCT FROM (s, b)",
            Some(vec![Some((text(), None)), Some((None, None))]),
        ),
        (
            "ROW(i, s) IS DISTINCT FROM ROW(b, v)",
            Some(vec![Some((None, None)), Some((None, text()))]),
        ),
        ("(v, i) IN (SELECT s, b FROM t)", None),
        ("v = s", None),
    ] {
        let expression = parse(declared);
        let mut proofs =
            SemanticProofs::for_expression(&expression, &scope, &db, IdentifierCase::Folded)
                .unwrap();
        let mut view = proofs.view();
        let fields = view.row_coercions(&expression).unwrap();
        let spell = |conversion: Option<&sqlparser_expr_eval::Coercion<_, _>>| {
            conversion.filter(|conversion| !conversion.steps.is_empty()).map(|conversion| {
                view.type_spelling(&conversion.target).unwrap().unwrap().to_string()
            })
        };
        let spelled: Spelled = fields.map(|fields| {
            fields
                .iter()
                .map(|field| {
                    field.as_ref().map(|comparison| {
                        (spell(comparison.left.as_ref()), spell(comparison.right.as_ref()))
                    })
                })
                .collect()
        });
        assert_eq!(spelled, expected, "{declared}");
    }
    // A one-field row comparison is the comparison of its field.
    let expression = parse("ROW(v) = ROW(s)");
    let mut proofs =
        SemanticProofs::for_expression(&expression, &scope, &db, IdentifierCase::Folded).unwrap();
    let mut view = proofs.view();
    let fields = view.row_coercions(&expression).unwrap().unwrap();
    assert_eq!(view.operator_coercions(&expression).unwrap().as_ref(), fields[0].as_ref());
}

/// A row `=` or `<>` reads as the field comparisons PostgreSQL deparses it
/// into, each field converted as its own comparison converts it.
#[test]
fn row_equalities_read_as_postgresql_deparses_them() {
    let db = ParserDB::parse(&PostgreSqlDialect {}, DDL).unwrap();
    for (declared, deparsed) in [
        ("(v, i) = (s, b)", "(((v)::text = s) AND (i = b))"),
        ("ROW(v, i) = ROW(s, b)", "(((v)::text = s) AND (i = b))"),
        ("(v, i) <> (s, b)", "(((v)::text <> s) OR (i <> b))"),
    ] {
        assert_eq!(canonical(&db, declared), canonical(&db, deparsed), "{declared}");
    }
}

/// A literal read as `uuid`, untyped beside a `uuid` operand or written
/// under a cast, is the canonical value `uuid_in` reads it as, a cast over it
/// staying as written.
#[test]
fn uuid_literals_read_as_the_values_postgresql_stores() {
    let db = ParserDB::parse(&PostgreSqlDialect {}, DDL).unwrap();
    let stored = "'a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11'::uuid";
    for (declared, deparsed) in [
        ("g = 'A0EEBC99-9C0B-4EF8-BB6D-6BB9BD380A11'", format!("(g = {stored})")),
        ("g <> '{a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11}'", format!("(g <> {stored})")),
        ("g = 'a0eebc999c0b4ef8bb6d6bb9bd380a11'", format!("(g = {stored})")),
        ("g = 'a0ee-bc99-9c0b4ef8-bb6d-6bb9-bd38-0a11'", format!("(g = {stored})")),
        (
            "g IN ('A0EEBC99-9C0B-4EF8-BB6D-6BB9BD380A11', '{a0eebc999c0b4ef8bb6d6bb9bd380a12}')",
            format!("(g = ANY (ARRAY[{stored}, 'a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a12'::uuid]))"),
        ),
        (
            "g BETWEEN 'A0EEBC99-9C0B-4EF8-BB6D-6BB9BD380A11' AND \
             'B0EEBC99-9C0B-4EF8-BB6D-6BB9BD380A11'",
            format!("((g >= {stored}) AND (g <= 'b0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11'::uuid))"),
        ),
        (
            "s = 'A0EEBC99-9C0B-4EF8-BB6D-6BB9BD380A11'::uuid::text",
            format!("(s = ({stored})::text)"),
        ),
        ("g = uuid 'A0EEBC99-9C0B-4EF8-BB6D-6BB9BD380A11'", format!("(g = {stored})")),
        ("g = CAST('{A0EEBC99-9C0B-4EF8-BB6D-6BB9BD380A11}' AS uuid)", format!("(g = {stored})")),
        ("g = ('A0EEBC99-9C0B-4EF8-BB6D-6BB9BD380A11')::uuid", format!("(g = {stored})")),
        ("i = '007'::int4", "(i = 7)".to_string()),
        ("g = uuid('A0EEBC99-9C0B-4EF8-BB6D-6BB9BD380A11')", format!("(g = {stored})")),
        ("s = int4('007')::text", "(s = (7)::text)".to_string()),
    ] {
        assert_eq!(canonical(&db, declared), canonical(&db, &deparsed), "{declared}");
    }
}

/// A typed string of a type whose input is not read here is the cast of its
/// literal the grammar reads it as, to the type as written.
#[test]
fn typed_strings_read_as_casts_of_their_literals() {
    let db = ParserDB::parse(&PostgreSqlDialect {}, DDL).unwrap();
    for (declared, deparsed) in [
        ("day = DATE '2020-01-01'", "(day = '2020-01-01'::date)"),
        ("m = mood 'happy'", "(m = 'happy'::mood)"),
        ("day < TIMESTAMP '2030-01-01 00:00:00'", "(day < '2030-01-01 00:00:00'::timestamp)"),
        ("s = TEXT 'x'", "(s = 'x'::text)"),
    ] {
        assert_eq!(canonical(&db, declared), canonical(&db, deparsed), "{declared}");
    }
}

/// An interval literal, a cast of one and its deparse prove one constant.
#[test]
fn interval_literals_read_as_postgresql_deparses_them() {
    let db = ParserDB::parse(&PostgreSqlDialect {}, "CREATE TABLE t (x INTERVAL, at TIMESTAMPTZ);")
        .unwrap();
    for (declared, deparsed) in [
        ("at > now() - interval '2562048 hours'", "(at > (now() - '2562048:00:00'::interval))"),
        ("at > now() - interval 'infinity'", "(at > (now() - 'infinity'::interval))"),
        (
            "at > now() - interval '-2147483648 days'",
            "(at > (now() - '-2147483648 days'::interval))",
        ),
        (
            "at > now() - (interval '90 minutes')::interval hour",
            "(at > (now() - '01:30:00'::interval hour))",
        ),
        (
            "at > now() - (interval '90 minutes')::interval hour",
            "(at > (now() - '01:00:00'::interval hour))",
        ),
        ("at > (now() - interval '1 hour')::date", "(at > ((now() - '01:00:00'::interval))::date)"),
        ("at > now() - '90 minutes'::interval", "(at > (now() - '01:30:00'::interval))"),
        (
            "at BETWEEN now() - interval '1 day' AND now()",
            "((at >= (now() - '1 day'::interval)) AND (at <= now()))",
        ),
        ("x > interval '90' minute", "(x > '01:30:00'::interval minute)"),
        ("x > interval '90 minutes' hour", "(x > '01:00:00'::interval hour)"),
        ("x > '90 minutes'::interval hour", "(x > '01:00:00'::interval hour)"),
        ("x > (interval '90 minutes' hour)::interval", "(x > '01:00:00'::interval)"),
        (
            "x > (interval '90 minutes' hour)::interval minute",
            "(x > ('01:00:00'::interval hour)::interval minute)",
        ),
        (
            "x > ((interval '90 minutes')::interval hour)::interval minute",
            "(x > ('01:30:00'::interval hour)::interval minute)",
        ),
        (
            "x > ((interval '90 minutes')::interval hour)::interval hour",
            "(x > '01:30:00'::interval hour)",
        ),
        (
            "x > ((interval '90 minutes')::interval hour)::interval",
            "(x > ('01:30:00'::interval hour)::interval)",
        ),
        (
            "x > interval '1.123456789 seconds' second(3)",
            "(x > '00:00:01.123'::interval second(3))",
        ),
        ("x > interval '1.5' second(9)", "(x > '00:00:01.5'::interval second(6))"),
        (
            "x > interval '1 day 2:03:04.5' day to second(1)",
            "(x > '1 day 02:03:04.5'::interval day to second(1))",
        ),
        ("x > CAST('90 minutes' AS interval(2))", "(x > '01:30:00'::interval(2))"),
        ("x > interval '-infinity' year", "(x > '-infinity'::interval year)"),
        ("x > '1 hour'::interval::interval", "(x > '01:00:00'::interval)"),
        (
            "x > interval '1 year 2 mons 3 days -04:05:06.7'",
            "(x > '1 year 2 mons 3 days -04:05:06.7'::interval)",
        ),
        ("x > '1 hour'", "(x > '01:00:00'::interval)"),
        ("x IN ('1 hour')", "(x = '01:00:00'::interval)"),
        (
            "x IN ('1 hour', '2 hours')",
            "(x = ANY (ARRAY['01:00:00'::interval, '02:00:00'::interval]))",
        ),
        ("x > interval '2 days' - '1 hour'", "(x > ('2 days'::interval - '01:00:00'::interval))"),
        ("x > interval '2' year", "(x > '2 years'::interval year)"),
        ("x > '2'::interval year", "(x > '2 years'::interval year)"),
        ("x > '90'::interval minute", "(x > '01:30:00'::interval minute)"),
        ("x > CAST('3' AS interval day)", "(x > '3 days'::interval day)"),
        ("x > interval '14' month", "(x > '1 year 2 mons'::interval month)"),
        ("x > interval '3' day", "(x > '3 days'::interval day)"),
        ("x > interval '1-2' year to month", "(x > '1 year 2 mons'::interval year to month)"),
        ("x > interval '3 4' day to hour", "(x > '3 days 04:00:00'::interval day to hour)"),
        ("x > interval '3 4:05' day to minute", "(x > '3 days 04:05:00'::interval day to minute)"),
        ("x > interval '4:05' hour to minute", "(x > '04:05:00'::interval hour to minute)"),
        ("x > interval '4:05:06.5' hour to second", "(x > '04:05:06.5'::interval hour to second)"),
        ("x > interval '05:06' minute to second", "(x > '00:05:06'::interval minute to second)"),
    ] {
        assert_eq!(canonical(&db, declared), canonical(&db, deparsed), "{declared}");
    }
}

/// An interval literal the input refuses, which PostgreSQL refuses to store,
/// proves no constant.
#[test]
fn a_refused_interval_literal_proves_no_constant() {
    let db = ParserDB::parse(&PostgreSqlDialect {}, "CREATE TABLE t (x INTERVAL);").unwrap();
    let scope = ExpressionScope::Table(table(&db));
    for check in [
        "interval '178956971 years'",
        "'1 fortnight'::interval",
        "interval '1' hour(2)",
        "interval '1' hour to day",
        "interval 1 day",
    ] {
        let expression = parse(check);
        let mut proofs =
            SemanticProofs::for_expression(&expression, &scope, &db, IdentifierCase::Folded)
                .unwrap();
        let evaluation =
            evaluate(&expression, &PostgreSqlDialect {}, &mut proofs.view(), &Guarantees::new())
                .unwrap();
        assert!(evaluation.constant_value().is_none(), "{check}");
    }
}

/// What `text` evaluates to through the semantic proofs of `db` over an
/// empty scope.
fn proved_evaluation(
    db: &ParserDB,
    text: &str,
) -> sqlparser_expr_eval::Evaluation<sql_traits::structs::CatalogType> {
    let expression = parse(text);
    let mut proofs = SemanticProofs::for_expression(
        &expression,
        &ExpressionScope::Empty,
        db,
        IdentifierCase::Folded,
    )
    .unwrap();
    evaluate(&expression, &PostgreSqlDialect {}, &mut proofs.view(), &Guarantees::new()).unwrap()
}

/// A cast with no `pg_cast` entry, such as `boolean` to `bigint`, always
/// raises `42846` as PostgreSQL 18 refuses it, while a cast the catalog holds
/// still folds.
#[test]
fn a_cast_without_a_catalog_entry_always_raises_cannot_coerce() {
    use sql_values::postgres::PgValue;
    use sqlparser_expr_eval::{Raises, sqlstate::pg};

    let db = ParserDB::parse(&PostgreSqlDialect {}, "").unwrap();
    let read = |text: &str| proved_evaluation(&db, text);
    for text in ["CAST(true AS bigint)", "CAST(CAST('t' AS boolean) AS bigint)"] {
        let evaluation = read(text);
        assert!(evaluation.always_raises(), "{text}");
        assert_eq!(evaluation.raises(), Raises::Only(pg::CANNOT_COERCE), "{text}");
    }
    assert_eq!(read("CAST(true AS integer)").constant_value(), Some(&PgValue::Integer(1)));
}

/// Two different explicit collations meeting in a comparison always raise
/// `42P21` as PostgreSQL 18 refuses them, while one collation named twice
/// compares.
#[test]
fn two_explicit_collations_always_raise_collation_mismatch() {
    use sqlparser_expr_eval::{Raises, sqlstate::pg};

    let db = ParserDB::parse(&PostgreSqlDialect {}, "CREATE COLLATION c1 FROM \"C\";").unwrap();
    let read = |text: &str| proved_evaluation(&db, text);
    for text in [
        "'a' COLLATE \"C\" = 'b' COLLATE \"POSIX\"",
        "'a'::text COLLATE \"C\" < 'b'::text COLLATE \"default\"",
        "'a' COLLATE c1 = 'b' COLLATE \"C\"",
    ] {
        let evaluation = read(text);
        assert!(evaluation.always_raises(), "{text}");
        assert_eq!(evaluation.raises(), Raises::Only(pg::COLLATION_MISMATCH), "{text}");
    }
    for text in ["'a' COLLATE \"C\" = 'b' COLLATE \"C\"", "'a' COLLATE c1 = 'b' COLLATE c1"] {
        assert_eq!(read(text).raises(), Raises::Never, "{text}");
    }
}

/// An operator or a call PostgreSQL 18 cannot resolve while it parses raises
/// its SQLSTATE even under a disjunction an earlier `TRUE` decides.
#[test]
fn an_operator_or_call_refused_while_parsing_always_raises() {
    use sqlparser_expr_eval::{Outcomes, Raises, sqlstate::pg};

    let db =
        ParserDB::parse(&PostgreSqlDialect {}, "CREATE TABLE t (id INT PRIMARY KEY, n BIGINT);")
            .unwrap();
    let read = |text: &str| proved_evaluation(&db, text);
    for (text, sqlstate) in [
        (
            "('2024-03-31 00:30:00+00' > timestamptz '2024-01-31 23:00:00+00') \
             OR (('2024-01-31' + NULL) = ('2024-01-31' + NULL))",
            pg::AMBIGUOUS_FUNCTION,
        ),
        ("TRUE OR 1 = TRUE", pg::UNDEFINED_FUNCTION),
        ("TRUE OR -TRUE IS NULL", pg::UNDEFINED_FUNCTION),
        ("TRUE OR 1 IN (TRUE, 2)", pg::UNDEFINED_FUNCTION),
        ("TRUE OR (1, 2) = (TRUE, 2)", pg::UNDEFINED_FUNCTION),
        ("TRUE OR 1 BETWEEN TRUE AND 2", pg::UNDEFINED_FUNCTION),
        ("TRUE OR 1 = ANY(ARRAY[TRUE])", pg::UNDEFINED_FUNCTION),
        ("TRUE OR CASE 1 WHEN TRUE THEN TRUE END", pg::UNDEFINED_FUNCTION),
        ("TRUE OR 1 LIKE 'a'", pg::UNDEFINED_FUNCTION),
        ("TRUE OR 'a' LIKE 'b' ESCAPE 1", pg::UNDEFINED_FUNCTION),
        ("TRUE OR (1 AT TIME ZONE 'x') IS NULL", pg::UNDEFINED_FUNCTION),
        ("TRUE OR array_length(NULL, 1) = 1", pg::DATATYPE_MISMATCH),
        ("TRUE OR row_number() = 1", pg::WRONG_OBJECT_TYPE),
        ("TRUE OR count(DISTINCT 1) OVER () = 1", pg::FEATURE_NOT_SUPPORTED),
    ] {
        let evaluation = read(text);
        assert!(evaluation.always_raises(), "{text}: {evaluation:?}");
        assert_eq!(evaluation.raises(), Raises::Only(sqlstate), "{text}");
    }
    assert_eq!(read("TRUE OR 1 = 2").outcomes(), Outcomes::TRUE);
}

/// Storage witnesses are independent of the reading session's type spellings.
#[test]
fn uuid_storage_witnesses_preserve_type_visibility() {
    let db = ParserDB::parse(
        &PostgreSqlDialect {},
        "CREATE SCHEMA app; CREATE TYPE app.uuid AS ENUM ('a'); CREATE DOMAIN \"UUID\" AS TEXT;
         CREATE TABLE t (g pg_catalog.uuid);",
    )
    .unwrap();
    let scope = ExpressionScope::Table(table(&db));
    let case = IdentifierCase::Folded;
    let literal = "'A0EEBC99-9C0B-4EF8-BB6D-6BB9BD380A11'";
    let hidden: &[(&str, bool)] = &[("app", false), ("pg_catalog", false)];
    for (path, check) in [
        (hidden, format!("g = {literal}")),
        (hidden, format!("{literal}::pg_catalog.uuid")),
        (&[("public", false)][..], format!("{literal}::\"UUID\"")),
    ] {
        let expression = parse(&check);
        let mut proofs =
            SemanticProofs::for_expression_deparsed_on_path(&expression, &scope, &db, case, path)
                .unwrap();
        let mut view = proofs.view();
        if matches!(expression, Expr::BinaryOp { .. }) {
            assert!(view.operator_coercions(&expression).unwrap().is_some(), "{check}");
            assert!(
                view.type_spelling(&Type::Builtin(sql_values::postgres::BuiltinType::Uuid))
                    .unwrap()
                    .is_none(),
                "{check}"
            );
        }
        assert_eq!(
            view.stores_constant(&expression).unwrap(),
            check.ends_with("::pg_catalog.uuid"),
            "{check}",
        );
        let expected = if matches!(expression, Expr::BinaryOp { .. }) {
            format!("(g = {literal})")
        } else if check.ends_with("::\"UUID\"") {
            format!("CAST(CAST({literal} AS TEXT) AS \"UUID\")")
        } else {
            Canonicalizer::new(&PostgreSqlDialect {})
                .normalize_where_clause(Some(&expression))
                .unwrap()
        };
        assert_eq!(canonical_on_path(&db, &check, path), expected, "{check}");
    }
    let visible = parse(&format!("{literal}::pg_catalog.uuid"));
    let public = [("public", false)];
    let mut proofs =
        SemanticProofs::for_expression_deparsed_on_path(&visible, &scope, &db, case, &public)
            .unwrap();
    assert!(proofs.view().stores_constant(&visible).unwrap());
}

#[test]
fn operations_render_only_the_conversions_their_context_proves() {
    let db = ParserDB::parse(&PostgreSqlDialect {}, DDL).unwrap();
    for (check, expected) in [
        ("s = 1", "(s = 1)"),
        ("m = 'happy'", "(m = 'happy')"),
        ("n = -1", "(n = CAST('-1' AS NUMERIC))"),
        ("n > -1e3", "(n > CAST('-1000' AS NUMERIC))"),
        ("s IN (1)", "s IN (1)"),
        ("i IN (1, $1)", "i IN (1, $1)"),
        ("n IN (-1, 2)", "n = ANY(CAST('{-1,2}' AS NUMERIC[]))"),
        ("g = 'A0EE'", "(g = 'A0EE')"),
        ("n IN (-1e3, -2e3)", "n = ANY(CAST('{-1000,-2000}' AS NUMERIC[]))"),
        ("i LIKE 'a%'", "i LIKE 'a%'"),
        ("s SIMILAR TO 1", "s SIMILAR TO 1"),
        ("s LIKE 'a' ESCAPE 1", "s LIKE 'a' ESCAPE 1"),
        ("s BETWEEN 'a' AND 1", "s BETWEEN 'a' AND 1"),
        ("s LIKE ANY (ARRAY['a%'])", "s LIKE ANY (CAST('{a%}' AS TEXT[]))"),
        ("s = ANY (ARRAY[1])", "s = ANY(CAST('{1}' AS INTEGER[]))"),
        ("s = ANY ('{a,b}')", "s = ANY(CAST('{a,b}' AS TEXT[]))"),
        ("n = ANY (ARRAY[-1, 2.5])", "n = ANY(CAST('{-1,2.5}' AS NUMERIC[]))"),
        ("s = ANY (ARRAY['a', 1]::text[])", "s = ANY(CAST('{a,1}' AS TEXT[]))"),
        ("s = ANY (ARRAY[NULL::mood])", "s = ANY(ARRAY[CAST(NULL AS mood)])"),
        ("'happy' = ANY (ARRAY[m])", "'happy' = ANY(ARRAY[m])"),
        ("m BETWEEN 'happy' AND 'sad'", "true"),
    ] {
        assert_eq!(canonical(&db, check), expected, "{check}");
    }
    for (check, stored) in [
        ("n = -1", "(n = ('-1'::integer)::numeric)"),
        ("n > -1e3", "(n > '-1000'::numeric)"),
        ("n IN (-1, 2)", "(n = ANY (ARRAY[('-1'::integer)::numeric, (2)::numeric]))"),
        ("n IN (-1e3, -2e3)", "(n = ANY (ARRAY['-1000'::numeric, '-2000'::numeric]))"),
        ("s = ANY ('{a,b}')", "(s = ANY ('{a,b}'::text[]))"),
        ("n = ANY (ARRAY[-1, 2.5])", "(n = ANY (ARRAY[('-1'::integer)::numeric, 2.5]))"),
        ("s = ANY (ARRAY['a', 1]::text[])", "(s = ANY (ARRAY['a'::text, (1)::text]))"),
        ("c = ANY (ARRAY['ab ']::char(2)[])", "(c = ANY (ARRAY['ab '::char(2)]))"),
        ("s = ANY ('{a,b}' COLLATE \"C\")", "s = ANY ('{a,b}'::text[] COLLATE \"C\")"),
        ("-1e3 = ANY ('{1}')", "'-1000'::numeric = ANY ('{1}'::numeric[])"),
        ("c = ANY (ARRAY['ab'::bpchar]::char(2)[])", "c = ANY (ARRAY[('ab'::bpchar)::char(2)])"),
        ("c = ANY (ARRAY[bpchar 'ab']::char(2)[])", "c = ANY (ARRAY[('ab'::bpchar)::char(2)])"),
        (
            "day::timestamp = ANY (ARRAY[day::timestamp]::timestamp(0)[])",
            "day::timestamp = ANY (ARRAY[(day::timestamp)::timestamp(0)])",
        ),
        ("n = ANY (ARRAY['1.5']::numeric(5,2)[])", "n = ANY (ARRAY['1.5'::numeric(5,2)])"),
        (
            "v IN ('a' COLLATE \"C\", 'b')",
            "(v)::text = ANY ((ARRAY['a'::varchar COLLATE \"C\", 'b'::varchar])::text[])",
        ),
        (
            "s = ANY (ARRAY['a' COLLATE \"C\"]::varchar(2)[])",
            "s = ANY ((ARRAY['a'::varchar(2) COLLATE \"C\"])::text[])",
        ),
        (
            "c = ANY (ARRAY['ab '::varchar, d])",
            "c = ANY ((ARRAY['ab '::varchar, (d)::varchar])::bpchar[])",
        ),
        ("s = ANY (ARRAY[ARRAY['a']]::text[])", "s = ANY (ARRAY[ARRAY['a'::text]])"),
    ] {
        assert_eq!(canonical(&db, check), canonical(&db, stored), "{check}");
    }
    let public = [("public", false)];
    for (check, stored) in [
        ("'happy' = ANY (ARRAY[m])", "'happy'::mood = ANY (ARRAY[m])"),
        ("s = ANY (ARRAY[s]::dt[])", "s = ANY (ARRAY[s::dt]::text[])"),
    ] {
        assert_eq!(
            canonical_on_path(&db, check, &public),
            canonical_on_path(&db, stored, &public),
            "{check}",
        );
    }
}

#[test]
fn negative_numeric_quantified_constants_are_false() {
    let db = ParserDB::parse(&PostgreSqlDialect {}, DDL).unwrap();
    for check in ["-1e3 = ANY ('{1}')", "'-1000'::numeric = ANY ('{1}'::numeric[])"] {
        assert_eq!(canonical(&db, check), "false", "{check}");
    }
}

/// A literal cast to a domain reads as the literal read as the domain's base
/// type, nested domains followed and the base's modifier kept only for
/// `interval`, under a cast to the domain, as PostgreSQL 18 stores it. The
/// types are spelled as the reading session's `search_path` reaches them.
#[test]
fn a_literal_cast_to_a_domain_is_its_base_literal_under_the_domain() {
    let db = ParserDB::parse(
        &PostgreSqlDialect {},
        "CREATE TYPE doc_role AS ENUM ('read', 'write', 'admin');
         CREATE DOMAIN doc_role_domain AS doc_role;
         CREATE DOMAIN outer_role AS doc_role_domain;
         CREATE DOMAIN short_text AS VARCHAR(8);
         CREATE DOMAIN plain_text AS TEXT;
         CREATE DOMAIN guid AS UUID;
         CREATE DOMAIN posint AS INT4;
         CREATE DOMAIN hour_span AS INTERVAL HOUR;
         CREATE DOMAIN flags AS INT4[];
         CREATE DOMAIN \"UUID\" AS TEXT;
         CREATE TABLE t (id INT);",
    )
    .unwrap();
    let public: &[(&str, bool)] = &[("public", false)];
    let empty: &[(&str, bool)] = &[];
    for (path, check, stored) in [
        (public, "'write'::doc_role_domain", "('write'::doc_role)::doc_role_domain"),
        (public, "CAST('write' AS doc_role_domain)", "('write'::doc_role)::doc_role_domain"),
        (public, "doc_role_domain 'write'", "('write'::doc_role)::doc_role_domain"),
        (public, "'write'::outer_role", "('write'::doc_role)::outer_role"),
        (public, "'abc'::short_text", "('abc'::character varying)::short_text"),
        (public, "'abc'::plain_text", "('abc'::text)::plain_text"),
        (
            public,
            "'A0EEBC99-9C0B-4EF8-BB6D-6BB9BD380A11'::guid",
            "('a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11'::uuid)::guid",
        ),
        (
            public,
            "'A0EEBC99-9C0B-4EF8-BB6D-6BB9BD380A11'::\"UUID\"",
            "('A0EEBC99-9C0B-4EF8-BB6D-6BB9BD380A11'::text)::\"UUID\"",
        ),
        (public, "'7'::posint", "(7)::posint"),
        (public, "'-7'::posint", "('-7'::integer)::posint"),
        (public, "'90 minutes'::hour_span", "('01:00:00'::interval hour)::hour_span"),
        (public, "'{1, 2}'::flags", "('{1,2}'::integer[])::flags"),
        (empty, "'write'::doc_role_domain", "('write'::public.doc_role)::public.doc_role_domain"),
        (empty, "'abc'::short_text", "('abc'::character varying)::public.short_text"),
    ] {
        assert_eq!(
            canonical_on_path(&db, check, path),
            canonical_on_path(&db, stored, path),
            "{check}"
        );
    }
    // A literal the base's input refuses proves no constant.
    let scope = ExpressionScope::Table(table(&db));
    for check in ["'nope'::guid", "'1 fortnight'::hour_span"] {
        let expression = parse(check);
        let mut proofs = SemanticProofs::for_expression_deparsed_on_path(
            &expression,
            &scope,
            &db,
            IdentifierCase::Folded,
            public,
        )
        .unwrap();
        let evaluation =
            evaluate(&expression, &PostgreSqlDialect {}, &mut proofs.view(), &Guarantees::new())
                .unwrap();
        assert!(evaluation.constant_value().is_none(), "{check}");
    }
}

#[test]
fn unproved_operations_and_lists_keep_their_spelling() {
    let db = ParserDB::parse(&PostgreSqlDialect {}, DDL).unwrap();
    for check in [
        "s = 1",
        "s IN (1)",
        "i IN (1, $1)",
        "g = 'A0EE'",
        "i LIKE 'a%'",
        "s SIMILAR TO 1",
        "s LIKE 'a' ESCAPE 1",
        "s BETWEEN 'a' AND 1",
        "s LIKE ANY (ARRAY['a%'])",
        "s = ANY (SELECT i FROM t)",
        "'A0EE' = ANY (SELECT g FROM t)",
        "(s, i) IN (SELECT i, s FROM t)",
        "(v, 'A0EE') IN (SELECT s, g FROM t)",
        "ROW(v, i) IN (SELECT s FROM t)",
        "ROW(a => v) IN (SELECT s FROM t)",
        "{fn ROW(v)} IN (SELECT s FROM t)",
        "i IN (SELECT i, s FROM t)",
        "i = ANY (SELECT i, s FROM t)",
        "s IN (SELECT i FROM t)",
        "'A0EE' NOT IN (SELECT g FROM t)",
        "(v, i) <> ALL (SELECT i, s FROM t)",
    ] {
        let expression = parse(check);
        let scope = ExpressionScope::Table(table(&db));
        let mut proofs =
            SemanticProofs::for_expression(&expression, &scope, &db, IdentifierCase::Folded)
                .unwrap();
        let mut view = proofs.view();
        let plans = [
            view.operator_coercions(&expression).unwrap().is_some(),
            view.pattern_coercions(&expression).unwrap().is_some(),
            view.range_coercions(&expression).unwrap().is_some(),
            view.membership_coercions(&expression).unwrap().is_some(),
            view.quantified_coercions(&expression).unwrap().is_some(),
        ];
        if plans.into_iter().any(core::convert::identity) {
            assert!(
                evaluate(&expression, &PostgreSqlDialect {}, &mut view, &Guarantees::new(),)
                    .unwrap()
                    .may_raise(),
                "{check}"
            );
        }
    }
}

const ARRAYS: &str = "CREATE DOMAIN dt AS TEXT;
CREATE TABLE t (id UUID PRIMARY KEY, owners UUID[], tags TEXT[], s TEXT);";

/// A cast over an `ARRAY[...]` constructor outside an `ANY`, `SOME` or `ALL`
/// comparison is pushed into its elements, as PostgreSQL stores it.
#[test]
fn casts_over_constructors_read_as_postgresql_deparses_them() {
    let db = ParserDB::parse(&PostgreSqlDialect {}, ARRAYS).unwrap();
    for (declared, deparsed) in [
        (
            "owners @> ARRAY[current_setting('app.user_id', true)]::uuid[]",
            "(owners @> ARRAY[(current_setting('app.user_id'::text, true))::uuid])",
        ),
        (
            "owners @> ARRAY['A0EEBC99-9C0B-4EF8-BB6D-6BB9BD380A11', id::text]::uuid[]",
            "(owners @> ARRAY['a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11'::uuid, ((id)::text)::uuid])",
        ),
        ("tags @> ARRAY['a', 'b']::text[]", "(tags @> ARRAY['a'::text, 'b'::text])"),
        ("tags && (ARRAY[s])::text[]", "(tags && ARRAY[s])"),
        ("tags <@ CAST(ARRAY['a', 1] AS text[])", "(tags <@ ARRAY['a'::text, (1)::text])"),
        ("ARRAY['1', '2']::int4[] = ARRAY[1, 2]", "(ARRAY[1, 2] = ARRAY[1, 2])"),
        (
            "cardinality(ARRAY['ab ']::char(2)[]) = 1",
            "(cardinality(ARRAY['ab '::character(2)]) = 1)",
        ),
    ] {
        assert_eq!(canonical(&db, declared), canonical(&db, deparsed), "{declared}");
    }
}

/// Constructor casts read as the conversions applied to their elements.
#[test]
fn nested_and_domain_constructor_casts_read_as_their_elements() {
    let db = ParserDB::parse(&PostgreSqlDialect {}, ARRAYS).unwrap();
    let public = [("public", false)];
    for (declared, stored) in [
        ("ARRAY[ARRAY['a']]::text[]", "ARRAY[ARRAY['a'::text]]"),
        ("ARRAY[s]::dt[]", "ARRAY[s::dt]"),
    ] {
        assert_eq!(
            canonical_on_path(&db, declared, &public),
            canonical_on_path(&db, stored, &public),
            "{declared}",
        );
    }
    let expression = parse("ARRAY[s]::dt[]");
    let scope = ExpressionScope::Table(table(&db));
    let mut proofs =
        SemanticProofs::for_expression(&expression, &scope, &db, IdentifierCase::Folded).unwrap();
    assert!(
        Canonicalizer::normalize_with_context(
            &PostgreSqlDialect {},
            &expression,
            &mut proofs.view(),
            Site::Check
        )
        .is_err()
    );
}

const CALLS: &str = "CREATE TABLE t (s TEXT, v VARCHAR(5), c CHAR(3), i INT4);
CREATE FUNCTION f(a INT4, b TEXT DEFAULT 'x') RETURNS BOOLEAN IMMUTABLE LANGUAGE sql AS 'SELECT true';
CREATE FUNCTION g(VARIADIC xs INT4[]) RETURNS BOOLEAN IMMUTABLE LANGUAGE sql AS 'SELECT true';
CREATE SCHEMA authz;
CREATE TYPE authz.role AS ENUM ('admin', 'member');
CREATE FUNCTION authz.organizations_with(r authz.role) RETURNS BOOLEAN IMMUTABLE LANGUAGE sql AS 'SELECT true';";

/// A call keeps its name, its written arguments in their written order and
/// its named notation, each argument converted as PostgreSQL converts it
/// into the parameter it passes.
#[test]
fn calls_read_as_postgresql_deparses_them() {
    let db = ParserDB::parse(&PostgreSqlDialect {}, CALLS).unwrap();
    for (declared, deparsed) in [
        (
            "current_setting('app.user_id', true) <> ''",
            "(current_setting('app.user_id'::text, true) <> ''::text)",
        ),
        ("f('3')", "f(3)"),
        ("f(b => 'y', a => '3')", "f(b => 'y'::text, a => 3)"),
        ("f(a := i, b := s)", "f(a => i, b => s)"),
        ("length(v) > 0", "(length((v)::text) > 0)"),
        ("lower(c) = 'a'", "(lower((c)::text) = 'a'::text)"),
        ("upper(lower('A')) <> ''", "(upper(lower('A'::text)) <> ''::text)"),
    ] {
        assert_eq!(canonical(&db, declared), canonical(&db, deparsed), "{declared}");
    }
    // A type outside `pg_catalog` is spelled as the reading session's
    // `search_path` reaches it.
    let public = &[("public", false)];
    assert_eq!(
        canonical_on_path(&db, "authz.organizations_with('admin')", public),
        canonical_on_path(&db, "authz.organizations_with('admin'::authz.role)", public),
    );
}

#[test]
fn unproved_calls_keep_their_arguments() {
    let db = ParserDB::parse(&PostgreSqlDialect {}, CALLS).unwrap();
    let scope = ExpressionScope::Table(table(&db));
    // `g` collects its arguments into an array, no `f` takes `text`, no
    // function is named `missing`, and `int4` meets `text` at no type.
    for check in ["g(1, '2')", "f(s)", "missing('a')", "COALESCE(i, s)", "NULLIF(i, s)"] {
        let expression = parse(check);
        let mut proofs =
            SemanticProofs::for_expression(&expression, &scope, &db, IdentifierCase::Folded)
                .unwrap();
        assert!(proofs.view().call_resolution(&expression).unwrap().is_none(), "{check}");
    }
}

/// `NULLIF` converts its arguments as its `=` does, and `COALESCE`,
/// `GREATEST` and `LEAST` into the type their arguments meet at.
#[test]
fn conditional_expressions_read_as_postgresql_deparses_them() {
    let db = ParserDB::parse(&PostgreSqlDialect {}, DDL).unwrap();
    for (declared, deparsed) in [
        (
            "NULLIF(current_setting('app.a', true), '') = s",
            "(NULLIF(current_setting('app.a'::text, true), ''::text) = s)",
        ),
        (
            "COALESCE(current_setting('app.a', true), 'x') = s",
            "(COALESCE(current_setting('app.a'::text, true), 'x'::text) = s)",
        ),
        ("GREATEST(s, 'x') = s", "(GREATEST(s, 'x'::text) = s)"),
        ("LEAST(i, '3') > 0", "(LEAST(i, 3) > 0)"),
        ("COALESCE(i, b) > 0", "(COALESCE((i)::bigint, b) > 0)"),
        ("NULLIF(i, '3') > 0", "(NULLIF(i, 3) > 0)"),
        ("NULLIF(v, 'a') <> ''", "(NULLIF((v)::text, 'a'::text) <> ''::text)"),
        ("COALESCE(v, c) <> ''", "((COALESCE(v, (c)::character varying))::text <> ''::text)"),
        (
            "COALESCE(g, '00000000-0000-0000-0000-000000000000') IS NOT NULL",
            "(COALESCE(g, '00000000-0000-0000-0000-000000000000'::uuid) IS NOT NULL)",
        ),
        ("NULLIF(i, b) > 0", "(NULLIF(i, b) > 0)"),
        ("COALESCE('a', 'b') <> ''", "(COALESCE('a'::text, 'b'::text) <> ''::text)"),
        ("NULLIF(s, 'a') <> ''", "(NULLIF(s, 'a'::text) <> ''::text)"),
        ("COALESCE(n, i, 1) > 0", "(COALESCE(n, (i)::numeric, (1)::numeric) > (0)::numeric)"),
        ("GREATEST(h, i) > 0", "(GREATEST((h)::integer, i) > 0)"),
        ("NULLIF(v, s) <> ''", "(NULLIF((v)::text, s) <> ''::text)"),
        ("COALESCE(v, 'abc') <> ''", "((COALESCE(v, 'abc'::character varying))::text <> ''::text)"),
        ("NULLIF(c, 'a') <> ''", "(NULLIF(c, 'a'::bpchar) <> ''::bpchar)"),
        ("COALESCE(n, 1.5) > 0", "(COALESCE(n, 1.5) > (0)::numeric)"),
        ("COALESCE(i, -1) > 0", "(COALESCE(i, '-1'::integer) > 0)"),
        ("COALESCE(b, 1) > 0", "(COALESCE(b, (1)::bigint) > 0)"),
    ] {
        assert_eq!(canonical(&db, declared), canonical(&db, deparsed), "{declared}");
    }
    let public = &[("public", false)];
    assert_eq!(
        canonical_on_path(&db, "COALESCE(m, 'sad') <> 'happy'", public),
        canonical_on_path(&db, "(COALESCE(m, 'sad'::mood) <> 'happy'::mood)", public),
    );
}

#[test]
fn a_trigger_condition_keeps_its_row_qualifications() {
    let db = ParserDB::parse(&PostgreSqlDialect {}, DDL).unwrap();
    let scope = ExpressionScope::Trigger(table(&db));
    let expression = parse("NEW.s <> ''");
    let mut proofs =
        SemanticProofs::for_expression(&expression, &scope, &db, IdentifierCase::Folded).unwrap();
    let mut view = proofs.view();
    let Expr::BinaryOp { left, .. } = &expression else { unreachable!() };
    assert!(view.column_reference(left).unwrap().is_none());
    assert!(view.operator_coercions(&expression).unwrap().is_some());
}

#[test]
fn a_missing_column_keeps_its_spelling() {
    let db = ParserDB::parse(&PostgreSqlDialect {}, DDL).unwrap();
    let scope = ExpressionScope::Table(table(&db));
    let expression = parse("t.missing <> ''");
    let mut proofs =
        SemanticProofs::for_expression(&expression, &scope, &db, IdentifierCase::Folded).unwrap();
    let mut view = proofs.view();
    let Expr::BinaryOp { left, .. } = &expression else { unreachable!() };
    assert!(view.column_reference(left).unwrap().is_none());
    assert!(view.operator_coercions(&expression).unwrap().is_none());
}

#[test]
fn a_lookup_error_typing_an_operand_is_returned() {
    let db = ParserDB::parse(&PostgreSqlDialect {}, DDL).unwrap();
    let scope = ExpressionScope::Table(table(&db));
    let expression = parse("a.b.c.f() = 1");
    let proofs = SemanticProofs::for_expression(&expression, &scope, &db, IdentifierCase::Folded);
    assert!(matches!(proofs, Err(LookupError::InvalidObjectName { .. })), "{proofs:?}");
}

/// The operand PostgreSQL stores in place of each cast of `check`, read as a
/// check constraint or policy of `table`, in the order the casts are written,
/// `None` for a cast whose removal is unproved.
fn identity_cast_operands(db: &ParserDB, table: &str, check: &str) -> Vec<Option<String>> {
    let expression = parse(check);
    let case = IdentifierCase::Folded;
    let table = db.table_by_target(TargetName::new(table, false), case).unwrap().unwrap();
    let scope = ExpressionScope::Table(table);
    let mut proofs = SemanticProofs::for_expression(&expression, &scope, db, case).unwrap();
    let mut view = proofs.view();
    let mut operands = Vec::new();
    let walk = visit_expressions(&expression, |occurrence| {
        if let Expr::Cast { expr, .. } = occurrence {
            let facts = evaluate_with_facts(
                occurrence,
                &PostgreSqlDialect {},
                &mut view,
                &Guarantees::new(),
                EvaluationSettings::default(),
            )
            .unwrap();
            let proved =
                facts.get(occurrence).is_some_and(sqlparser_expr_eval::NodeFacts::identity_cast);
            operands.push(proved.then(|| expr.to_string()));
        }
        ControlFlow::<()>::Continue(())
    });
    assert!(walk.is_continue());
    operands
}

#[test]
fn a_subquery_projection_cast_into_its_column_type_is_its_column() {
    let db = ParserDB::parse(
        &PostgreSqlDialect {},
        "CREATE TABLE teams (id UUID PRIMARY KEY, name TEXT);
        CREATE TABLE members (
            id UUID PRIMARY KEY, team_id UUID REFERENCES teams (id), user_id TEXT, code TEXT
        );",
    )
    .unwrap();
    for (policy, operands) in [
        (
            "id IN (SELECT team_id::uuid FROM members \
             WHERE user_id = current_setting('app.user_id', true))",
            vec![Some("team_id")],
        ),
        // `text` to `uuid` reads the value through `uuid_in`.
        (
            "id IN (SELECT code::uuid FROM members \
             WHERE user_id = current_setting('app.user_id', true))",
            vec![None],
        ),
    ] {
        let expected: Vec<Option<String>> =
            operands.into_iter().map(|operand| operand.map(String::from)).collect();
        assert_eq!(identity_cast_operands(&db, "teams", policy), expected, "{policy}");
    }
}

/// PostgreSQL stores the operand of a cast in its place only when the operand
/// already has the cast's type and type modifier.
#[test]
fn a_cast_is_its_operand_only_when_it_keeps_the_type_and_modifier() {
    let db = ParserDB::parse(&PostgreSqlDialect {}, DDL).unwrap();
    for (check, operands) in [
        ("s::text <> ''", vec![Some("s")]),
        ("CAST(i AS integer) > 0", vec![Some("i")]),
        ("i::pg_catalog.int4 > 0", vec![Some("i")]),
        ("v::varchar(5) = 'a'", vec![Some("v")]),
        ("c::char(3) = 'a'", vec![Some("c")]),
        ("n::numeric > 0", vec![Some("n")]),
        ("day::date > '2020-01-01'", vec![Some("day")]),
        ("\"Mixed\"::TEXT <> ''", vec![Some("\"Mixed\"")]),
        ("d::dt = 'x'", vec![Some("d")]),
        ("e::dv = 'a'", vec![Some("e")]),
        ("m::mood = 'happy'", vec![Some("m")]),
        ("m::public.mood = 'happy'", vec![Some("m")]),
        ("(s || 'x')::text <> ''", vec![Some("(s || 'x')")]),
        ("s::text COLLATE \"C\" <> ''", vec![Some("s")]),
        ("(s COLLATE \"C\")::text <> ''", vec![Some("(s COLLATE \"C\")")]),
        ("s IN (SELECT x::text FROM u)", vec![Some("x")]),
        // Each cast of a chain answers for itself.
        ("s::text::text <> ''", vec![Some("s::TEXT"), Some("s")]),
        ("i::text::int4 > 0", vec![None, None]),
        // A modifier change, a relabel and a read as or from a domain stay
        // in the stored expression.
        ("v::varchar = 'a'", vec![None]),
        ("v::text = 'a'", vec![None]),
        ("c::char = 'a'", vec![None]),
        ("c::bpchar = 'a'", vec![None]),
        ("n::numeric(10, 2) > 0", vec![None]),
        ("d::text = 'x'", vec![None]),
        ("s::dt = 'x'", vec![None]),
        ("i::int8 > 0", vec![None]),
        ("s::uuid IS NULL", vec![None]),
        ("s::missing IS NULL", vec![None]),
        ("ARRAY[i]::int4[] IS NULL", vec![Some("ARRAY[i]")]),
        ("'a'::text <> s", vec![None]),
    ] {
        let expected: Vec<Option<String>> =
            operands.into_iter().map(|operand| operand.map(String::from)).collect();
        assert_eq!(identity_cast_operands(&db, "t", check), expected, "{check}");
    }
}

/// A cast PostgreSQL drops reads as its operand, and one it stores keeps its
/// spelling.
#[test]
fn identity_casts_read_as_postgresql_deparses_them() {
    let db = ParserDB::parse(&PostgreSqlDialect {}, DDL).unwrap();
    for (declared, deparsed) in [
        ("s::text <> ''", "(s <> ''::text)"),
        ("s::text::text <> ''", "(s <> ''::text)"),
        ("v::varchar(5) = 'a'", "((v)::text = 'a'::text)"),
        ("d::dt = 'x'", "((d)::text = 'x'::text)"),
        ("(s || 'x')::text <> ''", "((s || 'x'::text) <> ''::text)"),
        (
            "EXISTS (SELECT 1 FROM u WHERE u.x::text = t.s)",
            "(EXISTS ( SELECT 1 FROM u WHERE (u.x = t.s)))",
        ),
    ] {
        assert_eq!(canonical(&db, declared), canonical(&db, deparsed), "{declared}");
    }
    for (declared, uncast) in [
        ("v::varchar = 'a'", "v = 'a'"),
        ("n::numeric(10, 2) > 0", "n > 0"),
        ("s::dt = 'x'", "s = 'x'"),
        ("i::text::int4 > 0", "i > 0"),
    ] {
        assert_ne!(canonical(&db, declared), canonical(&db, uncast), "{declared}");
    }
}

#[test]
fn a_subquery_projection_cast_into_its_column_type_reads_as_its_column() {
    let db = ParserDB::parse(
        &PostgreSqlDialect {},
        "CREATE TABLE teams (id UUID PRIMARY KEY, name TEXT);
        CREATE TABLE members (
            id UUID PRIMARY KEY, team_id UUID REFERENCES teams (id), user_id TEXT, code TEXT
        );",
    )
    .unwrap();
    let case = IdentifierCase::Folded;
    let teams = db.table_by_target(TargetName::new("teams", false), case).unwrap().unwrap();
    let scope = ExpressionScope::Table(teams);
    let canonical = |policy: &str| {
        let expression = parse(policy);
        let mut proofs = SemanticProofs::for_expression(&expression, &scope, &db, case).unwrap();
        Canonicalizer::normalize_with_context(
            &PostgreSqlDialect {},
            &expression,
            &mut proofs.view(),
            Site::Check,
        )
        .unwrap()
        .text()
        .to_string()
    };
    assert_eq!(
        canonical(
            "id IN (SELECT members.team_id::uuid FROM members \
             WHERE members.user_id = current_setting('app.user_id', true))"
        ),
        canonical(
            "(id IN ( SELECT members.team_id FROM members \
             WHERE (members.user_id = current_setting('app.user_id'::text, true))))"
        ),
    );
    assert_ne!(
        canonical("id IN (SELECT members.code::uuid FROM members)"),
        canonical("id IN (SELECT members.code FROM members)"),
    );
}

#[test]
fn a_node_of_another_expression_is_refused() {
    let db = ParserDB::parse(&PostgreSqlDialect {}, DDL).unwrap();
    let scope = ExpressionScope::Table(table(&db));
    let expression = parse("s <> ''");
    let mut proofs =
        SemanticProofs::for_expression(&expression, &scope, &db, IdentifierCase::Folded).unwrap();
    let mut view = proofs.view();
    let copy = expression.clone();
    assert!(view.operator_coercions(&copy).is_err());
    assert!(view.pattern_coercions(&copy).is_err());
    assert!(view.range_coercions(&copy).is_err());
    assert!(view.column_reference(&copy).is_err());
    assert!(view.membership_coercions(&copy).is_err());
    assert!(view.call_resolution(&copy).is_err());
    assert!(
        view.explicit_cast(&copy, &Type::Builtin(sql_values::postgres::BuiltinType::Text)).is_err()
    );
    assert!(view.stores_constant(&copy).is_err());
}

#[test]
fn interval_input_plan_retains_its_modifier() {
    use sql_values::postgres::{BuiltinType, IntervalTypmod};
    use sqlparser_expr_eval::{CastResolution, CoercionStep};

    let database = ParserDB::parse(&PostgreSqlDialect {}, "CREATE TABLE t (x INTERVAL);").unwrap();
    let scope = ExpressionScope::Table(table(&database));
    let expression = parse("'01:30:00'::interval hour");
    let mut proofs =
        SemanticProofs::for_expression(&expression, &scope, &database, IdentifierCase::AsWritten)
            .unwrap();
    let mut view = proofs.view();
    let plan = view
        .explicit_cast(
            &expression,
            &Type::Builtin(BuiltinType::Interval(IntervalTypmod::UNMODIFIED)),
        )
        .unwrap();
    let CastResolution::Coercion(plan) = plan else { unreachable!("the cast resolves") };
    assert!(matches!(
        plan.steps.as_slice(),
        [CoercionStep::LiteralInput { type_name }] if type_name == &plan.target
    ));
    assert_eq!(
        canonical(&database, "'01:30:00'::interval hour"),
        "CAST('01:00:00' AS INTERVAL HOUR)"
    );
}

#[test]
fn stored_constant_witnesses_follow_postgresql_18_nodes() {
    let db = ParserDB::parse(
        &PostgreSqlDialect {},
        "CREATE DOMAIN positive AS integer CHECK (VALUE > 0); CREATE TABLE t (i integer);",
    )
    .unwrap();
    let cases = [
        ("'007'::integer", "{CONST :consttype 23 :consttypmod -1}"),
        ("int4('007')", "{CONST :consttype 23 :consttypmod -1}"),
        ("integer '007'", "{CONST :consttype 23 :consttypmod -1}"),
        ("'00000000000000000000000000000001'::uuid", "{CONST :consttype 2950 :consttypmod -1}"),
        ("'true'::boolean", "{CONST :consttype 16 :consttypmod -1}"),
        ("'abc'::text", "{CONST :consttype 25 :consttypmod -1}"),
        ("'1.25'::numeric", "{CONST :consttype 1700 :consttypmod -1}"),
        ("'abcdef'::varchar(3)", "{FUNCEXPR :funcid 669 :funcresulttype 1043}"),
        ("varchar(3) 'abcdef'", "{FUNCEXPR :funcid 669 :funcresulttype 1043}"),
        ("'1.25'::numeric(5,1)", "{FUNCEXPR :funcid 1703 :funcresulttype 1700}"),
        ("numeric(5,1) '1.25'", "{FUNCEXPR :funcid 1703 :funcresulttype 1700}"),
        ("'{1,2}'::integer[]", "{CONST :consttype 1007 :consttypmod -1}"),
        ("_int4('{1,2}')", "{CONST :consttype 1007 :consttypmod -1}"),
        ("_int4 '{1,2}'", "{CONST :consttype 1007 :consttypmod -1}"),
        ("'1'::positive", "{COERCETODOMAIN :resulttypmod -1}"),
        ("positive('1')", "{COERCETODOMAIN :resulttypmod -1}"),
        ("positive '1'", "{COERCETODOMAIN :resulttypmod -1}"),
        ("'2000-01-02'::date", "{CONST :consttype 1082 :consttypmod -1}"),
        ("'2000-01-02 03:04:05.12345'::timestamp", "{CONST :consttype 1114 :consttypmod -1}"),
        (
            "'2000-01-02 03:04:05.12345'::timestamp(2)",
            "{FUNCEXPR :funcid 1961 :funcresulttype 1114}",
        ),
        (
            "timestamp(2) '2000-01-02 03:04:05.12345'",
            "{FUNCEXPR :funcid 1961 :funcresulttype 1114}",
        ),
        ("'2000-01-02 03:04:05+00'::timestamptz", "{CONST :consttype 1184 :consttypmod -1}"),
        ("'03:04:05.12345'::time(2)", "{FUNCEXPR :funcid 1968 :funcresulttype 1083}"),
        ("'1 hour 2 minutes'::interval", "{CONST :consttype 1186 :consttypmod -1}"),
        ("'1 hour 2 minutes'::interval hour", "{CONST :consttype 1186 :consttypmod 67174399}"),
        ("interval '1 hour 2 minutes' hour", "{CONST :consttype 1186 :consttypmod 67174399}"),
        ("(interval '90 minutes')::interval hour", "{FUNCEXPR :funcid 1200 :funcresulttype 1186}"),
    ];
    for (sql, postgres_node) in cases {
        let expression = parse(sql);
        let scope = ExpressionScope::Table(table(&db));
        let mut proofs =
            SemanticProofs::for_expression(&expression, &scope, &db, IdentifierCase::Folded)
                .unwrap();
        assert_eq!(
            proofs.view().stores_constant(&expression).unwrap(),
            postgres_node.starts_with("{CONST"),
            "{sql} stores {postgres_node}",
        );
    }
}

#[test]
fn operator_spellings_preserve_catalog_identity_on_reader_paths() {
    use sql_traits::structs::OperatorHandle;
    use sqlparser::ast::BinaryOperator;

    let database = ParserDB::parse(&PostgreSqlDialect {},
        "CREATE TABLE t (i INT); CREATE FUNCTION public.same(INT, INT) RETURNS BOOL LANGUAGE sql IMMUTABLE AS 'SELECT false'; CREATE OPERATOR public.= (LEFTARG = INT, RIGHTARG = INT, FUNCTION = public.same);",
    ).unwrap();
    let expression = parse("i OPERATOR(pg_catalog.=) 1");
    let scope = ExpressionScope::Table(table(&database));
    let operator = database
        .operators()
        .unwrap()
        .find(|operator| {
            operator.target_name().schema() == Some("pg_catalog")
                && operator.target_name().name() == "="
                && operator.left_type(&database).is_some_and(|name| name.name() == "int4")
                && operator.right_type(&database).is_some_and(|name| name.name() == "int4")
        })
        .unwrap();
    let identity = OperatorHandle::new(operator);
    for (path, expected) in [
        (vec![("public", false)], BinaryOperator::Eq),
        (
            vec![("public", false), ("pg_catalog", false)],
            BinaryOperator::PGCustomBinaryOperator(vec!["pg_catalog".into(), "=".into()]),
        ),
    ] {
        let mut proofs = SemanticProofs::for_expression_deparsed_on_path(
            &expression,
            &scope,
            &database,
            IdentifierCase::Folded,
            &path,
        )
        .unwrap();
        assert_eq!(proofs.view().operator_spelling(&identity).unwrap().as_deref(), Some(&expected));
    }
    let mut proofs =
        SemanticProofs::for_expression(&expression, &scope, &database, IdentifierCase::Folded)
            .unwrap();
    assert_eq!(
        proofs.view().operator_spelling(&identity).unwrap().as_deref(),
        Some(&BinaryOperator::PGCustomBinaryOperator(vec!["pg_catalog".into(), "=".into()])),
    );
}
