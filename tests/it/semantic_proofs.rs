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
use sqlparser_canonicalize::{Canonicalizer, Conversion, QuantifiedOperand, SemanticContext};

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
    let proofs =
        SemanticProofs::for_expression(&expression, &scope, db, IdentifierCase::Folded).unwrap();
    Canonicalizer::new(&PostgreSqlDialect {}).normalize_with_context(&proofs.view()).unwrap()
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
    let proofs =
        SemanticProofs::for_expression_deparsed_on_path(&expression, &scope, db, case, path)
            .unwrap();
    Canonicalizer::new(&PostgreSqlDialect {}).normalize_with_context(&proofs.view()).unwrap()
}

#[test]
fn user_types_read_as_the_reading_session_deparses_them() {
    let db = ParserDB::parse::<PostgreSqlDialect>(USER_TYPES).unwrap();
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
    let db = ParserDB::parse::<PostgreSqlDialect>(
        "CREATE TYPE text AS ENUM ('a'); CREATE TABLE t (s pg_catalog.text);",
    )
    .unwrap();
    let scope = ExpressionScope::Table(table(&db));
    let expression = parse("s <> ''");
    let case = IdentifierCase::Folded;
    for (path, proved) in
        [(&[("public", false)][..], true), (&[("public", false), ("pg_catalog", false)][..], false)]
    {
        let proofs =
            SemanticProofs::for_expression_deparsed_on_path(&expression, &scope, &db, case, path)
                .unwrap();
        let view = proofs.view();
        let proved_now = view.operator_coercions(&expression).unwrap().is_some();
        assert_eq!(proved_now, proved, "{path:?}");
    }
}

#[test]
fn declared_checks_read_as_postgresql_deparses_them() {
    let db = ParserDB::parse::<PostgreSqlDialect>(DDL).unwrap();
    assert_eq!(canonical(&db, "s <> ''"), "(s != CAST('' AS TEXT))");
    assert_eq!(
        canonical(&db, "s IN ('a', 'b')"),
        "s = ANY(ARRAY[CAST('a' AS TEXT), CAST('b' AS TEXT)])"
    );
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
    let db = ParserDB::parse::<PostgreSqlDialect>(DDL).unwrap();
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
    let db = ParserDB::parse::<PostgreSqlDialect>(DDL).unwrap();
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
    let db = ParserDB::parse::<PostgreSqlDialect>(DDL).unwrap();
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
    let db = ParserDB::parse::<PostgreSqlDialect>(DDL).unwrap();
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
    let db = ParserDB::parse::<PostgreSqlDialect>(DDL).unwrap();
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
    let db = ParserDB::parse::<PostgreSqlDialect>(
        "CREATE TABLE t (org UUID, kind VARCHAR(16));
        CREATE FUNCTION caps() RETURNS TABLE (org UUID, kind TEXT) LANGUAGE sql
            AS $$SELECT NULL::uuid, 'a'::text$$;",
    )
    .unwrap();
    let expression = parse("(org, kind) IN (SELECT * FROM caps())");
    let scope = ExpressionScope::Table(table(&db));
    let proofs =
        SemanticProofs::for_expression(&expression, &scope, &db, IdentifierCase::Folded).unwrap();
    let view = proofs.view();
    let coercions = view.quantified_coercions(&expression).unwrap().unwrap();
    let fields = match coercions.left {
        QuantifiedOperand::Row(fields) => fields,
        QuantifiedOperand::Value(_) => &[],
    };
    let spelled: Vec<Option<String>> = fields
        .iter()
        .map(|field| {
            field.map(|conversion| {
                match conversion {
                    Conversion::Cast(target) => target.to_string(),
                    Conversion::Constant(constant) => constant.to_string(),
                }
            })
        })
        .collect();
    assert_eq!(spelled, [None, Some("TEXT".to_string())]);
}

/// A literal read as `uuid`, untyped beside a `uuid` operand or written
/// under a cast, is the canonical value `uuid_in` reads it as, a cast over it
/// staying as written.
#[test]
fn uuid_literals_read_as_the_values_postgresql_stores() {
    let db = ParserDB::parse::<PostgreSqlDialect>(DDL).unwrap();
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
    let db = ParserDB::parse::<PostgreSqlDialect>(DDL).unwrap();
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
    let db = ParserDB::parse::<PostgreSqlDialect>("CREATE TABLE t (x INTERVAL, at TIMESTAMPTZ);")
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
    let db = ParserDB::parse::<PostgreSqlDialect>("CREATE TABLE t (x INTERVAL);").unwrap();
    let scope = ExpressionScope::Table(table(&db));
    for check in [
        "interval '178956971 years'",
        "'1 fortnight'::interval",
        "interval '1' hour(2)",
        "interval '1' hour to day",
        "interval 1 day",
    ] {
        let expression = parse(check);
        let proofs =
            SemanticProofs::for_expression(&expression, &scope, &db, IdentifierCase::Folded)
                .unwrap();
        assert!(proofs.view().literal_cast(&expression).unwrap().is_none(), "{check}");
    }
}

/// A `uuid` that an earlier schema of the reading session's path hides
/// proves no constant, and a quoted domain that only prints like it reads
/// the literal as its base `text`.
#[test]
fn a_uuid_spelled_otherwise_proves_no_uuid_constant() {
    let db = ParserDB::parse::<PostgreSqlDialect>(
        "CREATE SCHEMA app; CREATE TYPE app.uuid AS ENUM ('a'); CREATE DOMAIN \"UUID\" AS TEXT;
         CREATE TABLE t (g pg_catalog.uuid);",
    )
    .unwrap();
    let scope = ExpressionScope::Table(table(&db));
    let case = IdentifierCase::Folded;
    let literal = "'A0EEBC99-9C0B-4EF8-BB6D-6BB9BD380A11'";
    let hidden: &[(&str, bool)] = &[("app", false), ("pg_catalog", false)];
    for check in [format!("g = {literal}"), format!("{literal}::pg_catalog.uuid")] {
        let expression = parse(&check);
        let proofs =
            SemanticProofs::for_expression_deparsed_on_path(&expression, &scope, &db, case, hidden)
                .unwrap();
        let view = proofs.view();
        assert!(view.operator_coercions(&expression).unwrap().is_none(), "{check}");
        assert!(view.literal_cast(&expression).unwrap().is_none(), "{check}");
    }
    let public = [("public", false)];
    let constant = |check: &str| {
        let expression = parse(check);
        let proofs = SemanticProofs::for_expression_deparsed_on_path(
            &expression,
            &scope,
            &db,
            case,
            &public,
        )
        .unwrap();
        proofs.view().literal_cast(&expression).unwrap().map(ToString::to_string)
    };
    let visible = constant(&format!("{literal}::pg_catalog.uuid"));
    assert_eq!(visible.as_deref(), Some("'a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11'::UUID"));
    let domain = constant(&format!("{literal}::\"UUID\""));
    let stored = parse(&format!("({literal}::text)::\"UUID\"")).to_string();
    assert_eq!(domain, Some(stored));
}

/// A literal cast to a domain is the literal read as the domain's base type,
/// nested domains followed and the base's modifier kept only for
/// `interval`, under a cast to the domain, as PostgreSQL 18 stores it. The
/// types are spelled as the reading session's `search_path` reaches them.
#[test]
fn a_literal_cast_to_a_domain_is_its_base_literal_under_the_domain() {
    let db = ParserDB::parse::<PostgreSqlDialect>(
        "CREATE TYPE doc_role AS ENUM ('read', 'write', 'admin');
         CREATE DOMAIN doc_role_domain AS doc_role;
         CREATE DOMAIN outer_role AS doc_role_domain;
         CREATE DOMAIN short_text AS VARCHAR(8);
         CREATE DOMAIN plain_text AS TEXT;
         CREATE DOMAIN guid AS UUID;
         CREATE DOMAIN posint AS INT4;
         CREATE DOMAIN hour_span AS INTERVAL HOUR;
         CREATE DOMAIN flags AS INT4[];
         CREATE TABLE t (id INT);",
    )
    .unwrap();
    let scope = ExpressionScope::Table(table(&db));
    let case = IdentifierCase::Folded;
    let constant = |check: &str, path: Option<&[(&str, bool)]>| {
        let expression = parse(check);
        let proofs = match path {
            Some(path) => {
                SemanticProofs::for_expression_deparsed_on_path(
                    &expression,
                    &scope,
                    &db,
                    case,
                    path,
                )
            }
            None => SemanticProofs::for_expression(&expression, &scope, &db, case),
        };
        proofs.unwrap().view().literal_cast(&expression).unwrap().map(ToString::to_string)
    };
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
        (public, "'7'::posint", "(7)::posint"),
        (public, "'-7'::posint", "('-7'::integer)::posint"),
        (public, "'90 minutes'::hour_span", "('01:00:00'::interval hour)::hour_span"),
        (public, "'{1, 2}'::flags", "('{1,2}'::integer[])::flags"),
        (empty, "'write'::doc_role_domain", "('write'::public.doc_role)::public.doc_role_domain"),
        (empty, "'abc'::short_text", "('abc'::character varying)::public.short_text"),
    ] {
        let stored = parse(stored).to_string();
        assert_eq!(constant(check, Some(path)), Some(stored), "{check}");
    }
    // A domain outside `pg_catalog` is spelled only on a known path, and a
    // literal the base's input refuses proves no constant.
    assert_eq!(constant("'write'::doc_role_domain", None), None);
    assert_eq!(constant("'nope'::guid", Some(public)), None);
    assert_eq!(constant("'1 fortnight'::hour_span", Some(public)), None);
}

#[test]
fn unproved_operations_and_lists_keep_their_spelling() {
    let db = ParserDB::parse::<PostgreSqlDialect>(DDL).unwrap();
    let scope = ExpressionScope::Table(table(&db));
    let proved = |check: &str| {
        let expression = parse(check);
        let proofs =
            SemanticProofs::for_expression(&expression, &scope, &db, IdentifierCase::Folded)
                .unwrap();
        let view = proofs.view();
        (
            view.operator_coercions(&expression).unwrap().is_some(),
            view.pattern_coercions(&expression).unwrap().is_some(),
            view.range_coercions(&expression).unwrap().is_some(),
            view.membership_coercions(&expression).unwrap().is_some(),
            view.quantified_coercions(&expression).unwrap().is_some(),
        )
    };
    // No `=` takes `text` and `int4`. A cast to `mood` is spelled
    // as the deparsing session's `search_path` reaches the type, and a
    // negated exponent as the digits `numeric_in` expands it into. No `~~`
    // takes `int4`, and no `<=` takes `text` and `int4`.
    for check in [
        "s = 1",
        "m = 'happy'",
        "n > -1e3",
        "s IN (1)",
        "i IN (1, $1)",
        "g = 'A0EE'",
        "n IN (-1e3, -2e3)",
        "i LIKE 'a%'",
        "s SIMILAR TO 1",
        "s LIKE 'a' ESCAPE 1",
        "s BETWEEN 'a' AND 1",
        "s LIKE ANY (ARRAY['a%'])",
        "s = ANY (ARRAY[1])",
        "s = ANY ('{a,b}' COLLATE \"C\")",
        "-1e3 = ANY ('{1}')",
        "'happy' = ANY (ARRAY[m])",
        "s = ANY (ARRAY[s]::dt[])",
        "c = ANY (ARRAY['ab'::bpchar]::char(2)[])",
        "c = ANY (ARRAY[bpchar 'ab']::char(2)[])",
        "day::timestamp = ANY (ARRAY[day::timestamp]::timestamp(0)[])",
        "n = ANY (ARRAY['1.5']::numeric(5,2)[])",
        "v IN ('a' COLLATE \"C\", 'b')",
        "s = ANY (ARRAY['a' COLLATE \"C\"]::varchar(2)[])",
        "c = ANY (ARRAY['ab '::varchar, d])",
        "s = ANY (ARRAY[ARRAY['a']]::text[])",
        "s = ANY (ARRAY[NULL::mood])",
        "m BETWEEN 'happy' AND 'sad'",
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
        assert_eq!(proved(check), (false, false, false, false, false), "{check}");
    }
}

const ARRAYS: &str = "CREATE DOMAIN dt AS TEXT;
CREATE TABLE t (id UUID PRIMARY KEY, owners UUID[], tags TEXT[], s TEXT);";

/// A cast over an `ARRAY[...]` constructor outside an `ANY`, `SOME` or `ALL`
/// comparison is pushed into its elements, as PostgreSQL stores it.
#[test]
fn casts_over_constructors_read_as_postgresql_deparses_them() {
    let db = ParserDB::parse::<PostgreSqlDialect>(ARRAYS).unwrap();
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

/// A cast over a nested constructor or to an array of a domain keeps its
/// spelling.
#[test]
fn unproved_casts_over_constructors_keep_their_spelling() {
    let db = ParserDB::parse::<PostgreSqlDialect>(ARRAYS).unwrap();
    let scope = ExpressionScope::Table(table(&db));
    for check in ["ARRAY[ARRAY['a']]::text[]", "ARRAY[s]::dt[]"] {
        let expression = parse(check);
        let proofs =
            SemanticProofs::for_expression(&expression, &scope, &db, IdentifierCase::Folded)
                .unwrap();
        assert!(proofs.view().constructor_cast(&expression).unwrap().is_none(), "{check}");
    }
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
    let db = ParserDB::parse::<PostgreSqlDialect>(CALLS).unwrap();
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
    let db = ParserDB::parse::<PostgreSqlDialect>(CALLS).unwrap();
    let scope = ExpressionScope::Table(table(&db));
    // `g` collects its arguments into an array, no `f` takes `text`, no
    // function is named `missing`, and `int4` meets `text` at no type.
    for check in ["g(1, '2')", "f(s)", "missing('a')", "COALESCE(i, s)", "NULLIF(i, s)"] {
        let expression = parse(check);
        let proofs =
            SemanticProofs::for_expression(&expression, &scope, &db, IdentifierCase::Folded)
                .unwrap();
        assert!(proofs.view().call_coercions(&expression).unwrap().is_none(), "{check}");
    }
}

/// `NULLIF` converts its arguments as its `=` does, and `COALESCE`,
/// `GREATEST` and `LEAST` into the type their arguments meet at.
#[test]
fn conditional_expressions_read_as_postgresql_deparses_them() {
    let db = ParserDB::parse::<PostgreSqlDialect>(DDL).unwrap();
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
    let db = ParserDB::parse::<PostgreSqlDialect>(DDL).unwrap();
    let scope = ExpressionScope::Trigger(table(&db));
    let expression = parse("NEW.s <> ''");
    let proofs =
        SemanticProofs::for_expression(&expression, &scope, &db, IdentifierCase::Folded).unwrap();
    let view = proofs.view();
    let Expr::BinaryOp { left, .. } = &expression else { unreachable!() };
    assert!(view.column_reference(left).unwrap().is_none());
    assert!(view.operator_coercions(&expression).unwrap().is_some());
}

#[test]
fn a_missing_column_keeps_its_spelling() {
    let db = ParserDB::parse::<PostgreSqlDialect>(DDL).unwrap();
    let scope = ExpressionScope::Table(table(&db));
    let expression = parse("t.missing <> ''");
    let proofs =
        SemanticProofs::for_expression(&expression, &scope, &db, IdentifierCase::Folded).unwrap();
    let view = proofs.view();
    let Expr::BinaryOp { left, .. } = &expression else { unreachable!() };
    assert!(view.column_reference(left).unwrap().is_none());
    assert!(view.operator_coercions(&expression).unwrap().is_none());
}

#[test]
fn a_lookup_error_typing_an_operand_is_returned() {
    let db = ParserDB::parse::<PostgreSqlDialect>(DDL).unwrap();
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
    let proofs = SemanticProofs::for_expression(&expression, &scope, db, case).unwrap();
    let mut operands = Vec::new();
    let walk = visit_expressions(&expression, |occurrence| {
        if matches!(occurrence, Expr::Cast { .. }) {
            let operand = proofs.identity_cast_operand(occurrence).unwrap();
            operands.push(operand.map(ToString::to_string));
        }
        ControlFlow::<()>::Continue(())
    });
    assert!(walk.is_continue());
    operands
}

#[test]
fn a_subquery_projection_cast_into_its_column_type_is_its_column() {
    let db = ParserDB::parse::<PostgreSqlDialect>(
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
    let db = ParserDB::parse::<PostgreSqlDialect>(DDL).unwrap();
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
        // PostgreSQL converts the elements of a constructor under a cast.
        ("ARRAY[i]::int4[] IS NULL", vec![None]),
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
    let db = ParserDB::parse::<PostgreSqlDialect>(DDL).unwrap();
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
    let db = ParserDB::parse::<PostgreSqlDialect>(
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
        let proofs = SemanticProofs::for_expression(&expression, &scope, &db, case).unwrap();
        Canonicalizer::new(&PostgreSqlDialect {}).normalize_with_context(&proofs.view()).unwrap()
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
    let db = ParserDB::parse::<PostgreSqlDialect>(DDL).unwrap();
    let scope = ExpressionScope::Table(table(&db));
    let expression = parse("s <> ''");
    let proofs =
        SemanticProofs::for_expression(&expression, &scope, &db, IdentifierCase::Folded).unwrap();
    let view = proofs.view();
    let copy = expression.clone();
    assert!(view.operator_coercions(&copy).is_err());
    assert!(view.pattern_coercions(&copy).is_err());
    assert!(view.range_coercions(&copy).is_err());
    assert!(view.column_reference(&copy).is_err());
    assert!(view.membership_coercions(&copy).is_err());
    assert!(view.call_coercions(&copy).is_err());
    assert!(proofs.identity_cast_operand(&copy).is_err());
    assert!(view.literal_cast(&copy).is_err());
}
