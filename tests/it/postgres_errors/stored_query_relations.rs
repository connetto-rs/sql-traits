//! Views, `CREATE TABLE … AS` and policies naming a relation, a function or
//! an operator the database does not hold.

use sql_traits::prelude::*;
use sqlparser::dialect::PostgreSqlDialect;

use super::refuses;

const SCHEMA: &str = "CREATE TYPE pair AS (x INT, y INT);
    CREATE TABLE t (id INT PRIMARY KEY, a INT, b TEXT);
    CREATE INDEX i ON t (a);
    CREATE SEQUENCE sq;
    CREATE MATERIALIZED VIEW m AS SELECT id FROM t;
    CREATE FUNCTION g(x INT) RETURNS INT LANGUAGE sql AS 'SELECT x';
    CREATE POLICY p ON t USING (true);";

#[track_caller]
fn refuses_each(statements: &[&str], sqlstate: &str, message: &str) {
    for statement in statements {
        refuses(&format!("{SCHEMA} {statement};"), sqlstate, message);
    }
}

#[track_caller]
fn accepts_each(statements: &[&str]) {
    for statement in statements {
        let parsed = ParserDB::parse(&PostgreSqlDialect {}, &format!("{SCHEMA} {statement};"));
        assert!(parsed.is_ok(), "{statement} is refused with {:?}", parsed.err());
    }
}

#[test]
fn a_stored_query_reading_a_missing_relation_is_refused() {
    refuses_each(
        &[
            "CREATE VIEW v AS SELECT id FROM nosuch",
            "CREATE VIEW v AS TABLE nosuch",
            "CREATE VIEW v AS SELECT id FROM t WHERE id IN (SELECT id FROM nosuch)",
            "CREATE MATERIALIZED VIEW v AS SELECT id FROM nosuch",
            "CREATE TABLE n AS SELECT id FROM nosuch",
            "CREATE TABLE n AS TABLE nosuch",
            "SELECT id INTO n FROM nosuch",
        ],
        "42P01",
        "relation \"nosuch\" does not exist",
    );
}

#[test]
fn a_policy_reading_a_missing_relation_is_refused() {
    refuses_each(
        &[
            "CREATE POLICY x ON t USING (EXISTS (SELECT 1 FROM nosuch))",
            "CREATE POLICY x ON t WITH CHECK (EXISTS (SELECT 1 FROM nosuch))",
            "ALTER POLICY p ON t USING (EXISTS (SELECT 1 FROM nosuch))",
            "ALTER POLICY p ON t WITH CHECK (EXISTS (SELECT 1 FROM nosuch))",
        ],
        "42P01",
        "relation \"nosuch\" does not exist",
    );
}

#[test]
fn a_relation_of_a_missing_schema_is_a_missing_relation() {
    refuses_each(
        &[
            "CREATE VIEW v AS SELECT id FROM nosuch.t",
            "CREATE TABLE n AS SELECT id FROM nosuch.t",
            "CREATE POLICY x ON t USING (EXISTS (SELECT 1 FROM nosuch.t))",
        ],
        "42P01",
        "relation \"nosuch.t\" does not exist",
    );
}

#[test]
fn a_relation_qualified_with_this_database_is_looked_up_in_it() {
    refuses_each(
        &["CREATE VIEW v AS SELECT id FROM unknown_catalog.public.nosuch"],
        "42P01",
        "relation \"public.nosuch\" does not exist",
    );
    accepts_each(&["CREATE VIEW v AS SELECT id FROM unknown_catalog.public.t"]);
}

#[test]
fn a_missing_relation_is_refused_before_the_created_name_and_the_columns_are_read() {
    refuses_each(
        &[
            "CREATE TABLE t AS SELECT id FROM nosuch",
            "CREATE TABLE IF NOT EXISTS t AS SELECT id FROM nosuch",
            "CREATE MATERIALIZED VIEW IF NOT EXISTS m AS SELECT id FROM nosuch",
            "CREATE POLICY p ON t USING (EXISTS (SELECT 1 FROM nosuch))",
            "CREATE TABLE absent.n AS SELECT id FROM nosuch",
            "CREATE TABLE otherdb.public.n AS SELECT id FROM nosuch",
            "CREATE VIEW absent.n AS SELECT id FROM nosuch",
            "CREATE VIEW v AS SELECT nosuchcol, nosuchfn(1) AS z FROM nosuch",
        ],
        "42P01",
        "relation \"nosuch\" does not exist",
    );
}

#[test]
fn a_with_item_is_read_only_where_it_is_visible() {
    refuses_each(
        &["CREATE VIEW v AS WITH c AS (SELECT z FROM d), d AS (SELECT 1 AS z) SELECT z FROM c"],
        "42P01",
        "relation \"d\" does not exist",
    );
    accepts_each(&[
        "CREATE VIEW v AS WITH c AS (SELECT 1 AS z) SELECT z FROM c",
        "CREATE VIEW v AS WITH RECURSIVE c AS (SELECT 1 AS z UNION ALL SELECT z + 1 FROM c) \
         SELECT z FROM c",
    ]);
}

#[test]
fn a_stored_query_reads_no_index_and_no_composite_type() {
    refuses_each(
        &["CREATE VIEW v AS SELECT 1 AS z FROM i", "CREATE TABLE n AS SELECT 1 AS z FROM i"],
        "42809",
        "cannot open relation \"i\"",
    );
    refuses_each(
        &["CREATE VIEW v AS SELECT 1 AS z FROM pair"],
        "42809",
        "cannot open relation \"pair\"",
    );
}

#[test]
fn a_stored_query_reads_the_relations_postgres_provides() {
    accepts_each(&[
        "CREATE VIEW v AS SELECT relname FROM pg_class",
        "CREATE VIEW v AS SELECT relname FROM pg_catalog.pg_class",
        "CREATE VIEW v AS SELECT table_name FROM information_schema.tables",
        "SET search_path = information_schema; CREATE VIEW public.v AS SELECT table_name FROM \
         tables",
        "CREATE VIEW v AS SELECT last_value FROM sq",
        "CREATE POLICY x ON t USING (EXISTS (SELECT 1 FROM pg_roles))",
        "CREATE FUNCTION h() RETURNS BIGINT LANGUAGE sql RETURN (SELECT count(*) FROM pg_class)",
    ]);
    refuses_each(
        &["CREATE VIEW v AS SELECT 1 AS z FROM public.pg_class"],
        "42P01",
        "relation \"public.pg_class\" does not exist",
    );
}

#[test]
fn a_table_created_from_a_query_calling_a_missing_function_is_refused() {
    refuses_each(
        &[
            "CREATE TABLE n AS SELECT nosuch(id) AS x FROM t",
            "CREATE TABLE n AS SELECT nosuch(id) AS x FROM t WITH NO DATA",
            "CREATE TABLE t AS SELECT nosuch(id) AS x FROM t",
            "CREATE TABLE IF NOT EXISTS t AS SELECT nosuch(id) AS x FROM t",
            "CREATE TABLE n (c, d) AS SELECT nosuch(id) AS x FROM t",
            "SELECT nosuch(id) AS x INTO n FROM t",
            "CREATE EXTENSION citext; CREATE TABLE n AS SELECT nosuch(id) AS x FROM t",
        ],
        "42883",
        "function nosuch(integer) does not exist",
    );
    refuses_each(
        &["CREATE TABLE n AS SELECT g(b) AS x FROM t"],
        "42883",
        "function g(text) does not exist",
    );
}

#[test]
fn a_table_created_from_a_query_applying_a_missing_operator_is_refused() {
    refuses_each(
        &[
            "CREATE TABLE n AS SELECT a + b AS x FROM t",
            "SELECT a + b AS x INTO n FROM t",
            "CREATE EXTENSION citext; CREATE TABLE n AS SELECT a + b AS x FROM t",
        ],
        "42883",
        "operator does not exist: integer + text",
    );
    accepts_each(&["CREATE TABLE n AS SELECT g(a) + a AS x, count(*) AS c FROM t GROUP BY a"]);
}
