//! Tests that `DROP COLLATION` and `ALTER COLLATION` follow every stored
//! definition naming the collation, as PostgreSQL 18 does.
#![allow(clippy::expect_used, clippy::panic)]

use sql_traits::{errors::Error, prelude::*, traits::ColumnCollation};
use sqlparser::{
    ast::{Expr, SelectItem, SetExpr},
    dialect::PostgreSqlDialect,
};

fn parse(sql: &str) -> Result<ParserDB, Error> {
    ParserDB::parse(&PostgreSqlDialect {}, sql)
}

fn refusal(sql: &str) -> (String, String) {
    let error = parse(sql).expect_err(sql);
    let postgres = error.postgres_error().expect("PostgreSQL refuses it");
    (postgres.sqlstate().to_string(), postgres.message().to_string())
}

fn accepted(sql: &str) -> ParserDB {
    parse(sql).unwrap_or_else(|error| panic!("{sql}\n{error:?}"))
}

const SETUP: &str = "CREATE SCHEMA app;
     CREATE COLLATION a (locale = 'C');
     CREATE FUNCTION trg() RETURNS TRIGGER LANGUAGE plpgsql AS 'BEGIN RETURN NEW; END';
     CREATE TABLE t (i INT, x TEXT);";

/// The second statement succeeds only once `CASCADE` took the object the
/// first one creates and kept what it belongs to.
const HOLDERS: [(&str, &str); 20] = [
    ("CREATE TABLE d (i INT, x TEXT COLLATE a);", "ALTER TABLE d ADD COLUMN x INT;"),
    ("CREATE TABLE d (i INT, x TEXT DEFAULT ('q' COLLATE a));", "ALTER TABLE d DROP COLUMN x;"),
    (
        "CREATE TABLE d (x TEXT, y BOOL GENERATED ALWAYS AS (x COLLATE a > 'b') STORED);",
        "ALTER TABLE d ADD COLUMN y INT;",
    ),
    (
        "CREATE TABLE d (x TEXT CONSTRAINT k CHECK (x COLLATE a > 'b'));",
        "ALTER TABLE d ADD CONSTRAINT k CHECK (x > 'b');",
    ),
    ("CREATE INDEX n ON t (x COLLATE a);", "CREATE INDEX n ON t (x);"),
    ("CREATE INDEX n ON t (i) WHERE x COLLATE a > 'b';", "CREATE INDEX n ON t (x);"),
    (
        "ALTER TABLE t ADD CONSTRAINT k EXCLUDE USING btree ((x COLLATE a) WITH =);",
        "ALTER TABLE t ADD CONSTRAINT k CHECK (i > 0);",
    ),
    ("CREATE TABLE d (x TEXT) PARTITION BY RANGE (x COLLATE a);", "CREATE TABLE d (x TEXT);"),
    ("CREATE VIEW v AS SELECT x COLLATE a AS x FROM t;", "CREATE VIEW v AS SELECT 1 AS x;"),
    (
        "CREATE MATERIALIZED VIEW v AS SELECT x COLLATE a AS x FROM t;",
        "CREATE VIEW v AS SELECT 1 AS x;",
    ),
    (
        "CREATE MATERIALIZED VIEW v AS SELECT x FROM t; CREATE INDEX n ON v (x COLLATE a);",
        "CREATE INDEX n ON v (x);",
    ),
    ("CREATE POLICY p ON t USING (x COLLATE a > 'b');", "CREATE POLICY p ON t USING (true);"),
    ("CREATE POLICY p ON t WITH CHECK (x COLLATE a > 'b');", "CREATE POLICY p ON t USING (true);"),
    (
        "CREATE RULE r AS ON INSERT TO t WHERE new.x COLLATE a > 'b' DO NOTHING;",
        "CREATE RULE r AS ON INSERT TO t DO NOTHING;",
    ),
    (
        "CREATE TRIGGER g BEFORE INSERT ON t FOR EACH ROW WHEN (new.x COLLATE a > 'b')
             EXECUTE FUNCTION trg();",
        "CREATE TRIGGER g BEFORE INSERT ON t FOR EACH ROW EXECUTE FUNCTION trg();",
    ),
    (
        "CREATE FUNCTION f(s TEXT) RETURNS BOOL LANGUAGE sql RETURN s COLLATE a > 'b';",
        "CREATE FUNCTION f(s TEXT) RETURNS BOOL LANGUAGE sql RETURN true;",
    ),
    ("CREATE DOMAIN o AS TEXT COLLATE a;", "CREATE DOMAIN o AS TEXT;"),
    (
        "CREATE DOMAIN o AS TEXT CONSTRAINT k CHECK (VALUE COLLATE a > 'b');",
        "CREATE TABLE d (x o);",
    ),
    ("CREATE TYPE c AS (x TEXT COLLATE a, y INT);", "CREATE TABLE d (x c);"),
    ("CREATE TYPE r AS RANGE (SUBTYPE = TEXT, COLLATION = a);", "CREATE TYPE r AS (x INT);"),
];

#[test]
fn a_held_collation_stays_without_cascade() {
    for (holder, _) in HOLDERS {
        let (state, message) = refusal(&format!("{SETUP} {holder} DROP COLLATION a;"));
        assert_eq!(state, "2BP01", "{holder}");
        assert_eq!(
            message, "cannot drop collation a because other objects depend on it",
            "{holder}"
        );
    }
}

#[test]
fn cascade_takes_only_what_holds_the_collation() {
    for (holder, after) in HOLDERS {
        accepted(&format!(
            "{SETUP} {holder} DROP COLLATION a CASCADE; {after}
             CREATE COLLATION a (locale = 'C'); DROP COLLATION a;"
        ));
    }
}

#[test]
fn every_holder_follows_a_rename_and_a_move() {
    for (holder, after) in HOLDERS {
        for (change, named) in [
            ("ALTER COLLATION a RENAME TO b;", "b"),
            ("ALTER COLLATION a SET SCHEMA app;", "app.a"),
            ("ALTER COLLATION a SET SCHEMA app; ALTER SCHEMA app RENAME TO moved;", "moved.a"),
            ("ALTER COLLATION a SET SCHEMA app; ALTER COLLATION app.a SET SCHEMA public;", "a"),
            ("ALTER COLLATION a RENAME TO \"C\";", "public.\"C\""),
        ] {
            let sql = format!("{SETUP} {holder} {change}");
            assert_eq!(
                refusal(&format!("{sql} DROP COLLATION {named};")).1,
                format!("cannot drop collation {named} because other objects depend on it"),
                "{sql}"
            );
            accepted(&format!("{sql} DROP COLLATION {named} CASCADE; {after}"));
        }
    }
}

#[test]
fn a_name_reached_through_the_path_stays_bound() {
    for (holder, _) in HOLDERS {
        let sql = format!(
            "CREATE SCHEMA app; CREATE COLLATION app.a (locale = 'C');
             CREATE FUNCTION trg() RETURNS TRIGGER LANGUAGE plpgsql AS 'BEGIN RETURN NEW; END';
             CREATE TABLE t (i INT, x TEXT);
             SET search_path = public, app; {holder}
             SET search_path = public; CREATE COLLATION a (locale = 'C');
             DROP COLLATION a;"
        );
        accepted(&sql);
        assert_eq!(
            refusal(&format!("{sql} DROP COLLATION app.a;")).1,
            "cannot drop collation app.a because other objects depend on it",
            "{holder}"
        );
    }
}

#[test]
fn an_object_keeps_the_other_collation_it_names() {
    for (holder, _) in HOLDERS {
        let other = holder.replace("COLLATE a", "COLLATE z").replace("= a)", "= z)");
        let sql = format!(
            "{SETUP} CREATE COLLATION z (locale = 'C'); CREATE TYPE e AS ENUM ('q');
             {other} ALTER COLLATION a RENAME TO b; DROP COLLATION b;"
        );
        assert_eq!(
            refusal(&format!("{sql} DROP COLLATION z;")).1,
            "cannot drop collation z because other objects depend on it",
            "{sql}"
        );
    }
}

#[test]
fn a_definition_naming_two_collations_follows_each() {
    for holder in [
        "CREATE TYPE c AS (x TEXT COLLATE a, y TEXT COLLATE z);",
        "CREATE VIEW v AS SELECT x COLLATE a AS x, x COLLATE z AS y FROM t;",
        "CREATE TABLE d (x TEXT COLLATE a CHECK (x COLLATE a > 'b'), y TEXT COLLATE z);",
    ] {
        let sql = format!(
            "{SETUP} CREATE COLLATION z (locale = 'C'); {holder}
             ALTER COLLATION a RENAME TO b;"
        );
        for named in ["b", "z"] {
            assert_eq!(
                refusal(&format!("{sql} DROP COLLATION {named};")).1,
                format!("cannot drop collation {named} because other objects depend on it"),
                "{sql}"
            );
        }
    }
}

#[test]
fn a_policy_shows_the_new_name_in_the_clause_as_written() {
    let database = accepted(
        "CREATE COLLATION a (locale = 'C'); CREATE TABLE t (at TIMESTAMP, x TEXT);
         CREATE POLICY p ON t USING (at > '2026-01-01 12:00' AND x COLLATE a > 'b');
         ALTER COLLATION a RENAME TO b;",
    );
    let policy = database.policies().next().expect("the policy is stored");
    let written = policy.written_using(&database).expect("the policy is held");
    assert_eq!(
        written.expect("the policy has a USING clause").to_string(),
        "at > '2026-01-01 12:00' AND x COLLATE b > 'b'"
    );
}

#[test]
fn the_open_world_accepts_an_owner_it_does_not_create() {
    ParseOptions::default()
        .with_access_resolution(AccessResolution::OpenWorld)
        .parse(
            &PostgreSqlDialect {},
            "CREATE COLLATION a (locale = 'C'); ALTER COLLATION a OWNER TO nosuch;",
        )
        .expect("the open world does not check roles");
}

fn collation_and_documentation(database: &ParserDB) -> (String, Option<String>) {
    let table = database
        .table_by_target(TargetName::new("d", false), IdentifierCase::AsWritten)
        .expect("unambiguous lookup")
        .expect("the table exists");
    let column = table
        .column("x", database, IdentifierCase::AsWritten)
        .expect("unambiguous lookup")
        .expect("the column exists");
    let collation = match column.collation(database).expect("the column is stored") {
        ColumnCollation::Named(named) => {
            let target = named.postgres_resolution().expect("the collation is resolved");
            format!("{}.{}", target.schema().unwrap_or_default(), target.name())
        }
        other => format!("{other:?}"),
    };
    let documentation = column.column_doc(database).expect("the column is stored");
    (collation, documentation.map(str::to_string))
}

#[test]
fn a_column_reports_the_collation_it_was_bound_to() {
    let bound = "CREATE SCHEMA app; CREATE COLLATION app.a (locale = 'C');
         SET search_path = public, app; CREATE TABLE d (x TEXT COLLATE a);
         SET search_path = public;";
    for (change, collation) in [
        ("", "app.a"),
        ("ALTER COLLATION app.a RENAME TO b;", "app.b"),
        ("ALTER SCHEMA app RENAME TO moved;", "moved.a"),
    ] {
        let database = accepted(&format!("{bound} {change}"));
        assert_eq!(collation_and_documentation(&database).0, collation, "{change}");
    }
}

#[test]
fn a_stored_expression_names_the_collation_it_was_bound_to() {
    let database = accepted(
        "CREATE SCHEMA app; CREATE COLLATION app.a (provider = icu, locale = 'und',
             deterministic = false);
         SET search_path = public, app; CREATE VIEW v AS SELECT 'q' COLLATE a AS x;
         SET search_path = public; CREATE COLLATION a (locale = 'C');",
    );
    let view = database.views().next().expect("the view is stored");
    let SetExpr::Select(select) = view.declaration().query().body.as_ref() else {
        panic!("the view is a SELECT");
    };
    let [SelectItem::ExprWithAlias { expr: Expr::Collate { collation, .. }, .. }] =
        select.projection.as_slice()
    else {
        panic!("the view selects one collated value");
    };
    let ColumnCollation::Named(named) = database.collation_named(collation) else {
        panic!("{collation} names a collation");
    };
    assert_eq!(named.postgres_resolution().and_then(TargetName::schema), Some("app"));
    assert_eq!(named.postgres_deterministic(), Some(false));
}

#[test]
fn retyping_a_column_replaces_its_collation() {
    let setup = "CREATE COLLATION a (locale = 'C'); CREATE TABLE d (x TEXT COLLATE a);
         COMMENT ON COLUMN d.x IS 'kept'; ALTER TABLE d ALTER COLUMN x";
    for (retyped, collation) in
        [("TYPE VARCHAR", "DatabaseDefault"), ("TYPE TEXT COLLATE \"C\"", "pg_catalog.C")]
    {
        let database = accepted(&format!("{setup} {retyped}; DROP COLLATION a;"));
        assert_eq!(
            collation_and_documentation(&database),
            (collation.to_string(), Some("kept".to_string())),
            "{retyped}"
        );
    }
    assert_eq!(refusal(&format!("{setup} TYPE TEXT COLLATE nosuch;")).0, "42704");
}

#[test]
fn missing_and_taken_names_are_refused() {
    let missing = "collation \"nosuch\" for encoding \"UTF8\" does not exist";
    let no_schema = "schema \"nosuch\" does not exist";
    let a_taken = "collation \"a\" for encoding \"UTF8\" already exists in schema \"public\"";
    let b_taken = "collation \"b\" for encoding \"UTF8\" already exists in schema \"public\"";
    for (statement, state, message) in [
        ("ALTER COLLATION nosuch RENAME TO b;", "42704", missing),
        ("ALTER COLLATION nosuch OWNER TO CURRENT_USER;", "42704", missing),
        ("ALTER COLLATION nosuch REFRESH VERSION;", "42704", missing),
        ("ALTER COLLATION nosuch SET SCHEMA public;", "42704", missing),
        ("ALTER COLLATION nosuch.a RENAME TO b;", "3F000", no_schema),
        ("ALTER COLLATION a SET SCHEMA nosuch;", "3F000", no_schema),
        ("ALTER COLLATION a RENAME TO a;", "42710", a_taken),
        ("CREATE COLLATION b (locale = 'C'); ALTER COLLATION a RENAME TO b;", "42710", b_taken),
        (
            "CREATE COLLATION app.a (locale = 'C'); ALTER COLLATION app.a SET SCHEMA public;",
            "42710",
            a_taken,
        ),
        ("DROP COLLATION nosuch;", "42704", missing),
        ("DROP COLLATION a, nosuch;", "42704", missing),
        ("DROP COLLATION nosuch.a;", "3F000", no_schema),
        ("ALTER COLLATION a OWNER TO nosuch;", "42704", "role \"nosuch\" does not exist"),
        (
            "DROP COLLATION \"C\";",
            "2BP01",
            "cannot drop collation \"C\" because it is required by the database system",
        ),
    ] {
        let refused = refusal(&format!("{SETUP} {statement}"));
        assert_eq!(refused, (state.to_string(), message.to_string()), "{statement}");
    }
}

#[test]
fn accepted_alterations_and_drops() {
    for statement in [
        "ALTER COLLATION a SET SCHEMA public;",
        "ALTER COLLATION a REFRESH VERSION;",
        "ALTER COLLATION a OWNER TO CURRENT_USER;",
        "ALTER COLLATION \"C\" RENAME TO b;",
        "DROP COLLATION a, a;",
        "DROP COLLATION IF EXISTS nosuch, nosuch.a;",
        "CREATE COLLATION b FROM a; DROP COLLATION a;",
        "CREATE FUNCTION f(s TEXT) RETURNS BOOL LANGUAGE sql AS $$ SELECT s COLLATE a > 'b' $$;
         DROP COLLATION a;",
        "CREATE TABLE d (x TEXT COLLATE a); DROP TABLE d; DROP COLLATION a;",
        "CREATE TABLE d (i INT, x TEXT COLLATE a); ALTER TABLE d DROP COLUMN x; DROP COLLATION a;",
        "CREATE TABLE d (x TEXT COLLATE a) PARTITION BY RANGE (x); DROP COLLATION a CASCADE;
         CREATE TABLE d (x INT);",
        "CREATE TABLE d (x TEXT COLLATE a) PARTITION BY RANGE ((x || 'b'));
         DROP COLLATION a CASCADE; CREATE TABLE d (x INT);",
        "CREATE TABLE d (i INT, x TEXT COLLATE a) PARTITION BY RANGE (i);
         CREATE TABLE e PARTITION OF d FOR VALUES FROM (0) TO (9) PARTITION BY RANGE (x);
         DROP COLLATION a CASCADE; CREATE TABLE e (x INT); ALTER TABLE d ADD COLUMN x INT;",
        "CREATE TYPE c AS (x TEXT COLLATE a, y INT); CREATE TABLE d OF c;
         DROP COLLATION a CASCADE; CREATE INDEX ON d (y);",
        "CREATE TABLE d (i INT, x TEXT COLLATE a); CREATE TABLE e () INHERITS (d);
         CREATE VIEW v AS SELECT x FROM d; DROP COLLATION a CASCADE;
         ALTER TABLE e ADD COLUMN x INT; CREATE VIEW v AS SELECT i FROM d;",
    ] {
        accepted(&format!("{SETUP} {statement}"));
    }
}

#[test]
fn a_dropped_collation_is_gone() {
    for statement in ["DROP COLLATION a;", "CREATE TABLE d (x TEXT COLLATE a);"] {
        let refused = refusal(&format!("{SETUP} DROP COLLATION a; {statement}"));
        assert_eq!(refused.0, "42704", "{statement}");
    }
}

#[test]
fn a_schema_holds_its_collations() {
    let setup = "CREATE SCHEMA app; CREATE COLLATION app.a (locale = 'C');
         CREATE TABLE d (i INT, x TEXT COLLATE app.a);";
    assert_eq!(refusal(&format!("{setup} DROP SCHEMA app;")).0, "2BP01");
    accepted(&format!("{setup} DROP SCHEMA app CASCADE; ALTER TABLE d ADD COLUMN x INT;"));
}
