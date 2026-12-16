//! Tests that a stored reference stays on the relation it named when created.
//!
//! PostgreSQL binds a foreign key, a trigger, a policy, a grant, an index and a
//! view definition to the object the name reached at creation, so a later `SET
//! search_path`, or a later temporary relation of the same name, which every
//! bare lookup reaches first, changes nothing about what they refer to. Every
//! rule asserted here was measured against PostgreSQL 18.4 in Docker.
#![allow(clippy::expect_used, clippy::panic)]

use sql_traits::{errors::Error, prelude::*};
use sqlparser::{
    ast::{CreateTable, Statement},
    dialect::PostgreSqlDialect,
    parser::Parser,
};

use crate::support::table_lookup::trigger_table;

fn db(sql: &str) -> ParserDB<PostgreSqlDialect> {
    ParserDB::<PostgreSqlDialect>::parse(sql).expect("the schema builds")
}

fn table<'db>(
    db: &'db ParserDB<PostgreSqlDialect>,
    schema: Option<&str>,
    name: &str,
) -> &'db Node<CreateTable, PostgreSqlDialect> {
    let target = TargetName::new(name, false);
    let target = match schema {
        Some(schema) => target.with_schema(schema, false),
        None => target,
    };
    db.table_by_target(target, IdentifierCase::AsWritten)
        .expect("unambiguous lookup")
        .expect("the table is stored")
}

fn row_source<'db>(
    db: &'db ParserDB<PostgreSqlDialect>,
    sql: &str,
) -> &'db Node<CreateTable, PostgreSqlDialect> {
    let mut statements = Parser::parse_sql(&PostgreSqlDialect {}, sql).expect("parses");
    let Some(Statement::Query(query)) = statements.pop() else {
        panic!("expected a query");
    };
    query
        .projection_source_table(db)
        .expect("the row-identity question answers")
        .expect("the rows come from one table")
}

const FUNCTION: &str =
    "CREATE FUNCTION touch() RETURNS TRIGGER AS $$ BEGIN RETURN NEW; END; $$ LANGUAGE plpgsql;";

#[test]
fn a_foreign_key_keeps_its_target_across_a_path_change() {
    let db = db("CREATE SCHEMA app;
         SET search_path TO app;
         CREATE TABLE p (id INT PRIMARY KEY);
         CREATE TABLE c (pid INT REFERENCES p (id));
         SET search_path TO public;
         CREATE TABLE p (id INT PRIMARY KEY, other INT);");
    let child = table(&db, Some("app"), "c");
    let key = child.foreign_keys(&db).expect("in this database").next().expect("one key");
    assert_eq!(key.referenced_table(&db).expect("resolves").table_schema(), Some("app"));
}

#[test]
fn every_reference_keeps_its_table_across_a_path_change() {
    let db = db(&format!(
        "CREATE SCHEMA app;
         {FUNCTION}
         CREATE ROLE reader;
         SET search_path TO app;
         CREATE TABLE t (id INT PRIMARY KEY);
         CREATE TRIGGER trg BEFORE INSERT ON t FOR EACH ROW EXECUTE FUNCTION public.touch();
         CREATE CONSTRAINT TRIGGER ctrg AFTER INSERT ON t FROM t
             FOR EACH ROW EXECUTE FUNCTION public.touch();
         CREATE POLICY pol ON t USING (true);
         GRANT SELECT ON t TO reader;
         CREATE INDEX i ON t (id);
         CREATE VIEW v AS SELECT id FROM t;
         SET search_path TO public;
         CREATE TABLE t (id INT PRIMARY KEY, note TEXT);"
    ));

    let trigger = db.triggers().next().expect("the trigger exists");
    assert_eq!(trigger_table(trigger, &db).table_schema(), Some("app"));
    let constraint_trigger =
        db.triggers().find(|trigger| trigger.name() == "ctrg").expect("ctrg exists");
    assert_eq!(
        constraint_trigger.referenced_table_name.as_ref().map(ToString::to_string).as_deref(),
        Some("app.t")
    );

    let policy = db.policies().next().expect("the policy exists");
    assert_eq!(policy.table(&db).expect("resolves").table_schema(), Some("app"));

    let grant = db.table_grants().next().expect("the grant exists");
    let granted: Vec<_> = grant.tables(&db).collect();
    assert!(matches!(granted[..], [table] if table.table_schema() == Some("app")));

    let index = db.indexes().next().expect("the index exists");
    assert_eq!(TableIndexLike::table(index, &db).table_schema(), Some("app"));

    assert_eq!(row_source(&db, "SELECT id FROM app.v").table_schema(), Some("app"));
}

#[test]
fn a_view_definition_is_stored_bound() {
    let db = db("CREATE SCHEMA app;
         SET search_path TO app;
         CREATE TABLE t (id INT);
         CREATE VIEW v AS SELECT id FROM t;");
    let stored = db
        .view_by_target(
            TargetName::new("v", false).with_schema("app", false),
            IdentifierCase::AsWritten,
        )
        .expect("unambiguous lookup")
        .expect("the view is stored");
    assert_eq!(stored.definition().to_string(), "SELECT id FROM app.t");
}

#[test]
fn a_view_depends_on_the_table_it_bound_rather_than_one_beside_it() {
    let sql = "CREATE SCHEMA app;
         SET search_path TO app, public;
         CREATE TABLE public.t (id INT);
         CREATE VIEW v AS SELECT id FROM t;
         CREATE TABLE app.t (id INT);";
    assert!(matches!(
        ParserDB::<PostgreSqlDialect>::parse(&format!("{sql} DROP TABLE public.t;")),
        Err(Error::RelationHasDependents { .. })
    ));
    db(&format!("{sql} DROP TABLE app.t;"));
}

#[test]
fn a_dropped_trigger_is_the_one_the_name_reaches() {
    let db = db(&format!(
        "CREATE SCHEMA app;
         {FUNCTION}
         CREATE TABLE t (id INT);
         CREATE TRIGGER trg BEFORE INSERT ON t FOR EACH ROW EXECUTE FUNCTION touch();
         SET search_path TO app, public;
         CREATE TABLE t (id INT);
         CREATE TRIGGER trg BEFORE INSERT ON t FOR EACH ROW EXECUTE FUNCTION touch();
         DROP TRIGGER trg ON t;"
    ));
    let remaining: Vec<_> = db.triggers().collect();
    assert_eq!(remaining.len(), 1);
    assert_eq!(trigger_table(remaining[0], &db).table_schema(), None);
}

#[test]
fn a_dropped_policy_is_the_one_the_name_reaches() {
    let db = db("CREATE SCHEMA app;
         CREATE TABLE t (id INT);
         CREATE POLICY pol ON t USING (true);
         SET search_path TO app, public;
         CREATE TABLE t (id INT);
         CREATE POLICY pol ON t USING (true);
         DROP POLICY pol ON t;");
    let remaining: Vec<_> = db.policies().collect();
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].table(&db).expect("resolves").table_schema(), None);
}

#[test]
fn a_with_body_reads_the_outer_relation_its_own_name_shadows() {
    let db = db("CREATE SCHEMA app;
         SET search_path TO app;
         CREATE TABLE t (id INT);
         CREATE VIEW v AS WITH t AS (SELECT id FROM t) SELECT id FROM t;");
    let stored = db
        .view_by_target(
            TargetName::new("v", false).with_schema("app", false),
            IdentifierCase::AsWritten,
        )
        .expect("unambiguous lookup")
        .expect("the view is stored");
    assert_eq!(
        stored.definition().to_string(),
        "WITH t AS (SELECT id FROM app.t) SELECT id FROM t"
    );
}

#[test]
fn a_recursive_with_body_reads_its_own_name() {
    let db = db("CREATE SCHEMA app;
         SET search_path TO app;
         CREATE TABLE t (id INT);
         CREATE VIEW v AS WITH RECURSIVE t (id) AS (SELECT 1 UNION ALL SELECT id + 1 FROM t WHERE id < 3) SELECT id FROM t;");
    let stored = db
        .view_by_target(
            TargetName::new("v", false).with_schema("app", false),
            IdentifierCase::AsWritten,
        )
        .expect("unambiguous lookup")
        .expect("the view is stored");
    assert!(!stored.definition().to_string().contains("app.t"));
}

#[test]
fn references_to_a_permanent_table_ignore_a_later_temporary_one() {
    let db = db(&format!(
        "{FUNCTION}
         CREATE ROLE reader;
         CREATE TABLE t (id INT PRIMARY KEY);
         CREATE TABLE c (tid INT REFERENCES t (id));
         CREATE TRIGGER trg BEFORE INSERT ON t FOR EACH ROW EXECUTE FUNCTION touch();
         CREATE POLICY pol ON t USING (true);
         GRANT SELECT ON t TO reader;
         CREATE INDEX i ON t (id);
         CREATE VIEW v AS SELECT id FROM t;
         CREATE TEMP TABLE t (id INT PRIMARY KEY, note TEXT);"
    ));

    let child = table(&db, None, "c");
    let key = child.foreign_keys(&db).expect("in this database").next().expect("one key");
    assert!(!key.referenced_table(&db).expect("resolves").is_temporary());

    let trigger = db.triggers().next().expect("the trigger exists");
    assert!(!trigger_table(trigger, &db).is_temporary());

    let policy = db.policies().next().expect("the policy exists");
    assert!(!policy.table(&db).expect("resolves").is_temporary());

    let grant = db.table_grants().next().expect("the grant exists");
    let granted: Vec<_> = grant.tables(&db).collect();
    assert!(matches!(granted[..], [table] if !table.is_temporary()));

    let index = db.indexes().next().expect("the index exists");
    assert!(!TableIndexLike::table(index, &db).is_temporary());

    assert!(!row_source(&db, "SELECT id FROM v").is_temporary());
}

#[test]
fn references_reaching_a_temporary_table_bind_to_it() {
    let db = db(&format!(
        "{FUNCTION}
         CREATE TABLE t (id INT PRIMARY KEY);
         CREATE TEMP TABLE t (id INT PRIMARY KEY, note TEXT);
         CREATE TRIGGER trg BEFORE INSERT ON t FOR EACH ROW EXECUTE FUNCTION touch();
         CREATE POLICY pol ON t USING (true);
         CREATE INDEX i ON t (id);
         CREATE VIEW v AS SELECT id FROM t;"
    ));
    assert!(trigger_table(db.triggers().next().expect("trigger"), &db).is_temporary());
    assert!(db.policies().next().expect("policy").table(&db).expect("resolves").is_temporary());
    assert!(TableIndexLike::table(db.indexes().next().expect("index"), &db).is_temporary());
    assert!(row_source(&db, "SELECT id FROM pg_temp.v").is_temporary());
}

#[test]
fn a_dropped_trigger_is_the_one_on_the_temporary_table() {
    let db = db(&format!(
        "{FUNCTION}
         CREATE TABLE t (id INT);
         CREATE TRIGGER trg BEFORE INSERT ON t FOR EACH ROW EXECUTE FUNCTION touch();
         CREATE TEMP TABLE t (id INT);
         CREATE TRIGGER trg BEFORE INSERT ON t FOR EACH ROW EXECUTE FUNCTION touch();
         DROP TRIGGER trg ON t;"
    ));
    let remaining: Vec<_> = db.triggers().collect();
    assert_eq!(remaining.len(), 1);
    assert!(!trigger_table(remaining[0], &db).is_temporary());
}

#[test]
fn a_dropped_policy_is_the_one_on_the_temporary_table() {
    let db = db("CREATE TABLE t (id INT);
         CREATE POLICY pol ON t USING (true);
         CREATE TEMP TABLE t (id INT);
         CREATE POLICY pol ON t USING (true);
         DROP POLICY pol ON t;");
    let remaining: Vec<_> = db.policies().collect();
    assert_eq!(remaining.len(), 1);
    assert!(!remaining[0].table(&db).expect("resolves").is_temporary());
}

#[test]
fn a_temporary_table_read_by_a_temporary_view_needs_cascade() {
    assert!(matches!(
        ParserDB::<PostgreSqlDialect>::parse(
            "CREATE TABLE t (id INT);
             CREATE TEMP TABLE t (id INT);
             CREATE VIEW v AS SELECT id FROM t;
             DROP TABLE t;"
        ),
        Err(Error::RelationHasDependents { .. })
    ));
}
