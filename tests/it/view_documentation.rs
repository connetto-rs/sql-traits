//! The documentation of views and materialized views, from the comment block
//! above their declaration and from `COMMENT ON VIEW` and `COMMENT ON
//! MATERIALIZED VIEW`.
//!
//! Every accepted and refused statement here was measured against PostgreSQL
//! 18.7.
#![expect(clippy::expect_used, reason = "Tests require parsed schemas and valid lookups.")]

use sql_traits::{
    errors::{Error, ObjectKind},
    prelude::*,
};
use sqlparser::dialect::{PostgreSqlDialect, SQLiteDialect};

fn postgres(sql: &str) -> ParserDB<PostgreSqlDialect> {
    ParserDB::<PostgreSqlDialect>::parse(sql).expect("schema builds")
}

fn refusal(sql: &str) -> Error {
    ParserDB::<PostgreSqlDialect>::parse(sql).expect_err("PostgreSQL refuses the statement")
}

fn target<'name>(schema: Option<&'name str>, name: &'name str) -> TargetName<'name> {
    match schema {
        Some(schema) => TargetName::new(name, false).with_schema(schema, false),
        None => TargetName::new(name, false),
    }
}

/// The documentation of the plain view `name` reaches.
fn view_doc<'db, D: ParserDialect>(
    db: &'db ParserDB<D>,
    schema: Option<&str>,
    name: &str,
) -> Option<&'db str> {
    db.view_by_target(target(schema, name), IdentifierCase::AsWritten)
        .expect("unambiguous lookup")
        .expect("the view exists")
        .view_doc(db)
        .expect("the view is in this database")
}

/// The documentation of the materialized view `name` reaches.
fn materialized_doc<'db, D: ParserDialect>(
    db: &'db ParserDB<D>,
    schema: Option<&str>,
    name: &str,
) -> Option<&'db str> {
    db.materialized_view_by_target(target(schema, name), IdentifierCase::AsWritten)
        .expect("unambiguous lookup")
        .expect("the materialized view exists")
        .view_doc(db)
        .expect("the materialized view is in this database")
}

#[test]
fn the_comment_block_above_a_view_documents_it() {
    let db = postgres(
        "CREATE TABLE t (x INT);
-- Rows of t.
CREATE VIEW v AS SELECT x FROM t;
-- A snapshot of t,
-- refreshed nightly.
CREATE MATERIALIZED VIEW m AS SELECT x FROM t;
-- detached

CREATE VIEW bare AS SELECT x FROM t;",
    );
    assert_eq!(view_doc(&db, None, "v"), Some("Rows of t."));
    assert_eq!(materialized_doc(&db, None, "m"), Some("A snapshot of t,\nrefreshed nightly."));
    assert_eq!(view_doc(&db, None, "bare"), None);
}

#[test]
fn the_comment_block_above_a_sqlite_view_documents_it() {
    let db = ParserDB::<SQLiteDialect>::parse(
        "CREATE TABLE t (x INT);
-- Rows of t.
CREATE VIEW v AS SELECT x FROM t;",
    )
    .expect("schema builds");
    assert_eq!(view_doc(&db, None, "v"), Some("Rows of t."));
}

#[test]
fn comment_on_replaces_and_removes_view_documentation() {
    let db = postgres(
        "CREATE TABLE t (x INT);
-- block
CREATE VIEW v AS SELECT x FROM t;
COMMENT ON VIEW v IS 'replaced';
CREATE VIEW nulled AS SELECT x FROM t;
COMMENT ON VIEW nulled IS 'gone';
COMMENT ON VIEW nulled IS NULL;
-- block
CREATE MATERIALIZED VIEW m AS SELECT x FROM t;
COMMENT ON MATERIALIZED VIEW m IS 'first';
COMMENT ON MATERIALIZED VIEW m IS 'second';
CREATE MATERIALIZED VIEW emptied AS SELECT x FROM t;
COMMENT ON MATERIALIZED VIEW emptied IS 'gone';
COMMENT ON MATERIALIZED VIEW emptied IS '';",
    );
    assert_eq!(view_doc(&db, None, "v"), Some("replaced"));
    assert_eq!(view_doc(&db, None, "nulled"), None);
    assert_eq!(materialized_doc(&db, None, "m"), Some("second"));
    assert_eq!(materialized_doc(&db, None, "emptied"), None);
}

#[test]
fn comment_on_reaches_a_view_through_the_search_path_and_the_catalog() {
    let db = postgres(
        "CREATE SCHEMA s;
CREATE TABLE s.t (x INT);
CREATE VIEW s.v AS SELECT x FROM s.t;
CREATE MATERIALIZED VIEW s.m AS SELECT x FROM s.t;
SET search_path TO s;
COMMENT ON VIEW v IS 'on the path';
COMMENT ON MATERIALIZED VIEW unknown_catalog.s.m IS 'catalog qualified';
CREATE TEMPORARY VIEW tv AS SELECT 1 AS one;
COMMENT ON VIEW tv IS 'temporary';",
    );
    assert_eq!(view_doc(&db, Some("s"), "v"), Some("on the path"));
    assert_eq!(materialized_doc(&db, Some("s"), "m"), Some("catalog qualified"));
    assert_eq!(view_doc(&db, Some("pg_temp"), "tv"), Some("temporary"));
}

#[test]
fn a_replaced_renamed_or_moved_view_keeps_its_documentation() {
    let db = postgres(
        "CREATE TABLE t (x INT);
CREATE SCHEMA s;
CREATE VIEW v AS SELECT x FROM t;
COMMENT ON VIEW v IS 'the view';
CREATE OR REPLACE VIEW v AS SELECT x, 1 AS y FROM t;
ALTER VIEW v RENAME TO v2;
ALTER TABLE v2 RENAME TO v3;
ALTER VIEW v3 SET SCHEMA s;
CREATE MATERIALIZED VIEW m AS SELECT x FROM t;
COMMENT ON MATERIALIZED VIEW m IS 'the snapshot';
ALTER MATERIALIZED VIEW m RENAME TO m2;
REFRESH MATERIALIZED VIEW m2;
CREATE MATERIALIZED VIEW IF NOT EXISTS m2 AS SELECT x FROM t;
CREATE VIEW redocumented AS SELECT x FROM t;
COMMENT ON VIEW redocumented IS 'before';
-- after
CREATE OR REPLACE VIEW redocumented AS SELECT x FROM t;",
    );
    assert_eq!(view_doc(&db, Some("s"), "v3"), Some("the view"));
    assert_eq!(materialized_doc(&db, None, "m2"), Some("the snapshot"));
    assert_eq!(view_doc(&db, None, "redocumented"), Some("after"));
}

#[test]
fn a_dropped_view_takes_its_documentation_along() {
    let db = postgres(
        "CREATE TABLE t (x INT);
CREATE VIEW v AS SELECT x FROM t;
COMMENT ON VIEW v IS 'old view';
DROP VIEW v;
CREATE VIEW v AS SELECT x FROM t;
CREATE MATERIALIZED VIEW m AS SELECT x FROM t;
COMMENT ON MATERIALIZED VIEW m IS 'old snapshot';
DROP MATERIALIZED VIEW m;
CREATE MATERIALIZED VIEW m AS SELECT x FROM t;",
    );
    assert_eq!(view_doc(&db, None, "v"), None);
    assert_eq!(materialized_doc(&db, None, "m"), None);
}

#[test]
fn comment_on_takes_only_the_view_kind_its_keyword_names() {
    let base = "CREATE TABLE t (a INT);
                CREATE FOREIGN TABLE f (a INT) SERVER s;
                CREATE VIEW v AS SELECT a FROM t;
                CREATE MATERIALIZED VIEW m AS SELECT a FROM t;
                CREATE SEQUENCE q;
                CREATE INDEX i ON t (a);
                CREATE TYPE ct AS (a INT);";
    for (statement, relation, expected, actual) in [
        ("COMMENT ON VIEW t IS 'x';", "t", ObjectKind::View, ObjectKind::Table),
        ("COMMENT ON VIEW f IS 'x';", "f", ObjectKind::View, ObjectKind::ForeignTable),
        ("COMMENT ON VIEW m IS 'x';", "m", ObjectKind::View, ObjectKind::MaterializedView),
        ("COMMENT ON VIEW q IS 'x';", "q", ObjectKind::View, ObjectKind::Sequence),
        ("COMMENT ON VIEW i IS 'x';", "i", ObjectKind::View, ObjectKind::Index),
        ("COMMENT ON VIEW ct IS 'x';", "ct", ObjectKind::View, ObjectKind::Type),
        (
            "COMMENT ON MATERIALIZED VIEW v IS 'x';",
            "v",
            ObjectKind::MaterializedView,
            ObjectKind::View,
        ),
        (
            "COMMENT ON MATERIALIZED VIEW t IS 'x';",
            "t",
            ObjectKind::MaterializedView,
            ObjectKind::Table,
        ),
    ] {
        let refused = refusal(&format!("{base} {statement}"));
        assert!(
            matches!(
                &refused,
                Error::RelationKindMismatch { object_name, expected_kind, actual_kind, .. }
                    if object_name == relation && *expected_kind == expected && *actual_kind == actual
            ),
            "{statement}: {refused:?}",
        );
    }
}

#[test]
fn a_missing_view_is_refused_unless_if_exists_is_written() {
    for (statement, kind) in [
        ("COMMENT ON VIEW missing IS 'x';", ObjectKind::View),
        ("COMMENT ON MATERIALIZED VIEW missing IS 'x';", ObjectKind::MaterializedView),
    ] {
        let refused = refusal(statement);
        assert!(
            matches!(
                &refused,
                Error::RelationNotFound { object_kind, object_name, .. }
                    if *object_kind == kind && object_name == "missing"
            ),
            "{statement}: {refused:?}",
        );
    }
    let refused = refusal("COMMENT ON VIEW gone.v IS 'x';");
    assert!(
        matches!(&refused, Error::SchemaNotFound { schema_name } if schema_name == "gone"),
        "{refused:?}",
    );
    let db = postgres(
        "CREATE TABLE t (x INT);
CREATE VIEW v AS SELECT x FROM t;
COMMENT IF EXISTS ON VIEW missing IS 'x';
COMMENT IF EXISTS ON MATERIALIZED VIEW missing IS 'x';",
    );
    assert_eq!(view_doc(&db, None, "v"), None);
}

/// A comment on a view, a materialized view or a table of one schema leaves
/// the same-named object of another schema undocumented.
#[test]
fn comment_on_documents_only_the_object_of_its_schema() {
    let db = postgres(
        "CREATE SCHEMA a;
CREATE SCHEMA b;
CREATE TABLE a.t (x INT);
CREATE TABLE b.t (x INT);
CREATE VIEW a.v AS SELECT x FROM a.t;
CREATE VIEW b.v AS SELECT x FROM b.t;
CREATE MATERIALIZED VIEW a.m AS SELECT x FROM a.t;
CREATE MATERIALIZED VIEW b.m AS SELECT x FROM b.t;
COMMENT ON TABLE b.t IS 'table b';
COMMENT ON VIEW b.v IS 'view b';
COMMENT ON MATERIALIZED VIEW b.m IS 'materialized b';",
    );
    let table_doc = |schema| {
        db.table_by_target(target(Some(schema), "t"), IdentifierCase::AsWritten)
            .expect("unambiguous lookup")
            .expect("the table exists")
            .table_doc(&db)
            .expect("the table is in this database")
    };
    assert_eq!(table_doc("a"), None);
    assert_eq!(table_doc("b"), Some("table b"));
    assert_eq!(view_doc(&db, Some("a"), "v"), None);
    assert_eq!(view_doc(&db, Some("b"), "v"), Some("view b"));
    assert_eq!(materialized_doc(&db, Some("a"), "m"), None);
    assert_eq!(materialized_doc(&db, Some("b"), "m"), Some("materialized b"));
}
