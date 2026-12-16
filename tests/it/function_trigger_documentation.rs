//! The documentation of functions, procedures and triggers, from the comment
//! block above their declaration and from `COMMENT ON FUNCTION` and `COMMENT
//! ON PROCEDURE`.
//!
//! Every accepted and refused statement here was measured against PostgreSQL
//! 18.7.
#![expect(clippy::expect_used, reason = "Tests require parsed schemas and valid lookups.")]

use sql_traits::{errors::Error, prelude::*};
use sqlparser::dialect::PostgreSqlDialect;

use crate::support::table_lookup::table;

fn postgres(sql: &str) -> ParserDB<PostgreSqlDialect> {
    ParserDB::<PostgreSqlDialect>::parse(sql).expect("schema builds")
}

fn refusal(sql: &str) -> Error {
    ParserDB::<PostgreSqlDialect>::parse(sql).expect_err("PostgreSQL refuses the statement")
}

/// The documentation of the routine `name` reaches, a schema qualifying it
/// when given.
fn function_doc<'db>(
    db: &'db ParserDB<PostgreSqlDialect>,
    schema: Option<&str>,
    name: &str,
) -> Option<&'db str> {
    let target = match schema {
        Some(schema) => TargetName::new(name, false).with_schema(schema, false),
        None => TargetName::new(name, false),
    };
    db.function_by_target(target, IdentifierCase::AsWritten)
        .expect("unambiguous lookup")
        .expect("the routine exists")
        .function_doc(db)
        .expect("the routine is in this database")
}

/// The documentation of the overload of `name` taking `arguments` arguments.
fn overload_doc<'db>(
    db: &'db ParserDB<PostgreSqlDialect>,
    name: &str,
    arguments: usize,
) -> Option<&'db str> {
    db.functions()
        .find(|function| function.name() == name && function.argument_modes().count() == arguments)
        .expect("the overload exists")
        .function_doc(db)
        .expect("the overload is in this database")
}

/// The documentation of the trigger `name` on the table `table_name`.
fn trigger_doc<'db>(
    db: &'db ParserDB<PostgreSqlDialect>,
    table_name: &str,
    name: &str,
) -> Option<&'db str> {
    db.trigger(name, table(db, None, table_name))
        .expect("the trigger exists")
        .trigger_doc(db)
        .expect("the trigger is in this database")
}

const TRIGGER_FUNCTION: &str = "CREATE TABLE t (x INT);
CREATE FUNCTION touch() RETURNS trigger LANGUAGE plpgsql AS 'BEGIN RETURN NEW; END';
";

#[test]
fn the_comment_block_above_a_routine_documents_it() {
    let db = postgres(
        "-- Doubles its argument.
CREATE FUNCTION twice(a INT) RETURNS INT LANGUAGE sql AS 'SELECT a * 2';
-- Runs nothing,
-- on purpose.
CREATE PROCEDURE p() LANGUAGE sql AS 'SELECT 1';
-- detached

CREATE FUNCTION bare() RETURNS INT LANGUAGE sql AS 'SELECT 1';",
    );
    assert_eq!(function_doc(&db, None, "twice"), Some("Doubles its argument."));
    assert_eq!(function_doc(&db, None, "p"), Some("Runs nothing,\non purpose."));
    assert_eq!(function_doc(&db, None, "bare"), None);
}

#[test]
fn comment_on_replaces_and_removes_routine_documentation() {
    let db = postgres(
        "-- block
CREATE FUNCTION f() RETURNS INT LANGUAGE sql AS 'SELECT 1';
COMMENT ON FUNCTION f IS 'replaced';
CREATE FUNCTION emptied() RETURNS INT LANGUAGE sql AS 'SELECT 1';
COMMENT ON FUNCTION emptied IS 'first';
COMMENT ON FUNCTION emptied IS '';
-- block
CREATE PROCEDURE p() LANGUAGE sql AS 'SELECT 1';
COMMENT ON PROCEDURE p IS NULL;
CREATE PROCEDURE q() LANGUAGE sql AS 'SELECT 1';
COMMENT ON PROCEDURE q IS 'Runs nothing.';",
    );
    assert_eq!(function_doc(&db, None, "f"), Some("replaced"));
    assert_eq!(function_doc(&db, None, "emptied"), None);
    assert_eq!(function_doc(&db, None, "p"), None);
    assert_eq!(function_doc(&db, None, "q"), Some("Runs nothing."));
}

#[test]
fn comment_on_a_name_reaching_several_overloads_is_refused() {
    let overloads = "CREATE FUNCTION g() RETURNS INT LANGUAGE sql AS 'SELECT 1';
CREATE FUNCTION g(a INT) RETURNS INT LANGUAGE sql AS 'SELECT a';
CREATE PROCEDURE p() LANGUAGE sql AS 'SELECT 1';
CREATE PROCEDURE p(a INT) LANGUAGE sql AS 'SELECT 1';
";
    for (statement, message) in [
        ("COMMENT ON FUNCTION g IS 'x';", r#"function name "g" is not unique"#),
        ("COMMENT ON PROCEDURE p IS 'x';", r#"procedure name "p" is not unique"#),
    ] {
        let refused = refusal(&format!("{overloads}{statement}"));
        assert!(matches!(refused, Error::AmbiguousCommentRoutine { .. }), "{refused:?}");
        let postgres = refused.postgres_error().expect("PostgreSQL refuses it");
        assert_eq!(postgres.sqlstate().to_string(), "42725");
        assert_eq!(postgres.message(), message);
    }
    let db = postgres(
        "CREATE FUNCTION g() RETURNS INT LANGUAGE sql AS 'SELECT 1';
COMMENT ON FUNCTION g IS 'the only one';
CREATE FUNCTION g(a INT) RETURNS INT LANGUAGE sql AS 'SELECT a';",
    );
    assert_eq!(overload_doc(&db, "g", 0), Some("the only one"));
    assert_eq!(overload_doc(&db, "g", 1), None);
}

#[test]
fn comment_on_takes_only_the_routine_kind_its_keyword_names() {
    let routines = "CREATE PROCEDURE p() LANGUAGE sql AS 'SELECT 1';
CREATE FUNCTION f() RETURNS INT LANGUAGE sql AS 'SELECT 1';
";
    for (statement, message) in [
        ("COMMENT ON FUNCTION p IS 'x';", r#"could not find a function named "p""#),
        ("COMMENT ON PROCEDURE f IS 'x';", r#"could not find a procedure named "f""#),
        ("COMMENT ON FUNCTION missing IS 'x';", r#"could not find a function named "missing""#),
    ] {
        let refused = refusal(&format!("{routines}{statement}"));
        assert!(matches!(refused, Error::CommentRoutineNotFound { .. }), "{refused:?}");
        let postgres = refused.postgres_error().expect("PostgreSQL refuses it");
        assert_eq!(postgres.sqlstate().to_string(), "42883");
        assert_eq!(postgres.message(), message);
    }
    let refused = refusal(&format!("{routines}COMMENT ON FUNCTION nosuch.f IS 'x';"));
    assert!(
        matches!(&refused, Error::SchemaNotFound { schema_name } if schema_name == "nosuch"),
        "{refused:?}"
    );
}

#[test]
fn comment_on_an_unqualified_routine_documents_the_first_on_the_path() {
    let db = postgres(
        "CREATE SCHEMA s;
CREATE FUNCTION f() RETURNS INT LANGUAGE sql AS 'SELECT 1';
CREATE FUNCTION s.f() RETURNS INT LANGUAGE sql AS 'SELECT 2';
COMMENT ON FUNCTION f IS 'public one';
SET search_path = s, public;
COMMENT ON FUNCTION f IS 'path one';",
    );
    assert_eq!(function_doc(&db, Some("public"), "f"), Some("public one"));
    assert_eq!(function_doc(&db, Some("s"), "f"), Some("path one"));
}

#[test]
fn a_replaced_or_moved_routine_keeps_its_documentation() {
    let db = postgres(
        "CREATE SCHEMA s;
-- kept
CREATE FUNCTION f() RETURNS INT LANGUAGE sql AS 'SELECT 1';
CREATE OR REPLACE FUNCTION f() RETURNS INT LANGUAGE sql AS 'SELECT 2';
CREATE FUNCTION g() RETURNS INT LANGUAGE sql AS 'SELECT 1';
COMMENT ON FUNCTION g IS 'renamed';
ALTER FUNCTION g() RENAME TO h;
CREATE FUNCTION m() RETURNS INT LANGUAGE sql AS 'SELECT 1';
COMMENT ON FUNCTION m IS 'moved';
ALTER FUNCTION m() SET SCHEMA s;
-- first
CREATE FUNCTION r() RETURNS INT LANGUAGE sql AS 'SELECT 1';
-- second
CREATE OR REPLACE FUNCTION r() RETURNS INT LANGUAGE sql AS 'SELECT 2';
CREATE FUNCTION dropped() RETURNS INT LANGUAGE sql AS 'SELECT 1';
COMMENT ON FUNCTION dropped IS 'gone';
DROP FUNCTION dropped();
CREATE FUNCTION dropped() RETURNS INT LANGUAGE sql AS 'SELECT 1';",
    );
    assert_eq!(function_doc(&db, None, "f"), Some("kept"));
    assert_eq!(function_doc(&db, None, "h"), Some("renamed"));
    assert_eq!(function_doc(&db, Some("s"), "m"), Some("moved"));
    assert_eq!(function_doc(&db, None, "r"), Some("second"));
    assert_eq!(function_doc(&db, None, "dropped"), None);
}

#[test]
fn the_comment_block_above_a_trigger_documents_it() {
    let db = postgres(&format!(
        "{TRIGGER_FUNCTION}-- Keeps x current.
CREATE TRIGGER t_touch BEFORE INSERT ON t FOR EACH ROW EXECUTE FUNCTION touch();
CREATE TRIGGER t_bare BEFORE UPDATE ON t FOR EACH ROW EXECUTE FUNCTION touch();
CREATE VIEW v AS SELECT x FROM t;
-- Writes through.
CREATE TRIGGER v_write INSTEAD OF INSERT ON v FOR EACH ROW EXECUTE FUNCTION touch();"
    ));
    assert_eq!(trigger_doc(&db, "t", "t_touch"), Some("Keeps x current."));
    assert_eq!(trigger_doc(&db, "t", "t_bare"), None);
    let on_view = db
        .triggers()
        .find(|trigger| trigger.name() == "v_write")
        .expect("the trigger exists")
        .trigger_doc(&db)
        .expect("the trigger is in this database");
    assert_eq!(on_view, Some("Writes through."));
}

#[test]
fn a_replaced_trigger_keeps_its_documentation_unless_documented_again() {
    let db = postgres(&format!(
        "{TRIGGER_FUNCTION}CREATE VIEW v AS SELECT x FROM t;
-- kept
CREATE TRIGGER kept BEFORE INSERT ON t FOR EACH ROW EXECUTE FUNCTION touch();
CREATE OR REPLACE TRIGGER kept BEFORE UPDATE ON t FOR EACH ROW EXECUTE FUNCTION touch();
-- first
CREATE TRIGGER redocumented BEFORE INSERT ON t FOR EACH ROW EXECUTE FUNCTION touch();
-- second
CREATE OR REPLACE TRIGGER redocumented BEFORE INSERT ON t FOR EACH ROW EXECUTE FUNCTION touch();
-- on the view
CREATE TRIGGER w INSTEAD OF INSERT ON v FOR EACH ROW EXECUTE FUNCTION touch();
CREATE OR REPLACE TRIGGER w INSTEAD OF UPDATE ON v FOR EACH ROW EXECUTE FUNCTION touch();
-- gone
CREATE TRIGGER dropped BEFORE INSERT ON t FOR EACH ROW EXECUTE FUNCTION touch();
DROP TRIGGER dropped ON t;
CREATE TRIGGER dropped BEFORE INSERT ON t FOR EACH ROW EXECUTE FUNCTION touch();"
    ));
    assert_eq!(trigger_doc(&db, "t", "kept"), Some("kept"));
    assert_eq!(trigger_doc(&db, "t", "redocumented"), Some("second"));
    assert_eq!(trigger_doc(&db, "t", "dropped"), None);
    let on_view = db
        .triggers()
        .find(|trigger| trigger.name() == "w")
        .expect("the trigger exists")
        .trigger_doc(&db)
        .expect("the trigger is in this database");
    assert_eq!(on_view, Some("on the view"));
}

#[test]
fn the_copy_of_a_row_trigger_on_a_partition_is_undocumented() {
    let db = postgres(
        "CREATE TABLE pt (x INT) PARTITION BY RANGE (x);
CREATE TABLE pt1 PARTITION OF pt FOR VALUES FROM (0) TO (10);
CREATE FUNCTION touch() RETURNS trigger LANGUAGE plpgsql AS 'BEGIN RETURN NEW; END';
-- parent doc
CREATE TRIGGER tr BEFORE INSERT ON pt FOR EACH ROW EXECUTE FUNCTION touch();
CREATE TABLE pt2 (x INT);
ALTER TABLE pt ATTACH PARTITION pt2 FOR VALUES FROM (10) TO (20);
CREATE OR REPLACE TRIGGER tr BEFORE INSERT ON pt FOR EACH ROW EXECUTE FUNCTION touch();",
    );
    assert_eq!(trigger_doc(&db, "pt", "tr"), Some("parent doc"));
    assert_eq!(trigger_doc(&db, "pt1", "tr"), None);
    assert_eq!(trigger_doc(&db, "pt2", "tr"), None);
}
