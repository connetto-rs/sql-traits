//! `COMMENT ON TABLE`, `COMMENT ON FOREIGN TABLE`, `COMMENT ON COLUMN` and
//! `COMMENT ON CONSTRAINT` document tables, columns and constraints the way
//! PostgreSQL stores them.
//!
//! Every accepted and refused statement here was measured against PostgreSQL
//! 18.6, and those on constraints against PostgreSQL 18.7.
#![expect(clippy::expect_used, reason = "Tests require parsed schemas and valid lookups.")]

use sql_traits::{
    errors::{Error, LookupError, ObjectKind, RelationKindContext},
    prelude::*,
};
use sqlparser::dialect::PostgreSqlDialect;

use crate::support::table_lookup::table;

fn postgres(sql: &str) -> ParserDB<PostgreSqlDialect> {
    ParserDB::<PostgreSqlDialect>::parse(sql).expect("schema builds")
}

fn refusal(sql: &str) -> Error {
    ParserDB::<PostgreSqlDialect>::parse(sql).expect_err("PostgreSQL refuses the statement")
}

fn table_doc<'db>(
    db: &'db ParserDB<PostgreSqlDialect>,
    schema: Option<&str>,
    name: &str,
) -> Option<&'db str> {
    table(db, schema, name).table_doc(db).expect("the table is in this database")
}

fn column_doc<'db>(
    db: &'db ParserDB<PostgreSqlDialect>,
    schema: Option<&str>,
    table_name: &str,
    column: &str,
) -> Option<&'db str> {
    table(db, schema, table_name)
        .column(column, db, IdentifierCase::AsWritten)
        .expect("the table is in this database")
        .expect("the column exists")
        .column_doc(db)
        .expect("the column is in this database")
}

fn foreign_doc<'db>(
    db: &'db ParserDB<PostgreSqlDialect>,
    name: &str,
    column: Option<&str>,
) -> Option<&'db str> {
    let foreign = db
        .foreign_table_by_target(TargetName::new(name, false), IdentifierCase::AsWritten)
        .expect("unambiguous lookup")
        .expect("the foreign table exists");
    match column {
        None => foreign.table_doc(db).expect("the foreign table is in this database"),
        Some(column) => {
            foreign
                .column(column, db, IdentifierCase::AsWritten)
                .expect("the foreign table is in this database")
                .expect("the column exists")
                .column_doc(db)
                .expect("the column is in this database")
        }
    }
}

/// The documentation of the foreign key of `table_name` answering to `name`.
fn foreign_key_doc<'db>(
    db: &'db ParserDB<PostgreSqlDialect>,
    table_name: &str,
    name: &str,
) -> Option<&'db str> {
    table(db, None, table_name)
        .foreign_keys(db)
        .expect("the table is in this database")
        .find(|key| {
            key.constraint_name(db).expect("the key is in this database").as_deref() == Some(name)
        })
        .expect("the foreign key exists")
        .constraint_doc(db)
        .expect("the key is in this database")
}

/// The documentation of the check of `table_name` answering to `name`.
fn check_doc<'db>(
    db: &'db ParserDB<PostgreSqlDialect>,
    table_name: &str,
    name: &str,
) -> Option<&'db str> {
    table(db, None, table_name)
        .check_constraints(db)
        .expect("the table is in this database")
        .find(|check| {
            check.constraint_name(db).expect("the check is in this database").as_deref()
                == Some(name)
        })
        .expect("the check exists")
        .constraint_doc(db)
        .expect("the check is in this database")
}

/// The documentation of the primary key or unique constraint of `table_name`
/// answering to `name`.
fn key_doc<'db>(
    db: &'db ParserDB<PostgreSqlDialect>,
    table_name: &str,
    name: &str,
) -> Option<&'db str> {
    table(db, None, table_name)
        .unique_indices(db)
        .expect("the table is in this database")
        .find(|key| {
            key.constraint_name(db).expect("the key is in this database").as_deref() == Some(name)
        })
        .expect("the key exists")
        .constraint_doc(db)
        .expect("the key is in this database")
}

/// The documentation of the `NOT NULL` constraint of `column`.
fn not_null_doc<'db>(
    db: &'db ParserDB<PostgreSqlDialect>,
    table_name: &str,
    column: &str,
) -> Option<&'db str> {
    table(db, None, table_name)
        .column(column, db, IdentifierCase::AsWritten)
        .expect("the table is in this database")
        .expect("the column exists")
        .not_null_constraint_doc(db)
        .expect("the column is in this database")
}

#[test]
fn the_last_comment_on_each_object_documents_it() {
    let db = postgres(
        "CREATE SCHEMA notes;
         CREATE TABLE notes.entries (id int PRIMARY KEY, body text, author text);
         COMMENT ON TABLE notes.entries IS 'One note per row.';
         COMMENT ON COLUMN notes.entries.body IS 'The text as typed.';
         COMMENT ON COLUMN notes.entries.author IS 'Who wrote it.';
         COMMENT ON COLUMN notes.entries.author IS 'The role that wrote it.';",
    );
    assert_eq!(table_doc(&db, Some("notes"), "entries"), Some("One note per row."));
    assert_eq!(column_doc(&db, Some("notes"), "entries", "body"), Some("The text as typed."));
    assert_eq!(
        column_doc(&db, Some("notes"), "entries", "author"),
        Some("The role that wrote it.")
    );
    assert_eq!(column_doc(&db, Some("notes"), "entries", "id"), None);
}

#[test]
fn a_comment_replaces_the_leading_comment_and_null_or_empty_text_removes_it() {
    let db = postgres(
        "-- users
         CREATE TABLE users (
           -- the key
           id INT,
           -- the name
           name TEXT,
           -- the mail
           mail TEXT
         );
         COMMENT ON TABLE users IS 'Registered users.';
         COMMENT ON COLUMN users.id IS 'The key, never reused.';
         COMMENT ON COLUMN users.name IS NULL;
         COMMENT ON COLUMN users.mail IS '';",
    );
    assert_eq!(table_doc(&db, None, "users"), Some("Registered users."));
    assert_eq!(column_doc(&db, None, "users", "id"), Some("The key, never reused."));
    assert_eq!(column_doc(&db, None, "users", "name"), None);
    assert_eq!(column_doc(&db, None, "users", "mail"), None);

    let cleared =
        postgres("-- users\nCREATE TABLE users (id INT);\nCOMMENT ON TABLE users IS NULL;");
    assert_eq!(table_doc(&cleared, None, "users"), None);
}

#[test]
fn names_resolve_through_the_search_path_and_the_catalog() {
    let db = postgres(
        "CREATE SCHEMA notes;
         CREATE TABLE notes.entries (id INT, body TEXT, author TEXT);
         SET search_path TO notes;
         COMMENT ON TABLE entries IS 'on the path';
         COMMENT ON COLUMN entries.body IS 'table on the path';
         COMMENT ON COLUMN unknown_catalog.notes.entries.author IS 'catalog qualified';",
    );
    assert_eq!(table_doc(&db, Some("notes"), "entries"), Some("on the path"));
    assert_eq!(column_doc(&db, Some("notes"), "entries", "body"), Some("table on the path"));
    assert_eq!(column_doc(&db, Some("notes"), "entries", "author"), Some("catalog qualified"));
}

#[test]
fn a_foreign_table_takes_its_own_spelling_and_column_comments() {
    let db = postgres(
        "CREATE FOREIGN TABLE remote (id INT) SERVER warehouse;
         COMMENT ON FOREIGN TABLE remote IS 'rows kept elsewhere';
         COMMENT ON COLUMN remote.id IS 'the remote key';",
    );
    assert_eq!(foreign_doc(&db, "remote", None), Some("rows kept elsewhere"));
    assert_eq!(foreign_doc(&db, "remote", Some("id")), Some("the remote key"));
}

#[test]
fn documentation_follows_renames_moves_and_type_changes() {
    let db = postgres(
        "CREATE SCHEMA old;
         CREATE TABLE old.t (a TEXT COLLATE \"C\", b INT);
         COMMENT ON TABLE old.t IS 'the table';
         COMMENT ON COLUMN old.t.a IS 'the a column';
         COMMENT ON COLUMN old.t.b IS 'the b column';
         ALTER TABLE old.t RENAME COLUMN a TO renamed;
         ALTER TABLE old.t ALTER COLUMN renamed TYPE INT USING length(renamed);
         ALTER TABLE old.t ALTER COLUMN b TYPE BIGINT;
         ALTER TABLE old.t RENAME TO r;
         ALTER SCHEMA old RENAME TO moved;",
    );
    assert_eq!(table_doc(&db, Some("moved"), "r"), Some("the table"));
    assert_eq!(column_doc(&db, Some("moved"), "r", "renamed"), Some("the a column"));
    assert_eq!(column_doc(&db, Some("moved"), "r", "b"), Some("the b column"));
}

#[test]
fn documentation_leaves_with_its_object() {
    let db = postgres(
        "CREATE TABLE t (id INT, note TEXT);
         COMMENT ON TABLE t IS 'old table';
         COMMENT ON COLUMN t.note IS 'old note';
         ALTER TABLE t DROP COLUMN note;
         ALTER TABLE t ADD COLUMN note TEXT;
         CREATE TABLE gone (id INT);
         COMMENT ON TABLE gone IS 'old gone';
         DROP TABLE gone;
         CREATE TABLE gone (id INT);",
    );
    assert_eq!(table_doc(&db, None, "t"), Some("old table"));
    assert_eq!(column_doc(&db, None, "t", "note"), None);
    assert_eq!(table_doc(&db, None, "gone"), None);
}

#[test]
fn neither_a_child_nor_a_copy_takes_the_comments() {
    let db = postgres(
        "CREATE TABLE parent (id INT);
         COMMENT ON TABLE parent IS 'the parent';
         COMMENT ON COLUMN parent.id IS 'the parent key';
         CREATE TABLE child () INHERITS (parent);
         CREATE TABLE copy (LIKE parent);",
    );
    for name in ["child", "copy"] {
        assert_eq!(table_doc(&db, None, name), None, "{name}");
        assert_eq!(column_doc(&db, None, name, "id"), None, "{name}");
    }
}

#[test]
fn a_rolled_back_comment_leaves_no_trace() {
    let db = postgres(
        "CREATE TABLE t (id INT);
         COMMENT ON TABLE t IS 'kept';
         BEGIN;
         COMMENT ON TABLE t IS 'discarded';
         COMMENT ON COLUMN t.id IS 'discarded';
         ROLLBACK;",
    );
    assert_eq!(table_doc(&db, None, "t"), Some("kept"));
    assert_eq!(column_doc(&db, None, "t", "id"), None);
}

#[test]
fn a_view_or_composite_column_takes_a_comment_the_model_does_not_keep() {
    let db = postgres(
        "CREATE TABLE t (a INT);
         CREATE VIEW v AS SELECT a FROM t;
         CREATE MATERIALIZED VIEW m AS SELECT a FROM t;
         CREATE TYPE ct AS (a INT);
         CREATE SCHEMA s;
         CREATE TYPE s.ct AS (b INT);
         COMMENT ON COLUMN v.a IS 'view column';
         COMMENT ON COLUMN m.a IS 'materialized view column';
         COMMENT ON COLUMN ct.a IS 'composite attribute';
         COMMENT ON COLUMN s.ct.b IS 'composite attribute in a schema';",
    );
    assert_eq!(column_doc(&db, None, "t", "a"), None);
}

#[test]
fn a_relation_of_another_kind_is_refused() {
    let base = "CREATE TABLE t (a INT);
                CREATE FOREIGN TABLE f (a INT) SERVER s;
                CREATE VIEW v AS SELECT a FROM t;
                CREATE MATERIALIZED VIEW m AS SELECT a FROM t;
                CREATE SEQUENCE q;
                CREATE INDEX i ON t (a);";
    for (statement, relation, expected, actual) in [
        ("COMMENT ON TABLE f IS 'x';", "f", ObjectKind::Table, ObjectKind::ForeignTable),
        ("COMMENT ON TABLE v IS 'x';", "v", ObjectKind::Table, ObjectKind::View),
        ("COMMENT ON TABLE m IS 'x';", "m", ObjectKind::Table, ObjectKind::MaterializedView),
        ("COMMENT ON TABLE q IS 'x';", "q", ObjectKind::Table, ObjectKind::Sequence),
        ("COMMENT ON FOREIGN TABLE t IS 'x';", "t", ObjectKind::ForeignTable, ObjectKind::Table),
        ("COMMENT ON COLUMN q.last_value IS 'x';", "q", ObjectKind::Table, ObjectKind::Sequence),
        ("COMMENT ON COLUMN i.a IS 'x';", "i", ObjectKind::Table, ObjectKind::Index),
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
fn a_missing_relation_or_column_is_refused() {
    let base = "CREATE TABLE t (a INT);
                CREATE VIEW v AS SELECT a FROM t;
                CREATE MATERIALIZED VIEW m AS SELECT a FROM t;
                CREATE TYPE ct AS (a INT);";
    for (statement, kind) in [
        ("COMMENT ON TABLE missing IS 'x';", ObjectKind::Table),
        ("COMMENT ON FOREIGN TABLE missing IS 'x';", ObjectKind::ForeignTable),
        ("COMMENT ON COLUMN missing.a IS 'x';", ObjectKind::Table),
    ] {
        let refused = refusal(&format!("{base} {statement}"));
        assert!(
            matches!(
                &refused,
                Error::RelationNotFound { object_kind, object_name, .. }
                    if *object_kind == kind && object_name == "missing"
            ),
            "{statement}: {refused:?}",
        );
    }
    for relation in ["t", "v", "m", "ct"] {
        let statement = format!("COMMENT ON COLUMN {relation}.missing IS 'x';");
        let refused = refusal(&format!("{base} {statement}"));
        assert!(
            matches!(
                &refused,
                Error::IdentifierLookupError(LookupError::ColumnNotFound { table_name, column_name, .. })
                    if table_name == relation && column_name == "missing"
            ),
            "{statement}: {refused:?}",
        );
    }
    let refused = refusal(&format!("{base} COMMENT ON COLUMN a IS 'x';"));
    assert!(
        matches!(&refused, Error::UnqualifiedCommentColumn { column_name } if column_name == "a"),
        "{refused:?}",
    );
    let refused = refusal(&format!("{base} COMMENT ON COLUMN other.public.t.a IS 'x';"));
    assert!(
        matches!(&refused, Error::IdentifierLookupError(LookupError::InvalidObjectName { .. })),
        "{refused:?}",
    );
}

#[test]
fn if_exists_skips_a_missing_relation() {
    let db = postgres(
        "CREATE TABLE t (a INT);
         COMMENT IF EXISTS ON TABLE missing IS 'x';
         COMMENT IF EXISTS ON COLUMN missing.a IS 'x';",
    );
    assert_eq!(table_doc(&db, None, "t"), None);
}

#[test]
fn a_constraint_comment_documents_the_constraint_its_name_reaches() {
    let db = postgres(
        "CREATE TABLE users (id INT PRIMARY KEY, mail TEXT UNIQUE);
         CREATE TABLE organizations (
           id INT PRIMARY KEY,
           created_by_id INT NOT NULL,
           note TEXT CHECK (note <> ''),
           CONSTRAINT organizations_founder_fkey FOREIGN KEY (created_by_id) REFERENCES users (id)
         );
         CREATE TABLE posts (author INT REFERENCES users, editor INT REFERENCES users);
         CREATE TABLE ranges (during TSRANGE, EXCLUDE USING gist (during WITH &&));
         COMMENT ON CONSTRAINT organizations_founder_fkey ON organizations IS 'founds';
         COMMENT ON CONSTRAINT posts_author_fkey ON posts IS 'writes';
         COMMENT ON CONSTRAINT organizations_note_check ON organizations IS 'never blank';
         COMMENT ON CONSTRAINT users_pkey ON users IS 'the key';
         COMMENT ON CONSTRAINT users_mail_key ON users IS 'one account per mail';
         COMMENT ON CONSTRAINT organizations_created_by_id_not_null ON organizations IS 'always founded';
         COMMENT ON CONSTRAINT ranges_during_excl ON ranges IS 'no overlap';",
    );
    assert_eq!(foreign_key_doc(&db, "organizations", "organizations_founder_fkey"), Some("founds"));
    assert_eq!(foreign_key_doc(&db, "posts", "posts_author_fkey"), Some("writes"));
    assert_eq!(foreign_key_doc(&db, "posts", "posts_editor_fkey"), None);
    assert_eq!(check_doc(&db, "organizations", "organizations_note_check"), Some("never blank"));
    assert_eq!(key_doc(&db, "users", "users_pkey"), Some("the key"));
    assert_eq!(key_doc(&db, "users", "users_mail_key"), Some("one account per mail"));
    assert_eq!(key_doc(&db, "organizations", "organizations_pkey"), None);
    assert_eq!(not_null_doc(&db, "organizations", "created_by_id"), Some("always founded"));
    assert_eq!(not_null_doc(&db, "organizations", "id"), None);
    let exclusion = table(&db, None, "ranges")
        .exclusion_indices(&db)
        .expect("the table is in this database")
        .next()
        .expect("the exclusion constraint exists");
    assert_eq!(
        exclusion.constraint_doc(&db).expect("the index is in this database"),
        Some("no overlap")
    );
    // A comment documents the constraint, never the column it names.
    assert_eq!(column_doc(&db, None, "organizations", "created_by_id"), None);
}

#[test]
fn a_paired_not_null_takes_one_comment() {
    let db = postgres(
        "CREATE TABLE t (a INT NOT NULL, CONSTRAINT named_nn NOT NULL a);
         COMMENT ON CONSTRAINT named_nn ON t IS 'pair';",
    );
    assert_eq!(not_null_doc(&db, "t", "a"), Some("pair"));
}

#[test]
fn a_constraint_comment_is_replaced_and_cleared() {
    let db = postgres(
        "CREATE TABLE users (id INT PRIMARY KEY);
         CREATE TABLE t (a INT REFERENCES users, b INT REFERENCES users, c INT REFERENCES users);
         COMMENT ON CONSTRAINT t_a_fkey ON t IS 'first';
         COMMENT ON CONSTRAINT t_a_fkey ON t IS 'second';
         COMMENT ON CONSTRAINT t_b_fkey ON t IS 'kept';
         COMMENT ON CONSTRAINT t_b_fkey ON t IS NULL;
         COMMENT ON CONSTRAINT t_c_fkey ON t IS 'kept';
         COMMENT ON CONSTRAINT t_c_fkey ON t IS '';",
    );
    assert_eq!(foreign_key_doc(&db, "t", "t_a_fkey"), Some("second"));
    assert_eq!(foreign_key_doc(&db, "t", "t_b_fkey"), None);
    assert_eq!(foreign_key_doc(&db, "t", "t_c_fkey"), None);
}

#[test]
fn constraint_documentation_follows_renames_and_type_changes() {
    let db = postgres(
        "CREATE TABLE users (id INT PRIMARY KEY, mail TEXT UNIQUE);
         CREATE TABLE organizations (
           id INT,
           created_by_id INT,
           note TEXT CHECK (note <> ''),
           CONSTRAINT organizations_founder_fkey FOREIGN KEY (created_by_id) REFERENCES users (id)
         );
         COMMENT ON CONSTRAINT organizations_founder_fkey ON organizations IS 'founds';
         COMMENT ON CONSTRAINT organizations_note_check ON organizations IS 'never blank';
         COMMENT ON CONSTRAINT users_mail_key ON users IS 'one account per mail';
         ALTER TABLE organizations RENAME CONSTRAINT organizations_founder_fkey TO founder;
         ALTER TABLE organizations RENAME COLUMN created_by_id TO creator;
         ALTER TABLE organizations RENAME COLUMN note TO remark;
         ALTER TABLE organizations ALTER COLUMN remark TYPE VARCHAR(80);
         ALTER TABLE users ALTER COLUMN mail TYPE VARCHAR(80);
         ALTER TABLE organizations RENAME TO companies;",
    );
    assert_eq!(foreign_key_doc(&db, "companies", "founder"), Some("founds"));
    assert_eq!(check_doc(&db, "companies", "organizations_note_check"), Some("never blank"));
    assert_eq!(key_doc(&db, "users", "users_mail_key"), Some("one account per mail"));
}

#[test]
fn constraint_documentation_leaves_with_its_constraint() {
    let db = postgres(
        "CREATE TABLE t (note TEXT CONSTRAINT t_note_check CHECK (note <> ''), other TEXT);
         COMMENT ON CONSTRAINT t_note_check ON t IS 'old check';
         ALTER TABLE t DROP CONSTRAINT t_note_check;
         ALTER TABLE t ADD CONSTRAINT t_note_check CHECK (note <> '');",
    );
    assert_eq!(check_doc(&db, "t", "t_note_check"), None);
}

#[test]
fn neither_a_child_nor_a_rollback_keeps_a_constraint_comment() {
    let db = postgres(
        "CREATE TABLE parent (note TEXT CHECK (note <> ''));
         COMMENT ON CONSTRAINT parent_note_check ON parent IS 'the parent check';
         CREATE TABLE child () INHERITS (parent);
         BEGIN;
         COMMENT ON CONSTRAINT parent_note_check ON parent IS 'discarded';
         ROLLBACK;",
    );
    assert_eq!(check_doc(&db, "parent", "parent_note_check"), Some("the parent check"));
    assert_eq!(check_doc(&db, "child", "parent_note_check"), None);
}

#[test]
fn a_foreign_table_constraint_takes_a_comment() {
    let db = postgres(
        "CREATE FOREIGN TABLE remote (a INT CHECK (a > 0)) SERVER warehouse;
         COMMENT ON CONSTRAINT remote_a_check ON remote IS 'positive upstream';",
    );
    let check = db
        .foreign_table_by_target(TargetName::new("remote", false), IdentifierCase::AsWritten)
        .expect("unambiguous lookup")
        .expect("the foreign table exists")
        .check_constraints(&db)
        .expect("the foreign table is in this database")
        .next()
        .expect("the check exists");
    assert_eq!(
        check.constraint_doc(&db).expect("the check is in this database"),
        Some("positive upstream")
    );
}

#[test]
fn a_constraint_comment_is_asked_of_the_database_holding_the_constraint() {
    let db = postgres(
        "CREATE TABLE p (a INT NOT NULL);
         CREATE INDEX i ON p (a);
         CREATE MATERIALIZED VIEW m AS SELECT a FROM p;
         CREATE INDEX mi ON m (a);
         COMMENT ON CONSTRAINT p_a_not_null ON p IS 'required';",
    );
    // An index backing no constraint carries no constraint comment.
    let index = db.indexes().next().expect("one index");
    assert_eq!(index.constraint_doc(&db).expect("the index is in this database"), None);
    let view_index = db.materialized_view_indexes().next().expect("one view index");
    assert_eq!(view_index.constraint_doc(&db).expect("the index is in this database"), None);
    let column = table(&db, None, "p")
        .columns(&db)
        .expect("the table is in this database")
        .next()
        .expect("one column");
    // Through a reference or an `Arc` the column answers alike.
    assert_eq!(
        ColumnLike::not_null_constraint_doc(&column, &db).expect("the column is in this database"),
        Some("required")
    );
    let shared = std::sync::Arc::new(column.clone());
    assert_eq!(
        shared.not_null_constraint_doc(&db).expect("the column is in this database"),
        Some("required")
    );
    let other = postgres("CREATE TABLE q (b INT);");
    assert!(column.not_null_constraint_doc(&other).is_err());
}

#[test]
fn a_constraint_the_relation_lacks_is_refused() {
    let base = "CREATE TABLE t (a INT CHECK (a > 0));
                CREATE FOREIGN TABLE f (a INT) SERVER s;
                CREATE VIEW v AS SELECT a FROM t;
                CREATE MATERIALIZED VIEW m AS SELECT a FROM t;
                CREATE SEQUENCE q;";
    for (statement, relation, constraint) in [
        ("COMMENT ON CONSTRAINT nope ON t IS 'x';", "t", "nope"),
        ("COMMENT ON CONSTRAINT \"T_A_CHECK\" ON t IS 'x';", "t", "T_A_CHECK"),
        ("COMMENT ON CONSTRAINT nope ON f IS 'x';", "f", "nope"),
        ("COMMENT ON CONSTRAINT nope ON v IS 'x';", "v", "nope"),
        ("COMMENT ON CONSTRAINT nope ON m IS 'x';", "m", "nope"),
        ("COMMENT ON CONSTRAINT nope ON q IS 'x';", "q", "nope"),
    ] {
        let refused = refusal(&format!("{base} {statement}"));
        assert!(
            matches!(
                &refused,
                Error::CommentConstraintNotFound { table_name, constraint_name }
                    if table_name == relation && constraint_name == constraint
            ),
            "{statement}: {refused:?}",
        );
    }
    let db = postgres(&format!("{base} COMMENT ON CONSTRAINT T_A_CHECK ON t IS 'folded';"));
    assert_eq!(check_doc(&db, "t", "t_a_check"), Some("folded"));
}

#[test]
fn a_constraint_on_a_missing_or_unopenable_relation_is_refused() {
    let base = "CREATE TABLE t (a INT);
                CREATE INDEX i ON t (a);
                CREATE TYPE ct AS (a INT);";
    let refused = refusal(&format!("{base} COMMENT ON CONSTRAINT c ON missing IS 'x';"));
    assert!(
        matches!(
            &refused,
            Error::RelationNotFound { object_kind: ObjectKind::Table, object_name, .. }
                if object_name == "missing"
        ),
        "{refused:?}",
    );
    let refused = refusal(&format!("{base} COMMENT ON CONSTRAINT c ON gone.t IS 'x';"));
    assert!(
        matches!(&refused, Error::SchemaNotFound { schema_name } if schema_name == "gone"),
        "{refused:?}",
    );
    for (statement, relation, actual) in [
        ("COMMENT ON CONSTRAINT c ON i IS 'x';", "i", ObjectKind::Index),
        ("COMMENT ON CONSTRAINT c ON ct IS 'x';", "ct", ObjectKind::Type),
    ] {
        let refused = refusal(&format!("{base} {statement}"));
        assert!(
            matches!(
                &refused,
                Error::RelationKindMismatch {
                    object_name,
                    expected_kind: ObjectKind::Table,
                    actual_kind,
                    context: RelationKindContext::Open,
                } if object_name == relation && *actual_kind == actual
            ),
            "{statement}: {refused:?}",
        );
    }
}

#[test]
fn if_exists_skips_a_missing_constraint_or_relation() {
    let db = postgres(
        "CREATE TABLE t (a INT CHECK (a > 0));
         COMMENT IF EXISTS ON CONSTRAINT nope ON t IS 'x';
         COMMENT IF EXISTS ON CONSTRAINT nope ON missing IS 'x';
         COMMENT IF EXISTS ON CONSTRAINT t_a_check ON t IS 'kept';",
    );
    assert_eq!(check_doc(&db, "t", "t_a_check"), Some("kept"));
}
