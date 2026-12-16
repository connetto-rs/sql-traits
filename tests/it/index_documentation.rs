//! Index documentation from declarations and `COMMENT ON INDEX`.
#![expect(clippy::expect_used, reason = "Tests require parsed schemas and valid lookups.")]

use sql_traits::{
    errors::{Error, LookupError, ObjectKind},
    prelude::*,
};
use sqlparser::dialect::{PostgreSqlDialect, SQLiteDialect};

/// Parses a PostgreSQL schema.
fn postgres(source: &str) -> ParserDB<PostgreSqlDialect> {
    ParserDB::<PostgreSqlDialect>::parse(source).expect("schema builds")
}

/// Reads the documentation of a plain index.
fn documentation<'database, D: ParserDialect>(
    database: &'database ParserDB<D>,
    name: &str,
) -> Option<&'database str> {
    database
        .indexes()
        .find(|index| index.name() == Some(name))
        .expect("index exists")
        .index_doc(database)
        .expect("index belongs to database")
}

/// Leading blocks apply only to newly created indexes.
#[test]
fn leading_blocks_and_replacement() {
    let database = postgres(
        "CREATE TABLE t (a int);\n-- leading\nCREATE INDEX idx ON t(a);\n-- ignored\nCREATE INDEX IF NOT EXISTS idx ON t(a);",
    );
    assert_eq!(documentation(&database, "idx"), Some("leading"));
    for (comment, expected) in
        [("'replacement'", Some("replacement")), ("NULL", None), ("''", None)]
    {
        let database = postgres(&format!(
            "CREATE TABLE t (a int);\n-- leading\nCREATE INDEX idx ON t(a); COMMENT ON INDEX idx IS {comment};"
        ));
        assert_eq!(documentation(&database, "idx"), expected);
    }
}

/// The comment block above a SQLite index documents it.
#[test]
fn the_comment_block_above_a_sqlite_index_documents_it() {
    let database = ParserDB::<SQLiteDialect>::parse(
        "CREATE TABLE t (a INT);\n-- Finds rows by a.\nCREATE INDEX idx ON t(a);",
    )
    .expect("schema builds");
    assert_eq!(documentation(&database, "idx"), Some("Finds rows by a."));
}

/// Index comments refuse other relation kinds and missing relations.
#[test]
fn wrong_kinds_and_missing_indexes() {
    for (sql, expected, actual) in [
        (
            "CREATE TABLE t (a int); COMMENT ON INDEX t IS 'wrong';",
            ObjectKind::Index,
            ObjectKind::Table,
        ),
        (
            "CREATE TABLE t (a int); CREATE INDEX idx ON t(a); COMMENT ON TABLE idx IS 'wrong';",
            ObjectKind::Table,
            ObjectKind::Index,
        ),
    ] {
        assert!(
            matches!(ParserDB::<PostgreSqlDialect>::parse(sql), Err(Error::RelationKindMismatch { expected_kind, actual_kind, .. }) if expected_kind == expected && actual_kind == actual)
        );
    }
    assert!(matches!(
        ParserDB::<PostgreSqlDialect>::parse("COMMENT ON INDEX missing IS 'absent';"),
        Err(Error::RelationNotFound { object_kind: ObjectKind::Index, .. })
    ));
    postgres("COMMENT IF EXISTS ON INDEX missing IS 'absent';");
}

/// Index and constraint comments occupy independent slots.
#[test]
fn constraint_index_comments_are_separate() {
    let database = postgres(
        "CREATE TABLE t (a int CONSTRAINT pk PRIMARY KEY, b int CONSTRAINT uq UNIQUE, c int, CONSTRAINT ex EXCLUDE USING btree (c WITH =)); COMMENT ON INDEX pk IS 'primary index'; COMMENT ON CONSTRAINT pk ON t IS 'primary constraint'; COMMENT ON INDEX uq IS 'unique index'; COMMENT ON CONSTRAINT uq ON t IS 'unique constraint'; COMMENT ON INDEX ex IS 'exclusion index'; COMMENT ON CONSTRAINT ex ON t IS 'exclusion constraint';",
    );
    let table = database.tables().next().expect("table exists");
    for index in table.unique_indices(&database).expect("table belongs") {
        let (index_text, constraint_text) = if index.name() == Some("pk") {
            ("primary index", "primary constraint")
        } else {
            ("unique index", "unique constraint")
        };
        assert_eq!(index.index_doc(&database).expect("index belongs"), Some(index_text));
        assert_eq!(index.constraint_doc(&database).expect("index belongs"), Some(constraint_text));
    }
    let index = table
        .exclusion_indices(&database)
        .expect("table belongs")
        .next()
        .expect("exclusion exists");
    assert_eq!(index.index_doc(&database).expect("index belongs"), Some("exclusion index"));
    assert_eq!(
        index.constraint_doc(&database).expect("index belongs"),
        Some("exclusion constraint")
    );
}

/// Renaming and rebuilding a plain index retain its documentation.
#[test]
fn plain_index_lifecycle() {
    for alteration in
        ["ALTER INDEX idx RENAME TO renamed;", "ALTER TABLE t ALTER COLUMN a TYPE bigint;"]
    {
        let database = postgres(&format!(
            "CREATE TABLE t (a int); CREATE INDEX idx ON t(a); COMMENT ON INDEX idx IS 'kept'; {alteration}"
        ));
        assert_eq!(
            database
                .indexes()
                .next()
                .expect("index exists")
                .index_doc(&database)
                .expect("index belongs"),
            Some("kept")
        );
    }
    let database = postgres(
        "CREATE TABLE t (a int); CREATE INDEX idx ON t(a); COMMENT ON INDEX idx IS 'lost'; DROP INDEX idx; CREATE INDEX idx ON t(a);",
    );
    assert_eq!(documentation(&database, "idx"), None);
}

/// Constraint renames retain index comments and recreation clears them.
#[test]
fn constraint_index_lifecycle() {
    for (alteration, expected) in [
        ("ALTER TABLE t RENAME CONSTRAINT pk TO renamed;", Some("kept")),
        ("ALTER INDEX pk RENAME TO renamed;", Some("kept")),
        ("ALTER TABLE t ALTER COLUMN a TYPE bigint;", Some("kept")),
        (
            "ALTER TABLE t DROP CONSTRAINT pk; ALTER TABLE t ADD CONSTRAINT pk PRIMARY KEY (a);",
            None,
        ),
    ] {
        let database = postgres(&format!(
            "CREATE TABLE t (a int CONSTRAINT pk PRIMARY KEY); COMMENT ON INDEX pk IS 'kept'; {alteration}"
        ));
        assert_eq!(
            database
                .tables()
                .next()
                .expect("table exists")
                .unique_indices(&database)
                .expect("table belongs")
                .next()
                .expect("index exists")
                .index_doc(&database)
                .expect("index belongs"),
            expected
        );
    }
}

/// Attaching an existing unique index retains its documentation.
#[test]
fn using_index_keeps_comment() {
    let database = postgres(
        "CREATE TABLE t (a int); CREATE UNIQUE INDEX idx ON t(a); COMMENT ON INDEX idx IS 'kept'; ALTER TABLE t ADD CONSTRAINT uq UNIQUE USING INDEX idx;",
    );
    assert_eq!(
        database
            .tables()
            .next()
            .expect("table exists")
            .unique_indices(&database)
            .expect("table belongs")
            .next()
            .expect("index exists")
            .index_doc(&database)
            .expect("index belongs"),
        Some("kept")
    );
}

/// Materialized view indexes accept declaration and explicit comments.
#[test]
fn materialized_view_indexes() {
    for (suffix, expected) in [
        ("", Some("leading")),
        ("COMMENT ON INDEX idx IS 'explicit';", Some("explicit")),
        ("COMMENT ON INDEX idx IS NULL;", None),
        ("\n-- ignored\nCREATE INDEX IF NOT EXISTS idx ON v(a);", Some("leading")),
    ] {
        let database = postgres(&format!(
            "CREATE MATERIALIZED VIEW v AS SELECT 1 AS a;\n-- leading\nCREATE INDEX idx ON v(a); {suffix}"
        ));
        assert_eq!(
            database
                .materialized_view_indexes()
                .next()
                .expect("index exists")
                .index_doc(&database)
                .expect("index belongs"),
            expected
        );
    }
}

/// Index accessors reject objects from another database.
#[test]
fn foreign_database_lookup_is_rejected() {
    let source = "CREATE TABLE t (a int CONSTRAINT pk PRIMARY KEY, b int, CONSTRAINT ex EXCLUDE USING btree (b WITH =)); CREATE INDEX idx ON t(a); CREATE MATERIALIZED VIEW v AS SELECT 1 AS a; CREATE INDEX vi ON v(a);";
    let first = postgres(source);
    let second = postgres("CREATE TABLE other (a int);");
    assert!(matches!(
        first.indexes().next().expect("index exists").index_doc(&second),
        Err(LookupError::ObjectNotInDatabase { .. })
    ));
    assert!(matches!(
        first
            .tables()
            .next()
            .expect("table exists")
            .unique_indices(&first)
            .expect("table belongs")
            .next()
            .expect("index exists")
            .index_doc(&second),
        Err(LookupError::ObjectNotInDatabase { .. })
    ));
    assert!(matches!(
        first.materialized_view_indexes().next().expect("index exists").index_doc(&second),
        Err(LookupError::ObjectNotInDatabase { .. })
    ));
    assert!(matches!(
        first
            .tables()
            .next()
            .expect("table exists")
            .exclusion_indices(&first)
            .expect("table belongs")
            .next()
            .expect("index exists")
            .index_doc(&second),
        Err(LookupError::ObjectNotInDatabase { .. })
    ));
}

/// Partition copies start without the parent index's comment.
#[test]
fn partition_copies_are_undocumented() {
    let database = postgres(
        "CREATE TABLE t (a int) PARTITION BY RANGE (a); CREATE TABLE before_index PARTITION OF t FOR VALUES FROM (0) TO (10); CREATE INDEX idx ON t(a); COMMENT ON INDEX idx IS 'parent'; CREATE TABLE after_index PARTITION OF t FOR VALUES FROM (10) TO (20); CREATE TABLE attached (a int); ALTER TABLE t ATTACH PARTITION attached FOR VALUES FROM (20) TO (30);",
    );
    assert_eq!(documentation(&database, "idx"), Some("parent"));
    let copies: Vec<_> = database.indexes().filter(|index| index.name() != Some("idx")).collect();
    assert_eq!(copies.len(), 3);
    for index in copies {
        assert_eq!(index.index_doc(&database).expect("index belongs"), None);
    }
}

/// Empty comments clear key index documentation without changing the constraint
/// comment.
#[test]
fn clearing_constraint_index_comments() {
    for comment in ["NULL", "''"] {
        let database = postgres(&format!(
            "CREATE TABLE t (a int CONSTRAINT pk PRIMARY KEY); COMMENT ON CONSTRAINT pk ON t IS 'constraint'; COMMENT ON INDEX pk IS 'first'; COMMENT ON INDEX pk IS 'second'; COMMENT ON INDEX pk IS {comment};"
        ));
        let index = database
            .tables()
            .next()
            .expect("table exists")
            .unique_indices(&database)
            .expect("table belongs")
            .next()
            .expect("index exists");
        assert_eq!(index.index_doc(&database).expect("index belongs"), None);
        assert_eq!(index.constraint_doc(&database).expect("index belongs"), Some("constraint"));
    }
}

/// Search paths and quoted names select the intended index.
#[test]
fn schemas_and_quoted_names() {
    let database = postgres(
        "CREATE SCHEMA other; CREATE TABLE public.t (a int PRIMARY KEY); CREATE TABLE other.t (a int PRIMARY KEY); CREATE INDEX \"Mixed\" ON other.t(a); SET search_path TO other, public; COMMENT ON INDEX t_pkey IS 'other key'; COMMENT ON INDEX \"Mixed\" IS 'quoted'; COMMENT ON INDEX public.t_pkey IS 'public key';",
    );
    for table in database.tables() {
        let index =
            table.unique_indices(&database).expect("table belongs").next().expect("index exists");
        let expected =
            if table.table_schema() == Some("other") { "other key" } else { "public key" };
        assert_eq!(index.index_doc(&database).expect("index belongs"), Some(expected));
    }
    assert_eq!(documentation(&database, "Mixed"), Some("quoted"));
}

/// Cloned index values retain access to their database documentation.
#[test]
fn cloned_constraint_indexes() {
    let database = postgres(
        "CREATE TABLE t (a int CONSTRAINT pk PRIMARY KEY, b int, CONSTRAINT ex EXCLUDE USING btree (b WITH =)); COMMENT ON INDEX pk IS 'primary'; COMMENT ON INDEX ex IS 'exclusion';",
    );
    let table = database.tables().next().expect("table exists");
    let primary = table
        .unique_indices(&database)
        .expect("table belongs")
        .next()
        .expect("index exists")
        .clone();
    let exclusion = table
        .exclusion_indices(&database)
        .expect("table belongs")
        .next()
        .expect("index exists")
        .clone();
    assert_eq!(primary.index_doc(&database).expect("index belongs"), Some("primary"));
    assert_eq!(exclusion.index_doc(&database).expect("index belongs"), Some("exclusion"));
}

/// Comments stay on their selected indexes across unrelated relations and
/// adoption.
#[test]
fn comments_are_isolated_between_indexes() {
    let database = postgres(
        "CREATE TABLE t (a int); CREATE TABLE other (a int); CREATE UNIQUE INDEX adopted ON t(a); CREATE INDEX untouched ON other(a); CREATE MATERIALIZED VIEW v AS SELECT 1 AS a; CREATE INDEX first_view_index ON v(a); CREATE INDEX second_view_index ON v(a); COMMENT ON INDEX first_view_index IS 'first'; COMMENT ON INDEX second_view_index IS 'second'; COMMENT ON INDEX adopted IS 'key'; ALTER TABLE t ADD CONSTRAINT uq UNIQUE USING INDEX adopted;",
    );
    assert_eq!(documentation(&database, "untouched"), None);
    for index in database.materialized_view_indexes() {
        let expected = if index.name() == Some("first_view_index") { "first" } else { "second" };
        assert_eq!(index.index_doc(&database).expect("index belongs"), Some(expected));
    }
    let table = database.tables().find(|table| table.table_name() == "t").expect("table exists");
    let index =
        table.unique_indices(&database).expect("table belongs").next().expect("index exists");
    assert_eq!(index.index_doc(&database).expect("index belongs"), Some("key"));
}
