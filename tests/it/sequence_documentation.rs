//! Sequence documentation from declarations and `COMMENT ON SEQUENCE`.
#![expect(clippy::expect_used, reason = "Tests require parsed schemas and valid lookups.")]

use sql_traits::{
    errors::{Error, LookupError, ObjectKind},
    prelude::*,
};
use sqlparser::dialect::PostgreSqlDialect;

/// Parses a PostgreSQL schema.
fn postgres(source: &str) -> ParserDB<PostgreSqlDialect> {
    ParserDB::<PostgreSqlDialect>::parse(source).expect("schema builds")
}

/// Reads the documentation of a sequence in the named schema.
fn documentation<'database>(
    database: &'database ParserDB<PostgreSqlDialect>,
    schema: &str,
    name: &str,
) -> Option<&'database str> {
    database
        .sequence_by_target(
            TargetName::new(name, false).with_schema(schema, false),
            IdentifierCase::AsWritten,
        )
        .expect("unambiguous lookup")
        .expect("sequence exists")
        .sequence_doc(database)
        .expect("sequence belongs to database")
}

#[test]
fn leading_blocks_and_replacement() {
    let database = postgres(
        "-- First line.\n-- Second line.\nCREATE SEQUENCE q;\n-- Ignored.\nCREATE SEQUENCE IF NOT EXISTS q;\n-- detached\n\nCREATE SEQUENCE bare;",
    );
    assert_eq!(documentation(&database, "public", "q"), Some("First line.\nSecond line."));
    assert_eq!(documentation(&database, "public", "bare"), None);
    for (comment, expected) in
        [("'replacement'", Some("replacement")), ("NULL", None), ("''", None)]
    {
        let database = postgres(&format!(
            "-- Leading.\nCREATE SEQUENCE q; COMMENT ON SEQUENCE q IS 'first'; COMMENT ON SEQUENCE q IS {comment};"
        ));
        assert_eq!(documentation(&database, "public", "q"), expected);
    }
}

#[test]
fn wrong_kinds_and_missing_sequences() {
    for (statement, expected, actual) in [
        ("COMMENT ON SEQUENCE t IS 'x'", ObjectKind::Sequence, ObjectKind::Table),
        ("COMMENT ON TABLE q IS 'x'", ObjectKind::Table, ObjectKind::Sequence),
        ("COMMENT ON VIEW q IS 'x'", ObjectKind::View, ObjectKind::Sequence),
    ] {
        let error = ParserDB::<PostgreSqlDialect>::parse(&format!(
            "CREATE TABLE t (a INT); CREATE SEQUENCE q; {statement};"
        ))
        .expect_err("wrong relation kind");
        assert!(
            matches!(error, Error::RelationKindMismatch { expected_kind, actual_kind, .. } if expected_kind == expected && actual_kind == actual)
        );
    }
    let error = ParserDB::<PostgreSqlDialect>::parse("COMMENT ON SEQUENCE missing IS 'x';")
        .expect_err("missing sequence");
    assert!(
        matches!(error, Error::RelationNotFound { object_kind: ObjectKind::Sequence, object_name, .. } if object_name == "missing")
    );
    let database = postgres("CREATE SEQUENCE q; COMMENT IF EXISTS ON SEQUENCE missing IS 'x';");
    assert_eq!(documentation(&database, "public", "q"), None);
}

#[test]
fn generated_sequences_have_independent_comments() {
    let source = "CREATE TABLE t (a serial, b INT GENERATED ALWAYS AS IDENTITY);";
    let database = postgres(source);
    for name in ["t_a_seq", "t_b_seq"] {
        assert_eq!(documentation(&database, "public", name), None);
    }
    let source = format!(
        "{source} COMMENT ON SEQUENCE t_a_seq IS 'serial'; COMMENT ON SEQUENCE t_b_seq IS 'identity'; ALTER TABLE t RENAME TO renamed; ALTER TABLE renamed RENAME COLUMN a TO renamed_a;"
    );
    let database = postgres(&source);
    assert_eq!(documentation(&database, "public", "t_a_seq"), Some("serial"));
    assert_eq!(documentation(&database, "public", "t_b_seq"), Some("identity"));
}

#[test]
fn table_spelled_sequence_move_keeps_comments() {
    let database = postgres(
        "CREATE SCHEMA other; CREATE SEQUENCE q; COMMENT ON SEQUENCE q IS 'kept'; ALTER TABLE q SET SCHEMA other;",
    );
    assert_eq!(documentation(&database, "other", "q"), Some("kept"));
}

#[test]
fn recreation_loses_comments_and_temporary_sequences_take_them() {
    let database = postgres(
        "CREATE SEQUENCE q; COMMENT ON SEQUENCE q IS 'gone'; DROP SEQUENCE q; CREATE SEQUENCE q; CREATE TEMPORARY SEQUENCE temporary_sequence; COMMENT ON SEQUENCE temporary_sequence IS 'temporary';",
    );
    assert_eq!(documentation(&database, "public", "q"), None);
    let sequence = database
        .sequences()
        .find(|sequence| sequence.sequence_name() == "temporary_sequence")
        .expect("temporary sequence exists");
    assert_eq!(
        sequence.sequence_doc(&database).expect("sequence belongs to database"),
        Some("temporary")
    );
}

#[test]
fn foreign_database_lookup_is_rejected() {
    let database = postgres("CREATE SEQUENCE q;");
    let other = postgres("CREATE SEQUENCE q;");
    let sequence = database.sequences().next().expect("sequence exists");
    assert!(matches!(
        sequence.sequence_doc(&other),
        Err(LookupError::ObjectNotInDatabase { object_kind: ObjectKind::Sequence, .. })
    ));
}
