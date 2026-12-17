//! Defaults and generation expressions whose type PostgreSQL converts, or
//! cannot convert, to the type of their column or domain.

use sql_traits::{errors::Error, prelude::*};
use sqlparser::dialect::PostgreSqlDialect;

/// The `(column, column type, expression type)` a schema refused for a
/// mismatched default names, `None` for any other outcome.
fn mismatch(sql: &str) -> Option<(String, String, String)> {
    match ParserDB::parse(&PostgreSqlDialect {}, sql) {
        Err(Error::DefaultTypeMismatch { column_name, column_type, default_type }) => {
            Some((column_name, column_type, default_type))
        }
        _ => None,
    }
}

#[test]
fn generated_values_convert_to_the_column_through_stable_functions() -> Result<(), Error> {
    for sql in [
        "CREATE TABLE a (x interval, g text GENERATED ALWAYS AS (x) STORED);",
        "CREATE TABLE b (x timestamptz, g text GENERATED ALWAYS AS (x) STORED);",
        "CREATE TABLE c (x interval, g text GENERATED ALWAYS AS (x) VIRTUAL);",
        "CREATE TABLE d (x timestamptz, g text GENERATED ALWAYS AS (x) VIRTUAL);",
        "CREATE TABLE r (id int, g text GENERATED ALWAYS AS (greatest(interval '1 day', interval '2 days')) STORED);",
        "CREATE TABLE t (x date); ALTER TABLE t ADD COLUMN g text GENERATED ALWAYS AS (x) STORED;",
    ] {
        ParserDB::parse(&PostgreSqlDialect {}, sql)?;
    }
    assert!(matches!(
        ParserDB::parse(
            &PostgreSqlDialect {},
            "CREATE TABLE e (g text GENERATED ALWAYS AS (greatest(interval '1 day', interval '2 days')::text) STORED);"
        ),
        Err(Error::GenerationExpressionNotImmutable)
    ));
    Ok(())
}

#[test]
fn values_without_an_assignment_conversion_are_refused() {
    let named = |column: &str, column_type: &str, default_type: &str| {
        Some((column.to_owned(), column_type.to_owned(), default_type.to_owned()))
    };
    for (sql, expected) in [
        (
            "CREATE TABLE y (id int, d date[] GENERATED ALWAYS AS (ARRAY['2024-01-01']) STORED);",
            named("d", "date[]", "text[]"),
        ),
        (
            "CREATE TABLE y (id int, d date[] DEFAULT ARRAY['2024-01-01']);",
            named("d", "date[]", "text[]"),
        ),
        ("CREATE TABLE t (b bool DEFAULT 1);", named("b", "boolean", "integer")),
        ("CREATE TABLE t (c int DEFAULT '1'::text);", named("c", "integer", "text")),
        (
            "CREATE TABLE t (b int); ALTER TABLE t ALTER COLUMN b SET DEFAULT true;",
            named("b", "integer", "boolean"),
        ),
        (
            "CREATE TABLE t (b int); ALTER TABLE t ADD COLUMN c bool DEFAULT 1;",
            named("c", "boolean", "integer"),
        ),
        (
            "CREATE TABLE t (b int); ALTER TABLE t ADD COLUMN d bool GENERATED ALWAYS AS (b) STORED;",
            named("d", "boolean", "integer"),
        ),
        (
            "CREATE DOMAIN dd AS date[] DEFAULT ARRAY['2024-01-01'];",
            named("dd", "date[]", "text[]"),
        ),
        ("CREATE DOMAIN db AS bool DEFAULT 1;", named("db", "boolean", "integer")),
        (
            "CREATE DOMAIN myint AS int; CREATE TABLE t (c myint DEFAULT true);",
            named("c", "myint", "boolean"),
        ),
        (
            "CREATE DOMAIN myint AS int; CREATE TABLE t (c bool DEFAULT 1::myint);",
            named("c", "boolean", "myint"),
        ),
    ] {
        assert_eq!(mismatch(sql), expected, "{sql}");
    }
}

#[test]
fn values_with_an_assignment_conversion_are_accepted() -> Result<(), Error> {
    ParserDB::parse(
        &PostgreSqlDialect {},
        "CREATE SEQUENCE s;
         CREATE DOMAIN dd AS date[] DEFAULT '{2024-01-01}';
         CREATE TABLE t (
             a numeric(3) DEFAULT 12345,
             b text DEFAULT ARRAY[1],
             c int[] DEFAULT ARRAY[1::bigint],
             d varchar(3) DEFAULT 1,
             e int DEFAULT nextval('s'),
             f timestamp DEFAULT now(),
             g date DEFAULT NULL,
             h date[] DEFAULT ARRAY['2024-01-01']::date[],
             i int8 DEFAULT 1,
             j dd DEFAULT ARRAY[date '2024-01-01'],
             k serial
         );
         ALTER TABLE t ALTER COLUMN i SET DEFAULT 2.5;",
    )?;
    Ok(())
}

#[test]
fn each_column_converts_its_value_before_the_next_is_transformed() {
    assert_eq!(
        mismatch(
            "CREATE TABLE t (b bool DEFAULT 1 CHECK (b), c float8 GENERATED ALWAYS AS (random()) STORED);"
        ),
        Some(("b".to_owned(), "boolean".to_owned(), "integer".to_owned()))
    );
    assert!(matches!(
        ParserDB::parse(
            &PostgreSqlDialect {},
            "CREATE TABLE t (c float8 GENERATED ALWAYS AS (random()) STORED, b bool DEFAULT 1);"
        ),
        Err(Error::GenerationExpressionNotImmutable)
    ));
    assert_eq!(
        mismatch("CREATE DOMAIN dx AS bool DEFAULT 1 CHECK ((SELECT true));"),
        Some(("dx".to_owned(), "boolean".to_owned(), "integer".to_owned()))
    );
}

#[test]
fn mismatch_matches_the_postgres_message() {
    let postgres = ParserDB::parse(
        &PostgreSqlDialect {},
        "CREATE TABLE y (id int, d date[] DEFAULT ARRAY['2024-01-01']);",
    )
    .err()
    .and_then(|error| error.postgres_error());
    assert_eq!(
        postgres.map(|postgres| (postgres.sqlstate().to_string(), postgres.message().to_owned())),
        Some((
            "42804".to_owned(),
            "column \"d\" is of type date[] but default expression is of type text[]".to_owned()
        ))
    );
}
