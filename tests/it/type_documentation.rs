//! Documentation of user-defined types and domains.
#![expect(clippy::expect_used, reason = "Tests require valid schema lookups.")]

use sql_traits::prelude::*;
use sqlparser::dialect::PostgreSqlDialect;

#[test]
fn leading_blocks_document_types_and_domains() {
    let database = ParserDB::parse(&PostgreSqlDialect {},
        "-- Mood documentation\nCREATE TYPE mood AS ENUM ('happy');\n-- Domain documentation\nCREATE DOMAIN positive AS int CHECK (VALUE > 0);",
    ).expect("schema builds");
    let user_type = database.user_defined_types().next().expect("type exists");
    assert_eq!(user_type.type_doc(&database).expect("metadata exists"), Some("Mood documentation"));
    let domain = database.domains().next().expect("domain exists");
    assert_eq!(
        domain.domain_doc(&database).expect("metadata exists"),
        Some("Domain documentation")
    );
}

#[test]
fn comments_replace_and_clear_type_and_domain_documentation() {
    for removal in ["NULL", "''"] {
        let database = ParserDB::parse(&PostgreSqlDialect {}, &format!(
            "CREATE TYPE mood AS ENUM ('happy'); COMMENT ON TYPE mood IS 'first'; COMMENT ON TYPE mood IS {removal}; CREATE DOMAIN positive AS int; COMMENT ON DOMAIN positive IS 'first'; COMMENT ON TYPE positive IS 'second';"
        )).expect("schema builds");
        assert_eq!(
            database
                .user_defined_types()
                .next()
                .expect("type exists")
                .type_doc(&database)
                .expect("metadata exists"),
            None
        );
        assert_eq!(
            database
                .domains()
                .next()
                .expect("domain exists")
                .domain_doc(&database)
                .expect("metadata exists"),
            Some("second")
        );
    }
}

#[test]
fn domain_constraints_have_names_expressions_and_separate_comments() {
    let database = ParserDB::parse(&PostgreSqlDialect {},
        "CREATE TABLE occupied (value int CONSTRAINT positive_check CHECK (value > 0)); CREATE DOMAIN positive AS int CHECK (VALUE > 0) CONSTRAINT cap CHECK (VALUE < 9); COMMENT ON DOMAIN positive IS 'domain'; COMMENT ON CONSTRAINT positive_check1 ON DOMAIN positive IS 'lower'; COMMENT ON CONSTRAINT CAP ON DOMAIN positive IS 'upper';"
    ).expect("schema builds");
    let domain = database.domains().next().expect("domain exists");
    let constraints: Vec<_> = domain.constraints(&database).expect("metadata exists").collect();
    assert_eq!(constraints[0].name(), "positive_check1");
    assert_eq!(constraints[0].expression().to_string(), "VALUE > 0");
    assert_eq!(constraints[0].constraint_doc(&database).expect("metadata exists"), Some("lower"));
    assert_eq!(constraints[1].name(), "cap");
    assert_eq!(constraints[1].constraint_doc(&database).expect("metadata exists"), Some("upper"));
    assert_eq!(domain.domain_doc(&database).expect("metadata exists"), Some("domain"));
}

#[test]
fn type_comments_accept_unmodelled_types_without_changing_table_comments() {
    let database = ParserDB::parse(&PostgreSqlDialect {},
        "CREATE TABLE row_type (value int); COMMENT ON TABLE row_type IS 'table'; COMMENT ON TYPE row_type IS 'row'; CREATE TYPE mood AS ENUM ('happy'); COMMENT ON TYPE mood IS 'enum'; COMMENT ON TYPE _mood IS 'array'; COMMENT ON TYPE int4 IS 'catalog'; CREATE TYPE span AS RANGE (SUBTYPE = int); COMMENT ON TYPE span_multirange IS 'multirange';"
    ).expect("schema builds");
    let table = database.tables().next().expect("table exists");
    assert_eq!(table.table_doc(&database).expect("metadata exists"), Some("table"));
    let user_type = database
        .user_defined_types()
        .find(|user_type| user_type.name() == "mood")
        .expect("type exists");
    assert_eq!(user_type.type_doc(&database).expect("metadata exists"), Some("enum"));
}

#[test]
fn type_and_domain_comment_errors_match_postgres() {
    let base = "CREATE TYPE mood AS ENUM ('happy'); CREATE TABLE row_type (value int); CREATE DOMAIN positive AS int CHECK (VALUE > 0); CREATE SCHEMA other; CREATE DOMAIN other.\"Mixed\" AS int;";
    for (statement, sqlstate, expected) in [
        ("COMMENT ON TYPE missing IS 'x';", "42704", "type \"missing\" does not exist"),
        ("COMMENT ON DOMAIN missing IS 'x';", "42704", "type \"missing\" does not exist"),
        (
            "COMMENT ON CONSTRAINT lower ON DOMAIN missing IS 'x';",
            "42704",
            "type \"missing\" does not exist",
        ),
        ("COMMENT ON DOMAIN mood IS 'x';", "42809", "\"mood\" is not a domain"),
        ("COMMENT ON CONSTRAINT lower ON DOMAIN mood IS 'x';", "42809", "\"mood\" is not a domain"),
        (
            "COMMENT ON CONSTRAINT lower ON DOMAIN row_type IS 'x';",
            "42809",
            "\"row_type\" is not a domain",
        ),
        ("COMMENT ON DOMAIN _mood IS 'x';", "42809", "\"_mood\" is not a domain"),
        (
            "COMMENT ON CONSTRAINT missing ON DOMAIN positive IS 'x';",
            "42704",
            "constraint \"missing\" for domain positive does not exist",
        ),
        (
            "COMMENT ON CONSTRAINT missing ON DOMAIN other.\"Mixed\" IS 'x';",
            "42704",
            "constraint \"missing\" for domain other.\"Mixed\" does not exist",
        ),
        (
            "COMMENT ON TYPE missing_schema.missing IS 'x';",
            "3F000",
            "schema \"missing_schema\" does not exist",
        ),
    ] {
        let error = ParserDB::parse(&PostgreSqlDialect {}, &format!("{base} {statement}"))
            .expect_err("statement is refused");
        let postgres = error.postgres_error().expect("PostgreSQL diagnostic exists");
        assert_eq!(postgres.sqlstate().as_str(), sqlstate, "{statement}");
        assert_eq!(postgres.message(), expected, "{statement}");
    }
}

#[test]
fn generated_domain_constraint_names_follow_schema_and_declaration_order() {
    let database = ParserDB::parse(&PostgreSqlDialect {},
        "CREATE DOMAIN first AS int CONSTRAINT d_check CHECK (VALUE > 0); CREATE DOMAIN d AS int CHECK (VALUE > 0) CHECK (VALUE < 9); CREATE DOMAIN duplicate AS int CONSTRAINT d_check CHECK (VALUE > 0); CREATE DOMAIN \"Mixed\" AS int CHECK (VALUE > 0); CREATE DOMAIN long_long_long_long_long_long_long_long_long_long_long_long_nam AS int CHECK (VALUE > 0); CREATE SCHEMA other; CREATE DOMAIN other.d AS int CHECK (VALUE > 0);"
    ).expect("schema builds");
    for (schema, name, expected) in [
        (None, "first", &["d_check"][..]),
        (None, "d", &["d_check1", "d_check2"][..]),
        (None, "duplicate", &["d_check"][..]),
        (None, "Mixed", &["Mixed_check"][..]),
        (
            None,
            "long_long_long_long_long_long_long_long_long_long_long_long_nam",
            &["long_long_long_long_long_long_long_long_long_long_long_lo_check"][..],
        ),
        (Some("other"), "d", &["d_check"][..]),
    ] {
        let domain = database
            .domains()
            .find(|domain| domain.name() == name && domain.schema() == schema)
            .expect("domain exists");
        let names: Vec<_> = domain
            .constraints(&database)
            .expect("metadata exists")
            .map(|constraint| constraint.name().to_owned())
            .collect();
        assert_eq!(names, expected);
    }
    for checks in [
        "CHECK (VALUE < 9) CONSTRAINT g_check CHECK (VALUE > 0)",
        "CONSTRAINT same CHECK (VALUE < 9) CONSTRAINT SAME CHECK (VALUE > 0)",
    ] {
        let error =
            ParserDB::parse(&PostgreSqlDialect {}, &format!("CREATE DOMAIN g AS int {checks};"))
                .expect_err("duplicate name is refused");
        let postgres = error.postgres_error().expect("PostgreSQL diagnostic exists");
        assert_eq!(postgres.sqlstate().as_str(), "42710");
        let name = if checks.starts_with("CHECK") { "g_check" } else { "same" };
        assert_eq!(
            postgres.message(),
            format!("constraint \"{name}\" for domain \"g\" already exists")
        );
    }
}

#[test]
fn type_and_domain_renames_keep_documentation_and_drops_remove_it() {
    let database = ParserDB::parse(&PostgreSqlDialect {},
        "CREATE TYPE mood AS ENUM ('happy'); COMMENT ON TYPE mood IS 'type'; ALTER TYPE mood RENAME TO feeling; CREATE DOMAIN d AS int CHECK (VALUE > 0); COMMENT ON DOMAIN d IS 'domain'; COMMENT ON CONSTRAINT d_check ON DOMAIN d IS 'constraint'; ALTER TYPE d RENAME TO positive;"
    ).expect("schema builds");
    let user_type = database.user_defined_types().next().expect("type exists");
    assert_eq!(user_type.name(), "feeling");
    assert_eq!(user_type.type_doc(&database).expect("metadata exists"), Some("type"));
    let domain = database.domains().next().expect("domain exists");
    assert_eq!(domain.name(), "positive");
    assert_eq!(domain.domain_doc(&database).expect("metadata exists"), Some("domain"));
    let constraint =
        domain.constraints(&database).expect("metadata exists").next().expect("constraint exists");
    assert_eq!(constraint.name(), "d_check");
    assert_eq!(constraint.constraint_doc(&database).expect("metadata exists"), Some("constraint"));
    let database = ParserDB::parse(&PostgreSqlDialect {},
        "CREATE TYPE mood AS ENUM ('happy'); COMMENT ON TYPE mood IS 'type'; DROP TYPE mood; CREATE TYPE mood AS ENUM ('happy'); CREATE DOMAIN d AS int CHECK (VALUE > 0); COMMENT ON DOMAIN d IS 'domain'; COMMENT ON CONSTRAINT d_check ON DOMAIN d IS 'constraint'; DROP DOMAIN d; CREATE DOMAIN d AS int CHECK (VALUE > 0);"
    ).expect("schema builds");
    assert_eq!(
        database
            .user_defined_types()
            .next()
            .expect("type exists")
            .type_doc(&database)
            .expect("metadata exists"),
        None
    );
    let domain = database.domains().next().expect("domain exists");
    assert_eq!(domain.domain_doc(&database).expect("metadata exists"), None);
    assert_eq!(
        domain
            .constraints(&database)
            .expect("metadata exists")
            .next()
            .expect("constraint exists")
            .constraint_doc(&database)
            .expect("metadata exists"),
        None
    );
}

#[test]
fn shell_filling_preserves_comments_unless_a_leading_block_replaces_them() {
    for (leading, expected) in [("", "shell"), ("-- Filled\n", "Filled")] {
        let database = ParserDB::parse(&PostgreSqlDialect {}, &format!(
            "CREATE TYPE mood; COMMENT ON TYPE mood IS 'shell';\n{leading}CREATE TYPE mood AS ENUM ('happy');"
        )).expect("schema builds");
        assert_eq!(
            database
                .user_defined_types()
                .next()
                .expect("type exists")
                .type_doc(&database)
                .expect("metadata exists"),
            Some(expected)
        );
    }
}

#[test]
fn domain_and_constraint_comments_replace_and_clear_independently() {
    for removal in ["NULL", "''"] {
        let database = ParserDB::parse(&PostgreSqlDialect {}, &format!(
            "-- Leading\nCREATE DOMAIN d AS int CHECK (VALUE > 0) CHECK (VALUE < 9); COMMENT ON TYPE d IS 'first'; COMMENT ON DOMAIN d IS 'second'; COMMENT ON CONSTRAINT d_check ON DOMAIN d IS 'first'; COMMENT ON CONSTRAINT d_check1 ON DOMAIN d IS 'upper'; COMMENT ON CONSTRAINT d_check ON DOMAIN d IS 'second'; COMMENT ON CONSTRAINT d_check1 ON DOMAIN d IS {removal};"
        )).expect("schema builds");
        let domain = database.domains().next().expect("domain exists");
        assert_eq!(domain.domain_doc(&database).expect("metadata exists"), Some("second"));
        let constraints: Vec<_> = domain.constraints(&database).expect("metadata exists").collect();
        assert_eq!(
            constraints[0].constraint_doc(&database).expect("metadata exists"),
            Some("second")
        );
        assert_eq!(constraints[1].constraint_doc(&database).expect("metadata exists"), None);
        let database = ParserDB::parse(&PostgreSqlDialect {}, &format!(
            "CREATE DOMAIN d AS int; COMMENT ON DOMAIN d IS 'first'; COMMENT ON DOMAIN d IS {removal};"
        )).expect("schema builds");
        assert_eq!(
            database
                .domains()
                .next()
                .expect("domain exists")
                .domain_doc(&database)
                .expect("metadata exists"),
            None
        );
    }
}

#[test]
fn comments_resolve_quoted_types_and_domains_on_the_search_path() {
    let database = ParserDB::parse(
        &PostgreSqlDialect {},
        "CREATE SCHEMA other; SET search_path = other, public;
         -- Leading type
         CREATE TYPE \"Mood\" AS ENUM ('happy');
         COMMENT ON TYPE \"Mood\" IS 'type';
         -- Leading domain
         CREATE DOMAIN \"Positive\" AS int CONSTRAINT \"Upper\" CHECK (VALUE < 9);
         COMMENT ON DOMAIN \"Positive\" IS 'domain';
         COMMENT ON CONSTRAINT \"Upper\" ON DOMAIN \"Positive\" IS 'constraint';
         SET search_path = public;
         COMMENT ON TYPE other.\"Mood\" IS 'qualified type';
         COMMENT ON TYPE other.\"Positive\" IS 'qualified domain';
         COMMENT ON CONSTRAINT \"Upper\" ON DOMAIN other.\"Positive\" IS 'qualified constraint';",
    )
    .expect("schema builds");
    let user_type = database.user_defined_types().next().expect("type exists");
    assert_eq!(user_type.type_doc(&database).expect("metadata exists"), Some("qualified type"));
    let domain = database.domains().next().expect("domain exists");
    let borrowed = &domain;
    assert_eq!(
        <&_ as DomainLike>::domain_doc(borrowed, &database).expect("metadata exists"),
        Some("qualified domain")
    );
    let constraint = <&_ as DomainLike>::constraints(borrowed, &database)
        .expect("metadata exists")
        .next()
        .expect("constraint exists");
    assert_eq!(constraint.name(), "Upper");
    assert_eq!(
        constraint.constraint_doc(&database).expect("metadata exists"),
        Some("qualified constraint")
    );
}

#[test]
fn documentation_accessors_refuse_objects_from_another_database() {
    let database = ParserDB::parse(
        &PostgreSqlDialect {},
        "CREATE TYPE mood AS ENUM ('happy'); CREATE DOMAIN positive AS int CHECK (VALUE > 0);",
    )
    .expect("schema builds");
    let foreign = ParserDB::parse(&PostgreSqlDialect {}, "").expect("empty schema builds");
    let user_type = database.user_defined_types().next().expect("type exists");
    assert!(matches!(
        user_type.type_doc(&foreign),
        Err(sql_traits::errors::LookupError::ObjectNotInDatabase { .. })
    ));
    let domain = database.domains().next().expect("domain exists");
    assert!(matches!(
        domain.domain_doc(&foreign),
        Err(sql_traits::errors::LookupError::ObjectNotInDatabase { .. })
    ));
    assert!(matches!(
        domain.constraints(&foreign),
        Err(sql_traits::errors::LookupError::ObjectNotInDatabase { .. })
    ));
    let constraint =
        domain.constraints(&database).expect("metadata exists").next().expect("constraint exists");
    assert!(matches!(
        constraint.constraint_doc(&foreign),
        Err(sql_traits::errors::LookupError::ObjectNotInDatabase { .. })
    ));
}

#[test]
fn only_domain_checks_expose_constraint_documentation() {
    let database = ParserDB::parse(
        &PostgreSqlDialect {},
        "CREATE DOMAIN d AS int UNIQUE (VALUE) CHECK (VALUE > 0);
         COMMENT ON CONSTRAINT d_check ON DOMAIN d IS 'positive';
         CREATE DOMAIN another AS int CHECK (VALUE > 0);",
    )
    .expect("schema builds");
    let domain = database.domains().find(|domain| domain.name() == "d").expect("domain exists");
    let mut constraints = domain.constraints(&database).expect("metadata exists");
    let constraint = constraints.next().expect("check exists");
    assert_eq!(constraint.name(), "d_check");
    assert_eq!(constraint.expression().to_string(), "VALUE > 0");
    assert_eq!(constraint.constraint_doc(&database).expect("metadata exists"), Some("positive"));
    assert!(constraints.next().is_none());
}
