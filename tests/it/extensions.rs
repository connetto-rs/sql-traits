//! Tests that `CREATE EXTENSION` is recorded with the schema it lands in, and
//! that the extension follows that schema through renames and drops.
//!
//! The expected outcomes are the ones PostgreSQL 17 and 18 give for the same
//! statements.
#![allow(clippy::expect_used)]

use sql_traits::{
    errors::{Error, LookupError, ObjectKind},
    prelude::*,
};
use sqlparser::{
    ast::{Action, CreateTable},
    dialect::PostgreSqlDialect,
};

fn parse(sql: &str) -> Result<ParserDB, Error> {
    ParserDB::parse(&PostgreSqlDialect {}, sql)
}

#[test]
fn a_declared_table_view_or_type_belongs_to_no_extension() -> Result<(), Error> {
    let database = parse(
        "CREATE EXTENSION postgis;
         CREATE TABLE spatial_ref_sys (srid INT);
         CREATE VIEW geometry_columns AS SELECT srid FROM spatial_ref_sys;
         CREATE MATERIALIZED VIEW snapshot AS SELECT srid FROM spatial_ref_sys;
         CREATE TYPE valid_detail AS (valid BOOL);",
    )?;
    let table = database.tables().next().expect("the table is recorded");
    let view = database.views().next().expect("the view is recorded");
    let snapshot = database.materialized_views().next().expect("the snapshot is recorded");
    let user_type = database.user_defined_types().next().expect("the type is recorded");

    assert_eq!(table.extension(&database), Ok(None));
    assert_eq!(<&CreateTable as TableLike>::extension(&table, &database), Ok(None));
    assert_eq!(view.extension(&database), Ok(None));
    assert_eq!(snapshot.extension(&database), Ok(None));
    assert_eq!(user_type.extension(&database), Ok(None));

    let empty = parse("CREATE EXTENSION postgis;")?;
    assert_eq!(table.extension(&empty), Err(ObjectKind::Table.not_in_database("spatial_ref_sys")));
    assert_eq!(view.extension(&empty), Err(ObjectKind::View.not_in_database("geometry_columns")));
    assert_eq!(
        snapshot.extension(&empty),
        Err(ObjectKind::MaterializedView.not_in_database("snapshot"))
    );
    assert_eq!(user_type.extension(&empty), Err(ObjectKind::Type.not_in_database("valid_detail")));
    Ok(())
}

/// The grants of the input are the schema's own.
#[test]
fn a_grant_of_the_schema_is_no_install_privilege() -> Result<(), Error> {
    let database = parse(
        r#"CREATE EXTENSION "uuid-ossp";
           CREATE TABLE docs (id INT);
           CREATE VIEW ids AS SELECT id FROM docs;
           CREATE MATERIALIZED VIEW snapshot AS SELECT id FROM docs;
           GRANT SELECT ON docs, ids, snapshot TO PUBLIC;
           CREATE FUNCTION one() RETURNS INT LANGUAGE sql AS 'SELECT 1';
           GRANT EXECUTE ON FUNCTION one() TO PUBLIC;"#,
    )?;
    let table = database.tables().next().expect("the table is recorded");
    let view = database.views().next().expect("the view is recorded");
    let snapshot = database.materialized_views().next().expect("the snapshot is recorded");
    let function = database
        .functions()
        .find(|function| function.name() == "one")
        .expect("the function is recorded");

    assert_eq!(table.extension_privileges(&database)?.count(), 0);
    assert_eq!(<&CreateTable as TableLike>::extension_privileges(&table, &database)?.count(), 0);
    assert_eq!(view.extension_privileges(&database)?.count(), 0);
    assert_eq!(snapshot.extension_privileges(&database)?.count(), 0);
    assert_eq!(function.extension_privileges(&database)?.count(), 0);

    let empty = parse("SELECT 1;")?;
    assert_eq!(
        table.extension_privileges(&empty).err(),
        Some(ObjectKind::Table.not_in_database("docs"))
    );
    assert_eq!(
        view.extension_privileges(&empty).err(),
        Some(ObjectKind::View.not_in_database("ids"))
    );
    assert_eq!(
        snapshot.extension_privileges(&empty).err(),
        Some(ObjectKind::MaterializedView.not_in_database("snapshot"))
    );
    assert!(matches!(
        function.extension_privileges(&empty).err(),
        Some(LookupError::ObjectNotInDatabase { .. })
    ));
    Ok(())
}

/// What a holder may grant on is told apart from what it only holds.
#[test]
fn an_extension_grant_keeps_the_grant_option_apart() {
    const SELECT: Action = Action::Select { columns: None };
    let grant = ExtensionGrant::new(
        PrivilegeHolder::Role("reader".into()),
        vec![SELECT, Action::Delete],
        vec![SELECT],
    );
    assert_eq!(grant.holder(), &PrivilegeHolder::Role("reader".into()));
    assert_eq!(grant.privileges(), [SELECT, Action::Delete]);
    assert_eq!(grant.grantable(), [SELECT]);
}

/// An extension as `name@schema version`, with `-` for the default schema and
/// for no version, read the way generic consumer code reads it.
fn describe(extension: impl ExtensionLike) -> String {
    format!(
        "{}@{} {}",
        extension.name(),
        extension.schema().unwrap_or("-"),
        extension.version().unwrap_or("-")
    )
}

/// Every extension as [`describe`] spells it, sorted.
fn extensions(database: &ParserDB) -> Vec<String> {
    let mut listed: Vec<String> = database.extensions().map(describe).collect();
    listed.sort();
    listed
}

fn listed(extensions: &[&str]) -> Vec<String> {
    extensions.iter().map(ToString::to_string).collect()
}

/// The extensions besides the `plpgsql` every PostgreSQL database holds.
fn created(database: &ParserDB) -> Vec<String> {
    extensions(database)
        .into_iter()
        .filter(|extension| !extension.starts_with("plpgsql@"))
        .collect()
}

#[test]
fn a_database_starts_with_plpgsql_in_pg_catalog() {
    let database = parse("").expect("empty input parses");
    assert_eq!(extensions(&database), listed(&["plpgsql@pg_catalog 1.0"]));
}

#[test]
fn only_postgresql_starts_with_plpgsql() {
    let database = ParserDB::parse(&GenericDialect {}, "").expect("empty input parses");
    assert_eq!(database.extensions().count(), 0);
}

#[test]
fn with_schema_records_the_named_schema() {
    let database = parse("CREATE SCHEMA exts; CREATE EXTENSION pgcrypto WITH SCHEMA exts;")
        .expect("the extension is created");
    assert_eq!(created(&database), listed(&["pgcrypto@exts -"]));
}

#[test]
fn version_is_recorded() {
    let database = parse(
        "CREATE SCHEMA exts; CREATE EXTENSION hstore WITH SCHEMA exts VERSION '1.4' CASCADE;",
    )
    .expect("the extension is created");
    assert_eq!(created(&database), listed(&["hstore@exts 1.4"]));
}

#[test]
fn without_schema_the_extension_lands_in_the_default_schema() {
    let database = parse("CREATE EXTENSION pgcrypto;").expect("the extension is created");
    assert_eq!(created(&database), listed(&["pgcrypto@- -"]));
}

#[test]
fn without_schema_the_first_existing_schema_on_the_path_is_taken() {
    let database = parse(
        "CREATE SCHEMA s2;
         SET search_path = nonexistent, s2, public;
         CREATE EXTENSION pgcrypto;",
    )
    .expect("the extension is created");
    assert_eq!(created(&database), listed(&["pgcrypto@s2 -"]));
}

#[test]
fn without_schema_pg_catalog_on_the_path_is_taken() {
    let database = parse("SET search_path = pg_catalog, public; CREATE EXTENSION pgcrypto;")
        .expect("the extension is created");
    assert_eq!(created(&database), listed(&["pgcrypto@pg_catalog -"]));
}

#[test]
fn without_schema_the_temporary_schema_on_the_path_is_taken() {
    let database = parse("SET search_path = pg_temp, public; CREATE EXTENSION pgcrypto;")
        .expect("the extension is created");
    assert_eq!(created(&database), listed(&["pgcrypto@pg_temp -"]));
}

#[test]
fn a_path_selecting_no_schema_is_refused() {
    for sql in [
        "SET search_path = ''; CREATE EXTENSION hstore;",
        "SET search_path = nonexistent; CREATE EXTENSION hstore;",
    ] {
        assert!(
            matches!(
                parse(sql),
                Err(Error::NoSchemaSelectedForExtension { extension_name }) if extension_name == "hstore"
            ),
            "{sql}"
        );
    }
}

#[test]
fn a_schema_the_input_never_creates_is_refused() {
    for (sql, schema) in [
        ("CREATE EXTENSION pgcrypto WITH SCHEMA missing;", "missing"),
        ("CREATE EXTENSION pgcrypto WITH SCHEMA missing CASCADE;", "missing"),
        ("CREATE EXTENSION pgcrypto WITH SCHEMA pg_temp;", "pg_temp"),
        ("CREATE SCHEMA exts; CREATE EXTENSION pgcrypto WITH SCHEMA \"Exts\";", "Exts"),
    ] {
        assert!(
            matches!(
                parse(sql),
                Err(Error::SchemaNotFoundForExtension { schema_name, extension_name })
                    if schema_name == schema && extension_name == "pgcrypto"
            ),
            "{sql}"
        );
    }
}

#[test]
fn public_and_pg_catalog_need_no_create_schema() {
    let database = parse(
        "CREATE EXTENSION pgcrypto WITH SCHEMA public;
         CREATE EXTENSION hstore WITH SCHEMA pg_catalog;",
    )
    .expect("both extensions are created");
    assert_eq!(created(&database), listed(&["hstore@pg_catalog -", "pgcrypto@public -"]));
}

/// The stored name and schema of an extension, and whether each was quoted.
fn stored_identity(extension: impl ExtensionLike) -> (String, Option<String>, bool, bool) {
    (
        extension.stored_name().into_owned(),
        extension.stored_schema().map(std::borrow::Cow::into_owned),
        extension.name_is_quoted(),
        extension.schema_is_quoted(),
    )
}

#[test]
fn stored_names_fold_unquoted_identifiers_and_keep_quoted_ones() {
    let database = parse(
        "CREATE SCHEMA \"Tools\";
         CREATE SCHEMA Lab;
         CREATE EXTENSION \"UUID-ossp\" WITH SCHEMA \"Tools\";
         CREATE EXTENSION PgCrypto WITH SCHEMA Lab;",
    )
    .expect("both extensions are created");
    let mut identities: Vec<_> = database
        .extensions()
        .filter(|extension| extension.name() != "plpgsql")
        .map(stored_identity)
        .collect();
    identities.sort();
    assert_eq!(
        identities,
        vec![
            (String::from("UUID-ossp"), Some(String::from("Tools")), true, true),
            (String::from("pgcrypto"), Some(String::from("lab")), false, false),
        ]
    );
}

#[test]
fn a_second_create_of_the_same_name_is_refused() {
    for sql in [
        "CREATE EXTENSION pgcrypto; CREATE EXTENSION pgcrypto;",
        "CREATE EXTENSION pgcrypto; CREATE EXTENSION PGCRYPTO;",
        "CREATE EXTENSION plpgsql;",
    ] {
        assert!(matches!(parse(sql), Err(Error::ExtensionAlreadyExists { .. })), "{sql}");
    }
}

#[test]
fn a_quoted_name_differing_in_case_is_another_extension() {
    let database = parse("CREATE EXTENSION pgcrypto; CREATE EXTENSION \"PGCRYPTO\";")
        .expect("the names differ");
    assert_eq!(created(&database), listed(&["PGCRYPTO@- -", "pgcrypto@- -"]));
}

#[test]
fn an_existing_name_is_reported_before_the_schema_is_checked() {
    for sql in [
        "CREATE EXTENSION plpgsql WITH SCHEMA missing;",
        "SET search_path = ''; CREATE EXTENSION plpgsql;",
    ] {
        assert!(matches!(parse(sql), Err(Error::ExtensionAlreadyExists { .. })), "{sql}");
    }
    for sql in [
        "CREATE EXTENSION IF NOT EXISTS plpgsql WITH SCHEMA missing;",
        "SET search_path = ''; CREATE EXTENSION IF NOT EXISTS plpgsql;",
    ] {
        assert_eq!(
            extensions(&parse(sql).expect("the repeated creation is skipped")),
            listed(&["plpgsql@pg_catalog 1.0"]),
            "{sql}"
        );
    }
}

#[test]
fn if_not_exists_keeps_the_first_extension() {
    let database = parse(
        "CREATE SCHEMA exts;
         CREATE EXTENSION pgcrypto WITH SCHEMA exts;
         CREATE EXTENSION IF NOT EXISTS pgcrypto WITH SCHEMA public VERSION '1.3';
         CREATE EXTENSION IF NOT EXISTS plpgsql WITH SCHEMA pg_catalog;",
    )
    .expect("the repeated creations are skipped");
    assert_eq!(extensions(&database), listed(&["pgcrypto@exts -", "plpgsql@pg_catalog 1.0"]));
}

#[test]
fn drop_extension_removes_every_named_extension() {
    let database = parse(
        "CREATE EXTENSION pgcrypto;
         CREATE EXTENSION hstore;
         CREATE EXTENSION citext;
         DROP EXTENSION pgcrypto, HSTORE CASCADE;
         DROP EXTENSION plpgsql;",
    )
    .expect("the extensions are dropped");
    assert_eq!(extensions(&database), listed(&["citext@- -"]));
}

#[test]
fn drop_extension_of_an_absent_name_is_refused_unless_if_exists() {
    assert!(matches!(
        parse("CREATE EXTENSION pgcrypto; DROP EXTENSION pgcrypto, nope;"),
        Err(Error::DropExtensionNotFound { extension_name }) if extension_name == "nope"
    ));
    let database = parse("CREATE EXTENSION pgcrypto; DROP EXTENSION IF EXISTS nope, pgcrypto;")
        .expect("the absent name is skipped");
    assert_eq!(created(&database), listed(&[]));
}

#[test]
fn drop_schema_holding_an_extension_needs_cascade() {
    assert!(matches!(
        parse("CREATE SCHEMA exts; CREATE EXTENSION pgcrypto WITH SCHEMA exts; DROP SCHEMA exts;"),
        Err(Error::SchemaNotEmpty { schema_name }) if schema_name == "exts"
    ));
    let database = parse(
        "CREATE SCHEMA exts;
         CREATE EXTENSION pgcrypto WITH SCHEMA exts;
         CREATE EXTENSION hstore;
         DROP SCHEMA exts CASCADE;",
    )
    .expect("the cascade takes the extension along");
    assert_eq!(created(&database), listed(&["hstore@- -"]));
}

#[test]
fn an_extension_follows_its_schema_through_a_rename() {
    let database = parse(
        "CREATE SCHEMA exts;
         CREATE EXTENSION pgcrypto WITH SCHEMA exts;
         ALTER SCHEMA exts RENAME TO tools;",
    )
    .expect("the schema is renamed");
    assert_eq!(created(&database), listed(&["pgcrypto@tools -"]));
    assert!(matches!(
        parse(
            "CREATE SCHEMA exts;
             CREATE EXTENSION pgcrypto WITH SCHEMA exts;
             ALTER SCHEMA exts RENAME TO tools;
             DROP SCHEMA tools;",
        ),
        Err(Error::SchemaNotEmpty { schema_name }) if schema_name == "tools"
    ));
}

/// The function `name` resolves to from a bare reference, as
/// `schema.name returns type`.
fn resolved(database: &ParserDB, target: TargetName<'_>) -> Option<String> {
    database.resolve_target_function(target, IdentifierCase::AsWritten).expect("unambiguous").map(
        |function| {
            format!(
                "{} returns {}",
                function.target_name(),
                function.return_type_name(database).unwrap_or_default()
            )
        },
    )
}

#[test]
fn decode_is_a_builtin_returning_bytea() {
    let database = parse("").expect("empty input parses");
    assert_eq!(
        resolved(&database, TargetName::new("decode", false)),
        Some("pg_catalog.decode returns BYTEA".to_owned())
    );
}

#[test]
fn a_stored_extension_keeps_whether_with_was_written() {
    let rendered = |sql: &str| -> Vec<String> {
        let database = parse(sql).expect("the extension is created");
        let mut rendered: Vec<String> = database.extensions().map(ToString::to_string).collect();
        rendered.sort();
        rendered
    };
    assert_eq!(
        rendered("CREATE SCHEMA exts; CREATE EXTENSION pgcrypto WITH SCHEMA exts VERSION '1.3';"),
        [
            "CREATE EXTENSION pgcrypto WITH SCHEMA exts VERSION '1.3'",
            "CREATE EXTENSION plpgsql WITH SCHEMA pg_catalog VERSION '1.0'",
        ]
    );
    assert_eq!(
        rendered("CREATE SCHEMA exts; CREATE EXTENSION pgcrypto SCHEMA exts VERSION '1.3';"),
        [
            "CREATE EXTENSION pgcrypto SCHEMA exts VERSION '1.3'",
            "CREATE EXTENSION plpgsql WITH SCHEMA pg_catalog VERSION '1.0'",
        ]
    );
}

/// The function `g` marked as depending on the extension `pg_trgm`.
const DEPENDENT: &str = "CREATE EXTENSION pg_trgm;
     CREATE FUNCTION g() RETURNS INT LANGUAGE sql AS 'SELECT 1';
     ALTER FUNCTION g() DEPENDS ON EXTENSION pg_trgm;";

fn holds_g(database: &ParserDB) -> bool {
    database.functions().any(|function| function.name() == "g")
}

/// PostgreSQL 16 drops a function depending on an extension with the
/// extension, `RESTRICT` included, and keeps one whose dependency was lifted.
#[test]
fn a_dependent_function_goes_with_its_extension() {
    for drop in ["DROP EXTENSION pg_trgm;", "DROP EXTENSION pg_trgm RESTRICT;"] {
        let dropped = parse(&format!("{DEPENDENT} {drop}")).expect("the drop is accepted");
        assert!(!holds_g(&dropped), "{drop}");
    }
    let repeated = parse(&format!(
        "{DEPENDENT} ALTER FUNCTION g() DEPENDS ON EXTENSION pg_trgm; DROP EXTENSION pg_trgm;"
    ))
    .expect("a repeated dependency is accepted");
    assert!(!holds_g(&repeated));

    let lifted = parse(&format!(
        "{DEPENDENT}
         ALTER FUNCTION g() NO DEPENDS ON EXTENSION pg_trgm;
         ALTER FUNCTION g() NO DEPENDS ON EXTENSION pg_trgm;
         DROP EXTENSION pg_trgm;"
    ))
    .expect("lifting an absent dependency is accepted");
    assert!(holds_g(&lifted));

    let alone = parse(&format!("{DEPENDENT} DROP FUNCTION g(); DROP EXTENSION pg_trgm;"))
        .expect("a dependent function may be dropped on its own");
    assert!(!holds_g(&alone));
}

/// What calls a dependent function holds the extension in place, as it holds
/// the function.
#[test]
fn a_call_to_a_dependent_function_keeps_its_extension() {
    let result =
        parse(&format!("{DEPENDENT} CREATE VIEW gv AS SELECT g() AS one; DROP EXTENSION pg_trgm;"));
    assert!(
        matches!(&result, Err(Error::FunctionReferenced { function_name, .. }) if function_name == "g"),
        "got {result:?}"
    );
}

#[test]
fn a_dependency_on_a_missing_extension_is_refused() {
    for statement in [
        "ALTER FUNCTION g() DEPENDS ON EXTENSION nope;",
        "ALTER FUNCTION g() NO DEPENDS ON EXTENSION nope;",
    ] {
        let result = parse(&format!(
            "CREATE FUNCTION g() RETURNS INT LANGUAGE sql AS 'SELECT 1'; {statement}"
        ));
        assert!(
            matches!(
                &result,
                Err(Error::AlterFunctionExtensionNotFound { extension_name, function_name })
                    if extension_name == "nope" && function_name == "g"
            ),
            "{statement} got {result:?}"
        );
    }
}

/// pgvector's types are not in SQL text, so a column of one keeps the type as
/// written and answers no vector.
#[test]
fn a_pgvector_type_is_an_unknown_name() {
    let database = parse("CREATE EXTENSION vector; CREATE TABLE items (embedding vector(3));")
        .expect("the column keeps its written type");
    let table = database.tables().next().expect("the table is recorded");
    let column = table
        .column("embedding", &database, IdentifierCase::AsWritten)
        .expect("the table is held")
        .expect("the column is declared");
    assert_eq!(column.data_type(&database).to_string(), "vector(3)");
    assert_eq!(column.data_type(&database).vector(&database), None);
}

/// A function an extension creates is refused as any missing one, granted on
/// or called, since SQL text does not name it.
#[test]
fn a_function_of_an_extension_is_an_unknown_name() {
    for (extension, name, signature, stored_call) in [
        (
            "\"uuid-ossp\"",
            "uuid_generate_v4",
            "uuid_generate_v4()",
            "CREATE TABLE t (id UUID DEFAULT uuid_generate_v4());",
        ),
        (
            "postgis",
            "st_makepoint",
            "st_makepoint(double precision, double precision)",
            "CREATE VIEW v AS SELECT st_makepoint(1.0, 2.0) AS place;",
        ),
    ] {
        let granted = parse(&format!(
            "CREATE EXTENSION {extension}; CREATE ROLE app;
             GRANT EXECUTE ON FUNCTION {signature} TO app;"
        ));
        assert!(matches!(granted, Err(Error::FunctionNotFoundForGrant { .. })), "{granted:?}");
        let called = parse(&format!("CREATE EXTENSION {extension}; {stored_call}"));
        assert!(
            matches!(&called, Err(Error::UnresolvedCall { function_name, .. }) if function_name == name),
            "{called:?}"
        );
    }
}
