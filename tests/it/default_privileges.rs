//! Tests for `ALTER DEFAULT PRIVILEGES` and the role that creates each object.
//!
//! PostgreSQL keys a default by the role that will create the object, the
//! current role as `SET ROLE` and `SET SESSION AUTHORIZATION` leave it, and
//! applies it when that role creates an object of the kind it names, in the
//! schemas it names. The creating role also becomes the object's owner. The
//! expectations below were read from PostgreSQL 17 and 18.
#![allow(clippy::expect_used)]

use sql_traits::{errors::Error, prelude::*, traits::grant::GrantTarget};
use sqlparser::{
    ast::{Action, CreateFunction, CreateRole},
    dialect::{MySqlDialect, PostgreSqlDialect},
};

fn parse(sql: &str) -> Result<ParserDB<PostgreSqlDialect>, Error> {
    ParserDB::<PostgreSqlDialect>::parse(sql)
}

fn open_world(sql: &str) -> Result<ParserDB<PostgreSqlDialect>, Error> {
    ParseOptions::default()
        .with_access_resolution(AccessResolution::OpenWorld)
        .parse::<PostgreSqlDialect>(sql)
}

/// The function `name` resolves to, `schema.function` naming one outside the
/// search path.
fn function<'db, D: ParserDialect>(
    db: &'db ParserDB<D>,
    name: &str,
) -> &'db Node<CreateFunction, D> {
    let target = match name.split_once('.') {
        Some((schema, function)) => TargetName::new(function, false).with_schema(schema, false),
        None => TargetName::new(name, false),
    };
    db.function_by_target(target, IdentifierCase::AsWritten)
        .expect("unambiguous lookup")
        .expect("the function is declared")
}

fn table<'db, D: ParserDialect>(
    db: &'db ParserDB<D>,
    name: &str,
) -> &'db <ParserDB<D> as DatabaseLike>::Table {
    db.table_by_target(TargetName::new(name, false), IdentifierCase::AsWritten)
        .expect("unambiguous lookup")
        .expect("the table is declared")
}

fn role<'db, D: ParserDialect>(db: &'db ParserDB<D>, name: &str) -> &'db Node<CreateRole, D> {
    db.role(name).expect("the role is declared")
}

fn can_execute<D: ParserDialect>(db: &ParserDB<D>, function_name: &str, role_name: &str) -> bool {
    function(db, function_name).can_execute(role(db, role_name), db).expect("function is held")
}

fn executable_by_public<D: ParserDialect>(db: &ParserDB<D>, function_name: &str) -> bool {
    function(db, function_name).is_executable_by_public(db).expect("function is held")
}

fn function_owner<'db, D: ParserDialect>(
    db: &'db ParserDB<D>,
    function_name: &str,
) -> Option<&'db str> {
    function(db, function_name).owner(db).expect("function is held")
}

/// The privileges the grants on the relation called `relation` give `role`,
/// each spelled as PostgreSQL prints it.
fn relation_privileges<D: ParserDialect>(
    db: &ParserDB<D>,
    relation: &str,
    role_name: &str,
) -> Vec<String> {
    let role = role(db, role_name);
    let mut privileges: Vec<String> = db
        .table_grants()
        .filter(|grant| {
            grant.relations(db).any(|reached| {
                let name = match reached {
                    Relation::Table(table) | Relation::ForeignTable(table) => table.table_name(),
                    Relation::View(view) => view.view_name(),
                    Relation::MaterializedView(view) => view.view_name(),
                    Relation::Sequence(sequence) => sequence.sequence_name(),
                };
                name == relation
            }) && grant.applies_to_role(role)
        })
        .flat_map(|grant| grant.privileges(db).map(ToString::to_string).collect::<Vec<_>>())
        .collect();
    privileges.sort();
    privileges
}

/// The privileges the grants on the schema called `schema` give `role`.
fn schema_privileges<D: ParserDialect>(
    db: &ParserDB<D>,
    schema: &str,
    role_name: &str,
) -> Vec<String> {
    let role = role(db, role_name);
    let mut privileges: Vec<String> = db
        .table_grants()
        .filter(|grant| {
            let on_schema = match grant.target() {
                GrantTarget::Schemas(mut names) => names.any(|name| name.name() == schema),
                _ => false,
            };
            on_schema && grant.applies_to_role(role)
        })
        .flat_map(|grant| grant.privileges(db).map(ToString::to_string).collect::<Vec<_>>())
        .collect();
    privileges.sort();
    privileges
}

/// The schema the request measured, where a default of `owner_role` gives
/// `anon` its own functions in `public` and another takes `PUBLIC`'s away.
const MEASURED: &str = "
CREATE ROLE anon; CREATE ROLE owner_role; CREATE ROLE other_owner;
GRANT CREATE ON SCHEMA public TO owner_role, other_owner;
CREATE FUNCTION public.before() RETURNS INT LANGUAGE sql AS 'SELECT 1';
ALTER DEFAULT PRIVILEGES FOR ROLE owner_role IN SCHEMA public GRANT EXECUTE ON FUNCTIONS TO anon;
ALTER DEFAULT PRIVILEGES FOR ROLE owner_role REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
SET SESSION AUTHORIZATION owner_role;
CREATE FUNCTION public.after_owned() RETURNS INT LANGUAGE sql AS 'SELECT 1';
CREATE FUNCTION public.revoked() RETURNS INT LANGUAGE sql AS 'SELECT 1';
REVOKE EXECUTE ON FUNCTION public.revoked() FROM anon;
RESET SESSION AUTHORIZATION;
SET SESSION AUTHORIZATION other_owner;
CREATE FUNCTION public.after_other() RETURNS INT LANGUAGE sql AS 'SELECT 1';
RESET SESSION AUTHORIZATION;
";

#[test]
fn a_default_reaches_the_functions_its_role_creates_afterwards() {
    let db = parse(MEASURED).expect("schema parses");

    for (name, anon, public) in [
        ("before", true, true),
        ("after_owned", true, false),
        ("revoked", false, false),
        ("after_other", true, true),
    ] {
        assert_eq!(can_execute(&db, name, "anon"), anon, "{name}: anon");
        assert_eq!(executable_by_public(&db, name), public, "{name}: PUBLIC");
    }
    // The owner keeps the entry the default left it.
    assert!(can_execute(&db, "revoked", "owner_role"));
    assert!(!can_execute(&db, "revoked", "other_owner"));
}

#[test]
fn the_creating_role_owns_what_it_creates() {
    let db = parse(MEASURED).expect("schema parses");

    assert_eq!(function_owner(&db, "before"), None);
    assert_eq!(function_owner(&db, "after_owned"), Some("owner_role"));
    assert_eq!(function_owner(&db, "after_other"), Some("other_owner"));
}

/// Without `FOR ROLE` a default belongs to the role running it, which in a
/// schema that never sets one is the role creating every later function.
#[test]
fn a_default_without_for_role_reaches_every_later_function_of_an_unnamed_session() {
    let db = parse(
        "CREATE ROLE anon;
         CREATE FUNCTION early() RETURNS INT LANGUAGE sql AS 'SELECT 1';
         ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
         CREATE FUNCTION late() RETURNS INT LANGUAGE sql AS 'SELECT 1';",
    )
    .expect("schema parses");

    assert!(executable_by_public(&db, "early"));
    assert!(!executable_by_public(&db, "late"));
    assert!(!can_execute(&db, "late", "anon"));
}

#[test]
fn a_default_for_a_named_role_skips_functions_of_an_unnamed_session() {
    let db = parse(
        "CREATE ROLE anon; CREATE ROLE r;
         ALTER DEFAULT PRIVILEGES FOR ROLE r REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
         CREATE FUNCTION unnamed() RETURNS INT LANGUAGE sql AS 'SELECT 1';
         SET ROLE r;
         CREATE FUNCTION named() RETURNS INT LANGUAGE sql AS 'SELECT 1';",
    )
    .expect("schema parses");

    assert!(executable_by_public(&db, "unnamed"));
    assert!(!executable_by_public(&db, "named"));
}

/// A default run while a role is set belongs to that role.
#[test]
fn a_default_without_for_role_belongs_to_the_role_running_it() {
    let db = parse(
        "CREATE ROLE anon; CREATE ROLE r;
         SET ROLE r;
         ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
         RESET ROLE;
         CREATE FUNCTION unnamed() RETURNS INT LANGUAGE sql AS 'SELECT 1';
         SET ROLE r;
         CREATE FUNCTION named() RETURNS INT LANGUAGE sql AS 'SELECT 1';",
    )
    .expect("schema parses");

    assert!(executable_by_public(&db, "unnamed"));
    assert!(!executable_by_public(&db, "named"));
}

/// A per-schema default only adds to the global one. Its revoke takes nothing
/// the global or built-in default gives, and takes back what a per-schema
/// grant gave.
#[test]
fn a_per_schema_default_only_adds() {
    let db = parse(
        "CREATE ROLE anon; CREATE ROLE r;
         CREATE SCHEMA s; CREATE SCHEMA t;
         ALTER DEFAULT PRIVILEGES FOR ROLE r IN SCHEMA s REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
         ALTER DEFAULT PRIVILEGES FOR ROLE r IN SCHEMA s, t
             GRANT EXECUTE ON FUNCTIONS TO anon WITH GRANT OPTION;
         ALTER DEFAULT PRIVILEGES FOR ROLE r IN SCHEMA t REVOKE EXECUTE ON FUNCTIONS FROM anon;
         SET ROLE r;
         CREATE FUNCTION public.in_public() RETURNS INT LANGUAGE sql AS 'SELECT 1';
         CREATE FUNCTION s.in_s() RETURNS INT LANGUAGE sql AS 'SELECT 1';
         CREATE FUNCTION t.in_t() RETURNS INT LANGUAGE sql AS 'SELECT 1';",
    )
    .expect("schema parses");
    let anon = role(&db, "anon");

    for name in ["in_public", "s.in_s", "t.in_t"] {
        assert!(executable_by_public(&db, name), "{name}");
    }
    assert_eq!(function(&db, "s.in_s").can_grant_execute(anon, &db), Ok(true));
    assert_eq!(function(&db, "t.in_t").can_grant_execute(anon, &db), Ok(false));
    assert_eq!(function(&db, "in_public").can_grant_execute(anon, &db), Ok(false));
}

/// PostgreSQL refuses to create a function its creator could not execute, so
/// `PUBLIC` keeps the privilege until the function exists.
#[test]
fn a_global_default_can_take_the_owner_entry() {
    let db = parse(
        "CREATE ROLE r;
         ALTER DEFAULT PRIVILEGES FOR ROLE r REVOKE EXECUTE ON ROUTINES FROM r;
         SET ROLE r;
         CREATE FUNCTION f() RETURNS INT LANGUAGE sql AS 'SELECT 1';
         REVOKE EXECUTE ON FUNCTION f() FROM PUBLIC;",
    )
    .expect("schema parses");
    let r = role(&db, "r");

    assert_eq!(function(&db, "f").can_execute(r, &db), Ok(false));
    // Ownership still lets the owner grant the privilege back to itself.
    assert_eq!(function(&db, "f").can_grant_execute(r, &db), Ok(true));
}

/// `CURRENT_USER` names the role running the default, not the role it is for.
#[test]
fn a_session_principal_grantee_names_the_role_running_the_default() {
    let db = parse(
        "CREATE ROLE r; CREATE ROLE other; CREATE ROLE third;
         SET ROLE other;
         ALTER DEFAULT PRIVILEGES FOR ROLE r GRANT EXECUTE ON FUNCTIONS TO CURRENT_USER;
         ALTER DEFAULT PRIVILEGES FOR ROLE r REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
         SET ROLE r;
         CREATE FUNCTION f() RETURNS INT LANGUAGE sql AS 'SELECT 1';",
    )
    .expect("schema parses");

    assert!(can_execute(&db, "f", "other"));
    assert!(!can_execute(&db, "f", "third"));
}

#[test]
fn a_replaced_function_keeps_its_privileges() {
    let db = parse(
        "CREATE ROLE anon;
         CREATE FUNCTION f() RETURNS INT LANGUAGE sql AS 'SELECT 1';
         ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
         CREATE OR REPLACE FUNCTION f() RETURNS INT LANGUAGE sql AS 'SELECT 2';",
    )
    .expect("schema parses");

    assert!(executable_by_public(&db, "f"));
}

#[test]
fn extension_functions_take_the_defaults() {
    let db = parse(
        r#"ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
           CREATE EXTENSION "uuid-ossp";"#,
    )
    .expect("schema parses");

    assert!(!executable_by_public(&db, "uuid_nil"));
}

#[test]
fn a_rolled_back_default_reaches_nothing() {
    let db = parse(
        "BEGIN;
         ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
         ROLLBACK;
         CREATE FUNCTION f() RETURNS INT LANGUAGE sql AS 'SELECT 1';",
    )
    .expect("schema parses");

    assert!(executable_by_public(&db, "f"));
}

#[test]
fn a_default_follows_a_renamed_grantee_and_a_renamed_schema() {
    let db = parse(
        "CREATE ROLE anon; CREATE SCHEMA ds;
         ALTER DEFAULT PRIVILEGES IN SCHEMA ds GRANT EXECUTE ON FUNCTIONS TO anon;
         ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
         ALTER ROLE anon RENAME TO anon2;
         ALTER SCHEMA ds RENAME TO ds2;
         CREATE FUNCTION ds2.f() RETURNS INT LANGUAGE sql AS 'SELECT 1';",
    )
    .expect("schema parses");

    assert!(can_execute(&db, "ds2.f", "anon2"));
}

#[test]
fn a_dropped_schema_takes_its_defaults() {
    let db = parse(
        "CREATE ROLE anon; CREATE SCHEMA ds;
         ALTER DEFAULT PRIVILEGES IN SCHEMA ds GRANT EXECUTE ON FUNCTIONS TO anon;
         ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
         DROP SCHEMA ds;
         CREATE SCHEMA ds;
         CREATE FUNCTION ds.f() RETURNS INT LANGUAGE sql AS 'SELECT 1';",
    )
    .expect("schema parses");

    assert!(!can_execute(&db, "ds.f", "anon"));
}

/// The role a function is created under, after each way of moving between
/// roles, read back as the owner the function records.
#[test]
fn session_statements_move_the_creating_role_as_postgresql_does() {
    for (session, owner) in [
        ("SET ROLE r;", Some("r")),
        ("SET SESSION ROLE r;", Some("r")),
        ("SET role = r;", Some("r")),
        ("SET ROLE r; SET ROLE NONE;", None),
        ("SET ROLE r; RESET ROLE;", None),
        ("SET ROLE r; SET role = none;", None),
        ("SET ROLE r; SET role = DEFAULT;", None),
        ("SET ROLE r; SET ROLE 'none';", None),
        ("SET ROLE r; SET ROLE \"none\";", None),
        ("SET \"ROLE\" = r;", Some("r")),
        ("SET app.role = 'r';", None),
        ("SET ROLE r; RESET app.role;", Some("r")),
        ("SET ROLE r; RESET ALL;", Some("r")),
        ("SET SESSION AUTHORIZATION other;", Some("other")),
        ("SET session_authorization = 'other';", Some("other")),
        ("SET ROLE r; SET SESSION AUTHORIZATION other;", Some("other")),
        ("SET SESSION AUTHORIZATION other; SET ROLE r; RESET ROLE;", Some("other")),
        ("SET SESSION AUTHORIZATION other; SET SESSION AUTHORIZATION DEFAULT;", None),
        ("SET SESSION AUTHORIZATION other; RESET SESSION AUTHORIZATION;", None),
        ("SET SESSION AUTHORIZATION other; RESET session_authorization;", None),
        ("SET LOCAL ROLE r;", None),
        ("BEGIN; SET LOCAL ROLE r; COMMIT;", None),
        ("BEGIN; SET ROLE r; ROLLBACK;", None),
        ("BEGIN; SET ROLE r; COMMIT;", Some("r")),
        ("BEGIN; SET LOCAL ROLE r; SET ROLE other; COMMIT;", Some("other")),
        ("BEGIN; SET ROLE other; SET LOCAL ROLE r; COMMIT;", Some("other")),
        ("BEGIN; SAVEPOINT a; SET ROLE r; ROLLBACK TO a; COMMIT;", None),
        ("BEGIN; SET LOCAL session_authorization = 'other'; COMMIT;", None),
        ("BEGIN; SET ROLE r; SET LOCAL session_authorization = 'other'; COMMIT;", Some("r")),
        ("BEGIN; SET LOCAL ROLE r; SET SESSION AUTHORIZATION other; COMMIT;", Some("other")),
        ("BEGIN; SET LOCAL session_authorization = 'other'; SET ROLE r; COMMIT;", Some("r")),
    ] {
        let db = parse(&format!(
            "CREATE ROLE r; CREATE ROLE other;
             {session}
             CREATE FUNCTION f() RETURNS INT LANGUAGE sql AS 'SELECT 1';"
        ))
        .expect(session);

        assert_eq!(function_owner(&db, "f"), owner, "{session}");
    }
}

#[test]
fn a_function_created_inside_a_local_role_belongs_to_it() {
    let db = parse(
        "CREATE ROLE r;
         BEGIN; SET LOCAL ROLE r;
         CREATE FUNCTION f() RETURNS INT LANGUAGE sql AS 'SELECT 1';
         COMMIT;",
    )
    .expect("schema parses");

    assert_eq!(function_owner(&db, "f"), Some("r"));
}

#[test]
fn a_quoted_role_keeps_its_case() {
    let db = parse(
        r#"CREATE ROLE "Admin";
           SET ROLE "Admin";
           CREATE FUNCTION f() RETURNS INT LANGUAGE sql AS 'SELECT 1';
           SET ROLE 'Admin';
           CREATE FUNCTION g() RETURNS INT LANGUAGE sql AS 'SELECT 1';"#,
    )
    .expect("schema parses");

    assert_eq!(function_owner(&db, "f"), Some("Admin"));
    assert_eq!(function_owner(&db, "g"), Some("Admin"));
}

#[test]
fn an_owner_change_still_wins() {
    let db = parse(
        "CREATE ROLE r; CREATE ROLE other;
         SET ROLE r;
         CREATE FUNCTION f() RETURNS INT LANGUAGE sql AS 'SELECT 1';
         CREATE TABLE t (id INT);
         RESET ROLE;
         ALTER FUNCTION f() OWNER TO other;
         ALTER TABLE t OWNER TO other;",
    )
    .expect("schema parses");

    assert_eq!(function_owner(&db, "f"), Some("other"));
    assert_eq!(table(&db, "t").owner(&db), Ok(Some("other")));
}

#[test]
fn every_owned_kind_takes_the_creating_role() {
    let db = parse(
        "CREATE ROLE r;
         SET ROLE r;
         CREATE SCHEMA rs;
         CREATE TABLE t (id INT);
         CREATE VIEW v AS SELECT 1 AS x;
         CREATE MATERIALIZED VIEW mv AS SELECT 1 AS x;",
    )
    .expect("schema parses");

    assert_eq!(db.schema("rs").and_then(SchemaLike::authorization), Some("r"));
    assert_eq!(table(&db, "t").owner(&db), Ok(Some("r")));
    let view = db.views().find(|view| view.view_name() == "v").expect("view is declared");
    assert_eq!(db.view_metadata(view).and_then(|metadata| metadata.owner()), Some("r"));
    let materialized = db
        .materialized_views()
        .find(|view| view.view_name() == "mv")
        .expect("materialized view is declared");
    assert_eq!(
        db.materialized_view_metadata(materialized).and_then(|metadata| metadata.owner()),
        Some("r")
    );
}

#[test]
fn other_engines_leave_owners_unnamed() {
    let db = ParserDB::<MySqlDialect>::parse("SET ROLE r; CREATE TABLE t (id INT);")
        .expect("schema parses");

    assert_eq!(table(&db, "t").owner(&db), Ok(None));
}

#[test]
fn table_defaults_reach_tables_views_and_their_owner() {
    let db = parse(
        "CREATE ROLE anon; CREATE ROLE r; CREATE ROLE svc;
         ALTER DEFAULT PRIVILEGES FOR ROLE r GRANT SELECT, INSERT ON TABLES TO anon;
         ALTER DEFAULT PRIVILEGES FOR ROLE r GRANT ALL ON TABLES TO svc WITH GRANT OPTION;
         ALTER DEFAULT PRIVILEGES FOR ROLE r REVOKE TRUNCATE, DELETE ON TABLES FROM r;
         CREATE TABLE before (id INT);
         SET ROLE r;
         CREATE TABLE t (id INT);
         CREATE TABLE revoked (id INT);
         REVOKE INSERT ON revoked FROM anon;
         CREATE VIEW v AS SELECT 1 AS x;
         CREATE MATERIALIZED VIEW mv AS SELECT 1 AS x;",
    )
    .expect("schema parses");
    let anon = role(&db, "anon");
    let r = role(&db, "r");
    let t = table(&db, "t");

    let held = t.privileges(anon, &db).expect("table is held");
    assert!(held.select.on_table());
    assert!(held.insert.on_table());
    assert!(!held.delete);
    let held = t.privileges(r, &db).expect("table is held");
    assert!(!held.delete);
    assert!(held.update.on_table());
    assert!(
        !t.owner_privileges(&db)
            .expect("table is held")
            .any(|held| matches!(held, Action::Truncate))
    );
    assert_eq!(
        table(&db, "before").privileges(anon, &db).map(|held| held.select.on_table()),
        Ok(false)
    );
    let held = table(&db, "revoked").privileges(anon, &db).expect("table is held");
    assert!(held.select.on_table());
    assert!(!held.insert.on_table());
    assert_eq!(relation_privileges(&db, "v", "anon"), ["INSERT", "SELECT"]);
    assert_eq!(relation_privileges(&db, "mv", "anon"), ["INSERT", "SELECT"]);
    assert!(db.table_grants().any(|grant| {
        grant.with_grant_option()
            && grant.applies_to_role(role(&db, "svc"))
            && grant.tables(&db).any(|granted| granted.table_name() == "t")
    }));
}

#[test]
fn table_defaults_grant_and_revoke_maintain() {
    let db = parse(
        "CREATE ROLE anon; CREATE ROLE r; CREATE ROLE svc;
         ALTER DEFAULT PRIVILEGES FOR ROLE r GRANT MAINTAIN ON TABLES TO anon;
         ALTER DEFAULT PRIVILEGES FOR ROLE r GRANT ALL ON TABLES TO svc;
         ALTER DEFAULT PRIVILEGES FOR ROLE r REVOKE MAINTAIN ON TABLES FROM r;
         SET ROLE r;
         CREATE TABLE t (id INT);",
    )
    .expect("schema parses");
    let t = table(&db, "t");

    // {r=arwdDxt/r,anon=m/r,svc=arwdDxtm/r}
    assert_eq!(relation_privileges(&db, "t", "anon"), ["MAINTAIN"]);
    assert!(t.privileges(role(&db, "svc"), &db).expect("table is held").maintain);
    assert!(!t.privileges(role(&db, "r"), &db).expect("table is held").maintain);
    assert!(t.privileges(role(&db, "r"), &db).expect("table is held").trigger);
}

#[test]
fn sequence_defaults_reach_declared_and_serial_sequences() {
    let db = parse(
        "CREATE ROLE anon; CREATE ROLE r;
         ALTER DEFAULT PRIVILEGES FOR ROLE r GRANT USAGE ON SEQUENCES TO anon;
         SET ROLE r;
         CREATE SEQUENCE s;
         CREATE TABLE t (id SERIAL);",
    )
    .expect("schema parses");

    assert_eq!(relation_privileges(&db, "s", "anon"), ["USAGE"]);
    assert_eq!(relation_privileges(&db, "t_id_seq", "anon"), ["USAGE"]);
    assert_eq!(relation_privileges(&db, "t", "anon"), Vec::<String>::new());
}

#[test]
fn schema_defaults_reach_schemas_of_their_owner() {
    let db = parse(
        "CREATE ROLE anon; CREATE ROLE r;
         ALTER DEFAULT PRIVILEGES FOR ROLE r GRANT USAGE ON SCHEMAS TO anon;
         CREATE SCHEMA unnamed;
         CREATE SCHEMA authorized AUTHORIZATION r;
         SET ROLE r;
         CREATE SCHEMA created;",
    )
    .expect("schema parses");

    assert_eq!(schema_privileges(&db, "unnamed", "anon"), Vec::<String>::new());
    assert_eq!(schema_privileges(&db, "authorized", "anon"), ["USAGE"]);
    assert_eq!(schema_privileges(&db, "created", "anon"), ["USAGE"]);
}

#[test]
fn postgresql_refusals_are_kept() {
    for (sql, expected) in [
        (
            "ALTER DEFAULT PRIVILEGES IN SCHEMA nosuch GRANT SELECT ON TABLES TO PUBLIC;",
            "SchemaNotFoundForDefaultPrivileges",
        ),
        (
            "ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT USAGE ON SCHEMAS TO PUBLIC;",
            "DefaultPrivilegesInSchema",
        ),
        (
            "ALTER DEFAULT PRIVILEGES IN SCHEMA public.nested GRANT SELECT ON TABLES TO PUBLIC;",
            "QualifiedDefaultPrivilegesSchema",
        ),
        (
            "ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT ON LARGE OBJECTS TO PUBLIC;",
            "DefaultPrivilegesInSchema",
        ),
        ("ALTER DEFAULT PRIVILEGES GRANT EXECUTE ON TYPES TO PUBLIC;", "InvalidDefaultPrivilege"),
        (
            "ALTER DEFAULT PRIVILEGES GRANT USAGE ON LARGE OBJECTS TO PUBLIC;",
            "InvalidDefaultPrivilege",
        ),
        ("ALTER DEFAULT PRIVILEGES GRANT EXECUTE ON TABLES TO PUBLIC;", "InvalidDefaultPrivilege"),
        (
            "ALTER DEFAULT PRIVILEGES GRANT MAINTAIN ON SEQUENCES TO PUBLIC;",
            "InvalidDefaultPrivilege",
        ),
        (
            "ALTER DEFAULT PRIVILEGES GRANT SELECT ON FUNCTIONS TO PUBLIC;",
            "InvalidDefaultPrivilege",
        ),
        (
            "ALTER DEFAULT PRIVILEGES FOR ROLE nosuch GRANT SELECT ON TABLES TO PUBLIC;",
            "RoleNotFoundForGrant",
        ),
        ("ALTER DEFAULT PRIVILEGES GRANT SELECT ON TABLES TO nosuch;", "RoleNotFoundForGrant"),
        ("SET ROLE nosuch;", "RoleNotFoundForSession"),
        ("SET SESSION AUTHORIZATION nosuch;", "RoleNotFoundForSession"),
        ("CREATE ROLE r; SET role = 'NONE';", "RoleNotFoundForSession"),
        ("CREATE ROLE r; SET role = 1;", "RoleNotFoundForSession"),
        ("CREATE ROLE r; SET role = r, r;", "MultipleSessionRoles"),
        ("CREATE ROLE r; SET session_authorization = 1 + 1;", "InvalidSessionRole"),
        (
            "CREATE ROLE anon;
             ALTER DEFAULT PRIVILEGES GRANT USAGE ON TYPES TO anon;
             DROP ROLE anon;",
            "RoleReferenced",
        ),
        (
            "CREATE ROLE anon;
             ALTER DEFAULT PRIVILEGES GRANT SELECT ON LARGE OBJECTS TO anon;
             DROP ROLE anon;",
            "RoleReferenced",
        ),
        (
            "CREATE ROLE r; CREATE ROLE anon;
             ALTER DEFAULT PRIVILEGES FOR ROLE r GRANT SELECT ON TABLES TO anon;
             DROP ROLE anon;",
            "RoleReferenced",
        ),
        (
            "CREATE ROLE r;
             ALTER DEFAULT PRIVILEGES FOR ROLE r GRANT SELECT ON TABLES TO PUBLIC;
             DROP ROLE r;",
            "RoleReferenced",
        ),
        ("CREATE ROLE r; SET ROLE r; DROP ROLE r;", "RoleInUseBySession"),
        (
            "CREATE ROLE r; SET SESSION AUTHORIZATION r; ALTER ROLE r RENAME TO s;",
            "RoleInUseBySession",
        ),
    ] {
        let error = parse(sql).expect_err(sql);
        assert!(format!("{error:?}").starts_with(expected), "{sql}: {error:?}");
    }
}

#[test]
fn the_open_world_lets_undeclared_roles_through() {
    let db = open_world(
        "ALTER DEFAULT PRIVILEGES FOR ROLE r REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
         SET ROLE r;
         CREATE FUNCTION f() RETURNS INT LANGUAGE sql AS 'SELECT 1';",
    )
    .expect("schema parses");

    assert!(!executable_by_public(&db, "f"));
    assert_eq!(function_owner(&db, "f"), Some("r"));
}

#[test]
fn a_default_restored_to_the_builtin_one_changes_nothing() {
    let db = parse(
        "CREATE ROLE anon;
         ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
         ALTER DEFAULT PRIVILEGES GRANT EXECUTE ON FUNCTIONS TO PUBLIC;
         CREATE FUNCTION f() RETURNS INT LANGUAGE sql AS 'SELECT 1';",
    )
    .expect("schema parses");

    assert!(executable_by_public(&db, "f"));
}

fn parse_as(role: &str, sql: &str) -> Result<ParserDB<PostgreSqlDialect>, Error> {
    ParseOptions::default().with_session_role(role).parse::<PostgreSqlDialect>(sql)
}

/// Supabase applies migrations as `postgres` and writes its defaults `FOR ROLE
/// postgres`, which reach what `postgres` creates and nothing another role
/// creates.
#[test]
fn a_parse_time_role_creates_objects_and_matches_its_defaults() {
    let db = parse_as(
        "postgres",
        "CREATE ROLE postgres; CREATE ROLE anon; CREATE ROLE other;
         ALTER DEFAULT PRIVILEGES FOR ROLE postgres IN SCHEMA public
             GRANT EXECUTE ON FUNCTIONS TO anon;
         ALTER DEFAULT PRIVILEGES FOR ROLE postgres REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
         CREATE FUNCTION public.by_postgres() RETURNS INT LANGUAGE sql AS 'SELECT 1';
         SET ROLE other;
         CREATE FUNCTION public.by_other() RETURNS INT LANGUAGE sql AS 'SELECT 1';
         RESET ROLE;
         SET SESSION AUTHORIZATION other;
         RESET SESSION AUTHORIZATION;
         CREATE FUNCTION public.after_reset() RETURNS INT LANGUAGE sql AS 'SELECT 1';",
    )
    .expect("schema parses");

    for (name, owner, public) in [
        ("by_postgres", "postgres", false),
        ("by_other", "other", true),
        ("after_reset", "postgres", false),
    ] {
        assert_eq!(function_owner(&db, name), Some(owner), "{name}");
        assert_eq!(executable_by_public(&db, name), public, "{name}");
        assert!(can_execute(&db, name, "anon"), "{name}");
    }
}

#[test]
fn a_default_without_for_role_belongs_to_the_parse_time_role() {
    let db = parse_as(
        "postgres",
        "CREATE ROLE postgres; CREATE ROLE other;
         ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
         CREATE TABLE t (id INT);
         CREATE FUNCTION mine() RETURNS INT LANGUAGE sql AS 'SELECT 1';
         SET ROLE other;
         CREATE FUNCTION theirs() RETURNS INT LANGUAGE sql AS 'SELECT 1';",
    )
    .expect("schema parses");

    assert_eq!(table(&db, "t").owner(&db), Ok(Some("postgres")));
    assert!(!executable_by_public(&db, "mine"));
    assert!(executable_by_public(&db, "theirs"));
}

#[test]
fn the_parse_time_role_cannot_be_dropped_or_renamed() {
    for sql in [
        "CREATE ROLE postgres; DROP ROLE postgres;",
        "CREATE ROLE postgres; ALTER ROLE postgres RENAME TO admin;",
    ] {
        let error = parse_as("postgres", sql).expect_err(sql);
        assert!(matches!(error, Error::RoleInUseBySession { .. }), "{sql}: {error:?}");
    }
}

/// A schema's default widens the global one for the same grantee rather than
/// standing beside it.
#[test]
fn a_per_schema_grant_option_widens_the_global_grant() {
    let db = parse(
        "CREATE ROLE anon; CREATE SCHEMA s;
         ALTER DEFAULT PRIVILEGES GRANT EXECUTE ON FUNCTIONS TO anon;
         ALTER DEFAULT PRIVILEGES IN SCHEMA s GRANT EXECUTE ON FUNCTIONS TO anon WITH GRANT OPTION;
         ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
         CREATE FUNCTION public.outside() RETURNS INT LANGUAGE sql AS 'SELECT 1';
         CREATE FUNCTION s.inside() RETURNS INT LANGUAGE sql AS 'SELECT 1';",
    )
    .expect("schema parses");
    let anon = role(&db, "anon");

    assert!(can_execute(&db, "outside", "anon"));
    assert!(can_execute(&db, "s.inside", "anon"));
    assert_eq!(function(&db, "outside").can_grant_execute(anon, &db), Ok(false));
    assert_eq!(function(&db, "s.inside").can_grant_execute(anon, &db), Ok(true));
}

/// Grants to one grantee accumulate, and a grant to `PUBLIC` reaches every
/// role.
#[test]
fn table_grants_accumulate_per_grantee() {
    let db = parse(
        "CREATE ROLE anon; CREATE ROLE other;
         ALTER DEFAULT PRIVILEGES GRANT SELECT ON TABLES TO anon;
         ALTER DEFAULT PRIVILEGES GRANT INSERT ON TABLES TO anon WITH GRANT OPTION;
         ALTER DEFAULT PRIVILEGES GRANT UPDATE ON TABLES TO PUBLIC;
         CREATE TABLE t (id INT);",
    )
    .expect("schema parses");
    let t = table(&db, "t");

    assert_eq!(relation_privileges(&db, "t", "anon"), ["INSERT", "SELECT", "UPDATE"]);
    let held = t.privileges(role(&db, "other"), &db).expect("table is held");
    assert!(held.update.on_table());
    assert!(!held.select.on_table());
}

/// Revoking what a grantee never held leaves no default behind, so nothing
/// keeps the grantee from being dropped.
#[test]
fn revoking_from_a_grantee_holding_nothing_records_nothing() {
    let db = parse(
        "CREATE ROLE anon;
         ALTER DEFAULT PRIVILEGES REVOKE SELECT ON TABLES FROM anon;
         DROP ROLE anon;
         CREATE TABLE t (id INT);",
    )
    .expect("schema parses");

    assert_eq!(db.table_grants().count(), 0);
}

#[test]
fn a_default_follows_its_renamed_role() {
    let db = parse(
        "CREATE ROLE r;
         ALTER DEFAULT PRIVILEGES FOR ROLE r REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
         ALTER ROLE r RENAME TO renamed;
         SET ROLE renamed;
         CREATE FUNCTION f() RETURNS INT LANGUAGE sql AS 'SELECT 1';",
    )
    .expect("schema parses");

    assert!(!executable_by_public(&db, "f"));
}

/// `SESSION_USER` names the session role, which `SET ROLE` leaves in place.
#[test]
fn session_user_names_the_session_role() {
    let db = parse(
        "CREATE ROLE r; CREATE ROLE other;
         SET SESSION AUTHORIZATION other;
         SET ROLE r;
         ALTER DEFAULT PRIVILEGES GRANT EXECUTE ON FUNCTIONS TO SESSION_USER;
         ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
         CREATE FUNCTION f() RETURNS INT LANGUAGE sql AS 'SELECT 1';",
    )
    .expect("schema parses");

    assert!(can_execute(&db, "f", "other"));
    assert_eq!(function_owner(&db, "f"), Some("r"));
}

/// `CURRENT_USER` naming the role the default belongs to is its owner entry.
#[test]
fn current_user_naming_the_default_role_is_the_owner() {
    let db = parse(
        "CREATE ROLE r;
         SET ROLE r;
         ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM CURRENT_USER;
         CREATE FUNCTION f() RETURNS INT LANGUAGE sql AS 'SELECT 1';
         REVOKE EXECUTE ON FUNCTION f() FROM PUBLIC;",
    )
    .expect("schema parses");

    assert!(!can_execute(&db, "f", "r"));
}

#[test]
fn revoking_only_the_grant_option_keeps_the_privilege() {
    let db = parse(
        "CREATE ROLE anon;
         ALTER DEFAULT PRIVILEGES GRANT EXECUTE ON FUNCTIONS TO anon WITH GRANT OPTION;
         ALTER DEFAULT PRIVILEGES REVOKE GRANT OPTION FOR EXECUTE ON FUNCTIONS FROM anon;
         ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
         CREATE FUNCTION f() RETURNS INT LANGUAGE sql AS 'SELECT 1';",
    )
    .expect("schema parses");

    assert!(can_execute(&db, "f", "anon"));
    assert_eq!(function(&db, "f").can_grant_execute(role(&db, "anon"), &db), Ok(false));
}

/// A default revoking everything leaves an empty list, which PostgreSQL
/// stores as no list at all, so the object takes the built-in privileges.
#[test]
fn a_default_revoking_everything_falls_back_to_the_builtin_privileges() {
    let db = parse(
        "CREATE ROLE r;
         ALTER DEFAULT PRIVILEGES FOR ROLE r REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC, r;
         ALTER DEFAULT PRIVILEGES FOR ROLE r REVOKE ALL ON TABLES FROM r;
         SET ROLE r;
         CREATE FUNCTION f() RETURNS INT LANGUAGE sql AS 'SELECT 1';
         CREATE TABLE t (id INT);",
    )
    .expect("schema parses");

    assert!(executable_by_public(&db, "f"));
    assert_eq!(next_function_public(&db, Some("r"), "public"), Some(true));
    assert!(can_execute(&db, "f", "r"));
    assert_eq!(table(&db, "t").privileges(role(&db, "r"), &db).map(|held| held.delete), Ok(true));
}

/// An empty global default still gives way to a schema's, which then stands
/// alone.
#[test]
fn an_empty_global_default_leaves_the_schema_default_alone() {
    let db = parse(
        "CREATE ROLE r; CREATE ROLE reader;
         ALTER DEFAULT PRIVILEGES FOR ROLE r REVOKE ALL ON TABLES FROM r;
         ALTER DEFAULT PRIVILEGES FOR ROLE r IN SCHEMA public GRANT SELECT ON TABLES TO reader;
         SET ROLE r;
         CREATE TABLE t (id INT);",
    )
    .expect("schema parses");
    let t = table(&db, "t");

    assert_eq!(t.privileges(role(&db, "reader"), &db).map(|held| held.select.on_table()), Ok(true));
    assert_eq!(t.privileges(role(&db, "r"), &db).map(|held| held.select.on_table()), Ok(false));
}

/// Whether `PUBLIC` holds `EXECUTE` on the next function `owner` creates in
/// `schema`.
fn next_function_public<D: ParserDialect>(
    db: &ParserDB<D>,
    owner: Option<&str>,
    schema: &str,
) -> Option<bool> {
    db.new_function_executable_by_public(owner, schema)
}

/// The defaults a function created now would start with are readable without
/// creating one, the global row replacing the built-in `PUBLIC EXECUTE` and a
/// schema row only adding to it.
#[test]
fn the_next_function_reads_the_recorded_defaults() {
    let builtin = parse("CREATE SCHEMA s;").expect("schema parses");
    assert_eq!(next_function_public(&builtin, None, "public"), Some(true));
    assert_eq!(next_function_public(&builtin, None, "s"), Some(true));

    let revoked = parse(
        "CREATE SCHEMA s;
         ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;",
    )
    .expect("schema parses");
    assert_eq!(next_function_public(&revoked, None, "public"), Some(false));
    assert_eq!(next_function_public(&revoked, None, "s"), Some(false));

    let schema_only = parse(
        "CREATE SCHEMA s;
         ALTER DEFAULT PRIVILEGES IN SCHEMA s REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;",
    )
    .expect("schema parses");
    assert_eq!(next_function_public(&schema_only, None, "s"), Some(true));

    let schema_grant = parse(
        "CREATE SCHEMA s;
         ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
         ALTER DEFAULT PRIVILEGES IN SCHEMA s GRANT EXECUTE ON FUNCTIONS TO PUBLIC;",
    )
    .expect("schema parses");
    assert_eq!(next_function_public(&schema_grant, None, "public"), Some(false));
    assert_eq!(next_function_public(&schema_grant, None, "s"), Some(true));
}

/// A default belongs to the role creating the function, named as
/// [`FunctionLike::owner`] names it, and a schema by the name PostgreSQL
/// stores.
#[test]
fn the_next_function_reads_the_defaults_of_its_creating_role_and_schema() {
    let db = parse(
        "CREATE ROLE App_Owner; CREATE SCHEMA Api; CREATE SCHEMA \"Kept\";
         ALTER DEFAULT PRIVILEGES FOR ROLE app_owner REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
         ALTER DEFAULT PRIVILEGES FOR ROLE app_owner IN SCHEMA \"Kept\"
             GRANT EXECUTE ON FUNCTIONS TO PUBLIC;
         SET ROLE app_owner;
         CREATE FUNCTION api.f() RETURNS INT LANGUAGE sql AS 'SELECT 1';",
    )
    .expect("schema parses");
    let owner = function_owner(&db, "api.f");

    assert_eq!(owner, Some("app_owner"));
    assert_eq!(next_function_public(&db, owner, "api"), Some(executable_by_public(&db, "api.f")));
    assert_eq!(next_function_public(&db, owner, "api"), Some(false));
    assert_eq!(next_function_public(&db, owner, "Kept"), Some(true));
    assert_eq!(next_function_public(&db, owner, "kept"), Some(false));
    assert_eq!(next_function_public(&db, None, "api"), Some(true));
}

/// The standing defaults the parse recorded.
fn standing<D: ParserDialect>(db: &ParserDB<D>) -> Vec<DefaultPrivilege<'_>> {
    db.default_privileges().expect("the parser records defaults").collect()
}

/// The one standing default the parse recorded.
fn only_standing<D: ParserDialect>(db: &ParserDB<D>) -> DefaultPrivilege<'_> {
    let [entry] = <[_; 1]>::try_from(standing(db)).expect("one standing default");
    entry
}

/// What `grantee` holds in `entry`, each privilege spelled as PostgreSQL prints
/// it, beside the privileges it holds with grant option.
fn held(entry: &DefaultPrivilege<'_>, grantee: &DefaultGrantee<'_>) -> Option<[Vec<String>; 2]> {
    let grant = entry.grant_to(grantee)?;
    let spelled = |actions: &[Action]| {
        let mut spelled: Vec<String> = actions.iter().map(ToString::to_string).collect();
        spelled.sort();
        spelled
    };
    Some([spelled(grant.privileges()), spelled(grant.grantable())])
}

/// A default limited to a schema lists only what it adds, under the role the
/// input never names, and a revoke taking it back leaves nothing standing.
#[test]
fn a_schema_default_lists_what_it_adds_until_revoked() {
    let granted = "CREATE SCHEMA api;
         ALTER DEFAULT PRIVILEGES IN SCHEMA api GRANT SELECT, INSERT ON TABLES TO PUBLIC;";
    let db = parse(granted).expect("schema parses");
    let entry = &only_standing(&db);

    assert_eq!(entry.role(), None);
    assert_eq!(entry.kind(), DefaultPrivilegeKind::Tables);
    assert_eq!(entry.schema(), Some("api"));
    assert_eq!(entry.grants().len(), 1);
    assert_eq!(
        held(entry, &DefaultGrantee::Public),
        Some([vec![String::from("INSERT"), String::from("SELECT")], Vec::new()])
    );

    let revoked = parse(&format!(
        "{granted}
         ALTER DEFAULT PRIVILEGES IN SCHEMA api REVOKE SELECT, INSERT ON TABLES FROM PUBLIC;"
    ))
    .expect("schema parses");
    assert_eq!(standing(&revoked), []);
}

/// A global default starts from the built-in one, so it lists the owner's
/// privileges beside what it grants, under the role `FOR ROLE` or `SET ROLE`
/// names.
#[test]
fn a_global_default_lists_the_owner_under_its_creating_role() {
    let for_role = parse(
        "CREATE ROLE migrator;
         ALTER DEFAULT PRIVILEGES FOR ROLE migrator GRANT USAGE ON SEQUENCES TO PUBLIC;",
    )
    .expect("schema parses");
    let entry = &only_standing(&for_role);
    assert_eq!(entry.role(), Some("migrator"));
    assert_eq!(entry.kind(), DefaultPrivilegeKind::Sequences);
    assert_eq!(entry.schema(), None);
    assert_eq!(
        held(entry, &DefaultGrantee::Public),
        Some([vec![String::from("USAGE")], Vec::new()])
    );
    assert_eq!(
        held(entry, &DefaultGrantee::Owner),
        Some([
            vec![String::from("SELECT"), String::from("UPDATE"), String::from("USAGE")],
            Vec::new()
        ])
    );

    let set_role = parse(
        "CREATE ROLE migrator;
         SET ROLE migrator;
         ALTER DEFAULT PRIVILEGES GRANT SELECT ON TABLES TO PUBLIC;",
    )
    .expect("schema parses");
    let entry = &only_standing(&set_role);
    assert_eq!(entry.role(), Some("migrator"));
    assert_eq!(
        held(entry, &DefaultGrantee::Public),
        Some([vec![String::from("SELECT")], Vec::new()])
    );
}

/// Revoking the built-in `PUBLIC EXECUTE` leaves a global default holding only
/// the owner's.
#[test]
fn a_revoked_builtin_grant_lists_the_owner_alone() {
    let db = parse("ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;")
        .expect("schema parses");
    let entry = &only_standing(&db);

    assert_eq!(entry.kind(), DefaultPrivilegeKind::Functions);
    assert_eq!(entry.schema(), None);
    assert_eq!(held(entry, &DefaultGrantee::Public), None);
    assert_eq!(
        held(entry, &DefaultGrantee::Owner),
        Some([vec![String::from("EXECUTE")], Vec::new()])
    );
}

/// A default names its schema and grantees by the names PostgreSQL stores, and
/// keeps the privileges a grantee may grant on.
#[test]
fn a_default_names_stored_identifiers_and_grant_options() {
    let db = parse(
        "CREATE ROLE Reader; CREATE SCHEMA \"Api\";
         ALTER DEFAULT PRIVILEGES IN SCHEMA \"Api\"
             GRANT SELECT ON TABLES TO Reader WITH GRANT OPTION;
         ALTER DEFAULT PRIVILEGES IN SCHEMA \"Api\" GRANT UPDATE ON TABLES TO reader;",
    )
    .expect("schema parses");
    let entry = &only_standing(&db);

    assert_eq!(entry.schema(), Some("Api"));
    assert_eq!(
        held(entry, &DefaultGrantee::Role("reader".into())),
        Some([vec![String::from("SELECT"), String::from("UPDATE")], vec![String::from("SELECT")]])
    );
}

/// A grantee naming no plain role, such as MySQL's `'user'@'host'`, is listed
/// as written.
#[test]
fn a_grantee_naming_no_plain_role_is_listed_as_written() {
    let db = ParseOptions::default()
        .with_access_resolution(AccessResolution::OpenWorld)
        .parse::<MySqlDialect>(
            "ALTER DEFAULT PRIVILEGES GRANT SELECT ON TABLES TO 'app'@'localhost';",
        )
        .expect("schema parses");
    let entry = &only_standing(&db);

    assert_eq!(
        held(entry, &DefaultGrantee::Role("'app'@'localhost'".into())),
        Some([vec![String::from("SELECT")], Vec::new()])
    );
}

#[test]
fn default_privileges_cannot_name_columns() {
    let mut failures = Vec::new();
    for action in ["SELECT", "INSERT", "UPDATE", "REFERENCES"] {
        for (operation, preposition) in [("GRANT", "TO"), ("REVOKE", "FROM")] {
            let sql = format!(
                "ALTER DEFAULT PRIVILEGES {operation} {action} (id) ON TABLES {preposition} PUBLIC;"
            );
            match parse(&sql).err().and_then(|error| error.postgres_error()) {
                Some(error)
                    if error.sqlstate().to_string() == "0LP01"
                        && error.message() == "default privileges cannot be set for columns" => {}
                result => failures.push(format!("{sql} {result:?}")),
            }
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

#[test]
fn missing_grantee_precedes_default_column_privileges() {
    for (operation, preposition) in [("GRANT", "TO"), ("REVOKE", "FROM")] {
        let error = parse(&format!(
            "ALTER DEFAULT PRIVILEGES {operation} SELECT (id) ON TABLES {preposition} missing_role;"
        ))
        .expect_err("grantee must exist")
        .postgres_error()
        .expect("PostgreSQL diagnostic");
        assert_eq!(error.sqlstate().to_string(), "42704");
        assert_eq!(error.message(), "role \"missing_role\" does not exist");
    }
}

/// An open world takes an undeclared grantee on trust and still refuses
/// the columns.
#[test]
fn open_world_still_refuses_default_column_privileges() {
    let refused =
        open_world("ALTER DEFAULT PRIVILEGES GRANT SELECT (id) ON TABLES TO undeclared_role;");
    assert!(matches!(refused, Err(Error::DefaultPrivilegesForColumns)), "{refused:?}");
}
