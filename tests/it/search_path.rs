//! Tests that `SET search_path` decides where an unqualified name looks, and
//! where one a statement creates lands.
//!
//! PostgreSQL lets a schema put a schema on the path once and then drop the
//! prefix for the rest of the file. Every statement naming a table has to agree
//! about that, since a schema is read top to bottom and a trigger, a grant, an
//! index, a foreign key and a policy all resolve the same bare name. Before
//! this, the statement was discarded and four of those five refused a schema a
//! real server accepts.
//!
//! Reading a bare name and writing one have to agree too. A bundle that sets
//! the path and then creates unqualified is ordinary, and recording those
//! tables in no schema puts every one of them where nothing can find it, while
//! answering for a table the server never created.
#![allow(clippy::expect_used)]

use sql_traits::{
    errors::{Error, LookupError, ObjectKind},
    prelude::*,
};
use sqlparser::{ast::Statement, dialect::PostgreSqlDialect, parser::Parser};

use crate::support::table_lookup::trigger_table;

const ON_THE_PATH: &str = "CREATE SCHEMA app;
     SET search_path TO app;
     CREATE TABLE app.docs (id INT PRIMARY KEY);
     CREATE FUNCTION app.touch() RETURNS TRIGGER AS $$ BEGIN END; $$ LANGUAGE plpgsql;
     CREATE POLICY p ON docs USING (true);
     CREATE TRIGGER t AFTER INSERT ON docs FOR EACH ROW EXECUTE FUNCTION app.touch();
     CREATE ROLE r;
     GRANT SELECT ON docs TO r;
     CREATE INDEX i ON docs (id);
     CREATE TABLE app.child (d INT REFERENCES docs(id));
";

fn parse(sql: &str) -> ParserDB {
    ParserDB::parse(&PostgreSqlDialect {}, sql).expect("schema builds")
}

/// The whole shape, accepted by a real PostgreSQL 16 and now by this crate.
#[test]
fn every_statement_kind_resolves_through_the_path() {
    let db = parse(ON_THE_PATH);

    let policy = db.policies().next().expect("the policy exists");
    assert_eq!(policy.table(&db).expect("resolves").table_schema(), Some("app"));

    let trigger = db.triggers().next().expect("the trigger exists");
    assert_eq!(trigger_table(trigger, &db).table_schema(), Some("app"));

    let grant = db.table_grants().next().expect("the grant exists");
    assert_eq!(grant.tables(&db).count(), 1);

    let index = db.indexes().next().expect("the index exists");
    assert_eq!(TableIndexLike::table(index, &db).table_schema(), Some("app"));

    let child = db
        .table_by_target(
            TargetName::new("child", false).with_schema("app", false),
            IdentifierCase::AsWritten,
        )
        .expect("unambiguous lookup")
        .expect("the child exists");
    let foreign_key =
        child.foreign_keys(&db).expect("child is in this database").next().expect("one key");
    assert_eq!(foreign_key.referenced_table(&db).expect("resolves").table_schema(), Some("app"));
}

/// Without the statement, the same names reach nothing and the read refuses at
/// the first of them.
#[test]
fn the_same_schema_without_the_statement_is_refused() {
    let without = ON_THE_PATH.replace("SET search_path TO app;", "");
    assert!(ParserDB::parse(&PostgreSqlDialect {}, &without).is_err());
}

#[test]
fn the_default_path_is_public_alone() {
    let db = parse("CREATE TABLE docs (id INT);");
    let path: Vec<_> = db.search_path().collect();
    assert_eq!(path, [("public", false)]);
}

/// `SET` replaces the path rather than extending it, so `public` stops being
/// reachable unless it is listed. Verified against a real server.
#[test]
fn setting_the_path_replaces_it() {
    let replaced = ParserDB::parse(
        &PostgreSqlDialect {},
        "CREATE SCHEMA app;
         CREATE TABLE public.pub (id INT PRIMARY KEY);
         SET search_path TO app;
         CREATE TABLE app.c (p INT REFERENCES pub(id));",
    );
    assert!(
        matches!(replaced, Err(Error::ReferencedTableNotFoundForForeignKey { .. })),
        "public left the path, got {replaced:?}"
    );

    let listed = parse(
        "CREATE SCHEMA app;
         CREATE TABLE public.pub (id INT PRIMARY KEY);
         SET search_path TO app, public;
         CREATE TABLE app.c (p INT REFERENCES pub(id));",
    );
    let path: Vec<_> = listed.search_path().collect();
    assert_eq!(path, [("app", false), ("public", false)]);
}

#[test]
fn the_path_is_walked_in_order() {
    let db = parse(
        "CREATE SCHEMA a;
         CREATE SCHEMA b;
         CREATE TABLE a.docs (id INT PRIMARY KEY);
         CREATE TABLE b.docs (id INT PRIMARY KEY);
         SET search_path TO b, a;
         CREATE TABLE b.child (d INT REFERENCES docs(id));",
    );
    let child = db
        .table_by_target(
            TargetName::new("child", false).with_schema("b", false),
            IdentifierCase::AsWritten,
        )
        .expect("unambiguous lookup")
        .expect("the child exists");
    let foreign_key =
        child.foreign_keys(&db).expect("child is in this database").next().expect("one key");

    assert_eq!(
        foreign_key.referenced_table(&db).expect("resolves").table_schema(),
        Some("b"),
        "the first entry on the path wins"
    );
}

#[test]
fn a_written_default_schema_is_not_shadowed_by_an_earlier_entry() {
    let db = parse(
        "CREATE SCHEMA app;
         CREATE TABLE docs (id INT PRIMARY KEY);
         CREATE TABLE app.docs (id INT);
         SET search_path TO app, public;
         CREATE INDEX i ON public.docs (id);
         CREATE TABLE app.child (d INT REFERENCES public.docs (id));",
    );
    let index = db.indexes().next().expect("one index");
    assert_eq!(TableIndexLike::table(index, &db).table_schema(), None);
}

#[test]
fn a_rebuild_keeps_a_key_on_the_table_it_bound_under_another_path() {
    let db = parse(
        "CREATE TABLE p (id INT PRIMARY KEY);
         CREATE TABLE c (id INT REFERENCES p (id));
         CREATE SCHEMA app;
         CREATE TABLE app.p (id INT);
         SET search_path TO app, public;
         ALTER TABLE public.c ADD COLUMN z INT;",
    );
    let host = db
        .table_by_target(TargetName::new("c", false), IdentifierCase::AsWritten)
        .expect("unambiguous lookup")
        .expect("c exists");
    let key = host.foreign_keys(&db).expect("in this database").next().expect("one key");
    assert_eq!(key.referenced_table(&db).expect("resolves").table_schema(), None);
}

#[test]
fn an_added_key_is_refused_for_a_target_off_the_path_before_its_columns() {
    let refused = ParserDB::parse(
        &PostgreSqlDialect {},
        "CREATE TABLE p (id INT PRIMARY KEY);
         CREATE TABLE c (id INT);
         CREATE SCHEMA app;
         SET search_path TO app;
         ALTER TABLE public.c ADD FOREIGN KEY (absent) REFERENCES p (id);",
    );
    assert!(
        matches!(refused, Err(Error::ReferencedTableNotFoundForForeignKey { .. })),
        "{refused:?}"
    );
}

#[test]
fn resetting_returns_to_the_default() {
    for tail in ["RESET search_path;", "SET search_path TO DEFAULT;", "RESET ALL;"] {
        let db = parse(&format!("CREATE SCHEMA app; SET search_path TO app; {tail}"));
        let path: Vec<_> = db.search_path().collect();
        assert_eq!(path, [("public", false)], "after {tail}");
    }
}

/// A custom setting whose last part is `search_path` is a different setting.
#[test]
fn a_qualified_setting_leaves_the_path_alone() {
    let db = parse("CREATE SCHEMA app; SET search_path TO app; SET myext.search_path = other;");
    let path: Vec<_> = db.search_path().collect();
    assert_eq!(path, [("app", false)]);
}

/// A bare entry folds, while a string entry names its schema spelled exactly,
/// as a quoted identifier would.
#[test]
fn an_entry_may_be_written_bare_or_quoted_as_a_string() {
    for statement in
        ["SET search_path TO app;", "SET search_path = app;", "SET LOCAL search_path TO app;"]
    {
        let db = parse(&format!("CREATE SCHEMA app; {statement}"));
        let path: Vec<_> = db.search_path().collect();
        assert_eq!(path, [("app", false)], "after {statement}");
    }

    let db = parse("CREATE SCHEMA app; SET search_path TO 'app';");
    let path: Vec<_> = db.search_path().collect();
    assert_eq!(path, [("app", true)]);
}

/// PostgreSQL reaches only `"App"` through `'App'`, never the folded `app`.
#[test]
fn a_string_entry_does_not_fold() {
    let db = parse(
        "CREATE SCHEMA \"App\"; CREATE TABLE \"App\".exact (id INT);
         CREATE SCHEMA app; CREATE TABLE app.folded (id INT);
         SET search_path = 'App';",
    );
    let reaches = |name| {
        db.resolve_target_table(TargetName::new(name, false), IdentifierCase::AsWritten)
            .expect("unambiguous lookup")
            .is_some()
    };
    assert!(reaches("exact"));
    assert!(!reaches("folded"));
}

/// The builder for an empty PostgreSQL database answering `search_path`.
fn builder_on_path(search_path: &[(&str, bool)]) -> ParserDBBuilder {
    let empty = parse("");
    ParserDBBuilder::new("built".to_owned(), *empty.dialect())
        .with_search_path(search_path.iter().map(|&(schema, quoted)| (schema.to_owned(), quoted)))
}

/// A profile loading a live session hands the builder that session's path,
/// which the database answers in order with its quote flags, an empty path
/// included, and keeps when ingestion resumes.
#[test]
fn a_builder_supplies_the_path() {
    for supplied in [&[("Types", true), ("pg_catalog", false)][..], &[("app", false)], &[]] {
        let db: ParserDB = builder_on_path(supplied).into();
        assert_eq!(db.search_path().collect::<Vec<_>>(), supplied);

        let resumed = Parser::parse_sql(&PostgreSqlDialect {}, "CREATE SCHEMA later;")
            .expect("SQL parses")
            .into_iter()
            .try_fold(db.into_ingestor(), ParserDBIngestor::apply_statement)
            .expect("the statement applies")
            .finish();
        assert_eq!(resumed.search_path().collect::<Vec<_>>(), supplied);
    }
}

/// A supplied path decides which of two same-named tables a bare name reaches,
/// the first entry winning and a quoted entry matching its schema exactly.
#[test]
fn a_supplied_path_resolves_a_shadowed_name() {
    let db = Parser::parse_sql(
        &PostgreSqlDialect {},
        "CREATE SCHEMA \"Types\";
         CREATE TABLE \"Types\".docs (id INT);
         CREATE TABLE public.docs (id INT);",
    )
    .expect("SQL parses")
    .into_iter()
    .try_fold(
        ParserDB::from(builder_on_path(&[("Types", true), ("public", false)])).into_ingestor(),
        ParserDBIngestor::apply_statement,
    )
    .expect("the schema builds")
    .finish();

    let docs = db
        .resolve_target_table(TargetName::new("docs", false), IdentifierCase::AsWritten)
        .expect("unambiguous lookup")
        .expect("docs is on the path");
    assert_eq!(docs.table_schema(), Some("Types"));
}

/// Every value PostgreSQL keeps names a schema spelled as it prints the value.
#[test]
fn non_identifier_entries_are_spelled_as_postgresql_prints_them() {
    let db = parse(
        "SET search_path = 007, 0x1F, 0X1f, 0o17, 0B101, 0x_1F, -0x10, 99999999999, 0xFFFFFFFFFF,
             -1, +2, -0, -2147483648, 4.50, 1e3, -4.5, true, false, E'esc', $$dollar$$, U&'uni',
             1_000;",
    );
    let path: Vec<_> = db.search_path().collect();
    assert_eq!(
        path,
        [
            ("7", true),
            ("31", true),
            ("31", true),
            ("15", true),
            ("5", true),
            ("31", true),
            ("-16", true),
            ("99999999999", true),
            ("0xFFFFFFFFFF", true),
            ("-1", true),
            ("2", true),
            ("0", true),
            ("-2147483648", true),
            ("4.50", true),
            ("1e3", true),
            ("-4.5", true),
            ("true", true),
            ("false", true),
            ("esc", true),
            ("dollar", true),
            ("uni", true),
            ("1000", true),
        ]
    );
}

/// A value PostgreSQL rejects with a syntax error refuses the statement.
#[test]
fn an_entry_postgresql_rejects_is_refused() {
    for value in ["a.b", "a + b", "-a", "-'app'", "+true", "N'app'", "B'101'", "X'1F'"] {
        let result =
            ParserDB::parse(&PostgreSqlDialect {}, &format!("SET search_path = app, {value};"));
        assert!(
            matches!(result, Err(Error::IdentifierLookupError(LookupError::InvalidSetting { .. }))),
            "{value}: {result:?}"
        );
    }
}

/// `GenericDialect` reads `0x1F` as a binary string, which names the schema
/// the integer would.
#[test]
fn a_generic_hex_literal_names_its_integer() {
    let db = ParserDB::parse(&sqlparser::dialect::GenericDialect {}, "SET search_path = 0x1F;")
        .expect("schema builds");
    let path: Vec<_> = db.search_path().collect();
    assert_eq!(path, [("31", true)]);
}

/// The whole shape a hand-written schema bundle uses: the path is set once and
/// every statement after it drops the prefix, creation included.
const CREATED_ON_THE_PATH: &str = "CREATE SCHEMA app;
     SET search_path TO app;
     CREATE TABLE docs (id INT PRIMARY KEY, owner_id TEXT);
     CREATE POLICY p ON docs FOR SELECT USING (owner_id = current_user);
     CREATE INDEX i ON docs (owner_id);
     CREATE ROLE r;
     GRANT SELECT ON docs TO r;
     CREATE TABLE child (d INT REFERENCES docs(id));
";

/// A bare `CREATE` lands where the server would put it, and every later
/// statement naming it bare reaches the same table.
#[test]
fn a_bare_create_lands_in_the_schema_on_the_path() {
    let db = parse(CREATED_ON_THE_PATH);

    let docs = db
        .table_by_target(
            TargetName::new("docs", false).with_schema("app", false),
            IdentifierCase::AsWritten,
        )
        .expect("unambiguous lookup")
        .expect("created in the schema on the path");
    assert_eq!(docs.table_name(), "docs");
    assert!(
        db.table_by_target(TargetName::new("docs", false), IdentifierCase::AsWritten)
            .expect("unambiguous lookup")
            .is_none(),
        "no schema-less table was created"
    );

    let child = db
        .table_by_target(
            TargetName::new("child", false).with_schema("app", false),
            IdentifierCase::AsWritten,
        )
        .expect("unambiguous lookup")
        .expect("created in the schema on the path");
    let foreign_key =
        child.foreign_keys(&db).expect("child is in this database").next().expect("one key");
    assert_eq!(foreign_key.referenced_table(&db).expect("resolves").table_schema(), Some("app"));

    let policy = db.policies().next().expect("one policy");
    assert!(
        core::ptr::eq(policy.table(&db).expect("resolves"), docs),
        "the policy names the table that was created"
    );
}

/// Two schemas may hold the same name, and the path decides which one a bundle
/// writing that name bare creates. This is the case a lone bare name cannot
/// stand in for.
#[test]
fn two_schemas_may_hold_the_same_name() {
    let db = parse(
        "CREATE SCHEMA a;
         CREATE SCHEMA b;
         SET search_path TO a;
         CREATE TABLE docs (id INT PRIMARY KEY);
         SET search_path TO b;
         CREATE TABLE docs (id INT PRIMARY KEY);
        ",
    );

    assert!(
        db.table_by_target(
            TargetName::new("docs", false).with_schema("a", false),
            IdentifierCase::AsWritten
        )
        .expect("unambiguous lookup")
        .is_some()
    );
    assert!(
        db.table_by_target(
            TargetName::new("docs", false).with_schema("b", false),
            IdentifierCase::AsWritten
        )
        .expect("unambiguous lookup")
        .is_some()
    );
    assert_eq!(db.tables().count(), 2, "the two names stayed apart");
}

/// The default path names the default schema, which this model already spells
/// without the prefix, so nothing about a bundle that never sets a path moves.
#[test]
fn the_default_path_leaves_a_bare_create_bare() {
    for head in ["", "SET search_path TO public;", "SET search_path TO nope, public;"] {
        let db = parse(&format!("{head} CREATE TABLE docs (id INT);"));
        assert_eq!(
            db.table_by_target(TargetName::new("docs", false), IdentifierCase::AsWritten)
                .expect("unambiguous lookup")
                .map(TableLike::table_schema),
            Some(None),
            "after {head}"
        );
    }
}

/// A bare name and one written out in full are one table, before this change
/// and after it.
#[test]
fn a_bare_create_and_a_written_one_collide() {
    let clash = ParserDB::parse(
        &PostgreSqlDialect {},
        "CREATE SCHEMA app;
         SET search_path TO app;
         CREATE TABLE docs (id INT);
         CREATE TABLE app.docs (id INT);",
    );
    assert!(
        matches!(clash, Err(Error::IdentifierLookupError(LookupError::TableLookupConflict { .. }))),
        "got {clash:?}"
    );
}

/// A temporary table lives in the session's temporary schema, so the path does
/// not place it and it cannot collide with the permanent table of that name.
#[test]
fn a_temporary_table_is_left_off_the_path() {
    for temporary in ["TEMP", "TEMPORARY", "GLOBAL TEMPORARY", "LOCAL TEMPORARY"] {
        let db = parse(&format!(
            "CREATE SCHEMA app;
             SET search_path TO app;
             CREATE {temporary} TABLE docs (id INT);
             CREATE TABLE app.docs (id INT, extra INT);"
        ));

        assert!(
            db.table_by_target(
                TargetName::new("docs", false).with_schema("pg_temp", false),
                IdentifierCase::AsWritten
            )
            .expect("unambiguous lookup")
            .is_some(),
            "{temporary} was placed on the path"
        );
        let permanent = db
            .table_by_target(
                TargetName::new("docs", false).with_schema("app", false),
                IdentifierCase::AsWritten,
            )
            .expect("unambiguous lookup")
            .expect("the permanent table stands apart");
        assert_eq!(permanent.columns(&db).expect("in this database").count(), 2);
    }
}

/// A server creates in the first schema on the path that exists, so an entry
/// naming nothing is passed over rather than taken.
#[test]
fn the_walk_passes_a_schema_the_input_never_creates() {
    let db = parse(
        "CREATE SCHEMA app;
         SET search_path TO nope, app;
         CREATE TABLE docs (id INT);",
    );
    assert!(
        db.table_by_target(
            TargetName::new("docs", false).with_schema("app", false),
            IdentifierCase::AsWritten
        )
        .expect("unambiguous lookup")
        .is_some()
    );
}

/// An emptied path names no schema to create in, which a real server refuses
/// exactly as it refuses a path naming only schemas that are absent.
#[test]
fn an_emptied_path_is_refused() {
    let refused = ParserDB::parse(
        &PostgreSqlDialect {},
        "SET search_path TO ''; CREATE TABLE docs (id INT);",
    );
    assert!(
        matches!(&refused, Err(Error::NoSchemaSelectedForRelation { relation_name, .. })
            if relation_name == "docs"),
        "got {refused:?}"
    );

    // Naming the schema in full still says where it goes.
    let written =
        parse("CREATE SCHEMA app; SET search_path TO ''; CREATE TABLE app.docs (id INT);");
    assert!(
        written
            .table_by_target(
                TargetName::new("docs", false).with_schema("app", false),
                IdentifierCase::AsWritten
            )
            .expect("unambiguous lookup")
            .is_some()
    );
}

/// A name with no parts has no SQL spelling: the dumbest thing a user can
/// write, `CREATE TABLE "" (id INT)`, still yields one part carrying an empty
/// identifier. Only Rust code assembling the tree by hand can produce zero
/// parts, and the result names nothing, renders as nothing and resolves to
/// nothing, so the model refuses it rather than recording an object that no
/// later lookup could ever reach.
#[test]
fn a_node_with_no_name_is_refused() {
    let mut statements = Parser::parse_sql(
        &PostgreSqlDialect {},
        "SET search_path TO nope; CREATE TABLE placeholder (id INT);",
    )
    .expect("the text parses");
    let create_table = statements
        .last_mut()
        .and_then(|statement| {
            match statement {
                Statement::CreateTable(create_table) => Some(create_table),
                _ => None,
            }
        })
        .expect("the second statement creates a table");
    create_table.name.0.clear();

    let error = ParserDB::from_statements(statements, "db".to_string())
        .expect_err("a nameless node is malformed rather than merely unusual");
    assert!(
        matches!(&error, Error::UnnamedObject { object_kind: ObjectKind::Table }),
        "got {error:?}"
    );
}

/// A quoted empty identifier is a name, not the absence of one, so it is
/// recorded like any other awkward spelling.
#[test]
fn a_quoted_empty_name_is_still_a_name() {
    let db = ParserDB::parse(&PostgreSqlDialect {}, r#"CREATE TABLE "" (id INT);"#)
        .expect("one part carrying an empty identifier is a name");
    assert_eq!(db.tables().count(), 1);
}

/// Where a table lands follows the path at the moment it is created, so
/// restoring the path restores where the next one lands.
#[test]
fn resetting_the_path_returns_a_bare_create_to_bare() {
    let db = parse(
        "CREATE SCHEMA app;
         SET search_path TO app;
         CREATE TABLE on_path (id INT);
         RESET search_path;
         CREATE TABLE off_path (id INT);",
    );
    assert!(
        db.table_by_target(
            TargetName::new("on_path", false).with_schema("app", false),
            IdentifierCase::AsWritten
        )
        .expect("unambiguous lookup")
        .is_some()
    );
    assert!(
        db.table_by_target(TargetName::new("off_path", false), IdentifierCase::AsWritten)
            .expect("unambiguous lookup")
            .is_some()
    );
}

/// A name written out in full says where it goes, and the path does not argue.
#[test]
fn a_written_schema_outranks_the_path() {
    let db = parse(
        "CREATE SCHEMA app;
         CREATE SCHEMA other;
         SET search_path TO app;
         CREATE TABLE other.docs (id INT);",
    );
    assert!(
        db.table_by_target(
            TargetName::new("docs", false).with_schema("other", false),
            IdentifierCase::AsWritten
        )
        .expect("unambiguous lookup")
        .is_some()
    );
    assert!(
        db.table_by_target(
            TargetName::new("docs", false).with_schema("app", false),
            IdentifierCase::AsWritten
        )
        .expect("unambiguous lookup")
        .is_none()
    );
}

/// The schema is settled before the name is read, so `IF NOT EXISTS` weighs the
/// table the statement would really create.
#[test]
fn if_not_exists_weighs_the_schema_the_path_selects() {
    let db = parse(
        "CREATE SCHEMA app;
         SET search_path TO app;
         CREATE TABLE app.docs (id INT);
         CREATE TABLE IF NOT EXISTS docs (other INT);",
    );
    assert_eq!(db.tables().count(), 1, "the second statement named the first table");
    let docs = db
        .table_by_target(
            TargetName::new("docs", false).with_schema("app", false),
            IdentifierCase::AsWritten,
        )
        .expect("unambiguous lookup")
        .expect("the first table");
    assert_eq!(docs.columns(&db).expect("in this database").count(), 1);
    assert!(docs.column("id", &db, IdentifierCase::AsWritten).is_ok(), "the first table was kept");
}

/// `IF NOT EXISTS` asks whether a table is already there, not whether there is
/// anywhere to put one, so it does not swallow the refusal. A real server
/// refuses this even though the bare name it skips over does exist.
#[test]
fn if_not_exists_does_not_swallow_the_refusal() {
    let refused = ParserDB::parse(
        &PostgreSqlDialect {},
        "CREATE TABLE b (id INT);
         SET search_path TO nope;
         CREATE TABLE IF NOT EXISTS b (id INT);",
    );
    assert!(
        matches!(&refused, Err(Error::NoSchemaSelectedForRelation { relation_name, .. })
            if relation_name == "b"),
        "got {refused:?}"
    );
}

/// A created table carries the catalog spelling of its schema, so a quoted one
/// keeps its case and reads back exactly as writing the name out in full does.
#[test]
fn a_quoted_schema_keeps_its_case() {
    let db = parse(
        "CREATE SCHEMA \"App\";
         SET search_path TO \"App\";
         CREATE TABLE docs (id INT);",
    );
    let docs = db
        .table_by_target(
            TargetName::new("docs", false).with_schema("App", true),
            IdentifierCase::AsWritten,
        )
        .expect("unambiguous lookup")
        .expect("created in the quoted schema");
    assert_eq!(docs.table_schema(), Some("App"));
    assert!(docs.table_schema_is_quoted());
    assert!(
        db.table_by_target(
            TargetName::new("docs", false).with_schema("app", false),
            IdentifierCase::AsWritten
        )
        .expect("unambiguous lookup")
        .is_none(),
        "the case was not folded away"
    );

    let written = parse("CREATE SCHEMA \"App\"; CREATE TABLE \"App\".docs (id INT);");
    let written_docs = written
        .table_by_target(
            TargetName::new("docs", false).with_schema("App", true),
            IdentifierCase::AsWritten,
        )
        .expect("unambiguous lookup")
        .expect("written out in full");
    assert_eq!(docs.table_schema(), written_docs.table_schema());
    assert_eq!(docs.table_schema_is_quoted(), written_docs.table_schema_is_quoted());
}

/// The downstream finding: a table created bare under a path carrying `public`
/// resides there, so a later path prefers an earlier schema deterministically
/// rather than reporting an ambiguity.
#[test]
fn a_bare_table_yields_to_an_earlier_schema_on_the_path() {
    let db = parse(
        "CREATE SCHEMA aaa;
         CREATE TABLE aaa.docs (id INT);
         SET search_path TO public;
         CREATE TABLE docs (id INT);
         SET search_path TO aaa, public;
         CREATE POLICY docs_sel ON docs FOR SELECT USING (true);",
    );
    let policy = db.policies().next().expect("the policy exists");
    assert_eq!(policy.table(&db).expect("resolves").table_schema(), Some("aaa"));
}

/// With `public` ahead on the path, the bare-created table wins instead.
#[test]
fn public_first_on_the_path_wins_instead() {
    let db = parse(
        "CREATE SCHEMA aaa;
         CREATE TABLE aaa.docs (id INT);
         SET search_path TO public;
         CREATE TABLE docs (id INT);
         SET search_path TO public, aaa;
         CREATE POLICY docs_sel ON docs FOR SELECT USING (true);",
    );
    let policy = db.policies().next().expect("the policy exists");
    assert_eq!(policy.table(&db).expect("resolves").table_schema(), None);
}

/// A bare name and a `public` one are two spellings of one place, so a lookup
/// reaches the table through either.
#[test]
fn the_default_schema_answers_both_spellings() {
    let bare = parse("SET search_path TO public; CREATE TABLE docs (id INT);");
    assert!(
        bare.table_by_target(
            TargetName::new("docs", false).with_schema("public", false),
            IdentifierCase::AsWritten
        )
        .expect("unambiguous lookup")
        .is_some()
    );
    assert!(
        bare.table_by_target(TargetName::new("docs", false), IdentifierCase::AsWritten)
            .expect("unambiguous lookup")
            .is_some()
    );

    let written = parse("CREATE TABLE public.docs (id INT);");
    assert!(
        written
            .table_by_target(
                TargetName::new("docs", false).with_schema("public", false),
                IdentifierCase::AsWritten
            )
            .expect("unambiguous lookup")
            .is_some()
    );
    assert!(
        written
            .table_by_target(TargetName::new("docs", false), IdentifierCase::AsWritten)
            .expect("unambiguous lookup")
            .is_some()
    );
}

/// A bare table resides in `public`, so a path omitting `public` cannot reach
/// it, which is the refusal a real server gives.
#[test]
fn a_bare_table_is_off_a_path_omitting_public() {
    let refused = ParserDB::parse(
        &PostgreSqlDialect {},
        "CREATE SCHEMA app;
         CREATE TABLE docs (id INT);
         SET search_path TO app;
         CREATE POLICY docs_sel ON docs USING (true);",
    );
    assert!(
        matches!(refused, Err(Error::TableNotFoundForPolicy { ref table_name, .. }) if table_name == "docs"),
        "got {refused:?}"
    );
}

/// The server's own default path shape: `"$user"` names no created schema and
/// is walked past, for creation and for resolution alike.
#[test]
fn the_user_entry_is_walked_past() {
    let db = parse(
        "SET search_path TO \"$user\", public;
         CREATE TABLE docs (id INT);
         CREATE POLICY docs_sel ON docs USING (true);",
    );
    let docs = db
        .table_by_target(
            TargetName::new("docs", false).with_schema("public", false),
            IdentifierCase::AsWritten,
        )
        .expect("unambiguous lookup")
        .expect("created in the default schema");
    assert_eq!(docs.table_schema(), None, "stored in the bare spelling");
    let policy = db.policies().next().expect("the policy exists");
    assert!(core::ptr::eq(policy.table(&db).expect("resolves"), docs));
}

/// A statement may spell out the default schema a bare create left implicit.
#[test]
fn statements_may_qualify_the_default_schema() {
    let db = parse(
        "CREATE TABLE docs (id INT);
         CREATE ROLE r;
         GRANT SELECT ON public.docs TO r;
         CREATE INDEX i ON public.docs (id);
         CREATE POLICY p ON public.docs USING (true);",
    );

    let docs = db
        .table_by_target(TargetName::new("docs", false), IdentifierCase::AsWritten)
        .expect("unambiguous lookup")
        .expect("the table exists");
    let policy = db.policies().next().expect("the policy exists");
    assert!(core::ptr::eq(policy.table(&db).expect("resolves"), docs));

    let index = db.indexes().next().expect("the index exists");
    assert_eq!(TableIndexLike::table(index, &db).table_name(), "docs");

    let grant = db.table_grants().next().expect("the grant exists");
    assert_eq!(grant.tables(&db).count(), 1);
}
