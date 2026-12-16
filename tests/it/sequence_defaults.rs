//! Tests that a column default drawing from a sequence holds the sequence the
//! way PostgreSQL's dependency on it does: whatever drops the sequence is
//! refused while such a default remains, and `CASCADE` takes the default
//! along. A column draws from the sequences its default calls `nextval` on.
//!
//! Every expectation was measured against PostgreSQL 18.4, 18.6 or 18.7.
#![allow(clippy::expect_used, clippy::panic)]

use sql_traits::{errors::Error, prelude::*};
use sqlparser::dialect::{GenericDialect, PostgreSqlDialect};

fn parse(sql: &str) -> Result<ParserDB<PostgreSqlDialect>, Error> {
    ParserDB::<PostgreSqlDialect>::parse(sql)
}

use crate::support::sequence_names::sequence_names;

/// A column as `type nullability default`, the way the catalog would list
/// it.
fn column<D: ParserDialect>(database: &ParserDB<D>, table: &str, column: &str) -> String {
    let column = database
        .table_by_target(TargetName::new(table, false), IdentifierCase::AsWritten)
        .expect("unambiguous lookup")
        .expect("table exists")
        .column(column, database, IdentifierCase::AsWritten)
        .expect("lookup succeeds")
        .expect("column exists");
    let nullable = column.is_nullable(database).expect("table is in this database");
    format!(
        "{} {} {}",
        column.data_type(database),
        if nullable { "null" } else { "not null" },
        column.default_expression().map_or_else(|| "no default".to_string(), ToString::to_string)
    )
}

/// Whether the column reads as serial.
fn serial<D: ParserDialect>(database: &ParserDB<D>, table: &str, column: &str) -> bool {
    database
        .table_by_target(TargetName::new(table, false), IdentifierCase::AsWritten)
        .expect("unambiguous lookup")
        .expect("table exists")
        .column(column, database, IdentifierCase::AsWritten)
        .expect("lookup succeeds")
        .expect("column exists")
        .is_serial(database)
}

/// The sequences the column's default draws from, as `schema.name` with
/// `public` for one stored without a schema.
fn drawn<D: ParserDialect>(database: &ParserDB<D>, table: &str, column: &str) -> Vec<String> {
    database
        .table_by_target(TargetName::new(table, false), IdentifierCase::AsWritten)
        .expect("unambiguous lookup")
        .expect("table exists")
        .column(column, database, IdentifierCase::AsWritten)
        .expect("lookup succeeds")
        .expect("column exists")
        .drawn_sequences(database)
        .map(|sequence| {
            format!(
                "{}.{}",
                sequence.sequence_schema().unwrap_or("public"),
                sequence.sequence_name()
            )
        })
        .collect()
}

/// The default a drop was refused for, as `sequence <- table.column`.
fn refused_by_default<D: ParserDialect>(result: Result<ParserDB<D>, Error>) -> String {
    match result {
        Err(Error::SequenceUsedByDefault { sequence_name, table_name, column_name, .. }) => {
            format!("{sequence_name} <- {table_name}.{column_name}")
        }
        other => panic!("expected a default holding the sequence, got {other:?}"),
    }
}

#[test]
fn a_default_naming_a_sequence_holds_it() {
    for default in [
        "nextval('s')",
        "nextval('s'::regclass) + 1",
        "currval('S')",
        "setval('s', 5)",
        "pg_catalog.nextval('s')",
        "'s'::regclass",
        "regclass 's'",
    ] {
        let sql = format!(
            "CREATE SEQUENCE s; CREATE TABLE t (id BIGINT DEFAULT {default}); DROP SEQUENCE s;"
        );
        assert_eq!(refused_by_default(parse(&sql)), "s <- t.id", "{default}");
    }
}

#[test]
fn cascade_takes_the_defaults_along() {
    let db = parse(
        "CREATE SEQUENCE s;
         CREATE TABLE t (id INT NOT NULL DEFAULT nextval('s'), x INT DEFAULT currval('s'::regclass), y INT DEFAULT 3);
         DROP SEQUENCE s CASCADE;",
    )
    .expect("schema parses");
    assert_eq!(sequence_names(&db), [] as [&str; 0]);
    assert_eq!(column(&db, "t", "id"), "INT not null no default");
    assert_eq!(column(&db, "t", "x"), "INT null no default");
    assert_eq!(column(&db, "t", "y"), "INT null 3");
}

#[test]
fn the_name_is_bound_where_it_reached() {
    let db = parse(
        "CREATE SCHEMA app;
         CREATE SEQUENCE app.s;
         CREATE SEQUENCE \"S\";
         SET search_path = app, public;
         CREATE TABLE public.t (id INT DEFAULT nextval('s'), q INT DEFAULT nextval('\"S\"'), p INT DEFAULT nextval('public.\"S\"'));
         SET search_path = public;",
    )
    .expect("schema parses");
    assert_eq!(column(&db, "t", "id"), "INT null nextval('app.s')");
    assert_eq!(column(&db, "t", "q"), "INT null nextval('\"S\"')");
    assert_eq!(column(&db, "t", "p"), "INT null nextval('\"S\"')");
    assert_eq!(
        refused_by_default(parse(
            "CREATE SCHEMA app;
         CREATE SEQUENCE app.s;
         SET search_path = app, public;
         CREATE TABLE public.t (id INT DEFAULT nextval('s'));
         SET search_path = public;
         DROP SEQUENCE app.s;"
        )),
        "s <- t.id"
    );

    let db = parse(
        "CREATE SEQUENCE s;
         CREATE SCHEMA app;
         CREATE SEQUENCE app.s;
         CREATE SCHEMA other;
         CREATE FUNCTION other.nextval(TEXT) RETURNS INT LANGUAGE sql AS 'SELECT 1';
         CREATE TABLE t (id INT DEFAULT nextval('app.s'), k INT DEFAULT other.nextval('s'));
         DROP SEQUENCE s;",
    )
    .expect("neither default draws from public.s");
    assert_eq!(column(&db, "t", "k"), "INT null other.nextval('s')");
}

#[test]
fn a_column_added_to_a_parent_in_a_schema_draws_from_the_sequence_there() {
    let db = parse(
        "CREATE SCHEMA app;
         CREATE TABLE app.t (x INT);
         CREATE TABLE app.c () INHERITS (app.t);
         ALTER TABLE app.t ADD COLUMN id serial;",
    )
    .expect("parses");
    let child = db
        .table_by_target(
            TargetName::new("c", false).with_schema("app", false),
            IdentifierCase::AsWritten,
        )
        .expect("unambiguous lookup")
        .expect("app.c exists");
    let id = child.column("id", &db, IdentifierCase::AsWritten).expect("lookup").expect("id");
    assert_eq!(
        id.default_expression().map(ToString::to_string).as_deref(),
        Some("nextval('app.t_id_seq'::REGCLASS)")
    );
}

#[test]
fn a_default_naming_no_relation_is_refused() {
    assert!(matches!(
        parse("CREATE TABLE t (id INT DEFAULT nextval('nope'));"),
        Err(Error::RelationNotFoundForDefault { relation_name, table_name, column_name })
            if relation_name == "nope" && table_name == "t" && column_name == "id"
    ));
    assert!(matches!(
        parse(
            "CREATE TABLE t (id INT); ALTER TABLE t ALTER COLUMN id SET DEFAULT nextval('nope');"
        ),
        Err(Error::RelationNotFoundForDefault { .. })
    ));
    parse("CREATE TABLE u (x INT); CREATE TABLE t (id INT DEFAULT nextval('u'));")
        .expect("a table is a relation the name may reach");
    for literal in ["", "\"s", "s t", "a.b.c.d", "elsewhere.public.s"] {
        assert!(
            matches!(
                parse(&format!("CREATE SEQUENCE s; CREATE TABLE t (id INT DEFAULT nextval('{literal}'));")),
                Err(Error::InvalidRelationNameForDefault { relation_name, .. }) if relation_name == literal
            ),
            "{literal}"
        );
    }
    parse("CREATE SEQUENCE s; CREATE TABLE t (id INT DEFAULT nextval(' s '), k INT DEFAULT nextval('s'::text));")
        .expect("blanks are trimmed and a text argument binds nothing");
}

#[test]
fn a_serial_column_written_not_null_keeps_one_not_null() {
    // The copy writes the name its `NOT NULL` keeps from the original.
    for (sql, table, expected) in [
        (
            "CREATE TABLE t (id serial NOT NULL); DROP SEQUENCE t_id_seq CASCADE;",
            "t",
            "CREATE TABLE t (id INTEGER NOT NULL)",
        ),
        (
            "CREATE TABLE u (id serial NOT NULL); CREATE TABLE t (LIKE u);",
            "t",
            "CREATE TABLE t (id INTEGER CONSTRAINT \"u_id_not_null\" NOT NULL)",
        ),
    ] {
        let db = parse(sql).expect("parses");
        let written = db
            .table_by_target(TargetName::new(table, false), IdentifierCase::AsWritten)
            .expect("unambiguous lookup")
            .expect("table exists")
            .to_string();
        assert_eq!(written, expected, "{sql}");
    }
}

#[test]
fn a_serial_column_is_stored_as_its_expansion() {
    let db = parse("CREATE TABLE child (h INT, s SERIAL, b BIGSERIAL, m smallserial, e serial8);")
        .expect("parses");
    assert_eq!(column(&db, "child", "s"), "INTEGER not null nextval('child_s_seq'::REGCLASS)");
    assert_eq!(column(&db, "child", "b"), "BIGINT not null nextval('child_b_seq'::REGCLASS)");
    assert_eq!(column(&db, "child", "m"), "SMALLINT not null nextval('child_m_seq'::REGCLASS)");
    assert_eq!(column(&db, "child", "e"), "BIGINT not null nextval('child_e_seq'::REGCLASS)");
    assert_eq!(column(&db, "child", "h"), "INT null no default");
    assert_eq!(
        ["h", "s", "b", "m", "e"].map(|name| serial(&db, "child", name)),
        [false, true, true, true, true]
    );
}

#[test]
fn a_serial_column_added_later_is_stored_as_its_expansion() {
    let db = parse("CREATE TABLE t (x INT); ALTER TABLE t ADD COLUMN id serial;").expect("parses");
    assert_eq!(column(&db, "t", "id"), "INTEGER not null nextval('t_id_seq'::REGCLASS)");
    assert!(serial(&db, "t", "id"));
}

#[test]
fn a_serial_column_in_a_schema_draws_from_the_sequence_there() {
    let db = parse("CREATE SCHEMA app; CREATE TABLE app.t (id serial);").expect("parses");
    let id = db
        .table_by_target(
            TargetName::new("t", false).with_schema("app", false),
            IdentifierCase::AsWritten,
        )
        .expect("unambiguous lookup")
        .expect("table exists")
        .column("id", &db, IdentifierCase::AsWritten)
        .expect("lookup succeeds")
        .expect("column exists");
    assert_eq!(
        id.default_expression().map(ToString::to_string).as_deref(),
        Some("nextval('app.t_id_seq'::REGCLASS)")
    );
    assert!(id.is_serial(&db));
}

/// The catalog holds the same thing for a serial column and for the expansion
/// PostgreSQL documents for it.
#[test]
fn the_written_out_expansion_is_serial() {
    let db = parse(
        "CREATE TABLE t (id INT NOT NULL);
         CREATE SEQUENCE t_id_seq OWNED BY t.id;
         ALTER TABLE t ALTER COLUMN id SET DEFAULT nextval('t_id_seq');",
    )
    .expect("parses");
    assert!(serial(&db, "t", "id"));
}

#[test]
fn a_column_drawing_from_a_sequence_it_does_not_own_is_not_serial() {
    for sql in [
        "CREATE SEQUENCE s; CREATE TABLE t (id INT NOT NULL DEFAULT nextval('s'));",
        "CREATE TABLE u (k INT);
         CREATE SEQUENCE s OWNED BY u.k;
         CREATE TABLE t (id INT NOT NULL DEFAULT nextval('s'));",
        "CREATE TABLE t (id INT, other serial);
         ALTER TABLE t ALTER COLUMN id SET DEFAULT nextval('t_other_seq');",
    ] {
        let db = parse(sql).expect("parses");
        assert!(!serial(&db, "t", "id"), "{sql}");
    }
}

#[test]
fn a_column_owning_a_sequence_it_does_not_draw_from_is_not_serial() {
    let db = parse("CREATE TABLE t (id INT NOT NULL); CREATE SEQUENCE t_id_seq OWNED BY t.id;")
        .expect("parses");
    assert!(!serial(&db, "t", "id"));
}

/// A database holding neither the column nor its sequence finds no shape to
/// read.
#[test]
fn a_serial_column_read_against_another_database_is_not_serial() {
    let db = parse("CREATE TABLE t (id serial);").expect("parses");
    let other = parse("CREATE TABLE u (x INT);").expect("parses");
    let id = db
        .table_by_target(TargetName::new("t", false), IdentifierCase::AsWritten)
        .expect("unambiguous lookup")
        .expect("table exists")
        .column("id", &db, IdentifierCase::AsWritten)
        .expect("lookup succeeds")
        .expect("column exists");
    assert!(id.is_serial(&db));
    assert!(!id.is_serial(&other));
}

#[test]
fn a_serial_column_draws_from_its_sequence() {
    assert_eq!(
        refused_by_default(parse("CREATE TABLE t (id serial); DROP SEQUENCE t_id_seq;")),
        "t_id_seq <- t.id"
    );

    let db = parse("CREATE TABLE t (id serial); DROP SEQUENCE t_id_seq CASCADE;").expect("parses");
    assert_eq!(column(&db, "t", "id"), "INTEGER not null no default");
    assert!(!serial(&db, "t", "id"));
}

#[test]
fn a_serial_column_losing_its_default_leaves_the_sequence_free() {
    for change in ["DROP DEFAULT", "SET DEFAULT 5"] {
        let db = parse(&format!(
            "CREATE TABLE t (id serial);
             ALTER TABLE t ALTER COLUMN id {change};
             DROP SEQUENCE t_id_seq;"
        ))
        .expect("the sequence is free");
        assert_eq!(sequence_names(&db), [] as [&str; 0], "{change}");
    }
    let db = parse("CREATE TABLE t (id serial); ALTER TABLE t ALTER COLUMN id SET DEFAULT 5;")
        .expect("parses");
    assert_eq!(column(&db, "t", "id"), "INTEGER not null 5");
    assert!(!serial(&db, "t", "id"), "the column no longer draws from it");
    assert_eq!(sequence_names(&db), ["public.t_id_seq"], "the sequence stays owned");
}

#[test]
fn a_serial_column_changing_type_keeps_drawing() {
    let db = parse("CREATE TABLE t (id serial); ALTER TABLE t ALTER COLUMN id TYPE BIGINT;")
        .expect("parses");
    assert_eq!(column(&db, "t", "id"), "BIGINT not null nextval('t_id_seq'::REGCLASS)");
    assert!(serial(&db, "t", "id"));
    assert_eq!(
        refused_by_default(parse(
            "CREATE TABLE t (id serial); ALTER TABLE t ALTER COLUMN id TYPE BIGINT; DROP SEQUENCE t_id_seq;"
        )),
        "t_id_seq <- t.id"
    );
}

#[test]
fn an_inheriting_table_draws_from_its_parent_sequence() {
    for setup in [
        "CREATE TABLE t (id serial); CREATE TABLE c () INHERITS (t);",
        "CREATE TABLE t (x INT); CREATE TABLE c () INHERITS (t); ALTER TABLE t ADD COLUMN id serial;",
    ] {
        let db = parse(&format!("{setup} DROP SEQUENCE t_id_seq CASCADE;")).expect("parses");
        assert_eq!(column(&db, "t", "id"), "INTEGER not null no default", "{setup}");
        assert_eq!(column(&db, "c", "id"), "INTEGER not null no default", "{setup}");
    }
    let db = parse(
        "CREATE TABLE p (id serial, k INT) PARTITION BY RANGE (k);
         CREATE TABLE p1 PARTITION OF p FOR VALUES FROM (0) TO (10);
         DROP SEQUENCE p_id_seq CASCADE;",
    )
    .expect("parses");
    assert_eq!(column(&db, "p1", "id"), "INTEGER not null no default");
}

#[test]
fn a_like_copy_of_a_serial_column_is_an_integer() {
    let db = parse("CREATE TABLE t (id serial); CREATE TABLE u (LIKE t); DROP TABLE t;")
        .expect("the copy draws from nothing");
    assert_eq!(column(&db, "u", "id"), "INTEGER not null no default");

    let db = parse("CREATE TABLE t (id serial); CREATE TABLE u (LIKE t INCLUDING DEFAULTS);")
        .expect("parses");
    assert_eq!(column(&db, "u", "id"), "INTEGER not null nextval('t_id_seq'::REGCLASS)");
    assert_eq!(
        refused_by_default(parse(
            "CREATE TABLE t (id serial); CREATE TABLE u (LIKE t INCLUDING DEFAULTS); DROP TABLE t;"
        )),
        "t_id_seq <- u.id"
    );
}

#[test]
fn dropping_the_owner_is_refused_while_another_default_draws() {
    for (owner, drop) in [
        ("CREATE TABLE t (id serial);", "DROP TABLE t"),
        ("CREATE TABLE t (id serial, k INT);", "ALTER TABLE t DROP COLUMN id"),
        ("CREATE TABLE t (id INT GENERATED ALWAYS AS IDENTITY);", "DROP TABLE t"),
        ("CREATE VIEW v AS SELECT 1 AS a; CREATE SEQUENCE t_id_seq OWNED BY v.a;", "DROP VIEW v"),
    ] {
        let setup = format!("{owner} CREATE TABLE u (z INT DEFAULT nextval('t_id_seq'));");
        assert_eq!(
            refused_by_default(parse(&format!("{setup} {drop};"))),
            "t_id_seq <- u.z",
            "{drop}"
        );
        let db = parse(&format!("{setup} {drop} CASCADE;")).expect("cascade takes the default");
        assert_eq!(column(&db, "u", "z"), "INT null no default", "{drop}");
        assert_eq!(sequence_names(&db), [] as [&str; 0], "{drop}");
    }

    // The table's own default goes with it.
    parse("CREATE TABLE t (id serial, x INT DEFAULT nextval('t_id_seq')); DROP TABLE t;")
        .expect("both defaults leave with the table");
    assert_eq!(
        refused_by_default(parse(
            "CREATE TABLE t (id serial, x INT DEFAULT nextval('t_id_seq')); ALTER TABLE t DROP COLUMN id;"
        )),
        "t_id_seq <- t.x"
    );
}

#[test]
fn dropping_a_schema_takes_defaults_drawing_from_its_sequences() {
    let db = parse(
        "CREATE SCHEMA x;
         CREATE SEQUENCE x.s;
         CREATE TABLE u (z INT DEFAULT nextval('x.s'));
         DROP SCHEMA x CASCADE;",
    )
    .expect("parses");
    assert_eq!(column(&db, "u", "z"), "INT null no default");
}

#[test]
fn a_default_may_name_a_sequence_its_own_statement_creates() {
    let db =
        parse("CREATE TABLE t (id serial, x INT DEFAULT nextval('t_id_seq'));").expect("parses");
    assert_eq!(column(&db, "t", "x"), "INT null nextval('t_id_seq')");
}

#[test]
fn only_postgresql_holds_a_sequence_by_a_default() {
    let db = ParserDB::<GenericDialect>::parse(
        "CREATE SEQUENCE s; CREATE TABLE t (id INT DEFAULT nextval('s'), n INT DEFAULT nextval('nope')); DROP SEQUENCE s;",
    )
    .expect("parses");
    assert_eq!(sequence_names(&db), [] as [&str; 0]);
}

#[test]
fn a_column_draws_from_the_sequences_its_default_calls_nextval_on() {
    let db = parse(
        "CREATE SEQUENCE a;
         CREATE SEQUENCE b;
         CREATE TABLE t (id serial PRIMARY KEY, body text);
         CREATE TABLE u (id integer PRIMARY KEY DEFAULT nextval('a'), body text);
         CREATE TABLE w (id integer PRIMARY KEY DEFAULT nextval('a') + 0 * nextval('b'), body text);
         CREATE TABLE i (id integer GENERATED ALWAYS AS IDENTITY, body text);",
    )
    .expect("parses");
    assert_eq!(drawn(&db, "t", "id"), ["public.t_id_seq"]);
    assert_eq!(drawn(&db, "u", "id"), ["public.a"]);
    assert_eq!(drawn(&db, "w", "id"), ["public.a", "public.b"]);
    assert_eq!(drawn(&db, "i", "id"), [] as [&str; 0], "an identity draws through no default");
    assert_eq!(drawn(&db, "t", "body"), [] as [&str; 0]);

    let db = parse(
        "CREATE SEQUENCE a;
         CREATE SEQUENCE b;
         CREATE TABLE u (id integer DEFAULT nextval('a'));
         ALTER TABLE u ALTER COLUMN id SET DEFAULT nextval('b');",
    )
    .expect("parses");
    assert_eq!(drawn(&db, "u", "id"), ["public.b"]);
}

#[test]
fn only_a_nextval_call_draws() {
    for (default, expected) in [
        ("nextval('a')", &["public.a"][..]),
        ("nextval('a'::regclass)", &["public.a"]),
        ("nextval(regclass 'a')", &["public.a"]),
        ("pg_catalog.nextval('a')", &["public.a"]),
        ("nextval('a') + nextval('a')", &["public.a"]),
        ("nextval('b') + nextval('a') + nextval('b')", &["public.b", "public.a"]),
        ("currval('a')", &[]),
        ("setval('a', 5)", &[]),
        ("length(('a'::regclass)::text)", &[]),
        ("nextval('a'::text)", &[]),
        ("nextval(NULL)", &[]),
    ] {
        let db = parse(&format!(
            "CREATE SEQUENCE a; CREATE SEQUENCE b; CREATE TABLE t (id BIGINT DEFAULT {default});"
        ))
        .expect("parses");
        assert_eq!(drawn(&db, "t", "id"), expected, "{default}");
    }
}

#[test]
fn a_drawn_sequence_is_the_one_the_default_was_bound_to() {
    let db = parse(
        "CREATE SCHEMA x;
         CREATE SCHEMA moved;
         CREATE SEQUENCE s;
         CREATE SEQUENCE x.s;
         CREATE TABLE t (here INT DEFAULT nextval('s'), there INT DEFAULT nextval('x.s'));
         ALTER TABLE x.s SET SCHEMA moved;
         CREATE SCHEMA k;
         CREATE TABLE k.u (id serial);
         ALTER SCHEMA k RENAME TO renamed;",
    )
    .expect("parses");
    assert_eq!(drawn(&db, "t", "here"), ["public.s"]);
    assert_eq!(drawn(&db, "t", "there"), ["moved.s"]);
    let id = db
        .table_by_target(
            TargetName::new("u", false).with_schema("renamed", false),
            IdentifierCase::AsWritten,
        )
        .expect("unambiguous lookup")
        .expect("table exists")
        .column("id", &db, IdentifierCase::AsWritten)
        .expect("lookup succeeds")
        .expect("column exists");
    let schemas: Vec<_> =
        id.drawn_sequences(&db).map(|sequence| sequence.sequence_schema()).collect();
    assert_eq!(schemas, [Some("renamed")]);
}

#[test]
fn only_postgresql_draws_from_a_sequence_by_a_default() {
    let db = ParserDB::<GenericDialect>::parse(
        "CREATE SEQUENCE s; CREATE TABLE t (id INT DEFAULT nextval('s'));",
    )
    .expect("parses");
    assert_eq!(drawn(&db, "t", "id"), [] as [&str; 0]);
}

#[test]
fn a_borrowed_or_shared_column_draws_alike() {
    let db = parse("CREATE TABLE t (id serial);").expect("parses");
    let id = db
        .table_by_target(TargetName::new("t", false), IdentifierCase::AsWritten)
        .expect("unambiguous lookup")
        .expect("table exists")
        .column("id", &db, IdentifierCase::AsWritten)
        .expect("lookup succeeds")
        .expect("column exists");
    let shared = std::sync::Arc::new(id.clone());
    let borrowed: Vec<_> =
        ColumnLike::drawn_sequences(&id, &db).map(SequenceLike::sequence_name).collect();
    let held: Vec<_> = shared.drawn_sequences(&db).map(SequenceLike::sequence_name).collect();
    assert_eq!(borrowed, ["t_id_seq"]);
    assert_eq!(held, ["t_id_seq"]);
}
