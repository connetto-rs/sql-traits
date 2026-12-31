//! Tests that a table built as a copy of another carries that table's
//! columns, and that the copy is only a copy.
//!
//! Copying is not inheritance and shares none of its machinery. It duplicates
//! the columns once, at the point the statement runs, and records no link, so
//! a later change to the original must not reach the copy.
//!
//! Every expectation was measured against PostgreSQL 18. The parts that are
//! easy to guess wrong: a copy receives `NOT NULL` but not the primary key,
//! unique constraint, check, identity or stored generated expression that
//! may have implied it, and it receives each of those, and a default, only
//! when the statement includes it.
#![allow(clippy::expect_used)]

use sql_traits::{errors::Error, prelude::*};
use sqlparser::dialect::PostgreSqlDialect;

use crate::support::{
    column_names::column_names, sequence_names::sequence_names, table_lookup::table,
};

/// A source table exercising every column feature a copy might carry.
const SOURCE: &str = "CREATE TABLE src (
     keyed INT PRIMARY KEY,
     uniq INT UNIQUE,
     defaulted INT NOT NULL DEFAULT 5,
     checked INT CHECK (checked > 0),
     counted INT GENERATED ALWAYS AS IDENTITY,
     base INT NOT NULL,
     doubled INT GENERATED ALWAYS AS (base * 2) STORED,
     labelled TEXT COLLATE \"C\",
     plain TEXT
 );";

fn parse(sql: &str) -> Result<ParserDB, Error> {
    ParserDB::parse(&PostgreSqlDialect {}, sql)
}

fn database(sql: &str) -> ParserDB {
    parse(sql).expect("schema parses")
}

fn nullability(database: &ParserDB, table_name: &str) -> Vec<(String, bool)> {
    database
        .table_by_target(TargetName::new(table_name, false), IdentifierCase::AsWritten)
        .expect("unambiguous lookup")
        .expect("table exists")
        .columns(database)
        .expect("table is in this database")
        .map(|column| {
            (
                column.column_name().to_owned(),
                column.is_nullable(database).expect("column is in this database"),
            )
        })
        .collect()
}

fn defaults(database: &ParserDB, table_name: &str) -> Vec<(String, Option<String>)> {
    database
        .table_by_target(TargetName::new(table_name, false), IdentifierCase::AsWritten)
        .expect("unambiguous lookup")
        .expect("table exists")
        .columns(database)
        .expect("table is in this database")
        .map(|column| {
            (column.column_name().to_owned(), column.default_expression().map(ToString::to_string))
        })
        .collect()
}

/// The name of the `NOT NULL` each column of `target` holds.
fn not_null_names(database: &ParserDB, target: TargetName<'_>) -> Vec<(String, Option<String>)> {
    database
        .table_by_target(target, IdentifierCase::AsWritten)
        .expect("unambiguous lookup")
        .expect("table exists")
        .columns(database)
        .expect("table is in this database")
        .map(|column| {
            (
                column.column_name().to_owned(),
                column
                    .not_null_constraint_name(database)
                    .expect("column is in this database")
                    .map(std::borrow::Cow::into_owned),
            )
        })
        .collect()
}

/// Pairs each column with the `NOT NULL` name it is expected to hold.
fn named(pairs: &[(&str, Option<&str>)]) -> Vec<(String, Option<String>)> {
    pairs.iter().map(|(column, name)| ((*column).to_owned(), name.map(str::to_owned))).collect()
}

#[test]
fn a_copy_receives_the_columns_of_the_table_it_copies() {
    let database = database(&format!("{SOURCE} CREATE TABLE bare (LIKE src);"));

    assert_eq!(
        column_names(&database, "bare"),
        [
            "keyed",
            "uniq",
            "defaulted",
            "checked",
            "counted",
            "base",
            "doubled",
            "labelled",
            "plain"
        ]
    );
}

#[test]
fn a_copy_receives_not_null_but_none_of_what_implied_it() {
    let database = database(&format!("{SOURCE} CREATE TABLE bare (LIKE src);"));
    let copy = database
        .table_by_target(TargetName::new("bare", false), IdentifierCase::AsWritten)
        .expect("unambiguous lookup")
        .expect("table exists");

    // `keyed` and `counted` are not nullable because a primary key and an
    // identity each imply it, even though neither is copied.
    assert_eq!(
        nullability(&database, "bare"),
        [
            ("keyed".to_owned(), false),
            ("uniq".to_owned(), true),
            ("defaulted".to_owned(), false),
            ("checked".to_owned(), true),
            ("counted".to_owned(), false),
            ("base".to_owned(), false),
            ("doubled".to_owned(), true),
            ("labelled".to_owned(), true),
            ("plain".to_owned(), true),
        ]
    );

    assert_eq!(copy.primary_key_columns(&database).expect("in database").count(), 0);
    assert_eq!(copy.unique_indices(&database).expect("in database").count(), 0);
    assert_eq!(copy.check_constraints(&database).expect("in database").count(), 0);
    assert_eq!(copy.indices(&database).expect("in database").count(), 0);

    // The original keeps everything it declared.
    let source = database
        .table_by_target(TargetName::new("src", false), IdentifierCase::AsWritten)
        .expect("unambiguous lookup")
        .expect("table exists");
    assert_eq!(source.primary_key_columns(&database).expect("in database").count(), 1);
    assert_eq!(source.check_constraints(&database).expect("in database").count(), 1);
}

#[test]
fn a_copy_keeps_the_names_of_the_not_null_constraints_it_receives() {
    let database = database(
        "CREATE TABLE a (
             x INT NOT NULL,
             y INT CONSTRAINT named_nn NOT NULL,
             z INT PRIMARY KEY,
             w INT GENERATED ALWAYS AS IDENTITY,
             v INT,
             u INT,
             NOT NULL v
         );
         CREATE TABLE b (LIKE a);
         CREATE TABLE b2 (LIKE b);",
    );
    let expected = named(&[
        ("x", Some("a_x_not_null")),
        ("y", Some("named_nn")),
        ("z", Some("a_z_not_null")),
        ("w", Some("a_w_not_null")),
        ("v", Some("a_v_not_null")),
        ("u", None),
    ]);
    assert_eq!(not_null_names(&database, TargetName::new("a", false)), expected);
    assert_eq!(not_null_names(&database, TargetName::new("b", false)), expected);
    assert_eq!(not_null_names(&database, TargetName::new("b2", false)), expected);
}

#[test]
fn a_copy_keeps_the_name_the_source_holds_when_the_statement_runs() {
    // Each row was read back from `pg_constraint` on PostgreSQL 18.7.
    for (sql, copy, expected) in [
        (
            "CREATE TABLE ren (x INT NOT NULL);
             ALTER TABLE ren RENAME CONSTRAINT ren_x_not_null TO renamed_nn;
             CREATE TABLE c (LIKE ren);",
            TargetName::new("c", false),
            named(&[("x", Some("renamed_nn"))]),
        ),
        (
            "CREATE TABLE before (x INT NOT NULL);
             ALTER TABLE before RENAME TO after;
             CREATE TABLE c (LIKE after);",
            TargetName::new("c", false),
            named(&[("x", Some("before_x_not_null"))]),
        ),
        (
            "CREATE TABLE src (x INT NOT NULL);
             ALTER TABLE src RENAME COLUMN x TO y;
             CREATE TABLE c (LIKE src);",
            TargetName::new("c", false),
            named(&[("y", Some("src_x_not_null"))]),
        ),
        (
            "CREATE TABLE src (x INT);
             ALTER TABLE src ALTER COLUMN x SET NOT NULL;
             CREATE TABLE c (LIKE src);",
            TargetName::new("c", false),
            named(&[("x", Some("src_x_not_null"))]),
        ),
        (
            "CREATE TABLE p (q INT NOT NULL);
             CREATE TABLE ch (r INT NOT NULL) INHERITS (p);
             CREATE TABLE c (LIKE ch);",
            TargetName::new("c", false),
            named(&[("q", Some("p_q_not_null")), ("r", Some("ch_r_not_null"))]),
        ),
        (
            "CREATE TYPE pt AS (x INT);
             CREATE TABLE t OF pt (x WITH OPTIONS NOT NULL);
             CREATE TABLE c (LIKE t);",
            TargetName::new("c", false),
            named(&[("x", Some("t_x_not_null"))]),
        ),
        (
            "CREATE TABLE \"Up\" (x INT NOT NULL); CREATE TABLE c (LIKE \"Up\");",
            TargetName::new("c", false),
            named(&[("x", Some("Up_x_not_null"))]),
        ),
        (
            "CREATE SCHEMA s; CREATE TABLE s.a (x INT NOT NULL); CREATE TABLE s.c (LIKE s.a);",
            TargetName::new("c", false).with_schema("s", false),
            named(&[("x", Some("a_x_not_null"))]),
        ),
        (
            // The copied name wins over the one the parent passes.
            "CREATE TABLE a (x INT NOT NULL, y INT NOT NULL);
             CREATE TABLE p (x INT NOT NULL, z INT);
             CREATE TABLE c (LIKE a) INHERITS (p);",
            TargetName::new("c", false),
            named(&[("x", Some("a_x_not_null")), ("z", None), ("y", Some("a_y_not_null"))]),
        ),
    ] {
        assert_eq!(not_null_names(&database(sql), copy), expected, "{sql}");
    }
}

#[test]
fn a_copied_not_null_name_reaches_children_until_the_requirement_is_dropped() {
    // Read back from `pg_constraint` on PostgreSQL 18.7.
    let database = database(
        "CREATE TABLE a (x INT NOT NULL, y INT NOT NULL);
         CREATE TABLE b (LIKE a);
         CREATE TABLE g () INHERITS (b);
         ALTER TABLE b ALTER COLUMN y DROP NOT NULL;
         ALTER TABLE b ALTER COLUMN y SET NOT NULL;",
    );
    let expected = named(&[("x", Some("a_x_not_null")), ("y", Some("b_y_not_null"))]);
    assert_eq!(not_null_names(&database, TargetName::new("b", false)), expected);
    assert_eq!(not_null_names(&database, TargetName::new("g", false)), expected);
}

#[test]
fn a_default_arrives_only_when_the_statement_asks_for_it() {
    let with = database(&format!("{SOURCE} CREATE TABLE c (LIKE src INCLUDING DEFAULTS);"));
    let defaulted = defaults(&with, "c")
        .into_iter()
        .find(|(name, _)| name == "defaulted")
        .expect("column exists");
    assert_eq!(defaulted.1, Some("5".to_owned()));

    // Saying nothing and saying `EXCLUDING DEFAULTS` both leave it behind.
    for clause in ["", " EXCLUDING DEFAULTS"] {
        let without = database(&format!("{SOURCE} CREATE TABLE c (LIKE src{clause});"));
        assert!(
            defaults(&without, "c").into_iter().all(|(_, default)| default.is_none()),
            "`LIKE src{clause}` copies no default"
        );
    }
}

#[test]
fn a_copy_is_not_a_child() {
    let database = database(&format!("{SOURCE} CREATE TABLE bare (LIKE src);"));

    let copy = database
        .table_by_target(TargetName::new("bare", false), IdentifierCase::AsWritten)
        .expect("unambiguous lookup")
        .expect("table exists");
    let source = database
        .table_by_target(TargetName::new("src", false), IdentifierCase::AsWritten)
        .expect("unambiguous lookup")
        .expect("table exists");

    // Copying records no edge in either direction, and every column the copy
    // holds is its own.
    assert_eq!(copy.inherits_from(&database).expect("in database").count(), 0);
    assert_eq!(source.inheritors(&database).expect("in database").count(), 0);
    assert_eq!(copy.local_columns(&database).expect("in database").count(), 9);
}

#[test]
fn a_copy_does_not_follow_the_table_it_copied() {
    // The distinguishing property: a copy is taken once. An inheriting child
    // would have followed both of these changes.
    let database = database(
        "CREATE TABLE src (a INT);
         CREATE TABLE copy (LIKE src);
         ALTER TABLE src ADD COLUMN added TEXT;
         ALTER TABLE src DROP COLUMN a;",
    );

    assert_eq!(column_names(&database, "copy"), ["a"]);
    assert_eq!(column_names(&database, "src"), ["added"]);
}

#[test]
fn a_copy_can_name_a_table_in_another_schema() {
    let database = database(
        "CREATE SCHEMA s1;
         CREATE TABLE s1.other (z INT NOT NULL);
         CREATE TABLE fromschema (LIKE s1.other);",
    );

    assert_eq!(column_names(&database, "fromschema"), ["z"]);
    assert_eq!(nullability(&database, "fromschema"), [("z".to_owned(), false)]);
}

#[test]
fn copying_a_table_the_input_never_created_is_refused() {
    assert!(matches!(
        parse("CREATE TABLE c (LIKE absent_table);"),
        Err(Error::CopiedTableNotFound { ref copied_table, ref table_name, .. })
            if copied_table == "absent_table" && table_name == "c"
    ));
}

#[test]
fn a_copy_and_an_inheritance_in_one_statement_each_contribute() {
    // PostgreSQL puts the parent's columns first and counts the copied ones
    // as the table's own, because a copy is a declaration.
    let database = database(
        "CREATE TABLE lsrc (l1 INT, l2 TEXT);
         CREATE TABLE par (p1 INT);
         CREATE TABLE combo (LIKE lsrc) INHERITS (par);",
    );

    assert_eq!(column_names(&database, "combo"), ["p1", "l1", "l2"]);

    let combo = database
        .table_by_target(TargetName::new("combo", false), IdentifierCase::AsWritten)
        .expect("unambiguous lookup")
        .expect("table exists");
    assert_eq!(
        combo
            .local_columns(&database)
            .expect("in database")
            .map(|column| column.column_name().to_owned())
            .collect::<Vec<_>>(),
        ["l1", "l2"]
    );
    assert_eq!(
        combo
            .inherits_from(&database)
            .expect("in database")
            .map(|parent| parent.table_name().to_owned())
            .collect::<Vec<_>>(),
        ["par"]
    );
}

#[test]
fn the_spelling_without_parentheses_copies_alike() {
    // Snowflake and BigQuery write the clause outside the column list. The
    // parser accepts it for any dialect, and it names the same copy.
    let database = database("CREATE TABLE src (a INT NOT NULL, b TEXT); CREATE TABLE c LIKE src;");

    assert_eq!(column_names(&database, "c"), ["a", "b"]);
    assert_eq!(nullability(&database, "c"), [("a".to_owned(), false), ("b".to_owned(), true)]);
    assert_eq!(
        database
            .table_by_target(TargetName::new("c", false), IdentifierCase::AsWritten)
            .expect("unambiguous lookup")
            .expect("table exists")
            .inherits_from(&database)
            .expect("in database")
            .count(),
        0
    );
}

#[test]
fn a_table_that_copies_nothing_is_left_alone() {
    let database = database("CREATE TABLE plain (a INT PRIMARY KEY, b TEXT);");

    assert_eq!(column_names(&database, "plain"), ["a", "b"]);
    assert_eq!(
        database
            .table_by_target(TargetName::new("plain", false), IdentifierCase::AsWritten)
            .expect("unambiguous lookup")
            .expect("table exists")
            .primary_key_columns(&database)
            .expect("in database")
            .count(),
        1
    );
}

/// Everything the options of a `LIKE` copy, one of each.
const RICH: &str = "CREATE TABLE src (
     id INT PRIMARY KEY,
     u INT CONSTRAINT named_u UNIQUE,
     d INT NOT NULL DEFAULT 5,
     c INT CHECK (src.c > 0),
     i INT GENERATED ALWAYS AS IDENTITY (START 7 INCREMENT 3),
     g INT GENERATED ALWAYS AS (src.d * 2) STORED,
     t TEXT,
     r INT4RANGE,
     fk INT REFERENCES src (id),
     CONSTRAINT named_ck CHECK (d > u) NO INHERIT,
     CONSTRAINT named_ex EXCLUDE USING gist (r WITH &&)
 );
 ALTER TABLE src ADD CONSTRAINT late CHECK (u > 3) NOT VALID;
 CREATE INDEX plain_ix ON src (t) WHERE src.d > 1;
 CREATE UNIQUE INDEX uix ON src (u, d);
 COMMENT ON TABLE src IS 'table';
 COMMENT ON COLUMN src.d IS 'column';
 COMMENT ON CONSTRAINT named_ck ON src IS 'check';
 COMMENT ON CONSTRAINT src_d_not_null ON src IS 'not null';
 COMMENT ON CONSTRAINT src_pkey ON src IS 'key';
 COMMENT ON INDEX src_pkey IS 'key index';
 COMMENT ON INDEX plain_ix IS 'index';";

/// The checks of `table_name` as `name: expression`, sorted.
fn checks(database: &ParserDB, table_name: &str) -> Vec<String> {
    let mut checks: Vec<String> = table(database, None, table_name)
        .check_constraints(database)
        .expect("in database")
        .map(|check| {
            format!(
                "{}: {}",
                check.constraint_name(database).expect("in database").expect("a check is named"),
                check.expression(database)
            )
        })
        .collect();
    checks.sort();
    checks
}

/// The primary, unique and exclusion constraints of `table_name`, sorted.
fn keys(database: &ParserDB, table_name: &str) -> Vec<String> {
    let table = table(database, None, table_name);
    let unique = table.unique_indices(database).expect("in database").map(|key| {
        key.constraint_name(database).expect("in database").expect("a key is named").into_owned()
    });
    let exclusion = table.exclusion_indices(database).expect("in database").map(|key| {
        key.constraint_name(database).expect("in database").expect("a key is named").into_owned()
    });
    let mut keys: Vec<String> = unique.chain(exclusion).collect();
    keys.sort();
    keys
}

/// The standalone indexes of `table_name` as `name on keys where predicate`,
/// sorted.
fn indexes(database: &ParserDB, table_name: &str) -> Vec<String> {
    let mut indexes: Vec<String> = table(database, None, table_name)
        .indices(database)
        .expect("in database")
        .map(|index| {
            format!(
                "{} unique {} where {:?}",
                index.name().expect("an index is named"),
                index.is_unique(),
                index.predicate().map(ToString::to_string),
            )
        })
        .collect();
    indexes.sort();
    indexes
}

/// The columns of `table_name` generated from an expression or an identity.
fn generated(database: &ParserDB, table_name: &str) -> Vec<(String, Option<String>)> {
    table(database, None, table_name)
        .columns(database)
        .expect("in database")
        .filter(|column| {
            column.identity_generation(database).is_some()
                || column.generation_expression().is_some()
        })
        .map(|column| {
            (
                column.column_name().to_owned(),
                column.generation_expression().map(ToString::to_string),
            )
        })
        .collect()
}

#[test]
fn each_like_lands_where_it_is_written() {
    let database = database(
        "CREATE TABLE one (p INT, q INT);
         CREATE TABLE two (r INT);
         CREATE TABLE middle (a INT, LIKE one, b INT);
         CREATE TABLE several (LIKE two, a INT, b INT, LIKE one, c INT);
         CREATE TABLE adjacent (a INT, LIKE two, LIKE one);
         CREATE TABLE constrained (a INT, UNIQUE (a, p), LIKE one, CHECK (q > a), b INT);",
    );
    assert_eq!(column_names(&database, "middle"), ["a", "p", "q", "b"]);
    assert_eq!(column_names(&database, "several"), ["r", "a", "b", "p", "q", "c"]);
    assert_eq!(column_names(&database, "adjacent"), ["a", "r", "p", "q"]);
    assert_eq!(column_names(&database, "constrained"), ["a", "p", "q", "b"]);
}

#[test]
fn a_later_option_overrides_an_earlier_one() {
    for (options, copied) in [
        ("INCLUDING DEFAULTS", true),
        ("INCLUDING ALL", true),
        ("EXCLUDING ALL INCLUDING DEFAULTS", true),
        ("INCLUDING ALL EXCLUDING INDEXES", true),
        ("INCLUDING DEFAULTS EXCLUDING DEFAULTS", false),
        ("INCLUDING DEFAULTS EXCLUDING ALL", false),
        ("INCLUDING ALL EXCLUDING DEFAULTS", false),
        ("INCLUDING INDEXES INCLUDING STORAGE", false),
    ] {
        let database = database(&format!("{SOURCE} CREATE TABLE c (LIKE src {options});"));
        assert_eq!(
            defaults(&database, "c").iter().any(|(_, default)| default.is_some()),
            copied,
            "{options}"
        );
    }
}

#[test]
fn each_option_copies_its_own_part() {
    const NONE: [&str; 0] = [];
    let check_list = ["late: u > 3", "named_ck: d > u", "src_c_check: c > 0"];
    let key_list = ["c_pkey", "c_r_excl", "c_u_key"];
    let index_list =
        ["c_t_idx unique false where Some(\"d > 1\")", "c_u_d_idx unique true where None"];
    for (options, has_checks, has_indexes, has_identity, has_generated) in [
        ("", false, false, false, false),
        ("INCLUDING CONSTRAINTS", true, false, false, false),
        ("INCLUDING INDEXES", false, true, false, false),
        ("INCLUDING IDENTITY", false, false, true, false),
        ("INCLUDING GENERATED", false, false, false, true),
        ("INCLUDING COMMENTS INCLUDING STATISTICS", false, false, false, false),
        ("INCLUDING ALL", true, true, true, true),
    ] {
        let database = database(&format!("{RICH} CREATE TABLE c (LIKE src {options});"));
        assert_eq!(
            checks(&database, "c"),
            if has_checks { &check_list[..] } else { &NONE[..] },
            "{options}"
        );
        assert_eq!(
            keys(&database, "c"),
            if has_indexes { &key_list[..] } else { &NONE[..] },
            "{options}"
        );
        assert_eq!(
            indexes(&database, "c"),
            if has_indexes { &index_list[..] } else { &NONE[..] },
            "{options}"
        );
        let mut expected = Vec::new();
        if has_identity {
            expected.push(("i".to_owned(), None));
        }
        if has_generated {
            expected.push(("g".to_owned(), Some("d * 2".to_owned())));
        }
        assert_eq!(generated(&database, "c"), expected, "{options}");
        let copy = table(&database, None, "c");
        assert_eq!(copy.foreign_keys(&database).expect("in database").count(), 0, "{options}");
        assert_eq!(
            sequence_names(&database),
            if has_identity {
                &["public.c_i_seq", "public.src_i_seq"][..]
            } else {
                &["public.src_i_seq"][..]
            },
            "{options}"
        );
    }
}

#[test]
fn a_copied_identity_draws_from_a_sequence_of_its_own() {
    let database = database(&format!("{RICH} CREATE TABLE c (LIKE src INCLUDING IDENTITY);"));
    let sequence = table(&database, None, "c")
        .column("i", &database, IdentifierCase::AsWritten)
        .expect("in database")
        .expect("the column exists")
        .identity_sequence(&database)
        .expect("the identity has a sequence");
    assert_eq!(sequence.sequence_name(), "c_i_seq");
    assert_eq!(sequence.parameters().start(), 7);
    assert_eq!(sequence.parameters().increment(), 3);
}

#[test]
fn a_copied_check_keeps_its_attributes_and_is_valid() {
    let database = database(&format!("{RICH} CREATE TABLE c (LIKE src INCLUDING CONSTRAINTS);"));
    for check in table(&database, None, "c").check_constraints(&database).expect("in database") {
        let name = check.constraint_name(&database).expect("in database").expect("named");
        assert!(check.is_validated(&database).expect("in database"), "{name}");
        assert_eq!(check.no_inherit(), name == "named_ck", "{name}");
    }
}

#[test]
fn comments_follow_what_is_copied() {
    let all = database(&format!("{RICH} CREATE TABLE c (LIKE src INCLUDING ALL);"));
    let copy = table(&all, None, "c");
    let column = |database, name| {
        table(database, None, "c")
            .column(name, database, IdentifierCase::AsWritten)
            .expect("in database")
            .expect("the column exists")
    };
    assert_eq!(copy.table_doc(&all).expect("in database"), None);
    assert_eq!(column(&all, "d").column_doc(&all).expect("in database"), Some("column"));
    assert_eq!(column(&all, "u").column_doc(&all).expect("in database"), None);
    assert_eq!(
        column(&all, "d").not_null_constraint_doc(&all).expect("in database"),
        Some("not null")
    );
    let mut check_docs: Vec<_> = copy
        .check_constraints(&all)
        .expect("in database")
        .filter_map(|check| check.constraint_doc(&all).expect("in database"))
        .collect();
    check_docs.sort_unstable();
    assert_eq!(check_docs, ["check"]);
    for key in copy.unique_indices(&all).expect("in database") {
        let name = key.constraint_name(&all).expect("in database").expect("named");
        assert_eq!(key.constraint_doc(&all).expect("in database"), None, "{name}");
        assert_eq!(
            key.index_doc(&all).expect("in database"),
            (name == "c_pkey").then_some("key index"),
            "{name}"
        );
    }
    let index_docs: Vec<_> = copy
        .indices(&all)
        .expect("in database")
        .filter_map(|index| index.index_doc(&all).expect("in database"))
        .collect();
    assert_eq!(index_docs, ["index"]);

    let without =
        database(&format!("{RICH} CREATE TABLE c (LIKE src INCLUDING ALL EXCLUDING COMMENTS);"));
    let copy = table(&without, None, "c");
    assert_eq!(column(&without, "d").column_doc(&without).expect("in database"), None);
    assert_eq!(column(&without, "d").not_null_constraint_doc(&without).expect("in database"), None);
    assert!(
        copy.check_constraints(&without)
            .expect("in database")
            .all(|check| { check.constraint_doc(&without).expect("in database").is_none() })
    );
    assert!(
        copy.unique_indices(&without)
            .expect("in database")
            .all(|key| { key.index_doc(&without).expect("in database").is_none() })
    );
    assert!(
        copy.indices(&without)
            .expect("in database")
            .all(|index| { index.index_doc(&without).expect("in database").is_none() })
    );
}

#[test]
fn copied_keys_take_the_names_left_by_the_written_ones() {
    let database = database(
        "CREATE TABLE src (a INT, b INT, UNIQUE (a), CONSTRAINT dd UNIQUE (a, b));
         CREATE INDEX ON src (b);
         CREATE INDEX ON src (b);
         CREATE TABLE twice (LIKE src INCLUDING INDEXES, UNIQUE (a));
         CREATE TABLE taken (x INT, CONSTRAINT taken_a_b_key CHECK (x > 1),
             LIKE src INCLUDING INDEXES);",
    );
    assert_eq!(keys(&database, "twice"), ["twice_a_b_key", "twice_a_key", "twice_a_key1"]);
    assert_eq!(keys(&database, "taken"), ["taken_a_b_key1", "taken_a_key"]);
    assert_eq!(
        indexes(&database, "taken"),
        ["taken_b_idx unique false where None", "taken_b_idx1 unique false where None"]
    );
}

#[test]
fn a_foreign_key_can_reference_a_copied_key() {
    let database = database(
        "CREATE TABLE par (pk INT PRIMARY KEY);
         CREATE TABLE tree (LIKE par INCLUDING INDEXES, up INT REFERENCES tree (pk));
         CREATE TABLE leaf (up INT REFERENCES tree);",
    );
    for name in ["tree", "leaf"] {
        let table = table(&database, None, name);
        assert_eq!(table.foreign_keys(&database).expect("in database").count(), 1, "{name}");
    }
}

#[test]
fn a_copied_check_merges_with_the_one_a_parent_passes() {
    let database = database(
        "CREATE TABLE par (a INT, CONSTRAINT z CHECK (a > 0));
         CREATE TABLE c (LIKE par INCLUDING CONSTRAINTS) INHERITS (par);",
    );
    assert_eq!(checks(&database, "c"), ["z: a > 0"]);
}

#[test]
fn copies_that_collide_are_refused() {
    let source = "CREATE TABLE par (pk INT PRIMARY KEY);
         CREATE TABLE chk (a INT, CONSTRAINT z CHECK (a > 0));
         CREATE TABLE other (b INT, CONSTRAINT z CHECK (b > 0));
         CREATE TABLE second (id INT PRIMARY KEY);";
    for columns in [
        "x INT PRIMARY KEY, LIKE par INCLUDING INDEXES",
        "LIKE par INCLUDING INDEXES, PRIMARY KEY (pk)",
        "LIKE par INCLUDING INDEXES, LIKE second INCLUDING ALL",
    ] {
        let result = parse(&format!("{source} CREATE TABLE c ({columns});"));
        assert!(
            matches!(result, Err(Error::MultiplePrimaryKeys { ref table_name }) if table_name == "c"),
            "{columns}: {result:?}"
        );
    }
    for columns in [
        "x INT, CONSTRAINT z CHECK (x > 0), LIKE chk INCLUDING CONSTRAINTS",
        "LIKE chk INCLUDING CONSTRAINTS, LIKE other INCLUDING CONSTRAINTS",
    ] {
        let result = parse(&format!("{source} CREATE TABLE c ({columns});"));
        assert!(
            matches!(result, Err(Error::ConstraintAlreadyExists { ref constraint_name, .. })
                if constraint_name == "z"),
            "{columns}: {result:?}"
        );
    }
    let result = parse(&format!("{source} CREATE TABLE c (a INT, LIKE chk);"));
    assert!(matches!(result, Err(Error::ColumnAlreadyExists { .. })), "{result:?}");
}

#[test]
fn a_whole_row_reference_is_refused_only_when_it_is_copied() {
    for (source, option, name) in [
        ("CREATE TABLE w (a INT, CONSTRAINT k CHECK (w.* IS NOT NULL));", "CONSTRAINTS", "k"),
        ("CREATE TABLE w (a INT); CREATE INDEX k ON w ((w IS NULL));", "INDEXES", "k"),
        ("CREATE TABLE w (a INT); CREATE INDEX k ON w (a) WHERE w IS NOT NULL;", "INDEXES", "k"),
        (
            "CREATE TABLE w (a INT, EXCLUDE USING btree (a WITH =) WHERE (w IS NOT NULL));",
            "INDEXES",
            "w_a_excl",
        ),
    ] {
        let result = parse(&format!("{source} CREATE TABLE c (LIKE w INCLUDING {option});"));
        assert!(
            matches!(result, Err(Error::CopiedWholeRowReference { ref copied_table, ref object_name })
                if copied_table == "w" && object_name == name),
            "{source}: {result:?}"
        );
        database(&format!("{source} CREATE TABLE c (LIKE w);"));
    }
    // A column of the table's own name is read instead of the row.
    let database = database(
        "CREATE TABLE w (w INT, CONSTRAINT k CHECK (w IS NOT NULL));
         CREATE TABLE c (LIKE w INCLUDING ALL);",
    );
    assert_eq!(checks(&database, "c"), ["k: w IS NOT NULL"]);
}
