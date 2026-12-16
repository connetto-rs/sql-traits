//! Tests that a table taking its shape from another answers for the columns
//! it receives, and that the edge itself is readable.
//!
//! `CREATE TABLE child (...) INHERITS (parent)` used to parse and then be
//! discarded, so the model held the child with only its locally declared
//! columns and nothing recorded that a parent existed. A partition fared
//! worse: `CREATE TABLE part PARTITION OF parent` produced a table with no
//! columns at all.
//!
//! Every expectation here was measured against PostgreSQL 18.4 rather than
//! read off the documentation, including the parts that are easy to guess
//! wrong. An `INHERITS` child does not receive the parent's primary key,
//! unique constraint, foreign key or identity, but does receive its
//! `NOT NULL`, `DEFAULT`, `CHECK`, collation and stored generated expression.
//! A partition receives every one of them, because PostgreSQL enforces a
//! root's keys across the whole hierarchy rather than one table at a time,
//! and the two links are told apart rather than folded together: a partition
//! does not inherit from its root.
#![allow(clippy::expect_used)]

use sql_traits::{
    errors::{Error, LookupError},
    prelude::*,
};
use sqlparser::dialect::{BigQueryDialect, PostgreSqlDialect};

use crate::support::column_names::column_names;

fn parse(sql: &str) -> Result<ParserDB<PostgreSqlDialect>, Error> {
    ParserDB::<PostgreSqlDialect>::parse(sql)
}

fn database(sql: &str) -> ParserDB<PostgreSqlDialect> {
    parse(sql).expect("schema parses")
}

fn local_column_names<D: ParserDialect>(database: &ParserDB<D>, table_name: &str) -> Vec<String> {
    database
        .table_by_target(TargetName::new(table_name, false), IdentifierCase::AsWritten)
        .expect("unambiguous lookup")
        .expect("table exists")
        .local_columns(database)
        .expect("table is in this database")
        .map(|column| column.column_name().to_owned())
        .collect()
}

fn parent_names<D: ParserDialect>(database: &ParserDB<D>, table_name: &str) -> Vec<String> {
    database
        .table_by_target(TargetName::new(table_name, false), IdentifierCase::AsWritten)
        .expect("unambiguous lookup")
        .expect("table exists")
        .inherits_from(database)
        .expect("table is in this database")
        .map(|parent| parent.table_name().to_owned())
        .collect()
}

fn root_name<D: ParserDialect>(database: &ParserDB<D>, table_name: &str) -> Option<String> {
    database
        .table_by_target(TargetName::new(table_name, false), IdentifierCase::AsWritten)
        .expect("unambiguous lookup")
        .expect("table exists")
        .partition_root(database)
        .expect("table is in this database")
        .map(|root| root.table_name().to_owned())
}

fn column<'db, D: ParserDialect>(
    table: &'db Node<sqlparser::ast::CreateTable, D>,
    name: &str,
    database: &'db ParserDB<D>,
) -> &'db <ParserDB<D> as DatabaseLike>::Column {
    table
        .column(name, database, IdentifierCase::AsWritten)
        .expect("lookup succeeds")
        .expect("column exists")
}

#[test]
fn a_child_receives_the_parent_columns_before_its_own() {
    let database = database(
        "CREATE TABLE docs (id INT PRIMARY KEY, owner_id TEXT);
         CREATE TABLE secret_docs (classification TEXT) INHERITS (docs);",
    );

    assert_eq!(column_names(&database, "secret_docs"), ["id", "owner_id", "classification"]);
    assert_eq!(local_column_names(&database, "secret_docs"), ["classification"]);
    assert_eq!(parent_names(&database, "secret_docs"), ["docs"]);
}

#[test]
fn a_parent_answers_the_tables_inheriting_from_it() {
    let database = database(
        "CREATE TABLE docs (id INT);
         CREATE TABLE secret_docs (classification TEXT) INHERITS (docs);
         CREATE TABLE public_docs (blurb TEXT) INHERITS (docs);
         CREATE TABLE unrelated (id INT);",
    );

    let docs = database
        .table_by_target(TargetName::new("docs", false), IdentifierCase::AsWritten)
        .expect("unambiguous lookup")
        .expect("table exists");
    let children: Vec<_> = docs
        .inheritors(&database)
        .expect("table is in this database")
        .map(|child| child.table_name().to_owned())
        .collect();
    assert_eq!(children, ["public_docs", "secret_docs"]);

    let unrelated = database
        .table_by_target(TargetName::new("unrelated", false), IdentifierCase::AsWritten)
        .expect("unambiguous lookup")
        .expect("table exists");
    assert_eq!(unrelated.inheritors(&database).expect("table is in this database").count(), 0);
}

#[test]
fn only_direct_parents_and_children_are_answered() {
    let database = database(
        "CREATE TABLE g1 (a INT);
         CREATE TABLE g2 (b INT) INHERITS (g1);
         CREATE TABLE g3 (c INT) INHERITS (g2);",
    );

    // The column list transits the whole chain, while the edge accessors stop
    // at one step, so a grandparent is reached through the parent.
    assert_eq!(column_names(&database, "g3"), ["a", "b", "c"]);
    assert_eq!(parent_names(&database, "g3"), ["g2"]);
    assert_eq!(parent_names(&database, "g2"), ["g1"]);

    let g1 = database
        .table_by_target(TargetName::new("g1", false), IdentifierCase::AsWritten)
        .expect("unambiguous lookup")
        .expect("table exists");
    let children: Vec<_> = g1
        .inheritors(&database)
        .expect("table is in this database")
        .map(|child| child.table_name().to_owned())
        .collect();
    assert_eq!(children, ["g2"]);
}

#[test]
fn several_parents_contribute_in_order_and_a_shared_column_merges() {
    let database = database(
        "CREATE TABLE a1 (shared TEXT, only_a INT);
         CREATE TABLE b1 (shared TEXT, only_b INT);
         CREATE TABLE c1 (own_col BOOLEAN) INHERITS (a1, b1);",
    );

    // PostgreSQL emits a notice and keeps one `shared`, in the position the
    // first parent gave it.
    assert_eq!(column_names(&database, "c1"), ["shared", "only_a", "only_b", "own_col"]);
    assert_eq!(local_column_names(&database, "c1"), ["own_col"]);
    assert_eq!(parent_names(&database, "c1"), ["a1", "b1"]);
}

#[test]
fn a_redeclared_column_keeps_the_position_the_parent_gave_it() {
    let database = database(
        "CREATE TABLE p2 (x INT, y TEXT);
         CREATE TABLE c2 (x INT, z BOOLEAN) INHERITS (p2);",
    );

    assert_eq!(column_names(&database, "c2"), ["x", "y", "z"]);
    // A column the child declares counts as its own even where a parent also
    // declares it, which is what `pg_attribute.attislocal` records.
    assert_eq!(local_column_names(&database, "c2"), ["x", "z"]);
}

#[test]
fn a_not_null_survives_whichever_side_states_it() {
    let database = database(
        "CREATE TABLE np (kept INT NOT NULL, loosened INT NOT NULL, plain INT);
         CREATE TABLE nc (loosened INT, tightened INT NOT NULL) INHERITS (np);",
    );

    let table = database
        .table_by_target(TargetName::new("nc", false), IdentifierCase::AsWritten)
        .expect("unambiguous lookup")
        .expect("table exists");
    let nullability: Vec<(String, bool)> = table
        .columns(&database)
        .expect("table is in this database")
        .map(|column| {
            (
                column.column_name().to_owned(),
                column.is_nullable(&database).expect("column is in this database"),
            )
        })
        .collect();

    assert_eq!(
        nullability,
        [
            ("kept".to_owned(), false),
            // A child cannot loosen a `NOT NULL` it inherits.
            ("loosened".to_owned(), false),
            ("plain".to_owned(), true),
            ("tightened".to_owned(), false),
        ]
    );
}

#[test]
fn a_child_receives_defaults_and_checks_but_no_key_of_its_own() {
    let database = database(
        "CREATE TABLE par (
             keyed INT PRIMARY KEY,
             uniq INT UNIQUE,
             defaulted INT NOT NULL DEFAULT 5,
             checked INT CHECK (checked > 0)
         );
         CREATE TABLE chi (own INT) INHERITS (par);",
    );

    let child = database
        .table_by_target(TargetName::new("chi", false), IdentifierCase::AsWritten)
        .expect("unambiguous lookup")
        .expect("table exists");

    assert_eq!(column_names(&database, "chi"), ["keyed", "uniq", "defaulted", "checked", "own"]);

    // A primary key, a unique constraint and the index behind them all stay
    // with the parent.
    assert_eq!(child.primary_key_columns(&database).expect("in database").count(), 0);
    assert_eq!(child.unique_indices(&database).expect("in database").count(), 0);

    // The check travels with the column it is written on.
    assert_eq!(child.check_constraints(&database).expect("in database").count(), 1);

    // The primary key is withheld but the `NOT NULL` it implies is not.
    let keyed = child
        .column("keyed", &database, IdentifierCase::AsWritten)
        .expect("lookup succeeds")
        .expect("column exists");
    assert!(!keyed.is_nullable(&database).expect("column is in this database"));

    let parent = database
        .table_by_target(TargetName::new("par", false), IdentifierCase::AsWritten)
        .expect("unambiguous lookup")
        .expect("table exists");
    assert_eq!(parent.primary_key_columns(&database).expect("in database").count(), 1);
}

#[test]
fn a_check_written_on_its_own_is_inherited_too() {
    let database = database(
        "CREATE TABLE tp (id INT, CONSTRAINT positive CHECK (id > 0));
         CREATE TABLE tc (extra INT) INHERITS (tp);",
    );

    let child = database
        .table_by_target(TargetName::new("tc", false), IdentifierCase::AsWritten)
        .expect("unambiguous lookup")
        .expect("table exists");
    assert_eq!(child.check_constraints(&database).expect("in database").count(), 1);
}

#[test]
fn a_partition_receives_every_column_of_the_table_it_partitions() {
    let database = database(
        "CREATE TABLE evt (id INT, happened_at DATE NOT NULL) PARTITION BY RANGE (happened_at);
         CREATE TABLE evt_2024 PARTITION OF evt
             FOR VALUES FROM ('2024-01-01') TO ('2025-01-01');",
    );

    // A partition cannot declare columns of its own, so every column is the
    // parent's and none is local.
    assert_eq!(column_names(&database, "evt_2024"), ["id", "happened_at"]);
    assert_eq!(local_column_names(&database, "evt_2024"), Vec::<String>::new());

    // The link is a partition link, and not an inheritance one.
    assert_eq!(root_name(&database, "evt_2024").as_deref(), Some("evt"));
    assert_eq!(parent_names(&database, "evt_2024"), Vec::<String>::new());
}

#[test]
fn a_column_a_parent_gains_later_reaches_the_child() {
    let database = database(
        "CREATE TABLE ap (a INT);
         CREATE TABLE ac (c INT) INHERITS (ap);
         ALTER TABLE ap ADD COLUMN b TEXT;",
    );

    // The child's own column already had its place when the parent gained
    // `b`, so the new column lands at the end rather than among the ones the
    // child started with. Measured against PostgreSQL, which answers the same.
    assert_eq!(column_names(&database, "ac"), ["a", "c", "b"]);
    assert_eq!(local_column_names(&database, "ac"), ["c"]);
}

#[test]
fn a_column_a_parent_renames_or_retypes_changes_in_the_child_too() {
    let database = database(
        "CREATE TABLE par (a INT, b INT, c INT);
         CREATE TABLE chi (own INT) INHERITS (par);
         ALTER TABLE par RENAME COLUMN b TO renamed;
         ALTER TABLE par ALTER COLUMN c TYPE BIGINT;",
    );

    assert_eq!(column_names(&database, "chi"), ["a", "renamed", "c", "own"]);

    let child = database
        .table_by_target(TargetName::new("chi", false), IdentifierCase::AsWritten)
        .expect("unambiguous lookup")
        .expect("table exists");
    let retyped = child
        .column("c", &database, IdentifierCase::AsWritten)
        .expect("lookup succeeds")
        .expect("column exists");
    assert_eq!(retyped.data_type(&database).name(&database), "BIGINT");
}

#[test]
fn a_column_a_parent_drops_leaves_the_child_too() {
    let database = database(
        "CREATE TABLE par (a INT, b INT);
         CREATE TABLE chi (own INT) INHERITS (par);
         CREATE TABLE grandchild (mine INT) INHERITS (chi);
         ALTER TABLE par DROP COLUMN a;",
    );

    assert_eq!(column_names(&database, "chi"), ["b", "own"]);
    assert_eq!(column_names(&database, "grandchild"), ["b", "own", "mine"]);
}

#[test]
fn a_child_cannot_drop_a_column_it_inherits() {
    assert!(matches!(
        parse(
            "CREATE TABLE par (a INT);
             CREATE TABLE chi (own INT) INHERITS (par);
             ALTER TABLE chi DROP COLUMN a;"
        ),
        Err(Error::InheritedColumnNotDroppable { ref table_name, ref column_name })
            if table_name == "chi" && column_name == "a"
    ));

    // Its own column is still its to drop.
    let database = database(
        "CREATE TABLE par (a INT);
         CREATE TABLE chi (own INT) INHERITS (par);
         ALTER TABLE chi DROP COLUMN own;",
    );
    assert_eq!(column_names(&database, "chi"), ["a"]);
}

#[test]
fn a_parent_in_another_schema_is_reached() {
    let database = database(
        "CREATE SCHEMA s1;
         CREATE TABLE s1.base (b INT);
         CREATE TABLE derived (d INT) INHERITS (s1.base);",
    );

    assert_eq!(column_names(&database, "derived"), ["b", "d"]);
    assert_eq!(parent_names(&database, "derived"), ["base"]);
}

#[test]
fn a_parent_the_input_never_created_is_refused() {
    assert!(matches!(
        parse("CREATE TABLE child (x INT) INHERITS (nonexistent_parent);"),
        Err(Error::ParentTableNotFound { ref parent_table, ref child_table })
            if parent_table == "nonexistent_parent" && child_table == "child"
    ));

    // A partition names its parent the same way and is refused the same way.
    assert!(matches!(
        parse("CREATE TABLE part PARTITION OF absent FOR VALUES IN (1);"),
        Err(Error::ParentTableNotFound { ref parent_table, .. }) if parent_table == "absent"
    ));
}

#[test]
fn a_parent_named_before_it_is_created_is_refused() {
    // PostgreSQL resolves the parent while running the statement, so a
    // forward reference fails there too, and a table cannot name itself.
    assert!(matches!(
        parse("CREATE TABLE a (x INT) INHERITS (b); CREATE TABLE b (y INT);"),
        Err(Error::ParentTableNotFound { ref parent_table, .. }) if parent_table == "b"
    ));
    assert!(matches!(
        parse("CREATE TABLE t (x INT) INHERITS (t);"),
        Err(Error::ParentTableNotFound { ref parent_table, .. }) if parent_table == "t"
    ));
}

#[test]
fn a_partition_column_entry_keeps_the_roots_type_and_collation() {
    // Measured on PostgreSQL 17 and 18: a column entry of `PARTITION OF` takes
    // the root's type and collation, and a `COLLATE` written on it is ignored,
    // even on a column whose type takes no collation.
    let db = database(
        "CREATE TABLE orders (id INT NOT NULL, note TEXT COLLATE \"C\") PARTITION BY RANGE (id);
         CREATE TABLE p PARTITION OF orders (note NOT NULL) FOR VALUES FROM (0) TO (10);
         CREATE TABLE q PARTITION OF orders (note COLLATE \"POSIX\") FOR VALUES FROM (10) TO (20);
         CREATE TABLE r PARTITION OF orders (id COLLATE \"C\") FOR VALUES FROM (20) TO (30);",
    );
    let note = |table: &str| {
        let note = db
            .table_by_target(TargetName::new(table, false), IdentifierCase::AsWritten)
            .expect("unambiguous lookup")
            .expect("table exists")
            .column("note", &db, IdentifierCase::AsWritten)
            .expect("lookup")
            .expect("received");
        let collation = match note.collation(&db).expect("held") {
            ColumnCollation::Named(named) => named.name().name().to_string(),
            other => format!("{other:?}"),
        };
        (note.data_type(&db).to_string(), collation, note.is_nullable(&db).expect("held"))
    };
    assert_eq!(note("p"), ("TEXT".to_string(), "C".to_string(), false));
    assert_eq!(note("q"), ("TEXT".to_string(), "C".to_string(), true));
    assert_eq!(note("r"), ("TEXT".to_string(), "C".to_string(), true));
}

#[test]
fn a_partition_names_only_columns_its_parent_declares() {
    // Measured on PostgreSQL 17 and 18: "column "missing" does not exist",
    // whichever option the partition writes on it.
    let root = "CREATE TABLE orders (id INT NOT NULL, note TEXT) PARTITION BY RANGE (id);";
    for written in ["missing NOT NULL", "missing DEFAULT 1", "note DEFAULT 'x', missing NOT NULL"] {
        let error = parse(&format!(
            "{root} CREATE TABLE p PARTITION OF orders ({written}) FOR VALUES FROM (0) TO (10);"
        ))
        .expect_err(written);
        assert!(
            matches!(
                &error,
                Error::IdentifierLookupError(LookupError::ColumnNotFound { table_name, column_name, .. })
                    if table_name == "orders" && column_name == "missing"
            ),
            "{written}: {error:?}"
        );
    }
    let db = database(&format!(
        "{root} CREATE TABLE p PARTITION OF orders (note DEFAULT 'x') FOR VALUES FROM (0) TO (10);"
    ));
    assert_eq!(column_names(&db, "p"), ["id", "note"]);
}

#[test]
fn a_partition_names_a_partitioned_parent() {
    // Measured on PostgreSQL 17 and 18: ""plain" is not partitioned", for a
    // bound and for `DEFAULT` alike, and for a partition that is not itself
    // partitioned.
    let schema = "CREATE TABLE plain (id INT);
         CREATE TABLE orders (id INT) PARTITION BY RANGE (id);
         CREATE TABLE leaf PARTITION OF orders FOR VALUES FROM (0) TO (10);";
    for (statement, parent) in [
        ("CREATE TABLE p PARTITION OF plain FOR VALUES FROM (0) TO (10);", "plain"),
        ("CREATE TABLE p PARTITION OF plain DEFAULT;", "plain"),
        ("CREATE TABLE p PARTITION OF leaf FOR VALUES FROM (0) TO (5);", "leaf"),
    ] {
        let error = parse(&format!("{schema} {statement}")).expect_err(statement);
        assert!(
            matches!(
                &error,
                Error::ParentNotPartitioned { table_name, parent_name }
                    if table_name == "p" && parent_name == parent
            ),
            "{statement}: {error:?}"
        );
    }
}

#[test]
fn no_table_inherits_from_a_partitioned_table() {
    // Measured on PostgreSQL 17 and 18: "cannot inherit from partitioned
    // table "orders"", also as one parent among several.
    let schema = "CREATE TABLE plain (id INT);
         CREATE TABLE orders (id INT) PARTITION BY RANGE (id);";
    for statement in
        ["CREATE TABLE c () INHERITS (orders);", "CREATE TABLE c () INHERITS (plain, orders);"]
    {
        let error = parse(&format!("{schema} {statement}")).expect_err(statement);
        assert!(
            matches!(
                &error,
                Error::InheritsFromPartitionedTable { table_name, parent_name }
                    if table_name == "c" && parent_name == "orders"
            ),
            "{statement}: {error:?}"
        );
    }
}

#[test]
fn a_partition_receives_every_column_it_redeclares() {
    // Measured on PostgreSQL 17 and 18: `attislocal` is false for every column
    // of a partition, options written on it included, and the partition cannot
    // drop one.
    let schema = "CREATE TABLE orders (id INT NOT NULL, note TEXT) PARTITION BY RANGE (id);
         CREATE TABLE p PARTITION OF orders (note DEFAULT 'x') FOR VALUES FROM (0) TO (10);";
    let db = database(schema);
    assert_eq!(local_column_names(&db, "p"), Vec::<String>::new());
    assert!(matches!(
        parse(&format!("{schema} ALTER TABLE p DROP COLUMN note;")),
        Err(Error::InheritedColumnNotDroppable { ref table_name, ref column_name })
            if table_name == "p" && column_name == "note"
    ));
}

#[test]
fn no_table_inherits_from_a_partition() {
    // Measured on PostgreSQL 17 and 18: "cannot inherit from partition "p"",
    // also as one parent among several.
    let schema = "CREATE TABLE plain (id INT);
         CREATE TABLE orders (id INT) PARTITION BY RANGE (id);
         CREATE TABLE p PARTITION OF orders FOR VALUES FROM (0) TO (10);";
    for statement in ["CREATE TABLE c () INHERITS (p);", "CREATE TABLE c () INHERITS (plain, p);"] {
        let error = parse(&format!("{schema} {statement}")).expect_err(statement);
        assert!(
            matches!(
                &error,
                Error::InheritsFromPartition { table_name, parent_name, .. }
                    if table_name == "c" && parent_name == "p"
            ),
            "{statement}: {error:?}"
        );
    }
}

#[test]
fn a_partitioned_table_inherits_from_nothing() {
    // Measured on PostgreSQL 17 and 18: "cannot create partitioned table as
    // inheritance child".
    for statement in [
        "CREATE TABLE pt (id INT) INHERITS (plain) PARTITION BY RANGE (id);",
        "CREATE TABLE pt () INHERITS (plain) PARTITION BY LIST (id);",
    ] {
        let error =
            parse(&format!("CREATE TABLE plain (id INT); {statement}")).expect_err(statement);
        assert!(
            matches!(&error, Error::PartitionedTableInherits { table_name } if table_name == "pt"),
            "{statement}: {error:?}"
        );
    }
}

#[test]
fn a_table_names_each_column_and_each_parent_once() {
    // Measured on PostgreSQL 17 and 18: "column specified more than once",
    // also when the column is received, and "would be inherited from more
    // than once" however the parent is spelled. The table is named as placed
    // on the search path, as the other parent refusals name it.
    let schema = "CREATE SCHEMA app; SET search_path = app;
         CREATE TABLE plain (id INT);
         CREATE TABLE orders (id INT NOT NULL, note TEXT) PARTITION BY RANGE (id);";
    for (statement, column) in [
        (
            "CREATE TABLE p PARTITION OF orders (note DEFAULT 'x', note NOT NULL)
                 FOR VALUES FROM (0) TO (10);",
            "note",
        ),
        (
            "CREATE TABLE p PARTITION OF orders (note NOT NULL, NOTE DEFAULT 'x')
                 FOR VALUES FROM (0) TO (10);",
            "note",
        ),
        ("CREATE TABLE p (x INT, x INT) INHERITS (plain);", "x"),
        ("CREATE TABLE p (id INT, id INT) INHERITS (plain);", "id"),
    ] {
        let error = parse(&format!("{schema} {statement}")).expect_err(statement);
        assert!(
            matches!(
                &error,
                Error::ColumnAlreadyExists { table_name, column_name, declaration: true }
                    if table_name == "p" && column_name == column
            ),
            "{statement}: {error:?}"
        );
    }
    for statement in [
        "CREATE TABLE c () INHERITS (plain, plain);",
        "CREATE TABLE c () INHERITS (plain, app.plain);",
        "CREATE TABLE c () INHERITS (plain, \"plain\");",
    ] {
        let error = parse(&format!("{schema} {statement}")).expect_err(statement);
        assert!(
            matches!(
                &error,
                Error::ParentRepeated { table_name, parent_name }
                    if table_name == "c" && parent_name == "plain"
            ),
            "{statement}: {error:?}"
        );
    }
    database(&format!(
        "{schema} CREATE SCHEMA other; CREATE TABLE other.plain (id INT);
         CREATE TABLE c () INHERITS (plain, other.plain);"
    ));
}

#[test]
fn a_received_generated_column_takes_no_default() {
    // Measured on PostgreSQL 17 and 18: "column inherits from generated
    // column but specifies default", for a partition and an inheriting child,
    // while redeclaring the column with an expression of its own is accepted.
    let schema = "CREATE TABLE g (a INT, b INT GENERATED ALWAYS AS (a * 2) STORED)
             PARTITION BY RANGE (a);
         CREATE TABLE gp (a INT, b INT GENERATED ALWAYS AS (a * 2) STORED);";
    for (statement, table) in [
        ("CREATE TABLE g1 PARTITION OF g (b DEFAULT 1) FOR VALUES FROM (0) TO (10);", "g1"),
        ("CREATE TABLE gc (b INT DEFAULT 1) INHERITS (gp);", "gc"),
    ] {
        let error = parse(&format!("{schema} {statement}")).expect_err(statement);
        assert!(
            matches!(
                &error,
                Error::DefaultOnInheritedGeneratedColumn { table_name, column_name }
                    if table_name == table && column_name == "b"
            ),
            "{statement}: {error:?}"
        );
    }
    database(&format!(
        "{schema}
         CREATE TABLE g2 PARTITION OF g (b NOT NULL) FOR VALUES FROM (10) TO (20);
         CREATE TABLE gc3 (b INT GENERATED ALWAYS AS (a * 3) STORED) INHERITS (gp);"
    ));
}

#[test]
fn redeclaring_an_inherited_column_with_another_type_is_refused() {
    assert!(matches!(
        parse(
            "CREATE TABLE p (x INT, y TEXT);
             CREATE TABLE c (x TEXT) INHERITS (p);"
        ),
        Err(Error::InheritedColumnTypeConflict { ref column_name, ref child_table, .. })
            if &**column_name == "x" && &**child_table == "c"
    ));

    // A narrower or wider integer is a different type, and so is a different
    // length on the same one.
    assert!(matches!(
        parse("CREATE TABLE p (x INT); CREATE TABLE c (x BIGINT) INHERITS (p);"),
        Err(Error::InheritedColumnTypeConflict { .. })
    ));
    assert!(matches!(
        parse("CREATE TABLE p (x VARCHAR(10)); CREATE TABLE c (x VARCHAR(20)) INHERITS (p);"),
        Err(Error::InheritedColumnTypeConflict { .. })
    ));
}

#[test]
fn another_spelling_of_the_same_type_is_not_a_conflict() {
    // PostgreSQL resolves both spellings to one type, so redeclaring is a
    // merge rather than a conflict.
    for (parent_type, child_type) in [
        ("INT", "INTEGER"),
        ("VARCHAR(10)", "CHARACTER VARYING(10)"),
        ("CHAR(4)", "NATIONAL CHARACTER(4)"),
        ("CHARACTER", "NATIONAL CHAR"),
        ("VARCHAR(10)", "NATIONAL CHARACTER VARYING(10)"),
        ("VARCHAR", "NATIONAL CHAR VARYING"),
        ("CHAR(4)", "NCHAR(4)"),
        ("VARCHAR(10)", "NCHAR VARYING(10)"),
        ("BOOL", "BOOLEAN"),
        ("DECIMAL(10,2)", "NUMERIC(10,2)"),
        ("TIMESTAMPTZ", "TIMESTAMP WITH TIME ZONE"),
    ] {
        let sql = format!(
            "CREATE TABLE p (x {parent_type});
             CREATE TABLE c (x {child_type}) INHERITS (p);"
        );
        let parsed = parse(&sql);
        assert!(
            parsed.is_ok(),
            "`{parent_type}` and `{child_type}` name one type, so redeclaring merges"
        );
        assert_eq!(column_names(&parsed.expect("checked above"), "c"), ["x"]);
    }
}

#[test]
fn a_type_the_model_cannot_place_is_accepted_rather_than_guessed_at() {
    // Refusing a legal schema costs more than missing a conflict the model
    // cannot see, so an unfamiliar spelling merges.
    let database = database(
        "CREATE TABLE p (shape GEOMETRY);
         CREATE TABLE c (shape GEOGRAPHY) INHERITS (p);",
    );
    assert_eq!(column_names(&database, "c"), ["shape"]);
}

#[test]
fn dropping_a_parent_needs_cascade_and_takes_the_children_with_it() {
    assert!(matches!(
        parse(
            "CREATE TABLE p (x INT);
             CREATE TABLE c (y INT) INHERITS (p);
             DROP TABLE p;"
        ),
        Err(Error::DropTableInheritedFrom { ref parent_table, ref child_table, .. })
            if parent_table == "p" && child_table == "c"
    ));

    let database = database(
        "CREATE TABLE p (x INT);
         CREATE TABLE c (y INT) INHERITS (p);
         CREATE TABLE grandchild (z INT) INHERITS (c);
         CREATE TABLE untouched (w INT);
         DROP TABLE p CASCADE;",
    );
    let remaining: Vec<_> = database.tables().map(|table| table.table_name().to_owned()).collect();
    assert_eq!(remaining, ["untouched"]);
}

#[test]
fn renaming_a_parent_keeps_the_edge() {
    let database = database(
        "CREATE TABLE p (x INT);
         CREATE TABLE c (y INT) INHERITS (p);
         ALTER TABLE p RENAME TO renamed;",
    );

    assert_eq!(parent_names(&database, "c"), ["renamed"]);
    assert_eq!(column_names(&database, "c"), ["x", "y"]);
}

#[test]
fn a_table_without_a_parent_is_left_alone() {
    let database = database("CREATE TABLE plain (a INT PRIMARY KEY, b TEXT);");

    assert_eq!(column_names(&database, "plain"), ["a", "b"]);
    assert_eq!(local_column_names(&database, "plain"), ["a", "b"]);
    assert_eq!(parent_names(&database, "plain"), Vec::<String>::new());

    let table = database
        .table_by_target(TargetName::new("plain", false), IdentifierCase::AsWritten)
        .expect("unambiguous lookup")
        .expect("table exists");
    assert_eq!(table.primary_key_columns(&database).expect("in database").count(), 1);
}

#[test]
fn the_accessors_answer_the_same_through_a_reference() {
    let database = database(
        "CREATE TABLE docs (id INT);
         CREATE TABLE secret_docs (classification TEXT) INHERITS (docs);
         CREATE TABLE evt (id INT) PARTITION BY RANGE (id);
         CREATE TABLE evt_low PARTITION OF evt FOR VALUES FROM (1) TO (9);",
    );
    let child = database
        .table_by_target(TargetName::new("secret_docs", false), IdentifierCase::AsWritten)
        .expect("unambiguous lookup")
        .expect("table exists");
    let by_reference = &child;

    assert_eq!(
        TableLike::inherits_from(by_reference, &database)
            .expect("in database")
            .map(|parent| parent.table_name().to_owned())
            .collect::<Vec<_>>(),
        ["docs"]
    );
    assert_eq!(
        TableLike::local_columns(by_reference, &database)
            .expect("in database")
            .map(|column| column.column_name().to_owned())
            .collect::<Vec<_>>(),
        ["classification"]
    );

    let parent = database
        .table_by_target(TargetName::new("docs", false), IdentifierCase::AsWritten)
        .expect("unambiguous lookup")
        .expect("table exists");
    let parent_reference = &parent;
    assert_eq!(TableLike::inheritors(parent_reference, &database).expect("in database").count(), 1);

    let root = database
        .table_by_target(TargetName::new("evt", false), IdentifierCase::AsWritten)
        .expect("unambiguous lookup")
        .expect("table exists");
    let root_reference = &root;
    assert_eq!(TableLike::partitions(root_reference, &database).expect("in database").count(), 1);
    assert_eq!(TableLike::partition_strategy(root_reference), Some(PartitionStrategy::Range));
    assert!(TableLike::is_partitioned(root_reference));
    assert!(!TableLike::is_partition(root_reference, &database).expect("in database"));

    let partition = database
        .table_by_target(TargetName::new("evt_low", false), IdentifierCase::AsWritten)
        .expect("unambiguous lookup")
        .expect("table exists");
    let partition_reference = &partition;
    assert_eq!(
        TableLike::partition_root(partition_reference, &database)
            .expect("in database")
            .map(|root| root.table_name().to_owned()),
        Some("evt".to_owned())
    );
    assert!(TableLike::is_partition(partition_reference, &database).expect("in database"));
}

#[test]
fn an_identity_stays_with_the_parent_while_a_stored_expression_comes_down() {
    let database = database(
        "CREATE TABLE par (
             counted INT GENERATED ALWAYS AS IDENTITY,
             base INT NOT NULL,
             doubled INT GENERATED ALWAYS AS (base * 2) STORED,
             labelled TEXT COLLATE \"C\"
         );
         CREATE TABLE chi (own INT) INHERITS (par);",
    );

    assert_eq!(column_names(&database, "chi"), ["counted", "base", "doubled", "labelled", "own"]);

    let child = database
        .table_by_target(TargetName::new("chi", false), IdentifierCase::AsWritten)
        .expect("unambiguous lookup")
        .expect("table exists");
    let parent = database
        .table_by_target(TargetName::new("par", false), IdentifierCase::AsWritten)
        .expect("unambiguous lookup")
        .expect("table exists");
    // Nullability as PostgreSQL reports it for the child. The identity is
    // withheld but the `NOT NULL` it implies is not, which is why `counted`
    // is not nullable even though nothing spells it.
    for (name, nullable) in
        [("counted", false), ("base", false), ("doubled", true), ("labelled", true)]
    {
        assert_eq!(
            column(child, name, &database)
                .is_nullable(&database)
                .expect("column is in this database"),
            nullable,
            "`{name}` nullability"
        );
    }

    // The declaration itself is the parent's, whatever it says.
    for name in ["counted", "base", "doubled", "labelled"] {
        assert_eq!(
            column(child, name, &database).data_type(&database).name(&database),
            column(parent, name, &database).data_type(&database).name(&database),
            "`{name}` keeps the parent's type"
        );
    }
    assert_eq!(
        column(parent, "counted", &database).identity_generation(&database),
        Some(IdentityGeneration::Always)
    );
    for name in ["counted", "base", "doubled", "labelled"] {
        assert_eq!(
            column(child, name, &database).identity_generation(&database),
            None,
            "`{name}` is no identity in the child"
        );
    }

    // The identity does not reach the child as a key or a sequence of its
    // own, so the child has neither.
    assert_eq!(child.primary_key_columns(&database).expect("in database").count(), 0);
    assert_eq!(child.unique_indices(&database).expect("in database").count(), 0);

    assert_eq!(local_column_names(&database, "chi"), ["own"]);
}

#[test]
fn a_grandparent_reached_through_two_parents_contributes_once() {
    let database = database(
        "CREATE TABLE top (shared INT);
         CREATE TABLE left_branch (l INT) INHERITS (top);
         CREATE TABLE right_branch (r INT) INHERITS (top);
         CREATE TABLE bottom (b INT) INHERITS (left_branch, right_branch);",
    );

    // `shared` arrives down both branches and merges into one column.
    assert_eq!(column_names(&database, "bottom"), ["shared", "l", "r", "b"]);
    assert_eq!(local_column_names(&database, "bottom"), ["b"]);
}

#[test]
fn a_column_dropped_at_the_top_of_a_diamond_goes_exactly_once() {
    // `bottom` is reached down both branches, so the drop has to arrive there
    // once rather than twice.
    let database = database(
        "CREATE TABLE top (shared INT);
         CREATE TABLE left_branch (l INT) INHERITS (top);
         CREATE TABLE right_branch (r INT) INHERITS (top);
         CREATE TABLE bottom (b INT) INHERITS (left_branch, right_branch);
         ALTER TABLE top DROP COLUMN shared;",
    );

    assert_eq!(column_names(&database, "bottom"), ["l", "r", "b"]);
    assert_eq!(column_names(&database, "left_branch"), ["l"]);
}

#[test]
fn a_column_added_to_a_grandparent_reaches_the_grandchild() {
    let database = database(
        "CREATE TABLE g1 (a INT);
         CREATE TABLE g2 (b INT) INHERITS (g1);
         CREATE TABLE g3 (c INT) INHERITS (g2);
         ALTER TABLE g1 ADD COLUMN late TEXT;",
    );

    assert_eq!(column_names(&database, "g2"), ["a", "b", "late"]);
    assert_eq!(column_names(&database, "g3"), ["a", "b", "c", "late"]);
    // The added column is the parent's in both, so neither counts it as local.
    assert_eq!(local_column_names(&database, "g2"), ["b"]);
    assert_eq!(local_column_names(&database, "g3"), ["c"]);
}

#[test]
fn a_renamed_inherited_column_is_still_the_parents() {
    let database = database(
        "CREATE TABLE par (a INT);
         CREATE TABLE chi (own INT) INHERITS (par);
         ALTER TABLE par RENAME COLUMN a TO renamed;",
    );

    assert_eq!(column_names(&database, "chi"), ["renamed", "own"]);
    // The rename has to follow into the record of what the child inherits,
    // or the child starts claiming the column as its own.
    assert_eq!(local_column_names(&database, "chi"), ["own"]);
}

#[test]
fn a_child_cannot_rename_a_column_it_inherits() {
    // Measured on PostgreSQL 17 and 18: "cannot rename inherited column", with
    // or without `ONLY`, for a column the child redeclares and merges, for a
    // column of a second parent, and for a partition's column. A column the
    // child adds itself renames freely.
    let schema = "CREATE TABLE parent (id INT, note TEXT);
         CREATE TABLE other (a INT);
         CREATE TABLE child (extra INT) INHERITS (parent);
         CREATE TABLE merged (note TEXT, a INT) INHERITS (parent, other);
         CREATE TABLE orders (id INT, note TEXT) PARTITION BY RANGE (id);
         CREATE TABLE part PARTITION OF orders FOR VALUES FROM (0) TO (10);";
    for (statement, table, column) in [
        ("ALTER TABLE child RENAME COLUMN note TO n;", "child", "note"),
        ("ALTER TABLE ONLY child RENAME COLUMN note TO n;", "child", "note"),
        ("ALTER TABLE merged RENAME COLUMN note TO n;", "merged", "note"),
        ("ALTER TABLE merged RENAME COLUMN a TO b;", "merged", "a"),
        ("ALTER TABLE part RENAME COLUMN note TO n;", "part", "note"),
    ] {
        let error = parse(&format!("{schema} {statement}")).expect_err(statement);
        assert!(
            matches!(
                &error,
                Error::InheritedColumnNotRenamable { table_name, column_name }
                    if table_name == table && column_name == column
            ),
            "{statement}: {error:?}"
        );
    }
    let renamed = database(&format!("{schema} ALTER TABLE child RENAME COLUMN extra TO e;"));
    assert_eq!(column_names(&renamed, "child"), ["id", "note", "e"]);
}

#[test]
fn types_that_differ_only_in_width_or_precision_are_a_conflict() {
    // Each pair names two different PostgreSQL types, so redeclaring is
    // refused rather than merged.
    for (parent_type, child_type) in [
        ("SMALLINT", "INT"),
        ("REAL", "DOUBLE PRECISION"),
        ("UUID", "TEXT"),
        ("CHARACTER VARYING(10)", "CHARACTER VARYING(20)"),
        ("NUMERIC(10,2)", "NUMERIC"),
        ("NUMERIC(10)", "NUMERIC(10,2)"),
        ("VARCHAR(10)", "VARCHAR"),
        ("TIMESTAMP", "TIMESTAMPTZ"),
        ("CHAR(3)", "VARCHAR(3)"),
        ("NATIONAL CHARACTER(4)", "CHAR(5)"),
        ("NATIONAL CHAR VARYING(3)", "CHAR(3)"),
        ("NCHAR(4)", "NCHAR VARYING(4)"),
        // Two shapes of the same idea are still two types, so a typo in the
        // table that collapsed either pair would be caught here.
        ("JSON", "JSONB"),
        ("DATE", "TIMESTAMP"),
        ("BYTEA", "TEXT"),
    ] {
        let sql = format!(
            "CREATE TABLE p (x {parent_type});
             CREATE TABLE c (x {child_type}) INHERITS (p);"
        );
        assert!(
            matches!(parse(&sql), Err(Error::InheritedColumnTypeConflict { .. })),
            "`{parent_type}` and `{child_type}` are different types, so redeclaring is refused"
        );
    }
}

#[test]
fn types_spelled_without_their_optional_size_still_match() {
    for shared_type in [
        "SMALLINT",
        "REAL",
        "DOUBLE PRECISION",
        "UUID",
        "NUMERIC",
        "NUMERIC(10)",
        "VARCHAR",
        "JSON",
        "JSONB",
        "DATE",
        "BYTEA",
    ] {
        let sql = format!(
            "CREATE TABLE p (x {shared_type});
             CREATE TABLE c (x {shared_type}) INHERITS (p);"
        );
        let parsed = parse(&sql);
        assert!(parsed.is_ok(), "`{shared_type}` redeclared as itself merges");
        assert_eq!(column_names(&parsed.expect("checked above"), "c"), ["x"]);
    }
}

#[test]
fn an_identity_spelled_the_other_way_is_withheld_just_the_same() {
    // `INHERITS` is PostgreSQL syntax, but the generic dialect accepts it
    // alongside the `IDENTITY(seed, step)` spelling other databases use. That
    // spelling is a different node, and it has to be withheld from the child
    // too, or the child would carry a sequence of its own.
    let database = ParserDB::<GenericDialect>::parse(
        "CREATE TABLE par (counted INT IDENTITY(1,1), plain INT);
         CREATE TABLE chi (own INT) INHERITS (par);",
    )
    .expect("schema parses");

    assert_eq!(column_names(&database, "chi"), ["counted", "plain", "own"]);

    let child = database
        .table_by_target(TargetName::new("chi", false), IdentifierCase::AsWritten)
        .expect("unambiguous lookup")
        .expect("table exists");
    let counted = child
        .column("counted", &database, IdentifierCase::AsWritten)
        .expect("lookup succeeds")
        .expect("column exists");
    // The identity is gone but the `NOT NULL` it implies stays.
    assert!(!counted.is_nullable(&database).expect("column is in this database"));
    assert_eq!(child.primary_key_columns(&database).expect("in database").count(), 0);
}

#[test]
fn an_unbounded_length_compares_like_any_other() {
    // `VARCHAR(MAX)` carries its length as a marker rather than a number, so
    // it needs its own comparison or every redeclaration of it would look
    // like a conflict.
    let database = ParserDB::<GenericDialect>::parse(
        "CREATE TABLE p (x VARCHAR(MAX));
         CREATE TABLE c (x VARCHAR(MAX)) INHERITS (p);",
    )
    .expect("the same unbounded length merges");
    assert_eq!(column_names(&database, "c"), ["x"]);

    assert!(matches!(
        ParserDB::<GenericDialect>::parse(
            "CREATE TABLE p (x VARCHAR(MAX));
             CREATE TABLE c (x VARCHAR(10)) INHERITS (p);"
        ),
        Err(Error::InheritedColumnTypeConflict { .. })
    ));
}

#[test]
fn a_partition_receives_the_roots_keys_and_an_inheritor_does_not() {
    // PostgreSQL enforces a root's primary key across every partition, so the
    // partition carries it. An `INHERITS` child may hold a row whose key
    // duplicates one of the parent's, so it carries none of it.
    //
    // Every key of a partitioned table has to contain its partitioning
    // columns, which is why the unique constraint here names `id` as well.
    let database = database(
        "CREATE TABLE target (id INT PRIMARY KEY);
         CREATE TABLE root (
             id INT PRIMARY KEY,
             ref_id INT REFERENCES target (id),
             code TEXT,
             UNIQUE (id, code)
         ) PARTITION BY RANGE (id);
         CREATE TABLE part PARTITION OF root FOR VALUES FROM (1) TO (100);
         CREATE TABLE parent (
             id INT PRIMARY KEY,
             ref_id INT REFERENCES target (id),
             code TEXT,
             UNIQUE (id, code)
         );
         CREATE TABLE child (extra TEXT) INHERITS (parent);",
    );

    let part = database
        .table_by_target(TargetName::new("part", false), IdentifierCase::AsWritten)
        .expect("unambiguous lookup")
        .expect("table exists");
    assert_eq!(
        part.primary_key_columns(&database)
            .expect("in database")
            .map(|column| column.column_name().to_owned())
            .collect::<Vec<_>>(),
        ["id"]
    );
    // The key's own index and the one behind `UNIQUE (id, code)`.
    assert_eq!(part.unique_indices(&database).expect("in database").count(), 2);
    assert_eq!(part.foreign_keys(&database).expect("in database").count(), 1);

    let child = database
        .table_by_target(TargetName::new("child", false), IdentifierCase::AsWritten)
        .expect("unambiguous lookup")
        .expect("table exists");
    assert_eq!(child.primary_key_columns(&database).expect("in database").count(), 0);
    assert_eq!(child.unique_indices(&database).expect("in database").count(), 0);
    assert_eq!(child.foreign_keys(&database).expect("in database").count(), 0);
}

#[test]
fn a_partition_receives_the_roots_identity() {
    // No accessor reports an identity, so this reads the declaration the
    // model holds. An `INHERITS` child must not carry one, or it would own a
    // sequence of its own, while a partition draws on the root's, which
    // PostgreSQL reports as `attidentity = 'a'` on the partition too.
    let database = database(
        "CREATE TABLE root (id INT GENERATED ALWAYS AS IDENTITY, payload TEXT)
             PARTITION BY RANGE (id);
         CREATE TABLE part PARTITION OF root FOR VALUES FROM (1) TO (9);
         CREATE TABLE parent (id INT GENERATED ALWAYS AS IDENTITY, payload TEXT);
         CREATE TABLE child (extra TEXT) INHERITS (parent);",
    );

    let carries_identity = |table_name: &str| {
        database
            .table_by_target(TargetName::new(table_name, false), IdentifierCase::AsWritten)
            .expect("unambiguous lookup")
            .expect("table exists")
            .columns
            .iter()
            .find(|column| column.name.value == "id")
            .expect("column exists")
            .options
            .iter()
            .any(|option| {
                matches!(
                    option.option,
                    sqlparser::ast::ColumnOption::Generated { generation_expr: None, .. }
                )
            })
    };
    assert!(carries_identity("part"));
    assert!(!carries_identity("child"));

    // Either way the `NOT NULL` an identity implies is kept, which PostgreSQL
    // records as a not-null constraint on the partition as well.
    for table_name in ["part", "child"] {
        let table = database
            .table_by_target(TargetName::new(table_name, false), IdentifierCase::AsWritten)
            .expect("unambiguous lookup")
            .expect("table exists");
        assert!(!column(table, "id", &database).is_nullable(&database).expect("in database"));
    }
}

#[test]
fn a_root_answers_its_partitions_and_a_parent_its_inheritors() {
    let database = database(
        "CREATE TABLE root (id INT) PARTITION BY RANGE (id);
         CREATE TABLE part_low PARTITION OF root FOR VALUES FROM (1) TO (9);
         CREATE TABLE part_high PARTITION OF root FOR VALUES FROM (9) TO (99);
         CREATE TABLE parent (id INT);
         CREATE TABLE child (extra TEXT) INHERITS (parent);",
    );

    let root = database
        .table_by_target(TargetName::new("root", false), IdentifierCase::AsWritten)
        .expect("unambiguous lookup")
        .expect("table exists");
    let partitions: Vec<_> = root
        .partitions(&database)
        .expect("in database")
        .map(|partition| partition.table_name().to_owned())
        .collect();
    assert_eq!(partitions, ["part_high", "part_low"]);
    assert_eq!(root.inheritors(&database).expect("in database").count(), 0);

    let parent = database
        .table_by_target(TargetName::new("parent", false), IdentifierCase::AsWritten)
        .expect("unambiguous lookup")
        .expect("table exists");
    assert_eq!(parent.partitions(&database).expect("in database").count(), 0);
    assert_eq!(parent.inheritors(&database).expect("in database").count(), 1);
    assert!(!parent.is_partition(&database).expect("in database"));
}

#[test]
fn a_root_with_no_partitions_is_still_partitioned() {
    // PostgreSQL refuses a row into a partitioned table with no partition to
    // route it to, so the root holds no rows of its own from the moment it is
    // written. An empty list of partitions cannot say that.
    let database = database(
        "CREATE TABLE root (id INT) PARTITION BY HASH (id);
         CREATE TABLE plain (id INT);",
    );

    let root = database
        .table_by_target(TargetName::new("root", false), IdentifierCase::AsWritten)
        .expect("unambiguous lookup")
        .expect("table exists");
    assert!(root.is_partitioned());
    assert_eq!(root.partitions(&database).expect("in database").count(), 0);

    let plain = database
        .table_by_target(TargetName::new("plain", false), IdentifierCase::AsWritten)
        .expect("unambiguous lookup")
        .expect("table exists");
    assert!(!plain.is_partitioned());
}

#[test]
fn every_partitioning_strategy_is_read_whatever_its_spelling() {
    // PostgreSQL takes the strategy as a plain identifier and folds its case,
    // so a quoted or mixed-case spelling names the same one. All three
    // spellings of `RANGE` below record `partstrat = 'r'`.
    let database = database(
        "CREATE TABLE by_range (id INT) PARTITION BY RANGE (id);
         CREATE TABLE by_list (region TEXT) PARTITION BY LIST (region);
         CREATE TABLE by_hash (id INT) PARTITION BY HASH (id);
         CREATE TABLE mixed_case (id INT) PARTITION BY rAnGe (id);
         CREATE TABLE quoted (id INT) PARTITION BY \"RANGE\" (id);
         CREATE TABLE several (a INT, b INT) PARTITION BY RANGE (a, b);
         CREATE TABLE computed (a INT, b INT) PARTITION BY RANGE ((a + b));",
    );

    let strategy = |name: &str| {
        database
            .table_by_target(TargetName::new(name, false), IdentifierCase::AsWritten)
            .expect("unambiguous lookup")
            .expect("table exists")
            .partition_strategy()
    };
    assert_eq!(strategy("by_range"), Some(PartitionStrategy::Range));
    assert_eq!(strategy("by_list"), Some(PartitionStrategy::List));
    assert_eq!(strategy("by_hash"), Some(PartitionStrategy::Hash));
    assert_eq!(strategy("mixed_case"), Some(PartitionStrategy::Range));
    assert_eq!(strategy("quoted"), Some(PartitionStrategy::Range));
    assert_eq!(strategy("several"), Some(PartitionStrategy::Range));
    assert_eq!(strategy("computed"), Some(PartitionStrategy::Range));
}

#[test]
fn a_partitioning_expression_of_another_dialect_is_not_a_strategy() {
    // BigQuery writes an ordinary table's storage layout into the very same
    // clause, and such a table does hold its own rows, so it is not a root.
    // The clause reaches this crate as a call, as a bare column, and as a
    // call to a qualified user function, and none of the three names a
    // strategy.
    let database = ParserDB::<BigQueryDialect>::parse(
        "CREATE TABLE by_call (ts TIMESTAMP, id INT64) PARTITION BY DATE(ts);
         CREATE TABLE by_column (ts TIMESTAMP) PARTITION BY _PARTITIONDATE;
         CREATE TABLE by_qualified_call (ts TIMESTAMP) PARTITION BY dataset.udf(ts);",
    )
    .expect("schema parses");

    for name in ["by_call", "by_column", "by_qualified_call"] {
        let table = database
            .table_by_target(TargetName::new(name, false), IdentifierCase::AsWritten)
            .expect("unambiguous lookup")
            .expect("table exists");
        assert_eq!(table.partition_strategy(), None);
        assert!(!table.is_partitioned());
    }
}

#[test]
fn a_partition_can_itself_be_partitioned() {
    // PostgreSQL answers `relkind = 'p'` and `relispartition = true` for the
    // middle table, so belonging to a root and having partitions are two
    // separate facts about one table.
    //
    // Both partitioning columns have to sit in the key, since each level
    // partitions on one of them.
    let database = database(
        "CREATE TABLE top (id INT, region TEXT, PRIMARY KEY (id, region))
             PARTITION BY RANGE (id);
         CREATE TABLE middle PARTITION OF top
             FOR VALUES FROM (1) TO (9) PARTITION BY LIST (region);
         CREATE TABLE leaf PARTITION OF middle FOR VALUES IN ('eu');",
    );

    let middle = database
        .table_by_target(TargetName::new("middle", false), IdentifierCase::AsWritten)
        .expect("unambiguous lookup")
        .expect("table exists");
    assert!(middle.is_partition(&database).expect("in database"));
    assert!(middle.is_partitioned());
    assert_eq!(middle.partition_strategy(), Some(PartitionStrategy::List));
    assert_eq!(root_name(&database, "middle").as_deref(), Some("top"));

    // The root's key reaches the whole chain, one level at a time.
    let leaf = database
        .table_by_target(TargetName::new("leaf", false), IdentifierCase::AsWritten)
        .expect("unambiguous lookup")
        .expect("table exists");
    assert!(leaf.is_partition(&database).expect("in database"));
    assert!(!leaf.is_partitioned());
    assert_eq!(
        leaf.primary_key_columns(&database)
            .expect("in database")
            .map(|column| column.column_name().to_owned())
            .collect::<Vec<_>>(),
        ["id", "region"]
    );
    assert_eq!(root_name(&database, "leaf").as_deref(), Some("middle"));
}

/// The text of every check of `table_name`, sorted.
fn check_texts<D: ParserDialect>(database: &ParserDB<D>, table_name: &str) -> Vec<String> {
    let mut texts: Vec<String> = database
        .table_by_target(TargetName::new(table_name, false), IdentifierCase::AsWritten)
        .expect("unambiguous lookup")
        .expect("table exists")
        .check_constraints(database)
        .expect("table is in this database")
        .map(|check| check.expression(database).to_string())
        .collect();
    texts.sort();
    texts
}

/// PostgreSQL binds a reference qualified by the parent's name to its column
/// when it stores the parent's check or generated column, so the child's copy
/// reads the child's own column and the parent keeps its spelling.
#[test]
fn a_child_copy_drops_the_qualifier_naming_the_parent() {
    let database = database(
        "CREATE TABLE par (
             a INT CHECK (par.a > 0),
             b INT GENERATED ALWAYS AS (par.a * 2) STORED,
             CONSTRAINT bounded CHECK (public.par.a < 100)
         );
         CREATE TABLE chi () INHERITS (par);",
    );

    assert_eq!(check_texts(&database, "chi"), ["a < 100", "a > 0"]);
    assert_eq!(check_texts(&database, "par"), ["par.a > 0", "public.par.a < 100"]);
    let child = database
        .table_by_target(TargetName::new("chi", false), IdentifierCase::AsWritten)
        .expect("unambiguous lookup")
        .expect("table exists");
    let generated = column(child, "b", &database).generation_expression().expect("b is generated");
    assert_eq!(generated.to_string(), "a * 2");
}

/// The copy is still the parent's, so dropping the parent's check takes the
/// child's along.
#[test]
fn a_child_copy_without_the_qualifier_follows_the_parent_drop() {
    let database = database(
        "CREATE TABLE par (a INT, CONSTRAINT bounded CHECK (par.a < 100));
         CREATE TABLE chi () INHERITS (par);
         ALTER TABLE par DROP CONSTRAINT bounded;",
    );

    assert_eq!(check_texts(&database, "chi"), Vec::<String>::new());
}

#[test]
fn a_partition_copy_drops_the_qualifier_naming_its_root() {
    let database = database(
        "CREATE TABLE root (a INT, CHECK (root.a > 0)) PARTITION BY RANGE (a);
         CREATE TABLE part PARTITION OF root FOR VALUES FROM (0) TO (10);",
    );

    assert_eq!(check_texts(&database, "part"), ["a > 0"]);
}

/// A column with whether it accepts `NULL` and the name of its `NOT NULL`.
type MergedColumn = (String, bool, Option<String>);

/// Each column of `table_name` as a [`MergedColumn`], then the names of its
/// checks.
fn merged_constraints<D: ParserDialect>(
    database: &ParserDB<D>,
    table_name: &str,
) -> (Vec<MergedColumn>, Vec<Option<String>>) {
    let table = database
        .table_by_target(TargetName::new(table_name, false), IdentifierCase::AsWritten)
        .expect("unambiguous lookup")
        .expect("table is recorded");
    let owned = |name: Result<Option<std::borrow::Cow<'_, str>>, LookupError>| {
        name.expect("held").map(std::borrow::Cow::into_owned)
    };
    let columns = table
        .columns(database)
        .expect("held")
        .map(|column| {
            (
                column.column_name().to_owned(),
                column.is_nullable(database).expect("held"),
                owned(column.not_null_constraint_name(database)),
            )
        })
        .collect();
    let checks = table
        .check_constraints(database)
        .expect("held")
        .map(|check| owned(check.constraint_name(database)))
        .collect();
    (columns, checks)
}

#[test]
fn a_column_two_parents_declare_carries_the_constraints_of_both() {
    let first = "CREATE TABLE p (b INT);";
    let column = |name: &str, not_null: Option<&str>| {
        (name.to_owned(), not_null.is_none(), not_null.map(str::to_owned))
    };
    let checks =
        |names: &[&str]| names.iter().map(|name| Some((*name).to_owned())).collect::<Vec<_>>();
    for (second, child, columns, expected_checks) in [
        (
            "CREATE TABLE q (b INT CONSTRAINT k CHECK (b > 0));",
            "CREATE TABLE c () INHERITS (p, q);",
            vec![column("b", None)],
            checks(&["k"]),
        ),
        (
            "CREATE TABLE q (b INT CHECK (b > 0));",
            "CREATE TABLE c () INHERITS (p, q);",
            vec![column("b", None)],
            checks(&["q_b_check"]),
        ),
        (
            "CREATE TABLE q (b INT NOT NULL);",
            "CREATE TABLE c () INHERITS (p, q);",
            vec![column("b", Some("q_b_not_null"))],
            vec![],
        ),
        (
            "CREATE TABLE q (b INT CONSTRAINT nn NOT NULL);",
            "CREATE TABLE c () INHERITS (p, q);",
            vec![column("b", Some("nn"))],
            vec![],
        ),
        (
            "CREATE TABLE q (b INT, a INT CHECK (a > b)); CREATE TABLE r (b INT, a INT);",
            "CREATE TABLE c () INHERITS (r, q);",
            vec![column("b", None), column("a", None)],
            checks(&["q_check"]),
        ),
        (
            "CREATE TABLE q (b INT NOT NULL); CREATE TABLE r (b INT CONSTRAINT k CHECK (b > 0));",
            "CREATE TABLE c () INHERITS (q, r);",
            vec![column("b", Some("q_b_not_null"))],
            checks(&["k"]),
        ),
        // A child redeclaring the column keeps what the second parent adds.
        (
            "CREATE TABLE q (b INT CONSTRAINT k CHECK (b > 0) NOT NULL);",
            "CREATE TABLE c (b INT) INHERITS (p, q);",
            vec![column("b", Some("q_b_not_null"))],
            checks(&["k"]),
        ),
        // The same check from both parents is one check.
        (
            "CREATE TABLE q (b INT CONSTRAINT k CHECK (b > 0)); CREATE TABLE r (b INT CONSTRAINT k CHECK ((b) > 0));",
            "CREATE TABLE c () INHERITS (q, r);",
            vec![column("b", None)],
            checks(&["k"]),
        ),
        (
            "CREATE TABLE q (b INT CONSTRAINT k CHECK (b > 0) NO INHERIT);",
            "CREATE TABLE c () INHERITS (p, q);",
            vec![column("b", None)],
            vec![],
        ),
    ] {
        let sql = format!("{first} {second} {child}");
        assert_eq!(merged_constraints(&database(&sql), "c"), (columns, expected_checks), "{sql}");
    }

    // Dropping the second parent's constraints reaches the child's copies.
    let sql = "CREATE TABLE p (b INT); CREATE TABLE q (b INT CONSTRAINT k CHECK (b > 0) CONSTRAINT nn NOT NULL);
         CREATE TABLE c () INHERITS (p, q);
         ALTER TABLE q DROP CONSTRAINT k; ALTER TABLE q DROP CONSTRAINT nn;";
    assert_eq!(merged_constraints(&database(sql), "c"), (vec![column("b", None)], vec![]), "{sql}");
}

#[test]
fn two_parents_naming_a_check_alike_must_agree_on_it() {
    let sql = "CREATE TABLE q (b INT CONSTRAINT k CHECK (b > 0)); CREATE TABLE r (b INT CONSTRAINT k CHECK (b > 1));
         CREATE TABLE c () INHERITS (q, r);";
    let error = parse(sql).expect_err(sql);
    let postgres = error.postgres_error().expect("PostgreSQL refuses it");
    assert_eq!(
        (postgres.sqlstate().to_string().as_str(), postgres.message()),
        (
            "42710",
            "check constraint name \"k\" appears multiple times but with different expressions"
        ),
    );
}

#[test]
fn two_parents_collating_a_column_apart_conflict() {
    for second in ["TEXT COLLATE \"POSIX\"", "TEXT"] {
        let sql = format!(
            "CREATE TABLE a (b TEXT COLLATE \"C\"); CREATE TABLE p (b {second});
             CREATE TABLE c () INHERITS (a, p);"
        );
        let error = parse(&sql).expect_err(&sql);
        let postgres = error.postgres_error().expect(&sql);
        assert_eq!(
            (postgres.sqlstate().to_string().as_str(), postgres.message()),
            ("42P21", "inherited column \"b\" has a collation conflict"),
            "{sql}"
        );
    }
}

#[test]
fn two_parents_collating_a_column_alike_merge() {
    let db = database(
        "CREATE TABLE a (b TEXT COLLATE \"C\"); CREATE TABLE p (b TEXT COLLATE \"C\");
         CREATE TABLE c () INHERITS (a, p);",
    );
    let column = db
        .table_by_target(TargetName::new("c", false), IdentifierCase::AsWritten)
        .expect("unambiguous lookup")
        .expect("table exists")
        .column("b", &db, IdentifierCase::AsWritten)
        .expect("lookup")
        .expect("received");
    let collation = match column.collation(&db).expect("held") {
        ColumnCollation::Named(named) => named.name().name().to_string(),
        other => format!("{other:?}"),
    };
    assert_eq!(collation, "C");
}

#[test]
fn a_column_two_parents_declare_merges_their_definitions() {
    let parents = "CREATE TABLE p (a INT, b INT);
         CREATE TABLE d5 (a INT, b INT DEFAULT 5); CREATE TABLE d5b (a INT, b INT DEFAULT (5));
         CREATE TABLE d6 (a INT, b INT DEFAULT 6);
         CREATE TABLE g2 (a INT, b INT GENERATED ALWAYS AS (a * 2) STORED);
         CREATE TABLE g2b (a INT, b INT GENERATED ALWAYS AS ((a) * 2) STORED);
         CREATE TABLE g3 (a INT, b INT GENERATED ALWAYS AS (a * 3) STORED);
         CREATE TABLE v2 (a INT, b INT GENERATED ALWAYS AS (a * 2) VIRTUAL);
         CREATE TABLE t (a INT, b TEXT); CREATE TABLE i (a INT, b INTEGER);
         CREATE TABLE c5 (a INT, b VARCHAR(5)); CREATE TABLE c6 (a INT, b VARCHAR(6));
         CREATE TABLE n (a INT, b INT NOT NULL);";
    let column_b = |database: &ParserDB<PostgreSqlDialect>| {
        let table = database
            .table_by_target(TargetName::new("c", false), IdentifierCase::AsWritten)
            .expect("unambiguous lookup")
            .expect("table is recorded");
        let column = table
            .columns(database)
            .expect("held")
            .find(|column| column.column_name() == "b")
            .expect("column b");
        let rendered =
            |expression: Option<&sqlparser::ast::Expr>| expression.map(ToString::to_string);
        (rendered(column.default_expression()), rendered(column.generation_expression()))
    };
    for (child, default, generation) in [
        ("CREATE TABLE c () INHERITS (p, d5);", Some("5"), None),
        ("CREATE TABLE c () INHERITS (d5, p);", Some("5"), None),
        ("CREATE TABLE c () INHERITS (d5, d5b);", Some("5"), None),
        ("CREATE TABLE c () INHERITS (n, d5);", Some("5"), None),
        ("CREATE TABLE c (b INT DEFAULT 7) INHERITS (d5, d6);", Some("7"), None),
        ("CREATE TABLE c () INHERITS (g2, g2b);", None, Some("a * 2")),
        (
            "CREATE TABLE c (a INT, b INT GENERATED ALWAYS AS (a * 4) STORED) INHERITS (g2, g3);",
            None,
            Some("a * 4"),
        ),
        ("CREATE TABLE c () INHERITS (p, i);", None, None),
    ] {
        let sql = format!("{parents} {child}");
        assert_eq!(
            column_b(&database(&sql)),
            (default.map(str::to_owned), generation.map(str::to_owned)),
            "{sql}"
        );
    }
    let type_conflict = ("42804", "inherited column \"b\" has a type conflict");
    let generation_conflict = ("42804", "inherited column \"b\" has a generation conflict");
    for (child, (state, message)) in [
        (
            "CREATE TABLE c () INHERITS (d5, d6);",
            ("42611", "column \"b\" inherits conflicting default values"),
        ),
        (
            "CREATE TABLE c () INHERITS (g2, g3);",
            ("42611", "column \"b\" inherits conflicting generation expressions"),
        ),
        ("CREATE TABLE c () INHERITS (p, t);", type_conflict),
        ("CREATE TABLE c () INHERITS (c5, c6);", type_conflict),
        ("CREATE TABLE c () INHERITS (p, g2);", generation_conflict),
        ("CREATE TABLE c () INHERITS (g2, p);", generation_conflict),
        ("CREATE TABLE c () INHERITS (d5, g2);", generation_conflict),
        ("CREATE TABLE c () INHERITS (g2, v2);", generation_conflict),
    ] {
        let sql = format!("{parents} {child}");
        let error = parse(&sql).expect_err(&sql);
        let postgres = error.postgres_error().expect(&sql);
        assert_eq!(
            (postgres.sqlstate().to_string().as_str(), postgres.message()),
            (state, message),
            "{sql}"
        );
    }
}
