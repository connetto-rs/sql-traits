//! Which columns the `BEFORE` row triggers firing for an insert or an update
//! may assign, and which foreign keys fix their values.
#![expect(clippy::expect_used, reason = "a schema that does not build fails the test")]

use sql_traits::prelude::*;
use sqlparser::dialect::PostgreSqlDialect;

use crate::support::table_lookup::table;

/// The columns of `relation` the triggers firing for an insert, or for an
/// update setting `set` when given, may assign, `None` for every column.
fn assigned(schema: &str, relation: &str, set: Option<&[&str]>) -> Option<Vec<String>> {
    let database = ParserDB::parse(&PostgreSqlDialect {}, schema).expect("schema builds");
    let table = table(&database, None, relation);
    let set: Vec<_> = set
        .unwrap_or_default()
        .iter()
        .map(|name| {
            table
                .column(name, &database, IdentifierCase::AsWritten)
                .expect("lookup")
                .expect("the column exists")
        })
        .collect();
    let write = if set.is_empty() { RowWrite::Insert } else { RowWrite::Update(&set) };
    let assignments =
        table.trigger_assigned_columns(write, &database).expect("the table is in the database")?;
    Some(assignments.columns().iter().map(|column| column.column_name().to_owned()).collect())
}

/// What `assigned` answers for `t (id INT, x INT, y INT)` with the trigger
/// `tg` declared as `declaration`, whose function runs `body`.
fn assigned_by(declaration: &str, body: &str, set: Option<&[&str]>) -> Option<Vec<String>> {
    assigned(
        &format!(
            "CREATE TABLE t (id INT, x INT, y INT);
             CREATE PROCEDURE fill(INOUT value INT) LANGUAGE plpgsql AS $$ BEGIN value := 1; END $$;
             CREATE FUNCTION f() RETURNS TRIGGER LANGUAGE plpgsql AS $$ BEGIN {body} END $$;
             CREATE TRIGGER tg {declaration} EXECUTE FUNCTION f();"
        ),
        "t",
        set,
    )
}

const NOTES: &str = "
    CREATE TABLE notes (id INT PRIMARY KEY, owner TEXT NOT NULL, body TEXT);
    CREATE FUNCTION stamp_owner() RETURNS TRIGGER LANGUAGE plpgsql AS $$
    BEGIN NEW.owner := current_setting('app.user'); RETURN NEW; END $$;
    CREATE TRIGGER stamp BEFORE INSERT OR UPDATE OF body ON notes
      FOR EACH ROW EXECUTE FUNCTION stamp_owner();";

#[test]
fn an_update_of_trigger_fires_only_for_an_update_setting_a_listed_column() {
    assert_eq!(assigned(NOTES, "notes", None), Some(vec!["owner".to_owned()]));
    assert_eq!(assigned(NOTES, "notes", Some(&["body"])), Some(vec!["owner".to_owned()]));
    assert_eq!(assigned(NOTES, "notes", Some(&["id", "body"])), Some(vec!["owner".to_owned()]));
    assert_eq!(assigned(NOTES, "notes", Some(&["id"])), Some(vec![]));
}

/// PostgreSQL fires an `UPDATE OF` trigger listing a generated column when
/// the update sets a column the generated one reads.
#[test]
fn an_update_of_trigger_listing_a_generated_column_fires_for_the_columns_it_reads() {
    for (expression, set, fires) in [
        ("body || 'x'", "body", true),
        ("notes.\"body\" || 'x'", "body", true),
        ("body || 'x'", "id", false),
        ("body || 'x'", "owner", false),
    ] {
        let schema = NOTES
            .replace(
                "body TEXT)",
                &format!("body TEXT, copy TEXT GENERATED ALWAYS AS ({expression}) STORED)"),
            )
            .replace("UPDATE OF body", "UPDATE OF copy");
        assert_eq!(
            assigned(&schema, "notes", Some(&[set])),
            Some(if fires { vec!["owner".to_owned()] } else { vec![] }),
            "{expression} {set}"
        );
    }
}

#[test]
fn only_before_row_triggers_on_the_written_event_count() {
    let body = "NEW.x := 1; RETURN NEW;";
    assert_eq!(assigned_by("AFTER INSERT ON t FOR EACH ROW", body, None), Some(vec![]));
    assert_eq!(assigned_by("BEFORE INSERT ON t FOR EACH STATEMENT", body, None), Some(vec![]));
    assert_eq!(assigned_by("BEFORE UPDATE ON t FOR EACH ROW", body, None), Some(vec![]));
    assert_eq!(assigned_by("BEFORE INSERT ON t FOR EACH ROW", body, Some(&["y"])), Some(vec![]));
    assert_eq!(
        assigned_by("BEFORE INSERT OR UPDATE ON t FOR EACH ROW", body, Some(&["y"])),
        Some(vec!["x".to_owned()])
    );
}

#[test]
fn a_when_condition_narrows_nothing() {
    assert_eq!(
        assigned_by(
            "BEFORE INSERT ON t FOR EACH ROW WHEN (NEW.y IS NULL)",
            "NEW.x := 1; RETURN NEW;",
            None
        ),
        Some(vec!["x".to_owned()])
    );
}

#[test]
fn a_field_assigned_on_one_path_is_assigned() {
    assert_eq!(
        assigned_by(
            "BEFORE INSERT ON t FOR EACH ROW",
            "IF NEW.id > 0 THEN NEW.y := 2; RETURN NULL; END IF; RETURN NEW;",
            None
        ),
        Some(vec!["y".to_owned()])
    );
    assert_eq!(
        assigned_by(
            "BEFORE INSERT ON t FOR EACH ROW",
            "SELECT 1, 2 INTO NEW.x, NEW.y; RETURN NEW;",
            None
        ),
        Some(vec!["x".to_owned(), "y".to_owned()])
    );
}

#[test]
fn a_call_passing_a_field_of_new_may_assign_it() {
    assert_eq!(
        assigned_by("BEFORE INSERT ON t FOR EACH ROW", "CALL fill(NEW.y); RETURN NEW;", None),
        Some(vec!["y".to_owned()])
    );
    assert_eq!(
        assigned_by("BEFORE INSERT ON t FOR EACH ROW", "CALL fill(NEW); RETURN NEW;", None),
        None
    );
    assert_eq!(
        assigned_by(
            "BEFORE INSERT ON t FOR EACH ROW",
            "CALL fill(value => NEW.x); CALL fill(NEW.y[1]); RETURN NEW;",
            None
        ),
        Some(vec!["x".to_owned(), "y".to_owned()])
    );
    assert_eq!(
        assigned_by(
            "BEFORE INSERT ON t FOR EACH ROW",
            "CALL fill(1); CALL fill(t.x); RETURN NEW;",
            None
        ),
        Some(vec![])
    );
}

#[test]
fn a_column_several_triggers_assign_is_answered_once() {
    assert_eq!(
        assigned(
            "CREATE TABLE t (id INT, x INT);
             CREATE FUNCTION f() RETURNS TRIGGER LANGUAGE plpgsql AS $$
             BEGIN NEW.x := 1; RETURN NEW; END $$;
             CREATE TRIGGER first BEFORE INSERT ON t FOR EACH ROW EXECUTE FUNCTION f();
             CREATE TRIGGER second BEFORE INSERT ON t FOR EACH ROW EXECUTE FUNCTION f();",
            "t",
            None
        ),
        Some(vec!["x".to_owned()])
    );
}

#[test]
fn a_trigger_that_may_change_the_whole_row_assigns_every_column() {
    let insert = "BEFORE INSERT ON t FOR EACH ROW";
    assert_eq!(assigned_by(insert, "NEW := NULL; RETURN NEW;", None), None);
    assert_eq!(
        assigned_by("BEFORE UPDATE ON t FOR EACH ROW", "NEW.x := 1; RETURN OLD;", Some(&["x"])),
        None
    );
    assert_eq!(
        assigned(
            "CREATE TABLE t (id INT, x INT);
             CREATE FUNCTION f() RETURNS TRIGGER LANGUAGE plperl AS $$ return; $$;
             CREATE TRIGGER tg BEFORE INSERT ON t FOR EACH ROW EXECUTE FUNCTION f();",
            "t",
            None
        ),
        None
    );
}

#[test]
fn a_trigger_that_does_not_fire_in_an_origin_session_counts_for_nothing() {
    let schema = |enablement: &str| {
        format!(
            "{NOTES}
             ALTER TABLE notes {enablement} TRIGGER stamp;"
        )
    };
    assert_eq!(assigned(&schema("DISABLE"), "notes", None), Some(vec![]));
    assert_eq!(assigned(&schema("ENABLE REPLICA"), "notes", None), Some(vec![]));
    assert_eq!(assigned(&schema("ENABLE ALWAYS"), "notes", None), Some(vec!["owner".to_owned()]));
}

const PARTITIONED: &str = "
    CREATE TABLE events (id INT, x INT, y INT) PARTITION BY RANGE (id);
    CREATE TABLE events_low PARTITION OF events FOR VALUES FROM (0) TO (10);
    CREATE TABLE events_high PARTITION OF events FOR VALUES FROM (10) TO (20);
    CREATE FUNCTION set_x() RETURNS TRIGGER LANGUAGE plpgsql AS $$
    BEGIN NEW.x := 1; RETURN NEW; END $$;
    CREATE FUNCTION set_y() RETURNS TRIGGER LANGUAGE plpgsql AS $$
    BEGIN NEW.y := 1; RETURN NEW; END $$;
    CREATE TRIGGER low_x BEFORE UPDATE ON events_low FOR EACH ROW EXECUTE FUNCTION set_x();
    CREATE TRIGGER high_y BEFORE INSERT ON events_high FOR EACH ROW EXECUTE FUNCTION set_y();";

#[test]
fn a_partitioned_table_without_partitions_answers_its_own_triggers() {
    assert_eq!(
        assigned(
            "CREATE TABLE events (id INT, x INT) PARTITION BY RANGE (id);
             CREATE FUNCTION set_x() RETURNS TRIGGER LANGUAGE plpgsql AS $$
             BEGIN NEW.x := 1; RETURN NEW; END $$;
             CREATE TRIGGER tg BEFORE INSERT ON events FOR EACH ROW EXECUTE FUNCTION set_x();",
            "events",
            None
        ),
        Some(vec!["x".to_owned()])
    );
}

#[test]
fn a_partition_or_inheriting_table_rewriting_whole_rows_assigns_every_column() {
    let rewrite = "
        CREATE FUNCTION rewrite() RETURNS TRIGGER LANGUAGE plpgsql AS $$
        BEGIN NEW := OLD; RETURN NEW; END $$;";
    let partitioned = format!(
        "CREATE TABLE events (id INT, x INT) PARTITION BY RANGE (id);
         CREATE TABLE events_low PARTITION OF events FOR VALUES FROM (0) TO (10);
         {rewrite}
         CREATE TRIGGER tg BEFORE UPDATE ON events_low FOR EACH ROW EXECUTE FUNCTION rewrite();"
    );
    assert_eq!(assigned(&partitioned, "events", Some(&["x"])), None);
    let inherited = format!(
        "CREATE TABLE docs (id INT, x INT);
         CREATE TABLE secret_docs () INHERITS (docs);
         {rewrite}
         CREATE TRIGGER tg BEFORE UPDATE ON secret_docs FOR EACH ROW EXECUTE FUNCTION rewrite();"
    );
    assert_eq!(assigned(&inherited, "docs", Some(&["x"])), None);
    assert_eq!(assigned(&inherited, "docs", None), Some(vec![]));
}

#[test]
fn a_row_write_copies_and_prints_its_columns() {
    fn duplicate<T: Clone>(value: &T) -> T {
        value.clone()
    }
    let database = ParserDB::parse(&PostgreSqlDialect {}, NOTES).expect("schema builds");
    let notes = table(&database, None, "notes");
    let body = [notes
        .column("body", &database, IdentifierCase::AsWritten)
        .expect("lookup")
        .expect("the column exists")];
    let write = duplicate(&RowWrite::Update(&body));
    let names = |write| {
        notes
            .trigger_assigned_columns(write, &database)
            .expect("the table is in the database")
            .map(|assigned| assigned.columns().len())
    };
    assert_eq!(names(write), Some(1));
    assert_eq!(format!("{:?}", RowWrite::<ParserDB>::Insert), "Insert");
    assert!(format!("{write:?}").starts_with("Update(["));
}

#[test]
fn a_partitioned_table_answers_what_some_partition_may_assign() {
    assert_eq!(assigned(PARTITIONED, "events", None), Some(vec!["y".to_owned()]));
    assert_eq!(
        assigned(PARTITIONED, "events", Some(&["id"])),
        Some(vec!["x".to_owned(), "y".to_owned()])
    );
    assert_eq!(assigned(PARTITIONED, "events_low", Some(&["id"])), Some(vec!["x".to_owned()]));
    assert_eq!(assigned(PARTITIONED, "events_high", Some(&["id"])), Some(vec![]));
}

const INHERITED: &str = "
    CREATE TABLE docs (id INT, x INT, y INT);
    CREATE TABLE secret_docs (code TEXT) INHERITS (docs);
    CREATE FUNCTION set_x() RETURNS TRIGGER LANGUAGE plpgsql AS $$
    BEGIN NEW.x := 1; NEW.code := 'c'; RETURN NEW; END $$;
    CREATE TRIGGER tg BEFORE INSERT OR UPDATE ON secret_docs FOR EACH ROW EXECUTE FUNCTION set_x();";

#[test]
fn an_update_reaches_the_rows_of_inheriting_tables() {
    assert_eq!(assigned(INHERITED, "docs", None), Some(vec![]));
    assert_eq!(assigned(INHERITED, "docs", Some(&["y"])), Some(vec!["x".to_owned()]));
}

/// The keys `TriggerAssignments::keys` answers for `column` of `relation`
/// under an insert, or an update setting `set` when given, each as its
/// constraint name and its conditions in the order
/// `(is_checked_per_statement, determines_referenced_row, proves_non_null)`.
fn keys(
    schema: &str,
    relation: &str,
    column: &str,
    set: Option<&[&str]>,
) -> Vec<(String, (bool, bool, bool))> {
    let database = ParserDB::parse(&PostgreSqlDialect {}, schema).expect("schema builds");
    let table = table(&database, None, relation);
    let set: Vec<_> = set
        .unwrap_or_default()
        .iter()
        .map(|name| {
            table
                .column(name, &database, IdentifierCase::AsWritten)
                .expect("lookup")
                .expect("the column exists")
        })
        .collect();
    let write = if set.is_empty() { RowWrite::Insert } else { RowWrite::Update(&set) };
    let column = table
        .column(column, &database, IdentifierCase::AsWritten)
        .expect("lookup")
        .expect("the column exists");
    let assignments = table
        .trigger_assigned_columns(write, &database)
        .expect("the table is in the database")
        .expect("the triggers assign named fields");
    assignments
        .keys(column, &database)
        .expect("the keys read")
        .iter()
        .map(|key| {
            assert_eq!(
                key.fixes(),
                key.is_checked_per_statement()
                    && key.determines_referenced_row()
                    && key.proves_non_null()
            );
            assert!(key.pairs().iter().any(|(host, _)| std::ptr::eq(*host, column)));
            (
                key.foreign_key()
                    .foreign_key_name()
                    .expect("every key of these schemas is named")
                    .to_owned(),
                (
                    key.is_checked_per_statement(),
                    key.determines_referenced_row(),
                    key.proves_non_null(),
                ),
            )
        })
        .collect()
}

const RESOURCES: &str = "
    CREATE TABLE resources (
      namespace_id UUID NOT NULL,
      id UUID NOT NULL,
      kind TEXT NOT NULL,
      organization_id UUID NOT NULL,
      parent_namespace_id UUID,
      parent_id UUID,
      parent_kind TEXT,
      archived_at TIMESTAMPTZ,
      parent_archived BOOLEAN NOT NULL DEFAULT FALSE,
      inherits_archive BOOLEAN NOT NULL DEFAULT FALSE,
      archived BOOLEAN GENERATED ALWAYS AS (archived_at IS NOT NULL OR inherits_archive) STORED NOT NULL,
      PRIMARY KEY (namespace_id, id),
      UNIQUE (organization_id, namespace_id, id, kind),
      UNIQUE (namespace_id, id, archived),
      CHECK ((kind = 'organization') = (parent_id IS NULL)),
      CHECK ((kind = 'organization') = (parent_kind IS NULL)),
      CONSTRAINT resources_parent_fkey
        FOREIGN KEY (organization_id, parent_namespace_id, parent_id, parent_kind)
        REFERENCES resources (organization_id, namespace_id, id, kind) ON DELETE CASCADE,
      CONSTRAINT resources_parent_archive_fkey
        FOREIGN KEY (parent_namespace_id, parent_id, parent_archived)
        REFERENCES resources (namespace_id, id, archived) ON UPDATE CASCADE DEFERRABLE INITIALLY DEFERRED
    );
    CREATE FUNCTION copy_resource_archive() RETURNS TRIGGER LANGUAGE plpgsql
    SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    BEGIN
      SELECT parent.kind, parent.archived INTO NEW.parent_kind, NEW.parent_archived
        FROM public.resources parent WHERE parent.namespace_id = NEW.parent_namespace_id AND parent.id = NEW.parent_id;
      NEW.parent_archived := coalesce(NEW.parent_archived, FALSE);
      NEW.inherits_archive := NEW.parent_archived;
      RETURN NEW;
    END
    $$;
    CREATE TRIGGER resources_copy_archive BEFORE INSERT ON resources
      FOR EACH ROW EXECUTE FUNCTION copy_resource_archive();";

#[test]
fn a_copied_parent_column_is_fixed_by_the_key_naming_the_parent() {
    assert_eq!(
        assigned(RESOURCES, "resources", None),
        Some(vec![
            "parent_kind".to_owned(),
            "parent_archived".to_owned(),
            "inherits_archive".to_owned()
        ])
    );
    assert_eq!(
        keys(RESOURCES, "resources", "parent_kind", None),
        [("resources_parent_fkey".to_owned(), (true, true, true))]
    );
    assert_eq!(
        keys(RESOURCES, "resources", "parent_archived", None),
        [("resources_parent_archive_fkey".to_owned(), (false, true, true))]
    );
    let database = ParserDB::parse(&PostgreSqlDialect {}, RESOURCES).expect("schema builds");
    let resources = table(&database, None, "resources");
    let parent_archived = resources
        .column("parent_archived", &database, IdentifierCase::AsWritten)
        .expect("lookup")
        .expect("the column exists");
    let assignments = resources
        .trigger_assigned_columns(RowWrite::Insert, &database)
        .expect("the table is in the database")
        .expect("the trigger assigns named fields");
    let deferrals: Vec<_> = assignments
        .keys(parent_archived, &database)
        .expect("the keys read")
        .iter()
        .map(AssignedColumnKey::deferral)
        .collect();
    assert_eq!(deferrals, [ConstraintDeferral::InitiallyDeferred]);
    assert_eq!(keys(RESOURCES, "resources", "inherits_archive", None), []);
    assert_eq!(keys(RESOURCES, "resources", "parent_id", None), []);
}

/// A schema whose trigger copies `parent_kind` from the parent named by
/// `parent_id`, under the key `fk` declared as `key` and the further table
/// elements `elements`.
fn copied(key: &str, elements: &str) -> String {
    format!(
        "CREATE TABLE parents (id INT NOT NULL, kind TEXT NOT NULL, flag INT, UNIQUE (id, kind));
         CREATE TABLE children (
           id INT, parent_id INT, parent_kind TEXT{elements},
           CONSTRAINT fk {key}
         );
         CREATE FUNCTION copy() RETURNS TRIGGER LANGUAGE plpgsql AS $$
         BEGIN SELECT kind INTO NEW.parent_kind FROM parents WHERE id = NEW.parent_id; RETURN NEW; END $$;
         CREATE TRIGGER tg BEFORE INSERT ON children FOR EACH ROW EXECUTE FUNCTION copy();"
    )
}

#[test]
fn a_match_simple_key_proves_a_nullable_column_non_null_only_through_the_table() {
    let key = "FOREIGN KEY (parent_id, parent_kind) REFERENCES parents (id, kind)";
    let fixes_where_non_null = [("fk".to_owned(), (true, false, false))];
    assert_eq!(keys(&copied(key, ""), "children", "parent_kind", None), fixes_where_non_null);
    assert_eq!(
        keys(
            &copied(key, ", CHECK ((parent_id IS NULL) = (parent_kind IS NULL))"),
            "children",
            "parent_kind",
            None
        ),
        [("fk".to_owned(), (true, false, true))]
    );
    assert_eq!(
        keys(&copied(&format!("{key} MATCH FULL"), ""), "children", "parent_kind", None),
        [("fk".to_owned(), (true, false, true))]
    );
}

/// Whether each key `TableLike::assigned_column_keys` answers for `column` of
/// `relation` in `schema` proves `column` `NULL` where another referencing
/// column is `NULL`, by constraint name.
fn null_when_unset_in(schema: &str, relation: &str, column: &str) -> Vec<(String, bool)> {
    let database = ParserDB::parse(&PostgreSqlDialect {}, schema).expect("schema builds");
    let children = table(&database, None, relation);
    let column = children
        .column(column, &database, IdentifierCase::AsWritten)
        .expect("lookup")
        .expect("the column exists");
    children
        .assigned_column_keys(column, &[column], &database)
        .expect("the table is in the database")
        .iter()
        .map(|key| {
            (
                key.foreign_key()
                    .foreign_key_name()
                    .expect("every key of these schemas is named")
                    .to_owned(),
                key.proves_null_when_unset(),
            )
        })
        .collect()
}

/// [`null_when_unset_in`] over `children`.
fn null_when_unset(schema: &str, column: &str) -> Vec<(String, bool)> {
    null_when_unset_in(schema, "children", column)
}

#[test]
fn the_checks_prove_the_column_null_where_the_other_referencing_column_is_null() {
    let key = "FOREIGN KEY (parent_id, parent_kind) REFERENCES parents (id, kind)";
    let answer = |elements: &str| null_when_unset(&copied(key, elements), "parent_kind");
    let proven = [("fk".to_owned(), true)];
    let unproven = [("fk".to_owned(), false)];
    assert_eq!(answer(""), unproven);
    assert_eq!(answer(", CHECK ((parent_id IS NULL) = (parent_kind IS NULL))"), proven);
    assert_eq!(answer(", CHECK (parent_id IS NOT NULL OR parent_kind IS NULL)"), proven);
    assert_eq!(answer(", CHECK (parent_id IS NULL OR parent_kind IS NOT NULL)"), unproven);
    assert_eq!(
        answer(", CHECK (parent_id IS NOT NULL OR parent_kind IS NULL) NOT ENFORCED"),
        unproven
    );
    assert_eq!(null_when_unset(&copied(&format!("{key} MATCH FULL"), ""), "parent_kind"), proven);
}

#[test]
fn every_other_nullable_referencing_column_needs_its_own_proof() {
    let schema = |elements: &str| {
        format!(
            "CREATE TABLE parents (id INT NOT NULL, flag INT NOT NULL, kind TEXT NOT NULL, UNIQUE (id, flag, kind));
             CREATE TABLE children (
               id INT, parent_id INT, parent_flag INT{elements}, parent_kind TEXT,
               CHECK (parent_id IS NOT NULL OR parent_kind IS NULL),
               CONSTRAINT fk FOREIGN KEY (parent_id, parent_flag, parent_kind) REFERENCES parents (id, flag, kind)
             );"
        )
    };
    assert_eq!(null_when_unset(&schema(""), "parent_kind"), [("fk".to_owned(), false)]);
    assert_eq!(null_when_unset(&schema(" NOT NULL"), "parent_kind"), [("fk".to_owned(), true)]);
    assert_eq!(
        null_when_unset(
            &schema(", CHECK (parent_flag IS NOT NULL OR parent_id IS NULL)"),
            "parent_kind"
        ),
        [("fk".to_owned(), true)]
    );
    let single = "CREATE TABLE parents (kind TEXT NOT NULL UNIQUE);
         CREATE TABLE children (parent_kind TEXT, CONSTRAINT fk FOREIGN KEY (parent_kind) REFERENCES parents (kind));";
    assert_eq!(null_when_unset(single, "parent_kind"), [("fk".to_owned(), true)]);
}

#[test]
fn the_resources_checks_prove_parent_kind_null_where_either_parent_column_is_null() {
    let parent_kind = |extra: &str| {
        let schema = RESOURCES.replace(
            "PRIMARY KEY (namespace_id, id),",
            &format!("PRIMARY KEY (namespace_id, id),{extra}"),
        );
        null_when_unset_in(&schema, "resources", "parent_kind")
    };
    assert_eq!(parent_kind(""), [("resources_parent_fkey".to_owned(), false)]);
    assert_eq!(
        parent_kind(" CHECK ((parent_namespace_id IS NULL) = (parent_id IS NULL)),"),
        [("resources_parent_fkey".to_owned(), true)]
    );
}

#[test]
fn a_key_fixes_the_column_only_through_a_unique_key_of_the_other_referenced_columns() {
    let schema = |unique: &str| {
        format!(
            "CREATE TABLE parents (id INT NOT NULL, kind TEXT NOT NULL, UNIQUE (id, kind){unique});
             CREATE TABLE children (
               id INT, parent_id INT NOT NULL, parent_kind TEXT NOT NULL,
               CONSTRAINT fk FOREIGN KEY (parent_id, parent_kind) REFERENCES parents (id, kind)
             );
             CREATE FUNCTION copy() RETURNS TRIGGER LANGUAGE plpgsql AS $$
             BEGIN SELECT kind INTO NEW.parent_kind FROM parents WHERE id = NEW.parent_id; RETURN NEW; END $$;
             CREATE TRIGGER tg BEFORE INSERT ON children FOR EACH ROW EXECUTE FUNCTION copy();"
        )
    };
    assert_eq!(
        keys(&schema(""), "children", "parent_kind", None),
        [("fk".to_owned(), (true, false, true))]
    );
    assert_eq!(
        keys(&schema(", UNIQUE (id)"), "children", "parent_kind", None),
        [("fk".to_owned(), (true, true, true))]
    );
    assert_eq!(
        keys(&schema(", UNIQUE (id) DEFERRABLE"), "children", "parent_kind", None),
        [("fk".to_owned(), (true, false, true))]
    );
}

#[test]
fn a_key_that_is_not_enforced_fixes_nothing() {
    let key = "FOREIGN KEY (parent_id, parent_kind) REFERENCES parents (id, kind) NOT ENFORCED";
    assert_eq!(keys(&copied(key, ""), "children", "parent_kind", None), []);
}

#[test]
fn a_key_whose_other_columns_the_triggers_assign_carries_nothing() {
    let schema = "
        CREATE TABLE parents (id INT PRIMARY KEY, kind TEXT NOT NULL, UNIQUE (id, kind));
        CREATE TABLE children (
          id INT, parent_id INT NOT NULL, parent_kind TEXT NOT NULL,
          CONSTRAINT fk FOREIGN KEY (parent_id, parent_kind) REFERENCES parents (id, kind)
        );
        CREATE FUNCTION copy() RETURNS TRIGGER LANGUAGE plpgsql AS $$
        BEGIN NEW.parent_id := 1; NEW.parent_kind := 'k'; RETURN NEW; END $$;
        CREATE TRIGGER tg BEFORE INSERT ON children FOR EACH ROW EXECUTE FUNCTION copy();";
    assert_eq!(keys(schema, "children", "parent_kind", None), []);
}

const INHERITED_KEY: &str = "
    CREATE TABLE parents (id INT PRIMARY KEY, kind TEXT NOT NULL, UNIQUE (id, kind));
    CREATE TABLE children (
      id INT, parent_id INT NOT NULL, parent_kind TEXT NOT NULL,
      CONSTRAINT fk FOREIGN KEY (parent_id, parent_kind) REFERENCES parents (id, kind)
    );
    CREATE TABLE grandchildren () INHERITS (children);
    CREATE FUNCTION copy() RETURNS TRIGGER LANGUAGE plpgsql AS $$
    BEGIN SELECT kind INTO NEW.parent_kind FROM parents WHERE id = NEW.parent_id; RETURN NEW; END $$;
    CREATE TRIGGER tg BEFORE INSERT OR UPDATE ON children FOR EACH ROW EXECUTE FUNCTION copy();";

#[test]
fn the_keys_of_a_table_do_not_hold_on_the_rows_of_inheriting_tables() {
    let fixed = [("fk".to_owned(), (true, true, true))];
    assert_eq!(keys(INHERITED_KEY, "children", "parent_kind", None), fixed);
    assert_eq!(keys(INHERITED_KEY, "children", "parent_kind", Some(&["id"])), []);
}

/// The keys `TableLike::assigned_column_keys` answers for `column` of
/// `children` in [`INHERITED_KEY`] when the caller's triggers assign
/// `assigned`, as [`keys`] lists them.
fn caller_keys(column: &str, assigned: &[&str]) -> Vec<(String, (bool, bool, bool))> {
    let database = ParserDB::parse(&PostgreSqlDialect {}, INHERITED_KEY).expect("schema builds");
    let children = table(&database, None, "children");
    let column_named = |name| {
        children
            .column(name, &database, IdentifierCase::AsWritten)
            .expect("lookup")
            .expect("the column exists")
    };
    let assigned: Vec<_> = assigned.iter().map(|name| column_named(name)).collect();
    children
        .assigned_column_keys(column_named(column), &assigned, &database)
        .expect("the table is in the database")
        .iter()
        .map(|key| {
            (
                key.foreign_key()
                    .foreign_key_name()
                    .expect("every key of this schema is named")
                    .to_owned(),
                (
                    key.is_checked_per_statement(),
                    key.determines_referenced_row(),
                    key.proves_non_null(),
                ),
            )
        })
        .collect()
}

#[test]
fn a_caller_naming_the_assigned_columns_reads_the_keys_on_every_row() {
    let fixed = [("fk".to_owned(), (true, true, true))];
    assert_eq!(caller_keys("parent_kind", &["parent_kind"]), fixed);
    assert_eq!(caller_keys("parent_kind", &[]), fixed);
    assert_eq!(caller_keys("parent_kind", &["parent_id", "parent_kind"]), []);
    assert_eq!(caller_keys("id", &["id"]), []);
}

#[test]
fn a_caller_asking_through_a_database_without_the_table_raises() {
    let database = ParserDB::parse(&PostgreSqlDialect {}, INHERITED_KEY).expect("schema builds");
    let other = ParserDB::parse(&PostgreSqlDialect {}, "").expect("schema builds");
    let children = table(&database, None, "children");
    let parent_kind = children
        .column("parent_kind", &database, IdentifierCase::AsWritten)
        .expect("lookup")
        .expect("the column exists");
    assert!(matches!(
        children.assigned_column_keys(parent_kind, &[], &other),
        Err(sql_traits::errors::LookupError::ObjectNotInDatabase { .. })
    ));
}
