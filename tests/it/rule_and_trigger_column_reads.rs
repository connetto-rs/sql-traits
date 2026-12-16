//! Tests that a rule's action and condition bind the relations they name at
//! creation, and that rules and trigger `WHEN` conditions keep reading what
//! they read through renames and drops.
//!
//! A rule depends on every relation its action and condition name as well as
//! on the columns of that relation they read, so a rename rewrites those
//! references and a drop of them refuses without `CASCADE`. The `NEW` and
//! `OLD` of a rule or a trigger's `WHEN` condition name the row of the
//! relation the statement is defined on, which a statement on another
//! relation never reads. The expected outcomes are the ones PostgreSQL 18
//! gives for the same statements.
#![allow(clippy::expect_used, clippy::panic)]

use sql_traits::{errors::Error, prelude::*};
use sqlparser::dialect::PostgreSqlDialect;

const TRIGGER: &str =
    "CREATE FUNCTION touch() RETURNS trigger AS $$ BEGIN RETURN NEW; END; $$ LANGUAGE plpgsql;";

fn parse(sql: &str) -> Result<ParserDB<PostgreSqlDialect>, Error> {
    ParserDB::<PostgreSqlDialect>::parse(sql)
}

fn only_rule(
    database: &ParserDB<PostgreSqlDialect>,
) -> &<ParserDB<PostgreSqlDialect> as DatabaseLike>::Rule {
    let mut rules = database.rules();
    let rule = rules.next().expect("one rule is recorded");
    assert!(rules.next().is_none(), "exactly one rule is recorded");
    rule
}

fn rule_action(rule: &<ParserDB<PostgreSqlDialect> as DatabaseLike>::Rule) -> String {
    rule.action().to_string()
}

fn rule_condition(rule: &<ParserDB<PostgreSqlDialect> as DatabaseLike>::Rule) -> String {
    rule.condition().map(ToString::to_string).expect("the rule has a condition")
}

fn trigger_condition(
    trigger: &<ParserDB<PostgreSqlDialect> as DatabaseLike>::Trigger,
) -> Option<String> {
    trigger.condition().map(ToString::to_string)
}

fn only_trigger(
    database: &ParserDB<PostgreSqlDialect>,
) -> &Node<sqlparser::ast::CreateTrigger, PostgreSqlDialect> {
    let mut triggers = database.triggers();
    let trigger = triggers.next().expect("one trigger is recorded");
    assert!(triggers.next().is_none(), "exactly one trigger is recorded");
    trigger
}

/// A rule writing to a renamed column of its target follows the rename.
#[test]
fn a_rule_action_follows_a_renamed_column_of_its_target() {
    let database = parse(
        "CREATE TABLE s (x INT);
         CREATE TABLE t (a INT);
         CREATE RULE r AS ON INSERT TO s DO ALSO INSERT INTO t (a) VALUES (new.x);
         ALTER TABLE t RENAME COLUMN a TO aa;",
    )
    .expect("schema builds");

    assert_eq!(rule_action(only_rule(&database)), "INSERT INTO t (aa) VALUES (new.x)");
}

/// A rule action reading the renamed column of another relation follows it,
/// keeping the output name the query exposed.
#[test]
fn a_rule_action_reading_a_renamed_column_follows_it() {
    let database = parse(
        "CREATE TABLE t (a INT);
         CREATE TABLE log (a INT);
         CREATE RULE r AS ON DELETE TO t DO ALSO INSERT INTO log (a) SELECT a FROM t;
         ALTER TABLE t RENAME COLUMN a TO aa;",
    )
    .expect("schema builds");

    assert_eq!(rule_action(only_rule(&database)), "INSERT INTO log (a) SELECT aa AS a FROM t");
}

/// A rule condition reading the renamed column of another relation follows it.
#[test]
fn a_rule_condition_follows_a_renamed_column() {
    let database = parse(
        "CREATE TABLE s (x INT);
         CREATE TABLE t (a INT);
         CREATE RULE r AS ON INSERT TO s WHERE (SELECT max(a) FROM t) > 0 DO ALSO NOTHING;
         ALTER TABLE t RENAME COLUMN a TO aa;",
    )
    .expect("schema builds");

    assert_eq!(rule_condition(only_rule(&database)), "(SELECT max(aa) FROM t) > 0");
}

/// A rule's own `NEW` and `OLD` references follow the rename of their
/// relation's column, in the condition and the action alike.
#[test]
fn a_rule_condition_and_action_follow_a_renamed_column_through_new_and_old() {
    let database = parse(
        "CREATE TABLE t (a INT);
         CREATE TABLE log (a INT);
         CREATE RULE r AS ON UPDATE TO t WHERE new.a > old.a
             DO ALSO INSERT INTO log (a) VALUES (new.a);
         ALTER TABLE t RENAME COLUMN a TO aa;",
    )
    .expect("schema builds");

    let rule = only_rule(&database);
    assert_eq!(rule_condition(rule), "new.aa > old.aa");
    assert_eq!(rule_action(rule), "INSERT INTO log (a) VALUES (new.aa)");
}

/// A rule's `NEW` and `OLD` name the rule's relation row, so a rename of the
/// write target's column rewrites the column list and leaves the row
/// reference as written.
#[test]
fn a_rule_action_new_reference_keeps_a_write_target_rename_alone() {
    let database = parse(
        "CREATE TABLE t (a INT);
         CREATE TABLE log (a INT);
         CREATE RULE r AS ON INSERT TO t DO ALSO INSERT INTO log (a) VALUES (new.a);
         ALTER TABLE log RENAME COLUMN a TO z;",
    )
    .expect("schema builds");

    assert_eq!(rule_action(only_rule(&database)), "INSERT INTO log (z) VALUES (new.a)");
}

/// A rule action naming a renamed relation follows its new name.
#[test]
fn a_rule_action_follows_a_renamed_relation() {
    let database = parse(
        "CREATE TABLE s (x INT);
         CREATE TABLE t (a INT);
         CREATE RULE r AS ON INSERT TO s DO ALSO INSERT INTO t (a) VALUES (new.x);
         ALTER TABLE t RENAME TO tt;",
    )
    .expect("schema builds");

    assert_eq!(rule_action(only_rule(&database)), "INSERT INTO tt (a) VALUES (new.x)");
}

/// A rule condition naming a renamed relation follows its new name.
#[test]
fn a_rule_condition_follows_a_renamed_relation() {
    let database = parse(
        "CREATE TABLE s (x INT);
         CREATE TABLE t (a INT);
         CREATE RULE r AS ON INSERT TO s WHERE (SELECT max(a) FROM t) > 0 DO ALSO NOTHING;
         ALTER TABLE t RENAME TO tt;",
    )
    .expect("schema builds");

    assert_eq!(rule_condition(only_rule(&database)), "(SELECT max(a) FROM tt) > 0");
}

/// A `CREATE RULE` whose action names a relation the database does not hold
/// is refused before it records anything.
#[test]
fn a_rule_naming_an_absent_relation_in_its_action_is_refused() {
    let error = parse(
        "CREATE TABLE t (a INT);
         CREATE RULE r AS ON INSERT TO t DO ALSO INSERT INTO nosuch (a) VALUES (new.a);",
    )
    .expect_err("the action names an absent relation");

    assert!(
        matches!(
            &error,
            Error::RelationNotFoundForRuleAction { relation_name, rule_name }
                if relation_name == "nosuch" && rule_name == "r"
        ),
        "got {error:?}"
    );
}

/// A `CREATE RULE` whose condition names a relation the database does not
/// hold is refused before it records anything.
#[test]
fn a_rule_naming_an_absent_relation_in_its_condition_is_refused() {
    let error = parse(
        "CREATE TABLE t (a INT);
         CREATE RULE r AS ON INSERT TO t WHERE (SELECT max(a) FROM nosuch) > 0 DO ALSO NOTHING;",
    )
    .expect_err("the condition names an absent relation");

    assert!(
        matches!(
            &error,
            Error::RelationNotFoundForRuleAction { relation_name, rule_name }
                if relation_name == "nosuch" && rule_name == "r"
        ),
        "got {error:?}"
    );
}

#[test]
fn a_rule_inserting_more_values_than_target_columns_is_refused() {
    let error = parse(
        "CREATE TABLE s (x INT);
         CREATE TABLE log (y INT);
         CREATE RULE r AS ON INSERT TO s DO ALSO INSERT INTO log VALUES (new.x, 1);",
    )
    .expect_err("PostgreSQL refuses an INSERT wider than its target");
    assert!(
        matches!(&error, Error::RuleActionInsertTooWide { rule_name } if rule_name == "r"),
        "got {error:?}"
    );
}

#[test]
fn a_rule_reading_an_ambiguous_column_is_refused() {
    let error = parse(
        "CREATE TABLE s (x INT);
         CREATE TABLE log (y INT);
         CREATE TABLE t (a INT);
         CREATE TABLE u (a INT);
         CREATE RULE r AS ON INSERT TO s DO ALSO INSERT INTO log SELECT a FROM t, u;",
    )
    .expect_err("two relations expose a");
    assert!(
        matches!(
            &error,
            Error::RuleActionReferenceAmbiguous { column_name, rule_name }
                if column_name == "a" && rule_name == "r"
        ),
        "got {error:?}"
    );
}

/// An `UPDATE` in a rule's action follows a renamed column of its target,
/// while `NEW` keeps naming the rule's own row.
#[test]
fn a_rule_update_follows_a_renamed_target_column() {
    let database = parse(
        "CREATE TABLE s (x INT);
         CREATE TABLE t (a INT, b INT);
         CREATE RULE r AS ON INSERT TO s DO ALSO UPDATE t SET a = new.x WHERE t.b = new.x;
         ALTER TABLE t RENAME COLUMN a TO aa;",
    )
    .expect("schema builds");
    assert_eq!(rule_action(only_rule(&database)), "UPDATE t SET aa = new.x WHERE t.b = new.x");
}

/// Every statement of a parenthesised action follows the rename.
#[test]
fn every_statement_of_a_rule_action_follows_a_renamed_column() {
    let database = parse(
        "CREATE TABLE s (x INT);
         CREATE TABLE t (a INT);
         CREATE RULE r AS ON INSERT TO s DO ALSO
             (INSERT INTO t (a) VALUES (new.x); DELETE FROM t WHERE a = new.x);
         ALTER TABLE t RENAME COLUMN a TO aa;",
    )
    .expect("schema builds");
    assert_eq!(
        rule_action(only_rule(&database)),
        "(INSERT INTO t (aa) VALUES (new.x); DELETE FROM t WHERE t.aa = new.x)"
    );
}

/// A rename making a bare reference in a rule's query ambiguous qualifies it,
/// so it keeps reading the renamed column.
#[test]
fn a_rule_query_reference_a_rename_captures_is_qualified() {
    let database = parse(
        "CREATE TABLE s (x INT);
         CREATE TABLE t (a INT);
         CREATE TABLE u (aa INT);
         CREATE RULE r AS ON INSERT TO s DO ALSO SELECT a FROM t, u;
         ALTER TABLE t RENAME COLUMN a TO aa;",
    )
    .expect("schema builds");
    assert_eq!(rule_action(only_rule(&database)), "SELECT t.aa AS a FROM t, u");
}

/// The same qualification reaches the query a rule's `INSERT` reads from.
#[test]
fn a_rule_insert_source_reference_a_rename_captures_is_qualified() {
    let database = parse(
        "CREATE TABLE s (x INT);
         CREATE TABLE log (y INT);
         CREATE TABLE t (a INT);
         CREATE TABLE u (aa INT);
         CREATE RULE r AS ON INSERT TO s DO ALSO INSERT INTO log SELECT a FROM t, u;
         ALTER TABLE t RENAME COLUMN a TO aa;",
    )
    .expect("schema builds");
    assert_eq!(rule_action(only_rule(&database)), "INSERT INTO log (y) SELECT t.aa AS a FROM t, u");
}

/// The action's names bind under the `search_path` in effect at creation, so
/// a later change of it leaves the rule reading what it reached.
#[test]
fn a_rule_action_binds_under_the_search_path_in_effect_at_creation() {
    let database = parse(
        "CREATE SCHEMA one;
         CREATE SCHEMA two;
         CREATE TABLE one.t (a INT);
         CREATE TABLE two.t (a INT);
         SET search_path = one;
         CREATE TABLE s (x INT);
         CREATE RULE r AS ON INSERT TO s DO ALSO INSERT INTO t (a) VALUES (new.x);
         SET search_path = two;
         ALTER TABLE two.t RENAME COLUMN a TO unchanged;
         ALTER TABLE one.t RENAME COLUMN a TO aa;",
    )
    .expect("schema builds");

    assert_eq!(rule_action(only_rule(&database)), "INSERT INTO one.t (aa) VALUES (new.x)");
}

/// `NEW` and `OLD` in a rule are the rule's relation row, so a relation
/// spelled `new` is neither reached by them nor refused at creation.
#[test]
fn a_rule_condition_new_reference_is_not_a_relation() {
    let database = parse(
        "CREATE TABLE new (a INT);
         CREATE TABLE t (a INT);
         CREATE RULE r AS ON INSERT TO t WHERE new.a > 0 DO ALSO NOTHING;
         ALTER TABLE new RENAME TO renamed;",
    )
    .expect("schema builds");

    assert_eq!(rule_condition(only_rule(&database)), "new.a > 0");
}

/// A condition reading the rule's row and another table's column depends on
/// that column only, so another column of the table drops freely.
#[test]
fn a_rule_condition_mixing_new_and_a_subquery_depends_on_the_named_column_only() {
    let database = parse(
        "CREATE TABLE s (x INT);
         CREATE TABLE t (a INT, b INT);
         CREATE RULE r AS ON INSERT TO s WHERE new.x > 0 AND (SELECT max(a) FROM t) > 0
             DO ALSO NOTHING;
         ALTER TABLE t DROP COLUMN b;",
    )
    .expect("the condition names t.a only");
    assert_eq!(rule_condition(only_rule(&database)), "new.x > 0 AND (SELECT max(a) FROM t) > 0");

    let error = parse(
        "CREATE TABLE s (x INT);
         CREATE TABLE t (a INT, b INT);
         CREATE RULE r AS ON INSERT TO s WHERE new.x > 0 AND (SELECT max(a) FROM t) > 0
             DO ALSO NOTHING;
         ALTER TABLE t DROP COLUMN a;",
    )
    .expect_err("the condition names t.a");
    assert!(matches!(error, Error::ColumnReferenced { .. }), "{error:?}");
}

/// A trigger `WHEN` condition naming the renamed column follows the rename.
#[test]
fn a_trigger_when_follows_a_renamed_column() {
    let database = parse(&format!(
        "{TRIGGER}
         CREATE TABLE t (a INT, b INT);
         CREATE TRIGGER g BEFORE UPDATE ON t FOR EACH ROW WHEN (NEW.a > OLD.a) EXECUTE FUNCTION touch();
         ALTER TABLE t RENAME COLUMN a TO aa;"
    ))
    .expect("schema builds");

    assert_eq!(trigger_condition(only_trigger(&database)).as_deref(), Some("NEW.aa > OLD.aa"));
}

/// A trigger `WHEN` condition reads the same after its table is renamed, and
/// a trigger without one still reads none.
#[test]
fn a_trigger_when_survives_a_renamed_table() {
    let database = parse(&format!(
        "{TRIGGER}
         CREATE TABLE notes (id INT PRIMARY KEY, body TEXT NOT NULL);
         CREATE TRIGGER filtered AFTER UPDATE ON notes FOR EACH ROW
             WHEN (OLD.* IS DISTINCT FROM NEW.*) EXECUTE FUNCTION touch();
         CREATE TRIGGER unfiltered AFTER UPDATE ON notes FOR EACH ROW EXECUTE FUNCTION touch();
         ALTER TABLE notes RENAME TO memos;
         ALTER TABLE memos RENAME COLUMN body TO content;"
    ))
    .expect("schema builds");

    let conditions: Vec<(&str, Option<String>)> =
        database.triggers().map(|trigger| (trigger.name(), trigger_condition(trigger))).collect();
    assert_eq!(
        conditions,
        [("filtered", Some("OLD.* IS DISTINCT FROM NEW.*".to_owned())), ("unfiltered", None)]
    );
}

/// A trigger `WHEN` condition naming another column holds no dependency on
/// the dropped one.
#[test]
fn a_trigger_when_on_another_column_does_not_block_the_drop() {
    let database = parse(&format!(
        "{TRIGGER}
         CREATE TABLE t (a INT, b INT);
         CREATE TRIGGER g BEFORE UPDATE ON t FOR EACH ROW WHEN (NEW.b > 0) EXECUTE FUNCTION touch();
         ALTER TABLE t DROP COLUMN a;"
    ))
    .expect("the WHEN names no dependency on the dropped column");

    assert_eq!(database.triggers().count(), 1);
}

/// A trigger `WHEN` condition reading the row as a whole holds no column
/// dependency.
#[test]
fn a_trigger_when_on_the_whole_row_does_not_block_the_drop() {
    let database = parse(&format!(
        "{TRIGGER}
         CREATE TABLE t (a INT, b INT);
         CREATE TRIGGER g BEFORE UPDATE ON t FOR EACH ROW WHEN (NEW IS DISTINCT FROM OLD) EXECUTE FUNCTION touch();
         ALTER TABLE t DROP COLUMN a;"
    ))
    .expect("the WHEN reads the row as a whole, which names no column");

    assert_eq!(database.triggers().count(), 1);
}

/// Dropping a column a trigger's `WHEN` condition names through `NEW` or
/// `OLD` refuses without `CASCADE`.
#[test]
fn a_trigger_when_naming_the_column_refuses_the_drop() {
    let error = parse(&format!(
        "{TRIGGER}
         CREATE TABLE t (a INT, b INT);
         CREATE TRIGGER g BEFORE UPDATE ON t FOR EACH ROW WHEN (NEW.a > OLD.a) EXECUTE FUNCTION touch();
         ALTER TABLE t DROP COLUMN a;"
    ))
    .expect_err("the WHEN names the dropped column");

    assert!(
        matches!(
            &error,
            Error::ColumnReferenced { table_name, column_name, .. }
                if table_name == "t" && column_name == "a"
        ),
        "got {error:?}"
    );
}

/// `CASCADE` takes a trigger whose `WHEN` condition names the dropped column
/// along with it.
#[test]
fn a_trigger_when_naming_the_column_drops_with_cascade() {
    let database = parse(&format!(
        "{TRIGGER}
         CREATE TABLE t (a INT, b INT);
         CREATE TRIGGER g BEFORE UPDATE ON t FOR EACH ROW WHEN (NEW.a > OLD.a) EXECUTE FUNCTION touch();
         CREATE TRIGGER h BEFORE UPDATE ON t FOR EACH ROW WHEN (NEW.b > 0) EXECUTE FUNCTION touch();
         ALTER TABLE t DROP COLUMN a CASCADE;"
    ))
    .expect("CASCADE takes the reading trigger along");

    let names: Vec<String> = database
        .triggers()
        .map(|trigger| trigger.name.0.last().map_or_else(String::new, ToString::to_string))
        .collect();
    assert_eq!(names, ["h"]);
}

/// Dropping a column a rule on another relation names in its action refuses
/// without `CASCADE`.
#[test]
fn a_rule_on_another_relation_refuses_the_drop_column() {
    let error = parse(
        "CREATE TABLE s (x INT);
         CREATE TABLE t (a INT);
         CREATE RULE r AS ON INSERT TO s DO ALSO INSERT INTO t (a) VALUES (new.x);
         ALTER TABLE t DROP COLUMN a;",
    )
    .expect_err("the rule names the dropped column in its action");

    assert!(
        matches!(
            &error,
            Error::ColumnReferenced { table_name, column_name, .. }
                if table_name == "t" && column_name == "a"
        ),
        "got {error:?}"
    );
}

/// `CASCADE` takes a rule on another relation that names the dropped column
/// in its action or condition along with it, and leaves the other rules.
#[test]
fn a_rule_naming_the_column_drops_with_cascade() {
    let database = parse(
        "CREATE TABLE s (x INT, y INT);
         CREATE TABLE t (a INT, b INT);
         CREATE RULE reads_a AS ON INSERT TO s DO ALSO INSERT INTO t (a) VALUES (new.x);
         CREATE RULE reads_b AS ON INSERT TO s WHERE (SELECT max(b) FROM t) > 0 DO ALSO NOTHING;
         ALTER TABLE t DROP COLUMN a CASCADE;",
    )
    .expect("CASCADE takes the reading rule along");

    let mut names: Vec<String> = database.rules().map(|rule| rule.name().to_string()).collect();
    names.sort();
    assert_eq!(names, ["reads_b"]);
}

/// A rule whose action spells no column list writes the target's first
/// columns, which the drop of one of them reaches.
#[test]
fn a_rule_action_without_a_column_list_spells_the_target_columns() {
    let error = parse(
        "CREATE TABLE s (x INT);
         CREATE TABLE t (a INT, b INT);
         CREATE RULE r AS ON INSERT TO s DO ALSO INSERT INTO t VALUES (new.x);
         ALTER TABLE t DROP COLUMN a;",
    )
    .expect_err("the action writes the target's first column");

    assert!(
        matches!(
            &error,
            Error::ColumnReferenced { table_name, column_name, .. }
                if table_name == "t" && column_name == "a"
        ),
        "got {error:?}"
    );
}

/// Dropping a table a rule on another relation names in its action refuses
/// without `CASCADE`, naming the rule as the dependent.
#[test]
fn a_rule_on_another_relation_refuses_the_drop_table() {
    let error = parse(
        "CREATE TABLE s (x INT);
         CREATE TABLE t (a INT);
         CREATE RULE r AS ON INSERT TO s DO ALSO INSERT INTO t (a) VALUES (new.x);
         DROP TABLE t;",
    )
    .expect_err("the rule names the dropped table in its action");

    assert!(
        matches!(
            &error,
            Error::RelationHasDependents { object_kind, dependent_kind, dependent_name, .. }
                if *object_kind == sql_traits::errors::ObjectKind::Table
                    && *dependent_kind == sql_traits::errors::ObjectKind::Rule
                    && dependent_name == "r"
        ),
        "got {error:?}"
    );
}

/// `CASCADE` takes a rule on another relation that names the dropped table
/// along with it.
#[test]
fn a_rule_naming_the_dropped_table_drops_with_cascade() {
    let database = parse(
        "CREATE TABLE s (x INT);
         CREATE TABLE t (a INT);
         CREATE RULE reads_t AS ON INSERT TO s DO ALSO INSERT INTO t (a) VALUES (new.x);
         CREATE RULE reads_s AS ON INSERT TO t DO ALSO INSERT INTO s (x) VALUES (new.a);
         DROP TABLE t CASCADE;",
    )
    .expect("CASCADE takes the reading rule along");

    // `reads_s` goes with the table it is on, and `reads_t` goes as a
    // dependent naming the table from another relation.
    assert_eq!(database.rules().count(), 0);
}

/// A rule sharing the dropped reader's name on another relation is a
/// different rule and stays.
#[test]
fn a_cascade_keeps_a_rule_of_the_same_name_on_another_relation() {
    let database = parse(
        "CREATE TABLE s (x INT);
         CREATE TABLE u (x INT);
         CREATE TABLE t (a INT);
         CREATE RULE r AS ON INSERT TO s DO ALSO INSERT INTO t (a) VALUES (new.x);
         CREATE RULE r AS ON INSERT TO u DO ALSO NOTHING;
         DROP TABLE t CASCADE;",
    )
    .expect("CASCADE takes the reading rule along");

    let hosts: Vec<String> =
        database.rules().map(|rule| rule.target_relation_name().to_string()).collect();
    assert_eq!(hosts, ["u"]);
}

/// A rule named like a table is not that table, so a view reading the table
/// survives the rule's cascade.
#[test]
fn a_cascade_through_a_rule_stops_at_the_rule() {
    let database = parse(
        "CREATE TABLE s (x INT);
         CREATE TABLE t (a INT);
         CREATE TABLE x (y INT);
         CREATE VIEW v AS SELECT y FROM x;
         CREATE RULE x AS ON INSERT TO s DO ALSO INSERT INTO t (a) VALUES (new.x);
         DROP TABLE t CASCADE;",
    )
    .expect("CASCADE takes the reading rule along");

    assert_eq!(database.rules().count(), 0);
    assert_eq!(database.views().count(), 1);
}

/// A rule on the dropped table itself goes with it and does not refuse the
/// drop.
#[test]
fn a_rule_on_the_dropped_table_does_not_refuse_the_drop() {
    let database = parse(
        "CREATE TABLE t (a INT, b INT);
         CREATE RULE r AS ON INSERT TO t DO ALSO INSERT INTO t (b) VALUES (new.a);
         DROP TABLE t;",
    )
    .expect("the rule on the table goes with it");

    assert_eq!(database.rules().count(), 0);
}

/// A rule action using the row as a whole holds no column dependency.
#[test]
fn a_rule_action_using_the_whole_row_does_not_block_the_drop() {
    let database = parse(
        "CREATE TABLE t (a INT, b INT);
         CREATE TABLE copy (x INT);
         CREATE RULE r AS ON INSERT TO t DO ALSO INSERT INTO copy (x) VALUES (new);
         ALTER TABLE t DROP COLUMN a;",
    )
    .expect("the action reads the row as a whole, which names no column");

    assert_eq!(database.rules().count(), 1);
}

/// The text of each of `items`.
fn texts<T: ToString>(items: impl Iterator<Item = T>) -> Vec<String> {
    items.map(|item| item.to_string()).collect()
}

/// Renaming a column of one schema's table rewrites the indexes, triggers,
/// rules and grants on that table and leaves those on the same-named table
/// of another schema as written.
#[test]
fn a_renamed_column_leaves_a_same_named_table_of_another_schema_alone() {
    let database = parse(&format!(
        "{TRIGGER}
         CREATE SCHEMA a;
         CREATE SCHEMA b;
         CREATE ROLE app;
         CREATE TABLE log (c INT);
         CREATE TABLE a.t (c INT);
         CREATE TABLE b.t (c INT);
         CREATE INDEX a_c ON a.t ((c + 1));
         CREATE INDEX b_c ON b.t ((c + 1));
         CREATE TRIGGER a_touch BEFORE UPDATE OF c ON a.t FOR EACH ROW EXECUTE FUNCTION touch();
         CREATE TRIGGER b_touch BEFORE UPDATE OF c ON b.t FOR EACH ROW EXECUTE FUNCTION touch();
         CREATE RULE a_log AS ON INSERT TO a.t DO ALSO INSERT INTO log (c) VALUES (new.c);
         CREATE RULE b_log AS ON INSERT TO b.t DO ALSO INSERT INTO log (c) VALUES (new.c);
         GRANT SELECT (c), UPDATE ON a.t TO app;
         GRANT SELECT (c), UPDATE ON b.t TO app;
         GRANT SELECT (c) ON a.t TO app;
         GRANT SELECT (c) ON b.t TO app;
         ALTER TABLE a.t RENAME COLUMN c TO d;"
    ))
    .expect("schema builds");

    assert_eq!(
        texts(database.indexes()),
        ["CREATE INDEX a_c ON a.t((d + 1))", "CREATE INDEX b_c ON b.t((c + 1))"]
    );
    assert_eq!(
        texts(database.triggers()),
        [
            "CREATE TRIGGER a_touch BEFORE UPDATE OF d ON a.t FOR EACH ROW EXECUTE FUNCTION touch()",
            "CREATE TRIGGER b_touch BEFORE UPDATE OF c ON b.t FOR EACH ROW EXECUTE FUNCTION touch()",
        ]
    );
    assert_eq!(
        texts(database.rules()),
        [
            "CREATE RULE a_log AS ON INSERT TO a.t DO ALSO INSERT INTO log (c) VALUES (new.d)",
            "CREATE RULE b_log AS ON INSERT TO b.t DO ALSO INSERT INTO log (c) VALUES (new.c)",
        ]
    );
    assert_eq!(
        texts(database.table_grants()),
        ["GRANT UPDATE ON a.t TO app", "GRANT UPDATE ON b.t TO app"]
    );
    assert_eq!(
        texts(database.column_grants()),
        [
            "GRANT SELECT (d) ON a.t TO app",
            "GRANT SELECT (c) ON b.t TO app",
            "GRANT SELECT (d) ON a.t TO app",
            "GRANT SELECT (c) ON b.t TO app",
        ]
    );
}
