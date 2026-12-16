//! Tests that renaming a table carries every reference to it along.
//!
//! Dropping a table already swept its indexes, policies, triggers and
//! permissions, and refused while another table's foreign key pointed at it.
//! Renaming one changed only the table's own node, so everything pointing at it
//! kept naming a table that no longer existed. The failures surfaced far from
//! the rename, as an index reporting a table absent from the database or a
//! foreign key target that no longer resolved.
#![allow(clippy::expect_used)]

use sql_traits::{
    errors::{Error, LookupError},
    prelude::*,
};
use sqlparser::dialect::{MySqlDialect, PostgreSqlDialect};

fn parse(sql: &str) -> Result<ParserDB<PostgreSqlDialect>, Error> {
    ParserDB::<PostgreSqlDialect>::parse(sql)
}

#[test]
fn an_index_follows_the_rename() {
    let database = parse(
        "CREATE TABLE t (id INT PRIMARY KEY, a INT);
         CREATE INDEX i ON t (a);
         ALTER TABLE t RENAME TO t2;",
    )
    .expect("t exists when the index and the rename land");

    let index = database.indexes().next().expect("the index survives the rename");
    let table = TableIndexLike::table(index, &database);
    assert_eq!(table.table_name(), "t2");
    assert_eq!(
        table.indices(&database).expect("the index host is in this database").count(),
        1,
        "the index is reachable from the renamed table, so it was re-attached rather than orphaned"
    );
}

#[test]
fn a_policy_follows_the_rename() {
    let database = parse(
        "CREATE TABLE t (id INT PRIMARY KEY);
         CREATE POLICY p ON t USING (true);
         ALTER TABLE t RENAME TO t2;",
    )
    .expect("t exists when the policy and the rename land");

    let policy = database.policies().next().expect("the policy survives the rename");
    let table = policy.table(&database).expect("the rename carried the policy along");
    assert_eq!(table.table_name(), "t2");
}

#[test]
fn a_permission_follows_the_rename() {
    let database = parse(
        "CREATE ROLE app;
         CREATE TABLE t (id INT PRIMARY KEY);
         GRANT SELECT ON t TO app;
         ALTER TABLE t RENAME TO t2;",
    )
    .expect("t exists when the grant and the rename land");

    assert_eq!(
        database.unresolved_access_references().expect("grant targets are well formed").count(),
        0,
        "the grant names the renamed table, so nothing is left dangling"
    );
}

#[test]
fn a_child_foreign_key_follows_the_rename_of_its_parent() {
    let database = parse(
        "CREATE TABLE parent (id INT PRIMARY KEY);
         CREATE TABLE child (id INT PRIMARY KEY, pid INT REFERENCES parent (id));
         ALTER TABLE parent RENAME TO parent2;",
    )
    .expect("parent exists when the child and the rename land");

    // Parsing at all proves the target resolves, since a dangling reference is
    // refused as it is read. What is worth pinning here is the new name.

    let child = database
        .table_by_target(TargetName::new("child", false), IdentifierCase::AsWritten)
        .expect("unambiguous lookup")
        .expect("child was created");
    let foreign_key =
        child.foreign_keys(&database).expect("child is in this database").next().expect("one key");
    assert_eq!(
        foreign_key
            .referenced_table(&database)
            .expect("the target resolves after the rename")
            .table_name(),
        "parent2"
    );
}

/// A foreign key written as a table constraint rather than inline on the column
/// lives in a different part of the node, and both spellings have to follow.
#[test]
fn a_table_constraint_foreign_key_follows_the_rename() {
    let database = parse(
        "CREATE TABLE parent (id INT PRIMARY KEY);
         CREATE TABLE child (
             id INT PRIMARY KEY,
             pid INT,
             CONSTRAINT fk FOREIGN KEY (pid) REFERENCES parent (id)
         );
         ALTER TABLE parent RENAME TO parent2;",
    )
    .expect("parent exists when the child and the rename land");

    let child = database
        .table_by_target(TargetName::new("child", false), IdentifierCase::AsWritten)
        .expect("unambiguous lookup")
        .expect("child was created");
    let foreign_key =
        child.foreign_keys(&database).expect("child is in this database").next().expect("one key");
    assert_eq!(foreign_key.referenced_table_name().name(), "parent2");
}

/// The renamed table's own foreign key back to itself is rewritten in the same
/// pass that changes its name, since rebuilding the node resolves its targets.
#[test]
fn a_self_referential_foreign_key_follows_the_rename() {
    let database = parse(
        "CREATE TABLE t (id INT PRIMARY KEY, parent INT REFERENCES t (id));
         ALTER TABLE t RENAME TO t2;",
    )
    .expect("the self reference resolves against the renamed table");

    let table = database
        .table_by_target(TargetName::new("t2", false), IdentifierCase::AsWritten)
        .expect("unambiguous lookup")
        .expect("t2 exists after the rename");
    let foreign_key =
        table.foreign_keys(&database).expect("t2 is in this database").next().expect("one key");
    assert_eq!(foreign_key.referenced_table_name().name(), "t2");
    assert_eq!(table.foreign_keys(&database).expect("t2 is in this database").count(), 1);
}

/// `RENAME TO` names the table without a schema and cannot move it, so the
/// schema the table already carried has to survive.
#[test]
fn a_qualified_table_keeps_its_schema() {
    let database = parse(
        "CREATE SCHEMA s;
         CREATE TABLE s.t (id INT PRIMARY KEY);
         ALTER TABLE s.t RENAME TO t2;",
    )
    .expect("s.t exists");

    let table = database.tables().next().expect("one table");
    assert_eq!((table.table_schema(), table.table_name()), (Some("s"), "t2"));
}

#[test]
fn a_qualified_table_carries_its_references_within_the_schema() {
    let database = parse(
        "CREATE SCHEMA s;
         CREATE TABLE s.parent (id INT PRIMARY KEY);
         CREATE TABLE s.child (id INT PRIMARY KEY, pid INT REFERENCES s.parent (id));
         CREATE POLICY p ON s.parent USING (true);
         ALTER TABLE s.parent RENAME TO parent2;",
    )
    .expect("s.parent exists");

    let child = database
        .table_by_target(
            TargetName::new("child", false).with_schema("s", false),
            IdentifierCase::AsWritten,
        )
        .expect("unambiguous lookup")
        .expect("s.child was created");
    let foreign_key =
        child.foreign_keys(&database).expect("child is in this database").next().expect("one key");
    assert_eq!(foreign_key.referenced_table_name().name(), "parent2");
    let policy = database.policies().next().expect("the policy survives");
    let table = policy.table(&database).expect("the policy target resolves");
    assert_eq!((table.table_schema(), table.table_name()), (Some("s"), "parent2"));
}

/// `RENAME TABLE` may name a schema on both sides, which does move the table,
/// and then no part of the old spelling of a reference resolves any more.
#[test]
fn a_rename_across_schemas_requalifies_its_references() {
    let database = ParserDB::<MySqlDialect>::parse(
        "CREATE SCHEMA a;
         CREATE SCHEMA b;
         CREATE TABLE a.parent (id INT PRIMARY KEY);
         CREATE TABLE a.child (id INT PRIMARY KEY, pid INT REFERENCES a.parent (id));
         RENAME TABLE a.parent TO b.parent;",
    )
    .expect("a.parent exists");

    let parent = database
        .table_by_target(
            TargetName::new("parent", false).with_schema("b", false),
            IdentifierCase::AsWritten,
        )
        .expect("unambiguous lookup")
        .expect("the table moved to b");
    assert_eq!(parent.table_schema(), Some("b"));
    let child = database
        .table_by_target(
            TargetName::new("child", false).with_schema("a", false),
            IdentifierCase::AsWritten,
        )
        .expect("unambiguous lookup")
        .expect("a.child stayed put");
    let foreign_key =
        child.foreign_keys(&database).expect("child is in this database").next().expect("one key");
    let target = foreign_key.referenced_table_name();
    assert_eq!(
        (target.schema(), target.name()),
        (Some("b"), "parent"),
        "the child's foreign key names the table in its new schema"
    );
}

/// Dropping a table keeps behaving as it did, including the refusal while
/// another table's foreign key still points at it.
#[test]
fn dropping_a_table_is_unchanged() {
    let referenced = parse(
        "CREATE TABLE parent (id INT PRIMARY KEY);
         CREATE TABLE child (id INT PRIMARY KEY, pid INT REFERENCES parent (id));
         DROP TABLE parent;",
    )
    .expect_err("a referenced table cannot be dropped");
    assert!(matches!(referenced, Error::TableReferenced { .. }), "got {referenced:?}");

    let swept = parse(
        "CREATE ROLE app;
         CREATE TABLE t (id INT PRIMARY KEY, a INT);
         CREATE INDEX i ON t (a);
         CREATE POLICY p ON t USING (true);
         GRANT SELECT ON t TO app;
         DROP TABLE t;",
    )
    .expect("nothing references t");
    assert_eq!(swept.tables().count(), 0);
    assert_eq!(swept.indexes().count(), 0);
    assert_eq!(swept.policies().count(), 0);
    assert_eq!(
        swept.unresolved_access_references().expect("grant targets are well formed").count(),
        0
    );
}

/// Renaming onto a name another table already holds is a collision the model
/// cannot represent, so it has to be refused rather than silently merged.
#[test]
fn renaming_onto_an_existing_table_is_refused() {
    let error = parse(
        "CREATE TABLE t (id INT PRIMARY KEY);
         CREATE TABLE u (id INT PRIMARY KEY);
         ALTER TABLE t RENAME TO u;",
    )
    .expect_err("u already exists");
    assert!(
        matches!(error, Error::IdentifierLookupError(LookupError::TableLookupConflict { .. })),
        "got {error:?}"
    );
}

/// Settings that live beside the node rather than in it have to survive the
/// rebuild the rename performs.
#[test]
fn row_level_security_survives_the_rename() {
    let database = parse(
        "CREATE TABLE t (id INT PRIMARY KEY);
         ALTER TABLE t ENABLE ROW LEVEL SECURITY;
         ALTER TABLE t FORCE ROW LEVEL SECURITY;
         ALTER TABLE t RENAME TO t2;",
    )
    .expect("t exists");

    let table = database
        .table_by_target(TargetName::new("t2", false), IdentifierCase::AsWritten)
        .expect("unambiguous lookup")
        .expect("t2 exists after the rename");
    assert!(table.has_row_level_security(&database).expect("t2 is in this database"));
    assert!(table.has_forced_row_level_security(&database).expect("t2 is in this database"));
}

/// The text of every check of the only table, in declaration order.
fn check_texts<D: ParserDialect>(database: &ParserDB<D>) -> Vec<String> {
    let table = database.tables().next().expect("one table");
    table
        .check_constraints(database)
        .expect("the table is in this database")
        .map(|check| check.expression(database).to_string())
        .collect()
}

/// PostgreSQL binds a column reference to its column when the check or the
/// generated column holding it is created, so a qualifier spelling the old
/// name keeps reaching the column after the rename.
#[test]
fn a_qualifier_naming_the_table_follows_the_rename() {
    let database = parse(
        "CREATE TABLE t (
             id INT PRIMARY KEY,
             a INT,
             b INT GENERATED ALWAYS AS (t.a * 2) STORED,
             CHECK (t.a > 0),
             CHECK (public.t.a < 100)
         );
         ALTER TABLE t RENAME TO u;",
    )
    .expect("PostgreSQL accepts the rename");

    assert_eq!(check_texts(&database), ["u.a > 0", "public.u.a < 100"]);
    let table = database.tables().next().expect("one table");
    let generated = table
        .columns(&database)
        .expect("u is in this database")
        .find_map(|column| column.generation_expression())
        .expect("b stays generated");
    assert_eq!(generated.to_string(), "u.a * 2");
}

#[test]
fn an_index_qualifier_naming_the_table_follows_the_rename() {
    let database = parse(
        "CREATE TABLE t (id INT PRIMARY KEY, a INT);
         CREATE INDEX i ON t ((t.a + 1)) WHERE t.a > 3;
         ALTER TABLE t RENAME TO u;",
    )
    .expect("PostgreSQL accepts the rename");

    let index = database.indexes().next().expect("the index survives the rename");
    assert_eq!(index.predicate().expect("the index is partial").to_string(), "u.a > 3");
    let columns: Vec<&str> = TableIndexLike::columns(index, &database)
        .expect("the index host is in this database")
        .map(ColumnLike::column_name)
        .collect();
    assert_eq!(columns, ["a"], "the key expression still reads the renamed table's column");
}

/// A correlated reference to the table follows it, while a subquery's own
/// relation exposed under the old name, alone or inside a parenthesized join,
/// hides the table from the references inside that subquery.
#[test]
fn a_policy_qualifier_naming_the_table_follows_the_rename() {
    let database = parse(
        "CREATE TABLE v (a INT);
         CREATE TABLE w (b INT);
         CREATE TABLE t (id INT PRIMARY KEY, a INT);
         CREATE POLICY p ON t USING (
             t.a > 0
             AND EXISTS (SELECT 1 FROM v WHERE v.a = t.a)
             AND EXISTS (SELECT 1 FROM v AS t WHERE t.a = 1)
             AND EXISTS (SELECT 1 FROM (v AS t JOIN w ON true) WHERE t.a = 2)
             AND EXISTS (SELECT 1 FROM (SELECT 1) WHERE t.a = 3)
         );
         ALTER TABLE t RENAME TO u;",
    )
    .expect("PostgreSQL accepts the rename");

    let policy = database.policies().next().expect("the policy survives the rename");
    assert_eq!(
        policy.using_expression(&database).expect("u is in this database").map(ToString::to_string),
        Some(
            "u.a > 0 AND EXISTS (SELECT 1 FROM v WHERE v.a = u.a) \
             AND EXISTS (SELECT 1 FROM v AS t WHERE t.a = 1) \
             AND EXISTS (SELECT 1 FROM (v AS t JOIN w ON true) WHERE t.a = 2) \
             AND EXISTS (SELECT 1 FROM (SELECT 1) WHERE u.a = 3)"
                .to_owned()
        )
    );
}

/// A policy keeps its clause as written beside the stored one, and both
/// follow the rename.
#[test]
fn a_written_policy_clause_follows_the_rename() {
    let database = parse(
        "CREATE TABLE t (id INT PRIMARY KEY, at TIMESTAMP);
         CREATE POLICY p ON t USING (t.at > '2026-01-01 12:00');
         ALTER TABLE t RENAME TO u;",
    )
    .expect("PostgreSQL accepts the rename");

    let policy = database.policies().next().expect("the policy survives the rename");
    assert_eq!(
        policy.written_using(&database).expect("u is in this database").map(ToString::to_string),
        Some("u.at > '2026-01-01 12:00'".to_owned())
    );
    assert_eq!(
        policy.using_expression(&database).expect("u is in this database").map(ToString::to_string),
        Some("u.at > '2026-01-01 12:00:00'::TIMESTAMP WITHOUT TIME ZONE".to_owned())
    );
}

/// A qualifier naming the schema moves with the table, and one naming only
/// the table keeps reaching it.
#[test]
fn a_schema_qualifier_naming_the_table_follows_set_schema() {
    let database = parse(
        "CREATE SCHEMA s;
         CREATE TABLE t (a INT, CHECK (public.t.a > 0), CHECK (t.a < 100));
         ALTER TABLE t SET SCHEMA s;",
    )
    .expect("PostgreSQL accepts the move");

    assert_eq!(check_texts(&database), ["s.t.a > 0", "t.a < 100"]);
}

#[test]
fn a_schema_qualifier_naming_the_table_follows_the_schema_rename() {
    let database = parse(
        "CREATE SCHEMA s;
         CREATE TABLE s.t (a INT, CHECK (s.t.a > 0));
         ALTER SCHEMA s RENAME TO r;",
    )
    .expect("PostgreSQL accepts the schema rename");

    assert_eq!(check_texts(&database), ["r.t.a > 0"]);
}

/// The rename respells the body of the overload reading the table, and leaves
/// the body of the overload beside it alone, whichever order the renamed
/// signature puts them in.
#[test]
fn only_the_overload_reading_the_table_follows_its_rename() {
    let database = parse(
        "CREATE TABLE m (id INT);
         CREATE TABLE t (id INT);
         CREATE FUNCTION f(x m) RETURNS INT LANGUAGE sql RETURN 1;
         CREATE FUNCTION f(x t) RETURNS BIGINT LANGUAGE sql BEGIN ATOMIC SELECT count(*) FROM t; END;
         ALTER TABLE t RENAME TO a;",
    )
    .expect("PostgreSQL accepts the rename");

    let mut read: Vec<(String, Vec<String>)> = database
        .functions()
        .filter(|function| FunctionLike::name(*function) == "f")
        .map(|function| {
            let argument = function
                .args
                .as_ref()
                .and_then(|arguments| arguments.first())
                .map(|argument| argument.data_type.to_string())
                .unwrap_or_default();
            let tables = function
                .referenced_tables(&database)
                .expect("f is in this database")
                .into_iter()
                .map(|table| table.table_name().to_owned())
                .collect();
            (argument, tables)
        })
        .collect();
    read.sort();
    assert_eq!(read, [("a".to_owned(), vec!["a".to_owned()]), ("m".to_owned(), Vec::new())]);
}

/// The rename respells the condition of the rule reading the table, and
/// leaves the rule of the same name on the table without one, whichever
/// order the renamed relation puts them in.
#[test]
fn only_the_rule_reading_the_table_follows_its_rename() {
    let database = parse(
        "CREATE TABLE m (id INT);
         CREATE TABLE t (id INT);
         CREATE RULE r AS ON DELETE TO m WHERE EXISTS (SELECT 1 FROM t) DO INSTEAD NOTHING;
         CREATE RULE r AS ON DELETE TO t DO INSTEAD NOTHING;
         ALTER TABLE t RENAME TO a;",
    )
    .expect("PostgreSQL accepts the rename");

    let mut conditions: Vec<(String, Option<String>)> = database
        .rules()
        .map(|rule| {
            (
                rule.target_relation_name().name().to_owned(),
                rule.condition().map(ToString::to_string),
            )
        })
        .collect();
    conditions.sort();
    assert_eq!(
        conditions,
        [("a".to_owned(), None), ("m".to_owned(), Some("EXISTS (SELECT 1 FROM a)".to_owned()))]
    );
}
