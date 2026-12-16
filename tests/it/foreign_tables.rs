//! Tests that `CREATE FOREIGN TABLE` is recorded as a relation of its own and
//! that every later statement treats it as PostgreSQL does.
//!
//! Every accepted and refused statement here was measured against PostgreSQL
//! 17 and 18 with `postgres_fdw`.
#![allow(clippy::expect_used, clippy::panic)]

extern crate alloc;

use alloc::sync::Arc;

use sql_traits::{
    errors::{Error, KeyConstraint, ObjectKind, UnattachablePartition},
    prelude::*,
    traits::Relation,
};
use sqlparser::{
    ast::{CreateTable, Statement},
    dialect::PostgreSqlDialect,
    parser::Parser,
};

use crate::support::table_lookup::trigger_table;

const REMOTE: &str = "CREATE ROLE app;
     CREATE FOREIGN TABLE remote (id INT NOT NULL, amount INT DEFAULT 0 CHECK (amount > 0))
     SERVER warehouse OPTIONS (schema_name 'sales', \"Table_Name\" 'Orders');";

const TRIGGER_FUNCTION: &str =
    "CREATE FUNCTION touch() RETURNS TRIGGER AS $$ BEGIN RETURN NEW; END; $$ LANGUAGE plpgsql;";

fn parse(sql: &str) -> Result<ParserDB<PostgreSqlDialect>, Error> {
    ParserDB::<PostgreSqlDialect>::parse(sql)
}

fn db(sql: &str) -> ParserDB<PostgreSqlDialect> {
    parse(sql).unwrap_or_else(|error| panic!("{sql} was refused: {error:?}"))
}

fn refusal(sql: &str) -> Error {
    match parse(sql) {
        Ok(_) => panic!("{sql} was accepted"),
        Err(error) => error,
    }
}

fn foreign<'db>(
    db: &'db ParserDB<PostgreSqlDialect>,
    name: &str,
) -> &'db Node<CreateTable, PostgreSqlDialect> {
    db.foreign_table_by_target(TargetName::new(name, false), IdentifierCase::AsWritten)
        .expect("unambiguous lookup")
        .unwrap_or_else(|| panic!("foreign table {name} is recorded"))
}

#[test]
fn a_foreign_table_is_recorded_apart_from_tables() {
    let db = db(&format!("{REMOTE} CREATE TABLE local (id INT);"));
    let names = |tables: &mut dyn Iterator<Item = &Node<CreateTable, PostgreSqlDialect>>| {
        tables.map(|table| table.table_name().to_string()).collect::<Vec<_>>()
    };
    assert_eq!(names(&mut db.tables()), ["local"]);
    assert_eq!(names(&mut db.foreign_tables()), ["remote"]);
    assert_eq!(names(&mut db.tables_and_foreign_tables()), ["local", "remote"]);

    let target = || TargetName::new("remote", false);
    assert!(db.table_by_target(target(), IdentifierCase::AsWritten).expect("lookup").is_none());
    assert!(
        db.resolve_target_table(target(), IdentifierCase::AsWritten).expect("lookup").is_none()
    );
    let resolved = db
        .resolve_target_foreign_table(target(), IdentifierCase::AsWritten)
        .expect("lookup")
        .expect("the search path reaches it");
    assert_eq!(resolved, foreign(&db, "remote"));
    let local = db.tables().next().expect("one table");
    assert!(!local.is_foreign(&db).expect("held"));
    assert!(local.foreign_source(&db).expect("held").is_none());
}

#[test]
fn a_folded_lookup_reaches_a_foreign_table_on_the_search_path() {
    let db = db(REMOTE);
    let resolved = db
        .resolve_target_foreign_table(TargetName::new("REMOTE", false), IdentifierCase::Folded)
        .expect("lookup")
        .expect("the search path reaches it");
    assert_eq!(resolved, foreign(&db, "remote"));
}

#[test]
fn a_foreign_table_resolves_as_a_relation_of_its_own_kind() {
    let db = db(&format!("{REMOTE} CREATE TABLE local (id INT);"));
    let remote = foreign(&db, "remote");
    let target = || TargetName::new("remote", false);
    assert!(matches!(
        db.resolve_target_relation(target(), IdentifierCase::AsWritten).expect("lookup"),
        Some(Relation::ForeignTable(table)) if table == remote
    ));
    assert!(matches!(
        db.resolve_bound_relation(target()).expect("lookup"),
        Some(Relation::ForeignTable(table)) if table == remote
    ));

    // A statement names the foreign table among what it reads, once however
    // often it names it, and the base-table answer leaves it out.
    let query = sqlparser::parser::Parser::new(&PostgreSqlDialect {})
        .try_with_sql("SELECT * FROM remote, local WHERE id IN (SELECT id FROM remote)")
        .expect("tokenizes")
        .parse_query()
        .expect("parses");
    let relations = query.referenced_relations(&db).expect("resolves");
    assert!(matches!(
        relations.as_slice(),
        [Relation::ForeignTable(first), Relation::Table(second)]
            if *first == remote && second.table_name() == "local"
    ));
    assert_eq!(query.referenced_tables(&db).expect("resolves"), [table(&db, "local")]);
}

#[test]
fn a_foreign_table_keeps_its_columns_checks_server_and_options() {
    let db = db(REMOTE);
    let remote = foreign(&db, "remote");
    assert!(remote.is_foreign(&db).expect("held"));

    let columns: Vec<_> = remote
        .columns(&db)
        .expect("held")
        .map(|column| (column.column_name(), column.is_nullable(&db).expect("held")))
        .collect();
    assert_eq!(columns, [("id", false), ("amount", true)]);
    assert_eq!(remote.check_constraints(&db).expect("held").count(), 1);

    let source = remote.foreign_source(&db).expect("held").expect("a foreign table names a server");
    assert_eq!(source.server_name(), "warehouse");
    assert!(!source.server_name_is_quoted());
    assert_eq!(
        source.options(),
        [
            ("schema_name".to_string(), "sales".to_string()),
            ("Table_Name".to_string(), "Orders".to_string())
        ]
    );
    // A reference to a foreign table answers as the table does.
    assert_eq!(
        <&Node<CreateTable, PostgreSqlDialect> as TableLike>::foreign_source(&remote, &db)
            .expect("held"),
        Some(source)
    );

    let quoted = self::db("CREATE FOREIGN TABLE remote (id INT) SERVER \"Warehouse\";");
    let quoted_source = foreign(&quoted, "remote")
        .foreign_source(&quoted)
        .expect("held")
        .expect("a foreign table names a server");
    assert!(quoted_source.server_name_is_quoted());
    assert_eq!(quoted_source.stored_server_name(), "Warehouse");
}

#[test]
fn a_table_assembled_through_the_builder_takes_the_foreign_source_its_metadata_sets() {
    let Some(Statement::CreateTable(node)) =
        Parser::parse_sql(&PostgreSqlDialect {}, "CREATE TABLE remote (id INT);")
            .expect("SQL parses")
            .pop()
    else {
        panic!("expected a table")
    };
    let node = Arc::new(Node::new(node));
    let mut metadata = TableMetadata::default();
    metadata.set_foreign_source(Some(ForeignTableSource::new(
        "warehouse",
        false,
        [("schema_name", false, "sales")],
    )));
    let empty = db("");
    let mut builder = ParserDBBuilder::new("built".to_owned(), *empty.dialect());
    for column in TableAttribute::each_declared(&node, |table| &table.columns) {
        builder = builder.add_column(Arc::new(column), ColumnMetadata::default());
    }
    let db: ParserDB<PostgreSqlDialect> =
        builder.add_table(node, metadata).expect("the table is added").into();

    assert_eq!(db.tables().count(), 0);
    let remote = db.foreign_tables().next().expect("one foreign table");
    let source = remote.foreign_source(&db).expect("held").expect("the metadata names a server");
    assert_eq!(source.server_name(), "warehouse");
    assert_eq!(source.options(), [("schema_name".to_string(), "sales".to_string())]);
}

#[test]
fn a_grant_on_a_foreign_table_resolves_to_it() {
    let db = db(&format!(
        "{REMOTE} GRANT SELECT ON remote TO app WITH GRANT OPTION; GRANT SELECT ON remote TO PUBLIC;"
    ));
    let remote = foreign(&db, "remote");
    let app = db.role("app").expect("role");

    let grants: Vec<_> = remote.grants(&db).expect("held").collect();
    assert_eq!(grants.len(), 2);
    for grant in &grants {
        assert!(grant.applies_to_table(remote, &db));
        let relations: Vec<_> = grant.relations(&db).collect();
        assert!(matches!(
            relations.as_slice(),
            [Relation::ForeignTable(table)] if *table == remote
        ));
        assert!(format!("{relations:?}").starts_with("[ForeignTable("));
        // A foreign table is no table, so the narrower question omits it.
        assert_eq!(grant.tables(&db).count(), 0);
    }
    assert!(grants[0].with_grant_option());
    assert!(remote.privileges(app, &db).map(|held| held.select.on_table()).expect("held"));
}

#[test]
fn a_revoke_on_a_foreign_table_resolves_to_it() {
    let db =
        db(&format!("{REMOTE} GRANT SELECT ON remote TO app; REVOKE SELECT ON remote FROM app;"));
    let remote = foreign(&db, "remote");
    let app = db.role("app").expect("role");
    assert!(!remote.privileges(app, &db).map(|held| held.select.on_table()).expect("held"));
}

#[test]
fn identity_and_serial_columns_of_a_foreign_table_create_their_sequences() {
    let db = db(
        "CREATE FOREIGN TABLE fseq (id INT GENERATED ALWAYS AS IDENTITY, n SERIAL) SERVER warehouse;",
    );
    let mut names: Vec<_> = db.sequences().map(SequenceLike::sequence_name).collect();
    names.sort_unstable();
    assert_eq!(names, ["fseq_id_seq", "fseq_n_seq"]);
}

#[test]
fn a_schema_wide_grant_covers_foreign_tables() {
    let db = db("CREATE ROLE app; CREATE SCHEMA s;
         CREATE FOREIGN TABLE s.remote (id INT) SERVER warehouse;
         CREATE FOREIGN TABLE elsewhere (id INT) SERVER warehouse;
         GRANT SELECT ON ALL TABLES IN SCHEMA s TO app;");
    let grant = db.table_grants().next().expect("one grant");
    let reached: Vec<_> = grant
        .relations(&db)
        .map(|relation| {
            match relation {
                Relation::ForeignTable(table) => table.table_name(),
                other => panic!("unexpected {other:?}"),
            }
        })
        .collect();
    assert_eq!(reached, ["remote"]);
    assert!(!grant.applies_to_table(foreign(&db, "elsewhere"), &db));
}

#[test]
fn a_foreign_table_shares_the_relation_name_pool() {
    assert!(matches!(
        refusal(&format!("{REMOTE} CREATE TABLE remote (id INT);")),
        Error::RelationNameAlreadyTaken {
            object_kind: ObjectKind::Table,
            conflicting_kind: ObjectKind::ForeignTable,
            ..
        }
    ));
    assert!(matches!(
        refusal(
            "CREATE TABLE local (id INT); CREATE FOREIGN TABLE local (id INT) SERVER warehouse;"
        ),
        Error::RelationNameAlreadyTaken {
            object_kind: ObjectKind::ForeignTable,
            conflicting_kind: ObjectKind::Table,
            ..
        }
    ));
    assert!(matches!(
        refusal(&format!("{REMOTE} CREATE VIEW remote AS SELECT 1 AS one;")),
        Error::RelationNameAlreadyTaken { conflicting_kind: ObjectKind::ForeignTable, .. }
    ));

    let skipped = db(&format!(
        "{REMOTE} CREATE FOREIGN TABLE IF NOT EXISTS remote (other INT) SERVER elsewhere;"
    ));
    let remote = foreign(&skipped, "remote");
    assert_eq!(remote.columns(&skipped).expect("held").count(), 2);
}

#[test]
fn a_foreign_table_refuses_constraints_enforced_against_stored_rows() {
    let parent = "CREATE TABLE parent (id INT PRIMARY KEY);";
    for (sql, expected) in [
        ("CREATE FOREIGN TABLE f (id INT PRIMARY KEY) SERVER s;", KeyConstraint::PrimaryKey),
        ("CREATE FOREIGN TABLE f (id INT, PRIMARY KEY (id)) SERVER s;", KeyConstraint::PrimaryKey),
        ("CREATE FOREIGN TABLE f (id INT UNIQUE) SERVER s;", KeyConstraint::Unique),
        ("CREATE FOREIGN TABLE f (id INT, UNIQUE (id)) SERVER s;", KeyConstraint::Unique),
        (
            "CREATE FOREIGN TABLE f (id INT, EXCLUDE USING gist (id WITH =)) SERVER s;",
            KeyConstraint::Exclusion,
        ),
        (
            "CREATE FOREIGN TABLE f (id INT REFERENCES parent (id)) SERVER s;",
            KeyConstraint::ForeignKey,
        ),
        (
            "CREATE FOREIGN TABLE f (id INT, FOREIGN KEY (id) REFERENCES parent (id)) SERVER s;",
            KeyConstraint::ForeignKey,
        ),
        (
            "CREATE FOREIGN TABLE f (id INT) SERVER s; ALTER TABLE f ADD PRIMARY KEY (id);",
            KeyConstraint::PrimaryKey,
        ),
        (
            "CREATE FOREIGN TABLE f (id INT) SERVER s; ALTER TABLE f ADD CONSTRAINT u UNIQUE (id);",
            KeyConstraint::Unique,
        ),
        (
            "CREATE FOREIGN TABLE f (id INT) SERVER s;
             ALTER TABLE f ADD CONSTRAINT k FOREIGN KEY (id) REFERENCES parent (id);",
            KeyConstraint::ForeignKey,
        ),
        (
            "CREATE FOREIGN TABLE f (id INT) SERVER s; ALTER TABLE f ADD COLUMN w INT UNIQUE;",
            KeyConstraint::Unique,
        ),
    ] {
        let error = refusal(&format!("{parent} {sql}"));
        assert!(
            matches!(
                &error,
                Error::ConstraintUnsupportedOnForeignTable { table_name, constraint }
                    if table_name == "f" && *constraint == expected
            ),
            "{sql}: {error:?}"
        );
    }
}

#[test]
fn a_foreign_table_is_refused_where_a_table_holding_rows_is_needed() {
    for sql in [
        "CREATE TABLE child (id INT REFERENCES remote (id));",
        "CREATE TABLE child (id INT); ALTER TABLE child ADD FOREIGN KEY (id) REFERENCES remote (id);",
        "CREATE INDEX remote_id ON remote (id);",
        "CREATE POLICY p ON remote USING (true);",
        "DROP TABLE remote;",
    ] {
        let error = refusal(&format!("{REMOTE} {sql}"));
        assert!(
            matches!(
                &error,
                Error::RelationKindMismatch {
                    expected_kind: ObjectKind::Table,
                    actual_kind: ObjectKind::ForeignTable,
                    ..
                }
            ),
            "{sql}: {error:?}"
        );
    }
}

#[test]
fn alter_table_refuses_the_actions_a_foreign_table_cannot_take() {
    for action in [
        "ENABLE ROW LEVEL SECURITY",
        "DISABLE ROW LEVEL SECURITY",
        "FORCE ROW LEVEL SECURITY",
        "NO FORCE ROW LEVEL SECURITY",
        "SET LOGGED",
        "SET UNLOGGED",
        "SET (fillfactor = 50)",
    ] {
        let error = refusal(&format!("{REMOTE} ALTER TABLE remote {action};"));
        assert!(
            matches!(
                &error,
                Error::AlterActionUnsupportedOnRelation {
                    object_kind: ObjectKind::ForeignTable,
                    relation_name,
                    ..
                } if relation_name == "remote"
            ),
            "{action}: {error:?}"
        );
    }
}

#[test]
fn alter_table_changes_a_foreign_table_and_keeps_it_foreign() {
    let db = db(&format!(
        "{REMOTE}
         ALTER TABLE remote ADD COLUMN note TEXT;
         ALTER TABLE remote RENAME COLUMN amount TO total;
         ALTER TABLE remote ADD CONSTRAINT positive_id CHECK (id > 0) NOT VALID;
         ALTER TABLE remote OWNER TO app;
         ALTER TABLE remote RENAME TO archive;"
    ));
    assert_eq!(db.tables().count(), 0);
    let archive = foreign(&db, "archive");
    let columns: Vec<_> =
        archive.columns(&db).expect("held").map(ColumnLike::column_name).collect();
    assert_eq!(columns, ["id", "total", "note"]);
    assert_eq!(archive.check_constraints(&db).expect("held").count(), 2);
    assert_eq!(archive.owner(&db).expect("held"), Some("app"));
    assert_eq!(
        archive.foreign_source(&db).expect("held").map(ForeignTableSource::server_name),
        Some("warehouse")
    );
}

#[test]
fn a_trigger_on_a_foreign_table_is_kept_on_it_and_a_rule_is_refused() {
    let db = db(&format!(
        "{REMOTE} {TRIGGER_FUNCTION}
         CREATE TRIGGER stamp BEFORE INSERT ON remote FOR EACH ROW EXECUTE FUNCTION touch();"
    ));
    let remote = foreign(&db, "remote");
    let trigger = db.triggers().next().expect("one trigger");
    assert_eq!(trigger_table(trigger, &db), remote);
    assert_eq!(remote.triggers(&db).expect("held").count(), 1);

    assert!(matches!(
        refusal(&format!("{REMOTE} CREATE RULE r AS ON INSERT TO remote DO INSTEAD NOTHING;")),
        Error::RuleOnUnsupportedRelation { relation_kind: ObjectKind::ForeignTable, .. }
    ));
}

#[test]
fn a_table_inherits_from_or_copies_a_foreign_table() {
    let db = db(&format!(
        "{REMOTE}
         CREATE TABLE child (extra INT) INHERITS (remote);
         CREATE TABLE copy (LIKE remote);"
    ));
    let lookup = |name| {
        db.table_by_target(TargetName::new(name, false), IdentifierCase::AsWritten)
            .expect("lookup")
            .expect("an ordinary table")
    };
    let child = lookup("child");
    let parents: Vec<_> = child.inherits_from(&db).expect("held").collect();
    assert_eq!(parents, [foreign(&db, "remote")]);
    assert_eq!(child.columns(&db).expect("held").count(), 3);
    assert!(!child.is_foreign(&db).expect("held"));
    assert_eq!(lookup("copy").columns(&db).expect("held").count(), 2);
}

#[test]
fn drop_foreign_table_drops_only_a_foreign_table() {
    let dropped = db(&format!("{REMOTE} DROP FOREIGN TABLE remote;"));
    assert_eq!(dropped.foreign_tables().count(), 0);
    assert_eq!(
        db(&format!("{REMOTE} DROP FOREIGN TABLE IF EXISTS nowhere;")).foreign_tables().count(),
        1
    );

    for (sql, actual_kind) in [
        ("CREATE TABLE local (id INT); DROP FOREIGN TABLE local;", ObjectKind::Table),
        ("CREATE VIEW v AS SELECT 1 AS one; DROP FOREIGN TABLE v;", ObjectKind::View),
        (
            "CREATE MATERIALIZED VIEW m AS SELECT 1 AS one; DROP FOREIGN TABLE m;",
            ObjectKind::MaterializedView,
        ),
    ] {
        let error = refusal(sql);
        assert!(
            matches!(
                &error,
                Error::RelationKindMismatch { expected_kind: ObjectKind::ForeignTable, actual_kind: kind, .. }
                    if *kind == actual_kind
            ),
            "{sql}: {error:?}"
        );
    }
    assert!(matches!(
        refusal("DROP FOREIGN TABLE nowhere;"),
        Error::RelationNotFound { object_kind: ObjectKind::ForeignTable, object_name, .. } if object_name == "nowhere"
    ));

    // A name of another kind anywhere in the list refuses the whole statement.
    let mixed = "CREATE FOREIGN TABLE f5 (id INT) SERVER s; CREATE TABLE local (id INT);";
    assert!(matches!(
        refusal(&format!("{mixed} DROP FOREIGN TABLE f5, local;")),
        Error::RelationKindMismatch { actual_kind: ObjectKind::Table, .. }
    ));
}

#[test]
fn drop_foreign_table_takes_what_depends_on_it_only_under_cascade() {
    let viewed = format!("{REMOTE} CREATE VIEW recent AS SELECT id FROM remote;");
    assert!(matches!(
        refusal(&format!("{viewed} DROP FOREIGN TABLE remote;")),
        Error::RelationHasDependents { object_kind: ObjectKind::ForeignTable, object_name, .. }
            if object_name == "remote"
    ));
    let cascaded = db(&format!("{viewed} DROP FOREIGN TABLE remote CASCADE;"));
    assert_eq!(cascaded.foreign_tables().count(), 0);
    assert_eq!(cascaded.views().count(), 0);

    let inherited = format!("{REMOTE} CREATE TABLE child () INHERITS (remote);");
    assert!(matches!(
        refusal(&format!("{inherited} DROP FOREIGN TABLE remote;")),
        Error::DropTableInheritedFrom { .. }
    ));
    let cascaded = db(&format!("{inherited} DROP FOREIGN TABLE remote CASCADE;"));
    assert_eq!(cascaded.tables().count(), 0);
    assert_eq!(cascaded.foreign_tables().count(), 0);
}

const PARTITIONED: &str = "CREATE TABLE target (id INT PRIMARY KEY);
     CREATE TABLE orders (id INT NOT NULL) PARTITION BY RANGE (id);
     CREATE FOREIGN TABLE remote_orders (id INT NOT NULL) SERVER warehouse;";

const ATTACHED: &str =
    "ALTER TABLE orders ATTACH PARTITION remote_orders FOR VALUES FROM (0) TO (10);";

fn table<'db>(
    db: &'db ParserDB<PostgreSqlDialect>,
    name: &str,
) -> &'db Node<CreateTable, PostgreSqlDialect> {
    db.table_by_target(TargetName::new(name, false), IdentifierCase::AsWritten)
        .expect("unambiguous lookup")
        .unwrap_or_else(|| panic!("table {name} is recorded"))
}

#[test]
fn an_attached_foreign_partition_stays_foreign_and_is_listed_as_a_partition() {
    let db = db(&format!(
        "{PARTITIONED} {ATTACHED}
         CREATE INDEX orders_id ON orders (id);
         ALTER TABLE orders ADD COLUMN note TEXT;
         ALTER TABLE orders ADD CONSTRAINT positive CHECK (id >= 0);"
    ));
    let orders = table(&db, "orders");
    let remote = foreign(&db, "remote_orders");
    assert_eq!(orders.partitions(&db).expect("held").collect::<Vec<_>>(), [remote]);
    assert_eq!(remote.partition_root(&db).expect("held"), Some(orders));
    assert!(remote.is_foreign(&db).expect("held"));
    assert_eq!(remote.columns(&db).expect("held").count(), 2);
    assert_eq!(remote.check_constraints(&db).expect("held").count(), 1);
    assert_eq!(remote.indices(&db).expect("held").count(), 0);
}

#[test]
fn a_foreign_table_is_not_attached_below_a_unique_index() {
    for root in [
        "CREATE TABLE keyed (id INT PRIMARY KEY) PARTITION BY RANGE (id);",
        "CREATE TABLE keyed (id INT, UNIQUE (id)) PARTITION BY RANGE (id);",
        "CREATE TABLE keyed (id INT NOT NULL) PARTITION BY RANGE (id);
         CREATE UNIQUE INDEX keyed_id ON keyed (id);",
    ] {
        let sql = format!(
            "{root} CREATE FOREIGN TABLE f (id INT NOT NULL) SERVER s;
             ALTER TABLE keyed ATTACH PARTITION f FOR VALUES FROM (0) TO (10);"
        );
        let error = refusal(&sql);
        assert!(
            matches!(
                &error,
                Error::PartitionNotAttachable {
                    table_name,
                    partition_name,
                    reason: UnattachablePartition::ForeignTableUnderUniqueIndex,
                } if table_name == "keyed" && partition_name == "f"
            ),
            "{root}: {error:?}"
        );
    }

    // A partitioned table carrying a foreign partition cannot take the index
    // either.
    let error = refusal(&format!(
        "{PARTITIONED} {ATTACHED}
         CREATE TABLE keyed (id INT PRIMARY KEY) PARTITION BY RANGE (id);
         ALTER TABLE keyed ATTACH PARTITION orders FOR VALUES FROM (0) TO (100);"
    ));
    assert!(
        matches!(
            &error,
            Error::UniqueIndexOverForeignPartition { table_name, partition_name, .. }
                if table_name == "orders" && partition_name == "remote_orders"
        ),
        "{error:?}"
    );
}

#[test]
fn a_foreign_table_is_not_attached_below_a_foreign_key() {
    let error = refusal(
        "CREATE TABLE target (id INT PRIMARY KEY);
         CREATE TABLE referencing (id INT REFERENCES target (id)) PARTITION BY RANGE (id);
         CREATE FOREIGN TABLE f (id INT) SERVER s;
         ALTER TABLE referencing ATTACH PARTITION f FOR VALUES FROM (0) TO (10);",
    );
    assert!(
        matches!(
            &error,
            Error::ConstraintUnsupportedOnForeignTable { table_name, constraint: KeyConstraint::ForeignKey }
                if table_name == "f"
        ),
        "{error:?}"
    );
}

#[test]
fn a_unique_index_does_not_reach_a_foreign_partition() {
    let nested = "CREATE TABLE outer_root (id INT NOT NULL) PARTITION BY RANGE (id);
         CREATE TABLE middle PARTITION OF outer_root FOR VALUES FROM (0) TO (100)
             PARTITION BY RANGE (id);
         CREATE FOREIGN TABLE leaf (id INT NOT NULL) SERVER s;
         ALTER TABLE middle ATTACH PARTITION leaf FOR VALUES FROM (0) TO (10);";
    for (setup, statement, table_name, partition_name) in [
        (PARTITIONED, "CREATE UNIQUE INDEX orders_uq ON orders (id);", "orders", "remote_orders"),
        (PARTITIONED, "ALTER TABLE orders ADD PRIMARY KEY (id);", "orders", "remote_orders"),
        (
            PARTITIONED,
            "ALTER TABLE orders ADD CONSTRAINT u UNIQUE (id);",
            "orders",
            "remote_orders",
        ),
        (PARTITIONED, "ALTER TABLE orders ADD COLUMN code INT UNIQUE;", "orders", "remote_orders"),
        (nested, "CREATE UNIQUE INDEX outer_uq ON outer_root (id);", "outer_root", "leaf"),
    ] {
        let attached = if setup == PARTITIONED { ATTACHED } else { "" };
        let sql = format!("{setup} {attached} {statement}");
        let error = refusal(&sql);
        assert!(
            matches!(
                &error,
                Error::UniqueIndexOverForeignPartition { table_name: table, partition_name: partition, .. }
                    if table == table_name && partition == partition_name
            ),
            "{statement}: {error:?}"
        );
    }

    let error = refusal(&format!(
        "{PARTITIONED} {ATTACHED}
         ALTER TABLE orders ADD CONSTRAINT k FOREIGN KEY (id) REFERENCES target (id);"
    ));
    assert!(
        matches!(
            &error,
            Error::ConstraintUnsupportedOnForeignTable { table_name, constraint: KeyConstraint::ForeignKey }
                if table_name == "remote_orders"
        ),
        "{error:?}"
    );
}

#[test]
fn a_foreign_partition_goes_with_its_partitioned_table_and_leaves_it_alone() {
    let partitioned = format!("{PARTITIONED} {ATTACHED}");
    let dropped_root = db(&format!("{partitioned} DROP TABLE orders;"));
    assert_eq!(dropped_root.foreign_tables().count(), 0);

    let dropped_partition = db(&format!("{partitioned} DROP FOREIGN TABLE remote_orders;"));
    assert_eq!(
        table(&dropped_partition, "orders").partitions(&dropped_partition).expect("held").count(),
        0
    );

    // With the foreign partition gone, the unique index is accepted again.
    db(&format!(
        "{partitioned} DROP FOREIGN TABLE remote_orders; ALTER TABLE orders ADD PRIMARY KEY (id);"
    ));
}

const PARENT: &str = "CREATE TABLE parent (
         id INT NOT NULL,
         note TEXT DEFAULT 'x',
         CONSTRAINT positive CHECK (id > 0),
         CONSTRAINT parent_pk PRIMARY KEY (id)
     );";

#[test]
fn a_foreign_table_inherits_a_parent_columns_and_checks_but_not_its_keys() {
    let db = db(&format!(
        "{PARENT}
         CREATE TABLE target (id INT PRIMARY KEY);
         CREATE TABLE keyed (id INT REFERENCES target (id), code INT UNIQUE);
         CREATE FOREIGN TABLE child (extra INT) INHERITS (parent) SERVER warehouse;
         CREATE FOREIGN TABLE keyed_child () INHERITS (keyed) SERVER warehouse;"
    ));
    let parent = table(&db, "parent");
    let child = foreign(&db, "child");
    assert!(child.is_foreign(&db).expect("held"));
    assert_eq!(child.inherits_from(&db).expect("held").collect::<Vec<_>>(), [parent]);
    assert_eq!(parent.inheritors(&db).expect("held").collect::<Vec<_>>(), [child]);

    let columns: Vec<_> = child
        .columns(&db)
        .expect("held")
        .map(|column| (column.column_name(), column.is_nullable(&db).expect("held")))
        .collect();
    assert_eq!(columns, [("id", false), ("note", true), ("extra", true)]);
    assert_eq!(child.check_constraints(&db).expect("held").count(), 1);
    assert!(!child.has_primary_key(&db).expect("held"));

    let keyed_child = foreign(&db, "keyed_child");
    assert_eq!(keyed_child.foreign_keys(&db).expect("held").count(), 0);
    assert_eq!(keyed_child.unique_indices(&db).expect("held").count(), 0);
}

#[test]
fn a_foreign_table_inherits_from_several_parents_and_from_a_foreign_table() {
    let db = db(&format!(
        "{PARENT}
         CREATE TABLE coded (code INT CHECK (code <> 0), CHECK (code > 1) NO INHERIT);
         CREATE FOREIGN TABLE both_parents (id INT, note TEXT) INHERITS (parent, coded)
             SERVER warehouse;
         CREATE FOREIGN TABLE remote_parent (a INT) SERVER warehouse;
         CREATE FOREIGN TABLE remote_child (b INT) INHERITS (remote_parent) SERVER warehouse;"
    ));
    let both = foreign(&db, "both_parents");
    let names: Vec<_> = both.columns(&db).expect("held").map(ColumnLike::column_name).collect();
    assert_eq!(names, ["id", "note", "code"]);
    // The `NO INHERIT` check stays with its table.
    assert_eq!(both.check_constraints(&db).expect("held").count(), 2);

    let remote_child = foreign(&db, "remote_child");
    assert_eq!(
        remote_child.inherits_from(&db).expect("held").collect::<Vec<_>>(),
        [foreign(&db, "remote_parent")]
    );
    assert_eq!(remote_child.columns(&db).expect("held").count(), 2);
}

#[test]
fn a_foreign_table_inherits_only_from_a_table_postgresql_lets_it() {
    for (sql, check) in [
        ("CREATE FOREIGN TABLE c () INHERITS (nowhere) SERVER s;", "an absent parent"),
        (
            "CREATE VIEW v AS SELECT 1 AS a; CREATE FOREIGN TABLE c () INHERITS (v) SERVER s;",
            "a view",
        ),
        (
            "CREATE TEMP TABLE t (id INT); CREATE FOREIGN TABLE c () INHERITS (t) SERVER s;",
            "a temporary table",
        ),
        (
            &format!("{PARENT} CREATE FOREIGN TABLE c (id BIGINT) INHERITS (parent) SERVER s;"),
            "a column type conflict",
        ),
    ] {
        assert!(parse(sql).is_err(), "{check} was accepted");
    }
}

#[test]
fn a_parent_change_reaches_its_foreign_child() {
    let inherited =
        format!("{PARENT} CREATE FOREIGN TABLE child () INHERITS (parent) SERVER warehouse;");
    let altered = db(&format!(
        "{inherited}
         ALTER TABLE parent ADD COLUMN added INT;
         ALTER TABLE parent ADD CONSTRAINT small CHECK (id < 100);
         CREATE UNIQUE INDEX parent_note ON parent (note);
         ALTER TABLE parent ENABLE ROW LEVEL SECURITY;"
    ));
    let child = foreign(&altered, "child");
    let names: Vec<_> =
        child.columns(&altered).expect("held").map(ColumnLike::column_name).collect();
    assert_eq!(names, ["id", "note", "added"]);
    assert_eq!(child.check_constraints(&altered).expect("held").count(), 2);
    assert_eq!(child.indices(&altered).expect("held").count(), 0);

    // A read of the parent reaches the child's remote rows, which the base
    // table answer leaves out as `tables()` does.
    let query = sqlparser::parser::Parser::new(&PostgreSqlDialect {})
        .try_with_sql("SELECT * FROM parent")
        .expect("tokenizes")
        .parse_query()
        .expect("parses");
    assert_eq!(query.referenced_tables(&altered).expect("resolves"), [table(&altered, "parent")]);

    assert!(matches!(
        refusal(&format!("{inherited} DROP TABLE parent;")),
        Error::DropTableInheritedFrom { .. }
    ));
    let cascaded = db(&format!("{inherited} DROP TABLE parent CASCADE;"));
    assert_eq!(cascaded.foreign_tables().count(), 0);
    let child_dropped = db(&format!("{inherited} DROP FOREIGN TABLE child;"));
    assert_eq!(
        table(&child_dropped, "parent").inheritors(&child_dropped).expect("held").count(),
        0
    );
}

#[test]
fn drop_schema_counts_and_cascades_to_a_foreign_table() {
    let schema = "CREATE SCHEMA s; CREATE FOREIGN TABLE s.remote (id INT) SERVER warehouse;";
    assert!(matches!(refusal(&format!("{schema} DROP SCHEMA s;")), Error::SchemaNotEmpty { .. }));
    assert_eq!(db(&format!("{schema} DROP SCHEMA s CASCADE;")).foreign_tables().count(), 0);
}

#[test]
fn a_foreign_table_keeps_its_identity_and_its_columns_are_reachable_by_identity() {
    let db = db(&format!(
        "{REMOTE} CREATE TABLE local (id INT); CREATE MATERIALIZED VIEW m AS SELECT 1 AS one;"
    ));
    let remote = foreign(&db, "remote");
    let identity = db.table_identity(remote).expect("held");
    assert_eq!(db.foreign_table_by_identity(identity), Some(remote));
    assert_eq!(db.table_by_identity(identity), None);
    assert_eq!(db.table_id(remote), None);
    let local = db.tables().next().expect("one table");
    assert_eq!(db.foreign_table_by_identity(db.table_identity(local).expect("held")), None);
    // The stored-identity lookup answers for tables alone, whatever else holds
    // the name.
    assert_eq!(db.table_by_stored_identity(None, "remote"), None);
    assert_eq!(db.table_by_stored_identity(None, "m"), None);

    let column = remote.columns(&db).expect("held").next().expect("a column");
    let column_identity = db.column_identity(column).expect("held");
    assert_eq!(db.column_by_identity(column_identity), Some(column));
}

#[test]
fn a_foreign_table_survives_resumed_ingestion() {
    let statements = |sql| Parser::parse_sql(&PostgreSqlDialect {}, sql).expect("parses");
    let ingestor = statements(REMOTE)
        .into_iter()
        .try_fold(
            ParserDBIngestor::<PostgreSqlDialect>::new("catalog".to_owned()),
            ParserDBIngestor::apply_statement,
        )
        .expect("applies");
    let before = ingestor.snapshot();
    assert_eq!(before.foreign_tables().count(), 1);

    let after =
        statements("ALTER TABLE remote ADD COLUMN note TEXT; GRANT SELECT ON remote TO app;")
            .into_iter()
            .try_fold(ingestor, ParserDBIngestor::apply_statement)
            .expect("applies")
            .finish();
    let remote = foreign(&after, "remote");
    assert_eq!(remote.columns(&after).expect("held").count(), 3);
    assert_eq!(remote.grants(&after).expect("held").count(), 1);
    assert_eq!(after.tables().count(), 0);
}

/// The wrapper options of every column of `table`, by column name, each key
/// as PostgreSQL stores it.
fn column_options(
    db: &ParserDB<PostgreSqlDialect>,
    table: &Node<CreateTable, PostgreSqlDialect>,
) -> Vec<(String, Vec<(String, String)>)> {
    table
        .columns(db)
        .expect("held")
        .map(|column| {
            let options = column
                .foreign_options()
                .map(|(key, value)| (key.into_owned(), value.to_owned()))
                .collect();
            (column.column_name().to_owned(), options)
        })
        .collect()
}

fn options(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
    pairs.iter().map(|&(key, value)| (key.to_owned(), value.to_owned())).collect()
}

const OPTIONED: &str = "CREATE FOREIGN TABLE remote (
         id INT OPTIONS (column_name 'remote_id'),
         note TEXT OPTIONS (\"column_name\" 'Body') NOT NULL,
         plain INT
     ) SERVER warehouse;";

#[test]
fn a_foreign_table_column_keeps_its_wrapper_options_through_a_rename() {
    let db = db(&format!(
        "{OPTIONED}
         ALTER TABLE remote RENAME COLUMN id TO ident;
         ALTER TABLE remote ADD COLUMN added INT OPTIONS (COLUMN_NAME 'remote_added');"
    ));
    assert_eq!(
        column_options(&db, foreign(&db, "remote")),
        [
            ("ident".to_owned(), options(&[("column_name", "remote_id")])),
            ("note".to_owned(), options(&[("column_name", "Body")])),
            ("plain".to_owned(), options(&[])),
            ("added".to_owned(), options(&[("column_name", "remote_added")])),
        ]
    );
}

#[test]
fn wrapper_options_stay_with_the_column_that_declares_them() {
    let db = db(&format!(
        "{OPTIONED}
         CREATE TABLE child (extra INT) INHERITS (remote);
         CREATE FOREIGN TABLE remote_child (note TEXT OPTIONS (column_name 'own'))
             INHERITS (remote) SERVER warehouse;
         ALTER TABLE remote ADD COLUMN later INT OPTIONS (column_name 'remote_later');"
    ));
    assert_eq!(
        column_options(&db, table(&db, "child")),
        [
            ("id".to_owned(), options(&[])),
            ("note".to_owned(), options(&[])),
            ("plain".to_owned(), options(&[])),
            ("extra".to_owned(), options(&[])),
            ("later".to_owned(), options(&[])),
        ]
    );
    assert_eq!(
        column_options(&db, foreign(&db, "remote_child")),
        [
            ("id".to_owned(), options(&[])),
            ("note".to_owned(), options(&[("column_name", "own")])),
            ("plain".to_owned(), options(&[])),
            ("later".to_owned(), options(&[])),
        ]
    );
}

#[test]
fn wrapper_options_are_refused_on_a_column_of_an_ordinary_table() {
    assert!(matches!(
        refusal("CREATE TABLE local (id INT OPTIONS (column_name 'x'));"),
        Error::ForeignOptionsOnTableColumn { table_name, column_name }
            if table_name == "local" && column_name == "id"
    ));
    // A foreign child does not make its ordinary parent take them.
    assert!(matches!(
        refusal(
            "CREATE TABLE local (id INT);
             CREATE FOREIGN TABLE remote () INHERITS (local) SERVER warehouse;
             ALTER TABLE local ADD COLUMN c INT OPTIONS (column_name 'x');"
        ),
        Error::ForeignOptionsOnTableColumn { table_name, column_name }
            if table_name == "local" && column_name == "c"
    ));
}

#[test]
fn an_option_list_names_each_folded_key_once() {
    for (sql, column) in [
        (
            "CREATE FOREIGN TABLE h (id INT OPTIONS (column_name 'a', COLUMN_NAME 'b')) SERVER s;",
            Some("id"),
        ),
        (
            "CREATE FOREIGN TABLE h (id INT OPTIONS (\"column_name\" 'a', column_name 'b'))
             SERVER s;",
            Some("id"),
        ),
        (
            "CREATE FOREIGN TABLE h (id INT) SERVER s OPTIONS (TABLE_NAME 'a', table_name 'b');",
            None,
        ),
        (
            "CREATE FOREIGN TABLE h (id INT) SERVER s;
             ALTER TABLE h ADD COLUMN e INT OPTIONS (column_name 'a', column_name 'b');",
            Some("e"),
        ),
    ] {
        let error = refusal(sql);
        let Error::RepeatedForeignOption { table_name, column_name, option_name } = &error else {
            panic!("{sql} was refused with {error:?}");
        };
        assert_eq!(table_name, "h", "{sql}");
        assert_eq!(column_name.as_deref(), column, "{sql}");
        assert_eq!(option_name, column.map_or("table_name", |_| "column_name"), "{sql}");
    }
    // A quoted key keeps its case, so it differs from the folded one.
    db("CREATE FOREIGN TABLE h (id INT OPTIONS (\"Column_Name\" 'a', column_name 'b'))
        SERVER s;");
}

#[test]
fn alter_foreign_table_changes_a_foreign_table_as_alter_table_does() {
    let db = db(&format!(
        "{REMOTE}
         ALTER FOREIGN TABLE remote ADD COLUMN note TEXT;
         ALTER FOREIGN TABLE remote RENAME COLUMN amount TO total;
         ALTER FOREIGN TABLE remote ADD CONSTRAINT positive_id CHECK (id > 0);
         ALTER FOREIGN TABLE remote OWNER TO app;
         ALTER FOREIGN TABLE IF EXISTS missing ADD COLUMN c INT;
         ALTER FOREIGN TABLE remote RENAME TO archive;"
    ));
    let archive = foreign(&db, "archive");
    let columns: Vec<_> =
        archive.columns(&db).expect("held").map(ColumnLike::column_name).collect();
    assert_eq!(columns, ["id", "total", "note"]);
    assert_eq!(archive.check_constraints(&db).expect("held").count(), 2);
    assert_eq!(archive.owner(&db).expect("held"), Some("app"));

    assert!(matches!(
        refusal(&format!("{REMOTE} ALTER FOREIGN TABLE remote ENABLE ROW LEVEL SECURITY;")),
        Error::AlterActionUnsupportedOnRelation { object_kind: ObjectKind::ForeignTable, .. }
    ));
    assert!(matches!(
        refusal("ALTER FOREIGN TABLE missing ADD COLUMN c INT;"),
        Error::AlterTableNotFound { .. }
    ));
}

#[test]
fn alter_foreign_table_refuses_a_relation_of_another_kind() {
    const OTHERS: &str = "CREATE TABLE t (id INT);
         CREATE VIEW v AS SELECT 1 AS x;
         CREATE MATERIALIZED VIEW mv AS SELECT 1 AS x;
         CREATE SEQUENCE s;";
    for (statement, actual) in [
        ("ALTER FOREIGN TABLE t ADD COLUMN c INT;", ObjectKind::Table),
        ("ALTER FOREIGN TABLE IF EXISTS t ADD COLUMN c INT;", ObjectKind::Table),
        ("ALTER FOREIGN TABLE t RENAME TO t2;", ObjectKind::Table),
        ("ALTER FOREIGN TABLE t OWNER TO CURRENT_USER;", ObjectKind::Table),
        ("ALTER FOREIGN TABLE v ADD COLUMN c INT;", ObjectKind::View),
        ("ALTER FOREIGN TABLE mv RENAME TO mv2;", ObjectKind::MaterializedView),
        ("ALTER FOREIGN TABLE s OWNER TO CURRENT_USER;", ObjectKind::Sequence),
    ] {
        let error = refusal(&format!("{OTHERS} {statement}"));
        assert!(
            matches!(
                &error,
                Error::RelationKindMismatch { expected_kind: ObjectKind::ForeignTable, actual_kind, .. }
                    if *actual_kind == actual
            ),
            "{statement} was refused with {error:?}"
        );
    }

    // PostgreSQL renames a column under this spelling as under `ALTER TABLE`,
    // whatever relation holds it.
    let renamed = db(&format!(
        "{OTHERS}
         ALTER FOREIGN TABLE t RENAME COLUMN id TO ident;
         ALTER FOREIGN TABLE v RENAME COLUMN x TO y;
         ALTER FOREIGN TABLE mv RENAME COLUMN x TO y;"
    ));
    let names: Vec<_> = table(&renamed, "t")
        .columns(&renamed)
        .expect("held")
        .map(ColumnLike::column_name)
        .collect();
    assert_eq!(names, ["ident"]);
    let outcome = |spelling: &str, name: &str| {
        parse(&format!(
            "{OTHERS} CREATE INDEX ti ON t (id); {spelling} {name} RENAME COLUMN id TO z;"
        ))
        .map(|_| ())
        .map_err(|error| error.to_string())
    };
    for name in ["ti", "s"] {
        assert_eq!(outcome("ALTER FOREIGN TABLE", name), outcome("ALTER TABLE", name), "{name}");
    }
}

fn source_options(db: &ParserDB<PostgreSqlDialect>, name: &str) -> Vec<(String, String)> {
    foreign(db, name)
        .foreign_source(db)
        .expect("held")
        .expect("a foreign table names a server")
        .options()
        .to_vec()
}

const OPTIONED_SOURCE: &str = "CREATE FOREIGN TABLE remote (id INT) SERVER warehouse OPTIONS (table_name 'r', schema_name 's');";

#[test]
fn alter_foreign_table_options_apply_in_order() {
    let db = db(&format!(
        "{OPTIONED_SOURCE}
         ALTER FOREIGN TABLE remote OPTIONS (fetch_size '10', SET table_name 'r2', DROP schema_name);
         ALTER FOREIGN TABLE remote OPTIONS (ADD batch_size '1', DROP batch_size);
         ALTER FOREIGN TABLE remote OPTIONS (DROP fetch_size, ADD fetch_size '20');
         ALTER TABLE remote OPTIONS (SET FETCH_SIZE '30', SET fetch_size '40', ADD updatable 'false');"
    ));
    assert_eq!(
        source_options(&db, "remote"),
        options(&[("table_name", "r2"), ("fetch_size", "40"), ("updatable", "false")])
    );
}

#[test]
fn alter_foreign_table_options_refuse_what_postgresql_refuses() {
    let refused = |statement: &str| refusal(&format!("{OPTIONED_SOURCE} {statement}"));
    assert!(matches!(
        refused("ALTER FOREIGN TABLE remote OPTIONS (ADD TABLE_NAME 'x');"),
        Error::RepeatedForeignOption { column_name: None, option_name, .. } if option_name == "table_name"
    ));
    for statement in [
        "ALTER FOREIGN TABLE remote OPTIONS (SET fetch_size '1');",
        "ALTER FOREIGN TABLE remote OPTIONS (DROP fetch_size);",
        "ALTER FOREIGN TABLE remote OPTIONS (ADD fetch_size '1', DROP fetch_size, DROP fetch_size);",
    ] {
        let error = refused(statement);
        assert!(
            matches!(
                &error,
                Error::ForeignOptionNotFound { table_name, column_name: None, option_name }
                    if table_name == "remote" && option_name == "fetch_size"
            ),
            "{statement} was refused with {error:?}"
        );
    }
    assert!(matches!(
        refused("CREATE TABLE t (id INT); ALTER TABLE t OPTIONS (ADD a 'b');"),
        Error::AlterActionUnsupportedOnRelation { object_kind: ObjectKind::Table, .. }
    ));
    // A refused list changes nothing, since the statement fails whole.
    assert_eq!(
        source_options(&db(OPTIONED_SOURCE), "remote"),
        options(&[("table_name", "r"), ("schema_name", "s")])
    );
}

#[test]
fn alter_column_options_change_only_the_named_column() {
    let db = db(&format!(
        "{OPTIONED}
         CREATE FOREIGN TABLE remote_child () INHERITS (remote) SERVER warehouse;
         ALTER FOREIGN TABLE remote ALTER COLUMN id OPTIONS (SET column_name 'rid2');
         ALTER FOREIGN TABLE remote ALTER COLUMN plain OPTIONS (ADD column_name 'p');
         ALTER FOREIGN TABLE ONLY remote ALTER COLUMN note OPTIONS (DROP column_name);
         ALTER TABLE remote_child ALTER COLUMN note OPTIONS (column_name 'child_note');"
    ));
    assert_eq!(
        column_options(&db, foreign(&db, "remote")),
        [
            ("id".to_owned(), options(&[("column_name", "rid2")])),
            ("note".to_owned(), options(&[])),
            ("plain".to_owned(), options(&[("column_name", "p")])),
        ]
    );
    assert_eq!(
        column_options(&db, foreign(&db, "remote_child")),
        [
            ("id".to_owned(), options(&[])),
            ("note".to_owned(), options(&[("column_name", "child_note")])),
            ("plain".to_owned(), options(&[])),
        ]
    );
}

#[test]
fn alter_column_options_refuse_what_postgresql_refuses() {
    let refused = |statement: &str| refusal(&format!("{OPTIONED} {statement}"));
    assert!(matches!(
        refused("ALTER FOREIGN TABLE remote ALTER COLUMN plain OPTIONS (SET column_name 'x');"),
        Error::ForeignOptionNotFound { column_name: Some(column), option_name, .. }
            if column == "plain" && option_name == "column_name"
    ));
    assert!(matches!(
        refused(
            "ALTER FOREIGN TABLE remote ALTER COLUMN plain OPTIONS (ADD Column_Name 'a'),
                 ALTER COLUMN plain OPTIONS (ADD \"column_name\" 'b');"
        ),
        Error::RepeatedForeignOption { column_name: Some(column), .. } if column == "plain"
    ));
    assert!(
        refused("ALTER FOREIGN TABLE remote ALTER COLUMN missing OPTIONS (a 'b');")
            .to_string()
            .contains("missing")
    );
    assert!(matches!(
        refused("CREATE TABLE t (id INT); ALTER TABLE t ALTER COLUMN id OPTIONS (ADD a 'b');"),
        Error::AlterActionUnsupportedOnRelation { object_kind: ObjectKind::Table, .. }
    ));
}

const RANGE_ROOT: &str = "CREATE TABLE orders (
         id INT NOT NULL,
         note TEXT DEFAULT 'x',
         CONSTRAINT positive CHECK (id >= 0)
     ) PARTITION BY RANGE (id);";

#[test]
fn a_foreign_table_is_created_as_a_partition() {
    let db = db(&format!(
        "{RANGE_ROOT}
         CREATE FOREIGN TABLE o1 PARTITION OF orders FOR VALUES FROM (0) TO (10)
             SERVER warehouse OPTIONS (table_name 'r1');
         CREATE FOREIGN TABLE o2 PARTITION OF orders (note NOT NULL, CONSTRAINT small CHECK (id < 100))
             FOR VALUES FROM (10) TO (20) SERVER warehouse;
         CREATE FOREIGN TABLE od PARTITION OF orders DEFAULT SERVER warehouse;
         CREATE FOREIGN TABLE IF NOT EXISTS o1 PARTITION OF orders FOR VALUES FROM (90) TO (99)
             SERVER warehouse;"
    ));
    let orders = table(&db, "orders");
    let partitions = [foreign(&db, "o1"), foreign(&db, "o2"), foreign(&db, "od")];
    assert_eq!(orders.partitions(&db).expect("held").collect::<Vec<_>>(), partitions);
    assert_eq!(db.tables().count(), 1);

    let o1 = partitions[0];
    assert!(o1.is_foreign(&db).expect("held"));
    assert_eq!(o1.partition_root(&db).expect("held"), Some(orders));
    let columns: Vec<_> = o1
        .columns(&db)
        .expect("held")
        .map(|column| {
            let default = column.default_expression().map(ToString::to_string);
            (column.column_name(), column.is_nullable(&db).expect("held"), default)
        })
        .collect();
    assert_eq!(columns, [("id", false, None), ("note", true, Some("'x'".to_owned()))]);
    assert_eq!(o1.check_constraints(&db).expect("held").count(), 1);
    assert_eq!(source_options(&db, "o1"), options(&[("table_name", "r1")]));

    let o2 = partitions[1];
    let note = o2.column("note", &db, IdentifierCase::AsWritten).expect("lookup").expect("copied");
    assert!(!note.is_nullable(&db).expect("held"));
    assert_eq!(o2.check_constraints(&db).expect("held").count(), 2);

    // A unique index on the root would reach the foreign partitions.
    assert!(matches!(
        parse(&format!(
            "{RANGE_ROOT}
             CREATE FOREIGN TABLE o1 PARTITION OF orders FOR VALUES FROM (0) TO (10) SERVER s;
             CREATE UNIQUE INDEX orders_id ON orders (id);"
        )),
        Err(Error::UniqueIndexOverForeignPartition { partition_name, .. }) if partition_name == "o1"
    ));
    // The partitions go with the partitioned table.
    let dropped = self::db(&format!(
        "{RANGE_ROOT}
         CREATE FOREIGN TABLE o1 PARTITION OF orders FOR VALUES FROM (0) TO (10) SERVER s;
         DROP TABLE orders;"
    ));
    assert_eq!(dropped.foreign_tables().count(), 0);
}

#[test]
fn a_foreign_partition_is_refused_where_postgresql_refuses_it() {
    for (sql, table_name) in [
        (
            "CREATE TABLE keyed (id INT PRIMARY KEY) PARTITION BY RANGE (id);
             CREATE FOREIGN TABLE f PARTITION OF keyed FOR VALUES FROM (0) TO (10) SERVER s;",
            "keyed",
        ),
        (
            "CREATE TABLE keyed (id INT NOT NULL) PARTITION BY RANGE (id);
             CREATE UNIQUE INDEX keyed_id ON keyed (id);
             CREATE FOREIGN TABLE f PARTITION OF keyed FOR VALUES FROM (0) TO (10) SERVER s;",
            "keyed",
        ),
        (
            "CREATE TABLE keyed (id INT NOT NULL) PARTITION BY RANGE (id);
             CREATE UNIQUE INDEX keyed_id ON keyed (id);
             CREATE TABLE middle PARTITION OF keyed FOR VALUES FROM (0) TO (100)
                 PARTITION BY RANGE (id);
             CREATE FOREIGN TABLE f PARTITION OF middle FOR VALUES FROM (0) TO (10) SERVER s;",
            "middle",
        ),
    ] {
        let error = refusal(sql);
        assert!(
            matches!(
                &error,
                Error::UniqueIndexOverForeignPartition { table_name: refused, partition_name, .. }
                    if refused == table_name && partition_name == "f"
            ),
            "{sql}: {error:?}"
        );
    }

    for (sql, constraint) in [
        (
            "CREATE TABLE target (id INT PRIMARY KEY);
             CREATE TABLE referencing (id INT REFERENCES target (id)) PARTITION BY RANGE (id);
             CREATE FOREIGN TABLE f PARTITION OF referencing FOR VALUES FROM (0) TO (10) SERVER s;",
            KeyConstraint::ForeignKey,
        ),
        (
            &format!(
                "{RANGE_ROOT} CREATE FOREIGN TABLE f PARTITION OF orders (PRIMARY KEY (id))
                     FOR VALUES FROM (0) TO (10) SERVER s;"
            ),
            KeyConstraint::PrimaryKey,
        ),
    ] {
        let error = refusal(sql);
        assert!(
            matches!(
                &error,
                Error::ConstraintUnsupportedOnForeignTable { table_name, constraint: refused }
                    if table_name == "f" && *refused == constraint
            ),
            "{sql}: {error:?}"
        );
    }

    assert!(
        parse("CREATE FOREIGN TABLE f PARTITION OF missing FOR VALUES FROM (0) TO (1) SERVER s;")
            .is_err(),
        "an absent parent was accepted"
    );
}

/// `ALTER FOREIGN TABLE` has no `RENAME CONSTRAINT`, `ATTACH PARTITION` or
/// `DETACH PARTITION` form, so PostgreSQL refuses each as a syntax error
/// whatever the name holds.
#[test]
fn alter_foreign_table_refuses_commands_its_grammar_lacks() {
    let setup =
        "CREATE FOREIGN TABLE remote (id INT, CONSTRAINT positive CHECK (id > 0)) SERVER warehouse;
         CREATE TABLE ranged (id INT) PARTITION BY RANGE (id);
         CREATE TABLE part (id INT);";
    for (command, token) in [
        ("RENAME CONSTRAINT positive TO renamed", "CONSTRAINT"),
        ("rename constraint positive to renamed", "constraint"),
        ("ATTACH PARTITION part FOR VALUES FROM (1) TO (2)", "ATTACH"),
        ("DETACH PARTITION part", "DETACH"),
        ("DETACH PARTITION part CONCURRENTLY", "DETACH"),
    ] {
        for target in ["remote", "ranged", "ONLY remote", "IF EXISTS missing"] {
            let statement = format!("{setup} ALTER FOREIGN TABLE {target} {command};");
            let error = refusal(&statement);
            assert!(
                matches!(&error, Error::ForeignTableCommandUnavailable { written_token, .. }
                    if written_token == token),
                "{statement} got {error:?}"
            );
            let postgres = error.postgres_error().expect("syntax diagnostic");
            assert_eq!(postgres.sqlstate().to_string(), "42601", "{statement}");
            assert_eq!(
                postgres.message(),
                format!("syntax error at or near \"{token}\""),
                "{statement}"
            );
        }
    }
}

#[test]
fn table_metadata_lists_the_tables_without_the_foreign_ones() {
    let mut database = db(&format!("{REMOTE} CREATE TABLE local (id INT);"));
    let listed: Vec<&str> =
        database.tables_metadata().map(|(table, _)| table.table_name()).collect();
    assert_eq!(listed, ["local"]);
    let listed_mutably: Vec<String> =
        database.tables_metadata_mut().map(|(table, _)| table.table_name().to_owned()).collect();
    assert_eq!(listed_mutably, ["local"]);
}
