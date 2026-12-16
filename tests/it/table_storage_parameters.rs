//! Tests that a table's storage parameters follow every statement that sets
//! them, as `pg_class.reloptions` reports them.
#![allow(clippy::expect_used, clippy::panic)]

use sql_traits::{errors::Error, prelude::*};
use sqlparser::{
    ast::CreateTable,
    dialect::{GenericDialect, MySqlDialect, PostgreSqlDialect},
};

fn parse(sql: &str) -> Result<ParserDB<PostgreSqlDialect>, Error> {
    ParserDB::<PostgreSqlDialect>::parse(sql)
}

fn db(sql: &str) -> ParserDB<PostgreSqlDialect> {
    parse(sql).unwrap_or_else(|error| panic!("{sql} was refused: {error:?}"))
}

fn table<'db, D: ParserDialect>(db: &'db ParserDB<D>, name: &str) -> &'db Node<CreateTable, D> {
    db.resolve_target_table(TargetName::new(name, false), IdentifierCase::AsWritten)
        .expect("unambiguous lookup")
        .expect("the name resolves")
}

fn parameters_of<D: ParserDialect>(database: &ParserDB<D>, name: &str) -> Vec<(String, String)> {
    table(database, name)
        .storage_parameters()
        .map(|(name, value)| (name.into_owned(), value.into_owned()))
        .collect()
}

fn toast_parameters_of<D: ParserDialect>(
    database: &ParserDB<D>,
    name: &str,
) -> Vec<(String, String)> {
    table(database, name)
        .toast_storage_parameters()
        .map(|(name, value)| (name.into_owned(), value.into_owned()))
        .collect()
}

fn parameters_after(sql: &str, name: &str) -> Vec<(String, String)> {
    parameters_of(&db(sql), name)
}

fn pairs(expected: &[(&str, &str)]) -> Vec<(String, String)> {
    expected.iter().map(|&(name, value)| (name.to_owned(), value.to_owned())).collect()
}

#[test]
fn create_table_writes_parameters_under_their_stored_names() {
    assert_eq!(
        parameters_after(
            "CREATE TABLE staging (id INT) WITH (
                AUTOVACUUM_ENABLED = FALSE,
                FillFactor = 70,
                \"vacuum_truncate\" = 'OFF',
                vacuum_index_cleanup = AUTO,
                autovacuum_vacuum_scale_factor = .5,
                log_autovacuum_min_duration = -1
            );",
            "staging"
        ),
        pairs(&[
            ("autovacuum_enabled", "false"),
            ("fillfactor", "70"),
            ("vacuum_truncate", "OFF"),
            ("vacuum_index_cleanup", "auto"),
            ("autovacuum_vacuum_scale_factor", ".5"),
            ("log_autovacuum_min_duration", "-1"),
        ])
    );
    assert_eq!(
        parameters_after("CREATE TABLE t (id INT) WITH (vacuum_index_cleanup = \"Auto\");", "t"),
        pairs(&[("vacuum_index_cleanup", "Auto")])
    );
    assert_eq!(
        parameters_after("CREATE TABLE t (id INT) WITH (fillfactor = $$70$$);", "t"),
        pairs(&[("fillfactor", "70")])
    );
    assert_eq!(
        parameters_after(
            "CREATE TABLE t (id INT) WITH (vacuum_index_cleanup = E'\\x61uto', vacuum_truncate = U&'o\\0066f');",
            "t"
        ),
        pairs(&[("vacuum_index_cleanup", "auto"), ("vacuum_truncate", "off")])
    );
}

#[test]
fn a_table_without_a_with_clause_has_no_parameters() {
    assert_eq!(parameters_after("CREATE TABLE t (id INT);", "t"), pairs(&[]));
    let mysql = ParserDB::<MySqlDialect>::parse("CREATE TABLE t (id INT) ENGINE = InnoDB;")
        .expect("MySQL table options are accepted");
    assert_eq!(parameters_of(&mysql, "t"), pairs(&[]));
}

#[test]
fn a_parameter_without_a_value_reads_true() {
    let database = db("CREATE TABLE t (id INT) WITH (autovacuum_enabled, fillfactor = 70);
         CREATE TABLE s (id INT) WITH (autovacuum_enabled = false, fillfactor = 70);
         ALTER TABLE s SET (AUTOVACUUM_ENABLED);
         CREATE TABLE r (id INT) WITH (autovacuum_enabled);
         ALTER TABLE r SET (autovacuum_enabled = false);");
    assert_eq!(
        parameters_of(&database, "t"),
        pairs(&[("autovacuum_enabled", "true"), ("fillfactor", "70")])
    );
    assert_eq!(
        parameters_of(&database, "s"),
        pairs(&[("fillfactor", "70"), ("autovacuum_enabled", "true")])
    );
    assert_eq!(parameters_of(&database, "r"), pairs(&[("autovacuum_enabled", "false")]));
    let generic =
        ParserDB::<GenericDialect>::parse("CREATE TABLE t (id INT) WITH (HEAP, fillfactor = 70);")
            .expect("the generic dialect reads HEAP as a bare option");
    assert_eq!(parameters_of(&generic, "t"), pairs(&[("heap", "true"), ("fillfactor", "70")]));
}

#[test]
fn alter_table_reset_removes_the_named_parameters() {
    assert_eq!(
        parameters_after(
            "CREATE TABLE t (id INT) WITH (fillfactor = 70, autovacuum_enabled = false, toast_tuple_target = 256);
             ALTER TABLE t RESET (FILLFACTOR, toast_tuple_target);",
            "t"
        ),
        pairs(&[("autovacuum_enabled", "false")])
    );
    assert_eq!(
        parameters_after(
            "CREATE TABLE t (id INT) WITH (autovacuum_enabled);
             ALTER TABLE t RESET (autovacuum_enabled);",
            "t"
        ),
        pairs(&[])
    );
    assert_eq!(
        parameters_after(
            "CREATE TABLE t (id INT);
             ALTER TABLE t SET (fillfactor = 70), RESET (fillfactor), SET (autovacuum_enabled = true);",
            "t"
        ),
        pairs(&[("autovacuum_enabled", "true")])
    );
}

#[test]
fn alter_table_reset_leaves_parameters_it_does_not_name() {
    assert_eq!(
        parameters_after(
            "CREATE TABLE t (id INT) WITH (autovacuum_enabled = false);
             ALTER TABLE t RESET (fillfactor, nonexistent_param, toast.autovacuum_enabled);
             ALTER TABLE t RESET (\"AUTOVACUUM_ENABLED\");",
            "t"
        ),
        pairs(&[("autovacuum_enabled", "false")])
    );
    assert_eq!(
        parameters_after("CREATE TABLE t (id INT); ALTER TABLE t RESET (fillfactor);", "t"),
        pairs(&[])
    );
}

#[test]
fn a_table_reset_of_every_parameter_renders_without_a_with_clause() {
    let database = db("CREATE TABLE t (id INT) WITH (fillfactor = 70);
         ALTER TABLE t RESET (fillfactor);");
    assert_eq!(table(&database, "t").to_string(), "CREATE TABLE t (id INT)");
}

#[test]
fn alter_table_reset_follows_the_tables_that_take_it() {
    let database = db("CREATE TABLE root (id INT) PARTITION BY RANGE (id);
         ALTER TABLE root RESET (fillfactor);");
    assert_eq!(parameters_of(&database, "root"), pairs(&[]));
    let error =
        parse("ALTER TABLE missing RESET (fillfactor);").expect_err("an absent table is refused");
    assert!(
        matches!(&error, Error::AlterTableNotFound { table_name } if table_name == "missing"),
        "got {error:?}"
    );
    parse("ALTER TABLE IF EXISTS missing RESET (fillfactor);")
        .expect("IF EXISTS skips an absent table");
    let error = ParserDB::<MySqlDialect>::parse(
        "CREATE TABLE t (id INT) ENGINE = InnoDB;
         ALTER TABLE t RESET (fillfactor);",
    )
    .expect_err("the table holds no storage parameters to reset");
    assert!(
        matches!(&error, Error::UnsupportedAlterTableOperation { table_name, operation }
            if table_name == "t" && operation == "RESET (fillfactor)"),
        "got {error:?}"
    );
}

#[test]
fn set_and_reset_keep_table_options_that_name_no_parameter() {
    let database = ParserDB::<GenericDialect>::parse(
        "CREATE TABLE t (id INT) WITH (CLUSTERED COLUMNSTORE INDEX, fillfactor = 70);
         ALTER TABLE t SET (fillfactor = 80);
         CREATE TABLE r (id INT) WITH (CLUSTERED COLUMNSTORE INDEX, fillfactor = 70);
         ALTER TABLE r RESET (fillfactor);",
    )
    .expect("the generic dialect reads a clustered index option");
    assert_eq!(
        table(&database, "t").to_string(),
        "CREATE TABLE t (id INT) WITH (CLUSTERED COLUMNSTORE INDEX, fillfactor = 80)"
    );
    assert_eq!(
        table(&database, "r").to_string(),
        "CREATE TABLE r (id INT) WITH (CLUSTERED COLUMNSTORE INDEX)"
    );
    assert_eq!(parameters_of(&database, "r"), pairs(&[]));
}

#[test]
fn alter_table_set_is_reported_on_a_table_holding_another_dialects_options() {
    let error = ParserDB::<MySqlDialect>::parse(
        "CREATE TABLE t (id INT) ENGINE = InnoDB;
         ALTER TABLE t SET (fillfactor = 70);",
    )
    .expect_err("the parameters have nowhere to go");
    assert!(
        matches!(&error, Error::UnsupportedAlterTableOperation { table_name, operation }
            if table_name == "t" && operation == "SET (fillfactor = 70)"),
        "got {error:?}"
    );
}

#[test]
fn create_table_as_writes_parameters() {
    assert_eq!(
        parameters_after("CREATE TABLE r WITH (fillfactor = 70) AS SELECT 1 AS id;", "r"),
        pairs(&[("fillfactor", "70")])
    );
}

#[test]
fn alter_table_set_replaces_named_parameters_and_appends_the_rest() {
    assert_eq!(
        parameters_after(
            "CREATE TABLE e (id INT) WITH (autovacuum_enabled = false, fillfactor = 70);
             ALTER TABLE e SET (AUTOVACUUM_ENABLED = true, toast_tuple_target = 256);",
            "e"
        ),
        pairs(&[
            ("fillfactor", "70"),
            ("autovacuum_enabled", "true"),
            ("toast_tuple_target", "256")
        ])
    );
    assert_eq!(
        parameters_after(
            "CREATE TABLE s (id INT);
             ALTER TABLE s SET (fillfactor = 70), SET (autovacuum_enabled = false);
             ALTER TABLE ONLY s SET (fillfactor = 80);",
            "s"
        ),
        pairs(&[("autovacuum_enabled", "false"), ("fillfactor", "80")])
    );
}

#[test]
fn a_parameter_is_looked_up_by_its_stored_name() {
    let database = db("CREATE TABLE staging (id INT) WITH (fillfactor = 70);
         ALTER TABLE staging SET (Autovacuum_Enabled = false);");
    let staging = table(&database, "staging");
    assert_eq!(staging.storage_parameter("autovacuum_enabled").as_deref(), Some("false"));
    assert_eq!(staging.storage_parameter("fillfactor").as_deref(), Some("70"));
    assert_eq!(staging.storage_parameter("toast_tuple_target"), None);
    assert_eq!(
        <&Node<CreateTable, PostgreSqlDialect> as TableLike>::storage_parameter(
            &staging,
            "fillfactor"
        )
        .as_deref(),
        Some("70")
    );
}

#[test]
fn a_reference_to_a_table_reports_its_parameters() {
    let database = db(
        "CREATE TABLE staging (id INT) WITH (fillfactor = 70, toast.autovacuum_enabled = false);",
    );
    let staging = table(&database, "staging");
    let through_reference: Vec<_> =
        <&Node<CreateTable, PostgreSqlDialect> as TableLike>::storage_parameters(&staging)
            .collect();
    assert_eq!(through_reference, [("fillfactor".into(), "70".into())]);
    let toast_through_reference: Vec<_> =
        <&Node<CreateTable, PostgreSqlDialect> as TableLike>::toast_storage_parameters(&staging)
            .collect();
    assert_eq!(toast_through_reference, [("autovacuum_enabled".into(), "false".into())]);
}

#[test]
fn parameters_survive_the_statements_that_rebuild_a_table() {
    let database = db("CREATE TABLE staging (id INT) WITH (fillfactor = 70);
         ALTER TABLE staging SET (autovacuum_enabled = false);
         ALTER TABLE staging ADD COLUMN note TEXT;
         ALTER TABLE staging ADD CONSTRAINT positive CHECK (id > 0);
         ALTER TABLE staging SET UNLOGGED;
         ALTER TABLE staging RENAME TO landing;");
    assert_eq!(
        parameters_of(&database, "landing"),
        pairs(&[("fillfactor", "70"), ("autovacuum_enabled", "false")])
    );
}

#[test]
fn a_table_takes_no_parameters_from_the_tables_it_derives_from() {
    let database = db("CREATE TABLE base (id INT) WITH (fillfactor = 70);
         CREATE TABLE copy (LIKE base);
         CREATE TABLE child () INHERITS (base);
         ALTER TABLE base SET (autovacuum_enabled = false);
         CREATE TABLE root (id INT) PARTITION BY RANGE (id);
         CREATE TABLE part PARTITION OF root FOR VALUES FROM (0) TO (10) WITH (fillfactor = 60);");
    assert_eq!(
        parameters_of(&database, "base"),
        pairs(&[("fillfactor", "70"), ("autovacuum_enabled", "false")])
    );
    assert_eq!(parameters_of(&database, "copy"), pairs(&[]));
    assert_eq!(parameters_of(&database, "child"), pairs(&[]));
    assert_eq!(parameters_of(&database, "root"), pairs(&[]));
    assert_eq!(parameters_of(&database, "part"), pairs(&[("fillfactor", "60")]));
}

#[test]
fn alter_table_set_names_a_table_that_exists() {
    let error = parse("ALTER TABLE missing SET (fillfactor = 70);")
        .expect_err("an absent table is refused");
    assert!(
        matches!(&error, Error::AlterTableNotFound { table_name } if table_name == "missing"),
        "got {error:?}"
    );
    parse("ALTER TABLE IF EXISTS missing SET (fillfactor = 70);")
        .expect("IF EXISTS skips an absent table");
}

#[test]
fn a_partitioned_table_takes_no_parameters() {
    let error = parse(
        "CREATE TABLE root (id INT) PARTITION BY RANGE (id);
         ALTER TABLE root SET (fillfactor = 70);",
    )
    .expect_err("PostgreSQL refuses storage parameters on a partitioned table");
    assert!(
        matches!(&error, Error::StorageParametersOnPartitionedTable { table_name } if table_name == "root"),
        "got {error:?}"
    );
}

/// PostgreSQL keeps a `toast.` parameter in the reloptions of the table's TOAST
/// relation, never in the table's own, as measured on PostgreSQL 18.
#[test]
fn toast_parameters_are_kept_apart_from_the_tables_own() {
    let database = db("CREATE TABLE t (id INT, body TEXT) WITH (
             toast.autovacuum_enabled = false,
             autovacuum_enabled = true,
             TOAST.Vacuum_Truncate,
             \"toast\".autovacuum_vacuum_threshold = 256
         );");
    assert_eq!(parameters_of(&database, "t"), pairs(&[("autovacuum_enabled", "true")]));
    assert_eq!(
        toast_parameters_of(&database, "t"),
        pairs(&[
            ("autovacuum_enabled", "false"),
            ("vacuum_truncate", "true"),
            ("autovacuum_vacuum_threshold", "256"),
        ])
    );
    let t = table(&database, "t");
    assert_eq!(t.storage_parameter("autovacuum_enabled").as_deref(), Some("true"));
    assert_eq!(t.toast_storage_parameter("autovacuum_enabled").as_deref(), Some("false"));
    assert_eq!(t.storage_parameter("toast.autovacuum_enabled"), None);
    assert_eq!(t.toast_storage_parameter("fillfactor"), None);
    assert_eq!(
        <&Node<CreateTable, PostgreSqlDialect> as TableLike>::toast_storage_parameter(
            &t,
            "vacuum_truncate"
        )
        .as_deref(),
        Some("true")
    );
}

#[test]
fn alter_table_set_and_reset_name_a_parameter_with_its_namespace() {
    let sql = "CREATE TABLE t (id INT, body TEXT)
             WITH (autovacuum_enabled = false, toast.autovacuum_enabled = false, fillfactor = 70);
         ALTER TABLE t SET (TOAST.AUTOVACUUM_ENABLED = true);";
    let database = db(sql);
    assert_eq!(
        parameters_of(&database, "t"),
        pairs(&[("autovacuum_enabled", "false"), ("fillfactor", "70")])
    );
    assert_eq!(toast_parameters_of(&database, "t"), pairs(&[("autovacuum_enabled", "true")]));

    let reset_toast = db(&format!("{sql} ALTER TABLE t RESET (Toast.autovacuum_enabled);"));
    assert_eq!(
        parameters_of(&reset_toast, "t"),
        pairs(&[("autovacuum_enabled", "false"), ("fillfactor", "70")])
    );
    assert_eq!(toast_parameters_of(&reset_toast, "t"), pairs(&[]));

    let reset_own = db(&format!("{sql} ALTER TABLE t RESET (autovacuum_enabled);"));
    assert_eq!(parameters_of(&reset_own, "t"), pairs(&[("fillfactor", "70")]));
    assert_eq!(toast_parameters_of(&reset_own, "t"), pairs(&[("autovacuum_enabled", "true")]));
}
