//! Triggers naming a column in `UPDATE OF` or a table in `FROM` that the
//! database does not hold.

use sql_traits::prelude::*;
use sqlparser::dialect::{GenericDialect, PostgreSqlDialect};

use super::refuses;

const SCHEMA: &str = "CREATE TABLE t (id INT PRIMARY KEY, a INT, b TEXT);
    CREATE TABLE u (id INT PRIMARY KEY);
    CREATE VIEW vw AS SELECT id, a FROM t;
    CREATE FUNCTION f() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RETURN NEW; END $$;
    CREATE TRIGGER held BEFORE INSERT ON t FOR EACH ROW EXECUTE FUNCTION f();";

#[track_caller]
fn refuses_each(statements: &[&str], sqlstate: &str, message: &str) {
    for statement in statements {
        refuses(&format!("{SCHEMA} {statement};"), sqlstate, message);
    }
}

#[track_caller]
fn accepts_each(statements: &[&str]) {
    for statement in statements {
        let parsed = ParserDB::parse(&PostgreSqlDialect {}, &format!("{SCHEMA} {statement};"));
        assert!(parsed.is_ok(), "{statement} is refused with {:?}", parsed.err());
    }
}

#[test]
fn an_update_of_a_missing_column_is_refused() {
    refuses_each(
        &[
            "CREATE TRIGGER x BEFORE UPDATE OF nosuch ON t FOR EACH ROW EXECUTE FUNCTION f()",
            "CREATE TRIGGER x BEFORE UPDATE OF a, nosuch ON t FOR EACH ROW EXECUTE FUNCTION f()",
            "CREATE TRIGGER x BEFORE INSERT OR UPDATE OF nosuch ON t EXECUTE FUNCTION f()",
        ],
        "42703",
        "column \"nosuch\" of relation \"t\" does not exist",
    );
    refuses_each(
        &["CREATE TRIGGER x AFTER UPDATE OF nosuch ON vw FOR EACH STATEMENT EXECUTE FUNCTION f()"],
        "42703",
        "column \"nosuch\" of relation \"vw\" does not exist",
    );
    refuses_each(
        &["CREATE TRIGGER x BEFORE UPDATE OF ctid ON t FOR EACH ROW EXECUTE FUNCTION f()"],
        "42703",
        "column \"ctid\" of relation \"t\" does not exist",
    );
    refuses_each(
        &["CREATE TRIGGER x BEFORE UPDATE OF \"A\" ON t FOR EACH ROW EXECUTE FUNCTION f()"],
        "42703",
        "column \"A\" of relation \"t\" does not exist",
    );
    accepts_each(&[
        "CREATE TRIGGER x BEFORE UPDATE OF A, b ON t FOR EACH ROW EXECUTE FUNCTION f()",
        "CREATE TRIGGER x AFTER UPDATE OF a ON vw FOR EACH STATEMENT EXECUTE FUNCTION f()",
    ]);
}

#[test]
fn an_update_of_a_missing_column_is_refused_after_the_condition_the_function_and_the_name() {
    refuses_each(
        &["CREATE TRIGGER x BEFORE UPDATE OF nosuch ON t FOR EACH ROW WHEN (NEW.other > 0) \
           EXECUTE FUNCTION f()"],
        "42703",
        "column new.other does not exist",
    );
    refuses_each(
        &["CREATE TRIGGER x BEFORE UPDATE OF nosuch ON t FOR EACH ROW EXECUTE FUNCTION missing()"],
        "42883",
        "function missing() does not exist",
    );
    refuses_each(
        &["CREATE TRIGGER held BEFORE UPDATE OF nosuch ON t FOR EACH ROW EXECUTE FUNCTION f()"],
        "42710",
        "trigger \"held\" for relation \"t\" already exists",
    );
}

#[test]
fn a_constraint_trigger_from_a_missing_table_is_refused() {
    refuses_each(
        &[
            "CREATE CONSTRAINT TRIGGER x AFTER INSERT ON t FROM nosuch FOR EACH ROW \
             EXECUTE FUNCTION f()",
            "CREATE CONSTRAINT TRIGGER x AFTER INSERT ON t FROM nosuch FOR EACH ROW \
             WHEN (NEW.other > 0) EXECUTE FUNCTION f()",
            "CREATE CONSTRAINT TRIGGER x AFTER INSERT ON t FROM nosuch FOR EACH ROW \
             EXECUTE FUNCTION missing()",
            "CREATE CONSTRAINT TRIGGER x AFTER UPDATE OF nosuch ON t FROM nosuch FOR EACH ROW \
             EXECUTE FUNCTION f()",
        ],
        "42P01",
        "relation \"nosuch\" does not exist",
    );
    refuses_each(
        &["CREATE CONSTRAINT TRIGGER x AFTER INSERT ON t FROM nosuch.u FOR EACH ROW \
           EXECUTE FUNCTION f()"],
        "3F000",
        "schema \"nosuch\" does not exist",
    );
    accepts_each(&[
        "CREATE CONSTRAINT TRIGGER x AFTER INSERT ON t FROM u FOR EACH ROW EXECUTE FUNCTION f()",
        "CREATE CONSTRAINT TRIGGER x AFTER INSERT ON t FROM vw FOR EACH ROW EXECUTE FUNCTION f()",
        "CREATE CONSTRAINT TRIGGER x AFTER INSERT ON t FROM t_pkey FOR EACH ROW \
         EXECUTE FUNCTION f()",
        "CREATE CONSTRAINT TRIGGER x AFTER INSERT ON t FROM pg_class FOR EACH ROW \
         EXECUTE FUNCTION f()",
    ]);
}

#[test]
fn a_trigger_from_a_missing_table_is_kept_outside_postgresql() {
    let sql = "CREATE TABLE t (id INT PRIMARY KEY);
        CREATE FUNCTION f() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RETURN NEW; END $$;
        CREATE CONSTRAINT TRIGGER x AFTER INSERT ON t FROM nosuch FOR EACH ROW
            EXECUTE FUNCTION f();";
    let parsed = ParserDB::parse(&GenericDialect {}, sql);
    assert!(parsed.is_ok(), "refused with {:?}", parsed.err());
    refuses(sql, "42P01", "relation \"nosuch\" does not exist");
}
