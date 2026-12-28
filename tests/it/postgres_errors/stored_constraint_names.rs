//! Exclusion constraints and domain checks naming a column their table or
//! value does not hold.

use sql_traits::prelude::*;
use sqlparser::dialect::{GenericDialect, PostgreSqlDialect};

use super::refuses;

const SCHEMA: &str = "CREATE TYPE pair AS (x INT, y INT);
    CREATE TABLE t (id INT PRIMARY KEY, a INT, b TEXT, p pair);";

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
fn an_exclusion_of_a_missing_column_is_refused() {
    refuses_each(
        &[
            "CREATE TABLE n (a INT4RANGE, EXCLUDE USING gist (nosuch WITH &&))",
            "CREATE TABLE n (a INT4RANGE, EXCLUDE USING gist (a WITH &&, nosuch WITH &&))",
            "CREATE TABLE n (a INT4RANGE, EXCLUDE USING gist (a WITH &&) INCLUDE (nosuch))",
            "CREATE TABLE n (EXCLUDE (nosuch WITH =)) INHERITS (t)",
            "ALTER TABLE t ADD EXCLUDE USING gist (nosuch WITH =)",
            "ALTER TABLE t ADD EXCLUDE (a WITH =) INCLUDE (nosuch)",
        ],
        "42703",
        "column \"nosuch\" named in key does not exist",
    );
    refuses_each(
        &["CREATE TABLE n (a INT, EXCLUDE (\"A\" WITH =))"],
        "42703",
        "column \"A\" named in key does not exist",
    );
}

#[test]
fn an_exclusion_expression_reading_a_missing_column_is_refused() {
    refuses_each(
        &[
            "CREATE TABLE n (a INT4RANGE, EXCLUDE USING gist (a WITH &&) WHERE (nosuch > 0))",
            "CREATE TABLE n (a INT4RANGE, EXCLUDE USING gist ((lower(nosuch)) WITH =))",
            "CREATE TABLE n (a INT, EXCLUDE ((nosuch) WITH =))",
            "ALTER TABLE t ADD EXCLUDE (id WITH =) WHERE (nosuch > 0)",
            "ALTER TABLE t ADD EXCLUDE ((abs(nosuch)) WITH =)",
        ],
        "42703",
        "column \"nosuch\" does not exist",
    );
    refuses_each(
        &["CREATE TABLE n (a INT, EXCLUDE (a WITH =) WHERE (other.a > 0))"],
        "42P01",
        "missing FROM-clause entry for table \"other\"",
    );
    refuses_each(
        &[
            "CREATE TABLE n (p pair, EXCLUDE (((p).nosuch) WITH =))",
            "ALTER TABLE t ADD EXCLUDE (a WITH =) WHERE ((p).nosuch > 0)",
        ],
        "42703",
        "column \"nosuch\" not found in data type pair",
    );
}

#[test]
fn an_exclusion_names_its_missing_columns_in_the_order_postgresql_does() {
    refuses_each(
        &[
            "CREATE TABLE n (a INT, EXCLUDE (nosuch WITH =) WHERE (gone > 0))",
            "CREATE TABLE n (a INT, EXCLUDE (nosuch WITH =, (gone + 1) WITH =))",
            "CREATE TABLE n (a INT, EXCLUDE (nosuch WITH =), CHECK (gone > 0))",
            "ALTER TABLE t ADD EXCLUDE (a WITH =) INCLUDE (nosuch) WHERE (gone > 0)",
        ],
        "42703",
        "column \"gone\" does not exist",
    );
    refuses_each(
        &[
            "CREATE TABLE n (a INT, EXCLUDE (nosuch WITH =) INCLUDE (gone))",
            "CREATE TABLE n (a INT, EXCLUDE (a WITH =) INCLUDE (gone) WHERE (nosuch > 0))",
            "CREATE TABLE n (a INT, EXCLUDE (a WITH =) INCLUDE (gone), UNIQUE (nosuch))",
            "CREATE TABLE n (a INT, EXCLUDE (nosuch WITH =), UNIQUE (gone))",
        ],
        "42703",
        "column \"gone\" named in key does not exist",
    );
}

#[test]
fn an_exclusion_of_held_columns_is_accepted() {
    accepts_each(&[
        "CREATE TABLE n (a INT, EXCLUDE (A WITH =) INCLUDE (a) WHERE (n.a > 0))",
        "CREATE TABLE n (a INT, EXCLUDE (a WITH =) WHERE (n IS NOT NULL))",
        "CREATE TABLE n (EXCLUDE (a WITH =) INCLUDE (b) WHERE (id > 0)) INHERITS (t)",
        "CREATE TABLE p (id INT, a INT) PARTITION BY LIST (id);
         CREATE TABLE n PARTITION OF p (EXCLUDE (a WITH =) WHERE (id > 0)) FOR VALUES IN (1)",
        "CREATE TABLE n (p pair, EXCLUDE (((p).x) WITH =))",
        "ALTER TABLE t ADD EXCLUDE (a WITH =) INCLUDE (b) WHERE (t.id > 0)",
        "ALTER TABLE t ADD EXCLUDE (c WITH =), ADD COLUMN c INT",
    ]);
}

#[test]
fn a_domain_check_reads_its_value_alone() {
    refuses_each(
        &[
            "CREATE DOMAIN n AS INT CHECK (nosuch > 0)",
            "CREATE DOMAIN n AS INT CHECK (VALUE > 0 AND nosuch > 0)",
            "CREATE DOMAIN n AS INT CHECK (VALUE > 0) CHECK (abs(nosuch) > 0)",
            "CREATE DOMAIN n AS INT CHECK (nosuch > (SELECT 1))",
        ],
        "42703",
        "column \"nosuch\" does not exist",
    );
    refuses_each(
        &["CREATE DOMAIN n AS INT CHECK (\"VALUE\" > 0)"],
        "42703",
        "column \"VALUE\" does not exist",
    );
    refuses_each(
        &["CREATE DOMAIN n AS INT CHECK (t.a > 0)"],
        "42P01",
        "missing FROM-clause entry for table \"t\"",
    );
    refuses_each(
        &["CREATE DOMAIN n AS pair CHECK (VALUE.x > 0)"],
        "42P01",
        "missing FROM-clause entry for table \"value\"",
    );
    refuses_each(
        &["CREATE DOMAIN n AS pair CHECK ((VALUE).nosuch > 0)"],
        "42703",
        "column \"nosuch\" not found in data type pair",
    );
    accepts_each(&[
        "CREATE DOMAIN n AS INT CHECK (value > 0) CHECK (\"value\" < 9 AND VALUE <> 5)",
        "CREATE DOMAIN n AS TEXT CHECK (VALUE <> current_user AND length(VALUE) > 0)",
        "CREATE DOMAIN n AS pair CHECK ((VALUE).x > 0)",
    ]);
}

#[test]
fn missing_constraint_columns_are_kept_outside_postgresql() {
    for sql in [
        "CREATE TABLE n (a INT, EXCLUDE (nosuch WITH =) INCLUDE (gone) WHERE (other > 0));",
        "CREATE TABLE n (a INT); ALTER TABLE n ADD EXCLUDE (nosuch WITH =);",
        "CREATE DOMAIN n AS INT CHECK (nosuch > 0);",
    ] {
        let parsed = ParserDB::parse(&GenericDialect {}, sql);
        assert!(parsed.is_ok(), "{sql} is refused with {:?}", parsed.err());
    }
}
