//! Function bodies, parameter defaults and rules naming a column or a function
//! that does not exist.

use sql_traits::prelude::*;
use sqlparser::dialect::PostgreSqlDialect;

use super::refuses;

const SCHEMA: &str = "CREATE TABLE t (id INT PRIMARY KEY, a INT, b TEXT);
    CREATE TABLE u (id INT PRIMARY KEY, tid INT);
    CREATE VIEW vw AS SELECT id, a FROM t;";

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
fn a_function_body_reading_a_missing_column_is_refused() {
    refuses_each(
        &[
            "CREATE FUNCTION h() RETURNS INT LANGUAGE sql RETURN nosuch",
            "CREATE FUNCTION h(x INT) RETURNS INT LANGUAGE sql RETURN x + nosuch",
            "CREATE FUNCTION h(x INT) RETURNS INT LANGUAGE sql
             RETURN (SELECT nosuch FROM t LIMIT 1)",
            "CREATE FUNCTION h() RETURNS INT LANGUAGE sql BEGIN ATOMIC SELECT nosuch FROM t; END",
            "CREATE FUNCTION h() RETURNS VOID LANGUAGE sql
             BEGIN ATOMIC UPDATE t SET a = nosuch; END",
            "CREATE FUNCTION h() RETURNS VOID LANGUAGE sql
             BEGIN ATOMIC UPDATE t SET a = 1 WHERE nosuch = 1; END",
            "CREATE FUNCTION h() RETURNS VOID LANGUAGE sql
             BEGIN ATOMIC INSERT INTO t (id) VALUES (nosuch); END",
            "CREATE FUNCTION h() RETURNS INT LANGUAGE sql
             BEGIN ATOMIC INSERT INTO t (id) VALUES (1) RETURNING nosuch; END",
            "CREATE FUNCTION h() RETURNS VOID LANGUAGE sql
             BEGIN ATOMIC INSERT INTO t (id) VALUES (1) ON CONFLICT (nosuch) DO NOTHING; END",
            "CREATE FUNCTION h() RETURNS VOID LANGUAGE sql
             BEGIN ATOMIC DELETE FROM t WHERE nosuch = 1; END",
        ],
        "42703",
        "column \"nosuch\" does not exist",
    );
    refuses_each(
        &["CREATE FUNCTION h(OUT o INT) LANGUAGE sql RETURN o"],
        "42703",
        "column \"o\" does not exist",
    );
    refuses_each(
        &["CREATE FUNCTION h(x INT) RETURNS INT LANGUAGE sql RETURN h.nosuch"],
        "42P01",
        "missing FROM-clause entry for table \"h\"",
    );
}

#[test]
fn a_function_body_writing_a_missing_column_is_refused() {
    refuses_each(
        &[
            "CREATE FUNCTION h() RETURNS VOID LANGUAGE sql
             BEGIN ATOMIC UPDATE t SET nosuch = 1; END",
            "CREATE FUNCTION h() RETURNS VOID LANGUAGE sql
             BEGIN ATOMIC UPDATE t SET (a, nosuch) = (1, 2); END",
            "CREATE FUNCTION h() RETURNS VOID LANGUAGE sql
             BEGIN ATOMIC INSERT INTO t (nosuch) VALUES (1); END",
            "CREATE FUNCTION h() RETURNS VOID LANGUAGE sql
             BEGIN ATOMIC INSERT INTO t (id) VALUES (1)
             ON CONFLICT (id) DO UPDATE SET nosuch = 1; END",
            "CREATE FUNCTION h() RETURNS INT LANGUAGE sql
             BEGIN ATOMIC WITH c AS (UPDATE t SET nosuch = 1 RETURNING id) SELECT id FROM c; END",
            "CREATE FUNCTION h() RETURNS VOID LANGUAGE sql
             BEGIN ATOMIC MERGE INTO t USING u ON t.id = u.id
             WHEN MATCHED THEN UPDATE SET nosuch = 1; END",
            "CREATE FUNCTION h() RETURNS VOID LANGUAGE sql
             BEGIN ATOMIC MERGE INTO t USING u ON t.id = u.id
             WHEN NOT MATCHED THEN INSERT (nosuch) VALUES (1); END",
        ],
        "42703",
        "column \"nosuch\" of relation \"t\" does not exist",
    );
}

#[test]
fn a_function_body_calling_a_missing_function_is_refused() {
    refuses_each(
        &[
            "CREATE FUNCTION h() RETURNS INT LANGUAGE sql RETURN nosuch(1)",
            "CREATE FUNCTION h() RETURNS INT LANGUAGE sql BEGIN ATOMIC SELECT nosuch(1); END",
        ],
        "42883",
        "function nosuch(integer) does not exist",
    );
    refuses_each(
        &["CREATE FUNCTION h(x INT) RETURNS BOOLEAN LANGUAGE sql RETURN x @@ 1"],
        "42883",
        "operator does not exist: integer @@ integer",
    );
}

#[test]
fn a_parameter_default_naming_a_missing_column_or_function_is_refused() {
    refuses_each(
        &["CREATE FUNCTION h(x INT DEFAULT nosuch) RETURNS INT LANGUAGE sql AS 'SELECT 1'"],
        "42703",
        "column \"nosuch\" does not exist",
    );
    refuses_each(
        &["CREATE FUNCTION h(y INT, x INT DEFAULT y) RETURNS INT LANGUAGE sql AS 'SELECT 1'"],
        "42703",
        "column \"y\" does not exist",
    );
    refuses_each(
        &["CREATE FUNCTION h(x INT DEFAULT t.a) RETURNS INT LANGUAGE sql AS 'SELECT 1'"],
        "42P01",
        "missing FROM-clause entry for table \"t\"",
    );
    refuses_each(
        &["CREATE FUNCTION h(x INT DEFAULT nosuch(1)) RETURNS INT LANGUAGE sql AS 'SELECT 1'"],
        "42883",
        "function nosuch(integer) does not exist",
    );
}

#[test]
fn a_function_reading_what_exists_is_accepted() {
    accepts_each(&[
        "CREATE FUNCTION h(x INT) RETURNS INT LANGUAGE sql RETURN x + h.x + $1",
        "CREATE FUNCTION h(INOUT o INT) LANGUAGE sql RETURN o",
        "CREATE FUNCTION h(VARIADIC x INT[]) RETURNS INT LANGUAGE sql RETURN x[1]",
        "CREATE FUNCTION h(x INT) RETURNS INT LANGUAGE sql RETURN (SELECT x FROM t LIMIT 1)",
        "CREATE FUNCTION h(x INT) RETURNS INT LANGUAGE sql
         BEGIN ATOMIC UPDATE t SET a = x WHERE id = h.x RETURNING a; END",
        "CREATE FUNCTION h(x INT DEFAULT abs(1)) RETURNS INT LANGUAGE sql AS 'SELECT 1'",
        "CREATE FUNCTION h() RETURNS INT LANGUAGE sql AS 'SELECT nosuch(gone)'",
    ]);
}

#[test]
fn a_rule_reading_a_missing_column_is_refused() {
    refuses_each(
        &[
            "CREATE RULE r AS ON INSERT TO t WHERE NEW.nosuch > 0 DO INSTEAD NOTHING",
            "CREATE RULE r AS ON INSERT TO t DO ALSO INSERT INTO u (id) VALUES (NEW.nosuch)",
            "CREATE RULE r AS ON INSERT TO t DO ALSO INSERT INTO u (id) SELECT NEW.nosuch",
            "CREATE RULE r AS ON INSERT TO vw DO INSTEAD
             INSERT INTO t (id, a) VALUES (NEW.id, NEW.nosuch)",
        ],
        "42703",
        "column new.nosuch does not exist",
    );
    refuses_each(
        &[
            "CREATE RULE r AS ON UPDATE TO t WHERE OLD.nosuch > 0 DO INSTEAD NOTHING",
            "CREATE RULE r AS ON DELETE TO t DO ALSO DELETE FROM u WHERE tid = OLD.nosuch",
            "CREATE RULE r AS ON DELETE TO t DO INSTEAD SELECT OLD.nosuch",
        ],
        "42703",
        "column old.nosuch does not exist",
    );
    refuses_each(
        &[
            "CREATE RULE r AS ON INSERT TO t WHERE nosuch > 0 DO INSTEAD NOTHING",
            "CREATE RULE r AS ON INSERT TO t DO ALSO SELECT nosuch FROM u",
            "CREATE RULE r AS ON INSERT TO t DO ALSO UPDATE u SET tid = 1 WHERE nosuch = 2",
            "CREATE RULE r AS ON DELETE TO t DO INSTEAD
             (DELETE FROM u; DELETE FROM u WHERE nosuch = 1)",
        ],
        "42703",
        "column \"nosuch\" does not exist",
    );
    refuses_each(
        &["CREATE RULE r AS ON INSERT TO t DO ALSO INSERT INTO u (id) VALUES (id)"],
        "42703",
        "column \"id\" does not exist",
    );
}

#[test]
fn a_rule_writing_a_missing_column_is_refused_after_its_condition() {
    refuses_each(
        &[
            "CREATE RULE r AS ON INSERT TO t DO ALSO INSERT INTO u (nosuch) VALUES (1)",
            "CREATE RULE r AS ON UPDATE TO t DO ALSO UPDATE u SET nosuch = 1",
        ],
        "42703",
        "column \"nosuch\" of relation \"u\" does not exist",
    );
    refuses_each(
        &["CREATE RULE r AS ON INSERT TO t WHERE NEW.gone > 0
           DO ALSO INSERT INTO u (nosuch) VALUES (1)"],
        "42703",
        "column new.gone does not exist",
    );
}

#[test]
fn a_rule_reading_what_exists_is_accepted() {
    accepts_each(&[
        "CREATE RULE r AS ON INSERT TO t WHERE a > 0 DO INSTEAD NOTHING",
        "CREATE RULE r AS ON INSERT TO t WHERE NEW IS NULL DO INSTEAD NOTHING",
        "CREATE RULE r AS ON INSERT TO t WHERE NEW.ctid IS NULL DO INSTEAD NOTHING",
        "CREATE RULE r AS ON INSERT TO t DO ALSO INSERT INTO u (id) VALUES (NEW.id)",
        "CREATE RULE r AS ON DELETE TO t DO INSTEAD SELECT old.*",
        "CREATE RULE r AS ON DELETE TO t DO ALSO NOTIFY z",
        "CREATE VIEW pc AS SELECT * FROM pg_class;
         CREATE RULE r AS ON DELETE TO pc DO INSTEAD DELETE FROM t WHERE b = OLD.relname",
        "CREATE RULE r AS ON UPDATE TO t DO ALSO UPDATE u SET tid = NEW.a WHERE u.id = OLD.id",
        "CREATE RULE r AS ON INSERT TO vw DO INSTEAD
         INSERT INTO t (id, a) VALUES (NEW.id, NEW.a) RETURNING t.id, t.a",
    ]);
}

#[test]
fn a_conflict_clause_and_a_written_field_are_read_as_postgresql_reads_them() {
    refuses_each(
        &["CREATE FUNCTION h() RETURNS VOID LANGUAGE sql BEGIN ATOMIC
           INSERT INTO t AS z (id) VALUES (1) ON CONFLICT (id) WHERE nosuch = 1 DO NOTHING; END"],
        "42703",
        "column \"nosuch\" does not exist",
    );
    refuses_each(
        &["CREATE FUNCTION h() RETURNS VOID LANGUAGE sql BEGIN ATOMIC UPDATE t SET t.a = 1; END"],
        "42703",
        "column \"t\" of relation \"t\" does not exist",
    );
    refuses_each(
        &["CREATE FUNCTION h() RETURNS VOID LANGUAGE sql
           BEGIN ATOMIC UPDATE vw SET nosuch = 1; END"],
        "42703",
        "column \"nosuch\" of relation \"vw\" does not exist",
    );
}
