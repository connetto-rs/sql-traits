//! Stored queries naming a relation or a window their own clauses do not
//! define.

use sql_traits::prelude::*;
use sqlparser::dialect::PostgreSqlDialect;

use super::refuses;

const SCHEMA: &str = "CREATE TABLE t (id INT PRIMARY KEY, a INT);
    CREATE TABLE u (id INT PRIMARY KEY, tid INT);";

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
fn a_wildcard_over_a_missing_relation_is_refused() {
    refuses_each(
        &[
            "CREATE VIEW v AS SELECT nosuch.* FROM t",
            "CREATE VIEW v AS SELECT count(nosuch.*) FROM t",
        ],
        "42P01",
        "missing FROM-clause entry for table \"nosuch\"",
    );
    refuses_each(
        &["CREATE VIEW v AS SELECT t.* FROM t AS q"],
        "42P01",
        "invalid reference to FROM-clause entry for table \"t\"",
    );
    accepts_each(&[
        "CREATE VIEW v AS SELECT q.* FROM t AS q",
        "CREATE VIEW v AS SELECT id FROM t WHERE EXISTS (SELECT t.* FROM u)",
    ]);
}

#[test]
fn a_lock_on_a_relation_missing_from_the_from_clause_is_refused() {
    refuses_each(
        &[
            "CREATE VIEW v AS SELECT id FROM t FOR UPDATE OF nosuch",
            "CREATE VIEW v AS (SELECT id FROM t) FOR UPDATE OF nosuch",
            "CREATE VIEW v AS SELECT id FROM t JOIN u USING (id) AS j FOR UPDATE OF nosuch",
            "CREATE VIEW v AS SELECT id FROM (t JOIN u USING (id)) FOR UPDATE OF nosuch",
            "CREATE VIEW v AS SELECT t.id FROM t, (SELECT 1 AS z) AS s FOR UPDATE OF nosuch",
        ],
        "42P01",
        "relation \"nosuch\" in FOR UPDATE clause not found in FROM clause",
    );
    refuses_each(
        &["CREATE VIEW v AS SELECT id FROM t FOR SHARE OF nosuch"],
        "42P01",
        "relation \"nosuch\" in FOR SHARE clause not found in FROM clause",
    );
    refuses_each(
        &["CREATE VIEW v AS SELECT id FROM t AS q FOR UPDATE OF t"],
        "42P01",
        "relation \"t\" in FOR UPDATE clause not found in FROM clause",
    );
    accepts_each(&[
        "CREATE VIEW v AS SELECT id FROM t FOR UPDATE OF t",
        "CREATE VIEW v AS SELECT id FROM t AS q FOR UPDATE OF q",
        "CREATE VIEW v AS SELECT id FROM (t JOIN u USING (id)) AS j FOR UPDATE OF t",
    ]);
}

#[test]
fn a_window_the_query_does_not_define_is_refused() {
    refuses_each(
        &[
            "CREATE VIEW v AS SELECT sum(a) OVER nosuch AS x FROM t",
            "CREATE VIEW v AS SELECT sum(a) OVER (nosuch ORDER BY id) AS x FROM t",
            "CREATE VIEW v AS SELECT sum(a) OVER w AS x FROM t WINDOW w AS (nosuch)",
            "CREATE VIEW v AS SELECT sum(a) OVER w AS x FROM t WINDOW w AS (nosuch), nosuch AS ()",
            "CREATE VIEW v AS SELECT (SELECT sum(tid) OVER nosuch FROM u LIMIT 1) AS x FROM t \
             WINDOW nosuch AS ()",
        ],
        "42704",
        "window \"nosuch\" does not exist",
    );
    accepts_each(&[
        "CREATE VIEW v AS SELECT sum(a) OVER w AS x FROM t WINDOW w AS (ORDER BY id)",
        "CREATE VIEW v AS SELECT sum(a) OVER W AS x FROM t WINDOW z AS (), w AS (z ORDER BY id)",
    ]);
}
