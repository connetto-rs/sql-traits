//! Truth of a text comparison read under an assumed one, where either side
//! spells its literal bare, cast or as `CAST`, as `PostgreSQL` prints a
//! stored clause and a hand-written one may not.
#![expect(clippy::unwrap_used, reason = "Tests require parsed fixtures of a known shape.")]

use sql_traits::{errors::Error, prelude::*};
use sqlparser::{ast::Expr, dialect::PostgreSqlDialect, parser::Parser};

fn expression(sql: &str) -> Expr {
    Parser::new(&PostgreSqlDialect {}).try_with_sql(sql).unwrap().parse_expr().unwrap()
}

#[test]
fn every_spelling_of_an_excluded_text_value_decides() -> Result<(), Error> {
    let db = ParserDB::parse(&PostgreSqlDialect {}, "CREATE TABLE t (s text);")?;
    let table = db.table_by_target(TargetName::new("t", false), IdentifierCase::Folded)?.unwrap();
    for (assumed, read) in [
        ("s <> 'v'", "s <> 'v'"),
        ("s <> 'v'::text", "s <> 'v'::text"),
        ("s = 'v'::text", "s = 'v'::text"),
        ("s = 'v'::text", "s = 'v'"),
        ("s <> 'v'::text", "s <> 'v'"),
        ("s <> 'v'", "s <> 'v'::text"),
        ("s <> CAST('v' AS text)", "s <> 'v'"),
        ("s <> 'v'::varchar", "s <> 'v'"),
        ("s <> ALL (ARRAY['v'::text])", "s <> 'v'"),
        ("NOT (s = 'v'::text)", "s <> 'v'"),
        ("s NOT IN ('v')", "s <> 'v'::text"),
    ] {
        let assumed = expression(assumed);
        let assumption = Assumption::Expression { expression: &assumed, outcomes: Outcomes::TRUE };
        let truth =
            table.truth_under(&db, &expression(read), IdentifierCase::Folded, &[assumption])?;
        assert_eq!(truth.outcomes, Outcomes::TRUE, "{assumed} then {read}");
    }
    Ok(())
}
