//! Whether a filter admits only rows the `SELECT` policies of a table admit.
#![allow(clippy::expect_used)]

use core::convert::Infallible;

use sql_traits::{
    prelude::*,
    utils::{Refused, admits},
};
use sqlparser::{ast::Expr, dialect::PostgreSqlDialect, parser::Parser};
use sqlparser_expr_eval::predicate::{Columns, clause_implies};

/// Columns tested by their bare names.
struct BareColumns;

impl Columns for BareColumns {
    type Tested = String;
    type Error = Infallible;

    fn is_set_within(&self, _narrower: &Expr, _wider: &Expr) -> Result<bool, Infallible> {
        Ok(false)
    }

    fn tested(&self, column: &Expr) -> Option<String> {
        match column {
            Expr::Identifier(identifier) => Some(identifier.value.clone()),
            _ => None,
        }
    }

    fn tests(&self, column: &Expr, tested: &Self::Tested) -> bool {
        matches!(column, Expr::Identifier(identifier) if identifier.value == *tested)
    }
}

const TWO_OWNERS: &str = "
    CREATE ROLE reader NOLOGIN;
    CREATE TABLE t (id int PRIMARY KEY, owner int NOT NULL, team int NOT NULL);
    ALTER TABLE t ENABLE ROW LEVEL SECURITY;
    CREATE POLICY first ON t FOR SELECT USING (owner = 1);
    CREATE POLICY second ON t FOR SELECT USING (owner = 2);";

fn expression(sql: &str) -> Expr {
    Parser::new(&PostgreSqlDialect {})
        .try_with_sql(sql)
        .and_then(|mut parser| parser.parse_expr())
        .expect("the expression parses")
}

/// The names of the policies keeping the `SELECT` gates of `t` for `reader`
/// in `schema` from admitting every row `filter` admits, given `readable`,
/// or `None` when they admit them all.
fn refusing(schema: &str, filter: &str, readable: &[&str]) -> Option<Vec<String>> {
    let database = ParserDB::parse(&PostgreSqlDialect {}, schema).expect("schema builds");
    let table = database
        .table_by_target(TargetName::new("t", false), IdentifierCase::AsWritten)
        .expect("unambiguous lookup")
        .expect("the table exists");
    let role = database.role("reader").expect("the role exists");
    let security = table.row_security(RowStatement::Select, role, &database).expect("settled");
    let filter = expression(filter);
    let readable: Vec<Expr> = readable.iter().map(|condition| expression(condition)).collect();
    let readable: Vec<&Expr> = readable.iter().collect();
    let refused = admits(
        security.gates().expect("the role is not exempt"),
        &BareColumns,
        &readable,
        |_| Ok::<_, Infallible>(false),
        |condition| clause_implies(&BareColumns, &filter, condition, &[]),
    )
    .expect("infallible");
    refused.map(|refused| {
        match refused {
            Refused::Restrictive(policy) => vec![policy.name().to_owned()],
            Refused::Permissive(policies) => {
                policies.into_iter().map(|policy| policy.name().to_owned()).collect()
            }
        }
    })
}

#[test]
fn a_filter_within_the_union_of_permissive_policies_is_admitted() {
    assert_eq!(refusing(TWO_OWNERS, "owner IN (1, 2)", &[]), None);
}

#[test]
fn a_filter_reaching_past_the_union_of_permissive_policies_names_them() {
    assert_eq!(
        refusing(TWO_OWNERS, "owner IN (1, 3)", &[]),
        Some(vec!["first".to_owned(), "second".to_owned()]),
    );
}

#[test]
fn a_filter_implying_a_readable_condition_is_admitted() {
    assert_eq!(refusing(TWO_OWNERS, "team = 7", &["team = 7"]), None);
    assert_eq!(
        refusing(TWO_OWNERS, "team = 7", &["team = 8"]),
        Some(vec!["first".to_owned(), "second".to_owned()]),
    );
}

#[test]
fn a_filter_within_the_union_of_policies_and_readable_conditions_is_admitted() {
    assert_eq!(refusing(TWO_OWNERS, "owner = 1 OR team = 7", &["team = 7"]), None);
    assert_eq!(refusing(TWO_OWNERS, "team = 7 OR team = 8", &["team = 7", "team = 8"]), None);
}

#[test]
fn a_filter_with_an_arm_past_policies_and_readable_conditions_is_refused() {
    for filter in ["owner = 1 OR team = 8", "owner = 3 OR team = 7"] {
        assert_eq!(
            refusing(TWO_OWNERS, filter, &["team = 7"]),
            Some(vec!["first".to_owned(), "second".to_owned()]),
            "{filter}",
        );
    }
}

#[test]
fn a_gate_without_permissive_policies_admits_no_readable_condition() {
    let schema = "
        CREATE ROLE reader NOLOGIN;
        CREATE TABLE t (id int PRIMARY KEY, team int NOT NULL);
        ALTER TABLE t ENABLE ROW LEVEL SECURITY;";
    assert_eq!(refusing(schema, "team = 7", &["team = 7", "team = 8"]), Some(Vec::new()));
}
