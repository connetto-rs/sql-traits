//! Whether a filter can be true where the references a caller names read
//! `NULL`.
#![expect(clippy::expect_used, clippy::panic, reason = "a test fails loudly on a broken premise")]

use sql_traits::{errors::LookupError, prelude::*};
use sqlparser::{
    ast::{Expr, SetExpr, Statement},
    dialect::PostgreSqlDialect,
    parser::Parser,
};

/// Whether the `WHERE` of `sql` over `schema` cannot be true where `c.kind`
/// reads `NULL`.
fn rejects_null_kind(schema: &str, sql: &str) -> bool {
    let database = ParserDB::parse(&PostgreSqlDialect {}, schema).expect("the schema parses");
    let Statement::Query(query) =
        Parser::parse_sql(&PostgreSqlDialect {}, sql).expect("the query parses").remove(0)
    else {
        panic!("a query")
    };
    let SetExpr::Select(select) = query.body.as_ref() else { panic!("a SELECT") };
    let filter = select.selection.as_ref().expect("a filter");
    let context =
        ExpressionContext::new(&query, &database, IdentifierCase::Folded).expect("the query types");
    context
        .rejects_null(filter, |reference: &Expr| -> Result<bool, LookupError> {
            Ok(matches!(
                reference,
                Expr::CompoundIdentifier(parts)
                    if matches!(parts.as_slice(), [table, column] if table.value == "c" && column.value == "kind")
            ))
        })
        .expect("the filter reads")
}

/// A `NULL` the table's `NOT NULL` and checks rule out decides the filter as
/// it would on a row holding it.
#[test]
fn stored_guarantees_leave_an_assumed_null_hypothetical() {
    let either = "SELECT c.id FROM resources c JOIN resources p ON c.parent_id = p.id
                  WHERE c.kind = 'folder' OR p.kind = 'folder'";
    let both = "SELECT c.id FROM resources c JOIN resources p ON c.parent_id = p.id
                WHERE c.kind = 'folder' AND p.kind = 'folder'";
    for schema in [
        "CREATE TABLE resources (id INT PRIMARY KEY, kind TEXT, parent_id INT,
           CHECK (kind IS NOT NULL));",
        "CREATE TABLE resources (id INT PRIMARY KEY, parent_id INT,
           kind TEXT NOT NULL CHECK (kind IN ('organization', 'folder')));",
        "CREATE TABLE resources (id INT PRIMARY KEY, kind TEXT NOT NULL, parent_id INT,
           CHECK ((kind = 'organization') = (parent_id IS NULL)));",
    ] {
        assert!(!rejects_null_kind(schema, either), "{schema}");
        assert!(rejects_null_kind(schema, both), "{schema}");
    }
}
