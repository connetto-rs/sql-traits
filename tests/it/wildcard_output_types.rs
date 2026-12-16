//! Integration tests for the types of the outputs of a `SELECT`, wildcard
//! expansions included, and of the fields of a whole row a call passes.
#![expect(
    clippy::expect_used,
    clippy::panic,
    reason = "tests fail by panicking on unexpected outputs"
)]

use sql_traits::{errors::LookupError, prelude::*};
use sqlparser::{
    ast::{
        Expr, FunctionArg, FunctionArgExpr, FunctionArguments, ObjectName, Query, Select,
        SelectItem, SelectItemQualifiedWildcardKind, SetExpr, Statement,
    },
    dialect::{PostgreSqlDialect, SQLiteDialect},
    parser::Parser,
};

use crate::support::{operand_rendering::rendered, query_parsing::query_with};

const SCHEMA: &str = "CREATE TABLE m (id INT, d DOUBLE PRECISION);";

fn database() -> ParserDB<PostgreSqlDialect> {
    ParserDB::<PostgreSqlDialect>::parse(SCHEMA).expect("schema parses")
}

/// Whether `definition` reads a stored column or computes its values.
fn kind<DB: DatabaseLike>(definition: &ColumnDefinition<'_, '_, '_, DB>) -> &'static str {
    match definition {
        ColumnDefinition::Base { .. } => "stored",
        ColumnDefinition::Expression { .. } => "computed",
        _ => "other",
    }
}

/// Renders each output of `select` as its name, whether it is stored or
/// computed, and its type.
fn outputs<DB: DatabaseLike>(
    context: &ExpressionContext<'_, '_, DB>,
    select: &Select,
) -> Vec<String> {
    context
        .select_output_types(select)
        .expect("outputs type")
        .expect("the SELECT is the context's")
        .iter()
        .map(|(output, data_type)| {
            match output {
                QueryOutput::Column { name, definition, .. } => {
                    let (name, _) = name.expect("every output is named");
                    format!("{name} {} {}", kind(definition), rendered(data_type))
                }
                QueryOutput::Unexpanded { .. } => format!("* {}", rendered(data_type)),
            }
        })
        .collect()
}

/// Renders each field of the whole row `qualifier` names as the reference
/// reaching it, whether it is stored or computed, and its type.
fn fields<DB: DatabaseLike>(
    context: &ExpressionContext<'_, '_, DB>,
    qualifier: &ObjectName,
) -> Option<Vec<String>> {
    let fields = context.whole_row_field_types(qualifier).expect("fields type")?;
    Some(
        fields
            .iter()
            .map(|(definition, binding, data_type)| {
                let (relation, _) = binding.relation().expect("a relation's column");
                let (column, _) = binding.exposed().expect("each field is named");
                format!("{relation}.{column} {} {}", kind(definition), rendered(data_type))
            })
            .collect(),
    )
}

fn select_of(body: &SetExpr) -> &Select {
    match body {
        SetExpr::Select(select) => select,
        other => panic!("expected a SELECT, got {other}"),
    }
}

/// The qualifier of the `relation.*` the call `expression` passes first.
fn called_qualifier(expression: &Expr) -> &ObjectName {
    let Expr::Function(function) = expression else { panic!("expected a call, got {expression}") };
    let FunctionArguments::List(arguments) = &function.args else { panic!("expected arguments") };
    let FunctionArg::Unnamed(FunctionArgExpr::QualifiedWildcard(qualifier)) = &arguments.args[0]
    else {
        panic!("expected a whole-row argument")
    };
    qualifier
}

fn projected(select: &Select, item: usize) -> &Expr {
    match &select.projection[item] {
        SelectItem::UnnamedExpr(expression)
        | SelectItem::ExprWithAlias { expr: expression, .. } => expression,
        other => panic!("expected an expression, got {other}"),
    }
}

#[test]
fn distinct_wildcard_types_each_column_it_expands_into() {
    let database = database();
    let query = query_with(&PostgreSqlDialect {}, "SELECT DISTINCT * FROM m");
    let context =
        ExpressionContext::new(&query, &database, IdentifierCase::Folded).expect("context");
    assert_eq!(
        outputs(&context, select_of(&query.body)),
        ["id stored pg_catalog.int4", "d stored pg_catalog.float8"]
    );
}

#[test]
fn wildcard_over_a_subquery_types_its_computed_outputs() {
    let database = database();
    let sql = "SELECT DISTINCT * FROM (SELECT d * 3 AS t, 'x' AS label FROM m) AS s";
    let query = query_with(&PostgreSqlDialect {}, sql);
    let context =
        ExpressionContext::new(&query, &database, IdentifierCase::Folded).expect("context");
    assert_eq!(
        outputs(&context, select_of(&query.body)),
        ["t computed pg_catalog.float8", "label computed pg_catalog.text"]
    );
}

#[test]
fn each_operand_of_a_set_operation_types_its_own_outputs() {
    let database = database();
    let sql = "SELECT DISTINCT * FROM m INTERSECT SELECT id, d * 3 FROM m";
    let query = query_with(&PostgreSqlDialect {}, sql);
    let context =
        ExpressionContext::new(&query, &database, IdentifierCase::Folded).expect("context");
    let SetExpr::SetOperation { left, right, .. } = query.body.as_ref() else {
        panic!("expected a set operation")
    };
    assert_eq!(
        outputs(&context, select_of(left)),
        ["id stored pg_catalog.int4", "d stored pg_catalog.float8"]
    );
    assert_eq!(
        outputs(&context, select_of(right)),
        ["id stored pg_catalog.int4", "?column? computed pg_catalog.float8"]
    );
}

#[test]
fn a_cte_body_types_its_wildcard() {
    let database = database();
    let sql = "WITH c AS (SELECT DISTINCT * FROM m) SELECT id FROM c";
    let query = query_with(&PostgreSqlDialect {}, sql);
    let context =
        ExpressionContext::new(&query, &database, IdentifierCase::Folded).expect("context");
    let cte: &Query = &query.with.as_ref().expect("a WITH").cte_tables[0].query;
    assert_eq!(
        outputs(&context, select_of(&cte.body)),
        ["id stored pg_catalog.int4", "d stored pg_catalog.float8"]
    );
}

#[test]
fn an_unexpanded_wildcard_types_as_unknown() {
    let database = database();
    let sql = "SELECT m.id, * FROM m, generate_series(1, 2) AS g";
    let query = query_with(&PostgreSqlDialect {}, sql);
    let context =
        ExpressionContext::new(&query, &database, IdentifierCase::Folded).expect("context");
    assert_eq!(outputs(&context, select_of(&query.body)), ["id stored pg_catalog.int4", "* ?"]);
}

#[test]
fn a_select_of_another_query_has_no_outputs() {
    let database = database();
    let query = query_with(&PostgreSqlDialect {}, "SELECT * FROM m");
    let other = query_with(&PostgreSqlDialect {}, "SELECT * FROM m");
    let context =
        ExpressionContext::new(&query, &database, IdentifierCase::Folded).expect("context");
    assert!(context.select_output_types(select_of(&other.body)).expect("no typing").is_none());
}

#[test]
fn sqlite_outputs_take_the_affinity_of_their_columns() {
    let database = ParserDB::<SQLiteDialect>::parse("CREATE TABLE m (id INTEGER, d REAL);")
        .expect("schema parses");
    let query = query_with(&SQLiteDialect {}, "SELECT DISTINCT * FROM m");
    let context =
        ExpressionContext::new(&query, &database, IdentifierCase::Folded).expect("context");
    let affinities = context
        .select_output_types(select_of(&query.body))
        .expect("outputs type")
        .expect("the SELECT is the context's")
        .into_iter()
        .map(|(_, data_type)| {
            let OperandType::Sqlite { affinity, .. } = data_type else {
                panic!("expected a SQLite type, got {data_type:?}")
            };
            affinity
        })
        .collect::<Vec<_>>();
    assert_eq!(affinities, [Some(Affinity::Integer), Some(Affinity::Real)]);
}

#[test]
fn a_whole_row_argument_types_each_column_of_its_relation() {
    let database = database();
    let query = query_with(&PostgreSqlDialect {}, "SELECT count(DISTINCT m.*) FROM m");
    let context =
        ExpressionContext::new(&query, &database, IdentifierCase::Folded).expect("context");
    let qualifier = called_qualifier(projected(select_of(&query.body), 0));
    assert_eq!(
        fields(&context, qualifier).expect("m lists its columns"),
        ["m.id stored pg_catalog.int4", "m.d stored pg_catalog.float8"]
    );
}

#[test]
fn a_whole_row_argument_reaches_an_enclosing_query() {
    let database = database();
    let sql = "SELECT (SELECT count(DISTINCT o.*) FROM m AS i) FROM m AS o";
    let query = query_with(&PostgreSqlDialect {}, sql);
    let context =
        ExpressionContext::new(&query, &database, IdentifierCase::Folded).expect("context");
    let Expr::Subquery(nested) = projected(select_of(&query.body), 0) else {
        panic!("expected a scalar subquery")
    };
    let qualifier = called_qualifier(projected(select_of(&nested.body), 0));
    assert_eq!(
        fields(&context, qualifier).expect("o lists its columns"),
        ["o.id stored pg_catalog.int4", "o.d stored pg_catalog.float8"]
    );
}

#[test]
fn a_whole_row_argument_of_a_statement_root_types_its_fields() {
    let database = database();
    let statement = Parser::parse_sql(&PostgreSqlDialect {}, "SELECT count(DISTINCT m.*) FROM m")
        .expect("parses")
        .remove(0);
    let context = ExpressionContext::for_statement(
        &statement,
        &ExpressionScope::Empty,
        &database,
        IdentifierCase::Folded,
    )
    .expect("context");
    let Statement::Query(query) = &statement else { panic!("expected a query") };
    let qualifier = called_qualifier(projected(select_of(&query.body), 0));
    assert_eq!(
        fields(&context, qualifier).expect("m lists its columns"),
        ["m.id stored pg_catalog.int4", "m.d stored pg_catalog.float8"]
    );
}

#[test]
fn a_whole_row_argument_naming_no_relation_has_no_fields() {
    let database = database();
    let query = query_with(&PostgreSqlDialect {}, "SELECT count(DISTINCT x.*) FROM m");
    let context =
        ExpressionContext::new(&query, &database, IdentifierCase::Folded).expect("context");
    let qualifier = called_qualifier(projected(select_of(&query.body), 0));
    assert_eq!(fields(&context, qualifier), None);
}

#[test]
fn a_wildcard_over_a_view_types_its_expression_columns() {
    let database = ParserDB::<PostgreSqlDialect>::parse(
        "CREATE TABLE m (id INT, d DOUBLE PRECISION);
         CREATE VIEW vc AS SELECT id, d * 3 AS y FROM m;",
    )
    .expect("schema parses");
    let query = query_with(&PostgreSqlDialect {}, "SELECT DISTINCT * FROM vc");
    let context =
        ExpressionContext::new(&query, &database, IdentifierCase::Folded).expect("context");
    assert_eq!(
        outputs(&context, select_of(&query.body)),
        ["id stored pg_catalog.int4", "y computed pg_catalog.float8"]
    );
}

#[test]
fn a_whole_row_argument_over_an_opaque_relation_has_no_fields() {
    let database = database();
    let query = query_with(
        &PostgreSqlDialect {},
        "SELECT count(DISTINCT g.*) FROM generate_series(1, 2) AS g",
    );
    let context =
        ExpressionContext::new(&query, &database, IdentifierCase::Folded).expect("context");
    let qualifier = called_qualifier(projected(select_of(&query.body), 0));
    assert_eq!(fields(&context, qualifier), None);
}

#[test]
fn a_select_list_wildcard_qualifier_is_no_whole_row_argument() {
    let database = database();
    let query = query_with(&PostgreSqlDialect {}, "SELECT m.* FROM m");
    let context =
        ExpressionContext::new(&query, &database, IdentifierCase::Folded).expect("context");
    let SelectItem::QualifiedWildcard(SelectItemQualifiedWildcardKind::ObjectName(qualifier), _) =
        &select_of(&query.body).projection[0]
    else {
        panic!("expected a qualified wildcard")
    };
    assert!(matches!(
        context.whole_row_field_types(qualifier),
        Err(LookupError::ExpressionNotInQuery { .. })
    ));
}
