//! The type and the binding each expression node of a query takes, as
//! PostgreSQL 18 derives them.
#![expect(
    clippy::unwrap_used,
    clippy::panic,
    clippy::unreachable,
    reason = "Fixtures must hold the nodes they navigate to."
)]
#![expect(
    clippy::disallowed_methods,
    reason = "test code ships in no binary, so walking the tree directly costs nothing"
)]

use core::{convert::Infallible, ops::ControlFlow};

use sql_traits::{errors::LookupError, prelude::*};
use sqlparser::{
    ast::{
        BinaryOperator, Expr, FunctionArg, FunctionArgExpr, Query, SelectItem, SetExpr, Statement,
        TableFactor, Update, visit_expressions,
    },
    dialect::{OracleDialect, PostgreSqlDialect},
    parser::Parser,
};
use sqlparser_expr_eval::{CoercionStep, Type};

fn query(sql: &str) -> Query {
    match Parser::parse_sql(&PostgreSqlDialect {}, sql).unwrap().remove(0) {
        Statement::Query(query) => *query,
        other => panic!("expected a query, got {other:?}"),
    }
}

/// The expressions a query's outermost `SELECT` projects.
fn projected(query: &Query) -> Vec<&Expr> {
    let SetExpr::Select(select) = query.body.as_ref() else { unreachable!() };
    select
        .projection
        .iter()
        .map(|item| {
            match item {
                SelectItem::UnnamedExpr(expression)
                | SelectItem::ExprWithAlias { expr: expression, .. } => expression,
                other => panic!("expected an expression, got {other:?}"),
            }
        })
        .collect()
}

fn pg(name: &str) -> OperandType<'_> {
    OperandType::Known {
        type_name: TargetName::new(name, false).with_schema("pg_catalog", false),
        typmod: None,
    }
}

#[test]
fn timestamp_precision_above_six_is_reduced() {
    let database = ParserDB::parse(&PostgreSqlDialect {}, "").unwrap();
    let query = query("SELECT CAST('2000-01-01' AS timestamp(7))");
    let context = ExpressionContext::new(&query, &database, IdentifierCase::AsWritten).unwrap();
    assert_eq!(
        context.type_of(projected(&query)[0]).unwrap(),
        OperandType::Known {
            type_name: TargetName::new("timestamp", false).with_schema("pg_catalog", false),
            typmod: Some(6),
        }
    );
}

#[test]
fn numeric_precision_above_one_thousand_has_no_valid_type() {
    let database = ParserDB::parse(&PostgreSqlDialect {}, "").unwrap();
    let query = query("SELECT CAST(1 AS numeric(1001))");
    let context = ExpressionContext::new(&query, &database, IdentifierCase::AsWritten).unwrap();
    assert_eq!(context.type_of(projected(&query)[0]).unwrap(), OperandType::Unknown);
}

#[test]
fn predicates_and_array_access_supply_operator_operand_types() {
    let database = ParserDB::parse(
        &PostgreSqlDialect {},
        "CREATE TABLE t (items integer[], labels varchar(3)[]);",
    )
    .unwrap();
    let query = query(
        "SELECT items IS NULL, items IS NOT NULL, true IS TRUE, true IS NOT TRUE,
                false IS FALSE, false IS NOT FALSE, true IS UNKNOWN, true IS NOT UNKNOWN,
                NOT true, true AND false, true OR false, items[1], items[1][2],
                items[1:2], items[1][1:2], labels[1] FROM t",
    );
    let context = ExpressionContext::new(&query, &database, IdentifierCase::AsWritten).unwrap();
    let expressions = projected(&query);
    for expression in &expressions[..11] {
        assert_eq!(context.type_of(expression).unwrap(), pg("bool"), "{expression}");
    }
    for expression in &expressions[11..13] {
        assert_eq!(context.type_of(expression).unwrap(), pg("int4"), "{expression}");
    }
    for expression in &expressions[13..15] {
        assert_eq!(context.type_of(expression).unwrap(), pg("_int4"), "{expression}");
    }
    assert_eq!(
        context.type_of(expressions[15]).unwrap(),
        OperandType::Known {
            type_name: TargetName::new("varchar", false).with_schema("pg_catalog", false),
            typmod: Some(7),
        }
    );
}

/// Literals, typed strings and casts take the type PostgreSQL 18 reports
/// for them with `pg_typeof`, and a cast its modifier.
#[test]
fn literals_and_casts_take_their_postgres_types() {
    let db = ParserDB::parse(&PostgreSqlDialect {}, "").unwrap();
    let query = query(
        "SELECT 'a', 1, 2147483648, 9223372036854775808, 1.5, 1e3, true, NULL,
                'x'::varchar(5), CAST(1 AS int8), DATE '2024-01-01', ('x'), 'a' COLLATE \"C\",
                X'1F', B'01', N'n', $1, $0, 0x1F, 0o17, 0b101, 1_000, 0xFFFFFFFFF,
                18446744073709551616, 'x'::geometry(Point, 4326), 'x'::nosuchtype[]",
    );
    let context = ExpressionContext::new(&query, &db, IdentifierCase::AsWritten).unwrap();
    let types: Vec<_> =
        projected(&query).into_iter().map(|node| context.type_of(node).unwrap()).collect();
    let varchar5 = OperandType::Known {
        type_name: TargetName::new("varchar", false).with_schema("pg_catalog", false),
        typmod: Some(9),
    };
    assert_eq!(
        types,
        [
            OperandType::UntypedLiteral,
            pg("int4"),
            pg("int8"),
            pg("numeric"),
            pg("numeric"),
            pg("numeric"),
            pg("bool"),
            OperandType::UntypedLiteral,
            varchar5,
            pg("int8"),
            pg("date"),
            OperandType::UntypedLiteral,
            OperandType::UntypedLiteral,
            pg("bit"),
            pg("bit"),
            pg("bpchar"),
            OperandType::UntypedLiteral,
            // PostgreSQL counts parameters from `$1`.
            OperandType::Unknown,
            pg("int4"),
            pg("int4"),
            pg("int4"),
            pg("int4"),
            pg("int8"),
            pg("numeric"),
            // A modifier the model cannot encode, and a type the database
            // cannot name, leave the cast's type unknown.
            OperandType::Unknown,
            OperandType::Unknown,
        ]
    );
}

/// A column reference binds in its own scope, so a table read again in a
/// nested `SELECT` gives the inner reference its own `FROM` item, and takes
/// the column's type and modifier.
#[test]
fn references_bind_and_type_in_their_own_scope() {
    let db = ParserDB::parse(
        &PostgreSqlDialect {},
        "CREATE TABLE paper_shares (paper_id INT, viewer TEXT, weight INT, code VARCHAR(5));",
    )
    .unwrap();
    let query = query(
        "SELECT 1 FROM paper_shares AS s
         WHERE s.weight > (SELECT avg(weight) FROM paper_shares) AND s.code = 'a'",
    );
    let context = ExpressionContext::new(&query, &db, IdentifierCase::AsWritten).unwrap();
    let SetExpr::Select(outer) = query.body.as_ref() else { unreachable!() };
    let Some(Expr::BinaryOp { left: comparison, op: BinaryOperator::And, right: code_test }) =
        &outer.selection
    else {
        unreachable!()
    };
    let Expr::BinaryOp { left: outer_weight, right: subquery, .. } = comparison.as_ref() else {
        unreachable!()
    };
    let Expr::Subquery(subquery) = subquery.as_ref() else { unreachable!() };
    let SetExpr::Select(inner) = subquery.body.as_ref() else { unreachable!() };
    let SelectItem::UnnamedExpr(Expr::Function(avg)) = &inner.projection[0] else { unreachable!() };
    let sqlparser::ast::FunctionArguments::List(arguments) = &avg.args else { unreachable!() };
    let sqlparser::ast::FunctionArg::Unnamed(sqlparser::ast::FunctionArgExpr::Expr(inner_weight)) =
        &arguments.args[0]
    else {
        unreachable!()
    };
    let Expr::BinaryOp { left: code, .. } = code_test.as_ref() else { unreachable!() };

    let (_, outer_binding) = context.reference(outer_weight).unwrap().unwrap();
    let (_, inner_binding) = context.reference(inner_weight).unwrap().unwrap();
    let (outer_entry, inner_entry) =
        (outer_binding.entry().unwrap(), inner_binding.entry().unwrap());
    assert!(core::ptr::eq(outer_entry.factor(), core::ptr::from_ref(&outer.from[0].relation)));
    assert!(core::ptr::eq(inner_entry.factor(), core::ptr::from_ref(&inner.from[0].relation)));
    assert_eq!(context.type_of(outer_weight).unwrap(), pg("int4"));
    assert_eq!(context.type_of(inner_weight).unwrap(), pg("int4"));
    assert_eq!(
        context.type_of(code).unwrap(),
        OperandType::Known {
            type_name: TargetName::new("varchar", false).with_schema("pg_catalog", false),
            typmod: Some(9),
        }
    );
    // A node that is no column reference binds nothing.
    assert!(context.reference(comparison).unwrap().is_none());
}

/// A reference that reaches no column takes no type.
#[test]
fn unresolved_references_take_no_type() {
    let db = ParserDB::parse(&PostgreSqlDialect {}, "CREATE TABLE shares (weight INT);").unwrap();
    let query = query("SELECT nope FROM shares");
    let context = ExpressionContext::new(&query, &db, IdentifierCase::AsWritten).unwrap();
    let [missing] = projected(&query)[..] else { unreachable!() };
    assert_eq!(context.type_of(missing).unwrap(), OperandType::Unknown);
}

/// An output of a derived table takes the type of the expression defining
/// it, and a domain column the domain's type.
#[test]
fn derived_outputs_and_domains_take_their_definition_types() {
    let db = ParserDB::parse(
        &PostgreSqlDialect {},
        "CREATE DOMAIN d3 AS VARCHAR(3); CREATE TABLE t (x d3);",
    )
    .unwrap();
    let derived = query("SELECT d.v FROM (SELECT 'x'::varchar(5) AS v) AS d");
    let context = ExpressionContext::new(&derived, &db, IdentifierCase::AsWritten).unwrap();
    assert_eq!(
        context.type_of(projected(&derived)[0]).unwrap(),
        OperandType::Known {
            type_name: TargetName::new("varchar", false).with_schema("pg_catalog", false),
            typmod: Some(9),
        }
    );

    let domain = query("SELECT x FROM t");
    let context = ExpressionContext::new(&domain, &db, IdentifierCase::AsWritten).unwrap();
    assert_eq!(
        context.type_of(projected(&domain)[0]).unwrap(),
        OperandType::Known {
            type_name: TargetName::new("d3", true).with_schema("public", true),
            typmod: None,
        }
    );
}

/// A scalar subquery takes the type and modifier of its one output column,
/// a wildcard's included, and an untyped literal output takes `text`, as a
/// view over it reports with `format_type`. A subquery of several columns,
/// which PostgreSQL refuses as an expression, and one over a wildcard it
/// cannot enumerate take no type.
#[test]
fn scalar_subqueries_take_their_output_columns_type() {
    let db = ParserDB::parse(
        &PostgreSqlDialect {},
        "CREATE TABLE docs (title VARCHAR(5)); CREATE TABLE pair (a INT, b INT);",
    )
    .unwrap();
    let query = query(
        "SELECT (SELECT title FROM docs), (SELECT * FROM docs), (SELECT title AS t FROM docs),
                (SELECT 'x'), (SELECT NULL),
                (SELECT a, b FROM pair), (SELECT * FROM generate_series(1, 2))",
    );
    let context = ExpressionContext::new(&query, &db, IdentifierCase::AsWritten).unwrap();
    let varchar = OperandType::Known {
        type_name: TargetName::new("varchar", false).with_schema("pg_catalog", false),
        typmod: Some(9),
    };
    let types = projected(&query)
        .into_iter()
        .map(|subquery| context.type_of(subquery).unwrap())
        .collect::<Vec<_>>();
    assert_eq!(
        types,
        [
            varchar.clone(),
            varchar.clone(),
            varchar,
            pg("text"),
            pg("text"),
            OperandType::Unknown,
            OperandType::Unknown
        ]
    );
}

/// A column whose modifier the model cannot encode leaves its type unknown.
#[test]
fn an_unencodable_modifier_leaves_the_type_unknown() {
    let db = ParserDB::parse(&PostgreSqlDialect {}, "CREATE TABLE g (p geometry(Point, 4326));")
        .unwrap();
    let query = query("SELECT p FROM g");
    let context = ExpressionContext::new(&query, &db, IdentifierCase::AsWritten).unwrap();
    assert_eq!(context.type_of(projected(&query)[0]).unwrap(), OperandType::Unknown);
}

/// A node of another query is refused, even one equal to a node of this one.
#[test]
fn a_node_of_another_query_is_refused() {
    let db = ParserDB::parse(&PostgreSqlDialect {}, "").unwrap();
    let held = query("SELECT 1");
    let other = query("SELECT 1");
    let context = ExpressionContext::new(&held, &db, IdentifierCase::AsWritten).unwrap();
    assert!(matches!(
        context.type_of(projected(&other)[0]),
        Err(LookupError::ExpressionNotInQuery { .. })
    ));
    assert!(matches!(
        context.reference(projected(&other)[0]),
        Err(LookupError::ExpressionNotInQuery { .. })
    ));
}

/// A whole row takes the row type of the stored table or view it names, written
/// with or without its schema or under an alias, and none when it names a
/// relation the query builds, even one sharing a stored table's name, or leads
/// with a catalog.
#[test]
fn whole_rows_take_the_row_type_of_their_stored_relation() {
    let db = ParserDB::parse(
        &PostgreSqlDialect {},
        "CREATE SCHEMA s; CREATE TABLE s.u (x TEXT); CREATE TABLE t (x TEXT);
         CREATE VIEW s.v AS SELECT x FROM t; CREATE MATERIALIZED VIEW mv AS SELECT x FROM t;",
    )
    .unwrap();
    let assert_rows = |sql: &str, expected: &[OperandType<'_>]| {
        let query = query(sql);
        let context = ExpressionContext::new(&query, &db, IdentifierCase::AsWritten).unwrap();
        let SetExpr::Select(select) = query.body.as_ref() else { unreachable!() };
        let Some(Expr::IsNull { expr: row, .. }) = &select.selection else { unreachable!() };
        let Expr::Tuple(rows) = row.as_ref() else { unreachable!() };
        let types: Vec<_> = rows.iter().map(|row| context.type_of(row).unwrap()).collect();
        assert_eq!(types, expected, "{sql}");
    };
    let u = OperandType::Known {
        type_name: TargetName::new("u", false).with_schema("s", false),
        typmod: None,
    };
    assert_rows(
        "SELECT 1 FROM s.u WHERE (u, s.u, u.*, s.u.*, elsewhere.s.u.*) IS NULL",
        &[u.clone(), u.clone(), u.clone(), u, OperandType::Unknown],
    );
    assert_rows(
        "SELECT 1 FROM (SELECT 'a' AS x) AS t WHERE (t, t.*) IS NULL",
        &[OperandType::Unknown, OperandType::Unknown],
    );
    let v = OperandType::Known {
        type_name: TargetName::new("v", false).with_schema("s", false),
        typmod: None,
    };
    assert_rows("SELECT 1 FROM s.v WHERE (v, v.*) IS NULL", &[v.clone(), v.clone()]);
    assert_rows("SELECT 1 FROM s.v AS q (a) WHERE (q, q.*) IS NULL", &[v.clone(), v]);
    let mv = OperandType::Known { type_name: TargetName::new("mv", false), typmod: None };
    assert_rows("SELECT 1 FROM mv WHERE (mv, mv.*) IS NULL", &[mv.clone(), mv]);
    assert_rows(
        "SELECT 1 FROM (SELECT x FROM s.v) AS v WHERE (v, v.*) IS NULL",
        &[OperandType::Unknown, OperandType::Unknown],
    );
    assert_rows(
        "SELECT 1 FROM absent WHERE (absent, absent.*) IS NULL",
        &[OperandType::Unknown, OperandType::Unknown],
    );
}

/// A reference binds as its clause binds it: an `ORDER BY` or `DISTINCT ON`
/// name reaches a select-list output first, a `GROUP BY` name the input
/// first, a join condition only the items joined so far, and a whole-row
/// reference binds no column and takes its table's row type.
#[test]
fn references_bind_as_their_clause_binds_them() {
    let db = ParserDB::parse(
        &PostgreSqlDialect {},
        "CREATE TABLE t (x TEXT); CREATE TABLE a (id INT); CREATE TABLE b (id INT);
         CREATE TABLE c (z INT);",
    )
    .unwrap();

    let ordered = query("SELECT 1 AS x FROM t ORDER BY x");
    let context = ExpressionContext::new(&ordered, &db, IdentifierCase::AsWritten).unwrap();
    let key = &ordered.order_by.as_ref().unwrap();
    let sqlparser::ast::OrderByKind::Expressions(keys) = &key.kind else { unreachable!() };
    let (_, binding) = context.reference(&keys[0].expr).unwrap().unwrap();
    assert_eq!(binding.entry(), None);
    assert_eq!(context.type_of(&keys[0].expr).unwrap(), pg("int4"));

    let grouped = query("SELECT length(x) AS x FROM t GROUP BY x");
    let context = ExpressionContext::new(&grouped, &db, IdentifierCase::AsWritten).unwrap();
    let SetExpr::Select(select) = grouped.body.as_ref() else { unreachable!() };
    let sqlparser::ast::GroupByExpr::Expressions(keys, _) = &select.group_by else {
        unreachable!()
    };
    assert_eq!(context.type_of(&keys[0]).unwrap(), pg("text"));

    let distinct = query("SELECT DISTINCT ON (x) 1 AS x FROM t");
    let context = ExpressionContext::new(&distinct, &db, IdentifierCase::AsWritten).unwrap();
    let SetExpr::Select(select) = distinct.body.as_ref() else { unreachable!() };
    let Some(sqlparser::ast::Distinct::On(keys)) = &select.distinct else { unreachable!() };
    assert_eq!(context.reference(&keys[0]).unwrap().unwrap().1.entry(), None);
    assert_eq!(context.type_of(&keys[0]).unwrap(), pg("int4"));

    let whole_row = query("SELECT 1 FROM t WHERE t.* IS NULL");
    let context = ExpressionContext::new(&whole_row, &db, IdentifierCase::AsWritten).unwrap();
    let SetExpr::Select(select) = whole_row.body.as_ref() else { unreachable!() };
    let Some(Expr::IsNull { expr: row, .. }) = &select.selection else { unreachable!() };
    assert!(matches!(row.as_ref(), Expr::QualifiedWildcard(..)));
    assert!(context.reference(row).unwrap().is_none());
    assert_eq!(
        context.type_of(row).unwrap(),
        OperandType::Known { type_name: TargetName::new("t", false), typmod: None }
    );

    let ordered = query("SELECT x FROM t ORDER BY t");
    let context = ExpressionContext::new(&ordered, &db, IdentifierCase::AsWritten).unwrap();
    let key = &ordered.order_by.as_ref().unwrap();
    let sqlparser::ast::OrderByKind::Expressions(keys) = &key.kind else { unreachable!() };
    assert!(context.reference(&keys[0].expr).unwrap().is_none());
    assert_eq!(
        context.type_of(&keys[0].expr).unwrap(),
        OperandType::Known { type_name: TargetName::new("t", false), typmod: None }
    );

    let joined = query("SELECT 1 FROM a JOIN b ON z = 1 CROSS JOIN c");
    let context = ExpressionContext::new(&joined, &db, IdentifierCase::AsWritten).unwrap();
    let SetExpr::Select(select) = joined.body.as_ref() else { unreachable!() };
    let sqlparser::ast::JoinOperator::Join(sqlparser::ast::JoinConstraint::On(Expr::BinaryOp {
        left: z,
        ..
    })) = &select.from[0].joins[0].join_operator
    else {
        unreachable!()
    };
    assert!(context.reference(z).unwrap().is_none());
    assert_eq!(context.type_of(z).unwrap(), OperandType::Unknown);
}

/// A row count binds a column of the enclosing query, in the comma spelling
/// of `LIMIT` too.
#[test]
fn row_counts_bind_columns_of_the_enclosing_query() {
    let db =
        ParserDB::parse(&PostgreSqlDialect {}, "CREATE TABLE a (n INT); CREATE TABLE b (id INT);")
            .unwrap();
    let sql = "SELECT (SELECT id FROM b LIMIT a.n, a.n) FROM a";
    let Statement::Query(comma) =
        Parser::parse_sql(&sqlparser::dialect::MySqlDialect {}, sql).unwrap().remove(0)
    else {
        unreachable!()
    };
    let context = ExpressionContext::new(&comma, &db, IdentifierCase::AsWritten).unwrap();
    let Expr::Subquery(subquery) = projected(&comma)[0] else { unreachable!() };
    let Some(sqlparser::ast::LimitClause::OffsetCommaLimit { offset, limit }) =
        &subquery.limit_clause
    else {
        unreachable!()
    };
    for count in [offset, limit] {
        let Some((ColumnDefinition::Base { column, .. }, binding)) =
            context.reference(count).unwrap()
        else {
            panic!("{count} binds the column of a")
        };
        assert_eq!(column.column_name(), "n");
        assert!(binding.entry().is_some());
    }
}

/// A cell of a `VALUES` list binds a column of the enclosing query, and of
/// its own query's `FROM` only under `LATERAL`.
#[test]
fn values_cells_bind_the_columns_their_list_reaches() {
    let db = ParserDB::parse(&PostgreSqlDialect {}, "CREATE TABLE samples (v INTERVAL);").unwrap();
    for (sql, binds) in [
        ("SELECT (SELECT sum(x) FROM (VALUES (v), (interval '1 mon')) AS s(x)) FROM samples", true),
        ("SELECT x FROM samples, LATERAL (VALUES (v)) AS s(x)", true),
        ("SELECT x FROM samples, (VALUES (v)) AS s(x)", false),
    ] {
        let statement = Parser::parse_sql(&PostgreSqlDialect {}, sql).unwrap().remove(0);
        let context = ExpressionContext::for_statement(
            &statement,
            &ExpressionScope::Empty,
            &db,
            IdentifierCase::AsWritten,
        )
        .unwrap();
        let mut found = None;
        let ControlFlow::<Infallible>::Continue(()) = visit_expressions(&statement, |expression| {
            if matches!(expression, Expr::Identifier(name) if name.value == "v") {
                found = Some(context.reference(expression).unwrap().map(|(definition, _)| {
                    let ColumnDefinition::Base { table, column, .. } = definition else {
                        panic!("{sql}: v binds no base column")
                    };
                    (table.table_name().to_owned(), column.column_name().to_owned())
                }));
            }
            ControlFlow::Continue(())
        });
        let expected = binds.then(|| ("samples".to_owned(), "v".to_owned()));
        assert_eq!(found, Some(expected), "{sql}");
    }
}

const OPERANDS: &str = "CREATE TABLE t (i INT4, s INT2, v VARCHAR(5), n NUMERIC(6, 2), a INT4[]);";

/// The operator names each node applies, in order, `None` for a node whose
/// applications the context does not derive.
fn applied<DB: DatabaseLike>(
    context: &ExpressionContext<'_, '_, DB>,
    nodes: &[&Expr],
) -> Vec<Option<Vec<String>>> {
    nodes
        .iter()
        .map(|node| {
            context.operators(node).unwrap().map(|applications| {
                applications.iter().map(|application| application.name().to_string()).collect()
            })
        })
        .collect()
}

/// An operator node takes the result type of the operator PostgreSQL 18
/// selects for it, as a view over the same expressions reports.
#[test]
fn operators_take_the_selected_operators_result_type() {
    let db = ParserDB::parse(&PostgreSqlDialect {}, OPERANDS).unwrap();
    let query = query(
        "SELECT i > 1.5, n + 1, v || 'x', a || 5, i = s, -i, +1, v NOT LIKE 'a%', v ILIKE 'a',
                v IS DISTINCT FROM 'x', v IS NOT DISTINCT FROM 'x', i OPERATOR(pg_catalog.+) 1
         FROM t",
    );
    let context = ExpressionContext::new(&query, &db, IdentifierCase::AsWritten).unwrap();
    let nodes = projected(&query);
    let types: Vec<_> = nodes.iter().map(|node| context.type_of(node).unwrap()).collect();
    let Expr::BinaryOp { left: array, .. } = nodes[3] else { unreachable!() };
    let int4_array = context.type_of(array).unwrap();
    assert_eq!(
        types,
        [
            pg("bool"),
            pg("numeric"),
            pg("text"),
            int4_array,
            pg("bool"),
            pg("int4"),
            pg("int4"),
            pg("bool"),
            pg("bool"),
            pg("bool"),
            pg("bool"),
            pg("int4"),
        ]
    );
    let names = |names: &[&str]| Some(names.iter().map(ToString::to_string).collect());
    assert_eq!(
        applied(&context, &nodes),
        [
            names(&[">"]),
            names(&["+"]),
            names(&["||"]),
            names(&["||"]),
            names(&["="]),
            names(&["-"]),
            names(&["+"]),
            names(&["!~~"]),
            names(&["~~*"]),
            names(&["="]),
            names(&["="]),
            names(&["pg_catalog.+"]),
        ]
    );

    // `i > 1.5` converts `i` to `numeric` by a cast function.
    let Expr::BinaryOp { left: i, right: literal, .. } = nodes[0] else { unreachable!() };
    let applications = context.operators(nodes[0]).unwrap().unwrap();
    assert!(applications[0].left().is_some_and(|left| core::ptr::eq(left, i.as_ref())));
    assert!(
        matches!(applications[0].right(), Operand::Node(right) if core::ptr::eq(*right, literal.as_ref()))
    );
    let OperatorResolution::Selected(greater) = applications[0].resolution() else {
        unreachable!()
    };
    assert!(matches!(
        greater.left().map(OperandEvidence::conversion),
        Some([CoercionStep::Function(_)])
    ));
    assert_eq!(greater.result_type().map(TargetName::name), Some("bool"));

    // The prefix `-` over a column applies to that column alone.
    let applications = context.operators(nodes[5]).unwrap().unwrap();
    assert!(applications[0].left().is_none());
}

/// A `-` over a numeric literal folds into the constant, as PostgreSQL's
/// grammar does, so it selects no operator and the sign decides the type.
#[test]
fn negated_numeric_literals_fold_into_constants() {
    let db = ParserDB::parse(&PostgreSqlDialect {}, "").unwrap();
    let query = query(
        "SELECT -2147483648, -(2147483648), - -1, -9223372036854775808, -1.5, -0x80000000,
                -2147483649",
    );
    let context = ExpressionContext::new(&query, &db, IdentifierCase::AsWritten).unwrap();
    let nodes = projected(&query);
    let types: Vec<_> = nodes.iter().map(|node| context.type_of(node).unwrap()).collect();
    assert_eq!(
        types,
        [pg("int4"), pg("int4"), pg("int4"), pg("int8"), pg("numeric"), pg("int4"), pg("int8"),]
    );
    assert!(
        applied(&context, &nodes).iter().all(|names| names.as_ref().is_some_and(Vec::is_empty))
    );
}

/// `NULLIF` applies `=` and takes its first operand's type as `=` converts
/// it, keeping the operand's modifier only when nothing converts it.
#[test]
fn nullif_takes_its_first_operand_as_equality_converts_it() {
    let db = ParserDB::parse(&PostgreSqlDialect {}, OPERANDS).unwrap();
    let query = query("SELECT NULLIF(i, 1.5), NULLIF(v, 'x'), NULLIF(n, 1), NULLIF(s, 1) FROM t");
    let context = ExpressionContext::new(&query, &db, IdentifierCase::AsWritten).unwrap();
    let nodes = projected(&query);
    let types: Vec<_> = nodes.iter().map(|node| context.type_of(node).unwrap()).collect();
    let numeric_6_2 = OperandType::Known {
        type_name: TargetName::new("numeric", false).with_schema("pg_catalog", false),
        typmod: Some((6 << 16 | 2) + 4),
    };
    assert_eq!(types, [pg("numeric"), pg("text"), numeric_6_2, pg("int2")]);
    let equals = Some(Vec::from(["=".to_owned()]));
    assert_eq!(applied(&context, &nodes), [equals.clone(), equals.clone(), equals.clone(), equals]);
}

/// A SQL value function takes the type PostgreSQL 18's grammar fixes for it,
/// whatever function a schema defines under its name, and the precision it
/// writes as its modifier, cut to 6 as `CREATE TABLE ... AS` reports it. A
/// spelling the grammar refuses takes no type, and a quoted or qualified one
/// is the call it writes.
#[test]
fn sql_value_functions_take_their_fixed_types() {
    let db = ParserDB::parse(
        &PostgreSqlDialect {},
        "CREATE FUNCTION public.current_date() RETURNS INT4 LANGUAGE sql AS 'SELECT 1';",
    )
    .unwrap();
    let query = query(
        "SELECT CURRENT_DATE, current_time, CURRENT_TIMESTAMP, LOCALTIME, LOCALTIMESTAMP,
                CURRENT_USER, CURRENT_ROLE, SESSION_USER, USER, CURRENT_CATALOG,
                CURRENT_TIMESTAMP(3), LOCALTIMESTAMP(9), CURRENT_TIME(0x1), LOCALTIME(0),
                current_date(), CURRENT_DATE(3), CURRENT_TIMESTAMP(1.5),
                CURRENT_TIMESTAMP(2147483648), LOCALTIME(1, 2), LOCALTIME(ALL 1), LOCALTIME('1'),
                \"current_date\"(), public.current_date()",
    );
    let context = ExpressionContext::new(&query, &db, IdentifierCase::Folded).unwrap();
    let types: Vec<_> =
        projected(&query).into_iter().map(|node| context.type_of(node).unwrap()).collect();
    let precise = |name, precision| {
        OperandType::Known {
            type_name: TargetName::new(name, false).with_schema("pg_catalog", false),
            typmod: Some(precision),
        }
    };
    assert_eq!(
        types,
        [
            pg("date"),
            pg("timetz"),
            pg("timestamptz"),
            pg("time"),
            pg("timestamp"),
            pg("name"),
            pg("name"),
            pg("name"),
            pg("name"),
            pg("name"),
            precise("timestamptz", 3),
            precise("timestamp", 6),
            precise("timetz", 1),
            precise("time", 0),
            OperandType::Unknown,
            OperandType::Unknown,
            OperandType::Unknown,
            OperandType::Unknown,
            OperandType::Unknown,
            OperandType::Unknown,
            OperandType::Unknown,
            pg("int4"),
            pg("int4"),
        ]
    );
}

/// A comparison with a SQL value function selects the operator its fixed
/// type reaches, as PostgreSQL 18 stores it in a view.
#[test]
fn comparisons_with_sql_value_functions_select_their_operator() {
    let db = ParserDB::parse(
        &PostgreSqlDialect {},
        "CREATE TABLE m (ts TIMESTAMP, tz TIMESTAMPTZ, day DATE);",
    )
    .unwrap();
    let query =
        query("SELECT ts = CURRENT_DATE, tz IN (LOCALTIMESTAMP), day = CURRENT_DATE FROM m");
    let context = ExpressionContext::new(&query, &db, IdentifierCase::Folded).unwrap();
    let operands: Vec<_> = projected(&query)
        .into_iter()
        .map(|node| {
            let applications = context.operators(node).unwrap().unwrap();
            let [application] = applications.as_slice() else { unreachable!() };
            let OperatorResolution::Selected(selected) = application.resolution() else {
                panic!("`{node}` selects no operator")
            };
            let left = selected.left().map(|left| left.target().name().to_owned());
            (left, selected.right().target().name().to_owned())
        })
        .collect();
    let pair = |left: &str, right: &str| (Some(left.to_owned()), right.to_owned());
    assert_eq!(
        operands,
        [pair("timestamp", "date"), pair("timestamptz", "timestamp"), pair("date", "date")]
    );
}

/// `x AT TIME ZONE zone` takes the result of the `pg_catalog.timezone(zone,
/// x)` overload it calls, as PostgreSQL 18's `pg_typeof` reports it, a
/// `time` and a `date` reaching theirs through an implicit cast, an untyped
/// literal reading as `timestamptz`, and an `int4` operand reaching none.
#[test]
fn at_time_zone_takes_the_type_of_the_timezone_overload_it_calls() {
    let db = ParserDB::parse(
        &PostgreSqlDialect {},
        "CREATE TABLE events (id INT, at TIMESTAMPTZ, local_at TIMESTAMP, day DATE,
                              clock TIME, clocktz TIMETZ);",
    )
    .unwrap();
    let query = query(
        "SELECT at AT TIME ZONE 'UTC', local_at AT TIME ZONE 'UTC', clock AT TIME ZONE 'UTC',
                clocktz AT TIME ZONE INTERVAL '2 hours', now() AT TIME ZONE 'UTC',
                date_trunc('day', now()) AT TIME ZONE 'UTC', day AT TIME ZONE 'UTC',
                '2026-01-01' AT TIME ZONE 'UTC', id AT TIME ZONE 'UTC'
         FROM events",
    );
    let context = ExpressionContext::new(&query, &db, IdentifierCase::Folded).unwrap();
    let types: Vec<_> =
        projected(&query).into_iter().map(|node| context.type_of(node).unwrap()).collect();
    assert_eq!(
        types,
        [
            pg("timestamp"),
            pg("timestamptz"),
            pg("timetz"),
            pg("timetz"),
            pg("timestamp"),
            pg("timestamp"),
            pg("timestamp"),
            pg("timestamp"),
            OperandType::Unknown,
        ]
    );
}

/// `x AT TIME ZONE zone` is the call `pg_catalog.timezone(zone, x)`, each
/// argument converted to the parameter it passes, and a comparison with it
/// selects the operator its result type reaches.
#[test]
fn at_time_zone_calls_timezone_over_the_zone_and_the_value() {
    let db = ParserDB::parse(
        &PostgreSqlDialect {},
        "CREATE TABLE events (local_at TIMESTAMP, day DATE);",
    )
    .unwrap();
    let query = query(
        "SELECT day AT TIME ZONE 'UTC', local_at = date_trunc('day', now()) AT TIME ZONE 'UTC'
         FROM events",
    );
    let context = ExpressionContext::new(&query, &db, IdentifierCase::Folded).unwrap();
    let [shifted, comparison] = projected(&query)[..] else { unreachable!() };
    let Some(call) = context.call(shifted).unwrap() else {
        panic!("`{shifted}` calls no function")
    };
    assert_eq!(call.name(), &TargetName::new("timezone", false).with_schema("pg_catalog", false));
    let Expr::AtTimeZone { timestamp, time_zone } = shifted else { unreachable!() };
    assert!(matches!(
        call.arguments(),
        [zone, value] if core::ptr::eq(*zone, time_zone.as_ref())
            && core::ptr::eq(*value, timestamp.as_ref())
    ));
    let CallResolution::Selected(selected) = call.resolution() else {
        panic!("`{shifted}` selects no function")
    };
    let parameters: Vec<_> = selected
        .arguments()
        .iter()
        .map(|argument| argument.evidence().target().name().to_owned())
        .collect();
    assert_eq!(parameters, ["text", "timestamptz"]);
    let applications = context.operators(comparison).unwrap().unwrap();
    let [equals] = applications.as_slice() else { unreachable!() };
    let OperatorResolution::Selected(equals) = equals.resolution() else {
        panic!("`{comparison}` selects no operator")
    };
    assert_eq!(equals.left().map(|left| left.target().name()), Some("timestamp"));
    assert_eq!(equals.right().target().name(), "timestamp");
}

/// The forms whose operators a later slice derives answer `None`, never an
/// empty list that would claim they apply none.
#[test]
fn forms_not_yet_derived_answer_none() {
    let db = ParserDB::parse(&PostgreSqlDialect {}, OPERANDS).unwrap();
    let query = query(
        "SELECT i IN (SELECT i, s FROM t), i = ANY (SELECT * FROM t),
                i IN (SELECT * FROM generate_series(1, 2) AS g, t),
                (1, 2) BETWEEN (0, 0) AND (3, 3), (1, 2) IN ((1, 2), (3, 4)),
                v LIKE ANY (ARRAY['a']) ESCAPE '!', v ILIKE ANY (ARRAY['a']) ESCAPE '!',
                1 OPERATOR(a.b.+) 1, 5 !, nullif(x => i, 1)
         FROM t",
    );
    let context = ExpressionContext::new(&query, &db, IdentifierCase::AsWritten).unwrap();
    let nodes = projected(&query);
    assert!(applied(&context, &nodes).iter().all(Option::is_none));
    for node in &nodes {
        assert_eq!(context.type_of(node).unwrap(), OperandType::Unknown, "{node}");
    }
}

/// Oracle's `LIKEC`, `LIKE2` and `LIKE4` apply no PostgreSQL operator, while
/// `LIKE` parsed in the same dialect still applies `~~`.
#[test]
fn oracle_like_kinds_answer_none() {
    let db = ParserDB::parse(&PostgreSqlDialect {}, OPERANDS).unwrap();
    let Statement::Query(query) = Parser::parse_sql(
        &OracleDialect {},
        "SELECT v LIKEC 'a', v LIKE2 'a', v NOT LIKE4 'a', v LIKE 'a' FROM t",
    )
    .unwrap()
    .remove(0) else {
        panic!("expected a query")
    };
    let context = ExpressionContext::new(&query, &db, IdentifierCase::AsWritten).unwrap();
    let nodes = projected(&query);
    assert_eq!(applied(&context, &nodes), [None, None, None, Some(Vec::from(["~~".to_owned()]))]);
    for node in &nodes[..3] {
        assert_eq!(context.type_of(node).unwrap(), OperandType::Unknown, "{node}");
    }
}

/// A comparison of two row constructors applies its operator to each pair
/// of fields and returns `bool`, and rows of different widths apply nothing.
#[test]
fn row_comparisons_apply_their_operator_per_field() {
    let db = ParserDB::parse(&PostgreSqlDialect {}, OPERANDS).unwrap();
    let query = query(
        "SELECT (i, v) = (1, 'x'), ROW(i, s) < ROW(2, 3), ROW(i) <> ROW(n), (i, v) = (1, a),
                (i, s) = (1, 2, 3)
         FROM t",
    );
    let context = ExpressionContext::new(&query, &db, IdentifierCase::AsWritten).unwrap();
    let nodes = projected(&query);
    assert_eq!(
        described(&context, &nodes),
        [
            some(&["= 1", "= 'x'"]),
            some(&["< 2", "< 3"]),
            some(&["<> n"]),
            some(&["= 1", "= a"]),
            None,
        ]
    );
    let types: Vec<_> = nodes.iter().map(|node| context.type_of(node).unwrap()).collect();
    assert_eq!(
        types,
        [pg("bool"), pg("bool"), pg("bool"), OperandType::Unknown, OperandType::Unknown]
    );
}

/// `AND`, `OR` and `NOT` apply no operator and take `bool` when each operand
/// converts to it under `COERCION_ASSIGNMENT`.
#[test]
fn boolean_connectives_take_bool_over_boolean_operands() {
    let db = ParserDB::parse(&PostgreSqlDialect {}, OPERANDS).unwrap();
    let query = query(
        "SELECT i > 0 AND i < 9, i > 0 OR 'true', NOT true, NOT ((i, s) = (1, 2) AND v = 'x'),
                i AND true, NOT i, true OR (i, v) = (1, a)
         FROM t",
    );
    let context = ExpressionContext::new(&query, &db, IdentifierCase::AsWritten).unwrap();
    let nodes = projected(&query);
    assert!(applied(&context, &nodes).iter().all(Option::is_none));
    let types: Vec<_> = nodes.iter().map(|node| context.type_of(node).unwrap()).collect();
    assert_eq!(
        types,
        [
            pg("bool"),
            pg("bool"),
            pg("bool"),
            pg("bool"),
            OperandType::Unknown,
            OperandType::Unknown,
            OperandType::Unknown,
        ]
    );
}

/// A subquery comparison applies its operator once per output column of
/// the subquery, to the field of the tested row constructor or the tested
/// value it meets, and returns `bool`.
#[test]
fn subquery_comparisons_apply_their_operator_per_output_column() {
    let db = ParserDB::parse(&PostgreSqlDialect {}, OPERANDS).unwrap();
    let query = query(
        "SELECT i IN (SELECT s FROM t), (i, v) NOT IN (SELECT s, 'x' FROM t),
                ROW(i, v) = ANY (SELECT i, v FROM t), i < ALL ((SELECT n FROM t)),
                v LIKE ANY (SELECT v FROM t)
         FROM t",
    );
    let context = ExpressionContext::new(&query, &db, IdentifierCase::AsWritten).unwrap();
    let nodes = projected(&query);
    assert_eq!(
        described(&context, &nodes),
        [
            some(&["= (SELECT s FROM t)[0]"]),
            some(&["= (SELECT s, 'x' FROM t)[0]", "= (SELECT s, 'x' FROM t)[1]"]),
            some(&["= (SELECT i, v FROM t)[0]", "= (SELECT i, v FROM t)[1]"]),
            some(&["< (SELECT n FROM t)[0]"]),
            some(&["~~ (SELECT v FROM t)[0]"]),
        ]
    );
    let operands = |node: &Expr| {
        let applications = context.operators(node).unwrap().unwrap();
        applications
            .iter()
            .map(|application| {
                let OperatorResolution::Selected(selected) = application.resolution() else {
                    panic!("{node}")
                };
                let left = selected.left().map(|left| left.target().name().to_owned());
                (left.unwrap(), selected.right().target().name().to_owned())
            })
            .collect::<Vec<_>>()
    };
    assert_eq!(operands(nodes[0]), [("int4".to_owned(), "int2".to_owned())]);
    // The untyped literal output resolves to `text`, which `varchar` meets.
    assert_eq!(
        operands(nodes[1]),
        [("int4".to_owned(), "int2".to_owned()), ("text".to_owned(), "text".to_owned())]
    );
    assert_eq!(operands(nodes[3]), [("numeric".to_owned(), "numeric".to_owned())]);
    assert!(nodes.iter().all(|node| context.type_of(node).unwrap() == pg("bool")));
}

/// Every operator symbol PostgreSQL's dialect writes is looked up by that
/// symbol, prefix and binary alike, and `OPERATOR(op)` by the name inside.
#[test]
fn operators_are_looked_up_by_the_symbol_written() {
    let db = ParserDB::parse(&PostgreSqlDialect {}, "").unwrap();
    let binary = [
        "+", "-", "*", "/", "%", "||", ">", "<", ">=", "<=", "=", "<>", "<=>", "|", "&", "^", "#",
        "<<", ">>", "&&", "~", "~*", "!~", "!~*", "~~", "~~*", "!~~", "!~~*", "^@", "->", "->>",
        "#>", "#>>", "@@", "@>", "<@", "#-", "@?", "?", "?&", "?|", "##", "<->", "&<", "&>", "<<|",
        "|>>", "&<|", "|&>", "<^", ">^", "?#", "?-", "?-|", "?||", "@", "~=", "%%",
    ];
    let prefix = ["-", "+", "~", "@", "|/", "||/", "!!", "@-@", "@@", "#", "?-", "?|"];
    let sql = binary
        .iter()
        .map(|symbol| format!("1 {symbol} 1"))
        .chain(prefix.iter().map(|symbol| format!("{symbol} x")))
        .chain([String::from("1 OPERATOR(+) 1")])
        .collect::<Vec<_>>();
    let query = query(&format!("SELECT {}", sql.join(", ")));
    let context = ExpressionContext::new(&query, &db, IdentifierCase::AsWritten).unwrap();
    let written: Vec<_> = binary
        .iter()
        .chain(&prefix)
        .chain(&["+"])
        .map(|symbol| Some(vec![(*symbol).to_owned()]))
        .collect();
    assert_eq!(applied(&context, &projected(&query)), written);
}

/// An operator no overload takes leaves its node untyped, and the node still
/// reports the operator it applies.
#[test]
fn unresolved_operators_leave_their_nodes_untyped() {
    let db = ParserDB::parse(&PostgreSqlDialect {}, OPERANDS).unwrap();
    let query = query("SELECT -true, v IS DISTINCT FROM a, NULLIF(v, a) FROM t");
    let context = ExpressionContext::new(&query, &db, IdentifierCase::AsWritten).unwrap();
    for node in projected(&query) {
        assert_eq!(context.type_of(node).unwrap(), OperandType::Unknown, "{node}");
        let applications = context.operators(node).unwrap().unwrap();
        assert!(matches!(applications[0].resolution(), OperatorResolution::NotFound), "{node}");
    }
}

/// The type an operand takes in a selected application, followed by the
/// steps converting it there, `unresolved` for an application selecting
/// nothing.
fn operand_steps<DB: DatabaseLike>(
    database: &DB,
    application: &OperatorApplication<'_, '_, DB>,
) -> String {
    let OperatorResolution::Selected(selected) = application.resolution() else {
        return "unresolved".to_owned();
    };
    let spelled = |evidence: &OperandEvidence<'_, DB>| {
        let steps: Vec<String> = evidence
            .conversion()
            .iter()
            .map(|step| {
                match step {
                    CoercionStep::LiteralInput { type_name } => {
                        match type_name {
                            Type::Builtin(builtin) => format!("literal {}", builtin.catalog_name()),
                            Type::Catalog(handle) => {
                                handle.type_name(database).map_or_else(
                                    || format!("literal {handle:?}"),
                                    |name| format!("literal {}", name.name()),
                                )
                            }
                        }
                    }
                    CoercionStep::Function(_) => "function".to_owned(),
                    CoercionStep::Relabel(_) => "relabel".to_owned(),
                    other => format!("{other:?}"),
                }
            })
            .collect();
        if steps.is_empty() {
            evidence.target().name().to_owned()
        } else {
            format!("{} by {}", evidence.target().name(), steps.join(", "))
        }
    };
    let left = selected.left().map_or_else(String::new, |left| format!("{} ", spelled(left)));
    format!("{left}{} {}", application.name(), spelled(selected.right()))
}

/// A simple `CASE` applies `=` to its operand and each `WHEN` value, in the
/// order PostgreSQL 18 builds them, an untyped literal operand read as `text`
/// first, while a searched `CASE` applies none the context derives.
#[test]
fn simple_case_compares_its_operand_with_each_value() {
    let db =
        ParserDB::parse(&PostgreSqlDialect {}, "CREATE TABLE t (a INT4, b INT8, s TEXT);").unwrap();
    let query = query(
        "SELECT CASE a WHEN b THEN 1 END, CASE a WHEN 1.5 THEN 1 END,
                CASE s WHEN 'x' THEN 1 WHEN 'y' THEN 2 END, CASE a WHEN b THEN 1 WHEN 2 THEN 2 END,
                CASE 'a' WHEN 'b' THEN 1 END, CASE 'a' WHEN 1 THEN 1 END, CASE WHEN a = 1 THEN 1 END
         FROM t",
    );
    let context = ExpressionContext::new(&query, &db, IdentifierCase::AsWritten).unwrap();
    let nodes = projected(&query);
    assert_eq!(
        described(&context, &nodes),
        [
            some(&["= b"]),
            some(&["= 1.5"]),
            some(&["= 'x'", "= 'y'"]),
            some(&["= b", "= 2"]),
            some(&["= 'b'"]),
            some(&["= 1"]),
            None,
        ]
    );
    let evidence: Vec<Vec<String>> = nodes[..6]
        .iter()
        .map(|node| {
            let Expr::Case { operand: Some(operand), .. } = node else { unreachable!() };
            let applications = context.operators(node).unwrap().unwrap();
            applications
                .iter()
                .map(|application| {
                    assert!(
                        application
                            .left()
                            .is_some_and(|left| core::ptr::eq(left, operand.as_ref()))
                    );
                    operand_steps(&db, application)
                })
                .collect()
        })
        .collect();
    assert_eq!(
        evidence,
        [
            Vec::from(["int4 = int8"]),
            Vec::from(["numeric by function = numeric"]),
            Vec::from(["text = text by literal text", "text = text by literal text"]),
            Vec::from(["int4 = int8", "int4 = int4"]),
            Vec::from(["text by literal text = text by literal text"]),
            // No `=` takes `text` and `int4`, as PostgreSQL 18 refuses it.
            Vec::from(["unresolved"]),
        ]
    );
}

/// A parenthesized node applies what its content applies, and a column
/// reference or a `COLLATE` applies no operator of its own.
#[test]
fn parentheses_answer_for_their_content() {
    let db = ParserDB::parse(&PostgreSqlDialect {}, OPERANDS).unwrap();
    let query = query("SELECT (i > 1), i, v COLLATE \"C\" FROM t");
    let context = ExpressionContext::new(&query, &db, IdentifierCase::AsWritten).unwrap();
    let nodes = projected(&query);
    let greater = Some(Vec::from([">".to_owned()]));
    assert_eq!(applied(&context, &nodes), [greater, Some(Vec::new()), Some(Vec::new())]);
}

/// `IS [NOT] DISTINCT FROM` an undecorated `NULL`, parenthesized or not, is a
/// null test on the other operand, which applies no `=` even for a type that
/// has none, while a typed `NULL` still compares through `=`.
#[test]
fn distinct_from_a_bare_null_applies_no_operator() {
    let db = ParserDB::parse(&PostgreSqlDialect {}, "CREATE TABLE t (i INT4, x XML);").unwrap();
    let query = query(
        "SELECT NULL IS DISTINCT FROM i, i IS NOT DISTINCT FROM (NULL), NULL IS DISTINCT FROM NULL,
                x IS DISTINCT FROM NULL, (1, 2) IS DISTINCT FROM NULL, i IS DISTINCT FROM NULL::int4
         FROM t",
    );
    let context = ExpressionContext::new(&query, &db, IdentifierCase::AsWritten).unwrap();
    let nodes = projected(&query);
    assert!(nodes.iter().all(|node| context.type_of(node).unwrap() == pg("bool")));
    let none = Some(Vec::new());
    assert_eq!(
        applied(&context, &nodes),
        [none.clone(), none.clone(), none.clone(), none.clone(), none, Some(vec!["=".to_owned()])]
    );
}

const LISTS: &str =
    "CREATE TABLE t (i INT4, j INT4, v VARCHAR(5), a INT4[]); CREATE TABLE u (k INT4);";

/// Each application a node holds, as its operator name and where its right
/// operand comes from, `None` for a node whose applications the context does
/// not derive.
fn described<DB: DatabaseLike>(
    context: &ExpressionContext<'_, '_, DB>,
    nodes: &[&Expr],
) -> Vec<Option<Vec<String>>> {
    let array = |source: &ArraySource<'_>| {
        match source {
            ArraySource::Node(node) => node.to_string(),
            ArraySource::Built(nodes) => {
                format!(
                    "[{}]",
                    nodes.iter().map(ToString::to_string).collect::<Vec<_>>().join(", ")
                )
            }
        }
    };
    nodes
        .iter()
        .map(|node| {
            context.operators(node).unwrap().map(|applications| {
                applications
                    .iter()
                    .map(|application| {
                        let right = match application.right() {
                            Operand::Node(node) => node.to_string(),
                            Operand::Any(source) => format!("ANY {}", array(source)),
                            Operand::All(source) => format!("ALL {}", array(source)),
                            Operand::Output { query, column } => format!("({query})[{column}]"),
                            Operand::Call(call) => {
                                let arguments: Vec<_> =
                                    call.arguments().iter().map(ToString::to_string).collect();
                                format!("{}({})", call.name(), arguments.join(", "))
                            }
                        };
                        format!("{} {right}", application.name())
                    })
                    .collect()
            })
        })
        .collect()
}

/// What [`described`] answers for a node holding `applications`.
#[expect(
    clippy::unnecessary_wraps,
    reason = "It spells an expected `described` answer, which is an `Option`."
)]
fn some(applications: &[&str]) -> Option<Vec<String>> {
    Some(applications.iter().map(ToString::to_string).collect())
}

/// An `IN` list compares against one array built from its elements that hold
/// no column reference of its own query level, converted to their common
/// type, and against each other element apart, as PostgreSQL 18 stores it.
/// Elements with no common type all stay apart, and an untyped element
/// leaves the collapse, and so the list, undecided.
#[test]
fn in_lists_collapse_the_elements_free_of_their_own_columns() {
    let db = ParserDB::parse(&PostgreSqlDialect {}, LISTS).unwrap();
    let query = query(
        "SELECT i IN (1, 2, 3), i IN (1, j, 2), i IN (1, j), i IN (1, i + 1, 2), i NOT IN (1, 2),
                i IN (1, 2.5), v IN ('a', 'b'), (SELECT u.k IN (1, t.j, 2) FROM u),
                i IN (1, (SELECT j)::int4, 2), i IN (1, (SELECT u.k FROM u)::int4, 2),
                i IN (1, 2, 'a'::text), i IN (1, (SELECT u.k FROM u), 2)
         FROM t",
    );
    let context = ExpressionContext::new(&query, &db, IdentifierCase::AsWritten).unwrap();
    let mut nodes = projected(&query);
    let Expr::Subquery(inner) = nodes[7] else { unreachable!() };
    nodes[7] = projected(inner)[0];
    assert_eq!(
        described(&context, &nodes),
        [
            some(&["= ANY [1, 2, 3]"]),
            some(&["= ANY [1, 2]", "= j"]),
            some(&["= 1", "= j"]),
            some(&["= ANY [1, 2]", "= i + 1"]),
            some(&["<> ALL [1, 2]"]),
            some(&["= ANY [1, 2.5]"]),
            some(&["= ANY ['a', 'b']"]),
            some(&["= ANY [1, t.j, 2]"]),
            some(&["= ANY [1, 2]", "= (SELECT j)::INT4"]),
            some(&["= ANY [1, (SELECT u.k FROM u)::INT4, 2]"]),
            some(&["= 1", "= 2", "= 'a'::TEXT"]),
            some(&["= ANY [1, (SELECT u.k FROM u), 2]"]),
        ]
    );
    let types: Vec<_> = nodes.iter().map(|node| context.type_of(node).unwrap()).collect();
    assert!(types[..10].iter().chain(&types[11..]).all(|operand| *operand == pg("bool")));
    // No `=` takes `int4` and `text`.
    assert_eq!(types[10], OperandType::Unknown);

    // `i IN (1, 2.5)` compares `numeric` with `numeric`, converting `i`.
    let applications = context.operators(nodes[5]).unwrap().unwrap();
    let OperatorResolution::Selected(equals) = applications[0].resolution() else { unreachable!() };
    assert_eq!(equals.left().map(|left| left.target().name()), Some("numeric"));
    assert_eq!(equals.right().target().name(), "numeric");

    // An element of unknown type leaves the list undecided.
    let unknown = self::query("SELECT i IN (1, no_such_function(), 2) FROM t");
    let context = ExpressionContext::new(&unknown, &db, IdentifierCase::AsWritten).unwrap();
    assert_eq!(described(&context, &projected(&unknown)), [None]);
}

/// An `IN` list in a function argument inside an aliased parenthesized join
/// keeps apart an element reading an item before the join, which sits at the
/// same query level, as PostgreSQL 18 stores it.
#[test]
fn in_lists_inside_an_aliased_join_keep_their_own_level_apart() {
    let db = ParserDB::parse(&PostgreSqlDialect {}, LISTS).unwrap();
    let query = query(
        "SELECT 1 FROM t AS o,
             (u CROSS JOIN LATERAL generate_series(1, CASE WHEN o.i IN (1, o.j, 2) THEN 3 END) AS g)
                 AS w",
    );
    let context = ExpressionContext::new(&query, &db, IdentifierCase::AsWritten).unwrap();
    let SetExpr::Select(select) = query.body.as_ref() else { unreachable!() };
    let TableFactor::NestedJoin { table_with_joins, .. } = &select.from[1].relation else {
        unreachable!()
    };
    let TableFactor::Function { args, .. } = &table_with_joins.joins[0].relation else {
        unreachable!()
    };
    let FunctionArg::Unnamed(FunctionArgExpr::Expr(Expr::Case { conditions, .. })) = &args[1]
    else {
        unreachable!()
    };
    assert_eq!(
        described(&context, &[&conditions[0].condition]),
        [some(&["= ANY [1, 2]", "= o.j"])]
    );
}

/// An `IN` list in a `RETURNING` list keeps apart an element reading the
/// target bare or through `old`, both of the statement's own query level, as
/// PostgreSQL 18 stores it.
#[test]
fn in_lists_in_returning_keep_the_target_and_its_old_row_apart() {
    let db = ParserDB::parse(&PostgreSqlDialect {}, LISTS).unwrap();
    let query = query(
        "WITH m AS (UPDATE t SET j = 1 RETURNING i IN (1, j, 2), i IN (1, old.j, 2)) SELECT 1",
    );
    let context = ExpressionContext::new(&query, &db, IdentifierCase::AsWritten).unwrap();
    let SetExpr::Update(Statement::Update(Update { returning, .. })) =
        query.with.as_ref().unwrap().cte_tables[0].query.body.as_ref()
    else {
        unreachable!()
    };
    let nodes: Vec<&Expr> = returning
        .as_ref()
        .unwrap()
        .iter()
        .map(|item| {
            let SelectItem::UnnamedExpr(expression) = item else { unreachable!() };
            expression
        })
        .collect();
    assert_eq!(
        described(&context, &nodes),
        [some(&["= ANY [1, 2]", "= j"]), some(&["= ANY [1, 2]", "= old.j"])]
    );
}

/// `BETWEEN` applies `>=` and `<=`, and `NOT BETWEEN` `<` and `>`, each
/// against its bound.
#[test]
fn between_compares_with_each_bound() {
    let db = ParserDB::parse(&PostgreSqlDialect {}, LISTS).unwrap();
    let query = query("SELECT i BETWEEN 1 AND 2.5, i NOT BETWEEN 1 AND 2 FROM t");
    let context = ExpressionContext::new(&query, &db, IdentifierCase::AsWritten).unwrap();
    let nodes = projected(&query);
    assert_eq!(described(&context, &nodes), [some(&[">= 1", "<= 2.5"]), some(&["< 1", "> 2"])]);
    assert!(nodes.iter().all(|node| context.type_of(node).unwrap() == pg("bool")));
}

/// `op ANY`, `op SOME` and `op ALL` over an array, and `[NOT] [I]LIKE ANY`,
/// compare with each element, an untyped literal reading as the operator's
/// array type, and a non-array right side takes no type.
#[test]
fn quantified_comparisons_compare_with_each_element() {
    let db = ParserDB::parse(&PostgreSqlDialect {}, LISTS).unwrap();
    let query = query(
        "SELECT i = ANY (a), i = SOME (a), i < ALL (a), i = ANY ('{1,2}'),
                v LIKE ANY ('{a%,b%}'::text[]), v NOT ILIKE ANY ('{a}'), i = ANY (j)
         FROM t",
    );
    let context = ExpressionContext::new(&query, &db, IdentifierCase::AsWritten).unwrap();
    let nodes = projected(&query);
    assert_eq!(
        described(&context, &nodes),
        [
            some(&["= ANY a"]),
            some(&["= ANY a"]),
            some(&["< ALL a"]),
            some(&["= ANY '{1,2}'"]),
            some(&["~~ ANY ('{a%,b%}'::TEXT[])"]),
            some(&["!~~* ANY ('{a}')"]),
            some(&["= ANY j"]),
        ]
    );
    let types: Vec<_> = nodes.iter().map(|node| context.type_of(node).unwrap()).collect();
    assert!(types[..6].iter().all(|operand| *operand == pg("bool")));
    assert_eq!(types[6], OperandType::Unknown);
    let applications = context.operators(nodes[3]).unwrap().unwrap();
    let OperatorResolution::Selected(equals) = applications[0].resolution() else { unreachable!() };
    assert_eq!(equals.right().target().name(), "int4");
}

/// The array an `IN` list builds takes `text` when every value is an
/// untyped literal, and a domain's base type when a domain meets other
/// types, and `=` then compares `text` with `text`.
#[test]
fn in_list_arrays_take_the_common_type_of_their_values() {
    let db = ParserDB::parse(
        &PostgreSqlDialect {},
        "CREATE DOMAIN d3 AS VARCHAR(3); CREATE TABLE t (x d3);",
    )
    .unwrap();
    let query = query("SELECT 'x' IN ('a', 'b'), x IN ('a', 'b') FROM t");
    let context = ExpressionContext::new(&query, &db, IdentifierCase::AsWritten).unwrap();
    let nodes = projected(&query);
    let built = some(&["= ANY ['a', 'b']"]);
    assert_eq!(described(&context, &nodes), [built.clone(), built]);
    for node in nodes {
        assert_eq!(context.type_of(node).unwrap(), pg("bool"));
        let applications = context.operators(node).unwrap().unwrap();
        let OperatorResolution::Selected(equals) = applications[0].resolution() else {
            unreachable!()
        };
        assert_eq!(equals.right().target().name(), "text");
    }
}

/// Elements free of the list's own columns stay apart when their common
/// type has no array type, as `pg_node_tree` has none in PostgreSQL 18.
#[test]
fn in_lists_without_an_array_type_compare_each_element_apart() {
    let db = ParserDB::parse(
        &PostgreSqlDialect {},
        "CREATE TABLE t (x pg_node_tree, y pg_node_tree); CREATE TABLE u (z pg_node_tree);",
    )
    .unwrap();
    let query = query("SELECT (SELECT u.z IN (t.x, t.y) FROM u) FROM t");
    let context = ExpressionContext::new(&query, &db, IdentifierCase::AsWritten).unwrap();
    let Expr::Subquery(inner) = projected(&query)[0] else { unreachable!() };
    let nodes = projected(inner);
    assert_eq!(described(&context, &nodes), [some(&["= t.x", "= t.y"])]);
}

/// An element whose reference binds nothing, or names a whole row, leaves
/// the list undecided.
#[test]
fn in_lists_with_unbound_elements_answer_none() {
    let db = ParserDB::parse(&PostgreSqlDialect {}, LISTS).unwrap();
    let query = query("SELECT 1 FROM t WHERE i IN (1, nope, 2) OR i IN (1, t.*, 2)");
    let context = ExpressionContext::new(&query, &db, IdentifierCase::AsWritten).unwrap();
    let SetExpr::Select(select) = query.body.as_ref() else { unreachable!() };
    let Some(Expr::BinaryOp { left, right, .. }) = &select.selection else { unreachable!() };
    assert_eq!(described(&context, &[left, right]), [None, None]);
}

/// A domain over an array compares with each element of its base array, as
/// `get_base_element_type` unwraps it.
#[test]
fn quantified_comparisons_read_a_domain_as_its_base_array() {
    let db = ParserDB::parse(
        &PostgreSqlDialect {},
        "CREATE DOMAIN ints AS INT4[]; CREATE TABLE t (i INT4, a ints, n NUMERIC);",
    )
    .unwrap();
    let query = query("SELECT i = ANY (a), n < ALL (a) FROM t");
    let context = ExpressionContext::new(&query, &db, IdentifierCase::AsWritten).unwrap();
    let nodes = projected(&query);
    let targets: Vec<_> = nodes
        .iter()
        .map(|node| {
            assert_eq!(context.type_of(node).unwrap(), pg("bool"));
            let applications = context.operators(node).unwrap().unwrap();
            let OperatorResolution::Selected(selected) = applications[0].resolution() else {
                unreachable!()
            };
            selected.right().target().name().to_owned()
        })
        .collect();
    assert_eq!(targets, ["int4", "numeric"]);
}

const CALLS: &str =
    "CREATE TABLE t (i INT4, s INT2, v VARCHAR(5), n NUMERIC, ts TIMESTAMPTZ, a INT4[]);
     CREATE FUNCTION f(x NUMERIC, y TEXT DEFAULT 'z') RETURNS TEXT LANGUAGE sql AS $$ SELECT y $$;
     CREATE FUNCTION g(VARIADIC xs INT8[]) RETURNS INT8 LANGUAGE sql AS $$ SELECT 1::INT8 $$;";

/// The function a call node runs, each argument's parameter and the type it
/// converts to, as PostgreSQL 18 stores the call.
fn selected_call<'c, DB: DatabaseLike>(
    context: &'c ExpressionContext<'_, 'c, DB>,
    node: &'c Expr,
) -> (String, Vec<(usize, String)>, usize, Option<String>) {
    let call = context.call(node).unwrap().unwrap();
    let CallResolution::Selected(selected) = call.resolution() else {
        panic!("{node} selects no function")
    };
    let arguments = selected
        .arguments()
        .iter()
        .map(|argument| (argument.parameter(), argument.evidence().target().to_string()))
        .collect();
    (
        call.name().to_string(),
        arguments,
        selected.defaulted(),
        selected.variadic().map(ToString::to_string),
    )
}

/// A call runs the function PostgreSQL selects, each argument converted to
/// the parameter it binds by position or name, a `VARIADIC` tail packed into
/// the parameter's array and an omitted parameter defaulted, and the node
/// takes the function's result type.
#[test]
fn calls_select_their_function_and_convert_each_argument() {
    let db = ParserDB::parse(&PostgreSqlDialect {}, CALLS).unwrap();
    let query = query(
        "SELECT lower(v), length(v), round(i, 2), f(i), f(y => 'q', x => s), g(i, s),
                current_setting('app.user_id', true), date_trunc('day', ts), array_length(a, 1),
                abs(s), now(), format('%s-%s', i, v)
         FROM t",
    );
    let context = ExpressionContext::new(&query, &db, IdentifierCase::AsWritten).unwrap();
    let nodes = projected(&query);
    let types: Vec<_> = nodes.iter().map(|node| context.type_of(node).unwrap()).collect();
    assert_eq!(
        types,
        [
            pg("text"),
            pg("int4"),
            pg("numeric"),
            pg("text"),
            pg("text"),
            pg("int8"),
            pg("text"),
            pg("timestamptz"),
            pg("int4"),
            pg("int2"),
            pg("timestamptz"),
            pg("text"),
        ]
    );
    let text = "pg_catalog.text".to_owned();
    let numeric = "pg_catalog.numeric".to_owned();
    let int8 = "pg_catalog.int8".to_owned();
    assert_eq!(
        selected_call(&context, nodes[0]),
        ("lower".into(), vec![(0, text.clone())], 0, None)
    );
    assert_eq!(
        selected_call(&context, nodes[2]),
        ("round".into(), vec![(0, numeric.clone()), (1, "pg_catalog.int4".into())], 0, None)
    );
    assert_eq!(
        selected_call(&context, nodes[3]),
        ("f".into(), vec![(0, numeric.clone())], 1, None)
    );
    assert_eq!(
        selected_call(&context, nodes[4]),
        ("f".into(), vec![(1, text.clone()), (0, numeric)], 0, None)
    );
    assert_eq!(
        selected_call(&context, nodes[5]),
        ("g".into(), vec![(0, int8.clone()), (0, int8)], 0, Some("pg_catalog._int8".into()))
    );
    assert_eq!(
        selected_call(&context, nodes[6]),
        ("current_setting".into(), vec![(0, text.clone()), (1, "pg_catalog.bool".into())], 0, None)
    );
    // `VARIADIC "any"` takes each argument apart, of its own type.
    assert_eq!(
        selected_call(&context, nodes[11]),
        (
            "format".into(),
            vec![(0, text), (1, "pg_catalog.int4".into()), (1, "pg_catalog.varchar".into())],
            0,
            None
        )
    );

    // `round(i, 2)` converts `i` by a cast function, and `lower(v)` relabels
    // `v` as `text`.
    let round = context.call(nodes[2]).unwrap().unwrap();
    let CallResolution::Selected(selected) = round.resolution() else { unreachable!() };
    assert_eq!(selected.function().name(), "round");
    assert!(matches!(selected.arguments()[0].evidence().conversion(), [CoercionStep::Function(_)]));
    let lower = context.call(nodes[0]).unwrap().unwrap();
    let CallResolution::Selected(selected) = lower.resolution() else { unreachable!() };
    assert!(matches!(selected.arguments()[0].evidence().conversion(), [CoercionStep::Relabel(_)]));
}

/// A node that is no call, a row and an expression PostgreSQL types itself
/// answer no call, aggregate and window calls answer theirs, and a
/// parenthesized call answers for its content.
#[test]
fn only_calls_answer_a_call() {
    let db = ParserDB::parse(&PostgreSqlDialect {}, CALLS).unwrap();
    let query = query(
        "SELECT i, i + 1, ROW(i, s), ARRAY(SELECT 1), coalesce(i, 1), current_date,
                count(*), sum(i), count(DISTINCT i), string_agg(v, ',' ORDER BY v),
                count(i) FILTER (WHERE i > 0), row_number() OVER (),
                percentile_cont(0.5) WITHIN GROUP (ORDER BY n), (lower(v))
         FROM t GROUP BY i",
    );
    let context = ExpressionContext::new(&query, &db, IdentifierCase::AsWritten).unwrap();
    let nodes = projected(&query);
    let (none, calls) = nodes.split_at(6);
    for node in none {
        assert!(context.call(node).unwrap().is_none(), "{node}");
    }
    let names: Vec<_> = calls
        .iter()
        .map(|node| context.call(node).unwrap().unwrap().name().name().to_owned())
        .collect();
    assert_eq!(
        names,
        ["count", "sum", "count", "string_agg", "count", "row_number", "percentile_cont", "lower"]
    );
}

/// A call PostgreSQL refuses answers why and leaves the node's type unknown,
/// and a called name of more than two parts is refused, in an argument too.
#[test]
fn refused_calls_answer_why() {
    let schema = [
        CALLS,
        "CREATE FUNCTION amb(x INT8) RETURNS INT4 LANGUAGE sql AS 'SELECT 1';
         CREATE FUNCTION amb(x NUMERIC) RETURNS INT4 LANGUAGE sql AS 'SELECT 2';",
    ]
    .concat();
    let db = ParserDB::parse(&PostgreSqlDialect {}, &schema).unwrap();
    let query = query(
        "SELECT amb(s), array_length(NULL, 1), nosuch(i), lower('x'::nosuchtype),
                format('%s', 'x'::nosuchtype[]), a.b.c.f(i), lower(a.b.c.f(i))
         FROM t",
    );
    let context = ExpressionContext::new(&query, &db, IdentifierCase::AsWritten).unwrap();
    let nodes = projected(&query);
    let (refused, overqualified) = nodes.split_at(5);
    let answers: Vec<_> = refused
        .iter()
        .map(|node| {
            assert_eq!(context.type_of(node).unwrap(), OperandType::Unknown, "{node}");
            match context.call(node).unwrap().unwrap().resolution() {
                CallResolution::Ambiguous(functions) => {
                    format!("ambiguous among {}", functions.len())
                }
                CallResolution::UnboundPolymorphic(function) => {
                    format!("unbound {}", function.name())
                }
                CallResolution::NotFound => "not found".to_owned(),
                CallResolution::Undetermined(_) => "undetermined".to_owned(),
                CallResolution::Selected(_) => panic!("{node} selects a function"),
                CallResolution::Cast(_) => panic!("{node} is a cast"),
                CallResolution::Sqlite(_) => panic!("{node} is a SQLite call"),
            }
        })
        .collect();
    assert_eq!(
        answers,
        ["ambiguous among 2", "unbound array_length", "not found", "undetermined", "undetermined"]
    );
    for node in overqualified {
        assert!(
            matches!(context.type_of(node), Err(LookupError::InvalidObjectName { .. })),
            "{node}"
        );
    }
}

/// `LIKE ... ESCAPE` compares with the `like_escape` call PostgreSQL inserts
/// over the pattern and escape, and `SIMILAR TO` uses `~` over the
/// `similar_to_escape` call, as PostgreSQL 18 stores them.
#[test]
fn escaped_patterns_compare_with_the_call_postgres_inserts() {
    let db = ParserDB::parse(&PostgreSqlDialect {}, CALLS).unwrap();
    let query = query(
        "SELECT v LIKE 'a!%' ESCAPE '!', v ILIKE 'a!%' ESCAPE '!', v NOT LIKE 'a' ESCAPE '',
                v SIMILAR TO 'a%', v NOT SIMILAR TO 'a!%' ESCAPE '!',
                v LIKE 'a' ESCAPE 'x'::nosuchtype
         FROM t",
    );
    let context = ExpressionContext::new(&query, &db, IdentifierCase::AsWritten).unwrap();
    let nodes = projected(&query);
    let (unknown_escape, nodes) = nodes.split_last().unwrap();
    // An escape of a type the database does not know leaves the call and
    // the comparison undetermined.
    assert_eq!(context.type_of(unknown_escape).unwrap(), OperandType::Unknown);
    let applications = context.operators(unknown_escape).unwrap().unwrap();
    assert!(matches!(
        applications[0].right(),
        Operand::Call(call) if matches!(call.resolution(), CallResolution::Undetermined(_))
    ));
    let shapes: Vec<_> = nodes
        .iter()
        .map(|node| {
            assert_eq!(context.type_of(node).unwrap(), pg("bool"), "{node}");
            let applications = context.operators(node).unwrap().unwrap();
            let [application] = applications.as_slice() else { panic!("{node}") };
            let Operand::Call(call) = application.right() else { panic!("{node}") };
            let CallResolution::Selected(selected) = call.resolution() else { panic!("{node}") };
            assert_eq!(selected.result_type().map(TargetName::name), Some("text"));
            let arguments: Vec<_> = call.arguments().iter().map(ToString::to_string).collect();
            format!("{} {}({})", application.name(), call.name(), arguments.join(", "))
        })
        .collect();
    assert_eq!(
        shapes,
        [
            "~~ pg_catalog.like_escape('a!%', '!')",
            "~~* pg_catalog.like_escape('a!%', '!')",
            "!~~ pg_catalog.like_escape('a', '')",
            "~ pg_catalog.similar_to_escape('a%')",
            "!~ pg_catalog.similar_to_escape('a!%', '!')",
        ]
    );
}

/// A column of `unnest` takes the element type of the array it expands, and
/// the column `WITH ORDINALITY` adds `bigint`.
#[test]
fn unnest_columns_take_the_element_type_of_their_array() {
    let db = ParserDB::parse(
        &PostgreSqlDialect {},
        "CREATE TYPE role AS ENUM ('reader', 'writer', 'admin');
         CREATE TABLE docs (tags TEXT[]);",
    )
    .unwrap();
    let query = query(
        "SELECT x, n, tag FROM unnest(enum_range(NULL::role)) WITH ORDINALITY AS t(x, n),
         docs, unnest(docs.tags) AS tag",
    );
    let context = ExpressionContext::new(&query, &db, IdentifierCase::AsWritten).unwrap();
    let types: Vec<_> =
        projected(&query).into_iter().map(|node| context.type_of(node).unwrap()).collect();
    let role = OperandType::Known {
        type_name: TargetName::new("role", true).with_schema("public", true),
        typmod: None,
    };
    assert_eq!(types, [role, pg("int8"), pg("text")]);
}

/// A column of a view, a materialized view or a table `CREATE TABLE … AS`
/// created takes the type of the expression defining it, typed in the
/// stored query's own scope, as `\d` reports it on PostgreSQL 18, an
/// untyped literal taking `text`.
#[test]
fn stored_query_columns_take_the_type_of_their_defining_expression() {
    let db = ParserDB::parse(
        &PostgreSqlDialect {},
        "CREATE TABLE m (i INT, d DOUBLE PRECISION);
         CREATE VIEW vc AS SELECT CAST(i AS DOUBLE PRECISION) AS x, d * 3 AS y,
             CAST(d AS REAL) AS z, d AS w, 'a' AS l FROM m;
         CREATE VIEW vn AS SELECT y + 1 AS n FROM vc;
         CREATE VIEW vu AS SELECT u FROM unnest(ARRAY[1, 2]) AS u;
         CREATE VIEW vs AS SELECT d * 3 AS s FROM m UNION SELECT NULL;
         CREATE MATERIALIZED VIEW mv AS SELECT i * 2 AS k FROM m;
         CREATE TABLE c AS SELECT d * 3 AS t FROM m;",
    )
    .unwrap();
    let query =
        query("SELECT x, y, z, w, l, n, u, s, k, t FROM vc, vn, vu, vs, mv, c WHERE y = 0.3");
    let context = ExpressionContext::new(&query, &db, IdentifierCase::Folded).unwrap();
    let types: Vec<_> =
        projected(&query).into_iter().map(|node| context.type_of(node).unwrap()).collect();
    let float4 = pg("float4");
    let float8 = pg("float8");
    assert_eq!(
        types,
        [
            float8.clone(),
            float8.clone(),
            float4,
            float8.clone(),
            pg("text"),
            float8.clone(),
            pg("int4"),
            float8.clone(),
            pg("int4"),
            float8,
        ]
    );
    let SetExpr::Select(select) = query.body.as_ref() else { unreachable!() };
    let comparison = select.selection.as_ref().unwrap();
    let applications = context.operators(comparison).unwrap().unwrap();
    let OperatorResolution::Selected(equals) = applications[0].resolution() else {
        panic!("y = 0.3 selects no operator");
    };
    assert_eq!(equals.left().map(|left| left.target().name()), Some("float8"));
    assert_eq!(equals.right().target().name(), "float8");
}

/// An array parameter of the function whose body holds the `unnest` is
/// shown to be an array, so the column takes its element type.
#[test]
fn unnest_of_an_array_parameter_takes_its_element_type() {
    let db = ParserDB::parse(
        &PostgreSqlDialect {},
        "CREATE FUNCTION f(ids INT8[]) RETURNS BOOL LANGUAGE sql RETURN true;",
    )
    .unwrap();
    let function = db.functions().find(|function| function.name() == "f").unwrap();
    let body = Parser::parse_sql(&PostgreSqlDialect {}, "SELECT i FROM unnest(ids) AS i")
        .unwrap()
        .remove(0);
    let context = ExpressionContext::for_statement(
        &body,
        &ExpressionScope::FunctionBody(function),
        &db,
        IdentifierCase::AsWritten,
    )
    .unwrap();
    let Statement::Query(query) = &body else { unreachable!() };
    assert_eq!(context.type_of(projected(query)[0]).unwrap(), pg("int8"));
}

#[test]
fn sql_value_keywords_keep_catalog_types_and_precision() {
    let db = ParserDB::parse(&PostgreSqlDialect {}, "").unwrap();
    let query = query(
        "SELECT CURRENT_USER, CURRENT_ROLE, SESSION_USER, USER, CURRENT_SCHEMA,
                CURRENT_CATALOG, CURRENT_DATE, CURRENT_TIME, LOCALTIME,
                CURRENT_TIMESTAMP, LOCALTIMESTAMP, CURRENT_TIME(2), LOCALTIME(1),
                CURRENT_TIMESTAMP(4), LOCALTIMESTAMP(3)",
    );
    let context = ExpressionContext::new(&query, &db, IdentifierCase::AsWritten).unwrap();
    let expected = [
        ("name", None),
        ("name", None),
        ("name", None),
        ("name", None),
        ("name", None),
        ("name", None),
        ("date", None),
        ("timetz", None),
        ("time", None),
        ("timestamptz", None),
        ("timestamp", None),
        ("timetz", Some(2)),
        ("time", Some(1)),
        ("timestamptz", Some(4)),
        ("timestamp", Some(3)),
    ];
    for (node, (name, typmod)) in projected(&query).into_iter().zip(expected) {
        assert_eq!(
            context.type_of(node).unwrap(),
            OperandType::Known {
                type_name: TargetName::new(name, false).with_schema("pg_catalog", false),
                typmod,
            },
            "{node}",
        );
    }
}

#[test]
fn array_queries_supply_their_output_element_type() {
    let db = ParserDB::parse(&PostgreSqlDialect {}, "CREATE TABLE t (i INT)").unwrap();
    let query = query("SELECT ARRAY(SELECT i FROM t)");
    let context = ExpressionContext::new(&query, &db, IdentifierCase::AsWritten).unwrap();
    assert_eq!(context.type_of(projected(&query)[0]).unwrap(), pg("_int4"));
}
