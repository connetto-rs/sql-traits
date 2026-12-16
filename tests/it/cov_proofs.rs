#![expect(clippy::expect_used, reason = "Test fixtures must parse and resolve")]
#![cfg_attr(
    feature = "canonicalize",
    expect(clippy::panic, reason = "Test fixtures must contain the selected expression variants")
)]

use sql_traits::prelude::*;
use sqlparser::{ast::Expr, dialect::PostgreSqlDialect, parser::Parser};
#[cfg(feature = "canonicalize")]
use sqlparser_expr_eval::Context;
use sqlparser_expr_eval::Type;

#[cfg(feature = "canonicalize")]
#[test]
fn simple_case_proofs_select_integer_equality() {
    let database = ParserDB::<PostgreSqlDialect>::parse("CREATE TABLE inputs (value integer);")
        .expect("schema");
    let expression = Parser::new(&PostgreSqlDialect {})
        .try_with_sql("CASE value WHEN 1 THEN true ELSE false END")
        .expect("sql")
        .parse_expr()
        .expect("expression");
    let table = database.tables().next().expect("table");
    let scope = ExpressionScope::Table(table);
    let mut proofs =
        SemanticProofs::for_expression(&expression, &scope, &database, IdentifierCase::Folded)
            .expect("proofs");
    let mut view = proofs.view();
    let comparison =
        view.case_comparison(&expression, 0).expect("comparison").expect("selected equality");
    assert_eq!(comparison.operator.get().builtin_name(), Some("="));
    assert_eq!(comparison.operator.get().left_type(&database).expect("left type").name(), "int4");
    assert!(view.case_comparison(&expression, 1).expect("absent position").is_none());
    let unrelated = expression.clone();
    assert!(view.case_comparison(&unrelated, 0).is_err());
}

#[cfg(feature = "canonicalize")]
#[test]
fn proof_views_expose_composite_field_types() {
    let database = ParserDB::<PostgreSqlDialect>::parse(
        "CREATE TYPE pair AS (amount integer, label text); CREATE TABLE inputs (value pair);",
    )
    .expect("schema");
    let expression = Expr::Identifier(sqlparser::ast::Ident::new("value"));
    let table = database.tables().next().expect("table");
    let scope = ExpressionScope::Table(table);
    let mut proofs =
        SemanticProofs::for_expression(&expression, &scope, &database, IdentifierCase::Folded)
            .expect("proofs");
    let view = proofs.view();
    let data_type = sqlparser::ast::DataType::Custom(
        sqlparser::ast::ObjectName::from(vec![sqlparser::ast::Ident::new("pair")]),
        Vec::new(),
    );
    let Type::Catalog(handle) = view.data_type(&data_type).expect("type") else {
        panic!("named composite")
    };
    let fields = view.composite_fields(&handle).expect("fields");
    assert_eq!(
        fields.iter().map(|(name, _)| name.as_str()).collect::<Vec<_>>(),
        ["amount", "label"]
    );
    assert_eq!(
        fields[0].1,
        view.data_type(&sqlparser::ast::DataType::Integer(None)).expect("integer")
    );
    assert_eq!(fields[1].1, view.data_type(&sqlparser::ast::DataType::Text).expect("text"));
}

#[test]
fn row_variables_resolve_materialized_view_names_and_composite_fields() {
    for (declarations, declared, field, expected) in [
        (
            "CREATE TABLE inputs (value integer); CREATE MATERIALIZED VIEW snapshot(renamed) AS SELECT value FROM inputs;",
            "snapshot",
            "renamed",
            Some("int4"),
        ),
        (
            "CREATE TABLE inputs (value integer); CREATE MATERIALIZED VIEW snapshot AS SELECT value FROM inputs;",
            "snapshot",
            "absent",
            None,
        ),
        (
            "CREATE TYPE earlier AS (other boolean); CREATE TYPE pair AS (value integer);",
            "pair",
            "value",
            Some("int4"),
        ),
        ("CREATE TYPE pair AS (value integer);", "pair", "absent", None),
        ("CREATE TYPE mood AS ENUM ('happy');", "mood", "absent", None),
    ] {
        let database = ParserDB::<PostgreSqlDialect>::parse(&format!("{declarations} CREATE FUNCTION inspect() RETURNS void LANGUAGE plpgsql AS $$ DECLARE item {declared}; BEGIN EXECUTE 'SELECT $1' USING item.{field}; END $$;")).expect("schema");
        let function = database
            .function_by_target(TargetName::new("inspect", false), IdentifierCase::Folded)
            .expect("lookup")
            .expect("function");
        let body = function.dynamic_execution_sites(&database).expect("body");
        let sites = body.sites().expect("sites");
        let argument = sites[0].arguments().next().expect("argument");
        let scope = sites[0].scope();
        let context =
            ExpressionContext::for_expression(argument, &scope, &database, IdentifierCase::Folded)
                .expect("context");
        let actual = context.type_of(argument).expect("type");
        match expected {
            Some(expected) => {
                assert_eq!(
                    actual,
                    OperandType::Known {
                        type_name: TargetName::new(expected, false)
                            .with_schema("pg_catalog", false),
                        typmod: None
                    }
                );
            }
            None => assert_eq!(actual, OperandType::Unknown),
        }
    }
}

#[test]
fn root_conversions_require_unambiguous_structural_matches() {
    use sql_values::postgres::BuiltinType;
    use sqlparser_expr_eval::Coercion;
    let expression = Expr::Identifier(sqlparser::ast::Ident::new("value"));
    let equal = expression.clone();
    let unrelated = Expr::Identifier(sqlparser::ast::Ident::new("other"));
    let integer = Coercion { target: Type::Builtin(BuiltinType::Integer), steps: Vec::new() };
    let bigint = Coercion { target: Type::Builtin(BuiltinType::Bigint), steps: Vec::new() };
    let mut bindings = ExpressionBindings::<ParserDB<PostgreSqlDialect>>::default();
    assert!(bindings.root_conversion(&expression).is_none());
    bindings.insert_root_conversion(&unrelated, integer.clone());
    bindings.insert_root_conversion(&expression, bigint.clone());
    assert_eq!(bindings.root_conversion(&equal), Some(&bigint));
    bindings.insert_root_conversion(&equal, integer.clone());
    assert_eq!(bindings.root_conversion(&expression), Some(&bigint));
    assert_eq!(bindings.root_conversion(&equal), Some(&integer));
    assert!(bindings.root_conversion(&expression.clone()).is_none());
}

#[cfg(feature = "canonicalize")]
#[test]
fn operator_spelling_preserves_visibility_and_arity() {
    use sqlparser_canonicalize::SemanticContext;
    let database = ParserDB::<PostgreSqlDialect>::parse("CREATE SCHEMA custom; CREATE FUNCTION custom.compare(integer, integer) RETURNS boolean LANGUAGE SQL IMMUTABLE AS 'SELECT $1 = $2'; CREATE OPERATOR custom.#= (LEFTARG = integer, RIGHTARG = integer, FUNCTION = custom.compare); CREATE TABLE inputs (value integer);").expect("schema");
    let expression = Expr::Identifier(sqlparser::ast::Ident::new("value"));
    let scope = ExpressionScope::Table(database.tables().next().expect("table"));
    let operator = database
        .operators()
        .expect("operators")
        .find(|operator| operator.target_name().name() == "#=")
        .expect("custom operator");
    for (path, expected) in [
        (vec![("custom", false)], sqlparser::ast::BinaryOperator::Custom("#=".to_owned())),
        (
            vec![("public", false)],
            sqlparser::ast::BinaryOperator::PGCustomBinaryOperator(vec![
                "custom".to_owned(),
                "#=".to_owned(),
            ]),
        ),
    ] {
        let mut proofs = SemanticProofs::for_expression_deparsed_on_path(
            &expression,
            &scope,
            &database,
            IdentifierCase::Folded,
            &path,
        )
        .expect("proofs");
        assert_eq!(
            proofs
                .view()
                .operator_spelling(&OperatorHandle::new(operator))
                .expect("spelling")
                .expect("binary")
                .as_ref(),
            &expected
        );
    }
    let unary = database
        .operators()
        .expect("operators")
        .find(|operator| operator.kind() != OperatorKind::Binary)
        .expect("unary operator");
    let mut proofs =
        SemanticProofs::for_expression(&expression, &scope, &database, IdentifierCase::Folded)
            .expect("proofs");
    assert!(
        proofs.view().operator_spelling(&OperatorHandle::new(unary)).expect("spelling").is_none()
    );
}

#[cfg(feature = "canonicalize")]
#[test]
fn proof_domain_checks_reject_out_of_range_constants() {
    use sqlparser_expr_eval::{Guarantees, PostgreSqlOptions, evaluate};
    let database = ParserDB::<PostgreSqlDialect>::parse(
        "CREATE DOMAIN positive AS integer CHECK (VALUE > 0); CREATE TABLE inputs (value integer);",
    )
    .expect("schema");
    let scope = ExpressionScope::Table(database.tables().next().expect("table"));
    for (written, raises) in [("7::positive", false), ("(-7)::positive", true)] {
        let expression = Parser::new(&PostgreSqlDialect {})
            .try_with_sql(written)
            .expect("sql")
            .parse_expr()
            .expect("expression");
        let mut proofs =
            SemanticProofs::for_expression(&expression, &scope, &database, IdentifierCase::Folded)
                .expect("proofs");
        let result = evaluate(
            &expression,
            &PostgreSqlDialect {},
            &PostgreSqlOptions::default(),
            &mut proofs.view(),
            &Guarantees::new(),
        )
        .expect("evaluation");
        assert_eq!(result.may_raise(), raises, "{written}");
    }
}

#[cfg(feature = "canonicalize")]
#[test]
fn proof_callees_preserve_function_return_types() {
    let database = ParserDB::<PostgreSqlDialect>::parse("CREATE FUNCTION measure(integer) RETURNS bigint LANGUAGE SQL IMMUTABLE AS 'SELECT $1::bigint'; CREATE TABLE inputs (value integer);").expect("schema");
    let expression = Parser::new(&PostgreSqlDialect {})
        .try_with_sql("measure(value)")
        .expect("sql")
        .parse_expr()
        .expect("expression");
    let scope = ExpressionScope::Table(database.tables().next().expect("table"));
    let mut proofs =
        SemanticProofs::for_expression(&expression, &scope, &database, IdentifierCase::Folded)
            .expect("proofs");
    let Expr::Function(call) = &expression else { panic!("call") };
    let callees = proofs.view().callees(call).expect("callees");
    assert_eq!(callees.len(), 1);
    assert_eq!(callees[0].returns, Some(Type::Builtin(sql_values::postgres::BuiltinType::Bigint)));
}

#[test]
fn dynamic_search_path_refuses_unqualified_cast_types() {
    let database = ParserDB::<PostgreSqlDialect>::parse("CREATE TYPE mood AS ENUM ('happy'); CREATE FUNCTION inspect(command text) RETURNS void LANGUAGE plpgsql AS $$ BEGIN EXECUTE command; EXECUTE 'SELECT $1' USING 'happy'::mood; END $$;").expect("schema");
    let function = database
        .function_by_target(TargetName::new("inspect", false), IdentifierCase::Folded)
        .expect("lookup")
        .expect("function");
    let body = function.dynamic_execution_sites(&database).expect("body");
    let sites = body.sites().expect("sites");
    let argument = sites[1].arguments().next().expect("argument");
    let scope = sites[1].scope();
    let result =
        ExpressionContext::for_expression(argument, &scope, &database, IdentifierCase::Folded)
            .and_then(|context| context.type_of(argument).map(|_| ()));
    assert!(matches!(
        result,
        Err(sql_traits::errors::LookupError::FunctionBodyUnresolvable { .. })
    ));
}

#[test]
fn unsupported_cast_types_remain_unknown() {
    let database = ParserDB::<PostgreSqlDialect>::parse("CREATE TABLE inputs (value integer);")
        .expect("schema");
    let scope = ExpressionScope::Table(database.tables().next().expect("table"));
    let expression = Parser::new(&PostgreSqlDialect {})
        .try_with_sql("value::tinyint")
        .expect("sql")
        .parse_expr()
        .expect("expression");
    let context =
        ExpressionContext::for_expression(&expression, &scope, &database, IdentifierCase::Folded)
            .expect("context");
    assert_eq!(context.type_of(&expression).expect("type"), OperandType::Unknown);
}

#[cfg(all(feature = "canonicalize", feature = "std"))]
#[test]
fn proof_diagnostics_propagate_full_output_errors() {
    use std::io::Write;
    let database = ParserDB::<PostgreSqlDialect>::parse("CREATE TABLE inputs (value integer);")
        .expect("schema");
    let expression = Expr::Identifier(sqlparser::ast::Ident::new("value"));
    let scope = ExpressionScope::Table(database.tables().next().expect("table"));
    let mut proofs =
        SemanticProofs::for_expression(&expression, &scope, &database, IdentifierCase::Folded)
            .expect("proofs");
    let mut destination: &mut [u8] = &mut [];
    assert_eq!(
        write!(&mut destination, "{proofs:?}").expect_err("full output").kind(),
        std::io::ErrorKind::WriteZero
    );
    let view = proofs.view();
    assert_eq!(
        write!(&mut destination, "{view:?}").expect_err("full output").kind(),
        std::io::ErrorKind::WriteZero
    );
}
