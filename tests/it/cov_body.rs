#![expect(clippy::unwrap_used, reason = "test premises")]

use sql_traits::prelude::*;
use sqlparser::dialect::PostgreSqlDialect;

/// Evaluates the sole condition in a procedural function.
fn condition(schema: &str, declarations: &str, expression: &str) -> ExpressionTruth {
    let database = ParserDB::parse(&PostgreSqlDialect {}, &format!(
        "{schema} CREATE FUNCTION tested() RETURNS boolean LANGUAGE plpgsql AS $$ \
         DECLARE {declarations} BEGIN IF {expression} THEN RETURN true; END IF; RETURN false; END $$;"
    )).unwrap();
    let function = database
        .function_by_target(TargetName::new("tested", false), IdentifierCase::Folded)
        .unwrap()
        .unwrap();
    let body = function.plpgsql_sites(&database).unwrap();
    let sites = body.sites().unwrap();
    sites
        .iter()
        .find(|site| matches!(site.role(), PlPgSqlSiteRole::IfCondition { .. }))
        .unwrap()
        .condition(IdentifierCase::Folded)
        .unwrap()
        .unwrap()
}

#[test]
fn procedural_operation_plans_preserve_constant_truth() {
    let expressions = [
        "number IN (1::bigint, 2::bigint)",
        "number = ANY(ARRAY[1::bigint, 2::bigint])",
        "number BETWEEN 1::bigint AND 3::bigint",
        "(number, word) = (2::bigint, 'abc')",
        "(number, word) <> (2::bigint, 'abd')",
        "(word LIKE NULL::text) IS NULL",
        "(word ILIKE NULL::text) IS NULL",
        "COALESCE(number, 3::bigint) = 2",
        "GREATEST(number, 1::bigint) = 2",
        "(word COLLATE \"C\") = 'abc'",
        "ARRAY[number, 3] IS NOT NULL",
    ];
    let actual = expressions.map(|expression| {
        (expression, condition("", "number integer := 2; word text := 'abc';", expression))
    });
    assert!(
        actual.iter().all(|(_, truth)| {
            *truth == ExpressionTruth { outcomes: Outcomes::TRUE, raising: Raising::Never }
        }),
        "{actual:?}"
    );
}

#[test]
fn procedural_composite_missing_field_raises() {
    let truth =
        condition("CREATE TYPE pair AS (amount integer);", "item pair;", "item.absent IS NULL");
    assert_eq!(truth.raising, Raising::Always);
}

#[test]
fn procedural_composite_field_retains_nullable_integer() {
    let truth = condition("CREATE TYPE pair AS (amount integer);", "item pair;", "item.amount > 0");
    assert_eq!(truth.outcomes, Outcomes::ANY);
    assert_eq!(truth.raising, Raising::Never);
}

#[test]
fn memoized_assumptions_distinguish_deployment_presence() {
    let database = ParserDB::parse(
        &PostgreSqlDialect {},
        "CREATE TABLE holder (amount integer CHECK (amount > 0));",
    )
    .unwrap();
    let table = database.tables().next().unwrap();
    let setting = SessionSetting::value(
        "app.counter",
        SettingValue::Scalar(sqlparser::ast::DataType::Integer(None)),
    )
    .unwrap();
    let required = Deployment::new("authenticator", ["app"], [setting.clone()]).unwrap();
    let optional = Deployment::new("authenticator", ["app"], [setting.may_be_unset()]).unwrap();
    let assumption = sqlparser::parser::Parser::new(&PostgreSqlDialect {})
        .try_with_sql("current_setting('app.counter', true) IS NULL")
        .unwrap()
        .parse_expr()
        .unwrap();
    let expression = sqlparser::parser::Parser::new(&PostgreSqlDialect {})
        .try_with_sql("true")
        .unwrap()
        .parse_expr()
        .unwrap();
    let memo = TruthMemo::new();
    for (deployment, outcomes) in [(&required, Outcomes::NONE), (&optional, Outcomes::TRUE)] {
        assert_eq!(
            table
                .truth_under_memoized(
                    &database,
                    &expression,
                    IdentifierCase::Folded,
                    &[
                        Assumption::Deployment(deployment),
                        Assumption::Expression {
                            expression: &assumption,
                            outcomes: Outcomes::TRUE
                        },
                    ],
                    &memo,
                )
                .unwrap(),
            ExpressionTruth { outcomes, raising: Raising::Never }
        );
    }
}

#[test]
fn procedural_catalog_arrays_are_nonnull() {
    assert_eq!(
        condition(
            "CREATE TYPE mood AS ENUM ('calm', 'busy');",
            "current mood := 'calm';",
            "ARRAY[current] IS NOT NULL"
        ),
        ExpressionTruth { outcomes: Outcomes::TRUE, raising: Raising::Never }
    );
}

#[test]
fn generic_function_results_remain_conservative() {
    let database = ParserDB::parse(&sqlparser::dialect::GenericDialect {},
        "CREATE TABLE holder (amount integer); \
         CREATE FUNCTION identity(value integer) RETURNS integer LANGUAGE SQL IMMUTABLE AS 'SELECT value';"
    ).unwrap();
    let expression = sqlparser::parser::Parser::new(&PostgreSqlDialect {})
        .try_with_sql("identity(NULL) > 0")
        .unwrap()
        .parse_expr()
        .unwrap();
    let truth = database
        .tables()
        .next()
        .unwrap()
        .expression_truth(&database, &expression, IdentifierCase::Folded)
        .unwrap();
    assert_eq!(truth.outcomes, Outcomes::ANY);
}

#[test]
fn procedural_simple_case_uses_catalog_comparison() {
    assert_eq!(
        condition(
            "",
            "number integer := 2;",
            "(CASE number WHEN 2::bigint THEN true ELSE false END)"
        ),
        ExpressionTruth { outcomes: Outcomes::TRUE, raising: Raising::Never }
    );
}

#[test]
fn procedural_array_casts_convert_constructor_elements() {
    assert_eq!(
        condition("", "number integer := 2;", "2::bigint = ANY(ARRAY[number]::bigint[])"),
        ExpressionTruth { outcomes: Outcomes::TRUE, raising: Raising::Never }
    );
    assert_eq!(
        condition("", "number integer := 2;", "(ARRAY['invalid']::integer[]) IS NULL"),
        ExpressionTruth { outcomes: Outcomes::NONE, raising: Raising::Always }
    );
}
