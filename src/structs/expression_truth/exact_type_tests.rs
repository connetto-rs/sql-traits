use sqlparser::dialect::PostgreSqlDialect;

use super::*;
use crate::structs::ParserDB;

#[test]
fn simple_case_uses_separate_comparison_plan() -> Result<(), crate::errors::Error> {
    let database = ParserDB::parse::<PostgreSqlDialect>("")?;
    let expression = sqlparser::parser::Parser::new(&PostgreSqlDialect {})
        .try_with_sql("CASE true WHEN 1 = 1 THEN 7 ELSE 9 END")?
        .parse_expr()?;
    let mut context = TruthContext::new(&database, IdentifierCase::AsWritten, None)?;
    let value = evaluate(
        &expression,
        &PostgreSqlDialect {},
        &PostgreSqlOptions::default(),
        &mut context,
        &Guarantees::new(),
    )?;
    assert_eq!(value.constant_value(), Some(&sql_values::postgres::PgValue::Integer(7)));
    Ok(())
}

#[test]
fn qualified_equality_premise_narrows_simple_case() -> Result<(), crate::errors::Error> {
    let database =
        ParserDB::parse::<PostgreSqlDialect>("CREATE TABLE case_values (value integer);")?;
    let table = database.tables().next().expect("table exists");
    let expression = sqlparser::parser::Parser::new(&PostgreSqlDialect {})
        .try_with_sql("CASE value WHEN 1 THEN false ELSE true END")?
        .parse_expr()?;
    let mut previous = None;
    for predicate in ["value = 1", "value OPERATOR(pg_catalog.=) 1"] {
        let premise = sqlparser::parser::Parser::new(&PostgreSqlDialect {})
            .try_with_sql(predicate)?
            .parse_expr()?;
        let context = ExpressionContext::for_expression(
            &premise,
            &crate::structs::ExpressionScope::Table(table),
            &database,
            IdentifierCase::AsWritten,
        )?;
        let plan = super::operations::ExpressionOperations::resolve(&context, &premise)?
            .operator
            .expect("selected equality");
        let mut truth_context = TruthContext::new(&database, IdentifierCase::AsWritten, None)?;
        let description =
            truth_context.catalog_operator(plan.operator).expect("operator description");
        assert_eq!(description.builtin, Some(sqlparser::ast::BinaryOperator::Eq));
        if let Some(previous) = &previous {
            assert_eq!(&plan, previous, "qualified selection preserves both operand conversions");
        }
        previous = Some(plan);
        let truth = table.truth_under(
            &database,
            &expression,
            IdentifierCase::AsWritten,
            &[Assumption::Expression { expression: &premise, outcomes: Outcomes::TRUE }],
        )?;
        assert_eq!(truth.outcomes, Outcomes::FALSE, "{predicate}");
    }
    Ok(())
}

#[test]
fn external_catalog_handles_match_declared_types() -> Result<(), crate::errors::Error> {
    let database = ParserDB::parse::<PostgreSqlDialect>(
        "CREATE DOMAIN short_code AS VARCHAR(3); CREATE TYPE mood AS ENUM ('calm'); CREATE TABLE records (code short_code, codes short_code[], feeling mood, feelings mood[]);",
    )?;
    let table = database.tables().next().expect("table exists");
    let domain =
        CatalogType::new(&TargetName::new("SHORT_CODE", false).with_schema("PUBLIC", false));
    let enumeration = CatalogType::new(&TargetName::new("mood", true).with_schema("public", true));
    for (column, expected) in table.columns(&database)?.zip([
        domain.clone(),
        domain.array(),
        enumeration.clone(),
        enumeration.array(),
    ]) {
        let evaluation = Engine::PostgreSql.values(
            column.data_type(&database),
            &database,
            TextRules::UNKNOWN,
            true,
        )?;
        assert_eq!(evaluation.ty(), Some(&Type::Catalog(expected)));
    }
    Ok(())
}

#[test]
fn declared_modifiers_preserve_scalar_array_and_domain_identity() -> Result<(), crate::errors::Error>
{
    let database = ParserDB::parse::<PostgreSqlDialect>(
        "CREATE DOMAIN short_code AS VARCHAR(3); CREATE TABLE records (code VARCHAR(3), codes VARCHAR(3)[], checked short_code, checked_array short_code[]);",
    )?;
    let table = database
        .table_by_target(TargetName::new("records", false), IdentifierCase::AsWritten)?
        .expect("table exists");
    for (column, expected) in table.columns(&database)?.zip([
        Type::Builtin(BuiltinType::Varchar(None).with_typmod(7).expect("valid varchar modifier")),
        Type::Builtin(
            BuiltinType::VarcharArray(None).with_typmod(7).expect("valid array modifier"),
        ),
        CatalogType::from_pg_type(PgType::parse("public.short_code").expect("domain type parses")),
        CatalogType::from_pg_type(
            PgType::parse("public.short_code[]").expect("domain array parses"),
        ),
    ]) {
        let evaluation = Engine::PostgreSql.values(
            column.data_type(&database),
            &database,
            TextRules::UNKNOWN,
            true,
        )?;
        assert_eq!(evaluation.ty(), Some(&expected));
    }
    let context = TruthContext::new(&database, IdentifierCase::AsWritten, None)?;
    let Type::Catalog(domain) =
        CatalogType::from_pg_type(PgType::parse("public.short_code").expect("domain parses"))
    else {
        panic!("domain retains its catalog handle");
    };
    assert_eq!(
        context.domain_base(&domain),
        Some(Type::Builtin(
            BuiltinType::Varchar(None).with_typmod(7).expect("valid varchar modifier")
        )),
        "{:?}",
        context.enums.domains
    );
    Ok(())
}

#[test]
fn operand_modifiers_validate_and_clear_declared_precision() -> Result<(), crate::errors::Error> {
    let database = ParserDB::parse::<PostgreSqlDialect>("")?;
    for (name, modifier, expected) in [
        ("varchar", 7, BuiltinType::Varchar(None).with_typmod(7).expect("valid varchar modifier")),
        (
            "_varchar",
            7,
            BuiltinType::VarcharArray(None).with_typmod(7).expect("valid array modifier"),
        ),
        ("varchar", -1, BuiltinType::Varchar(None)),
    ] {
        let operand = OperandType::Known {
            type_name: TargetName::new(name, false).with_schema("pg_catalog", false),
            typmod: Some(modifier),
        };
        let evaluation = Engine::PostgreSql.operand(&operand, &database)?;
        assert_eq!(evaluation.ty(), Some(&Type::Builtin(expected)));
    }
    let operand = OperandType::Known {
        type_name: TargetName::new("bool", false).with_schema("pg_catalog", false),
        typmod: Some(0),
    };
    assert!(matches!(
        Engine::PostgreSql.operand(&operand, &database),
        Err(LookupError::InvalidTypeModifier { modifier: 0, .. })
    ));
    Ok(())
}

#[test]
fn written_builtin_type_preserves_character_length() -> Result<(), crate::errors::Error> {
    let database = ParserDB::parse::<PostgreSqlDialect>("")?;
    let context = TruthContext::new(&database, IdentifierCase::AsWritten, None)?;
    let written = DataType::Varchar(Some(sqlparser::ast::CharacterLength::IntegerLength {
        length: 3,
        unit: None,
    }));
    assert_eq!(
        context.data_type(&written),
        Some(Type::Builtin(
            BuiltinType::Varchar(None).with_typmod(7).expect("valid varchar modifier")
        ))
    );
    Ok(())
}

#[test]
fn character_assignment_trims_excess_spaces() -> Result<(), crate::errors::Error> {
    let database = ParserDB::parse::<PostgreSqlDialect>("")?;
    let mut context = TruthContext::new(&database, IdentifierCase::AsWritten, None)?;
    let expression = sqlparser::parser::Parser::new(&PostgreSqlDialect {})
        .try_with_sql("'ab  '")?
        .parse_expr()?;
    let value = sqlparser_expr_eval::evaluate(
        &expression,
        &PostgreSqlDialect {},
        &sqlparser_expr_eval::PostgreSqlOptions::default(),
        &mut context,
        &sqlparser_expr_eval::Guarantees::new(),
    )?;
    let target =
        Type::Builtin(BuiltinType::Varchar(None).with_typmod(6).expect("valid varchar modifier"));
    let converted = context.assigned(value, Some(target))?;
    assert_eq!(
        converted.constant_value(),
        Some(&sql_values::postgres::PgValue::Text("ab".into())),
        "{converted:?}, {:?}",
        crate::utils::coercion::assignment(
            &database,
            (&PgType::parse("text").expect("source type"), Some(-1)),
            (&PgType::parse("varchar").expect("target type"), Some(6)),
            crate::utils::coercion::Context::Assignment,
        )
    );
    Ok(())
}

#[test]
fn generated_assignments_retain_possible_values() -> Result<(), crate::errors::Error> {
    let database = ParserDB::parse::<PostgreSqlDialect>(
        "CREATE TABLE rewritten (
             short VARCHAR(2) GENERATED ALWAYS AS ('ab  ') STORED,
             price NUMERIC(5, 1) GENERATED ALWAYS AS (1.25) STORED,
             code INT GENERATED ALWAYS AS (1.6) STORED
         );",
    )?;
    let table = database
        .table_by_target(TargetName::new("rewritten", false), IdentifierCase::AsWritten)?
        .expect("table exists");
    let mut context = TruthContext::new(&database, IdentifierCase::AsWritten, None)?;
    for column in table.columns(&database)? {
        let expression = column.generation_expression().expect("generated expression");
        let value = sqlparser_expr_eval::evaluate(
            expression,
            &PostgreSqlDialect {},
            &PostgreSqlOptions::default(),
            &mut context,
            &Guarantees::new(),
        )?;
        let converted = context.generated(column, value.clone())?;
        assert!(!converted.is_impossible(), "{expression} {value:?} -> {converted:?}");
    }
    Ok(())
}

#[test]
fn stored_assignment_survives_later_cast() -> Result<(), crate::errors::Error> {
    use crate::structs::{ParseOptions, PostgresCatalog, PostgresCatalogCast};
    let source = TargetName::new("int4", false).with_schema("pg_catalog", false);
    let cast = PostgresCatalogCast::through_function(
        source.clone(),
        TargetName::new("text", false).with_schema("pg_catalog", false),
        crate::traits::CastContext::Assignment,
        TargetName::new("altered", false).with_schema("public", false),
        [source],
    );
    let database = ParseOptions::default()
        .with_postgres_catalog(PostgresCatalog::default().with_cast(cast))
        .parse::<PostgreSqlDialect>(
            "CREATE FUNCTION public.altered(integer) RETURNS text LANGUAGE SQL IMMUTABLE AS $$ SELECT 'changed'::text $$;
             CREATE TABLE stored_assignment (value text GENERATED ALWAYS AS (7) STORED);",
        )?;
    let table = database
        .table_by_target(TargetName::new("stored_assignment", false), IdentifierCase::AsWritten)?
        .expect("table exists");
    let column = table.columns(&database)?.next().expect("column exists");
    let expression = column.generation_expression().expect("generated expression");
    let mut context = TruthContext::new(&database, IdentifierCase::AsWritten, None)?;
    let value = evaluate(
        expression,
        &PostgreSqlDialect {},
        &PostgreSqlOptions::default(),
        &mut context,
        &Guarantees::new(),
    )?;
    let target = Type::Builtin(BuiltinType::Text);
    let replanned = context.assigned(value.clone(), Some(target.clone()))?;
    assert_eq!(
        replanned.constant_value(),
        Some(&sql_values::postgres::PgValue::Text("changed".into()))
    );
    let mut bindings = crate::structs::ExpressionBindings::new();
    bindings.insert_root_conversion(
        expression,
        sqlparser_expr_eval::Coercion {
            target: target.clone(),
            steps: alloc::vec![sqlparser_expr_eval::CoercionStep::AutomaticInOut { target }],
        },
    );
    context.source = super::Source::Generated(column);
    context.stored_bindings.push((context.source.address(), Some(bindings)));
    let value = evaluate(
        expression,
        &PostgreSqlDialect {},
        &PostgreSqlOptions::default(),
        &mut context,
        &Guarantees::new(),
    )?;
    let stored = context.generated(column, value)?;
    assert_eq!(stored.constant_value(), Some(&sql_values::postgres::PgValue::Text("7".into())));
    Ok(())
}

#[cfg(feature = "canonicalize")]
#[test]
fn current_user_comparison_does_not_raise() -> Result<(), crate::errors::Error> {
    let database = ParserDB::parse::<PostgreSqlDialect>("")?;
    let expression = sqlparser::parser::Parser::new(&PostgreSqlDialect {})
        .try_with_sql("CAST('ab' AS TEXT) = current_user")?
        .parse_expr()?;
    let context = ExpressionContext::for_expression(
        &expression,
        &crate::structs::ExpressionScope::Empty,
        &database,
        IdentifierCase::AsWritten,
    )?;
    let mut truth = TruthContext::for_semantic(&context, &expression)?;
    let plan = truth.operator_coercions(&expression)?;
    let value = evaluate(
        &expression,
        &PostgreSqlDialect {},
        &PostgreSqlOptions::default(),
        &mut truth,
        &Guarantees::new(),
    )?;
    assert!(!value.may_raise(), "{value:?} {plan:?}");
    Ok(())
}

#[test]
fn domain_casts_raise_what_their_checks_refuse_with() -> Result<(), crate::errors::Error> {
    let database = ParserDB::parse::<PostgreSqlDialect>(
        "CREATE DOMAIN present AS int CHECK (VALUE IS NOT NULL);
         CREATE DOMAIN small_present AS present CHECK (VALUE < 10);
         CREATE DOMAIN positive AS int CHECK (VALUE > 0);
         CREATE DOMAIN inverse AS int CHECK (1 / VALUE > 0);
         CREATE FUNCTION loops(value int) RETURNS boolean LANGUAGE sql IMMUTABLE
             AS 'SELECT value::looping > 0';
         CREATE DOMAIN looping AS int CHECK (loops(VALUE));",
    )?;
    let violation = Raises::Only(pg::CHECK_VIOLATION);
    for (sql, raises, always) in [
        ("NULL::present", violation, true),
        ("NULL::small_present", violation, true),
        ("(CASE WHEN random() > 0.5 THEN 1 ELSE -1 END)::positive", violation, false),
        ("0::inverse", Raises::Only(pg::DIVISION_BY_ZERO), true),
        ("(CASE WHEN random() > 0.5 THEN 0 ELSE -1 END)::inverse", Raises::Any, false),
        ("1::positive", Raises::Never, false),
        // A check casting to its own domain recurses until PostgreSQL raises.
        ("1::looping", Raises::Any, false),
    ] {
        let expression = sqlparser::parser::Parser::new(&PostgreSqlDialect {})
            .try_with_sql(sql)?
            .parse_expr()?;
        let mut context = TruthContext::new(&database, IdentifierCase::AsWritten, None)?;
        let value = evaluate(
            &expression,
            &PostgreSqlDialect {},
            &PostgreSqlOptions::default(),
            &mut context,
            &Guarantees::new(),
        )?;
        assert_eq!((value.raises(), value.always_raises()), (raises, always), "{sql}");
    }
    Ok(())
}

#[test]
fn an_array_of_a_domain_raises_what_its_elements_may() -> Result<(), crate::errors::Error> {
    let database = ParserDB::parse::<PostgreSqlDialect>(
        "CREATE DOMAIN refused AS int CHECK (false);
         CREATE DOMAIN positive AS int CHECK (VALUE > 0);",
    )?;
    // The evaluation lists no element, and an empty array passes, so even
    // a check refusing every element refuses only some arrays.
    for name in ["refused", "positive"] {
        let domain =
            database.domains().find(|domain| domain.name() == name).expect("the domain exists");
        let array = Evaluation::new(None, false, Raises::Never, Values::Unlisted(Unlisted::any()));
        let checked =
            domain_checked(&database, IdentifierCase::AsWritten, domain, true, array, &[])?;
        let refused = (checked.raises(), checked.always_raises());
        assert_eq!(refused, (Raises::Only(pg::CHECK_VIOLATION), false), "{name}");
    }
    Ok(())
}

#[test]
fn an_assignment_without_a_cast_always_raises() -> Result<(), crate::errors::Error> {
    let database = ParserDB::parse::<PostgreSqlDialect>("")?;
    let mut context = TruthContext::new(&database, IdentifierCase::AsWritten, None)?;
    let value = Evaluation::known(
        sql_values::postgres::PgValue::Integer(1),
        Type::Builtin(BuiltinType::Integer),
    );
    let converted = context.assigned(value, Some(Type::Builtin(BuiltinType::Date)))?;
    assert_eq!((converted.raises(), converted.always_raises()), (Raises::Any, true));
    Ok(())
}

#[test]
fn an_unset_setting_read_without_missing_ok_raises_42704() -> Result<(), crate::errors::Error> {
    use crate::structs::{Deployment, SessionSetting, SettingValue};

    let database = ParserDB::parse::<PostgreSqlDialect>("")?;
    let setting =
        SessionSetting::value("app.installation_id", SettingValue::Scalar(DataType::Text))
            .expect("setting")
            .may_be_unset();
    let deployment = Deployment::new("authenticator", ["app"], [setting]).expect("deployment");
    let unset = Raises::Only(pg::UNDEFINED_OBJECT);
    for (sql, raises) in [
        ("current_setting('app.installation_id')", unset),
        ("NULLIF(current_setting('app.installation_id'), '')", unset),
        ("current_setting('app.installation_id', true)", Raises::Never),
    ] {
        let expression = sqlparser::parser::Parser::new(&PostgreSqlDialect {})
            .try_with_sql(sql)?
            .parse_expr()?;
        let mut context = TruthContext::new(&database, IdentifierCase::AsWritten, None)?;
        context.deployment = Some(&deployment);
        let value = evaluate(
            &expression,
            &PostgreSqlDialect {},
            &PostgreSqlOptions::default(),
            &mut context,
            &Guarantees::new(),
        )?;
        assert_eq!(value.raises(), raises, "{sql}");
    }
    Ok(())
}
