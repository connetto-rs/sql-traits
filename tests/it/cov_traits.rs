use sql_traits::{errors::Error, prelude::*};
use sqlparser::dialect::PostgreSqlDialect;

#[expect(clippy::expect_used, reason = "The fixture declares these objects.")]
#[test]
fn foreign_domains_and_functions_do_not_gain_membership() -> Result<(), Error> {
    let owner = ParserDB::parse(
        &PostgreSqlDialect {},
        "CREATE DOMAIN amount AS integer DEFAULT 7;
         CREATE FUNCTION amount() RETURNS integer LANGUAGE sql AS 'SELECT 7';",
    )?;
    let foreign = ParserDB::parse(&PostgreSqlDialect {}, "")?;
    let domain = owner.domains().next().expect("domain exists");
    assert!(matches!(
        domain.expression_bindings(&foreign),
        Err(sql_traits::errors::LookupError::ObjectNotInDatabase { .. })
    ));
    let function =
        owner.functions().find(|function| function.name() == "amount").expect("function exists");
    assert_eq!(function.origin(&owner), CatalogOrigin::Declared);
    assert_eq!(function.origin(&foreign), CatalogOrigin::Unknown);
    Ok(())
}

#[test]
fn generated_array_and_catalog_inout_check_volatility() {
    let catalog = PostgresCatalog::default().with_cast(PostgresCatalogCast::through_io(
        TargetName::new("timestamp", false),
        TargetName::new("text", false),
        CastContext::Implicit,
    ));
    for (source, target) in [("timestamp", "text"), ("timestamp[]", "text[]")] {
        let statement = format!(
            "CREATE FUNCTION consume({target}) RETURNS {target} LANGUAGE sql IMMUTABLE AS 'SELECT $1';
             CREATE TABLE records (source {source}, converted {target} GENERATED ALWAYS AS (consume(source)) STORED);"
        );
        let result = ParseOptions::default()
            .with_postgres_catalog(catalog.clone())
            .parse(&PostgreSqlDialect {}, &statement);
        assert!(
            matches!(&result, Err(Error::GenerationExpressionNotImmutable)),
            "{statement}\n{result:?}"
        );
    }
}

#[test]
fn incomplete_type_keywords_stay_quoted() {
    assert_eq!(sql_traits::utils::normalize_postgres_type("\"enum\""), "\"enum\"");
}

#[test]
fn foreign_type_syntax_cannot_gain_collation() {
    assert!(matches!(
        ParserDB::parse(&PostgreSqlDialect {}, "CREATE TABLE records (payload BLOB COLLATE \"C\");"),
        Err(Error::NonCollatableColumnType { column_name, .. }) if &*column_name == "payload"
    ));
}

#[test]
fn stored_type_calls_keep_builtin_cast_meaning() -> Result<(), Error> {
    let database = ParserDB::parse(
        &PostgreSqlDialect {},
        "CREATE DOMAIN amount AS integer CHECK (int4('7') = 7);
         CREATE FUNCTION public.int4(text) RETURNS integer LANGUAGE sql IMMUTABLE AS 'SELECT 9';",
    )?;
    let expression = sqlparser::parser::Parser::new(&PostgreSqlDialect {})
        .try_with_sql("7::amount IS NOT NULL")?
        .parse_expr()?;
    let context = ExpressionContext::for_expression(
        &expression,
        &ExpressionScope::Empty,
        &database,
        IdentifierCase::Folded,
    )?;
    assert_eq!(
        context.truth_under(&expression, &[])?,
        ExpressionTruth { outcomes: Outcomes::TRUE, raising: Raising::Never }
    );
    Ok(())
}

#[expect(
    clippy::expect_used,
    clippy::panic,
    reason = "The fixture declares the generated column and function."
)]
#[test]
fn immutable_inout_selects_the_generated_call() -> Result<(), Error> {
    let catalog = PostgresCatalog::default().with_cast(PostgresCatalogCast::through_io(
        TargetName::new("json", false),
        TargetName::new("jsonb", false),
        CastContext::Implicit,
    ));
    let database = ParseOptions::default().with_postgres_catalog(catalog).parse(&PostgreSqlDialect {},
        "CREATE FUNCTION consume(jsonb) RETURNS boolean LANGUAGE sql IMMUTABLE AS 'SELECT true';
         CREATE FUNCTION consume(text) RETURNS boolean LANGUAGE sql VOLATILE AS 'SELECT false';
         CREATE TABLE records (source json, converted boolean GENERATED ALWAYS AS (consume(source)) STORED);",
    )?;
    let table = database.tables().next().expect("table exists");
    let column = table
        .columns(&database)?
        .find(|column| column.column_name() == "converted")
        .expect("column exists");
    let sqlparser::ast::Expr::Function(call) =
        column.generation_expression().expect("generation exists")
    else {
        panic!("generation calls consume");
    };
    let reached = column.functions_reached_by(call, &database)?.collect::<Vec<_>>();
    assert_eq!(reached.len(), 1);
    assert_eq!(reached[0].argument_type_names(&database).collect::<Vec<_>>(), ["JSONB"]);
    Ok(())
}
