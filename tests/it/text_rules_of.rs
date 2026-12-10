//! The collation rules of an expression whose column references the caller
//! resolves, read by [`text_rules_of`].
#![expect(clippy::unwrap_used, reason = "Tests require parsed fixtures.")]

use sql_traits::{errors::Error, prelude::*};
use sqlparser::{
    ast::{DataType, Expr},
    dialect::PostgreSqlDialect,
    parser::Parser,
};

const SCHEMA: &str = r#"CREATE TABLE s9 (
    a TEXT COLLATE "C",
    b TEXT COLLATE "POSIX",
    d TEXT,
    u TEXT COLLATE "en-x-icu"
);"#;

/// The rules of `sql` with each bare name read as the column of `s9` it
/// names, and `derived` as a text value compared under `C`.
fn rules(sql: &str) -> Result<TextRules, Error> {
    let db = ParserDB::parse::<PostgreSqlDialect>(SCHEMA)?;
    let table =
        db.table_by_target(TargetName::new("s9", false), IdentifierCase::AsWritten)?.unwrap();
    let expression: Expr =
        Parser::new(&PostgreSqlDialect {}).try_with_sql(sql).unwrap().parse_expr().unwrap();
    let text = DataType::Text;
    Ok(text_rules_of(&expression, &db, |reference| {
        let Expr::Identifier(name) = reference else { return Ok(None) };
        if name.value == "derived" {
            return Ok(Some(ResolvedReference::Derived { data_type: &text, rules: TextRules::C }));
        }
        let Some(column) = table.columns(&db)?.find(|column| column.column_name() == name.value)
        else {
            return Ok(None);
        };
        Ok(Some(ResolvedReference::Declared {
            data_type: column.data_type(&db),
            collation: column.collation(&db)?,
        }))
    })?)
}

#[test]
fn an_implicit_collation_wins_over_the_database_default() -> Result<(), Error> {
    assert_eq!(rules("d")?, TextRules::DEFAULT);
    for sql in ["a", "lower(a)", "a || d", "CASE WHEN true THEN a ELSE d END", "lower(derived)"] {
        assert_eq!(rules(sql)?, TextRules::C, "{sql}");
    }
    let array = rules("string_to_array(a, ',')")?;
    assert_eq!(array.collation, Collation::C, "an array carries the collation of its text");
    Ok(())
}

#[test]
fn two_implicit_collations_leave_the_collation_unknown() -> Result<(), Error> {
    for sql in ["a || u", "lower(a || u)", "a || b"] {
        assert_eq!(rules(sql)?.collation, Collation::Unknown, "{sql}");
    }
    Ok(())
}

#[test]
fn an_explicit_collation_wins_over_implicit_ones() -> Result<(), Error> {
    let explicit = TextRules { explicit: true, ..TextRules::C };
    for sql in [r#"u COLLATE "C""#, r#"(a || u) COLLATE "C""#, r#"lower((a || u) COLLATE "C")"#] {
        assert_eq!(rules(sql)?, explicit, "{sql}");
    }
    let posix = rules(r#"a COLLATE "POSIX""#)?;
    assert!(posix.explicit && posix.byte_order && posix.identity_equality);
    assert_eq!(rules(r#"d COLLATE "nonexistent""#)?.collation, Collation::Unknown);
    Ok(())
}

#[test]
fn a_resolver_error_ends_the_derivation() -> Result<(), Error> {
    let db = ParserDB::parse::<PostgreSqlDialect>(SCHEMA)?;
    let expression: Expr =
        Parser::new(&PostgreSqlDialect {}).try_with_sql("lower(a)").unwrap().parse_expr().unwrap();
    let refused =
        sql_traits::errors::LookupError::ExpressionNotInQuery { expression: "a".to_owned() };
    let result = text_rules_of(&expression, &db, |_| Err(refused.clone()));
    assert_eq!(result, Err(refused));
    Ok(())
}
