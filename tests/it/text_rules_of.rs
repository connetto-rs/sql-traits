//! The collation a comparison over operands whose column references the
//! caller resolves runs under, read by [`text_rules_of`].
#![expect(clippy::unwrap_used, reason = "Tests require parsed fixtures.")]

use std::borrow::Cow;

use sql_traits::{
    errors::{Error, LookupError},
    prelude::*,
};
use sqlparser::{
    ast::{DataType, Expr},
    dialect::PostgreSqlDialect,
    parser::Parser,
};

const SCHEMA: &str = r#"CREATE TABLE s9 (
    a TEXT COLLATE "C",
    b TEXT COLLATE "POSIX",
    d TEXT,
    u TEXT COLLATE "en-x-icu",
    v TEXT COLLATE "sv-x-icu"
);"#;

fn parsed(sql: &str) -> Expr {
    Parser::new(&PostgreSqlDialect {}).try_with_sql(sql).unwrap().parse_expr().unwrap()
}

/// The collation a comparison over `operands` runs under, each bare name read
/// as the column of `s9` it names, and `derived` as a text value carrying
/// `derived`.
fn derive_with(
    operands: &[&str],
    derived: &ColumnCollation<'static>,
) -> Result<DerivedCollation, Error> {
    let db = ParserDB::<PostgreSqlDialect>::parse(SCHEMA)?;
    let table =
        db.table_by_target(TargetName::new("s9", false), IdentifierCase::AsWritten)?.unwrap();
    let operands: Vec<Expr> = operands.iter().map(|sql| parsed(sql)).collect();
    let operands: Vec<&Expr> = operands.iter().collect();
    let text = Node::<_, PostgreSqlDialect>::new(DataType::Text);
    Ok(text_rules_of(&operands, &db, |reference| -> Result<_, LookupError> {
        let Expr::Identifier(name) = reference else { return Ok(None) };
        if name.value == "derived" {
            let data_type = Cow::Borrowed(&text);
            return Ok(Some(ResolvedReference { data_type, collation: derived.clone() }));
        }
        let Some(column) = table.columns(&db)?.find(|column| column.column_name() == name.value)
        else {
            return Ok(None);
        };
        Ok(Some(ResolvedReference {
            data_type: Cow::Borrowed(column.data_type(&db)),
            collation: column.collation(&db)?,
        }))
    })?)
}

/// The rules of `sql` alone, with `derived` carrying the database default.
fn rules(sql: &str) -> Result<TextRules, Error> {
    Ok(derive_with(&[sql], &ColumnCollation::DatabaseDefault)?.rules)
}

#[test]
fn an_implicit_collation_wins_over_the_database_default() -> Result<(), Error> {
    assert_eq!(rules("d")?, TextRules::DEFAULT);
    for sql in ["a", "lower(a)", "a || d", "CASE WHEN true THEN a ELSE d END"] {
        assert_eq!(rules(sql)?, TextRules::C, "{sql}");
    }
    let array = rules("string_to_array(a, ',')")?;
    assert_eq!(array.collation, Collation::C, "an array carries the collation of its text");
    assert_eq!(derive_with(&["a", "d"], &ColumnCollation::DatabaseDefault)?.rules, TextRules::C);
    Ok(())
}

#[test]
fn two_implicit_collations_leave_the_collation_unknown() -> Result<(), Error> {
    for sql in ["a || u", "lower(a || u)", "a || b"] {
        assert_eq!(rules(sql)?.collation, Collation::Unknown, "{sql}");
    }
    for operands in [["a", "u"], ["u", "v"], ["lower(u)", "v"]] {
        let derived = derive_with(&operands, &ColumnCollation::DatabaseDefault)?;
        assert_eq!(derived.rules.collation, Collation::Unknown, "{operands:?}");
        assert_eq!(derived.collation, ColumnCollation::Unknown, "{operands:?}");
    }
    Ok(())
}

/// A reference the resolver leaves unsettled may hold text under any
/// collation, which no other operand settles.
#[test]
fn an_unsettled_reference_leaves_the_collation_unknown() -> Result<(), Error> {
    for sql in [
        "nosuch",
        "lower(nosuch)",
        "nosuch || a",
        "nosuch || d",
        "CASE WHEN true THEN nosuch END",
        "nosuch::text",
    ] {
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
    let across = derive_with(&["u", r#"v COLLATE "C""#], &ColumnCollation::DatabaseDefault)?;
    assert_eq!(across.rules, explicit);
    Ok(())
}

#[test]
fn a_derived_collation_carries_into_another_derivation() -> Result<(), Error> {
    let inner = derive_with(&["lower(u)"], &ColumnCollation::DatabaseDefault)?;
    assert!(inner.rules.identity_equality && !inner.rules.byte_order);
    let same = derive_with(&["derived", "u"], &inner.collation)?;
    assert_eq!(same.rules, inner.rules);
    assert_eq!(same.collation, inner.collation);
    let other = derive_with(&["derived", "v"], &inner.collation)?;
    assert_eq!(other.rules.collation, Collation::Unknown);
    let c = derive_with(&["a"], &ColumnCollation::DatabaseDefault)?;
    assert_eq!(derive_with(&["lower(derived)"], &c.collation)?.rules, TextRules::C);
    Ok(())
}

/// Text without a collation, such as a `UNION ALL` column over arms with
/// different implicit collations, compares under the collation another
/// operand carries.
#[test]
fn text_without_a_collation_takes_another_operands() -> Result<(), Error> {
    let absent = ColumnCollation::Absent;
    let alone = derive_with(&["lower(derived)"], &absent)?;
    assert_eq!(alone.rules, TextRules::ABSENT);
    assert_eq!(alone.collation, absent);
    let u = derive_with(&["u"], &absent)?;
    for sql in ["derived || u", "u || lower(derived)"] {
        assert_eq!(derive_with(&[sql], &absent)?, u, "{sql}");
    }
    assert_eq!(derive_with(&["derived", "a"], &absent)?.rules, TextRules::C);
    assert_eq!(derive_with(&["derived || d"], &absent)?.rules, TextRules::DEFAULT);
    Ok(())
}

#[test]
fn a_resolver_error_ends_the_derivation() -> Result<(), Error> {
    let db = ParserDB::<PostgreSqlDialect>::parse(SCHEMA)?;
    let expression = parsed("lower(a)");
    let refused = LookupError::ExpressionNotInQuery { expression: "a".to_owned() };
    let result = text_rules_of(&[&expression], &db, |_| Err(refused.clone()));
    assert_eq!(result, Err(refused));
    Ok(())
}
