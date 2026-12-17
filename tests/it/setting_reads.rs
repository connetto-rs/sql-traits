//! A setting read recognised once per deployment, then read under one request.
#![expect(
    clippy::unwrap_used,
    clippy::panic,
    reason = "Tests require parsed fixtures and report an unexpected read by its form."
)]

use sql_traits::{errors::Error, prelude::*};
use sqlparser::{
    ast::{DataType, Expr, Ident, ObjectName},
    dialect::PostgreSqlDialect,
    parser::Parser,
};

const USER: &str = "0b8ea0c1-7a5e-4b1f-9c2d-3e4f5a6b7c8d";
const NOBODY: &str = "00000000-0000-0000-0000-000000000000";

fn expression(sql: &str) -> Expr {
    Parser::new(&PostgreSqlDialect {}).try_with_sql(sql).unwrap().parse_expr().unwrap()
}

fn named(name: &str) -> DataType {
    DataType::Custom(ObjectName::from(vec![Ident::new(name)]), Vec::new())
}

fn schema() -> Result<ParserDB, Error> {
    ParserDB::parse(
        &PostgreSqlDialect {},
        &format!(
            "CREATE TYPE mood AS ENUM ('calm', 'tense');
         CREATE DOMAIN known_user AS uuid CHECK (VALUE <> '{NOBODY}');
         CREATE DOMAIN lucky_user AS uuid CHECK (random() < 0.5);
         CREATE TABLE t (o INT);"
        ),
    )
}

fn deployment() -> Deployment {
    let setting = |name, value| SessionSetting::value(name, value).unwrap().may_be_unset();
    let claims = SessionSetting::json(
        "app.claims",
        [JsonField::new(["sub"], SettingValue::Caller(DataType::Uuid)).unwrap()],
    )
    .unwrap()
    .may_be_unset();
    Deployment::new(
        "authenticator",
        ["app"],
        [
            setting("app.user_id", SettingValue::Caller(DataType::Uuid))
                .with_absent_value("absent:9a3c"),
            setting("app.known", SettingValue::Caller(named("known_user"))),
            setting("app.lucky", SettingValue::Caller(named("lucky_user"))),
            setting("app.mood", SettingValue::Scalar(named("mood"))),
            claims,
        ],
    )
    .unwrap()
}

/// What a read gives under one request, a value by its output text.
#[derive(Debug)]
enum Expected {
    Value(&'static str),
    Null,
    Raises(&'static str),
    Undecided,
}

#[test]
fn a_recognised_read_answers_one_request_as_truth_under_a_pin_of_its_text() -> Result<(), Error> {
    let db = schema()?;
    let table = db.tables().next().unwrap();
    let deployment = deployment();
    let case = IdentifierCase::AsWritten;
    let user_read = "current_setting('app.user_id', true)";
    let strict_read = "current_setting('app.user_id')";
    let nullified = "NULLIF(current_setting('app.user_id', true), '')::uuid";
    let known = "NULLIF(current_setting('app.known', true), '')::known_user";
    let known_read = "current_setting('app.known', true)";
    let mood = "current_setting('app.mood', true)::mood";
    let mood_read = "current_setting('app.mood', true)";
    let lucky = "current_setting('app.lucky', true)::lucky_user";
    let lucky_read = "current_setting('app.lucky', true)";
    for (form, read, held, expected) in [
        (user_read, user_read, Some(USER), Expected::Value(USER)),
        (user_read, user_read, Some(""), Expected::Value("")),
        (user_read, user_read, None, Expected::Null),
        (strict_read, strict_read, Some(USER), Expected::Value(USER)),
        (strict_read, strict_read, None, Expected::Raises("42704")),
        ("NULLIF(current_setting('app.user_id', true), '')", user_read, Some(""), Expected::Null),
        (nullified, user_read, Some(USER), Expected::Value(USER)),
        (nullified, user_read, Some(""), Expected::Null),
        (nullified, user_read, None, Expected::Null),
        (nullified, user_read, Some("absent:9a3c"), Expected::Raises("22P02")),
        (
            "(NULLIF(current_setting('app.user_id'::text, true), ''::text))::uuid",
            user_read,
            Some(USER),
            Expected::Value(USER),
        ),
        (
            "CAST(current_setting('app.user_id', true) AS uuid)",
            user_read,
            Some(""),
            Expected::Raises("22P02"),
        ),
        (
            "NULLIF(current_setting('app.user_id'), '')::uuid",
            strict_read,
            None,
            Expected::Raises("42704"),
        ),
        (known, known_read, Some(USER), Expected::Value(USER)),
        (known, known_read, Some(NOBODY), Expected::Raises("23514")),
        (known, known_read, Some(""), Expected::Null),
        (mood, mood_read, Some("calm"), Expected::Value("calm")),
        (mood, mood_read, Some("glad"), Expected::Raises("22P02")),
        (lucky, lucky_read, Some(USER), Expected::Undecided),
    ] {
        let written = expression(form);
        let recognised = deployment.setting_read(&db, &written, case)?.unwrap();
        let answer = recognised.read(held)?;
        let label = format!("{form} under {held:?}");
        let probe = match (&expected, &answer) {
            (Expected::Value(text), RequestValue::Value(value)) if value.to_string() == *text => {
                // The truth reads a cast of a pinned text to a domain as a
                // value the domain admits, which it does not compare.
                if recognised.data_type() == &named("known_user") {
                    format!("({form}) IS NOT NULL")
                } else {
                    format!("({form}) IS NOT DISTINCT FROM '{text}'::{}", recognised.data_type())
                }
            }
            (Expected::Null, RequestValue::Null)
            | (Expected::Undecided, RequestValue::Undecided) => format!("({form}) IS NULL"),
            (Expected::Raises(code), RequestValue::Raises(raised)) if raised.as_str() == *code => {
                format!("({form}) IS NULL")
            }
            _ => panic!("{label} reads {answer:?}, expected {expected:?}"),
        };
        let pin = match held {
            Some(text) => Some(expression(&format!("{read} = '{text}'"))),
            None if read.ends_with("true)") => Some(expression(&format!("{read} IS NULL"))),
            None => None,
        };
        let mut assumptions = vec![Assumption::Deployment(&deployment)];
        if let Some(pin) = &pin {
            assumptions.push(Assumption::Expression { expression: pin, outcomes: Outcomes::TRUE });
        }
        let truth = table.truth_under(&db, &expression(&probe), case, &assumptions)?;
        match (&expected, &pin) {
            (Expected::Raises(_), Some(_)) => assert_eq!(truth.raising, Raising::Always, "{label}"),
            // No assumption leaves a read without `missing_ok` unset, so the
            // truth admits the raise among the texts a request may set.
            (Expected::Raises(_), None) => assert_ne!(truth.raising, Raising::Never, "{label}"),
            (Expected::Undecided, _) => assert_eq!(truth.raising, Raising::Sometimes, "{label}"),
            _ => {
                let held = ExpressionTruth { outcomes: Outcomes::TRUE, raising: Raising::Never };
                assert_eq!(truth, held, "{label}");
            }
        }
    }
    Ok(())
}

#[test]
fn a_recognised_read_types_what_it_gives() -> Result<(), Error> {
    let db = schema()?;
    let deployment = deployment();
    for (form, setting, data_type) in [
        ("current_setting('app.user_id', true)", "app.user_id", DataType::Text),
        ("NULLIF(current_setting('APP.USER_ID'), '')", "app.user_id", DataType::Text),
        ("NULLIF(current_setting('app.user_id', true), '')::uuid", "app.user_id", DataType::Uuid),
        ("current_setting('app.mood', true)::mood", "app.mood", named("mood")),
    ] {
        let written = expression(form);
        let read = deployment.setting_read(&db, &written, IdentifierCase::AsWritten)?.unwrap();
        assert_eq!(read.data_type(), &data_type, "{form}");
        assert_eq!(read.setting().name(), setting, "{form}");
    }
    Ok(())
}

#[test]
fn only_reads_of_declared_settings_in_modelled_forms_are_recognised() -> Result<(), Error> {
    let db = schema()?;
    let deployment = deployment();
    for form in [
        "current_setting('app.claims', true)::json ->> 'sub'",
        "(current_setting('app.claims', true)::json ->> 'sub')::uuid",
        "current_setting('app.user_id', true)::int",
        "current_setting('app.tenant_id', true)",
        "upper(current_setting('app.user_id', true))",
        "NULLIF(current_setting('app.user_id', true), 'x')",
    ] {
        let written = expression(form);
        assert!(
            deployment.setting_read(&db, &written, IdentifierCase::AsWritten)?.is_none(),
            "{form}"
        );
    }
    Ok(())
}
