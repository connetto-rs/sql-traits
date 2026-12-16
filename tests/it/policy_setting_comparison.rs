//! Comparisons of a column with a value of the request written in a condition
//! on a table's rows, read by [`TableLike::setting_comparison`].

#![expect(clippy::expect_used, clippy::panic, reason = "a test fails by panicking")]

use sql_traits::{
    errors::{HelperSetError, ReadSubject},
    prelude::*,
};
use sqlparser::{
    ast::{DataType, Expr, InTarget, SetExpr},
    dialect::PostgreSqlDialect,
    parser::Parser,
};

const SCHEMA: &str = "CREATE ROLE app;
    CREATE TABLE docs (
        id INT PRIMARY KEY,
        owner TEXT NOT NULL,
        editor TEXT,
        installation UUID,
        tier TEXT
    );
    CREATE TABLE members (group_id TEXT, user_id TEXT, doc_id INT);
    CREATE TABLE links (namespace_id UUID, id UUID);
    ALTER TABLE docs ENABLE ROW LEVEL SECURITY;
    CREATE POLICY docs_owned ON docs FOR SELECT TO app
        USING (owner = current_setting('app.user_id', true));
    CREATE POLICY docs_shared ON docs FOR SELECT TO app
        USING (id IN (SELECT doc_id FROM members
            WHERE members.group_id = ANY (string_to_array(current_setting('app.subjects', true), ','))));";

fn deployment() -> Deployment {
    let setting = |name: &str, value| SessionSetting::value(name, value).expect("a custom name");
    let link_fields = ["namespace_id", "id"]
        .into_iter()
        .map(|name| RowField { name: name.into(), data_type: DataType::Uuid })
        .collect();
    Deployment::new(
        "app",
        ["app"],
        [
            setting("app.user_id", SettingValue::Caller(DataType::Text)),
            setting(
                "app.installation",
                SettingValue::Principal { kind: "installation".into(), identity: DataType::Uuid },
            ),
            setting("app.tier", SettingValue::Scalar(DataType::Text)),
            setting(
                "app.subjects",
                SettingValue::Set {
                    element: DataType::Text,
                    packing: SetPacking::Delimited(",".into()),
                },
            ),
            setting(
                "app.groups",
                SettingValue::Set { element: DataType::Text, packing: SetPacking::JsonArray },
            ),
            setting("app.link_ids", SettingValue::RowSet { fields: link_fields }),
        ],
    )
    .expect("a valid deployment")
}

fn parse(sql: &str) -> Expr {
    Parser::new(&PostgreSqlDialect {})
        .try_with_sql(sql)
        .and_then(|mut parser| parser.parse_expr())
        .expect("the conjunct parses")
}

fn table<'db>(
    database: &'db ParserDB<PostgreSqlDialect>,
    name: &str,
) -> &'db <ParserDB<PostgreSqlDialect> as DatabaseLike>::Table {
    database
        .table_by_target(TargetName::new(name, false), IdentifierCase::AsWritten)
        .expect("the lookup succeeds")
        .expect("the table exists")
}

/// The variant, columns and setting of `compared`, as one line.
fn render(compared: &SettingComparison<'_, ParserDB<PostgreSqlDialect>>) -> String {
    let (variant, columns) = match compared.operands() {
        ComparisonOperands::Caller { column, .. } => ("caller", vec![column]),
        ComparisonOperands::Principal { column, kind, .. } => {
            (if *kind == "installation" { "installation" } else { "principal" }, vec![column])
        }
        ComparisonOperands::Scalar { column, .. } => ("scalar", vec![column]),
        ComparisonOperands::Set { column, packing: SetPacking::Delimited(_), .. } => {
            ("delimited set", vec![column])
        }
        ComparisonOperands::Set { column, packing: SetPacking::JsonArray, .. } => {
            ("json set", vec![column])
        }
        ComparisonOperands::RowSet { columns } => {
            ("rows", columns.iter().map(|(column, _)| column).collect())
        }
    };
    let columns: Vec<&str> = columns.into_iter().map(ColumnLike::column_name).collect();
    format!("{variant} {} {}", columns.join(","), compared.setting().name())
}

/// What `conjunct`, written over `table`, compares, as [`render`] writes it.
fn compared(table_name: &str, conjunct: &str) -> Result<Option<String>, HelperSetError> {
    let database = ParserDB::<PostgreSqlDialect>::parse(SCHEMA).expect("the schema parses");
    let deployment = deployment();
    let app = database.role("app").expect("the role exists");
    table(&database, table_name)
        .setting_comparison(&database, &deployment, app, &parse(conjunct))
        .map(|compared| compared.as_ref().map(render))
}

#[test]
fn a_stored_policy_condition_compares_its_column_with_the_caller() {
    let database = ParserDB::<PostgreSqlDialect>::parse(SCHEMA).expect("the schema parses");
    let deployment = deployment();
    let app = database.role("app").expect("the role exists");
    let docs = table(&database, "docs");
    let policy = docs
        .policies(&database)
        .expect("the table is in the database")
        .find(|policy| policy.name() == "docs_owned")
        .expect("the policy exists");
    let condition =
        policy.using_expression(&database).expect("the lookup succeeds").expect("a condition");
    let compared = docs
        .setting_comparison(&database, &deployment, app, condition)
        .expect("the condition is read")
        .expect("the owner is compared with the caller");
    assert_eq!(render(&compared), "caller owner app.user_id");
    assert!(!compared.raises_when_unset());
}

#[test]
fn every_kind_of_declared_setting_is_compared_from_a_condition() {
    let cases = [
        ("docs", "owner = current_setting('app.user_id', true)", "caller owner app.user_id"),
        ("docs", "current_setting('app.user_id', true) = owner", "caller owner app.user_id"),
        ("docs", "docs.owner = current_setting('app.user_id')", "caller owner app.user_id"),
        (
            "docs",
            "installation = current_setting('app.installation', true)::uuid",
            "installation installation app.installation",
        ),
        (
            "docs",
            "NULLIF(current_setting('app.installation', true), '')::uuid = docs.installation",
            "installation installation app.installation",
        ),
        ("docs", "tier = current_setting('app.tier', true)", "scalar tier app.tier"),
        ("docs", "tier = lower(current_setting('app.tier', true))", "scalar tier app.tier"),
        (
            "members",
            "group_id = ANY (string_to_array(current_setting('app.subjects', true), ','))",
            "delimited set group_id app.subjects",
        ),
        (
            "members",
            "members.group_id IN (SELECT jsonb_array_elements_text(current_setting('app.groups', true)::jsonb))",
            "json set group_id app.groups",
        ),
        (
            "links",
            "(links.namespace_id, id) IN (SELECT * FROM jsonb_to_recordset(current_setting('app.link_ids', true)::jsonb) AS link(namespace_id uuid, id uuid))",
            "rows namespace_id,id app.link_ids",
        ),
    ];
    for (table_name, conjunct, expected) in cases {
        assert_eq!(
            compared(table_name, conjunct).expect("the conjunct is read").as_deref(),
            Some(expected),
            "{conjunct}"
        );
    }
}

#[test]
fn a_deparsed_conjunct_compares_what_its_written_form_compares() {
    let cases = [
        ("docs", "owner = current_setting('app.user_id'::text, true)", "caller owner app.user_id"),
        (
            "docs",
            "owner = current_setting(CAST('app.user_id' AS text))",
            "caller owner app.user_id",
        ),
        ("docs", "owner = current_setting(text 'app.user_id', true)", "caller owner app.user_id"),
        (
            "docs",
            "(NULLIF(current_setting('app.installation'::text, true), ''::text))::uuid = docs.installation",
            "installation installation app.installation",
        ),
        (
            "docs",
            "tier = lower(current_setting('app.tier'::pg_catalog.text, true))",
            "scalar tier app.tier",
        ),
        (
            "members",
            "group_id = ANY (string_to_array(current_setting('app.subjects'::text, true), ','::text))",
            "delimited set group_id app.subjects",
        ),
        (
            "members",
            "members.group_id IN (SELECT jsonb_array_elements_text((current_setting('app.groups'::text, true))::jsonb))",
            "json set group_id app.groups",
        ),
    ];
    for (table_name, conjunct, expected) in cases {
        assert_eq!(
            compared(table_name, conjunct).expect("the conjunct is read").as_deref(),
            Some(expected),
            "{conjunct}"
        );
    }
}

#[test]
fn a_setting_name_or_delimiter_cast_to_another_type_compares_nothing() {
    for (table_name, conjunct) in [
        // `varchar(3)` cuts the name to `app`.
        ("docs", "owner = current_setting('app.user_id'::varchar(3), true)"),
        ("docs", "owner = current_setting('app.user_id'::varchar, true)"),
        ("docs", "owner = current_setting(CAST('app.user_id' AS name), true)"),
        (
            "members",
            "group_id = ANY (string_to_array(current_setting('app.subjects', true), ','::varchar(1)))",
        ),
        (
            "docs",
            "NULLIF(current_setting('app.installation', true), ''::varchar(1))::uuid = installation",
        ),
    ] {
        assert_eq!(
            compared(table_name, conjunct).expect("the conjunct is read"),
            None,
            "{conjunct}"
        );
    }
}

#[test]
fn the_conjunct_of_a_membership_subquery_compares_the_member_column() {
    let database = ParserDB::<PostgreSqlDialect>::parse(SCHEMA).expect("the schema parses");
    let deployment = deployment();
    let app = database.role("app").expect("the role exists");
    let policy = table(&database, "docs")
        .policies(&database)
        .expect("the table is in the database")
        .find(|policy| policy.name() == "docs_shared")
        .expect("the policy exists");
    let condition =
        policy.using_expression(&database).expect("the lookup succeeds").expect("a condition");
    let Expr::In { target: InTarget::Subquery(subquery), .. } = condition else {
        panic!("{condition}")
    };
    let SetExpr::Select(select) = subquery.body.as_ref() else { panic!("{subquery}") };
    let conjunct = select.selection.as_ref().expect("the subquery filters its rows");
    let compared = table(&database, "members")
        .setting_comparison(&database, &deployment, app, conjunct)
        .expect("the conjunct is read")
        .expect("the member column is compared with the subject set");
    assert_eq!(render(&compared), "delimited set group_id app.subjects");
}

#[test]
fn a_conjunct_comparing_no_setting_with_a_column_of_the_table_answers_none() {
    for (table_name, conjunct) in [
        ("docs", "owner = editor"),
        ("docs", "owner = 'alice'"),
        ("docs", "id > 3"),
        ("docs", "owner <> current_setting('app.user_id', true)"),
        ("docs", "members.user_id = current_setting('app.user_id', true)"),
        ("members", "group_id = ANY (ARRAY['a', 'b'])"),
    ] {
        assert_eq!(
            compared(table_name, conjunct).expect("the conjunct is read"),
            None,
            "{conjunct}"
        );
    }
}

#[test]
fn a_setting_the_deployment_does_not_declare_as_compared_is_refused() {
    let undeclared = compared("docs", "owner = current_setting('app.unknown', true)")
        .expect_err("the setting is undeclared");
    assert!(
        matches!(
            &undeclared,
            HelperSetError::UndeclaredSetting { subject: ReadSubject::Condition(table), setting }
                if table == "public.docs" && setting == "app.unknown"
        ),
        "{undeclared:?}"
    );
    assert!(undeclared.to_string().starts_with("condition on `public.docs` "), "{undeclared}");

    let set_as_one = compared("members", "group_id = current_setting('app.subjects', true)")
        .expect_err("a set is no single value");
    assert!(
        matches!(&set_as_one, HelperSetError::SettingNotSingle { subject: ReadSubject::Condition(table), .. } if table == "public.members"),
        "{set_as_one:?}"
    );
}
