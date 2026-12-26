//! A deployment a person writes as JSON, read through the constructors that
//! validate it.

#![cfg(feature = "serde")]
#![allow(clippy::expect_used)]

use sql_traits::{errors::DeploymentError, prelude::*};
use sqlparser::ast::DataType;

/// The error reading `text` as a deployment, as its message.
fn refusal(text: &str) -> String {
    serde_json::from_str::<Deployment>(text).expect_err("the deployment is refused").to_string()
}

#[test]
fn a_written_deployment_reads_as_the_constructors_build_it() -> Result<(), DeploymentError> {
    let read: Deployment = serde_json::from_str(
        r#"{
          "login_role": "app_login",
          "acting_roles": ["app_user"],
          "settings": [
            {"name": "app.current_user_id", "value": {"caller": "uuid"}, "absent_value": "absent:9a3c"},
            {"name": "request.jwt.claims", "json": [{"path": ["sub"], "value": {"caller": "uuid"}}], "may_be_unset": true}
          ],
          "default_time_zone": "UTC"
        }"#,
    )
    .expect("a valid deployment");
    let built = Deployment::new(
        "app_login",
        ["app_user"],
        [
            SessionSetting::value("app.current_user_id", SettingValue::Caller(DataType::Uuid))?
                .with_absent_value("absent:9a3c"),
            SessionSetting::json(
                "request.jwt.claims",
                [JsonField::new(["sub"], SettingValue::Caller(DataType::Uuid))?],
            )?
            .may_be_unset(),
        ],
    )?
    .with_default_time_zone("UTC")?;
    assert_eq!(read, built);
    Ok(())
}

#[test]
fn every_builder_input_round_trips() -> Result<(), DeploymentError> {
    let optional = |name: &str| {
        SessionSetting::value(name, SettingValue::Scalar(DataType::Uuid))
            .map(SessionSetting::may_be_unset)
    };
    let original = Deployment::new(
        "login",
        ["reader", "writer"],
        [
            optional("app.installation_namespace_id")?,
            optional("app.installation_id")?,
            SessionSetting::value(
                "app.subjects",
                SettingValue::Set { element: DataType::Text, packing: SetPacking::JsonArray },
            )?
            .with_absent_value("[]"),
            SessionSetting::json(
                "request.jwt.claims",
                [JsonField::new(["app_metadata", "tenant"], SettingValue::Scalar(DataType::Text))?],
            )?,
        ],
    )?
    .connected_to("app")
    .with_default_time_zone("Europe/Rome")?
    .with_search_path("\"$user\", api, public")?
    .with_acting_role_settings()
    .with_set_within("authz.capped('writer')", "authz.capped('reader')")?
    .with_row_implication(
        "public",
        "Resources",
        "id IN (SELECT authz.capped('writer'))",
        "id IN (SELECT authz.capped('reader')) OR kind = 'open'",
    )?
    .with_settings_set_together(["APP.INSTALLATION_ID", "app.installation_namespace_id"])?
    .with_functions_touching_no_table(["same_unit", "Mixed_Case"]);

    let text = serde_json::to_string(&original).expect("a deployment writes as JSON");
    let restored: Deployment = serde_json::from_str(&text).expect("what was written reads back");
    assert_eq!(restored, original);
    assert_eq!(serde_json::to_string(&restored).expect("writes again"), text);
    assert!(restored.sets_together("app.installation_id", "app.installation_namespace_id"));
    Ok(())
}

#[test]
fn a_bare_deployment_writes_only_its_constructor_keys() -> Result<(), DeploymentError> {
    let bare = Deployment::new("login", ["reader"], [])?;
    assert_eq!(
        serde_json::to_value(&bare).expect("writes as JSON"),
        serde_json::json!({"login_role": "login", "acting_roles": ["reader"], "settings": []}),
    );
    Ok(())
}

#[test]
fn what_the_constructors_refuse_reading_refuses() {
    for (text, expected) in [
        (r#"{"login_role": "l", "acting_roles": []}"#, "acting role"),
        (
            r#"{"login_role": "l", "acting_roles": ["a"], "settings": [{"name": "nodot", "value": {"scalar": "text"}}]}"#,
            "nodot",
        ),
        (
            r#"{"login_role": "l", "acting_roles": ["a"], "settings": [{"name": "app.claims", "json": [{"path": [], "value": {"scalar": "text"}}]}]}"#,
            "at least one key",
        ),
        (
            r#"{"login_role": "l", "acting_roles": ["a"], "settings": [{"name": "app.claims", "json": []}]}"#,
            "declares no field",
        ),
        (
            r#"{"login_role": "l", "acting_roles": ["a"], "default_time_zone": "Nowhere/Atlantis"}"#,
            "Nowhere/Atlantis",
        ),
        (r#"{"login_role": "l", "acting_roles": ["a"], "search_path": "api,"}"#, "api,"),
        (
            r#"{"login_role": "l", "acting_roles": ["a"], "sets_within": [["authz.capped(", "1"]]}"#,
            "cannot be parsed",
        ),
        (
            r#"{"login_role": "l", "acting_roles": ["a"], "row_implications": [{"schema": "public", "table": "t", "condition": "id IN (", "implied": "TRUE"}]}"#,
            "condition `id IN (` cannot be parsed",
        ),
        (
            r#"{"login_role": "l", "acting_roles": ["a"], "set_together": [["app.missing", "app.other"]]}"#,
            "app.missing",
        ),
    ] {
        let error = refusal(text);
        assert!(error.contains(expected), "{error}");
    }
}

#[test]
fn a_setting_holds_exactly_one_of_value_and_json() {
    for setting in [
        r#"{"name": "app.user_id"}"#,
        r#"{"name": "app.user_id", "value": {"caller": "uuid"}, "json": [{"path": ["sub"], "value": {"caller": "uuid"}}]}"#,
    ] {
        let error = refusal(&format!(
            r#"{{"login_role": "l", "acting_roles": ["a"], "settings": [{setting}]}}"#
        ));
        assert!(error.contains("exactly one of `value` and `json`"), "{error}");
    }
}

#[test]
fn unknown_keys_are_refused_at_every_level() {
    for text in [
        r#"{"login_role": "l", "acting_roles": ["a"], "stale": true}"#,
        r#"{"login_role": "l", "acting_roles": ["a"], "row_implications": [{"schema": "public", "table": "t", "condition": "TRUE", "implied": "TRUE", "stale": true}]}"#,
        r#"{"login_role": "l", "acting_roles": ["a"], "settings": [{"name": "app.user_id", "value": {"caller": "uuid"}, "stale": true}]}"#,
        r#"{"login_role": "l", "acting_roles": ["a"], "settings": [{"name": "app.claims", "json": [{"path": ["sub"], "value": {"caller": "uuid"}, "stale": true}]}]}"#,
    ] {
        let error = refusal(text);
        assert!(error.contains("unknown field `stale`"), "{error}");
    }
}
