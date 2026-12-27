//! Submodule providing implementations of the traits defined in the `traits`
//! module for the `sqlparser` crate.

mod body_calls;
mod body_names;
mod callee_path;
mod check_constraint;
mod column_def;
mod confinement;
mod create_domain;
mod create_extension;
mod create_function;
mod create_index;
mod create_policy;
mod create_role;
mod create_rule;
mod create_table;
mod create_trigger;
mod data_statement;
mod data_type;
mod dialect;
mod dml;
pub(crate) mod dql;
mod dynamic_sites;
mod exclusion_index;
mod foreign_key_constraint;
mod function_body;
mod grant;
mod helper_set;
mod index_clauses;
mod insert_filled;
mod maintenance_body;
mod outside_code;
mod plpgsql_body;
mod role_membership;
mod schema;
mod sequence;
mod site_roles;
mod unique_constraint;
mod user_defined_type;
mod value_flow;
mod view;

pub(crate) use callee_path::PathTrust;
pub(crate) use check_constraint::check_enforced;
pub(crate) use column_def::{foreign_options_of, generation_storage, serial_sequence_type};
pub(crate) use confinement::{
    assigned_column_keys, cascade_fired, checked_value_lists, policy_admits_every_row,
    trigger_assigned_columns, unconfined_function_read, unconfined_trigger_read, write_link,
};
pub(crate) use create_domain::{bound_domain, domain_in_schema, domain_named};
pub(crate) use create_table::parameter_value;
pub(crate) use data_statement::BodyPath;
pub use dialect::{ParserDBDialect, SqlparserDialect};
pub(crate) use dynamic_sites::{
    BodyNames, SiteSource, TypeReach, block_nodes, plpgsql_sql_sites, schema_domain,
};
pub(crate) use foreign_key_constraint::{foreign_key_enforced, foreign_keys_stored_alike};
pub(crate) use function_body::{
    TextBody, atomic_statements, body_calls, body_expression, body_reads, body_site_source,
    body_unqualified_names, foreign_language, parse_body, parse_text, sql_query_body,
};
pub use grant::apply_revoke_to_grant;
pub(crate) use grant::{
    PrivilegeKind, grant_objects_match, grantee_is_public, grantee_is_session_principal,
    grantee_matches_role, grantees_match, partition_grantees_for_revoke, schema_matches_table,
    split_by_column_scope, validate_granted_columns,
};
pub(crate) use helper_set::{Reader as HelperSetReader, helper_argument, setting_comparison};
pub(crate) use insert_filled::trigger_filled_columns;
pub(crate) use maintenance_body::maintenance_body;
pub(crate) use user_defined_type::{
    bound_user_type, user_type_holds, user_type_in_schema, user_type_named,
};
pub(crate) use value_flow::{value_analysis, value_flow};
