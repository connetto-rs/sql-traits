//! Submodule providing implementations of the traits defined in the `traits`
//! module.

mod sqlparser;

pub(crate) use sqlparser::{
    BodyNames, BodyPath, HelperSetReader, PathTrust, PrivilegeKind, SiteSource, TextBody,
    TypeReach, assigned_column_keys, atomic_statements, block_nodes, body_calls, body_expression,
    body_reads, body_site_source, body_unqualified_names, bound_domain, bound_user_type,
    cascade_fired, check_enforced, checked_value_lists, domain_in_schema, domain_named, dql,
    foreign_key_enforced, foreign_keys_stored_alike, foreign_language, foreign_options_of,
    generation_storage, grant_objects_match, grantee_is_public, grantee_is_session_principal,
    grantee_matches_role, grantees_match, helper_argument, maintenance_body, parameter_value,
    parse_body, parse_text, partition_grantees_for_revoke, plpgsql_sql_sites,
    policy_admits_every_row, schema_domain, schema_matches_table, serial_sequence_type,
    setting_comparison, split_by_column_scope, sql_query_body, trigger_assigned_columns,
    trigger_filled_columns, unconfined_function_read, unconfined_trigger_read, user_type_holds,
    user_type_in_schema, user_type_named, validate_granted_columns, value_analysis, value_flow,
    write_link,
};
pub use sqlparser::{ParserDBDialect, SqlparserDialect, apply_revoke_to_grant};
