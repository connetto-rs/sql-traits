//! Submodule providing utilities for SQL traits.

mod admits;
pub use admits::{Refused, admits};

mod canonical_data_type;
pub use canonical_data_type::canonical_data_type;
mod normalize_postgres_type;
pub use normalize_postgres_type::normalize_postgres_type;
pub(crate) use normalize_postgres_type::{builtin_identity, normalize_postgres_type_cow};
mod normalize_sqlparser_type;
pub use normalize_sqlparser_type::normalize_sqlparser_type;
pub(crate) mod call_sites;
pub(crate) mod call_typing;
pub(crate) mod coercion;
pub mod columns_in_expression;
pub use columns_in_expression::columns_in_expression;
mod last_str;
pub use last_str::last_str;
mod is_identity;
pub(crate) use is_identity::identity_generation;
pub use is_identity::is_identity;
mod common_snake_affix;
pub use common_snake_affix::{common_column_name_snake_prefix, common_column_name_snake_suffix};
pub(crate) mod figured_names;
pub use figured_names::figured_output_name;
pub mod fingerprint_type_token;
pub mod identifier_resolution;
pub(crate) mod numeric_literal;
pub(crate) mod object_name;
pub(crate) mod operator_typing;
pub(crate) mod postgres_format_type;
mod postgres_null_returning;
pub(crate) mod postgres_types;
pub(crate) mod quote_identifier;
pub use quote_identifier::quote_identifier;
pub(crate) mod type_modifier;
pub(crate) use postgres_null_returning::{null_only_on_null_input, null_returning_positions};
pub use postgres_null_returning::{
    postgres_null_only_on_null_input, postgres_null_returning_arguments,
};
mod output_from_wildcard;
pub(crate) use output_from_wildcard::output_from_wildcard;
pub mod scalar_family;
pub(crate) mod search_path_text;
pub(crate) mod setting_syntax;
pub(crate) mod text_literal;
pub use sqlparser_walk as walk;
pub(crate) mod with_scopes;
