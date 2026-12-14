//! Submodule containing metadata structs.

mod column_metadata;
pub use column_metadata::ColumnMetadata;
pub(crate) use column_metadata::{ColumnCreation, CreatingQuery, ResolvedCollation};
mod table_metadata;
pub use table_metadata::TableMetadata;
pub(crate) use table_metadata::{
    ConstraintDocumentation, KeyCreation, RecordedConstraintName, revoke_from_owner_entry,
};
mod table_attribute;
pub use table_attribute::TableAttribute;
mod index_metadata;
pub use index_metadata::{IndexMetadata, UniqueIndexMetadata};
mod function_metadata;
pub use function_metadata::FunctionMetadata;
pub(crate) use function_metadata::RangeConstructor;
mod check_metadata;
pub use check_metadata::CheckMetadata;
mod domain_metadata;
pub use domain_metadata::DomainMetadata;
mod sequence_metadata;
pub use sequence_metadata::SequenceMetadata;
mod user_defined_type_metadata;
pub use user_defined_type_metadata::UserDefinedTypeMetadata;
mod expression_calls;
pub use expression_calls::ExpressionCalls;
mod functions_by_name;
pub(crate) use expression_calls::{
    BoundCall, CallChoice, Carried, CarriedNodes, NodeState, OperatorNode, WrittenPins,
    for_each_operator_node, operator_node_count,
};
pub use functions_by_name::FunctionsByName;
mod policy_metadata;
pub use policy_metadata::PolicyMetadata;
pub(crate) use policy_metadata::{ClauseLiterals, UnreadableLiteral};
mod trigger_metadata;
pub use trigger_metadata::TriggerMetadata;
mod view_metadata;
pub use view_metadata::ViewMetadata;
