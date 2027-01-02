//! Submodule providing general structs for representing database schemas.

#[cfg_attr(coverage_nightly, coverage(off))]
mod absent;
mod call_resolution;
mod catalog_handles;
mod checked_rows;
mod column_scope;
mod constraint_deferral;
mod declared_virtual_table;
mod default_privilege;
mod definer_read;
mod deployment;
mod dynamic_execution;
mod embedded_sql;
mod exclusion_index;
mod expression_bindings;
pub use expression_bindings::ExpressionBindings;
pub use expression_truth::operations::ExpressionOperations;
mod expression_context;
mod expression_scope;
mod expression_truth;
mod extension_grant;
pub(crate) mod fingerprint;
mod foreign_table_source;
pub mod generic_db;
pub use generic_db::{
    AccessResolution, GenericDB, Meta, ParseOptions, ParserDB, ParserDBBuilder, ParserDBIngestor,
    ParserIngestion, PostgresCatalog, PostgresCatalogCast, PostgresCatalogCollation,
    PostgresCatalogOperator, PostgresCatalogType, SchemaProfile, SqlparserProfile,
    UnresolvedAccessReference,
};
pub(crate) use generic_db::{ConstraintObject, OperatorRow};
mod function_body;
mod function_kind;
mod helper_set;
mod identifier_case;
mod identity;
mod index_key;
mod maintenance_refusal;
mod materialized_view_index;
pub mod metadata;
mod operator_resolution;
mod operators_by_name;
mod partition_bound;
pub(crate) mod plpgsql_flow;
pub(crate) mod plpgsql_scope;
mod plpgsql_site;
pub(crate) mod policy_analysis;
mod policy_expression;
mod privilege_holder;
mod replica_identity;
mod returned_value;
mod revoked_privilege;
mod role_membership;
mod role_setting;
mod row_security;
mod schema;
#[cfg(feature = "canonicalize")]
mod semantic_proofs;
mod sequence;
mod sequence_parameters;
mod sequence_privileges;
mod sqlite_index_column;
mod sqlite_typing;
mod stored_column_values;
mod table_privileges;
mod target_name;
mod text_lengths;
mod transition_table;
mod trigger_assignments;
mod trigger_enablement;
mod trigger_facts;
mod trigger_operation;
mod type_facts;
mod undeclared_row_field;
mod unqualified_name;
mod updatable_view_base;
mod user_defined_type;
mod view;
mod view_check_option;
mod virtual_table_source;
mod write_link;
mod written_call;

pub use absent::Absent;
pub use call_resolution::{ArgumentEvidence, CallResolution, SelectedFunction};
pub use catalog_handles::{CastHandle, CatalogType, FunctionHandle, OperatorHandle};
pub use checked_rows::CheckedRows;
pub use column_scope::{
    ColumnBinding, ColumnDefinition, ColumnDefinitionList, ColumnDefinitionRef,
    ColumnDefinitionScope, ColumnQueryScope, ColumnScope, FunctionResultType, MergedColumn,
    QueryOutput, RangeTableEntry, RelationBinding,
};
pub use constraint_deferral::ConstraintDeferral;
pub use declared_virtual_table::{DeclaredColumn, DeclaredVirtualTable};
pub use default_privilege::{DefaultGrant, DefaultGrantee, DefaultPrivilege, DefaultPrivilegeKind};
pub use definer_read::{DefinerReading, UnconfinedRead, Unconfinement};
pub use deployment::{
    Deployment, JsonField, RequestTimeZone, ResolvedDeployment, RowField, SessionSetting,
    SetPacking, SettingContent, SettingPresence, SettingValue, TimeZoneSource,
};
pub(crate) use deployment::{Held, RequestPresence, RowImplication};
pub use dynamic_execution::{DynamicExecution, DynamicExecutionSites};
pub(crate) use dynamic_execution::{SiteFlow, SiteScope};
pub use embedded_sql::EmbeddedSql;
pub use exclusion_index::ExclusionIndex;
pub use expression_context::{
    ArraySource, AssignedValue, AssignmentResolution, CallApplication, ColumnAssignment,
    CommonTypeApplication, CommonTypeInput, CommonTypeResolution, ExpressionContext,
    JoinComparison, Operand, OperatorApplication,
};
pub(crate) use expression_context::{
    CallRefusal, ReparsePins, Site, applies_operators, array_of, binary_operator_name, column_type,
    declared_type, declared_type_named, is_row, places_call, plain_arguments, prefix_operator_name,
    returns_bool, row_of, type_on_path, view_column,
};
pub use expression_scope::ExpressionScope;
pub use expression_truth::{
    Assumption, DerivedCollation, ExpressionTruth, Raising, RequestValue, ResolvedReference,
    SettingRead, TruthMemo, TruthReader, text_rules_of,
};
pub(crate) use expression_truth::{
    BodyTruth, TruthContext, bound_truth, domain_function_volatility, domain_truth,
    for_each_case_value, holding_checks, site_function_volatility, site_truth,
    stored_check_assumptions, stored_column_values, table_evaluation, table_truth,
};
pub use extension_grant::ExtensionGrant;
pub use fingerprint::{AlgorithmId, FingerprintError, SchemaFingerprint, canonical_bytes_v1};
pub use foreign_table_source::ForeignTableSource;
pub use function_body::{FunctionBody, ParsedBody};
pub use function_kind::{AggregateKind, FunctionKind};
pub use helper_set::{
    AddedRow, AntiJoin, ArmCondition, BodyItem, CalledArm, CallerGate, CapOperand,
    ComparisonOperands, Correlation, ExcludedSet, GrantArm, GrantedTo, GranteeSet, HelperArm,
    HelperCall, HelperSet, HelperSetAnswerer, JoinKey, JoinedRow, LiteralSet, ParentArm, ReadView,
    RequestCondition, RequestNormalization, Restriction, Returned, RowCap, SetCapOperand,
    SetColumn, SetSetting, SetSource, SettingArm, SettingComparison, SettingRows, TableTest,
    TimeBound, TimeComparison, UnsetSetting, WalkArm, WalkDirection,
};
pub use identifier_case::IdentifierCase;
pub use identity::{ColumnIdentity, RelationIdentity};
pub(crate) use identity::{IdentityCounter, KeyIdentity};
pub use index_key::IndexKey;
pub use maintenance_refusal::{BodyExcerpt, MaintenanceRefusal};
pub use materialized_view_index::MaterializedViewIndex;
pub use metadata::{ColumnMetadata, FunctionMetadata, TableAttribute, TableMetadata, ViewMetadata};
pub use operator_resolution::{OperandEvidence, OperandType, OperatorResolution, SelectedOperator};
pub use operators_by_name::OperatorsByName;
pub(crate) use operators_by_name::Signature;
pub use partition_bound::{ListDatum, PartitionBound, RangeDatum};
pub use plpgsql_flow::{
    Definition, DefinitionId, DefinitionSource, DiagnosticsItem, Found, Output, Reaching, Rows,
    TargetStep, VariableRead,
};
pub use plpgsql_scope::{PlPgSqlScope, PlPgSqlVariable, VariableKind};
pub use plpgsql_site::{PlPgSqlLoop, PlPgSqlSite, PlPgSqlSiteRole, PlPgSqlSites};
pub use policy_analysis::{MissingPolicyClause, PolicyAnalysis, PolicyTarget};
pub use policy_expression::PolicyExpression;
pub use privilege_holder::PrivilegeHolder;
pub(crate) use replica_identity::StoredReplicaIdentity;
pub use replica_identity::{ReplicaIdentity, ReplicaIdentityIndex};
pub use returned_value::{ReturnedOutput, ReturnedValue};
pub use revoked_privilege::RevokedPrivilege;
pub use role_membership::RoleMembership;
pub use role_setting::RoleSetting;
pub use row_security::{
    ActingRole, GateFailure, GateTerm, GatedCommand, PolicyClause, RowGate, RowSecurity,
    RowSecurityExemption, RowStatement, RowVersion,
};
pub use schema::Schema;
#[cfg(feature = "canonicalize")]
pub use semantic_proofs::{SemanticProofView, SemanticProofs};
pub use sequence::Sequence;
pub(crate) use sequence::StoredSequenceOwner;
pub use sequence_parameters::{SequenceParameters, SequenceType};
pub use sequence_privileges::SequencePrivileges;
pub use sqlite_index_column::{SqliteIndexColumn, SqliteIndexed};
pub use sqlite_typing::{Affinity, SqliteCall, SqliteConversion, SqliteOperator, StorageClasses};
pub use sqlparser_expr_eval::{Collation, Outcomes, TextRules};
pub use stored_column_values::StoredColumnValues;
pub(crate) use table_privileges::HeldPrivileges;
pub use table_privileges::{ColumnPrivilege, TablePrivileges};
pub use target_name::TargetName;
pub use text_lengths::TextLengths;
pub use transition_table::TransitionTable;
pub use trigger_assignments::{AssignedColumnKey, RowWrite, TriggerAssignments};
pub use trigger_enablement::TriggerEnablement;
pub use trigger_facts::TriggerFacts;
pub(crate) use trigger_operation::TriggerOperation;
pub use type_facts::{DomainFacts, TypeCategory, TypeFacts, TypeKind};
pub use undeclared_row_field::{TriggerRow, UndeclaredRowField};
pub use unqualified_name::UnqualifiedName;
pub use updatable_view_base::{UpdatableViewBase, WrittenRelation};
pub(crate) use user_defined_type::AttributeCollation;
pub use user_defined_type::UserDefinedType;
pub use view::{MaterializedView, View, ViewDeclaration};
pub use view_check_option::ViewCheckOption;
pub use virtual_table_source::VirtualTableSource;
pub(crate) use write_link::WriteEffect;
pub use write_link::WriteLink;
pub use written_call::WrittenCall;
