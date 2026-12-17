//! Submodule providing traits for describing SQL-like entities.

pub mod column;
pub mod data_type;
pub mod database;
pub mod dialect;
mod row_security;
pub mod table;
pub mod type_match;
use core::fmt::Debug;

pub use column::{
    CollationMatch, ColumnCollation, ColumnLike, CreatedFromQuery, IdentityGeneration,
    MySqlCollationPadding, NamedColumnCollation,
};
pub use data_type::{
    ArrayDimension, BinarySend, CharacterLengthUnit, DataTypeLike, EnumWidth, Enumeration,
    EnumerationKind, EnumerationMember, IntervalFields, MapEntry, StructureKind, StructuredField,
    TypeModifier, VectorKind, VectorType,
};
pub mod index;
pub use database::{DatabaseLike, Relation};
pub use dialect::{DialectLike, ParserDialect};
pub use index::{IndexLike, TableIndexLike};
pub use table::{PartitionStrategy, TableLike};
pub use type_match::{TypeMatch, TypeMatchLike};
pub mod check_constraint;
pub use check_constraint::CheckConstraintLike;
pub mod unique_index;
pub use unique_index::UniqueIndexLike;
pub mod foreign_key;
pub use foreign_key::ForeignKeyLike;
pub mod function_like;
pub use function_like::FunctionLike;
pub mod cast;
pub use cast::{CastContext, CastLike, CastMethod};
pub mod operator;
pub use operator::{OperatorKind, OperatorLike};
pub mod trigger;
pub use trigger::TriggerLike;
pub mod rule;
pub use rule::RuleLike;
pub mod extension;
pub use extension::ExtensionLike;
pub mod domain;
pub use domain::DomainLike;
pub mod domain_constraint;
pub use domain_constraint::DomainConstraintLike;
pub mod user_defined_type;
pub use user_defined_type::{UserDefinedTypeKind, UserDefinedTypeLike};
pub mod policy;
pub use policy::PolicyLike;
pub mod role;
pub use role::{RoleLike, RolePrivilege};
pub mod role_membership;
pub use role_membership::RoleMembershipLike;
pub mod schema;
pub use schema::SchemaLike;
pub mod sequence;
pub use sequence::{SequenceLike, SequenceOrigin, SequenceOwner};
pub mod grant;
pub use grant::{ColumnGrantLike, GrantLike, TableGrantLike};
pub mod data_statement;
pub use data_statement::DataStatementLike;
pub mod dql;
pub use dql::DQLLike;
pub mod dml;
pub use dml::{DMLLike, DmlKind, DmlStatement};
pub mod view;
pub use view::ViewLike;

/// The provenance of a catalog object.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CatalogOrigin {
    /// An object supplied by the database's builtin catalog.
    Builtin,
    /// An object introduced by a declaration.
    Declared,
    /// The catalog does not report provenance.
    Unknown,
}

/// Trait for associating a metadata struct to a given type.
pub trait Metadata {
    /// The associated metadata type.
    type Meta: Clone + Debug + Send + Sync;
}

impl<M: Metadata> Metadata for &M {
    type Meta = M::Meta;
}

impl<M: Metadata> Metadata for alloc::sync::Arc<M> {
    type Meta = M::Meta;
}
