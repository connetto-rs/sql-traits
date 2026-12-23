//! The kind of schema object a database engine does not have.

use alloc::{borrow::Cow, string::String};
use core::{
    cmp::Ordering,
    convert::Infallible,
    fmt::{self, Debug, Formatter},
    hash::{Hash, Hasher},
    marker::PhantomData,
};

use sqlparser::ast::{
    Action, CreatePolicyCommand, CreatePolicyType, CreateRuleAction, CreateRuleEvent, Expr, Owner,
    Query,
};

use crate::{
    errors::LookupError,
    structs::{ExtensionGrant, PolicyExpression, SequenceParameters, TargetName, WrittenCall},
    traits::{
        CastContext, CastLike, CastMethod, DatabaseLike, DomainLike, Enumeration,
        EnumerationMember, ExtensionLike, IndexLike, Metadata, OperatorKind, OperatorLike,
        PolicyLike, Relation, RuleLike, SequenceLike, SequenceOrigin, SequenceOwner,
        StructuredField, UserDefinedTypeKind, UserDefinedTypeLike, ViewLike,
    },
};

/// A schema object of a kind the engine behind `DB` does not have.
///
/// A [`SchemaProfile`](crate::structs::SchemaProfile) names it for every kind
/// its engine lacks, as in `type Policy = Absent<GenericDB<Self>>` for an
/// engine without row-level security. It stands for policies, rules,
/// extensions, domains, sequences, plain or materialized views and indexes on
/// materialized views. No value of this type can exist, so a database holds
/// none of that kind and every listing of it is empty.
pub struct Absent<DB> {
    /// Leaves the type without values.
    never: Infallible,
    /// Ties the type to its database without owning one, so it is `Send`
    /// and `Sync` whatever `DB` is.
    database: PhantomData<fn() -> DB>,
}

impl<DB> Absent<DB> {
    /// Returns any type, since no `Absent` exists to call this on.
    const fn unreachable<T>(&self) -> T {
        match self.never {}
    }
}

impl<DB> Debug for Absent<DB> {
    fn fmt(&self, _: &mut Formatter<'_>) -> fmt::Result {
        self.unreachable()
    }
}

impl<DB> Clone for Absent<DB> {
    fn clone(&self) -> Self {
        self.unreachable()
    }
}

impl<DB> PartialEq for Absent<DB> {
    fn eq(&self, _: &Self) -> bool {
        self.unreachable()
    }
}

impl<DB> Eq for Absent<DB> {}

impl<DB> PartialOrd for Absent<DB> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl<DB> Ord for Absent<DB> {
    fn cmp(&self, _: &Self) -> Ordering {
        self.unreachable()
    }
}

impl<DB> Hash for Absent<DB> {
    fn hash<H: Hasher>(&self, _: &mut H) {
        match self.never {}
    }
}

impl<DB> Metadata for Absent<DB> {
    type Meta = ();
}

impl<DB: DatabaseLike<Operator = Self>> OperatorLike for Absent<DB> {
    type DB = DB;

    fn target_name(&self) -> TargetName<'_> {
        self.unreachable()
    }

    fn kind(&self) -> OperatorKind {
        self.unreachable()
    }

    fn left_type<'db>(&'db self, _: &'db DB) -> Option<TargetName<'db>> {
        self.unreachable()
    }

    fn right_type<'db>(&'db self, _: &'db DB) -> Option<TargetName<'db>> {
        self.unreachable()
    }

    fn result_type<'db>(&'db self, _: &'db DB) -> Option<TargetName<'db>> {
        self.unreachable()
    }

    fn implementation<'db>(&'db self, _: &'db DB) -> Option<&'db DB::Function> {
        self.unreachable()
    }

    fn commutator<'db>(&'db self, _: &'db DB) -> Option<&'db Self> {
        self.unreachable()
    }

    fn negator<'db>(&'db self, _: &'db DB) -> Option<&'db Self> {
        self.unreachable()
    }

    fn can_hash(&self) -> bool {
        self.unreachable()
    }

    fn can_merge(&self) -> bool {
        self.unreachable()
    }

    fn restriction_estimator<'db>(&'db self, _: &'db DB) -> Option<&'db DB::Function> {
        self.unreachable()
    }

    fn join_estimator<'db>(&'db self, _: &'db DB) -> Option<&'db DB::Function> {
        self.unreachable()
    }
}

impl<DB: DatabaseLike<Cast = Self>> CastLike for Absent<DB> {
    type DB = DB;

    fn source_type<'db>(&'db self, _: &'db DB) -> TargetName<'db> {
        self.unreachable()
    }

    fn target_type<'db>(&'db self, _: &'db DB) -> TargetName<'db> {
        self.unreachable()
    }

    fn context(&self) -> CastContext {
        self.unreachable()
    }

    fn method(&self) -> CastMethod {
        self.unreachable()
    }

    fn function<'db>(&'db self, _: &'db DB) -> Option<&'db DB::Function> {
        self.unreachable()
    }
}

impl<DB: DatabaseLike> ViewLike for Absent<DB> {
    type DB = DB;

    fn view_name(&self) -> &str {
        self.unreachable()
    }

    fn view_schema(&self) -> Option<&str> {
        self.unreachable()
    }

    fn is_materialized(&self) -> bool {
        self.unreachable()
    }

    fn definition(&self) -> &Query {
        self.unreachable()
    }

    fn owner<'db>(&self, _: &'db Self::DB) -> Result<Option<&'db str>, LookupError> {
        self.unreachable()
    }

    fn view_doc<'db>(&self, _: &'db Self::DB) -> Result<Option<&'db str>, LookupError> {
        self.unreachable()
    }

    fn extension<'db>(&self, _: &'db Self::DB) -> Result<Option<&'db DB::Extension>, LookupError> {
        self.unreachable()
    }

    fn extension_privileges<'db>(
        &'db self,
        _: &'db Self::DB,
    ) -> Result<impl Iterator<Item = ExtensionGrant<'db>>, LookupError> {
        self.unreachable::<Result<core::iter::Empty<ExtensionGrant<'db>>, LookupError>>()
    }

    fn owner_privileges<'db>(
        &'db self,
        _: &'db Self::DB,
    ) -> Result<impl Iterator<Item = &'db Action>, LookupError> {
        self.unreachable::<Result<core::iter::Empty<&'db Action>, LookupError>>()
    }

    fn declared_column_names(&self) -> &[(String, bool)] {
        self.unreachable()
    }
}

impl<DB: DatabaseLike> SequenceLike for Absent<DB> {
    type DB = DB;

    fn sequence_name(&self) -> &str {
        self.unreachable()
    }

    fn sequence_doc<'db>(&self, _: &'db Self::DB) -> Result<Option<&'db str>, LookupError> {
        self.unreachable()
    }

    fn sequence_schema(&self) -> Option<&str> {
        self.unreachable()
    }

    fn parameters(&self) -> SequenceParameters {
        self.unreachable()
    }

    fn owner<'db>(
        &'db self,
        _: &'db Self::DB,
    ) -> Result<Option<SequenceOwner<'db, Self::DB>>, LookupError>
    where
        Self: 'db,
    {
        self.unreachable()
    }

    fn origin(&self) -> SequenceOrigin {
        self.unreachable()
    }

    fn authorization(&self) -> Option<&str> {
        self.unreachable()
    }

    fn authorization_privileges(&self) -> impl Iterator<Item = &Action> {
        self.unreachable::<core::iter::Empty<&Action>>()
    }
}

impl<DB: DatabaseLike> ExtensionLike for Absent<DB> {
    type DB = DB;

    fn name(&self) -> &str {
        self.unreachable()
    }

    fn schema(&self) -> Option<&str> {
        self.unreachable()
    }

    fn version(&self) -> Option<&str> {
        self.unreachable()
    }
}

impl<DB: DatabaseLike> DomainLike for Absent<DB> {
    type DB = DB;

    fn domain_doc<'db>(&self, _: &'db Self::DB) -> Result<Option<&'db str>, LookupError> {
        self.unreachable()
    }

    fn constraints<'db>(
        &'db self,
        _: &'db Self::DB,
    ) -> Result<
        impl Iterator<Item = impl crate::traits::DomainConstraintLike<DB = Self::DB>> + 'db,
        LookupError,
    > {
        self.unreachable::<Result<core::iter::Empty<Self>, _>>()
    }

    fn name(&self) -> &str {
        self.unreachable()
    }

    fn schema(&self) -> Option<&str> {
        self.unreachable()
    }

    fn data_type<'db>(&'db self, _: &'db Self::DB) -> &'db DB::DataType {
        self.unreachable()
    }

    fn default_expression(&self) -> Option<&Expr> {
        self.unreachable()
    }

    fn check_expressions(&self) -> impl Iterator<Item = &Expr> {
        self.unreachable::<core::iter::Empty<_>>()
    }

    fn functions_reached_by<'db, 'call>(
        &'db self,
        _: impl Into<WrittenCall<'call>>,
        _: &'db Self::DB,
    ) -> Result<impl Iterator<Item = &'db DB::Function> + 'db, LookupError> {
        self.unreachable::<Result<core::iter::Empty<_>, _>>()
    }
}

impl<DB: DatabaseLike> crate::traits::DomainConstraintLike for Absent<DB> {
    type DB = DB;

    fn name(&self) -> &str {
        self.unreachable()
    }

    fn expression(&self) -> &Expr {
        self.unreachable()
    }

    fn constraint_doc<'db>(&self, _: &'db Self::DB) -> Result<Option<&'db str>, LookupError> {
        self.unreachable()
    }
}

impl<DB: DatabaseLike> UserDefinedTypeLike for Absent<DB> {
    type DB = DB;

    fn type_doc<'db>(&self, _: &'db Self::DB) -> Result<Option<&'db str>, LookupError> {
        self.unreachable()
    }

    fn extension<'db>(&self, _: &'db Self::DB) -> Result<Option<&'db DB::Extension>, LookupError> {
        self.unreachable()
    }

    fn name(&self) -> &str {
        self.unreachable()
    }

    fn name_is_quoted(&self) -> bool {
        self.unreachable()
    }

    fn schema(&self) -> Option<&str> {
        self.unreachable()
    }

    fn schema_is_quoted(&self) -> bool {
        self.unreachable()
    }

    fn kind(&self) -> UserDefinedTypeKind {
        self.unreachable()
    }

    fn enumeration(&self) -> Option<Enumeration<impl Iterator<Item = EnumerationMember<'_>>>> {
        self.unreachable::<Option<Enumeration<core::iter::Empty<_>>>>()
    }

    fn attributes<'db>(
        &'db self,
        _: &'db DB,
    ) -> Option<impl Iterator<Item = StructuredField<'db, DB::DataType>>> {
        self.unreachable::<Option<core::iter::Empty<_>>>()
    }
}

impl<DB: DatabaseLike> IndexLike for Absent<DB> {
    type DB = DB;

    /// An absent index cannot be constructed.
    fn index_doc<'db>(&self, _: &'db Self::DB) -> Result<Option<&'db str>, LookupError> {
        self.unreachable()
    }

    fn name(&self) -> Option<&str> {
        self.unreachable()
    }

    fn schema(&self) -> Option<&str> {
        self.unreachable()
    }

    fn constraint_name<'db>(
        &'db self,
        _: &'db Self::DB,
    ) -> Result<Option<Cow<'db, str>>, LookupError> {
        self.unreachable()
    }

    fn constraint_doc<'db>(&'db self, _: &'db Self::DB) -> Result<Option<&'db str>, LookupError>
    where
        Self: 'db,
    {
        self.unreachable()
    }

    fn expression<'db>(&'db self, _: &'db Self::DB) -> Result<&'db Expr, LookupError>
    where
        Self: 'db,
    {
        self.unreachable()
    }

    fn relation<'db>(&'db self, _: &'db Self::DB) -> Result<Relation<'db, Self::DB>, LookupError>
    where
        Self: 'db,
    {
        self.unreachable()
    }

    fn is_unique(&self) -> bool {
        self.unreachable()
    }

    fn functions_reached_by<'db, 'call>(
        &'db self,
        _: impl Into<WrittenCall<'call>>,
        _: &'db Self::DB,
    ) -> Result<impl Iterator<Item = &'db DB::Function> + 'db, LookupError> {
        self.unreachable::<Result<core::iter::Empty<&'db DB::Function>, LookupError>>()
    }
}

impl<DB: DatabaseLike> RuleLike for Absent<DB> {
    type DB = DB;

    fn name(&self) -> &str {
        self.unreachable()
    }

    fn target_relation_name(&self) -> TargetName<'_> {
        self.unreachable()
    }

    fn relation<'db>(&'db self, _: &'db Self::DB) -> Result<Relation<'db, Self::DB>, LookupError>
    where
        Self: 'db,
    {
        self.unreachable()
    }

    fn event(&self) -> CreateRuleEvent {
        self.unreachable()
    }

    fn is_instead(&self) -> bool {
        self.unreachable()
    }

    fn condition(&self) -> Option<&Expr> {
        self.unreachable()
    }

    fn action(&self) -> &CreateRuleAction {
        self.unreachable()
    }
}

impl<DB: DatabaseLike<Policy = Self>> PolicyLike for Absent<DB> {
    type DB = DB;

    fn name(&self) -> &str {
        self.unreachable()
    }

    fn table<'db>(&'db self, _: &'db Self::DB) -> Result<&'db DB::Table, LookupError>
    where
        Self: 'db,
    {
        self.unreachable()
    }

    fn target_table_name(&self) -> TargetName<'_> {
        self.unreachable()
    }

    fn command(&self) -> CreatePolicyCommand {
        self.unreachable()
    }

    fn policy_type(&self) -> CreatePolicyType {
        self.unreachable()
    }

    fn roles<'db>(&'db self, _: &'db Self::DB) -> impl Iterator<Item = &'db Owner>
    where
        Self: 'db,
    {
        self.unreachable::<core::iter::Empty<_>>()
    }

    fn applies_to_public(&self) -> bool {
        self.unreachable()
    }

    fn using_clause<'db>(
        &'db self,
        _: &'db Self::DB,
    ) -> Result<Option<PolicyExpression<'db>>, LookupError>
    where
        Self: 'db,
    {
        self.unreachable()
    }

    fn written_using<'db>(&'db self, _: &'db Self::DB) -> Result<Option<&'db Expr>, LookupError>
    where
        Self: 'db,
    {
        self.unreachable()
    }

    fn using_functions<'db>(
        &'db self,
        _: &'db Self::DB,
    ) -> Result<impl Iterator<Item = &'db DB::Function>, LookupError> {
        self.unreachable::<Result<core::iter::Empty<_>, _>>()
    }

    fn check_clause<'db>(
        &'db self,
        _: &'db Self::DB,
    ) -> Result<Option<PolicyExpression<'db>>, LookupError>
    where
        Self: 'db,
    {
        self.unreachable()
    }

    fn written_check<'db>(&'db self, _: &'db Self::DB) -> Result<Option<&'db Expr>, LookupError>
    where
        Self: 'db,
    {
        self.unreachable()
    }

    fn check_functions<'db>(
        &'db self,
        _: &'db Self::DB,
    ) -> Result<impl Iterator<Item = &'db DB::Function>, LookupError> {
        self.unreachable::<Result<core::iter::Empty<_>, _>>()
    }

    fn functions_reached_by<'db, 'call>(
        &'db self,
        _: impl Into<WrittenCall<'call>>,
        _: &'db Self::DB,
    ) -> Result<impl Iterator<Item = &'db DB::Function>, LookupError> {
        self.unreachable::<Result<core::iter::Empty<_>, _>>()
    }
}
