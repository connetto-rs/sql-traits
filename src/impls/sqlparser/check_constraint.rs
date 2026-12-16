//! Implement the [`CheckConstraint`] trait for the `sqlparser` crate's
//! [`TableAttribute`] wrapper.

use alloc::{borrow::Cow, string::ToString, vec::Vec};

use sqlparser::ast::{CheckConstraint, CreateTable, Expr};

use crate::{
    errors::{LookupError, ObjectKind},
    impls::ParserDialect,
    structs::{
        ConstraintObject, Node, ParserDB, TableAttribute, WrittenCall, metadata::CheckMetadata,
    },
    traits::{CheckConstraintLike, DatabaseLike, Metadata, TableLike},
};

impl<D: ParserDialect> Metadata for TableAttribute<Node<CreateTable, D>, CheckConstraint> {
    type Meta = CheckMetadata<Self>;
}

/// Resolves the metadata `database` holds for `constraint`.
#[expect(
    clippy::type_complexity,
    reason = "the metadata reference names the constraint's attribute type"
)]
fn check_constraint_metadata<'db, D: ParserDialect>(
    constraint: &TableAttribute<Node<CreateTable, D>, CheckConstraint>,
    database: &'db ParserDB<D>,
) -> Result<&'db CheckMetadata<TableAttribute<Node<CreateTable, D>, CheckConstraint>>, LookupError>
{
    database.check_constraint_metadata(constraint).ok_or_else(|| {
        match constraint.attribute().name.as_ref() {
            Some(name) => ObjectKind::CheckConstraint.not_in_database(&name.value),
            None => {
                ObjectKind::CheckConstraint
                    .anonymous_not_in_database(constraint.table().table_name())
            }
        }
    })
}

impl<D: ParserDialect> CheckConstraintLike
    for TableAttribute<Node<CreateTable, D>, CheckConstraint>
{
    type DB = ParserDB<D>;

    fn expression_bindings<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<Option<crate::structs::ExpressionBindings<'db, Self::DB>>, LookupError> {
        let metadata = check_constraint_metadata(self, database)?;
        database
            .kept_bindings(database.check_operations(self), || {
                database.stored_expression_bindings(
                    self.attribute().expr.as_ref(),
                    metadata.calls(),
                    [(
                        self.attribute().expr.as_ref(),
                        crate::structs::ExpressionScope::Table(metadata.table()),
                    )],
                )
            })
            .map(Some)
    }

    #[inline]
    fn expression<'db>(&'db self, _database: &'db Self::DB) -> &'db Expr {
        self.attribute().expr.as_ref()
    }

    #[inline]
    fn no_inherit(&self) -> bool {
        self.attribute().no_inherit
    }

    #[inline]
    fn is_enforced(&self) -> bool {
        check_enforced(self.attribute())
    }

    fn is_validated(&self, database: &Self::DB) -> Result<bool, LookupError> {
        Ok(super::create_table::holds_validated(self.table(), self.attribute(), database)?
            && self.is_enforced())
    }

    fn constraint_name<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<Option<Cow<'db, str>>, LookupError> {
        let table = CheckConstraintLike::table(self, database)?;
        let held: Vec<_> = table.check_constraints(database)?.collect();
        Ok(super::create_table::position_among(&held, self).and_then(|position| {
            database.constraint_object_name(table, ConstraintObject::Check, position)
        }))
    }

    fn constraint_doc<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<Option<&'db str>, LookupError>
    where
        Self: 'db,
    {
        let table = CheckConstraintLike::table(self, database)?;
        let held: Vec<_> = table.check_constraints(database)?.collect();
        Ok(super::create_table::position_among(&held, self).and_then(|position| {
            database.constraint_object_doc(table, ConstraintObject::Check, position)
        }))
    }

    #[inline]
    fn table<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<&'db <Self::DB as DatabaseLike>::Table, LookupError> {
        Ok(check_constraint_metadata(self, database)?.table())
    }

    #[inline]
    fn columns<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<impl Iterator<Item = &'db <Self::DB as DatabaseLike>::Column>, LookupError> {
        Ok(check_constraint_metadata(self, database)?.columns())
    }

    #[inline]
    fn functions<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<impl Iterator<Item = &'db <Self::DB as DatabaseLike>::Function> + 'db, LookupError>
    {
        Ok(check_constraint_metadata(self, database)?.functions())
    }

    fn functions_reached_by<'db, 'call>(
        &'db self,
        call: impl Into<WrittenCall<'call>>,
        database: &'db Self::DB,
    ) -> Result<impl Iterator<Item = &'db <Self::DB as DatabaseLike>::Function> + 'db, LookupError>
    {
        let call = call.into();
        check_constraint_metadata(self, database)?
            .calls()
            .reached_by(self.expression(database), call)
            .ok_or_else(|| LookupError::CallNotInExpression { call: call.to_string() })
    }
}

/// Whether the database checks rows against `check`, which only `NOT
/// ENFORCED` turns off.
pub(crate) fn check_enforced(check: &CheckConstraint) -> bool {
    check.enforced != Some(false)
}
