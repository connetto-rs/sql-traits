//! Implementation of the `RuleLike` trait for sqlparser's `CreateRule` type.

use sqlparser::ast::{CreateRule, CreateRuleAction, CreateRuleDoKind, CreateRuleEvent, Expr};

use crate::{
    errors::LookupError,
    impls::ParserDialect,
    structs::{Node, ParserDB, TargetName},
    traits::{DatabaseLike, Metadata, Relation, RuleLike},
    utils::object_name::{
        object_name_identifiers, resolve_bound_table, target_name_of_idents,
        target_name_of_object_name,
    },
};

impl<D: ParserDialect> Metadata for Node<CreateRule, D> {
    /// The calls of the rule's condition and actions, bound when it was
    /// written.
    type Meta = crate::structs::metadata::ExpressionCalls<Node<sqlparser::ast::CreateFunction, D>>;
}

impl<D: ParserDialect> RuleLike for Node<CreateRule, D> {
    type DB = ParserDB<D>;

    #[inline]
    fn name(&self) -> &str {
        &self.name.value
    }

    #[inline]
    fn target_relation_name(&self) -> TargetName<'_> {
        target_name_of_object_name(&self.table_name)
    }

    /// Ingestion bound the target to the relation it reached, so the name is
    /// read with no search path under the catalog's
    /// [`DatabaseLike::identifier_case`], a table first and then a view,
    /// since one name holds at most one of the two.
    fn relation<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<Relation<'db, Self::DB>, LookupError>
    where
        Self: 'db,
    {
        if let Some(table) = resolve_bound_table(&self.table_name, database)? {
            return Ok(Relation::Table(table));
        }
        let (schema_ident, name_ident) = object_name_identifiers(&self.table_name)?;
        database
            .view_by_target(
                target_name_of_idents(schema_ident, name_ident),
                database.identifier_case(),
            )?
            .map(Relation::View)
            .ok_or_else(|| {
                LookupError::RelationNotFound {
                    object_name: database.dialect().variant().stored_object_name(&self.table_name),
                }
            })
    }

    #[inline]
    fn event(&self) -> CreateRuleEvent {
        self.event
    }

    #[inline]
    fn is_instead(&self) -> bool {
        matches!(self.do_kind, Some(CreateRuleDoKind::Instead))
    }

    #[inline]
    fn condition(&self) -> Option<&Expr> {
        self.condition.as_ref()
    }

    #[inline]
    fn action(&self) -> &CreateRuleAction {
        &self.action
    }
}
