use core::ops::ControlFlow;

use sqlparser::ast::Expr;
use sqlparser_expr_eval::Type;

use super::{Engine, Source, TopLevel, TruthContext, operations::ExpressionOperations};
use crate::{
    errors::LookupError,
    structs::{CatalogType, ExpressionBindings, ExpressionContext, ExpressionScope, OperandType},
    traits::{CheckConstraintLike, ColumnLike, DatabaseLike, DomainLike},
    utils::{coercion::type_name, walk::walk},
};

impl<'a, DB: DatabaseLike> TruthContext<'a, DB> {
    pub(super) fn stored_bindings(
        &mut self,
    ) -> Result<Option<&ExpressionBindings<'a, DB>>, LookupError> {
        if self.engine != Engine::PostgreSql
            || matches!(self.source, Source::Expression | Source::Site)
        {
            return Ok(None);
        }
        let address = self.source.address();
        let position = if let Some(position) =
            self.stored_bindings.iter().position(|(held, _)| *held == address)
        {
            position
        } else {
            let bindings = match self.source {
                Source::Check(check) => check.expression_bindings(self.database)?,
                Source::Domain(domain) => domain.expression_bindings(self.database)?,
                Source::Generated(column) => column.expression_bindings(self.database)?,
                Source::Expression | Source::Site => None,
            };
            let position = self.stored_bindings.len();
            self.stored_bindings.push((address, bindings));
            position
        };
        Ok(self.stored_bindings[position].1.as_ref())
    }

    /// Returns the catalog selection attached to this occurrence.
    pub(super) fn operations(
        &mut self,
        expression: &Expr,
    ) -> Result<Option<&ExpressionOperations<'a, DB>>, LookupError> {
        if self.engine != Engine::PostgreSql {
            return Ok(None);
        }
        if matches!(self.source, Source::Site) {
            return Ok(self.site.as_ref().and_then(|site| site.operations.get(expression)));
        }
        if !matches!(self.source, Source::Expression) {
            return Ok(self.stored_bindings()?.and_then(|bindings| bindings.get(expression)));
        }
        if self.rewriting {
            self.loose_bindings = ExpressionBindings::new();
            self.loose_resolved.clear();
        }
        let address = core::ptr::from_ref(expression).addr();
        if self.loose_bindings.get(expression).is_none() && !self.loose_resolved.contains(&address)
        {
            let context = if let Some(value) = self.value.or(self.read_value) {
                let operand = self.named[value]
                    .evaluation
                    .ty()
                    .and_then(|identity| {
                        let catalog_type = CatalogType::to_pg_type(identity);
                        let type_name = type_name(self.database, &catalog_type)?;
                        let typmod = match identity {
                            Type::Builtin(builtin) => {
                                Some(builtin.typmod()).filter(|modifier| *modifier != -1)
                            }
                            Type::Catalog(_) => None,
                        };
                        Some(OperandType::Known { type_name, typmod })
                    })
                    .unwrap_or(OperandType::Unknown);
                ExpressionContext::for_value(expression, operand, self.database, self.case)?
            } else {
                let scope = self.reading.or(self.caller).map_or(ExpressionScope::Empty, |read| {
                    ExpressionScope::Table(self.tables[read].table)
                });
                ExpressionContext::for_expression(expression, &scope, self.database, self.case)?
            };
            let mut visitor = TopLevel {
                depth: 0,
                floor: 0,
                each: |node: &Expr| -> Result<(), LookupError> {
                    match ExpressionOperations::resolve(&context, node) {
                        Ok(operations) => self.loose_bindings.insert(node, operations),
                        Err(LookupError::InvalidObjectName { .. }) => {}
                        Err(error) => return Err(error),
                    }
                    self.loose_resolved.insert(core::ptr::from_ref(node).addr());
                    Ok(())
                },
            };
            if let ControlFlow::Break(error) = walk(expression, &mut visitor) {
                return Err(error);
            }
            self.loose_resolved.insert(address);
        }
        Ok(self.loose_bindings.get(expression))
    }
}
