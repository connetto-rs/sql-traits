//! The columns of a set operation, which PostgreSQL's
//! `transformSetOperationTree` brings, position by position, to the type
//! `select_common_type` picks for its operands' columns, and the untyped
//! literals its operands and the query of an `INSERT` output.

use alloc::{string::ToString, vec, vec::Vec};
use core::ops::ControlFlow;

use sql_values::postgres::BuiltinType;
use sqlparser::ast::{
    Distinct, Expr, GroupByExpr, OrderByKind, Query, Select, SelectItem, SetExpr, Statement, Value,
    Visitor,
};
use sqlparser_expr_eval::{literal_type, syntax::unnest};

use super::{
    ExpressionContext, address, catalog,
    common_types::{CommonTypeApplication, CommonTypeInput, Met, Modified, set_operation_address},
    known,
};
use crate::{
    errors::LookupError,
    structs::{ColumnDefinition, ColumnScope, OperandType},
    traits::DatabaseLike,
    utils::{
        call_typing::typed_input,
        postgres_types::PgType,
        walk::{Walk, walk},
    },
};

/// The type an operand of a set operation or the query of an `INSERT` gives
/// an untyped literal it outputs, which PostgreSQL leaves untyped for its
/// consumer to convert unless the query resolves it.
#[derive(Debug, Clone, Copy)]
pub(super) enum ConsumedOutput {
    /// Untyped, as no key of its query names the output.
    Untyped,
    /// `text`, as `DISTINCT`, or a `GROUP BY`, `DISTINCT ON` or `ORDER BY`
    /// key naming the output, resolves it.
    Text,
    /// Unknown, since a key that may name the output does not resolve.
    Undetermined,
}

impl<'query, 'db, DB: DatabaseLike> ExpressionContext<'query, 'db, DB> {
    /// Returns, for each column of the set operation `operation`, the
    /// columns of its left and right operands at that position and the
    /// type PostgreSQL brings them to, as `transformSetOperationTree`
    /// resolves the column.
    ///
    /// An untyped literal an operand outputs reaches the operation untyped,
    /// unless the operand's `DISTINCT`, or a `GROUP BY`, `DISTINCT ON` or
    /// `ORDER BY` key of its own naming the output, resolves it as `text`.
    /// The union of a CTE that reads itself is refused when the type or the
    /// modifier it settles on differs from the one its non-recursive term
    /// outputs, an untyped literal there taking `text`.
    ///
    /// The answer is `None` for a node that is no set operation, and for one
    /// whose operands output different numbers of columns, which PostgreSQL
    /// refuses, or columns a wildcard does not enumerate.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ExpressionNotInQuery`] for a set operation of
    /// another query, and the lookup errors typing a column returns.
    ///
    /// # Example
    ///
    /// ```rust
    /// use sql_traits::prelude::*;
    /// use sqlparser::{ast::Statement, dialect::PostgreSqlDialect, parser::Parser};
    /// use sqlparser_expr_eval::CoercionStep;
    ///
    /// let db = ParserDB::parse(&PostgreSqlDialect {}, "CREATE TABLE t (a INT4, n NUMERIC);")?;
    /// let sql = "SELECT a FROM t UNION SELECT n FROM t";
    /// let parsed = Parser::parse_sql(&PostgreSqlDialect {}, sql)?;
    /// let Statement::Query(query) = &parsed[0] else { unreachable!() };
    /// let context = ExpressionContext::new(query, &db, IdentifierCase::Folded)?;
    ///
    /// let columns = context.set_operation_common_types(&query.body)?.expect("a UNION");
    /// let resolution = columns[0].resolution();
    /// let CommonTypeResolution::Selected { common, inputs } = resolution else { unreachable!() };
    /// assert_eq!(common.name(), "numeric");
    /// // `a` converts by the cast `numeric(int4)`, `n` stays as it is.
    /// assert!(matches!(inputs[0].conversion(), [CoercionStep::Function(_)]));
    /// assert!(inputs[1].conversion().is_empty());
    /// # Ok::<(), sql_traits::errors::Error>(())
    /// ```
    pub fn set_operation_common_types<'node>(
        &self,
        operation: &'node SetExpr,
    ) -> Result<Option<Vec<CommonTypeApplication<'node, 'db, DB>>>, LookupError> {
        let SetExpr::SetOperation { left, right, .. } = operation else { return Ok(None) };
        if self.set_operations.binary_search(&set_operation_address(operation)).is_err() {
            return Err(LookupError::ExpressionNotInQuery { expression: operation.to_string() });
        }
        let Some((recursive, columns)) = self.scope.set_operation_columns(operation) else {
            return Ok(None);
        };
        let mut applications = Vec::with_capacity(columns.len());
        for (column, (left_column, right_column)) in columns.enumerate() {
            let met = self.set_met(left_column, right_column, recursive)?;
            applications.push(CommonTypeApplication {
                inputs: vec![
                    CommonTypeInput::SetOperand { operand: left, column },
                    CommonTypeInput::SetOperand { operand: right, column },
                ],
                resolution: met.resolution,
            });
        }
        Ok(Some(applications))
    }

    /// The type of the column of a set operation that combines the columns
    /// `left` and `right` of its operands, a recursive union's when
    /// `recursive`.
    pub(super) fn set_column_type<'s>(
        &'s self,
        left: ColumnDefinition<'s, 'query, 'db, DB>,
        right: ColumnDefinition<'s, 'query, 'db, DB>,
        recursive: bool,
    ) -> Result<OperandType<'db>, LookupError> {
        Ok(match self.set_met(left, right, recursive)?.result {
            Some((result, typmod)) => known(self.database, result, typmod),
            None => OperandType::Unknown,
        })
    }

    /// How the columns `left` and `right` of a set operation's operands
    /// meet, the left weighed first, as `select_common_type` weighs them.
    fn set_met<'s>(
        &'s self,
        left: ColumnDefinition<'s, 'query, 'db, DB>,
        right: ColumnDefinition<'s, 'query, 'db, DB>,
        recursive: bool,
    ) -> Result<Met<'db, DB>, LookupError> {
        let anchor = self.operand_type(left)?;
        let types =
            anchor.clone().zip(self.operand_type(right)?).map(|(left, right)| [left, right]);
        let met = self.meet(types.as_ref().map(<[Modified; 2]>::as_slice), None);
        // The CTE's column takes the type its non-recursive term outputs,
        // and PostgreSQL refuses a union that settles on another.
        if recursive && let (Some(result), Some((anchor, typmod))) = (&met.result, anchor) {
            let expected =
                if anchor == PgType::UNKNOWN { (PgType::TEXT, None) } else { (anchor, typmod) };
            if *result != expected {
                return Ok(Met::refused());
            }
        }
        Ok(met)
    }

    /// The type the column `column` of an operand brings to the set
    /// operation, `None` when it is unknown.
    fn operand_type<'s>(
        &'s self,
        column: ColumnDefinition<'s, 'query, 'db, DB>,
    ) -> Result<Option<Modified>, LookupError> {
        Ok(typed_input(self.database, &self.consumed_type(column)?))
    }

    /// The type of the output column `definition` defines where its query's
    /// consumer reads it, an untyped literal an operand of a set operation or
    /// the query of an `INSERT` outputs staying untyped unless its query
    /// resolves it, and one any other query outputs taking `text`.
    pub(super) fn consumed_type<'s>(
        &'s self,
        definition: ColumnDefinition<'s, 'query, 'db, DB>,
    ) -> Result<OperandType<'s>, LookupError> {
        if let ColumnDefinition::Expression { expression, scope } = &definition {
            return match scope.stored_query() {
                Some(stored) => {
                    Ok(Self::stored_context(stored)?.consumed_node_type(expression)?.into_owned())
                }
                None => self.consumed_node_type(expression),
            };
        }
        self.output_type(definition)
    }

    /// The type of `node`, an output of a query of this context, where the
    /// query's consumer reads it.
    fn consumed_node_type(&self, node: &Expr) -> Result<OperandType<'_>, LookupError> {
        let consumed =
            self.consumed_outputs.binary_search_by_key(&address(node), |(held, _)| *held);
        Ok(match consumed.map(|position| self.consumed_outputs[position].1) {
            Ok(ConsumedOutput::Untyped) => OperandType::UntypedLiteral,
            Ok(ConsumedOutput::Text) => catalog("text"),
            Ok(ConsumedOutput::Undetermined) => OperandType::Unknown,
            Err(_) => {
                match self.type_of(node)? {
                    OperandType::UntypedLiteral => catalog("text"),
                    resolved => resolved,
                }
            }
        })
    }
}

/// The untyped literals the operands of the set operations of `root` and the
/// queries its `INSERT`s store output, with what each query resolves them
/// to, by address, sorted.
pub(super) fn consumed_outputs<N: Walk + ?Sized, DB: DatabaseLike>(
    root: &N,
    scope: &ColumnScope<'_, '_, DB>,
) -> Vec<(usize, ConsumedOutput)> {
    let mut collector = ConsumedOutputs { scope, found: Vec::new() };
    let _ = walk(root, &mut collector);
    collector.found.sort_unstable_by_key(|(held, _)| *held);
    collector.found
}

/// The walk finding the untyped literals the operands of set operations and
/// the queries of `INSERT`s output.
struct ConsumedOutputs<'scope, 'query, 'db, DB: DatabaseLike> {
    scope: &'scope ColumnScope<'query, 'db, DB>,
    found: Vec<(usize, ConsumedOutput)>,
}

/// The clause a key that may name an output belongs to.
#[derive(Clone, Copy)]
enum Clause<'node> {
    GroupBy,
    DistinctOn,
    /// The `ORDER BY` of this query, written around the operand.
    OrderBy(&'node Query),
}

impl<DB: DatabaseLike> Visitor for ConsumedOutputs<'_, '_, '_, DB> {
    type Break = ();

    fn pre_visit_query(&mut self, query: &Query) -> ControlFlow<()> {
        let SetExpr::SetOperation { left, right, .. } = query.body.as_ref() else {
            return ControlFlow::Continue(());
        };
        // An operand that is a set operation in parentheses is visited as a
        // query of its own.
        let mut operands = vec![left.as_ref(), right.as_ref()];
        while let Some(operand) = operands.pop() {
            match operand {
                SetExpr::SetOperation { left, right, .. } => {
                    operands.extend([left.as_ref(), right.as_ref()]);
                }
                SetExpr::Select(select) => self.leaf(select, &[]),
                SetExpr::Query(wrapping) => self.wrapped(wrapping),
                _ => {}
            }
        }
        ControlFlow::Continue(())
    }

    fn pre_visit_statement(&mut self, statement: &Statement) -> ControlFlow<()> {
        if let Statement::Insert(insert) = statement
            && let Some(source) = &insert.source
        {
            self.wrapped(source);
        }
        ControlFlow::Continue(())
    }
}

impl<DB: DatabaseLike> ConsumedOutputs<'_, '_, '_, DB> {
    /// Records the untyped literals the `SELECT` inside the parentheses of
    /// `wrapping` outputs.
    fn wrapped(&mut self, wrapping: &Query) {
        let mut wrappers = vec![wrapping];
        let mut body = wrapping.body.as_ref();
        while let SetExpr::Query(inner) = body {
            wrappers.push(inner);
            body = inner.body.as_ref();
        }
        if let SetExpr::Select(select) = body {
            self.leaf(select, &wrappers);
        }
    }

    /// Records the untyped literals `select`, written inside the queries
    /// `wrappers`, outputs.
    fn leaf(&mut self, select: &Select, wrappers: &[&Query]) {
        let literals = select.projection.iter().enumerate().filter_map(|(item, projected)| {
            match projected {
                SelectItem::UnnamedExpr(expression)
                | SelectItem::ExprWithAlias { expr: expression, .. }
                    if untyped_literal(expression) =>
                {
                    Some((item, expression))
                }
                _ => None,
            }
        });
        let distinct = matches!(select.distinct, Some(Distinct::Distinct));
        let mut keys: Vec<(Clause<'_>, &Expr)> = Vec::new();
        if let GroupByExpr::Expressions(expressions, _) = &select.group_by {
            for expression in expressions {
                match expression {
                    Expr::GroupingSets(sets) | Expr::Cube(sets) | Expr::Rollup(sets) => {
                        keys.extend(sets.iter().flatten().map(|key| (Clause::GroupBy, key)));
                    }
                    key => keys.push((Clause::GroupBy, key)),
                }
            }
        }
        if let Some(Distinct::On(expressions)) = &select.distinct {
            keys.extend(expressions.iter().map(|key| (Clause::DistinctOn, key)));
        }
        for wrapper in wrappers {
            if let Some(OrderByKind::Expressions(order)) =
                wrapper.order_by.as_ref().map(|order_by| &order_by.kind)
            {
                keys.extend(order.iter().map(|key| (Clause::OrderBy(wrapper), &key.expr)));
            }
        }
        for (item, literal) in literals {
            let resolution = if distinct {
                ConsumedOutput::Text
            } else {
                let mut undetermined = false;
                let mut named = false;
                for (clause, key) in &keys {
                    match self.names(select, (item, literal), *clause, key) {
                        Some(true) => named = true,
                        Some(false) => {}
                        None => undetermined = true,
                    }
                }
                if named {
                    ConsumedOutput::Text
                } else if undetermined {
                    ConsumedOutput::Undetermined
                } else {
                    ConsumedOutput::Untyped
                }
            };
            self.found.push((address(literal), resolution));
        }
    }

    /// Whether `key` of `clause` names the output of `select` its list
    /// item `item`, the untyped literal `literal`, produces, as
    /// `findTargetlistEntry` matches an integer position or a name, `None`
    /// when the scope does not tell. PostgreSQL refuses a key that is a
    /// constant of another kind, the only one equal to the literal.
    fn names(
        &self,
        select: &Select,
        (item, literal): (usize, &Expr),
        clause: Clause<'_>,
        key: &Expr,
    ) -> Option<bool> {
        let key = unnest(key);
        match key {
            // PostgreSQL reads only an integer constant as a position.
            Expr::Value(value) => {
                if let Value::Number(text, _) = &value.value
                    && let Ok(ordinal) = text.parse::<usize>()
                {
                    self.scope
                        .select_output_position(select, item)
                        .map(|position| position + 1 == ordinal)
                } else {
                    Some(false)
                }
            }
            Expr::Identifier(_) => {
                let resolved = match clause {
                    Clause::GroupBy => {
                        self.scope.scope_for_select(select)?.resolve_group_by_definition(key)
                    }
                    Clause::DistinctOn => {
                        self.scope.scope_for_select(select)?.resolve_distinct_on_definition(key)
                    }
                    Clause::OrderBy(query) => {
                        self.scope.scope_for_query(query)?.resolve_order_by_definition(key)
                    }
                };
                match resolved.ok()? {
                    Some(ColumnDefinition::Expression { expression, .. }) => {
                        Some(address(expression) == address(literal))
                    }
                    _ => Some(false),
                }
            }
            _ => Some(false),
        }
    }
}

/// Whether `expression` is an untyped literal, which PostgreSQL types
/// `unknown`.
fn untyped_literal(expression: &Expr) -> bool {
    matches!(
        unnest(expression),
        Expr::Value(value) if literal_type(&value.value) == Some(BuiltinType::Unknown)
    )
}
