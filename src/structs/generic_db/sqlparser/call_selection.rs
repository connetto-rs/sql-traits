//! Keeps, for each call a statement stores, the overload its argument types
//! select, the function PostgreSQL records the call's dependency on or none
//! for a call PostgreSQL reads as a cast, and for each operator application
//! the operator its operand types select, which is what PostgreSQL records
//! the dependencies on.
//!
//! A call is resolved by name and argument count when its statement runs,
//! and one reaching several overloads, one of them declared by the schema,
//! or a declared one by one argument waits for its argument types, as every
//! new operator node waits for its operand types. Once the statement has
//! run, each waiting node is typed in the scope its expression sees, over
//! the catalog as the statement left it. A call keeps the function
//! selected, none when read as a cast, or, when the types select none,
//! every overload, and an operator node the operators a statement added
//! that its applications select.
//!
//! An expression `ALTER COLUMN ... TYPE` has PostgreSQL parse again from the
//! text it deparsed is typed twice: once over the column's previous type and
//! the operators selected then, to read what the deparse pins, and once more
//! honouring those pins.

use alloc::{
    collections::{BTreeMap, BTreeSet},
    format,
    string::{String, ToString},
    sync::Arc,
    vec::Vec,
};
use core::{cmp::Ordering, convert::Infallible, ops::ControlFlow};

use sqlparser::ast::{
    ColumnOption, CreateFunction, DataType, Expr, Function, Ident, InTarget, ObjectName, Query,
    Statement, TableFactor, Visitor,
};

use super::{
    ParserDB, ParserDBBuilder, PostgresCatalogOperator, partition_keys, stored_expressions,
};
use crate::{
    errors::{Error, RefusedCall},
    structs::{
        ArraySource, CallApplication, CallRefusal, CallResolution, ExpressionContext,
        ExpressionScope, IdentifierCase, Operand, OperandEvidence, OperandType, OperatorResolution,
        OperatorRow, ReparsePins, Site, TableAttribute, TargetName, WrittenCall, applies_operators,
        metadata::{
            CallChoice, ExpressionCalls, NodeState, OperatorNode, WrittenPins,
            for_each_operator_node,
        },
        returns_bool,
    },
    traits::{
        DatabaseLike, FunctionLike, OperatorLike, PolicyLike, Relation, RuleLike, TriggerLike,
    },
    utils::{
        call_sites::for_each_call,
        call_typing::{reached_by_name, written_argument_names},
        identifier_resolution::stored_identifier,
        object_name::{RoutinePath, qualifier_of},
        walk::{Walk, walk},
    },
};

impl ParserDB {
    pub(crate) fn stored_expression_bindings<'db, 'expression, N: Walk + ?Sized>(
        &'db self,
        node: &N,
        calls: &'db ExpressionCalls<CreateFunction>,
        expressions: impl IntoIterator<
            Item = (&'expression Expr, ExpressionScope<'expression, 'db, Self>),
        >,
    ) -> Result<crate::structs::ExpressionBindings<'db, Self>, crate::errors::LookupError>
    where
        'db: 'expression,
    {
        struct Bindings<'context, 'query, 'db> {
            context: &'context ExpressionContext<'query, 'db, ParserDB>,
            bindings: &'context mut crate::structs::ExpressionBindings<'db, ParserDB>,
        }
        impl Visitor for Bindings<'_, '_, '_> {
            type Break = crate::errors::LookupError;

            fn pre_visit_expr(&mut self, expression: &Expr) -> ControlFlow<Self::Break> {
                match crate::structs::expression_truth::operations::ExpressionOperations::resolve(
                    self.context,
                    expression,
                ) {
                    Ok(operations) => self.bindings.insert(expression, operations),
                    Err(error) => return ControlFlow::Break(error),
                }
                ControlFlow::Continue(())
            }
        }
        let case = self.identifier_case();
        let mut recorded = Recorded::of(node, calls, self, case);
        recorded.frozen = true;
        recorded.retyped = &[];
        recorded.rewritten.clear();
        let mut operators = calls.operator_nodes().iter();
        for_each_operator_node(node, |expression| {
            if let Some(operator) = operators.next() {
                recorded.rewritten.insert(address(expression), operator.selected());
            }
        });
        recorded.calls.clear();
        let mut sites = calls.sites();
        let ControlFlow::<Infallible>::Continue(()) = for_each_call(node, |call| {
            if let (Some(reached), Some(function)) =
                (sites.next(), call.node.and_then(WrittenCall::function))
            {
                recorded.calls.insert(address(function), reached);
            }
            ControlFlow::Continue(())
        });
        let mut bindings = crate::structs::ExpressionBindings::new();
        for (expression, scope) in expressions {
            let context = ExpressionContext::for_expression(expression, &scope, self, case)?
                .pinned(&recorded);
            if let ControlFlow::Break(error) =
                walk(expression, &mut Bindings { context: &context, bindings: &mut bindings })
            {
                return Err(error);
            }
        }
        Ok(bindings)
    }
}

/// The schema a function stored without one lives in.
const DEFAULT_SCHEMA: &str = "public";

/// What each typed call and operator application selects.
#[derive(Default)]
struct Selections {
    /// What each call chooses, by the address of the name it calls, which a
    /// function expression and a function in `FROM` both hold.
    calls: BTreeMap<usize, CallChoice>,
    /// The operators a statement added that each node's applications select,
    /// by the address of the node, with each application's position.
    operators: BTreeMap<usize, Vec<(usize, OperatorRow)>>,
    /// The refusal of the first application of each node PostgreSQL
    /// refuses, by the address of the node.
    refused_operators: BTreeMap<usize, Error>,
    /// The refusal of each call PostgreSQL refuses, by the address of the
    /// name it calls, which a function expression and a function in `FROM`
    /// both hold.
    refused_calls: BTreeMap<usize, Error>,
    /// What each call whose argument types select an aggregate, a window or
    /// a set-returning function computes, by the address of the name it
    /// calls.
    placements: BTreeMap<usize, RefusedCall>,
    /// What the text each expression a type change parsed again was
    /// deparsed into writes, by the address of the expression.
    written: BTreeMap<usize, WrittenPins>,
}

impl Selections {
    /// The refusal of the first node or call of `node`, whose record is
    /// `calls`, the statement writes or parses again and PostgreSQL refuses.
    fn refusal<N: Walk + ?Sized>(
        &mut self,
        calls: &ExpressionCalls<CreateFunction>,
        node: &N,
    ) -> Option<Error> {
        let mut first = FirstRefused {
            refused: &mut self.refused_operators,
            states: calls.operator_nodes().iter(),
            open: Vec::new(),
        };
        let mut refused = match walk(node, &mut first) {
            ControlFlow::Break(refused) => Some(refused),
            ControlFlow::Continue(()) => None,
        };
        let mut states = calls.call_states();
        let ControlFlow::<Infallible>::Continue(()) = for_each_call(node, |call| {
            let typed = states.next().is_some_and(|state| state != NodeState::Settled);
            if typed && refused.is_none() {
                refused = self.refused_calls.remove(&address(call.name));
            }
            ControlFlow::Continue(())
        });
        refused
    }
}

/// Finds the refusal of the first operator node of an expression that the
/// statement types and PostgreSQL refuses, each node after the nodes inside
/// it, as PostgreSQL types the operands of an operator, and the subquery
/// and the tested row of a subquery comparison, before the node itself.
struct FirstRefused<'s> {
    refused: &'s mut BTreeMap<usize, Error>,
    /// The record of each operator node, in the order a pre-order walk
    /// meets them.
    states: core::slice::Iter<'s, OperatorNode>,
    /// For each expression the walk is inside, whether it is an operator
    /// node the statement types.
    open: Vec<bool>,
}

impl Visitor for FirstRefused<'_> {
    type Break = Error;

    fn pre_visit_expr(&mut self, expression: &Expr) -> ControlFlow<Self::Break> {
        let typed = applies_operators(expression)
            && self.states.next().is_some_and(|node| node.state() != NodeState::Settled);
        self.open.push(typed);
        ControlFlow::Continue(())
    }

    fn post_visit_expr(&mut self, expression: &Expr) -> ControlFlow<Self::Break> {
        if self.open.pop() == Some(true)
            && let Some(refused) = self.refused.remove(&address(expression))
        {
            return ControlFlow::Break(refused);
        }
        ControlFlow::Continue(())
    }
}

/// Whether `calls` holds a call or an operator node still to type.
fn is_waiting(calls: &ExpressionCalls<CreateFunction>) -> bool {
    calls.is_unsettled() || calls.has_pending_operators() || calls.has_untyped_calls()
}

/// Settles every waiting call and operator node of `calls`, the record of
/// `node`, as `selections` has them, refusing first, when `refuse`, a node
/// or a call the statement writes or parses again that PostgreSQL refuses.
fn settle<N: Walk + ?Sized>(
    calls: &mut ExpressionCalls<CreateFunction>,
    node: &N,
    selections: &mut Selections,
    refuse: bool,
) -> Result<(), Error> {
    if !is_waiting(calls) {
        return Ok(());
    }
    if let Some(refused) = refuse.then(|| selections.refusal(calls, node)).flatten() {
        return Err(refused);
    }
    if calls.is_unsettled() {
        calls.settle(node, |name: &ObjectName| selections.calls.get(&address(name)).copied());
    }
    if calls.has_pending_operators() {
        calls.settle_operators(node, |node| {
            selections.operators.get(&node).cloned().unwrap_or_default()
        });
    } else if calls.has_untyped_calls() {
        calls.settle_remaining_operators();
    }
    if let Some(written) = selections.written.remove(&root_address(node)) {
        calls.write(written);
    }
    Ok(())
}

/// Where `node`, a whole expression or statement, sits in memory, which
/// identifies it between typing it and settling its record.
fn root_address<N: ?Sized>(node: &N) -> usize {
    core::ptr::from_ref(node).cast::<()>().addr()
}

impl ParserDBBuilder {
    /// Whether some stored call still waits for its argument types to choose
    /// among its overloads, or some operator node for its operand types,
    /// keeping in each journal only the objects still waiting.
    ///
    /// An object waits only once a statement stores or changes it, which
    /// journals it, so the objects no statement touched since the last
    /// settlement are never read.
    pub(super) fn has_unsettled_calls(&mut self) -> bool {
        let mut waiting = false;
        waiting |= self
            .check_constraints_mut()
            .keep_journaled(|(_, metadata)| is_waiting(metadata.calls()));
        waiting |=
            self.columns_mut().keep_journaled(|(_, metadata, _)| is_waiting(metadata.calls()));
        waiting |= self.indices_mut().keep_journaled(|(_, metadata)| is_waiting(metadata.calls()));
        waiting |= self
            .materialized_view_indices_mut()
            .keep_journaled(|(_, metadata)| is_waiting(metadata.calls()));
        waiting |=
            self.unique_indices_mut().keep_journaled(|(_, metadata)| is_waiting(metadata.calls()));
        waiting |= self
            .exclusion_indices_mut()
            .keep_journaled(|(_, metadata)| is_waiting(metadata.calls()));
        waiting |= self.views_mut().keep_journaled(|(_, metadata, _)| is_waiting(metadata.calls()));
        waiting |= self
            .materialized_views_mut()
            .keep_journaled(|(_, metadata, _)| is_waiting(metadata.calls()));
        waiting |= self.policies_mut().keep_journaled(|(_, metadata)| {
            is_waiting(metadata.using_calls()) || is_waiting(metadata.check_calls())
        });
        waiting |= self.rules_mut().keep_journaled(|(_, calls)| is_waiting(calls));
        waiting |= self.triggers_mut().keep_journaled(|(_, metadata)| is_waiting(metadata.calls()));
        waiting |=
            self.functions_mut().keep_journaled(|(_, metadata)| is_waiting(metadata.body_calls()));
        waiting |= self.domains_mut().keep_journaled(|(_, metadata)| is_waiting(metadata.calls()));
        waiting |= self
            .tables_mut()
            .keep_journaled(|(_, metadata, _)| is_waiting(metadata.partition_key_calls()));
        waiting
    }

    /// Settles every waiting operator node as selecting no operator a
    /// statement added, for a catalog holding none, but a record whose calls
    /// are parsed again, which the deparse pins still have to type.
    pub(super) fn settle_operators_on_built_ins(&mut self) {
        for position in self.check_constraints().journaled_positions() {
            let (_, metadata) = self.check_constraints_mut().metadata_at_mut(position);
            if is_waiting(metadata.calls()) {
                Arc::make_mut(metadata).calls_mut().settle_on_built_ins();
            }
        }
        for position in self.columns().journaled_positions() {
            let (_, metadata, _) = self.columns_mut().metadata_at_mut(position);
            if is_waiting(metadata.calls()) {
                Arc::make_mut(metadata).calls_mut().settle_on_built_ins();
            }
        }
        for position in self.indices().journaled_positions() {
            let (_, metadata) = self.indices_mut().metadata_at_mut(position);
            if is_waiting(metadata.calls()) {
                Arc::make_mut(metadata).calls_mut().settle_on_built_ins();
            }
        }
        for position in self.materialized_view_indices().journaled_positions() {
            let (_, metadata) = self.materialized_view_indices_mut().metadata_at_mut(position);
            if is_waiting(metadata.calls()) {
                Arc::make_mut(metadata).calls_mut().settle_on_built_ins();
            }
        }
        for position in self.unique_indices().journaled_positions() {
            let (_, metadata) = self.unique_indices_mut().metadata_at_mut(position);
            if is_waiting(metadata.calls()) {
                Arc::make_mut(metadata).calls_mut().settle_on_built_ins();
            }
        }
        for position in self.exclusion_indices().journaled_positions() {
            let (_, metadata) = self.exclusion_indices_mut().metadata_at_mut(position);
            if is_waiting(metadata.calls()) {
                Arc::make_mut(metadata).calls_mut().settle_on_built_ins();
            }
        }
        for position in self.views().journaled_positions() {
            let (_, metadata, _) = self.views_mut().metadata_at_mut(position);
            if is_waiting(metadata.calls()) {
                Arc::make_mut(metadata).calls_mut().settle_on_built_ins();
            }
        }
        for position in self.materialized_views().journaled_positions() {
            let (_, metadata, _) = self.materialized_views_mut().metadata_at_mut(position);
            if is_waiting(metadata.calls()) {
                Arc::make_mut(metadata).calls_mut().settle_on_built_ins();
            }
        }
        for position in self.policies().journaled_positions() {
            let (_, metadata) = self.policies_mut().metadata_at_mut(position);
            if is_waiting(metadata.using_calls()) || is_waiting(metadata.check_calls()) {
                for calls in Arc::make_mut(metadata).calls_mut() {
                    calls.settle_on_built_ins();
                }
            }
        }
        for position in self.rules().journaled_positions() {
            let (_, calls) = self.rules_mut().metadata_at_mut(position);
            if is_waiting(calls) {
                Arc::make_mut(calls).settle_on_built_ins();
            }
        }
        for position in self.triggers().journaled_positions() {
            let (_, metadata) = self.triggers_mut().metadata_at_mut(position);
            if is_waiting(metadata.calls()) {
                Arc::make_mut(metadata).calls_mut().settle_on_built_ins();
            }
        }
        for position in self.functions().journaled_positions() {
            let (_, metadata) = self.functions_mut().metadata_at_mut(position);
            if is_waiting(metadata.body_calls()) {
                Arc::make_mut(metadata).body_calls_mut().settle_on_built_ins();
            }
        }
        for position in self.domains().journaled_positions() {
            let (_, metadata) = self.domains_mut().metadata_at_mut(position);
            if is_waiting(metadata.calls()) {
                Arc::make_mut(metadata).calls_mut().settle_on_built_ins();
            }
        }
        for position in self.journaled_table_positions() {
            let (_, metadata, _) = self.tables_mut().metadata_at_mut(position);
            if is_waiting(metadata.partition_key_calls()) {
                Arc::make_mut(metadata).partition_key_calls_mut().settle_on_built_ins();
            }
        }
    }

    /// Settles every waiting call and operator node against `database`, the
    /// catalog this builder holds, refusing, when `refuse`, an expression a
    /// statement writes or parses again whose operator or call PostgreSQL
    /// refuses. A function body is not refused, since PostgreSQL validates
    /// one only under `check_function_bodies`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::UnresolvedOperator`] or [`Error::UnresolvedCall`]
    /// for the first expression refused.
    pub(super) fn settle_calls(&mut self, database: &ParserDB, refuse: bool) -> Result<(), Error> {
        let mut selections = self.selections(database);
        if refuse {
            stored_expressions::refuse_selected_calls(self, &selections.placements)?;
        }
        self.settle_relation_calls(&mut selections, refuse)?;
        self.settle_object_calls(&mut selections, refuse)
    }

    /// Refuses a call or an operator of `query`, whose relations are bound,
    /// that PostgreSQL refuses, for a query the catalog keeps no calls of,
    /// typed over the catalog `database` builds.
    ///
    /// # Errors
    ///
    /// Returns [`Error::UnresolvedOperator`] or [`Error::UnresolvedCall`]
    /// for the first one refused.
    pub(super) fn refuse_calls_in_query(
        &self,
        query: &Query,
        database: impl FnOnce() -> ParserDB,
    ) -> Result<(), Error> {
        let calls = self.calls_in(query);
        if !is_waiting(&calls) {
            return Ok(());
        }
        self.refuse_calls(query, &calls, &database(), |select| select.query(query))
    }

    /// Refuses a call or an operator of `default`, a parameter's default the
    /// catalog keeps no calls of, that PostgreSQL refuses, typed over
    /// `database`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::UnresolvedOperator`] or [`Error::UnresolvedCall`]
    /// for the first one refused.
    pub(super) fn refuse_calls_in_default(
        &self,
        default: &Expr,
        database: &ParserDB,
    ) -> Result<(), Error> {
        let calls = self.calls_in(default);
        if !is_waiting(&calls) {
            return Ok(());
        }
        self.refuse_calls(default, &calls, database, |select| {
            select.expression(default, &ExpressionScope::Empty);
        })
    }

    /// Refuses the first call or operator of `node`, whose record is `calls`,
    /// that `select` types over `database` and PostgreSQL refuses.
    fn refuse_calls<N: Walk + ?Sized>(
        &self,
        node: &N,
        calls: &ExpressionCalls<CreateFunction>,
        database: &ParserDB,
        select: impl FnOnce(&mut Select<'_>),
    ) -> Result<(), Error> {
        let mut selections = Selections::default();
        select(&mut Select {
            database,
            case: self.identifier_case(),
            selections: &mut selections,
            pins: None,
            deparsed: None,
            stored: false,
        });
        selections.refusal(calls, node).map_or(Ok(()), Err)
    }

    /// Settles the waiting calls of the checks, columns, indexes and views
    /// through `selections`.
    fn settle_relation_calls(
        &mut self,
        selections: &mut Selections,
        refuse: bool,
    ) -> Result<(), Error> {
        for position in self.check_constraints().journaled_positions() {
            let (check, metadata) = self.check_constraints_mut().metadata_at_mut(position);
            if is_waiting(metadata.calls()) {
                let calls = Arc::make_mut(metadata).calls_mut();
                settle(calls, &*check.attribute().expr, selections, refuse)?;
            }
        }
        for position in self.columns().journaled_positions() {
            let (column, metadata, _) = self.columns_mut().metadata_at_mut(position);
            if is_waiting(metadata.calls()) {
                let calls = Arc::make_mut(metadata).calls_mut();
                settle(calls, column.attribute(), selections, refuse)?;
            }
        }
        for position in self.indices().journaled_positions() {
            let (index, metadata) = self.indices_mut().metadata_at_mut(position);
            if is_waiting(metadata.calls()) {
                settle(Arc::make_mut(metadata).calls_mut(), index.attribute(), selections, refuse)?;
            }
        }
        for position in self.materialized_view_indices().journaled_positions() {
            let (index, metadata) = self.materialized_view_indices_mut().metadata_at_mut(position);
            if is_waiting(metadata.calls()) {
                settle(Arc::make_mut(metadata).calls_mut(), index.index(), selections, refuse)?;
            }
        }
        for position in self.unique_indices().journaled_positions() {
            let (unique_key, metadata) = self.unique_indices_mut().metadata_at_mut(position);
            if is_waiting(metadata.calls()) {
                let calls = Arc::make_mut(metadata).calls_mut();
                settle(calls, unique_key.attribute(), selections, refuse)?;
            }
        }
        for position in self.exclusion_indices().journaled_positions() {
            let (exclusion, metadata) = self.exclusion_indices_mut().metadata_at_mut(position);
            if is_waiting(metadata.calls()) {
                let calls = Arc::make_mut(metadata).calls_mut();
                settle(calls, exclusion.constraint().attribute(), selections, refuse)?;
            }
        }
        for position in self.views().journaled_positions() {
            let (view, metadata, _) = self.views_mut().metadata_at_mut(position);
            if is_waiting(metadata.calls()) {
                let calls = Arc::make_mut(metadata).calls_mut();
                settle(calls, view.declaration().query(), selections, refuse)?;
            }
        }
        for position in self.materialized_views().journaled_positions() {
            let (view, metadata, _) = self.materialized_views_mut().metadata_at_mut(position);
            if is_waiting(metadata.calls()) {
                let calls = Arc::make_mut(metadata).calls_mut();
                settle(calls, view.declaration().query(), selections, refuse)?;
            }
        }
        Ok(())
    }

    /// Settles the waiting calls of the policies, rules, triggers, function
    /// bodies, domains and partition keys through `selections`.
    fn settle_object_calls(
        &mut self,
        selections: &mut Selections,
        refuse: bool,
    ) -> Result<(), Error> {
        for position in self.policies().journaled_positions() {
            let (policy, metadata) = self.policies_mut().metadata_at_mut(position);
            if is_waiting(metadata.using_calls()) || is_waiting(metadata.check_calls()) {
                let [using, check] = Arc::make_mut(metadata).calls_mut();
                settle(using, &policy.using, selections, refuse)?;
                settle(check, &policy.with_check, selections, refuse)?;
            }
        }
        for position in self.rules().journaled_positions() {
            let (rule, calls) = self.rules_mut().metadata_at_mut(position);
            if is_waiting(calls) {
                settle(Arc::make_mut(calls), &**rule, selections, refuse)?;
            }
        }
        for position in self.triggers().journaled_positions() {
            let (trigger, metadata) = self.triggers_mut().metadata_at_mut(position);
            if is_waiting(metadata.calls()) {
                let calls = Arc::make_mut(metadata).calls_mut();
                settle(calls, &trigger.condition, selections, refuse)?;
            }
        }
        for position in self.functions().journaled_positions() {
            let (function, metadata) = self.functions_mut().metadata_at_mut(position);
            if is_waiting(metadata.body_calls()) {
                let calls = Arc::make_mut(metadata).body_calls_mut();
                settle(calls, &function.function_body, selections, refuse)?;
            }
        }
        for position in self.domains().journaled_positions() {
            let (domain, metadata) = self.domains_mut().metadata_at_mut(position);
            if is_waiting(metadata.calls()) {
                settle(Arc::make_mut(metadata).calls_mut(), &**domain, selections, refuse)?;
            }
        }
        for position in self.journaled_table_positions() {
            let (table, metadata, _) = self.tables_mut().metadata_at_mut(position);
            if is_waiting(metadata.partition_key_calls())
                && let Some(entries) = partition_keys::key_entries(table)
            {
                let calls = Arc::make_mut(metadata).partition_key_calls_mut();
                settle(calls, entries, selections, refuse)?;
            }
        }
        Ok(())
    }

    /// Types the waiting check constraints and columns through `select`.
    fn select_checks_and_columns(&self, select: &mut Select<'_>) {
        // A check written on a column is a node the column shares with its
        // check constraint, typed once, by the constraint when that types it.
        let mut typed_checks = BTreeSet::new();
        for position in self.check_constraints().journaled_positions() {
            let (check, metadata) = &self.check_constraints()[position];
            let expression = &check.attribute().expr;
            let scope = ExpressionScope::Table(TableAttribute::table(check));
            let typed = select.typed(&**expression, metadata.calls(), |select| {
                select.expression(expression, &scope);
            });
            if typed {
                typed_checks.insert(address(check.attribute()));
            }
        }
        for position in self.columns().journaled_positions() {
            let (column, metadata, _) = &self.columns()[position];
            if !is_waiting(metadata.calls()) {
                continue;
            }
            let table = ExpressionScope::Table(TableAttribute::table(column));
            for option in &column.attribute().options {
                // A default sees no column, every other expression the table.
                let scope = match &option.option {
                    ColumnOption::Check(check) if typed_checks.contains(&address(check)) => {
                        continue;
                    }
                    ColumnOption::Default(_) => &ExpressionScope::Empty,
                    _ => &table,
                };
                select.roots(&option.option, scope);
            }
        }
    }

    /// The function each waiting call and the operators each waiting
    /// operator node selects, typed in the scope its expression sees over
    /// `database`.
    fn selections(&self, database: &ParserDB) -> Selections {
        let mut selections = Selections::default();
        let case = self.identifier_case();
        let mut select = Select {
            database,
            case,
            selections: &mut selections,
            pins: None,
            deparsed: None,
            stored: true,
        };
        self.select_checks_and_columns(&mut select);
        for position in self.indices().journaled_positions() {
            let (index, metadata) = &self.indices()[position];
            let scope = ExpressionScope::Table(TableAttribute::table(index));
            select.typed(index.attribute(), metadata.calls(), |select| {
                select.roots(index.attribute(), &scope);
            });
        }
        for position in self.unique_indices().journaled_positions() {
            let (unique_key, metadata) = &self.unique_indices()[position];
            let scope = ExpressionScope::Table(TableAttribute::table(unique_key));
            select.typed(unique_key.attribute(), metadata.calls(), |select| {
                select.roots(unique_key.attribute(), &scope);
            });
        }
        for position in self.exclusion_indices().journaled_positions() {
            let (exclusion, metadata) = &self.exclusion_indices()[position];
            let declared = exclusion.constraint();
            let scope = ExpressionScope::Table(declared.table());
            select.typed(declared.attribute(), metadata.calls(), |select| {
                select.roots(declared.attribute(), &scope);
            });
        }
        for position in self.triggers().journaled_positions() {
            let (trigger, metadata) = &self.triggers()[position];
            // A trigger on a view sees rows the typing scopes do not describe,
            // as a rule on one does.
            if let (true, Ok(Relation::Table(table) | Relation::ForeignTable(table))) =
                (is_waiting(metadata.calls()), trigger.relation(database))
            {
                select.roots(&trigger.condition, &ExpressionScope::Trigger(table));
            }
        }
        for position in self.domains().journaled_positions() {
            let (domain, metadata) = &self.domains()[position];
            if is_waiting(metadata.calls()) {
                select.roots(&domain.default, &ExpressionScope::Empty);
                select.roots(&domain.constraints, &ExpressionScope::DomainValue(&domain.data_type));
            }
        }
        for position in self.journaled_table_positions() {
            let (table, metadata, _) = self.table_at(position);
            let scope = ExpressionScope::Table(table.as_ref());
            if let (true, Some(entries)) =
                (is_waiting(metadata.partition_key_calls()), partition_keys::key_entries(table))
            {
                select.roots(entries, &scope);
            }
        }
        select.stored = false;
        for position in self.views().journaled_positions() {
            let (view, metadata, _) = &self.views()[position];
            if is_waiting(metadata.calls()) {
                select.query(view.declaration().query());
            }
        }
        for position in self.materialized_views().journaled_positions() {
            let (view, metadata, _) = &self.materialized_views()[position];
            if is_waiting(metadata.calls()) {
                select.query(view.declaration().query());
            }
        }
        for position in self.policies().journaled_positions() {
            let (policy, metadata) = &self.policies()[position];
            let waiting = is_waiting(metadata.using_calls()) || is_waiting(metadata.check_calls());
            if let (true, Ok(table)) = (waiting, policy.table(database)) {
                let scope = ExpressionScope::Table(table);
                select.roots(&policy.using, &scope);
                select.roots(&policy.with_check, &scope);
            }
        }
        for position in self.rules().journaled_positions() {
            let (rule, calls) = &self.rules()[position];
            // A rule on a view sees rows the typing scopes do not describe,
            // so its calls keep every overload and its operators record
            // nothing.
            if let (true, Ok(Relation::Table(table))) = (is_waiting(calls), rule.relation(database))
            {
                select.roots(&**rule, &ExpressionScope::Rule { table, event: rule.event });
            }
        }
        for position in self.functions().journaled_positions() {
            let (function, metadata) = &self.functions()[position];
            if is_waiting(metadata.body_calls()) {
                let scope = ExpressionScope::FunctionBody(function.as_ref());
                select.roots(&function.function_body, &scope);
            }
        }
        selections
    }
}

/// Where a node sits in memory, which identifies a call, a function or an
/// operator node among the nodes the builder and its snapshot share.
fn address<T>(node: &T) -> usize {
    core::ptr::from_ref(node).addr()
}

/// Types the calls and operator applications of the expressions and
/// statements handed to it, recording what each selects. One the model
/// cannot scope selects nothing.
struct Select<'s> {
    database: &'s ParserDB,
    case: IdentifierCase,
    selections: &'s mut Selections,
    /// What the deparsed text pins, for an expression parsed again.
    pins: Option<&'s (dyn ReparsePins<ParserDB> + 's)>,
    /// Where the pins the typing reads are written, instead of recording
    /// selections.
    deparsed: Option<&'s mut Deparsed>,
    /// Whether the expressions handed to it are stored and evaluated one row
    /// at a time, which refuses an aggregate, a window or a set-returning
    /// call.
    stored: bool,
}

impl<'s> Select<'s> {
    /// Types `node`, whose record is `calls`, through `roots` when something
    /// of it waits, twice with what the deparse pins when it is parsed again,
    /// answering whether it typed it.
    fn typed<N: Walk + ?Sized>(
        &mut self,
        node: &N,
        calls: &ExpressionCalls<CreateFunction>,
        roots: impl Fn(&mut Select<'_>),
    ) -> bool {
        if calls.is_rewritten() {
            let recorded = Recorded::of(node, calls, self.database, self.case);
            let mut deparsed = Deparsed::of(calls.written(), &recorded.positions);
            roots(&mut Select {
                database: self.database,
                case: self.case,
                selections: &mut *self.selections,
                pins: Some(&recorded),
                deparsed: Some(&mut deparsed),
                stored: self.stored,
            });
            roots(&mut Select {
                database: self.database,
                case: self.case,
                selections: &mut *self.selections,
                pins: Some(&deparsed),
                deparsed: None,
                stored: self.stored,
            });
            let written = deparsed.into_written(&recorded.positions);
            self.selections.written.insert(root_address(node), written);
        } else if is_waiting(calls) {
            roots(self);
        } else {
            return false;
        }
        true
    }

    /// Types every statement and expression `node` holds that no other
    /// statement or expression holds, each in `scope`.
    fn roots<N: Walk + ?Sized>(&mut self, node: &N, scope: &ExpressionScope<'_, '_, ParserDB>) {
        let mut roots = Roots { depth: 0, select: self, scope };
        let ControlFlow::Continue(()) = walk(node, &mut roots);
    }

    /// Types the calls of `expression`, written outside a query, in `scope`.
    fn expression(&mut self, expression: &Expr, scope: &ExpressionScope<'_, '_, ParserDB>) {
        let context =
            ExpressionContext::for_expression(expression, scope, self.database, self.case);
        self.record(context.ok(), expression);
    }

    /// Types the calls of `statement`, written outside a query, in `scope`.
    fn statement(&mut self, statement: &Statement, scope: &ExpressionScope<'_, '_, ParserDB>) {
        let context = ExpressionContext::for_statement(statement, scope, self.database, self.case);
        self.record(context.ok(), statement);
    }

    /// Types the calls of `query`.
    fn query(&mut self, query: &Query) {
        let context = ExpressionContext::new(query, self.database, self.case);
        self.record(context.ok(), query);
    }

    /// Records what each call and operator node of `node`, typed by
    /// `context` as the pins have it, selects, and nothing without a
    /// context.
    fn record<'q, N: Walk + ?Sized>(
        &mut self,
        context: Option<ExpressionContext<'q, '_, ParserDB>>,
        node: &N,
    ) where
        's: 'q,
    {
        let Some(context) = context else { return };
        let context = match self.pins {
            Some(pins) => context.pinned(pins),
            None => context,
        };
        let mut nodes = Nodes {
            context: &context,
            database: self.database,
            case: self.case,
            selections: self.selections,
            deparsed: self.deparsed.as_deref_mut(),
            stored: self.stored,
        };
        let ControlFlow::Continue(()) = walk(node, &mut nodes);
    }
}

/// Types every statement and expression a node holds that no other statement
/// or expression holds, in one scope.
struct Roots<'r, 's, 'v, 'db> {
    depth: usize,
    select: &'r mut Select<'s>,
    scope: &'r ExpressionScope<'v, 'db, ParserDB>,
}

impl Visitor for Roots<'_, '_, '_, '_> {
    type Break = core::convert::Infallible;

    fn pre_visit_statement(&mut self, statement: &Statement) -> ControlFlow<Self::Break> {
        if self.depth == 0 {
            self.select.statement(statement, self.scope);
        }
        self.depth += 1;
        ControlFlow::Continue(())
    }

    fn post_visit_statement(&mut self, _statement: &Statement) -> ControlFlow<Self::Break> {
        self.depth -= 1;
        ControlFlow::Continue(())
    }

    fn pre_visit_expr(&mut self, expression: &Expr) -> ControlFlow<Self::Break> {
        if self.depth == 0 {
            self.select.expression(expression, self.scope);
        }
        self.depth += 1;
        ControlFlow::Continue(())
    }

    fn post_visit_expr(&mut self, _expression: &Expr) -> ControlFlow<Self::Break> {
        self.depth -= 1;
        ControlFlow::Continue(())
    }
}

/// Records the function each call a context types selects and the operators
/// a statement added each operator node selects, or, reading what a deparse
/// pins, the pins.
struct Nodes<'c, 'q, 'db> {
    context: &'c ExpressionContext<'q, 'db, ParserDB>,
    database: &'db ParserDB,
    case: IdentifierCase,
    selections: &'c mut Selections,
    deparsed: Option<&'c mut Deparsed>,
    /// Whether the expression typed is stored and evaluated one row at a
    /// time.
    stored: bool,
}

impl Nodes<'_, '_, '_> {
    /// Records what the call of `name`, applied as `application`, chooses,
    /// what the expression `function` writing it computes that a stored
    /// expression refuses, or the refusal PostgreSQL gives it.
    fn select_call(
        &mut self,
        name: &ObjectName,
        function: Option<&Function>,
        application: Option<CallApplication<'_, '_, ParserDB>>,
    ) {
        let choice = match application.as_ref().map(CallApplication::resolution) {
            Some(CallResolution::Selected(selected)) => {
                Some(CallChoice::Function(address(selected.function())))
            }
            Some(CallResolution::Cast(_)) => Some(CallChoice::Cast),
            _ => None,
        };
        if let Some(choice) = choice {
            self.selections.calls.insert(address(name), choice);
        }
        if let (true, Some(function), Some(CallResolution::Selected(selected))) =
            (self.stored, function, application.as_ref().map(CallApplication::resolution))
        {
            let called = selected.function();
            if let (Ok(kind), Ok(aggregate)) =
                (called.kind(self.database), called.aggregate_kind(self.database))
                && let Some(call) = stored_expressions::placement(function, called, kind, aggregate)
            {
                self.selections.placements.insert(address(name), call);
            }
        }
        let Some((called, refusal, arguments)) =
            application.and_then(CallApplication::into_refusal)
        else {
            return;
        };
        let refused = match refusal {
            CallRefusal::Unresolved((reason, mut argument_types)) => {
                for argument in &mut argument_types {
                    if let Some(data_type) = crate::utils::postgres_types::PgType::parse(argument) {
                        *argument = crate::utils::postgres_format_type::format_type_in(
                            self.database,
                            &data_type,
                        )
                        .into_boxed_str();
                    }
                }
                Error::UnresolvedCall {
                    function_name: stored_name(&called),
                    argument_types,
                    reason,
                }
            }
            CallRefusal::Misapplied(rule) => {
                let procedure_argument_types = if rule == crate::errors::Misapplied::ProcedureCalled
                {
                    arguments
                        .into_iter()
                        .map(|argument| {
                            match self.context.type_of(argument) {
                                Ok(crate::structs::OperandType::Known { type_name, .. }) => {
                                    crate::utils::postgres_format_type::format_type_in(
                                        self.database,
                                        &crate::utils::postgres_types::PgType::from_target(
                                            &type_name,
                                        ),
                                    )
                                }
                                _ => "unknown".to_string(),
                            }
                        })
                        .collect()
                } else {
                    Vec::new()
                };
                Error::MisappliedCall {
                    function_name: stored_name(&called),
                    rule,
                    procedure_argument_types,
                }
            }
        };
        self.selections.refused_calls.insert(address(name), refused);
    }

    /// Records the operators a statement added that the applications of
    /// `expression` select, and the refusal of the first one PostgreSQL
    /// refuses, a subquery comparison over a subquery of another width
    /// refused before any.
    fn select_operators(&mut self, expression: &Expr) {
        let refused = match self.context.sublink_width(expression) {
            Ok(Some(Ordering::Greater)) => Some(Error::SubqueryTooManyColumns),
            Ok(Some(_)) => Some(Error::SubqueryTooFewColumns),
            _ => None,
        };
        if let Some(refused) = refused {
            self.selections.refused_operators.insert(address(expression), refused);
            return;
        }
        let Ok(Some(applications)) = self.context.operators(expression) else { return };
        let mut selected = Vec::new();
        for (position, application) in applications.into_iter().enumerate() {
            if let OperatorResolution::Selected(chosen) = application.resolution() {
                let row = chosen.operator().row;
                if matches!(row, OperatorRow::Added(_)) {
                    selected.push((position, row));
                }
                let diagnostic_name = |result_type| {
                    crate::utils::postgres_format_type::format_type_in(
                        self.database,
                        &crate::utils::postgres_types::PgType::from_target(result_type),
                    )
                    .into_boxed_str()
                };
                let in_list = matches!(expression, Expr::In { target: InTarget::List(_), .. });
                let refused = chosen.result_type().filter(|_| !returns_bool(chosen)).and_then(
                    |result_type| {
                        match application.right() {
                            Operand::Output { .. } => {
                                Some(Error::NonBooleanRowComparison {
                                    result_type: diagnostic_name(result_type),
                                })
                            }
                            Operand::Any(_) | Operand::All(_) => {
                                Some(Error::NonBooleanArrayComparison)
                            }
                            Operand::Node(_) if in_list => {
                                Some(Error::NonBooleanInComparison {
                                    result_type: diagnostic_name(result_type),
                                })
                            }
                            Operand::Node(_) | Operand::Call(_) => None,
                        }
                    },
                );
                if let Some(refused) = refused {
                    self.selections.refused_operators.entry(address(expression)).or_insert(refused);
                }
            } else if let Some((name, (reason, mut operand_types))) = application.into_refusal() {
                for operand in &mut operand_types {
                    if let Some(data_type) = crate::utils::postgres_types::PgType::parse(operand) {
                        *operand = crate::utils::postgres_format_type::format_type_in(
                            self.database,
                            &data_type,
                        )
                        .into_boxed_str();
                    }
                }
                self.selections.refused_operators.entry(address(expression)).or_insert_with(|| {
                    Error::UnresolvedOperator {
                        operator_name: stored_name(&name).into_boxed_str(),
                        operand_types,
                        reason,
                    }
                });
            }
        }
        if !selected.is_empty() {
            self.selections.operators.insert(address(expression), selected);
        }
    }
}

impl Visitor for Nodes<'_, '_, '_> {
    type Break = core::convert::Infallible;

    fn pre_visit_expr(&mut self, expression: &Expr) -> ControlFlow<Self::Break> {
        if let Some(deparsed) = self.deparsed.as_deref_mut() {
            if applies_operators(expression) {
                deparsed.read(self.context, self.database, self.case, expression);
            }
            if let Expr::Function(function) = expression {
                deparsed.read_call(self.context, self.database, self.case, function, expression);
            }
            return ControlFlow::Continue(());
        }
        if let Expr::Function(function) = expression
            && let Ok(application) = self.context.call(expression)
        {
            self.select_call(&function.name, Some(function), application);
        }
        if applies_operators(expression) {
            self.select_operators(expression);
        }
        ControlFlow::Continue(())
    }

    fn pre_visit_table_factor(&mut self, factor: &TableFactor) -> ControlFlow<Self::Break> {
        // No expression parsed again holds a `FROM` item.
        if self.deparsed.is_none()
            && let TableFactor::Table { name, .. } | TableFactor::Function { name, .. } = factor
            && let Ok(application) = self.context.relation_call(factor)
        {
            self.select_call(name, None, application);
        }
        ControlFlow::Continue(())
    }
}

/// Where each operator node and each call of an expression sits, both by
/// its position in a pre-order walk and by its address.
struct Positions {
    /// The address of each operator node, by its position.
    nodes: Vec<usize>,
    /// The position of each operator node, by its address.
    node_at: BTreeMap<usize, usize>,
    /// The address of each call's node, by the call's position, `None` for
    /// a call written without one.
    calls: Vec<Option<usize>>,
    /// The position of each call, by the address of its node.
    call_at: BTreeMap<usize, usize>,
}

/// What an expression parsed again selected before: the previous type of
/// each retyped column, the operators a statement added each rewritten
/// node's applications selected, the others selecting built-in ones, the
/// functions each call reached, and what the text an earlier type change
/// deparsed it into writes.
struct Recorded<'r> {
    retyped: &'r [(Ident, DataType)],
    frozen: bool,
    /// The selections of each rewritten node, by its address.
    rewritten: BTreeMap<usize, &'r [(usize, OperatorRow)]>,
    /// The functions each call reached, by the address of its node.
    calls: BTreeMap<usize, &'r [Arc<CreateFunction>]>,
    /// What the expression's text writes, by position.
    written: &'r WrittenPins,
    /// Where the expression's operator nodes and calls sit.
    positions: Positions,
    /// The catalog the selected operators are looked up in.
    database: &'r ParserDB,
    case: IdentifierCase,
}

impl<'r> Recorded<'r> {
    /// What `calls`, the record of `node`, selected before, over `database`.
    fn of<N: Walk + ?Sized>(
        node: &N,
        calls: &'r ExpressionCalls<CreateFunction>,
        database: &'r ParserDB,
        case: IdentifierCase,
    ) -> Self {
        let mut rewritten = BTreeMap::new();
        let mut nodes = Vec::new();
        let mut held = calls.operator_nodes().iter();
        for_each_operator_node(node, |expression| {
            if let Some(held) = held.next()
                && held.state() == NodeState::Rewritten
            {
                rewritten.insert(address(expression), held.selected());
            }
            nodes.push(address(expression));
        });
        let mut reached = BTreeMap::new();
        let mut written_calls = Vec::new();
        let mut previous = calls.previous_calls().iter();
        let ControlFlow::<Infallible>::Continue(()) = for_each_call(node, |call| {
            let function = call.node.and_then(WrittenCall::function);
            if let (Some(previous), Some(written)) = (previous.next(), function) {
                reached.insert(address(written), previous.as_slice());
            }
            written_calls.push(function.map(address));
            ControlFlow::Continue(())
        });
        let node_at = nodes.iter().enumerate().map(|(at, node)| (*node, at)).collect();
        let call_at = written_calls
            .iter()
            .enumerate()
            .filter_map(|(at, call)| call.map(|call| (call, at)))
            .collect();
        Self {
            retyped: calls.retyped(),
            frozen: false,
            rewritten,
            calls: reached,
            written: calls.written(),
            positions: Positions { nodes, node_at, calls: written_calls, call_at },
            database,
            case,
        }
    }

    /// The operator a statement added that the application at `site`
    /// selected before, if it selected one.
    fn recorded(&self, (node, position): Site) -> Option<OperatorRow> {
        let selected = self.rewritten.get(&node)?;
        selected.iter().find(|(held, _)| *held == position).map(|(_, row)| *row)
    }
}

impl ReparsePins<ParserDB> for Recorded<'_> {
    fn column_type(&self, column: &str, quoted: bool) -> Option<&DataType> {
        self.retyped
            .iter()
            .find(|(retyped, _)| {
                self.case.identifiers_match(
                    &retyped.value,
                    retyped.quote_style.is_some(),
                    column,
                    quoted,
                )
            })
            .map(|(_, previous)| previous)
    }

    fn admits(&self, site: Site, operator: &PostgresCatalogOperator) -> bool {
        !self.rewritten.contains_key(&site.0)
            || operator.row == self.recorded(site).unwrap_or(OperatorRow::BuiltIn)
    }

    fn operand(&self, (node, at): Site, left: bool) -> Option<&OperandType<'static>> {
        let node = self.positions.node_at.get(&node)?;
        self.written.operands.get(&(*node, at, left))
    }

    /// The schema the text writes, or else the schema the operator selected
    /// before lives in now, wherever the path in force leaves it, since the
    /// old selection is read in full.
    fn schema(&self, site: Site) -> Option<(&str, bool)> {
        let written = self.positions.node_at.get(&site.0).and_then(|node| {
            self.written
                .schemas
                .get(&(*node, site.1))
                .map(|(schema, quoted)| (schema.as_str(), *quoted))
        });
        if written.is_some() {
            return written;
        }
        if self.frozen && self.rewritten.contains_key(&site.0) && self.recorded(site).is_none() {
            return Some(("pg_catalog", false));
        }
        let row = self.recorded(site)?;
        let operator = self.database.operators()?.find(|operator| operator.row == row)?;
        Some((operator.target.schema(), operator.target.schema_is_quoted()))
    }

    fn admits_call(&self, call: usize, function: &CreateFunction) -> bool {
        self.calls
            .get(&call)
            .is_none_or(|reached| reached.iter().any(|held| core::ptr::eq(held.as_ref(), function)))
    }

    fn argument(&self, call: usize, index: usize) -> Option<&OperandType<'static>> {
        let call = self.positions.call_at.get(&call)?;
        self.written.arguments.get(&(*call, index))
    }

    /// The schema the text writes, or else the schema of the one function
    /// the call reached before, wherever the path in force leaves it, a
    /// function stored bare living in `public`.
    fn call_schema(&self, call: usize) -> Option<(&str, bool)> {
        let written = self.positions.call_at.get(&call).and_then(|at| {
            self.written.call_schemas.get(at).map(|(schema, quoted)| (schema.as_str(), *quoted))
        });
        if written.is_some() {
            return written;
        }
        if self.frozen && self.calls.get(&call).is_some_and(|reached| reached.is_empty()) {
            return Some(("pg_catalog", false));
        }
        let [function] = self.calls.get(&call)? else { return None };
        Some(qualifier_of(&function.name).named().unwrap_or((DEFAULT_SCHEMA, false)))
    }

    fn cast(&self, call: usize) -> Option<&TargetName<'static>> {
        let call = self.positions.call_at.get(&call)?;
        self.written.casts.get(call)
    }
}

/// What the text PostgreSQL deparses an expression into pins: the cast
/// around each operand and argument a selection converted, the cast written
/// for a call read as one, and the schema of an operator or a function its
/// name alone does not reach.
#[derive(Default)]
struct Deparsed {
    /// The type each converted operand is cast to, by its application and
    /// whether it is the left operand.
    operands: BTreeMap<(Site, bool), OperandType<'static>>,
    /// The schema each qualified operator name is written in.
    schemas: BTreeMap<Site, (String, bool)>,
    /// The type each converted argument is cast to, by the address of its
    /// call's node and its position.
    arguments: BTreeMap<(usize, usize), OperandType<'static>>,
    /// The schema each qualified called name is written in, by the address
    /// of the call's node.
    call_schemas: BTreeMap<usize, (String, bool)>,
    /// The type each call read as a cast is deparsed as a cast to, by the
    /// address of the call's node.
    casts: BTreeMap<usize, TargetName<'static>>,
}

impl Deparsed {
    /// The pins of the text an expression whose operator nodes and calls sit
    /// at `positions` was deparsed into before, which `written` holds, so a
    /// deparse of that text writes them again.
    fn of(written: &WrittenPins, positions: &Positions) -> Self {
        let node = |at: &usize| positions.nodes.get(*at).copied();
        let call = |at: &usize| positions.calls.get(*at).copied().flatten();
        Self {
            operands: written
                .operands
                .iter()
                .filter_map(|((at, application, left), pin)| {
                    Some((((node(at)?, *application), *left), pin.clone()))
                })
                .collect(),
            schemas: written
                .schemas
                .iter()
                .filter_map(|((at, application), pin)| {
                    Some(((node(at)?, *application), pin.clone()))
                })
                .collect(),
            arguments: written
                .arguments
                .iter()
                .filter_map(|((at, index), pin)| Some(((call(at)?, *index), pin.clone())))
                .collect(),
            call_schemas: written
                .call_schemas
                .iter()
                .filter_map(|(at, pin)| Some((call(at)?, pin.clone())))
                .collect(),
            casts: written
                .casts
                .iter()
                .filter_map(|(at, pin)| Some((call(at)?, pin.clone())))
                .collect(),
        }
    }

    /// What this deparse writes, by the positions `positions` gives the
    /// operator nodes and calls it was read from.
    fn into_written(self, positions: &Positions) -> WrittenPins {
        let node = |address: usize| positions.node_at.get(&address).copied();
        let call = |address: usize| positions.call_at.get(&address).copied();
        WrittenPins {
            operands: self
                .operands
                .into_iter()
                .filter_map(|(((at, application), left), pin)| {
                    Some(((node(at)?, application, left), pin))
                })
                .collect(),
            schemas: self
                .schemas
                .into_iter()
                .filter_map(|((at, application), pin)| Some(((node(at)?, application), pin)))
                .collect(),
            arguments: self
                .arguments
                .into_iter()
                .filter_map(|((at, index), pin)| Some(((call(at)?, index), pin)))
                .collect(),
            call_schemas: self
                .call_schemas
                .into_iter()
                .filter_map(|(at, pin)| Some((call(at)?, pin)))
                .collect(),
            casts: self.casts.into_iter().filter_map(|(at, pin)| Some((call(at)?, pin))).collect(),
        }
    }

    /// Reads what the deparse of the applications of `expression`, typed by
    /// `context` over its previous selections, pins.
    fn read(
        &mut self,
        context: &ExpressionContext<'_, '_, ParserDB>,
        database: &ParserDB,
        case: IdentifierCase,
        expression: &Expr,
    ) {
        let Ok(Some(applications)) = context.operators(expression) else { return };
        for (position, application) in applications.iter().enumerate() {
            let OperatorResolution::Selected(selected) = application.resolution() else {
                continue;
            };
            let site = (address(expression), position);
            let declared = |evidence: &OperandEvidence<'_, ParserDB>| {
                OperandType::Known {
                    type_name: evidence.target().clone().into_owned(),
                    typmod: None,
                }
            };
            // A built array is deparsed as `ARRAY[...]` of the type its
            // elements took, converted or not.
            let built = matches!(
                application.right(),
                Operand::Any(ArraySource::Built(_)) | Operand::All(ArraySource::Built(_))
            );
            // `get_rule_expr` writes a simple `CASE` comparison as its `WHEN`
            // value alone, naming no operator and hiding implicit casts, and a
            // literal an input function read as a constant of that type.
            let simple_case = matches!(expression, Expr::Case { .. });
            let literal = matches!(
                application.right(),
                Operand::Node(value)
                    if matches!(context.type_of(value), Ok(OperandType::UntypedLiteral))
            );
            for (left, evidence) in [(true, selected.left()), (false, Some(selected.right()))] {
                let Some(evidence) = evidence else { continue };
                let written = if simple_case {
                    !left && literal
                } else {
                    !evidence.conversion().is_empty() || (built && !left)
                };
                if written {
                    self.operands.insert((site, left), declared(evidence));
                }
            }
            if simple_case {
                continue;
            }
            // `generate_operator_name` qualifies an operator its name and the
            // operand types it declares do not find on the path.
            let operator = selected.operator();
            let name = application.name();
            let found = database.resolve_operator(
                TargetName::new(name.name(), name.name_is_quoted()),
                selected.left().map(declared),
                declared(selected.right()),
                case,
            );
            let reached = matches!(
                found,
                OperatorResolution::Selected(found) if core::ptr::eq(found.operator(), operator)
            );
            let target = operator.target_name();
            if let (false, Some(schema)) = (reached, target.schema()) {
                self.schemas.insert(site, (String::from(schema), target.schema_is_quoted()));
            }
        }
    }

    /// Reads what the deparse of the call `function`, the node of
    /// `expression`, typed by `context` over its previous selection, pins.
    fn read_call(
        &mut self,
        context: &ExpressionContext<'_, '_, ParserDB>,
        database: &ParserDB,
        case: IdentifierCase,
        function: &Function,
        expression: &Expr,
    ) {
        let Ok(Some(call)) = context.call(expression) else { return };
        let node = address(function);
        if let CallResolution::Cast(target) = call.resolution() {
            self.casts.insert(node, target.clone().into_owned());
        }
        let CallResolution::Selected(selected) = call.resolution() else { return };
        for (position, argument) in selected.arguments().iter().enumerate() {
            let evidence = argument.evidence();
            if !evidence.conversion().is_empty() {
                let target = evidence.target().clone().into_owned();
                let pinned = OperandType::Known { type_name: target, typmod: None };
                self.arguments.insert((node, position), pinned);
            }
        }
        // `generate_function_name` qualifies a function its name does not
        // reach on the path.
        let Some(written) = written_argument_names(function) else { return };
        let bare = TargetName::new(call.name().name(), call.name().name_is_quoted());
        let selected = selected.function();
        let reached = reached_by_name(database, &bare, &written, RoutinePath::Database, case)
            .iter()
            .any(|(held, _)| core::ptr::eq(*held, selected));
        if !reached {
            let (schema, quoted) =
                qualifier_of(&selected.name).named().unwrap_or((DEFAULT_SCHEMA, false));
            self.call_schemas.insert(node, (String::from(schema), quoted));
        }
    }
}

impl ReparsePins<ParserDB> for Deparsed {
    fn column_type(&self, _column: &str, _quoted: bool) -> Option<&DataType> {
        None
    }

    fn admits(&self, _site: Site, _operator: &PostgresCatalogOperator) -> bool {
        true
    }

    fn operand(&self, site: Site, left: bool) -> Option<&OperandType<'static>> {
        self.operands.get(&(site, left))
    }

    fn schema(&self, site: Site) -> Option<(&str, bool)> {
        self.schemas.get(&site).map(|(schema, quoted)| (schema.as_str(), *quoted))
    }

    fn admits_call(&self, _call: usize, _function: &CreateFunction) -> bool {
        true
    }

    fn argument(&self, call: usize, index: usize) -> Option<&OperandType<'static>> {
        self.arguments.get(&(call, index))
    }

    fn call_schema(&self, call: usize) -> Option<(&str, bool)> {
        self.call_schemas.get(&call).map(|(schema, quoted)| (schema.as_str(), *quoted))
    }

    fn cast(&self, call: usize) -> Option<&TargetName<'static>> {
        self.casts.get(&call)
    }
}

/// The name PostgreSQL gives `name` in a message, each part as it stores
/// it.
fn stored_name(name: &TargetName<'_>) -> String {
    let function = stored_identifier(name.name(), name.name_is_quoted());
    match name.schema() {
        Some(schema) => {
            format!("{}.{function}", stored_identifier(schema, name.schema_is_quoted()))
        }
        None => function.into_owned(),
    }
}
