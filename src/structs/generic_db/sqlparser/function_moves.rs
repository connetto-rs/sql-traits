//! Moving and renaming functions, as `ALTER SCHEMA ... RENAME TO`,
//! `ALTER FUNCTION ... RENAME TO` and `ALTER FUNCTION ... SET SCHEMA` do.
//!
//! PostgreSQL binds a call to the function it reaches when the call is
//! written, so a moved function stays the one every call runs. The model
//! holds those bindings, and respells each call bound to a moved function to
//! the function's new schema-qualified name, which keeps the call reaching it
//! whatever search path later reads it. A body written as a string is not
//! bound and keeps its text, as in PostgreSQL.

use alloc::{string::ToString, sync::Arc, vec::Vec};
use core::ops::ControlFlow;

use sqlparser::ast::{
    CreateFunction, CreateFunctionBody, ObjectName, UserDefinedTypeRangeOption,
    UserDefinedTypeRepresentation, UserDefinedTypeSqlDefinitionOption,
};

use super::{
    CarriedCalls, ParserDB, ParserDBBuilder, StoredTable, function_argument_types, partition_keys,
};
use crate::{
    errors::Error,
    impls::{ParserDialect, SqlparserDialect},
    structs::{
        MaterializedView, Node, RelationIdentity, TableAttribute, UserDefinedType, View,
        ViewDeclaration, ViewMetadata,
        metadata::{BoundCall, ExpressionCalls},
    },
    utils::{
        call_sites::{call_reaches, respell_calls},
        walk::WalkMut,
    },
};

/// The functions a statement moves, each with the name it is stored under
/// afterwards.
pub(super) struct Moves<D: ParserDialect>(
    Vec<(Arc<Node<CreateFunction, D>>, ObjectName)>,
    SqlparserDialect,
);

impl<D: ParserDialect> Moves<D> {
    /// Moves each function of `moving` to the name paired with it.
    pub(super) fn new(
        moving: Vec<(Arc<Node<CreateFunction, D>>, ObjectName)>,
        dialect: SqlparserDialect,
    ) -> Self {
        Self(moving, dialect)
    }

    /// The name the stored function `function` moves to, if it moves.
    fn name_of(&self, function: &Node<CreateFunction, D>) -> Option<&ObjectName> {
        self.0
            .iter()
            .find(|(moving, _)| core::ptr::eq(moving.as_ref(), function))
            .map(|(_, name)| name)
    }

    /// Whether a call bound to `binding` reaches a moving function.
    fn reached_by(&self, binding: &ExpressionCalls<Node<CreateFunction, D>>) -> bool {
        binding.functions().any(|function| self.name_of(function).is_some())
    }

    /// The name a call bound to `binding` is respelled to, or [`None`] when
    /// it reaches no moving function.
    ///
    /// # Errors
    ///
    /// Returns the moving function the call reaches when it also reaches a
    /// function that stays, which the call cannot be respelled to follow.
    fn renamed<'a>(
        &'a self,
        binding: &'a [Arc<Node<CreateFunction, D>>],
    ) -> Result<Option<&'a ObjectName>, &'a CreateFunction> {
        let mut renamed = None;
        let mut stays = false;
        for function in binding {
            match self.name_of(function) {
                Some(name) => {
                    renamed.get_or_insert((function.as_ref(), name));
                }
                None => stays = true,
            }
        }
        match renamed {
            Some((function, _)) if stays => Err(function),
            renamed => Ok(renamed.map(|(_, name)| name)),
        }
    }
}

/// Respells every call of `node` that `calls`, the bindings resolved from
/// `node`, bind to a moving function.
///
/// # Errors
///
/// Returns [`Error::MovedFunctionCallAmbiguous`] for a call reaching both a
/// moving function and one that stays.
fn respell<N: WalkMut + ?Sized, D: ParserDialect>(
    node: &mut N,
    calls: &ExpressionCalls<Node<CreateFunction, D>>,
    moves: &Moves<D>,
) -> Result<(), Error> {
    let mut sites = calls.sites();
    respell_each(node, |name, _| renamed_call(moves, sites.next(), name))
}

/// The name a call written `call` and bound to `binding` is respelled to, or
/// [`None`] when it reaches no moving function.
///
/// # Errors
///
/// Returns [`Error::MovedFunctionCallAmbiguous`] for a call reaching both a
/// moving function and one that stays.
fn renamed_call<D: ParserDialect>(
    moves: &Moves<D>,
    binding: Option<&[Arc<Node<CreateFunction, D>>]>,
    call: &ObjectName,
) -> Result<Option<ObjectName>, Error> {
    match binding.map_or(Ok(None), |binding| moves.renamed(binding)) {
        Ok(renamed) => Ok(renamed.cloned()),
        Err(function) => {
            Err(Error::MovedFunctionCallAmbiguous {
                function_name: moves.1.stored_object_name_last(&function.name),
                call: call.to_string(),
            })
        }
    }
}

/// Respells every function name a user-defined type's definition writes, in
/// the order its calls bind them, to the name its bound function moves to.
fn respell_user_type<D: ParserDialect>(
    node: &mut UserDefinedType,
    calls: &ExpressionCalls<Node<CreateFunction, D>>,
    moves: &Moves<D>,
) -> Result<(), Error> {
    let mut sites = calls.sites();
    let mut respell = |name: &mut ObjectName| -> Result<(), Error> {
        renamed_call(moves, sites.next(), name).map(|renamed| {
            if let Some(renamed) = renamed {
                *name = renamed;
            }
        })
    };
    // A base type and a range declare functions, which a moved one respells.
    if let Some(UserDefinedTypeRepresentation::SqlDefinition { options }) =
        node.representation.as_mut()
    {
        for option in options {
            if let Some(name) = base_function_name(option) {
                respell(name)?;
            }
        }
    }
    if let Some(UserDefinedTypeRepresentation::Range { options }) = node.representation.as_mut() {
        for option in options {
            if let Some(name) = range_function_name(option) {
                respell(name)?;
            }
        }
    }
    Ok(())
}

/// The function name a base type option declares, or none for an option that
/// declares no function.
fn base_function_name(option: &mut UserDefinedTypeSqlDefinitionOption) -> Option<&mut ObjectName> {
    match option {
        UserDefinedTypeSqlDefinitionOption::Input(name)
        | UserDefinedTypeSqlDefinitionOption::Output(name)
        | UserDefinedTypeSqlDefinitionOption::Receive(name)
        | UserDefinedTypeSqlDefinitionOption::Send(name)
        | UserDefinedTypeSqlDefinitionOption::TypmodOut(name)
        | UserDefinedTypeSqlDefinitionOption::Analyze(name)
        | UserDefinedTypeSqlDefinitionOption::Subscript(name)
        | UserDefinedTypeSqlDefinitionOption::TypmodIn(name) => Some(name),
        _ => None,
    }
}

/// The function name a range option declares, or none for the subtype and
/// multirange options, which name types.
fn range_function_name(option: &mut UserDefinedTypeRangeOption) -> Option<&mut ObjectName> {
    match option {
        UserDefinedTypeRangeOption::Canonical(name)
        | UserDefinedTypeRangeOption::SubtypeDiff(name) => Some(name),
        _ => None,
    }
}

/// Respells every call of `node` to the name `renamed` gives it from its
/// written name and argument count, leaving a call it gives none as written.
fn respell_each<N: WalkMut + ?Sized>(
    node: &mut N,
    mut renamed: impl FnMut(&ObjectName, usize) -> Result<Option<ObjectName>, Error>,
) -> Result<(), Error> {
    let flow = respell_calls(node, |name, arguments| {
        match renamed(name, arguments) {
            Ok(respelled) => ControlFlow::Continue(respelled),
            Err(error) => ControlFlow::Break(error),
        }
    });
    match flow {
        ControlFlow::Continue(()) => Ok(()),
        ControlFlow::Break(error) => Err(error),
    }
}

/// Respells the calls to a moving function in the queries of `views`, whose
/// declaration `declaration` reaches.
#[expect(clippy::type_complexity, reason = "the stored rows of a view kind")]
fn respell_view_queries<V: Clone, D: ParserDialect>(
    views: &mut [(Arc<Node<V, D>>, Arc<ViewMetadata<D>>, RelationIdentity)],
    declaration: fn(&mut V) -> &mut ViewDeclaration,
    moves: &Moves<D>,
) -> Result<(), Error> {
    for (view, metadata, _) in views {
        if moves.reached_by(metadata.calls()) {
            respell(declaration(Node::make_mut(view)).query_mut(), metadata.calls(), moves)?;
        }
    }
    Ok(())
}

/// Respells the calls to a moving function that the policies, views,
/// materialized view indexes, rules, domains and types hold.
///
/// # Errors
///
/// Returns [`Error::MovedFunctionCallAmbiguous`] for a call reaching both a
/// moving function and one that stays.
fn respell_expression_holders<D: ParserDialect>(
    builder: &mut ParserDBBuilder<D>,
    moves: &Moves<D>,
) -> Result<(), Error> {
    builder.policies_mut().edit_each(|entries| {
        for (policy, metadata) in entries {
            if moves.reached_by(metadata.using_calls()) || moves.reached_by(metadata.check_calls())
            {
                let policy = Arc::make_mut(policy);
                respell(&mut policy.using, metadata.using_calls(), moves)?;
                respell(&mut policy.with_check, metadata.check_calls(), moves)?;
                for (written, calls) in Arc::make_mut(metadata).written_clauses_mut() {
                    if let Some(written) = written {
                        respell(written, calls, moves)?;
                    }
                }
            }
        }
        Ok::<_, Error>(())
    })?;
    builder
        .views_mut()
        .edit_each(|views| respell_view_queries(views, View::declaration_mut, moves))?;
    builder
        .materialized_views_mut()
        .edit_each(|views| respell_view_queries(views, MaterializedView::declaration_mut, moves))?;
    builder.materialized_view_indices_mut().edit_each(|entries| {
        for (index, metadata) in entries {
            if moves.reached_by(metadata.calls()) {
                respell(Arc::make_mut(index).index_mut(), metadata.calls(), moves)?;
            }
        }
        Ok::<_, Error>(())
    })?;
    builder.rules_mut().edit_each(|entries| {
        for (rule, calls) in entries {
            if moves.reached_by(calls) {
                respell(Arc::make_mut(rule), calls, moves)?;
            }
        }
        Ok::<_, Error>(())
    })?;
    builder.domains_mut().edit_each(|entries| {
        for (domain, metadata) in entries {
            if moves.reached_by(metadata.calls()) {
                respell(Arc::make_mut(domain), metadata.calls(), moves)?;
            }
        }
        Ok::<_, Error>(())
    })?;
    builder.user_defined_types_mut().edit_each(|entries| {
        for (type_, metadata) in entries {
            if moves.reached_by(metadata.calls()) {
                respell_user_type(Node::make_mut(type_), metadata.calls(), moves)?;
            }
        }
        Ok::<_, Error>(())
    })
}

/// Moves every function of `moves` to its new name, respelling every call
/// bound to one and re-pointing every binding at the moved node.
///
/// # Errors
///
/// Returns [`Error::MovedFunctionCallAmbiguous`] for a call reaching both a
/// moving function and one that stays, and the refusals rebuilding a table
/// meets.
pub(super) fn move_functions<D: ParserDialect>(
    mut builder: ParserDBBuilder<D>,
    moves: &Moves<D>,
) -> Result<ParserDBBuilder<D>, Error> {
    let mut replaced = Vec::new();
    builder.functions_mut().edit_each(|entries| {
        for (function, metadata) in entries {
            let renamed = moves.name_of(function).cloned();
            let calls_moved = moves.reached_by(metadata.body_calls());
            if renamed.is_none() && !calls_moved {
                continue;
            }
            let stale = Arc::clone(function);
            let node = Arc::make_mut(function);
            if let Some(renamed) = renamed {
                node.name = renamed;
            }
            match &mut node.function_body {
                Some(CreateFunctionBody::Return(expression)) => {
                    respell(expression, metadata.body_calls(), moves)?;
                }
                Some(CreateFunctionBody::BeginAtomic(block)) => {
                    respell(&mut block.statements, metadata.body_calls(), moves)?;
                }
                _ => {}
            }
            replaced.push((stale, Arc::clone(function)));
        }
        Ok::<_, Error>(())
    })?;
    respell_expression_holders(&mut builder, moves)?;
    let case = builder.identifier_case();
    builder.triggers_mut().edit_each(|entries| {
        for (trigger, metadata) in entries {
            if moves.reached_by(metadata.calls()) {
                respell(&mut Arc::make_mut(trigger).condition, metadata.calls(), moves)?;
            }
            // A trigger holds the name of the function it runs, bound at
            // creation and left bare for one in the default schema.
            let runs = trigger.exec_body.as_ref().and_then(|body| {
                moves.0.iter().find(|(function, _)| {
                    call_reaches(
                        function.as_ref(),
                        &body.func_desc.name,
                        0,
                        || [("public", false)].into_iter(),
                        case,
                    ) && function_argument_types(function.args.as_deref()).is_empty()
                })
            });
            if let Some((_, renamed)) = runs
                && let Some(body) = &mut Arc::make_mut(trigger).exec_body
            {
                body.func_desc.name = renamed.clone();
            }
        }
        Ok::<_, Error>(())
    })?;

    builder = respell_tables(builder, moves)?;

    for (stale, fresh) in &replaced {
        builder.repoint_function(stale, fresh);
    }
    Ok(builder)
}

/// Respells the calls bound to a moving function in every table, through its
/// columns, its checks and its indexes, and rebuilds each such table.
fn respell_tables<D: ParserDialect>(
    mut builder: ParserDBBuilder<D>,
    moves: &Moves<D>,
) -> Result<ParserDBBuilder<D>, Error> {
    let mut tables: Vec<StoredTable> = Vec::new();
    let mut held = |table: &Node<sqlparser::ast::CreateTable, D>| {
        let stored = StoredTable::of(table);
        if !tables.contains(&stored) {
            tables.push(stored);
        }
    };
    for (column, metadata, _) in builder.columns() {
        if moves.reached_by(metadata.calls()) {
            held(TableAttribute::table(column.as_ref()));
        }
    }
    for (check, metadata) in builder.check_constraints() {
        if moves.reached_by(metadata.calls()) {
            held(TableAttribute::table(check.as_ref()));
        }
    }
    for (index, metadata) in builder.indices() {
        if moves.reached_by(metadata.calls()) {
            held(TableAttribute::table(index.as_ref()));
        }
    }
    for (unique_key, metadata) in builder.unique_indices() {
        if moves.reached_by(metadata.calls()) {
            held(TableAttribute::table(unique_key.as_ref()));
        }
    }
    for (exclusion, metadata) in builder.exclusion_indices() {
        if moves.reached_by(metadata.calls()) {
            held(exclusion.constraint().table());
        }
    }
    for (table, metadata, _) in builder.tables() {
        if moves.reached_by(metadata.partition_key_calls()) {
            held(table);
        }
    }

    let case = builder.identifier_case();
    for stored in tables {
        builder.indices_mut().edit_each(|entries| {
            for (index, metadata) in entries {
                if stored.matches(TableAttribute::table(index.as_ref()), case)
                    && moves.reached_by(metadata.calls())
                {
                    Arc::make_mut(index)
                        .edit_attribute(|index| respell(index, metadata.calls(), moves))?;
                }
            }
            Ok::<_, Error>(())
        })?;
        // The rebuild finds each bound call by name and argument count.
        let mut bound = CarriedCalls::default();
        for (column, metadata, _) in builder.columns() {
            if stored.matches(TableAttribute::table(column.as_ref()), case) {
                bound.record(column.attribute(), metadata.calls());
            }
        }
        for (check, metadata) in builder.check_constraints() {
            if stored.matches(TableAttribute::table(check.as_ref()), case) {
                bound.record(check.attribute().expr.as_ref(), metadata.calls());
            }
        }
        for (unique_key, metadata) in builder.unique_indices() {
            if stored.matches(TableAttribute::table(unique_key.as_ref()), case) {
                bound.record(unique_key.attribute(), metadata.calls());
            }
        }
        for (exclusion, metadata) in builder.exclusion_indices() {
            let declared = exclusion.constraint();
            if stored.matches(declared.table(), case) {
                bound.record(declared.attribute(), metadata.calls());
            }
        }
        for (table, metadata, _) in builder.tables() {
            if let (true, Some(entries)) =
                (stored.matches(table, case), partition_keys::key_entries(table))
            {
                bound.record(entries, metadata.partition_key_calls());
            }
        }
        builder = ParserDB::replace_table_node_carrying(
            builder,
            &stored,
            |carried| {
                carried.rename(|binding| moves.renamed(binding).ok().flatten().cloned());
            },
            |_, node| {
                respell_each(node, |name, arguments| {
                    let binding = bound.take_bound(name, arguments);
                    renamed_call(moves, binding.as_ref().map(BoundCall::reached), name)
                })
            },
        )?;
    }
    Ok(builder)
}
