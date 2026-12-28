//! The scopes of an expression or a statement written outside a query, under
//! the names its [`ExpressionScope`] reaches.

use alloc::{borrow::ToOwned, vec::Vec};

use sqlparser::ast::{CreateRuleEvent, Expr, Query, Statement};

use super::{
    AstRef, DerivationProfile, DerivedColumn, DerivedRelationRef, DerivedShape, Deriving,
    DerivingView, RelationKey, RelationOrigin,
    definition_graph::{DefinitionDerivation, DefinitionGraph, ScopeCursor, ScopeId},
    derive_view_shape, index_nested_query_scopes,
    modifying::index_nested,
};
use crate::{
    errors::LookupError,
    structs::{ExpressionScope, IdentifierCase},
    traits::{DatabaseLike, FunctionLike, Relation},
};

/// An expression or a statement a context is built over.
#[derive(Clone, Copy, Debug)]
pub(crate) enum ScopedRoot<'query> {
    /// An expression of an object, as a check constraint's.
    Expression(&'query Expr),
    /// The `SELECT` evaluating an expression of a PL/pgSQL body.
    Query(&'query Query),
    /// A query or a data-modifying statement, as a rule action or a
    /// statement of a `BEGIN ATOMIC` body.
    Statement(&'query Statement),
}

impl ScopedRoot<'_> {
    /// The root, a query written as a statement read as the query.
    pub(crate) fn unwrapped(self) -> Self {
        match self {
            Self::Statement(Statement::Query(query)) => Self::Query(query),
            root => root,
        }
    }
}

/// What the names of a part of a stored function or rule reach outside it.
pub(crate) enum NameScope<'s, 'db, DB: DatabaseLike> {
    /// What an [`ExpressionScope`] reaches.
    Expression(ExpressionScope<'s, 'db, DB>),
    /// The `new` and `old` rows of a rule's relation, whatever the event,
    /// which a bare name reaches in the condition and not in an action.
    Rule {
        /// The relation the rule is defined on.
        relation: Relation<'db, DB>,
        /// Whether the part is an action.
        action: bool,
    },
}

/// Builds the scopes of `root` under the names `scope` reaches, as
/// [`scoped_graph`] does, a call in `FROM` reaching several functions
/// outputting the columns they all name. `None` when the columns of the
/// relation `scope` reads are not known.
///
/// # Errors
///
/// Returns the relation-name lookup errors resolving the root runs into.
pub(crate) fn scoped_name_graph<'query, 'db, DB: DatabaseLike>(
    root: ScopedRoot<'query>,
    scope: &NameScope<'_, 'db, DB>,
    database: &'db DB,
    case: IdentifierCase,
) -> Result<Option<(DefinitionGraph<'query, 'db, DB>, ScopeCursor)>, LookupError> {
    let deriving = Deriving { overloads: true, ..Deriving::of(database, case) };
    let mut profile = DefinitionDerivation::new(database, case);
    let mut outer = profile.begin_unowned_scope(None);
    match scope {
        NameScope::Expression(scope) => reach(&mut profile, outer, scope, database),
        NameScope::Rule { relation, action } => {
            if *action {
                let parent = profile.location(&outer);
                outer = profile.begin_qualified_scope(parent);
            }
            match relation {
                Relation::Table(table) => {
                    for row in ["new", "old"] {
                        profile.push_table_entry(outer, table, database, Some((row, false)), true);
                    }
                }
                Relation::View(view) => {
                    let view = DerivingView::Plain(*view);
                    let Some(shape) = derive_view_shape(view, true, deriving, &mut profile)? else {
                        return Ok(None);
                    };
                    for row in ["new", "old"] {
                        let key = RelationKey { value: AstRef::Query(row), quoted: false };
                        profile.push_view_entry(outer, shape.clone(), key);
                    }
                }
                _ => return Ok(None),
            }
        }
    }
    root_graph(root, profile, outer, deriving).map(Some)
}

/// Builds the scopes of `root` under the names `scope` reaches, and answers
/// the scope holding those names.
///
/// # Errors
///
/// Returns the relation-name lookup errors resolving the root runs into.
pub(crate) fn scoped_graph<'query, 'db, DB: DatabaseLike>(
    root: ScopedRoot<'query>,
    scope: &ExpressionScope<'_, 'db, DB>,
    database: &'db DB,
    case: IdentifierCase,
) -> Result<(DefinitionGraph<'query, 'db, DB>, ScopeCursor), LookupError> {
    let deriving = Deriving::of(database, case);
    let mut profile = DefinitionDerivation::new(database, case);
    let outer = profile.begin_unowned_scope(None);
    reach(&mut profile, outer, scope, database);
    root_graph(root, profile, outer, deriving)
}

/// Builds the scopes of `root` under the scope `outer` of `profile`.
///
/// # Errors
///
/// Returns the relation-name lookup errors resolving the root runs into.
fn root_graph<'query, 'db, DB: DatabaseLike>(
    root: ScopedRoot<'query>,
    mut profile: DefinitionDerivation<'query, 'db, DB>,
    outer: ScopeId,
    deriving: Deriving<'_, 'db, DB>,
) -> Result<(DefinitionGraph<'query, 'db, DB>, ScopeCursor), LookupError> {
    let outer_cursor = Some(profile.location(&outer));
    match root.unwrapped() {
        ScopedRoot::Expression(expression) => {
            index_nested(&mut profile, &[], deriving, outer_cursor, |walker| {
                walker.expression(expression)
            })?;
            profile.record_outputs(expression)?;
        }
        ScopedRoot::Query(query) => {
            index_nested_query_scopes(
                AstRef::Query(query),
                &[],
                deriving,
                outer_cursor,
                &mut profile,
            )?;
            profile.record_outputs(query)?;
        }
        ScopedRoot::Statement(statement) => {
            profile.modifying_shape(statement, &[], deriving, outer_cursor)?;
            profile.record_outputs(statement)?;
        }
    }
    Ok(profile.finish(outer))
}

/// Fills `outer` with the relations `scope` reaches. A PL/pgSQL scope
/// reaches none, since its variables bind only names no relation holds.
fn reach<'db, DB: DatabaseLike>(
    profile: &mut DefinitionDerivation<'_, 'db, DB>,
    outer: ScopeId,
    scope: &ExpressionScope<'_, 'db, DB>,
    database: &'db DB,
) {
    match scope {
        ExpressionScope::Empty | ExpressionScope::DomainValue(_) | ExpressionScope::PlPgSql(_) => {}
        ExpressionScope::Table(table) => {
            profile.push_table_entry(outer, table, database, None, false);
        }
        ExpressionScope::Trigger(table) => {
            profile.push_table_entry(outer, table, database, Some(("new", false)), true);
            profile.push_table_entry(outer, table, database, Some(("old", false)), true);
        }
        ExpressionScope::Rule { table, event } => {
            if matches!(event, CreateRuleEvent::Insert | CreateRuleEvent::Update) {
                profile.push_table_entry(outer, table, database, Some(("new", false)), true);
            }
            if !matches!(event, CreateRuleEvent::Insert) {
                profile.push_table_entry(outer, table, database, Some(("old", false)), true);
            }
        }
        ExpressionScope::FunctionBody(function) => {
            push_parameters(profile, outer, function, database);
        }
    }
}

/// Appends the named input parameters of `function` to `outer` as one
/// relation named after the function.
fn push_parameters<'db, DB: DatabaseLike>(
    profile: &mut DefinitionDerivation<'_, 'db, DB>,
    outer: ScopeId,
    function: &'db DB::Function,
    database: &'db DB,
) {
    let mut columns = Vec::new();
    for (ordinal, name) in input_parameter_names(function, database).enumerate() {
        let Some(name) = name else { continue };
        let definition = profile.parameter_definition(function, ordinal);
        columns.push(DerivedColumn {
            name: name.name().to_owned(),
            quoted: name.name_is_quoted(),
            source: None,
            definition,
            marker: core::marker::PhantomData,
        });
    }
    let key =
        RelationKey { value: AstRef::Database(function.name()), quoted: function.name_is_quoted() };
    let mut outer = outer;
    let data = profile.scope_mut(&mut outer);
    data.derived.push(DerivedRelationRef {
        key: Some(key),
        identity: Some(key),
        shape: DerivedShape { columns, row_preserving: false },
        nullable: false,
        entry_index: data.from_entry_count,
        origin: RelationOrigin::Parameters,
        view: None,
    });
    data.from_entry_count += 1;
}

/// The name of each input parameter of `function`, in the order `$n` counts
/// them, `None` for an unnamed one.
pub(crate) fn input_parameter_names<'db, DB: DatabaseLike>(
    function: &'db DB::Function,
    database: &'db DB,
) -> impl Iterator<Item = Option<crate::structs::TargetName<'db>>> {
    function
        .argument_modes()
        .zip(function.argument_names(database))
        .filter(|(mode, _)| is_input(mode))
        .map(|(_, name)| name)
}

/// Whether a parameter of mode `mode` is an input a body reads.
pub(crate) const fn is_input(mode: &sqlparser::ast::ArgMode) -> bool {
    !matches!(mode, sqlparser::ast::ArgMode::Out)
}
