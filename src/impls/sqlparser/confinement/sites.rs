//! What the statements of a PL/pgSQL body do with the rows they read.

use alloc::{borrow::Cow, string::String, vec::Vec};
use core::ptr;

use sqlparser::ast::{
    AccessExpr, Expr, Function, FunctionArg, FunctionArgExpr, FunctionArguments, Ident, ObjectName,
    Query, SelectItem, SetExpr, Statement, Value,
};
use sqlparser_plpgsql::embedded::{
    AliasTarget, Block, Branch, DeclarationKind, LoopControl, Node, NodeKind, RaiseLevel, Target,
};

use crate::{structs::EmbeddedSql, utils::identifier_resolution::normalize_identifier};

/// The statements and expressions of a PL/pgSQL body whose rows decide
/// nothing, and what the body does with `NEW`.
#[derive(Default)]
pub(super) struct Kinds {
    /// The exception messages whose evaluation no handler can distinguish.
    quiet_expressions: Vec<*const Query>,
    /// Whether the body reads `GET DIAGNOSTICS`, which the rows its
    /// statements find decide.
    pub(super) diagnostics: bool,
    /// Whether any block can distinguish evaluation errors from raised errors.
    pub(super) handlers: bool,
    /// The conditions of `IF` and `ELSIF` branches that only raise an
    /// exception.
    raising: Vec<*const Query>,
    /// The queries of `PERFORM`.
    performs: Vec<*const Statement>,
    /// The values `RETURN` returns.
    returned: Vec<*const Query>,
    /// The queries of `SELECT ... INTO`, each with the names of its targets.
    selects_into: Vec<(*const Statement, Vec<ObjectName>)>,
    /// The stored names of the fields of `NEW` the body assigns, `None` when
    /// it may write `NEW` as a whole.
    pub(super) rewritten: Option<Vec<String>>,
    /// Whether every `RETURN` of the body returns `NEW`.
    pub(super) returns_new: bool,
    /// Whether every `RETURN` of the body returns `NEW` or `NULL`.
    pub(super) returns_new_or_null: bool,
}

impl Kinds {
    /// The kinds of the statements of `block`.
    pub(super) fn of(block: &Block) -> Self {
        let mut kinds = Self {
            returns_new: true,
            returns_new_or_null: true,
            rewritten: Some(Vec::new()),
            ..Self::default()
        };
        kinds.block(block);
        if kinds.handlers {
            kinds.quiet_expressions.clear();
        }
        kinds
    }

    /// Whether the body writes `NEW` or one of its fields.
    pub(super) fn writes_new(&self) -> bool {
        self.rewritten.as_ref().is_none_or(|fields| !fields.is_empty())
    }

    /// Whether the rows `sql` reads decide a branch, a raise, a value the
    /// body assigns or returns, or `FOUND`, the body reading `FOUND` when
    /// `found` says.
    pub(super) fn decides(&self, sql: EmbeddedSql<'_>, found: bool) -> bool {
        if found || self.diagnostics {
            return true;
        }
        let EmbeddedSql::Expression(query) = sql else { return true };
        !self.quiet_expressions.iter().any(|quiet| ptr::eq(*quiet, query))
    }

    /// Whether `sql` is an exception message whose evaluation no handler can
    /// distinguish.
    pub(super) fn quiet(&self, sql: EmbeddedSql<'_>) -> bool {
        matches!(sql, EmbeddedSql::Expression(query)
            if self.quiet_expressions.iter().any(|quiet| ptr::eq(*quiet, query)))
    }

    /// Whether `sql` is the condition of an `IF` or `ELSIF` branch that does
    /// nothing but raise an exception.
    pub(super) fn raises(&self, sql: EmbeddedSql<'_>) -> bool {
        matches!(sql, EmbeddedSql::Expression(query)
            if self.raising.iter().any(|raising| ptr::eq(*raising, query)))
    }

    /// Whether `sql` is the query of a `PERFORM`.
    pub(super) fn performs(&self, sql: EmbeddedSql<'_>) -> bool {
        matches!(sql, EmbeddedSql::Statement(statement)
            if self.performs.iter().any(|performed| ptr::eq(*performed, statement)))
    }

    /// The names of the targets, when `sql` is the query of a `SELECT ...
    /// INTO`.
    pub(super) fn selected_targets(&self, sql: EmbeddedSql<'_>) -> Option<&[ObjectName]> {
        let EmbeddedSql::Statement(statement) = sql else { return None };
        self.selects_into
            .iter()
            .find(|(selected, _)| ptr::eq(*selected, statement))
            .map(|(_, targets)| targets.as_slice())
    }

    /// Whether `sql` is the value a `RETURN` returns.
    pub(super) fn returns(&self, sql: EmbeddedSql<'_>) -> bool {
        matches!(sql, EmbeddedSql::Expression(query)
            if self.returned.iter().any(|returned| ptr::eq(*returned, query)))
    }

    /// Visits declarations, statements and exception handlers of a block.
    fn block(&mut self, block: &Block) {
        self.handlers |= !block.handlers.is_empty();
        for declaration in &block.declarations {
            if declaration.name.eq_ignore_ascii_case("new")
                || matches!(&declaration.kind,
                    DeclarationKind::Alias(AliasTarget::Name(name)) if names_new(name))
            {
                self.rewritten = None;
            }
        }
        self.nodes(&block.statements);
        for handler in &block.handlers {
            self.nodes(&handler.statements);
        }
    }

    /// Visits a sequence of body statements.
    fn nodes(&mut self, nodes: &[Node]) {
        for node in nodes {
            self.node(node);
        }
    }

    /// Records writes to a trigger row target: the field `NEW.field` names,
    /// or the whole row for `NEW` itself and any other spelling reaching it.
    fn target(&mut self, target: &Target) {
        if !names_new(&target.name) {
            return;
        }
        let field = match target.name.0.as_slice() {
            [row, field, ..] => {
                row.as_ident()
                    .filter(|row| is_new_ident(row))
                    .and(field.as_ident())
                    .map(|field| normalize_identifier(&field.value, field.quote_style.is_some()))
            }
            _ => None,
        };
        self.write(field);
    }

    /// Records the writes a `CALL` may make back to its arguments, to the
    /// field of `NEW` an argument names, or to the whole row for `NEW` itself.
    fn call(&mut self, call: &Function) {
        let FunctionArguments::List(list) = &call.args else { return };
        for argument in &list.args {
            let (FunctionArg::Unnamed(argument)
            | FunctionArg::Named { arg: argument, .. }
            | FunctionArg::ExprNamed { arg: argument, .. }) = argument;
            let FunctionArgExpr::Expr(argument) = argument else { continue };
            let field = match argument {
                Expr::Identifier(row) if is_new_ident(row) => None,
                Expr::CompoundIdentifier(parts) => {
                    match parts.as_slice() {
                        [row, field, ..] if is_new_ident(row) => Some(field),
                        _ => continue,
                    }
                }
                Expr::CompoundFieldAccess { root, access_chain } => {
                    match (root.as_ref(), access_chain.first()) {
                        (Expr::Identifier(row), Some(AccessExpr::Dot(Expr::Identifier(field))))
                            if is_new_ident(row) =>
                        {
                            Some(field)
                        }
                        (Expr::Identifier(row), _) if is_new_ident(row) => None,
                        (Expr::CompoundIdentifier(parts), _) => {
                            match parts.as_slice() {
                                [row, field, ..] if is_new_ident(row) => Some(field),
                                _ => continue,
                            }
                        }
                        _ => continue,
                    }
                }
                _ => continue,
            };
            self.write(
                field.map(|field| normalize_identifier(&field.value, field.quote_style.is_some())),
            );
        }
    }

    /// Records a write to `field` of `NEW`, or to the whole row for `None`.
    fn write(&mut self, field: Option<Cow<'_, str>>) {
        match (field, &mut self.rewritten) {
            (Some(field), Some(fields)) => {
                if !fields.iter().any(|held| *held == field) {
                    fields.push(field.into_owned());
                }
            }
            (None, _) => self.rewritten = None,
            (Some(_), None) => {}
        }
    }

    /// Classifies the effects of one body statement.
    fn node(&mut self, node: &Node) {
        match &node.kind {
            NodeKind::Statement { statement, into } => {
                if let Statement::Call(call) = statement.as_ref() {
                    self.call(call);
                }
                if let Some(into) = into {
                    into.targets.iter().for_each(|target| self.target(target));
                    if matches!(statement.as_ref(), Statement::Query(_)) {
                        let targets = into.targets.iter().map(|target| target.name.clone());
                        self.selects_into
                            .push((ptr::from_ref(statement.as_ref()), targets.collect()));
                    }
                }
            }
            NodeKind::Assignment(assignment) => self.target(&assignment.target),
            NodeKind::Dynamic { into, .. } => {
                if let Some(into) = into {
                    into.targets.iter().for_each(|target| self.target(target));
                }
            }
            NodeKind::Fetch(fetch) => fetch.targets.iter().for_each(|target| self.target(target)),
            NodeKind::Diagnostics(diagnostics) => {
                self.diagnostics = true;
                diagnostics.items.iter().for_each(|item| self.target(&item.target));
            }
            NodeKind::Block(block) => self.block(block),
            NodeKind::If(choice) => {
                for branch in &choice.branches {
                    if only_raises(branch) {
                        self.raising.push(ptr::from_ref(branch.condition.as_ref()));
                    }
                    self.nodes(&branch.statements);
                }
                self.nodes(&choice.otherwise);
            }
            NodeKind::Case(choice) => {
                for branch in &choice.branches {
                    self.nodes(&branch.statements);
                }
                if let Some(otherwise) = &choice.otherwise {
                    self.nodes(otherwise);
                }
            }
            NodeKind::Loop(repeated) => {
                match &repeated.control {
                    LoopControl::Query { targets, .. }
                    | LoopControl::Array { targets, .. }
                    | LoopControl::Dynamic { targets, .. } => {
                        for target in targets {
                            self.target(target);
                        }
                    }
                    LoopControl::Range { variable, .. } | LoopControl::Cursor { variable, .. } => {
                        if variable.eq_ignore_ascii_case("new") {
                            self.rewritten = None;
                        }
                    }
                    LoopControl::Unconditional | LoopControl::While(_) => {}
                }
                self.nodes(&repeated.statements);
            }
            NodeKind::Return { value } => {
                self.returns_new &= value.as_deref().is_some_and(is_new);
                self.returns_new_or_null &=
                    value.as_deref().is_some_and(|value| is_new(value) || is_null(value));
                if let Some(value) = value {
                    self.returned.push(ptr::from_ref(value.as_ref()));
                }
            }
            NodeKind::Perform { query } => self.performs.push(ptr::from_ref(query.as_ref())),
            NodeKind::Raise(raise) if raise.level == RaiseLevel::Exception => {
                self.quiet_expressions.extend(raise.arguments.iter().map(ptr::from_ref));
                self.quiet_expressions
                    .extend(raise.options.iter().map(|option| ptr::from_ref(&option.value)));
            }
            NodeKind::Assert(assert) => {
                if let Some(message) = &assert.message {
                    self.quiet_expressions.push(ptr::from_ref(message.as_ref()));
                }
            }
            NodeKind::Raise(_)
            | NodeKind::Open(_)
            | NodeKind::Move { .. }
            | NodeKind::Close { .. }
            | NodeKind::Commit { .. }
            | NodeKind::Rollback { .. }
            | NodeKind::Exit(_)
            | NodeKind::ReturnNext { .. }
            | NodeKind::ReturnQuery(_) => {}
        }
    }
}

/// Whether `branch` does nothing but raise an exception.
fn only_raises(branch: &Branch) -> bool {
    matches!(branch.statements.as_slice(),
        [Node { kind: NodeKind::Raise(raise), .. }] if raise.level == RaiseLevel::Exception)
}

/// Whether `name`, a variable a statement writes, is `NEW` or a field of it.
fn names_new(name: &ObjectName) -> bool {
    name.0.iter().take(2).filter_map(|part| part.as_ident()).any(is_new_ident)
}

/// Whether `ident` names the variable `NEW`.
fn is_new_ident(ident: &Ident) -> bool {
    if ident.quote_style.is_some() {
        ident.value == "new"
    } else {
        ident.value.eq_ignore_ascii_case("new")
    }
}

/// Whether `value`, the expression a `RETURN` evaluates, is `NULL`.
fn is_null(value: &Query) -> bool {
    let SetExpr::Select(select) = value.body.as_ref() else {
        return false;
    };
    matches!(
        select.projection.as_slice(),
        [SelectItem::UnnamedExpr(Expr::Value(value))] if value.value == Value::Null
    ) && select.from.is_empty()
        && select.selection.is_none()
}

/// Whether `value`, the expression a `RETURN` evaluates, is `NEW` itself.
fn is_new(value: &Query) -> bool {
    let SetExpr::Select(select) = value.body.as_ref() else {
        return false;
    };
    matches!(
        select.projection.as_slice(),
        [SelectItem::UnnamedExpr(Expr::Identifier(ident))]
            if ident.quote_style.is_none() && ident.value.eq_ignore_ascii_case("new")
    ) && select.from.is_empty()
        && select.selection.is_none()
}
