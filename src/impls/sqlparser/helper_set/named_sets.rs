//! The sets a helper body names in the place of a table, another helper it
//! calls or an item of its `WITH` that is not read where it is named.

use alloc::{
    borrow::Cow,
    boxed::Box,
    string::{String, ToString},
    vec,
    vec::Vec,
};
use core::ops::ControlFlow;

use sqlparser::ast::{
    BinaryOperator, Expr, FunctionArg, Ident, InTarget, ObjectName, ObjectNamePart, Query, Select,
    SelectItem, SetExpr, Statement, TableAlias, TableFactor, TableWithJoins, Visitor,
    WildcardAdditionalOptions, With,
};
use sqlparser_expr_eval::syntax::unnest;

use super::{
    Named, Reader, Scope, aliased_relation, conjoined, conjunction,
    items::{item_named, over},
    join_condition, plain_query, plain_table, same_ident, walk_columns,
};
use crate::{
    errors::HelperSetError,
    structs::SetSource,
    traits::{DatabaseLike, FunctionLike},
    utils::{
        object_name::object_name_last_part,
        quote_identifier::{function_identity, quote_identifier, view_identity},
        walk::{walk, walk_expressions},
    },
};

/// The names of the set a relation reads, beside the helper it calls.
type SetNamed<'q, 'db, DB> = (Named<'q>, Option<&'db <DB as DatabaseLike>::Function>);

impl<'db, DB: DatabaseLike> Reader<'db, DB> {
    /// The names a relation `name` writes gives the set it reads, the helper
    /// it calls with `arguments` or the item of the body's `WITH` it names
    /// without them, each renamed by `alias`, beside the helper called.
    /// `None` where it names neither.
    pub(super) fn set_named<'q>(
        &self,
        scope: &Scope<'db, DB>,
        (name, alias, arguments): (&'q ObjectName, Option<&'q TableAlias>, Option<&[FunctionArg]>),
        shape: impl Fn() -> HelperSetError,
    ) -> Result<Option<SetNamed<'q, 'db, DB>>, HelperSetError> {
        let Some(arguments) = arguments else {
            let (Some(items), Some(position)) = (&scope.items, scope.item_named(name)) else {
                return Ok(None);
            };
            let columns = item_columns(&items.with, position).ok_or_else(&shape)?;
            let qualifier = Cow::Owned(items.with.cte_tables[position].alias.name.clone());
            let columns = columns.into_iter().map(|column| Cow::Owned(column.clone())).collect();
            let named = Named::aliased(alias, qualifier, columns).ok_or_else(shape)?;
            return Ok(Some((named, None)));
        };
        let Some(callee) = self.called(scope, name, arguments.len())? else {
            return Err(HelperSetError::UnresolvedCall {
                subject: scope.subject.clone(),
                call: name.to_string(),
            });
        };
        // A function in `FROM` is named by its own name, without its schema.
        let (function_name, quoted) = object_name_last_part(name).ok_or_else(&shape)?;
        let qualifier = Ident { quote_style: quoted.then_some('"'), ..Ident::new(function_name) };
        let declared: Vec<Cow<'q, Ident>> = callee
            .returned_columns(self.database)
            .map(|(column, _)| {
                let ident = Ident::new(column.name());
                Cow::Owned(Ident { quote_style: column.name_is_quoted().then_some('"'), ..ident })
            })
            .collect();
        // A function returning one unnamed column names it for the relation.
        let columns =
            if declared.is_empty() {
                vec![alias.map_or_else(
                    || Cow::Owned(qualifier.clone()),
                    |alias| Cow::Borrowed(&alias.name),
                )]
            } else {
                declared
            };
        let named = Named::aliased(alias, Cow::Owned(qualifier), columns).ok_or_else(shape)?;
        Ok(Some((named, Some(callee))))
    }

    /// `select` with its `FROM` reading one table joined to a set (see
    /// [`set_named`](Self::set_named)) by `INNER JOIN ... ON` a conjunction
    /// of equalities, each comparing a column of the set with a column of
    /// the table and every column of the set compared once, rewritten as the
    /// table's rows whose compared columns the set holds, `(<columns>) IN
    /// (SELECT * FROM <set>)` beside its condition. The join keeps every row
    /// of the table the set holds a row equal to, once per such row, and the
    /// membership keeps it once, which is the same set of rows. `None` where
    /// it writes no such join, or names the set's columns beside the join's
    /// condition, where the rewrite would drop what it names.
    pub(super) fn joined_set(
        &self,
        scope: &Scope<'db, DB>,
        select: &Select,
    ) -> Result<Option<Select>, HelperSetError> {
        let shape = || scope.arm_shape(select);
        let [from] = select.from.as_slice() else { return Ok(None) };
        let [join] = from.joins.as_slice() else { return Ok(None) };
        let Some(on) = join_condition(join).filter(|_| !join.global) else { return Ok(None) };
        for (set, table) in [(&from.relation, &join.relation), (&join.relation, &from.relation)] {
            let Some((name, alias, arguments)) = aliased_relation(set) else { continue };
            let arguments = arguments.map(|arguments| arguments.args.as_slice());
            let Some((named, _)) = self.set_named(scope, (name, alias, arguments), shape)? else {
                continue;
            };
            let Some((table_name, table_alias)) = plain_table(table) else { return Ok(None) };
            if scope.item_named(table_name).is_some() {
                return Ok(None);
            }
            let table_qualifier = if let Some(alias) = table_alias {
                alias.clone()
            } else {
                let (name, quoted) = object_name_last_part(table_name).ok_or_else(shape)?;
                Ident { quote_style: quoted.then_some('"'), ..Ident::new(name) }
            };
            if same_ident(&table_qualifier, &named.qualifier) {
                return Ok(None);
            }
            let Some(compared) = compared_columns(on, &named, &table_qualifier) else {
                return Ok(None);
            };
            if names_set(select, &named) {
                return Ok(None);
            }
            let membership = membership(&compared, set, select);
            return Ok(Some(Select {
                from: vec![TableWithJoins { relation: table.clone(), joins: Vec::new() }],
                selection: conjoined(core::iter::once(&membership).chain(&select.selection)),
                ..select.clone()
            }));
        }
        Ok(None)
    }
}

/// `(<operands>) IN (SELECT * FROM <set>)`, the subquery written over
/// `select`, a plain `SELECT`.
pub(super) fn membership(operands: &[&Expr], set: &TableFactor, select: &Select) -> Expr {
    let operands = match operands {
        [operand] => (*operand).clone(),
        operands => Expr::Tuple(operands.iter().map(|operand| (*operand).clone()).collect()),
    };
    let read = Select {
        projection: vec![SelectItem::Wildcard(WildcardAdditionalOptions::default())],
        from: vec![TableWithJoins { relation: set.clone(), joins: Vec::new() }],
        selection: None,
        ..select.clone()
    };
    Expr::In {
        expr: Box::new(operands),
        target: InTarget::Subquery(Box::new(Query {
            with: None,
            body: Box::new(SetExpr::Select(Box::new(read))),
            order_by: None,
            limit_clause: None,
            fetch: None,
            locks: Vec::new(),
            for_clause: None,
            settings: None,
            format_clause: None,
            pipe_operators: Vec::new(),
        })),
        negated: false,
        global: false,
    }
}

/// The columns of the table `table` qualifies that `on` compares with the
/// columns of the set `set` names, in the order of the set's columns, where
/// `on` is a conjunction of `<table>.<column> = <set>.<column>`, either way
/// round, comparing every column of the set once.
fn compared_columns<'q>(on: &'q Expr, set: &Named<'_>, table: &Ident) -> Option<Vec<&'q Expr>> {
    let mut conjuncts = Vec::new();
    conjunction(on, &mut conjuncts);
    let mut compared: Vec<Option<&Expr>> = vec![None; set.columns.len()];
    for conjunct in conjuncts {
        let Expr::BinaryOp { left, op: BinaryOperator::Eq, right } = unnest(conjunct) else {
            return None;
        };
        let qualified_by = |expression: &Expr, qualifier: &Ident| {
            matches!(unnest(expression), Expr::CompoundIdentifier(parts)
                if matches!(parts.as_slice(), [named, _] if same_ident(named, qualifier)))
        };
        let (set_side, table_side) =
            if qualified_by(left, &set.qualifier) { (left, right) } else { (right, left) };
        if !qualified_by(set_side, &set.qualifier) || !qualified_by(table_side, table) {
            return None;
        }
        let slot = compared.get_mut(set.position(set_side)?)?;
        if slot.replace(table_side.as_ref()).is_some() {
            return None;
        }
    }
    compared.into_iter().collect()
}

/// Whether `select` names the set `set` names beside its `FROM`, qualified
/// or by the bare name of one of its columns, which a column of the table
/// or a parameter might hold too, or returns every column with `*`.
fn names_set(select: &Select, set: &Named<'_>) -> bool {
    let projected = select.projection.iter().map(|item| {
        match item {
            SelectItem::UnnamedExpr(expression)
            | SelectItem::ExprWithAlias { expr: expression, .. } => Some(expression),
            _ => None,
        }
    });
    let Some(projected) = projected.collect::<Option<Vec<_>>>() else { return true };
    projected.into_iter().chain(&select.selection).any(|expression| names_row(expression, set))
}

/// Whether `expression` names the set `set` names, qualified or by the bare
/// name of one of its columns.
pub(super) fn names_row(expression: &Expr, set: &Named<'_>) -> bool {
    walk_expressions(expression, |named| {
        let names = match named {
            Expr::Identifier(ident) => set.columns.iter().any(|column| same_ident(ident, column)),
            Expr::CompoundIdentifier(parts) => {
                parts.first().is_some_and(|first| same_ident(first, &set.qualifier))
            }
            _ => false,
        };
        if names { ControlFlow::Break(()) } else { ControlFlow::Continue(()) }
    })
    .is_break()
}

/// The names of the columns of the item at `position` of `with`, the ones
/// its column list declares, else the ones its first `SELECT` returns, or,
/// where it returns `SELECT * FROM <item>` of another item it sees, the
/// names that item's columns take. `None` where an expression it returns
/// takes no name, or two columns take one name.
pub(super) fn item_columns(with: &With, position: usize) -> Option<Vec<&Ident>> {
    let items = &with.cte_tables;
    let mut position = position;
    let mut renamed: Vec<&Ident> = Vec::new();
    // Each step names another item, so more steps than items name one
    // twice, in a cycle PostgreSQL refuses.
    for _ in 0..items.len() {
        let item = &items[position];
        let first = first_select(&item.query.body)?;
        if let Some(columns) = walk_columns(&item.alias.columns, Some(first)) {
            let columns = over(&renamed, columns);
            let distinct = columns.iter().enumerate().all(|(index, column)| {
                !columns[..index].iter().any(|earlier| same_ident(earlier, column))
            });
            return distinct.then_some(columns);
        }
        let ([SelectItem::Wildcard(options)], [from], []) =
            (first.projection.as_slice(), first.from.as_slice(), item.alias.columns.as_slice())
        else {
            return None;
        };
        let (name, alias, None) = aliased_relation(&from.relation)? else { return None };
        let visible = if with.recursive { items.len() } else { position };
        let named = item_named(&items[..visible], name)?;
        let aliased = alias.map_or(&[][..], |alias| alias.columns.as_slice());
        if *options != WildcardAdditionalOptions::default()
            || !from.joins.is_empty()
            || named == position
            || alias.is_some_and(|alias| alias.at.is_some())
            || aliased.iter().any(|column| column.data_type.is_some())
        {
            return None;
        }
        renamed = over(&renamed, aliased.iter().map(|column| &column.name));
        position = named;
    }
    None
}

/// The first `SELECT` of a body uniting several, which names the columns.
fn first_select(body: &SetExpr) -> Option<&Select> {
    match body {
        SetExpr::Select(select) => Some(select),
        SetExpr::SetOperation { left, .. } => first_select(left),
        SetExpr::Query(query) if plain_query(query) => first_select(&query.body),
        _ => None,
    }
}

/// Whether `query` holds a statement, as an item of a `WITH` writing rows
/// does.
pub(super) fn writes(query: &Query) -> bool {
    struct Writing;

    impl Visitor for Writing {
        type Break = ();

        fn pre_visit_statement(&mut self, _statement: &Statement) -> ControlFlow<()> {
            ControlFlow::Break(())
        }
    }

    walk(query, &mut Writing).is_break()
}

/// Whether the body `query` names the relation `name` anywhere.
pub(super) fn names_relation(query: &Query, name: &Ident) -> bool {
    struct Naming<'n>(&'n Ident);

    impl Visitor for Naming<'_> {
        type Break = ();

        fn pre_visit_relation(&mut self, relation: &ObjectName) -> ControlFlow<()> {
            match relation.0.as_slice() {
                [ObjectNamePart::Identifier(named)] if same_ident(named, self.0) => {
                    ControlFlow::Break(())
                }
                _ => ControlFlow::Continue(()),
            }
        }
    }

    walk(query, &mut Naming(name)).is_break()
}

/// Whether `with`, the `WITH` of `query`, is one recursive item naming
/// itself that `query` selects alone, which the body reads as the walk the
/// item follows.
pub(super) fn walks_alone(query: &Query, with: &With) -> bool {
    let [item] = with.cte_tables.as_slice() else { return false };
    with.recursive
        && matches!(query.body.as_ref(), SetExpr::Select(_))
        && names_relation(&item.query, &item.alias.name)
}

/// The helper `source` calls, where it calls one.
pub(super) fn helper_function<'db, DB: DatabaseLike>(
    source: &SetSource<'db, DB>,
) -> Option<&'db DB::Function> {
    match source {
        SetSource::Helper(call) => Some(call.function()),
        SetSource::Item(_) | SetSource::View(_) => None,
    }
}

/// The identity of `source`, as a refusal names it.
pub(super) fn source_identity<DB: DatabaseLike>(source: &SetSource<'_, DB>) -> String {
    match source {
        SetSource::Helper(call) => function_identity(call.function()),
        SetSource::Item(item) => quote_identifier(item.name()),
        SetSource::View(read) => view_identity(read.view()),
    }
}
