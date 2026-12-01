//! The items of a helper body's `WITH` that hold one relation or one value,
//! read in the places the body names them. Every value and set the reader
//! reads holds still within a statement, so an item computed once returns
//! what it returns computed in each place.

use alloc::{vec, vec::Vec};
use core::ops::ControlFlow;

use sqlparser::ast::{
    Cte, Expr, Ident, InTarget, ObjectName, ObjectNamePart, Query, SelectItem, SetExpr, TableAlias,
    TableAliasColumnDef, TableFactor, TableFunctionArgs, Visitor, VisitorMut,
    WildcardAdditionalOptions,
};

use super::{aliased_relation, plain_query, plain_select, same_ident};
use crate::utils::{
    object_name::object_name_last_part,
    walk::{walk, walk_mut},
};

/// What an item holds where the body reads it in the places it is named.
enum Shared<'q> {
    /// `SELECT * FROM <relation>`, beside the names the item gives its
    /// leading columns.
    Relation {
        name: &'q ObjectName,
        arguments: Option<&'q TableFunctionArgs>,
        columns: Vec<TableAliasColumnDef>,
    },
    /// `SELECT <value>`, beside the name of its column where one is written.
    Value { value: &'q Expr, column: Option<&'q Ident> },
}

/// `query` with each item of its `WITH` that holds one relation or one value
/// read where the body names it, and dropped. `None` where it holds no such
/// item, or where a place names one other than as a relation or, for a value,
/// as a subquery returning it. `scalar` answers whether the function a
/// relation calls by a name with that many arguments returns one column
/// named for its alias.
pub(super) fn inlined(query: &Query, scalar: impl Fn(&ObjectName, usize) -> bool) -> Option<Query> {
    let with = query.with.as_ref()?;
    if walk(query.body.as_ref(), &mut NestedWith).is_break()
        || with.cte_tables.iter().any(|item| walk(item.query.as_ref(), &mut NestedWith).is_break())
    {
        return None;
    }
    let items = &with.cte_tables;
    let mut reading = Reading {
        items,
        recursive: with.recursive,
        scalar,
        slots: items.iter().map(|_| Slot { state: State::Unread, shared: None }).collect(),
    };
    for (position, _) in items.iter().enumerate() {
        reading.read(position).ok()?;
    }
    let shared: Vec<Option<Shared>> = reading.slots.into_iter().map(|slot| slot.shared).collect();
    if shared.iter().all(Option::is_none) {
        return None;
    }
    let mut inlined = query.clone();
    let mut with = inlined.with.take()?;
    let everything = items.len();
    let mut substitution = Inliner { items, shared: &shared, seen: everything };
    if walk_mut(&mut inlined, &mut substitution).is_break() {
        return None;
    }
    for (position, item) in with.cte_tables.iter_mut().enumerate() {
        substitution.seen = if with.recursive { everything } else { position };
        if shared[position].is_none() && walk_mut(&mut item.query, &mut substitution).is_break() {
            return None;
        }
    }
    let mut kept = shared.iter().map(Option::is_none);
    with.cte_tables.retain(|_| kept.next().unwrap_or(true));
    if !with.cte_tables.is_empty() {
        inlined.with = Some(with);
    }
    Some(inlined)
}

/// How far reading an item went.
enum State {
    Unread,
    Reading,
    Read,
}

struct Slot<'q> {
    state: State,
    shared: Option<Shared<'q>>,
}

/// Reads what the items of one `WITH` hold, each item once and after the
/// items it names.
struct Reading<'q, S> {
    items: &'q [Cte],
    recursive: bool,
    /// Whether the function a relation calls by a name with that many
    /// arguments returns one column named for its alias.
    scalar: S,
    slots: Vec<Slot<'q>>,
}

impl<'q, S: Fn(&ObjectName, usize) -> bool> Reading<'q, S> {
    /// What the item at `position` holds, read where the body names it.
    /// `Err` where items name each other in a cycle, which PostgreSQL
    /// refuses, or where an item names a table that a later item hides in
    /// the places naming the first.
    fn read(&mut self, position: usize) -> Result<Option<&Shared<'q>>, ()> {
        match self.slots[position].state {
            State::Read => {}
            State::Reading => return Err(()),
            State::Unread => {
                self.slots[position].state = State::Reading;
                let shared = self.shared_item(position)?;
                self.slots[position] = Slot { state: State::Read, shared };
            }
        }
        Ok(self.slots[position].shared.as_ref())
    }

    /// See [`read`](Self::read), for an item not read yet.
    fn shared_item(&mut self, position: usize) -> Result<Option<Shared<'q>>, ()> {
        let items = self.items;
        let item = &items[position];
        let query = &item.query;
        let declared = &item.alias.columns;
        let SetExpr::Select(select) = query.body.as_ref() else { return Ok(None) };
        if item.from.is_some()
            || item.alias.at.is_some()
            || declared.iter().any(|column| column.data_type.is_some())
            || !plain_query(query)
            || !plain_select(select)
            || select.distinct.is_some()
            || select.selection.is_some()
        {
            return Ok(None);
        }
        match (select.projection.as_slice(), select.from.as_slice()) {
            ([SelectItem::Wildcard(options)], [from])
                if from.joins.is_empty() && *options == WildcardAdditionalOptions::default() =>
            {
                let Some((name, alias, arguments)) = aliased_relation(&from.relation) else {
                    return Ok(None);
                };
                let inner = alias.map_or(&[][..], |alias| alias.columns.as_slice());
                if alias.is_some_and(|alias| alias.at.is_some())
                    || inner.iter().any(|column| column.data_type.is_some())
                    || arguments
                        .is_some_and(|arguments| walk(arguments, &mut NestedQuery).is_break())
                {
                    return Ok(None);
                }
                let mut relation = (name, arguments);
                let mut columns = inner.to_vec();
                if let Some(arguments) = arguments {
                    if inner.is_empty()
                        && let Some((function_name, quoted)) = object_name_last_part(name)
                        && (self.scalar)(name, arguments.args.len())
                    {
                        let named = alias.map_or_else(
                            || {
                                Ident {
                                    quote_style: quoted.then_some('"'),
                                    ..Ident::new(function_name)
                                }
                            },
                            |alias| alias.name.clone(),
                        );
                        columns = vec![TableAliasColumnDef { name: named, data_type: None }];
                    }
                } else if let Some(other) = item_named(items, name) {
                    if other == position {
                        // An item naming itself is a walk.
                        return Ok(None);
                    }
                    if !self.recursive && other > position {
                        // Without `RECURSIVE` the name is a table's, which
                        // the item it names hides after it.
                        return Err(());
                    }
                    match self.read(other)? {
                        Some(Shared::Relation { name, arguments, columns: named_columns }) => {
                            relation = (*name, *arguments);
                            columns = over(&columns, named_columns.iter().cloned());
                        }
                        Some(Shared::Value { .. }) => return Ok(None),
                        None => {}
                    }
                }
                Ok(Some(Shared::Relation {
                    name: relation.0,
                    arguments: relation.1,
                    columns: over(declared, columns),
                }))
            }
            ([projected], []) => {
                let (value, alias) = match projected {
                    SelectItem::UnnamedExpr(value) => (value, None),
                    SelectItem::ExprWithAlias { expr, alias } => (expr, Some(alias)),
                    _ => return Ok(None),
                };
                if walk(value, &mut NestedQuery).is_break() {
                    return Ok(None);
                }
                let column = match declared.as_slice() {
                    [] => alias,
                    [declared] => Some(&declared.name),
                    _ => return Ok(None),
                };
                Ok(Some(Shared::Value { value, column }))
            }
            _ => Ok(None),
        }
    }
}

/// The position of the item `name` names, written as one bare identifier.
pub(super) fn item_named(items: &[Cte], name: &ObjectName) -> Option<usize> {
    let [ObjectNamePart::Identifier(name)] = name.0.as_slice() else { return None };
    items.iter().position(|item| same_ident(&item.alias.name, name))
}

/// The names `front` writes, then the ones of `back` past them.
pub(super) fn over<T: Clone>(front: &[T], back: impl IntoIterator<Item = T>) -> Vec<T> {
    front.iter().cloned().chain(back.into_iter().skip(front.len())).collect()
}

/// Breaks on a query with a `WITH` of its own, whose items may hide the
/// items around it.
struct NestedWith;

impl Visitor for NestedWith {
    type Break = ();

    fn pre_visit_query(&mut self, query: &Query) -> ControlFlow<()> {
        if query.with.is_some() { ControlFlow::Break(()) } else { ControlFlow::Continue(()) }
    }
}

/// Breaks on any query.
struct NestedQuery;

impl Visitor for NestedQuery {
    type Break = ();

    fn pre_visit_query(&mut self, _query: &Query) -> ControlFlow<()> {
        ControlFlow::Break(())
    }
}

/// Reads each item [`Shared`] holds where a place names it, breaking where a
/// place names one in another way.
struct Inliner<'w, 'q> {
    items: &'w [Cte],
    shared: &'w [Option<Shared<'q>>],
    /// How many items, from the first, the place walked sees.
    seen: usize,
}

impl<'q> Inliner<'_, 'q> {
    /// The item `name` names where it names one the place sees, beside what
    /// it holds.
    fn shared(&self, name: &ObjectName) -> Option<(&Cte, &Shared<'q>)> {
        let position = item_named(&self.items[..self.seen], name)?;
        Some((&self.items[position], self.shared[position].as_ref()?))
    }

    /// The value `query` returns where it is `SELECT <column> FROM <item>`
    /// of an item holding one value.
    fn value_read(&self, query: &Query) -> Option<&'q Expr> {
        let SetExpr::Select(select) = query.body.as_ref() else { return None };
        let ([returned], [from]) = (select.projection.as_slice(), select.from.as_slice()) else {
            return None;
        };
        let (name, alias, None) = aliased_relation(&from.relation)? else { return None };
        let (item, Shared::Value { value, column }) = self.shared(name)? else { return None };
        if !plain_query(query)
            || !plain_select(select)
            || select.distinct.is_some()
            || select.selection.is_some()
            || !from.joins.is_empty()
            || alias.is_some_and(|alias| !alias.columns.is_empty() || alias.at.is_some())
        {
            return None;
        }
        let qualifier = alias.map_or(&item.alias.name, |alias| &alias.name);
        let names_column = |named: &Ident| column.is_some_and(|column| same_ident(named, column));
        let reads = match returned {
            SelectItem::Wildcard(options) => *options == WildcardAdditionalOptions::default(),
            SelectItem::UnnamedExpr(Expr::Identifier(named)) => names_column(named),
            SelectItem::UnnamedExpr(Expr::CompoundIdentifier(parts)) => {
                matches!(parts.as_slice(), [named_qualifier, named]
                    if same_ident(named_qualifier, qualifier) && names_column(named))
            }
            _ => false,
        };
        reads.then_some(*value)
    }
}

impl VisitorMut for Inliner<'_, '_> {
    type Break = ();

    fn pre_visit_expr(&mut self, expression: &mut Expr) -> ControlFlow<()> {
        let (Expr::Subquery(query) | Expr::In { target: InTarget::Subquery(query), .. }) =
            expression
        else {
            return ControlFlow::Continue(());
        };
        if let Some(value) = self.value_read(query).cloned()
            && let SetExpr::Select(select) = query.body.as_mut()
        {
            select.from.clear();
            select.projection = vec![SelectItem::UnnamedExpr(value)];
        }
        ControlFlow::Continue(())
    }

    fn pre_visit_table_factor(&mut self, factor: &mut TableFactor) -> ControlFlow<()> {
        let TableFactor::Table { name, .. } = factor else { return ControlFlow::Continue(()) };
        let Some((item, shared)) = self.shared(name) else { return ControlFlow::Continue(()) };
        let Shared::Relation { name: relation, arguments, columns } = shared else {
            return ControlFlow::Break(());
        };
        let Some((_, alias, None)) = aliased_relation(factor) else {
            return ControlFlow::Break(());
        };
        if alias.is_some_and(|alias| alias.at.is_some()) {
            return ControlFlow::Break(());
        }
        let (name, written) = match alias {
            Some(alias) => (alias.name.clone(), alias.columns.as_slice()),
            None => (item.alias.name.clone(), &[][..]),
        };
        *factor = TableFactor::Table {
            name: (*relation).clone(),
            args: arguments.cloned(),
            alias: Some(TableAlias {
                explicit: true,
                name,
                columns: over(written, columns.iter().cloned()),
                at: None,
            }),
            with_hints: Vec::new(),
            version: None,
            with_ordinality: false,
            partitions: Vec::new(),
            json_path: None,
            sample: None,
            index_directives: Vec::new(),
            inheritance: None,
        };
        ControlFlow::Continue(())
    }
}
