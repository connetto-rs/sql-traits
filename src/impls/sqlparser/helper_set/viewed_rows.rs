//! The views a helper body tests for a row, each answered as the arms of its
//! query.

use alloc::{borrow::Cow, sync::Arc, vec, vec::Vec};
use core::ops::ControlFlow;

use sqlparser::ast::{
    BinaryOperator, Expr, Ident, ObjectName, ObjectNamePart, Query, Select, SelectItem, TableAlias,
    TableFactor, VisitorMut, WildcardAdditionalOptions,
};
use sqlparser_expr_eval::syntax::unnest;

use super::{
    Called, Named, Reader, Scope, Tested, aliased_relation, conjoined, conjunction,
    named_sets::{item_columns, membership, names_row},
    names_column, same_ident, tested_rows, with_stack,
};
use crate::{
    errors::{HelperSetError, ReadSubject},
    structs::{HelperSet, ReadView, SetSource},
    traits::{DatabaseLike, Relation, ViewLike, view::output_names},
    utils::{
        identifier_resolution::{SearchPath, stored_identifier},
        object_name::object_name_last_part,
        quote_identifier::{quote_identifier, view_identity},
        walk::walk_mut,
    },
};

impl<'db, DB: DatabaseLike> Reader<'db, DB> {
    /// The view `name` names whose tables PostgreSQL reads as the view's
    /// owner, `None` where it names anything else, a materialized view and a
    /// `security_invoker` one included.
    pub(super) fn view_named(
        &self,
        scope: &Scope<'db, DB>,
        name: &ObjectName,
    ) -> Result<Option<&'db DB::View>, HelperSetError> {
        Ok(match self.relation(scope, name)? {
            Some(Relation::View(view)) if !view.is_security_invoker() => Some(view),
            _ => None,
        })
    }

    /// `select` with the first conjunct of its condition written `EXISTS
    /// (SELECT 1 FROM <view> [<alias>] WHERE <view column> = <operand> [AND
    /// ...])`, comparing every column of the view once and nothing else,
    /// rewritten as `(<operands>) IN (SELECT * FROM <view> [<alias>])`, the
    /// operands in the order of the view's columns. A comparison with `NULL`
    /// holds in neither, so both keep the same rows. `None` where no conjunct
    /// is so written.
    pub(super) fn view_membership(
        &self,
        scope: &Scope<'db, DB>,
        select: &Select,
    ) -> Result<Option<Select>, HelperSetError> {
        let Some(selection) = &select.selection else { return Ok(None) };
        let mut conjuncts = Vec::new();
        conjunction(selection, &mut conjuncts);
        for (position, conjunct) in conjuncts.iter().enumerate() {
            let Expr::Exists { subquery, negated: false } = conjunct else { continue };
            let Some(tested) = tested_rows(subquery) else { continue };
            let Some(membership) = self.compared_view(scope, &tested)? else { continue };
            let terms = conjuncts
                .iter()
                .enumerate()
                .map(|(other, conjunct)| if other == position { &membership } else { *conjunct });
            return Ok(Some(Select { selection: conjoined(terms), ..select.clone() }));
        }
        Ok(None)
    }

    /// The membership `tested` writes where it compares a view, as
    /// [`view_membership`](Self::view_membership) reads it.
    fn compared_view(
        &self,
        scope: &Scope<'db, DB>,
        tested: &Tested<'_>,
    ) -> Result<Option<Expr>, HelperSetError> {
        let Some((name, alias, None)) = aliased_relation(tested.relation) else { return Ok(None) };
        if scope.item_named(name).is_some() {
            return Ok(None);
        }
        let Some(view) = self.view_named(scope, name)? else { return Ok(None) };
        let Some(named) = self.view_names(view, name, alias)? else { return Ok(None) };
        Ok(view_operands(tested.selection, &named)
            .map(|operands| membership(&operands, tested.relation, tested.select)))
    }

    /// The names a relation written `name` and renamed by `alias` gives
    /// `view`, as [`Named::aliased`] reads them.
    fn view_names<'q>(
        &self,
        view: &'db DB::View,
        name: &ObjectName,
        alias: Option<&'q TableAlias>,
    ) -> Result<Option<Named<'q>>, HelperSetError> {
        let Some((view_name, quoted)) = object_name_last_part(name) else { return Ok(None) };
        let ident = |name: &str, quoted: bool| {
            Cow::Owned(Ident { quote_style: quoted.then_some('"'), ..Ident::new(name) })
        };
        let columns = output_names(view, self.database)?
            .iter()
            .map(|(column, quoted)| ident(column, *quoted))
            .collect();
        Ok(Named::aliased(alias, ident(view_name, quoted), columns))
    }

    /// The set of `view` compared with `arity` values in `scope`, `None`
    /// where it returns another number of columns.
    pub(super) fn viewed(
        &mut self,
        scope: &Scope<'db, DB>,
        view: &'db DB::View,
        arity: usize,
    ) -> Result<Option<Called<'db, DB>>, HelperSetError> {
        let names = output_names(view, self.database)?;
        if names.len() != arity {
            return Ok(None);
        }
        // Comparing the rows reads every column of the view.
        let held = view.privileges(scope.role, self.database)?.select;
        if !(0..arity).all(|column| held.on_column(column)) {
            return Err(HelperSetError::MissingSelect {
                subject: scope.subject.clone(),
                role: scope.role_identity(),
                table: view_identity(view),
            });
        }
        let set = self.view_answer(view, scope.executor, arity)?;
        let columns = names
            .iter()
            .map(|(name, quoted)| stored_identifier(name, *quoted).into_owned())
            .collect();
        Ok(Some(Called { source: SetSource::View(ReadView { view, columns }), set }))
    }

    /// What `view`, returning `arity` columns, holds for `executor` reading
    /// it, answered once and shared by every query reading it as that role.
    fn view_answer(
        &mut self,
        view: &'db DB::View,
        executor: &'db DB::Role,
        arity: usize,
    ) -> Result<Arc<HelperSet<'db, DB>>, HelperSetError> {
        let key = (core::ptr::from_ref(view).addr(), core::ptr::from_ref(executor).addr());
        if let Some(set) = self.views_answered.get(&key) {
            return Ok(Arc::clone(set));
        }
        if self.answering_views.iter().any(|seen| core::ptr::eq(*seen, view)) {
            return Err(HelperSetError::CallCycle { function: view_identity(view) });
        }
        self.answering_views.push(view);
        let read = with_stack(|| self.view_set(view, executor, arity));
        self.answering_views.pop();
        let set = Arc::new(read?);
        self.views_answered.insert(key, Arc::clone(&set));
        Ok(set)
    }

    /// See [`view_answer`](Self::view_answer), for a view not answered yet.
    fn view_set(
        &mut self,
        view: &'db DB::View,
        executor: &'db DB::Role,
        arity: usize,
    ) -> Result<HelperSet<'db, DB>, HelperSetError> {
        let database = self.database;
        let identity = view_identity(view);
        let Some(owner) = view.owner(database)? else {
            return Err(HelperSetError::UnsettledViewOwner { view: identity });
        };
        let role = database.role(owner).ok_or_else(|| {
            HelperSetError::UndeclaredViewOwner {
                view: identity.clone(),
                owner: quote_identifier(owner),
            }
        })?;
        let path: SearchPath<'db> = database
            .search_path()
            .map(|(schema, quoted)| (Cow::Borrowed(schema), quoted))
            .collect();
        let scope = Scope {
            function: None,
            subject: ReadSubject::View(identity),
            usable_path: path.clone(),
            path,
            parameters: Vec::new(),
            role,
            executor,
            bound: true,
            accessing: Vec::new(),
            items: None,
        };
        let query = self.with_wildcards(&scope, view.definition())?;
        let inlined = self.inlined_items(&scope, &query);
        let body = scope.body(inlined.as_ref().unwrap_or(&query))?;
        self.answer_body(&scope, None, body, arity)
    }

    /// `query`, a view's, with each `SELECT` listing every column of the one
    /// set it reads, in order, written `SELECT *`, since PostgreSQL stores a
    /// wildcard of a view as the columns it reached. The set is a helper, a
    /// view or an item of the query's `WITH`. A query writing a `WITH` inside
    /// another is returned as it stands.
    fn with_wildcards(
        &self,
        scope: &Scope<'db, DB>,
        query: &Query,
    ) -> Result<Query, HelperSetError> {
        let items: Vec<(Ident, Option<Vec<Ident>>)> = query
            .with
            .iter()
            .flat_map(|with| (0..with.cte_tables.len()).map(move |position| (with, position)))
            .map(|(with, position)| {
                let columns = item_columns(with, position)
                    .map(|columns| columns.into_iter().cloned().collect());
                (with.cte_tables[position].alias.name.clone(), columns)
            })
            .collect();
        let mut written = query.clone();
        let with = written.with.take();
        let mut wildcards = Wildcards { reader: self, scope, items: &items };
        let mut walked = walk_mut(&mut written, &mut wildcards);
        written.with = with;
        if let Some(with) = &mut written.with {
            for (position, item) in with.cte_tables.iter_mut().enumerate() {
                if walked.is_break() {
                    break;
                }
                // Under `RECURSIVE` every item sees every other one, and
                // otherwise the ones before it.
                let visible = if with.recursive { items.len() } else { position };
                wildcards.items = &items[..visible];
                walked = walk_mut(&mut item.query, &mut wildcards);
            }
        }
        match walked {
            ControlFlow::Continue(()) => Ok(written),
            ControlFlow::Break(None) => Ok(query.clone()),
            ControlFlow::Break(Some(refused)) => Err(refused),
        }
    }
}

/// Writes `SELECT *` as [`Reader::with_wildcards`] does, stopping with
/// nothing at a nested `WITH` and with the refusal of a function called.
struct Wildcards<'r, 'db, DB: DatabaseLike> {
    reader: &'r Reader<'db, DB>,
    scope: &'r Scope<'db, DB>,
    /// The items the query being walked sees, each beside the names of its
    /// columns where it gives them all one.
    items: &'r [(Ident, Option<Vec<Ident>>)],
}

impl<DB: DatabaseLike> Wildcards<'_, '_, DB> {
    /// The names `relation` gives the set it reads, `None` where it reads
    /// none.
    fn set<'q>(&self, relation: &'q TableFactor) -> Result<Option<Named<'q>>, HelperSetError> {
        let Some((name, alias, arguments)) = aliased_relation(relation) else { return Ok(None) };
        if let Some(arguments) = arguments {
            let arguments = arguments.args.as_slice();
            if self.reader.called(self.scope, name, arguments.len())?.is_none() {
                return Ok(None);
            }
            let refused = || self.scope.arm_shape(relation);
            return Ok(self
                .reader
                .set_named(self.scope, (name, alias, Some(arguments)), refused)?
                .map(|(named, _)| named));
        }
        if let [ObjectNamePart::Identifier(written)] = name.0.as_slice()
            && let Some((item, columns)) =
                self.items.iter().find(|(item, _)| same_ident(item, written))
        {
            return Ok(columns.as_ref().and_then(|columns| {
                let columns = columns.iter().cloned().map(Cow::Owned).collect();
                Named::aliased(alias, Cow::Owned(item.clone()), columns)
            }));
        }
        match self.reader.view_named(self.scope, name)? {
            Some(view) => self.reader.view_names(view, name, alias),
            None => Ok(None),
        }
    }
}

impl<DB: DatabaseLike> VisitorMut for Wildcards<'_, '_, DB> {
    type Break = Option<HelperSetError>;

    fn pre_visit_query(&mut self, query: &mut Query) -> ControlFlow<Self::Break> {
        if query.with.is_some() { ControlFlow::Break(None) } else { ControlFlow::Continue(()) }
    }

    fn pre_visit_select(&mut self, select: &mut Select) -> ControlFlow<Self::Break> {
        let [from] = select.from.as_slice() else { return ControlFlow::Continue(()) };
        if !from.joins.is_empty() {
            return ControlFlow::Continue(());
        }
        let set = match self.set(&from.relation) {
            Ok(Some(set)) => set,
            Ok(None) => return ControlFlow::Continue(()),
            Err(refused) => return ControlFlow::Break(Some(refused)),
        };
        let listed = select.projection.len() == set.columns.len()
            && select.projection.iter().zip(&set.columns).all(|(item, column)| {
                matches!(item, SelectItem::UnnamedExpr(item)
                    if names_column(item, &set.qualifier, column, true))
            });
        if listed {
            select.projection = vec![SelectItem::Wildcard(WildcardAdditionalOptions::default())];
        }
        ControlFlow::Continue(())
    }
}

/// What `condition` compares each column of the view `view` names with, in
/// the order of its columns, where it is a conjunction of `<view column> =
/// <operand>`, either way round, comparing every column once with an operand
/// naming no column of the view.
fn view_operands<'q>(condition: &'q Expr, view: &Named<'_>) -> Option<Vec<&'q Expr>> {
    let mut conjuncts = Vec::new();
    conjunction(condition, &mut conjuncts);
    let mut compared: Vec<Option<&Expr>> = vec![None; view.columns.len()];
    for conjunct in conjuncts {
        let Expr::BinaryOp { left, op: BinaryOperator::Eq, right } = unnest(conjunct) else {
            return None;
        };
        let (column, operand) =
            [(left, right), (right, left)].into_iter().find_map(|(column, operand)| {
                let column = view.position(column)?;
                (!names_row(operand, view)).then_some((column, operand.as_ref()))
            })?;
        if compared[column].replace(operand).is_some() {
            return None;
        }
    }
    compared.into_iter().collect()
}
