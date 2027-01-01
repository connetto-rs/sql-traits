//! A walk over keys of several tables in one recursion, a constant column
//! naming the table each key is of.

use alloc::{vec, vec::Vec};

use sqlparser::ast::{BinaryOperator, Expr, Ident, Select, TableFactor};
use sqlparser_expr_eval::syntax::unnest;

use super::{
    ArmTable, JoinedColumns, PrimaryReference, ReadArm, ReadArms, Reader, Scope, Walk, conjunction,
    join_condition, named_twice, names_column, plain_select, projected_expressions, returns_walk,
    rows_named, same_columns, same_ident, union_arms, walk_columns, walk_comparisons,
    walk_qualifier,
};
use crate::{
    errors::HelperSetError,
    structs::{AddedRow, ArmCondition, HelperArm, WalkArm, WalkDirection},
    traits::DatabaseLike,
};

/// The constant column of a walk over keys of several tables, as its final
/// query `SELECT <key> FROM <walk> WHERE <constant column> = <constant>`
/// names it.
pub(super) struct TableColumn<'q> {
    /// The place of the column among the walk's.
    position: usize,
    /// The constant of the table whose keys the final query keeps.
    kept: &'q Expr,
    /// The condition of the final query.
    condition: &'q Expr,
}

impl<'q> TableColumn<'q> {
    /// The constant column of the walk `qualifier` names, where its final
    /// query `last` returns every other one of its `columns` in order and
    /// sets `condition` alone, comparing the one it leaves out.
    pub(super) fn of(
        last: &Select,
        condition: &'q Expr,
        qualifier: &Ident,
        columns: &[&Ident],
    ) -> Option<Self> {
        let Expr::BinaryOp { left, op: BinaryOperator::Eq, right } = unnest(condition) else {
            return None;
        };
        let (position, kept) = columns.iter().enumerate().find_map(|(position, column)| {
            [(left, right), (right, left)].into_iter().find_map(|(named, kept)| {
                names_column(named, qualifier, column, true).then_some((position, kept.as_ref()))
            })
        })?;
        let mut keys = columns.to_vec();
        keys.remove(position);
        returns_walk(&last.projection, qualifier, &keys).then_some(Self {
            position,
            kept,
            condition,
        })
    }
}

/// The table each constant of a walk stands for, with its primary key in the
/// order the walk holds it.
struct Constants<'q, 'db, DB: DatabaseLike>(Vec<(&'q str, PrimaryReference<'db, DB>)>);

impl<'q, 'db, DB: DatabaseLike> Constants<'q, 'db, DB> {
    /// Takes `constant` as standing for `keyed`, `false` where it stands for
    /// another table, where another constant stands for that table, or where
    /// the walk holds the key in another order.
    fn stands_for(&mut self, constant: &'q str, keyed: &PrimaryReference<'db, DB>) -> bool {
        let (table, key) = keyed;
        let known = self
            .0
            .iter()
            .find(|(named, (known, _))| *named == constant || core::ptr::eq(*known, *table));
        if let Some((named, (known, known_key))) = known {
            return *named == constant
                && core::ptr::eq(*known, *table)
                && same_columns(known_key, key);
        }
        self.0.push((constant, (*table, key.clone())));
        true
    }

    fn table(&self, constant: &str) -> Option<&PrimaryReference<'db, DB>> {
        self.0.iter().find(|(named, _)| *named == constant).map(|(_, keyed)| keyed)
    }
}

/// Where the derived table a term joins the walk to holds what the term
/// reads, as places among its columns.
struct Step {
    /// How many columns the derived table holds.
    columns: usize,
    /// The constant of the table the added key is of.
    tree: usize,
    /// The constant compared with the walk's.
    start: usize,
    /// The added key, in the order of the walk's columns.
    added: Vec<usize>,
    /// The key compared with the walk's, in the order of the walk's columns.
    compared: Vec<usize>,
}

/// One `SELECT` of the derived table a term joins the walk to.
struct Edge<'q, 'db, DB: DatabaseLike> {
    select: &'q Select,
    /// The edge's table, then the table of the row it adds where the
    /// `SELECT` joins it.
    rows: Vec<ArmTable<'q, 'db, DB>>,
    /// The constant of the table the edge starts from.
    start: &'q str,
    /// The table whose key the edge adds.
    tree: PrimaryReference<'db, DB>,
    /// The edge's columns naming the row it adds.
    added: Vec<&'db DB::Column>,
    /// The edge's columns naming the row it starts from.
    compared: Vec<&'db DB::Column>,
    /// The conjuncts on the edge and on the request.
    conditions: Vec<&'q Expr>,
    /// The conjuncts on the row the edge adds.
    added_conditions: Vec<&'q Expr>,
}

impl<'db, DB: DatabaseLike> Reader<'db, DB> {
    /// Reads the `arms` and the edges of a walk telling the tables of its
    /// keys apart by `column`, the keys being `arity` columns wide, beside
    /// the table whose keys its final query keeps.
    pub(super) fn walk_over_tables(
        &mut self,
        scope: &Scope<'db, DB>,
        arms: Vec<&Select>,
        walk: &Walk<'_>,
        column: &TableColumn<'_>,
        arity: usize,
    ) -> Result<ReadArms<'db, DB>, HelperSetError> {
        self.require_read(scope, column.condition, ArmCondition::WalkedTable)?;
        let mut constants = Constants::<DB>(Vec::new());
        let mut read = Vec::with_capacity(arms.len());
        for select in arms {
            let shape = || scope.arm_shape(select);
            let constant = projected_expressions(select)
                .filter(|returned| returned.len() == walk.columns.len())
                .and_then(|returned| self.literal_text(scope, returned[column.position]))
                .ok_or_else(shape)?;
            let mut keys = select.clone();
            keys.projection.remove(column.position);
            let earlier = read.len();
            self.arm(scope, &keys, arity, &mut read)?;
            for (keyed, _) in &read[earlier..] {
                if !keyed.as_ref().is_some_and(|keyed| constants.stands_for(constant, keyed)) {
                    return Err(shape());
                }
            }
        }
        let edges = self.derived_edges(scope, walk, column)?;
        for (constant, edge) in &edges {
            if !constants.stands_for(constant, &edge.tree) {
                return Err(scope.arm_shape(edge.select));
            }
        }
        for (_, edge) in edges {
            let start = constants.table(edge.start).ok_or_else(|| scope.arm_shape(edge.select))?;
            read.push(self.walked_edge(scope, edge, start)?);
        }
        let kept = self
            .literal_text(scope, column.kept)
            .and_then(|constant| constants.table(constant))
            .map(|(table, _)| *table)
            .ok_or_else(|| scope.irreducible(column.condition))?;
        Ok((read, Some(kept)))
    }

    /// The edges of a term `SELECT <step>.<constant>, <step>.<key> FROM <walk>
    /// JOIN (<edges>) <step> ON <step>.<constant> = <walk>.<constant> AND
    /// <step>.<key> = <walk>.<key>`, the join either way round and the edges a
    /// `UNION` or `UNION ALL`, each beside the constant it adds.
    fn derived_edges<'q>(
        &self,
        scope: &Scope<'db, DB>,
        walk: &Walk<'q>,
        column: &TableColumn<'_>,
    ) -> Result<Vec<(&'q str, Edge<'q, 'db, DB>)>, HelperSetError> {
        let term = walk.term;
        let shape = || scope.arm_shape(term);
        let returned = projected_expressions(term)
            .filter(|returned| returned.len() == walk.columns.len() && plain_select(term))
            .ok_or_else(shape)?;
        let [from] = term.from.as_slice() else { return Err(shape()) };
        let [join] = from.joins.as_slice() else { return Err(shape()) };
        let on = join_condition(join).filter(|_| !join.global).ok_or_else(shape)?;
        let (qualifier, derived) = match (
            walk_qualifier(&from.relation, walk.name),
            walk_qualifier(&join.relation, walk.name),
        ) {
            (Some(qualifier), None) => (qualifier, &join.relation),
            (None, Some(qualifier)) => (qualifier, &from.relation),
            _ => return Err(shape()),
        };
        let TableFactor::Derived { lateral: false, subquery, alias: Some(alias), sample: None } =
            derived
        else {
            return Err(shape());
        };
        if alias.at.is_some() || same_ident(&alias.name, qualifier) {
            return Err(shape());
        }
        let mut selects = Vec::new();
        union_arms(subquery, &mut selects).map_err(|edge| scope.arm_shape(&edge))?;
        let columns = walk_columns(&alias.columns, selects.first().copied()).ok_or_else(shape)?;
        let mut conditions = Vec::new();
        conjunction(on, &mut conditions);
        if let Some(selection) = &term.selection {
            conjunction(selection, &mut conditions);
        }
        let compared =
            walk_comparisons(&mut conditions, qualifier, &walk.columns).ok_or_else(shape)?;
        if let Some(condition) = conditions.first() {
            return Err(scope.irreducible(condition));
        }
        let places = |expressions: Vec<&Expr>| -> Option<Vec<usize>> {
            expressions
                .into_iter()
                .map(|expression| {
                    columns.iter().position(|named| {
                        // A bare name a column of the walk shares is ambiguous.
                        let bare = !walk.columns.iter().any(|walked| same_ident(named, walked));
                        names_column(expression, &alias.name, named, bare)
                    })
                })
                .collect()
        };
        let (Some(mut added), Some(mut compared)) = (places(returned), places(compared)) else {
            return Err(shape());
        };
        // A column the term reads nowhere may still raise.
        if (0..columns.len()).any(|place| !added.contains(&place) && !compared.contains(&place)) {
            return Err(shape());
        }
        let step = Step {
            columns: columns.len(),
            tree: added.remove(column.position),
            start: compared.remove(column.position),
            added,
            compared,
        };
        selects.into_iter().map(|select| self.derived_edge(scope, select, &step)).collect()
    }

    /// Reads one edge of a derived table `step` places the columns of,
    /// `SELECT <constants>, <key>, <compared> FROM <table> [JOIN <tree> ON
    /// <tree>.<key> = <table>.<added>] [WHERE <conditions>]`, the join either
    /// way round.
    fn derived_edge<'q>(
        &self,
        scope: &Scope<'db, DB>,
        select: &'q Select,
        step: &Step,
    ) -> Result<(&'q str, Edge<'q, 'db, DB>), HelperSetError> {
        let shape = || scope.arm_shape(select);
        let returned = projected_expressions(select)
            .filter(|returned| returned.len() == step.columns && plain_select(select))
            .ok_or_else(shape)?;
        let constant = |place: usize| self.literal_text(scope, returned[place]).ok_or_else(shape);
        let (tree_constant, start) = (constant(step.tree)?, constant(step.start)?);
        let [from] = select.from.as_slice() else { return Err(shape()) };
        let mut rows = vec![self.arm_table(scope, &from.relation, true, shape)?];
        let mut conjuncts = Vec::new();
        match from.joins.as_slice() {
            [] => {}
            [join] if !join.global => {
                conjunction(join_condition(join).ok_or_else(shape)?, &mut conjuncts);
                rows.push(self.arm_table(scope, &join.relation, true, shape)?);
            }
            _ => return Err(shape()),
        }
        if let Some(selection) = &select.selection {
            conjunction(selection, &mut conjuncts);
        }
        if named_twice(rows.iter().map(|row| row.qualifier.as_ref()), &[])
            || rows_named(&rows, select).is_none()
        {
            return Err(shape());
        }
        for row in &rows {
            self.require_select(scope, row.table, || row.columns_read(select))?;
        }
        let named = |row: &ArmTable<'_, 'db, DB>, places: &[usize]| {
            places.iter().map(|place| row.column(returned[*place])).collect::<Option<Vec<_>>>()
        };
        let (position, compared) = rows
            .iter()
            .enumerate()
            .find_map(|(position, row)| Some((position, named(row, &step.compared)?)))
            .ok_or_else(shape)?;
        rows.swap(0, position);
        let mut conditions = Vec::new();
        let mut added_conditions = Vec::new();
        let mut joining: Vec<JoinedColumns<'db, DB>> = Vec::new();
        for conjunct in conjuncts {
            match rows_named(&rows, conjunct).ok_or_else(shape)?.as_slice() {
                [] | [0] => conditions.push(conjunct),
                [_] => added_conditions.push(conjunct),
                _ => {
                    let (_, (host, referenced)) =
                        Self::key_equality(&rows[0], &rows[1..], conjunct)
                            .ok_or_else(|| scope.irreducible(conjunct))?;
                    joining.push((host, referenced));
                }
            }
        }
        let (tree, added) = match rows.get(1) {
            None => {
                let added = named(&rows[0], &step.added).ok_or_else(shape)?;
                (self.keyed_table(rows[0].table, &added)?.ok_or_else(shape)?, added)
            }
            Some(row) => {
                // The join names the added row by its whole primary key alone.
                let (added, key): (Vec<_>, Vec<_>) = step
                    .added
                    .iter()
                    .map(|place| {
                        // Both may be rows of one table, so a column says
                        // which of the two it is of.
                        let (of_row, of_edge) =
                            (row.column(returned[*place]), rows[0].column(returned[*place]));
                        joining.iter().copied().find(|(host, referenced)| {
                            of_row.is_some_and(|column| core::ptr::eq(*referenced, column))
                                || of_edge.is_some_and(|column| core::ptr::eq(*host, column))
                        })
                    })
                    .collect::<Option<Vec<_>>>()
                    .ok_or_else(shape)?
                    .into_iter()
                    .unzip();
                if joining.len() != key.len() || !self.is_primary_key(row.table, &key)? {
                    return Err(shape());
                }
                ((row.table, key), added)
            }
        };
        let edge =
            Edge { select, rows, start, tree, added, compared, conditions, added_conditions };
        Ok((tree_constant, edge))
    }

    /// The walk following `edge` from the keys of `start`, its two ends each
    /// naming a row of their table as its primary key or through a foreign
    /// key checking every row.
    fn walked_edge(
        &mut self,
        scope: &Scope<'db, DB>,
        edge: Edge<'_, 'db, DB>,
        start: &PrimaryReference<'db, DB>,
    ) -> Result<ReadArm<'db, DB>, HelperSetError> {
        let Edge { select, rows, tree, added, compared, conditions, added_conditions, .. } = edge;
        let shape = || scope.arm_shape(select);
        let row = rows.first().ok_or_else(shape)?;
        let table = row.table;
        let owns = |columns: &[&'db DB::Column], (named, key): &PrimaryReference<'db, DB>| {
            core::ptr::eq(table, *named) && same_columns(columns, key)
        };
        let references = |columns: &[&'db DB::Column], (named, key): &PrimaryReference<'db, DB>| {
            self.naming_key(table, columns, named, key)?.ok_or_else(shape)
        };
        let (direction, foreign_key) = match (owns(&compared, start), owns(&added, &tree)) {
            (true, true) => return Err(shape()),
            (true, false) => (WalkDirection::Up, references(&added, &tree)?),
            (false, true) => (WalkDirection::Down, references(&compared, start)?),
            (false, false) => {
                let (started, reached) =
                    (references(&compared, start)?, references(&added, &tree)?);
                match self.orientation(table, &added, &compared)? {
                    WalkDirection::Down => (WalkDirection::Down, started),
                    WalkDirection::Up => (WalkDirection::Up, reached),
                }
            }
        };
        if let Some(condition) = conditions.first() {
            self.require_read(scope, condition, ArmCondition::EdgeCondition)?;
        }
        let kept = self.row_conditions(scope, select, row, conditions)?;
        let joined = rows
            .get(1)
            .map(|joined| self.row_conditions(scope, select, joined, added_conditions))
            .transpose()?;
        let (Some(mut kept), Some(joined)) = (kept, joined.map_or(Some(None), |row| row.map(Some)))
        else {
            return Ok((Some(tree), Vec::new()));
        };
        let added_row = joined.map(|row| {
            // A condition on the request alone holds for the whole edge.
            kept.request_conditions.extend(row.request_conditions);
            kept.table_tests.extend(row.table_tests);
            AddedRow {
                restrictions: row.restrictions,
                time_bounds: row.time_bounds,
                exclusions: row.exclusions,
                caps: row.caps,
            }
        });
        let (child, parent) = match direction {
            WalkDirection::Down => (added, compared),
            WalkDirection::Up => (compared, added),
        };
        let walk = WalkArm {
            table,
            tree: tree.0,
            start: start.0,
            key: tree.1.clone(),
            child,
            parent,
            foreign_key,
            direction,
            added_row,
            restrictions: kept.restrictions,
            time_bounds: kept.time_bounds,
            exclusions: kept.exclusions,
            caps: kept.caps,
            request_conditions: kept.request_conditions,
            table_tests: kept.table_tests,
        };
        Ok((Some(tree), vec![HelperArm::Walk(walk)]))
    }
}
