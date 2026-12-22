//! What PostgreSQL may raise while it parses a nested query, followed clause
//! by clause in the order PostgreSQL parses them.

use core::{iter, mem, ops::ControlFlow, ptr};

use sql_values::postgres::BuiltinType;
use sqlparser::ast::{
    Distinct, Expr, FunctionArguments, Ident, InTarget, JoinConstraint, OrderByExpr, OrderBySort,
    Select, SelectItem, TableFactor, Value,
};
use sqlparser_expr_eval::{
    Evaluation, Parsing, Raises, ScalarType, Type,
    sqlstate::pg,
    syntax::{signed_number, unnest},
};

use super::{Called, local_key};
use crate::{
    errors::LookupError,
    impls::dql::join_constraint,
    structs::{
        CatalogType, CommonTypeResolution, ExpressionContext, IdentifierCase, OperatorResolution,
        expression_truth::{Engine, TruthContext},
    },
    traits::DatabaseLike,
    utils::walk::walk_expressions,
};

/// What PostgreSQL may raise while it parses the clauses read so far.
#[derive(Default)]
pub(super) struct Parsed {
    parsing: Parsing,
    /// Whether an expression mixes two explicit collations. PostgreSQL
    /// reports it once it parsed every clause of the query, before it parses
    /// what surrounds the query.
    clash: bool,
}

impl Parsed {
    /// Follows the clauses read so far with an expression that read as
    /// `evaluation`.
    pub(super) fn follow(&mut self, evaluation: &Evaluation<CatalogType>) {
        self.clash |= evaluation.parse_refusal() == Some(Raises::Only(pg::COLLATION_MISMATCH));
        self.parsing = mem::take(&mut self.parsing).then(evaluation.parsing().clone());
    }

    /// Follows the clauses read so far with one PostgreSQL may refuse for a
    /// reason the read does not tell.
    pub(super) fn unmodelled(&mut self) {
        self.parsing = mem::take(&mut self.parsing).then(Parsing::unmodelled());
    }

    /// Follows the clauses read so far with `next`.
    pub(super) fn then(&mut self, next: Self) {
        self.clash |= next.clash;
        self.parsing = mem::take(&mut self.parsing).then(next.parsing);
    }

    /// What PostgreSQL may raise while it parses the whole query.
    pub(super) fn finish(self) -> Parsing {
        // `Parsing::then` lets a refusal around the query win over a clash.
        if self.clash { self.parsing.then(Parsing::unmodelled()) } else { self.parsing }
    }
}

/// What a sort key or a `DISTINCT ON` key names.
enum SortKey {
    /// The output column at a position.
    Output(usize),
    /// No output column PostgreSQL is known to find.
    Unsettled,
    /// An expression over the rows the query reads.
    Expression,
}

impl<'a, DB: DatabaseLike> TruthContext<'a, DB> {
    /// Follows `parsed` with `expression`, read as `evaluation` in a clause
    /// of the planned query at `index` where PostgreSQL refuses aggregates,
    /// window functions and functions returning a set.
    pub(super) fn follow_scalar(
        &mut self,
        index: usize,
        expression: &Expr,
        evaluation: &Evaluation<CatalogType>,
        parsed: &mut Parsed,
    ) -> Result<(), LookupError> {
        if self.query_calls(index, iter::once(expression))?.is_none_or(Called::any) {
            parsed.unmodelled();
        }
        parsed.follow(evaluation);
        Ok(())
    }

    /// [`Self::follow_scalar`] of a `WHERE` or `ON` condition, which
    /// PostgreSQL reads as `boolean`.
    pub(super) fn follow_condition(
        &mut self,
        index: usize,
        condition: &Expr,
        evaluation: &Evaluation<CatalogType>,
        parsed: &mut Parsed,
    ) -> Result<(), LookupError> {
        self.follow_scalar(index, condition, evaluation, parsed)?;
        if evaluation.scalar(self) != ScalarType::Boolean && !evaluation.is_always_null() {
            parsed.unmodelled();
        }
        Ok(())
    }

    /// [`Self::follow_scalar`] of a `LIMIT` or `OFFSET` count, read as
    /// `written` and as `count` once converted to `bigint`, which PostgreSQL
    /// refuses where it names a column of the query.
    pub(super) fn follow_count(
        &mut self,
        index: usize,
        expression: &Expr,
        written: &Evaluation<CatalogType>,
        count: &Evaluation<CatalogType>,
        parsed: &mut Parsed,
    ) -> Result<(), LookupError> {
        self.follow_scalar(index, expression, written, parsed)?;
        let converts = match written.scalar(self) {
            ScalarType::Integer(_) | ScalarType::Numeric | ScalarType::Float => true,
            _ => reads_untyped(written) && !count.may_raise(),
        };
        if !converts || self.may_name_own_column(index, expression)? {
            parsed.unmodelled();
        }
        Ok(())
    }

    /// Whether `expression` names a column of the `FROM` items of the planned
    /// query at `index`, or nests a query that may.
    fn may_name_own_column(
        &mut self,
        index: usize,
        expression: &Expr,
    ) -> Result<bool, LookupError> {
        let scope = self.nested.queries[index].scope;
        let walked = walk_expressions(expression, |node| {
            match node {
                Expr::Subquery(_)
                | Expr::Exists { .. }
                | Expr::In { target: InTarget::Subquery(_), .. } => ControlFlow::Break(Ok(())),
                Expr::Identifier(_) | Expr::CompoundIdentifier(_) => {
                    match self.named_by(node) {
                        Ok(Some(named)) if !local_key(&self.named[named].key, scope) => {
                            ControlFlow::Continue(())
                        }
                        Ok(_) => ControlFlow::Break(Ok(())),
                        Err(error) => ControlFlow::Break(Err(error)),
                    }
                }
                _ => ControlFlow::Continue(()),
            }
        });
        match walked {
            ControlFlow::Continue(()) => Ok(false),
            ControlFlow::Break(found) => found.map(|()| true),
        }
    }

    /// Whether PostgreSQL accepts the aggregates, window functions and
    /// functions returning a set that `expressions`, the select list and keys
    /// of the planned query at `index`, call where they call them. `called`
    /// is what they call together.
    pub(super) fn accepts_calls<'e>(
        &mut self,
        index: usize,
        called: Called,
        expressions: impl Iterator<Item = &'e Expr>,
    ) -> Result<bool, LookupError> {
        if !called.any() {
            return Ok(true);
        }
        if called.windows {
            return Ok(false);
        }
        for expression in expressions {
            let Some(own) = self.query_calls(index, iter::once(expression))? else {
                return Ok(false);
            };
            // Beside an aggregate, PostgreSQL refuses a column it does not
            // group by.
            let accepted = match unnest(expression) {
                Expr::Value(_) => true,
                Expr::Function(call) if own.any() => {
                    own.aggregate == called.aggregate && calls_alone(&call.args)
                }
                _ => !called.aggregate && !own.sets,
            };
            if !accepted {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Follows `parsed` with the sort key `key` of a query returning
    /// `columns` for the select list `items`, read as `evaluation`.
    pub(super) fn follow_sort_key(
        &self,
        key: &OrderByExpr,
        evaluation: &Evaluation<CatalogType>,
        items: &[SelectItem],
        columns: Option<&[Evaluation<CatalogType>]>,
        parsed: &mut Parsed,
    ) {
        self.follow_key(&key.expr, evaluation, items, columns, parsed);
        if matches!(key.options.sort, Some(OrderBySort::Using(_))) {
            parsed.unmodelled();
        }
    }

    /// [`Self::follow_sort_key`] of a key without sort options.
    pub(super) fn follow_key(
        &self,
        key: &Expr,
        evaluation: &Evaluation<CatalogType>,
        items: &[SelectItem],
        columns: Option<&[Evaluation<CatalogType>]>,
        parsed: &mut Parsed,
    ) {
        let sorts = match self.sort_key(key, items) {
            SortKey::Output(position) => {
                columns
                    .and_then(|columns| columns.get(position))
                    .is_some_and(|column| self.sorts(column))
            }
            SortKey::Unsettled => false,
            SortKey::Expression => {
                parsed.follow(evaluation);
                self.sorts(evaluation)
            }
        };
        if !sorts {
            parsed.unmodelled();
        }
    }

    /// What `key` names in a query with the select list `items`. PostgreSQL
    /// reads a constant as the position of an output column, and a bare name
    /// as an output column before an input one.
    fn sort_key(&self, key: &Expr, items: &[SelectItem]) -> SortKey {
        let key = unnest(key);
        if let Some((number, negative)) = signed_number(key, false) {
            return match number.parse::<usize>() {
                Ok(position) if !negative && position > 0 => SortKey::Output(position - 1),
                _ => SortKey::Unsettled,
            };
        }
        match key {
            Expr::Value(value) if !matches!(value.value, Value::Placeholder(_)) => {
                SortKey::Unsettled
            }
            Expr::Identifier(name) => {
                let mut named = items.iter().enumerate().filter(|(_, item)| {
                    matches!(item, SelectItem::ExprWithAlias { alias, .. }
                        if same_name(self.case, alias, name))
                });
                match (named.next(), named.next()) {
                    (None, _) => SortKey::Expression,
                    // A `*` before the item shifts its position.
                    (Some((position, _)), None) if !items[..position].iter().any(is_wildcard) => {
                        SortKey::Output(position)
                    }
                    _ => SortKey::Unsettled,
                }
            }
            _ => SortKey::Expression,
        }
    }

    /// Whether PostgreSQL is known to sort by `left` and `right` as one key
    /// in a query with the select list `items`.
    fn same_key(&self, left: &Expr, right: &Expr, items: &[SelectItem]) -> bool {
        // An expression the select list writes sorts by the first output
        // column writing it.
        let settled = |key: &Expr| {
            match self.sort_key(key, items) {
                SortKey::Expression => {
                    items
                        .iter()
                        .map_while(item_expression)
                        .position(|item| unnest(item) == unnest(key))
                        .map_or(SortKey::Expression, SortKey::Output)
                }
                named => named,
            }
        };
        match (settled(left), settled(right)) {
            (SortKey::Expression, SortKey::Expression) => unnest(left) == unnest(right),
            (SortKey::Output(left), SortKey::Output(right)) => left == right,
            _ => false,
        }
    }

    /// Whether PostgreSQL is known to order and compare for equality the
    /// values of `evaluation`'s type.
    fn sorts(&self, evaluation: &Evaluation<CatalogType>) -> bool {
        match evaluation.scalar(self) {
            ScalarType::Boolean
            | ScalarType::Integer(_)
            | ScalarType::Numeric
            | ScalarType::Float
            | ScalarType::Text(_)
            | ScalarType::Date
            | ScalarType::Timestamp
            | ScalarType::Enum => true,
            ScalarType::Unknown | ScalarType::UnknownLiteral => reads_untyped(evaluation),
            ScalarType::Array => false,
            ScalarType::Other => {
                matches!(evaluation.ty(), Some(Type::Builtin(builtin)) if matches!(
                    builtin.catalog_name(),
                    "bytea" | "interval" | "jsonb" | "time" | "timestamptz" | "timetz" | "uuid"
                ))
            }
        }
    }

    /// Follows `parsed` with the `DISTINCT` of `select`, whose rows hold
    /// `columns` and are sorted by `order`. The keys of a `DISTINCT ON` are
    /// followed by [`Self::follow_key`].
    pub(super) fn follow_distinct(
        &self,
        distinct: &Distinct,
        items: &[SelectItem],
        order: &[OrderByExpr],
        columns: Option<&[Evaluation<CatalogType>]>,
        parsed: &mut Parsed,
    ) {
        let accepted = match distinct {
            Distinct::All => true,
            Distinct::Distinct => {
                columns.is_some_and(|columns| columns.iter().all(|column| self.sorts(column)))
                    && order.iter().all(|key| {
                        matches!(self.sort_key(&key.expr, items), SortKey::Output(_))
                            || items
                                .iter()
                                .filter_map(item_expression)
                                .any(|item| *item == key.expr)
                    })
            }
            // The sort keys start with every `DISTINCT ON` key, unless they
            // hold no other key.
            Distinct::On(keys) => {
                let leading = order
                    .iter()
                    .take_while(|sort| keys.iter().any(|key| self.same_key(key, &sort.expr, items)))
                    .count();
                leading == order.len()
                    || keys.iter().all(|key| {
                        order[..leading].iter().any(|sort| self.same_key(key, &sort.expr, items))
                    })
            }
        };
        if !accepted {
            parsed.unmodelled();
        }
    }

    /// Follows `parsed` with the conversions of `arguments` to the parameters
    /// of `function`, PostgreSQL reading an untyped literal as the
    /// parameter's type while it parses the call.
    pub(super) fn follow_arguments(
        &mut self,
        function: &'a DB::Function,
        arguments: &[Evaluation<CatalogType>],
        parsed: &mut Parsed,
    ) -> Result<(), LookupError> {
        if !arguments.iter().any(reads_untyped) {
            return Ok(());
        }
        let database = self.database;
        let mut types = super::input_type_names(function, database);
        for argument in arguments {
            let declared = types.next();
            if !reads_untyped(argument) {
                continue;
            }
            let reads = match declared {
                Some(name) => {
                    let declared = self.declared_operand(&name)?;
                    !self.assigned(argument.clone(), declared.ty().cloned())?.may_raise()
                }
                None => false,
            };
            if !reads {
                parsed.unmodelled();
            }
        }
        Ok(())
    }

    /// Whether PostgreSQL is known to find one type for each column of a
    /// `VALUES` list, `held` being what the rows before `row` hold.
    pub(super) fn values_meet(
        &mut self,
        held: &[Evaluation<CatalogType>],
        row: &[Evaluation<CatalogType>],
    ) -> Result<bool, LookupError> {
        for (held, value) in held.iter().zip(row) {
            let meet = match (reads_untyped(held), reads_untyped(value)) {
                (true, true) => true,
                (false, true) => !self.assigned(value.clone(), held.ty().cloned())?.may_raise(),
                (true, false) => !self.assigned(held.clone(), value.ty().cloned())?.may_raise(),
                (false, false) => held.ty().is_some() && held.ty() == value.ty(),
            };
            if !meet {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// `column`, an output column of a query, which PostgreSQL makes `text`
    /// where its expression is an untyped literal.
    pub(super) fn output_column(&self, column: Evaluation<CatalogType>) -> Evaluation<CatalogType> {
        if self.engine == Engine::PostgreSql && reads_untyped(&column) {
            column.with_type(Type::Builtin(BuiltinType::Text))
        } else {
            column
        }
    }
}

/// The address of every `USING` or `NATURAL` constraint of `select` whose
/// columns PostgreSQL is known to compare and merge.
pub(super) fn merging_constraints<DB: DatabaseLike>(
    context: &ExpressionContext<'_, '_, DB>,
    select: &Select,
) -> alloc::vec::Vec<usize> {
    let joins = select.from.iter().flat_map(|tree| &tree.joins);
    joins
        .filter_map(|join| {
            let constraint = join_constraint(&join.join_operator)?;
            if !matches!(
                constraint,
                JoinConstraint::Using(_) | JoinConstraint::UsingAlias(..) | JoinConstraint::Natural
            ) {
                return None;
            }
            let compared = context.join_comparisons(join).ok()??;
            compared
                .iter()
                .all(|column| {
                    matches!(column.operator(), OperatorResolution::Selected(_))
                        && matches!(column.common_type(), CommonTypeResolution::Selected { .. })
                })
                .then(|| ptr::from_ref(constraint).addr())
        })
        .collect()
}

/// Whether two items of the `FROM` list of `select` may take one name, which
/// PostgreSQL refuses.
pub(super) fn repeats_name(select: &Select, case: IdentifierCase) -> bool {
    let names = || {
        select
            .from
            .iter()
            .flat_map(|tree| {
                iter::once(&tree.relation).chain(tree.joins.iter().map(|join| &join.relation))
            })
            .filter_map(factor_name)
    };
    names()
        .enumerate()
        .any(|(position, name)| names().take(position).any(|other| same_name(case, name, other)))
}

/// The name the `FROM` item `factor` takes.
fn factor_name(factor: &TableFactor) -> Option<&Ident> {
    let (TableFactor::Table { name, alias, .. } | TableFactor::Function { name, alias, .. }) =
        factor
    else {
        return None;
    };
    match alias {
        Some(alias) => Some(&alias.name),
        None => name.0.last()?.as_ident(),
    }
}

/// Whether `left` and `right` are one name under `case`.
fn same_name(case: IdentifierCase, left: &Ident, right: &Ident) -> bool {
    case.identifiers_match(
        &left.value,
        left.quote_style.is_some(),
        &right.value,
        right.quote_style.is_some(),
    )
}

/// Whether `item` is a `*`.
fn is_wildcard(item: &SelectItem) -> bool {
    item_expression(item).is_none()
}

/// The expression `item` outputs, `None` for a `*`.
pub(super) fn item_expression(item: &SelectItem) -> Option<&Expr> {
    match item {
        SelectItem::UnnamedExpr(expression)
        | SelectItem::ExprWithAlias { expr: expression, .. } => Some(expression),
        _ => None,
    }
}

/// Whether `evaluation` is that of an untyped literal or an untyped `NULL`.
fn reads_untyped(evaluation: &Evaluation<CatalogType>) -> bool {
    match evaluation.ty() {
        Some(ty) => *ty == Type::Builtin(BuiltinType::Unknown),
        None => evaluation.is_always_null(),
    }
}

/// Whether the arguments `arguments` of a call make no call and nest no
/// query.
fn calls_alone(arguments: &FunctionArguments) -> bool {
    walk_expressions(arguments, |node| {
        match node {
            Expr::Function(_)
            | Expr::Subquery(_)
            | Expr::Exists { .. }
            | Expr::In { target: InTarget::Subquery(_), .. } => ControlFlow::Break(()),
            _ => ControlFlow::Continue(()),
        }
    })
    .is_continue()
}
