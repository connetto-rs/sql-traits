//! What PostgreSQL may raise while it parses a nested query, followed clause
//! by clause in the order PostgreSQL parses them.

use alloc::format;
use core::{iter, mem, ops::ControlFlow, ptr};

use sql_values::postgres::BuiltinType;
use sqlparser::ast::{
    ArgMode, Distinct, Expr, FunctionArguments, Ident, InTarget, JoinConstraint, OrderByExpr,
    OrderBySort, Select, SelectItem, SetExpr, TableFactor, Value, Values,
};
use sqlparser_expr_eval::{
    Evaluation, Parsing, Raises, ScalarType, Type,
    sqlstate::pg,
    syntax::{signed_number, unnest},
};

use super::Called;
use crate::{
    errors::LookupError,
    impls::dql::{join_constraint, scoped_roots::is_input},
    structs::{
        CatalogType, CommonTypeResolution, ExpressionContext, IdentifierCase, OperatorResolution,
        expression_truth::{Engine, Key, Reads, TruthContext, ValueReader},
    },
    traits::{DatabaseLike, FunctionLike},
    utils::{
        identifier_resolution::identifiers_match,
        walk::{walk, walk_expressions},
    },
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

    /// Follows the clauses read so far with an untyped literal that converted
    /// to `converted`.
    fn follow_conversion(&mut self, converted: &Evaluation<CatalogType>) {
        self.follow(converted);
        // A refusal the conversion carries wins over what follows it.
        if converted.may_raise() {
            self.unmodelled();
        }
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
    /// What PostgreSQL may raise over the names the `FROM` items of the
    /// planned query at `index` take.
    pub(super) fn repeated_parse(&self, index: usize) -> Parsed {
        let mut parsed = Parsed::default();
        if self.nested.queries[index].repeated {
            parsed.unmodelled();
        }
        parsed
    }

    /// What PostgreSQL may raise over the names the planned query at `index`
    /// writes, before anything it parses after the `FROM` clause.
    pub(super) fn named_parse(&self, index: usize) -> Parsed {
        let mut parsed = Parsed::default();
        if self.nested.queries[index].unsettled {
            parsed.unmodelled();
        }
        parsed
    }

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

    /// [`Self::follow_scalar`] of a `LIMIT` or `OFFSET` count of a query with
    /// body `body`, read as `written` and as `count` once converted to
    /// `bigint`, answering whether it reads no column of the query.
    /// PostgreSQL refuses one reading any once it converted the count.
    pub(super) fn follow_count(
        &mut self,
        index: usize,
        body: &SetExpr,
        expression: &Expr,
        written: &Evaluation<CatalogType>,
        count: &Evaluation<CatalogType>,
        parsed: &mut Parsed,
    ) -> Result<bool, LookupError> {
        // The columns of a `VALUES` list bind nothing in its row counts.
        let listed = matches!(body, SetExpr::Values(values) if names_listed(expression, values));
        if listed {
            parsed.unmodelled();
        }
        self.follow_scalar(index, expression, written, parsed)?;
        match written.scalar(self) {
            ScalarType::Integer(_) | ScalarType::Numeric | ScalarType::Float => {}
            _ if reads_untyped(written) => parsed.follow_conversion(count),
            _ => parsed.unmodelled(),
        }
        let (own, nests) = self.reads_own(index, expression)?;
        if own || nests {
            parsed.unmodelled();
        }
        Ok(!own && !listed)
    }

    /// Whether `expression` may read a column of the `FROM` items of the
    /// planned query at `index`, and whether it nests a query.
    pub(super) fn reads_own(
        &mut self,
        index: usize,
        expression: &Expr,
    ) -> Result<(bool, bool), LookupError> {
        let mut reads = Reads::default();
        let mut reader = ValueReader { truth: self, reads: &mut reads, depth: 0 };
        if let ControlFlow::Break(error) = walk(expression, &mut reader) {
            return Err(error);
        }
        let scope = self.nested.queries[index].scope;
        let own = reads.values.iter().any(|&named| !binds_outside(&self.named[named].key, scope));
        Ok((own, reads.nests))
    }

    /// Follows `parsed` with `literal`, an untyped literal PostgreSQL reads as
    /// `ty` while it parses the expression or the clause around it.
    fn follow_literal(
        &mut self,
        literal: &Evaluation<CatalogType>,
        ty: Option<Type<CatalogType>>,
        parsed: &mut Parsed,
    ) -> Result<(), LookupError> {
        if ty.is_some() {
            parsed.follow_conversion(&self.assigned(literal.clone(), ty)?);
        } else {
            parsed.unmodelled();
        }
        Ok(())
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
            let own = self.query_calls(index, iter::once(expression))?;
            // Beside an aggregate, PostgreSQL refuses a column it does not
            // group by.
            let accepted = own.is_some_and(|own| {
                match unnest(expression) {
                    Expr::Value(_) => true,
                    Expr::Function(call) if own.any() => {
                        own.aggregate == called.aggregate && calls_alone(&call.args)
                    }
                    _ => !called.aggregate && !own.sets,
                }
            });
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
    /// parameter's type while it parses the call, and one a `VARIADIC`
    /// parameter collects as the type of the array's elements.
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
        let mut inputs = function
            .argument_modes()
            .filter(is_input)
            .zip(super::input_type_names(function, database));
        let mut collected = None;
        for argument in arguments {
            let declared = match (&collected, inputs.next()) {
                (Some(_), _) | (None, None) => collected.clone(),
                (None, Some((mode, name))) => {
                    let declared = self.declared_operand(&name)?.ty().cloned();
                    if matches!(mode, ArgMode::Variadic) {
                        collected = declared.and_then(|array| array.element(self));
                        collected.clone()
                    } else {
                        declared
                    }
                }
            };
            if reads_untyped(argument) {
                self.follow_literal(argument, declared, parsed)?;
            }
        }
        Ok(())
    }

    /// Follows `parsed` with the conversions of `column`, what each row of a
    /// `VALUES` list holds at one position, to the one type PostgreSQL finds
    /// for it.
    pub(super) fn follow_values_column<'e>(
        &mut self,
        column: impl Iterator<Item = &'e Evaluation<CatalogType>> + Clone,
        parsed: &mut Parsed,
    ) -> Result<(), LookupError> {
        let mut typed = column.clone().filter(|value| !reads_untyped(value));
        let Some(first) = typed.next() else { return Ok(()) };
        if typed.any(|value| value.ty().is_none() || value.ty() != first.ty()) {
            parsed.unmodelled();
            return Ok(());
        }
        for literal in column.filter(|value| reads_untyped(value)) {
            self.follow_literal(literal, first.ty().cloned(), parsed)?;
        }
        Ok(())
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

/// Whether `node` nests a query.
const fn nests_query(node: &Expr) -> bool {
    matches!(
        node,
        Expr::Subquery(_) | Expr::Exists { .. } | Expr::In { target: InTarget::Subquery(_), .. }
    )
}

/// Whether `expression`, the queries it nests included, may name a column of
/// the list `values`, which PostgreSQL names `column1`, `column2` and so on.
fn names_listed(expression: &Expr, values: &Values) -> bool {
    let width = values.rows.first().map_or(0, |row| row.content.len());
    walk_expressions(expression, |node| {
        let name = match node {
            Expr::Identifier(name) => Some(name),
            Expr::CompoundIdentifier(parts) => parts.last(),
            _ => None,
        };
        let listed = name.is_some_and(|name| {
            (1..=width).any(|position| {
                identifiers_match(
                    &format!("column{position}"),
                    false,
                    &name.value,
                    name.quote_style.is_some(),
                )
            })
        });
        if listed { ControlFlow::Break(()) } else { ControlFlow::Continue(()) }
    })
    .is_break()
}

/// Whether the key `key` surely names a value from outside the query whose
/// `FROM` items bind in `scope`.
fn binds_outside(key: &Key, scope: Option<(usize, usize)>) -> bool {
    match key {
        Key::Column { relation: Some(relation), .. } | Key::Output { relation, .. } => {
            scope != Some((relation.root, relation.slot.scope))
        }
        Key::Column { relation: None, .. }
        | Key::Parameter { .. }
        | Key::Variable { .. }
        | Key::Placeholder(_) => true,
        Key::Built(inner) => binds_outside(inner, scope),
        Key::Merged { .. } | Key::Value | Key::Name { .. } => false,
    }
}

/// Whether the arguments `arguments` of a call make no call and nest no
/// query.
fn calls_alone(arguments: &FunctionArguments) -> bool {
    walk_expressions(arguments, |node| {
        if nests_query(node) || matches!(node, Expr::Function(_)) {
            ControlFlow::Break(())
        } else {
            ControlFlow::Continue(())
        }
    })
    .is_continue()
}
