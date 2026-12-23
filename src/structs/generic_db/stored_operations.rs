//! Keeps the catalog selections of each stored expression once the first
//! query has computed them, naming each catalog object by its position in
//! the database so the database can own them.

use alloc::boxed::Box;
use core::ptr;

use once_cell::race::OnceBox;
use sqlparser_expr_eval::{CastFunctionArity, Type};

use super::{GenericDB, OwnedObject, SchemaProfile};
use crate::{
    errors::LookupError,
    structs::{
        CastHandle, CatalogType, ExpressionBindings, FunctionHandle, OperatorHandle,
        expression_bindings::CatalogBindings, expression_truth::operations::Rebind,
    },
    traits::DatabaseLike,
};

/// An operator by its position among the database's operators.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct OperatorSlot(usize);

/// A function by where the database holds it.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum FunctionSlot {
    /// The position among the stored functions.
    Stored(usize),
    /// The row of the builtin table.
    Builtin(usize),
}

/// A cast by its position among the database's casts, or by the function
/// converting through it.
#[derive(Clone, PartialEq)]
pub(crate) enum CastSlot {
    /// The position among the database's casts.
    Catalog(usize),
    /// The function converting, with the types it converts between.
    Function {
        function: FunctionSlot,
        arity: CastFunctionArity,
        source: Type<CatalogType>,
        target: Type<CatalogType>,
    },
}

type SlotBindings = CatalogBindings<OperatorSlot, FunctionSlot, CastSlot>;

/// The selections of one kind of owner by its position in the database, the
/// room for them made by the first query.
#[derive(Default)]
struct Kept(OnceBox<Box<[OnceBox<SlotBindings>]>>);

impl Kept {
    /// Where the selections of the owner at `position` among `count` are
    /// kept.
    fn at(&self, position: usize, count: usize) -> Option<&OnceBox<SlotBindings>> {
        self.0.get_or_init(|| Box::new((0..count).map(|_| OnceBox::new()).collect())).get(position)
    }

    /// How many owners have their selections kept.
    fn kept(&self) -> usize {
        self.0.get().map_or(0, |slots| slots.iter().filter(|slot| slot.get().is_some()).count())
    }
}

/// The selections of the expressions each check constraint, column and
/// domain stores, by the position of the object in the database.
#[derive(Default)]
pub(crate) struct StoredOperations {
    checks: Kept,
    columns: Kept,
    domains: Kept,
}

impl core::fmt::Debug for StoredOperations {
    /// Counts the expressions whose selections are kept, by kind of owner.
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let kept = Kept::kept;
        formatter
            .debug_struct("StoredOperations")
            .field("checks", &kept(&self.checks))
            .field("columns", &kept(&self.columns))
            .field("domains", &kept(&self.domains))
            .finish()
    }
}

/// Names catalog objects of a database by their positions.
struct Slots<'db, P: SchemaProfile>(&'db GenericDB<P>);

/// Names catalog objects of a database by borrowing them.
struct Handles<'db, P: SchemaProfile>(&'db GenericDB<P>);

impl<'db, P: SchemaProfile>
    Rebind<
        OperatorHandle<'db, GenericDB<P>>,
        FunctionHandle<'db, GenericDB<P>>,
        CastHandle<'db, GenericDB<P>>,
    > for Slots<'db, P>
{
    type Operator = OperatorSlot;
    type Function = FunctionSlot;
    type Cast = CastSlot;

    fn operator(&self, operator: &OperatorHandle<'db, GenericDB<P>>) -> Option<OperatorSlot> {
        self.0.operators()?.position(|held| ptr::eq(held, operator.get())).map(OperatorSlot)
    }

    fn function(&self, function: &FunctionHandle<'db, GenericDB<P>>) -> Option<FunctionSlot> {
        self.0.function_slot(function.get())
    }

    fn cast(&self, cast: &CastHandle<'db, GenericDB<P>>) -> Option<CastSlot> {
        if let Some((function, arity, source, target)) = cast.function_conversion() {
            return Some(CastSlot::Function {
                function: self.function(&function)?,
                arity,
                source: source.clone(),
                target: target.clone(),
            });
        }
        let row = cast.get()?;
        self.0.casts()?.position(|held| ptr::eq(held, row)).map(CastSlot::Catalog)
    }
}

impl<'db, P: SchemaProfile> Rebind<OperatorSlot, FunctionSlot, CastSlot> for Handles<'db, P> {
    type Operator = OperatorHandle<'db, GenericDB<P>>;
    type Function = FunctionHandle<'db, GenericDB<P>>;
    type Cast = CastHandle<'db, GenericDB<P>>;

    fn operator(&self, operator: &OperatorSlot) -> Option<Self::Operator> {
        self.0.operators()?.nth(operator.0).map(OperatorHandle::new)
    }

    fn function(&self, function: &FunctionSlot) -> Option<Self::Function> {
        self.0.function_in(*function).map(FunctionHandle::new)
    }

    fn cast(&self, cast: &CastSlot) -> Option<Self::Cast> {
        match cast {
            CastSlot::Catalog(position) => self.0.casts()?.nth(*position).map(CastHandle::catalog),
            CastSlot::Function { function, arity, source, target } => {
                Some(CastHandle::from_function(
                    self.function(function)?,
                    *arity,
                    source.clone(),
                    target.clone(),
                ))
            }
        }
    }
}

impl<P: SchemaProfile> GenericDB<P> {
    /// Where this database holds `function`.
    pub(crate) fn function_slot(&self, function: &P::Function) -> Option<FunctionSlot> {
        self.function_position(function)
            .map(FunctionSlot::Stored)
            .or_else(|| self.builtins.row_of(function).map(FunctionSlot::Builtin))
    }

    /// The function held at `slot`.
    pub(crate) fn function_in(&self, slot: FunctionSlot) -> Option<&P::Function> {
        match slot {
            FunctionSlot::Stored(position) => {
                self.functions.get(position).map(|(held, _)| held.as_ref())
            }
            FunctionSlot::Builtin(row) => self.builtins.function_at(row),
        }
    }

    /// Where the selections of the expressions `constraint` stores are
    /// kept, none for a constraint this database does not hold itself.
    pub(crate) fn check_operations(
        &self,
        constraint: &P::CheckConstraint,
    ) -> Option<&OnceBox<SlotBindings>> {
        let (position, _) = super::owned_run(
            &self.check_constraints,
            P::owner(OwnedObject::CheckConstraint(constraint)),
            |(held, _)| held.as_ref(),
            |held| OwnedObject::<P>::CheckConstraint(held),
        )
        .find(|(_, (held, _))| ptr::eq(held.as_ref(), constraint))?;
        self.stored_operations.checks.at(position, self.check_constraints.len())
    }

    /// Where the selections of the expressions `column` stores are kept,
    /// none for a column this database does not hold itself.
    pub(crate) fn column_operations(&self, column: &P::Column) -> Option<&OnceBox<SlotBindings>> {
        let (position, _) = super::owned_run(
            &self.columns,
            P::owner(OwnedObject::Column(column)),
            |(held, _, _)| held.as_ref(),
            |held| OwnedObject::<P>::Column(held),
        )
        .find(|(_, (held, _, _))| ptr::eq(held.as_ref(), column))?;
        self.stored_operations.columns.at(position, self.columns.len())
    }

    /// Where the selections of the expressions `domain` stores are kept,
    /// none for a domain this database does not hold itself.
    pub(crate) fn domain_operations(&self, domain: &P::Domain) -> Option<&OnceBox<SlotBindings>> {
        let position = self.domains.iter().position(|(held, _)| ptr::eq(held.as_ref(), domain))?;
        self.stored_operations.domains.at(position, self.domains.len())
    }

    /// The selections `kept` holds, else those `compute` computes, which
    /// `kept` then keeps.
    pub(crate) fn kept_bindings<'db>(
        &'db self,
        kept: Option<&OnceBox<SlotBindings>>,
        compute: impl FnOnce() -> Result<ExpressionBindings<'db, Self>, LookupError>,
    ) -> Result<ExpressionBindings<'db, Self>, LookupError> {
        let Some(kept) = kept else {
            return compute();
        };
        if let Some(bindings) = kept.get().and_then(|slots| slots.rebind(&Handles(self))) {
            return Ok(bindings);
        }
        let bindings = compute()?;
        if let Some(slots) = bindings.rebind(&Slots(self)) {
            kept.get_or_init(|| Box::new(slots));
        }
        Ok(bindings)
    }
}

#[cfg(test)]
mod tests {
    use core::ops::ControlFlow;

    use once_cell::race::OnceBox;
    use sqlparser::{ast::Expr, dialect::PostgreSqlDialect};
    use sqlparser_walk::walk_expressions;

    use crate::{
        structs::{ExpressionBindings, ParserDB},
        traits::{CheckConstraintLike, DatabaseLike, DomainLike, TableLike},
    };

    /// Asserts `kept` selects for every occurrence of `expression` what
    /// `computed` selects, returning how many occurrences select anything.
    fn agreeing(
        expression: &Expr,
        computed: &ExpressionBindings<'_, ParserDB>,
        kept: &ExpressionBindings<'_, ParserDB>,
    ) -> usize {
        let mut selecting = 0;
        let _ = walk_expressions(expression, |node| {
            assert!(computed.get(node) == kept.get(node), "{node}");
            selecting += usize::from(computed.get(node).is_some());
            ControlFlow::<()>::Continue(())
        });
        selecting
    }

    /// The selections a second query reads back name the operators, casts,
    /// declared and builtin functions the first query selected.
    #[test]
    fn kept_selections_name_the_objects_first_selected() {
        let database = ParserDB::parse(&PostgreSqlDialect {},
            "CREATE FUNCTION public.twice(value integer) RETURNS integer LANGUAGE sql IMMUTABLE AS 'SELECT value * 2';
             CREATE DOMAIN public.short AS text CHECK (length(VALUE) < public.twice(3));
             CREATE TABLE public.t (a integer, b text, CHECK (public.twice(a)::bigint > 0 AND b::varchar IN ('x', 'y') AND length(b) < a));",
        )
        .expect("schema parses");
        let table = database.tables().next().expect("table exists");
        let check =
            table.check_constraints(&database).expect("checks").next().expect("check exists");
        let computed = check.expression_bindings(&database).expect("bindings").expect("stored");
        assert!(database.check_operations(check).and_then(OnceBox::get).is_some());
        let kept = check.expression_bindings(&database).expect("bindings").expect("stored");
        assert!(agreeing(check.expression(&database), &computed, &kept) > 0);

        let domain = database.domains().next().expect("domain exists");
        let computed = domain.expression_bindings(&database).expect("bindings").expect("stored");
        assert!(database.domain_operations(domain).and_then(OnceBox::get).is_some());
        let kept = domain.expression_bindings(&database).expect("bindings").expect("stored");
        let check = domain.check_expressions().next().expect("domain check");
        assert!(agreeing(check, &computed, &kept) > 0);
    }
}
