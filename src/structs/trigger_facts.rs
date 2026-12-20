//! The facts of a trigger its maintenance and definer reads take.

use alloc::borrow::Cow;

use sqlparser::ast::{Expr, TriggerEvent, TriggerObjectKind, TriggerPeriod};

use crate::{
    errors::LookupError,
    impls::{maintenance_body, unconfined_trigger_read},
    structs::{
        ActingRole, ConstraintDeferral, DefinerReading, Deployment, MaintenanceRefusal,
        UnconfinedRead, UndeclaredRowField,
    },
    traits::{DatabaseLike, Relation},
};

/// A trigger as the maintenance and definer reads of
/// [`TriggerLike`](crate::traits::TriggerLike) see it, for a trigger the
/// catalog holds no `TriggerLike` value of, such as a written `CREATE
/// TRIGGER`.
///
/// # Example
///
/// ```rust
/// # fn main() -> Result<(), sql_traits::errors::Error> {
/// use sql_traits::prelude::*;
/// use sqlparser::{ast::Statement, dialect::PostgreSqlDialect, parser::Parser};
///
/// let db = ParserDB::parse(
///     &PostgreSqlDialect {},
///     "CREATE TABLE t (n INT);
///      CREATE FUNCTION maintain() RETURNS TRIGGER LANGUAGE plpgsql AS $$
///      BEGIN NEW.n := 1; RETURN NEW; END $$;",
/// )?;
/// let statements = Parser::parse_sql(
///     &PostgreSqlDialect {},
///     "CREATE TRIGGER tg BEFORE INSERT ON t FOR EACH ROW EXECUTE FUNCTION maintain()",
/// )
/// .expect("the trigger parses");
/// let [Statement::CreateTrigger(written)] = statements.as_slice() else {
///     panic!("one CREATE TRIGGER");
/// };
/// let case = IdentifierCase::Folded;
/// let table = db.table_by_target(TargetName::new("t", false), case)?.expect("t exists");
/// let function = db.function_by_target(TargetName::new("maintain", false), case)?;
/// let facts = TriggerFacts::new(
///     written.stored_name(),
///     Ok(Relation::Table(table)),
///     function,
///     written.events(),
///     written.timing(),
///     written.orientation(),
///     written.condition(),
///     written.deferral(),
/// );
/// assert!(facts.is_maintenance_trigger(&db)?);
/// # Ok(())
/// # }
/// ```
pub struct TriggerFacts<'a, DB: DatabaseLike> {
    pub(crate) stored_name: Cow<'a, str>,
    pub(crate) relation: Result<Relation<'a, DB>, LookupError>,
    pub(crate) function: Option<&'a DB::Function>,
    pub(crate) events: &'a [TriggerEvent],
    pub(crate) timing: Option<TriggerPeriod>,
    pub(crate) orientation: Option<TriggerObjectKind>,
    pub(crate) condition: Option<&'a Expr>,
    pub(crate) deferral: Option<ConstraintDeferral>,
}

impl<'a, DB: DatabaseLike> TriggerFacts<'a, DB> {
    /// The facts each argument names as the same
    /// [`TriggerLike`](crate::traits::TriggerLike) method answers it,
    /// `relation` holding the error resolving the trigger's target raised.
    #[expect(
        clippy::too_many_arguments,
        reason = "each argument is one TriggerLike answer the engines read"
    )]
    #[must_use]
    #[inline]
    pub fn new(
        stored_name: Cow<'a, str>,
        relation: Result<Relation<'a, DB>, LookupError>,
        function: Option<&'a DB::Function>,
        events: &'a [TriggerEvent],
        timing: Option<TriggerPeriod>,
        orientation: Option<TriggerObjectKind>,
        condition: Option<&'a Expr>,
        deferral: Option<ConstraintDeferral>,
    ) -> Self {
        Self { stored_name, relation, function, events, timing, orientation, condition, deferral }
    }

    /// The relation the trigger is on, or the error resolving it raised.
    pub(crate) fn relation(&self) -> Result<&Relation<'a, DB>, LookupError> {
        self.relation.as_ref().map_err(Clone::clone)
    }

    /// Whether the trigger is a maintenance trigger, as
    /// [`TriggerLike::is_maintenance_trigger`](crate::traits::TriggerLike::is_maintenance_trigger)
    /// answers.
    ///
    /// # Errors
    ///
    /// Returns the error `relation` holds once the trigger has a function
    /// body, and the lookup errors reading the table's columns or the
    /// function's settings raise.
    #[inline]
    pub fn is_maintenance_trigger(&self, database: &'a DB) -> Result<bool, LookupError> {
        Ok(maintenance_body(self, database)?.is_ok())
    }

    /// What makes the trigger no maintenance trigger, as
    /// [`TriggerLike::maintenance_refusal`](crate::traits::TriggerLike::maintenance_refusal)
    /// answers.
    ///
    /// # Errors
    ///
    /// Returns the errors [`Self::is_maintenance_trigger`] returns.
    #[inline]
    pub fn maintenance_refusal(
        &self,
        database: &'a DB,
    ) -> Result<Option<MaintenanceRefusal>, LookupError> {
        Ok(maintenance_body(self, database)?.err())
    }

    /// The assignments of a maintenance trigger, as
    /// [`TriggerLike::maintenance_assignments`](crate::traits::TriggerLike::maintenance_assignments)
    /// answers.
    ///
    /// # Errors
    ///
    /// Returns the errors [`Self::is_maintenance_trigger`] returns.
    #[inline]
    pub fn maintenance_assignments(
        &self,
        database: &'a DB,
    ) -> Result<impl Iterator<Item = (&'a DB::Column, Expr)> + use<'a, DB>, LookupError> {
        Ok(maintenance_body(self, database)?
            .map(|body| body.assignments)
            .unwrap_or_default()
            .into_iter())
    }

    /// The fields of `NEW` and `OLD` a maintenance trigger names that its
    /// table does not declare, as
    /// [`TriggerLike::maintenance_undeclared_fields`](crate::traits::TriggerLike::maintenance_undeclared_fields)
    /// answers.
    ///
    /// # Errors
    ///
    /// Returns the errors [`Self::is_maintenance_trigger`] returns.
    #[inline]
    pub fn maintenance_undeclared_fields(
        &self,
        database: &'a DB,
    ) -> Result<impl Iterator<Item = UndeclaredRowField> + use<'a, DB>, LookupError> {
        Ok(maintenance_body(self, database)?
            .map(|body| body.undeclared)
            .unwrap_or_default()
            .into_iter())
    }

    /// The first read the trigger's function makes as a `SECURITY DEFINER`
    /// owner that may reach a row `role` cannot read, as
    /// [`TriggerLike::unconfined_definer_read`](crate::traits::TriggerLike::unconfined_definer_read)
    /// answers.
    ///
    /// # Errors
    ///
    /// Returns the error `relation` holds where a row trigger's parsed body
    /// needs the table, and the lookup errors reading the schema raises.
    #[inline]
    pub fn unconfined_definer_read(
        &self,
        database: &'a DB,
        deployment: &'a Deployment,
        role: ActingRole<'a, DB::Role>,
        reading: DefinerReading,
    ) -> Result<Option<UnconfinedRead<'a, DB>>, LookupError> {
        unconfined_trigger_read(database, deployment, self, role, reading)
    }
}
