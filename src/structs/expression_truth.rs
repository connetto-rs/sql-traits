//! What an expression evaluates to on the rows of a table, at a query site
//! or over a domain's `VALUE`, read through `sqlparser-expr-eval` over the
//! values its names bind and the database's functions.

use alloc::{
    borrow::Cow,
    boxed::Box,
    collections::{BTreeMap, BTreeSet},
    rc::Rc,
    string::{String, ToString},
    vec::Vec,
};
use core::{
    cell::RefCell,
    marker::PhantomData,
    mem,
    ops::{Bound, ControlFlow},
    ptr,
};

use sqlparser::{
    ast::{
        ArgMode, DataType, Expr, Function, FunctionArg, FunctionBehavior, Ident, ObjectName, Query,
        TableFactor, Value, ValueWithSpan, Visitor,
    },
    dialect::{PostgreSqlDialect, SQLiteDialect},
};
use sqlparser_expr_eval::{
    Builtin, CallResolution as Resolution, Callee, CalleeKind, Collation, Context, EvalDialect,
    Evaluation, Guarantees, Interval, NullInput, NullResult, Outcomes, Parsing, Planning,
    QueryEvaluation, Raises, Resolved, Subject, TextRules, Type, Unlisted, Values, Volatility,
    coercion_volatility, evaluate, function_volatility, implied,
    sql_values::postgres::{BuiltinType, PgNumeric},
};
use sqlstate::pg;

use crate::{
    errors::{LookupError, PostgresError},
    impls::{
        SqlparserDialect,
        dql::{
            ColumnOrigin, JoinSite, RelationSlot,
            definition_graph::reference_sites::{SiteRule, UnheldName},
        },
        schema_domain,
    },
    structs::{
        CallResolution, CastHandle, CatalogType, CheckedRows, ColumnDefinition, ColumnScope,
        Deployment, ExpressionBindings, ExpressionContext, ExpressionScope, FunctionHandle,
        FunctionKind, IdentifierCase, OperandType, OperatorHandle, PlPgSqlVariable, TargetName,
        VariableKind,
        expression_context::{column_type, declared_type, plain_arguments},
        plpgsql_scope::stored_parts,
    },
    traits::{
        CatalogOrigin, CheckConstraintLike, CollationMatch, ColumnCollation, ColumnLike,
        DataTypeLike, DatabaseLike, DialectLike, DomainLike, EnumerationKind, FunctionLike,
        MySqlCollationPadding, NamedColumnCollation, ParserDialect, TableLike, UserDefinedTypeLike,
    },
    utils::{
        call_sites::{ExpressionForm, expression_form},
        call_typing::runnable_among,
        coercion::canonical,
        postgres_types::PgType,
        scalar_family::ScalarFamily,
        walk::{Walk, walk, walk_expressions},
    },
};

mod bindings;
mod body;
pub(super) mod catalog;
#[cfg(test)]
mod exact_type_tests;
mod nested;
pub(crate) mod operations;
mod setting;

pub(crate) use body::{BodyTruth, for_each_case_value, stored_column_values};
use nested::Nested;
use setting::{Pin, PinnedRead};
pub use setting::{RequestValue, SettingRead};

/// What an expression can evaluate to on the rows of a table.
///
/// A `CHECK` admits a row when its expression is true or `NULL`, so it
/// admits every row when its expression is never false and never raises. A
/// policy's `USING` admits a row only when it is true, so it admits every row
/// when it is never false, never `NULL` and never raises.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExpressionTruth {
    /// Which of true, false and `NULL` the expression may evaluate to, its
    /// values read as booleans.
    pub outcomes: Outcomes,
    /// On which rows evaluating the expression raises an error.
    pub raising: Raising,
}

/// On which rows evaluating an expression raises an error, whatever the
/// type of its values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Raising {
    /// On none.
    Never,
    /// On some rows, or on rows the evaluation cannot tell apart.
    Sometimes,
    /// On every row, so it neither takes a value nor is `NULL`.
    Always,
}

impl<Handle: Clone + Ord + core::fmt::Debug> From<&Evaluation<Handle>> for ExpressionTruth {
    fn from(evaluation: &Evaluation<Handle>) -> Self {
        let raising = if evaluation.always_raises() {
            Raising::Always
        } else if evaluation.may_raise() {
            Raising::Sometimes
        } else {
            Raising::Never
        };
        Self { outcomes: evaluation.outcomes(), raising }
    }
}

impl ExpressionTruth {
    /// The truth of `evaluation`, an expression meeting no row when it is
    /// `None`.
    fn of<Handle: Clone + Ord + core::fmt::Debug>(evaluation: Option<&Evaluation<Handle>>) -> Self {
        evaluation.map_or(Self { outcomes: Outcomes::NONE, raising: Raising::Never }, Self::from)
    }
}

/// The guarantees table reads seeded from the column types, the domain
/// checks, the generated columns and their assumptions, and the truths they
/// answered, kept so that reads of the same table under the same assumptions
/// seed them once and read each expression once, and reads under other
/// assumptions seed again only what those may narrow.
///
/// A memo serves the reads of the databases borrowed for `'d`, so one memo can
/// serve every read of a database. It grows with the distinct reads made
/// through it. It keeps nothing of a read of a table or check its database
/// does not hold itself, such as a copy, and no error.
#[derive(Debug, Default)]
pub struct TruthMemo<'d> {
    reads: RefCell<BTreeMap<ReadKey, KeptReads>>,
    /// What each group of narrowings guarantees alone.
    groups: RefCell<BTreeMap<GroupKey, Seed>>,
    /// The deployments assumed so far, which a [`ReadKey`] names by position.
    deployments: RefCell<Vec<Deployment>>,
    database: PhantomData<fn(&'d ()) -> &'d ()>,
}

impl TruthMemo<'_> {
    /// A memo holding nothing.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The position of `deployment` among those assumed so far.
    fn deployment(&self, deployment: &Deployment) -> usize {
        let mut deployments = self.deployments.borrow_mut();
        deployments.iter().position(|held| held == deployment).unwrap_or_else(|| {
            deployments.push(deployment.clone());
            deployments.len() - 1
        })
    }

    /// The key of a read of `table`, or `None` when `database` does not hold
    /// `table` or `own` itself, whose address another may then take.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold `table`.
    fn key<DB: DatabaseLike>(
        &self,
        database: &DB,
        table: &DB::Table,
        own: Option<&DB::CheckConstraint>,
        case: IdentifierCase,
        assumptions: &[Assumption<'_, DB>],
    ) -> Result<Option<ReadKey>, LookupError> {
        let schema = table.stored_table_schema();
        let held = database.table_by_stored_identity(schema.as_deref(), &table.stored_table_name());
        if !held.is_some_and(|held| ptr::eq(held, table)) {
            return Ok(None);
        }
        if let Some(own) = own
            && !table.check_constraints(database)?.any(|held| ptr::eq(held, own))
        {
            return Ok(None);
        }
        let assumptions = assumptions
            .iter()
            .map(|assumption| {
                match *assumption {
                    Assumption::Check(check) => KeyAssumption::Check(ptr::from_ref(check).addr()),
                    Assumption::Expression { expression, outcomes } => {
                        KeyAssumption::expression(expression, outcomes)
                    }
                    Assumption::Deployment(deployment) => {
                        KeyAssumption::Deployment(self.deployment(deployment))
                    }
                }
            })
            .collect();
        Ok(Some(ReadKey {
            database: ptr::from_ref(database).addr(),
            table: ptr::from_ref(table).addr(),
            own: own.map(|check| ptr::from_ref(check).addr()),
            case,
            assumptions,
        }))
    }
}

/// What a read depends on beside its expression, the objects its database
/// holds by address.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct ReadKey {
    database: usize,
    table: usize,
    own: Option<usize>,
    case: IdentifierCase,
    assumptions: Vec<KeyAssumption>,
}

/// An assumption as a read depends on it, an assumed expression by value
/// with the outcomes it is assumed to take.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum KeyAssumption {
    Check(usize),
    Expression(Box<Expr>, [bool; 3]),
    Deployment(usize),
}

impl KeyAssumption {
    /// `expression` assumed to take one of `outcomes`.
    fn expression(expression: &Expr, outcomes: Outcomes) -> Self {
        let outcomes = [outcomes.truth, outcomes.falsity, outcomes.null];
        Self::Expression(Box::new(expression.clone()), outcomes)
    }
}

/// What the guarantees of a group of narrowings depend on.
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
struct GroupKey {
    database: usize,
    table: usize,
    case: IdentifierCase,
    /// The addresses of the generated columns among them.
    generated: Vec<usize>,
    /// The others in order, after the deployment the read assumes, if any.
    assumptions: Vec<KeyAssumption>,
}

impl GroupKey {
    /// The key of `members` in a read under `read`.
    fn of<DB: DatabaseLike>(read: &ReadKey, members: &[Member<'_, '_, DB>]) -> Self {
        let mut generated = Vec::new();
        let mut assumptions: Vec<_> = read
            .assumptions
            .iter()
            .filter(|assumption| matches!(assumption, KeyAssumption::Deployment(_)))
            .cloned()
            .collect();
        for member in members {
            match *member.narrowing {
                Narrowing::Generated { column, .. } => {
                    generated.push(ptr::from_ref(column).addr());
                }
                Narrowing::Implied { check: Some(check), .. } => {
                    assumptions.push(KeyAssumption::Check(ptr::from_ref(check).addr()));
                }
                Narrowing::Implied { check: None, expression, outcomes, .. } => {
                    assumptions.push(KeyAssumption::expression(expression, outcomes));
                }
            }
        }
        Self { database: read.database, table: read.table, case: read.case, generated, assumptions }
    }
}

/// What the reads under one [`ReadKey`] left.
#[derive(Debug, Default)]
struct KeptReads {
    /// `None` until a read whose expressions nest no query.
    seed: Option<Seed>,
    truths: BTreeMap<Expr, ExpressionTruth>,
}

/// The guarantees a read or a group of its narrowings seeded, and the
/// collations the read had met by then, which the guarantees name by position.
#[derive(Debug)]
struct Seed {
    collations: Vec<ColumnCollation<'static>>,
    guarantees: Guarantees<usize, CatalogType>,
}

/// Where a read keeps its seed.
#[derive(Clone, Copy)]
pub(crate) struct Seeding<'m, 'd> {
    memo: &'m TruthMemo<'d>,
    key: &'m ReadKey,
    /// Whether the read keeps its whole seed, or only what its groups of
    /// narrowings nesting no query guarantee.
    whole: bool,
}

/// What an expression is read under beside the guarantees of the types,
/// `NOT NULL`, domain checks and generated columns of the values it reads.
pub enum Assumption<'a, DB: DatabaseLike> {
    /// A check of a table, true or `NULL` on every row as PostgreSQL
    /// enforces it. A check calling a SQL value function such as
    /// `CURRENT_TIMESTAMP`, a function that is not immutable, or one that the
    /// database's search path or the read check's path resolves to other
    /// functions than the check's own path, assumes nothing.
    Check(&'a DB::CheckConstraint),
    /// An expression taking one of `outcomes` on every row. A table or domain
    /// read resolves its calls under the database's search path, and an
    /// expression whose calls the read check's path resolves to other
    /// functions assumes nothing. A read through an [`ExpressionContext`]
    /// takes the calls the context selects. What it holds of a read of a
    /// customized option through `current_setting(name[, missing_ok])` with
    /// literal arguments holds of the same read in the SQL function bodies
    /// and policy clauses the read follows, except in the body of a
    /// function that sets the option.
    ///
    /// [`ExpressionContext`]: crate::structs::ExpressionContext
    Expression {
        /// The expression assumed.
        expression: &'a Expr,
        /// The outcomes it is assumed to take.
        outcomes: Outcomes,
    },
    /// The deployment whose requests run the expression. A read of a setting
    /// it declares through `current_setting(name[, missing_ok])` with literal
    /// arguments, `NULLIF` of that read and `''`, and either cast to the
    /// setting's declared type, reads what any request the deployment admits
    /// leaves in the setting. A read assumes at most one deployment.
    Deployment(&'a Deployment),
}

#[expect(clippy::expl_impl_clone_on_copy, reason = "derive would require DB: Clone")]
impl<DB: DatabaseLike> Clone for Assumption<'_, DB> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<DB: DatabaseLike> Copy for Assumption<'_, DB> {}

/// Every check of `table` its inheritors share that has checked `rows`, but
/// `except`.
///
/// # Errors
///
/// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
/// hold `table`.
pub(crate) fn holding_checks<'a, DB: DatabaseLike>(
    table: &'a DB::Table,
    database: &'a DB,
    rows: CheckedRows,
    except: Option<&DB::CheckConstraint>,
) -> Result<Vec<&'a DB::CheckConstraint>, LookupError> {
    let mut checks = Vec::new();
    for check in table.check_constraints(database)? {
        if except.is_none_or(|except| !ptr::eq(check, except))
            && !check.no_inherit()
            && rows.checked_by(check, database)?
        {
            checks.push(check);
        }
    }
    Ok(checks)
}

/// The checks of `table` holding on every stored row, each an assumption.
///
/// # Errors
///
/// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
/// hold `table`.
pub(crate) fn stored_check_assumptions<'a, DB: DatabaseLike>(
    table: &'a DB::Table,
    database: &'a DB,
) -> Result<Vec<Assumption<'a, DB>>, LookupError> {
    let checks = holding_checks(table, database, CheckedRows::Stored, None)?;
    Ok(checks.into_iter().map(Assumption::Check).collect())
}

/// Any value of `ty`, or `NULL`, read without raising.
fn any(ty: Option<Type<CatalogType>>) -> Evaluation<CatalogType> {
    Evaluation::new(ty, true, Raises::Never, Values::Unlisted(Unlisted::any()))
}

/// The deployment `assumptions` read an expression under, if any.
///
/// # Errors
///
/// Returns [`LookupError::SeveralDeployments`] when they assume more than
/// one.
fn assumed_deployment<'a, DB: DatabaseLike>(
    assumptions: &[Assumption<'a, DB>],
) -> Result<Option<&'a Deployment>, LookupError> {
    let mut deployments = assumptions.iter().filter_map(|assumption| {
        match *assumption {
            Assumption::Deployment(deployment) => Some(deployment),
            Assumption::Check(_) | Assumption::Expression { .. } => None,
        }
    });
    let first = deployments.next();
    match deployments.count() {
        0 => Ok(first),
        more => Err(LookupError::SeveralDeployments { count: more + 1 }),
    }
}

/// The engine whose semantics an expression is read with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Engine {
    /// PostgreSQL, whose types, casts, overflow and built-ins fold.
    PostgreSql,
    /// SQLite, whose column types constrain no stored value.
    Sqlite,
    /// Any other dialect, read with the semantics every dialect shares.
    Other,
}

impl Engine {
    /// The engine whose semantics `database`'s dialect reads with.
    fn of<DB: DatabaseLike>(database: &DB) -> Self {
        let dialect = database.dialect().sqlparser_dialect();
        if dialect.is::<PostgreSqlDialect>() {
            Self::PostgreSql
        } else if dialect.is::<SQLiteDialect>() {
            Self::Sqlite
        } else {
            Self::Other
        }
    }
}

/// What `expression` evaluates to on the rows of `table`, under the
/// guarantees the column types, `NOT NULL`, the domain checks, the generated
/// columns and the `assumptions` hold, `None` when no row meets them. `own`
/// is the check `expression` belongs to, which resolves its calls under the
/// path it was created with. The read takes its seed from `seeding`, and
/// leaves it there, when neither `expression` nor an assumed expression nests
/// a query, and only what its groups of narrowings nesting none guarantee
/// otherwise.
///
/// # Errors
///
/// Returns [`LookupError::CheckNotOfTable`] when an assumed check is not one
/// of `table`'s, and the lookup errors resolving a column, a call or a check
/// raises.
pub(crate) fn table_evaluation<'a, DB: DatabaseLike>(
    table: &'a DB::Table,
    database: &'a DB,
    expression: &Expr,
    case: IdentifierCase,
    own: Option<&'a DB::CheckConstraint>,
    assumptions: &[Assumption<'a, DB>],
    seeding: Option<Seeding<'_, '_>>,
) -> Result<Option<Evaluation<CatalogType>>, LookupError> {
    for assumption in assumptions {
        if let Assumption::Check(check) = *assumption
            && !table.check_constraints(database)?.any(|held| ptr::eq(held, check))
        {
            return Err(LookupError::CheckNotOfTable {
                check: check.expression(database).to_string(),
                table: table.table_name().into(),
            });
        }
    }
    let mut context = TruthContext::new(database, case, own)?;
    let read = context.read_table(None, table, false)?;
    context.caller = Some(read);
    context.held = Rc::from([read]);
    let assumed = assumptions.iter().filter_map(|assumption| {
        match assumption {
            Assumption::Expression { expression, .. } => Some(*expression),
            Assumption::Check(_) | Assumption::Deployment(_) => None,
        }
    });
    let seeding = seeding.map(|seeding| {
        let whole = core::iter::once(expression)
            .chain(assumed.clone())
            .all(|read| walk(read, &mut nested::NestsQuery).is_continue());
        Seeding { whole, ..seeding }
    });
    context.plan_table(table, core::iter::once(expression).chain(assumed));
    context.evaluation(expression, assumptions, seeding)
}

/// The truth of [`table_evaluation`], taken from `memo` when it keeps it and
/// left there otherwise.
///
/// # Errors
///
/// Returns the errors [`table_evaluation`] returns.
pub(crate) fn table_truth<'a, DB: DatabaseLike>(
    table: &'a DB::Table,
    database: &'a DB,
    expression: &Expr,
    case: IdentifierCase,
    own: Option<&'a DB::CheckConstraint>,
    assumptions: &[Assumption<'a, DB>],
    memo: Option<&TruthMemo<'_>>,
) -> Result<ExpressionTruth, LookupError> {
    let read = |seeding| {
        table_evaluation(table, database, expression, case, own, assumptions, seeding)
            .map(|evaluation| ExpressionTruth::of(evaluation.as_ref()))
    };
    let Some(memo) = memo else {
        return read(None);
    };
    let Some(key) = memo.key(database, table, own, case, assumptions)? else {
        return read(None);
    };
    if let Some(truth) = memo.reads.borrow().get(&key).and_then(|kept| kept.truths.get(expression))
    {
        return Ok(*truth);
    }
    let truth = read(Some(Seeding { memo, key: &key, whole: true }))?;
    memo.reads.borrow_mut().entry(key).or_default().truths.insert(expression.clone(), truth);
    Ok(truth)
}

/// What `expression`, a node of `context`'s root, evaluates to wherever it
/// is evaluated, under the guarantees what its references bind holds and the
/// `assumptions`, nodes of the same root, where each reference of it at an
/// address of the sorted `nulls` reads `NULL`.
///
/// # Errors
///
/// Returns [`LookupError::ExpressionNotInQuery`] for a node of another root,
/// and the lookup errors resolving a reference, a call or a check raises.
pub(crate) fn site_truth<'a, DB: DatabaseLike>(
    context: &ExpressionContext<'_, 'a, DB>,
    expression: &Expr,
    assumptions: &[Assumption<'a, DB>],
    nulls: &[usize],
) -> Result<ExpressionTruth, LookupError> {
    let mut truth = TruthContext::new(context.database(), context.case(), None)?;
    truth.enter_site(context, expression, assumptions)?;
    let nulled: Vec<usize> = truth
        .active
        .iter()
        .flat_map(|root| &root.site.references)
        .filter(|(address, ..)| nulls.binary_search(address).is_ok())
        .filter_map(|&(_, _, named)| named)
        .collect();
    truth.assume_null(&nulled);
    truth.truth(expression, assumptions, None)
}

/// Reads of the conditions of one [`ExpressionContext`] that share their
/// work.
///
/// Each answers what [`ExpressionContext::truth_under`] answers. What a
/// condition names, what the queries it nests return, and what a group of
/// assumptions and checks guarantees are kept from one read to the next, so
/// reading every term of a long `AND` or `OR` under the others costs less
/// than as many separate reads. It grows with the distinct reads made
/// through it.
///
/// # Examples
///
/// ```
/// use sql_traits::prelude::*;
/// use sqlparser::{
///     ast::{Expr, SetExpr, Statement},
///     dialect::PostgreSqlDialect,
///     parser::Parser,
/// };
///
/// let db = ParserDB::parse(&PostgreSqlDialect {}, "CREATE TABLE t (x INT);")?;
/// let sql = "SELECT 1 FROM t WHERE x > 5 AND x > 3";
/// let statement = Parser::parse_sql(&PostgreSqlDialect {}, sql)?.remove(0);
/// let Statement::Query(query) = statement else { unreachable!() };
/// let SetExpr::Select(select) = query.body.as_ref() else { unreachable!() };
/// let Some(Expr::BinaryOp { left, right, .. }) = &select.selection else { unreachable!() };
/// let context = ExpressionContext::new(&query, &db, IdentifierCase::Folded)?;
/// let reader = context.truth_reader();
/// let holds = |expression| Assumption::Expression { expression, outcomes: Outcomes::TRUE };
/// // `x > 5` decides `x > 3`, and not the other way round.
/// assert_eq!(reader.truth_under(right, &[holds(left)])?.outcomes, Outcomes::TRUE);
/// assert_ne!(reader.truth_under(left, &[holds(right)])?.outcomes, Outcomes::TRUE);
/// # Ok::<(), sql_traits::errors::Error>(())
/// ```
pub struct TruthReader<'context, 'query, 'a, DB: DatabaseLike> {
    context: &'context ExpressionContext<'query, 'a, DB>,
    /// The context of the reads made so far, `None` before the first and
    /// after one that failed, which leaves it where it stopped.
    kept: RefCell<Option<TruthContext<'a, DB>>>,
}

impl<'context, 'query, 'a, DB: DatabaseLike> TruthReader<'context, 'query, 'a, DB> {
    /// A reader of the nodes of `context`'s root.
    pub(crate) const fn new(context: &'context ExpressionContext<'query, 'a, DB>) -> Self {
        Self { context, kept: RefCell::new(None) }
    }

    /// What `expression` evaluates to under the `assumptions`, as
    /// [`ExpressionContext::truth_under`] reads it.
    ///
    /// # Errors
    ///
    /// Returns the errors [`ExpressionContext::truth_under`] returns.
    pub fn truth_under(
        &self,
        expression: &Expr,
        assumptions: &[Assumption<'a, DB>],
    ) -> Result<ExpressionTruth, LookupError> {
        let mut truth = match self.kept.take() {
            Some(truth) => truth,
            None => TruthContext::new(self.context.database(), self.context.case(), None)?,
        };
        truth.enter_site(self.context, expression, assumptions)?;
        let answer = truth.truth(expression, assumptions, None)?;
        self.kept.replace(Some(truth));
        Ok(answer)
    }
}

/// The most volatile function `expression`, a node of `context`'s root, may
/// run, its names resolved as [`site_truth`] resolves them and read under the
/// engine's dialect. The queries it nests count with the functions their
/// `FROM` clauses call.
///
/// # Errors
///
/// Returns [`LookupError::ExpressionNotInQuery`] for a node of another root,
/// and the lookup errors resolving a reference, a call, an operator or a
/// cast raises.
pub(crate) fn site_function_volatility<DB: DatabaseLike>(
    context: &ExpressionContext<'_, '_, DB>,
    expression: &Expr,
) -> Result<Volatility, LookupError> {
    if !context.is_node(expression) {
        return Err(LookupError::ExpressionNotInQuery { expression: expression.to_string() });
    }
    let mut truth = TruthContext::new(context.database(), context.case(), None)?;
    truth.enter_whole(context, expression)?;
    let written = truth.function_volatility(expression)?;
    if written == Volatility::Volatile {
        return Ok(written);
    }
    let mut relations = RelationCalls { truth: &mut truth, context, most: written };
    match walk(expression, &mut relations) {
        ControlFlow::Continue(()) => Ok(relations.most),
        ControlFlow::Break(None) => Ok(Volatility::Volatile),
        ControlFlow::Break(Some(error)) => Err(error),
    }
}

/// Visits each `FROM` item of the queries a node nests, keeping the most
/// volatile function one calls, and stops at a `Volatile` one or a lookup
/// error.
struct RelationCalls<'r, 'query, 'a, DB: DatabaseLike> {
    truth: &'r mut TruthContext<'a, DB>,
    context: &'r ExpressionContext<'query, 'a, DB>,
    most: Volatility,
}

impl<DB: DatabaseLike> Visitor for RelationCalls<'_, '_, '_, DB> {
    type Break = Option<LookupError>;

    fn pre_visit_table_factor(&mut self, factor: &TableFactor) -> ControlFlow<Self::Break> {
        let arguments = match factor {
            TableFactor::Table { args: Some(arguments), .. } => arguments.args.as_slice(),
            TableFactor::Function { args, .. } => args.as_slice(),
            _ => return ControlFlow::Continue(()),
        };
        match self.truth.relation_volatility(self.context, factor, arguments) {
            Ok(Volatility::Volatile) => ControlFlow::Break(None),
            Ok(volatility) => {
                self.most = self.most.max(volatility);
                ControlFlow::Continue(())
            }
            Err(error) => ControlFlow::Break(Some(error)),
        }
    }
}

/// What `expression` evaluates to under PostgreSQL's rules with the input
/// parameters of `function` bound to `arguments`, each converted to its
/// parameter's type as a call converts it. Its names, calls and types
/// resolve as the body of `function` resolves them, or as the database does
/// where there is no function.
///
/// # Errors
///
/// Returns the lookup errors resolving a reference, a call or a type raises.
pub(crate) fn bound_truth<'a, 'v, DB: DatabaseLike>(
    database: &'a DB,
    function: Option<&'a DB::Function>,
    arguments: impl IntoIterator<Item = &'v Value>,
    expression: &Expr,
) -> Result<ExpressionTruth, LookupError> {
    let scope = function.map_or(ExpressionScope::Empty, ExpressionScope::FunctionBody);
    let case = database.identifier_case();
    let context = ExpressionContext::for_expression(expression, &scope, database, case)?;
    let mut truth = TruthContext::new(database, case, None)?;
    truth.enter_site(&context, expression, &[])?;
    let dialect = &PostgreSqlDialect {};
    let mut guarantees = truth.guarantees(dialect, &[], None)?;
    let mut passed = Vec::new();
    for argument in arguments {
        let literal = Expr::value(argument.clone());
        passed.push(evaluate(&literal, dialect, &mut truth, &guarantees)?);
    }
    let raises = function
        .map_or(Ok(false), |function| truth.bind_parameters(function, &passed, &mut guarantees))?;
    if guarantees.is_impossible() {
        return Ok(ExpressionTruth::of::<CatalogType>(None));
    }
    truth.current = Some(guarantees.clone());
    let mut read = ExpressionTruth::from(&evaluate(expression, dialect, &mut truth, &guarantees)?);
    if raises && read.raising == Raising::Never {
        read.raising = Raising::Sometimes;
    }
    Ok(read)
}

/// A column reference an operand of [`text_rules_of`] holds, as the caller
/// resolves it: a value of `data_type` under the implicit `collation` the
/// column carries.
pub struct ResolvedReference<'r, DB: DatabaseLike>
where
    DB::DataType: Clone + 'r,
{
    /// The type of the column.
    pub data_type: Cow<'r, DB::DataType>,
    /// The collation the column carries, declared or, for a column a call
    /// defines, the [`DerivedCollation::collation`] of its arguments.
    pub collation: ColumnCollation<'r>,
}

/// The collation [`text_rules_of`] derives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DerivedCollation {
    /// The rules text compares under.
    pub rules: TextRules,
    /// The collation the rules belong to, which carries them into another
    /// [`text_rules_of`] as the collation of a reference.
    pub collation: ColumnCollation<'static>,
}

/// The collation a comparison over `operands` runs under, as PostgreSQL
/// derives it: an explicit `COLLATE` over an implicit collation, an implicit
/// collation over the database default, carried through the calls,
/// operators and `CASE` branches that take their arguments' collation. Two
/// different implicit collations, on which PostgreSQL raises where it
/// compares their text, and a collation the database holds no facts for
/// answer [`Collation::Unknown`].
///
/// `resolve` answers each column reference the operands hold outside the
/// queries nested in them, so an operand may be a tree the caller rewrote. A
/// reference it answers `None` for reads as text under a collation not
/// known, since it may hold text under any. Calls, operators and casts
/// resolve along the database's search path.
///
/// # Errors
///
/// Returns the errors `resolve` returns, and the lookup errors resolving a
/// call, an operator or a cast raises.
pub fn text_rules_of<'r, DB: DatabaseLike, E: From<LookupError>>(
    operands: &[&Expr],
    database: &DB,
    mut resolve: impl FnMut(&Expr) -> Result<Option<ResolvedReference<'r, DB>>, E>,
) -> Result<DerivedCollation, E>
where
    DB::DataType: Clone + 'r,
{
    // One list numbers the collations of every operand, so equal numbers
    // name one collation across them.
    let mut collations = Vec::new();
    let mut settled = None;
    for operand in operands {
        let rules = operand_rules(operand, database, &mut resolve, &mut collations)?;
        settled = Some(settled.map_or(rules, |earlier| {
            TextRules::resolved(earlier, rules).unwrap_or(TextRules::UNKNOWN)
        }));
    }
    let rules = settled.unwrap_or(TextRules::DEFAULT);
    let collation = match rules.collation {
        Collation::Default => ColumnCollation::DatabaseDefault,
        Collation::C => catalog_collation("C"),
        Collation::Named(identity) => {
            usize::try_from(identity)
                .ok()
                .and_then(|position| collations.get(position))
                .cloned()
                .unwrap_or(ColumnCollation::Unknown)
        }
        Collation::Unknown => ColumnCollation::Unknown,
        Collation::Absent => ColumnCollation::Absent,
    };
    Ok(DerivedCollation { rules, collation })
}

/// The rules text values of `operand` compare under, its references
/// answered by `resolve` and its collations numbered in `collations`.
fn operand_rules<'r, DB: DatabaseLike, E: From<LookupError>>(
    operand: &Expr,
    database: &DB,
    resolve: &mut impl FnMut(&Expr) -> Result<Option<ResolvedReference<'r, DB>>, E>,
    collations: &mut Vec<ColumnCollation<'static>>,
) -> Result<TextRules, E>
where
    DB::DataType: Clone + 'r,
{
    let case = database.identifier_case();
    let context =
        ExpressionContext::for_expression(operand, &ExpressionScope::Empty, database, case)?;
    // Calls and operators resolve over the types of their operands, so each
    // reference takes its type before the binding resolves any.
    let mut resolved = Vec::new();
    let mut visitor = TopLevel {
        depth: 0,
        floor: 0,
        each: |node: &Expr| -> Result<(), E> {
            let reference = matches!(
                node,
                Expr::Identifier(_)
                    | Expr::CompoundIdentifier(_)
                    | Expr::Value(ValueWithSpan { value: Value::Placeholder(_), .. })
            );
            if reference {
                let resolution = resolve(node)?;
                let operand_type = match &resolution {
                    Some(resolution) => column_type(database, &resolution.data_type).into_owned(),
                    None => declared_type(database, &DataType::Text).into_owned(),
                };
                context.assume_type(node, operand_type);
                resolved.push((ptr::from_ref(node).addr(), resolution));
            }
            Ok(())
        },
    };
    if let ControlFlow::Break(error) = walk(operand, &mut visitor) {
        return Err(error);
    }
    let mut truth = TruthContext::new(database, case, None)?;
    truth.collations = core::mem::take(collations);
    let mut site = Site::empty();
    truth.bind_site(&context, operand, &mut site)?;
    for (address, resolution) in resolved {
        let bound = site.references.iter().find(|(held, ..)| *held == address);
        let Some(named) = bound.and_then(|(.., named)| *named) else { continue };
        let Some(ResolvedReference { data_type, collation }) = resolution else {
            truth.named[named].evaluation = Evaluation::unknown(Type::Builtin(BuiltinType::Text))
                .with_collation(TextRules::UNKNOWN);
            continue;
        };
        let rules = text_rules(collation, &mut truth.collations);
        let evaluation = truth.engine.values(data_type.as_ref(), database, rules, true)?;
        let value = &mut truth.named[named];
        value.evaluation = evaluation;
        value.type_name = Some(data_type.name(database).into_owned());
    }
    let root = truth.planned_root(&context, operand, site);
    truth.enter_roots(Vec::from([root]));
    let dialect = &PostgreSqlDialect {};
    let guarantees = truth.guarantees(dialect, &[], None)?;
    truth.current = Some(guarantees.clone());
    let rules = evaluate(operand, dialect, &mut truth, &guarantees)?.collation();
    *collations = core::mem::take(&mut truth.collations);
    Ok(rules)
}

/// What `expression` evaluates to over the `VALUE` of `domain`, under the
/// guarantees its base type and the checks of the domains it is defined
/// over, not its own, hold, and the `assumptions`.
///
/// # Errors
///
/// Returns the lookup errors resolving a call or a check raises.
pub(crate) fn domain_truth<'a, DB: DatabaseLike>(
    domain: &'a DB::Domain,
    database: &'a DB,
    expression: &Expr,
    case: IdentifierCase,
    assumptions: &[Assumption<'a, DB>],
) -> Result<ExpressionTruth, LookupError> {
    domain_reading(domain, database, case)?.truth(expression, assumptions, None)
}

/// The most volatile function `expression` may run over the `VALUE` of
/// `domain`, its names read as [`domain_truth`] reads them.
///
/// # Errors
///
/// Returns the lookup errors resolving a call, an operator or a cast raises.
pub(crate) fn domain_function_volatility<'a, DB: DatabaseLike>(
    domain: &'a DB::Domain,
    database: &'a DB,
    expression: &Expr,
    case: IdentifierCase,
) -> Result<Volatility, LookupError> {
    domain_reading(domain, database, case)?.function_volatility(expression)
}

/// A context reading the `VALUE` of `domain`, of its base type and under the
/// checks of the domains it is defined over.
///
/// # Errors
///
/// Returns the lookup errors reading the domain's base type.
fn domain_reading<'a, DB: DatabaseLike>(
    domain: &'a DB::Domain,
    database: &'a DB,
    case: IdentifierCase,
) -> Result<TruthContext<'a, DB>, LookupError> {
    let mut context = TruthContext::new(database, case, None)?;
    let data_type = domain.data_type(database);
    let rules = text_rules(ColumnCollation::Unknown, &mut context.collations);
    let evaluation = context.engine.values(data_type, database, rules, true)?;
    let type_name = Some(data_type.name(database).into_owned());
    let value = context.named(Key::Value, evaluation, type_name, data_type.domain(database));
    context.read_value = Some(value);
    Ok(context)
}

/// How the checks of a domain meet the values they are read over.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Refusal {
    /// Every check admits every value.
    Never,
    /// A check may refuse a value, by taking false or by raising, with the
    /// errors it names.
    Sometimes(Raises),
    /// A check refuses every value, and the checks refuse with the errors
    /// it names.
    Always(Raises),
}

/// How the checks of `domain`, and of the domains it is defined over, meet
/// `value`, a value of its base type. A check casting to a domain among
/// `checking`, whose checks are being read, recurses until PostgreSQL
/// raises, so it may refuse.
///
/// # Errors
///
/// Returns the lookup errors resolving a call a check makes.
pub(crate) fn domain_refusal<'a, DB: DatabaseLike>(
    database: &'a DB,
    case: IdentifierCase,
    domain: &'a DB::Domain,
    value: &Evaluation<CatalogType>,
    checking: &[usize],
) -> Result<Refusal, LookupError> {
    if value.is_impossible() {
        return Ok(Refusal::Never);
    }
    let chain: Vec<usize> =
        domain_chain(database, domain).map(|current| ptr::from_ref(current).addr()).collect();
    if chain.iter().any(|address| checking.contains(address)) {
        return Ok(Refusal::Sometimes(Raises::Any));
    }
    let mut context = checks_reading(database, case, value.clone(), [checking, &chain].concat())?;
    let (mut raises, mut always) = (Raises::Never, false);
    // PostgreSQL meets the checks in an order other than this one, so the
    // errors are those of every check.
    for current in domain_chain(database, domain) {
        for check in current.check_expressions() {
            let evaluation = context.domain_check(current, check)?;
            let outcomes = evaluation.outcomes();
            // A check admits a value it takes true or `NULL` on, and refuses
            // one it takes false on with `23514`.
            always |= !outcomes.truth && !outcomes.null;
            raises |=
                evaluation.raises() | Raises::Only(pg::CHECK_VIOLATION).when(outcomes.falsity);
        }
    }
    Ok(if always {
        Refusal::Always(raises)
    } else if raises.may_raise() {
        Refusal::Sometimes(raises)
    } else {
        Refusal::Never
    })
}

/// Whether the checks of `domain`, and of the domains it is defined over,
/// admit `value`, a value of its base type. `false` where PostgreSQL raises
/// `23514` on it, and `None` where the evaluation cannot tell, or cannot tell
/// which check PostgreSQL meets first. PostgreSQL checks the domains a domain
/// is defined over first.
///
/// # Errors
///
/// Returns the lookup errors resolving a call a check makes.
pub(crate) fn domain_verdict<'a, DB: DatabaseLike>(
    database: &'a DB,
    case: IdentifierCase,
    domain: &'a DB::Domain,
    value: Evaluation<CatalogType>,
) -> Result<Option<bool>, LookupError> {
    let chain: Vec<&DB::Domain> = domain_chain(database, domain).collect();
    let checking = chain.iter().map(|current| ptr::from_ref(*current).addr()).collect();
    let mut context = checks_reading(database, case, value, checking)?;
    for current in chain.into_iter().rev() {
        let mut refused = false;
        for check in current.check_expressions() {
            let evaluation = context.domain_check(current, check)?;
            let outcomes = evaluation.outcomes();
            let admits = !outcomes.falsity && (outcomes.truth || outcomes.null);
            if evaluation.may_raise() || !(admits || outcomes == Outcomes::FALSE) {
                return Ok(None);
            }
            refused |= !admits;
        }
        if refused {
            return Ok(Some(false));
        }
    }
    Ok(Some(true))
}

/// A context reading the checks of the domains at the addresses `checking`
/// over `value`.
///
/// # Errors
///
/// Returns the lookup errors reading the database's types.
fn checks_reading<DB: DatabaseLike>(
    database: &DB,
    case: IdentifierCase,
    value: Evaluation<CatalogType>,
    checking: Vec<usize>,
) -> Result<TruthContext<'_, DB>, LookupError> {
    let mut context = TruthContext::new(database, case, None)?;
    context.checking = checking;
    let named = context.named(Key::Value, value, None, None);
    context.value = Some(named);
    Ok(context)
}

impl<'a, DB: DatabaseLike> TruthContext<'a, DB> {
    /// What `check`, a check of `domain`, evaluates to over the value the
    /// context reads.
    ///
    /// # Errors
    ///
    /// Returns the lookup errors resolving a call `check` makes.
    fn domain_check(
        &mut self,
        domain: &'a DB::Domain,
        check: &Expr,
    ) -> Result<Evaluation<CatalogType>, LookupError> {
        self.source = Source::Domain(domain);
        evaluate(check, &PostgreSqlDialect {}, self, &Guarantees::new())
    }
}

/// `domain` and the domains it is defined over, nearest first.
fn domain_chain<'a, DB: DatabaseLike>(
    database: &'a DB,
    domain: &'a DB::Domain,
) -> impl Iterator<Item = &'a DB::Domain> {
    core::iter::successors(Some(domain), move |&current| {
        current.data_type(database).domain(database)
    })
}

/// Whether a cast to `domain`, or to an array of it, checks the value it
/// converts.
pub(crate) fn domain_checks<DB: DatabaseLike>(database: &DB, domain: &DB::Domain) -> bool {
    domain_chain(database, domain).any(|current| current.check_expressions().next().is_some())
}

/// What the checks of `domain` make of `converted`, the value a cast to
/// `domain` converts to, or a cast to an array of it when `array`. The
/// evaluation lists no element of an array, so a check refusing some value
/// of the base type may refuse one of them, and an empty array passes.
///
/// # Errors
///
/// Returns the lookup errors resolving a call a check makes.
pub(crate) fn domain_checked<'a, DB: DatabaseLike>(
    database: &'a DB,
    case: IdentifierCase,
    domain: &'a DB::Domain,
    array: bool,
    converted: Evaluation<CatalogType>,
    checking: &[usize],
) -> Result<Evaluation<CatalogType>, LookupError> {
    let refusal = if array {
        let element = Engine::of(database).values(
            domain.data_type(database),
            database,
            TextRules::UNKNOWN,
            true,
        )?;
        match domain_refusal(database, case, domain, &element, checking)? {
            Refusal::Never => Refusal::Never,
            Refusal::Sometimes(raises) | Refusal::Always(raises) => Refusal::Sometimes(raises),
        }
    } else {
        domain_refusal(database, case, domain, &converted, checking)?
    };
    Ok(match refusal {
        Refusal::Never => converted,
        Refusal::Sometimes(raises) => {
            let raises = converted.raises() | raises;
            converted.with_raises(raises)
        }
        Refusal::Always(raises) => {
            Evaluation::raising(converted.ty().cloned(), (converted.raises() | raises).sqlstate())
        }
    })
}

impl<'a, DB: DatabaseLike> TruthContext<'a, DB> {
    /// Binds an expression's evaluator context at its catalog occurrence,
    /// refusing each column reference PostgreSQL finds nothing for.
    pub(crate) fn for_semantic(
        context: &ExpressionContext<'_, 'a, DB>,
        expression: &Expr,
    ) -> Result<Self, LookupError> {
        let mut truth = Self::new(context.database(), context.case(), None)?;
        truth.refuses_missing = truth.engine == Engine::PostgreSql;
        truth.enter_whole(context, expression)?;
        truth.source = Source::Site;
        Ok(truth)
    }

    /// Points the context at a read of `expression`, a node of `context`'s
    /// root, binding what it writes at any depth of the queries it nests.
    fn enter_whole(
        &mut self,
        context: &ExpressionContext<'_, 'a, DB>,
        expression: &Expr,
    ) -> Result<(), LookupError> {
        let mut site = Site::empty();
        self.bind_nodes(context, expression, usize::MAX, &mut site)?;
        let root = self.planned_root(context, expression, site);
        self.enter_roots(Vec::from([root]));
        Ok(())
    }

    /// A context over `database` for an expression rewritten while it is
    /// read, as `sqlparser_expr_eval::bare_literals` does.
    ///
    /// # Errors
    ///
    /// Returns the lookup errors reading the database's types.
    pub(crate) fn rewriting(database: &'a DB, case: IdentifierCase) -> Result<Self, LookupError> {
        Ok(Self { rewriting: true, ..Self::new(database, case, None)? })
    }

    /// A read of nothing yet over `database`, comparing names under `case`,
    /// of the expression of `own` when it is set.
    fn new(
        database: &'a DB,
        case: IdentifierCase,
        own: Option<&'a DB::CheckConstraint>,
    ) -> Result<Self, LookupError> {
        Ok(Self {
            database,
            case,
            engine: Engine::of(database),
            dialect: database.dialect().sqlparser_dialect(),
            named: Vec::new(),
            tables: Vec::new(),
            held: Rc::default(),
            site: None,
            roots_bound: BTreeMap::new(),
            active: Vec::new(),
            settled_groups: BTreeMap::new(),
            settled_domains: BTreeMap::new(),
            caller: None,
            caller_scope: None,
            root: 0,
            roots: 0,
            reading: None,
            read_value: None,
            value: None,
            source: Source::Expression,
            own,
            current: None,
            pins: Vec::new(),
            collations: Vec::new(),
            enums: Enums::new(database)?,
            reached: Vec::new(),
            checking: Vec::new(),
            deployment: None,
            nested: Nested::default(),
            stored_bindings: Vec::new(),
            loose_bindings: ExpressionBindings::new(),
            loose_resolved: BTreeSet::new(),
            rewriting: false,
            refuses_missing: false,
            operator_descriptions: BTreeMap::new(),
            cast_descriptions: BTreeMap::new(),
            callees: BTreeMap::new(),
            type_domains: BTreeMap::new(),
        })
    }

    /// The truth of [`Self::evaluation`].
    ///
    /// # Errors
    ///
    /// Returns the errors [`Self::evaluation`] returns.
    fn truth(
        &mut self,
        expression: &Expr,
        assumptions: &[Assumption<'a, DB>],
        seeding: Option<Seeding<'_, '_>>,
    ) -> Result<ExpressionTruth, LookupError> {
        self.evaluation(expression, assumptions, seeding)
            .map(|evaluation| ExpressionTruth::of(evaluation.as_ref()))
    }

    /// What the read expression evaluates to under `assumptions`, read under
    /// the database's dialect, `None` when no row meets the guarantees, its
    /// seed kept in `seeding` when it is set.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::SeveralDeployments`] when `assumptions` assume
    /// more than one deployment, and the lookup errors resolving a
    /// reference, a call or a check raises.
    fn evaluation(
        &mut self,
        expression: &Expr,
        assumptions: &[Assumption<'a, DB>],
        seeding: Option<Seeding<'_, '_>>,
    ) -> Result<Option<Evaluation<CatalogType>>, LookupError> {
        let deployment = assumed_deployment(assumptions)?;
        if self.deployment != deployment {
            self.settled_groups.clear();
            self.settled_domains.clear();
            self.nested.forget_answers();
            self.deployment = deployment;
        }
        let dialect = self.dialect;
        let guarantees = self.guarantees(dialect, assumptions, seeding)?;
        if guarantees.is_impossible() {
            return Ok(None);
        }
        self.read_under(&guarantees)?;
        evaluate(expression, dialect, self, &guarantees).map(Some)
    }

    /// Points the context at the caller's read under `guarantees`, as an
    /// evaluation of the read expression starts.
    fn read_under(
        &mut self,
        guarantees: &Guarantees<usize, CatalogType>,
    ) -> Result<(), LookupError> {
        self.reading = self.caller;
        if let Some(root) = self.active.first() {
            self.site = Some(Rc::clone(&root.site));
        }
        self.source = self.own.map_or_else(|| self.caller_source(), Source::Check);
        self.current = Some(guarantees.clone());
        self.pins = self.carried_pins(&[])?;
        Ok(())
    }

    /// The most volatile function the read expression may run under the
    /// database's dialect, its names read as [`Self::evaluation`] reads them.
    /// Which functions run depends on types alone, so no guarantee is read.
    ///
    /// # Errors
    ///
    /// Returns the lookup errors resolving a reference, a call, an operator
    /// or a cast raises.
    fn function_volatility(&mut self, expression: &Expr) -> Result<Volatility, LookupError> {
        self.value = self.read_value;
        self.read_under(&Guarantees::new())?;
        function_volatility(expression, self.dialect, self)
    }

    /// The most volatile function the call `factor`, a `FROM` item passing
    /// `arguments`, runs to call its function and convert what it passes.
    /// `Volatile` for a call whose function does not resolve.
    ///
    /// # Errors
    ///
    /// Returns the lookup errors resolving the call or a conversion raises.
    fn relation_volatility(
        &mut self,
        context: &ExpressionContext<'_, 'a, DB>,
        factor: &TableFactor,
        arguments: &[FunctionArg],
    ) -> Result<Volatility, LookupError> {
        let call = context.relation_call(factor)?;
        match operations::listed_call(context, Some(arguments), call.as_ref())? {
            Some(Resolution::Function(call)) => {
                let mut most = self
                    .catalog_function(call.function)?
                    .filter(|callee| callee.kind == CalleeKind::Normal)
                    .map_or(Volatility::Volatile, |callee| callee.volatility);
                for conversion in call.arguments.iter().flatten() {
                    most = most.max(coercion_volatility(self, conversion)?);
                }
                Ok(most)
            }
            Some(Resolution::Coercion(conversion)) => coercion_volatility(self, &conversion),
            None => Ok(Volatility::Volatile),
        }
    }

    /// What the domain checks, the generated columns, the checks of the
    /// tables the caller's names read and the `assumptions` guarantee about
    /// the values the read names, under `dialect`. A seed `seeding` holds
    /// stands for them, and one read without naming a value or reading a
    /// table it had not before goes into it.
    fn guarantees(
        &mut self,
        dialect: &dyn EvalDialect<Self>,
        assumptions: &[Assumption<'a, DB>],
        seeding: Option<Seeding<'_, '_>>,
    ) -> Result<Guarantees<usize, CatalogType>, LookupError> {
        let whole = seeding.filter(|seeding| seeding.whole);
        if let Some(seeding) = whole
            && let Some(seed) =
                seeding.memo.reads.borrow().get(seeding.key).and_then(|kept| kept.seed.as_ref())
        {
            self.collations.clone_from(&seed.collations);
            self.value = self.read_value;
            return Ok(seed.guarantees.clone());
        }
        let (named, tables, roots) = (self.named.len(), self.tables.len(), self.roots);
        let guarantees = self.seeded_apart(dialect, assumptions, seeding)?;
        if let Some(seeding) = whole
            && self.named.len() == named
            && self.tables.len() == tables
            && self.roots == roots
        {
            seeding.memo.reads.borrow_mut().entry(seeding.key.clone()).or_default().seed =
                Some(Seed { collations: self.collations.clone(), guarantees: guarantees.clone() });
        }
        Ok(guarantees)
    }

    /// What the domain checks, the generated columns, the checks of the
    /// tables the caller's names read and the `assumptions` guarantee, under
    /// `dialect`.
    ///
    /// Two of them reading no value in common narrow nothing for each other,
    /// so each group sharing values is read under what it guarantees alone,
    /// which `seeding` keeps when it is set and the group nests no query, as
    /// the values a nested query names are numbered apart in each read.
    fn seeded_apart(
        &mut self,
        dialect: &dyn EvalDialect<Self>,
        assumptions: &[Assumption<'a, DB>],
        seeding: Option<Seeding<'_, '_>>,
    ) -> Result<Guarantees<usize, CatalogType>, LookupError> {
        let values: BTreeSet<usize> = if self.active.is_empty() {
            (0..self.named.len()).collect()
        } else {
            self.active.iter().flat_map(|root| root.values.iter().copied()).collect()
        };
        let mut domains = BTreeMap::new();
        for named in values {
            if self.named[named].domain.is_some() {
                domains.insert(named, self.domain_guarantees_of(dialect, named)?);
            }
        }
        self.value = self.read_value;
        let held = Rc::clone(&self.held);
        let narrowings = self.narrowings(&held, assumptions)?;
        let mut members = Vec::with_capacity(narrowings.len());
        for narrowing in &narrowings {
            members.push(Member { narrowing, reads: self.values_of(narrowing)? });
        }
        let mut seeded = Guarantees::new();
        for group in groups(&members) {
            let guarantees = self.group_settled(dialect, &domains, &group, seeding)?;
            for value in group.values() {
                domains.remove(value);
            }
            seeded = seeded.meet(&guarantees);
            if seeded.is_impossible() {
                return Ok(seeded);
            }
        }
        Ok(domains.values().fold(seeded, |seeded, held| seeded.meet(&held.guarantees)))
    }

    /// What `group` and the `domains` of the values it reads guarantee, under
    /// `dialect`.
    ///
    /// The checks and generated columns are the same whatever is assumed
    /// beside them, so an assumed expression is read under what they guarantee
    /// alone when `seeding` is set or at a query site. The memo of `seeding`
    /// keeps that and what the group guarantees, unless reading them named a
    /// value, read a table or met a collation the read had not, and lends
    /// them to the reads numbering their collations alike. The reads of one
    /// query site number everything alike, so this context keeps the groups
    /// of a site.
    fn group_settled(
        &mut self,
        dialect: &dyn EvalDialect<Self>,
        domains: &BTreeMap<usize, DomainSeed>,
        group: &Group<'_, 'a, DB>,
        seeding: Option<Seeding<'_, '_>>,
    ) -> Result<Guarantees<usize, CatalogType>, LookupError> {
        let site = (!self.active.is_empty()).then(|| SiteGroupKey::of(&group.members, domains));
        if let Some(kept) = site.as_ref().and_then(|key| self.settled_groups.get(key)) {
            return Ok(kept.clone());
        }
        let whole = seeding
            .filter(|_| !group.nests())
            .map(|seeding| (seeding.memo, GroupKey::of(seeding.key, &group.members)));
        if let Some((memo, key)) = &whole
            && let Some(kept) = memo.groups.borrow().get(key)
            && self.collations.starts_with(&kept.collations)
        {
            return Ok(kept.guarantees.clone());
        }
        let (named, tables, roots) = (self.named.len(), self.tables.len(), self.roots);
        let collations = self.collations.len();
        let mut guarantees = group
            .values()
            .filter_map(|value| domains.get(value))
            .fold(Guarantees::new(), |guarantees, held| guarantees.meet(&held.guarantees));
        let is_assumed = |member: &Member<'_, 'a, DB>| member.narrowing.is_assumed();
        let apart = (seeding.is_some() || site.is_some()) && group.members.iter().any(is_assumed);
        if apart {
            let stored = group.members.iter().filter(|member| !is_assumed(member)).cloned();
            for stored in groups(&stored.collect::<Vec<_>>()) {
                guarantees =
                    guarantees.meet(&self.group_settled(dialect, domains, &stored, seeding)?);
            }
        }
        let guarantees = self
            .settled(dialect, guarantees, &group.members, |member| !apart || is_assumed(member))?;
        if let Some((memo, key)) = whole
            && self.named.len() == named
            && self.tables.len() == tables
            && self.roots == roots
            && self.collations.len() == collations
        {
            let seed = Seed { collations: self.collations.clone(), guarantees: guarantees.clone() };
            memo.groups.borrow_mut().insert(key, seed);
        }
        if let Some(key) = site {
            self.settled_groups.insert(key, guarantees.clone());
        }
        Ok(guarantees)
    }

    /// `guarantees` narrowed by what the generated columns and the checks of
    /// the table reads `reads` guarantee, under `dialect`.
    fn seeded(
        &mut self,
        dialect: &dyn EvalDialect<Self>,
        guarantees: &Guarantees<usize, CatalogType>,
        reads: &[usize],
    ) -> Result<Guarantees<usize, CatalogType>, LookupError> {
        let narrowings = self.narrowings(reads, &[])?;
        let mut members = Vec::with_capacity(narrowings.len());
        for narrowing in &narrowings {
            members.push(Member { narrowing, reads: self.values_of(narrowing)? });
        }
        let base = self.stored_base(dialect, &members)?;
        let guarantees = guarantees.meet(&base);
        if guarantees.is_impossible() {
            return Ok(guarantees);
        }
        let touched = guarantees.touched_since(&base);
        self.settled(dialect, guarantees, &members, |member| {
            member.reads.shared || !member.reads.values.is_disjoint(&touched)
        })
    }

    /// What `members`, the generated columns and checks of the tables a
    /// nested query or a policy reads, guarantee wherever it is read, kept
    /// for the next read of them.
    fn stored_base(
        &mut self,
        dialect: &dyn EvalDialect<Self>,
        members: &[Member<'_, 'a, DB>],
    ) -> Result<Guarantees<usize, CatalogType>, LookupError> {
        let key = SiteGroupKey::of(members, &BTreeMap::new());
        if let Some(kept) = self.nested.kept_base(&key, &self.held, &self.pins) {
            return Ok(kept.clone());
        }
        // What holds around this read does not hold around the next one.
        let current = self.current.take();
        let base = self.settled(dialect, Guarantees::new(), members, |_| true);
        self.current = current;
        let base = base?;
        self.nested.keep_base(key, Rc::clone(&self.held), self.pins.clone(), base.clone());
        Ok(base)
    }

    /// The generated columns and the checks of the table reads `reads` and
    /// the `assumptions` that hold on every row read.
    fn narrowings(
        &mut self,
        reads: &[usize],
        assumptions: &[Assumption<'a, DB>],
    ) -> Result<Vec<Narrowing<'a, DB>>, LookupError> {
        let database = self.database;
        let mut narrowings = Vec::new();
        for &read in reads {
            if self.tables[read].nulled {
                continue;
            }
            self.reading = Some(read);
            for column in self.tables[read].table.columns(database)? {
                if let Some(expression) = column.generation_expression() {
                    self.source = Source::Generated(column);
                    if self.holds_across_statements(expression, Self::runs_immutable)? {
                        narrowings.push(Narrowing::Generated { read, column, expression });
                    }
                }
            }
        }
        for &read in reads {
            if self.tables[read].nulled {
                continue;
            }
            self.reading = Some(read);
            let table = self.tables[read].table;
            let held = assumptions.iter().filter_map(|assumption| {
                match *assumption {
                    Assumption::Check(check) => Some(check),
                    Assumption::Expression { .. } | Assumption::Deployment(_) => None,
                }
            });
            for check in self.tables[read].checks.clone().into_iter().chain(held) {
                if !table.check_constraints(database)?.any(|own| ptr::eq(own, check)) {
                    continue;
                }
                self.source = Source::Check(check);
                if self.holds_across_statements(
                    check.expression(database),
                    Self::runs_immutable_alike,
                )? {
                    narrowings.push(Narrowing::Implied {
                        reading: Some(read),
                        check: Some(check),
                        expression: check.expression(database),
                        outcomes: Outcomes::NOT_FALSE,
                    });
                }
            }
        }
        self.reading = self.caller;
        self.source = self.caller_source();
        for assumption in assumptions {
            if let Assumption::Expression { expression, outcomes } = *assumption
                && (self.site.is_some() || self.every_call(expression, Self::resolves_alike)?)
            {
                narrowings.push(Narrowing::Implied {
                    reading: self.caller,
                    check: None,
                    expression,
                    outcomes,
                });
            }
        }
        Ok(narrowings)
    }

    /// What `narrowing` reads, its nested queries included.
    fn values_of(&mut self, narrowing: &Narrowing<'a, DB>) -> Result<Reads, LookupError> {
        let mut reads = Reads::default();
        let expression = self.enter_narrowing(narrowing);
        if let Narrowing::Generated { read, column, .. } = *narrowing {
            reads.values.extend(self.column_named(read, column));
        }
        let mut reader = ValueReader { truth: self, reads: &mut reads, depth: 0 };
        walk(expression, &mut reader).break_value().map_or(Ok(reads), Err)
    }

    /// Points the context at where the expression of `narrowing` was
    /// written, and answers the expression.
    fn enter_narrowing(&mut self, narrowing: &Narrowing<'a, DB>) -> &'a Expr {
        match *narrowing {
            Narrowing::Generated { read, column, expression } => {
                self.reading = Some(read);
                self.source = Source::Generated(column);
                expression
            }
            Narrowing::Implied { reading, check, expression, .. } => {
                self.reading = reading;
                if check.is_none()
                    && let Some(root) = self.roots_bound.get(&ptr::from_ref(expression).addr())
                {
                    self.site = Some(Rc::clone(&root.site));
                }
                self.source = check.map_or_else(|| self.caller_source(), Source::Check);
                expression
            }
        }
    }

    /// `guarantees` narrowed by `members`, of which the `unread` ones are read
    /// first and each is read again once another narrows what it reads, for at
    /// most one round more than there are members and named values.
    ///
    /// A check or a generated column may narrow a column only once another
    /// has, and one check relating a chain of columns passes a fact one column
    /// further each round. Two checks each raising the other's bound could go
    /// on for as many rounds as the type has values.
    fn settled(
        &mut self,
        dialect: &dyn EvalDialect<Self>,
        mut guarantees: Guarantees<usize, CatalogType>,
        members: &[Member<'_, 'a, DB>],
        unread: impl Fn(&Member<'_, 'a, DB>) -> bool,
    ) -> Result<Guarantees<usize, CatalogType>, LookupError> {
        let mut pending: Vec<bool> = members.iter().map(unread).collect();
        for _ in 0..=members.len() + self.named.len() {
            if !pending.contains(&true) {
                break;
            }
            for (position, member) in members.iter().enumerate() {
                if !mem::take(&mut pending[position]) {
                    continue;
                }
                let before = guarantees.clone();
                let expression = self.enter_narrowing(member.narrowing);
                match *member.narrowing {
                    Narrowing::Generated { read, column, .. } => {
                        let evaluation = evaluate(expression, dialect, &mut *self, &guarantees)?;
                        let held = self.generated(column, evaluation)?;
                        if let Some(named) = self.column_named(read, column) {
                            guarantees.restrict(Subject::Reference(named), held);
                        }
                    }
                    Narrowing::Implied { outcomes, .. } => {
                        guarantees =
                            implied(expression, outcomes, dialect, &mut *self, &guarantees)?;
                    }
                }
                if guarantees.is_impossible() {
                    return Ok(guarantees);
                }
                if guarantees == before {
                    continue;
                }
                let touched = guarantees.touched_since(&before);
                for (pending, member) in pending.iter_mut().zip(members) {
                    *pending |= member.reads.shared || !member.reads.values.is_disjoint(&touched);
                }
            }
        }
        Ok(guarantees)
    }

    /// What the checks of the domains of every named value guarantee, each
    /// over its value. PostgreSQL leaves a domain value `NULL` without
    /// checking it on an outer join's null-extended side, on grouping-set
    /// rows and from a scalar subquery finding no row, so the checks hold
    /// only where the value is not `NULL`.
    fn domain_guarantees(
        &mut self,
        dialect: &dyn EvalDialect<Self>,
    ) -> Result<Guarantees<usize, CatalogType>, LookupError> {
        self.domain_guarantees_over(dialect, 0..self.named.len())
    }

    /// [`Self::domain_guarantees`] over the named values `values` alone.
    fn domain_guarantees_over(
        &mut self,
        dialect: &dyn EvalDialect<Self>,
        values: impl IntoIterator<Item = usize>,
    ) -> Result<Guarantees<usize, CatalogType>, LookupError> {
        let mut guarantees = Guarantees::new();
        for named in values {
            if self.named[named].domain.is_some() {
                let held = self.domain_guarantees_of(dialect, named)?;
                guarantees = guarantees.meet(&held.guarantees);
            }
        }
        Ok(guarantees)
    }

    /// [`Self::domain_guarantees`] over the named value `named` alone, kept
    /// for the reads its domains' same checks hold in.
    fn domain_guarantees_of(
        &mut self,
        dialect: &dyn EvalDialect<Self>,
        named: usize,
    ) -> Result<DomainSeed, LookupError> {
        let database = self.database;
        self.value = Some(named);
        let mut held = Vec::new();
        let mut domain = self.named[named].domain;
        while let Some(current) = domain {
            self.source = Source::Domain(current);
            for check in current.check_expressions() {
                if self.holds_across_statements(check, Self::runs_immutable_alike)? {
                    held.push((current, check));
                }
            }
            domain = current.data_type(database).domain(database);
        }
        let checks: Vec<usize> =
            held.iter().map(|(_, check)| ptr::from_ref(*check).addr()).collect();
        let key = (named, checks);
        if let Some(guarantees) = self.settled_domains.get(&key) {
            return Ok(DomainSeed { checks: key.1, guarantees: guarantees.clone() });
        }
        let mut checked = Guarantees::new();
        for (current, check) in held {
            self.source = Source::Domain(current);
            checked = implied(check, Outcomes::NOT_FALSE, dialect, self, &checked)?;
        }
        let mut null = Guarantees::new();
        let ty = self.named[named].evaluation.ty().cloned();
        null.restrict(Subject::Reference(named), Evaluation::null(ty));
        let guarantees = checked.join(&null);
        let checks = key.1.clone();
        self.settled_domains.insert(key, guarantees.clone());
        Ok(DomainSeed { checks, guarantees })
    }

    /// Where the caller's expression and assumptions resolve their calls.
    fn caller_source(&self) -> Source<'a, DB> {
        if self.site.is_some() { Source::Site } else { Source::Expression }
    }

    /// The value `key` names, held as `evaluation` before any guarantee
    /// narrows it, of the type named `type_name` and of `domain`.
    fn named(
        &mut self,
        key: Key,
        evaluation: Evaluation<CatalogType>,
        type_name: Option<String>,
        domain: Option<&'a DB::Domain>,
    ) -> usize {
        if let Some(held) = self.named.iter().position(|named| named.key == key) {
            return held;
        }
        self.named.push(NamedValue { key, evaluation, type_name, domain });
        self.named.len() - 1
    }

    /// The read of the stored rows of `table` that `relation` names, with a
    /// value for each of its columns, holding its validated checks when
    /// `checked`.
    fn read_table(
        &mut self,
        relation: Option<Relation>,
        table: &'a DB::Table,
        checked: bool,
    ) -> Result<usize, LookupError> {
        if let Some(read) = self
            .tables
            .iter()
            .position(|read| read.relation == relation && ptr::eq(read.table, table))
        {
            return Ok(read);
        }
        let database = self.database;
        let mut values = Vec::new();
        for column in table.columns(database)? {
            let evaluation = self.engine.column(column, database, &mut self.collations)?;
            let data_type = column.data_type(database);
            let key = Key::Column { relation, column: ptr::from_ref(column).addr() };
            let type_name = Some(data_type.name(database).into_owned());
            values.push(self.named(key, evaluation, type_name, data_type.domain(database)));
        }
        let checks = if checked {
            holding_checks(table, database, CheckedRows::Stored, None)?
        } else {
            Vec::new()
        };
        self.tables.push(TableRead {
            relation,
            table,
            scope: None,
            values,
            checks,
            references: Vec::new(),
            nulled: false,
        });
        Ok(self.tables.len() - 1)
    }

    /// The value of `column` in the read `read`.
    fn column_named(&self, read: usize, column: &DB::Column) -> Option<usize> {
        let key = Key::Column {
            relation: self.tables[read].relation,
            column: ptr::from_ref(column).addr(),
        };
        self.named.iter().position(|named| named.key == key)
    }

    /// Reads each of the values `nulled` as `NULL` whatever its column
    /// declares, and marks the table reads holding one
    /// [`TableRead::nulled`].
    fn assume_null(&mut self, nulled: &[usize]) {
        for &named in nulled {
            let value = &mut self.named[named];
            let read = core::mem::replace(&mut value.evaluation, Evaluation::impossible(None));
            value.evaluation =
                read.with_null(true).with_raises(Raises::Never).with_values(Values::none());
            let Key::Column { relation, .. } = value.key else { continue };
            for read in &mut self.tables {
                read.nulled |= read.relation == relation;
            }
        }
    }

    /// Points the context at the read of `expression` under `assumptions`,
    /// nodes of `context`'s root, binding those no earlier read bound.
    fn enter_site(
        &mut self,
        context: &ExpressionContext<'_, 'a, DB>,
        expression: &Expr,
        assumptions: &[Assumption<'_, DB>],
    ) -> Result<(), LookupError> {
        let assumed = assumptions.iter().filter_map(|assumption| {
            match assumption {
                Assumption::Expression { expression, .. } => Some(*expression),
                Assumption::Check(_) | Assumption::Deployment(_) => None,
            }
        });
        let mut roots = Vec::with_capacity(assumptions.len() + 1);
        for root in core::iter::once(expression).chain(assumed) {
            let address = ptr::from_ref(root).addr();
            let bound = if let Some(bound) = self.roots_bound.get(&address) {
                Rc::clone(bound)
            } else {
                let mut site = Site::empty();
                self.bind_site(context, root, &mut site)?;
                self.planned_root(context, root, site)
            };
            roots.push(bound);
        }
        self.enter_roots(roots);
        Ok(())
    }

    /// Points the context at a read of the first of `roots` under the
    /// others, dropping what an earlier read left of its own.
    fn enter_roots(&mut self, roots: Vec<Rc<BoundRoot<'a, DB>>>) {
        let held: BTreeSet<usize> =
            roots.iter().flat_map(|root| root.reads.iter().copied()).collect();
        self.held = held.into_iter().collect();
        self.site = roots.first().map(|root| Rc::clone(&root.site));
        self.active = roots;
        self.reading = None;
        self.value = None;
        self.current = None;
        self.pins.clear();
    }

    /// Plans the queries `root`, a node of `context`'s root whose names
    /// `site` binds, nests, and keeps what it reads.
    fn planned_root(
        &mut self,
        context: &ExpressionContext<'_, 'a, DB>,
        root: &Expr,
        site: Site<'a, DB>,
    ) -> Rc<BoundRoot<'a, DB>> {
        self.plan(context, root);
        let reads = self.reads_named(&site);
        let mut values: BTreeSet<usize> = site.values().collect();
        values.extend(reads.iter().flat_map(|&read| &self.tables[read].values));
        self.planned_values(root, &mut values);
        let bound = Rc::new(BoundRoot { site: Rc::new(site), reads, values });
        self.roots_bound.insert(ptr::from_ref(root).addr(), Rc::clone(&bound));
        bound
    }

    /// The table reads holding a value `site` names, in the order they were
    /// made.
    fn reads_named(&self, site: &Site<'a, DB>) -> Vec<usize> {
        let mut reads = BTreeSet::new();
        for named in site.values() {
            reads.extend(self.tables.iter().position(|read| read.values.contains(&named)));
        }
        reads.into_iter().collect()
    }

    /// Binds into `site` the references and calls `expression`, a node of
    /// `context`'s root, writes outside the queries it holds, which the
    /// evaluator reads.
    fn bind_site(
        &mut self,
        context: &ExpressionContext<'_, 'a, DB>,
        expression: &Expr,
        site: &mut Site<'a, DB>,
    ) -> Result<(), LookupError> {
        if !context.is_node(expression) {
            return Err(LookupError::ExpressionNotInQuery { expression: expression.to_string() });
        }
        self.bind_nodes(context, expression, 0, site)
    }

    /// Binds into `site` the references and calls `root` writes as deep as
    /// `depth` queries in it, and no deeper. `root` is `context`'s root.
    fn bind_nodes<N: Walk + ?Sized>(
        &mut self,
        context: &ExpressionContext<'_, 'a, DB>,
        root: &N,
        depth: usize,
        site: &mut Site<'a, DB>,
    ) -> Result<(), LookupError> {
        let mut visitor = TopLevel {
            depth: 0,
            floor: depth,
            each: |node: &Expr| -> Result<(), LookupError> {
                let mut operations = operations::ExpressionOperations::resolve(context, node)?;
                if self.refuses_missing {
                    operations.missing_column = missing_column(context, node)?;
                }
                let missing = operations.missing_column.is_some();
                site.operations.insert(node, operations);
                let named = match node {
                    _ if missing => None,
                    Expr::Function(call) => {
                        let functions = Self::site_call(context, node)?;
                        site.calls.push((ptr::from_ref(call).addr(), call.clone(), functions));
                        return Ok(());
                    }
                    Expr::Value(ValueWithSpan {
                        value: Value::Placeholder(placeholder), ..
                    }) => Some(self.site_placeholder(context, node, placeholder)?),
                    Expr::Identifier(ident) => {
                        self.site_named(context, node, core::slice::from_ref(ident))?
                    }
                    Expr::CompoundIdentifier(parts) => self.site_named(context, node, parts)?,
                    _ => return Ok(()),
                };
                site.references.push((ptr::from_ref(node).addr(), node.clone(), named));
                Ok(())
            },
        };
        match walk(root, &mut visitor) {
            ControlFlow::Break(error) => Err(error),
            ControlFlow::Continue(()) => Ok(()),
        }
    }

    /// The functions the call `node` runs, as `context` selects them.
    fn site_call(
        context: &ExpressionContext<'_, 'a, DB>,
        node: &Expr,
    ) -> Result<Vec<&'a DB::Function>, LookupError> {
        let Some(application) = context.call(node)? else { return Ok(Vec::new()) };
        Ok(match application.resolution() {
            CallResolution::Selected(selected) => alloc::vec![selected.function()],
            CallResolution::Ambiguous(functions) => functions.clone(),
            // No known function leaves the call unknown to the evaluator,
            // which a call whose path is unknown, a cast and a call
            // PostgreSQL refuses all are.
            CallResolution::Undetermined(_)
            | CallResolution::Cast(_)
            | CallResolution::NotFound
            | CallResolution::UnboundPolymorphic(_)
            | CallResolution::Sqlite(_) => Vec::new(),
        })
    }

    /// The value the placeholder `node`, spelled `placeholder`, reads where
    /// `context` resolves it.
    fn site_placeholder(
        &mut self,
        context: &ExpressionContext<'_, 'a, DB>,
        node: &Expr,
        placeholder: &str,
    ) -> Result<usize, LookupError> {
        if let Some(variable) = context.positional_variable(placeholder) {
            return self.variable(context, node, &variable, Vec::new());
        }
        let key = match context.positional_parameter(placeholder) {
            Some((function, ordinal)) => {
                Key::Parameter { function: ptr::from_ref(function).addr(), ordinal }
            }
            None => Key::Placeholder(placeholder.into()),
        };
        let evaluation = self.engine.operand(&context.type_of(node)?, self.database)?;
        Ok(self.named(key, evaluation, None, None))
    }

    /// The value the reference `node`, spelled `parts`, reads where `context`
    /// resolves it, `None` for a node the evaluator reads no value of.
    fn site_named(
        &mut self,
        context: &ExpressionContext<'_, 'a, DB>,
        node: &Expr,
        parts: &[Ident],
    ) -> Result<Option<usize>, LookupError> {
        let (database, root) = (self.database, self.root);
        let rule = context.rule(node);
        let unbound = || Key::Name { root, rule, parts: stored_parts(parts) };
        let Some((definition, binding)) = context.reference(node)? else {
            if let Some(value) = context.domain_value(node) {
                let evaluation = self.engine.operand(&value, database)?;
                return Ok(Some(self.named(Key::Value, evaluation, None, None)));
            }
            let mut evaluation =
                Evaluation::new(None, true, Raises::Never, Values::Unlisted(Unlisted::any()));
            if self.refuses_missing
                && matches!(context.unheld_name(node, parts), Some(UnheldName::Routine))
            {
                evaluation = evaluation.with_parsing(Parsing::unmodelled());
            }
            return Ok(Some(self.named(unbound(), evaluation, None, None)));
        };
        let relation = context.relation_at(binding.reached(), binding.origin(), node);
        let built = rule.is_some_and(|rule| {
            context.reads_built_rows(rule, relation.map(|slot| slot.scope), node)
        });
        let relation = relation.map(|slot| Relation { root, slot });
        let output = || {
            let key = match (relation, binding.origin()) {
                (
                    Some(relation),
                    ColumnOrigin::Entry { ordinal, .. } | ColumnOrigin::Merged { ordinal, .. },
                ) => Key::Output { relation, ordinal },
                (None, ColumnOrigin::Merged { join, ordinal }) => Key::Merged { join, ordinal },
                _ => unbound(),
            };
            if built { Key::Built(Box::new(key)) } else { key }
        };
        let key = match definition {
            ColumnDefinition::Base { table, column, database: catalog } => {
                // A query the caller's expression nests reads the caller's
                // row through the scope the expression's context reaches.
                if let (Some(caller), Some(relation)) = (self.caller, relation)
                    && !built
                    && self.caller_scope == Some((root, relation.slot.scope))
                    && ptr::eq(table, self.tables[caller].table)
                {
                    return Ok(self.column_named(caller, column));
                }
                let held =
                    if ptr::eq(catalog, database) { self.held(table, column)? } else { None };
                if let Some((table, column)) = held
                    && !built
                    && let Some(relation) = relation.filter(|relation| {
                        relation.slot.relation.table
                            && relation.slot.relation.constrained
                            && !relation.slot.relation.null_extended
                    })
                {
                    let read = self.read_table(Some(relation), table, true)?;
                    return Ok(self.column_named(read, column));
                }
                let key = match relation {
                    Some(relation) if relation.slot.relation.table => {
                        let key = Key::Column {
                            relation: Some(relation),
                            column: ptr::from_ref(column).addr(),
                        };
                        if built { Key::Built(Box::new(key)) } else { key }
                    }
                    _ => output(),
                };
                // A row an outer join, a grouping set or the statement
                // builds, or one read through another relation, may be
                // `NULL` in the column and break the table's constraints.
                let evaluation =
                    self.engine.column(column, catalog, &mut self.collations)?.with_null(true);
                let type_name = Some(column.data_type(catalog).name(catalog).into_owned());
                let domain =
                    held.and_then(|(_, column)| column.data_type(database).domain(database));
                return Ok(Some(self.named(key, evaluation, type_name, domain)));
            }
            ColumnDefinition::Parameter { function, ordinal } => {
                Key::Parameter { function: ptr::from_ref(function).addr(), ordinal }
            }
            ColumnDefinition::Variable(variable) => {
                return self.variable(context, node, &variable, Vec::new()).map(Some);
            }
            ColumnDefinition::VariableField(variable) => {
                return self.variable(context, node, &variable, stored_parts(parts)).map(Some);
            }
            _ => output(),
        };
        let evaluation = self.engine.operand(&context.type_of(node)?, database)?;
        Ok(Some(self.named(key, evaluation, None, None)))
    }

    /// The value of `variable`, or of the field `fields` name when there are
    /// any, which `node` reads.
    fn variable(
        &mut self,
        context: &ExpressionContext<'_, 'a, DB>,
        node: &Expr,
        variable: &PlPgSqlVariable<'_>,
        fields: Vec<String>,
    ) -> Result<usize, LookupError> {
        let never_null = fields.is_empty()
            && matches!(
                variable.kind(),
                VariableKind::Declared { not_null: true, .. }
                    | VariableKind::LoopIndex
                    | VariableKind::Found
            );
        let evaluation =
            self.engine.operand(&context.type_of(node)?, self.database)?.with_null(!never_null);
        Ok(self.named(Key::Variable { id: variable.id(), fields }, evaluation, None, None))
    }

    /// `table` and its `column` as the database holds them, `None` for a
    /// table it does not hold.
    fn held(
        &self,
        table: &DB::Table,
        column: &DB::Column,
    ) -> Result<Option<HeldColumn<'a, DB>>, LookupError> {
        let database = self.database;
        let Some(table) = database.tables().find(|held| ptr::eq(*held, table)) else {
            return Ok(None);
        };
        let column = table.columns(database)?.find(|held| ptr::eq(*held, column));
        Ok(column.map(|column| (table, column)))
    }

    /// The value `expression` reads, `None` for a node that is no reference
    /// or one naming nothing in reach.
    fn named_by(&mut self, expression: &Expr) -> Result<Option<usize>, LookupError> {
        if let (Some(named), Expr::Identifier(name)) = (self.value, expression)
            && name.quote_style.is_none()
            && name.value.eq_ignore_ascii_case("value")
        {
            return Ok(Some(named));
        }
        if let Some(read) = self.reading {
            if !matches!(expression, Expr::Identifier(_) | Expr::CompoundIdentifier(_)) {
                return Ok(None);
            }
            let held =
                self.tables[read].references.iter().position(|(written, ..)| written == expression);
            let held = if let Some(held) = held {
                held
            } else {
                let (database, case) = (self.database, self.case);
                let table = self.tables[read].table;
                let scope = self.tables[read]
                    .scope
                    .get_or_insert_with(|| ColumnScope::for_table(table, database, case));
                let column = match scope.resolve_column_definition(expression)? {
                    Some(ColumnDefinition::Base { column, .. }) => {
                        Some(ptr::from_ref(column).addr())
                    }
                    _ => None,
                };
                self.tables[read].references.push((expression.clone(), column, None));
                self.tables[read].references.len() - 1
            };
            let column = match self.tables[read].references[held] {
                (_, _, Some(named)) => return Ok(Some(named)),
                (_, None, None) => return Ok(None),
                (_, Some(column), None) => column,
            };
            let key = Key::Column { relation: self.tables[read].relation, column };
            let named = self.named.iter().position(|named| named.key == key);
            self.tables[read].references[held].2 = named;
            return Ok(named);
        }
        Ok(self.site.as_ref().and_then(|site| site.named(expression)))
    }
}

/// A column of a table the database holds, with the table.
type HeldColumn<'a, DB> = (&'a <DB as DatabaseLike>::Table, &'a <DB as DatabaseLike>::Column);

/// An expression narrowing what holds of the values it reads.
enum Narrowing<'a, DB: DatabaseLike> {
    /// The generation expression of `column`, computed on every row the
    /// table read `read` reads.
    Generated { read: usize, column: &'a DB::Column, expression: &'a Expr },
    /// An expression taking one of `outcomes`, over the rows the table read
    /// `reading` reads or the caller's names. `check` is the check it
    /// belongs to, `None` for an assumption.
    Implied {
        reading: Option<usize>,
        check: Option<&'a DB::CheckConstraint>,
        expression: &'a Expr,
        outcomes: Outcomes,
    },
}

impl<DB: DatabaseLike> Narrowing<'_, DB> {
    /// Whether the caller assumes it, no table holding it.
    const fn is_assumed(&self) -> bool {
        matches!(self, Self::Implied { check: None, .. })
    }
}

/// What a narrowing reads.
#[derive(Default, Clone)]
struct Reads {
    values: BTreeSet<usize>,
    /// Whether it nests a query or writes a call reading no value.
    shared: bool,
    /// Whether it nests a query.
    nests: bool,
}

/// A narrowing with what it reads.
struct Member<'n, 'a, DB: DatabaseLike> {
    narrowing: &'n Narrowing<'a, DB>,
    reads: Reads,
}

impl<DB: DatabaseLike> Clone for Member<'_, '_, DB> {
    fn clone(&self) -> Self {
        Self { narrowing: self.narrowing, reads: self.reads.clone() }
    }
}

/// Narrowings that may narrow a value for each other, in the order given.
struct Group<'n, 'a, DB: DatabaseLike> {
    members: Vec<Member<'n, 'a, DB>>,
}

impl<DB: DatabaseLike> Group<'_, '_, DB> {
    /// Each value a member reads, once.
    fn values(&self) -> impl Iterator<Item = &usize> {
        let values: BTreeSet<_> =
            self.members.iter().flat_map(|member| &member.reads.values).collect();
        values.into_iter()
    }

    /// Whether a member nests a query.
    fn nests(&self) -> bool {
        self.members.iter().any(|member| member.reads.nests)
    }
}

/// The `members` in groups, no two of which read a value in common.
///
/// A nested query reads the settings any other expression holds, and equal
/// calls reading no value answer alike, so those expressions share one group.
fn groups<'n, 'a, DB: DatabaseLike>(members: &[Member<'n, 'a, DB>]) -> Vec<Group<'n, 'a, DB>> {
    let mut groups: Vec<(Reads, Vec<usize>)> = Vec::new();
    for (position, member) in members.iter().enumerate() {
        let mut reads = member.reads.clone();
        let mut positions = vec![position];
        groups.retain_mut(|(held, others)| {
            let apart = held.values.is_disjoint(&reads.values) && !(held.shared && reads.shared);
            if !apart {
                reads.values.append(&mut held.values);
                reads.shared |= held.shared;
                positions.append(others);
            }
            apart
        });
        positions.sort_unstable();
        groups.push((reads, positions));
    }
    groups
        .into_iter()
        .map(|(_, positions)| {
            Group { members: positions.iter().map(|&position| members[position].clone()).collect() }
        })
        .collect()
}

/// Collects what an expression reads.
struct ValueReader<'r, 'a, DB: DatabaseLike> {
    truth: &'r mut TruthContext<'a, DB>,
    reads: &'r mut Reads,
    /// How many queries the walk is in.
    depth: usize,
}

impl<DB: DatabaseLike> Visitor for ValueReader<'_, '_, DB> {
    type Break = LookupError;

    fn pre_visit_query(&mut self, query: &Query) -> ControlFlow<LookupError> {
        self.depth += 1;
        self.reads.shared = true;
        self.reads.nests = true;
        self.reads.values.extend(self.truth.query_values(query));
        ControlFlow::Continue(())
    }

    fn post_visit_query(&mut self, _query: &Query) -> ControlFlow<LookupError> {
        self.depth -= 1;
        ControlFlow::Continue(())
    }

    fn pre_visit_expr(&mut self, expression: &Expr) -> ControlFlow<LookupError> {
        if self.depth > 0 {
            return ControlFlow::Continue(());
        }
        self.reads.shared |= matches!(expression, Expr::Function(_)) && reads_no_name(expression);
        self.truth.named_by(expression).map_or_else(ControlFlow::Break, |named| {
            self.reads.values.extend(named);
            ControlFlow::Continue(())
        })
    }
}

/// Whether `expression` writes no name and no placeholder.
fn reads_no_name(expression: &Expr) -> bool {
    walk_expressions(expression, |node| {
        match node {
            Expr::Identifier(_)
            | Expr::CompoundIdentifier(_)
            | Expr::Value(ValueWithSpan { value: Value::Placeholder(_), .. }) => {
                ControlFlow::Break(())
            }
            _ => ControlFlow::Continue(()),
        }
    })
    .is_continue()
}

/// Hands `each` every expression a node holds outside the queries nested
/// deeper than `floor` in it, the nodes the evaluator reads, until `each`
/// fails.
struct TopLevel<F> {
    depth: usize,
    floor: usize,
    each: F,
}

impl<E, F: FnMut(&Expr) -> Result<(), E>> Visitor for TopLevel<F> {
    type Break = E;

    fn pre_visit_query(&mut self, _query: &Query) -> ControlFlow<Self::Break> {
        self.depth += 1;
        ControlFlow::Continue(())
    }

    fn post_visit_query(&mut self, _query: &Query) -> ControlFlow<Self::Break> {
        self.depth -= 1;
        ControlFlow::Continue(())
    }

    fn pre_visit_expr(&mut self, expression: &Expr) -> ControlFlow<Self::Break> {
        if self.depth > self.floor {
            return ControlFlow::Continue(());
        }
        match (self.each)(expression) {
            Ok(()) => ControlFlow::Continue(()),
            Err(error) => ControlFlow::Break(error),
        }
    }
}

/// A relation of one of the contexts the read binds names in, by the number
/// of the context and the relation's slot in it, since the slots of two
/// contexts count from the same start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Relation {
    /// The number of the context, zero for the caller's.
    root: usize,
    /// The relation within the context.
    slot: RelationSlot,
}

/// What a value the read names stands for, which tells two references of one
/// value from references of two.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Key {
    /// A column of the rows of a stored table the relation `relation` reads,
    /// `None` for the table a table read reads.
    Column {
        /// The relation reading the table.
        relation: Option<Relation>,
        /// The address of the column.
        column: usize,
    },
    /// Output column `ordinal` of a relation other than a stored table.
    Output {
        /// The relation.
        relation: Relation,
        /// The position of the column among the relation's.
        ordinal: usize,
    },
    /// Column `ordinal` of the columns the join `join` merged.
    Merged {
        /// The join.
        join: JoinSite,
        /// The position of the column among those the join merged.
        ordinal: usize,
    },
    /// Input parameter `ordinal` of the function at address `function`.
    Parameter {
        /// The address of the function.
        function: usize,
        /// The position of the parameter among the inputs.
        ordinal: usize,
    },
    /// The PL/pgSQL variable `id`, or the field of it `fields` names.
    Variable {
        /// The variable's id.
        id: usize,
        /// The parts naming the field, empty for the variable itself.
        fields: Vec<String>,
    },
    /// A positional parameter of a function body.
    Placeholder(String),
    /// The value a domain constraint checks.
    Value,
    /// A name nothing in reach binds, as stored, where `rule` resolves it in
    /// the context numbered `root`.
    Name {
        /// The number of the context the name sits in.
        root: usize,
        /// The rule resolving references where the name sits.
        rule: Option<SiteRule>,
        /// The parts of the name, as stored.
        parts: Vec<String>,
    },
    /// What the key names, on rows the query builds, which grouping sets
    /// and a `RETURNING` list read.
    Built(Box<Key>),
}

/// A value the read names, and what holds of it before any guarantee.
struct NamedValue<'a, DB: DatabaseLike> {
    key: Key,
    /// What the value holds before any guarantee narrows it.
    evaluation: Evaluation<CatalogType>,
    /// The name of its declared type, which selects among the overloads of a
    /// call a check writes over it.
    type_name: Option<String>,
    /// The domain the value belongs to, whose checks and those of the
    /// domains it is defined over hold on it.
    domain: Option<&'a DB::Domain>,
}

/// The stored rows of a table one relation reads.
struct TableRead<'a, DB: DatabaseLike> {
    /// The relation reading the table, `None` for a table read.
    relation: Option<Relation>,
    table: &'a DB::Table,
    /// The table's column scope, built on the first column reference.
    scope: Option<ColumnScope<'a, 'a, DB>>,
    /// Each column reference resolved against the table, with the column it
    /// names when a base column, and the value reading it once one does.
    references: Vec<(Expr, Option<usize>, Option<usize>)>,
    /// The checks every row of the table holds.
    checks: Vec<&'a DB::CheckConstraint>,
    /// The value of each column of the table.
    values: Vec<usize>,
    /// Whether the caller assumes a value of the read `NULL`, which leaves
    /// its checks and generated columns unread, as on a row an outer join
    /// extends with nulls.
    nulled: bool,
}

/// The error PostgreSQL refuses `node` with where it is a column reference
/// `context` reaches nothing for, `None` for any other node.
fn missing_column<DB: DatabaseLike>(
    context: &ExpressionContext<'_, '_, DB>,
    node: &Expr,
) -> Result<Option<PostgresError>, LookupError> {
    let parts = match node {
        Expr::Identifier(name) => core::slice::from_ref(name),
        Expr::CompoundIdentifier(parts) => parts.as_slice(),
        _ => return Ok(None),
    };
    if context.reference(node)?.is_some() || context.domain_value(node).is_some() {
        return Ok(None);
    }
    Ok(match context.unheld_name(node, parts) {
        Some(UnheldName::Missing(reference)) => Some(reference.postgres_error()),
        _ => None,
    })
}

/// The references and calls of a query site, bound before the read, each
/// by its address and with a copy matching the copies the evaluator reads
/// of some forms.
struct Site<'a, DB: DatabaseLike> {
    references: Vec<(usize, Expr, Option<usize>)>,
    calls: Vec<(usize, Function, Vec<&'a DB::Function>)>,
    operations: ExpressionBindings<'a, DB>,
}

impl<'a, DB: DatabaseLike> Site<'a, DB> {
    /// A site binding nothing.
    fn empty() -> Self {
        Self { references: Vec::new(), calls: Vec::new(), operations: ExpressionBindings::new() }
    }

    /// The values its references read.
    fn values(&self) -> impl Iterator<Item = usize> {
        self.references.iter().filter_map(|&(.., named)| named)
    }

    /// The value the reference `expression` reads, or that every reference
    /// equal to the copy `expression` is reads.
    fn named(&self, expression: &Expr) -> Option<usize> {
        let address = ptr::from_ref(expression).addr();
        if let Some((.., named)) = self.references.iter().find(|(held, ..)| *held == address) {
            return *named;
        }
        let mut equal = self
            .references
            .iter()
            .filter(|(_, written, _)| written == expression)
            .map(|(.., named)| *named);
        let first = equal.next()??;
        equal.all(|named| named == Some(first)).then_some(first)
    }

    /// The functions the call `call` runs, or that every call equal to the
    /// copy `call` runs, `None` for a call the site does not write.
    fn call(&self, call: &Function) -> Option<Vec<&'a DB::Function>> {
        let address = ptr::from_ref(call).addr();
        if let Some((.., functions)) = self.calls.iter().find(|(held, ..)| *held == address) {
            return Some(functions.clone());
        }
        let mut equal =
            self.calls.iter().filter(|(_, written, _)| written == call).map(|(.., run)| run);
        let first = equal.next()?;
        let alike = equal.all(|run| {
            run.len() == first.len()
                && run.iter().all(|function| first.iter().any(|held| ptr::eq(*function, *held)))
        });
        Some(if alike { first.clone() } else { Vec::new() })
    }
}

/// A node of a query site read as a whole, with what it binds.
struct BoundRoot<'a, DB: DatabaseLike> {
    /// The references and calls it writes outside the queries it nests.
    site: Rc<Site<'a, DB>>,
    /// The table reads those references name, whose checks hold wherever
    /// the node is evaluated.
    reads: Vec<usize>,
    /// The values it and the queries it nests name, with every column of the
    /// tables they read.
    values: BTreeSet<usize>,
}

/// What the domain of one value guarantees.
struct DomainSeed {
    /// The addresses of the checks it comes from.
    checks: Vec<usize>,
    guarantees: Guarantees<usize, CatalogType>,
}

/// What the guarantees of a group of narrowings at a query site depend on.
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
struct SiteGroupKey {
    /// For each narrowing in order, the table read it reads, the address of
    /// its column, check or assumed expression, and the outcomes it takes.
    members: Vec<(Option<usize>, usize, Option<[bool; 3]>)>,
    /// The addresses of the domain checks holding on the values they read.
    domains: Vec<usize>,
}

impl SiteGroupKey {
    /// The key of `members`, whose values hold the `domains`.
    fn of<DB: DatabaseLike>(
        members: &[Member<'_, '_, DB>],
        domains: &BTreeMap<usize, DomainSeed>,
    ) -> Self {
        let values: BTreeSet<_> = members.iter().flat_map(|member| &member.reads.values).collect();
        let domains = values
            .into_iter()
            .filter_map(|value| domains.get(value))
            .flat_map(|seed| seed.checks.iter().copied())
            .collect();
        let members = members
            .iter()
            .map(|member| {
                match *member.narrowing {
                    Narrowing::Generated { read, column, .. } => {
                        (Some(read), ptr::from_ref(column).addr(), None)
                    }
                    Narrowing::Implied { reading, check, expression, outcomes } => {
                        let address = check.map_or_else(
                            || ptr::from_ref(expression).addr(),
                            |check| ptr::from_ref(check).addr(),
                        );
                        let outcomes = [outcomes.truth, outcomes.falsity, outcomes.null];
                        (reading, address, Some(outcomes))
                    }
                }
            })
            .collect();
        Self { members, domains }
    }
}

/// Where the expression the evaluator reads was written, which decides the
/// search path its calls resolve under.
enum Source<'a, DB: DatabaseLike> {
    /// The caller's expression, resolved under the database's path.
    Expression,
    /// The caller's expression at a query site, resolved as the site's
    /// context selects its calls.
    Site,
    /// A check of the table, resolved under the path it was created with.
    Check(&'a DB::CheckConstraint),
    /// A check of a domain, resolved under the path the domain was created
    /// with.
    Domain(&'a DB::Domain),
    /// The generation expression of a column, resolved under the path the
    /// column was created with.
    Generated(&'a DB::Column),
}

impl<DB: DatabaseLike> Source<'_, DB> {
    /// The address of the check, domain or column, zero for the caller's
    /// expression.
    fn address(&self) -> usize {
        match self {
            Source::Expression | Source::Site => 0,
            Source::Check(check) => ptr::from_ref(*check).addr(),
            Source::Domain(domain) => ptr::from_ref(*domain).addr(),
            Source::Generated(column) => ptr::from_ref(*column).addr(),
        }
    }
}

/// The functions a call resolved to, by the address of where it was written
/// and of the value `VALUE` stood for.
struct Reached<'a, F> {
    source: usize,
    value: Option<usize>,
    call: Function,
    functions: Vec<&'a F>,
}

/// The values a read names and the database's functions, as the evaluator
/// asks for them.
pub(crate) struct TruthContext<'a, DB: DatabaseLike> {
    database: &'a DB,
    case: IdentifierCase,
    engine: Engine,
    /// The database's dialect, which every read under it evaluates with.
    dialect: &'a dyn ParserDialect<DB>,
    /// The values met so far.
    named: Vec<NamedValue<'a, DB>>,
    /// The stored rows the read reads.
    tables: Vec<TableRead<'a, DB>>,
    /// The `tables` whose checks hold wherever the expression being read is
    /// evaluated, those its caller's names and the queries around it read.
    held: Rc<[usize]>,
    /// The references and calls of the query site the read is at, if any.
    site: Option<Rc<Site<'a, DB>>>,
    /// The nodes of the caller's query site bound so far, by address.
    roots_bound: BTreeMap<usize, Rc<BoundRoot<'a, DB>>>,
    /// The expression the caller reads at a query site, then those it
    /// assumes, none while a query, a body or a policy they reach is read.
    active: Vec<Rc<BoundRoot<'a, DB>>>,
    /// What each group of narrowings at the query site guarantees.
    settled_groups: BTreeMap<SiteGroupKey, Guarantees<usize, CatalogType>>,
    /// What the domain checks at the addresses given guarantee of a value.
    settled_domains: BTreeMap<(usize, Vec<usize>), Guarantees<usize, CatalogType>>,
    stored_bindings: Vec<(usize, Option<ExpressionBindings<'a, DB>>)>,
    loose_bindings: ExpressionBindings<'a, DB>,
    /// The addresses of the expression nodes whose selections were resolved
    /// into [`Self::loose_bindings`], including those selecting nothing.
    loose_resolved: BTreeSet<usize>,
    /// Whether the expression read changes between two questions about one
    /// node, so that no selection held by address answers the second.
    rewriting: bool,
    /// Whether a name nothing in reach binds is refused as PostgreSQL refuses
    /// it, rather than read as a value the caller may know.
    refuses_missing: bool,
    /// What each operator is to the evaluator.
    operator_descriptions:
        BTreeMap<OperatorHandle<'a, DB>, Option<catalog::OperatorMetadata<'a, DB>>>,
    /// What each cast is to the evaluator, under each type modifier.
    cast_descriptions: catalog::CastDescriptions<'a, DB>,
    /// What each function, by address, is to the evaluator.
    callees: BTreeMap<usize, Callee<CatalogType>>,
    /// The domain each named type is, and whether as an array of it.
    type_domains: BTreeMap<CatalogType, Option<(&'a DB::Domain, bool)>>,
    /// The table read whose columns the caller's names read, if any.
    caller: Option<usize>,
    /// The number of the context a nested query of the caller's expression
    /// is bound in, with the scope through which it reaches the caller's
    /// row.
    caller_scope: Option<(usize, usize)>,
    /// The number of the context names are being bound in.
    root: usize,
    /// The highest number a context was given.
    roots: usize,
    /// The table read whose columns the expression being read reads, or
    /// `None` for the caller's names.
    reading: Option<usize>,
    /// The value `VALUE` stands for in the caller's expression, if any.
    read_value: Option<usize>,
    /// The value `VALUE` stands for in the expression being read.
    value: Option<usize>,
    /// Where the expression being read was written.
    source: Source<'a, DB>,
    /// The check whose expression is read last, if the expression is one.
    own: Option<&'a DB::CheckConstraint>,
    /// What holds of the named values where the expression being read
    /// is evaluated, before the evaluator narrows it.
    current: Option<Guarantees<usize, CatalogType>>,
    /// What the statement holds of the customized options the scope being
    /// read reads, by name and `missing_ok`.
    pins: Vec<Pin>,
    /// The collations met so far, each named by its position.
    collations: Vec<ColumnCollation<'static>>,
    /// The enum types met so far.
    enums: Enums,
    /// The calls resolved so far, as overload resolution is costly and the
    /// evaluator asks for the same call many times.
    reached: Vec<Reached<'a, DB::Function>>,
    /// The addresses of the domains whose checks the reads up the stack
    /// read, which a cast in a check may reach again.
    checking: Vec<usize>,
    /// The deployment whose requests run the read, if one is assumed.
    deployment: Option<&'a Deployment>,
    /// The queries the read may meet and the bodies it read.
    nested: Nested<'a, DB>,
}

/// Catalog metadata borrowed by the evaluator.
struct Enums {
    labels: Vec<(Type<CatalogType>, Vec<String>)>,
    #[expect(
        clippy::type_complexity,
        reason = "Composite identities contain named field identities."
    )]
    fields: Vec<(Type<CatalogType>, Vec<(String, Type<CatalogType>)>)>,
    domains: Vec<(Type<CatalogType>, Type<CatalogType>)>,
}

impl Enums {
    fn new<DB: DatabaseLike>(database: &DB) -> Result<Self, LookupError> {
        let mut metadata = Self { labels: Vec::new(), fields: Vec::new(), domains: Vec::new() };
        for declared in database.user_defined_types() {
            let target = TargetName::new(declared.name(), declared.name_is_quoted()).with_schema(
                declared.schema().unwrap_or(DEFAULT_SCHEMA),
                declared.schema_is_quoted(),
            );
            let identity = CatalogType::from_pg_type(PgType::from_target(&target));
            if let Some(enumeration) = declared.enumeration()
                && enumeration.kind() == EnumerationKind::Enum
            {
                metadata.labels.push((
                    identity.clone(),
                    enumeration.into_members().map(|member| member.label().to_string()).collect(),
                ));
            }
            if let Some(attributes) = declared.attributes(database) {
                let mut fields = Vec::new();
                for field in attributes {
                    let Some(name) = field.name() else { continue };
                    if let Some(identity) =
                        Engine::of(database).scalar_type(field.data_type(), database)?
                    {
                        fields.push((name.to_string(), identity));
                    }
                }
                metadata.fields.push((identity, fields));
            }
        }
        for domain in database.domains() {
            let target = TargetName::new(domain.name(), domain.name_is_quoted())
                .with_schema(domain.schema().unwrap_or(DEFAULT_SCHEMA), domain.schema_is_quoted());
            if let Some(base) =
                Engine::of(database).scalar_type(domain.data_type(database), database)?
            {
                metadata
                    .domains
                    .push((CatalogType::from_pg_type(PgType::from_target(&target)), base));
            }
        }
        Ok(metadata)
    }
}

/// Resolves a written type to its catalog identity.
fn resolved_type<DB: DatabaseLike>(database: &DB, pg_type: &PgType) -> Type<CatalogType> {
    CatalogType::from_pg_type(canonical(database, pg_type).into_owned())
}

const DEFAULT_SCHEMA: &str = "public";

impl Engine {
    /// What `column` holds before any guarantee narrows it, its collation
    /// identified among the `collations` already met.
    fn column<DB: DatabaseLike>(
        self,
        column: &DB::Column,
        database: &DB,
        collations: &mut Vec<ColumnCollation<'static>>,
    ) -> Result<Evaluation<CatalogType>, LookupError> {
        let rules = text_rules(column.collation(database)?, collations);
        let nullable = column.is_nullable(database)?;
        self.values(column.data_type(database), database, rules, nullable)
    }

    /// What a value of `data_type` holds before any guarantee narrows it, its
    /// text compared under `rules`, `NULL` when `nullable`.
    fn values<DB: DatabaseLike>(
        self,
        data_type: &DB::DataType,
        database: &DB,
        rules: TextRules,
        nullable: bool,
    ) -> Result<Evaluation<CatalogType>, LookupError> {
        let base = data_type.base_type(database).unwrap_or(data_type);
        let scalar_type = self.scalar_type(data_type, database)?;
        let mut values = Unlisted::any();
        if base.scalar_family(database) == Some(ScalarFamily::String)
            && let Some(longest) = base.max_character_length(database)
        {
            values.length = Interval { low: Bound::Included(0), high: Bound::Included(longest) };
        }
        // `NaN` fits every `numeric(p, s)` and sorts above every number, so
        // only the lower bound holds.
        if matches!(base.scalar_family(database), Some(ScalarFamily::Decimal))
            && let Some(bound) = numeric_bound(base, database)
        {
            values.numbers =
                Interval { low: Bound::Excluded(PgNumeric::from(-bound)), high: Bound::Unbounded };
        }
        Ok(Evaluation::new(scalar_type, nullable, Raises::Never, Values::Unlisted(values))
            .with_collation(rules))
    }

    /// What a value of the type `operand` holds before any guarantee narrows
    /// it, possibly `NULL`, its text compared under rules not known. An
    /// untyped operand, an undeclared statement parameter, is of PostgreSQL's
    /// `unknown` type.
    fn operand<DB: DatabaseLike>(
        self,
        operand: &OperandType<'_>,
        database: &DB,
    ) -> Result<Evaluation<CatalogType>, LookupError> {
        let scalar_type = match (self, operand) {
            (Engine::PostgreSql, OperandType::Known { type_name, typmod }) => {
                Some(Self::modified(
                    resolved_type(database, &PgType::from_target(type_name)),
                    *typmod,
                )?)
            }
            (Engine::PostgreSql, OperandType::UntypedLiteral) => {
                Some(Self::modified(resolved_type(database, &PgType::UNKNOWN), None)?)
            }
            _ => None,
        };
        Ok(Evaluation::new(scalar_type, true, Raises::Never, Values::Unlisted(Unlisted::any())))
    }

    /// The scalar type values of `data_type` read as under the engine.
    fn scalar_type<DB: DatabaseLike>(
        self,
        data_type: &DB::DataType,
        database: &DB,
    ) -> Result<Option<Type<CatalogType>>, LookupError> {
        match self {
            Engine::PostgreSql => {
                PgType::parse(&data_type.name(database))
                    .map(|pg_type| resolved_type(database, &pg_type))
                    .map(|identity| {
                        Self::modified(
                            identity,
                            data_type
                                .typmod(database)
                                .map(|modifier| modifier.value().unwrap_or(-1)),
                        )
                    })
                    .transpose()
            }
            Engine::Sqlite => Ok(None),
            Engine::Other => {
                Ok(data_type.scalar_family(database).and_then(|family| {
                    Some(Type::Builtin(match family {
                        ScalarFamily::Int | ScalarFamily::Decimal => BuiltinType::Numeric(None),
                        ScalarFamily::Float => BuiltinType::DoublePrecision,
                        ScalarFamily::Bool => BuiltinType::Boolean,
                        ScalarFamily::String => BuiltinType::Text,
                        _ => return None,
                    }))
                }))
            }
        }
    }

    /// Applies a catalog modifier without replacing catalog identities.
    fn modified(
        identity: Type<CatalogType>,
        modifier: Option<i32>,
    ) -> Result<Type<CatalogType>, LookupError> {
        match (identity, modifier) {
            (Type::Builtin(builtin), Some(modifier)) => {
                builtin.with_typmod(modifier).map(Type::Builtin).ok_or_else(|| {
                    LookupError::InvalidTypeModifier {
                        type_name: builtin.catalog_name().to_string(),
                        modifier,
                    }
                })
            }
            (identity, _) => Ok(identity),
        }
    }

    /// What `function` is to the evaluator.
    fn callee<DB: DatabaseLike>(
        self,
        function: &DB::Function,
        database: &DB,
    ) -> Result<Callee<CatalogType>, LookupError> {
        let inputs = function.argument_modes().filter(|mode| !matches!(mode, ArgMode::Out)).count();
        let nulling: Vec<usize> = (0..inputs)
            .filter(|&position| function.returns_null_on_null_argument(database, position))
            .collect();
        let null_input = if nulling.len() == inputs {
            NullInput::Strict
        } else {
            NullInput::CalledOnNull(nulling)
        };
        let null_result = if function.returns_null_only_on_null_input(database) {
            NullResult::OnlyOnNullInput
        } else {
            NullResult::AnyInput
        };
        let volatility = match function.volatility() {
            FunctionBehavior::Immutable => Volatility::Immutable,
            FunctionBehavior::Stable => Volatility::Stable,
            FunctionBehavior::Volatile => Volatility::Volatile,
        };
        let kind = match function.kind(database)? {
            FunctionKind::Normal | FunctionKind::Procedure => CalleeKind::Normal,
            FunctionKind::Aggregate => CalleeKind::Aggregate,
            FunctionKind::Window => CalleeKind::Window,
        };
        let returns = match self {
            Engine::PostgreSql => {
                function
                    .return_type_name(database)
                    .and_then(|name| PgType::parse(name.strip_prefix("SETOF ").unwrap_or(&name)))
                    .map(|pg_type| resolved_type(database, &pg_type))
            }
            Engine::Sqlite | Engine::Other => None,
        };
        let catalog_builtin = function.origin(database) == CatalogOrigin::Builtin;
        let builtin =
            (self == Engine::PostgreSql && catalog_builtin).then(|| builtin(function)).flatten();
        // PostgreSQL may inline a `LANGUAGE sql` function.
        let inlinable =
            self == Engine::PostgreSql && function.stored_language().as_deref() == Some("sql");
        Ok(Callee::new(
            builtin,
            null_input,
            null_result,
            volatility,
            kind,
            returns,
            function.returns_set(),
            !(catalog_builtin && never_raises(function, inputs)),
            inlinable,
            ptr::from_ref(function).addr(),
        ))
    }
}

impl<'a, DB: DatabaseLike> Context for TruthContext<'a, DB> {
    type Reference = usize;
    type Error = LookupError;
    type Type = CatalogType;
    type Operator = OperatorHandle<'a, DB>;
    type Function = FunctionHandle<'a, DB>;
    type Cast = CastHandle<'a, DB>;
    type OperatorFamily = core::convert::Infallible;

    fn has_catalog(&self) -> bool {
        self.engine == Engine::PostgreSql
    }

    fn operator(
        &mut self,
        operator: &Self::Operator,
    ) -> Result<
        Option<
            sqlparser_expr_eval::OperatorDescription<
                Self::Operator,
                Self::Function,
                Self::OperatorFamily,
                Self::Type,
            >,
        >,
        Self::Error,
    > {
        Ok(self.catalog_operator(*operator))
    }

    fn function(
        &mut self,
        function: &Self::Function,
    ) -> Result<Option<Callee<Self::Type>>, Self::Error> {
        self.catalog_function(*function)
    }

    fn cast(
        &mut self,
        cast: &Self::Cast,
        typmod: Option<i32>,
    ) -> Result<Option<sqlparser_expr_eval::CastDescription<Self::Function>>, Self::Error> {
        self.catalog_cast(cast, typmod)
    }

    fn explicit_coercion(
        &mut self,
        source: &Type<Self::Type>,
        target: &Type<Self::Type>,
    ) -> Result<sqlparser_expr_eval::CastResolution<Self::Cast, Self::Type>, Self::Error> {
        let parts = |identity: &Type<CatalogType>| {
            match identity {
                Type::Builtin(builtin) => {
                    (
                        CatalogType::to_pg_type(&Type::Builtin(builtin.pg_type())),
                        Some(builtin.typmod()),
                    )
                }
                Type::Catalog(_) => (CatalogType::to_pg_type(identity), None),
            }
        };
        let (source_type, source_modifier) = parts(source);
        let (target_type, target_modifier) = parts(target);
        Ok(
            match crate::utils::coercion::assignment(
                self.database,
                (&source_type, source_modifier),
                (&target_type, target_modifier),
                crate::utils::coercion::Context::Explicit,
            ) {
                Ok(Some(steps)) => {
                    sqlparser_expr_eval::CastResolution::Coercion(sqlparser_expr_eval::Coercion {
                        target: target.clone(),
                        steps,
                    })
                }
                Ok(None) => sqlparser_expr_eval::CastResolution::Missing,
                Err(_) => sqlparser_expr_eval::CastResolution::Unresolved,
            },
        )
    }

    fn explicit_cast(
        &mut self,
        expression: &Expr,
        _source: &Type<Self::Type>,
    ) -> Result<sqlparser_expr_eval::CastResolution<Self::Cast, Self::Type>, Self::Error> {
        Ok(self
            .operations(expression)?
            .map_or(sqlparser_expr_eval::CastResolution::Unresolved, |operations| {
                operations.explicit_cast.clone()
            }))
    }

    fn operator_coercions(
        &mut self,
        expression: &Expr,
    ) -> Result<
        Option<sqlparser_expr_eval::OperatorCoercions<Self::Operator, Self::Cast, Self::Type>>,
        Self::Error,
    > {
        Ok(self.operations(expression)?.and_then(|operations| operations.operator.clone()))
    }

    fn case_comparison(
        &mut self,
        expression: &Expr,
        position: usize,
    ) -> Result<
        Option<sqlparser_expr_eval::OperatorCoercions<Self::Operator, Self::Cast, Self::Type>>,
        Self::Error,
    > {
        Ok(self
            .operations(expression)?
            .and_then(|operations| operations.case_comparisons.get(position))
            .cloned()
            .flatten())
    }

    fn root_conversion(
        &mut self,
        root: &Expr,
    ) -> Result<Option<sqlparser_expr_eval::Coercion<Self::Cast, Self::Type>>, Self::Error> {
        Ok(self.stored_bindings()?.and_then(|bindings| bindings.root_conversion(root)).cloned())
    }

    fn call_resolution(
        &mut self,
        expression: &Expr,
    ) -> Result<
        Option<sqlparser_expr_eval::CallResolution<Self::Function, Self::Cast, Self::Type>>,
        Self::Error,
    > {
        Ok(self.operations(expression)?.and_then(|operations| operations.call.clone()))
    }

    fn membership_coercions(
        &mut self,
        expression: &Expr,
    ) -> Result<
        Option<sqlparser_expr_eval::MembershipCoercions<Self::Operator, Self::Cast, Self::Type>>,
        Self::Error,
    > {
        Ok(self.operations(expression)?.and_then(|operations| operations.membership.clone()))
    }

    fn quantified_coercions(
        &mut self,
        expression: &Expr,
    ) -> Result<
        Option<sqlparser_expr_eval::QuantifiedCoercions<Self::Operator, Self::Cast, Self::Type>>,
        Self::Error,
    > {
        Ok(self.operations(expression)?.and_then(|operations| operations.quantified.clone()))
    }

    fn row_coercions(
        &mut self,
        expression: &Expr,
    ) -> Result<
        Option<
            Vec<
                Option<
                    sqlparser_expr_eval::OperatorCoercions<Self::Operator, Self::Cast, Self::Type>,
                >,
            >,
        >,
        Self::Error,
    > {
        Ok(self.operations(expression)?.and_then(|operations| operations.row.clone()))
    }

    fn range_coercions(
        &mut self,
        expression: &Expr,
    ) -> Result<
        Option<sqlparser_expr_eval::RangeCoercions<Self::Operator, Self::Cast, Self::Type>>,
        Self::Error,
    > {
        Ok(self.operations(expression)?.and_then(|operations| operations.range.clone()))
    }

    fn pattern_coercions(
        &mut self,
        expression: &Expr,
    ) -> Result<
        Option<
            sqlparser_expr_eval::PatternCoercions<
                Self::Operator,
                Self::Function,
                Self::Cast,
                Self::Type,
            >,
        >,
        Self::Error,
    > {
        Ok(self.operations(expression)?.and_then(|operations| operations.pattern.clone()))
    }

    fn parse_refusal(
        &mut self,
        expression: &Expr,
    ) -> Result<Option<sqlstate::SqlState>, Self::Error> {
        Ok(self.operations(expression)?.and_then(|operations| {
            operations
                .refusal
                .or_else(|| operations.missing_column.as_ref().map(PostgresError::sqlstate))
        }))
    }

    fn parse_refusal_message(&mut self, expression: &Expr) -> Result<Option<String>, Self::Error> {
        Ok(self.operations(expression)?.and_then(|operations| {
            operations.missing_column.as_ref().map(|error| error.message().into())
        }))
    }

    fn common_type(
        &mut self,
        kind: sqlparser_expr_eval::CommonTypeKind,
        inputs: &[&Expr],
    ) -> Result<Option<sqlparser_expr_eval::CommonType<Self::Cast, Self::Type>>, Self::Error> {
        let mut types = Vec::with_capacity(inputs.len());
        for input in inputs {
            let Some(operations) = self.operations(input)? else { return Ok(None) };
            types.push(operations.data_type.clone());
        }
        self.catalog_common_type(kind, &types)
    }

    fn reference(
        &mut self,
        expression: &Expr,
    ) -> Result<Option<Resolved<usize, CatalogType>>, LookupError> {
        Ok(self.named_by(expression)?.map(|named| {
            Resolved { reference: named, evaluation: self.named[named].evaluation.clone() }
        }))
    }

    fn callees(&mut self, call: &Function) -> Result<Vec<Callee<CatalogType>>, LookupError> {
        let (database, engine) = (self.database, self.engine);
        let functions = self.runnable(call)?;
        self.nested.know(&functions);
        let mut callees = functions
            .into_iter()
            .map(|function| engine.callee(function, database))
            .collect::<Result<Vec<_>, _>>()?;
        // The evaluator reads the call's type from its first callee, so
        // overloads returning different types leave the type unknown.
        if callees.windows(2).any(|pair| pair[0].returns != pair[1].returns) {
            for callee in &mut callees {
                callee.returns = None;
            }
        }
        // The evaluator hands a body the arguments in written order, which
        // would bind a named argument to the wrong parameter, so the body of
        // such a call stays unread.
        if nested::writes_named_argument(call) {
            for callee in &mut callees {
                callee.token = 0;
            }
        }
        Ok(callees)
    }

    fn evaluate_body(
        &mut self,
        callee: &Callee<CatalogType>,
        arguments: &[Evaluation<CatalogType>],
    ) -> Result<Option<Evaluation<CatalogType>>, LookupError> {
        self.body_value(callee, arguments)
    }

    fn query(
        &mut self,
        query: &Query,
        guarantees: &Guarantees<usize, CatalogType>,
    ) -> Result<QueryEvaluation<CatalogType>, LookupError> {
        self.answer(query, guarantees)
    }

    fn data_type(&self, data_type: &DataType) -> Option<Type<CatalogType>> {
        let identity = resolved_type(self.database, &PgType::of(data_type));
        Some(match identity {
            Type::Builtin(builtin) => {
                Type::Builtin(sqlparser_expr_eval::builtin_type(data_type).unwrap_or(builtin))
            }
            identity @ Type::Catalog(_) => identity,
        })
    }

    fn enum_labels(&self, handle: &CatalogType) -> Option<&[String]> {
        self.enums.labels.iter().find_map(|(identity, labels)| {
            matches!(identity, Type::Catalog(held) if held == handle).then_some(labels.as_slice())
        })
    }

    fn composite_fields(&self, handle: &CatalogType) -> Option<&[(String, Type<CatalogType>)]> {
        self.enums.fields.iter().find_map(|(identity, fields)| {
            matches!(identity, Type::Catalog(held) if held == handle).then_some(fields.as_slice())
        })
    }

    fn domain_base(&self, handle: &CatalogType) -> Option<Type<CatalogType>> {
        self.enums.domains.iter().find_map(|(identity, base)| {
            matches!(identity, Type::Catalog(held) if held == handle).then(|| base.clone())
        })
    }

    fn array_element(&self, handle: &CatalogType) -> Option<Type<CatalogType>> {
        let element = handle.pg_type().element()?;
        Some(resolved_type(self.database, element))
    }

    fn array_type(&self, element: &Type<CatalogType>) -> Option<Type<CatalogType>> {
        let element = match element {
            Type::Builtin(builtin) => PgType::Catalog(*builtin),
            Type::Catalog(handle) => handle.pg_type().clone(),
        };
        Some(CatalogType::from_pg_type(element.array()))
    }

    fn cast_checks(&mut self, handle: &CatalogType) -> Result<bool, LookupError> {
        Ok(self.type_domain(handle).is_some_and(|(domain, _)| domain_checks(self.database, domain)))
    }

    fn checked_cast(
        &mut self,
        handle: &CatalogType,
        converted: Evaluation<CatalogType>,
    ) -> Result<Evaluation<CatalogType>, LookupError> {
        match self.type_domain(handle) {
            Some((domain, array)) => {
                domain_checked(self.database, self.case, domain, array, converted, &self.checking)
            }
            None => Ok(converted),
        }
    }

    /// A custom plan binds a function parameter, a positional placeholder
    /// and a PL/pgSQL variable or field of one as a constant, and inlining
    /// a SQL function binds its parameters to the arguments. A name nothing
    /// in reach binds may be any of them. A column and the value a domain
    /// checks never are. A node the context answers may fold either way.
    fn planning(&mut self, expression: &Expr) -> Result<Planning, LookupError> {
        if !sqlparser_expr_eval::syntax::is_reference(expression) {
            return Ok(Planning::MaybeConstant);
        }
        Ok(match self.named_by(expression)?.map(|named| &self.named[named].key) {
            Some(
                Key::Parameter { .. }
                | Key::Variable { .. }
                | Key::Placeholder(_)
                | Key::Name { .. },
            ) => Planning::MaybeConstant,
            _ => Planning::RunTime,
        })
    }

    /// What `ARRAY(query)` evaluates to, or a read of a request setting,
    /// read over every request the assumed deployment admits for a setting
    /// it declares and narrowed to what the statement holds of it. A
    /// `NULLIF` or cast of a read the statement pins to listed values folds
    /// as written.
    fn expression(
        &mut self,
        expression: &Expr,
    ) -> Result<Option<Evaluation<CatalogType>>, LookupError> {
        if let Some(array) = self.array_of_query(expression)? {
            return Ok(Some(array));
        }
        let pinned = self.pinned_read(expression)?;
        if let Some(PinnedRead::Listed) = pinned {
            return Ok(None);
        }
        let deployment = self.deployment;
        let read = self.setting_expression(
            |name| deployment?.setting(name).map(|setting| (setting, setting.held())),
            expression,
        )?;
        let read = read.map(|read| read.checked(self)).transpose()?;
        Ok(match pinned {
            Some(PinnedRead::Read(index)) => Some(self.pinned_value(index, read)),
            _ => read,
        })
    }

    fn collation(&mut self, name: &ObjectName) -> Result<TextRules, LookupError> {
        Ok(text_rules(self.database.collation_named(name), &mut self.collations))
    }
}

impl<'a, DB: DatabaseLike> TruthContext<'a, DB> {
    /// The domain `handle` names, found along the database's type search
    /// path, and whether `handle` is an array of it.
    fn type_domain(&mut self, handle: &CatalogType) -> Option<(&'a DB::Domain, bool)> {
        if self.engine != Engine::PostgreSql {
            return None;
        }
        let written = handle.pg_type();
        if let Some(domain) = self.type_domains.get(handle) {
            return *domain;
        }
        let canonical = canonical(self.database, written);
        let (element, array) =
            canonical.element().map_or((&*canonical, false), |element| (element, true));
        let domain = match element {
            PgType::Named(target) => {
                target.schema().and_then(|schema| {
                    schema_domain(self.database, target, (schema, target.schema_is_quoted()))
                        .map(|domain| (domain, array))
                })
            }
            _ => None,
        };
        self.type_domains.insert(handle.clone(), domain);
        domain
    }

    /// The functions `call` may run, resolved under the search path of
    /// where it was written, or none when it names no known function or
    /// PostgreSQL reads it as a cast.
    fn runnable(&mut self, call: &Function) -> Result<Vec<&'a DB::Function>, LookupError> {
        if let Source::Site = self.source {
            return Ok(self.site.as_ref().and_then(|site| site.call(call)).unwrap_or_default());
        }
        let (source, value) = (self.source.address(), self.value);
        if let Some(reached) = self.reached.iter().find(|reached| {
            reached.source == source && reached.value == value && reached.call == *call
        }) {
            return Ok(reached.functions.clone());
        }
        let functions = self.resolve(call)?;
        self.reached.push(Reached {
            source,
            value,
            call: call.clone(),
            functions: functions.clone(),
        });
        Ok(functions)
    }

    /// [`Self::runnable`] without looking up the calls already resolved.
    fn resolve(&mut self, call: &Function) -> Result<Vec<&'a DB::Function>, LookupError> {
        let (database, case) = (self.database, self.case);
        let reached = match &self.source {
            Source::Expression | Source::Site => {
                database.functions_reached_by(call, case).map(Iterator::collect)
            }
            Source::Check(check) => {
                let check = *check;
                reached_in(core::iter::once(check.expression(database)), call, |written| {
                    check.functions_reached_by(written, database).map(Iterator::collect)
                })
            }
            Source::Domain(domain) => {
                let domain = *domain;
                reached_in(domain.check_expressions(), call, |written| {
                    domain.functions_reached_by(written, database).map(Iterator::collect)
                })
            }
            Source::Generated(column) => {
                let column = *column;
                reached_in(column.generation_expression(), call, |written| {
                    column.functions_reached_by(written, database).map(Iterator::collect)
                })
            }
        };
        let functions: Vec<&DB::Function> = match reached {
            Ok(functions) => functions,
            // A name no static reader resolves reaches no known function.
            Err(LookupError::InvalidObjectName { .. }) => return Ok(Vec::new()),
            Err(error) => return Err(error),
        };
        if self.engine != Engine::PostgreSql || functions.len() < 2 {
            return Ok(functions);
        }
        let type_names = self.argument_type_names(call)?;
        let type_names: Vec<Option<&str>> = type_names.iter().map(Option::as_deref).collect();
        // A cast runs no function.
        Ok(runnable_among(database, call, functions, &type_names)?.unwrap_or_default())
    }

    /// The type name of each argument `call` writes, `None` for one that is
    /// not a reference to a value of a declared type, or nothing for a call
    /// written with clauses beside its arguments.
    fn argument_type_names(&mut self, call: &Function) -> Result<Vec<Option<String>>, LookupError> {
        let Some(arguments) = plain_arguments(call) else { return Ok(Vec::new()) };
        let mut type_names = Vec::with_capacity(arguments.len());
        for argument in arguments {
            type_names.push(
                self.named_by(argument)?.and_then(|named| self.named[named].type_name.clone()),
            );
        }
        Ok(type_names)
    }

    /// Whether `expression` answers the same on a row in every statement,
    /// which a check or a stored generated column must for what was proved
    /// or computed when the row was written to still hold. A call `runs`
    /// refuses and a SQL value function such as `CURRENT_TIMESTAMP` may
    /// answer differently later.
    fn holds_across_statements(
        &mut self,
        expression: &Expr,
        runs: fn(&mut Self, &Function) -> Result<bool, LookupError>,
    ) -> Result<bool, LookupError> {
        let value_function = walk_expressions(expression, |node| {
            match node {
                Expr::Function(call)
                    if matches!(expression_form(&call.name), Some(ExpressionForm::Value(_))) =>
                {
                    ControlFlow::Break(())
                }
                _ => ControlFlow::Continue(()),
            }
        })
        .is_break();
        Ok(!value_function && self.every_call(expression, runs)?)
    }

    /// Whether every call `expression` writes that may run a function
    /// passes `passes`.
    fn every_call(
        &mut self,
        expression: &Expr,
        passes: fn(&mut Self, &Function) -> Result<bool, LookupError>,
    ) -> Result<bool, LookupError> {
        let mut answer = Ok(true);
        let _ = walk_expressions(expression, |node| {
            let Expr::Function(call) = node else { return ControlFlow::Continue(()) };
            if expression_form(&call.name).is_some() {
                return ControlFlow::Continue(());
            }
            match passes(self, call) {
                Ok(true) => ControlFlow::Continue(()),
                Ok(false) => {
                    answer = Ok(false);
                    ControlFlow::Break(())
                }
                Err(error) => {
                    answer = Err(error);
                    ControlFlow::Break(())
                }
            }
        });
        answer
    }

    /// Whether `call`, written in a check or a generated column, runs only
    /// immutable functions, under the path it was written with. SQLite
    /// refuses a non-deterministic call in either, and every engine counts a
    /// length without depending on the session.
    fn runs_immutable(&mut self, call: &Function) -> Result<bool, LookupError> {
        match self.engine {
            Engine::Sqlite => Ok(true),
            Engine::PostgreSql => Ok(all_immutable(&self.runnable(call)?)),
            Engine::Other => {
                let functions = self.runnable(call)?;
                let callees: &[Callee<CatalogType>] = &[];
                Ok(all_immutable(&functions)
                    || (functions.is_empty()
                        && self.dialect.counted_length_argument(call, callees).is_some()))
            }
        }
    }

    /// Whether `call` runs only immutable functions, as
    /// [`Self::resolves_alike`] resolves it.
    fn runs_immutable_alike(&mut self, call: &Function) -> Result<bool, LookupError> {
        Ok(self.runs_immutable(call)? && self.resolves_alike(call)?)
    }

    /// Whether `call` runs the same functions under the path it was written
    /// with as where the caller's expression resolves it and, when the check
    /// being read writes the same call, under that check's path. A table or
    /// domain read resolves the caller's calls under the database's search
    /// path, and a site read as its context selects the site's calls, which
    /// matters only for a call the site writes.
    ///
    /// The guarantees an assumption seeds name its calls as written, so a
    /// call another path resolves to other functions would carry them to
    /// calls of other functions.
    fn resolves_alike(&mut self, call: &Function) -> Result<bool, LookupError> {
        let written = self.runnable(call)?;
        let alike = |other: &[&'a DB::Function]| {
            other.len() == written.len()
                && written
                    .iter()
                    .all(|function| other.iter().any(|other| ptr::eq(*function, *other)))
        };
        let sites = self.active.iter().map(|root| &root.site);
        let mut sites = sites.chain(self.site.as_ref().filter(|_| self.active.is_empty()));
        if !sites.all(|site| site.call(call).is_none_or(|other| alike(&other))) {
            return Ok(false);
        }
        let caller = self.site.is_none().then_some(Source::Expression);
        let own = self
            .own
            .filter(|own| writes_call(own.expression(self.database), call))
            .map(Source::Check);
        for path in caller.into_iter().chain(own) {
            let source = core::mem::replace(&mut self.source, path);
            let other = self.runnable(call);
            self.source = source;
            if !alike(&other?) {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// The stored value of a generated column.
    fn generated(
        &mut self,
        column: &DB::Column,
        evaluation: Evaluation<CatalogType>,
    ) -> Result<Evaluation<CatalogType>, LookupError> {
        let database = self.database;
        let own = self.engine.column(column, database, &mut self.collations)?;
        let value = self.assigned(evaluation, own.ty().cloned())?.with_raises(Raises::Never);
        Ok(if value.is_impossible() { own } else { value })
    }

    /// Applies the catalog's assignment conversion.
    fn assigned(
        &mut self,
        value: Evaluation<CatalogType>,
        target: Option<Type<CatalogType>>,
    ) -> Result<Evaluation<CatalogType>, LookupError> {
        let root = match self.source {
            Source::Generated(column) => column.generation_expression(),
            _ => None,
        };
        if let Some(root) = root
            && self.stored_bindings()?.and_then(|bindings| bindings.root_conversion(root)).is_some()
        {
            return Ok(value);
        }
        let Some(target) = target else {
            return Ok(value.with_type(None).with_values(Values::Unlisted(Unlisted::any())));
        };
        let source = value.ty();
        let modifier = |identity: &Type<CatalogType>| {
            match identity {
                Type::Builtin(builtin) => Some(builtin.typmod()),
                Type::Catalog(_) => None,
            }
        };
        let catalog_type = |identity: &Type<CatalogType>| {
            match identity {
                Type::Builtin(builtin) => {
                    CatalogType::to_pg_type(&Type::Builtin(builtin.pg_type()))
                }
                Type::Catalog(_) => CatalogType::to_pg_type(identity),
            }
        };
        let source_type = match source {
            Some(source) => catalog_type(source),
            None if value.is_always_null() => PgType::UNKNOWN,
            None => return Ok(Evaluation::unknown(target)),
        };
        let target_type = catalog_type(&target);
        let planned = crate::utils::coercion::assignment(
            self.database,
            (&source_type, source.and_then(modifier)),
            (&target_type, modifier(&target)),
            crate::utils::coercion::Context::Assignment,
        );
        match planned {
            Ok(Some(steps)) => {
                sqlparser_expr_eval::coerce(
                    self,
                    value,
                    &sqlparser_expr_eval::Coercion { target, steps },
                )
            }
            Ok(None) => Ok(Evaluation::raising(target, None)),
            Err(_) => Ok(Evaluation::unknown(target)),
        }
    }
}

/// Whether `functions` are immutable, none of them standing for a call that
/// resolves to no function and may run anything.
fn all_immutable<F: FunctionLike>(functions: &[&F]) -> bool {
    !functions.is_empty()
        && functions
            .iter()
            .all(|function| matches!(function.volatility(), FunctionBehavior::Immutable))
}

/// Whether `expression` writes a call equal to `call`.
fn writes_call(expression: &Expr, call: &Function) -> bool {
    walk_expressions(expression, |node| {
        match node {
            Expr::Function(written) if written == call => ControlFlow::Break(()),
            _ => ControlFlow::Continue(()),
        }
    })
    .is_break()
}

/// The functions `reach` answers for the call among `expressions` that
/// `call` is, matched by address and otherwise by value, since the evaluator
/// reads some forms such as `BETWEEN` through copies of their operands.
/// Equal calls of one source resolve alike, as they reach the same
/// functions with the same arguments.
fn reached_in<'a, 'e, F>(
    expressions: impl IntoIterator<Item = &'e Expr>,
    call: &Function,
    mut reach: impl FnMut(&Function) -> Result<Vec<&'a F>, LookupError>,
) -> Result<Vec<&'a F>, LookupError> {
    let mut equal = None;
    for expression in expressions {
        let found = walk_expressions(expression, |node| {
            match node {
                Expr::Function(written) if ptr::eq(written, call) => {
                    ControlFlow::Break(reach(written))
                }
                Expr::Function(written) if equal.is_none() && written == call => {
                    equal = Some(reach(written));
                    ControlFlow::Continue(())
                }
                _ => ControlFlow::Continue(()),
            }
        });
        if let ControlFlow::Break(reached) = found {
            return reached;
        }
    }
    equal.unwrap_or_else(|| reach(call))
}

/// The magnitude every value of a `numeric(p, s)` stays below, `10^(p - s)`,
/// when it fits an `i64`.
fn numeric_bound<DB: DatabaseLike>(data_type: &DB::DataType, database: &DB) -> Option<i64> {
    let precision = i64::try_from(data_type.numeric_precision(database)?).ok()?;
    let digits = precision.checked_sub(data_type.numeric_scale(database).unwrap_or(0))?;
    10_i64.checked_pow(u32::try_from(digits).ok()?)
}

/// PostgreSQL's built-in collation `name`, as `pg_catalog` holds it.
fn catalog_collation(name: &'static str) -> ColumnCollation<'static> {
    let catalog = TargetName::new(name, true).with_schema("pg_catalog", false);
    ColumnCollation::Named(NamedColumnCollation::new(catalog))
}

/// What a column's collation, an implicit one, lets the evaluator decide about
/// its text, with `known` holding the collations already given an identity,
/// one per distinct PostgreSQL rule.
fn text_rules(
    collation: ColumnCollation<'_>,
    known: &mut Vec<ColumnCollation<'static>>,
) -> TextRules {
    const PG: SqlparserDialect = SqlparserDialect::PostgreSql;
    let ColumnCollation::Named(named) = &collation else {
        return match collation {
            ColumnCollation::DatabaseDefault => TextRules::DEFAULT,
            ColumnCollation::Absent => TextRules::ABSENT,
            _ => TextRules::UNKNOWN,
        };
    };
    if collation.is_same_rule(PG, &ColumnCollation::DatabaseDefault) == CollationMatch::Same {
        return TextRules::DEFAULT;
    }
    // A name that settles on no stored identity is not even the same rule as
    // itself.
    if collation.is_same_rule(PG, &collation) != CollationMatch::Same {
        return TextRules::UNKNOWN;
    }
    let in_catalog =
        |name| collation.is_same_rule(PG, &catalog_collation(name)) == CollationMatch::Same;
    if in_catalog("C") {
        return TextRules::C;
    }
    let byte_order = in_catalog("POSIX");
    let identity_equality = byte_order
        || (named.postgres_deterministic() == Some(true)
            && named.mysql_padding() != Some(MySqlCollationPadding::PadSpace));
    let found =
        known.iter().position(|other| collation.is_same_rule(PG, other) == CollationMatch::Same);
    let position = found.unwrap_or_else(|| {
        known.push(collation.into_owned());
        known.len() - 1
    });
    let Ok(identity) = u32::try_from(position) else { return TextRules::UNKNOWN };
    TextRules {
        identity_equality,
        byte_order,
        collation: Collation::Named(identity),
        explicit: false,
    }
}

/// The built-in a `pg_catalog` function folds as.
fn builtin<F: FunctionLike>(function: &F) -> Option<Builtin> {
    if function.target_name().schema() != Some("pg_catalog") {
        return None;
    }
    Builtin::from_postgres_name(function.name())
}

/// Whether `function`, taking `inputs` input parameters, is a `pg_catalog`
/// function that returns without raising on every call, which the evaluator
/// cannot tell from its signature. Every other function may raise.
fn never_raises<F: FunctionLike>(function: &F, inputs: usize) -> bool {
    function.target_name().schema() == Some("pg_catalog")
        && match inputs {
            0 => {
                matches!(
                    function.name(),
                    "now"
                        | "clock_timestamp"
                        | "statement_timestamp"
                        | "transaction_timestamp"
                        | "random"
                        | "pi"
                )
            }
            // Splitting raises only past the size limit of an array, and the
            // evaluator counts no size limit as raising, as for `||`.
            2 | 3 => function.name() == "string_to_array",
            _ => false,
        }
}

#[cfg(test)]
mod builtin_identity_tests {
    use sqlparser::dialect::PostgreSqlDialect;

    use super::PgType;
    use crate::structs::ParserDB;

    #[test]
    fn record_array_identity_matches_postgres_18() {
        let database = ParserDB::parse(&PostgreSqlDialect {}, "").expect("parses");
        let identity = PgType::parse("record[]").expect("parses");
        assert_eq!(
            super::resolved_type(&database, &identity),
            sqlparser_expr_eval::Type::Builtin(sql_values::postgres::BuiltinType::RecordArray)
        );
    }
}

#[cfg(test)]
mod memo_tests {
    use alloc::vec::Vec;

    use sqlparser::{
        ast::{BinaryOperator, Expr, SetExpr},
        dialect::PostgreSqlDialect,
        parser::Parser,
    };

    use super::{Assumption, ExpressionTruth, Outcomes, TruthMemo};
    use crate::{
        structs::{Deployment, ExpressionContext, IdentifierCase, ParserDB},
        traits::{CheckConstraintLike, DatabaseLike, TableLike},
    };

    /// How many reads `memo` keeps a truth of, and how many seeds.
    fn kept(memo: &TruthMemo<'_>) -> (usize, usize) {
        let reads = memo.reads.borrow();
        (
            reads.values().map(|kept| kept.truths.len()).sum(),
            reads.values().filter(|kept| kept.seed.is_some()).count(),
        )
    }

    /// A read made twice is kept once, one nesting a query without a seed,
    /// and a read of a copied table or check not at all.
    #[test]
    fn a_memo_keeps_each_read_of_what_the_database_holds() {
        let database = ParserDB::parse(
            &PostgreSqlDialect {},
            "CREATE TABLE a (id INT PRIMARY KEY); CREATE TABLE u (y INT, CHECK (y > 0));",
        )
        .expect("the schema parses");
        let parse = |sql: &str| {
            let parser = Parser::new(&PostgreSqlDialect {});
            parser.try_with_sql(sql).expect("it lexes").parse_expr().expect("it parses")
        };
        let table = database.table_by_stored_identity(None, "u").expect("the table exists");
        let check = table.check_constraints(&database).expect("held").next().expect("one check");
        let case = IdentifierCase::AsWritten;
        let memo = TruthMemo::new();
        let assumed = [Assumption::Check(check)];
        let read = |table: &<ParserDB as DatabaseLike>::Table, sql| {
            table
                .truth_under_memoized(&database, &parse(sql), case, &assumed, &memo)
                .expect("it reads")
        };
        let steps = [
            ("EXISTS (SELECT 1 FROM a)", (1, 0)),
            ("y > 1", (2, 1)),
            ("y > 1", (2, 1)),
            ("y > 2", (3, 1)),
        ];
        for (sql, expected) in steps {
            read(table, sql);
            assert_eq!(kept(&memo), expected, "{sql}");
        }
        read(&table.clone(), "y > 3");
        assert_eq!(kept(&memo), (3, 1), "a copied table is read afresh");

        let own = |check: &<ParserDB as DatabaseLike>::CheckConstraint| {
            check.truth_under_memoized(&database, &[], &memo).expect("it reads")
        };
        let copies: Vec<_> = core::iter::once(check.clone()).collect();
        assert_eq!(own(&copies[0]), own(check));
        assert_eq!(kept(&memo), (4, 2), "a copied check is read afresh");
    }

    /// Reads under other assumptions share the groups those leave alone,
    /// and groups meeting a collation the columns do not, or reading the body
    /// of a function, are kept for no other read.
    #[test]
    fn a_memo_keeps_what_each_group_of_checks_guarantees() {
        let database = ParserDB::parse(
            &PostgreSqlDialect {},
            "CREATE COLLATION german (provider = icu, locale = 'de');
            CREATE FUNCTION over_two(n INT) RETURNS BOOLEAN IMMUTABLE LANGUAGE sql
                AS 'SELECT n > 2';
            CREATE TABLE u (
                a INT, b INT, c TEXT, e INT, d INT GENERATED ALWAYS AS (a + 1) STORED,
                CHECK (a > 0), CHECK (b > 0), CHECK (b < 9), CHECK (c > 'x' COLLATE german),
                CHECK (over_two(e))
            );",
        )
        .expect("the schema parses");
        let parse = |sql: &str| {
            let parser = Parser::new(&PostgreSqlDialect {});
            parser.try_with_sql(sql).expect("it lexes").parse_expr().expect("it parses")
        };
        let table = database.table_by_stored_identity(None, "u").expect("the table exists");
        let checks: Vec<_> = table.check_constraints(&database).expect("held").collect();
        let case = IdentifierCase::AsWritten;
        let unset = parse("a IS NULL");
        let deployment =
            Deployment::new("app", ["reader"], []).expect("a deployment naming one role");
        let check = |position: usize| Assumption::Check(checks[position]);
        let memo = TruthMemo::new();
        // `a` and `d` share a group, as do both checks of `b`.
        let steps = [
            (alloc::vec![], 1),
            (alloc::vec![check(0)], 2),
            (alloc::vec![check(0), check(1)], 3),
            (alloc::vec![check(1)], 3),
            (alloc::vec![check(1), check(2)], 4),
            (alloc::vec![check(0), check(1), check(2)], 4),
            (alloc::vec![check(3)], 4),
            (alloc::vec![check(4), check(3)], 4),
            (
                alloc::vec![Assumption::Expression {
                    expression: &unset,
                    outcomes: Outcomes::TRUE
                }],
                5,
            ),
            (
                alloc::vec![Assumption::Expression {
                    expression: &unset,
                    outcomes: Outcomes::FALSE
                }],
                6,
            ),
            (alloc::vec![check(0), Assumption::Deployment(&deployment)], 7),
        ];
        for (assumptions, expected) in steps {
            for sql in ["a > 0", "b > 0 AND b < 9", "d > 1", "c > 'a'", "e > 1"] {
                let read = parse(sql);
                assert_eq!(
                    table.truth_under_memoized(&database, &read, case, &assumptions, &memo),
                    table.truth_under(&database, &read, case, &assumptions),
                    "{sql}"
                );
            }
            assert_eq!(memo.groups.borrow().len(), expected);
        }
    }

    /// Reading each term of a chain under the others settles the group of
    /// each term once.
    #[test]
    fn a_reader_settles_each_group_of_a_chain_once() {
        let database =
            ParserDB::parse(&PostgreSqlDialect {}, "CREATE TABLE t (a INT, b INT, c INT, d INT);")
                .expect("the schema parses");
        let sql = "SELECT 1 FROM t WHERE (a > 1 AND b > 1) AND
            (c > 1 AND EXISTS (SELECT 1 FROM t AS o WHERE o.a = t.d))";
        let query = Parser::new(&PostgreSqlDialect {})
            .try_with_sql(sql)
            .expect("it lexes")
            .parse_query()
            .expect("it parses");
        let SetExpr::Select(select) = query.body.as_ref() else { unreachable!("a SELECT") };
        let mut terms = Vec::new();
        let mut open: Vec<&Expr> = select.selection.iter().collect();
        while let Some(expression) = open.pop() {
            match expression {
                Expr::BinaryOp { left, op: BinaryOperator::And, right } => {
                    open.extend([left.as_ref(), right.as_ref()]);
                }
                Expr::Nested(inner) => open.push(inner),
                term => terms.push(term),
            }
        }
        assert_eq!(terms.len(), 4);
        let context =
            ExpressionContext::new(&query, &database, IdentifierCase::Folded).expect("it binds");
        let reader = context.truth_reader();
        for &term in &terms {
            let others: Vec<_> = terms
                .iter()
                .filter(|other| !core::ptr::eq(**other, term))
                .map(|expression| Assumption::Expression { expression, outcomes: Outcomes::TRUE })
                .collect();
            reader.truth_under(term, &others).expect("it reads");
        }
        let kept = reader.kept.borrow();
        assert_eq!(kept.as_ref().map(|truth| truth.settled_groups.len()), Some(4));
    }

    /// The checks of a table a nested query reads are settled once however
    /// many outer facts the query is read under, and each read answers as one
    /// sharing nothing does.
    #[test]
    fn a_reader_settles_the_checks_of_a_nested_table_once() {
        let database = ParserDB::parse(
            &PostgreSqlDialect {},
            "CREATE TABLE t (a INT, b INT);
            CREATE TABLE o (x INT NOT NULL CHECK (x > 5), y INT NOT NULL, CHECK (y > x));",
        )
        .expect("the schema parses");
        let sql = "SELECT 1 FROM t WHERE a = 3 AND a = 9 AND b < 4
            AND EXISTS (SELECT 1 FROM o WHERE o.x = t.a AND o.y = t.b)";
        let query = Parser::new(&PostgreSqlDialect {})
            .try_with_sql(sql)
            .expect("it lexes")
            .parse_query()
            .expect("it parses");
        let SetExpr::Select(select) = query.body.as_ref() else { unreachable!("a SELECT") };
        let mut terms = Vec::new();
        let mut open: Vec<&Expr> = select.selection.iter().collect();
        while let Some(expression) = open.pop() {
            if let Expr::BinaryOp { left, op: BinaryOperator::And, right } = expression {
                open.extend([left.as_ref(), right.as_ref()]);
            } else {
                terms.push(expression);
            }
        }
        let (exists, facts) = terms.split_first().expect("it has terms");
        assert!(matches!(exists, Expr::Exists { .. }));
        assert_eq!(facts.len(), 3);
        let context =
            ExpressionContext::new(&query, &database, IdentifierCase::Folded).expect("it binds");
        let reader = context.truth_reader();
        for expression in facts {
            let assumed = [Assumption::Expression { expression, outcomes: Outcomes::TRUE }];
            assert_eq!(
                reader.truth_under(exists, &assumed),
                context.truth_under(exists, &assumed),
                "{expression}"
            );
        }
        let kept = reader.kept.borrow();
        assert_eq!(kept.as_ref().map(|truth| truth.nested.bases_kept()), Some(1));
    }

    /// The reads of `exists`, the first term of the `WHERE` clause of `sql`,
    /// under each other term alone and under all of them, each checked against
    /// a read sharing nothing, with how many answers of nested queries the
    /// reader kept.
    fn nested_reads(database: &ParserDB, sql: &str) -> (Vec<ExpressionTruth>, usize) {
        let query = Parser::new(&PostgreSqlDialect {})
            .try_with_sql(sql)
            .expect("it lexes")
            .parse_query()
            .expect("it parses");
        let SetExpr::Select(select) = query.body.as_ref() else { unreachable!("a SELECT") };
        let mut terms = Vec::new();
        let mut open: Vec<&Expr> = select.selection.iter().collect();
        while let Some(expression) = open.pop() {
            if let Expr::BinaryOp { left, op: BinaryOperator::And, right } = expression {
                open.extend([right.as_ref(), left.as_ref()]);
            } else {
                terms.push(expression);
            }
        }
        let (exists, facts) = terms.split_first().expect("it has terms");
        assert!(matches!(exists, Expr::Exists { .. }));
        let assumed: Vec<_> = facts
            .iter()
            .map(|expression| Assumption::Expression { expression, outcomes: Outcomes::TRUE })
            .collect();
        let context =
            ExpressionContext::new(&query, database, IdentifierCase::Folded).expect("it binds");
        let reader = context.truth_reader();
        let outcomes = assumed
            .chunks(1)
            .chain([assumed.as_slice()])
            .map(|assumed| {
                let read = reader.truth_under(exists, assumed).expect("it reads");
                assert_eq!(Ok(read), context.truth_under(exists, assumed), "{sql}");
                read
            })
            .collect();
        let kept = reader.kept.borrow();
        (outcomes, kept.as_ref().map_or(0, |truth| truth.nested.answers_kept()))
    }

    /// A nested query is read again only under other facts about the values
    /// it reads.
    #[test]
    fn a_reader_reads_a_nested_query_once_per_facts_it_reads() {
        let database = ParserDB::parse(
            &PostgreSqlDialect {},
            "CREATE TABLE t (a INT); CREATE TABLE s (b INT, c INT); CREATE TABLE o (x INT NOT NULL);",
        )
        .expect("the schema parses");
        let (_, unread) = nested_reads(
            &database,
            "SELECT 1 FROM t CROSS JOIN s WHERE EXISTS (SELECT 1 FROM o WHERE o.x = t.a)
                AND b IS NOT NULL AND c IS NULL",
        );
        assert_eq!(unread, 1);
        let (_, read) = nested_reads(
            &database,
            "SELECT 1 FROM t CROSS JOIN s WHERE EXISTS (SELECT 1 FROM o WHERE o.x = t.a)
                AND a = 3 AND a = 9 AND c < 4",
        );
        assert!(read > 1, "{read}");
    }

    /// What a value the nested query does not read implies of those it reads
    /// still narrows it.
    #[test]
    fn a_nested_query_is_read_under_what_an_unread_value_implies() {
        let database = ParserDB::parse(
            &PostgreSqlDialect {},
            "CREATE TABLE t (a INT, b INT, c INT); CREATE TABLE o (x INT NOT NULL);",
        )
        .expect("the schema parses");
        let (outcomes, _) = nested_reads(
            &database,
            "SELECT 1 FROM t WHERE EXISTS (SELECT 1 FROM o WHERE t.a > t.b)
                AND a < c AND c < b",
        );
        let [first, second, both] = outcomes[..] else { unreachable!("three reads") };
        assert!(first.outcomes.truth && second.outcomes.truth, "{first:?} {second:?}");
        assert!(!both.outcomes.truth, "{both:?}");
    }

    /// A read nesting a query shares the groups nesting none, and keeps one
    /// again when it numbers the collations of that group otherwise.
    #[test]
    fn a_memo_shares_groups_with_reads_nesting_a_query() {
        let database = ParserDB::parse(
            &PostgreSqlDialect {},
            "CREATE COLLATION german (provider = icu, locale = 'de');
            CREATE COLLATION french (provider = icu, locale = 'fr');
            CREATE TABLE g (id INT, t TEXT COLLATE german);
            CREATE TABLE f (id INT, t TEXT COLLATE french);
            CREATE TABLE u (a INT, c TEXT, CHECK (a > 0), CHECK (c > 'x' COLLATE german));",
        )
        .expect("the schema parses");
        let parse = |sql: &str| {
            let parser = Parser::new(&PostgreSqlDialect {});
            parser.try_with_sql(sql).expect("it lexes").parse_expr().expect("it parses")
        };
        let table = database.table_by_stored_identity(None, "u").expect("the table exists");
        let checks: Vec<_> = table.check_constraints(&database).expect("held").collect();
        let case = IdentifierCase::AsWritten;
        let memo = TruthMemo::new();
        let above = parse("a > (SELECT 5)");
        let assumed = Assumption::Expression { expression: &above, outcomes: Outcomes::TRUE };
        let (positive, collated) = (Assumption::Check(checks[0]), Assumption::Check(checks[1]));
        let steps = [
            ("a > 0 OR EXISTS (SELECT 1 FROM g)", alloc::vec![positive], (1, 1)),
            ("a > 0", alloc::vec![positive], (1, 0)),
            ("a > 3 AND a > (SELECT 1)", alloc::vec![positive, assumed], (1, 0)),
            ("c > 'x' COLLATE german", alloc::vec![collated], (1, 0)),
            (
                "c > 'x' COLLATE german OR EXISTS (SELECT 1 FROM g WHERE g.t = 'y')",
                alloc::vec![collated],
                (2, 1),
            ),
            (
                "c > 'x' COLLATE french OR EXISTS (SELECT 1 FROM f, g WHERE f.t = 'y' AND g.t = 'y')",
                alloc::vec![collated],
                (2, 2),
            ),
            ("c > 'x' COLLATE german", alloc::vec![collated], (2, 2)),
        ];
        for (sql, assumptions, expected) in steps {
            let read = parse(sql);
            assert_eq!(
                table.truth_under_memoized(&database, &read, case, &assumptions, &memo),
                table.truth_under(&database, &read, case, &assumptions),
                "{sql}"
            );
            let groups = memo.groups.borrow();
            let collations: usize = groups.values().map(|kept| kept.collations.len()).sum();
            assert_eq!((groups.len(), collations), expected, "{sql}");
        }
    }
}
