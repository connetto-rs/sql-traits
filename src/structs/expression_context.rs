//! The facts each expression node of one query takes.

mod sqlite;

use alloc::{borrow::Cow, boxed::Box, collections::BTreeMap, rc::Rc, string::ToString, vec::Vec};
use core::{cell::RefCell, ops::ControlFlow, ptr, sync::atomic::Ordering};

use sql_values::postgres::{BuiltinType, number_literal_type};
use sqlparser::{
    ast::{
        AccessExpr, ArgMode, BinaryOperator, CaseWhen, CastKind, ColumnDef, DataType,
        DuplicateTreatment, Expr, Function, FunctionArg, FunctionArgExpr, FunctionArgumentClause,
        FunctionArguments, Ident, InTarget, LikeKind, ObjectName, ObjectNamePart, Query, Select,
        Statement, Subscript, TableFactor, UnaryOperator, Value, Visitor,
    },
    dialect::SQLiteDialect,
};
use sqlparser_expr_eval::{
    CoercionStep, Volatility, literal_type,
    syntax::{argument_expression, signed_number, unnest},
};

use crate::{
    errors::{ColumnReference, LookupError, Misapplied, Unresolved},
    impls::{
        BodyPath,
        dql::{
            ColumnOrigin, RelationSlot,
            definition_graph::{
                ScopeCursor, StoredQuery,
                reference_sites::{SiteRule, SiteRules, UnheldName, is_system_column},
            },
            scoped_roots::{ScopedRoot, is_input},
        },
    },
    structs::{
        AggregateKind, Assumption, CallResolution, ColumnBinding, ColumnDefinition,
        ColumnDefinitionScope, ColumnScope, Definition, DefinitionSource, ExpressionScope,
        ExpressionTruth, FunctionKind, FunctionResultType, IdentifierCase, OperandType,
        OperatorResolution, PlPgSqlScope, PlPgSqlVariable, QueryOutput, SelectedOperator,
        TargetName, TruthReader, TypeKind, VariableKind,
        plpgsql_flow::{FlowPoint, Reached, Round, Row, is_record, join},
        plpgsql_scope::stored_parts,
    },
    traits::{
        ColumnLike, DataTypeLike, DatabaseLike, DialectLike, FunctionLike, OperatorLike, Relation,
        TableLike, TriggerLike, TypeModifier, UserDefinedTypeLike, ViewLike,
    },
    utils::{
        call_sites::{ExpressionForm, expression_form, keyword_call},
        call_typing::{
            Matched, WrittenName, called_name, called_object_name, is_row_call, reached_by_name,
            resolve_function, takes_row, typed_input, written_argument_names, written_names,
        },
        coercion::{
            CommonType, Context, assignment, base, canonical_owned, facts, select_common_type,
            type_name,
        },
        identifier_resolution::{identifiers_match, name_parts, stored_identifier},
        numeric_literal::{number_digits, parse_integer},
        object_name::{PG_CATALOG, RoutinePath, reaches_unheld_schema, type_search_path},
        operator_typing::resolve_operator,
        postgres_format_type::format_type_in,
        postgres_types::PgType,
        type_modifier,
        walk::{Walk, walk, walk_expressions},
    },
};

mod assignments;
mod common_types;
mod joins;
mod set_operations;
pub use assignments::{AssignedValue, AssignmentResolution, ColumnAssignment};
pub use common_types::{CommonTypeApplication, CommonTypeInput, CommonTypeResolution};
pub use joins::JoinComparison;

/// The binding and type of every expression node of one borrowed query, as
/// PostgreSQL derives them in the scope the node sits in.
///
/// Over a SQLite database the types are SQLite's, [`OperandType::Sqlite`]
/// with the affinity and storage classes of each node, as
/// <https://www.sqlite.org/datatype3.html> defines them.
///
/// A node is answered by identity, so a node borrowed from a copy of the
/// query is refused with [`LookupError::ExpressionNotInQuery`].
///
/// # Example
///
/// ```rust
/// use sql_traits::prelude::*;
/// use sqlparser::{
///     ast::{SelectItem, SetExpr, Statement},
///     dialect::PostgreSqlDialect,
///     parser::Parser,
/// };
///
/// let db = ParserDB::parse(&PostgreSqlDialect {}, "CREATE TABLE docs (title VARCHAR(5));")?;
/// let parsed = Parser::parse_sql(&PostgreSqlDialect {}, "SELECT title, 1 FROM docs")?;
/// let Statement::Query(query) = &parsed[0] else { unreachable!() };
/// let context = ExpressionContext::new(query, &db, IdentifierCase::Folded)?;
/// let SetExpr::Select(select) = query.body.as_ref() else { unreachable!() };
/// let types = select
///     .projection
///     .iter()
///     .map(|item| {
///         let SelectItem::UnnamedExpr(expression) = item else { unreachable!() };
///         context.type_of(expression)
///     })
///     .collect::<Vec<_>>();
/// let varchar = TargetName::new("varchar", false).with_schema("pg_catalog", false);
/// let int4 = TargetName::new("int4", false).with_schema("pg_catalog", false);
/// assert_eq!(
///     types,
///     [
///         Ok(OperandType::Known { type_name: varchar, typmod: Some(9) }),
///         Ok(OperandType::Known { type_name: int4, typmod: None }),
///     ]
/// );
/// # Ok::<(), sql_traits::errors::Error>(())
/// ```
pub struct ExpressionContext<'query, 'db, DB: DatabaseLike> {
    database: &'db DB,
    scope: ColumnScope<'query, 'db, DB>,
    /// The address of every expression node of the query, sorted.
    nodes: Vec<usize>,
    /// The address of every `ARRAY[...]` node a cast is written over, with
    /// the cast's type, sorted by address.
    array_casts: Vec<(usize, DataType)>,
    /// The address of every `VALUES` list PostgreSQL stores row by row,
    /// sorted.
    direct_values: Vec<usize>,
    /// The address of every set operation of the query, sorted.
    set_operations: Vec<usize>,
    /// The untyped literals an operand of a set operation or the query of an
    /// `INSERT` outputs, with what its query resolves each to, by address,
    /// sorted.
    consumed_outputs: Vec<(usize, set_operations::ConsumedOutput)>,
    /// The address of every column reference of the query, with the rule its
    /// clause resolves it by, sorted by address.
    sites: Vec<(usize, Option<SiteRule>)>,
    /// The address of the qualifier of every `relation.*` a call of the query
    /// passes, with the scope its clause reads relations in, sorted by
    /// address.
    whole_rows: Vec<(usize, Option<ScopeCursor>)>,
    case: IdentifierCase,
    /// The types the positional parameters `$n` take.
    parameters: Parameters<'db>,
    /// The function whose body the context types.
    function: Option<&'db DB::Function>,
    /// The type of `VALUE` in a domain constraint.
    value: Option<OperandType<'db>>,
    /// What the deparsed text of a stored expression pins when PostgreSQL
    /// parses it again.
    pins: Option<&'query (dyn ReparsePins<DB> + 'query)>,
    /// The PL/pgSQL variables the expression reaches, and the path its body
    /// runs it under.
    variables: Option<&'query PlPgSqlScope<'query, 'db, DB>>,
    /// The table the trigger running the body fires on, whose rows `NEW`
    /// and `OLD` hold in place of those of every trigger executing the
    /// function.
    fired_on: Option<&'db DB::Table>,
    declared_columns: Option<&'query [ColumnDef]>,
    /// Whether the database is SQLite's, whose affinity and storage classes
    /// the context derives in place of PostgreSQL's types.
    sqlite: bool,
    /// The type [`Self::type_of`] derived for each node it typed, by address,
    /// so that typing an operator chain types each node of it once.
    types: RefCell<BTreeMap<usize, OperandType<'static>>>,
    /// The type derived for each node of a stored query, shared with the
    /// contexts typing the stored queries below, so that a chain of views
    /// types each node of it once.
    stored_types: Rc<RefCell<BTreeMap<StoredNode, OperandType<'static>>>>,
}

/// A node of a stored query, and how the query reading it takes its type.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct StoredNode {
    /// The address of the node.
    node: usize,
    /// The address of the database the stored query reads.
    database: usize,
    /// Whether the type is the one the consumer of the node's query reads,
    /// as [`ExpressionContext::consumed_type`] answers it.
    consumed: bool,
}

/// The types the positional parameters `$n` of a context take.
enum Parameters<'db> {
    /// The type of each input parameter of the function whose body the
    /// context types, in the order `$n` counts them.
    Declared(Vec<OperandType<'db>>),
    /// Those of a query [`ExpressionContext::new`] types or an expression
    /// under [`ExpressionScope::Empty`], declaring none, which PostgreSQL
    /// resolves as it resolves an unknown-type literal.
    Undeclared,
    /// None, as in a stored expression or view, where PostgreSQL refuses
    /// `$n`.
    Refused,
}

impl<'db> Parameters<'db> {
    /// The type of the input parameter at `ordinal` a function body
    /// declares, `None` outside a function body or past its inputs.
    fn declared(&self, ordinal: usize) -> Option<&OperandType<'db>> {
        match self {
            Self::Declared(types) => types.get(ordinal),
            Self::Undeclared | Self::Refused => None,
        }
    }
}

/// An application of an operator, by the address of the node applying it
/// and its position among that node's applications.
pub(crate) type Site = (usize, usize);

/// The definitions of a record reaching a field read, each with the type it
/// gives the field, and the round solving the rows the read stands in.
type RecordCandidates<'r, 'db, DB> =
    (Vec<(Definition<'r, 'r, DB>, Option<OperandType<'db>>)>, Option<&'r Round<'r>>);

/// The outputs of a `SELECT`, each with its type, `None` for a `SELECT` the
/// context derived no scope for.
type SelectOutputs<'s, 'query, 'db, DB> =
    Option<Vec<(QueryOutput<'s, 'query, 'db, DB>, OperandType<'s>)>>;

/// The fields of a whole row, each with its definition, the binding a
/// reference to it reaches and its type, `None` when its relation's columns
/// are not enumerated.
type WholeRowFields<'s, 'query, 'db, DB> =
    Option<Vec<(ColumnDefinition<'s, 'query, 'db, DB>, ColumnBinding<'s>, OperandType<'s>)>>;

/// Whether `variable` is a trigger function's `NEW` or `OLD`.
fn is_trigger_row(variable: &PlPgSqlVariable<'_>) -> bool {
    *variable.kind() == VariableKind::Trigger && matches!(variable.name(), "new" | "old")
}

/// The outputs of `statement`, the query a record's row comes from, typed
/// under `scope` in `round`: each up to the first output whose name is not
/// modeled or an unexpanded wildcard, by stored name, with `None` for one
/// whose type read a record field `round` leaves untyped. A statement other
/// than a query, whose outputs the model does not record, outputs nothing.
///
/// # Errors
///
/// Returns the relation-name lookup errors building the query's context.
pub(crate) fn row_of<DB: DatabaseLike>(
    statement: &Statement,
    scope: &PlPgSqlScope<'_, '_, DB>,
    case: IdentifierCase,
    round: &Round<'_>,
) -> Result<Row, LookupError> {
    let Statement::Query(query) = statement else { return Ok(Vec::new()) };
    let database = scope.database();
    let scope = ExpressionScope::PlPgSql(scope);
    let context = ExpressionContext::for_root(ScopedRoot::Query(query), &scope, database, case)?;
    let mut row = Vec::new();
    for output in context.query_outputs(query) {
        let QueryOutput::Column { name: Some((name, quoted)), definition, .. } = output else {
            break;
        };
        round.untyped.store(false, Ordering::Relaxed);
        // The type borrows from the query's context, which ends here, so its
        // name is copied out.
        let data_type = match context.output_type(definition)? {
            OperandType::Known { type_name, typmod } => {
                OperandType::Known { type_name: type_name.into_owned(), typmod }
            }
            _ => OperandType::Unknown,
        };
        let typed = !round.untyped.load(Ordering::Relaxed);
        row.push((stored_identifier(name, quoted).into_owned(), typed.then_some(data_type)));
    }
    Ok(row)
}

/// What the text PostgreSQL deparses a stored expression into pins when
/// `ALTER COLUMN ... TYPE` has it parsed again: the previous type of each
/// retyped column while the old selections are read, the operator each
/// application and the function each call selected then, the casts the
/// deparse writes around the operands and arguments those selections
/// converted and in place of a call read as a cast, and the schema it
/// qualifies an operator or a function with that its name alone would not
/// reach.
pub(crate) trait ReparsePins<DB: DatabaseLike> {
    /// The type a reference to the column `column` reads as, in place of
    /// the column's own.
    fn column_type(&self, column: &str, quoted: bool) -> Option<&DataType>;
    /// Whether the application at `site` may select `operator`.
    fn admits(&self, site: Site, operator: &DB::Operator) -> bool;
    /// The type the left operand, when `left`, or the right operand of the
    /// application at `site` is cast to.
    fn operand(&self, site: Site, left: bool) -> Option<&OperandType<'static>>;
    /// The schema the name of the operator the application at `site`
    /// applies is qualified with.
    fn schema(&self, site: Site) -> Option<(&str, bool)>;
    /// Whether the call whose node sits at `call` may select `function`.
    fn admits_call(&self, call: usize, function: &DB::Function) -> bool;
    /// The type argument `index` of the call whose node sits at `call` is
    /// cast to.
    fn argument(&self, call: usize, index: usize) -> Option<&OperandType<'static>>;
    /// The schema the called name of the call whose node sits at `call` is
    /// qualified with.
    fn call_schema(&self, call: usize) -> Option<(&str, bool)>;
    /// The type the call whose node sits at `call` is deparsed as a cast to,
    /// for a call read as a cast.
    fn cast(&self, call: usize) -> Option<&TargetName<'static>>;
}

/// One operator PostgreSQL applies to evaluate an expression node, with the
/// nodes its operands come from and the overload it selects.
#[derive(Debug, Clone)]
pub struct OperatorApplication<'node, 'db, DB: DatabaseLike> {
    name: TargetName<'node>,
    left: Option<&'node Expr>,
    right: Operand<'node, 'db, DB>,
    resolution: OperatorResolution<'db, DB>,
    /// Why PostgreSQL refuses the application, with the type of each operand
    /// the selection weighed, the left one first.
    refused: Option<Refused>,
}

/// Where the right operand of an operator application comes from.
#[derive(Debug, Clone)]
pub enum Operand<'node, 'db, DB: DatabaseLike> {
    /// The value of this node.
    Node(&'node Expr),
    /// Each element of an array, the application holding when it holds for
    /// any of them, as `op ANY (array)` and a collapsed `IN` list apply it.
    Any(ArraySource<'node>),
    /// Each element of an array, the application holding when it holds for
    /// all of them, as `op ALL (array)` and a collapsed `NOT IN` list apply
    /// it.
    All(ArraySource<'node>),
    /// Output column `column`, counted from zero, of `query`, read from
    /// each row the subquery returns, as `[NOT] IN`, `op ANY|SOME|ALL` and
    /// `[NOT] [I]LIKE ANY` over a subquery apply it, the node telling
    /// whether one row or every row must hold.
    Output {
        /// The subquery.
        query: &'node Query,
        /// The position of the output column among the subquery's.
        column: usize,
    },
    /// What a call PostgreSQL's grammar inserts returns, as the
    /// `pg_catalog.like_escape` over the pattern of `LIKE ... ESCAPE` and the
    /// `pg_catalog.similar_to_escape` over the pattern of `SIMILAR TO`.
    Call(Box<CallApplication<'node, 'db, DB>>),
}

/// One function PostgreSQL calls to evaluate an expression node, with the
/// nodes its arguments come from and the function it selects.
#[derive(Debug, Clone)]
pub struct CallApplication<'node, 'db, DB: DatabaseLike> {
    name: TargetName<'node>,
    arguments: Vec<&'node Expr>,
    resolution: CallResolution<'db, DB>,
    /// Why PostgreSQL refuses the call.
    refused: Option<CallRefusal>,
}

impl<'node, 'db, DB: DatabaseLike> CallApplication<'node, 'db, DB> {
    /// Returns the function name PostgreSQL looks up, as the query writes it
    /// or, for a call its grammar inserts, qualified with `pg_catalog`.
    #[must_use]
    pub const fn name(&self) -> &TargetName<'node> {
        &self.name
    }

    /// Returns the nodes the arguments come from, in the order the call
    /// writes them.
    #[must_use]
    pub fn arguments(&self) -> &[&'node Expr] {
        &self.arguments
    }

    /// Returns what PostgreSQL does with the call, its arguments typed as
    /// [`ExpressionContext::type_of`] types their nodes.
    #[must_use]
    pub const fn resolution(&self) -> &CallResolution<'db, DB> {
        &self.resolution
    }

    /// The name looked up and why PostgreSQL refuses the call, for a call
    /// PostgreSQL refuses.
    pub(crate) fn into_refusal(self) -> Option<(TargetName<'node>, CallRefusal, Vec<&'node Expr>)> {
        Some((self.name, self.refused?, self.arguments))
    }

    /// The SQLSTATE PostgreSQL refuses the call with while it parses it.
    pub(crate) fn refusal(&self) -> Option<sqlstate::SqlState> {
        self.refused.as_ref().map(CallRefusal::sqlstate)
    }
}

/// The array an [`Operand::Any`] or [`Operand::All`] compares against.
#[derive(Debug, Clone)]
pub enum ArraySource<'node> {
    /// The array this node evaluates to.
    Node(&'node Expr),
    /// The array PostgreSQL builds from these nodes, each converted to their
    /// common type, as it collapses the constant elements of an `IN` list.
    Built(Vec<&'node Expr>),
}

impl<'node, 'db, DB: DatabaseLike> OperatorApplication<'node, 'db, DB> {
    /// Returns the operator name PostgreSQL looks up, schema-qualified when
    /// the query writes `OPERATOR(schema.op)`.
    #[must_use]
    pub const fn name(&self) -> &TargetName<'node> {
        &self.name
    }

    /// Returns the node the left operand comes from, or `None` for a prefix
    /// operator.
    #[must_use]
    pub const fn left(&self) -> Option<&'node Expr> {
        self.left
    }

    /// Returns where the right operand comes from.
    #[must_use]
    pub const fn right(&self) -> &Operand<'node, 'db, DB> {
        &self.right
    }

    /// Returns what PostgreSQL does with the invocation, its operands typed
    /// as [`ExpressionContext::type_of`] types their nodes.
    #[must_use]
    pub const fn resolution(&self) -> &OperatorResolution<'db, DB> {
        &self.resolution
    }

    /// The name looked up, why PostgreSQL refuses the application and the
    /// type of each operand the selection weighed, the left one first, for
    /// an application PostgreSQL refuses.
    pub(crate) fn into_refusal(self) -> Option<(TargetName<'node>, Refused)> {
        Some((self.name, self.refused?))
    }

    /// The SQLSTATE PostgreSQL refuses the application with while it parses
    /// it, the call its grammar inserts for the right operand refused first.
    pub(crate) fn refusal(&self) -> Option<sqlstate::SqlState> {
        if let Operand::Call(call) = &self.right
            && let Some(sqlstate) = call.refusal()
        {
            return Some(sqlstate);
        }
        self.refused.as_ref().map(|(reason, _)| reason.sqlstate())
    }
}

/// Why PostgreSQL refuses an application or a call, and the type of each
/// operand or argument it weighed.
pub(crate) type Refused = (Unresolved, Vec<Box<str>>);

/// Why PostgreSQL refuses a call.
#[derive(Debug, Clone)]
pub(crate) enum CallRefusal {
    /// No function, or no single one, takes the arguments, typed as the
    /// selection weighed them.
    Unresolved(Refused),
    /// The call writes clauses the function it selects refuses, or clauses
    /// no call may combine.
    Misapplied(Misapplied),
}

impl CallRefusal {
    const fn sqlstate(&self) -> sqlstate::SqlState {
        match self {
            Self::Unresolved((reason, _)) => reason.sqlstate(),
            Self::Misapplied(rule) => rule.sqlstate(),
        }
    }
}

/// How PostgreSQL evaluates a node, by the operators it applies.
enum Form<'node> {
    /// These applications, in the order PostgreSQL builds them, and what the
    /// node returns of them.
    Applies(Vec<Applied<'node>>, Returns),
    /// `[NOT] IN` over a list, whose applications depend on the types of its
    /// elements and the columns they reference.
    InList {
        /// The node tested for membership.
        left: &'node Expr,
        /// The listed nodes.
        elements: &'node [Expr],
        /// Whether the list is `NOT IN`.
        negated: bool,
    },
    /// `[NOT] IN`, `op ANY|SOME|ALL` or `[NOT] [I]LIKE ANY` over a
    /// subquery, which applies `name` to each field of the tested row, or
    /// to the tested value, and the output column of the subquery it meets.
    Sublink {
        /// The operator name, `=` for `[NOT] IN`.
        name: TargetName<'node>,
        /// The tested row or value.
        left: &'node Expr,
        /// The subquery.
        query: &'node Query,
    },
}

/// What a node returns of the operators it applies.
#[derive(Clone, Copy)]
enum Returns {
    /// The result of its one operator, as an `OpExpr`, and nothing the
    /// context derives for a node applying none.
    Result,
    /// `bool`, when every operator returns `bool`, as a `DistinctExpr`, a
    /// `NullTest`, a `ScalarArrayOpExpr`, a `RowCompareExpr` and the
    /// `AND`/`OR` joining several do.
    Bool,
    /// Its one operator's left operand as that operator converts it, as a
    /// `NullIfExpr`.
    FirstOperand,
}

/// The applications a node holds and what it returns of them.
type Applications<'node, 'db, DB> = (Vec<OperatorApplication<'node, 'db, DB>>, Returns);

/// What PostgreSQL does with the elements of an `IN` list it may build into
/// one array.
pub(crate) enum Collapse<'a> {
    /// It builds them into one array of elements of this type.
    Into(OperandType<'a>),
    /// It compares with each of them apart.
    Apart,
    /// A type that decides it is unknown.
    Unknown,
}

/// An operator name applied to operand nodes.
struct Applied<'node> {
    name: TargetName<'node>,
    left: Option<&'node Expr>,
    right: Right<'node>,
}

impl<'node> Applied<'node> {
    /// `name`, from `pg_catalog` or the search path, applied to `left` and
    /// `right`.
    fn named(name: &'static str, left: Option<&'node Expr>, right: &'node Expr) -> Self {
        Self { name: TargetName::new(name, false), left, right: Right::Node(right) }
    }
}

/// Where the right operand of an applied operator comes from.
enum Right<'node> {
    /// The value of this node.
    Node(&'node Expr),
    /// Each element of the array this node evaluates to.
    Elements(&'node Expr, Quantifier),
    /// What the `pg_catalog` function of this name returns of these nodes.
    Call(&'static str, Vec<&'node Expr>),
}

/// Whether an operator applied to an array's elements must hold for one of
/// them or for all.
#[derive(Clone, Copy)]
enum Quantifier {
    Any,
    All,
}

impl Quantifier {
    /// The operand comparing with each element of `source`.
    const fn over<'db, DB: DatabaseLike>(self, source: ArraySource<'_>) -> Operand<'_, 'db, DB> {
        match self {
            Self::Any => Operand::Any(source),
            Self::All => Operand::All(source),
        }
    }
}

impl<'query, 'db, DB: DatabaseLike> ExpressionContext<'query, 'db, DB> {
    /// Builds the context of `query` over `database`, comparing identifiers
    /// under `case`.
    ///
    /// # Errors
    ///
    /// Returns the lookup errors [`ColumnScope::from_query`] returns.
    pub fn new(
        query: &'query Query,
        database: &'db DB,
        case: IdentifierCase,
    ) -> Result<Self, LookupError> {
        let scope = ColumnScope::from_query(query, database, case)?;
        let sites = scope.site_rules(query);
        Ok(Self::assemble(query, scope, sites, database, case, Parameters::Undeclared, None))
    }

    /// Builds the context of `query`, the definition of a view `database`
    /// stores, its relation names read as bound when the view was created and
    /// its identifiers compared under the catalog's
    /// [`DatabaseLike::identifier_case`].
    ///
    /// # Errors
    ///
    /// Returns the lookup errors [`ColumnScope::from_query`] returns.
    pub(crate) fn for_stored_definition(
        query: &'query Query,
        database: &'db DB,
    ) -> Result<Self, LookupError> {
        let scope = ColumnScope::for_stored_definition(query, database)?;
        let sites = scope.site_rules(query);
        let case = database.identifier_case();
        Ok(Self::assemble(query, scope, sites, database, case, Parameters::Refused, None))
    }

    /// Builds the context of `expression`, written outside a query, over
    /// `database`, its column references reaching what `scope` names and the
    /// relations of the queries it holds, comparing identifiers under
    /// `case`.
    ///
    /// # Errors
    ///
    /// Returns the relation-name lookup errors resolving the queries
    /// `expression` holds runs into.
    ///
    /// # Example
    ///
    /// ```rust
    /// use sql_traits::prelude::*;
    /// use sqlparser::{ast::Expr, dialect::PostgreSqlDialect, parser::Parser};
    ///
    /// let db = ParserDB::parse(&PostgreSqlDialect {}, "CREATE TABLE t (a INT4, b NUMERIC);")?;
    /// let table = db.table_by_target(TargetName::new("t", false), IdentifierCase::Folded)?;
    /// let check = Parser::new(&PostgreSqlDialect {}).try_with_sql("t.a > b")?.parse_expr()?;
    /// let scope = ExpressionScope::Table(table.expect("t exists"));
    /// let context = ExpressionContext::for_expression(&check, &scope, &db, IdentifierCase::Folded)?;
    /// let Expr::BinaryOp { left, .. } = &check else { unreachable!() };
    /// let int4 = TargetName::new("int4", false).with_schema("pg_catalog", false);
    /// assert_eq!(context.type_of(left)?, OperandType::Known { type_name: int4, typmod: None });
    /// # Ok::<(), sql_traits::errors::Error>(())
    /// ```
    pub fn for_expression(
        expression: &'query Expr,
        scope: &ExpressionScope<'query, 'db, DB>,
        database: &'db DB,
        case: IdentifierCase,
    ) -> Result<Self, LookupError> {
        Self::for_root(ScopedRoot::Expression(expression), scope, database, case)
    }

    /// Types an expression over the domain input `value`.
    pub(crate) fn for_value(
        expression: &'query Expr,
        value: OperandType<'db>,
        database: &'db DB,
        case: IdentifierCase,
    ) -> Result<Self, LookupError> {
        let mut context =
            Self::for_expression(expression, &ExpressionScope::Empty, database, case)?;
        context.value = Some(value);
        Ok(context)
    }

    /// Types a bound generation expression against columns awaiting catalog
    /// insertion.
    pub(crate) fn for_declared_columns(
        expression: &'query Expr,
        columns: &'query [ColumnDef],
        database: &'db DB,
        case: IdentifierCase,
    ) -> Result<Self, LookupError> {
        let mut context =
            Self::for_expression(expression, &ExpressionScope::Empty, database, case)?;
        context.declared_columns = Some(columns);
        Ok(context)
    }

    /// Builds the context of `statement`, a query or an `INSERT`, `UPDATE`,
    /// `DELETE` or `MERGE` written outside a query, over `database`, its
    /// column references reaching its own relations first and then what
    /// `scope` names, comparing identifiers under `case`.
    ///
    /// An `UPDATE` reaches its target and its `FROM` relations, a `DELETE`
    /// its target and its `USING` relations, and an `INSERT`'s `RETURNING`
    /// its target, which its `ON CONFLICT DO UPDATE` reaches with the
    /// `excluded` row. A `MERGE` reaches its source and target, except that
    /// `WHEN NOT MATCHED` reaches the source alone and `WHEN NOT MATCHED BY
    /// SOURCE` the target alone. `RETURNING` also reaches the target's `old`
    /// and `new` rows when no relation in reach takes either name. A target
    /// is a table, a foreign table or a plain view, whose row holds the
    /// view's output columns. A statement holds the same scopes behind a
    /// `WITH` and as a data-modifying CTE, whose output is its `RETURNING`
    /// list. Any other statement binds no column reference.
    ///
    /// # Errors
    ///
    /// Returns the relation-name lookup errors resolving the statement runs
    /// into.
    pub fn for_statement(
        statement: &'query Statement,
        scope: &ExpressionScope<'query, 'db, DB>,
        database: &'db DB,
        case: IdentifierCase,
    ) -> Result<Self, LookupError> {
        Self::for_root(ScopedRoot::Statement(statement), scope, database, case)
    }

    /// Builds the context of `root` over `database` under `scope`, comparing
    /// identifiers under `case`.
    ///
    /// # Errors
    ///
    /// Returns the relation-name lookup errors resolving `root` runs into.
    pub(crate) fn for_root(
        root: ScopedRoot<'query>,
        scope: &ExpressionScope<'query, 'db, DB>,
        database: &'db DB,
        case: IdentifierCase,
    ) -> Result<Self, LookupError> {
        match root {
            ScopedRoot::Expression(expression) => {
                Self::scoped(root, expression, scope, database, case)
            }
            ScopedRoot::Query(query) => Self::scoped(root, query, scope, database, case),
            ScopedRoot::Statement(statement) => {
                Self::scoped(root, statement, scope, database, case)
            }
        }
    }

    /// Builds the context of `root`, which `node` is, under `scope`.
    fn scoped<N: Walk + ?Sized>(
        root: ScopedRoot<'query>,
        node: &'query N,
        scope: &ExpressionScope<'query, 'db, DB>,
        database: &'db DB,
        case: IdentifierCase,
    ) -> Result<Self, LookupError> {
        let (column_scope, sites) = ColumnScope::for_root(root, scope, database, case)?;
        let parameters = match scope {
            ExpressionScope::FunctionBody(function) => {
                Parameters::Declared(
                    function
                        .argument_modes()
                        .zip(function.argument_type_names(database))
                        .filter(|(mode, _)| is_input(mode))
                        .map(|(_, name)| declared_type_named(database, &name))
                        .collect(),
                )
            }
            ExpressionScope::Empty => Parameters::Undeclared,
            _ => Parameters::Refused,
        };
        let value = match scope {
            ExpressionScope::DomainValue(data_type) => Some(declared_type(database, data_type)),
            _ => None,
        };
        let mut context =
            Self::assemble(node, column_scope, sites, database, case, parameters, value);
        match scope {
            ExpressionScope::PlPgSql(variables) => context.variables = Some(variables),
            ExpressionScope::FunctionBody(function) => context.function = Some(function),
            _ => {}
        }
        Ok(context)
    }

    /// The context of the nodes of `root`, resolved in `scope` by the rules
    /// `sites` holds.
    fn assemble<N: Walk + ?Sized>(
        root: &N,
        scope: ColumnScope<'query, 'db, DB>,
        sites: SiteRules,
        database: &'db DB,
        case: IdentifierCase,
        parameters: Parameters<'db>,
        value: Option<OperandType<'db>>,
    ) -> Self {
        let mut inventory = common_types::Inventory::default();
        let _ = walk(root, &mut inventory);
        let common_types::Inventory {
            nodes,
            array_casts,
            direct_values,
            set_operations,
            inserted_queries,
        } = inventory.sorted();
        let consumed_outputs = if set_operations.is_empty() && !inserted_queries {
            Vec::new()
        } else {
            set_operations::consumed_outputs(root, &scope)
        };
        let SiteRules { columns: mut sites, mut whole_rows } = sites;
        sites.sort_unstable_by_key(|(address, _)| *address);
        whole_rows.sort_unstable_by_key(|(address, _)| *address);
        Self {
            database,
            scope,
            nodes,
            array_casts,
            direct_values,
            set_operations,
            consumed_outputs,
            sites,
            whole_rows,
            case,
            parameters,
            value,
            pins: None,
            variables: None,
            fired_on: None,
            function: None,
            declared_columns: None,
            sqlite: database.dialect().sqlparser_dialect().is::<SQLiteDialect>(),
            types: RefCell::default(),
            stored_types: Rc::default(),
        }
    }

    /// The context typing as `pins` has PostgreSQL's deparsed text pin it.
    pub(crate) fn pinned(mut self, pins: &'query (dyn ReparsePins<DB> + 'query)) -> Self {
        self.pins = Some(pins);
        self.types.get_mut().clear();
        self
    }

    /// The context typing `NEW` and `OLD` as rows of `table`, when given,
    /// the table the trigger running the body fires on.
    pub(crate) fn fired_on(mut self, table: Option<&'db DB::Table>) -> Self {
        self.fired_on = table;
        self.types.get_mut().clear();
        self
    }

    /// Returns the definition and binding of the column `expression`
    /// references, resolved as the clause holding it resolves it, or `None`
    /// for a node that is no column reference or binds nothing.
    ///
    /// Under [`ExpressionScope::PlPgSql`] a name no relation in reach holds
    /// binds the variable it reaches, or that variable's field when parts
    /// follow its name, with no `FROM` item or column in the binding.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ExpressionNotInQuery`] for a node of another
    /// query, and the lookup errors resolving the reference returns.
    pub fn reference(
        &self,
        expression: &Expr,
    ) -> Result<Option<(ColumnDefinition<'_, 'query, 'db, DB>, ColumnBinding<'_>)>, LookupError>
    {
        self.check(expression)?;
        let parts = match expression {
            Expr::Identifier(ident) => core::slice::from_ref(ident),
            Expr::CompoundIdentifier(parts) => parts.as_slice(),
            _ => return Ok(None),
        };
        let Some(rule) = self.rule(expression) else { return Ok(None) };
        match self.scope.resolve_site(rule, expression)? {
            Some(bound) => Ok(Some(bound)),
            None => Ok(self.variable_reference(parts)),
        }
    }

    /// Returns the PL/pgSQL variable the name of the column reference
    /// `expression` reaches, whether or not a relation in reach binds the
    /// name first, as [`PlPgSqlScope::variable`] reaches it. A node that is
    /// no column reference, and any node outside [`ExpressionScope::PlPgSql`],
    /// reaches none.
    ///
    /// A reference that [`Self::reference`] binds to a column and that also
    /// reaches a variable is one PostgreSQL 18 refuses as ambiguous under
    /// its default `plpgsql.variable_conflict = error`, and binds to one or
    /// the other under `use_column` or `use_variable`.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ExpressionNotInQuery`] for a node of another
    /// query.
    ///
    /// # Example
    ///
    /// ```rust
    /// # fn main() -> Result<(), sql_traits::errors::Error> {
    /// use core::ops::ControlFlow;
    ///
    /// use sql_traits::prelude::*;
    /// use sqlparser::{ast::visit_expressions, dialect::PostgreSqlDialect};
    ///
    /// let db = ParserDB::parse(
    ///     &PostgreSqlDialect {},
    ///     "CREATE TABLE notes (id integer PRIMARY KEY);
    ///      CREATE FUNCTION find_note(id integer) RETURNS integer LANGUAGE plpgsql AS $$
    ///      DECLARE result integer;
    ///      BEGIN
    ///          SELECT notes.id INTO result FROM notes WHERE notes.id = find_note.id;
    ///          RETURN result;
    ///      END $$;",
    /// )?;
    /// let find_note = db
    ///     .function_by_target(TargetName::new("find_note", false), IdentifierCase::AsWritten)?
    ///     .expect("Function should exist");
    /// let body = find_note.plpgsql_sites(&db)?;
    /// let sites = body.sites()?;
    /// let context = sites[0].context(IdentifierCase::Folded)?;
    /// let mut reached = Vec::new();
    /// let _ = visit_expressions(&sites[0].sql(), |expression| {
    ///     let variable = context.variable(expression).expect("a node of the site");
    ///     reached.push((expression.to_string(), variable.map(|found| found.name().to_owned())));
    ///     ControlFlow::<()>::Continue(())
    /// });
    /// // Each qualified name reaches one of the column and the argument.
    /// assert!(reached.contains(&("notes.id".to_owned(), None)));
    /// assert!(reached.contains(&("find_note.id".to_owned(), Some("id".to_owned()))));
    /// # Ok(())
    /// # }
    /// ```
    pub fn variable(&self, expression: &Expr) -> Result<Option<PlPgSqlVariable<'db>>, LookupError> {
        self.check(expression)?;
        let parts = match expression {
            Expr::Identifier(ident) => core::slice::from_ref(ident),
            Expr::CompoundIdentifier(parts) => parts.as_slice(),
            _ => return Ok(None),
        };
        if self.rule(expression).is_none() {
            return Ok(None);
        }
        Ok(self.variables.and_then(|variables| variables.variable(parts)))
    }

    /// Answers what `expression`, a node of the context's root, can evaluate
    /// to where its clause evaluates it, under `assumptions` taking their
    /// outcomes on the same rows.
    ///
    /// Each name reads what the context binds it to, and names bound to one
    /// thing read one value, so `a.x` and a bare `x` reaching the same column
    /// of the same `FROM` item are one value while `t.x` and `u.x` are two.
    /// A column of a table read directly from the rows it stores carries its
    /// type, its domain's checks, its `NOT NULL`, its generated value and the
    /// validated checks of its table over the columns of that reading, each
    /// reading of one table apart. A column of a row the statement builds,
    /// such as a trigger's `NEW`, a rule's `new` or `excluded`, of a table
    /// others inherit from, of a table an outer join of the `FROM` may
    /// null-extend, the join's own `ON` included, and a column read through
    /// a view, a CTE or a subquery carry only their type and domain's checks.
    /// So does a reference reading rows the query builds, in a `RETURNING`
    /// list or outside the `FROM`, `WHERE` and `GROUP BY` of a `SELECT`
    /// grouping by grouping sets, which reads a value apart from the column's
    /// in the rest of the query. Domain checks hold only where the value is
    /// not `NULL`. A parameter, a PL/pgSQL variable, a column a `USING` join
    /// merges and any other name the context types carry their type, and a
    /// variable declared `NOT NULL` carries that too. A name binding nothing
    /// reads as one value of unknown type per name.
    ///
    /// An [`Assumption::Expression`] is a node of the same root, read as the
    /// expression is. An [`Assumption::Check`] holds over each reading of its
    /// table whose stored rows hold its checks. Assumptions that admit no row
    /// together leave no outcome and no error.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ExpressionNotInQuery`] when `expression` or an
    /// assumed expression is not a node of the context's root, and the lookup
    /// errors resolving a reference, a call or a check raises.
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
    /// let db = ParserDB::parse(&PostgreSqlDialect {}, "CREATE TABLE t (x INT, CHECK (x > 5));")?;
    /// let sql = "SELECT 1 FROM t AS a WHERE a.x > 3 AND x < 9";
    /// let statement = Parser::parse_sql(&PostgreSqlDialect {}, sql)?.remove(0);
    /// let Statement::Query(query) = statement else { unreachable!() };
    /// let SetExpr::Select(select) = query.body.as_ref() else { unreachable!() };
    /// let Some(Expr::BinaryOp { left, right, .. }) = &select.selection else { unreachable!() };
    /// let context = ExpressionContext::new(&query, &db, IdentifierCase::Folded)?;
    /// // The check of `t` holds on every row `a` reads, so `a.x > 3` is never false.
    /// let truth = context.truth_under(left, &[])?;
    /// assert_eq!(truth, ExpressionTruth { outcomes: Outcomes::NOT_FALSE, raising: Raising::Never });
    /// // Under `x < 9` true, the same `x` is not `NULL` either.
    /// let assumed = Assumption::Expression { expression: right, outcomes: Outcomes::TRUE };
    /// let truth = context.truth_under(left, &[assumed])?;
    /// assert_eq!(truth, ExpressionTruth { outcomes: Outcomes::TRUE, raising: Raising::Never });
    /// # Ok::<(), sql_traits::errors::Error>(())
    /// ```
    pub fn truth_under(
        &self,
        expression: &Expr,
        assumptions: &[Assumption<'_, DB>],
    ) -> Result<ExpressionTruth, LookupError> {
        crate::structs::site_truth(self, expression, assumptions, &[])
    }

    /// A reader making many [`Self::truth_under`] reads of the context, which
    /// keeps from one read to the next what they share.
    #[must_use]
    pub const fn truth_reader(&self) -> TruthReader<'_, 'query, 'db, DB> {
        TruthReader::new(self)
    }

    /// The most volatile function evaluating `expression`, a node of the
    /// context's root, may run, through a call, an operator, a written cast
    /// or a conversion the catalog inserts, its nested queries and the
    /// functions their `FROM` clauses call included. Its names resolve as
    /// [`Self::truth_under`] resolves them, and a written cast reads the cast
    /// from its operand's type. A call whose function does not resolve counts
    /// as `Volatile`. The functions of a view or a row policy a nested query
    /// reads through do not count.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ExpressionNotInQuery`] for a node of another
    /// root, and the lookup errors resolving a reference, a call, an operator
    /// or a cast raises.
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
    /// use sqlparser_expr_eval::Volatility;
    ///
    /// let db = ParserDB::parse(
    ///     &PostgreSqlDialect {},
    ///     "CREATE TABLE t (x INT);
    ///      CREATE FUNCTION toss(INT) RETURNS BOOL LANGUAGE sql VOLATILE AS 'SELECT random() < 0.5';",
    /// )?;
    /// let sql = "SELECT 1 FROM t WHERE toss(x) AND x::BIGINT > 0";
    /// let statement = Parser::parse_sql(&PostgreSqlDialect {}, sql)?.remove(0);
    /// let Statement::Query(query) = statement else { unreachable!() };
    /// let SetExpr::Select(select) = query.body.as_ref() else { unreachable!() };
    /// let Some(Expr::BinaryOp { left, right, .. }) = &select.selection else { unreachable!() };
    /// let context = ExpressionContext::new(&query, &db, IdentifierCase::Folded)?;
    /// assert_eq!(context.function_volatility(left)?, Volatility::Volatile);
    /// assert_eq!(context.function_volatility(right)?, Volatility::Immutable);
    /// # Ok::<(), sql_traits::errors::Error>(())
    /// ```
    pub fn function_volatility(&self, expression: &Expr) -> Result<Volatility, LookupError> {
        crate::structs::site_function_volatility(self, expression)
    }

    /// Whether `filter`, a node of the context's root, cannot be true where
    /// every column reference of it that `bound` accepts reads `NULL`, as on
    /// a row an outer join extends with nulls. The references are read as
    /// [`Self::truth_under`] reads them, so a filter no row satisfies rejects
    /// as well.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ExpressionNotInQuery`] when `filter` is not a
    /// node of the context's root, and the errors `bound` returns or
    /// resolving a reference, a call or a check raises.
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
    /// let sql = "SELECT 1 FROM t AS a LEFT JOIN t AS b ON true WHERE b.x > 0 AND coalesce(b.x, 0) = 0";
    /// let statement = Parser::parse_sql(&PostgreSqlDialect {}, sql)?.remove(0);
    /// let Statement::Query(query) = statement else { unreachable!() };
    /// let SetExpr::Select(select) = query.body.as_ref() else { unreachable!() };
    /// let Some(Expr::BinaryOp { left, right, .. }) = &select.selection else { unreachable!() };
    /// let context = ExpressionContext::new(&query, &db, IdentifierCase::Folded)?;
    /// let of_b = |reference: &Expr| {
    ///     Ok(matches!(reference, Expr::CompoundIdentifier(parts) if parts[0].value == "b"))
    /// };
    /// assert!(context.rejects_null(left, of_b)?);
    /// assert!(!context.rejects_null(right, of_b)?);
    /// # Ok::<(), sql_traits::errors::Error>(())
    /// ```
    pub fn rejects_null(
        &self,
        filter: &Expr,
        bound: impl Fn(&Expr) -> Result<bool, LookupError>,
    ) -> Result<bool, LookupError> {
        let mut nulls = Vec::new();
        let walked = walk_expressions(filter, |node| {
            match node {
                Expr::Identifier(_) | Expr::CompoundIdentifier(_) => {}
                _ => return ControlFlow::Continue(()),
            }
            match bound(node) {
                Ok(true) => nulls.push(core::ptr::from_ref(node).addr()),
                Ok(false) => {}
                Err(error) => return ControlFlow::Break(error),
            }
            ControlFlow::Continue(())
        });
        if let ControlFlow::Break(error) = walked {
            return Err(error);
        }
        nulls.sort_unstable();
        let truth = crate::structs::site_truth(self, filter, &[], &nulls)?;
        Ok(!truth.outcomes.truth)
    }

    /// What the column reference `expression`, spelled `parts`, which
    /// [`Self::reference`] binds to nothing, stands for, `None` when it reads
    /// something else or nothing tells the scope it sits in.
    pub(crate) fn unheld_name(&self, expression: &Expr, parts: &[Ident]) -> Option<UnheldName> {
        let applies = |table: Option<&DB::Table>, name: &Ident| {
            let target = TargetName::new(&name.value, name.quote_style.is_some());
            self.reached(&target, &[None])
                .is_none_or(|reached| takes_row(self.database, &reached, table, &target))
        };
        let catalog = self.database.catalog_name();
        self.scope.unheld_name(self.rule(expression)?, parts, catalog, &applies)
    }

    /// The PL/pgSQL variable the name `parts` writes, or whose field it names.
    fn variable_reference(
        &self,
        parts: &[Ident],
    ) -> Option<(ColumnDefinition<'_, 'query, 'db, DB>, ColumnBinding<'_>)> {
        let (variable, consumed) = self.variables?.lookup(&stored_parts(parts))?;
        let definition = if consumed < parts.len() {
            ColumnDefinition::VariableField(variable)
        } else {
            ColumnDefinition::Variable(variable)
        };
        Some((definition, ColumnBinding::new(None, None, ColumnOrigin::Unknown, None, None)))
    }

    /// The type of the field of `variable` that `expression` names. A field
    /// of a table's row takes its column's type, a field of a trigger
    /// function's `NEW` or `OLD` the type every table of
    /// [`Self::row_field_types`] agrees on, and a field of a record the type
    /// every definition of [`Self::record_field_types`] agrees on. A field
    /// of a variable of any other composite type stays unknown.
    fn field_type(
        &self,
        variable: &PlPgSqlVariable<'db>,
        expression: &Expr,
    ) -> Result<OperandType<'db>, LookupError> {
        let Some(field) = self.field(expression) else { return Ok(OperandType::Unknown) };
        if is_trigger_row(variable) {
            let types = self.trigger_field_types(field)?;
            let joined = types
                .iter()
                .fold(None, |joined, (_, data_type)| join(joined, Some(data_type.clone())));
            if joined != Some(OperandType::Unknown) {
                return Ok(joined.unwrap_or(OperandType::Unknown));
            }
            let mut joined = None;
            for (_, data_type) in types {
                let OperandType::Known { type_name, typmod } = data_type else {
                    return Ok(OperandType::Unknown);
                };
                let declared = canonical_owned(self.database, PgType::from_target(&type_name));
                let resolved = match base(self.database, &declared) {
                    Ok(Cow::Borrowed(_)) => known(self.database, declared, typmod),
                    Ok(Cow::Owned(base)) => known(self.database, base, None),
                    Err(_) => return Ok(OperandType::Unknown),
                };
                joined = join(joined, Some(resolved));
            }
            return Ok(joined.unwrap_or(OperandType::Unknown));
        }
        if let Some(table) = self.row_table(variable)? {
            return self.column_of(table, field);
        }
        if let Ok(OperandType::Known { type_name, .. }) = variable.data_type() {
            let case = self.database.identifier_case();
            if let Some(view) = self.database.view_by_target(type_name.clone(), case)? {
                return view_column_type(
                    self.database,
                    view,
                    &field.value,
                    field.quote_style.is_some(),
                );
            }
            if let Some(view) =
                self.database.materialized_view_by_target(type_name.clone(), case)?
            {
                return view_column_type(
                    self.database,
                    view,
                    &field.value,
                    field.quote_style.is_some(),
                );
            }
        }
        if !is_record(variable) {
            return Ok(self.composite_field_type(variable, field));
        }
        let (candidates, round) = self.record_candidates(variable, field)?;
        if candidates.is_empty() {
            return Ok(OperandType::Unknown);
        }
        let joined =
            candidates.into_iter().fold(None, |joined, (_, data_type)| join(joined, data_type));
        Ok(joined.unwrap_or_else(|| {
            // Every definition gives a row the round solving the rows has
            // not typed yet, so the output reading the field waits for one
            // that has.
            if let Some(round) = round {
                round.untyped.store(true, Ordering::Relaxed);
            }
            OperandType::Unknown
        }))
    }

    /// The declared type of a composite variable's field.
    fn composite_field_type(
        &self,
        variable: &PlPgSqlVariable<'db>,
        field: &Ident,
    ) -> OperandType<'db> {
        let Ok(OperandType::Known { type_name, .. }) = variable.data_type() else {
            return OperandType::Unknown;
        };
        let identity = canonical_owned(self.database, PgType::from_target(type_name));
        match self.attribute(&identity, field) {
            FieldOf::Held(data_type) => data_type,
            FieldOf::Missing | FieldOf::Scalar | FieldOf::Unknown => OperandType::Unknown,
        }
    }

    /// The attribute `field` of the declared composite type `identity`,
    /// unknown for any other type.
    fn attribute(&self, identity: &PgType, field: &Ident) -> FieldOf<'db> {
        let mut found = FieldOf::Unknown;
        for declared in self.database.user_defined_types() {
            let target = TargetName::new(declared.name(), declared.name_is_quoted())
                .with_schema(declared.schema().unwrap_or("public"), declared.schema_is_quoted());
            if canonical_owned(self.database, PgType::from_target(&target)) != *identity {
                continue;
            }
            if let Some(attributes) = declared.attributes(self.database) {
                found = FieldOf::Missing;
                for attribute in attributes {
                    if attribute.name().is_some_and(|name| {
                        self.database.identifier_case().identifiers_match(
                            name,
                            attribute.name_is_quoted(),
                            &field.value,
                            field.quote_style.is_some(),
                        )
                    }) {
                        return FieldOf::Held(column_type(self.database, attribute.data_type()));
                    }
                }
            }
        }
        found
    }

    /// What `field` is in a value of the canonical type `data_type`, a domain
    /// read through its base type.
    fn field_of(&self, data_type: &PgType, field: &Ident) -> Result<FieldOf<'db>, LookupError> {
        let Ok(data_type) = base(self.database, data_type) else { return Ok(FieldOf::Unknown) };
        if matches!(*data_type, PgType::Array(_) | PgType::UNKNOWN) {
            return Ok(FieldOf::Scalar);
        }
        match facts(self.database, &data_type).and_then(|facts| facts.kind()) {
            Some(TypeKind::Composite) => {}
            Some(TypeKind::Base | TypeKind::Enum | TypeKind::Range | TypeKind::Multirange) => {
                return Ok(FieldOf::Scalar);
            }
            Some(TypeKind::Domain | TypeKind::Pseudo) | None => return Ok(FieldOf::Unknown),
        }
        let PgType::Named(name) = &*data_type else { return Ok(FieldOf::Unknown) };
        let case = self.database.identifier_case();
        let quoted = field.quote_style.is_some();
        let held = if let Some(table) = self.database.table_by_target(name.clone(), case)? {
            table
                .column(&field.to_string(), self.database, case)?
                .map(|column| column_type(self.database, column.data_type(self.database)))
        } else if let Some(view) = self.database.view_by_target(name.clone(), case)? {
            view_column(self.database, view, &field.value, quoted)?
        } else if let Some(view) = self.database.materialized_view_by_target(name.clone(), case)? {
            view_column(self.database, view, &field.value, quoted)?
        } else {
            return Ok(self.attribute(&data_type, field));
        };
        Ok(held.map_or(FieldOf::Missing, FieldOf::Held))
    }

    /// The refusal of the first field `chain` reads after a dot from `root`
    /// that PostgreSQL finds neither as a field nor as a function or cast
    /// taking the value, `None` when it finds each one or a type before a dot
    /// is not known.
    pub(crate) fn unknown_field(
        &self,
        root: &Expr,
        chain: &[AccessExpr],
    ) -> Result<Option<ColumnReference>, LookupError> {
        let mut current = self.type_of(root)?.into_owned();
        for (position, access) in chain.iter().enumerate() {
            let AccessExpr::Dot(Expr::Identifier(field)) = access else { return Ok(None) };
            let Some(input) = typed_input(self.database, &current) else { return Ok(None) };
            let found = self.field_of(&input.0, field)?;
            match found {
                FieldOf::Held(data_type) => {
                    current = data_type.into_owned();
                    continue;
                }
                FieldOf::Unknown => return Ok(None),
                FieldOf::Missing | FieldOf::Scalar => {}
            }
            let type_display = format_type_in(self.database, &input.0);
            let target = TargetName::new(&field.value, field.quote_style.is_some());
            let Some(reached) = self.reached(&target, &[None]) else { return Ok(None) };
            if !matches!(
                resolve_function(self.database, &reached, &[Some(input)], Some(&target)),
                CallResolution::NotFound | CallResolution::Ambiguous(_)
            ) {
                return Ok(None);
            }
            let field_name =
                stored_identifier(&field.value, field.quote_style.is_some()).into_owned();
            if matches!(found, FieldOf::Scalar) {
                return Ok(Some(ColumnReference::FieldOfScalar { field_name, type_display }));
            }
            let row = unnest(root);
            if position == 0
                && self.declared_columns.is_none()
                && self.domain_value(row).is_none()
                && let Some(relation) = name_parts(row).and_then(<[Ident]>::last)
                && self.reference(row)?.is_none()
            {
                // A whole row also holds the system columns of its table.
                return Ok((!is_system_column(field)).then(|| {
                    ColumnReference::Column {
                        column_name: field_name,
                        relation_name: Some(
                            stored_identifier(&relation.value, relation.quote_style.is_some())
                                .into_owned(),
                        ),
                    }
                }));
            }
            return Ok(Some(ColumnReference::Field { field_name, type_display }));
        }
        Ok(None)
    }

    /// The table whose row `variable` is declared as, `None` for a record and
    /// a variable of any other type.
    fn row_table(
        &self,
        variable: &PlPgSqlVariable<'db>,
    ) -> Result<Option<&'db DB::Table>, LookupError> {
        let Ok(OperandType::Known { type_name, .. }) = variable.data_type() else {
            return Ok(None);
        };
        self.database.table_by_target(type_name.clone(), self.database.identifier_case())
    }

    /// The field `expression` names of the variable it reaches, `None` for a
    /// node naming no field.
    fn field<'e>(&self, expression: &'e Expr) -> Option<&'e Ident> {
        let (Expr::CompoundIdentifier(parts), Some(variables)) = (expression, self.variables)
        else {
            return None;
        };
        let (_, consumed) = variables.lookup(&stored_parts(parts))?;
        match parts.as_slice() {
            [.., field] if consumed + 1 == parts.len() => Some(field),
            _ => None,
        }
    }

    /// The type of the column `field` names in `table`, unknown when the
    /// table has no such column.
    fn column_of(
        &self,
        table: &'db DB::Table,
        field: &Ident,
    ) -> Result<OperandType<'db>, LookupError> {
        let column =
            table.column(&field.to_string(), self.database, self.database.identifier_case())?;
        Ok(column.map_or(OperandType::Unknown, |column| {
            column_type(self.database, column.data_type(self.database))
        }))
    }

    /// Returns each trigger relation and the type its `NEW` or `OLD` field
    /// takes when the trigger fires. Table fields take their column types and
    /// view fields take their query output types. Missing fields have
    /// [`OperandType::Unknown`]. Statement-level triggers retain field types
    /// even when the row is `NULL`.
    ///
    /// [`Self::type_of`] answers the type every relation agrees on, and
    /// [`OperandType::Unknown`] when they disagree. Any other node, a field
    /// of a field, and a function no trigger executes answer no relation.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ExpressionNotInQuery`] for a node of another
    /// query, the lookup errors resolving the reference returns, and the
    /// error [`TriggerLike::relation`] returns for a trigger whose relation
    /// does not resolve.
    ///
    /// # Example
    ///
    /// ```rust
    /// # fn main() -> Result<(), sql_traits::errors::Error> {
    /// use sql_traits::prelude::*;
    /// use sqlparser::{ast::Expr, dialect::PostgreSqlDialect};
    ///
    /// let db = ParserDB::parse(
    ///     &PostgreSqlDialect {},
    ///     "CREATE TABLE counted (name integer);
    ///      CREATE TABLE items (name text);
    ///      CREATE FUNCTION audit_row() RETURNS trigger LANGUAGE plpgsql AS $$
    ///      BEGIN EXECUTE 'SELECT ' || NEW.name; RETURN NEW; END $$;
    ///      CREATE TRIGGER on_counted BEFORE INSERT ON counted
    ///          FOR EACH ROW EXECUTE FUNCTION audit_row();
    ///      CREATE TRIGGER on_items BEFORE INSERT ON items
    ///          FOR EACH ROW EXECUTE FUNCTION audit_row();",
    /// )?;
    /// let audit_row = db
    ///     .function_by_target(TargetName::new("audit_row", false), IdentifierCase::AsWritten)?
    ///     .expect("Function should exist");
    /// let body = audit_row.dynamic_execution_sites(&db)?;
    /// let sites = body.sites()?;
    /// let scope = sites[0].scope();
    /// let context =
    ///     ExpressionContext::for_expression(sites[0].command(), &scope, &db, IdentifierCase::Folded)?;
    /// let Expr::BinaryOp { right: name, .. } = sites[0].command() else { panic!("a concatenation") };
    /// assert_eq!(context.type_of(name)?, OperandType::Unknown);
    /// let types: Vec<_> = context
    ///     .row_field_types(name)?
    ///     .into_iter()
    ///     .map(|(relation, field)| {
    ///         let Relation::Table(table) = relation else { panic!("both are tables") };
    ///         (table.table_name(), field)
    ///     })
    ///     .collect();
    /// let int4 = TargetName::new("int4", false).with_schema("pg_catalog", false);
    /// let text = TargetName::new("text", false).with_schema("pg_catalog", false);
    /// assert_eq!(
    ///     types,
    ///     [
    ///         ("counted", OperandType::Known { type_name: int4, typmod: None }),
    ///         ("items", OperandType::Known { type_name: text, typmod: None }),
    ///     ]
    /// );
    /// # Ok(())
    /// # }
    /// ```
    pub fn row_field_types(
        &self,
        expression: &Expr,
    ) -> Result<Vec<(Relation<'db, DB>, OperandType<'db>)>, LookupError> {
        let Some((ColumnDefinition::VariableField(variable), _)) = self.reference(expression)?
        else {
            return Ok(Vec::new());
        };
        match self.field(expression).filter(|_| is_trigger_row(&variable)) {
            Some(field) => self.trigger_field_types(field),
            None => Ok(Vec::new()),
        }
    }

    /// Returns, for a field of a PL/pgSQL record that `expression` names,
    /// each definition of the record that may reach the point the scope
    /// stands at, in the order
    /// [`Reaching::Definitions`](crate::structs::Reaching::Definitions) lists
    /// them, with the type it gives the field.
    ///
    /// A row a query gives the record, through `SELECT ... INTO`, a `FOR`
    /// loop over the query or over a cursor and a `FETCH` from a cursor
    /// declared with its query while the cursor variable holds its own name,
    /// takes the type of the query's first output of that name. The query is
    /// typed under the names it reaches where the body evaluates it, a
    /// cursor's parameters included, and a field of the record it reads
    /// takes the type every row reaching it agrees on, through any loop the
    /// record's own rows go around. A field the query does not output stays
    /// unknown, and so does every field once an output whose name is not
    /// modeled or an unexpanded wildcard comes first. Any other value the
    /// record is given, a dynamic command's row and a statement other than a
    /// query included, gives an unknown type. A definition of one field is
    /// left out, since PostgreSQL converts the value to the type the field
    /// already has, and so is the null of a record never assigned, whose
    /// fields PostgreSQL refuses to read.
    ///
    /// [`Self::type_of`] answers the type every definition listed agrees on,
    /// and [`OperandType::Unknown`] when they disagree or none is listed. A
    /// field of a variable a table's row or any other composite type types,
    /// of a trigger function's `NEW` or `OLD`, which
    /// [`Self::row_field_types`] answers, and of a field, any other node and
    /// an expression outside a PL/pgSQL body list none.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ExpressionNotInQuery`] for a node of another
    /// query, the lookup errors resolving the reference returns, the errors
    /// [`DynamicExecution::reads`](crate::structs::DynamicExecution::reads)
    /// returns computing the body's value flow, and the relation-name lookup
    /// errors building the context of a query a definition reads.
    ///
    /// # Example
    ///
    /// ```rust
    /// # fn main() -> Result<(), sql_traits::errors::Error> {
    /// use sql_traits::prelude::*;
    /// use sqlparser::{ast::Expr, dialect::PostgreSqlDialect};
    ///
    /// let db = ParserDB::parse(
    ///     &PostgreSqlDialect {},
    ///     "CREATE TABLE people (name text);
    ///      CREATE TABLE counted (name integer);
    ///      CREATE FUNCTION greet(p boolean) RETURNS void LANGUAGE plpgsql AS $$
    ///      DECLARE r record;
    ///      BEGIN
    ///          IF p THEN SELECT name INTO r FROM people; ELSE SELECT name INTO r FROM counted; END IF;
    ///          EXECUTE 'SELECT ' || r.name;
    ///      END $$;",
    /// )?;
    /// let greet = db
    ///     .function_by_target(TargetName::new("greet", false), IdentifierCase::AsWritten)?
    ///     .expect("Function should exist");
    /// let body = greet.dynamic_execution_sites(&db)?;
    /// let sites = body.sites()?;
    /// let context = sites[0].context(IdentifierCase::Folded)?;
    /// let Expr::BinaryOp { right: name, .. } = sites[0].command() else { panic!("a concatenation") };
    /// assert_eq!(context.type_of(name)?, OperandType::Unknown);
    /// let types: Vec<_> =
    ///     context.record_field_types(name)?.into_iter().map(|(_, field)| field).collect();
    /// let text = TargetName::new("text", false).with_schema("pg_catalog", false);
    /// let int4 = TargetName::new("int4", false).with_schema("pg_catalog", false);
    /// assert_eq!(
    ///     types,
    ///     [
    ///         OperandType::Known { type_name: text, typmod: None },
    ///         OperandType::Known { type_name: int4, typmod: None },
    ///     ]
    /// );
    /// # Ok(())
    /// # }
    /// ```
    pub fn record_field_types(
        &self,
        expression: &Expr,
    ) -> Result<Vec<(Definition<'query, 'query, DB>, OperandType<'db>)>, LookupError> {
        let Some((ColumnDefinition::VariableField(variable), _)) = self.reference(expression)?
        else {
            return Ok(Vec::new());
        };
        let Some(field) = self.field(expression) else { return Ok(Vec::new()) };
        if is_trigger_row(&variable) || !is_record(&variable) {
            return Ok(Vec::new());
        }
        let (candidates, _) = self.record_candidates(&variable, field)?;
        Ok(candidates
            .into_iter()
            .map(|(definition, data_type)| (definition, data_type.unwrap_or(OperandType::Unknown)))
            .collect())
    }

    /// Returns each output of `select`, a `SELECT` of this context, in
    /// select-list order with every enumerable wildcard expanded in place, as
    /// [`ColumnQueryScope::outputs`](crate::structs::ColumnQueryScope::outputs)
    /// lists the outputs of a query, each with the type [`Self::type_of`]
    /// gives a reference to it.
    ///
    /// A column a wildcard expanded into takes the type of the column it
    /// reads, and an output a select-list expression defines takes the type
    /// of that expression, an untyped literal taking `text`. A
    /// [`QueryOutput::Unexpanded`] entry takes [`OperandType::Unknown`].
    ///
    /// The answer is `None` for a `SELECT` the context derived no scope for,
    /// one of another query included.
    ///
    /// # Errors
    ///
    /// Returns the lookup errors typing an output returns.
    ///
    /// # Example
    ///
    /// ```rust
    /// use sql_traits::prelude::*;
    /// use sqlparser::{
    ///     ast::{SetExpr, Statement},
    ///     dialect::PostgreSqlDialect,
    ///     parser::Parser,
    /// };
    ///
    /// let db =
    ///     ParserDB::parse(&PostgreSqlDialect {}, "CREATE TABLE m (id INT, d DOUBLE PRECISION);")?;
    /// let sql = "SELECT DISTINCT *, d * 3 AS t FROM m";
    /// let parsed = Parser::parse_sql(&PostgreSqlDialect {}, sql)?;
    /// let Statement::Query(query) = &parsed[0] else { unreachable!() };
    /// let context = ExpressionContext::new(query, &db, IdentifierCase::Folded)?;
    /// let SetExpr::Select(select) = query.body.as_ref() else { unreachable!() };
    /// let outputs = context.select_output_types(select)?.expect("the SELECT is the context's");
    /// let typed = outputs
    ///     .iter()
    ///     .map(|(output, data_type)| {
    ///         let QueryOutput::Column { name, definition, .. } = output else { unreachable!() };
    ///         let computed = matches!(definition, ColumnDefinition::Expression { .. });
    ///         let OperandType::Known { type_name, .. } = data_type else { unreachable!() };
    ///         (name.map(|(name, _)| name), computed, type_name.name())
    ///     })
    ///     .collect::<Vec<_>>();
    /// let id = (Some("id"), false, "int4");
    /// assert_eq!(typed, [id, (Some("d"), false, "float8"), (Some("t"), true, "float8")]);
    /// # Ok::<(), sql_traits::errors::Error>(())
    /// ```
    pub fn select_output_types(
        &self,
        select: &Select,
    ) -> Result<SelectOutputs<'_, 'query, 'db, DB>, LookupError> {
        // A definition is moved into its typing, so the outputs are listed
        // twice, once to type and once to answer.
        let (Some(outputs), Some(typed)) =
            (self.scope.select_outputs(select), self.scope.select_outputs(select))
        else {
            return Ok(None);
        };
        outputs
            .zip(typed)
            .map(|(output, typed)| {
                let data_type = match typed {
                    QueryOutput::Column { definition, .. } => self.output_type(definition)?,
                    QueryOutput::Unexpanded { .. } => OperandType::Unknown,
                };
                Ok((output, data_type))
            })
            .collect::<Result<_, _>>()
            .map(Some)
    }

    /// Returns each field of the row a `relation.*` argument of a call
    /// passes, `qualifier` being the relation name the argument writes, as
    /// `count(DISTINCT m.*)` passes the row of `m`. Each field is a column of
    /// the relation, listed as a qualified `m.*` in a select list lists it,
    /// with its definition, the binding a reference to it reaches, and the
    /// type [`Self::type_of`] gives a reference to it.
    ///
    /// The qualifier names a relation of the scope the clause holding the
    /// call reads, or of a scope enclosing it. The answer is `None` when it
    /// names no relation in reach, or one whose columns are not enumerated,
    /// such as an opaque relation.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ExpressionNotInQuery`] for a name that is not
    /// the qualifier of a `relation.*` of this context, and the lookup errors
    /// typing a field returns.
    ///
    /// # Example
    ///
    /// ```rust
    /// use sql_traits::prelude::*;
    /// use sqlparser::{
    ///     ast::{
    ///         Expr, FunctionArg, FunctionArgExpr, FunctionArguments, SelectItem, SetExpr, Statement,
    ///     },
    ///     dialect::PostgreSqlDialect,
    ///     parser::Parser,
    /// };
    ///
    /// let db =
    ///     ParserDB::parse(&PostgreSqlDialect {}, "CREATE TABLE m (id INT, d DOUBLE PRECISION);")?;
    /// let sql = "SELECT count(DISTINCT s.*) FROM (SELECT id, d * 3 AS t FROM m) AS s";
    /// let parsed = Parser::parse_sql(&PostgreSqlDialect {}, sql)?;
    /// let Statement::Query(query) = &parsed[0] else { unreachable!() };
    /// let context = ExpressionContext::new(query, &db, IdentifierCase::Folded)?;
    /// let SetExpr::Select(select) = query.body.as_ref() else { unreachable!() };
    /// let SelectItem::UnnamedExpr(count) = &select.projection[0] else { unreachable!() };
    /// let Expr::Function(count) = count else { unreachable!() };
    /// let FunctionArguments::List(arguments) = &count.args else { unreachable!() };
    /// let FunctionArg::Unnamed(argument) = &arguments.args[0] else { unreachable!() };
    /// let FunctionArgExpr::QualifiedWildcard(qualifier) = argument else { unreachable!() };
    /// let fields = context.whole_row_field_types(qualifier)?.expect("s lists its columns");
    /// let typed = fields
    ///     .iter()
    ///     .map(|(definition, binding, data_type)| {
    ///         let (name, _) = binding.exposed().expect("each field is named");
    ///         let computed = matches!(definition, ColumnDefinition::Expression { .. });
    ///         let OperandType::Known { type_name, .. } = data_type else { unreachable!() };
    ///         (name, computed, type_name.name())
    ///     })
    ///     .collect::<Vec<_>>();
    /// assert_eq!(typed, [("id", false, "int4"), ("t", true, "float8")]);
    /// # Ok::<(), sql_traits::errors::Error>(())
    /// ```
    pub fn whole_row_field_types(
        &self,
        qualifier: &ObjectName,
    ) -> Result<WholeRowFields<'_, 'query, 'db, DB>, LookupError> {
        let address = core::ptr::from_ref(qualifier).addr();
        let Ok(position) = self.whole_rows.binary_search_by_key(&address, |(held, _)| *held) else {
            return Err(LookupError::ExpressionNotInQuery { expression: qualifier.to_string() });
        };
        let Some(columns) = self.whole_rows[position]
            .1
            .and_then(|cursor| self.scope.whole_row_columns(cursor, qualifier))
        else {
            return Ok(None);
        };
        columns
            .into_iter()
            .map(|(definition, binding)| {
                let data_type = self.output_type(self.scope.definition(definition))?;
                Ok((self.scope.definition(definition), binding, data_type))
            })
            .collect::<Result<_, _>>()
            .map(Some)
    }

    /// The definitions of [`Self::record_field_types`] with the types they
    /// give the field `field` of the record `variable`, `None` for a row the
    /// round solving the rows has not typed yet, and that round when the
    /// scope stands in one.
    fn record_candidates(
        &self,
        variable: &PlPgSqlVariable<'db>,
        field: &Ident,
    ) -> Result<RecordCandidates<'query, 'db, DB>, LookupError> {
        // A scope standing at no point of the flow, or at one no path
        // reaches, lists no definition.
        let reached = self.variables.and_then(PlPgSqlScope::point).map(FlowPoint::reaching);
        let Some(Reached { flow, state: Some(state), round }) = reached.transpose()? else {
            return Ok((Vec::new(), None));
        };
        let wanted = stored_identifier(&field.value, field.quote_style.is_some());
        let mut candidates = Vec::new();
        for definition in flow.definitions_of(state, variable) {
            if !definition.part().is_empty()
                || matches!(definition.source(), DefinitionSource::Null)
            {
                continue;
            }
            let field_type = match (definition.row_source(), round) {
                (None, _) => Some(OperandType::Unknown),
                // A lookup error typing the query surfaces once the rows are
                // solved, where every field of the row reads it.
                (Some(source), Some(round)) => {
                    round.rows.field(source, &wanted).unwrap_or(Some(OperandType::Unknown))
                }
                (Some(source), None) => flow.row_types(self.case).field(source, &wanted)?,
            };
            candidates.push((definition, field_type));
        }
        Ok((candidates, round))
    }

    /// Each relation a trigger executing the function of the PL/pgSQL scope
    /// is defined on, once, with the type of its column `field`, unknown on a
    /// view, or only the table the context fires on.
    fn trigger_field_types(
        &self,
        field: &Ident,
    ) -> Result<Vec<(Relation<'db, DB>, OperandType<'db>)>, LookupError> {
        let Some(variables) = self.variables else { return Ok(Vec::new()) };
        if let Some(table) = self.fired_on {
            return Ok(Vec::from([(Relation::Table(table), self.column_of(table, field)?)]));
        }
        let mut relations: Vec<Relation<'db, DB>> = Vec::new();
        for trigger in variables.function().triggers(self.database) {
            let relation = trigger.relation(self.database)?;
            if !relations.iter().any(|seen| seen.is_same(&relation)) {
                relations.push(relation);
            }
        }
        relations
            .into_iter()
            .map(|relation| {
                let field_type = match relation {
                    Relation::Table(table) | Relation::ForeignTable(table) => {
                        self.column_of(table, field)?
                    }
                    Relation::View(view) => {
                        view_column_type(
                            self.database,
                            view,
                            &field.value,
                            field.quote_style.is_some(),
                        )?
                    }
                    Relation::MaterializedView(_) | Relation::Sequence(_) => OperandType::Unknown,
                };
                Ok((relation, field_type))
            })
            .collect()
    }

    /// The type of the one column `query` outputs, as a scalar subquery
    /// takes it, unknown for a query of several columns or of a wildcard
    /// whose columns are not enumerated.
    fn subquery_type(&self, query: &Query) -> Result<OperandType<'_>, LookupError> {
        let mut outputs = self.query_outputs(query);
        match (outputs.next(), outputs.next()) {
            (Some(QueryOutput::Column { definition, .. }), None) => self.output_type(definition),
            _ => Ok(OperandType::Unknown),
        }
    }

    /// The outputs of `query`, a query of this context, none for one whose
    /// outputs the context does not record.
    fn query_outputs(
        &self,
        query: &Query,
    ) -> impl Iterator<Item = QueryOutput<'_, 'query, 'db, DB>> {
        self.scope.scope_for_query(query).into_iter().flat_map(|scope| scope.outputs())
    }

    /// The type of an output column `definition` defines, an untyped literal
    /// taking `text` as PostgreSQL resolves the unknown outputs of a query.
    fn output_type<'s>(
        &'s self,
        definition: ColumnDefinition<'s, 'query, 'db, DB>,
    ) -> Result<OperandType<'s>, LookupError> {
        Ok(match self.definition_type(definition)? {
            OperandType::UntypedLiteral => catalog("text"),
            resolved => resolved,
        })
    }

    /// The type of the values `definition` defines, unknown for a field of a
    /// variable, which only the name reading it tells, and for a definition
    /// this context does not type.
    fn definition_type<'s>(
        &'s self,
        definition: ColumnDefinition<'s, 'query, 'db, DB>,
    ) -> Result<OperandType<'s>, LookupError> {
        if self.sqlite {
            return self.sqlite_definition_type(&definition);
        }
        Ok(match definition {
            ColumnDefinition::Base { column, database, .. } => {
                let previous = self.pins.and_then(|pins| {
                    pins.column_type(column.column_name(), column.column_name_is_quoted())
                });
                match previous {
                    Some(data_type) => declared_type(database, data_type),
                    None => column_type(database, column.data_type(database)),
                }
            }
            // A `SELECT` output takes its expression's type in its query.
            ColumnDefinition::Expression { expression, scope } => {
                self.defining_type(expression, scope)?
            }
            // A column of `unnest` takes the element type of the array it
            // expands.
            ColumnDefinition::ArrayElement { array, scope } => {
                element_type(self.database, self.defining_type(array, scope)?)
            }
            ColumnDefinition::Ordinality => catalog("int8"),
            ColumnDefinition::FunctionResult { data_type, .. } => {
                match data_type {
                    FunctionResultType::Signature(name)
                    | FunctionResultType::Scalar { name, .. } => {
                        declared_type_named(self.database, name)
                    }
                    FunctionResultType::RowType(column) => {
                        self.definition_type(column.definition())?
                    }
                    FunctionResultType::Attribute { field, database } => {
                        column_type(database, field.data_type())
                    }
                    FunctionResultType::DefinitionList(data_type) => {
                        declared_type(self.database, data_type)
                    }
                }
            }
            ColumnDefinition::Parameter { ordinal, .. } => {
                self.parameters.declared(ordinal).cloned().unwrap_or(OperandType::Unknown)
            }
            // A variable whose declared type failed to resolve types as
            // unknown, the error kept on the variable.
            ColumnDefinition::Variable(variable) => {
                variable.data_type().cloned().unwrap_or(OperandType::Unknown)
            }
            ColumnDefinition::Values { rows } => {
                let cells = rows
                    .iter()
                    .map(|row| self.definition_type(row.definition()))
                    .collect::<Result<Vec<_>, _>>()?;
                self.values_column_type(&cells)
            }
            ColumnDefinition::SetOperation { left, right, .. } => {
                self.set_column_type(left.definition(), right.definition(), false)?
            }
            ColumnDefinition::RecursiveUnion { anchor, recursive } => {
                self.set_column_type(anchor.definition(), recursive.definition(), true)?
            }
            ColumnDefinition::Merged { left, right, .. } => {
                self.merged_column_type(left.definition(), right.definition())?
            }
            _ => OperandType::Unknown,
        })
    }

    /// The type `node`, which defines a column in `scope`, takes in the
    /// query holding it, this context's own or the stored query `scope`
    /// belongs to.
    fn defining_type<'s>(
        &'s self,
        node: &Expr,
        scope: ColumnDefinitionScope<'_, 'query, 'db, DB>,
    ) -> Result<OperandType<'s>, LookupError> {
        match scope.stored_query() {
            Some(stored) => self.stored_type(stored, node, false),
            None => self.type_of(node),
        }
    }

    /// The type `node` takes in the stored query `stored`, where the
    /// consumer of its query reads it when `consumed`.
    fn stored_type(
        &self,
        stored: &StoredQuery<'db, DB>,
        node: &Expr,
        consumed: bool,
    ) -> Result<OperandType<'static>, LookupError> {
        let (StoredQuery::View { database, .. } | StoredQuery::Created { catalog: database, .. }) =
            *stored;
        let key =
            StoredNode { node: address(node), database: ptr::from_ref(database).addr(), consumed };
        if let Some(known) = self.stored_types.borrow().get(&key) {
            return Ok(known.clone());
        }
        let mut context = Self::stored_context(stored)?;
        context.stored_types = Rc::clone(&self.stored_types);
        let derived =
            if consumed { context.consumed_node_type(node)? } else { context.type_of(node)? }
                .into_owned();
        self.stored_types.borrow_mut().insert(key, derived.clone());
        Ok(derived)
    }

    /// The context of the stored query `stored`, read as the derivation
    /// reaching it read it.
    fn stored_context(
        stored: &StoredQuery<'db, DB>,
    ) -> Result<ExpressionContext<'db, 'db, DB>, LookupError> {
        match *stored {
            StoredQuery::View { query, database } => {
                ExpressionContext::for_stored_definition(query, database)
            }
            StoredQuery::Created { query, catalog, case } => {
                ExpressionContext::new(query, catalog, case)
            }
        }
    }

    /// The rule the clause holding the column reference `expression` resolves
    /// it by, `None` for a node that is no column reference or sits where no
    /// scope was derived.
    pub(crate) fn rule(&self, expression: &Expr) -> Option<SiteRule> {
        let address = address(expression);
        self.sites
            .binary_search_by_key(&address, |(held, _)| *held)
            .ok()
            .and_then(|index| self.sites[index].1)
    }

    /// Returns the type `expression` takes, with the modifier it carries,
    /// [`OperandType::UntypedLiteral`] for an untyped literal and for a `$n`
    /// of a statement declaring no parameter types, and
    /// [`OperandType::Unknown`] where a fact the type needs is missing.
    ///
    /// An operator node takes the result of the operator PostgreSQL selects,
    /// `IS [NOT] DISTINCT FROM` and a comparison of two row constructors are
    /// `bool`, and `NULLIF` takes its first operand's type as `=` converts
    /// it. `AND`, `OR` and `NOT` are `bool` when each operand converts to
    /// `bool` under `COERCION_ASSIGNMENT`. A call [`Self::call`] answers takes
    /// the result of the function PostgreSQL selects. A `-` over a numeric
    /// literal is the negative constant PostgreSQL's grammar folds it into.
    /// A relation name no column in reach holds, and a `relation.*` outside a
    /// select list, read the whole row and take the row type of the stored
    /// table or view the relation reads. A column reference reading an untyped
    /// literal a query outputs, and a scalar subquery over one, take `text`,
    /// as PostgreSQL resolves it. A scalar subquery takes the type of its one
    /// output column, one of several columns staying unknown. A column of a
    /// set operation takes the type [`Self::set_operation_common_types`]
    /// selects. A `CASE`, `COALESCE`, `GREATEST` and `LEAST` take the type
    /// [`Self::common_type`] selects, and an `ARRAY[...]` the array type
    /// over it, or the type of the cast written over it. A SQL value
    /// function such as `CURRENT_DATE` takes the type PostgreSQL's grammar
    /// fixes for it, with the precision it writes as the modifier, and a
    /// spelling the grammar refuses, such as `CURRENT_DATE(3)`, takes none.
    /// A column of a `VALUES` list takes the type its cells meet at. A
    /// column a view, a materialized view or a `CREATE TABLE … AS` query
    /// defines takes the type its defining node takes in that stored query's
    /// own scope. Each keeps the modifier every value carries unconverted.
    ///
    /// Under [`ExpressionScope::PlPgSql`] a field of the record a cursor
    /// `FOR` loop declares takes the type of the cursor query's output of
    /// that name, an output reading a cursor parameter or any other variable
    /// staying unknown.
    ///
    /// Over a SQLite database the type is [`OperandType::Sqlite`]. A column
    /// reference takes the affinity of its declared type, a `STRICT` column
    /// holds its declared class alone, and `CAST` takes the affinity of its
    /// target. A literal, an operator and a call have no affinity and the
    /// storage classes their values take.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ExpressionNotInQuery`] for a node of another
    /// query, and the lookup errors resolving a column reference or a cursor
    /// query returns.
    pub fn type_of(&self, expression: &Expr) -> Result<OperandType<'_>, LookupError> {
        let address = address(expression);
        if let Some(known) = self.types.borrow().get(&address) {
            return Ok(known.clone());
        }
        let derived = self.derived_type(expression)?;
        self.types.borrow_mut().insert(address, derived.clone().into_owned());
        Ok(derived)
    }

    /// Types `expression`, a column reference its caller resolves, as
    /// `operand_type` for every node typed over it from then on.
    pub(crate) fn assume_type(&self, expression: &Expr, operand_type: OperandType<'static>) {
        self.types.borrow_mut().insert(address(expression), operand_type);
    }

    /// The type of `expression` that [`Self::type_of`] answers, derived
    /// from the types of the nodes below it.
    #[cfg_attr(feature = "std", recursive::recursive)]
    fn derived_type(&self, expression: &Expr) -> Result<OperandType<'_>, LookupError> {
        self.check(expression)?;
        if self.sqlite {
            return self.sqlite_type(expression);
        }
        Ok(match expression {
            Expr::Identifier(name) => self.name_type(expression, core::slice::from_ref(name))?,
            Expr::CompoundIdentifier(names) => self.name_type(expression, names)?,
            Expr::QualifiedWildcard(qualifier, _) => {
                self.wildcard_row_type(qualifier).unwrap_or(OperandType::Unknown)
            }
            Expr::Subquery(query) => self.subquery_type(query)?,
            Expr::Value(value) => {
                match &value.value {
                    Value::Placeholder(placeholder) => self.positional(placeholder),
                    other => literal_type(other).map_or(OperandType::Unknown, builtin_operand),
                }
            }
            Expr::TypedString(typed) => self.scoped_declared_type(&typed.data_type)?,
            Expr::Interval(interval) => {
                sqlparser_expr_eval::interval_literal_type(interval)
                    .map_or(OperandType::Unknown, builtin_operand)
            }
            Expr::Cast { kind: CastKind::Cast | CastKind::DoubleColon, data_type, .. } => {
                self.scoped_declared_type(data_type)?
            }
            Expr::Nested(inner) | Expr::Collate { expr: inner, .. } => self.type_of(inner)?,
            Expr::IsNull { .. }
            | Expr::IsNotNull { .. }
            | Expr::IsTrue(_)
            | Expr::IsNotTrue(_)
            | Expr::IsFalse(_)
            | Expr::IsNotFalse(_)
            | Expr::IsUnknown(_)
            | Expr::IsNotUnknown(_)
            | Expr::Exists { .. } => catalog("bool"),
            Expr::UnaryOp { op: UnaryOperator::Not, expr } => self.connective([expr])?,
            Expr::BinaryOp { left, op: BinaryOperator::And | BinaryOperator::Or, right } => {
                self.connective([left, right])?
            }
            Expr::CompoundFieldAccess { root, access_chain }
                if !access_chain.is_empty()
                    && access_chain.iter().all(|access| {
                        matches!(
                            access,
                            AccessExpr::Subscript(
                                Subscript::Index { .. } | Subscript::Slice { stride: None, .. }
                            )
                        )
                    }) =>
            {
                let element = element_type(self.database, self.type_of(root)?);
                if access_chain
                    .iter()
                    .any(|access| matches!(access, AccessExpr::Subscript(Subscript::Slice { .. })))
                {
                    array_of(self.database, &element)
                } else {
                    element
                }
            }
            Expr::Case { .. } | Expr::Array(_) => self.common_result(expression)?,
            _ => self.applied_type(expression)?,
        })
    }

    /// The type of the name `expression`, written as `parts`: the column a
    /// `CREATE TABLE` declares under its last part, the column or variable
    /// field it binds, the `VALUE` a domain constraint checks or the whole
    /// row of a stored table.
    fn name_type(
        &self,
        expression: &Expr,
        parts: &[Ident],
    ) -> Result<OperandType<'_>, LookupError> {
        if let Some(declared) = self.declared_name_type(parts) {
            return Ok(declared);
        }
        Ok(match self.reference(expression)? {
            Some((ColumnDefinition::VariableField(variable), _)) => {
                self.field_type(&variable, expression)?
            }
            Some((definition, _)) => self.output_type(definition)?,
            None => {
                self.domain_value(expression)
                    .or_else(|| {
                        let (schema, relation) = match parts {
                            [relation] => (None, relation),
                            [schema, relation] => (Some(schema), relation),
                            _ => return None,
                        };
                        self.row_type(self.rule_cursor(expression)?, schema, relation)
                    })
                    .unwrap_or(OperandType::Unknown)
            }
        })
    }

    /// The type of the column a `CREATE TABLE` declares under the last of
    /// `parts`, `oid` for `tableoid`, `None` outside a declaration and for any
    /// other name.
    fn declared_name_type(&self, parts: &[Ident]) -> Option<OperandType<'db>> {
        let columns = self.declared_columns?;
        let name = parts.last()?;
        let quoted = name.quote_style.is_some();
        if let Some(column) = columns.iter().find(|column| {
            self.case.identifiers_match(
                &column.name.value,
                column.name.quote_style.is_some(),
                &name.value,
                quoted,
            )
        }) {
            return Some(declared_type(self.database, &column.data_type));
        }
        self.case.identifiers_match("tableoid", false, &name.value, quoted).then(|| catalog("oid"))
    }

    /// The row type of the stored table or view the `qualifier` of a
    /// `relation.*` outside a select list names, `None` for a relation the
    /// query builds.
    fn wildcard_row_type(&self, qualifier: &ObjectName) -> Option<OperandType<'db>> {
        let address = core::ptr::from_ref(qualifier).addr();
        let position = self.whole_rows.binary_search_by_key(&address, |(held, _)| *held).ok()?;
        let cursor = self.whole_rows[position].1?;
        let (schema, relation) = match qualifier.0.as_slice() {
            [relation] => (None, relation.as_ident()?),
            [schema, relation] => (Some(schema.as_ident()?), relation.as_ident()?),
            _ => return None,
        };
        self.row_type(cursor, schema, relation)
    }

    /// The row type of the stored table or view the relation
    /// `schema`.`relation` names from the scope `cursor` outwards, `None` for a
    /// relation the query builds.
    fn row_type(
        &self,
        cursor: ScopeCursor,
        schema: Option<&Ident>,
        relation: &Ident,
    ) -> Option<OperandType<'db>> {
        let type_name = self.scope.whole_row_type(cursor, schema, relation)?;
        Some(OperandType::Known { type_name, typmod: None })
    }

    /// The scope the rule resolving the column reference `expression` reads
    /// its input relations in, `None` for a node sitting where no scope was
    /// derived and an `ORDER BY` key of a set operation.
    fn rule_cursor(&self, expression: &Expr) -> Option<ScopeCursor> {
        match self.rule(expression)? {
            SiteRule::Scope(cursor)
            | SiteRule::OutputFirst(cursor)
            | SiteRule::InputFirst(cursor) => Some(cursor),
            SiteRule::OrderBy(query) => self.scope.order_by_cursor(query),
        }
    }

    /// Types a boolean connective when every operand admits assignment to
    /// `bool`.
    fn connective<const N: usize>(
        &self,
        operands: [&Expr; N],
    ) -> Result<OperandType<'static>, LookupError> {
        let boolean = PgType::Catalog(BuiltinType::Boolean);
        for operand in operands {
            let converts = typed_input(self.database, &self.type_of(operand)?).is_some_and(
                |(source, typmod)| {
                    matches!(
                        assignment(
                            self.database,
                            (&source, typmod),
                            (&boolean, None),
                            Context::Assignment
                        ),
                        Ok(Some(_))
                    )
                },
            );
            if !converts {
                return Ok(OperandType::Unknown);
            }
        }
        Ok(catalog("bool"))
    }

    /// Resolves the result type of a folded number, operation or call.
    fn applied_type(&self, expression: &Expr) -> Result<OperandType<'_>, LookupError> {
        if let Some((digits, negative)) = folded(expression) {
            return Ok(
                number_literal_type(digits, negative).map_or(OperandType::Unknown, builtin_operand)
            );
        }
        if let Expr::Function(function) = expression {
            if let Some(data_type) = self.sql_value_type(function) {
                return Ok(data_type);
            }
            if unquoted_name(function).is_some_and(|name| name.eq_ignore_ascii_case("array"))
                && let FunctionArguments::Subquery(query) = &function.args
                && function.over.is_none()
                && function.filter.is_none()
                && function.within_group.is_empty()
                && function.keep.is_none()
            {
                return Ok(array_of(self.database, &self.subquery_type(query)?));
            }
        }
        if let Some((applications, returns)) = self.applications(expression)? {
            return self.returned(applications, returns);
        }
        Ok(match self.call(expression)? {
            Some(CallApplication { resolution: CallResolution::Selected(selected), .. }) => {
                without_typmod(selected.into_result_type())
            }
            Some(CallApplication { resolution: CallResolution::Cast(target), .. }) => {
                without_typmod(Some(target))
            }
            None => self.common_result(expression)?,
            _ => OperandType::Unknown,
        })
    }

    /// Returns the catalog type and precision of a SQL value keyword.
    fn sql_value_type(&self, function: &Function) -> Option<OperandType<'db>> {
        let spelling = match expression_form(&function.name) {
            Some(ExpressionForm::Value(spelling)) => spelling,
            _ if matches!(function.args, FunctionArguments::None)
                && unquoted_name(function)
                    .is_some_and(|name| name.eq_ignore_ascii_case("current_schema")) =>
            {
                "name"
            }
            _ => return None,
        };
        Some(value_function_type(self.database, spelling, &function.args))
    }

    /// Resolves a written type under the expression's body search path.
    fn scoped_declared_type(&self, data_type: &DataType) -> Result<OperandType<'db>, LookupError> {
        let path;
        let path = if let Some(variables) = &self.variables {
            variables.path()
        } else {
            path = self
                .function
                .map(|function| function.search_path(self.database))
                .transpose()?
                .flatten()
                .map_or(BodyPath::Database, BodyPath::Set);
            &path
        };
        let Some(typmod) = type_modifier::declared(data_type) else {
            return Ok(OperandType::Unknown);
        };
        Ok(type_on_path(self.database, PgType::of(data_type), path)?
            .map_or(OperandType::Unknown, |pg_type| known(self.database, pg_type, typmod.value())))
    }

    /// Returns the operators PostgreSQL applies to evaluate `expression`
    /// itself, in the order it builds them, or `None` for a node whose
    /// operators the context does not derive.
    ///
    /// A column reference, a literal, a typed string, a cast, a `COLLATE`
    /// and a `-` folded into a numeric literal apply none. A binary or
    /// prefix operator, `[NOT] LIKE` and `[NOT] ILIKE` apply one operator
    /// (`~~`, `!~~`, `~~*`, `!~~*`), and `IS [NOT] DISTINCT FROM` and
    /// `NULLIF` apply `=`, except that `IS [NOT] DISTINCT FROM` an
    /// undecorated `NULL` tests the other operand for null and applies none.
    /// With `ESCAPE` the `LIKE` operator compares with [`Operand::Call`], the
    /// `pg_catalog.like_escape` call over the pattern and the escape, and
    /// `[NOT] SIMILAR TO` applies `~` or `!~` to the
    /// `pg_catalog.similar_to_escape` call over the pattern and any escape.
    /// `op ANY|SOME|ALL (array)` and `[NOT] [I]LIKE ANY (array)` apply their
    /// operator to each element of the array. `[NOT] BETWEEN` applies `>=`
    /// and `<=`, or `<` and `>`, one per bound. `IN` applies `=`, and `NOT
    /// IN` `<>`, once to an array built from the elements holding no column
    /// reference of the list's own query level, when there are several and
    /// they have a common type with an array type, and once to each other
    /// element. A simple `CASE` applies `=` to its operand and each `WHEN`
    /// value in turn, an untyped literal operand read as `text` first, as
    /// PostgreSQL forces it. `[NOT] IN`, `op ANY|SOME|ALL` and `[NOT]
    /// [I]LIKE ANY` over a subquery apply their operator, `=` for `[NOT]
    /// IN`, once per output column of the subquery to the field of the
    /// tested row constructor it meets, or to the tested value, comparing
    /// with [`Operand::Output`], and answer `None` when either width is not
    /// enumerated or the two differ. A comparison of two row constructors
    /// applies its operator to each pair of fields, `=` for `IS [NOT]
    /// DISTINCT FROM`, and answers `None` when a width is not enumerated, the
    /// two differ or the rows are empty. A parenthesized node answers for its
    /// content. Other row comparisons, a simple `CASE` comparing a row, the
    /// boolean connectives and calls answer `None`.
    ///
    /// Over a SQLite database each application answers
    /// [`OperatorResolution::Sqlite`] with the conversion SQLite applies to
    /// each operand. A comparison, the one a simple `CASE` makes included,
    /// applies the affinity section 4.2 of the datatype document picks,
    /// arithmetic reads numbers, `%`, the bitwise operators and the shifts
    /// read integers, and `||`, `LIKE` and `GLOB` read text. An operand of
    /// unknown type leaves the application
    /// [`OperatorResolution::Undetermined`].
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ExpressionNotInQuery`] for a node of another
    /// query, and the lookup errors typing an operand returns.
    ///
    /// # Example
    ///
    /// ```rust
    /// use sql_traits::prelude::*;
    /// use sqlparser::{
    ///     ast::{SelectItem, SetExpr, Statement},
    ///     dialect::PostgreSqlDialect,
    ///     parser::Parser,
    /// };
    ///
    /// let db = ParserDB::parse(&PostgreSqlDialect {}, "CREATE TABLE t (i INT4);")?;
    /// let parsed = Parser::parse_sql(&PostgreSqlDialect {}, "SELECT i > 1.5 FROM t")?;
    /// let Statement::Query(query) = &parsed[0] else { unreachable!() };
    /// let context = ExpressionContext::new(query, &db, IdentifierCase::Folded)?;
    /// let SetExpr::Select(select) = query.body.as_ref() else { unreachable!() };
    /// let SelectItem::UnnamedExpr(comparison) = &select.projection[0] else { unreachable!() };
    ///
    /// let applications = context.operators(comparison)?.unwrap_or_default();
    /// let [greater] = applications.as_slice() else { unreachable!() };
    /// assert_eq!(greater.name().name(), ">");
    /// // `i` converts to `numeric`, so `numeric > numeric` runs.
    /// let OperatorResolution::Selected(selected) = greater.resolution() else { unreachable!() };
    /// assert_eq!(selected.left().map(|left| left.target().name()), Some("numeric"));
    /// assert_eq!(selected.result_type().map(TargetName::name), Some("bool"));
    /// # Ok::<(), sql_traits::errors::Error>(())
    /// ```
    pub fn operators<'node>(
        &self,
        expression: &'node Expr,
    ) -> Result<Option<Vec<OperatorApplication<'node, 'db, DB>>>, LookupError> {
        self.check(expression)?;
        if let Expr::Nested(inner) = expression {
            return self.operators(inner);
        }
        if folded(expression).is_some() {
            return Ok(Some(Vec::new()));
        }
        if self.sqlite {
            return self.sqlite_operators(expression);
        }
        if let Some((operand, conditions)) = simple_case(expression) {
            return self.case_comparisons(address(expression), operand, conditions).map(Some);
        }
        Ok(self.applications(expression)?.map(|(applications, _)| applications))
    }

    /// Returns the function PostgreSQL calls to evaluate `expression`, or
    /// `None` for a node that is no call.
    ///
    /// A call answers with the function it selects among those its name
    /// reaches, each argument converted to the parameter it passes, or the
    /// cast PostgreSQL reads it as. An aggregate or window call is one too:
    /// its arguments are those it writes, `DISTINCT`, `ORDER BY`, `FILTER`
    /// and `OVER` aside, followed by the ordering arguments of `WITHIN
    /// GROUP`, and `count(*)` passes none. `x AT TIME ZONE zone` answers the
    /// call `pg_catalog.timezone(zone, x)` PostgreSQL's grammar writes for
    /// it. `ROW(...)`, the expressions PostgreSQL's grammar writes like a
    /// call, such as `COALESCE`, `NULLIF` and `CURRENT_DATE`, and a call
    /// written with clauses PostgreSQL has no grammar for answer `None`. A
    /// parenthesized node answers for its content.
    ///
    /// Over a SQLite database a call of a built-in scalar, aggregate or
    /// window function, written with the clauses SQLite admits on it,
    /// answers [`CallResolution::Sqlite`] with the conversion it applies to
    /// each argument, and any other call [`CallResolution::Undetermined`].
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ExpressionNotInQuery`] for a node of another
    /// query, [`LookupError::InvalidObjectName`] for a called name with more
    /// than two parts or a part built at run time, and the lookup errors
    /// typing an argument return.
    ///
    /// # Example
    ///
    /// ```rust
    /// use sql_traits::prelude::*;
    /// use sqlparser::{
    ///     ast::{SelectItem, SetExpr, Statement},
    ///     dialect::PostgreSqlDialect,
    ///     parser::Parser,
    /// };
    ///
    /// let db = ParserDB::parse(&PostgreSqlDialect {}, "CREATE TABLE t (i INT4);")?;
    /// let parsed = Parser::parse_sql(&PostgreSqlDialect {}, "SELECT round(i, 2) FROM t")?;
    /// let Statement::Query(query) = &parsed[0] else { unreachable!() };
    /// let context = ExpressionContext::new(query, &db, IdentifierCase::Folded)?;
    /// let SetExpr::Select(select) = query.body.as_ref() else { unreachable!() };
    /// let SelectItem::UnnamedExpr(round) = &select.projection[0] else { unreachable!() };
    ///
    /// let call = context.call(round)?.expect("`round` is a plain call");
    /// // `i` converts to `numeric`, so `round(numeric, int4)` runs.
    /// let CallResolution::Selected(selected) = call.resolution() else { unreachable!() };
    /// assert_eq!(selected.arguments()[0].evidence().target().name(), "numeric");
    /// assert_eq!(selected.result_type().map(TargetName::name), Some("numeric"));
    /// # Ok::<(), sql_traits::errors::Error>(())
    /// ```
    pub fn call<'node>(
        &self,
        expression: &'node Expr,
    ) -> Result<Option<CallApplication<'node, 'db, DB>>, LookupError> {
        self.check(expression)?;
        let function = match expression {
            Expr::Nested(inner) => return self.call(inner),
            _ if self.sqlite => return self.sqlite_call(expression),
            Expr::Function(function) => function,
            Expr::AtTimeZone { timestamp, time_zone } => {
                return self
                    .inserted_call("timezone", Vec::from([&**time_zone, &**timestamp]))
                    .map(Some);
            }
            // `SUBSTRING(s FROM f [FOR c])` is grammar calling `pg_catalog`.
            Expr::Substring {
                expr,
                substring_from: Some(from),
                substring_for,
                special: false,
                shorthand: false,
            } => {
                let arguments = [&**expr, &**from].into_iter().chain(substring_for.as_deref());
                return self.inserted_call("substring", arguments.collect()).map(Some);
            }
            _ => {
                let Some((spelling, arguments)) = keyword_call(expression) else {
                    return Ok(None);
                };
                let name = TargetName::new(spelling, false);
                let written = Vec::from_iter(core::iter::repeat_n(None, arguments.len()));
                let Some(reached) = self.reached(&name, &written) else {
                    return Ok(Some(undetermined_call(name, arguments)));
                };
                return self.applied_call(name, arguments, &reached, false, None, None).map(Some);
            }
        };
        let Some((arguments, clauses)) = call_arguments(function) else { return Ok(None) };
        let name = called_name(function)?;
        if expression_form(&function.name).is_some() || is_row(expression) {
            return Ok(None);
        }
        if let Some(rule) = clauses.written_rule() {
            let refused = Some(CallRefusal::Misapplied(rule));
            let resolution = CallResolution::Undetermined(Vec::new());
            return Ok(Some(CallApplication { name, arguments, resolution, refused }));
        }
        let Some(written) = written_argument_names(function) else { return Ok(None) };
        let call = core::ptr::from_ref(function).addr();
        if let Some(target) = self.pins.and_then(|pins| pins.cast(call)) {
            let resolution = CallResolution::Cast(target.clone());
            let refused = clauses
                .plain_rule()
                .filter(|_| !self.call_reaches_unheld_schema(&name, Some(call)))
                .map(CallRefusal::Misapplied);
            return Ok(Some(CallApplication { name, arguments, resolution, refused }));
        }
        let qualified = self.pinned_call_name(&name, Some(call));
        let Some(mut reached) = self.reached(qualified.as_ref().unwrap_or(&name), &written) else {
            return Ok(Some(undetermined_call(name, arguments)));
        };
        if let Some(pins) = self.pins {
            reached.retain(|(function, _)| pins.admits_call(call, function));
        }
        let castable = matches!(written.as_slice(), [None]);
        self.applied_call(name, arguments, &reached, castable, Some(call), Some(clauses)).map(Some)
    }

    /// The functions a call of `name` passing arguments under the names
    /// `written` may run, or `None` where the body runs the call under a
    /// path nothing tells and a schema besides `pg_catalog` defines a
    /// function of the name.
    fn reached(
        &self,
        name: &TargetName<'_>,
        written: &[WrittenName<'_>],
    ) -> Option<Vec<(&'db DB::Function, Matched)>> {
        let path = self.function_path(name)?;
        Some(reached_by_name(self.database, name, written, path, self.case))
    }

    /// The path an unqualified call of `name` looks its functions up on, as
    /// [`Self::routine_path`] answers it.
    fn function_path(&self, name: &TargetName<'_>) -> Option<RoutinePath<'_>> {
        self.routine_path(name, || {
            self.database
                .functions_named(name.name())
                .any(|function| outside_catalog(&function.target_name()))
        })
    }

    /// The path an unqualified application of the operator `name` looks its
    /// operators up on, as [`Self::routine_path`] answers it.
    fn operator_path(&self, name: &TargetName<'_>) -> Option<RoutinePath<'_>> {
        self.routine_path(name, || {
            self.database.operators().is_some_and(|mut operators| {
                operators.any(|operator| {
                    let declared = operator.target_name();
                    declared.name() == name.name() && outside_catalog(&declared)
                })
            })
        })
    }

    /// Whether an application of the operator `name` may land on `operator`
    /// by its name and the path alone, any path nothing tells reaching it.
    pub(crate) fn reaches_operator(&self, name: &TargetName<'_>, operator: &DB::Operator) -> bool {
        let declared = operator.target_name();
        let lies_in = |entry: &str, quoted: bool| {
            declared.schema().is_none_or(|schema| {
                self.case.identifiers_match(schema, declared.schema_is_quoted(), entry, quoted)
            })
        };
        declared.name() == name.name()
            && match name.schema() {
                Some(schema) => lies_in(schema, name.schema_is_quoted()),
                None => {
                    self.operator_path(name).is_none_or(|path| {
                        let schemas = path.schemas(self.database);
                        schemas.into_iter().any(|(entry, quoted)| lies_in(entry, quoted))
                    })
                }
            }
    }

    /// The type of each column `query`, a query of this context, outputs,
    /// unknown for the columns of a wildcard that are not enumerated.
    pub(crate) fn output_types(&self, query: &Query) -> Result<Vec<OperandType<'_>>, LookupError> {
        self.query_outputs(query)
            .map(|output| {
                match output {
                    QueryOutput::Column { definition, .. } => self.output_type(definition),
                    QueryOutput::Unexpanded { .. } => Ok(OperandType::Unknown),
                }
            })
            .collect()
    }

    /// Resolves equality between two operand types under this site's path.
    pub(crate) fn equality(
        &self,
        left: &OperandType<'_>,
        right: &OperandType<'_>,
    ) -> OperatorResolution<'db, DB> {
        let name = TargetName::new("=", false);
        self.operator_path(&name).map_or(OperatorResolution::Undetermined, |path| {
            resolve_operator(self.database, &name, Some(left), right, path, self.case, &|_| true)
        })
    }

    /// The path an unqualified function or operator `name` is looked up on:
    /// the one a PL/pgSQL body runs the expression under, and the database's
    /// own path elsewhere. Under a path nothing tells, a name only
    /// `pg_catalog` defines reaches it, which PostgreSQL searches first
    /// unless the path places it later, and `None` answers that any other
    /// name may reach a function or operator the path places first, as
    /// `defined_elsewhere` says one exists.
    fn routine_path(
        &self,
        name: &TargetName<'_>,
        defined_elsewhere: impl FnOnce() -> bool,
    ) -> Option<RoutinePath<'_>> {
        let Some(variables) = &self.variables else { return Some(RoutinePath::Database) };
        match variables.path() {
            BodyPath::Database => Some(RoutinePath::Database),
            BodyPath::Set(path) => Some(RoutinePath::Set(path)),
            BodyPath::Unknown(_) if name.schema().is_some() || !defined_elsewhere() => {
                Some(RoutinePath::Catalog)
            }
            BodyPath::Unknown(_) => None,
        }
    }

    /// The name the call of `name` whose node sits at `call` looks up when
    /// the pins qualify it, written without a schema, with the schema of
    /// the function a deparse wrote.
    fn pinned_call_name<'n>(
        &'n self,
        name: &'n TargetName<'_>,
        call: Option<usize>,
    ) -> Option<TargetName<'n>> {
        let (schema, quoted) = self.pins?.call_schema(call?)?;
        name.schema().is_none().then(|| {
            TargetName::new(name.name(), name.name_is_quoted()).with_schema(schema, quoted)
        })
    }

    /// Whether the call of `name` whose node sits at `call` may land in a
    /// schema the database does not hold, which may supply the function.
    fn call_reaches_unheld_schema(&self, name: &TargetName<'_>, call: Option<usize>) -> bool {
        let qualified = self.pinned_call_name(name, call);
        let lookup = qualified.as_ref().unwrap_or(name);
        self.function_path(lookup)
            .is_none_or(|path| reaches_unheld_schema(self.database, lookup, path, self.case))
    }

    /// Returns the function PostgreSQL calls for `factor`, a `FROM` item
    /// written as a call such as `generate_series(1, n)`, `LATERAL`
    /// or not, or `None` for any other item.
    ///
    /// The call is resolved as [`Self::call`] resolves one, its arguments
    /// typed in the scope the item sees.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ExpressionNotInQuery`] for an argument of
    /// another query, [`LookupError::InvalidObjectName`] for a called name
    /// with more than two parts or a part built at run time, and the lookup
    /// errors typing an argument return.
    ///
    /// # Example
    ///
    /// ```rust
    /// use sql_traits::prelude::*;
    /// use sqlparser::{
    ///     ast::{SetExpr, Statement},
    ///     dialect::PostgreSqlDialect,
    ///     parser::Parser,
    /// };
    ///
    /// let db = ParserDB::parse(&PostgreSqlDialect {}, "")?;
    /// let parsed =
    ///     Parser::parse_sql(&PostgreSqlDialect {}, "SELECT g FROM generate_series(1, 3) AS g")?;
    /// let Statement::Query(query) = &parsed[0] else { unreachable!() };
    /// let context = ExpressionContext::new(query, &db, IdentifierCase::Folded)?;
    /// let SetExpr::Select(select) = query.body.as_ref() else { unreachable!() };
    ///
    /// let call = context.relation_call(&select.from[0].relation)?.expect("a function in `FROM`");
    /// let CallResolution::Selected(selected) = call.resolution() else { unreachable!() };
    /// assert_eq!(selected.result_type().map(TargetName::name), Some("int4"));
    /// # Ok::<(), sql_traits::errors::Error>(())
    /// ```
    pub fn relation_call<'node>(
        &self,
        factor: &'node TableFactor,
    ) -> Result<Option<CallApplication<'node, 'db, DB>>, LookupError> {
        let (name, listed) = match factor {
            TableFactor::Table { name, args: Some(args), .. } => (name, args.args.as_slice()),
            TableFactor::Function { name, args, .. } => (name, args.as_slice()),
            _ => return Ok(None),
        };
        if expression_form(name).is_some() {
            return Ok(None);
        }
        let (Some(arguments), Some(written)) = (listed_arguments(listed), written_names(listed))
        else {
            return Ok(None);
        };
        let target = called_object_name(name)?;
        let Some(reached) = self.reached(&target, &written) else {
            return Ok(Some(undetermined_call(target, arguments)));
        };
        let castable = matches!(written.as_slice(), [None]);
        let clauses = CallClauses::listed(listed);
        self.applied_call(target, arguments, &reached, castable, None, Some(clauses)).map(Some)
    }

    /// The call of `name` passing `arguments`, one of the `reached`
    /// functions selected by the arguments' types or, when `castable` says
    /// the call passes one argument under no name, the cast it may read as,
    /// the arguments of the call whose node sits at `call` typed as the pins
    /// have them, refused for the `clauses` it writes as PostgreSQL refuses
    /// them, which a call PostgreSQL's grammar inserts has none of. A call
    /// whose lookup may land in a schema the database does not hold is never
    /// refused for what the function it reaches decides.
    fn applied_call<'node>(
        &self,
        name: TargetName<'node>,
        arguments: Vec<&'node Expr>,
        reached: &[(&'db DB::Function, Matched)],
        castable: bool,
        call: Option<usize>,
        clauses: Option<CallClauses>,
    ) -> Result<CallApplication<'node, 'db, DB>, LookupError> {
        let pinned = |index| {
            let pins = self.pins?;
            pins.argument(call?, index)
        };
        let types = arguments
            .iter()
            .enumerate()
            .map(|(index, argument)| {
                match pinned(index) {
                    Some(pinned) => Ok(pinned.clone()),
                    None => self.type_of(argument),
                }
            })
            .collect::<Result<Vec<_>, _>>()?;
        let inputs: Vec<_> =
            types.iter().map(|argument| typed_input(self.database, argument)).collect();
        let resolution =
            resolve_function(self.database, reached, &inputs, castable.then_some(&name));
        let unresolved =
            |reason| CallRefusal::Unresolved((reason, types.iter().map(weighed_name).collect()));
        let of_kind = |called: &DB::Function| -> Result<Option<CallRefusal>, LookupError> {
            let Some(clauses) = clauses else { return Ok(None) };
            let aggregate = called.aggregate_kind(self.database)?;
            if let Some(rule) =
                clauses.kind_rule(called.kind(self.database)?, aggregate, types.len())
            {
                return Ok(Some(CallRefusal::Misapplied(rule)));
            }
            let divided = divides(called, aggregate, types.len(), clauses.within_group);
            Ok((!divided).then(|| unresolved(Unresolved::DoesNotExist)))
        };
        let refused = match &resolution {
            CallResolution::NotFound => Some(unresolved(Unresolved::DoesNotExist)),
            CallResolution::Ambiguous(_) => Some(unresolved(Unresolved::NotUnique)),
            CallResolution::Selected(selected) => of_kind(selected.function())?,
            CallResolution::UnboundPolymorphic(function) => {
                of_kind(function)?.or_else(|| Some(unresolved(Unresolved::PolymorphicUnknown)))
            }
            CallResolution::Cast(_) => {
                clauses.and_then(CallClauses::plain_rule).map(CallRefusal::Misapplied)
            }
            CallResolution::Undetermined(_) | CallResolution::Sqlite(_) => None,
        };
        let refused = refused.filter(|_| !self.call_reaches_unheld_schema(&name, call));
        Ok(CallApplication { name, arguments, resolution, refused })
    }

    /// The call of the `pg_catalog` function `function` PostgreSQL's grammar
    /// inserts over `arguments`, passed positionally.
    fn inserted_call<'node>(
        &self,
        function: &'static str,
        arguments: Vec<&'node Expr>,
    ) -> Result<CallApplication<'node, 'db, DB>, LookupError> {
        let name = TargetName::new(function, false).with_schema(PG_CATALOG, false);
        let written = Vec::from_iter(core::iter::repeat_n(None, arguments.len()));
        let reached =
            reached_by_name(self.database, &name, &written, RoutinePath::Database, self.case);
        self.applied_call(name, arguments, &reached, false, None, None)
    }

    /// The applications PostgreSQL builds for `expression` and what the node
    /// returns of them, `None` for a form the context does not derive.
    fn applications<'node>(
        &self,
        expression: &'node Expr,
    ) -> Result<Option<Applications<'node, 'db, DB>>, LookupError> {
        let (applied, returns) = match form(expression) {
            None => return Ok(None),
            Some(Form::InList { left, elements, negated }) => {
                let applications = self.in_list(address(expression), left, elements, negated)?;
                return Ok(applications.map(|applications| (applications, Returns::Bool)));
            }
            Some(Form::Sublink { name, left, query }) => {
                let applications = self.sublink(address(expression), &name, left, query)?;
                return Ok(applications.map(|applications| (applications, Returns::Bool)));
            }
            Some(Form::Applies(applied, returns)) => (applied, returns),
        };
        let mut applications = Vec::with_capacity(applied.len());
        for (position, Applied { name, left, right }) in applied.into_iter().enumerate() {
            let (right, right_type) = match right {
                Right::Node(node) => (Operand::Node(node), self.type_of(node)?),
                Right::Elements(node, quantifier) => {
                    (
                        quantifier.over(ArraySource::Node(node)),
                        element_type(self.database, self.type_of(node)?),
                    )
                }
                Right::Call(function, arguments) => {
                    let call = self.inserted_call(function, arguments)?;
                    let call_type = match &call.resolution {
                        CallResolution::Selected(selected) => {
                            without_typmod(selected.result_type().cloned())
                        }
                        _ => OperandType::Unknown,
                    };
                    (Operand::Call(Box::new(call)), call_type)
                }
            };
            let site = (address(expression), position);
            applications.push(self.resolved(site, name, left, right, &right_type)?);
        }
        Ok(Some((applications, returns)))
    }

    /// The application at `site` of `name` to `left` and `right`, whose
    /// value or elements are of type `right_type`, as the pins have it.
    fn resolved<'node>(
        &self,
        site: Site,
        name: TargetName<'node>,
        left: Option<&'node Expr>,
        right: Operand<'node, 'db, DB>,
        right_type: &OperandType<'_>,
    ) -> Result<OperatorApplication<'node, 'db, DB>, LookupError> {
        let left_type = left.map(|left| self.type_of(left)).transpose()?;
        Ok(self.resolved_as(site, name, left, left_type.as_ref(), right, right_type))
    }

    /// The application at `site` of `name` to `left`, of type `left_type`,
    /// and `right`, whose value or elements are of type `right_type`, as the
    /// pins have it.
    fn resolved_as<'node>(
        &self,
        site: Site,
        name: TargetName<'node>,
        left: Option<&'node Expr>,
        left_type: Option<&OperandType<'_>>,
        right: Operand<'node, 'db, DB>,
        right_type: &OperandType<'_>,
    ) -> OperatorApplication<'node, 'db, DB> {
        let (resolution, refused) = self.operator_resolution(site, &name, left_type, right_type);
        OperatorApplication { name, left, right, resolution, refused }
    }

    /// What PostgreSQL does applying `name` at `site` to a left operand of
    /// type `left_type`, if any, and a right operand of type `right_type`, as
    /// the pins have it, with why it refuses the application and the type of
    /// each operand it weighed.
    fn operator_resolution(
        &self,
        site: Site,
        name: &TargetName<'_>,
        left_type: Option<&OperandType<'_>>,
        right_type: &OperandType<'_>,
    ) -> (OperatorResolution<'db, DB>, Option<Refused>) {
        let pinned = |left| self.pins.and_then(|pins| pins.operand(site, left));
        let left_type = left_type.map(|actual| pinned(true).unwrap_or(actual));
        let right_type = pinned(false).unwrap_or(right_type);
        let qualified;
        let lookup = match self.pins.and_then(|pins| pins.schema(site)) {
            Some((schema, quoted)) if name.schema().is_none() => {
                qualified =
                    TargetName::new(name.name(), name.name_is_quoted()).with_schema(schema, quoted);
                &qualified
            }
            _ => name,
        };
        let admits =
            |operator: &DB::Operator| self.pins.is_none_or(|pins| pins.admits(site, operator));
        let path = self.operator_path(lookup);
        let resolution = match path {
            Some(path) => {
                resolve_operator(
                    self.database,
                    lookup,
                    left_type,
                    right_type,
                    path,
                    self.case,
                    &admits,
                )
            }
            None => OperatorResolution::Undetermined,
        };
        let reason = match resolution {
            OperatorResolution::NotFound => Some(Unresolved::DoesNotExist),
            OperatorResolution::Ambiguous(_) => Some(Unresolved::NotUnique),
            OperatorResolution::UnboundPolymorphic(_) => Some(Unresolved::PolymorphicUnknown),
            OperatorResolution::Selected(_)
            | OperatorResolution::Undetermined
            | OperatorResolution::Sqlite(_) => None,
        };
        let refused = reason
            .filter(|_| {
                path.is_some_and(|path| {
                    !reaches_unheld_schema(self.database, lookup, path, self.case)
                })
            })
            .map(|reason| {
                (reason, left_type.into_iter().chain([right_type]).map(weighed_name).collect())
            });
        (resolution, refused)
    }

    /// What a node applying `applications` returns, as `returns` says.
    fn returned(
        &self,
        mut applications: Vec<OperatorApplication<'_, 'db, DB>>,
        returns: Returns,
    ) -> Result<OperandType<'_>, LookupError> {
        Ok(match returns {
            Returns::Bool => {
                let all_bool = applications.iter().all(|application| {
                    matches!(&application.resolution, OperatorResolution::Selected(selected)
                        if returns_bool(selected))
                });
                if all_bool { catalog("bool") } else { OperandType::Unknown }
            }
            Returns::FirstOperand => {
                match applications.pop() {
                    Some(OperatorApplication {
                        left: Some(left),
                        resolution: OperatorResolution::Selected(selected),
                        ..
                    }) if returns_bool(&selected) => {
                        let left_type = self.type_of(left)?;
                        selected.into_left().map_or(OperandType::Unknown, |evidence| {
                            let typmod = match left_type {
                                OperandType::Known { typmod, .. }
                                    if evidence.conversion().is_empty() =>
                                {
                                    typmod
                                }
                                _ => None,
                            };
                            OperandType::Known { type_name: evidence.into_target(), typmod }
                        })
                    }
                    _ => OperandType::Unknown,
                }
            }
            Returns::Result => {
                match applications.pop().map(|application| application.resolution) {
                    Some(OperatorResolution::Selected(selected)) => {
                        without_typmod(selected.into_result_type())
                    }
                    _ => OperandType::Unknown,
                }
            }
        })
    }

    /// The applications of `left [NOT] IN (elements)`, written by the node
    /// at `node`, `None` when a type or a reference they depend on is
    /// unknown or a row is compared.
    fn in_list<'node>(
        &self,
        node: usize,
        left: &'node Expr,
        elements: &'node [Expr],
        negated: bool,
    ) -> Result<Option<Vec<OperatorApplication<'node, 'db, DB>>>, LookupError> {
        if is_row(left) || elements.iter().any(is_row) {
            return Ok(None);
        }
        let (name, quantifier) =
            if negated { ("<>", Quantifier::All) } else { ("=", Quantifier::Any) };
        let mut kept = Vec::new();
        let mut collapsible = Vec::new();
        for element in elements {
            match self.holds_own_columns(element)? {
                Some(true) => kept.push(element),
                Some(false) => collapsible.push(element),
                None => return Ok(None),
            }
        }
        let mut applications = Vec::with_capacity(elements.len());
        let collapse = if collapsible.len() > 1 {
            self.collapse(left, &collapsible)?
        } else {
            Collapse::Apart
        };
        let separate = match collapse {
            Collapse::Unknown => return Ok(None),
            Collapse::Into(element_type) => {
                let built = quantifier.over(ArraySource::Built(collapsible));
                let name = TargetName::new(name, false);
                applications.push(self.resolved(
                    (node, 0),
                    name,
                    Some(left),
                    built,
                    &element_type,
                )?);
                kept
            }
            Collapse::Apart => elements.iter().collect(),
        };
        for element in separate {
            let element_type = self.type_of(element)?;
            let name = TargetName::new(name, false);
            let site = (node, applications.len());
            applications.push(self.resolved(
                site,
                name,
                Some(left),
                Operand::Node(element),
                &element_type,
            )?);
        }
        Ok(Some(applications))
    }

    /// The applications of `name` the subquery comparison written by the
    /// node at `node` builds, one per field of `left` and the output column
    /// of `query` it meets, `None` when either width is not enumerated or
    /// the two differ.
    fn sublink<'node>(
        &self,
        node: usize,
        name: &TargetName<'node>,
        left: &'node Expr,
        query: &'node Query,
    ) -> Result<Option<Vec<OperatorApplication<'node, 'db, DB>>>, LookupError> {
        let Some((fields, outputs)) = self.sublink_operands(left, query) else { return Ok(None) };
        if fields.len() != outputs.len() {
            return Ok(None);
        }
        let mut applications = Vec::with_capacity(fields.len());
        for (column, (field, definition)) in fields.into_iter().zip(outputs).enumerate() {
            let output_type = self.output_type(definition)?;
            let right = Operand::Output { query, column };
            let name = name.clone();
            applications.push(self.resolved(
                (node, column),
                name,
                Some(field),
                right,
                &output_type,
            )?);
        }
        Ok(Some(applications))
    }

    /// How the number of columns the subquery of the subquery comparison
    /// `expression` outputs orders against the number of fields it tests,
    /// for a node whose two widths are enumerated and differ, which
    /// `transformSubLink` refuses.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ExpressionNotInQuery`] for a node of another
    /// query.
    pub(crate) fn sublink_width(
        &self,
        expression: &Expr,
    ) -> Result<Option<core::cmp::Ordering>, LookupError> {
        self.check(expression)?;
        let Some(Form::Sublink { left, query, .. }) = form(expression) else { return Ok(None) };
        Ok(self
            .sublink_operands(left, query)
            .map(|(fields, outputs)| outputs.len().cmp(&fields.len()))
            .filter(|order| order.is_ne()))
    }

    /// The fields a subquery comparison tests of `left`, and the definition
    /// of each column `query` outputs, `None` when either is not enumerated.
    fn sublink_operands<'node>(
        &self,
        left: &'node Expr,
        query: &Query,
    ) -> Option<(Vec<&'node Expr>, Vec<ColumnDefinition<'_, 'query, 'db, DB>>)> {
        let fields = row_fields(left)?;
        let outputs = self
            .scope
            .scope_for_query(query)?
            .outputs()
            .map(|output| {
                match output {
                    QueryOutput::Column { definition, .. } => Some(definition),
                    QueryOutput::Unexpanded { .. } => None,
                }
            })
            .collect::<Option<Vec<_>>>()?;
        Some((fields, outputs))
    }

    /// The `=` comparisons of the simple `CASE` written by the node at
    /// `node`, of `operand` with the value of each of `conditions`, as
    /// `transformCaseExpr` builds them. An untyped literal operand is read as
    /// `text` before any comparison.
    fn case_comparisons<'node>(
        &self,
        node: usize,
        operand: &'node Expr,
        conditions: &'node [CaseWhen],
    ) -> Result<Vec<OperatorApplication<'node, 'db, DB>>, LookupError> {
        let operand_type = self.type_of(operand)?;
        let untyped = operand_type == OperandType::UntypedLiteral;
        let operand_type = if untyped { catalog("text") } else { operand_type };
        let mut applications = Vec::with_capacity(conditions.len());
        for (position, when) in conditions.iter().enumerate() {
            let value = &when.condition;
            let mut application = self.resolved_as(
                (node, position),
                TargetName::new("=", false),
                Some(operand),
                Some(&operand_type),
                Operand::Node(value),
                &self.type_of(value)?,
            );
            if untyped && let OperatorResolution::Selected(selected) = &mut application.resolution {
                selected.precede_left(CoercionStep::LiteralInput {
                    type_name: sqlparser_expr_eval::Type::Builtin(
                        sql_values::postgres::BuiltinType::Text,
                    ),
                });
            }
            applications.push(application);
        }
        Ok(applications)
    }

    /// What PostgreSQL does with the `IN` list elements `elements` it may
    /// build into one array, deciding by the common type of `left` and the
    /// elements.
    pub(crate) fn collapse(
        &self,
        left: &Expr,
        elements: &[&Expr],
    ) -> Result<Collapse<'_>, LookupError> {
        let mut types = Vec::with_capacity(elements.len() + 1);
        for node in core::iter::once(left).chain(elements.iter().copied()) {
            let Some((pg_type, _)) = typed_input(self.database, &self.type_of(node)?) else {
                return Ok(Collapse::Unknown);
            };
            types.push(pg_type);
        }
        let common = select_common_type(self.database, &types, |pg_type| pg_type).ok();
        Ok(common
            .and_then(|common| {
                let scalar = match common {
                    None => return Some(Collapse::Apart),
                    Some(CommonType::At(position)) => types.swap_remove(position),
                    Some(CommonType::Base(base)) => base,
                    Some(CommonType::AllUnknown) => PgType::TEXT,
                };
                let scalar = canonical_owned(self.database, scalar);
                let arrays = facts(self.database, &scalar)?.array_type().is_some();
                // `record` keeps its elements apart for the row comparisons.
                Some(if arrays && scalar != PgType::RECORD {
                    Collapse::Into(known(self.database, scalar, None))
                } else {
                    Collapse::Apart
                })
            })
            .unwrap_or(Collapse::Unknown))
    }

    /// The type of each element of the array `array` evaluates to, as an
    /// operator comparing with each of them reads it.
    pub(crate) fn element_type_of(&self, array: &Expr) -> Result<OperandType<'db>, LookupError> {
        Ok(element_type(self.database, self.type_of(array)?).into_owned())
    }

    /// The evidence of `element` converted into `element_type`, the element
    /// type of the array PostgreSQL builds of an `IN` list or an `ARRAY[...]`
    /// constructor, as `transformAExprIn` and `transformArrayExpr` coerce each
    /// element, or `None` when the type of `element` is unknown or the facts
    /// prove no conversion.
    pub(crate) fn element_evidence(
        &self,
        element: &Expr,
        element_type: &TargetName<'_>,
        coercion_context: crate::utils::coercion::Context,
    ) -> Result<Option<crate::structs::OperandEvidence<'db, DB>>, LookupError> {
        let Some((source, held)) = typed_input(self.database, &self.type_of(element)?) else {
            return Ok(None);
        };
        let target = canonical_owned(self.database, PgType::from_target(element_type));
        let Some(name) = type_name(self.database, &target) else { return Ok(None) };
        let steps = crate::utils::coercion::assignment(
            self.database,
            (&source, held),
            (&target, None),
            coercion_context,
        )
        .ok()
        .flatten();
        Ok(steps.map(|steps| crate::structs::OperandEvidence::new(name, false, steps)))
    }

    /// Whether `element` holds a column reference that binds in the query
    /// level the element sits in, `None` when a reference in it binds nothing
    /// or names a whole row.
    fn holds_own_columns(&self, element: &Expr) -> Result<Option<bool>, LookupError> {
        let mut visitor = OwnColumns { context: self, depth: 0 };
        match walk(element, &mut visitor) {
            ControlFlow::Continue(()) => Ok(Some(false)),
            ControlFlow::Break(found) => found,
        }
    }

    /// Whether the column reference `reference` binds `levels_up` query
    /// levels out from where it sits, `None` when it binds nothing or names a
    /// whole row.
    fn binds_levels_up(
        &self,
        reference: &Expr,
        levels_up: usize,
    ) -> Result<Option<bool>, LookupError> {
        match self.rule(reference) {
            Some(SiteRule::Scope(cursor)) => {
                self.scope.binds_levels_up(cursor, reference, levels_up)
            }
            _ => Ok(None),
        }
    }

    /// The type of `VALUE` when `expression` is that keyword in a domain
    /// constraint's context.
    pub(crate) fn domain_value(&self, expression: &Expr) -> Option<OperandType<'db>> {
        match expression {
            Expr::Identifier(Ident { value, quote_style: None, .. })
                if value.eq_ignore_ascii_case("value") =>
            {
                self.value.clone()
            }
            _ => None,
        }
    }

    /// The type of the parameter `$n` names in a function body's context,
    /// the variable PL/pgSQL declares under `$n` in a PL/pgSQL body's, `$0`
    /// included, and [`OperandType::UntypedLiteral`] for `$n` of a statement
    /// declaring no parameter types. Any other placeholder is
    /// [`OperandType::Unknown`].
    fn positional(&self, placeholder: &str) -> OperandType<'db> {
        if let Some(variables) = self.variables {
            return variables
                .lookup(&[placeholder.into()])
                .and_then(|(variable, _)| variable.data_type().ok().cloned())
                .unwrap_or(OperandType::Unknown);
        }
        let Some(position) = placeholder
            .strip_prefix('$')
            .and_then(|position| position.parse::<usize>().ok())
            .and_then(|position| position.checked_sub(1))
        else {
            return OperandType::Unknown;
        };
        match &self.parameters {
            Parameters::Undeclared => OperandType::UntypedLiteral,
            parameters => parameters.declared(position).cloned().unwrap_or(OperandType::Unknown),
        }
    }

    /// Whether `expression` is a node of the query.
    fn holds(&self, expression: &Expr) -> bool {
        self.nodes.binary_search(&address(expression)).is_ok()
    }

    /// Refuses `expression` unless it is a node of the query.
    fn check(&self, expression: &Expr) -> Result<(), LookupError> {
        if self.holds(expression) {
            Ok(())
        } else {
            Err(LookupError::ExpressionNotInQuery { expression: expression.to_string() })
        }
    }

    /// The database the context reads.
    pub(crate) fn database(&self) -> &'db DB {
        self.database
    }

    /// How the context compares identifiers.
    pub(crate) fn case(&self) -> IdentifierCase {
        self.case
    }

    /// Whether the column reference `expression`, resolved by `rule` and
    /// binding a relation of the scope `bound` names, reads rows the query
    /// builds, the rows of grouping sets or of a `RETURNING` list.
    pub(crate) fn reads_built_rows(
        &self,
        rule: SiteRule,
        bound: Option<usize>,
        expression: &Expr,
    ) -> bool {
        self.scope.reads_built_rows(rule, bound, expression)
    }

    /// The relation a reference at `expression` reached, `reached` with its
    /// null extension read where the reference sits, since the `ON` of a join
    /// reads the rows of its sides before any later join extends them.
    pub(crate) fn relation_at(
        &self,
        reached: Option<RelationSlot>,
        origin: ColumnOrigin,
        expression: &Expr,
    ) -> Option<RelationSlot> {
        let mut slot = reached?;
        if let ColumnOrigin::Entry { factor, .. } = origin
            && let Some(extended) = self.scope.null_extended_in_join(slot.scope, factor, expression)
        {
            slot.relation.null_extended = extended;
        }
        Some(slot)
    }

    /// The function and input ordinal the positional parameter `placeholder`
    /// names in a function body, `None` outside
    /// [`ExpressionScope::FunctionBody`] or past its inputs.
    pub(crate) fn positional_parameter(
        &self,
        placeholder: &str,
    ) -> Option<(&'db DB::Function, usize)> {
        let ordinal = placeholder.strip_prefix('$')?.parse::<usize>().ok()?.checked_sub(1)?;
        self.parameters.declared(ordinal).and(self.function).map(|function| (function, ordinal))
    }

    /// The PL/pgSQL variable the positional parameter `placeholder` names,
    /// `None` outside [`ExpressionScope::PlPgSql`].
    pub(crate) fn positional_variable(&self, placeholder: &str) -> Option<PlPgSqlVariable<'db>> {
        self.variables?.lookup(&[placeholder.into()]).map(|(variable, _)| variable)
    }

    /// Whether `expression` is a node of the context's root.
    pub(crate) fn is_node(&self, expression: &Expr) -> bool {
        self.holds(expression)
    }

    /// The position of the scope holding the names the context's scope
    /// reaches, as a [`RelationSlot`] names it.
    pub(crate) fn root_scope(&self) -> usize {
        self.scope.root_scope()
    }

    /// The relation the `FROM` item `factor` adds to the scope holding it,
    /// with the table it reads when it reads a stored table directly.
    pub(crate) fn factor_relation(
        &self,
        factor: &TableFactor,
    ) -> Option<(RelationSlot, Option<&'db DB::Table>)> {
        self.scope.factor_relation(factor)
    }
}

/// Where `expression` sits in memory, which identifies it among the nodes of
/// the borrowed query.
fn address(expression: &Expr) -> usize {
    core::ptr::from_ref(expression).addr()
}

/// A call of `name` passing `arguments` whose function nothing tells, since
/// the path it is looked up on is unknown.
fn undetermined_call<'node, 'db, DB: DatabaseLike>(
    name: TargetName<'node>,
    arguments: Vec<&'node Expr>,
) -> CallApplication<'node, 'db, DB> {
    CallApplication {
        name,
        arguments,
        resolution: CallResolution::Undetermined(Vec::new()),
        refused: None,
    }
}

/// Whether the function or operator declared as `name` lives outside
/// `pg_catalog`.
fn outside_catalog(name: &TargetName<'_>) -> bool {
    name.schema()
        .is_none_or(|schema| !identifiers_match(schema, name.schema_is_quoted(), PG_CATALOG, false))
}

/// The type of a `pg_catalog` type with no modifier.
fn catalog(name: &'static str) -> OperandType<'static> {
    OperandType::Known {
        type_name: TargetName::new(name, false).with_schema(PG_CATALOG, false),
        typmod: None,
    }
}

/// What a name written after a dot is in the value before it.
enum FieldOf<'db> {
    /// A field of this type.
    Held(OperandType<'db>),
    /// No field of the value's composite type.
    Missing,
    /// Nothing, since the value's type is no composite.
    Scalar,
    /// Nothing certain, since the value's type is not known.
    Unknown,
}

/// The declared type of a view's output column, unknown for a column the
/// view does not have.
pub(crate) fn view_column_type<'a, D: DatabaseLike>(
    database: &'a D,
    view: &'a impl ViewLike<DB = D>,
    field: &str,
    quoted: bool,
) -> Result<OperandType<'a>, LookupError> {
    Ok(view_column(database, view, field, quoted)?.unwrap_or(OperandType::Unknown))
}

/// The declared type of the output column `field` of `view`, and `None`
/// when every output column of `view` has a known name and none is `field`.
pub(crate) fn view_column<'a, D: DatabaseLike>(
    database: &'a D,
    view: &'a impl ViewLike<DB = D>,
    field: &str,
    quoted: bool,
) -> Result<Option<OperandType<'a>>, LookupError> {
    let context = ExpressionContext::new(view.definition(), database, database.identifier_case())?;
    let mut unnamed = false;
    for (position, output) in context.query_outputs(view.definition()).enumerate() {
        let QueryOutput::Column { name, definition, .. } = output else {
            return Ok(Some(OperandType::Unknown));
        };
        let Some((name, name_quoted)) = view
            .declared_column_names()
            .get(position)
            .map(|(name, quoted)| (name.as_str(), *quoted))
            .or(name)
        else {
            unnamed = true;
            continue;
        };
        if database.identifier_case().identifiers_match(name, name_quoted, field, quoted) {
            return context.output_type(definition).map(|found| Some(found.into_owned()));
        }
    }
    Ok(unnamed.then_some(OperandType::Unknown))
}

/// The type of a value of the column type `data_type`.
pub(crate) fn column_type<'a, D: DatabaseLike>(
    database: &'a D,
    data_type: &'a D::DataType,
) -> OperandType<'a> {
    let (Some(pg_type), Some(typmod)) =
        (PgType::parse(&data_type.name(database)), data_type.typmod(database))
    else {
        return OperandType::Unknown;
    };
    known(database, pg_type, typmod.value())
}

/// The type a cast or a typed string names, with the modifier it declares.
pub(crate) fn declared_type<'a, D: DatabaseLike>(
    database: &'a D,
    data_type: &DataType,
) -> OperandType<'a> {
    let Some(typmod) = type_modifier::declared(data_type) else {
        return OperandType::Unknown;
    };
    known(database, PgType::of(data_type), typmod.value())
}

/// Resolves a type under the path a body compiles with.
pub(crate) fn type_on_path<D: DatabaseLike>(
    database: &D,
    pg_type: PgType,
    path: &BodyPath<'_>,
) -> Result<Option<PgType>, LookupError> {
    let name = match pg_type {
        PgType::Array(element) => {
            return Ok(type_on_path(database, *element, path)?.map(PgType::array));
        }
        PgType::Catalog(_) => return Ok(Some(pg_type)),
        PgType::Other(_) => return Ok(None),
        PgType::Named(name) => name,
    };
    let resolve = |schema: &str, quoted: bool| {
        let qualified =
            TargetName::new(name.name(), name.name_is_quoted()).with_schema(schema, quoted);
        database
            .type_facts(qualified.clone())
            .map(|_| canonical_owned(database, PgType::from_target(&qualified)))
    };
    if let Some(schema) = name.schema() {
        return Ok(resolve(schema, name.schema_is_quoted()));
    }
    Ok(match path {
        BodyPath::Database => {
            type_search_path(|| database.search_path())
                .find_map(|(schema, quoted)| resolve(schema, quoted))
        }
        BodyPath::Set(path) => {
            type_search_path(|| path.iter().map(|(schema, quoted)| (schema.as_ref(), *quoted)))
                .find_map(|(schema, quoted)| resolve(schema, quoted))
        }
        BodyPath::Unknown(error) => return Err(error.clone()),
    })
}

/// The type `pg_type` names in `database`, carrying `typmod`.
fn known<D: DatabaseLike>(database: &D, pg_type: PgType, typmod: Option<i32>) -> OperandType<'_> {
    match type_name(database, &canonical_owned(database, pg_type)) {
        Some(type_name) => OperandType::Known { type_name, typmod },
        None => OperandType::Unknown,
    }
}

/// The type a declaration names by `type_name`, as a function argument or a
/// PL/pgSQL variable declares it, without a modifier.
pub(crate) fn declared_type_named<'db, D: DatabaseLike>(
    database: &'db D,
    type_name: &str,
) -> OperandType<'db> {
    PgType::parse(type_name).map_or(OperandType::Unknown, |pg_type| known(database, pg_type, None))
}

/// The type of an array of `element`, carrying the element's modifier as
/// PL/pgSQL's `%TYPE[]` does.
pub(crate) fn array_of<'db, D: DatabaseLike>(
    database: &'db D,
    element: &OperandType<'_>,
) -> OperandType<'db> {
    match element {
        OperandType::Known { type_name, typmod } => {
            known(database, PgType::from_target(type_name).array(), *typmod)
        }
        OperandType::UntypedLiteral | OperandType::Sqlite { .. } | OperandType::Unknown => {
            OperandType::Unknown
        }
    }
}

/// The operand type of a PostgreSQL built-in.
fn builtin_operand(builtin: BuiltinType) -> OperandType<'static> {
    if builtin == BuiltinType::Unknown {
        return OperandType::UntypedLiteral;
    }
    OperandType::Known {
        type_name: TargetName::new(builtin.catalog_name(), false).with_schema(PG_CATALOG, false),
        typmod: (builtin.typmod() != -1).then_some(builtin.typmod()),
    }
}

/// The digits of the numeric constant `doNegate` folds `expression` into and
/// whether the constant is negative, for a `-` over a numeric literal or over
/// such a folded constant.
fn folded(expression: &Expr) -> Option<(&str, bool)> {
    let Expr::UnaryOp { op: UnaryOperator::Minus, expr } = expression else { return None };
    signed_number(expr, true)
}

/// Whether `expression` itself applies operators that
/// [`ExpressionContext::operators`] derives, read from how it is written.
pub(crate) fn applies_operators(expression: &Expr) -> bool {
    folded(expression).is_none()
        && match form(expression) {
            Some(Form::Applies(applied, _)) => !applied.is_empty(),
            Some(Form::InList { .. } | Form::Sublink { .. }) => true,
            None => simple_case(expression).is_some(),
        }
}

/// The operand of the simple `CASE` `expression` and its `WHEN` clauses,
/// `None` for any other node and for a `CASE` comparing a row.
fn simple_case(expression: &Expr) -> Option<(&Expr, &[CaseWhen])> {
    let Expr::Case { operand: Some(operand), conditions, .. } = expression else { return None };
    let compares_row = is_row(operand) || conditions.iter().any(|when| is_row(&when.condition));
    (!compares_row).then_some((operand, conditions.as_slice()))
}

/// How PostgreSQL evaluates `expression`, or `None` for a form the context
/// does not derive.
fn form(expression: &Expr) -> Option<Form<'_>> {
    let (applied, returns) = match expression {
        Expr::Identifier(_)
        | Expr::CompoundIdentifier(_)
        | Expr::Value(_)
        | Expr::TypedString(_)
        | Expr::Cast { kind: CastKind::Cast | CastKind::DoubleColon, .. }
        | Expr::Collate { .. } => (Vec::new(), Returns::Result),
        // Two row constructors compare field by field, as
        // `make_row_comparison_op` builds it.
        Expr::BinaryOp { left, op, right } if is_row(left) && is_row(right) => {
            (field_comparisons(&binary_operator_name(op)?, left, right)?, Returns::Bool)
        }
        Expr::BinaryOp { left, op, right } if !is_row(left) && !is_row(right) => {
            let name = binary_operator_name(op)?;
            let applied = Applied { name, left: Some(left), right: Right::Node(right) };
            (Vec::from([applied]), Returns::Result)
        }
        Expr::UnaryOp { op, expr } => {
            (Vec::from([Applied::named(prefix_operator_name(*op)?, None, expr)]), Returns::Result)
        }
        Expr::Like { negated, any, kind: LikeKind::Like, expr, pattern, escape_char } => {
            let name = if *negated { "!~~" } else { "~~" };
            return like(name, *any, expr, pattern, escape_char.as_deref());
        }
        Expr::ILike { negated, any, expr, pattern, escape_char } => {
            let name = if *negated { "!~~*" } else { "~~*" };
            return like(name, *any, expr, pattern, escape_char.as_deref());
        }
        Expr::SimilarTo { negated, expr, pattern, escape_char } => {
            let arguments =
                core::iter::once(pattern.as_ref()).chain(escape_char.as_deref()).collect();
            let applied = Applied {
                name: TargetName::new(if *negated { "!~" } else { "~" }, false),
                left: Some(expr),
                right: Right::Call("similar_to_escape", arguments),
            };
            (Vec::from([applied]), Returns::Result)
        }
        // An undecorated `NULL` on either side turns the comparison into a
        // null test on the other operand, rows included.
        Expr::IsDistinctFrom(left, right) | Expr::IsNotDistinctFrom(left, right)
            if is_null(left) || is_null(right) =>
        {
            (Vec::new(), Returns::Bool)
        }
        Expr::IsDistinctFrom(left, right) | Expr::IsNotDistinctFrom(left, right)
            if !is_row(left) && !is_row(right) =>
        {
            (Vec::from([Applied::named("=", Some(left), right)]), Returns::Bool)
        }
        // Two row constructors compare each field pair by `=`, as
        // `make_row_distinct_op` builds it.
        Expr::IsDistinctFrom(left, right) | Expr::IsNotDistinctFrom(left, right)
            if is_row(left) && is_row(right) =>
        {
            (field_comparisons(&TargetName::new("=", false), left, right)?, Returns::Bool)
        }
        Expr::Function(function) => {
            let (left, right) = nullif_operands(function)?;
            (Vec::from([Applied::named("=", Some(left), right)]), Returns::FirstOperand)
        }
        Expr::Between { expr, negated, low, high }
            if !is_row(expr) && !is_row(low) && !is_row(high) =>
        {
            let (lower, upper) = if *negated { ("<", ">") } else { (">=", "<=") };
            let bounds =
                [Applied::named(lower, Some(expr), low), Applied::named(upper, Some(expr), high)];
            (Vec::from(bounds), Returns::Bool)
        }
        Expr::AnyOp { left, compare_op, right, .. } => {
            return quantified(compare_op, Quantifier::Any, left, right);
        }
        Expr::AllOp { left, compare_op, right } => {
            return quantified(compare_op, Quantifier::All, left, right);
        }
        Expr::In { expr, target: InTarget::List(elements), negated, global: false } => {
            return Some(Form::InList { left: expr, elements, negated: *negated });
        }
        // `NOT IN` negates the `= ANY` its subquery applies.
        Expr::In { expr, target: InTarget::Subquery(query), global: false, .. } => {
            return Some(Form::Sublink { name: TargetName::new("=", false), left: expr, query });
        }
        _ => return None,
    };
    Some(Form::Applies(applied, returns))
}

/// The operator `name` applied to each field pair of the row constructors
/// `left` and `right`, `None` for rows whose fields are not enumerated or
/// differ in number.
fn field_comparisons<'node>(
    name: &TargetName<'node>,
    left: &'node Expr,
    right: &'node Expr,
) -> Option<Vec<Applied<'node>>> {
    let (left, right) = (row_fields(left)?, row_fields(right)?);
    if left.is_empty() || left.len() != right.len() {
        return None;
    }
    Some(
        left.into_iter()
            .zip(right)
            .map(|(left, right)| {
                Applied { name: name.clone(), left: Some(left), right: Right::Node(right) }
            })
            .collect(),
    )
}

/// How `expr [NOT] [I]LIKE pattern [ESCAPE escape]` applies the operator
/// `name`, or `expr [NOT] [I]LIKE ANY (pattern)` when `any`, over an array
/// or a subquery.
fn like<'node>(
    name: &'static str,
    any: bool,
    expr: &'node Expr,
    pattern: &'node Expr,
    escape: Option<&'node Expr>,
) -> Option<Form<'node>> {
    let name = TargetName::new(name, false);
    let (right, returns) = match (any, escape) {
        (false, None) => (Right::Node(pattern), Returns::Result),
        (false, Some(escape)) => {
            (Right::Call("like_escape", Vec::from([pattern, escape])), Returns::Result)
        }
        (true, None) => {
            if let Some(query) = subquery(pattern) {
                return Some(Form::Sublink { name, left: expr, query });
            }
            (Right::Elements(pattern, Quantifier::Any), Returns::Bool)
        }
        // PostgreSQL's grammar takes no `ESCAPE` after `LIKE ANY`.
        (true, Some(_)) => return None,
    };
    let applied = Applied { name, left: Some(expr), right };
    Some(Form::Applies(Vec::from([applied]), returns))
}

/// How `left op ANY|ALL (right)` applies `op` over an array or a subquery,
/// `None` for an operator PostgreSQL does not name.
fn quantified<'node>(
    op: &'node BinaryOperator,
    quantifier: Quantifier,
    left: &'node Expr,
    right: &'node Expr,
) -> Option<Form<'node>> {
    let name = binary_operator_name(op)?;
    if let Some(query) = subquery(right) {
        return Some(Form::Sublink { name, left, query });
    }
    let applied = Applied { name, left: Some(left), right: Right::Elements(right, quantifier) };
    Some(Form::Applies(Vec::from([applied]), Returns::Bool))
}

/// The query of `expression`, parentheses aside, for a subquery, which
/// PostgreSQL's grammar reads after `IN`, `ANY`, `SOME` and `ALL` as the
/// rows to compare with even inside further parentheses.
fn subquery(expression: &Expr) -> Option<&Query> {
    match unnest(expression) {
        Expr::Subquery(query) => Some(query),
        _ => None,
    }
}

/// The fields a subquery comparison tests of `left`: those of a row
/// constructor, as `transformSubLink` splits a `RowExpr`, or `left` itself,
/// `None` for a constructor whose fields are not enumerated.
fn row_fields(left: &Expr) -> Option<Vec<&Expr>> {
    let fields = match unnest(left) {
        Expr::Tuple(fields) => fields.iter().collect(),
        Expr::Function(function) if is_row(left) => plain_arguments(function)?,
        _ => return Some(Vec::from([left])),
    };
    let enumerated = fields
        .iter()
        .all(|field| !matches!(field, Expr::Wildcard(_) | Expr::QualifiedWildcard(..)));
    enumerated.then_some(fields)
}

/// The type of each element of an array of type `array`, a domain read as
/// its base type as `get_base_element_type` reads it, an untyped literal
/// staying untyped as PostgreSQL resolves it against the operator's array
/// type, and nothing for a value that is no array or whose domain base the
/// database does not answer.
fn element_type<'a, D: DatabaseLike>(database: &'a D, array: OperandType<'a>) -> OperandType<'a> {
    let OperandType::Known { type_name, typmod } = array else { return array };
    element_of(database, &type_name, typmod).unwrap_or(OperandType::Unknown)
}

/// The type of each element of the array type `array`, carrying `typmod`,
/// a domain read as its base type.
fn element_of<'a, D: DatabaseLike>(
    database: &'a D,
    array: &TargetName<'_>,
    typmod: Option<i32>,
) -> Option<OperandType<'a>> {
    let declared = canonical_owned(database, PgType::from_target(array));
    let domain_base = match base(database, &declared).ok()? {
        Cow::Owned(base) => Some(base),
        Cow::Borrowed(_) => None,
    };
    // The modifier a column of a domain carries is the domain's, not its
    // elements'.
    let (array, typmod) = match domain_base {
        Some(base) => (base, None),
        None => (declared, typmod),
    };
    Some(known(database, array.into_element()?, typmod))
}

/// Walks an `IN` list element for a column reference that binds in the
/// list's own query level.
struct OwnColumns<'c, 'query, 'db, DB: DatabaseLike> {
    context: &'c ExpressionContext<'query, 'db, DB>,
    /// How many queries nested in the element the walk is inside.
    depth: usize,
}

impl<DB: DatabaseLike> Visitor for OwnColumns<'_, '_, '_, DB> {
    /// Whether a reference of the list's own level was found, `None` when a
    /// reference binds nothing.
    type Break = Result<Option<bool>, LookupError>;

    fn pre_visit_query(&mut self, _query: &Query) -> ControlFlow<Self::Break> {
        self.depth += 1;
        ControlFlow::Continue(())
    }

    fn post_visit_query(&mut self, _query: &Query) -> ControlFlow<Self::Break> {
        self.depth -= 1;
        ControlFlow::Continue(())
    }

    fn pre_visit_expr(&mut self, expression: &Expr) -> ControlFlow<Self::Break> {
        if !matches!(
            expression,
            Expr::Identifier(_) | Expr::CompoundIdentifier(_) | Expr::QualifiedWildcard(..)
        ) {
            return ControlFlow::Continue(());
        }
        match self.context.binds_levels_up(expression, self.depth) {
            Ok(Some(false)) => ControlFlow::Continue(()),
            found => ControlFlow::Break(found),
        }
    }
}

/// Whether `expression` is the undecorated `NULL` literal, parentheses
/// aside, as `exprIsNullConstant` reads it.
fn is_null(expression: &Expr) -> bool {
    matches!(unnest(expression), Expr::Value(value) if value.value == Value::Null)
}

/// Whether `expression` is a row constructor, which turns a comparison into a
/// row comparison applying one operator per column.
pub(crate) fn is_row(expression: &Expr) -> bool {
    match unnest(expression) {
        Expr::Tuple(_) => true,
        Expr::Function(function) => is_row_call(function),
        _ => false,
    }
}

/// The name `function` is called by when it is one unquoted identifier.
fn unquoted_name(function: &Function) -> Option<&str> {
    match function.name.0.as_slice() {
        [ObjectNamePart::Identifier(Ident { value, quote_style: None, .. })] => Some(value),
        _ => None,
    }
}

/// The nodes the arguments of `function` come from, in the order it writes
/// them, or `None` for a call written with an aggregate's or a window
/// function's clauses, with a subquery or with a `*` argument.
pub(crate) fn plain_arguments(function: &Function) -> Option<Vec<&Expr>> {
    let plain = matches!(function.parameters, FunctionArguments::None)
        && function.filter.is_none()
        && function.null_treatment.is_none()
        && function.over.is_none()
        && function.within_group.is_empty()
        && function.keep.is_none();
    match &function.args {
        _ if !plain => None,
        FunctionArguments::None => Some(Vec::new()),
        FunctionArguments::Subquery(_) => None,
        FunctionArguments::List(list) => {
            if list.duplicate_treatment.is_some() || !list.clauses.is_empty() {
                return None;
            }
            list.args.iter().map(argument_expression).collect()
        }
    }
}

/// The clauses a call writes that PostgreSQL checks against the kind of
/// function the call selects.
#[derive(Debug, Clone, Copy)]
struct CallClauses {
    /// The call passes `*`.
    star: bool,
    /// An argument is passed by name.
    named: bool,
    /// `DISTINCT` precedes the arguments.
    distinct: bool,
    /// The arguments end in `ORDER BY`.
    ordered: bool,
    /// How many values `WITHIN GROUP` orders by.
    within_group: usize,
    /// The call writes `FILTER`.
    filter: bool,
    /// The call writes `OVER`.
    over: bool,
}

impl CallClauses {
    /// The clauses of a call passing `arguments` and writing nothing else,
    /// as a function in `FROM` does.
    fn listed(arguments: &[FunctionArg]) -> Self {
        Self {
            star: matches!(arguments, [FunctionArg::Unnamed(FunctionArgExpr::Wildcard)]),
            named: arguments.iter().any(|argument| !matches!(argument, FunctionArg::Unnamed(_))),
            distinct: false,
            ordered: false,
            within_group: 0,
            filter: false,
            over: false,
        }
    }

    /// The rule PostgreSQL's grammar refuses the clauses by, whatever
    /// function the call names.
    const fn written_rule(self) -> Option<Misapplied> {
        if self.within_group == 0 {
            None
        } else if self.ordered {
            Some(Misapplied::OrderByWithinGroup)
        } else if self.distinct {
            Some(Misapplied::DistinctWithinGroup)
        } else {
            None
        }
    }

    /// The rule the clauses break on a call of a function that is neither
    /// an aggregate nor a window function, or a call read as a cast.
    const fn plain_rule(self) -> Option<Misapplied> {
        if self.star {
            Some(Misapplied::StarOnPlainFunction)
        } else if self.distinct {
            Some(Misapplied::DistinctOnPlainFunction)
        } else if self.within_group > 0 {
            Some(Misapplied::WithinGroupOnPlainFunction)
        } else if self.ordered {
            Some(Misapplied::OrderByOnPlainFunction)
        } else if self.filter {
            Some(Misapplied::FilterOnPlainFunction)
        } else if self.over {
            Some(Misapplied::OverOnPlainFunction)
        } else {
            None
        }
    }

    /// The rule the clauses break on a call passing `arguments` arguments
    /// to a function of `kind`, an aggregate of `aggregate`, in the order
    /// `ParseFuncOrColumn` checks them, which refuses a procedure before
    /// looking at any clause.
    const fn kind_rule(
        self,
        kind: FunctionKind,
        aggregate: Option<AggregateKind>,
        arguments: usize,
    ) -> Option<Misapplied> {
        let ordered_set = matches!(
            aggregate,
            Some(AggregateKind::OrderedSet { .. } | AggregateKind::HypotheticalSet { .. })
        );
        let rule = match kind {
            FunctionKind::Normal => return self.plain_rule(),
            FunctionKind::Procedure => return Some(Misapplied::ProcedureCalled),
            FunctionKind::Aggregate if ordered_set => {
                if self.within_group == 0 {
                    Some(Misapplied::WithinGroupRequired)
                } else if self.over {
                    Some(Misapplied::OverOnOrderedSetAggregate)
                } else {
                    None
                }
            }
            FunctionKind::Aggregate if self.within_group > 0 => {
                Some(Misapplied::WithinGroupOnNormalAggregate)
            }
            FunctionKind::Window if !self.over => Some(Misapplied::OverRequired),
            FunctionKind::Window if self.within_group > 0 => {
                Some(Misapplied::WithinGroupOnWindowFunction)
            }
            FunctionKind::Aggregate | FunctionKind::Window => None,
        };
        if rule.is_some() {
            return rule;
        }
        let aggregate = matches!(kind, FunctionKind::Aggregate);
        let starless = aggregate && arguments == 0 && !self.star;
        if !self.over {
            if starless {
                Some(Misapplied::StarRequired)
            } else if self.named {
                Some(Misapplied::NamedArgumentOnAggregate)
            } else {
                None
            }
        } else if self.distinct {
            Some(Misapplied::DistinctOverWindow)
        } else if starless {
            Some(Misapplied::StarRequired)
        } else if self.ordered {
            Some(Misapplied::OrderByOverWindow)
        } else if !aggregate && self.filter {
            Some(Misapplied::FilterOnWindowFunction)
        } else {
            None
        }
    }
}

/// Whether `arguments` arguments, the last `ordered` of them those `WITHIN
/// GROUP` orders by, split into direct and ordered ones as `called`, an
/// aggregate of `aggregate`, declares, which holds for any call of a
/// function no ordered-set aggregate.
///
/// A hypothetical-set aggregate whose direct and ordered arguments are all
/// variadic takes as many direct ones as ordered ones, and an ordered-set
/// one of that shape at least one direct one more than ordered ones.
fn divides<F: FunctionLike>(
    called: &F,
    aggregate: Option<AggregateKind>,
    arguments: usize,
    ordered: usize,
) -> bool {
    let (direct, hypothetical) = match aggregate {
        Some(AggregateKind::OrderedSet { direct_arguments }) => (direct_arguments, false),
        Some(AggregateKind::HypotheticalSet { direct_arguments }) => (direct_arguments, true),
        Some(AggregateKind::Normal) | None => return true,
    };
    let (inputs, variadic) = called
        .argument_modes()
        .filter(|mode| !matches!(mode, ArgMode::Out))
        .fold((0, false), |(inputs, _), mode| (inputs + 1, matches!(mode, ArgMode::Variadic)));
    if !variadic || direct < inputs {
        return arguments - ordered == direct;
    }
    let collected = (arguments + 1).saturating_sub(inputs);
    if hypothetical { collected == 2 * ordered } else { collected > ordered }
}

/// Whether PostgreSQL goes on to place the call `function` writes once it
/// selects `called`, a function of `kind` and an aggregate of `aggregate`,
/// which it does when the call writes no clause `ParseFuncOrColumn` refuses
/// first and splits its arguments as `called` declares them.
pub(crate) fn places_call<F: FunctionLike>(
    function: &Function,
    called: &F,
    kind: FunctionKind,
    aggregate: Option<AggregateKind>,
) -> bool {
    let Some((arguments, clauses)) = call_arguments(function) else { return false };
    clauses.written_rule().is_none()
        && clauses.kind_rule(kind, aggregate, arguments.len()).is_none()
        && divides(called, aggregate, arguments.len(), clauses.within_group)
}

/// The nodes the arguments of a call come from, those it writes followed by
/// the ordering arguments of `WITHIN GROUP`, with the clauses the call
/// writes, or `None` for a call written with a subquery, a `*` but
/// `count(*)`'s, or a clause PostgreSQL has no grammar for. `DISTINCT`,
/// `ORDER BY`, `FILTER` and `OVER` pass nothing.
fn call_arguments(function: &Function) -> Option<(Vec<&Expr>, CallClauses)> {
    if !matches!(function.parameters, FunctionArguments::None)
        || function.null_treatment.is_some()
        || function.keep.is_some()
    {
        return None;
    }
    let (mut arguments, mut clauses) = match &function.args {
        FunctionArguments::None => (Vec::new(), CallClauses::listed(&[])),
        FunctionArguments::Subquery(_) => return None,
        FunctionArguments::List(list) => {
            let ordered = |clause: &FunctionArgumentClause| {
                matches!(clause, FunctionArgumentClause::OrderBy(_))
            };
            if !list.clauses.iter().all(ordered) {
                return None;
            }
            let mut clauses = CallClauses::listed(&list.args);
            clauses.distinct = list.duplicate_treatment == Some(DuplicateTreatment::Distinct);
            clauses.ordered = !list.clauses.is_empty();
            (listed_arguments(&list.args)?, clauses)
        }
    };
    arguments.extend(function.within_group.iter().map(|ordering| &ordering.expr));
    clauses.within_group = function.within_group.len();
    clauses.filter = function.filter.is_some();
    clauses.over = function.over.is_some();
    Some((arguments, clauses))
}

/// The nodes `arguments` pass, none for the lone `*` of `count(*)`, or
/// `None` for another `*`.
fn listed_arguments(arguments: &[FunctionArg]) -> Option<Vec<&Expr>> {
    if matches!(arguments, [FunctionArg::Unnamed(FunctionArgExpr::Wildcard)]) {
        return Some(Vec::new());
    }
    arguments.iter().map(argument_expression).collect()
}

/// The operands of `function` when it is the `NULLIF` expression, which
/// PostgreSQL's grammar reads only unqualified, unquoted and with two plain
/// positional arguments.
fn nullif_operands(function: &Function) -> Option<(&Expr, &Expr)> {
    if !unquoted_name(function).is_some_and(|name| name.eq_ignore_ascii_case("nullif")) {
        return None;
    }
    match *positional_arguments(function)?.as_slice() {
        [left, right] => Some((left, right)),
        _ => None,
    }
}

/// The nodes of the arguments of `function` when it passes each plainly by
/// position, as PostgreSQL's grammar reads the expressions it writes like a
/// call.
fn positional_arguments(function: &Function) -> Option<Vec<&Expr>> {
    let FunctionArguments::List(list) = &function.args else { return None };
    if !list.args.iter().all(|argument| matches!(argument, FunctionArg::Unnamed(_))) {
        return None;
    }
    plain_arguments(function)
}

/// The type of a value of type `type_name`, which carries no modifier.
fn without_typmod(type_name: Option<TargetName<'_>>) -> OperandType<'_> {
    type_name
        .map_or(OperandType::Unknown, |type_name| OperandType::Known { type_name, typmod: None })
}

/// The type of the SQL value function of type `type_name` written with
/// `arguments`, which PostgreSQL's grammar fixes before any function
/// lookup, unknown for arguments the grammar refuses.
fn value_function_type<'db, D: DatabaseLike>(
    database: &'db D,
    type_name: &str,
    arguments: &FunctionArguments,
) -> OperandType<'db> {
    PgType::parse(type_name)
        .and_then(|pg_type| {
            let typmod = written_precision(&pg_type, arguments)?;
            Some(known(database, pg_type, typmod.value()))
        })
        .unwrap_or(OperandType::Unknown)
}

/// The modifier a SQL value function of type `pg_type` written with
/// `arguments` carries, the precision a time or timestamp form writes, and
/// `None` for arguments the grammar refuses.
fn written_precision(pg_type: &PgType, arguments: &FunctionArguments) -> Option<TypeModifier> {
    match arguments {
        FunctionArguments::None => Some(TypeModifier::Unmodified),
        FunctionArguments::List(list)
            if matches!(
                pg_type,
                PgType::Catalog(
                    BuiltinType::Time(_)
                        | BuiltinType::TimeTz(_)
                        | BuiltinType::Timestamp(_)
                        | BuiltinType::TimestampTz(_)
                )
            ) && list.duplicate_treatment.is_none()
                && list.clauses.is_empty() =>
        {
            let [FunctionArg::Unnamed(FunctionArgExpr::Expr(precision))] = list.args.as_slice()
            else {
                return None;
            };
            let precision =
                i32::try_from(parse_integer(number_digits(precision)?, false).ok()?).ok()?;
            // The grammar takes an `Iconst`, and cuts one past
            // `MAX_TIMESTAMP_PRECISION` down to it with a warning.
            Some(TypeModifier::Modified(precision.min(6)))
        }
        FunctionArguments::List(_) | FunctionArguments::Subquery(_) => None,
    }
}

/// How a refusal names the type an operand or an argument was weighed as,
/// `unknown` for an untyped literal.
fn weighed_name(weighed: &OperandType<'_>) -> Box<str> {
    match weighed {
        OperandType::Known { type_name, .. } => type_name.name().into(),
        OperandType::UntypedLiteral | OperandType::Sqlite { .. } | OperandType::Unknown => {
            "unknown".into()
        }
    }
}

/// Whether the selected operator returns `bool`, as PostgreSQL requires of
/// the `=` that `IS DISTINCT FROM` and `NULLIF` apply and of the operator a
/// subquery comparison applies.
pub(crate) fn returns_bool<DB: DatabaseLike>(selected: &SelectedOperator<'_, DB>) -> bool {
    selected
        .result_type()
        .is_some_and(|result| result.schema() == Some(PG_CATALOG) && result.name() == "bool")
}

/// The name PostgreSQL looks up for the prefix operator `op`, or `None` for
/// `NOT`, a boolean connective, for a postfix operator, which PostgreSQL 18
/// no longer has, and for a token PostgreSQL's dialect does not write.
pub(crate) const fn prefix_operator_name(op: UnaryOperator) -> Option<&'static str> {
    Some(match op {
        UnaryOperator::Minus => "-",
        UnaryOperator::Plus => "+",
        UnaryOperator::BitwiseNot => "~",
        UnaryOperator::PGAbs => "@",
        UnaryOperator::PGSquareRoot => "|/",
        UnaryOperator::PGCubeRoot => "||/",
        UnaryOperator::PGPrefixFactorial => "!!",
        UnaryOperator::AtDashAt => "@-@",
        UnaryOperator::DoubleAt => "@@",
        UnaryOperator::Hash => "#",
        UnaryOperator::QuestionDash => "?-",
        UnaryOperator::QuestionPipe => "?|",
        _ => return None,
    })
}

/// The name PostgreSQL looks up for the binary operator `op`, or `None` for
/// the boolean connectives, the keyword forms that call no operator of that
/// name, and the tokens PostgreSQL's dialect does not write.
pub(crate) fn binary_operator_name(op: &BinaryOperator) -> Option<TargetName<'_>> {
    let symbol = match op {
        BinaryOperator::PGCustomBinaryOperator(parts) => {
            return match parts.as_slice() {
                [name] => Some(TargetName::new(name, false)),
                [schema, name] => Some(TargetName::new(name, false).with_schema(schema, false)),
                _ => None,
            };
        }
        BinaryOperator::Custom(symbol) => symbol,
        BinaryOperator::Plus => "+",
        BinaryOperator::Minus => "-",
        BinaryOperator::Multiply => "*",
        BinaryOperator::Divide => "/",
        BinaryOperator::Modulo => "%",
        BinaryOperator::StringConcat => "||",
        BinaryOperator::Gt => ">",
        BinaryOperator::Lt => "<",
        BinaryOperator::GtEq => ">=",
        BinaryOperator::LtEq => "<=",
        BinaryOperator::Spaceship => "<=>",
        BinaryOperator::Eq => "=",
        BinaryOperator::NotEq => "<>",
        BinaryOperator::BitwiseOr => "|",
        BinaryOperator::BitwiseAnd => "&",
        BinaryOperator::PGExp => "^",
        BinaryOperator::PGBitwiseXor => "#",
        BinaryOperator::PGBitwiseShiftLeft => "<<",
        BinaryOperator::PGBitwiseShiftRight => ">>",
        BinaryOperator::PGOverlap => "&&",
        BinaryOperator::PGRegexMatch => "~",
        BinaryOperator::PGRegexIMatch => "~*",
        BinaryOperator::PGRegexNotMatch => "!~",
        BinaryOperator::PGRegexNotIMatch => "!~*",
        BinaryOperator::PGLikeMatch => "~~",
        BinaryOperator::PGILikeMatch => "~~*",
        BinaryOperator::PGNotLikeMatch => "!~~",
        BinaryOperator::PGNotILikeMatch => "!~~*",
        BinaryOperator::PGStartsWith => "^@",
        BinaryOperator::Arrow => "->",
        BinaryOperator::LongArrow => "->>",
        BinaryOperator::HashArrow => "#>",
        BinaryOperator::HashLongArrow => "#>>",
        BinaryOperator::AtAt => "@@",
        BinaryOperator::AtArrow => "@>",
        BinaryOperator::ArrowAt => "<@",
        BinaryOperator::HashMinus => "#-",
        BinaryOperator::AtQuestion => "@?",
        BinaryOperator::Question => "?",
        BinaryOperator::QuestionAnd => "?&",
        BinaryOperator::QuestionPipe => "?|",
        BinaryOperator::DoubleHash => "##",
        BinaryOperator::LtDashGt => "<->",
        BinaryOperator::AndLt => "&<",
        BinaryOperator::AndGt => "&>",
        BinaryOperator::LtLtPipe => "<<|",
        BinaryOperator::PipeGtGt => "|>>",
        BinaryOperator::AndLtPipe => "&<|",
        BinaryOperator::PipeAndGt => "|&>",
        BinaryOperator::LtCaret => "<^",
        BinaryOperator::GtCaret => ">^",
        BinaryOperator::QuestionHash => "?#",
        BinaryOperator::QuestionDash => "?-",
        BinaryOperator::QuestionDashPipe => "?-|",
        BinaryOperator::QuestionDoublePipe => "?||",
        BinaryOperator::At => "@",
        BinaryOperator::TildeEq => "~=",
        _ => return None,
    };
    Some(TargetName::new(symbol, false))
}
