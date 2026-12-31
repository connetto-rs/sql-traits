//! What the expressions of a PL/pgSQL body evaluate to, read through the
//! value guarantees of `sqlparser-plpgsql-dataflow` over the database.

use alloc::{
    collections::BTreeMap,
    rc::Rc,
    string::{String, ToString},
    vec::Vec,
};

use sqlparser::{
    ast::{
        ArgMode, DataType, Expr, Function, FunctionCalledOnNull, Ident, ObjectName, Query,
        SelectItem, SetExpr, Statement, TriggerEvent, TriggerObject, TriggerObjectKind,
        TriggerPeriod,
    },
    dialect::PostgreSqlDialect,
};
use sqlparser_expr_eval::{
    self as eval, Callee, Evaluation, Raises, Resolved, Type, sql_values::postgres::PgValue,
};
use sqlparser_plpgsql::{
    embedded::{Block, DeclarationKind, DeclaredType, Node, NodeKind},
    namespace::{Name, NameKind, TriggerVariable},
};
use sqlparser_plpgsql_dataflow::values;
use sqlstate::pg;

use super::{Refusal, Site, Source, TruthContext, any, holding_checks, operations};
use crate::{
    errors::LookupError,
    impls::{BodyNames, TypeReach, block_nodes},
    structs::{
        CatalogType, CheckedRows, EmbeddedSql, ExpressionContext, IdentifierCase, OperandType,
        PlPgSqlSite, PlPgSqlVariable, RequestPresence, StoredColumnValues, TriggerOperation,
        TypeKind, VariableKind, expression_context::view_column_type, plpgsql_flow::is_record,
    },
    traits::{
        CheckConstraintLike, ColumnLike, DataTypeLike, DatabaseLike, FunctionLike, Relation,
        TableLike, TriggerLike,
    },
    utils::postgres_types::PgType,
};

type CaseComparisons<'db, DB> = BTreeMap<(usize, usize, usize), operations::Comparison<'db, DB>>;

/// The database as the value guarantees domain asks for it over one
/// PL/pgSQL body: the calls and the names no variable answers bound where
/// each site of the body writes them, and what its variables hold by their
/// types and as the body starts.
pub(crate) struct BodyTruth<'b, 'db, DB: DatabaseLike> {
    truth: TruthContext<'db, DB>,
    names: &'b BodyNames<'db, DB>,
    comparisons: CaseComparisons<'db, DB>,
    /// Which settings the request the body runs for sets, when the body is
    /// read for one kind of request a deployment admits.
    presence: Option<RequestPresence<'b>>,
    /// The operation of the trigger firing the body is read for, when it is
    /// read for one.
    operation: Option<TriggerOperation>,
}

impl<'b, 'db, DB: DatabaseLike> BodyTruth<'b, 'db, DB> {
    /// The context of the body `names` describes, binding what the `SELECT`
    /// of each of `sites` writes outside the queries nested in it, its
    /// identifiers compared under `case`.
    ///
    /// # Errors
    ///
    /// Returns the relation-name lookup errors building the context of a
    /// site runs into, and the lookup errors resolving a reference or a call
    /// one of them writes.
    pub(crate) fn new(
        names: &'b BodyNames<'db, DB>,
        block: &Block,
        sites: &[PlPgSqlSite<'_, 'db, DB>],
        case: IdentifierCase,
    ) -> Result<Self, LookupError> {
        let mut truth = TruthContext::new(names.database(), case, None)?;
        let mut site = Site::empty();
        for each in sites {
            let query = match each.sql() {
                EmbeddedSql::Expression(query) => query,
                EmbeddedSql::Statement(Statement::Query(query)) => &**query,
                EmbeddedSql::Statement(_) => continue,
            };
            truth.bind_nodes(&each.context(case)?, query, 1, &mut site)?;
        }
        truth.site = Some(Rc::new(site));
        truth.source = Source::Site;
        let comparisons = case_comparisons(block, sites, case)?;
        Ok(Self { truth, names, presence: None, operation: None, comparisons })
    }

    /// The same context, reading the body for a request setting what
    /// `presence` tells, where each setting holds what its declaration
    /// promises.
    pub(crate) fn with_presence(self, presence: RequestPresence<'b>) -> Self {
        Self { presence: Some(presence), ..self }
    }

    /// The same context, reading the body for a trigger firing on
    /// `operation`, where `TG_OP` names it and `NEW` and `OLD` hold the rows
    /// the triggers executing the function fire with on it, or for every
    /// firing of those triggers for `None`.
    pub(crate) fn firing_on(self, operation: Option<TriggerOperation>) -> Self {
        Self { operation, ..self }
    }

    /// Binds what `expression`, a node of `context`'s root, writes outside
    /// the queries nested in it.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ExpressionNotInQuery`] for a node of another
    /// root, and the lookup errors resolving a reference or a call it
    /// writes.
    pub(crate) fn bind(
        &mut self,
        context: &ExpressionContext<'_, 'db, DB>,
        expression: &Expr,
    ) -> Result<(), LookupError> {
        let mut site = self.truth.site.take().and_then(Rc::into_inner).unwrap_or_else(Site::empty);
        let bound = self.truth.bind_site(context, expression, &mut site);
        self.truth.site = Some(Rc::new(site));
        bound
    }

    /// Any value of the type `operand`, or `NULL`.
    fn any_of(&self, operand: &OperandType<'_>) -> Result<Evaluation<CatalogType>, LookupError> {
        self.truth.engine.operand(operand, self.truth.database)
    }

    /// What the column `field`, as PostgreSQL stores its name, of a row of
    /// `table` holds by its type alone, `NULL` included. Reading a column the
    /// table does not have raises.
    fn column_of(
        &mut self,
        table: &'db DB::Table,
        field: &str,
    ) -> Result<Evaluation<CatalogType>, LookupError> {
        let Some(column) = stored_column(table, field, self.truth.database)? else {
            return Ok(Evaluation::raising(None, Some(pg::UNDEFINED_COLUMN)));
        };
        let truth = &mut self.truth;
        let evaluation = truth.engine.column(column, truth.database, &mut truth.collations)?;
        Ok(evaluation.with_null(true))
    }

    /// What the field `field` of `variable`, a row of a table or of the
    /// relations the triggers executing the function fire on, holds by its
    /// type, and `None` for a variable of any other type.
    fn row_field(
        &mut self,
        name: &Name,
        variable: &PlPgSqlVariable<'_>,
        field: &str,
    ) -> Result<Option<Evaluation<CatalogType>>, LookupError> {
        let database = self.truth.database;
        if matches!(name.kind(), NameKind::Trigger(TriggerVariable::New | TriggerVariable::Old)) {
            let mut joined: Option<Evaluation<CatalogType>> = None;
            for trigger in self.names.function().triggers(database) {
                let evaluation = match trigger.relation(database)? {
                    Relation::Table(table) | Relation::ForeignTable(table) => {
                        self.column_of(table, field)?
                    }
                    Relation::View(view) => {
                        self.any_of(&view_column_type(database, view, field, true)?)?
                    }
                    Relation::MaterializedView(view) => {
                        self.any_of(&view_column_type(database, view, field, true)?)?
                    }
                    Relation::Sequence(_) => any(None),
                };
                joined = Some(match joined {
                    Some(held) => held.join(&evaluation),
                    None => evaluation,
                });
            }
            return Ok(joined);
        }
        if let Ok(OperandType::Known { type_name, .. }) = variable.data_type() {
            if let Some(table) =
                database.table_by_target(type_name.clone(), database.identifier_case())?
            {
                return self.column_of(table, field).map(Some);
            }
            if let Type::Catalog(handle) =
                super::resolved_type(database, &PgType::from_target(type_name))
                && let Some(fields) = eval::Context::composite_fields(&self.truth, &handle)
            {
                return Ok(Some(fields.iter().find(|(name, _)| name == field).map_or_else(
                    || Evaluation::raising(None, Some(pg::UNDEFINED_COLUMN)),
                    |(_, data_type)| any(Some(data_type.clone())),
                )));
            }
        }
        Ok(None)
    }

    /// What `NEW` or `OLD`, `row`, or its column `fields` name, holds as the
    /// body starts, joined over every trigger executing the function on the
    /// operation the body is read for. `None` when no trigger does, for a
    /// trigger on a relation other than a table, a column the table does not
    /// have and a field of a field.
    fn trigger_row(
        &mut self,
        name: &Name,
        row: TriggerVariable,
        fields: &[String],
    ) -> Result<Option<Evaluation<CatalogType>>, LookupError> {
        let database = self.truth.database;
        let operation = self.operation;
        let whole = self.variable_type(name, &[])?;
        let mut joined: Option<Evaluation<CatalogType>> = None;
        for trigger in self.names.function().triggers(database) {
            let mut events = trigger
                .events()
                .iter()
                .filter(|event| {
                    operation.is_none_or(|operation| TriggerOperation::of(event) == operation)
                })
                .peekable();
            if events.peek().is_none() {
                continue;
            }
            let table = match trigger.relation(database)? {
                Relation::Table(table) | Relation::ForeignTable(table) => table,
                Relation::View(_) | Relation::MaterializedView(_) | Relation::Sequence(_) => {
                    return Ok(None);
                }
            };
            let timing = trigger.timing();
            let per_row = matches!(
                trigger.orientation(),
                Some(
                    TriggerObjectKind::For(TriggerObject::Row)
                        | TriggerObjectKind::ForEach(TriggerObject::Row)
                )
            );
            let (mut present, mut absent) = (false, !per_row);
            for event in events {
                let holds = matches!(
                    (row, event),
                    (TriggerVariable::New, TriggerEvent::Insert | TriggerEvent::Update(_))
                        | (TriggerVariable::Old, TriggerEvent::Update(_) | TriggerEvent::Delete)
                );
                present |= per_row && holds;
                absent |= !holds;
            }
            let evaluation = match fields {
                [] if present => whole.clone().with_null(absent),
                [] => Evaluation::null(whole.ty().cloned()),
                [field] => {
                    let Some(column) = stored_column(table, field, database)? else {
                        return Ok(None);
                    };
                    if present {
                        let case = self.truth.case;
                        let held = if row == TriggerVariable::New
                            && timing == Some(TriggerPeriod::Before)
                        {
                            proposed_value(table, column, database, case)?
                        } else if case == IdentifierCase::AsWritten {
                            database.stored_column_values(column)?.into_owned().0
                        } else {
                            stored_value(table, column, database, case)?
                        };
                        if absent { held.join(&Evaluation::null(held.ty().cloned())) } else { held }
                    } else {
                        Evaluation::null(self.column_of(table, field)?.ty().cloned())
                    }
                }
                _ => return Ok(None),
            };
            joined = Some(match joined {
                Some(held) => held.join(&evaluation),
                None => evaluation,
            });
        }
        Ok(joined)
    }

    /// What `TG_OP`, `name`, holds as the body starts: the operation the
    /// body is read for, or each operation a trigger executing the function
    /// fires on, and any text but `NULL` when none does.
    fn trigger_operation(&mut self, name: &Name) -> Result<Evaluation<CatalogType>, LookupError> {
        let whole = self.variable_type(name, &[])?.with_null(false);
        let named = |operation: TriggerOperation| {
            Evaluation::known(PgValue::Text(operation.name().into()), whole.ty().cloned())
        };
        if let Some(operation) = self.operation {
            return Ok(named(operation));
        }
        let database = self.truth.database;
        let joined = self
            .names
            .function()
            .triggers(database)
            .flat_map(|trigger| TriggerOperation::of_events(trigger.events()))
            .map(named)
            .reduce(|left, right| left.join(&right));
        Ok(joined.unwrap_or(whole))
    }

    /// What `name`, or its field at `fields`, holds by its declared type
    /// alone.
    fn variable_type(
        &mut self,
        name: &Name,
        fields: &[String],
    ) -> Result<Evaluation<CatalogType>, LookupError> {
        let variable = self.names.variable(name);
        if let [field] = fields
            && let Some(evaluation) = self.row_field(name, &variable, field)?
        {
            return Ok(evaluation);
        }
        let never_null = fields.is_empty()
            && matches!(
                variable.kind(),
                VariableKind::Declared { not_null: true, .. }
                    | VariableKind::LoopIndex
                    | VariableKind::Found
            );
        let operand = if fields.is_empty() {
            variable.data_type().map_err(Clone::clone)?.clone()
        } else {
            OperandType::Unknown
        };
        // A record not yet assigned refuses a read of a field with `55000`,
        // and one lacking the field with `42703`.
        let refused = !fields.is_empty() && is_record(&variable);
        Ok(self.any_of(&operand)?.with_null(!never_null).with_raises(Raises::Any.when(refused)))
    }

    /// What `data_type` names on the path the body compiles under, and
    /// whether it is an array of it.
    fn named_type(&self, data_type: &DataType) -> Result<(TypeReach<'db, DB>, bool), LookupError> {
        let written = PgType::of(data_type);
        self.reached_type(&written)
    }

    fn reached_type(&self, written: &PgType) -> Result<(TypeReach<'db, DB>, bool), LookupError> {
        let (element, array) =
            written.element().map_or((written, false), |element| (element, true));
        let PgType::Named(target) = element else { return Ok((TypeReach::Other, array)) };
        Ok((self.names.type_reached(target)?, array))
    }

    /// The domains PL/pgSQL checks a value assigned to `name`, or to its
    /// field at `fields`, against.
    ///
    /// A whole variable declared with a written type takes the domain it
    /// names on the path the body compiles under. Any other whole variable
    /// takes the domain its type names, and a variable of a table's row type,
    /// `NEW` and `OLD` among them, the domains of the table's columns on the
    /// fields of the row. A field of `NEW` or `OLD`, or of a variable of a
    /// table's row type, takes the domain of that column. A record, a
    /// composite type that is no table's, a trigger on a view and a field of
    /// a field leave the type unknown.
    fn target_domains(
        &self,
        name: &Name,
        fields: &[String],
    ) -> Result<TargetDomains<'db, DB>, LookupError> {
        let database = self.truth.database;
        if fields.is_empty()
            && let Some(data_type) = written_type(name)
        {
            return Ok(match self.named_type(data_type)? {
                (TypeReach::Missing, _) => TargetDomains::Missing,
                (TypeReach::Domain(domain), false) => TargetDomains::Value(Vec::from([domain])),
                (TypeReach::Domain(_) | TypeReach::Other, _) => TargetDomains::Value(Vec::new()),
            });
        }
        if let NameKind::Trigger(TriggerVariable::New | TriggerVariable::Old) = name.kind() {
            let mut domains = Vec::new();
            for trigger in self.names.function().triggers(database) {
                let table = match trigger.relation(database)? {
                    Relation::Table(table) | Relation::ForeignTable(table) => table,
                    Relation::View(_) | Relation::MaterializedView(_) | Relation::Sequence(_) => {
                        return Ok(TargetDomains::Unknown);
                    }
                };
                match fields {
                    [] => domains.extend(column_domains(table, database)?),
                    [field] => {
                        domains.extend(
                            stored_column(table, field, database)?
                                .and_then(|column| column.data_type(database).domain(database)),
                        );
                    }
                    _ => return Ok(TargetDomains::Unknown),
                }
            }
            return Ok(if fields.is_empty() {
                TargetDomains::Fields(domains)
            } else {
                TargetDomains::Value(domains)
            });
        }
        let variable = self.names.variable(name);
        let Ok(OperandType::Known { type_name, .. }) = variable.data_type() else {
            return Ok(TargetDomains::Unknown);
        };
        let table = database.table_by_target(type_name.clone(), database.identifier_case())?;
        Ok(match (fields, table) {
            ([], table) => {
                if let Some(domain) = self.names.domain_named(type_name)? {
                    TargetDomains::Value(Vec::from([domain]))
                } else if let Some(table) = table {
                    TargetDomains::Fields(column_domains(table, database)?)
                } else if database
                    .type_facts(type_name.clone())
                    .is_some_and(|facts| facts.kind() == Some(TypeKind::Composite))
                {
                    TargetDomains::Unknown
                } else {
                    TargetDomains::Value(Vec::new())
                }
            }
            ([field], Some(table)) => {
                TargetDomains::Value(
                    stored_column(table, field, database)?
                        .and_then(|column| column.data_type(database).domain(database))
                        .into_iter()
                        .collect(),
                )
            }
            _ => TargetDomains::Unknown,
        })
    }
}

/// The domains checking a value assigned to a target of a body.
enum TargetDomains<'db, DB: DatabaseLike> {
    /// The domains checking the value assigned.
    Value(Vec<&'db DB::Domain>),
    /// The domains checking the fields of the row assigned, whose values
    /// the walk does not tell apart.
    Fields(Vec<&'db DB::Domain>),
    /// A type not known, which any domain of the database may check.
    Unknown,
    /// A type the body's path does not reach, which PostgreSQL refuses as it
    /// compiles the declaration.
    Missing,
}

/// The type the declaration of `name` writes, for a variable declared with
/// one.
fn written_type(name: &Name) -> Option<&DataType> {
    let NameKind::Declared { declaration, .. } = name.kind() else { return None };
    let DeclarationKind::Variable(variable) = &declaration.kind else { return None };
    match &variable.data_type {
        DeclaredType::Data(data_type) => Some(data_type),
        DeclaredType::ColumnType { .. } | DeclaredType::RowType { .. } => None,
    }
}

/// The domains typing the columns of `table`.
fn column_domains<'db, DB: DatabaseLike>(
    table: &'db DB::Table,
    database: &'db DB,
) -> Result<Vec<&'db DB::Domain>, LookupError> {
    Ok(table
        .columns(database)?
        .filter_map(|column| column.data_type(database).domain(database))
        .collect())
}

/// The column of `table` PostgreSQL stores under the name `field`.
fn stored_column<'db, DB: DatabaseLike>(
    table: &'db DB::Table,
    field: &str,
    database: &'db DB,
) -> Result<Option<&'db DB::Column>, LookupError> {
    let quoted = Ident::with_quote('"', field).to_string();
    table.column(&quoted, database, IdentifierCase::AsWritten)
}

/// Reads anew what `column` can hold on a stored row, as
/// [`DatabaseLike::stored_column_values`] describes.
pub(crate) fn stored_column_values<DB: DatabaseLike>(
    database: &DB,
    column: &DB::Column,
) -> Result<StoredColumnValues, LookupError> {
    stored_value(column.table(database), column, database, IdentifierCase::AsWritten)
        .map(StoredColumnValues)
}

/// What `column` of `table` holds on a row the table stores, under its
/// type, `NOT NULL`, the checks of its domain, the stored generated columns
/// and the validated checks of the table reading one column.
///
/// A check relating several columns holds of the row and of no column alone,
/// so it narrows none.
fn stored_value<'db, DB: DatabaseLike>(
    table: &'db DB::Table,
    column: &'db DB::Column,
    database: &'db DB,
    case: IdentifierCase,
) -> Result<Evaluation<CatalogType>, LookupError> {
    let mut truth = TruthContext::new(database, case, None)?;
    let read = truth.read_table(None, table, false)?;
    let mut checks = Vec::new();
    for check in holding_checks(table, database, CheckedRows::Stored, None)? {
        if check.number_of_columns(database)? == 1 {
            checks.push(check);
        }
    }
    truth.tables[read].checks = checks;
    truth.held = Rc::from([read]);
    truth.caller = Some(read);
    let guarantees = truth.guarantees(&PostgreSqlDialect {}, &[], None)?;
    Ok(held_value(&truth, read, column, &guarantees))
}

/// What `column` of `table` holds on a row a `BEFORE` trigger reads before
/// PostgreSQL checks it: its type, and the checks of its domain on a value
/// that is not `NULL`, since coercing a value to the column's type checks
/// them.
fn proposed_value<'db, DB: DatabaseLike>(
    table: &'db DB::Table,
    column: &'db DB::Column,
    database: &'db DB,
    case: IdentifierCase,
) -> Result<Evaluation<CatalogType>, LookupError> {
    let mut truth = TruthContext::new(database, case, None)?;
    let read = truth.read_table(None, table, false)?;
    let guarantees = truth.domain_guarantees(&PostgreSqlDialect {})?;
    Ok(held_value(&truth, read, column, &guarantees).with_null(true))
}

/// What `column` of the read `read` holds under `guarantees`.
fn held_value<DB: DatabaseLike>(
    truth: &TruthContext<'_, DB>,
    read: usize,
    column: &DB::Column,
    guarantees: &eval::Guarantees<usize, CatalogType>,
) -> Evaluation<CatalogType> {
    let Some(named) = truth.column_named(read, column) else { return any(None) };
    let base = &truth.named[named].evaluation;
    guarantees.reference(&named).map_or_else(|| base.clone(), |held| base.meet(held))
}

impl<'db, DB: DatabaseLike> eval::Context for BodyTruth<'_, 'db, DB> {
    type Reference = usize;
    type Type = CatalogType;
    type Operator = <TruthContext<'db, DB> as eval::Context>::Operator;
    type Function = <TruthContext<'db, DB> as eval::Context>::Function;
    type Cast = <TruthContext<'db, DB> as eval::Context>::Cast;
    type OperatorFamily = <TruthContext<'db, DB> as eval::Context>::OperatorFamily;
    type Error = LookupError;

    fn has_catalog(&self) -> bool {
        self.truth.has_catalog()
    }

    fn operator(
        &mut self,
        handle: &Self::Operator,
    ) -> Result<
        Option<
            eval::OperatorDescription<
                Self::Operator,
                Self::Function,
                Self::OperatorFamily,
                Self::Type,
            >,
        >,
        Self::Error,
    > {
        self.truth.operator(handle)
    }

    fn function(
        &mut self,
        handle: &Self::Function,
    ) -> Result<Option<Callee<CatalogType>>, Self::Error> {
        self.truth.function(handle)
    }

    fn cast(
        &mut self,
        handle: &Self::Cast,
        typmod: Option<i32>,
    ) -> Result<Option<eval::CastDescription<Self::Function>>, Self::Error> {
        self.truth.cast(handle, typmod)
    }

    fn explicit_coercion(
        &mut self,
        source: &Type<Self::Type>,
        target: &Type<Self::Type>,
    ) -> Result<eval::CastResolution<Self::Cast, Self::Type>, Self::Error> {
        self.truth.explicit_coercion(source, target)
    }

    fn explicit_cast(
        &mut self,
        expression: &Expr,
        source: &Type<Self::Type>,
    ) -> Result<eval::CastResolution<Self::Cast, Self::Type>, Self::Error> {
        self.truth.explicit_cast(expression, source)
    }

    fn operator_coercions(
        &mut self,
        expression: &Expr,
    ) -> Result<Option<eval::OperatorCoercions<Self::Operator, Self::Cast, Self::Type>>, LookupError>
    {
        self.truth.operator_coercions(expression)
    }

    fn case_comparison(
        &mut self,
        expression: &Expr,
        position: usize,
    ) -> Result<Option<eval::OperatorCoercions<Self::Operator, Self::Cast, Self::Type>>, Self::Error>
    {
        eval::Context::case_comparison(&mut self.truth, expression, position)
    }

    fn call_resolution(
        &mut self,
        expression: &Expr,
    ) -> Result<Option<eval::CallResolution<Self::Function, Self::Cast, Self::Type>>, LookupError>
    {
        self.truth.call_resolution(expression)
    }

    fn membership_coercions(
        &mut self,
        expression: &Expr,
    ) -> Result<
        Option<eval::MembershipCoercions<Self::Operator, Self::Cast, Self::Type>>,
        LookupError,
    > {
        self.truth.membership_coercions(expression)
    }

    fn quantified_coercions(
        &mut self,
        expression: &Expr,
    ) -> Result<
        Option<eval::QuantifiedCoercions<Self::Operator, Self::Cast, Self::Type>>,
        LookupError,
    > {
        self.truth.quantified_coercions(expression)
    }

    fn row_coercions(
        &mut self,
        expression: &Expr,
    ) -> Result<
        Option<Vec<Option<eval::OperatorCoercions<Self::Operator, Self::Cast, Self::Type>>>>,
        LookupError,
    > {
        self.truth.row_coercions(expression)
    }

    fn range_coercions(
        &mut self,
        expression: &Expr,
    ) -> Result<Option<eval::RangeCoercions<Self::Operator, Self::Cast, Self::Type>>, LookupError>
    {
        self.truth.range_coercions(expression)
    }

    fn pattern_coercions(
        &mut self,
        expression: &Expr,
    ) -> Result<
        Option<eval::PatternCoercions<Self::Operator, Self::Function, Self::Cast, Self::Type>>,
        LookupError,
    > {
        self.truth.pattern_coercions(expression)
    }

    fn parse_refusal(
        &mut self,
        expression: &Expr,
    ) -> Result<Option<sqlstate::SqlState>, LookupError> {
        self.truth.parse_refusal(expression)
    }

    fn common_type(
        &mut self,
        kind: eval::CommonTypeKind,
        inputs: &[&Expr],
    ) -> Result<Option<eval::CommonType<Self::Cast, Self::Type>>, LookupError> {
        self.truth.common_type(kind, inputs)
    }

    fn reference(
        &mut self,
        expression: &Expr,
    ) -> Result<Option<Resolved<usize, CatalogType>>, LookupError> {
        self.truth.reference(expression)
    }

    fn callees(&mut self, call: &Function) -> Result<Vec<Callee<CatalogType>>, LookupError> {
        self.truth.callees(call)
    }

    fn evaluate_body(
        &mut self,
        callee: &Callee<CatalogType>,
        arguments: &[Evaluation<CatalogType>],
    ) -> Result<Option<Evaluation<CatalogType>>, LookupError> {
        self.truth.evaluate_body(callee, arguments)
    }

    fn query(
        &mut self,
        query: &Query,
        guarantees: &eval::Guarantees<usize, CatalogType>,
    ) -> Result<eval::QueryEvaluation<CatalogType>, LookupError> {
        self.truth.query(query, guarantees)
    }

    fn data_type(&self, data_type: &DataType) -> Option<Type<CatalogType>> {
        let pg_type = self.names.resolved_type(data_type).ok().flatten()?;
        match super::resolved_type(self.truth.database, &pg_type) {
            Type::Builtin(_) => self.truth.data_type(data_type),
            identity @ Type::Catalog(_) => Some(identity),
        }
    }

    fn enum_labels(&self, handle: &CatalogType) -> Option<&[String]> {
        self.truth.enum_labels(handle)
    }

    fn domain_base(&self, handle: &CatalogType) -> Option<Type<CatalogType>> {
        self.truth.domain_base(handle)
    }

    fn composite_fields(&self, handle: &CatalogType) -> Option<&[(String, Type<CatalogType>)]> {
        self.truth.composite_fields(handle)
    }

    fn array_element(&self, handle: &CatalogType) -> Option<Type<CatalogType>> {
        self.truth.array_element(handle)
    }

    fn array_type(&self, element: &Type<CatalogType>) -> Option<Type<CatalogType>> {
        self.truth.array_type(element)
    }

    fn collation(&mut self, name: &ObjectName) -> Result<eval::TextRules, LookupError> {
        self.truth.collation(name)
    }

    fn cast_checks(&mut self, handle: &CatalogType) -> Result<bool, LookupError> {
        let database = self.truth.database;
        Ok(match self.reached_type(handle.pg_type())?.0 {
            TypeReach::Domain(domain) => super::domain_checks(database, domain),
            TypeReach::Missing | TypeReach::Other => false,
        })
    }

    fn checked_cast(
        &mut self,
        handle: &CatalogType,
        converted: Evaluation<CatalogType>,
    ) -> Result<Evaluation<CatalogType>, LookupError> {
        let (database, case) = (self.truth.database, self.truth.case);
        let (reach, array) = self.reached_type(handle.pg_type())?;
        let TypeReach::Domain(domain) = reach else { return Ok(converted) };
        super::domain_checked(database, case, domain, array, converted, &[])
    }

    fn planning(&mut self, expression: &Expr) -> Result<eval::Planning, LookupError> {
        self.truth.planning(expression)
    }

    /// Resolves written cast targets and request setting reads in the body.
    fn expression(
        &mut self,
        expression: &Expr,
    ) -> Result<Option<Evaluation<CatalogType>>, LookupError> {
        if let Expr::Cast { data_type, .. } = expression
            && matches!(self.named_type(data_type)?.0, TypeReach::Missing)
        {
            return Ok(Some(Evaluation::raising(None, Some(pg::UNDEFINED_OBJECT))));
        }
        let presence = self.presence.as_ref();
        let read = self.truth.setting_expression(
            |name| presence.and_then(|presence| presence.setting(name)),
            expression,
        )?;
        read.map(|read| read.checked(self)).transpose()
    }
}

impl<'db, DB: DatabaseLike> values::Context for BodyTruth<'_, 'db, DB> {
    fn case_comparison(
        &mut self,
        subject: &Query,
        values: &Query,
        position: usize,
    ) -> Result<Option<operations::Comparison<'db, DB>>, LookupError> {
        Ok(self
            .comparisons
            .get(&(
                core::ptr::from_ref(subject).addr(),
                core::ptr::from_ref(values).addr(),
                position,
            ))
            .cloned())
    }

    /// What `variable`, or its field at `fields`, holds by its declared type:
    /// a column of the table a row is declared as, and of the relations the
    /// triggers executing the function fire on for `NEW` and `OLD`, with
    /// `NULL` possible but for a whole variable declared `NOT NULL`.
    fn variable(
        &mut self,
        variable: &Name,
        fields: &[String],
    ) -> Result<Evaluation<CatalogType>, LookupError> {
        self.variable_type(variable, fields)
    }

    /// What a parameter or trigger variable, or its field at `fields`, holds
    /// as the body starts.
    ///
    /// An `OUT` parameter and `$0` start `NULL`, and the input parameters of
    /// a strict function start with a value, since PostgreSQL does not run
    /// its body on a `NULL` argument. Every trigger variable holds a value
    /// but `NEW` and `OLD`. Those and `TG_OP` are joined over every trigger
    /// executing the function, on the operation the body is read for when
    /// it is read for one. `TG_OP` names the operations, and each of `NEW`
    /// and `OLD` is `NULL` on a statement-level trigger and on an event
    /// that has no such row, `NEW` on `DELETE` and `OLD` on `INSERT`. Where
    /// the row holds, a column of `OLD` and of the `NEW` an `AFTER` trigger
    /// reads holds under its type, `NOT NULL`, its domain, the stored
    /// generated columns and the validated checks reading that column alone,
    /// as a row the table stores does. A check relating several columns
    /// narrows no field, since a guarantee here holds of one field alone. The
    /// `NEW` a `BEFORE` trigger reads holds a row PostgreSQL has not checked
    /// yet, so a column of it may be `NULL` and holds only its type and,
    /// when not `NULL`, its domain. A trigger on a view, a column the table
    /// does not have and a field of a field leave only the type.
    fn entry(
        &mut self,
        variable: &Name,
        fields: &[String],
    ) -> Result<Option<Evaluation<CatalogType>>, LookupError> {
        match variable.kind() {
            NameKind::Parameter { .. } | NameKind::ReturnValue => {
                let declared = self.names.variable(variable);
                let whole = self.variable_type(variable, &[])?;
                Ok(match declared.kind() {
                    VariableKind::Parameter { mode: ArgMode::Out, .. }
                    | VariableKind::ReturnValue => Some(Evaluation::null(whole.ty().cloned())),
                    VariableKind::Parameter { .. }
                        if fields.is_empty()
                            && matches!(
                                self.names.function().null_input_behavior(),
                                FunctionCalledOnNull::Strict
                                    | FunctionCalledOnNull::ReturnsNullOnNullInput
                            ) =>
                    {
                        Some(whole.with_null(false))
                    }
                    _ => None,
                })
            }
            NameKind::Trigger(row @ (TriggerVariable::New | TriggerVariable::Old)) => {
                self.trigger_row(variable, *row, fields)
            }
            NameKind::Trigger(TriggerVariable::TgOp) if fields.is_empty() => {
                self.trigger_operation(variable).map(Some)
            }
            NameKind::Trigger(_) if fields.is_empty() => {
                Ok(Some(self.variable_type(variable, &[])?.with_null(false)))
            }
            _ => Ok(None),
        }
    }

    /// Whether the domains typing `variable`, or its field at `fields`, and
    /// the domains each is defined over, may take false on `value` or raise,
    /// as `target_domains` tells which.
    fn domain_may_refuse(
        &mut self,
        variable: &Name,
        fields: &[String],
        value: &Evaluation<CatalogType>,
    ) -> Result<bool, LookupError> {
        let (database, case) = (self.truth.database, self.truth.case);
        let refuses = |domains: &mut dyn Iterator<Item = &DB::Domain>,
                       checked: &Evaluation<CatalogType>| {
            for domain in domains {
                if super::domain_refusal(database, case, domain, checked, &[])? != Refusal::Never {
                    return Ok(true);
                }
            }
            Ok(false)
        };
        match self.target_domains(variable, fields)? {
            TargetDomains::Value(domains) => refuses(&mut domains.into_iter(), value),
            TargetDomains::Fields(domains) => refuses(&mut domains.into_iter(), &any(None)),
            TargetDomains::Unknown => refuses(&mut database.domains(), value),
            TargetDomains::Missing => Ok(true),
        }
    }
}

/// The equality plans of each simple `CASE` value, keyed by original query
/// identity.
fn case_comparisons<'db, DB: DatabaseLike>(
    block: &Block,
    sites: &[PlPgSqlSite<'_, 'db, DB>],
    case: IdentifierCase,
) -> Result<CaseComparisons<'db, DB>, LookupError> {
    let mut comparisons = BTreeMap::new();
    let mut nodes = Vec::new();
    block_nodes(block, &mut nodes);
    for_each_case_value(&nodes, sites, case, |key, (subject_context, subject), (context, value)| {
        let comparison = operations::case_comparison(subject_context, subject, context, value)?;
        comparisons.extend(comparison.map(|comparison| (key, comparison)));
        Ok(())
    })
    .map(|()| comparisons)
}

/// An expression with the context typing it.
type Typed<'c, 'q, 'db, DB> = (&'c ExpressionContext<'q, 'db, DB>, &'c Expr);

/// Hands `each` the subject and a value of every simple `CASE` statement
/// among `nodes`, both evaluated by `sites` and typed under `case`, after
/// the addresses of the queries evaluating the two and the position of the
/// value in its `WHEN`.
///
/// # Errors
///
/// Returns the errors of `each` and the relation-name lookup errors
/// resolving a site runs into.
pub(crate) fn for_each_case_value<'db, DB: DatabaseLike>(
    nodes: &[&Node],
    sites: &[PlPgSqlSite<'_, 'db, DB>],
    case: IdentifierCase,
    mut each: impl FnMut(
        (usize, usize, usize),
        Typed<'_, '_, 'db, DB>,
        Typed<'_, '_, 'db, DB>,
    ) -> Result<(), LookupError>,
) -> Result<(), LookupError> {
    for node in nodes {
        let NodeKind::Case(conditional) = &node.kind else { continue };
        let Some(subject) = conditional.subject.as_deref() else { continue };
        let SetExpr::Select(subject_select) = subject.body.as_ref() else { continue };
        let [SelectItem::UnnamedExpr(subject_expression)] = subject_select.projection.as_slice()
        else {
            continue;
        };
        let Some(subject_site) = sites.iter().find(|site| {
            matches!(site.sql(), EmbeddedSql::Expression(query) if core::ptr::eq(query, subject))
        }) else { continue };
        let subject_context = subject_site.context(case)?;
        for branch in &conditional.branches {
            let values = branch.condition.as_ref();
            let SetExpr::Select(select) = values.body.as_ref() else { continue };
            let Some(value_site) = sites.iter().find(|site| {
                matches!(site.sql(), EmbeddedSql::Expression(query) if core::ptr::eq(query, values))
            }) else { continue };
            let value_context = value_site.context(case)?;
            for (position, item) in select.projection.iter().enumerate() {
                let SelectItem::UnnamedExpr(value) = item else { continue };
                let key = (
                    core::ptr::from_ref(subject).addr(),
                    core::ptr::from_ref(values).addr(),
                    position,
                );
                each(key, (&subject_context, subject_expression), (&value_context, value))?;
            }
        }
    }
    Ok(())
}
