//! The answer behind [`FunctionLike::helper_set`], read from the body
//! [`FunctionLike::written_body`] hands over.

mod called_conditions;
mod items;
mod named_sets;
mod referencing_rows;
mod request_conditions;
mod viewed_rows;
mod walked_tables;

use alloc::{
    borrow::Cow,
    boxed::Box,
    collections::BTreeMap,
    string::{String, ToString},
    sync::Arc,
    vec::Vec,
};
use core::ops::ControlFlow;

use sqlparser::ast::{
    ArgMode, BinaryOperator, CaseWhen, CastKind, DataType, Distinct, Expr, Function, FunctionArg,
    FunctionArgExpr, FunctionArgumentList, FunctionArguments, FunctionBehavior, FunctionSecurity,
    GroupByExpr, Ident, InTarget, Join, JoinConstraint, JoinOperator, ObjectName, ObjectNamePart,
    Query, Select, SelectFlavor, SelectItem, SetExpr, SetOperator, SetQuantifier, Statement,
    TableAlias, TableAliasColumnDef, TableFactor, TableFunctionArgs, TypedString, UnaryOperator,
    Value, VisitorMut, WildcardAdditionalOptions, With,
};
use sqlparser_expr_eval::syntax::unnest;

use self::{
    called_conditions::SetRow,
    named_sets::{
        helper_function, item_columns, names_relation, source_identity, walks_alone, writes,
    },
    referencing_rows::referencing_join,
    walked_tables::TableColumn,
};
use super::{data_type::written_element, function_body::written_sql_body};
use crate::{
    errors::{AccessorRefusal, HelperSetError, LookupError, OutputRefusal, ReadSubject},
    structs::{
        AntiJoin, ArmCondition, BodyItem, CallerGate, CapOperand, CheckedRows, ComparisonOperands,
        Correlation, Deployment, ExcludedSet, ExpressionContext, ExpressionScope, FunctionBody,
        GrantArm, GrantedTo, GranteeSet, HelperArm, HelperCall, HelperSet, IdentifierCase, JoinKey,
        JoinedRow, LiteralSet, Outcomes, ParentArm, ParsedBody, Raising, RequestCondition,
        RequestNormalization, Restriction, Returned, ReturnedOutput, ReturnedValue, RowCap,
        RowField, RowSecurity, RowStatement, SessionSetting, SetColumn, SetPacking, SetSetting,
        SetSource, SettingArm, SettingComparison, SettingContent, SettingRows, SettingValue,
        TableTest, TargetName, TimeBound, TimeComparison, UnsetSetting, WalkArm, WalkDirection,
        bound_truth,
    },
    traits::{
        CatalogOrigin, ColumnLike, DataTypeLike, DatabaseLike, EnumerationKind, EnumerationMember,
        ForeignKeyLike, FunctionLike, IndexLike, Relation, RoleLike, SchemaLike, TableIndexLike,
        TableLike, TypeModifier, UserDefinedTypeLike, ViewLike, foreign_key::checks_rows_holding,
    },
    utils::{
        call_sites::{ExpressionForm, call_reaches, expression_form},
        coercion::canonical_owned,
        identifier_resolution::{SearchPath, identifiers_match},
        object_name::{
            PG_CATALOG, Qualifier, object_name_identifiers, object_name_last_part, qualifier_of,
            resolve_bound_relation_object_name, resolve_relation_object_name_on_path,
            type_search_path,
        },
        postgres_types::{PgType, parse_data_type},
        quote_identifier::{function_identity, quote_identifier, table_identity},
        scalar_family::ScalarFamily,
        text_literal::{cast_literal, cast_type, text_literal},
        type_modifier,
        walk::{self, walk_expressions, walk_mut},
    },
};

/// See [`TableLike::setting_comparison`].
pub(crate) fn setting_comparison<'db, DB: DatabaseLike>(
    table: &'db DB::Table,
    conjunct: &Expr,
    role: &'db DB::Role,
    deployment: &'db Deployment,
    database: &'db DB,
) -> Result<Option<SettingComparison<'db, DB>>, HelperSetError> {
    let reader = Reader::new(deployment, None, database, &[]);
    let path: SearchPath<'db> =
        database.search_path().map(|(schema, quoted)| (Cow::Borrowed(schema), quoted)).collect();
    let usable_path = reader.usable_path(&path, role);
    let scope = Scope {
        function: None,
        subject: ReadSubject::Condition(table_identity(table)),
        path,
        usable_path,
        parameters: Vec::new(),
        role,
        executor: role,
        bound: false,
        accessing: Vec::new(),
        items: None,
    };
    let table = ArmTable {
        table,
        qualifier: Cow::Owned(Ident::new(table.table_name())),
        columns: table.columns(database)?.collect(),
        case: database.identifier_case(),
    };
    reader.setting_comparison(&scope, &table, conjunct)
}

/// See [`FunctionLike::helper_argument`].
pub(crate) fn helper_argument<'db, DB: DatabaseLike>(
    helper: &'db DB::Function,
    position: usize,
    argument: &FunctionArg,
    search_path: &[(impl AsRef<str>, bool)],
    database: &'db DB,
) -> Result<Value, HelperSetError> {
    let declared = || {
        helper
            .argument_modes()
            .zip(helper.argument_types(database))
            .filter(|(mode, _)| *mode != ArgMode::Out)
            .nth(position)
            .map(|(_, declared)| declared)
    };
    let passed = match argument {
        FunctionArg::Unnamed(FunctionArgExpr::Expr(argument)) => {
            literal_argument(argument).filter(|(_, cast)| {
                match declared() {
                    Some(declared) => {
                        !checks_domain(database, declared)
                            && cast.is_none_or(|cast| {
                                casts_to_declared_type(database, search_path, cast, declared)
                            })
                    }
                    None => cast.is_none(),
                }
            })
        }
        _ => None,
    };
    passed.map(|(value, _)| value.clone()).ok_or_else(|| {
        HelperSetError::UnsupportedArgument {
            function: function_identity(helper),
            argument: argument.to_string(),
        }
    })
}

/// Whether PostgreSQL runs a domain's checks on a value passed to a parameter
/// `declared` in, which is of a domain or an array of one. An answer reads the
/// value without them.
fn checks_domain<DB: DatabaseLike>(database: &DB, declared: &DB::DataType) -> bool {
    let mut current = Some(declared);
    while let Some(data_type) = current {
        if data_type.domain(database).is_some() {
            return true;
        }
        current = data_type.array_element(database);
    }
    false
}

/// Whether a string literal or `NULL` cast to `cast`, as `search_path`
/// resolves it, is the value PostgreSQL reads the literal written bare beside
/// a value `declared` in as. The cast names that type with no modifier, which
/// would cut or round the literal, and that type is no domain, whose checks
/// the cast runs and a comparison with the bare literal does not.
fn casts_to_declared_type<'db, DB: DatabaseLike>(
    database: &'db DB,
    search_path: &[(impl AsRef<str>, bool)],
    cast: &DataType,
    declared: &'db DB::DataType,
) -> bool {
    if type_modifier::declared(cast) != Some(TypeModifier::Unmodified)
        || declared.domain(database).is_some()
    {
        return false;
    }
    let Some(declared) = PgType::parse(&declared.name(database)) else { return false };
    let path = || search_path.iter().map(|(schema, quoted)| (schema.as_ref(), *quoted));
    cast_type(database, path, cast).is_some_and(|cast| cast == canonical_owned(database, declared))
}

/// A literal the body compares, as far as comparing it goes.
#[derive(Clone, PartialEq, Eq)]
enum Literal {
    Null,
    Boolean(bool),
    Text(String),
    Number(String),
}

impl Literal {
    fn of(value: &Value) -> Option<Self> {
        match value {
            Value::Null => Some(Self::Null),
            Value::Boolean(boolean) => Some(Self::Boolean(*boolean)),
            Value::SingleQuotedString(text) => Some(Self::Text(text.clone())),
            Value::DollarQuotedString(text) => Some(Self::Text(text.value.clone())),
            Value::Number(number, false) => Some(Self::Number(number.clone())),
            _ => None,
        }
    }
}

/// `current_setting('<name>'[, <missing_ok>])`, resolved to PostgreSQL's own
/// function, or that read through `NULLIF(<read>, '')` or `lower(<read>)`,
/// either returned by an accessor the body calls.
struct SettingRead {
    name: String,
    /// Whether the body reads the setting without `missing_ok`.
    raises_when_unset: bool,
    /// Whether the body reads it through `NULLIF(<read>, '')`, which reads
    /// `''` as `NULL`.
    empty_as_null: bool,
    /// Whether an accessor returns it cast to the type the deployment
    /// declares it in, or a set cast to the type it declares its elements in.
    in_declared_type: bool,
    /// The function the body applies to the text it reads.
    normalization: Option<RequestNormalization>,
}

/// A value the body passes: the literal it compares as and the value a
/// translator writes back.
#[derive(Clone)]
struct Passed {
    literal: Literal,
    value: Value,
}

impl Passed {
    /// The label of an enum type, passed as the text it is written as.
    fn label(label: &str) -> Self {
        Self {
            literal: Literal::Text(label.to_string()),
            value: Value::SingleQuotedString(label.to_string()),
        }
    }
}

/// One conjunct gating a grant arm on a caller setting itself.
#[derive(Clone)]
struct GateRead<'db> {
    setting: &'db SessionSetting,
    raises_when_unset: bool,
    /// Whether the conjunct casts the setting to its declared type.
    in_declared_type: bool,
    /// Whether the conjunct reads the setting through `NULLIF(<read>, '')`.
    empty_as_null: bool,
    /// The value `<>` excludes, `None` for `IS NOT NULL`.
    excluded: Option<Passed>,
}

/// The gates a grant arm's conjuncts write, merged into one.
#[derive(Default, Clone)]
struct Gates<'db> {
    gate: Option<CallerGate<'db>>,
    /// Whether the gates read the setting through `NULLIF(<read>, '')`.
    empty_as_null: bool,
    /// The literals the gate excludes, beside the values it hands over.
    excluded: Vec<Literal>,
    /// Whether one excludes `NULL`, which keeps no row.
    keeps_nothing: bool,
}

impl<'db> Gates<'db> {
    /// Merges `read`, `false` where it reads another setting than the gates
    /// merged before it, or reads it in another type or another spelling.
    fn add(&mut self, read: GateRead<'db>) -> bool {
        if self.gate.is_none() {
            self.empty_as_null = read.empty_as_null;
        }
        let gate = self.gate.get_or_insert_with(|| {
            CallerGate {
                setting: read.setting,
                raises_when_unset: false,
                in_declared_type: read.in_declared_type,
                excludes_unset: read.empty_as_null,
                excluded: Vec::new(),
            }
        });
        if !core::ptr::eq(gate.setting, read.setting)
            || gate.in_declared_type != read.in_declared_type
            || self.empty_as_null != read.empty_as_null
        {
            return false;
        }
        gate.raises_when_unset |= read.raises_when_unset;
        match read.excluded {
            Some(Passed { literal: Literal::Null, .. }) => self.keeps_nothing = true,
            Some(Passed { literal: Literal::Text(text), .. }) if text.is_empty() => {
                gate.excludes_unset = true;
            }
            Some(Passed { literal, value }) if !self.excluded.contains(&literal) => {
                self.excluded.push(literal);
                gate.excluded.push(value);
            }
            Some(_) | None => {}
        }
        true
    }
}

/// A condition on the request alone, one disjunct of a grant arm's
/// conjunct joining such conditions by `OR`.
enum RequestTest<'db> {
    Gate(GateRead<'db>),
    Set(SetSetting<'db>),
    Unset(UnsetSetting<'db>),
}

/// The set an arm's `(SELECT <helper>(<arguments>))` or `(SELECT * FROM
/// <item>)` reads, with what it holds.
struct Called<'db, DB: DatabaseLike> {
    source: SetSource<'db, DB>,
    set: Arc<HelperSet<'db, DB>>,
}

/// A set an arm's subquery or `FROM` writes, the name it calls and the
/// arguments it passes, or the name alone where it names a relation, which
/// is a set where it names an item of the body's `WITH`.
struct Call<'q> {
    name: &'q ObjectName,
    arguments: Option<&'q [FunctionArg]>,
}

/// One input parameter of the helper being read, bound to its argument.
#[derive(Clone)]
struct Parameter<'f> {
    name: Option<TargetName<'f>>,
    passed: Passed,
}

/// The helper whose arm is being read, an accessor whose body is, a view
/// whose query is, or a condition on a table's rows, with what its names
/// resolve to.
struct Scope<'db, DB: DatabaseLike> {
    /// The function whose body is read, whose parameters the body names,
    /// `None` for a view or a condition.
    function: Option<&'db DB::Function>,
    /// What is read, as a refusal names it.
    subject: ReadSubject,
    path: SearchPath<'db>,
    /// The entries of [`path`](Self::path) whose schema the role holds
    /// `USAGE` on, which are the ones PostgreSQL searches for the role.
    usable_path: SearchPath<'db>,
    parameters: Vec<Parameter<'db>>,
    /// The role the tables read are checked for, the one the body or
    /// condition runs as and a view's owner.
    role: &'db DB::Role,
    /// The role the functions called run for, [`role`](Self::role) but in a
    /// view, whose calls PostgreSQL checks for the role reading the view.
    executor: &'db DB::Role,
    /// Whether a view's query is read, whose names stand for what they
    /// reached as the view was created, with no check of `USAGE`.
    bound: bool,
    /// The accessors whose bodies are being read, outermost first, ending
    /// with this one where it is one.
    accessing: Vec<&'db DB::Function>,
    /// The items of the helper's body's `WITH` that are not read where it
    /// names them, where it writes any.
    items: Option<Items<'db, DB::Function>>,
}

impl<DB: DatabaseLike> Clone for Scope<'_, DB> {
    fn clone(&self) -> Self {
        Self {
            function: self.function,
            subject: self.subject.clone(),
            path: self.path.clone(),
            usable_path: self.usable_path.clone(),
            parameters: self.parameters.clone(),
            role: self.role,
            executor: self.executor,
            bound: self.bound,
            accessing: self.accessing.clone(),
            items: self.items.clone(),
        }
    }
}

/// The items of a helper body's `WITH` as the query being read sees them.
struct Items<'db, F> {
    /// The helper whose body writes them.
    helper: &'db F,
    with: Arc<With>,
    /// The arguments the helper is answered for.
    arguments: Arc<[Value]>,
    /// How many items, from the first, the query being read sees.
    visible: usize,
    /// The item whose body is being read, where one is.
    reading: Option<usize>,
}

impl<F> Clone for Items<'_, F> {
    fn clone(&self) -> Self {
        Self {
            helper: self.helper,
            with: Arc::clone(&self.with),
            arguments: Arc::clone(&self.arguments),
            visible: self.visible,
            reading: self.reading,
        }
    }
}

impl<DB: DatabaseLike> Scope<'_, DB> {
    /// The role's identity, as a refusal names it.
    fn role_identity(&self) -> String {
        quote_identifier(&self.role.stored_name())
    }

    fn arm_shape(&self, arm: &impl ToString) -> HelperSetError {
        HelperSetError::ArmShape { subject: self.subject.clone(), arm: arm.to_string() }
    }

    fn irreducible(&self, condition: &Expr) -> HelperSetError {
        HelperSetError::Irreducible {
            subject: self.subject.clone(),
            condition: condition.to_string(),
        }
    }

    /// The position of the item of the body's `WITH` the relation `name`
    /// names where the query being read sees one by that name.
    fn item_named(&self, name: &ObjectName) -> Option<usize> {
        let items = self.items.as_ref()?;
        items::item_named(&items.with.cte_tables[..items.visible], name)
    }

    /// Whether the query being read is the body of an item or a view's,
    /// whose columns' types the helper does not declare.
    fn returns_undeclared(&self) -> bool {
        self.bound || self.items.as_ref().is_some_and(|items| items.reading.is_some())
    }

    /// Splits the body into its arms and, where it writes `WITH RECURSIVE`,
    /// the term walking down a tree under them, with the final query where
    /// it reselects what the walk reached.
    fn body<'q>(&self, query: &'q Query) -> Result<Body<'q>, HelperSetError> {
        let mut arms = Vec::new();
        let Some(with) = &query.with else {
            union_arms(query, &mut arms).map_err(|arm| self.arm_shape(&arm))?;
            return Ok(Body { arms, walk: None });
        };
        let shape = || self.arm_shape(query);
        let ([cte], true) = (with.cte_tables.as_slice(), with.recursive) else {
            return Err(shape());
        };
        // PostgreSQL computes a recursive item once whether or not it is
        // marked `MATERIALIZED`.
        if !unadorned(query)
            || cte.from.is_some()
            || cte.alias.at.is_some()
            || !plain_query(&cte.query)
        {
            return Err(shape());
        }
        let SetExpr::SetOperation { op: SetOperator::Union, set_quantifier, left, right } =
            cte.query.body.as_ref()
        else {
            return Err(shape());
        };
        match set_quantifier {
            SetQuantifier::None | SetQuantifier::Distinct => {}
            SetQuantifier::All | SetQuantifier::AllByName => {
                return Err(HelperSetError::UnionAllWalk { subject: self.subject.clone() });
            }
            SetQuantifier::ByName | SetQuantifier::DistinctByName => return Err(shape()),
        }
        let SetExpr::Select(term) = right.as_ref() else { return Err(shape()) };
        set_arms(left, &mut arms).map_err(|arm| self.arm_shape(&arm))?;
        let name = &cte.alias.name;
        // PostgreSQL refuses the walk's name in the arms before its recursive
        // term, so a table of that name is not what they read.
        if arms.iter().flat_map(|arm| &arm.from).any(|from| {
            core::iter::once(&from.relation)
                .chain(from.joins.iter().map(|join| &join.relation))
                .any(|relation| walk_qualifier(relation, name).is_some())
        }) {
            return Err(shape());
        }
        let columns = walk_columns(&cte.alias.columns, arms.first().copied()).ok_or_else(shape)?;
        let SetExpr::Select(last) = query.body.as_ref() else { return Err(shape()) };
        let [from] = last.from.as_slice() else { return Err(shape()) };
        let (reselection, table_column) = match walk_qualifier(&from.relation, name) {
            Some(qualifier) => {
                if !plain_select(last) || !from.joins.is_empty() {
                    return Err(shape());
                }
                let table_column = match &last.selection {
                    Some(condition) => {
                        let column = TableColumn::of(last, condition, qualifier, &columns);
                        Some(column.ok_or_else(shape)?)
                    }
                    None if returns_walk(&last.projection, qualifier, &columns) => None,
                    None => return Err(shape()),
                };
                (None, table_column)
            }
            None => (Some(last.as_ref()), None),
        };
        Ok(Body { arms, walk: Some(Walk { name, columns, term, reselection, table_column }) })
    }

    /// The parameter `expression` names, if it names one.
    fn parameter(&self, expression: &Expr) -> Option<(&Passed, String)> {
        match expression {
            Expr::Identifier(ident) => self.parameter_named(ident),
            Expr::CompoundIdentifier(parts) => {
                let [qualifier, name] = parts.as_slice() else { return None };
                let function = self.function?;
                identifiers_match(
                    function.name(),
                    function.name_is_quoted(),
                    &qualifier.value,
                    qualifier.quote_style.is_some(),
                )
                .then(|| self.parameter_named(name))
                .flatten()
            }
            Expr::Value(value) => {
                let Value::Placeholder(placeholder) = &value.value else { return None };
                let position: usize = placeholder.strip_prefix('$')?.parse().ok()?;
                let parameter = self.parameters.get(position.checked_sub(1)?)?;
                Some((&parameter.passed, placeholder.clone()))
            }
            _ => None,
        }
    }

    fn parameter_named(&self, ident: &Ident) -> Option<(&Passed, String)> {
        self.parameters
            .iter()
            .find(|parameter| {
                parameter.name.as_ref().is_some_and(|name| {
                    identifiers_match(
                        name.name(),
                        name.name_is_quoted(),
                        &ident.value,
                        ident.quote_style.is_some(),
                    )
                })
            })
            .map(|parameter| (&parameter.passed, ident.value.clone()))
    }

    /// What `condition` answers with the parameters bound, as [`bound_truth`]
    /// reads it: `TRUE`, `FALSE` or `NULL` alone, `None` where it may raise
    /// or may answer more than one of them.
    fn truth(&self, database: &DB, condition: &Expr) -> Result<Option<Outcomes>, HelperSetError> {
        let arguments = self.parameters.iter().map(|parameter| &parameter.passed.value);
        let truth = bound_truth(database, self.function, arguments, condition)?;
        let decided = [Outcomes::TRUE, Outcomes::FALSE, Outcomes::NULL].contains(&truth.outcomes);
        Ok((decided && truth.raising == Raising::Never).then_some(truth.outcomes))
    }

    /// What a simple `CASE` answers for an arm testing `value`, which
    /// PostgreSQL compares with its `operand` by `=`, as [`Self::truth`]
    /// reads it.
    fn compared(
        &self,
        database: &DB,
        operand: &Expr,
        value: &Expr,
    ) -> Result<Option<Outcomes>, HelperSetError> {
        let comparison = Expr::BinaryOp {
            left: Box::new(operand.clone()),
            op: BinaryOperator::Eq,
            right: Box::new(value.clone()),
        };
        self.truth(database, &comparison)
    }

    /// What `expression` returns with the parameters bound: the branch a
    /// `CASE` picks, each test before it folding to a constant, or `NULL`
    /// where it picks none and writes no `ELSE`. `None` where a test folds
    /// to no constant.
    fn folded<'q>(
        &self,
        database: &DB,
        expression: &'q Expr,
    ) -> Result<Option<Folded<'q>>, HelperSetError> {
        match unnest(expression) {
            Expr::Value(value) if value.value == Value::Null => Ok(Some(Folded::Null)),
            Expr::Case { operand, conditions, else_result, .. } => {
                for CaseWhen { condition, result } in conditions {
                    let holds = match operand {
                        Some(operand) => self.compared(database, operand, condition)?,
                        None => self.truth(database, condition)?,
                    };
                    match holds {
                        Some(Outcomes::TRUE) => return self.folded(database, result),
                        Some(_) => {}
                        None => return Ok(None),
                    }
                }
                else_result
                    .as_deref()
                    .map_or(Ok(Some(Folded::Null)), |result| self.folded(database, result))
            }
            expression => Ok(Some(Folded::Expr(expression))),
        }
    }
}

/// The table an arm reads, with the name its columns are qualified by and
/// the columns it declares.
struct ArmTable<'q, 'db, DB: DatabaseLike> {
    table: &'db DB::Table,
    qualifier: Cow<'q, Ident>,
    columns: Vec<&'db DB::Column>,
    case: IdentifierCase,
}

impl<'db, DB: DatabaseLike> ArmTable<'_, 'db, DB> {
    /// The column of the table `expression` names, if it names one.
    fn column(&self, expression: &Expr) -> Option<&'db DB::Column> {
        let name = self.column_name(expression)?.to_string();
        self.columns.iter().copied().find(|column| {
            self.case.names_stored(column.column_name(), column.column_name_is_quoted(), &name)
        })
    }

    /// The name `expression` gives a column of this table, bare or qualified
    /// by the table's name or alias.
    fn column_name<'e>(&self, expression: &'e Expr) -> Option<&'e Ident> {
        match unnest(expression) {
            Expr::Identifier(ident) => Some(ident),
            Expr::CompoundIdentifier(parts) => {
                let [qualifier, ident] = parts.as_slice() else { return None };
                identifiers_match(
                    &self.qualifier.value,
                    self.qualifier.quote_style.is_some(),
                    &qualifier.value,
                    qualifier.quote_style.is_some(),
                )
                .then_some(ident)
            }
            _ => None,
        }
    }

    /// Every column of the table `node` names, each once, which the owner
    /// needs `SELECT` on wherever the name stands.
    fn columns_read<N: walk::Walk + ?Sized>(&self, node: &N) -> Vec<&'db DB::Column> {
        let mut read: Vec<&'db DB::Column> = Vec::new();
        let _: ControlFlow<()> = walk_expressions(node, |expression| {
            if let Some(column) = self.column(expression)
                && !read.iter().any(|seen| core::ptr::eq(*seen, column))
            {
                read.push(column);
            }
            ControlFlow::Continue(())
        });
        read
    }
}

/// A relation an arm reads that is no table, with the name its columns are
/// qualified by and the names of its columns.
struct Named<'q> {
    qualifier: Cow<'q, Ident>,
    columns: Vec<Cow<'q, Ident>>,
}

impl<'q> Named<'q> {
    /// The names `alias` gives a relation named `name` whose columns are
    /// named `columns` unless the alias renames them, `None` for an alias
    /// renaming more columns than the relation has or typing one.
    fn aliased(
        alias: Option<&'q TableAlias>,
        name: Cow<'q, Ident>,
        mut columns: Vec<Cow<'q, Ident>>,
    ) -> Option<Self> {
        let Some(alias) = alias else { return Some(Self { qualifier: name, columns }) };
        if alias.at.is_some() || alias.columns.len() > columns.len() {
            return None;
        }
        for (column, renamed) in columns.iter_mut().zip(&alias.columns) {
            if renamed.data_type.is_some() {
                return None;
            }
            *column = Cow::Borrowed(&renamed.name);
        }
        Some(Self { qualifier: Cow::Borrowed(&alias.name), columns })
    }

    /// The position of the column `expression` names, bare or qualified.
    fn position(&self, expression: &Expr) -> Option<usize> {
        self.columns
            .iter()
            .position(|column| names_column(expression, &self.qualifier, column, true))
    }
}

/// The labels a list an arm crosses its rows with writes, before the type
/// of the column returning them is known.
enum LabelSource<'q> {
    /// `unnest(enum_range(NULL::<type>))`.
    EnumRange(&'q DataType),
    /// `(VALUES (<label>), ...)`, one expression per row.
    Values(Vec<&'q Expr>),
}

/// A list of labels an arm crosses its rows with, and the names it is read
/// by.
struct LabelList<'q> {
    named: Named<'q>,
    source: LabelSource<'q>,
}

/// What a condition keeps of an arm's rows, `C` naming a column of the row.
#[derive(Clone)]
enum Kept<C> {
    /// Every row.
    All,
    /// No row, the condition being `FALSE` or `NULL`.
    Nothing,
    /// The rows each listed column of which holds what it requires, each
    /// column listed once.
    In(Vec<(C, Held)>),
}

/// A column of an arm's row, as [`Kept`] names it.
trait RowColumn: Copy {
    /// Whether `self` and `other` name the same column.
    fn same(self, other: Self) -> bool;
}

impl<T> RowColumn for &T {
    fn same(self, other: Self) -> bool {
        core::ptr::eq(self, other)
    }
}

impl RowColumn for SetColumn {
    fn same(self, other: Self) -> bool {
        self == other
    }
}

/// What a condition requires one column to hold.
#[derive(Clone)]
enum Held {
    /// One of the values, which no `NULL` is.
    Values(Vec<Passed>),
    Null,
    NotNull,
}

impl Held {
    /// Narrows `self` to what `other` also requires, `false` where no value
    /// meets both.
    fn and(&mut self, other: Self) -> bool {
        match (&mut *self, other) {
            (Self::Values(values), Self::Values(others)) => {
                values.retain(|value| others.iter().any(|other| other.literal == value.literal));
                !values.is_empty()
            }
            (Self::Values(_) | Self::NotNull, Self::NotNull) | (Self::Null, Self::Null) => true,
            (Self::NotNull, values @ Self::Values(_)) => {
                *self = values;
                true
            }
            (Self::Values(_) | Self::NotNull, Self::Null)
            | (Self::Null, Self::Values(_) | Self::NotNull) => false,
        }
    }
}

impl<C: RowColumn> Kept<C> {
    fn of(outcomes: Outcomes) -> Self {
        if outcomes == Outcomes::TRUE { Self::All } else { Self::Nothing }
    }

    fn values(column: C, values: Vec<Passed>) -> Self {
        if values.is_empty() {
            Self::Nothing
        } else {
            Self::In(vec![(column, Held::Values(values))])
        }
    }

    /// `<column> IN (<listed>)`, each value kept once and `NULL` matching
    /// no row.
    fn listed(column: C, listed: Vec<Passed>) -> Self {
        let mut kept: Vec<Passed> = Vec::new();
        for passed in listed {
            if passed.literal != Literal::Null
                && !kept.iter().any(|seen| seen.literal == passed.literal)
            {
                kept.push(passed);
            }
        }
        Self::values(column, kept)
    }

    fn and(self, other: Self) -> Self {
        match (self, other) {
            (Self::Nothing, _) | (_, Self::Nothing) => Self::Nothing,
            (Self::All, kept) | (kept, Self::All) => kept,
            (Self::In(mut sets), Self::In(others)) => {
                for (column, other) in others {
                    let Some((_, held)) = sets.iter_mut().find(|(seen, _)| (*seen).same(column))
                    else {
                        sets.push((column, other));
                        continue;
                    };
                    if !held.and(other) {
                        return Self::Nothing;
                    }
                }
                Self::In(sets)
            }
        }
    }

    /// `self OR other`, `None` where the two restrict anything but the same
    /// one column, or where one keeps its `NULL` and the other some of its
    /// values.
    fn or(self, other: Self) -> Option<Self> {
        match (self, other) {
            (Self::All, _) | (_, Self::All) => Some(Self::All),
            (Self::Nothing, kept) | (kept, Self::Nothing) => Some(kept),
            (Self::In(sets), Self::In(others)) => {
                let (Ok([(left, held)]), Ok([(right, other)])) =
                    (<[_; 1]>::try_from(sets), <[_; 1]>::try_from(others))
                else {
                    return None;
                };
                if !left.same(right) {
                    return None;
                }
                let held = match (held, other) {
                    (Held::Values(mut values), Held::Values(others)) => {
                        for other in others {
                            if !values.iter().any(|value| value.literal == other.literal) {
                                values.push(other);
                            }
                        }
                        Held::Values(values)
                    }
                    (Held::Null, Held::Null) => Held::Null,
                    (Held::Values(_) | Held::NotNull, Held::NotNull)
                    | (Held::NotNull, Held::Values(_)) => Held::NotNull,
                    (Held::Null, Held::NotNull) | (Held::NotNull, Held::Null) => {
                        return Some(Self::All);
                    }
                    (Held::Values(_), Held::Null) | (Held::Null, Held::Values(_)) => return None,
                };
                Some(Self::In(vec![(left, held)]))
            }
        }
    }
}

impl<C> Kept<C> {
    /// The restrictions the rows are kept by, `None` where no row is kept.
    fn restrictions(self) -> Option<Vec<Restriction<C>>> {
        match self {
            Self::Nothing => None,
            Self::All => Some(Vec::new()),
            Self::In(sets) => {
                Some(
                    sets.into_iter()
                        .map(|(column, held)| {
                            match held {
                                Held::Values(values) => {
                                    Restriction::In(LiteralSet {
                                        column,
                                        values: values
                                            .into_iter()
                                            .map(|passed| passed.value)
                                            .collect(),
                                    })
                                }
                                Held::Null => Restriction::Null(column),
                                Held::NotNull => Restriction::NotNull(column),
                            }
                        })
                        .collect(),
                )
            }
        }
    }
}

/// One side of a comparison in a grant arm.
enum Operand<'q, 'db, DB: DatabaseLike> {
    Column(&'db DB::Column),
    Passed(Passed),
    /// A passed value the body casts to `cast`, `literal` where the body
    /// writes it as a literal rather than passing it as a parameter.
    CastPassed {
        passed: Passed,
        cast: &'q DataType,
        literal: bool,
    },
    /// `current_setting(...)`, cast to `cast` where the body casts it.
    Setting {
        read: SettingRead,
        cast: Option<&'q DataType>,
    },
    Other,
}

/// What a helper's selected expression returns once its parameters are
/// bound.
enum Folded<'q> {
    /// The branch a `CASE` picks, or the expression itself where it writes
    /// no `CASE`.
    Expr(&'q Expr),
    Null,
}

/// What a call of a scalar helper an arm compares or gates on returns.
enum HelperValue {
    Null,
    Read(SettingRead),
}

/// A cast the body writes on a setting it reads, as written and as the type
/// each value it compares takes: the cast itself on the caller, and on a set
/// the element type of an array cast or the cast on each element.
#[derive(Clone, Copy)]
struct ReadCast<'q> {
    written: &'q DataType,
    compared: &'q DataType,
}

/// A set the body unpacks: the setting it reads, how it unpacks it and the
/// cast on its elements, where it writes one.
struct SetRead<'q> {
    read: SettingRead,
    packing: SetPacking,
    cast: Option<ReadCast<'q>>,
}

impl SetRead<'_> {
    /// Whether the body casts the elements, itself or through an accessor.
    fn is_cast(&self) -> bool {
        self.cast.is_some() || self.read.in_declared_type
    }
}

/// A set of rows the body unpacks with `jsonb_to_recordset`: the setting it
/// reads as the deployment declares it, with its fields, and for each
/// column the query returns, the position of the declared field it holds.
struct RowsRead<'db> {
    read: SettingRead,
    setting: &'db SessionSetting,
    value: &'db SettingValue,
    declared: &'db [RowField],
    fields: Vec<usize>,
}

/// One arm as read, the table whose primary key it returns, where it returns
/// one, with that key in the order the arm returns it, beside the arms it
/// answers, none where its condition keeps no row.
type ReadArm<'db, DB> = (Option<PrimaryReference<'db, DB>>, Vec<HelperArm<'db, DB>>);

/// The arms of a body as read, beside the table whose keys its final query
/// keeps where it walks keys of several.
type ReadArms<'db, DB> = (Vec<ReadArm<'db, DB>>, Option<&'db <DB as DatabaseLike>::Table>);

/// A parent arm's comparison of a column with a helper's set, beside its
/// other conjuncts.
type ParentConjuncts<'q> = (&'q Expr, &'q Query, Vec<&'q Expr>);

/// Whose rows one arm a grant arm answers keeps, with what keeping them
/// adds to the arm's other conditions.
type Grantee<'db, DB> = (GrantedTo<'db, DB>, Kept<&'db <DB as DatabaseLike>::Column>);

/// The comparisons with values of the request by which one arm a grant arm
/// answers keeps its rows, every one holding on the arm's row and none for
/// an arm granted to anyone, with what keeping them adds to the arm's other
/// conditions.
type Requested<'db, DB> =
    (Vec<SettingComparison<'db, DB>>, Kept<&'db <DB as DatabaseLike>::Column>);

/// The anti-joins one arm a grant arm answers writes, with what its other
/// conditions keep of its rows and the bounds they set against the
/// statement time.
type GrantFiltered<'db, DB> = (
    Vec<AntiJoin<'db, DB, &'db <DB as DatabaseLike>::Column>>,
    Kept<&'db <DB as DatabaseLike>::Column>,
    Vec<TimeBound<'db, DB>>,
);

/// What the conditions of one row keep of it, beside the bounds they set
/// against the statement time.
type Filtered<'db, DB> = (Kept<&'db <DB as DatabaseLike>::Column>, Vec<TimeBound<'db, DB>>);

/// An element of an `IN` list naming the request.
enum Listed<'q> {
    /// A read of a setting, with the cast the body writes on it.
    Read(SettingRead, Option<&'q DataType>),
    Literal(Passed),
}

/// A table, its primary key and the foreign key a column references them
/// through.
type ReferencedKey<'db, DB> = (
    &'db <DB as DatabaseLike>::Table,
    &'db <DB as DatabaseLike>::Column,
    &'db <DB as DatabaseLike>::ForeignKey,
);

/// A table, its primary key beside the columns naming its row, column by
/// column, and the foreign key they name it through.
type DrawnKey<'db, DB> = (
    &'db <DB as DatabaseLike>::Table,
    Vec<&'db <DB as DatabaseLike>::Column>,
    &'db <DB as DatabaseLike>::ForeignKey,
);

/// A table and its primary key beside the columns naming its row, column by
/// column.
type PrimaryReference<'db, DB> =
    (&'db <DB as DatabaseLike>::Table, Vec<&'db <DB as DatabaseLike>::Column>);

/// A column of an arm's own table beside the column of a joined table it
/// equals.
type JoinedColumns<'db, DB> =
    (&'db <DB as DatabaseLike>::Column, &'db <DB as DatabaseLike>::Column);

/// What joins a row to an arm, with the columns joining it.
type JoiningKey<'db, DB> = (JoinKey<'db, DB>, Vec<JoinedColumns<'db, DB>>);

/// The conjuncts of an arm on one row it joins, beside the columns joining
/// it.
struct Joining<'q, 'db, DB: DatabaseLike> {
    conditions: Vec<&'q Expr>,
    key: Vec<JoinedColumns<'db, DB>>,
}

/// The conjuncts of an arm on its own table, beside the rows it joins,
/// `None` where one of them keeps no row.
type JoinedConditions<'q, 'db, DB> =
    (Vec<&'q Expr>, Option<Vec<JoinedRow<'db, DB, &'db <DB as DatabaseLike>::Column>>>);

/// The conjuncts of a grant arm on its own table, each read as what it
/// writes, the comparisons with a helper's set left until the grantee is
/// known.
struct ArmConjuncts<'q, 'db, DB: DatabaseLike> {
    requested: Option<Vec<Requested<'db, DB>>>,
    gates: Gates<'db>,
    unset_settings: Vec<UnsetSetting<'db>>,
    set_settings: Vec<SetSetting<'db>>,
    request_conditions: Vec<RequestCondition<'db>>,
    table_tests: Vec<TableTest<'db, DB>>,
    /// Whether a conjunct on the request alone folds to `FALSE` or `NULL`,
    /// which keeps no row.
    keeps_nothing: bool,
    /// The conjuncts joining conditions on the request alone by `OR`, each
    /// splitting the arm into one arm per disjunct.
    disjunctions: Vec<Vec<RequestTest<'db>>>,
    /// `None` in the place of each of [`memberships`](Self::memberships).
    caps: Vec<Option<RowCap<'db, DB, CapOperand<'db, DB>>>>,
    /// Each `<column> IN (<subquery>)` capping no key, beside its place in
    /// [`caps`](Self::caps).
    memberships: Vec<(usize, &'q Expr, &'q Query)>,
    exclusions: Vec<ExcludedSet<'db, DB, &'db DB::Column>>,
    conditions: Vec<&'q Expr>,
}

/// A helper body's arms, with the term walking down a tree under them where
/// the body writes `WITH RECURSIVE`.
struct Body<'q> {
    arms: Vec<&'q Select>,
    walk: Option<Walk<'q>>,
}

/// The recursive term of a body, with the name and the columns it reads the
/// set by, and the final query where it reselects what the walk reached
/// rather than return it as `SELECT <columns> FROM <walk>`.
struct Walk<'q> {
    name: &'q Ident,
    columns: Vec<&'q Ident>,
    term: &'q Select,
    reselection: Option<&'q Select>,
    /// The constant column naming the table of each key, where the walk
    /// holds keys of several tables.
    table_column: Option<TableColumn<'q>>,
}

/// What the conditions of a walk's edge or a parent arm's row hold it to,
/// its restrictions, its bounds against the statement time, the sets it has
/// to stay outside, the caps it has to meet, and the conditions on the
/// request alone and the tests of a table's rows the request has to pass.
struct RowConditions<'db, DB: DatabaseLike> {
    restrictions: Vec<Restriction<&'db DB::Column>>,
    time_bounds: Vec<TimeBound<'db, DB>>,
    exclusions: Vec<ExcludedSet<'db, DB, &'db DB::Column>>,
    caps: Vec<RowCap<'db, DB, CapOperand<'db, DB>>>,
    request_conditions: Vec<RequestCondition<'db>>,
    table_tests: Vec<TableTest<'db, DB>>,
}

/// One edge a walk's term writes, the columns it adds and the ones it
/// compares with the walk's columns, position by position, beside the name
/// the walk is qualified by and its columns. `hides_walk` holds for a
/// `LATERAL` edge, whose table's columns hide the walk's columns named bare.
struct Edge<'e> {
    returned: &'e [&'e Expr],
    compared: &'e [&'e Expr],
    qualifier: &'e Ident,
    columns: &'e [&'e Ident],
    hides_walk: bool,
}

/// Answers helpers, following parent arms into the helpers they call.
pub(crate) struct Reader<'db, DB: DatabaseLike> {
    deployment: &'db Deployment,
    /// The acting role of the request, as the deployment names it, which
    /// `current_setting('role')` reads in every helper answered.
    acting_role: Option<&'db str>,
    database: &'db DB,
    /// Whether a grant arm's exclusions are read rather than refused, in
    /// every helper answered.
    reads_exclusions: bool,
    /// Whether a grant arm's settings required unset are read rather than
    /// refused, in every helper answered.
    reads_unset_settings: bool,
    /// Whether a grant arm's settings required carried are read rather than
    /// refused, in every helper answered.
    reads_set_settings: bool,
    /// Whether the conditions a walk's term sets on its edges are read
    /// rather than refused, in every helper answered.
    reads_edge_conditions: bool,
    /// Whether the conditions a parent arm sets beside its comparison with
    /// the set are read rather than refused, in every helper answered.
    reads_parent_conditions: bool,
    /// Whether the conditions a called arm sets on the rows of the set it
    /// reads are read rather than refused, in every helper answered.
    reads_called_conditions: bool,
    /// Whether the caps a walk's edge or a parent arm's row has to meet are
    /// read rather than refused, in every helper answered.
    reads_row_caps: bool,
    /// Whether a grant arm's conditions on request settings and constants
    /// alone are read rather than refused, in every helper answered.
    reads_request_conditions: bool,
    /// Whether a grant arm's tests of a table's rows are read rather than
    /// refused, in every helper answered.
    reads_table_tests: bool,
    /// Whether a walk over keys of several tables is read rather than
    /// refused, in every helper answered.
    reads_walked_tables: bool,
    /// The helpers being answered, outermost first.
    answering: Vec<&'db DB::Function>,
    /// The sets answered so far, by the helper's address, which every later
    /// call of the helper with the same arguments shares.
    answered: BTreeMap<usize, Answered<'db, DB>>,
    /// The views being answered, outermost first.
    answering_views: Vec<&'db DB::View>,
    /// The sets of the views answered so far, by the view's address and that
    /// of the role reading it.
    views_answered: BTreeMap<(usize, usize), Arc<HelperSet<'db, DB>>>,
    /// The items of helper bodies being answered, by the helper's address
    /// and position, outermost first.
    answering_items: Vec<(usize, usize)>,
    /// The sets the items of helper bodies answered so far, by the helper's
    /// address and position, each beside the arguments the helper was
    /// answered for.
    items_answered: BTreeMap<(usize, usize), Answered<'db, DB>>,
}

/// The sets one helper answered, each beside the arguments it was answered
/// for.
type Answered<'db, DB> = Vec<(Vec<Value>, Arc<HelperSet<'db, DB>>)>;

/// The stack [`Reader::answer`] leaves for one helper before it grows the
/// stack, room for parsing the helper's body and the built-in declarations
/// it reads, which run unguarded and take hundreds of KiB in a debug build.
#[cfg(feature = "std")]
const ANSWER_RED_ZONE: usize = 1 << 20;

/// The stack [`Reader::answer`] grows by, room for many helpers.
#[cfg(feature = "std")]
const ANSWER_STACK_GROWTH: usize = 8 << 20;

/// What `answer` answers once the stack has room for it.
#[cfg(feature = "std")]
fn with_stack<T>(answer: impl FnOnce() -> T) -> T {
    stacker::maybe_grow(ANSWER_RED_ZONE, ANSWER_STACK_GROWTH, answer)
}

/// What `answer` answers.
#[cfg(not(feature = "std"))]
fn with_stack<T>(answer: impl FnOnce() -> T) -> T {
    answer()
}

impl<'db, DB: DatabaseLike> Reader<'db, DB> {
    /// A reader answering for `deployment` with `acting_role`, reading the
    /// arm conditions `conditions` names rather than refusing them.
    pub(crate) fn new(
        deployment: &'db Deployment,
        acting_role: Option<&'db str>,
        database: &'db DB,
        conditions: &[ArmCondition],
    ) -> Self {
        Self {
            deployment,
            acting_role,
            database,
            reads_exclusions: conditions.contains(&ArmCondition::Exclusion),
            reads_unset_settings: conditions.contains(&ArmCondition::UnsetSetting),
            reads_set_settings: conditions.contains(&ArmCondition::SetSetting),
            reads_edge_conditions: conditions.contains(&ArmCondition::EdgeCondition),
            reads_parent_conditions: conditions.contains(&ArmCondition::ParentCondition),
            reads_called_conditions: conditions.contains(&ArmCondition::CalledCondition),
            reads_row_caps: conditions.contains(&ArmCondition::Cap),
            reads_request_conditions: conditions.contains(&ArmCondition::RequestCondition),
            reads_table_tests: conditions.contains(&ArmCondition::TableTest),
            reads_walked_tables: conditions.contains(&ArmCondition::WalkedTable),
            answering: Vec::new(),
            answered: BTreeMap::new(),
            answering_views: Vec::new(),
            views_answered: BTreeMap::new(),
            answering_items: Vec::new(),
            items_answered: BTreeMap::new(),
        }
    }

    /// What `function` returns for `arguments`, answered anew.
    pub(crate) fn answer(
        &mut self,
        function: &'db DB::Function,
        arguments: &[Value],
    ) -> Result<HelperSet<'db, DB>, HelperSetError> {
        with_stack(|| self.answer_on_stack(function, arguments))
    }

    /// [`answer`](Self::answer) once the stack has room for it.
    fn answer_on_stack(
        &mut self,
        function: &'db DB::Function,
        arguments: &[Value],
    ) -> Result<HelperSet<'db, DB>, HelperSetError> {
        let database = self.database;
        let name = function_identity(function);
        if self.answering.iter().any(|seen| core::ptr::eq(*seen, function)) {
            return Err(HelperSetError::CallCycle { function: name });
        }
        let language = function.stored_language();
        if language.as_deref() != Some("sql") {
            return Err(HelperSetError::Language {
                function: name,
                language: language.map(Cow::into_owned),
            });
        }
        let volatility = function.volatility();
        if volatility != FunctionBehavior::Stable {
            return Err(HelperSetError::Volatility { function: name, volatility });
        }
        if function.security_mode() != FunctionSecurity::Definer {
            return Err(HelperSetError::SecurityInvoker { function: name });
        }
        let Some(arity) = returned_arity(function, database) else {
            return Err(HelperSetError::ReturnType { function: name });
        };
        let Some(path) = function.search_path(database)? else {
            return Err(HelperSetError::UnpinnedSearchPath { function: name });
        };
        let parameters = parameters(function, arguments, &name, database)?;
        let owner = self.owner(function, &name)?;
        let usable_path = self.usable_path(&path, owner);
        let mut scope = Scope {
            function: Some(function),
            subject: ReadSubject::Helper(name),
            path,
            usable_path,
            parameters,
            role: owner,
            executor: owner,
            bound: false,
            accessing: Vec::new(),
            items: None,
        };

        // A body bound at creation resolves its names with no path, so it is
        // not read as one written to run under the pinned path.
        let (written_body, body) = written_sql_body(function, database)?;
        let ParsedBody::Statements(statements) = &body else {
            return Err(scope.arm_shape(&written(written_body)));
        };
        let [Statement::Query(query)] = statements.as_ref() else {
            return Err(scope.arm_shape(&written(written_body)));
        };
        let inlined = self.inlined_items(&scope, query);
        let query = inlined.as_ref().unwrap_or(query);
        let body = match &query.with {
            Some(with) if !walks_alone(query, with) => {
                // PostgreSQL runs an item writing rows whether or not the
                // body names it.
                if !unadorned(query) || with.cte_tables.iter().any(|item| writes(&item.query)) {
                    return Err(scope.arm_shape(query));
                }
                let mut arms = Vec::new();
                set_arms(&query.body, &mut arms).map_err(|arm| scope.arm_shape(&arm))?;
                scope.items = Some(Items {
                    helper: function,
                    with: Arc::new(with.clone()),
                    arguments: arguments.into(),
                    visible: with.cte_tables.len(),
                    reading: None,
                });
                Body { arms, walk: None }
            }
            _ => scope.body(query)?,
        };
        self.answer_body(&scope, Some(function), body, arity)
    }

    /// `query` with the items of its `WITH` read where it names them, as
    /// [`items::inlined`] reads them.
    fn inlined_items(&self, scope: &Scope<'db, DB>, query: &Query) -> Option<Query> {
        items::inlined(query, |name, arguments| {
            self.called(scope, name, arguments)
                .ok()
                .flatten()
                .is_some_and(|callee| callee.returned_columns(self.database).next().is_none())
        })
    }

    /// What `body`, the body of `helper` that `scope` reads or of an item of
    /// its `WITH`, or the query of a view for no `helper`, returns, the body
    /// returning `arity` columns.
    fn answer_body(
        &mut self,
        scope: &Scope<'db, DB>,
        helper: Option<&'db DB::Function>,
        body: Body<'_>,
        arity: usize,
    ) -> Result<HelperSet<'db, DB>, HelperSetError> {
        // A walk compares the set's rows column by column, so it reads every
        // column the helper returns, beside the constant column naming tables.
        if let Some(walk) = &body.walk
            && walk.columns.len() != arity + usize::from(walk.table_column.is_some())
        {
            return Err(scope.arm_shape(walk.term));
        }

        // The walk's edges may call other helpers, which must not reach this
        // one again.
        self.answering.extend(helper);
        let read = self.arms_and_walks(scope, body.arms, body.walk.as_ref(), arity);
        if helper.is_some() {
            self.answering.pop();
        }
        let (read, kept_table) = read?;
        let covered_table = if arity == 1 {
            kept_table.or_else(|| {
                let mut keyed =
                    read.iter().map(|(keyed, _)| keyed.as_ref().map(|(table, _)| *table));
                keyed.next().flatten().filter(|first| {
                    keyed.all(|other| other.is_some_and(|other| core::ptr::eq(other, *first)))
                })
            })
        } else {
            None
        };
        let mut arms: Vec<_> = read.into_iter().flat_map(|(_, arms)| arms).collect();
        let mut selection = None;
        if let Some(walk @ Walk { reselection: Some(last), .. }) = &body.walk {
            let kept = self.reselection(scope, walk, last, covered_table)?;
            if kept.is_empty() {
                arms.clear();
            } else if !kept.iter().any(keeps_every_row) {
                selection = Some(kept);
            }
        }
        // A walk under arms keeping no row starts from nothing.
        if arms.iter().all(|arm| matches!(arm, HelperArm::Walk(_))) {
            arms.clear();
            selection = None;
        }
        Ok(HelperSet { arms, covered_table, kept_table, selection })
    }

    /// What the item at `position` of the `WITH` `scope` sees returns, read
    /// once for the helper and its arguments and shared by every query
    /// naming it, as PostgreSQL computes a nonrecursive item named more than
    /// once a single time, and a `STABLE` helper's reads return the same rows
    /// within one statement.
    fn item_answer(
        &mut self,
        scope: &Scope<'db, DB>,
        items: &Items<'db, DB::Function>,
        position: usize,
    ) -> Result<Arc<HelperSet<'db, DB>>, HelperSetError> {
        let key = (core::ptr::from_ref(items.helper).addr(), position);
        if let Some((_, set)) = self.items_answered.get(&key).and_then(|answered| {
            answered.iter().find(|(passed, _)| passed.as_slice() == &*items.arguments)
        }) {
            return Ok(Arc::clone(set));
        }
        let item = &items.with.cte_tables[position];
        // PostgreSQL refuses items naming each other in a cycle, and an
        // item naming itself is read only as the walk its recursive term
        // follows.
        if self.answering_items.contains(&key) {
            return Err(scope.arm_shape(&item.query));
        }
        self.answering_items.push(key);
        let read = self.item_set(scope, items, position);
        self.answering_items.pop();
        let set = Arc::new(read?);
        self.items_answered
            .entry(key)
            .or_default()
            .push((items.arguments.to_vec(), Arc::clone(&set)));
        Ok(set)
    }

    /// See [`item_answer`](Self::item_answer), for an item not answered yet.
    fn item_set(
        &mut self,
        scope: &Scope<'db, DB>,
        items: &Items<'db, DB::Function>,
        position: usize,
    ) -> Result<HelperSet<'db, DB>, HelperSetError> {
        let with = &items.with;
        let item = &with.cte_tables[position];
        let shape = || scope.arm_shape(&item.query);
        if item.from.is_some() || item.alias.at.is_some() {
            return Err(shape());
        }
        let arity = item_columns(with, position).ok_or_else(shape)?.len();
        // Under `RECURSIVE` every item sees every other one, and otherwise
        // the ones before it.
        let visible = if with.recursive { with.cte_tables.len() } else { position };
        let reading = Items { visible, reading: Some(position), ..items.clone() };
        let item_scope = Scope { items: Some(reading), ..scope.clone() };
        // An item walking down a tree beside other items is not read.
        if with.recursive && names_relation(&item.query, &item.alias.name) {
            return Err(shape());
        }
        let mut arms = Vec::new();
        union_arms(&item.query, &mut arms).map_err(|arm| item_scope.arm_shape(&arm))?;
        self.answer_body(&item_scope, Some(items.helper), Body { arms, walk: None }, arity)
    }

    /// Reads the `arms` of a body returning `arity` columns, then the edges
    /// its `walk` follows, each walk keyed by the tree it walks, beside the
    /// table whose keys the final query keeps where the walk holds keys of
    /// several.
    fn arms_and_walks(
        &mut self,
        scope: &Scope<'db, DB>,
        arms: Vec<&Select>,
        walk: Option<&Walk<'_>>,
        arity: usize,
    ) -> Result<ReadArms<'db, DB>, HelperSetError> {
        if let Some((walk, column)) =
            walk.and_then(|walk| Some((walk, walk.table_column.as_ref()?)))
        {
            return self.walk_over_tables(scope, arms, walk, column, arity);
        }
        let mut read = Vec::with_capacity(arms.len());
        for select in arms {
            match self.setting_arm(scope, select, arity)? {
                Some(arm) => read.push((None, vec![HelperArm::Setting(arm)])),
                None => self.arm(scope, select, arity, &mut read)?,
            }
        }
        if let Some(walk) = walk {
            read.extend(self.walk_arms(scope, walk)?);
        }
        Ok((read, None))
    }

    /// Reads one arm returning `arity` columns into `read`, the table whose
    /// primary key it returns, where its columns hold one, beside the arms
    /// it answers, none where its condition keeps no row.
    /// An arm whose condition is an `OR` it reads as no one condition, or
    /// the conjunction of one with other conditions, is read as one arm per
    /// disjunct.
    fn arm(
        &mut self,
        scope: &Scope<'db, DB>,
        select: &Select,
        arity: usize,
        read: &mut Vec<ReadArm<'db, DB>>,
    ) -> Result<(), HelperSetError> {
        if !plain_select(select) {
            return Err(scope.arm_shape(select));
        }
        let mut rewritten =
            self.joined_set(scope, select)?.or_else(|| referencing_join(scope, select));
        if rewritten.is_none() {
            rewritten = self.view_membership(scope, select)?;
        }
        if let Some(rewritten) = rewritten {
            return self.arm(scope, &rewritten, arity, read);
        }
        let every_column = matches!(
            select.projection.as_slice(),
            [SelectItem::Wildcard(options)] if *options == WildcardAdditionalOptions::default()
        );
        if !every_column && select.projection.len() != arity {
            return Err(scope.arm_shape(select));
        }
        let [from] = select.from.as_slice() else {
            return Err(scope.arm_shape(select));
        };
        let shape = || scope.arm_shape(select);
        let mut lists = Vec::new();
        let mut joins = Vec::new();
        for join in &from.joins {
            match (join.global, is_cross(join), join_condition(join)) {
                (false, true, _) => {
                    lists.push(self.label_list(scope, &join.relation).ok_or_else(shape)?);
                }
                (false, false, Some(_)) => joins.push(join),
                _ => return Err(shape()),
            }
        }
        let relation = aliased_relation(&from.relation).map(|(name, alias, arguments)| {
            (name, alias, arguments.map(|arguments| arguments.args.as_slice()))
        });
        if let Some(relation @ (name, _, arguments)) = relation
            && let Some((named, callee)) = self.set_named(scope, relation, shape)?
        {
            if !joins.is_empty() {
                return Err(shape());
            }
            let projection = &select.projection;
            let row = SetRow { named: &named, lists: &lists, projection, every_column, callee };
            return self.set_arm(scope, select, &Call { name, arguments }, &row, arity, read);
        }
        if every_column {
            return Err(shape());
        }
        let mut rows = vec![self.arm_table(scope, &from.relation, true, shape)?];
        for join in joins {
            rows.push(self.arm_table(scope, &join.relation, true, shape)?);
        }
        // PostgreSQL refuses two relations of one name, and a bare name two
        // rows hold.
        let qualifiers = rows.iter().map(|row| row.qualifier.as_ref());
        if named_twice(qualifiers, &lists)
            || rows_named(&rows, select).is_none()
            || names_list(select, &lists)
        {
            return Err(shape());
        }
        if let Some(rewritten) = self.existing_join(scope, select, &rows, &lists)? {
            return self.arm(scope, &rewritten, arity, read);
        }
        let disjuncts = Self::disjunct_arms(select, |disjunction| {
            self.reads_disjunction(scope, &rows, disjunction)
        })?;
        if let Some(disjuncts) = disjuncts {
            return self.arms(scope, &disjuncts, arity, read);
        }
        let table = &rows[0];
        let returned = self.returned(scope, select, &lists, |returned| {
            let column = table.column(returned);
            // A bare name a row and a list both hold is ambiguous.
            let ambiguous = matches!(unnest(returned), Expr::Identifier(_))
                && rows.iter().any(|row| row.column(returned).is_some());
            (column, ambiguous)
        })?;
        for row in &rows {
            self.require_select(scope, row.table, || row.columns_read(select))?;
        }
        read.push(self.table_arm(scope, select, &rows, &returned)?);
        Ok(())
    }

    /// Reads `select` returning `returned` of `rows`, its table and then each
    /// table it joins, as a parent arm where its condition is one and as a
    /// grant arm elsewhere.
    fn table_arm(
        &mut self,
        scope: &Scope<'db, DB>,
        select: &Select,
        rows: &[ArmTable<'_, 'db, DB>],
        returned: &[Returned<&'db DB::Column>],
    ) -> Result<ReadArm<'db, DB>, HelperSetError> {
        let table = &rows[0];
        let columns: Option<Vec<_>> = returned
            .iter()
            .map(|returned| {
                match returned {
                    Returned::Read(column) => Some(*column),
                    Returned::Labels(_) => None,
                }
            })
            .collect();
        let keyed = match columns {
            Some(columns) => self.keyed_table(table.table, &columns)?,
            None => None,
        };
        let keyed_table = keyed.as_ref().map(|(table, _)| *table);
        let [Returned::Read(column)] = *returned else {
            let arms = self.grant_arm(scope, select, rows, returned, (keyed_table, None), None)?;
            return Ok((keyed, arms));
        };
        let child = self.child_table(table.table, column)?;
        if let Some(child) = child
            && select.from.iter().all(|from| from.joins.is_empty())
            && let Some((compared, called, conditions)) =
                self.parent_conjuncts(scope, table, (column, child), returned, select)?
        {
            let arms = self.parent_arm(
                scope,
                select,
                table,
                (column, child),
                (compared, called),
                conditions,
            )?;
            return Ok((keyed, arms));
        }
        let arms = self.grant_arm(scope, select, rows, returned, (keyed_table, child), None)?;
        Ok((keyed, arms))
    }

    /// Reads each of `disjuncts` as an arm returning `arity` columns into
    /// `read`.
    fn arms(
        &mut self,
        scope: &Scope<'db, DB>,
        disjuncts: &[Select],
        arity: usize,
        read: &mut Vec<ReadArm<'db, DB>>,
    ) -> Result<(), HelperSetError> {
        for disjunct in disjuncts {
            self.arm(scope, disjunct, arity, read)?;
        }
        Ok(())
    }

    /// `select` once per disjunct of the first conjunct of its condition
    /// that joins terms by `OR` and that `reads_disjunction` reads as no one
    /// condition of the arm, each with that disjunct in the place of the
    /// conjunct. `None` where its condition holds no such conjunct.
    fn disjunct_arms(
        select: &Select,
        mut reads_disjunction: impl FnMut(&Expr) -> Result<bool, HelperSetError>,
    ) -> Result<Option<Vec<Select>>, HelperSetError> {
        let Some(selection) = &select.selection else { return Ok(None) };
        let mut conjuncts = Vec::new();
        conjunction(selection, &mut conjuncts);
        let mut disjuncts = Vec::new();
        for (position, conjunct) in conjuncts.iter().enumerate() {
            disjuncts.clear();
            disjunction(conjunct, &mut disjuncts);
            if disjuncts.len() < 2 || reads_disjunction(conjunct)? {
                continue;
            }
            // Each arm writes its own condition in place of the one cloned.
            let unconditioned = Select { selection: None, ..select.clone() };
            let arms = disjuncts.iter().map(|disjunct| {
                let terms = conjuncts
                    .iter()
                    .enumerate()
                    .map(|(other, conjunct)| if other == position { *disjunct } else { *conjunct });
                Select { selection: conjoined(terms), ..unconditioned.clone() }
            });
            return Ok(Some(arms.collect()));
        }
        Ok(None)
    }

    /// Whether an arm reading `rows`, its table and then each table it
    /// joins, reads `disjunction`, a conjunct joining terms by `OR`, as one
    /// condition, a lifted cap, a test of the request, a bound against the
    /// statement time or a restriction of the one row it names.
    fn reads_disjunction(
        &self,
        scope: &Scope<'db, DB>,
        rows: &[ArmTable<'_, 'db, DB>],
        disjunction: &Expr,
    ) -> Result<bool, HelperSetError> {
        if cap_shape(disjunction).is_some() {
            return Ok(true);
        }
        let row = match rows_named(rows, disjunction).as_deref() {
            Some([] | [0]) => {
                if self.request_disjunction(scope, &rows[0], disjunction)?.is_some()
                    || self.request_condition(scope, rows, disjunction)?.is_some()
                {
                    return Ok(true);
                }
                &rows[0]
            }
            Some(&[row]) => &rows[row],
            _ => return Ok(false),
        };
        Ok(self.time_bound(scope, row, disjunction).is_some()
            || self.reduce(scope, row, disjunction)?.is_some())
    }

    /// What each item of `select` returns, a column `read` answers or a
    /// list of `lists` it names, each list returned once. `read` answers the
    /// column an item names, beside whether the item is a bare name a list
    /// could hold too.
    fn returned<S>(
        &self,
        scope: &Scope<'db, DB>,
        select: &Select,
        lists: &[LabelList<'_>],
        read: impl Fn(&Expr) -> (Option<S>, bool),
    ) -> Result<Vec<Returned<S>>, HelperSetError> {
        let shape = || scope.arm_shape(select);
        let mut returned = Vec::with_capacity(select.projection.len());
        let mut listed = vec![false; lists.len()];
        for (index, item) in select.projection.iter().enumerate() {
            let (SelectItem::UnnamedExpr(item) | SelectItem::ExprWithAlias { expr: item, .. }) =
                item
            else {
                return Err(shape());
            };
            let mut naming =
                lists.iter().enumerate().filter(|(_, list)| list.named.position(item).is_some());
            let (column, ambiguous) = read(item);
            match (column, naming.next(), naming.next()) {
                (Some(column), None, None) => returned.push(Returned::Read(column)),
                // The helper declares no type for the columns an item's body
                // or a view returns.
                (None, Some((position, list)), None)
                    if !ambiguous && !listed[position] && !scope.returns_undeclared() =>
                {
                    listed[position] = true;
                    // The arms read are the helper's own, answered last.
                    let declared = self
                        .answering
                        .last()
                        .and_then(|helper| returned_type(*helper, self.database, index))
                        .ok_or_else(shape)?;
                    let labels = self.labels(scope, &list.source, &declared).ok_or_else(shape)?;
                    returned.push(Returned::Labels(labels));
                }
                _ => return Err(shape()),
            }
        }
        // A list returned nowhere only repeats the rows.
        if listed.contains(&false) {
            return Err(shape());
        }
        Ok(returned)
    }

    /// The arm `select` reads as where it returns what the request carries,
    /// every element of a set as `SELECT <elements>` or every row of a set of
    /// rows as `SELECT <fields> FROM jsonb_to_recordset(...) ...`, read as a
    /// comparison reads them, the helper returning `arity` columns. `None`
    /// where it reads anything else.
    fn setting_arm(
        &self,
        scope: &Scope<'db, DB>,
        select: &Select,
        arity: usize,
    ) -> Result<Option<SettingArm<'db>>, HelperSetError> {
        let shape = || scope.arm_shape(select);
        if let Some(rows) = self.selected_rows(scope, select)? {
            // An item's body returns columns whose types the helper does not
            // declare.
            if scope.returns_undeclared() || rows.fields.len() != arity {
                return Err(shape());
            }
            let mut fields = Vec::with_capacity(arity);
            for (index, field) in rows.fields.iter().enumerate() {
                let field = &rows.declared[*field];
                self.require_returned(scope, select, index, rows.setting, &field.data_type)?;
                fields.push(field);
            }
            return Ok(Some(SettingArm {
                setting: rows.setting,
                returned: SettingRows::RowSet { fields },
                raises_when_unset: rows.read.raises_when_unset,
                excludes_unset: excludes_unset(&rows.read, None),
            }));
        }
        let ([SelectItem::UnnamedExpr(selected)], [], None, true) = (
            select.projection.as_slice(),
            select.from.as_slice(),
            &select.selection,
            plain_select(select),
        ) else {
            return Ok(None);
        };
        let Some(set) = self.elements(scope, selected)? else { return Ok(None) };
        if scope.returns_undeclared() || arity != 1 {
            return Err(shape());
        }
        let (setting, _) = self.declared_setting(scope, &set.read.name)?;
        let (_, element, packing) =
            self.declared_set(scope, setting, &set.read, &set.packing, set.cast)?;
        // Elements left uncast are text.
        if !set.is_cast() && !self.is_read_type(scope, element, None) {
            return Err(HelperSetError::SettingCast {
                subject: scope.subject.clone(),
                setting: setting.name().to_string(),
                cast: DataType::Text.to_string(),
            });
        }
        self.require_returned(scope, select, 0, setting, element)?;
        Ok(Some(SettingArm {
            setting,
            returned: SettingRows::Set { element, packing },
            raises_when_unset: set.read.raises_when_unset,
            excludes_unset: excludes_unset(&set.read, Some(packing)),
        }))
    }

    /// Refuses the answer where the helper `scope` reads declares the column
    /// it returns at `index` in a type other than `declared`, the type the
    /// deployment declares what the arm `select` returns there of `setting`
    /// in, which PostgreSQL would convert each value to.
    fn require_returned(
        &self,
        scope: &Scope<'db, DB>,
        select: &Select,
        index: usize,
        setting: &SessionSetting,
        declared: &DataType,
    ) -> Result<(), HelperSetError> {
        let returned = scope
            .function
            .and_then(|function| returned_type(function, self.database, index))
            .ok_or_else(|| scope.arm_shape(select))?;
        if self.is_declared_type(scope, &returned, declared) {
            return Ok(());
        }
        Err(HelperSetError::SettingCast {
            subject: scope.subject.clone(),
            setting: setting.name().to_string(),
            cast: returned.to_string(),
        })
    }

    /// The list of labels `relation` writes, `unnest(enum_range(NULL::<type>))`
    /// with PostgreSQL's own functions or `(VALUES (<label>), ...)` under an
    /// alias, one column per row, `None` where it writes no such list.
    fn label_list<'q>(
        &self,
        scope: &Scope<'db, DB>,
        relation: &'q TableFactor,
    ) -> Option<LabelList<'q>> {
        match relation {
            TableFactor::UNNEST {
                alias,
                array_exprs,
                with_offset: false,
                with_offset_alias: None,
                with_ordinality: false,
            } => {
                let [Expr::Function(range)] = array_exprs.as_slice() else { return None };
                let unnest_name = ObjectName::from(vec![Ident::new("unnest")]);
                if !self.reaches_catalog(scope, &unnest_name, "unnest", 1) {
                    return None;
                }
                let [FunctionArg::Unnamed(FunctionArgExpr::Expr(null))] =
                    self.catalog_arguments(scope, range, "enum_range")?.args.as_slice()
                else {
                    return None;
                };
                let Expr::Cast {
                    kind: CastKind::Cast | CastKind::DoubleColon,
                    expr,
                    data_type,
                    format: None,
                } = unnest(null)
                else {
                    return None;
                };
                let Expr::Value(null) = unnest(expr) else { return None };
                if !matches!(Literal::of(&null.value), Some(Literal::Null)) {
                    return None;
                }
                // A function returning one column names it after its alias.
                let column = alias.as_ref().map_or_else(
                    || Cow::Owned(Ident::new("unnest")),
                    |alias| Cow::Borrowed(&alias.name),
                );
                let named =
                    Named::aliased(alias.as_ref(), Cow::Owned(Ident::new("unnest")), vec![column])?;
                Some(LabelList { named, source: LabelSource::EnumRange(data_type) })
            }
            TableFactor::Derived { lateral: false, subquery, alias: Some(alias), sample: None } => {
                let SetExpr::Values(values) = subquery.body.as_ref() else { return None };
                if !plain_query(subquery) || values.explicit_row || values.value_keyword {
                    return None;
                }
                let mut labels = Vec::with_capacity(values.rows.len());
                for row in &values.rows {
                    let [label] = row.content.as_slice() else { return None };
                    labels.push(label);
                }
                let column = Cow::Owned(Ident::new("column1"));
                let named = Named::aliased(Some(alias), Cow::Borrowed(&alias.name), vec![column])?;
                Some(LabelList { named, source: LabelSource::Values(labels) })
            }
            _ => None,
        }
    }

    /// The labels `source` lists as values of `declared`, in the order it
    /// lists them, each once, `None` where `declared` is no enum type or the
    /// list writes anything but labels of it. `VALUES` reads as text unless
    /// one row casts its label, so one has to, and every cast has to name
    /// the declared type.
    fn labels(
        &self,
        scope: &Scope<'db, DB>,
        source: &LabelSource<'_>,
        declared: &DataType,
    ) -> Option<Vec<Value>> {
        let declared_labels = self.enum_labels(declared)?;
        let listed = match source {
            LabelSource::EnumRange(cast) => {
                if !self.is_declared_type(scope, cast, declared) {
                    return None;
                }
                declared_labels.clone()
            }
            LabelSource::Values(rows) => {
                let mut cast_once = false;
                let mut listed = Vec::with_capacity(rows.len());
                for row in rows {
                    let literal = match unnest(row) {
                        Expr::Cast {
                            kind: CastKind::Cast | CastKind::DoubleColon,
                            expr,
                            data_type,
                            format: None,
                        } => {
                            if !self.is_declared_type(scope, data_type, declared) {
                                return None;
                            }
                            cast_once = true;
                            unnest(expr)
                        }
                        literal => literal,
                    };
                    let Expr::Value(literal) = literal else { return None };
                    let Value::SingleQuotedString(label) = &literal.value else { return None };
                    listed.push(label.as_str());
                }
                if !cast_once {
                    return None;
                }
                listed
            }
        };
        let mut labels: Vec<&str> = Vec::with_capacity(listed.len());
        for label in listed {
            // PostgreSQL refuses a label the type does not declare.
            if !declared_labels.contains(&label) {
                return None;
            }
            if !labels.contains(&label) {
                labels.push(label);
            }
        }
        Some(labels.into_iter().map(|label| Value::SingleQuotedString(label.to_string())).collect())
    }

    /// The labels of the enum type `declared` names, in the order it declares
    /// them, an unqualified name naming one in `public`.
    fn enum_labels(&self, declared: &DataType) -> Option<Vec<&'db str>> {
        // PostgreSQL refuses a modifier on an enum type.
        let DataType::Custom(name, _) = declared else { return None };
        let (schema, name) = object_name_identifiers(name).ok()?;
        let schema = schema.map_or(("public", false), |schema| {
            (schema.value.as_str(), schema.quote_style.is_some())
        });
        let user_type = self.database.user_defined_types().find(|user_type| {
            identifiers_match(
                user_type.name(),
                user_type.name_is_quoted(),
                &name.value,
                name.quote_style.is_some(),
            ) && identifiers_match(
                user_type.schema().unwrap_or("public"),
                user_type.schema_is_quoted(),
                schema.0,
                schema.1,
            )
        })?;
        let enumeration = user_type.enumeration()?;
        (enumeration.kind() == EnumerationKind::Enum)
            .then(|| enumeration.into_members().map(EnumerationMember::label).collect())
    }

    /// The column `compared` names where its comparison with a helper's set
    /// caps an arm returning `returned`, `None` where it names the arm's
    /// grantee or parent. It caps where the column is the arm's table's
    /// primary key, which the arm returns and which references no other
    /// table through a single-column foreign key.
    fn capping_key(
        &self,
        table: &ArmTable<'_, 'db, DB>,
        returned: &[Returned<&'db DB::Column>],
        compared: &Expr,
    ) -> Result<Option<&'db DB::Column>, LookupError> {
        let database = self.database;
        let Some(column) = table.column(compared) else { return Ok(None) };
        let is_returned = returned.iter().any(
            |returned| matches!(returned, Returned::Read(read) if core::ptr::eq(*read, column)),
        );
        let is_primary = table
            .table
            .primary_key_column(database)?
            .is_some_and(|primary| core::ptr::eq(primary, column));
        let caps = is_returned
            && is_primary
            && single_column_foreign_keys(table.table, column, database)?.is_empty();
        Ok(caps.then_some(column))
    }

    /// The cap `<column> IN (SELECT <helper>(<arguments>))` or `<column> IN
    /// (SELECT * FROM <helper>(<arguments>))` writes on a column of the arm's
    /// own table.
    fn column_cap(
        &mut self,
        scope: &Scope<'db, DB>,
        select: &Select,
        rows: &[ArmTable<'_, 'db, DB>],
        column: &'db DB::Column,
        subquery: &Query,
    ) -> Result<RowCap<'db, DB, CapOperand<'db, DB>>, HelperSetError> {
        let call = set_call(subquery, 1).ok_or_else(|| scope.arm_shape(select))?;
        let Called { source, set } = self.called_set(scope, select, rows, &call, 1)?;
        Ok(RowCap { operands: vec![CapOperand::Column(column)], source, set, lift: None })
    }

    /// Reads the final query of a walk reselecting the keys it reached,
    /// `SELECT <key> FROM <table> WHERE <key> IN (SELECT <column> FROM
    /// <walk>) [AND <conditions>]`, its conditions read as those of a grant
    /// arm returning the key, one arm per grantee they name and none where
    /// they keep no row. The walk has to reach keys of the table alone,
    /// which it does where every arm and the walk return them, so the
    /// reselection keeps every one of them the conditions keep.
    fn reselection(
        &mut self,
        scope: &Scope<'db, DB>,
        walk: &Walk<'_>,
        select: &Select,
        covered_table: Option<&'db DB::Table>,
    ) -> Result<Vec<GrantArm<'db, DB>>, HelperSetError> {
        let database = self.database;
        let shape = || scope.arm_shape(select);
        let ([item], [from], Some(selection)) =
            (select.projection.as_slice(), select.from.as_slice(), &select.selection)
        else {
            return Err(shape());
        };
        if !plain_select(select) {
            return Err(shape());
        }
        let table = self.arm_table(scope, &from.relation, from.joins.is_empty(), shape)?;
        let (SelectItem::UnnamedExpr(returned) | SelectItem::ExprWithAlias { expr: returned, .. }) =
            item
        else {
            return Err(shape());
        };
        let Some(key) = table.table.primary_key_column(database)? else { return Err(shape()) };
        let is_key = |expression: &Expr| {
            table.column(expression).is_some_and(|column| core::ptr::eq(column, key))
        };
        if !is_key(returned) {
            return Err(shape());
        }
        let mut conjuncts = Vec::new();
        conjunction(selection, &mut conjuncts);
        let Some(reached) = conjuncts.iter().copied().find(|conjunct| {
            matches!(conjunct, Expr::In { expr, target: InTarget::Subquery(subquery), negated: false, .. }
                if reads_walk(subquery, walk) && is_key(expr))
        }) else {
            return Err(shape());
        };
        if !covered_table.is_some_and(|covered| core::ptr::eq(covered, table.table)) {
            return Err(HelperSetError::UncoveredReselection {
                subject: scope.subject.clone(),
                table: table_identity(table.table),
            });
        }
        // The walk's column the subquery returns is no column of the table.
        self.require_select(scope, table.table, || {
            let mut read = vec![key];
            for conjunct in conjuncts.iter().filter(|conjunct| !core::ptr::eq(**conjunct, reached))
            {
                read.extend(table.columns_read(*conjunct));
            }
            read
        })?;
        let rows = [table];
        let returned = [Returned::Read(key)];
        let keyed = (Some(rows[0].table), None);
        self.grant_arm(scope, select, &rows, &returned, keyed, Some(reached))
    }

    /// Reads the recursive term of a walk, one arm per edge it follows.
    ///
    /// The term joins the walk to one edge, walking down as
    /// `SELECT <children> FROM <table> JOIN <walk> ON <parents> =
    /// <walk>.<columns>` and up as `SELECT <parents> FROM <table> JOIN
    /// <walk> ON <children> = <walk>.<columns>`, each comparing a column of
    /// the table with the walk's column at its position, the join either
    /// way round and the conditions beside the comparisons in `ON` and in
    /// `WHERE` set on the edge, or reads a `UNION` of edges from a `LATERAL`
    /// subquery after the walk, each `SELECT <added> FROM <table> WHERE
    /// <compared> = <walk>.<columns> [AND <conditions>]`. PostgreSQL refuses
    /// the walk's name twice in the term and in a subquery of it, so a step
    /// over several edges compares each with the walk's columns from inside
    /// a `LATERAL` subquery.
    fn walk_arms(
        &mut self,
        scope: &Scope<'db, DB>,
        walk: &Walk<'_>,
    ) -> Result<Vec<ReadArm<'db, DB>>, HelperSetError> {
        let term = walk.term;
        let shape = || scope.arm_shape(term);
        let returned = projected_expressions(term)
            .filter(|returned| returned.len() == walk.columns.len())
            .ok_or_else(shape)?;
        let returned = returned.as_slice();
        if !plain_select(term) {
            return Err(shape());
        }
        match (term.from.as_slice(), &term.selection) {
            ([from], selection) => {
                let [join] = from.joins.as_slice() else { return Err(shape()) };
                if join.global {
                    return Err(shape());
                }
                match (&join.join_operator, selection) {
                    (
                        JoinOperator::Join(JoinConstraint::On(on))
                        | JoinOperator::Inner(JoinConstraint::On(on)),
                        _,
                    ) => {
                        let edge = self.joined_edge(
                            scope,
                            walk,
                            (&from.relation, &join.relation),
                            returned,
                            (on, selection.as_ref()),
                        )?;
                        Ok(vec![edge])
                    }
                    (JoinOperator::CrossJoin(JoinConstraint::None), None) => {
                        self.lateral_edges(scope, walk, &from.relation, &join.relation, returned)
                    }
                    _ => Err(shape()),
                }
            }
            ([from, step], None) if from.joins.is_empty() && step.joins.is_empty() => {
                self.lateral_edges(scope, walk, &from.relation, &step.relation, returned)
            }
            _ => Err(shape()),
        }
    }

    /// Reads the edge a term joining the walk to one table follows, the
    /// conjuncts of `ON` comparing columns of the table with the walk's
    /// columns and every other conjunct of `ON` and of `WHERE` a condition
    /// on the edge.
    fn joined_edge(
        &mut self,
        scope: &Scope<'db, DB>,
        walk: &Walk<'_>,
        (from, joined): (&TableFactor, &TableFactor),
        returned: &[&Expr],
        (on, selection): (&Expr, Option<&Expr>),
    ) -> Result<ReadArm<'db, DB>, HelperSetError> {
        let term = walk.term;
        let shape = || scope.arm_shape(term);
        let (relation, qualifier) =
            match (walk_qualifier(from, walk.name), walk_qualifier(joined, walk.name)) {
                (None, Some(qualifier)) => (from, qualifier),
                (Some(qualifier), None) => (joined, qualifier),
                _ => return Err(shape()),
            };
        let mut conditions = Vec::new();
        conjunction(on, &mut conditions);
        let compared =
            walk_comparisons(&mut conditions, qualifier, &walk.columns).ok_or_else(shape)?;
        if let Some(selection) = selection {
            conjunction(selection, &mut conditions);
        }
        // A bare name a column of the walk shares is ambiguous in the join.
        let ambiguous = |expression: &&Expr| matches!(unnest(expression), Expr::Identifier(ident) if walk.columns.iter().any(|column| same_ident(ident, column)));
        if compared.iter().chain(returned).any(ambiguous) {
            return Err(shape());
        }
        let table = self.arm_table(scope, relation, true, shape)?;
        let edge = Edge {
            returned,
            compared: &compared,
            qualifier,
            columns: &walk.columns,
            hides_walk: false,
        };
        self.edge_arm(scope, term, &table, &edge, conditions)
    }

    /// Reads the edges `FROM <walk> CROSS JOIN LATERAL (<edges>) <step>`
    /// follows, the term returning the step's columns in order.
    fn lateral_edges(
        &mut self,
        scope: &Scope<'db, DB>,
        walk: &Walk<'_>,
        walked: &TableFactor,
        step: &TableFactor,
        returned: &[&Expr],
    ) -> Result<Vec<ReadArm<'db, DB>>, HelperSetError> {
        let shape = || scope.arm_shape(walk.term);
        let (
            Some(qualifier),
            TableFactor::Derived { lateral: true, subquery, alias: Some(alias), sample: None },
        ) = (walk_qualifier(walked, walk.name), step)
        else {
            return Err(shape());
        };
        if alias.at.is_some() || same_ident(&alias.name, qualifier) {
            return Err(shape());
        }
        let mut edges = Vec::new();
        union_arms(subquery, &mut edges).map_err(|edge| scope.arm_shape(&edge))?;
        let columns = walk_columns(&alias.columns, edges.first().copied()).ok_or_else(shape)?;
        // A bare name a column of the walk shares is ambiguous beside the walk.
        let named = |(returned, column): (&&Expr, &&Ident)| {
            let bare = !walk.columns.iter().any(|walked| same_ident(column, walked));
            names_column(returned, &alias.name, column, bare)
        };
        if returned.len() != columns.len() || !returned.iter().zip(&columns).all(named) {
            return Err(shape());
        }
        edges
            .into_iter()
            .map(|edge| self.lateral_edge(scope, edge, qualifier, &walk.columns))
            .collect()
    }

    /// Reads one edge of a `LATERAL` step, `SELECT <added> FROM <table> WHERE
    /// <compared> = <walk>.<columns>`, each column compared either way round
    /// or the columns together as a row, every other conjunct of `WHERE` a
    /// condition on the edge, where `qualifier` names the walk.
    fn lateral_edge(
        &mut self,
        scope: &Scope<'db, DB>,
        select: &Select,
        qualifier: &Ident,
        columns: &[&Ident],
    ) -> Result<ReadArm<'db, DB>, HelperSetError> {
        let shape = || scope.arm_shape(select);
        let ([from], Some(selection)) = (select.from.as_slice(), &select.selection) else {
            return Err(shape());
        };
        let returned = projected_expressions(select)
            .filter(|returned| returned.len() == columns.len())
            .ok_or_else(shape)?;
        if !plain_select(select) {
            return Err(shape());
        }
        let table = self.arm_table(scope, &from.relation, from.joins.is_empty(), shape)?;
        // A table named like the walk hides it from the subquery.
        if same_ident(&table.qualifier, qualifier) {
            return Err(shape());
        }
        let mut conditions = Vec::new();
        conjunction(selection, &mut conditions);
        let compared = walk_comparisons(&mut conditions, qualifier, columns).ok_or_else(shape)?;
        let edge =
            Edge { returned: &returned, compared: &compared, qualifier, columns, hides_walk: true };
        self.edge_arm(scope, select, &table, &edge, conditions)
    }

    /// Reads `edge` of `table` keeping the edges `conditions` keep, and
    /// checks the owner reads the columns it names. The tree it walks is
    /// beside no walk where the conditions keep no edge.
    fn edge_arm(
        &mut self,
        scope: &Scope<'db, DB>,
        select: &Select,
        table: &ArmTable<'_, 'db, DB>,
        edge: &Edge<'_>,
        conditions: Vec<&Expr>,
    ) -> Result<ReadArm<'db, DB>, HelperSetError> {
        let shape = || scope.arm_shape(select);
        let columns = |expressions: &[&Expr]| -> Option<Vec<&'db DB::Column>> {
            expressions.iter().map(|expression| table.column(expression)).collect()
        };
        let (Some(returned), Some(compared)) = (columns(edge.returned), columns(edge.compared))
        else {
            return Err(shape());
        };
        let Some(walk) = self.edge(table.table, returned, compared)? else {
            return Err(shape());
        };
        let hiding = edge.hides_walk.then_some(table);
        if let Some(condition) = conditions
            .iter()
            .find(|condition| reads_walk_row(condition, edge.qualifier, edge.columns, hiding))
        {
            return Err(scope.irreducible(condition));
        }
        if let Some(condition) = conditions.first() {
            self.require_read(scope, condition, ArmCondition::EdgeCondition)?;
        }
        self.require_select(scope, table.table, || {
            let mut read: Vec<_> = walk.child.iter().chain(&walk.parent).copied().collect();
            for condition in &conditions {
                read.extend(table.columns_read(*condition));
            }
            read
        })?;
        let tree = (walk.tree, walk.key.clone());
        let walk = self.row_conditions(scope, select, table, conditions)?.map(|row| {
            HelperArm::Walk(WalkArm {
                restrictions: row.restrictions,
                time_bounds: row.time_bounds,
                exclusions: row.exclusions,
                caps: row.caps,
                request_conditions: row.request_conditions,
                table_tests: row.table_tests,
                ..walk
            })
        });
        Ok((Some(tree), walk.into_iter().collect()))
    }

    /// The walk adding `returned` of each row of `table` whose `compared` the
    /// set holds, column by column, `None` where the two lists of columns
    /// draw no edge of a tree.
    ///
    /// The walk goes as [`orientation`](Self::orientation) reads it. The tree
    /// is the one table whose primary key both lists hold, each column at the
    /// position of the key's column the walk compares it with, through
    /// foreign keys checking every row, the child holding it as that key
    /// itself where the table is the tree. A key into a table only one of the
    /// two lists references constrains the edge without changing the rows it
    /// joins.
    fn edge(
        &self,
        table: &'db DB::Table,
        returned: Vec<&'db DB::Column>,
        compared: Vec<&'db DB::Column>,
    ) -> Result<Option<WalkArm<'db, DB>>, LookupError> {
        if same_columns(&returned, &compared) {
            return Ok(None);
        }
        let database = self.database;
        let direction = self.orientation(table, &returned, &compared)?;
        let (child, parent) = match direction {
            WalkDirection::Down => (returned, compared),
            WalkDirection::Up => (compared, returned),
        };
        let mut drawn: Option<DrawnKey<'db, DB>> = None;
        for foreign_key in table.foreign_keys(database)? {
            let Some((tree, key)) = primary_reference(foreign_key, &parent, database)? else {
                continue;
            };
            if drawn.as_ref().is_some_and(|(drawn, _, _)| core::ptr::eq(*drawn, tree))
                || !checks_rows_holding(foreign_key, &parent, CheckedRows::Stored, database)?
            {
                continue;
            }
            let names_tree = if core::ptr::eq(tree, table) {
                same_columns(&child, &key)
            } else {
                self.naming_key(table, &child, tree, &key)?.is_some()
            };
            if !names_tree {
                continue;
            }
            if drawn.is_some() {
                return Ok(None);
            }
            drawn = Some((tree, key, foreign_key));
        }
        let Some((tree, key, foreign_key)) = drawn else {
            return Ok(None);
        };
        Ok(Some(WalkArm {
            table,
            tree,
            start: tree,
            added_row: None,
            key,
            child,
            parent,
            foreign_key,
            direction,
            restrictions: Vec::new(),
            time_bounds: Vec::new(),
            exclusions: Vec::new(),
            caps: Vec::new(),
            request_conditions: Vec::new(),
            table_tests: Vec::new(),
        }))
    }

    /// Whether `columns` are the primary key of `table`, each of its columns
    /// once in any order.
    fn is_primary_key(
        &self,
        table: &'db DB::Table,
        columns: &[&'db DB::Column],
    ) -> Result<bool, LookupError> {
        let mut primary = 0;
        let covered = table.primary_key_columns(self.database)?.all(|key| {
            primary += 1;
            columns.iter().any(|column| core::ptr::eq(key, *column))
        });
        Ok(covered && primary > 0 && primary == columns.len())
    }

    /// Which way a walk adding `returned` of each row of `table` whose
    /// `compared` it holds goes. The child is the table's primary key where
    /// one of the two is, else the one a unique key covers alone, and
    /// `returned` where neither or both are, the walk then going down.
    fn orientation(
        &self,
        table: &'db DB::Table,
        returned: &[&'db DB::Column],
        compared: &[&'db DB::Column],
    ) -> Result<WalkDirection, LookupError> {
        let database = self.database;
        let up = !self.is_primary_key(table, returned)?
            && (self.is_primary_key(table, compared)?
                || (!holds_key(table, returned, database)?
                    && holds_key(table, compared, database)?));
        Ok(if up { WalkDirection::Up } else { WalkDirection::Down })
    }

    /// The first foreign key of `table` through which `columns` hold `key`,
    /// the primary key of `tree`, column by column, checking every row whose
    /// columns are not `NULL`.
    fn naming_key(
        &self,
        table: &'db DB::Table,
        columns: &[&'db DB::Column],
        tree: &'db DB::Table,
        key: &[&'db DB::Column],
    ) -> Result<Option<&'db DB::ForeignKey>, LookupError> {
        let database = self.database;
        for foreign_key in table.foreign_keys(database)? {
            if primary_reference(foreign_key, columns, database)?.is_some_and(
                |(referenced, referenced_key)| {
                    core::ptr::eq(referenced, tree) && same_columns(&referenced_key, key)
                },
            ) && checks_rows_holding(foreign_key, columns, CheckedRows::Stored, database)?
            {
                return Ok(Some(foreign_key));
            }
        }
        Ok(None)
    }

    /// The table whose row `columns` of `table` name and its primary key,
    /// column by column, where every foreign key holding the columns as a
    /// table's primary key references the same table. One of those keys
    /// checks every row whose columns are not `NULL`, as
    /// [`checks_rows_holding`] reads it, so the columns name a row of the
    /// table whenever they all hold a value.
    fn tree_reference(
        &self,
        table: &'db DB::Table,
        columns: &[&'db DB::Column],
    ) -> Result<Option<PrimaryReference<'db, DB>>, LookupError> {
        let database = self.database;
        let mut tree: Option<&'db DB::Table> = None;
        let mut checked = None;
        for foreign_key in table.foreign_keys(database)? {
            let Some((referenced, key)) = primary_reference(foreign_key, columns, database)? else {
                continue;
            };
            if tree.is_some_and(|tree| !core::ptr::eq(tree, referenced)) {
                return Ok(None);
            }
            tree = Some(referenced);
            if checked.is_none()
                && checks_rows_holding(foreign_key, columns, CheckedRows::Stored, database)?
            {
                checked = Some((referenced, key));
            }
        }
        Ok(checked)
    }

    /// The table whose primary key `columns` of `table` hold and that key,
    /// column by column, `table` itself where `columns` are its primary key,
    /// else the table whose row they name as
    /// [`tree_reference`](Self::tree_reference) reads it, through a foreign
    /// key of any width checking every value they hold.
    fn keyed_table(
        &self,
        table: &'db DB::Table,
        columns: &[&'db DB::Column],
    ) -> Result<Option<PrimaryReference<'db, DB>>, LookupError> {
        if self.is_primary_key(table, columns)? {
            return Ok(Some((table, columns.to_vec())));
        }
        self.tree_reference(table, columns)
    }

    /// The table whose row `column` of `table` names in an arm a parent arm
    /// may return it from, `table` itself where `column` is its primary key,
    /// else the other table whose primary key the column references through
    /// its one single-column foreign key, where a unique key of `table`
    /// covers the column alone.
    fn child_table(
        &self,
        table: &'db DB::Table,
        column: &'db DB::Column,
    ) -> Result<Option<&'db DB::Table>, LookupError> {
        let database = self.database;
        if table.primary_key_column(database)?.is_some_and(|primary| core::ptr::eq(primary, column))
        {
            return Ok(Some(table));
        }
        let Some((referenced, _, _)) = self.referenced_key(table, column)? else {
            return Ok(None);
        };
        let names_child =
            !core::ptr::eq(referenced, table) && holds_key(table, &[column], database)?;
        Ok(names_child.then_some(referenced))
    }

    /// Whether comparing `compared` with a helper's set, in an arm returning
    /// `key`, a row of `child`, reads as a parent arm. It always does for the
    /// arm's own primary key, and for a row of another table where `compared`
    /// is another column with one single-column foreign key.
    fn parent_comparison(
        &self,
        table: &ArmTable<'_, 'db, DB>,
        key: &'db DB::Column,
        child: &'db DB::Table,
        compared: &Expr,
    ) -> Result<bool, LookupError> {
        let database = self.database;
        if core::ptr::eq(child, table.table) {
            return Ok(true);
        }
        let Some(column) = table.column(compared) else {
            return Ok(false);
        };
        Ok(!core::ptr::eq(column, key)
            && single_column_foreign_keys(table.table, column, database)?.len() == 1)
    }

    /// The table, its primary key and the foreign key `column` of `table`
    /// references it through, where the column's one single-column foreign
    /// key references that table's one-column primary key.
    fn referenced_key(
        &self,
        table: &'db DB::Table,
        column: &'db DB::Column,
    ) -> Result<Option<ReferencedKey<'db, DB>>, LookupError> {
        let database = self.database;
        let [foreign_key] = single_column_foreign_keys(table, column, database)?[..] else {
            return Ok(None);
        };
        let referenced = foreign_key.referenced_table(database)?;
        let (Some(primary), Some(referenced_column)) = (
            referenced.primary_key_column(database)?,
            foreign_key.referenced_columns(database)?.next(),
        ) else {
            return Ok(None);
        };
        Ok(core::ptr::eq(primary, referenced_column).then_some((referenced, primary, foreign_key)))
    }

    /// The relation `name` names where `scope` reads it, a table or a view
    /// refused where the role reading it lacks `USAGE` on its schema.
    fn relation(
        &self,
        scope: &Scope<'db, DB>,
        name: &ObjectName,
    ) -> Result<Option<Relation<'db, DB>>, HelperSetError> {
        let database = self.database;
        if scope.bound {
            return Ok(resolve_bound_relation_object_name(name, database)?);
        }
        let resolve = |path: &SearchPath<'db>| {
            resolve_relation_object_name_on_path(name, database, path, database.identifier_case())
        };
        let found = resolve(&scope.usable_path)?;
        // A relation only a schema the owner cannot use holds is not found.
        let named = if found.is_some() { found } else { resolve(&scope.path)? };
        let schema = match named {
            Some(Relation::Table(table)) => table_schema(table),
            Some(Relation::View(view)) => view_schema(view),
            _ => return Ok(found),
        };
        self.require_usage(&scope.subject, scope.role, schema)?;
        Ok(found)
    }

    /// Resolves the one table an arm reads, and checks the owner reads all
    /// of it, `shape` naming the refusal of anything else.
    fn arm_table<'q>(
        &self,
        scope: &Scope<'db, DB>,
        relation: &'q TableFactor,
        unjoined: bool,
        shape: impl Fn() -> HelperSetError,
    ) -> Result<ArmTable<'q, 'db, DB>, HelperSetError> {
        let database = self.database;
        let Some((name, alias)) = plain_table(relation).filter(|_| unjoined) else {
            return Err(shape());
        };
        // An item of the body's `WITH` hides a table of its name.
        if scope.item_named(name).is_some() {
            return Err(shape());
        }
        let Some(Relation::Table(table)) = self.relation(scope, name)? else {
            return Err(shape());
        };
        let refuse = |reason: fn(ReadSubject, String, String) -> HelperSetError| {
            reason(scope.subject.clone(), scope.role_identity(), table_identity(table))
        };
        // `Lookup` is not met for a table the database resolved itself, and
        // every other answer leaves the owner bound by some policy.
        if !matches!(
            table.row_security(RowStatement::Select, scope.role, database),
            Ok(RowSecurity::Exempt(_))
        ) {
            return Err(refuse(|subject, role, table| {
                HelperSetError::NotExempt { subject, role, table }
            }));
        }
        let qualifier = match alias {
            Some(alias) => Cow::Borrowed(alias),
            None => Cow::Owned(Ident::new(table.table_name())),
        };
        let columns = table.columns(database)?.collect();
        Ok(ArmTable { table, qualifier, columns, case: database.identifier_case() })
    }

    /// The conjuncts of `select` read as a parent arm returning `key`, a row
    /// of `child`: its one comparison of a column with a helper's set the arm
    /// reads as a parent comparison, beside every other conjunct. `None`
    /// where it writes no such comparison or another one comparing a set, or
    /// names a grantee by a value of the request, which makes it a grant arm.
    fn parent_conjuncts<'q>(
        &self,
        scope: &Scope<'db, DB>,
        table: &ArmTable<'_, 'db, DB>,
        (key, child): (&'db DB::Column, &'db DB::Table),
        returned: &[Returned<&'db DB::Column>],
        select: &'q Select,
    ) -> Result<Option<ParentConjuncts<'q>>, HelperSetError> {
        let Some(selection) = &select.selection else { return Ok(None) };
        let mut conjuncts = Vec::new();
        conjunction(selection, &mut conjuncts);
        let mut membership = None;
        let mut conditions = Vec::new();
        for conjunct in conjuncts {
            if self.setting_comparison(scope, table, conjunct)?.is_some()
                || self.request_list(scope, table, conjunct)?.is_some()
            {
                return Ok(None);
            } else if cap_shape(conjunct).is_some() {
                conditions.push(conjunct);
            } else if let Expr::In {
                expr,
                target: InTarget::Subquery(called),
                negated: false,
                ..
            } = conjunct
            {
                if membership.is_some()
                    || self.set_elements(scope, called)?.is_some()
                    || !self.parent_comparison(table, key, child, expr)?
                    || self.capping_key(table, returned, expr)?.is_some()
                {
                    return Ok(None);
                }
                membership = Some((expr.as_ref(), called.as_ref()));
            } else {
                conditions.push(conjunct);
            }
        }
        Ok(membership.map(|(compared, called)| (compared, called, conditions)))
    }

    /// Reads `<column> IN (<set call>)` (see [`set_call`]) in an arm
    /// returning `key`, which names a row of `child_table`, keeping the rows
    /// `conditions` keep, none where they keep no row.
    fn parent_arm(
        &mut self,
        scope: &Scope<'db, DB>,
        select: &Select,
        table: &ArmTable<'_, 'db, DB>,
        (key, child_table): (&'db DB::Column, &'db DB::Table),
        (compared, subquery): (&Expr, &Query),
        conditions: Vec<&Expr>,
    ) -> Result<Vec<HelperArm<'db, DB>>, HelperSetError> {
        let database = self.database;
        let shape = || scope.arm_shape(select);
        let Some(column) = table.column(compared) else {
            return Err(shape());
        };
        let foreign_key = match single_column_foreign_keys(table.table, column, database)?[..] {
            [foreign_key] => Some(foreign_key),
            // Without a foreign key the set names the parent, and the key the
            // arm returns names no row but its own.
            [] if !core::ptr::eq(column, key) => None,
            _ => return Err(shape()),
        };
        if let Some(condition) = conditions.first() {
            self.require_read(scope, condition, ArmCondition::ParentCondition)?;
        }
        let call = set_call(subquery, 1).ok_or_else(shape)?;
        let Called { source, set } =
            self.called_set(scope, select, core::slice::from_ref(table), &call, 1)?;
        let parent_table = match foreign_key {
            Some(foreign_key) => foreign_key.referenced_table(database)?,
            None => {
                set.covered_table().ok_or_else(|| {
                    HelperSetError::UncoveredParent {
                        subject: scope.subject.clone(),
                        column: quote_identifier(&column.stored_column_name()),
                        called: source_identity(&source),
                    }
                })?
            }
        };
        let Some(row) = self.row_conditions(scope, select, table, conditions)? else {
            return Ok(Vec::new());
        };
        Ok(vec![HelperArm::Parent(ParentArm {
            table: table.table,
            key,
            child_table,
            column,
            foreign_key,
            parent_table,
            source,
            set,
            restrictions: row.restrictions,
            time_bounds: row.time_bounds,
            exclusions: row.exclusions,
            caps: row.caps,
            request_conditions: row.request_conditions,
            table_tests: row.table_tests,
        })])
    }

    /// Reads `<column> IN (<set call>)` (see [`set_call`]) in a grant arm,
    /// the column holding a grantee of the helper's set.
    fn grantee_set(
        &mut self,
        scope: &Scope<'db, DB>,
        select: &Select,
        table: &ArmTable<'_, 'db, DB>,
        compared: &Expr,
        subquery: &Query,
    ) -> Result<GranteeSet<'db, DB>, HelperSetError> {
        let database = self.database;
        let shape = || scope.arm_shape(select);
        let Some(column) = table.column(compared) else {
            return Err(shape());
        };
        let foreign_key = match single_column_foreign_keys(table.table, column, database)?[..] {
            [] => None,
            [foreign_key] => Some(foreign_key),
            _ => return Err(shape()),
        };
        let call = set_call(subquery, 1).ok_or_else(shape)?;
        let Called { source, set } =
            self.called_set(scope, select, core::slice::from_ref(table), &call, 1)?;
        Ok(GranteeSet { column, foreign_key, source, set })
    }

    /// The set `call` reads, returning `arity` columns, with what it holds,
    /// the item of the body's `WITH` or the view a relation names, or the
    /// helper a call reaches with the arguments it passes, each a parameter
    /// substituted,
    /// the role [`Self::selected_role`] reads, directly or through an
    /// accessor returning it unchanged, or a literal [`helper_argument`]
    /// reads on the body's path. `rows` holds the tables whose columns the
    /// call may name.
    fn called_set(
        &mut self,
        scope: &Scope<'db, DB>,
        select: &Select,
        rows: &[ArmTable<'_, 'db, DB>],
        call: &Call<'_>,
        arity: usize,
    ) -> Result<Called<'db, DB>, HelperSetError> {
        let database = self.database;
        let shape = || scope.arm_shape(select);
        let Some(written_arguments) = call.arguments else {
            let (Some(items), Some(position)) = (&scope.items, scope.item_named(call.name)) else {
                let view = self.view_named(scope, call.name)?.ok_or_else(shape)?;
                return self.viewed(scope, view, arity)?.ok_or_else(shape);
            };
            let item = &items.with.cte_tables[position];
            let columns = item_columns(&items.with, position).ok_or_else(shape)?;
            if columns.len() != arity {
                return Err(shape());
            }
            let set = self.item_answer(scope, items, position)?;
            let item = BodyItem {
                helper: HelperCall { function: items.helper, arguments: items.arguments.to_vec() },
                name: item.alias.name.value.clone(),
                name_is_quoted: item.alias.name.quote_style.is_some(),
                columns: columns.into_iter().map(|column| column.value.clone()).collect(),
            };
            return Ok(Called { source: SetSource::Item(item), set });
        };
        let Some(callee) = self.called(scope, call.name, written_arguments.len())? else {
            return Err(HelperSetError::UnresolvedCall {
                subject: scope.subject.clone(),
                call: call.name.to_string(),
            });
        };
        // A helper returning neither `SETOF` nor `TABLE` is refused as it is
        // answered below.
        if returned_arity(callee, database).is_some_and(|returned| returned != arity) {
            return Err(shape());
        }
        let mut arguments = Vec::with_capacity(written_arguments.len());
        for (position, written) in written_arguments.iter().enumerate() {
            let argument = self.bound_argument(scope, rows, callee, position, written)?;
            arguments.push(argument.ok_or_else(shape)?);
        }
        let set = self.shared_answer(callee, &arguments)?;
        Ok(Called { source: SetSource::Helper(HelperCall { function: callee, arguments }), set })
    }

    /// The role a request selected with `SET ROLE`, which `argument`, a
    /// `current_setting('role')` or an accessor returning it, reads.
    /// PostgreSQL keeps the setting as the request set it on entering a
    /// `SECURITY DEFINER` function, so it is the acting role at every depth.
    fn selected_role(
        &self,
        scope: &Scope<'db, DB>,
        argument: &Expr,
    ) -> Result<Value, HelperSetError> {
        match self.acting_role {
            None => {
                Err(HelperSetError::NoActingRole {
                    subject: scope.subject.clone(),
                    argument: argument.to_string(),
                })
            }
            // A request acting as its login role may never run `SET ROLE`,
            // and then reads `none` where one that ran it reads the name.
            Some(role) if role == self.deployment.login_role() => {
                Err(HelperSetError::ActingAsLoginRole {
                    subject: scope.subject.clone(),
                    argument: argument.to_string(),
                    role: quote_identifier(role),
                })
            }
            Some(role) => Ok(Value::SingleQuotedString(role.to_string())),
        }
    }

    /// The value a call of `callee` passes as its argument at `position`,
    /// written as `written`: a parameter substituted, the role
    /// [`Self::selected_role`] reads, directly or through an accessor
    /// returning it unchanged, or a literal [`helper_argument`] reads on the
    /// body's path. `None` where it passes anything else, a column of one of
    /// `rows` included, which takes the name before a parameter does and
    /// passes a value of each row.
    fn bound_argument(
        &self,
        scope: &Scope<'db, DB>,
        rows: &[ArmTable<'_, 'db, DB>],
        callee: &'db DB::Function,
        position: usize,
        written: &FunctionArg,
    ) -> Result<Option<Value>, HelperSetError> {
        let FunctionArg::Unnamed(FunctionArgExpr::Expr(argument)) = written else {
            return Ok(None);
        };
        if rows.iter().any(|row| row.column(argument).is_some()) {
            return Ok(None);
        }
        if let Some((passed, _)) = scope.parameter(argument) {
            return Ok(Some(passed.value.clone()));
        }
        if self.setting_expression(scope, argument)?.is_some_and(|read| {
            read.name.eq_ignore_ascii_case("role")
                && read.normalization.is_none()
                && !read.empty_as_null
                && !read.in_declared_type
        }) {
            return self.selected_role(scope, argument).map(Some);
        }
        Ok(callee.helper_argument(position, written, &scope.usable_path, self.database).ok())
    }

    /// What `function` returns for `arguments`, answered once and shared by
    /// every later call with the same arguments, as a `STABLE` helper returns
    /// the same rows for them.
    pub(crate) fn shared_answer(
        &mut self,
        function: &'db DB::Function,
        arguments: &[Value],
    ) -> Result<Arc<HelperSet<'db, DB>>, HelperSetError> {
        let key = core::ptr::from_ref(function).addr();
        if let Some((_, set)) = self
            .answered
            .get(&key)
            .and_then(|answered| answered.iter().find(|(passed, _)| passed == arguments))
        {
            return Ok(Arc::clone(set));
        }
        let set = Arc::new(self.answer(function, arguments)?);
        self.answered.entry(key).or_default().push((arguments.to_vec(), Arc::clone(&set)));
        Ok(set)
    }

    /// The one function a call written as `written` reaches under the path
    /// the body runs with, which the owner may execute, `None` where it
    /// reaches none or several.
    fn called(
        &self,
        scope: &Scope<'db, DB>,
        written: &ObjectName,
        arguments: usize,
    ) -> Result<Option<&'db DB::Function>, HelperSetError> {
        let database = self.database;
        let name = object_name_last_part(written).map_or("", |(name, _)| name);
        let reached = |path: &SearchPath<'db>| {
            let path = || path.iter().map(|(schema, quoted)| (schema.as_ref(), *quoted));
            let mut reached = database.functions_named(name).filter(move |function| {
                call_reaches(*function, written, arguments, path, database.identifier_case())
            });
            match (reached.next(), reached.next()) {
                (Some(callee), None) => Some(callee),
                _ => None,
            }
        };

        let Some(callee) = reached(&scope.usable_path) else {
            // A function only a schema the owner cannot use holds is not found.
            if let Some(hidden) = reached(&scope.path) {
                self.require_usage(
                    &scope.subject,
                    scope.executor,
                    function_schema(&hidden.target_name()),
                )?;
            }
            return Ok(None);
        };
        if scope.bound {
            self.require_execute(&scope.subject, scope.executor, callee)?;
        } else {
            self.require_callable(&scope.subject, scope.executor, callee)?;
        }
        Ok(Some(callee))
    }

    /// Refuses the answer where `role`, running what `subject` names, lacks
    /// `USAGE` on the schema of `callee` or `EXECUTE` on it.
    fn require_callable(
        &self,
        subject: &ReadSubject,
        role: &'db DB::Role,
        callee: &'db DB::Function,
    ) -> Result<(), HelperSetError> {
        self.require_usage(subject, role, function_schema(&callee.target_name()))?;
        self.require_execute(subject, role, callee)
    }

    /// Refuses the answer where `role`, running what `subject` names, lacks
    /// `EXECUTE` on `callee`.
    fn require_execute(
        &self,
        subject: &ReadSubject,
        role: &'db DB::Role,
        callee: &'db DB::Function,
    ) -> Result<(), HelperSetError> {
        if !role.is_superuser() && !callee.can_execute(role, self.database)? {
            return Err(HelperSetError::MissingExecute {
                subject: subject.clone(),
                role: quote_identifier(&role.stored_name()),
                called: function_identity(callee),
            });
        }
        Ok(())
    }

    /// Refuses the answer where a function the body of `function` may call
    /// is one `runner`, running what `running` names, may not call, as
    /// [`Self::require_callable`] tells, following the body of each such
    /// function in turn as the role it runs as. `followed` holds the bodies
    /// already followed, each with the role it ran as.
    fn require_reached_callable(
        &self,
        function: &'db DB::Function,
        (running, runner): (&ReadSubject, &'db DB::Role),
        followed: &mut Vec<(*const DB::Function, *const DB::Role)>,
    ) -> Result<(), HelperSetError> {
        let followed_now = (core::ptr::from_ref(function), core::ptr::from_ref(runner));
        if followed.contains(&followed_now) {
            return Ok(());
        }
        followed.push(followed_now);
        for reached in function.referenced_functions(self.database)? {
            self.require_callable(running, runner, reached)?;
            if reached.origin(self.database) == CatalogOrigin::Builtin {
                continue;
            }
            if reached.security_mode() == FunctionSecurity::Definer {
                let name = function_identity(reached);
                let owner = self.owner(reached, &name)?;
                self.require_reached_callable(
                    reached,
                    (&ReadSubject::Helper(name), owner),
                    followed,
                )?;
            } else {
                self.require_reached_callable(reached, (running, runner), followed)?;
            }
        }
        Ok(())
    }

    /// Refuses the answer where a function the body of `helper`, called in
    /// `scope`, may reach is one the role running that body may not call,
    /// as [`Self::require_reached_callable`] tells. PostgreSQL checks
    /// `EXECUTE` on every function an expression calls as it starts running
    /// it, whichever branch the values take.
    fn require_helper_reached_callable(
        &self,
        scope: &Scope<'db, DB>,
        helper: &'db DB::Function,
    ) -> Result<(), HelperSetError> {
        if helper.security_mode() != FunctionSecurity::Definer {
            return self.require_reached_callable(
                helper,
                (&scope.subject, scope.executor),
                &mut Vec::new(),
            );
        }
        let name = function_identity(helper);
        let owner = self.owner(helper, &name)?;
        let subject = ReadSubject::Helper(name);
        self.require_reached_callable(helper, (&subject, owner), &mut Vec::new())
    }

    /// The role that owns `function`, which `name` names.
    fn owner(
        &self,
        function: &'db DB::Function,
        name: &str,
    ) -> Result<&'db DB::Role, HelperSetError> {
        let database = self.database;
        let Some(owner) = function.owner(database)? else {
            return Err(HelperSetError::UnsettledOwner { function: name.to_string() });
        };
        database.role(owner).ok_or_else(|| {
            HelperSetError::UndeclaredOwner {
                function: name.to_string(),
                owner: quote_identifier(owner),
            }
        })
    }

    /// The entries of `path` whose schema `owner` holds `USAGE` on, or which
    /// the database does not declare.
    fn usable_path(&self, path: &SearchPath<'db>, owner: &'db DB::Role) -> SearchPath<'db> {
        path.iter()
            .filter(|(schema, quoted)| {
                self.declared_schema(schema, *quoted)
                    .is_none_or(|schema| schema.has_usage(owner, self.database))
            })
            .cloned()
            .collect()
    }

    /// The schema `(name, quoted)` names, or `None` where the database
    /// declares none by that name, as it declares no `pg_catalog`.
    fn declared_schema(&self, name: &str, quoted: bool) -> Option<&'db DB::Schema> {
        self.database
            .schemas()
            .find(|schema| identifiers_match(schema.name(), schema.name_is_quoted(), name, quoted))
    }

    /// Refuses the answer where `role`, running what `subject` names, lacks
    /// `USAGE` on `schema`.
    fn require_usage(
        &self,
        subject: &ReadSubject,
        role: &'db DB::Role,
        (name, quoted): (&str, bool),
    ) -> Result<(), HelperSetError> {
        match self.declared_schema(name, quoted) {
            Some(schema) if !schema.has_usage(role, self.database) => {
                Err(HelperSetError::MissingUsage {
                    subject: subject.clone(),
                    role: quote_identifier(&role.stored_name()),
                    schema: quote_identifier(&schema.stored_name()),
                })
            }
            _ => Ok(()),
        }
    }

    /// Refuses the answer where the owner holds `SELECT` neither on `table`
    /// nor on every column of it `read` answers the arm reads, or, where it
    /// reads none, on some column, as PostgreSQL requires of a query naming
    /// the table alone.
    fn require_select(
        &self,
        scope: &Scope<'db, DB>,
        table: &'db DB::Table,
        read: impl FnOnce() -> Vec<&'db DB::Column>,
    ) -> Result<(), HelperSetError> {
        let held = table.privileges(scope.role, self.database)?.select;
        if held.on_table() {
            return Ok(());
        }
        let read = read();
        let holds = if read.is_empty() {
            table.columns(self.database)?.any(|column| held.on_column(column))
        } else {
            read.iter().all(|column| held.on_column(column))
        };
        if holds {
            return Ok(());
        }
        Err(HelperSetError::MissingSelect {
            subject: scope.subject.clone(),
            role: scope.role_identity(),
            table: table_identity(table),
        })
    }

    /// Reads a grant arm returning `returned`, answering one arm per grantee
    /// an `IN` list naming the request lists and none where its conditions
    /// keep no row, each as an `A`. Beside a grantee the request names, a
    /// comparison of a column with a helper's set caps the arm. An arm
    /// returning a row of `child` from a helper's set, a key of
    /// `keyed_table` where it returns one, is otherwise a parent
    /// arm where [`parent_comparison`](Self::parent_comparison) reads it as
    /// one, which takes no other condition, so such a set beside one is
    /// refused unless [`capping_key`](Self::capping_key) reads it as a cap.
    /// `rows` holds the arm's table and then each table it joins. `reached`
    /// is the conjunct of a walk's final query keeping the keys the walk
    /// reached, which is no condition of the arm.
    fn grant_arm<A: From<GrantArm<'db, DB>>>(
        &mut self,
        scope: &Scope<'db, DB>,
        select: &Select,
        rows: &[ArmTable<'_, 'db, DB>],
        returned: &[Returned<&'db DB::Column>],
        (keyed_table, child): (Option<&'db DB::Table>, Option<&'db DB::Table>),
        reached: Option<&Expr>,
    ) -> Result<Vec<A>, HelperSetError> {
        let shape = || scope.arm_shape(select);
        let table = rows.first().ok_or_else(shape)?;
        let (own, joined_rows) = self.joined_rows(scope, select, rows, reached)?;
        let ArmConjuncts {
            requested,
            gates,
            unset_settings,
            set_settings,
            request_conditions,
            table_tests,
            keeps_nothing,
            disjunctions,
            mut caps,
            memberships,
            exclusions,
            conditions,
        } = self.arm_conjuncts(scope, select, rows, returned, own)?;
        let mut grantees: Option<Vec<Grantee<'db, DB>>> = requested.map(|requested| {
            requested
                .into_iter()
                .map(|(compared, kept)| {
                    let granted_to = if compared.is_empty() {
                        GrantedTo::Anyone
                    } else {
                        GrantedTo::Request(compared)
                    };
                    (granted_to, kept)
                })
                .collect()
        });
        if grantees.is_some() {
            for (index, compared, called) in memberships {
                let column = table.column(compared).ok_or_else(shape)?;
                caps[index] = Some(self.column_cap(scope, select, rows, column, called)?);
            }
        } else if let [(_, compared, called)] = memberships[..] {
            if let (Some(child), [Returned::Read(column)]) = (child, returned)
                && self.parent_comparison(table, column, child, compared)?
            {
                return Err(shape());
            }
            let set = self.grantee_set(scope, select, table, compared, called)?;
            grantees = Some(vec![(GrantedTo::Set(set), Kept::All)]);
        } else if !memberships.is_empty() {
            return Err(shape());
        }
        let (anti_joins, kept, time_bounds) = self.grant_filter(scope, table, conditions)?;
        let kept = if keeps_nothing { Kept::Nothing } else { kept };
        let Some(joined_rows) = joined_rows else { return Ok(Vec::new()) };
        let requests =
            request_tests(gates, unset_settings, set_settings, &disjunctions).ok_or_else(shape)?;
        let Some((last_request, requests)) = requests.split_last() else {
            return Ok(Vec::new());
        };
        let mut grantees = grantees.unwrap_or_else(|| vec![(GrantedTo::Anyone, Kept::All)]);
        let caps: Arc<[RowCap<'db, DB, CapOperand<'db, DB>>]> =
            caps.into_iter().flatten().collect();
        let request_conditions: Arc<[RequestCondition<'db>]> = request_conditions.into();
        let table_tests: Arc<[TableTest<'db, DB>]> = table_tests.into();
        let anti_joins: Arc<[AntiJoin<'db, DB, &'db DB::Column>]> = anti_joins.into();
        let exclusions: Arc<[ExcludedSet<'db, DB, &'db DB::Column>]> = exclusions.into();
        let joined_rows: Arc<[JoinedRow<'db, DB, &'db DB::Column>]> = joined_rows.into();
        let grant = |(granted_to, own): Grantee<'db, DB>,
                     kept: Kept<&'db DB::Column>,
                     request: &RequestTests<'db>,
                     time_bounds: Vec<TimeBound<'db, DB>>| {
            let restrictions = kept.and(own).restrictions()?;
            Some(A::from(GrantArm {
                table: table.table,
                returned: returned.to_vec(),
                keyed_table,
                granted_to,
                gate: request.gate.clone(),
                unset_settings: Arc::clone(&request.unset_settings),
                set_settings: Arc::clone(&request.set_settings),
                request_conditions: Arc::clone(&request_conditions),
                table_tests: Arc::clone(&table_tests),
                restrictions,
                time_bounds,
                caps: Arc::clone(&caps),
                anti_joins: Arc::clone(&anti_joins),
                exclusions: Arc::clone(&exclusions),
                joined_rows: Arc::clone(&joined_rows),
            }))
        };
        // Every arm but the last takes its own copy of the conditions.
        let mut arms = Vec::with_capacity((requests.len() + 1) * grantees.len());
        for request in requests {
            for grantee in &grantees {
                arms.extend(grant(grantee.clone(), kept.clone(), request, time_bounds.clone()));
            }
        }
        let last = grantees.pop();
        for grantee in grantees {
            arms.extend(grant(grantee, kept.clone(), last_request, time_bounds.clone()));
        }
        arms.extend(last.and_then(|last| grant(last, kept, last_request, time_bounds)));
        Ok(arms)
    }

    /// Reads each of `own`, the conjuncts of a grant arm returning `returned`
    /// on its own table, as what it writes. `rows` holds the arm's table and
    /// then each table it joins.
    fn arm_conjuncts<'q>(
        &mut self,
        scope: &Scope<'db, DB>,
        select: &Select,
        rows: &[ArmTable<'_, 'db, DB>],
        returned: &[Returned<&'db DB::Column>],
        own: Vec<&'q Expr>,
    ) -> Result<ArmConjuncts<'q, 'db, DB>, HelperSetError> {
        let shape = || scope.arm_shape(select);
        let table = rows.first().ok_or_else(shape)?;
        let mut read = ArmConjuncts {
            requested: None,
            gates: Gates::default(),
            unset_settings: Vec::new(),
            set_settings: Vec::new(),
            request_conditions: Vec::new(),
            table_tests: Vec::new(),
            keeps_nothing: false,
            disjunctions: Vec::new(),
            caps: Vec::new(),
            memberships: Vec::new(),
            exclusions: Vec::new(),
            conditions: Vec::new(),
        };
        for conjunct in own {
            if let Some(cap) = self.cap(scope, select, rows, conjunct, None)? {
                read.caps.push(Some(cap));
                continue;
            }
            if let Some(exclusion) = self.exclusion(scope, select, table, conjunct)? {
                // `NOT IN` an empty set holds for every row, `NULL` too.
                if !exclusion.set.arms.is_empty() {
                    read.exclusions.push(exclusion);
                }
                continue;
            }
            let named = match self.setting_comparison(scope, table, conjunct)? {
                Some(request) => Some(vec![(vec![request], Kept::All)]),
                None => self.request_list(scope, table, conjunct)?,
            };
            if let Some(named) = named {
                read.requested = Some(match read.requested.take() {
                    None => named,
                    Some(requested) => crossed_requests(&requested, &named),
                });
            } else if let Expr::In {
                expr,
                target: InTarget::Subquery(called),
                negated: false,
                ..
            } = unnest(conjunct)
            {
                if let Some(key) = self.capping_key(table, returned, expr)? {
                    read.caps.push(Some(self.column_cap(scope, select, rows, key, called)?));
                } else {
                    read.memberships.push((read.caps.len(), expr.as_ref(), called.as_ref()));
                    read.caps.push(None);
                }
            } else if let Some(test) = self.request_test(scope, table, conjunct)? {
                self.require_test(scope, conjunct, &test)?;
                match test {
                    RequestTest::Gate(gate) => {
                        if !read.gates.add(gate) {
                            return Err(shape());
                        }
                    }
                    RequestTest::Set(set) => read.set_settings.push(set),
                    RequestTest::Unset(unset) => read.unset_settings.push(unset),
                }
            } else if let Some(tests) = self.request_disjunction(scope, table, conjunct)? {
                read.disjunctions.push(tests);
            } else if let Some(holds) = self.request_conjunct(
                scope,
                rows,
                conjunct,
                &mut read.request_conditions,
                &mut read.table_tests,
            )? {
                read.keeps_nothing |= !holds;
            } else {
                read.conditions.push(conjunct);
            }
        }
        Ok(read)
    }

    /// The exclusion `conjunct` writes on columns of the arm's `table`, if it
    /// writes one, `<column> NOT IN (SELECT <helper>(<arguments>))`,
    /// `(<columns>) NOT IN (SELECT * FROM <helper>(<arguments>))` or another
    /// spelling [`excluded_operands`] reads, refused where the reading leaves
    /// exclusions unread. Excluding the elements of a setting is no
    /// exclusion.
    fn exclusion(
        &mut self,
        scope: &Scope<'db, DB>,
        select: &Select,
        table: &ArmTable<'_, 'db, DB>,
        conjunct: &Expr,
    ) -> Result<Option<ExcludedSet<'db, DB, &'db DB::Column>>, HelperSetError> {
        let Some((compared, subquery)) = excluded_operands(conjunct) else { return Ok(None) };
        let items = match unnest(compared) {
            Expr::Tuple(items) => items.as_slice(),
            item => core::slice::from_ref(item),
        };
        let Some(columns) = items.iter().map(|item| table.column(item)).collect::<Option<Vec<_>>>()
        else {
            return Ok(None);
        };
        let Some(call) = set_call(subquery, items.len())
            .filter(|call| call.arguments.is_some() || scope.item_named(call.name).is_some())
        else {
            return Ok(None);
        };
        if self.set_elements(scope, subquery)?.is_some() || self.row_set(scope, subquery)?.is_some()
        {
            return Ok(None);
        }
        self.require_read(scope, conjunct, ArmCondition::Exclusion)?;
        let Called { source, set } =
            self.called_set(scope, select, core::slice::from_ref(table), &call, columns.len())?;
        Ok(Some(ExcludedSet { columns, source, set }))
    }

    /// Refuses `conjunct`, a condition read as `kind`, where the consumer
    /// leaves such conditions unread.
    fn require_read(
        &self,
        scope: &Scope<'db, DB>,
        conjunct: &Expr,
        kind: ArmCondition,
    ) -> Result<(), HelperSetError> {
        let reads = match kind {
            ArmCondition::Exclusion => self.reads_exclusions,
            ArmCondition::UnsetSetting => self.reads_unset_settings,
            ArmCondition::SetSetting => self.reads_set_settings,
            ArmCondition::EdgeCondition => self.reads_edge_conditions,
            ArmCondition::ParentCondition => self.reads_parent_conditions,
            ArmCondition::CalledCondition => self.reads_called_conditions,
            ArmCondition::Cap => self.reads_row_caps,
            ArmCondition::RequestCondition => self.reads_request_conditions,
            ArmCondition::TableTest => self.reads_table_tests,
            ArmCondition::WalkedTable => self.reads_walked_tables,
        };
        if reads {
            return Ok(());
        }
        Err(HelperSetError::UnreadCondition {
            subject: scope.subject.clone(),
            condition: conjunct.to_string(),
            kind,
        })
    }

    /// Splits the conditions of an arm reading `rows`, its table and then
    /// each table it joins, into the conjuncts on the arm's own table and the
    /// rows it joins, `None` in place of the rows where one of them keeps no
    /// row. The conjunct `reached` is left out.
    fn joined_rows<'q>(
        &self,
        scope: &Scope<'db, DB>,
        select: &'q Select,
        rows: &[ArmTable<'_, 'db, DB>],
        reached: Option<&Expr>,
    ) -> Result<JoinedConditions<'q, 'db, DB>, HelperSetError> {
        let shape = || scope.arm_shape(select);
        let (table, joined) = rows.split_first().ok_or_else(shape)?;
        // An inner join keeps the rows its condition and `WHERE` keep alike,
        // and a list of labels crossed with them keeps every one.
        let mut conjuncts = Vec::new();
        for join in select.from.iter().flat_map(|from| &from.joins).filter(|join| !is_cross(join)) {
            conjunction(join_condition(join).ok_or_else(shape)?, &mut conjuncts);
        }
        if let Some(selection) = &select.selection {
            conjunction(selection, &mut conjuncts);
        }
        conjuncts
            .retain(|conjunct| reached.is_none_or(|reached| !core::ptr::eq(*conjunct, reached)));
        let mut own = Vec::new();
        let mut joining: Vec<Joining<'_, 'db, DB>> =
            joined.iter().map(|_| Joining { conditions: Vec::new(), key: Vec::new() }).collect();
        for conjunct in conjuncts {
            // The subquery of an anti-join resolves names on its own table
            // first, so it is read against the arm's table alone.
            if not_exists(conjunct).is_some() {
                own.push(conjunct);
                continue;
            }
            match rows_named(rows, conjunct).ok_or_else(shape)?.as_slice() {
                [] | [0] => own.push(conjunct),
                // A cap reads the columns of every row as its operands.
                _ if cap_shape(conjunct).is_some() => own.push(conjunct),
                [row] => joining[row - 1].conditions.push(conjunct),
                _ => {
                    let (row, (host, referenced)) = Self::key_equality(table, joined, conjunct)
                        .ok_or_else(|| scope.irreducible(conjunct))?;
                    let key = &mut joining[row].key;
                    if !key.iter().any(|(seen_host, seen_referenced)| {
                        core::ptr::eq(*seen_host, host)
                            && core::ptr::eq(*seen_referenced, referenced)
                    }) {
                        key.push((host, referenced));
                    }
                }
            }
        }
        let mut keys = Vec::with_capacity(joined.len());
        for (row, joining) in joined.iter().zip(&joining) {
            keys.push(self.joining_key(table.table, row.table, &joining.key)?.ok_or_else(shape)?);
        }
        let mut joined_rows = Vec::with_capacity(joined.len());
        for ((row, joining), (key, columns)) in joined.iter().zip(&joining).zip(keys) {
            let (kept, time_bounds) =
                self.filter(scope, row, joining.conditions.iter().copied())?;
            joined_rows.push(kept.restrictions().map(|restrictions| {
                JoinedRow { table: row.table, key, columns, restrictions, time_bounds }
            }));
        }
        Ok((own, joined_rows.into_iter().collect()))
    }

    /// What `conditions` hold a row of `table` to, a walk's edge or a parent
    /// arm's row, `None` where they keep no row. An exclusion of a set holding
    /// no arm takes no row away and is left out.
    fn row_conditions(
        &mut self,
        scope: &Scope<'db, DB>,
        select: &Select,
        table: &ArmTable<'_, 'db, DB>,
        conditions: Vec<&Expr>,
    ) -> Result<Option<RowConditions<'db, DB>>, HelperSetError> {
        let mut exclusions = Vec::new();
        let mut caps = Vec::new();
        let mut request_conditions = Vec::new();
        let mut table_tests = Vec::new();
        let mut keeps_nothing = false;
        let mut filters = Vec::new();
        let rows = core::slice::from_ref(table);
        for condition in conditions {
            if let Some(cap) = self.cap(scope, select, rows, condition, Some(ArmCondition::Cap))? {
                caps.push(cap);
                continue;
            }
            if let Some(exclusion) = self.exclusion(scope, select, table, condition)? {
                // `NOT IN` an empty set holds for every row, `NULL` too.
                if !exclusion.set.arms.is_empty() {
                    exclusions.push(exclusion);
                }
                continue;
            }
            match self.request_conjunct(
                scope,
                rows,
                condition,
                &mut request_conditions,
                &mut table_tests,
            )? {
                Some(holds) => keeps_nothing |= !holds,
                None => filters.push(condition),
            }
        }
        let (kept, time_bounds) = self.filter(scope, table, filters)?;
        if keeps_nothing {
            return Ok(None);
        }
        Ok(kept.restrictions().map(|restrictions| {
            RowConditions {
                restrictions,
                time_bounds,
                exclusions,
                caps,
                request_conditions,
                table_tests,
            }
        }))
    }

    /// The anti-joins the `NOT EXISTS` conditions of `conditions` write on
    /// `table`, beside what the others keep of it and the bounds they set
    /// against the statement time (see [`filter`](Self::filter)).
    fn grant_filter(
        &self,
        scope: &Scope<'db, DB>,
        table: &ArmTable<'_, 'db, DB>,
        conditions: Vec<&Expr>,
    ) -> Result<GrantFiltered<'db, DB>, HelperSetError> {
        let mut anti_joins = Vec::new();
        let mut filters = Vec::new();
        for condition in conditions {
            match not_exists(condition) {
                Some(blocking) => {
                    anti_joins.extend(self.anti_join(scope, table, condition, blocking)?);
                }
                None => filters.push(condition),
            }
        }
        let (kept, time_bounds) = self.filter(scope, table, filters)?;
        Ok((anti_joins, kept, time_bounds))
    }

    /// What `conditions` keep of `table`, beside the bounds they set against
    /// the statement time.
    fn filter<'c>(
        &self,
        scope: &Scope<'db, DB>,
        table: &ArmTable<'_, 'db, DB>,
        conditions: impl IntoIterator<Item = &'c Expr>,
    ) -> Result<Filtered<'db, DB>, HelperSetError> {
        let mut kept = Kept::All;
        let mut time_bounds = Vec::new();
        for condition in conditions {
            if let Some(bound) = self.time_bound(scope, table, condition) {
                time_bounds.push(bound);
                continue;
            }
            let reduced = self
                .reduce(scope, table, condition)?
                .ok_or_else(|| scope.irreducible(condition))?;
            kept = kept.and(reduced);
        }
        Ok((kept, time_bounds))
    }

    /// `<joined column> = <column>`, either way round, a column of the arm's
    /// own `table` equated with one of a row it joins, answered as the index
    /// of that row in `joined` beside the two columns.
    fn key_equality(
        table: &ArmTable<'_, 'db, DB>,
        joined: &[ArmTable<'_, 'db, DB>],
        conjunct: &Expr,
    ) -> Option<(usize, JoinedColumns<'db, DB>)> {
        let Expr::BinaryOp { left, op: BinaryOperator::Eq, right } = unnest(conjunct) else {
            return None;
        };
        joined.iter().enumerate().find_map(|(index, row)| {
            [(left, right), (right, left)].into_iter().find_map(|(host, referenced)| {
                Some((index, (table.column(host)?, row.column(referenced)?)))
            })
        })
    }

    /// What joins `joined` to `arm` on `key`, each column of `arm` beside the
    /// column of `joined` the arm equates it with. That is the first foreign
    /// key of `arm` referencing `joined` whose every column `key` equates with
    /// the column it pairs with, and nothing else, failing that the first
    /// such key of `joined` referencing `arm`, each with its columns in the
    /// order it declares them, and failing both the columns of `key` as they
    /// stand. `None` where `key` equates no column.
    fn joining_key(
        &self,
        arm: &'db DB::Table,
        joined: &'db DB::Table,
        key: &[JoinedColumns<'db, DB>],
    ) -> Result<Option<JoiningKey<'db, DB>>, LookupError> {
        if key.is_empty() {
            return Ok(None);
        }
        let database = self.database;
        for (host, referenced, referencing) in [(arm, joined, false), (joined, arm, true)] {
            for foreign_key in host.foreign_keys(database)? {
                if !core::ptr::eq(foreign_key.referenced_table(database)?, referenced) {
                    continue;
                }
                let pairs = foreign_key
                    .host_columns(database)?
                    .zip(foreign_key.referenced_columns(database)?);
                let columns: Vec<_> = if referencing {
                    pairs.map(|(host, referenced)| (referenced, host)).collect()
                } else {
                    pairs.collect()
                };
                let equated = columns.len() == key.len()
                    && columns.iter().all(|(arm_column, joined_column)| {
                        key.iter().any(|(equated_arm, equated_joined)| {
                            core::ptr::eq(*equated_arm, *arm_column)
                                && core::ptr::eq(*equated_joined, *joined_column)
                        })
                    });
                if equated {
                    let join = if referencing {
                        JoinKey::Referencing(foreign_key)
                    } else {
                        JoinKey::Referenced(foreign_key)
                    };
                    return Ok(Some((join, columns)));
                }
            }
        }
        Ok(Some((JoinKey::Columns, key.to_vec())))
    }

    /// Reads `condition`, `NOT EXISTS (<blocking>)` in a grant arm reading
    /// `table`, `None` where its conditions keep no blocking row.
    fn anti_join(
        &self,
        scope: &Scope<'db, DB>,
        table: &ArmTable<'_, 'db, DB>,
        condition: &Expr,
        blocking: &Query,
    ) -> Result<Option<AntiJoin<'db, DB, &'db DB::Column>>, HelperSetError> {
        let database = self.database;
        let shape = || scope.irreducible(condition);
        let Tested { select, relation, selection, reads_every_column } =
            tested_rows(blocking).ok_or_else(shape)?;
        let blocker = self.arm_table(scope, relation, true, shape)?;
        // The blocking table's name hides the arm's, so no column correlates.
        if same_ident(&blocker.qualifier, &table.qualifier) {
            return Err(shape());
        }
        let mut conjuncts = Vec::new();
        conjunction(selection, &mut conjuncts);
        let mut correlations = Vec::new();
        let mut filters = Vec::new();
        for conjunct in conjuncts {
            if let Some(correlation) = correlation(table, &blocker, conjunct) {
                correlations.push(correlation);
            } else if reads_arm(table, &blocker, conjunct) {
                return Err(scope.irreducible(conjunct));
            } else {
                filters.push(conjunct);
            }
        }
        if correlations.is_empty() {
            return Err(shape());
        }
        self.require_select(scope, blocker.table, || {
            if reads_every_column { blocker.columns.clone() } else { blocker.columns_read(select) }
        })?;
        let (kept, time_bounds) = self.filter(scope, &blocker, filters)?;
        let Some(restrictions) = kept.restrictions() else { return Ok(None) };
        let correlated: Vec<_> =
            correlations.iter().map(|correlation| correlation.blocking_column).collect();
        Ok(Some(AntiJoin {
            table: blocker.table,
            keyed: holds_key(blocker.table, &correlated, database)?,
            correlations,
            restrictions,
            time_bounds,
        }))
    }

    /// `<column> IN (<values>)`, in any form [`listed`] reads, listing at
    /// least one read of a setting beside literals and parameters: one arm
    /// per read, each compared as `<column> = <read>` is, and the literals
    /// together as one arm granted to anyone restricted to them, in the place
    /// of the first. `None` where the list names no read or anything else.
    fn request_list(
        &self,
        scope: &Scope<'db, DB>,
        table: &ArmTable<'_, 'db, DB>,
        conjunct: &Expr,
    ) -> Result<Option<Vec<Requested<'db, DB>>>, HelperSetError> {
        let Some((expr, list, false)) = listed(conjunct) else { return Ok(None) };
        let Some(column) = table.column(expr) else { return Ok(None) };
        let mut elements = Vec::with_capacity(list.len());
        for element in list {
            elements.push(match self.operand(scope, Some(table), element)? {
                Operand::Setting { read, cast } => Listed::Read(read, cast),
                Operand::Passed(passed) => Listed::Literal(passed),
                _ => return Ok(None),
            });
        }
        if !elements.iter().any(|element| matches!(element, Listed::Read(..))) {
            return Ok(None);
        }
        let mut requested = Vec::with_capacity(elements.len());
        let mut literals = None;
        let mut values = Vec::new();
        for element in elements {
            match element {
                Listed::Read(read, cast) => {
                    let cast = cast.map(|cast| ReadCast { written: cast, compared: cast });
                    let request = self.compared(scope, column, &read, None, cast)?;
                    requested.push((vec![request], Kept::All));
                }
                Listed::Literal(passed) => {
                    if literals.is_none() {
                        literals = Some(requested.len());
                        requested.push((Vec::new(), Kept::Nothing));
                    }
                    values.push(passed);
                }
            }
        }
        if let Some(index) = literals {
            requested[index].1 = Kept::listed(column, values);
        }
        Ok(Some(requested))
    }

    /// The cap `conjunct` writes, if it writes one: `<operands> IN (SELECT *
    /// FROM <helper>(<arguments>))` with two operands or more, or `<lift> OR
    /// <operands> IN (...)` either way round, with one operand or more, one
    /// operand also compared with `(SELECT <helper>(<arguments>))`. `rows`
    /// holds the arm's table and then each table it joins, whose columns
    /// the operands may name. A cap is refused where the reading leaves
    /// `read_as` unread.
    fn cap(
        &mut self,
        scope: &Scope<'db, DB>,
        select: &Select,
        rows: &[ArmTable<'_, 'db, DB>],
        conjunct: &Expr,
        read_as: Option<ArmCondition>,
    ) -> Result<Option<RowCap<'db, DB, CapOperand<'db, DB>>>, HelperSetError> {
        let Some((lifted, expr, subquery)) = cap_shape(conjunct) else { return Ok(None) };
        // Comparing the rows of a setting names the arm's grantee.
        if self.row_set(scope, subquery)?.is_some() {
            return Ok(None);
        }
        let shape = || scope.arm_shape(select);
        let (table, joined) = rows.split_first().ok_or_else(shape)?;
        let lift = match lifted {
            Some(lifted) => {
                let Some(lift) = self.unset_setting(scope, Some(table), lifted)? else {
                    return Ok(None);
                };
                Some(lift)
            }
            None => None,
        };
        if let Some(kind) = read_as {
            self.require_read(scope, conjunct, kind)?;
        }
        let items = match unnest(expr) {
            Expr::Tuple(items) => items.as_slice(),
            item => core::slice::from_ref(item),
        };
        let call = set_call(subquery, items.len()).ok_or_else(shape)?;
        let Called { source, set } = self.called_set(scope, select, rows, &call, items.len())?;
        let database = self.database;
        let mut operands = Vec::with_capacity(items.len());
        for (index, item) in items.iter().enumerate() {
            let joined_column = joined
                .iter()
                .enumerate()
                .find_map(|(row, joined)| Some((row, joined.column(item)?)));
            if let Some((row, column)) = joined_column {
                operands.push(CapOperand::Joined { row, column });
                continue;
            }
            operands.push(match self.operand(scope, Some(table), item)? {
                Operand::Column(column) => CapOperand::Column(column),
                Operand::Passed(passed) => CapOperand::Value(passed.value),
                Operand::CastPassed { passed, cast, .. }
                    if helper_function(&source).is_some_and(|function| {
                        returned_type(function, database, index)
                            .is_some_and(|declared| self.is_declared_type(scope, cast, &declared))
                    }) =>
                {
                    CapOperand::Value(passed.value)
                }
                _ => return Err(shape()),
            });
        }
        Ok(Some(RowCap { operands, source, set, lift }))
    }

    /// The condition on the request alone `conjunct` writes, if it writes
    /// one: a gate on a caller setting, a setting other than a caller the
    /// request has to carry, or a setting it has to leave unset.
    fn request_test(
        &self,
        scope: &Scope<'db, DB>,
        table: &ArmTable<'_, 'db, DB>,
        conjunct: &Expr,
    ) -> Result<Option<RequestTest<'db>>, HelperSetError> {
        if let Some(set) = self.set_setting(scope, table, conjunct)? {
            return Ok(Some(RequestTest::Set(set)));
        }
        if let Some(gate) = self.gate(scope, table, conjunct)? {
            return Ok(Some(RequestTest::Gate(gate)));
        }
        Ok(self.unset_setting(scope, Some(table), conjunct)?.map(RequestTest::Unset))
    }

    /// Refuses the answer where `test`, written by `conjunct`, requires a
    /// setting set or unset and the reading leaves that unread.
    fn require_test(
        &self,
        scope: &Scope<'db, DB>,
        conjunct: &Expr,
        test: &RequestTest<'db>,
    ) -> Result<(), HelperSetError> {
        match test {
            RequestTest::Gate(_) => Ok(()),
            RequestTest::Set(_) => self.require_read(scope, conjunct, ArmCondition::SetSetting),
            RequestTest::Unset(_) => self.require_read(scope, conjunct, ArmCondition::UnsetSetting),
        }
    }

    /// The conditions on the request alone `conjunct` joins by `OR`, each
    /// read as [`request_test`](Self::request_test) reads a conjunct, `None`
    /// where it joins no two conditions or one on anything else.
    fn request_disjunction(
        &self,
        scope: &Scope<'db, DB>,
        table: &ArmTable<'_, 'db, DB>,
        conjunct: &Expr,
    ) -> Result<Option<Vec<RequestTest<'db>>>, HelperSetError> {
        let mut disjuncts = Vec::new();
        disjunction(conjunct, &mut disjuncts);
        if disjuncts.len() < 2 {
            return Ok(None);
        }
        let mut tests = Vec::with_capacity(disjuncts.len());
        for disjunct in &disjuncts {
            let Some(test) = self.request_test(scope, table, disjunct)? else { return Ok(None) };
            tests.push(test);
        }
        for (disjunct, test) in disjuncts.iter().zip(&tests) {
            self.require_test(scope, disjunct, test)?;
        }
        Ok(Some(tests))
    }

    /// The `current_setting(<setting>) IS NULL` `expression` writes, if it
    /// writes one, the read optionally cast to the type the setting is
    /// declared in. `table` is the arm's table, none for an arm reading a
    /// set.
    fn unset_setting(
        &self,
        scope: &Scope<'db, DB>,
        table: Option<&ArmTable<'_, 'db, DB>>,
        expression: &Expr,
    ) -> Result<Option<UnsetSetting<'db>>, HelperSetError> {
        let Expr::IsNull { expr: read, .. } = unnest(expression) else { return Ok(None) };
        Ok(self.tested_setting(scope, table, read)?.map(|(setting, read)| {
            UnsetSetting {
                setting,
                raises_when_unset: read.raises_when_unset,
                reads_empty_as_unset: read.empty_as_null,
            }
        }))
    }

    /// The `current_setting(<setting>) IS NOT NULL` `expression` writes on a
    /// setting other than a caller, if it writes one, the read optionally
    /// cast to the type the setting is declared in. On a caller setting it
    /// is a [`gate`](Self::gate).
    fn set_setting(
        &self,
        scope: &Scope<'db, DB>,
        table: &ArmTable<'_, 'db, DB>,
        expression: &Expr,
    ) -> Result<Option<SetSetting<'db>>, HelperSetError> {
        let Expr::IsNotNull { expr: read, .. } = unnest(expression) else { return Ok(None) };
        let Some((setting, read)) = self.tested_setting(scope, Some(table), read)? else {
            return Ok(None);
        };
        if matches!(setting.content(), SettingContent::Value(SettingValue::Caller(_))) {
            return Ok(None);
        }
        Ok(Some(SetSetting {
            setting,
            raises_when_unset: read.raises_when_unset,
            reads_empty_as_unset: read.empty_as_null,
        }))
    }

    /// The declared setting `expression` reads, where `IS NULL` or `IS NOT
    /// NULL` tests it, the read optionally cast to the type the setting is
    /// declared in.
    fn tested_setting(
        &self,
        scope: &Scope<'db, DB>,
        table: Option<&ArmTable<'_, 'db, DB>>,
        expression: &Expr,
    ) -> Result<Option<(&'db SessionSetting, SettingRead)>, HelperSetError> {
        let Operand::Setting { read, cast } = self.operand(scope, table, expression)? else {
            return Ok(None);
        };
        if read.normalization.is_some() {
            return Ok(None);
        }
        let (setting, declared) = self.declared_setting(scope, &read.name)?;
        if let Some(cast) = cast
            && !declared.is_some_and(|declared| self.is_declared_type(scope, cast, declared))
        {
            return Err(HelperSetError::SettingCast {
                subject: scope.subject.clone(),
                setting: setting.name().to_string(),
                cast: cast.to_string(),
            });
        }
        Ok(Some((setting, read)))
    }

    /// The gate `conjunct` writes on a caller setting,
    /// `current_setting(<caller>) <> <text>` or `current_setting(<caller>)
    /// IS NOT NULL`, the operands either way round. The setting may be cast
    /// to its declared type, and then the text too.
    fn gate(
        &self,
        scope: &Scope<'db, DB>,
        table: &ArmTable<'_, 'db, DB>,
        conjunct: &Expr,
    ) -> Result<Option<GateRead<'db>>, HelperSetError> {
        let (read, cast, excluded, excluded_cast) = match unnest(conjunct) {
            Expr::IsNotNull { expr: read, .. } => {
                let Operand::Setting { read, cast } = self.operand(scope, Some(table), read)?
                else {
                    return Ok(None);
                };
                (read, cast, None, None)
            }
            Expr::BinaryOp { left, op: BinaryOperator::NotEq, right } => {
                let ((Operand::Setting { read, cast }, excluded)
                | (excluded, Operand::Setting { read, cast })) = (
                    self.operand(scope, Some(table), left)?,
                    self.operand(scope, Some(table), right)?,
                )
                else {
                    return Ok(None);
                };
                let (excluded, excluded_cast) =
                    match (excluded, cast.is_some() || read.in_declared_type) {
                        (Operand::Passed(passed), _) => (passed, None),
                        // `text` compares with no value cast to another type.
                        (Operand::CastPassed { passed, cast: excluded_cast, .. }, true) => {
                            (passed, Some(excluded_cast))
                        }
                        _ => return Ok(None),
                    };
                (read, cast, Some(excluded), excluded_cast)
            }
            _ => return Ok(None),
        };
        // A setting reads as `text`, which PostgreSQL compares with no
        // number or boolean. A read cast to its declared type takes the same
        // literals, which PostgreSQL then reads in that type.
        if excluded
            .as_ref()
            .is_some_and(|passed| !matches!(passed.literal, Literal::Text(_) | Literal::Null))
        {
            return Ok(None);
        }
        if read.normalization.is_some() {
            return Ok(None);
        }
        let (setting, declared) = self.caller_setting(scope, &read.name)?;
        if let Some(cast) = cast
            && !self.is_declared_type(scope, cast, declared)
        {
            return Err(HelperSetError::SettingCast {
                subject: scope.subject.clone(),
                setting: setting.name().to_string(),
                cast: cast.to_string(),
            });
        }
        if excluded_cast.is_some_and(|cast| !self.is_declared_type(scope, cast, declared)) {
            return Ok(None);
        }
        Ok(Some(GateRead {
            setting,
            raises_when_unset: read.raises_when_unset,
            in_declared_type: cast.is_some() || read.in_declared_type,
            empty_as_null: read.empty_as_null,
            excluded,
        }))
    }

    /// The bound `condition` sets on a `timestamptz` column of the arm's
    /// table against the statement time, where it sets one.
    fn time_bound(
        &self,
        scope: &Scope<'db, DB>,
        table: &ArmTable<'_, 'db, DB>,
        condition: &Expr,
    ) -> Option<TimeBound<'db, DB>> {
        let database = self.database;
        let (comparison, null) = match unnest(condition) {
            Expr::BinaryOp { left, op: BinaryOperator::Or, right } => {
                match (unnest(left), unnest(right)) {
                    (Expr::IsNull { expr: null, .. }, comparison)
                    | (comparison, Expr::IsNull { expr: null, .. }) => (comparison, Some(null)),
                    _ => return None,
                }
            }
            comparison => (comparison, None),
        };
        let Expr::BinaryOp { left, op, right } = comparison else { return None };
        let (compared, comparison) = if self.statement_time(scope, right) {
            let comparison = match op {
                BinaryOperator::Gt => TimeComparison::Later,
                BinaryOperator::GtEq => TimeComparison::LaterOrEqual,
                BinaryOperator::Lt => TimeComparison::Earlier,
                BinaryOperator::LtEq => TimeComparison::EarlierOrEqual,
                _ => return None,
            };
            (left, comparison)
        } else if self.statement_time(scope, left) {
            let comparison = match op {
                BinaryOperator::Lt => TimeComparison::Later,
                BinaryOperator::LtEq => TimeComparison::LaterOrEqual,
                BinaryOperator::Gt => TimeComparison::Earlier,
                BinaryOperator::GtEq => TimeComparison::EarlierOrEqual,
                _ => return None,
            };
            (right, comparison)
        } else {
            return None;
        };
        let column = table.column(compared)?;
        if column.data_type(database).scalar_family(database) != Some(ScalarFamily::TimestampTz) {
            return None;
        }
        if let Some(null) = null
            && table.column(null).is_none_or(|nulled| !core::ptr::eq(nulled, column))
        {
            return None;
        }
        Some(TimeBound { column, comparison, keeps_null: null.is_some() })
    }

    /// Whether `expression` reads the statement time, the start of the
    /// transaction, as `now()`, `CURRENT_TIMESTAMP` and
    /// `transaction_timestamp()` read it.
    fn statement_time(&self, scope: &Scope<'db, DB>, expression: &Expr) -> bool {
        let Expr::Function(call) = unnest(expression) else { return false };
        if let Some(form) = expression_form(&call.name) {
            // `CURRENT_TIMESTAMP(<precision>)` rounds the time it reads.
            return form == ExpressionForm::Value("TIMESTAMP WITH TIME ZONE")
                && matches!(call.args, FunctionArguments::None)
                && call.filter.is_none()
                && call.over.is_none()
                && call.null_treatment.is_none()
                && call.within_group.is_empty()
                && call.keep.is_none();
        }
        ["now", "transaction_timestamp"].into_iter().any(|name| {
            self.catalog_arguments(scope, call, name).is_some_and(|list| list.args.is_empty())
        })
    }

    /// The comparison of a column with a value of the request `conjunct`
    /// writes, if it writes one: `<column> = <principal>`, `<column> = ANY
    /// (<array>)`, `<column> IN (SELECT <elements>)` or `(<column>, ...) IN
    /// (<rows>)`.
    fn setting_comparison(
        &self,
        scope: &Scope<'db, DB>,
        table: &ArmTable<'_, 'db, DB>,
        conjunct: &Expr,
    ) -> Result<Option<SettingComparison<'db, DB>>, HelperSetError> {
        let (column, read, packing, cast) = match unnest(conjunct) {
            Expr::BinaryOp { left, op: BinaryOperator::Eq, right } => {
                let sides = (
                    self.operand(scope, Some(table), left)?,
                    self.operand(scope, Some(table), right)?,
                );
                let ((Operand::Column(column), Operand::Setting { read, cast })
                | (Operand::Setting { read, cast }, Operand::Column(column))) = sides
                else {
                    return Ok(None);
                };
                let cast = cast.map(|cast| ReadCast { written: cast, compared: cast });
                (column, read, None, cast)
            }
            Expr::AnyOp { left, compare_op: BinaryOperator::Eq, right, .. } => {
                let (Some(column), Some(set)) = (table.column(left), self.set_array(scope, right)?)
                else {
                    return Ok(None);
                };
                (column, set.read, Some(set.packing), set.cast)
            }
            Expr::In { expr, target: InTarget::Subquery(query), negated: false, .. } => {
                if let Some(rows) = self.row_set(scope, query)? {
                    let items = match unnest(expr) {
                        Expr::Tuple(items) => items.as_slice(),
                        item => core::slice::from_ref(item),
                    };
                    let Some(columns) =
                        items.iter().map(|item| table.column(item)).collect::<Option<Vec<_>>>()
                    else {
                        return Ok(None);
                    };
                    if columns.len() != rows.fields.len() {
                        return Ok(None);
                    }
                    let mut paired: Vec<_> = rows.fields.iter().zip(columns).collect();
                    paired.sort_unstable_by_key(|(field, _)| **field);
                    let columns = paired
                        .into_iter()
                        .map(|(field, column)| (column, &rows.declared[*field]))
                        .collect();
                    return Ok(Some(SettingComparison {
                        operands: ComparisonOperands::RowSet { columns },
                        setting: rows.setting,
                        value: rows.value,
                        raises_when_unset: rows.read.raises_when_unset,
                        // `jsonb_to_recordset(NULL)` returns no row, and `''`
                        // is no JSON document.
                        excludes_unset: rows.read.empty_as_null,
                        normalization: None,
                    }));
                }
                let (Some(column), Some(set)) =
                    (table.column(expr), self.set_elements(scope, query)?)
                else {
                    return Ok(None);
                };
                (column, set.read, Some(set.packing), set.cast)
            }
            _ => return Ok(None),
        };
        self.compared(scope, column, &read, packing.as_ref(), cast).map(Some)
    }

    /// `column` compared with `read`, the identity of a principal where
    /// `packing` is `None`, else each element of a set unpacked as
    /// `packing`, and either cast as `cast`.
    fn compared(
        &self,
        scope: &Scope<'db, DB>,
        column: &'db DB::Column,
        read: &SettingRead,
        packing: Option<&SetPacking>,
        cast: Option<ReadCast<'_>>,
    ) -> Result<SettingComparison<'db, DB>, HelperSetError> {
        let (setting, _) = self.declared_setting(scope, &read.name)?;
        let excludes_unset = excludes_unset(read, packing);
        if let Some(packing) = packing {
            let (value, element, packing) =
                self.declared_set(scope, setting, read, packing, cast)?;
            return Ok(SettingComparison {
                operands: ComparisonOperands::Set { column, element, packing },
                setting,
                value,
                raises_when_unset: read.raises_when_unset,
                excludes_unset,
                normalization: None,
            });
        }
        let (value, operands, declared) = match setting.content() {
            SettingContent::Value(value @ SettingValue::Caller(identity)) => {
                (value, ComparisonOperands::Caller { column, identity }, identity)
            }
            SettingContent::Value(value @ SettingValue::Principal { kind, identity }) => {
                (value, ComparisonOperands::Principal { column, kind, identity }, identity)
            }
            SettingContent::Value(value @ SettingValue::Scalar(data_type)) => {
                (value, ComparisonOperands::Scalar { column, data_type }, data_type)
            }
            _ => {
                return Err(HelperSetError::SettingNotSingle {
                    subject: scope.subject.clone(),
                    setting: setting.name().to_string(),
                });
            }
        };
        if let Some(normalization) = read.normalization
            && !matches!(operands, ComparisonOperands::Scalar { .. })
        {
            return Err(HelperSetError::SettingNormalized {
                subject: scope.subject.clone(),
                setting: setting.name().to_string(),
                normalization,
            });
        }
        if let Some(cast) = cast
            && !self.is_declared_type(scope, cast.compared, declared)
        {
            return Err(HelperSetError::SettingCast {
                subject: scope.subject.clone(),
                setting: setting.name().to_string(),
                cast: cast.written.to_string(),
            });
        }
        Ok(SettingComparison {
            operands,
            setting,
            value,
            raises_when_unset: read.raises_when_unset,
            excludes_unset,
            normalization: read.normalization,
        })
    }

    /// The set `setting`, read as `read`, unpacked as `packing` and its
    /// elements cast as `cast`, as the deployment declares it: its value,
    /// beside the type of its elements and how they are packed.
    fn declared_set(
        &self,
        scope: &Scope<'db, DB>,
        setting: &'db SessionSetting,
        read: &SettingRead,
        packing: &SetPacking,
        cast: Option<ReadCast<'_>>,
    ) -> Result<(&'db SettingValue, &'db DataType, &'db SetPacking), HelperSetError> {
        let subject = || scope.subject.clone();
        let name = || setting.name().to_string();
        let SettingContent::Value(value @ SettingValue::Set { element, packing: declared }) =
            setting.content()
        else {
            return Err(HelperSetError::SettingNotSet { subject: subject(), setting: name() });
        };
        if packing != declared {
            return Err(HelperSetError::MispackedSet { subject: subject(), setting: name() });
        }
        if let Some(normalization) = read.normalization {
            return Err(HelperSetError::SettingNormalized {
                subject: subject(),
                setting: name(),
                normalization,
            });
        }
        if let Some(cast) = cast
            && !self.is_declared_type(scope, cast.compared, element)
        {
            return Err(HelperSetError::SettingCast {
                subject: subject(),
                setting: name(),
                cast: cast.written.to_string(),
            });
        }
        Ok((value, element, declared))
    }

    /// Whether `cast`, as the helper's path resolves it, is `declared`, the
    /// type a setting is declared in, whose canonical text the cast keeps.
    fn is_declared_type(
        &self,
        scope: &Scope<'db, DB>,
        cast: &DataType,
        declared: &DataType,
    ) -> bool {
        let modifier = type_modifier::declared(cast);
        let written = PgType::of(cast);
        if modifier.is_none()
            || modifier != type_modifier::declared(declared)
            || written != PgType::of(declared)
        {
            return false;
        }
        // An unqualified name is looked up on the path, where a type of that
        // name in a schema before `pg_catalog` is the one the cast reaches.
        let qualified = matches!(cast, DataType::Custom(name, _) if name.0.len() > 1);
        let (PgType::Catalog(name), false) = (written, qualified) else {
            return true;
        };
        let path = || scope.usable_path.iter().map(|(schema, quoted)| (schema.as_ref(), *quoted));
        !type_search_path(path)
            .take_while(|(schema, quoted)| !identifiers_match(schema, *quoted, PG_CATALOG, false))
            .any(|(schema, quoted)| {
                self.database
                    .type_facts(
                        TargetName::new(name.catalog_name(), false).with_schema(schema, quoted),
                    )
                    .is_some()
            })
    }

    /// The set `expression` builds an array of: `string_to_array(<setting>,
    /// <delimiter>)`, optionally cast to an array, `ARRAY(SELECT
    /// <elements>)`, or an accessor returning either.
    fn set_array<'q>(
        &self,
        scope: &Scope<'db, DB>,
        expression: &'q Expr,
    ) -> Result<Option<SetRead<'q>>, HelperSetError> {
        let (expression, cast) = match unnest(expression) {
            Expr::Cast {
                kind: CastKind::Cast | CastKind::DoubleColon,
                expr,
                data_type: written @ DataType::Array(definition),
                format: None,
            } => {
                let Some(compared) = written_element(definition) else { return Ok(None) };
                (unnest(expr), Some(ReadCast { written, compared }))
            }
            expression => (expression, None),
        };
        let Expr::Function(call) = expression else { return Ok(None) };
        if let FunctionArguments::Subquery(_) = &call.args {
            let Some(query) = array_constructor(call).filter(|_| cast.is_none()) else {
                return Ok(None);
            };
            return self.set_elements(scope, query);
        }
        // A third argument names a string read as `NULL`, which changes the
        // elements.
        let Some(
            [
                FunctionArg::Unnamed(FunctionArgExpr::Expr(read)),
                FunctionArg::Unnamed(FunctionArgExpr::Expr(delimiter)),
            ],
        ) = self.catalog_arguments(scope, call, "string_to_array").map(|list| list.args.as_slice())
        else {
            // A read casts its elements once.
            return Ok(self.accessor_set(scope, call)?.and_then(|(read, packing)| {
                (cast.is_none() || !read.in_declared_type).then_some(SetRead {
                    read,
                    packing,
                    cast,
                })
            }));
        };
        let Some(delimiter) = self.literal_text(scope, delimiter) else { return Ok(None) };
        Ok(self
            .text_setting(scope, read)?
            .map(|read| SetRead { read, packing: SetPacking::Delimited(delimiter.into()), cast }))
    }

    /// The set `query` returns the elements of, as
    /// [`elements`](Self::elements) reads what it selects.
    fn set_elements<'q>(
        &self,
        scope: &Scope<'db, DB>,
        query: &'q Query,
    ) -> Result<Option<SetRead<'q>>, HelperSetError> {
        match projected(query) {
            Some(selected) => self.elements(scope, selected),
            None => Ok(None),
        }
    }

    /// The set `selected`, the one expression a query selects, returns the
    /// elements of, each optionally cast: `unnest(<array>)` or
    /// `jsonb_array_elements_text(<setting>::jsonb)`.
    fn elements<'q>(
        &self,
        scope: &Scope<'db, DB>,
        selected: &'q Expr,
    ) -> Result<Option<SetRead<'q>>, HelperSetError> {
        let (call, cast) = match selected {
            Expr::Function(call) => (call, None),
            Expr::Cast {
                kind: CastKind::Cast | CastKind::DoubleColon,
                expr,
                data_type,
                format: None,
            } => {
                let Expr::Function(call) = unnest(expr) else { return Ok(None) };
                (call, Some(ReadCast { written: data_type, compared: data_type }))
            }
            _ => return Ok(None),
        };
        if let Some([FunctionArg::Unnamed(FunctionArgExpr::Expr(array))]) =
            self.catalog_arguments(scope, call, "unnest").map(|list| list.args.as_slice())
        {
            let Some(set) = self.set_array(scope, array)? else { return Ok(None) };
            // A read casts its elements once.
            return Ok(match (cast, set.is_cast()) {
                (Some(_), true) => None,
                (cast, _) => Some(SetRead { cast: cast.or(set.cast), ..set }),
            });
        }
        let Some([FunctionArg::Unnamed(FunctionArgExpr::Expr(document))]) = self
            .catalog_arguments(scope, call, "jsonb_array_elements_text")
            .map(|list| list.args.as_slice())
        else {
            return Ok(None);
        };
        let Expr::Cast {
            kind: CastKind::Cast | CastKind::DoubleColon,
            expr: read,
            data_type: DataType::JSONB,
            format: None,
        } = unnest(document)
        else {
            return Ok(None);
        };
        Ok(self
            .text_setting(scope, read)?
            .map(|read| SetRead { read, packing: SetPacking::JsonArray, cast }))
    }

    /// The set of rows `query` returns, as
    /// [`selected_rows`](Self::selected_rows) reads its `SELECT`.
    fn row_set(
        &self,
        scope: &Scope<'db, DB>,
        query: &Query,
    ) -> Result<Option<RowsRead<'db>>, HelperSetError> {
        match plain_body(query) {
            Some(select) => self.selected_rows(scope, select),
            None => Ok(None),
        }
    }

    /// The set of rows `select` returns, `SELECT <fields> FROM
    /// jsonb_to_recordset(<setting>::jsonb) [AS] <alias> (<field> <type>,
    /// ...)` with PostgreSQL's own function, `<fields>` being `*` or the
    /// names of the alias's columns, or `SELECT * FROM <accessor>()
    /// [<alias>]` with an accessor returning such a set.
    fn selected_rows(
        &self,
        scope: &Scope<'db, DB>,
        select: &Select,
    ) -> Result<Option<RowsRead<'db>>, HelperSetError> {
        if let Some(Call { name, arguments: Some([]) }) = star_call(select) {
            return self.accessor_rows(scope, name);
        }
        let Some((items, name, alias, document)) = recordset(select) else { return Ok(None) };
        if !self.reaches_catalog(scope, name, "jsonb_to_recordset", 1) {
            return Ok(None);
        }
        let Expr::Cast {
            kind: CastKind::Cast | CastKind::DoubleColon,
            expr: read,
            data_type: DataType::JSONB,
            format: None,
        } = unnest(document)
        else {
            return Ok(None);
        };
        let Some(defined) = alias
            .columns
            .iter()
            .map(|column| Some((&column.name, column.data_type.as_ref()?)))
            .collect::<Option<Vec<_>>>()
        else {
            return Ok(None);
        };
        let returned: Option<Vec<usize>> = match items {
            [SelectItem::Wildcard(options)] if *options == WildcardAdditionalOptions::default() => {
                Some((0..defined.len()).collect())
            }
            items => {
                items
                    .iter()
                    .map(|item| {
                        let SelectItem::UnnamedExpr(expression) = item else { return None };
                        let named = match expression {
                            Expr::Identifier(named) => named,
                            Expr::CompoundIdentifier(parts) => {
                                match parts.as_slice() {
                                    [qualifier, named] if same_ident(qualifier, &alias.name) => {
                                        named
                                    }
                                    _ => return None,
                                }
                            }
                            _ => return None,
                        };
                        // A name the alias does not list names a column of
                        // the outer query.
                        defined.iter().position(|(column, _)| same_ident(column, named))
                    })
                    .collect()
            }
        };
        let Some(returned) = returned else { return Ok(None) };
        let Some(read) = self.text_setting(scope, read)? else { return Ok(None) };
        let (setting, _) = self.declared_setting(scope, &read.name)?;
        let refuse = |reason: fn(ReadSubject, String) -> HelperSetError| {
            Err(reason(scope.subject.clone(), setting.name().to_string()))
        };
        let mispacked = |subject, setting| HelperSetError::MispackedSet { subject, setting };
        let SettingContent::Value(value @ SettingValue::RowSet { fields: declared }) =
            setting.content()
        else {
            return refuse(|subject, setting| HelperSetError::SettingNotRows { subject, setting });
        };
        if let Some(normalization) = read.normalization {
            return Err(HelperSetError::SettingNormalized {
                subject: scope.subject.clone(),
                setting: setting.name().to_string(),
                normalization,
            });
        }
        // The alias lists every declared field once, matching the keys as
        // written.
        let mut unpacked = Vec::with_capacity(defined.len());
        for (column, data_type) in defined {
            let field = declared.iter().position(|field| {
                identifiers_match(&column.value, column.quote_style.is_some(), &field.name, true)
            });
            let Some(field) = field.filter(|field| !unpacked.contains(field)) else {
                return refuse(mispacked);
            };
            if !self.is_declared_type(scope, data_type, &declared[field].data_type) {
                return Err(HelperSetError::SettingCast {
                    subject: scope.subject.clone(),
                    setting: setting.name().to_string(),
                    cast: data_type.to_string(),
                });
            }
            unpacked.push(field);
        }
        let mut fields = Vec::with_capacity(returned.len());
        for column in returned {
            let field = unpacked[column];
            if fields.contains(&field) {
                return refuse(mispacked);
            }
            fields.push(field);
        }
        if fields.len() != declared.len() {
            return refuse(mispacked);
        }
        Ok(Some(RowsRead { read, setting, value, declared, fields }))
    }

    /// The setting `expression` reads as the text it is set to.
    fn text_setting(
        &self,
        scope: &Scope<'db, DB>,
        expression: &Expr,
    ) -> Result<Option<SettingRead>, HelperSetError> {
        Ok(self.setting_expression(scope, expression)?.filter(|read| !read.in_declared_type))
    }

    /// The setting `expression` reads, `current_setting(...)`,
    /// `NULLIF(<read>, '')`, `lower(<read>)` or an accessor returning a read,
    /// optionally as the one row of a scalar subquery.
    fn setting_expression(
        &self,
        scope: &Scope<'db, DB>,
        expression: &Expr,
    ) -> Result<Option<SettingRead>, HelperSetError> {
        let Expr::Function(call) = scalar(expression) else { return Ok(None) };
        if let Some([FunctionArg::Unnamed(FunctionArgExpr::Expr(read))]) =
            self.catalog_arguments(scope, call, "lower").map(|list| list.args.as_slice())
        {
            return Ok(self
                .text_setting(scope, read)?
                .filter(|read| read.normalization.is_none())
                .map(|read| {
                    SettingRead { normalization: Some(RequestNormalization::Lower), ..read }
                }));
        }
        if expression_form(&call.name) != Some(ExpressionForm::NullIf) {
            if let Some(read) = self.setting_read(scope, call) {
                return Ok(Some(read));
            }
            return self.accessor_read(scope, call);
        }
        let Some(
            [
                FunctionArg::Unnamed(FunctionArgExpr::Expr(read)),
                FunctionArg::Unnamed(FunctionArgExpr::Expr(empty)),
            ],
        ) = plain_arguments(call).map(|list| list.args.as_slice())
        else {
            return Ok(None);
        };
        if self.literal_text(scope, empty) != Some("") {
            return Ok(None);
        }
        Ok(self
            .text_setting(scope, read)?
            .filter(|read| !read.empty_as_null)
            .map(|read| SettingRead { empty_as_null: true, ..read }))
    }

    /// The setting `expression` reads, with the cast it writes on the read
    /// where it writes one.
    fn typed_setting<'q>(
        &self,
        scope: &Scope<'db, DB>,
        expression: &'q Expr,
    ) -> Result<Option<(SettingRead, Option<&'q DataType>)>, HelperSetError> {
        if let Some(guarded) = self.guarded_setting(scope, expression)? {
            return Ok(Some(guarded));
        }
        let Expr::Cast {
            kind: CastKind::Cast | CastKind::DoubleColon,
            expr,
            data_type,
            format: None,
        } = scalar(expression)
        else {
            return Ok(self.setting_expression(scope, expression)?.map(|read| (read, None)));
        };
        Ok(self.text_setting(scope, expr)?.map(|read| (read, Some(data_type))))
    }

    /// The setting `CASE WHEN <tested> IS NOT NULL THEN <read> END` reads,
    /// where both are reads through `NULLIF(<read>, '')` of settings every
    /// request sets together, each optionally cast to its declared type.
    /// Where the request carries them the `CASE` returns `<read>`, and
    /// where it leaves them unset both read `NULL`, so the `CASE` reads as
    /// `<read>` but raises where `<tested>` does.
    fn guarded_setting<'q>(
        &self,
        scope: &Scope<'db, DB>,
        expression: &'q Expr,
    ) -> Result<Option<(SettingRead, Option<&'q DataType>)>, HelperSetError> {
        let Expr::Case { operand: None, conditions, else_result: None, .. } = scalar(expression)
        else {
            return Ok(None);
        };
        let [CaseWhen { condition, result }] = conditions.as_slice() else { return Ok(None) };
        let Expr::IsNotNull { expr: tested, .. } = unnest(condition) else { return Ok(None) };
        let (Some((tested, tested_cast)), Some((read, cast))) =
            (self.typed_setting(scope, tested)?, self.typed_setting(scope, result)?)
        else {
            return Ok(None);
        };
        if !tested.empty_as_null
            || !read.empty_as_null
            || tested.normalization.is_some()
            || read.normalization.is_some()
            || !self.deployment.sets_together(&tested.name, &read.name)
        {
            return Ok(None);
        }
        if let Some(cast) = tested_cast {
            let (setting, declared) = self.declared_setting(scope, &tested.name)?;
            if declared.is_none_or(|declared| !self.is_declared_type(scope, cast, declared)) {
                return Err(HelperSetError::SettingCast {
                    subject: scope.subject.clone(),
                    setting: setting.name().to_string(),
                    cast: cast.to_string(),
                });
            }
        }
        Ok(Some((SettingRead { raises_when_unset: tested.raises_when_unset, ..read }, cast)))
    }

    /// The setting the accessor `call` reaches returns, a zero-argument
    /// `sql` function whose body selects a setting read, optionally cast, as
    /// it reads under the path and the role the accessor runs with.
    fn accessor_read(
        &self,
        scope: &Scope<'db, DB>,
        call: &Function,
    ) -> Result<Option<SettingRead>, HelperSetError> {
        let read = self.accessed(scope, call, |body, accessor, returned| {
            Ok(self
                .returned_read(body, accessor, returned)?
                .map(|(read, returns_read)| (read, (), returns_read)))
        })?;
        Ok(read.map(|(read, ())| read))
    }

    /// The setting read `returned`, the expression `accessor`, whose body
    /// `body` reads, selects, returns, optionally cast, beside whether the
    /// accessor returns the read's own type.
    fn returned_read(
        &self,
        body: &Scope<'db, DB>,
        accessor: &'db DB::Function,
        returned: &Expr,
    ) -> Result<Option<(SettingRead, bool)>, HelperSetError> {
        let Some((read, cast)) = self.typed_setting(body, returned)? else { return Ok(None) };
        let in_declared_type = cast.is_some() || read.in_declared_type;
        let declared = if in_declared_type {
            let (setting, declared) = self.declared_setting(body, &read.name)?;
            if let Some(cast) = cast
                && declared.is_none_or(|declared| !self.is_declared_type(body, cast, declared))
            {
                return Err(HelperSetError::SettingCast {
                    subject: body.subject.clone(),
                    setting: setting.name().to_string(),
                    cast: cast.to_string(),
                });
            }
            declared
        } else {
            None
        };
        let returns_read = self
            .accessor_returns(accessor)
            .is_some_and(|returned| self.is_read_type(body, &returned, declared));
        Ok(Some((SettingRead { in_declared_type, ..read }, returns_read)))
    }

    /// The set the accessor `call` reaches returns, a zero-argument `sql`
    /// function whose body selects an array of its elements, optionally cast,
    /// as it reads under the path and the role the accessor runs with, with
    /// how the body unpacks it.
    fn accessor_set(
        &self,
        scope: &Scope<'db, DB>,
        call: &Function,
    ) -> Result<Option<(SettingRead, SetPacking)>, HelperSetError> {
        self.accessed(scope, call, |body, accessor, returned| {
            let Some(set) = self.set_array(body, returned)? else { return Ok(None) };
            let in_declared_type = set.is_cast();
            let element = if in_declared_type {
                let (setting, _) = self.declared_setting(body, &set.read.name)?;
                let element = match setting.content() {
                    SettingContent::Value(SettingValue::Set { element, .. }) => Some(element),
                    _ => None,
                };
                if let Some(cast) = set.cast
                    && element
                        .is_none_or(|element| !self.is_declared_type(body, cast.compared, element))
                {
                    return Err(HelperSetError::SettingCast {
                        subject: body.subject.clone(),
                        setting: setting.name().to_string(),
                        cast: cast.written.to_string(),
                    });
                }
                element
            } else {
                None
            };
            let returns_read = self.accessor_returns(accessor).is_some_and(|returned| {
                matches!(&returned, DataType::Array(definition)
                    if written_element(definition)
                        .is_some_and(|returned| self.is_read_type(body, returned, element)))
            });
            Ok(Some((SettingRead { in_declared_type, ..set.read }, set.packing, returns_read)))
        })
    }

    /// What `read` reads from the expression the body of the accessor `call`
    /// reaches selects, read under the path and the role the accessor runs
    /// with, the setting read beside what else it reads and whether the
    /// accessor returns the read's own type. An accessor is a zero-argument
    /// `sql` function whose body is one query selecting one expression, and
    /// it reads as that read only where PostgreSQL runs it on each call and
    /// returns the read unchanged.
    fn accessed<T>(
        &self,
        scope: &Scope<'db, DB>,
        call: &Function,
        read: impl FnOnce(
            &Scope<'db, DB>,
            &'db DB::Function,
            &Expr,
        ) -> Result<Option<(SettingRead, T, bool)>, HelperSetError>,
    ) -> Result<Option<(SettingRead, T)>, HelperSetError> {
        if !plain_arguments(call).is_some_and(|list| list.args.is_empty()) {
            return Ok(None);
        }
        let Some(accessor) = self.called(scope, &call.name, 0)? else { return Ok(None) };
        let shaped =
            |query: &Query| projected(query).is_some() || output_selection(query).is_some();
        let unbound = |_: &str| Ok(Some(Vec::new()));
        self.accessor_body(scope, accessor, shaped, unbound, |body, query| {
            let (returned, called) = if let Some(returned) = projected(query) {
                (Cow::Borrowed(returned), None)
            } else {
                let Some(selection) = output_selection(query) else { return Ok(None) };
                let Some((returned, called)) =
                    self.selected_outputs(scope, body, accessor, selection)?
                else {
                    return Ok(None);
                };
                (Cow::Owned(returned), Some(called))
            };
            let Some((setting_read, accessed, returns_read)) = read(body, accessor, &returned)?
            else {
                return Ok(None);
            };
            Self::accessor_refusal(scope, accessor, called, &setting_read.name, returns_read)?;
            Ok(Some((setting_read, accessed)))
        })
    }

    /// The set of rows the accessor a call written as `written`, passing no
    /// argument, reaches returns: a function whose body reads it as
    /// [`row_set`](Self::row_set) does, under the path and the role the
    /// accessor runs with, and which returns each field in its declared
    /// type, in the order the body returns them. It reads as that set only
    /// where PostgreSQL runs it on each call.
    fn accessor_rows(
        &self,
        scope: &Scope<'db, DB>,
        written: &ObjectName,
    ) -> Result<Option<RowsRead<'db>>, HelperSetError> {
        let Some(accessor) = self.called(scope, written, 0)? else { return Ok(None) };
        let shaped = |query: &Query| {
            plain_body(query).is_some_and(|select| {
                recordset(select).is_some()
                    || star_call(select).is_some_and(|call| call.arguments == Some(&[]))
            })
        };
        let unbound = |_: &str| Ok(Some(Vec::new()));
        self.accessor_body(scope, accessor, shaped, unbound, |body, query| {
            let Some(rows) = self.row_set(body, query)? else { return Ok(None) };
            let database = self.database;
            let returns_read = returned_arity(accessor, database) == Some(rows.fields.len())
                && rows.fields.iter().enumerate().all(|(index, field)| {
                    returned_type(accessor, database, index).is_some_and(|returned| {
                        self.is_declared_type(body, &returned, &rows.declared[*field].data_type)
                    })
                });
            Self::accessor_refusal(scope, accessor, None, &rows.read.name, returns_read)?;
            Ok(Some(rows))
        })
    }

    /// What `expression`, a call passing arguments, optionally as the one
    /// row of a scalar subquery, returns where it reaches a `sql` helper
    /// returning one value and binds each argument (see
    /// [`bound_argument`](Self::bound_argument)): the one expression the
    /// helper's body selects, read under the path and the role the helper
    /// runs with, its parameters bound and a `CASE` folded to the branch it
    /// picks. `NULL` where a `STRICT` helper is passed `NULL`. `None` where
    /// the call reaches no such helper or its body folds to neither `NULL`
    /// nor a setting read. `rows` holds the tables whose columns the
    /// arguments may name.
    fn helper_value(
        &self,
        scope: &Scope<'db, DB>,
        rows: &[ArmTable<'_, 'db, DB>],
        expression: &Expr,
    ) -> Result<Option<HelperValue>, HelperSetError> {
        let Expr::Function(call) = scalar(expression) else { return Ok(None) };
        if plain_arguments(call).is_none_or(|list| list.args.is_empty()) {
            return Ok(None);
        }
        self.scalar_helper(scope, rows, call, |body, helper, returned| {
            let Some(returned) = returned else { return Ok(Some(HelperValue::Null)) };
            match body.folded(self.database, returned)? {
                None => Ok(None),
                Some(Folded::Null) => Ok(Some(HelperValue::Null)),
                Some(Folded::Expr(returned)) => {
                    let Some((read, returns_read)) = self.returned_read(body, helper, returned)?
                    else {
                        return Ok(None);
                    };
                    Self::accessor_refusal(scope, helper, None, &read.name, returns_read)?;
                    Ok(Some(HelperValue::Read(read)))
                }
            }
        })
    }

    /// What `read` reads from the body of the `sql` helper returning one
    /// value that `call` reaches, each argument bound (see
    /// [`bound_argument`](Self::bound_argument)), under the path and the
    /// role the helper runs with: the one expression the body selects, or
    /// `None` in its place where a `STRICT` helper is passed `NULL` and so
    /// returns `NULL`. `None` where the call reaches no such helper or binds
    /// an argument to anything else. `rows` holds the tables whose columns
    /// the arguments may name.
    fn scalar_helper<T>(
        &self,
        scope: &Scope<'db, DB>,
        rows: &[ArmTable<'_, 'db, DB>],
        call: &Function,
        read: impl FnOnce(
            &Scope<'db, DB>,
            &'db DB::Function,
            Option<&Expr>,
        ) -> Result<Option<T>, HelperSetError>,
    ) -> Result<Option<T>, HelperSetError> {
        let database = self.database;
        let Some(written) = plain_arguments(call).map(|list| list.args.as_slice()) else {
            return Ok(None);
        };
        let Some(helper) = self.called(scope, &call.name, written.len())? else { return Ok(None) };
        if helper.returns_set() {
            return Ok(None);
        }
        let bind = |name: &str| {
            let mut arguments = Vec::with_capacity(written.len());
            for (position, argument) in written.iter().enumerate() {
                let Some(value) = self.bound_argument(scope, rows, helper, position, argument)?
                else {
                    return Ok(None);
                };
                arguments.push(value);
            }
            parameters(helper, &arguments, name, database).map(Some)
        };
        let shaped = |query: &Query| projected(query).is_some();
        self.accessor_body(scope, helper, shaped, bind, |body, query| {
            if body.parameters.iter().enumerate().any(|(index, parameter)| {
                parameter.passed.literal == Literal::Null
                    && helper.returns_null_on_null_argument(database, index)
            }) {
                return read(body, helper, None);
            }
            let Some(returned) = projected(query) else { return Ok(None) };
            read(body, helper, Some(returned))
        })
    }

    /// What `read` reads from the body of `accessor`, a `sql` function
    /// written as a string whose body is one query `shaped` holds of, its
    /// parameters bound as `bind` binds them for the accessor's identity,
    /// read under the path and the role the accessor runs with. `None`
    /// where `bind` binds none.
    fn accessor_body<T>(
        &self,
        scope: &Scope<'db, DB>,
        accessor: &'db DB::Function,
        shaped: impl FnOnce(&Query) -> bool,
        bind: impl FnOnce(&str) -> Result<Option<Vec<Parameter<'db>>>, HelperSetError>,
        read: impl FnOnce(&Scope<'db, DB>, &Query) -> Result<Option<T>, HelperSetError>,
    ) -> Result<Option<T>, HelperSetError> {
        let database = self.database;
        let name = function_identity(accessor);
        if scope.accessing.iter().any(|seen| core::ptr::eq(*seen, accessor)) {
            return Err(HelperSetError::CallCycle { function: name });
        }
        if accessor.stored_language().as_deref() != Some("sql") {
            return Ok(None);
        }
        // A body bound at creation resolves its names with no path, so it is
        // not read as one written to run under the path.
        let Ok((_, ParsedBody::Statements(statements))) = written_sql_body(accessor, database)
        else {
            return Ok(None);
        };
        let [Statement::Query(query)] = statements.as_ref() else { return Ok(None) };
        if !shaped(query) {
            return Ok(None);
        }
        let Some(parameters) = bind(&name)? else { return Ok(None) };
        let path = match accessor.search_path(database)? {
            Some(path) => path,
            // It runs on the path of the function reading the view.
            None if scope.bound => return Ok(None),
            None => scope.path.clone(),
        };
        let owner = if accessor.security_mode() == FunctionSecurity::Definer {
            self.owner(accessor, &name)?
        } else {
            scope.executor
        };
        let usable_path = self.usable_path(&path, owner);
        let mut accessing = scope.accessing.clone();
        accessing.push(accessor);
        let body = Scope {
            function: Some(accessor),
            subject: ReadSubject::Helper(name),
            path,
            usable_path,
            parameters,
            role: owner,
            executor: owner,
            bound: false,
            accessing,
            items: None,
        };
        read(&body, query)
    }

    /// Refuses the answer where PostgreSQL does not run `accessor`, called
    /// by `scope`, as the read of `setting` its body writes: where it or the
    /// function `called` it selects from is `IMMUTABLE` or sets the setting,
    /// or where it returns another type than the read's, `returns_read` not
    /// holding.
    fn accessor_refusal(
        scope: &Scope<'db, DB>,
        accessor: &'db DB::Function,
        called: Option<&'db DB::Function>,
        setting: &str,
        returns_read: bool,
    ) -> Result<(), HelperSetError> {
        let immutable =
            |function: &DB::Function| function.volatility() == FunctionBehavior::Immutable;
        let reason = if immutable(accessor) {
            AccessorRefusal::Immutable
        } else if called.is_some_and(immutable) {
            AccessorRefusal::SelectsImmutable
        } else if sets_setting(accessor, setting) {
            AccessorRefusal::SetsSetting
        } else if called.is_some_and(|called| sets_setting(called, setting)) {
            AccessorRefusal::SelectsSettingSetter
        } else if !returns_read {
            AccessorRefusal::ReturnType
        } else {
            return Ok(());
        };
        Err(HelperSetError::Accessor {
            subject: scope.subject.clone(),
            accessor: function_identity(accessor),
            setting: setting.to_string(),
            reason,
        })
    }

    /// What the accessor `body` returns where its body selects from the one
    /// row a zero-argument `plpgsql` function returning no set hands its
    /// `FROM`, beside that function. Each name of a column of the row is
    /// replaced by what the output parameter of that name holds when the
    /// function returns, on every request the deployment admits, cast to the
    /// parameter's type as PL/pgSQL converts what it assigns. `None` where
    /// the call reaches another function, the projection names anything else
    /// or reads a subquery, or the function resolves names on a path other
    /// than the accessor's, where its assignments run. `scope` is the helper
    /// or accessor calling `accessor`, whose body `body` reads.
    fn selected_outputs(
        &self,
        scope: &Scope<'db, DB>,
        body: &Scope<'db, DB>,
        accessor: &'db DB::Function,
        (selected, name, alias): OutputSelection<'_>,
    ) -> Result<Option<(Expr, &'db DB::Function)>, HelperSetError> {
        let database = self.database;
        let Some(called) = self.called(body, name, 0)? else { return Ok(None) };
        if called.stored_language().as_deref() != Some("plpgsql") || called.returns_set() {
            return Ok(None);
        }
        let called_name = function_identity(called);
        let path = match called.search_path(database)? {
            Some(path) => path,
            None => body.path.clone(),
        };
        let owner = if called.security_mode() == FunctionSecurity::Definer {
            self.owner(called, &called_name)?
        } else {
            body.role
        };
        if self.usable_path(&path, owner) != body.usable_path {
            return Ok(None);
        }
        let refuse = |reason| {
            HelperSetError::AccessorOutputs {
                subject: scope.subject.clone(),
                accessor: function_identity(accessor),
                called: called_name.clone(),
                reason,
            }
        };
        let returned = called
            .returned_values(database, self.deployment)
            .map_err(|source| refuse(OutputRefusal::Unreturned(Box::new(source))))?;
        let declared: Vec<_> = called
            .argument_modes()
            .zip(called.stored_argument_names(database))
            .zip(called.argument_type_names(database))
            .filter(|((mode, _), _)| matches!(mode, ArgMode::Out | ArgMode::InOut))
            .filter_map(|((_, output), declared)| Some((output?, declared)))
            .collect();
        let typed: Option<Vec<_>> = returned
            .iter()
            .map(|value| {
                let (_, declared) = declared.iter().find(|(output, _)| output == value.name())?;
                Some((value, parse_data_type(declared)?))
            })
            .collect();
        let Some(outputs) = typed else { return Ok(None) };
        // A function in `FROM` is named by its own name, without its schema.
        let qualifier = match alias {
            Some(alias) => Some(alias.name.clone()),
            None => {
                object_name_last_part(name).map(|(function_name, quoted)| {
                    Ident { quote_style: quoted.then_some('"'), ..Ident::new(function_name) }
                })
            }
        };
        let Some(qualifier) = qualifier else { return Ok(None) };
        let mut selected = selected.clone();
        let mut substitution = OutputSubstitution { qualifier: &qualifier, outputs: &outputs };
        match walk_mut(&mut selected, &mut substitution) {
            ControlFlow::Continue(()) => Ok(Some((selected, called))),
            ControlFlow::Break(None) => Ok(None),
            ControlFlow::Break(Some(reason)) => Err(refuse(reason)),
        }
    }

    /// The caller setting `name` names, with the type the deployment
    /// declares it in.
    fn caller_setting(
        &self,
        scope: &Scope<'db, DB>,
        name: &str,
    ) -> Result<(&'db SessionSetting, &'db DataType), HelperSetError> {
        let (setting, _) = self.declared_setting(scope, name)?;
        let SettingContent::Value(SettingValue::Caller(declared)) = setting.content() else {
            return Err(HelperSetError::SettingNotCaller {
                subject: scope.subject.clone(),
                setting: setting.name().to_string(),
            });
        };
        Ok((setting, declared))
    }

    /// The setting `name` names, with the type of the one value it holds,
    /// `None` for a set or a JSON document.
    fn declared_setting(
        &self,
        scope: &Scope<'db, DB>,
        name: &str,
    ) -> Result<(&'db SessionSetting, Option<&'db DataType>), HelperSetError> {
        let Some(setting) = self.deployment.setting(name) else {
            return Err(HelperSetError::UndeclaredSetting {
                subject: scope.subject.clone(),
                setting: name.to_string(),
            });
        };
        let declared = match setting.content() {
            SettingContent::Value(value) => value.single_type(),
            SettingContent::Json(_) => None,
        };
        Ok((setting, declared))
    }

    /// The type of the one value `accessor` returns, `None` where it returns
    /// a set of rows or declares no type the reader parses.
    fn accessor_returns(&self, accessor: &'db DB::Function) -> Option<DataType> {
        if accessor.returns_set() {
            return None;
        }
        accessor.result_type_name(self.database).and_then(|name| parse_data_type(&name))
    }

    /// Whether `returned` is the type a read takes, `declared` where the read
    /// is cast to it and `text` where it is not.
    fn is_read_type(
        &self,
        scope: &Scope<'db, DB>,
        returned: &DataType,
        declared: Option<&DataType>,
    ) -> bool {
        match declared {
            Some(declared) => self.is_declared_type(scope, returned, declared),
            None => PgType::of(returned) == PgType::of(&DataType::Text),
        }
    }

    /// What `expression` compares, a column of `table`, the arm's table, a
    /// value passed or a read of a setting. `table` is none for an arm
    /// reading a set, whose columns its reader names first.
    fn operand<'q>(
        &self,
        scope: &Scope<'db, DB>,
        table: Option<&ArmTable<'_, 'db, DB>>,
        expression: &'q Expr,
    ) -> Result<Operand<'q, 'db, DB>, HelperSetError> {
        let expression = unnest(expression);
        if let Some(column) = table.and_then(|table| table.column(expression)) {
            return Ok(Operand::Column(column));
        }
        if let Some((passed, _)) = scope.parameter(expression) {
            return Ok(Operand::Passed(passed.clone()));
        }
        if let Some((read, cast)) = self.typed_setting(scope, expression)? {
            return Ok(Operand::Setting { read, cast });
        }
        let rows = table.map_or(&[][..], core::slice::from_ref);
        match self.helper_value(scope, rows, expression)? {
            Some(HelperValue::Read(read)) => return Ok(Operand::Setting { read, cast: None }),
            Some(HelperValue::Null) => {
                return Ok(Operand::Passed(Passed { literal: Literal::Null, value: Value::Null }));
            }
            None => {}
        }
        Ok(match expression {
            Expr::Value(value) => {
                Literal::of(&value.value).map_or(Operand::Other, |literal| {
                    Operand::Passed(Passed { literal, value: value.value.clone() })
                })
            }
            Expr::Cast {
                kind: CastKind::Cast | CastKind::DoubleColon,
                expr,
                data_type,
                format: None,
            } => {
                let literal = match unnest(expr) {
                    Expr::Value(value) => Literal::of(&value.value).is_some(),
                    _ => false,
                };
                match self.operand(scope, table, expr)? {
                    Operand::Passed(passed) => {
                        Operand::CastPassed { passed, cast: data_type, literal }
                    }
                    _ => Operand::Other,
                }
            }
            Expr::TypedString(TypedString { data_type, value, uses_odbc_syntax: false }) => {
                Literal::of(&value.value).map_or(Operand::Other, |literal| {
                    Operand::CastPassed {
                        passed: Passed { literal, value: value.value.clone() },
                        cast: data_type,
                        literal: true,
                    }
                })
            }
            _ => Operand::Other,
        })
    }

    /// The value `compared` holds `column` to, a value the body passes or a
    /// string literal or `NULL` cast to the column's type (see
    /// [`casts_to_declared_type`]), `None` for anything else.
    fn compared_value(
        &self,
        scope: &Scope<'db, DB>,
        column: &'db DB::Column,
        compared: Operand<'_, 'db, DB>,
    ) -> Option<Passed> {
        let declared = column.data_type(self.database);
        match compared {
            Operand::Passed(passed) => Some(passed),
            Operand::CastPassed { passed, cast, literal: true }
                if matches!(passed.literal, Literal::Text(_) | Literal::Null)
                    && casts_to_declared_type(
                        self.database,
                        &scope.usable_path,
                        cast,
                        declared,
                    ) =>
            {
                Some(passed)
            }
            _ => None,
        }
    }

    /// `current_setting('<name>'[, <missing_ok>])`, resolved to PostgreSQL's
    /// own function.
    fn setting_read(&self, scope: &Scope<'db, DB>, call: &Function) -> Option<SettingRead> {
        let list = self.catalog_arguments(scope, call, "current_setting")?;
        let (name, raises_when_unset) = match list.args.as_slice() {
            [FunctionArg::Unnamed(FunctionArgExpr::Expr(name))] => (name, true),
            [
                FunctionArg::Unnamed(FunctionArgExpr::Expr(name)),
                FunctionArg::Unnamed(FunctionArgExpr::Expr(Expr::Value(missing_ok))),
            ] => {
                let Value::Boolean(missing_ok) = missing_ok.value else { return None };
                (name, !missing_ok)
            }
            _ => return None,
        };
        Some(SettingRead {
            name: self.literal_text(scope, name)?.into(),
            raises_when_unset,
            empty_as_null: false,
            in_declared_type: false,
            normalization: None,
        })
    }

    /// The string literal `expression` passes where PostgreSQL reads `text`,
    /// as [`text_literal`] reads it along the owner's usable path.
    fn literal_text<'e>(&self, scope: &Scope<'db, DB>, expression: &'e Expr) -> Option<&'e str> {
        let path = || scope.usable_path.iter().map(|(schema, quoted)| (schema.as_ref(), *quoted));
        text_literal(self.database, path, expression)
    }

    /// The arguments of `call` where it calls PostgreSQL's own `name`, in
    /// `pg_catalog`, and nothing else it could reach.
    fn catalog_arguments<'c>(
        &self,
        scope: &Scope<'db, DB>,
        call: &'c Function,
        name: &str,
    ) -> Option<&'c FunctionArgumentList> {
        let list = plain_arguments(call)?;
        self.reaches_catalog(scope, &call.name, name, list.args.len()).then_some(list)
    }

    /// Whether a call written as `written` with `arguments` arguments calls
    /// PostgreSQL's own `name`, in `pg_catalog`, and nothing else it could
    /// reach.
    fn reaches_catalog(
        &self,
        scope: &Scope<'db, DB>,
        written: &ObjectName,
        name: &str,
        arguments: usize,
    ) -> bool {
        // A qualifier built when the statement runs names no schema.
        let catalog = match qualifier_of(written) {
            Qualifier::Named(schema, quoted) => {
                identifiers_match(schema, quoted, "pg_catalog", false)
            }
            qualifier => qualifier == Qualifier::Absent,
        };
        let Some((called, quoted)) = object_name_last_part(written) else { return false };
        if !catalog || !identifiers_match(called, quoted, name, false) {
            return false;
        }
        // An overload declared in a schema the owner can use, which the call
        // may reach, is refused.
        let path = || scope.usable_path.iter().map(|(schema, quoted)| (schema.as_ref(), *quoted));
        !self.database.functions_named(called).any(|function| {
            call_reaches(function, written, arguments, path, self.database.identifier_case())
                && function.target_name().schema() != Some("pg_catalog")
        })
    }

    /// What `condition` keeps, `None` where it reduces to no restriction.
    fn reduce(
        &self,
        scope: &Scope<'db, DB>,
        table: &ArmTable<'_, 'db, DB>,
        condition: &Expr,
    ) -> Result<Option<Kept<&'db DB::Column>>, HelperSetError> {
        let condition = unnest(condition);
        if let Some((expr, list, negated)) = listed(condition) {
            return self.membership(scope, table, condition, expr, list, negated);
        }
        match condition {
            Expr::BinaryOp { left, op: BinaryOperator::And, right } => {
                let (Some(left), Some(right)) =
                    (self.reduce(scope, table, left)?, self.reduce(scope, table, right)?)
                else {
                    return Ok(None);
                };
                Ok(Some(left.and(right)))
            }
            Expr::BinaryOp { left, op: BinaryOperator::Or, right } => {
                let (Some(left), Some(right)) =
                    (self.reduce(scope, table, left)?, self.reduce(scope, table, right)?)
                else {
                    return Ok(None);
                };
                Ok(left.or(right))
            }
            Expr::BinaryOp { left, op: BinaryOperator::Eq, right } => {
                let sides = (
                    self.operand(scope, Some(table), left)?,
                    self.operand(scope, Some(table), right)?,
                );
                Ok(match sides {
                    (Operand::Passed(_), Operand::Passed(_)) => {
                        scope.truth(self.database, condition)?.map(Kept::of)
                    }
                    (Operand::Column(column), compared) | (compared, Operand::Column(column)) => {
                        self.compared_value(scope, column, compared).map(|passed| {
                            let values = if passed.literal == Literal::Null {
                                Vec::new()
                            } else {
                                vec![passed]
                            };
                            Kept::values(column, values)
                        })
                    }
                    _ => None,
                })
            }
            Expr::BinaryOp {
                left,
                op:
                    op @ (BinaryOperator::Gt
                    | BinaryOperator::GtEq
                    | BinaryOperator::Lt
                    | BinaryOperator::LtEq),
                right,
            } => self.threshold(scope, table, left, op, right),
            tested @ (Expr::IsNull { expr: operand, .. }
            | Expr::IsNotNull { expr: operand, .. }) => {
                let null = matches!(tested, Expr::IsNull { .. });
                Ok(match self.operand(scope, Some(table), operand)? {
                    Operand::Passed(_) => scope.truth(self.database, tested)?.map(Kept::of),
                    Operand::Column(column) => {
                        Some(Kept::In(vec![(
                            column,
                            if null { Held::Null } else { Held::NotNull },
                        )]))
                    }
                    _ => None,
                })
            }
            expression => {
                let kept = match self.operand(scope, Some(table), expression)? {
                    Operand::Passed(_) => scope.truth(self.database, expression)?.map(Kept::of),
                    // A boolean column alone keeps the rows holding `TRUE`.
                    Operand::Column(column)
                        if column.data_type(self.database).scalar_family(self.database)
                            == Some(ScalarFamily::Bool) =>
                    {
                        let passed =
                            Passed { literal: Literal::Boolean(true), value: Value::Boolean(true) };
                        Some(Kept::values(column, vec![passed]))
                    }
                    _ => None,
                };
                match kept {
                    Some(kept) => Ok(Some(kept)),
                    None => self.helper_truth(scope, table, expression),
                }
            }
        }
    }

    /// What a call of a `sql` helper returning one value keeps, written alone
    /// or as `(SELECT <call>)`, its arguments bound as
    /// [`Self::bound_argument`] binds them: every row where the call with
    /// those values is `TRUE` and never raises as
    /// [`ExpressionContext::truth_under`] reads it, and none where it is
    /// never `TRUE` and never raises. Every function the call may reach has
    /// to be one the role running its caller may call. `None` for any other
    /// expression or answer.
    fn helper_truth(
        &self,
        scope: &Scope<'db, DB>,
        table: &ArmTable<'_, 'db, DB>,
        expression: &Expr,
    ) -> Result<Option<Kept<&'db DB::Column>>, HelperSetError> {
        let database = self.database;
        let Expr::Function(call) = scalar(expression) else { return Ok(None) };
        let Some(written) = plain_arguments(call).map(|list| list.args.as_slice()) else {
            return Ok(None);
        };
        let Some(helper) = self.called(scope, &call.name, written.len())? else { return Ok(None) };
        if helper.returns_set() {
            return Ok(None);
        }
        let rows = core::slice::from_ref(table);
        let mut arguments = Vec::with_capacity(written.len());
        for (position, argument) in written.iter().enumerate() {
            let Some(value) = self.bound_argument(scope, rows, helper, position, argument)? else {
                return Ok(None);
            };
            arguments.push(FunctionArg::Unnamed(FunctionArgExpr::Expr(Expr::value(value))));
        }
        // The helper named by its schema reaches it alone wherever the call
        // is read, each value passed as the literal it binds to.
        let target = helper.target_name();
        let (schema, schema_quoted) = function_schema(&target);
        let part = |name: &str, quoted: bool| {
            Ident { quote_style: quoted.then_some('"'), ..Ident::new(name) }
        };
        let bound = Expr::Function(Function {
            name: ObjectName::from(vec![
                part(schema, schema_quoted),
                part(target.name(), target.name_is_quoted()),
            ]),
            uses_odbc_syntax: false,
            parameters: FunctionArguments::None,
            args: FunctionArguments::List(FunctionArgumentList {
                duplicate_treatment: None,
                args: arguments,
                clauses: Vec::new(),
            }),
            within_group: Vec::new(),
            keep: None,
            filter: None,
            null_treatment: None,
            over: None,
        });
        let case = database.identifier_case();
        let context =
            ExpressionContext::for_expression(&bound, &ExpressionScope::Empty, database, case)?;
        let truth = context.truth_under(&bound, &[])?;
        if truth.raising != Raising::Never {
            return Ok(None);
        }
        let kept = if truth.outcomes == Outcomes::TRUE {
            Kept::All
        } else if !truth.outcomes.truth {
            Kept::Nothing
        } else {
            return Ok(None);
        };
        self.require_helper_reached_callable(scope, helper)?;
        Ok(Some(kept))
    }

    /// What `<expr> [NOT] IN (<list>)`, written as `condition` in any form
    /// [`listed`] reads, keeps, `None` where it reduces to no restriction.
    fn membership(
        &self,
        scope: &Scope<'db, DB>,
        table: &ArmTable<'_, 'db, DB>,
        condition: &Expr,
        expr: &Expr,
        list: &[Expr],
        negated: bool,
    ) -> Result<Option<Kept<&'db DB::Column>>, HelperSetError> {
        let column = match self.operand(scope, Some(table), expr)? {
            Operand::Column(column) => column,
            Operand::Passed(_) => return Ok(scope.truth(self.database, condition)?.map(Kept::of)),
            _ => return Ok(None),
        };
        let mut values = Vec::with_capacity(list.len());
        for item in list {
            let item = self.operand(scope, Some(table), item)?;
            let Some(passed) = self.compared_value(scope, column, item) else { return Ok(None) };
            values.push(passed);
        }
        Ok(if negated {
            self.unlisted(column, &values)
        } else {
            Some(Kept::listed(column, values))
        })
    }

    /// What `<column> NOT IN (<listed>)` keeps where the column is of an enum
    /// type, the labels the list leaves out in the order the type declares
    /// them, and no row where it lists `NULL`. `None` where the column is of
    /// no enum type or the list holds a value it declares no label for.
    fn unlisted(
        &self,
        column: &'db DB::Column,
        listed: &[Passed],
    ) -> Option<Kept<&'db DB::Column>> {
        let database = self.database;
        let enumeration = column.data_type(database).enumeration(database)?;
        if enumeration.kind() != EnumerationKind::Enum {
            return None;
        }
        let labels: Vec<&str> = enumeration.into_members().map(EnumerationMember::label).collect();
        let mut excluded = Vec::with_capacity(listed.len());
        let mut lists_null = false;
        for passed in listed {
            match &passed.literal {
                Literal::Null => lists_null = true,
                // PostgreSQL refuses a label the type does not declare.
                Literal::Text(label) if labels.contains(&label.as_str()) => excluded.push(label),
                Literal::Text(_) | Literal::Boolean(_) | Literal::Number(_) => return None,
            }
        }
        if lists_null {
            return Some(Kept::Nothing);
        }
        let kept = labels
            .into_iter()
            .filter(|label| !excluded.iter().any(|excluded| excluded.as_str() == *label))
            .map(Passed::label)
            .collect();
        Some(Kept::values(column, kept))
    }

    /// What `<left> <op> <right>` keeps where it compares a column of an
    /// enum type with a passed label, the labels on the kept side of it in
    /// the order the type declares them, which is the order PostgreSQL
    /// compares them in.
    fn threshold(
        &self,
        scope: &Scope<'db, DB>,
        table: &ArmTable<'_, 'db, DB>,
        left: &Expr,
        op: &BinaryOperator,
        right: &Expr,
    ) -> Result<Option<Kept<&'db DB::Column>>, HelperSetError> {
        let database = self.database;
        let sides =
            (self.operand(scope, Some(table), left)?, self.operand(scope, Some(table), right)?);
        // `<label> < <column>` keeps what `<column> > <label>` keeps.
        let (column, passed, column_greater) = match sides {
            (Operand::Column(column), compared) => {
                let passed = self.compared_value(scope, column, compared);
                (column, passed, matches!(op, BinaryOperator::Gt | BinaryOperator::GtEq))
            }
            (compared, Operand::Column(column)) => {
                let passed = self.compared_value(scope, column, compared);
                (column, passed, matches!(op, BinaryOperator::Lt | BinaryOperator::LtEq))
            }
            _ => return Ok(None),
        };
        let Some(passed) = passed else { return Ok(None) };
        let inclusive = matches!(op, BinaryOperator::GtEq | BinaryOperator::LtEq);
        let Some(enumeration) = column.data_type(database).enumeration(database) else {
            return Ok(None);
        };
        if enumeration.kind() != EnumerationKind::Enum {
            return Ok(None);
        }
        let label = match passed.literal {
            Literal::Null => return Ok(Some(Kept::Nothing)),
            Literal::Text(label) => label,
            Literal::Boolean(_) | Literal::Number(_) => return Ok(None),
        };
        let labels: Vec<&str> = enumeration.into_members().map(EnumerationMember::label).collect();
        // PostgreSQL refuses a label the type does not declare.
        let Some(position) = labels.iter().position(|declared| *declared == label) else {
            return Ok(None);
        };
        let kept = match (column_greater, inclusive) {
            (true, true) => &labels[position..],
            (true, false) => &labels[position + 1..],
            (false, true) => &labels[..=position],
            (false, false) => &labels[..position],
        };
        let values = kept.iter().copied().map(Passed::label).collect();
        Ok(Some(Kept::values(column, values)))
    }
}

/// The arms two conjuncts naming the request write together, one per arm of
/// `left` beside each arm of `right`, keeping the rows both keep, every
/// comparison of either holding on the one row.
fn crossed_requests<'db, DB: DatabaseLike>(
    left: &[Requested<'db, DB>],
    right: &[Requested<'db, DB>],
) -> Vec<Requested<'db, DB>> {
    left.iter()
        .flat_map(|(compared, kept)| {
            right.iter().map(move |(others, other)| {
                (compared.iter().chain(others).cloned().collect(), kept.clone().and(other.clone()))
            })
        })
        .collect()
}

/// The conditions on the request alone one arm a grant arm splits into
/// keeps its rows under.
struct RequestTests<'db> {
    gate: Option<CallerGate<'db>>,
    unset_settings: Arc<[UnsetSetting<'db>]>,
    set_settings: Arc<[SetSetting<'db>]>,
}

/// The conditions on the request alone of each arm a grant arm splits
/// into, those of its conjuncts, `gates`, `unset_settings` and
/// `set_settings`, beside one disjunct of each of `disjunctions`, one arm
/// per way of picking them, leaving out the arms whose gates keep no row.
/// `None` where a disjunct gates on a caller setting other than the gates
/// picked beside it, or reads it in another type or spelling.
fn request_tests<'db>(
    gates: Gates<'db>,
    unset_settings: Vec<UnsetSetting<'db>>,
    set_settings: Vec<SetSetting<'db>>,
    disjunctions: &[Vec<RequestTest<'db>>],
) -> Option<Vec<RequestTests<'db>>> {
    let mut picked = vec![(gates, unset_settings, set_settings)];
    for disjunction in disjunctions {
        let mut split = Vec::with_capacity(picked.len() * disjunction.len());
        for (gates, unset_settings, set_settings) in &picked {
            for test in disjunction {
                let mut gates = gates.clone();
                let mut unset_settings = unset_settings.clone();
                let mut set_settings = set_settings.clone();
                match test {
                    RequestTest::Gate(read) => {
                        if !gates.add(read.clone()) {
                            return None;
                        }
                    }
                    RequestTest::Set(set) => set_settings.push(set.clone()),
                    RequestTest::Unset(unset) => unset_settings.push(unset.clone()),
                }
                split.push((gates, unset_settings, set_settings));
            }
        }
        picked = split;
    }
    Some(
        picked
            .into_iter()
            .filter(|(gates, ..)| !gates.keeps_nothing)
            .map(|(gates, unset_settings, set_settings)| {
                RequestTests {
                    gate: gates.gate,
                    unset_settings: unset_settings.into(),
                    set_settings: set_settings.into(),
                }
            })
            .collect(),
    )
}

/// Binds each input parameter of `function` to its argument, refusing one
/// whose parameter [`checks_domain`] holds of.
fn parameters<'db, F: FunctionLike>(
    function: &'db F,
    arguments: &[Value],
    name: &str,
    database: &'db F::DB,
) -> Result<Vec<Parameter<'db>>, HelperSetError> {
    let mut names = function.argument_names(database);
    let inputs: Vec<_> = function
        .argument_modes()
        .zip(function.argument_types(database))
        .map(|(mode, declared)| (mode, names.next().flatten(), declared))
        .filter(|(mode, ..)| *mode != ArgMode::Out)
        .map(|(_, name, declared)| (name, declared))
        .collect();
    if inputs.len() != arguments.len() {
        return Err(HelperSetError::ArgumentCount {
            function: name.to_string(),
            expected: inputs.len(),
            given: arguments.len(),
        });
    }
    inputs
        .into_iter()
        .zip(arguments)
        .map(|((input, declared), value)| {
            let literal = Literal::of(value)
                .filter(|_| !checks_domain(database, declared))
                .ok_or_else(|| {
                    HelperSetError::UnsupportedArgument {
                        function: name.to_string(),
                        argument: value.to_string(),
                    }
                })?;
            Ok(Parameter { name: input, passed: Passed { literal, value: value.clone() } })
        })
        .collect()
}

/// How many columns `function` returns, one where it is declared `RETURNS
/// SETOF` one scalar type and one per column of `RETURNS TABLE (...)`, or
/// `None` for any other result.
fn returned_arity<F: FunctionLike>(function: &F, database: &F::DB) -> Option<usize> {
    match function.returned_columns(database).count() {
        0 => returns_scalar_set(function, database).then_some(1),
        columns => Some(columns),
    }
}

/// The type `function` declares its returned column at `index` in, where
/// it reads back as one, the element type for a helper returning `SETOF`
/// one.
fn returned_type<F: FunctionLike>(
    function: &F,
    database: &F::DB,
    index: usize,
) -> Option<DataType> {
    let declared = match function.returned_columns(database).nth(index) {
        Some((_, declared)) => declared.name(database),
        None => function.result_type_name(database)?,
    };
    parse_data_type(&declared)
}

/// Whether `function` is declared `RETURNS SETOF` one scalar type, which a
/// `record` is not.
fn returns_scalar_set<F: FunctionLike>(function: &F, database: &F::DB) -> bool {
    if !function.return_type_name(database).is_some_and(|declared| declared.starts_with("SETOF ")) {
        return false;
    }
    let Some(element) = function.result_type_name(database) else { return false };
    // The element is read back as written, so a quoted `"RECORD"` names a
    // type of its own rather than `record`.
    !parse_data_type(&element).is_some_and(|element| is_row(&element))
}

/// Whether a `SETOF` type is a row rather than one scalar.
fn is_row(data_type: &DataType) -> bool {
    matches!(data_type, DataType::Custom(name, modifiers) if modifiers.is_empty()
        && object_name_last_part(name)
            .is_some_and(|(name, quoted)| identifiers_match(name, quoted, "record", false)))
}

/// Whether `function` sets the setting `name` for its own run, PostgreSQL
/// comparing setting names regardless of case.
fn sets_setting<F: FunctionLike>(function: &F, name: &str) -> bool {
    function.configuration_parameters().iter().any(|parameter| {
        let parts = &parameter.name.0;
        parts.len() == name.split('.').count()
            && parts.iter().zip(name.split('.')).all(|(written, part)| {
                matches!(written, ObjectNamePart::Identifier(ident) if ident.value.eq_ignore_ascii_case(part))
            })
    })
}

/// The body as it is written, for an error naming it.
fn written(body: FunctionBody<'_>) -> String {
    match body {
        FunctionBody::Text(text) | FunctionBody::BoundDefinition(text) => text.to_string(),
        FunctionBody::Expression(expression) | FunctionBody::Return(expression) => {
            expression.to_string()
        }
        FunctionBody::Select(select) => select.to_string(),
        FunctionBody::Statements(statements) | FunctionBody::Atomic(statements) => {
            statements.iter().map(ToString::to_string).collect::<Vec<_>>().join("; ")
        }
    }
}

/// Collects the `SELECT`s of a `UNION`, rendering the query that is not one
/// where it meets it.
fn union_arms<'q>(query: &'q Query, arms: &mut Vec<&'q Select>) -> Result<(), String> {
    if !plain_query(query) {
        return Err(query.to_string());
    }
    set_arms(&query.body, arms)
}

fn set_arms<'q>(body: &'q SetExpr, arms: &mut Vec<&'q Select>) -> Result<(), String> {
    match body {
        SetExpr::Select(select) => {
            arms.push(select);
            Ok(())
        }
        SetExpr::Query(query) => union_arms(query, arms),
        SetExpr::SetOperation { op: SetOperator::Union, left, right, .. } => {
            set_arms(left, arms)?;
            set_arms(right, arms)
        }
        other => Err(other.to_string()),
    }
}

/// Whether `query` is its body alone.
fn plain_query(query: &Query) -> bool {
    query.with.is_none() && unadorned(query)
}

/// Whether `query` writes nothing beside its `WITH` and its body.
fn unadorned(query: &Query) -> bool {
    query.order_by.is_none()
        && query.limit_clause.is_none()
        && query.fetch.is_none()
        && query.locks.is_empty()
        && query.for_clause.is_none()
        && query.settings.is_none()
        && query.format_clause.is_none()
        && query.pipe_operators.is_empty()
}

/// The name and the alias of the table `relation` names with nothing else
/// written.
fn plain_table(relation: &TableFactor) -> Option<(&ObjectName, Option<&Ident>)> {
    let (name, alias, None) = plain_relation(relation)? else { return None };
    Some((name, alias))
}

/// The name, the alias and the arguments, where it calls a function, of the
/// relation `relation` names with nothing else written.
fn plain_relation(
    relation: &TableFactor,
) -> Option<(&ObjectName, Option<&Ident>, Option<&TableFunctionArgs>)> {
    let (name, alias, args) = aliased_relation(relation)?;
    let plain = alias.is_none_or(|alias| alias.columns.is_empty() && alias.at.is_none());
    plain.then(|| (name, alias.map(|alias| &alias.name), args))
}

/// The name, the alias and the arguments of the function `relation` calls
/// with nothing else written, the alias naming its columns or not.
fn called_relation(
    relation: &TableFactor,
) -> Option<(&ObjectName, Option<&TableAlias>, &[FunctionArg])> {
    let (name, alias, Some(args)) = aliased_relation(relation)? else { return None };
    Some((name, alias, &args.args))
}

/// The name, the alias and the arguments, where it calls a function, of the
/// relation `relation` names with nothing but its alias written.
fn aliased_relation(
    relation: &TableFactor,
) -> Option<(&ObjectName, Option<&TableAlias>, Option<&TableFunctionArgs>)> {
    let TableFactor::Table {
        name,
        alias,
        args,
        with_hints,
        version: None,
        with_ordinality: false,
        partitions,
        json_path: None,
        sample: None,
        index_directives,
        inheritance: None,
    } = relation
    else {
        return None;
    };
    let plain = with_hints.is_empty()
        && partitions.is_empty()
        && index_directives.is_empty()
        && args.as_ref().is_none_or(|args| args.settings.is_none());
    plain.then_some((name, alias.as_ref(), args.as_ref()))
}

/// Whether `join` is `CROSS JOIN <relation>`, which pairs every row with
/// every row of the relation.
fn is_cross(join: &Join) -> bool {
    matches!(join.join_operator, JoinOperator::CrossJoin(JoinConstraint::None))
}

/// Whether two of the relations an arm reads, the ones `qualifiers` name and
/// `lists`, share a name, which PostgreSQL refuses.
fn named_twice<'n>(
    qualifiers: impl IntoIterator<Item = &'n Ident>,
    lists: &'n [LabelList<'_>],
) -> bool {
    let names: Vec<&Ident> = qualifiers
        .into_iter()
        .chain(lists.iter().map(|list| list.named.qualifier.as_ref()))
        .collect();
    names
        .iter()
        .enumerate()
        .any(|(index, name)| names[..index].iter().any(|other| same_ident(name, other)))
}

/// Whether a condition of `select`, its `WHERE` or the `ON` of a join, names
/// a column of one of `lists`, whose labels an arm only crosses its rows
/// with.
fn names_list(select: &Select, lists: &[LabelList<'_>]) -> bool {
    let joined = select.from.iter().flat_map(|from| &from.joins).filter_map(join_condition);
    select.selection.iter().chain(joined).any(|condition| {
        walk_expressions(condition, |expression| {
            if lists.iter().any(|list| list.named.position(expression).is_some()) {
                ControlFlow::Break(())
            } else {
                ControlFlow::Continue(())
            }
        })
        .is_break()
    })
}

/// The name `relation`'s columns are qualified by where it reads the walk
/// named `walk`, its alias or the walk's own name.
fn walk_qualifier<'q>(relation: &'q TableFactor, walk: &Ident) -> Option<&'q Ident> {
    let (name, alias) = plain_table(relation)?;
    let [ObjectNamePart::Identifier(part)] = name.0.as_slice() else { return None };
    same_ident(part, walk).then_some(alias.unwrap_or(part))
}

/// Whether `query` is `SELECT <columns> FROM <walk>`, returning every row
/// the walk reached.
fn reads_walk(query: &Query, walk: &Walk<'_>) -> bool {
    let SetExpr::Select(select) = query.body.as_ref() else { return false };
    let ([from], None) = (select.from.as_slice(), &select.selection) else {
        return false;
    };
    plain_query(query)
        && plain_select(select)
        && from.joins.is_empty()
        && walk_qualifier(&from.relation, walk.name)
            .is_some_and(|qualifier| returns_walk(&select.projection, qualifier, &walk.columns))
}

/// Whether `projection` returns the walk's `columns` in their order, each
/// named qualified by `qualifier` or bare.
fn returns_walk(projection: &[SelectItem], qualifier: &Ident, columns: &[&Ident]) -> bool {
    projection.len() == columns.len()
        && projection.iter().zip(columns).all(|(item, column)| {
            matches!(item, SelectItem::UnnamedExpr(returned) | SelectItem::ExprWithAlias { expr: returned, .. }
                if names_column(returned, qualifier, column, true))
        })
}

/// Whether `arm` keeps every row of its table, for every request.
fn keeps_every_row<DB: DatabaseLike>(arm: &GrantArm<'_, DB>) -> bool {
    matches!(arm.granted_to, GrantedTo::Anyone)
        && arm.gate.is_none()
        && arm.unset_settings.is_empty()
        && arm.set_settings.is_empty()
        && arm.request_conditions.is_empty()
        && arm.table_tests.is_empty()
        && arm.restrictions.is_empty()
        && arm.time_bounds.is_empty()
        && arm.caps.is_empty()
        && arm.anti_joins.is_empty()
        && arm.exclusions.is_empty()
        && arm.joined_rows.is_empty()
}

/// Whether `expression` names `column` qualified by `qualifier`, or bare
/// where `bare` allows it.
fn names_column(expression: &Expr, qualifier: &Ident, column: &Ident, bare: bool) -> bool {
    match unnest(expression) {
        Expr::Identifier(ident) => bare && same_ident(ident, column),
        Expr::CompoundIdentifier(parts) => {
            matches!(parts.as_slice(), [named, ident] if same_ident(named, qualifier) && same_ident(ident, column))
        }
        _ => false,
    }
}

/// Takes from `conditions` the first conjunct comparing each of the walk's
/// `columns` `qualifier` names, `<expression> = <walk>.<column>` either way
/// round or a row comparison pairing several, leaving the others. The side
/// compared with each column, in the order of `columns`, `None` where a
/// column is compared with nothing.
fn walk_comparisons<'q>(
    conditions: &mut Vec<&'q Expr>,
    qualifier: &Ident,
    columns: &[&Ident],
) -> Option<Vec<&'q Expr>> {
    let mut compared: Vec<Option<&'q Expr>> = vec![None; columns.len()];
    conditions.retain(|condition| {
        let Some(pairs) = compared_with_walk(condition, qualifier, columns) else {
            return true;
        };
        let free = pairs.iter().enumerate().all(|(index, (position, _))| {
            compared[*position].is_none()
                && pairs[..index].iter().all(|(earlier, _)| earlier != position)
        });
        if !free {
            return true;
        }
        for (position, expression) in pairs {
            compared[position] = Some(expression);
        }
        false
    });
    compared.into_iter().collect()
}

/// The sides of `<left> = <right>` compared with the walk's `columns`
/// `qualifier` names, each beside the position of its column, a comparison
/// of two rows pairing their elements in order. `None` where a pair
/// compares nothing with a column of the walk.
fn compared_with_walk<'q>(
    condition: &'q Expr,
    qualifier: &Ident,
    columns: &[&Ident],
) -> Option<Vec<(usize, &'q Expr)>> {
    let Expr::BinaryOp { left, op: BinaryOperator::Eq, right } = unnest(condition) else {
        return None;
    };
    let pairs: Vec<(&Expr, &Expr)> = match (unnest(left), unnest(right)) {
        (Expr::Tuple(left), Expr::Tuple(right)) if left.len() == right.len() => {
            left.iter().zip(right).collect()
        }
        _ => vec![(left, right)],
    };
    pairs
        .into_iter()
        .map(|(left, right)| {
            columns.iter().enumerate().find_map(|(position, column)| {
                if names_column(right, qualifier, column, false) {
                    Some((position, left))
                } else if names_column(left, qualifier, column, false) {
                    Some((position, right))
                } else {
                    None
                }
            })
        })
        .collect()
}

/// Whether `condition` reads the row of the walk `qualifier` names, through a
/// name it qualifies or through one of `columns` named bare, which names the
/// walk's column unless `hiding`, the table a `LATERAL` edge reads, holds a
/// column of that name.
fn reads_walk_row<DB: DatabaseLike>(
    condition: &Expr,
    qualifier: &Ident,
    columns: &[&Ident],
    hiding: Option<&ArmTable<'_, '_, DB>>,
) -> bool {
    walk_expressions(condition, |expression| {
        let reads = match expression {
            Expr::Identifier(ident) => {
                columns.iter().any(|column| same_ident(ident, column))
                    && hiding.is_none_or(|table| table.column(expression).is_none())
            }
            Expr::CompoundIdentifier(parts) => {
                matches!(parts.as_slice(), [named, _] if same_ident(named, qualifier))
            }
            _ => false,
        };
        if reads { ControlFlow::Break(()) } else { ControlFlow::Continue(()) }
    })
    .is_break()
}

/// Whether two identifiers name the same object, as PostgreSQL folds them.
fn same_ident(left: &Ident, right: &Ident) -> bool {
    identifiers_match(
        &left.value,
        left.quote_style.is_some(),
        &right.value,
        right.quote_style.is_some(),
    )
}

/// The names of the columns of a walk or of a `LATERAL` step, the ones
/// `listed` declares, else the ones `first`, the first `SELECT` of its
/// query, returns. `None` where an item returns no name or two columns
/// share one.
fn walk_columns<'q>(
    listed: &'q [TableAliasColumnDef],
    first: Option<&'q Select>,
) -> Option<Vec<&'q Ident>> {
    let columns: Vec<&Ident> = if listed.is_empty() {
        first?
            .projection
            .iter()
            .map(|item| {
                match item {
                    SelectItem::ExprWithAlias { alias, .. } => Some(alias),
                    SelectItem::UnnamedExpr(expression) => {
                        match unnest(expression) {
                            Expr::Identifier(ident) => Some(ident),
                            Expr::CompoundIdentifier(parts) => parts.last(),
                            _ => None,
                        }
                    }
                    _ => None,
                }
            })
            .collect::<Option<_>>()?
    } else {
        listed
            .iter()
            .map(|column| column.data_type.is_none().then_some(&column.name))
            .collect::<Option<_>>()?
    };
    let distinct = columns.iter().enumerate().all(|(position, column)| {
        !columns[..position].iter().any(|earlier| same_ident(earlier, column))
    });
    distinct.then_some(columns)
}

/// The expression each item of `select` returns, `None` where one is a
/// wildcard.
fn projected_expressions(select: &Select) -> Option<Vec<&Expr>> {
    select
        .projection
        .iter()
        .map(|item| {
            match item {
                SelectItem::UnnamedExpr(expression)
                | SelectItem::ExprWithAlias { expr: expression, .. } => Some(expression),
                _ => None,
            }
        })
        .collect()
}

/// Whether two lists hold the same columns in the same order.
fn same_columns<C>(left: &[&C], right: &[&C]) -> bool {
    left.len() == right.len()
        && left.iter().zip(right).all(|(left, right)| core::ptr::eq(*left, *right))
}

/// Whether `select` filters rows with nothing but `FROM` and `WHERE`.
fn plain_select(select: &Select) -> bool {
    matches!(select.distinct, None | Some(Distinct::Distinct))
        && select.optimizer_hints.is_empty()
        && select.select_modifiers.is_none()
        && select.top.is_none()
        && select.exclude.is_none()
        && select.into.is_none()
        && select.lateral_views.is_empty()
        && select.prewhere.is_none()
        && select.connect_by.is_empty()
        && matches!(&select.group_by, GroupByExpr::Expressions(expressions, modifiers) if expressions.is_empty() && modifiers.is_empty())
        && select.cluster_by.is_empty()
        && select.distribute_by.is_empty()
        && select.sort_by.is_empty()
        && select.having.is_none()
        && select.named_window.is_empty()
        && select.qualify.is_none()
        && select.value_table_mode.is_none()
        && select.flavor == SelectFlavor::Standard
}

/// The parts of `conjunct` where it is shaped as a cap: `<operands> IN
/// (<subquery>)` with a row of operands, or `<test> IS NULL OR <operands> IN
/// (<subquery>)` either way round, the `IS NULL` test where written beside
/// the operands and the subquery.
fn cap_shape(conjunct: &Expr) -> Option<(Option<&Expr>, &Expr, &Query)> {
    fn membership(expression: &Expr) -> Option<(&Expr, &Query)> {
        let Expr::In { expr, target: InTarget::Subquery(subquery), negated: false, .. } =
            unnest(expression)
        else {
            return None;
        };
        Some((expr.as_ref(), subquery.as_ref()))
    }
    match unnest(conjunct) {
        Expr::BinaryOp { left, op: BinaryOperator::Or, right } => {
            [(left, right), (right, left)].into_iter().find_map(|(lift, tested)| {
                let lift = unnest(lift);
                let (operands, subquery) = membership(tested)?;
                matches!(lift, Expr::IsNull { .. }).then_some((Some(lift), operands, subquery))
            })
        }
        written => {
            let (operands, subquery) = membership(written)?;
            matches!(unnest(operands), Expr::Tuple(_)).then_some((None, operands, subquery))
        }
    }
}

/// The call of `(SELECT <function>(<arguments>))`.
fn projected_call(query: &Query) -> Option<Call<'_>> {
    let Expr::Function(call) = projected(query)? else { return None };
    Some(Call { name: &call.name, arguments: Some(&plain_arguments(call)?.args) })
}

/// The set of `(SELECT * FROM <function>(<arguments>) [<alias>])`, or of
/// `(SELECT * FROM <relation> [<alias>])`, the alias renaming columns or
/// not.
fn selected_call(query: &Query) -> Option<Call<'_>> {
    plain_body(query).and_then(star_call)
}

/// The set of `SELECT * FROM <function>(<arguments>) [<alias>]`, or of
/// `SELECT * FROM <relation> [<alias>]`, the alias renaming columns or not,
/// with nothing else written.
fn star_call(select: &Select) -> Option<Call<'_>> {
    let ([SelectItem::Wildcard(options)], [from]) =
        (select.projection.as_slice(), select.from.as_slice())
    else {
        return None;
    };
    let (name, alias, args) = aliased_relation(&from.relation)?;
    let args = args.map(|args| args.args.as_slice());
    let renamed = alias.is_none_or(|alias| {
        alias.at.is_none() && alias.columns.iter().all(|column| column.data_type.is_none())
    });
    (plain_select(select)
        && select.selection.is_none()
        && from.joins.is_empty()
        && renamed
        && *options == WildcardAdditionalOptions::default())
    .then_some(Call { name, arguments: args })
}

/// The call of a set compared with `arity` values, `(SELECT * FROM
/// <function>(<arguments>))` or, for one value, `(SELECT
/// <function>(<arguments>))`, which return the same column for a function
/// returning `SETOF` one type.
fn set_call(query: &Query, arity: usize) -> Option<Call<'_>> {
    selected_call(query).or_else(|| projected_call(query).filter(|_| arity == 1))
}

/// The literal a helper call passes as `argument`, written bare or, for a
/// string literal or `NULL`, cast with `CAST`, `::` or a type name before
/// it, beside the type it is cast to.
fn literal_argument(argument: &Expr) -> Option<(&Value, Option<&DataType>)> {
    match argument {
        Expr::Value(value) => Literal::of(&value.value).map(|_| (&value.value, None)),
        argument => {
            let (value, cast) = cast_literal(argument)?;
            matches!(Literal::of(value)?, Literal::Text(_) | Literal::Null)
                .then_some((value, Some(cast)))
        }
    }
}

/// The returned items, the function's name, the alias and the one argument
/// of `SELECT <items> FROM <function>(<argument>) [AS] <alias> (<column>
/// [<type>], ...)`.
type Recordset<'q> = (&'q [SelectItem], &'q ObjectName, &'q TableAlias, &'q Expr);

/// The parts of `select` where it selects from a function whose alias names
/// its columns, with nothing else written.
fn recordset(select: &Select) -> Option<Recordset<'_>> {
    let [from] = select.from.as_slice() else { return None };
    let (name, Some(alias), [FunctionArg::Unnamed(FunctionArgExpr::Expr(argument))]) =
        called_relation(&from.relation)?
    else {
        return None;
    };
    (plain_select(select)
        && select.selection.is_none()
        && from.joins.is_empty()
        && alias.at.is_none()
        && !alias.columns.is_empty())
    .then_some((select.projection.as_slice(), name, alias, argument))
}

/// The expression `(SELECT <expression>)` returns.
fn projected(query: &Query) -> Option<&Expr> {
    let SetExpr::Select(select) = query.body.as_ref() else { return None };
    let [SelectItem::UnnamedExpr(expression)] = select.projection.as_slice() else {
        return None;
    };
    (plain_query(query)
        && plain_select(select)
        && select.from.is_empty()
        && select.selection.is_none())
    .then_some(expression)
}

/// The `SELECT` `query` is, with nothing else written.
fn plain_body(query: &Query) -> Option<&Select> {
    let SetExpr::Select(select) = query.body.as_ref() else { return None };
    plain_query(query).then_some(select)
}

/// Whether a read of a set unpacked as `packing`, or of one value or a set
/// of rows where `packing` is `None`, keeps nothing for a request leaving
/// the setting unset. A read through `NULLIF(<read>, '')` reads `''` as
/// `NULL`, and `string_to_array('', <delimiter>)` is an empty array.
fn excludes_unset(read: &SettingRead, packing: Option<&SetPacking>) -> bool {
    read.empty_as_null || matches!(packing, Some(SetPacking::Delimited(_)))
}

/// The expression and the call of `SELECT <expression> FROM <function>()
/// [<alias>]`, the alias naming no column.
type OutputSelection<'q> = (&'q Expr, &'q ObjectName, Option<&'q TableAlias>);

/// The expression `query` selects from the one row a call passing no
/// argument hands its `FROM`, beside the call's name and alias.
fn output_selection(query: &Query) -> Option<OutputSelection<'_>> {
    let SetExpr::Select(select) = query.body.as_ref() else { return None };
    let ([SelectItem::UnnamedExpr(expression)], [from]) =
        (select.projection.as_slice(), select.from.as_slice())
    else {
        return None;
    };
    let (name, alias, []) = called_relation(&from.relation)? else { return None };
    (plain_query(query)
        && plain_select(select)
        && select.selection.is_none()
        && from.joins.is_empty()
        && alias.is_none_or(|alias| alias.columns.is_empty()))
    .then_some((expression, name, alias))
}

/// Replaces each name of a column of the row a function returns, bare or
/// qualified by `qualifier`, with what the output parameter of that name
/// holds, cast to its type unless the expression casts to that type itself.
/// Breaks with `None` on a subquery, which resolves names in scopes of its
/// own, and on a name no output answers, and with the refusal where the
/// output holds no one expression.
struct OutputSubstitution<'o> {
    qualifier: &'o Ident,
    outputs: &'o [(&'o ReturnedValue, DataType)],
}

impl VisitorMut for OutputSubstitution<'_> {
    type Break = Option<OutputRefusal>;

    fn pre_visit_query(&mut self, _query: &mut Query) -> ControlFlow<Self::Break> {
        ControlFlow::Break(None)
    }

    fn post_visit_expr(&mut self, expression: &mut Expr) -> ControlFlow<Self::Break> {
        let column = match expression {
            Expr::Identifier(column) => column,
            Expr::CompoundIdentifier(parts) => {
                match parts.as_slice() {
                    [qualifier, column] if same_ident(qualifier, self.qualifier) => column,
                    _ => return ControlFlow::Break(None),
                }
            }
            _ => return ControlFlow::Continue(()),
        };
        let quoted = column.quote_style.is_some();
        let Some((output, declared)) = self
            .outputs
            .iter()
            .find(|(output, _)| identifiers_match(output.name(), true, &column.value, quoted))
        else {
            return ControlFlow::Break(None);
        };
        let held = match output.output() {
            ReturnedOutput::Expression(held) => held.as_ref().clone(),
            ReturnedOutput::Null => Expr::value(Value::Null),
            ReturnedOutput::Several => {
                return ControlFlow::Break(Some(OutputRefusal::Several {
                    output: output.name().to_string(),
                }));
            }
            ReturnedOutput::Unread => {
                return ControlFlow::Break(Some(OutputRefusal::Unread {
                    output: output.name().to_string(),
                }));
            }
        };
        // A setting read is already `text`, so a `text` output holding one
        // converts nothing, and an uncast value of another type reads as no
        // setting with or without the cast.
        let converted = match &held {
            Expr::Cast {
                kind: CastKind::Cast | CastKind::DoubleColon,
                data_type,
                format: None,
                ..
            } => data_type == declared,
            _ => PgType::of(declared) == PgType::of(&DataType::Text),
        };
        *expression = if converted {
            held
        } else {
            Expr::Cast {
                kind: CastKind::DoubleColon,
                expr: Box::new(held),
                data_type: declared.clone(),
                format: None,
            }
        };
        ControlFlow::Continue(())
    }
}

/// The subquery of `ARRAY(<query>)`, a constructor no function shadows.
fn array_constructor(call: &Function) -> Option<&Query> {
    let FunctionArguments::Subquery(query) = &call.args else { return None };
    let [ObjectNamePart::Identifier(name)] = call.name.0.as_slice() else { return None };
    (name.quote_style.is_none() && name.value.eq_ignore_ascii_case("array")).then_some(query)
}

/// The compared value and the subquery of `<value> NOT IN (<query>)`, also
/// written `NOT (<value> IN (<query>))`, `<value> <> ALL (<set>)` or `NOT
/// (<value> = ANY (<set>))`, which PostgreSQL evaluates alike, `NULL`
/// included. `<value>` is one value or a row of them, and `<set>` is
/// `(<query>)`, or `ARRAY(<query>)` for one value.
fn excluded_operands(conjunct: &Expr) -> Option<(&Expr, &Query)> {
    fn set_query<'e>(compared: &Expr, set: &'e Expr) -> Option<&'e Query> {
        match unnest(set) {
            Expr::Subquery(query) => Some(query),
            Expr::Function(call) if !matches!(unnest(compared), Expr::Tuple(_)) => {
                array_constructor(call)
            }
            _ => None,
        }
    }
    match unnest(conjunct) {
        Expr::UnaryOp { op: UnaryOperator::Not, expr } => {
            match unnest(expr) {
                Expr::In { expr, target: InTarget::Subquery(query), negated: false, .. } => {
                    Some((expr, query))
                }
                Expr::AnyOp { left, compare_op: BinaryOperator::Eq, right, .. } => {
                    Some((left, set_query(left, right)?))
                }
                _ => None,
            }
        }
        Expr::In { expr, target: InTarget::Subquery(query), negated: true, .. } => {
            Some((expr, query))
        }
        Expr::AllOp { left, compare_op: BinaryOperator::NotEq, right } => {
            Some((left, set_query(left, right)?))
        }
        _ => None,
    }
}

/// The operand `condition` tests against a list, the list, and whether the
/// test is `NOT IN`: `<expr> [NOT] IN (<list>)`, or `<expr> = ANY
/// (ARRAY[<list>])` and `<expr> <> ALL (ARRAY[<list>])`, the forms
/// PostgreSQL stores those two as.
fn listed(condition: &Expr) -> Option<(&Expr, &[Expr], bool)> {
    fn elements(array: &Expr) -> Option<&[Expr]> {
        match unnest(array) {
            Expr::Array(array) => Some(array.elem.as_slice()),
            _ => None,
        }
    }
    match unnest(condition) {
        Expr::In { expr, target: InTarget::List(list), negated, .. } => {
            Some((expr, list, *negated))
        }
        Expr::AnyOp { left, compare_op: BinaryOperator::Eq, right, .. } => {
            Some((left, elements(right)?, false))
        }
        Expr::AllOp { left, compare_op: BinaryOperator::NotEq, right } => {
            Some((left, elements(right)?, true))
        }
        _ => None,
    }
}

/// The arguments of `call`, where it is a plain call writing nothing but its
/// argument list.
fn plain_arguments(call: &Function) -> Option<&FunctionArgumentList> {
    let FunctionArguments::List(list) = &call.args else { return None };
    let plain = call.filter.is_none()
        && call.over.is_none()
        && call.null_treatment.is_none()
        && call.within_group.is_empty()
        && call.keep.is_none()
        && matches!(call.parameters, FunctionArguments::None)
        && list.duplicate_treatment.is_none()
        && list.clauses.is_empty();
    plain.then_some(list)
}

/// The schema `table` lives in, `public` for one stored without a qualifier.
fn table_schema<T: TableLike>(table: &T) -> (&str, bool) {
    table
        .table_schema()
        .map_or(("public", false), |schema| (schema, table.table_schema_is_quoted()))
}

/// The schema `view` lives in, `public` for one declared without a
/// qualifier.
fn view_schema<V: ViewLike>(view: &V) -> (&str, bool) {
    view.view_schema().map_or(("public", false), |schema| (schema, view.view_schema_is_quoted()))
}

/// The schema a function's `target` name lives in, `public` for one stored
/// without a qualifier.
fn function_schema<'t>(target: &'t TargetName<'_>) -> (&'t str, bool) {
    target.schema().map_or(("public", false), |schema| (schema, target.schema_is_quoted()))
}

/// `expression` without the parentheses and the scalar subqueries `(SELECT
/// <expression>)` writing nothing else around it, each returning one row
/// holding the value, `NULL` included.
fn scalar(mut expression: &Expr) -> &Expr {
    loop {
        expression = match expression {
            Expr::Nested(inner) => inner,
            Expr::Subquery(query) => {
                let Some(projected) = projected(query) else { return expression };
                projected
            }
            _ => return expression,
        };
    }
}

/// The terms `expression` joins with `AND`.
fn conjunction<'q>(expression: &'q Expr, terms: &mut Vec<&'q Expr>) {
    match unnest(expression) {
        Expr::BinaryOp { left, op: BinaryOperator::And, right } => {
            conjunction(left, terms);
            conjunction(right, terms);
        }
        term => terms.push(term),
    }
}

/// `terms` joined by `AND`, `None` where there are none, each term joining
/// others by `OR` written in parentheses.
fn conjoined<'q>(terms: impl Iterator<Item = &'q Expr>) -> Option<Expr> {
    terms
        .map(|term| {
            match term {
                Expr::BinaryOp { op: BinaryOperator::Or, .. } => {
                    Expr::Nested(Box::new(term.clone()))
                }
                term => term.clone(),
            }
        })
        .reduce(|left, right| {
            Expr::BinaryOp { left: Box::new(left), op: BinaryOperator::And, right: Box::new(right) }
        })
}

/// The terms `expression` joins with `OR`.
fn disjunction<'q>(expression: &'q Expr, terms: &mut Vec<&'q Expr>) {
    match unnest(expression) {
        Expr::BinaryOp { left, op: BinaryOperator::Or, right } => {
            disjunction(left, terms);
            disjunction(right, terms);
        }
        term => terms.push(term),
    }
}

/// The foreign keys of `table` whose one host column is `column`.
fn single_column_foreign_keys<'db, DB: DatabaseLike>(
    table: &'db DB::Table,
    column: &'db DB::Column,
    database: &'db DB,
) -> Result<Vec<&'db DB::ForeignKey>, LookupError> {
    let mut foreign_keys = Vec::new();
    for foreign_key in table.foreign_keys(database)? {
        let mut host = foreign_key.host_columns(database)?;
        if host.next().is_some_and(|host| core::ptr::eq(host, column)) && host.next().is_none() {
            foreign_keys.push(foreign_key);
        }
    }
    Ok(foreign_keys)
}

/// The table `foreign_key` references and its primary key, column by column
/// beside `columns`, where the key holds each of `columns` at the position
/// of a different column of that primary key and `columns` cover it.
fn primary_reference<'db, DB: DatabaseLike>(
    foreign_key: &'db DB::ForeignKey,
    columns: &[&'db DB::Column],
    database: &'db DB,
) -> Result<Option<PrimaryReference<'db, DB>>, LookupError> {
    let mut key: Vec<&'db DB::Column> = Vec::with_capacity(columns.len());
    for column in columns {
        let Some(referenced_column) =
            foreign_key.referenced_column_for_host_column(database, column)?
        else {
            return Ok(None);
        };
        if key.iter().any(|held| core::ptr::eq(*held, referenced_column)) {
            return Ok(None);
        }
        key.push(referenced_column);
    }
    let referenced = foreign_key.referenced_table(database)?;
    let mut primary_columns = 0;
    let covered = referenced.primary_key_columns(database)?.all(|primary| {
        primary_columns += 1;
        key.iter().any(|held| core::ptr::eq(*held, primary))
    });
    Ok((covered && primary_columns == key.len()).then_some((referenced, key)))
}

/// The subquery of `NOT EXISTS (<query>)`, also written `NOT (EXISTS
/// (<query>))`.
fn not_exists(condition: &Expr) -> Option<&Query> {
    match unnest(condition) {
        Expr::Exists { subquery, negated: true } => Some(subquery),
        Expr::UnaryOp { op: UnaryOperator::Not, expr } => {
            let Expr::Exists { subquery, negated: false } = unnest(expr) else { return None };
            Some(subquery)
        }
        _ => None,
    }
}

/// The rows `EXISTS (<query>)` tests, `SELECT <literal>` or `SELECT *` from
/// one relation under a condition.
struct Tested<'q> {
    select: &'q Select,
    relation: &'q TableFactor,
    selection: &'q Expr,
    /// Whether the query selects `*`. `EXISTS` reads no value of a row, but
    /// `*` still needs `SELECT` on every column.
    reads_every_column: bool,
}

/// The rows `query` tests, `None` where it is written in any other shape.
fn tested_rows(query: &Query) -> Option<Tested<'_>> {
    let SetExpr::Select(select) = query.body.as_ref() else { return None };
    let ([item], [from], Some(selection)) =
        (select.projection.as_slice(), select.from.as_slice(), &select.selection)
    else {
        return None;
    };
    let reads_every_column = match item {
        SelectItem::UnnamedExpr(Expr::Value(value)) if Literal::of(&value.value).is_some() => false,
        SelectItem::Wildcard(options) if *options == WildcardAdditionalOptions::default() => true,
        _ => return None,
    };
    (plain_query(query) && plain_select(select) && from.joins.is_empty()).then_some(Tested {
        select,
        relation: &from.relation,
        selection,
        reads_every_column,
    })
}

/// The equality `conjunct` writes between a column of the blocking table
/// and a column of the arm's, if it writes one. A name both tables hold
/// names the blocking table's, as PostgreSQL resolves it in the subquery.
fn correlation<'db, DB: DatabaseLike>(
    table: &ArmTable<'_, 'db, DB>,
    blocker: &ArmTable<'_, 'db, DB>,
    conjunct: &Expr,
) -> Option<Correlation<'db, DB, &'db DB::Column>> {
    let Expr::BinaryOp { left, op: BinaryOperator::Eq, right } = unnest(conjunct) else {
        return None;
    };
    [(left, right), (right, left)].into_iter().find_map(|(blocking, arm)| {
        let blocking_column = blocker.column(blocking)?;
        let arm_column = table.column(arm).filter(|_| blocker.column(arm).is_none())?;
        Some(Correlation { blocking_column, arm_column })
    })
}

/// Whether `condition` names a column of the arm's table anywhere, a name
/// the blocking table holds naming the blocking table's.
fn reads_arm<DB: DatabaseLike>(
    table: &ArmTable<'_, '_, DB>,
    blocker: &ArmTable<'_, '_, DB>,
    condition: &Expr,
) -> bool {
    walk_expressions(condition, |expression| {
        if blocker.column(expression).is_none() && table.column(expression).is_some() {
            ControlFlow::Break(())
        } else {
            ControlFlow::Continue(())
        }
    })
    .is_break()
}

/// The `ON` condition of an inner `join`, the one spelling of a join an arm
/// reads.
fn join_condition(join: &Join) -> Option<&Expr> {
    let (JoinOperator::Join(JoinConstraint::On(on)) | JoinOperator::Inner(JoinConstraint::On(on))) =
        &join.join_operator
    else {
        return None;
    };
    Some(on)
}

/// The indexes in `rows` of the rows whose columns `node` names, each once,
/// `None` where it names bare a column two of them hold, which PostgreSQL
/// refuses as ambiguous.
fn rows_named<DB: DatabaseLike, N: walk::Walk + ?Sized>(
    rows: &[ArmTable<'_, '_, DB>],
    node: &N,
) -> Option<Vec<usize>> {
    let mut named = Vec::new();
    let walked = walk_expressions(node, |expression| {
        if !matches!(expression, Expr::Identifier(_) | Expr::CompoundIdentifier(_)) {
            return ControlFlow::Continue(());
        }
        let mut holding = rows
            .iter()
            .enumerate()
            .filter(|(_, row)| row.column(expression).is_some())
            .map(|(index, _)| index);
        match (holding.next(), holding.next()) {
            (_, Some(_)) => return ControlFlow::Break(()),
            (Some(index), None) if !named.contains(&index) => named.push(index),
            _ => {}
        }
        ControlFlow::Continue(())
    });
    walked.is_continue().then_some(named)
}

/// Whether `columns` hold every column of the primary key of `table`, or of
/// a valid unique key of it over plain columns with no predicate.
fn holds_key<'db, DB: DatabaseLike>(
    table: &'db DB::Table,
    columns: &[&'db DB::Column],
    database: &'db DB,
) -> Result<bool, LookupError> {
    let held = |key: &mut dyn Iterator<Item = &'db DB::Column>| {
        let mut key = key.peekable();
        key.peek().is_some()
            && key.all(|column| columns.iter().any(|held| core::ptr::eq(*held, column)))
    };
    if held(&mut table.primary_key_columns(database)?) {
        return Ok(true);
    }
    for index in table.unique_indices(database)? {
        if plain_key(index, database)? && held(&mut index.columns(database)?) {
            return Ok(true);
        }
    }
    for index in table.indices(database)?.filter(|index| index.is_unique()) {
        if index.is_valid(database)?
            && plain_key(index, database)?
            && held(&mut index.columns(database)?)
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Whether `index` is over plain columns with no predicate.
fn plain_key<I: IndexLike>(index: &I, database: &I::DB) -> Result<bool, LookupError> {
    Ok(index.predicate().is_none() && index.is_simple(database)?)
}
