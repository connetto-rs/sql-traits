//! Code a PL/pgSQL body may run without writing it, such as a function a
//! domain's checks call, an operator whose function lies outside
//! `pg_catalog`, a relation whose view, rules, policies or triggers run
//! functions, and a portal the caller opened.

use alloc::{
    borrow::ToOwned,
    format,
    string::{String, ToString},
    vec::Vec,
};
use core::{ops::ControlFlow, ptr};

use sqlparser::ast::{Expr, Join, ObjectName, Query, Select, SetExpr, TableFactor, Visitor};
use sqlparser_plpgsql::embedded::{
    Block, DeclarationKind, DeclaredType, IntoTargets, Node, NodeKind, Target,
};

use super::{
    callee_path::call_outside_catalog,
    dynamic_sites::{SettingCall, setting_call},
};
use crate::{
    errors::LookupError,
    structs::{
        ExpressionContext, IdentifierCase, JoinComparison, OperandType, OperatorResolution,
        PlPgSqlSite, TargetName, TypeKind, binary_operator_name, column_type, for_each_case_value,
        is_row, prefix_operator_name,
    },
    traits::{
        ColumnLike, DataTypeLike, DatabaseLike, DomainLike, FunctionLike, OperatorLike, TableLike,
        UserDefinedTypeKind, UserDefinedTypeLike, ViewLike,
    },
    utils::{
        call_sites::for_each_call,
        object_name::{PG_CATALOG, object_name_last_part},
        walk::{Walk, walk, walk_expressions},
    },
};

/// The `pg_catalog` functions that scan a relation, a schema, a database
/// or a portal the caller opened, which runs the views, policies and
/// queries behind them.
const SCANNING: [&str; 11] = [
    "table_to_xml",
    "table_to_xmlschema",
    "table_to_xml_and_xmlschema",
    "schema_to_xml",
    "schema_to_xmlschema",
    "schema_to_xml_and_xmlschema",
    "database_to_xml",
    "database_to_xmlschema",
    "database_to_xml_and_xmlschema",
    "cursor_to_xml",
    "cursor_to_xmlschema",
];

/// The operators PostgreSQL applies without the SQL writing them, for `IN`,
/// `BETWEEN`, `LIKE`, `SIMILAR TO`, `CASE`, `NULLIF`, `IS DISTINCT FROM`,
/// sorting, grouping and set operations.
const IMPLIED: [&str; 12] =
    ["=", "<>", "<", ">", "<=", ">=", "~~", "~~*", "!~~", "!~~*", "~", "!~"];

/// What in a database runs functions outside `pg_catalog`, or sets a
/// setting, where a body only names a type or an operator.
pub(super) struct OutsideCode<'db, DB: DatabaseLike> {
    database: &'db DB,
    /// The operators that lie, or whose function lies, outside `pg_catalog`,
    /// or whose function is unknown.
    operators: Vec<&'db DB::Operator>,
    /// The names of every operator, each once, or `None` when the database
    /// lists none.
    known: Option<Vec<String>>,
    /// The first of `operators` comparing a type outside `pg_catalog`, by
    /// name, with the types that are or hold one so compared. PostgreSQL
    /// picks the comparison of a sort, a grouping, a set operation or the
    /// elements of an array, a row or a range by type, on any path.
    compared: Option<(String, HeldTypes)>,
    /// The types holding a domain whose checks may run such code or call
    /// `set_config`.
    pub(super) types: HeldTypes,
}

impl<'db, DB: DatabaseLike> OutsideCode<'db, DB> {
    /// What in `database` runs code outside `pg_catalog`.
    pub(super) fn of(database: &'db DB) -> Self {
        let mut operators = Vec::new();
        let known = database.operators().map(|listed| {
            let mut known = Vec::new();
            for operator in listed {
                let name = operator.target_name();
                let catalog = name.schema() == Some(PG_CATALOG)
                    && operator.implementation(database).is_some_and(|function| {
                        function.target_name().schema() == Some(PG_CATALOG)
                    });
                if !catalog {
                    operators.push(operator);
                }
                once(&mut known, name.name());
            }
            known
        });
        let compared = compared_types(&operators, database);
        let types = HeldTypes { types: Vec::new() };
        let mut code = Self { database, operators, known, compared, types };
        code.types = HeldTypes::holding(database, Vec::new(), |domain| {
            domain.check_expressions().any(|check| {
                let context = || {
                    let value = column_type(database, domain.data_type(database));
                    ExpressionContext::for_value(check, value, database, database.identifier_case())
                };
                call_outside_catalog(check, database).is_some()
                    || !matches!(code.operator_in(check, context), Ok(None))
                    || sets_setting(check)
            })
        });
        code
    }

    /// The first operator `node`, typed by `context`, applies, by writing it
    /// or through a form that compares, that may run a function outside
    /// `pg_catalog`, or that no operator of the database is named.
    ///
    /// An application whose operator the types and the path decide counts
    /// for that operator alone. Any other counts when the path reaches an
    /// operator of its name outside `pg_catalog`.
    ///
    /// # Errors
    ///
    /// Returns the errors of `context` and the lookup errors typing a node
    /// of `node` returns.
    pub(super) fn operator_in<'query, N: Walk + ?Sized>(
        &self,
        node: &N,
        context: impl FnOnce() -> Result<ExpressionContext<'query, 'db, DB>, LookupError>,
    ) -> Result<Option<String>, LookupError>
    where
        'db: 'query,
    {
        let unnamed = walk_expressions(node, |expression| {
            match written_operator(expression) {
                Some(name) if !self.names(name.name()) => {
                    ControlFlow::Break(name.name().to_owned())
                }
                _ => ControlFlow::Continue(()),
            }
        });
        if let ControlFlow::Break(name) = unnamed {
            return Ok(Some(name));
        }
        if self.operators.is_empty() {
            return Ok(None);
        }
        let context = context()?;
        match walk(node, &mut Applications { outside: self, context: &context }) {
            ControlFlow::Break(found) => found.map(Some),
            ControlFlow::Continue(()) => Ok(None),
        }
    }

    /// The `=` by which a simple `CASE` statement among `nodes` compares its
    /// subject with a value, both evaluated by `sites`, when it may run a
    /// function outside `pg_catalog`.
    ///
    /// # Errors
    ///
    /// Returns the lookup errors typing the subject or a value returns.
    pub(super) fn case_in(
        &self,
        nodes: &[&Node],
        sites: &[PlPgSqlSite<'_, 'db, DB>],
        case: IdentifierCase,
    ) -> Result<Option<String>, LookupError> {
        let mut found = None;
        if self.operators.is_empty() {
            return Ok(found);
        }
        for_each_case_value(
            nodes,
            sites,
            case,
            |_, (subject_context, subject), (context, value)| {
                let equal = TargetName::new("=", false);
                let (left, right) = (subject_context.type_of(subject)?, context.type_of(value)?);
                if self.runs(context, &equal, &context.equality(&left, &right)) {
                    found = Some(equal.name().to_owned());
                }
                Ok(())
            },
        )
        .map(|()| found)
    }

    /// Whether an operator is named `name`.
    fn names(&self, name: &str) -> bool {
        self.known.as_ref().is_some_and(|known| known.iter().any(|held| held == name))
    }

    /// Whether applying `name` where `context` resolves it as `resolution`
    /// may run a function outside `pg_catalog`.
    fn runs(
        &self,
        context: &ExpressionContext<'_, 'db, DB>,
        name: &TargetName<'_>,
        resolution: &OperatorResolution<'db, DB>,
    ) -> bool {
        match resolution {
            OperatorResolution::Selected(selected) => {
                self.operators.iter().any(|held| ptr::eq(*held, selected.operator()))
            }
            _ => self.reaches(context, name),
        }
    }

    /// Whether `name` reaches, where `context` looks it up, an operator
    /// running a function outside `pg_catalog`.
    fn reaches(&self, context: &ExpressionContext<'_, 'db, DB>, name: &TargetName<'_>) -> bool {
        self.operators.iter().any(|held| context.reaches_operator(name, *held))
    }

    /// The first operator evaluating `expression` itself applies that may
    /// run a function outside `pg_catalog`, or one comparing its value may
    /// apply.
    fn applied_by(
        &self,
        context: &ExpressionContext<'_, 'db, DB>,
        expression: &Expr,
    ) -> Result<Option<String>, LookupError> {
        let applied = match context.operators(expression)? {
            Some(applications) => {
                applications
                    .iter()
                    .find(|applied| self.runs(context, applied.name(), applied.resolution()))
                    .map(|applied| applied.name().name().to_owned())
            }
            None => self.underived(context, expression),
        };
        // The fields of a row are expressions of their own.
        if applied.is_some() || is_row(expression) {
            return Ok(applied);
        }
        Ok(self.comparing(&context.type_of(expression)?))
    }

    /// The first operator `expression`, whose applications `context` does
    /// not derive, may apply that reaches one running a function outside
    /// `pg_catalog`.
    fn underived(
        &self,
        context: &ExpressionContext<'_, 'db, DB>,
        expression: &Expr,
    ) -> Option<String> {
        let names = match expression {
            Expr::In { .. }
            | Expr::Between { .. }
            | Expr::Like { .. }
            | Expr::ILike { .. }
            | Expr::IsDistinctFrom(..)
            | Expr::IsNotDistinctFrom(..)
            | Expr::Case { operand: Some(_), .. } => {
                IMPLIED.iter().map(|name| TargetName::new(name, false)).collect()
            }
            _ => Vec::from_iter(written_operator(expression)),
        };
        names
            .into_iter()
            .find(|name| self.reaches(context, name))
            .map(|name| name.name().to_owned())
    }

    /// The operator comparing values of `operand_type` by their type may
    /// run outside `pg_catalog`, any for a type that tells nothing of the
    /// values.
    fn comparing(&self, operand_type: &OperandType<'_>) -> Option<String> {
        let (operator, types) = self.compared.as_ref()?;
        let compares = match operand_type {
            OperandType::Known { type_name, .. } => {
                types.names_type(type_name.name())
                    || self.database.type_facts(type_name.clone()).is_some_and(|facts| {
                        match facts.kind() {
                            Some(TypeKind::Pseudo) => type_name.name() != "void",
                            Some(TypeKind::Multirange) => type_name.schema() != Some(PG_CATALOG),
                            _ => false,
                        }
                    })
            }
            OperandType::Unknown => true,
            OperandType::UntypedLiteral | OperandType::Sqlite { .. } => false,
        };
        compares.then(|| operator.clone())
    }
}

/// The operator `expression` writes, `None` for one that writes none.
fn written_operator(expression: &Expr) -> Option<TargetName<'_>> {
    match expression {
        Expr::BinaryOp { op, .. }
        | Expr::AnyOp { compare_op: op, .. }
        | Expr::AllOp { compare_op: op, .. } => binary_operator_name(op),
        Expr::UnaryOp { op, .. } => {
            prefix_operator_name(*op).map(|name| TargetName::new(name, false))
        }
        _ => None,
    }
}

/// The first of `operators` comparing a type outside `pg_catalog`, by name,
/// with the types that are or hold one so compared, `None` when there is
/// none.
fn compared_types<DB: DatabaseLike>(
    operators: &[&DB::Operator],
    database: &DB,
) -> Option<(String, HeldTypes)> {
    let mut first = None;
    let mut seeds = Vec::new();
    for operator in operators {
        let name = operator.target_name();
        if !IMPLIED.contains(&name.name()) {
            continue;
        }
        let operands = [operator.left_type(database), operator.right_type(database)];
        for operand in operands.into_iter().flatten() {
            if operand.schema() != Some(PG_CATALOG) {
                first.get_or_insert_with(|| name.name().to_owned());
                once(&mut seeds, &base_name(operand.name()));
            }
        }
    }
    let first = first?;
    // The subtype of a range is not read here, so it may be any type found.
    for held in database.user_defined_types() {
        if held.kind() == UserDefinedTypeKind::Range {
            once(&mut seeds, &base_name(held.name()));
        }
    }
    Some((first, HeldTypes::holding(database, seeds, |_| false)))
}

/// Breaks with the first operator a walk finds that may run a function
/// outside `pg_catalog`.
struct Applications<'walk, 'query, 'db, DB: DatabaseLike> {
    outside: &'walk OutsideCode<'db, DB>,
    context: &'walk ExpressionContext<'query, 'db, DB>,
}

impl<DB: DatabaseLike> Applications<'_, '_, '_, DB> {
    /// The `=` a `USING` or `NATURAL` join among `joins` applies, when it
    /// may run a function outside `pg_catalog`.
    fn merging(&self, joins: &[Join]) -> Result<Option<String>, LookupError> {
        let equal = TargetName::new("=", false);
        for join in joins {
            let merged = self.context.join_comparisons(join)?;
            let mut resolutions = merged.iter().flatten().map(JoinComparison::operator);
            if resolutions.any(|resolution| self.outside.runs(self.context, &equal, resolution)) {
                return Ok(Some(equal.name().to_owned()));
            }
        }
        Ok(None)
    }

    /// The operator comparing an output of `query` by its type may run
    /// outside `pg_catalog`.
    fn output(&self, query: &Query) -> Result<Option<String>, LookupError> {
        let types = self.context.output_types(query)?;
        Ok(types.iter().find_map(|output| self.outside.comparing(output)))
    }
}

impl<DB: DatabaseLike> Visitor for Applications<'_, '_, '_, DB> {
    type Break = Result<String, LookupError>;

    fn pre_visit_expr(&mut self, expression: &Expr) -> ControlFlow<Self::Break> {
        found(self.outside.applied_by(self.context, expression))
    }

    fn pre_visit_query(&mut self, query: &Query) -> ControlFlow<Self::Break> {
        found(self.output(query))
    }

    fn pre_visit_select(&mut self, select: &Select) -> ControlFlow<Self::Break> {
        select.from.iter().try_for_each(|from| found(self.merging(&from.joins)))
    }

    fn pre_visit_table_factor(&mut self, factor: &TableFactor) -> ControlFlow<Self::Break> {
        match factor {
            TableFactor::NestedJoin { table_with_joins, .. } => {
                found(self.merging(&table_with_joins.joins))
            }
            _ => ControlFlow::Continue(()),
        }
    }
}

/// Breaks with the operator or the error `answer` holds.
fn found(answer: Result<Option<String>, LookupError>) -> ControlFlow<Result<String, LookupError>> {
    answer.transpose().map_or(ControlFlow::Continue(()), ControlFlow::Break)
}

/// The types that are, hold, or are an array of a domain or another type of
/// some kind, together with the tables, composite types and views holding
/// one at any depth.
pub(super) struct HeldTypes {
    /// The names, unqualified and lowercase, of the types, domains, tables,
    /// composite types and views found.
    types: Vec<String>,
}

impl HeldTypes {
    /// The types of `database` holding a domain of any kind, whose checks
    /// and `NOT NULL` may refuse a value.
    pub(super) fn every<DB: DatabaseLike>(database: &DB) -> Self {
        Self::holding(database, Vec::new(), |_| true)
    }

    /// The types of `database` that are one of `types` or hold one, or hold
    /// a domain `kind` admits.
    fn holding<DB: DatabaseLike>(
        database: &DB,
        types: Vec<String>,
        kind: impl Fn(&DB::Domain) -> bool,
    ) -> Self {
        let mut found = Self { types };
        let mut domains: Vec<_> = database.domains().collect();
        let mut tables: Vec<_> = database.tables().collect();
        let mut composites: Vec<_> = database.user_defined_types().collect();
        let mut views: Vec<_> = database.views().collect();
        // Each pass adds the domains, tables, composite types and views
        // holding a type the passes before found, until one adds none.
        loop {
            let before = found.types.len();
            domains.retain(|domain| {
                let holds =
                    kind(domain) || found.names_type(&domain.data_type(database).name(database));
                if holds {
                    once(&mut found.types, &base_name(domain.name()));
                }
                !holds
            });
            tables.retain(|table| {
                let holds = table.columns(database).map_or(true, |mut columns| {
                    columns
                        .any(|column| found.names_type(&column.data_type(database).name(database)))
                });
                if holds {
                    once(&mut found.types, &base_name(table.table_name()));
                }
                !holds
            });
            composites.retain(|composite| {
                let holds = composite.attributes(database).is_some_and(|mut fields| {
                    fields.any(|field| found.names_type(&field.data_type().name(database)))
                });
                if holds {
                    once(&mut found.types, &base_name(composite.name()));
                }
                !holds
            });
            // A view's row type holds the types its query outputs, which
            // are not read here, so it may hold any type found.
            if !found.types.is_empty() {
                for view in views.drain(..) {
                    once(&mut found.types, &base_name(view.view_name()));
                }
            }
            if found.types.len() == before {
                return found;
            }
        }
    }

    /// Whether the type written `name` may be, hold, or be an array of a
    /// type found.
    pub(super) fn names_type(&self, name: &str) -> bool {
        self.types.contains(&base_name(name))
    }

    /// The first type found that `node` casts to, as written.
    pub(super) fn cast_in<N: Walk + ?Sized>(&self, node: &N) -> Option<String> {
        let cast = walk_expressions(node, |expression| {
            let data_type = match expression {
                Expr::Cast { data_type, .. } => data_type,
                Expr::TypedString(typed) => &typed.data_type,
                _ => return ControlFlow::Continue(()),
            };
            let written = data_type.to_string();
            if self.names_type(&written) {
                ControlFlow::Break(written)
            } else {
                ControlFlow::Continue(())
            }
        });
        match cast {
            ControlFlow::Break(written) => Some(written),
            ControlFlow::Continue(()) => None,
        }
    }

    /// The first type found that `function`'s parameters or the
    /// declarations of `blocks` name, as written. Assigning a value of such
    /// a type, a `NULL` included, runs the checks.
    pub(super) fn declared_in<DB: DatabaseLike>(
        &self,
        function: &DB::Function,
        blocks: &[&Block],
        database: &DB,
    ) -> Option<String> {
        if let Some(name) =
            function.argument_type_names(database).find(|name| self.names_type(name))
        {
            return Some(name.into_owned());
        }
        blocks.iter().flat_map(|block| &block.declarations).find_map(|declaration| {
            let declared = match &declaration.kind {
                DeclarationKind::Variable(variable) => Vec::from([&variable.data_type]),
                DeclarationKind::Cursor(cursor) => {
                    cursor.parameters.iter().map(|parameter| &parameter.data_type).collect()
                }
                DeclarationKind::Alias(_) => Vec::new(),
            };
            declared.into_iter().find_map(|declared| self.declared_type(declared, database))
        })
    }

    /// `declared`, as written, when it names a type found. A `%TYPE` or
    /// `%ROWTYPE` of a relation the database does not hold may name any type.
    fn declared_type<DB: DatabaseLike>(
        &self,
        declared: &DeclaredType,
        database: &DB,
    ) -> Option<String> {
        let (runs, written) = match declared {
            DeclaredType::Data(data_type) => {
                let written = data_type.to_string();
                (self.names_type(&written), written)
            }
            DeclaredType::RowType { of, .. } => {
                (self.relation_runs(of, database), format!("{of}%ROWTYPE"))
            }
            // A single name is a variable or parameter, whose own type is
            // read where it is declared.
            DeclaredType::ColumnType { of, .. } => {
                let relation = of.0.split_last().map(|(_, relation)| ObjectName(relation.to_vec()));
                let runs = relation.is_some_and(|relation| {
                    !relation.0.is_empty() && self.relation_runs(&relation, database)
                });
                (runs, format!("{of}%TYPE"))
            }
        };
        runs.then_some(written)
    }

    /// Whether the relation `name` names holds a type found, or the database
    /// holds no table of that name while a type was found.
    fn relation_runs<DB: DatabaseLike>(&self, name: &ObjectName, database: &DB) -> bool {
        if self.types.is_empty() {
            return false;
        }
        let Some((relation, _)) = object_name_last_part(name) else { return true };
        let relation = base_name(relation);
        self.types.contains(&relation)
            || !database.tables().any(|table| base_name(table.table_name()) == relation)
    }
}

/// The first relation `node` reads, as written, through a name or a `TABLE`
/// query.
pub(super) fn relation_read<N: Walk + ?Sized>(node: &N) -> Option<String> {
    match walk(node, &mut Relations) {
        ControlFlow::Break(relation) => Some(relation),
        ControlFlow::Continue(()) => None,
    }
}

/// Breaks with the first relation a walk meets.
struct Relations;

impl Visitor for Relations {
    type Break = String;

    fn pre_visit_relation(&mut self, relation: &ObjectName) -> ControlFlow<String> {
        ControlFlow::Break(relation.to_string())
    }

    fn pre_visit_query(&mut self, query: &Query) -> ControlFlow<String> {
        table_query(&query.body).map_or(ControlFlow::Continue(()), ControlFlow::Break)
    }
}

/// The relation a `TABLE name` query among the operands of `body` reads.
fn table_query(body: &SetExpr) -> Option<String> {
    match body {
        SetExpr::Table(table) => Some(table.to_string()),
        SetExpr::SetOperation { left, right, .. } => {
            table_query(left).or_else(|| table_query(right))
        }
        _ => None,
    }
}

/// The first call in `node` to a `pg_catalog` function scanning a relation,
/// a schema, a database or a portal, by name.
pub(super) fn scan_in<N: Walk + ?Sized>(node: &N) -> Option<String> {
    let scan = for_each_call(node, |call| {
        match object_name_last_part(call.name) {
            Some((name, false)) if SCANNING.iter().any(|scan| scan.eq_ignore_ascii_case(name)) => {
                ControlFlow::Break(call.name.to_string())
            }
            Some((name, true)) if SCANNING.contains(&name) => {
                ControlFlow::Break(call.name.to_string())
            }
            _ => ControlFlow::Continue(()),
        }
    });
    match scan {
        ControlFlow::Break(name) => Some(name),
        ControlFlow::Continue(()) => None,
    }
}

/// The first `FETCH` or `MOVE` among `nodes` taking a cursor other than one
/// `blocks` declare bound to a query, as written. Any other cursor may name
/// a portal the caller opened, whose query runs as it is fetched.
pub(super) fn foreign_cursor<DB: DatabaseLike>(
    function: &DB::Function,
    blocks: &[&Block],
    nodes: &[&Node],
    database: &DB,
) -> Option<String> {
    nodes.iter().find_map(|node| {
        let (NodeKind::Fetch(sqlparser_plpgsql::embedded::Fetch { cursor, .. })
        | NodeKind::Move { cursor, .. }) = &node.kind
        else {
            return None;
        };
        (!bound_cursor(cursor, function, blocks, nodes, database)).then(|| cursor.to_string())
    })
}

/// Whether `cursor` names a cursor `blocks` declare bound to a query under
/// that name alone, which no parameter shares and no step assigns.
fn bound_cursor<DB: DatabaseLike>(
    cursor: &ObjectName,
    function: &DB::Function,
    blocks: &[&Block],
    nodes: &[&Node],
    database: &DB,
) -> bool {
    let [part] = cursor.0.as_slice() else { return false };
    let Some(ident) = part.as_ident() else { return false };
    let name =
        if ident.quote_style.is_some() { ident.value.clone() } else { ident.value.to_lowercase() };
    let mut declared = blocks
        .iter()
        .flat_map(|block| &block.declarations)
        .filter(|declaration| declaration.name == name);
    let bound = declared.clone().next().is_some()
        && declared.all(|declaration| matches!(declaration.kind, DeclarationKind::Cursor(_)));
    let parameter =
        function.stored_argument_names(database).flatten().any(|parameter| parameter == name);
    bound && !parameter && !nodes.iter().any(|node| assigns(node, &name))
}

/// Whether the step `node` assigns a target whose first part is `name`.
fn assigns(node: &Node, name: &str) -> bool {
    let named = |target: &Target| {
        target
            .name
            .0
            .first()
            .and_then(|part| part.as_ident())
            .is_some_and(|ident| ident.value.eq_ignore_ascii_case(name))
    };
    let into = |into: &Option<IntoTargets>| {
        into.as_ref().is_some_and(|into| into.targets.iter().any(named))
    };
    match &node.kind {
        NodeKind::Assignment(assignment) => named(&assignment.target),
        NodeKind::Fetch(fetch) => fetch.targets.iter().any(named),
        NodeKind::Statement { into: targets, .. } | NodeKind::Dynamic { into: targets, .. } => {
            into(targets)
        }
        _ => false,
    }
}

/// The type `name` writes, unqualified, without array brackets, modifiers
/// or quotes, and lowercase. Comparing these may tell two types alike that
/// PostgreSQL tells apart, never the reverse.
fn base_name(name: &str) -> String {
    let name = name.trim();
    let name = name.strip_prefix("SETOF ").unwrap_or(name);
    let name = name.split('(').next().unwrap_or(name);
    let name = name.trim_end_matches(|character: char| {
        character == '[' || character == ']' || character.is_whitespace()
    });
    let name = name.rsplit('.').next().unwrap_or(name);
    name.trim_matches('"').to_lowercase()
}

/// Pushes `name` to `names` unless it is there.
fn once(names: &mut Vec<String>, name: &str) {
    if !names.iter().any(|held| held == name) {
        names.push(name.to_owned());
    }
}

/// Whether `check` calls `set_config`, which changes a setting wherever a
/// value is coerced to the domain the check belongs to.
fn sets_setting(check: &Expr) -> bool {
    walk_expressions(check, |expression| {
        if matches!(setting_call(expression), Some((SettingCall::Set, _))) {
            ControlFlow::Break(())
        } else {
            ControlFlow::Continue(())
        }
    })
    .is_break()
}
