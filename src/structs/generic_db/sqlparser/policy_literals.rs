//! Policy date and time literal inputs under the creating session's settings.

use alloc::{
    boxed::Box,
    string::{String, ToString},
    vec::Vec,
};
use core::ops::ControlFlow;

use sql_values::postgres::{
    BuiltinType, DateOrder, DateTimeError, InputContext, PgDate, PgTime, PgTimeTz, PgTimeZone,
    PgTimestamp, PgTimestampTz,
};
use sqlparser::ast::{
    CastKind, DataType, Expr, Function, InTarget, ObjectName, ObjectNamePart, Query, TimezoneInfo,
    TypedString, Value, Visitor, VisitorMut,
};
use sqlparser_expr_eval::{
    CoercionStep, CommonTypeKind, Context, MembershipElement, Type,
    syntax::{argument_expression, plain_arguments, unnest},
};

use super::{
    ParserDBBuilder, SessionSettings,
    function_bodies::{wrapping_from, wrapping_query, wrapping_select},
    view_rewrites,
};
use crate::{
    errors::LookupError,
    structs::{
        CastHandle, CatalogType, ExpressionContext, ParserDB,
        expression_truth::TruthContext,
        metadata::{ClauseLiterals, UnreadableLiteral},
    },
    utils::{
        postgres_types,
        walk::{walk, walk_expressions, walk_mut},
    },
};

/// The session state a policy's literals are read under.
#[derive(Clone, Copy)]
pub(super) struct LiteralSession<'a> {
    time_zone: Option<&'a PgTimeZone>,
    date_order: Option<DateOrder>,
}

impl<'a> LiteralSession<'a> {
    /// The state `settings` hold where the policy statement runs.
    pub(super) fn of(settings: &'a SessionSettings) -> Self {
        Self {
            time_zone: settings.time_zone(),
            date_order: settings.date_style().and_then(date_order),
        }
    }

    /// The context PostgreSQL's input functions read, which never knows the
    /// time the policy was created at.
    fn context(self) -> InputContext<'a> {
        let context = InputContext::new();
        let context = match self.time_zone {
            Some(zone) => context.with_time_zone(zone),
            None => context,
        };
        match self.date_order {
            Some(order) => context.with_date_order(order),
            None => context,
        }
    }
}

/// The field order a `DateStyle` setting gives, as `check_datestyle` reads it,
/// or [`None`] where it names none or PostgreSQL refuses it.
///
/// A setting naming only an output style keeps the order already in effect,
/// which is not known here, except `German`, which reads `DMY`.
fn date_order(date_style: &str) -> Option<DateOrder> {
    let mut order = None;
    let mut style = None;
    for token in date_style.split(',').map(str::trim) {
        let is = |names: &[&str]| names.iter().any(|name| token.eq_ignore_ascii_case(name));
        let (named_order, named_style) = if is(&["YMD"]) {
            (Some(DateOrder::Ymd), None)
        } else if is(&["DMY", "EURO", "EUROPEAN"]) {
            (Some(DateOrder::Dmy), None)
        } else if is(&["MDY", "US", "NONEURO", "NONEUROPEAN"]) {
            (Some(DateOrder::Mdy), None)
        } else {
            let named =
                ["ISO", "SQL", "POSTGRES", "GERMAN"].into_iter().find(|name| is(&[name]))?;
            (None, Some(named))
        };
        // A keyword repeating the order or style already named is accepted.
        if let Some(named) = named_order
            && order.replace(named).is_some_and(|previous| previous != named)
        {
            return None;
        }
        if let Some(named) = named_style
            && style.replace(named).is_some_and(|previous| previous != named)
        {
            return None;
        }
    }
    order.or((style == Some("GERMAN")).then_some(DateOrder::Dmy))
}

/// The date and time types whose input reads session state.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Temporal {
    Date,
    Timestamp,
    TimestampTz,
    Time,
    TimeTz,
}

impl Temporal {
    /// The date or time type `data_type` names, a catalog type named with
    /// `pg_catalog` among them. A name sqlparser reads as no type of its own
    /// counts only qualified, since a schema on the path may hold a type of
    /// that name.
    fn of(data_type: &DataType) -> Option<Self> {
        if matches!(data_type, DataType::Custom(name, _) if name.0.len() < 2) {
            return None;
        }
        let postgres_types::PgType::Catalog(name) = postgres_types::PgType::of(data_type) else {
            return None;
        };
        match name {
            BuiltinType::Date => Some(Self::Date),
            BuiltinType::Timestamp(_) => Some(Self::Timestamp),
            BuiltinType::TimestampTz(_) => Some(Self::TimestampTz),
            BuiltinType::Time(_) => Some(Self::Time),
            BuiltinType::TimeTz(_) => Some(Self::TimeTz),
            _ => None,
        }
    }

    /// The type a constant of this type is cast to, as `pg_policies` names it.
    fn data_type(self) -> DataType {
        match self {
            Self::Date => DataType::Date,
            Self::Timestamp => DataType::Timestamp(None, TimezoneInfo::WithoutTimeZone),
            Self::TimestampTz => DataType::Timestamp(None, TimezoneInfo::WithTimeZone),
            Self::Time => DataType::Time(None, TimezoneInfo::WithoutTimeZone),
            Self::TimeTz => DataType::Time(None, TimezoneInfo::WithTimeZone),
        }
    }

    fn pg_type(self) -> BuiltinType {
        match self {
            Self::Date => BuiltinType::Date,
            Self::Timestamp => BuiltinType::Timestamp(None),
            Self::TimestampTz => BuiltinType::TimestampTz(None),
            Self::Time => BuiltinType::Time(None),
            Self::TimeTz => BuiltinType::TimeTz(None),
        }
    }

    /// The text PostgreSQL stores for `text` read as this type in `context`.
    fn read(self, text: &str, context: InputContext<'_>) -> Result<String, DateTimeError> {
        Ok(match self {
            Self::Date => PgDate::parse(text, context)?.to_string(),
            Self::Timestamp => PgTimestamp::parse(text, context)?.to_string(),
            Self::TimestampTz => PgTimestampTz::parse(text, context)?.to_string(),
            Self::Time => PgTime::parse(text, context)?.to_string(),
            Self::TimeTz => PgTimeTz::parse(text, context)?.to_string(),
        })
    }
}

/// The string payload without deciding its input type.
fn string_value(value: &Value) -> Option<&str> {
    match value {
        Value::SingleQuotedString(text)
        | Value::EscapedStringLiteral(text)
        | Value::UnicodeStringLiteral(text) => Some(text),
        Value::DollarQuotedString(text) => Some(&text.value),
        _ => None,
    }
}

fn common_arguments(function: &Function) -> Option<(CommonTypeKind, Vec<&Expr>)> {
    let [ObjectNamePart::Identifier(name)] = function.name.0.as_slice() else {
        return None;
    };
    if name.quote_style.is_some() {
        return None;
    }
    let kind = if name.value.eq_ignore_ascii_case("coalesce") {
        CommonTypeKind::Coalesce
    } else if name.value.eq_ignore_ascii_case("greatest") {
        CommonTypeKind::Greatest
    } else if name.value.eq_ignore_ascii_case("least") {
        CommonTypeKind::Least
    } else {
        return None;
    };
    let arguments =
        plain_arguments(function)?.iter().map(argument_expression).collect::<Option<Vec<_>>>()?;
    Some((kind, arguments))
}

fn address(expr: &Expr) -> usize {
    core::ptr::from_ref(expr).addr()
}

/// How a literal is written back.
#[derive(Clone, Copy)]
enum Form {
    /// An untyped literal, cast to the type it was read as.
    Untyped(Temporal),
    /// A literal an explicit cast or a typed literal types, respelled in
    /// place.
    Typed,
}

/// The value a literal holds, for the node at `address`.
struct Coercion {
    address: usize,
    form: Form,
    stored: String,
}

/// Finds every literal of a policy expression read as a date or time value,
/// with the value PostgreSQL stores for it.
struct Coercions<'db, 'session> {
    context: TruthContext<'db, ParserDB>,
    session: LiteralSession<'session>,
    found: Vec<Coercion>,
    error: Option<LiteralError>,
}

type InputCoercion<'db> = sqlparser_expr_eval::Coercion<CastHandle<'db, ParserDB>, CatalogType>;

enum LiteralError {
    /// A catalog lookup failed, which the policy's analysis reports.
    Lookup,
    Unreadable(UnreadableLiteral),
}

impl<'db, 'session> Coercions<'db, 'session> {
    fn new(context: TruthContext<'db, ParserDB>, session: LiteralSession<'session>) -> Self {
        Self { context, session, found: Vec::new(), error: None }
    }

    fn finish(self) -> Result<Vec<Coercion>, LiteralError> {
        match self.error {
            Some(error) => Err(error),
            None => Ok(self.found),
        }
    }

    fn coerce(&mut self, node: &Expr, text: &str, temporal: Temporal, form: Form) {
        if self.error.is_some() {
            return;
        }
        match temporal.read(text, self.session.context()) {
            Ok(stored) => self.found.push(Coercion { address: address(node), form, stored }),
            Err(reason) => {
                self.error = Some(LiteralError::Unreadable(UnreadableLiteral {
                    literal: text.to_string(),
                    data_type: temporal.pg_type(),
                    reason,
                }));
            }
        }
    }

    fn input_target(conversion: Option<&InputCoercion<'_>>) -> Option<Temporal> {
        conversion?.steps.iter().find_map(|step| {
            let CoercionStep::LiteralInput { type_name: Type::Builtin(builtin) } = step else {
                return None;
            };
            match builtin {
                BuiltinType::Date => Some(Temporal::Date),
                BuiltinType::Timestamp(_) => Some(Temporal::Timestamp),
                BuiltinType::TimestampTz(_) => Some(Temporal::TimestampTz),
                BuiltinType::Time(_) => Some(Temporal::Time),
                BuiltinType::TimeTz(_) => Some(Temporal::TimeTz),
                _ => None,
            }
        })
    }

    fn input(&mut self, expression: &Expr, conversion: Option<&InputCoercion<'_>>) {
        if let Some(temporal) = Self::input_target(conversion) {
            self.literal(expression, temporal, Form::Untyped(temporal));
        }
    }

    fn literal(&mut self, expression: &Expr, temporal: Temporal, form: Form) {
        let node = unnest(expression);
        if let Expr::Value(value) = node
            && let Some(text) = string_value(&value.value)
        {
            self.coerce(node, text, temporal, form);
        }
    }
    fn expression(&mut self, expression: &Expr) -> Result<(), LookupError> {
        match expression {
            Expr::BinaryOp { left, right, .. }
            | Expr::IsDistinctFrom(left, right)
            | Expr::IsNotDistinctFrom(left, right) => {
                if let Some(plan) = self.context.operator_coercions(expression)? {
                    self.input(left, plan.left.as_ref());
                    self.input(right, plan.right.as_ref());
                }
            }
            Expr::Between { expr: subject, low, high, .. } => {
                if let Some(plan) = self.context.range_coercions(expression)? {
                    if Self::input_target(plan.low.left.as_ref())
                        == Self::input_target(plan.high.left.as_ref())
                    {
                        self.input(subject, plan.low.left.as_ref());
                    }
                    self.input(low, plan.low.right.as_ref());
                    self.input(high, plan.high.right.as_ref());
                }
            }
            Expr::In { expr: subject, target: InTarget::List(list), .. } => {
                if let Some(plan) = self.context.membership_coercions(expression)? {
                    if let Some(array) = plan.array {
                        self.input(subject, array.comparison.left.as_ref());
                    }
                    for (element, conversion) in list.iter().zip(plan.elements) {
                        match conversion {
                            MembershipElement::Array(conversion) => {
                                self.input(element, conversion.as_ref());
                            }
                            MembershipElement::Comparison(comparison) => {
                                self.input(subject, comparison.left.as_ref());
                                self.input(element, comparison.right.as_ref());
                            }
                        }
                    }
                }
            }
            Expr::Function(function) => {
                if let Some((kind, arguments)) = common_arguments(function) {
                    if let Some(plan) = self.context.common_type(kind, &arguments)? {
                        for (argument, conversion) in arguments.iter().zip(&plan.inputs) {
                            self.input(argument, Some(conversion));
                        }
                    }
                } else if let Some(arguments) = plain_arguments(function)
                    && let [left, right] = arguments
                    && let (Some(left), Some(right)) =
                        (argument_expression(left), argument_expression(right))
                    && let Some(plan) = self.context.operator_coercions(expression)?
                {
                    self.input(left, plan.left.as_ref());
                    self.input(right, plan.right.as_ref());
                }
            }
            Expr::Cast {
                kind: CastKind::Cast | CastKind::DoubleColon,
                expr: inner,
                data_type,
                format: None,
            } => {
                if let Some(temporal) = Temporal::of(data_type) {
                    self.literal(inner, temporal, Form::Typed);
                }
            }
            Expr::TypedString(TypedString { data_type, value, .. }) => {
                if let Some(temporal) = Temporal::of(data_type)
                    && let Some(text) = string_value(&value.value)
                {
                    self.coerce(expression, text, temporal, Form::Typed);
                }
            }
            _ => {}
        }
        Ok(())
    }
}

impl Visitor for Coercions<'_, '_> {
    type Break = ();

    fn pre_visit_expr(&mut self, expression: &Expr) -> ControlFlow<Self::Break> {
        if self.expression(expression).is_err() && self.error.is_none() {
            self.error = Some(LiteralError::Lookup);
        }
        if self.error.is_some() { ControlFlow::Break(()) } else { ControlFlow::Continue(()) }
    }
}

/// Writes the value of every literal `coercions` reads back into its node.
struct Respell {
    coercions: Vec<Coercion>,
}

impl VisitorMut for Respell {
    type Break = ();

    fn post_visit_expr(&mut self, expr: &mut Expr) -> ControlFlow<Self::Break> {
        let at = address(expr);
        let Some(index) = self.coercions.iter().position(|coercion| coercion.address == at) else {
            return ControlFlow::Continue(());
        };
        let Coercion { form, stored, .. } = self.coercions.swap_remove(index);
        match (form, expr) {
            (Form::Untyped(temporal), expr) => {
                *expr = Expr::Cast {
                    kind: CastKind::DoubleColon,
                    expr: Box::new(Expr::Value(
                        Value::SingleQuotedString(stored).with_empty_span(),
                    )),
                    data_type: temporal.data_type(),
                    format: None,
                };
            }
            (Form::Typed, Expr::TypedString(typed)) => {
                typed.value.value = Value::SingleQuotedString(stored);
            }
            // The literal a cast holds.
            (Form::Typed, expr) => {
                *expr = Expr::Value(Value::SingleQuotedString(stored).with_empty_span());
            }
        }
        ControlFlow::Continue(())
    }
}

/// Whether `expression` holds a string literal of a spelling PostgreSQL types
/// `unknown`.
fn holds_string_literal(expression: &Expr) -> bool {
    walk_expressions(expression, |node| {
        let value = match node {
            Expr::Value(value) | Expr::TypedString(TypedString { value, .. }) => &value.value,
            _ => return ControlFlow::Continue(()),
        };
        if string_value(value).is_some() {
            ControlFlow::Break(())
        } else {
            ControlFlow::Continue(())
        }
    })
    .is_break()
}

/// Reads the literal inputs selected for the policy query.
fn coercions(
    builder: &ParserDBBuilder,
    query: &Query,
    root: &Expr,
    session: LiteralSession<'_>,
) -> Result<Vec<Coercion>, LiteralError> {
    let read = view_rewrites::catalog(builder, core::iter::once(query));
    let context = ExpressionContext::new(query, &read, builder.identifier_case())
        .map_err(|_| LiteralError::Lookup)?;
    let truth = TruthContext::for_semantic(&context, root).map_err(|_| LiteralError::Lookup)?;
    let mut coercions = Coercions::new(truth, session);
    let _ = walk(root, &mut coercions);
    coercions.finish()
}

/// Rewrites every date and time literal of `expression`, a clause of a policy
/// on `table`, as the value PostgreSQL stores for it under `session`, keeping
/// the clause as written beside it, or answers the first literal whose value
/// is not known here and leaves the clause as written.
pub(super) fn bind(
    builder: &ParserDBBuilder,
    table: &ObjectName,
    expression: &mut Expr,
    session: LiteralSession<'_>,
) -> ClauseLiterals {
    if !holds_string_literal(expression) {
        return ClauseLiterals::AsWritten;
    }
    let clause = core::mem::replace(expression, Expr::Value(Value::Null.with_empty_span()));
    let from = wrapping_from(table.clone(), None);
    let mut query = wrapping_query(wrapping_select(Vec::new(), alloc::vec![from], Some(clause)));
    // The clause is the first expression of the wrapper query.
    let found = walk_expressions(&query, |root| {
        ControlFlow::Break(coercions(builder, &query, root, session))
    })
    .break_value();
    let literals = match found {
        Some(Ok(coercions)) if coercions.is_empty() => ClauseLiterals::AsWritten,
        Some(Ok(coercions)) => {
            let written =
                walk_expressions(&query, |clause| ControlFlow::Break(Box::new(clause.clone())))
                    .break_value();
            let walked = walk_mut(&mut query, &mut Respell { coercions });
            debug_assert!(walked.is_continue(), "the respelling never breaks");
            written.map_or(ClauseLiterals::AsWritten, ClauseLiterals::Stored)
        }
        Some(Err(LiteralError::Unreadable(unreadable))) => ClauseLiterals::Unreadable(unreadable),
        // The policy's analysis reports the lookup error.
        Some(Err(LiteralError::Lookup)) | None => ClauseLiterals::AsWritten,
    };
    let walked = walk_mut(&mut query, &mut Restore { target: expression });
    debug_assert!(walked.is_break(), "the clause is the first expression of the wrapper query");
    match literals {
        ClauseLiterals::Stored(written) if *written == *expression => ClauseLiterals::AsWritten,
        literals => literals,
    }
}

/// Swaps `target` with the first expression a walk of the wrapper query meets,
/// which is its clause, and stops.
struct Restore<'a> {
    target: &'a mut Expr,
}

impl VisitorMut for Restore<'_> {
    type Break = ();

    fn pre_visit_expr(&mut self, expression: &mut Expr) -> ControlFlow<Self::Break> {
        core::mem::swap(self.target, expression);
        ControlFlow::Break(())
    }
}
