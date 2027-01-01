#![expect(
    clippy::type_complexity,
    reason = "Resolution preserves independent operator, function, cast and type identities."
)]

use alloc::vec::Vec;

use sqlparser::ast::{
    ArgMode, CastKind, Expr, Function, FunctionArg, FunctionArgExpr, FunctionArguments, InTarget,
};
use sqlparser_expr_eval::{
    ArrayCoercions, CallArgument, CallCoercions, CastResolution, Coercion, CoercionStep,
    CommonType, CommonTypeKind, Evaluation, MembershipCoercions, MembershipElement,
    OperatorCoercions, PatternCoercions, QuantifiedCoercions, QuantifiedElements, RangeCoercions,
    syntax::unnest,
};

use super::{Engine, TruthContext};
use crate::{
    errors::{LookupError, PostgresError},
    structs::{
        ArraySource, CallApplication, CallResolution, CastHandle, CatalogType, ExpressionContext,
        FunctionHandle, Operand, OperandEvidence, OperandType, OperatorApplication, OperatorHandle,
        OperatorResolution, SelectedFunction, SelectedOperator,
        expression_context::{Collapse, is_row},
    },
    traits::{DatabaseLike, FunctionLike},
    utils::{
        coercion::{
            CommonType as SelectedCommonType, Context as CoercionContext, assignment,
            canonical_owned, conversion, select_common_type,
        },
        postgres_types::PgType,
    },
};

type Conversion<'a, DB> = Coercion<CastHandle<'a, DB>, CatalogType>;
type Called<'a, DB> =
    sqlparser_expr_eval::CallResolution<FunctionHandle<'a, DB>, CastHandle<'a, DB>, CatalogType>;
pub(super) type Comparison<'a, DB> =
    OperatorCoercions<OperatorHandle<'a, DB>, CastHandle<'a, DB>, CatalogType>;

/// Catalog selections and coercions for one stored expression occurrence,
/// over the identities `Operator`, `Function` and `Cast` name catalog
/// objects by.
#[derive(Clone, PartialEq)]
pub struct CatalogOperations<Operator, Function, Cast> {
    pub(crate) data_type: OperandType<'static>,
    pub(crate) explicit_cast: CastResolution<Cast, CatalogType>,
    pub(crate) operator: Option<OperatorCoercions<Operator, Cast, CatalogType>>,
    pub(crate) case_comparisons: Vec<Option<OperatorCoercions<Operator, Cast, CatalogType>>>,
    pub(crate) call: Option<sqlparser_expr_eval::CallResolution<Function, Cast, CatalogType>>,
    pub(crate) membership: Option<MembershipCoercions<Operator, Cast, CatalogType>>,
    pub(crate) quantified: Option<QuantifiedCoercions<Operator, Cast, CatalogType>>,
    pub(crate) row: Option<Vec<Option<OperatorCoercions<Operator, Cast, CatalogType>>>>,
    pub(crate) range: Option<RangeCoercions<Operator, Cast, CatalogType>>,
    pub(crate) pattern: Option<PatternCoercions<Operator, Function, Cast, CatalogType>>,
    /// The SQLSTATE PostgreSQL refuses an operator or a call of the
    /// occurrence with while it parses it.
    pub(crate) refusal: Option<sqlstate::SqlState>,
    /// The error PostgreSQL refuses the column reference of the occurrence
    /// with while it parses it.
    pub(crate) missing_column: Option<PostgresError>,
}

/// Catalog selections and coercions for one stored expression occurrence,
/// naming the catalog objects of `DB` it selects.
pub type ExpressionOperations<'a, DB> =
    CatalogOperations<OperatorHandle<'a, DB>, FunctionHandle<'a, DB>, CastHandle<'a, DB>>;

/// Translates the identities of the catalog objects selections name into
/// another form of identity for the same objects.
pub(crate) trait Rebind<Operator, Function, Cast> {
    /// The translated operator identity.
    type Operator;
    /// The translated function identity.
    type Function;
    /// The translated cast identity.
    type Cast;

    /// The identity of `operator`, none when this form cannot name it.
    fn operator(&self, operator: &Operator) -> Option<Self::Operator>;
    /// The identity of `function`, none when this form cannot name it.
    fn function(&self, function: &Function) -> Option<Self::Function>;
    /// The identity of `cast`, none when this form cannot name it.
    fn cast(&self, cast: &Cast) -> Option<Self::Cast>;
}

impl<Operator, Function, Cast> CatalogOperations<Operator, Function, Cast> {
    /// The same selections naming each catalog object as `rebind` does, none
    /// when `rebind` cannot name one of them.
    pub(crate) fn rebind<R: Rebind<Operator, Function, Cast>>(
        &self,
        rebind: &R,
    ) -> Option<CatalogOperations<R::Operator, R::Function, R::Cast>> {
        Some(CatalogOperations {
            data_type: self.data_type.clone(),
            explicit_cast: cast_resolution_by(rebind, &self.explicit_cast)?,
            operator: present(self.operator.as_ref(), |comparison| applied_by(rebind, comparison))?,
            case_comparisons: self
                .case_comparisons
                .iter()
                .map(|comparison| {
                    present(comparison.as_ref(), |comparison| applied_by(rebind, comparison))
                })
                .collect::<Option<_>>()?,
            call: present(self.call.as_ref(), |call| called_by(rebind, call))?,
            membership: present(self.membership.as_ref(), |membership| {
                membership_by(rebind, membership)
            })?,
            quantified: present(self.quantified.as_ref(), |quantified| {
                quantified_by(rebind, quantified)
            })?,
            row: present(self.row.as_ref(), |fields| fields_by(rebind, fields))?,
            range: present(self.range.as_ref(), |range| {
                Some(RangeCoercions {
                    low: applied_by(rebind, &range.low)?,
                    high: applied_by(rebind, &range.high)?,
                })
            })?,
            pattern: present(self.pattern.as_ref(), |pattern| {
                Some(PatternCoercions {
                    escape_function: present(pattern.escape_function.as_ref(), |function| {
                        rebind.function(function)
                    })?,
                    operator: rebind.operator(&pattern.operator)?,
                    subject: optional(rebind, pattern.subject.as_ref())?,
                    pattern: optional(rebind, pattern.pattern.as_ref())?,
                    escape: optional(rebind, pattern.escape.as_ref())?,
                })
            })?,
            refusal: self.refusal,
            missing_column: self.missing_column.clone(),
        })
    }
}

/// `value` translated by `translate`, none when `translate` fails on a
/// present value.
#[expect(
    clippy::option_option,
    reason = "The outer option is the translation failing, the inner one the value absent."
)]
pub(crate) fn present<T, U>(
    value: Option<&T>,
    translate: impl FnOnce(&T) -> Option<U>,
) -> Option<Option<U>> {
    match value {
        Some(value) => translate(value).map(Some),
        None => Some(None),
    }
}

/// `coercion` naming its casts as `rebind` does.
pub(crate) fn coercion_by<O, F, C, R: Rebind<O, F, C>>(
    rebind: &R,
    coercion: &Coercion<C, CatalogType>,
) -> Option<Coercion<R::Cast, CatalogType>> {
    let steps = coercion
        .steps
        .iter()
        .map(|step| {
            Some(match step {
                CoercionStep::LiteralInput { type_name } => {
                    CoercionStep::LiteralInput { type_name: type_name.clone() }
                }
                CoercionStep::DomainToBase { base } => {
                    CoercionStep::DomainToBase { base: base.clone() }
                }
                CoercionStep::Relabel(cast) => CoercionStep::Relabel(rebind.cast(cast)?),
                CoercionStep::Function(cast) => CoercionStep::Function(rebind.cast(cast)?),
                CoercionStep::InOut(cast) => CoercionStep::InOut(rebind.cast(cast)?),
                CoercionStep::AutomaticInOut { target } => {
                    CoercionStep::AutomaticInOut { target: target.clone() }
                }
                CoercionStep::Array { element } => {
                    CoercionStep::Array { element: coercion_by(rebind, element)? }
                }
                CoercionStep::RecordToComposite => CoercionStep::RecordToComposite,
                CoercionStep::CompositeToRecord => CoercionStep::CompositeToRecord,
                CoercionStep::Inherited => CoercionStep::Inherited,
                CoercionStep::LengthCoercion { cast, typmod } => {
                    CoercionStep::LengthCoercion { cast: rebind.cast(cast)?, typmod: *typmod }
                }
                CoercionStep::DomainCheck { domain } => {
                    CoercionStep::DomainCheck { domain: domain.clone() }
                }
            })
        })
        .collect::<Option<_>>()?;
    Some(Coercion { target: coercion.target.clone(), steps })
}

/// `coercion`, when present, naming its casts as `rebind` does.
#[expect(
    clippy::option_option,
    reason = "The outer option is the translation failing, the inner one the coercion absent."
)]
fn optional<O, F, C, R: Rebind<O, F, C>>(
    rebind: &R,
    coercion: Option<&Coercion<C, CatalogType>>,
) -> Option<Option<Coercion<R::Cast, CatalogType>>> {
    present(coercion, |coercion| coercion_by(rebind, coercion))
}

/// `resolution` naming its casts as `rebind` does.
fn cast_resolution_by<O, F, C, R: Rebind<O, F, C>>(
    rebind: &R,
    resolution: &CastResolution<C, CatalogType>,
) -> Option<CastResolution<R::Cast, CatalogType>> {
    Some(match resolution {
        CastResolution::Coercion(coercion) => {
            CastResolution::Coercion(coercion_by(rebind, coercion)?)
        }
        CastResolution::Missing => CastResolution::Missing,
        CastResolution::Unresolved => CastResolution::Unresolved,
    })
}

/// `coercions` naming their catalog objects as `rebind` does.
fn optionals_by<O, F, C, R: Rebind<O, F, C>>(
    rebind: &R,
    coercions: &[Option<Coercion<C, CatalogType>>],
) -> Option<Vec<Option<Coercion<R::Cast, CatalogType>>>> {
    coercions.iter().map(|coercion| optional(rebind, coercion.as_ref())).collect()
}

/// `comparison` naming its catalog objects as `rebind` does.
fn applied_by<O, F, C, R: Rebind<O, F, C>>(
    rebind: &R,
    comparison: &OperatorCoercions<O, C, CatalogType>,
) -> Option<OperatorCoercions<R::Operator, R::Cast, CatalogType>> {
    Some(OperatorCoercions {
        operator: rebind.operator(&comparison.operator)?,
        left: optional(rebind, comparison.left.as_ref())?,
        right: optional(rebind, comparison.right.as_ref())?,
    })
}

/// `call` naming its catalog objects as `rebind` does.
fn called_by<O, F, C, R: Rebind<O, F, C>>(
    rebind: &R,
    call: &sqlparser_expr_eval::CallResolution<F, C, CatalogType>,
) -> Option<sqlparser_expr_eval::CallResolution<R::Function, R::Cast, CatalogType>> {
    Some(match call {
        sqlparser_expr_eval::CallResolution::Function(call) => {
            sqlparser_expr_eval::CallResolution::Function(CallCoercions {
                function: rebind.function(&call.function)?,
                arguments: optionals_by(rebind, &call.arguments)?,
                parameters: call.parameters.clone(),
            })
        }
        sqlparser_expr_eval::CallResolution::Coercion(coercion) => {
            sqlparser_expr_eval::CallResolution::Coercion(coercion_by(rebind, coercion)?)
        }
    })
}

/// `membership` naming its catalog objects as `rebind` does.
fn membership_by<O, F, C, R: Rebind<O, F, C>>(
    rebind: &R,
    membership: &MembershipCoercions<O, C, CatalogType>,
) -> Option<MembershipCoercions<R::Operator, R::Cast, CatalogType>> {
    Some(MembershipCoercions {
        array: present(membership.array.as_ref(), |array| {
            Some(ArrayCoercions {
                comparison: applied_by(rebind, &array.comparison)?,
                array: optional(rebind, array.array.as_ref())?,
            })
        })?,
        elements: membership
            .elements
            .iter()
            .map(|element| {
                Some(match element {
                    MembershipElement::Array(coercion) => {
                        MembershipElement::Array(optional(rebind, coercion.as_ref())?)
                    }
                    MembershipElement::Comparison(comparison) => {
                        MembershipElement::Comparison(applied_by(rebind, comparison)?)
                    }
                })
            })
            .collect::<Option<_>>()?,
    })
}

/// `quantified` naming its catalog objects as `rebind` does.
fn quantified_by<O, F, C, R: Rebind<O, F, C>>(
    rebind: &R,
    quantified: &QuantifiedCoercions<O, C, CatalogType>,
) -> Option<QuantifiedCoercions<R::Operator, R::Cast, CatalogType>> {
    Some(match quantified {
        QuantifiedCoercions::Scalar { comparison, elements, array } => {
            QuantifiedCoercions::Scalar {
                comparison: applied_by(rebind, comparison)?,
                elements: match elements {
                    QuantifiedElements::Whole => QuantifiedElements::Whole,
                    QuantifiedElements::Constructor(coercions) => {
                        QuantifiedElements::Constructor(optionals_by(rebind, coercions)?)
                    }
                    QuantifiedElements::PushedCast(coercions) => {
                        QuantifiedElements::PushedCast(optionals_by(rebind, coercions)?)
                    }
                },
                array: optional(rebind, array.as_ref())?,
            }
        }
        QuantifiedCoercions::Row(comparisons) => {
            QuantifiedCoercions::Row(fields_by(rebind, comparisons)?)
        }
    })
}

/// The field comparisons `fields` naming their catalog objects as `rebind`
/// does.
fn fields_by<O, F, C, R: Rebind<O, F, C>>(
    rebind: &R,
    fields: &[Option<OperatorCoercions<O, C, CatalogType>>],
) -> Option<Vec<Option<OperatorCoercions<R::Operator, R::Cast, CatalogType>>>> {
    fields
        .iter()
        .map(|comparison| present(comparison.as_ref(), |comparison| applied_by(rebind, comparison)))
        .collect()
}

impl<'a, DB: DatabaseLike> ExpressionOperations<'a, DB> {
    /// Creates occurrence facts with no selected operations.
    #[must_use]
    pub const fn new(data_type: OperandType<'static>) -> Self {
        Self {
            data_type,
            explicit_cast: CastResolution::Unresolved,
            operator: None,
            case_comparisons: Vec::new(),
            call: None,
            membership: None,
            quantified: None,
            row: None,
            range: None,
            pattern: None,
            refusal: None,
            missing_column: None,
        }
    }

    /// Records each simple `CASE` arm's comparison in arm order.
    ///
    /// A `None` entry leaves that arm's comparison unknown.
    #[must_use]
    pub fn with_case_comparisons(
        mut self,
        comparisons: Vec<
            Option<OperatorCoercions<OperatorHandle<'a, DB>, CastHandle<'a, DB>, CatalogType>>,
        >,
    ) -> Self {
        self.case_comparisons = comparisons;
        self
    }

    /// Records the selected explicit cast.
    #[must_use]
    pub fn with_explicit_cast(
        mut self,
        conversion: Coercion<CastHandle<'a, DB>, CatalogType>,
    ) -> Self {
        self.explicit_cast = CastResolution::Coercion(conversion);
        self
    }

    /// Records the selected operator and operand coercions.
    #[must_use]
    pub fn with_operator(
        mut self,
        operator: OperatorCoercions<OperatorHandle<'a, DB>, CastHandle<'a, DB>, CatalogType>,
    ) -> Self {
        self.operator = Some(operator);
        self
    }

    /// Records the selected function and argument coercions.
    #[must_use]
    pub fn with_call(
        mut self,
        call: sqlparser_expr_eval::CallResolution<
            FunctionHandle<'a, DB>,
            CastHandle<'a, DB>,
            CatalogType,
        >,
    ) -> Self {
        self.call = Some(call);
        self
    }

    /// Records membership comparisons and their coercions.
    #[must_use]
    pub fn with_membership(
        mut self,
        membership: MembershipCoercions<OperatorHandle<'a, DB>, CastHandle<'a, DB>, CatalogType>,
    ) -> Self {
        self.membership = Some(membership);
        self
    }

    /// Records quantified comparisons and their coercions.
    #[must_use]
    pub fn with_quantified(
        mut self,
        quantified: QuantifiedCoercions<OperatorHandle<'a, DB>, CastHandle<'a, DB>, CatalogType>,
    ) -> Self {
        self.quantified = Some(quantified);
        self
    }

    /// Records the comparison of each field pair of a comparison of two row
    /// constructors in written order, by the comparison's operator, `=` for
    /// `IS [NOT] DISTINCT FROM`.
    ///
    /// A `None` entry leaves that field's comparison unknown.
    #[must_use]
    pub fn with_row(
        mut self,
        fields: Vec<
            Option<OperatorCoercions<OperatorHandle<'a, DB>, CastHandle<'a, DB>, CatalogType>>,
        >,
    ) -> Self {
        self.row = Some(fields);
        self
    }

    /// Records range comparisons and their coercions.
    #[must_use]
    pub fn with_range(
        mut self,
        range: RangeCoercions<OperatorHandle<'a, DB>, CastHandle<'a, DB>, CatalogType>,
    ) -> Self {
        self.range = Some(range);
        self
    }

    /// Records pattern matching and its coercions.
    #[must_use]
    pub fn with_pattern(
        mut self,
        pattern: PatternCoercions<
            OperatorHandle<'a, DB>,
            FunctionHandle<'a, DB>,
            CastHandle<'a, DB>,
            CatalogType,
        >,
    ) -> Self {
        self.pattern = Some(pattern);
        self
    }

    pub(crate) fn resolve(
        context: &ExpressionContext<'_, 'a, DB>,
        expression: &Expr,
    ) -> Result<Self, LookupError> {
        let mut resolved = Self::new(context.type_of(expression)?.into_owned());
        let applications = context.operators(expression)?;
        let call = context.call(expression)?;
        resolved.refusal = applications
            .iter()
            .flatten()
            .find_map(OperatorApplication::refusal)
            .or_else(|| call.as_ref().and_then(CallApplication::refusal));
        let applied = applications.as_deref().unwrap_or_default();
        match expression {
            Expr::Cast {
                kind: CastKind::Cast | CastKind::DoubleColon, expr, format: None, ..
            } => {
                resolved.explicit_cast = explicit_cast(context, expr, &resolved.data_type)?;
            }
            Expr::BinaryOp { left, right, .. }
            | Expr::IsDistinctFrom(left, right)
            | Expr::IsNotDistinctFrom(left, right)
                if is_row(left) && is_row(right) =>
            {
                resolved.row = row(context, applications.as_deref())?;
                if let Some([field]) = resolved.row.as_deref() {
                    resolved.operator.clone_from(field);
                }
            }
            Expr::BinaryOp { .. }
            | Expr::UnaryOp { .. }
            | Expr::IsDistinctFrom(_, _)
            | Expr::IsNotDistinctFrom(_, _) => {
                resolved.operator = single_operator(context, applied)?;
            }
            Expr::Case { operand: Some(_), .. } => {
                resolved.case_comparisons = case_comparisons(context, applied)?;
            }
            Expr::Between { .. } => {
                resolved.range = range(context, applied)?;
            }
            Expr::Like { .. } | Expr::ILike { .. } | Expr::SimilarTo { .. } => {
                resolved.pattern = pattern(context, applied)?;
            }
            Expr::In { expr, target: InTarget::List(list), global: false, .. } => {
                resolved.membership = membership(context, applications.as_deref(), expr, list)?;
            }
            Expr::In { expr, target: InTarget::Subquery(_), global: false, .. } => {
                resolved.quantified = sublink(context, applied, expr)?;
            }
            Expr::AnyOp { left, right, .. } | Expr::AllOp { left, right, .. } => {
                resolved.quantified = if matches!(unnest(right), Expr::Subquery(_)) {
                    sublink(context, applied, left)?
                } else {
                    quantified(context, applied, right)?
                };
            }
            Expr::Function(function) => {
                resolved.operator = single_operator(context, applied)?;
                resolved.call = written_call(context, function, call.as_ref())?;
            }
            Expr::Ceil { .. } | Expr::Floor { .. } | Expr::Substring { .. } => {
                resolved.call = keyword_call(context, call.as_ref())?;
            }
            _ => {}
        }
        Ok(resolved)
    }
}

/// The coercions of a call written with its arguments in parentheses, or of
/// the cast PostgreSQL reads it as.
fn written_call<'a, DB: DatabaseLike>(
    context: &ExpressionContext<'_, 'a, DB>,
    function: &Function,
    call: Option<&CallApplication<'_, 'a, DB>>,
) -> Result<Option<Called<'a, DB>>, LookupError> {
    let arguments = match &function.args {
        FunctionArguments::List(arguments) => Some(arguments.args.as_slice()),
        FunctionArguments::None | FunctionArguments::Subquery(_) => None,
    };
    listed_call(context, arguments, call)
}

/// The coercions of a call passing the list `arguments`, `None` for one
/// written with no list, or of the cast PostgreSQL reads it as.
pub(super) fn listed_call<'a, DB: DatabaseLike>(
    context: &ExpressionContext<'_, 'a, DB>,
    arguments: Option<&[FunctionArg]>,
    call: Option<&CallApplication<'_, 'a, DB>>,
) -> Result<Option<Called<'a, DB>>, LookupError> {
    let Some(call) = call else { return Ok(None) };
    if let Some(arguments) = arguments
        && let CallResolution::Selected(selected) = call.resolution()
        && selected.variadic().is_none()
        && selected.arguments().len()
            == arguments.iter().filter(|argument| !is_wildcard_argument(argument)).count()
        && selected.arguments().len() == call.arguments().len()
    {
        let parameters = call_parameters(context, selected, arguments);
        let mut conversions = selected
            .arguments()
            .iter()
            .zip(call.arguments())
            .map(|(argument, written)| evidence(context, argument.evidence(), Some(written)));
        let arguments = arguments
            .iter()
            .map(|argument| {
                if is_wildcard_argument(argument) {
                    Ok(None)
                } else {
                    conversions.next().transpose()
                }
            })
            .collect::<Result<Vec<_>, _>>()?;
        return Ok(Some(sqlparser_expr_eval::CallResolution::Function(CallCoercions {
            function: FunctionHandle::new(selected.function()),
            arguments,
            parameters,
        })));
    }
    if let (CallResolution::Cast(target), [argument]) = (call.resolution(), call.arguments())
        && let CastResolution::Coercion(conversion) = explicit_cast(
            context,
            argument,
            &OperandType::Known { type_name: target.clone(), typmod: None },
        )?
    {
        return Ok(Some(sqlparser_expr_eval::CallResolution::Coercion(conversion)));
    }
    Ok(None)
}

fn single_operator<'a, DB: DatabaseLike>(
    context: &ExpressionContext<'_, 'a, DB>,
    applications: &[OperatorApplication<'_, 'a, DB>],
) -> Result<Option<Comparison<'a, DB>>, LookupError> {
    match applications {
        [application] => applied(context, application),
        _ => Ok(None),
    }
}

/// The comparison of each field pair of a comparison of two row constructors,
/// in written order, by the comparison's operator, `=` for each pair of
/// `IS [NOT] DISTINCT FROM`.
fn row<'a, DB: DatabaseLike>(
    context: &ExpressionContext<'_, 'a, DB>,
    applications: Option<&[OperatorApplication<'_, 'a, DB>]>,
) -> Result<Option<Vec<Option<Comparison<'a, DB>>>>, LookupError> {
    let Some(applications) = applications else { return Ok(None) };
    applications
        .iter()
        .map(|application| applied(context, application))
        .collect::<Result<_, _>>()
        .map(Some)
}

fn case_comparisons<'a, DB: DatabaseLike>(
    context: &ExpressionContext<'_, 'a, DB>,
    applications: &[OperatorApplication<'_, 'a, DB>],
) -> Result<Vec<Option<Comparison<'a, DB>>>, LookupError> {
    applications.iter().map(|application| applied(context, application)).collect()
}

fn range<'a, DB: DatabaseLike>(
    context: &ExpressionContext<'_, 'a, DB>,
    applications: &[OperatorApplication<'_, 'a, DB>],
) -> Result<
    Option<RangeCoercions<OperatorHandle<'a, DB>, CastHandle<'a, DB>, CatalogType>>,
    LookupError,
> {
    let [low, high] = applications else { return Ok(None) };
    Ok(applied(context, low)?
        .zip(applied(context, high)?)
        .map(|(low, high)| RangeCoercions { low, high }))
}

/// Whether an argument represents rows rather than an expression value.
fn is_wildcard_argument(argument: &FunctionArg) -> bool {
    matches!(
        argument,
        FunctionArg::Unnamed(FunctionArgExpr::Wildcard | FunctionArgExpr::QualifiedWildcard(_))
    )
}

/// The coercions of a call sqlparser parses into an expression of its own,
/// which passes its arguments by position.
fn keyword_call<'a, DB: DatabaseLike>(
    context: &ExpressionContext<'_, 'a, DB>,
    call: Option<&CallApplication<'_, 'a, DB>>,
) -> Result<Option<Called<'a, DB>>, LookupError> {
    let Some(call) = call else { return Ok(None) };
    let CallResolution::Selected(selected) = call.resolution() else { return Ok(None) };
    if selected.variadic().is_some()
        || selected.defaulted() != 0
        || selected.arguments().len() != call.arguments().len()
    {
        return Ok(None);
    }
    let mut arguments = Vec::with_capacity(call.arguments().len());
    for (argument, written) in selected.arguments().iter().zip(call.arguments()) {
        arguments.push(Some(evidence(context, argument.evidence(), Some(written))?));
    }
    Ok(Some(sqlparser_expr_eval::CallResolution::Function(CallCoercions {
        function: FunctionHandle::new(selected.function()),
        arguments,
        parameters: None,
    })))
}

/// Maps written arguments and unavailable default values into input parameter
/// order.
fn call_parameters<DB: DatabaseLike>(
    context: &ExpressionContext<'_, '_, DB>,
    selected: &SelectedFunction<'_, DB>,
    written: &[FunctionArg],
) -> Option<Vec<CallArgument<CatalogType>>> {
    if selected.defaulted() == 0
        && written.iter().all(|argument| matches!(argument, FunctionArg::Unnamed(_)))
    {
        return None;
    }
    let mut parameters = alloc::vec![
        CallArgument::Default(Evaluation::unknown(None));
        selected.arguments().len() + selected.defaulted()
    ];
    for (written, argument) in selected.arguments().iter().enumerate() {
        parameters[argument.parameter()] = CallArgument::Written(written);
    }
    if selected.defaulted() == 0 {
        return Some(parameters);
    }
    let database = context.database();
    for (parameter, (declared, _)) in database
        .argument_catalog_types(selected.function())
        .iter()
        .zip(selected.function().argument_modes())
        .filter(|(_, mode)| *mode != ArgMode::Out)
        .enumerate()
    {
        if let Some(CallArgument::Default(evaluation)) = parameters.get_mut(parameter) {
            let identity = declared
                .as_ref()
                .map(|declared| CatalogType::from_pg_type(declared.pg_type().clone()));
            *evaluation = Evaluation::unknown(identity);
        }
    }
    Some(parameters)
}

fn explicit_cast<'a, DB: DatabaseLike>(
    context: &ExpressionContext<'_, 'a, DB>,
    operand: &Expr,
    target: &OperandType<'_>,
) -> Result<CastResolution<CastHandle<'a, DB>, CatalogType>, LookupError> {
    let OperandType::Known { type_name, typmod: target_modifier } = target else {
        return Ok(CastResolution::Unresolved);
    };
    let target = canonical_owned(context.database(), PgType::from_target(type_name));
    let identity = Engine::modified(CatalogType::from_pg_type(target.clone()), *target_modifier)?;
    let (source, source_modifier) = match context.type_of(operand)? {
        OperandType::Known { type_name, typmod } => {
            let source = canonical_owned(context.database(), PgType::from_target(&type_name));
            Engine::modified(CatalogType::from_pg_type(source.clone()), typmod)?;
            (source, typmod)
        }
        OperandType::UntypedLiteral => (PgType::UNKNOWN, None),
        OperandType::Unknown | OperandType::Sqlite { .. } => {
            return Ok(CastResolution::Unresolved);
        }
    };
    Ok(
        match assignment(
            context.database(),
            (&source, source_modifier),
            (&target, *target_modifier),
            CoercionContext::Explicit,
        ) {
            Ok(Some(steps)) => CastResolution::Coercion(Coercion { target: identity, steps }),
            Ok(None) => CastResolution::Missing,
            Err(_) => CastResolution::Unresolved,
        },
    )
}

fn evidence<'a, DB: DatabaseLike>(
    context: &ExpressionContext<'_, 'a, DB>,
    evidence: &OperandEvidence<'a, DB>,
    operand: Option<&Expr>,
) -> Result<Conversion<'a, DB>, LookupError> {
    let target = canonical_owned(context.database(), PgType::from_target(evidence.target()));
    let mut modifier = None;
    if evidence.conversion().is_empty()
        && let Some(operand) = operand
        && let OperandType::Known { type_name, typmod } = context.type_of(operand)?
        && canonical_owned(context.database(), PgType::from_target(&type_name)) == target
    {
        modifier = typmod;
    }
    Ok(Coercion {
        target: Engine::modified(CatalogType::from_pg_type(target), modifier)?,
        steps: evidence.conversion().to_vec(),
    })
}

pub(super) fn case_comparison<'a, DB: DatabaseLike>(
    subject_context: &ExpressionContext<'_, 'a, DB>,
    subject: &Expr,
    value_context: &ExpressionContext<'_, 'a, DB>,
    value: &Expr,
) -> Result<Option<Comparison<'a, DB>>, LookupError> {
    let resolution =
        value_context.equality(&subject_context.type_of(subject)?, &value_context.type_of(value)?);
    let OperatorResolution::Selected(selected) = resolution else { return Ok(None) };
    let Some(left) = selected.left() else { return Ok(None) };
    Ok(Some(OperatorCoercions {
        operator: OperatorHandle::new(selected.operator()),
        left: Some(evidence(subject_context, left, Some(subject))?),
        right: Some(evidence(value_context, selected.right(), Some(value))?),
    }))
}

fn applied<'a, DB: DatabaseLike>(
    context: &ExpressionContext<'_, 'a, DB>,
    application: &OperatorApplication<'_, 'a, DB>,
) -> Result<Option<Comparison<'a, DB>>, LookupError> {
    let (OperatorResolution::Selected(selected), Operand::Node(right)) =
        (application.resolution(), application.right())
    else {
        return Ok(None);
    };
    let left = match (selected.left(), application.left()) {
        (Some(selected), Some(written)) => Some(evidence(context, selected, Some(written))?),
        (None, None) => None,
        _ => return Ok(None),
    };
    Ok(Some(OperatorCoercions {
        operator: OperatorHandle::new(selected.operator()),
        left,
        right: Some(evidence(context, selected.right(), Some(right))?),
    }))
}

fn array<'a, DB: DatabaseLike>(
    context: &ExpressionContext<'_, 'a, DB>,
    selected: &SelectedOperator<'a, DB>,
    left: &Expr,
    untyped_literal: bool,
) -> Result<
    Option<ArrayCoercions<OperatorHandle<'a, DB>, CastHandle<'a, DB>, CatalogType>>,
    LookupError,
> {
    let Some(left_evidence) = selected.left() else { return Ok(None) };
    let element = evidence(context, selected.right(), None)?;
    let array = if element.steps.is_empty() {
        None
    } else {
        let target = CatalogType::from_pg_type(CatalogType::to_pg_type(&element.target).array());
        let step = if untyped_literal {
            CoercionStep::LiteralInput { type_name: target.clone() }
        } else {
            CoercionStep::Array { element }
        };
        Some(Coercion { target, steps: alloc::vec![step] })
    };
    Ok(Some(ArrayCoercions {
        comparison: OperatorCoercions {
            operator: OperatorHandle::new(selected.operator()),
            left: Some(evidence(context, left_evidence, Some(left))?),
            right: None,
        },
        array,
    }))
}

fn pattern<'a, DB: DatabaseLike>(
    context: &ExpressionContext<'_, 'a, DB>,
    applications: &[OperatorApplication<'_, 'a, DB>],
) -> Result<
    Option<
        PatternCoercions<
            OperatorHandle<'a, DB>,
            FunctionHandle<'a, DB>,
            CastHandle<'a, DB>,
            CatalogType,
        >,
    >,
    LookupError,
> {
    let [application] = applications else { return Ok(None) };
    let (Some(subject), OperatorResolution::Selected(selected)) =
        (application.left(), application.resolution())
    else {
        return Ok(None);
    };
    let Some(subject_evidence) = selected.left() else { return Ok(None) };
    let subject = Some(evidence(context, subject_evidence, Some(subject))?);
    let (escape_function, pattern, escape) = match application.right() {
        Operand::Node(pattern) => {
            (None, Some(evidence(context, selected.right(), Some(pattern))?), None)
        }
        Operand::Call(call) if selected.right().conversion().is_empty() => {
            let CallResolution::Selected(function) = call.resolution() else { return Ok(None) };
            let mut arguments =
                function.arguments().iter().zip(call.arguments()).map(|(selected, written)| {
                    evidence(context, selected.evidence(), Some(written))
                });
            (
                Some(FunctionHandle::new(function.function())),
                arguments.next().transpose()?,
                arguments.next().transpose()?,
            )
        }
        _ => return Ok(None),
    };
    Ok(Some(PatternCoercions {
        escape_function,
        operator: OperatorHandle::new(selected.operator()),
        subject,
        pattern,
        escape,
    }))
}

fn membership<'a, DB: DatabaseLike>(
    context: &ExpressionContext<'_, 'a, DB>,
    applications: Option<&[OperatorApplication<'_, 'a, DB>]>,
    left: &Expr,
    list: &[Expr],
) -> Result<
    Option<MembershipCoercions<OperatorHandle<'a, DB>, CastHandle<'a, DB>, CatalogType>>,
    LookupError,
> {
    let Some(applications) = applications else { return Ok(None) };
    let mut shared = None;
    let mut built: &[&Expr] = &[];
    let mut separate = Vec::new();
    for application in applications {
        let OperatorResolution::Selected(selected) = application.resolution() else {
            return Ok(None);
        };
        match application.right() {
            Operand::Any(ArraySource::Built(elements))
            | Operand::All(ArraySource::Built(elements)) => {
                shared = array(context, selected, left, false)?;
                if shared.is_none() {
                    return Ok(None);
                }
                built = elements;
            }
            Operand::Node(element) => {
                let Some(comparison) = applied(context, application)? else { return Ok(None) };
                separate.push((core::ptr::from_ref(*element), comparison));
            }
            _ => return Ok(None),
        }
    }
    let common = if built.is_empty() {
        None
    } else {
        let Collapse::Into(OperandType::Known { type_name, .. }) = context.collapse(left, built)?
        else {
            return Ok(None);
        };
        Some(type_name)
    };
    let mut elements = Vec::with_capacity(list.len());
    for element in list {
        if built.iter().any(|held| core::ptr::eq(*held, element)) {
            let Some(common) = &common else { return Ok(None) };
            let Some(converted) = context.element_evidence(
                element,
                common,
                crate::utils::coercion::Context::Implicit,
            )?
            else {
                return Ok(None);
            };
            elements.push(MembershipElement::Array(Some(evidence(
                context,
                &converted,
                Some(element),
            )?)));
        } else {
            let Some(position) =
                separate.iter().position(|(held, _)| core::ptr::eq(*held, element))
            else {
                return Ok(None);
            };
            elements.push(MembershipElement::Comparison(separate.swap_remove(position).1));
        }
    }
    Ok(Some(MembershipCoercions { array: shared, elements }))
}

fn constructed<'a, DB: DatabaseLike>(
    context: &ExpressionContext<'_, 'a, DB>,
    array: &Expr,
    elements: &[Expr],
) -> Result<Option<Vec<Option<Conversion<'a, DB>>>>, LookupError> {
    let OperandType::Known { type_name, typmod } = context.element_type_of(array)? else {
        return Ok(None);
    };
    let mut conversions = Vec::with_capacity(elements.len());
    for element in elements {
        let Some(selected) = context.element_evidence(
            element,
            &type_name,
            crate::utils::coercion::Context::Implicit,
        )?
        else {
            return Ok(None);
        };
        let mut converted = evidence(context, &selected, Some(element))?;
        converted.target = Engine::modified(converted.target, typmod)?;
        conversions.push(Some(converted));
    }
    Ok(Some(conversions))
}

/// Resolves subquery comparisons from their operator applications.
fn sublink<'a, DB: DatabaseLike>(
    context: &ExpressionContext<'_, 'a, DB>,
    applications: &[OperatorApplication<'_, 'a, DB>],
    left: &Expr,
) -> Result<
    Option<QuantifiedCoercions<OperatorHandle<'a, DB>, CastHandle<'a, DB>, CatalogType>>,
    LookupError,
> {
    let converted = |application: &OperatorApplication<'_, 'a, DB>| {
        let (OperatorResolution::Selected(selected), Operand::Output { .. }, Some(tested)) =
            (application.resolution(), application.right(), application.left())
        else {
            return Ok(None);
        };
        let Some(conversion) = selected.left() else { return Ok(None) };
        Ok(Some(OperatorCoercions {
            operator: OperatorHandle::new(selected.operator()),
            left: Some(evidence(context, conversion, Some(tested))?),
            right: None,
        }))
    };
    match applications {
        [] => Ok(None),
        [application] if application.left().is_some_and(|tested| core::ptr::eq(tested, left)) => {
            Ok(converted(application)?.map(|comparison| {
                QuantifiedCoercions::Scalar {
                    comparison,
                    elements: QuantifiedElements::Whole,
                    array: None,
                }
            }))
        }
        applications => {
            if let Expr::Function(function) = unnest(left)
                && (function.uses_odbc_syntax
                    || !matches!(&function.args, FunctionArguments::List(list) if list.args.iter().all(
                        |argument| matches!(argument, FunctionArg::Unnamed(FunctionArgExpr::Expr(_)))
                    )))
            {
                return Ok(None);
            }
            applications
                .iter()
                .map(converted)
                .collect::<Result<Vec<_>, _>>()
                .map(|comparisons| Some(QuantifiedCoercions::Row(comparisons)))
        }
    }
}

fn quantified<'a, DB: DatabaseLike>(
    context: &ExpressionContext<'_, 'a, DB>,
    applications: &[OperatorApplication<'_, 'a, DB>],
    right: &Expr,
) -> Result<
    Option<QuantifiedCoercions<OperatorHandle<'a, DB>, CastHandle<'a, DB>, CatalogType>>,
    LookupError,
> {
    let [application] = applications else { return Ok(None) };
    let (
        OperatorResolution::Selected(selected),
        Some(left),
        Operand::Any(ArraySource::Node(_)) | Operand::All(ArraySource::Node(_)),
    ) = (application.resolution(), application.left(), application.right())
    else {
        return Ok(None);
    };
    let Some(array) =
        array(context, selected, left, context.type_of(right)? == OperandType::UntypedLiteral)?
    else {
        return Ok(None);
    };
    let right = unnest(right);
    let elements = match right {
        Expr::Array(constructor) => {
            let Some(elements) = constructed(context, right, &constructor.elem)? else {
                return Ok(None);
            };
            QuantifiedElements::Constructor(elements)
        }
        _ => QuantifiedElements::Whole,
    };
    Ok(Some(QuantifiedCoercions::Scalar {
        comparison: array.comparison,
        elements,
        array: array.array,
    }))
}

impl<'a, DB: DatabaseLike> TruthContext<'a, DB> {
    pub(super) fn catalog_common_type(
        &self,
        _kind: CommonTypeKind,
        inputs: &[OperandType<'_>],
    ) -> Result<Option<CommonType<CastHandle<'a, DB>, CatalogType>>, LookupError> {
        if inputs.is_empty() {
            return Ok(None);
        }
        let mut sources = Vec::with_capacity(inputs.len());
        for input in inputs {
            let (source, modifier) = match input {
                OperandType::Known { type_name, typmod } => {
                    let source = canonical_owned(self.database, PgType::from_target(type_name));
                    Engine::modified(CatalogType::from_pg_type(source.clone()), *typmod)?;
                    (source, *typmod)
                }
                OperandType::UntypedLiteral => (PgType::UNKNOWN, None),
                OperandType::Unknown | OperandType::Sqlite { .. } => return Ok(None),
            };
            sources.push((source, modifier.filter(|modifier| *modifier >= 0)));
        }
        let Ok(Some(selected)) = select_common_type(self.database, &sources, |(source, _)| source)
        else {
            return Ok(None);
        };
        let target = canonical_owned(
            self.database,
            match selected {
                SelectedCommonType::At(position) => sources[position].0.clone(),
                SelectedCommonType::Base(base) => base,
                SelectedCommonType::AllUnknown => PgType::TEXT,
            },
        );
        let modifier = sources.first().and_then(|(_, modifier)| *modifier).filter(|modifier| {
            sources.iter().all(|(source, held)| source == &target && *held == Some(*modifier))
        });
        let identity = Engine::modified(CatalogType::from_pg_type(target.clone()), modifier)?;
        let mut conversions = Vec::with_capacity(sources.len());
        for (source, modifier) in &sources {
            let Some(steps) = conversion(self.database, source, *modifier, &target) else {
                return Ok(None);
            };
            conversions.push(Coercion { target: identity.clone(), steps });
        }
        Ok(Some(CommonType { target: identity, inputs: conversions }))
    }
}

#[cfg(test)]
mod tests {
    use sqlparser::{dialect::PostgreSqlDialect, parser::Parser};

    use super::*;
    use crate::{
        structs::{ExpressionScope, ParserDB},
        traits::FunctionLike,
    };

    #[test]
    fn similar_pattern_keeps_its_optional_escape() {
        let database = ParserDB::parse(&PostgreSqlDialect {}, "").expect("catalog parses");
        for (sql, has_escape) in
            [("'a' SIMILAR TO 'a%'", false), ("'a' SIMILAR TO 'a%' ESCAPE '!'", true)]
        {
            let expression = Parser::new(&PostgreSqlDialect {})
                .try_with_sql(sql)
                .expect("tokens parse")
                .parse_expr()
                .expect("expression parses");
            let context = ExpressionContext::for_expression(
                &expression,
                &ExpressionScope::Empty,
                &database,
                database.identifier_case(),
            )
            .expect("context resolves");
            let operations =
                ExpressionOperations::resolve(&context, &expression).expect("operations resolve");
            let pattern = operations.pattern.expect("pattern resolves");
            assert_eq!(
                pattern.escape_function.expect("escape function resolves").get().name(),
                "similar_to_escape"
            );
            assert!(pattern.pattern.is_some());
            assert_eq!(pattern.escape.is_some(), has_escape);
        }
    }

    #[test]
    fn calls_map_written_arguments_and_typed_defaults_to_parameters() {
        use sql_values::postgres::BuiltinType;
        use sqlparser_expr_eval::{CallArgument, Type};

        let database = ParserDB::parse(
            &PostgreSqlDialect {},
            "CREATE FUNCTION choose(first integer, second text DEFAULT 'fallback')
             RETURNS integer LANGUAGE sql IMMUTABLE AS 'SELECT first';",
        )
        .expect("catalog parses");
        for (sql, expected) in [
            ("choose(second => 'value', first => 1)", Some([Some(1), Some(0)])),
            ("choose(1, second => 'value')", Some([Some(0), Some(1)])),
            ("choose(1)", Some([Some(0), None])),
            ("choose(1, 'value')", None),
        ] {
            let expression = Parser::new(&PostgreSqlDialect {})
                .try_with_sql(sql)
                .expect("tokens parse")
                .parse_expr()
                .expect("expression parses");
            let context = ExpressionContext::for_expression(
                &expression,
                &ExpressionScope::Empty,
                &database,
                database.identifier_case(),
            )
            .expect("context resolves");
            let call = ExpressionOperations::resolve(&context, &expression)
                .expect("operations resolve")
                .call
                .expect("call resolves");
            let sqlparser_expr_eval::CallResolution::Function(call) = call else {
                panic!("function resolves without a type conversion");
            };
            let Some(expected) = expected else {
                assert!(call.parameters.is_none());
                continue;
            };
            let parameters = call.parameters.expect("parameter mapping exists");
            assert_eq!(parameters.len(), expected.len());
            for (argument, written) in parameters.iter().zip(expected) {
                match (argument, written) {
                    (CallArgument::Written(actual), Some(expected)) => {
                        assert_eq!(*actual, expected);
                    }
                    (CallArgument::Default(evaluation), None) => {
                        assert_eq!(
                            evaluation,
                            &sqlparser_expr_eval::Evaluation::unknown(Some(Type::Builtin(
                                BuiltinType::Text,
                            ))),
                        );
                    }
                    _ => panic!("unexpected parameter mapping for {sql}"),
                }
            }
        }
    }
    #[test]
    fn grammar_calls_preserve_equality_and_wildcard_plans() {
        use sqlparser::{dialect::PostgreSqlDialect, parser::Parser};

        use crate::structs::{ExpressionScope, ParserDB};

        let database = ParserDB::parse(&PostgreSqlDialect {}, "").expect("catalog parses");
        for (sql, wildcard) in [("NULLIF(1, 2)", false), ("count(*)", true)] {
            let expression = Parser::new(&PostgreSqlDialect {})
                .try_with_sql(sql)
                .expect("tokens parse")
                .parse_expr()
                .expect("expression parses");
            let context = ExpressionContext::for_expression(
                &expression,
                &ExpressionScope::Empty,
                &database,
                database.identifier_case(),
            )
            .expect("context resolves");
            let operations =
                ExpressionOperations::resolve(&context, &expression).expect("operations resolve");
            if wildcard {
                let call = operations.call.expect("aggregate resolves");
                let sqlparser_expr_eval::CallResolution::Function(call) = call else {
                    panic!("aggregate resolves without a type conversion");
                };
                assert_eq!(call.arguments, [None]);
                assert!(call.parameters.is_none());
            } else {
                assert!(operations.operator.is_some());
                assert!(operations.call.is_none());
            }
        }
    }

    struct BorrowedIdentities {
        available: bool,
    }

    impl<'a>
        Rebind<OperatorHandle<'a, ParserDB>, FunctionHandle<'a, ParserDB>, CastHandle<'a, ParserDB>>
        for BorrowedIdentities
    {
        type Operator = OperatorHandle<'a, ParserDB>;
        type Function = FunctionHandle<'a, ParserDB>;
        type Cast = CastHandle<'a, ParserDB>;

        fn operator(&self, operator: &Self::Operator) -> Option<Self::Operator> {
            self.available.then_some(*operator)
        }

        fn function(&self, function: &Self::Function) -> Option<Self::Function> {
            self.available.then_some(*function)
        }

        fn cast(&self, cast: &Self::Cast) -> Option<Self::Cast> {
            self.available.then(|| cast.clone())
        }
    }

    #[test]
    fn builders_drive_constant_evaluation() -> Result<(), crate::errors::Error> {
        use sql_values::postgres::PgValue;
        use sqlparser_expr_eval::{Guarantees, evaluate};

        let database = ParserDB::parse(
            &PostgreSqlDialect {},
            "CREATE FUNCTION positive(input integer) RETURNS boolean LANGUAGE sql IMMUTABLE AS 'SELECT input > 0';",
        )?;
        for sql in [
            "CASE 2 WHEN 1 THEN false WHEN 2 THEN true ELSE false END",
            "CAST('true' AS boolean)",
            "1 = 1",
            "bool('true')",
            "positive(1)",
            "(1, 2) = (1, 2)",
            "(1, 2) <> (1, 3)",
            "2 IN (1, 2)",
            "2 = ANY(ARRAY[1, 2])",
            "2 BETWEEN 1 AND 3",
            "NULL LIKE 'a%'",
        ] {
            let expression = Parser::new(&PostgreSqlDialect {}).try_with_sql(sql)?.parse_expr()?;
            let context = ExpressionContext::for_expression(
                &expression,
                &ExpressionScope::Empty,
                &database,
                database.identifier_case(),
            )?;
            let resolved = ExpressionOperations::resolve(&context, &expression)?;
            let mut operations = ExpressionOperations::new(resolved.data_type);
            if !resolved.case_comparisons.is_empty() {
                operations = operations.with_case_comparisons(resolved.case_comparisons);
            }
            if let CastResolution::Coercion(conversion) = resolved.explicit_cast {
                operations = operations.with_explicit_cast(conversion);
            }
            if let Some(operator) = resolved.operator {
                operations = operations.with_operator(operator);
            }
            if let Some(call) = resolved.call {
                operations = operations.with_call(call);
            }
            if let Some(membership) = resolved.membership {
                operations = operations.with_membership(membership);
            }
            if let Some(quantified) = resolved.quantified {
                operations = operations.with_quantified(quantified);
            }
            if let Some(row) = resolved.row {
                operations = operations.with_row(row);
            }
            if let Some(range) = resolved.range {
                operations = operations.with_range(range);
            }
            if let Some(pattern) = resolved.pattern {
                operations = operations.with_pattern(pattern);
            }
            let operations = operations
                .rebind(&BorrowedIdentities { available: true })
                .expect("identities bind");
            let mut truth = TruthContext::new(&database, database.identifier_case(), None)?;
            truth.loose_bindings.insert(&expression, operations);
            let value =
                evaluate(&expression, &PostgreSqlDialect {}, &mut truth, &Guarantees::new())?;
            if sql.starts_with("NULL") {
                assert!(value.is_always_null(), "{sql}");
            } else {
                assert_eq!(value.constant_value(), Some(&PgValue::Boolean(true)), "{sql}");
            }
        }
        Ok(())
    }

    #[test]
    fn cached_checks_preserve_constant_results() -> Result<(), crate::errors::Error> {
        use sql_values::postgres::PgValue;
        use sqlparser_expr_eval::{Guarantees, evaluate};

        use crate::traits::{CheckConstraintLike, TableLike};

        let database = ParserDB::parse(
            &PostgreSqlDialect {},
            "CREATE TABLE checked (
                value integer,
                CHECK (CASE 2 WHEN 1 THEN false WHEN 2 THEN true ELSE false END),
                CHECK (2 = ANY(ARRAY[1, 2])),
                CHECK (2 = ANY('{1,2}'::integer[])),
                CHECK ((NULL LIKE 'a%') IS NULL),
                CHECK ((NULL LIKE 'a!_b' ESCAPE '!') IS NULL),
                CHECK ((NULL SIMILAR TO 'a%') IS NULL),
                CHECK (bool('true')),
                CHECK (2 IN (value, 2)),
                CHECK (1::text = '1')
             );",
        )?;
        let table = database.tables().next().expect("table exists");
        for check in table.check_constraints(&database)? {
            let expression = check.expression(&database);
            for _ in 0..2 {
                let mut truth = TruthContext::new(&database, database.identifier_case(), None)?;
                truth.source = super::super::Source::Check(check);
                let value =
                    evaluate(expression, &PostgreSqlDialect {}, &mut truth, &Guarantees::new())?;
                assert_eq!(value.constant_value(), Some(&PgValue::Boolean(true)), "{expression}");
            }
        }
        Ok(())
    }

    #[test]
    fn common_type_rejects_incompatible_inputs() -> Result<(), crate::errors::Error> {
        use sql_values::postgres::BuiltinType;
        use sqlparser_expr_eval::{Context, Type};

        let database = ParserDB::parse(
            &PostgreSqlDialect {},
            "CREATE DOMAIN bounded AS integer CHECK (VALUE > 0);",
        )?;
        let mut truth = TruthContext::new(&database, database.identifier_case(), None)?;
        assert!(truth.common_type(CommonTypeKind::Coalesce, &[])?.is_none());
        let boolean = Parser::new(&PostgreSqlDialect {}).try_with_sql("true")?.parse_expr()?;
        let integer = Parser::new(&PostgreSqlDialect {}).try_with_sql("1")?.parse_expr()?;
        assert!(truth.common_type(CommonTypeKind::Coalesce, &[&boolean, &integer])?.is_none());
        let domain = Parser::new(&PostgreSqlDialect {}).try_with_sql("1::bounded")?.parse_expr()?;
        let common = truth
            .common_type(CommonTypeKind::Coalesce, &[&domain, &integer])?
            .expect("domain reduces to its base");
        assert_eq!(common.target, Type::Builtin(BuiltinType::Integer));
        assert!(matches!(common.inputs[0].steps.as_slice(), [CoercionStep::DomainToBase { .. }]));
        Ok(())
    }

    /// A cast whose operand type does not resolve stays unresolved, while one
    /// between resolved types the catalog does not join is missing, as
    /// PostgreSQL refuses `true::integer[]` with `42846`.
    #[test]
    fn unproved_casts_do_not_claim_conversions() -> Result<(), crate::errors::Error> {
        use sql_values::postgres::BuiltinType;
        use sqlparser_expr_eval::{Context, Type};

        let database = ParserDB::parse(&PostgreSqlDialect {}, "")?;
        for (sql, expected) in [
            ("missing()::integer", CastResolution::Unresolved),
            ("true::integer[]", CastResolution::Missing),
            ("true::bigint", CastResolution::Missing),
        ] {
            let expression = Parser::new(&PostgreSqlDialect {}).try_with_sql(sql)?.parse_expr()?;
            let mut truth = TruthContext::new(&database, database.identifier_case(), None)?;
            assert_eq!(
                truth.explicit_cast(&expression, &Type::Builtin(BuiltinType::Boolean))?,
                expected,
                "{sql}"
            );
        }
        let mut truth = TruthContext::new(&database, database.identifier_case(), None)?;
        assert_eq!(
            truth.explicit_coercion(
                &Type::Builtin(BuiltinType::Boolean),
                &Type::Builtin(BuiltinType::Bigint)
            )?,
            CastResolution::Missing
        );
        assert!(matches!(
            truth.explicit_coercion(
                &Type::Builtin(BuiltinType::Boolean),
                &Type::Builtin(BuiltinType::Integer)
            )?,
            CastResolution::Coercion(_)
        ));
        Ok(())
    }

    /// A cast from a type the catalog holds no facts for stays unresolved.
    #[test]
    fn casts_from_types_without_facts_stay_unresolved() -> Result<(), crate::errors::Error> {
        use sql_values::postgres::BuiltinType;
        use sqlparser_expr_eval::{Context, Type};

        use crate::{
            prelude::{IdentifierCase, TargetName},
            traits::{CheckConstraintLike, TableLike},
        };

        let database = ParserDB::parse(
            &PostgreSqlDialect {},
            "CREATE TABLE opaque (x undeclared, CONSTRAINT opaque_check CHECK ((x::integer) IS NULL));",
        )?;
        let table = database
            .table_by_target(TargetName::new("opaque", false), IdentifierCase::AsWritten)?
            .expect("table exists");
        for check in table.check_constraints(&database)? {
            let Expr::IsNull { expr: cast, .. } = check.expression(&database) else { panic!() };
            let mut truth = TruthContext::new(&database, database.identifier_case(), None)?;
            truth.source = super::super::Source::Check(check);
            assert_eq!(
                truth.explicit_cast(unnest(cast), &Type::Builtin(BuiltinType::Integer))?,
                CastResolution::Unresolved
            );
        }
        Ok(())
    }

    /// A missing cast survives rebinding, so the rebound occurrence still
    /// raises `42846`.
    #[test]
    fn rebound_missing_cast_raises_cannot_coerce() -> Result<(), crate::errors::Error> {
        use sqlparser_expr_eval::{Guarantees, Raises, evaluate, sqlstate::pg};

        let database = ParserDB::parse(&PostgreSqlDialect {}, "")?;
        let expression =
            Parser::new(&PostgreSqlDialect {}).try_with_sql("true::bigint")?.parse_expr()?;
        let context = ExpressionContext::for_expression(
            &expression,
            &ExpressionScope::Empty,
            &database,
            database.identifier_case(),
        )?;
        let rebound = ExpressionOperations::resolve(&context, &expression)?
            .rebind(&BorrowedIdentities { available: true })
            .expect("identities bind");
        assert_eq!(rebound.explicit_cast, CastResolution::Missing);
        let mut truth = TruthContext::new(&database, database.identifier_case(), None)?;
        truth.loose_bindings.insert(&expression, rebound);
        let value = evaluate(&expression, &PostgreSqlDialect {}, &mut truth, &Guarantees::new())?;
        assert_eq!(value.raises(), Raises::Only(pg::CANNOT_COERCE));
        assert!(value.always_raises());
        Ok(())
    }

    #[test]
    fn rebound_row_comparison_keeps_both_columns() -> Result<(), crate::errors::Error> {
        use sql_values::postgres::BuiltinType;
        use sqlparser_expr_eval::{Context, Type};

        let database = ParserDB::parse(&PostgreSqlDialect {}, "")?;
        let expression = Parser::new(&PostgreSqlDialect {})
            .try_with_sql("(1, 2::bigint) IN (SELECT 1, 2)")?
            .parse_expr()?;
        let context = ExpressionContext::for_expression(
            &expression,
            &ExpressionScope::Empty,
            &database,
            database.identifier_case(),
        )?;
        let resolved = ExpressionOperations::resolve(&context, &expression)?;
        let rebound =
            resolved.rebind(&BorrowedIdentities { available: true }).expect("identities bind");
        for operations in [resolved, rebound] {
            let mut truth = TruthContext::new(&database, database.identifier_case(), None)?;
            truth.loose_bindings.insert(&expression, operations);
            let plan = truth.quantified_coercions(&expression)?.expect("row comparison resolves");
            let QuantifiedCoercions::Row(comparisons) = plan else {
                panic!("row comparison required");
            };
            for (comparison, expected) in comparisons
                .iter()
                .zip([Type::Builtin(BuiltinType::Integer), Type::Builtin(BuiltinType::Bigint)])
            {
                let comparison = comparison.as_ref().expect("comparison resolves");
                assert_eq!(comparison.operator.get().name(), "=");
                assert_eq!(comparison.left.as_ref().expect("left coerces").target, expected);
            }
            assert_eq!(comparisons.len(), 2);
        }
        Ok(())
    }

    #[test]
    fn cached_casts_preserve_structural_conversions() -> Result<(), crate::errors::Error> {
        use sql_values::postgres::BuiltinType;
        use sqlparser_expr_eval::{Context, Type};

        use crate::{
            prelude::{IdentifierCase, TargetName},
            structs::{ParseOptions, PostgresCatalog, PostgresCatalogCast},
            traits::{CastContext, CheckConstraintLike, TableLike},
        };

        let database = ParseOptions::default()
            .with_postgres_catalog(PostgresCatalog::default().with_cast(
                PostgresCatalogCast::through_io(
                    TargetName::new("int4", false).with_schema("pg_catalog", false),
                    TargetName::new("text", false).with_schema("pg_catalog", false),
                    CastContext::Explicit,
                ),
            ))
            .parse(
                &PostgreSqlDialect {},
                "CREATE TYPE pair AS (field integer);
                 CREATE TABLE parent (field integer);
                 CREATE TABLE child () INHERITS (parent);
                 CREATE DOMAIN positive AS integer CHECK (VALUE > 0);
                 CREATE TABLE conversions (
                    composite pair,
                    inherited child,
                    CONSTRAINT composite_check CHECK ((composite::record) IS NULL),
                    CONSTRAINT record_check CHECK (((NULL::record)::pair) IS NULL),
                    CONSTRAINT inherited_check CHECK ((inherited::parent) IS NULL),
                    CONSTRAINT domain_check CHECK ((1::positive) IS NULL),
                    CONSTRAINT io_check CHECK ((1::text) IS NULL)
                 );",
            )?;
        let table = database
            .table_by_target(TargetName::new("conversions", false), IdentifierCase::AsWritten)?
            .expect("table exists");
        for check in table.check_constraints(&database)? {
            let Expr::IsNull { expr: cast, .. } = check.expression(&database) else {
                panic!("null test required");
            };
            let cast = unnest(cast);
            for _ in 0..2 {
                let mut truth = TruthContext::new(&database, database.identifier_case(), None)?;
                truth.source = super::super::Source::Check(check);
                let conversion = truth.explicit_cast(cast, &Type::Builtin(BuiltinType::Integer))?;
                let CastResolution::Coercion(conversion) = conversion else { panic!("{cast}") };
                let expression = cast.to_string();
                assert!(
                    conversion.steps.iter().any(|step| {
                        match step {
                            CoercionStep::CompositeToRecord => expression.contains("composite"),
                            CoercionStep::RecordToComposite => expression.contains("pair"),
                            CoercionStep::Inherited => expression.contains("inherited"),
                            CoercionStep::DomainCheck { .. } => expression.contains("positive"),
                            CoercionStep::InOut(_) => expression.contains("TEXT"),
                            _ => false,
                        }
                    }),
                    "{expression}"
                );
            }
        }
        Ok(())
    }

    #[test]
    fn rebound_pushed_cast_compares_converted_elements() -> Result<(), crate::errors::Error> {
        use sql_values::postgres::PgValue;
        use sqlparser_expr_eval::{Guarantees, evaluate};

        let database = ParserDB::parse(&PostgreSqlDialect {}, "")?;
        let expression = Parser::new(&PostgreSqlDialect {})
            .try_with_sql("2 = ANY(ARRAY[1, 2]::bigint[])")?
            .parse_expr()?;
        let context = ExpressionContext::for_expression(
            &expression,
            &ExpressionScope::Empty,
            &database,
            database.identifier_case(),
        )?;
        let mut operations = ExpressionOperations::resolve(&context, &expression)?;
        let Expr::AnyOp { right, .. } = &expression else { panic!("quantified expression") };
        let Expr::Cast { expr, .. } = unnest(right) else { panic!("array cast") };
        let Expr::Array(constructor) = unnest(expr) else { panic!("array constructor") };
        let conversions =
            constructed(&context, right, &constructor.elem)?.expect("array elements convert");
        let Some(QuantifiedCoercions::Scalar { comparison, array, .. }) =
            operations.quantified.take()
        else {
            panic!("scalar comparison");
        };
        let operations = operations
            .with_quantified(QuantifiedCoercions::Scalar {
                comparison,
                elements: QuantifiedElements::PushedCast(conversions),
                array,
            })
            .rebind(&BorrowedIdentities { available: true })
            .expect("identities bind");
        let mut truth = TruthContext::new(&database, database.identifier_case(), None)?;
        truth.loose_bindings.insert(&expression, operations);
        let value = evaluate(&expression, &PostgreSqlDialect {}, &mut truth, &Guarantees::new())?;
        assert_eq!(value.constant_value(), Some(&PgValue::Boolean(true)));
        Ok(())
    }

    #[test]
    fn rebinding_refuses_unavailable_catalog_objects() -> Result<(), crate::errors::Error> {
        let database = ParserDB::parse(&PostgreSqlDialect {}, "")?;
        for sql in [
            "CASE 1 WHEN 1 THEN true ELSE false END",
            "1::bigint",
            "2 IN (1)",
            "(1, 2) IN (SELECT 1, 2)",
        ] {
            let expression = Parser::new(&PostgreSqlDialect {}).try_with_sql(sql)?.parse_expr()?;
            let context = ExpressionContext::for_expression(
                &expression,
                &ExpressionScope::Empty,
                &database,
                database.identifier_case(),
            )?;
            let operations = ExpressionOperations::resolve(&context, &expression)?;
            assert!(operations.rebind(&BorrowedIdentities { available: false }).is_none(), "{sql}");
        }
        Ok(())
    }

    #[test]
    fn argument_modifier_errors_reach_callers() -> Result<(), crate::errors::Error> {
        use crate::prelude::TargetName;

        let database = ParserDB::parse(
            &PostgreSqlDialect {},
            "CREATE FUNCTION checked_boolean(input boolean) RETURNS boolean LANGUAGE sql AS 'SELECT input';",
        )?;
        let expression = Parser::new(&PostgreSqlDialect {})
            .try_with_sql("checked_boolean(VALUE)")?
            .parse_expr()?;
        let context = ExpressionContext::for_value(
            &expression,
            OperandType::Known {
                type_name: TargetName::new("bool", false).with_schema("pg_catalog", false),
                typmod: Some(0),
            },
            &database,
            database.identifier_case(),
        )?;
        assert!(matches!(
            ExpressionOperations::resolve(&context, &expression),
            Err(LookupError::InvalidTypeModifier { modifier: 0, .. })
        ));
        Ok(())
    }
}
