//! What an [`Assumption::Values`] holds of the references and calls a read
//! evaluates.

use alloc::{
    string::{String, ToString},
    vec::Vec,
};
use core::{ops::ControlFlow, ptr};

use sqlparser::ast::{
    Expr, Function, FunctionBehavior, FunctionDefinitionSetParam, Ident, Value, ValueWithSpan,
    Visitor,
};
use sqlparser_expr_eval::{
    Context, Evaluation, Raises, Values,
    syntax::{is_reference, unnest},
};

use super::{
    Assumption, TruthContext,
    setting::{current_setting_alone, option_name},
};
use crate::{
    errors::LookupError,
    structs::{CatalogType, IdentifierCase, expression_context::plain_arguments},
    traits::{DatabaseLike, FunctionLike},
    utils::walk::walk,
};

/// A call an [`Assumption::Values`] holds to values wherever the read meets
/// a call of the same functions with arguments written alike.
#[derive(Clone, PartialEq)]
pub(super) struct BoundCall {
    /// The call as the assumption writes it.
    call: Function,
    /// The addresses of the functions it may run, sorted.
    functions: Vec<usize>,
    /// The values it takes.
    values: Values,
    /// Whether it may be `NULL`.
    null: bool,
    /// The setting it reads, lowercased, when it is `current_setting` with a
    /// literal name.
    setting: Option<String>,
}

/// The parts naming the reference `expression` is, `None` for any other
/// expression.
fn reference_parts(expression: &Expr) -> Option<&[Ident]> {
    match expression {
        Expr::Identifier(ident) => Some(core::slice::from_ref(ident)),
        Expr::CompoundIdentifier(parts) => Some(parts),
        _ => None,
    }
}

/// Whether the references `written` and `assumed` are spelled as one name
/// under `case`.
fn same_reference(written: &Expr, assumed: &Expr, case: IdentifierCase) -> bool {
    match (reference_parts(written), reference_parts(assumed)) {
        (Some(written), Some(assumed)) => {
            written.len() == assumed.len()
                && written.iter().zip(assumed).all(|(written, assumed)| {
                    case.identifiers_match(
                        &written.value,
                        written.quote_style.is_some(),
                        &assumed.value,
                        assumed.quote_style.is_some(),
                    )
                })
        }
        _ => {
            matches!(
                (written, assumed),
                (
                    Expr::Value(ValueWithSpan { value: Value::Placeholder(written), .. }),
                    Expr::Value(ValueWithSpan { value: Value::Placeholder(assumed), .. }),
                ) if written == assumed
            )
        }
    }
}

/// Stops at the first name, positional parameter or query a node holds.
struct ReadsName;

impl Visitor for ReadsName {
    type Break = ();

    fn pre_visit_expr(&mut self, expression: &Expr) -> ControlFlow<()> {
        if is_reference(expression) { ControlFlow::Break(()) } else { ControlFlow::Continue(()) }
    }

    fn pre_visit_query(&mut self, _query: &sqlparser::ast::Query) -> ControlFlow<()> {
        ControlFlow::Break(())
    }
}

/// The call `expression` is when it is one with a plain argument list
/// reading no name.
fn nameless_call(expression: &Expr) -> Option<&Function> {
    let Expr::Function(call) = expression else { return None };
    let arguments = plain_arguments(call)?;
    arguments.iter().all(|argument| walk(*argument, &mut ReadsName).is_continue()).then_some(call)
}

impl<'a, DB: DatabaseLike> TruthContext<'a, DB> {
    /// The calls the [`Assumption::Values`] among `assumptions` hold to
    /// values. A call of no known function, or of a volatile one, holds to
    /// none.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ValueAssumptionSubject`] for an assumption of
    /// neither a reference nor a call whose arguments read no name, and the
    /// lookup errors resolving an assumed call raises.
    pub(super) fn bound_calls(
        &self,
        assumptions: &[Assumption<'a, DB>],
    ) -> Result<Vec<BoundCall>, LookupError> {
        let mut bound = Vec::new();
        for assumption in assumptions {
            let Assumption::Values { expression, values, null } = *assumption else { continue };
            let subject = unnest(expression);
            if is_reference(subject) {
                continue;
            }
            let Some(call) = nameless_call(subject) else {
                return Err(LookupError::ValueAssumptionSubject {
                    expression: expression.to_string(),
                });
            };
            let reached: Vec<&DB::Function> =
                self.database.functions_reached_by(call, self.case)?.collect();
            if reached.is_empty()
                || reached
                    .iter()
                    .any(|function| function.volatility() == FunctionBehavior::Volatile)
            {
                continue;
            }
            let setting = current_setting_alone(&reached)
                .then(|| self.literal_arguments(call))
                .flatten()
                .map(|(name, _)| name.to_ascii_lowercase());
            let mut functions: Vec<usize> =
                reached.into_iter().map(|function| ptr::from_ref(function).addr()).collect();
            functions.sort_unstable();
            functions.dedup();
            bound.push(BoundCall {
                call: call.clone(),
                functions,
                values: values.clone(),
                null,
                setting,
            });
        }
        Ok(bound)
    }

    /// The calls held to values that keep them in the body of a function
    /// setting the options `set`, all but those reading one of them.
    pub(super) fn carried_bound(&self, set: &[FunctionDefinitionSetParam]) -> Vec<BoundCall> {
        self.bound
            .iter()
            .filter(|bound| {
                bound.setting.as_ref().is_none_or(|setting| {
                    !set.iter().any(|parameter| option_name(&parameter.name) == *setting)
                })
            })
            .cloned()
            .collect()
    }

    /// What `expression` evaluates to as the calls held to values hold it,
    /// `None` where it is no call of the same functions as one of them with
    /// arguments written alike.
    ///
    /// # Errors
    ///
    /// Returns the lookup errors resolving the call raises.
    pub(super) fn bound_value(
        &mut self,
        expression: &Expr,
    ) -> Result<Option<Evaluation<CatalogType>>, LookupError> {
        if self.bound.is_empty() {
            return Ok(None);
        }
        let Expr::Function(call) = expression else { return Ok(None) };
        if plain_arguments(call).is_none()
            || !self.bound.iter().any(|bound| bound.call.args == call.args)
        {
            return Ok(None);
        }
        let mut functions: Vec<usize> = self
            .runnable(call)?
            .into_iter()
            .map(|function| ptr::from_ref(function).addr())
            .collect();
        functions.sort_unstable();
        functions.dedup();
        let holds =
            |bound: &&BoundCall| bound.call.args == call.args && bound.functions == functions;
        if !self.bound.iter().any(|bound| holds(&bound)) {
            return Ok(None);
        }
        let returns = self.callees(call)?.into_iter().find_map(|callee| callee.returns);
        Ok(self.bound.iter().filter(holds).fold(None, |met, bound| {
            let value =
                Evaluation::new(returns.clone(), bound.null, Raises::Never, bound.values.clone());
            Some(match met {
                Some(met) => value.meet(&met),
                None => value,
            })
        }))
    }

    /// The named values read by the references of the caller's site spelled
    /// as `expression`, a reference, is.
    pub(super) fn assumed_references(&self, expression: &Expr) -> Vec<usize> {
        let subject = unnest(expression);
        let Some(site) = self.site.as_ref().filter(|_| is_reference(subject)) else {
            return Vec::new();
        };
        let mut named: Vec<usize> = site
            .references
            .iter()
            .filter(|(_, written, _)| same_reference(written, subject, self.case))
            .filter_map(|&(.., named)| named)
            .collect();
        named.sort_unstable();
        named.dedup();
        named
    }
}
