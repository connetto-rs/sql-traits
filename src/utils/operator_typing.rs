//! Resolves an operator invocation to the `pg_operator` overload PostgreSQL
//! selects, as `oper`, `binary_oper_exact` and `oper_select_candidate` do.

use alloc::{borrow::Cow, vec::Vec};

use crate::{
    structs::{
        IdentifierCase, OperandType, OperatorResolution, OperatorsByName, SelectedOperator,
        Signature, TargetName,
    },
    traits::{DatabaseLike, OperatorKind, OperatorLike},
    utils::{
        call_typing::{
            Actual, Binding, Refusal, Selection, bind, bound_type_name, parameter_evidence, select,
            typed_input,
        },
        coercion::{base, canonical_owned},
        object_name::RoutinePath,
        postgres_types::PgType,
    },
};

/// An operator of the invoked name, with the names and types of the operands
/// it declares.
struct Candidate<'s, 'db, O> {
    operator: &'db O,
    left: Option<TargetName<'db>>,
    right: TargetName<'db>,
    /// The operand types it declares.
    signature: &'s Signature,
}

impl<'s, 'db, O: OperatorLike> Candidate<'s, 'db, O> {
    /// The candidate `operator` declaring `signature` makes, or [`None`] when
    /// an operand type it declares is unknown.
    fn of(database: &'db O::DB, operator: &'db O, signature: &'s Signature) -> Option<Self> {
        let right = operator.right_type(database)?;
        let left = match operator.kind() {
            OperatorKind::Prefix => None,
            OperatorKind::Binary => Some(operator.left_type(database)?),
        };
        Some(Self { operator, left, right, signature })
    }
}

/// The operators among `operators` of the invoked name and arity, each with
/// the operand types it declares, that `admits` keeps, an unqualified name
/// looked up on `path`, the earliest of identical signatures kept, as
/// `OpernameGetCandidates` gathers them, or [`None`] when an operator's
/// operand types are unknown.
fn candidates<'s, 'db, D: DatabaseLike>(
    database: &'db D,
    operators: impl Iterator<Item = (&'db D::Operator, Option<&'s Signature>)>,
    name: &TargetName<'_>,
    path: RoutinePath<'_>,
    case: IdentifierCase,
    admits: &dyn Fn(&D::Operator) -> bool,
) -> Option<Vec<Candidate<'s, 'db, D::Operator>>> {
    let path: Vec<(&str, bool)> = match name.schema() {
        Some(schema) => Vec::from([(schema, name.schema_is_quoted())]),
        None => path.schemas(database),
    };
    let mut reached: Vec<(usize, &'db D::Operator, Option<&'s Signature>)> = operators
        .filter(|(operator, _)| admits(operator))
        .filter_map(|(operator, signature)| {
            let declared_as = operator.target_name();
            let (schema, quoted) = (declared_as.schema()?, declared_as.schema_is_quoted());
            let rank = path.iter().position(|&(entry, entry_quoted)| {
                case.identifiers_match(schema, quoted, entry, entry_quoted)
            })?;
            Some((rank, operator, signature))
        })
        .collect();
    reached.sort_by_key(|(rank, _, _)| *rank);
    let mut kept: Vec<Candidate<'s, 'db, D::Operator>> = Vec::with_capacity(reached.len());
    for (_, operator, signature) in reached {
        let signature = signature?;
        if kept.iter().all(|held| held.signature.first != signature.first) {
            kept.push(Candidate::of(database, operator, signature)?);
        }
    }
    Some(kept)
}

/// The operator PostgreSQL runs for `operator` applied to `right`, and to
/// `left` for a binary operator, among the operators `admits` keeps, an
/// unqualified name looked up on `path`.
pub(crate) fn resolve_operator<'db, D: DatabaseLike>(
    database: &'db D,
    operator: &TargetName<'_>,
    left: Option<&OperandType<'_>>,
    right: &OperandType<'_>,
    path: RoutinePath<'_>,
    case: IdentifierCase,
    admits: &dyn Fn(&D::Operator) -> bool,
) -> OperatorResolution<'db, D> {
    if database.operators().is_none() {
        return OperatorResolution::Undetermined;
    }
    let kind = if left.is_some() { OperatorKind::Binary } else { OperatorKind::Prefix };
    let Some((inputs, typmods)) = left
        .into_iter()
        .chain(core::iter::once(right))
        .map(|operand| typed_input(database, operand))
        .collect::<Option<(Vec<PgType>, Vec<Option<i32>>)>>()
    else {
        return OperatorResolution::Undetermined;
    };
    let filed;
    let index = if let Some(index) = database.operators_by_name() {
        index
    } else {
        filed = OperatorsByName::of(database, |held| held.target_name().name() == operator.name());
        &filed
    };
    let named = index.named(database, operator.name(), kind);
    let Some(candidates) = candidates(database, named, operator, path, case, admits) else {
        return OperatorResolution::Undetermined;
    };
    match exact(database, &candidates, &inputs) {
        Err(Undecided) => OperatorResolution::Undetermined,
        Ok(Some(candidate)) => {
            let sources: Vec<&PgType> = inputs.iter().collect();
            selected(database, candidate, None, &sources, &typmods)
        }
        Ok(None) => select_candidate(database, &candidates, inputs, &typmods),
    }
}

/// What `oper_select_candidate` makes of the candidates, none of which
/// declares the operand types exactly.
fn select_candidate<'db, D: DatabaseLike>(
    database: &'db D,
    candidates: &[Candidate<'_, 'db, D::Operator>],
    inputs: Vec<PgType>,
    typmods: &[Option<i32>],
) -> OperatorResolution<'db, D> {
    let actuals: Vec<Option<Actual<'_>>> =
        inputs.into_iter().map(|pg_type| Some(Actual { pg_type, spelling: "" })).collect();
    let bound: Vec<(usize, Binding<'_>)> = candidates
        .iter()
        .enumerate()
        .filter_map(|(position, candidate)| {
            Some((position, bind(database, candidate.signature.declared.as_slice(), &actuals)?))
        })
        .collect();
    if bound.is_empty() {
        return OperatorResolution::NotFound;
    }
    match select(database, &bound, &actuals) {
        Selection::Chosen(position) => {
            let binding =
                bound.iter().find(|(held, _)| *held == position).map(|(_, binding)| binding);
            let sources: Vec<&PgType> =
                actuals.iter().flatten().map(|actual| &actual.pg_type).collect();
            selected(database, &candidates[position], binding, &sources, typmods)
        }
        Selection::Undetermined(_) => OperatorResolution::Undetermined,
        Selection::Refused => {
            OperatorResolution::Ambiguous(
                bound.iter().map(|(position, _)| candidates[*position].operator).collect(),
            )
        }
    }
}

/// A step whose facts the database does not hold.
struct Undecided;

/// The candidate `binary_oper_exact` finds declaring the operand types
/// exactly, an untyped operand of a binary operator read as the other
/// operand's type and then as that type's domain base type.
fn exact<'c, 's, 'db, D: DatabaseLike>(
    database: &D,
    candidates: &'c [Candidate<'s, 'db, D::Operator>],
    inputs: &[PgType],
) -> Result<Option<&'c Candidate<'s, 'db, D::Operator>>, Undecided> {
    let declaring = |types: &[&PgType]| {
        candidates.iter().find(|candidate| {
            let declared = candidate.signature.declared.iter().map(Option::as_ref);
            declared.eq(types.iter().copied().map(Some))
        })
    };
    let assumed = match inputs {
        [left, right] if left.is_unknown() => right,
        [left, right] if right.is_unknown() => left,
        _ => return Ok(declaring(&inputs.iter().collect::<Vec<_>>())),
    };
    if let Some(found) = declaring(&[assumed, assumed]) {
        return Ok(Some(found));
    }
    Ok(match base(database, assumed).map_err(|_| Undecided)? {
        Cow::Borrowed(_) => None,
        Cow::Owned(base) => declaring(&[&base, &base]),
    })
}

/// The selection of `candidate`, each operand of type `sources` with the
/// modifiers `typmods` taking its declared type or what `binding` binds a
/// polymorphic declaration to, with the conversion that carries it there.
fn selected<'db, D: DatabaseLike>(
    database: &'db D,
    candidate: &Candidate<'_, 'db, D::Operator>,
    binding: Option<&Binding<'_>>,
    sources: &[&PgType],
    typmods: &[Option<i32>],
) -> OperatorResolution<'db, D> {
    let operand = |position: usize, name: &TargetName<'db>| {
        parameter_evidence(
            database,
            candidate.signature.declared[position].as_ref(),
            Some(name),
            binding,
            sources[position],
            typmods[position],
        )
    };
    let operands = candidate
        .left
        .as_ref()
        .map(|name| operand(0, name))
        .transpose()
        .and_then(|left| Ok((operand(usize::from(left.is_some()), &candidate.right)?, left)));
    match operands {
        Ok((right, left)) => {
            OperatorResolution::Selected(SelectedOperator::new(
                candidate.operator,
                left,
                right,
                result_type(database, candidate.operator, binding),
            ))
        }
        Err(Refusal::Unbound) => OperatorResolution::UnboundPolymorphic(candidate.operator),
        Err(Refusal::Undetermined) => OperatorResolution::Undetermined,
    }
}

/// The type `operator` returns, its declared result named canonically or the
/// type `binding` binds a polymorphic result to, [`None`] when the database
/// does not answer it or the binding leaves it open.
fn result_type<'db, D: DatabaseLike>(
    database: &'db D,
    operator: &'db D::Operator,
    binding: Option<&Binding<'_>>,
) -> Option<TargetName<'db>> {
    let declared = canonical_owned(database, PgType::from_target(&operator.result_type(database)?));
    bound_type_name(database, &declared, binding)
}
