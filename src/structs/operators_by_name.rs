//! Submodule defining the operators of a database filed by name and kind.

use alloc::{boxed::Box, string::String, vec::Vec};

use once_cell::race::OnceBox;

use crate::{
    structs::TargetName,
    traits::{DatabaseLike, OperatorKind, OperatorLike},
    utils::{call_typing::Declared, coercion::canonical_owned, postgres_types::PgType},
};

/// The operators of a database filed by name and kind, so that resolving an
/// operator reads only the operators of the invoked name and kind, the
/// operand types of which the first resolution of that name parses.
///
/// [`DatabaseLike::operators_by_name`] answers the index a database keeps,
/// which [`DatabaseLike::resolve_operator`] reads.
#[derive(Debug)]
pub struct OperatorsByName {
    /// The operators of each name and kind, sorted by name and kind.
    named: Vec<Named>,
}

/// The operators of one name and kind.
#[derive(Debug)]
struct Named {
    name: String,
    kind: OperatorKind,
    /// The position of each operator among [`DatabaseLike::operators`],
    /// ascending.
    positions: Vec<usize>,
    /// The operand types each operator declares, parsed by the first lookup.
    signatures: OnceBox<Vec<Option<Signature>>>,
}

/// The operand types an operator declares.
#[derive(Debug)]
pub(crate) struct Signature {
    /// The declared operand types, canonical, left first.
    pub(crate) declared: Declared,
    /// The position among the operators of its name and kind of the first
    /// declaring the same operand types.
    pub(crate) first: usize,
}

impl OperatorsByName {
    /// Files the operators `database` holds, none when its catalog is
    /// unavailable.
    #[must_use]
    pub fn new<D: DatabaseLike>(database: &D) -> Self {
        Self::of(database, |_| true)
    }

    /// Files the operators `database` holds that `keeps` keeps.
    pub(crate) fn of<D: DatabaseLike>(database: &D, keeps: impl Fn(&D::Operator) -> bool) -> Self {
        let mut filed: Vec<(TargetName<'_>, OperatorKind, usize)> = database
            .operators()
            .into_iter()
            .flatten()
            .enumerate()
            .filter(|(_, operator)| keeps(operator))
            .map(|(position, operator)| (operator.target_name(), operator.kind(), position))
            .collect();
        filed.sort_by(|(left, left_kind, _), (right, right_kind, _)| {
            (left.name(), left_kind).cmp(&(right.name(), right_kind))
        });
        let named = filed
            .chunk_by(|(left, left_kind, _), (right, right_kind, _)| {
                left.name() == right.name() && left_kind == right_kind
            })
            .map(|run| {
                Named {
                    name: String::from(run[0].0.name()),
                    kind: run[0].1,
                    positions: run.iter().map(|(_, _, position)| *position).collect(),
                    signatures: OnceBox::new(),
                }
            })
            .collect();
        Self { named }
    }

    /// The operators named exactly `name` of `kind` among those `database`
    /// holds, which filed them here, in the order it holds them, each with the
    /// operand types it declares or [`None`] when one of them is unknown.
    pub(crate) fn named<'i, 'db, D: DatabaseLike>(
        &'i self,
        database: &'db D,
        name: &str,
        kind: OperatorKind,
    ) -> impl Iterator<Item = (&'db D::Operator, Option<&'i Signature>)> {
        let named = self
            .named
            .binary_search_by(|named| (named.name.as_str(), named.kind).cmp(&(name, kind)))
            .ok()
            .map(|position| &self.named[position]);
        let positions = named.map_or(&[][..], |named| named.positions.as_slice());
        let signatures = named.map_or(&[][..], |named| {
            named
                .signatures
                .get_or_init(|| Box::new(signatures(database, at(database, positions))))
                .as_slice()
        });
        at(database, positions).zip(signatures.iter().map(Option::as_ref))
    }
}

/// The operators `database` holds at the ascending `positions`.
fn at<'db, D: DatabaseLike>(
    database: &'db D,
    positions: &[usize],
) -> impl Iterator<Item = &'db D::Operator> {
    let mut operators = database.operators();
    let mut next = 0;
    positions.iter().map_while(move |&position| {
        let operator = operators.as_mut()?.nth(position - next);
        next = position + 1;
        operator
    })
}

/// The operand types each of `operators` declares, [`None`] for an operator
/// declaring one of unknown type.
fn signatures<'db, D: DatabaseLike>(
    database: &'db D,
    operators: impl Iterator<Item = &'db D::Operator>,
) -> Vec<Option<Signature>> {
    let declared: Vec<Option<Declared>> =
        operators.map(|operator| declared(database, operator)).collect();
    let firsts: Vec<usize> = declared
        .iter()
        .enumerate()
        .map(|(at, own)| declared[..at].iter().position(|other| other == own).unwrap_or(at))
        .collect();
    declared
        .into_iter()
        .zip(firsts)
        .map(|(declared, first)| Some(Signature { declared: declared?, first }))
        .collect()
}

/// The operand types `operator` declares, canonical, left first, or [`None`]
/// when one of them is unknown.
fn declared<D: DatabaseLike>(database: &D, operator: &D::Operator) -> Option<Declared> {
    let of = |name: TargetName<'_>| Some(canonical_owned(database, PgType::from_target(&name)));
    let right = of(operator.right_type(database)?);
    Some(match operator.kind() {
        OperatorKind::Prefix => Vec::from([right]),
        OperatorKind::Binary => Vec::from([of(operator.left_type(database)?), right]),
    })
}
