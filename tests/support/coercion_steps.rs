//! A label naming the steps of a coercion plan.

use sql_traits::prelude::*;
use sqlparser_expr_eval::{CoercionStep, Type};

/// The steps of a conversion plan, each named by what it applies, joined by
/// `,`.
pub(crate) fn steps<D: ParserDialect>(
    db: &ParserDB<D>,
    plan: &[CoercionStep<CastHandle<'_, ParserDB<D>>, CatalogType>],
) -> String {
    let cast = |handle: &CastHandle<'_, ParserDB<D>>| {
        handle
            .get()
            .or_else(|| db.casts()?.find(|cast| CastHandle::new(*cast, db) == *handle))
            .map_or_else(
                || format!("{handle:?}"),
                |cast| format!("{}->{}", cast.source_type(db).name(), cast.target_type(db).name()),
            )
    };
    let type_name = |identity: &Type<CatalogType>| {
        match identity {
            Type::Builtin(builtin) => builtin.catalog_name().to_owned(),
            Type::Catalog(handle) => {
                handle
                    .type_name(db)
                    .map_or_else(|| format!("{handle:?}"), |name| name.name().to_owned())
            }
        }
    };
    plan.iter()
        .map(|step| {
            match step {
                CoercionStep::LiteralInput { type_name: identity } => {
                    format!("input {}", type_name(identity))
                }
                CoercionStep::DomainToBase { base } => format!("base {}", type_name(base)),
                CoercionStep::Relabel(relabel) => format!("relabel {}", cast(relabel)),
                CoercionStep::Function(function) => format!("function {}", cast(function)),
                CoercionStep::InOut(conversion) => format!("io {}", cast(conversion)),
                CoercionStep::AutomaticInOut { target } => format!("text io {}", type_name(target)),
                CoercionStep::Array { element } => format!("array[{}]", steps(db, &element.steps)),
                CoercionStep::RecordToComposite => "record->composite".to_owned(),
                CoercionStep::CompositeToRecord => "composite->record".to_owned(),
                CoercionStep::Inherited => "inherited".to_owned(),
                CoercionStep::LengthCoercion { cast: length, typmod } => {
                    format!("length {} {typmod}", cast(length))
                }
                CoercionStep::DomainCheck { domain } => {
                    domain.type_name(db).map_or_else(
                        || format!("check {domain:?}"),
                        |name| format!("check {}", name.name()),
                    )
                }
            }
        })
        .collect::<Vec<_>>()
        .join(",")
}
