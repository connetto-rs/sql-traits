//! Finds a stored function by its identity, its folded name or its address,
//! and keeps the body each stored function parses to once a reader asks for
//! it.

use alloc::boxed::Box;
use core::{cmp::Ordering, ptr};

use super::{GenericDB, Kept, SchemaProfile};
use crate::{
    errors::LookupError,
    impls::{TextBody, parse_body, parse_text},
    structs::{FunctionBody, IdentifierCase, ParsedBody},
    traits::FunctionLike,
    utils::object_name::{RelationKey, stored_function_key},
};

/// The body each stored function of a database parses to, as its first
/// reader parsed it.
pub(crate) type FunctionBodies = Kept<Result<TextBody, LookupError>>;

impl<P: SchemaProfile> GenericDB<P> {
    /// The position of the stored function at `function`.
    pub(crate) fn function_position(&self, function: &P::Function) -> Option<usize> {
        let position = self
            .functions
            .binary_search_by(|(held, _)| {
                if ptr::eq(held.as_ref(), function) {
                    return Ordering::Equal;
                }
                held.name().cmp(function.name()).then_with(|| held.as_ref().cmp(function))
            })
            .ok()?;
        ptr::eq(self.functions[position].0.as_ref(), function).then_some(position)
    }

    /// The positions of the stored functions whose stored identity is `key`,
    /// ascending.
    pub(crate) fn function_positions_keyed<'db, 'key>(
        &'db self,
        key: &'key RelationKey,
    ) -> impl Iterator<Item = usize> + use<'db, 'key, P> {
        let namespaces = self.namespaces();
        self.functions.positions_named(&key.name).into_iter().filter(move |position| {
            stored_function_key(
                namespaces,
                self.functions[*position].0.as_ref(),
                IdentifierCase::AsWritten,
            ) == *key
        })
    }

    /// The positions of the stored functions whose stored name folds as
    /// `name` does, ascending.
    pub(crate) fn function_positions_named<'db>(
        &'db self,
        name: &str,
    ) -> impl Iterator<Item = usize> + use<'db, P> {
        let folded = IdentifierCase::Folded.compared_form(name, false).into_owned();
        self.functions.positions_named(name).into_iter().filter(move |position| {
            IdentifierCase::Folded.compared_form(self.functions[*position].0.name(), false)
                == folded.as_str()
        })
    }

    /// The body of `function`, parsed from its text the first time this
    /// database is asked, as [`FunctionLike::parsed_body`] describes.
    pub(crate) fn kept_body<'f>(
        &'f self,
        function: &'f P::Function,
    ) -> Result<ParsedBody<'f>, LookupError> {
        let Some(FunctionBody::Text(text)) = function.written_body() else {
            return parse_body(function, self);
        };
        let Some(kept) = self
            .function_position(function)
            .and_then(|position| self.function_bodies.at(position, self.functions.len()))
        else {
            return parse_body(function, self);
        };
        kept.get_or_init(|| Box::new(parse_text(function, text, self)))
            .as_ref()
            .map(TextBody::borrowed)
            .map_err(Clone::clone)
    }
}
