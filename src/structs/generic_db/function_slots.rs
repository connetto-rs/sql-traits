//! Finds a stored function by its identity, its folded name or its address,
//! and keeps the body each stored function parses to once a reader asks for
//! it.

use alloc::boxed::Box;
use core::{fmt, ptr};

use once_cell::race::OnceBox;

use super::{GenericDB, SchemaProfile};
use crate::{
    errors::LookupError,
    impls::{TextBody, parse_body, parse_text},
    structs::{FunctionBody, IdentifierCase, ParsedBody},
    traits::FunctionLike,
    utils::object_name::{RelationKey, stored_function_key},
};

/// A body written as text as its first reader parsed it.
type KeptBody = OnceBox<Result<TextBody, LookupError>>;

/// The body each stored function of a database parses to, by position, the
/// room for them made by the first reader.
#[derive(Default)]
pub(crate) struct FunctionBodies {
    bodies: OnceBox<Box<[KeptBody]>>,
}

impl fmt::Debug for FunctionBodies {
    /// Counts the bodies parsed.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let parsed = self
            .bodies
            .get()
            .map_or(0, |bodies| bodies.iter().filter(|body| body.get().is_some()).count());
        formatter.debug_struct("FunctionBodies").field("parsed", &parsed).finish()
    }
}

impl<P: SchemaProfile> GenericDB<P> {
    /// The position of the stored function at `function`.
    pub(crate) fn function_position(&self, function: &P::Function) -> Option<usize> {
        let position = self
            .functions
            .binary_search_by(|(held, _)| {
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
        let (Some(position), Some(FunctionBody::Text(text))) =
            (self.function_position(function), function.written_body())
        else {
            return parse_body(function, self);
        };
        let bodies = self.function_bodies.bodies.get_or_init(|| {
            (0..self.functions.len()).map(|_| OnceBox::new()).collect::<Box<[_]>>().into()
        });
        bodies[position]
            .get_or_init(|| Box::new(parse_text(function, text, self)))
            .as_ref()
            .map(TextBody::borrowed)
            .map_err(Clone::clone)
    }
}
