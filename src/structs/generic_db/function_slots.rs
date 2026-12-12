//! Finds a stored function by its identity, its folded name or its address,
//! and keeps the body each stored function parses to once a reader asks for
//! it.

use alloc::{boxed::Box, collections::BTreeMap, string::String, vec::Vec};
use core::{fmt, ptr};

use once_cell::race::OnceBox;

use super::{GenericDB, SchemaProfile, Stored, builder::KeyIndex};
use crate::{
    errors::LookupError,
    impls::parse_body,
    structs::{FunctionBody, IdentifierCase, ParsedBody},
    traits::FunctionLike,
    utils::object_name::{Namespaces, RelationKey, stored_function_key},
};

/// A body as its first reader parsed it.
type KeptBody = OnceBox<Result<ParsedBody<'static>, LookupError>>;

/// The positions of a database's stored functions, by identity, folded name
/// and address, with the body each parses to.
pub(crate) struct FunctionSlots {
    /// Positions by normalized `(schema, name)`.
    ///
    /// Functions have their own pool of names, apart from relations, and a
    /// name carrying several argument lists holds several functions, so the
    /// positions of one key stay ascending and lookup answers agree with
    /// scanning the list.
    by_key: BTreeMap<RelationKey, Vec<usize>>,
    /// Folded key to the stored keys reaching it, holding only the keys that
    /// differ from it.
    by_folded_key: BTreeMap<RelationKey, Vec<RelationKey>>,
    /// Positions by the folded stored name, ascending within a name.
    by_name: BTreeMap<String, Vec<usize>>,
    /// The address of each stored function, ascending, with its position.
    by_address: Vec<(usize, usize)>,
    /// The body of each stored function, by position.
    bodies: Box<[KeptBody]>,
}

impl FunctionSlots {
    /// The slots of `functions` named under `namespaces`, no body parsed yet.
    pub(crate) fn new<F: FunctionLike>(namespaces: Namespaces, functions: &[Stored<F>]) -> Self {
        let mut keys = KeyIndex::default();
        let mut by_name: BTreeMap<String, Vec<usize>> = BTreeMap::new();
        let mut by_address = Vec::with_capacity(functions.len());
        for (position, (function, _)) in functions.iter().enumerate() {
            keys.file(position, |case| stored_function_key(namespaces, function.as_ref(), case));
            let name = IdentifierCase::Folded.compared_form(function.name(), false).into_owned();
            by_name.entry(name).or_default().push(position);
            by_address.push((ptr::from_ref(function.as_ref()).addr(), position));
        }
        by_address.sort_unstable();
        let (by_key, by_folded_key) = keys.finish();
        Self {
            by_key,
            by_folded_key,
            by_name,
            by_address,
            bodies: functions.iter().map(|_| OnceBox::new()).collect(),
        }
    }

    /// The positions of the functions whose stored identity is `key`,
    /// ascending.
    pub(crate) fn keyed(&self, key: &RelationKey) -> &[usize] {
        self.by_key.get(key).map_or(&[], Vec::as_slice)
    }

    /// The stored keys whose folded form is `key`.
    pub(crate) fn folding_to(&self, key: &RelationKey) -> &[RelationKey] {
        self.by_folded_key.get(key).map_or(&[], Vec::as_slice)
    }

    /// The positions of the functions whose stored name folds as `name`
    /// does, ascending.
    pub(crate) fn named(&self, name: &str) -> &[usize] {
        self.by_name
            .get(IdentifierCase::Folded.compared_form(name, false).as_ref())
            .map_or(&[], Vec::as_slice)
    }

    /// The position of the stored function at `function`.
    pub(crate) fn position<F>(&self, function: &F) -> Option<usize> {
        let address = ptr::from_ref(function).addr();
        let index = self.by_address.binary_search_by_key(&address, |(held, _)| *held).ok()?;
        Some(self.by_address[index].1)
    }
}

impl Clone for FunctionSlots {
    /// Copies the lookups, leaving every body to be parsed again.
    fn clone(&self) -> Self {
        Self {
            by_key: self.by_key.clone(),
            by_folded_key: self.by_folded_key.clone(),
            by_name: self.by_name.clone(),
            by_address: self.by_address.clone(),
            bodies: self.bodies.iter().map(|_| OnceBox::new()).collect(),
        }
    }
}

impl fmt::Debug for FunctionSlots {
    /// Counts the entries of each lookup and the bodies parsed.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("FunctionSlots")
            .field("by_key", &self.by_key.len())
            .field("by_folded_key", &self.by_folded_key.len())
            .field("by_name", &self.by_name.len())
            .field("by_address", &self.by_address.len())
            .field("bodies", &self.bodies.iter().filter(|body| body.get().is_some()).count())
            .finish()
    }
}

impl<P: SchemaProfile> GenericDB<P> {
    /// The body of `function`, parsed from its text the first time this
    /// database is asked, as [`FunctionLike::parsed_body`] describes.
    pub(crate) fn kept_body<'f>(
        &'f self,
        function: &'f P::Function,
    ) -> Result<ParsedBody<'f>, LookupError> {
        let text = matches!(
            function.written_body(),
            Some(FunctionBody::Text(_) | FunctionBody::BoundDefinition(_))
        );
        let Some(position) = self.function_slots.position(function).filter(|_| text) else {
            return parse_body(function, self);
        };
        self.function_slots.bodies[position]
            .get_or_init(|| Box::new(parse_body(function, self).map(ParsedBody::into_owned)))
            .as_ref()
            .map(ParsedBody::borrowed)
            .map_err(Clone::clone)
    }
}
