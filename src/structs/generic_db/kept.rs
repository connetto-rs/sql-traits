//! Keeps one answer per object of a database once its first reader has
//! computed it.

use alloc::{boxed::Box, collections::BTreeMap, sync::Arc, vec::Vec};
use core::fmt;

use once_cell::race::OnceBox;

use super::function_slots::FunctionBodies;
use crate::structs::{CatalogType, TargetName};

/// One answer per object of one kind, by the object's position in the
/// database, the room for them made by the first reader.
pub(crate) struct Kept<T>(OnceBox<Box<[OnceBox<T>]>>);

impl<T> Default for Kept<T> {
    fn default() -> Self {
        Self(OnceBox::new())
    }
}

impl<T> Kept<T> {
    /// Where the answer of the object at `position` among `count` is kept.
    pub(crate) fn at(&self, position: usize, count: usize) -> Option<&OnceBox<T>> {
        self.0.get_or_init(|| Box::new((0..count).map(|_| OnceBox::new()).collect())).get(position)
    }
}

impl<T> fmt::Debug for Kept<T> {
    /// Counts the answers kept.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let kept = self
            .0
            .get()
            .map_or(0, |slots| slots.iter().filter(|slot| slot.get().is_some()).count());
        fmt::Debug::fmt(&kept, formatter)
    }
}

/// The catalog type of each argument of each stored function.
pub(crate) type ArgumentTypes = Kept<Vec<Option<CatalogType>>>;

/// The answers a reopened database hands to the one built from it, their
/// functions being the same.
#[derive(Clone)]
pub(crate) struct CarriedAnswers {
    function_bodies: Arc<FunctionBodies>,
    argument_types: Arc<ArgumentTypes>,
    /// How many more relations each name has than in the reopened database,
    /// for the names added or removed since. The row type of a relation may be
    /// the type of an argument.
    relations: BTreeMap<TargetName<'static>, i32>,
}

impl CarriedAnswers {
    pub(crate) fn new(
        function_bodies: Arc<FunctionBodies>,
        argument_types: Arc<ArgumentTypes>,
    ) -> Self {
        Self { function_bodies, argument_types, relations: BTreeMap::new() }
    }

    /// Counts `by` more relations stored under `name`.
    pub(crate) fn count_relation(&mut self, name: &TargetName<'_>, by: i32) {
        *self.relations.entry(name.clone().into_owned()).or_default() += by;
    }

    /// The bodies, and the argument types when every name has as many
    /// relations as in the reopened database, else none.
    pub(crate) fn into_answers(self) -> (Arc<FunctionBodies>, Arc<ArgumentTypes>) {
        let argument_types = if self.relations.values().all(|more| *more == 0) {
            self.argument_types
        } else {
            Arc::default()
        };
        (self.function_bodies, argument_types)
    }
}
