//! Keeps one answer per object of a database once its first reader has
//! computed it.

use alloc::boxed::Box;
use core::fmt;

use once_cell::race::OnceBox;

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
