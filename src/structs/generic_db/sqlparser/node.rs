//! The `sqlparser` node a [`ParserDB`](super::ParserDB) holds, tagged with
//! the dialect of the database holding it.

use alloc::sync::Arc;
use core::{
    cmp::Ordering,
    fmt,
    hash::{Hash, Hasher},
    marker::PhantomData,
    ops::{ControlFlow, Deref, DerefMut},
};

use ref_cast::RefCast;
use sqlparser::ast::{Visitor, VisitorMut};

use crate::utils::walk::{Walk, WalkMut};

/// An `sqlparser` node held by a [`ParserDB<D>`](super::ParserDB).
///
/// `sqlparser` nodes carry no dialect, so the database's object traits are
/// implemented on this wrapper, which names the database through `D`. It
/// dereferences to the node, and a node lent out of another one is viewed as
/// a `Node` through [`Node::from_ref`].
#[derive(RefCast)]
#[repr(transparent)]
pub struct Node<T, D> {
    node: T,
    #[trivial]
    dialect: PhantomData<D>,
}

impl<T, D> Node<T, D> {
    /// Tags `node` with the dialect `D`.
    #[must_use]
    #[inline]
    pub const fn new(node: T) -> Self {
        Self { node, dialect: PhantomData }
    }

    /// Views `node` as a node tagged with the dialect `D`.
    #[must_use]
    #[inline]
    pub fn from_ref(node: &T) -> &Self {
        Self::ref_cast(node)
    }

    /// Shares the allocation of `node` as a node tagged with `D`.
    #[must_use]
    #[inline]
    pub(crate) fn share(node: &Arc<T>) -> Arc<Self> {
        // SAFETY: `Self` is `repr(transparent)` over `T`, so both have one
        // size and alignment, as `Arc::from_raw` requires.
        unsafe { Arc::from_raw(Arc::into_raw(Arc::clone(node)).cast::<Self>()) }
    }

    /// The node this wrapper holds.
    #[must_use]
    #[inline]
    pub fn into_inner(self) -> T {
        self.node
    }

    /// The node `shared` holds, cloned first when another `Arc` shares it.
    #[inline]
    pub(crate) fn make_mut(shared: &mut Arc<Self>) -> &mut T
    where
        T: Clone,
    {
        &mut Arc::make_mut(shared).node
    }
}

impl<T, D> From<T> for Node<T, D> {
    #[inline]
    fn from(node: T) -> Self {
        Self::new(node)
    }
}

impl<T, D> Deref for Node<T, D> {
    type Target = T;

    #[inline]
    fn deref(&self) -> &T {
        &self.node
    }
}

impl<T, D> DerefMut for Node<T, D> {
    #[inline]
    fn deref_mut(&mut self) -> &mut T {
        &mut self.node
    }
}

impl<T, D> AsRef<T> for Node<T, D> {
    #[inline]
    fn as_ref(&self) -> &T {
        &self.node
    }
}

impl<T: Clone, D> Clone for Node<T, D> {
    #[inline]
    fn clone(&self) -> Self {
        Self::new(self.node.clone())
    }
}

impl<T: fmt::Debug, D> fmt::Debug for Node<T, D> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.node.fmt(f)
    }
}

impl<T: fmt::Display, D> fmt::Display for Node<T, D> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.node.fmt(f)
    }
}

impl<T: PartialEq, D> PartialEq for Node<T, D> {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.node == other.node
    }
}

impl<T: PartialEq, D> PartialEq<T> for Node<T, D> {
    #[inline]
    fn eq(&self, other: &T) -> bool {
        self.node == *other
    }
}

impl<T: Eq, D> Eq for Node<T, D> {}

impl<T: PartialOrd, D> PartialOrd for Node<T, D> {
    #[inline]
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        self.node.partial_cmp(&other.node)
    }
}

impl<T: Ord, D> Ord for Node<T, D> {
    #[inline]
    fn cmp(&self, other: &Self) -> Ordering {
        self.node.cmp(&other.node)
    }
}

impl<T: Hash, D> Hash for Node<T, D> {
    #[inline]
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.node.hash(state);
    }
}

impl<T: Walk, D> Walk for Node<T, D> {
    #[inline]
    fn walk_erased(&self, visitor: &mut dyn Visitor<Break = ()>) -> ControlFlow<()> {
        self.node.walk_erased(visitor)
    }
}

impl<T: WalkMut, D> WalkMut for Node<T, D> {
    #[inline]
    fn walk_erased_mut(&mut self, visitor: &mut dyn VisitorMut<Break = ()>) -> ControlFlow<()> {
        self.node.walk_erased_mut(visitor)
    }
}
