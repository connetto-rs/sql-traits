//! A sequence whose clones share their storage, read, inserted into and
//! removed from by position in logarithmic time.
//!
//! The entries sit in the leaves of a tree whose branches count the entries
//! under each child. A clone shares the whole tree, and a change copies only
//! the nodes on the path to the entries it touches when another clone still
//! holds them.

use alloc::{sync::Arc, vec::Vec};
use core::ops::{Index, IndexMut};

const LEAF_CAPACITY: usize = 64;
const BRANCH_CAPACITY: usize = 32;
const LEAF_FILL: usize = LEAF_CAPACITY * 3 / 4;
const BRANCH_FILL: usize = BRANCH_CAPACITY * 3 / 4;

#[derive(Clone)]
enum Node<E> {
    Leaf(Vec<E>),
    Branch(Branch<E>),
}

#[derive(Clone)]
struct Branch<E> {
    len: usize,
    /// The number of entries under each child, by the child's position.
    lens: Vec<usize>,
    children: Vec<Arc<Node<E>>>,
}

impl<E> Node<E> {
    fn len(&self) -> usize {
        match self {
            Self::Leaf(entries) => entries.len(),
            Self::Branch(branch) => branch.len,
        }
    }

    /// How many entries a leaf, or children a branch, holds.
    fn width(&self) -> usize {
        match self {
            Self::Leaf(entries) => entries.len(),
            Self::Branch(branch) => branch.children.len(),
        }
    }

    /// The most entries a leaf, or children a branch, holds.
    const fn capacity(&self) -> usize {
        match self {
            Self::Leaf(_) => LEAF_CAPACITY,
            Self::Branch(_) => BRANCH_CAPACITY,
        }
    }

    /// Whether the node holds few enough entries or children to merge into a
    /// neighbour.
    fn is_sparse(&self) -> bool {
        self.width() < self.capacity() / 4
    }

    fn first(&self) -> Option<&E> {
        let mut node = self;
        loop {
            match node {
                Self::Leaf(entries) => return entries.first(),
                Self::Branch(branch) => node = branch.children.first()?,
            }
        }
    }

    fn get(&self, mut position: usize) -> Option<&E> {
        let mut node = self;
        loop {
            match node {
                Self::Leaf(entries) => return entries.get(position),
                Self::Branch(branch) => {
                    let child = branch.locate(&mut position)?;
                    node = &branch.children[child];
                }
            }
        }
    }
}

impl<E> Branch<E> {
    /// The child holding the entry at `position`, which becomes the position
    /// within that child.
    fn locate(&self, position: &mut usize) -> Option<usize> {
        for (child, len) in self.lens.iter().enumerate() {
            if *position < *len {
                return Some(child);
            }
            *position -= len;
        }
        None
    }

    /// A branch over `children`.
    fn of(children: Vec<Arc<Node<E>>>) -> Self {
        let lens: Vec<usize> = children.iter().map(|child| child.len()).collect();
        Self { len: lens.iter().sum(), lens, children }
    }
}

impl<E: Clone> Node<E> {
    /// Inserts `entry` at `position`, at most the length, returning the right
    /// half when the node overflows and splits.
    fn insert(&mut self, position: usize, entry: E) -> Option<Self> {
        match self {
            Self::Leaf(entries) => {
                entries.insert(position, entry);
                (entries.len() > LEAF_CAPACITY)
                    .then(|| Self::Leaf(entries.split_off(entries.len() / 2)))
            }
            Self::Branch(branch) => {
                let mut local = position;
                let mut child = branch.children.len() - 1;
                for (index, len) in branch.lens.iter().enumerate() {
                    if local <= *len {
                        child = index;
                        break;
                    }
                    local -= len;
                }
                let split = Arc::make_mut(&mut branch.children[child]).insert(local, entry);
                branch.len += 1;
                if let Some(right) = split {
                    branch.lens[child] = branch.children[child].len();
                    branch.lens.insert(child + 1, right.len());
                    branch.children.insert(child + 1, Arc::new(right));
                } else {
                    branch.lens[child] += 1;
                }
                (branch.children.len() > BRANCH_CAPACITY).then(|| {
                    let half = branch.children.len() / 2;
                    let right = Branch::of(branch.children.split_off(half));
                    branch.lens.truncate(half);
                    branch.len -= right.len;
                    Self::Branch(right)
                })
            }
        }
    }

    /// Removes the entry at `position`, panicking when it is past the end.
    fn remove(&mut self, position: usize) -> E {
        match self {
            Self::Leaf(entries) => entries.remove(position),
            Self::Branch(branch) => {
                let mut local = position;
                let child = branch.locate(&mut local).unwrap_or(branch.children.len());
                let removed = Arc::make_mut(&mut branch.children[child]).remove(local);
                branch.len -= 1;
                branch.lens[child] -= 1;
                if branch.lens[child] == 0 {
                    branch.lens.remove(child);
                    branch.children.remove(child);
                } else if branch.children[child].is_sparse() && branch.children.len() > 1 {
                    let left = if child + 1 < branch.children.len() { child } else { child - 1 };
                    branch.merge(left);
                }
                removed
            }
        }
    }
}

impl<E: Clone> Branch<E> {
    /// Merges the child at `left` with the one after it, a node of the same
    /// level, when both fit in one node.
    fn merge(&mut self, left: usize) {
        let (first, second) = (&self.children[left], &self.children[left + 1]);
        if first.width() + second.width() > first.capacity() {
            return;
        }
        let right = self.children.remove(left + 1);
        let right_len = self.lens.remove(left + 1);
        let right = Arc::try_unwrap(right).unwrap_or_else(|shared| (*shared).clone());
        match (Arc::make_mut(&mut self.children[left]), right) {
            (Node::Leaf(first), Node::Leaf(mut second)) => first.append(&mut second),
            (Node::Branch(first), Node::Branch(mut second)) => {
                first.len += second.len;
                first.lens.append(&mut second.lens);
                first.children.append(&mut second.children);
            }
            _ => {}
        }
        self.lens[left] += right_len;
    }
}

/// A sequence of entries whose clones share their storage.
#[derive(Clone)]
pub(crate) struct PVec<E> {
    root: Arc<Node<E>>,
}

impl<E> Default for PVec<E> {
    fn default() -> Self {
        Self { root: Arc::new(Node::Leaf(Vec::new())) }
    }
}

impl<E> PVec<E> {
    pub(crate) fn len(&self) -> usize {
        self.root.len()
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub(crate) fn get(&self, position: usize) -> Option<&E> {
        self.root.get(position)
    }

    /// The entries in order.
    pub(crate) fn iter(&self) -> Iter<'_, E> {
        self.iter_from(0)
    }

    /// The entries from `position` on, in order.
    pub(crate) fn iter_from(&self, mut position: usize) -> Iter<'_, E> {
        let remaining = self.len().saturating_sub(position);
        let mut stack = Vec::new();
        let mut node = &*self.root;
        loop {
            match node {
                Node::Leaf(entries) => {
                    let leaf = entries.get(position..).unwrap_or_default().iter();
                    return Iter { stack, leaf, remaining };
                }
                Node::Branch(branch) => {
                    let mut child = branch.children.len();
                    for (index, len) in branch.lens.iter().enumerate() {
                        if position < *len {
                            child = index;
                            break;
                        }
                        position -= len;
                    }
                    let Some(next) = branch.children.get(child) else {
                        return Iter { stack, leaf: [].iter(), remaining };
                    };
                    stack.push(branch.children[child + 1..].iter());
                    node = next;
                }
            }
        }
    }

    /// The first position whose entry `before` rejects, `before` accepting
    /// every entry ahead of the ones it rejects.
    pub(crate) fn partition_point(&self, mut before: impl FnMut(&E) -> bool) -> usize {
        let mut offset = 0;
        let mut node = &*self.root;
        loop {
            match node {
                Node::Leaf(entries) => return offset + entries.partition_point(&mut before),
                Node::Branch(branch) => {
                    // A branch holds no empty child, so the point sits in the
                    // last child whose first entry `before` accepts.
                    let accepted = branch
                        .children
                        .partition_point(|child| child.first().is_some_and(&mut before));
                    let Some(child) = accepted.checked_sub(1) else {
                        return offset;
                    };
                    offset += branch.lens[..child].iter().sum::<usize>();
                    node = &branch.children[child];
                }
            }
        }
    }
}

impl<E: Clone> PVec<E> {
    /// Inserts `entry` at `position`, shifting the entries from there on.
    ///
    /// # Panics
    ///
    /// Panics when `position` exceeds the length.
    pub(crate) fn insert(&mut self, position: usize, entry: E) {
        assert!(position <= self.len(), "insertion position past the end");
        let root = Arc::make_mut(&mut self.root);
        if let Some(right) = root.insert(position, entry) {
            let left = core::mem::replace(root, Node::Leaf(Vec::new()));
            *root = Node::Branch(Branch::of(alloc::vec![Arc::new(left), Arc::new(right)]));
        }
    }

    /// Removes the entry at `position`, shifting the entries after it.
    ///
    /// # Panics
    ///
    /// Panics when `position` is past the last entry.
    pub(crate) fn remove(&mut self, position: usize) -> E {
        let root = Arc::make_mut(&mut self.root);
        let removed = root.remove(position);
        while let Node::Branch(branch) = root
            && branch.children.len() == 1
        {
            let only = branch.children.remove(0);
            *root = Arc::try_unwrap(only).unwrap_or_else(|shared| (*shared).clone());
        }
        removed
    }

    /// The entries in order, open to change.
    pub(crate) fn iter_mut(&mut self) -> IterMut<'_, E> {
        let remaining = self.len();
        match Arc::make_mut(&mut self.root) {
            Node::Leaf(entries) => {
                IterMut { stack: Vec::new(), leaf: entries.iter_mut(), remaining }
            }
            Node::Branch(branch) => {
                IterMut {
                    stack: alloc::vec![branch.children.iter_mut()],
                    leaf: [].iter_mut(),
                    remaining,
                }
            }
        }
    }

    /// Keeps the entries `keep` accepts, in order.
    pub(crate) fn retain(&mut self, mut keep: impl FnMut(&E) -> bool) {
        let before = self.len();
        let kept: Vec<E> = self.iter().filter(|entry| keep(entry)).cloned().collect();
        if kept.len() != before {
            *self = Self::from(kept);
        }
    }
}

impl<E> From<Vec<E>> for PVec<E> {
    fn from(entries: Vec<E>) -> Self {
        if entries.len() <= LEAF_CAPACITY {
            return Self { root: Arc::new(Node::Leaf(entries)) };
        }
        let mut level: Vec<Arc<Node<E>>> = Vec::with_capacity(entries.len() / LEAF_FILL + 1);
        let mut leaf = Vec::with_capacity(LEAF_FILL);
        for entry in entries {
            leaf.push(entry);
            if leaf.len() == LEAF_FILL {
                level.push(Arc::new(Node::Leaf(core::mem::replace(
                    &mut leaf,
                    Vec::with_capacity(LEAF_FILL),
                ))));
            }
        }
        if !leaf.is_empty() {
            level.push(Arc::new(Node::Leaf(leaf)));
        }
        while level.len() > 1 {
            let mut parents = Vec::with_capacity(level.len() / BRANCH_FILL + 1);
            let mut children = Vec::with_capacity(BRANCH_FILL);
            for child in level {
                children.push(child);
                if children.len() == BRANCH_FILL {
                    parents.push(Arc::new(Node::Branch(Branch::of(core::mem::replace(
                        &mut children,
                        Vec::with_capacity(BRANCH_FILL),
                    )))));
                }
            }
            if !children.is_empty() {
                parents.push(Arc::new(Node::Branch(Branch::of(children))));
            }
            level = parents;
        }
        Self { root: level.pop().unwrap_or_else(|| Arc::new(Node::Leaf(Vec::new()))) }
    }
}

impl<E> Index<usize> for PVec<E> {
    type Output = E;

    fn index(&self, mut position: usize) -> &E {
        let mut node = &*self.root;
        loop {
            match node {
                Node::Leaf(entries) => return &entries[position],
                Node::Branch(branch) => {
                    let child = branch.locate(&mut position).unwrap_or(branch.children.len());
                    node = &branch.children[child];
                }
            }
        }
    }
}

impl<E: Clone> IndexMut<usize> for PVec<E> {
    fn index_mut(&mut self, mut position: usize) -> &mut E {
        let mut node = Arc::make_mut(&mut self.root);
        loop {
            match node {
                Node::Leaf(entries) => return &mut entries[position],
                Node::Branch(branch) => {
                    let child = branch.locate(&mut position).unwrap_or(branch.children.len());
                    node = Arc::make_mut(&mut branch.children[child]);
                }
            }
        }
    }
}

impl<'a, E> IntoIterator for &'a PVec<E> {
    type Item = &'a E;
    type IntoIter = Iter<'a, E>;

    fn into_iter(self) -> Iter<'a, E> {
        self.iter()
    }
}

/// The entries of a [`PVec`] in order.
pub(crate) struct Iter<'a, E> {
    /// The children of each branch on the path still to walk.
    stack: Vec<core::slice::Iter<'a, Arc<Node<E>>>>,
    leaf: core::slice::Iter<'a, E>,
    remaining: usize,
}

impl<'a, E> Iterator for Iter<'a, E> {
    type Item = &'a E;

    fn next(&mut self) -> Option<&'a E> {
        loop {
            if let Some(entry) = self.leaf.next() {
                self.remaining -= 1;
                return Some(entry);
            }
            let child = loop {
                let top = self.stack.last_mut()?;
                match top.next() {
                    Some(child) => break child,
                    None => {
                        self.stack.pop();
                    }
                }
            };
            let mut node = &**child;
            loop {
                match node {
                    Node::Leaf(entries) => {
                        self.leaf = entries.iter();
                        break;
                    }
                    Node::Branch(branch) => {
                        let mut children = branch.children.iter();
                        let Some(first) = children.next() else { break };
                        self.stack.push(children);
                        node = first;
                    }
                }
            }
        }
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.remaining, Some(self.remaining))
    }
}

impl<E> ExactSizeIterator for Iter<'_, E> {}

impl<E> Clone for Iter<'_, E> {
    fn clone(&self) -> Self {
        Self { stack: self.stack.clone(), leaf: self.leaf.clone(), remaining: self.remaining }
    }
}

/// The entries of a [`PVec`] in order, open to change.
pub(crate) struct IterMut<'a, E> {
    stack: Vec<core::slice::IterMut<'a, Arc<Node<E>>>>,
    leaf: core::slice::IterMut<'a, E>,
    remaining: usize,
}

impl<'a, E: Clone> Iterator for IterMut<'a, E> {
    type Item = &'a mut E;

    fn next(&mut self) -> Option<&'a mut E> {
        loop {
            if let Some(entry) = self.leaf.next() {
                self.remaining -= 1;
                return Some(entry);
            }
            let child = loop {
                let top = self.stack.last_mut()?;
                match top.next() {
                    Some(child) => break child,
                    None => {
                        self.stack.pop();
                    }
                }
            };
            match Arc::make_mut(child) {
                Node::Leaf(entries) => self.leaf = entries.iter_mut(),
                Node::Branch(branch) => self.stack.push(branch.children.iter_mut()),
            }
        }
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.remaining, Some(self.remaining))
    }

    /// Skips the subtrees ahead of the entry `skipped` places on without
    /// copying them.
    fn nth(&mut self, mut skipped: usize) -> Option<&'a mut E> {
        loop {
            let in_leaf = self.leaf.len();
            if skipped < in_leaf {
                self.remaining -= skipped + 1;
                return self.leaf.nth(skipped);
            }
            skipped -= in_leaf;
            self.remaining -= in_leaf;
            self.leaf = core::slice::IterMut::default();
            let child = loop {
                let top = self.stack.last_mut()?;
                match top.next() {
                    Some(child) if skipped >= child.len() => {
                        skipped -= child.len();
                        self.remaining -= child.len();
                    }
                    Some(child) => break child,
                    None => {
                        self.stack.pop();
                    }
                }
            };
            match Arc::make_mut(child) {
                Node::Leaf(entries) => self.leaf = entries.iter_mut(),
                Node::Branch(branch) => self.stack.push(branch.children.iter_mut()),
            }
        }
    }
}

impl<E: Clone> ExactSizeIterator for IterMut<'_, E> {}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use proptest::prelude::*;

    use super::PVec;

    #[derive(Clone, Debug)]
    enum Operation {
        Insert(usize, u32),
        Remove(usize),
        Set(usize, u32),
        Retain(u32),
        Clone,
    }

    fn operation() -> impl Strategy<Value = Operation> {
        prop_oneof![
            6 => (any::<usize>(), any::<u32>()).prop_map(|(at, value)| Operation::Insert(at, value)),
            3 => any::<usize>().prop_map(Operation::Remove),
            1 => (any::<usize>(), any::<u32>()).prop_map(|(at, value)| Operation::Set(at, value)),
            1 => (2..7u32).prop_map(Operation::Retain),
            1 => Just(Operation::Clone),
        ]
    }

    fn check(sequence: &PVec<u32>, model: &[u32]) {
        assert_eq!(sequence.len(), model.len());
        assert!(sequence.iter().eq(model.iter()));
        for (position, value) in model.iter().enumerate() {
            assert_eq!(sequence.get(position), Some(value));
            assert_eq!(sequence[position], *value);
            assert!(sequence.iter_from(position).eq(model[position..].iter()));
        }
        assert_eq!(sequence.get(model.len()), None);
        assert_eq!(sequence.iter_from(model.len() + 1).count(), 0);
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(64))]

        /// Every operation answers as the same operation on a `Vec` does,
        /// and a clone taken along the way keeps the entries it saw.
        #[test]
        fn agrees_with_a_vec(
            seed in proptest::collection::vec(any::<u32>(), 0..400),
            operations in proptest::collection::vec(operation(), 0..600),
        ) {
            let mut sequence = PVec::from(seed.clone());
            let mut model = seed;
            let mut kept: Vec<(PVec<u32>, Vec<u32>)> = Vec::new();
            for operation in operations {
                match operation {
                    Operation::Insert(at, value) => {
                        let at = at % (model.len() + 1);
                        sequence.insert(at, value);
                        model.insert(at, value);
                    }
                    Operation::Remove(at) => {
                        if let Some(at) = at.checked_rem(model.len()) {
                            prop_assert_eq!(sequence.remove(at), model.remove(at));
                        }
                    }
                    Operation::Set(at, value) => {
                        if let Some(at) = at.checked_rem(model.len()) {
                            sequence[at] = value;
                            model[at] = value;
                        }
                    }
                    Operation::Retain(divisor) => {
                        sequence.retain(|value| value % divisor != 0);
                        model.retain(|value| value % divisor != 0);
                    }
                    Operation::Clone => kept.push((sequence.clone(), model.clone())),
                }
            }
            check(&sequence, &model);
            for value in sequence.iter_mut() {
                *value = value.wrapping_add(1);
            }
            for value in &mut model {
                *value = value.wrapping_add(1);
            }
            check(&sequence, &model);
            for (clone, seen) in &kept {
                check(clone, seen);
            }
        }

        /// The partition point is the one a sorted `Vec` reports.
        #[test]
        fn partitions_as_a_sorted_vec(
            mut values in proptest::collection::vec(any::<u16>(), 0..2000),
            probe in any::<u16>(),
        ) {
            values.sort_unstable();
            let sequence = PVec::from(values.clone());
            prop_assert_eq!(
                sequence.partition_point(|value| *value < probe),
                values.partition_point(|value| *value < probe)
            );
        }
    }

    /// A sequence three levels deep answers as a `Vec` does while removals
    /// merge and collapse its nodes, and a clone taken before keeps every
    /// entry.
    #[test]
    fn a_deep_sequence_shrinks_as_a_vec_does() {
        let seed: Vec<u32> = (0..5000).collect();
        let mut sequence = PVec::from(seed.clone());
        let kept = sequence.clone();
        let mut model = seed.clone();

        let mut entries = sequence.iter_mut();
        assert_eq!(entries.nth(1100).copied(), Some(1100));
        assert_eq!(entries.nth(100).copied(), Some(1201));
        assert_eq!(entries.nth(2500).copied(), Some(3702));
        assert_eq!(entries.len(), 5000 - 3703);
        for value in sequence.iter_mut() {
            *value += 1;
        }
        for value in &mut model {
            *value += 1;
        }

        let mut state = 1_u64;
        while model.len() > 3 {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            let at = usize::try_from(state >> 33).unwrap_or(0) % model.len();
            assert_eq!(sequence.remove(at), model.remove(at));
            if model.len().is_multiple_of(1000) {
                check(&sequence, &model);
            }
        }
        check(&sequence, &model);
        check(&kept, &seed);
    }

    /// A leaf emptied beside a neighbour too full to take its last entries
    /// leaves the sequence answering as a `Vec` does.
    #[test]
    fn a_leaf_emptied_beside_a_full_neighbour_goes() {
        let mut model: Vec<u32> = (0..200).collect();
        let mut sequence = PVec::from(model.clone());
        for value in 1000..1016 {
            sequence.insert(60, value);
            model.insert(60, value);
        }
        for _ in 0..48 {
            assert_eq!(sequence.remove(0), model.remove(0));
        }
        check(&sequence, &model);
    }
}
