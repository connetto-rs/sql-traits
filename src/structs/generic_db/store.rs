//! A store of catalog objects kept in the order a database seals them in,
//! shared between clones until one of them changes, that finds the objects
//! filed under a name or an identity without walking the others.

use alloc::{boxed::Box, string::String, sync::Arc, vec::Vec};
use core::{cmp::Ordering, ops::Range};

use super::pvec::PVec;
use crate::utils::{
    identifier_resolution::{MAX_NAME_BYTES, clipped},
    object_name::Namespaces,
};

/// The bucket a name is filed under, its ASCII letters lowered and cut where
/// PostgreSQL cuts a stored name.
///
/// Every comparison rule compares a form that differs from the written name
/// at most by lowered ASCII letters and by that cut, so two names one rule
/// reads as one name share a bucket.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct NameBucket(String);

impl NameBucket {
    pub(crate) fn of(name: &str) -> Self {
        Self(clipped(name, MAX_NAME_BYTES).to_ascii_lowercase())
    }

    /// The bucket of the entries filed under no name, which every lookup
    /// reaches.
    const fn unnamed() -> Self {
        Self(String::new())
    }
}

/// The order a store keeps its entries in, equal entries in the order they
/// were stored.
pub(crate) enum Order<E> {
    /// The order the entries were stored in.
    Appended,
    /// The order a comparison of two entries gives.
    By(fn(&E, &E) -> Ordering),
    /// The order a comparison of two entries under a dialect's namespaces
    /// gives.
    InNamespaces(Namespaces, fn(Namespaces, &E, &E) -> Ordering),
}

impl<E> Clone for Order<E> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<E> Copy for Order<E> {}

impl<E> Order<E> {
    fn compare(self, left: &E, right: &E) -> Ordering {
        match self {
            Self::Appended => Ordering::Equal,
            Self::By(compare) => compare(left, right),
            Self::InNamespaces(namespaces, compare) => compare(namespaces, left, right),
        }
    }

    /// How `left`, stored at `left_seq`, orders against `right`, stored at
    /// `right_seq`, an entry being equal to itself without a walk of its
    /// contents.
    fn compare_stored(self, left_seq: u64, left: &E, right_seq: u64, right: &E) -> Ordering {
        if left_seq == right_seq {
            return Ordering::Equal;
        }
        self.compare(left, right).then(left_seq.cmp(&right_seq))
    }
}

/// The gap between the stamps of entries stored one after the other, which
/// [`Store::splice`] puts the replacements of an entry into.
const SEQ_STRIDE: u64 = 1 << 24;

/// The names an entry is filed under, each handed to the sink.
pub(crate) type NamesOf<E> = fn(&E, &mut dyn FnMut(&str));

#[derive(Clone)]
pub(crate) struct Slot<E> {
    /// When the entry was stored, which orders entries the order calls equal.
    seq: u64,
    entry: E,
}

/// An entry filed under a key, with a copy of the entry its slot is found
/// by.
#[derive(Clone)]
struct Filed<E, K> {
    key: K,
    seq: u64,
    entry: E,
}

/// The entries of a store by a key, in the order of the store within a key.
struct Filing<E, K> {
    filed: PVec<Filed<E, K>>,
}

impl<E: Clone, K: Clone> Clone for Filing<E, K> {
    fn clone(&self) -> Self {
        Self { filed: self.filed.clone() }
    }
}

impl<E: Clone, K: Ord + Clone> Filing<E, K> {
    /// The position `entry`, stored at `seq`, is filed at under `key`.
    fn position(&self, order: Order<E>, key: &K, seq: u64, entry: &E) -> usize {
        self.filed.partition_point(|filed| {
            filed
                .key
                .cmp(key)
                .then_with(|| order.compare_stored(filed.seq, &filed.entry, seq, entry))
                .is_lt()
        })
    }

    fn file(&mut self, order: Order<E>, key: K, seq: u64, entry: &E) {
        let position = self.position(order, &key, seq, entry);
        self.filed.insert(position, Filed { key, seq, entry: entry.clone() });
    }

    fn unfile(&mut self, order: Order<E>, key: &K, seq: u64, entry: &E) {
        let position = self.position(order, key, seq, entry);
        if self.filed.get(position).is_some_and(|filed| filed.seq == seq && filed.key == *key) {
            self.filed.remove(position);
        }
    }

    /// The entries filed under `key`.
    fn under<'filing>(
        &'filing self,
        key: &'filing K,
    ) -> impl Iterator<Item = &'filing Filed<E, K>> {
        let first = self.filed.partition_point(|filed| filed.key < *key);
        self.filed.iter_from(first).take_while(move |filed| filed.key == *key)
    }
}

/// Catalog objects in the order a database seals them in, filed under their
/// names and identities, and under the names their metadata holds.
///
/// The order, the names and the identities read nothing the metadata
/// accessors change. The names the metadata holds are filed again for the
/// entries opened to change once the store is next changed, and until then
/// [`Store::positions_holding`] counts those entries among its candidates.
pub(crate) struct Store<E> {
    slots: PVec<Slot<E>>,
    names: Filing<E, NameBucket>,
    identities: Filing<E, u64>,
    held: Filing<E, NameBucket>,
    /// Boxed so a database holding a store of every kind stays small on the
    /// stack.
    index: Box<Index<E>>,
}

/// How a store orders and files its entries, and what it holds aside.
struct Index<E> {
    order: Order<E>,
    names_of: Option<NamesOf<E>>,
    identity_of: Option<fn(&E) -> u64>,
    held_names_of: Option<NamesOf<E>>,
    /// The entries opened to change since their held names were last filed,
    /// each as it was filed then.
    stale: Vec<Slot<E>>,
    /// The entries stored or opened to change since the journal was last
    /// forgotten, when the store keeps one.
    journal: Option<Vec<Slot<E>>>,
    next_seq: u64,
}

impl<E: Clone> Clone for Store<E> {
    fn clone(&self) -> Self {
        Self {
            slots: self.slots.clone(),
            names: self.names.clone(),
            identities: self.identities.clone(),
            held: self.held.clone(),
            index: self.index.clone(),
        }
    }
}

impl<E: Clone> Clone for Index<E> {
    fn clone(&self) -> Self {
        Self {
            order: self.order,
            names_of: self.names_of,
            identity_of: self.identity_of,
            held_names_of: self.held_names_of,
            stale: self.stale.clone(),
            journal: self.journal.clone(),
            next_seq: self.next_seq,
        }
    }
}

impl<E> Store<E> {
    pub(crate) fn len(&self) -> usize {
        self.slots.len()
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.slots.is_empty()
    }

    pub(crate) fn get(&self, position: usize) -> Option<&E> {
        self.slots.get(position).map(|slot| &slot.entry)
    }

    /// The entries in order.
    pub(crate) fn iter(&self) -> impl ExactSizeIterator<Item = &E> + Clone {
        self.slots.iter().map(|slot| &slot.entry)
    }

    /// The entries from `position` on, in order.
    pub(crate) fn iter_from(&self, position: usize) -> impl ExactSizeIterator<Item = &E> + Clone {
        self.slots.iter_from(position).map(|slot| &slot.entry)
    }

    /// The first position whose entry `before` rejects, `before` accepting
    /// every entry ahead of the ones it rejects.
    pub(crate) fn partition_point(&self, mut before: impl FnMut(&E) -> bool) -> usize {
        self.slots.partition_point(|slot| before(&slot.entry))
    }

    /// Searches the entries for one `compare` calls equal, `compare` telling
    /// how each entry orders against the one sought, as
    /// [`slice::binary_search_by`] does.
    pub(crate) fn binary_search_by(
        &self,
        mut compare: impl FnMut(&E) -> Ordering,
    ) -> Result<usize, usize> {
        let position = self.partition_point(|entry| compare(entry).is_lt());
        match self.get(position) {
            Some(entry) if compare(entry).is_eq() => Ok(position),
            _ => Err(position),
        }
    }
}

impl<E: Clone> Store<E> {
    /// An empty store keeping its entries in `order`.
    pub(crate) fn new(order: Order<E>) -> Self {
        Self {
            slots: PVec::default(),
            names: Filing { filed: PVec::default() },
            identities: Filing { filed: PVec::default() },
            held: Filing { filed: PVec::default() },
            index: Box::new(Index {
                order,
                names_of: None,
                identity_of: None,
                held_names_of: None,
                stale: Vec::new(),
                journal: None,
                next_seq: 0,
            }),
        }
    }

    /// The store filing each entry under the names `held_names_of` reads
    /// from its metadata.
    pub(crate) fn with_held_names(mut self, held_names_of: NamesOf<E>) -> Self {
        self.index.held_names_of = Some(held_names_of);
        self.refile();
        self
    }

    /// The store filing each entry under the names `names_of` gives.
    pub(crate) fn with_names(mut self, names_of: NamesOf<E>) -> Self {
        self.index.names_of = Some(names_of);
        self.refile();
        self
    }

    /// The store filing each entry under the identity `identity_of` gives.
    pub(crate) fn with_identities(mut self, identity_of: fn(&E) -> u64) -> Self {
        self.index.identity_of = Some(identity_of);
        self.refile();
        self
    }

    /// The store journaling the entries it holds and those stored or opened
    /// to change.
    pub(crate) fn with_journal(mut self) -> Self {
        self.index.journal = Some(self.slots.iter().cloned().collect());
        self
    }

    /// The store holding `entries`, put in its order, in place of its own.
    pub(crate) fn filled(mut self, entries: impl IntoIterator<Item = E>) -> Self {
        self.replace(entries.into_iter().collect());
        self
    }

    /// The same store holding no entry.
    pub(crate) fn emptied(&self) -> Self {
        let mut emptied = Self::new(self.index.order);
        emptied.index.names_of = self.index.names_of;
        emptied.index.identity_of = self.index.identity_of;
        emptied.index.held_names_of = self.index.held_names_of;
        emptied.index.journal = self.index.journal.as_ref().map(|_| Vec::new());
        emptied
    }

    /// The same store holding the same entries, with nothing journaled.
    pub(crate) fn reopened(&self) -> Self {
        Self {
            slots: self.slots.clone(),
            names: self.names.clone(),
            identities: self.identities.clone(),
            held: self.held.clone(),
            index: Box::new(Index {
                order: self.index.order,
                names_of: self.index.names_of,
                identity_of: self.index.identity_of,
                held_names_of: self.index.held_names_of,
                stale: self.index.stale.clone(),
                journal: self.index.journal.as_ref().map(|_| Vec::new()),
                next_seq: self.index.next_seq,
            }),
        }
    }

    /// Puts `entries` in the store's order in place of the entries held,
    /// journaling every one.
    fn replace(&mut self, entries: Vec<E>) {
        let mut slots: Vec<Slot<E>> = Vec::with_capacity(entries.len());
        for entry in entries {
            slots.push(Slot { seq: self.draw_seq(), entry });
        }
        let order = self.index.order;
        if !matches!(order, Order::Appended) {
            slots.sort_by(|left, right| order.compare(&left.entry, &right.entry));
        }
        if let Some(journal) = &mut self.index.journal {
            journal.clone_from(&slots);
        }
        self.slots = PVec::from(slots);
        self.refile();
    }

    fn draw_seq(&mut self) -> u64 {
        let seq = self.index.next_seq;
        self.index.next_seq += SEQ_STRIDE;
        seq
    }

    /// Files every entry under its names and identity again.
    fn refile(&mut self) {
        if let Some(names_of) = self.index.names_of {
            self.names.filed = self.filed_under(names_of, name_keys);
        }
        if let Some(identity_of) = self.index.identity_of {
            let mut filed: Vec<_> = self
                .slots
                .iter()
                .map(|slot| {
                    Filed {
                        key: identity_of(&slot.entry),
                        seq: slot.seq,
                        entry: slot.entry.clone(),
                    }
                })
                .collect();
            filed.sort_by(|left, right| left.key.cmp(&right.key).then(left.seq.cmp(&right.seq)));
            self.identities.filed = PVec::from(filed);
        }
        self.index.stale.clear();
        if let Some(held_names_of) = self.index.held_names_of {
            self.held.filed = self.filed_under(held_names_of, held_keys);
        }
    }

    /// Every entry filed under each bucket `keys_of` reads through
    /// `names_of`, in the store's order within a bucket.
    fn filed_under(
        &self,
        names_of: NamesOf<E>,
        keys_of: fn(NamesOf<E>, &E) -> Vec<NameBucket>,
    ) -> PVec<Filed<E, NameBucket>> {
        let order = self.index.order;
        let mut filed = Vec::with_capacity(self.slots.len());
        for slot in &self.slots {
            for key in keys_of(names_of, &slot.entry) {
                filed.push(Filed { key, seq: slot.seq, entry: slot.entry.clone() });
            }
        }
        filed.sort_by(|left, right| {
            left.key
                .cmp(&right.key)
                .then_with(|| order.compare_stored(left.seq, &left.entry, right.seq, &right.entry))
        });
        PVec::from(filed)
    }

    /// Files again the held names of the entries opened to change since
    /// they were last filed.
    fn settle_held(&mut self) {
        let Some(held_names_of) = self.index.held_names_of else {
            return;
        };
        let order = self.index.order;
        for Slot { seq, entry: filed } in core::mem::take(&mut self.index.stale) {
            let Some(current) =
                self.locate(seq, &filed).and_then(|position| self.slots.get(position))
            else {
                continue;
            };
            let current = current.entry.clone();
            let (before, after) =
                (held_keys(held_names_of, &filed), held_keys(held_names_of, &current));
            if before == after {
                continue;
            }
            for key in &before {
                self.held.unfile(order, key, seq, &filed);
            }
            for key in after {
                self.held.file(order, key, seq, &current);
            }
        }
    }

    /// Marks the entry stored at `seq` as `entry` opened to change, its held
    /// names filed as `entry` holds them.
    fn mark_stale(&mut self, seq: u64, entry: &E) {
        if self.index.held_names_of.is_some()
            && !self.index.stale.iter().any(|slot| slot.seq == seq)
        {
            self.index.stale.push(Slot { seq, entry: entry.clone() });
        }
    }

    fn file(&mut self, seq: u64, entry: &E) {
        let order = self.index.order;
        if let Some(names_of) = self.index.names_of {
            for key in name_keys(names_of, entry) {
                self.names.file(order, key, seq, entry);
            }
        }
        if let Some(identity_of) = self.index.identity_of {
            self.identities.file(Order::Appended, identity_of(entry), seq, entry);
        }
        if let Some(held_names_of) = self.index.held_names_of {
            for key in held_keys(held_names_of, entry) {
                self.held.file(order, key, seq, entry);
            }
        }
    }

    fn unfile(&mut self, seq: u64, entry: &E) {
        let order = self.index.order;
        if let Some(names_of) = self.index.names_of {
            for key in name_keys(names_of, entry) {
                self.names.unfile(order, &key, seq, entry);
            }
        }
        if let Some(identity_of) = self.index.identity_of {
            self.identities.unfile(Order::Appended, &identity_of(entry), seq, entry);
        }
        if let Some(held_names_of) = self.index.held_names_of {
            let filed = match self.index.stale.iter().position(|slot| slot.seq == seq) {
                Some(stale) => self.index.stale.swap_remove(stale).entry,
                None => entry.clone(),
            };
            for key in held_keys(held_names_of, &filed) {
                self.held.unfile(order, &key, seq, &filed);
            }
        }
    }

    fn journal(&mut self, seq: u64, entry: &E) {
        if let Some(journal) = &mut self.index.journal {
            journal.push(Slot { seq, entry: entry.clone() });
        }
    }

    /// The position the entry `entry`, stored at `seq`, sits at, when the
    /// store still holds it there.
    fn locate(&self, seq: u64, entry: &E) -> Option<usize> {
        let order = self.index.order;
        let position = self.slots.partition_point(|slot| {
            order.compare_stored(slot.seq, &slot.entry, seq, entry).is_lt()
        });
        self.slots.get(position).is_some_and(|slot| slot.seq == seq).then_some(position)
    }

    /// Stores `entry` at the place its order gives.
    pub(crate) fn push(&mut self, entry: E) {
        let seq = self.draw_seq();
        self.insert_slot(Slot { seq, entry });
    }

    fn insert_slot(&mut self, slot: Slot<E>) {
        let order = self.index.order;
        let position = match order {
            Order::Appended => self.slots.partition_point(|held| held.seq < slot.seq),
            Order::By(_) | Order::InNamespaces(..) => {
                self.slots.partition_point(|held| {
                    order.compare_stored(held.seq, &held.entry, slot.seq, &slot.entry).is_lt()
                })
            }
        };
        self.file(slot.seq, &slot.entry);
        self.journal(slot.seq, &slot.entry);
        self.slots.insert(position, slot);
    }

    /// Stores every entry of `entries`.
    pub(crate) fn extend(&mut self, entries: impl IntoIterator<Item = E>) {
        for entry in entries {
            self.push(entry);
        }
    }

    /// Removes the entry at `position`.
    ///
    /// # Panics
    ///
    /// Panics when `position` is past the last entry.
    pub(crate) fn remove(&mut self, position: usize) -> E {
        let slot = self.slots.remove(position);
        self.unfile(slot.seq, &slot.entry);
        slot.entry
    }

    /// Keeps the entries `keep` accepts.
    pub(crate) fn retain(&mut self, mut keep: impl FnMut(&E) -> bool) {
        let doomed: Vec<Slot<E>> =
            self.slots.iter().filter(|slot| !keep(&slot.entry)).cloned().collect();
        if doomed.is_empty() {
            return;
        }
        for slot in &doomed {
            self.unfile(slot.seq, &slot.entry);
        }
        let mut doomed_seqs: Vec<u64> = doomed.iter().map(|slot| slot.seq).collect();
        doomed_seqs.sort_unstable();
        self.slots.retain(|slot| doomed_seqs.binary_search(&slot.seq).is_err());
    }

    /// Hands the entry at `position` to `edit`, which may change anything in
    /// it, and puts it at the place its order then gives, after the entries
    /// equal to it when the edit moves it.
    ///
    /// # Panics
    ///
    /// Panics when `position` is past the last entry.
    pub(crate) fn edit_at<R>(&mut self, position: usize, edit: impl FnOnce(&mut E) -> R) -> R {
        let mut slot = self.slots.remove(position);
        self.unfile(slot.seq, &slot.entry);
        let before = slot.entry.clone();
        let edited = edit(&mut slot.entry);
        self.reinsert(slot, &before);
        edited
    }

    /// Stores again the slot of an entry that was `before`, after the
    /// entries equal to it when its order moves it.
    fn reinsert(&mut self, mut slot: Slot<E>, before: &E) {
        if !matches!(self.index.order, Order::Appended)
            && self.index.order.compare(before, &slot.entry).is_ne()
        {
            slot.seq = self.draw_seq();
        }
        self.insert_slot(slot);
    }

    /// The entries one of whose names some comparison rule reads as `name`,
    /// in order, among others the caller still has to compare.
    pub(crate) fn named<'store>(
        &'store self,
        name: &str,
    ) -> impl Iterator<Item = &'store E> + use<'store, E> {
        self.positions_named(name).into_iter().filter_map(|position| self.get(position))
    }

    /// The ascending positions [`Self::named`] yields its entries from, every
    /// position when the store files no name.
    pub(crate) fn positions_named(&self, name: &str) -> Vec<usize> {
        if self.index.names_of.is_none() {
            return (0..self.len()).collect();
        }
        let key = NameBucket::of(name);
        let unnamed = NameBucket::unnamed();
        let mut positions: Vec<usize> = self
            .names
            .under(&key)
            .chain(
                if key == unnamed { None } else { Some(self.names.under(&unnamed)) }
                    .into_iter()
                    .flatten(),
            )
            .filter_map(|filed| self.locate(filed.seq, &filed.entry))
            .collect();
        positions.sort_unstable();
        positions.dedup();
        positions
    }

    /// Removes the entries filed under a name some comparison rule reads as
    /// `name` that `doomed` accepts.
    pub(crate) fn remove_named(&mut self, name: &str, mut doomed: impl FnMut(&E) -> bool) {
        let positions = self.positions_named(name);
        for position in positions.into_iter().rev() {
            if self.get(position).is_some_and(&mut doomed) {
                self.remove(position);
            }
        }
    }

    /// The ascending positions of the entries whose metadata holds a name
    /// some comparison rule reads as `name`, among others the caller still
    /// has to compare.
    pub(crate) fn positions_holding(&self, name: &str) -> Vec<usize> {
        if self.index.held_names_of.is_none() {
            return (0..self.len()).collect();
        }
        let key = NameBucket::of(name);
        let mut positions: Vec<usize> = self
            .held
            .under(&key)
            .map(|filed| (filed.seq, &filed.entry))
            .chain(self.index.stale.iter().map(|slot| (slot.seq, &slot.entry)))
            .filter_map(|(seq, entry)| self.locate(seq, entry))
            .collect();
        positions.sort_unstable();
        positions.dedup();
        positions
    }

    /// The entries [`Self::positions_holding`] yields the positions of.
    pub(crate) fn holding<'store>(
        &'store self,
        name: &str,
    ) -> impl Iterator<Item = &'store E> + use<'store, E> {
        self.positions_holding(name).into_iter().filter_map(|position| self.get(position))
    }

    /// The position of the entry filed under `identity`.
    pub(crate) fn position_of_identity(&self, identity: u64) -> Option<usize> {
        let filed = self.identities.under(&identity).next()?;
        self.locate(filed.seq, &filed.entry)
    }

    /// The entry filed under `identity`.
    pub(crate) fn by_identity(&self, identity: u64) -> Option<&E> {
        self.get(self.position_of_identity(identity)?)
    }

    /// The ascending positions of the entries stored or opened to change
    /// since the journal last kept only some, each once.
    pub(crate) fn journaled_positions(&self) -> Vec<usize> {
        let mut positions: Vec<usize> = self
            .index
            .journal
            .iter()
            .flatten()
            .filter_map(|slot| self.locate(slot.seq, &slot.entry))
            .collect();
        positions.sort_unstable();
        positions.dedup();
        positions
    }

    /// Keeps in the journal only the entries `keep` accepts, each once,
    /// answering whether it keeps one.
    pub(crate) fn keep_journaled(&mut self, mut keep: impl FnMut(&E) -> bool) -> bool {
        self.settle_held();
        if self.index.journal.is_none() {
            return false;
        }
        let kept: Vec<Slot<E>> = self
            .journaled_positions()
            .into_iter()
            .filter_map(|position| self.slots.get(position))
            .filter(|slot| keep(&slot.entry))
            .cloned()
            .collect();
        let holds = !kept.is_empty();
        self.index.journal = Some(kept);
        holds
    }

    /// The entry at `position`, open to change by `change`, which must leave
    /// what the order and the keys read as it is.
    fn change_at(&mut self, position: usize) -> &mut E {
        self.settle_held();
        let slot = &self.slots[position];
        let (seq, entry) = (slot.seq, slot.entry.clone());
        self.journal(seq, &entry);
        self.mark_stale(seq, &entry);
        &mut self.slots[position].entry
    }
}

/// The buckets of the names `held_names_of` reads from `entry`, each once.
fn held_keys<E>(held_names_of: NamesOf<E>, entry: &E) -> Vec<NameBucket> {
    let mut keys = Vec::new();
    held_names_of(entry, &mut |name| keys.push(NameBucket::of(name)));
    keys.sort_unstable();
    keys.dedup();
    keys
}

/// The buckets of the names `names_of` gives `entry`, each once.
fn name_keys<E>(names_of: NamesOf<E>, entry: &E) -> Vec<NameBucket> {
    let mut keys = Vec::new();
    names_of(entry, &mut |name| keys.push(NameBucket::of(name)));
    if keys.is_empty() {
        keys.push(NameBucket::unnamed());
    }
    keys.sort_unstable();
    keys.dedup();
    keys
}

impl<T, M, I: Clone> Store<(Arc<T>, Arc<M>, I)> {
    /// The entry at `position` with its metadata open to change.
    ///
    /// # Panics
    ///
    /// Panics when `position` is past the last entry.
    pub(crate) fn metadata_at_mut(&mut self, position: usize) -> (&Arc<T>, &mut Arc<M>, &I) {
        let (node, metadata, identity) = self.change_at(position);
        (&*node, metadata, &*identity)
    }

    /// The entries [`Store::named`] yields, with their metadata open to
    /// change.
    pub(crate) fn named_metadata_mut<'store>(
        &'store mut self,
        name: &str,
    ) -> impl Iterator<Item = (&'store Arc<T>, &'store mut Arc<M>, &'store I)> + use<'store, T, M, I>
    {
        self.entries_named_mut(name)
            .map(|(node, metadata, identity)| (&*node, metadata, &*identity))
    }
}

impl<T, M> Store<(Arc<T>, Arc<M>)> {
    /// The entry at `position` with its metadata open to change.
    ///
    /// # Panics
    ///
    /// Panics when `position` is past the last entry.
    pub(crate) fn metadata_at_mut(&mut self, position: usize) -> (&Arc<T>, &mut Arc<M>) {
        let (node, metadata) = self.change_at(position);
        (&*node, metadata)
    }
}

impl<T, M, I: Clone> Store<(Arc<T>, Arc<M>, I)> {
    /// Every entry with its metadata open to change, its node and identity
    /// kept as they are.
    pub(crate) fn metadata_mut(&mut self) -> MetadataMut3<'_, T, M, I> {
        self.journal_all();
        self.slots.iter_mut().map(|slot| {
            let (node, metadata, identity) = &mut slot.entry;
            (&*node, metadata, &*identity)
        })
    }
}

impl<T, M> Store<(Arc<T>, Arc<M>)> {
    /// Every entry with its metadata open to change, its node kept as it is.
    pub(crate) fn metadata_mut(&mut self) -> MetadataMut2<'_, T, M> {
        self.journal_all();
        self.slots.iter_mut().map(|slot| {
            let (node, metadata) = &mut slot.entry;
            (&*node, metadata)
        })
    }
}

/// An entry a store holds, whose parts are shared until one is changed.
pub(crate) trait Entry: Clone {
    /// Whether `self` and `other` share the node the order and the keys read.
    fn same_node(&self, other: &Self) -> bool;
    /// Whether `self` and `other` share every part.
    fn same(&self, other: &Self) -> bool;
}

impl<T> Entry for Arc<T> {
    fn same_node(&self, other: &Self) -> bool {
        Arc::ptr_eq(self, other)
    }

    fn same(&self, other: &Self) -> bool {
        Arc::ptr_eq(self, other)
    }
}

impl<T, M> Entry for (Arc<T>, Arc<M>) {
    fn same_node(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }

    fn same(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0) && Arc::ptr_eq(&self.1, &other.1)
    }
}

impl<T, M, I: Copy + PartialEq> Entry for (Arc<T>, Arc<M>, I) {
    fn same_node(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0) && self.2 == other.2
    }

    fn same(&self, other: &Self) -> bool {
        self.same_node(other) && Arc::ptr_eq(&self.1, &other.1)
    }
}

impl<E: Entry> Store<E> {
    /// Hands every entry to `edit`, which may change any of them through
    /// `Arc::make_mut`, and files again only the entries it changed.
    pub(crate) fn edit_each<R>(&mut self, edit: impl FnOnce(&mut [E]) -> R) -> R {
        let held: Vec<E> = self.iter().cloned().collect();
        let mut edited = held.clone();
        let outcome = edit(&mut edited);
        self.settle_edits(held.iter().zip(edited.into_iter().map(Some)).enumerate());
        outcome
    }

    /// Like [`Self::edit_each`], over the entries [`Self::named`] yields.
    pub(crate) fn edit_named<R>(&mut self, name: &str, edit: impl FnOnce(&mut [E]) -> R) -> R {
        let positions = self.positions_named(name);
        let held: Vec<E> =
            positions.iter().filter_map(|position| self.get(*position)).cloned().collect();
        let mut edited = held.clone();
        let outcome = edit(&mut edited);
        self.settle_edits(positions.into_iter().zip(held.iter().zip(edited.into_iter().map(Some))));
        outcome
    }

    /// Hands every entry to `keep`, which may change it through
    /// `Arc::make_mut`, removes the entries it rejects and files again only
    /// the entries it changed.
    pub(crate) fn retain_mut(&mut self, mut keep: impl FnMut(&mut E) -> bool) {
        let held: Vec<E> = self.iter().cloned().collect();
        let edited: Vec<Option<E>> = held
            .iter()
            .map(|entry| {
                let mut edited = entry.clone();
                keep(&mut edited).then_some(edited)
            })
            .collect();
        self.settle_edits(held.iter().zip(edited).enumerate());
    }

    /// Like [`Self::retain_mut`], over the entries [`Self::named`] yields.
    pub(crate) fn retain_named_mut(&mut self, name: &str, mut keep: impl FnMut(&mut E) -> bool) {
        let positions = self.positions_named(name);
        let held: Vec<E> =
            positions.iter().filter_map(|position| self.get(*position)).cloned().collect();
        let edited: Vec<Option<E>> = held
            .iter()
            .map(|entry| {
                let mut edited = entry.clone();
                keep(&mut edited).then_some(edited)
            })
            .collect();
        self.settle_edits(positions.into_iter().zip(held.iter().zip(edited)));
    }

    /// Applies the edits of the entries held at ascending positions. An entry
    /// sharing its node keeps its place, one with a new node takes the place
    /// its order gives, and a missing one is removed.
    fn settle_edits<'held>(&mut self, edits: impl Iterator<Item = (usize, (&'held E, Option<E>))>)
    where
        E: 'held,
    {
        let mut displaced = Vec::new();
        for (position, (before, after)) in edits {
            match after {
                Some(after) if before.same_node(&after) => {
                    if !before.same(&after) {
                        *self.change_at(position) = after;
                    }
                }
                after => displaced.push((position, after)),
            }
        }
        let mut reinserted = Vec::with_capacity(displaced.len());
        for (position, after) in displaced.into_iter().rev() {
            let slot = self.slots.remove(position);
            self.unfile(slot.seq, &slot.entry);
            if let Some(after) = after {
                reinserted.push((Slot { seq: slot.seq, entry: after }, slot.entry));
            }
        }
        for (slot, before) in reinserted {
            self.reinsert(slot, &before);
        }
    }
}

/// An entry taken out of its store to change anything in it, put back at the
/// place its order then gives when dropped.
pub(crate) struct EntryMut<'store, E: Clone> {
    store: &'store mut Store<E>,
    slot: Slot<E>,
    before: E,
}

impl<E: Clone> core::ops::Deref for EntryMut<'_, E> {
    type Target = E;

    fn deref(&self) -> &E {
        &self.slot.entry
    }
}

impl<E: Clone> core::ops::DerefMut for EntryMut<'_, E> {
    fn deref_mut(&mut self) -> &mut E {
        &mut self.slot.entry
    }
}

impl<E: Clone> Drop for EntryMut<'_, E> {
    fn drop(&mut self) {
        self.store.reinsert(self.slot.clone(), &self.before);
    }
}

impl<E: Clone> Store<E> {
    /// The entry at `position`, open to any change until the returned guard
    /// is dropped.
    ///
    /// # Panics
    ///
    /// Panics when `position` is past the last entry.
    pub(crate) fn entry_mut(&mut self, position: usize) -> EntryMut<'_, E> {
        let slot = self.slots.remove(position);
        self.unfile(slot.seq, &slot.entry);
        let before = slot.entry.clone();
        EntryMut { store: self, slot, before }
    }

    /// Puts `replacements` in place of the entry at `position`, at that place
    /// in a store kept in the order entries were stored.
    ///
    /// # Panics
    ///
    /// Panics when `position` is past the last entry.
    pub(crate) fn splice(&mut self, position: usize, replacements: Vec<E>) {
        self.splice_range(position..position + 1, replacements);
    }

    /// Puts `replacements` in place of the entries at `range`, at that place
    /// in a store kept in the order entries were stored.
    ///
    /// # Panics
    ///
    /// Panics when `range` starts after its end or ends past the last entry.
    pub(crate) fn splice_range(&mut self, range: Range<usize>, replacements: Vec<E>) {
        debug_assert!(matches!(self.index.order, Order::Appended), "splice of an ordered store");
        assert!(range.start <= range.end && range.end <= self.len(), "splice out of range");
        let position = range.start;
        for _ in range {
            self.remove(position);
        }
        let Some(next) = self.slots.get(position).map(|slot| slot.seq) else {
            self.extend(replacements);
            return;
        };
        let count = u64::try_from(replacements.len()).unwrap_or(u64::MAX);
        if count == 0 {
            return;
        }
        let before = position.checked_sub(1).and_then(|before| self.slots.get(before));
        let first = before.map_or(0, |slot| slot.seq + 1);
        let step = (next - first) / count;
        if step == 0 {
            let mut entries: Vec<E> = self.iter().cloned().collect();
            let tail = entries.split_off(position);
            entries.extend(replacements);
            entries.extend(tail);
            self.replace(entries);
            return;
        }
        // The middle of each step leaves room on both sides for later splices.
        for (seq, entry) in (0..).map(|index| first + index * step + step / 2).zip(replacements) {
            self.insert_slot(Slot { seq, entry });
        }
    }
}

impl<E: Clone> Store<E> {
    /// The entries [`Store::named`] yields, open to a change that leaves what
    /// the order and the keys read as it is, journaled.
    fn entries_named_mut<'store>(
        &'store mut self,
        name: &str,
    ) -> impl Iterator<Item = &'store mut E> + use<'store, E> {
        self.settle_held();
        let positions = self.positions_named(name);
        for position in &positions {
            let slot = &self.slots[*position];
            let (seq, entry) = (slot.seq, slot.entry.clone());
            self.journal(seq, &entry);
            self.mark_stale(seq, &entry);
        }
        let mut slots = self.slots.iter_mut();
        let mut next = 0;
        positions.into_iter().filter_map(move |position| {
            let slot = slots.nth(position - next)?;
            next = position + 1;
            Some(&mut slot.entry)
        })
    }

    /// Journals every entry, which the caller is about to open to change.
    fn journal_all(&mut self) {
        self.settle_held();
        if let Some(journal) = &mut self.index.journal {
            journal.extend(self.slots.iter().cloned());
        }
        if self.index.held_names_of.is_some() {
            self.index.stale = self.slots.iter().cloned().collect();
        }
    }
}

/// The entries of a store of nodes with metadata and identities, the
/// metadata open to change.
pub(crate) type MetadataMut3<'store, T, M, I> = core::iter::Map<
    super::pvec::IterMut<'store, Slot<(Arc<T>, Arc<M>, I)>>,
    fn(&'store mut Slot<(Arc<T>, Arc<M>, I)>) -> (&'store Arc<T>, &'store mut Arc<M>, &'store I),
>;

/// The entries of a store of nodes with metadata, the metadata open to
/// change.
pub(crate) type MetadataMut2<'store, T, M> = core::iter::Map<
    super::pvec::IterMut<'store, Slot<(Arc<T>, Arc<M>)>>,
    fn(&'store mut Slot<(Arc<T>, Arc<M>)>) -> (&'store Arc<T>, &'store mut Arc<M>),
>;

impl<'store, T, M> IntoIterator for &'store mut Store<(Arc<T>, Arc<M>)> {
    type Item = (&'store Arc<T>, &'store mut Arc<M>);
    type IntoIter = MetadataMut2<'store, T, M>;

    fn into_iter(self) -> Self::IntoIter {
        self.metadata_mut()
    }
}

impl<'store, T, M, I: Clone> IntoIterator for &'store mut Store<(Arc<T>, Arc<M>, I)> {
    type Item = (&'store Arc<T>, &'store mut Arc<M>, &'store I);
    type IntoIter = MetadataMut3<'store, T, M, I>;

    fn into_iter(self) -> Self::IntoIter {
        self.metadata_mut()
    }
}

impl<'store, E> IntoIterator for &'store Store<E> {
    type Item = &'store E;
    type IntoIter =
        core::iter::Map<super::pvec::Iter<'store, Slot<E>>, fn(&'store Slot<E>) -> &'store E>;

    fn into_iter(self) -> Self::IntoIter {
        self.slots.iter().map(|slot| &slot.entry)
    }
}

impl<E> core::ops::Index<usize> for Store<E> {
    type Output = E;

    fn index(&self, position: usize) -> &E {
        &self.slots[position].entry
    }
}

impl<E: core::fmt::Debug> core::fmt::Debug for Store<E> {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.debug_list().entries(self.iter()).finish()
    }
}

#[cfg(test)]
mod tests {
    use alloc::{format, string::String, vec::Vec};

    use super::{Order, Store};

    #[expect(
        clippy::ptr_arg,
        reason = "a store files its entries through a function over a reference to one"
    )]
    fn names(entry: &String, sink: &mut dyn FnMut(&str)) {
        sink(entry);
    }

    fn store(order: Order<String>, entries: &[&str]) -> Store<String> {
        Store::new(order).with_names(names).filled(entries.iter().map(|entry| String::from(*entry)))
    }

    fn named<'a>(store: &'a Store<String>, name: &str) -> Vec<&'a str> {
        store.named(name).map(String::as_str).collect()
    }

    fn entries(store: &Store<String>) -> Vec<&str> {
        store.iter().map(String::as_str).collect()
    }

    /// A name finds every spelling one comparison rule could read as it, a
    /// quoted upper-case one and one cut at 63 bytes included, in order.
    #[test]
    fn a_name_finds_every_spelling_a_rule_could_match() {
        let long = "a".repeat(63);
        let longer = format!("{long}tail");
        let store = store(Order::Appended, &["Docs", "other", "docs", &longer, "DOCS"]);
        assert_eq!(named(&store, "docs"), ["Docs", "docs", "DOCS"]);
        assert_eq!(named(&store, &long), [longer.as_str()]);
        assert_eq!(named(&store, "missing"), [] as [&str; 0]);
    }

    /// An ordered store keeps its order through pushes, edits and removals,
    /// equal entries in the order they were stored, and a clone keeps what
    /// it saw.
    #[test]
    fn an_ordered_store_keeps_its_order() {
        let by_length: Order<String> = Order::By(|left, right| left.len().cmp(&right.len()));
        let mut store = store(by_length, &["ccc", "a", "bb", "b"]);
        assert_eq!(entries(&store), ["a", "b", "bb", "ccc"]);
        let shared = store.clone();
        store.push(String::from("dd"));
        assert_eq!(entries(&store), ["a", "b", "bb", "dd", "ccc"]);
        let position = store.binary_search_by(|entry| entry.len().cmp(&3)).expect("held");
        store.edit_at(position, |entry| *entry = String::from("e"));
        assert_eq!(entries(&store), ["a", "b", "e", "bb", "dd"]);
        assert_eq!(named(&store, "e"), ["e"]);
        assert_eq!(named(&store, "ccc"), [] as [&str; 0]);
        store.remove_named("b", |_| true);
        store.retain(|entry| entry != "dd");
        assert_eq!(entries(&store), ["a", "e", "bb"]);
        assert_eq!(store.positions_named("bb"), [2]);
        assert_eq!(entries(&shared), ["a", "b", "bb", "ccc"]);
        assert_eq!(named(&shared, "ccc"), ["ccc"]);
    }

    /// The journal finds the entries stored since it last kept only some,
    /// once each, and none of those removed since.
    #[test]
    fn the_journal_holds_what_changed_since_it_was_pruned() {
        let mut store = store(Order::Appended, &["a", "b"]).with_journal();
        store.keep_journaled(|entry| entry == "b");
        assert_eq!(store.journaled_positions(), [1]);
        store.push(String::from("c"));
        store.push(String::from("d"));
        store.remove(2);
        store.edit_at(2, |entry| entry.push('d'));
        assert_eq!(store.journaled_positions(), [1, 2]);
        store.keep_journaled(|_| false);
        assert_eq!(store.journaled_positions(), [] as [usize; 0]);
    }

    /// The replacements of an entry take its place in a store kept in the
    /// order entries were stored, however many replace it.
    #[test]
    fn a_splice_keeps_the_place_of_the_entry_it_replaces() {
        let mut store = store(Order::Appended, &["a", "b", "c"]);
        store.splice(1, Vec::from([String::from("b1"), String::from("b2")]));
        assert_eq!(entries(&store), ["a", "b1", "b2", "c"]);
        for round in 0..30 {
            let kept = store[1].clone();
            store.splice(1, Vec::from([format!("x{round}"), kept]));
        }
        assert_eq!(entries(&store)[..3], ["a", "x29", "x28"]);
        assert_eq!(entries(&store)[30..], ["x0", "b1", "b2", "c"]);
        assert_eq!(named(&store, "B1"), ["b1"]);
        store.splice(33, Vec::new());
        assert_eq!(entries(&store).last(), Some(&"b2"));
    }

    /// The replacements of a range take its place, at the front, in the middle
    /// and at the end, an empty range inserting before the entry it starts at.
    #[test]
    fn a_range_splice_keeps_the_place_of_the_range() {
        let strings = |entries: &[&str]| -> Vec<String> {
            entries.iter().map(|entry| String::from(*entry)).collect()
        };
        let mut store = store(Order::Appended, &["a", "b", "c", "d"]);
        let shared = store.clone();
        store.splice_range(1..3, strings(&["x", "y", "z"]));
        assert_eq!(entries(&store), ["a", "x", "y", "z", "d"]);
        assert_eq!(named(&store, "b"), [] as [&str; 0]);
        store.splice_range(1..4, Vec::new());
        assert_eq!(entries(&store), ["a", "d"]);
        store.splice_range(1..2, strings(&["e", "f"]));
        store.splice_range(3..3, strings(&["g"]));
        assert_eq!(entries(&store), ["a", "e", "f", "g"]);
        for round in 0..100 {
            store.splice_range(0..0, Vec::from([format!("n{round}")]));
        }
        assert_eq!(entries(&store)[..2], ["n99", "n98"]);
        assert_eq!(entries(&store)[99..], ["n0", "a", "e", "f", "g"]);
        assert_eq!(store.positions_named("n0"), [99]);
        assert_eq!(entries(&shared), ["a", "b", "c", "d"]);
    }

    /// An entry filed under no name is among the entries every name finds.
    #[test]
    fn an_unnamed_entry_is_found_by_every_name() {
        #[expect(
            clippy::ptr_arg,
            reason = "a store files its entries through a function over a reference to one"
        )]
        fn first_letter_unless_digit(entry: &String, sink: &mut dyn FnMut(&str)) {
            if !entry.starts_with(|letter: char| letter.is_ascii_digit()) {
                sink(entry);
            }
        }
        let store = Store::new(Order::Appended)
            .with_names(first_letter_unless_digit)
            .filled(["a", "1", "b"].map(String::from));
        assert_eq!(named(&store, "a"), ["a", "1"]);
        assert_eq!(named(&store, "z"), ["1"]);
    }

    /// An identity finds its entry wherever the order puts it.
    #[test]
    fn an_identity_finds_its_entry() {
        let mut store: Store<(u64, String)> =
            Store::new(Order::By(|left: &(u64, String), right| left.1.cmp(&right.1)))
                .with_identities(|(identity, _)| *identity)
                .filled([(7, String::from("z")), (3, String::from("a"))]);
        store.push((5, String::from("m")));
        assert_eq!(store.by_identity(7).map(|(_, name)| name.as_str()), Some("z"));
        assert_eq!(store.position_of_identity(5), Some(1));
        store.remove(0);
        assert_eq!(store.by_identity(3), None);
        assert_eq!(store.position_of_identity(7), Some(1));
    }

    /// A name the metadata holds finds its entry through every change of the
    /// metadata, and stops finding it once the metadata drops the name.
    #[test]
    fn a_name_held_in_metadata_follows_the_metadata() {
        type Held = (alloc::sync::Arc<String>, alloc::sync::Arc<Vec<String>>);
        fn held(entry: &Held, sink: &mut dyn FnMut(&str)) {
            for name in entry.1.iter() {
                sink(name);
            }
        }
        fn entry(node: &str, names: &[&str]) -> Held {
            (
                alloc::sync::Arc::new(String::from(node)),
                alloc::sync::Arc::new(names.iter().map(|name| String::from(*name)).collect()),
            )
        }
        fn holders<'a>(store: &'a Store<Held>, name: &str) -> Vec<&'a str> {
            store
                .holding(name)
                .filter(|(_, names)| names.iter().any(|held| held == name))
                .map(|(node, _)| node.as_str())
                .collect()
        }
        let mut store = Store::new(Order::Appended)
            .with_held_names(held)
            .filled([entry("t", &["t_pkey"]), entry("u", &["u_pkey"])]);
        assert_eq!(holders(&store, "t_pkey"), ["t"]);
        *store.metadata_at_mut(0).1 = alloc::sync::Arc::new(Vec::from([String::from("t_key")]));
        assert_eq!(holders(&store, "t_key"), ["t"]);
        store.metadata_at_mut(1);
        assert_eq!(holders(&store, "t_key"), ["t"]);
        assert_eq!(holders(&store, "t_pkey"), [] as [&str; 0]);
        store.metadata_at_mut(0);
        store.remove(0);
        assert_eq!(holders(&store, "t_key"), [] as [&str; 0]);
        assert_eq!(holders(&store, "u_pkey"), ["u"]);
        store.keep_journaled(|_| true);
        assert_eq!(store.positions_holding("t_key"), [] as [usize; 0]);
    }
}
