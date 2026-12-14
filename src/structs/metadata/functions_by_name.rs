//! Submodule defining functions filed by the name a call reaches them under.

use alloc::{sync::Arc, vec::Vec};

use crate::{structs::generic_db::NameBucket, traits::FunctionLike};

/// Functions filed by name, so that resolving a call compares only the
/// functions whose name folds as the called name does.
///
/// [`ExpressionCalls::resolve`](super::ExpressionCalls::resolve) takes this
/// index, which a caller resolving many expressions against the same
/// functions collects once.
#[derive(Debug)]
pub struct FunctionsByName<F> {
    /// Each function with the bucket its name is filed under, sorted by
    /// bucket and, within one, in the order the functions were given.
    filed: Vec<(NameBucket, Arc<F>)>,
}

impl<F> FunctionsByName<F> {
    /// The functions whose name some comparison rule reads as `name`, in the
    /// order they were given, among others the caller still has to compare.
    pub(crate) fn named(&self, name: &str) -> impl Iterator<Item = &Arc<F>> {
        let bucket = NameBucket::of(name);
        let start = self.filed.partition_point(|(filed, _)| *filed < bucket);
        let end = start + self.filed[start..].partition_point(|(filed, _)| *filed == bucket);
        self.filed[start..end].iter().map(|(_, function)| function)
    }
}

impl<F: FunctionLike> FromIterator<Arc<F>> for FunctionsByName<F> {
    fn from_iter<I: IntoIterator<Item = Arc<F>>>(functions: I) -> Self {
        let mut filed: Vec<(NameBucket, Arc<F>)> = functions
            .into_iter()
            .map(|function| (NameBucket::of(function.name()), function))
            .collect();
        filed.sort_by(|(left, _), (right, _)| left.cmp(right));
        Self { filed }
    }
}
