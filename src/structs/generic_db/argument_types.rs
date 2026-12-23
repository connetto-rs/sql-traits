//! Keeps the catalog type each argument of a function is declared with once
//! a call has read it.

use alloc::{borrow::Cow, boxed::Box};

use super::{GenericDB, SchemaProfile};
use crate::{structs::CatalogType, utils::call_typing::declared_argument_types};

impl<P: SchemaProfile> GenericDB<P> {
    /// The catalog types of the arguments of `function`, read from its
    /// declaration the first time this database is asked, as
    /// [`DatabaseLike::argument_catalog_types`](crate::traits::DatabaseLike::argument_catalog_types)
    /// describes.
    pub(crate) fn kept_argument_types<'f>(
        &'f self,
        function: &'f P::Function,
    ) -> Cow<'f, [Option<CatalogType>]> {
        if let Some(kept) = self
            .function_position(function)
            .and_then(|position| self.argument_types.at(position, self.functions.len()))
        {
            return Cow::Borrowed(
                kept.get_or_init(|| Box::new(declared_argument_types(function, self))),
            );
        }
        self.builtins
            .argument_types(function)
            .map_or_else(|| Cow::Owned(declared_argument_types(function, self)), Cow::Borrowed)
    }
}
