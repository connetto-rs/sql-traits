//! Keeps the names and keys of each table's constraints once the first lookup
//! on the table has worked them out.

use alloc::{borrow::Cow, boxed::Box, string::String, vec::Vec};
use core::{fmt, ptr};

use once_cell::race::OnceBox;
use sqlparser::ast::{CreateTable, Ident};

use super::{ConstraintObject, ParserDB, case_idents_match, constraint_names};
use crate::{
    structs::{IdentifierCase, TableMetadata, metadata::RecordedConstraintName},
    traits::DatabaseLike,
};

/// The constraint names of each table of a database by the table's position,
/// the room for them made by the first lookup.
#[derive(Default)]
pub(crate) struct KeptConstraintNames(OnceBox<Box<[OnceBox<TableConstraintNames>]>>);

impl fmt::Debug for KeptConstraintNames {
    /// Counts the tables whose names are kept.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let kept = self
            .0
            .get()
            .map_or(0, |tables| tables.iter().filter(|table| table.get().is_some()).count());
        formatter.debug_struct("KeptConstraintNames").field("tables", &kept).finish()
    }
}

/// The name and key of one constraint.
#[derive(Clone)]
pub(super) struct Named {
    /// The name written, else the one PostgreSQL gave it.
    pub(super) name: Option<String>,
    /// The key the records kept per constraint name it by.
    pub(super) key: String,
}

/// The name and key of each constraint a table holds, by kind, each kind in
/// the order the table exposes it.
#[derive(Clone, Default)]
pub(super) struct TableConstraintNames {
    checks: Vec<Named>,
    unique_keys: Vec<Named>,
    exclusions: Vec<Named>,
    foreign_keys: Vec<Named>,
    /// The `NOT NULL` constraints with the column each names, both spellings
    /// of a pair answering to the pair's name.
    not_null: Vec<(Ident, Named)>,
}

impl TableConstraintNames {
    /// Works out the names of the constraints of `node`, `recorded` holding
    /// the names PostgreSQL gave those written without one.
    fn of(node: &CreateTable, recorded: &[RecordedConstraintName], case: IdentifierCase) -> Self {
        let (slots, keys) = constraint_names::named_slots(node, recorded, case);
        let mut table = Self::default();
        for ((slot, name), key) in slots.into_iter().zip(keys) {
            let held = Named { name: name.map(Cow::into_owned), key };
            if let Some(column) = slot.not_null_of() {
                table.not_null.push((column.clone(), held));
            } else if let Some(kind) = ConstraintObject::of(slot) {
                table.objects_mut(kind).push(held);
            }
        }
        table
    }

    /// The constraint objects of `kind`.
    pub(super) fn objects(&self, kind: ConstraintObject) -> &[Named] {
        match kind {
            ConstraintObject::Check => &self.checks,
            ConstraintObject::UniqueKey => &self.unique_keys,
            ConstraintObject::Exclusion => &self.exclusions,
            ConstraintObject::ForeignKey => &self.foreign_keys,
        }
    }

    fn objects_mut(&mut self, kind: ConstraintObject) -> &mut Vec<Named> {
        match kind {
            ConstraintObject::Check => &mut self.checks,
            ConstraintObject::UniqueKey => &mut self.unique_keys,
            ConstraintObject::Exclusion => &mut self.exclusions,
            ConstraintObject::ForeignKey => &mut self.foreign_keys,
        }
    }

    /// The spellings of the `NOT NULL` constraint of `column`, named under
    /// `case`.
    pub(super) fn not_null<'names, 'column>(
        &'names self,
        column: &'column Ident,
        case: IdentifierCase,
    ) -> impl Iterator<Item = &'names Named> + use<'names, 'column> {
        self.not_null
            .iter()
            .filter(move |(held, _)| case_idents_match(held, column, case))
            .map(|(_, named)| named)
    }
}

/// The name `pick` chooses among `names`, borrowed from the database when it
/// keeps them.
pub(super) fn chosen_name<'db>(
    names: Cow<'db, TableConstraintNames>,
    pick: impl for<'names> FnOnce(&'names TableConstraintNames) -> Option<&'names Named>,
) -> Option<Cow<'db, str>> {
    match names {
        Cow::Borrowed(names) => pick(names)?.name.as_deref().map(Cow::Borrowed),
        Cow::Owned(names) => pick(&names)?.name.clone().map(Cow::Owned),
    }
}

impl ParserDB {
    /// The names and keys of the constraints of `table`, kept once worked out
    /// for a table this database stores, and worked out afresh for any other
    /// node.
    pub(super) fn table_constraint_names<'db>(
        &'db self,
        table: &CreateTable,
    ) -> Cow<'db, TableConstraintNames> {
        let case = self.identifier_case();
        let stored = self.table_position(table).and_then(|position| {
            let (node, metadata, _) = self.tables.get(position)?;
            let kept = self
                .constraint_names
                .0
                .get_or_init(|| Box::new((0..self.tables.len()).map(|_| OnceBox::new()).collect()))
                .get(position)?;
            ptr::eq(node.as_ref(), table).then_some((kept, metadata))
        });
        if let Some((kept, metadata)) = stored {
            Cow::Borrowed(kept.get_or_init(|| {
                Box::new(TableConstraintNames::of(
                    table,
                    metadata.recorded_constraint_names(),
                    case,
                ))
            }))
        } else {
            let recorded = self
                .table_metadata(table)
                .map_or(&[][..], TableMetadata::recorded_constraint_names);
            Cow::Owned(TableConstraintNames::of(table, recorded, case))
        }
    }
}
