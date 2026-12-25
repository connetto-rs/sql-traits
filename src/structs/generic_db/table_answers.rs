//! Keeps what the readers of a schema ask of its tables and foreign keys
//! again and again: whether a key extends its table and which tables a table
//! extends, directly or through another.

use alloc::{boxed::Box, vec::Vec};
use core::ptr;

use super::{GenericDB, Kept, OwnedObject, SchemaProfile};
use crate::{
    errors::LookupError,
    traits::{foreign_key::is_extension_foreign_key, table::ancestral_extended_tables},
};

/// The answers, each kept by its first reader.
#[derive(Debug, Default)]
pub(crate) struct TableAnswers {
    /// Whether each foreign key extends the table it references.
    extending: Kept<Result<bool, LookupError>>,
    /// The positions of the tables each table extends, in the order they are
    /// answered, `None` within when this database does not hold one of them.
    ancestors: Kept<Result<Option<Box<[usize]>>, LookupError>>,
}

impl<P: SchemaProfile> GenericDB<P> {
    /// The position of `table`, none for one this database does not hold
    /// itself.
    fn held_table_position(&self, table: &P::Table) -> Option<usize> {
        self.table_position(table)
            .filter(|position| ptr::eq(self.tables[*position].0.as_ref(), table))
    }

    /// Whether `key` extends the table it references, as
    /// [`DatabaseLike::is_extension_foreign_key`](crate::traits::DatabaseLike::is_extension_foreign_key)
    /// describes.
    pub(crate) fn kept_extension(&self, key: &P::ForeignKey) -> Result<bool, LookupError> {
        let kept = super::owned_run(
            &self.foreign_keys,
            P::owner(OwnedObject::ForeignKey(key)),
            |(held, _)| held.as_ref(),
            |held| OwnedObject::<P>::ForeignKey(held),
        )
        .find(|(_, (held, _))| ptr::eq(held.as_ref(), key))
        .and_then(|(position, _)| {
            self.table_answers.extending.at(position, self.foreign_keys.len())
        });
        let Some(kept) = kept else {
            return is_extension_foreign_key(self, key);
        };
        kept.get_or_init(|| Box::new(is_extension_foreign_key(self, key))).clone()
    }

    /// The tables `table` extends, directly or through another, as
    /// [`DatabaseLike::ancestral_extended_tables`](crate::traits::DatabaseLike::ancestral_extended_tables)
    /// describes.
    pub(crate) fn kept_ancestors<'db>(
        &'db self,
        table: &'db P::Table,
    ) -> Result<impl Iterator<Item = &'db P::Table>, LookupError> {
        let kept = self
            .held_table_position(table)
            .and_then(|position| self.table_answers.ancestors.at(position, self.tables.len()))
            .map(|kept| kept.get_or_init(|| Box::new(self.ancestor_positions(table))));
        let positions = match kept {
            Some(kept) => kept.as_ref().map_err(Clone::clone)?.as_deref(),
            None => None,
        };
        let computed =
            if positions.is_none() { ancestral_extended_tables(self, table)? } else { Vec::new() };
        let held = positions.unwrap_or_default().iter();
        Ok(held.map(|position| self.tables[*position].0.as_ref()).chain(computed))
    }

    /// The positions of the tables `table` extends, `None` when this
    /// database does not hold one of them.
    fn ancestor_positions(&self, table: &P::Table) -> Result<Option<Box<[usize]>>, LookupError> {
        let ancestors = ancestral_extended_tables(self, table)?;
        Ok(ancestors.into_iter().map(|ancestor| self.held_table_position(ancestor)).collect())
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use sqlparser::dialect::PostgreSqlDialect;

    use crate::{
        errors::LookupError,
        structs::ParserDB,
        traits::{
            DatabaseLike, ForeignKeyLike, TableLike, foreign_key::is_extension_foreign_key,
            table::ancestral_extended_tables,
        },
    };

    /// A chain of three tables, one table extending two of them, and a plain
    /// reference.
    const SCHEMA: &str = "
        CREATE TABLE top (id INT PRIMARY KEY);
        CREATE TABLE middle (id INT PRIMARY KEY REFERENCES top (id));
        CREATE TABLE both (id INT PRIMARY KEY REFERENCES middle (id) REFERENCES top (id));
        CREATE TABLE aside (id INT PRIMARY KEY, top_id INT REFERENCES top (id));";

    fn parsed(sql: &str) -> ParserDB {
        ParserDB::parse(&PostgreSqlDialect {}, sql).expect("the schema parses")
    }

    fn table<'db>(database: &'db ParserDB, name: &str) -> &'db <ParserDB as DatabaseLike>::Table {
        database.table_by_stored_identity(None, name).expect("the table exists")
    }

    fn ancestors<'db>(database: &'db ParserDB, name: &str) -> Vec<&'db str> {
        let tables = table(database, name).ancestral_extended_tables(database);
        tables.expect("the keys read").into_iter().map(TableLike::table_name).collect()
    }

    /// Every kept answer is the one computed anew, on the first question and
    /// on the second.
    #[test]
    fn kept_answers_are_the_ones_computed() {
        let database = parsed(SCHEMA);
        for _ in 0..2 {
            for table in database.tables() {
                assert_eq!(
                    table.ancestral_extended_tables(&database),
                    ancestral_extended_tables(&database, table)
                );
                for key in table.foreign_keys(&database).expect("held") {
                    assert_eq!(
                        key.is_extension_foreign_key(&database),
                        is_extension_foreign_key(&database, key)
                    );
                }
            }
        }
        assert_eq!(ancestors(&database, "both"), ["middle", "top"]);
        assert_eq!(ancestors(&database, "aside"), [""; 0]);
        assert_eq!(
            alloc::format!("{:?}", database.table_answers),
            "TableAnswers { extending: 4, ancestors: 4 }",
            "every key and table asked about is kept"
        );
        assert_eq!(
            alloc::format!("{:?}", database.clone().table_answers),
            "TableAnswers { extending: 0, ancestors: 0 }"
        );
    }

    /// A table and a key of another database are read without being kept.
    #[test]
    fn copies_are_not_kept() {
        let database = parsed(SCHEMA);
        let copy = table(&database, "both").clone();
        let names: Vec<_> = copy
            .ancestral_extended_tables(&database)
            .expect("the keys read")
            .into_iter()
            .map(TableLike::table_name)
            .collect();
        assert_eq!(names, ["middle", "top"]);
        let key = database.foreign_keys.iter().next().expect("a key exists").0.as_ref().clone();
        assert_eq!(
            key.is_extension_foreign_key(&database),
            is_extension_foreign_key(&database, &key)
        );
        assert_eq!(
            alloc::format!("{:?}", database.table_answers),
            // The copy's own keys and the ancestors of the tables it extends.
            "TableAnswers { extending: 3, ancestors: 2 }"
        );
    }

    /// A primary key changed through the table metadata reaches the answers
    /// read before it.
    #[test]
    fn kept_answers_follow_the_table_metadata() {
        let mut database = parsed(
            "CREATE TABLE top (id INT PRIMARY KEY);
             CREATE TABLE below (id INT PRIMARY KEY REFERENCES top (id));",
        );
        assert_eq!(ancestors(&database, "below"), ["top"]);
        for (_, metadata) in database.tables_metadata_mut() {
            metadata.set_primary_key(Vec::new());
        }
        assert_eq!(ancestors(&database, "below"), [""; 0]);
    }

    /// A foreign key naming a table the database lacks is reported on the
    /// first question and on the second.
    #[test]
    fn a_kept_error_is_reported_again() {
        let mut other = parsed(
            "CREATE TABLE absent (id INT PRIMARY KEY);
             CREATE TABLE below (id INT PRIMARY KEY REFERENCES absent (id));",
        );
        let key = other
            .tables_metadata_mut()
            .find_map(|(_, metadata)| metadata.foreign_key_arcs().next().cloned())
            .expect("a key exists");
        let mut database = parsed("CREATE TABLE below (id INT PRIMARY KEY);");
        for (_, metadata) in database.tables_metadata_mut() {
            metadata.add_foreign_key(key.clone());
        }
        let below = table(&database, "below");
        for _ in 0..2 {
            assert_eq!(
                below.ancestral_extended_tables(&database),
                Err(LookupError::TableNotFound { object_name: "absent".into() })
            );
        }
    }
}
