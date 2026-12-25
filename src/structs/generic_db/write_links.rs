//! Keeps what each stored function writes and starts once a reader asks for
//! it, naming each catalog object by its position in the database so the
//! database can own it.

use alloc::{borrow::Cow, boxed::Box, string::String};
use core::ptr;

use super::{GenericDB, Kept, SchemaProfile, stored_operations::FunctionSlot};
use crate::{
    impls::write_link,
    structs::{WriteEffect, WriteLink},
};

/// A [`WriteLink`] naming its tables and functions by where the database
/// holds them.
pub(crate) struct SlotLink {
    tables: Box<[usize]>,
    effects: Box<[(usize, WriteEffect)]>,
    referencing: Box<[usize]>,
    next: Box<[(FunctionSlot, bool)]>,
    trusted: Box<[String]>,
}

/// The link of each stored function of a database as its first reader found
/// it, `None` within for one that cannot be read.
pub(crate) type WriteLinks = Kept<Option<SlotLink>>;

impl<P: SchemaProfile> GenericDB<P> {
    /// The link of `function`, read the first time this database is asked,
    /// as [`DatabaseLike::write_link`](crate::traits::DatabaseLike::write_link)
    /// describes.
    pub(crate) fn kept_write_link<'db>(
        &'db self,
        function: &'db P::Function,
    ) -> Option<WriteLink<'db, Self>> {
        let Some(kept) = self
            .function_position(function)
            .and_then(|position| self.write_links.at(position, self.functions.len()))
        else {
            return write_link(self, function);
        };
        kept.get_or_init(|| {
            Box::new(write_link(self, function).and_then(|link| self.slot_link(&link)))
        })
        .as_ref()
        .and_then(|link| self.lent_link(link))
    }

    /// `link` by the positions of its objects, none when this database does
    /// not hold one of them.
    fn slot_link(&self, link: &WriteLink<'_, Self>) -> Option<SlotLink> {
        let slot = |table: &P::Table| {
            self.table_position(table)
                .filter(|position| ptr::eq(self.tables[*position].0.as_ref(), table))
        };
        Some(SlotLink {
            tables: link.tables.iter().map(|table| slot(table)).collect::<Option<_>>()?,
            effects: link
                .effects
                .iter()
                .map(|(table, effect)| Some((slot(table)?, effect.as_ref().clone())))
                .collect::<Option<_>>()?,
            referencing: link.referencing.iter().map(|table| slot(table)).collect::<Option<_>>()?,
            next: link
                .next
                .iter()
                .map(|(function, cascade)| Some((self.function_slot(function)?, *cascade)))
                .collect::<Option<_>>()?,
            trusted: link.trusted.as_ref().into(),
        })
    }

    /// The objects `link` names.
    fn lent_link<'db>(&'db self, link: &'db SlotLink) -> Option<WriteLink<'db, Self>> {
        let table = |position: &usize| self.tables[*position].0.as_ref();
        let next = link
            .next
            .iter()
            .map(|(slot, cascade)| Some((self.function_in(*slot)?, *cascade)))
            .collect::<Option<_>>();
        next.map(|next| {
            WriteLink {
                tables: link.tables.iter().map(table).collect(),
                effects: link
                    .effects
                    .iter()
                    .map(|(position, effect)| (table(position), Cow::Borrowed(effect)))
                    .collect(),
                referencing: link.referencing.iter().map(table).collect(),
                next,
                trusted: Cow::Borrowed(&link.trusted),
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use alloc::{borrow::ToOwned, format, string::String, vec::Vec};
    use core::ptr;

    use sqlparser::dialect::PostgreSqlDialect;

    use crate::{
        impls::write_link,
        structs::{ActingRole, DefinerReading, Deployment, ParserDB, WriteLink},
        traits::{DatabaseLike, FunctionLike, TableLike, TriggerLike},
    };

    /// Functions no reader can follow, one of them fired by an update of the
    /// log.
    const UNREADABLE: &str = "
        CREATE FUNCTION opaque() RETURNS INT LANGUAGE c SECURITY DEFINER AS 'symbol';
        CREATE TRIGGER unchanged BEFORE UPDATE ON audit
          FOR EACH ROW EXECUTE FUNCTION suppress_redundant_updates_trigger();";

    /// Two policed tables whose definer triggers log through one helper into
    /// a table a cascade references, followed by `more`.
    fn schema(more: &str) -> ParserDB {
        let policed = ["t0", "t1"].map(|table| {
            format!(
                "CREATE TABLE {table} (id INT PRIMARY KEY, owner_id INT);
                 ALTER TABLE {table} ENABLE ROW LEVEL SECURITY;
                 GRANT SELECT, INSERT, UPDATE ON {table} TO member;
                 CREATE POLICY own_{table} ON {table} TO member
                   USING (owner_id = 1) WITH CHECK (owner_id = 1);
                 CREATE FUNCTION f_{table}() RETURNS TRIGGER LANGUAGE plpgsql SECURITY DEFINER AS $$
                 BEGIN
                   IF EXISTS (SELECT 1 FROM {table} WHERE id = NEW.id AND owner_id = NEW.owner_id) THEN
                     PERFORM log_change(NEW.id);
                   END IF;
                   RETURN NEW;
                 END $$;
                 ALTER FUNCTION f_{table}() OWNER TO keeper;
                 CREATE TRIGGER g_{table} AFTER INSERT ON {table}
                   FOR EACH ROW EXECUTE FUNCTION f_{table}();"
            )
        });
        let sql = format!(
            "CREATE ROLE member; CREATE ROLE keeper;
             CREATE TABLE audit (id INT PRIMARY KEY, note TEXT);
             CREATE TABLE audit_line (audit_id INT REFERENCES audit (id) ON DELETE CASCADE);
             CREATE FUNCTION log_change(changed INT) RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER AS $$
             BEGIN
               INSERT INTO audit (id, note) VALUES (changed, 'x');
               UPDATE audit SET note = 'y' WHERE id = changed;
             END $$;
             ALTER FUNCTION log_change(INT) OWNER TO keeper;
             {} {more}",
            policed.concat()
        );
        ParserDB::parse(&PostgreSqlDialect {}, &sql).expect("schema parses")
    }

    /// The names of the functions `database` keeps a link of.
    fn kept(database: &ParserDB) -> Vec<&str> {
        let count = database.functions.len();
        let read = |position: usize| {
            database.write_links.at(position, count).is_some_and(|link| link.get().is_some())
        };
        let names = database.functions.iter().map(|(function, _)| function.name());
        names.enumerate().filter(|(position, _)| read(*position)).map(|(_, name)| name).collect()
    }

    /// Asserts both links name the same objects and effects.
    fn assert_same(one: &WriteLink<'_, ParserDB>, other: &WriteLink<'_, ParserDB>) {
        let same_tables = |one: &[&_], other: &[&_]| {
            one.len() == other.len()
                && one.iter().zip(other).all(|(one, other)| ptr::eq(*one, *other))
        };
        assert!(same_tables(&one.tables, &other.tables));
        assert!(same_tables(&one.referencing, &other.referencing));
        assert_eq!(one.effects.len(), other.effects.len());
        for ((table, effect), (other_table, other_effect)) in one.effects.iter().zip(&other.effects)
        {
            assert!(ptr::eq(*table, *other_table));
            assert_eq!(effect.inserts, other_effect.inserts);
            assert_eq!(effect.assigned, other_effect.assigned);
        }
        assert_eq!(one.next.len(), other.next.len());
        for ((function, cascade), (other_function, other_cascade)) in
            one.next.iter().zip(&other.next)
        {
            assert!(ptr::eq(*function, *other_function));
            assert_eq!(cascade, other_cascade);
        }
    }

    /// A kept link lends the very objects the first reading found, builtin
    /// functions included, and an unreadable function stays unreadable.
    #[test]
    fn kept_links_name_the_objects_first_read() {
        let database = schema(UNREADABLE);
        for function in database.functions.iter().map(|(function, _)| function.as_ref()) {
            let computed = write_link(&database, function);
            let first = database.write_link(function);
            assert!(kept(&database).contains(&function.name()));
            let second = database.write_link(function);
            assert_eq!(computed.is_none(), function.name() == "opaque");
            assert_eq!(first.is_none(), computed.is_none());
            assert_eq!(second.is_none(), computed.is_none());
            if let (Some(computed), Some(first), Some(second)) = (computed, first, second) {
                assert_same(&computed, &first);
                assert_same(&computed, &second);
            }
        }
        let log = database.functions_named("log_change").next().expect("function exists");
        let link = database.write_link(log).expect("the body reads");
        let names = |tables: &[&_]| {
            tables.iter().map(|table| TableLike::table_name(*table)).collect::<Vec<_>>().join(" ")
        };
        assert_eq!(names(link.written_tables()), "audit");
        assert_eq!(names(link.cascaded_tables()), "audit_line");
        assert_eq!(
            link.started_functions().map(FunctionLike::name).collect::<Vec<_>>(),
            ["suppress_redundant_updates_trigger"]
        );
    }

    /// A link names the unreadable functions it trusts to keep the path only
    /// when a later name depends on them.
    #[test]
    fn a_link_names_the_functions_it_trusts() {
        let database = schema(
            "CREATE FUNCTION opaque() RETURNS INT LANGUAGE c AS 'symbol';
             CREATE FUNCTION named_after() RETURNS INT LANGUAGE plpgsql AS $$
             BEGIN PERFORM opaque(); PERFORM opaque(); RETURN length('a'); END $$;
             CREATE FUNCTION named_before() RETURNS INT LANGUAGE plpgsql AS $$
             BEGIN PERFORM length('a'); RETURN opaque(); END $$;",
        );
        for (name, trusted) in [("named_after", &["opaque"][..]), ("named_before", &[])] {
            let function = database.functions_named(name).next().expect("function exists");
            for _ in 0..2 {
                let link = database.write_link(function).expect("the body reads");
                assert_eq!(link.trusted_functions(), trusted, "{name}");
            }
        }
    }

    /// Judging the triggers of a schema keeps the link of every definer
    /// function, and judging them again answers alike.
    #[test]
    fn judging_triggers_keeps_each_link() {
        let database = schema("");
        let deployment = Deployment::new("member", ["member"], []).expect("a valid deployment");
        let member = ActingRole::Declared(database.role("member").expect("role exists"));
        let judge = |database: &ParserDB, member| {
            database
                .triggers()
                .map(|trigger| {
                    trigger
                        .unconfined_definer_read(
                            database,
                            &deployment,
                            member,
                            DefinerReading::Refusal,
                        )
                        .expect("the schema reads")
                        .is_some()
                })
                .collect::<Vec<_>>()
        };
        assert_eq!(kept(&database), [""; 0]);
        let first = judge(&database, member);
        assert_eq!(kept(&database), ["f_t0", "f_t1", "log_change"]);
        assert_eq!(judge(&database, member), first);

        let copy = database.clone();
        assert_eq!(kept(&copy), [""; 0]);
    }

    /// A foreign key added through the table metadata reaches the links read
    /// before it.
    #[test]
    fn links_follow_the_table_metadata() {
        let mut database = schema("");
        let cascaded = |database: &ParserDB| {
            let log = database.functions_named("log_change").next().expect("function exists");
            let link = database.write_link(log).expect("the body reads");
            link.cascaded_tables().iter().map(|table| table.table_name().to_owned()).collect()
        };
        let read: Vec<String> = cascaded(&database);
        assert_eq!(read, ["audit_line"]);
        let key = database
            .tables_metadata()
            .find_map(|(_, metadata)| metadata.foreign_key_arcs().next().cloned())
            .expect("one key");
        let (_, metadata) = database
            .tables_metadata_mut()
            .find(|(table, _)| table.table_name() == "t0")
            .expect("table exists");
        metadata.add_foreign_key(key);
        assert_eq!(cascaded(&database), ["audit_line", "t0"]);
    }

    /// A function the database does not hold is read without being kept.
    #[test]
    fn a_function_of_another_database_is_not_kept() {
        let (database, other) = (schema(""), schema(""));
        let foreign = other.functions_named("log_change").next().expect("function exists");
        let link = database.write_link(foreign).expect("the body reads");
        assert_eq!(link.written_tables().len(), 1);
        assert_eq!(kept(&database), [""; 0]);
    }
}
