//! Keeps what the proofs over trigger functions ask of a database again and
//! again: the triggers executing a function, whether a policy admits every
//! row and what a stored column can hold.

use alloc::{borrow::Cow, boxed::Box, collections::BTreeMap, vec::Vec};
use core::ptr;

use once_cell::race::OnceBox;

use super::{GenericDB, Kept, SchemaProfile, stored_operations::FunctionSlot};
use crate::{
    errors::LookupError,
    impls::policy_admits_every_row,
    structs::{StoredColumnValues, stored_column_values},
    traits::{PolicyLike, TriggerLike},
};

/// The answers, each kept by its first reader.
#[derive(Default)]
pub(crate) struct TriggerAnswers {
    /// The positions of the triggers executing each function, ascending.
    executing: OnceBox<BTreeMap<FunctionSlot, Vec<usize>>>,
    /// Whether the `USING` clause of each policy admits every row.
    admitting: Kept<Result<bool, LookupError>>,
    /// What each column can hold on a stored row.
    stored: Kept<Result<StoredColumnValues, LookupError>>,
}

impl core::fmt::Debug for TriggerAnswers {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("TriggerAnswers")
            .field("executing", &self.executing.get().map(BTreeMap::len))
            .field("admitting", &self.admitting)
            .field("stored", &self.stored)
            .finish()
    }
}

impl<P: SchemaProfile> GenericDB<P> {
    /// The triggers executing `function`, in the order of the database, as
    /// [`DatabaseLike::triggers_executing`](crate::traits::DatabaseLike::triggers_executing)
    /// describes.
    pub(crate) fn kept_triggers_executing<'db>(
        &'db self,
        function: &'db P::Function,
    ) -> impl Iterator<Item = &'db P::Trigger> {
        let executing = self.function_slot(function).map(|slot| {
            self.trigger_answers
                .executing
                .get_or_init(|| Box::new(self.triggers_by_function()))
                .get(&slot)
                .map_or(&[][..], Vec::as_slice)
        });
        executing.unwrap_or_default().iter().map(|position| self.triggers[*position].0.as_ref())
    }

    /// The positions of the triggers executing each function this database
    /// holds.
    fn triggers_by_function(&self) -> BTreeMap<FunctionSlot, Vec<usize>> {
        let mut executing: BTreeMap<_, Vec<_>> = BTreeMap::new();
        for (position, (trigger, _)) in self.triggers.iter().enumerate() {
            if let Some(slot) =
                trigger.function(self).and_then(|function| self.function_slot(function))
            {
                executing.entry(slot).or_default().push(position);
            }
        }
        executing
    }

    /// Whether the `USING` clause of `policy` admits every row, as
    /// [`DatabaseLike::policy_admits_every_row`](crate::traits::DatabaseLike::policy_admits_every_row)
    /// describes.
    pub(crate) fn kept_policy_admission(&self, policy: &P::Policy) -> Result<bool, LookupError> {
        let kept = self
            .policies
            .positions_named(policy.target_table_name().name())
            .into_iter()
            .find(|position| ptr::eq(self.policies[*position].0.as_ref(), policy))
            .and_then(|position| self.trigger_answers.admitting.at(position, self.policies.len()));
        let Some(kept) = kept else {
            return policy_admits_every_row(self, policy);
        };
        kept.get_or_init(|| Box::new(policy_admits_every_row(self, policy))).clone()
    }

    /// What `column` can hold on a stored row, as
    /// [`DatabaseLike::stored_column_values`](crate::traits::DatabaseLike::stored_column_values)
    /// describes.
    pub(crate) fn kept_column_values<'db>(
        &'db self,
        column: &'db P::Column,
    ) -> Result<Cow<'db, StoredColumnValues>, LookupError> {
        let Some(kept) = self
            .column_position(column)
            .and_then(|position| self.trigger_answers.stored.at(position, self.columns.len()))
        else {
            return stored_column_values(self, column).map(Cow::Owned);
        };
        kept.get_or_init(|| Box::new(stored_column_values(self, column)))
            .as_ref()
            .map(Cow::Borrowed)
            .map_err(Clone::clone)
    }
}

#[cfg(test)]
mod tests {
    use alloc::{sync::Arc, vec::Vec};
    use core::ptr;

    use sqlparser::dialect::PostgreSqlDialect;

    use crate::{
        impls::policy_admits_every_row,
        structs::{ParserDB, StoredColumnValues, stored_column_values},
        traits::{ColumnLike, DatabaseLike, FunctionLike, PolicyLike, TableLike, TriggerLike},
    };

    /// Two tables, one trigger function fired from both, another unused, a
    /// builtin one, an open and a closed policy and a checked column.
    const SCHEMA: &str = "
        CREATE TABLE a (id INT NOT NULL, kind TEXT CHECK (kind IN ('x', 'y')));
        CREATE TABLE b (id INT);
        CREATE FUNCTION touch() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RETURN NEW; END $$;
        CREATE FUNCTION idle() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RETURN NEW; END $$;
        CREATE TRIGGER z_on_b AFTER UPDATE ON b FOR EACH STATEMENT EXECUTE FUNCTION touch();
        CREATE TRIGGER on_a BEFORE INSERT ON a FOR EACH ROW EXECUTE FUNCTION touch();
        CREATE TRIGGER same BEFORE UPDATE ON a
          FOR EACH ROW EXECUTE FUNCTION suppress_redundant_updates_trigger();
        CREATE POLICY closed ON a USING (id > 3);
        CREATE POLICY open ON a USING (true);
        CREATE POLICY open ON b USING (id = 1);
        CREATE POLICY written ON b FOR INSERT WITH CHECK (true);";

    fn parsed(sql: &str) -> ParserDB {
        ParserDB::parse(&PostgreSqlDialect {}, sql).expect("the schema parses")
    }

    fn columns(database: &ParserDB) -> impl Iterator<Item = &<ParserDB as DatabaseLike>::Column> {
        database.columns.iter().map(|(column, ..)| column.as_ref())
    }

    /// The triggers executing each function, found by asking each trigger.
    fn assert_triggers(database: &ParserDB) {
        for function in database.functions() {
            let asked: Vec<_> = database
                .triggers()
                .filter(|trigger| {
                    trigger.function(database).is_some_and(|run| ptr::eq(run, function))
                })
                .map(TriggerLike::name)
                .collect();
            let kept: Vec<_> = function.triggers(database).map(TriggerLike::name).collect();
            assert_eq!(kept, asked, "{}", function.name());
        }
    }

    fn admissions(database: &ParserDB) -> Vec<(&str, bool)> {
        let admits = |policy| database.policy_admits_every_row(policy).expect("the policy reads");
        database.policies().map(|policy| (policy.name(), admits(policy))).collect()
    }

    fn kind(database: &ParserDB) -> StoredColumnValues {
        let column = columns(database).find(|column| column.column_name() == "kind");
        let column = column.expect("the column exists");
        database.stored_column_values(column).expect("the column reads").into_owned()
    }

    /// Every kept answer is the one computed anew, on the first question and
    /// on the second.
    #[test]
    fn kept_answers_are_the_ones_computed() {
        let database = parsed(SCHEMA);
        for _ in 0..2 {
            assert_triggers(&database);
            for policy in database.policies() {
                assert_eq!(
                    database.policy_admits_every_row(policy),
                    policy_admits_every_row(&database, policy)
                );
            }
            for column in columns(&database) {
                assert_eq!(
                    database.stored_column_values(column).expect("the column reads").into_owned(),
                    stored_column_values(&database, column).expect("the column reads")
                );
            }
        }
        assert_eq!(
            alloc::format!("{:?}", database.trigger_answers),
            "TriggerAnswers { executing: Some(2), admitting: 4, stored: 3 }",
            "every policy and column asked about is kept"
        );
        let touch = database.functions_named("touch").next().expect("the function exists");
        assert_eq!(touch.triggers(&database).count(), 2);
        let mut admitted = admissions(&database);
        admitted.sort_unstable();
        assert_eq!(
            admitted,
            [("closed", false), ("open", false), ("open", true), ("written", false)]
        );
        let first = |database| ptr::from_ref::<StoredColumnValues>(database);
        let column = columns(&database).next().expect("a column exists");
        let read = || database.stored_column_values(column).expect("the column reads");
        assert!(ptr::eq(first(&read()), first(&read())), "the second question reads the first");
        assert_ne!(kind(&database), kind(&parsed("CREATE TABLE a (kind TEXT)")));
    }

    /// A policy and a column the database does not hold are read without
    /// being kept, and no trigger executes a function of another database.
    #[test]
    fn objects_of_another_database_are_not_kept() {
        let (database, other) = (parsed(SCHEMA), parsed(SCHEMA));
        let touch = other.functions_named("touch").next().expect("the function exists");
        assert_eq!(database.triggers_executing(touch).count(), 0);
        for (policy, own) in other.policies().zip(database.policies()) {
            assert_eq!(
                database.policy_admits_every_row(policy),
                database.policy_admits_every_row(own)
            );
        }
        let column = columns(&other).next().expect("a column exists");
        assert!(matches!(database.stored_column_values(column), Ok(alloc::borrow::Cow::Owned(_))));
    }

    /// A database a reopened one builds answers from its own triggers,
    /// policies and checks after the first has kept its answers.
    #[test]
    fn a_reopened_database_answers_from_what_it_holds() {
        let first = parsed(SCHEMA);
        let changed = parsed(
            &SCHEMA
                .replace(
                    "ON a FOR EACH ROW EXECUTE FUNCTION touch",
                    "ON a FOR EACH ROW EXECUTE FUNCTION idle",
                )
                .replace("id > 3", "true")
                .replace("'x', 'y'", "'x'"),
        );
        assert_triggers(&first);
        let (admitted, held) = (admissions(&first), kind(&first));

        let mut builder = first.reopen();
        macro_rules! replace {
            ($($field:ident, $remove:ident, |$node:ident, $metadata:ident| $add:expr;)*) => {$(
                for entry in first.$field.iter() {
                    assert!(builder.$remove(&entry.0));
                }
                for entry in changed.$field.iter() {
                    let ($node, $metadata) = (Arc::clone(&entry.0), Arc::clone(&entry.1));
                    builder = $add;
                }
            )*};
        }
        replace!(
            triggers, remove_trigger, |node, metadata| builder.add_trigger(node, metadata);
            policies, remove_policy, |node, metadata| builder.add_policy(node, metadata);
            check_constraints, remove_check_constraint, |node, metadata| builder.add_check_constraint(node, metadata);
            columns, remove_column, |node, metadata| builder.add_column(node, metadata);
            tables, remove_table, |node, metadata| builder.add_table(node, metadata).expect("the name is free");
        );
        let second = builder.into_database(first.ingestion.clone());

        assert_triggers(&second);
        let idle = second.functions_named("idle").next().expect("the function exists");
        assert_eq!(idle.triggers(&second).map(TriggerLike::name).collect::<Vec<_>>(), ["on_a"]);
        assert_eq!(admissions(&second), admissions(&changed));
        assert_ne!(admissions(&second), admitted);
        assert_eq!(kind(&second), kind(&changed));
        assert_ne!(kind(&second), held);

        assert_triggers(&first);
        assert_eq!(admissions(&first), admitted);
        assert_eq!(kind(&first), held);
    }

    /// A trigger whose function the database lacks is filed under no other.
    #[test]
    fn a_trigger_missing_its_function_executes_no_other() {
        let first = parsed(SCHEMA);
        let mut builder = first.reopen();
        let (touch, _) = first
            .functions
            .iter()
            .find(|(function, _)| function.name() == "touch")
            .expect("the function exists");
        assert!(builder.remove_function(touch));
        let second = builder.into_database(first.ingestion.clone());

        let missing = second.triggers().filter(|trigger| trigger.function(&second).is_none());
        assert_eq!(missing.count(), 2);
        assert_triggers(&second);
        let idle = second.functions_named("idle").next().expect("the function exists");
        assert_eq!(second.triggers_executing(idle).count(), 0);
    }

    /// A check added through the table metadata reaches the values read before
    /// it.
    #[test]
    fn kept_values_follow_the_table_metadata() {
        let mut database = parsed(
            "CREATE TABLE a (kind TEXT CHECK (kind IN ('x', 'y')));
             CREATE TABLE b (kind TEXT);",
        );
        let of_b = |database: &ParserDB| {
            let column =
                columns(database).find(|column| column.table(database).table_name() == "b");
            let column = column.expect("the column exists");
            database.stored_column_values(column).expect("the column reads").into_owned()
        };
        let held = of_b(&database);
        assert_ne!(held, kind(&database));
        let check = database
            .tables_metadata()
            .find_map(|(_, metadata)| metadata.check_constraint_arcs().next().cloned())
            .expect("one check");
        let (_, metadata) = database
            .tables_metadata_mut()
            .find(|(table, _)| table.table_name() == "b")
            .expect("the table exists");
        metadata.add_check_constraint(check);
        assert_eq!(of_b(&database), kind(&database));
    }
}
