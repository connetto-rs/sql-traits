//! Tests that `table_dag` resolves foreign keys in a schema that declares some
//! tables with a schema qualifier and others without.

use sql_traits::{errors::Error, prelude::*};
use sqlparser::dialect::PostgreSqlDialect;

use crate::support::table_lookup::table;

#[test]
fn referenced_tables_precede_their_referencing_tables() -> Result<(), Error> {
    let database = ParserDB::parse(
        &PostgreSqlDialect {},
        "
CREATE TABLE public.values (id INTEGER PRIMARY KEY);
CREATE TABLE resources (id INTEGER PRIMARY KEY);
CREATE TABLE number_values (id INTEGER PRIMARY KEY REFERENCES public.values (id));
CREATE TABLE public.labels (resource_id INTEGER REFERENCES resources (id));
",
    )?;
    let dag = database.table_dag()?;
    let precedes = |referenced: (Option<&str>, &str), referencing: (Option<&str>, &str)| {
        let position = |(schema, name)| {
            let wanted = table(&database, schema, name);
            dag.iter().position(|candidate| *candidate == wanted)
        };
        matches!(
            (position(referenced), position(referencing)),
            (Some(first), Some(second)) if first < second
        )
    };
    assert_eq!(dag.len(), 4);
    assert!(precedes((Some("public"), "values"), (None, "number_values")));
    assert!(precedes((None, "resources"), (Some("public"), "labels")));
    Ok(())
}
