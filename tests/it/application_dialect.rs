//! A dialect enum an application defines to choose among stock dialects at
//! run time.
#![allow(clippy::expect_used)]

use core::any::TypeId;

use sql_traits::prelude::*;
use sqlparser::dialect::{Dialect, PostgreSqlDialect, SQLiteDialect};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
enum ApplicationDialect {
    #[default]
    PostgreSql,
    Sqlite,
}

impl ApplicationDialect {
    fn stock(self) -> &'static dyn Dialect {
        match self {
            Self::PostgreSql => &PostgreSqlDialect {},
            Self::Sqlite => &SQLiteDialect {},
        }
    }
}

impl Dialect for ApplicationDialect {
    fn dialect(&self) -> TypeId {
        self.stock().dialect()
    }

    fn is_identifier_start(&self, character: char) -> bool {
        self.stock().is_identifier_start(character)
    }

    fn is_identifier_part(&self, character: char) -> bool {
        self.stock().is_identifier_part(character)
    }

    fn is_delimited_identifier_start(&self, character: char) -> bool {
        self.stock().is_delimited_identifier_start(character)
    }
}

impl EvalDialect for ApplicationDialect {
    type Options = ();
}

impl ParserDialect for ApplicationDialect {
    fn variant(&self) -> SqlparserDialect {
        match self {
            Self::PostgreSql => SqlparserDialect::PostgreSql,
            Self::Sqlite => SqlparserDialect::SQLite,
        }
    }
}

const SCHEMA: &str = "CREATE TABLE docs (id INTEGER PRIMARY KEY);";

#[test]
fn text_parses_under_the_variant_it_is_given() {
    let db = ParseOptions::default()
        .parse_with_dialect(SCHEMA, ApplicationDialect::Sqlite)
        .expect("schema builds");
    assert_eq!(db.dialect(), &ApplicationDialect::Sqlite);
    assert_eq!(db.dialect().sqlparser_dialect().dialect(), TypeId::of::<SQLiteDialect>());
}

#[test]
fn ingestion_runs_under_the_variant_it_is_given() {
    let db = ParseOptions::default()
        .ingestor_with_dialect("docs".to_owned(), ApplicationDialect::Sqlite)
        .apply_sql(SCHEMA)
        .expect("schema builds")
        .finish();
    assert_eq!(db.dialect(), &ApplicationDialect::Sqlite);
}
