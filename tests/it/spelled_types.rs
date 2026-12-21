//! The `sqlparser` node each stored type spells.
#![expect(clippy::unwrap_used, reason = "Fixtures must expose their declared types.")]

use core::{num::NonZeroU32, ptr};
use std::borrow::Cow;

use sql_traits::{prelude::*, utils::canonical_data_type};
use sqlparser::dialect::PostgreSqlDialect;

/// `ParserDB` answers the very node it stores, a built-in, a modified type,
/// an array and a custom name alike.
#[test]
fn parser_db_answers_the_node_it_stores() -> Result<(), sql_traits::errors::Error> {
    let db = ParserDB::parse(
        &PostgreSqlDialect {},
        "CREATE SCHEMA app;
         CREATE TYPE app.mood AS ENUM ('sad', 'happy');
         CREATE TABLE t (a INT, b VARCHAR(5), c INT[], d app.mood);",
    )?;
    let table =
        db.table_by_target(TargetName::new("t", false), IdentifierCase::AsWritten)?.unwrap();
    let borrowed: Vec<_> = table
        .columns(&db)?
        .map(|column| {
            let stored = column.data_type(&db);
            let spelled = stored.spelled(&db);
            (column.column_name(), matches!(spelled, Cow::Borrowed(node) if ptr::eq(node, stored)))
        })
        .collect();
    assert_eq!(borrowed, [("a", true), ("b", true), ("c", true), ("d", true)]);
    Ok(())
}

/// A type a catalog holds by the name `format_type(oid, NULL)` prints and the
/// `atttypmod` it stores, as `pg_diesel` holds it.
#[derive(Debug)]
struct Cataloged {
    name: &'static str,
    typmod: TypeModifier,
    vector: Option<VectorType>,
    element: Option<Box<Cataloged>>,
    dimensions: Option<NonZeroU32>,
}

impl Cataloged {
    fn new(name: &'static str, typmod: TypeModifier) -> Self {
        Self { name, typmod, vector: None, element: None, dimensions: None }
    }

    fn array(name: &'static str, element: Self, dimensions: u32) -> Self {
        Self {
            typmod: element.typmod,
            element: Some(Box::new(element)),
            dimensions: NonZeroU32::new(dimensions),
            ..Self::new(name, TypeModifier::Unmodified)
        }
    }
}

impl DataTypeLike for Cataloged {
    type DB = ParserDB;

    fn name<'db>(&'db self, _database: &'db ParserDB) -> Cow<'db, str> {
        Cow::Borrowed(self.name)
    }

    fn typmod(&self, _database: &ParserDB) -> Option<TypeModifier> {
        Some(self.typmod)
    }

    fn vector(&self, _database: &ParserDB) -> Option<VectorType> {
        self.vector
    }

    fn array_element<'db>(&'db self, _database: &'db ParserDB) -> Option<&'db Self> {
        self.element.as_deref()
    }

    fn array_dimensions(&self, _database: &ParserDB) -> Option<NonZeroU32> {
        self.dimensions
    }

    fn max_binary_length(&self, _database: &ParserDB) -> Option<u64> {
        None
    }

    fn max_bit_length(&self, _database: &ParserDB) -> Option<u64> {
        None
    }

    fn character_length_unit(&self, _database: &ParserDB) -> Option<CharacterLengthUnit> {
        None
    }

    fn time_zone<'db>(&'db self, _database: &'db ParserDB) -> Option<&'db str> {
        None
    }

    fn numeric_precision(&self, _database: &ParserDB) -> Option<u64> {
        None
    }

    fn is_unsigned(&self, _database: &ParserDB) -> Option<bool> {
        None
    }

    fn admits_null(&self, _database: &ParserDB) -> bool {
        true
    }

    fn send_function(&self, _database: &ParserDB) -> Option<bool> {
        None
    }

    fn array_dimension_declarations<'db>(
        &'db self,
        _database: &'db ParserDB,
    ) -> Option<impl Iterator<Item = ArrayDimension>> {
        None::<core::iter::Empty<ArrayDimension>>
    }

    fn enforces_array_dimensions(&self, _database: &ParserDB) -> Option<bool> {
        None
    }

    fn range_subtype<'db>(&'db self, _database: &'db ParserDB) -> Option<&'db Self> {
        None
    }

    fn structure_kind(&self, _database: &ParserDB) -> Option<StructureKind> {
        None
    }

    fn structured_fields<'db>(
        &'db self,
        _database: &'db ParserDB,
    ) -> Option<impl Iterator<Item = StructuredField<'db, Self>>> {
        None::<core::iter::Empty<StructuredField<'db, Self>>>
    }

    fn map_entry<'db>(&'db self, _database: &'db ParserDB) -> Option<MapEntry<'db, Self>> {
        None
    }

    fn enumeration<'db>(
        &'db self,
        _database: &'db ParserDB,
    ) -> Option<Enumeration<impl Iterator<Item = EnumerationMember<'db>>>> {
        None::<Enumeration<core::iter::Empty<EnumerationMember<'db>>>>
    }
}

/// Asserts that each type of `catalog` spells the node `ParserDB` stores for
/// the column of table `t` in `schema` at its position.
fn assert_spells(schema: &str, catalog: &[Cataloged]) -> Result<(), sql_traits::errors::Error> {
    let db = ParserDB::parse(&PostgreSqlDialect {}, schema)?;
    let table =
        db.table_by_target(TargetName::new("t", false), IdentifierCase::AsWritten)?.unwrap();
    let stored: Vec<_> = table.columns(&db)?.map(|column| column.data_type(&db)).collect();
    let spelled: Vec<_> = catalog.iter().map(|held| held.spelled(&db)).collect();
    assert_eq!(spelled.iter().map(|node| &**node).collect::<Vec<_>>(), stored);
    Ok(())
}

/// A catalog type spells the node `ParserDB` stores for the text PostgreSQL
/// 18's `format_type(oid, atttypmod)` prints for it, an array keeping both
/// its dimensions.
#[test]
fn the_default_spells_what_format_type_prints() -> Result<(), sql_traits::errors::Error> {
    let modified = TypeModifier::Modified;
    let unmodified = TypeModifier::Unmodified;
    let catalog = [
        Cataloged::new("integer", unmodified),
        Cataloged::new("character varying", modified(9)),
        Cataloged::new("character", modified(9)),
        Cataloged::new("character", unmodified),
        Cataloged::new("numeric", modified(655_366)),
        Cataloged::new("numeric", modified(329_730)),
        Cataloged::new("timestamp with time zone", modified(3)),
        Cataloged::new("time without time zone", modified(2)),
        Cataloged::new("interval", modified(2_147_418_115)),
        Cataloged::new("interval", modified(327_679)),
        Cataloged::new("interval", modified(470_286_338)),
        Cataloged::new("bit", modified(3)),
        Cataloged::new("bit varying", modified(4)),
        Cataloged::array(
            "character varying[]",
            Cataloged::new("character varying", modified(9)),
            2,
        ),
        Cataloged::new("app.mood", unmodified),
        Cataloged::new(r#""MyType""#, unmodified),
        Cataloged {
            vector: Some(VectorType::new(VectorKind::Vector, Some(3))),
            ..Cataloged::new("vector", modified(3))
        },
        Cataloged::new("character varying", unmodified),
        Cataloged::new("numeric", unmodified),
    ];
    assert_spells(
        r#"CREATE SCHEMA app;
         CREATE TYPE app.mood AS ENUM ('sad', 'happy');
         CREATE TYPE "MyType" AS ENUM ('x');
         CREATE TABLE t (
             a integer, b character varying(5), c character(5), d bpchar, e numeric(10,2),
             e2 numeric(5,-2), f timestamp(3) with time zone, g time(2) without time zone,
             h interval(3), i interval year, j interval day to second(2), k bit(3),
             l bit varying(4), m character varying(5)[][], n app.mood, o "MyType",
             p vector(3), q character varying, r numeric
         );"#,
        &catalog,
    )
}

/// A type named by any other spelling PostgreSQL 18 accepts for a character,
/// numeric or bit string type takes the parameters its modifier encodes, the
/// same `atttypmod` the server stores for the declaration.
#[test]
fn every_spelling_takes_its_modifier() -> Result<(), sql_traits::errors::Error> {
    let modified = TypeModifier::Modified;
    let catalog = [
        Cataloged::new("VARCHAR", modified(9)),
        Cataloged::new("CHAR", modified(9)),
        Cataloged::new("DECIMAL", modified(655_366)),
        Cataloged::new("DEC", modified(655_366)),
        Cataloged::new("VARBIT", modified(4)),
        Cataloged::new("CHAR VARYING", modified(9)),
        Cataloged::new("NATIONAL CHARACTER VARYING", modified(9)),
        Cataloged::new("NATIONAL CHAR VARYING", modified(9)),
        Cataloged::new("NCHAR VARYING", modified(9)),
        Cataloged::new("NATIONAL CHARACTER", modified(9)),
        Cataloged::new("NATIONAL CHAR", modified(9)),
        Cataloged::new("NCHAR", modified(9)),
    ];
    assert_spells(
        "CREATE TABLE t (
             b VARCHAR(5), c CHAR(5), d DECIMAL(10,2), e DEC(10,2), f VARBIT(4),
             g CHAR VARYING(5), h NATIONAL CHARACTER VARYING(5), i NATIONAL CHAR VARYING(5),
             j NCHAR VARYING(5), k NATIONAL CHARACTER(5), l NATIONAL CHAR(5), m NCHAR(5)
         );",
        &catalog,
    )
}

/// A column declared through any alias and the type a catalog holds for it,
/// by the name `format_type` prints and the `atttypmod` the server stores,
/// canonicalize to one node with the same modifiers.
#[test]
fn an_alias_and_its_catalog_type_canonicalize_alike() -> Result<(), sql_traits::errors::Error> {
    let modified = TypeModifier::Modified;
    let unmodified = TypeModifier::Unmodified;
    let db = ParserDB::parse(
        &PostgreSqlDialect {},
        "CREATE SCHEMA app;
         CREATE TYPE app.mood AS ENUM ('sad', 'happy');
         CREATE TABLE t (
             a INT, b VARCHAR(3), c FLOAT8, d BOOL, e TIMESTAMPTZ(3), f DECIMAL(10,2),
             g INT4[][], h SERIAL, i pg_catalog.interval(2048, 3), j app.mood[][], k app.mood
         );",
    )?;
    let catalog = [
        Cataloged::new("integer", unmodified),
        Cataloged::new("character varying", modified(7)),
        Cataloged::new("double precision", unmodified),
        Cataloged::new("boolean", unmodified),
        Cataloged::new("timestamp with time zone", modified(3)),
        Cataloged::new("numeric", modified(655_366)),
        Cataloged::array("integer[]", Cataloged::new("integer", unmodified), 2),
        Cataloged::new("integer", unmodified),
        Cataloged::new("interval", modified(134_217_731)),
        Cataloged::array("app.mood[]", Cataloged::new("app.mood", unmodified), 1),
        Cataloged::new("app.mood", unmodified),
    ];
    let table =
        db.table_by_target(TargetName::new("t", false), IdentifierCase::AsWritten)?.unwrap();
    let written: Vec<_> = table
        .columns(&db)?
        .map(|column| canonical_data_type(column.data_type(&db)).to_string())
        .collect();
    let held: Vec<_> = catalog
        .iter()
        .map(|cataloged| canonical_data_type(&cataloged.spelled(&db)).to_string())
        .collect();
    assert_eq!(written, held);
    assert_eq!(
        written,
        [
            "INTEGER",
            "CHARACTER VARYING(3)",
            "DOUBLE PRECISION",
            "BOOLEAN",
            "TIMESTAMP(3) WITH TIME ZONE",
            "NUMERIC(10,2)",
            "INTEGER[]",
            "INTEGER",
            "INTERVAL MINUTE(3)",
            "app.mood[]",
            "app.mood",
        ]
    );
    Ok(())
}

/// A name the PostgreSQL dialect cannot read spells a type printing that name
/// verbatim.
#[test]
fn an_unreadable_name_prints_verbatim() -> Result<(), sql_traits::errors::Error> {
    let db = ParserDB::parse(&PostgreSqlDialect {}, "")?;
    let unreadable = Cataloged::new("SETOF integer", TypeModifier::Unmodified);
    assert_eq!(unreadable.spelled(&db).to_string(), "SETOF integer");
    Ok(())
}
