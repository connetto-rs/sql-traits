//! Tests that an array and an interval column answer their element type,
//! dimensions and fields through the declared type rather than only as a
//! type name.
#![allow(clippy::expect_used)]

use core::num::NonZeroU32;

use sql_traits::{prelude::*, utils::scalar_family::ScalarFamily};
use sqlparser::dialect::{
    BigQueryDialect, ClickHouseDialect, DuckDbDialect, GenericDialect, PostgreSqlDialect,
    SnowflakeDialect,
};

/// The declared type of column `name` of table `t`.
fn data_type<'db>(database: &'db ParserDB, name: &str) -> &'db sqlparser::ast::DataType {
    database
        .table_by_target(TargetName::new("t", false), IdentifierCase::AsWritten)
        .expect("unambiguous lookup")
        .expect("t is declared")
        .column(name, database, IdentifierCase::AsWritten)
        .expect("t is in this database")
        .expect("column is declared")
        .data_type(database)
}

fn postgres(sql: &str) -> ParserDB {
    ParserDB::parse(&PostgreSqlDialect {}, sql).expect("schema builds")
}

/// The columns of the original report, each answering its family, its array
/// dimensions and element, and its interval fields.
#[test]
fn every_reported_column_answers_its_structure() {
    let db = postgres(
        "CREATE TABLE t (id INT PRIMARY KEY, a INT[], aa INT[][], b TEXT ARRAY, c TIMESTAMPTZ[], \
         i INTERVAL, i2 INTERVAL DAY TO SECOND, \
         n NUMERIC(10,2)[]);",
    );
    let dimensions = |name| data_type(&db, name).array_dimensions(&db).map(NonZeroU32::get);
    let element_family =
        |name| data_type(&db, name).array_element(&db).map(|element| element.scalar_family(&db));

    for (name, family, dims, element) in [
        ("id", Some(ScalarFamily::Int), None, None),
        ("a", None, Some(1), Some(Some(ScalarFamily::Int))),
        ("aa", None, Some(2), Some(Some(ScalarFamily::Int))),
        ("b", None, Some(1), Some(Some(ScalarFamily::String))),
        ("c", None, Some(1), Some(Some(ScalarFamily::TimestampTz))),
        ("i", Some(ScalarFamily::Interval), None, None),
        ("i2", Some(ScalarFamily::Interval), None, None),
        ("n", None, Some(1), Some(Some(ScalarFamily::Decimal))),
    ] {
        assert_eq!(data_type(&db, name).scalar_family(&db), family, "{name}");
        assert_eq!(dimensions(name), dims, "{name}");
        assert_eq!(element_family(name), element, "{name}");
    }

    let numeric = data_type(&db, "n").array_element(&db).expect("n is an array");
    assert_eq!(numeric.numeric_scale(&db), Some(2));
    assert_eq!(data_type(&db, "n").numeric_scale(&db), None, "an array has no scale of its own");

    assert_eq!(data_type(&db, "i").interval_fields(&db), None);
    assert_eq!(data_type(&db, "i2").interval_fields(&db), Some(IntervalFields::DayToSecond));
    assert_eq!(data_type(&db, "i").fractional_seconds_precision(&db), Some(6));
    assert_eq!(data_type(&db, "c").interval_fields(&db), None);
}

/// Every field restriction PostgreSQL accepts answers as written, and keeps
/// fractional seconds exactly when it reaches the seconds field.
#[test]
fn every_interval_field_restriction_answers_its_fields_and_seconds() {
    let cases = [
        ("YEAR", IntervalFields::Year, None),
        ("MONTH", IntervalFields::Month, None),
        ("DAY", IntervalFields::Day, None),
        ("HOUR", IntervalFields::Hour, None),
        ("MINUTE", IntervalFields::Minute, None),
        ("SECOND", IntervalFields::Second, Some(6)),
        ("YEAR TO MONTH", IntervalFields::YearToMonth, None),
        ("DAY TO HOUR", IntervalFields::DayToHour, None),
        ("DAY TO MINUTE", IntervalFields::DayToMinute, None),
        ("DAY TO SECOND", IntervalFields::DayToSecond, Some(6)),
        ("HOUR TO MINUTE", IntervalFields::HourToMinute, None),
        ("HOUR TO SECOND", IntervalFields::HourToSecond, Some(6)),
        ("MINUTE TO SECOND", IntervalFields::MinuteToSecond, Some(6)),
    ];
    let columns: Vec<String> = cases
        .iter()
        .enumerate()
        .map(|(index, (fields, _, _))| format!("c{index} INTERVAL {fields}"))
        .collect();
    let db = postgres(&format!("CREATE TABLE t ({});", columns.join(", ")));
    for (index, (written, fields, precision)) in cases.into_iter().enumerate() {
        let column = data_type(&db, &format!("c{index}"));
        assert_eq!(column.interval_fields(&db), Some(fields), "{written}");
        assert_eq!(fields.holds_seconds(), precision.is_some(), "{written}");
        assert_eq!(column.fractional_seconds_precision(&db), precision, "{written}");
    }
}

/// An array element answers every fact a column of its type answers.
#[test]
fn an_array_element_answers_like_a_column_type() {
    let db = postgres(
        "CREATE TABLE t (stamps TIMESTAMP(3)[], spans INTERVAL YEAR TO MONTH[], \
         codes VARCHAR(8)[], grid NUMERIC(6,3)[][]);",
    );
    let element = |name| data_type(&db, name).array_element(&db).expect("column is an array");

    assert_eq!(element("stamps").fractional_seconds_precision(&db), Some(3));
    assert_eq!(element("spans").scalar_family(&db), Some(ScalarFamily::Interval));
    assert_eq!(element("spans").interval_fields(&db), Some(IntervalFields::YearToMonth));
    assert_eq!(element("codes").max_character_length(&db), Some(8));
    assert_eq!(element("grid").numeric_scale(&db), Some(3));
    assert!(element("grid").array_element(&db).is_none(), "the element is the innermost type");
}

/// An array declared without an element type is still an array.
#[test]
fn an_array_without_an_element_type_answers_only_its_dimensions() {
    let db = ParserDB::parse(&SnowflakeDialect {}, "CREATE TABLE t (items ARRAY);")
        .expect("schema builds");
    let items = data_type(&db, "items");
    assert_eq!(items.array_dimensions(&db).map(NonZeroU32::get), Some(1));
    assert!(items.array_element(&db).is_none());
}

/// The `(size, admits null elements)` pairs a column's type answers, or
/// `None` for a type that is not an array.
type Dimensions = Option<Vec<(Option<u64>, bool)>>;

/// The declared dimensions of each column of table `t`, written in `sql`
/// under dialect `D`.
fn declared_dimensions(
    dialect: &'static dyn ParserDialect<ParserDB>,
    sql: &str,
    columns: &[&str],
) -> Vec<Dimensions> {
    let db = ParserDB::parse(dialect, sql).expect("schema builds");
    columns
        .iter()
        .map(|name| {
            data_type(&db, name).array_dimension_declarations(&db).map(|dimensions| {
                dimensions
                    .map(|dimension| (dimension.size(), dimension.admits_null_elements()))
                    .collect()
            })
        })
        .collect()
}

/// A size binds only where the engine enforces it, and each dimension
/// answers it outermost first: DuckDB's `INTEGER[3][2]` holds two arrays of
/// three integers, and `INTEGER[]` is a `LIST` of any length. PostgreSQL's
/// rectangular arrays hold no `NULL` subarray, where DuckDB's nested ones may.
#[test]
fn array_sizes_answer_the_engine_enforced_bound_outermost_first() {
    let sql = "CREATE TABLE t (grid INTEGER[3][2], lists INTEGER[3][], arrays INTEGER[][2], \
               fixed INTEGER ARRAY[3], list INTEGER[], n INTEGER);";
    let columns = ["grid", "lists", "arrays", "fixed", "list", "n"];

    assert_eq!(
        declared_dimensions(&DuckDbDialect {}, sql, &columns),
        [
            Some(vec![(Some(2), true), (Some(3), true)]),
            Some(vec![(None, true), (Some(3), true)]),
            Some(vec![(Some(2), true), (None, true)]),
            Some(vec![(Some(3), true)]),
            Some(vec![(None, true)]),
            None,
        ]
    );
    assert_eq!(
        declared_dimensions(&GenericDialect {}, sql, &columns),
        declared_dimensions(&DuckDbDialect {}, sql, &columns),
        "the generic dialect answers a written size"
    );
    assert_eq!(
        declared_dimensions(&PostgreSqlDialect {}, sql, &columns),
        [
            Some(vec![(None, false), (None, true)]),
            Some(vec![(None, false), (None, true)]),
            Some(vec![(None, false), (None, true)]),
            Some(vec![(None, true)]),
            Some(vec![(None, true)]),
            None,
        ],
        "PostgreSQL ignores every declared size, and its arrays are rectangular, so no subarray \
         is NULL"
    );
}

/// Whether a dimension's elements admit `NULL` is declared per nesting level
/// in Snowflake, by the element type in ClickHouse, and never in BigQuery.
#[test]
fn array_element_nullability_answers_per_dimension() {
    assert_eq!(
        declared_dimensions(
            &SnowflakeDialect {},
            "CREATE TABLE t (outer_strict ARRAY(ARRAY(INT) NOT NULL), \
             inner_strict ARRAY(ARRAY(INT NOT NULL)), loose ARRAY(INT), bare ARRAY);",
            &["outer_strict", "inner_strict", "loose", "bare"],
        ),
        [
            Some(vec![(None, false), (None, true)]),
            Some(vec![(None, true), (None, false)]),
            Some(vec![(None, true)]),
            Some(vec![(None, true)]),
        ]
    );
    assert_eq!(
        declared_dimensions(
            &ClickHouseDialect {},
            "CREATE TABLE t (nullable Array(Nullable(Int32)), strict Array(Int32), \
             nested Array(Array(Nullable(Int32))), tokens Array(LowCardinality(Nullable(String))), \
             variants Array(Variant(UInt64, String)), dynamic Array(Dynamic));",
            &["nullable", "strict", "nested", "tokens", "variants", "dynamic"],
        ),
        [
            Some(vec![(None, true)]),
            Some(vec![(None, false)]),
            Some(vec![(None, false), (None, true)]),
            Some(vec![(None, true)]),
            Some(vec![(None, true)]),
            Some(vec![(None, true)]),
        ]
    );
    assert_eq!(
        declared_dimensions(&BigQueryDialect {}, "CREATE TABLE t (ids ARRAY<INT64>);", &["ids"]),
        [Some(vec![(None, false)])]
    );
}

/// Whether the type of each column of table `t`, written in `sql` under
/// dialect `D`, has the engine enforce its dimension count.
fn enforced_dimensions(
    dialect: &'static dyn ParserDialect<ParserDB>,
    sql: &str,
    columns: &[&str],
) -> Vec<Option<bool>> {
    let db = ParserDB::parse(dialect, sql).expect("schema builds");
    columns.iter().map(|name| data_type(&db, name).enforces_array_dimensions(&db)).collect()
}

/// PostgreSQL stores a value of any dimensions in any array column, so none
/// of its arrays binds the count written, while every other engine's nested
/// array is a type of its own.
#[test]
fn only_postgresql_leaves_the_dimension_count_unenforced() {
    assert_eq!(
        enforced_dimensions(
            &PostgreSqlDialect {},
            "CREATE TABLE t (one INT[], two INT[][], sized INT[3], keyword INT ARRAY, n INT);",
            &["one", "two", "sized", "keyword", "n"],
        ),
        [Some(false), Some(false), Some(false), Some(false), None]
    );
    let sql =
        "CREATE TABLE t (list INTEGER[], nested INTEGER[][], fixed INTEGER[3][2], n INTEGER);";
    let columns = ["list", "nested", "fixed", "n"];
    let enforced = [Some(true), Some(true), Some(true), None];
    assert_eq!(enforced_dimensions(&DuckDbDialect {}, sql, &columns), enforced);
    assert_eq!(
        enforced_dimensions(&GenericDialect {}, sql, &columns),
        enforced,
        "the generic dialect follows the standard, where a nested array is a type of its own"
    );
    assert_eq!(
        enforced_dimensions(
            &ClickHouseDialect {},
            "CREATE TABLE t (id Int32, flat Array(Int32), nested Array(Array(Nullable(Int32)))) \
             ENGINE = MergeTree ORDER BY id;",
            &["id", "flat", "nested"],
        ),
        [None, Some(true), Some(true)]
    );
    assert_eq!(
        enforced_dimensions(
            &SnowflakeDialect {},
            "CREATE TABLE t (nested ARRAY(ARRAY(INT)), bare ARRAY, n INT);",
            &["nested", "bare", "n"],
        ),
        [Some(true), Some(true), None]
    );
}
