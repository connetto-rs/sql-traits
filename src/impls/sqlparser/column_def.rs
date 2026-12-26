//! Submodule implementing the [`ColumnLike`] trait for `sqlparser`'s
//! [`ColumnDef`] struct.

use alloc::{borrow::Cow, string::ToString};

use sqlparser::ast::{
    ColumnDef, ColumnOption, CreateTable, DataType, Expr, GeneratedExpressionMode, ObjectNamePart,
};

use crate::{
    errors::{LookupError, ObjectKind},
    impls::SqlparserDialect,
    structs::{ColumnMetadata, ParserDB, TableAttribute, WrittenCall},
    traits::{
        ColumnCollation, ColumnLike, CreatedFromQuery, DatabaseLike, IdentityGeneration, Metadata,
        NamedColumnCollation, TableLike,
    },
    utils::{
        identifier_resolution::stored_identifier, identity_generation, is_identity,
        object_name::target_name_of_object_name,
    },
};

/// PostgreSQL's serial pseudo-types and their aliases, as the catalog spells
/// them.
const SERIAL_TYPES: [&str; 6] =
    ["smallserial", "serial", "bigserial", "serial2", "serial4", "serial8"];

/// The integer type behind a serial pseudo-type, which is also the type of
/// the sequence PostgreSQL creates for it, or `None` for any other type.
/// PostgreSQL folds an unquoted name to lower case before comparing it, and a
/// quoted name is compared as written.
pub(crate) fn serial_sequence_type(data_type: &DataType) -> Option<DataType> {
    let DataType::Custom(name, _) = data_type else {
        return None;
    };
    let [ObjectNamePart::Identifier(ident)] = name.0.as_slice() else {
        return None;
    };
    let serial = SERIAL_TYPES.iter().find(|serial| {
        if ident.quote_style.is_some() {
            ident.value == **serial
        } else {
            ident.value.eq_ignore_ascii_case(serial)
        }
    })?;
    Some(match *serial {
        "smallserial" | "serial2" => DataType::SmallInt(None),
        "bigserial" | "serial8" => DataType::BigInt(None),
        _ => DataType::Integer(None),
    })
}

/// Returns the storage mode of a generated expression under the given dialect.
pub(crate) fn generation_storage(
    column: &ColumnDef,
    dialect: SqlparserDialect,
) -> Option<GeneratedExpressionMode> {
    column.options.iter().find_map(|option| {
        let ColumnOption::Generated { generation_expr: Some(_), generation_expr_mode, .. } =
            &option.option
        else {
            return None;
        };
        generation_expr_mode.or_else(|| {
            matches!(
                dialect,
                SqlparserDialect::SQLite
                    | SqlparserDialect::MySql
                    | SqlparserDialect::PostgreSql
                    | SqlparserDialect::Generic
            )
            .then_some(GeneratedExpressionMode::Virtual)
        })
    })
}

/// Whether the declared type names a serial pseudo-type.
fn is_serial_type(data_type: &DataType) -> bool {
    serial_sequence_type(data_type).is_some()
}

/// The foreign-data wrapper options a column declares, each key as PostgreSQL
/// stores it and each value as written.
pub(crate) fn foreign_options_of(column: &ColumnDef) -> impl Iterator<Item = (Cow<'_, str>, &str)> {
    column
        .options
        .iter()
        .filter_map(|option| {
            match &option.option {
                ColumnOption::GenericOptions(options) => Some(options),
                _ => None,
            }
        })
        .flatten()
        .map(|option| {
            (
                stored_identifier(&option.key.value, option.key.quote_style.is_some()),
                option.value.value.as_str(),
            )
        })
}

impl Metadata for TableAttribute<CreateTable, ColumnDef> {
    type Meta = ColumnMetadata;
}

/// Resolves the metadata `database` holds for `column`.
fn held_column_metadata<'db>(
    column: &TableAttribute<CreateTable, ColumnDef>,
    database: &'db ParserDB,
) -> Result<&'db ColumnMetadata, LookupError> {
    database.column_metadata(column).ok_or_else(|| {
        let mut name = column.table().name.to_string();
        name.push('.');
        name.push_str(column.column_name());
        ObjectKind::Column.not_in_database(&name)
    })
}

impl ColumnLike for TableAttribute<CreateTable, ColumnDef> {
    type DB = ParserDB;

    fn expression_bindings<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<Option<crate::structs::ExpressionBindings<'db, Self::DB>>, LookupError> {
        let metadata = held_column_metadata(self, database)?;
        let expressions = self.attribute().options.iter().filter_map(|option| {
            match &option.option {
                ColumnOption::Default(expression) => {
                    Some((expression, crate::structs::ExpressionScope::Empty))
                }
                ColumnOption::Generated { generation_expr: Some(expression), .. } => {
                    Some((expression, crate::structs::ExpressionScope::Table(self.table())))
                }
                ColumnOption::Check(constraint) => {
                    Some((
                        constraint.expr.as_ref(),
                        crate::structs::ExpressionScope::Table(self.table()),
                    ))
                }
                _ => None,
            }
        });
        database
            .kept_bindings(database.column_operations(self), || {
                database.stored_expression_bindings(self.attribute(), metadata.calls(), expressions)
            })
            .map(Some)
    }

    #[inline]
    fn column_name(&self) -> &str {
        self.attribute().name.value.as_str()
    }

    #[inline]
    fn column_name_is_quoted(&self) -> bool {
        self.attribute().name.quote_style.is_some()
    }

    fn not_null_constraint_name<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<Option<Cow<'db, str>>, LookupError> {
        let table = self.table();
        if database.table_metadata(table).is_none() {
            return Err(ObjectKind::Table.not_in_database(table.table_name()));
        }
        Ok(database.not_null_constraint_name(table, &self.attribute().name))
    }

    fn not_null_constraint_doc<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<Option<&'db str>, LookupError>
    where
        Self: 'db,
    {
        let table = self.table();
        if database.table_metadata(table).is_none() {
            return Err(ObjectKind::Table.not_in_database(table.table_name()));
        }
        Ok(database.not_null_constraint_doc(table, &self.attribute().name))
    }

    #[inline]
    fn column_doc<'db>(&'db self, database: &'db Self::DB) -> Result<Option<&'db str>, LookupError>
    where
        Self: 'db,
    {
        Ok(database
            .column_metadata(self)
            .ok_or_else(|| ObjectKind::Table.not_in_database(&self.table().name.to_string()))?
            .documentation())
    }

    fn is_hidden(&self, database: &Self::DB) -> Result<bool, LookupError> {
        let table = self.table();
        let metadata = database
            .table_metadata(table)
            .ok_or_else(|| ObjectKind::Table.not_in_database(table.table_name()))?;
        Ok(metadata
            .hidden_column_names()
            .iter()
            .any(|hidden| *hidden == self.attribute().name.value))
    }

    #[inline]
    fn declared_type_text<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<Option<&'db str>, LookupError> {
        Ok(held_column_metadata(self, database)?.declared_type_text())
    }

    #[inline]
    fn data_type<'db>(&'db self, _database: &'db Self::DB) -> &'db DataType {
        &self.attribute().data_type
    }

    #[inline]
    fn collation<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<ColumnCollation<'db>, LookupError> {
        let metadata = held_column_metadata(self, database)?;
        let mut unknown = false;
        // SQLite, the only dialect accepting several, compares under the last.
        for option in self.attribute().options.iter().rev() {
            match &option.option {
                ColumnOption::Collation(name) => {
                    let named = NamedColumnCollation::new(target_name_of_object_name(name))
                        .with_postgres_deterministic(metadata.postgres_deterministic())
                        .with_mysql_padding(metadata.mysql_padding())
                        .with_postgres_resolution(metadata.postgres_resolution());
                    return Ok(ColumnCollation::Named(named));
                }
                ColumnOption::CharacterSet(_) => unknown = true,
                _ => {}
            }
        }

        Ok(if unknown { ColumnCollation::Unknown } else { ColumnCollation::DatabaseDefault })
    }

    #[inline]
    fn created_from_query<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Option<CreatedFromQuery<'db, Self::DB>> {
        if self.attribute().data_type != DataType::Unspecified {
            return None;
        }
        let creation = database.column_metadata(self)?.creation()?;
        Some(CreatedFromQuery::new(
            creation.query(),
            creation.output_names(),
            creation.catalog(),
            creation.ordinal(),
        ))
    }

    #[inline]
    fn identity_generation(&self, database: &Self::DB) -> Option<IdentityGeneration> {
        self.attribute()
            .options
            .iter()
            .find_map(|option| identity_generation(&option.option, database.dialect().variant()))
    }

    /// PostgreSQL stores a serial column spelled out, so there the column's
    /// default and the sequences answer. Every other dialect keeps the
    /// declared pseudo-type.
    #[inline]
    fn is_serial(&self, database: &Self::DB) -> bool {
        if database.dialect().variant() == SqlparserDialect::PostgreSql {
            database.draws_from_owned_sequence(self)
        } else {
            is_serial_type(&self.attribute().data_type)
        }
    }

    /// # Errors
    ///
    /// Returns an error when the table the column belongs to is not held by
    /// `database`.
    ///
    /// A stored node carries the `NOT NULL` an identity implies, and the one
    /// a key implies wherever the dialect's catalog records it, so the option
    /// alone answers for most columns this crate built. The key, the identity
    /// and a table-level `NOT NULL` naming the column are still consulted, so
    /// a node assembled by hand rather than parsed answers alike, and so does
    /// a SQLite rowid alias, which never holds `NULL` although its catalog
    /// records no `NOT NULL`.
    #[inline]
    fn is_nullable(&self, database: &Self::DB) -> Result<bool, LookupError> {
        let declared = self.attribute().options.iter().any(|option| {
            matches!(option.option, sqlparser::ast::ColumnOption::NotNull)
                || is_identity(&option.option)
        });
        let case = database.identifier_case();
        let table_holds =
            crate::structs::generic_db::table_not_null(self.table(), &self.attribute().name, case)
                .is_some();
        let key_holds = self.is_primary_key(database)?
            && crate::structs::generic_db::key_excludes_null(
                self.table(),
                self.attribute(),
                database.dialect().variant(),
                case,
            );
        Ok(!declared && !table_holds && !key_holds)
    }

    #[inline]
    fn default_expression(&self) -> Option<&Expr> {
        self.attribute().options.iter().find_map(|option| {
            match &option.option {
                ColumnOption::Default(expression) => Some(expression),
                _ => None,
            }
        })
    }

    #[inline]
    fn drawn_sequences<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> impl Iterator<Item = &'db <Self::DB as DatabaseLike>::Sequence> + 'db {
        self.default_expression()
            .map(|default| database.sequences_drawn_by(default))
            .unwrap_or_default()
            .into_iter()
    }

    #[inline]
    fn identity_sequence<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Option<&'db <Self::DB as DatabaseLike>::Sequence> {
        database.identity_sequence_of(self)
    }

    #[inline]
    fn generation_expression(&self) -> Option<&Expr> {
        self.attribute().options.iter().find_map(|option| {
            match &option.option {
                ColumnOption::Generated { generation_expr, .. } => generation_expr.as_ref(),
                _ => None,
            }
        })
    }

    fn generation_storage(&self, database: &Self::DB) -> Option<GeneratedExpressionMode> {
        generation_storage(self.attribute(), database.dialect().variant())
    }

    /// The calls of the whole declaration are bound in one record, so a
    /// call is counted from the start of the column's node.
    fn functions_reached_by<'db, 'call>(
        &'db self,
        call: impl Into<WrittenCall<'call>>,
        database: &'db Self::DB,
    ) -> Result<impl Iterator<Item = &'db <Self::DB as DatabaseLike>::Function> + 'db, LookupError>
    {
        let call = call.into();
        held_column_metadata(self, database)?
            .calls()
            .reached_by(self.attribute(), call)
            .ok_or_else(|| LookupError::CallNotInExpression { call: call.to_string() })
    }

    #[inline]
    fn foreign_options(&self) -> impl Iterator<Item = (Cow<'_, str>, &str)> {
        foreign_options_of(self.attribute())
    }

    #[inline]
    fn table<'a>(&'a self, _database: &'a Self::DB) -> &'a <Self::DB as DatabaseLike>::Table
    where
        Self: 'a,
    {
        self.table()
    }
}

#[cfg(test)]
mod tests {
    use alloc::{string::String, sync::Arc};

    use sqlparser::{
        ast::DataType,
        dialect::{
            AnsiDialect, ClickHouseDialect, DatabricksDialect, DuckDbDialect, GenericDialect,
            HiveDialect, MsSqlDialect, MySqlDialect, PostgreSqlDialect, SQLiteDialect,
            SnowflakeDialect, SparkSqlDialect,
        },
    };

    use crate::{
        errors::Error,
        prelude::{
            ParseOptions, ParserDB, PostgresCatalog, PostgresCatalogCollation, PostgresCatalogType,
        },
        structs::{IdentifierCase, TargetName},
        traits::{
            ColumnCollation, ColumnLike, DataTypeLike, DatabaseLike, DialectLike, TableLike,
            TypeMatch, TypeMatchLike,
        },
    };

    fn parse_with(
        dialect: &'static dyn crate::traits::ParserDialect<crate::structs::ParserDB>,
        sql: &str,
    ) -> ParserDB {
        ParserDB::parse(dialect, sql).expect("parse")
    }

    fn bool_of(db: &ParserDB, col: &str) -> TypeMatch {
        let table = db
            .table_by_target(TargetName::new("t", false), IdentifierCase::AsWritten)
            .expect("unambiguous lookup")
            .expect("table t exists");
        let column = table
            .column(col, db, IdentifierCase::AsWritten)
            .expect("column lookup")
            .expect("column exists");
        db.dialect().is_bool(db, column)
    }

    fn uuid_of(db: &ParserDB, col: &str) -> TypeMatch {
        let table = db
            .table_by_target(TargetName::new("t", false), IdentifierCase::AsWritten)
            .expect("unambiguous lookup")
            .expect("table t exists");
        let column = table
            .column(col, db, IdentifierCase::AsWritten)
            .expect("column lookup")
            .expect("column exists");
        db.dialect().is_uuid(db, column)
    }

    // ---------------- is_bool ----------------

    #[test]
    fn is_bool_mysql_tinyint_1_is_yes() {
        let db = parse_with(&MySqlDialect {}, "CREATE TABLE t (flag TINYINT(1));");
        assert_eq!(bool_of(&db, "flag"), TypeMatch::Yes);
    }

    #[test]
    fn is_bool_mysql_wider_tinyint_is_no() {
        for width in ["TINYINT", "TINYINT(2)", "TINYINT(4)"] {
            let sql = format!("CREATE TABLE t (flag {width});");
            let db = parse_with(&MySqlDialect {}, &sql);
            assert_eq!(bool_of(&db, "flag"), TypeMatch::No, "MySQL {width}");
        }
    }

    #[test]
    fn is_bool_mysql_bool_keyword_is_yes() {
        for spelling in ["BOOL", "BOOLEAN"] {
            let sql = format!("CREATE TABLE t (flag {spelling});");
            let db = parse_with(&MySqlDialect {}, &sql);
            assert_eq!(bool_of(&db, "flag"), TypeMatch::Yes, "MySQL {spelling}");
        }
    }

    #[test]
    fn is_bool_postgres_tinyint_1_is_no() {
        let db = parse_with(&PostgreSqlDialect {}, "CREATE TABLE t (flag TINYINT(1));");
        assert_eq!(bool_of(&db, "flag"), TypeMatch::No);
    }

    #[test]
    fn is_bool_postgres_and_mysql_agree_on_boolean_keyword() {
        let sql = "CREATE TABLE t (flag BOOLEAN);";
        assert_eq!(bool_of(&parse_with(&PostgreSqlDialect {}, sql), "flag"), TypeMatch::Yes);
        assert_eq!(bool_of(&parse_with(&MySqlDialect {}, sql), "flag"), TypeMatch::Yes);
    }

    #[test]
    fn is_bool_sqlite_integer_is_maybe() {
        // SQLite has no boolean; INTEGER carries 0/1 booleans by convention.
        // Users must call `.is_yes()` vs `.is_maybe()` explicitly.
        let db = parse_with(&SQLiteDialect {}, "CREATE TABLE t (flag INTEGER);");
        let m = bool_of(&db, "flag");
        assert!(m.is_maybe(), "expected Maybe, got {m:?}");
        assert!(!m.is_yes());
        assert!(!m.is_no());
    }

    #[test]
    fn is_bool_sqlite_boolean_keyword_is_yes() {
        // sqlparser's SQLiteDialect still parses `BOOLEAN` into
        // DataType::Boolean, and the author's declared intent is
        // unambiguous even though SQLite stores it as numeric affinity.
        let db = parse_with(&SQLiteDialect {}, "CREATE TABLE t (flag BOOLEAN);");
        assert_eq!(bool_of(&db, "flag"), TypeMatch::Yes);
    }

    #[test]
    fn is_bool_sqlite_text_is_no() {
        let db = parse_with(&SQLiteDialect {}, "CREATE TABLE t (flag TEXT);");
        assert_eq!(bool_of(&db, "flag"), TypeMatch::No);
    }

    #[test]
    fn is_bool_generic_tinyint_1_is_yes() {
        let db = parse_with(&GenericDialect {}, "CREATE TABLE t (flag TINYINT(1));");
        assert_eq!(bool_of(&db, "flag"), TypeMatch::Yes);
    }

    // ---------------- is_uuid ----------------

    #[test]
    fn is_uuid_postgres_uuid_keyword_is_yes() {
        let db = parse_with(&PostgreSqlDialect {}, "CREATE TABLE t (id UUID);");
        assert_eq!(uuid_of(&db, "id"), TypeMatch::Yes);
    }

    #[test]
    fn is_uuid_mssql_uniqueidentifier_is_yes() {
        let db = parse_with(&MsSqlDialect {}, "CREATE TABLE t (id UNIQUEIDENTIFIER);");
        assert_eq!(uuid_of(&db, "id"), TypeMatch::Yes);
    }

    #[test]
    fn is_uuid_mysql_char_36_is_maybe() {
        let db = parse_with(&MySqlDialect {}, "CREATE TABLE t (id CHAR(36));");
        assert_eq!(uuid_of(&db, "id"), TypeMatch::Maybe);
    }

    #[test]
    fn is_uuid_mysql_binary_16_is_maybe() {
        let db = parse_with(&MySqlDialect {}, "CREATE TABLE t (id BINARY(16));");
        assert_eq!(uuid_of(&db, "id"), TypeMatch::Maybe);
    }

    #[test]
    fn is_uuid_mysql_char_other_length_is_no() {
        let db = parse_with(&MySqlDialect {}, "CREATE TABLE t (id CHAR(10));");
        assert_eq!(uuid_of(&db, "id"), TypeMatch::No);
    }

    #[test]
    fn is_uuid_postgres_char_36_is_no() {
        // Postgres has native UUID; CHAR(36) is not a UUID convention.
        let db = parse_with(&PostgreSqlDialect {}, "CREATE TABLE t (id CHAR(36));");
        assert_eq!(uuid_of(&db, "id"), TypeMatch::No);
    }

    #[test]
    fn is_uuid_sqlite_text_is_maybe() {
        let db = parse_with(&SQLiteDialect {}, "CREATE TABLE t (id TEXT);");
        assert_eq!(uuid_of(&db, "id"), TypeMatch::Maybe);
    }

    #[test]
    fn is_uuid_sqlite_integer_is_no() {
        let db = parse_with(&SQLiteDialect {}, "CREATE TABLE t (id INTEGER);");
        assert_eq!(uuid_of(&db, "id"), TypeMatch::No);
    }

    // ---------------- fixed_binary_length ----------------

    fn fixed_binary_lengths(
        dialect: &'static dyn crate::traits::ParserDialect<crate::structs::ParserDB>,
    ) -> [Option<u64>; 5] {
        let db = parse_with(
            dialect,
            "CREATE TABLE t (fixed BINARY(4), bare BINARY, varying VARBINARY(8), blob BLOB, num INT);",
        );
        ["fixed", "bare", "varying", "blob", "num"]
            .map(|name| column_named(&db, name).data_type(&db).fixed_binary_length(&db))
    }

    #[test]
    fn fixed_binary_length_reads_declared_and_implicit_width() {
        let widths = [Some(4), Some(1), None, None, None];
        assert_eq!(fixed_binary_lengths(&MySqlDialect {}), widths);
        assert_eq!(fixed_binary_lengths(&GenericDialect {}), widths);
        assert_eq!(fixed_binary_lengths(&MsSqlDialect {}), widths);
        assert_eq!(fixed_binary_lengths(&AnsiDialect {}), widths);
    }

    #[test]
    fn fixed_binary_length_is_none_outside_fixed_width_dialects() {
        assert_eq!(fixed_binary_lengths(&SnowflakeDialect {}), [None; 5]);
        assert_eq!(fixed_binary_lengths(&SparkSqlDialect {}), [None; 5]);
        assert_eq!(fixed_binary_lengths(&DatabricksDialect {}), [None; 5]);
        assert_eq!(fixed_binary_lengths(&HiveDialect {}), [None; 5]);
        assert_eq!(fixed_binary_lengths(&DuckDbDialect {}), [None; 5]);
        assert_eq!(fixed_binary_lengths(&PostgreSqlDialect {}), [None; 5]);
        assert_eq!(fixed_binary_lengths(&SQLiteDialect {}), [None; 5]);
    }

    #[test]
    fn clickhouse_fixed_string_pads_to_its_width() {
        let db = parse_with(
            &ClickHouseDialect {},
            "CREATE TABLE t (fixed FixedString(8), low LowCardinality(Nullable(FixedString(16))), \
             text String);",
        );
        let widths = ["fixed", "low", "text"]
            .map(|name| column_named(&db, name).data_type(&db).fixed_binary_length(&db));
        assert_eq!(widths, [Some(8), Some(16), None]);
    }

    mod max_character_length {
        use sqlparser::dialect::{
            AnsiDialect, BigQueryDialect, ClickHouseDialect, DatabricksDialect, DuckDbDialect,
            GenericDialect, HiveDialect, MsSqlDialect, MySqlDialect, OracleDialect,
            PostgreSqlDialect, RedshiftSqlDialect, SQLiteDialect, SnowflakeDialect,
            SparkSqlDialect, TeradataDialect,
        };

        use super::{ColumnLike, DataTypeLike, column_named, parse_with};

        fn lengths<const N: usize>(
            dialect: &'static dyn crate::traits::ParserDialect<crate::structs::ParserDB>,
            columns: &str,
            names: [&str; N],
        ) -> [Option<u64>; N] {
            let db = parse_with(dialect, &format!("CREATE TABLE t ({columns});"));
            names.map(|name| column_named(&db, name).data_type(&db).max_character_length(&db))
        }

        fn common(
            dialect: &'static dyn crate::traits::ParserDialect<crate::structs::ParserDB>,
        ) -> [Option<u64>; 8] {
            lengths(
                dialect,
                "vc VARCHAR(100), cv CHARACTER VARYING(50), c CHAR(8), ch CHARACTER(4), \
                 bare_char CHAR, bare_vc VARCHAR, body TEXT, num INT",
                ["vc", "cv", "c", "ch", "bare_char", "bare_vc", "body", "num"],
            )
        }

        #[test]
        fn declared_lengths_bound_where_the_engine_enforces_them() {
            let bounded = [Some(100), Some(50), Some(8), Some(4), Some(1), None, None, None];
            assert_eq!(common(&PostgreSqlDialect {}), bounded);
            assert_eq!(common(&MySqlDialect {}), bounded);
            assert_eq!(common(&GenericDialect {}), bounded);
            assert_eq!(common(&AnsiDialect {}), bounded);
            assert_eq!(common(&SnowflakeDialect {}), bounded);
            assert_eq!(common(&OracleDialect {}), bounded);
            assert_eq!(common(&TeradataDialect {}), bounded);
            assert_eq!(common(&BigQueryDialect {}), bounded);
            assert_eq!(common(&HiveDialect {}), bounded);
            assert_eq!(common(&SparkSqlDialect {}), bounded);
            assert_eq!(common(&DatabricksDialect {}), bounded);
        }

        #[test]
        fn bare_varying_type_takes_the_engine_default() {
            let one = [Some(100), Some(50), Some(8), Some(4), Some(1), Some(1), None, None];
            assert_eq!(common(&MsSqlDialect {}), one);
            let redshift = [Some(100), Some(50), Some(8), Some(4), Some(1), Some(256), None, None];
            assert_eq!(common(&RedshiftSqlDialect {}), redshift);
        }

        #[test]
        fn declared_lengths_do_not_bound_where_the_engine_ignores_them() {
            assert_eq!(common(&SQLiteDialect {}), [None; 8]);
            assert_eq!(common(&DuckDbDialect {}), [None; 8]);
            assert_eq!(common(&ClickHouseDialect {}), [None; 8]);
        }

        #[test]
        fn national_and_max_lengths() {
            assert_eq!(
                lengths(
                    &MsSqlDialect {},
                    "n NVARCHAR(30), bare_n NVARCHAR, vc_max VARCHAR(MAX), n_max NVARCHAR(MAX)",
                    ["n", "bare_n", "vc_max", "n_max"],
                ),
                [Some(30), Some(1), None, None]
            );
        }

        #[test]
        fn national_spellings_bound_like_their_plain_forms() {
            fn national(
                dialect: &'static dyn crate::traits::ParserDialect<crate::structs::ParserDB>,
            ) -> [Option<u64>; 8] {
                lengths(
                    dialect,
                    "nc NATIONAL CHARACTER(4), nch NATIONAL CHAR(3), bare_nc NATIONAL CHARACTER, \
                     n NCHAR(2), ncv NATIONAL CHARACTER VARYING(5), nchv NATIONAL CHAR VARYING(6), \
                     nv NCHAR VARYING(7), bare_ncv NATIONAL CHAR VARYING",
                    ["nc", "nch", "bare_nc", "n", "ncv", "nchv", "nv", "bare_ncv"],
                )
            }
            assert_eq!(
                national(&PostgreSqlDialect {}),
                [Some(4), Some(3), Some(1), Some(2), Some(5), Some(6), Some(7), None]
            );
            assert_eq!(
                national(&MySqlDialect {}),
                [Some(4), Some(3), Some(1), Some(2), Some(5), Some(6), Some(7), None]
            );
            assert_eq!(
                national(&MsSqlDialect {}),
                [Some(4), Some(3), Some(1), Some(2), Some(5), Some(6), Some(7), Some(1)]
            );
            assert_eq!(national(&SQLiteDialect {}), [None; 8]);
        }

        #[test]
        fn octet_lengths_bound_characters_too() {
            assert_eq!(
                lengths(
                    &AnsiDialect {},
                    "o VARCHAR(10 OCTETS), c VARCHAR(12 CHARACTERS)",
                    ["o", "c"],
                ),
                [Some(10), Some(12)]
            );
        }

        #[test]
        fn parameterized_string_is_bounded() {
            assert_eq!(
                lengths(&BigQueryDialect {}, "s STRING(10), bare STRING", ["s", "bare"]),
                [Some(10), None]
            );
        }
        #[test]
        fn character_large_objects_bound_their_declared_characters() {
            fn clobs(
                dialect: &'static dyn crate::traits::ParserDialect<crate::structs::ParserDB>,
            ) -> [Option<u64>; 4] {
                lengths(
                    dialect,
                    "c CLOB(10), cl CHARACTER LARGE OBJECT(20), chl CHAR LARGE OBJECT(30), bare CLOB",
                    ["c", "cl", "chl", "bare"],
                )
            }
            let bounded = [Some(10), Some(20), Some(30), None];
            assert_eq!(clobs(&AnsiDialect {}), bounded);
            assert_eq!(clobs(&GenericDialect {}), bounded);
            assert_eq!(clobs(&TeradataDialect {}), bounded);
            assert_eq!(clobs(&MySqlDialect {}), [None; 4]);
        }
    }

    mod fractional_seconds_precision {
        use sqlparser::dialect::{
            AnsiDialect, BigQueryDialect, ClickHouseDialect, DatabricksDialect, DuckDbDialect,
            GenericDialect, HiveDialect, MsSqlDialect, MySqlDialect, OracleDialect,
            PostgreSqlDialect, RedshiftSqlDialect, SQLiteDialect, SnowflakeDialect,
            SparkSqlDialect, TeradataDialect,
        };

        use super::{ColumnLike, DataTypeLike, column_named, parse_with};

        /// Asserts the precision of a column declared with each type.
        fn assert_precisions(
            dialect: &'static dyn crate::traits::ParserDialect<crate::structs::ParserDB>,
            cases: &[(&str, Option<u64>)],
        ) {
            let columns: Vec<String> =
                cases.iter().enumerate().map(|(index, (ty, _))| format!("c{index} {ty}")).collect();
            let db = parse_with(dialect, &format!("CREATE TABLE t ({});", columns.join(", ")));
            for (index, (ty, expected)) in cases.iter().enumerate() {
                let column = column_named(&db, &format!("c{index}"));
                assert_eq!(
                    column.data_type(&db).fractional_seconds_precision(&db),
                    *expected,
                    "{ty}"
                );
            }
        }

        #[test]
        fn postgres_keeps_microseconds_by_default_and_clamps_to_them() {
            let cases = [
                ("TIMESTAMP", Some(6)),
                ("TIMESTAMP(0)", Some(0)),
                ("TIMESTAMPTZ(0)", Some(0)),
                ("TIMESTAMP(3) WITH TIME ZONE", Some(3)),
                ("TIME", Some(6)),
                ("TIME(2)", Some(2)),
                ("TIMETZ(3)", Some(3)),
                ("TIMESTAMP(9)", Some(6)),
                ("DATE", None),
                ("INTERVAL", Some(6)),
                ("INT", None),
            ];
            assert_precisions(&PostgreSqlDialect {}, &cases);
            assert_precisions(&RedshiftSqlDialect {}, &cases);
        }

        /// An interval keeps the digits of its seconds field, and one
        /// restricted to coarser fields keeps no seconds at all.
        #[test]
        fn postgres_interval_keeps_the_digits_of_its_seconds() {
            assert_precisions(
                &PostgreSqlDialect {},
                &[
                    ("INTERVAL(2)", Some(2)),
                    ("INTERVAL(9)", Some(6)),
                    ("INTERVAL DAY TO SECOND(1)", Some(1)),
                    ("INTERVAL HOUR TO SECOND", Some(6)),
                    ("INTERVAL SECOND", Some(6)),
                    ("INTERVAL YEAR TO MONTH", None),
                    ("INTERVAL DAY", None),
                    ("INTERVAL HOUR TO MINUTE", None),
                ],
            );
        }

        #[test]
        fn mysql_drops_the_fraction_by_default() {
            assert_precisions(
                &MySqlDialect {},
                &[
                    ("DATETIME", Some(0)),
                    ("DATETIME(3)", Some(3)),
                    ("TIMESTAMP", Some(0)),
                    ("TIMESTAMP(0)", Some(0)),
                    ("TIME", Some(0)),
                    ("TIME(2)", Some(2)),
                    ("DATE", None),
                ],
            );
        }

        #[test]
        fn sql_server_types_and_rowversion() {
            assert_precisions(
                &MsSqlDialect {},
                &[
                    ("DATETIME", Some(3)),
                    ("DATETIME2", Some(7)),
                    ("DATETIME2(0)", Some(0)),
                    ("DATETIMEOFFSET", Some(7)),
                    ("DATETIMEOFFSET(3)", Some(3)),
                    ("DATETIME2(MAX)", None),
                    ("TIME", Some(7)),
                    ("TIME(2)", Some(2)),
                    ("SMALLDATETIME", Some(0)),
                    ("DATE", None),
                    ("TIMESTAMP", None),
                ],
            );
        }

        #[test]
        fn oracle_dates_keep_whole_seconds() {
            assert_precisions(
                &OracleDialect {},
                &[
                    ("TIMESTAMP", Some(6)),
                    ("TIMESTAMP(0)", Some(0)),
                    ("TIMESTAMP(9) WITH TIME ZONE", Some(9)),
                    ("DATE", Some(0)),
                    ("NUMBER(10)", None),
                ],
            );
        }

        #[test]
        fn snowflake_keeps_nanoseconds_by_default() {
            assert_precisions(
                &SnowflakeDialect {},
                &[
                    ("TIMESTAMP", Some(9)),
                    ("TIMESTAMP_NTZ(3)", Some(3)),
                    ("TIMESTAMP_LTZ", Some(9)),
                    ("TIMESTAMP_TZ(0)", Some(0)),
                    ("TIME", Some(9)),
                    ("DATETIME(6)", Some(6)),
                    ("DATE", None),
                ],
            );
        }

        #[test]
        fn duckdb_raises_written_precision_to_a_stored_unit() {
            assert_precisions(
                &DuckDbDialect {},
                &[
                    ("TIMESTAMP", Some(6)),
                    ("TIMESTAMP(0)", Some(0)),
                    ("TIMESTAMP(1)", Some(3)),
                    ("TIMESTAMP(3)", Some(3)),
                    ("TIMESTAMP(4)", Some(6)),
                    ("TIMESTAMP(6)", Some(6)),
                    ("TIMESTAMP(7)", Some(9)),
                    ("DATETIME(0)", Some(0)),
                    ("TIMESTAMPTZ", Some(6)),
                    ("TIME", Some(6)),
                    ("TIMESTAMP_S", Some(0)),
                    ("TIMESTAMP_MS", Some(3)),
                    ("TIMESTAMP_NS", Some(9)),
                    ("TIME_NS", Some(9)),
                    ("DATE", None),
                ],
            );
        }

        #[test]
        fn clickhouse_counts_whole_seconds_unless_widened() {
            assert_precisions(
                &ClickHouseDialect {},
                &[
                    ("DateTime", Some(0)),
                    ("DateTime(3)", Some(3)),
                    ("DateTime64(9, 'UTC')", Some(9)),
                    ("TIMESTAMP", Some(0)),
                    ("Time", Some(0)),
                    ("Time64(3)", Some(3)),
                    ("Time64", Some(3)),
                    ("Date", None),
                ],
            );
        }

        #[test]
        fn fixed_resolution_engines_ignore_written_precision() {
            assert_precisions(
                &BigQueryDialect {},
                &[("TIMESTAMP", Some(6)), ("DATETIME", Some(6)), ("TIME", Some(6)), ("DATE", None)],
            );
            assert_precisions(&HiveDialect {}, &[("TIMESTAMP", Some(9)), ("DATE", None)]);
        }

        #[test]
        fn spark_keeps_microseconds_and_a_written_time_precision() {
            let cases = [
                ("TIMESTAMP", Some(6)),
                ("TIMESTAMP_NTZ", Some(6)),
                ("TIMESTAMP_LTZ", Some(6)),
                ("TIME", Some(6)),
                ("TIME(0)", Some(0)),
                ("DATE", None),
            ];
            assert_precisions(&SparkSqlDialect {}, &cases);
            assert_precisions(&DatabricksDialect {}, &cases);
        }

        #[test]
        fn standard_and_teradata_defaults() {
            assert_precisions(
                &AnsiDialect {},
                &[
                    ("TIMESTAMP", Some(6)),
                    ("TIMESTAMP(0)", Some(0)),
                    ("TIME", Some(0)),
                    ("TIME(2)", Some(2)),
                    ("DATE", None),
                ],
            );
            assert_precisions(
                &TeradataDialect {},
                &[
                    ("TIMESTAMP", Some(6)),
                    ("TIMESTAMP(0)", Some(0)),
                    ("TIME", Some(6)),
                    ("TIME(2)", Some(2)),
                    ("DATE", None),
                ],
            );
        }

        #[test]
        fn generic_answers_only_a_written_precision() {
            assert_precisions(
                &GenericDialect {},
                &[
                    ("TIMESTAMP", None),
                    ("TIMESTAMP(0)", Some(0)),
                    ("TIME(2)", Some(2)),
                    ("DATETIME(3)", Some(3)),
                    ("DATETIME2(4)", Some(4)),
                    ("DATETIME2", None),
                    ("DateTime64(5)", Some(5)),
                    ("TIMESTAMP_NTZ(1)", Some(1)),
                    ("INT", None),
                ],
            );
        }

        #[test]
        fn sqlite_has_no_temporal_type() {
            assert_precisions(
                &SQLiteDialect {},
                &[("TIMESTAMP(3)", None), ("DATETIME", None), ("TIME", None)],
            );
        }
    }

    mod numeric_precision {
        use sqlparser::dialect::{
            AnsiDialect, BigQueryDialect, ClickHouseDialect, DatabricksDialect, DuckDbDialect,
            GenericDialect, HiveDialect, MsSqlDialect, MySqlDialect, OracleDialect,
            PostgreSqlDialect, RedshiftSqlDialect, SQLiteDialect, SnowflakeDialect,
            SparkSqlDialect, TeradataDialect,
        };

        use super::{ColumnLike, DataTypeLike, column_named, parse_with};

        fn assert_precisions(
            dialect: &'static dyn crate::traits::ParserDialect<crate::structs::ParserDB>,
            cases: &[(&str, Option<u64>)],
        ) {
            let columns: Vec<String> =
                cases.iter().enumerate().map(|(index, (ty, _))| format!("c{index} {ty}")).collect();
            let db = parse_with(dialect, &format!("CREATE TABLE t ({});", columns.join(", ")));
            for (index, (ty, expected)) in cases.iter().enumerate() {
                let column = column_named(&db, &format!("c{index}"));
                assert_eq!(column.data_type(&db).numeric_precision(&db), *expected, "{ty}");
            }
        }

        #[test]
        fn written_precision_counts_all_decimal_digits() {
            let cases = [
                ("NUMERIC(10,2)", Some(10)),
                ("DECIMAL(12,4)", Some(12)),
                ("DECIMAL(10)", Some(10)),
                ("DEC(7,0)", Some(7)),
                ("INT", None),
                ("FLOAT(10)", None),
                ("VARCHAR(10)", None),
            ];
            assert_precisions(&AnsiDialect {}, &cases);
            assert_precisions(&BigQueryDialect {}, &cases);
            assert_precisions(&ClickHouseDialect {}, &cases);
            assert_precisions(&DatabricksDialect {}, &cases);
            assert_precisions(&DuckDbDialect {}, &cases);
            assert_precisions(&GenericDialect {}, &cases);
            assert_precisions(&HiveDialect {}, &cases);
            assert_precisions(&MsSqlDialect {}, &cases);
            assert_precisions(&MySqlDialect {}, &cases);
            assert_precisions(&OracleDialect {}, &cases);
            assert_precisions(&PostgreSqlDialect {}, &cases);
            assert_precisions(&RedshiftSqlDialect {}, &cases);
            assert_precisions(&SnowflakeDialect {}, &cases);
            assert_precisions(&SparkSqlDialect {}, &cases);
            assert_precisions(&TeradataDialect {}, &cases);
        }

        #[test]
        fn postgres_18_declared_precision_is_independent_of_scale() {
            assert_precisions(
                &PostgreSqlDialect {},
                &[
                    ("NUMERIC", None),
                    ("DECIMAL", None),
                    ("NUMERIC(5,-2)", Some(5)),
                    ("NUMERIC(2,4)", Some(2)),
                    ("NUMERIC(10,2)[]", None),
                ],
            );
        }

        #[test]
        fn mysql_8_4_defaults_and_modifiers_keep_decimal_precision() {
            assert_precisions(
                &MySqlDialect {},
                &[
                    ("NUMERIC", Some(10)),
                    ("DECIMAL", Some(10)),
                    ("FIXED", Some(10)),
                    ("FIXED(12,3)", Some(12)),
                    ("DECIMAL(7,2) UNSIGNED", Some(7)),
                    ("DECIMAL(8,2) ZEROFILL", Some(8)),
                    ("DEC UNSIGNED", Some(10)),
                ],
            );
        }

        #[test]
        fn bare_decimal_uses_the_engine_precision_default() {
            let ten = [("NUMERIC", Some(10)), ("DECIMAL", Some(10))];
            assert_precisions(&ClickHouseDialect {}, &ten);
            assert_precisions(&DatabricksDialect {}, &ten);
            assert_precisions(&HiveDialect {}, &ten);
            assert_precisions(&SparkSqlDialect {}, &ten);
            let eighteen = [("NUMERIC", Some(18)), ("DECIMAL", Some(18))];
            assert_precisions(&DuckDbDialect {}, &eighteen);
            assert_precisions(&MsSqlDialect {}, &eighteen);
            assert_precisions(&RedshiftSqlDialect {}, &eighteen);
            assert_precisions(
                &SnowflakeDialect {},
                &[
                    ("NUMERIC", Some(38)),
                    ("DECIMAL", Some(38)),
                    ("NUMBER", Some(38)),
                    ("NUMBER(12,3)", Some(12)),
                ],
            );
            assert_precisions(
                &TeradataDialect {},
                &[
                    ("NUMERIC", Some(5)),
                    ("DECIMAL", Some(5)),
                    ("NUMBER", None),
                    ("NUMBER(12,3)", Some(12)),
                ],
            );
        }

        #[test]
        fn a_precision_without_an_engine_default_stays_unspecified() {
            let cases = [("NUMERIC", None), ("DECIMAL", None)];
            assert_precisions(&AnsiDialect {}, &cases);
            assert_precisions(&GenericDialect {}, &cases);
            assert_precisions(&OracleDialect {}, &cases);
            assert_precisions(
                &OracleDialect {},
                &[("NUMBER", None), ("NUMBER(10)", Some(10)), ("NUMBER(12,3)", Some(12))],
            );
        }

        #[test]
        fn bigquery_only_models_integral_decimal_precision() {
            assert_precisions(
                &BigQueryDialect {},
                &[
                    ("NUMERIC", Some(38)),
                    ("DECIMAL", Some(38)),
                    ("BIGNUMERIC", None),
                    ("BIGDECIMAL", None),
                    ("BIGNUMERIC(50,20)", Some(50)),
                    ("BIGDECIMAL(40,10)", Some(40)),
                ],
            );
        }

        #[test]
        fn clickhouse_sized_decimals_supply_precision_separately_from_scale() {
            let cases = [
                ("Decimal32(4)", Some(9)),
                ("Decimal64(6)", Some(18)),
                ("Decimal128(10)", Some(38)),
                ("Decimal256(20)", Some(76)),
                ("Nullable(Decimal(10,2))", Some(10)),
            ];
            assert_precisions(&ClickHouseDialect {}, &cases);
            assert_precisions(&GenericDialect {}, &cases);
        }

        #[test]
        fn custom_precision_requires_a_decimal_spelling_and_numeric_modifiers() {
            assert_precisions(
                &PostgreSqlDialect {},
                &[
                    ("NUMBER(10,2)", None),
                    ("FIXED(10,2)", None),
                    ("Decimal64(4)", None),
                    ("money_amount", None),
                ],
            );
            assert_precisions(
                &OracleDialect {},
                &[
                    ("NUMBER(p,2)", None),
                    ("NUMBER('10')", None),
                    ("NUMBER(10,2,1)", None),
                    ("FIXED(10,2)", None),
                ],
            );
            assert_precisions(
                &GenericDialect {},
                &[
                    ("NUMBER", None),
                    ("NUMBER(10)", Some(10)),
                    ("FIXED", None),
                    ("FIXED(12,3)", Some(12)),
                ],
            );
        }

        #[test]
        fn sqlite_does_not_enforce_declared_precision() {
            assert_precisions(
                &SQLiteDialect {},
                &[
                    ("NUMERIC(10,2)", None),
                    ("DECIMAL(10)", None),
                    ("NUMERIC", None),
                    ("DECIMAL", None),
                ],
            );
        }
    }

    mod numeric_scale {
        use sqlparser::dialect::{
            AnsiDialect, BigQueryDialect, ClickHouseDialect, DatabricksDialect, DuckDbDialect,
            GenericDialect, HiveDialect, MsSqlDialect, MySqlDialect, OracleDialect,
            PostgreSqlDialect, RedshiftSqlDialect, SQLiteDialect, SnowflakeDialect,
            SparkSqlDialect, TeradataDialect,
        };

        use super::{ColumnLike, DataTypeLike, column_named, parse_with};

        /// Asserts the scale of a column declared with each type.
        fn assert_scales(
            dialect: &'static dyn crate::traits::ParserDialect<crate::structs::ParserDB>,
            cases: &[(&str, Option<i64>)],
        ) {
            let columns: Vec<String> =
                cases.iter().enumerate().map(|(index, (ty, _))| format!("c{index} {ty}")).collect();
            let db = parse_with(dialect, &format!("CREATE TABLE t ({});", columns.join(", ")));
            for (index, (ty, expected)) in cases.iter().enumerate() {
                let column = column_named(&db, &format!("c{index}"));
                assert_eq!(column.data_type(&db).numeric_scale(&db), *expected, "{ty}");
            }
        }

        /// Written scales and precisions, which every engine but SQLite reads
        /// alike.
        const WRITTEN: [(&str, Option<i64>); 8] = [
            ("NUMERIC(10,2)", Some(2)),
            ("DECIMAL(5,4)", Some(4)),
            ("NUMERIC(10,0)", Some(0)),
            ("NUMERIC(10)", Some(0)),
            ("DECIMAL(12)", Some(0)),
            ("INT", None),
            ("DOUBLE PRECISION", None),
            ("VARCHAR(10)", None),
        ];

        #[test]
        fn a_written_scale_answers_as_written_and_a_precision_alone_means_zero() {
            assert_scales(&PostgreSqlDialect {}, &WRITTEN);
            assert_scales(&RedshiftSqlDialect {}, &WRITTEN);
            assert_scales(&MySqlDialect {}, &WRITTEN);
            assert_scales(&MsSqlDialect {}, &WRITTEN);
            assert_scales(&OracleDialect {}, &WRITTEN);
            assert_scales(&SnowflakeDialect {}, &WRITTEN);
            assert_scales(&TeradataDialect {}, &WRITTEN);
            assert_scales(&BigQueryDialect {}, &WRITTEN);
            assert_scales(&DuckDbDialect {}, &WRITTEN);
            assert_scales(&ClickHouseDialect {}, &WRITTEN);
            assert_scales(&HiveDialect {}, &WRITTEN);
            assert_scales(&SparkSqlDialect {}, &WRITTEN);
            assert_scales(&DatabricksDialect {}, &WRITTEN);
            assert_scales(&AnsiDialect {}, &WRITTEN);
            assert_scales(&GenericDialect {}, &WRITTEN);
        }

        #[test]
        fn postgres_bare_numeric_holds_any_scale_and_a_negative_scale_rounds() {
            assert_scales(
                &PostgreSqlDialect {},
                &[
                    ("NUMERIC", None),
                    ("DECIMAL", None),
                    ("DEC(5,2)", Some(2)),
                    ("NUMERIC(5,-2)", Some(-2)),
                    ("NUMERIC(10,2)[]", None),
                ],
            );
        }

        #[test]
        fn bare_decimal_keeps_no_fraction_where_the_engine_defaults_scale_to_zero() {
            let cases = [("NUMERIC", Some(0)), ("DECIMAL", Some(0))];
            assert_scales(&RedshiftSqlDialect {}, &cases);
            assert_scales(&MySqlDialect {}, &cases);
            assert_scales(&MsSqlDialect {}, &cases);
            assert_scales(&OracleDialect {}, &cases);
            assert_scales(&SnowflakeDialect {}, &cases);
            assert_scales(&TeradataDialect {}, &cases);
            assert_scales(&ClickHouseDialect {}, &cases);
            assert_scales(&HiveDialect {}, &cases);
            assert_scales(&SparkSqlDialect {}, &cases);
            assert_scales(&DatabricksDialect {}, &cases);
            assert_scales(&AnsiDialect {}, &cases);
        }

        #[test]
        fn mysql_unsigned_zerofill_and_fixed_keep_their_scale() {
            assert_scales(
                &MySqlDialect {},
                &[
                    ("DECIMAL(10,2) UNSIGNED", Some(2)),
                    ("DEC UNSIGNED", Some(0)),
                    ("DECIMAL(10,2) ZEROFILL", Some(2)),
                    ("FIXED(10,2)", Some(2)),
                    ("FIXED", Some(0)),
                ],
            );
        }

        #[test]
        fn number_is_floating_when_bare_in_oracle_and_teradata() {
            let cases = [("NUMBER", None), ("NUMBER(10)", Some(0)), ("NUMBER(10,2)", Some(2))];
            assert_scales(&OracleDialect {}, &cases);
            assert_scales(&TeradataDialect {}, &cases);
        }

        #[test]
        fn snowflake_number_defaults_to_whole_numbers() {
            assert_scales(
                &SnowflakeDialect {},
                &[("NUMBER", Some(0)), ("NUMBER(10)", Some(0)), ("NUMBER(38,6)", Some(6))],
            );
        }

        #[test]
        fn bigquery_bare_types_keep_nine_and_thirty_eight_digits() {
            assert_scales(
                &BigQueryDialect {},
                &[
                    ("NUMERIC", Some(9)),
                    ("DECIMAL", Some(9)),
                    ("BIGNUMERIC", Some(38)),
                    ("BIGDECIMAL", Some(38)),
                    ("BIGNUMERIC(40)", Some(0)),
                    ("BIGNUMERIC(50,20)", Some(20)),
                ],
            );
        }

        #[test]
        fn duckdb_bare_decimal_keeps_three_digits() {
            assert_scales(&DuckDbDialect {}, &[("DECIMAL", Some(3)), ("NUMERIC", Some(3))]);
        }

        #[test]
        fn clickhouse_sized_decimals_take_the_scale_alone() {
            assert_scales(
                &ClickHouseDialect {},
                &[
                    ("Decimal32(4)", Some(4)),
                    ("Decimal64(6)", Some(6)),
                    ("Decimal128(10)", Some(10)),
                    ("Decimal256(20)", Some(20)),
                    ("Nullable(Decimal(10,2))", Some(2)),
                ],
            );
        }

        #[test]
        fn generic_answers_only_a_written_scale() {
            assert_scales(
                &GenericDialect {},
                &[
                    ("NUMERIC", None),
                    ("DECIMAL", None),
                    ("BIGNUMERIC(40,20)", Some(20)),
                    ("NUMBER", None),
                    ("NUMBER(10,2)", Some(2)),
                    ("NUMBER(10)", Some(0)),
                    ("Decimal64(4)", Some(4)),
                ],
            );
        }

        #[test]
        fn a_decimal_spelling_answers_only_in_the_engines_that_own_it() {
            assert_scales(
                &PostgreSqlDialect {},
                &[
                    ("NUMBER(10,2)", None),
                    ("FIXED(10,2)", None),
                    ("Decimal64(4)", None),
                    ("money_amount", None),
                ],
            );
            assert_scales(&MySqlDialect {}, &[("NUMBER(10,2)", None), ("Decimal64(4)", None)]);
            assert_scales(&OracleDialect {}, &[("FIXED(10,2)", None)]);
        }

        #[test]
        fn a_number_with_modifiers_other_than_precision_and_scale_has_no_scale() {
            assert_scales(
                &OracleDialect {},
                &[("NUMBER(10,2,1)", None), ("NUMBER(p,2)", None), ("NUMBER('10')", None)],
            );
        }

        #[test]
        fn sqlite_stores_decimals_regardless_of_the_declared_scale() {
            assert_scales(
                &SQLiteDialect {},
                &[("NUMERIC(10,2)", None), ("DECIMAL(5,4)", None), ("NUMERIC", None)],
            );
        }
    }

    mod is_unsigned {
        use sqlparser::dialect::{
            ClickHouseDialect, DuckDbDialect, GenericDialect, MySqlDialect, PostgreSqlDialect,
            SQLiteDialect,
        };

        use super::{ColumnLike, DataTypeLike, column_named, parse_with};

        /// Asserts the signedness of a column declared with each type.
        fn assert_unsigned(
            dialect: &'static dyn crate::traits::ParserDialect<crate::structs::ParserDB>,
            cases: &[(&str, Option<bool>)],
        ) {
            let columns: Vec<String> =
                cases.iter().enumerate().map(|(index, (ty, _))| format!("c{index} {ty}")).collect();
            let db = parse_with(dialect, &format!("CREATE TABLE t ({});", columns.join(", ")));
            for (index, (ty, expected)) in cases.iter().enumerate() {
                let column = column_named(&db, &format!("c{index}"));
                assert_eq!(column.data_type(&db).is_unsigned(&db), *expected, "{ty}");
            }
        }

        /// MySQL 8.4 spellings with and without `UNSIGNED`, and the attributes
        /// that imply it.
        const MYSQL: [(&str, Option<bool>); 22] = [
            ("TINYINT", Some(false)),
            ("TINYINT UNSIGNED", Some(true)),
            ("SMALLINT UNSIGNED", Some(true)),
            ("MEDIUMINT UNSIGNED", Some(true)),
            ("INT", Some(false)),
            ("INT UNSIGNED", Some(true)),
            ("INTEGER UNSIGNED", Some(true)),
            ("BIGINT UNSIGNED", Some(true)),
            ("DECIMAL(10,2)", Some(false)),
            ("DECIMAL(10,2) UNSIGNED", Some(true)),
            ("DEC UNSIGNED", Some(true)),
            ("FLOAT UNSIGNED", Some(true)),
            ("REAL UNSIGNED", Some(true)),
            ("DOUBLE", Some(false)),
            ("DOUBLE UNSIGNED", Some(true)),
            ("DOUBLE PRECISION UNSIGNED", Some(true)),
            ("INT ZEROFILL", Some(true)),
            ("DECIMAL(8,2) ZEROFILL", Some(true)),
            ("INT UNSIGNED ZEROFILL", Some(true)),
            ("BOOL", None),
            ("VARCHAR(10)", None),
            ("DATE", None),
        ];

        #[test]
        fn mysql_unsigned_and_zerofill_numerics_are_unsigned() {
            assert_unsigned(&MySqlDialect {}, &MYSQL);
            assert_unsigned(&GenericDialect {}, &MYSQL);
        }

        #[test]
        fn mysql_serial_is_an_unsigned_bigint() {
            assert_unsigned(&MySqlDialect {}, &[("SERIAL", Some(true))]);
            assert_unsigned(&PostgreSqlDialect {}, &[("SERIAL", Some(false))]);
            assert_unsigned(&GenericDialect {}, &[("SERIAL", Some(false))]);
        }

        #[test]
        fn duckdb_unsigned_integer_names_are_unsigned() {
            assert_unsigned(
                &DuckDbDialect {},
                &[
                    ("UTINYINT", Some(true)),
                    ("USMALLINT", Some(true)),
                    ("UBIGINT", Some(true)),
                    ("UHUGEINT", Some(true)),
                    ("TINYINT", Some(false)),
                    ("HUGEINT", Some(false)),
                ],
            );
        }

        #[test]
        fn clickhouse_uint_widths_are_unsigned_through_wrappers() {
            assert_unsigned(
                &ClickHouseDialect {},
                &[
                    ("UInt8", Some(true)),
                    ("UInt16", Some(true)),
                    ("UInt32", Some(true)),
                    ("UInt64", Some(true)),
                    ("UInt128", Some(true)),
                    ("UInt256", Some(true)),
                    ("Nullable(UInt32)", Some(true)),
                    ("LowCardinality(UInt8)", Some(true)),
                    ("Int32", Some(false)),
                    ("Float64", Some(false)),
                    ("String", None),
                ],
            );
        }

        #[test]
        fn postgres_numerics_are_signed_and_arrays_are_not_numeric() {
            assert_unsigned(
                &PostgreSqlDialect {},
                &[
                    ("INT", Some(false)),
                    ("NUMERIC(10,2)", Some(false)),
                    ("DOUBLE PRECISION", Some(false)),
                    ("MONEY", Some(false)),
                    ("INT[]", None),
                    ("TEXT", None),
                ],
            );
        }

        #[test]
        fn sqlite_stores_negative_values_whatever_the_declared_type() {
            assert_unsigned(
                &SQLiteDialect {},
                &[
                    ("INT UNSIGNED", Some(false)),
                    ("DECIMAL(10,2) UNSIGNED", Some(false)),
                    ("INT", Some(false)),
                    ("TEXT", None),
                ],
            );
        }

        #[test]
        fn a_domain_answers_none_and_its_base_type_answers_for_it() {
            let db = parse_with(
                &GenericDialect {},
                "CREATE DOMAIN counter AS INT UNSIGNED; CREATE DOMAIN label AS TEXT; \
                 CREATE TABLE t (hits counter, name label);",
            );
            let hits = column_named(&db, "hits").data_type(&db);
            assert_eq!(hits.is_unsigned(&db), None);
            assert_eq!(hits.base_type(&db).and_then(|base| base.is_unsigned(&db)), Some(true));
            let name = column_named(&db, "name").data_type(&db);
            assert_eq!(name.base_type(&db).and_then(|base| base.is_unsigned(&db)), None);
        }
    }

    /// Asserts what `answer` gives for a column declared with each type
    /// under the dialect `D`.
    fn assert_answers<T>(
        dialect: &'static dyn crate::traits::ParserDialect<crate::structs::ParserDB>,
        cases: &[(&str, T)],
        answer: impl Fn(&DataType, &ParserDB) -> T,
    ) where
        T: PartialEq + core::fmt::Debug,
    {
        let columns: Vec<String> =
            cases.iter().enumerate().map(|(index, (ty, _))| format!("c{index} {ty}")).collect();
        let db = parse_with(dialect, &format!("CREATE TABLE t ({});", columns.join(", ")));
        for (index, (ty, expected)) in cases.iter().enumerate() {
            let column = column_named(&db, &format!("c{index}"));
            assert_eq!(answer(column.data_type(&db), &db), *expected, "{ty}");
        }
    }

    mod float_precision_and_scale {
        use sqlparser::dialect::{GenericDialect, MySqlDialect, PostgreSqlDialect};

        use super::{DataType, DataTypeLike, ParserDB, assert_answers};

        #[test]
        fn mysql_float_and_double_round_to_their_declared_digits() {
            let cases = [
                ("FLOAT(10,2)", (Some(10), Some(2))),
                ("DOUBLE(12,3)", (Some(12), Some(3))),
                ("FLOAT(7,4) UNSIGNED", (Some(7), Some(4))),
                ("DOUBLE(10,2) ZEROFILL", (Some(10), Some(2))),
                ("FLOAT(10)", (None, None)),
                ("FLOAT", (None, None)),
                ("DOUBLE", (None, None)),
                ("REAL", (None, None)),
            ];
            assert_answers(&MySqlDialect {}, &cases, bounds);
            assert_answers(&GenericDialect {}, &cases, bounds);
        }

        #[test]
        fn float_digits_bound_nothing_outside_mysql() {
            assert_answers(
                &PostgreSqlDialect {},
                &[("FLOAT(10,2)", (None, None)), ("FLOAT(10)", (None, None))],
                bounds,
            );
        }

        /// The decimal precision and scale `ty` bounds its values to.
        fn bounds(ty: &DataType, db: &ParserDB) -> (Option<u64>, Option<i64>) {
            (ty.numeric_precision(db), ty.numeric_scale(db))
        }
    }

    mod max_binary_length {
        use sqlparser::dialect::{
            AnsiDialect, BigQueryDialect, ClickHouseDialect, DatabricksDialect, DuckDbDialect,
            GenericDialect, HiveDialect, MsSqlDialect, MySqlDialect, OracleDialect,
            PostgreSqlDialect, RedshiftSqlDialect, SQLiteDialect, SnowflakeDialect,
            SparkSqlDialect, TeradataDialect,
        };

        use super::{DataType, DataTypeLike, assert_answers};

        fn assert_lengths(
            dialect: &'static dyn crate::traits::ParserDialect<crate::structs::ParserDB>,
            cases: &[(&str, Option<u64>)],
        ) {
            assert_answers(dialect, cases, DataType::max_binary_length);
        }

        #[test]
        fn mysql_bounds_binary_strings_by_their_declared_or_storage_length() {
            assert_lengths(
                &MySqlDialect {},
                &[
                    ("VARBINARY(8)", Some(8)),
                    ("BINARY(4)", Some(4)),
                    ("BINARY", Some(1)),
                    ("TINYBLOB", Some(255)),
                    ("BLOB", Some(65_535)),
                    ("MEDIUMBLOB", Some(16_777_215)),
                    ("LONGBLOB", Some(4_294_967_295)),
                    ("VARCHAR(8)", None),
                    ("INT", None),
                ],
            );
        }

        #[test]
        fn mysql_blob_length_picks_the_smallest_blob_type_holding_it() {
            assert_lengths(
                &MySqlDialect {},
                &[
                    ("BLOB(10)", Some(255)),
                    ("BLOB(255)", Some(255)),
                    ("BLOB(256)", Some(65_535)),
                    ("BLOB(65536)", Some(16_777_215)),
                    ("BLOB(16777216)", Some(4_294_967_295)),
                ],
            );
        }

        #[test]
        fn sql_server_tells_max_from_the_one_byte_default() {
            assert_lengths(
                &MsSqlDialect {},
                &[
                    ("VARBINARY(16)", Some(16)),
                    ("VARBINARY", Some(1)),
                    ("VARBINARY(MAX)", None),
                    ("BINARY(4)", Some(4)),
                    ("BINARY", Some(1)),
                ],
            );
        }

        #[test]
        fn redshift_varbyte_defaults_to_64000_bytes() {
            assert_lengths(
                &RedshiftSqlDialect {},
                &[
                    ("VARBINARY(10)", Some(10)),
                    ("VARBINARY", Some(64_000)),
                    ("VARBYTE(12)", Some(12)),
                    ("VARBYTE", Some(64_000)),
                ],
            );
        }

        #[test]
        fn snowflake_bare_binary_holds_eight_mebibytes() {
            assert_lengths(
                &SnowflakeDialect {},
                &[
                    ("BINARY(10)", Some(10)),
                    ("VARBINARY(12)", Some(12)),
                    ("BINARY", Some(8_388_608)),
                    ("VARBINARY", Some(8_388_608)),
                ],
            );
        }

        #[test]
        fn written_lengths_bound_where_no_default_is_modeled() {
            assert_lengths(&BigQueryDialect {}, &[("BYTES(10)", Some(10)), ("BYTES", None)]);
            let standard = [
                ("VARBINARY(8)", Some(8)),
                ("BINARY(4)", Some(4)),
                ("BINARY", Some(1)),
                ("BLOB(5)", Some(5)),
                ("BLOB", None),
                ("VARBINARY", None),
            ];
            assert_lengths(&AnsiDialect {}, &standard);
            assert_lengths(&GenericDialect {}, &standard);
            assert_lengths(
                &GenericDialect {},
                &[("BYTES(10)", Some(10)), ("FixedString(8)", Some(8)), ("VARBINARY(MAX)", None)],
            );
            assert_lengths(&TeradataDialect {}, &[("BLOB(5)", Some(5)), ("BLOB", None)]);
        }

        #[test]
        fn clickhouse_fixed_string_holds_its_width_through_wrappers() {
            assert_lengths(
                &ClickHouseDialect {},
                &[
                    ("FixedString(8)", Some(8)),
                    ("LowCardinality(FixedString(16))", Some(16)),
                    ("Nullable(FixedString(4))", Some(4)),
                    ("String", None),
                ],
            );
        }

        #[test]
        fn engines_storing_any_length_bound_nothing() {
            assert_lengths(&PostgreSqlDialect {}, &[("BYTEA", None)]);
            assert_lengths(&DuckDbDialect {}, &[("BLOB", None), ("VARBINARY(8)", None)]);
            assert_lengths(&SQLiteDialect {}, &[("BLOB(10)", None), ("VARBINARY(8)", None)]);
            assert_lengths(&HiveDialect {}, &[("BINARY", None)]);
            assert_lengths(&SparkSqlDialect {}, &[("BINARY", None)]);
            assert_lengths(&DatabricksDialect {}, &[("BINARY", None)]);
            assert_lengths(&OracleDialect {}, &[("BLOB", None)]);
        }
    }

    mod max_bit_length {
        use sqlparser::dialect::{
            AnsiDialect, DuckDbDialect, GenericDialect, MsSqlDialect, MySqlDialect,
            PostgreSqlDialect,
        };

        use super::{DataType, DataTypeLike, assert_answers};

        fn assert_lengths(
            dialect: &'static dyn crate::traits::ParserDialect<crate::structs::ParserDB>,
            cases: &[(&str, Option<u64>)],
        ) {
            assert_answers(dialect, cases, DataType::max_bit_length);
        }

        #[test]
        fn bit_strings_hold_their_declared_bits() {
            let cases = [
                ("BIT(3)", Some(3)),
                ("BIT", Some(1)),
                ("BIT VARYING(8)", Some(8)),
                ("VARBIT(16)", Some(16)),
                ("VARBIT", None),
                ("BIT VARYING", None),
                ("INT", None),
            ];
            assert_lengths(&PostgreSqlDialect {}, &cases);
            assert_lengths(&AnsiDialect {}, &cases);
            assert_lengths(&GenericDialect {}, &cases);
        }

        #[test]
        fn mysql_bit_fields_hold_their_declared_bits() {
            assert_lengths(&MySqlDialect {}, &[("BIT(3)", Some(3)), ("BIT", Some(1))]);
        }

        #[test]
        fn a_bit_that_is_no_bit_string_holds_no_length() {
            assert_lengths(&MsSqlDialect {}, &[("BIT", None)]);
            assert_lengths(&DuckDbDialect {}, &[("BIT", None)]);
        }
    }

    mod character_length_unit {
        use sqlparser::dialect::{
            AnsiDialect, BigQueryDialect, ClickHouseDialect, DatabricksDialect, DuckDbDialect,
            GenericDialect, HiveDialect, MsSqlDialect, MySqlDialect, OracleDialect,
            PostgreSqlDialect, RedshiftSqlDialect, SQLiteDialect, SnowflakeDialect,
            SparkSqlDialect, TeradataDialect,
        };

        use super::{DataType, DataTypeLike, assert_answers};
        use crate::traits::CharacterLengthUnit::{self, Characters, Octets, Utf16CodeUnits};

        fn assert_units(
            dialect: &'static dyn crate::traits::ParserDialect<crate::structs::ParserDB>,
            cases: &[(&str, Option<CharacterLengthUnit>)],
        ) {
            assert_answers(dialect, cases, DataType::character_length_unit);
        }

        #[test]
        fn character_engines_count_characters_unless_octets_are_written() {
            let cases = [
                ("VARCHAR(10)", Some(Characters)),
                ("CHAR", Some(Characters)),
                ("VARCHAR(10 OCTETS)", Some(Octets)),
                ("TEXT", None),
                ("INT", None),
            ];
            assert_units(&PostgreSqlDialect {}, &cases);
            assert_units(&MySqlDialect {}, &cases);
            assert_units(&AnsiDialect {}, &cases);
            assert_units(&SnowflakeDialect {}, &cases);
            assert_units(&BigQueryDialect {}, &cases);
            assert_units(&HiveDialect {}, &cases);
            assert_units(&SparkSqlDialect {}, &cases);
            assert_units(&DatabricksDialect {}, &cases);
            assert_units(&TeradataDialect {}, &cases);
            assert_units(&PostgreSqlDialect {}, &[("VARCHAR", None)]);
            assert_units(&AnsiDialect {}, &[("CLOB(10)", Some(Characters))]);
        }

        #[test]
        fn sql_server_counts_bytes_and_national_byte_pairs() {
            assert_units(
                &MsSqlDialect {},
                &[
                    ("VARCHAR(10)", Some(Octets)),
                    ("CHAR(4)", Some(Octets)),
                    ("VARCHAR", Some(Octets)),
                    ("NVARCHAR(10)", Some(Utf16CodeUnits)),
                    ("NCHAR", Some(Utf16CodeUnits)),
                    ("VARCHAR(MAX)", None),
                    ("NVARCHAR(MAX)", None),
                ],
            );
        }

        #[test]
        fn redshift_and_oracle_count_bytes() {
            assert_units(
                &RedshiftSqlDialect {},
                &[
                    ("VARCHAR(10)", Some(Octets)),
                    ("VARCHAR", Some(Octets)),
                    ("NCHAR(4)", Some(Octets)),
                ],
            );
            assert_units(
                &OracleDialect {},
                &[
                    ("VARCHAR(10)", Some(Octets)),
                    ("CHAR(4)", Some(Octets)),
                    ("NCHAR(4)", Some(Characters)),
                    ("NATIONAL CHARACTER VARYING(5)", Some(Characters)),
                ],
            );
        }

        #[test]
        fn generic_answers_only_a_written_unit() {
            assert_units(
                &GenericDialect {},
                &[
                    ("CHARACTER(8)", None),
                    ("CHARACTER(8 CHARACTERS)", Some(Characters)),
                    ("CHARACTER(8 OCTETS)", Some(Octets)),
                ],
            );
        }

        #[test]
        fn engines_storing_any_length_count_no_unit() {
            let cases = [("VARCHAR(10 OCTETS)", None), ("VARCHAR(10)", None)];
            assert_units(&ClickHouseDialect {}, &cases);
            assert_units(&DuckDbDialect {}, &cases);
            assert_units(&SQLiteDialect {}, &cases);
        }
    }

    mod time_zone {
        use sqlparser::dialect::{ClickHouseDialect, GenericDialect, PostgreSqlDialect};

        use super::{DataType, DataTypeLike, ParserDB, assert_answers};

        /// The zone `ty` names, owned so it outlives the parsed schema.
        fn zone(ty: &DataType, db: &ParserDB) -> Option<String> {
            ty.time_zone(db).map(String::from)
        }

        fn assert_zones(
            dialect: &'static dyn crate::traits::ParserDialect<crate::structs::ParserDB>,
            cases: &[(&str, Option<&str>)],
        ) {
            let owned: Vec<_> =
                cases.iter().map(|(ty, zone)| (*ty, zone.map(String::from))).collect();
            assert_answers(dialect, &owned, zone);
        }

        #[test]
        fn datetime64_keeps_its_named_zone_apart_from_its_precision() {
            let cases = [
                ("DateTime64(3, 'UTC')", Some("UTC")),
                ("DateTime64(6, 'Europe/Rome')", Some("Europe/Rome")),
                ("DateTime64(3)", None),
                ("Nullable(DateTime64(3, 'Asia/Tokyo'))", Some("Asia/Tokyo")),
                ("DateTime", None),
            ];
            assert_zones(&ClickHouseDialect {}, &cases);
            assert_zones(&GenericDialect {}, &cases);
        }

        #[test]
        fn a_zone_aware_type_names_no_zone() {
            assert_zones(
                &PostgreSqlDialect {},
                &[("TIMESTAMPTZ", None), ("TIMESTAMP(3) WITH TIME ZONE", None)],
            );
        }
    }

    mod identity_and_serial {
        use sqlparser::dialect::{
            GenericDialect, MsSqlDialect, MySqlDialect, PostgreSqlDialect, SnowflakeDialect,
        };

        use super::{Arc, ColumnLike, TableLike, column_named, parse_with};
        use crate::{
            prelude::ParserDB,
            structs::{IdentifierCase, TargetName},
            traits::{DatabaseLike, IdentityGeneration},
        };

        fn identities<const N: usize>(
            dialect: &'static dyn crate::traits::ParserDialect<crate::structs::ParserDB>,
            sql: &str,
            names: [&str; N],
        ) -> [Option<IdentityGeneration>; N] {
            let db = parse_with(dialect, sql);
            names.map(|name| column_named(&db, name).identity_generation(&db))
        }

        fn serials<const N: usize>(
            dialect: &'static dyn crate::traits::ParserDialect<crate::structs::ParserDB>,
            columns: &str,
            names: [&str; N],
        ) -> [bool; N] {
            let db = parse_with(dialect, &format!("CREATE TABLE t ({columns});"));
            names.map(|name| column_named(&db, name).is_serial(&db))
        }

        #[test]
        fn identity_reads_the_written_mode() {
            assert_eq!(
                identities(
                    &PostgreSqlDialect {},
                    "CREATE TABLE t (
                         always INT GENERATED ALWAYS AS IDENTITY,
                         by_default BIGINT GENERATED BY DEFAULT AS IDENTITY (START WITH 10),
                         computed INT GENERATED ALWAYS AS (1) STORED,
                         sequenced SERIAL,
                         plain INT
                     );",
                    ["always", "by_default", "computed", "sequenced", "plain"],
                ),
                [
                    Some(IdentityGeneration::Always),
                    Some(IdentityGeneration::ByDefault),
                    None,
                    None,
                    None
                ]
            );
        }

        #[test]
        fn identity_added_by_alter_table_is_read() {
            assert_eq!(
                identities(
                    &PostgreSqlDialect {},
                    "CREATE TABLE t (always INT NOT NULL, by_default INT NOT NULL);
                     ALTER TABLE t ALTER COLUMN always ADD GENERATED ALWAYS AS IDENTITY;
                     ALTER TABLE t ALTER COLUMN by_default ADD GENERATED BY DEFAULT AS IDENTITY;",
                    ["always", "by_default"],
                ),
                [Some(IdentityGeneration::Always), Some(IdentityGeneration::ByDefault)]
            );
        }

        /// SQL Server refuses an explicit value unless `IDENTITY_INSERT` is
        /// on, while Snowflake takes one whenever it is given.
        #[test]
        fn identity_without_written_mode_follows_the_dialect() {
            assert_eq!(
                identities(&MsSqlDialect {}, "CREATE TABLE t (id INT IDENTITY(1, 1));", ["id"]),
                [Some(IdentityGeneration::Always)]
            );
            assert_eq!(
                identities(
                    &SnowflakeDialect {},
                    "CREATE TABLE t (id INT IDENTITY(1, 1), counter INT AUTOINCREMENT);",
                    ["id", "counter"],
                ),
                [Some(IdentityGeneration::ByDefault); 2]
            );
        }

        #[test]
        fn serial_reads_every_pseudo_type_in_any_case() {
            let columns = "a smallserial, b serial, c bigserial, d SERIAL2, e Serial4, \
                           f SERIAL8, g \"serial\", h INT, i INT GENERATED ALWAYS AS IDENTITY";
            let names = ["a", "b", "c", "d", "e", "f", "g", "h", "i"];
            let expected = [true, true, true, true, true, true, true, false, false];
            assert_eq!(serials(&PostgreSqlDialect {}, columns, names), expected);
            assert_eq!(serials(&GenericDialect {}, columns, names), expected);
        }

        /// PostgreSQL folds only unquoted names, so a quoted name names the
        /// pseudo-type only when written in lower case, and a qualified name
        /// never does.
        #[test]
        fn serial_follows_postgres_name_folding() {
            assert_eq!(
                serials(
                    &PostgreSqlDialect {},
                    "upper \"SERIAL\", qualified pg_catalog.serial",
                    ["upper", "qualified"],
                ),
                [false, false]
            );
        }

        #[test]
        fn serial_reads_the_mysql_shorthand() {
            assert_eq!(serials(&MySqlDialect {}, "id SERIAL, n INT", ["id", "n"]), [true, false]);
        }

        /// The database supplies the value of a serial and of an identity, and
        /// of nothing else, a computed column being derived from its row.
        #[test]
        fn generated_covers_serials_and_identities() {
            let db = parse_with(
                &PostgreSqlDialect {},
                "CREATE TABLE t (
                     lower_serial serial,
                     upper_serial BIGSERIAL,
                     always INT GENERATED ALWAYS AS IDENTITY,
                     by_default INT GENERATED BY DEFAULT AS IDENTITY,
                     computed INT GENERATED ALWAYS AS (1) STORED,
                     plain INT
                 );",
            );
            let generated =
                ["lower_serial", "upper_serial", "always", "by_default", "computed", "plain"]
                    .map(|name| column_named(&db, name).is_generated(&db));
            assert_eq!(generated, [true, true, true, true, false, false]);
        }

        #[test]
        fn identity_primary_key_is_surrogate() {
            let db: ParserDB = parse_with(
                &PostgreSqlDialect {},
                "CREATE TABLE t (id INT GENERATED ALWAYS AS IDENTITY PRIMARY KEY, name TEXT);",
            );
            let table = db
                .table_by_target(TargetName::new("t", false), IdentifierCase::AsWritten)
                .expect("unambiguous lookup")
                .expect("table t exists");
            assert!(table.has_surrogate_primary_key(&db).expect("in database"));
            assert!(column_named(&db, "id").is_surrogate_key(&db).expect("in database"));
        }

        #[test]
        fn readers_forward_through_reference_and_arc() {
            let db = parse_with(
                &PostgreSqlDialect {},
                "CREATE TABLE t (id INT GENERATED BY DEFAULT AS IDENTITY, seq serial);",
            );
            let id = column_named(&db, "id");
            let seq = column_named(&db, "seq");
            assert_eq!(
                <&_ as ColumnLike>::identity_generation(&id, &db),
                Some(IdentityGeneration::ByDefault)
            );
            assert_eq!(
                Arc::new(id.clone()).identity_generation(&db),
                Some(IdentityGeneration::ByDefault)
            );
            assert!(<&_ as ColumnLike>::is_serial(&seq, &db));
            assert!(Arc::new(seq.clone()).is_serial(&db));
        }
    }

    mod generation_storage {
        use sqlparser::{
            ast::GeneratedExpressionMode::{self, Stored, Virtual},
            dialect::{
                DuckDbDialect, GenericDialect, MySqlDialect, PostgreSqlDialect, SQLiteDialect,
            },
        };

        use super::{Arc, ColumnLike, column_named, parse_with};

        fn storages<const N: usize>(
            dialect: &'static dyn crate::traits::ParserDialect<crate::structs::ParserDB>,
            sql: &str,
            names: [&str; N],
        ) -> [Option<GeneratedExpressionMode>; N] {
            let db = parse_with(dialect, sql);
            names.map(|name| column_named(&db, name).generation_storage(&db))
        }

        /// Matches `pragma_table_xinfo`, `hidden = 2` virtual and `hidden = 3`
        /// stored.
        #[test]
        fn sqlite_reads_written_and_omitted_modes_in_every_table_shape() {
            let names = [
                "base",
                "short_default",
                "long_default",
                "short_virtual",
                "long_virtual",
                "short_stored",
                "long_stored",
            ];
            for suffix in ["", " WITHOUT ROWID", " STRICT", " STRICT, WITHOUT ROWID"] {
                assert_eq!(
                    storages(
                        &SQLiteDialect {},
                        &format!(
                            "CREATE TABLE t (
                                 base INTEGER PRIMARY KEY,
                                 short_default INT AS (base + 1),
                                 long_default INT GENERATED ALWAYS AS (base + 1),
                                 short_virtual INT AS (base + 1) VIRTUAL,
                                 long_virtual INT GENERATED ALWAYS AS (base + 1) VIRTUAL,
                                 short_stored INT AS (base + 1) STORED,
                                 long_stored INT GENERATED ALWAYS AS (base + 1) STORED
                             ){suffix};"
                        ),
                        names,
                    ),
                    [
                        None,
                        Some(Virtual),
                        Some(Virtual),
                        Some(Virtual),
                        Some(Virtual),
                        Some(Stored),
                        Some(Stored)
                    ],
                    "suffix {suffix:?}"
                );
            }
        }

        /// A schema cannot tell the empty table SQLite needs for a stored
        /// addition.
        #[test]
        fn sqlite_reads_columns_added_by_alter_table() {
            assert_eq!(
                storages(&SQLiteDialect {},
                    "CREATE TABLE t (base INT);
                     ALTER TABLE t ADD COLUMN short_default INT AS (base + 1);
                     ALTER TABLE t ADD COLUMN long_default INT GENERATED ALWAYS AS (base + 1);
                     ALTER TABLE t ADD COLUMN short_virtual INT AS (base + 1) VIRTUAL;
                     ALTER TABLE t ADD COLUMN long_virtual INT GENERATED ALWAYS AS (base + 1) VIRTUAL;
                     ALTER TABLE t ADD COLUMN short_stored INT AS (base + 1) STORED;
                     ALTER TABLE t ADD COLUMN long_stored INT GENERATED ALWAYS AS (base + 1) STORED;",
                    [
                        "short_default",
                        "long_default",
                        "short_virtual",
                        "long_virtual",
                        "short_stored",
                        "long_stored"
                    ],
                ),
                [
                    Some(Virtual),
                    Some(Virtual),
                    Some(Virtual),
                    Some(Virtual),
                    Some(Stored),
                    Some(Stored)
                ]
            );
        }

        #[test]
        fn mysql_and_generic_default_to_virtual() {
            let sql = "CREATE TABLE t (
                           base INT,
                           omitted INT AS (base + 1),
                           stored INT GENERATED ALWAYS AS (base + 1) STORED
                       );";
            let names = ["base", "omitted", "stored"];
            let expected = [None, Some(Virtual), Some(Stored)];
            assert_eq!(storages(&MySqlDialect {}, sql, names), expected);
            assert_eq!(storages(&GenericDialect {}, sql, names), expected);
        }

        #[test]
        fn postgres_reads_stored_and_nothing_for_identity_or_serial() {
            assert_eq!(
                storages(
                    &PostgreSqlDialect {},
                    "CREATE TABLE t (
                         sequenced serial,
                         identity INT GENERATED ALWAYS AS IDENTITY,
                         computed INT GENERATED ALWAYS AS (1) STORED,
                         plain INT
                     );",
                    ["sequenced", "identity", "computed", "plain"],
                ),
                [None, None, Some(Stored), None]
            );
        }

        #[test]
        fn undefined_dialect_answers_only_a_written_mode() {
            let db = parse_with(
                &DuckDbDialect {},
                "CREATE TABLE t (
                     base INT,
                     omitted INT GENERATED ALWAYS AS (base + 1),
                     written INT GENERATED ALWAYS AS (base + 1) VIRTUAL
                 );",
            );
            let omitted = column_named(&db, "omitted");
            assert!(omitted.generation_expression().is_some());
            assert_eq!(omitted.generation_storage(&db), None);
            assert_eq!(column_named(&db, "written").generation_storage(&db), Some(Virtual));
        }

        #[test]
        fn reader_forwards_through_reference_and_arc() {
            let db = parse_with(
                &SQLiteDialect {},
                "CREATE TABLE t (base INT, cached INT AS (base + 1) STORED);",
            );
            let cached = column_named(&db, "cached");
            assert_eq!(<&_ as ColumnLike>::generation_storage(&cached, &db), Some(Stored));
            assert_eq!(Arc::new(cached.clone()).generation_storage(&db), Some(Stored));
        }
    }

    fn column_named<'db>(db: &'db ParserDB, name: &str) -> &'db <ParserDB as DatabaseLike>::Column {
        let table = db
            .table_by_target(TargetName::new("t", false), IdentifierCase::AsWritten)
            .expect("unambiguous lookup")
            .expect("table t exists");
        table
            .column(name, db, IdentifierCase::AsWritten)
            .expect("column lookup")
            .expect("column exists")
    }

    #[test]
    fn collation_reads_database_default() {
        let db = parse_with(&PostgreSqlDialect {}, "CREATE TABLE t (name TEXT);");
        let column = column_named(&db, "name");
        assert_eq!(
            column.collation(&db).expect("collation metadata"),
            ColumnCollation::DatabaseDefault
        );
    }

    #[test]
    fn collation_reads_explicit_name() {
        let db = parse_with(&PostgreSqlDialect {}, "CREATE TABLE t (name TEXT COLLATE \"C\");");
        let column = column_named(&db, "name");
        let ColumnCollation::Named(collation) = column.collation(&db).expect("collation metadata")
        else {
            panic!("expected a named collation");
        };
        assert_eq!(collation.name().name(), "C");
        assert!(collation.name().name_is_quoted());
        assert_eq!(collation.name().schema(), None);
        assert_eq!(collation.postgres_deterministic(), Some(true));
        assert_eq!(collation.mysql_padding(), None);
    }

    /// SQLite compares a column under the last `COLLATE` written on it.
    #[test]
    fn collation_sqlite_takes_the_last_collate() {
        let db =
            parse_with(&SQLiteDialect {}, "CREATE TABLE t (a TEXT COLLATE NOCASE COLLATE RTRIM);");
        let column = column_named(&db, "a");
        let collation = column.collation(&db).expect("collation metadata");
        assert!(
            matches!(&collation, ColumnCollation::Named(named) if named.name().name() == "RTRIM"),
            "{collation:?}"
        );
    }

    #[test]
    fn collation_generic_keeps_explicit_name_without_postgres_metadata() {
        let db = parse_with(&GenericDialect {}, "CREATE TABLE t (name TEXT COLLATE \"C\");");
        let column = column_named(&db, "name");
        let ColumnCollation::Named(collation) = column.collation(&db).expect("collation metadata")
        else {
            panic!("expected a named collation");
        };
        assert_eq!(collation.name().name(), "C");
        assert_eq!(collation.postgres_deterministic(), None);
    }

    #[test]
    fn collation_generic_create_collation_skips_postgres_validation() {
        let db = parse_with(
            &GenericDialect {},
            "
            CREATE COLLATION app.ci FROM missing_ci;
            CREATE COLLATION ci FROM missing_ci;
            CREATE COLLATION ci FROM missing_ci;
            CREATE TABLE t (name TEXT COLLATE ci);
            ",
        );
        let column = column_named(&db, "name");
        let ColumnCollation::Named(collation) = column.collation(&db).expect("collation metadata")
        else {
            panic!("expected a named collation");
        };
        assert_eq!(collation.name().name(), "ci");
        assert_eq!(collation.postgres_deterministic(), None);
    }

    #[test]
    fn collation_uses_supplied_postgres_catalog() {
        let catalog = PostgresCatalog::empty()
            .with_collation(
                PostgresCatalogCollation::new("en_US.utf8", true).with_deterministic(false),
            )
            .with_collatable_type(PostgresCatalogType::new("text", false));
        let db = ParseOptions::default()
            .with_postgres_catalog(catalog)
            .parse(&PostgreSqlDialect {}, "CREATE TABLE t (name TEXT COLLATE \"en_US.utf8\");")
            .expect("parse");
        let column = column_named(&db, "name");
        let ColumnCollation::Named(collation) = column.collation(&db).expect("collation metadata")
        else {
            panic!("expected a named collation");
        };
        assert_eq!(collation.postgres_deterministic(), Some(false));
    }

    #[test]
    fn collation_postgres_rejects_noncollatable_builtin_type() {
        let result =
            ParserDB::parse(&PostgreSqlDialect {}, "CREATE TABLE t (id integer COLLATE \"C\");");
        assert!(matches!(result, Err(Error::NonCollatableColumnType { .. })));
    }

    #[test]
    fn collation_postgres_rejects_repeated_column_clause() {
        let result = ParserDB::parse(
            &PostgreSqlDialect {},
            "CREATE TABLE t (name TEXT COLLATE \"C\" COLLATE \"POSIX\");",
        );
        assert!(matches!(result, Err(Error::RepeatedColumnCollation { .. })));
    }

    #[test]
    fn collation_postgres_accepts_collatable_builtin_types() {
        for ty in [
            "TEXT",
            "VARCHAR(12)",
            "CHAR(3)",
            "TEXT[]",
            "NATIONAL CHARACTER(3)",
            "NCHAR(3)",
            "NCHAR VARYING",
            "NATIONAL CHAR",
            "NATIONAL CHARACTER VARYING(12)",
            "NATIONAL CHAR VARYING",
        ] {
            let sql = format!("CREATE TABLE t (name {ty} COLLATE \"C\");");
            let db = parse_with(&PostgreSqlDialect {}, &sql);
            let column = column_named(&db, "name");
            let ColumnCollation::Named(collation) =
                column.collation(&db).expect("collation metadata")
            else {
                panic!("expected a named collation");
            };
            assert_eq!(collation.postgres_deterministic(), Some(true), "{ty}");
        }
    }

    #[test]
    fn collation_postgres_rejects_custom_type_without_catalog_fact() {
        let catalog =
            PostgresCatalog::empty().with_collation(PostgresCatalogCollation::new("ci", false));
        let result = ParseOptions::default()
            .with_postgres_catalog(catalog)
            .parse(&PostgreSqlDialect {}, "CREATE TABLE t (name citext COLLATE ci);");
        assert!(matches!(result, Err(Error::ColumnTypeCollatabilityNotInCatalog { .. })));
    }

    #[test]
    fn collation_catalog_default_includes_new_postgres_18_builtins() {
        for name in ["pg_c_utf8", "pg_unicode_fast"] {
            let sql = format!("CREATE TABLE t (name TEXT COLLATE {name});");
            let db = parse_with(&PostgreSqlDialect {}, &sql);
            let column = column_named(&db, "name");
            let ColumnCollation::Named(collation) =
                column.collation(&db).expect("collation metadata")
            else {
                panic!("expected a named collation");
            };
            assert_eq!(collation.postgres_deterministic(), Some(true), "{name}");
        }
    }

    #[test]
    fn collation_supplied_catalog_replaces_default() {
        let result = ParseOptions::default()
            .with_postgres_catalog(PostgresCatalog::empty())
            .parse(&PostgreSqlDialect {}, "CREATE TABLE t (name TEXT COLLATE \"C\");");
        assert!(matches!(result, Err(Error::CollationNotFound { .. })));
    }

    #[test]
    fn collation_catalog_records_custom_collatable_type() {
        let catalog = PostgresCatalog::empty()
            .with_collation(PostgresCatalogCollation::new("ci", false))
            .with_collatable_type(PostgresCatalogType::new("citext", false));
        let db = ParseOptions::default()
            .with_postgres_catalog(catalog)
            .parse(&PostgreSqlDialect {}, "CREATE TABLE t (name citext COLLATE ci);")
            .expect("parse");
        let column = column_named(&db, "name");
        let ColumnCollation::Named(collation) = column.collation(&db).expect("collation metadata")
        else {
            panic!("expected a named collation");
        };
        assert_eq!(collation.postgres_deterministic(), Some(true));
    }

    #[test]
    fn collation_supplied_fact_replaces_built_in_of_same_identity() {
        let catalog = PostgresCatalog::postgres_18()
            .with_collation(PostgresCatalogCollation::new("C", true).with_deterministic(false));
        let built_ins = PostgresCatalog::postgres_18().collations().count();
        assert_eq!(catalog.collations().count(), built_ins);
        let is_c = |collation: &&PostgresCatalogCollation| {
            collation.schema() == "pg_catalog" && collation.name() == "C"
        };
        assert_eq!(catalog.collations().filter(is_c).count(), 1);
        let newest = catalog.collations().next_back().expect("the catalog holds collations");
        assert!(is_c(&newest) && !newest.deterministic(), "the replacement is the newest fact");

        let db = ParseOptions::default()
            .with_postgres_catalog(catalog)
            .parse(&PostgreSqlDialect {}, "CREATE TABLE t (name TEXT COLLATE \"C\");")
            .expect("parse");
        let column = column_named(&db, "name");
        let ColumnCollation::Named(collation) = column.collation(&db).expect("collation metadata")
        else {
            panic!("expected a named collation");
        };
        assert_eq!(collation.postgres_deterministic(), Some(false));
    }

    #[test]
    fn collation_supplied_type_replaces_built_in_of_same_identity() {
        let catalog = PostgresCatalog::postgres_18()
            .with_collatable_type(PostgresCatalogType::new("text", false));
        let built_ins = PostgresCatalog::postgres_18().collatable_types().count();
        assert_eq!(catalog.collatable_types().count(), built_ins);
        let newest = catalog.collatable_types().last().expect("the catalog holds types");
        assert_eq!((newest.schema(), newest.name()), ("pg_catalog", "text"));
    }

    #[test]
    fn collation_catalog_extends_built_ins_with_schema_qualified_type() {
        let catalog = PostgresCatalog::postgres_18().with_collatable_type(
            PostgresCatalogType::new("citext", false).with_schema("app", false),
        );
        let sql = "CREATE SCHEMA app; CREATE TABLE t (name app.citext COLLATE \"C\");";
        let db = ParseOptions::default()
            .with_postgres_catalog(catalog)
            .parse(&PostgreSqlDialect {}, sql)
            .expect("parse");
        let column = column_named(&db, "name");
        let ColumnCollation::Named(collation) = column.collation(&db).expect("collation metadata")
        else {
            panic!("expected a named collation");
        };
        assert_eq!(collation.postgres_deterministic(), Some(true));
        assert!(matches!(
            ParserDB::parse(&PostgreSqlDialect {}, sql),
            Err(Error::ColumnTypeCollatabilityNotInCatalog { .. })
        ));
    }

    #[test]
    fn collation_catalog_reaches_parsed_statement_constructors() {
        let catalog = PostgresCatalog::empty()
            .with_collation(
                PostgresCatalogCollation::new("fr_FR.utf8", true).with_deterministic(false),
            )
            .with_collatable_type(PostgresCatalogType::new("text", false));
        let statements = sqlparser::parser::Parser::parse_sql(
            &PostgreSqlDialect {},
            "CREATE TABLE t (name TEXT COLLATE \"fr_FR.utf8\");",
        )
        .expect("parse statements");
        let db = ParserDB::from_statements_with_dialect(
            &PostgreSqlDialect {},
            statements,
            String::from("unknown_catalog"),
        )
        .expect_err("plain constructor lacks the supplied catalog");
        assert!(matches!(db, Error::CollationNotFound { .. }));

        let statements = sqlparser::parser::Parser::parse_sql(
            &PostgreSqlDialect {},
            "CREATE TABLE t (name TEXT COLLATE \"fr_FR.utf8\");",
        )
        .expect("parse statements");
        let db = ParseOptions::default()
            .with_postgres_catalog(catalog.clone())
            .from_statements_with_dialect(
                &PostgreSqlDialect {},
                statements,
                String::from("unknown_catalog"),
            )
            .expect("catalog reaches statements");
        let column = column_named(&db, "name");
        let ColumnCollation::Named(collation) = column.collation(&db).expect("collation metadata")
        else {
            panic!("expected a named collation");
        };
        assert_eq!(collation.postgres_deterministic(), Some(false));

        let mut path = std::env::temp_dir();
        path.push(format!("sql_traits_catalog_{}.sql", std::process::id()));
        std::fs::write(&path, "CREATE TABLE t (name TEXT COLLATE \"fr_FR.utf8\");")
            .expect("write sql");
        let db = ParseOptions::default()
            .with_postgres_catalog(catalog)
            .from_path(&PostgreSqlDialect {}, &path)
            .expect("catalog reaches path");
        std::fs::remove_file(&path).expect("remove sql");
        let column = column_named(&db, "name");
        let ColumnCollation::Named(collation) = column.collation(&db).expect("collation metadata")
        else {
            panic!("expected a named collation");
        };
        assert_eq!(collation.postgres_deterministic(), Some(false));
    }

    #[test]
    fn collation_builtin_name_ignores_public_shadow() {
        let db = parse_with(
            &PostgreSqlDialect {},
            r#"
            CREATE COLLATION public."C" (
                provider = icu,
                locale = 'und-u-ks-level2',
                deterministic = false
            );
            CREATE TABLE t (name TEXT COLLATE "C");
            "#,
        );
        let column = column_named(&db, "name");
        let ColumnCollation::Named(collation) = column.collation(&db).expect("collation metadata")
        else {
            panic!("expected a named collation");
        };
        assert_eq!(collation.postgres_deterministic(), Some(true));
    }

    #[test]
    fn collation_resolution_respects_explicit_pg_catalog_position() {
        let db = parse_with(
            &PostgreSqlDialect {},
            r#"
            CREATE SCHEMA app;
            CREATE COLLATION app."C" (
                provider = icu,
                locale = 'und-u-ks-level2',
                deterministic = false
            );
            SET search_path = app, pg_catalog;
            CREATE COLLATION child_ci FROM "C";
            CREATE TABLE t (name TEXT COLLATE "C", child_name TEXT COLLATE child_ci);
            "#,
        );
        let table = db
            .table_by_target(
                TargetName::new("t", false).with_schema("app", false),
                IdentifierCase::AsWritten,
            )
            .expect("unambiguous lookup")
            .expect("table app.t exists");
        let column = table
            .column("name", &db, IdentifierCase::AsWritten)
            .expect("column lookup")
            .expect("column exists");
        let ColumnCollation::Named(collation) = column.collation(&db).expect("collation metadata")
        else {
            panic!("expected a named collation");
        };
        assert_eq!(collation.postgres_deterministic(), Some(false));
        let column = table
            .column("child_name", &db, IdentifierCase::AsWritten)
            .expect("column lookup")
            .expect("column exists");
        let ColumnCollation::Named(collation) = column.collation(&db).expect("collation metadata")
        else {
            panic!("expected a named collation");
        };
        assert_eq!(collation.postgres_deterministic(), Some(false));
    }

    #[test]
    fn collation_reads_postgres_determinism_from_created_collation() {
        let db = parse_with(
            &PostgreSqlDialect {},
            "
            CREATE SCHEMA app;
            CREATE COLLATION app.ci (
                provider = icu,
                locale = 'und-u-ks-level2',
                deterministic = false
            );
            CREATE TABLE t (name TEXT COLLATE app.ci);
            ",
        );
        let column = column_named(&db, "name");
        let ColumnCollation::Named(collation) = column.collation(&db).expect("collation metadata")
        else {
            panic!("expected a named collation");
        };
        assert_eq!(collation.name().name(), "ci");
        assert_eq!(collation.name().schema(), Some("app"));
        assert_eq!(collation.postgres_deterministic(), Some(false));
        assert_eq!(collation.mysql_padding(), None);
    }

    #[test]
    fn collation_reads_created_pg_catalog_collation_metadata() {
        let db = parse_with(
            &PostgreSqlDialect {},
            "
            CREATE COLLATION pg_catalog.custom_ci (
                provider = icu,
                locale = 'und-u-ks-level2',
                deterministic = false
            );
            CREATE TABLE t (name TEXT COLLATE pg_catalog.custom_ci);
            ",
        );
        let column = column_named(&db, "name");
        let ColumnCollation::Named(collation) = column.collation(&db).expect("collation metadata")
        else {
            panic!("expected a named collation");
        };
        assert_eq!(collation.postgres_deterministic(), Some(false));
    }

    #[test]
    fn collation_metadata_survives_table_rebuild() {
        let db = parse_with(
            &PostgreSqlDialect {},
            "
            CREATE COLLATION ci (
                provider = icu,
                locale = 'und-u-ks-level2',
                deterministic = false
            );
            CREATE TABLE t (name TEXT COLLATE ci);
            ALTER TABLE t ADD COLUMN id INT;
            ",
        );
        let column = column_named(&db, "name");
        let ColumnCollation::Named(collation) = column.collation(&db).expect("collation metadata")
        else {
            panic!("expected a named collation");
        };
        assert_eq!(collation.postgres_deterministic(), Some(false));
    }

    #[test]
    fn collation_metadata_keeps_original_resolution_after_path_change() {
        let db = parse_with(
            &PostgreSqlDialect {},
            "
            CREATE COLLATION ci (
                provider = icu,
                locale = 'und-u-ks-level2',
                deterministic = false
            );
            CREATE SCHEMA app;
            CREATE COLLATION app.ci (
                provider = icu,
                locale = 'und-u-ks-level2',
                deterministic = true
            );
            CREATE TABLE t (name TEXT COLLATE ci);
            SET search_path = app, public;
            ALTER TABLE public.t ADD COLUMN id INT;
            ",
        );
        let column = column_named(&db, "name");
        let ColumnCollation::Named(collation) = column.collation(&db).expect("collation metadata")
        else {
            panic!("expected a named collation");
        };
        assert_eq!(collation.postgres_deterministic(), Some(false));
    }

    #[test]
    fn collation_metadata_survives_create_time_inheritance() {
        let db = parse_with(
            &PostgreSqlDialect {},
            "
            CREATE COLLATION ci (
                provider = icu,
                locale = 'und-u-ks-level2',
                deterministic = false
            );
            CREATE TABLE p (name TEXT COLLATE ci);
            CREATE SCHEMA app;
            CREATE COLLATION app.ci (
                provider = icu,
                locale = 'und-u-ks-level2',
                deterministic = true
            );
            SET search_path = app, public;
            CREATE TABLE public.t () INHERITS (public.p);
            ",
        );
        let column = column_named(&db, "name");
        let ColumnCollation::Named(collation) = column.collation(&db).expect("collation metadata")
        else {
            panic!("expected a named collation");
        };
        assert_eq!(collation.postgres_deterministic(), Some(false));
    }

    #[test]
    fn collation_metadata_rejects_inherited_conflict() {
        let result = ParserDB::parse(
            &PostgreSqlDialect {},
            "
            CREATE COLLATION ci (
                provider = icu,
                locale = 'und-u-ks-level2',
                deterministic = false
            );
            CREATE SCHEMA app;
            CREATE COLLATION app.ci (
                provider = icu,
                locale = 'und-u-ks-level2',
                deterministic = true
            );
            CREATE TABLE p (name TEXT COLLATE ci);
            SET search_path = app, public;
            CREATE TABLE public.t (name TEXT COLLATE ci) INHERITS (public.p);
            ",
        );
        assert!(matches!(result, Err(Error::InheritedColumnCollationConflict { .. })));
    }

    #[test]
    fn collation_metadata_rejects_default_inherited_conflict() {
        let result = ParserDB::parse(
            &PostgreSqlDialect {},
            "
            CREATE COLLATION ci (
                provider = icu,
                locale = 'und-u-ks-level2',
                deterministic = false
            );
            CREATE TABLE p (name TEXT);
            CREATE TABLE t (name TEXT COLLATE ci) INHERITS (p);
            ",
        );
        assert!(matches!(result, Err(Error::InheritedColumnCollationConflict { .. })));
    }

    #[test]
    fn collation_metadata_rejects_catalog_default_named_conflict() {
        let result = ParserDB::parse(
            &PostgreSqlDialect {},
            r#"
            CREATE COLLATION ci_false (
                provider = icu,
                locale = 'und-u-ks-level2',
                deterministic = false
            );
            CREATE TABLE p (name TEXT COLLATE "default");
            CREATE TABLE t (name TEXT COLLATE ci_false) INHERITS (p);
            "#,
        );
        assert!(matches!(result, Err(Error::InheritedColumnCollationConflict { .. })));
    }

    #[test]
    fn collation_metadata_accepts_catalog_default_alias() {
        let db = parse_with(
            &PostgreSqlDialect {},
            r#"
            CREATE TABLE p (name TEXT);
            CREATE TABLE t (name TEXT COLLATE "default") INHERITS (p);
            "#,
        );
        let column = column_named(&db, "name");
        let ColumnCollation::Named(collation) = column.collation(&db).expect("collation metadata")
        else {
            panic!("expected a named collation");
        };
        assert_eq!(collation.postgres_deterministic(), Some(true));
    }

    #[test]
    fn collation_metadata_rejects_catalog_ucs_basic_default_conflict() {
        let result = ParserDB::parse(
            &PostgreSqlDialect {},
            "
            CREATE TABLE p (name TEXT);
            CREATE TABLE t (name TEXT COLLATE ucs_basic) INHERITS (p);
            ",
        );
        assert!(matches!(result, Err(Error::InheritedColumnCollationConflict { .. })));
    }

    #[test]
    fn collation_metadata_rejects_catalog_unicode_default_conflict() {
        let result = ParserDB::parse(
            &PostgreSqlDialect {},
            "
            CREATE TABLE p (name TEXT);
            CREATE TABLE t (name TEXT COLLATE unicode) INHERITS (p);
            ",
        );
        assert!(matches!(result, Err(Error::InheritedColumnCollationConflict { .. })));
    }

    #[test]
    fn collation_metadata_rejects_alter_add_inherited_conflict() {
        let result = ParserDB::parse(
            &PostgreSqlDialect {},
            "
            CREATE COLLATION ci_false (
                provider = icu,
                locale = 'und-u-ks-level2',
                deterministic = false
            );
            CREATE COLLATION ci_true (
                provider = icu,
                locale = 'und-u-ks-level2',
                deterministic = true
            );
            CREATE TABLE p (id INT);
            CREATE TABLE t (name TEXT COLLATE ci_true) INHERITS (p);
            ALTER TABLE p ADD COLUMN name TEXT COLLATE ci_false;
            ",
        );
        assert!(matches!(result, Err(Error::InheritedColumnCollationConflict { .. })));
    }

    #[test]
    fn collation_metadata_rejects_alter_add_default_inherited_conflict() {
        let result = ParserDB::parse(
            &PostgreSqlDialect {},
            "
            CREATE COLLATION ci_false (
                provider = icu,
                locale = 'und-u-ks-level2',
                deterministic = false
            );
            CREATE TABLE p (id INT);
            CREATE TABLE t (name TEXT COLLATE ci_false) INHERITS (p);
            ALTER TABLE p ADD COLUMN name TEXT;
            ",
        );
        assert!(matches!(result, Err(Error::InheritedColumnCollationConflict { .. })));
    }

    #[test]
    fn collation_metadata_rejects_multi_parent_conflict() {
        let result = ParserDB::parse(
            &PostgreSqlDialect {},
            "
            CREATE COLLATION ci (
                provider = icu,
                locale = 'und-u-ks-level2',
                deterministic = false
            );
            CREATE SCHEMA app;
            CREATE COLLATION app.ci (
                provider = icu,
                locale = 'und-u-ks-level2',
                deterministic = true
            );
            CREATE TABLE p1 (name TEXT COLLATE ci);
            SET search_path = app, public;
            CREATE TABLE p2 (name TEXT COLLATE ci);
            CREATE TABLE public.t () INHERITS (public.p1, p2);
            ",
        );
        assert!(matches!(result, Err(Error::InheritedColumnCollationConflict { .. })));
    }

    #[test]
    fn collation_metadata_rejects_builtin_inherited_conflict() {
        let result = ParserDB::parse(
            &PostgreSqlDialect {},
            r#"
            CREATE TABLE p (name TEXT COLLATE "C");
            CREATE TABLE t (name TEXT COLLATE "POSIX") INHERITS (p);
            "#,
        );
        assert!(matches!(result, Err(Error::InheritedColumnCollationConflict { .. })));
    }

    #[test]
    fn collation_metadata_rejects_c_utf8_builtin_inherited_conflict() {
        let result = ParserDB::parse(
            &PostgreSqlDialect {},
            r#"
            CREATE TABLE p (name TEXT COLLATE "C.utf8");
            CREATE TABLE t (name TEXT COLLATE "POSIX") INHERITS (p);
            "#,
        );
        assert!(matches!(result, Err(Error::InheritedColumnCollationConflict { .. })));
    }

    #[test]
    fn collation_metadata_rejects_icu_builtin_inherited_conflict() {
        let result = ParserDB::parse(
            &PostgreSqlDialect {},
            r#"
            CREATE TABLE p (name TEXT COLLATE "af-x-icu");
            CREATE TABLE t (name TEXT COLLATE "POSIX") INHERITS (p);
            "#,
        );
        assert!(matches!(result, Err(Error::InheritedColumnCollationConflict { .. })));
    }

    #[test]
    fn collation_metadata_rejects_en_icu_builtin_inherited_conflict() {
        let result = ParserDB::parse(
            &PostgreSqlDialect {},
            r#"
            CREATE TABLE p (name TEXT COLLATE "en-x-icu");
            CREATE TABLE t (name TEXT COLLATE "POSIX") INHERITS (p);
            "#,
        );
        assert!(matches!(result, Err(Error::InheritedColumnCollationConflict { .. })));
    }

    #[test]
    fn collation_metadata_attaches_to_altered_column() {
        let db = parse_with(
            &PostgreSqlDialect {},
            "
            CREATE COLLATION ci (
                provider = icu,
                locale = 'und-u-ks-level2',
                deterministic = false
            );
            CREATE TABLE t (id INT);
            ALTER TABLE t ADD COLUMN name TEXT COLLATE ci;
            ",
        );
        let column = column_named(&db, "name");
        let ColumnCollation::Named(collation) = column.collation(&db).expect("collation metadata")
        else {
            panic!("expected a named collation");
        };
        assert_eq!(collation.postgres_deterministic(), Some(false));
    }

    #[test]
    fn collation_metadata_survives_column_rename() {
        let db = parse_with(
            &PostgreSqlDialect {},
            "
            CREATE COLLATION ci (
                provider = icu,
                locale = 'und-u-ks-level2',
                deterministic = false
            );
            CREATE TABLE t (name TEXT COLLATE ci);
            ALTER TABLE t RENAME COLUMN name TO label;
            ",
        );
        let column = column_named(&db, "label");
        let ColumnCollation::Named(collation) = column.collation(&db).expect("collation metadata")
        else {
            panic!("expected a named collation");
        };
        assert_eq!(collation.postgres_deterministic(), Some(false));
    }

    #[test]
    fn collation_metadata_resolves_unqualified_name_on_search_path() {
        let db = parse_with(
            &PostgreSqlDialect {},
            "
            CREATE SCHEMA app;
            CREATE COLLATION app.ci (
                provider = icu,
                locale = 'und-u-ks-level2',
                deterministic = false
            );
            SET search_path = app;
            CREATE TABLE t (name TEXT COLLATE ci);
            ",
        );
        let table = db
            .table_by_target(
                TargetName::new("t", false).with_schema("app", false),
                IdentifierCase::AsWritten,
            )
            .expect("unambiguous lookup")
            .expect("table app.t exists");
        let column = table
            .column("name", &db, IdentifierCase::AsWritten)
            .expect("column lookup")
            .expect("column exists");
        let ColumnCollation::Named(collation) = column.collation(&db).expect("collation metadata")
        else {
            panic!("expected a named collation");
        };
        assert_eq!(collation.name().name(), "ci");
        assert_eq!(collation.name().schema(), Some("app"));
        assert_eq!(collation.postgres_deterministic(), Some(false));
    }

    #[test]
    fn collation_from_copies_source_metadata() {
        let db = parse_with(
            &PostgreSqlDialect {},
            "
            CREATE COLLATION base_ci (
                provider = icu,
                locale = 'und-u-ks-level2',
                deterministic = false
            );
            CREATE COLLATION child_ci FROM base_ci;
            CREATE TABLE t (name TEXT COLLATE child_ci);
            ",
        );
        let column = column_named(&db, "name");
        let ColumnCollation::Named(collation) = column.collation(&db).expect("collation metadata")
        else {
            panic!("expected a named collation");
        };
        assert_eq!(collation.postgres_deterministic(), Some(false));
    }

    #[test]
    fn collation_from_created_pg_catalog_collation() {
        let db = parse_with(
            &PostgreSqlDialect {},
            "
            CREATE COLLATION pg_catalog.custom_ci (
                provider = icu,
                locale = 'und-u-ks-level2',
                deterministic = false
            );
            CREATE COLLATION child_ci FROM pg_catalog.custom_ci;
            CREATE TABLE t (name TEXT COLLATE child_ci);
            ",
        );
        let column = column_named(&db, "name");
        let ColumnCollation::Named(collation) = column.collation(&db).expect("collation metadata")
        else {
            panic!("expected a named collation");
        };
        assert_eq!(collation.postgres_deterministic(), Some(false));
    }

    #[test]
    fn collation_resolves_created_pg_catalog_collation_through_implicit_path() {
        let db = parse_with(
            &PostgreSqlDialect {},
            "
            SET search_path = public;
            CREATE COLLATION pg_catalog.custom_ci (
                provider = icu,
                locale = 'und-u-ks-level2',
                deterministic = false
            );
            CREATE TABLE t (name TEXT COLLATE custom_ci);
            ",
        );
        let column = column_named(&db, "name");
        let ColumnCollation::Named(collation) = column.collation(&db).expect("collation metadata")
        else {
            panic!("expected a named collation");
        };
        assert_eq!(collation.postgres_deterministic(), Some(false));
    }

    #[test]
    fn collation_from_resolves_created_pg_catalog_source_through_implicit_path() {
        let db = parse_with(
            &PostgreSqlDialect {},
            "
            SET search_path = public;
            CREATE COLLATION pg_catalog.custom_ci (
                provider = icu,
                locale = 'und-u-ks-level2',
                deterministic = false
            );
            CREATE COLLATION child_ci FROM custom_ci;
            CREATE TABLE t (name TEXT COLLATE child_ci);
            ",
        );
        let column = column_named(&db, "name");
        let ColumnCollation::Named(collation) = column.collation(&db).expect("collation metadata")
        else {
            panic!("expected a named collation");
        };
        assert_eq!(collation.postgres_deterministic(), Some(false));
    }

    #[test]
    fn collation_from_builtin_ignores_public_shadow() {
        let db = parse_with(
            &PostgreSqlDialect {},
            r#"
            CREATE COLLATION public."C" (
                provider = icu,
                locale = 'und-u-ks-level2',
                deterministic = false
            );
            CREATE COLLATION child_ci FROM "C";
            CREATE TABLE t (name TEXT COLLATE child_ci);
            "#,
        );
        let column = column_named(&db, "name");
        let ColumnCollation::Named(collation) = column.collation(&db).expect("collation metadata")
        else {
            panic!("expected a named collation");
        };
        assert_eq!(collation.postgres_deterministic(), Some(true));
    }

    #[test]
    fn collation_from_rejects_catalog_default() {
        let result = ParserDB::parse(
            &PostgreSqlDialect {},
            r#"
            CREATE COLLATION child_ci FROM "default";
            CREATE TABLE t (name TEXT COLLATE child_ci);
            "#,
        );
        assert!(result.is_err());
    }

    #[test]
    fn collation_from_rejects_missing_source() {
        let result = ParserDB::parse(
            &PostgreSqlDialect {},
            "
            CREATE COLLATION child_ci FROM missing_ci;
            CREATE TABLE t (name TEXT COLLATE child_ci);
            ",
        );
        assert!(matches!(result, Err(Error::CollationNotFound { .. })));
    }

    #[test]
    fn collation_from_uses_explicit_path_default_shadow() {
        let db = parse_with(
            &PostgreSqlDialect {},
            r#"
            CREATE COLLATION public."default" (
                provider = icu,
                locale = 'und-u-ks-level2',
                deterministic = false
            );
            SET search_path = public, pg_catalog;
            CREATE COLLATION child_ci FROM "default";
            CREATE TABLE t (name TEXT COLLATE child_ci);
            "#,
        );
        let column = column_named(&db, "name");
        let ColumnCollation::Named(collation) = column.collation(&db).expect("collation metadata")
        else {
            panic!("expected a named collation");
        };
        assert_eq!(collation.postgres_deterministic(), Some(false));
    }

    #[test]
    fn collation_create_defaults_deterministic_true() {
        let db = parse_with(
            &PostgreSqlDialect {},
            "
            CREATE COLLATION ci (
                provider = icu,
                locale = 'und-u-ks-level2'
            );
            CREATE TABLE t (name TEXT COLLATE ci);
            ",
        );
        let column = column_named(&db, "name");
        let ColumnCollation::Named(collation) = column.collation(&db).expect("collation metadata")
        else {
            panic!("expected a named collation");
        };
        assert_eq!(collation.postgres_deterministic(), Some(true));
    }

    #[test]
    fn collation_create_accepts_quoted_deterministic_key() {
        let db = parse_with(
            &PostgreSqlDialect {},
            r#"
            CREATE COLLATION ci (
                provider = icu,
                locale = 'und-u-ks-level2',
                "deterministic" = false
            );
            CREATE TABLE t (name TEXT COLLATE ci);
            "#,
        );
        let column = column_named(&db, "name");
        let ColumnCollation::Named(collation) = column.collation(&db).expect("collation metadata")
        else {
            panic!("expected a named collation");
        };
        assert_eq!(collation.postgres_deterministic(), Some(false));
    }

    #[test]
    fn collation_create_rejects_invalid_boolean_option() {
        let result = ParserDB::parse(
            &PostgreSqlDialect {},
            "
            CREATE COLLATION ci (
                provider = icu,
                locale = 'und-u-ks-level2',
                deterministic = maybe
            );
            ",
        );
        assert!(matches!(result, Err(Error::InvalidCollationOption { .. })));
    }

    #[test]
    fn collation_create_rejects_repeated_option_keys() {
        let result = ParserDB::parse(
            &PostgreSqlDialect {},
            "
            CREATE COLLATION ci (
                provider = icu,
                locale = 'und-u-ks-level2',
                deterministic = true,
                DETERMINISTIC = false
            );
            ",
        );
        assert!(matches!(result, Err(Error::RepeatedCollationOption { .. })));
    }

    #[test]
    fn collation_create_rejects_namespaced_option_keys() {
        let result = ParserDB::parse(
            &PostgreSqlDialect {},
            "
            CREATE COLLATION ci (
                x.provider = icu,
                locale = 'und-u-ks-level2'
            );
            ",
        );
        assert!(
            matches!(&result, Err(Error::InvalidCollationOption { option_name, .. }) if &**option_name == "x.provider"),
            "{result:?}"
        );
    }

    #[test]
    fn collation_create_rejects_invalid_provider() {
        let result = ParserDB::parse(
            &PostgreSqlDialect {},
            "
            CREATE COLLATION ci (
                provider = invalid,
                locale = 'und-u-ks-level2',
                deterministic = false
            );
            ",
        );
        assert!(matches!(result, Err(Error::InvalidCollationOption { .. })));
    }

    /// PostgreSQL reads the provider as a string and compares it ignoring
    /// case, so every spelling of that string names the same provider.
    #[test]
    fn collation_create_accepts_every_provider_spelling() {
        for provider in [
            "icu",
            "'icu'",
            "\"icu\"",
            "'ICU'",
            "\"LIBC\"",
            "E'builtin'",
            "$$icu$$",
            "U&'icu'",
            "Libc",
        ] {
            let result = ParserDB::parse(
                &PostgreSqlDialect {},
                &format!("CREATE COLLATION c (provider = {provider}, locale = 'und');"),
            );
            assert!(result.is_ok(), "provider = {provider}: {result:?}");
        }
    }

    #[test]
    fn collation_create_rejects_unknown_provider_string() {
        for provider in ["'xyz'", "'icu '", "''", "1"] {
            let result = ParserDB::parse(
                &PostgreSqlDialect {},
                &format!("CREATE COLLATION c (provider = {provider}, locale = 'und');"),
            );
            assert!(
                matches!(&result, Err(Error::InvalidCollationOption { option_name, .. }) if &**option_name == "provider"),
                "provider = {provider}: {result:?}"
            );
        }
    }

    #[test]
    fn collation_create_if_not_exists_validates_before_skip() {
        let result = ParserDB::parse(
            &PostgreSqlDialect {},
            "
            CREATE COLLATION ci (
                provider = icu,
                locale = 'und-u-ks-level2',
                deterministic = false
            );
            CREATE COLLATION IF NOT EXISTS ci (
                provider = invalid,
                locale = 'und-u-ks-level2',
                deterministic = false
            );
            ",
        );
        assert!(matches!(result, Err(Error::InvalidCollationOption { .. })));
    }

    #[test]
    fn collation_rejects_duplicate_created_name() {
        let result = ParserDB::parse(
            &PostgreSqlDialect {},
            "
            CREATE COLLATION ci (
                provider = icu,
                locale = 'und-u-ks-level2',
                deterministic = false
            );
            CREATE COLLATION public.ci (
                provider = icu,
                locale = 'und-u-ks-level2',
                deterministic = true
            );
            ",
        );
        assert!(matches!(result, Err(Error::CollationAlreadyExists { .. })));
    }

    #[test]
    fn collation_rejects_pg_catalog_builtin_collision() {
        let result = ParserDB::parse(
            &PostgreSqlDialect {},
            "
            CREATE COLLATION pg_catalog.ucs_basic (
                provider = icu,
                locale = 'und-u-ks-level2',
                deterministic = false
            );
            ",
        );
        assert!(matches!(result, Err(Error::CollationAlreadyExists { .. })));
    }

    #[test]
    fn collation_create_if_not_exists_keeps_original_metadata() {
        let db = parse_with(
            &PostgreSqlDialect {},
            "
            CREATE COLLATION ci (
                provider = icu,
                locale = 'und-u-ks-level2',
                deterministic = false
            );
            CREATE COLLATION IF NOT EXISTS ci (
                provider = icu,
                locale = 'und-u-ks-level2',
                deterministic = true
            );
            CREATE TABLE t (name TEXT COLLATE ci);
            ",
        );
        let column = column_named(&db, "name");
        let ColumnCollation::Named(collation) = column.collation(&db).expect("collation metadata")
        else {
            panic!("expected a named collation");
        };
        assert_eq!(collation.postgres_deterministic(), Some(false));
    }

    #[test]
    fn collation_duplicate_from_rejects_missing_source_before_duplicate() {
        let result = ParserDB::parse(
            &PostgreSqlDialect {},
            "
            CREATE COLLATION ci (
                provider = icu,
                locale = 'und-u-ks-level2',
                deterministic = false
            );
            CREATE COLLATION ci FROM missing_ci;
            ",
        );
        assert!(matches!(result, Err(Error::CollationNotFound { .. })));
    }

    #[test]
    fn collation_if_not_exists_from_rejects_missing_source() {
        let result = ParserDB::parse(
            &PostgreSqlDialect {},
            "
            CREATE COLLATION ci (
                provider = icu,
                locale = 'und-u-ks-level2',
                deterministic = false
            );
            CREATE COLLATION IF NOT EXISTS ci FROM missing_ci;
            ",
        );
        assert!(matches!(result, Err(Error::CollationNotFound { .. })));
    }

    #[test]
    fn collation_rejects_missing_created_schema() {
        let result = ParserDB::parse(
            &PostgreSqlDialect {},
            "
            CREATE COLLATION app.ci (
                provider = icu,
                locale = 'und-u-ks-level2',
                deterministic = false
            );
            ",
        );
        assert!(matches!(result, Err(Error::SchemaNotFoundForCollation { .. })));
    }

    #[test]
    fn collation_rejects_missing_column_collation() {
        let result = ParserDB::parse(
            &PostgreSqlDialect {},
            "
            CREATE TABLE t (name TEXT COLLATE missing_ci);
            ",
        );
        assert!(matches!(result, Err(Error::CollationNotFound { .. })));
    }

    /// The official PostgreSQL 18 image creates these libc collations at
    /// `initdb`, and their names need quoting.
    #[test]
    fn collation_resolves_initdb_libc_locales() {
        let db = parse_with(
            &PostgreSqlDialect {},
            r#"CREATE TABLE t (a TEXT COLLATE "en_US", b TEXT COLLATE pg_catalog."en_US.utf8");"#,
        );
        for name in ["a", "b"] {
            assert!(matches!(
                column_named(&db, name).collation(&db),
                Ok(ColumnCollation::Named(_))
            ));
        }
        let result =
            ParserDB::parse(&PostgreSqlDialect {}, "CREATE TABLE t (a TEXT COLLATE en_US);");
        assert!(matches!(result, Err(Error::CollationNotFound { .. })), "{result:?}");
    }

    #[test]
    fn collation_create_skips_missing_search_path_schema() {
        let db = parse_with(
            &PostgreSqlDialect {},
            "
            CREATE SCHEMA app;
            SET search_path = missing, app;
            CREATE COLLATION ci (
                provider = icu,
                locale = 'und-u-ks-level2',
                deterministic = false
            );
            CREATE TABLE app.t (name TEXT COLLATE app.ci);
            ",
        );
        let table = db
            .table_by_target(
                TargetName::new("t", false).with_schema("app", false),
                IdentifierCase::AsWritten,
            )
            .expect("unambiguous lookup")
            .expect("table app.t exists");
        let column = table
            .column("name", &db, IdentifierCase::AsWritten)
            .expect("column lookup")
            .expect("column exists");
        let ColumnCollation::Named(collation) = column.collation(&db).expect("collation metadata")
        else {
            panic!("expected a named collation");
        };
        assert_eq!(collation.postgres_deterministic(), Some(false));
    }

    #[test]
    fn collation_create_rejects_path_without_creatable_schema() {
        let result = ParserDB::parse(
            &PostgreSqlDialect {},
            "
            SET search_path = missing;
            CREATE COLLATION ci (
                provider = icu,
                locale = 'und-u-ks-level2',
                deterministic = false
            );
            ",
        );
        assert!(matches!(result, Err(Error::NoSchemaSelectedForCollation { .. })));
    }

    #[test]
    fn collation_rejects_stale_column_node() {
        let db = parse_with(
            &PostgreSqlDialect {},
            "
            CREATE TABLE t (name TEXT COLLATE \"C\");
            ",
        );
        let stale = column_named(&db, "name").clone();
        let renamed = parse_with(
            &PostgreSqlDialect {},
            "
            CREATE TABLE t (renamed TEXT COLLATE \"C\");
            ",
        );
        assert!(stale.collation(&renamed).is_err());
    }

    #[test]
    fn collation_forwards_through_reference_and_arc() {
        let db = parse_with(&PostgreSqlDialect {}, "CREATE TABLE t (name TEXT COLLATE \"C\");");
        let column = column_named(&db, "name");
        let reference = &column;
        let arc = Arc::new(column.clone());
        assert!(matches!(
            reference.collation(&db).expect("collation metadata"),
            ColumnCollation::Named(_)
        ));
        assert!(matches!(
            arc.collation(&db).expect("collation metadata"),
            ColumnCollation::Named(_)
        ));
    }

    #[test]
    fn foreign_options_forward_through_reference_and_arc() {
        let db = parse_with(
            &PostgreSqlDialect {},
            "CREATE FOREIGN TABLE t (name TEXT OPTIONS (column_name 'remote')) SERVER s;",
        );
        let column = db
            .foreign_table_by_target(TargetName::new("t", false), IdentifierCase::AsWritten)
            .expect("unambiguous lookup")
            .expect("foreign table t exists")
            .column("name", &db, IdentifierCase::AsWritten)
            .expect("column lookup")
            .expect("column exists");
        let expected = [(super::Cow::Borrowed("column_name"), "remote")];
        assert_eq!((&column).foreign_options().collect::<Vec<_>>(), expected);
        assert_eq!(Arc::new(column.clone()).foreign_options().collect::<Vec<_>>(), expected);
    }

    #[test]
    fn collation_reads_unknown_for_character_set() {
        let db = parse_with(&MySqlDialect {}, "CREATE TABLE t (name TEXT CHARACTER SET utf8mb4);");
        let column = column_named(&db, "name");
        assert_eq!(column.collation(&db).expect("collation metadata"), ColumnCollation::Unknown);
    }

    #[test]
    fn collation_reads_mysql_explicit_name_with_unknown_metadata() {
        let db = parse_with(&MySqlDialect {}, "CREATE TABLE t (name TEXT COLLATE utf8mb4_bin);");
        let column = column_named(&db, "name");
        let ColumnCollation::Named(collation) = column.collation(&db).expect("collation metadata")
        else {
            panic!("expected a named collation");
        };
        assert_eq!(collation.name().name(), "utf8mb4_bin");
        assert_eq!(collation.postgres_deterministic(), None);
        assert_eq!(collation.mysql_padding(), None);
    }

    #[test]
    fn collation_schema_rename_updates_created_collation_resolution() {
        let db = parse_with(
            &PostgreSqlDialect {},
            "
            CREATE SCHEMA app;
            CREATE COLLATION app.ci (
                provider = icu,
                locale = 'und-u-ks-level2',
                deterministic = false
            );
            ALTER SCHEMA app RENAME TO renamed;
            CREATE TABLE t (name TEXT COLLATE renamed.ci);
            ",
        );
        let column = column_named(&db, "name");
        let ColumnCollation::Named(collation) = column.collation(&db).expect("collation metadata")
        else {
            panic!("expected a named collation");
        };
        assert_eq!(collation.postgres_deterministic(), Some(false));
    }

    #[test]
    fn collation_schema_rename_updates_configured_collation_resolution() {
        let catalog = PostgresCatalog::empty()
            .with_collation(
                PostgresCatalogCollation::new("ci", false)
                    .with_schema("app", false)
                    .with_deterministic(false),
            )
            .with_collatable_type(PostgresCatalogType::new("text", false));
        let db = ParseOptions::default()
            .with_postgres_catalog(catalog)
            .parse(
                &PostgreSqlDialect {},
                "
                CREATE SCHEMA app;
                ALTER SCHEMA app RENAME TO renamed;
                CREATE TABLE t (name TEXT COLLATE renamed.ci);
                ",
            )
            .expect("parse");
        let column = column_named(&db, "name");
        let ColumnCollation::Named(collation) = column.collation(&db).expect("collation metadata")
        else {
            panic!("expected a named collation");
        };
        assert_eq!(collation.postgres_deterministic(), Some(false));
    }

    #[test]
    fn collation_schema_rename_uses_current_search_path() {
        let db = parse_with(
            &PostgreSqlDialect {},
            "
            CREATE SCHEMA app;
            CREATE COLLATION app.ci (
                provider = icu,
                locale = 'und-u-ks-level2',
                deterministic = false
            );
            ALTER SCHEMA app RENAME TO renamed;
            SET search_path = renamed;
            CREATE TABLE t (name TEXT COLLATE ci);
            ",
        );
        let table = db
            .table_by_target(
                TargetName::new("t", false).with_schema("renamed", false),
                IdentifierCase::AsWritten,
            )
            .expect("unambiguous lookup")
            .expect("table exists");
        let column = table
            .column("name", &db, IdentifierCase::AsWritten)
            .expect("column lookup")
            .expect("column exists");
        let ColumnCollation::Named(collation) = column.collation(&db).expect("collation metadata")
        else {
            panic!("expected a named collation");
        };
        assert_eq!(collation.postgres_deterministic(), Some(false));
    }

    #[test]
    fn collation_schema_rename_removes_old_created_collation_resolution() {
        let result = ParserDB::parse(
            &PostgreSqlDialect {},
            "
            CREATE SCHEMA app;
            CREATE COLLATION app.ci (
                provider = icu,
                locale = 'und-u-ks-level2',
                deterministic = false
            );
            ALTER SCHEMA app RENAME TO renamed;
            CREATE TABLE t (name TEXT COLLATE app.ci);
            ",
        );
        assert!(
            matches!(result, Err(Error::SchemaNotFound { schema_name }) if schema_name == "app")
        );
    }

    #[test]
    fn collation_schema_rename_keeps_existing_metadata_across_rebuilds() {
        let db = parse_with(
            &PostgreSqlDialect {},
            "
            CREATE SCHEMA app;
            CREATE COLLATION app.ci (
                provider = icu,
                locale = 'und-u-ks-level2',
                deterministic = false
            );
            CREATE TABLE t (name TEXT COLLATE app.ci);
            ALTER SCHEMA app RENAME TO renamed;
            ALTER TABLE t RENAME COLUMN name TO title;
            ",
        );
        let column = column_named(&db, "title");
        let ColumnCollation::Named(collation) = column.collation(&db).expect("collation metadata")
        else {
            panic!("expected a named collation");
        };
        assert_eq!(collation.postgres_deterministic(), Some(false));
    }
}
