//! Submodule providing a trait for describing PostgreSQL domains.

use alloc::borrow::Cow;
use core::fmt::Debug;

use sqlparser::ast::Expr;
use sqlparser_expr_eval::Volatility;

use crate::{
    errors::{LookupError, ObjectKind},
    structs::{Assumption, ExpressionTruth, IdentifierCase, WrittenCall},
    traits::{DatabaseLike, Metadata},
    utils::identifier_resolution::stored_identifier,
};

/// A trait for types that can be treated as PostgreSQL domains, the types
/// `CREATE DOMAIN` defines over another type.
///
/// A domain is a type of its own that compares, sorts and indexes as the
/// type it is defined over, its base type, while its constraints narrow the
/// values it holds.
/// [`DataTypeLike::base_type`](crate::traits::DataTypeLike::base_type)
/// follows a column's type through its domains to that base type.
///
/// See the [PostgreSQL documentation](https://www.postgresql.org/docs/current/sql-createdomain.html).
pub trait DomainLike: Clone + Debug + Metadata + Send + Sync {
    /// The database type the domain belongs to.
    type DB: DatabaseLike;

    /// Returns the domain's documentation.
    ///
    /// The `--` block above `CREATE DOMAIN` documents the domain, and `COMMENT
    /// ON DOMAIN` or `COMMENT ON TYPE` replaces it. Empty text or `IS NULL`
    /// removes it, while a rename keeps it.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when the database does not
    /// hold this domain.
    ///
    /// # Example
    ///
    /// ```rust
    /// # fn main() -> Result<(), sql_traits::errors::Error> {
    /// use sql_traits::prelude::*;
    /// use sqlparser::dialect::PostgreSqlDialect;
    /// let database = ParserDB::parse(
    ///     &PostgreSqlDialect {},
    ///     "-- Positive\nCREATE DOMAIN positive AS int CHECK (VALUE > 0);",
    /// )?;
    /// let domain = database.domains().next().expect("the domain is recorded");
    /// assert_eq!(domain.domain_doc(&database)?, Some("Positive"));
    /// # Ok(())
    /// # }
    /// ```
    fn domain_doc<'db>(&self, database: &'db Self::DB) -> Result<Option<&'db str>, LookupError>;

    /// Returns the named checks of the domain in declaration order.
    ///
    /// Each check has its written name or the name PostgreSQL generates, and
    /// its own `COMMENT ON CONSTRAINT ... ON DOMAIN` documentation. Empty text
    /// or `IS NULL` removes that documentation, while a domain rename keeps the
    /// constraint's name and documentation.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when the database does not
    /// hold this domain.
    ///
    /// # Example
    ///
    /// ```rust
    /// # fn main() -> Result<(), sql_traits::errors::Error> {
    /// use sql_traits::prelude::*;
    /// use sqlparser::dialect::PostgreSqlDialect;
    /// let database = ParserDB::parse(
    ///     &PostgreSqlDialect {},
    ///     "CREATE DOMAIN positive AS int CHECK (VALUE > 0);
    ///      COMMENT ON CONSTRAINT positive_check ON DOMAIN positive IS 'Positive values';",
    /// )?;
    /// let domain = database.domains().next().expect("the domain is recorded");
    /// let constraint = domain.constraints(&database)?.next().expect("the check is recorded");
    /// assert_eq!(constraint.name(), "positive_check");
    /// assert_eq!(constraint.expression().to_string(), "VALUE > 0");
    /// assert_eq!(constraint.constraint_doc(&database)?, Some("Positive values"));
    /// # Ok(())
    /// # }
    /// ```
    fn constraints<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<
        impl Iterator<Item = impl crate::traits::DomainConstraintLike<DB = Self::DB>> + 'db,
        LookupError,
    >;

    /// Returns stored occurrence bindings, or `None` when unavailable.
    ///
    /// # Errors
    ///
    /// Returns errors resolving stored catalog selections.
    fn expression_bindings<'db>(
        &'db self,
        _database: &'db Self::DB,
    ) -> Result<Option<crate::structs::ExpressionBindings<'db, Self::DB>>, LookupError> {
        Ok(None)
    }

    /// Returns the name of the domain.
    ///
    /// # Example
    ///
    /// ```rust
    /// # fn main() -> Result<(), sql_traits::errors::Error> {
    /// use sql_traits::prelude::*;
    /// use sqlparser::dialect::PostgreSqlDialect;
    ///
    /// let db = ParserDB::parse(&PostgreSqlDialect {}, "CREATE DOMAIN span AS interval;")?;
    /// assert_eq!(db.domains().next().unwrap().name(), "span");
    /// # Ok(())
    /// # }
    /// ```
    fn name(&self) -> &str;

    /// Returns whether the domain name was quoted in SQL.
    ///
    /// The default `false` folds every identifier to lowercase, so an
    /// implementation over a source that preserves quoting must override it.
    #[inline]
    fn name_is_quoted(&self) -> bool {
        false
    }

    /// Returns the name PostgreSQL stores for this domain: an unquoted
    /// identifier folds to lowercase, a quoted one keeps its case.
    #[inline]
    fn stored_name(&self) -> Cow<'_, str> {
        stored_identifier(self.name(), self.name_is_quoted())
    }

    /// Returns the schema the domain was created in, or `None` for one
    /// created in the default schema.
    ///
    /// Ingestion records where the domain landed: the schema its name
    /// qualifies it with, or else the schema the search path selected.
    ///
    /// # Example
    ///
    /// ```rust
    /// # fn main() -> Result<(), sql_traits::errors::Error> {
    /// use sql_traits::prelude::*;
    /// use sqlparser::dialect::PostgreSqlDialect;
    ///
    /// let db = ParserDB::parse(
    ///     &PostgreSqlDialect {},
    ///     "
    /// CREATE SCHEMA units;
    /// CREATE DOMAIN units.span AS interval;
    /// CREATE DOMAIN amount AS NUMERIC(10, 2);
    /// ",
    /// )?;
    /// let schema_of = |name: &str| db.domains().find(|d| d.name() == name).unwrap().schema();
    /// assert_eq!(schema_of("span"), Some("units"));
    /// assert_eq!(schema_of("amount"), None);
    /// # Ok(())
    /// # }
    /// ```
    fn schema(&self) -> Option<&str>;

    /// Returns whether the schema identifier was quoted in SQL.
    ///
    /// This only matters when [`Self::schema`] returns `Some`.
    ///
    /// The default `false` folds every identifier to lowercase, so an
    /// implementation over a source that preserves quoting must override it.
    #[inline]
    fn schema_is_quoted(&self) -> bool {
        false
    }

    /// Returns the name PostgreSQL stores for this domain's schema.
    #[inline]
    fn stored_schema(&self) -> Option<Cow<'_, str>> {
        self.schema().map(|schema| stored_identifier(schema, self.schema_is_quoted()))
    }

    /// Returns the type the domain is declared over, as written.
    ///
    /// The type may itself name a domain, so this is one step towards the
    /// base type that
    /// [`DataTypeLike::base_type`](crate::traits::DataTypeLike::base_type)
    /// reaches in one call.
    ///
    /// # Example
    ///
    /// ```rust
    /// # fn main() -> Result<(), sql_traits::errors::Error> {
    /// use sql_traits::prelude::*;
    /// use sqlparser::dialect::PostgreSqlDialect;
    ///
    /// let db = ParserDB::parse(
    ///     &PostgreSqlDialect {},
    ///     "
    /// CREATE DOMAIN span AS interval;
    /// CREATE DOMAIN short_span AS span CHECK (VALUE < '1 day');
    /// ",
    /// )?;
    /// let short_span = db.domains().find(|domain| domain.name() == "short_span").unwrap();
    /// let declared = short_span.data_type(&db);
    /// assert_eq!(declared.name(&db), "span");
    /// assert_eq!(declared.base_type(&db).unwrap().name(&db), "INTERVAL");
    /// # Ok(())
    /// # }
    /// ```
    fn data_type<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> &'db <Self::DB as DatabaseLike>::DataType;

    /// Returns the expression the domain defaults to, if any, which a column
    /// of the domain declaring no default of its own takes.
    ///
    /// # Example
    ///
    /// ```rust
    /// # fn main() -> Result<(), sql_traits::errors::Error> {
    /// use sql_traits::prelude::*;
    /// use sqlparser::dialect::PostgreSqlDialect;
    ///
    /// let db =
    ///     ParserDB::parse(&PostgreSqlDialect {}, "CREATE DOMAIN span AS interval DEFAULT '1 day';")?;
    /// let span = db.domains().next().unwrap();
    /// assert_eq!(span.default_expression().map(ToString::to_string).as_deref(), Some("'1 day'"));
    /// # Ok(())
    /// # }
    /// ```
    fn default_expression(&self) -> Option<&Expr>;

    /// Returns the expression of each `CHECK` constraint of the domain, in
    /// the order written, where `VALUE` reads the value being checked.
    ///
    /// # Example
    ///
    /// ```rust
    /// # fn main() -> Result<(), sql_traits::errors::Error> {
    /// use sql_traits::prelude::*;
    /// use sqlparser::dialect::PostgreSqlDialect;
    ///
    /// let db = ParserDB::parse(
    ///     &PostgreSqlDialect {},
    ///     "CREATE DOMAIN short_span AS interval CHECK (VALUE > '0') CHECK (VALUE < '1 day');",
    /// )?;
    /// let short_span = db.domains().next().unwrap();
    /// let checks: Vec<_> = short_span.check_expressions().map(ToString::to_string).collect();
    /// assert_eq!(checks, ["VALUE > '0'", "VALUE < '1 day'"]);
    /// # Ok(())
    /// # }
    /// ```
    fn check_expressions(&self) -> impl Iterator<Item = &Expr>;

    /// Returns the functions one call in the domain's default or checks may
    /// reach, resolved under the search path of the statement that created
    /// the domain.
    ///
    /// `call` is a [`WrittenCall`] of [`Self::default_expression`] or of one of
    /// [`Self::check_expressions`] at any depth, subqueries included.
    /// Resolution follows the rules of
    /// [`PolicyLike::functions_reached_by`](crate::traits::PolicyLike::functions_reached_by).
    /// An expression PostgreSQL's grammar writes like a call, such as
    /// `COALESCE` or `CURRENT_USER`, reaches no function.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold this domain, and [`LookupError::CallNotInExpression`] when `call`
    /// is not a node of its expressions, which is matched by address.
    ///
    /// # Example
    ///
    /// ```rust
    /// # fn main() -> Result<(), sql_traits::errors::Error> {
    /// use sql_traits::prelude::*;
    /// use sqlparser::{ast::Expr, dialect::PostgreSqlDialect};
    ///
    /// let db = ParserDB::parse(
    ///     &PostgreSqlDialect {},
    ///     "CREATE SCHEMA app;
    ///      CREATE FUNCTION app.ok(x INT) RETURNS BOOLEAN LANGUAGE sql AS 'SELECT x > 0';
    ///      SET search_path TO app, public;
    ///      CREATE DOMAIN public.checked AS INT CHECK (ok(VALUE));
    ///      SET search_path TO public;",
    /// )?;
    /// let checked = db.domains().next().unwrap();
    /// let Some(Expr::Function(call)) = checked.check_expressions().next() else { panic!() };
    /// let reached: Vec<_> = checked.functions_reached_by(call, &db)?.collect();
    /// assert_eq!(reached.len(), 1);
    /// assert_eq!(reached[0].target_name().to_string(), "app.ok");
    /// # Ok(())
    /// # }
    /// ```
    fn functions_reached_by<'db, 'call>(
        &'db self,
        call: impl Into<WrittenCall<'call>>,
        database: &'db Self::DB,
    ) -> Result<impl Iterator<Item = &'db <Self::DB as DatabaseLike>::Function> + 'db, LookupError>;

    /// Answers what `expression` can evaluate to over the domain's `VALUE`,
    /// under `assumptions` taking their outcomes on the same value.
    ///
    /// `VALUE` carries the domain's base type and the checks of the domains
    /// the domain is defined over, which hold wherever it is not `NULL`. The
    /// domain's own checks are left out, so reading one of them, or a term of
    /// one, answers what it admits on the base type. Any other name reads as
    /// an unknown value at each place it is written, and `case` compares the
    /// names of the functions the expressions call. An [`Assumption::Check`]
    /// assumes nothing, since no table is read. Assumptions that admit no
    /// value together leave no outcome and no error.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` holds no
    /// domain of this one's schema and name, and the lookup errors resolving
    /// a call raises.
    ///
    /// # Example
    ///
    /// ```rust
    /// # fn main() -> Result<(), sql_traits::errors::Error> {
    /// use sql_traits::prelude::*;
    /// use sqlparser::{ast::Expr, dialect::PostgreSqlDialect, parser::Parser};
    ///
    /// let db = ParserDB::parse(
    ///     &PostgreSqlDialect {},
    ///     "CREATE DOMAIN d AS INT CHECK (VALUE > 5);
    ///      CREATE DOMAIN e AS d CHECK (VALUE < 9);",
    /// )?;
    /// let e = db.domains().find(|domain| domain.name() == "e").unwrap();
    /// let term: Expr = Parser::new(&PostgreSqlDialect {}).try_with_sql("VALUE > 3")?.parse_expr()?;
    /// let truth = e.truth_under(&db, &term, IdentifierCase::Folded, &[])?;
    /// assert_eq!(truth, ExpressionTruth { outcomes: Outcomes::NOT_FALSE, raising: Raising::Never });
    /// # Ok(())
    /// # }
    /// ```
    fn truth_under(
        &self,
        database: &Self::DB,
        expression: &Expr,
        case: IdentifierCase,
        assumptions: &[Assumption<'_, Self::DB>],
    ) -> Result<ExpressionTruth, LookupError> {
        crate::structs::domain_truth(
            stored(self, database)?,
            database,
            expression,
            case,
            assumptions,
        )
    }

    /// The most volatile function evaluating `expression` over the domain's
    /// `VALUE` may run, through a call, an operator, a written cast or a
    /// conversion the catalog inserts. `VALUE` and every other name read as
    /// [`Self::truth_under`] reads them, and `case` compares the names of the
    /// functions the expression calls.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` holds no
    /// domain of this one's schema and name, and the lookup errors resolving
    /// a call, an operator or a cast raises.
    ///
    /// # Example
    ///
    /// ```rust
    /// # fn main() -> Result<(), sql_traits::errors::Error> {
    /// use sql_traits::prelude::*;
    /// use sqlparser::{ast::Expr, dialect::PostgreSqlDialect, parser::Parser};
    /// use sqlparser_expr_eval::Volatility;
    ///
    /// let db = ParserDB::parse(
    ///     &PostgreSqlDialect {},
    ///     "CREATE DOMAIN d AS INT CHECK (VALUE > 5);
    ///      CREATE FUNCTION toss(INT) RETURNS BOOL LANGUAGE sql VOLATILE AS 'SELECT random() < 0.5';",
    /// )?;
    /// let d = db.domains().find(|domain| domain.name() == "d").unwrap();
    /// let parse = |sql| Parser::new(&PostgreSqlDialect {}).try_with_sql(sql)?.parse_expr();
    /// let cast: Expr = parse("VALUE::BIGINT > 3")?;
    /// assert_eq!(d.function_volatility(&db, &cast, IdentifierCase::Folded)?, Volatility::Immutable);
    /// let call: Expr = parse("toss(VALUE)")?;
    /// assert_eq!(d.function_volatility(&db, &call, IdentifierCase::Folded)?, Volatility::Volatile);
    /// # Ok(())
    /// # }
    /// ```
    fn function_volatility(
        &self,
        database: &Self::DB,
        expression: &Expr,
        case: IdentifierCase,
    ) -> Result<Volatility, LookupError> {
        crate::structs::domain_function_volatility(
            stored(self, database)?,
            database,
            expression,
            case,
        )
    }
}

/// The domain of `database` with `domain`'s schema and name.
fn stored<'db, D: DomainLike>(
    domain: &D,
    database: &'db D::DB,
) -> Result<&'db <D::DB as DatabaseLike>::Domain, LookupError> {
    let (name, schema) = (domain.stored_name(), domain.stored_schema());
    database
        .domains()
        .find(|candidate| candidate.stored_name() == name && candidate.stored_schema() == schema)
        .ok_or_else(|| ObjectKind::Domain.not_in_database(domain.name()))
}

impl<T: DomainLike> DomainLike for &T {
    type DB = T::DB;

    fn domain_doc<'db>(&self, database: &'db Self::DB) -> Result<Option<&'db str>, LookupError> {
        (*self).domain_doc(database)
    }

    fn constraints<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<
        impl Iterator<Item = impl crate::traits::DomainConstraintLike<DB = Self::DB>> + 'db,
        LookupError,
    > {
        (*self).constraints(database)
    }

    fn expression_bindings<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<Option<crate::structs::ExpressionBindings<'db, Self::DB>>, LookupError> {
        (*self).expression_bindings(database)
    }

    #[inline]
    fn name(&self) -> &str {
        (*self).name()
    }

    #[inline]
    fn name_is_quoted(&self) -> bool {
        (*self).name_is_quoted()
    }

    #[inline]
    fn schema(&self) -> Option<&str> {
        (*self).schema()
    }

    #[inline]
    fn schema_is_quoted(&self) -> bool {
        (*self).schema_is_quoted()
    }

    #[inline]
    fn data_type<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> &'db <Self::DB as DatabaseLike>::DataType {
        (*self).data_type(database)
    }

    #[inline]
    fn default_expression(&self) -> Option<&Expr> {
        (*self).default_expression()
    }

    #[inline]
    fn check_expressions(&self) -> impl Iterator<Item = &Expr> {
        (*self).check_expressions()
    }

    #[inline]
    fn functions_reached_by<'db, 'call>(
        &'db self,
        call: impl Into<WrittenCall<'call>>,
        database: &'db Self::DB,
    ) -> Result<impl Iterator<Item = &'db <Self::DB as DatabaseLike>::Function> + 'db, LookupError>
    {
        (*self).functions_reached_by(call, database)
    }
}

#[cfg(test)]
mod tests {
    use sqlparser::dialect::PostgreSqlDialect;

    use super::*;
    use crate::{errors::Error, prelude::*, structs::ExpressionOperations};

    #[test]
    fn reference_impl_answers_as_the_domain() {
        let db = ParserDB::parse(
            &PostgreSqlDialect {},
            "CREATE FUNCTION ok(x INT) RETURNS BOOLEAN LANGUAGE sql AS 'SELECT true';
             CREATE DOMAIN checked AS INT DEFAULT 1 CHECK (ok(VALUE));",
        )
        .expect("schema parses");
        let domain = db.domains().next().expect("domain exists");
        let default = <&_ as DomainLike>::default_expression(&domain).map(ToString::to_string);
        assert_eq!(default.as_deref(), Some("1"));
        let checks: Vec<_> = <&_ as DomainLike>::check_expressions(&domain).collect();
        let [Expr::Function(call)] = checks.as_slice() else { panic!("one check calls ok") };
        let reached: Vec<_> = <&_ as DomainLike>::functions_reached_by(&domain, call, &db)
            .expect("the call is in the check")
            .map(|function| function.name().to_owned())
            .collect();
        assert_eq!(reached, ["ok"]);
    }

    #[test]
    fn defaults_keep_occurrence_types_through_references() -> Result<(), Error> {
        let database = ParserDB::parse(
            &PostgreSqlDialect {},
            "CREATE DOMAIN amount AS integer DEFAULT 7;
         CREATE TABLE records (amount integer DEFAULT 7);",
        )?;
        let expected = ExpressionOperations::<ParserDB>::new(OperandType::Known {
            type_name: TargetName::new("int4", false).with_schema("pg_catalog", false),
            typmod: None,
        });
        let domain = database.domains().next().unwrap();
        let bindings = <&_ as DomainLike>::expression_bindings(&domain, &database)?.unwrap();
        assert!(bindings.get(domain.default_expression().unwrap()) == Some(&expected));
        let table = database.tables().next().unwrap();
        let column = table.columns(&database)?.next().unwrap();
        let bindings = <&_ as ColumnLike>::expression_bindings(&column, &database)?.unwrap();
        assert!(bindings.get(column.default_expression().unwrap()) == Some(&expected));
        Ok(())
    }

    #[test]
    fn stored_cast_binding_ignores_later_overloads() -> Result<(), Error> {
        let database = ParserDB::parse(&PostgreSqlDialect {},
            "CREATE DOMAIN amount AS integer DEFAULT int4('7');
             CREATE FUNCTION public.int4(text) RETURNS integer LANGUAGE sql IMMUTABLE AS 'SELECT 9';",
        )?;
        let domain = database.domains().next().unwrap();
        let bindings = domain.expression_bindings(&database)?.unwrap();
        let operation = bindings.get(domain.default_expression().unwrap()).unwrap();
        assert!(matches!(operation.call, Some(sqlparser_expr_eval::CallResolution::Coercion(_))));
        Ok(())
    }

    #[test]
    fn timezone_syntax_keeps_its_stored_result_type() -> Result<(), Error> {
        let database = ParserDB::parse(
            &PostgreSqlDialect {},
            "CREATE DOMAIN local_time AS timestamp DEFAULT TIMESTAMPTZ '2026-01-01' AT TIME ZONE 'UTC';",
        )?;
        let domain = database.domains().next().unwrap();
        let bindings = domain.expression_bindings(&database)?.unwrap();
        let operation = bindings.get(domain.default_expression().unwrap()).unwrap();
        assert_eq!(
            operation.data_type,
            OperandType::Known {
                type_name: TargetName::new("timestamp", false).with_schema("pg_catalog", false),
                typmod: None,
            }
        );
        Ok(())
    }
}
