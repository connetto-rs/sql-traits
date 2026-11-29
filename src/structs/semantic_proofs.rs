//! Catalog evaluation and deparse spellings for one expression.

use alloc::{
    borrow::Cow,
    string::{String, ToString},
    vec::Vec,
};
use core::ops::ControlFlow;

use sql_values::postgres::BuiltinType;
use sqlparser::ast::{
    BinaryOperator, CastKind, DataType, Expr, Function, Ident, Query, Value, ValueWithSpan, Visitor,
};
use sqlparser_canonicalize::{CanonicalizeError, SemanticContext};
use sqlparser_expr_eval::{
    Callee, Context, Evaluation, Guarantees, QueryEvaluation, Resolved, Type,
};

use crate::{
    errors::LookupError,
    structs::{
        CallResolution, CastHandle, CatalogType, ColumnDefinition, ExpressionContext,
        ExpressionScope, FunctionHandle, IdentifierCase, OperandType, OperatorHandle, TargetName,
        expression_truth::{TruthContext, catalog::binary_operator},
    },
    traits::{ColumnLike, DatabaseLike, OperatorKind, OperatorLike},
    utils::{
        coercion::canonical,
        identifier_resolution::identifiers_match,
        object_name::PG_CATALOG,
        postgres_types::{PgType, parse_data_type},
        quote_identifier::quote_identifier,
        walk::walk,
    },
};

/// Catalog evaluation metadata and PostgreSQL deparse spellings for one
/// expression.
///
/// The evaluator receives resolved types, operations and operand conversions.
/// The canonicalizer receives stored column names, visible type spellings and
/// witnesses for literal conversions stored as constants.
///
/// Catalog types outside `pg_catalog` require the reading session's
/// `search_path` to prove their deparse spelling.
///
/// [`Self::view`] lends the proofs to a canonicalizer.
///
/// # Example
///
/// ```rust
/// use sql_traits::prelude::*;
/// use sqlparser::{dialect::PostgreSqlDialect, parser::Parser};
/// use sqlparser_canonicalize::Canonicalizer;
///
/// let db = ParserDB::parse::<PostgreSqlDialect>("CREATE TABLE t (s TEXT, i INT4);")?;
/// let table = db.table_by_target(TargetName::new("t", false), IdentifierCase::Folded)?;
/// let scope = ExpressionScope::Table(table.expect("t exists"));
/// let canonicalizer = Canonicalizer::new(&PostgreSqlDialect {});
/// let canonical = |check: &str| -> Result<String, sql_traits::errors::Error> {
///     let check = Parser::new(&PostgreSqlDialect {}).try_with_sql(check)?.parse_expr()?;
///     let mut proofs =
///         SemanticProofs::for_expression(&check, &scope, &db, IdentifierCase::Folded)?;
///     Ok(canonicalizer
///         .normalize_with_context(&check, &mut proofs.view(), sqlparser_canonicalize::Site::Check)
///         .expect("supported expression")
///         .text()
///         .to_string())
/// };
/// assert_eq!(
///     canonical("s IN ('a', 'b')")?,
///     canonical("(s = ANY (ARRAY['a'::text, 'b'::text]))")?
/// );
/// assert_eq!(canonical("t.i = '7'")?, canonical("(i = 7)")?);
/// # Ok::<(), sql_traits::errors::Error>(())
/// ```
pub struct SemanticProofs<'root, 'db, DB: DatabaseLike> {
    root: &'root Expr,
    nodes: Vec<usize>,
    columns: Vec<(usize, Ident)>,
    constants: Vec<usize>,
    truth: TruthContext<'db, DB>,
    database: &'db DB,
    reader_path: Option<Vec<(String, bool)>>,
}

impl<DB: DatabaseLike> core::fmt::Debug for SemanticProofs<'_, '_, DB> {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.debug_struct("SemanticProofs").field("root", &self.root).finish_non_exhaustive()
    }
}

impl<'root, 'db, DB: DatabaseLike> SemanticProofs<'root, 'db, DB> {
    /// Builds the proofs of `expression`, written outside a query, over
    /// `database`, its column references reaching what `scope` names,
    /// comparing identifiers under `case`.
    ///
    /// A conversion into a type outside `pg_catalog` stays unproved, since
    /// the deparse spells that type as the reading session's `search_path`
    /// reaches it. [`Self::for_expression_deparsed_on_path`] states the path.
    ///
    /// # Errors
    ///
    /// Returns the errors [`ExpressionContext::for_expression`] returns and
    /// the lookup errors typing an operand of a comparison, an `IN` list or a
    /// cast, or an argument of a call, returns.
    pub fn for_expression(
        expression: &'root Expr,
        scope: &ExpressionScope<'_, 'db, DB>,
        database: &'db DB,
        case: IdentifierCase,
    ) -> Result<Self, LookupError> {
        Self::prove(expression, scope, database, case, None)
    }

    /// Builds the proofs of [`Self::for_expression`] for a deparse a session
    /// whose `search_path` names the schemas of `search_path` reads, with
    /// `$user` replaced by the schema it stands for.
    ///
    /// A type is spelled by its name alone when it is the first type of that
    /// name on the path, `pg_catalog` searched first unless the path names
    /// it, and qualified with its schema otherwise, as `format_type` writes
    /// it. A type of `pg_catalog` that an earlier schema hides stays
    /// unproved.
    ///
    /// # Errors
    ///
    /// Returns the errors [`Self::for_expression`] returns.
    ///
    /// # Example
    ///
    /// ```rust
    /// use sql_traits::prelude::*;
    /// use sqlparser::{dialect::PostgreSqlDialect, parser::Parser};
    /// use sqlparser_canonicalize::Canonicalizer;
    ///
    /// let db = ParserDB::parse::<PostgreSqlDialect>(
    ///     "CREATE TYPE mood AS ENUM ('happy', 'sad'); CREATE TABLE t (m mood);",
    /// )?;
    /// let table = db.table_by_target(TargetName::new("t", false), IdentifierCase::Folded)?;
    /// let scope = ExpressionScope::Table(table.expect("t exists"));
    /// let canonical = |check: &str, path: &[(&str, bool)]| {
    ///     let check = Parser::new(&PostgreSqlDialect {}).try_with_sql(check)?.parse_expr()?;
    ///     let case = IdentifierCase::Folded;
    ///     let mut proofs =
    ///         SemanticProofs::for_expression_deparsed_on_path(&check, &scope, &db, case, path)?;
    ///     let canonicalizer = Canonicalizer::new(&PostgreSqlDialect {});
    ///     Ok::<_, sql_traits::errors::Error>(
    ///         canonicalizer
    ///             .normalize_with_context(
    ///                 &check,
    ///                 &mut proofs.view(),
    ///                 sqlparser_canonicalize::Site::Check,
    ///             )
    ///             .expect("supported expression")
    ///             .text()
    ///             .to_string(),
    ///     )
    /// };
    /// let public = [("public", false)];
    /// assert_eq!(canonical("m <> 'sad'", &public)?, canonical("(m <> 'sad'::mood)", &public)?);
    /// assert_eq!(canonical("m <> 'sad'", &[])?, canonical("(m <> 'sad'::public.mood)", &[])?);
    /// # Ok::<(), sql_traits::errors::Error>(())
    /// ```
    pub fn for_expression_deparsed_on_path<S: AsRef<str>>(
        expression: &'root Expr,
        scope: &ExpressionScope<'_, 'db, DB>,
        database: &'db DB,
        case: IdentifierCase,
        search_path: &[(S, bool)],
    ) -> Result<Self, LookupError> {
        let path: Vec<(&str, bool)> =
            search_path.iter().map(|(schema, quoted)| (schema.as_ref(), *quoted)).collect();
        Self::prove(expression, scope, database, case, Some(&path))
    }

    /// Builds the proofs for a deparse read on `reader_path`, `None` when
    /// unknown.
    fn prove(
        expression: &'root Expr,
        scope: &ExpressionScope<'_, 'db, DB>,
        database: &'db DB,
        case: IdentifierCase,
        reader_path: Option<&[(&str, bool)]>,
    ) -> Result<Self, LookupError> {
        let context = ExpressionContext::for_expression(expression, scope, database, case)?;
        let truth = TruthContext::for_semantic(&context, expression)?;
        let mut prover = Prover {
            context: &context,
            spells_columns: matches!(scope, ExpressionScope::Table(_)),
            depth: 0,
            proofs: Self {
                root: expression,
                nodes: Vec::new(),
                columns: Vec::new(),
                constants: Vec::new(),
                truth,
                database,
                reader_path: reader_path.map(|path| {
                    path.iter().map(|(schema, quoted)| ((*schema).to_string(), *quoted)).collect()
                }),
            },
        };
        if let ControlFlow::Break(error) = walk(expression, &mut prover) {
            return Err(error);
        }
        let mut proofs = prover.proofs;
        proofs.nodes.sort_unstable();
        proofs.columns.sort_unstable_by_key(|(address, _)| *address);
        proofs.constants.sort_unstable();
        Ok(proofs)
    }

    /// Normalization of casts uses the evaluator's operand types.
    ///
    /// PostgreSQL's parse analysis drops a `CAST` or `::` whose operand
    /// already has the type the cast names and the type modifier it declares.
    /// The answer holds only for a type the database holds facts about and
    /// an operand whose type and modifier [`ExpressionContext::type_of`]
    /// knows. A cast changing the type or the modifier stays unproved, and so
    /// do a cast between a domain and its base type, a cast over an
    /// `ARRAY[...]` constructor, whose elements PostgreSQL converts one by
    /// one, and a cast over an untyped literal. Each cast of a chain answers
    /// for itself, so `s::text::text` proves both casts and `i::text::int4`
    /// over an `int4` column neither. A cast keeps the collation of its
    /// operand, which PostgreSQL stores unchanged.
    ///
    /// # Errors
    ///
    /// Returns [`CanonicalizeError::Unsupported`] for a node that is not one
    /// of the proved expression's.
    ///
    /// # Example
    ///
    /// ```rust
    /// use sql_traits::prelude::*;
    /// use sqlparser::{
    ///     ast::{Expr, InTarget, SelectItem, SetExpr},
    ///     dialect::PostgreSqlDialect,
    ///     parser::Parser,
    /// };
    /// use sqlparser_canonicalize::{Canonicalizer, Site};
    ///
    /// let db = ParserDB::parse::<PostgreSqlDialect>(
    ///     "CREATE TABLE teams (id UUID); CREATE TABLE members (team_id UUID, code TEXT);",
    /// )?;
    /// let table = db.table_by_target(TargetName::new("teams", false), IdentifierCase::Folded)?;
    /// let scope = ExpressionScope::Table(table.expect("teams exists"));
    /// for (policy, operand) in [
    ///     ("id IN (SELECT team_id::uuid FROM members)", Some("team_id")),
    ///     ("id IN (SELECT code::uuid FROM members)", None),
    /// ] {
    ///     let policy = Parser::new(&PostgreSqlDialect {}).try_with_sql(policy)?.parse_expr()?;
    ///     let case = IdentifierCase::Folded;
    ///     let mut proofs = SemanticProofs::for_expression(&policy, &scope, &db, case)?;
    ///     let Expr::In { target: InTarget::Subquery(subquery), .. } = &policy else { unreachable!() };
    ///     let SetExpr::Select(select) = subquery.body.as_ref() else { unreachable!() };
    ///     let SelectItem::UnnamedExpr(cast) = &select.projection[0] else { unreachable!() };
    ///     let canonicalizer = Canonicalizer::new(&PostgreSqlDialect {});
    ///     let normalized = canonicalizer
    ///         .normalize_with_context(cast, &mut proofs.view(), Site::Value)
    ///         .expect("the cast is the policy's");
    ///     let Expr::Cast { expr, .. } = cast else { unreachable!() };
    ///     let bare = canonicalizer
    ///         .normalize_with_context(expr, &mut proofs.view(), Site::Value)
    ///         .expect("the operand is the policy's");
    ///     assert_eq!(normalized.text() == bare.text(), operand.is_some());
    /// }
    /// # Ok::<(), sql_traits::errors::Error>(())
    /// ```
    pub fn view(&mut self) -> SemanticProofView<'_, 'root, 'db, DB> {
        SemanticProofView { proofs: self }
    }

    /// Refuses a node that is not one of the root's.
    fn check(&self, occurrence: &Expr) -> Result<usize, CanonicalizeError> {
        let address = address(occurrence);
        if self.nodes.binary_search(&address).is_ok() {
            Ok(address)
        } else {
            Err(CanonicalizeError::Unsupported(
                "The node is not one of the proved expression's".to_string(),
            ))
        }
    }
    /// The type `pg_type` is, spelled as `format_type_with_typemod` spells it
    /// with no modifier in the reading session, or `None` when that spelling
    /// is unknown.
    fn deparsed(&self, pg_type: &PgType) -> Option<DataType> {
        parse_data_type(&self.spelling(&canonical(self.database, pg_type))?)
    }

    /// The text of [`Self::deparsed`] for a canonical type.
    fn spelling(&self, pg_type: &PgType) -> Option<String> {
        match pg_type {
            PgType::Array(element) => Some(format!("{}[]", self.spelling(element)?)),
            PgType::Catalog(builtin) => {
                let hidden = self.reader_path.as_deref().is_some_and(|path| {
                    self.first_holder(path, builtin.catalog_name()).is_some_and(
                        |(schema, quoted)| !identifiers_match(schema, quoted, PG_CATALOG, false),
                    )
                });
                if hidden { None } else { Some(builtin.to_string()) }
            }
            named => {
                let (PgType::Named(name), Some(path)) = (named, self.reader_path.as_deref()) else {
                    return None;
                };
                let schema = name.schema()?;
                let typname = quote_identifier(name.name());
                let visible = self
                    .first_holder(path, name.name())
                    .is_some_and(|(first, quoted)| identifiers_match(first, quoted, schema, true));
                Some(if visible {
                    typname
                } else {
                    format!("{}.{typname}", quote_identifier(schema))
                })
            }
        }
    }

    /// The first schema on the type search path of `path` holding a type
    /// stored as `name`, `pg_catalog` searched first unless `path` names it.
    fn first_holder<'p>(&self, path: &'p [(String, bool)], name: &str) -> Option<(&'p str, bool)> {
        let catalog = path
            .iter()
            .any(|(schema, quoted)| identifiers_match(schema, *quoted, PG_CATALOG, false));
        (!catalog)
            .then_some((PG_CATALOG, false))
            .into_iter()
            .chain(path.iter().map(|(schema, quoted)| (schema.as_str(), *quoted)))
            .find(|&(schema, quoted)| {
                let qualified = TargetName::new(name, true).with_schema(schema, quoted);
                self.database.type_facts(qualified).is_some()
            })
    }

    /// Tests visibility of the exact operator signature on the reader path.
    fn operator_visible(&self, operator: &DB::Operator) -> bool {
        let Some(path) = self.reader_path.as_deref() else {
            return false;
        };
        let (Some(left), Some(right)) =
            (operator.left_type(self.database), operator.right_type(self.database))
        else {
            return false;
        };
        let same_type = |candidate: TargetName<'_>, expected: &TargetName<'_>| {
            identifiers_match(
                candidate.name(),
                candidate.name_is_quoted(),
                expected.name(),
                expected.name_is_quoted(),
            ) && match (candidate.schema(), expected.schema()) {
                (Some(candidate_schema), Some(expected_schema)) => {
                    identifiers_match(
                        candidate_schema,
                        candidate.schema_is_quoted(),
                        expected_schema,
                        expected.schema_is_quoted(),
                    )
                }
                (None, None) => true,
                _ => false,
            }
        };
        let catalog = path
            .iter()
            .any(|(schema, quoted)| identifiers_match(schema, *quoted, PG_CATALOG, false));
        for (schema, quoted) in (!catalog)
            .then_some((PG_CATALOG, false))
            .into_iter()
            .chain(path.iter().map(|(schema, quoted)| (schema.as_str(), *quoted)))
        {
            let Some(mut candidates) = self.database.operators() else {
                return false;
            };
            let selected = candidates.find(|candidate| {
                let name = candidate.target_name();
                name.name() == operator.target_name().name()
                    && name.schema().is_some_and(|candidate_schema| {
                        identifiers_match(candidate_schema, name.schema_is_quoted(), schema, quoted)
                    })
                    && candidate.kind() == OperatorKind::Binary
                    && candidate
                        .left_type(self.database)
                        .is_some_and(|candidate| same_type(candidate, &left))
                    && candidate
                        .right_type(self.database)
                        .is_some_and(|candidate| same_type(candidate, &right))
            });
            if let Some(selected) = selected {
                return core::ptr::eq(selected, operator);
            }
        }
        false
    }
}
/// The evaluator context and deparse spellings borrowed by a canonicalizer.
pub struct SemanticProofView<'proof, 'root, 'db, DB: DatabaseLike> {
    proofs: &'proof mut SemanticProofs<'root, 'db, DB>,
}

impl<DB: DatabaseLike> core::fmt::Debug for SemanticProofView<'_, '_, '_, DB> {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.debug_struct("SemanticProofView").field("proofs", &self.proofs).finish()
    }
}

impl<DB: DatabaseLike> SemanticContext for SemanticProofView<'_, '_, '_, DB> {
    fn column_reference(&self, occurrence: &Expr) -> Result<Option<&[Ident]>, CanonicalizeError> {
        let address = self.proofs.check(occurrence)?;
        Ok(found(&self.proofs.columns, address).map(core::slice::from_ref))
    }

    fn type_spelling(
        &self,
        data_type: &Type<Self::Type>,
    ) -> Result<Option<Cow<'_, DataType>>, CanonicalizeError> {
        Ok(self.proofs.deparsed(&CatalogType::to_pg_type(data_type)).map(Cow::Owned))
    }

    fn operator_spelling(
        &self,
        identity: &Self::Operator,
    ) -> Result<Option<Cow<'_, BinaryOperator>>, CanonicalizeError> {
        let operator = identity.get();
        if operator.kind() != OperatorKind::Binary {
            return Ok(None);
        }
        let name = operator.target_name();
        let Some(schema) = name.schema() else {
            return Ok(None);
        };
        let spelling = if self.proofs.operator_visible(operator) {
            binary_operator(name.name())
                .unwrap_or_else(|| BinaryOperator::Custom(name.name().to_string()))
        } else {
            BinaryOperator::PGCustomBinaryOperator(vec![
                quote_identifier(schema),
                name.name().to_string(),
            ])
        };
        Ok(Some(Cow::Owned(spelling)))
    }

    fn stores_constant(&self, occurrence: &Expr) -> Result<bool, CanonicalizeError> {
        let address = self.proofs.check(occurrence)?;
        Ok(self.proofs.constants.binary_search(&address).is_ok())
    }
}

impl<'db, DB: DatabaseLike> Context for SemanticProofView<'_, '_, 'db, DB> {
    type Reference = usize;
    type Error = CanonicalizeError;
    type Type = CatalogType;
    type Operator = OperatorHandle<'db, DB>;
    type Function = FunctionHandle<'db, DB>;
    type Cast = CastHandle<'db, DB>;
    type OperatorFamily = core::convert::Infallible;

    fn has_catalog(&self) -> bool {
        self.proofs.truth.has_catalog()
    }

    fn operator(
        &mut self,
        operator: &Self::Operator,
    ) -> Result<
        Option<
            sqlparser_expr_eval::OperatorDescription<
                Self::Operator,
                Self::Function,
                Self::OperatorFamily,
                Self::Type,
            >,
        >,
        Self::Error,
    > {
        self.proofs
            .truth
            .operator(operator)
            .map_err(|error| CanonicalizeError::Unsupported(error.to_string()))
    }

    fn function(
        &mut self,
        function: &Self::Function,
    ) -> Result<Option<Callee<Self::Type>>, Self::Error> {
        self.proofs
            .truth
            .function(function)
            .map_err(|error| CanonicalizeError::Unsupported(error.to_string()))
    }

    fn cast(
        &mut self,
        cast: &Self::Cast,
        typmod: Option<i32>,
    ) -> Result<Option<sqlparser_expr_eval::CastDescription<Self::Function>>, Self::Error> {
        self.proofs
            .truth
            .cast(cast, typmod)
            .map_err(|error| CanonicalizeError::Unsupported(error.to_string()))
    }

    fn explicit_coercion(
        &mut self,
        source: &Type<Self::Type>,
        target: &Type<Self::Type>,
    ) -> Result<Option<sqlparser_expr_eval::Coercion<Self::Cast, Self::Type>>, Self::Error> {
        self.proofs
            .truth
            .explicit_coercion(source, target)
            .map_err(|error| CanonicalizeError::Unsupported(error.to_string()))
    }

    fn explicit_cast(
        &mut self,
        expression: &Expr,
        source: &Type<Self::Type>,
    ) -> Result<Option<sqlparser_expr_eval::Coercion<Self::Cast, Self::Type>>, Self::Error> {
        self.proofs.check(expression)?;
        self.proofs
            .truth
            .explicit_cast(expression, source)
            .map_err(|error| CanonicalizeError::Unsupported(error.to_string()))
    }

    fn operator_coercions(
        &mut self,
        expression: &Expr,
    ) -> Result<
        Option<sqlparser_expr_eval::OperatorCoercions<Self::Operator, Self::Cast, Self::Type>>,
        Self::Error,
    > {
        self.proofs.check(expression)?;
        self.proofs
            .truth
            .operator_coercions(expression)
            .map_err(|error| CanonicalizeError::Unsupported(error.to_string()))
    }

    fn case_comparison(
        &mut self,
        expression: &Expr,
        position: usize,
    ) -> Result<
        Option<sqlparser_expr_eval::OperatorCoercions<Self::Operator, Self::Cast, Self::Type>>,
        Self::Error,
    > {
        self.proofs.check(expression)?;
        self.proofs
            .truth
            .case_comparison(expression, position)
            .map_err(|error| CanonicalizeError::Unsupported(error.to_string()))
    }

    fn root_conversion(
        &mut self,
        root: &Expr,
    ) -> Result<Option<sqlparser_expr_eval::Coercion<Self::Cast, Self::Type>>, Self::Error> {
        self.proofs.check(root)?;
        self.proofs
            .truth
            .root_conversion(root)
            .map_err(|error| CanonicalizeError::Unsupported(error.to_string()))
    }

    fn call_resolution(
        &mut self,
        expression: &Expr,
    ) -> Result<
        Option<sqlparser_expr_eval::CallResolution<Self::Function, Self::Cast, Self::Type>>,
        Self::Error,
    > {
        self.proofs.check(expression)?;
        self.proofs
            .truth
            .call_resolution(expression)
            .map_err(|error| CanonicalizeError::Unsupported(error.to_string()))
    }

    fn membership_coercions(
        &mut self,
        expression: &Expr,
    ) -> Result<
        Option<sqlparser_expr_eval::MembershipCoercions<Self::Operator, Self::Cast, Self::Type>>,
        Self::Error,
    > {
        self.proofs.check(expression)?;
        self.proofs
            .truth
            .membership_coercions(expression)
            .map_err(|error| CanonicalizeError::Unsupported(error.to_string()))
    }

    fn quantified_coercions(
        &mut self,
        expression: &Expr,
    ) -> Result<
        Option<sqlparser_expr_eval::QuantifiedCoercions<Self::Operator, Self::Cast, Self::Type>>,
        Self::Error,
    > {
        self.proofs.check(expression)?;
        self.proofs
            .truth
            .quantified_coercions(expression)
            .map_err(|error| CanonicalizeError::Unsupported(error.to_string()))
    }

    fn range_coercions(
        &mut self,
        expression: &Expr,
    ) -> Result<
        Option<sqlparser_expr_eval::RangeCoercions<Self::Operator, Self::Cast, Self::Type>>,
        Self::Error,
    > {
        self.proofs.check(expression)?;
        self.proofs
            .truth
            .range_coercions(expression)
            .map_err(|error| CanonicalizeError::Unsupported(error.to_string()))
    }

    fn pattern_coercions(
        &mut self,
        expression: &Expr,
    ) -> Result<
        Option<
            sqlparser_expr_eval::PatternCoercions<
                Self::Operator,
                Self::Function,
                Self::Cast,
                Self::Type,
            >,
        >,
        Self::Error,
    > {
        self.proofs.check(expression)?;
        self.proofs
            .truth
            .pattern_coercions(expression)
            .map_err(|error| CanonicalizeError::Unsupported(error.to_string()))
    }

    fn common_type(
        &mut self,
        kind: sqlparser_expr_eval::CommonTypeKind,
        inputs: &[&Expr],
    ) -> Result<Option<sqlparser_expr_eval::CommonType<Self::Cast, Self::Type>>, Self::Error> {
        for input in inputs {
            self.proofs.check(input)?;
        }
        self.proofs
            .truth
            .common_type(kind, inputs)
            .map_err(|error| CanonicalizeError::Unsupported(error.to_string()))
    }

    fn reference(
        &mut self,
        expression: &Expr,
    ) -> Result<Option<Resolved<usize, CatalogType>>, CanonicalizeError> {
        self.proofs.check(expression)?;
        self.proofs
            .truth
            .reference(expression)
            .map_err(|error| CanonicalizeError::Unsupported(error.to_string()))
    }

    fn callees(&mut self, call: &Function) -> Result<Vec<Callee<CatalogType>>, CanonicalizeError> {
        self.proofs
            .truth
            .callees(call)
            .map_err(|error| CanonicalizeError::Unsupported(error.to_string()))
    }

    fn evaluate_body(
        &mut self,
        callee: &Callee<CatalogType>,
        arguments: &[Evaluation<CatalogType>],
    ) -> Result<Option<Evaluation<CatalogType>>, CanonicalizeError> {
        self.proofs
            .truth
            .evaluate_body(callee, arguments)
            .map_err(|error| CanonicalizeError::Unsupported(error.to_string()))
    }

    fn query(
        &mut self,
        query: &Query,
        guarantees: &Guarantees<usize, CatalogType>,
    ) -> Result<QueryEvaluation<CatalogType>, CanonicalizeError> {
        self.proofs
            .truth
            .query(query, guarantees)
            .map_err(|error| CanonicalizeError::Unsupported(error.to_string()))
    }

    fn data_type(&self, data_type: &DataType) -> Option<Type<CatalogType>> {
        self.proofs.truth.data_type(data_type)
    }

    fn enum_labels(&self, handle: &CatalogType) -> Option<&[String]> {
        self.proofs.truth.enum_labels(handle)
    }

    fn composite_fields(&self, handle: &CatalogType) -> Option<&[(String, Type<CatalogType>)]> {
        self.proofs.truth.composite_fields(handle)
    }

    fn domain_base(&self, handle: &CatalogType) -> Option<Type<CatalogType>> {
        self.proofs.truth.domain_base(handle)
    }

    fn array_element(&self, handle: &CatalogType) -> Option<Type<CatalogType>> {
        self.proofs.truth.array_element(handle)
    }

    fn array_type(&self, element: &Type<CatalogType>) -> Option<Type<CatalogType>> {
        self.proofs.truth.array_type(element)
    }

    fn cast_checks(&mut self, handle: &CatalogType) -> Result<bool, CanonicalizeError> {
        self.proofs
            .truth
            .cast_checks(handle)
            .map_err(|error| CanonicalizeError::Unsupported(error.to_string()))
    }

    fn checked_cast(
        &mut self,
        handle: &CatalogType,
        converted: Evaluation<CatalogType>,
    ) -> Result<Evaluation<CatalogType>, CanonicalizeError> {
        self.proofs
            .truth
            .checked_cast(handle, converted)
            .map_err(|error| CanonicalizeError::Unsupported(error.to_string()))
    }

    fn may_plan_as_constant(&self, reference: &usize) -> bool {
        self.proofs.truth.may_plan_as_constant(reference)
    }

    fn expression(
        &mut self,
        expression: &Expr,
    ) -> Result<Option<Evaluation<CatalogType>>, CanonicalizeError> {
        self.proofs.check(expression)?;
        self.proofs
            .truth
            .expression(expression)
            .map_err(|error| CanonicalizeError::Unsupported(error.to_string()))
    }
}

/// The entry of `entries`, sorted by address, at `address`.
fn found<T>(entries: &[(usize, T)], address: usize) -> Option<&T> {
    entries.binary_search_by_key(&address, |(held, _)| *held).ok().map(|index| &entries[index].1)
}

/// Where `expression` sits in memory, which identifies it among the nodes of
/// the root.
fn address(expression: &Expr) -> usize {
    core::ptr::from_ref(expression).addr()
}
/// Walks the root, proving each node it meets.
struct Prover<'c, 'query, 'db, 'root, DB: DatabaseLike> {
    context: &'c ExpressionContext<'query, 'db, DB>,
    /// Whether the scope is one table, whose columns a bare name reaches
    /// outside any subquery.
    spells_columns: bool,
    /// How many queries nested in the root the walk is inside.
    depth: usize,
    proofs: SemanticProofs<'root, 'db, DB>,
}

impl<DB: DatabaseLike> Visitor for Prover<'_, '_, '_, '_, DB> {
    type Break = LookupError;

    fn pre_visit_query(&mut self, _query: &Query) -> ControlFlow<Self::Break> {
        self.depth += 1;
        ControlFlow::Continue(())
    }

    fn post_visit_query(&mut self, _query: &Query) -> ControlFlow<Self::Break> {
        self.depth -= 1;
        ControlFlow::Continue(())
    }

    fn pre_visit_expr(&mut self, expression: &Expr) -> ControlFlow<Self::Break> {
        match self.prove(expression) {
            Ok(()) => ControlFlow::Continue(()),
            Err(error) => ControlFlow::Break(error),
        }
    }
}
impl<DB: DatabaseLike> Prover<'_, '_, '_, '_, DB> {
    /// Records what `expression` proves.
    fn prove(&mut self, expression: &Expr) -> Result<(), LookupError> {
        let address = address(expression);
        self.proofs.nodes.push(address);
        match expression {
            Expr::Identifier(_) | Expr::CompoundIdentifier(_)
                if self.spells_columns && self.depth == 0 =>
            {
                if let Some((ColumnDefinition::Base { column, .. }, _)) =
                    self.context.reference(expression)?
                {
                    let stored = column.stored_column_name();
                    self.proofs.columns.push((address, Ident::with_quote('"', stored)));
                }
            }
            Expr::Function(_)
            | Expr::Cast { kind: CastKind::Cast | CastKind::DoubleColon, format: None, .. }
            | Expr::TypedString(_)
            | Expr::Interval(_)
                if self.stores_constant(expression)? =>
            {
                self.proofs.constants.push(address);
            }
            _ => {}
        }
        Ok(())
    }

    /// Whether PostgreSQL stores the literal's input conversion as a `Const`.
    fn stores_constant(&self, expression: &Expr) -> Result<bool, LookupError> {
        let target = match expression {
            Expr::Cast { expr, .. } if quoted(expr).is_some() => {
                self.context.type_of(expression)?
            }
            Expr::TypedString(typed)
                if !typed.uses_odbc_syntax
                    && matches!(typed.value.value, Value::SingleQuotedString(_)) =>
            {
                self.context.type_of(expression)?
            }
            Expr::Interval(interval) => return Ok(quoted(&interval.value).is_some()),
            Expr::Function(_) => {
                let Some(call) = self.context.call(expression)? else { return Ok(false) };
                let (CallResolution::Cast(target), [argument]) =
                    (call.resolution(), call.arguments())
                else {
                    return Ok(false);
                };
                return Ok(
                    quoted(argument).is_some() && stored_input_type(&PgType::from_target(target))
                );
            }
            _ => return Ok(false),
        };
        let OperandType::Known { type_name, typmod } = target else { return Ok(false) };
        let target = PgType::from_target(&type_name);
        Ok(stored_input_type(&target)
            && (typmod.is_none() || matches!(target, PgType::Catalog(BuiltinType::Interval(_)))))
    }
}

/// The text of `operand` when it is an untyped quoted literal under any
/// parentheses.
fn quoted(mut operand: &Expr) -> Option<&str> {
    loop {
        match operand {
            Expr::Nested(inner) => operand = inner,
            Expr::Value(ValueWithSpan { value: Value::SingleQuotedString(text), .. }) => {
                return Some(text);
            }
            _ => return None,
        }
    }
}

/// Whether input conversion targets a built-in type rather than a domain.
fn stored_input_type(target: &PgType) -> bool {
    match target {
        PgType::Catalog(_) => true,
        PgType::Array(element) => stored_input_type(element),
        PgType::Named(_) | PgType::Other(_) => false,
    }
}
