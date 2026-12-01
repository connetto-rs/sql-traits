//! The casts and constants PostgreSQL derives for an expression, as
//! sqlparser-canonicalize's [`SemanticContext`] reads them.

use alloc::{
    boxed::Box,
    string::{String, ToString},
    vec::Vec,
};
use core::ops::ControlFlow;

use sql_values::postgres::{
    CastTarget, CastValue, IntervalFields as ValueFields, IntervalTypmod, Literal, PgArray, PgUuid,
    cast_literal, cast_value,
};
use sqlparser::{
    ast::{
        Array, BinaryOperator, CastKind, DataType, Expr, Function, FunctionArg, FunctionArgExpr,
        FunctionArguments, Ident, InTarget, IntervalFields, ObjectNamePart, Query, UnaryOperator,
        Value, ValueWithSpan, Visitor,
    },
    dialect::PostgreSqlDialect,
    parser::Parser,
};
use sqlparser_canonicalize::{
    ArrayCoercions, CallCoercions, CanonicalizeError, Conversion, MembershipCoercions,
    MembershipElement, OperatorCoercions, PatternCoercions, QuantifiedCoercions,
    QuantifiedElements, QuantifiedOperand, RangeCoercions, SemanticContext,
};

use crate::{
    errors::LookupError,
    structs::{
        ArraySource, CallResolution, CoercionStep, ColumnDefinition, CommonTypeInput,
        CommonTypeResolution, DomainFacts, ExpressionContext, ExpressionScope, IdentifierCase,
        Operand, OperandEvidence, OperandType, OperatorApplication, OperatorResolution, TargetName,
        TypeFacts,
        expression_context::{Collapse, unparenthesized},
    },
    traits::{CastLike, ColumnLike, DatabaseLike, FunctionLike, TypeModifier},
    utils::{
        coercion::{Context, canonical, canonical_owned, facts},
        identifier_resolution::identifiers_match,
        object_name::PG_CATALOG,
        postgres_types::{PgType, parse_data_type},
        quote_identifier::quote_identifier,
        type_modifier,
        walk::walk,
    },
};

/// The rewrites PostgreSQL's deparse of one expression proves, built once
/// from the [`ExpressionContext`] of the expression.
///
/// A column reference outside any subquery of an expression a table scopes
/// is spelled by its stored name alone, as `pg_get_constraintdef` writes it.
/// A binary operation other than `AND` and `OR` whose operator PostgreSQL
/// selects spells each converted operand as the cast or the constant the
/// deparse writes. An untyped literal read as `int2`, `int4`, `int8`, `uuid`
/// or `interval` is the constant its input function makes of it, and a literal
/// read as another type and an operand relabelled, read as its domain's base
/// or converted by a cast function of one argument are cast to the type the
/// operator takes, a type outside `pg_catalog` only when the reading
/// session's `search_path` is known. A literal under `COLLATE` over a type
/// without a collation is the constant of its cast, as PostgreSQL drops the
/// `COLLATE`. A number under minus signs is the one constant the grammar
/// folds it into, cast as the deparse writes it when the operator converts
/// it. A `LIKE`, `ILIKE`
/// or `SIMILAR TO` match is the operator
/// PostgreSQL stores, its pattern under the escape function the grammar
/// inserts, and a `BETWEEN` range the comparisons with its bounds, when every
/// operand they convert is proved. An `IN` list is the `= ANY (ARRAY[...])`
/// and the comparisons PostgreSQL resolves it into, when the conversion of
/// every element into the array's element type is proved, an element of
/// another type cast to it as the deparse writes it. An `ANY`, `SOME` or
/// `ALL` comparison with an array spells the conversion of the tested
/// operand and of the array, an untyped literal read as the array of the
/// operator's element type, and of each element of an `ARRAY[...]`
/// constructor into its element type. The conversion of the array a
/// constructor, a cast over one or an `IN` list builds for the comparison is
/// pushed into the elements too, as PostgreSQL pushes the cast its deparse
/// writes over the constructor when it reads that deparse, so a literal
/// converted twice is spelled as a cast of its cast. A `[NOT] IN` or an
/// `ANY`, `SOME` or `ALL` comparison of one value with a subquery spells the
/// conversion of that value into the operator PostgreSQL selects between it
/// and the subquery's output, the subquery as written, and one of a row
/// constructor spells the conversion of each field into the operator
/// selected between it and the output column at its position. A call PostgreSQL
/// selects one function for spells each converted argument as the cast or
/// the constant the deparse writes, keeping its name, its written arguments
/// and their named notation, when every argument is proved and no `VARIADIC`
/// parameter collects them into an array. So do `NULLIF`, each argument
/// converted as its `=` converts it, and `COALESCE`, `GREATEST` and `LEAST`,
/// each argument converted into the type `select_common_type` picks for
/// them. A written cast of an untyped
/// literal to `int2`, `int4`, `int8` or `uuid`, or to an array of `bool`,
/// `int2`, `int4`, `int8`, `numeric`, `text`, `varchar`, `uuid` or `jsonb`,
/// is the constant PostgreSQL folds it into, a cast over it left as written,
/// and a typed string of
/// another type is the cast of its literal the grammar reads it as. A
/// written cast of an untyped literal to a domain, or a typed string of one,
/// is that literal read as the domain's base type under a cast to the
/// domain, as PostgreSQL stores it, the domain spelled only when the reading
/// session's `search_path` is known. An
/// interval literal or a cast of an untyped literal to `interval`, under any
/// chain of casts to `interval`, is the constant of the value it computes,
/// spelled under the default `IntervalStyle`, so
/// `(interval '90 minutes')::interval hour` is `'01:00:00'::interval hour`.
/// A cast to an array type over an `ARRAY[...]` constructor, wherever it
/// stands, is pushed into its elements as `transformArrayExpr` pushes it,
/// each element cast to the cast's element type and modifier, when the
/// conversion of every element is proved. A cast whose operand already has
/// the type and the type modifier it names is its operand, as
/// [`Self::identity_cast_operand`] answers. Every other node is left as
/// written.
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
/// let canonical = |check: &str| -> Result<String, Box<dyn std::error::Error>> {
///     let check = Parser::new(&PostgreSqlDialect {}).try_with_sql(check)?.parse_expr()?;
///     let proofs = SemanticProofs::for_expression(&check, &scope, &db, IdentifierCase::Folded)?;
///     Ok(canonicalizer.normalize_with_context(&proofs.view())?)
/// };
/// assert_eq!(
///     canonical("s IN ('a', 'b')")?,
///     canonical("(s = ANY (ARRAY['a'::text, 'b'::text]))")?
/// );
/// assert_eq!(canonical("t.i = '7'")?, canonical("(i = 7)")?);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Debug, Clone)]
pub struct SemanticProofs<'root> {
    root: &'root Expr,
    /// The address of every expression node of the root, sorted.
    nodes: Vec<usize>,
    /// The spelling of each proved column reference, by address.
    columns: Vec<(usize, Ident)>,
    /// The conversions of each proved binary operation, by address.
    operators: Vec<(usize, Coercions)>,
    /// The conversions of each proved `LIKE`, `ILIKE` or `SIMILAR TO` match,
    /// by address.
    patterns: Vec<(usize, Match)>,
    /// The conversions of the comparisons with the low and the high bound of
    /// each proved `BETWEEN` range, by address.
    ranges: Vec<(usize, (Coercions, Coercions))>,
    /// The resolution of each proved `IN` list, by address.
    memberships: Vec<(usize, Membership)>,
    /// The conversions of each proved `ANY`, `SOME` or `ALL` comparison and
    /// `[NOT] IN` subquery, by address.
    quantified: Vec<(usize, Quantified)>,
    /// The conversion of each argument of each proved call, in written
    /// order, by address.
    calls: Vec<(usize, Vec<Option<Spelled>>)>,
    /// The address of each cast PostgreSQL stores as its operand, sorted.
    identity_casts: Vec<usize>,
    /// The conversion of each element of each proved cast over an
    /// `ARRAY[...]` constructor, in element order, by address.
    constructor_casts: Vec<(usize, Vec<Option<Spelled>>)>,
    /// The constant PostgreSQL stores for each proved written cast of a
    /// literal, by address.
    constants: Vec<(usize, Expr)>,
}

/// A converted operand as PostgreSQL's deparse spells it.
#[derive(Debug, Clone)]
enum Spelled {
    /// Cast to this type.
    Cast(DataType),
    /// This constant in place of the literal.
    Constant(Box<Expr>),
}

impl Spelled {
    const fn conversion(&self) -> Conversion<'_> {
        match self {
            Self::Cast(target) => Conversion::Cast(target),
            Self::Constant(constant) => Conversion::Constant(constant),
        }
    }
}

/// The conversions of both operands of a binary operator.
#[derive(Debug, Clone)]
struct Coercions {
    left: Option<Spelled>,
    right: Option<Spelled>,
}

impl Coercions {
    fn borrowed(&self) -> OperatorCoercions<'_> {
        OperatorCoercions {
            left: self.left.as_ref().map(Spelled::conversion),
            right: self.right.as_ref().map(Spelled::conversion),
        }
    }
}

/// The conversions of a `LIKE`, `ILIKE` or `SIMILAR TO` match, the pattern
/// and the escape those of the escape function's arguments when PostgreSQL
/// calls one.
#[derive(Debug, Clone)]
struct Match {
    subject: Option<Spelled>,
    pattern: Option<Spelled>,
    escape: Option<Spelled>,
}

/// The resolution of an `IN` list.
#[derive(Debug, Clone)]
struct Membership {
    /// The array the list builds, when it builds one.
    array: Option<BuiltArray>,
    /// The resolution of each element, in list order.
    elements: Vec<Element>,
}

/// The array an `IN` list builds, its conversion pushed into its elements.
#[derive(Debug, Clone)]
struct BuiltArray {
    /// The conversion of the tested operand.
    left: Option<Spelled>,
}

/// How one `IN` list element is compared.
#[derive(Debug, Clone)]
enum Element {
    /// In the built array, with its conversion into the array's element type
    /// and the conversion of the array pushed into it.
    Array(Option<Spelled>),
    /// Compared on its own.
    Comparison(Coercions),
}

/// The conversions of an `ANY`, `SOME` or `ALL` comparison with an array or
/// a subquery.
#[derive(Debug, Clone)]
struct Quantified {
    /// The conversion of the tested operand.
    left: Tested,
    /// The conversion of the array the right operand yields, when it is no
    /// constructor that takes the conversion into its elements.
    array: Option<Spelled>,
    /// The conversions of the elements of the right operand.
    elements: Elements,
}

/// How the tested operand of an `ANY`, `SOME` or `ALL` comparison converts.
#[derive(Debug, Clone)]
enum Tested {
    /// As one value.
    Value(Option<Spelled>),
    /// Field by field, a row constructor compared with a subquery, in
    /// written order.
    Row(Vec<Option<Spelled>>),
}

/// How the elements of the right operand of an `ANY`, `SOME` or `ALL`
/// comparison convert.
#[derive(Debug, Clone)]
enum Elements {
    /// Only with the whole array.
    Whole,
    /// Each element of an `ARRAY[...]` constructor into its element type.
    Constructor(Vec<Option<Spelled>>),
    /// Each element of an `ARRAY[...]` constructor into the element type of
    /// the cast over it.
    PushedCast(Vec<Option<Spelled>>),
}

impl<'root> SemanticProofs<'root> {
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
    pub fn for_expression<'db, DB: DatabaseLike>(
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
    ///     let proofs =
    ///         SemanticProofs::for_expression_deparsed_on_path(&check, &scope, &db, case, path)?;
    ///     let canonicalizer = Canonicalizer::new(&PostgreSqlDialect {});
    ///     Ok::<_, Box<dyn std::error::Error>>(canonicalizer.normalize_with_context(&proofs.view())?)
    /// };
    /// let public = [("public", false)];
    /// assert_eq!(canonical("m <> 'sad'", &public)?, canonical("(m <> 'sad'::mood)", &public)?);
    /// assert_eq!(canonical("m <> 'sad'", &[])?, canonical("(m <> 'sad'::public.mood)", &[])?);
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn for_expression_deparsed_on_path<'db, DB: DatabaseLike, S: AsRef<str>>(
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
    fn prove<'db, DB: DatabaseLike>(
        expression: &'root Expr,
        scope: &ExpressionScope<'_, 'db, DB>,
        database: &'db DB,
        case: IdentifierCase,
        reader_path: Option<&[(&str, bool)]>,
    ) -> Result<Self, LookupError> {
        let context = ExpressionContext::for_expression(expression, scope, database, case)?;
        let mut prover = Prover {
            context: &context,
            database,
            reader_path,
            spells_columns: matches!(scope, ExpressionScope::Table(_)),
            depth: 0,
            proofs: Self {
                root: expression,
                nodes: Vec::new(),
                columns: Vec::new(),
                operators: Vec::new(),
                patterns: Vec::new(),
                ranges: Vec::new(),
                memberships: Vec::new(),
                quantified: Vec::new(),
                calls: Vec::new(),
                identity_casts: Vec::new(),
                constructor_casts: Vec::new(),
                constants: Vec::new(),
            },
        };
        if let ControlFlow::Break(error) = walk(expression, &mut prover) {
            return Err(error);
        }
        let mut proofs = prover.proofs;
        proofs.nodes.sort_unstable();
        proofs.columns.sort_unstable_by_key(|(address, _)| *address);
        proofs.operators.sort_unstable_by_key(|(address, _)| *address);
        proofs.patterns.sort_unstable_by_key(|(address, _)| *address);
        proofs.ranges.sort_unstable_by_key(|(address, _)| *address);
        proofs.memberships.sort_unstable_by_key(|(address, _)| *address);
        proofs.quantified.sort_unstable_by_key(|(address, _)| *address);
        proofs.calls.sort_unstable_by_key(|(address, _)| *address);
        proofs.identity_casts.sort_unstable();
        proofs.constructor_casts.sort_unstable_by_key(|(address, _)| *address);
        proofs.constants.sort_unstable_by_key(|(address, _)| *address);
        Ok(proofs)
    }

    /// Returns the proofs as the [`SemanticContext`] a canonicalizer reads.
    #[must_use]
    pub fn view(&self) -> SemanticProofView<'_> {
        let memberships = self
            .memberships
            .iter()
            .map(|(address, membership)| {
                let array = membership.array.as_ref().map(|built| {
                    ArrayCoercions {
                        left: built.left.as_ref().map(Spelled::conversion),
                        array: None,
                    }
                });
                let elements = membership
                    .elements
                    .iter()
                    .map(|element| {
                        match element {
                            Element::Array(conversion) => {
                                MembershipElement::Array(
                                    conversion.as_ref().map(Spelled::conversion),
                                )
                            }
                            Element::Comparison(coercions) => {
                                MembershipElement::Comparison(coercions.borrowed())
                            }
                        }
                    })
                    .collect();
                (*address, array, elements)
            })
            .collect();
        let quantified = self
            .quantified
            .iter()
            .filter_map(|(address, quantified)| {
                let (Elements::Constructor(elements) | Elements::PushedCast(elements)) =
                    &quantified.elements
                else {
                    return None;
                };
                Some((*address, borrowed(elements)))
            })
            .collect();
        let rows = self
            .quantified
            .iter()
            .filter_map(|(address, quantified)| {
                let Tested::Row(fields) = &quantified.left else { return None };
                Some((*address, borrowed(fields)))
            })
            .collect();
        let constructor_casts = self
            .constructor_casts
            .iter()
            .map(|(address, elements)| (*address, borrowed(elements)))
            .collect();
        let calls =
            self.calls.iter().map(|(address, arguments)| (*address, borrowed(arguments))).collect();
        SemanticProofView { proofs: self, memberships, quantified, rows, constructor_casts, calls }
    }

    /// Returns the operand of the cast `occurrence` when PostgreSQL stores the
    /// operand in place of the cast, and `None` when that is unproved.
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
    ///     let proofs = SemanticProofs::for_expression(&policy, &scope, &db, case)?;
    ///     let Expr::In { target: InTarget::Subquery(subquery), .. } = &policy else { unreachable!() };
    ///     let SetExpr::Select(select) = subquery.body.as_ref() else { unreachable!() };
    ///     let SelectItem::UnnamedExpr(cast) = &select.projection[0] else { unreachable!() };
    ///     let proved = proofs.identity_cast_operand(cast).expect("the cast is the policy's");
    ///     assert_eq!(proved.map(ToString::to_string).as_deref(), operand);
    /// }
    /// # Ok::<(), sql_traits::errors::Error>(())
    /// ```
    pub fn identity_cast_operand<'o>(
        &self,
        occurrence: &'o Expr,
    ) -> Result<Option<&'o Expr>, CanonicalizeError> {
        let address = self.check(occurrence)?;
        let Expr::Cast { expr: operand, .. } = occurrence else { return Ok(None) };
        Ok(self.identity_casts.binary_search(&address).is_ok().then_some(operand.as_ref()))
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
}

/// The [`SemanticContext`] of [`SemanticProofs`], which
/// [`SemanticProofs::view`] returns.
#[derive(Debug)]
pub struct SemanticProofView<'p> {
    proofs: &'p SemanticProofs<'p>,
    /// The array comparison and the element resolutions of each proved `IN`
    /// list, by address.
    memberships: Vec<(usize, Option<ArrayCoercions<'p>>, Vec<MembershipElement<'p>>)>,
    /// The element conversions of each proved `ANY`, `SOME` or `ALL`
    /// comparison with an `ARRAY[...]` constructor, by address.
    quantified: Vec<(usize, Vec<Option<Conversion<'p>>>)>,
    /// The field conversions of each proved comparison of a row constructor
    /// with a subquery, by address.
    rows: Vec<(usize, Vec<Option<Conversion<'p>>>)>,
    /// The element conversions of each proved cast over an `ARRAY[...]`
    /// constructor, by address.
    constructor_casts: Vec<(usize, Vec<Option<Conversion<'p>>>)>,
    /// The conversion of each argument of each proved call, by address.
    calls: Vec<(usize, Vec<Option<Conversion<'p>>>)>,
}

impl SemanticContext for SemanticProofView<'_> {
    fn expression(&self) -> &Expr {
        self.proofs.root
    }

    fn column_reference(&self, occurrence: &Expr) -> Result<Option<&[Ident]>, CanonicalizeError> {
        let address = self.proofs.check(occurrence)?;
        Ok(found(&self.proofs.columns, address).map(core::slice::from_ref))
    }

    fn operator_coercions(
        &self,
        occurrence: &Expr,
    ) -> Result<Option<OperatorCoercions<'_>>, CanonicalizeError> {
        let address = self.proofs.check(occurrence)?;
        Ok(found(&self.proofs.operators, address).map(Coercions::borrowed))
    }

    fn pattern_coercions(
        &self,
        occurrence: &Expr,
    ) -> Result<Option<PatternCoercions<'_>>, CanonicalizeError> {
        let address = self.proofs.check(occurrence)?;
        Ok(found(&self.proofs.patterns, address).map(|pattern| {
            PatternCoercions {
                subject: pattern.subject.as_ref().map(Spelled::conversion),
                pattern: pattern.pattern.as_ref().map(Spelled::conversion),
                escape: pattern.escape.as_ref().map(Spelled::conversion),
            }
        }))
    }

    fn range_coercions(
        &self,
        occurrence: &Expr,
    ) -> Result<Option<RangeCoercions<'_>>, CanonicalizeError> {
        let address = self.proofs.check(occurrence)?;
        Ok(found(&self.proofs.ranges, address)
            .map(|(low, high)| RangeCoercions { low: low.borrowed(), high: high.borrowed() }))
    }

    fn membership_coercions(
        &self,
        occurrence: &Expr,
    ) -> Result<Option<MembershipCoercions<'_>>, CanonicalizeError> {
        let address = self.proofs.check(occurrence)?;
        Ok(self.memberships.binary_search_by_key(&address, |(held, ..)| *held).ok().map(|index| {
            let (_, array, elements) = &self.memberships[index];
            MembershipCoercions { array: *array, elements }
        }))
    }

    fn quantified_coercions(
        &self,
        occurrence: &Expr,
    ) -> Result<Option<QuantifiedCoercions<'_>>, CanonicalizeError> {
        let address = self.proofs.check(occurrence)?;
        Ok(found(&self.proofs.quantified, address).map(|quantified| {
            let conversions = found(&self.quantified, address).map_or(&[][..], Vec::as_slice);
            let elements = match quantified.elements {
                Elements::Whole => QuantifiedElements::Whole,
                Elements::Constructor(_) => QuantifiedElements::Constructor(conversions),
                Elements::PushedCast(_) => QuantifiedElements::PushedCast(conversions),
            };
            let left = match &quantified.left {
                Tested::Value(left) => {
                    QuantifiedOperand::Value(left.as_ref().map(Spelled::conversion))
                }
                Tested::Row(_) => {
                    QuantifiedOperand::Row(
                        found(&self.rows, address).map_or(&[][..], Vec::as_slice),
                    )
                }
            };
            QuantifiedCoercions {
                left,
                elements,
                array: quantified.array.as_ref().map(Spelled::conversion),
            }
        }))
    }

    fn call_coercions(
        &self,
        occurrence: &Expr,
    ) -> Result<Option<CallCoercions<'_>>, CanonicalizeError> {
        let address = self.proofs.check(occurrence)?;
        Ok(found(&self.calls, address).map(|arguments| CallCoercions { arguments }))
    }

    fn literal_cast(&self, occurrence: &Expr) -> Result<Option<&Expr>, CanonicalizeError> {
        let address = self.proofs.check(occurrence)?;
        Ok(found(&self.proofs.constants, address))
    }

    fn identity_cast(&self, occurrence: &Expr) -> Result<bool, CanonicalizeError> {
        Ok(self.proofs.identity_cast_operand(occurrence)?.is_some())
    }

    fn constructor_cast(
        &self,
        occurrence: &Expr,
    ) -> Result<Option<&[Option<Conversion<'_>>]>, CanonicalizeError> {
        let address = self.proofs.check(occurrence)?;
        Ok(found(&self.constructor_casts, address).map(Vec::as_slice))
    }
}

/// The conversions `spelled` lends, in order.
fn borrowed(spelled: &[Option<Spelled>]) -> Vec<Option<Conversion<'_>>> {
    spelled.iter().map(|spelled| spelled.as_ref().map(Spelled::conversion)).collect()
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
    database: &'db DB,
    /// The `search_path` of the session reading the deparse, `None` when
    /// unknown.
    reader_path: Option<&'c [(&'c str, bool)]>,
    /// Whether the scope is one table, whose columns a bare name reaches
    /// outside any subquery.
    spells_columns: bool,
    /// How many queries nested in the root the walk is inside.
    depth: usize,
    proofs: SemanticProofs<'root>,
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
            Expr::BinaryOp { op, .. }
                if !matches!(op, BinaryOperator::And | BinaryOperator::Or) =>
            {
                let proved = self.operator(expression)?;
                self.proofs.operators.extend(proved.map(|coercions| (address, coercions)));
            }
            Expr::Like { .. } | Expr::ILike { .. } | Expr::SimilarTo { .. } => {
                let proved = self.pattern(expression)?;
                self.proofs.patterns.extend(proved.map(|pattern| (address, pattern)));
            }
            Expr::Between { .. } => {
                let proved = self.range(expression)?;
                self.proofs.ranges.extend(proved.map(|bounds| (address, bounds)));
            }
            Expr::In { expr: left, target: InTarget::List(list), global: false, .. } => {
                let proved = self.membership(expression, left, list)?;
                self.proofs.memberships.extend(proved.map(|membership| (address, membership)));
            }
            Expr::AnyOp { left, right, .. } | Expr::AllOp { left, right, .. } => {
                let proved = self.quantified(expression, left, right)?;
                self.proofs.quantified.extend(proved.map(|quantified| (address, quantified)));
            }
            Expr::In { expr: left, target: InTarget::Subquery(_), global: false, .. } => {
                let applications = self.context.operators(expression)?.unwrap_or_default();
                let proved = self.sublink(&applications, left);
                self.proofs.quantified.extend(proved.map(|quantified| (address, quantified)));
            }
            Expr::Function(function) => {
                let proved = self.call(expression, function)?;
                self.proofs.calls.extend(proved.map(|arguments| (address, arguments)));
                let constant = self.literal_cast(expression)?;
                self.proofs.constants.extend(constant.map(|constant| (address, constant)));
            }
            Expr::Cast {
                kind: CastKind::Cast | CastKind::DoubleColon,
                expr: operand,
                format: None,
                ..
            } => {
                let constant = self.literal_cast(expression)?;
                self.proofs.constants.extend(constant.map(|constant| (address, constant)));
                let proved = self.identity(expression, operand)?;
                self.proofs.identity_casts.extend(proved.then_some(address));
                if let Some(constructor) = cast_constructor(expression) {
                    let proved = self.constructed(expression, &constructor.elem, Form::Explicit)?;
                    self.proofs
                        .constructor_casts
                        .extend(proved.map(|elements| (address, elements)));
                }
            }
            Expr::TypedString(_) | Expr::Interval(_) => {
                let proved = self.literal_cast(expression)?;
                self.proofs.constants.extend(proved.map(|constant| (address, constant)));
            }
            _ => {}
        }
        Ok(())
    }

    /// Whether PostgreSQL stores `operand` in place of the cast `cast` of it,
    /// as `coerce_type` does when the operand has the cast's type and
    /// `coerce_type_typmod` when it has the cast's modifier.
    fn identity(&self, cast: &Expr, operand: &Expr) -> Result<bool, LookupError> {
        // `transformTypeCast` converts each element of a constructor instead.
        let mut written = operand;
        while let Expr::Nested(inner) = written {
            written = inner;
        }
        if matches!(written, Expr::Array(_)) {
            return Ok(false);
        }
        let OperandType::Known { type_name, typmod } = self.context.type_of(cast)? else {
            return Ok(false);
        };
        let target = PgType::from_target(&type_name);
        if facts(self.database, &target).is_none() {
            return Ok(false);
        }
        Ok(matches!(
            self.context.type_of(operand)?,
            OperandType::Known { type_name, typmod: held }
                if held == typmod && PgType::from_target(&type_name) == target
        ))
    }

    /// The constant PostgreSQL stores for `expression`, a written cast of an
    /// untyped literal as `::`, `CAST`, a typed string, an interval literal
    /// or a call PostgreSQL reads as a cast, or a chain of casts to
    /// `interval` over an interval, or `None` when it is no such cast or the
    /// constant is unproved. A cast to a domain is the constant of its base
    /// type under a cast to the domain, as [`Self::domain_constant`] reads
    /// it.
    ///
    /// A typed string whose value is not read here is the cast of its
    /// literal to the type as written, which PostgreSQL's grammar makes of
    /// it.
    fn literal_cast(&self, expression: &Expr) -> Result<Option<Expr>, LookupError> {
        if let Some(interval) = self.interval_literal_cast(expression)? {
            return Ok(interval.ok());
        }
        let written = |text, target: OperandType<'_>| {
            let OperandType::Known { type_name, typmod: None } = target else { return None };
            Some((text, PgType::from_target(&type_name)))
        };
        let cast = match expression {
            Expr::Cast { expr, .. } => {
                let Some(text) = quoted(expr) else { return Ok(None) };
                written(text, self.context.type_of(expression)?)
            }
            Expr::TypedString(typed) if !typed.uses_odbc_syntax => {
                let Value::SingleQuotedString(text) = &typed.value.value else { return Ok(None) };
                let read = written(text.as_str(), self.context.type_of(expression)?)
                    .and_then(|(text, target)| self.literal_input(&target, text));
                return Ok(match read {
                    Some(constant) => constant.ok(),
                    None => {
                        Some(Expr::Cast {
                            kind: CastKind::DoubleColon,
                            expr: Box::new(Expr::value(Value::SingleQuotedString(text.clone()))),
                            data_type: typed.data_type.clone(),
                            format: None,
                        })
                    }
                });
            }
            Expr::Function(_) => {
                let Some(call) = self.context.call(expression)? else { return Ok(None) };
                let (CallResolution::Cast(target), [argument]) =
                    (call.resolution(), call.arguments())
                else {
                    return Ok(None);
                };
                quoted(argument).map(|text| (text, PgType::from_target(target)))
            }
            _ => None,
        };
        let Some((text, target)) = cast else { return Ok(None) };
        Ok(self.literal_input(&target, text).and_then(Result::ok))
    }

    /// The constant of the interval `expression` computes, an interval
    /// literal or a cast to `interval` over an untyped literal or over
    /// another such cast, `None` for another expression, or [`Unproved`]
    /// when PostgreSQL refuses the literal or a modifier.
    ///
    /// Each length coercion is applied, as PostgreSQL reads its deparse
    /// `'01:30:00'::interval hour` of `(interval '90 minutes')::interval hour`
    /// back as `'01:00:00'::interval hour`.
    fn interval_literal_cast(
        &self,
        expression: &Expr,
    ) -> Result<Option<Result<Expr, Unproved>>, LookupError> {
        // The casts and the interval literal of the chain, from the outermost
        // in, typed only once it is known to end in a literal.
        let mut chain = Vec::new();
        let mut node = expression;
        let text = loop {
            chain.push(node);
            match node {
                Expr::Interval(interval) => {
                    let Expr::Value(ValueWithSpan {
                        value: Value::SingleQuotedString(text), ..
                    }) = interval.value.as_ref()
                    else {
                        return Ok(None);
                    };
                    break text.as_str();
                }
                Expr::Cast {
                    kind: CastKind::Cast | CastKind::DoubleColon,
                    expr: operand,
                    format: None,
                    ..
                } => {
                    if let Some(text) = quoted(operand) {
                        break text;
                    }
                    node = unparenthesized(operand);
                }
                _ => return Ok(None),
            }
        };
        let mut modifiers = Vec::with_capacity(chain.len());
        for node in chain {
            let OperandType::Known { type_name, typmod } = self.context.type_of(node)? else {
                return Ok(None);
            };
            if PgType::from_target(&type_name) != PgType::Catalog("interval") {
                return Ok(None);
            }
            modifiers.push(typmod);
        }
        Ok(Some(self.interval_constant(text, &modifiers)))
    }

    /// The constant of the untyped literal `text` read under the innermost of
    /// `modifiers`, the modifiers of the casts to `interval` over it from the
    /// outermost in, and coerced to each modifier outside it, as
    /// [`Self::interval_literal_cast`] reads it.
    fn interval_constant(&self, text: &str, modifiers: &[Option<i32>]) -> Result<Expr, Unproved> {
        let [outer @ .., read] = modifiers else { return Err(Unproved) };
        let mut value = interval_input(text, *read)?;
        for typmod in outer.iter().rev().flatten() {
            let target = CastTarget::Interval(interval_typmod(Some(*typmod))?);
            value = cast_value(value, target).ok().flatten().ok_or(Unproved)?;
        }
        let outermost = modifiers.first().copied().flatten();
        Ok(Expr::Cast {
            kind: CastKind::DoubleColon,
            expr: Box::new(Expr::value(Value::SingleQuotedString(value.to_string()))),
            data_type: self.modified(&PgType::Catalog("interval"), outermost).ok_or(Unproved)?,
            format: None,
        })
    }

    /// The conversions of the binary operation `expression`, `None` when one
    /// is unproved.
    fn operator(&self, expression: &Expr) -> Result<Option<Coercions>, LookupError> {
        let applications = self.context.operators(expression)?.unwrap_or_default();
        let [application] = applications.as_slice() else { return Ok(None) };
        Ok(self.applied(application))
    }

    /// The conversions of `application` to two operand nodes, `None` when
    /// one is unproved.
    fn applied(&self, application: &OperatorApplication<'_, '_, DB>) -> Option<Coercions> {
        let (Some(left), Operand::Node(right), OperatorResolution::Selected(selected)) =
            (application.left(), application.right(), application.resolution())
        else {
            return None;
        };
        self.coercions(selected.left(), left, selected.right(), right)
    }

    /// The conversions of the `LIKE`, `ILIKE` or `SIMILAR TO` match
    /// `expression`, `None` when one is unproved.
    fn pattern(&self, expression: &Expr) -> Result<Option<Match>, LookupError> {
        let applications = self.context.operators(expression)?.unwrap_or_default();
        let [application] = applications.as_slice() else { return Ok(None) };
        let (Some(subject), OperatorResolution::Selected(selected)) =
            (application.left(), application.resolution())
        else {
            return Ok(None);
        };
        let subject = selected.left().map(|evidence| self.spelled(evidence, subject));
        let (pattern, escape) = match application.right() {
            Operand::Node(pattern) => (self.spelled(selected.right(), pattern), Ok(None)),
            // The escape function's result is the operator's operand as it
            // is, its arguments converted to its parameters.
            Operand::Call(call) if selected.right().conversion().is_empty() => {
                let CallResolution::Selected(function) = call.resolution() else { return Ok(None) };
                let mut arguments = function
                    .arguments()
                    .iter()
                    .zip(call.arguments())
                    .map(|(argument, written)| self.spelled(argument.evidence(), written));
                (arguments.next().unwrap_or(Ok(None)), arguments.next().unwrap_or(Ok(None)))
            }
            _ => return Ok(None),
        };
        let (Some(Ok(subject)), Ok(pattern), Ok(escape)) = (subject, pattern, escape) else {
            return Ok(None);
        };
        Ok(Some(Match { subject, pattern, escape }))
    }

    /// The conversions of the comparisons with the low and the high bound of
    /// the `BETWEEN` range `expression`, `None` when one is unproved.
    fn range(&self, expression: &Expr) -> Result<Option<(Coercions, Coercions)>, LookupError> {
        let applications = self.context.operators(expression)?.unwrap_or_default();
        let [low, high] = applications.as_slice() else { return Ok(None) };
        Ok(self.applied(low).zip(self.applied(high)))
    }

    /// The conversion of each written argument of the call `expression` of
    /// `function`, in written order, `None` when one is unproved, when no
    /// one function is selected or when a `VARIADIC` parameter collects the
    /// arguments into an array, which the deparse writes as one. An
    /// expression PostgreSQL's grammar writes like a call converts as
    /// [`Self::conditional`] has it.
    fn call(
        &self,
        expression: &Expr,
        function: &Function,
    ) -> Result<Option<Vec<Option<Spelled>>>, LookupError> {
        let FunctionArguments::List(list) = &function.args else { return Ok(None) };
        let Some(call) = self.context.call(expression)? else {
            return self.conditional(expression);
        };
        let CallResolution::Selected(selected) = call.resolution() else { return Ok(None) };
        // `WITHIN GROUP` orderings and the `*` of `count(*)` are not written
        // arguments of the list.
        if selected.variadic().is_some() || selected.arguments().len() != list.args.len() {
            return Ok(None);
        }
        Ok(selected
            .arguments()
            .iter()
            .zip(call.arguments())
            .map(|(argument, written)| self.spelled(argument.evidence(), written).ok())
            .collect())
    }

    /// The conversion of each argument of the `NULLIF`, `COALESCE`,
    /// `GREATEST` or `LEAST` expression `expression`, `None` for another node
    /// or when one is unproved.
    fn conditional(&self, expression: &Expr) -> Result<Option<Vec<Option<Spelled>>>, LookupError> {
        if let Some(application) = self.context.common_type(expression)? {
            let CommonTypeResolution::Selected { inputs, .. } = application.resolution() else {
                return Ok(None);
            };
            return Ok(application
                .inputs()
                .iter()
                .zip(inputs)
                .map(|(input, evidence)| {
                    let CommonTypeInput::Expression(argument) = input else { return None };
                    self.spelled(evidence, argument).ok()
                })
                .collect());
        }
        Ok(self.operator(expression)?.map(|Coercions { left, right }| Vec::from([left, right])))
    }

    /// The conversions of `left` and `right` as `left_evidence` and
    /// `right_evidence` have them, `None` when one is unproved.
    fn coercions(
        &self,
        left_evidence: Option<&OperandEvidence<'_, DB>>,
        left: &Expr,
        right_evidence: &OperandEvidence<'_, DB>,
        right: &Expr,
    ) -> Option<Coercions> {
        Some(Coercions {
            left: self.spelled(left_evidence?, left).ok()?,
            right: self.spelled(right_evidence, right).ok()?,
        })
    }

    /// The resolution of the `IN` list `expression`, testing `left` against
    /// `list`, `None` when part of it is unproved.
    fn membership(
        &self,
        expression: &Expr,
        left: &Expr,
        list: &[Expr],
    ) -> Result<Option<Membership>, LookupError> {
        let Some(applications) = self.context.operators(expression)? else { return Ok(None) };
        let mut array = None;
        let mut built: &[&Expr] = &[];
        let mut separate = Vec::new();
        for application in &applications {
            let OperatorResolution::Selected(selected) = application.resolution() else {
                return Ok(None);
            };
            let right = application.right();
            if let Operand::Any(ArraySource::Built(elements))
            | Operand::All(ArraySource::Built(elements)) = right
            {
                // An unproved array leaves its elements unresolved.
                let coercions = self.array_coercions(selected.left(), left, selected.right());
                built = if coercions.is_some() { elements } else { &[] };
                array = coercions;
                continue;
            }
            let Operand::Node(element) = right else { return Ok(None) };
            let coercions = self.coercions(selected.left(), left, selected.right(), element);
            separate.push((address(element), coercions));
        }
        let common = match built {
            [] => None,
            built => self.common_type(left, built)?,
        };
        let target = array.as_ref().and_then(|(_, target)| target.as_ref());
        let Ok(pushed) = self.cast_to(target) else { return Ok(None) };
        let mut elements = Vec::with_capacity(list.len());
        for element in list {
            let resolution = if built.iter().any(|held| core::ptr::eq(*held, element)) {
                let common = common.as_ref().map(|common| (common, None));
                self.array_element(common, element, Form::Implicit)?
                    .and_then(|conversion| pushed_into(conversion, element, pushed.as_ref()))
                    .ok()
                    .map(Element::Array)
            } else {
                let address = address(element);
                separate
                    .iter()
                    .position(|(held, _)| *held == address)
                    .and_then(|index| separate.swap_remove(index).1)
                    .map(Element::Comparison)
            };
            let Some(resolution) = resolution else { return Ok(None) };
            elements.push(resolution);
        }
        Ok(Some(Membership { array: array.map(|(left, _)| BuiltArray { left }), elements }))
    }

    /// The conversions of the `ANY`, `SOME` or `ALL` comparison `expression`
    /// of `left` with the array or the subquery `right`, `None` when one is
    /// unproved.
    fn quantified(
        &self,
        expression: &Expr,
        left: &Expr,
        right: &Expr,
    ) -> Result<Option<Quantified>, LookupError> {
        let applications = self.context.operators(expression)?.unwrap_or_default();
        if let [first, ..] = applications.as_slice()
            && let Operand::Output { .. } = first.right()
        {
            return Ok(self.sublink(&applications, left));
        }
        let [application] = applications.as_slice() else { return Ok(None) };
        let (
            OperatorResolution::Selected(selected),
            Operand::Any(ArraySource::Node(_)) | Operand::All(ArraySource::Node(_)),
        ) = (application.resolution(), application.right())
        else {
            return Ok(None);
        };
        let right = unparenthesized(right);
        if let [CoercionStep::LiteralInput { type_name }] = selected.right().conversion() {
            let Some(Ok(converted)) = selected.left().map(|evidence| self.spelled(evidence, left))
            else {
                return Ok(None);
            };
            // An untyped literal is read as the array of the element type
            // the operator takes.
            let array = PgType::from_target(type_name).array();
            return Ok(self.literal(&array, None, right).map(|array| {
                Quantified {
                    left: Tested::Value(converted),
                    array: Some(array),
                    elements: Elements::Whole,
                }
            }));
        }
        let Some((converted, target)) =
            self.array_coercions(selected.left(), left, selected.right())
        else {
            return Ok(None);
        };
        let (constructed, form) = if let Expr::Array(constructor) = right {
            (constructor, Form::Implicit)
        } else if let Some(constructor) = cast_constructor(right) {
            (constructor, Form::Explicit)
        } else {
            let Ok(cast) = self.cast_to(target.map(PgType::array).as_ref()) else {
                return Ok(None);
            };
            let array = Quantified {
                left: Tested::Value(converted),
                array: cast.map(Spelled::Cast),
                elements: Elements::Whole,
            };
            return Ok(Some(array));
        };
        let Ok(pushed) = self.cast_to(target.as_ref()) else { return Ok(None) };
        let Some(conversions) = self.constructed(right, &constructed.elem, form)? else {
            return Ok(None);
        };
        let Ok(conversions) = conversions
            .into_iter()
            .zip(&constructed.elem)
            .map(|(conversion, element)| pushed_into(conversion, element, pushed.as_ref()))
            .collect::<Result<Vec<_>, _>>()
        else {
            return Ok(None);
        };
        let elements = match form {
            Form::Implicit => Elements::Constructor(conversions),
            Form::Explicit => Elements::PushedCast(conversions),
        };
        Ok(Some(Quantified { left: Tested::Value(converted), array: None, elements }))
    }

    /// The conversion of `left` that `applications`, comparing it with each
    /// row of a subquery, apply, `None` when one is unproved. A row
    /// constructor converts field by field, each field as the application
    /// with the output column at its position converts it. The deparse
    /// writes the subquery as it stands and converts only the tested
    /// operand.
    fn sublink(
        &self,
        applications: &[OperatorApplication<'_, '_, DB>],
        left: &Expr,
    ) -> Option<Quantified> {
        let converted = |application: &OperatorApplication<'_, '_, DB>, operand: &Expr| {
            let (OperatorResolution::Selected(selected), Operand::Output { .. }, Some(tested)) =
                (application.resolution(), application.right(), application.left())
            else {
                return None;
            };
            if !core::ptr::eq(tested, operand) {
                return None;
            }
            self.spelled(selected.left()?, operand).ok()
        };
        let tested = if let [application] = applications
            && application.left().is_some_and(|tested| core::ptr::eq(tested, left))
        {
            Tested::Value(converted(application, left)?)
        } else {
            let fields = row_fields(left)?;
            if fields.is_empty() || fields.len() != applications.len() {
                return None;
            }
            let fields = applications
                .iter()
                .zip(fields)
                .map(|(application, field)| converted(application, field))
                .collect::<Option<Vec<_>>>()?;
            Tested::Row(fields)
        };
        Some(Quantified { left: tested, array: None, elements: Elements::Whole })
    }

    /// The cast to `target` as the deparse spells it, `None` without a
    /// target, or [`Unproved`] when the spelling is unknown.
    fn cast_to(&self, target: Option<&PgType>) -> Result<Option<DataType>, Unproved> {
        target.map(|target| self.deparsed(target).ok_or(Unproved)).transpose()
    }

    /// The conversion of each of `elements` into the element type and the
    /// modifier of the array `array` builds of them, under `form`, `None`
    /// when one is unproved. A nested constructor stays unproved, since
    /// PostgreSQL converts the elements inside it.
    fn constructed(
        &self,
        array: &Expr,
        elements: &[Expr],
        form: Form,
    ) -> Result<Option<Vec<Option<Spelled>>>, LookupError> {
        let element_type = self.context.element_type_of(array)?;
        let OperandType::Known { type_name, typmod } = element_type else { return Ok(None) };
        let mut conversions = Vec::with_capacity(elements.len());
        for element in elements {
            if matches!(unparenthesized(element), Expr::Array(_)) {
                return Ok(None);
            }
            let Ok(conversion) = self.array_element(Some((&type_name, typmod)), element, form)?
            else {
                return Ok(None);
            };
            conversions.push(conversion);
        }
        Ok(Some(conversions))
    }

    /// The conversion of `left` and the element type PostgreSQL converts the
    /// array an `IN` list builds or an `ANY`, `SOME` or `ALL` comparison
    /// reads into, as the evidence of the array comparison has them, `None`
    /// when one is unproved.
    fn array_coercions(
        &self,
        left_evidence: Option<&OperandEvidence<'_, DB>>,
        left: &Expr,
        elements: &OperandEvidence<'_, DB>,
    ) -> Option<(Option<Spelled>, Option<PgType>)> {
        let converted = self.spelled(left_evidence?, left).ok()?;
        let target = match elements.conversion() {
            [] => None,
            steps => {
                self.converts(steps, Form::Implicit).then_some(())?;
                Some(PgType::from_target(elements.target()))
            }
        };
        Some((converted, target))
    }

    /// The element type of the array PostgreSQL builds of `built`, the
    /// elements of an `IN` list testing `left`.
    fn common_type(
        &self,
        left: &Expr,
        built: &[&Expr],
    ) -> Result<Option<TargetName<'static>>, LookupError> {
        let common = self.context.collapse(left, built)?;
        let Collapse::Into(OperandType::Known { type_name, .. }) = common else { return Ok(None) };
        Ok(Some(type_name.into_owned()))
    }

    /// The conversion of `element` into `common`, the element type and the
    /// modifier of the array it is built into, as `transformAExprIn` and
    /// `transformArrayExpr` coerce it under `form`.
    fn array_element(
        &self,
        common: Option<(&TargetName<'_>, Option<i32>)>,
        element: &Expr,
        form: Form,
    ) -> Result<Result<Option<Spelled>, Unproved>, LookupError> {
        let Some(common) = common else { return Ok(Err(Unproved)) };
        let context = match form {
            Form::Implicit => Context::Implicit,
            Form::Explicit => Context::Explicit,
        };
        let evidence = self.context.element_evidence(element, common, context)?;
        Ok(evidence.map_or(Err(Unproved), |evidence| self.spelled_as(&evidence, element, form)))
    }

    /// The spelling of `operand` converted implicitly as `evidence` has it,
    /// `None` when there is no conversion.
    fn spelled(
        &self,
        evidence: &OperandEvidence<'_, DB>,
        operand: &Expr,
    ) -> Result<Option<Spelled>, Unproved> {
        self.spelled_as(evidence, operand, Form::Implicit)
    }

    /// The spelling of `operand` converted under `form` as `evidence` has
    /// it, the cast carrying the modifier a final length coercion applies,
    /// `None` when there is no conversion.
    fn spelled_as(
        &self,
        evidence: &OperandEvidence<'_, DB>,
        operand: &Expr,
        form: Form,
    ) -> Result<Option<Spelled>, Unproved> {
        let (steps, typmod) = match evidence.conversion() {
            [steps @ .., CoercionStep::LengthCoercion { typmod, .. }] => (steps, Some(*typmod)),
            steps => (steps, None),
        };
        let target = PgType::from_target(evidence.target());
        if let Some((pg_type, constant)) = folded(operand)? {
            if steps.is_empty() && typmod.is_none() {
                return (target == pg_type)
                    .then(|| Some(Spelled::Constant(Box::new(constant))))
                    .ok_or(Unproved);
            }
            // A converted constant is spelled as a cast of its own cast.
            let cast = self.converts(steps, form).then(|| self.modified(&target, typmod));
            let cast = cast.flatten().ok_or(Unproved)?;
            let constant = Expr::Cast {
                kind: CastKind::DoubleColon,
                expr: Box::new(Expr::Nested(Box::new(constant))),
                data_type: cast,
                format: None,
            };
            return Ok(Some(Spelled::Constant(Box::new(constant))));
        }
        let spelled = match steps {
            [] if typmod.is_none() => return Ok(None),
            // The deparse writes the constant of a written literal cast with
            // the modifier in place of the cast's own type, which no
            // conversion spells.
            [] if unmodified_literal_cast(operand) => None,
            [] => self.modified(&target, typmod).map(Spelled::Cast),
            [CoercionStep::LiteralInput { type_name }] => {
                self.literal(&PgType::from_target(type_name), typmod, operand)
            }
            steps => {
                let cast = self.converts(steps, form).then(|| self.modified(&target, typmod));
                cast.flatten().map(Spelled::Cast)
            }
        };
        spelled.map(Some).ok_or(Unproved)
    }

    /// Whether `steps` read a value as its domain's base, relabel it or
    /// convert it by a cast function of one argument, or under
    /// [`Form::Explicit`] by the output and the input functions, which the
    /// deparse writes as one cast to the target.
    fn converts(&self, steps: &[CoercionStep<'_, DB>], form: Form) -> bool {
        let single = |step: &CoercionStep<'_, DB>| {
            match step {
                CoercionStep::Relabel(_) => true,
                CoercionStep::Function(cast) => {
                    cast.function(self.database).is_some_and(|function| {
                        function.argument_type_names(self.database).count() == 1
                    })
                }
                CoercionStep::InOut(_) | CoercionStep::AutomaticInOut { .. } => {
                    form == Form::Explicit
                }
                _ => false,
            }
        };
        let rest =
            if let [CoercionStep::DomainToBase { .. }, rest @ ..] = steps { rest } else { steps };
        !steps.is_empty() && rest.len() <= 1 && rest.iter().all(single)
    }

    /// The untyped literal `operand` read as `target` carrying `typmod`: the
    /// constant its input function makes of it for a type
    /// [`Self::input_constant`] reads, and a cast to `target` otherwise, or
    /// `None` for text that input refuses or a target the deparse spells
    /// differently.
    ///
    /// A `COLLATE` over the literal takes the cast under it, and a target
    /// without a collation drops it, leaving the constant of the cast. A
    /// collated literal input reads as a collatable constant stays unproved,
    /// since the constant would drop the collation. Under a modifier only a
    /// string type is spelled, whose constant the deparse writes as the
    /// literal's text.
    fn literal(&self, target: &PgType, typmod: Option<i32>, operand: &Expr) -> Option<Spelled> {
        let (written, collated) = written_literal(operand);
        if let Expr::Value(ValueWithSpan { value: Value::SingleQuotedString(text), .. }) = written
            && typmod.is_none()
            && let Some(constant) = self.input_constant(target, text)
        {
            if collated && facts(self.database, target)?.collation().is_some() {
                return None;
            }
            return constant.ok().map(|constant| Spelled::Constant(Box::new(constant)));
        }
        if typmod.is_some()
            && !matches!(*canonical(self.database, target), PgType::Catalog("bpchar" | "varchar"))
        {
            return None;
        }
        let cast = self.modified(target, typmod)?;
        if collated && facts(self.database, target)?.collation().is_none() {
            let constant = Expr::Cast {
                kind: CastKind::DoubleColon,
                expr: Box::new(written.clone()),
                data_type: cast,
                format: None,
            };
            return Some(Spelled::Constant(Box::new(constant)));
        }
        Some(Spelled::Cast(cast))
    }

    /// The constant the untyped literal `text` cast to `target` is, as
    /// [`Self::input_constant`] reads it, or for a domain as
    /// [`Self::domain_constant`] reads it, `None` for a type whose input is
    /// not read here.
    fn literal_input(&self, target: &PgType, text: &str) -> Option<Result<Expr, Unproved>> {
        let domain = canonical(self.database, target);
        match facts(self.database, &domain).and_then(TypeFacts::into_domain) {
            Some(facts) => Some(self.domain_constant(&domain, facts, text)),
            None => self.input_constant(target, text),
        }
    }

    /// The expression `coerce_type` makes of the untyped literal `text` cast
    /// to the canonical `domain` that `facts` describe, as
    /// `get_coercion_expr` writes it: the constant of the base type, nested
    /// domains followed, under a cast to the domain. The base reads the
    /// literal without the domain's modifier, save `interval`, whose input
    /// takes it, and a base whose input is not read here keeps the literal's
    /// text. [`Unproved`] for text the input refuses or a type whose spelling
    /// is unknown.
    fn domain_constant(
        &self,
        domain: &PgType,
        facts: DomainFacts<'_>,
        text: &str,
    ) -> Result<Expr, Unproved> {
        let typmod = facts.base_typmod();
        let base = canonical_owned(self.database, PgType::from_target(&facts.into_base()));
        let constant = if base == PgType::Catalog("interval") {
            self.interval_constant(text, &[typmod])?
        } else {
            match self.input_constant(&base, text) {
                Some(constant) => constant?,
                None => self.quoted_constant(&base, text.to_string())?,
            }
        };
        Ok(Expr::Cast {
            kind: CastKind::DoubleColon,
            expr: Box::new(Expr::Nested(Box::new(constant))),
            data_type: self.deparsed(domain).ok_or(Unproved)?,
            format: None,
        })
    }

    /// The constant the input function of `target` makes of the untyped
    /// literal `text`, as `get_const_expr` writes it, `None` for a type whose
    /// input is not read here and [`Unproved`] for text the input refuses
    /// or a `uuid` or an `interval` the reading session spells otherwise. An
    /// array is read for an element type whose output no session setting
    /// changes.
    fn input_constant(&self, target: &PgType, text: &str) -> Option<Result<Expr, Unproved>> {
        match target {
            PgType::Catalog(name @ ("int2" | "int4" | "int8")) => {
                integer_constant(name, text).map(Ok)
            }
            PgType::Catalog("uuid") => {
                let uuid = PgUuid::parse(text).map_err(|_| Unproved);
                Some(uuid.and_then(|uuid| self.quoted_constant(target, uuid.to_string())))
            }
            PgType::Catalog("interval") => {
                let span = interval_input(text, None).map(|span| span.to_string());
                Some(span.and_then(|span| self.quoted_constant(target, span)))
            }
            PgType::Array(element) => {
                let element = match **element {
                    PgType::Catalog("bool") => CastTarget::Boolean,
                    PgType::Catalog("int2") => CastTarget::Smallint,
                    PgType::Catalog("int4") => CastTarget::Integer,
                    PgType::Catalog("int8") => CastTarget::Bigint,
                    PgType::Catalog("numeric") => CastTarget::Numeric(None),
                    PgType::Catalog("text") => CastTarget::Text,
                    PgType::Catalog("varchar") => CastTarget::Varchar(None),
                    PgType::Catalog("uuid") => CastTarget::Uuid,
                    PgType::Catalog("jsonb") => CastTarget::Jsonb,
                    _ => return None,
                };
                let array = PgArray::parse(text, element).map_err(|_| Unproved);
                Some(array.and_then(|array| self.quoted_constant(target, array.to_string())))
            }
            _ => None,
        }
    }

    /// The constant of `target` whose output is `text`, as `get_const_expr`
    /// writes it.
    fn quoted_constant(&self, target: &PgType, text: String) -> Result<Expr, Unproved> {
        let data_type = self.deparsed(target).ok_or(Unproved)?;
        Ok(Expr::Cast {
            kind: CastKind::DoubleColon,
            expr: Box::new(Expr::value(Value::SingleQuotedString(text))),
            data_type,
            format: None,
        })
    }

    /// The type `pg_type` carrying `typmod`, spelled as
    /// `format_type_with_typemod` spells it in the reading session, or `None`
    /// when that spelling is unknown. A modifier is spelled only on
    /// `bpchar`, `varchar`, `numeric` and `interval`.
    fn modified(&self, pg_type: &PgType, typmod: Option<i32>) -> Option<DataType> {
        let Some(typmod) = typmod else { return self.deparsed(pg_type) };
        let canonical = canonical(self.database, pg_type);
        self.spelling(&canonical)?;
        if *canonical == PgType::Catalog("interval") {
            return type_modifier::interval_qualifier(typmod)
                .map(|(fields, precision)| DataType::Interval { fields, precision });
        }
        // `VARHDRSZ` precedes the length and the precision.
        let declared = typmod.checked_sub(4)?;
        let spelling = match *canonical {
            PgType::Catalog("bpchar") => format!("character({declared})"),
            PgType::Catalog("varchar") => format!("character varying({declared})"),
            PgType::Catalog("numeric") => {
                // The scale is an 11-bit signed number under the precision.
                let scale = ((declared & 0x7ff) ^ 1024) - 1024;
                format!("numeric({},{scale})", (declared >> 16) & 0xffff)
            }
            _ => return None,
        };
        parse_data_type(&spelling)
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
            PgType::Catalog(name) => {
                let hidden = self.reader_path.is_some_and(|path| {
                    self.first_holder(path, name).is_some_and(|(schema, quoted)| {
                        !identifiers_match(schema, quoted, PG_CATALOG, false)
                    })
                });
                if hidden { None } else { catalog_spelling(name) }
            }
            named => {
                let (PgType::Named(name), Some(path)) = (named, self.reader_path) else {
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
    fn first_holder<'p>(&self, path: &'p [(&'p str, bool)], name: &str) -> Option<(&'p str, bool)> {
        let catalog = path
            .iter()
            .any(|&(schema, quoted)| identifiers_match(schema, quoted, PG_CATALOG, false));
        (!catalog).then_some((PG_CATALOG, false)).into_iter().chain(path.iter().copied()).find(
            |&(schema, quoted)| {
                let qualified = TargetName::new(name, true).with_schema(schema, quoted);
                self.database.type_facts(qualified).is_some()
            },
        )
    }
}

/// A conversion no rewrite is proved for.
struct Unproved;

/// How PostgreSQL applies a conversion, which decides the casts it may take
/// and the ones its deparse writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Form {
    /// Unasked, to an operand, an argument or an element of a built array.
    Implicit,
    /// As a written cast asks it, to each element of the `ARRAY[...]`
    /// constructor the cast is pushed into.
    Explicit,
}

/// The spelling of `element`, converted by `conversion` into the element
/// type of the constructor holding it, under the cast to `pushed` that
/// PostgreSQL pushes into it when it reads the cast its deparse writes over
/// the constructor.
///
/// A literal converted twice is the constant of the cast of its conversion,
/// and any other element converted twice stays [`Unproved`], as does a
/// collated literal, whose collation the constant would drop.
fn pushed_into(
    conversion: Option<Spelled>,
    element: &Expr,
    pushed: Option<&DataType>,
) -> Result<Option<Spelled>, Unproved> {
    let Some(pushed) = pushed else { return Ok(conversion) };
    let Some(conversion) = conversion else { return Ok(Some(Spelled::Cast(pushed.clone()))) };
    let (written, collated) = written_literal(element);
    if collated || !matches!(written, Expr::Value(_)) {
        return Err(Unproved);
    }
    let inner = match conversion {
        Spelled::Constant(constant) => *constant,
        Spelled::Cast(data_type) => {
            Expr::Cast {
                kind: CastKind::DoubleColon,
                expr: Box::new(written.clone()),
                data_type,
                format: None,
            }
        }
    };
    let constant = Expr::Cast {
        kind: CastKind::DoubleColon,
        expr: Box::new(Expr::Nested(Box::new(inner))),
        data_type: pushed.clone(),
        format: None,
    };
    Ok(Some(Spelled::Constant(Box::new(constant))))
}

/// The fields of the row constructor `left`, `(a, b)` or `ROW(a, b)` called
/// by its unquoted, unqualified name, as the grammar's `ROW` reads them,
/// positionally and without ODBC braces, `None` for any other operand.
fn row_fields(left: &Expr) -> Option<Vec<&Expr>> {
    match unparenthesized(left) {
        Expr::Tuple(fields) => Some(fields.iter().collect()),
        Expr::Function(Function {
            name,
            uses_odbc_syntax: false,
            args: FunctionArguments::List(list),
            ..
        }) => {
            let [ObjectNamePart::Identifier(Ident { value, quote_style: None, .. })] =
                name.0.as_slice()
            else {
                return None;
            };
            if !value.eq_ignore_ascii_case("row") {
                return None;
            }
            list.args
                .iter()
                .map(|argument| {
                    match argument {
                        FunctionArg::Unnamed(FunctionArgExpr::Expr(field)) => Some(field),
                        _ => None,
                    }
                })
                .collect()
        }
        _ => None,
    }
}

/// Whether `operand` is a written cast of a literal declaring no modifier,
/// which PostgreSQL reads as a constant of the cast's type.
fn unmodified_literal_cast(operand: &Expr) -> bool {
    let data_type = match unparenthesized(operand) {
        Expr::Cast { expr, data_type, .. } if matches!(unparenthesized(expr), Expr::Value(_)) => {
            data_type
        }
        Expr::TypedString(typed) => &typed.data_type,
        _ => return false,
    };
    !matches!(type_modifier::declared(data_type), Some(TypeModifier::Modified(_)))
}

/// The `ARRAY[...]` constructor under the cast to an array type `expression`
/// writes, which PostgreSQL pushes into the constructor's elements.
fn cast_constructor(expression: &Expr) -> Option<&Array> {
    let Expr::Cast {
        kind: CastKind::Cast | CastKind::DoubleColon,
        expr,
        data_type: DataType::Array(_),
        format: None,
    } = expression
    else {
        return None;
    };
    match unparenthesized(expr) {
        Expr::Array(constructor) => Some(constructor),
        _ => None,
    }
}

/// The literal under the parentheses and `COLLATE` clauses of `operand`, and
/// whether a `COLLATE` holds it.
fn written_literal(operand: &Expr) -> (&Expr, bool) {
    let mut collated = false;
    let mut node = operand;
    loop {
        match node {
            Expr::Nested(inner) => node = inner,
            Expr::Collate { expr, .. } => {
                collated = true;
                node = expr;
            }
            written => return (written, collated),
        }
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

/// The interval `interval_in` reads the untyped literal `text` as under the
/// modifier `typmod`, which `coerce_type` hands it, or [`Unproved`] for text
/// the input refuses or a modifier `intervaltypmodin` never makes.
fn interval_input(text: &str, typmod: Option<i32>) -> Result<CastValue, Unproved> {
    let target = CastTarget::Interval(interval_typmod(typmod)?);
    cast_literal(Literal::Quoted(text), target).map_err(|_| Unproved)
}

/// The interval modifier `typmod` as sql-values reads it, or [`Unproved`]
/// for a modifier `intervaltypmodin` never makes.
fn interval_typmod(typmod: Option<i32>) -> Result<IntervalTypmod, Unproved> {
    let Some(typmod) = typmod else { return Ok(IntervalTypmod::default()) };
    let (fields, precision) = type_modifier::interval_qualifier(typmod).ok_or(Unproved)?;
    let precision = precision.map(u8::try_from).transpose().map_err(|_| Unproved)?;
    IntervalTypmod::new(fields.map(value_fields), precision).ok_or(Unproved)
}

/// The fields of an interval type as sql-values names them.
const fn value_fields(fields: IntervalFields) -> ValueFields {
    match fields {
        IntervalFields::Year => ValueFields::Year,
        IntervalFields::Month => ValueFields::Month,
        IntervalFields::Day => ValueFields::Day,
        IntervalFields::Hour => ValueFields::Hour,
        IntervalFields::Minute => ValueFields::Minute,
        IntervalFields::Second => ValueFields::Second,
        IntervalFields::YearToMonth => ValueFields::YearToMonth,
        IntervalFields::DayToHour => ValueFields::DayToHour,
        IntervalFields::DayToMinute => ValueFields::DayToMinute,
        IntervalFields::DayToSecond => ValueFields::DayToSecond,
        IntervalFields::HourToMinute => ValueFields::HourToMinute,
        IntervalFields::HourToSecond => ValueFields::HourToSecond,
        IntervalFields::MinuteToSecond => ValueFields::MinuteToSecond,
    }
}

/// The constant the `int2`, `int4` or `int8` named `name` reads `text` as,
/// or `None` for text other than decimal digits under an optional sign
/// between white space, or out of range.
fn integer_constant(name: &'static str, text: &str) -> Option<Expr> {
    // `int4in` skips the white space `isspace` accepts around the digits.
    let value = text.trim_matches(|c: char| c.is_ascii_whitespace() || c == '\x0b').parse::<i64>();
    let value = value.ok()?;
    let fits = match name {
        "int2" => i16::try_from(value).is_ok(),
        "int4" => i32::try_from(value).is_ok(),
        _ => true,
    };
    constant(name, &value.to_string()).filter(|_| fits)
}

/// The constant PostgreSQL's grammar folds `operand` into, a number under one
/// or more minus signs and any parentheses, with its type, or `None` for any
/// other operand.
///
/// A number written other than as decimal digits around an optional point is
/// unproved.
fn folded(operand: &Expr) -> Result<Option<(PgType, Expr)>, Unproved> {
    let mut negative = None;
    let mut node = operand;
    let text = loop {
        match node {
            Expr::Nested(inner) => node = inner,
            Expr::UnaryOp { op: UnaryOperator::Minus, expr } => {
                negative = Some(!negative.unwrap_or(false));
                node = expr;
            }
            Expr::Value(ValueWithSpan { value: Value::Number(text, _), .. }) => break text,
            _ => return Ok(None),
        }
    };
    let Some(negative) = negative else { return Ok(None) };
    let (whole, fraction) = text
        .split_once('.')
        .map_or((text.as_str(), None), |(whole, fraction)| (whole, Some(fraction)));
    let decimal = |part: &str| part.bytes().all(|byte| byte.is_ascii_digit());
    if !decimal(whole) || !fraction.is_none_or(decimal) {
        return Err(Unproved);
    }
    // `numeric_in` drops the leading zeros and the sign of a zero.
    let whole = whole.trim_start_matches('0');
    let zero = whole.is_empty() && fraction.is_none_or(|digits| digits.bytes().all(|b| b == b'0'));
    let sign = if negative && !zero { "-" } else { "" };
    let whole = if whole.is_empty() { "0" } else { whole };
    let (name, value) = match fraction {
        // `make_const` reads an integer as the narrowest of `int4` and
        // `int8` that holds it.
        None => {
            let value = format!("{sign}{whole}");
            let name = match value.parse::<i64>() {
                Ok(integer) if i32::try_from(integer).is_ok() => "int4",
                Ok(_) => "int8",
                Err(_) => "numeric",
            };
            (name, value)
        }
        Some("") => ("numeric", format!("{sign}{whole}")),
        Some(fraction) => ("numeric", format!("{sign}{whole}.{fraction}")),
    };
    constant(name, &value).map(|constant| Some((PgType::Catalog(name), constant))).ok_or(Unproved)
}

/// The constant `value` of the `pg_catalog` type `name` as `get_const_expr`
/// writes it: bare for a non-negative `int4` and a non-negative `numeric`
/// with a point, and quoted under a cast otherwise.
fn constant(name: &'static str, value: &str) -> Option<Expr> {
    let bare =
        !value.starts_with('-') && (name == "int4" || (name == "numeric" && value.contains('.')));
    let spelling =
        if bare { value.to_string() } else { format!("'{value}'::{}", catalog_spelling(name)?) };
    Parser::new(&PostgreSqlDialect {}).try_with_sql(&spelling).ok()?.parse_expr().ok()
}

/// The spelling `format_type_with_typemod` gives a `pg_catalog` type with no
/// modifier where it differs from the type's stored name.
const DEPARSED_NAMES: [(&str, &str); 14] = [
    ("bit", "\"bit\""),
    ("bool", "boolean"),
    ("char", "\"char\""),
    ("float4", "real"),
    ("float8", "double precision"),
    ("int2", "smallint"),
    ("int4", "integer"),
    ("int8", "bigint"),
    ("time", "time without time zone"),
    ("timestamp", "timestamp without time zone"),
    ("timestamptz", "timestamp with time zone"),
    ("timetz", "time with time zone"),
    ("varbit", "bit varying"),
    ("varchar", "character varying"),
];

/// The spelling `format_type_with_typemod` gives the `pg_catalog` type stored
/// as `name` with no modifier, when `pg_catalog` comes first on the type
/// search path.
fn catalog_spelling(name: &str) -> Option<String> {
    let renamed = DEPARSED_NAMES.binary_search_by_key(&name, |(stored, _)| stored);
    // `quote_identifier` leaves a lowercase name bare.
    let bare = name.starts_with(|first: char| first.is_ascii_lowercase())
        && name.bytes().all(|byte| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'_'));
    let spelling = renamed.map(|index| DEPARSED_NAMES[index].1).ok();
    spelling.or_else(|| bare.then_some(name)).map(ToString::to_string)
}
