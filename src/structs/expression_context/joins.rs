//! The columns a `USING` or `NATURAL` join merges, which PostgreSQL's
//! `transformJoinUsingClause` compares with `=` and `buildMergedJoinVar`
//! brings to the type `select_common_type` picks for both sides.

use alloc::{string::ToString, vec::Vec};

use sqlparser::ast::Join;

use super::{
    ExpressionContext,
    common_types::{CommonTypeResolution, Met, Modified},
    known,
    sqlite::sqlite_equality,
};
use crate::{
    errors::LookupError,
    structs::{ColumnDefinition, ColumnDefinitionRef, OperandType, OperatorResolution, TargetName},
    traits::DatabaseLike,
    utils::call_typing::typed_input,
};

/// One column a `USING` or `NATURAL` join merges, as
/// [`ExpressionContext::join_comparisons`] answers it: the columns of the
/// join's two sides, the `=` comparing them and the type the merged column
/// takes.
#[derive(Debug)]
pub struct JoinComparison<'scope, 'query, 'db, DB: DatabaseLike> {
    name: (&'scope str, bool),
    left: ColumnDefinitionRef<'scope, 'query, 'db, DB>,
    left_type: OperandType<'scope>,
    right: ColumnDefinitionRef<'scope, 'query, 'db, DB>,
    right_type: OperandType<'scope>,
    operator: OperatorResolution<'db, DB>,
    common_type: CommonTypeResolution<'db, DB>,
}

impl<'scope, 'query, 'db, DB: DatabaseLike> JoinComparison<'scope, 'query, 'db, DB> {
    /// Returns the name of the merged column and whether it is quoted, as
    /// the `USING` list writes it or, for `NATURAL`, as the left side
    /// outputs it.
    #[must_use]
    pub const fn name(&self) -> (&'scope str, bool) {
        self.name
    }

    /// Returns the column of the join's left side, which for a name an
    /// earlier join of the same tree merged is that join's merged column.
    #[must_use]
    pub const fn left(&self) -> ColumnDefinitionRef<'scope, 'query, 'db, DB> {
        self.left
    }

    /// Returns the type of the left operand of the `=`, before it converts.
    /// Over SQLite it is the type of the left-most column of the name the
    /// left side reads, which SQLite compares.
    #[must_use]
    pub const fn left_type(&self) -> &OperandType<'scope> {
        &self.left_type
    }

    /// Returns the column of the join's right side.
    #[must_use]
    pub const fn right(&self) -> ColumnDefinitionRef<'scope, 'query, 'db, DB> {
        self.right
    }

    /// Returns the type of the right operand of the `=`, before it converts.
    #[must_use]
    pub const fn right_type(&self) -> &OperandType<'scope> {
        &self.right_type
    }

    /// Returns what the `=` comparing the two sides does, as
    /// [`ExpressionContext::operators`] answers it for the same comparison
    /// written out.
    #[must_use]
    pub const fn operator(&self) -> &OperatorResolution<'db, DB> {
        &self.operator
    }

    /// Returns the type the two sides meet at and how each converts to it,
    /// the left side weighed first, which the merged column takes.
    /// [`CommonTypeResolution::Undetermined`] over SQLite, which has no such
    /// type.
    #[must_use]
    pub const fn common_type(&self) -> &CommonTypeResolution<'db, DB> {
        &self.common_type
    }
}

impl<'query, 'db, DB: DatabaseLike> ExpressionContext<'query, 'db, DB> {
    /// Returns, for each column the `USING` or `NATURAL` join `join` merges,
    /// in the order the join outputs them, the columns of its two sides, the
    /// `=` comparing them and the type PostgreSQL brings them to.
    ///
    /// The `=` is resolved as [`Self::operators`] resolves `a.x = b.x`
    /// written out, from the search path. The left side of a name an earlier
    /// join of the same tree merged is that join's merged column, compared at
    /// the type it takes. A `NATURAL` join merges the names both sides
    /// output. A side outputting no column or several columns of the name
    /// leaves both resolutions undetermined.
    ///
    /// Over a SQLite database the `=` answers [`OperatorResolution::Sqlite`]
    /// with the affinity conversion SQLite applies, comparing the left-most
    /// column of the name the left side reads.
    ///
    /// The answer is `None` for a join that merges nothing, such as one with
    /// an `ON` condition, and for a `NATURAL` join a side of which outputs
    /// columns the context does not enumerate.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ExpressionNotInQuery`] for a join of another
    /// query, and the lookup errors typing a side returns.
    ///
    /// # Example
    ///
    /// ```rust
    /// use sql_traits::prelude::*;
    /// use sqlparser::{
    ///     ast::{SelectItem, SetExpr, Statement},
    ///     dialect::PostgreSqlDialect,
    ///     parser::Parser,
    /// };
    ///
    /// let db = ParserDB::parse(
    ///     &PostgreSqlDialect {},
    ///     "CREATE TABLE a (id INT4); CREATE TABLE b (id INT8);",
    /// )?;
    /// let sql = "SELECT id FROM a JOIN b USING (id)";
    /// let parsed = Parser::parse_sql(&PostgreSqlDialect {}, sql)?;
    /// let Statement::Query(query) = &parsed[0] else { unreachable!() };
    /// let context = ExpressionContext::new(query, &db, IdentifierCase::Folded)?;
    /// let SetExpr::Select(select) = query.body.as_ref() else { unreachable!() };
    ///
    /// let comparisons = context.join_comparisons(&select.from[0].joins[0])?.expect("USING");
    /// let [id] = comparisons.as_slice() else { unreachable!() };
    /// assert_eq!(id.name(), ("id", false));
    /// // `int4 = int8` runs as written, `a.id` converting to `int8` for the merged column.
    /// let OperatorResolution::Selected(equal) = id.operator() else { unreachable!() };
    /// assert_eq!(equal.left().map(|left| left.target().name()), Some("int4"));
    /// assert_eq!(equal.right().target().name(), "int8");
    /// let CommonTypeResolution::Selected { common, .. } = id.common_type() else { unreachable!() };
    /// assert_eq!(common.name(), "int8");
    ///
    /// let SelectItem::UnnamedExpr(merged) = &select.projection[0] else { unreachable!() };
    /// let int8 = TargetName::new("int8", false).with_schema("pg_catalog", false);
    /// assert_eq!(context.type_of(merged)?, OperandType::Known { type_name: int8, typmod: None });
    /// # Ok::<(), sql_traits::errors::Error>(())
    /// ```
    pub fn join_comparisons<'s>(
        &'s self,
        join: &Join,
    ) -> Result<Option<Vec<JoinComparison<'s, 'query, 'db, DB>>>, LookupError> {
        let Some(columns) = self.scope.merged_columns(join) else {
            return Err(LookupError::ExpressionNotInQuery { expression: join.to_string() });
        };
        if columns.is_empty() {
            return Ok(None);
        }
        let equal = TargetName::new("=", false);
        let mut comparisons = Vec::with_capacity(columns.len());
        for (ordinal, (name, quoted, left, right)) in columns.into_iter().enumerate() {
            let right_type = self.output_type(right.definition())?;
            let (left_type, operator, common_type) = if self.sqlite {
                let left_type = self.output_type(leftmost(left).definition())?;
                let operator = sqlite_equality(&left_type, &right_type);
                (left_type, operator, CommonTypeResolution::Undetermined)
            } else {
                let left_type = self.output_type(left.definition())?;
                let site = (address_of(join), ordinal);
                let (operator, _) =
                    self.operator_resolution(site, &equal, Some(&left_type), &right_type);
                let common_type = self.merged_met(&left_type, &right_type).resolution;
                (left_type, operator, common_type)
            };
            comparisons.push(JoinComparison {
                name: (name, quoted),
                left,
                left_type,
                right,
                right_type,
                operator,
                common_type,
            });
        }
        Ok(Some(comparisons))
    }

    /// The type of the column a join merged from the columns `left` and
    /// `right` of its two sides.
    pub(super) fn merged_column_type<'s>(
        &'s self,
        left: ColumnDefinition<'s, 'query, 'db, DB>,
        right: ColumnDefinition<'s, 'query, 'db, DB>,
    ) -> Result<OperandType<'s>, LookupError> {
        let (left, right) = (self.output_type(left)?, self.output_type(right)?);
        Ok(match self.merged_met(&left, &right).result {
            Some((result, typmod)) => known(self.database, result, typmod),
            None => OperandType::Unknown,
        })
    }

    /// How values of `left` and `right`, the types of the two sides of a
    /// merged column, meet, the left weighed first.
    fn merged_met(&self, left: &OperandType<'_>, right: &OperandType<'_>) -> Met<'db, DB> {
        let types = typed_input(self.database, left)
            .zip(typed_input(self.database, right))
            .map(|(left, right)| [left, right]);
        self.meet(types.as_ref().map(<[Modified; 2]>::as_slice), None)
    }
}

/// The left-most column of the name `column` reads, following the left side
/// of every merge it is.
fn leftmost<'scope, 'query, 'db, DB: DatabaseLike>(
    mut column: ColumnDefinitionRef<'scope, 'query, 'db, DB>,
) -> ColumnDefinitionRef<'scope, 'query, 'db, DB> {
    while let ColumnDefinition::Merged { left, .. } = column.definition() {
        column = left;
    }
    column
}

/// The address of `join`, which names it as an operator site.
fn address_of(join: &Join) -> usize {
    core::ptr::from_ref(join).addr()
}
