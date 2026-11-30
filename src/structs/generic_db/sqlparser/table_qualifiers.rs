//! Carries the column references qualified by a table's own name along when
//! the table moves, by a rename or into another schema, or when a child table
//! receives a copy of the expression. PostgreSQL binds such a reference to its
//! column when it stores the check, generated column, index or policy holding
//! it, so the old spelling keeps reaching the column and a child's copy reads
//! the child's column.

use alloc::{string::String, vec::Vec};
use core::ops::ControlFlow;

use sqlparser::ast::{
    Expr, Ident, ObjectName, ObjectNamePart, Query, TableFactor, TableWithJoins, VisitMut,
    VisitorMut,
};

use super::{ParserDBBuilder, RenameTarget, view_rewrites::for_each_select};
use crate::{
    errors::LookupError,
    structs::{IdentifierCase, TargetName},
    utils::{
        columns_in_expression::qualifier_names_table,
        object_name::{object_name_identifiers, target_name_of_object_name},
        walk::walk_mut,
    },
};

/// The qualifiers naming one table, with what becomes of them.
pub(super) struct TableQualifiers<'a> {
    /// The name the table is stored under, before the move for a move.
    original: TargetName<'a>,
    catalog_name: String,
    case: IdentifierCase,
    respelling: Respelling<'a>,
}

/// What a qualifier naming the table becomes.
enum Respelling<'a> {
    /// The table moved, so the qualifier names it where it now is.
    Moved {
        table: &'a Ident,
        /// The schema a qualifier naming one is respelled with, present only
        /// when the table changes schema.
        schema: Option<&'a Ident>,
    },
    /// The expression is copied into another table, whose column the bare
    /// name reaches, as the reference PostgreSQL binds and stores.
    Dropped,
}

impl<'a> TableQualifiers<'a> {
    /// The qualifiers naming `original` in `builder`, respelled for `target`.
    pub(super) fn moved(
        builder: &ParserDBBuilder,
        original: &'a ObjectName,
        target: &'a RenameTarget,
    ) -> Result<Self, LookupError> {
        let (schema, table) = object_name_identifiers(&target.name)?;
        Ok(Self::of(
            builder,
            original,
            Respelling::Moved { table, schema: schema.filter(|_| target.schema_changed) },
        ))
    }

    /// The qualifiers naming `parent` in `builder`, dropped from the copies a
    /// child receives of its expressions.
    pub(super) fn dropped(builder: &ParserDBBuilder, parent: &'a ObjectName) -> Self {
        Self::of(builder, parent, Respelling::Dropped)
    }

    fn of(builder: &ParserDBBuilder, original: &'a ObjectName, respelling: Respelling<'a>) -> Self {
        Self {
            original: target_name_of_object_name(original),
            catalog_name: builder.catalog_name().into(),
            case: builder.identifier_case(),
            respelling,
        }
    }

    /// Respells every column reference in `node` whose qualifier names the
    /// table, outside the queries whose own `FROM` hides the table.
    pub(super) fn rewrite<N: VisitMut + ?Sized>(&self, node: &mut N) {
        let mut rewriter = Rewriter { qualifiers: self, hidden: Vec::new() };
        let _: ControlFlow<()> = walk_mut(node, &mut rewriter);
    }

    /// Respells `reference`, a column reference whose qualifier names the
    /// table.
    fn respell(&self, reference: &mut Expr) {
        let Expr::CompoundIdentifier(parts) = reference else {
            return;
        };
        match self.respelling {
            Respelling::Moved { table, schema } => {
                let Some((_, qualifier)) = parts.split_last_mut() else {
                    return;
                };
                if let [.., held, _] = qualifier
                    && let Some(moved) = schema
                {
                    held.clone_from(moved);
                }
                if let Some(held) = qualifier.last_mut() {
                    held.clone_from(table);
                }
            }
            Respelling::Dropped => {
                if let Some(column) = parts.pop() {
                    *reference = Expr::Identifier(column);
                }
            }
        }
    }
}

/// Respells the qualifiers naming the table while walking one node.
struct Rewriter<'q, 'a> {
    qualifiers: &'q TableQualifiers<'a>,
    /// One entry per query open around the visited expression, set when a
    /// `FROM` item of that query is reached by the table's name, hiding it.
    hidden: Vec<bool>,
}

impl Rewriter<'_, '_> {
    /// Whether `exposed`, the name a `FROM` item is reached by, is the table's.
    fn exposes_table(&self, exposed: &Ident) -> bool {
        self.qualifiers.case.identifiers_match(
            exposed.value.as_str(),
            exposed.quote_style.is_some(),
            self.qualifiers.original.name(),
            self.qualifiers.original.name_is_quoted(),
        )
    }

    /// Whether `factor` is reached by the table's name.
    fn factor_hides(&self, factor: &TableFactor) -> bool {
        match factor {
            TableFactor::Table { name, alias: None, .. } => {
                matches!(name.0.last(), Some(ObjectNamePart::Identifier(last))
                    if self.exposes_table(last))
            }
            TableFactor::NestedJoin { table_with_joins, alias: None } => {
                self.joined_hides(table_with_joins)
            }
            TableFactor::Table { alias: Some(alias), .. }
            | TableFactor::NestedJoin { alias: Some(alias), .. }
            | TableFactor::Derived { alias: Some(alias), .. }
            | TableFactor::TableFunction { alias: Some(alias), .. }
            | TableFactor::Function { alias: Some(alias), .. }
            | TableFactor::UNNEST { alias: Some(alias), .. }
            | TableFactor::JsonTable { alias: Some(alias), .. }
            | TableFactor::OpenJsonTable { alias: Some(alias), .. }
            | TableFactor::Pivot { alias: Some(alias), .. }
            | TableFactor::Unpivot { alias: Some(alias), .. }
            | TableFactor::MatchRecognize { alias: Some(alias), .. }
            | TableFactor::XmlTable { alias: Some(alias), .. }
            | TableFactor::SemanticView { alias: Some(alias), .. } => {
                self.exposes_table(&alias.name)
            }
            _ => false,
        }
    }

    fn joined_hides(&self, joined: &TableWithJoins) -> bool {
        self.factor_hides(&joined.relation)
            || joined.joins.iter().any(|join| self.factor_hides(&join.relation))
    }

    /// Whether a `FROM` item of `query`, outside the queries nested in it,
    /// is reached by the table's name.
    fn query_hides(&self, query: &Query) -> bool {
        let mut hides = false;
        for_each_select(&query.body, &mut |select| {
            hides |= select.from.iter().any(|joined| self.joined_hides(joined));
        });
        hides
    }
}

impl VisitorMut for Rewriter<'_, '_> {
    type Break = ();

    fn pre_visit_query(&mut self, query: &mut Query) -> ControlFlow<()> {
        let hides = self.query_hides(query);
        self.hidden.push(hides);
        ControlFlow::Continue(())
    }

    fn post_visit_query(&mut self, _query: &mut Query) -> ControlFlow<()> {
        self.hidden.pop();
        ControlFlow::Continue(())
    }

    fn pre_visit_expr(&mut self, expr: &mut Expr) -> ControlFlow<()> {
        if let Expr::CompoundIdentifier(parts) = expr
            && let Some((_, qualifier)) = parts.split_last()
            && !qualifier.is_empty()
            && !self.hidden.contains(&true)
            && qualifier_names_table(
                qualifier,
                &self.qualifiers.catalog_name,
                &self.qualifiers.original,
                self.qualifiers.case,
            )
        {
            self.qualifiers.respell(expr);
        }
        ControlFlow::Continue(())
    }
}
