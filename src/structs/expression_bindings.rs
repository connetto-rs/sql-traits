//! Catalog selections owned by stored expression occurrences.

use alloc::{collections::BTreeMap, sync::Arc, vec::Vec};
use core::ops::ControlFlow;

use sqlparser::ast::Expr;
use sqlparser_expr_eval::Coercion;

use crate::{
    structs::{
        CastHandle, CatalogType, FunctionHandle, OperatorHandle,
        expression_truth::operations::{CatalogOperations, Rebind, coercion_by, present},
    },
    utils::walk::walk_expressions,
};

/// Owned operation facts keyed by stored expression occurrence, over the
/// identities `Operator`, `Function` and `Cast` name catalog objects by.
#[derive(Clone)]
pub struct CatalogBindings<Operator, Function, Cast> {
    occurrences: BTreeMap<usize, Option<CatalogOperations<Operator, Function, Cast>>>,
    trees: Arc<Vec<(Expr, Vec<usize>)>>,
    root_conversions: BTreeMap<usize, Coercion<Cast, CatalogType>>,
}

/// Owned operation facts keyed by stored expression occurrence, naming the
/// catalog objects of `DB` they select.
pub type ExpressionBindings<'db, DB> =
    CatalogBindings<OperatorHandle<'db, DB>, FunctionHandle<'db, DB>, CastHandle<'db, DB>>;

impl<Operator, Function, Cast> CatalogBindings<Operator, Function, Cast> {
    /// Creates an empty collection of stored occurrence bindings.
    #[must_use]
    pub fn new() -> Self {
        Self {
            occurrences: BTreeMap::new(),
            trees: Arc::new(Vec::new()),
            root_conversions: BTreeMap::new(),
        }
    }

    /// Records the context conversion surrounding a stored expression root.
    pub fn insert_root_conversion(
        &mut self,
        expression: &Expr,
        conversion: Coercion<Cast, CatalogType>,
    ) {
        self.track(expression);
        self.root_conversions.insert(core::ptr::from_ref(expression).addr(), conversion);
    }

    /// Associates catalog selections with an expression occurrence.
    ///
    /// Bind every selected child occurrence separately. Structurally equal
    /// expressions share bindings only when all their selections agree.
    pub fn insert(
        &mut self,
        expression: &Expr,
        operations: CatalogOperations<Operator, Function, Cast>,
    ) {
        self.track(expression);
        self.occurrences.insert(core::ptr::from_ref(expression).addr(), Some(operations));
    }

    fn track(&mut self, expression: &Expr) {
        let address = core::ptr::from_ref(expression).addr();
        if !self.occurrences.contains_key(&address) {
            let mut addresses = Vec::new();
            let _ = walk_expressions(expression, |node| {
                let address = core::ptr::from_ref(node).addr();
                addresses.push(address);
                self.occurrences.entry(address).or_insert(None);
                ControlFlow::<()>::Continue(())
            });
            Arc::make_mut(&mut self.trees).push((expression.clone(), addresses));
        }
    }

    /// The same bindings naming each catalog object as `rebind` does, none
    /// when `rebind` cannot name one of them.
    pub(crate) fn rebind<R: Rebind<Operator, Function, Cast>>(
        &self,
        rebind: &R,
    ) -> Option<CatalogBindings<R::Operator, R::Function, R::Cast>> {
        Some(CatalogBindings {
            occurrences: self
                .occurrences
                .iter()
                .map(|(address, operations)| {
                    let operations =
                        present(operations.as_ref(), |operations| operations.rebind(rebind))?;
                    Some((*address, operations))
                })
                .collect::<Option<_>>()?,
            trees: Arc::clone(&self.trees),
            root_conversions: self
                .root_conversions
                .iter()
                .map(|(address, conversion)| Some((*address, coercion_by(rebind, conversion)?)))
                .collect::<Option<_>>()?,
        })
    }
}

impl<Operator: PartialEq, Function: PartialEq, Cast: PartialEq>
    CatalogBindings<Operator, Function, Cast>
{
    /// Returns a stored root conversion when its occurrence is unambiguous.
    #[must_use]
    pub fn root_conversion(&self, expression: &Expr) -> Option<&Coercion<Cast, CatalogType>> {
        let address = core::ptr::from_ref(expression).addr();
        if self.occurrences.contains_key(&address) {
            return self.root_conversions.get(&address);
        }
        let mut selected = None;
        for (tree, addresses) in self.trees.iter() {
            if tree != expression {
                continue;
            }
            let conversion = self.root_conversions.get(addresses.first()?)?;
            if selected.is_some_and(|selected| selected != conversion) {
                return None;
            }
            selected = Some(conversion);
        }
        selected
    }

    pub(crate) fn get(
        &self,
        expression: &Expr,
    ) -> Option<&CatalogOperations<Operator, Function, Cast>> {
        if let Some(operations) = self.occurrences.get(&core::ptr::from_ref(expression).addr()) {
            return operations.as_ref();
        }
        let mut selected = None;
        for (tree, addresses) in self.trees.iter() {
            let mut addresses = addresses.iter();
            let result = walk_expressions(tree, |node| {
                let Some(address) = addresses.next() else {
                    return ControlFlow::Break(());
                };
                if node != expression {
                    return ControlFlow::Continue(());
                }
                let Some(operations) = self.occurrences.get(address).and_then(Option::as_ref)
                else {
                    return ControlFlow::Break(());
                };
                if selected.is_some_and(|selected| selected != operations) {
                    return ControlFlow::Break(());
                }
                selected = Some(operations);
                ControlFlow::Continue(())
            });
            if result.is_break() {
                return None;
            }
        }
        selected
    }
}

impl<Operator, Function, Cast> Default for CatalogBindings<Operator, Function, Cast> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use alloc::string::ToString;

    use crate::traits::{CheckConstraintLike, DomainLike, OperatorLike};

    #[test]
    fn stored_simple_case_keeps_comparisons_separate_from_conditions() {
        use sqlparser::ast::Expr;

        let database = ParserDB::parse::<PostgreSqlDialect>(
            "CREATE TABLE public.binding_test (value integer CHECK (CASE value > 0 WHEN value = 1 THEN true WHEN false THEN false ELSE true END));",
        ).expect("schema parses");
        let table = database.tables().next().expect("table exists");
        let constraint =
            table.check_constraints(&database).expect("checks").next().expect("check exists");
        let expression = constraint.expression(&database);
        let bindings =
            constraint.expression_bindings(&database).expect("bindings").expect("stored");
        let operations = bindings.get(expression).expect("case occurrence");
        assert_eq!(operations.case_comparisons.len(), 2);
        for comparison in &operations.case_comparisons {
            let operator = comparison.as_ref().expect("selected equality").operator.get();
            assert_eq!(operator.builtin_name(), Some("="));
            assert_eq!(operator.left_type(&database).expect("left type").name(), "bool");
        }
        let Expr::Case { conditions, .. } = expression else { panic!("simple case") };
        let condition = bindings.get(&conditions[0].condition).expect("condition");
        let operator = condition.operator.as_ref().expect("condition equality").operator.get();
        assert_eq!(operator.left_type(&database).expect("left type").name(), "int4");
    }

    #[test]
    fn stored_builtin_operator_survives_path_shadowing() {
        let database = ParserDB::parse::<PostgreSqlDialect>(
            "CREATE SCHEMA shadow;
             CREATE TABLE public.binding_test (value integer CHECK (value > 0));
             CREATE FUNCTION shadow.compare(integer, integer) RETURNS boolean LANGUAGE SQL IMMUTABLE AS 'SELECT false';
             CREATE OPERATOR shadow.> (LEFTARG = integer, RIGHTARG = integer, FUNCTION = shadow.compare);
             SET search_path = shadow, pg_catalog, public;"
        ).expect("schema parses");
        let table = database
            .table_by_target(TargetName::new("binding_test", false), IdentifierCase::AsWritten)
            .expect("table lookup")
            .expect("table exists");
        let constraint =
            table.check_constraints(&database).expect("checks").next().expect("check exists");
        let bindings = constraint
            .expression_bindings(&database)
            .expect("binding lookup")
            .expect("stored bindings");
        let operator = &bindings
            .get(constraint.expression(&database))
            .expect("occurrence")
            .operator
            .as_ref()
            .expect("selected operator")
            .operator;
        assert_eq!(operator.get().origin(&database), crate::traits::CatalogOrigin::Builtin);
        assert!(bindings.get(&constraint.expression(&database).clone()).is_some());
    }

    #[test]
    fn domain_bindings_cover_each_check() {
        let database = ParserDB::parse::<PostgreSqlDialect>(
            "CREATE DOMAIN bounded AS integer CHECK (VALUE > 0) CHECK (VALUE < 10);",
        )
        .expect("schema parses");
        let domain = database.domains().next().expect("domain exists");
        let bindings = domain
            .expression_bindings(&database)
            .expect("binding lookup")
            .expect("stored bindings");
        let expressions: alloc::vec::Vec<_> = domain.check_expressions().collect();
        assert_eq!(expressions.len(), 2);
        for expression in expressions {
            assert!(bindings.get(expression).expect("occurrence").operator.is_some());
        }
    }

    #[test]
    fn stored_function_selection_survives_path_shadowing() {
        let database = ParserDB::parse::<PostgreSqlDialect>(
            "CREATE SCHEMA original; CREATE SCHEMA shadow;
             CREATE FUNCTION original.measure(integer) RETURNS integer LANGUAGE SQL IMMUTABLE AS 'SELECT $1';
             SET search_path = original, public;
             CREATE TABLE public.binding_test (value integer, computed integer GENERATED ALWAYS AS (measure(value)) STORED);
             CREATE FUNCTION shadow.measure(integer) RETURNS integer LANGUAGE SQL IMMUTABLE AS 'SELECT 0';
             SET search_path = shadow, original, public;"
        ).expect("schema parses");
        let table = database
            .table_by_target(TargetName::new("binding_test", false), IdentifierCase::AsWritten)
            .expect("table lookup")
            .expect("table exists");
        let column = table
            .column("computed", &database, IdentifierCase::AsWritten)
            .expect("column lookup")
            .expect("column exists");
        let expression = column.generation_expression().expect("generated expression");
        let bindings = column
            .expression_bindings(&database)
            .expect("binding lookup")
            .expect("stored bindings");
        let call =
            bindings.get(expression).expect("occurrence").call.as_ref().expect("selected call");
        let sqlparser_expr_eval::CallResolution::Function(call) = call else {
            panic!("function resolves without a type conversion");
        };
        assert_eq!(call.function.get().name.to_string(), "original.measure");
    }

    use sqlparser::dialect::PostgreSqlDialect;

    use crate::{
        structs::{IdentifierCase, ParserDB, TargetName},
        traits::{ColumnLike, DatabaseLike, TableLike},
    };

    #[test]
    fn generated_bindings_include_every_occurrence() {
        let database = ParserDB::parse::<PostgreSqlDialect>(
            "CREATE TABLE binding_test (value integer, computed integer GENERATED ALWAYS AS (value + 1) STORED);"
        ).expect("schema parses");
        let table = database
            .table_by_target(TargetName::new("binding_test", false), IdentifierCase::AsWritten)
            .expect("table lookup")
            .expect("table exists");
        let column = table
            .column("computed", &database, IdentifierCase::AsWritten)
            .expect("column lookup")
            .expect("column exists");
        let expression = column.generation_expression().expect("generated expression");
        let bindings = column
            .expression_bindings(&database)
            .expect("binding lookup")
            .expect("stored bindings");
        assert!(bindings.get(expression).is_some());
        if let sqlparser::ast::Expr::BinaryOp { left, right, .. } = expression {
            assert!(bindings.get(left).is_some());
            assert!(bindings.get(right).is_some());
        } else {
            panic!("binary expression expected");
        }
        assert!(bindings.get(&expression.clone()).is_some());
        let copy = expression.clone();
        let operations = bindings.get(expression).expect("original operations");
        let mut conflicting = operations.clone();
        conflicting.data_type = crate::structs::OperandType::Unknown;
        let mut scoped = super::ExpressionBindings::new();
        scoped.insert(expression, operations.clone());
        scoped.insert(&copy, conflicting);
        assert!(scoped.get(expression).is_some());
        assert!(scoped.get(&copy).is_some());
        assert!(scoped.get(&expression.clone()).is_none());
    }

    #[test]
    fn root_conversions_distinguish_equal_occurrences() {
        let expression = sqlparser::parser::Parser::new(&PostgreSqlDialect {})
            .try_with_sql("7")
            .expect("sql")
            .parse_expr()
            .expect("expression");
        let other = expression.clone();
        let copied = expression.clone();
        let mut bindings = super::ExpressionBindings::<ParserDB>::new();
        let conversion = |target| {
            sqlparser_expr_eval::Coercion {
                target: sqlparser_expr_eval::Type::Builtin(target),
                steps: alloc::vec::Vec::new(),
            }
        };
        let text = conversion(sql_values::postgres::BuiltinType::Text);
        let integer = conversion(sql_values::postgres::BuiltinType::Integer);
        bindings.insert_root_conversion(&expression, text.clone());
        assert_eq!(bindings.root_conversion(&copied), Some(&text));
        bindings.insert_root_conversion(&other, integer.clone());
        assert_eq!(bindings.root_conversion(&expression), Some(&text));
        assert_eq!(bindings.root_conversion(&other), Some(&integer));
        assert!(bindings.root_conversion(&copied).is_none());
    }
}
