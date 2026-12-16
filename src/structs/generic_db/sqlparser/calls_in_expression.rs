//! Resolves each call a node makes to the functions it may reach.

use alloc::{sync::Arc, vec::Vec};
use core::{convert::Infallible, ops::ControlFlow};

use sqlparser::ast::{CreateFunction, ObjectName};

use super::operator_carry::CarriedOperators;
use crate::{
    impls::ParserDialect,
    structs::{
        IdentifierCase, Node,
        generic_db::{Store, Stored, builtin_functions::Builtins},
        metadata::{BoundCall, Carried, ExpressionCalls},
    },
    utils::{
        call_sites::{call_reaches, for_each_call},
        object_name::object_name_last_part,
        walk::Walk,
    },
};

/// The functions a call may reach, and the path an unqualified call walks.
pub(super) struct CallScope<'a, D: ParserDialect> {
    /// Every function the schema declares, and every provided one a
    /// statement took over.
    pub(super) functions: &'a Store<Stored<Node<CreateFunction, D>>>,
    /// The functions the engine provides that the schema still reaches
    /// through the shared table.
    pub(super) builtins: &'a Builtins<Node<CreateFunction, D>>,
    /// The search path in force where the call is written.
    pub(super) search_path: &'a [(&'a str, bool)],
    /// The comparison schema names are taken under.
    pub(super) case: IdentifierCase,
}

impl<D: ParserDialect> CallScope<'_, D> {
    /// Whether a call to `called` passing `arguments` arguments may run
    /// `function`, as [`call_reaches`] decides it.
    pub(super) fn reaches(
        &self,
        function: &Node<CreateFunction, D>,
        called: &ObjectName,
        arguments: usize,
    ) -> bool {
        call_reaches(function, called, arguments, || self.search_path.iter().copied(), self.case)
    }

    /// The functions a call to `called` may reach before its argument count
    /// and schema are weighed, every declared one and the provided ones
    /// whose name folds as the called name does.
    pub(super) fn candidates<'s>(
        &'s self,
        called: &'s ObjectName,
    ) -> impl Iterator<Item = Arc<Node<CreateFunction, D>>> + use<'s, D> {
        object_name_last_part(called).into_iter().flat_map(|(name, _)| {
            self.functions
                .named(name)
                .chain(self.builtins.named(name))
                .map(|(function, _)| Arc::clone(function))
        })
    }
}

/// Resolves every call in `node`, subqueries included, under `scope`, except
/// a call `carried` holds a binding for, which keeps that binding.
pub(super) fn calls_in<N: Walk + ?Sized, D: ParserDialect>(
    node: &N,
    scope: &CallScope<'_, D>,
    carried: &mut CarriedCalls<D>,
) -> ExpressionCalls<Node<CreateFunction, D>> {
    ExpressionCalls::resolve_carrying(
        node,
        &|name, each| {
            for (function, _) in scope.functions.named(name) {
                each(function);
            }
        },
        &|name, each| {
            for (function, _) in scope.builtins.named(name) {
                each(function);
            }
        },
        scope.search_path,
        scope.case,
        |name, arguments| carried.take(name, arguments),
    )
}

/// The bindings the calls of a table's derived objects held before the table
/// was rebuilt.
///
/// PostgreSQL binds a call once, when it is written, so a call a rebuild
/// leaves written as it was keeps its function whatever search path the
/// rebuilding statement runs under. Each recorded binding is taken once, by
/// the first call written with the same name and argument count. A column
/// type change has PostgreSQL parse the derived expressions again, so there
/// the argument types choose among the call's overloads anew.
#[derive(Default)]
#[expect(
    clippy::type_complexity,
    reason = "each call site with its written name, argument count and bound functions"
)]
pub(super) struct CarriedCalls<D: ParserDialect> {
    /// Each call's written name and argument count, with the functions it
    /// was bound to.
    sites: Vec<(ObjectName, usize, BoundCall<Node<CreateFunction, D>>)>,
    /// Whether the carried calls are written again, choosing anew.
    rewritten: bool,
    /// The operators each derived expression selected, by its owner.
    pub(super) operators: CarriedOperators<D>,
}

impl<D: ParserDialect> CarriedCalls<D> {
    /// Records the bindings `calls` holds for the calls of `node`, the node
    /// they were resolved from.
    pub(super) fn record<N: Walk + ?Sized>(
        &mut self,
        node: &N,
        calls: &ExpressionCalls<Node<CreateFunction, D>>,
    ) {
        let mut bound = calls.bound_calls().iter();
        let ControlFlow::<Infallible>::Continue(()) = for_each_call(node, |call| {
            let site = bound.next().map(|bound| (call.name.clone(), call.arguments, bound.clone()));
            self.sites.extend(site);
            ControlFlow::Continue(())
        });
    }

    /// Has every carried call written again, its argument types choosing
    /// among its overloads anew.
    pub(super) fn rewrite(&mut self) {
        self.rewritten = true;
    }

    /// Takes the first recorded call written `name` passing `arguments`
    /// arguments, anew when the calls are written again.
    pub(super) fn take(
        &mut self,
        name: &ObjectName,
        arguments: usize,
    ) -> Option<Carried<Node<CreateFunction, D>>> {
        let rewritten = self.rewritten;
        self.take_bound(name, arguments)
            .map(|bound| if rewritten { bound.rewritten() } else { Carried::Bound(bound) })
    }

    /// Takes the first recorded binding of a call written `name` passing
    /// `arguments` arguments.
    pub(super) fn take_bound(
        &mut self,
        name: &ObjectName,
        arguments: usize,
    ) -> Option<BoundCall<Node<CreateFunction, D>>> {
        let position = self
            .sites
            .iter()
            .position(|(recorded, count, _)| *count == arguments && recorded == name)?;
        Some(self.sites.remove(position).2)
    }

    /// Respells each recorded call to the name `renamed` gives its binding,
    /// leaving a call it gives none as written.
    pub(super) fn rename(
        &mut self,
        renamed: impl Fn(&[Arc<Node<CreateFunction, D>>]) -> Option<ObjectName>,
    ) {
        for (name, _, binding) in &mut self.sites {
            if let Some(respelled) = renamed(binding.reached()) {
                *name = respelled;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    //! These tests exercise `calls_in_expression` directly on parsed
    //! expressions, and indirectly through the CHECK constraints of parsed
    //! schemas.

    use alloc::{borrow::ToOwned, string::String, vec::Vec};

    use sqlparser::{
        ast::{
            Expr, Ident, ObjectName, ObjectNamePart, ObjectNamePartFunction, SetExpr, Statement,
        },
        dialect::{GenericDialect, SQLiteDialect},
        parser::Parser,
    };

    use crate::{
        prelude::ParserDB,
        structs::{IdentifierCase, Node, TargetName, generic_db::builtin_functions::Builtins},
        traits::{DatabaseLike, FunctionLike, TableLike},
    };

    /// `FunctionArguments::None` branch — a no-argument function call in a
    /// CHECK expression is correctly attributed to the defining function.
    #[test]
    fn test_no_arg_function_call_is_attributed() {
        let sql = "
            CREATE FUNCTION ping() RETURNS BOOLEAN AS 'SELECT TRUE';
            CREATE TABLE t (id INT, CHECK (ping()));
        ";
        let db = ParserDB::<GenericDialect>::parse(sql).expect("parse");
        let t = db
            .table_by_target(TargetName::new("t", false), IdentifierCase::AsWritten)
            .expect("unambiguous lookup")
            .unwrap();
        let check = t.check_constraints(&db).expect("check constraints").next().expect("check");
        let meta = db.check_constraint_metadata(check).expect("check meta");
        let names: Vec<&str> = meta.functions().map(FunctionLike::name).collect();
        assert!(names.contains(&"ping"));
    }

    /// Same function used twice in one expression is deduplicated (BTreeSet
    /// over `Arc::as_ptr` keeps a single entry).
    #[test]
    fn test_same_function_used_twice_is_deduped() {
        let sql = "
            CREATE FUNCTION ping() RETURNS BOOLEAN AS 'SELECT TRUE';
            CREATE TABLE t (id INT, CHECK (ping() AND ping()));
        ";
        let db = ParserDB::<GenericDialect>::parse(sql).expect("parse");
        let t = db
            .table_by_target(TargetName::new("t", false), IdentifierCase::AsWritten)
            .expect("unambiguous lookup")
            .unwrap();
        let check = t.check_constraints(&db).expect("check constraints").next().expect("check");
        let meta = db.check_constraint_metadata(check).expect("check meta");
        let names: Vec<&str> = meta.functions().map(FunctionLike::name).collect();
        assert_eq!(names.len(), 1, "ping() appears twice in source but dedups to one");
        assert_eq!(names[0], "ping");
    }

    /// Nested function calls (`f(g(...))`) — the recursion walks into the
    /// inner arg list and attributes both functions.
    #[test]
    fn test_nested_function_calls_are_both_attributed() {
        let sql = "
            CREATE FUNCTION inner_fn(x INT) RETURNS INT AS 'SELECT $1';
            CREATE FUNCTION outer_fn(x INT) RETURNS BOOLEAN AS 'SELECT $1 > 0';
            CREATE TABLE t (id INT, CHECK (outer_fn(inner_fn(id))));
        ";
        let db = ParserDB::<GenericDialect>::parse(sql).expect("parse");
        let t = db
            .table_by_target(TargetName::new("t", false), IdentifierCase::AsWritten)
            .expect("unambiguous lookup")
            .unwrap();
        let check = t.check_constraints(&db).expect("check constraints").next().expect("check");
        let meta = db.check_constraint_metadata(check).expect("check meta");
        let names: Vec<&str> = meta.functions().map(FunctionLike::name).collect();
        assert!(names.contains(&"outer_fn"), "outer function attributed");
        assert!(names.contains(&"inner_fn"), "inner function attributed via recursion");
    }

    /// Functions in an `IN` list belong to the check constraint.
    #[test]
    fn test_in_list_function_call_is_attributed() {
        let sql = "
            CREATE FUNCTION classify(x INT) RETURNS INT AS 'SELECT $1';
            CREATE TABLE t (
                id INT,
                CHECK (id IN (classify(1), classify(2), 3))
            );
        ";
        let db = ParserDB::<GenericDialect>::parse(sql).expect("parse");
        let t = db
            .table_by_target(TargetName::new("t", false), IdentifierCase::AsWritten)
            .expect("unambiguous lookup")
            .unwrap();
        let check = t.check_constraints(&db).expect("check constraints").next().expect("check");
        let meta = db.check_constraint_metadata(check).expect("check meta");
        let names: Vec<&str> = meta.functions().map(FunctionLike::name).collect();
        assert!(names.contains(&"classify"));
    }

    /// `Expr::Between` branch: function calls in any of the three
    /// sub-expressions (`expr`, `low`, `high`) are all attributed.
    #[test]
    fn test_between_function_calls_in_all_three_positions() {
        let sql = "
            CREATE FUNCTION lo() RETURNS INT AS 'SELECT 1';
            CREATE FUNCTION hi() RETURNS INT AS 'SELECT 10';
            CREATE FUNCTION mid(x INT) RETURNS INT AS 'SELECT $1';
            CREATE TABLE t (
                id INT,
                CHECK (mid(id) BETWEEN lo() AND hi())
            );
        ";
        let db = ParserDB::<GenericDialect>::parse(sql).expect("parse");
        let t = db
            .table_by_target(TargetName::new("t", false), IdentifierCase::AsWritten)
            .expect("unambiguous lookup")
            .unwrap();
        let check = t.check_constraints(&db).expect("check constraints").next().expect("check");
        let meta = db.check_constraint_metadata(check).expect("check meta");
        let names: Vec<&str> = meta.functions().map(FunctionLike::name).collect();
        assert!(names.contains(&"lo"));
        assert!(names.contains(&"hi"));
        assert!(names.contains(&"mid"));
    }

    #[test]
    fn in_subqueries_are_read_with_the_outer_expression() {
        let sql = "
            CREATE FUNCTION outside_fn(x INT) RETURNS BOOLEAN AS 'SELECT TRUE';
            CREATE FUNCTION inside_fn(x INT) RETURNS INT AS 'SELECT $1';
            CREATE TABLE t (
                id INT,
                CHECK (outside_fn(id) IN (SELECT inside_fn(id)))
            );
        ";
        let db = ParserDB::<GenericDialect>::parse(sql).expect("schema parses");
        let table = db
            .table_by_target(TargetName::new("t", false), IdentifierCase::AsWritten)
            .expect("unambiguous lookup")
            .expect("table exists");
        let check =
            table.check_constraints(&db).expect("constraints resolve").next().expect("check");
        let metadata = db.check_constraint_metadata(check).expect("metadata resolves");
        let names: Vec<&str> = metadata.functions().map(FunctionLike::name).collect();
        assert_eq!(names, vec!["outside_fn", "inside_fn"]);
    }

    /// Every expression form holding a call is walked, subqueries and their
    /// own clauses included, and a relation is a call only with arguments.
    #[test]
    fn calls_are_found_at_any_depth() {
        let db = ParserDB::<GenericDialect>::parse(
            "CREATE FUNCTION f(x INT) RETURNS INT AS 'SELECT $1';
             CREATE FUNCTION g(x INT) RETURNS INT AS 'SELECT $1';
             CREATE FUNCTION rows_of(x INT) RETURNS SETOF INT AS 'SELECT $1';",
        )
        .expect("function declarations parse");
        let scope = scope(&db);
        let cases: [(&str, &[&str]); 12] = [
            ("a = ANY(ARRAY[f(a)])", &["f"]),
            ("a = ANY(f(a))", &["f"]),
            ("EXISTS (SELECT 1 FROM m WHERE f(m.a) = 1)", &["f"]),
            ("EXISTS (SELECT f(m.a) FROM m)", &["f"]),
            ("a = (SELECT max(g(b)) FROM m GROUP BY f(c) HAVING f(d) > 0)", &["g", "f"]),
            ("CASE WHEN f(a) > 0 THEN g(a) ELSE 0 END = 1", &["f", "g"]),
            // `COALESCE` is an expression, not a call to a function.
            ("COALESCE(f(a), 0) = 1", &["f"]),
            ("a IN (SELECT g(b) FROM m)", &["g"]),
            ("EXISTS (SELECT 1 FROM rows_of(g(a)) AS r)", &["rows_of", "g"]),
            ("EXISTS (SELECT 1 FROM m, LATERAL rows_of(m.a) AS r)", &["rows_of"]),
            ("EXISTS (SELECT 1 FROM m JOIN n ON f(m.a) = n.a)", &["f"]),
            ("EXISTS (SELECT 1 FROM m)", &[]),
        ];
        for (sql, expected) in cases {
            assert_eq!(reached_names(&expression(sql), &scope), expected, "{sql}");
        }
    }

    #[test]
    fn in_table_targets_collect_calls_without_confusing_tables_with_functions() {
        let db = ParserDB::<GenericDialect>::parse(
            "CREATE FUNCTION f(x INT) RETURNS INT AS 'SELECT $1';
             CREATE FUNCTION g(x INT) RETURNS INT AS 'SELECT $1';
             CREATE FUNCTION json_each() RETURNS INT AS 'SELECT 1';
             CREATE FUNCTION json_each(x INT) RETURNS INT AS 'SELECT $1';
             CREATE FUNCTION json_each(x INT, y INT) RETURNS INT AS 'SELECT $1';
             CREATE FUNCTION u() RETURNS INT AS 'SELECT 1';",
        )
        .expect("function declarations parse");
        let scope = scope(&db);
        for (sql, expected) in [
            ("SELECT * FROM t WHERE a IN u", vec![]),
            ("SELECT * FROM t WHERE f(a) IN u", vec!["f"]),
            ("SELECT * FROM t WHERE f(a) IN json_each(b)", vec!["json_each", "f"]),
            ("SELECT * FROM t WHERE f(a) NOT IN json_each(g(b), a)", vec!["json_each", "f", "g"]),
            ("SELECT * FROM t WHERE a IN json_each()", vec!["json_each"]),
            ("SELECT * FROM t WHERE f(a) IN f(f(b))", vec!["f"]),
            ("SELECT * FROM t WHERE f(a) IN json_each((SELECT g(b)))", vec!["json_each", "f", "g"]),
        ] {
            let statements = Parser::parse_sql(&SQLiteDialect {}, sql).expect("query parses");
            let Statement::Query(query) = &statements[0] else { panic!("expected a query") };
            let SetExpr::Select(select) = query.body.as_ref() else { panic!("expected a select") };
            let predicate = select.selection.as_ref().expect("a predicate");
            assert_eq!(reached_names(predicate, &scope), expected, "{sql}");
        }
    }

    #[test]
    fn in_unnest_collects_calls_from_both_operands() {
        let db = ParserDB::<GenericDialect>::parse(
            "CREATE FUNCTION f(x INT) RETURNS INT AS 'SELECT $1';
             CREATE FUNCTION g(x INT) RETURNS INT AS 'SELECT $1';",
        )
        .expect("function declarations parse");
        let scope = scope(&db);
        let cases: [(&str, &[&str]); 4] = [
            ("f(a) IN UNNEST(g(b))", &["f", "g"]),
            ("COUNT(*) IN UNNEST(g(b))", &["g"]),
            ("(f(a)) IN UNNEST(g(b))", &["f", "g"]),
            // `ARRAY(SELECT ...)` passes its query as the one argument.
            ("ARRAY(SELECT 1) IN UNNEST(g(b))", &["g"]),
        ];
        for (sql, expected) in cases {
            assert_eq!(reached_names(&expression(sql), &scope), expected, "{sql}");
        }
    }

    /// A call without an argument list passes nothing, so it reaches the
    /// overload taking no arguments. sqlparser writes only keywords bare, so
    /// the bare call is built.
    #[test]
    fn a_bare_call_reaches_the_parameterless_overload() {
        let db = ParserDB::<GenericDialect>::parse(
            "CREATE FUNCTION f() RETURNS INT AS 'SELECT 1';
             CREATE FUNCTION f(x INT) RETURNS INT AS 'SELECT $1';",
        )
        .expect("function declarations parse");
        let mut bare = expression("f()");
        let Expr::Function(call) = &mut bare else { panic!("expected a call") };
        call.args = sqlparser::ast::FunctionArguments::None;
        let calls = super::calls_in(&bare, &scope(&db), &mut super::CarriedCalls::default());
        let arities: Vec<usize> =
            calls.functions().map(|function| function.args.as_ref().map_or(0, Vec::len)).collect();
        assert_eq!(arities, [0]);
    }

    /// Parses `sql` as a standalone expression.
    fn expression(sql: &str) -> Expr {
        Parser::new(&GenericDialect {})
            .try_with_sql(sql)
            .expect("expression tokenizes")
            .parse_expr()
            .expect("expression parses")
    }

    /// The names of the functions the calls in `expression` reach, each once.
    fn reached_names(
        expression: &Expr,
        scope: &super::CallScope<'_, GenericDialect>,
    ) -> Vec<String> {
        let calls = super::calls_in(expression, scope, &mut super::CarriedCalls::default());
        calls.functions().map(|function| function.name().to_owned()).collect()
    }

    /// A call whose name is built at run time matches no declaration, since
    /// which one it will reach is unknown until it runs.
    #[test]
    fn a_run_time_call_name_matches_no_declaration() {
        let db = ParserDB::<GenericDialect>::parse(
            "CREATE FUNCTION ping() RETURNS BOOLEAN AS 'SELECT TRUE';",
        )
        .expect("schema parses");
        let function = db
            .function_by_target(TargetName::new("ping", false), IdentifierCase::AsWritten)
            .expect("unambiguous lookup")
            .expect("function exists");
        let dynamic_name = ObjectName(vec![ObjectNamePart::Function(ObjectNamePartFunction {
            name: Ident::new("ping"),
            args: Vec::new(),
        })]);
        let scope = scope(&db);
        assert!(!scope.reaches(function, &dynamic_name, 0));
        assert!(!scope.reaches(function, &ObjectName(Vec::new()), 0));
        let run_time_schema = ObjectName(vec![
            ObjectNamePart::Function(ObjectNamePartFunction {
                name: Ident::new("IDENTIFIER"),
                args: Vec::new(),
            }),
            ObjectNamePart::Identifier(Ident::new("ping")),
        ]);
        assert!(!scope.reaches(function, &run_time_schema, 0));
    }

    /// The scope a call written on the default search path sees among the
    /// functions `db` stores, without the functions an engine provides.
    fn scope(db: &ParserDB<GenericDialect>) -> super::CallScope<'_, GenericDialect> {
        static NONE: Builtins<Node<sqlparser::ast::CreateFunction, GenericDialect>> =
            Builtins::none();
        super::CallScope {
            functions: &db.functions,
            builtins: &NONE,
            search_path: &[("public", false)],
            case: IdentifierCase::AsWritten,
        }
    }
}
