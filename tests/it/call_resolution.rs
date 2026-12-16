//! Tests that each call in a policy, check, column, domain or index
//! expression answers the functions it may reach, wherever it is nested.
#![expect(clippy::expect_used, clippy::panic, reason = "a test fails loudly on a broken premise")]
#![expect(
    clippy::disallowed_methods,
    reason = "test code ships in no binary, so walking the tree directly costs nothing"
)]

extern crate alloc;

use alloc::sync::Arc;
use core::{convert::Infallible, ops::ControlFlow};

use sql_traits::{
    errors::LookupError,
    prelude::*,
    structs::metadata::{ExpressionCalls, FunctionsByName},
};
use sqlparser::{
    ast::{CreateFunction, Expr, Statement, TableFactor, Visit, Visitor, visit_expressions},
    dialect::PostgreSqlDialect,
    parser::Parser,
};

fn parse(sql: &str) -> ParserDB<PostgreSqlDialect> {
    ParserDB::<PostgreSqlDialect>::parse(sql).expect("schema parses")
}

fn policy<'db>(
    db: &'db ParserDB<PostgreSqlDialect>,
    name: &str,
) -> &'db Node<sqlparser::ast::CreatePolicy, PostgreSqlDialect> {
    db.policies().find(|policy| policy.name() == name).expect("policy exists")
}

/// Every call of `expression`, in walk order, with the qualified names of the
/// functions `reached` answers for it.
fn reached_per_call(
    expression: &Expr,
    mut reached: impl FnMut(&sqlparser::ast::Function) -> Vec<String>,
) -> Vec<(String, Vec<String>)> {
    let mut calls = Vec::new();
    let ControlFlow::<Infallible>::Continue(()) = visit_expressions(expression, |expression| {
        if let Expr::Function(call) = expression {
            calls.push((call.name.to_string(), reached(call)));
        }
        ControlFlow::Continue(())
    });
    calls
}

fn names<'db>(
    functions: impl Iterator<Item = &'db Node<sqlparser::ast::CreateFunction, PostgreSqlDialect>>,
) -> Vec<String> {
    functions.map(|function| function.target_name().to_string()).collect()
}

/// Every call of `expression`, in walk order, with the qualified names of the
/// functions `lookup` answers for it.
fn names_per_call(
    expression: &Expr,
    mut lookup: impl FnMut(&sqlparser::ast::Function) -> Result<Vec<String>, LookupError>,
) -> Vec<(String, Vec<String>)> {
    reached_per_call(expression, |call| lookup(call).expect("call belongs to the queried object"))
}

/// Every call of `expression`, in walk order, with the call `lookup` names
/// when it refuses the call as no node of the object it queries.
fn refusals_per_call(
    expression: &Expr,
    mut lookup: impl FnMut(&sqlparser::ast::Function) -> Result<Vec<String>, LookupError>,
) -> Vec<(String, Vec<String>)> {
    reached_per_call(expression, |call| {
        match lookup(call) {
            Err(LookupError::CallNotInExpression { call }) => vec![call],
            Err(error) => panic!("unexpected error {error}"),
            Ok(_) => panic!("a call from elsewhere was answered"),
        }
    })
}

/// The calls of a policy resolve wherever they are nested, an unqualified
/// built-in through `pg_catalog`, each to the overloads taking its arguments.
#[test]
fn nested_policy_calls_reach_their_functions() {
    let db = parse(
        "CREATE SCHEMA auth;
         CREATE FUNCTION auth.uid() RETURNS TEXT LANGUAGE sql AS 'SELECT NULL';
         CREATE TABLE members (member TEXT);
         CREATE TABLE items (owner TEXT);
         CREATE POLICY p ON items USING (
             owner = ANY(string_to_array(current_setting('app.subjects', true), ','))
             OR EXISTS (SELECT 1 FROM members WHERE lower(member) = (SELECT auth.uid()))
         );",
    );
    let policy = policy(&db, "p");
    let using = policy.using_expression(&db).expect("literals read").expect("USING clause");
    let calls = names_per_call(using, |call| policy.functions_reached_by(call, &db).map(names));
    assert_eq!(
        calls,
        [
            ("string_to_array".to_owned(), vec!["pg_catalog.string_to_array".to_owned()]),
            ("current_setting".to_owned(), vec!["pg_catalog.current_setting".to_owned()]),
            // `lower` of text, of a range and of a multirange each take one.
            ("lower".to_owned(), vec!["pg_catalog.lower".to_owned(); 3]),
            ("auth.uid".to_owned(), vec!["auth.uid".to_owned()]),
        ]
    );
    let current_setting = policy
        .using_functions(&db)
        .expect("policy is held")
        .find(|function| function.name() == "current_setting")
        .expect("current_setting is called");
    assert_eq!(current_setting.argument_type_names(&db).count(), 2, "the overload taking two");
    assert_eq!(
        names(policy.using_functions(&db).expect("policy is held")),
        [
            "pg_catalog.string_to_array",
            "pg_catalog.current_setting",
            "pg_catalog.lower",
            "pg_catalog.lower",
            "pg_catalog.lower",
            "auth.uid"
        ]
    );
}

/// A clause holding a literal whose stored value is unknown still resolves
/// the calls borrowed from it.
#[test]
fn calls_of_a_clause_with_an_unread_literal_reach_their_functions() {
    let db = parse(
        "CREATE SCHEMA auth;
         CREATE FUNCTION auth.uid() RETURNS TEXT LANGUAGE sql AS 'SELECT NULL';
         CREATE TABLE items (owner TEXT, expires TIMESTAMPTZ);
         CREATE POLICY p ON items USING (expires > '2026-01-01 09:00' AND owner = auth.uid());",
    );
    let policy = policy(&db, "p");
    let using = policy.using_clause(&db).expect("policy is held").expect("USING clause");
    assert!(matches!(using, PolicyExpression::Written { .. }), "the literal needs a zone");
    let calls = names_per_call(using.expression(), |call| {
        policy.functions_reached_by(call, &db).map(names)
    });
    assert_eq!(calls, [("auth.uid".to_owned(), vec!["auth.uid".to_owned()])]);
}

/// Each call answers only for itself, the overload its argument types select
/// among those accepting its argument count.
#[test]
fn each_call_reaches_the_overload_its_arguments_select() {
    let db = parse(
        "CREATE FUNCTION f(x INT) RETURNS BOOL LANGUAGE sql AS 'SELECT true';
         CREATE FUNCTION f(x TEXT) RETURNS BOOL LANGUAGE sql AS 'SELECT true';
         CREATE FUNCTION f(x TEXT, y TEXT) RETURNS BOOL LANGUAGE sql AS 'SELECT true';
         CREATE TABLE items (owner TEXT);
         CREATE POLICY p ON items USING (f(owner)) WITH CHECK (f(owner, owner));",
    );
    let policy = policy(&db, "p");
    let arities = |expression: &Expr| {
        reached_per_call(expression, |call| {
            policy
                .functions_reached_by(call, &db)
                .expect("call belongs to the policy")
                .map(|function| function.argument_type_names(&db).collect::<Vec<_>>().join(", "))
                .collect()
        })
    };
    assert_eq!(
        arities(policy.using_expression(&db).expect("literals read").expect("USING clause")),
        [("f".to_owned(), vec!["TEXT".to_owned()])]
    );
    assert_eq!(
        arities(policy.check_expression(&db).expect("literals read").expect("WITH CHECK clause")),
        [("f".to_owned(), vec!["TEXT, TEXT".to_owned()])]
    );
}

/// A `VARIADIC` parameter collects at least one argument unless it has a
/// default, so a call passing none reaches only the overloads that need none,
/// and PostgreSQL refuses one reaching none.
#[test]
fn a_variadic_parameter_without_a_default_needs_an_argument() {
    let functions =
        "CREATE FUNCTION f(VARIADIC xs INT[]) RETURNS BOOL LANGUAGE sql AS 'SELECT true';
         CREATE FUNCTION g(VARIADIC xs INT[] DEFAULT '{}') RETURNS BOOL LANGUAGE sql AS 'SELECT true';
         CREATE TABLE items (owner TEXT);";
    let refused = ParserDB::<PostgreSqlDialect>::parse(&format!(
        "{functions} CREATE POLICY p ON items USING (f());"
    ));
    assert!(
        matches!(
            &refused,
            Err(sql_traits::errors::Error::UnresolvedCall { function_name, argument_types, .. })
                if function_name == "f" && argument_types.is_empty()
        ),
        "got {refused:?}"
    );
    let db = parse(&format!(
        "{functions} CREATE POLICY p ON items USING (
             f(1) AND f(1, 2) AND g() AND g(1)
             AND EXISTS (SELECT rank() OVER () FROM items)
         );"
    ));
    let policy = policy(&db, "p");
    let using = policy.using_expression(&db).expect("literals read").expect("USING clause");
    let calls = names_per_call(using, |call| policy.functions_reached_by(call, &db).map(names));
    assert_eq!(
        calls,
        [
            ("f".to_owned(), vec!["f".to_owned()]),
            ("f".to_owned(), vec!["f".to_owned()]),
            ("g".to_owned(), vec!["g".to_owned()]),
            ("g".to_owned(), vec!["g".to_owned()]),
            // The window function, and not the hypothetical-set aggregate.
            ("rank".to_owned(), vec!["pg_catalog.rank".to_owned()]),
        ]
    );
    let rank = policy
        .using_functions(&db)
        .expect("policy is held")
        .find(|function| function.name() == "rank")
        .expect("rank is called");
    assert_eq!(rank.argument_type_names(&db).count(), 0);
}

/// A call inside a subquery resolves under the path in force at the policy's
/// statement, whatever path the script ends on.
#[test]
fn a_subquery_call_resolves_under_the_statement_search_path() {
    let db = parse(
        "CREATE SCHEMA app;
         CREATE FUNCTION app.f(x TEXT) RETURNS BOOL LANGUAGE sql AS 'SELECT true';
         CREATE FUNCTION f(x TEXT) RETURNS BOOL LANGUAGE sql AS 'SELECT true';
         CREATE TABLE members (member TEXT);
         CREATE TABLE items (owner TEXT);
         SET search_path TO app;
         CREATE POLICY p ON public.items
             USING (EXISTS (SELECT 1 FROM public.members WHERE f(member)));
         SET search_path TO public;",
    );
    let policy = policy(&db, "p");
    let using = policy.using_expression(&db).expect("literals read").expect("USING clause");
    let calls = names_per_call(using, |call| policy.functions_reached_by(call, &db).map(names));
    assert_eq!(calls, [("f".to_owned(), vec!["app.f".to_owned()])]);
}

/// A call is matched by address, so one from a copy of the expression or
/// from another policy is refused.
#[test]
fn a_call_from_elsewhere_is_refused() {
    let db = parse(
        "CREATE TABLE items (owner TEXT);
         CREATE POLICY p ON items USING (lower(owner) = 'a');
         CREATE POLICY q ON items USING (lower(owner) = 'a');",
    );
    let p = policy(&db, "p");
    let q = policy(&db, "q");
    let using = q.using_expression(&db).expect("literals read").expect("USING clause");
    let copy = using.clone();
    for expression in [&copy, using] {
        let refusals =
            refusals_per_call(expression, |call| p.functions_reached_by(call, &db).map(names));
        assert_eq!(refusals, [("lower".to_owned(), vec!["lower(owner)".to_owned()])]);
    }
}

/// `CREATE OR REPLACE FUNCTION` and `ALTER POLICY` reach the per-call answers,
/// and a call to a function left alone keeps its answer.
#[test]
fn per_call_answers_follow_replacements_and_altered_clauses() {
    let db = parse(
        "CREATE FUNCTION f(x TEXT) RETURNS BOOL LANGUAGE sql AS 'SELECT true';
         CREATE FUNCTION g(x TEXT) RETURNS BOOL LANGUAGE sql AS 'SELECT true';
         CREATE TABLE items (owner TEXT);
         CREATE POLICY p ON items USING (f(owner) AND g(owner)) WITH CHECK (true);
         CREATE OR REPLACE FUNCTION f(x TEXT) RETURNS BOOL LANGUAGE sql STRICT AS 'SELECT true';
         ALTER POLICY p ON items WITH CHECK (EXISTS (SELECT g(owner)));",
    );
    let policy = policy(&db, "p");
    let behaviour = |expression: &Expr| {
        reached_per_call(expression, |call| {
            policy
                .functions_reached_by(call, &db)
                .expect("call belongs to the policy")
                .map(|function| format!("{} {}", function.name(), function.null_input_behavior()))
                .collect()
        })
    };
    assert_eq!(
        behaviour(policy.using_expression(&db).expect("literals read").expect("USING clause")),
        [
            ("f".to_owned(), vec!["f STRICT".to_owned()]),
            ("g".to_owned(), vec!["g CALLED ON NULL INPUT".to_owned()]),
        ]
    );
    assert_eq!(
        behaviour(policy.check_expression(&db).expect("literals read").expect("WITH CHECK clause")),
        [("g".to_owned(), vec!["g CALLED ON NULL INPUT".to_owned()])]
    );
}

/// A check constraint answers per call the same way, so a rule can name the
/// call that runs a volatile function, and refuses a call from a copy.
#[test]
fn check_constraint_calls_reach_their_functions() {
    let db = parse(
        "CREATE FUNCTION stamp(x TEXT) RETURNS BOOL LANGUAGE sql VOLATILE AS 'SELECT true';
         CREATE TABLE users (name TEXT, CHECK (lower(name) = name AND stamp(name)));",
    );
    let table = db.tables().next().expect("table exists");
    let check = table.check_constraints(&db).expect("table is held").next().expect("check");
    let calls = reached_per_call(check.expression(&db), |call| {
        check
            .functions_reached_by(call, &db)
            .expect("call belongs to the check")
            .map(|function| format!("{} {:?}", function.target_name(), function.volatility()))
            .collect()
    });
    assert_eq!(
        calls,
        [
            ("lower".to_owned(), vec!["pg_catalog.lower Immutable".to_owned(); 3]),
            ("stamp".to_owned(), vec!["stamp Volatile".to_owned()]),
        ]
    );
    let copy = check.expression(&db).clone();
    let refusals =
        refusals_per_call(&copy, |call| check.functions_reached_by(call, &db).map(names));
    assert_eq!(
        refusals,
        [
            ("lower".to_owned(), vec!["lower(name)".to_owned()]),
            ("stamp".to_owned(), vec!["stamp(name)".to_owned()]),
        ]
    );
}

/// `COALESCE`, `CURRENT_USER` and the other names PostgreSQL reads as
/// expressions are nodes of the expression that reach no function, while the
/// calls written inside them answer for themselves. A copy of one is refused.
#[test]
fn an_expression_form_reaches_no_function() {
    let db = parse(
        "CREATE TABLE items (owner TEXT, CHECK (coalesce(lower(owner), current_user) = owner));
         CREATE POLICY p ON items USING (owner = lower(current_user))
             WITH CHECK (owner = session_user);",
    );
    let lower = || vec!["pg_catalog.lower".to_owned(); 3];
    let policy = policy(&db, "p");
    let in_policy = |expression: &Expr| {
        names_per_call(expression, |call| policy.functions_reached_by(call, &db).map(names))
    };
    assert_eq!(
        in_policy(policy.using_expression(&db).expect("literals read").expect("USING clause")),
        [("lower".to_owned(), lower()), ("current_user".to_owned(), Vec::new())]
    );
    assert_eq!(
        in_policy(policy.check_expression(&db).expect("literals read").expect("WITH CHECK clause")),
        [("session_user".to_owned(), Vec::new())]
    );

    let table = db.tables().next().expect("table exists");
    let check = table.check_constraints(&db).expect("table is held").next().expect("check");
    let in_check = names_per_call(check.expression(&db), |call| {
        check.functions_reached_by(call, &db).map(names)
    });
    assert_eq!(
        in_check,
        [
            ("coalesce".to_owned(), Vec::new()),
            ("lower".to_owned(), lower()),
            ("current_user".to_owned(), Vec::new()),
        ]
    );

    let copy = policy.using_expression(&db).expect("literals read").expect("USING clause").clone();
    let refusals =
        refusals_per_call(&copy, |call| policy.functions_reached_by(call, &db).map(names));
    assert_eq!(
        refusals,
        [
            ("lower".to_owned(), vec!["lower(current_user)".to_owned()]),
            ("current_user".to_owned(), vec!["current_user".to_owned()]),
        ]
    );
}

/// The default and the generation expression of a column answer per call
/// under the path in force when the table was written, whatever path the
/// script ends on, and a call from a copy is refused.
#[test]
fn column_expression_calls_resolve_under_the_statement_search_path() {
    let db = parse(
        "CREATE SCHEMA app;
         CREATE FUNCTION app.f(x INT) RETURNS INT LANGUAGE sql IMMUTABLE AS 'SELECT x';
         CREATE FUNCTION f(x INT) RETURNS INT LANGUAGE sql IMMUTABLE AS 'SELECT x';
         CREATE FUNCTION app.d() RETURNS INT LANGUAGE sql AS 'SELECT 1';
         CREATE FUNCTION d() RETURNS INT LANGUAGE sql AS 'SELECT 1';
         SET search_path TO app;
         CREATE TABLE public.t (
             x INT DEFAULT d(),
             y INT GENERATED ALWAYS AS (f(x) + 1) STORED,
             z INT
         );
         SET search_path TO public;",
    );
    let table = db.tables().next().expect("table exists");
    let column = |name: &str| {
        table.column(name, &db, IdentifierCase::AsWritten).expect("table is held").expect(name)
    };
    let (x, y, z) = (column("x"), column("y"), column("z"));
    let default = x.default_expression().expect("x has a default");
    let generation = y.generation_expression().expect("y is generated");
    assert_eq!(default.to_string(), "d()");
    assert_eq!(generation.to_string(), "f(x) + 1");
    assert!(x.generation_expression().is_none());
    assert!(y.default_expression().is_none());
    assert!(z.default_expression().is_none() && z.generation_expression().is_none());
    assert_eq!(
        names_per_call(default, |call| x.functions_reached_by(call, &db).map(names)),
        [("d".to_owned(), vec!["app.d".to_owned()])]
    );
    assert_eq!(
        names_per_call(generation, |call| y.functions_reached_by(call, &db).map(names)),
        [("f".to_owned(), vec!["app.f".to_owned()])]
    );
    let refusals =
        refusals_per_call(generation, |call| x.functions_reached_by(call, &db).map(names));
    assert_eq!(refusals, [("f".to_owned(), vec!["f(x)".to_owned()])]);
    let copy = generation.clone();
    let refusals = refusals_per_call(&copy, |call| y.functions_reached_by(call, &db).map(names));
    assert_eq!(refusals, [("f".to_owned(), vec!["f(x)".to_owned()])]);
}

/// A default set later reaches the function the path in force at the
/// `ALTER TABLE` selects.
#[test]
fn an_altered_column_default_answers_its_own_calls() {
    let db = parse(
        "CREATE SCHEMA app;
         CREATE FUNCTION app.d() RETURNS INT LANGUAGE sql AS 'SELECT 1';
         CREATE FUNCTION d() RETURNS INT LANGUAGE sql AS 'SELECT 1';
         CREATE FUNCTION f(x INT) RETURNS INT LANGUAGE sql IMMUTABLE AS 'SELECT x';
         CREATE TABLE t (x INT, y INT GENERATED ALWAYS AS (f(x)) STORED);
         SET search_path TO app;
         ALTER TABLE public.t ALTER COLUMN x SET DEFAULT d();
         SET search_path TO public;",
    );
    let table = db.tables().next().expect("table exists");
    let column = |name: &str| {
        table.column(name, &db, IdentifierCase::AsWritten).expect("table is held").expect(name)
    };
    let (x, y) = (column("x"), column("y"));
    let default = x.default_expression().expect("x has a default");
    assert_eq!(
        names_per_call(default, |call| x.functions_reached_by(call, &db).map(names)),
        [("d".to_owned(), vec!["app.d".to_owned()])]
    );
    let generation = y.generation_expression().expect("y is generated");
    assert_eq!(
        names_per_call(generation, |call| y.functions_reached_by(call, &db).map(names)),
        [("f".to_owned(), vec!["f".to_owned()])]
    );
}

/// The default and every check of a domain answer per call under the path
/// in force when the domain was created, each check counting its own calls
/// whatever the default and the earlier checks call.
#[test]
fn domain_expression_calls_resolve_under_the_statement_search_path() {
    let db = parse(
        "CREATE SCHEMA app;
         CREATE FUNCTION app.ok(x INT) RETURNS BOOL LANGUAGE sql AS 'SELECT true';
         CREATE FUNCTION ok(x INT) RETURNS BOOL LANGUAGE sql AS 'SELECT true';
         CREATE FUNCTION app.d() RETURNS INT LANGUAGE sql AS 'SELECT 1';
         CREATE FUNCTION d() RETURNS INT LANGUAGE sql AS 'SELECT 1';
         SET search_path TO app;
         CREATE DOMAIN public.checked AS INT DEFAULT d()
             CHECK (ok(VALUE)) CHECK (VALUE > 0 AND abs(VALUE) < 9 AND ok(VALUE));
         SET search_path TO public;",
    );
    let domain = db.domains().next().expect("domain exists");
    let default = domain.default_expression().expect("the domain has a default");
    assert_eq!(
        names_per_call(default, |call| domain.functions_reached_by(call, &db).map(names)),
        [("d".to_owned(), vec!["app.d".to_owned()])]
    );
    let checks: Vec<_> = domain
        .check_expressions()
        .map(|check| {
            (
                check.to_string(),
                names_per_call(check, |call| domain.functions_reached_by(call, &db).map(names)),
            )
        })
        .collect();
    let ok = || ("ok".to_owned(), vec!["app.ok".to_owned()]);
    let abs = vec!["pg_catalog.abs".to_owned(); 6];
    assert_eq!(
        checks,
        [
            ("ok(VALUE)".to_owned(), vec![ok()]),
            (
                "VALUE > 0 AND abs(VALUE) < 9 AND ok(VALUE)".to_owned(),
                vec![("abs".to_owned(), abs), ok()]
            ),
        ]
    );
    let copy = default.clone();
    let refusals =
        refusals_per_call(&copy, |call| domain.functions_reached_by(call, &db).map(names));
    assert_eq!(refusals, [("d".to_owned(), vec!["d()".to_owned()])]);
}

/// A check `DROP FUNCTION … CASCADE` removes from a domain takes its calls
/// along, so the checks left keep answering for their own.
#[test]
fn domain_checks_left_by_a_cascade_answer_their_calls() {
    let db = parse(
        "CREATE FUNCTION gone(x INT) RETURNS BOOL LANGUAGE sql AS 'SELECT true';
         CREATE FUNCTION ok(x INT) RETURNS BOOL LANGUAGE sql AS 'SELECT true';
         CREATE DOMAIN checked AS INT CHECK (gone(VALUE)) CHECK (ok(VALUE));
         DROP FUNCTION gone(INT) CASCADE;",
    );
    let domain = db.domains().next().expect("domain exists");
    let checks: Vec<_> = domain
        .check_expressions()
        .map(|check| {
            names_per_call(check, |call| domain.functions_reached_by(call, &db).map(names))
        })
        .collect();
    assert_eq!(checks, [[("ok".to_owned(), vec!["ok".to_owned()])]]);
}

/// A domain asked about its calls in a database that does not hold it is
/// refused as absent.
#[test]
fn a_domain_from_another_database_is_refused() {
    let schema = "CREATE FUNCTION ok(x INT) RETURNS BOOL LANGUAGE sql AS 'SELECT true';
                  CREATE DOMAIN checked AS INT CHECK (ok(VALUE));";
    let held = parse(schema);
    let other = parse("CREATE TABLE t (x INT);");
    let domain = held.domains().next().expect("domain exists");
    let check = domain.check_expressions().next().expect("the domain has a check");
    let refusals = reached_per_call(check, |call| {
        match domain.functions_reached_by(call, &other) {
            Err(LookupError::ObjectNotInDatabase { object, .. }) => vec![object],
            Err(error) => panic!("unexpected error {error}"),
            Ok(_) => panic!("a domain the database lacks was answered"),
        }
    });
    assert_eq!(refusals, [("ok".to_owned(), vec!["`checked`".to_owned()])]);
}

/// The schema of the index tests, whose index binds its calls under a path
/// the script then leaves.
const MOVED_PATH_INDEX: &str = "CREATE SCHEMA earlier;
     CREATE SCHEMA later;
     CREATE FUNCTION earlier.norm(x INT) RETURNS INT LANGUAGE sql IMMUTABLE AS 'SELECT x';
     CREATE FUNCTION later.norm(x INT) RETURNS INT LANGUAGE sql IMMUTABLE AS 'SELECT -x';
     CREATE FUNCTION earlier.keep(x INT) RETURNS BOOL LANGUAGE sql IMMUTABLE AS 'SELECT true';
     CREATE FUNCTION later.keep(x INT) RETURNS BOOL LANGUAGE sql IMMUTABLE AS 'SELECT true';
     CREATE TABLE public.t (x INT, y INT);
     SET search_path = earlier, public;
     CREATE INDEX keyed ON public.t (norm(x), y, (norm(y) + 1)) WHERE keep(x) AND norm(y) > 0;
     CREATE INDEX plain ON public.t (norm(x));
     SET search_path = later, public;";

/// Each call of an expression, in walk order, with the qualified names of
/// the functions it reaches.
type CallsReached = Vec<(String, Vec<String>)>;

/// The calls of `index`'s key and predicate, each with the functions it
/// reaches in `db`.
fn index_calls(
    db: &ParserDB<PostgreSqlDialect>,
    index: &<ParserDB<PostgreSqlDialect> as DatabaseLike>::Index,
) -> (CallsReached, CallsReached) {
    let expression = index.expression(db).expect("the index is held");
    let predicate = index.predicate().expect("the index is partial");
    let lookup = |call: &sqlparser::ast::Function| index.functions_reached_by(call, db).map(names);
    (names_per_call(expression, lookup), names_per_call(predicate, lookup))
}

/// The key and the predicate of an index answer per call under the path in
/// force at `CREATE INDEX`, whatever path the script ends on, the predicate
/// counting its calls after every call of the key.
#[test]
fn index_calls_resolve_under_the_statement_search_path() {
    let db = parse(MOVED_PATH_INDEX);
    let index = db.indexes().find(|index| index.name() == Some("keyed")).expect("index exists");
    let norm = || ("norm".to_owned(), vec!["earlier.norm".to_owned()]);
    let keep = ("keep".to_owned(), vec!["earlier.keep".to_owned()]);
    assert_eq!(index_calls(&db, index), (vec![norm(), norm()], vec![keep, norm()]));
}

/// A column rename rewrites the key of an index over it, whose calls keep
/// the functions they were bound to whatever path the rename runs under.
#[test]
fn index_calls_survive_a_rename_under_another_path() {
    let db = parse(&format!("{MOVED_PATH_INDEX} ALTER TABLE public.t RENAME COLUMN y TO z;"));
    let index = db.indexes().find(|index| index.name() == Some("keyed")).expect("index exists");
    let norm = || ("norm".to_owned(), vec!["earlier.norm".to_owned()]);
    let keep = ("keep".to_owned(), vec!["earlier.keep".to_owned()]);
    assert_eq!(index_calls(&db, index), (vec![norm(), norm()], vec![keep, norm()]));
}

/// A call copied out of an index, or borrowed from another index, is refused
/// as no node of the index asked.
#[test]
fn an_index_refuses_calls_it_does_not_hold() {
    let db = parse(MOVED_PATH_INDEX);
    let index =
        |name: &str| db.indexes().find(|index| index.name() == Some(name)).expect("index exists");
    let (keyed, plain) = (index("keyed"), index("plain"));
    let copy = keyed.predicate().expect("the index is partial").clone();
    let refusals =
        refusals_per_call(&copy, |call| keyed.functions_reached_by(call, &db).map(names));
    assert_eq!(
        refusals,
        [
            ("keep".to_owned(), vec!["keep(x)".to_owned()]),
            ("norm".to_owned(), vec!["norm(y)".to_owned()])
        ]
    );
    let other = plain.expression(&db).expect("the index is held");
    let refusals =
        refusals_per_call(other, |call| keyed.functions_reached_by(call, &db).map(names));
    assert_eq!(refusals, [("norm".to_owned(), vec!["norm(x)".to_owned()])]);
}

/// Every `FROM` item of `node` written as a call, in walk order, with what
/// `lookup` answers for it.
fn per_relation_call<T>(
    node: &impl Visit,
    mut lookup: impl FnMut(WrittenCall<'_>) -> T,
) -> Vec<(String, T)> {
    struct Relations<'f, T> {
        lookup: &'f mut dyn FnMut(WrittenCall<'_>) -> T,
        answers: Vec<(String, T)>,
    }
    impl<T> Visitor for Relations<'_, T> {
        type Break = Infallible;

        fn pre_visit_table_factor(&mut self, factor: &TableFactor) -> ControlFlow<Infallible> {
            if let Some(call) = WrittenCall::relation(factor) {
                self.answers.push((call.to_string(), (self.lookup)(call)));
            }
            ControlFlow::Continue(())
        }
    }
    let mut relations = Relations { lookup: &mut lookup, answers: Vec::new() };
    let ControlFlow::Continue(()) = node.visit(&mut relations);
    relations.answers
}

/// A policy reading set-returning helpers in `FROM`, after an expression
/// form that the walk meets first.
const FROM_CALL_POLICY: &str = "CREATE SCHEMA app;
     CREATE TABLE members (team_id INT, member TEXT);
     CREATE FUNCTION app.my_teams() RETURNS SETOF INT LANGUAGE sql STABLE AS 'SELECT 1';
     CREATE FUNCTION my_teams() RETURNS SETOF INT LANGUAGE sql STABLE
         AS $$ SELECT team_id FROM members WHERE member = current_setting('app.user_id', true) $$;
     CREATE FUNCTION team_size(team INT, depth INT) RETURNS SETOF INT LANGUAGE sql STABLE
         AS 'SELECT 1';
     SET search_path TO app, public;
     CREATE POLICY w ON public.members FOR INSERT WITH CHECK (
         team_id IN (SELECT coalesce(t, 0) FROM my_teams() t CROSS JOIN LATERAL team_size(t, 1) s
                     WHERE lower(member) = 'a')
     );
     SET search_path TO public;";

/// A `FROM` item written as a call answers the functions it reaches under
/// the path of the statement that wrote the policy, `LATERAL` or not, and
/// the function expressions beside it keep their own answers.
#[test]
fn a_from_call_in_a_policy_reaches_its_functions() {
    let db = parse(FROM_CALL_POLICY);
    let policy = policy(&db, "w");
    let check = policy.check_expression(&db).expect("literals read").expect("WITH CHECK clause");
    let relations = per_relation_call(check, |call| {
        names(policy.functions_reached_by(call, &db).expect("call belongs to the policy"))
    });
    assert_eq!(
        relations,
        [
            ("my_teams()".to_owned(), vec!["app.my_teams".to_owned()]),
            ("team_size(t, 1)".to_owned(), vec!["team_size".to_owned()]),
        ]
    );
    let calls = names_per_call(check, |call| policy.functions_reached_by(call, &db).map(names));
    // `lower` takes one argument as text, a range or a multirange.
    let lower = vec!["pg_catalog.lower".to_owned(); 3];
    assert_eq!(calls, [("coalesce".to_owned(), Vec::new()), ("lower".to_owned(), lower)]);
}

/// A `FROM` call copied out of a policy is refused as no node of it.
#[test]
fn a_copied_from_call_is_refused() {
    let db = parse(FROM_CALL_POLICY);
    let policy = policy(&db, "w");
    let copy =
        policy.check_expression(&db).expect("literals read").expect("WITH CHECK clause").clone();
    let refusals = per_relation_call(&copy, |call| {
        match policy.functions_reached_by(call, &db).map(names) {
            Err(LookupError::CallNotInExpression { call }) => call,
            other => panic!("a call from elsewhere was answered: {other:?}"),
        }
    });
    assert_eq!(
        refusals,
        [
            ("my_teams()".to_owned(), "my_teams()".to_owned()),
            ("team_size(t, 1)".to_owned(), "team_size(t, 1)".to_owned()),
        ]
    );
}

/// A `FROM` call written in any statement reaches the functions the
/// database's path finds, and a `FROM` item naming a relation is no call.
#[test]
fn a_from_call_in_any_statement_reaches_its_functions() {
    let db = parse(FROM_CALL_POLICY);
    let statements = Parser::parse_sql(
        &PostgreSqlDialect {},
        "SELECT t FROM members, my_teams() t, LATERAL app.my_teams() u",
    )
    .expect("query parses");
    let [Statement::Query(query)] = statements.as_slice() else { panic!("one query") };
    let relations = per_relation_call(query, |call| {
        names(
            db.functions_reached_by(call, IdentifierCase::AsWritten)
                .expect("the called name resolves"),
        )
    });
    assert_eq!(
        relations,
        [
            ("my_teams()".to_owned(), vec!["my_teams".to_owned()]),
            ("app.my_teams()".to_owned(), vec!["app.my_teams".to_owned()]),
        ]
    );
}

/// A call resolved among given functions reaches those its name folds to, a
/// quoted name only the one stored with that spelling, each in the order the
/// functions were given.
#[test]
fn a_resolved_call_reaches_its_namesakes_in_the_order_given() {
    let db = parse(
        "CREATE SCHEMA app;
         CREATE FUNCTION app.f(x INT) RETURNS BOOL LANGUAGE sql AS 'SELECT true';
         CREATE FUNCTION g(x INT) RETURNS BOOL LANGUAGE sql AS 'SELECT true';
         CREATE FUNCTION f(x INT) RETURNS BOOL LANGUAGE sql AS 'SELECT true';
         CREATE FUNCTION \"F\"(x INT) RETURNS BOOL LANGUAGE sql AS 'SELECT true';",
    );
    let declared = |name: &str| {
        let function = db.functions().find(|function| function.target_name().to_string() == name);
        Arc::new(function.expect("the function is declared").clone())
    };
    let given = [declared("app.f"), declared("g"), declared("f"), declared("\"F\"")];
    let reached = |functions: &[Arc<Node<CreateFunction, PostgreSqlDialect>>], sql: &str| {
        let functions: FunctionsByName<Node<CreateFunction, PostgreSqlDialect>> =
            functions.iter().cloned().collect();
        let expression = Parser::new(&PostgreSqlDialect {})
            .try_with_sql(sql)
            .and_then(|mut parser| parser.parse_expr())
            .expect("the expression parses");
        let calls = ExpressionCalls::resolve(
            &expression,
            &functions,
            &[("app", false), ("public", false)],
            IdentifierCase::AsWritten,
        );
        names(calls.functions())
    };
    let reversed: Vec<Arc<Node<CreateFunction, PostgreSqlDialect>>> =
        given.iter().rev().cloned().collect();
    assert_eq!(reached(&given, "F(1)"), ["app.f", "f"]);
    assert_eq!(reached(&reversed, "f(1)"), ["f", "app.f"]);
    assert_eq!(reached(&given, "\"F\"(1)"), ["\"F\""]);
    assert_eq!(reached(&reversed, "g(1) AND f(1, 2)"), ["g"]);
}
