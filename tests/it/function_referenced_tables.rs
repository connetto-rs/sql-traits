//! The tables a function body reads, resolved under the `search_path` the
//! body runs with.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use sql_traits::{errors::LookupError, prelude::*};
use sqlparser::{
    ast::Statement,
    dialect::{BigQueryDialect, GenericDialect, HiveDialect, MsSqlDialect, PostgreSqlDialect},
    parser::Parser,
};

use crate::support::relation_labels::relation_label;

fn postgres(sql: &str) -> ParserDB<PostgreSqlDialect> {
    ParserDB::<PostgreSqlDialect>::parse(sql).expect("schema parses")
}

fn read_by<D: ParserDialect>(
    database: &ParserDB<D>,
    function: &str,
) -> Result<Vec<String>, LookupError> {
    let function = database
        .function_by_target(TargetName::new(function, false), IdentifierCase::AsWritten)
        .expect("unambiguous lookup")
        .expect("function exists");
    Ok(function
        .referenced_tables(database)?
        .into_iter()
        .map(|table| format!("{}.{}", table.table_schema().unwrap_or("public"), table.table_name()))
        .collect())
}

const TWO_DOCS: &str = "
    CREATE SCHEMA app;
    CREATE TABLE app.docs (id INT);
    CREATE TABLE public.docs (id INT);
";

#[test]
fn an_emptied_path_reaches_only_qualified_names() {
    let database = postgres(
        "CREATE TABLE owner_admins (owner uuid);
         CREATE TABLE audit (owner uuid);
         CREATE FUNCTION qualified(o uuid) RETURNS boolean LANGUAGE sql SECURITY DEFINER
             SET search_path = ''
             AS $$ SELECT EXISTS (SELECT 1 FROM public.owner_admins WHERE owner = o) $$;
         CREATE FUNCTION unqualified(o uuid) RETURNS boolean LANGUAGE sql SECURITY DEFINER
             SET search_path = ''
             AS $$ SELECT EXISTS (SELECT 1 FROM owner_admins WHERE owner = o) $$;",
    );
    assert_eq!(read_by(&database, "qualified").unwrap(), ["public.owner_admins"]);
    // The schema's own path would carry this name into `public`, the
    // function's empty one carries it nowhere.
    assert_eq!(read_by(&database, "unqualified").unwrap(), Vec::<String>::new());
}

#[test]
fn the_function_path_decides_over_the_schema_path() {
    let database = postgres(&format!(
        "{TWO_DOCS}
         CREATE FUNCTION own_path() RETURNS INT LANGUAGE sql SET search_path TO app
             AS 'SELECT count(*) FROM docs';
         CREATE FUNCTION session_path() RETURNS INT LANGUAGE sql
             AS 'SELECT count(*) FROM docs';"
    ));
    assert_eq!(read_by(&database, "own_path").unwrap(), ["app.docs"]);
    assert_eq!(read_by(&database, "session_path").unwrap(), ["public.docs"]);
}

#[test]
fn the_path_follows_later_alterations() {
    let database = postgres(&format!(
        "{TWO_DOCS}
         CREATE FUNCTION altered() RETURNS INT LANGUAGE sql AS 'SELECT count(*) FROM docs';
         ALTER FUNCTION altered() SET search_path = app;
         CREATE FUNCTION reset() RETURNS INT LANGUAGE sql SET search_path = app
             AS 'SELECT count(*) FROM docs';
         ALTER FUNCTION reset() RESET search_path;
         CREATE FUNCTION defaulted() RETURNS INT LANGUAGE sql SET search_path = app
             AS 'SELECT count(*) FROM docs';
         ALTER FUNCTION defaulted() SET search_path TO DEFAULT;"
    ));
    assert_eq!(read_by(&database, "altered").unwrap(), ["app.docs"]);
    assert_eq!(read_by(&database, "reset").unwrap(), ["public.docs"]);
    // `TO DEFAULT` drops the function's own setting, as `RESET` does.
    assert_eq!(read_by(&database, "defaulted").unwrap(), ["public.docs"]);
}

#[test]
fn from_current_keeps_the_path_of_its_statement() {
    let database = postgres(&format!(
        "{TWO_DOCS}
         SET search_path = app;
         CREATE FUNCTION public.created() RETURNS INT LANGUAGE sql SET search_path FROM CURRENT
             AS 'SELECT count(*) FROM docs';
         CREATE FUNCTION public.altered() RETURNS INT LANGUAGE sql AS 'SELECT count(*) FROM docs';
         ALTER FUNCTION public.altered() SET search_path FROM CURRENT;
         SET search_path = public;"
    ));
    assert_eq!(read_by(&database, "created").unwrap(), ["app.docs"]);
    assert_eq!(read_by(&database, "altered").unwrap(), ["app.docs"]);
    let created = database
        .function_by_target(TargetName::new("created", false), IdentifierCase::AsWritten)
        .unwrap()
        .unwrap();
    // PostgreSQL stores the path the clause read, never the clause.
    assert_eq!(
        created.configuration_parameters().iter().map(ToString::to_string).collect::<Vec<_>>(),
        ["SET search_path = app"]
    );
}

#[test]
fn the_temporary_schema_comes_first_unless_the_path_places_it() {
    let database = postgres(
        "CREATE SCHEMA app;
         CREATE TABLE app.docs (id INT);
         CREATE TEMP TABLE docs (id INT);
         CREATE FUNCTION temp_first() RETURNS INT LANGUAGE sql SET search_path = app
             AS 'SELECT count(*) FROM docs';
         CREATE FUNCTION temp_last() RETURNS INT LANGUAGE sql SET search_path = app, pg_temp
             AS 'SELECT count(*) FROM docs';",
    );
    let temporary = |function: &str| {
        let function = database
            .function_by_target(TargetName::new(function, false), IdentifierCase::AsWritten)
            .unwrap()
            .unwrap();
        function
            .referenced_tables(&database)
            .unwrap()
            .into_iter()
            .map(TableLike::is_temporary)
            .collect::<Vec<_>>()
    };
    assert_eq!(temporary("temp_first"), [true]);
    assert_eq!(temporary("temp_last"), [false]);
}

#[test]
fn every_statement_and_return_expression_is_read() {
    let database = postgres(
        "CREATE TABLE docs (id INT);
         CREATE TABLE audit (id INT);
         CREATE TABLE archive (id INT);
         CREATE FUNCTION touch(d INT) RETURNS INT LANGUAGE sql AS $$
             INSERT INTO audit VALUES (d);
             WITH archive AS (SELECT 1 AS id) SELECT count(*) FROM docs, archive;
         $$;
         CREATE FUNCTION counted() RETURNS BIGINT LANGUAGE sql
             RETURN (SELECT count(*) FROM archive);
         CREATE FUNCTION atomic(d INT) RETURNS BIGINT LANGUAGE sql BEGIN ATOMIC
             INSERT INTO audit VALUES (d);
             UPDATE docs SET id = d WHERE id IN (SELECT id FROM archive);
             RETURN (SELECT count(*) FROM docs);
         END;",
    );
    // The `WITH` item shadows the table of the same name.
    assert_eq!(read_by(&database, "touch").unwrap(), ["public.audit", "public.docs"]);
    assert_eq!(read_by(&database, "counted").unwrap(), ["public.archive"]);
    assert_eq!(
        read_by(&database, "atomic").unwrap(),
        ["public.audit", "public.docs", "public.archive"]
    );
}

#[test]
fn a_procedure_call_in_a_body_cannot_be_read() {
    let database = postgres(
        "CREATE TABLE docs (id INT);
         CREATE FUNCTION calls() RETURNS INT LANGUAGE sql
             AS 'CALL elsewhere(); SELECT count(*)::int FROM docs';",
    );
    assert_eq!(
        read_by(&database, "calls"),
        Err(LookupError::FunctionBodyUnresolvable {
            function: "calls".to_string(),
            statement: "CALL elsewhere()".to_string(),
        })
    );
}

/// A `RETURN` or `BEGIN ATOMIC` body is bound when the function is created,
/// so the path the function sets for its own runs does not reach it.
#[test]
fn a_bound_body_reads_what_it_reached_at_creation() {
    let database = postgres(
        "CREATE SCHEMA app;
         CREATE TABLE docs (id INT);
         CREATE TABLE app.docs (id INT);
         CREATE FUNCTION counted() RETURNS BIGINT LANGUAGE sql SET search_path = app
             RETURN (SELECT count(*) FROM docs);
         CREATE FUNCTION atomic() RETURNS BIGINT LANGUAGE sql SET search_path = app
             BEGIN ATOMIC SELECT count(*) FROM docs; END;",
    );
    assert_eq!(read_by(&database, "counted").unwrap(), ["public.docs"]);
    assert_eq!(read_by(&database, "atomic").unwrap(), ["public.docs"]);
}

/// A block body stores a temporary relation by its bare name, which reads
/// back as the temporary relation.
#[test]
fn a_block_body_reads_the_temporary_relation_it_bound() {
    let database = postgres(
        "CREATE TEMP TABLE scratch (id INT);
         CREATE FUNCTION atomic() RETURNS BIGINT LANGUAGE sql
             BEGIN ATOMIC SELECT count(*) FROM scratch; END;",
    );
    let function = database
        .function_by_target(TargetName::new("atomic", false), IdentifierCase::AsWritten)
        .unwrap()
        .unwrap();
    let temporary: Vec<bool> = function
        .referenced_tables(&database)
        .unwrap()
        .into_iter()
        .map(TableLike::is_temporary)
        .collect();
    assert_eq!(temporary, [true]);
}

#[test]
fn a_body_without_a_language_clause_reads_as_sql() {
    let database = ParserDB::<GenericDialect>::parse(
        "CREATE TABLE docs (id INT);
         CREATE FUNCTION unstated() RETURNS INT AS 'SELECT count(*) FROM docs';",
    )
    .unwrap();
    assert_eq!(read_by(&database, "unstated").unwrap(), ["public.docs"]);
}

#[test]
fn a_body_in_another_language_cannot_be_read() {
    let database = postgres(
        "CREATE TABLE docs (id INT);
         CREATE FUNCTION procedural() RETURNS INT LANGUAGE plperl AS $$ return 1; $$;
         CREATE FUNCTION native() RETURNS INT LANGUAGE c AS 'module', 'symbol';",
    );
    assert_eq!(
        read_by(&database, "procedural"),
        Err(LookupError::FunctionBodyNotSql {
            function: "procedural".to_string(),
            language: "plperl".to_string(),
        })
    );
    assert!(matches!(
        read_by(&database, "native"),
        Err(LookupError::FunctionBodyNotSql { language, .. }) if language == "c"
    ));
}

#[test]
fn a_malformed_body_is_reported() {
    let database =
        postgres("CREATE FUNCTION broken() RETURNS INT LANGUAGE sql AS 'SELECT FROM WHERE (';");
    assert!(matches!(
        read_by(&database, "broken"),
        Err(LookupError::FunctionBodyUnparsable { function, .. }) if function == "broken"
    ));
}

#[test]
fn bodies_the_input_already_parsed_are_read() {
    let sql_server = ParserDB::<MsSqlDialect>::parse(
        "CREATE TABLE docs (id INT);
         CREATE TABLE audit (id INT);
         CREATE FUNCTION counted() RETURNS INT AS BEGIN RETURN (SELECT COUNT(*) FROM docs); END;
         CREATE FUNCTION listed() RETURNS TABLE AS RETURN SELECT id FROM audit;
         CREATE FUNCTION after_listed() RETURNS INT
             AS BEGIN SELECT listed(); RETURN (SELECT COUNT(*) FROM docs); END;",
    )
    .unwrap();
    assert_eq!(read_by(&sql_server, "counted").unwrap(), ["public.docs"]);
    assert_eq!(read_by(&sql_server, "listed").unwrap(), ["public.audit"]);
    // A query body sets no path, so a name after a call to it still resolves.
    assert_eq!(read_by(&sql_server, "after_listed").unwrap(), ["public.docs"]);

    let big_query = ParserDB::<BigQueryDialect>::parse(
        "CREATE TABLE docs (id INT64);
         CREATE FUNCTION counted() RETURNS INT64 AS ((SELECT COUNT(*) FROM docs));
         CREATE FUNCTION described() RETURNS INT64 OPTIONS (description = 'count')
             AS ((SELECT COUNT(*) FROM docs));",
    )
    .unwrap();
    assert_eq!(read_by(&big_query, "counted").unwrap(), ["public.docs"]);
    assert_eq!(read_by(&big_query, "described").unwrap(), ["public.docs"]);
}

#[test]
fn a_multi_table_delete_list_is_read() {
    let database = postgres(
        "CREATE TABLE docs (id INT);
         CREATE TABLE audit (id INT);
         CREATE FUNCTION purge() RETURNS INT LANGUAGE sql
             AS 'DELETE docs, audit FROM docs JOIN audit ON docs.id = audit.id';
         CREATE FUNCTION malformed() RETURNS INT LANGUAGE sql AS 'DELETE a.b.c FROM docs';",
    );
    let mut read = read_by(&database, "purge").unwrap();
    read.sort();
    assert_eq!(read, ["public.audit", "public.docs"]);
    assert!(matches!(
        read_by(&database, "malformed"),
        Err(LookupError::InvalidObjectName { object_name, .. }) if object_name == "a.b.c"
    ));
}

#[test]
fn from_current_keeps_an_emptied_path() {
    let database = postgres(
        "CREATE TABLE docs (id INT);
         SET search_path = '';
         CREATE FUNCTION public.isolated() RETURNS INT LANGUAGE sql SET search_path FROM CURRENT
             AS 'SELECT count(*) FROM public.docs';
         SET search_path = public;
         CREATE FUNCTION bare() RETURNS INT LANGUAGE sql AS 'SELECT count(*) FROM docs';
         ALTER FUNCTION bare() SET search_path FROM CURRENT;",
    );
    let isolated = database
        .function_by_target(TargetName::new("isolated", false), IdentifierCase::AsWritten)
        .unwrap()
        .unwrap();
    // PostgreSQL spells the empty schema name `""` in `pg_proc.proconfig`.
    assert_eq!(
        isolated.configuration_parameters().iter().map(ToString::to_string).collect::<Vec<_>>(),
        ["SET search_path = \"\""]
    );
    assert_eq!(read_by(&database, "isolated").unwrap(), ["public.docs"]);
    assert_eq!(read_by(&database, "bare").unwrap(), ["public.docs"]);
}

#[test]
fn code_outside_the_schema_cannot_be_read() {
    fn unavailable<D: ParserDialect>(database: &ParserDB<D>, function: &str) {
        assert_eq!(
            read_by(database, function),
            Err(LookupError::FunctionBodyUnavailable { function: function.to_string() })
        );
    }
    let declared = ParserDB::<GenericDialect>::parse(
        "CREATE FUNCTION declared() RETURNS INT;
         CREATE FUNCTION procedural() RETURNS INT LANGUAGE plpgsql;",
    )
    .unwrap();
    unavailable(&declared, "declared");
    unavailable(&declared, "procedural");

    let remote = ParserDB::<BigQueryDialect>::parse(
        "CREATE FUNCTION remote() RETURNS INT64 REMOTE WITH CONNECTION us.c
             OPTIONS (endpoint = 'https://example.com');",
    )
    .unwrap();
    unavailable(&remote, "remote");

    let jar = ParserDB::<HiveDialect>::parse(
        "CREATE FUNCTION jarred AS 'com.example.Jarred' USING JAR 'udf.jar';",
    )
    .unwrap();
    unavailable(&jar, "jarred");
}

#[test]
fn the_function_path_reads_entries_as_postgresql_does() {
    let database = postgres(
        "CREATE SCHEMA \"App\"; CREATE TABLE \"App\".docs (id INT);
         CREATE SCHEMA app; CREATE TABLE app.docs (id INT);
         CREATE SCHEMA \"7\"; CREATE TABLE \"7\".docs (id INT);
         CREATE FUNCTION exact() RETURNS INT LANGUAGE sql SET search_path = 'App'
             AS 'SELECT count(*) FROM docs';
         CREATE FUNCTION numbered() RETURNS INT LANGUAGE sql SET search_path = 007
             AS 'SELECT count(*) FROM docs';",
    );
    assert_eq!(read_by(&database, "exact").unwrap(), ["App.docs"]);
    assert_eq!(read_by(&database, "numbered").unwrap(), ["7.docs"]);
}

#[test]
fn a_function_path_postgresql_rejects_is_refused() {
    for sql in [
        "CREATE FUNCTION f() RETURNS INT LANGUAGE sql SET search_path = a.b AS 'SELECT 1';",
        "CREATE FUNCTION f() RETURNS INT LANGUAGE sql AS 'SELECT 1';
         ALTER FUNCTION f() SET search_path = app, a + b;",
    ] {
        let result = ParserDB::<PostgreSqlDialect>::parse(sql);
        assert!(
            matches!(
                result,
                Err(sql_traits::errors::Error::IdentifierLookupError(
                    LookupError::InvalidSetting { .. }
                ))
            ),
            "{sql}: {result:?}"
        );
    }
}

#[test]
fn a_node_never_ingested_reports_a_path_postgresql_rejects() {
    let database = postgres("CREATE TABLE docs (id INT);");
    let mut statements = Parser::parse_sql(
        &PostgreSqlDialect {},
        "CREATE FUNCTION f() RETURNS INT LANGUAGE sql SET search_path = a.b
             AS 'SELECT count(*) FROM docs'",
    )
    .unwrap();
    let Some(Statement::CreateFunction(function)) = statements.pop() else {
        panic!("expected CREATE FUNCTION");
    };
    let function = Node::<_, PostgreSqlDialect>::new(function);
    assert!(matches!(
        function.referenced_tables(&database),
        Err(LookupError::InvalidSetting { written_token }) if written_token == "."
    ));
}

/// PostgreSQL 18 analyzes each statement of a string body when it runs, so a
/// `SET` or `RESET` of `search_path` reaches the statements after it.
#[test]
fn a_path_set_in_the_body_reaches_later_statements() {
    let database = postgres(&format!(
        "{TWO_DOCS}
         CREATE SCHEMA other; CREATE TABLE other.docs (id INT);
         CREATE FUNCTION switched() RETURNS INT LANGUAGE sql AS $$
             SELECT count(*) FROM docs; SET LOCAL search_path = other; SELECT count(*)::int FROM docs
         $$;
         CREATE FUNCTION session_scope() RETURNS INT LANGUAGE sql SET search_path = app AS $$
             SET SESSION search_path TO other; SELECT count(*)::int FROM docs
         $$;
         CREATE FUNCTION reset_one() RETURNS INT LANGUAGE sql SET search_path = app AS $$
             RESET search_path; SELECT count(*)::int FROM docs
         $$;
         CREATE FUNCTION reset_all() RETURNS INT LANGUAGE sql SET search_path = app AS $$
             RESET ALL; SELECT count(*)::int FROM docs
         $$;
         CREATE FUNCTION set_default() RETURNS INT LANGUAGE sql SET search_path = app AS $$
             SET search_path TO DEFAULT; SELECT count(*)::int FROM docs
         $$;
         CREATE FUNCTION other_parameter() RETURNS INT LANGUAGE sql SET search_path = app AS $$
             SET work_mem = '4MB'; RESET statement_timeout; SELECT count(*)::int FROM docs
         $$;
         SET search_path = app;"
    ));
    assert_eq!(read_by(&database, "switched").unwrap(), ["app.docs", "other.docs"]);
    assert_eq!(read_by(&database, "session_scope").unwrap(), ["other.docs"]);
    // A reset restores the server's starting path, never the function's
    // clause or the caller's path.
    assert_eq!(read_by(&database, "reset_one").unwrap(), ["public.docs"]);
    assert_eq!(read_by(&database, "reset_all").unwrap(), ["public.docs"]);
    assert_eq!(read_by(&database, "set_default").unwrap(), ["public.docs"]);
    assert_eq!(read_by(&database, "other_parameter").unwrap(), ["app.docs"]);
}

#[test]
fn a_body_running_code_outside_it_cannot_be_read() {
    let database = postgres(
        "CREATE TABLE docs (id INT);
         CREATE FUNCTION calls() RETURNS INT LANGUAGE sql AS $$
             SELECT count(*) FROM docs; CALL elsewhere(); SELECT 1
         $$;
         CREATE FUNCTION executes() RETURNS INT LANGUAGE sql AS $$
             EXECUTE prepared; SELECT 1
         $$;
         CREATE FUNCTION runs_block() RETURNS BIGINT LANGUAGE sql AS $$
             DO 'BEGIN END'; SELECT count(*) FROM docs
         $$;",
    );
    for (function, statement) in [
        ("calls", "CALL elsewhere()"),
        ("executes", "EXECUTE prepared"),
        ("runs_block", "DO 'BEGIN END'"),
    ] {
        assert_eq!(
            read_by(&database, function),
            Err(LookupError::FunctionBodyUnresolvable {
                function: function.to_string(),
                statement: statement.to_string(),
            })
        );
    }
}

/// `set_config` changes `search_path` while the body runs, so an unqualified
/// name after it reaches a schema no static reader can know.
#[test]
fn a_path_set_at_run_time_hides_later_unqualified_names() {
    let database = postgres(
        "CREATE TABLE docs (id INT);
         CREATE FUNCTION bare_after() RETURNS INT LANGUAGE sql AS $$
             SELECT set_config('search_path', 'other', true); SELECT count(*)::int FROM docs
         $$;
         CREATE FUNCTION qualified_after() RETURNS INT LANGUAGE sql AS $$
             SELECT pg_catalog.set_config('SEARCH_PATH', 'other', true);
             SELECT count(*)::int FROM public.docs
         $$;
         CREATE FUNCTION bare_before() RETURNS TEXT LANGUAGE sql AS $$
             SELECT count(*) FROM docs; SELECT set_config('search_path', 'other', true)
         $$;
         CREATE FUNCTION other_setting() RETURNS INT LANGUAGE sql AS $$
             SELECT set_config('work_mem', '4MB', true), current_user; SELECT count(*)::int FROM docs
         $$;
         CREATE FUNCTION computed_setting(name TEXT) RETURNS INT LANGUAGE sql AS $$
             SELECT set_config(name, 'other', true); SELECT count(*)::int FROM docs
         $$;",
    );
    assert!(matches!(
        read_by(&database, "bare_after"),
        Err(LookupError::FunctionBodyUnresolvable { statement, .. })
            if statement == "SELECT set_config('search_path', 'other', true)"
    ));
    assert_eq!(read_by(&database, "qualified_after").unwrap(), ["public.docs"]);
    assert_eq!(read_by(&database, "bare_before").unwrap(), ["public.docs"]);
    assert_eq!(read_by(&database, "other_setting").unwrap(), ["public.docs"]);
    assert!(matches!(
        read_by(&database, "computed_setting"),
        Err(LookupError::FunctionBodyUnresolvable { statement, .. })
            if statement == "SELECT set_config(name, 'other', true)"
    ));
}

/// Functions a call may reach, some leaving the caller's path changed.
const CALLEES: &str = "
        CREATE SCHEMA authz;
        CREATE TABLE docs (id INT);
        CREATE FUNCTION helper() RETURNS INT LANGUAGE sql AS 'SELECT 1';
        CREATE FUNCTION authz.organization_exists(target INT) RETURNS BOOLEAN
        LANGUAGE plpgsql SECURITY DEFINER SET search_path = '' AS $$
        BEGIN
          PERFORM d.id FROM public.docs d WHERE d.id = target;
          RETURN FOUND;
        END $$;
        CREATE FUNCTION pinned_local() RETURNS INT LANGUAGE plpgsql SET search_path = public AS $$
        BEGIN
          SET LOCAL search_path = authz;
          PERFORM set_config('search_path', 'authz', true);
          RETURN 1;
        END $$;
        CREATE FUNCTION through_helper() RETURNS INT LANGUAGE sql AS 'SELECT helper()';
        CREATE FUNCTION recursive(n INT) RETURNS INT LANGUAGE sql
        AS 'SELECT CASE WHEN n > 0 THEN recursive(n - 1) ELSE 0 END';
        CREATE FUNCTION pinned_plain() RETURNS INT LANGUAGE plpgsql SET search_path = public AS $$
        BEGIN SET search_path = authz; RETURN 1; END $$;
        CREATE FUNCTION pinned_reset() RETURNS INT LANGUAGE plpgsql SET search_path = public AS $$
        BEGIN RESET search_path; RETURN 1; END $$;
        CREATE FUNCTION pinned_set_config() RETURNS INT LANGUAGE sql SET search_path = public
        AS $$ SELECT length(set_config('search_path', 'authz', false)) $$;
        CREATE FUNCTION unpinned_local() RETURNS INT LANGUAGE plpgsql AS $$
        BEGIN SET LOCAL search_path = authz; RETURN 1; END $$;
        CREATE FUNCTION unpinned_set_config() RETURNS INT LANGUAGE sql
        AS $$ SELECT length(set_config('search_path', 'authz', true)) $$;
        CREATE FUNCTION through_changer() RETURNS INT LANGUAGE sql AS 'SELECT pinned_plain()';
        CREATE FUNCTION builds() RETURNS INT LANGUAGE plpgsql SET search_path = public AS $$
        BEGIN EXECUTE 'SET search_path = ' || 'authz'; RETURN 1; END $$;
        CREATE FUNCTION external() RETURNS INT LANGUAGE c AS 'library', 'symbol';
";

/// A call leaves the caller's path changed only when a function it may reach
/// sets the path past its own exit. PostgreSQL keeps a plain `SET`, a `RESET`
/// and `set_config(..., false)` after the function ends, its own
/// `SET search_path` clause included, and a `SET LOCAL` or
/// `set_config(..., true)` too where the function has no such clause. A
/// function whose body is not in the schema, or builds SQL at run time, may
/// set anything. A `pg_catalog` function keeps the path.
#[test]
fn a_call_hides_later_unqualified_names_when_its_callee_may_set_the_path() {
    let keepers = [
        "helper()",
        "authz.organization_exists(1)",
        "pinned_local()",
        "through_helper()",
        "recursive(2)",
    ];
    let changers = [
        "pinned_plain()",
        "pinned_reset()",
        "pinned_set_config()",
        "unpinned_local()",
        "unpinned_set_config()",
        "through_changer()",
        "builds()",
        "external()",
    ];
    let caller = |index: usize, call: &str| {
        format!(
            "CREATE FUNCTION after_{index}() RETURNS BIGINT LANGUAGE plpgsql AS $$
             BEGIN PERFORM {call}; RETURN (SELECT count(*) FROM docs); END $$;"
        )
    };
    let after_calls: String = keepers
        .iter()
        .chain(&changers)
        .enumerate()
        .map(|(index, call)| caller(index, call))
        .collect();
    let database = postgres(&format!(
        "{CALLEES}{after_calls}
         CREATE FUNCTION qualified_after() RETURNS INT LANGUAGE sql AS $$
             SELECT pinned_plain(); SELECT count(*)::int FROM public.docs
         $$;
         CREATE FUNCTION before_changer() RETURNS INT LANGUAGE sql AS $$
             SELECT count(*)::int FROM docs; SELECT pinned_plain()
         $$;
         CREATE FUNCTION catalog_only() RETURNS INT LANGUAGE sql AS $$
             SELECT length(lower('A')); SELECT count(*)::int FROM docs
         $$;
         CREATE FUNCTION changer_in_loop() RETURNS INT LANGUAGE plpgsql AS $$
             BEGIN
              FOR i IN 1..2 LOOP
               RETURN (SELECT count(*) FROM docs);
               PERFORM pinned_plain();
              END LOOP;
             END
         $$;
         CREATE FUNCTION after_assigned() RETURNS INT LANGUAGE plpgsql AS $$
             DECLARE x INT;
             BEGIN x := pinned_plain(); RETURN (SELECT count(*) FROM docs); END
         $$;"
    ));
    for (index, call) in keepers.iter().enumerate() {
        assert_eq!(
            read_by(&database, &format!("after_{index}")),
            Ok(vec!["public.docs".into()]),
            "{call}"
        );
    }
    let hidden = |function: &str, statement: &str| {
        assert!(
            matches!(
                read_by(&database, function),
                Err(LookupError::FunctionBodyUnresolvable { statement: written, .. })
                    if written == statement
            ),
            "{function}: {:?}",
            read_by(&database, function)
        );
    };
    for (index, call) in changers.iter().enumerate() {
        hidden(&format!("after_{}", keepers.len() + index), &format!("SELECT {call}"));
    }
    hidden("changer_in_loop", "SELECT pinned_plain()");
    hidden("after_assigned", "SELECT pinned_plain()");
    assert_eq!(read_by(&database, "qualified_after").unwrap(), ["public.docs"]);
    assert_eq!(read_by(&database, "before_changer").unwrap(), ["public.docs"]);
    assert_eq!(read_by(&database, "catalog_only").unwrap(), ["public.docs"]);
}

/// A trigger function locking its organization through a helper pinned to an
/// empty path still reads the edges table and resolves the bare `count`
/// after the call.
#[test]
fn a_trigger_reads_past_a_pinned_helper_that_keeps_the_path() {
    let database = postgres(
        "CREATE SCHEMA authz_write;
         CREATE TABLE organizations (id UUID PRIMARY KEY);
         CREATE TABLE teams (id UUID PRIMARY KEY, organization_id UUID NOT NULL REFERENCES organizations (id));
         CREATE TABLE team_parents (id UUID PRIMARY KEY REFERENCES teams (id), organization_id UUID NOT NULL, parent_id UUID NOT NULL REFERENCES teams (id));
         CREATE FUNCTION authz_write.organization_exists(target_organization UUID) RETURNS BOOLEAN
         LANGUAGE plpgsql SECURITY DEFINER SET search_path = '' AS $$
         BEGIN
           PERFORM organization.id FROM public.organizations organization WHERE organization.id = target_organization;
           RETURN FOUND;
         END
         $$;
         CREATE FUNCTION authz_write.check_team_parent() RETURNS TRIGGER
         LANGUAGE plpgsql SECURITY DEFINER SET search_path = '' AS $$
         DECLARE
           siblings INTEGER;
         BEGIN
           PERFORM authz_write.organization_exists(NEW.organization_id);
           SELECT count(*) INTO siblings FROM public.team_parents edge WHERE edge.parent_id = NEW.parent_id;
           IF siblings > 100 THEN
             RAISE EXCEPTION 'too many children' USING ERRCODE = 'check_violation';
           END IF;
           RETURN NEW;
         END
         $$;",
    );
    let checker = database
        .function_by_target(
            TargetName::new("check_team_parent", false).with_schema("authz_write", false),
            IdentifierCase::AsWritten,
        )
        .unwrap()
        .unwrap();
    let read: Vec<String> = checker
        .referenced_tables(&database)
        .unwrap()
        .into_iter()
        .map(|table| format!("{}.{}", table.table_schema().unwrap_or("public"), table.table_name()))
        .collect();
    assert_eq!(read, ["public.team_parents"]);
    let called: Vec<&str> = checker
        .referenced_functions(&database)
        .unwrap()
        .into_iter()
        .map(FunctionLike::name)
        .collect();
    assert_eq!(called, ["organization_exists", "count"]);
}

fn named_by<D: ParserDialect>(
    database: &ParserDB<D>,
    function: &str,
) -> Result<Vec<String>, LookupError> {
    let function = database
        .function_by_target(TargetName::new(function, false), IdentifierCase::AsWritten)
        .expect("unambiguous lookup")
        .expect("function exists");
    Ok(function.referenced_relations(database)?.into_iter().map(relation_label).collect())
}

/// A body reading a view reads the view's base tables, while a materialized
/// view holds its own rows.
#[test]
fn a_body_reads_through_views_to_their_tables() {
    let database = postgres(
        "CREATE TABLE docs (id INT);
         CREATE TABLE audit (id INT);
         CREATE VIEW open_docs AS SELECT id FROM docs;
         CREATE MATERIALIZED VIEW counted AS SELECT id FROM audit;
         CREATE FUNCTION reader() RETURNS BIGINT LANGUAGE sql AS $$
             SELECT count(*) FROM open_docs, counted
         $$;",
    );
    assert_eq!(
        named_by(&database, "reader").unwrap(),
        ["view open_docs", "materialized view counted"]
    );
    assert_eq!(read_by(&database, "reader").unwrap(), ["public.docs"]);
}

/// The function's own path and body-level `SET` decide which relation a name
/// reaches, whatever its kind.
#[test]
fn relations_resolve_under_the_path_the_body_runs_with() {
    let database = postgres(
        "CREATE SCHEMA app;
         CREATE VIEW app.docs AS SELECT 1 AS id;
         CREATE TABLE public.docs (id INT);
         CREATE FUNCTION own_path() RETURNS BIGINT LANGUAGE sql SET search_path = app
             AS 'SELECT count(*) FROM docs';
         CREATE FUNCTION switched() RETURNS BIGINT LANGUAGE sql AS $$
             SET LOCAL search_path = app; SELECT count(*) FROM docs
         $$;",
    );
    assert_eq!(named_by(&database, "own_path").unwrap(), ["view docs"]);
    assert_eq!(named_by(&database, "switched").unwrap(), ["view docs"]);
}

#[test]
fn relations_report_the_same_unknowable_bodies() {
    let database =
        postgres("CREATE FUNCTION procedural() RETURNS INT LANGUAGE plperl AS $$ return 1; $$;");
    assert!(matches!(
        named_by(&database, "procedural"),
        Err(LookupError::FunctionBodyNotSql { language, .. }) if language == "plperl"
    ));
}

/// `FROM f(1)` calls `f`, so a table of the same name is not read.
#[test]
fn a_table_function_reads_no_table_of_its_name() {
    let database = postgres(
        "CREATE TABLE produced (a INT);
         CREATE FUNCTION produced(n INT) RETURNS SETOF INT LANGUAGE sql AS 'SELECT n';
         CREATE FUNCTION consumer() RETURNS SETOF INT LANGUAGE sql
             AS 'SELECT * FROM produced(1)';",
    );
    assert_eq!(named_by(&database, "consumer").unwrap(), Vec::<String>::new());
    assert_eq!(read_by(&database, "consumer").unwrap(), Vec::<String>::new());
}
