//! What a function body reads and calls, read from the body
//! [`FunctionLike::written_body`] hands over, for any implementation.

use alloc::{borrow::Cow, string::ToString, vec::Vec};

use sqlparser::{
    ast::{CreateFunctionBody, Expr, Query, Statement},
    parser::Parser,
};
use sqlparser_plpgsql::{embedded::Block, embedded_sql};

use super::{
    body_calls::{calls_of_body, calls_on_path},
    body_names::NameCollector,
    callee_path::PathTrust,
    data_statement::{BodyPath, Reads, RunTimeBody, reads_of_body, reads_on_path, walk_body},
    dynamic_sites::{BodyNames, SiteSource},
};
use crate::{
    errors::LookupError,
    structs::{Deployment, FunctionBody, ParsedBody, UnqualifiedName},
    traits::{DatabaseLike, DialectLike, FunctionLike},
};

/// Whether the dialect of `database` parses `0x1F` into the hex string
/// variant `X'1F'` also parses to, so that variant may hold an integer.
pub(super) fn hex_strings_may_be_integers<DB: DatabaseLike>(database: &DB) -> bool {
    !database.dialect().sqlparser_dialect().supports_non_decimal_integer_literals()
}

/// The SQL a body written as text holds.
#[derive(Debug)]
pub(crate) enum TextBody {
    /// The statements of a SQL body.
    Statements(Vec<Statement>),
    /// The block of a PL/pgSQL body.
    PlPgSql(Block),
}

impl TextBody {
    /// The parsed body owning these nodes.
    fn into_parsed(self) -> ParsedBody<'static> {
        match self {
            Self::Statements(statements) => ParsedBody::Statements(Cow::Owned(statements)),
            Self::PlPgSql(block) => ParsedBody::PlPgSql(Cow::Owned(block)),
        }
    }

    /// The parsed body borrowing these nodes.
    pub(crate) fn borrowed(&self) -> ParsedBody<'_> {
        match self {
            Self::Statements(statements) => ParsedBody::Statements(Cow::Borrowed(statements)),
            Self::PlPgSql(block) => ParsedBody::PlPgSql(Cow::Borrowed(block)),
        }
    }
}

/// The body of `function` parsed anew, as [`FunctionLike::parsed_body`]
/// describes.
pub(crate) fn parse_body<'f, F: FunctionLike>(
    function: &'f F,
    database: &F::DB,
) -> Result<ParsedBody<'f>, LookupError> {
    let (body, procedural) = checked_body(function)?;
    parse_written(function, body, procedural, database)
}

/// The body of `function` as written, with the SQL
/// [`FunctionLike::parsed_body`] reads from it.
pub(super) fn written_sql_body<'f, F: FunctionLike>(
    function: &'f F,
    database: &'f F::DB,
) -> Result<(FunctionBody<'f>, ParsedBody<'f>), LookupError> {
    let (body, _) = checked_body(function)?;
    Ok((body, function.parsed_body(database)?))
}

/// The body of `function` as written, with whether it is PL/pgSQL, refusing
/// a body in another language than SQL and a function with no body.
fn checked_body<F: FunctionLike>(function: &F) -> Result<(FunctionBody<'_>, bool), LookupError> {
    let procedural = checked_language(function)?;
    let Some(body) = function.written_body() else {
        return Err(LookupError::FunctionBodyUnavailable {
            function: function.stored_name().into_owned(),
        });
    };
    Ok((body, procedural))
}

/// Whether `function` is written in PL/pgSQL, refusing a language other than
/// SQL.
fn checked_language<F: FunctionLike>(function: &F) -> Result<bool, LookupError> {
    if let Some(language) = foreign_language(function) {
        return Err(LookupError::FunctionBodyNotSql {
            function: function.stored_name().into_owned(),
            language: language.into_owned(),
        });
    }
    Ok(function.stored_language().as_deref() == Some("plpgsql"))
}

/// The language of `function` when it is neither SQL nor PL/pgSQL.
pub(crate) fn foreign_language<F: FunctionLike>(function: &F) -> Option<Cow<'_, str>> {
    function.stored_language().filter(|language| language != "sql" && language != "plpgsql")
}

/// The SQL the body `text` of `function` holds.
pub(crate) fn parse_text<F: FunctionLike>(
    function: &F,
    text: &str,
    database: &F::DB,
) -> Result<TextBody, LookupError> {
    if checked_language(function)? {
        return embedded_sql(text)
            .map(TextBody::PlPgSql)
            .map_err(|error| unparsable(function, &error));
    }
    Parser::parse_sql(database.dialect().sqlparser_dialect(), text)
        .map(TextBody::Statements)
        .map_err(|error| unparsable(function, &error))
}

/// The SQL `body` of `function` holds, parsed from its text where it is
/// handed over as text.
fn parse_written<'f, F: FunctionLike>(
    function: &F,
    body: FunctionBody<'f>,
    procedural: bool,
    database: &F::DB,
) -> Result<ParsedBody<'f>, LookupError> {
    Ok(match body {
        FunctionBody::Text(text) => parse_text(function, text, database)?.into_parsed(),
        _ if procedural => {
            return Err(unparsable(function, &"a PL/pgSQL body is written as a string"));
        }
        FunctionBody::Expression(expression) => ParsedBody::Expression(Cow::Borrowed(expression)),
        FunctionBody::Select(select) => ParsedBody::Select(Cow::Borrowed(select)),
        FunctionBody::Statements(statements) => ParsedBody::Statements(Cow::Borrowed(statements)),
        FunctionBody::Return(expression) => ParsedBody::Return(Cow::Borrowed(expression)),
        FunctionBody::Atomic(statements) => ParsedBody::Atomic(Cow::Borrowed(statements)),
        FunctionBody::BoundDefinition(definition) => {
            bound_definition_body(function, definition, database)?
        }
    })
}

/// The body bound at creation that the `CREATE FUNCTION` statement
/// `definition` holds, parsed under the dialect of `database`.
fn bound_definition_body<F: FunctionLike>(
    function: &F,
    definition: &str,
    database: &F::DB,
) -> Result<ParsedBody<'static>, LookupError> {
    let dialect = database.dialect().sqlparser_dialect();
    let statements =
        Parser::parse_sql(dialect, definition).map_err(|error| unparsable(function, &error))?;
    let Ok([Statement::CreateFunction(create)]) = <[Statement; 1]>::try_from(statements) else {
        return Err(unparsable(function, &"the definition is not one CREATE FUNCTION statement"));
    };
    match create.function_body {
        Some(CreateFunctionBody::Return(expression)) => {
            Ok(ParsedBody::Return(Cow::Owned(expression)))
        }
        Some(CreateFunctionBody::BeginAtomic(block)) => {
            Ok(ParsedBody::Atomic(Cow::Owned(block.statements)))
        }
        _ => Err(unparsable(function, &"the definition holds no body bound at creation")),
    }
}

/// The error naming `function` for a body that does not parse.
fn unparsable<F: FunctionLike>(function: &F, reason: &dyn ToString) -> LookupError {
    LookupError::FunctionBodyUnparsable {
        function: function.stored_name().into_owned(),
        reason: reason.to_string(),
    }
}

/// The body of `function` bound at creation, parsed from the definition a
/// catalog prints where it is handed over as one, or [`None`] for a body
/// written in another form.
fn bound_body<'f, F: FunctionLike>(
    function: &'f F,
    database: &F::DB,
) -> Result<Option<ParsedBody<'f>>, LookupError> {
    Ok(match function.written_body() {
        Some(FunctionBody::Return(expression)) => {
            Some(ParsedBody::Return(Cow::Borrowed(expression)))
        }
        Some(FunctionBody::Atomic(statements)) => {
            Some(ParsedBody::Atomic(Cow::Borrowed(statements)))
        }
        Some(FunctionBody::BoundDefinition(definition)) => {
            Some(bound_definition_body(function, definition, database)?)
        }
        _ => None,
    })
}

/// The expression of a body written `RETURN <expression>`, as
/// [`FunctionLike::body_expression`] describes.
pub(crate) fn body_expression<'f, F: FunctionLike>(
    function: &'f F,
    database: &F::DB,
) -> Result<Option<Cow<'f, Expr>>, LookupError> {
    Ok(match bound_body(function, database)? {
        Some(ParsedBody::Return(expression)) => Some(expression),
        _ => None,
    })
}

/// The statements of a body written as a `BEGIN ATOMIC` block, as
/// [`FunctionLike::atomic_statements`] describes.
pub(crate) fn atomic_statements<'f, F: FunctionLike>(
    function: &'f F,
    database: &F::DB,
) -> Result<Option<Cow<'f, [Statement]>>, LookupError> {
    Ok(match bound_body(function, database)? {
        Some(ParsedBody::Atomic(statements)) => Some(statements),
        _ => None,
    })
}

/// The query a `LANGUAGE sql` function runs, when its body is one query
/// written as a string or as a `BEGIN ATOMIC` block.
///
/// # Errors
///
/// Returns the errors [`FunctionLike::atomic_statements`] returns.
pub(crate) fn sql_query_body<'f, F: FunctionLike>(
    database: &'f F::DB,
    function: &'f F,
) -> Result<Option<Cow<'f, Query>>, LookupError> {
    if function.stored_language().as_deref() != Some("sql") {
        return Ok(None);
    }
    if function.body().is_some() {
        return Ok(match function.parsed_body(database) {
            Ok(ParsedBody::Statements(statements)) => single_query(statements),
            _ => None,
        });
    }
    Ok(function.atomic_statements(database)?.and_then(single_query))
}

/// The query of a body of statements, when it is one query.
fn single_query(statements: Cow<'_, [Statement]>) -> Option<Cow<'_, Query>> {
    match statements {
        Cow::Borrowed([Statement::Query(query)]) => Some(Cow::Borrowed(query.as_ref())),
        Cow::Owned(mut statements) => {
            match (statements.pop(), statements.is_empty()) {
                (Some(Statement::Query(query)), true) => Some(Cow::Owned(*query)),
                _ => None,
            }
        }
        Cow::Borrowed(_) => None,
    }
}

/// The path a body read each time `function` runs starts under.
pub(super) fn run_time_path<'f, F: FunctionLike>(
    function: &'f F,
    database: &'f F::DB,
) -> Result<BodyPath<'f>, LookupError> {
    Ok(function.search_path(database)?.map_or(BodyPath::Database, BodyPath::Set))
}

/// Everything the body of `function` reads, as
/// [`FunctionLike::referenced_relations`] describes, with the functions
/// `trust` covers keeping the path.
pub(crate) fn body_reads<'db, F: FunctionLike>(
    function: &F,
    database: &'db F::DB,
    trust: PathTrust<'_>,
) -> Result<Reads<'db, F::DB>, LookupError> {
    let hex_strings_may_be_integers = hex_strings_may_be_integers(database);
    match function.parsed_body(database)? {
        ParsedBody::Statements(statements) => {
            let path = run_time_path(function, database)?;
            let body = RunTimeBody::Sql(&statements);
            reads_of_body(
                &function.stored_name(),
                body,
                database,
                path,
                hex_strings_may_be_integers,
                trust,
            )
        }
        ParsedBody::PlPgSql(block) => {
            let path = run_time_path(function, database)?;
            let body = RunTimeBody::PlPgSql(&block);
            reads_of_body(
                &function.stored_name(),
                body,
                database,
                path,
                hex_strings_may_be_integers,
                trust,
            )
        }
        ParsedBody::Expression(expression) => {
            reads_on_path(expression.as_ref(), database, Some(run_time_path(function, database)?))
        }
        ParsedBody::Select(select) => {
            reads_on_path(select.as_ref(), database, Some(run_time_path(function, database)?))
        }
        // Bound at creation, so the function's own path plays no part.
        ParsedBody::Return(expression) => reads_on_path(expression.as_ref(), database, None),
        // A block stores a temporary relation by its bare name, which the
        // default path reaches first.
        ParsedBody::Atomic(statements) => {
            let body = RunTimeBody::Sql(&statements);
            let path = BodyPath::default_path();
            reads_of_body(&function.stored_name(), body, database, path, false, trust)
        }
    }
}

/// Every function the calls of the body of `function` may reach, as
/// [`FunctionLike::referenced_functions`] describes, with the functions
/// `trust` covers keeping the path.
pub(crate) fn body_calls<'db, F: FunctionLike>(
    function: &F,
    database: &'db F::DB,
    trust: PathTrust<'_>,
) -> Result<Vec<&'db F>, LookupError> {
    let (body, procedural) = checked_body(function)?;
    // A bound body is never parsed here, since the store records its calls.
    let sql =
        if body.is_bound() && !procedural { None } else { Some(function.parsed_body(database)?) };
    let hex_strings_may_be_integers = hex_strings_may_be_integers(database);
    match sql {
        Some(ParsedBody::Statements(statements)) => {
            let path = run_time_path(function, database)?;
            let body = RunTimeBody::Sql(&statements);
            calls_of_body(
                &function.stored_name(),
                body,
                database,
                path,
                hex_strings_may_be_integers,
                trust,
            )
        }
        Some(ParsedBody::PlPgSql(block)) => {
            let path = run_time_path(function, database)?;
            let body = RunTimeBody::PlPgSql(&block);
            calls_of_body(
                &function.stored_name(),
                body,
                database,
                path,
                hex_strings_may_be_integers,
                trust,
            )
        }
        Some(ParsedBody::Expression(expression)) => {
            calls_on_path(expression.as_ref(), database, run_time_path(function, database)?)
        }
        Some(ParsedBody::Select(select)) => {
            calls_on_path(select.as_ref(), database, run_time_path(function, database)?)
        }
        // Bound at creation, under the session's path of the time and
        // reaching the functions held then.
        None | Some(ParsedBody::Return(_) | ParsedBody::Atomic(_)) => {
            Ok(function.bound_body_functions(database)?.collect())
        }
    }
}

/// Every relation and function name the body of `function` writes without a
/// schema, with what each reached, as [`FunctionLike::unqualified_names`]
/// describes.
pub(crate) fn body_unqualified_names<'db, F: FunctionLike>(
    function: &F,
    database: &'db F::DB,
) -> Result<Vec<UnqualifiedName<'db, F::DB>>, LookupError> {
    let (body, procedural) = checked_body(function)?;
    // A bound body is never parsed here, since the path decides none of its
    // names.
    let sql =
        if body.is_bound() && !procedural { None } else { Some(function.parsed_body(database)?) };
    let hex_strings_may_be_integers = hex_strings_may_be_integers(database);
    let start = || run_time_path(function, database).map(|path| NameCollector::new(database, path));
    Ok(match sql {
        Some(ParsedBody::Statements(statements)) => {
            let mut names = start()?;
            let body = RunTimeBody::Sql(&statements);
            walk_body(&function.stored_name(), body, &mut names, hex_strings_may_be_integers)?;
            names.into_names()
        }
        Some(ParsedBody::PlPgSql(block)) => {
            let mut names = start()?;
            let body = RunTimeBody::PlPgSql(&block);
            walk_body(&function.stored_name(), body, &mut names, hex_strings_may_be_integers)?;
            names.into_names()
        }
        Some(ParsedBody::Expression(expression)) => {
            let mut names = start()?;
            names.collect(expression.as_ref())?;
            names.into_names()
        }
        Some(ParsedBody::Select(select)) => {
            let mut names = start()?;
            names.collect(select.as_ref())?;
            names.into_names()
        }
        // Bound at creation, keeping what it reached then.
        None | Some(ParsedBody::Return(_) | ParsedBody::Atomic(_)) => Vec::new(),
    })
}

/// The parsed body of `function`, from which
/// [`FunctionLike::dynamic_execution_sites`] and
/// [`FunctionLike::plpgsql_sites`] read their sites, with the functions
/// `deployment` declares to touch no table keeping the path.
pub(crate) fn body_site_source<'db, F: FunctionLike>(
    function: &'db F,
    database: &'db F::DB,
    deployment: Option<&'db Deployment>,
) -> Result<SiteSource<'db, F::DB>, LookupError> {
    let body = function.parsed_body(database)?;
    let names = BodyNames::new(function, database)?.trusting(deployment);
    Ok(SiteSource::new(names, body, hex_strings_may_be_integers(database)))
}

#[cfg(test)]
mod tests {
    use alloc::{borrow::Cow, string::ToString};

    use sqlparser::{dialect::PostgreSqlDialect, parser::Parser};

    use super::single_query;

    /// A body of statements is its query only when it holds one query,
    /// whether it borrows its statements or owns them.
    #[test]
    fn a_body_is_its_query_when_it_holds_one_query() {
        for (sql, query) in [
            ("SELECT 1", Some("SELECT 1")),
            ("SELECT 1; SELECT 2", None),
            ("DELETE FROM t", None),
            ("", None),
        ] {
            let statements = Parser::parse_sql(&PostgreSqlDialect {}, sql).expect("the SQL parses");
            let borrowed = single_query(Cow::Borrowed(&statements)).map(|query| query.to_string());
            let owned = single_query(Cow::Owned(statements.clone())).map(|query| query.to_string());
            assert_eq!(borrowed.as_deref(), query, "{sql}");
            assert_eq!(owned.as_deref(), query, "{sql}");
        }
    }
}
