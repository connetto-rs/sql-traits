//! Binding the relations a function body reads, as PostgreSQL does at
//! `CREATE FUNCTION` time.
//!
//! Two body forms bind at creation: a `RETURN <expression>` statement and
//! the statements of a `BEGIN ATOMIC` block. Every relation name in them
//! resolves under the session's `search_path` in effect at creation, exactly
//! as a view's definition does, and a name that does not resolve refuses the
//! statement. A block also binds the target of each `INSERT`, which sits
//! outside any query. A block holding any statement other than a query,
//! `INSERT`, `UPDATE`, `DELETE`, `MERGE` or `RETURN` is refused, as
//! PostgreSQL refuses `CALL`, `SET` and DDL in an unquoted SQL function body.
//! A body written as a string is never bound, and
//! neither is a name a visible `WITH` item answers or a table function.
//!
//! A block's statements are also analyzed the way PostgreSQL analyzes them
//! at creation: a clause reference carrying a schema or a database part is
//! dropped to the parts it keeps when it names a relation the statement's
//! own clauses scope under a matching schema, and refused otherwise, a
//! factor name spelling this catalog's qualifier is dropped, and an
//! `INSERT` offering more expressions than its target has columns is
//! refused.

use alloc::{boxed::Box, string::ToString, vec::Vec};
use core::ops::ControlFlow;

use sqlparser::ast::{
    ArgMode, CreateFunction, CreateFunctionBody, DataType, Expr, FunctionReturnType, GroupByExpr,
    Ident, Insert, ObjectName, OperateFunctionArg, Query, Select, SelectFlavor, SelectItem,
    SetExpr, Statement, TableAlias, TableFactor, TableObject, TableWithJoins, VisitorMut,
    helpers::attached_token::AttachedToken,
};

use super::{
    ParserDBBuilder,
    views::{relations_read_in, statements_read},
};
use crate::{
    errors::Error,
    utils::{
        object_name::RelationKey,
        walk::{WalkMut, walk_mut},
        with_scopes::WithScopes,
    },
};

/// Binds every stored relation the body of `function` reads, refusing the
/// statement when one of them is not held.
///
/// A `BEGIN ATOMIC` body is also analyzed the way PostgreSQL analyzes it at
/// `CREATE FUNCTION`: a clause reference with a schema or a database part is
/// kept only when it names a relation the statement's own clauses scope
/// under a matching schema, dropped to the parts it keeps, and a reference
/// or a factor name naming another database is refused.
///
/// # Errors
///
/// Returns [`Error::RelationNotFoundForFunctionBody`] naming the first
/// relation the body names that the builder does not hold, the way PostgreSQL
/// refuses the `CREATE FUNCTION`. A `BEGIN ATOMIC` body is also refused with
/// [`Error::FunctionBodyStatementUnsupported`] for a statement kind or a
/// clause shape PostgreSQL does not support in an unquoted SQL function body,
/// with [`Error::FunctionBodyResultMissing`] when it declares a result its
/// final statement produces none, with
/// [`Error::FunctionBodyReferenceAmbiguous`] for a bare column reference two
/// relations in its scope expose, with
/// [`Error::FunctionBodyInsertTooWide`] for an `INSERT` offering more
/// expressions than its target has columns, and with
/// [`Error::IdentifierLookupError`] for a reference or a factor name it will
/// not analyze.
pub(super) fn bind(builder: &ParserDBBuilder, function: &mut CreateFunction) -> Result<(), Error> {
    let function_name = builder.dialect().stored_object_name_last(&function.name);
    let Some(body) = function.function_body.as_mut() else {
        return Ok(());
    };
    let missing = |missing: &ObjectName| {
        Error::RelationNotFoundForFunctionBody {
            relation_name: builder.dialect().stored_object_name(missing),
            function_name: function_name.clone(),
        }
    };
    match body {
        CreateFunctionBody::Return(expression) => bind_node(builder, false, expression, &missing),
        CreateFunctionBody::BeginAtomic(block) => {
            super::view_rewrites::normalize_block_references(builder, &mut block.statements)?;
            let too_wide =
                || Error::FunctionBodyInsertTooWide { function_name: function_name.clone() };
            for statement in &mut block.statements {
                if matches!(statement, Statement::StartTransaction { begin: true, .. }) {
                    return Err(Error::FunctionBodySyntaxUnsupported {
                        statement: statement.to_string(),
                        function_name: function_name.clone(),
                        written_token: "BEGIN".to_string(),
                    });
                }
                if !matches!(
                    statement,
                    Statement::Query(_)
                        | Statement::Insert(_)
                        | Statement::Update(_)
                        | Statement::Delete(_)
                        | Statement::Merge(_)
                        | Statement::Return(_)
                ) {
                    return Err(Error::FunctionBodyStatementUnsupported {
                        statement: statement.to_string(),
                        function_name: function_name.clone(),
                        command_tag: utility_command_tag(statement),
                    });
                }
                super::view_rewrites::shape_of_block_statement(statement, &function_name)?;
                let ambiguous = |column: Ident| {
                    Error::FunctionBodyReferenceAmbiguous {
                        column_name: builder.dialect().stored_name(&column),
                        function_name: function_name.clone(),
                    }
                };
                super::view_rewrites::refuse_ambiguous_block_reference(
                    builder, statement, ambiguous,
                )?;
                super::view_rewrites::spell_block_statement(builder, statement, &too_wide)?;
                bind_node(builder, true, statement, &missing)?;
            }
            let declares_result =
                function_declares_result(function.args.as_deref(), function.return_type.as_ref());
            if declares_result
                && (block.statements.is_empty()
                    || block.statements.last().is_some_and(final_statement_produces_no_result))
            {
                let return_type = match function.return_type.as_ref() {
                    Some(FunctionReturnType::DataType(DataType::Table(columns))) => {
                        match columns.as_deref() {
                            Some([column]) => {
                                super::domains::format_type_for_builder(
                                    builder,
                                    &crate::utils::postgres_types::PgType::of(&column.data_type),
                                )
                            }
                            _ => "record".to_string(),
                        }
                    }
                    Some(
                        FunctionReturnType::DataType(data_type)
                        | FunctionReturnType::SetOf(data_type),
                    ) => {
                        super::domains::format_type_for_builder(
                            builder,
                            &crate::utils::postgres_types::PgType::of(data_type),
                        )
                    }
                    None => {
                        let mut outputs = function.args.iter().flatten().filter(|argument| {
                            matches!(argument.mode, Some(ArgMode::Out | ArgMode::InOut))
                        });
                        match (outputs.next(), outputs.next()) {
                            (Some(argument), None) => {
                                super::domains::format_type_for_builder(
                                    builder,
                                    &crate::utils::postgres_types::PgType::of(&argument.data_type),
                                )
                            }
                            _ => "record".to_string(),
                        }
                    }
                };
                return Err(Error::FunctionBodyResultMissing { function_name, return_type });
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

/// PostgreSQL's command tag for a utility statement in a SQL function body.
fn utility_command_tag(statement: &Statement) -> Option<alloc::string::String> {
    let tag = match statement {
        Statement::Set(_) => "SET",
        Statement::Reset(_) => "RESET",
        Statement::Analyze(_) => "ANALYZE",
        Statement::Vacuum(_) => "VACUUM",
        Statement::Truncate(_) => "TRUNCATE TABLE",
        Statement::Call(_) => "CALL",
        Statement::Copy { .. } => "COPY",
        Statement::Close { cursor: sqlparser::ast::CloseCursor::All } => "CLOSE CURSOR ALL",
        Statement::Close { .. } => "CLOSE CURSOR",
        Statement::CreateTextSearch(search) => {
            return Some(format!("CREATE TEXT SEARCH {}", search.object_type));
        }
        Statement::AlterTextSearch(search) => {
            return Some(format!("ALTER TEXT SEARCH {}", search.object_type));
        }
        Statement::CreateView(view) if view.materialized => "CREATE MATERIALIZED VIEW",
        Statement::CreateView(_) => "CREATE VIEW",
        Statement::CreateTable(_) => "CREATE TABLE",
        Statement::CreateIndex(_) => "CREATE INDEX",
        Statement::CreateRole(_) => "CREATE ROLE",
        Statement::CreateServer(_) => "CREATE SERVER",
        Statement::CreateForeignTable(_) => "CREATE FOREIGN TABLE",
        Statement::CreateForeignDataWrapper(_) => "CREATE FOREIGN DATA WRAPPER",
        Statement::CreateUserMapping(_) => "CREATE USER MAPPING",
        Statement::CreatePolicy(_) => "CREATE POLICY",
        Statement::CreateRule(_) => "CREATE RULE",
        Statement::CreateOperator(_) => "CREATE OPERATOR",
        Statement::CreateOperatorFamily(_) => "CREATE OPERATOR FAMILY",
        Statement::CreateOperatorClass(_) => "CREATE OPERATOR CLASS",
        Statement::CreateAggregate(_) => "CREATE AGGREGATE",
        Statement::AlterTable(_) => "ALTER TABLE",
        Statement::AlterSchema(_) => "ALTER SCHEMA",
        Statement::AlterIndex { .. } => "ALTER INDEX",
        Statement::AlterView(view) if view.materialized => "ALTER MATERIALIZED VIEW",
        Statement::AlterView(_) => "ALTER VIEW",
        Statement::AlterFunction(_) => "ALTER FUNCTION",
        Statement::AlterType(_) => "ALTER TYPE",
        Statement::AlterCollation(_) => "ALTER COLLATION",
        Statement::AlterExtension(_) => "ALTER EXTENSION",
        Statement::AlterOperator(_) => "ALTER OPERATOR",
        Statement::AlterOperatorFamily(_) => "ALTER OPERATOR FAMILY",
        Statement::AlterOperatorClass(_) => "ALTER OPERATOR CLASS",
        Statement::AlterRole { .. } => "ALTER ROLE",
        Statement::AlterPolicy(_) => "ALTER POLICY",
        Statement::AlterTrigger(_) => "ALTER TRIGGER",
        Statement::Drop { object_type, .. } => return Some(format!("DROP {object_type}")),
        Statement::DropFunction(_) => "DROP FUNCTION",
        Statement::DropDomain(_) => "DROP DOMAIN",
        Statement::DropProcedure { .. } => "DROP PROCEDURE",
        Statement::DropPolicy(_) => "DROP POLICY",
        Statement::DropRule(_) => "DROP RULE",
        Statement::Declare { .. } => "DECLARE CURSOR",
        Statement::CreateExtension(_) => "CREATE EXTENSION",
        Statement::CreateCollation(_) => "CREATE COLLATION",
        Statement::DropExtension(_) => "DROP EXTENSION",
        Statement::DropOperator(_) => "DROP OPERATOR",
        Statement::DropOperatorFamily(_) => "DROP OPERATOR FAMILY",
        Statement::DropOperatorClass(_) => "DROP OPERATOR CLASS",
        Statement::Fetch { .. } => "FETCH",
        Statement::Discard { object_type } => return Some(format!("DISCARD {object_type}")),
        Statement::ShowVariable { .. } => "SHOW",
        Statement::StartTransaction { begin: false, .. } => "START TRANSACTION",
        Statement::Comment { .. } => "COMMENT",
        Statement::Commit { .. } => "COMMIT",
        Statement::Rollback { .. } => "ROLLBACK",
        Statement::CreateSchema { .. } => "CREATE SCHEMA",
        Statement::CreateDatabase { .. } => "CREATE DATABASE",
        Statement::CreateFunction(_) => "CREATE FUNCTION",
        Statement::CreateTrigger(_) => "CREATE TRIGGER",
        Statement::DropTrigger(_) => "DROP TRIGGER",
        Statement::CreateProcedure { .. } => "CREATE PROCEDURE",
        Statement::Grant(_) => "GRANT",
        Statement::GrantRole(_) => "GRANT ROLE",
        Statement::Revoke(_) => "REVOKE",
        Statement::RevokeRole(_) => "REVOKE ROLE",
        Statement::AlterDefaultPrivileges(_) => "ALTER DEFAULT PRIVILEGES",
        Statement::Deallocate { name, .. }
            if name.quote_style.is_none() && name.value.eq_ignore_ascii_case("ALL") =>
        {
            "DEALLOCATE ALL"
        }
        Statement::Deallocate { .. } => "DEALLOCATE",
        Statement::Execute { .. } => "EXECUTE",
        Statement::Prepare { .. } => "PREPARE",
        Statement::Explain { .. } => "EXPLAIN",
        Statement::Savepoint { .. } => "SAVEPOINT",
        Statement::ReleaseSavepoint { .. } => "RELEASE",
        Statement::CreateSequence { .. } => "CREATE SEQUENCE",
        Statement::CreateDomain(_) => "CREATE DOMAIN",
        Statement::CreateType { .. } => "CREATE TYPE",
        Statement::Lock(_) => "LOCK TABLE",
        Statement::LISTEN { .. } => "LISTEN",
        Statement::UNLISTEN { .. } => "UNLISTEN",
        Statement::Do(_) => "DO",
        Statement::NOTIFY { .. } => "NOTIFY",
        Statement::RefreshMaterializedView(_) => "REFRESH MATERIALIZED VIEW",
        _ => return None,
    };
    Some(tag.to_string())
}

/// Whether the function declares a result, which is any `RETURNS` other
/// than `void` and any `OUT` or `INOUT` argument.
fn function_declares_result(
    args: Option<&[OperateFunctionArg]>,
    return_type: Option<&FunctionReturnType>,
) -> bool {
    if args.is_some_and(|args| {
        args.iter().any(|arg| matches!(arg.mode, Some(ArgMode::Out | ArgMode::InOut)))
    }) {
        return true;
    }
    match return_type {
        Some(FunctionReturnType::DataType(data_type)) => !is_void(data_type),
        Some(FunctionReturnType::SetOf(_)) => true,
        None => false,
    }
}

/// Whether a declared return type is `void`, which a body writes no result
/// for.
fn is_void(data_type: &DataType) -> bool {
    matches!(
        data_type,
        DataType::Custom(name, segments)
            if segments.is_empty() && name.to_string().eq_ignore_ascii_case("void")
    )
}

/// Whether a block's final statement produces no result, which is a
/// data-modifying statement without `RETURNING`, written directly or under
/// its `WITH` clause.
fn final_statement_produces_no_result(statement: &Statement) -> bool {
    match statement {
        Statement::Query(query) => dml_without_returning(query.body.as_ref()),
        _ => {
            super::view_rewrites::statement_dml(statement)
                .is_some_and(|dml| returning_is_empty(dml.returning()))
        }
    }
}

/// Whether a query body is a data-modifying statement without `RETURNING`.
fn dml_without_returning(body: &SetExpr) -> bool {
    super::view_rewrites::dml_ref(body).is_some_and(|dml| returning_is_empty(dml.returning()))
}

/// Whether a data-modifying statement's `RETURNING` list is absent or empty.
fn returning_is_empty(returning: Option<&[SelectItem]>) -> bool {
    returning.is_none_or(<[SelectItem]>::is_empty)
}

/// Runs the relation binder over one body node, translating a `Break` naming
/// a relation it cannot reach into the caller's error.
fn bind_node<N: WalkMut>(
    builder: &ParserDBBuilder,
    bare_temporary: bool,
    node: &mut N,
    missing: &impl Fn(&ObjectName) -> Error,
) -> Result<(), Error> {
    let mut binder = BodyBinder { builder, bare_temporary, scopes: WithScopes::default() };
    match walk_mut(node, &mut binder) {
        ControlFlow::Continue(()) => Ok(()),
        ControlFlow::Break(name) => Err(missing(&name)),
    }
}

/// Binds every relation a rule's action statements and condition read,
/// refusing the `CREATE RULE` when one of them is not held.
///
/// The action statements bind with the block scoping `BEGIN ATOMIC` bodies
/// use, since both hold a statement sequence, while the condition binds as a
/// bare query.
///
/// # Errors
/// When one of the statements or the condition names a relation the database
/// does not hold, in which case `missing` yields the error.
pub(super) fn bind_rule_parts(
    builder: &ParserDBBuilder,
    statements: &mut [Statement],
    condition: Option<&mut Expr>,
    missing: impl Fn(&ObjectName) -> Error,
) -> Result<(), Error> {
    for statement in statements.iter_mut() {
        bind_node(builder, true, statement, &missing)?;
    }
    if let Some(condition) = condition {
        bind_node(builder, false, condition, &missing)?;
    }
    Ok(())
}

/// The query a `RETURN` body's expression is wrapped in, the shape the
/// rename machinery rewrites and checks.
pub(super) fn definition(expr: &Expr) -> Query {
    wrapping_query(wrapping_select(
        alloc::vec![SelectItem::UnnamedExpr(expr.clone())],
        Vec::new(),
        None,
    ))
}

/// A query holding `select` alone.
pub(super) fn wrapping_query(select: Select) -> Query {
    Query {
        with: None,
        body: Box::new(SetExpr::Select(Box::new(select))),
        order_by: None,
        limit_clause: None,
        fetch: None,
        locks: Vec::new(),
        for_clause: None,
        settings: None,
        format_clause: None,
        pipe_operators: Vec::new(),
    }
}

/// A select wrapped around expressions to resolve them: `projection` read
/// from `from` where `selection` holds, and nothing else.
pub(super) fn wrapping_select(
    projection: Vec<SelectItem>,
    from: Vec<TableWithJoins>,
    selection: Option<Expr>,
) -> Select {
    Select {
        select_token: AttachedToken::empty(),
        optimizer_hints: Vec::new(),
        distinct: None,
        select_modifiers: None,
        top: None,
        top_before_distinct: false,
        projection,
        exclude: None,
        into: None,
        from,
        lateral_views: Vec::new(),
        prewhere: None,
        selection,
        connect_by: Vec::new(),
        group_by: GroupByExpr::Expressions(Vec::new(), Vec::new()),
        cluster_by: Vec::new(),
        distribute_by: Vec::new(),
        sort_by: Vec::new(),
        having: None,
        named_window: Vec::new(),
        qualify: None,
        window_before_qualify: false,
        value_table_mode: None,
        flavor: SelectFlavor::Standard,
    }
}

/// A `FROM` item reading the relation `name` under `alias`, and nothing else.
pub(super) fn wrapping_from(name: ObjectName, alias: Option<TableAlias>) -> TableWithJoins {
    TableWithJoins {
        relation: TableFactor::Table {
            name,
            alias,
            args: None,
            with_hints: Vec::new(),
            version: None,
            with_ordinality: false,
            partitions: Vec::new(),
            json_path: None,
            sample: None,
            index_directives: Vec::new(),
            inheritance: None,
        },
        joins: Vec::new(),
    }
}

/// Writes a rewritten body back into `body`, in the variant it was read from.
pub(super) fn write_definition(body: &mut Option<CreateFunctionBody>, query: Query) {
    // `definition` built `query`, so the shape below always matches.
    if let Some(CreateFunctionBody::Return(expr)) = body
        && let SetExpr::Select(select) = *query.body
        && let Some(SelectItem::UnnamedExpr(rewritten)) = select.projection.into_iter().next()
    {
        *expr = rewritten;
    }
}

/// Writes the respelled statements of a `BEGIN ATOMIC` body back into `body`.
pub(super) fn write_statements(body: &mut Option<CreateFunctionBody>, statements: Vec<Statement>) {
    if let Some(CreateFunctionBody::BeginAtomic(block)) = body {
        block.statements = statements;
    }
}

/// Writes a rewritten condition back into the rule's condition, which
/// `definition` wrapped in the query it came out of.
pub(super) fn write_condition(condition: &mut Option<Expr>, query: Query) {
    // `definition` built `query`, so the shape below always matches.
    if let Some(expr) = condition
        && let SetExpr::Select(select) = *query.body
        && let Some(SelectItem::UnnamedExpr(rewritten)) = select.projection.into_iter().next()
    {
        *expr = rewritten;
    }
}

/// The normalized identity of every relation a function body reads or
/// writes, or [`None`] for a body PostgreSQL does not bind.
pub(super) fn relations_read(
    builder: &ParserDBBuilder,
    body: &CreateFunctionBody,
) -> Option<Vec<RelationKey>> {
    match body {
        CreateFunctionBody::Return(expr) => {
            Some(relations_read_in(
                builder.namespaces(),
                &definition(expr),
                builder.identifier_case(),
            ))
        }
        CreateFunctionBody::BeginAtomic(block) => Some(statements_read(builder, &block.statements)),
        _ => None,
    }
}

/// Binds every stored relation a function body reads, stopping at the first
/// one the builder does not hold.
struct BodyBinder<'builder> {
    builder: &'builder ParserDBBuilder,
    /// A `BEGIN ATOMIC` body drops the temporary schema a name binds under,
    /// the way PostgreSQL stores it, while a `RETURN` body keeps it.
    bare_temporary: bool,
    scopes: WithScopes,
}

impl BodyBinder<'_> {
    /// Binds one factor's name, refusing it when no stored relation answers.
    fn bind_factor_name(&mut self, name: &mut ObjectName) -> ControlFlow<ObjectName> {
        if !self.scopes.reads_item(name) {
            let Some(bound) = self.builder.bound_relation(name) else {
                return if self.builder.may_name_system_relation(name) {
                    ControlFlow::Continue(())
                } else {
                    ControlFlow::Break(name.clone())
                };
            };
            if bound.temporary && self.bare_temporary {
                name.0.drain(..name.0.len() - 1);
            } else {
                self.builder.bind_relation_reference(name, bound.qualifier);
            }
        }
        ControlFlow::Continue(())
    }
}

impl VisitorMut for BodyBinder<'_> {
    type Break = ObjectName;

    fn pre_visit_query(&mut self, query: &mut Query) -> ControlFlow<Self::Break> {
        self.scopes.enter(query);
        ControlFlow::Continue(())
    }

    fn post_visit_query(&mut self, query: &mut Query) -> ControlFlow<Self::Break> {
        self.scopes.leave(query);
        ControlFlow::Continue(())
    }

    fn pre_visit_table_factor(&mut self, factor: &mut TableFactor) -> ControlFlow<Self::Break> {
        if let TableFactor::Table { name, args: None, .. } = factor {
            return self.bind_factor_name(name);
        }
        ControlFlow::Continue(())
    }

    /// The target of an `INSERT` sits outside any query, where the factor
    /// hook does not reach, and it must name a stored relation, which a
    /// `WITH` item's name does not.
    fn pre_visit_statement(&mut self, statement: &mut Statement) -> ControlFlow<Self::Break> {
        if let Statement::Insert(Insert { table: TableObject::TableName(name), .. }) = statement {
            if self.scopes.reads_item(name) {
                return ControlFlow::Break(name.clone());
            }
            return self.bind_factor_name(name);
        }
        ControlFlow::Continue(())
    }
}

#[cfg(test)]
mod tests {
    use sqlparser::{ast::Ident, dialect::PostgreSqlDialect};

    use super::*;
    use crate::{
        prelude::ParserDB,
        structs::{IdentifierCase, TargetName},
        traits::DatabaseLike,
    };

    /// The rename machinery stores a rewritten wrapper into a function slot,
    /// which must never turn a string body into a `RETURN` one.
    #[test]
    fn a_rewrite_leaves_a_string_body_as_written() {
        let db = ParserDB::parse(
            &PostgreSqlDialect {},
            "CREATE FUNCTION f() RETURNS INT LANGUAGE sql AS 'SELECT 1';",
        )
        .expect("the schema parses");
        let function = db
            .function_by_target(TargetName::new("f", false), IdentifierCase::AsWritten)
            .expect("unambiguous lookup")
            .expect("the function exists");
        let mut string = function.function_body.clone();
        write_definition(&mut string, definition(&Expr::Identifier(Ident::new("x"))));
        assert_eq!(string, function.function_body);
    }

    /// Respelling a statement body must never turn an expression body into a
    /// `BEGIN ATOMIC` one.
    #[test]
    fn a_rewrite_leaves_an_expression_body_as_written() {
        let db = ParserDB::parse(
            &PostgreSqlDialect {},
            "CREATE FUNCTION f() RETURNS INT LANGUAGE sql RETURN 1;",
        )
        .expect("the schema parses");
        let function = db
            .function_by_target(TargetName::new("f", false), IdentifierCase::AsWritten)
            .expect("unambiguous lookup")
            .expect("the function exists");
        let mut body = function.function_body.clone();
        write_statements(&mut body, Vec::new());
        assert_eq!(body, function.function_body);
    }
}
