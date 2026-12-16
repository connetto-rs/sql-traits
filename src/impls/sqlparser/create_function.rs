//! Implementation of the `FunctionLike` trait for sqlparser's `CreateFunction`
//! type.

use alloc::{borrow::Cow, format, string::ToString};

use ref_cast::RefCast;
use sqlparser::ast::{
    ArgMode, CreateExtension, CreateFunction, CreateFunctionBody, CreateRole, DataType, Expr,
    FunctionBehavior, FunctionCalledOnNull, FunctionDefinitionSetParam, FunctionReturnType,
    FunctionSecurity, FunctionSetValue, Value, ValueWithSpan,
};

use crate::{
    errors::{LookupError, ObjectKind},
    impls::ParserDialect,
    structs::{
        AggregateKind, FunctionBody, FunctionKind, FunctionMetadata, Node, ParsedBody, ParserDB,
        PrivilegeHolder, TargetName,
    },
    traits::{DatabaseLike, FunctionLike, Metadata, role::privilege_holders},
    utils::{
        identifier_resolution::SearchPath,
        last_str, normalize_sqlparser_type,
        numeric_literal::float4_option,
        object_name::{
            is_search_path_parameter, object_name_last_part, search_path_entry,
            target_name_of_object_name,
        },
    },
};

impl<D: ParserDialect> Metadata for Node<CreateFunction, D> {
    type Meta = FunctionMetadata<D>;
}

/// Resolves the metadata `database` holds for `function`.
///
/// A [`CreateFunction`] node and a [`ParserDB`] are independent values, so a
/// node the database does not hold (dropped, replaced, or parsed from different
/// input) has no metadata to report.
fn function_metadata<'db, D: ParserDialect>(
    function: &Node<CreateFunction, D>,
    database: &'db ParserDB<D>,
) -> Result<&'db FunctionMetadata<D>, LookupError> {
    database
        .function_metadata(function)
        .ok_or_else(|| ObjectKind::Function.not_in_database(&function.name.to_string()))
}

/// The estimate PostgreSQL stores for a set-returning function declared
/// without `ROWS`.
const UNDECLARED_SET_ROWS: f32 = 1000.0;

impl<D: ParserDialect> FunctionLike for Node<CreateFunction, D> {
    type DB = ParserDB<D>;

    fn origin(&self, database: &Self::DB) -> crate::traits::CatalogOrigin {
        database.function_origin(self)
    }

    #[inline]
    fn name(&self) -> &str {
        last_str(&self.name)
    }

    #[inline]
    fn target_name(&self) -> TargetName<'_> {
        target_name_of_object_name(&self.name)
    }

    #[inline]
    fn name_is_quoted(&self) -> bool {
        object_name_last_part(&self.name).is_some_and(|(_, quoted)| quoted)
    }

    #[inline]
    fn argument_types<'db>(
        &'db self,
        _database: &'db Self::DB,
    ) -> impl Iterator<Item = &'db Node<DataType, D>> {
        self.args.iter().flatten().map(|arg| Node::ref_cast(&arg.data_type))
    }

    #[inline]
    fn argument_names<'db>(
        &'db self,
        _database: &'db Self::DB,
    ) -> impl Iterator<Item = Option<TargetName<'db>>> {
        self.args.iter().flat_map(|args| {
            args.iter().map(|arg| {
                arg.name
                    .as_ref()
                    .map(|name| TargetName::new(&name.value, name.quote_style.is_some()))
            })
        })
    }

    #[inline]
    fn language(&self) -> Option<&str> {
        self.language.as_ref().map(|language| language.value.as_str())
    }

    #[inline]
    fn language_is_quoted(&self) -> bool {
        self.language.as_ref().is_some_and(|language| language.quote_style.is_some())
    }

    #[inline]
    fn return_type_name<'db>(&'db self, _database: &'db Self::DB) -> Option<Cow<'db, str>> {
        self.return_type.as_ref().map(|rt| {
            match rt {
                FunctionReturnType::DataType(dt) => normalize_sqlparser_type(dt),
                // The SETOF marker survives the way an array's `[]` does:
                // whether the declaration names one value or a set of them is
                // part of the answer.
                FunctionReturnType::SetOf(dt) => {
                    Cow::Owned(format!("SETOF {}", normalize_sqlparser_type(dt)))
                }
            }
        })
    }

    #[inline]
    fn return_type<'db>(&'db self, _database: &'db Self::DB) -> Option<&'db Node<DataType, D>> {
        self.return_type.as_ref().map(|declared| {
            match declared {
                FunctionReturnType::DataType(data_type) | FunctionReturnType::SetOf(data_type) => {
                    Node::ref_cast(data_type)
                }
            }
        })
    }

    #[inline]
    fn returns_set(&self) -> bool {
        match &self.return_type {
            Some(FunctionReturnType::SetOf(_)) => true,
            // A declared row shape is a set: PostgreSQL records `RETURNS
            // TABLE (...)` with `pg_proc.proretset = true`, exactly like
            // `SETOF`, and MSSQL's named-table return declares a table too.
            Some(FunctionReturnType::DataType(dt)) => {
                matches!(dt, DataType::Table(_) | DataType::NamedTable { .. })
            }
            None => false,
        }
    }

    #[inline]
    fn estimated_rows(&self) -> Option<f32> {
        self.returns_set()
            .then(|| self.rows.as_ref().and_then(float4_option).unwrap_or(UNDECLARED_SET_ROWS))
    }

    #[inline]
    fn argument_modes(&self) -> impl Iterator<Item = ArgMode> {
        self.args.iter().flatten().map(|arg| arg.mode.clone().unwrap_or(ArgMode::In))
    }

    #[inline]
    fn returned_columns<'db>(
        &'db self,
        _database: &'db Self::DB,
    ) -> impl Iterator<Item = (TargetName<'db>, &'db Node<DataType, D>)> {
        let columns = match &self.return_type {
            Some(FunctionReturnType::DataType(DataType::Table(Some(columns)))) => {
                columns.as_slice()
            }
            _ => &[],
        };
        columns.iter().map(|column| {
            (
                TargetName::new(&column.name.value, column.name.quote_style.is_some()),
                Node::ref_cast(&column.data_type),
            )
        })
    }

    #[inline]
    fn argument_default_count(&self) -> usize {
        self.argument_defaults().flatten().count()
    }

    #[inline]
    fn argument_defaults(&self) -> impl Iterator<Item = Option<&Expr>> {
        self.args
            .iter()
            .flatten()
            .filter(|arg| arg.mode != Some(ArgMode::Out))
            .map(|arg| arg.default_expr.as_ref())
    }

    fn result_type_name<'db>(&'db self, _database: &'db Self::DB) -> Option<Cow<'db, str>> {
        let row = |columns: &mut dyn Iterator<Item = &DataType>| {
            let first = columns.next()?;
            Some(Cow::Owned(match columns.next() {
                None => first.to_string(),
                Some(_) => "record".to_string(),
            }))
        };
        match &self.return_type {
            Some(FunctionReturnType::DataType(DataType::Table(columns))) => {
                row(&mut columns.iter().flatten().map(|column| &column.data_type))
                    .or(Some(Cow::Borrowed("record")))
            }
            Some(FunctionReturnType::DataType(DataType::NamedTable { columns, .. })) => {
                row(&mut columns.iter().map(|column| &column.data_type))
                    .or(Some(Cow::Borrowed("record")))
            }
            Some(
                FunctionReturnType::DataType(data_type) | FunctionReturnType::SetOf(data_type),
            ) => Some(Cow::Owned(data_type.to_string())),
            None => {
                row(&mut self
                    .args
                    .iter()
                    .flatten()
                    .filter(|arg| matches!(arg.mode, Some(ArgMode::Out | ArgMode::InOut)))
                    .map(|arg| &arg.data_type))
            }
        }
    }

    #[inline]
    fn kind(&self, database: &Self::DB) -> Result<FunctionKind, LookupError> {
        Ok(function_metadata(self, database)?.kind())
    }

    #[inline]
    fn aggregate_kind(&self, database: &Self::DB) -> Result<Option<AggregateKind>, LookupError> {
        Ok(function_metadata(self, database)?.aggregate_kind())
    }

    #[inline]
    fn returns_null_over_no_input_row(&self, database: &Self::DB) -> bool {
        function_metadata(self, database)
            .is_ok_and(FunctionMetadata::returns_null_over_no_input_row)
    }

    #[inline]
    fn returns_null_over_null_inputs(&self, database: &Self::DB) -> bool {
        function_metadata(self, database).is_ok_and(FunctionMetadata::returns_null_over_null_inputs)
    }

    fn written_body(&self) -> Option<FunctionBody<'_>> {
        // Code a `USING` clause or a remote connection names lives outside
        // the schema, whatever text the statement carries beside it.
        if self.using.is_some() || self.remote_connection.is_some() {
            return None;
        }
        Some(match self.function_body.as_ref()? {
            CreateFunctionBody::AsBeforeOptions { body, .. } => {
                match body {
                    Expr::Value(ValueWithSpan {
                        value: Value::SingleQuotedString(text), ..
                    }) => FunctionBody::Text(text),
                    Expr::Value(ValueWithSpan {
                        value: Value::DollarQuotedString(text), ..
                    }) => FunctionBody::Text(&text.value),
                    expression => FunctionBody::Expression(expression),
                }
            }
            CreateFunctionBody::AsAfterOptions(expression)
            | CreateFunctionBody::AsReturnExpr(expression) => FunctionBody::Expression(expression),
            CreateFunctionBody::AsReturnSelect(select) => FunctionBody::Select(select),
            CreateFunctionBody::AsBeginEnd(block) => FunctionBody::Statements(&block.statements),
            CreateFunctionBody::Return(expression) => FunctionBody::Return(expression),
            CreateFunctionBody::BeginAtomic(block) => FunctionBody::Atomic(&block.statements),
        })
    }

    fn parsed_body<'f>(&'f self, database: &'f Self::DB) -> Result<ParsedBody<'f>, LookupError> {
        database.kept_body(self)
    }

    #[inline]
    fn configuration_parameters(&self) -> &[FunctionDefinitionSetParam] {
        &self.set_params
    }

    fn search_path<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<Option<SearchPath<'db>>, LookupError> {
        let Some(parameter) = self
            .set_params
            .iter()
            .rev()
            .find(|parameter| is_search_path_parameter(&parameter.name))
        else {
            return Ok(None);
        };
        match &parameter.value {
            FunctionSetValue::Values(values) => {
                let hex_strings_may_be_integers =
                    database.dialect().variant().hex_strings_may_be_integers();
                values
                    .iter()
                    .map(|value| search_path_entry(value, hex_strings_may_be_integers))
                    .collect::<Result<_, _>>()
                    .map(Some)
            }
            // Ingestion stores the clause as the path it read, so it reaches
            // here only on a node never ingested, whose current path is the
            // database's.
            FunctionSetValue::FromCurrent => {
                Ok(Some(
                    database
                        .search_path()
                        .map(|(schema, quoted)| (Cow::Borrowed(schema), quoted))
                        .collect(),
                ))
            }
            FunctionSetValue::Default => Ok(None),
        }
    }

    fn bound_body_functions<'db>(
        &self,
        database: &'db Self::DB,
    ) -> Result<impl Iterator<Item = &'db Node<CreateFunction, D>> + use<'db, D>, LookupError>
    where
        Self: 'db,
    {
        Ok(function_metadata(self, database)?.body_calls().functions())
    }

    #[inline]
    fn null_input_behavior(&self) -> FunctionCalledOnNull {
        self.called_on_null.clone().unwrap_or(FunctionCalledOnNull::CalledOnNullInput)
    }

    #[inline]
    fn returns_null_on_null_argument(&self, database: &Self::DB, index: usize) -> bool {
        let Some(argument) = self
            .args
            .iter()
            .flatten()
            .filter(|argument| !matches!(argument.mode, Some(ArgMode::Out)))
            .nth(index)
        else {
            return false;
        };
        if matches!(argument.mode, Some(ArgMode::Variadic)) {
            return false;
        }
        match self.null_input_behavior() {
            FunctionCalledOnNull::Strict | FunctionCalledOnNull::ReturnsNullOnNullInput => true,
            FunctionCalledOnNull::CalledOnNullInput => {
                function_metadata(self, database)
                    .is_ok_and(|metadata| metadata.returns_null_on_null_argument(index))
            }
        }
    }

    #[inline]
    fn returns_null_only_on_null_input(&self, database: &Self::DB) -> bool {
        function_metadata(self, database).is_ok_and(FunctionMetadata::null_only_on_null_input)
    }

    #[inline]
    fn volatility(&self) -> FunctionBehavior {
        self.behavior.clone().unwrap_or(FunctionBehavior::Volatile)
    }

    #[inline]
    fn is_leakproof(&self) -> bool {
        self.leakproof == Some(true)
    }

    #[inline]
    fn security_mode(&self) -> FunctionSecurity {
        self.security.clone().unwrap_or(FunctionSecurity::Invoker)
    }

    #[inline]
    fn owner<'db>(&self, database: &'db Self::DB) -> Result<Option<&'db str>, LookupError> {
        Ok(function_metadata(self, database)?.owner())
    }

    #[inline]
    fn function_doc<'db>(&self, database: &'db Self::DB) -> Result<Option<&'db str>, LookupError> {
        Ok(function_metadata(self, database)?.documentation())
    }

    #[inline]
    fn extension<'db>(
        &self,
        database: &'db Self::DB,
    ) -> Result<Option<&'db Node<CreateExtension, D>>, LookupError> {
        let Some(member_of) = function_metadata(self, database)?.extension() else {
            return Ok(None);
        };
        let case = database.identifier_case();
        Ok(database.extensions().find(|extension| {
            case.identifiers_match(
                &extension.name.value,
                extension.name.quote_style.is_some(),
                &member_of.value,
                member_of.quote_style.is_some(),
            )
        }))
    }

    #[inline]
    fn is_executable_by_public(&self, database: &Self::DB) -> Result<bool, LookupError> {
        Ok(function_metadata(self, database)?.execute_privileges().public())
    }

    #[inline]
    fn can_execute(
        &self,
        role: &Node<CreateRole, D>,
        database: &Self::DB,
    ) -> Result<bool, LookupError> {
        let metadata = function_metadata(self, database)?;
        Ok(privilege_holders(role, database).any(|holder| metadata.can_execute(holder)))
    }

    #[inline]
    fn execute_holders<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<impl Iterator<Item = PrivilegeHolder<'db>>, LookupError> {
        Ok(function_metadata(self, database)?.execute_holders())
    }

    #[inline]
    fn can_grant_execute(
        &self,
        role: &Node<CreateRole, D>,
        database: &Self::DB,
    ) -> Result<bool, LookupError> {
        let metadata = function_metadata(self, database)?;
        Ok(privilege_holders(role, database).any(|holder| metadata.can_grant_execute(holder)))
    }
}

#[cfg(test)]
mod tests {
    use sqlparser::{
        ast::{Ident, ObjectNamePart, ObjectNamePartFunction},
        dialect::PostgreSqlDialect,
    };

    use crate::{
        prelude::ParserDB,
        structs::{IdentifierCase, Node, TargetName},
        traits::{DatabaseLike, DialectLike, FunctionLike},
    };

    #[test]
    fn dynamic_and_empty_function_names_report_their_quote_state() {
        let database = ParserDB::<PostgreSqlDialect>::parse(
            "CREATE FUNCTION ping() RETURNS BOOLEAN AS 'SELECT TRUE';",
        )
        .expect("schema parses");
        let mut function = database
            .function_by_target(TargetName::new("ping", false), IdentifierCase::AsWritten)
            .expect("unambiguous lookup")
            .expect("function exists")
            .clone();
        function.name.0 = vec![ObjectNamePart::Function(ObjectNamePartFunction {
            name: Ident::with_quote('"', "IDENTIFIER"),
            args: Vec::new(),
        })];
        // The name arrives only when the statement runs, so there is no
        // identifier here to call quoted, and none to display either.
        assert!(!function.name_is_quoted());
        assert_eq!(function.name(), "");
        function.name.0.clear();
        assert!(!function.name_is_quoted());
    }

    /// The definer functions of one schema, each written so that its own path
    /// or its body's binding differs from the others.
    const DEFINERS: &str = "
        CREATE SCHEMA admin;
        CREATE TABLE admin.docs (id INT);
        SET search_path = admin, public;
        CREATE FUNCTION string_body() RETURNS BIGINT LANGUAGE sql SECURITY DEFINER
            AS 'SELECT count(*) FROM docs';
        CREATE FUNCTION return_body() RETURNS BIGINT LANGUAGE sql SECURITY DEFINER
            RETURN (SELECT count(*) FROM docs);
        CREATE FUNCTION atomic_body() RETURNS BIGINT LANGUAGE sql SECURITY DEFINER
            BEGIN ATOMIC SELECT count(*) FROM docs; END;
        CREATE FUNCTION c_body() RETURNS BIGINT LANGUAGE c SECURITY DEFINER AS 'lib', 'sym';
        CREATE FUNCTION quoted_path() RETURNS INT LANGUAGE sql SECURITY DEFINER
            SET search_path = 'admin', \"pg_temp\" AS 'SELECT 1';
        CREATE FUNCTION from_current() RETURNS INT LANGUAGE sql SECURITY DEFINER
            SET search_path FROM CURRENT AS 'SELECT 1';
        CREATE FUNCTION emptied() RETURNS INT LANGUAGE sql SECURITY DEFINER
            SET search_path = '' AS 'SELECT 1';
        CREATE FUNCTION reset_later() RETURNS INT LANGUAGE sql SECURITY DEFINER
            SET search_path = '' AS 'SELECT 1';
        ALTER FUNCTION reset_later() RESET search_path;
        CREATE FUNCTION reset_all() RETURNS INT LANGUAGE sql SECURITY DEFINER
            SET search_path = admin AS 'SELECT 1';
        ALTER FUNCTION reset_all() RESET ALL;
        CREATE FUNCTION set_later() RETURNS INT LANGUAGE sql SECURITY DEFINER AS 'SELECT 1';
        ALTER FUNCTION set_later() SET search_path = PG_TEMP, \"Admin\";
        CREATE FUNCTION set_default() RETURNS INT LANGUAGE sql SECURITY DEFINER
            SET search_path = admin AS 'SELECT 1';
        ALTER FUNCTION set_default() SET search_path TO DEFAULT;
    ";

    fn own_path(database: &ParserDB<PostgreSqlDialect>, name: &str) -> Option<Vec<(String, bool)>> {
        database
            .function_by_target(
                TargetName::new(name, false).with_schema("admin", false),
                IdentifierCase::AsWritten,
            )
            .expect("unambiguous lookup")
            .expect("function exists")
            .search_path(database)
            .expect("ingested path reads")
            .map(|path| {
                path.into_iter().map(|(schema, quoted)| (schema.into_owned(), quoted)).collect()
            })
    }

    #[test]
    fn own_search_path_follows_every_setting_and_reset() {
        let database = ParserDB::<PostgreSqlDialect>::parse(DEFINERS).expect("schema parses");
        let schema = |name: &str, quoted| (name.to_string(), quoted);
        for unset in ["string_body", "return_body", "atomic_body", "c_body", "reset_later"] {
            assert_eq!(own_path(&database, unset), None, "{unset} runs under the caller's path");
        }
        for unset in ["reset_all", "set_default"] {
            assert_eq!(own_path(&database, unset), None, "{unset} dropped its setting");
        }
        assert_eq!(
            own_path(&database, "quoted_path"),
            Some(vec![schema("admin", true), schema("pg_temp", true)]),
        );
        assert_eq!(
            own_path(&database, "from_current"),
            Some(vec![schema("admin", false), schema("public", false)]),
        );
        assert_eq!(own_path(&database, "emptied"), Some(vec![schema("", true)]));
        assert_eq!(
            own_path(&database, "set_later"),
            Some(vec![schema("PG_TEMP", false), schema("Admin", true)]),
        );
    }

    #[test]
    fn only_return_and_atomic_bodies_are_bound() {
        let database = ParserDB::<PostgreSqlDialect>::parse(DEFINERS).expect("schema parses");
        let mut bound: Vec<&str> = database
            .functions()
            .filter(|function| function.body_is_bound())
            .map(FunctionLike::name)
            .collect();
        bound.sort_unstable();
        assert_eq!(bound, ["atomic_body", "return_body"]);
    }

    #[test]
    fn from_current_on_a_node_never_ingested_reads_the_database_path() {
        let database = ParserDB::<PostgreSqlDialect>::parse(DEFINERS).expect("schema parses");
        let Ok(sqlparser::ast::Statement::CreateFunction(function)) = sqlparser::parser::Parser::parse_sql(
            database.dialect().sqlparser_dialect(),
            "CREATE FUNCTION loose() RETURNS INT LANGUAGE sql SET search_path FROM CURRENT AS 'SELECT 1'",
        ).map(|mut statements| statements.remove(0))
        else {
            panic!("statement parses into a function");
        };
        let function = Node::<_, PostgreSqlDialect>::new(function);
        let path = function.search_path(&database).expect("path reads");
        assert_eq!(
            path.map(|path| {
                path.into_iter()
                    .map(|(schema, quoted)| (schema.into_owned(), quoted))
                    .collect::<Vec<_>>()
            }),
            Some(vec![("admin".to_string(), false), ("public".to_string(), false)]),
        );
    }
}
