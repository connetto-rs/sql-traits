//! Refuses a default or a generation expression whose type PostgreSQL cannot
//! convert to the type of the column or the domain it is stored for, as
//! `cookDefault` does once the expression is transformed, coercing it under
//! `COERCION_ASSIGNMENT`.

use alloc::{sync::Arc, vec::Vec};

use sqlparser::ast::{ColumnDef, ColumnOption, DataType, Expr, Ident};

use super::{
    AccessResolution, DefaultPrivileges, ParserDB, ParserDBBuilder, ParserIngestion,
    PostgresCatalog, SessionRoles, SessionSettings, TypeArrays,
};
use crate::{
    errors::Error,
    impls::ParserDialect,
    structs::{ExpressionContext, ExpressionScope, expression_context::declared_type},
    traits::DatabaseLike,
    utils::{
        call_typing::typed_input,
        coercion::{Context, assignment},
        postgres_format_type::format_type_in,
    },
};

/// The ingestion state a database typing stored expressions carries,
/// holding the operators, casts and array types of `catalog` and `arrays`.
pub(super) fn ingestion(
    catalog: &Arc<PostgresCatalog>,
    arrays: &Arc<TypeArrays>,
) -> Arc<ParserIngestion> {
    Arc::new(ParserIngestion {
        access_resolution: AccessResolution::default(),
        active_postgres_catalog: Arc::clone(catalog),
        type_arrays: Arc::clone(arrays),
        collation_metadata: Vec::new(),
        unresolved_function_grants: Vec::new(),
        role_alterations: Vec::new(),
        session_roles: SessionRoles::default(),
        session_settings: SessionSettings::default(),
        default_privileges: DefaultPrivileges::default(),
    })
}

/// Builds the catalog a default is typed against, which holds no relation
/// since a default reads none.
pub(super) fn database<D: ParserDialect>(
    builder: &ParserDBBuilder<D>,
    catalog: &Arc<PostgresCatalog>,
    arrays: &Arc<TypeArrays>,
) -> ParserDB<D> {
    builder.routines_database(ingestion(catalog, arrays))
}

/// The default `column` declares.
pub(super) fn written_default(column: &ColumnDef) -> Option<&Expr> {
    column.options.iter().find_map(|option| {
        match &option.option {
            ColumnOption::Default(default) => Some(default),
            _ => None,
        }
    })
}

/// Refuses the default `column` declares when its type does not convert to
/// the column's.
pub(super) fn column<D: ParserDialect>(
    database: &ParserDB<D>,
    column: &ColumnDef,
) -> Result<(), Error> {
    match written_default(column) {
        Some(default_expression) => {
            default(database, default_expression, &column.name, &column.data_type)
        }
        None => Ok(()),
    }
}

/// Refuses `default_expression`, the default of the column or the domain
/// named `name` of type `data_type`, when its type does not convert to
/// `data_type`.
pub(super) fn default<D: ParserDialect>(
    database: &ParserDB<D>,
    default_expression: &Expr,
    name: &Ident,
    data_type: &DataType,
) -> Result<(), Error> {
    let Ok(context) = ExpressionContext::for_expression(
        default_expression,
        &ExpressionScope::Empty,
        database,
        database.identifier_case(),
    ) else {
        return Ok(());
    };
    assignable(database, &context, default_expression, name, data_type)
}

/// Refuses `expression`, typed by `context` and stored in the column or the
/// domain named `name` of type `data_type`, when no implicit or assignment
/// conversion carries its type to `data_type`.
///
/// A type the catalog does not settle, or a conversion it does not prove
/// absent, is left to PostgreSQL.
pub(super) fn assignable<D: ParserDialect>(
    database: &ParserDB<D>,
    context: &ExpressionContext<'_, '_, ParserDB<D>>,
    expression: &Expr,
    name: &Ident,
    data_type: &DataType,
) -> Result<(), Error> {
    let Ok(value) = context.type_of(expression) else { return Ok(()) };
    let (Some((source, typmod)), Some((target, target_typmod))) =
        (typed_input(database, &value), typed_input(database, &declared_type(database, data_type)))
    else {
        return Ok(());
    };
    match assignment(database, (&source, typmod), (&target, target_typmod), Context::Assignment) {
        Ok(None) => {
            Err(Error::DefaultTypeMismatch {
                column_name: database.dialect().variant().stored_name(name),
                column_type: format_type_in(database, &target),
                default_type: format_type_in(database, &source),
            })
        }
        Ok(Some(_)) | Err(_) => Ok(()),
    }
}
