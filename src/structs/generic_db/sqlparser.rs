//! Implementations for [`ParserDB`] - a database schema parsed from SQL text.

use alloc::{
    borrow::Cow,
    boxed::Box,
    collections::BTreeSet,
    string::{String, ToString},
    sync::Arc,
    vec::Vec,
};
use core::{mem::discriminant, ops::ControlFlow};
#[cfg(feature = "std")]
use std::path::{Path, PathBuf};

#[cfg(feature = "git")]
use git2::Repository;
use sqlparser::{
    ast::{
        Action, AlterColumnOperation, AlterFunction, AlterFunctionAction, AlterFunctionOperation,
        AlterFunctionSignature, AlterGenericOption, AlterIndexOperation, AlterPolicy,
        AlterPolicyOperation, AlterRoleOperation, AlterSchema, AlterSchemaOperation, AlterTable,
        AlterTableOperation, AlterTableType, AlterTrigger, AlterTriggerOperation, ArgMode,
        ArrayElemTypeDef, CheckConstraint, ColumnDef, ColumnOption, ColumnOptionDef,
        CreateCollation, CreateCollationDefinition, CreateDomain, CreateExtension,
        CreateForeignTable, CreateFunction, CreateFunctionBody, CreateIndex, CreatePolicy,
        CreateRole, CreateRule, CreateTable, CreateTableOptions, CreateTrigger, DataType,
        DeferrableInitial, DropBehavior, DropDomain, DropFunction, ExcludeConstraint, Expr,
        ForeignKeyConstraint, FunctionDefinitionSetParam, FunctionDesc, FunctionSetValue,
        GeneratedAs, Grant, GrantObjects, Grantee, GranteeName, GranteesType, Ident, IndexColumn,
        MySQLColumnPosition, NotNullConstraint, ObjectName, ObjectNamePart, OperateFunctionArg,
        OrderByExpr, OrderByOptions, Owner, PrimaryKeyConstraint, Privileges, Query,
        ReferentialAction, RenameTableNameKind, RoleOption, SchemaName, SqlOption, Statement,
        TableConstraint, TriggerEvent, UniqueConstraint, Value, ValueWithSpan, Visitor, VisitorMut,
        helpers::stmt_create_table::CreateTableBuilder,
    },
    dialect::GenericDialect,
    parser::ParserError,
};

use super::Stored;
use crate::{
    errors::{InheritedChange, KeyConstraint, LookupError, ObjectKind},
    impls::{ParserDBDialect, PrivilegeKind, SqlparserDialect},
    structs::{
        ColumnIdentity, ColumnMetadata, ConstraintDeferral, DeclaredVirtualTable, DefaultPrivilege,
        DefaultPrivilegeKind, ExclusionIndex, ForeignTableSource, FunctionKind, GenericDB,
        IdentifierCase, KeyIdentity, MaterializedView, MaterializedViewIndex, RelationIdentity,
        RoleMembership, Schema, SchemaProfile, Sequence, StoredReplicaIdentity, TableAttribute,
        TableMetadata, TriggerEnablement, UserDefinedType, View, VirtualTableSource,
        metadata::{
            CheckMetadata, ClauseLiterals, ColumnCreation, ExpressionCalls, IndexMetadata,
            PolicyMetadata, UniqueIndexMetadata,
        },
    },
    traits::{
        ColumnLike, DatabaseLike, DialectLike, FunctionLike, IndexLike, ParserDialect,
        SequenceLike, TableLike, ViewLike,
    },
    utils::{
        call_sites::zero_argument_function,
        columns_in_expression,
        identifier_resolution::{
            identifiers_match, is_public_pseudo_role, is_temporary_schema, session_principal,
            stored_ident_name, stored_identifier,
        },
        last_str, normalize_postgres_type_cow, normalize_sqlparser_type,
        numeric_literal::float4_option,
        object_name::{
            Namespaces, PG_CATALOG, Qualifier, RelationKey, SearchPathChange, TEMPORARY_SCHEMA,
            is_search_path_parameter, object_name_identifiers, object_name_last_part,
            overqualified_object_name, qualifier_of, require_local_object_name,
            require_static_object_name, reset_parameter, resolve_sequence_on_search_path_in_iter,
            resolve_stored_table_object_name_on_search_path_in_iter,
            resolve_table_object_name_in_iter, resolve_table_object_name_on_search_path_in_iter,
            resolve_target_on_search_path_in_iter, resolve_view_on_search_path_in_iter,
            search_path_change, search_path_entry, sequence_matches_key, stored_table_key,
            table_matches_key, table_matches_object_name, target_name_of_idents,
            target_name_of_object_name, view_matches_key,
        },
        walk::{Walk, WalkMut, walk, walk_mut, walk_relations},
    },
};

/// Expands column-scoped `ALL` into the four relation column privileges.
fn expand_all_column_privileges(privileges: &mut Privileges) {
    let Privileges::All { columns: Some(columns), .. } = privileges else {
        return;
    };
    let columns = core::mem::take(columns);
    *privileges = Privileges::Actions(alloc::vec![
        Action::Select { columns: Some(columns.clone()) },
        Action::Insert { columns: Some(columns.clone()) },
        Action::Update { columns: Some(columns.clone()) },
        Action::References { columns: Some(columns) },
    ]);
}

mod alter_inheritance;
mod alter_passes;
mod attach_partition;
mod call_selection;
mod calls_in_expression;
mod collations;
mod index_opclasses;
use calls_in_expression::CarriedCalls;
mod column_copy;
mod column_references;
mod column_storage;
mod column_texts;
mod comment_on;
mod constraint_names;
mod constraint_using_index;
mod constraint_validity;
mod create_table_transform;
mod declared_types;
mod default_privileges;
mod default_types;
mod detach_partition;
mod domains;
mod duplicate_keys;
mod existing_child;
mod extensions;
mod foreign_key_types;
pub(crate) use foreign_key_types::{InstalledForeignKey, ResolvedForeignKey};
mod foreign_options;
mod function_bodies;
mod function_cascade;
mod function_dependents;
mod function_moves;
mod generated_expressions;
mod generated_names;
mod grantors;
mod index_access_methods;
mod inheritance;
mod inline_comments;
mod key_nullability;
mod leading_comments;
mod like;
mod materialized_view_indexes;
mod missing_schema;
mod operator_carry;
mod operator_ddl;
mod parse_options;
mod parsed_source;
mod partition_bounds;
mod partition_index_families;
mod partition_indexes;
mod partition_keys;
mod policy_literals;
mod postgres_18_collations;
mod postgres_18_functions;
mod postgres_builtins;
mod postgres_catalog;
mod procedures;
mod storage_parameters;
use procedures::RoutineKeyword;
mod range_constructors;
mod referenced_keys;
mod replica_identity;
mod revocations;
mod role_memberships;
mod role_settings;
mod routine_privileges;
mod row_types;
mod rules;
mod schema_usage;
mod sequences;
mod set_schema;
mod signature_types;
mod sqlite_autoindex;
mod sqlite_databases;
mod sqlite_index_record;
mod stored_expressions;
mod table_as;
mod table_constraint_names;
mod table_owner;
mod table_qualifiers;
mod transactions;
mod triggers;
mod type_arrays;
mod type_facts;
mod typed_tables;
mod user_defined_types;
mod view_rewrites;
mod views;
mod virtual_generated_constraints;
mod virtual_generated_types;
mod virtual_tables;

use column_texts::ColumnTexts;
use default_privileges::{
    Creator, DefaultPrivileges, SessionChange, SessionRoles, tracks_session_roles,
};
pub(crate) use key_nullability::key_excludes_null;
use leading_comments::TableDocumentation;
pub use parse_options::{AccessResolution, ParseOptions};
use parsed_source::{
    ParsedSource, SourceText, StatementSource, respell_written_token, statement_text,
};
use postgres_catalog::CatalogName;
pub(crate) use sqlite_autoindex::SqliteAutoindex;
pub(crate) use sqlite_index_record::{constraint_index_record, created_index_record};
pub(crate) use table_constraint_names::KeptConstraintNames;
use table_qualifiers::TableQualifiers;
mod postgres_cast;
mod postgres_operator;
pub use postgres_cast::PostgresCatalogCast;
pub(crate) use postgres_operator::OperatorRow;
pub use postgres_operator::PostgresCatalogOperator;
mod postgres_18_operators;
pub use postgres_catalog::{PostgresCatalog, PostgresCatalogCollation, PostgresCatalogType};
use role_memberships::CreateRoleMemberships;
use role_settings::SessionSettings;
use type_arrays::TypeArrays;

/// The object kinds a schema parsed from SQL text holds, each an `sqlparser`
/// AST node or a wrapper pairing one with the table it belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SqlparserProfile;

impl SchemaProfile for SqlparserProfile {
    type Table = CreateTable;
    type View = View;
    type MaterializedView = MaterializedView;
    type Sequence = Sequence;
    type Column = TableAttribute<CreateTable, ColumnDef>;
    type DataType = DataType;
    type Index = TableAttribute<CreateTable, CreateIndex>;
    type MaterializedViewIndex = MaterializedViewIndex;
    type UniqueIndex = TableAttribute<CreateTable, UniqueConstraint>;
    type ExclusionIndex = ExclusionIndex;
    type ForeignKey = TableAttribute<CreateTable, ForeignKeyConstraint>;
    type Function = CreateFunction;
    type Operator = PostgresCatalogOperator;
    type Cast = PostgresCatalogCast;
    type CheckConstraint = TableAttribute<CreateTable, CheckConstraint>;
    type Trigger = CreateTrigger;
    type Rule = CreateRule;
    type Extension = CreateExtension;
    type Domain = CreateDomain;
    type UserDefinedType = UserDefinedType;
    type Policy = CreatePolicy;
    type Role = CreateRole;
    type RoleMembership = RoleMembership;
    type Schema = Schema;
    type TableGrant = Grant;
    type ColumnGrant = Grant;
    type Dialect = ParserDBDialect;
    type Ingestion = Arc<ParserIngestion>;

    fn default_ingestion(dialect: &ParserDBDialect) -> Arc<ParserIngestion> {
        Arc::new(ParserIngestion {
            access_resolution: AccessResolution::default(),
            active_postgres_catalog: Arc::new(
                if matches!(dialect.variant(), SqlparserDialect::PostgreSql) {
                    PostgresCatalog::default()
                } else {
                    PostgresCatalog::empty()
                },
            ),
            type_arrays: Arc::new(TypeArrays::default()),
            collation_metadata: Vec::new(),
            unresolved_function_grants: Vec::new(),
            role_alterations: Vec::new(),
            session_roles: SessionRoles::default(),
            session_settings: SessionSettings::default(),
            default_privileges: DefaultPrivileges::default(),
        })
    }

    fn operators<'a>(
        dialect: &'a ParserDBDialect,
        ingestion: &'a Arc<ParserIngestion>,
    ) -> Option<impl Iterator<Item = &'a PostgresCatalogOperator>>
    where
        Self::Operator: 'a,
    {
        matches!(dialect.variant(), SqlparserDialect::PostgreSql)
            .then(|| ingestion.active_postgres_catalog.operators())
    }

    fn casts<'a>(
        dialect: &'a ParserDBDialect,
        ingestion: &'a Arc<ParserIngestion>,
    ) -> Option<impl Iterator<Item = &'a PostgresCatalogCast>>
    where
        Self::Cast: 'a,
    {
        matches!(dialect.variant(), SqlparserDialect::PostgreSql)
            .then(|| ingestion.active_postgres_catalog.casts())
    }

    fn type_facts<'a>(
        database: &'a ParserDB,
        _ingestion: &'a Arc<ParserIngestion>,
        type_name: crate::structs::TargetName<'_>,
    ) -> Option<crate::structs::TypeFacts<'a>> {
        type_facts::type_facts(database, &type_name)
    }

    fn written_data_type<'a, S: AsRef<str>>(
        _database: &'a ParserDB,
        written: &'a DataType,
        _search_path: &[(S, bool)],
    ) -> Cow<'a, DataType> {
        Cow::Borrowed(written)
    }

    fn collation_named<'a>(
        database: &'a ParserDB,
        ingestion: &'a Arc<ParserIngestion>,
        name: &'a ObjectName,
    ) -> crate::traits::ColumnCollation<'a> {
        let named = crate::traits::NamedColumnCollation::new(target_name_of_object_name(name));
        let search_path: Vec<(String, bool)> =
            database.search_path().map(|(schema, quoted)| (schema.to_string(), quoted)).collect();
        let Some(metadata) = column_metadata_for_collation_name(
            name,
            &ingestion.collation_metadata,
            &ingestion.active_postgres_catalog,
            &search_path,
        ) else {
            return crate::traits::ColumnCollation::Named(named);
        };
        crate::traits::ColumnCollation::Named(
            named
                .with_postgres_deterministic(metadata.postgres_deterministic())
                .with_mysql_padding(metadata.mysql_padding())
                .with_postgres_resolution(
                    metadata.postgres_resolution().map(crate::structs::TargetName::into_owned),
                ),
        )
    }

    fn default_privileges(
        ingestion: &Arc<ParserIngestion>,
    ) -> Option<impl Iterator<Item = DefaultPrivilege<'_>>> {
        Some(ingestion.default_privileges.entries())
    }

    fn initial_schemas(dialect: &ParserDBDialect) -> impl IntoIterator<Item = (Arc<Schema>, ())> {
        // SQLite's schemas are the connection's databases, `main` the only one
        // listed before any `ATTACH`, as `temp` is the temporary schema.
        if matches!(dialect.variant(), SqlparserDialect::SQLite) {
            return [(Arc::new(Schema::new(String::from("main"))), ())];
        }
        // PostgreSQL 15 and later hand `public` to the database owner's
        // predefined role.
        let owner = matches!(dialect.variant(), SqlparserDialect::PostgreSql)
            .then(|| String::from(PG_DATABASE_OWNER));
        [(Arc::new(Schema::initial_public(owner)), ())]
    }

    fn is_foreign_table(metadata: &TableMetadata<CreateTable>) -> bool {
        metadata.foreign_source().is_some()
    }

    fn held_names(
        table: &CreateTable,
        metadata: &TableMetadata<CreateTable>,
        sink: &mut dyn FnMut(&str),
    ) {
        for recorded in metadata.recorded_constraint_names() {
            sink(&recorded.name);
        }
        for parent in inheritance::parent_names(table) {
            sink(crate::utils::last_str(parent));
        }
    }

    fn owner_names(object: super::OwnedObject<'_, Self>, sink: &mut dyn FnMut(&str)) {
        use super::OwnedObject;
        let table = match object {
            OwnedObject::Column(column) => TableAttribute::table(column),
            OwnedObject::Index(index) => {
                if let Some(name) = IndexLike::name(index) {
                    sink(name);
                }
                TableAttribute::table(index)
            }
            OwnedObject::UniqueIndex(index) => {
                if let Some(name) = IndexLike::name(index) {
                    sink(name);
                }
                TableAttribute::table(index)
            }
            OwnedObject::ForeignKey(key) => TableAttribute::table(key),
            OwnedObject::CheckConstraint(constraint) => TableAttribute::table(constraint),
            OwnedObject::ExclusionIndex(index) => index.constraint().table(),
            OwnedObject::MaterializedViewIndex(index) => {
                let own = index.index().name.as_ref();
                for name in [Some(&index.index().table_name), own].into_iter().flatten() {
                    if let Some((name, _)) = object_name_last_part(name) {
                        sink(name);
                    }
                }
                return;
            }
            OwnedObject::TableGrant(grant) | OwnedObject::ColumnGrant(grant) => {
                if let Some(GrantObjects::Tables(names) | GrantObjects::Sequences(names)) =
                    &grant.objects
                {
                    for (name, _) in names.iter().filter_map(object_name_last_part) {
                        sink(name);
                    }
                }
                return;
            }
        };
        sink(table.table_name());
    }

    fn owner(object: super::OwnedObject<'_, Self>) -> Option<(Option<&str>, &str)> {
        use super::OwnedObject;
        let table = match object {
            OwnedObject::Column(column) => TableAttribute::table(column),
            OwnedObject::Index(index) => TableAttribute::table(index),
            OwnedObject::UniqueIndex(index) => TableAttribute::table(index),
            OwnedObject::ForeignKey(key) => TableAttribute::table(key),
            OwnedObject::CheckConstraint(constraint) => TableAttribute::table(constraint),
            OwnedObject::ExclusionIndex(index) => index.constraint().table(),
            OwnedObject::MaterializedViewIndex(index) => {
                let view = &index.index().table_name;
                let schema = match qualifier_of(view) {
                    Qualifier::Named(schema, _) => Some(schema),
                    Qualifier::Absent | Qualifier::RunTime => None,
                };
                return object_name_last_part(view).map(|(name, _)| (schema, name));
            }
            OwnedObject::TableGrant(_) | OwnedObject::ColumnGrant(_) => return None,
        };
        Some((table.table_schema(), table.table_name()))
    }
}

/// A type alias for a `GenericDBBuilder` specialized for `sqlparser`'s
/// `CreateTable`.
pub type ParserDBBuilder = super::GenericDBBuilder<SqlparserProfile>;

#[derive(Debug, Clone)]
struct CreatedCollationMetadata {
    name: ObjectName,
    postgres_deterministic: Option<bool>,
}

/// The net attribute changes [`AccessResolution::OpenWorld`] ingestion kept
/// for one role that no `CREATE ROLE` had created when `ALTER ROLE` named it.
#[derive(Debug, Clone)]
struct UndeclaredRoleAlteration {
    role: Ident,
    /// At most one option of each kind, the last one written.
    options: Vec<RoleOption>,
}

impl UndeclaredRoleAlteration {
    /// Folds a later `ALTER ROLE` into the kept changes, each option replacing
    /// the one of its kind an earlier statement set.
    fn apply(&mut self, options: Vec<RoleOption>) {
        for option in options {
            self.options.retain(|kept| discriminant(kept) != discriminant(&option));
            self.options.push(option);
        }
    }
}

/// How a table being ingested reads the targets its foreign keys name.
#[derive(Clone, Copy)]
enum KeyTargets {
    /// Through the session's path, as the statement declaring them wrote them.
    Written,
    /// As ingestion bound them, a bare name meaning the default schema.
    Bound,
}

enum TableOrigin {
    /// A `CREATE TABLE` statement, with what it declares about its columns
    /// and its local constraint requirements.
    Declaration(TableDeclaration),
    /// A rebuild of a stored table, keeping its identity and the bindings
    /// and operator selections its expressions held.
    Replacement(RelationIdentity, Box<CarriedCalls>),
}

impl TableOrigin {
    /// How the table reads its foreign key targets.
    const fn key_targets(&self) -> KeyTargets {
        match self {
            TableOrigin::Declaration(_) => KeyTargets::Written,
            TableOrigin::Replacement(..) => KeyTargets::Bound,
        }
    }

    /// Gives `metadata` what the statement declaring the column `name` wrote
    /// for it.
    fn declared_column(&mut self, name: &Ident, metadata: ColumnMetadata) -> ColumnMetadata {
        let TableOrigin::Declaration(declaration) = self else {
            return metadata;
        };
        let metadata = metadata
            .with_documentation(declaration.documentation.columns.take(name))
            .with_declared_type_text(declaration.declared_types.take(name));
        match declaration.creations.iter().position(|(created, _)| created == name) {
            Some(position) => metadata.with_creation(declaration.creations.swap_remove(position).1),
            None => metadata,
        }
    }
}

/// What a `CREATE TABLE` statement wrote: the comments above it, the query
/// output each column without a declared type was created from, the declared
/// type text SQLite reports for each column it knows, and the local
/// requirements retained through inheritance merging.
struct TableDeclaration {
    documentation: TableDocumentation,
    creations: Vec<(Ident, ColumnCreation)>,
    declared_types: ColumnTexts,
    primary_key_declared: bool,
    not_null: Vec<NotNullRequirement<'static>>,
}

/// The continuation state the parser carries inside every built database so
/// statement-by-statement ingestion can resume from it: the
/// access-resolution mode, the active PostgreSQL catalog, metadata for
/// collations the ingested DDL created, the function signatures open-world
/// grants named without reaching a function, the attribute changes aimed at
/// roles the input never created, the roles the session runs as, the values
/// its own `SET` statements left, and the defaults `ALTER DEFAULT
/// PRIVILEGES` recorded.
///
/// The catalog sits behind an [`Arc`], so cloning a database or taking a
/// snapshot bumps a reference count rather than copying the catalog's
/// collation list. The rare statement that changes the catalog copies on
/// write.
#[derive(Clone)]
pub struct ParserIngestion {
    access_resolution: AccessResolution,
    active_postgres_catalog: Arc<PostgresCatalog>,
    type_arrays: Arc<TypeArrays>,
    collation_metadata: Vec<CreatedCollationMetadata>,
    unresolved_function_grants: Vec<FunctionDesc>,
    role_alterations: Vec<UndeclaredRoleAlteration>,
    session_roles: SessionRoles,
    session_settings: SessionSettings,
    default_privileges: DefaultPrivileges,
}

impl core::fmt::Debug for ParserIngestion {
    /// Summarizes the catalog by size: the default one alone holds hundreds
    /// of collations.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ParserIngestion")
            .field("access_resolution", &self.access_resolution)
            .field("catalog_collations", &self.active_postgres_catalog.collations().count())
            .field(
                "catalog_collatable_types",
                &self.active_postgres_catalog.collatable_types().count(),
            )
            .field("catalog_operators", &self.active_postgres_catalog.operators().count())
            .field("created_collations", &self.collation_metadata.len())
            .field("unresolved_function_grants", &self.unresolved_function_grants.len())
            .field("undeclared_role_alterations", &self.role_alterations.len())
            .field("session_roles", &self.session_roles)
            .field("session_settings", &self.session_settings)
            .field("default_privileges", &self.default_privileges)
            .field("type_arrays", &self.type_arrays)
            .finish()
    }
}

/// A statement-by-statement builder that produces queryable schema snapshots.
///
/// Transaction control is performed the way the engine behind the dialect
/// performs it. A `ROLLBACK` or `ROLLBACK TO SAVEPOINT` undoes the catalog
/// changes it covers, a snapshot taken inside a transaction shows the changes
/// made so far, and [`Self::finish`] rolls back a transaction still open, as
/// the end of a session does.
pub struct ParserDBIngestor {
    catalog: transactions::Catalog,
    access_resolution: AccessResolution,
    transaction: Option<transactions::Transaction>,
}

/// The collations a column added to a stored table may name, the defaults
/// the sequence it brings takes, the declared type text SQLite reports for it,
/// and the documentation its definition writes inline.
struct AddedColumnContext<'a> {
    created: &'a [CreatedCollationMetadata],
    catalog: &'a Arc<PostgresCatalog>,
    type_arrays: &'a Arc<TypeArrays>,
    defaults: &'a DefaultPrivileges,
    declared_type_text: Option<String>,
    documentation: Option<String>,
}

impl AddedColumnContext<'_> {
    /// The database PostgreSQL types the generation expression or the default
    /// of `column` against, `None` for a column stating neither.
    fn expression_database(
        &self,
        builder: &ParserDBBuilder,
        column: &ColumnDef,
    ) -> Option<ParserDB> {
        let dialect = builder.dialect().variant();
        if !matches!(dialect, SqlparserDialect::PostgreSql) {
            None
        } else if crate::impls::generation_storage(column, dialect).is_some() {
            Some(generated_expressions::database(builder, self.catalog, self.type_arrays))
        } else {
            default_types::written_default(column)
                .map(|_| default_types::database(builder, self.catalog, self.type_arrays))
        }
    }
}

/// Catalog and session context used by table alterations.
struct AlterTableContext<'a> {
    type_arrays: &'a mut Arc<TypeArrays>,
    active_postgres_catalog: &'a mut Arc<PostgresCatalog>,
    collation_metadata: &'a [CreatedCollationMetadata],
    default_privileges: &'a DefaultPrivileges,
    access_resolution: AccessResolution,
    in_transaction: bool,
    /// The statement's place in the SQL text it was parsed from.
    source: Option<StatementSource<'a>>,
}

enum CollationResolution<'a> {
    Created(&'a CreatedCollationMetadata),
    Catalog(&'a PostgresCatalogCollation),
}

impl<'a> CollationResolution<'a> {
    /// The collation's name, qualified with the schema holding it.
    fn into_target_name(self) -> Option<crate::structs::TargetName<'a>> {
        match self {
            Self::Created(metadata) => {
                let (name, quoted) = object_name_last_part(&metadata.name)?;
                let (schema, schema_quoted) = collation_effective_schema(&metadata.name);
                Some(
                    crate::structs::TargetName::new(name, quoted)
                        .with_schema(schema, schema_quoted),
                )
            }
            Self::Catalog(metadata) => {
                Some(
                    crate::structs::TargetName::new(metadata.name(), metadata.name_is_quoted())
                        .with_schema(metadata.schema(), metadata.schema_is_quoted()),
                )
            }
        }
    }

    fn into_column_metadata(self) -> ColumnMetadata {
        match self {
            Self::Created(metadata) => column_metadata_from_created_collation(metadata),
            Self::Catalog(metadata) => column_metadata_from_catalog_collation(metadata),
        }
    }

    fn matches_catalog_default(&self) -> bool {
        matches!(
            self,
            Self::Catalog(metadata)
                if identifiers_match("default", false, metadata.name(), metadata.name_is_quoted())
                    && identifiers_match(
                        "pg_catalog",
                        false,
                        metadata.schema(),
                        metadata.schema_is_quoted(),
                    )
        )
    }
}

/// What a column's earlier declaration leaves to the declaration replacing it.
#[derive(Debug, Clone)]
struct PreservedColumnMetadata {
    column_name: String,
    column_name_quoted: bool,
    collation: Option<ObjectName>,
    metadata: ColumnMetadata,
    /// The identity of the column this one continues, or `None` for one
    /// copied from another table, which is a column of its own.
    identity: Option<ColumnIdentity>,
}

/// An index a table rebuild detaches, with its expression, the operator
/// selections, creation identity, validity and documentation.
type DetachedIndex =
    (CreateIndex, Expr, operator_carry::Selections, Option<KeyIdentity>, bool, Option<String>);

fn qualify_created_collation_name(
    builder: &ParserDBBuilder,
    name: &ObjectName,
) -> Result<ObjectName, crate::errors::Error> {
    if name.0.len() != 1 {
        return Ok(name.clone());
    }
    for (schema, schema_quoted) in builder.search_path().filter(|(schema, _)| !schema.is_empty()) {
        if identifiers_match("public", false, schema, schema_quoted) {
            if builder.has_public_schema() {
                return Ok(name.clone());
            }
            continue;
        }
        if identifiers_match("pg_catalog", false, schema, schema_quoted) {
            return Ok(ObjectName(vec![
                ObjectNamePart::Identifier(Ident::new("pg_catalog")),
                name.0[0].clone(),
            ]));
        }
        if let Some(schema) = declared_schema(builder, schema, schema_quoted) {
            let schema = if schema.is_quoted() {
                Ident::with_quote('"', schema.name())
            } else {
                Ident::new(schema.name())
            };
            return Ok(ObjectName(vec![ObjectNamePart::Identifier(schema), name.0[0].clone()]));
        }
    }
    Err(crate::errors::Error::NoSchemaSelectedForCollation {
        collation_name: builder.dialect().stored_object_name_last(name),
    })
}

fn create_collation_metadata(
    builder: &ParserDBBuilder,
    create_collation: &CreateCollation,
    collations: &[CreatedCollationMetadata],
    catalog: &PostgresCatalog,
    search_path: &[(String, bool)],
) -> Result<Option<CreatedCollationMetadata>, crate::errors::Error> {
    validate_created_collation_schema(builder, &create_collation.name)?;
    let name = qualify_created_collation_name(builder, &create_collation.name)?;
    let postgres_deterministic = create_collation_deterministic(
        builder,
        &create_collation.definition,
        collations,
        catalog,
        search_path,
    )?;
    if collation_already_exists(&name, collations, catalog) {
        if create_collation.if_not_exists {
            return Ok(None);
        }
        return Err(crate::errors::Error::CollationAlreadyExists {
            collation_name: builder.dialect().stored_object_name_last(&name).into_boxed_str(),
        });
    }
    Ok(Some(CreatedCollationMetadata { name, postgres_deterministic }))
}

fn create_collation_deterministic(
    builder: &ParserDBBuilder,
    definition: &CreateCollationDefinition,
    collations: &[CreatedCollationMetadata],
    catalog: &PostgresCatalog,
    search_path: &[(String, bool)],
) -> Result<Option<bool>, crate::errors::Error> {
    match definition {
        CreateCollationDefinition::Options(options) => {
            create_collation_options_deterministic(options)
        }
        CreateCollationDefinition::From(source) => {
            let dialect = builder.dialect();
            if collation_source_is_pg_catalog_default(source, collations, catalog, search_path) {
                return Err(crate::errors::Error::CollationCannotBeCopied {
                    collation_name: dialect.stored_object_name_last(source).into_boxed_str(),
                });
            }
            column_metadata_for_collation_name(source, collations, catalog, search_path)
                .map(|metadata| metadata.postgres_deterministic())
                .ok_or_else(|| {
                    if let Some(schema_name) = missing_schema::missing_schema_name(builder, source)
                    {
                        return crate::errors::Error::SchemaNotFound { schema_name };
                    }
                    crate::errors::Error::CollationNotFound {
                        collation_name: dialect.stored_object_name(source).into_boxed_str(),
                    }
                })
        }
    }
}

fn create_collation_options_deterministic(
    options: &[SqlOption],
) -> Result<Option<bool>, crate::errors::Error> {
    let mut seen: Vec<&Ident> = Vec::new();
    let mut deterministic = Some(true);
    for option in options {
        let SqlOption::KeyValue { key, value } = option else {
            return Err(invalid_collation_option("option", option.to_string(), false));
        };
        // PostgreSQL's grammar takes a collation option as a single word, so
        // a namespaced key such as `x.provider` names no option.
        let [ObjectNamePart::Identifier(key)] = key.0.as_slice() else {
            return Err(invalid_collation_option(
                &SqlparserDialect::PostgreSql.stored_object_name(key),
                value.to_string(),
                true,
            ));
        };
        if seen.iter().any(|seen| idents_match(seen, key)) {
            return Err(crate::errors::Error::RepeatedCollationOption {
                option_name: SqlparserDialect::PostgreSql.stored_name(key).into_boxed_str(),
            });
        }
        seen.push(key);
        if collation_option_key_matches(key, "provider") {
            validate_collation_provider(key, value)?;
        } else if collation_option_key_matches(key, "deterministic") {
            deterministic = Some(collation_option_bool(key, value).map_err(|mut error| {
                if let crate::errors::Error::InvalidCollationOption { nondeterministic_provider, .. } = &mut error {
                    let false_value = collation_literal(value).is_some_and(|literal| literal == "0" || literal.eq_ignore_ascii_case("false"));
                    let provider_is_icu = options.iter().any(|option| matches!(option,
                        SqlOption::KeyValue { key, value } if matches!(key.0.as_slice(), [ObjectNamePart::Identifier(key)] if collation_option_key_matches(key, "provider"))
                            && collation_literal(value).is_some_and(|provider| provider.eq_ignore_ascii_case("icu"))));
                    *nondeterministic_provider = false_value && !provider_is_icu;
                }
                error
            })?);
        } else if !collation_option_key_matches(key, "locale")
            && !collation_option_key_matches(key, "lc_collate")
            && !collation_option_key_matches(key, "lc_ctype")
            && !collation_option_key_matches(key, "rules")
            && !collation_option_key_matches(key, "version")
        {
            return Err(invalid_collation_option(
                &SqlparserDialect::PostgreSql.stored_name(key),
                value.to_string(),
                false,
            ));
        }
    }
    Ok(deterministic)
}

fn collation_option_key_matches(key: &Ident, lookup: &str) -> bool {
    identifiers_match(lookup, false, &key.value, key.quote_style.is_some())
}

fn collation_option_bool(key: &Ident, value: &Expr) -> Result<bool, crate::errors::Error> {
    match value {
        Expr::Value(ValueWithSpan { value: Value::Boolean(value), .. }) => Ok(*value),
        Expr::Identifier(ident) if ident.quote_style.is_none() => {
            if ident.value.eq_ignore_ascii_case("true") {
                Ok(true)
            } else if ident.value.eq_ignore_ascii_case("false") {
                Ok(false)
            } else {
                Err(invalid_collation_option(
                    &SqlparserDialect::PostgreSql.stored_name(key),
                    value.to_string(),
                    false,
                ))
            }
        }
        _ => {
            Err(invalid_collation_option(
                &SqlparserDialect::PostgreSql.stored_name(key),
                value.to_string(),
                false,
            ))
        }
    }
}

/// Borrows the scalar spelling accepted by PostgreSQL's collation options.
fn collation_literal(value: &Expr) -> Option<&str> {
    match value {
        Expr::Identifier(ident) => Some(&ident.value),
        Expr::Value(ValueWithSpan {
            value:
                Value::SingleQuotedString(value)
                | Value::EscapedStringLiteral(value)
                | Value::UnicodeStringLiteral(value)
                | Value::Number(value, _),
            ..
        }) => Some(value),
        Expr::Value(ValueWithSpan { value: Value::DollarQuotedString(value), .. }) => {
            Some(&value.value)
        }
        _ => None,
    }
}

/// Accepts the providers PostgreSQL 18 knows, which it reads as a string from a
/// word or a string constant and compares ignoring case.
fn validate_collation_provider(key: &Ident, value: &Expr) -> Result<(), crate::errors::Error> {
    let provider = match value {
        Expr::Identifier(provider) => provider.value.as_str(),
        Expr::Value(ValueWithSpan {
            value:
                Value::SingleQuotedString(provider)
                | Value::EscapedStringLiteral(provider)
                | Value::UnicodeStringLiteral(provider),
            ..
        }) => provider.as_str(),
        Expr::Value(ValueWithSpan { value: Value::DollarQuotedString(provider), .. }) => {
            provider.value.as_str()
        }
        _ => {
            return Err(invalid_collation_option(
                &SqlparserDialect::PostgreSql.stored_name(key),
                value.to_string(),
                false,
            ));
        }
    };
    if ["builtin", "libc", "icu"].iter().any(|known| provider.eq_ignore_ascii_case(known)) {
        Ok(())
    } else {
        let provider = if let Expr::Identifier(ident) = value {
            SqlparserDialect::PostgreSql.stored_name(ident)
        } else {
            provider.to_string()
        };
        Err(invalid_collation_option(
            &SqlparserDialect::PostgreSql.stored_name(key),
            provider,
            false,
        ))
    }
}

fn invalid_collation_option(
    option_name: &str,
    option_value: impl Into<Box<str>>,
    qualified: bool,
) -> crate::errors::Error {
    crate::errors::Error::InvalidCollationOption {
        option_name: option_name.into(),
        option_value: option_value.into(),
        qualified,
        nondeterministic_provider: false,
    }
}

fn column_collation_name(
    column: &ColumnDef,
    validate_postgres: bool,
) -> Result<Option<&ObjectName>, crate::errors::Error> {
    if !validate_postgres {
        return Ok(stored_column_collation_name(column));
    }
    let mut collation = None;
    for option in &column.options {
        if let ColumnOption::Collation(name) = &option.option {
            if collation.is_some() {
                return Err(crate::errors::Error::RepeatedColumnCollation {
                    column_name: SqlparserDialect::PostgreSql
                        .stored_name(&column.name)
                        .into_boxed_str(),
                });
            }
            collation = Some(name);
        }
    }
    Ok(collation)
}

/// The collation `column` is written with, the last one winning as in SQLite,
/// the only dialect that accepts several.
pub(super) fn stored_column_collation_name(column: &ColumnDef) -> Option<&ObjectName> {
    column.options.iter().rev().find_map(|option| {
        match &option.option {
            ColumnOption::Collation(name) => Some(name),
            _ => None,
        }
    })
}

fn collation_names_match_parts(
    stored_name: &str,
    stored_quoted: bool,
    lookup: &ObjectName,
) -> bool {
    let Some((lookup_name, lookup_quoted)) = object_name_last_part(lookup) else {
        return false;
    };
    identifiers_match(stored_name, stored_quoted, lookup_name, lookup_quoted)
}

fn collation_schema_matches(stored: &ObjectName, lookup_schema: &str, lookup_quoted: bool) -> bool {
    match qualifier_of(stored) {
        Qualifier::Named(stored_schema, stored_quoted) => {
            identifiers_match(stored_schema, stored_quoted, lookup_schema, lookup_quoted)
        }
        Qualifier::Absent => identifiers_match("public", false, lookup_schema, lookup_quoted),
        // A qualifier built at run time names no schema to compare against.
        Qualifier::RunTime => false,
    }
}

fn created_collation_metadata_for_schema<'a>(
    (name, quoted): (&str, bool),
    collations: &'a [CreatedCollationMetadata],
    schema: &str,
    schema_quoted: bool,
) -> Option<&'a CreatedCollationMetadata> {
    collations.iter().rev().find(|metadata| {
        object_name_last_part(&metadata.name).is_some_and(|(stored, stored_quoted)| {
            identifiers_match(stored, stored_quoted, name, quoted)
        }) && collation_schema_matches(&metadata.name, schema, schema_quoted)
    })
}

fn rename_created_collation_schemas(
    collations: &mut [CreatedCollationMetadata],
    from: &str,
    from_quoted: bool,
    to: &str,
    to_quoted: bool,
) {
    for metadata in collations {
        let renamed = |quoted: bool| {
            if quoted { Ident::with_quote('"', to) } else { Ident::new(to) }
        };
        match qualifier_of(&metadata.name) {
            Qualifier::Named(schema, schema_quoted) => {
                if identifiers_match(schema, schema_quoted, from, from_quoted) {
                    metadata.name.0[0] = ObjectNamePart::Identifier(renamed(to_quoted));
                }
            }
            Qualifier::Absent => {
                if identifiers_match("public", false, from, from_quoted) {
                    metadata.name.0.insert(0, ObjectNamePart::Identifier(renamed(to_quoted)));
                }
            }
            // Which schema the name will carry is decided when the statement
            // runs, so a rename of one schema cannot claim it.
            Qualifier::RunTime => {}
        }
    }
}

/// The schema a collation name resolves in, `public` when it names none.
///
/// A creation refuses a run-time qualifier before reaching here, and the
/// resolvers refuse one on their own, so only a readable qualifier or none
/// arrives.
fn collation_effective_schema(name: &ObjectName) -> (&str, bool) {
    qualifier_of(name).named().unwrap_or(("public", false))
}

fn collation_already_exists(
    name: &ObjectName,
    collations: &[CreatedCollationMetadata],
    catalog: &PostgresCatalog,
) -> bool {
    let (schema, schema_quoted) = collation_effective_schema(name);
    object_name_last_part(name).is_some_and(|lookup| {
        collation_resolution_for_schema(lookup, collations, catalog, schema, schema_quoted)
            .is_some()
    })
}

fn search_path_names_pg_catalog(search_path: &[(String, bool)]) -> bool {
    search_path
        .iter()
        .any(|(schema, quoted)| identifiers_match("pg_catalog", false, schema, *quoted))
}

fn collation_name_is_default_builtin(lookup: &ObjectName) -> bool {
    object_name_last_part(lookup)
        .is_some_and(|(name, quoted)| identifiers_match("default", false, name, quoted))
}

fn collation_source_is_pg_catalog_default(
    source: &ObjectName,
    collations: &[CreatedCollationMetadata],
    catalog: &PostgresCatalog,
    search_path: &[(String, bool)],
) -> bool {
    if !collation_name_is_default_builtin(source) {
        return false;
    }
    collation_resolution_for_name(source, collations, catalog, search_path)
        .is_some_and(|resolution| resolution.matches_catalog_default())
}

fn preserved_column_metadata_for_table(
    builder: &ParserDBBuilder,
    table: &CreateTable,
) -> Vec<PreservedColumnMetadata> {
    builder
        .columns()
        .iter()
        .filter(|(column, _, _)| TableAttribute::table(column) == table)
        .map(|(column, metadata, identity)| {
            PreservedColumnMetadata {
                column_name: column.column_name().to_string(),
                column_name_quoted: column.column_name_is_quoted(),
                collation: stored_column_collation_name(column.attribute()).cloned(),
                metadata: metadata.as_ref().clone(),
                identity: Some(*identity),
            }
        })
        .collect()
}

/// The identity the column a replacing declaration names already holds,
/// matched by name alone since a rename has already been applied to
/// `preserved`, or `None` for a column the replaced declaration did not have.
fn preserved_column_identity(
    column: &ColumnDef,
    preserved: &[PreservedColumnMetadata],
) -> Option<ColumnIdentity> {
    preserved
        .iter()
        .find(|metadata| {
            identifiers_match(
                &metadata.column_name,
                metadata.column_name_quoted,
                column.name.value.as_str(),
                column.name.quote_style.is_some(),
            )
        })
        .and_then(|metadata| metadata.identity)
}

fn preserved_column_metadata_for_column(
    column: &ColumnDef,
    preserved: &[PreservedColumnMetadata],
) -> Option<ColumnMetadata> {
    let collation = stored_column_collation_name(column).cloned();
    preserved
        .iter()
        .find(|metadata| {
            identifiers_match(
                &metadata.column_name,
                metadata.column_name_quoted,
                column.name.value.as_str(),
                column.name.quote_style.is_some(),
            ) && metadata.collation == collation
        })
        .map(|metadata| metadata.metadata.clone())
}

fn rename_preserved_column_metadata(
    preserved: &mut [PreservedColumnMetadata],
    from: &NamedColumn,
    to: &Ident,
) {
    for metadata in preserved {
        if identifiers_match(
            &metadata.column_name,
            metadata.column_name_quoted,
            &from.name,
            from.quoted,
        ) {
            metadata.column_name.clone_from(&to.value);
            metadata.column_name_quoted = to.quote_style.is_some();
        }
    }
}

fn column_metadata_from_created_collation(metadata: &CreatedCollationMetadata) -> ColumnMetadata {
    let Some(name) = object_name_last_part(&metadata.name) else {
        return ColumnMetadata::default()
            .with_postgres_deterministic(metadata.postgres_deterministic);
    };
    ColumnMetadata::default()
        .with_postgres_deterministic(metadata.postgres_deterministic)
        .with_postgres_collation(collation_effective_schema(&metadata.name), name)
}

fn column_metadata_from_catalog_collation(metadata: &PostgresCatalogCollation) -> ColumnMetadata {
    let base =
        ColumnMetadata::default().with_postgres_deterministic(Some(metadata.deterministic()));
    if identifiers_match("default", false, metadata.name(), metadata.name_is_quoted())
        && identifiers_match("pg_catalog", false, metadata.schema(), metadata.schema_is_quoted())
    {
        return base.with_postgres_default_collation();
    }
    base.with_postgres_collation(
        (metadata.schema(), metadata.schema_is_quoted()),
        (metadata.name(), metadata.name_is_quoted()),
    )
}

fn collation_resolution_for_schema<'a>(
    lookup: (&str, bool),
    collations: &'a [CreatedCollationMetadata],
    catalog: &'a PostgresCatalog,
    schema: &str,
    schema_quoted: bool,
) -> Option<CollationResolution<'a>> {
    created_collation_metadata_for_schema(lookup, collations, schema, schema_quoted)
        .map(CollationResolution::Created)
        .or_else(|| {
            catalog_collation_for_schema(lookup, catalog, schema, schema_quoted)
                .map(CollationResolution::Catalog)
        })
}

fn catalog_collation_for_schema<'a>(
    (name, quoted): (&str, bool),
    catalog: &'a PostgresCatalog,
    schema: &str,
    schema_quoted: bool,
) -> Option<&'a PostgresCatalogCollation> {
    catalog.collations().rev().find(|metadata| {
        let identity = metadata.identity();
        identity.schema_matches(schema, schema_quoted)
            && identifiers_match(identity.name(), identity.name_is_quoted(), name, quoted)
    })
}

/// Whether a catalog fact's name spells `lookup` within `schema`.
fn catalog_name_matches(
    name: &CatalogName,
    lookup: &ObjectName,
    schema: &str,
    schema_quoted: bool,
) -> bool {
    collation_names_match_parts(name.name(), name.name_is_quoted(), lookup)
        && name.schema_matches(schema, schema_quoted)
}

fn collation_resolution_for_name<'a>(
    name: &ObjectName,
    collations: &'a [CreatedCollationMetadata],
    catalog: &'a PostgresCatalog,
    search_path: &[(String, bool)],
) -> Option<CollationResolution<'a>> {
    let lookup = object_name_last_part(name)?;
    match qualifier_of(name) {
        Qualifier::Named(schema, schema_quoted) => {
            return collation_resolution_for_schema(
                lookup,
                collations,
                catalog,
                schema,
                schema_quoted,
            );
        }
        // A name built at run time resolves to nothing rather than being
        // walked along the search path as though it were unqualified.
        Qualifier::RunTime => return None,
        Qualifier::Absent => {}
    }

    bare_collation_resolution(lookup, collations, catalog, || {
        search_path.iter().map(|(schema, quoted)| (schema.as_str(), *quoted))
    })
}

/// The collation the bare name `lookup` reaches, in `pg_catalog` unless the
/// search path `search_path` walks names it, then along that path.
fn bare_collation_resolution<'a, 'path, I: Iterator<Item = (&'path str, bool)>>(
    lookup: (&str, bool),
    collations: &'a [CreatedCollationMetadata],
    catalog: &'a PostgresCatalog,
    search_path: impl Fn() -> I,
) -> Option<CollationResolution<'a>> {
    let names_pg_catalog = search_path()
        .any(|(schema, quoted)| identifiers_match("pg_catalog", false, schema, quoted));
    if !names_pg_catalog
        && let Some(resolution) =
            collation_resolution_for_schema(lookup, collations, catalog, "pg_catalog", false)
    {
        return Some(resolution);
    }
    search_path().find_map(|(schema, schema_quoted)| {
        collation_resolution_for_schema(lookup, collations, catalog, schema, schema_quoted)
    })
}
fn catalog_type_for_schema<'a>(
    lookup: &ObjectName,
    catalog: &'a PostgresCatalog,
    schema: &str,
    schema_quoted: bool,
) -> Option<&'a PostgresCatalogType> {
    catalog
        .collatable_types()
        .find(|metadata| catalog_name_matches(metadata.identity(), lookup, schema, schema_quoted))
}

fn catalog_type_for_name<'a>(
    name: &ObjectName,
    catalog: &'a PostgresCatalog,
    search_path: &[(String, bool)],
) -> Option<&'a PostgresCatalogType> {
    match qualifier_of(name) {
        Qualifier::Named(schema, schema_quoted) => {
            return catalog_type_for_schema(name, catalog, schema, schema_quoted);
        }
        Qualifier::RunTime => return None,
        Qualifier::Absent => {}
    }
    if !search_path_names_pg_catalog(search_path)
        && let Some(metadata) = catalog_type_for_schema(name, catalog, "pg_catalog", false)
    {
        return Some(metadata);
    }
    for (schema, schema_quoted) in search_path {
        if let Some(metadata) = catalog_type_for_schema(name, catalog, schema, *schema_quoted) {
            return Some(metadata);
        }
    }
    None
}

fn array_element_data_type(data_type: &DataType) -> Option<&DataType> {
    match data_type {
        DataType::Array(
            ArrayElemTypeDef::AngleBracket(element) | ArrayElemTypeDef::SquareBracket(element, _),
        ) => Some(element),
        _ => None,
    }
}

fn object_name_from_unquoted_ident(name: &str) -> ObjectName {
    ObjectName(vec![ObjectNamePart::Identifier(Ident::new(name))])
}

fn validate_postgres_column_collation_type(
    column: &ColumnDef,
    catalog: &PostgresCatalog,
    search_path: &[(String, bool)],
) -> Result<(), crate::errors::Error> {
    validate_postgres_collatable_type(&column.data_type, catalog, search_path).map_err(|error| {
        error.into_column_error(
            &SqlparserDialect::PostgreSql.stored_name(&column.name),
            &crate::utils::postgres_format_type::format_type(
                &crate::utils::postgres_types::PgType::of(&column.data_type),
            ),
        )
    })
}

enum CollatableTypeError {
    NonCollatable,
    MissingCatalogFact,
}

impl CollatableTypeError {
    fn into_column_error(self, column_name: &str, type_name: &str) -> crate::errors::Error {
        match self {
            Self::NonCollatable => {
                crate::errors::Error::NonCollatableColumnType {
                    column_name: column_name.into(),
                    type_name: type_name.into(),
                }
            }
            Self::MissingCatalogFact => {
                crate::errors::Error::ColumnTypeCollatabilityNotInCatalog {
                    column_name: column_name.into(),
                    type_name: type_name.into(),
                }
            }
        }
    }
}

fn validate_postgres_collatable_type(
    data_type: &DataType,
    catalog: &PostgresCatalog,
    search_path: &[(String, bool)],
) -> Result<(), CollatableTypeError> {
    if let Some(element) = array_element_data_type(data_type) {
        return validate_postgres_collatable_type(element, catalog, search_path);
    }
    if let DataType::Custom(name, _) = data_type {
        return catalog_type_for_name(name, catalog, search_path)
            .map(|_| ())
            .ok_or(CollatableTypeError::MissingCatalogFact);
    }
    if let Some(name) = sqlparser_expr_eval::builtin_type(data_type)
        .map(sql_values::postgres::BuiltinType::catalog_name)
    {
        let lookup = object_name_from_unquoted_ident(name);
        return catalog_type_for_schema(&lookup, catalog, "pg_catalog", false)
            .map(|_| ())
            .ok_or(CollatableTypeError::NonCollatable);
    }
    Err(CollatableTypeError::NonCollatable)
}

fn column_metadata_for_collation_name(
    name: &ObjectName,
    collations: &[CreatedCollationMetadata],
    catalog: &PostgresCatalog,
    search_path: &[(String, bool)],
) -> Option<ColumnMetadata> {
    collation_resolution_for_name(name, collations, catalog, search_path)
        .map(CollationResolution::into_column_metadata)
}

fn should_validate_missing_collations(dialect: SqlparserDialect) -> bool {
    matches!(dialect, SqlparserDialect::PostgreSql)
}

fn column_metadata_for_collations(
    builder: &ParserDBBuilder,
    column: &ColumnDef,
    collations: &[CreatedCollationMetadata],
    catalog: &PostgresCatalog,
    search_path: &[(String, bool)],
    preserved: &[PreservedColumnMetadata],
) -> Result<ColumnMetadata, crate::errors::Error> {
    if let Some(metadata) = preserved_column_metadata_for_column(column, preserved) {
        return Ok(metadata);
    }
    let validate_missing = should_validate_missing_collations(builder.dialect().variant());
    let Some(name) = column_collation_name(column, validate_missing)? else {
        return Ok(ColumnMetadata::default().with_postgres_default_collation());
    };
    let metadata = column_metadata_for_collation_name(name, collations, catalog, search_path)
        .map_or_else(
            || {
                if validate_missing {
                    if let Some(schema_name) = missing_schema::missing_schema_name(builder, name) {
                        return Err(crate::errors::Error::SchemaNotFound { schema_name });
                    }
                    Err(crate::errors::Error::CollationNotFound {
                        collation_name: SqlparserDialect::PostgreSql
                            .stored_object_name(name)
                            .into_boxed_str(),
                    })
                } else {
                    Ok(ColumnMetadata::default())
                }
            },
            Ok,
        )?;
    if validate_missing {
        validate_postgres_column_collation_type(column, catalog, search_path)?;
    }
    Ok(metadata)
}

/// Where in `node` a column added at `position` lands, the end when it names
/// no place or a column the node lacks.
fn column_insert_position(
    node: &CreateTable,
    position: Option<&MySQLColumnPosition>,
    case: IdentifierCase,
) -> usize {
    match position {
        Some(MySQLColumnPosition::First) => 0,
        Some(MySQLColumnPosition::After(after)) => {
            let after = NamedColumn::of(after, case);
            node.columns
                .iter()
                .position(|declared| after.matches(&declared.name))
                .map_or(node.columns.len(), |index| index + 1)
        }
        None => node.columns.len(),
    }
}

/// The refusal of a column a parent adds where the child already declares one
/// of its name, which PostgreSQL merges only when type and collation agree.
fn existing_child_column_conflict(
    builder: &ParserDBBuilder,
    parent: &StoredTable,
    child: &StoredTable,
    added: &NamedColumn,
    inherited_def: &ColumnDef,
    inherited_metadata: &ColumnMetadata,
) -> Option<crate::errors::Error> {
    let (child_column, child_metadata, _) = builder.columns().iter().find(|(column, _, _)| {
        child.matches(TableAttribute::table(column), builder.identifier_case())
            && added.matches(&column.attribute().name)
    })?;
    let own_type = &child_column.attribute().data_type;
    if inheritance::types_conflict(builder, &inherited_def.data_type, own_type) {
        return Some(crate::errors::Error::InheritedColumnTypeConflict {
            column_name: builder.dialect().stored_spelling(&added.name, added.quoted).into(),
            child_table: builder.dialect().stored_spelling(&child.name, child.name_quoted).into(),
            child_type: own_type.to_string().into(),
            parent_table: builder
                .dialect()
                .stored_spelling(&parent.name, parent.name_quoted)
                .into(),
            parent_type: inherited_def.data_type.to_string().into(),
            origin: crate::errors::InheritedColumnConflict::Addition,
        });
    }
    if child_metadata.postgres_collation_matches(inherited_metadata) != Some(false) {
        return None;
    }
    Some(crate::errors::Error::InheritedColumnCollationConflict {
        column_name: builder.dialect().stored_spelling(&added.name, added.quoted).into_boxed_str(),
        child_table: builder
            .dialect()
            .stored_spelling(&child.name, child.name_quoted)
            .into_boxed_str(),
        child_collation: stored_column_collation_name(child_column.attribute())
            .map_or_else(
                || "default".to_string(),
                |name| builder.dialect().stored_object_name(name),
            )
            .into_boxed_str(),
        parent_table: builder
            .dialect()
            .stored_spelling(&parent.name, parent.name_quoted)
            .into_boxed_str(),
        parent_collation: stored_column_collation_name(inherited_def)
            .map_or_else(
                || "default".to_string(),
                |name| builder.dialect().stored_object_name(name),
            )
            .into_boxed_str(),
        origin: crate::errors::InheritedColumnConflict::Addition,
    })
}

impl ParserDBBuilder {
    /// The calls in `node` and the functions each may run, as of this
    /// statement.
    fn calls_in<N: Walk + ?Sized>(&self, node: &N) -> ExpressionCalls<CreateFunction> {
        self.calls_carried(node, &mut CarriedCalls::default())
    }

    /// The calls in `node` and the functions each may run, a call `carried`
    /// holds a binding for keeping it and any other resolved as of this
    /// statement.
    fn calls_carried<N: Walk + ?Sized>(
        &self,
        node: &N,
        carried: &mut CarriedCalls,
    ) -> ExpressionCalls<CreateFunction> {
        let search_path: Vec<(&str, bool)> = self.search_path().collect();
        calls_in_expression::calls_in(
            node,
            &calls_in_expression::CallScope {
                functions: self.functions(),
                builtins: self.builtins(),
                search_path: &search_path,
                case: self.identifier_case(),
            },
            carried,
        )
    }

    /// The calls a body PostgreSQL binds at creation makes, as of this
    /// statement, and none for a body read again each time it runs.
    fn bound_body_calls(&self, function: &CreateFunction) -> ExpressionCalls<CreateFunction> {
        match &function.function_body {
            Some(CreateFunctionBody::Return(expression)) => self.calls_in(expression),
            Some(CreateFunctionBody::BeginAtomic(block)) => self.calls_in(&block.statements),
            _ => ExpressionCalls::default(),
        }
    }

    /// Re-points every object holding the function node `stale` at `fresh`,
    /// its new version.
    ///
    /// PostgreSQL keeps the same `pg_proc` entry across `CREATE OR REPLACE`
    /// and `ALTER FUNCTION`, and every dependent sees the new definition.
    fn repoint_function(&mut self, stale: &Arc<CreateFunction>, fresh: &Arc<CreateFunction>) {
        for (_, metadata) in self.policies_mut() {
            if metadata.using_calls().references_function(stale)
                || metadata.check_calls().references_function(stale)
            {
                Arc::make_mut(metadata).replace_function(stale, fresh);
            }
        }
        for (_, metadata) in self.check_constraints_mut() {
            if metadata.calls().references_function(stale) {
                Arc::make_mut(metadata).replace_function(stale, fresh);
            }
        }
        for (_, metadata) in self.functions_mut() {
            if metadata.body_calls().references_function(stale) {
                Arc::make_mut(metadata).replace_function(stale, fresh);
            }
        }
        for (_, metadata, _) in self.columns_mut() {
            if metadata.calls().references_function(stale) {
                Arc::make_mut(metadata).replace_function(stale, fresh);
            }
        }
        for (_, metadata) in self.indices_mut() {
            if metadata.calls().references_function(stale) {
                Arc::make_mut(metadata).replace_function(stale, fresh);
            }
        }
        for (_, metadata) in self.materialized_view_indices_mut() {
            if metadata.calls().references_function(stale) {
                Arc::make_mut(metadata).replace_function(stale, fresh);
            }
        }
        for (_, metadata) in self.unique_indices_mut() {
            if metadata.calls().references_function(stale) {
                Arc::make_mut(metadata).replace_function(stale, fresh);
            }
        }
        for (_, metadata, _) in self.views_mut().metadata_mut() {
            if metadata.calls().references_function(stale) {
                Arc::make_mut(metadata).replace_function(stale, fresh);
            }
        }
        for (_, metadata, _) in self.materialized_views_mut().metadata_mut() {
            if metadata.calls().references_function(stale) {
                Arc::make_mut(metadata).replace_function(stale, fresh);
            }
        }
        for (_, calls) in self.rules_mut() {
            if calls.references_function(stale) {
                Arc::make_mut(calls).replace_function(stale, fresh);
            }
        }
        for (_, metadata) in self.domains_mut() {
            if metadata.calls().references_function(stale) {
                Arc::make_mut(metadata).calls_mut().replace_function(stale, fresh);
            }
        }
        for (_, metadata) in self.user_defined_types_mut() {
            if metadata.calls().references_function(stale) {
                Arc::make_mut(metadata).calls_mut().replace_function(stale, fresh);
            }
        }
        for (_, metadata) in self.triggers_mut() {
            if metadata.calls().references_function(stale) {
                Arc::make_mut(metadata).calls_mut().replace_function(stale, fresh);
            }
        }
        for (_, metadata, _) in self.tables_mut().metadata_mut() {
            if metadata.partition_key_calls().references_function(stale) {
                Arc::make_mut(metadata).partition_key_calls_mut().replace_function(stale, fresh);
            }
        }
        for (_, metadata) in self.exclusion_indices_mut() {
            if metadata.calls().references_function(stale) {
                Arc::make_mut(metadata).replace_function(stale, fresh);
            }
        }
    }

    /// Drops the stored functions `dropping`, refusing while anything but
    /// them still calls one, as a drop without `CASCADE` does.
    ///
    /// # Errors
    ///
    /// Returns [`crate::errors::Error::FunctionReferenced`] for a function
    /// something else still calls, naming what calls it.
    fn drop_function_nodes(
        &mut self,
        dropping: &[Arc<CreateFunction>],
    ) -> Result<(), crate::errors::Error> {
        for function in dropping {
            if let Some(dependent) = self.function_dependent(function, dropping) {
                let metadata = self
                    .functions()
                    .iter()
                    .find(|(held, _)| Arc::ptr_eq(held, function))
                    .map(|(_, metadata)| metadata);
                let dropping_object =
                    metadata.and_then(|metadata| metadata.range_constructor()).map(|constructor| {
                        crate::errors::FunctionOwner::Type {
                            type_description: domains::format_type_for_builder(
                                self,
                                &crate::utils::postgres_types::PgType::of(
                                    &sqlparser::ast::DataType::Custom(
                                        constructor.range.clone(),
                                        Vec::new(),
                                    ),
                                ),
                            ),
                        }
                    });
                return Err(function_dependents::referenced(
                    self,
                    function,
                    false,
                    dropping_object,
                    dependent,
                ));
            }
        }
        self.functions_mut()
            .retain(|(function, _)| !dropping.iter().any(|dropped| Arc::ptr_eq(dropped, function)));
        Ok(())
    }

    /// The function a trigger written to run `called` runs, as of this
    /// statement, as [`zero_argument_function`] finds it among the declared
    /// and provided functions, or nothing when that routine is a procedure.
    fn trigger_function(&self, called: &ObjectName) -> Option<&CreateFunction> {
        let named = object_name_last_part(called).map(|(name, _)| name);
        let provided = named.into_iter().flat_map(|name| self.builtins().named(name));
        let candidates = self
            .functions()
            .iter()
            .map(|(function, _)| function)
            .chain(provided.map(|(function, _)| function))
            .map(Arc::as_ref);
        zero_argument_function(candidates, called, || self.search_path(), self.identifier_case())
            .filter(|chosen| {
                !self.functions().iter().any(|(function, metadata)| {
                    core::ptr::eq(function.as_ref(), *chosen)
                        && metadata.kind() == FunctionKind::Procedure
                })
            })
    }

    /// Whether a table in neither `doomed` nor `dropped_alongside` holds a
    /// foreign key to a table in `doomed`.
    fn is_referenced_from_outside(
        &self,
        doomed: &[StoredTable],
        dropped_alongside: &[StoredTable],
    ) -> bool {
        let case = self.identifier_case();
        let resolve = |name: &ObjectName| {
            resolve_table_object_name_in_iter(
                self.dialect().variant(),
                self.namespaces(),
                self.tables().map(|(table, _, _)| table.as_ref()),
                name,
                case,
            )
            .ok()
            .flatten()
        };
        let holds = |tables: &[StoredTable], table: &CreateTable| {
            tables.iter().any(|held| held.matches(table, case))
        };
        self.foreign_keys().iter().any(|(fk, _)| {
            resolve(&fk.attribute().foreign_table).is_some_and(|table| holds(doomed, table))
                && resolve(&fk.table().name)
                    .is_some_and(|host| !holds(doomed, host) && !holds(dropped_alongside, host))
        })
    }

    /// Removes a table and all its associated schema objects.
    ///
    /// This removes:
    /// - The table itself
    /// - All columns belonging to the table
    /// - All indices on the table
    /// - All unique indices on the table
    /// - All foreign keys from the table
    /// - All check constraints on the table
    /// - All triggers on the table
    /// - All rules on the table
    /// - All policies on the table
    /// - All grants on the table
    /// - All sequences its columns own
    fn remove_table_named(
        &mut self,
        table_name: &str,
        table_name_quoted: bool,
        schema_name: Option<&str>,
        schema_quoted: bool,
    ) {
        let case = self.identifier_case();
        let is_target = |table: &CreateTable| {
            table_matches_resolved_identity(
                table,
                table_name,
                table_name_quoted,
                schema_name,
                schema_quoted,
                case,
            )
        };

        let doomed: Vec<usize> = self
            .table_positions_named(table_name)
            .iter()
            .copied()
            .filter(|position| is_target(&self.table_at(*position).0))
            .collect();
        for position in doomed.into_iter().rev() {
            self.tables_mut().remove(position);
        }
        self.columns_mut()
            .remove_named(table_name, |(column, _, _)| is_target(TableAttribute::table(column)));
        self.indices_mut()
            .remove_named(table_name, |(index, _)| is_target(TableAttribute::table(index)));
        self.unique_indices_mut()
            .remove_named(table_name, |(index, _)| is_target(TableAttribute::table(index)));
        self.exclusion_indices_mut()
            .remove_named(table_name, |(index, _)| is_target(index.constraint().table()));
        self.foreign_keys_mut()
            .remove_named(table_name, |(key, _)| is_target(TableAttribute::table(key)));
        self.installed_foreign_keys_mut()
            .remove_named(table_name, |key| is_target(key.binding.key.table()));
        self.check_constraints_mut().remove_named(table_name, |(constraint, _)| {
            is_target(TableAttribute::table(constraint))
        });

        // Remove triggers on this table
        self.triggers_mut().remove_named(table_name, |(t, _)| {
            object_name_matches_resolved_identity(
                &t.table_name,
                table_name,
                table_name_quoted,
                schema_name,
                schema_quoted,
            )
        });

        // Remove policies on this table
        self.policies_mut().remove_named(table_name, |(p, _)| {
            object_name_matches_resolved_identity(
                &p.table_name,
                table_name,
                table_name_quoted,
                schema_name,
                schema_quoted,
            )
        });

        self.rules_mut().remove_named(table_name, |(rule, _)| {
            object_name_matches_resolved_identity(
                &rule.table_name,
                table_name,
                table_name_quoted,
                schema_name,
                schema_quoted,
            )
        });

        // Remove table and column grants for this table
        let grants_this_table = |objects: &Option<sqlparser::ast::GrantObjects>| {
            use sqlparser::ast::GrantObjects;
            matches!(objects, Some(GrantObjects::Tables(tables)) if tables.iter().any(|t| {
                object_name_matches_resolved_identity(
                    t,
                    table_name,
                    table_name_quoted,
                    schema_name,
                    schema_quoted,
                )
            }))
        };
        self.table_grants_mut().remove_named(table_name, |(g, _)| grants_this_table(&g.objects));
        self.column_grants_mut().remove_named(table_name, |(g, _)| grants_this_table(&g.objects));

        // A sequence owned by one of the table's columns goes with it.
        sequences::drop_orphaned_sequences(self);
    }

    /// Rewrites every stored reference to a renamed table that names it
    /// directly rather than wrapping its node.
    ///
    /// Mirrors [`Self::remove_table_named`]: the same stores carry the same
    /// references, and a rename rewrites where a drop discards. Objects that
    /// wrap the node instead of naming it are rebuilt from the replacement
    /// node, so they are not touched here.
    fn rewrite_table_references(&mut self, renamed: &StoredTable, target: &RenameTarget) {
        self.triggers_mut().edit_each(|entries| {
            for (trigger, _) in entries {
                if renamed.named_by(&trigger.table_name) {
                    target.rewrite(&mut Arc::make_mut(trigger).table_name);
                }
            }
        });

        self.rules_mut().edit_each(|entries| {
            for (rule, _) in entries {
                if renamed.named_by(&rule.table_name) {
                    target.rewrite(&mut Arc::make_mut(rule).table_name);
                }
            }
        });

        self.policies_mut().edit_each(|entries| {
            for (policy, _) in entries {
                if renamed.named_by(&policy.table_name) {
                    target.rewrite(&mut Arc::make_mut(policy).table_name);
                }
            }
        });

        self.table_grants_mut().edit_each(|entries| {
            for (grant, _) in entries {
                rewrite_grant_tables(Arc::make_mut(grant), renamed, target);
            }
        });

        self.column_grants_mut().edit_each(|entries| {
            for (grant, _) in entries {
                rewrite_grant_tables(Arc::make_mut(grant), renamed, target);
            }
        });
    }

    /// Respells the column references qualified by the name of `renamed` in
    /// the `CREATE INDEX` indexes on it and in its policies, the expressions
    /// outside its node that may name it.
    fn rewrite_own_qualifiers(&mut self, renamed: &StoredTable, qualifiers: &TableQualifiers<'_>) {
        let case = self.identifier_case();
        self.indices_mut().edit_each(|entries| {
            for (index, _) in entries {
                if renamed.matches(TableAttribute::table(index), case) {
                    Arc::make_mut(index).edit_attribute(|index| qualifiers.rewrite(index));
                }
            }
        });

        self.policies_mut().edit_each(|entries| {
            for (policy, metadata) in entries {
                if renamed.named_by(&policy.table_name) {
                    qualifiers.rewrite(Arc::make_mut(policy));
                    for (written, _) in Arc::make_mut(metadata).written_clauses_mut() {
                        if let Some(written) = written {
                            qualifiers.rewrite(written);
                        }
                    }
                }
            }
        });
    }

    /// Whether anything outside the table depends on one of its columns.
    ///
    /// The indexes and constraints that live on the table are dropped along
    /// with the column, so only a foreign key from another table, a policy that
    /// reads the column, a trigger that fires on updates to it or reads it in
    /// its `WHEN` condition, and a rule that reads it through `NEW` or `OLD`
    /// call for `CASCADE`.
    fn column_has_outside_dependents(
        &self,
        table: &StoredTable,
        declaring: &[StoredTable],
        column: &NamedColumn,
    ) -> bool {
        self.tables_referring_to_column(table, column).next().is_some()
            || self.policies().iter().any(|(policy, _)| {
                table.named_by(&policy.table_name)
                    && column.in_expressions(policy.as_ref(), table, declaring)
            })
            || self.triggers().iter().any(|(trigger, _)| {
                table.named_by(&trigger.table_name) && trigger_depends_on_column(trigger, column)
            })
            || self.rules().iter().any(|(rule, _)| {
                table.named_by(&rule.table_name) && rules::reads_row_column(rule, column)
            })
    }

    /// The other tables whose foreign key names `column` of `table` among its
    /// referenced columns, and so goes with the column. None under a dialect
    /// binding keys on use, where the key keeps naming the column.
    fn tables_referring_to_column<'builder>(
        &'builder self,
        table: &'builder StoredTable,
        column: &'builder NamedColumn,
    ) -> impl Iterator<Item = &'builder CreateTable> {
        let case = self.identifier_case();
        let keys_bind_on_use = self.dialect().variant().binds_foreign_keys_on_use();
        self.tables().map(|(host, _, _)| host.as_ref()).filter(move |host| {
            !keys_bind_on_use && !table.matches(host, case) && refers_to_column(host, table, column)
        })
    }

    /// Removes what a column carries with it inside its own table: the indexes
    /// that name it and its entry in the permissions granted on it.
    ///
    /// A grant is recorded in both grant stores, so both copies of the
    /// statement have to lose the column, the same way
    /// [`Self::remove_table_named`] sweeps both.
    fn take_column_dependents(
        &mut self,
        table: &StoredTable,
        declaring: &[StoredTable],
        column: &NamedColumn,
    ) {
        let case = self.identifier_case();
        let mut dropped = Vec::new();
        self.indices_mut().remove_named(&table.name, |(index, _)| {
            let depends = table.matches(TableAttribute::table(index), case)
                && (column.in_expressions(index.attribute(), table, declaring)
                    || column.in_idents(&index.attribute().include));
            if depends && let Some(name) = replica_identity::created_index_name(index.attribute()) {
                dropped.push(name.into_owned());
            }
            depends
        });
        for (_, metadata, _) in self.stored_table_metadata_mut(table) {
            for name in &dropped {
                replica_identity::forget(Arc::make_mut(metadata), name);
            }
        }

        self.table_grants_mut().retain_named_mut(&table.name, |(grant, _)| {
            !grant_names_table(grant, table) || drop_grant_column(Arc::make_mut(grant), column)
        });
        self.column_grants_mut().retain_named_mut(&table.name, |(grant, _)| {
            !grant_names_table(grant, table) || drop_grant_column(Arc::make_mut(grant), column)
        });
        revocations::drop_column(self, table, column);
    }

    /// Removes the objects outside the table that depend on one of its columns,
    /// and returns the tables whose node changed so the caller can rebuild
    /// them. Only reached once the statement said `CASCADE`.
    fn take_column_outside_dependents(
        &mut self,
        table: &StoredTable,
        declaring: &[StoredTable],
        column: &NamedColumn,
    ) -> Vec<StoredTable> {
        self.policies_mut().remove_named(&table.name, |(policy, _)| {
            table.named_by(&policy.table_name)
                && column.in_expressions(policy.as_ref(), table, declaring)
        });
        self.triggers_mut().remove_named(&table.name, |(trigger, _)| {
            table.named_by(&trigger.table_name) && trigger_depends_on_column(trigger, column)
        });
        self.rules_mut().remove_named(&table.name, |(rule, _)| {
            table.named_by(&rule.table_name) && rules::reads_row_column(rule, column)
        });

        self.tables_referring_to_column(table, column).map(StoredTable::of).collect()
    }

    /// Renames a column in the objects that name it from outside the table's
    /// own node: the indexes built by `CREATE INDEX`, the policies that
    /// read it, the triggers that fire on it, the rules that read it through
    /// `NEW` or `OLD`, and the permissions granted on it.
    fn rewrite_column_references(
        &mut self,
        table: &StoredTable,
        declaring: &[StoredTable],
        from: &NamedColumn,
        to: &Ident,
    ) {
        let case = self.identifier_case();
        self.indices_mut().edit_named(&table.name, |entries| {
            for (index, _) in entries {
                if table.matches(TableAttribute::table(index), case) {
                    Arc::make_mut(index).edit_attribute(|index| {
                        rename_column_in_expressions(index, table, declaring, from, to);
                        rename_column_idents(&mut index.include, from, to);
                    });
                }
            }
        });

        self.policies_mut().edit_named(&table.name, |entries| {
            for (policy, metadata) in entries {
                if table.named_by(&policy.table_name) {
                    rename_column_in_expressions(Arc::make_mut(policy), table, declaring, from, to);
                    for (written, _) in Arc::make_mut(metadata).written_clauses_mut() {
                        if let Some(written) = written {
                            rename_column_in_expressions(written, table, declaring, from, to);
                        }
                    }
                }
            }
        });

        self.triggers_mut().edit_named(&table.name, |entries| {
            for (trigger, _) in entries {
                if table.named_by(&trigger.table_name) {
                    triggers::rename_column(Arc::make_mut(trigger), from, to);
                }
            }
        });

        self.rules_mut().edit_named(&table.name, |entries| {
            for (rule, _) in entries {
                if table.named_by(&rule.table_name) {
                    rules::rename_row_column(Arc::make_mut(rule), from, to);
                }
            }
        });

        self.table_grants_mut().edit_named(&table.name, |entries| {
            for (grant, _) in entries {
                if grant_names_table(grant, table) {
                    rename_grant_columns(Arc::make_mut(grant), from, to);
                }
            }
        });
        self.column_grants_mut().edit_named(&table.name, |entries| {
            for (grant, _) in entries {
                if grant_names_table(grant, table) {
                    rename_grant_columns(Arc::make_mut(grant), from, to);
                }
            }
        });
        revocations::rename_column(self, table, from, to);
    }

    /// Detaches every model object derived from the stored node of a table,
    /// leaving the table entry itself in place.
    ///
    /// Derived objects wrap the node they were built from, so a statement that
    /// edits the node has to rebuild them. Columns and constraint-implied
    /// objects follow from the node and are recomputed, while `CREATE INDEX`
    /// indexes do not and are returned with their expressions and operator
    /// selections so the caller can re-attach them. The calls of the
    /// columns, checks, unique keys, exclusions and indexes are returned with
    /// the bindings they held, and their operator selections by the object
    /// owning each, each check answering to the name of `check_names` at its
    /// position and each exclusion to the one of `exclusion_names`, which the
    /// rebuilt objects keep.
    fn take_table_derived_objects(
        &mut self,
        table_name: &str,
        table_name_quoted: bool,
        schema_name: Option<&str>,
        schema_quoted: bool,
        (mut check_names, exclusion_names): (Vec<Option<String>>, Vec<Option<String>>),
    ) -> (Vec<DetachedIndex>, CarriedCalls) {
        let case = self.identifier_case();
        let belongs_to = |table: &CreateTable| {
            table_matches_resolved_identity(
                table,
                table_name,
                table_name_quoted,
                schema_name,
                schema_quoted,
                case,
            )
        };

        let columns = self
            .columns()
            .named(table_name)
            .filter(|(column, _, _)| belongs_to(TableAttribute::table(column)))
            .map(|(column, _, identity)| (column.attribute().name.clone(), *identity))
            .collect();
        let mut carried = CarriedCalls::default();
        carried.operators = operator_carry::CarriedOperators::recording(columns, case);
        let mut detached_indices = Vec::new();
        self.indices_mut().retain_named_mut(table_name, |(index, metadata)| {
            if belongs_to(TableAttribute::table(index)) {
                carried.record(index.attribute(), metadata.calls());
                let selections = Arc::make_mut(metadata).calls_mut().take_operator_nodes();
                detached_indices.push((
                    index.attribute().clone(),
                    metadata.expression().clone(),
                    selections,
                    metadata.key_identity(),
                    metadata.is_valid(),
                    Arc::make_mut(metadata).take_documentation(),
                ));
                return false;
            }
            true
        });

        self.columns_mut().retain_named_mut(table_name, |(column, metadata, identity)| {
            let detached = belongs_to(TableAttribute::table(column));
            if detached {
                carried.record(column.attribute(), metadata.calls());
                carried.operators.record_column(
                    *identity,
                    column.attribute(),
                    Arc::make_mut(metadata).calls_mut(),
                );
            }
            !detached
        });
        self.unique_indices_mut().retain_named_mut(table_name, |(index, metadata)| {
            let detached = belongs_to(TableAttribute::table(index));
            if detached {
                carried.record(index.attribute(), metadata.calls());
                carried.operators.record(
                    operator_carry::Owner::Table,
                    operator_carry::Kind::UniqueKey,
                    IndexLike::name(index.as_ref()).map(ToString::to_string),
                    index.attribute(),
                    Arc::make_mut(metadata).calls_mut(),
                );
            }
            !detached
        });
        self.take_table_exclusions(table_name, &belongs_to, &exclusion_names, &mut carried);
        self.foreign_keys_mut()
            .remove_named(table_name, |(fk, _)| belongs_to(TableAttribute::table(fk)));
        self.installed_foreign_keys_mut()
            .remove_named(table_name, |key| belongs_to(key.binding.key.table()));
        let mut position = 0;
        self.check_constraints_mut().retain_named_mut(table_name, |(check, metadata)| {
            let table = TableAttribute::table(check);
            let detached = belongs_to(table);
            if detached {
                carried.record(check.attribute().expr.as_ref(), metadata.calls());
                // A check written on a column belongs to the column.
                let column = table.columns.iter().find(|column| {
                    column.options.iter().any(|option| {
                        matches!(&option.option, ColumnOption::Check(inline)
                            if inline == check.attribute())
                    })
                });
                let owner = column
                    .and_then(|column| carried.operators.recorded_identity(&column.name))
                    .map_or(operator_carry::Owner::Table, operator_carry::Owner::Column);
                let declared = check.attribute();
                let name = check_names.get_mut(position).and_then(Option::take);
                position += 1;
                carried.operators.record(
                    owner,
                    operator_carry::Kind::Check,
                    name,
                    &*declared.expr,
                    Arc::make_mut(metadata).calls_mut(),
                );
            }
            !detached
        });

        (detached_indices, carried)
    }

    /// Removes the exclusion indexes of the tables named `table_name` that
    /// `belongs_to` selects,
    /// recording their calls and operator selections into `carried`, each
    /// under the name of `exclusion_names` at its position in its table.
    fn take_table_exclusions(
        &mut self,
        table_name: &str,
        belongs_to: &impl Fn(&CreateTable) -> bool,
        exclusion_names: &[Option<String>],
        carried: &mut CarriedCalls,
    ) {
        self.exclusion_indices_mut().retain_named_mut(table_name, |(index, metadata)| {
            let declared = index.constraint();
            let table = TableAttribute::table(declared);
            if !belongs_to(table) {
                return true;
            }
            carried.record(declared.attribute(), metadata.calls());
            let name = constraint_names::exclusions(table)
                .position(|held| core::ptr::eq(held, declared.attribute()))
                .and_then(|ordinal| exclusion_names.get(ordinal).cloned().flatten());
            carried.operators.record(
                operator_carry::Owner::Table,
                operator_carry::Kind::Exclusion,
                name,
                declared.attribute(),
                Arc::make_mut(metadata).calls_mut(),
            );
            false
        });
    }

    /// Returns whether a modeled blocking dependency names the role.
    fn is_role_referenced(&self, role_ident: &Ident) -> bool {
        let stored_name = stored_role_name(role_ident);
        let names_role = |grantee: &Grantee| {
            grantee_role_ident(grantee)
                .is_some_and(|grantee_ident| idents_match(grantee_ident, role_ident))
        };

        self.table_grants().iter().any(|(grant, _)| grant.grantees.iter().any(names_role))
            || self.column_grants().iter().any(|(grant, _)| grant.grantees.iter().any(names_role))
            || self.tables().any(|(_, metadata, _)| metadata.owner() == Some(stored_name.as_str()))
            || self.functions().iter().any(|(_, metadata)| {
                metadata.owner() == Some(stored_name.as_str())
                    || metadata.execute_privileges().grantees().any(names_role)
            })
            || views::view_owner_names(self).iter().any(|owner| owner == stored_name.as_str())
            || self
                .sequences()
                .iter()
                .any(|(sequence, _)| sequence.authorization_owner() == Some(stored_name.as_str()))
            || self
                .schemas()
                .iter()
                .any(|(schema, _)| schema.authorization() == Some(stored_name.as_str()))
            || self.policies().iter().any(|(policy, _)| {
                policy
                    .to
                    .iter()
                    .flatten()
                    .filter_map(policy_role_ident)
                    .any(|policy_ident| idents_match(policy_ident, role_ident))
            })
            || role_memberships::granted_by(self, role_ident)
    }

    /// Whether any relation, domain or function belongs to this schema.
    ///
    /// A view, a sequence, a domain or a function counts as much as a table:
    /// PostgreSQL refuses `DROP SCHEMA` without `CASCADE` while a schema holds
    /// any of them.
    fn is_schema_non_empty(&self, schema_name: &str, schema_quoted: bool) -> bool {
        // An object stored without a schema sits in `public`.
        let in_schema = |stored: Option<(&str, bool)>| {
            schema_qualifiers_match(
                self.namespaces(),
                stored,
                Some((schema_name, schema_quoted)),
                self.identifier_case(),
            )
        };
        self.tables().any(|(table, _, _)| {
            in_schema(table.table_schema().map(|schema| (schema, table.table_schema_is_quoted())))
        }) || self.views().iter().any(|(view, _, _)| {
            in_schema(view.view_schema().map(|schema| (schema, view.view_schema_is_quoted())))
        }) || self.materialized_views().iter().any(|(view, _, _)| {
            in_schema(view.view_schema().map(|schema| (schema, view.view_schema_is_quoted())))
        }) || self.sequences().iter().any(|(sequence, _)| {
            in_schema(
                sequence
                    .sequence_schema()
                    .map(|schema| (schema, sequence.sequence_schema_is_quoted())),
            )
        }) || extensions::schema_holds_extension(self, schema_name, schema_quoted)
            || domains::schema_holds_domain(self, schema_name, schema_quoted)
            || user_defined_types::schema_holds_type(self, schema_name, schema_quoted)
            || self
                .functions()
                .iter()
                .any(|(function, _)| in_schema(qualifier_of(&function.name).named()))
    }

    fn resolve_schema_ident(&self, ident: &Ident) -> Option<&Schema> {
        resolve_schema_ident_in_iter(
            self.schemas().iter().map(|(schema, _)| schema.as_ref()),
            ident,
        )
    }

    /// Whether `public`, the schema every database starts with, still exists.
    fn has_public_schema(&self) -> bool {
        declared_schema(self, "public", false).is_some()
    }

    /// Resolves a table or foreign table the input has created so far through
    /// the session's path, the first schema holding the name under any
    /// relation kind ending the walk, so every statement reaching for a bare
    /// name answers alike.
    fn resolve_table_object_name(
        &self,
        object_name: &ObjectName,
    ) -> Result<Option<&CreateTable>, LookupError> {
        let case = self.identifier_case();
        let (_, name) = object_name_identifiers(object_name)?;
        resolve_table_object_name_on_search_path_in_iter(
            self.dialect().variant(),
            self.namespaces(),
            self.tables_named(&name.value).map(|(table, _, _)| table.as_ref()),
            object_name,
            || self.search_path(),
            case,
            |key| self.relation_key_is_held(key, case),
        )
    }

    /// The metadata this builder stores for `table`, one of its nodes.
    fn stored_metadata(&self, table: &CreateTable) -> Option<&TableMetadata<CreateTable>> {
        self.tables_named(table.table_name())
            .find(|(stored, _, _)| core::ptr::eq(stored.as_ref(), table))
            .map(|(_, metadata, _)| metadata.as_ref())
    }

    /// The shared handle on `table`, one of this builder's nodes.
    fn shared_node(&self, table: &CreateTable) -> Option<&Arc<CreateTable>> {
        self.tables_named(table.table_name())
            .find(|(stored, _, _)| core::ptr::eq(stored.as_ref(), table))
            .map(|(stored, _, _)| stored)
    }

    /// Every stored table `table` matches, with its metadata open to change.
    fn stored_table_metadata_mut<'b>(
        &'b mut self,
        table: &'b StoredTable,
    ) -> impl Iterator<
        Item = (
            &'b Arc<CreateTable>,
            &'b mut Arc<TableMetadata<CreateTable>>,
            &'b RelationIdentity,
        ),
    > {
        let case = self.identifier_case();
        self.tables_mut()
            .named_metadata_mut(&table.name)
            .filter(move |(node, _, _)| table.matches(node, case))
    }

    /// The position of the first stored table `table` matches.
    fn stored_table_position(&self, table: &StoredTable) -> Option<usize> {
        let case = self.identifier_case();
        self.table_positions_named(&table.name)
            .iter()
            .copied()
            .find(|position| table.matches(&self.table_at(*position).0, case))
    }

    /// The kind of table `table`, a node this builder stores, is.
    fn stored_table_kind(&self, table: &CreateTable) -> ObjectKind {
        match self.stored_metadata(table) {
            Some(metadata) if SqlparserProfile::is_foreign_table(metadata) => {
                ObjectKind::ForeignTable
            }
            Some(metadata) if metadata.virtual_source().is_some() => ObjectKind::VirtualTable,
            _ => ObjectKind::Table,
        }
    }

    /// Whether `table`, a node this builder stores, is a foreign table.
    fn is_foreign_table(&self, table: &CreateTable) -> bool {
        self.stored_table_kind(table) == ObjectKind::ForeignTable
    }

    /// Refuses `table`, which `name` reached, when it is of one of the
    /// `refused` kinds the statement cannot act on.
    ///
    /// # Errors
    ///
    /// Returns [`Error::RelationKindMismatch`](crate::errors::Error::RelationKindMismatch)
    /// for a table of a refused kind.
    fn refuse_table_kinds(
        &self,
        table: &CreateTable,
        name: &ObjectName,
        refused: &[ObjectKind],
        context: crate::errors::RelationKindContext,
    ) -> Result<(), crate::errors::Error> {
        let actual_kind = self.stored_table_kind(table);
        if refused.contains(&actual_kind) {
            return Err(crate::errors::Error::RelationKindMismatch {
                object_name: self.dialect().stored_object_name_last(name),
                expected_kind: ObjectKind::Table,
                actual_kind,
                context,
            });
        }
        Ok(())
    }

    /// Resolves a plain view the input has created so far, walking the path
    /// the way [`Self::resolve_table_object_name`] does.
    fn resolve_view_object_name(
        &self,
        object_name: &ObjectName,
    ) -> Result<Option<&View>, LookupError> {
        let (schema_ident, name_ident) = object_name_identifiers(object_name)?;
        let case = self.identifier_case();
        resolve_view_on_search_path_in_iter(
            self.dialect().variant(),
            self.namespaces(),
            self.views().iter().map(|(view, _, _)| view.as_ref()),
            &target_name_of_idents(schema_ident, name_ident),
            || self.search_path(),
            case,
            |key| self.relation_key_is_held(key, case),
        )
    }

    /// Resolves a materialized view the input has created so far, walking the
    /// path the way [`Self::resolve_table_object_name`] does.
    fn resolve_materialized_view_object_name(
        &self,
        object_name: &ObjectName,
    ) -> Result<Option<&MaterializedView>, LookupError> {
        let (schema_ident, name_ident) = object_name_identifiers(object_name)?;
        let case = self.identifier_case();
        resolve_view_on_search_path_in_iter(
            self.dialect().variant(),
            self.namespaces(),
            self.materialized_views().iter().map(|(view, _, _)| view.as_ref()),
            &target_name_of_idents(schema_ident, name_ident),
            || self.search_path(),
            case,
            |key| self.relation_key_is_held(key, case),
        )
    }

    /// The kind holding the relation name a statement writes and the schema
    /// holding it, a bare name reaching the first schema on the session's
    /// relation path that holds it under any kind, an index included.
    fn relation_reached<'name>(
        &'name self,
        name: &'name ObjectName,
    ) -> Option<(ObjectKind, (&'name str, bool))> {
        let ident = object_name_last_identifier(name)?;
        let holder = |schema: (&'name str, bool)| {
            relation_name_holder(self, ident, Some(schema), None).map(|kind| (kind, schema))
        };
        match qualifier_of(name) {
            Qualifier::Named(schema, quoted) => holder((schema, quoted)),
            Qualifier::RunTime => None,
            Qualifier::Absent => {
                self.namespaces().relation_search_path(|| self.search_path()).find_map(holder)
            }
        }
    }

    /// Whether any table, view, materialized view or sequence is stored under
    /// `key`.
    fn relation_key_is_held(&self, key: &RelationKey, case: IdentifierCase) -> bool {
        self.tables_named(&key.name)
            .any(|(table, _, _)| table_matches_key(self.namespaces(), table.as_ref(), key, case))
            || self
                .views_named(&key.name)
                .any(|(view, _, _)| view_matches_key(self.namespaces(), view.as_ref(), key, case))
            || self
                .materialized_views_named(&key.name)
                .any(|(view, _, _)| view_matches_key(self.namespaces(), view.as_ref(), key, case))
            || self.sequences_named(&key.name).any(|(sequence, _)| {
                sequence_matches_key(self.namespaces(), sequence.as_ref(), key, case)
            })
    }

    /// Binds every relation a grant or revoke names to the one it reaches
    /// through the session's path, leaving a name reaching none as written.
    fn bind_access_targets(&self, objects: &mut Option<GrantObjects>) {
        let Some(GrantObjects::Tables(names) | GrantObjects::Sequences(names)) = objects else {
            return;
        };
        for name in names {
            if let Some(bound) = self.bound_relation(name) {
                self.bind_relation_reference(name, bound.qualifier);
            }
        }
    }

    /// Splits what a grant or revoke names into one object each, the way
    /// PostgreSQL writes one privilege list per object.
    ///
    /// A list of tables, sequences or schemas yields each name alone. `ALL
    /// TABLES IN SCHEMA` yields every table, view and materialized view each
    /// schema holds now, and `ALL SEQUENCES IN SCHEMA` every sequence, each
    /// under its stored name, so neither reaches a relation created later.
    /// Any other form is kept whole.
    fn per_object_targets(&self, objects: Option<GrantObjects>) -> Vec<Option<GrantObjects>> {
        fn view_name<V: ViewLike>(view: &V) -> (SchemaQualifier<'_>, &str, bool) {
            (
                view.view_schema().map(|schema| (schema, view.view_schema_is_quoted())),
                view.view_name(),
                view.view_name_is_quoted(),
            )
        }
        let case = self.identifier_case();
        let in_schemas = |schemas: &[ObjectName], qualifier: SchemaQualifier<'_>| {
            schemas.iter().filter_map(object_name_last_part).any(|schema| {
                schema_qualifiers_match(self.namespaces(), qualifier, Some(schema), case)
            })
        };
        let stored_name = |qualifier: SchemaQualifier<'_>, name: &str, quoted: bool| {
            ObjectName::from(
                qualifier
                    .map(|(schema, quoted)| stored_ident(schema, quoted))
                    .into_iter()
                    .chain([stored_ident(name, quoted)])
                    .collect::<Vec<_>>(),
            )
        };
        match objects {
            Some(GrantObjects::Tables(names)) => {
                names.into_iter().map(|name| Some(GrantObjects::Tables(vec![name]))).collect()
            }
            Some(GrantObjects::Sequences(names)) => {
                names.into_iter().map(|name| Some(GrantObjects::Sequences(vec![name]))).collect()
            }
            Some(GrantObjects::Schemas(names)) => {
                names.into_iter().map(|name| Some(GrantObjects::Schemas(vec![name]))).collect()
            }
            Some(GrantObjects::AllTablesInSchema { schemas }) => {
                let tables = self
                    .tables()
                    .map(|(table, _, _)| table.as_ref())
                    .filter(|table| in_schemas(&schemas, table_schema_qualifier(table)))
                    .map(|table| table.name.clone());
                let views = self
                    .views()
                    .iter()
                    .map(|(view, _, _)| view_name(view.as_ref()))
                    .chain(
                        self.materialized_views()
                            .iter()
                            .map(|(view, _, _)| view_name(view.as_ref())),
                    )
                    .filter(|(qualifier, _, _)| in_schemas(&schemas, *qualifier))
                    .map(|(qualifier, name, quoted)| stored_name(qualifier, name, quoted));
                tables.chain(views).map(|name| Some(GrantObjects::Tables(vec![name]))).collect()
            }
            Some(GrantObjects::AllSequencesInSchema { schemas }) => {
                self.sequences()
                    .iter()
                    .map(|(sequence, _)| sequence.as_ref())
                    .map(|sequence| {
                        (
                            sequence
                                .sequence_schema()
                                .map(|schema| (schema, sequence.sequence_schema_is_quoted())),
                            sequence,
                        )
                    })
                    .filter(|(qualifier, _)| in_schemas(&schemas, *qualifier))
                    .map(|(qualifier, sequence)| {
                        Some(GrantObjects::Sequences(vec![stored_name(
                            qualifier,
                            sequence.sequence_name(),
                            sequence.sequence_name_is_quoted(),
                        )]))
                    })
                    .collect()
            }
            other => vec![other],
        }
    }

    /// The kind fixing what `ALL PRIVILEGES` means on every object `objects`
    /// names, a plain relation list reaching a sequence included, or [`None`]
    /// outside PostgreSQL's semantics or when the names reach no single kind.
    fn privilege_kind(&self, objects: Option<&GrantObjects>) -> Option<PrivilegeKind> {
        if !matches!(
            self.dialect().variant(),
            SqlparserDialect::PostgreSql | SqlparserDialect::Generic
        ) {
            return None;
        }
        match objects? {
            GrantObjects::Tables(names) => {
                let mut kinds = names.iter().map(|name| {
                    match self.relation_reached(name)?.0 {
                        ObjectKind::Table
                        | ObjectKind::ForeignTable
                        | ObjectKind::View
                        | ObjectKind::MaterializedView => Some(PrivilegeKind::Relation),
                        ObjectKind::Sequence => Some(PrivilegeKind::Sequence),
                        _ => None,
                    }
                });
                let first = kinds.next()??;
                kinds.all(|kind| kind == Some(first)).then_some(first)
            }
            GrantObjects::AllTablesInSchema { .. } => Some(PrivilegeKind::Relation),
            GrantObjects::Sequences(_) | GrantObjects::AllSequencesInSchema { .. } => {
                Some(PrivilegeKind::Sequence)
            }
            GrantObjects::Schemas(_) => Some(PrivilegeKind::Schema),
            GrantObjects::Databases(_) => Some(PrivilegeKind::Database),
            _ => None,
        }
    }

    /// Binds a reference to the table it reaches through the session's path,
    /// leaving one that reaches none as written.
    fn bind_table_reference(&self, reference: &mut ObjectName) {
        if let Ok(Some(table)) = self.resolve_table_object_name(reference) {
            self.bind_relation_reference(reference, stored_qualifier(&table.name));
        }
    }

    /// Binds a reference to the relation it reached, stored under `qualifier`.
    fn bind_relation_reference(&self, reference: &mut ObjectName, qualifier: Option<Ident>) {
        let qualifier = self.binding_qualifier(reference, qualifier);
        bind_reference(reference, qualifier);
    }

    /// The qualifier a reference to a relation stored under `qualifier` binds
    /// to, naming the default schema only when the bare name would not reach
    /// it, as PostgreSQL qualifies a relation it deparses.
    fn binding_qualifier(&self, reference: &ObjectName, qualifier: Option<Ident>) -> Option<Ident> {
        if qualifier.is_some() {
            return qualifier;
        }
        let Some(ObjectNamePart::Identifier(name)) = reference.0.last() else {
            return None;
        };
        let namespaces = self.namespaces();
        let case = self.identifier_case();
        let mut key = RelationKey {
            schema: String::new(),
            name: case.compared_form(&name.value, name.quote_style.is_some()).into_owned(),
        };
        for (schema, quoted) in namespaces.relation_search_path(|| self.search_path()) {
            if namespaces.is_default((schema, quoted), case) {
                return None;
            }
            key.schema.clear();
            key.schema.push_str(&case.compared_form(schema, quoted));
            if self.relation_key_is_held(&key, case) {
                break;
            }
        }
        Some(Ident::new(namespaces.default_schema()))
    }

    /// Binds a foreign key declared on `host` to the table it reaches through
    /// the session's path. A dialect binding keys on use keeps the name and
    /// fixes only the schema it is looked up in.
    ///
    /// # Errors
    ///
    /// Returns the error [`bind_to_host_schema`] raises, and the one
    /// [`Self::unreachable_foreign_key_target`] names for a target the path
    /// does not reach.
    fn bind_foreign_key(
        &self,
        host: &StoredTable,
        foreign_key: &mut ForeignKeyConstraint,
    ) -> Result<(), crate::errors::Error> {
        if self.dialect().variant().binds_foreign_keys_on_use() {
            return bind_to_host_schema(&host.name, host.qualifier(), foreign_key);
        }
        let Some(table) = self.resolve_table_object_name(&foreign_key.foreign_table)? else {
            let host_node = ParserDB::stored_node(self, host)?;
            return Err(self.unreachable_foreign_key_target(&host_node.name, foreign_key));
        };
        let primary_key_valid = referenced_keys::primary_key_is_valid(self, table);
        ForeignKeyBinding::of(self, table, foreign_key, primary_key_valid).apply(foreign_key);
        Ok(())
    }

    /// The refusal for `foreign_key`, declared on the table `host`, whose
    /// target reaches no table.
    fn unreachable_foreign_key_target(
        &self,
        host: &ObjectName,
        foreign_key: &ForeignKeyConstraint,
    ) -> crate::errors::Error {
        if let Some(schema_name) =
            missing_schema::missing_schema_name(self, &foreign_key.foreign_table)
        {
            return crate::errors::Error::SchemaNotFound { schema_name };
        }
        // A view holding the name exists and cannot be referenced, which the
        // database reports apart from an absent relation.
        if let Some(actual_kind) = views::holds_view(self, &foreign_key.foreign_table) {
            return crate::errors::Error::RelationKindMismatch {
                object_name: self.dialect().stored_object_name_last(&foreign_key.foreign_table),
                expected_kind: ObjectKind::Table,
                actual_kind,
                context: crate::errors::RelationKindContext::ForeignKey,
            };
        }
        crate::errors::Error::ReferencedTableNotFoundForForeignKey {
            referenced_table: self.dialect().stored_object_name(&foreign_key.foreign_table),
            host_table: self.dialect().stored_object_name_last(host),
        }
    }

    /// Binds every foreign key `column` declares inline on `host`.
    ///
    /// # Errors
    ///
    /// Returns the error [`Self::bind_foreign_key`] raises.
    fn bind_column_foreign_keys(
        &self,
        host: &StoredTable,
        column: &mut ColumnDef,
    ) -> Result<(), crate::errors::Error> {
        for option in &mut column.options {
            if let ColumnOption::ForeignKey(foreign_key) = &mut option.option {
                self.bind_foreign_key(host, foreign_key)?;
            }
        }
        Ok(())
    }

    /// Binds the foreign key `constraint` is, on `host`.
    ///
    /// # Errors
    ///
    /// Returns the error [`Self::bind_foreign_key`] raises.
    fn bind_constraint_foreign_key(
        &self,
        host: &StoredTable,
        constraint: &mut TableConstraint,
    ) -> Result<(), crate::errors::Error> {
        match constraint {
            TableConstraint::ForeignKey(foreign_key) => self.bind_foreign_key(host, foreign_key),
            _ => Ok(()),
        }
    }

    /// The name PostgreSQL gives an index `create_index` leaves unnamed, or
    /// [`None`] when an index expression's name is not modeled.
    fn generated_index_name(
        &self,
        create_index: &CreateIndex,
    ) -> Result<Option<Ident>, crate::errors::Error> {
        if self.resolve_table_object_name(&create_index.table_name)?.is_none()
            && let Some(view) =
                self.resolve_materialized_view_object_name(&create_index.table_name)?
        {
            return Ok(generated_names::create_index_name_on_view(self, view, create_index));
        }
        let table = self.index_table(create_index)?;
        Ok(generated_names::create_index_name(self, table, create_index))
    }

    /// The table a `CREATE INDEX` that reaches no materialized view is on.
    ///
    /// # Errors
    ///
    /// Returns [`crate::errors::Error::RelationKindMismatch`] when the name
    /// reaches a relation PostgreSQL does not index, and
    /// [`crate::errors::Error::TableNotFoundForIndex`] when it reaches none.
    fn index_table(
        &self,
        create_index: &CreateIndex,
    ) -> Result<&Arc<CreateTable>, crate::errors::Error> {
        if let Some(table) = self
            .resolve_table_object_name(&create_index.table_name)?
            .and_then(|table| self.shared_node(table))
        {
            return Ok(table);
        }
        if let Some((actual_kind, _)) = self.relation_reached(&create_index.table_name) {
            return Err(crate::errors::Error::RelationKindMismatch {
                object_name: self.dialect().stored_object_name_last(&create_index.table_name),
                expected_kind: ObjectKind::Table,
                actual_kind,
                context: crate::errors::RelationKindContext::Index,
            });
        }
        if let Some(schema_name) =
            missing_schema::missing_schema_name(self, &create_index.table_name)
        {
            return Err(crate::errors::Error::SchemaNotFound { schema_name });
        }
        Err(crate::errors::Error::TableNotFoundForIndex {
            table_name: self.dialect().stored_object_name(&create_index.table_name),
            index_name: create_index.name.as_ref().map_or_else(
                || "<unnamed>".to_string(),
                |name| self.dialect().stored_object_name_last(name),
            ),
        })
    }

    /// Resolves a reference a stored node carries, which ingestion bound, so
    /// a bare one means the default schema and no path is walked.
    fn resolve_bound_table_name(
        &self,
        object_name: &ObjectName,
    ) -> Result<Option<&CreateTable>, LookupError> {
        resolve_table_object_name_in_iter(
            self.dialect().variant(),
            self.namespaces(),
            self.tables().map(|(table, _, _)| table.as_ref()),
            object_name,
            self.identifier_case(),
        )
    }

    /// Where the index a written name reaches through the shared relation
    /// pool is stored, refusing a name another kind holds there.
    fn index_position(&self, name: &ObjectName) -> Result<Option<IndexSlot>, crate::errors::Error> {
        let Some(written) = object_name_last_part(name) else {
            return Ok(None);
        };
        let case = self.identifier_case();
        match self.relation_reached(name) {
            None => Ok(None),
            Some((ObjectKind::Index, schema)) => {
                let on_table = self.indices().iter().position(|(index, _)| {
                    index.attribute().name.as_ref().and_then(object_name_last_part).is_some_and(
                        |(stored, quoted)| {
                            case.identifiers_match(stored, quoted, written.0, written.1)
                        },
                    ) && schema_qualifiers_match(
                        self.namespaces(),
                        table_schema_qualifier(TableAttribute::table(index.as_ref())),
                        Some(schema),
                        case,
                    )
                });
                Ok(on_table.map(IndexSlot::Table).or_else(|| {
                    self.materialized_view_indices()
                        .iter()
                        .position(|(index, _)| {
                            materialized_view_indexes::holds_name(
                                index,
                                written,
                                Some(schema),
                                self.namespaces(),
                                case,
                            )
                        })
                        .map(IndexSlot::MaterializedView)
                }))
            }
            Some((actual_kind, _)) => {
                Err(crate::errors::Error::RelationKindMismatch {
                    object_name: self.dialect().stored_object_name_last(name),
                    expected_kind: ObjectKind::Index,
                    actual_kind,
                    context: crate::errors::RelationKindContext::Statement,
                })
            }
        }
    }

    /// Removes the index stored at `slot`, an index on a table from the
    /// metadata of that table too, and a table's replica identity naming it
    /// is left naming none.
    fn remove_index_at(&mut self, slot: IndexSlot) {
        if let Some(removed) = self.detach_index_at(slot)
            && let Some(name) = replica_identity::created_index_name(removed.attribute())
        {
            let owner = StoredTable::of(TableAttribute::table(&removed));
            for (_, table_meta, _) in self.stored_table_metadata_mut(&owner) {
                replica_identity::forget(Arc::make_mut(table_meta), &name);
            }
        }
    }

    /// Removes the index stored at `slot` as [`Self::remove_index_at`] does
    /// but leaves the replica identity naming it, handing back an index on a
    /// table.
    fn detach_index_at(
        &mut self,
        slot: IndexSlot,
    ) -> Option<Arc<TableAttribute<CreateTable, CreateIndex>>> {
        match slot {
            IndexSlot::Table(position) => {
                let (removed, _) = self.indices_mut().remove(position);
                for (_, table_meta, _) in self.tables_mut().metadata_mut() {
                    Arc::make_mut(table_meta).retain_indices(|index| !Arc::ptr_eq(index, &removed));
                }
                Some(removed)
            }
            IndexSlot::MaterializedView(position) => {
                self.materialized_view_indices_mut().remove(position);
                None
            }
        }
    }

    /// Whether `reference`, which reaches no stored relation, may name one
    /// PostgreSQL creates itself, which the model does not list.
    fn may_name_system_relation(&self, reference: &ObjectName) -> bool {
        match qualifier_of(reference) {
            Qualifier::Named(schema, quoted) => missing_schema::is_system_schema((schema, quoted)),
            Qualifier::RunTime => false,
            Qualifier::Absent => {
                object_name_last_identifier(reference)
                    .is_some_and(|name| self.dialect().stored_name(name).starts_with("pg_"))
                    || self.search_path().any(missing_schema::is_system_schema)
            }
        }
    }

    /// The refusal of a stored query reading `reference`, which reaches no
    /// relation a query can read.
    fn unread_relation(&self, reference: &ObjectName) -> crate::errors::Error {
        match self.relation_reached(reference) {
            Some((
                actual_kind @ (ObjectKind::Index | ObjectKind::UniqueIndex | ObjectKind::Type),
                _,
            )) => {
                crate::errors::Error::RelationKindMismatch {
                    object_name: self.dialect().stored_object_name_last(reference),
                    expected_kind: ObjectKind::Table,
                    actual_kind,
                    context: crate::errors::RelationKindContext::Open,
                }
            }
            _ => {
                crate::errors::Error::RelationNotFoundForQuery {
                    relation_name: self.dialect().stored_object_name(reference),
                }
            }
        }
    }

    /// The table, view, materialized view or sequence a reference reaches
    /// through the session's path, the first schema holding the name under
    /// any kind ending the walk.
    fn bound_relation(&self, reference: &ObjectName) -> Option<BoundRelation> {
        let (schema_ident, name_ident) = object_name_identifiers(reference).ok()?;
        let target = target_name_of_idents(schema_ident, name_ident);
        let case = self.identifier_case();
        let claimed = |key: &RelationKey| self.relation_key_is_held(key, case);
        let path = || self.search_path();
        let name = target.name();
        if let Some(table) = resolve_target_on_search_path_in_iter(
            self.dialect().variant(),
            self.namespaces(),
            self.tables_named(name).map(|(table, _, _)| table.as_ref()),
            &target,
            path,
            case,
            claimed,
        )
        .ok()?
        {
            return Some(BoundRelation {
                qualifier: stored_qualifier(&table.name),
                temporary: table.is_temporary(),
            });
        }
        if let Some(view) = resolve_view_on_search_path_in_iter(
            self.dialect().variant(),
            self.namespaces(),
            self.views_named(name).map(|(view, _, _)| view.as_ref()),
            &target,
            path,
            case,
            claimed,
        )
        .ok()?
        {
            return Some(BoundRelation {
                qualifier: stored_view_qualifier(view),
                temporary: view.is_temporary(),
            });
        }
        if let Some(view) = resolve_view_on_search_path_in_iter(
            self.dialect().variant(),
            self.namespaces(),
            self.materialized_views_named(name).map(|(view, _, _)| view.as_ref()),
            &target,
            path,
            case,
            claimed,
        )
        .ok()?
        {
            return Some(BoundRelation {
                qualifier: stored_view_qualifier(view),
                temporary: view.is_temporary(),
            });
        }
        resolve_sequence_on_search_path_in_iter(
            self.dialect().variant(),
            self.namespaces(),
            self.sequences_named(name).map(|(sequence, _)| sequence.as_ref()),
            &target,
            path,
            case,
            claimed,
        )
        .ok()
        .flatten()
        .map(|sequence| {
            BoundRelation {
                qualifier: sequence.sequence_schema().map(|schema| {
                    if sequence.sequence_schema_is_quoted() {
                        Ident::with_quote('"', schema)
                    } else {
                        Ident::new(schema)
                    }
                }),
                temporary: sequence.is_temporary(),
            }
        })
    }
}

/// A type alias for the result of processing check constraints.
type CheckConstraintResult =
    (Vec<Arc<TableAttribute<CreateTable, ColumnDef>>>, ExpressionCalls<CreateFunction>);

fn object_name_last_identifier(object_name: &ObjectName) -> Option<&Ident> {
    match object_name.0.last() {
        Some(ObjectNamePart::Identifier(ident)) => Some(ident),
        _ => None,
    }
}

/// Returns an error when an object name carries no parts, or a part built
/// while the statement runs.
///
/// The parser never produces an empty `ObjectName`, so a caller reaching that
/// branch built the name by hand. A part some dialects spell as a call,
/// `IDENTIFIER('docs')`, names whatever the call returns when the statement
/// runs, so a schema cannot record the object under any spelling.
fn require_named(
    object_name: &ObjectName,
    kind: crate::errors::ObjectKind,
) -> Result<(), crate::errors::Error> {
    if object_name.0.is_empty() {
        return Err(crate::errors::Error::UnnamedObject { object_kind: kind });
    }
    require_local_object_name(object_name)?;
    Ok(())
}

/// Refuses a creation name this catalog cannot hold, and drops a leading part
/// that names this catalog.
///
/// A server lets a table, a function or a view carry the catalog outermost
/// when it is the one being written to, measured on PostgreSQL 18, and
/// refuses any other catalog as a cross-database reference. It refuses a
/// qualifier outright on an index or a schema name, which stay on
/// [`require_named`].
///
/// # Errors
///
/// Returns [`crate::errors::Error::UnnamedObject`] for a name with no parts,
/// and [`LookupError::InvalidObjectName`] for a part built at run time or a
/// leading part naming another catalog.
fn require_named_in_catalog(
    object_name: &mut ObjectName,
    kind: crate::errors::ObjectKind,
    catalog_name: &str,
) -> Result<(), crate::errors::Error> {
    if object_name.0.is_empty() {
        return Err(crate::errors::Error::UnnamedObject { object_kind: kind });
    }
    require_static_object_name(object_name)?;
    if object_name.0.len() <= 2 {
        return Ok(());
    }

    let names_this_catalog = object_name.0.len() == 3
        && matches!(
            &object_name.0[0],
            ObjectNamePart::Identifier(ident)
                if identifiers_match(
                    ident.value.as_str(),
                    ident.quote_style.is_some(),
                    catalog_name,
                    false,
                )
        );
    if !names_this_catalog {
        return Err(overqualified_object_name(object_name).into());
    }

    object_name.0.remove(0);
    Ok(())
}

/// Refuses every name a grant or a revoke carries that is built while the
/// statement runs, whichever form the statement takes.
///
/// The match is exhaustive on purpose: a form nobody reads today still
/// records a grant, and a grant recorded against a name nothing can read
/// covers nothing and says so nowhere.
///
/// Qualification is left alone here: a grant may name a table this catalog
/// does not hold, and the open world keeps that as an unresolved reference
/// rather than refusing the statement.
fn require_static_access_names(objects: Option<&GrantObjects>) -> Result<(), LookupError> {
    let Some(objects) = objects else {
        return Ok(());
    };
    let names: &[ObjectName] = match objects {
        GrantObjects::AllSequencesInSchema { schemas }
        | GrantObjects::AllTablesInSchema { schemas }
        | GrantObjects::AllViewsInSchema { schemas }
        | GrantObjects::AllMaterializedViewsInSchema { schemas }
        | GrantObjects::AllExternalTablesInSchema { schemas }
        | GrantObjects::AllFunctionsInSchema { schemas }
        | GrantObjects::AllProceduresInSchema { schemas }
        | GrantObjects::AllRoutinesInSchema { schemas }
        | GrantObjects::FutureTablesInSchema { schemas }
        | GrantObjects::FutureViewsInSchema { schemas }
        | GrantObjects::FutureExternalTablesInSchema { schemas }
        | GrantObjects::FutureMaterializedViewsInSchema { schemas }
        | GrantObjects::FutureSequencesInSchema { schemas } => schemas,
        GrantObjects::FutureSchemasInDatabase { databases }
        | GrantObjects::Databases(databases) => databases,
        GrantObjects::Schemas(names)
        | GrantObjects::Sequences(names)
        | GrantObjects::Tables(names)
        | GrantObjects::Views(names)
        | GrantObjects::Warehouses(names)
        | GrantObjects::Integrations(names)
        | GrantObjects::ResourceMonitors(names)
        | GrantObjects::Users(names)
        | GrantObjects::ComputePools(names)
        | GrantObjects::Connections(names)
        | GrantObjects::FailoverGroup(names)
        | GrantObjects::ReplicationGroup(names)
        | GrantObjects::ExternalVolumes(names) => names,
        GrantObjects::Procedures(signatures)
        | GrantObjects::Functions(signatures)
        | GrantObjects::Routines(signatures) => {
            for signature in signatures {
                require_static_object_name(&signature.name)?;
            }
            return Ok(());
        }
    };
    for name in names {
        require_static_object_name(name)?;
    }
    Ok(())
}

fn resolve_schema_ident_in_iter<'a>(
    mut schemas: impl Iterator<Item = &'a Schema>,
    ident: &Ident,
) -> Option<&'a Schema> {
    schemas.find(|schema| {
        identifiers_match(
            schema.name(),
            schema.is_quoted(),
            ident.value.as_str(),
            ident.quote_style.is_some(),
        )
    })
}

fn table_matches_resolved_identity(
    table: &CreateTable,
    table_name: &str,
    table_name_quoted: bool,
    schema_name: Option<&str>,
    schema_quoted: bool,
    case: IdentifierCase,
) -> bool {
    if !case.identifiers_match(
        table.table_name(),
        table.table_name_is_quoted(),
        table_name,
        table_name_quoted,
    ) {
        return false;
    }

    match (table.table_schema(), schema_name) {
        (None, None) => true,
        (Some(table_schema), Some(schema_name)) => {
            case.identifiers_match(
                table_schema,
                table.table_schema_is_quoted(),
                schema_name,
                schema_quoted,
            )
        }
        _ => false,
    }
}

fn object_name_matches_resolved_identity(
    object_name: &ObjectName,
    table_name: &str,
    table_name_quoted: bool,
    schema_name: Option<&str>,
    schema_quoted: bool,
) -> bool {
    let Ok((schema_ident, table_ident)) = object_name_identifiers(object_name) else {
        return false;
    };

    if !identifiers_match(
        table_ident.value.as_str(),
        table_ident.quote_style.is_some(),
        table_name,
        table_name_quoted,
    ) {
        return false;
    }

    match (schema_ident, schema_name) {
        (None, None) => true,
        (Some(schema_ident), Some(schema_name)) => {
            identifiers_match(
                schema_ident.value.as_str(),
                schema_ident.quote_style.is_some(),
                schema_name,
                schema_quoted,
            )
        }
        _ => false,
    }
}

/// The four values every table lookup in this module keys on, owned so that it
/// survives the mutations a rename performs on the stores it walks.
#[derive(Clone, PartialEq, Eq)]
struct StoredTable {
    name: String,
    name_quoted: bool,
    schema: Option<String>,
    schema_quoted: bool,
}

impl StoredTable {
    fn of(table: &CreateTable) -> Self {
        Self {
            name: table.table_name().to_string(),
            name_quoted: table.table_name_is_quoted(),
            schema: table.table_schema().map(str::to_string),
            schema_quoted: table.table_schema_is_quoted(),
        }
    }

    fn of_view<V: ViewLike>(view: &V) -> Self {
        Self {
            name: view.view_name().to_string(),
            name_quoted: view.view_name_is_quoted(),
            schema: view.view_schema().map(str::to_string),
            schema_quoted: view.view_schema_is_quoted(),
        }
    }

    fn matches(&self, table: &CreateTable, case: IdentifierCase) -> bool {
        table_matches_resolved_identity(
            table,
            &self.name,
            self.name_quoted,
            self.schema.as_deref(),
            self.schema_quoted,
            case,
        )
    }

    fn named_by(&self, object_name: &ObjectName) -> bool {
        object_name_matches_resolved_identity(
            object_name,
            &self.name,
            self.name_quoted,
            self.schema.as_deref(),
            self.schema_quoted,
        )
    }

    /// Whether an identifier used to qualify a column reference denotes this
    /// table.
    fn qualifies(&self, ident: &Ident) -> bool {
        identifiers_match(
            &self.name,
            self.name_quoted,
            ident.value.as_str(),
            ident.quote_style.is_some(),
        )
    }

    /// The qualifier the table is stored under, if any.
    fn qualifier(&self) -> Option<Ident> {
        self.schema.as_deref().map(|schema| {
            if self.schema_quoted { Ident::with_quote('"', schema) } else { Ident::new(schema) }
        })
    }
}

/// The name a rename moves a table to, and whether the schema moved with it.
///
/// A rename within a schema leaves every existing spelling of the reference
/// resolving, so only the table identifier is replaced and the caller's
/// qualification survives. A rename across schemas leaves no part of the old
/// spelling resolving, so the reference is replaced whole.
struct RenameTarget {
    name: ObjectName,
    schema_changed: bool,
}

/// The two clauses an `ALTER TABLE` header carries into every operation it
/// lists: whether an absent table is excused, and whether the tables taking
/// their shape from this one are to be left alone.
#[derive(Clone, Copy)]
struct AlterTableScope {
    if_exists: bool,
    only: bool,
}

impl RenameTarget {
    /// `ALTER TABLE ... RENAME TO` spells the new name without a schema and
    /// cannot move a table between schemas, so a bare new name inherits the
    /// qualification the table already carried. `RENAME TABLE a TO b` may
    /// spell both sides, and a qualified new name is taken as written.
    fn new(new_name: ObjectName, current_name: &ObjectName) -> Result<Self, LookupError> {
        let (new_schema, new_table) = object_name_identifiers(&new_name)?;

        let Some(new_schema) = new_schema else {
            let new_table = ObjectNamePart::Identifier(new_table.clone());
            let mut parts = current_name.0.clone();
            match parts.last_mut() {
                Some(last) => *last = new_table,
                None => parts.push(new_table),
            }
            return Ok(Self { name: ObjectName(parts), schema_changed: false });
        };

        let (current_schema, _) = object_name_identifiers(current_name)?;
        let schema_changed = !current_schema.is_some_and(|current_schema| {
            identifiers_match(
                current_schema.value.as_str(),
                current_schema.quote_style.is_some(),
                new_schema.value.as_str(),
                new_schema.quote_style.is_some(),
            )
        });

        Ok(Self { name: new_name, schema_changed })
    }

    fn rewrite(&self, reference: &mut ObjectName) {
        if self.schema_changed {
            *reference = self.name.clone();
            return;
        }
        if let Some(new_table) = self.name.0.last()
            && let Some(last) = reference.0.last_mut()
        {
            *last = new_table.clone();
        }
    }
}

/// Rewrites every foreign key in `node` that targets `renamed`.
///
/// A foreign key reaches a table either through the constraint list or inline
/// on a column, and the node is the source of truth for both, so both
/// spellings are rewritten here rather than in the objects derived from them.
fn rewrite_foreign_key_targets(
    node: &mut CreateTable,
    renamed: &StoredTable,
    target: &RenameTarget,
) -> bool {
    let mut rewritten = false;

    for constraint in &mut node.constraints {
        if let TableConstraint::ForeignKey(foreign_key) = constraint
            && renamed.named_by(&foreign_key.foreign_table)
        {
            target.rewrite(&mut foreign_key.foreign_table);
            rewritten = true;
        }
    }

    for column in &mut node.columns {
        for option in &mut column.options {
            if let ColumnOption::ForeignKey(foreign_key) = &mut option.option
                && renamed.named_by(&foreign_key.foreign_table)
            {
                target.rewrite(&mut foreign_key.foreign_table);
                rewritten = true;
            }
        }
    }

    rewritten
}

/// Rewrites the table names a grant lists when they name the renamed table.
fn rewrite_grant_tables(grant: &mut Grant, renamed: &StoredTable, target: &RenameTarget) {
    if let Some(GrantObjects::Tables(tables)) = &mut grant.objects {
        for table in tables {
            if renamed.named_by(table) {
                target.rewrite(table);
            }
        }
    }
}

/// Whether a grant lists a table among its targets.
fn grant_names_table(grant: &Grant, table: &StoredTable) -> bool {
    matches!(&grant.objects, Some(GrantObjects::Tables(tables))
        if tables.iter().any(|named| table.named_by(named)))
}

/// Restates a column's type and options, which is what MySQL's `CHANGE COLUMN`
/// and `MODIFY COLUMN` do: the clause carries the whole declaration, so what it
/// leaves out is dropped rather than kept.
fn redeclare_column(declared: &mut ColumnDef, data_type: DataType, options: Vec<ColumnOption>) {
    declared.data_type = data_type;
    declared.options =
        options.into_iter().map(|option| ColumnOptionDef { name: None, option }).collect();
}

/// Whether any foreign key on `node` targets `renamed`.
fn table_references(node: &CreateTable, renamed: &StoredTable) -> bool {
    let in_constraints = node.constraints.iter().any(|constraint| {
        matches!(constraint, TableConstraint::ForeignKey(foreign_key)
            if renamed.named_by(&foreign_key.foreign_table))
    });

    in_constraints
        || node.columns.iter().any(|column| {
            column.options.iter().any(|option| {
                matches!(&option.option, ColumnOption::ForeignKey(foreign_key)
                    if renamed.named_by(&foreign_key.foreign_table))
            })
        })
}

/// Every foreign key a table declares, in either spelling.
fn foreign_keys_of(node: &CreateTable) -> impl Iterator<Item = &ForeignKeyConstraint> {
    node.constraints
        .iter()
        .filter_map(|constraint| {
            match constraint {
                TableConstraint::ForeignKey(foreign_key) => Some(foreign_key),
                _ => None,
            }
        })
        .chain(node.columns.iter().flat_map(|column| {
            column.options.iter().filter_map(|option| {
                match &option.option {
                    ColumnOption::ForeignKey(foreign_key) => Some(foreign_key),
                    _ => None,
                }
            })
        }))
}

/// A column identifier as a statement spells it, for matching against the
/// identifiers and expressions the model stores.
struct NamedColumn {
    name: String,
    quoted: bool,
    /// Comparison the parse states, which every engine answers its own way for
    /// a column: only PostgreSQL keeps a quoted spelling apart.
    case: IdentifierCase,
}

impl NamedColumn {
    fn of(ident: &Ident, case: IdentifierCase) -> Self {
        Self { name: ident.value.clone(), quoted: ident.quote_style.is_some(), case }
    }

    fn matches(&self, ident: &Ident) -> bool {
        self.case.identifiers_match(
            &self.name,
            self.quoted,
            ident.value.as_str(),
            ident.quote_style.is_some(),
        )
    }

    fn declared_by(&self, node: &CreateTable) -> bool {
        node.columns.iter().any(|column| self.matches(&column.name))
    }

    /// The identifier the column is spelled with.
    fn ident(&self) -> Ident {
        stored_ident(&self.name, self.quoted)
    }

    fn in_idents(&self, idents: &[Ident]) -> bool {
        idents.iter().any(|ident| self.matches(ident))
    }

    /// Whether any expression the node carries names this column of `table`.
    fn in_expressions<N: Walk>(
        &self,
        node: &N,
        table: &StoredTable,
        declaring: &[StoredTable],
    ) -> bool {
        let mut mentioned = ColumnMentioned { scope: ColumnScope::new(self, table, declaring) };
        walk(node, &mut mentioned).is_break()
    }
}

/// Decides, while walking a condition, whether a column mention belongs to the
/// table being altered.
///
/// A mention carrying a table prefix belongs to that table. A mention without
/// one belongs to a nested query when that query reads a table declaring the
/// same name, and otherwise can only be the altered table's.
struct ColumnScope<'a> {
    column: &'a NamedColumn,
    table: &'a StoredTable,
    /// The other tables of the input that declare a column of this name.
    declaring: &'a [StoredTable],
    /// One entry per nested query currently open, set when that query reads a
    /// table declaring the name.
    nested: Vec<bool>,
}

impl<'a> ColumnScope<'a> {
    fn new(column: &'a NamedColumn, table: &'a StoredTable, declaring: &'a [StoredTable]) -> Self {
        Self { column, table, declaring, nested: Vec::new() }
    }

    fn enter(&mut self, query: &Query) {
        let reads_declaring = !self.declaring.is_empty()
            && walk_relations(query, |relation| {
                if self.declaring.iter().any(|declared| declared.named_by(relation)) {
                    ControlFlow::Break(())
                } else {
                    ControlFlow::Continue(())
                }
            })
            .is_break();
        self.nested.push(reads_declaring);
    }

    fn leave(&mut self) {
        self.nested.pop();
    }

    /// Whether the expression names the altered table's column.
    fn names(&self, expr: &Expr) -> bool {
        match expr {
            // A bare mention belongs to an enclosing nested query when one of
            // them reads a table declaring the name.
            Expr::Identifier(ident) => {
                self.column.matches(ident) && !self.nested.iter().any(|reads| *reads)
            }
            // A prefix that is an alias rather than the table name denotes
            // nothing here, which errs towards leaving a mention alone.
            Expr::CompoundIdentifier(parts) => {
                match parts.as_slice() {
                    [.., qualifier, column] => {
                        self.column.matches(column) && self.table.qualifies(qualifier)
                    }
                    _ => false,
                }
            }
            _ => false,
        }
    }
}

/// Breaks on the first expression naming the column.
struct ColumnMentioned<'a> {
    scope: ColumnScope<'a>,
}

impl Visitor for ColumnMentioned<'_> {
    type Break = ();

    fn pre_visit_query(&mut self, query: &Query) -> ControlFlow<()> {
        self.scope.enter(query);
        ControlFlow::Continue(())
    }

    fn post_visit_query(&mut self, _query: &Query) -> ControlFlow<()> {
        self.scope.leave();
        ControlFlow::Continue(())
    }

    fn pre_visit_expr(&mut self, expr: &Expr) -> ControlFlow<()> {
        if self.scope.names(expr) { ControlFlow::Break(()) } else { ControlFlow::Continue(()) }
    }
}

/// Rewrites every expression naming the column.
struct ColumnRenamer<'a> {
    scope: ColumnScope<'a>,
    to: &'a Ident,
}

impl VisitorMut for ColumnRenamer<'_> {
    type Break = ();

    fn pre_visit_query(&mut self, query: &mut Query) -> ControlFlow<()> {
        self.scope.enter(query);
        ControlFlow::Continue(())
    }

    fn post_visit_query(&mut self, _query: &mut Query) -> ControlFlow<()> {
        self.scope.leave();
        ControlFlow::Continue(())
    }

    fn pre_visit_expr(&mut self, expr: &mut Expr) -> ControlFlow<()> {
        if self.scope.names(expr) {
            match expr {
                Expr::Identifier(ident) => *ident = self.to.clone(),
                Expr::CompoundIdentifier(parts) => {
                    if let Some(last) = parts.last_mut() {
                        *last = self.to.clone();
                    }
                }
                _ => {}
            }
        }
        ControlFlow::Continue(())
    }
}

/// Renames every mention of a column in the expressions a node carries.
///
/// The identifier lists a node also carries, a foreign key's column list among
/// them, are not expressions and are rewritten by the caller.
fn rename_column_in_expressions<N: WalkMut>(
    node: &mut N,
    table: &StoredTable,
    declaring: &[StoredTable],
    from: &NamedColumn,
    to: &Ident,
) {
    let mut renamer = ColumnRenamer { scope: ColumnScope::new(from, table, declaring), to };
    let _: ControlFlow<()> = walk_mut(node, &mut renamer);
}

/// The tables other than `altered` that declare a column of this name.
///
/// A bare mention inside a nested query reading one of them belongs to it
/// rather than to the altered table.
fn tables_declaring_column(
    builder: &ParserDBBuilder,
    altered: &StoredTable,
    column: &NamedColumn,
) -> Vec<StoredTable> {
    let case = builder.identifier_case();
    builder
        .tables()
        .map(|(table, _, _)| table.as_ref())
        .filter(|table| !altered.matches(table, case) && column.declared_by(table))
        .map(StoredTable::of)
        .collect()
}

/// The rename of column `from` of a table, as the stored view definitions
/// reading the table name it, or `None` when the table declares no such
/// column.
fn column_rename(
    namespaces: Namespaces,
    dialect: SqlparserDialect,
    node: &CreateTable,
    from: &NamedColumn,
    to: &Ident,
    case: IdentifierCase,
) -> Option<view_rewrites::Rename> {
    let ordinal = node.columns.iter().position(|column| from.matches(&column.name))?;
    Some(view_rewrites::Rename::Column {
        key: stored_table_key(namespaces, node, case),
        relation_name: dialect.stored_object_name_last(&node.name),
        ordinal,
        to: to.clone(),
        columns: node.columns.iter().map(|column| column.name.clone()).collect(),
    })
}

fn rename_column_idents(idents: &mut [Ident], from: &NamedColumn, to: &Ident) {
    for ident in idents {
        if from.matches(ident) {
            *ident = to.clone();
        }
    }
}

/// Renames a column everywhere the table's own node names it.
///
/// A foreign key's local column list names this table's columns and always
/// follows. Its referred column list names the target table's columns, so it
/// follows only when the target is this same table.
fn rename_column_in_node(
    node: &mut CreateTable,
    table: &StoredTable,
    declaring: &[StoredTable],
    from: &NamedColumn,
    to: &Ident,
) {
    for column in &mut node.columns {
        if from.matches(&column.name) {
            column.name = to.clone();
        }
    }

    rename_column_in_expressions(node, table, declaring, from, to);

    for foreign_key in foreign_keys_of_mut(node) {
        rename_column_idents(&mut foreign_key.columns, from, to);
        if table.named_by(&foreign_key.foreign_table) {
            rename_column_idents(&mut foreign_key.referred_columns, from, to);
        }
    }

    for constraint in &mut node.constraints {
        rename_column_idents(include_of_mut(constraint), from, to);
        if let TableConstraint::NotNull(not_null) = constraint
            && from.matches(&not_null.column)
        {
            not_null.column = to.clone();
        }
    }
}

/// The `INCLUDE` list of a constraint backed by an index, plain identifiers
/// that the expression walk does not reach.
fn include_of(constraint: &TableConstraint) -> &[Ident] {
    match constraint {
        TableConstraint::Unique(unique) => &unique.include,
        TableConstraint::PrimaryKey(primary_key) => &primary_key.include,
        TableConstraint::Exclude(exclude) => &exclude.include,
        _ => &[],
    }
}

/// [`include_of`], for mutation.
fn include_of_mut(constraint: &mut TableConstraint) -> &mut [Ident] {
    match constraint {
        TableConstraint::Unique(unique) => &mut unique.include,
        TableConstraint::PrimaryKey(primary_key) => &mut primary_key.include,
        TableConstraint::Exclude(exclude) => &mut exclude.include,
        _ => &mut [],
    }
}

/// Renames the columns a node's foreign keys name in `target`.
fn rename_referred_columns(
    node: &mut CreateTable,
    target: &StoredTable,
    from: &NamedColumn,
    to: &Ident,
) {
    for foreign_key in foreign_keys_of_mut(node) {
        if target.named_by(&foreign_key.foreign_table) {
            rename_column_idents(&mut foreign_key.referred_columns, from, to);
        }
    }
}

/// Every foreign key a table declares, in either spelling, for mutation.
fn foreign_keys_of_mut(node: &mut CreateTable) -> impl Iterator<Item = &mut ForeignKeyConstraint> {
    node.constraints
        .iter_mut()
        .filter_map(|constraint| {
            match constraint {
                TableConstraint::ForeignKey(foreign_key) => Some(foreign_key),
                _ => None,
            }
        })
        .chain(node.columns.iter_mut().flat_map(|column| {
            column.options.iter_mut().filter_map(|option| {
                match &mut option.option {
                    ColumnOption::ForeignKey(foreign_key) => Some(foreign_key),
                    _ => None,
                }
            })
        }))
}

/// Whether a constraint involves a column of the table it is attached to.
fn constraint_involves_column(
    constraint: &TableConstraint,
    table: &StoredTable,
    declaring: &[StoredTable],
    column: &NamedColumn,
    dialect: SqlparserDialect,
) -> bool {
    match constraint {
        TableConstraint::ForeignKey(foreign_key) => {
            foreign_key_goes_with_column(foreign_key, table, column, dialect)
        }
        TableConstraint::NotNull(not_null) => column.matches(&not_null.column),
        other => {
            column.in_idents(include_of(other)) || column.in_expressions(other, table, declaring)
        }
    }
}

/// Whether a foreign key on `table` goes when `column` of it is dropped,
/// which it does when it names the column on either side.
///
/// SQLite drops no key with a column. One naming it among its own columns
/// makes the rebuilt table refuse, as SQLite refuses the drop, and one naming
/// it among the referenced columns keeps naming it.
fn foreign_key_goes_with_column(
    foreign_key: &ForeignKeyConstraint,
    table: &StoredTable,
    column: &NamedColumn,
    dialect: SqlparserDialect,
) -> bool {
    !dialect.binds_foreign_keys_on_use()
        && (column.in_idents(&foreign_key.columns)
            || (table.named_by(&foreign_key.foreign_table)
                && column.in_idents(&foreign_key.referred_columns)))
}

/// Removes a column and everything the table's own node hangs off it.
///
/// The real database drops the indexes and table constraints that involve the
/// column along with it, so a constraint naming it goes even when it names
/// other columns too. A constraint reaches a table inline on a sibling column
/// as well as through the constraint list, and the inline spelling is not
/// validated when the node is rebuilt, so it has to be swept here too.
fn drop_column_from_node(
    node: &mut CreateTable,
    table: &StoredTable,
    declaring: &[StoredTable],
    column: &NamedColumn,
    dialect: SqlparserDialect,
) {
    node.columns.retain(|declared| !column.matches(&declared.name));
    node.constraints.retain(|constraint| {
        !constraint_involves_column(constraint, table, declaring, column, dialect)
    });

    for declared in &mut node.columns {
        declared.options.retain(|option| {
            !option_involves_column(&option.option, table, declaring, column, dialect)
        });
    }
}

/// Whether a column option involves another column of the same table.
fn option_involves_column(
    option: &ColumnOption,
    table: &StoredTable,
    declaring: &[StoredTable],
    column: &NamedColumn,
    dialect: SqlparserDialect,
) -> bool {
    match option {
        ColumnOption::ForeignKey(foreign_key) => {
            foreign_key_goes_with_column(foreign_key, table, column, dialect)
        }
        other => column.in_expressions(other, table, declaring),
    }
}

/// Whether the option is a check the named table keeps from the tables
/// inheriting it.
fn is_no_inherit_check(option: &ColumnOptionDef) -> bool {
    matches!(&option.option, ColumnOption::Check(check) if check.no_inherit)
}

/// Removes the foreign keys a node declares, in either spelling, that `doomed`
/// selects.
fn drop_foreign_keys(node: &mut CreateTable, doomed: impl Fn(&ForeignKeyConstraint) -> bool) {
    node.constraints.retain(|constraint| {
        !matches!(constraint, TableConstraint::ForeignKey(foreign_key) if doomed(foreign_key))
    });
    for declared in &mut node.columns {
        declared.options.retain(|option| {
            !matches!(&option.option, ColumnOption::ForeignKey(foreign_key) if doomed(foreign_key))
        });
    }
}

/// Whether a foreign key on `node` names `column` of the table it targets.
fn refers_to_column(node: &CreateTable, target: &StoredTable, column: &NamedColumn) -> bool {
    foreign_keys_of(node).any(|foreign_key| {
        target.named_by(&foreign_key.foreign_table)
            && column.in_idents(&foreign_key.referred_columns)
    })
}

/// Whether a trigger fires on updates to a named column or its `WHEN`
/// condition reads the column through `NEW` or `OLD`.
fn trigger_depends_on_column(trigger: &CreateTrigger, column: &NamedColumn) -> bool {
    trigger
        .events
        .iter()
        .any(|event| matches!(event, TriggerEvent::Update(columns) if column.in_idents(columns)))
        || trigger
            .condition
            .as_ref()
            .is_some_and(|condition| rules::expression_reads_row_column(condition, column))
}

/// Renames the columns a grant names, and reports whether it still names any.
fn rename_grant_columns(grant: &mut Grant, from: &NamedColumn, to: &Ident) {
    if let Privileges::Actions(actions) = &mut grant.privileges {
        for action in actions {
            if let Some(columns) = action_columns_mut(action) {
                rename_column_idents(columns, from, to);
            }
        }
    }
}

/// Drops a column from every list a grant names, and reports whether the grant
/// still has anything to say.
///
/// Every action is stripped before the answer is decided, because a grant may
/// name columns under more than one action. An action left naming no column has
/// nothing to grant, so it goes, and a grant left with no action goes with it.
fn drop_grant_column(grant: &mut Grant, column: &NamedColumn) -> bool {
    let Privileges::Actions(actions) = &mut grant.privileges else {
        // A grant of every privilege names no column of its own.
        return true;
    };

    if !actions.iter().any(|action| action_columns(action).is_some()) {
        return true;
    }

    for action in actions.iter_mut() {
        retain_action_columns(action, |named| !column.matches(named));
    }
    actions.retain(|action| action_columns(action).is_none_or(|columns| !columns.is_empty()));

    !actions.is_empty()
}

/// The columns an action names, when it is one of the column-scoped actions.
fn action_columns(action: &Action) -> Option<&[Ident]> {
    match action {
        Action::Select { columns }
        | Action::Insert { columns }
        | Action::Update { columns }
        | Action::References { columns } => columns.as_deref(),
        _ => None,
    }
}

/// Refuses column privileges on PostgreSQL's non-relation grant targets.
fn validate_column_privilege_target(
    privileges: &Privileges,
    objects: Option<&GrantObjects>,
) -> Result<(), crate::errors::Error> {
    let object_type = match objects {
        Some(GrantObjects::Sequences(_) | GrantObjects::AllSequencesInSchema { .. }) => "SEQUENCE",
        Some(GrantObjects::Schemas(_)) => "SCHEMA",
        Some(GrantObjects::Databases(_)) => "DATABASE",
        _ => return Ok(()),
    };
    if let Privileges::Actions(actions) = privileges
        && let Some(action) = actions.iter().find(|action| action_columns(action).is_some())
    {
        return Err(crate::errors::Error::ColumnPrivilegeOnNonRelation {
            privilege: action.to_string(),
            object_type: object_type.to_string(),
        });
    }
    Ok(())
}

fn action_columns_mut(action: &mut Action) -> Option<&mut [Ident]> {
    match action {
        Action::Select { columns }
        | Action::Insert { columns }
        | Action::Update { columns }
        | Action::References { columns } => columns.as_deref_mut(),
        _ => None,
    }
}

/// Keeps only the columns an action names that `keep` answers for.
fn retain_action_columns(action: &mut Action, keep: impl Fn(&Ident) -> bool) {
    let (Action::Select { columns }
    | Action::Insert { columns }
    | Action::Update { columns }
    | Action::References { columns }) = action
    else {
        return;
    };
    if let Some(columns) = columns {
        columns.retain(keep);
    }
}

/// Returns whether two identifiers name the same object under `case`.
fn case_idents_match(left: &Ident, right: &Ident, case: IdentifierCase) -> bool {
    case.identifiers_match(
        left.value.as_str(),
        left.quote_style.is_some(),
        right.value.as_str(),
        right.quote_style.is_some(),
    )
}

fn idents_match(left: &Ident, right: &Ident) -> bool {
    identifiers_match(
        left.value.as_str(),
        left.quote_style.is_some(),
        right.value.as_str(),
        right.quote_style.is_some(),
    )
}

/// The name a storage parameter is stored under, whether it carries a value
/// or names one alone as in `SET (autovacuum_enabled)`, with its namespace as
/// in `toast.autovacuum_enabled`.
fn storage_parameter_key(option: &SqlOption) -> Option<&ObjectName> {
    match option {
        SqlOption::KeyValue { key, .. } | SqlOption::Ident(key) => Some(key),
        _ => None,
    }
}

/// Returns whether two object names carry the same final identifier under
/// PostgreSQL folding.
///
/// A qualifier is left out of the comparison: what scopes the name is decided
/// by the caller, since a trigger is scoped by its table and an index by the
/// schema of the table it is on rather than by anything the name spells.
fn object_names_match(left: &ObjectName, right: &ObjectName, case: IdentifierCase) -> bool {
    match (object_name_last_part(left), object_name_last_part(right)) {
        (Some((left, left_quoted)), Some((right, right_quoted))) => {
            case.identifiers_match(left, left_quoted, right, right_quoted)
        }
        _ => false,
    }
}

/// Returns whether two dotted names of a configuration parameter or a storage
/// parameter have as many parts and match part by part under PostgreSQL
/// folding.
fn parameter_names_match(left: &ObjectName, right: &ObjectName) -> bool {
    left.0.len() == right.0.len()
        && left.0.iter().zip(&right.0).all(|(left, right)| {
            match (left.as_ident(), right.as_ident()) {
                (Some(left), Some(right)) => idents_match(left, right),
                // A part built at run time names no parameter until it runs,
                // so it is the same parameter as nothing, another such part
                // included.
                _ => false,
            }
        })
}

/// Settles a function's `search_path` setting the way `CREATE FUNCTION` and
/// `ALTER FUNCTION` do: `FROM CURRENT` becomes the path in effect, which is
/// what `pg_proc.proconfig` stores, and a value list is checked entry by entry.
///
/// # Errors
///
/// Returns [`LookupError::InvalidObjectName`] for an entry PostgreSQL refuses.
fn settle_search_path_parameter(
    parameter: &mut FunctionDefinitionSetParam,
    builder: &ParserDBBuilder,
) -> Result<(), LookupError> {
    if !is_search_path_parameter(&parameter.name) {
        return Ok(());
    }
    match &parameter.value {
        FunctionSetValue::FromCurrent => {
            let schema = |(name, quoted): (&str, bool)| {
                Expr::Identifier(if quoted {
                    Ident::with_quote('"', name)
                } else {
                    Ident::new(name)
                })
            };
            parameter.value = FunctionSetValue::Values(builder.search_path().map(schema).collect());
        }
        FunctionSetValue::Values(values) => {
            let hex_strings_may_be_integers = builder.dialect().hex_strings_may_be_integers();
            for value in values {
                search_path_entry(value, hex_strings_may_be_integers)?;
            }
        }
        FunctionSetValue::Default => {}
    }
    Ok(())
}

/// Applies one `SET` clause of `CREATE FUNCTION` or `ALTER FUNCTION` to the
/// settings already stored, the way `pg_proc.proconfig` takes it. A value
/// replaces the setting of that name in place or appends it, and `DEFAULT`
/// removes it as `RESET` does.
///
/// # Errors
///
/// Returns [`crate::errors::Error::UnresettableSetting`] for `DEFAULT` on a
/// setting PostgreSQL never resets.
fn apply_configuration_parameter(
    stored: &mut Vec<FunctionDefinitionSetParam>,
    parameter: FunctionDefinitionSetParam,
) -> Result<(), crate::errors::Error> {
    let same_name =
        |kept: &FunctionDefinitionSetParam| parameter_names_match(&kept.name, &parameter.name);
    if matches!(parameter.value, FunctionSetValue::Default) {
        role_settings::check_resettable_parameter(&parameter.name)?;
        stored.retain(|kept| !same_name(kept));
    } else if let Some(position) = stored.iter().position(same_name) {
        stored[position] = parameter;
    } else {
        stored.push(parameter);
    }
    Ok(())
}

/// Refuses the `ROWS` estimate `rows` of `function` the way `ALTER FUNCTION`
/// does, first when it is not positive once stored as a `float4`, then when
/// the function returns no set.
///
/// # Errors
///
/// Returns [`crate::errors::Error::FunctionRowsNotPositive`] or
/// [`crate::errors::Error::FunctionRowsWithoutSet`].
fn check_rows_estimate(function: &CreateFunction, rows: &Expr) -> Result<(), crate::errors::Error> {
    check_rows_positive(function, rows)?;
    check_rows_on_set(function)
}

/// Refuses the `ROWS` estimate `rows` of `function` when it is not positive
/// once stored as a `float4`.
///
/// # Errors
///
/// Returns [`crate::errors::Error::FunctionRowsNotPositive`].
fn check_rows_positive(function: &CreateFunction, rows: &Expr) -> Result<(), crate::errors::Error> {
    if float4_option(rows).is_some_and(|estimate| estimate > 0.0) {
        return Ok(());
    }
    Err(crate::errors::Error::FunctionRowsNotPositive {
        function_name: last_str(&function.name).to_string(),
        rows: rows.to_string(),
    })
}

/// Refuses a `ROWS` estimate on `function` when it returns no set.
///
/// # Errors
///
/// Returns [`crate::errors::Error::FunctionRowsWithoutSet`].
fn check_rows_on_set(function: &CreateFunction) -> Result<(), crate::errors::Error> {
    if function.returns_set() {
        return Ok(());
    }
    Err(crate::errors::Error::FunctionRowsWithoutSet {
        function_name: last_str(&function.name).to_string(),
    })
}

/// Refuses a PostgreSQL `CREATE FUNCTION` or `CREATE PROCEDURE` that names no
/// language, unless its `RETURN` or `BEGIN ATOMIC` body implies `sql`.
///
/// # Errors
///
/// Returns [`crate::errors::Error::FunctionLanguageMissing`].
fn check_language_given(
    function: &CreateFunction,
    dialect: SqlparserDialect,
) -> Result<(), crate::errors::Error> {
    if function.language.is_some()
        || matches!(
            function.function_body,
            Some(CreateFunctionBody::Return(_) | CreateFunctionBody::BeginAtomic(_))
        )
    {
        return Ok(());
    }
    Err(crate::errors::Error::FunctionLanguageMissing {
        function_name: dialect.stored_object_name_last(&function.name),
    })
}

/// Returns the argument types that make up a function's identity.
///
/// An `OUT` parameter describes the result rather than the call, so PostgreSQL
/// leaves it out and reads `f(int)` and `f(int, OUT o int)` as one function.
/// Aliases fold, so `integer` and `int4` are one type while `varchar` and
/// `text` are two.
fn function_argument_types(args: Option<&[OperateFunctionArg]>) -> Vec<Cow<'_, str>> {
    args.unwrap_or_default()
        .iter()
        .filter(|argument| argument.mode != Some(ArgMode::Out))
        .map(|argument| normalize_postgres_type_cow(normalize_sqlparser_type(&argument.data_type)))
        .collect()
}

/// Returns the types of every argument a routine declares, `OUT` ones
/// included, which a `PROCEDURE` or `ROUTINE` statement marking no mode
/// may spell in place of the input types alone.
fn every_argument_type(args: Option<&[OperateFunctionArg]>) -> Vec<Cow<'_, str>> {
    args.unwrap_or_default()
        .iter()
        .map(|argument| normalize_postgres_type_cow(normalize_sqlparser_type(&argument.data_type)))
        .collect()
}

/// The positions of the stored routines `name` reaches whose types, as
/// `types_of` lists them, are `wanted`, or of every routine it reaches when
/// `wanted` is `None`.
///
/// An unqualified name walks the search path, skipping `pg_temp`, a routine
/// in an earlier schema hiding a later one of the same types, so the
/// earliest comes first. Routines of the same types in one schema are all
/// kept.
fn routines_on_path(
    builder: &ParserDBBuilder,
    name: &ObjectName,
    wanted: Option<&[Cow<'_, str>]>,
    types_of: fn(Option<&[OperateFunctionArg]>) -> Vec<Cow<'_, str>>,
) -> Vec<usize> {
    let case = builder.identifier_case();
    let same = |left: &[Cow<'_, str>], right: &[Cow<'_, str>]| {
        left.len() == right.len()
            && left.iter().zip(right).all(|(left, right)| left.eq_ignore_ascii_case(right))
    };
    let types_at = |position: usize| types_of(builder.functions()[position].0.args.as_deref());
    let positions = |name: &ObjectName| {
        builder
            .functions()
            .iter()
            .enumerate()
            .filter(|(_, (function, _))| {
                function_names_match(&function.name, name, case)
                    && wanted.is_none_or(|wanted| same(&types_of(function.args.as_deref()), wanted))
            })
            .map(|(position, _)| position)
            .collect::<Vec<_>>()
    };
    if !matches!(qualifier_of(name), Qualifier::Absent) {
        return positions(name);
    }
    let mut found: Vec<usize> = Vec::new();
    for (schema, quoted) in builder
        .search_path()
        .filter(|&(schema, quoted)| !schema.is_empty() && !is_temporary_schema(schema, quoted))
    {
        let mut qualified = name.clone();
        bind_reference(&mut qualified, Some(stored_ident(schema, quoted)));
        let earlier = found.len();
        for position in positions(&qualified) {
            let types = types_at(position);
            if !found[..earlier].iter().any(|&hiding| same(&types_at(hiding), &types)) {
                found.push(position);
            }
        }
    }
    found
}

/// Returns whether two function names name the same function or set of
/// overloads, which takes the same name in the same schema, a missing
/// qualifier reading as `public`. A qualifier built at run time names no
/// schema yet, so it matches nothing. Functions are PostgreSQL's objects, so
/// their names read under its namespaces whatever the dialect.
fn function_names_match(left: &ObjectName, right: &ObjectName, case: IdentifierCase) -> bool {
    object_names_match(left, right, case)
        && !matches!(qualifier_of(left), Qualifier::RunTime)
        && !matches!(qualifier_of(right), Qualifier::RunTime)
        && schema_qualifiers_match(
            Namespaces::PostgreSql,
            qualifier_of(left).named(),
            qualifier_of(right).named(),
            case,
        )
}

/// Returns whether two functions are the same function to PostgreSQL, which
/// identifies one by its schema, its name and the types it takes, and not by
/// what it returns.
fn function_signatures_match(
    left: &ObjectName,
    left_args: Option<&[OperateFunctionArg]>,
    right: &ObjectName,
    right_args: Option<&[OperateFunctionArg]>,
    case: IdentifierCase,
) -> bool {
    if !function_names_match(left, right, case) {
        return false;
    }
    let left_types = function_argument_types(left_args);
    let right_types = function_argument_types(right_args);
    left_types.len() == right_types.len()
        && left_types.iter().zip(&right_types).all(|(left, right)| left.eq_ignore_ascii_case(right))
}

fn role_matches_lookup_ident(role: &CreateRole, lookup_ident: &Ident) -> bool {
    role.names.iter().any(|role_name| {
        object_name_last_identifier(role_name)
            .is_some_and(|role_ident| idents_match(role_ident, lookup_ident))
    })
}

/// The predefined role standing for whoever owns the database, which owns
/// `public` from creation.
const PG_DATABASE_OWNER: &str = "pg_database_owner";

/// Whether `role_ident` names `pg_database_owner`, a role every PostgreSQL
/// database holds without a `CREATE ROLE`.
fn names_pg_database_owner(dialect: SqlparserDialect, role_ident: &Ident) -> bool {
    matches!(dialect, SqlparserDialect::PostgreSql)
        && identifiers_match(
            &role_ident.value,
            role_ident.quote_style.is_some(),
            PG_DATABASE_OWNER,
            false,
        )
}

fn stored_role_name(role_ident: &Ident) -> String {
    stored_identifier(&role_ident.value, role_ident.quote_style.is_some()).into_owned()
}

/// The identifier a stored name is written with.
fn stored_ident(name: &str, quoted: bool) -> Ident {
    if quoted { Ident::with_quote('"', name) } else { Ident::new(name) }
}

/// Returns the identifier a grantee resolves a role by, or `None` when the
/// grantee names no role of its own: the `PUBLIC` pseudo-role, however
/// spelled, or a grantee whose name is not a plain identifier.
fn grantee_role_ident(grantee: &Grantee) -> Option<&Ident> {
    if grantee.grantee_type == GranteesType::Public {
        return None;
    }

    let Some(GranteeName::ObjectName(grantee_name)) = &grantee.name else {
        return None;
    };
    let grantee_ident = object_name_last_identifier(grantee_name)?;

    if is_public_pseudo_role(grantee_ident.value.as_str(), grantee_ident.quote_style.is_some())
        || session_principal(grantee_ident.value.as_str(), grantee_ident.quote_style.is_some())
            .is_some()
    {
        return None;
    }

    Some(grantee_ident)
}

/// Returns the role a policy target names, or `None` when it names no role of
/// its own.
///
/// The grammar spells the pseudo-roles as keywords, and an unquoted `PUBLIC`
/// means every role rather than one called `public`, so neither ever demanded a
/// `CREATE ROLE`. This mirrors [`grantee_role_ident`].
fn policy_role_ident(owner: &Owner) -> Option<&Ident> {
    let Owner::Ident(role_ident) = owner else {
        return None;
    };

    if is_public_pseudo_role(role_ident.value.as_str(), role_ident.quote_style.is_some()) {
        return None;
    }

    Some(role_ident)
}

/// Enforces [`AccessResolution::ClosedWorld`] on the roles one policy
/// statement names: every one of them is a role the input has created up to
/// this statement.
///
/// A policy follows the grant setting rather than the stricter rule for tables,
/// because a schema dump omits role creation for a policy exactly as it does
/// for a grant.
fn validate_policy_roles(
    builder: &ParserDBBuilder,
    policy_name: &Ident,
    owners: &[Owner],
) -> Result<(), crate::errors::Error> {
    for owner in owners {
        let Some(role_ident) = policy_role_ident(owner) else {
            continue;
        };

        let role_exists =
            builder.roles().any(|(role, _)| role_matches_lookup_ident(role, role_ident));
        if !role_exists {
            return Err(crate::errors::Error::RoleNotFoundForPolicy {
                role_name: builder.dialect().stored_name(role_ident),
                policy_name: builder.dialect().stored_name(policy_name),
            });
        }
    }

    Ok(())
}

/// Enforces [`AccessResolution::ClosedWorld`] on a role named as an owner.
///
/// The database refuses `ALTER TABLE ... OWNER TO`, `ALTER SCHEMA ... OWNER TO`
/// and `CREATE SCHEMA ... AUTHORIZATION` when the role is absent, so the
/// default refuses them too. The setting excuses them for the same reason it
/// excuses a grantee: a dump emits `ALTER SCHEMA app OWNER TO appowner` while
/// creating no role at all.
fn validate_owner_role_ident(
    builder: &ParserDBBuilder,
    role_ident: &Ident,
    object_name: impl FnOnce() -> String,
) -> Result<(), crate::errors::Error> {
    if builder.roles().any(|(role, _)| role_matches_lookup_ident(role, role_ident))
        || names_pg_database_owner(builder.dialect().variant(), role_ident)
    {
        return Ok(());
    }

    Err(crate::errors::Error::RoleNotFoundForOwner {
        role_name: builder.dialect().stored_name(role_ident),
        object_name: object_name(),
    })
}

/// Enforces the same rule on an `OWNER TO` clause, which may name one of the
/// keyword pseudo-roles instead of a role, and those name no role to find.
fn validate_owner_role(
    builder: &ParserDBBuilder,
    owner: &Owner,
    object_name: impl FnOnce() -> String,
) -> Result<(), crate::errors::Error> {
    let Owner::Ident(role_ident) = owner else {
        return Ok(());
    };
    validate_owner_role_ident(builder, role_ident, object_name)
}

/// Returns the column names of an index column list, or `None` when any entry
/// is an expression rather than a plain column.
///
/// An expression index cannot back a foreign key, so a key it would describe is
/// simply not a candidate.
fn plain_key_columns(columns: &[IndexColumn]) -> Option<Vec<&Ident>> {
    columns
        .iter()
        .map(|column| {
            match &column.column.expr {
                Expr::Identifier(ident) => Some(ident),
                _ => None,
            }
        })
        .collect()
}

/// Returns whether two column lists name the same set of columns under `case`.
fn key_columns_match(left: &[&Ident], right: &[&Ident], case: IdentifierCase) -> bool {
    left.len() == right.len()
        && left.iter().all(|wanted| right.iter().any(|have| case_idents_match(wanted, have, case)))
}

/// A set of columns on a table that a foreign key may point at.
struct DeclaredKey<'table> {
    /// The key's columns, as written.
    columns: Vec<&'table Ident>,
    /// Whether `SET CONSTRAINTS` may defer the key's check, which leaves it
    /// unusable to a foreign key.
    deferrable: bool,
    /// Where the key sits in its table node.
    position: constraint_names::Position,
}

/// Collects every set of columns on `table` that a foreign key may point at:
/// its primary key and each of its unique constraints, in both the inline and
/// the table-constraint spelling.
///
/// A `CREATE UNIQUE INDEX` counts too, and lives outside the node, so
/// [`is_candidate_key`] takes those separately.
fn declared_candidate_keys(table: &CreateTable) -> Vec<DeclaredKey<'_>> {
    let mut keys: Vec<DeclaredKey<'_>> = Vec::new();

    for (column_position, column) in table.columns.iter().enumerate() {
        for (option_position, option) in column.options.iter().enumerate() {
            let characteristics = match &option.option {
                ColumnOption::PrimaryKey(primary_key) => primary_key.characteristics,
                ColumnOption::Unique(unique) => unique.characteristics,
                _ => continue,
            };
            keys.push(DeclaredKey {
                columns: vec![&column.name],
                deferrable: ConstraintDeferral::of(characteristics).is_deferrable(),
                position: constraint_names::Position::Column(column_position, option_position),
            });
        }
    }

    for (position, constraint) in table.constraints.iter().enumerate() {
        let (columns, characteristics) = match constraint {
            TableConstraint::PrimaryKey(pk) => (&pk.columns, pk.characteristics),
            TableConstraint::Unique(unique) => (&unique.columns, unique.characteristics),
            _ => continue,
        };
        if let Some(columns) = plain_key_columns(columns) {
            keys.push(DeclaredKey {
                columns,
                deferrable: ConstraintDeferral::of(characteristics).is_deferrable(),
                position: constraint_names::Position::Table(position),
            });
        }
    }

    keys
}

/// Whether `referred` names, in any order, the columns of the primary key of
/// `table`, of one of its unique constraints, or of one of `unique_indexes`,
/// the unique indexes built on it by `CREATE UNIQUE INDEX`, which are the
/// keys a foreign key may reference. A deferrable key does not count, since
/// it may hold duplicates until the transaction commits, and neither does a
/// partial index, which keeps its columns unique only among the rows its
/// predicate admits.
pub(crate) fn is_candidate_key<'index>(
    table: &CreateTable,
    unique_indexes: impl IntoIterator<Item = &'index CreateIndex>,
    referred: &[&Ident],
    case: IdentifierCase,
) -> bool {
    is_valid_candidate_key(table, &[], unique_indexes, referred, case)
}

/// Whether `referred` names a key [`is_candidate_key`] accepts, the keys of
/// `table` at the positions `invalid` lists, whose index is invalid, aside.
fn is_valid_candidate_key<'index>(
    table: &CreateTable,
    invalid: &[constraint_names::Position],
    unique_indexes: impl IntoIterator<Item = &'index CreateIndex>,
    referred: &[&Ident],
    case: IdentifierCase,
) -> bool {
    declared_candidate_keys(table).iter().any(|key| {
        !key.deferrable
            && !invalid.contains(&key.position)
            && key_columns_match(referred, &key.columns, case)
    }) || unique_indexes
        .into_iter()
        .filter(|index| index.predicate.is_none())
        .filter_map(|index| plain_key_columns(&index.columns))
        .any(|key| key_columns_match(referred, &key, case))
}

/// Whether a deferrable key of `table` names, in any order, the columns
/// `referred` lists.
fn is_deferrable_key(table: &CreateTable, referred: &[&Ident], case: IdentifierCase) -> bool {
    declared_candidate_keys(table)
        .iter()
        .any(|key| key.deferrable && key_columns_match(referred, &key.columns, case))
}

/// Refuses a second primary key, including one a partition receives.
fn refuse_multiple_primary_keys(
    builder: &ParserDBBuilder,
    table: &CreateTable,
    parent: Option<&CreateTable>,
) -> Result<(), crate::errors::Error> {
    if !matches!(builder.dialect().variant(), SqlparserDialect::PostgreSql) {
        return Ok(());
    }
    let mut primary_keys = core::iter::once(table)
        .chain(parent)
        .flat_map(|node| {
            node.columns
                .iter()
                .flat_map(|column| &column.options)
                .map(|option| matches!(option.option, ColumnOption::PrimaryKey(_)))
                .chain(node.constraints.iter().map(|constraint| {
                    matches!(
                        constraint,
                        TableConstraint::PrimaryKey(_) | TableConstraint::PrimaryKeyUsingIndex(_)
                    )
                }))
        })
        .filter(|primary_key| *primary_key);
    if primary_keys.nth(1).is_some() {
        return Err(crate::errors::Error::MultiplePrimaryKeys {
            table_name: builder
                .dialect()
                .stored_spelling(table.table_name(), table.table_name_is_quoted()),
        });
    }
    Ok(())
}

/// Whether the primary key of `table` is deferrable.
fn has_deferrable_primary_key(table: &CreateTable) -> bool {
    let column_key = table.columns.iter().flat_map(|column| &column.options).find_map(|option| {
        match &option.option {
            ColumnOption::PrimaryKey(primary_key) => Some(primary_key.characteristics),
            _ => None,
        }
    });
    let table_key = || {
        table.constraints.iter().find_map(|constraint| {
            match constraint {
                TableConstraint::PrimaryKey(primary_key) => Some(primary_key.characteristics),
                _ => None,
            }
        })
    };
    column_key
        .or_else(table_key)
        .is_some_and(|characteristics| ConstraintDeferral::of(characteristics).is_deferrable())
}

/// Refuses a foreign key whose written column lists differ in length, the one
/// check SQLite makes of a key when its table is created. A key naming no
/// referenced columns is left to its uses, as SQLite leaves it.
fn refuse_unequal_written_lists(
    host: &CreateTable,
    foreign_key: &ForeignKeyConstraint,
) -> Result<(), crate::errors::Error> {
    let referenced_columns = foreign_key.referred_columns.len();
    if referenced_columns == 0 || referenced_columns == foreign_key.columns.len() {
        return Ok(());
    }
    Err(crate::errors::Error::ForeignKeyColumnCountMismatch {
        host_table: SqlparserDialect::SQLite.stored_object_name_last(&host.name),
        host_columns: foreign_key.columns.len(),
        referenced_table: SqlparserDialect::SQLite.stored_object_name(&foreign_key.foreign_table),
        referenced_columns,
    })
}

/// Returns the columns of the primary key of `table` in key order, spelled as
/// the table declares them and matched under `case`, which is what a foreign
/// key naming no columns references, or `None` when the table has no primary
/// key.
fn primary_key_columns(table: &CreateTable, case: IdentifierCase) -> Option<Vec<Ident>> {
    if let Some(column) = table.columns.iter().find(|column| {
        column.options.iter().any(|option| matches!(option.option, ColumnOption::PrimaryKey(_)))
    }) {
        return Some(vec![column.name.clone()]);
    }
    let key = table.constraints.iter().find_map(|constraint| {
        match constraint {
            TableConstraint::PrimaryKey(primary_key) => plain_key_columns(&primary_key.columns),
            _ => None,
        }
    })?;
    Some(
        key.into_iter()
            .map(|written| {
                table
                    .columns
                    .iter()
                    .find(|column| case_idents_match(&column.name, written, case))
                    .map_or_else(|| written.clone(), |column| column.name.clone())
            })
            .collect(),
    )
}

/// Returns whether two table references name the same table.
///
/// A policy name and a trigger name are unique per table rather than per
/// database, so the statements that create, alter or drop one are resolved by
/// both. Two statements need not spell the table the same way, and an
/// unqualified name means schema `public`, which is the allowance
/// [`ParserDB::resolve_table_object_name_on_search_path`] already makes when
/// resolving such a target.
fn target_tables_match(left: &ObjectName, right: &ObjectName, case: IdentifierCase) -> bool {
    let (Ok((left_schema, left_table)), Ok((right_schema, right_table))) =
        (object_name_identifiers(left), object_name_identifiers(right))
    else {
        return false;
    };

    if !case_idents_match(left_table, right_table, case) {
        return false;
    }

    match (left_schema, right_schema) {
        (None, None) => true,
        (Some(schema), None) | (None, Some(schema)) => {
            identifiers_match(schema.value.as_str(), schema.quote_style.is_some(), "public", false)
        }
        (Some(left), Some(right)) => idents_match(left, right),
    }
}

/// Returns the schema the input creates by this name, if it creates one.
fn declared_schema<'builder>(
    builder: &'builder ParserDBBuilder,
    name: &str,
    quoted: bool,
) -> Option<&'builder Schema> {
    let namespaces = builder.namespaces();
    let case = builder.identifier_case();
    builder.schemas().iter().map(|(schema, _)| schema.as_ref()).find(|schema| {
        namespaces.schemas_match((schema.name(), schema.is_quoted()), (name, quoted), case)
    })
}

/// Returns whether a schema by this name is one a relation may be created in,
/// the session's temporary schema included, which no statement can create.
fn schema_is_declared(builder: &ParserDBBuilder, name: &str, quoted: bool) -> bool {
    builder.namespaces().is_temporary((name, quoted), builder.identifier_case())
        || declared_schema(builder, name, quoted).is_some()
}

/// Refuses an alteration whose qualified target names an absent PostgreSQL
/// schema.
fn require_alter_schema(
    builder: &ParserDBBuilder,
    name: &ObjectName,
) -> Result<(), crate::errors::Error> {
    if builder.dialect().variant() == SqlparserDialect::PostgreSql
        && let Some(schema_name) = missing_schema::missing_schema_name(builder, name)
    {
        return Err(crate::errors::Error::SchemaNotFound { schema_name });
    }
    Ok(())
}

fn collation_schema_is_declared(builder: &ParserDBBuilder, name: &str, quoted: bool) -> bool {
    identifiers_match(name, quoted, "pg_catalog", false)
        || schema_is_declared(builder, name, quoted)
}

fn validate_created_collation_schema(
    builder: &ParserDBBuilder,
    name: &ObjectName,
) -> Result<(), crate::errors::Error> {
    let Some((schema_name, schema_quoted)) = qualifier_of(name).named() else {
        return Ok(());
    };
    if collation_schema_is_declared(builder, schema_name, schema_quoted) {
        return Ok(());
    }
    Err(crate::errors::Error::SchemaNotFoundForCollation {
        schema_name: builder.dialect().stored_spelling(schema_name, schema_quoted),
        collation_name: builder.dialect().stored_object_name(name),
    })
}

/// Checks that a relation qualified with a schema names one the input creates.
fn validate_relation_schema(
    builder: &ParserDBBuilder,
    schema: Option<(&str, bool)>,
    object_kind: crate::errors::ObjectKind,
    relation_name: (&str, bool),
) -> Result<(), crate::errors::Error> {
    let Some((schema_name, schema_quoted)) = schema else {
        return Ok(());
    };

    if schema_is_declared(builder, schema_name, schema_quoted) {
        return Ok(());
    }

    Err(crate::errors::Error::SchemaNotFoundForRelation {
        schema_name: builder.dialect().stored_spelling(schema_name, schema_quoted),
        object_kind,
        relation_name: builder.dialect().stored_spelling(relation_name.0, relation_name.1),
    })
}

/// Checks that a table qualified with a schema names one the input creates.
fn validate_table_schema(
    builder: &ParserDBBuilder,
    create_table: &CreateTable,
) -> Result<(), crate::errors::Error> {
    validate_relation_schema(
        builder,
        create_table.table_schema().map(|schema| (schema, create_table.table_schema_is_quoted())),
        crate::errors::ObjectKind::Table,
        (create_table.table_name(), create_table.table_name_is_quoted()),
    )
}

/// The schema PostgreSQL must print to identify a table outside the search
/// path.
fn diagnostic_table_schema(
    builder: &ParserDBBuilder,
    table: &CreateTable,
) -> Result<Option<String>, crate::errors::Error> {
    let Some((schema, quoted)) = qualifier_of(&table.name).named() else {
        return Ok(None);
    };
    let Some(last) = table.name.0.last() else {
        return Ok(None);
    };
    let unqualified = ObjectName(vec![last.clone()]);
    if builder
        .resolve_table_object_name(&unqualified)?
        .is_some_and(|found| core::ptr::eq(found, table))
    {
        Ok(None)
    } else {
        Ok(Some(builder.dialect().stored_spelling(schema, quoted)))
    }
}

/// Moves the functions the engine provides that `statement` names as objects
/// into the builder's own store, where the statement replaces, alters, grants
/// on or drops them as it would a declared function.
///
/// A provided function is taken by name, whatever schema the statement
/// qualifies it with, since taking one changes no answer.
fn take_builtins_named_by(builder: &mut ParserDBBuilder, statement: &Statement) {
    fn named(name: &ObjectName) -> Option<&str> {
        object_name_last_part(name).map(|(name, _)| name)
    }
    let signatures: &[FunctionDesc] = match statement {
        Statement::CreateFunction(function) => {
            if let Some(name) = named(&function.name) {
                builder.take_builtins_named(name);
            }
            return;
        }
        Statement::CreateOperator(operator) => {
            for name in core::iter::once(&operator.function)
                .chain(operator.options.iter().filter_map(estimator_named))
                .filter_map(named)
            {
                builder.take_builtins_named(name);
            }
            return;
        }
        Statement::AlterOperator(sqlparser::ast::AlterOperator {
            operation: sqlparser::ast::AlterOperatorOperation::Set { options },
            ..
        }) => {
            for name in options.iter().filter_map(estimator_named).filter_map(named) {
                builder.take_builtins_named(name);
            }
            return;
        }
        Statement::AlterFunction(alter) => {
            let name = match &alter.signature {
                AlterFunctionSignature::Function(function) => &function.name,
                AlterFunctionSignature::Aggregate(aggregate) => &aggregate.name,
            };
            if let Some(name) = named(name) {
                builder.take_builtins_named(name);
            }
            return;
        }
        Statement::DropFunction(drop) => &drop.func_desc,
        // No provided function is a procedure, but a procedure signature may
        // name one to refuse.
        Statement::Grant(Grant { objects: Some(objects), .. })
        | Statement::Revoke(sqlparser::ast::Revoke { objects: Some(objects), .. }) => {
            match objects {
                GrantObjects::Functions(signatures)
                | GrantObjects::Procedures(signatures)
                | GrantObjects::Routines(signatures) => signatures,
                GrantObjects::AllFunctionsInSchema { schemas }
                | GrantObjects::AllRoutinesInSchema { schemas } => {
                    let names_catalog = |schema: &ObjectName| {
                        object_name_last_part(schema).is_some_and(|(schema, quoted)| {
                            identifiers_match(schema, quoted, PG_CATALOG, false)
                        })
                    };
                    if schemas.iter().any(names_catalog) {
                        builder.take_all_builtins();
                    }
                    return;
                }
                _ => return,
            }
        }
        _ => return,
    };
    for name in signatures.iter().filter_map(|signature| named(&signature.name)) {
        builder.take_builtins_named(name);
    }
}

/// The function a `RESTRICT` or `JOIN` attribute names, when it names one.
fn estimator_named(option: &sqlparser::ast::OperatorOption) -> Option<&ObjectName> {
    match option {
        sqlparser::ast::OperatorOption::Restrict(name)
        | sqlparser::ast::OperatorOption::Join(name) => name.as_ref(),
        _ => None,
    }
}

/// Splits a `CREATE FOREIGN TABLE` into the table node it declares and the
/// server and options PostgreSQL keeps apart in `pg_foreign_table`.
fn foreign_table_node(foreign_table: CreateForeignTable) -> (CreateTable, ForeignTableSource) {
    let CreateForeignTable {
        name,
        if_not_exists,
        columns,
        constraints,
        inherits,
        partition_of,
        for_values,
        server_name,
        options,
    } = foreign_table;
    let source = ForeignTableSource::new(
        server_name.value,
        server_name.quote_style.is_some(),
        options.iter().flatten().map(|option| {
            (
                option.key.value.as_str(),
                option.key.quote_style.is_some(),
                option.value.value.as_str(),
            )
        }),
    );
    let node = CreateTableBuilder::new(name)
        .if_not_exists(if_not_exists)
        .columns(columns)
        .constraints(constraints)
        .inherits(inherits)
        .partition_of(partition_of)
        .for_values(for_values)
        .build();
    (node, source)
}

/// The key constraint enforced by a column option.
fn column_key_constraint(option: &ColumnOptionDef) -> Option<KeyConstraint> {
    match option.option {
        ColumnOption::PrimaryKey(_) => Some(KeyConstraint::PrimaryKey),
        ColumnOption::Unique(_) => Some(KeyConstraint::Unique),
        ColumnOption::ForeignKey(_) => Some(KeyConstraint::ForeignKey),
        _ => None,
    }
}

/// Refuses the first primary key, unique, exclusion or foreign key constraint
/// on a foreign table, which stores no rows to enforce one against.
fn refuse_key_constraints_on_foreign_table(
    create_table: &CreateTable,
    dialect: SqlparserDialect,
) -> Result<(), crate::errors::Error> {
    let on_columns = create_table
        .columns
        .iter()
        .flat_map(|column| &column.options)
        .find_map(column_key_constraint);
    let on_table = || {
        create_table.constraints.iter().find_map(|constraint| {
            match constraint {
                TableConstraint::PrimaryKey(_) | TableConstraint::PrimaryKeyUsingIndex(_) => {
                    Some(KeyConstraint::PrimaryKey)
                }
                TableConstraint::Unique(_) | TableConstraint::UniqueUsingIndex(_) => {
                    Some(KeyConstraint::Unique)
                }
                TableConstraint::ForeignKey(_) => Some(KeyConstraint::ForeignKey),
                TableConstraint::Exclude(_) => Some(KeyConstraint::Exclusion),
                _ => None,
            }
        })
    };
    match on_columns.or_else(on_table) {
        Some(constraint) => {
            Err(crate::errors::Error::ConstraintUnsupportedOnForeignTable {
                table_name: dialect.stored_object_name_last(&create_table.name),
                constraint,
            })
        }
        None => Ok(()),
    }
}

/// The first key an option list repeats, keys compared as PostgreSQL stores
/// them.
fn first_repeated_key<K: AsRef<str>>(keys: &[K]) -> Option<&str> {
    keys.iter().enumerate().find_map(|(at, key)| {
        keys[..at].iter().any(|earlier| earlier.as_ref() == key.as_ref()).then(|| key.as_ref())
    })
}

/// Refuses an `OPTIONS` list the table cannot hold: any on a column of an
/// ordinary table, and one naming a key twice on a foreign table or on one of
/// its columns.
fn refuse_unholdable_foreign_options(
    create_table: &CreateTable,
    source: Option<&ForeignTableSource>,
    dialect: SqlparserDialect,
) -> Result<(), crate::errors::Error> {
    let Some(source) = source else {
        return match create_table
            .columns
            .iter()
            .find(|column| crate::impls::foreign_options_of(column).next().is_some())
        {
            Some(column) => {
                Err(crate::errors::Error::ForeignOptionsOnTableColumn {
                    table_name: dialect.stored_object_name_last(&create_table.name),
                    column_name: dialect.stored_name(&column.name),
                })
            }
            None => Ok(()),
        };
    };
    let repeated = |column_name: Option<&Ident>, option_name: &str| {
        crate::errors::Error::RepeatedForeignOption {
            table_name: dialect.stored_object_name_last(&create_table.name),
            column_name: column_name.map(|name| dialect.stored_name(name)),
            option_name: option_name.to_string(),
        }
    };
    let table_keys: Vec<&str> = source.options().iter().map(|(key, _)| key.as_str()).collect();
    if let Some(key) = first_repeated_key(&table_keys) {
        return Err(repeated(None, key));
    }
    for column in &create_table.columns {
        let keys: Vec<_> = crate::impls::foreign_options_of(column).map(|(key, _)| key).collect();
        if let Some(key) = first_repeated_key(&keys) {
            return Err(repeated(Some(&column.name), key));
        }
    }
    Ok(())
}

/// Whether PostgreSQL refuses `operation` on a foreign table, naming the
/// action.
fn foreign_table_refuses(operation: &AlterTableOperation) -> bool {
    matches!(
        operation,
        AlterTableOperation::EnableRowLevelSecurity
            | AlterTableOperation::DisableRowLevelSecurity
            | AlterTableOperation::ForceRowLevelSecurity
            | AlterTableOperation::NoForceRowLevelSecurity
            | AlterTableOperation::SetLogged
            | AlterTableOperation::SetUnlogged
            | AlterTableOperation::ReplicaIdentity { .. }
            | AlterTableOperation::SetOptionsParens { .. }
            | AlterTableOperation::EnableRule { .. }
            | AlterTableOperation::EnableAlwaysRule { .. }
            | AlterTableOperation::EnableReplicaRule { .. }
            | AlterTableOperation::DisableRule { .. }
    )
}

/// Whether `operation` changes foreign-data wrapper options, which only a
/// foreign table and its columns hold.
fn needs_foreign_table(operation: &AlterTableOperation) -> bool {
    matches!(
        operation,
        AlterTableOperation::GenericOptions { .. }
            | AlterTableOperation::AlterColumn {
                op: AlterColumnOperation::GenericOptions { .. },
                ..
            }
    )
}

/// Refuses `ALTER FOREIGN TABLE` naming a relation of another kind, as
/// PostgreSQL does before any action runs.
///
/// A lone `RENAME COLUMN` is the exception: PostgreSQL treats it under this
/// spelling as under `ALTER TABLE`, whatever kind of relation holds the name,
/// so the `ALTER TABLE` path decides it. A name holding nothing is left to the
/// table path too, which honours `IF EXISTS`.
fn refuse_alter_foreign_table_of_other_kind(
    builder: &ParserDBBuilder,
    alter_table: &AlterTable,
) -> Result<(), crate::errors::Error> {
    if matches!(alter_table.operations.as_slice(), [AlterTableOperation::RenameColumn { .. }]) {
        return Ok(());
    }
    let Some((actual_kind, _)) = builder.relation_reached(&alter_table.name) else {
        return Ok(());
    };
    if actual_kind == ObjectKind::ForeignTable {
        return Ok(());
    }
    Err(crate::errors::Error::RelationKindMismatch {
        object_name: builder.dialect().stored_object_name_last(&alter_table.name),
        expected_kind: ObjectKind::ForeignTable,
        actual_kind,
        context: crate::errors::RelationKindContext::Statement,
    })
}

/// Refuses a `NO INHERIT` check written on a partitioned table.
///
/// PostgreSQL enforces every constraint of a partitioned table on its
/// partitions, so the one spelling that would keep a check from them is
/// refused, written as a table constraint or on a column alike.
fn refuse_no_inherit_constraints_on_partitioned(
    dialect: SqlparserDialect,
    create_table: &CreateTable,
) -> Result<(), crate::errors::Error> {
    if create_table.partition_by.is_none() {
        return Ok(());
    }
    let check_on_table = create_table
        .constraints
        .iter()
        .any(|constraint| matches!(constraint, TableConstraint::Check(check) if check.no_inherit));
    let check_on_column = create_table
        .columns
        .iter()
        .flat_map(|column| &column.options)
        .any(|option| matches!(&option.option, ColumnOption::Check(check) if check.no_inherit));
    if check_on_table || check_on_column {
        return Err(crate::errors::Error::NoInheritCheckOnPartitionedTable {
            table_name: dialect.stored_object_name_last(&create_table.name),
        });
    }
    if create_table.constraints.iter().any(|constraint| {
        matches!(constraint, TableConstraint::NotNull(not_null) if not_null.no_inherit)
    }) {
        return Err(crate::errors::Error::NoInheritNotNullOnPartitionedTable {
            table_name: dialect.stored_object_name_last(&create_table.name),
        });
    }
    Ok(())
}

/// Refuses an unlogged partitioned relation.
fn refuse_unlogged_partitioned(
    table: &CreateTable,
    dialect: SqlparserDialect,
) -> Result<(), crate::errors::Error> {
    if table.unlogged && table.partition_by.is_some() {
        return Err(crate::errors::Error::UnloggedPartitionedTable {
            table_name: dialect.stored_object_name_last(&table.name),
        });
    }
    Ok(())
}

/// Identifies the relation namespace occupied by a table.
fn relation_kind(foreign: bool) -> ObjectKind {
    if foreign { ObjectKind::ForeignTable } else { ObjectKind::Table }
}

/// Refuses conflicting names and inheritance settings for local nullability
/// declarations.
fn refuse_not_null_conflicts(
    create_table: &CreateTable,
    case: IdentifierCase,
    dialect: SqlparserDialect,
) -> Result<(), crate::errors::Error> {
    for column in &create_table.columns {
        NotNullRequirement::new(column, &create_table.constraints, case, dialect)
            .validate(&create_table.name, dialect)?;
    }
    Ok(())
}

/// The local declarations of one column's nullability.
struct NotNullRequirement<'column> {
    column_name: Cow<'column, str>,
    column_name_quoted: bool,
    /// The stored names the declarations give.
    names: Vec<String>,
    no_inherit: bool,
    spellings: usize,
}

impl<'column> NotNullRequirement<'column> {
    /// Reads the declarations before inherited requirements are merged.
    fn new(
        column: &'column ColumnDef,
        constraints: &[TableConstraint],
        case: IdentifierCase,
        dialect: SqlparserDialect,
    ) -> Self {
        let mut names = Vec::new();
        let mut no_inherit = false;
        let mut spellings = 0;
        for option in &column.options {
            if matches!(&option.option, ColumnOption::NotNull) {
                spellings += 1;
                if let Some(name) = &option.name {
                    names.push(dialect.stored_name(name));
                }
            }
        }
        for constraint in constraints {
            let TableConstraint::NotNull(not_null) = constraint else {
                continue;
            };
            if !case_idents_match(&not_null.column, &column.name, case) {
                continue;
            }
            spellings += 1;
            no_inherit |= not_null.no_inherit;
            if let Some(name) = &not_null.name {
                names.push(dialect.stored_name(name));
            }
        }
        Self {
            column_name: Cow::Borrowed(&column.name.value),
            column_name_quoted: column.name.quote_style.is_some(),
            names,
            no_inherit,
            spellings,
        }
    }

    /// Retains local requirements while the column's inherited definition is
    /// merged.
    fn into_owned(self) -> NotNullRequirement<'static> {
        NotNullRequirement {
            column_name: Cow::Owned(self.column_name.into_owned()),
            column_name_quoted: self.column_name_quoted,
            names: self.names,
            no_inherit: self.no_inherit,
            spellings: self.spellings,
        }
    }

    /// Refuses conflicting inheritance settings and names on the table
    /// `table_name`.
    fn validate(
        &self,
        table_name: &ObjectName,
        dialect: SqlparserDialect,
    ) -> Result<(), crate::errors::Error> {
        if self.no_inherit && self.spellings > 1 {
            return Err(crate::errors::Error::ConflictingNoInheritNotNull {
                table_name: dialect.stored_object_name_last(table_name),
                column_name: dialect.stored_spelling(&self.column_name, self.column_name_quoted),
            });
        }
        if let Some((first, second)) = first_repeated_name(&self.names) {
            return Err(crate::errors::Error::ConflictingNotNullConstraintNames {
                table_name: dialect.stored_object_name_last(table_name),
                column_name: dialect.stored_spelling(&self.column_name, self.column_name_quoted),
                first_name: first,
                second_name: second,
            });
        }
        Ok(())
    }
}

/// The first two different written names of one column's `NOT NULL`, in the
/// order the spellings were written, or [`None`] when they agree.
fn first_repeated_name(named: &[String]) -> Option<(String, String)> {
    named
        .iter()
        .find_map(|first| named.iter().find(|second| **second != *first))
        .map(|second| (named[0].clone(), second.clone()))
}

/// Refuses a foreign key joining two tables PostgreSQL keeps apart by how
/// durably it stores them. A temporary table and one that is not may not
/// reference each other, and a permanent table may not reference an unlogged
/// one.
fn refuse_reference_across_storage(
    host: &CreateTable,
    referenced: &CreateTable,
    dialect: SqlparserDialect,
) -> Result<(), crate::errors::Error> {
    if referenced.is_temporary() != host.is_temporary() {
        return Err(crate::errors::Error::ForeignKeyCrossesTemporaryStorage {
            host_table: dialect.stored_object_name_last(&host.name),
            referenced_table: dialect.stored_object_name_last(&referenced.name),
            host_is_temporary: host.is_temporary(),
            host_is_unlogged: host.unlogged,
        });
    }
    if referenced.unlogged && !host.unlogged && !host.is_temporary() {
        return Err(crate::errors::Error::ForeignKeyReferencesUnloggedTable {
            host_table: dialect.stored_object_name_last(&host.name),
            referenced_table: dialect.stored_object_name_last(&referenced.name),
            set_unlogged: None,
        });
    }
    Ok(())
}

/// Qualifies the name of a relation being created with the schema it lands in,
/// answering whether that is the temporary schema. `role` is the role the
/// statement runs as, which `"$user"` on the search path names.
fn place_relation(
    builder: &ParserDBBuilder,
    name: &mut ObjectName,
    temporary: bool,
    object_kind: ObjectKind,
    role: Option<&str>,
) -> Result<bool, crate::errors::Error> {
    // A hand-assembled node may carry no name part, which names nothing to
    // place.
    let Some((relation_name, relation_quoted)) = object_name_last_part(name) else {
        return Ok(temporary);
    };
    let namespaces = builder.namespaces();
    match qualifier_of(name) {
        Qualifier::Named(schema, quoted)
            if namespaces.is_temporary((schema, quoted), builder.identifier_case()) => {}
        Qualifier::Named(schema, quoted)
            if namespaces == Namespaces::PostgreSql
                && identifiers_match(schema, quoted, PG_CATALOG, false) =>
        {
            refuse_system_schema_relation(builder, object_kind, (relation_name, relation_quoted))?;
            return Ok(false);
        }
        Qualifier::Named(schema, quoted) => {
            validate_relation_schema(
                builder,
                Some((schema, quoted)),
                object_kind,
                (relation_name, relation_quoted),
            )?;
            if temporary {
                return Err(crate::errors::Error::TemporaryRelationInPermanentSchema {
                    object_kind,
                    relation_name: builder
                        .dialect()
                        .stored_spelling(relation_name, relation_quoted),
                    schema_name: builder.dialect().stored_spelling(schema, quoted),
                });
            }
            // A database name may be spelled several ways that compare equal,
            // so the name is stored under the spelling `ATTACH` gave it.
            if namespaces == Namespaces::Sqlite
                && let Some(declared) = declared_schema(builder, schema, quoted)
            {
                let declared = schema_ident(declared);
                bind_reference(name, Some(declared));
            }
            return Ok(false);
        }
        Qualifier::RunTime => return Ok(temporary),
        Qualifier::Absent if temporary => {}
        // SQLite creates a permanent object named without a database in
        // `main`, which the model leaves unwritten, whatever the path holds.
        Qualifier::Absent if namespaces == Namespaces::Sqlite => return Ok(false),
        Qualifier::Absent => {
            let qualifier = search_path_qualifier(
                builder,
                object_kind,
                (relation_name, relation_quoted),
                role,
            )?;
            let Some(qualifier) = qualifier else {
                return Ok(false);
            };
            if !is_temporary_schema(&qualifier.value, qualifier.quote_style.is_some()) {
                bind_reference(name, Some(qualifier));
                return Ok(false);
            }
        }
    }
    // One spelling, so every comparison rule reaches it.
    bind_reference(name, Some(Ident::new(namespaces.temporary_schema())));
    Ok(true)
}

/// The identifier spelling a schema the way the catalog holds it.
fn schema_ident(schema: &Schema) -> Ident {
    if schema.is_quoted() {
        Ident::with_quote('"', schema.name())
    } else {
        Ident::new(schema.name())
    }
}

/// Replaces a reference's qualifier, keeping the identifier it names as
/// written.
fn bind_reference(reference: &mut ObjectName, qualifier: Option<Ident>) {
    let Some(name) = reference.0.pop() else {
        return;
    };
    reference.0.clear();
    reference.0.extend(qualifier.map(ObjectNamePart::Identifier));
    reference.0.push(name);
}

/// The qualifier a relation name is stored under, if any.
fn stored_qualifier(name: &ObjectName) -> Option<Ident> {
    match name.0.as_slice() {
        [.., ObjectNamePart::Identifier(schema), _] => Some(schema.clone()),
        _ => None,
    }
}

/// The qualifier a view is stored under, if any.
fn stored_view_qualifier<V: ViewLike>(view: &V) -> Option<Ident> {
    view.view_schema().map(|schema| {
        if view.view_schema_is_quoted() {
            Ident::with_quote('"', schema)
        } else {
            Ident::new(schema)
        }
    })
}

/// Where an index a statement names is stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IndexSlot {
    /// At this position among the indexes on tables.
    Table(usize),
    /// At this position among the indexes on materialized views.
    MaterializedView(usize),
}

/// The relation a reference reached when the statement holding it ran.
struct BoundRelation {
    /// Qualifier that relation is stored under.
    qualifier: Option<Ident>,
    /// Whether it lives in the session's temporary schema.
    temporary: bool,
}

/// What a foreign key keeps of the table its target reaches when the key is
/// declared.
struct ForeignKeyBinding {
    /// Qualifier that table is stored under.
    qualifier: Option<Ident>,
    /// The table's primary key columns, read only for a key naming none and
    /// left unread when that key is deferrable, which no foreign key reads.
    referred_columns: Option<Vec<Ident>>,
}

impl ForeignKeyBinding {
    /// Reads what `foreign_key` keeps of `target`, the table it reaches in
    /// `builder`.
    fn of(
        builder: &ParserDBBuilder,
        target: &CreateTable,
        foreign_key: &ForeignKeyConstraint,
        primary_key_valid: bool,
    ) -> Self {
        Self {
            qualifier: builder
                .binding_qualifier(&foreign_key.foreign_table, stored_qualifier(&target.name)),
            referred_columns: if foreign_key.referred_columns.is_empty()
                && primary_key_valid
                && !has_deferrable_primary_key(target)
            {
                primary_key_columns(target, builder.identifier_case())
            } else {
                None
            },
        }
    }

    /// Writes the binding into `foreign_key`, fixing its columns the way
    /// `confkey` does.
    fn apply(self, foreign_key: &mut ForeignKeyConstraint) {
        bind_reference(&mut foreign_key.foreign_table, self.qualifier);
        if let Some(referred_columns) = self.referred_columns {
            foreign_key.referred_columns = referred_columns;
        }
    }
}

/// Binds every foreign key in `node` to the table it reaches now, the node
/// itself included, leaving one reaching nothing for the key check to refuse.
/// A dialect binding keys on use fixes only the schema each is looked up in.
///
/// # Errors
///
/// Returns the error [`bind_to_host_schema`] raises for a key of `node`.
fn bind_foreign_key_targets(
    builder: &ParserDBBuilder,
    node: &mut CreateTable,
) -> Result<(), crate::errors::Error> {
    if builder.dialect().variant().binds_foreign_keys_on_use() {
        let host_table = node.name.to_string();
        let host_qualifier = stored_qualifier(&node.name);
        for foreign_key in foreign_keys_of_mut(node) {
            bind_to_host_schema(&host_table, host_qualifier.clone(), foreign_key)?;
        }
        return Ok(());
    }
    let case = builder.identifier_case();
    let bindings: Vec<Option<ForeignKeyBinding>> = foreign_keys_of(node)
        .map(|foreign_key| {
            let referenced =
                object_name_last_part(&foreign_key.foreign_table).map_or("", |(name, _)| name);
            resolve_table_object_name_on_search_path_in_iter(
                builder.dialect().variant(),
                builder.namespaces(),
                builder
                    .tables_named(referenced)
                    .map(|(table, _, _)| table.as_ref())
                    .chain(core::iter::once(&*node)),
                &foreign_key.foreign_table,
                || builder.search_path(),
                case,
                |key| builder.relation_key_is_held(key, case),
            )
            .ok()
            .flatten()
            .map(|table| {
                let primary_key_valid = referenced_keys::primary_key_is_valid(builder, table);
                ForeignKeyBinding::of(builder, table, foreign_key, primary_key_valid)
            })
        })
        .collect();
    for (foreign_key, binding) in foreign_keys_of_mut(node).zip(bindings) {
        if let Some(binding) = binding {
            binding.apply(foreign_key);
        }
    }
    Ok(())
}

/// Qualifies a foreign key target with `host_qualifier`, the schema of the
/// table `host_table` declaring the key, which is where SQLite looks the
/// target up.
///
/// # Errors
///
/// Returns [`crate::errors::Error::QualifiedForeignKeyTarget`] for a target
/// already qualified with a schema, which SQLite's foreign key clause does not
/// accept.
fn bind_to_host_schema(
    host_table: &str,
    host_qualifier: Option<Ident>,
    foreign_key: &mut ForeignKeyConstraint,
) -> Result<(), crate::errors::Error> {
    let [_] = foreign_key.foreign_table.0.as_slice() else {
        return Err(crate::errors::Error::QualifiedForeignKeyTarget {
            host_table: host_table.to_string(),
            referenced_table: SqlparserDialect::SQLite
                .stored_object_name(&foreign_key.foreign_table),
        });
    };
    bind_reference(&mut foreign_key.foreign_table, host_qualifier);
    Ok(())
}

/// The schema qualifier the search path selects for an object name written
/// without one, or [`None`] when the path selects the default schema, which
/// this model leaves unwritten.
///
/// PostgreSQL creates in the first schema on the path that exists, so the walk
/// passes an entry naming nothing and takes the next. An entry spelled empty
/// names no schema, so it is passed over like one naming a schema the input
/// never creates. The temporary schema always exists, so an entry naming it
/// selects it, and so does `pg_catalog`. `"$user"` names the schema called
/// after `role`, the role the statement runs as, and nothing while that role
/// is unnamed.
///
/// # Errors
///
/// Returns
/// [`NoSchemaSelectedForRelation`](crate::errors::Error::NoSchemaSelectedForRelation)
/// when no entry selects a schema, and
/// [`SystemSchemaRelationRefused`](crate::errors::Error::SystemSchemaRelationRefused)
/// when `pg_catalog` is selected for a relation.
fn search_path_qualifier(
    builder: &ParserDBBuilder,
    object_kind: crate::errors::ObjectKind,
    relation_name: (&str, bool),
    role: Option<&str>,
) -> Result<Option<Ident>, crate::errors::Error> {
    for (entry, quoted) in builder.search_path().filter(|(entry, _)| !entry.is_empty()) {
        if identifiers_match(entry, quoted, "public", false) {
            if builder.has_public_schema() {
                return Ok(None);
            }
            continue;
        }
        if is_temporary_schema(entry, quoted) {
            return Ok(Some(Ident::new(TEMPORARY_SCHEMA)));
        }
        if identifiers_match(entry, quoted, PG_CATALOG, false) {
            refuse_system_schema_relation(builder, object_kind, relation_name)?;
            return Ok(Some(Ident::new(PG_CATALOG)));
        }
        let (entry, quoted) = match (entry, role) {
            ("$user", Some(role)) => (role, true),
            ("$user", None) => continue,
            named => (named.0, quoted),
        };
        if let Some(schema) = declared_schema(builder, entry, quoted) {
            // The catalog spelling wins over the one the path used, since the
            // two only differ where quoting makes them the same name anyway.
            return Ok(Some(schema_ident(schema)));
        }
    }
    Err(crate::errors::Error::NoSchemaSelectedForRelation {
        object_kind,
        relation_name: builder.dialect().stored_spelling(relation_name.0, relation_name.1),
    })
}

/// Refuses a relation created in `pg_catalog`, which PostgreSQL refuses to
/// every role while it lets a superuser create a function or a domain there.
fn refuse_system_schema_relation(
    builder: &ParserDBBuilder,
    object_kind: crate::errors::ObjectKind,
    relation_name: (&str, bool),
) -> Result<(), crate::errors::Error> {
    if matches!(object_kind, ObjectKind::Function | ObjectKind::Domain | ObjectKind::Operator) {
        return Ok(());
    }
    Err(crate::errors::Error::SystemSchemaRelationRefused {
        object_kind,
        relation_name: builder.dialect().stored_spelling(relation_name.0, relation_name.1),
    })
}

/// The first of `names` an earlier one already takes, each name with its
/// quote state, compared in the form `case` compares names under.
fn first_repeated_column<'a>(
    mut names: impl Iterator<Item = (&'a str, bool)>,
    case: IdentifierCase,
) -> Option<(&'a str, bool)> {
    let mut compared = BTreeSet::new();
    names.find(|&(name, quoted)| !compared.insert(case.compared_form(name, quoted)))
}

/// Checks that a table declares no column name twice.
fn validate_distinct_columns(
    create_table: &CreateTable,
    case: IdentifierCase,
    dialect: SqlparserDialect,
) -> Result<(), crate::errors::Error> {
    let names = create_table
        .columns
        .iter()
        .map(|column| (column.name.value.as_str(), column.name.quote_style.is_some()));
    match first_repeated_column(names, case) {
        Some((column_name, quoted)) => {
            Err(crate::errors::Error::ColumnAlreadyExists {
                table_name: dialect.stored_object_name_last(&create_table.name),
                column_name: dialect.stored_spelling(column_name, quoted),
                declaration: true,
            })
        }
        None => Ok(()),
    }
}

/// A schema qualifier together with whether it was quoted.
type SchemaQualifier<'a> = Option<(&'a str, bool)>;

/// Returns the schema qualifier of a table, if it carries one.
fn table_schema_qualifier(table: &CreateTable) -> SchemaQualifier<'_> {
    table.table_schema().map(|schema| (schema, table.table_schema_is_quoted()))
}

/// Returns whether two qualifiers name the same schema, reading a missing one
/// as the default schema, which is the allowance the table store already
/// makes when it refuses a lookup ambiguity.
fn schema_qualifiers_match(
    namespaces: Namespaces,
    left: SchemaQualifier<'_>,
    right: SchemaQualifier<'_>,
    case: IdentifierCase,
) -> bool {
    match (left, right) {
        (None, None) => true,
        (Some((left, left_quoted)), Some((right, right_quoted))) => {
            case.identifiers_match(left, left_quoted, right, right_quoted)
        }
        (Some((schema, quoted)), None) | (None, Some((schema, quoted))) => {
            case.identifiers_match(schema, quoted, namespaces.default_schema(), false)
        }
    }
}

/// Returns the name a `UNIQUE` or `PRIMARY KEY` column option was declared
/// with, which PostgreSQL gives to the index behind it.
///
/// sqlparser keeps the name on the option rather than inside the constraint it
/// wraps, so the inline spelling has to be read here while the table-constraint
/// spelling carries its own.
fn column_constraint_index_name(option: &ColumnOptionDef) -> Option<&Ident> {
    matches!(option.option, ColumnOption::Unique(_) | ColumnOption::PrimaryKey(_))
        .then_some(option.name.as_ref())
        .flatten()
}

/// Every name a table node puts into the relation pool of its schema: its own,
/// and the name of each `UNIQUE` or `PRIMARY KEY` constraint, whose backing
/// index PostgreSQL creates under that name.
fn relation_names_of(create_table: &CreateTable) -> Vec<(ObjectKind, &Ident)> {
    let mut names = Vec::new();
    if let Some(ObjectNamePart::Identifier(table_name)) = create_table.name.0.last() {
        names.push((ObjectKind::Table, table_name));
    }
    let inline = create_table
        .columns
        .iter()
        .flat_map(|column| column.options.iter())
        .filter_map(column_constraint_index_name);
    let declared = create_table.constraints.iter().filter_map(|constraint| {
        match constraint {
            TableConstraint::Unique(unique) => unique.name.as_ref().or(unique.index_name.as_ref()),
            TableConstraint::PrimaryKey(primary_key) => {
                primary_key.name.as_ref().or(primary_key.index_name.as_ref())
            }
            _ => None,
        }
    });
    names.extend(inline.chain(declared).map(|name| (ObjectKind::UniqueIndex, name)));
    names
}

/// Skips an occupied index name under `IF NOT EXISTS` or refuses its conflict.
fn skip_existing_index(
    builder: &ParserDBBuilder,
    name: Option<&ObjectName>,
    schema: SchemaQualifier<'_>,
    if_not_exists: bool,
) -> Result<bool, crate::errors::Error> {
    let Some(index_name) = name.and_then(object_name_last_identifier) else {
        return Ok(false);
    };
    let Some(conflicting_kind) = relation_name_holder(builder, index_name, schema, None) else {
        return Ok(false);
    };
    if if_not_exists {
        return Ok(true);
    }
    Err(crate::errors::Error::RelationNameAlreadyTaken {
        object_kind: ObjectKind::Index,
        conflicting_kind,
        object_name: builder.dialect().stored_name(index_name),
        type_collision: false,
    })
}

/// Refuses a qualifier on the name of `create_index` naming a schema other
/// than `schema`, the one its relation `relation_name` is in, since an index
/// lives in its relation's schema.
///
/// # Errors
///
/// Returns [`crate::errors::Error::IndexInAnotherSchema`] when the qualifier
/// names another schema.
fn refuse_index_in_another_schema(
    create_index: &CreateIndex,
    relation_name: impl FnOnce() -> String,
    schema: SchemaQualifier<'_>,
    namespaces: Namespaces,
    case: IdentifierCase,
    dialect: SqlparserDialect,
) -> Result<(), crate::errors::Error> {
    let Some(name) = create_index.name.as_ref() else {
        return Ok(());
    };
    let Some(written) = qualifier_of(name).named() else {
        return Ok(());
    };
    if schema_qualifiers_match(namespaces, Some(written), schema, case) {
        return Ok(());
    }
    Err(crate::errors::Error::IndexInAnotherSchema {
        index_name: dialect.stored_object_name_last(name),
        schema_name: dialect.stored_spelling(written.0, written.1),
        table_name: relation_name(),
    })
}

/// Returns whether an index holds `name` in `schema`. An index takes its schema
/// from the table it is on.
fn index_holds_name<A>(
    index: &TableAttribute<CreateTable, A>,
    name: &Ident,
    schema: SchemaQualifier<'_>,
    namespaces: Namespaces,
    case: IdentifierCase,
) -> bool
where
    TableAttribute<CreateTable, A>: IndexLike,
{
    IndexLike::name(index).is_some_and(|candidate| {
        case.identifiers_match(
            candidate,
            index.name_is_quoted(),
            name.value.as_str(),
            name.quote_style.is_some(),
        )
    }) && schema_qualifiers_match(namespaces, table_schema_qualifier(index.table()), schema, case)
}

/// Returns the kind of index already holding `name` in `schema`, if any,
/// whether it came from a `CREATE INDEX` on a table or a materialized view or
/// from a named `UNIQUE` or `PRIMARY KEY` constraint.
fn index_name_holder(
    builder: &ParserDBBuilder,
    name: &Ident,
    schema: SchemaQualifier<'_>,
) -> Option<ObjectKind> {
    standalone_index_name_holder(builder, name, schema)
        .or_else(|| constraint_index_name_holder(builder, name, schema, None))
}

/// Finds a named index created independently of a table constraint.
fn standalone_index_name_holder(
    builder: &ParserDBBuilder,
    name: &Ident,
    schema: SchemaQualifier<'_>,
) -> Option<ObjectKind> {
    let namespaces = builder.namespaces();
    let case = builder.identifier_case();
    if builder
        .indices()
        .named(&name.value)
        .any(|(index, _)| index_holds_name(index, name, schema, namespaces, case))
        || builder.materialized_view_indices().named(&name.value).any(|(index, _)| {
            materialized_view_indexes::holds_name(
                index,
                (name.value.as_str(), name.quote_style.is_some()),
                schema,
                namespaces,
                case,
            )
        })
    {
        return Some(ObjectKind::Index);
    }
    None
}

/// Finds the index of a named primary key or unique constraint.
fn constraint_index_name_holder(
    builder: &ParserDBBuilder,
    name: &Ident,
    schema: SchemaQualifier<'_>,
    excluded: Option<&CreateTable>,
) -> Option<ObjectKind> {
    let namespaces = builder.namespaces();
    let case = builder.identifier_case();
    builder
        .unique_indices()
        .named(&name.value)
        .any(|(index, _)| {
            !excluded.is_some_and(|table| core::ptr::eq(index.table(), table))
                && index_holds_name(index, name, schema, namespaces, case)
        })
        .then_some(ObjectKind::UniqueIndex)
}

/// Returns the kind of view already holding `name` in `schema`, if any.
fn view_name_holder(
    builder: &ParserDBBuilder,
    name: &Ident,
    schema: SchemaQualifier<'_>,
) -> Option<ObjectKind> {
    let namespaces = builder.namespaces();
    let case = builder.identifier_case();
    if builder
        .views_named(&name.value)
        .any(|(view, _, _)| view_holds_name(view.as_ref(), name, schema, namespaces, case))
    {
        return Some(ObjectKind::View);
    }
    builder
        .materialized_views_named(&name.value)
        .any(|(view, _, _)| view_holds_name(view.as_ref(), name, schema, namespaces, case))
        .then_some(ObjectKind::MaterializedView)
}

/// Returns whether a stored view answers `name` in `schema`.
fn view_holds_name<V: ViewLike>(
    view: &V,
    name: &Ident,
    schema: SchemaQualifier<'_>,
    namespaces: Namespaces,
    case: IdentifierCase,
) -> bool {
    case.identifiers_match(
        view.view_name(),
        view.view_name_is_quoted(),
        name.value.as_str(),
        name.quote_style.is_some(),
    ) && schema_qualifiers_match(
        namespaces,
        view.view_schema().map(|value| (value, view.view_schema_is_quoted())),
        schema,
        case,
    )
}

/// Returns the kind of a sequence already holding `name` in `schema`, if one
/// does.
fn sequence_name_holder(
    builder: &ParserDBBuilder,
    name: &Ident,
    schema: SchemaQualifier<'_>,
) -> Option<ObjectKind> {
    let case = builder.identifier_case();
    builder
        .sequences_named(&name.value)
        .any(|(sequence, _)| {
            case.identifiers_match(
                sequence.sequence_name(),
                sequence.sequence_name_is_quoted(),
                name.value.as_str(),
                name.quote_style.is_some(),
            ) && schema_qualifiers_match(
                builder.namespaces(),
                sequence
                    .sequence_schema()
                    .map(|value| (value, sequence.sequence_schema_is_quoted())),
                schema,
                case,
            )
        })
        .then_some(ObjectKind::Sequence)
}

/// Returns the kind of relation already holding `name` in `schema`, if any.
///
/// Tables and foreign tables in a schema, views and materialized views over
/// them, sequences, and indexes on tables and materialized views all share one
/// pool of names. A relation the caller is about to replace has to be out of
/// the stores before this is asked.
fn relation_name_holder(
    builder: &ParserDBBuilder,
    name: &Ident,
    schema: SchemaQualifier<'_>,
    excluded: Option<&CreateTable>,
) -> Option<ObjectKind> {
    non_constraint_relation_name_holder(builder, name, schema)
        .or_else(|| constraint_index_name_holder(builder, name, schema, excluded))
        .or_else(|| {
            constraint_names::index_name_held(builder, name, schema)
                .then_some(ObjectKind::UniqueIndex)
        })
}

/// Finds a schema relation whose name is independent of a table constraint.
fn non_constraint_relation_name_holder(
    builder: &ParserDBBuilder,
    name: &Ident,
    schema: SchemaQualifier<'_>,
) -> Option<ObjectKind> {
    let case = builder.identifier_case();
    let table = builder.tables_named(&name.value).find(|(table, _, _)| {
        case.identifiers_match(
            table.table_name(),
            table.table_name_is_quoted(),
            name.value.as_str(),
            name.quote_style.is_some(),
        ) && schema_qualifiers_match(
            builder.namespaces(),
            table_schema_qualifier(table),
            schema,
            case,
        )
    });
    if let Some((_, metadata, _)) = table {
        return Some(if SqlparserProfile::is_foreign_table(metadata) {
            ObjectKind::ForeignTable
        } else {
            ObjectKind::Table
        });
    }
    view_name_holder(builder, name, schema)
        .or_else(|| sequence_name_holder(builder, name, schema))
        .or_else(|| standalone_index_name_holder(builder, name, schema))
        // Of the user-defined types only a composite takes a relation name.
        .or_else(|| user_defined_types::composite_name_holder(builder, name, schema))
}

/// The relation names checked at one creation phase.
#[derive(Clone, Copy)]
enum RelationNamePhase {
    /// The table and its indexes together.
    All,
    /// The table before expression binding.
    Table,
    /// Constraint-backed indexes after operator-class selection.
    Indexes,
}

/// Checks that nothing in the schema of a table node already holds a name the
/// node introduces, neither the table name itself nor a constraint-backed index
/// name, and that the node does not repeat one of its own.
///
/// One table name against another of the same kind is left to the builder,
/// which refuses it as a lookup ambiguity and names both spellings.
fn validate_relation_names(
    builder: &ParserDBBuilder,
    create_table: &CreateTable,
    table_kind: ObjectKind,
    phase: RelationNamePhase,
) -> Result<(), crate::errors::Error> {
    let schema = table_schema_qualifier(create_table);
    let table_name = object_name_last_identifier(&create_table.name)
        .ok_or(crate::errors::Error::UnnamedObject { object_kind: table_kind })?;
    let table_names = [(table_kind, table_name)];
    let introduced: Cow<'_, [(ObjectKind, &Ident)]> = match phase {
        RelationNamePhase::Table => Cow::Borrowed(&table_names),
        RelationNamePhase::All | RelationNamePhase::Indexes => {
            Cow::Owned(
                relation_names_of(create_table)
                    .into_iter()
                    .map(|(kind, name)| {
                        (if kind == ObjectKind::Table { table_kind } else { kind }, name)
                    })
                    .collect(),
            )
        }
    };

    for (position, (object_kind, name)) in introduced.iter().enumerate() {
        if matches!(phase, RelationNamePhase::Indexes) && *object_kind == table_kind {
            continue;
        }
        let holder = relation_name_holder(
            builder,
            name,
            schema,
            matches!(phase, RelationNamePhase::Indexes).then_some(create_table),
        );
        let against_stores = match holder {
            Some(holder) if holder == *object_kind && *object_kind == table_kind => None,
            holder => holder,
        }
        // The row type shares the pool of type names with domains and user-defined types.
        .or_else(|| {
            (*object_kind == table_kind)
                .then(|| domains::domain_or_user_type_holder(builder, name, schema))
                .flatten()
        });
        let conflicting_kind = introduced[..position]
            .iter()
            .find(|(_, earlier)| idents_match(earlier, name))
            .map(|(earlier_kind, _)| *earlier_kind)
            .or(against_stores);
        if let Some(conflicting_kind) = conflicting_kind {
            return Err(crate::errors::Error::RelationNameAlreadyTaken {
                object_kind: *object_kind,
                conflicting_kind,
                object_name: builder.dialect().stored_name(name),
                type_collision: matches!(conflicting_kind, ObjectKind::Type | ObjectKind::Domain)
                    && holder.is_none(),
            });
        }
    }
    Ok(())
}

/// Checks that every plain column an index names is declared by its table and,
/// where the dialect refuses it, that no entry repeats an earlier one, each
/// entry checked in turn as MySQL does.
///
/// Entries that are expressions rather than plain columns name no single
/// column, so they are left alone, matching how an index-shaped constraint is
/// checked.
fn validate_index_columns(
    columns: &[IndexColumn],
    include: &[Ident],
    create_table: &CreateTable,
    builder: &ParserDBBuilder,
) -> Result<(), crate::errors::Error> {
    let case = builder.identifier_case();
    let refuses_repeats = refuses_repeated_index_columns(builder.dialect().variant());
    for (position, column) in columns.iter().enumerate() {
        if let Expr::Identifier(name) = &column.column.expr {
            validate_declared_column(
                name,
                create_table,
                builder,
                crate::errors::ColumnLookupSite::Column,
            )?;
        }
        if refuses_repeats && let Some(name) = repeated_key_column(columns, position, case) {
            return Err(repeated_index_column(create_table, name));
        }
    }
    Ok(validate_include_columns(
        include,
        create_table,
        builder,
        crate::errors::ColumnLookupSite::Column,
    )?)
}

/// Whether the dialect refuses a primary key or unique constraint naming one
/// column twice, as PostgreSQL and MySQL do while SQLite keeps it.
fn refuses_repeated_key_columns(dialect: SqlparserDialect) -> bool {
    matches!(dialect, SqlparserDialect::PostgreSql | SqlparserDialect::MySql)
}

/// Whether the dialect refuses an index naming one column twice, as MySQL
/// does while PostgreSQL stores the column twice.
fn refuses_repeated_index_columns(dialect: SqlparserDialect) -> bool {
    dialect == SqlparserDialect::MySql
}

/// The entry at `position` of a key when an earlier entry names the same
/// column, names compared as they are stored. An expression names no column
/// and so repeats none.
fn repeated_key_column(
    columns: &[IndexColumn],
    position: usize,
    case: IdentifierCase,
) -> Option<&Ident> {
    let Expr::Identifier(name) = &columns[position].column.expr else {
        return None;
    };
    columns[..position]
        .iter()
        .any(|earlier| {
            matches!(&earlier.column.expr, Expr::Identifier(earlier) if case_idents_match(earlier, name, case))
        })
        .then_some(name)
}

/// The first entry of a key that repeats an earlier one, looking through the
/// whole key.
fn first_repeated_key_column(columns: &[IndexColumn], case: IdentifierCase) -> Option<&Ident> {
    (0..columns.len()).find_map(|position| repeated_key_column(columns, position, case))
}

/// The refusal of an index on `create_table` naming the column `name` twice.
fn repeated_index_column(create_table: &CreateTable, name: &Ident) -> crate::errors::Error {
    crate::errors::Error::RepeatedIndexColumn {
        table_name: create_table.name.to_string(),
        column_name: name.value.clone(),
    }
}

/// The token that cannot continue a primary-key column name.
fn invalid_primary_key_token(expression: &Expr) -> Result<String, ParserError> {
    use sqlparser::tokenizer::{Token, Tokenizer};
    let written = expression.to_string();
    let tokens = Tokenizer::new(&sqlparser::dialect::PostgreSqlDialect {}, &written)
        .tokenize()
        .map_err(|error| ParserError::TokenizerError(error.to_string()))?;
    let mut tokens = tokens.into_iter().filter(|token| !matches!(token, Token::Whitespace(_)));
    let first = tokens.next().ok_or(ParserError::ParserError(written))?;
    let token = if matches!(&first, Token::Word(word) if !matches!(word.keyword, sqlparser::keywords::Keyword::TRUE | sqlparser::keywords::Keyword::FALSE | sqlparser::keywords::Keyword::NULL | sqlparser::keywords::Keyword::CASE | sqlparser::keywords::Keyword::CAST | sqlparser::keywords::Keyword::ARRAY))
    {
        tokens.next().unwrap_or(first)
    } else {
        first
    };
    Ok(token.to_string())
}

/// Reads a primary-key entry consisting of one column identifier.
fn primary_key_column<'expression>(
    expression: &'expression Expr,
    table: &CreateTable,
    dialect: crate::impls::SqlparserDialect,
) -> Result<&'expression Ident, crate::errors::Error> {
    match expression {
        Expr::Identifier(column) => Ok(column),
        _ => {
            Err(crate::errors::Error::InvalidPrimaryKey {
                table_name: dialect.stored_object_name_last(&table.name),
                written_token: invalid_primary_key_token(expression)?,
                reason: format!(
                    "primary key entries must be plain columns, found expression `{expression}`"
                ),
            })
        }
    }
}

/// Checks that every column an `INCLUDE` list names is declared by its table,
/// for an index and for the key constraint backing one alike.
fn validate_include_columns(
    include: &[Ident],
    create_table: &CreateTable,
    builder: &ParserDBBuilder,
    site: crate::errors::ColumnLookupSite,
) -> Result<(), LookupError> {
    include.iter().try_for_each(|name| validate_declared_column(name, create_table, builder, site))
}

/// Checks that `create_table` declares the column `name` spells.
fn validate_declared_column(
    name: &Ident,
    create_table: &CreateTable,
    builder: &ParserDBBuilder,
    site: crate::errors::ColumnLookupSite,
) -> Result<(), LookupError> {
    if NamedColumn::of(name, builder.identifier_case()).declared_by(create_table) {
        Ok(())
    } else {
        Err(LookupError::ColumnNotFound {
            table_name: builder.dialect().stored_object_name_last(&create_table.name),
            column_name: builder.dialect().stored_name(name),
            site,
        })
    }
}

/// Enforces [`AccessResolution::ClosedWorld`] on one `GRANT` or `REVOKE`: every
/// relation target names a table, a view or a sequence, and every grantee
/// names a role, that the input has created up to this statement, or
/// `pg_database_owner`.
///
/// The two statements carry the same targets and the database answers for them
/// alike, reporting an absent relation before an absent role, which is the
/// order here. A view or a sequence is a legal target of the table spelling:
/// granting on one is ordinary PostgreSQL.
fn validate_access_targets_against_builder(
    builder: &ParserDBBuilder,
    grantees: &[Grantee],
    objects: Option<&GrantObjects>,
) -> Result<(), crate::errors::Error> {
    match objects {
        Some(GrantObjects::Tables(tables)) => {
            for table_obj in tables {
                if builder.resolve_table_object_name(table_obj)?.is_none()
                    && views::holds_view(builder, table_obj).is_none()
                    && !sequences::holds_sequence(builder, table_obj)
                {
                    if let Some(schema_name) =
                        missing_schema::missing_schema_name(builder, table_obj)
                    {
                        return Err(crate::errors::Error::SchemaNotFound { schema_name });
                    }
                    if let Some(refusal) = ungrantable_relation(builder, table_obj) {
                        return Err(refusal);
                    }
                    return Err(crate::errors::Error::TableNotFoundForGrant {
                        table_name: builder.dialect().stored_object_name(table_obj),
                    });
                }
            }
        }
        Some(GrantObjects::Sequences(names))
            if builder.dialect().variant() == SqlparserDialect::PostgreSql =>
        {
            for name in names {
                validate_sequence_target(builder, name)?;
            }
        }
        Some(
            GrantObjects::Schemas(schemas)
            | GrantObjects::AllTablesInSchema { schemas }
            | GrantObjects::AllSequencesInSchema { schemas },
        ) => missing_schema::refuse_missing_schemas(builder, schemas)?,
        _ => {}
    }

    for grantee in grantees {
        let Some(grantee_ident) = grantee_role_ident(grantee) else {
            continue;
        };

        let role_exists =
            builder.roles().any(|(role, _)| role_matches_lookup_ident(role, grantee_ident))
                || names_pg_database_owner(builder.dialect().variant(), grantee_ident);
        if !role_exists {
            return Err(crate::errors::Error::RoleNotFoundForGrant {
                role_name: builder.dialect().stored_name(grantee_ident),
            });
        }
    }

    Ok(())
}

/// The refusal PostgreSQL gives a grant naming an index or a composite type,
/// `None` when `name` reaches neither.
fn ungrantable_relation(
    builder: &ParserDBBuilder,
    name: &ObjectName,
) -> Option<crate::errors::Error> {
    match builder.relation_reached(name)?.0 {
        ObjectKind::Index | ObjectKind::UniqueIndex => {
            Some(crate::errors::Error::GrantOnIndex {
                index_name: builder.dialect().stored_object_name_last(name),
            })
        }
        ObjectKind::Type => {
            Some(crate::errors::Error::GrantOnCompositeType {
                type_name: builder.dialect().stored_object_name_last(name),
            })
        }
        _ => None,
    }
}

/// Refuses a grant `ON SEQUENCE` whose `name` reaches no sequence.
///
/// # Errors
///
/// Returns the refusal of [`ungrantable_relation`],
/// [`RelationKindMismatch`](crate::errors::Error::RelationKindMismatch) for a
/// name another relation holds, and
/// [`SchemaNotFound`](crate::errors::Error::SchemaNotFound) or
/// [`SequenceNotFoundForGrant`](crate::errors::Error::SequenceNotFoundForGrant)
/// for one nothing holds, unless an extension may have created it.
fn validate_sequence_target(
    builder: &ParserDBBuilder,
    name: &ObjectName,
) -> Result<(), crate::errors::Error> {
    if sequences::holds_sequence(builder, name) {
        return Ok(());
    }
    if let Some(refusal) = ungrantable_relation(builder, name) {
        return Err(refusal);
    }
    if let Some((actual_kind, _)) = builder.relation_reached(name) {
        return Err(crate::errors::Error::RelationKindMismatch {
            object_name: builder.dialect().stored_object_name_last(name),
            expected_kind: ObjectKind::Sequence,
            actual_kind,
            context: crate::errors::RelationKindContext::Statement,
        });
    }
    if !extensions::holds_only_plpgsql(builder.extensions()) {
        return Ok(());
    }
    if let Some(schema_name) = missing_schema::missing_schema_name(builder, name) {
        return Err(crate::errors::Error::SchemaNotFound { schema_name });
    }
    Err(crate::errors::Error::SequenceNotFoundForGrant {
        sequence_name: builder.dialect().stored_object_name(name),
    })
}

/// The names reserved by the stored table's installed constraints.
fn recorded_constraint_names<'builder>(
    builder: &'builder ParserDBBuilder,
    stored: &StoredTable,
) -> &'builder [crate::structs::metadata::RecordedConstraintName] {
    let case = builder.identifier_case();
    builder
        .tables_named(&stored.name)
        .find(|(table, _, _)| stored.matches(table, case))
        .map_or(&[], |(_, metadata, _)| metadata.recorded_constraint_names())
}

/// The name the statement wrote for a table constraint.
fn table_constraint_name(constraint: &TableConstraint) -> Option<&Ident> {
    match constraint {
        TableConstraint::Unique(unique) => unique.name.as_ref().or(unique.index_name.as_ref()),
        TableConstraint::PrimaryKey(pk) => pk.name.as_ref().or(pk.index_name.as_ref()),
        TableConstraint::ForeignKey(fk) => fk.name.as_ref(),
        TableConstraint::Check(check) => check.name.as_ref(),
        TableConstraint::Index(index) => index.name.as_ref(),
        TableConstraint::FulltextOrSpatial(index) => index.opt_index_name.as_ref(),
        // Written without a name, it takes the name of the index it adopts.
        TableConstraint::PrimaryKeyUsingIndex(using_index)
        | TableConstraint::UniqueUsingIndex(using_index) => {
            Some(using_index.name.as_ref().unwrap_or(&using_index.index_name))
        }
        TableConstraint::Exclude(exclude) => exclude.name.as_ref(),
        TableConstraint::NotNull(not_null) => not_null.name.as_ref(),
    }
}

fn table_constraint_has_name(constraint: &TableConstraint, name: &Ident) -> bool {
    table_constraint_name(constraint).is_some_and(|declared| {
        identifiers_match(
            declared.value.as_str(),
            declared.quote_style.is_some(),
            name.value.as_str(),
            name.quote_style.is_some(),
        )
    })
}

/// Whether an index-shaped constraint names the column among its own.
fn table_constraint_covers_column(constraint: &TableConstraint, column: &NamedColumn) -> bool {
    let columns = match constraint {
        TableConstraint::PrimaryKey(primary_key) => &primary_key.columns,
        TableConstraint::Unique(unique) => &unique.columns,
        _ => return false,
    };
    plain_column_names(columns).iter().any(|named| column.matches(named))
}

/// Whether a named option written on a column is a constraint at all.
///
/// PostgreSQL lets `CONSTRAINT name` precede a `DEFAULT` or a `NULL` and then
/// records nothing for it, so a `DROP CONSTRAINT` naming one of those is
/// refused. Every other option it accepts a name for becomes a constraint,
/// `NOT NULL` included since PostgreSQL 18 records that as one of its own.
fn column_option_is_constraint(option: &ColumnOption) -> bool {
    matches!(
        option,
        ColumnOption::Check(_)
            | ColumnOption::Unique(_)
            | ColumnOption::PrimaryKey(_)
            | ColumnOption::ForeignKey(_)
            | ColumnOption::NotNull
    )
}

/// Whether the column already states that it must hold a value.
fn states_not_null(column: &ColumnDef) -> bool {
    column.options.iter().any(|option| matches!(option.option, ColumnOption::NotNull))
}

/// The table-level `NOT NULL` the node holds on `column`, if the constraint
/// list names one for it under `case`.
pub(crate) fn table_not_null<'node>(
    node: &'node CreateTable,
    column: &Ident,
    case: IdentifierCase,
) -> Option<&'node NotNullConstraint> {
    node.constraints.iter().find_map(|constraint| {
        match constraint {
            TableConstraint::NotNull(not_null)
                if case_idents_match(&not_null.column, column, case) =>
            {
                Some(not_null)
            }
            _ => None,
        }
    })
}

/// Whether the node requires `column`, named under `case`, to hold a value,
/// in either spelling: stated on the column or held by a table-level
/// `NOT NULL` naming it.
pub(crate) fn requires_value(node: &CreateTable, column: &Ident, case: IdentifierCase) -> bool {
    node.columns
        .iter()
        .find(|declared| case_idents_match(&declared.name, column, case))
        .is_some_and(|declared| {
            states_not_null(declared) || table_not_null(node, &declared.name, case).is_some()
        })
}

/// Writes down the `NOT NULL` a key, an identity or a serial type implies, so
/// that the node carries it rather than leaving every reader to work it out
/// again.
///
/// PostgreSQL keeps it as a constraint of its own rather than as a shadow of
/// the key, which has two consequences this mirrors: a child copying its
/// parent's columns receives it without the key coming too, and dropping the
/// key afterwards leaves the column still requiring a value. A key writes it
/// only where the catalog of `dialect` records it, which SQLite does only in a
/// `STRICT` or `WITHOUT ROWID` table.
///
/// Called wherever a table node is about to be stored, so every path that
/// builds or rewrites one upholds the invariant without knowing about it. A
/// key names its columns under `case`.
fn record_implied_not_null(
    create_table: &mut CreateTable,
    dialect: SqlparserDialect,
    case: IdentifierCase,
) {
    let required = required_columns(create_table, dialect, case);
    for column in &mut create_table.columns {
        if required.iter().any(|required| case_idents_match(required, &column.name, case)) {
            state_not_null(column);
        }
    }
}

/// The columns the node requires a value of, stated or implied by an identity
/// or by a key the catalog of `dialect` records `NOT NULL` for, with a key
/// naming its columns under `case`.
fn required_columns(
    create_table: &CreateTable,
    dialect: SqlparserDialect,
    case: IdentifierCase,
) -> Vec<Ident> {
    let keyed: Vec<Ident> = create_table
        .constraints
        .iter()
        .filter_map(|constraint| {
            match constraint {
                TableConstraint::PrimaryKey(primary_key) => Some(&primary_key.columns),
                _ => None,
            }
        })
        .flat_map(|columns| plain_column_names(columns))
        .collect();

    create_table
        .columns
        .iter()
        .filter(|column| {
            let in_key = keyed.iter().any(|keyed| case_idents_match(keyed, &column.name, case))
                || column
                    .options
                    .iter()
                    .any(|option| matches!(option.option, ColumnOption::PrimaryKey(_)));
            (in_key && key_nullability::key_states_not_null(create_table, column, dialect, case))
                || crate::impls::serial_sequence_type(&column.data_type).is_some()
                || column.options.iter().any(|option| {
                    matches!(option.option, ColumnOption::NotNull)
                        || crate::utils::is_identity(&option.option)
                })
        })
        .map(|column| column.name.clone())
        .collect()
}

/// The plain columns an index-shaped constraint names, skipping any entry that
/// is an expression rather than a column.
fn plain_column_names(columns: &[IndexColumn]) -> Vec<Ident> {
    columns
        .iter()
        .filter_map(|column| {
            match &column.column.expr {
                Expr::Identifier(ident) => Some(ident.clone()),
                _ => None,
            }
        })
        .collect()
}

/// Writes down that the column must hold a value, unless it already says so.
fn state_not_null(column: &mut ColumnDef) {
    if states_not_null(column) {
        return;
    }
    // An explicit `NULL` cannot stand beside the requirement, the same way
    // `SET NOT NULL` clears one.
    column.options.retain(|option| !matches!(option.option, ColumnOption::Null));
    column.options.push(ColumnOptionDef { name: None, option: ColumnOption::NotNull });
}

/// Takes a table's copy of a constraint written on a column off that column,
/// named under `case`.
///
/// Used on the tables below, whose copy may carry a name of its own, so the
/// match looks past the name a copy would have been given.
fn remove_copied_column_constraint(
    create_table: &mut CreateTable,
    written_on: &Ident,
    option: &ColumnOptionDef,
    case: IdentifierCase,
) {
    let Some(column) = create_table
        .columns
        .iter_mut()
        .find(|declared| case_idents_match(&declared.name, written_on, case))
    else {
        return;
    };
    if let Some(at) =
        column.options.iter().position(|held| inheritance::is_copy_of_option(held, option))
    {
        column.options.remove(at);
    }
}

/// Whether a grantee names the role spelled `role`.
fn grantee_names(grantee: &Grantee, role: &Ident) -> bool {
    matches!(
        &grantee.name,
        Some(GranteeName::ObjectName(name))
            if object_name_last_identifier(name).is_some_and(|ident| idents_match(ident, role))
    )
}

/// Points a grantee at `replacement`.
fn rename_grantee(grantee: &mut Grantee, replacement: &Ident) {
    grantee.name = Some(GranteeName::ObjectName(ObjectName(vec![ObjectNamePart::Identifier(
        replacement.clone(),
    )])));
}

/// Rewrites every grant grantee and grantor naming `previous`.
fn rename_grant_roles(grants: &mut [Stored<Grant>], previous: &Ident, replacement: &Ident) {
    let names_previous =
        |grantor: Option<&Ident>| grantor.is_some_and(|grantor| idents_match(grantor, previous));
    for (grant, _) in grants {
        if !grant.grantees.iter().any(|grantee| grantee_names(grantee, previous))
            && !names_previous(grant.granted_by.as_ref())
        {
            continue;
        }
        let grant = Arc::make_mut(grant);
        for grantee in &mut grant.grantees {
            if grantee_names(grantee, previous) {
                rename_grantee(grantee, replacement);
            }
        }
        if names_previous(grant.granted_by.as_ref()) {
            grant.granted_by = Some(grantors::grantor_ident(&stored_role_name(replacement)));
        }
    }
}

/// Rewrites every grantee of a function's `EXECUTE` privileges naming
/// `previous`.
fn rename_execute_grantees(builder: &mut ParserDBBuilder, previous: &Ident, replacement: &Ident) {
    for (_, metadata) in builder.functions_mut() {
        for grantee in Arc::make_mut(metadata).execute_privileges_mut().grantees_mut() {
            if grantee_names(grantee, previous) {
                rename_grantee(grantee, replacement);
            }
        }
    }
}

fn rename_role_references(builder: &mut ParserDBBuilder, previous: &Ident, replacement: &Ident) {
    let previous_name = stored_role_name(previous);
    let replacement_name = stored_role_name(replacement);

    for (_, metadata, _) in builder.tables_mut().metadata_mut() {
        if metadata.owner() == Some(previous_name.as_str()) {
            Arc::make_mut(metadata).set_owner(Some(replacement_name.clone()));
        }
    }
    for (_, metadata) in builder.functions_mut() {
        if metadata.owner() == Some(previous_name.as_str()) {
            Arc::make_mut(metadata).set_owner(Some(replacement_name.clone()));
        }
    }
    // A view's owner is as much a reference to the role as a table's, so a
    // rename has to reach it too, otherwise the view keeps naming a role that
    // no longer exists and a later `DROP ROLE` sees nothing depending on it.
    for (_, metadata, _) in builder.views_mut().metadata_mut() {
        if metadata.owner() == Some(previous_name.as_str()) {
            Arc::make_mut(metadata).set_owner(Some(replacement_name.clone()));
        }
    }
    for (_, metadata, _) in builder.materialized_views_mut().metadata_mut() {
        if metadata.owner() == Some(previous_name.as_str()) {
            Arc::make_mut(metadata).set_owner(Some(replacement_name.clone()));
        }
    }
    for position in 0..builder.sequences().len() {
        if builder.sequences()[position].0.authorization_owner() == Some(previous_name.as_str()) {
            builder.sequences_mut().edit_at(position, |(sequence, _)| {
                Arc::make_mut(sequence).set_authorization_owner(Some(replacement_name.clone()));
            });
        }
    }
    builder.schemas_mut().edit_each(|entries| {
        for (schema, _) in entries {
            if schema.authorization() == Some(previous_name.as_str()) {
                *schema = Arc::new(schema.owned_by(replacement_name.clone()));
            }
        }
    });
    builder.policies_mut().edit_each(|entries| {
        for (policy, _) in entries {
            if let Some(owners) = &mut Arc::make_mut(policy).to {
                for owner in owners {
                    if let Owner::Ident(role_ident) = owner
                        && idents_match(role_ident, previous)
                    {
                        *role_ident = replacement.clone();
                    }
                }
            }
        }
    });
    role_memberships::rename_role(builder, previous, replacement);
}

/// Applies the attributes one `ALTER ROLE ... WITH` names, in written order,
/// leaving every attribute it does not name as it stood.
fn apply_role_options(role: &mut CreateRole, options: Vec<RoleOption>) {
    for option in options {
        match option {
            RoleOption::BypassRLS(value) => role.bypassrls = Some(value),
            RoleOption::ConnectionLimit(limit) => role.connection_limit = Some(limit),
            RoleOption::CreateDB(value) => role.create_db = Some(value),
            RoleOption::CreateRole(value) => role.create_role = Some(value),
            RoleOption::Inherit(value) => role.inherit = Some(value),
            RoleOption::Login(value) => role.login = Some(value),
            RoleOption::Password(password) => role.password = Some(password),
            RoleOption::Replication(value) => role.replication = Some(value),
            RoleOption::SuperUser(value) => role.superuser = Some(value),
            RoleOption::ValidUntil(until) => role.valid_until = Some(until),
        }
    }
}

/// Subtracts a revoke from a grant store and returns an unsupported shape,
/// reading `ALL PRIVILEGES` in a grant as `all_privileges`.
fn apply_revoke_to_grant_store(
    grants: &mut super::Store<Stored<Grant>>,
    revoke: &sqlparser::ast::Revoke,
    all_privileges: Option<&[Action]>,
) -> Option<&'static str> {
    let mut unsupported = None;
    let revoked = match &revoke.objects {
        Some(GrantObjects::Tables(names) | GrantObjects::Sequences(names)) => {
            names
                .iter()
                .map(|name| object_name_last_part(name).map(|(last, _)| last))
                .collect::<Option<Vec<_>>>()
        }
        _ => None,
    };
    let candidates: Vec<usize> = match revoked {
        Some(last_parts) => {
            let mut positions: Vec<usize> =
                last_parts.into_iter().flat_map(|name| grants.positions_named(name)).collect();
            positions.sort_unstable();
            positions.dedup();
            positions
        }
        None => (0..grants.len()).collect(),
    };
    let mut splices = Vec::new();

    for position in candidates {
        let (grant, metadata) = &grants[position];
        let (targeted_grantees, untouched_grantees) =
            crate::impls::partition_grantees_for_revoke(&grant.grantees, &revoke.grantees);

        if targeted_grantees.is_empty() {
            continue;
        }

        let mut targeted_grant = grant.as_ref().clone();
        targeted_grant.grantees = targeted_grantees;
        let application =
            crate::impls::apply_revoke_to_grant(&targeted_grant, revoke, all_privileges);

        if application.unsupported {
            unsupported.get_or_insert(
                "revoke of a subset from ALL PRIVILEGES on objects whose privilege set this model \
                 does not know",
            );
            continue;
        }

        if !application.matched
            || matches!(application.updated_grants.as_slice(), [updated] if updated == &targeted_grant)
        {
            continue;
        }

        let mut replacements = Vec::with_capacity(application.updated_grants.len() + 1);
        if !untouched_grantees.is_empty() {
            let mut untouched_grant = grant.as_ref().clone();
            untouched_grant.grantees = untouched_grantees;
            replacements.push((Arc::new(untouched_grant), Arc::clone(metadata)));
        }
        replacements.extend(
            application
                .updated_grants
                .into_iter()
                .map(|updated| (Arc::new(updated), Arc::clone(metadata))),
        );
        splices.push((position, replacements));
    }

    for (position, replacements) in splices.into_iter().rev() {
        grants.splice(position, replacements);
    }
    unsupported
}

/// A database schema parsed from SQL text.
///
/// This is the main type for working with SQL schemas parsed from SQL text.
/// It provides methods for parsing SQL from strings, files, or git
/// repositories.
///
/// # Example
///
/// ```rust
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// use sql_traits::prelude::*;
/// use sqlparser::dialect::GenericDialect;
///
/// let db = ParserDB::parse(&GenericDialect {}, "CREATE TABLE users (id INT PRIMARY KEY);")?;
/// let table =
///     db.table_by_target(TargetName::new("users", false), IdentifierCase::AsWritten)?.unwrap();
/// assert_eq!(table.table_name(), "users");
/// # Ok(())
/// # }
/// ```
///
/// # Using PostgreSQL dialect
///
/// ```rust
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// use sql_traits::prelude::*;
/// use sqlparser::dialect::PostgreSqlDialect;
///
/// let sql = "CREATE ROLE admin SUPERUSER LOGIN;";
/// let db = ParserDB::parse(&PostgreSqlDialect {}, sql)?;
/// let role = db.role("admin").unwrap();
/// assert!(role.is_superuser());
/// # Ok(())
/// # }
/// ```
///
/// # Constraints declared after the table
///
/// A key declared by `ALTER TABLE ... ADD CONSTRAINT`, which is how `pg_dump`
/// always spells one, answers exactly as the inline declaration does, and
/// `DROP CONSTRAINT` removes it again.
///
/// ```rust
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// use sql_traits::prelude::*;
/// use sqlparser::dialect::PostgreSqlDialect;
///
/// let db = ParserDB::parse(
///     &PostgreSqlDialect {},
///     "
///     CREATE TABLE t (id uuid NOT NULL);
///     ALTER TABLE ONLY t ADD CONSTRAINT t_pkey PRIMARY KEY (id);
///     ",
/// )?;
/// let table =
///     db.table_by_target(TargetName::new("t", false), IdentifierCase::AsWritten)?.unwrap();
/// assert_eq!(table.primary_key_column(&db)?.unwrap().column_name(), "id");
/// # Ok(())
/// # }
/// ```
pub type ParserDB = GenericDB<SqlparserProfile>;

/// An access control reference that the database it was read from does not
/// hold.
///
/// Yielded by [`ParserDB::unresolved_access_references`]. Each case names the
/// statement it came from, since a `GRANT` and a `CREATE POLICY` can leave the
/// same role unresolved and are reported apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum UnresolvedAccessReference<'a> {
    /// A grantee naming a role no `CREATE ROLE` in the input creates, other
    /// than PostgreSQL's `pg_database_owner`.
    GranteeRole(&'a Ident),
    /// A grant target naming a relation no table, view or sequence the input
    /// creates holds.
    GrantTable(&'a ObjectName),
    /// A grant target naming a schema no `CREATE SCHEMA` in the input creates,
    /// in a PostgreSQL database holding no extension that may supply it.
    GrantSchema(&'a ObjectName),
    /// An `ON SEQUENCE` grant target naming no sequence the input creates, in
    /// a PostgreSQL database holding no extension that may supply it.
    GrantSequence(&'a ObjectName),
    /// A grant target naming a function no `CREATE FUNCTION` before the grant
    /// creates, with the argument list the grant wrote.
    GrantFunction(&'a FunctionDesc),
    /// A policy applying to a role no `CREATE ROLE` in the input creates.
    PolicyRole {
        /// Name of the policy.
        policy: &'a Ident,
        /// The role it applies to.
        role: &'a Ident,
    },
    /// A role membership naming, as the granted role or as the member, a role
    /// no `CREATE ROLE` in the input creates.
    MembershipRole(&'a Ident),
    /// An `ALTER ROLE` changing attributes of a role no `CREATE ROLE` had
    /// created when it ran.
    ///
    /// The change never reached a stored role, so it stays reported even when
    /// a later statement creates the role.
    AlteredRole {
        /// The role the statements name.
        role: &'a Ident,
        /// The net change every such `ALTER ROLE` on the role made, at most
        /// one option of each kind, the last one written.
        options: &'a [RoleOption],
    },
}

impl ParserDBIngestor {
    /// Starts an empty schema using the named parser dialect.
    #[must_use]
    pub fn new(dialect: &'static dyn ParserDialect<ParserDB>, catalog_name: String) -> Self {
        Self::with_options(dialect, catalog_name, ParseOptions::default())
    }

    fn with_options(
        dialect: &'static dyn ParserDialect<ParserDB>,
        catalog_name: String,
        options: ParseOptions,
    ) -> Self {
        let dialect = ParserDBDialect::new(dialect);
        let parse_options::IngestionParts {
            access_resolution,
            postgres_catalog,
            identifier_case,
            session_role,
            session_time_zone,
        } = options.into_parts();
        let postgres = Arc::new(if matches!(dialect.variant(), SqlparserDialect::PostgreSql) {
            postgres_catalog
        } else {
            PostgresCatalog::empty()
        });
        let mut builder: ParserDBBuilder = super::GenericDBBuilder::new(catalog_name, dialect);
        if let Some(case) = identifier_case {
            builder = builder.with_identifier_case(case);
        }

        // Every PostgreSQL database is created holding the `pg_catalog`
        // functions and PL/pgSQL.
        if matches!(dialect.variant(), SqlparserDialect::PostgreSql) {
            builder = builder
                .with_builtins(&postgres_builtins::POSTGRES_18_BUILTINS)
                .add_extension(Arc::new(extensions::plpgsql()), ());
        }

        Self {
            catalog: transactions::Catalog {
                builder,
                postgres,
                type_arrays: Arc::new(TypeArrays::default()),
                collations: Vec::new(),
                unresolved_function_grants: Vec::new(),
                role_alterations: Vec::new(),
                session_roles: SessionRoles::starting_as(session_role),
                session_settings: SessionSettings::starting_in(session_time_zone),
                default_privileges: DefaultPrivileges::default(),
            },
            access_resolution,
            transaction: None,
        }
    }

    fn apply_statements<'source>(
        self,
        statements: impl IntoIterator<Item = (Statement, Option<StatementSource<'source>>)>,
    ) -> Result<Self, crate::errors::Error> {
        let Self { mut catalog, access_resolution, mut transaction } = self;
        for (statement, source) in statements {
            catalog = transactions::apply(
                catalog,
                &mut transaction,
                access_resolution,
                statement,
                source,
                None,
            )?;
        }
        Ok(Self { catalog, access_resolution, transaction })
    }

    /// Applies each statement of `source`, parsed from `sql`, in turn. When
    /// one is refused, the token the refusal reports a syntax error at is
    /// respelled as that statement writes it.
    fn apply_parsed(self, sql: &str, source: ParsedSource) -> Result<Self, crate::errors::Error> {
        let ParsedSource { statements, comments, line_starts } = source;
        let text = SourceText { sql, line_starts: &line_starts };
        let starts: Vec<sqlparser::tokenizer::Location> =
            statements.iter().map(|(_, start)| *start).collect();
        let dialect = *self.catalog.builder.dialect();
        let Self { mut catalog, access_resolution, mut transaction } = self;
        for (position, (statement, start)) in statements.into_iter().enumerate() {
            catalog = transactions::apply(
                catalog,
                &mut transaction,
                access_resolution,
                statement,
                Some(StatementSource { comments: &comments, start, text }),
                None,
            )
            .map_err(|mut error| {
                if let Some(token) = error.written_token_mut() {
                    let statement = statement_text(text, start, starts.get(position + 1).copied());
                    respell_written_token(token, statement, dialect.sqlparser_dialect());
                }
                error
            })?;
        }
        Ok(Self { catalog, access_resolution, transaction })
    }

    /// Parses `sql` under the ingestor's dialect and applies its statements
    /// in turn, keeping the text each was written as.
    ///
    /// The text gives what the statements alone do not: the comments
    /// documenting a table and its columns, and the declared type text
    /// [`ColumnLike::declared_type_text`] answers under SQLite.
    ///
    /// # Errors
    ///
    /// Returns [`Error::SqlParserError`] when `sql` does not parse, and
    /// otherwise the errors [`Self::apply_statement`] returns.
    ///
    /// # Example
    ///
    /// ```rust
    /// use sql_traits::prelude::*;
    /// use sqlparser::dialect::SQLiteDialect;
    ///
    /// let database = ParseOptions::default()
    ///     .with_identifier_case(IdentifierCase::Folded)
    ///     .ingestor(&SQLiteDialect {}, "main".to_owned())
    ///     .apply_sql("CREATE TABLE sample(value VARCHAR( 10 ))")?
    ///     .finish();
    /// let table = database
    ///     .table_by_target(TargetName::new("sample", false), IdentifierCase::Folded)?
    ///     .expect("sample is stored");
    /// let column = table.column("value", &database, IdentifierCase::Folded)?.expect("declared");
    /// assert_eq!(column.declared_type_text(&database)?, Some("VARCHAR( 10 )"));
    /// # Ok::<(), sql_traits::errors::Error>(())
    /// ```
    ///
    /// [`ColumnLike::declared_type_text`]: crate::traits::ColumnLike::declared_type_text
    /// [`Error::SqlParserError`]: crate::errors::Error::SqlParserError
    pub fn apply_sql(self, sql: &str) -> Result<Self, crate::errors::Error> {
        let source = ParsedSource::parse(sql, self.catalog.builder.dialect().sqlparser_dialect())?;
        self.apply_parsed(sql, source)
    }

    /// Applies `sql` the way [`Self::apply_sql`] does, as text SQLite stores
    /// in the database `database`, so each table, index, view, trigger and
    /// virtual table it names without a database is created in `database`.
    ///
    /// SQLite stores the definition of every object without the database
    /// that holds it, in `main`, `temp` or an attached database alike, so
    /// this places a definition read from `sqlite_temp_schema` or
    /// `aux.sqlite_schema` back where SQLite holds it. A name the text
    /// qualifies keeps its database, and under `main` this is
    /// [`Self::apply_sql`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::DatabaseOutsideSqlite`] under any dialect other than
    /// SQLite, and otherwise the errors [`Self::apply_sql`] returns, among
    /// them the error for a database that is neither `main`, `temp` nor
    /// attached.
    ///
    /// # Example
    ///
    /// ```rust
    /// use sql_traits::prelude::*;
    /// use sqlparser::{ast::Ident, dialect::SQLiteDialect};
    ///
    /// let database = ParseOptions::default()
    ///     .with_identifier_case(IdentifierCase::Folded)
    ///     .ingestor(&SQLiteDialect {}, "main".to_owned())
    ///     .apply_sql("ATTACH ':memory:' AS aux")?
    ///     .apply_sql_in(&Ident::new("aux"), "CREATE TABLE sample(value VARCHAR( 10 ))")?
    ///     .finish();
    /// let table = database
    ///     .table_by_target(
    ///         TargetName::new("sample", false).with_schema("aux", false),
    ///         IdentifierCase::Folded,
    ///     )?
    ///     .expect("sample is stored in aux");
    /// let column = table.column("value", &database, IdentifierCase::Folded)?.expect("declared");
    /// assert_eq!(column.declared_type_text(&database)?, Some("VARCHAR( 10 )"));
    /// # Ok::<(), sql_traits::errors::Error>(())
    /// ```
    ///
    /// [`Error::DatabaseOutsideSqlite`]: crate::errors::Error::DatabaseOutsideSqlite
    pub fn apply_sql_in(self, database: &Ident, sql: &str) -> Result<Self, crate::errors::Error> {
        let builder = &self.catalog.builder;
        if !builder.dialect().variant().is_sqlite() {
            return Err(crate::errors::Error::DatabaseOutsideSqlite {
                database_name: builder.dialect().stored_name(database),
            });
        }
        let mut source = ParsedSource::parse(sql, builder.dialect().sqlparser_dialect())?;
        if !builder.namespaces().is_default(
            (&database.value, database.quote_style.is_some()),
            builder.identifier_case(),
        ) {
            for (statement, _) in &mut source.statements {
                sqlite_databases::place_created_object(statement, database);
            }
        }
        self.apply_parsed(sql, source)
    }

    /// Applies one statement to the current schema.
    ///
    /// The statement carries no text, so the comments above it document
    /// nothing and its columns have no declared type text. [`Self::apply_sql`]
    /// keeps both.
    ///
    /// # Errors
    ///
    /// Returns an error when the statement is invalid for the current schema,
    /// or is transaction control the engine behind the dialect refuses in the
    /// current transaction state.
    pub fn apply_statement(self, statement: Statement) -> Result<Self, crate::errors::Error> {
        self.apply_statements(core::iter::once((statement, None)))
    }

    /// Applies `statement`, a `CREATE VIRTUAL TABLE`, with the columns and
    /// shadow tables a live database reports for it in `declared`.
    ///
    /// A virtual table of any module enters the schema this way, its
    /// [`VirtualTableSource`] as written. For a module whose arguments
    /// [`ParserDB`] reads, the columns it derives from them must match
    /// `declared`, and every declared shadow suffix must be one the module
    /// keeps, though a table may keep fewer shadow tables than its module
    /// could.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NotAVirtualTable`] for any other statement,
    /// [`Error::VirtualTableColumnsMismatch`] when the derived columns differ
    /// from `declared` by name, declared type, hidden flag or order,
    /// [`Error::VirtualTableShadowSuffixRefused`] for a shadow suffix SQLite
    /// cannot read as one of the table's, and otherwise the errors
    /// [`Self::apply_statement`] returns.
    ///
    /// [`Error::NotAVirtualTable`]: crate::errors::Error::NotAVirtualTable
    /// [`Error::VirtualTableColumnsMismatch`]: crate::errors::Error::VirtualTableColumnsMismatch
    /// [`Error::VirtualTableShadowSuffixRefused`]: crate::errors::Error::VirtualTableShadowSuffixRefused
    pub fn apply_virtual_table(
        self,
        statement: Statement,
        declared: DeclaredVirtualTable,
    ) -> Result<Self, crate::errors::Error> {
        if !matches!(statement, Statement::CreateVirtualTable { .. }) {
            return Err(crate::errors::Error::NotAVirtualTable {
                statement: statement.to_string(),
            });
        }
        let Self { catalog, access_resolution, mut transaction } = self;
        let catalog = transactions::apply(
            catalog,
            &mut transaction,
            access_resolution,
            statement,
            None,
            Some(declared),
        )?;
        Ok(Self { catalog, access_resolution, transaction })
    }

    /// Returns a queryable snapshot without consuming the builder. Inside a
    /// transaction it shows the changes the transaction has made so far.
    #[must_use]
    pub fn snapshot(&self) -> ParserDB {
        self.catalog.snapshot(self.access_resolution)
    }

    /// The name applying `create_index` now stores the index under, which is
    /// PostgreSQL's choice when the statement writes none, and [`None`] when
    /// that choice rests on an index expression whose name is not modeled.
    ///
    /// # Errors
    ///
    /// Returns an error when the written name is one no schema can hold, or
    /// when the statement leaves the name to the server and its table does not
    /// exist.
    ///
    /// # Examples
    ///
    /// ```
    /// use sql_traits::prelude::*;
    /// use sqlparser::{dialect::PostgreSqlDialect, parser::Parser};
    ///
    /// let statement =
    ///     |sql| Parser::parse_sql(&PostgreSqlDialect {}, sql).expect("SQL parses").remove(0);
    /// let ingestor = ParserDBIngestor::new(&PostgreSqlDialect {}, "catalog".to_owned())
    ///     .apply_statement(statement("CREATE TABLE t (s TEXT);"))?
    ///     .apply_statement(statement("CREATE TABLE t_s_idx (id INT);"))?;
    ///
    /// let create_index = Parser::new(&PostgreSqlDialect {})
    ///     .try_with_sql("ON t (s)")
    ///     .and_then(|mut parser| parser.parse_create_index(false))
    ///     .expect("the part after CREATE INDEX parses");
    /// let name = ingestor.create_index_name(&create_index)?.expect("named after its column");
    /// assert_eq!(name.value, "t_s_idx1");
    /// # Ok::<(), sql_traits::errors::Error>(())
    /// ```
    pub fn create_index_name(
        &self,
        create_index: &CreateIndex,
    ) -> Result<Option<Ident>, crate::errors::Error> {
        let Some(name) = &create_index.name else {
            return self.catalog.builder.generated_index_name(create_index);
        };
        require_named(name, crate::errors::ObjectKind::Index)?;
        Ok(object_name_last_identifier(name).cloned())
    }

    /// Whether [`Self::finish`] rolls back a transaction still open, restoring
    /// the catalog it started from. Where this is `false`, [`Self::finish`]
    /// returns the same schema [`Self::snapshot`] does, so a caller already
    /// holding that snapshot may use it as the finished database.
    ///
    /// An engine that commits every schema definition, such as MySQL, keeps no
    /// catalog to restore, so an open transaction there answers `false`.
    ///
    /// # Examples
    ///
    /// ```
    /// use sql_traits::prelude::*;
    /// use sqlparser::{dialect::PostgreSqlDialect, parser::Parser};
    ///
    /// let statement =
    ///     |sql| Parser::parse_sql(&PostgreSqlDialect {}, sql).expect("SQL parses").remove(0);
    /// let ingestor = ParserDBIngestor::new(&PostgreSqlDialect {}, "catalog".to_owned())
    ///     .apply_statement(statement("CREATE TABLE a (id INT);"))?;
    /// assert!(!ingestor.rolls_back_on_finish());
    ///
    /// let ingestor = ingestor
    ///     .apply_statement(statement("BEGIN;"))?
    ///     .apply_statement(statement("CREATE TABLE b (id INT);"))?;
    /// assert!(ingestor.rolls_back_on_finish());
    /// assert_eq!(ingestor.finish().tables().count(), 1);
    /// # Ok::<(), sql_traits::errors::Error>(())
    /// ```
    #[must_use]
    pub fn rolls_back_on_finish(&self) -> bool {
        transactions::rolls_back_on_finish(self.transaction.as_ref())
    }

    /// Returns the final queryable schema, rolling back a transaction still
    /// open.
    #[must_use]
    pub fn finish(self) -> ParserDB {
        transactions::finish(self.catalog, self.transaction).into_database(self.access_resolution)
    }
}

/// The kinds of constraint object a table exposes, for asking one its name.
#[derive(Clone, Copy)]
pub(crate) enum ConstraintObject {
    /// A check, written on a column or on its own.
    Check,
    /// A primary key or unique constraint.
    UniqueKey,
    /// An exclusion constraint.
    Exclusion,
    /// A foreign key.
    ForeignKey,
}

impl ConstraintObject {
    /// The kind of constraint object `slot` holds, if it holds one.
    fn of(slot: constraint_names::Slot<'_>) -> Option<Self> {
        if slot.is_check() {
            Some(Self::Check)
        } else if slot.is_unique_key() {
            Some(Self::UniqueKey)
        } else if slot.is_exclusion() {
            Some(Self::Exclusion)
        } else if slot.is_foreign_key() {
            Some(Self::ForeignKey)
        } else {
            None
        }
    }
}

impl ParserDB {
    /// The name the `position`-th constraint object of `kind` on `table`
    /// answers to, counted in the order the table exposes them: the one the
    /// statement wrote, else the one PostgreSQL gave it.
    pub(crate) fn constraint_object_name<'db>(
        &'db self,
        table: &'db CreateTable,
        kind: ConstraintObject,
        position: usize,
    ) -> Option<Cow<'db, str>> {
        table_constraint_names::chosen_name(self.table_constraint_names(table), |names| {
            names.objects(kind).get(position)
        })
    }

    /// Whether the index of the `position`-th constraint of `kind`, a key or
    /// an exclusion, on `table` is valid.
    pub(crate) fn constraint_index_is_valid(
        &self,
        table: &CreateTable,
        kind: ConstraintObject,
        position: usize,
    ) -> bool {
        let Some(metadata) = self.table_metadata(table) else {
            return true;
        };
        self.table_constraint_names(table).objects(kind).get(position).is_none_or(|named| {
            metadata
                .key_creations()
                .iter()
                .all(|created| created.slot != named.key || created.valid)
        })
    }

    /// The name of the `NOT NULL` constraint `column` of `table` holds.
    pub(crate) fn not_null_constraint_name<'db>(
        &'db self,
        table: &'db CreateTable,
        column: &Ident,
    ) -> Option<Cow<'db, str>> {
        table_constraint_names::chosen_name(self.table_constraint_names(table), |names| {
            names.not_null(column, self.identifier_case()).next()
        })
    }

    /// The documentation `COMMENT ON CONSTRAINT` gave the `position`-th
    /// constraint object of `kind` on `table`, counted as in
    /// [`Self::constraint_object_name`].
    pub(crate) fn constraint_object_doc<'db>(
        &'db self,
        table: &CreateTable,
        kind: ConstraintObject,
        position: usize,
    ) -> Option<&'db str> {
        let metadata = self.table_metadata(table)?;
        metadata
            .constraint_doc(&self.table_constraint_names(table).objects(kind).get(position)?.key)
    }

    /// The number the `position`-th foreign key on `table` was created under,
    /// counted as in [`Self::constraint_object_name`].
    pub(crate) fn foreign_key_creation(&self, table: &CreateTable, position: usize) -> Option<u64> {
        let names = self.table_constraint_names(table);
        let key = &names.objects(ConstraintObject::ForeignKey).get(position)?.key;
        self.table_metadata(table)?
            .key_creations()
            .iter()
            .find(|created| created.slot == *key)
            .map(|created| created.identity.number())
    }

    /// Returns the documentation of a constraint-backed index.
    pub(crate) fn constraint_index_doc<'db>(
        &'db self,
        table: &CreateTable,
        kind: ConstraintObject,
        position: usize,
    ) -> Option<&'db str> {
        let metadata = self.table_metadata(table)?;
        metadata.index_doc(&self.table_constraint_names(table).objects(kind).get(position)?.key)
    }

    /// The documentation `COMMENT ON CONSTRAINT` gave the `NOT NULL`
    /// constraint `column` of `table` holds, whichever of its spellings the
    /// comment reached.
    pub(crate) fn not_null_constraint_doc<'db>(
        &'db self,
        table: &CreateTable,
        column: &Ident,
    ) -> Option<&'db str> {
        let metadata = self.table_metadata(table)?;
        self.table_constraint_names(table)
            .not_null(column, self.identifier_case())
            .find_map(|named| metadata.constraint_doc(&named.key))
    }
}

impl ParserDB {
    /// Reopens this database for further statement-by-statement ingestion.
    ///
    /// The returned ingestor continues under the [`ParseOptions`] the
    /// database was built with, and remembers the collations its DDL
    /// created, so resumed ingestion behaves exactly like an uninterrupted
    /// one.
    ///
    /// # Examples
    ///
    /// ```
    /// use sql_traits::prelude::*;
    /// use sqlparser::{dialect::PostgreSqlDialect, parser::Parser};
    ///
    /// let db = ParserDB::parse(&PostgreSqlDialect {}, "CREATE TABLE t (id INT PRIMARY KEY);")?;
    /// let statement =
    ///     Parser::parse_sql(&PostgreSqlDialect {}, "ALTER TABLE t ADD COLUMN label TEXT;")
    ///         .expect("SQL parses")
    ///         .pop()
    ///         .expect("one statement");
    /// let db = db.into_ingestor().apply_statement(statement)?.finish();
    /// let table = db
    ///     .table_by_target(TargetName::new("t", false), IdentifierCase::AsWritten)?
    ///     .expect("table exists");
    /// assert!(
    ///     table
    ///         .column("label", &db, IdentifierCase::AsWritten)
    ///         .expect("column lookup runs")
    ///         .is_some()
    /// );
    /// # Ok::<(), sql_traits::errors::Error>(())
    /// ```
    #[must_use]
    pub fn into_ingestor(self) -> ParserDBIngestor {
        let (catalog, access_resolution) = transactions::Catalog::from_database(self);
        ParserDBIngestor { catalog, access_resolution, transaction: None }
    }

    /// Resolves a schema using a parsed SQL identifier.
    ///
    /// Resolution follows PostgreSQL identifier rules:
    /// - quoted identifiers are exact/case-sensitive;
    /// - unquoted identifiers are folded to lowercase.
    #[must_use]
    pub fn resolve_schema_ident(&self, ident: &Ident) -> Option<&Schema> {
        resolve_schema_ident_in_iter(self.schemas.iter().map(|(schema, _)| schema.as_ref()), ident)
    }

    /// Resolves a table from a one-part or two-part SQL object name.
    ///
    /// A one-part name reaches a schema-less table or one stored in the
    /// default schema `public`, two spellings of one place. For two-part
    /// names, the first part is treated as schema and the second part as
    /// table.
    ///
    /// # Errors
    ///
    /// Returns an error when the object name is malformed for table lookup, or
    /// when lookup is ambiguous.
    pub fn resolve_table_object_name(
        &self,
        object_name: &ObjectName,
    ) -> Result<Option<&CreateTable>, LookupError> {
        let (schema_ident, table_ident) = object_name_identifiers(object_name)?;
        self.resolve_target_table_strict(
            &target_name_of_idents(schema_ident, table_ident),
            IdentifierCase::AsWritten,
        )
    }

    /// Resolves the virtual table `table` is a shadow table of, the way
    /// SQLite reads a table name as `<virtual table>_<suffix>` with a suffix
    /// the module keeps.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError`] when this database does not hold `table`, or
    /// when the lookup of the virtual table is ambiguous.
    pub(crate) fn shadow_owner_of(
        &self,
        table: &CreateTable,
    ) -> Result<Option<&CreateTable>, LookupError> {
        let metadata = self
            .table_metadata(table)
            .ok_or_else(|| ObjectKind::Table.not_in_database(table.table_name()))?;
        if metadata.virtual_source().is_some() {
            return Ok(None);
        }
        let Some((owner_name, suffix)) = table.table_name().rsplit_once('_') else {
            return Ok(None);
        };
        let mut target = crate::structs::TargetName::new(owner_name, table.table_name_is_quoted());
        if let Some(schema) = table.table_schema() {
            target = target.with_schema(schema, table.table_schema_is_quoted());
        }
        let Some(owner) =
            crate::traits::DatabaseLike::table_by_target(self, target, self.identifier_case())?
        else {
            return Ok(None);
        };
        let keeps_suffix = self
            .table_metadata(owner)
            .filter(|metadata| metadata.virtual_source().is_some())
            .is_some_and(|metadata| virtual_tables::shadow_suffix(metadata, suffix).is_some());
        Ok(keeps_suffix.then_some(owner))
    }

    /// Resolves a table from an SQL object name, trying each schema on the
    /// database's search path for an unqualified name.
    ///
    /// The path is walked in order and the first schema holding a match wins,
    /// with the temporary schema `pg_temp` searched first unless the path
    /// names it. A table stored without a schema is found where `public` sits
    /// on the path.
    ///
    /// # Errors
    ///
    /// Returns an error when the object name is malformed for table lookup, or
    /// when lookup is ambiguous.
    pub fn resolve_table_object_name_on_search_path(
        &self,
        object_name: &ObjectName,
    ) -> Result<Option<&CreateTable>, LookupError> {
        let (schema_ident, table_ident) = object_name_identifiers(object_name)?;
        crate::traits::DatabaseLike::resolve_target_table(
            self,
            target_name_of_idents(schema_ident, table_ident),
            IdentifierCase::AsWritten,
        )
    }

    /// Whether a table, a view, a materialized view or a sequence holds the
    /// relation name a grant wrote, under the catalog's identifier case.
    ///
    /// A grant target is a relation, so any of these answers it as readily as
    /// a table, and the caller only needs to know that something holds the
    /// name.
    ///
    /// # Errors
    ///
    /// Returns an error when the object name is malformed for relation lookup,
    /// or when lookup is ambiguous.
    fn resolve_grant_relation(&self, object_name: &ObjectName) -> Result<Option<()>, LookupError> {
        let (schema_ident, name_ident) = object_name_identifiers(object_name)?;
        let target = target_name_of_idents(schema_ident, name_ident);
        let case = self.identifier_case();
        if self.resolve_target_table_strict(&target, case)?.is_some()
            || self.view_by_target(target.clone(), case)?.is_some()
            || self.materialized_view_by_target(target.clone(), case)?.is_some()
        {
            return Ok(Some(()));
        }
        Ok(self.sequence_by_target(target, case)?.map(|_| ()))
    }

    /// Adds to `unresolved` each table, schema and sequence of `objects` this
    /// database does not hold.
    fn unresolved_grant_objects<'db>(
        &self,
        objects: Option<&'db GrantObjects>,
        unresolved: &mut BTreeSet<UnresolvedAccessReference<'db>>,
    ) -> Result<(), LookupError> {
        // An extension may create a schema or a sequence of its own.
        let resolves_every_object = || {
            self.dialect.variant() == SqlparserDialect::PostgreSql
                && extensions::holds_only_plpgsql(&self.extensions)
        };
        let case = self.identifier_case();
        match objects {
            Some(GrantObjects::Tables(names)) => {
                for name in names {
                    // A view is as legal a target as a table, so only a name
                    // no relation holds is unresolved.
                    if self.resolve_grant_relation(name)?.is_none() {
                        unresolved.insert(UnresolvedAccessReference::GrantTable(name));
                    }
                }
            }
            Some(GrantObjects::Schemas(names)) if resolves_every_object() => {
                for name in names {
                    if object_name_last_part(name).is_some_and(|schema| {
                        !missing_schema::schema_exists(
                            &self.schemas,
                            self.namespaces(),
                            case,
                            schema,
                        )
                    }) {
                        unresolved.insert(UnresolvedAccessReference::GrantSchema(name));
                    }
                }
            }
            Some(GrantObjects::Sequences(names)) if resolves_every_object() => {
                for name in names {
                    let (schema, sequence) = object_name_identifiers(name)?;
                    let target = target_name_of_idents(schema, sequence);
                    if self.sequence_by_target(target, case)?.is_none() {
                        unresolved.insert(UnresolvedAccessReference::GrantSequence(name));
                    }
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// Reports the roles and the table, schema, sequence and function targets
    /// that this database's access control statements name and the database
    /// does not itself hold: the grantees and targets of its grants, the
    /// grantees of the `EXECUTE` privileges its functions carry, the roles its
    /// policies apply to, the granted roles and members of its role
    /// memberships, and the roles whose attributes an `ALTER ROLE` changed
    /// before any `CREATE ROLE` created them.
    ///
    /// An [`AccessResolution::ClosedWorld`] parse rejects such a reference on
    /// the spot, so one surfaces here because the database was parsed under
    /// [`AccessResolution::OpenWorld`]. The walk is order-insensitive, running
    /// against the fully ingested database, so a grant preceding the `CREATE
    /// ROLE` it names resolves. A table target is read as ingestion bound it,
    /// which is how the reading accessors read it, so one the grant reached
    /// keeps resolving whatever the input does to the search path afterwards.
    /// A function target and an attribute change are the exceptions. A grant
    /// on a function changes that function as it runs, so one reaching no
    /// function is reported as it was when it ran, whatever the input creates
    /// afterwards. An attribute change applied to no stored role, so it is
    /// reported whatever follows it. Each distinct reference is reported once,
    /// in a deterministic order.
    ///
    /// # Errors
    ///
    /// Returns a [`LookupError`] when a grant target is malformed as a table
    /// name or matches more than one table.
    ///
    /// # Examples
    ///
    /// ```
    /// use sql_traits::prelude::*;
    /// use sqlparser::{ast::RoleOption, dialect::PostgreSqlDialect};
    ///
    /// let db = ParseOptions::default()
    ///     .with_access_resolution(AccessResolution::OpenWorld)
    ///     .parse(&PostgreSqlDialect {},
    ///         "CREATE TABLE docs (id uuid PRIMARY KEY);
    ///          GRANT SELECT ON docs TO app;
    ///          CREATE POLICY docs_owner ON docs TO auditor USING (true);
    ///          ALTER ROLE anon BYPASSRLS;",
    ///     )?;
    ///
    /// let unresolved: Vec<_> = db.unresolved_access_references()?.collect();
    /// assert!(matches!(
    ///     unresolved[..],
    ///     [
    ///         UnresolvedAccessReference::GranteeRole(grantee),
    ///         UnresolvedAccessReference::PolicyRole { policy, role },
    ///         UnresolvedAccessReference::AlteredRole {
    ///             role: altered,
    ///             options: [RoleOption::BypassRLS(true)],
    ///         },
    ///     ] if grantee.value == "app"
    ///         && policy.value == "docs_owner"
    ///         && role.value == "auditor"
    ///         && altered.value == "anon"
    /// ));
    /// # Ok::<(), sql_traits::errors::Error>(())
    /// ```
    pub fn unresolved_access_references(
        &self,
    ) -> Result<impl Iterator<Item = UnresolvedAccessReference<'_>>, LookupError> {
        // The parse path records each `GRANT` in both stores, so the set
        // collapses the two views back into one reference per name.
        let grants = self
            .table_grants
            .iter()
            .chain(self.column_grants.iter())
            .map(|(grant, _)| grant.as_ref());

        let declares = |role_ident: &Ident| {
            self.roles.iter().any(|(role, _)| role_matches_lookup_ident(role.as_ref(), role_ident))
        };
        let names_grantee = |role_ident: &Ident| {
            declares(role_ident) || names_pg_database_owner(self.dialect.variant(), role_ident)
        };

        let mut unresolved = BTreeSet::new();
        for grant in grants {
            for grantee in &grant.grantees {
                let Some(grantee_ident) = grantee_role_ident(grantee) else {
                    continue;
                };
                if !names_grantee(grantee_ident) {
                    unresolved.insert(UnresolvedAccessReference::GranteeRole(grantee_ident));
                }
            }

            self.unresolved_grant_objects(grant.objects.as_ref(), &mut unresolved)?;
        }

        for (_, metadata) in &self.functions {
            for grantee_ident in
                metadata.execute_privileges().grantees().filter_map(grantee_role_ident)
            {
                if !names_grantee(grantee_ident) {
                    unresolved.insert(UnresolvedAccessReference::GranteeRole(grantee_ident));
                }
            }
        }
        unresolved.extend(
            self.ingestion
                .unresolved_function_grants
                .iter()
                .map(UnresolvedAccessReference::GrantFunction),
        );

        for (policy, _) in &self.policies {
            for owner in policy.to.iter().flatten() {
                let Some(role_ident) = policy_role_ident(owner) else {
                    continue;
                };
                if !declares(role_ident) {
                    unresolved.insert(UnresolvedAccessReference::PolicyRole {
                        policy: &policy.name,
                        role: role_ident,
                    });
                }
            }
        }

        for (membership, _) in &self.role_memberships {
            for role_ident in [&membership.role, &membership.member] {
                if !declares(role_ident) {
                    unresolved.insert(UnresolvedAccessReference::MembershipRole(role_ident));
                }
            }
        }

        for alteration in &self.ingestion.role_alterations {
            unresolved.insert(UnresolvedAccessReference::AlteredRole {
                role: &alteration.role,
                options: &alteration.options,
            });
        }

        Ok(unresolved.into_iter())
    }

    /// Checks that every access control statement resolves: each grantee names
    /// a role, each table, schema, sequence or function target names an object
    /// of its kind, each policy applies to a role and each role membership
    /// names roles that this database holds, and that no `ALTER ROLE` changed
    /// a role before it was created.
    ///
    /// This is the [`AccessResolution::ClosedWorld`] verdict on a database
    /// parsed under [`AccessResolution::OpenWorld`], deferred until the whole
    /// input is in and therefore insensitive to where a grant or a policy sits
    /// relative to the `CREATE ROLE` it names.
    ///
    /// # Errors
    ///
    /// Returns the first unresolved reference as
    /// [`RoleNotFoundForGrant`](crate::errors::Error::RoleNotFoundForGrant),
    /// [`TableNotFoundForGrant`](crate::errors::Error::TableNotFoundForGrant),
    /// [`SchemaNotFound`](crate::errors::Error::SchemaNotFound),
    /// [`SequenceNotFoundForGrant`](crate::errors::Error::SequenceNotFoundForGrant),
    /// [`FunctionNotFoundForGrant`](crate::errors::Error::FunctionNotFoundForGrant),
    /// [`RoleNotFoundForPolicy`](crate::errors::Error::RoleNotFoundForPolicy),
    /// [`RoleNotFoundForMembership`](crate::errors::Error::RoleNotFoundForMembership)
    /// or
    /// [`AlterRoleNotFound`](crate::errors::Error::AlterRoleNotFound).
    /// A malformed or ambiguous target name surfaces as
    /// [`IdentifierLookupError`](crate::errors::Error::IdentifierLookupError).
    ///
    /// # Examples
    ///
    /// ```
    /// use sql_traits::prelude::*;
    /// use sqlparser::dialect::PostgreSqlDialect;
    ///
    /// let options = ParseOptions::default().with_access_resolution(AccessResolution::OpenWorld);
    ///
    /// let db = options.clone().parse(
    ///     &PostgreSqlDialect {},
    ///     "CREATE TABLE docs (id uuid PRIMARY KEY);
    ///      GRANT SELECT ON docs TO app;
    ///      CREATE POLICY docs_app ON docs TO app USING (true);
    ///      CREATE ROLE app;",
    /// )?;
    /// assert!(db.validate_access_targets().is_ok());
    ///
    /// let dangling = options.parse(
    ///     &PostgreSqlDialect {},
    ///     "CREATE TABLE docs (id uuid PRIMARY KEY);
    ///      CREATE POLICY docs_app ON docs TO app USING (true);",
    /// )?;
    /// assert!(dangling.validate_access_targets().is_err());
    /// # Ok::<(), sql_traits::errors::Error>(())
    /// ```
    pub fn validate_access_targets(&self) -> Result<(), crate::errors::Error> {
        match self.unresolved_access_references()?.next() {
            Some(UnresolvedAccessReference::GranteeRole(grantee_ident)) => {
                Err(crate::errors::Error::RoleNotFoundForGrant {
                    role_name: self.dialect.stored_name(grantee_ident),
                })
            }
            Some(UnresolvedAccessReference::GrantTable(table_obj)) => {
                Err(crate::errors::Error::TableNotFoundForGrant {
                    table_name: self.dialect.stored_object_name(table_obj),
                })
            }
            Some(UnresolvedAccessReference::GrantSchema(schema)) => {
                Err(crate::errors::Error::SchemaNotFound {
                    schema_name: self.dialect.stored_object_name(schema),
                })
            }
            Some(UnresolvedAccessReference::GrantSequence(sequence)) => {
                Err(crate::errors::Error::SequenceNotFoundForGrant {
                    sequence_name: self.dialect.stored_object_name(sequence),
                })
            }
            Some(UnresolvedAccessReference::GrantFunction(function)) => {
                Err(crate::errors::Error::FunctionNotFoundForGrant {
                    function_name: self.dialect.stored_object_name(&function.name),
                    signature: procedures::diagnostic_signature(
                        self.dialect.variant(),
                        function,
                        |data_type| {
                            crate::utils::postgres_format_type::format_type_in(self, data_type)
                        },
                    ),
                    procedure: false,
                })
            }
            Some(UnresolvedAccessReference::PolicyRole { policy, role }) => {
                Err(crate::errors::Error::RoleNotFoundForPolicy {
                    role_name: self.dialect.stored_name(role),
                    policy_name: self.dialect.stored_name(policy),
                })
            }
            Some(UnresolvedAccessReference::MembershipRole(role)) => {
                Err(crate::errors::Error::RoleNotFoundForMembership {
                    role_name: self.dialect.stored_name(role),
                })
            }
            Some(UnresolvedAccessReference::AlteredRole { role, .. }) => {
                Err(crate::errors::Error::AlterRoleNotFound {
                    role_name: self.dialect.stored_name(role),
                })
            }
            None => Ok(()),
        }
    }

    /// Helper function to process check constraints.
    fn process_check_constraint(
        check_expr: &Expr,
        create_table: &Arc<CreateTable>,
        table_metadata: &TableMetadata<CreateTable>,
        builder: &ParserDBBuilder,
        carried: &mut CarriedCalls,
    ) -> Result<CheckConstraintResult, crate::errors::Error> {
        let columns_in_expression =
            columns_in_expression::<Arc<TableAttribute<CreateTable, ColumnDef>>>(
                check_expr,
                builder.catalog_name(),
                &target_name_of_object_name(&create_table.name),
                table_metadata.column_arc_slice(),
                builder.identifier_case(),
                crate::traits::DialectLike::sqlparser_dialect(builder.dialect()),
            )?;
        let calls = builder.calls_carried(check_expr, carried);
        Ok((columns_in_expression, calls))
    }

    /// Registers `check` on the table and the builder, with the columns and
    /// functions its expression reads, a call `carried` holds a binding for
    /// keeping it.
    fn add_check_constraint(
        check: TableAttribute<CreateTable, CheckConstraint>,
        create_table: &Arc<CreateTable>,
        table_metadata: &mut TableMetadata<CreateTable>,
        builder: ParserDBBuilder,
        carried: &mut CarriedCalls,
    ) -> Result<ParserDBBuilder, crate::errors::Error> {
        let check_arc = Arc::new(check);
        table_metadata.add_check_constraint(check_arc.clone());
        let expression = &check_arc.attribute().expr;
        let (columns_in_expression, mut calls) = Self::process_check_constraint(
            expression,
            create_table,
            table_metadata,
            &builder,
            carried,
        )?;
        carried.operators.take_check(expression, &mut calls);
        let metadata = CheckMetadata::new(create_table.clone(), columns_in_expression, calls);
        Ok(builder.add_check_constraint(check_arc, metadata))
    }

    /// Helper function to create an index expression from columns.
    ///
    /// The shape mirrors a parsed parenthesized list, which is what
    /// [`crate::traits::IndexLike::is_simple`] reads: one key nests, several
    /// keys form a tuple. An ordering qualifier or an operator class qualifies
    /// a key rather than forming part of the expression, so neither appears
    /// here, and [`crate::traits::IndexLike::keys`] reports them.
    fn create_index_expression(columns: &[IndexColumn]) -> Option<Expr> {
        Self::key_list_expression(columns.iter().map(|column| &column.column.expr))
    }

    /// The expression of an index over `keys`, shaped as
    /// [`Self::create_index_expression`] describes.
    fn key_list_expression<'key>(keys: impl IntoIterator<Item = &'key Expr>) -> Option<Expr> {
        let mut keys = keys.into_iter();
        let first = keys.next()?;
        Some(match keys.next() {
            None => Expr::Nested(Box::new(first.clone())),
            Some(second) => Expr::Tuple([first, second].into_iter().chain(keys).cloned().collect()),
        })
    }

    /// Adds the index backing `unique_key`, binding the calls of its key, a
    /// binding or a selection `carried` holds kept.
    fn add_unique_key(
        unique_key: TableAttribute<CreateTable, UniqueConstraint>,
        table_metadata: &mut TableMetadata<CreateTable>,
        builder: ParserDBBuilder,
        carried: &mut CarriedCalls,
    ) -> ParserDBBuilder {
        let unique_index = Arc::new(unique_key);
        let Some(expression) = Self::create_index_expression(&unique_index.attribute().columns)
        else {
            return builder;
        };
        let mut calls = builder.calls_carried(unique_index.attribute(), carried);
        carried.operators.take(
            operator_carry::Owner::Table,
            operator_carry::Kind::UniqueKey,
            IndexLike::name(unique_index.as_ref()),
            unique_index.attribute(),
            &mut calls,
        );
        table_metadata.add_unique_index(unique_index.clone());
        let metadata = UniqueIndexMetadata::new(expression).with_calls(calls);
        builder.add_unique_index(unique_index, metadata)
    }

    #[allow(clippy::type_complexity)]
    /// Helper function to process create index statements.
    fn process_create_index(
        create_index: CreateIndex,
        builder: &ParserDBBuilder,
    ) -> Result<
        (
            Arc<TableAttribute<CreateTable, CreateIndex>>,
            IndexMetadata<TableAttribute<CreateTable, CreateIndex>>,
        ),
        crate::errors::Error,
    > {
        let table = builder.index_table(&create_index)?;
        refuse_index_in_another_schema(
            &create_index,
            || builder.dialect().stored_object_name_last(&table.name),
            table_schema_qualifier(table),
            builder.namespaces(),
            builder.identifier_case(),
            builder.dialect().variant(),
        )?;
        // `ONLY` keeps the index off the partitions, so none of them can
        // refuse it, and PostgreSQL marks it invalid while one exists.
        let has_partitions = inheritance::direct_children(builder, &StoredTable::of(table))
            .iter()
            .any(|(kind, _)| *kind == inheritance::ParentKind::PartitionOf);
        let valid = !(create_index.only && has_partitions);
        if create_index.unique && !create_index.only {
            Self::refuse_unique_index_over_foreign_partition(builder, &StoredTable::of(table))?;
        }
        stored_expressions::refuse_in_index(builder, &create_index)?;
        virtual_generated_constraints::index(builder, table, &create_index)?;
        builder.refuse_table_kinds(
            table,
            &create_index.table_name,
            &[ObjectKind::ForeignTable, ObjectKind::VirtualTable],
            crate::errors::RelationKindContext::Index,
        )?;
        index_access_methods::refuse_in_index(builder, &create_index)?;
        if builder.dialect().variant() == SqlparserDialect::PostgreSql {
            storage_parameters::index(&create_index)?;
        } else {
            validate_index_columns(&create_index.columns, &create_index.include, table, builder)?;
        }
        index_opclasses::index(&create_index, Some(table), builder)?;
        partition_keys::validate_unique_index(
            &create_index,
            table,
            builder.identifier_case(),
            builder.dialect().variant(),
        )?;

        let index_arc = Arc::new(TableAttribute::new(Arc::clone(table), create_index));
        let Some(expression) = Self::create_index_expression(&index_arc.attribute().columns) else {
            return Err(crate::errors::Error::InvalidIndex {
                index_name: index_arc.attribute().name.as_ref().map_or_else(
                    || "<unnamed>".to_string(),
                    |name| builder.dialect().stored_object_name_last(name),
                ),
                reason: "index has no columns".to_string(),
                written_token: ")".to_string(),
            });
        };
        let metadata = IndexMetadata::new(expression)
            .with_calls(builder.calls_in(index_arc.attribute()))
            .with_validity(valid);
        Ok((index_arc, metadata))
    }

    /// Creates on the stored `table` the index `definition` describes on
    /// another, under the name PostgreSQL generates for it.
    ///
    /// # Errors
    ///
    /// Returns what [`Self::process_create_index`] returns.
    fn copy_index(
        mut builder: ParserDBBuilder,
        mut definition: CreateIndex,
        table: &StoredTable,
        documentation: Option<String>,
    ) -> Result<
        (ParserDBBuilder, Arc<TableAttribute<CreateTable, CreateIndex>>),
        crate::errors::Error,
    > {
        definition.table_name = Self::stored_node(&builder, table)?.name.clone();
        definition.name =
            builder.generated_index_name(&definition)?.map(|name| ObjectName::from(vec![name]));
        definition.concurrently = false;
        definition.if_not_exists = false;
        definition.only = false;
        let (index, mut metadata) = Self::process_create_index(definition, &builder)?;
        metadata.set_documentation(documentation);
        for (_, table_metadata, _) in builder.stored_table_metadata_mut(table) {
            Arc::make_mut(table_metadata).add_index(Arc::clone(&index));
        }
        let metadata = metadata.with_key_identity(Some(builder.draw_key_identity()));
        Ok((builder.add_index(Arc::clone(&index), metadata), index))
    }

    /// Renames a table and carries every reference to it along, the stored
    /// view definitions reading it included.
    ///
    /// The rename happens before the referencing tables are rebuilt, because
    /// rebuilding a table resolves its foreign key targets against the stores
    /// and would not find the table under either name in between.
    fn rename_table_checked(
        mut builder: ParserDBBuilder,
        old_name: &ObjectName,
        new_name: ObjectName,
        if_exists: bool,
        arrays: &mut Arc<TypeArrays>,
        catalog: &mut Arc<PostgresCatalog>,
    ) -> Result<ParserDBBuilder, crate::errors::Error> {
        let Some(resolved_table) = builder.resolve_table_object_name(old_name)? else {
            if if_exists {
                return Ok(builder);
            }
            require_alter_schema(&builder, old_name)?;
            return Err(crate::errors::Error::RenameTableNotFound {
                table_name: builder.dialect().stored_object_name(old_name),
            });
        };
        let renamed = StoredTable::of(resolved_table);
        let key = stored_table_key(builder.namespaces(), resolved_table, builder.identifier_case());
        let target = RenameTarget::new(new_name, &resolved_table.name)?;
        let original = resolved_table.name.clone();
        // A rename cannot take a shell over the way a creation fills it.
        if let Some(new_ident) = object_name_last_identifier(&target.name)
            && let Some(conflicting_kind) =
                domains::rename_type_holder(&builder, new_ident, qualifier_of(&target.name).named())
        {
            return Err(crate::errors::Error::RelationNameAlreadyTaken {
                object_kind: ObjectKind::Table,
                conflicting_kind,
                object_name: builder.dialect().stored_name(new_ident),
                type_collision: relation_name_holder(
                    &builder,
                    new_ident,
                    qualifier_of(&target.name).named(),
                    None,
                )
                .is_none(),
            });
        }
        let changing_schema = !schema_qualifiers_match(
            builder.namespaces(),
            qualifier_of(&original).named(),
            qualifier_of(&target.name).named(),
            builder.identifier_case(),
        );
        let array_was_displaced = arrays.array_is_named(&original, &target.name);
        let array_move = if changing_schema {
            Arc::make_mut(arrays).move_schema(&builder, &original, &target.name)?
        } else {
            Arc::make_mut(arrays).displace(&builder, &target.name)
        };
        if let Some((previous, current)) = array_move {
            Arc::make_mut(catalog).rename_type_identity(&previous, current);
        }
        if changing_schema && let Some(name) = object_name_last_identifier(&target.name) {
            validate_relation_schema(
                &builder,
                qualifier_of(&target.name).named(),
                ObjectKind::Table,
                (&name.value, name.quote_style.is_some()),
            )?;
        }
        builder = Self::retarget_table(builder, &renamed, key, &original, &target)?;

        if !changing_schema
            && let Some((previous, current)) =
                Arc::make_mut(arrays).rename(&builder, &original, &target.name, array_was_displaced)
        {
            Arc::make_mut(catalog).rename_type_identity(&previous, current);
        }
        Arc::make_mut(catalog).rename_type_identity(&original, &target.name);
        Ok(builder)
    }

    /// Retargets a table and its references after destination validation.
    fn retarget_table(
        mut builder: ParserDBBuilder,
        renamed: &StoredTable,
        key: RelationKey,
        original: &ObjectName,
        target: &RenameTarget,
    ) -> Result<ParserDBBuilder, crate::errors::Error> {
        let readers = view_rewrites::readers(&builder, &[&key]);
        let hosts: Vec<StoredTable> = builder
            .tables()
            .map(|(table, _, _)| table.as_ref())
            .filter(|table| {
                !renamed.matches(table, builder.identifier_case())
                    && (table_references(table, renamed)
                        || inheritance::names_parent(table, renamed))
            })
            .map(StoredTable::of)
            .collect();

        let qualifiers = TableQualifiers::moved(&builder, original, target)?;
        builder.rewrite_own_qualifiers(renamed, &qualifiers);
        builder = Self::replace_table_node(builder, renamed, |_, node| {
            node.name = target.name.clone();
            qualifiers.rewrite(node);
            rewrite_foreign_key_targets(node, renamed, target);
            inheritance::rewrite_parent_names(node, renamed, target);
            Ok(())
        })?;
        for host in &hosts {
            builder = Self::replace_table_node(builder, host, |_, node| {
                rewrite_foreign_key_targets(node, renamed, target);
                inheritance::rewrite_parent_names(node, renamed, target);
                Ok(())
            })?;
        }
        builder.rewrite_table_references(renamed, target);
        builder = user_defined_types::repoint_type_references(builder, original, &target.name)?;
        if let Some(readers) = readers
            && object_name_last_identifier(&target.name).is_some()
        {
            let followed = [view_rewrites::Rename::Relation { key, to: target.name.clone() }];
            view_rewrites::follow_renames(&mut builder, readers, &followed)?;
        }
        Ok(builder)
    }

    /// The functions `DROP SCHEMA ... CASCADE` drops once the schema's tables,
    /// views and types are gone: those stored in `schema`, and those anywhere
    /// whose signature names a type the schema holds.
    fn functions_dropped_with_schema(
        builder: &ParserDBBuilder,
        schema: (&str, bool),
    ) -> Vec<Arc<CreateFunction>> {
        let case = builder.identifier_case();
        let mut doomed = signature_types::functions_naming_schema_types(builder, schema);
        for (function, _) in builder.functions() {
            if schema_qualifiers_match(
                builder.namespaces(),
                qualifier_of(&function.name).named(),
                Some(schema),
                case,
            ) && !doomed.iter().any(|held| Arc::ptr_eq(held, function))
            {
                doomed.push(Arc::clone(function));
            }
        }
        doomed
    }

    /// Removes operators and casts naming dropped types or running their
    /// removed functions, the rows of the removed operators a statement added
    /// joining `drop`.
    fn drop_facts_for_type_drop(
        catalog: &mut Arc<PostgresCatalog>,
        builder: &ParserDBBuilder,
        drop: &mut user_defined_types::TypeDrop,
        arrays: &TypeArrays,
    ) {
        if drop.types.is_empty() && drop.functions.is_empty() {
            return;
        }
        let catalog = Arc::make_mut(catalog);
        let naming = catalog.drop_facts_naming_types(&drop.types);
        let running = catalog.drop_facts_declaring_functions(
            arrays,
            &drop.functions,
            builder.identifier_case(),
        );
        drop.operators.extend(naming);
        drop.operators.extend(running);
    }

    /// Moves every function and relation stored in schema `from` to `to`,
    /// carrying every reference to each along, as `ALTER SCHEMA ... RENAME TO`
    /// does.
    ///
    /// # Errors
    ///
    /// Returns [`crate::errors::Error::MovedFunctionCallAmbiguous`] when a
    /// stored call may reach both a function of the schema and one elsewhere,
    /// and the refusals moving a relation meets.
    fn move_schema_contents(
        mut builder: ParserDBBuilder,
        from: (&str, bool),
        to: (&str, bool),
        arrays: &mut Arc<TypeArrays>,
        catalog: &mut Arc<PostgresCatalog>,
    ) -> Result<ParserDBBuilder, crate::errors::Error> {
        let namespaces = builder.namespaces();
        let case = builder.identifier_case();
        let in_from = |qualifier: SchemaQualifier<'_>| {
            schema_qualifiers_match(namespaces, qualifier, Some(from), case)
        };
        let functions = builder
            .functions()
            .iter()
            .filter(|(function, _)| in_from(qualifier_of(&function.name).named()))
            .filter_map(|(function, _)| {
                let ident = object_name_last_identifier(&function.name)?.clone();
                Some((
                    Arc::clone(function),
                    ObjectName::from(vec![stored_ident(to.0, to.1), ident]),
                ))
            })
            .collect();
        let relocations = function_moves::Moves::new(functions, builder.dialect().variant());
        builder = function_moves::move_functions(builder, &relocations)?;

        builder = sequences::move_sequences(builder, from, to)?;
        let tables: Vec<(ObjectName, Ident)> = builder
            .tables()
            .map(|(table, _, _)| table.as_ref())
            .filter(|table| in_from(table_schema_qualifier(table)))
            .filter_map(|table| {
                Some((table.name.clone(), object_name_last_identifier(&table.name)?.clone()))
            })
            .collect();
        for (name, ident) in tables {
            let moved = ObjectName::from(vec![stored_ident(to.0, to.1), ident]);
            builder = Self::rename_table_checked(builder, &name, moved, false, arrays, catalog)?;
        }
        views::move_views(builder, from, to)
    }

    /// Replaces the stored node of a table with the one `edit` produces and
    /// recomputes every model object derived from it.
    ///
    /// Follows [`Self::alter_table_constraints`]: the node is the single source
    /// of truth, so objects that follow from it are rebuilt rather than
    /// patched, and `CREATE INDEX` indexes are detached and re-attached
    /// because they do not follow from it. An index names its table, so a node
    /// whose name changed takes its indexes with it.
    fn replace_table_node(
        builder: ParserDBBuilder,
        stored: &StoredTable,
        edit: impl FnOnce(&CreateTable, &mut CreateTable) -> Result<(), crate::errors::Error>,
    ) -> Result<ParserDBBuilder, crate::errors::Error> {
        Self::replace_table_node_carrying(builder, stored, |_| {}, edit)
    }

    /// Replaces the stored node of a table as [`Self::replace_table_node`]
    /// does, letting `carry` adjust the bindings the rebuilt objects keep
    /// before they are rebuilt.
    fn replace_table_node_carrying(
        builder: ParserDBBuilder,
        stored: &StoredTable,
        carry: impl FnOnce(&mut CarriedCalls),
        edit: impl FnOnce(&CreateTable, &mut CreateTable) -> Result<(), crate::errors::Error>,
    ) -> Result<ParserDBBuilder, crate::errors::Error> {
        Self::rebuild_table_node(builder, stored, &[], None, None, |_| {}, carry, edit)
    }

    /// Replaces the stored node of a table as [`Self::replace_table_node`]
    /// does, `edit` removing the constraint at `removed`, whose generated name
    /// goes while every other one keeps its own.
    fn replace_table_node_removing(
        builder: ParserDBBuilder,
        stored: &StoredTable,
        removed: constraint_names::Position,
        edit: impl FnOnce(&CreateTable, &mut CreateTable) -> Result<(), crate::errors::Error>,
    ) -> Result<ParserDBBuilder, crate::errors::Error> {
        Self::rebuild_table_node(builder, stored, &[], None, Some(removed), |_| {}, |_| {}, edit)
    }

    fn replace_table_node_with_collations(
        builder: ParserDBBuilder,
        stored: &StoredTable,
        collations: &[CreatedCollationMetadata],
        catalog: Option<&PostgresCatalog>,
        preserve: impl FnOnce(&mut Vec<PreservedColumnMetadata>),
        edit: impl FnOnce(&CreateTable, &mut CreateTable) -> Result<(), crate::errors::Error>,
    ) -> Result<ParserDBBuilder, crate::errors::Error> {
        Self::rebuild_table_node(builder, stored, collations, catalog, None, preserve, |_| {}, edit)
    }

    /// Rebuilds a table from the node `edit` makes of its stored one,
    /// `removed` naming the constraint the edit removes, if it removes one,
    /// `preserve` adjusting the column metadata the rebuild keeps and `carry`
    /// the call bindings.
    #[expect(
        clippy::too_many_arguments,
        reason = "each argument is an independent aspect of the one rebuild"
    )]
    fn rebuild_table_node(
        mut builder: ParserDBBuilder,
        stored: &StoredTable,
        collations: &[CreatedCollationMetadata],
        catalog: Option<&PostgresCatalog>,
        removed: Option<constraint_names::Position>,
        preserve: impl FnOnce(&mut Vec<PreservedColumnMetadata>),
        carry: impl FnOnce(&mut CarriedCalls),
        edit: impl FnOnce(&CreateTable, &mut CreateTable) -> Result<(), crate::errors::Error>,
    ) -> Result<ParserDBBuilder, crate::errors::Error> {
        let Some(position) = builder.stored_table_position(stored) else {
            return Err(ObjectKind::Table.not_in_database(&stored.name).into());
        };
        let empty_catalog = PostgresCatalog::empty();
        let catalog = catalog.unwrap_or(&empty_catalog);

        let (previous_node, mut previous_metadata, identity) =
            builder.tables_mut().remove(position);
        let mut replacement = (*previous_node).clone();
        edit(&previous_node, &mut replacement)?;
        record_implied_not_null(
            &mut replacement,
            builder.dialect().variant(),
            builder.identifier_case(),
        );

        let mut metadata = Self::carried_table_metadata(
            Arc::make_mut(&mut previous_metadata),
            &previous_node,
            &replacement,
            removed,
        );
        replica_identity::follow_rebuild(
            &mut metadata,
            &previous_node,
            previous_metadata.recorded_constraint_names(),
            &replacement,
            builder.identifier_case(),
        );

        let mut preserved_collations =
            preserved_column_metadata_for_table(&builder, &previous_node);
        preserve(&mut preserved_collations);

        let recorded = previous_metadata.recorded_constraint_names();
        let names = (
            constraint_names::check_names(&previous_node, recorded),
            constraint_names::exclusion_names(&previous_node, recorded),
        );
        let (detached_indices, mut carried) = builder.take_table_derived_objects(
            &stored.name,
            stored.name_quoted,
            stored.schema.as_deref(),
            stored.schema_quoted,
            names,
        );
        Self::carry_table_operators(
            &mut carried,
            (&previous_node, Arc::make_mut(&mut previous_metadata)),
            (&replacement, &metadata),
            &preserved_collations,
        );
        // The hook may respell every recorded binding, the exclusions' too.
        carry(&mut carried);

        let replacement = Arc::new(replacement);
        foreign_key_types::follow_target_replacement(&mut builder, &previous_node, &replacement);

        let renamed = !stored.matches(&replacement, builder.identifier_case());
        for (mut index, expression, selections, key_identity, valid, documentation) in
            detached_indices
        {
            if renamed {
                index.table_name = replacement.name.clone();
            }
            index_opclasses::index(&index, Some(&replacement), &builder)?;
            // The expression follows the column list, which a column rename
            // rewrites, so it is recomputed rather than carried over.
            let expression = Self::create_index_expression(&index.columns).unwrap_or(expression);
            let index = Arc::new(TableAttribute::new(replacement.clone(), index));
            metadata.add_index(index.clone());
            let mut calls = builder.calls_carried(index.attribute(), &mut carried);
            carried.operators.take_index(index.attribute(), selections, &mut calls);
            let mut metadata = IndexMetadata::new(expression)
                .with_calls(calls)
                .with_key_identity(key_identity)
                .with_validity(valid);
            metadata.set_documentation(documentation);
            builder = builder.add_index(index, metadata);
        }

        let attached_indexes =
            (!metadata.partition_indexes().is_empty()).then(|| StoredTable::of(&replacement));
        builder = Self::ingest_table_node_with_collations(
            builder,
            replacement,
            metadata,
            collations,
            catalog,
            &preserved_collations,
            TableOrigin::Replacement(identity, Box::new(carried)),
        )?;
        if let Some(current) = attached_indexes {
            partition_indexes::prune(&mut builder, &current)?;
        }
        // A sequence owned by a column the rebuild left out goes with it, and
        // an identity sequence takes its column's type.
        sequences::drop_orphaned_sequences(&mut builder);
        sequences::follow_identity_types(&mut builder)?;
        Ok(builder)
    }

    /// The metadata a table rebuilt from `previous_node` into `replacement`
    /// keeps from `previous_metadata`, the settings no node spells, each
    /// following its column or constraint to the rebuilt node.
    fn carried_table_metadata(
        previous_metadata: &mut TableMetadata<CreateTable>,
        previous_node: &CreateTable,
        replacement: &CreateTable,
        removed: Option<constraint_names::Position>,
    ) -> TableMetadata<CreateTable> {
        let mut metadata: TableMetadata<CreateTable> = TableMetadata::default();
        metadata.set_rls_enabled(previous_metadata.rls_enabled());
        metadata.set_rls_forced(previous_metadata.rls_forced());
        metadata.set_owner(previous_metadata.owner().map(str::to_string));
        metadata.set_owner_privileges(previous_metadata.take_owner_privileges());
        metadata.set_revocations(previous_metadata.take_revocations());
        metadata.set_documentation(previous_metadata.take_documentation());
        metadata.set_foreign_source(previous_metadata.take_foreign_source());
        metadata.set_virtual_source(previous_metadata.take_virtual_source());
        metadata.set_hidden_column_names(virtual_tables::follow_hidden_columns(
            previous_metadata.hidden_column_names(),
            previous_node,
            replacement,
        ));
        metadata.set_shadow_suffixes(previous_metadata.take_shadow_suffixes());
        // Which columns came from a parent is not spelled by the node, so it
        // has to survive the rebuild the way the other unspelled settings do.
        metadata.set_inherited_column_names(previous_metadata.inherited_column_names().to_vec());
        metadata.set_inherited_not_null(previous_metadata.inherited_not_null().to_vec());
        *metadata.partition_indexes_mut() =
            core::mem::take(previous_metadata.partition_indexes_mut());
        metadata.set_inherited_constraints(inheritance::follow_constraint_rewrite(
            previous_metadata.inherited_constraints(),
            &previous_node.constraints,
            &replacement.constraints,
        ));
        metadata.set_unvalidated_constraints(inheritance::follow_constraint_rewrite(
            previous_metadata.unvalidated_constraints(),
            &previous_node.constraints,
            &replacement.constraints,
        ));
        metadata.set_recorded_constraint_names(constraint_names::follow(
            previous_metadata.recorded_constraint_names(),
            previous_node,
            replacement,
            removed,
        ));
        metadata.set_replica_identity(previous_metadata.take_replica_identity());
        metadata.set_key_creations(constraint_names::follow(
            previous_metadata.key_creations(),
            previous_node,
            replacement,
            removed,
        ));
        metadata.set_primary_key_references(constraint_names::follow(
            previous_metadata.primary_key_references(),
            previous_node,
            replacement,
            removed,
        ));
        metadata.set_constraint_documentation(constraint_names::follow(
            previous_metadata.constraint_documentation(),
            previous_node,
            replacement,
            removed,
        ));
        metadata.set_index_documentation(constraint_names::follow(
            previous_metadata.index_documentation(),
            previous_node,
            replacement,
            removed,
        ));
        metadata
    }

    /// Has `carried` hold the operator selections of the partition key of
    /// `previous`, and read the rebuilt expressions over the columns
    /// `preserved` keeps and the check names `replacement` gives.
    fn carry_table_operators(
        carried: &mut CarriedCalls,
        (previous, previous_metadata): (&CreateTable, &mut TableMetadata<CreateTable>),
        (replacement, metadata): (&CreateTable, &TableMetadata<CreateTable>),
        preserved: &[PreservedColumnMetadata],
    ) {
        if let Some(entries) = partition_keys::key_entries(previous) {
            let calls = previous_metadata.partition_key_calls_mut();
            carried.record(entries, calls);
            carried.operators.record_partition_key(calls);
        }
        let columns = preserved
            .iter()
            .filter_map(|preserved| {
                let name = if preserved.column_name_quoted {
                    Ident::with_quote('"', preserved.column_name.as_str())
                } else {
                    Ident::new(preserved.column_name.as_str())
                };
                Some((name, preserved.identity?))
            })
            .collect();
        let check_names =
            constraint_names::check_names(replacement, metadata.recorded_constraint_names());
        carried.operators.rebuild(columns, check_names);
    }

    /// Helper function to process column options.
    fn process_column_options(
        column: &Arc<TableAttribute<CreateTable, ColumnDef>>,
        create_table: &Arc<CreateTable>,
        table_metadata: &mut TableMetadata<CreateTable>,
        mut builder: ParserDBBuilder,
        carried: &mut CarriedCalls,
        transformed: bool,
    ) -> Result<ParserDBBuilder, crate::errors::Error> {
        let options = &column.attribute().options;
        for (position, option) in options.iter().enumerate() {
            // sqlparser reads the direction SQLite lets a column's primary
            // key carry, and the conflict clause after it, as options of their
            // own, and SQLite binds both to the constraint written before them.
            let mut following = options[position + 1..].iter().map(|next| &next.option).peekable();
            let sort = following
                .next_if(|next| key_nullability::written_direction(next).is_some())
                .and_then(key_nullability::written_direction);
            let conflict_clause = match following.next() {
                Some(ColumnOption::OnConflict(keyword)) => Some(*keyword),
                _ => None,
            };
            if !transformed && let ColumnOption::ForeignKey(foreign_key) = &option.option {
                Self::validate_foreign_key_deferral(&builder, &create_table.name, foreign_key)?;
                continue;
            }
            let lent_check = column.part(|column| {
                match &column.options.get(position)?.option {
                    ColumnOption::Check(check) => Some(check),
                    _ => None,
                }
            });
            if let Some(check) = lent_check {
                builder = Self::add_check_constraint(
                    check,
                    create_table,
                    table_metadata,
                    builder,
                    carried,
                )?;
                continue;
            }
            match &option.option {
                ColumnOption::Unique(unique_constraint) => {
                    let mut unique_constraint = unique_constraint.clone();
                    // sqlparser keeps the name of an inline constraint on the
                    // option rather than inside the constraint, so without this
                    // the index behind `CONSTRAINT c UNIQUE` would read back
                    // anonymous while the table-constraint spelling of the same
                    // thing reads back as `c`.
                    unique_constraint.name.clone_from(&option.name);
                    unique_constraint.columns.push(IndexColumn {
                        column: OrderByExpr {
                            expr: Expr::Identifier(column.attribute().name.clone()),
                            options: OrderByOptions::default(),
                            with_fill: None,
                        },
                        operator_class: None,
                    });
                    unique_constraint.on_conflict =
                        unique_constraint.on_conflict.or(conflict_clause);
                    builder = Self::add_unique_key(
                        TableAttribute::new(Arc::clone(create_table), unique_constraint),
                        table_metadata,
                        builder,
                        carried,
                    );
                }
                ColumnOption::PrimaryKey(primary_key) => {
                    let primary_key_unique_constraint = UniqueConstraint {
                        name: option.name.clone(),
                        index_name: None,
                        index_type_display: sqlparser::ast::KeyOrIndexDisplay::None,
                        index_type: None,
                        columns: vec![IndexColumn {
                            column: OrderByExpr {
                                expr: Expr::Identifier(column.attribute().name.clone()),
                                options: OrderByOptions { sort, nulls_first: None },
                                with_fill: None,
                            },
                            operator_class: None,
                        }],
                        include: vec![],
                        index_options: vec![],
                        characteristics: primary_key.characteristics,
                        nulls_distinct: sqlparser::ast::NullsDistinctOption::None,
                        on_conflict: primary_key.on_conflict.or(conflict_clause),
                    };
                    builder = Self::add_unique_key(
                        TableAttribute::new(
                            Arc::clone(create_table),
                            primary_key_unique_constraint,
                        ),
                        table_metadata,
                        builder,
                        carried,
                    );

                    table_metadata.set_primary_key(vec![column.clone()]);
                }
                // PostgreSQL reads a generation expression over the table's
                // columns, as it reads a check constraint.
                ColumnOption::Generated { generation_expr: Some(expression), .. }
                    if !transformed
                        && matches!(builder.dialect().variant(), SqlparserDialect::PostgreSql) =>
                {
                    generated_expressions::references(&builder, create_table, expression)?;
                }
                _ => {}
            }
        }
        Ok(builder)
    }

    /// Resolves the table a foreign key references, refusing a view or a
    /// foreign table holding the name, which cannot be referenced.
    ///
    /// A written target resolves through the search path, which carries
    /// `public`, so a bare `parent` reaches `public.parent` as it does in the
    /// database. The table being created is chained in so a table may
    /// reference itself.
    fn foreign_key_target<'a>(
        builder: &'a ParserDBBuilder,
        create_table: &'a Arc<CreateTable>,
        fk: &ForeignKeyConstraint,
        targets: KeyTargets,
    ) -> Result<&'a Arc<CreateTable>, crate::errors::Error> {
        let case = builder.identifier_case();
        let referenced = object_name_last_part(&fk.foreign_table).map_or("", |(name, _)| name);
        let tables = || {
            builder
                .tables_named(referenced)
                .map(|(table, _, _)| table)
                .chain(core::iter::once(create_table))
        };
        let referenced_table = match targets {
            KeyTargets::Written => {
                resolve_stored_table_object_name_on_search_path_in_iter(
                    builder.dialect().variant(),
                    builder.namespaces(),
                    tables(),
                    &fk.foreign_table,
                    || builder.search_path(),
                    case,
                    |key| builder.relation_key_is_held(key, case),
                )?
            }
            KeyTargets::Bound => {
                resolve_table_object_name_in_iter(
                    builder.dialect().variant(),
                    builder.namespaces(),
                    tables().map(AsRef::as_ref),
                    &fk.foreign_table,
                    case,
                )?
                .and_then(|found| tables().find(|table| core::ptr::eq(table.as_ref(), found)))
            }
        };
        let Some(referenced_table) = referenced_table else {
            return Err(builder.unreachable_foreign_key_target(&create_table.name, fk));
        };
        builder.refuse_table_kinds(
            referenced_table,
            &fk.foreign_table,
            &[ObjectKind::ForeignTable],
            crate::errors::RelationKindContext::ForeignKey,
        )?;
        Ok(referenced_table)
    }

    /// Validates the deferral options without resolving the foreign-key target.
    fn validate_foreign_key_deferral(
        builder: &ParserDBBuilder,
        table_name: &ObjectName,
        foreign_key: &ForeignKeyConstraint,
    ) -> Result<(), crate::errors::Error> {
        if let Some(characteristics) = foreign_key.characteristics
            && characteristics.deferrable == Some(false)
            && characteristics.initially == Some(DeferrableInitial::Deferred)
            && !builder.dialect().variant().is_sqlite()
        {
            return Err(crate::errors::Error::InitiallyDeferredNotDeferrable {
                table_name: builder.dialect().stored_object_name_last(table_name),
            });
        }
        Ok(())
    }

    /// Resolves and installs the foreign keys after table-name validation,
    /// reading their targets as `targets` says.
    fn process_foreign_keys(
        create_table: &Arc<CreateTable>,
        table_metadata: &mut TableMetadata<CreateTable>,
        mut builder: ParserDBBuilder,
        targets: KeyTargets,
    ) -> Result<ParserDBBuilder, crate::errors::Error> {
        for (column_position, column) in create_table.columns.iter().enumerate() {
            for (option_position, option) in column.options.iter().enumerate() {
                if let ColumnOption::ForeignKey(foreign_key) = &option.option {
                    let mut foreign_key = foreign_key.clone();
                    foreign_key.name.clone_from(&option.name);
                    foreign_key.columns.push(column.name.clone());
                    builder = Self::process_foreign_key_table_constraint(
                        TableAttribute::new(Arc::clone(create_table), foreign_key),
                        constraint_names::Slot::Column {
                            column: column_position,
                            option: option_position,
                            def: column,
                            held: option,
                        },
                        create_table,
                        table_metadata,
                        builder,
                        targets,
                    )?;
                }
            }
        }
        for (position, constraint) in create_table.constraints.iter().enumerate() {
            if let Some(foreign_key) =
                Self::lend_constraint(create_table, position, foreign_key_constraint)
            {
                builder = Self::process_foreign_key_table_constraint(
                    foreign_key,
                    constraint_names::Slot::Table(position, constraint),
                    create_table,
                    table_metadata,
                    builder,
                    targets,
                )?;
            }
        }
        Ok(builder)
    }

    /// Resolves and installs a foreign-key constraint.
    fn process_foreign_key_table_constraint(
        foreign_key: TableAttribute<CreateTable, ForeignKeyConstraint>,
        slot: constraint_names::Slot<'_>,
        create_table: &Arc<CreateTable>,
        table_metadata: &mut TableMetadata<CreateTable>,
        builder: ParserDBBuilder,
        targets: KeyTargets,
    ) -> Result<ParserDBBuilder, crate::errors::Error> {
        let fk_arc = Arc::new(foreign_key);
        let fk = fk_arc.attribute();
        let case = builder.identifier_case();
        let postgres = matches!(builder.dialect().variant(), SqlparserDialect::PostgreSql);
        let mut host_columns = Vec::new();
        for column_ident in &fk.columns {
            let column = table_metadata
                .column_arcs()
                .find(|column| case_idents_match(&column.attribute().name, column_ident, case))
                .ok_or_else(|| {
                    crate::errors::Error::HostColumnNotFoundForForeignKey {
                        host_column: builder.dialect().stored_name(column_ident),
                        host_table: builder.dialect().stored_object_name_last(&create_table.name),
                    }
                })?;
            if postgres {
                host_columns.push(foreign_key_types::BoundColumn::of(column.attribute()));
            }
        }

        if builder.dialect().variant().binds_foreign_keys_on_use() {
            refuse_unequal_written_lists(create_table, fk)?;
        } else {
            let (target, referenced_columns) =
                Self::refuse_unreachable_target(&builder, create_table, fk, targets)?;
            let generated_action_refusal = if matches!(
                fk.on_update,
                Some(
                    ReferentialAction::Cascade
                        | ReferentialAction::SetNull
                        | ReferentialAction::SetDefault
                )
            ) {
                Some(crate::errors::Error::InvalidForeignKeyUpdateActionForGeneratedColumn)
            } else if matches!(
                fk.on_delete,
                Some(ReferentialAction::SetNull | ReferentialAction::SetDefault)
            ) {
                Some(crate::errors::Error::InvalidForeignKeyDeleteActionForGeneratedColumn)
            } else {
                None
            };
            if let Some(refusal) = generated_action_refusal
                && matches!(builder.dialect().variant(), SqlparserDialect::PostgreSql)
                && create_table.columns.iter().any(|column| {
                    column.options.iter().any(|option| {
                        matches!(
                            option.option,
                            ColumnOption::Generated { generation_expr: Some(_), .. }
                        )
                    }) && fk.columns.iter().any(|referencing| {
                        case.identifiers_match(
                            &column.name.value,
                            column.name.quote_style.is_some(),
                            &referencing.value,
                            referencing.quote_style.is_some(),
                        )
                    })
                })
            {
                return Err(refusal);
            }
            virtual_generated_constraints::foreign_key(&builder, create_table, fk)?;
            if postgres {
                table_metadata.add_pending_foreign_key(ResolvedForeignKey {
                    binding: foreign_key_types::BoundForeignKey {
                        key: fk_arc.clone(),
                        target: target.clone(),
                        columns: host_columns
                            .into_iter()
                            .zip(referenced_columns)
                            .map(|(host, referenced)| {
                                foreign_key_types::ColumnPair { host, referenced }
                            })
                            .collect(),
                    },
                    position: slot.position(),
                    rendering: slot.rendering(),
                });
            }
        }
        table_metadata.add_foreign_key(fk_arc.clone());
        let builder = builder.add_foreign_key(fk_arc, ());
        Ok(builder)
    }

    /// Refuses a foreign key whose target the database would not accept when
    /// the key is declared, which is an absent table, a column it lacks, a
    /// column named twice, or a column list with no unique key behind it or of
    /// another width.
    fn refuse_unreachable_target<'table>(
        builder: &'table ParserDBBuilder,
        create_table: &'table Arc<CreateTable>,
        fk: &ForeignKeyConstraint,
        targets: KeyTargets,
    ) -> Result<(&'table Arc<CreateTable>, Vec<foreign_key_types::BoundColumn>), crate::errors::Error>
    {
        let case = builder.identifier_case();
        let referenced_table_name = builder.dialect().stored_object_name_last(&fk.foreign_table);
        let referenced_table = Self::foreign_key_target(builder, create_table, fk, targets)?;
        refuse_reference_across_storage(
            create_table,
            referenced_table,
            builder.dialect().variant(),
        )?;

        let mut columns = Vec::new();
        for column_ident in &fk.referred_columns {
            let column = referenced_table
                .columns
                .iter()
                .find(|column| case_idents_match(&column.name, column_ident, case))
                .ok_or_else(|| {
                    crate::errors::Error::ReferencedColumnNotFoundForForeignKey {
                        referenced_column: builder.dialect().stored_name(column_ident),
                        referenced_table: referenced_table_name.clone(),
                        host_table: builder.dialect().stored_object_name_last(&create_table.name),
                    }
                })?;
            if matches!(builder.dialect().variant(), SqlparserDialect::PostgreSql) {
                columns.push(foreign_key_types::BoundColumn::of(column));
            }
        }

        if matches!(
            builder.dialect().variant(),
            SqlparserDialect::PostgreSql | SqlparserDialect::Generic
        ) && fk.referred_columns.iter().enumerate().any(|(position, column)| {
            fk.referred_columns[..position].iter().any(|previous| {
                case.identifiers_match(
                    previous.value.as_str(),
                    previous.quote_style.is_some(),
                    column.value.as_str(),
                    column.quote_style.is_some(),
                )
            })
        }) {
            return Err(crate::errors::Error::DuplicateReferencedColumnsForForeignKey);
        }

        // A `CREATE UNIQUE INDEX` counts and lives in the builder, not the
        // node. A key still naming no columns was bound to a target holding no
        // primary key it may read, which a deferrable one is not.
        let referred: Vec<&Ident> = fk.referred_columns.iter().collect();
        if referred.is_empty() && has_deferrable_primary_key(referenced_table) {
            return Err(crate::errors::Error::DeferrablePrimaryKeyForForeignKey {
                referenced_table: referenced_table_name,
                host_table: builder.dialect().stored_object_name_last(&create_table.name),
            });
        }
        let unique_indexes = builder
            .indices()
            .iter()
            .filter(|(_, metadata)| metadata.is_valid())
            .map(|(index, _)| index.attribute())
            .filter(|index| {
                index.unique
                    && table_matches_object_name(
                        builder.namespaces(),
                        referenced_table.as_ref(),
                        &index.table_name,
                    )
            });
        let invalid = referenced_keys::invalid_keys(builder, referenced_table);
        if referred.is_empty()
            || !is_valid_candidate_key(referenced_table, &invalid, unique_indexes, &referred, case)
        {
            if is_deferrable_key(referenced_table, &referred, case) {
                return Err(crate::errors::Error::DeferrableUniqueKeyForForeignKey {
                    referenced_table: referenced_table_name,
                    host_table: builder.dialect().stored_object_name_last(&create_table.name),
                });
            }
            return Err(crate::errors::Error::ReferencedColumnsNotUniqueForForeignKey {
                referenced_columns: referred
                    .iter()
                    .map(|ident| builder.dialect().stored_name(ident))
                    .collect::<Vec<_>>()
                    .join(", "),
                referenced_table: referenced_table_name,
                host_table: builder.dialect().stored_object_name_last(&create_table.name),
            });
        }

        // The columns pair up by position, so the two lists must be as long
        // as each other. PostgreSQL asks this after looking for the unique
        // key, so a foreign key failing both reports the missing key.
        if fk.columns.len() != referred.len() {
            return Err(crate::errors::Error::ForeignKeyColumnCountMismatch {
                host_table: builder.dialect().stored_object_name_last(&create_table.name),
                host_columns: fk.columns.len(),
                referenced_table: referenced_table_name,
                referenced_columns: referred.len(),
            });
        }
        Ok((referenced_table, columns))
    }

    /// Lends the constraint at `position` of `table` when `kind` picks it out,
    /// read in place rather than copied.
    fn lend_constraint<C: 'static>(
        table: &Arc<CreateTable>,
        position: usize,
        kind: impl for<'table> FnOnce(&'table TableConstraint) -> Option<&'table C>,
    ) -> Option<TableAttribute<CreateTable, C>> {
        TableAttribute::declared_in(Arc::clone(table), |table| {
            kind(table.constraints.get(position)?)
        })
    }

    /// Helper function to process table constraints.
    fn process_table_constraints(
        create_table: &Arc<CreateTable>,
        table_metadata: &mut TableMetadata<CreateTable>,
        mut builder: ParserDBBuilder,
        carried: &mut CarriedCalls,
        transformed: bool,
    ) -> Result<ParserDBBuilder, crate::errors::Error> {
        let case = builder.identifier_case();
        for (position, constraint) in create_table.constraints.iter().enumerate() {
            if !transformed {
                Self::validate_key_columns(constraint, create_table, &builder, false)?;
            }
            if let Some(check) = Self::lend_constraint(create_table, position, check_constraint) {
                builder = Self::add_check_constraint(
                    check,
                    create_table,
                    table_metadata,
                    builder,
                    carried,
                )?;
                continue;
            }
            if let Some(unique) = Self::lend_constraint(create_table, position, unique_constraint) {
                builder =
                    Self::add_unique_table_constraint(unique, table_metadata, builder, carried)?;
                continue;
            }
            match constraint {
                TableConstraint::ForeignKey(foreign_key) if !transformed => {
                    Self::validate_foreign_key_deferral(&builder, &create_table.name, foreign_key)?;
                }
                TableConstraint::PrimaryKey(pk) => {
                    let mut primary_key_columns = Vec::new();
                    for col_name in &pk.columns {
                        let column_name = primary_key_column(
                            &col_name.column.expr,
                            create_table,
                            builder.dialect().variant(),
                        )?;
                        primary_key_columns.extend(
                            table_metadata
                                .column_arcs()
                                .filter(|col: &&Arc<TableAttribute<CreateTable, ColumnDef>>| {
                                    case.identifiers_match(
                                        col.column_name(),
                                        col.column_name_is_quoted(),
                                        column_name.value.as_str(),
                                        column_name.quote_style.is_some(),
                                    )
                                })
                                .cloned(),
                        );
                    }

                    let primary_key_unique_constraint = UniqueConstraint {
                        name: pk.name.clone(),
                        index_name: None,
                        index_type_display: sqlparser::ast::KeyOrIndexDisplay::None,
                        index_type: pk.index_type.clone(),
                        columns: pk.columns.clone(),
                        include: pk.include.clone(),
                        index_options: pk.index_options.clone(),
                        characteristics: pk.characteristics,
                        nulls_distinct: sqlparser::ast::NullsDistinctOption::None,
                        on_conflict: pk.on_conflict,
                    };
                    builder = Self::add_unique_key(
                        TableAttribute::new(
                            Arc::clone(create_table),
                            primary_key_unique_constraint,
                        ),
                        table_metadata,
                        builder,
                        carried,
                    );

                    table_metadata.set_primary_key(primary_key_columns);
                }
                TableConstraint::NotNull(not_null) => {
                    let declared = table_metadata.column_arcs().any(|declared| {
                        case.identifiers_match(
                            declared.column_name(),
                            declared.column_name_is_quoted(),
                            not_null.column.value.as_str(),
                            not_null.column.quote_style.is_some(),
                        )
                    });
                    if !declared {
                        return Err(LookupError::ColumnNotFound {
                            table_name: builder
                                .dialect()
                                .stored_object_name_last(&create_table.name),
                            column_name: builder.dialect().stored_name(&not_null.column),
                            site: crate::errors::ColumnLookupSite::Relation,
                        }
                        .into());
                    }
                }
                _ => {}
            }
        }
        Ok(builder)
    }

    /// Adds `unique_key`, written among the constraints of the table, whose
    /// columns [`Self::validate_key_columns`] already checked.
    fn add_unique_table_constraint(
        unique_key: TableAttribute<CreateTable, UniqueConstraint>,
        table_metadata: &mut TableMetadata<CreateTable>,
        builder: ParserDBBuilder,
        carried: &mut CarriedCalls,
    ) -> Result<ParserDBBuilder, crate::errors::Error> {
        Self::refuse_postgres_unique_expression(
            builder.dialect().variant(),
            unique_key.attribute(),
        )?;
        Ok(Self::add_unique_key(unique_key, table_metadata, builder, carried))
    }

    /// Refuses an entry of `constraint` other than a plain column under
    /// PostgreSQL, whose grammar lists only column names in a `UNIQUE`
    /// constraint, an expression key being written as `CREATE UNIQUE INDEX`.
    fn refuse_postgres_unique_expression(
        dialect: SqlparserDialect,
        constraint: &UniqueConstraint,
    ) -> Result<(), crate::errors::Error> {
        if dialect != SqlparserDialect::PostgreSql {
            return Ok(());
        }
        let Some(entry) = constraint
            .columns
            .iter()
            .find(|entry| !matches!(entry.column.expr, Expr::Identifier(_)))
        else {
            return Ok(());
        };
        Err(crate::errors::Error::InvalidIndex {
            index_name: constraint
                .name
                .as_ref()
                .map_or_else(|| "<unnamed>".to_string(), |name| dialect.stored_name(name)),
            reason: format!(
                "unique constraint entries must be plain columns, found expression `{}`",
                entry.column.expr
            ),
            written_token: Self::unique_constraint_expression_token(&entry.column.expr),
        })
    }

    /// The first token a column-name list cannot consume from an expression.
    fn unique_constraint_expression_token(expression: &Expr) -> String {
        match expression {
            Expr::CompoundIdentifier(_) => ".".to_string(),
            Expr::Function(function) => {
                if function.name.0.len() > 1 { "." } else { "(" }.to_string()
            }
            Expr::BinaryOp { left, op, .. } if matches!(left.as_ref(), Expr::Identifier(_)) => {
                op.to_string()
            }
            Expr::BinaryOp { left, .. } => Self::unique_constraint_expression_token(left),
            Expr::Nested(_) => "(".to_string(),
            Expr::Cast { expr, kind: sqlparser::ast::CastKind::DoubleColon, .. } => {
                if matches!(expr.as_ref(), Expr::Identifier(_)) {
                    "::".to_string()
                } else {
                    Self::unique_constraint_expression_token(expr)
                }
            }
            _ => {
                let written = expression.to_string();
                sqlparser::tokenizer::Tokenizer::new(
                    &sqlparser::dialect::PostgreSqlDialect {},
                    &written,
                )
                .tokenize()
                .ok()
                .and_then(|tokens| {
                    tokens
                        .into_iter()
                        .find(|token| !matches!(token, sqlparser::tokenizer::Token::Whitespace(_)))
                })
                .map_or(written, |token| token.to_string())
            }
        }
    }

    /// Resolves key and included columns, optionally through parents, and
    /// refuses repeated keys.
    fn validate_key_columns(
        constraint: &TableConstraint,
        create_table: &CreateTable,
        builder: &ParserDBBuilder,
        inherited: bool,
    ) -> Result<(), crate::errors::Error> {
        let case = builder.identifier_case();
        let (columns, include, kind) = match constraint {
            TableConstraint::Unique(unique) => {
                (&unique.columns, &unique.include, KeyConstraint::Unique)
            }
            TableConstraint::PrimaryKey(primary_key) => {
                (&primary_key.columns, &primary_key.include, KeyConstraint::PrimaryKey)
            }
            TableConstraint::Index(index)
                if refuses_repeated_index_columns(builder.dialect().variant()) =>
            {
                return match first_repeated_key_column(&index.columns, case) {
                    Some(name) => Err(repeated_index_column(create_table, name)),
                    None => Ok(()),
                };
            }
            _ => return Ok(()),
        };
        let refuses_repeats = refuses_repeated_key_columns(builder.dialect().variant());
        let resolve_inherited =
            |name: &Ident| create_table_transform::key_column(builder, create_table, name);
        let resolve_local = |name: &Ident| {
            validate_declared_column(
                name,
                create_table,
                builder,
                crate::errors::ColumnLookupSite::Key,
            )
            .map_err(Into::into)
        };
        let resolve: &dyn Fn(&Ident) -> Result<(), crate::errors::Error> =
            if inherited { &resolve_inherited } else { &resolve_local };
        for (position, column) in columns.iter().enumerate() {
            let Expr::Identifier(column_name) = &column.column.expr else {
                continue;
            };
            resolve(column_name)?;
            if refuses_repeats && let Some(name) = repeated_key_column(columns, position, case) {
                return Err(crate::errors::Error::RepeatedKeyColumn {
                    table_name: builder.dialect().stored_object_name_last(&create_table.name),
                    column_name: builder.dialect().stored_name(name),
                    constraint: kind,
                });
            }
        }
        include.iter().try_for_each(resolve)
    }

    /// Validates the table schema and claims its shell type.
    fn take_over_table_shell(
        builder: &mut ParserDBBuilder,
        create_table: &CreateTable,
    ) -> Result<(), crate::errors::Error> {
        validate_table_schema(builder, create_table)?;
        let name_ident = object_name_last_identifier(&create_table.name)
            .ok_or(crate::errors::Error::UnnamedObject { object_kind: ObjectKind::Table })?;
        user_defined_types::take_over_shell(
            builder,
            name_ident,
            table_schema_qualifier(create_table),
        );
        Ok(())
    }

    /// Validates the structure that precedes column metadata ingestion.
    fn validate_table_structure(
        builder: &ParserDBBuilder,
        create_table: &CreateTable,
        table_metadata: &TableMetadata<CreateTable>,
        transformed: bool,
    ) -> Result<(), crate::errors::Error> {
        let dialect = builder.dialect().variant();
        if !transformed {
            validate_distinct_columns(create_table, builder.identifier_case(), dialect)?;
            refuse_multiple_primary_keys(builder, create_table, None)?;
            let table_kind = relation_kind(table_metadata.foreign_source().is_some());
            validate_relation_names(builder, create_table, table_kind, RelationNamePhase::All)?;
        }
        if table_metadata.foreign_source().is_some() {
            refuse_key_constraints_on_foreign_table(create_table, dialect)?;
        }
        refuse_unholdable_foreign_options(create_table, table_metadata.foreign_source(), dialect)?;
        if !transformed {
            partition_keys::validate_partitioned_table(
                create_table,
                builder.identifier_case(),
                dialect,
            )?;
            index_opclasses::table(create_table, builder)?;
        }
        Ok(())
    }

    /// Ingests a table with preserved identities and documentation.
    fn ingest_table_node_with_collations(
        mut builder: ParserDBBuilder,
        create_table: Arc<CreateTable>,
        mut table_metadata: TableMetadata<CreateTable>,
        collations: &[CreatedCollationMetadata],
        catalog: &PostgresCatalog,
        preserved: &[PreservedColumnMetadata],
        mut origin: TableOrigin,
    ) -> Result<ParserDBBuilder, crate::errors::Error> {
        let transformed = matches!(origin, TableOrigin::Declaration(..))
            && matches!(builder.dialect().variant(), SqlparserDialect::PostgreSql);
        if !transformed && matches!(origin, TableOrigin::Declaration(..)) {
            Self::take_over_table_shell(&mut builder, &create_table)?;
        }
        Self::validate_table_structure(&builder, &create_table, &table_metadata, transformed)?;

        let (identity, documentation, mut carried) = match &mut origin {
            TableOrigin::Declaration(declaration) => {
                (
                    builder.draw_relation_identity(),
                    declaration.documentation.table.take(),
                    CarriedCalls::default(),
                )
            }
            TableOrigin::Replacement(identity, carried) => {
                (*identity, table_metadata.take_documentation(), core::mem::take(&mut **carried))
            }
        };
        let search_path: Vec<_> =
            builder.search_path().map(|(schema, quoted)| (schema.to_string(), quoted)).collect();

        for column in TableAttribute::each_declared(&create_table, |table| &table.columns) {
            table_metadata.add_column(Arc::new(column));
        }

        for column in table_metadata.clone().column_arcs() {
            let preserved_identity = preserved_column_identity(column.attribute(), preserved);
            carried.operators.build_column(preserved_identity);
            builder = Self::process_column_options(
                column,
                &create_table,
                &mut table_metadata,
                builder,
                &mut carried,
                transformed,
            )?;
            carried.operators.build_column(None);
            let mut calls = builder.calls_carried(column.attribute(), &mut carried);
            carried.operators.take_column(preserved_identity, column.attribute(), &mut calls);
            let metadata = column_metadata_for_collations(
                &builder,
                column.attribute(),
                collations,
                catalog,
                &search_path,
                preserved,
            )?
            .with_calls(calls);
            let metadata = origin.declared_column(&column.attribute().name, metadata);
            let column_identity =
                preserved_identity.unwrap_or_else(|| builder.draw_column_identity());
            builder = builder.add_column_with_identity(column.clone(), metadata, column_identity);
        }

        builder = Self::process_table_constraints(
            &create_table,
            &mut table_metadata,
            builder,
            &mut carried,
            transformed,
        )?;
        if transformed && let TableOrigin::Declaration(declaration) = &origin {
            create_table_transform::finish(&builder, &create_table, declaration)?;
        }
        if !transformed
            && (!matches!(origin, TableOrigin::Declaration(..))
                || (!builder.dialect().variant().is_sqlite()
                    && create_table.query.is_none()
                    && table_metadata.virtual_source().is_none()))
        {
            builder.ensure_table_lookup_invariants(&create_table)?;
        }
        virtual_generated_constraints::table_keys(&builder, &create_table)?;
        builder = Self::process_foreign_keys(
            &create_table,
            &mut table_metadata,
            builder,
            origin.key_targets(),
        )?;
        builder = Self::record_table_expressions(
            builder,
            &create_table,
            &mut table_metadata,
            &mut carried,
        );
        sqlite_autoindex::record_autoindexes(&builder, &create_table, &mut table_metadata);
        table_metadata.set_documentation(documentation);
        table_metadata.set_constraint_names_pending(true);
        builder.await_names(identity);
        referenced_keys::settle_key_creations(&mut builder, &create_table, &mut table_metadata);

        Ok(builder.insert_table_with_identity(create_table, table_metadata, identity))
    }

    /// Adds the index each exclusion of `create_table` builds and records on
    /// `table_metadata` the calls and operator selections of its partition
    /// key, a binding or a selection `carried` holds kept.
    fn record_table_expressions(
        mut builder: ParserDBBuilder,
        create_table: &Arc<CreateTable>,
        table_metadata: &mut TableMetadata<CreateTable>,
        carried: &mut CarriedCalls,
    ) -> ParserDBBuilder {
        let names = constraint_names::exclusion_names(
            create_table,
            table_metadata.recorded_constraint_names(),
        );
        let exclusions = (0..create_table.constraints.len()).filter_map(|position| {
            Self::lend_constraint(create_table, position, exclude_constraint)
        });
        for (exclusion, name) in exclusions.zip(names) {
            // The parser reads at least one element, so only a built node
            // writes the empty key list.
            let expression = Self::key_list_expression(
                exclusion.attribute().elements.iter().map(|element| &element.column.column.expr),
            )
            .unwrap_or(Expr::Tuple(Vec::new()));
            let mut calls = builder.calls_carried(exclusion.attribute(), carried);
            let (owner, kind) = (operator_carry::Owner::Table, operator_carry::Kind::Exclusion);
            carried.operators.take(owner, kind, name.as_deref(), exclusion.attribute(), &mut calls);
            let index = Arc::new(ExclusionIndex::new(exclusion));
            table_metadata.add_exclusion_index(Arc::clone(&index));
            builder = builder
                .add_exclusion_index(index, IndexMetadata::new(expression).with_calls(calls));
        }
        if let Some(entries) = partition_keys::key_entries(create_table) {
            let mut calls = builder.calls_carried(entries, carried);
            carried.operators.take_partition_key(&mut calls);
            table_metadata.set_partition_key_calls(calls);
        }
        builder
    }

    /// Applies `edit` to the constraint list of the table an `ALTER TABLE`
    /// statement targets, then rebuilds the model objects derived from it.
    ///
    /// A constraint reaches a table either inline in `CREATE TABLE` or later
    /// through `ALTER TABLE`, and both spellings have to answer alike, so the
    /// table node stays the single source of truth and everything derived from
    /// it is recomputed rather than patched.
    fn alter_table_constraints(
        builder: ParserDBBuilder,
        stored: &StoredTable,
        edit: impl FnOnce(&CreateTable, &mut Vec<TableConstraint>) -> Result<(), crate::errors::Error>,
    ) -> Result<ParserDBBuilder, crate::errors::Error> {
        Self::replace_table_node(builder, stored, |previous, replacement| {
            edit(previous, &mut replacement.constraints)
        })
    }

    /// Refuses the spellings of `ALTER TABLE [ONLY] ... ADD CONSTRAINT` that
    /// PostgreSQL refuses, all measured on 18.4.
    ///
    /// A check would have to reach the tables below, so `ONLY` is refused for
    /// one while any exist, except written `NO INHERIT`, when it never
    /// travels and `ONLY` changes nothing, though a partitioned table refuses
    /// that spelling outright. A unique constraint and a foreign key stay
    /// with the named table even where tables inherit, a foreign key on a
    /// partitioned table taking no `ONLY` at all. A primary key is granted
    /// `ONLY` where every table below already requires the keyed columns,
    /// because the `NOT NULL` it implies is the one part that cannot stop at
    /// the named table.
    fn refuse_unaddable_constraint(
        builder: &ParserDBBuilder,
        stored: &StoredTable,
        scope: AlterTableScope,
        constraint: &TableConstraint,
    ) -> Result<(), crate::errors::Error> {
        let dialect = builder.dialect();
        if matches!(
            constraint,
            TableConstraint::PrimaryKey(_)
                | TableConstraint::PrimaryKeyUsingIndex(_)
                | TableConstraint::Unique(_)
                | TableConstraint::UniqueUsingIndex(_)
        ) {
            Self::refuse_unique_index_over_foreign_partition(builder, stored)?;
        }
        match constraint {
            TableConstraint::Check(check) if check.no_inherit => {
                if Self::stored_node(builder, stored)?.partition_by.is_some() {
                    return Err(crate::errors::Error::NoInheritCheckOnPartitionedTable {
                        table_name: dialect.stored_spelling(&stored.name, stored.name_quoted),
                    });
                }
            }
            TableConstraint::Check(_) => {
                Self::refuse_only_with_children(
                    builder,
                    stored,
                    scope,
                    crate::errors::InheritedChange::AddConstraint,
                    None,
                )?;
            }
            TableConstraint::ForeignKey(foreign_key) => {
                if scope.only && Self::stored_node(builder, stored)?.partition_by.is_some() {
                    return Err(crate::errors::Error::OnlyForeignKeyOnPartitionedTable {
                        table_name: dialect.stored_spelling(&stored.name, stored.name_quoted),
                        referenced_table: dialect
                            .stored_object_name_last(&foreign_key.foreign_table),
                    });
                }
            }
            TableConstraint::PrimaryKey(primary_key) if scope.only => {
                let keyed = plain_column_names(&primary_key.columns);
                let case = builder.identifier_case();
                for descendant in inheritance::descendants(builder, stored) {
                    let node = Self::stored_node(builder, &descendant)?;
                    if let Some(column) = node.columns.iter().find(|column| {
                        keyed.iter().any(|keyed| case_idents_match(keyed, &column.name, case))
                            && !requires_value(node, &column.name, case)
                    }) {
                        return Err(crate::errors::Error::OnlyPrimaryKeyOnNullableColumn {
                            table_name: dialect
                                .stored_spelling(&descendant.name, descendant.name_quoted),
                            column_name: dialect.stored_name(&column.name),
                        });
                    }
                }
            }
            TableConstraint::NotNull(not_null) => {
                let node = Self::stored_node(builder, stored)?;
                let case = builder.identifier_case();
                if not_null.no_inherit && node.partition_by.is_some() {
                    return Err(crate::errors::Error::NoInheritNotNullOnPartitionedTable {
                        table_name: dialect.stored_spelling(&stored.name, stored.name_quoted),
                    });
                }
                if requires_value(node, &not_null.column, case) {
                    let existing =
                        Self::not_null_requirement_name(builder, stored, node, &not_null.column);
                    let existing_no_inherit = table_not_null(node, &not_null.column, case)
                        .is_some_and(|held| held.no_inherit);
                    if existing_no_inherit != not_null.no_inherit {
                        return Err(crate::errors::Error::NotNullNoInheritStatusChange {
                            table_name: dialect.stored_spelling(&stored.name, stored.name_quoted),
                            set_not_null: false,
                            constraint_name: existing,
                        });
                    }
                    // Restating the requirement, unnamed or under its own name,
                    // changes nothing, and only another name is refused.
                    if let Some(name) = &not_null.name
                        && stored_ident_name(name) != existing.as_str()
                    {
                        return Err(crate::errors::Error::NotNullConstraintAlreadyExists {
                            table_name: dialect.stored_spelling(&stored.name, stored.name_quoted),
                            column_name: dialect.stored_name(&not_null.column),
                            constraint_name: dialect.stored_name(name),
                            existing_name: existing,
                        });
                    }
                    return Ok(());
                }
                if !not_null.no_inherit {
                    Self::refuse_only_with_children(
                        builder,
                        stored,
                        scope,
                        crate::errors::InheritedChange::AddConstraint,
                        None,
                    )?;
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// The name the `NOT NULL` requirement `column` of `stored` already
    /// answers to, whichever spelling states it.
    fn not_null_requirement_name(
        builder: &ParserDBBuilder,
        stored: &StoredTable,
        node: &CreateTable,
        column: &Ident,
    ) -> String {
        let case = builder.identifier_case();
        constraint_names::names(node, recorded_constraint_names(builder, stored), case)
            .into_iter()
            .find(|(slot, _)| {
                slot.not_null_of().is_some_and(|held| case_idents_match(held, column, case))
            })
            .and_then(|(_, name)| name)
            .map_or_else(|| format!("{}_{}_not_null", stored.name, column.value), Cow::into_owned)
    }

    /// Refuses a unique index on `stored`, whichever statement creates it, when
    /// a foreign table sits among its partitions.
    fn refuse_unique_index_over_foreign_partition(
        builder: &ParserDBBuilder,
        stored: &StoredTable,
    ) -> Result<(), crate::errors::Error> {
        match inheritance::first_foreign_partition_below(builder, stored) {
            Some(partition) => {
                Err(crate::errors::Error::UniqueIndexOverForeignPartition {
                    table_name: builder.dialect().stored_spelling(&stored.name, stored.name_quoted),
                    partition_name: builder
                        .dialect()
                        .stored_spelling(&partition.name, partition.name_quoted),
                    creating_partition: false,
                })
            }
            None => Ok(()),
        }
    }

    /// Writes the requirement to hold a value an added primary key implies on
    /// every table below, even where the key itself stays put, since PostgreSQL
    /// records it as a constraint of its own and passes that one down. The
    /// named table already carries it, because storing its node writes it in.
    ///
    /// # Errors
    ///
    /// Returns `ObjectKind::Table.not_in_database` when a stored entry is
    /// missing.
    fn require_keyed_columns_below(
        mut builder: ParserDBBuilder,
        stored: &StoredTable,
        primary_key: &PrimaryKeyConstraint,
    ) -> Result<ParserDBBuilder, crate::errors::Error> {
        let keyed = plain_column_names(&primary_key.columns);
        let case = builder.identifier_case();
        for child in inheritance::descendants(&builder, stored) {
            builder = Self::replace_table_node(builder, &child, |_, node| {
                for column in &mut node.columns {
                    if keyed.iter().any(|keyed| case_idents_match(keyed, &column.name, case)) {
                        state_not_null(column);
                    }
                }
                Ok(())
            })?;
        }
        Ok(builder)
    }

    /// Propagates an added table-level `NOT NULL` to the tables below: as a
    /// copy of the constraint and as the requirement on the column. A child
    /// already requiring the value keeps its own requirement instead of a
    /// copy.
    ///
    /// # Errors
    ///
    /// Returns `ObjectKind::Table.not_in_database` when a stored entry is
    /// missing.
    fn add_not_null_constraint_below(
        builder: ParserDBBuilder,
        stored: &StoredTable,
        (constraint, not_null): (&TableConstraint, &NotNullConstraint),
        validated: bool,
    ) -> Result<ParserDBBuilder, crate::errors::Error> {
        let mut builder = builder;
        let case = builder.identifier_case();
        let mut frontier = alloc::vec![stored.clone()];
        let mut reached: Vec<StoredTable> = Vec::new();
        while let Some(current) = frontier.pop() {
            for (kind, child) in inheritance::direct_children(&builder, &current) {
                if !inheritance::passes_down(kind, constraint) || reached.contains(&child) {
                    continue;
                }
                reached.push(child.clone());
                let node = Self::stored_node(&builder, &child)?;
                if requires_value(node, &not_null.column, case) {
                    continue;
                }
                let copy = inheritance::partition_copy(&builder, node, constraint, &mut Vec::new());
                let recorded = copy.clone();
                builder = Self::replace_table_node(builder, &child, |_, node| {
                    node.constraints.push(recorded.clone());
                    for declared in node.columns.iter_mut().filter(|declared| {
                        case_idents_match(&declared.name, &not_null.column, case)
                    }) {
                        // The child required no value, so it states no `NOT
                        // NULL`.
                        declared
                            .options
                            .retain(|option| !matches!(option.option, ColumnOption::Null));
                        declared
                            .options
                            .push(ColumnOptionDef { name: None, option: ColumnOption::NotNull });
                    }
                    Ok(())
                })?;
                inheritance::mark_inherited_constraint(&mut builder, &child, &copy);
                inheritance::mark_inherited_not_null(
                    &mut builder,
                    &child,
                    &not_null.column.value,
                    true,
                );
                if !validated {
                    constraint_validity::record(&mut builder, &child, &copy, false);
                }
                frontier.push(child.clone());
            }
        }
        Ok(builder)
    }

    /// Adds a constraint to a table and to every table that takes its shape
    /// from it.
    ///
    /// The walk goes one edge at a time rather than over the whole descendant
    /// set, because how much of a parent's declaration a table receives
    /// depends on the spelling of the edge it arrives through: an `INHERITS`
    /// child receives a check and nothing else, while a partition receives the
    /// root's keys and foreign keys as well.
    ///
    /// `validated` is false for a constraint added `NOT VALID`, which every
    /// copy made by the walk shares, since the rows below were not read
    /// either.
    fn alter_table_add_constraint(
        mut builder: ParserDBBuilder,
        table_name: &ObjectName,
        scope: AlterTableScope,
        mut constraint: TableConstraint,
        validated: bool,
    ) -> Result<ParserDBBuilder, crate::errors::Error> {
        if !validated {
            constraint_validity::refuse_not_valid(
                builder.dialect().variant(),
                table_name,
                &constraint,
            )?;
        }
        let Some(stored) = Self::alter_table_target(&builder, table_name, scope)? else {
            return Ok(builder);
        };
        let mut index_documentation =
            constraint_using_index::adopt(&mut builder, &stored, &mut constraint)?;
        Self::refuse_repeated_added_key_column(&builder, &stored, &constraint)?;
        index_access_methods::refuse_in_constraint(&builder, &constraint)?;
        stored_expressions::refuse_in_constraint(
            &builder,
            Self::stored_node(&builder, &stored)?,
            &constraint,
        )?;
        Self::refuse_unaddable_constraint(&builder, &stored, scope, &constraint)?;
        let case = builder.identifier_case();
        let node = Self::stored_node(&builder, &stored)?;
        virtual_generated_constraints::constraint(&builder, node, &constraint)?;
        if let TableConstraint::NotNull(not_null) = &constraint
            && requires_value(node, &not_null.column, case)
        {
            return Ok(builder);
        }
        Self::refuse_held_constraint_name(&builder, &stored, &constraint)?;
        let bound_to_primary_key = referenced_keys::bind_noting_primary_key(
            &mut constraint,
            referenced_keys::constraint_foreign_keys,
            |constraint| builder.bind_constraint_foreign_key(&stored, constraint),
        )?;

        let mut builder = Self::alter_table_constraints(builder, &stored, |_, constraints| {
            constraints.push(constraint.clone());
            Ok(())
        })?;
        if index_documentation.is_some() {
            for (table, metadata, _) in builder.stored_table_metadata_mut(&stored) {
                for (_, slot) in constraint_names::keyed_slots(table).into_iter()
                    .filter(|(slot, _)| matches!(slot, constraint_names::Slot::Table(_, held) if **held == constraint))
                {
                    Arc::make_mut(metadata).document_index(slot, index_documentation.take());
                }
            }
        }
        referenced_keys::record_primary_key_references(
            &mut builder,
            &stored,
            &bound_to_primary_key,
        );
        if !validated {
            constraint_validity::record(&mut builder, &stored, &constraint, false);
        }

        // Nothing below the named table changes under `ONLY`: a table created
        // afterwards still receives its copy at creation, which is also what
        // the server leaves behind.
        if scope.only {
            partition_indexes::invalidate_key_above_partitions(&mut builder, &stored, &constraint)?;
            return Ok(builder);
        }

        if let TableConstraint::PrimaryKey(primary_key) = &constraint {
            builder = Self::require_keyed_columns_below(builder, &stored, primary_key)?;
        }

        if let TableConstraint::NotNull(not_null) = &constraint {
            return Self::add_not_null_constraint_below(
                builder,
                &stored,
                (&constraint, not_null),
                validated,
            );
        }

        Self::add_constraint_below(builder, stored, constraint, validated)
    }

    /// Passes an added constraint to its inheritors.
    fn add_constraint_below(
        mut builder: ParserDBBuilder,
        stored: StoredTable,
        constraint: TableConstraint,
        validated: bool,
    ) -> Result<ParserDBBuilder, crate::errors::Error> {
        let mut frontier = alloc::vec![(stored, constraint)];
        let mut reached: Vec<StoredTable> = Vec::new();

        while let Some((current, passed)) = frontier.pop() {
            for (kind, child) in inheritance::direct_children(&builder, &current) {
                // Whether the edge carries the constraint is a property of the
                // edge, so it is asked before the table is counted as visited.
                if !inheritance::passes_down(kind, &passed) || reached.contains(&child) {
                    continue;
                }
                reached.push(child.clone());

                // A table already holding an equivalent constraint keeps its
                // own, the way PostgreSQL merges the two rather than adding a
                // second, and keeps it as its own so the parent's drop spares
                // it. Asked before a name is built, since the copy is then
                // never made.
                let node = Self::stored_node(&builder, &child)?;
                if kind == inheritance::ParentKind::PartitionOf
                    && matches!(passed, TableConstraint::PrimaryKey(_))
                    && let Some((column, option, held)) =
                        Self::matching_column_primary_key(&builder, &child, node, &passed)
                {
                    let inherited = held.clone();
                    builder = Self::replace_table_node(builder, &child, |_, replacement| {
                        replacement.columns[column].options.remove(option);
                        replacement.constraints.push(held);
                        Ok(())
                    })?;
                    inheritance::mark_inherited_constraint(&mut builder, &child, &inherited);
                    frontier.push((child, inherited));
                    continue;
                }
                if let Some(held) =
                    node.constraints.iter().find(|held| inheritance::is_copy_of(held, &passed))
                {
                    let held = held.clone();
                    let merged = constraint_validity::merged_copy_validated(
                        &builder, &child, &held, validated,
                    )?;
                    constraint_validity::record(&mut builder, &child, &held, merged);
                    frontier.push((child, held));
                    continue;
                }

                let mut taken = Vec::new();
                let Some(copy) =
                    inheritance::received_constraint(&builder, kind, node, &passed, &mut taken)
                else {
                    continue;
                };

                // The merge above took the exact copies, so a held constraint
                // still carrying the name cannot merge with the arriving one,
                // which PostgreSQL refuses.
                if let Some(name) = inheritance::declared_name(&copy)
                    && node.constraints.iter().any(|held| table_constraint_has_name(held, name))
                {
                    let table_name =
                        builder.dialect().stored_spelling(&child.name, child.name_quoted);
                    let reason =
                        inheritance::constraint_conflict_reason(&builder, node, &copy, false);
                    return Err(crate::errors::Error::InheritedConstraintConflict {
                        table_name,
                        constraint_name: builder.dialect().stored_name(name),
                        reason,
                    });
                }

                let recorded = copy.clone();
                builder = Self::alter_table_constraints(builder, &child, |_, constraints| {
                    constraints.push(recorded);
                    Ok(())
                })?;
                inheritance::mark_inherited_constraint(&mut builder, &child, &copy);
                if !validated {
                    constraint_validity::record(&mut builder, &child, &copy, false);
                }
                frontier.push((child, copy));
            }
        }

        Ok(builder)
    }

    /// Refuses a constraint whose name one of `stored`'s constraints holds.
    fn refuse_held_constraint_name(
        builder: &ParserDBBuilder,
        stored: &StoredTable,
        constraint: &TableConstraint,
    ) -> Result<(), crate::errors::Error> {
        if let Some(name) = table_constraint_name(constraint)
            && constraint_names::locate(
                Self::stored_node(builder, stored)?,
                recorded_constraint_names(builder, stored),
                name,
                builder.identifier_case(),
            )
            .is_some()
        {
            return Err(crate::errors::Error::ConstraintAlreadyExists {
                table_name: builder.dialect().stored_spelling(&stored.name, stored.name_quoted),
                constraint_name: builder.dialect().stored_name(name),
            });
        }
        Ok(())
    }

    /// Finds a column primary key that a partition can adopt for its parent.
    fn matching_column_primary_key(
        builder: &ParserDBBuilder,
        stored: &StoredTable,
        node: &CreateTable,
        passed: &TableConstraint,
    ) -> Option<(usize, usize, TableConstraint)> {
        let (column, option, mut constraint) =
            node.columns.iter().enumerate().find_map(|(column, definition)| {
                definition.options.iter().enumerate().find_map(|(option, held)| {
                    if !matches!(held.option, ColumnOption::PrimaryKey(_)) {
                        return None;
                    }
                    let constraint = attach_partition::table_form(&definition.name, held)?;
                    attach_partition::same_key(builder, &constraint, passed)
                        .then_some((column, option, constraint))
                })
            })?;
        let name = constraint_names::names(
            node,
            recorded_constraint_names(builder, stored),
            builder.identifier_case(),
        )
        .into_iter()
        .find(|(slot, _)| slot.position() == constraint_names::Position::Column(column, option))
        .and_then(|(_, name)| name);
        if let TableConstraint::PrimaryKey(primary_key) = &mut constraint {
            primary_key.name = name.map(|name| Ident::with_quote('"', name.into_owned()));
        }
        Some((column, option, constraint))
    }

    /// Refuses a primary key or unique constraint that `ALTER TABLE ... ADD`
    /// gives a table when its key names one column twice, looking through the
    /// whole key before any of its columns is looked up, which is the order
    /// PostgreSQL follows for that statement alone. A foreign table is left to
    /// the refusal of any key on it, which PostgreSQL reports first.
    fn refuse_repeated_added_key_column(
        builder: &ParserDBBuilder,
        stored: &StoredTable,
        constraint: &TableConstraint,
    ) -> Result<(), crate::errors::Error> {
        let (columns, kind) = match constraint {
            TableConstraint::Unique(unique) => (&unique.columns, KeyConstraint::Unique),
            TableConstraint::PrimaryKey(primary_key) => {
                (&primary_key.columns, KeyConstraint::PrimaryKey)
            }
            _ => return Ok(()),
        };
        if builder.dialect().variant() != SqlparserDialect::PostgreSql
            || builder.is_foreign_table(Self::stored_node(builder, stored)?)
        {
            return Ok(());
        }
        match first_repeated_key_column(columns, builder.identifier_case()) {
            Some(name) => {
                Err(crate::errors::Error::RepeatedKeyColumn {
                    table_name: stored.name.clone(),
                    column_name: builder.dialect().stored_name(name),
                    constraint: kind,
                })
            }
            None => Ok(()),
        }
    }

    /// Drops a named constraint from a table, taking it out of every table that
    /// received it.
    ///
    /// A key a foreign key depends on is refused, or under `CASCADE` dropped
    /// after those foreign keys, so the table is never rebuilt holding a
    /// foreign key whose key is gone.
    fn alter_table_drop_constraint(
        builder: ParserDBBuilder,
        table_name: &ObjectName,
        scope: AlterTableScope,
        name: &Ident,
        if_exists: bool,
        cascade: bool,
    ) -> Result<ParserDBBuilder, crate::errors::Error> {
        let Some(stored) = Self::alter_table_target(&builder, table_name, scope)? else {
            return Ok(builder);
        };
        let node = Self::stored_node(&builder, &stored)?;
        let key = constraint_names::locate(
            node,
            recorded_constraint_names(&builder, &stored),
            name,
            builder.identifier_case(),
        )
        .and_then(|position| {
            constraint_names::slots(node)
                .into_iter()
                .find(|slot| slot.position() == position && slot.is_unique_key())
        });
        // A key received from the parent's key is refused as inherited, which
        // the drop below reports, before its attachment is.
        let received = key.is_some_and(|slot| {
            match slot {
                constraint_names::Slot::Column { def, held, .. } => {
                    inheritance::receives_column_constraint(&builder, node, &def.name, held)
                }
                constraint_names::Slot::Table(_, constraint) => {
                    inheritance::receives_constraint(&builder, node, constraint)
                }
            }
        });
        if !received {
            partition_indexes::refuse_drop(&builder, &stored, name)?;
        }
        let Some(key) = key else {
            return Self::drop_named_constraint(builder, &stored, scope, name, if_exists);
        };
        let removed = referenced_keys::removed_keys(&builder, &stored, key, scope.only)?;
        let key_name = builder.dialect().stored_name(name);
        let table_name = builder.dialect().stored_spelling(&stored.name, stored.name_quoted);
        let on_dependents = if cascade {
            referenced_keys::OnDependents::Cascade
        } else {
            referenced_keys::OnDependents::Refuse {
                key_name: &key_name,
                table_name: &table_name,
                dropping_index: false,
            }
        };
        Self::drop_keys(builder, &removed, on_dependents, |builder| {
            Self::drop_named_constraint(builder, &stored, scope, name, if_exists)
        })
    }

    /// Drops the constraint of `stored` that `name` reaches.
    ///
    /// A constraint reaches a table either in its constraint list or written on
    /// one of its columns, and the statement names one without saying which, so
    /// both are searched. The two are removed from different places and travel
    /// by different routes, so each has its own body below.
    fn drop_named_constraint(
        builder: ParserDBBuilder,
        stored: &StoredTable,
        scope: AlterTableScope,
        name: &Ident,
        if_exists: bool,
    ) -> Result<ParserDBBuilder, crate::errors::Error> {
        let node = Self::stored_node(&builder, stored)?;
        match constraint_names::locate(
            node,
            recorded_constraint_names(&builder, stored),
            name,
            builder.identifier_case(),
        ) {
            Some(constraint_names::Position::Table(position)) => {
                let dropped = node.constraints[position].clone();
                if let TableConstraint::NotNull(not_null) = &dropped {
                    return Self::drop_not_null_constraint(builder, stored, scope, name, not_null);
                }
                return Self::drop_table_constraint(
                    builder, stored, scope, name, position, dropped,
                );
            }
            Some(constraint_names::Position::Column(column, option)) => {
                let written_on = node.columns[column].name.clone();
                let held = node.columns[column].options[option].clone();
                return Self::drop_column_constraint(
                    builder,
                    stored,
                    scope,
                    name,
                    (column, option),
                    (&written_on, &held),
                );
            }
            None => {}
        }

        if if_exists {
            return Ok(builder);
        }
        Err(crate::errors::Error::DropConstraintNotFound {
            table_name: builder.dialect().stored_object_name_last(&node.name),
            constraint_name: builder.dialect().stored_name(name),
        })
    }

    /// Applies `DROP INDEX` to the index `name` reaches.
    ///
    /// An index a constraint owns is refused. A unique index a foreign key
    /// depends on is refused, or under `CASCADE` dropped after those foreign
    /// keys.
    fn drop_index(
        builder: ParserDBBuilder,
        name: &ObjectName,
        if_exists: bool,
        cascade: bool,
    ) -> Result<ParserDBBuilder, crate::errors::Error> {
        if let Some(index_name) = object_name_last_identifier(name)
            && let Some((stored, _)) = constraint_names::key_index_owner(&builder, name, index_name)
        {
            partition_indexes::refuse_drop(&builder, &stored, index_name)?;
            return Err(crate::errors::Error::IndexRequiredByConstraint {
                index_name: builder.dialect().stored_name(index_name),
                table_name: builder.dialect().stored_spelling(&stored.name, stored.name_quoted),
            });
        }
        match builder.index_position(name)? {
            Some(IndexSlot::Table(position)) => {
                partition_indexes::drop_index(builder, position, cascade)
            }
            Some(IndexSlot::MaterializedView(_)) | None => {
                Self::drop_named_index(builder, name, if_exists)
            }
        }
    }

    /// Removes the index `name` reaches.
    fn drop_named_index(
        mut builder: ParserDBBuilder,
        name: &ObjectName,
        if_exists: bool,
    ) -> Result<ParserDBBuilder, crate::errors::Error> {
        let Some(position) = builder.index_position(name)? else {
            if if_exists {
                return Ok(builder);
            }
            if let Some(schema_name) = missing_schema::missing_schema_name(&builder, name) {
                return Err(crate::errors::Error::SchemaNotFound { schema_name });
            }
            return Err(crate::errors::Error::DropIndexNotFound {
                index_name: builder.dialect().stored_object_name_last(name),
            });
        };
        builder.remove_index_at(position);
        Ok(builder)
    }

    /// Drops a constraint held in the table's own constraint list.
    ///
    /// A table that declared an equivalent constraint itself keeps its own, and
    /// so does one still receiving it from another parent. `ONLY` stops the
    /// walk at the named table and leaves the copies behind as their
    /// holders' own, which is what PostgreSQL leaves. A key, an exclusion or a
    /// foreign key reaches only partitions, and no partition keeps one without
    /// its parent's, so `ONLY` drops those copies at every level too.
    fn drop_table_constraint(
        builder: ParserDBBuilder,
        stored: &StoredTable,
        scope: AlterTableScope,
        name: &Ident,
        position: usize,
        dropped: TableConstraint,
    ) -> Result<ParserDBBuilder, crate::errors::Error> {
        let node = Self::stored_node(&builder, stored)?;

        // Only the table that holds a constraint as its own may drop it, which
        // is checked before anything moves so a refusal changes nothing.
        if inheritance::receives_constraint(&builder, node, &dropped) {
            return Err(crate::errors::Error::InheritedConstraintNotDroppable {
                table_name: builder.dialect().stored_spelling(&stored.name, stored.name_quoted),
                constraint_name: builder.dialect().stored_name(name),
            });
        }

        let mut builder = builder;
        if scope.only {
            // The copies below stand on their own afterwards, so each keeps
            // what it read from the original.
            for (_, child) in inheritance::direct_children(&builder, stored) {
                referenced_keys::keep_received_primary_key_references(&mut builder, &child);
            }
        }
        let removed = constraint_names::Position::Table(position);
        let mut builder =
            Self::replace_table_node_removing(builder, stored, removed, |_, node| {
                node.constraints.remove(position);
                Ok(())
            })?;

        if matches!(dropped, TableConstraint::PrimaryKey(_) | TableConstraint::Unique(_)) {
            let name = stored_ident_name(name).into_owned();
            return Self::drop_partition_key_copies(builder, stored, dropped, name);
        }

        if scope.only && inheritance::passes_down(inheritance::ParentKind::Inherits, &dropped) {
            // The tables below keep their copies, and each becomes the holder's
            // own now that nothing passes it down. A grandchild is untouched,
            // because its own parent still holds one.
            for (_, child) in inheritance::direct_children(&builder, stored) {
                let node = Self::stored_node(&builder, &child)?;
                let held: Vec<TableConstraint> = node
                    .constraints
                    .iter()
                    .filter(|held| inheritance::is_copy_of(held, &dropped))
                    .cloned()
                    .collect();
                for constraint in &held {
                    inheritance::unmark_inherited_constraint(&mut builder, &child, constraint);
                }
            }
            return Ok(builder);
        }

        let mut frontier = alloc::vec![(stored.clone(), dropped)];
        let mut reached: Vec<StoredTable> = Vec::new();

        while let Some((current, passed)) = frontier.pop() {
            for (kind, child) in inheritance::direct_children(&builder, &current) {
                if reached.contains(&child) || !inheritance::passes_down(kind, &passed) {
                    continue;
                }
                reached.push(child.clone());

                let node = Self::stored_node(&builder, &child)?;
                let Some(copy) = node
                    .constraints
                    .iter()
                    .find(|held| inheritance::is_copy_of(held, &passed))
                    .cloned()
                else {
                    continue;
                };

                // A copy the table declared itself stays, and so does one
                // another parent still passes down.
                if !inheritance::records_inherited_constraint(&builder, &child, &copy)
                    || inheritance::receives_constraint(&builder, node, &copy)
                {
                    continue;
                }

                let removed = copy.clone();
                builder = Self::alter_table_constraints(builder, &child, |_, constraints| {
                    constraints.retain(|held| *held != removed);
                    Ok(())
                })?;
                frontier.push((child, copy));
            }
        }

        Ok(builder)
    }

    /// Drops a table-level `NOT NULL` the way `DROP NOT NULL` does, since the
    /// requirement is one whether written on the column or in the list: the
    /// named table loses both spellings and the tables below lose what they
    /// only received.
    ///
    /// # Errors
    ///
    /// Returns [`crate::errors::Error::InheritedConstraintNotDroppable`] for a
    /// copy a parent still passes down,
    /// [`crate::errors::Error::RequiredValueNotDroppable`] for a column a key
    /// covers or that is in the replica identity index of the table or of a
    /// table below losing it, [`crate::errors::Error::AlterTableNotFound`] for
    /// an absent table and `ObjectKind::Table.not_in_database` when the stored
    /// entry is missing.
    fn drop_not_null_constraint(
        builder: ParserDBBuilder,
        stored: &StoredTable,
        scope: AlterTableScope,
        name: &Ident,
        not_null: &NotNullConstraint,
    ) -> Result<ParserDBBuilder, crate::errors::Error> {
        let node = Self::stored_node(&builder, stored)?;
        let case = builder.identifier_case();
        let named = NamedColumn::of(&not_null.column, case);
        let held = TableConstraint::NotNull(not_null.clone());
        if inheritance::requires_a_value(&builder, node, &not_null.column) {
            return Err(crate::errors::Error::InheritedConstraintNotDroppable {
                table_name: builder.dialect().stored_spelling(&stored.name, stored.name_quoted),
                constraint_name: builder.dialect().stored_name(name),
            });
        }
        if node.constraints.iter().any(|constraint| {
            matches!(constraint, TableConstraint::PrimaryKey(_))
                && table_constraint_covers_column(constraint, &named)
        }) || node.columns.iter().any(|declared| {
            named.matches(&declared.name)
                && declared
                    .options
                    .iter()
                    .any(|option| matches!(option.option, ColumnOption::PrimaryKey(_)))
        }) {
            return Err(crate::errors::Error::RequiredValueNotDroppable {
                table_name: builder.dialect().stored_spelling(&stored.name, stored.name_quoted),
                column_name: builder.dialect().stored_name(&not_null.column),
                constraint_name: None,
                reason: crate::errors::RequiredValue::CoveredByKey,
            });
        }
        replica_identity::refuse_losing_requirement(&builder, stored, node, &not_null.column)?;

        let column = not_null.column.clone();
        let column_name = not_null.column.value.clone();

        // Every spelling of the one requirement goes, option included.
        let builder = Self::replace_table_node(builder, stored, |_, node| {
            node.constraints.retain(|held| {
                !matches!(held, TableConstraint::NotNull(not_null) if named.matches(&not_null.column))
            });
            for declared in node.columns.iter_mut().filter(|declared| named.matches(&declared.name))
            {
                declared.options.retain(|option| !matches!(option.option, ColumnOption::NotNull));
            }
            Ok(())
        })?;
        Self::drop_not_null_copies_below(builder, stored, &held, scope.only, &column, &column_name)
    }

    /// Removes the copies of a dropped table-level `NOT NULL` the tables
    /// below hold, one edge at a time.
    ///
    /// `own` keeps each child's copy as its own, the way an `ONLY` drop does
    /// when nothing passes the requirement down afterwards; otherwise the
    /// copy is removed.
    ///
    /// # Errors
    ///
    /// Returns [`crate::errors::Error::RequiredValueNotDroppable`] for a table
    /// below losing a column in its replica identity index, and
    /// `ObjectKind::Table.not_in_database` when a stored entry is missing.
    fn drop_not_null_copies_below(
        builder: ParserDBBuilder,
        stored: &StoredTable,
        held: &TableConstraint,
        own: bool,
        column: &Ident,
        column_name: &str,
    ) -> Result<ParserDBBuilder, crate::errors::Error> {
        if own {
            // The tables below keep their copies, and each becomes the
            // holder's own now that nothing passes it down.
            let mut builder = builder;
            let case = builder.identifier_case();
            for (_, child) in inheritance::direct_children(&builder, stored) {
                let node = Self::stored_node(&builder, &child)?;
                let Some(copy) = node
                    .constraints
                    .iter()
                    .find(|held| {
                        matches!(held, TableConstraint::NotNull(held)
                            if case_idents_match(&held.column, column, case))
                    })
                    .cloned()
                else {
                    continue;
                };
                inheritance::unmark_inherited_constraint(&mut builder, &child, &copy);
                inheritance::mark_inherited_not_null(&mut builder, &child, column_name, false);
            }
            return Ok(builder);
        }

        let mut builder = builder;
        let case = builder.identifier_case();
        let mut frontier = alloc::vec![(stored.clone(), held.clone())];
        let mut reached: Vec<StoredTable> = Vec::new();
        while let Some((current, passed)) = frontier.pop() {
            for (kind, child) in inheritance::direct_children(&builder, &current) {
                if reached.contains(&child) || !inheritance::passes_down(kind, &passed) {
                    continue;
                }
                reached.push(child.clone());

                let node = Self::stored_node(&builder, &child)?;
                let Some(copy) = node
                    .constraints
                    .iter()
                    .find(|held| inheritance::is_copy_of(held, &passed))
                    .cloned()
                else {
                    continue;
                };

                // A copy the table declared itself stays, and so does one
                // another parent still requires, whichever spelling it uses.
                if !inheritance::records_inherited_constraint(&builder, &child, &copy)
                    || inheritance::requires_a_value(&builder, node, column)
                {
                    continue;
                }

                let removed = copy.clone();
                builder = Self::replace_table_node(builder, &child, |_, node| {
                    node.constraints.retain(|held| *held != removed);
                    for declared in node
                        .columns
                        .iter_mut()
                        .filter(|declared| case_idents_match(&declared.name, column, case))
                    {
                        declared
                            .options
                            .retain(|option| !matches!(option.option, ColumnOption::NotNull));
                    }
                    Ok(())
                })?;
                inheritance::unmark_inherited_constraint(&mut builder, &child, &removed);
                replica_identity::refuse_lost_requirement(&builder, &child, column)?;
                inheritance::mark_inherited_not_null(&mut builder, &child, column_name, false);
                frontier.push((child, copy));
            }
        }

        Ok(builder)
    }

    /// Drops a constraint written on one of the table's columns.
    ///
    /// # Errors
    ///
    /// Returns [`crate::errors::Error::RequiredValueNotDroppable`] for a
    /// `NOT NULL` on a column a key covers or that is in the replica identity
    /// index of the table or of a table below losing it, and
    /// [`crate::errors::Error::InheritedConstraintNotDroppable`] for a copy a
    /// parent still writes.
    fn drop_column_constraint(
        builder: ParserDBBuilder,
        stored: &StoredTable,
        scope: AlterTableScope,
        name: &Ident,
        (column, position): (usize, usize),
        (written_on, option): (&Ident, &ColumnOptionDef),
    ) -> Result<ParserDBBuilder, crate::errors::Error> {
        let node = Self::stored_node(&builder, stored)?;
        let case = builder.identifier_case();
        let named = NamedColumn::of(written_on, case);
        // A key's implied `NOT NULL` is not its own, so a key-covered column
        // refuses the drop the way `DROP NOT NULL` does.
        if matches!(&option.option, ColumnOption::NotNull)
            && (node.constraints.iter().any(|constraint| {
                matches!(constraint, TableConstraint::PrimaryKey(_))
                    && table_constraint_covers_column(constraint, &named)
            }) || node.columns.iter().any(|declared| {
                named.matches(&declared.name)
                    && declared
                        .options
                        .iter()
                        .any(|held| matches!(held.option, ColumnOption::PrimaryKey(_)))
            }))
        {
            return Err(crate::errors::Error::RequiredValueNotDroppable {
                table_name: builder.dialect().stored_spelling(&stored.name, stored.name_quoted),
                column_name: builder.dialect().stored_name(written_on),
                constraint_name: None,
                reason: crate::errors::RequiredValue::CoveredByKey,
            });
        }
        if inheritance::receives_column_constraint(&builder, node, written_on, option) {
            return Err(crate::errors::Error::InheritedConstraintNotDroppable {
                table_name: builder.dialect().stored_spelling(&stored.name, stored.name_quoted),
                constraint_name: builder.dialect().stored_name(name),
            });
        }
        if matches!(&option.option, ColumnOption::NotNull) {
            replica_identity::refuse_losing_requirement(&builder, stored, node, written_on)?;
        }

        let mut builder = builder;
        if scope.only {
            for (_, child) in inheritance::direct_children(&builder, stored) {
                referenced_keys::keep_received_primary_key_references(&mut builder, &child);
            }
        }
        let removed = constraint_names::Position::Column(column, position);
        let mut builder =
            Self::replace_table_node_removing(builder, stored, removed, |_, node| {
                node.columns[column].options.remove(position);
                Ok(())
            })?;

        if let Some(key) = attach_partition::table_form(written_on, option).filter(|key| {
            matches!(key, TableConstraint::PrimaryKey(_) | TableConstraint::Unique(_))
        }) {
            let name = stored_ident_name(name).into_owned();
            return Self::drop_partition_key_copies(builder, stored, key, name);
        }

        // `ONLY` stops the walk for a check or a `NOT NULL`, whose copies stay
        // with their holders. A key or a foreign key reaches only partitions,
        // which never keep a copy without the parent's.
        if scope.only
            && inheritance::option_passes_down(inheritance::ParentKind::Inherits, &option.option)
        {
            return Ok(builder);
        }

        // One edge at a time, because a partition's copy of a key carries a
        // name of its own, so each level is recognised against the copy the
        // level above holds rather than against the original.
        let mut frontier = alloc::vec![(stored.clone(), option.clone())];
        let mut reached: Vec<StoredTable> = Vec::new();

        while let Some((current, passed)) = frontier.pop() {
            for (kind, child) in inheritance::direct_children(&builder, &current) {
                if !inheritance::option_passes_down(kind, &passed.option)
                    || reached.contains(&child)
                {
                    continue;
                }
                reached.push(child.clone());

                let node = Self::stored_node(&builder, &child)?;
                let Some(held) = node
                    .columns
                    .iter()
                    .find(|declared| named.matches(&declared.name))
                    .and_then(|declared| {
                        declared
                            .options
                            .iter()
                            .find(|held| inheritance::is_copy_of_option(held, &passed))
                    })
                    .cloned()
                else {
                    continue;
                };

                // Another parent may still write it, in which case the copy
                // stays, the same way it does for one in the constraint list,
                // and a table stating the requirement itself keeps it.
                if inheritance::receives_column_constraint(&builder, node, written_on, &held)
                    || matches!(held.option, ColumnOption::NotNull)
                        && !builder.stored_metadata(node).is_some_and(|metadata| {
                            metadata.inherited_not_null().contains(&named.name)
                        })
                {
                    continue;
                }

                let removed = held.clone();
                builder = Self::replace_table_node(builder, &child, |_, node| {
                    remove_copied_column_constraint(node, written_on, &removed, case);
                    Ok(())
                })?;
                if matches!(&held.option, ColumnOption::NotNull) {
                    replica_identity::refuse_lost_requirement(&builder, &child, written_on)?;
                }
                frontier.push((child, held));
            }
        }

        Ok(builder)
    }

    /// Removes from every partition below its owner the keys received from or
    /// attached to the primary or unique key `dropped`, named `name`.
    fn drop_partition_key_copies(
        mut builder: ParserDBBuilder,
        stored: &StoredTable,
        dropped: TableConstraint,
        name: String,
    ) -> Result<ParserDBBuilder, crate::errors::Error> {
        let mut frontier = alloc::vec![(stored.clone(), dropped, name)];
        while let Some((parent, passed, passed_name)) = frontier.pop() {
            for (kind, child) in inheritance::direct_children(&builder, &parent) {
                if kind != inheritance::ParentKind::PartitionOf {
                    continue;
                }
                let Some((position, held, held_name)) =
                    partition_indexes::linked_key(&builder, &child, &passed, &passed_name)?
                else {
                    continue;
                };
                builder =
                    Self::replace_table_node_removing(builder, &child, position, |_, node| {
                        match position {
                            constraint_names::Position::Table(position) => {
                                node.constraints.remove(position);
                            }
                            constraint_names::Position::Column(column, option) => {
                                node.columns[column].options.remove(option);
                            }
                        }
                        Ok(())
                    })?;
                frontier.push((child, held, held_name));
            }
        }
        Ok(builder)
    }

    /// Applies `edit` to the node and metadata of the table an `ALTER TABLE`
    /// statement targets.
    ///
    /// Metadata carries settings the table node does not spell, so unlike
    /// [`Self::alter_table_constraints`] nothing derived from the node needs
    /// rebuilding.
    ///
    /// # Errors
    ///
    /// Returns [`crate::errors::Error::AlterTableNotFound`] when the statement
    /// names a table the input never created and does not say `IF EXISTS`.
    fn alter_table_metadata(
        mut builder: ParserDBBuilder,
        table_name: &ObjectName,
        if_exists: bool,
        edit: impl FnOnce(&Arc<CreateTable>, &mut TableMetadata<CreateTable>),
    ) -> Result<ParserDBBuilder, crate::errors::Error> {
        let Some(resolved_table) = builder.resolve_table_object_name(table_name)? else {
            if if_exists {
                return Ok(builder);
            }
            require_alter_schema(&builder, table_name)?;
            return Err(crate::errors::Error::AlterTableNotFound {
                table_name: builder.dialect().stored_object_name(table_name),
            });
        };
        let resolved_table_name = resolved_table.table_name().to_string();
        let resolved_table_quoted = resolved_table.table_name_is_quoted();
        let resolved_schema_name = resolved_table.table_schema().map(str::to_string);
        let resolved_schema_quoted = resolved_table.table_schema_is_quoted();

        let case = builder.identifier_case();
        let Some(entry) =
            builder.tables_mut().named_metadata_mut(&resolved_table_name).find(|(table, _, _)| {
                table_matches_resolved_identity(
                    table.as_ref(),
                    &resolved_table_name,
                    resolved_table_quoted,
                    resolved_schema_name.as_deref(),
                    resolved_schema_quoted,
                    case,
                )
            })
        else {
            // The identity came from a table this builder resolved, so this is
            // unreachable. `IF EXISTS` does not apply: the statement's table
            // was found, and it is the stored entry that went
            // missing.
            return Err(ObjectKind::Table.not_in_database(&resolved_table_name).into());
        };

        edit(entry.0, Arc::make_mut(entry.1));

        Ok(builder)
    }

    /// Resolves the table an `ALTER TABLE` names, or reports that it is absent
    /// unless the statement said `IF EXISTS`.
    fn alter_table_target(
        builder: &ParserDBBuilder,
        table_name: &ObjectName,
        scope: AlterTableScope,
    ) -> Result<Option<StoredTable>, crate::errors::Error> {
        match builder.resolve_table_object_name(table_name)? {
            Some(resolved) => Ok(Some(StoredTable::of(resolved))),
            None if scope.if_exists => Ok(None),
            None => {
                require_alter_schema(builder, table_name)?;
                Err(crate::errors::Error::AlterTableNotFound {
                    table_name: builder.dialect().stored_object_name(table_name),
                })
            }
        }
    }

    /// Applies `OPTIONS ( [ ADD | SET | DROP ] ... )` to the table-level
    /// options of a foreign table, whole or not at all.
    fn alter_foreign_table_options(
        mut builder: ParserDBBuilder,
        table_name: &ObjectName,
        scope: AlterTableScope,
        changes: &[AlterGenericOption],
    ) -> Result<ParserDBBuilder, crate::errors::Error> {
        let Some(stored) = Self::alter_table_target(&builder, table_name, scope)? else {
            return Ok(builder);
        };
        let case = builder.identifier_case();
        let dialect = builder.dialect().variant();
        if let Some(source) = builder
            .tables_mut()
            .named_metadata_mut(&stored.name)
            .find(|(table, _, _)| stored.matches(table, case))
            .and_then(|(_, metadata, _)| Arc::make_mut(metadata).foreign_source_mut())
        {
            let mut options = source.options().to_vec();
            foreign_options::change_table(&mut options, changes).map_err(|refusal| {
                refusal.into_error(dialect.stored_spelling(&stored.name, stored.name_quoted), None)
            })?;
            *source.options_mut() = options;
        }
        Ok(builder)
    }

    /// The positions of the stored routines `func_desc` names, under a
    /// statement naming routines of the kinds `routine` admits.
    ///
    /// A statement that spells the argument list names one routine of any
    /// kind by its input types. A `PROCEDURE` or `ROUTINE` statement marking
    /// no argument's mode also names one of an admitted kind by all its
    /// types, `OUT` ones included. One that omits the list names whichever
    /// routine carries the name in the schema it names, so long as only one
    /// does, keeping those of an admitted kind once the path has hidden the
    /// others. The earliest on the path comes first. The built-ins of the
    /// implicit `pg_catalog` are left out, as a statement naming one has
    /// always been refused as naming nothing here, and routines are never
    /// looked for in `pg_temp`.
    ///
    /// # Errors
    ///
    /// Returns [`crate::errors::Error::AmbiguousRoutineSignature`] for an
    /// argument list naming one routine by its input types and another by
    /// all its types, and the refusal [`RoutineKeyword::refuse_other_kind`]
    /// gives an argument list naming a routine of a kind `routine` does not
    /// admit.
    fn functions_named(
        builder: &ParserDBBuilder,
        func_desc: &FunctionDesc,
        arrays: &TypeArrays,
        routine: RoutineKeyword,
    ) -> Result<Vec<usize>, crate::errors::Error> {
        let kind = |position: usize| builder.functions()[position].1.kind();
        let Some(mut args) = func_desc.args.clone() else {
            let mut found =
                routines_on_path(builder, &func_desc.name, None, function_argument_types);
            found.retain(|&position| routine.admits(kind(position)));
            return Ok(found);
        };
        // The listed types bind as the signatures they are compared with did.
        signature_types::bind_arguments(builder, &mut args, arrays);
        let input = function_argument_types(Some(&args));
        let mut found =
            routines_on_path(builder, &func_desc.name, Some(&input), function_argument_types);
        let unmarked = !args.is_empty() && args.iter().all(|argument| argument.mode.is_none());
        if routine != RoutineKeyword::Function && unmarked {
            let every = every_argument_type(Some(&args));
            // Every routine left shares the leading schema, as the path hid
            // the later ones. PostgreSQL refuses two there before the kind
            // filter for an unqualified name, and after it for a qualified one.
            let mut full =
                routines_on_path(builder, &func_desc.name, Some(&every), every_argument_type);
            let unqualified = matches!(qualifier_of(&func_desc.name), Qualifier::Absent);
            let mut ambiguous = unqualified && full.len() > 1;
            full.retain(|&position| routine.admits(kind(position)));
            ambiguous |= full.len() > 1;
            let disagree = matches!((found.first(), full.first()), (Some(by_input), Some(by_every)) if by_input != by_every);
            if ambiguous || disagree {
                return Err(crate::errors::Error::AmbiguousRoutineSignature {
                    signature: format!(
                        "{}({})",
                        builder.dialect().stored_object_name(&func_desc.name),
                        func_desc
                            .args
                            .as_deref()
                            .unwrap_or_default()
                            .iter()
                            .map(|argument| {
                                domains::format_type_for_builder(
                                    builder,
                                    &crate::utils::postgres_types::PgType::of(&argument.data_type),
                                )
                            })
                            .collect::<Vec<_>>()
                            .join(", "),
                    ),
                    routine_name: builder.dialect().stored_object_name(&func_desc.name),
                    procedure: routine == RoutineKeyword::Procedure,
                });
            }
            if found.is_empty() {
                found = full;
            }
        }
        if let Some(&position) = found.first() {
            routine.refuse_other_kind(func_desc, kind(position), builder)?;
        }
        Ok(found)
    }

    /// Resolves the stored function an `ALTER FUNCTION` names, which reaches
    /// no procedure.
    fn alter_function_target(
        builder: &ParserDBBuilder,
        func_desc: &FunctionDesc,
        arrays: &TypeArrays,
    ) -> Result<usize, crate::errors::Error> {
        let matching = Self::functions_named(builder, func_desc, arrays, RoutineKeyword::Function)?;

        let Some(&position) = matching.first() else {
            require_alter_schema(builder, &func_desc.name)?;
            return Err(crate::errors::Error::AlterFunctionNotFound {
                function_name: builder.dialect().stored_object_name(&func_desc.name),
                argument_types: func_desc.args.as_ref().map(|arguments| {
                    arguments
                        .iter()
                        .filter(|argument| argument.mode != Some(ArgMode::Out))
                        .map(|argument| {
                            domains::format_type_for_builder(
                                builder,
                                &crate::utils::postgres_types::PgType::of(&argument.data_type),
                            )
                        })
                        .collect()
                }),
            });
        };

        if func_desc.args.is_none() && matching.len() > 1 {
            return Err(crate::errors::Error::AmbiguousAlterFunction {
                function_name: builder.dialect().stored_object_name(&func_desc.name),
            });
        }

        Ok(position)
    }

    /// Moves the stored function `function` to `moved`, its new name, as
    /// `ALTER FUNCTION ... RENAME TO` and `SET SCHEMA` do.
    ///
    /// # Errors
    ///
    /// Returns [`crate::errors::Error::FunctionAlreadyExists`] when a function
    /// with the new name and the same arguments is held, the function itself
    /// included, as PostgreSQL refuses a rename to the name a function has,
    /// and the refusals moving the function meets.
    fn move_function(
        builder: ParserDBBuilder,
        function: Arc<CreateFunction>,
        moved: ObjectName,
    ) -> Result<ParserDBBuilder, crate::errors::Error> {
        let case = builder.identifier_case();
        if builder.functions().iter().any(|(held, _)| {
            function_signatures_match(
                &held.name,
                held.args.as_deref(),
                &moved,
                function.args.as_deref(),
                case,
            )
        }) {
            let parts = builder.dialect().stored_object_name_parts(&moved);
            let schema_name = parts
                .iter()
                .rev()
                .nth(1)
                .cloned()
                .unwrap_or_else(|| builder.namespaces().default_schema().to_string());
            let argument_types = function
                .args
                .iter()
                .flatten()
                .filter(|argument| argument.mode != Some(ArgMode::Out))
                .map(|argument| {
                    domains::format_type_for_builder(
                        &builder,
                        &crate::utils::postgres_types::PgType::of(&argument.data_type),
                    )
                })
                .collect();
            return Err(crate::errors::Error::FunctionAlreadyExistsInSchema {
                function_name: builder.dialect().stored_object_name_last(&moved),
                argument_types,
                schema_name,
            });
        }
        let relocations =
            function_moves::Moves::new(vec![(function, moved)], builder.dialect().variant());
        function_moves::move_functions(builder, &relocations)
    }

    /// Returns the stored node of a table whose identity is known to be
    /// present.
    fn stored_node<'builder>(
        builder: &'builder ParserDBBuilder,
        stored: &StoredTable,
    ) -> Result<&'builder CreateTable, crate::errors::Error> {
        builder
            .tables_named(&stored.name)
            .map(|(table, _, _)| table.as_ref())
            .find(|table| stored.matches(table, builder.identifier_case()))
            .ok_or_else(|| ObjectKind::Table.not_in_database(&stored.name).into())
    }

    /// The stored name of the role owning a stored table, which owns the
    /// sequences its columns bring.
    fn stored_owner(builder: &ParserDBBuilder, stored: &StoredTable) -> Option<String> {
        builder
            .tables_named(&stored.name)
            .find(|(table, _, _)| stored.matches(table, builder.identifier_case()))
            .and_then(|(_, metadata, _)| metadata.owner().map(ToString::to_string))
    }

    /// Applies the prepared persistence to the table.
    fn apply_table_persistence(
        builder: ParserDBBuilder,
        table_name: &ObjectName,
        scope: AlterTableScope,
        unlogged: bool,
    ) -> Result<ParserDBBuilder, crate::errors::Error> {
        let Some(stored) = Self::alter_table_target(&builder, table_name, scope)? else {
            return Ok(builder);
        };
        if Self::stored_node(&builder, &stored)?.unlogged == unlogged {
            return Ok(builder);
        }
        Self::replace_table_node(builder, &stored, |_, replacement| {
            replacement.unlogged = unlogged;
            Ok(())
        })
        .map_err(|error| {
            match error {
                crate::errors::Error::ForeignKeyReferencesUnloggedTable {
                    host_table,
                    referenced_table,
                    ..
                } => {
                    crate::errors::Error::ForeignKeyReferencesUnloggedTable {
                        host_table,
                        referenced_table,
                        set_unlogged: Some(unlogged),
                    }
                }
                error => error,
            }
        })
    }

    /// Checks persistence against the statement's original catalog.
    ///
    /// Partitioned tables, repeated changes and temporary tables are refused in
    /// that order. An unchanged persistence needs no further checks.
    /// `changed` records the persistence at the start of the statement.
    ///
    /// `SET UNLOGGED` is refused while a permanent table references this table.
    /// The rebuild for `SET LOGGED` checks foreign keys referencing unlogged
    /// tables.
    fn prepare_table_persistence(
        builder: &ParserDBBuilder,
        stored: &StoredTable,
        unlogged: bool,
        changed: &mut Option<bool>,
    ) -> Result<(), crate::errors::Error> {
        let node = Self::stored_node(builder, stored)?;
        if node.partition_by.is_some() {
            return Err(crate::errors::Error::PersistenceNotChangeable {
                table_name: builder.dialect().stored_object_name_last(&node.name),
                reason: crate::errors::FixedPersistence::Partitioned,
                unlogged,
            });
        }
        if changed.is_some() {
            return Err(crate::errors::Error::PersistenceChangedTwice {
                table_name: builder.dialect().stored_object_name_last(&node.name),
            });
        }
        if node.is_temporary() {
            return Err(crate::errors::Error::PersistenceNotChangeable {
                table_name: builder.dialect().stored_object_name_last(&node.name),
                reason: crate::errors::FixedPersistence::Temporary,
                unlogged,
            });
        }
        if node.unlogged == unlogged {
            return Ok(());
        }
        if unlogged && let Some(host) = Self::permanent_table_referencing(builder, stored)? {
            return Err(crate::errors::Error::ForeignKeyReferencesUnloggedTable {
                host_table: builder.dialect().stored_object_name_last(&host.name),
                referenced_table: builder.dialect().stored_object_name_last(&node.name),
                set_unlogged: Some(true),
            });
        }
        *changed = Some(node.unlogged);
        Ok(())
    }

    /// Applies `ALTER TABLE ... SET (...)` to the storage parameters of the
    /// table it names.
    fn alter_table_storage_parameters(
        builder: ParserDBBuilder,
        table_name: &ObjectName,
        scope: AlterTableScope,
        options: Vec<SqlOption>,
    ) -> Result<ParserDBBuilder, crate::errors::Error> {
        let Some(stored) = Self::alter_table_target(&builder, table_name, scope)? else {
            return Ok(builder);
        };
        let node = Self::stored_node(&builder, &stored)?;
        if builder.dialect().variant() == SqlparserDialect::PostgreSql {
            storage_parameters::table(node, &options)?;
        } else if node.partition_by.is_some() {
            return Err(crate::errors::Error::StorageParametersOnPartitionedTable {
                table_name: builder.dialect().stored_spelling(&stored.name, stored.name_quoted),
            });
        }
        // Another dialect's table options, such as MySQL's `ENGINE`, leave the
        // parameters nowhere to go.
        if !matches!(node.table_options, CreateTableOptions::None | CreateTableOptions::With(_)) {
            return Err(crate::errors::Error::UnsupportedAlterTableOperation {
                table_name: builder.dialect().stored_spelling(&stored.name, stored.name_quoted),
                operation: AlterTableOperation::SetOptionsParens { options }.to_string(),
            });
        }
        Self::replace_table_node(builder, &stored, |_, replacement| {
            let mut parameters = match core::mem::take(&mut replacement.table_options) {
                CreateTableOptions::With(parameters) => parameters,
                _ => Vec::new(),
            };
            for option in options {
                // PostgreSQL moves a replaced parameter after the others in
                // `reloptions`.
                if let Some(key) = storage_parameter_key(&option) {
                    parameters.retain(|stored| {
                        !storage_parameter_key(stored)
                            .is_some_and(|stored| parameter_names_match(stored, key))
                    });
                }
                parameters.push(option);
            }
            replacement.table_options = CreateTableOptions::With(parameters);
            Ok(())
        })
    }

    /// Applies `ALTER TABLE ... RESET (...)`, removing the named storage
    /// parameters from the table.
    ///
    /// PostgreSQL resets a parameter the table does not hold without
    /// complaint, and accepts the statement on a partitioned table, which
    /// holds none.
    fn alter_table_reset_storage_parameters(
        builder: ParserDBBuilder,
        table_name: &ObjectName,
        scope: AlterTableScope,
        names: Vec<ObjectName>,
    ) -> Result<ParserDBBuilder, crate::errors::Error> {
        let Some(stored) = Self::alter_table_target(&builder, table_name, scope)? else {
            return Ok(builder);
        };
        let dialect = builder.dialect().variant();
        Self::replace_table_node(builder, &stored, |_, replacement| {
            match &mut replacement.table_options {
                CreateTableOptions::With(parameters) => {
                    // A namespaced name such as `toast.autovacuum_enabled`
                    // resets only the parameter stored under that namespace.
                    parameters.retain(|parameter| {
                        !storage_parameter_key(parameter).is_some_and(|key| {
                            names.iter().any(|name| parameter_names_match(key, name))
                        })
                    });
                    if parameters.is_empty() {
                        replacement.table_options = CreateTableOptions::None;
                    }
                    Ok(())
                }
                CreateTableOptions::None => Ok(()),
                // Another dialect's table options, such as MySQL's `ENGINE`,
                // hold no parameters to reset.
                _ => {
                    Err(crate::errors::Error::UnsupportedAlterTableOperation {
                        table_name: dialect.stored_spelling(&stored.name, stored.name_quoted),
                        operation: AlterTableOperation::ResetOptions { options: names }.to_string(),
                    })
                }
            }
        })
    }

    /// A permanent table other than `stored` whose foreign key references it.
    fn permanent_table_referencing<'builder>(
        builder: &'builder ParserDBBuilder,
        stored: &StoredTable,
    ) -> Result<Option<&'builder CreateTable>, crate::errors::Error> {
        let case = builder.identifier_case();
        for (foreign_key, _) in builder.foreign_keys() {
            let host: &CreateTable = foreign_key.table();
            if host.unlogged || host.is_temporary() || stored.matches(host, case) {
                continue;
            }
            if builder
                .resolve_table_object_name(&foreign_key.attribute().foreign_table)?
                .is_some_and(|referenced| stored.matches(referenced, case))
            {
                return Ok(Some(host));
            }
        }
        Ok(None)
    }

    /// Refuses a foreign key on an unlogged table when an earlier clause of
    /// the same statement made it unlogged and the key references another
    /// unlogged table.
    ///
    /// PostgreSQL checks an added key against the persistence the table had
    /// when the statement began, which the rebuild no longer sees once the
    /// earlier clause has changed the node. `changed` is what
    /// [`Self::prepare_table_persistence`] recorded for the statement.
    fn refuse_reference_from_permanent_start(
        builder: &ParserDBBuilder,
        table_name: &ObjectName,
        changed: Option<bool>,
        foreign_table: &ObjectName,
    ) -> Result<(), crate::errors::Error> {
        if changed != Some(false) {
            return Ok(());
        }
        let (Some(host), Some(referenced)) = (
            builder.resolve_table_object_name(table_name)?,
            builder.resolve_table_object_name(foreign_table)?,
        ) else {
            return Ok(());
        };
        if referenced.unlogged && !core::ptr::eq(host, referenced) {
            return Err(crate::errors::Error::ForeignKeyReferencesUnloggedTable {
                host_table: builder.dialect().stored_object_name_last(&host.name),
                referenced_table: builder.dialect().stored_object_name_last(&referenced.name),
                set_unlogged: None,
            });
        }
        Ok(())
    }

    /// Drops the tables `targets` names, each with the partitions below it
    /// and, under `CASCADE`, the readers of each and the tables inheriting
    /// it. `refusing` holds the catalog a drop without `CASCADE` consults for
    /// an operator or cast naming a row type, and is `None` under `CASCADE`.
    ///
    /// Returns the builder alongside the row types and functions the drop
    /// took, whose own dependents are left for the caller to take.
    ///
    /// # Errors
    ///
    /// Without `CASCADE`, refuses a table something reads, one a table
    /// inherits from, one an operator or cast names the row type of, and one
    /// a foreign key outside the drop references.
    fn drop_tables(
        mut builder: ParserDBBuilder,
        targets: Vec<StoredTable>,
        expected_kind: ObjectKind,
        refusing: Option<&PostgresCatalog>,
        arrays: &mut Arc<TypeArrays>,
    ) -> Result<(ParserDBBuilder, user_defined_types::TypeDrop), crate::errors::Error> {
        let cascade = refusing.is_none();
        let dropped_together = targets
            .iter()
            .cloned()
            .chain(targets.iter().flat_map(|target| inheritance::descendants(&builder, target)))
            .collect::<Vec<_>>();
        let row_types = builder
            .tables()
            .enumerate()
            .filter(|(_, (table, _, _))| {
                dropped_together
                    .iter()
                    .any(|target| target.matches(table, builder.identifier_case()))
            })
            .map(|(position, _)| user_defined_types::Doomed::RowType(position))
            .collect::<Vec<_>>();
        let (next, mut removed) =
            user_defined_types::drop_positions(builder, &row_types, cascade, arrays)?;
        builder = next;
        for dropped in targets {
            let case = builder.identifier_case();
            if !builder
                .tables_named(&dropped.name)
                .any(|(table, _, _)| dropped.matches(table, case))
            {
                continue;
            }

            let reader_rowtypes =
                Self::release_dependent_views(&mut builder, &dropped, &dropped, cascade, arrays)?;
            removed.types.extend(reader_rowtypes.types);
            removed.functions.extend(reader_rowtypes.functions);

            // An `INHERITS` child builds its column list out of its parents,
            // so only `CASCADE` takes it along, while a partition always goes
            // with its partitioned table.
            if !cascade && let Some(child) = inheritance::first_inheritor_below(&builder, &dropped)
            {
                return Err(crate::errors::Error::DropTableInheritedFrom {
                    parent_table: builder
                        .dialect()
                        .stored_spelling(&dropped.name, dropped.name_quoted),
                    schema_name: diagnostic_table_schema(
                        &builder,
                        Self::stored_node(&builder, &dropped)?,
                    )?,
                    child_table: builder.dialect().stored_spelling(&child.name, child.name_quoted),
                });
            }

            let mut doomed = inheritance::descendants(&builder, &dropped);
            // SQLite drops the shadow tables of a virtual table with it.
            let owner = Self::stored_node(&builder, &dropped)?;
            doomed.extend(
                virtual_tables::shadows_of(&builder, owner).into_iter().map(|(shadow, _)| shadow),
            );
            for table in &doomed {
                let reader_rowtypes =
                    Self::release_dependent_views(&mut builder, table, &dropped, cascade, arrays)?;
                removed.types.extend(reader_rowtypes.types);
                removed.functions.extend(reader_rowtypes.functions);
            }
            for table in doomed.iter().chain(core::iter::once(&dropped)) {
                let node = Self::stored_node(&builder, table)?;
                for name in core::iter::once(&node.name).chain(arrays.array(&node.name)) {
                    if let Some(dependent) =
                        refusing.and_then(|catalog| catalog.dependent_naming_type(name))
                    {
                        let key = stored_table_key(
                            builder.namespaces(),
                            Self::stored_node(&builder, &dropped)?,
                            IdentifierCase::AsWritten,
                        );
                        return Err(crate::errors::Error::RelationHasDependents {
                            object_kind: expected_kind,
                            object_name: key.name.clone(),
                            schema_name: views::relation_schema_for_error(&builder, &key),
                            dependent_kind: dependent.kind,
                            dependent_name: dependent.name,
                        });
                    }
                    removed.types.push(name.clone());
                }
            }
            let dropped_index = doomed.len();
            doomed.push(dropped);

            // SQLite drops a table other tables' foreign keys reference and
            // leaves those keys naming it, to reach whatever table takes the
            // name next.
            if !cascade
                && !builder.dialect().variant().binds_foreign_keys_on_use()
                && builder.is_referenced_from_outside(&doomed, &dropped_together)
            {
                let owner = Self::stored_node(&builder, &doomed[dropped_index])?;
                return Err(crate::errors::Error::TableReferenced {
                    table_name: builder.dialect().stored_object_name_last(&owner.name),
                    schema_name: diagnostic_table_schema(&builder, owner)?,
                });
            }

            builder = Self::remove_tables(builder, &doomed, arrays)?;
        }
        Ok((builder, removed))
    }

    /// Removes the views reading `table` under `CASCADE`, and otherwise refuses
    /// the drop of `dropped` that would take `table` away from under them.
    ///
    /// Returns the identities removed by the reader cascade.
    fn release_dependent_views(
        builder: &mut ParserDBBuilder,
        table: &StoredTable,
        dropped: &StoredTable,
        cascade: bool,
        arrays: &mut Arc<TypeArrays>,
    ) -> Result<user_defined_types::TypeDrop, crate::errors::Error> {
        let key = stored_table_key(
            builder.namespaces(),
            Self::stored_node(builder, table)?,
            builder.identifier_case(),
        );
        if cascade {
            return Ok(views::remove_dependent_views(builder, &key, arrays));
        }
        let dropped_kind = if builder.is_foreign_table(Self::stored_node(builder, dropped)?) {
            ObjectKind::ForeignTable
        } else {
            ObjectKind::Table
        };
        let dropped_key = stored_table_key(
            builder.namespaces(),
            Self::stored_node(builder, dropped)?,
            IdentifierCase::AsWritten,
        );
        views::refuse_dependent_views(builder, &key, dropped_kind, &dropped_key)?;
        Ok(user_defined_types::TypeDrop::default())
    }

    /// Removes tables together with the foreign keys the remaining tables
    /// declare against them.
    ///
    /// PostgreSQL drops such a key under `CASCADE` and keeps the columns it
    /// was declared on, so each referencing table is rebuilt from its node
    /// with the key cut out. A drop without `CASCADE` has already refused any
    /// such key, and finds nothing to rebuild. A dialect binding keys on use
    /// keeps every key as written.
    fn remove_tables(
        mut builder: ParserDBBuilder,
        doomed: &[StoredTable],
        arrays: &mut Arc<TypeArrays>,
    ) -> Result<ParserDBBuilder, crate::errors::Error> {
        for table in doomed {
            Arc::make_mut(arrays).remove(&Self::stored_node(&builder, table)?.name);
            builder.remove_table_named(
                &table.name,
                table.name_quoted,
                table.schema.as_deref(),
                table.schema_quoted,
            );
        }

        if builder.dialect().variant().binds_foreign_keys_on_use() {
            return Ok(builder);
        }
        let names_doomed = |foreign_key: &ForeignKeyConstraint| {
            doomed.iter().any(|table| table.named_by(&foreign_key.foreign_table))
        };
        let hosts: Vec<StoredTable> = builder
            .tables()
            .map(|(host, _, _)| host.as_ref())
            .filter(|host| foreign_keys_of(host).any(names_doomed))
            .map(StoredTable::of)
            .collect();
        for host in &hosts {
            builder = Self::replace_table_node(builder, host, |_, node| {
                drop_foreign_keys(node, names_doomed);
                Ok(())
            })?;
        }

        Ok(builder)
    }

    /// Refuses a change `ONLY` would withhold from tables that inherit it.
    ///
    /// PostgreSQL grants `ONLY` only where the change can stand on one table
    /// alone. Adding and renaming cannot: the tables below would end up
    /// disagreeing with the one their shape comes from, so the whole statement
    /// is refused rather than half applied.
    fn refuse_only_with_children(
        builder: &ParserDBBuilder,
        stored: &StoredTable,
        scope: AlterTableScope,
        change: crate::errors::InheritedChange,
        subject: Option<&Ident>,
    ) -> Result<(), crate::errors::Error> {
        if scope.only && !inheritance::direct_children(builder, stored).is_empty() {
            return Err(crate::errors::Error::OnlyRefusedWithChildren {
                table_name: builder.dialect().stored_spelling(&stored.name, stored.name_quoted),
                subject_name: subject.map(|name| builder.dialect().stored_name(name)),
                change,
            });
        }
        Ok(())
    }

    /// Refuses a change `ONLY` would withhold from the partitions of a
    /// partitioned table, which PostgreSQL grants plain inheritance but not
    /// partitions, since a partition holds exactly its root's columns and
    /// requirements.
    fn refuse_only_with_partitions(
        builder: &ParserDBBuilder,
        stored: &StoredTable,
        scope: AlterTableScope,
        change: crate::errors::InheritedChange,
    ) -> Result<(), crate::errors::Error> {
        let has_partitions = inheritance::direct_children(builder, stored)
            .iter()
            .any(|(kind, _)| *kind == inheritance::ParentKind::PartitionOf);
        if scope.only && has_partitions {
            return Err(crate::errors::Error::OnlyRefusedWithChildren {
                table_name: builder.dialect().stored_spelling(&stored.name, stored.name_quoted),
                subject_name: None,
                change,
            });
        }
        Ok(())
    }

    /// Refuses adding an identity to a column of a partition, which only its
    /// root may do for all of them, and under `ONLY` to a column of a
    /// partitioned table, even one without partitions yet.
    fn refuse_partition_identity(
        dialect: SqlparserDialect,
        stored: &StoredTable,
        node: &CreateTable,
        scope: AlterTableScope,
        column: &NamedColumn,
    ) -> Result<(), crate::errors::Error> {
        if node.partition_of.is_some() {
            return Err(crate::errors::Error::IdentityAddedToPartitionColumn {
                table_name: dialect.stored_spelling(&stored.name, stored.name_quoted),
                column_name: dialect.stored_spelling(&column.name, column.quoted),
            });
        }
        if scope.only && node.partition_strategy().is_some() {
            return Err(crate::errors::Error::IdentityAddedToOnlyPartitionedTable {
                table_name: dialect.stored_spelling(&stored.name, stored.name_quoted),
                column_name: dialect.stored_spelling(&column.name, column.quoted),
            });
        }
        Ok(())
    }

    /// Refuses adding a column to a partition, whose columns are all its
    /// root's. PostgreSQL checks this before `IF NOT EXISTS` is looked at.
    fn refuse_column_on_partition(
        builder: &ParserDBBuilder,
        stored: &StoredTable,
        added: &NamedColumn,
    ) -> Result<(), crate::errors::Error> {
        if Self::stored_node(builder, stored)?.partition_of.is_some() {
            return Err(crate::errors::Error::ColumnAddedToPartition {
                table_name: builder.dialect().stored_spelling(&stored.name, stored.name_quoted),
                column_name: builder.dialect().stored_spelling(&added.name, added.quoted),
            });
        }
        Ok(())
    }

    /// Applies a table alteration through its preparation and catalog passes.
    #[expect(
        clippy::too_many_lines,
        reason = "The alteration dispatcher exhaustively handles the parser's operation variants."
    )]
    fn apply_alter_table(
        mut builder: ParserDBBuilder,
        mut alter_table: AlterTable,
        context: AlterTableContext<'_>,
    ) -> Result<ParserDBBuilder, crate::errors::Error> {
        let AlterTableContext {
            type_arrays,
            active_postgres_catalog,
            collation_metadata,
            default_privileges,
            access_resolution,
            in_transaction,
            source,
        } = context;
        let dialect = builder.dialect().variant();
        let scope = AlterTableScope { if_exists: alter_table.if_exists, only: alter_table.only };
        let mut persistence_before_change = None;
        let mut replica_identities = Vec::new();
        let postgres = matches!(dialect, SqlparserDialect::PostgreSql);
        if alter_table.operations.iter().any(|operation| {
            alter_passes::standalone(operation) == Some(alter_passes::Standalone::SetSchema)
        }) {
            set_schema::require_dialect(&builder)?;
        }
        alter_passes::require_foreign_table_grammar(&builder, &alter_table)?;
        alter_passes::require_standalone(&builder, &alter_table)?;
        if postgres {
            alter_passes::grammar(&builder, &alter_table.name, &alter_table.operations)?;
        }
        if alter_table.table_type == Some(AlterTableType::Foreign) {
            refuse_alter_foreign_table_of_other_kind(&builder, &alter_table)?;
        }
        // Standalone handlers resolve their own relation kinds.
        if postgres
            && views::holds_view(&builder, &alter_table.name).is_none()
            && !alter_table.operations.first().is_some_and(|operation| {
                matches!(
                    alter_passes::standalone(operation),
                    Some(alter_passes::Standalone::Rename | alter_passes::Standalone::SetSchema)
                )
            })
        {
            for operation in &mut alter_table.operations {
                alter_passes::prepare(
                    &builder,
                    &alter_table.name,
                    scope,
                    operation,
                    (active_postgres_catalog, type_arrays),
                    &mut persistence_before_change,
                )?;
            }
        }
        let mut work = alter_passes::Queue::new(alter_table.operations, postgres);
        while let Some((pass, action)) = work.next() {
            let mut operation = match action {
                alter_passes::Work::Operation(operation) => operation,
                alter_passes::Work::ColumnConstraint { column, position, option } => {
                    let (column, position) = work.option_position(column, position);
                    builder = alter_passes::install_column_constraint(
                        builder,
                        &alter_table.name,
                        scope,
                        column,
                        position,
                        option,
                        persistence_before_change,
                    )?;
                    continue;
                }
            };
            if let Some(kind) = views::holds_view(&builder, &alter_table.name) {
                builder = views::alter_view(
                    builder,
                    &alter_table.name,
                    kind,
                    &operation,
                    type_arrays,
                    active_postgres_catalog,
                )?;
                continue;
            }
            if !postgres
                && alter_passes::standalone(&operation) != Some(alter_passes::Standalone::Rename)
            {
                alter_passes::prepare(
                    &builder,
                    &alter_table.name,
                    scope,
                    &mut operation,
                    (active_postgres_catalog, type_arrays),
                    &mut persistence_before_change,
                )?;
            }
            if let Some(table) = builder.resolve_table_object_name(&alter_table.name)? {
                // A standalone `RENAME COLUMN` skips the preparation pass.
                typed_tables::refuse_alteration(&builder, table, &operation)?;
                let object_kind = builder.stored_table_kind(table);
                if alter_passes::refuses(object_kind, &operation) {
                    return Err(crate::errors::Error::AlterActionUnsupportedOnRelation {
                        object_kind,
                        relation_name: dialect.stored_object_name_last(&alter_table.name),
                        operation: operation.to_string(),
                        action: views::alter_action(&operation, object_kind),
                    });
                }
            }
            match operation {
                AlterTableOperation::SetSchema { schema_name } => {
                    builder = set_schema::move_relation(
                        builder,
                        &alter_table.name,
                        &schema_name,
                        alter_table.if_exists,
                        type_arrays,
                        active_postgres_catalog,
                    )?;
                }
                AlterTableOperation::EnableRowLevelSecurity => {
                    builder = Self::alter_table_metadata(
                        builder,
                        &alter_table.name,
                        alter_table.if_exists,
                        |_, metadata| metadata.set_rls_enabled(true),
                    )?;
                }
                AlterTableOperation::DisableRowLevelSecurity => {
                    builder = Self::alter_table_metadata(
                        builder,
                        &alter_table.name,
                        alter_table.if_exists,
                        |_, metadata| metadata.set_rls_enabled(false),
                    )?;
                }
                AlterTableOperation::ForceRowLevelSecurity => {
                    builder = Self::alter_table_metadata(
                        builder,
                        &alter_table.name,
                        alter_table.if_exists,
                        |_, metadata| metadata.set_rls_forced(true),
                    )?;
                }
                AlterTableOperation::NoForceRowLevelSecurity => {
                    builder = Self::alter_table_metadata(
                        builder,
                        &alter_table.name,
                        alter_table.if_exists,
                        |_, metadata| metadata.set_rls_forced(false),
                    )?;
                }
                AlterTableOperation::RenameTable { table_name } => {
                    let new_name = match table_name {
                        RenameTableNameKind::As(name) | RenameTableNameKind::To(name) => name,
                    };
                    builder = virtual_tables::rename_table(
                        builder,
                        &alter_table.name,
                        new_name,
                        alter_table.if_exists,
                        type_arrays,
                        active_postgres_catalog,
                    )?;
                }
                AlterTableOperation::AddConstraint { constraint, not_valid } => {
                    if postgres && pass == alter_passes::Pass::TransformConstraint {
                        let next_pass = alter_passes::transform_constraint(
                            &builder,
                            &alter_table.name,
                            scope,
                            &constraint,
                        )?;
                        work.push(
                            next_pass,
                            alter_passes::Work::Operation(AlterTableOperation::AddConstraint {
                                constraint,
                                not_valid,
                            }),
                        );
                        continue;
                    }
                    if let TableConstraint::ForeignKey(foreign_key) = &constraint {
                        Self::refuse_reference_from_permanent_start(
                            &builder,
                            &alter_table.name,
                            persistence_before_change,
                            &foreign_key.foreign_table,
                        )?;
                    }
                    builder = Self::alter_table_add_constraint(
                        builder,
                        &alter_table.name,
                        scope,
                        constraint,
                        !not_valid,
                    )?;
                }
                AlterTableOperation::RenameConstraint { old_name, new_name } => {
                    builder = constraint_names::rename_constraint(
                        builder,
                        &alter_table.name,
                        scope,
                        &old_name,
                        &new_name,
                    )?;
                }
                AlterTableOperation::ValidateConstraint { name } => {
                    builder = constraint_validity::validate_constraint(
                        builder,
                        &alter_table.name,
                        scope,
                        &name,
                    )?;
                }
                AlterTableOperation::DropConstraint { if_exists, name, drop_behavior } => {
                    builder = Self::alter_table_drop_constraint(
                        builder,
                        &alter_table.name,
                        scope,
                        &name,
                        if_exists,
                        drop_behavior == Some(DropBehavior::Cascade),
                    )?;
                }
                AlterTableOperation::AddColumn {
                    if_not_exists,
                    mut column_def,
                    column_position,
                    ..
                } => {
                    if matches!(dialect, SqlparserDialect::PostgreSql) {
                        duplicate_keys::merge(
                            core::slice::from_mut(&mut column_def),
                            &mut Vec::new(),
                            builder.identifier_case(),
                        );
                    }
                    domains::bind_type(&builder, &mut column_def.data_type, type_arrays)?;
                    if !postgres {
                        for option in &column_def.options {
                            Self::refuse_column_reference_from_permanent_start(
                                &builder,
                                &alter_table.name,
                                persistence_before_change,
                                option,
                            )?;
                        }
                    }
                    let declared_type_text = source
                        .filter(|_| dialect.is_sqlite())
                        .and_then(|source| declared_types::declared_type(&column_def, source.text));
                    let documentation = inline_comments::column_comment(
                        column_def.options.iter().map(|option| &option.option),
                    );
                    let (next, deferred) = Self::alter_table_add_column(
                        builder,
                        &alter_table.name,
                        scope,
                        column_def,
                        if_not_exists,
                        column_position.as_ref(),
                        AddedColumnContext {
                            created: collation_metadata,
                            catalog: active_postgres_catalog,
                            type_arrays,
                            defaults: default_privileges,
                            declared_type_text,
                            documentation,
                        },
                    )?;
                    builder = next;
                    if let Some(deferred) = deferred {
                        work.defer_column_constraints(deferred);
                    }
                }
                AlterTableOperation::DropColumn {
                    column_names, if_exists, drop_behavior, ..
                } => {
                    let (next, removed) = Self::alter_table_drop_columns(
                        builder,
                        &alter_table.name,
                        scope,
                        &column_names,
                        if_exists,
                        drop_behavior == Some(DropBehavior::Cascade),
                        type_arrays,
                    )?;
                    builder =
                        Self::finish_drop(next, removed, type_arrays, active_postgres_catalog)?;
                }
                AlterTableOperation::RenameColumn { old_column_name, new_column_name } => {
                    builder = Self::alter_table_rename_column(
                        builder,
                        &alter_table.name,
                        scope,
                        &old_column_name,
                        &new_column_name,
                    )?;
                }
                AlterTableOperation::AlterColumn { column_name, op } => {
                    if matches!(op, AlterColumnOperation::SetDefault { .. }) {
                        work.replace_default(&column_name, builder.identifier_case());
                    }
                    builder = Self::alter_table_alter_column(
                        builder,
                        &alter_table.name,
                        scope,
                        &column_name,
                        &op,
                        default_privileges,
                        (collation_metadata, active_postgres_catalog, type_arrays),
                    )?;
                }
                AlterTableOperation::ChangeColumn {
                    old_name,
                    new_name,
                    data_type,
                    options,
                    ..
                } => {
                    builder = Self::alter_table_rename_column(
                        builder,
                        &alter_table.name,
                        scope,
                        &old_name,
                        &new_name,
                    )?;
                    builder = Self::alter_table_column_def(
                        builder,
                        &alter_table.name,
                        scope,
                        &new_name,
                        &ColumnOption::NotNull,
                        (true, None),
                        |declared| {
                            redeclare_column(declared, data_type.clone(), options.clone());
                        },
                    )?;
                    builder = Self::document_redeclared_column(
                        builder,
                        &alter_table.name,
                        scope,
                        &new_name,
                        &options,
                    )?;
                }
                AlterTableOperation::ModifyColumn { col_name, data_type, options, .. } => {
                    builder = Self::alter_table_column_def(
                        builder,
                        &alter_table.name,
                        scope,
                        &col_name,
                        &ColumnOption::NotNull,
                        (true, None),
                        |declared| {
                            redeclare_column(declared, data_type.clone(), options.clone());
                        },
                    )?;
                    builder = Self::document_redeclared_column(
                        builder,
                        &alter_table.name,
                        scope,
                        &col_name,
                        &options,
                    )?;
                }

                AlterTableOperation::AttachPartitionOf { partition, for_values } => {
                    builder = attach_partition::attach_partition(
                        builder,
                        &alter_table.name,
                        scope,
                        &partition,
                        &for_values,
                    )?;
                }

                AlterTableOperation::Inherit { parent } => {
                    builder =
                        alter_inheritance::inherit(builder, &alter_table.name, scope, &parent)?;
                }

                AlterTableOperation::NoInherit { parent } => {
                    builder =
                        alter_inheritance::no_inherit(builder, &alter_table.name, scope, &parent)?;
                }

                AlterTableOperation::DetachPartitionOf { partition, mode } => {
                    builder = detach_partition::detach_partition(
                        builder,
                        &alter_table.name,
                        scope,
                        &partition,
                        mode,
                        in_transaction,
                    )?;
                }

                operation @ (AlterTableOperation::DropPrimaryKey { .. }
                | AlterTableOperation::DropForeignKey { .. }
                | AlterTableOperation::DropIndex { .. }
                | AlterTableOperation::SwapWith { .. }) => {
                    if Self::alter_table_target(&builder, &alter_table.name, scope)?.is_some() {
                        return Err(crate::errors::Error::UnsupportedAlterTableOperation {
                            table_name: dialect.stored_object_name_last(&alter_table.name),
                            operation: operation.to_string(),
                        });
                    }
                }

                AlterTableOperation::OwnerTo { new_owner } => {
                    let role_ident = match &new_owner {
                        Owner::Ident(ident) => Some(ident.clone()),
                        _ => None,
                    };
                    let owner = match &new_owner {
                        Owner::Ident(ident) => Some(stored_role_name(ident)),
                        Owner::CurrentRole | Owner::CurrentUser | Owner::SessionUser => None,
                    };
                    let mut handover = None;
                    builder = Self::alter_table_metadata(
                        builder,
                        &alter_table.name,
                        alter_table.if_exists,
                        |table, metadata| {
                            handover = metadata
                                .owner()
                                .filter(|previous| owner.as_deref() != Some(*previous))
                                .map(|previous| (Arc::clone(table), previous.to_string()));
                            if let Some((_, previous)) = &handover {
                                table_owner::hand_over_revocations(
                                    metadata.revocations_mut(),
                                    previous,
                                    &new_owner,
                                );
                            }
                            metadata.set_owner(owner);
                        },
                    )?;
                    sequences::change_table_owner(&mut builder, &alter_table.name, &new_owner);
                    if let Some((table, previous)) = handover {
                        table_owner::change_owner(&mut builder, &table, &previous, &new_owner);
                    }
                    if access_resolution == AccessResolution::ClosedWorld
                        && let Some(ident) = &role_ident
                        && builder.resolve_table_object_name(&alter_table.name)?.is_some()
                    {
                        validate_owner_role_ident(&builder, ident, || {
                            dialect.stored_object_name_last(&alter_table.name)
                        })?;
                    }
                }

                AlterTableOperation::SetLogged | AlterTableOperation::SetUnlogged => {
                    builder = Self::apply_table_persistence(
                        builder,
                        &alter_table.name,
                        scope,
                        matches!(operation, AlterTableOperation::SetUnlogged),
                    )?;
                }

                AlterTableOperation::SetOptionsParens { options } => {
                    builder = Self::alter_table_storage_parameters(
                        builder,
                        &alter_table.name,
                        scope,
                        options,
                    )?;
                }

                AlterTableOperation::ResetOptions { options } => {
                    builder = Self::alter_table_reset_storage_parameters(
                        builder,
                        &alter_table.name,
                        scope,
                        options,
                    )?;
                }

                AlterTableOperation::GenericOptions { options } => {
                    builder = Self::alter_foreign_table_options(
                        builder,
                        &alter_table.name,
                        scope,
                        &options,
                    )?;
                }

                AlterTableOperation::EnableRule { name }
                | AlterTableOperation::EnableAlwaysRule { name }
                | AlterTableOperation::EnableReplicaRule { name }
                | AlterTableOperation::DisableRule { name } => {
                    rules::require_rule(&builder, &alter_table.name, scope, &name)?;
                }
                AlterTableOperation::EnableTrigger { name } => {
                    builder = triggers::alter_enablement(
                        builder,
                        &alter_table.name,
                        scope,
                        &name,
                        TriggerEnablement::Origin,
                    )?;
                }
                AlterTableOperation::DisableTrigger { name } => {
                    builder = triggers::alter_enablement(
                        builder,
                        &alter_table.name,
                        scope,
                        &name,
                        TriggerEnablement::Disabled,
                    )?;
                }
                AlterTableOperation::EnableReplicaTrigger { name } => {
                    builder = triggers::alter_enablement(
                        builder,
                        &alter_table.name,
                        scope,
                        &name,
                        TriggerEnablement::Replica,
                    )?;
                }
                AlterTableOperation::EnableAlwaysTrigger { name } => {
                    builder = triggers::alter_enablement(
                        builder,
                        &alter_table.name,
                        scope,
                        &name,
                        TriggerEnablement::Always,
                    )?;
                }

                AlterTableOperation::SetTblProperties { .. }
                | AlterTableOperation::ClusterBy { .. }
                | AlterTableOperation::DropClusteringKey
                | AlterTableOperation::AlterSortKey { .. }
                | AlterTableOperation::ModifyOrderBy { .. }
                | AlterTableOperation::SuspendRecluster
                | AlterTableOperation::ResumeRecluster
                | AlterTableOperation::AttachPartition { .. }
                | AlterTableOperation::DetachPartition { .. }
                | AlterTableOperation::AddPartitions { .. }
                | AlterTableOperation::DropPartitions { .. }
                | AlterTableOperation::RenamePartitions { .. }
                | AlterTableOperation::FreezePartition { .. }
                | AlterTableOperation::UnfreezePartition { .. }
                | AlterTableOperation::AddProjection { .. }
                | AlterTableOperation::DropProjection { .. }
                | AlterTableOperation::MaterializeProjection { .. }
                | AlterTableOperation::ClearProjection { .. }
                | AlterTableOperation::AutoIncrement { .. }
                | AlterTableOperation::Refresh { .. }
                | AlterTableOperation::Suspend
                | AlterTableOperation::Resume
                | AlterTableOperation::Algorithm { .. }
                | AlterTableOperation::Lock { .. } => {}
                AlterTableOperation::ReplicaIdentity { identity } => {
                    if postgres {
                        builder = replica_identity::set(
                            builder,
                            &alter_table.name,
                            alter_table.if_exists,
                            &identity,
                        )?;
                    } else {
                        replica_identities.push(identity);
                    }
                }
            }
        }
        for identity in &replica_identities {
            builder =
                replica_identity::set(builder, &alter_table.name, alter_table.if_exists, identity)?;
        }
        Ok(builder)
    }

    /// Checks immediate options and extracts constraints for later catalog
    /// passes.
    fn refuse_unaddable_column_options(
        builder: &ParserDBBuilder,
        stored: &StoredTable,
        column_def: &mut ColumnDef,
    ) -> Result<Option<alter_passes::DeferredColumn>, crate::errors::Error> {
        let node = Self::stored_node(builder, stored)?;
        if builder.is_foreign_table(node)
            && let Some(constraint) = column_def.options.iter().find_map(column_key_constraint)
        {
            return Err(crate::errors::Error::ConstraintUnsupportedOnForeignTable {
                table_name: builder.dialect().stored_spelling(&stored.name, stored.name_quoted),
                constraint,
            });
        }
        let deferred = if matches!(builder.dialect().variant(), SqlparserDialect::PostgreSql) {
            alter_passes::DeferredColumn::extract(column_def, stored)
        } else {
            None
        };
        for option in &column_def.options {
            Self::refuse_unaddable_column_option(builder, stored, option)?;
        }
        Ok(deferred)
    }

    /// Refuses an expression or constraint the receiving table cannot support.
    fn refuse_unaddable_column_option(
        builder: &ParserDBBuilder,
        stored: &StoredTable,
        option: &ColumnOptionDef,
    ) -> Result<(), crate::errors::Error> {
        let node = Self::stored_node(builder, stored)?;
        stored_expressions::refuse_in_column_option(builder, node, &option.option)?;
        if is_no_inherit_check(option) && node.partition_by.is_some() {
            return Err(crate::errors::Error::NoInheritCheckOnPartitionedTable {
                table_name: builder.dialect().stored_spelling(&stored.name, stored.name_quoted),
            });
        }
        if matches!(option.option, ColumnOption::PrimaryKey(_) | ColumnOption::Unique(_)) {
            Self::refuse_unique_index_over_foreign_partition(builder, stored)?;
        }
        Ok(())
    }

    /// Applies `edit` to the metadata of the column `column` of the table
    /// `stored` names.
    fn edit_stored_column_metadata(
        builder: &mut ParserDBBuilder,
        stored: &StoredTable,
        column: &NamedColumn,
        edit: impl FnOnce(&mut ColumnMetadata),
    ) -> Result<(), crate::errors::Error> {
        let node: *const CreateTable = Self::stored_node(builder, stored)?;
        for (candidate, metadata, _) in builder.columns_mut() {
            if core::ptr::eq(TableAttribute::table(candidate.as_ref()), node)
                && column.matches(&candidate.attribute().name)
            {
                edit(Arc::make_mut(metadata));
                break;
            }
        }
        Ok(())
    }

    /// Gives the column `column_name` of the table `table_name` reaches the
    /// documentation its redeclaration writes inline. MySQL keeps no comment
    /// `CHANGE` or `MODIFY` leaves out, so the earlier documentation goes.
    fn document_redeclared_column(
        mut builder: ParserDBBuilder,
        table_name: &ObjectName,
        scope: AlterTableScope,
        column_name: &Ident,
        options: &[ColumnOption],
    ) -> Result<ParserDBBuilder, crate::errors::Error> {
        let Some(stored) = Self::alter_table_target(&builder, table_name, scope)? else {
            return Ok(builder);
        };
        let column = NamedColumn::of(column_name, builder.identifier_case());
        let documentation = inline_comments::column_comment(options.iter());
        Self::edit_stored_column_metadata(&mut builder, &stored, &column, |metadata| {
            metadata.set_documentation(documentation);
        })?;
        Ok(builder)
    }

    /// Checks a column reference against the table's original persistence.
    fn refuse_column_reference_from_permanent_start(
        builder: &ParserDBBuilder,
        table_name: &ObjectName,
        persistence: Option<bool>,
        option: &ColumnOptionDef,
    ) -> Result<(), crate::errors::Error> {
        if let ColumnOption::ForeignKey(foreign_key) = &option.option {
            Self::refuse_reference_from_permanent_start(
                builder,
                table_name,
                persistence,
                &foreign_key.foreign_table,
            )?;
        }
        Ok(())
    }

    /// Adds a column to a table.
    fn alter_table_add_column(
        builder: ParserDBBuilder,
        table_name: &ObjectName,
        scope: AlterTableScope,
        mut column_def: ColumnDef,
        if_not_exists: bool,
        position: Option<&MySQLColumnPosition>,
        context: AddedColumnContext<'_>,
    ) -> Result<(ParserDBBuilder, Option<alter_passes::DeferredColumn>), crate::errors::Error> {
        let Some(stored) = Self::alter_table_target(&builder, table_name, scope)? else {
            return Ok((builder, None));
        };
        let added = NamedColumn::of(&column_def.name, builder.identifier_case());
        Self::refuse_column_on_partition(&builder, &stored, &added)?;

        if added.declared_by(Self::stored_node(&builder, &stored)?) {
            if if_not_exists {
                return Ok((builder, None));
            }
            return Err(crate::errors::Error::ColumnAlreadyExists {
                table_name: builder.dialect().stored_spelling(&stored.name, stored.name_quoted),
                column_name: builder.dialect().stored_name(&column_def.name),
                declaration: false,
            });
        }
        // Read before the parent changes.
        let inheritors = inheritance::descendants(&builder, &stored);
        row_types::refuse_containing_itself(
            &builder,
            &stored,
            if scope.only { &[] } else { &inheritors },
            &column_def.data_type,
            (context.catalog, context.type_arrays),
        )?;
        let change = InheritedChange::AddColumn;
        Self::refuse_only_with_children(&builder, &stored, scope, change, None)?;
        if matches!(builder.dialect().variant(), SqlparserDialect::PostgreSql) {
            generated_expressions::defaults(
                builder.dialect().variant(),
                &Self::stored_node(&builder, &stored)?.name,
                &column_def,
            )?;
            virtual_generated_types::column(&builder, &column_def, &column_def.data_type)?;
        }

        let deferred = Self::refuse_unaddable_column_options(&builder, &stored, &mut column_def)?;
        // Named against the schema as it stands, before the column lands.
        let column_sequences =
            sequences::plan_column_sequences(&builder, &stored, core::iter::once(&column_def));
        sequences::spell_out_serials(&column_sequences, &stored, [&mut column_def]);
        let owner = Self::stored_owner(&builder, &stored);
        let creator = Creator::new(owner.as_deref(), context.defaults);
        let (builder, column_sequences) =
            sequences::create_column_sequences(builder, &stored, column_sequences, creator)?;
        sequences::bind_column_defaults(&builder, &stored, core::iter::once(&mut column_def))?;
        let bound_to_primary_key = referenced_keys::bind_noting_primary_key(
            &mut column_def,
            referenced_keys::column_foreign_keys,
            |column_def| builder.bind_column_foreign_keys(&stored, column_def),
        )?;

        let mut inherited_def = column_def.clone();
        inherited_def
            .options
            .retain(|option| !inheritance::stays_with_declaring_column(&option.option));
        let search_path: Vec<_> =
            builder.search_path().map(|(schema, quoted)| (schema.to_string(), quoted)).collect();
        let inherited_metadata = column_metadata_for_collations(
            &builder,
            &inherited_def,
            context.created,
            context.catalog,
            &search_path,
            &[],
        )?;

        let case = builder.identifier_case();
        let expression_database = context.expression_database(&builder, &column_def);
        let mut builder = Self::replace_table_node_with_collations(
            builder,
            &stored,
            context.created,
            Some(context.catalog),
            |_| {},
            |_, node| {
                let at = column_insert_position(node, position, case);
                node.columns.insert(at, column_def);
                if let Some(database) = &expression_database {
                    generated_expressions::column(database, node, &node.columns[at])?;
                    default_types::column(database, &node.columns[at])?;
                }
                Ok(())
            },
        )?;
        referenced_keys::record_primary_key_references(
            &mut builder,
            &stored,
            &bound_to_primary_key,
        );
        builder = Self::propagate_added_column(
            builder,
            &stored,
            &inheritors,
            &added,
            (&inherited_def, &inherited_metadata),
            &context,
            expression_database.as_ref(),
        )?;
        Self::edit_stored_column_metadata(&mut builder, &stored, &added, |metadata| {
            metadata.set_declared_type_text(context.declared_type_text);
            metadata.set_documentation(context.documentation);
        })?;

        sequences::own_column_sequences(&mut builder, &stored, column_sequences);
        Ok((builder, deferred))
    }

    /// Adds or merges a parent's column in its descendants.
    fn propagate_added_column(
        mut builder: ParserDBBuilder,
        parent: &StoredTable,
        children: &[StoredTable],
        added: &NamedColumn,
        (declaration, metadata): (&ColumnDef, &ColumnMetadata),
        context: &AddedColumnContext<'_>,
        database: Option<&ParserDB>,
    ) -> Result<ParserDBBuilder, crate::errors::Error> {
        for child in children {
            if added.declared_by(Self::stored_node(&builder, child)?) {
                if let Some(error) = existing_child_column_conflict(
                    &builder,
                    parent,
                    child,
                    added,
                    declaration,
                    metadata,
                ) {
                    return Err(error);
                }
                continue;
            }
            let inherited = declaration.clone();
            let required = states_not_null(&inherited);
            builder = Self::replace_table_node_with_collations(
                builder,
                child,
                context.created,
                Some(context.catalog),
                |_| {},
                |_, node| {
                    node.columns.push(inherited);
                    if let Some(database) = database
                        && let Some(column) = node.columns.last()
                    {
                        generated_expressions::column(database, node, column)?;
                    }
                    Ok(())
                },
            )?;
            inheritance::mark_inherited(&mut builder, child, &added.name);
            inheritance::mark_inherited_not_null(&mut builder, child, &added.name, required);
        }
        Ok(builder)
    }

    /// The views, materialized views, bound function bodies and rules naming
    /// `column` of any of `tables`.
    fn column_readers(
        builder: &ParserDBBuilder,
        tables: &[&StoredTable],
        column: &NamedColumn,
    ) -> Result<Vec<views::Dependent>, crate::errors::Error> {
        // A zero-length quoted name is one no definition can hold.
        let probe = Ident::with_quote('"', "");
        let mut probes = Vec::with_capacity(tables.len());
        for table in tables {
            let namespaces = builder.namespaces();
            probes.extend(column_rename(
                namespaces,
                builder.dialect().variant(),
                Self::stored_node(builder, table)?,
                column,
                &probe,
                builder.identifier_case(),
            ));
        }
        let keys: Vec<&RelationKey> = probes.iter().map(view_rewrites::Rename::key).collect();
        Ok(view_rewrites::readers(builder, &keys)
            .map(|readers| view_rewrites::column_readers(builder, &readers, &probes))
            .unwrap_or_default())
    }

    /// Refuses changing the type of a column of `stored`, or of a table
    /// inheriting it, that something outside the table reads, which
    /// PostgreSQL refuses with no `CASCADE` form.
    fn refuse_type_change_under_dependents(
        builder: &ParserDBBuilder,
        stored: &StoredTable,
        scope: AlterTableScope,
        column: &NamedColumn,
    ) -> Result<(), crate::errors::Error> {
        let inheritors =
            if scope.only { Vec::new() } else { inheritance::descendants(builder, stored) };
        let tables: Vec<&StoredTable> = core::iter::once(stored).chain(&inheritors).collect();
        let blocked = |dependent_kind, dependent_name: String| {
            crate::errors::Error::ColumnTypeChangeBlocked {
                table_name: builder.dialect().stored_spelling(&stored.name, stored.name_quoted),
                column_name: builder.dialect().stored_spelling(&column.name, column.quoted),
                dependent_kind,
                dependent_name,
            }
        };
        if let Some(reader) = Self::column_readers(builder, &tables, column)?.first() {
            return Err(blocked(reader.kind(), reader.stored_name(builder.dialect().variant())));
        }
        for table in tables {
            let declaring = tables_declaring_column(builder, table, column);
            if let Some((policy, _)) = builder.policies().iter().find(|(policy, _)| {
                table.named_by(&policy.table_name)
                    && column.in_expressions(policy.as_ref(), table, &declaring)
            }) {
                return Err(blocked(
                    ObjectKind::Policy,
                    builder.dialect().stored_name(&policy.name),
                ));
            }
            if let Some((trigger, _)) = builder.triggers().iter().find(|(trigger, _)| {
                table.named_by(&trigger.table_name) && trigger_depends_on_column(trigger, column)
            }) {
                return Err(blocked(
                    ObjectKind::Trigger,
                    builder.dialect().stored_object_name_last(&trigger.name),
                ));
            }
            if let Some((rule, _)) = builder.rules().iter().find(|(rule, _)| {
                table.named_by(&rule.table_name) && rules::reads_row_column(rule, column)
            }) {
                return Err(blocked(ObjectKind::Rule, builder.dialect().stored_name(&rule.name)));
            }
        }
        Ok(())
    }

    /// Drops columns from a table, taking with them what the real database
    /// takes: the indexes and constraints on the table itself go along with the
    /// column, and anything outside the table calls for `CASCADE`.
    fn alter_table_drop_columns(
        mut builder: ParserDBBuilder,
        table_name: &ObjectName,
        scope: AlterTableScope,
        column_names: &[Ident],
        column_if_exists: bool,
        cascade: bool,
        arrays: &mut Arc<TypeArrays>,
    ) -> Result<(ParserDBBuilder, user_defined_types::TypeDrop), crate::errors::Error> {
        let mut removed = user_defined_types::TypeDrop::default();
        let Some(stored) = Self::alter_table_target(&builder, table_name, scope)? else {
            return Ok((builder, removed));
        };

        for column_name in column_names {
            let column = NamedColumn::of(column_name, builder.identifier_case());

            if !column.declared_by(Self::stored_node(&builder, &stored)?) {
                if column_if_exists {
                    continue;
                }
                return Err(LookupError::ColumnNotFound {
                    table_name: builder.dialect().stored_spelling(&stored.name, stored.name_quoted),
                    column_name: builder.dialect().stored_name(column_name),
                    site: crate::errors::ColumnLookupSite::Relation,
                }
                .into());
            }

            // A child cannot drop a column it receives from a parent, which
            // PostgreSQL refuses outright.
            if inheritance::is_inherited_column(
                &builder,
                Self::stored_node(&builder, &stored)?,
                column_name,
            ) {
                return Err(crate::errors::Error::InheritedColumnNotDroppable {
                    table_name: builder.dialect().stored_spelling(&stored.name, stored.name_quoted),
                    column_name: builder.dialect().stored_spelling(&column.name, column.quoted),
                });
            }
            Self::refuse_only_with_partitions(
                &builder,
                &stored,
                scope,
                crate::errors::InheritedChange::DropColumn,
            )?;

            // The column leaves every table inheriting this one along with it,
            // unless `ONLY` asked for the named table, which leaves each
            // direct child holding the column as its own.
            let inheritors = if scope.only {
                Vec::new()
            } else {
                inheritance::losing_column(&builder, &stored, &column)
            };

            // Which other tables declare a column of this name decides who a
            // mention inside a nested query belongs to, so it is read before
            // anything moves.
            let declaring = tables_declaring_column(&builder, &stored, &column);

            let tables: Vec<&StoredTable> = core::iter::once(&stored).chain(&inheritors).collect();
            let readers = Self::column_readers(&builder, &tables, &column)?;
            let inheritor_triggers = builder.triggers().iter().any(|(trigger, _)| {
                inheritors.iter().any(|child| child.named_by(&trigger.table_name))
                    && trigger_depends_on_column(trigger, &column)
            });

            if !cascade
                && (!readers.is_empty()
                    || inheritor_triggers
                    || builder.column_has_outside_dependents(&stored, &declaring, &column))
            {
                let table = Self::stored_node(&builder, &stored)?;
                return Err(crate::errors::Error::ColumnReferenced {
                    table_name: builder.dialect().stored_spelling(&stored.name, stored.name_quoted),
                    column_name: builder.dialect().stored_spelling(&column.name, column.quoted),
                    schema_name: diagnostic_table_schema(&builder, table)?,
                });
            }
            if !readers.is_empty() {
                let doomed = views::readers_and_dependents(&builder, readers);
                let readers = views::remove_readers(&mut builder, &doomed, arrays);
                removed.types.extend(readers.types);
                removed.functions.extend(readers.functions);
            }

            // The referencing tables lose their foreign key before the column
            // goes, so that rebuilding them never resolves against a column
            // that is on its way out.
            for host in builder.take_column_outside_dependents(&stored, &declaring, &column) {
                builder = Self::replace_table_node(builder, &host, |_, node| {
                    drop_foreign_keys(node, |foreign_key| {
                        stored.named_by(&foreign_key.foreign_table)
                            && column.in_idents(&foreign_key.referred_columns)
                    });
                    Ok(())
                })?;
            }

            builder.take_column_dependents(&stored, &declaring, &column);
            let dialect = builder.dialect().variant();
            builder = Self::replace_table_node(builder, &stored, |_, node| {
                drop_column_from_node(node, &stored, &declaring, &column, dialect);
                Ok(())
            })?;

            for child in &inheritors {
                let declaring = tables_declaring_column(&builder, child, &column);
                builder.take_column_dependents(child, &declaring, &column);
                // An inheritor's trigger firing on the column goes too,
                // partition copies included.
                builder.triggers_mut().retain(|(trigger, _)| {
                    !(child.named_by(&trigger.table_name)
                        && trigger_depends_on_column(trigger, &column))
                });
                builder = Self::replace_table_node(builder, child, |_, node| {
                    drop_column_from_node(node, child, &declaring, &column, dialect);
                    Ok(())
                })?;
            }
            for table in core::iter::once(&stored).chain(&inheritors) {
                inheritance::mark_inherited_not_null(&mut builder, table, &column.name, false);
            }

            if scope.only {
                for (_, child) in inheritance::direct_children(&builder, &stored) {
                    inheritance::unmark_inherited(&mut builder, &child, &column.name);
                }
            }
        }

        // Settled per clause, since each `DROP COLUMN` carries its own
        // `CASCADE`.
        Ok((sequences::settle_dropped_sequences(builder, cascade)?, removed))
    }

    /// Renames a column and carries every mention of it along, the stored
    /// view definitions reading it included.
    ///
    /// The mentions outside the table's own node are rewritten first, so that
    /// the indexes detached and rebuilt with the node already carry the new
    /// name and their expressions are recomputed from it.
    ///
    /// A function body writing to the table in a statement the model could
    /// not bind refuses the rename with
    /// [`crate::errors::Error::FunctionBodyBlocksColumnRename`].
    fn alter_table_rename_column(
        mut builder: ParserDBBuilder,
        table_name: &ObjectName,
        scope: AlterTableScope,
        old_column_name: &Ident,
        new_column_name: &Ident,
    ) -> Result<ParserDBBuilder, crate::errors::Error> {
        let Some(stored) = Self::alter_table_target(&builder, table_name, scope)? else {
            return Ok(builder);
        };
        Self::refuse_only_with_children(
            &builder,
            &stored,
            scope,
            crate::errors::InheritedChange::RenameColumn,
            Some(old_column_name),
        )?;
        let from = NamedColumn::of(old_column_name, builder.identifier_case());
        let to = NamedColumn::of(new_column_name, builder.identifier_case());
        let node = Self::stored_node(&builder, &stored)?;

        validate_declared_column(
            old_column_name,
            node,
            &builder,
            crate::errors::ColumnLookupSite::Column,
        )?;
        // Only the parent renames a column it passes down, for every table
        // below it at once, so PostgreSQL refuses the rename here even under
        // `ONLY` and for a column the child also declares.
        if inheritance::is_inherited_column(&builder, node, old_column_name) {
            return Err(crate::errors::Error::InheritedColumnNotRenamable {
                table_name: builder.dialect().stored_spelling(&stored.name, stored.name_quoted),
                column_name: builder.dialect().stored_spelling(&from.name, from.quoted),
            });
        }
        if !from.matches(new_column_name) && to.declared_by(node) {
            return Err(crate::errors::Error::ColumnAlreadyExists {
                table_name: builder.dialect().stored_spelling(&stored.name, stored.name_quoted),
                column_name: builder.dialect().stored_name(new_column_name),
                declaration: false,
            });
        }

        // Both lists are read while the old name is still the key. Which other
        // tables declare a column of this name decides who a mention inside a
        // nested query belongs to.
        let hosts: Vec<StoredTable> = builder
            .tables()
            .map(|(table, _, _)| table.as_ref())
            .filter(|host| {
                !stored.matches(host, builder.identifier_case())
                    && refers_to_column(host, &stored, &from)
            })
            .map(StoredTable::of)
            .collect();
        let declaring = tables_declaring_column(&builder, &stored, &from);
        // The new name reaches every table inheriting this one, because a
        // child holds its own copy of an inherited column.
        let inheritors = inheritance::descendants(&builder, &stored);

        // Read every table taking the new name before any of them changes.
        let mut renames = Vec::with_capacity(inheritors.len() + 1);
        for table in core::iter::once(&stored).chain(&inheritors) {
            renames.extend(column_rename(
                builder.namespaces(),
                builder.dialect().variant(),
                Self::stored_node(&builder, table)?,
                &from,
                new_column_name,
                builder.identifier_case(),
            ));
        }
        let keys: Vec<&RelationKey> = renames.iter().map(view_rewrites::Rename::key).collect();
        let readers = view_rewrites::readers(&builder, &keys);

        builder.rewrite_column_references(&stored, &declaring, &from, new_column_name);
        builder = Self::replace_table_node_with_collations(
            builder,
            &stored,
            &[],
            None,
            |preserved| rename_preserved_column_metadata(preserved, &from, new_column_name),
            |_, node| {
                rename_column_in_node(node, &stored, &declaring, &from, new_column_name);
                Ok(())
            },
        )?;
        for host in &hosts {
            builder = Self::replace_table_node(builder, host, |_, node| {
                rename_referred_columns(node, &stored, &from, new_column_name);
                Ok(())
            })?;
        }
        for child in &inheritors {
            let declaring = tables_declaring_column(&builder, child, &from);
            builder.rewrite_column_references(child, &declaring, &from, new_column_name);
            builder = Self::replace_table_node_with_collations(
                builder,
                child,
                &[],
                None,
                |preserved| rename_preserved_column_metadata(preserved, &from, new_column_name),
                |_, node| {
                    rename_column_in_node(node, child, &declaring, &from, new_column_name);
                    Ok(())
                },
            )?;
            inheritance::rename_inherited(&mut builder, child, &from.name, new_column_name);
        }

        if let Some(readers) = readers {
            view_rewrites::follow_renames(&mut builder, readers, &renames)?;
        }

        Ok(builder)
    }

    /// Applies `edit` to the declaration of one column of a table, and to the
    /// same column of every table the change reaches.
    ///
    /// `installs` names the column option the operation is about, which decides
    /// how far it travels: a requirement to hold a value or a default reaches
    /// every table below, while an identity reaches a partition and stops at an
    /// `INHERITS` child, because that child would otherwise own a sequence of
    /// its own. The walk goes one edge at a time for that reason, since the
    /// answer depends on the spelling of each edge rather than on the table.
    ///
    /// `ONLY` stops it at the named table. PostgreSQL grants that here, because
    /// a table below may differ on what a column holds without disagreeing on
    /// what the column is.
    fn alter_table_column_def(
        builder: ParserDBBuilder,
        table_name: &ObjectName,
        scope: AlterTableScope,
        column_name: &Ident,
        installs: &ColumnOption,
        (retyped, collated): (bool, Option<&collations::Retyped>),
        edit: impl Fn(&mut ColumnDef),
    ) -> Result<ParserDBBuilder, crate::errors::Error> {
        let Some(stored) = Self::alter_table_target(&builder, table_name, scope)? else {
            return Ok(builder);
        };
        let column = NamedColumn::of(column_name, builder.identifier_case());

        validate_declared_column(
            column_name,
            Self::stored_node(&builder, &stored)?,
            &builder,
            crate::errors::ColumnLookupSite::Relation,
        )?;

        let apply = |node: &mut CreateTable| {
            if let Some(declared) =
                node.columns.iter_mut().find(|declared| column.matches(&declared.name))
            {
                edit(declared);
                if let Some(collated) = collated {
                    collated.apply(declared);
                }
            }
        };
        let preserve = |preserved: &mut Vec<PreservedColumnMetadata>| {
            if let Some(collated) = collated {
                collated.follow_preserved(preserved, &column);
            }
        };

        let previous = Self::stored_node(&builder, &stored)?
            .columns
            .iter()
            .find(|declared| column.matches(&declared.name))
            .map(|declared| (declared.name.clone(), declared.data_type.clone()));
        // A type change has PostgreSQL parse the column's dependents again.
        let carry = |carried: &mut CarriedCalls| {
            if let (true, Some((name, data_type))) = (retyped, &previous) {
                carried.rewrite();
                carried.operators.retype(name.clone(), data_type.clone());
            }
            carried.operators.write(column_name.clone(), installs);
        };
        let rebuild = |builder: ParserDBBuilder, table: &StoredTable| {
            Self::rebuild_table_node(builder, table, &[], None, None, preserve, carry, |_, node| {
                apply(node);
                Ok(())
            })
        };
        let mut builder = rebuild(builder, &stored)?;

        if scope.only {
            return Ok(builder);
        }

        let mut frontier = alloc::vec![stored];
        let mut reached: Vec<StoredTable> = Vec::new();

        while let Some(current) = frontier.pop() {
            for (kind, child) in inheritance::direct_children(&builder, &current) {
                if !inheritance::option_passes_down(kind, installs) || reached.contains(&child) {
                    continue;
                }
                reached.push(child.clone());
                builder = rebuild(builder, &child)?;
                frontier.push(child);
            }
        }

        Ok(builder)
    }

    /// Validates generation-expression removal across an inheritance tree.
    fn refuse_inherited_expression_drop(
        builder: &ParserDBBuilder,
        stored: &StoredTable,
        node: &CreateTable,
        column: &NamedColumn,
        column_name: &Ident,
    ) -> Result<(), crate::errors::Error> {
        if inheritance::is_inherited_column(builder, node, column_name) {
            return Err(crate::errors::Error::GenerationExpressionNotDroppable {
                table_name: builder.dialect().stored_spelling(&stored.name, stored.name_quoted),
                column_name: builder.dialect().stored_spelling(&column.name, column.quoted),
                reason: crate::errors::GenerationExpressionRefusal::Inherited,
            });
        }
        Ok(())
    }

    /// Applies an `ALTER COLUMN` operation, refusing the ones PostgreSQL will
    /// not perform before anything moves, a default among them whose type
    /// does not convert to the column's under `catalog` and `arrays`.
    fn alter_table_alter_column(
        builder: ParserDBBuilder,
        table_name: &ObjectName,
        scope: AlterTableScope,
        column_name: &Ident,
        operation: &AlterColumnOperation,
        defaults: &DefaultPrivileges,
        (collations, catalog, arrays): (
            &[CreatedCollationMetadata],
            &Arc<PostgresCatalog>,
            &Arc<TypeArrays>,
        ),
    ) -> Result<ParserDBBuilder, crate::errors::Error> {
        let mut operation = operation.clone();
        let mut collated = None;
        let mut identity_sequence = None;
        if let Some(stored) = Self::alter_table_target(&builder, table_name, scope)? {
            if !matches!(
                operation,
                AlterColumnOperation::SetDataType { .. }
                    | AlterColumnOperation::DropExpression { .. }
            ) {
                stored_expressions::refuse_in_column_change(&builder, &operation)?;
            }
            let node = Self::stored_node(&builder, &stored)?;
            let column = NamedColumn::of(column_name, builder.identifier_case());
            let declared = node.columns.iter().find(|declared| column.matches(&declared.name));
            if let Some(declared) = declared {
                if matches!(operation, AlterColumnOperation::AddGenerated { .. }) {
                    Self::refuse_partition_identity(
                        builder.dialect().variant(),
                        &stored,
                        node,
                        scope,
                        &column,
                    )?;
                }
                Self::refuse_alter_column(&builder, &stored, node, &column, declared, &operation)?;
                if let AlterColumnOperation::SetDataType { data_type, collation, .. } = &operation {
                    Self::refuse_type_change_under_dependents(&builder, &stored, scope, &column)?;
                    if matches!(builder.dialect().variant(), SqlparserDialect::PostgreSql) {
                        collated = Some(collations::Retyped::new(
                            &builder,
                            declared,
                            data_type,
                            collation.as_ref(),
                            (collations, catalog),
                        )?);
                    }
                }
            }
            if let AlterColumnOperation::SetDefault { value } = &mut operation {
                sequences::bind_default(&builder, &stored, column_name, value)?;
                if let (Some(declared), SqlparserDialect::PostgreSql) =
                    (declared, builder.dialect().variant())
                {
                    let database = default_types::database(&builder, catalog, arrays);
                    default_types::default(&database, value, &declared.name, &declared.data_type)?;
                }
            }
            // An identity added to a column brings its sequence, named before
            // the identity lands.
            if let AlterColumnOperation::AddGenerated { .. } = operation
                && let Some(declared) = declared
            {
                let mut identity = declared.clone();
                Self::apply_alter_column(&mut identity, operation.clone());
                let planned = sequences::plan_column_sequences(
                    &builder,
                    &stored,
                    core::iter::once(&identity),
                );
                identity_sequence = Some((stored, planned));
            }
        }

        if matches!(operation, AlterColumnOperation::SetNotNull | AlterColumnOperation::DropNotNull)
        {
            return Self::alter_table_not_null(builder, table_name, scope, column_name, &operation);
        }

        let (builder, identity_sequence) = match identity_sequence {
            Some((stored, planned)) => {
                let owner = Self::stored_owner(&builder, &stored);
                let creator = Creator::new(owner.as_deref(), defaults);
                let (builder, created) =
                    sequences::create_column_sequences(builder, &stored, planned, creator)?;
                (builder, Some((stored, created)))
            }
            None => (builder, None),
        };
        let installs = Self::altered_column_option(&operation);
        let mut builder = Self::alter_table_column_def(
            builder,
            table_name,
            scope,
            column_name,
            &installs,
            (matches!(operation, AlterColumnOperation::SetDataType { .. }), collated.as_ref()),
            |declared| {
                Self::apply_alter_column(declared, operation.clone());
            },
        )?;
        if matches!(operation, AlterColumnOperation::SetDataType { .. })
            && let Some(stored) = Self::alter_table_target(&builder, table_name, scope)?
        {
            let mut changed = inheritance::descendants(&builder, &stored);
            changed.push(stored);
            referenced_keys::recreate_foreign_keys(&mut builder, &changed, column_name);
        }
        if let Some((stored, created)) = identity_sequence {
            sequences::own_column_sequences(&mut builder, &stored, created);
        }
        Ok(builder)
    }

    /// Applies `ALTER COLUMN ... SET NOT NULL` or `DROP NOT NULL`.
    ///
    /// PostgreSQL 18 keeps, per table, whether the requirement is the table's
    /// own or only received. Setting it makes it the named table's own and has
    /// every table below that does not state it yet receive it. Dropping it
    /// leaves every table below that states it itself, or still receives it
    /// from another parent, holding it.
    fn alter_table_not_null(
        builder: ParserDBBuilder,
        table_name: &ObjectName,
        scope: AlterTableScope,
        column_name: &Ident,
        operation: &AlterColumnOperation,
    ) -> Result<ParserDBBuilder, crate::errors::Error> {
        let Some(stored) = Self::alter_table_target(&builder, table_name, scope)? else {
            return Ok(builder);
        };
        let column = NamedColumn::of(column_name, builder.identifier_case());
        let node = Self::stored_node(&builder, &stored)?;
        validate_declared_column(
            column_name,
            node,
            &builder,
            crate::errors::ColumnLookupSite::Relation,
        )?;
        let set = matches!(operation, AlterColumnOperation::SetNotNull);
        if set
            && table_not_null(node, &column.ident(), column.case)
                .is_some_and(|held| held.no_inherit)
        {
            return Err(crate::errors::Error::NotNullNoInheritStatusChange {
                table_name: builder.dialect().stored_spelling(&stored.name, stored.name_quoted),
                set_not_null: true,
                constraint_name: Self::not_null_requirement_name(
                    &builder,
                    &stored,
                    node,
                    &column.ident(),
                ),
            });
        }
        // Requiring a value the column already requires changes nothing, so
        // only a new requirement has to reach the partitions.
        if set && !requires_value(node, &column.ident(), column.case) {
            Self::refuse_only_with_partitions(
                &builder,
                &stored,
                scope,
                crate::errors::InheritedChange::SetNotNull,
            )?;
        }
        let below: Vec<StoredTable> = if scope.only {
            Vec::new()
        } else if set {
            inheritance::descendants(&builder, &stored)
                .into_iter()
                .filter(|child| {
                    Self::stored_node(&builder, child)
                        .is_ok_and(|node| !requires_value(node, &column.ident(), column.case))
                })
                .collect()
        } else {
            inheritance::losing_not_null(&builder, &stored, &column)
        };

        let mut builder = builder;
        for (table, received) in
            core::iter::once((stored, false)).chain(below.into_iter().map(|child| (child, set)))
        {
            builder = Self::apply_not_null_to_table(builder, &table, &column, received, operation)?;
            if !set {
                replica_identity::refuse_lost_requirement(&builder, &table, &column.ident())?;
            }
        }
        Ok(builder)
    }

    /// Applies a `SET NOT NULL` or `DROP NOT NULL` to one table, keeping its
    /// copies of the requirement in step with what it holds afterwards.
    ///
    /// `received` is whether the table receives the requirement from a parent
    /// through the copy this call makes or removes.
    ///
    /// # Errors
    ///
    /// Returns `ObjectKind::Table.not_in_database` when the stored entry is
    /// missing.
    fn apply_not_null_to_table(
        builder: ParserDBBuilder,
        table: &StoredTable,
        column: &NamedColumn,
        received: bool,
        operation: &AlterColumnOperation,
    ) -> Result<ParserDBBuilder, crate::errors::Error> {
        let set = matches!(operation, AlterColumnOperation::SetNotNull);
        let inherited_copy = if set {
            None
        } else {
            Self::stored_node(&builder, table)?
                .constraints
                .iter()
                .find(|constraint| {
                    matches!(constraint, TableConstraint::NotNull(not_null)
                        if column.matches(&not_null.column))
                })
                .cloned()
        };
        let mut pushed = None;
        let mut builder = Self::replace_table_node(builder, table, |_, node| {
            // A requirement the node already holds, table-level included, is
            // left as written.
            if set && requires_value(node, &column.ident(), column.case) {
                return Ok(());
            }
            let column_ident = node
                .columns
                .iter()
                .find(|declared| column.matches(&declared.name))
                .map(|declared| declared.name.clone());
            for declared in
                node.columns.iter_mut().filter(|declared| column.matches(&declared.name))
            {
                Self::apply_alter_column(declared, operation.clone());
            }
            if set {
                // The copy below is unnamed and takes the parent's name.
                if received && let Some(column_ident) = column_ident {
                    let copy = TableConstraint::NotNull(NotNullConstraint {
                        name: None,
                        column: column_ident,
                        no_inherit: false,
                    });
                    node.constraints.push(copy.clone());
                    pushed = Some(copy);
                }
            } else {
                node.constraints.retain(|constraint| {
                    !matches!(constraint, TableConstraint::NotNull(not_null)
                        if column.matches(&not_null.column))
                });
            }
            Ok(())
        })?;
        inheritance::mark_inherited_not_null(&mut builder, table, &column.name, received);
        // The unnamed copy takes the parent's name, so the table records it as
        // received.
        if let Some(copy) = pushed {
            inheritance::mark_inherited_constraint(&mut builder, table, &copy);
        }
        if let Some(copy) = inherited_copy {
            inheritance::unmark_inherited_constraint(&mut builder, table, &copy);
        }
        Ok(builder)
    }

    /// Applies an `ALTER COLUMN` operation to a column declaration.
    ///
    /// Every operation lands as the column option or data type the same clause
    /// would have spelled inline in `CREATE TABLE`, so both spellings answer
    /// alike.
    fn apply_alter_column(declared: &mut ColumnDef, operation: AlterColumnOperation) {
        let set = |declared: &mut ColumnDef, option: ColumnOption| {
            declared.options.push(ColumnOptionDef { name: None, option });
        };

        match operation {
            AlterColumnOperation::SetNotNull => {
                declared.options.retain(|option| !matches!(option.option, ColumnOption::Null));
                if !declared
                    .options
                    .iter()
                    .any(|option| matches!(option.option, ColumnOption::NotNull))
                {
                    set(declared, ColumnOption::NotNull);
                }
            }
            AlterColumnOperation::DropNotNull => {
                declared.options.retain(|option| !matches!(option.option, ColumnOption::NotNull));
            }
            AlterColumnOperation::SetDefault { value } => {
                declared
                    .options
                    .retain(|option| !matches!(option.option, ColumnOption::Default(_)));
                set(declared, ColumnOption::Default(value));
            }
            AlterColumnOperation::DropDefault => {
                declared
                    .options
                    .retain(|option| !matches!(option.option, ColumnOption::Default(_)));
            }
            AlterColumnOperation::DropExpression { .. } => {
                declared.options.retain(|option| {
                    !matches!(
                        option.option,
                        ColumnOption::Generated { generation_expr: Some(_), .. }
                    )
                });
            }
            AlterColumnOperation::SetDataType { data_type, .. } => {
                declared.data_type = data_type;
            }
            // The model records no storage mode, so the column keeps all it
            // declares.
            AlterColumnOperation::SetStorage { .. } => {}
            AlterColumnOperation::AddGenerated { generated_as, sequence_options } => {
                let generated_keyword = generated_as.is_some();
                set(
                    declared,
                    ColumnOption::Generated {
                        generated_as: generated_as.unwrap_or(GeneratedAs::ByDefault),
                        sequence_options,
                        generation_expr: None,
                        generation_expr_mode: None,
                        generated_keyword,
                    },
                );
            }
            // `refuse_alter_column` stops a refused list first, and a refusal
            // leaves the column untouched all the same.
            AlterColumnOperation::GenericOptions { options } => {
                foreign_options::change_column(declared, &options).ok();
            }
        }
    }

    /// The column option an `ALTER COLUMN` operation is about, which decides
    /// how far down the change travels.
    ///
    /// A removal names the option it removes, since what travels is the same
    /// either way: a table below that received the option receives its removal.
    fn altered_column_option(operation: &AlterColumnOperation) -> ColumnOption {
        match operation {
            // A type change and a storage mode reach every table below, as a
            // requirement to hold a value does.
            AlterColumnOperation::SetNotNull
            | AlterColumnOperation::DropNotNull
            | AlterColumnOperation::SetDataType { .. }
            | AlterColumnOperation::SetStorage { .. } => ColumnOption::NotNull,
            AlterColumnOperation::SetDefault { value } => ColumnOption::Default(value.clone()),
            AlterColumnOperation::DropDefault => {
                ColumnOption::Default(Expr::Value(sqlparser::ast::Value::Null.with_empty_span()))
            }
            AlterColumnOperation::DropExpression { .. } => {
                ColumnOption::Generated {
                    generated_as: GeneratedAs::Always,
                    sequence_options: None,
                    generation_expr: Some(Expr::Value(
                        sqlparser::ast::Value::Null.with_empty_span(),
                    )),
                    generation_expr_mode: None,
                    generated_keyword: true,
                }
            }
            AlterColumnOperation::AddGenerated { generated_as, sequence_options } => {
                ColumnOption::Generated {
                    generated_as: generated_as.unwrap_or(GeneratedAs::ByDefault),
                    sequence_options: sequence_options.clone(),
                    generation_expr: None,
                    generation_expr_mode: None,
                    generated_keyword: generated_as.is_some(),
                }
            }
            // Options stay with the column declaring them, so the change
            // reaches no table below.
            AlterColumnOperation::GenericOptions { .. } => ColumnOption::GenericOptions(Vec::new()),
        }
    }

    /// Refuses a default on a generated column, a `USING` conversion of one,
    /// and a user-defined type for a virtual one, under PostgreSQL.
    fn refuse_generated_column_change(
        builder: &ParserDBBuilder,
        stored: &StoredTable,
        column: &NamedColumn,
        declared: &ColumnDef,
        operation: &AlterColumnOperation,
    ) -> Result<(), crate::errors::Error> {
        if !matches!(builder.dialect().variant(), SqlparserDialect::PostgreSql)
            || crate::impls::generation_storage(declared, builder.dialect().variant()).is_none()
        {
            return Ok(());
        }
        match operation {
            AlterColumnOperation::SetDefault { .. } => {
                Err(crate::errors::Error::GeneratedColumnDefault {
                    table_name: builder.dialect().stored_spelling(&stored.name, stored.name_quoted),
                    column_name: builder.dialect().stored_spelling(&column.name, column.quoted),
                })
            }
            AlterColumnOperation::SetDataType { using: Some(_), .. } => {
                Err(crate::errors::Error::GeneratedColumnTypeUsing)
            }
            AlterColumnOperation::SetDataType { data_type, .. } => {
                virtual_generated_types::column(builder, declared, data_type)
            }
            _ => Ok(()),
        }
    }

    /// Refuses an `ALTER COLUMN` operation PostgreSQL will not perform on
    /// `declared`, the declaration `node` holds for the column.
    ///
    /// Removing the requirement to hold a value is refused where a key covers
    /// the column, which PostgreSQL reports as the column being in a primary
    /// key, where a parent enforces it, which only the parent may lift, and
    /// where the column is in the table's replica identity index.
    /// Adding an identity is refused while the column may still hold nothing,
    /// since an identity supplies a value on every row. A storage mode other
    /// than `PLAIN` is refused for a column whose type keeps its values plain.
    fn refuse_alter_column(
        builder: &ParserDBBuilder,
        stored: &StoredTable,
        node: &CreateTable,
        column: &NamedColumn,
        declared: &ColumnDef,
        operation: &AlterColumnOperation,
    ) -> Result<(), crate::errors::Error> {
        Self::refuse_generated_column_change(builder, stored, column, declared, operation)?;

        match operation {
            AlterColumnOperation::DropExpression { if_exists }
                if matches!(builder.dialect().variant(), SqlparserDialect::PostgreSql) =>
            {
                let generated =
                    crate::impls::generation_storage(declared, builder.dialect().variant());
                let reason = match generated {
                    Some(sqlparser::ast::GeneratedExpressionMode::Virtual) => {
                        Some(crate::errors::GenerationExpressionRefusal::Virtual)
                    }
                    None if !if_exists => {
                        Some(crate::errors::GenerationExpressionRefusal::NotGenerated)
                    }
                    Some(sqlparser::ast::GeneratedExpressionMode::Stored) | None => None,
                };
                if let Some(reason) = reason {
                    return Err(crate::errors::Error::GenerationExpressionNotDroppable {
                        table_name: stored.name.clone(),
                        column_name: column.name.clone(),
                        reason,
                    });
                }
            }
            AlterColumnOperation::DropNotNull => {
                if node.constraints.iter().any(|constraint| {
                    matches!(constraint, TableConstraint::PrimaryKey(_))
                        && table_constraint_covers_column(constraint, column)
                }) || declared
                    .options
                    .iter()
                    .any(|option| matches!(option.option, ColumnOption::PrimaryKey(_)))
                {
                    return Err(crate::errors::Error::RequiredValueNotDroppable {
                        table_name: builder
                            .dialect()
                            .stored_spelling(&stored.name, stored.name_quoted),
                        column_name: builder.dialect().stored_spelling(&column.name, column.quoted),
                        constraint_name: None,
                        reason: crate::errors::RequiredValue::CoveredByKey,
                    });
                }
                if inheritance::requires_a_value(builder, node, &column.ident()) {
                    return Err(crate::errors::Error::RequiredValueNotDroppable {
                        table_name: builder
                            .dialect()
                            .stored_spelling(&stored.name, stored.name_quoted),
                        column_name: builder.dialect().stored_spelling(&column.name, column.quoted),
                        constraint_name: node.partition_of.is_none().then(|| {
                            Self::not_null_requirement_name(builder, stored, node, &column.ident())
                        }),
                        reason: crate::errors::RequiredValue::EnforcedByParent,
                    });
                }
                replica_identity::refuse_losing_requirement(
                    builder,
                    stored,
                    node,
                    &column.ident(),
                )?;
            }
            AlterColumnOperation::AddGenerated { .. } => {
                if !requires_value(node, &column.ident(), column.case) {
                    return Err(crate::errors::Error::IdentityNeedsRequiredValue {
                        table_name: builder
                            .dialect()
                            .stored_spelling(&stored.name, stored.name_quoted),
                        column_name: builder.dialect().stored_spelling(&column.name, column.quoted),
                    });
                }
            }
            AlterColumnOperation::SetStorage { storage } => {
                column_storage::refuse_storage(builder, declared, *storage)?;
            }
            // Tried on a copy, so a refused list leaves the column as it was.
            AlterColumnOperation::GenericOptions { options } => {
                foreign_options::change_column(&mut declared.clone(), options).map_err(
                    |refusal| {
                        refusal.into_error(
                            builder.dialect().stored_spelling(&stored.name, stored.name_quoted),
                            Some(builder.dialect().stored_spelling(&column.name, column.quoted)),
                        )
                    },
                )?;
            }
            _ => {}
        }

        Ok(())
    }

    /// Creates a new `ParserDB` from a vector of SQL statements and a catalog
    /// name.
    ///
    /// A statement the model tracks nothing for is discarded rather than
    /// refused, so a script carrying `VACUUM` builds the schema its other
    /// statements describe. Transaction control is performed as
    /// [`ParserDBIngestor`] describes, so a rolled back change leaves no trace.
    ///
    /// # Arguments
    ///
    /// * `statements` - A vector of SQL statements to parse.
    /// * `catalog_name` - The name of the database catalog.
    ///
    /// # Errors
    ///
    /// Returns an error if validation fails (e.g., foreign key references
    /// non-existent tables or columns).
    ///
    /// # Example
    ///
    /// ```
    /// use sql_traits::prelude::ParserDB;
    /// use sqlparser::{dialect::PostgreSqlDialect, parser::Parser};
    ///
    /// let sql = "
    /// CREATE TABLE users (
    ///     id INTEGER PRIMARY KEY,
    ///     name VARCHAR(100)
    /// );
    /// ";
    ///
    /// let dialect = PostgreSqlDialect {};
    /// let statements = Parser::parse_sql(&dialect, sql).unwrap();
    /// let db = ParserDB::from_statements(statements, "test".to_string()).unwrap();
    /// assert_eq!(db.catalog_name(), "test");
    /// ```
    pub fn from_statements(
        statements: Vec<Statement>,
        catalog_name: String,
    ) -> Result<Self, crate::errors::Error> {
        Self::from_statements_with_dialect(&GenericDialect {}, statements, catalog_name)
    }

    /// Same as [`Self::from_statements`] but explicitly attaches the SQL
    /// dialect the statements were parsed under. Used by [`Self::parse`] to
    /// route dialect-conditional predicates (see
    /// [`crate::traits::DialectLike::is_bool`]).
    ///
    /// # Errors
    ///
    /// Returns an error if validation fails (e.g. a foreign key references a
    /// non-existent table or column).
    pub fn from_statements_with_dialect(
        dialect: &'static dyn ParserDialect<ParserDB>,
        statements: Vec<Statement>,
        catalog_name: String,
    ) -> Result<Self, crate::errors::Error> {
        Self::from_statements_with_options(
            dialect,
            statements,
            catalog_name,
            ParseOptions::default(),
        )
    }

    #[allow(clippy::too_many_lines)]
    fn apply_statements(
        catalog: transactions::Catalog,
        access_resolution: AccessResolution,
        statements: &mut dyn Iterator<Item = Statement>,
        source: Option<StatementSource<'_>>,
        mut declared_virtual_table: Option<DeclaredVirtualTable>,
        in_transaction: bool,
    ) -> Result<transactions::Catalog, crate::errors::Error> {
        let transactions::Catalog {
            mut builder,
            postgres: mut active_postgres_catalog,
            mut type_arrays,
            collations: mut collation_metadata,
            mut unresolved_function_grants,
            mut role_alterations,
            mut session_roles,
            mut session_settings,
            mut default_privileges,
        } = catalog;
        let dialect = builder.dialect().variant();
        let hex_strings = builder.dialect().hex_strings_may_be_integers();
        // SQLite reads the names of a permanent object in its own database
        // alone, so the path narrows for the statement and widens after it.
        let mut whole_search_path: Option<Vec<(String, bool)>> = None;
        let mut naming_order = constraint_names::CreationOrder::CreateTable;
        // A bare name reaches a supplied collation outside `pg_catalog` only
        // through the search path.
        let binds_collations = active_postgres_catalog
            .collations()
            .any(|collation| !collation.identity().schema_matches(PG_CATALOG, false));
        for statement in statements {
            // What the previous statement created is named before this one can
            // refer to it.
            constraint_names::name_pending(&mut builder, naming_order)?;
            naming_order = if matches!(statement, Statement::AlterTable(_)) {
                constraint_names::CreationOrder::AlterTable
            } else {
                constraint_names::CreationOrder::CreateTable
            };
            if tracks_session_roles(dialect)
                && let Some(change) = SessionChange::of(&statement, hex_strings)?
            {
                if access_resolution == AccessResolution::ClosedWorld
                    && let Some(role) = change.named_role()
                    && !builder
                        .roles()
                        .any(|(declared, _)| role_matches_lookup_ident(declared, role))
                {
                    return Err(crate::errors::Error::RoleNotFoundForSession {
                        role_name: dialect.stored_name(role),
                    });
                }
                session_roles.apply(&change, in_transaction);
                continue;
            }
            if tracks_session_roles(dialect) {
                session_settings.apply(&statement, in_transaction, hex_strings)?;
            }
            if role_settings::alter_role(
                &mut builder,
                &session_roles,
                &session_settings,
                &statement,
                hex_strings,
            )? {
                continue;
            }
            // A foreign table and a virtual table take the table path, so every
            // check on a table's shape applies.
            let (statement, foreign_source, virtual_source) = match statement {
                Statement::CreateForeignTable(foreign_table) => {
                    let (node, foreign_source) = foreign_table_node(foreign_table);
                    (Statement::CreateTable(node), Some(foreign_source), None)
                }
                Statement::CreateVirtualTable { name, if_not_exists, module_name, module_args } => {
                    let source = VirtualTableSource::new(
                        module_name.value,
                        module_args.into_iter().map(|argument| argument.value),
                    );
                    let node = CreateTableBuilder::new(name).if_not_exists(if_not_exists).build();
                    (Statement::CreateTable(node), None, Some(source))
                }
                // PostgreSQL runs a top-level `SELECT … INTO` as `CREATE TABLE
                // … AS`.
                Statement::Query(query) if matches!(dialect, SqlparserDialect::PostgreSql) => {
                    (table_as::select_into_table(query), None, None)
                }
                statement => (statement, None, None),
            };
            let mut statement = statement;
            if binds_collations || !collation_metadata.is_empty() {
                collations::bind_statement(
                    &mut statement,
                    &builder,
                    &collation_metadata,
                    &active_postgres_catalog,
                );
            }
            // A procedure takes the function path, as both live in `pg_proc`,
            // the keyword telling which kinds the statement reaches.
            let (statement, routine) = match statement {
                Statement::CreateProcedure { or_alter, name, params, language, body }
                    if procedures::holds_procedures(dialect) =>
                {
                    let function = procedures::procedure_function(
                        or_alter,
                        name,
                        params,
                        language,
                        body,
                        builder.dialect().variant(),
                    )?;
                    (Statement::CreateFunction(function), RoutineKeyword::Procedure)
                }
                Statement::DropProcedure { if_exists, proc_desc, drop_behavior }
                    if procedures::holds_procedures(dialect) =>
                {
                    let drop = DropFunction { if_exists, func_desc: proc_desc, drop_behavior };
                    (Statement::DropFunction(drop), RoutineKeyword::Procedure)
                }
                statement => (statement, RoutineKeyword::Function),
            };
            take_builtins_named_by(&mut builder, &statement);
            if builder.namespaces() == Namespaces::Sqlite
                && let Some(home) = sqlite_databases::home_database(&builder, &statement)?
            {
                whole_search_path = Some(
                    builder.search_path().map(|(schema, quoted)| (schema.into(), quoted)).collect(),
                );
                builder = builder.with_search_path([home]);
            }
            match statement {
                Statement::CreateFunction(mut create_function) => {
                    // Two functions may share a name as long as they take
                    // different arguments. A `CREATE OR REPLACE` replaces the
                    // stored node rather than appending a second one, which
                    // would leave the stale node answering every lookup.
                    require_named_in_catalog(
                        &mut create_function.name,
                        crate::errors::ObjectKind::Function,
                        builder.catalog_name(),
                    )?;
                    // An unqualified function lands in the first schema on the
                    // path that exists, kept bare when that is `public`.
                    if matches!(qualifier_of(&create_function.name), Qualifier::Absent) {
                        let qualifier = search_path_qualifier(
                            &builder,
                            crate::errors::ObjectKind::Function,
                            object_name_last_part(&create_function.name).unwrap_or(("", false)),
                            session_roles.creating_role(),
                        )?;
                        bind_reference(&mut create_function.name, qualifier);
                    }
                    for mut parameter in core::mem::take(&mut create_function.set_params) {
                        settle_search_path_parameter(&mut parameter, &builder)?;
                        apply_configuration_parameter(&mut create_function.set_params, parameter)?;
                    }
                    if let Some(rows) = &create_function.rows {
                        check_rows_positive(&create_function, rows)?;
                    }
                    if matches!(dialect, SqlparserDialect::PostgreSql) {
                        check_language_given(&create_function, dialect)?;
                    }
                    if create_function.rows.is_some() {
                        check_rows_on_set(&create_function)?;
                    }
                    signature_types::bind_signature(&builder, &mut create_function, &type_arrays);
                    let case = builder.identifier_case();
                    let existing = builder.functions().iter().position(|(existing, _)| {
                        function_signatures_match(
                            &existing.name,
                            existing.args.as_deref(),
                            &create_function.name,
                            create_function.args.as_deref(),
                            case,
                        )
                    });
                    let replace_position = match (existing, create_function.or_replace) {
                        (Some(_), false) => {
                            return Err(crate::errors::Error::FunctionAlreadyExists {
                                function_name: builder
                                    .dialect()
                                    .stored_object_name_last(&create_function.name),
                            });
                        }
                        (Some(position), true) => {
                            let kind = builder.functions()[position].1.kind();
                            if kind != FunctionKind::Normal {
                                return Err(crate::errors::Error::FunctionKindChange {
                                    function_name: builder
                                        .dialect()
                                        .stored_object_name_last(&create_function.name),
                                    kind,
                                });
                            }
                            Some(position)
                        }
                        (None, _) => None,
                    };
                    // The body binds before the stored node goes away, so a
                    // replacement that names an absent relation refuses with
                    // the old function still answering.
                    function_bodies::bind(&builder, &mut create_function)?;
                    // Calls bind as relations do, so a body calling the
                    // function it replaces reaches the stored node, which
                    // the replacement then re-points.
                    let body_calls = builder.bound_body_calls(&create_function);
                    let replaced =
                        replace_position.map(|position| builder.functions_mut().remove(position));

                    // A replacement keeps its owner and its privileges, the new
                    // body decides what a `NULL` argument does and what it
                    // calls.
                    let (replaced, mut metadata) = if let Some((stale, metadata)) = replaced {
                        (Some(stale), Arc::unwrap_or_clone(metadata))
                    } else {
                        let creator = Creator::session(&session_roles, &default_privileges);
                        let schema = qualifier_of(&create_function.name).named();
                        let mut metadata =
                            creator.function_metadata(schema, builder.identifier_case());
                        if routine == RoutineKeyword::Procedure {
                            metadata.set_kind(FunctionKind::Procedure);
                        }
                        (None, metadata)
                    };
                    metadata.set_null_returning_arguments(&[]);
                    metadata.set_null_only_on_null_input(false);
                    // PostgreSQL drops the dependency on a range whose
                    // constructor a replacement takes over.
                    metadata.set_range_constructor(None);
                    metadata.set_body_calls(body_calls);
                    // A replacement keeps the documentation it carried unless
                    // a comment block above documents it again.
                    if let Some(documentation) = leading_comments::above_statement(source) {
                        metadata.set_documentation(Some(documentation));
                    }
                    default_privileges::require_creator_executes(
                        &builder,
                        &session_roles,
                        &create_function,
                        &metadata,
                    )?;

                    let fresh = Arc::new(create_function);
                    builder = builder.add_function(Arc::clone(&fresh), metadata);
                    if let Some(stale) = replaced {
                        builder.repoint_function(&stale, &fresh);
                    }
                }
                Statement::DropFunction(drop_function) => {
                    // PostgreSQL drops the listed functions together, so one
                    // calling another does not hold it in place.
                    let dropping: Vec<Arc<CreateFunction>> = drop_function
                        .func_desc
                        .iter()
                        .filter_map(|func_desc| {
                            let position =
                                *Self::functions_named(&builder, func_desc, &type_arrays, routine)
                                    .ok()?
                                    .first()?;
                            Some(Arc::clone(&builder.functions()[position].0))
                        })
                        .collect();
                    let cascade = drop_function.drop_behavior == Some(DropBehavior::Cascade);
                    let mut removed = user_defined_types::TypeDrop::default();
                    for func_desc in &drop_function.func_desc {
                        let matching =
                            Self::functions_named(&builder, func_desc, &type_arrays, routine)?;

                        let Some(&position) = matching.first() else {
                            if drop_function.if_exists {
                                continue;
                            }
                            if let Some(schema_name) =
                                missing_schema::missing_schema_name(&builder, &func_desc.name)
                            {
                                return Err(crate::errors::Error::SchemaNotFound { schema_name });
                            }
                            return Err(if routine == RoutineKeyword::Procedure {
                                crate::errors::Error::DropProcedureNotFound {
                                    procedure_name: builder
                                        .dialect()
                                        .stored_object_name(&func_desc.name),
                                    signature: procedures::diagnostic_signature(
                                        builder.dialect().variant(),
                                        func_desc,
                                        |data_type| {
                                            domains::format_type_for_builder(&builder, data_type)
                                        },
                                    ),
                                }
                            } else {
                                crate::errors::Error::DropFunctionNotFound {
                                    function_name: builder
                                        .dialect()
                                        .stored_object_name(&func_desc.name),
                                    signature: procedures::diagnostic_signature(
                                        builder.dialect().variant(),
                                        func_desc,
                                        |data_type| {
                                            domains::format_type_for_builder(&builder, data_type)
                                        },
                                    ),
                                }
                            });
                        };

                        if func_desc.args.is_none() && matching.len() > 1 {
                            return Err(if routine == RoutineKeyword::Procedure {
                                crate::errors::Error::AmbiguousDropProcedure {
                                    procedure_name: builder
                                        .dialect()
                                        .stored_object_name(&func_desc.name),
                                }
                            } else {
                                crate::errors::Error::AmbiguousDropFunction {
                                    function_name: builder
                                        .dialect()
                                        .stored_object_name(&func_desc.name),
                                }
                            });
                        }

                        let (function, metadata) = &builder.functions()[position];
                        if let Some(type_name) =
                            metadata.range_constructor().and_then(|constructor| {
                                range_constructors::requiring_type(&builder, constructor)
                            })
                        {
                            return Err(crate::errors::Error::FunctionRequiredByType {
                                function_name: builder
                                    .dialect()
                                    .stored_object_name_last(&function.name),
                                type_name: builder.dialect().stored_object_name_last(type_name),
                                type_description: domains::format_type_for_builder(
                                    &builder,
                                    &crate::utils::postgres_types::PgType::of(
                                        &sqlparser::ast::DataType::Custom(
                                            type_name.clone(),
                                            Vec::new(),
                                        ),
                                    ),
                                ),
                                signature: procedures::diagnostic_definition(&builder, function),
                            });
                        }
                        let refused = |(dependent_kind, dependent_name)| {
                            crate::errors::Error::FunctionReferenced {
                                function_name: builder
                                    .dialect()
                                    .stored_object_name_last(&function.name),
                                signature: procedures::diagnostic_definition(&builder, function),
                                procedure: metadata.kind() == FunctionKind::Procedure,
                                dropping_object: None,
                                dependent_kind,
                                dependent_name,
                            }
                        };
                        // An operator or cast the catalog runs on this
                        // function holds it in place as any other dependent
                        // does, and goes with it under `CASCADE`.
                        if !cascade {
                            if let Some(dependent) = builder.function_dependent(function, &dropping)
                            {
                                return Err(refused(dependent));
                            }
                            if let Some(fact) = active_postgres_catalog.fact_running_function(
                                &type_arrays,
                                &function.name,
                                function.args.as_deref(),
                                builder.identifier_case(),
                            ) {
                                return Err(refused((fact.kind, fact.name)));
                            }
                        }

                        removed.functions.push(builder.functions_mut().remove(position).0);
                    }
                    builder = Self::finish_drop(
                        builder,
                        removed,
                        &mut type_arrays,
                        &mut active_postgres_catalog,
                    )?;
                }
                Statement::Drop {
                    object_type:
                        object_type @ (sqlparser::ast::ObjectType::Table
                        | sqlparser::ast::ObjectType::ForeignTable),
                    if_exists,
                    names,
                    cascade,
                    ..
                } => {
                    let expected_kind = if object_type == sqlparser::ast::ObjectType::Table {
                        ObjectKind::Table
                    } else {
                        ObjectKind::ForeignTable
                    };
                    // Every name resolves before anything is dropped, so a
                    // table an earlier name takes along still counts as found.
                    let mut targets = Vec::with_capacity(names.len());
                    for name in &names {
                        views::refuse_dropping_other_kind(&builder, name, expected_kind)?;
                        match builder.resolve_table_object_name(name)? {
                            Some(table) => targets.push(StoredTable::of(table)),
                            None if if_exists => {}
                            None if expected_kind == ObjectKind::Table => {
                                if let Some(schema_name) =
                                    missing_schema::missing_schema_name(&builder, name)
                                {
                                    return Err(crate::errors::Error::SchemaNotFound {
                                        schema_name,
                                    });
                                }
                                return Err(crate::errors::Error::DropTableNotFound {
                                    table_name: builder.dialect().stored_object_name_last(name),
                                });
                            }
                            None => {
                                return Err(crate::errors::Error::RelationNotFound {
                                    object_kind: expected_kind,
                                    object_name: dialect.stored_object_name_last(name),
                                    drop_statement: true,
                                });
                            }
                        }
                    }

                    let refusing = (!cascade).then_some(active_postgres_catalog.as_ref());
                    let (next_builder, removed) = Self::drop_tables(
                        builder,
                        targets,
                        expected_kind,
                        refusing,
                        &mut type_arrays,
                    )?;
                    builder = Self::finish_drop(
                        next_builder,
                        removed,
                        &mut type_arrays,
                        &mut active_postgres_catalog,
                    )?;
                }
                Statement::Drop {
                    object_type:
                        object_type @ (sqlparser::ast::ObjectType::View
                        | sqlparser::ast::ObjectType::MaterializedView),
                    if_exists,
                    names,
                    cascade,
                    ..
                } => {
                    let dependent_holding =
                        |name: &ObjectName| active_postgres_catalog.dependent_naming_type(name);
                    let (next_builder, removed) = views::drop_views(
                        builder,
                        &names,
                        object_type == sqlparser::ast::ObjectType::MaterializedView,
                        if_exists,
                        cascade,
                        &mut type_arrays,
                        &dependent_holding,
                    )?;
                    builder = Self::finish_drop(
                        next_builder,
                        removed,
                        &mut type_arrays,
                        &mut active_postgres_catalog,
                    )?;
                }
                Statement::Drop {
                    object_type: sqlparser::ast::ObjectType::Index,
                    if_exists,
                    names,
                    cascade,
                    ..
                } => {
                    for name in names {
                        builder = Self::drop_index(builder, &name, if_exists, cascade)?;
                    }
                }
                Statement::AlterIndex {
                    name,
                    operation: AlterIndexOperation::AttachPartition { index_name },
                } => {
                    builder = partition_indexes::attach(builder, &name, &index_name)?;
                }
                Statement::AlterIndex {
                    name,
                    operation: AlterIndexOperation::RenameIndex { index_name: new_name },
                } => {
                    // The index behind a key is renamed with the key itself.
                    if let (Some(old), Some(ObjectNamePart::Identifier(new_ident))) =
                        (object_name_last_identifier(&name), new_name.0.last())
                        && let Some(stored) =
                            constraint_names::key_index_table(&builder, &name, old, new_ident)?
                    {
                        builder =
                            constraint_names::rename_key_index(builder, stored, old, new_ident)?;
                        continue;
                    }
                    let Some(slot) = builder.index_position(&name)? else {
                        require_alter_schema(&builder, &name)?;
                        return Err(crate::errors::Error::AlterIndexNotFound {
                            index_name: builder.dialect().stored_object_name(&name),
                        });
                    };

                    let schema = match slot {
                        IndexSlot::Table(position) => {
                            table_schema_qualifier(TableAttribute::table(
                                builder.indices()[position].0.as_ref(),
                            ))
                        }
                        IndexSlot::MaterializedView(position) => {
                            qualifier_of(
                                &builder.materialized_view_indices()[position].0.index().table_name,
                            )
                            .named()
                        }
                    };
                    // The renamed index lands in the same pool the old name
                    // came out of, so the new name has to be free there.
                    if let Some(ObjectNamePart::Identifier(new_ident)) = new_name.0.last()
                        && let Some(conflicting_kind) =
                            relation_name_holder(&builder, new_ident, schema, None)
                    {
                        return Err(crate::errors::Error::RelationNameAlreadyTaken {
                            object_kind: ObjectKind::Index,
                            conflicting_kind,
                            object_name: dialect.stored_name(new_ident),
                            type_collision: false,
                        });
                    }

                    match slot {
                        IndexSlot::Table(position) => {
                            let (stored, metadata) = builder.indices()[position].clone();
                            if let (Some(old), Some(new)) = (
                                stored
                                    .attribute()
                                    .name
                                    .as_ref()
                                    .and_then(object_name_last_identifier),
                                object_name_last_identifier(&new_name),
                            ) {
                                partition_indexes::rename(
                                    &mut builder,
                                    &StoredTable::of(stored.table()),
                                    old,
                                    new,
                                );
                            }
                            let mut renamed = (*stored).clone();
                            renamed.edit_attribute(|index| index.name = Some(new_name));
                            let renamed = Arc::new(renamed);

                            // The same handle sits in the index store and in
                            // the metadata of the table the index is on, so
                            // both take the replacement.
                            *builder.indices_mut().entry_mut(position) =
                                (renamed.clone(), metadata);
                            let owner = StoredTable::of(TableAttribute::table(&stored));
                            let names = replica_identity::created_index_name(stored.attribute())
                                .zip(replica_identity::created_index_name(renamed.attribute()));
                            let case = builder.identifier_case();
                            for (table, table_metadata, _) in builder.tables_mut().metadata_mut() {
                                Arc::make_mut(table_metadata).replace_index(&stored, &renamed);
                                if let Some((old, new)) = &names
                                    && owner.matches(table, case)
                                {
                                    replica_identity::follow_rename(
                                        Arc::make_mut(table_metadata),
                                        old,
                                        new,
                                    );
                                }
                            }
                        }
                        IndexSlot::MaterializedView(position) => {
                            let mut entry =
                                builder.materialized_view_indices_mut().entry_mut(position);
                            let (index, _) = &mut *entry;
                            Arc::make_mut(index).index_mut().name = Some(new_name);
                        }
                    }
                }
                Statement::CreateTrigger(create_trigger) => {
                    builder = triggers::create_trigger(
                        builder,
                        create_trigger,
                        leading_comments::above_statement(source),
                    )?;
                }
                Statement::CreateRule(create_rule) => {
                    builder = rules::create_rule(builder, create_rule)?;
                }
                Statement::DropRule(drop_rule) => {
                    builder = rules::drop_rule(builder, drop_rule)?;
                }
                Statement::AlterTrigger(AlterTrigger {
                    name,
                    table_name,
                    operation: AlterTriggerOperation::Rename { new_name },
                }) => {
                    builder = triggers::rename_trigger(builder, name, &table_name, new_name)?;
                }
                Statement::DropTrigger(drop_trigger) => {
                    builder = triggers::drop_trigger(builder, drop_trigger)?;
                }
                Statement::DropPolicy(mut drop_policy) => {
                    builder.bind_table_reference(&mut drop_policy.table_name);
                    let Some(index) = builder.policies().iter().position(|(policy, _)| {
                        idents_match(&policy.name, &drop_policy.name)
                            && target_tables_match(
                                &policy.table_name,
                                &drop_policy.table_name,
                                builder.identifier_case(),
                            )
                    }) else {
                        if drop_policy.if_exists {
                            continue;
                        }
                        if let Some(schema_name) =
                            missing_schema::missing_schema_name(&builder, &drop_policy.table_name)
                        {
                            return Err(crate::errors::Error::SchemaNotFound { schema_name });
                        }
                        return Err(crate::errors::Error::DropPolicyNotFound {
                            policy_name: dialect.stored_name(&drop_policy.name),
                            table_name: if builder
                                .relation_reached(&drop_policy.table_name)
                                .is_some()
                            {
                                dialect.stored_object_name_last(&drop_policy.table_name)
                            } else {
                                dialect.stored_object_name(&drop_policy.table_name)
                            },
                            table_exists: builder
                                .relation_reached(&drop_policy.table_name)
                                .is_some(),
                        });
                    };

                    builder.policies_mut().remove(index);
                }
                Statement::Drop {
                    object_type: sqlparser::ast::ObjectType::Role,
                    if_exists,
                    names,
                    ..
                } => {
                    // Note: DROP ROLE doesn't support CASCADE/RESTRICT in
                    // PostgreSQL syntax. We always use
                    // RESTRICT semantics (fail if role is referenced).
                    for name in names {
                        let Some(role_ident) = object_name_last_identifier(&name) else {
                            continue;
                        };

                        // Check if role exists
                        let role_exists = builder
                            .roles()
                            .any(|(role, _)| role_matches_lookup_ident(role, role_ident));

                        if !role_exists {
                            if if_exists {
                                continue;
                            }
                            return Err(crate::errors::Error::DropRoleNotFound {
                                role_name: dialect.stored_name(role_ident),
                            });
                        }

                        if session_roles.runs_as(role_ident) {
                            return Err(crate::errors::Error::RoleInUseBySession {
                                role_name: dialect.stored_name(role_ident),
                                refusal: if session_roles.creating_role()
                                    == Some(stored_role_name(role_ident).as_str())
                                {
                                    crate::errors::SessionRoleRefusal::DropCurrent
                                } else {
                                    crate::errors::SessionRoleRefusal::DropSession
                                },
                            });
                        }
                        if builder.is_role_referenced(role_ident)
                            || default_privileges.references_role(role_ident)
                        {
                            return Err(crate::errors::Error::RoleReferenced {
                                role_name: dialect.stored_name(role_ident),
                            });
                        }

                        role_memberships::drop_role(&mut builder, role_ident);
                        revocations::drop_role(&mut builder, role_ident);
                        role_settings::drop_role(&mut builder, role_ident);
                        builder
                            .roles_mut()
                            .retain(|(role, _)| !role_matches_lookup_ident(role, role_ident));
                    }
                }
                Statement::AlterRole {
                    name,
                    operation: AlterRoleOperation::RenameRole { role_name: new_name },
                } => {
                    let Some(position) = builder
                        .roles()
                        .position(|(role, _)| role_matches_lookup_ident(role, &name))
                    else {
                        return Err(crate::errors::Error::AlterRoleNotFound {
                            role_name: builder.dialect().stored_name(&name),
                        });
                    };
                    if session_roles.runs_as(&name) {
                        return Err(crate::errors::Error::RoleInUseBySession {
                            role_name: dialect.stored_name(&name),
                            refusal: if session_roles.session_role()
                                == Some(stored_role_name(&name).as_str())
                            {
                                crate::errors::SessionRoleRefusal::RenameSession
                            } else {
                                crate::errors::SessionRoleRefusal::RenameCurrent
                            },
                        });
                    }

                    if builder.roles().any(|(role, _)| role_matches_lookup_ident(role, &new_name)) {
                        return Err(crate::errors::Error::RoleAlreadyExists {
                            role_name: builder.dialect().stored_name(&new_name),
                        });
                    }

                    let mut entry = builder.roles_mut().entry_mut(position);

                    let (role, _) = &mut *entry;
                    for stored in &mut Arc::make_mut(role).names {
                        if object_name_last_identifier(stored)
                            .is_some_and(|stored| idents_match(stored, &name))
                        {
                            *stored =
                                ObjectName(vec![ObjectNamePart::Identifier(new_name.clone())]);
                        }
                    }
                    drop(entry);

                    rename_role_references(&mut builder, &name, &new_name);
                    builder
                        .table_grants_mut()
                        .edit_each(|grants| rename_grant_roles(grants, &name, &new_name));
                    builder
                        .column_grants_mut()
                        .edit_each(|grants| rename_grant_roles(grants, &name, &new_name));
                    revocations::rename_role(&mut builder, &name, &new_name);
                    role_settings::rename_role(&mut builder, &name, &new_name);
                    rename_execute_grantees(&mut builder, &name, &new_name);
                    default_privileges.rename_role(&name, &new_name);
                }
                Statement::AlterRole {
                    name,
                    operation: AlterRoleOperation::WithOptions { options },
                } => {
                    let Some(position) = builder
                        .roles()
                        .position(|(role, _)| role_matches_lookup_ident(role, &name))
                    else {
                        if access_resolution == AccessResolution::ClosedWorld {
                            return Err(crate::errors::Error::AlterRoleNotFound {
                                role_name: builder.dialect().stored_name(&name),
                            });
                        }
                        if let Some(kept) =
                            role_alterations.iter_mut().find(|kept| idents_match(&kept.role, &name))
                        {
                            kept.apply(options);
                        } else {
                            let mut kept =
                                UndeclaredRoleAlteration { role: name, options: Vec::new() };
                            kept.apply(options);
                            role_alterations.push(kept);
                        }
                        continue;
                    };

                    let names_role = |stored_name: &ObjectName| {
                        object_name_last_identifier(stored_name)
                            .is_some_and(|stored_name| idents_match(stored_name, &name))
                    };
                    let mut entry = builder.roles_mut().entry_mut(position);
                    let stored = Arc::make_mut(&mut entry.0);
                    if stored.names.iter().all(names_role) {
                        apply_role_options(stored, options);
                    } else {
                        // `CREATE ROLE a, b` keeps both roles in one node, and
                        // the change reaches only the role the statement names.
                        let (named, others) =
                            core::mem::take(&mut stored.names).into_iter().partition(names_role);
                        let mut altered = stored.clone();
                        stored.names = others;
                        altered.names = named;
                        apply_role_options(&mut altered, options);
                        drop(entry);
                        builder = builder.add_role(Arc::new(altered), ());
                    }
                }
                Statement::Drop {
                    object_type: sqlparser::ast::ObjectType::Schema,
                    if_exists,
                    names,
                    cascade,
                    ..
                } => {
                    for name in names {
                        let maybe_schema = object_name_last_identifier(&name)
                            .and_then(|ident| builder.resolve_schema_ident(ident));

                        let Some(schema) = maybe_schema else {
                            if if_exists {
                                continue;
                            }
                            return Err(crate::errors::Error::DropSchemaNotFound {
                                schema_name: builder.dialect().stored_object_name_last(&name),
                            });
                        };
                        let resolved_schema_name = schema.name().to_string();
                        let resolved_schema_quoted = schema.is_quoted();
                        if let Some(operator) = active_postgres_catalog.built_in_operator_in_schema(
                            &resolved_schema_name,
                            resolved_schema_quoted,
                        ) {
                            return Err(crate::errors::Error::OperatorRequiredBySystem {
                                operator_name: operator.name().into(),
                                signature: operator_ddl::signature(
                                    &builder,
                                    &active_postgres_catalog,
                                    &type_arrays,
                                    &session_roles,
                                    operator,
                                ),
                            });
                        }

                        // Check for contained objects unless CASCADE is
                        // specified, the catalog's operators counting
                        // alongside the declared ones.
                        if !cascade
                            && (builder
                                .is_schema_non_empty(&resolved_schema_name, resolved_schema_quoted)
                                || !collations::in_schema(
                                    (&resolved_schema_name, resolved_schema_quoted),
                                    &collation_metadata,
                                    &active_postgres_catalog,
                                )
                                .is_empty()
                                || active_postgres_catalog.holds_operators_in_schema(
                                    &resolved_schema_name,
                                    resolved_schema_quoted,
                                ))
                        {
                            return Err(crate::errors::Error::SchemaNotEmpty {
                                schema_name: builder
                                    .dialect()
                                    .stored_spelling(&resolved_schema_name, resolved_schema_quoted),
                            });
                        }

                        // If CASCADE, remove everything the schema holds, and
                        // then what elsewhere still calls its functions.
                        if cascade {
                            let schema = (resolved_schema_name.as_str(), resolved_schema_quoted);
                            // Read while the schema's types are there to name.
                            let doomed_functions =
                                Self::functions_dropped_with_schema(&builder, schema);
                            let doomed: Vec<StoredTable> = builder
                                .tables()
                                .map(|(t, _, _)| t.as_ref())
                                .filter(|t| {
                                    schema_qualifiers_match(
                                        builder.namespaces(),
                                        table_schema_qualifier(t),
                                        Some((&resolved_schema_name, resolved_schema_quoted)),
                                        builder.identifier_case(),
                                    )
                                })
                                .map(StoredTable::of)
                                .collect();
                            let mut removed = user_defined_types::TypeDrop::default();
                            for table in &doomed {
                                let readers = Self::release_dependent_views(
                                    &mut builder,
                                    table,
                                    table,
                                    true,
                                    &mut type_arrays,
                                )?;
                                removed.types.extend(readers.types);
                                removed.functions.extend(readers.functions);
                                let node = Self::stored_node(&builder, table)?;
                                removed.types.extend(
                                    core::iter::once(&node.name)
                                        .chain(type_arrays.array(&node.name))
                                        .cloned(),
                                );
                            }
                            builder = Self::remove_tables(builder, &doomed, &mut type_arrays)?;
                            let (next_builder, reader_rowtypes) = views::drop_views_in(
                                builder,
                                (&resolved_schema_name, resolved_schema_quoted),
                                &mut type_arrays,
                            )?;
                            builder = next_builder;
                            removed.types.extend(reader_rowtypes.types);
                            removed.functions.extend(reader_rowtypes.functions);
                            sequences::drop_sequences_in(
                                &mut builder,
                                &resolved_schema_name,
                                resolved_schema_quoted,
                            );
                            extensions::drop_extensions_in(
                                &mut builder,
                                &resolved_schema_name,
                                resolved_schema_quoted,
                            )?;
                            let (next_builder, types) = user_defined_types::drop_types_in(
                                builder,
                                schema,
                                &mut type_arrays,
                            )?;
                            builder = next_builder;
                            removed.types.extend(types.types);
                            removed.functions.extend(types.functions);
                            builder.functions_mut().retain(|(function, _)| {
                                !doomed_functions.iter().any(|doomed| Arc::ptr_eq(doomed, function))
                            });
                            removed.functions.extend(doomed_functions);
                            // The schema's operators go now, so their
                            // dependents elsewhere go with them.
                            removed.operators.extend(
                                Arc::make_mut(&mut active_postgres_catalog)
                                    .drop_schema(&resolved_schema_name, resolved_schema_quoted),
                            );
                            builder = Self::finish_drop(
                                builder,
                                removed,
                                &mut type_arrays,
                                &mut active_postgres_catalog,
                            )?;
                        }

                        let doomed = collations::in_schema(
                            (&resolved_schema_name, resolved_schema_quoted),
                            &collation_metadata,
                            &active_postgres_catalog,
                        );
                        builder = collations::drop_cascade(
                            builder,
                            &doomed,
                            &mut collation_metadata,
                            &mut active_postgres_catalog,
                            &mut type_arrays,
                        )?;

                        // Remove the schema
                        builder.schemas_mut().retain(|(s, _)| {
                            !identifiers_match(
                                s.name(),
                                s.is_quoted(),
                                &resolved_schema_name,
                                resolved_schema_quoted,
                            )
                        });
                        schema_usage::drop_schema(
                            &mut builder,
                            (&resolved_schema_name, resolved_schema_quoted),
                        );
                        default_privileges.drop_schema(
                            (&resolved_schema_name, resolved_schema_quoted),
                            builder.identifier_case(),
                        );
                        Arc::make_mut(&mut active_postgres_catalog)
                            .drop_schema(&resolved_schema_name, resolved_schema_quoted);
                    }
                }
                Statement::CreateIndex(mut create_index) => {
                    if let Some(index_name) = create_index.name.as_ref() {
                        require_named(index_name, crate::errors::ObjectKind::Index)?;
                    }
                    // PostgreSQL indexes a table or a materialized view.
                    if builder.resolve_table_object_name(&create_index.table_name)?.is_none()
                        && let Some(position) =
                            views::materialized_view_position(&builder, &create_index.table_name)
                    {
                        builder = materialized_view_indexes::create(
                            builder,
                            create_index,
                            position,
                            leading_comments::above_statement(source),
                        )?;
                        continue;
                    }
                    builder.bind_table_reference(&mut create_index.table_name);
                    if builder.dialect().variant() == SqlparserDialect::SQLite {
                        let table = builder.index_table(&create_index)?;
                        if skip_existing_index(
                            &builder,
                            create_index.name.as_ref(),
                            table_schema_qualifier(table),
                            create_index.if_not_exists,
                        )? {
                            continue;
                        }
                    }
                    if create_index.name.is_none() {
                        create_index.name = builder
                            .generated_index_name(&create_index)?
                            .map(|name| ObjectName::from(vec![name]));
                    }
                    let if_not_exists = create_index.if_not_exists;
                    let (index, mut metadata) = Self::process_create_index(create_index, &builder)?;
                    let resolved_table = index.table();
                    let resolved_table_name = resolved_table.table_name().to_string();
                    let resolved_table_quoted = resolved_table.table_name_is_quoted();
                    let resolved_schema_name = resolved_table.table_schema().map(str::to_string);
                    let resolved_schema_quoted = resolved_table.table_schema_is_quoted();

                    if skip_existing_index(
                        &builder,
                        index.attribute().name.as_ref(),
                        table_schema_qualifier(resolved_table),
                        if_not_exists,
                    )? {
                        continue;
                    }
                    metadata.set_documentation(leading_comments::above_statement(source));

                    let case = builder.identifier_case();
                    if let Some((_, table_metadata, _)) = builder
                        .tables_mut()
                        .named_metadata_mut(&resolved_table_name)
                        .find(|(table, _, _)| {
                            table_matches_resolved_identity(
                                table.as_ref(),
                                &resolved_table_name,
                                resolved_table_quoted,
                                resolved_schema_name.as_deref(),
                                resolved_schema_quoted,
                                case,
                            )
                        })
                    {
                        Arc::make_mut(table_metadata).add_index(index.clone());
                    }
                    let metadata = metadata.with_key_identity(Some(builder.draw_key_identity()));
                    builder = builder.add_index(Arc::clone(&index), metadata);
                    if !index.attribute().only {
                        builder = partition_indexes::propagate(builder, index.attribute())?;
                    }
                }
                Statement::AlterView(alter_view) => {
                    builder = views::apply_alter_view(
                        builder,
                        &alter_view,
                        &mut type_arrays,
                        &mut active_postgres_catalog,
                    )?;
                }
                Statement::AlterTable(alter_table) => {
                    builder = Self::apply_alter_table(
                        builder,
                        alter_table,
                        AlterTableContext {
                            type_arrays: &mut type_arrays,
                            active_postgres_catalog: &mut active_postgres_catalog,
                            collation_metadata: &collation_metadata,
                            default_privileges: &default_privileges,
                            access_resolution,
                            in_transaction,
                            source,
                        },
                    )?;
                }
                Statement::CreateExtension(create_extension) => {
                    builder = extensions::create_extension(builder, create_extension)?;
                }
                Statement::DropExtension(drop_extension) => {
                    builder = extensions::drop_extensions(builder, drop_extension)?;
                }
                Statement::CreateOperator(create_operator)
                    if matches!(dialect, SqlparserDialect::PostgreSql) =>
                {
                    operator_ddl::create(
                        &builder,
                        &mut active_postgres_catalog,
                        &type_arrays,
                        &session_roles,
                        create_operator,
                    )?;
                }
                Statement::AlterOperator(alter_operator)
                    if matches!(dialect, SqlparserDialect::PostgreSql) =>
                {
                    operator_ddl::alter(
                        &builder,
                        &mut active_postgres_catalog,
                        &type_arrays,
                        &session_roles,
                        access_resolution == AccessResolution::ClosedWorld,
                        alter_operator,
                    )?;
                }
                Statement::DropOperator(drop_operator)
                    if matches!(dialect, SqlparserDialect::PostgreSql) =>
                {
                    let operators = operator_ddl::drop(
                        &builder,
                        &mut active_postgres_catalog,
                        &type_arrays,
                        &session_roles,
                        drop_operator,
                    )?;
                    // Without `CASCADE` a held operator was refused, so what
                    // still applies a removed one goes with it.
                    if !operators.is_empty() {
                        builder = Self::finish_drop(
                            builder,
                            user_defined_types::TypeDrop { operators, ..Default::default() },
                            &mut type_arrays,
                            &mut active_postgres_catalog,
                        )?;
                    }
                }
                Statement::CreateCollation(create_collation) => {
                    if matches!(dialect, SqlparserDialect::PostgreSql) {
                        let search_path: Vec<_> = builder
                            .search_path()
                            .map(|(schema, quoted)| (schema.to_string(), quoted))
                            .collect();
                        if let Some(metadata) = create_collation_metadata(
                            &builder,
                            &create_collation,
                            &collation_metadata,
                            &active_postgres_catalog,
                            &search_path,
                        )? {
                            collation_metadata.push(metadata);
                        }
                    }
                }
                Statement::AlterCollation(alter_collation)
                    if matches!(dialect, SqlparserDialect::PostgreSql) =>
                {
                    builder = collations::alter(
                        builder,
                        &alter_collation,
                        &mut collation_metadata,
                        &mut active_postgres_catalog,
                        access_resolution == AccessResolution::ClosedWorld,
                    )?;
                }
                Statement::Drop {
                    object_type: sqlparser::ast::ObjectType::Collation,
                    if_exists,
                    names,
                    cascade,
                    ..
                } if matches!(dialect, SqlparserDialect::PostgreSql) => {
                    builder = collations::drop(
                        builder,
                        &names,
                        collations::DropMode { if_exists, cascade },
                        &mut collation_metadata,
                        &mut active_postgres_catalog,
                        &mut type_arrays,
                    )?;
                }
                Statement::CreateTable(mut create_table) => {
                    typed_tables::require_dialect(&builder, &create_table)?;
                    let mut documentation = TableDocumentation::declared(&create_table, source);
                    let mut declared_types = match source {
                        Some(source) if dialect.is_sqlite() => {
                            declared_types::read(&create_table.columns, source.text)
                        }
                        _ => ColumnTexts::default(),
                    };
                    // PostgreSQL reads the query before anything about the
                    // table.
                    let postgres = matches!(dialect, SqlparserDialect::PostgreSql);
                    let read_first = if postgres {
                        table_as::query_columns(
                            &builder,
                            &create_table,
                            &active_postgres_catalog,
                            &type_arrays,
                        )?
                    } else {
                        None
                    };
                    require_named_in_catalog(
                        &mut create_table.name,
                        crate::errors::ObjectKind::Table,
                        builder.catalog_name(),
                    )?;
                    // Placed first, so `IF NOT EXISTS` checks the schema it
                    // truly creates in.
                    let explicit_temporary = create_table.temporary;
                    create_table.temporary = place_relation(
                        &builder,
                        &mut create_table.name,
                        create_table.temporary,
                        ObjectKind::Table,
                        session_roles.creating_role(),
                    )?;

                    // Refused before `IF NOT EXISTS`, as PostgreSQL refuses it
                    // while placing the name.
                    if create_table.temporary && create_table.unlogged {
                        return Err(crate::errors::Error::UnloggedTemporaryTable {
                            table_name: builder
                                .dialect()
                                .stored_object_name_last(&create_table.name),
                            explicit_temporary,
                            written_token: if explicit_temporary {
                                "UNLOGGED".to_string()
                            } else {
                                String::new()
                            },
                        });
                    }

                    // Any kind of relation holding the name skips the
                    // statement.
                    if create_table.if_not_exists
                        && let Some(ObjectNamePart::Identifier(table_name)) =
                            create_table.name.0.last()
                        && relation_name_holder(
                            &builder,
                            table_name,
                            table_schema_qualifier(&create_table),
                            None,
                        )
                        .is_some()
                    {
                        continue;
                    }
                    if dialect.is_sqlite() && virtual_source.is_none() {
                        builder.ensure_table_lookup_invariants(&create_table)?;
                    }
                    // SQLite refuses a taken name before the module reads its
                    // arguments.
                    let declaration = match &virtual_source {
                        Some(source) => {
                            validate_relation_names(
                                &builder,
                                &create_table,
                                ObjectKind::Table,
                                RelationNamePhase::All,
                            )?;
                            builder.ensure_table_lookup_invariants(&create_table)?;
                            let mut declaration = virtual_tables::declare_columns(
                                &builder,
                                &mut create_table,
                                source,
                                declared_virtual_table.take(),
                            )?;
                            if dialect.is_sqlite() {
                                declared_types = core::mem::take(&mut declaration.declared_types);
                            }
                            declaration
                        }
                        None => virtual_tables::ModuleDeclaration::default(),
                    };
                    if let Some((previous, current)) =
                        Arc::make_mut(&mut type_arrays).displace(&builder, &create_table.name)
                    {
                        Arc::make_mut(&mut active_postgres_catalog)
                            .rename_type_identity(&previous, current);
                    }
                    typed_tables::expand(&builder, &mut create_table, &type_arrays)?;
                    let mut transformed_columns = if matches!(dialect, SqlparserDialect::PostgreSql)
                    {
                        create_table_transform::columns(
                            &builder,
                            &mut create_table,
                            &collation_metadata,
                            &active_postgres_catalog,
                            &type_arrays,
                        )?
                    } else {
                        for column in &mut create_table.columns {
                            domains::bind_type(&builder, &mut column.data_type, &type_arrays)?;
                        }
                        refuse_unlogged_partitioned(&create_table, dialect)?;
                        Vec::new()
                    };

                    // A taken name is refused before the column list is fitted
                    // to the query's outputs.
                    let query_columns = if postgres {
                        read_first
                    } else {
                        table_as::query_columns(
                            &builder,
                            &create_table,
                            &active_postgres_catalog,
                            &type_arrays,
                        )?
                    };
                    if create_table.query.is_some() {
                        validate_relation_names(
                            &builder,
                            &create_table,
                            ObjectKind::Table,
                            RelationNamePhase::All,
                        )?;
                        if !dialect.is_sqlite() && virtual_source.is_none() {
                            builder.ensure_table_lookup_invariants(&create_table)?;
                        }
                    }
                    // The query's columns are the table's own, so they are in
                    // place before anything below reads the column list.
                    let mut creations = table_as::apply_query(
                        &mut create_table,
                        query_columns,
                        builder.dialect().variant(),
                    )?;
                    let stored = StoredTable::of(&create_table);
                    let creator = Creator::session(&session_roles, &default_privileges);
                    let written_defaults: Vec<Ident> = if postgres {
                        create_table
                            .columns
                            .iter()
                            .filter(|column| {
                                column
                                    .options
                                    .iter()
                                    .any(|option| matches!(option.option, ColumnOption::Default(_)))
                            })
                            .map(|column| column.name.clone())
                            .collect()
                    } else {
                        Vec::new()
                    };
                    let mut copied = like::apply_like(&builder, &mut create_table)?;
                    creations.append(&mut copied.creations);
                    documentation.columns.extend(copied.column_comments.drain(..));
                    let mut primary_key_declared = false;
                    if postgres {
                        primary_key_declared =
                            create_table_transform::keys(&builder, &create_table)?;
                        duplicate_keys::merge(
                            &mut create_table.columns,
                            &mut create_table.constraints,
                            builder.identifier_case(),
                        );
                    }
                    copied.declare_constraints(
                        &builder,
                        &mut create_table,
                        &mut primary_key_declared,
                    )?;
                    // A copied identity takes a sequence of its own.
                    let column_sequences =
                        sequences::plan_column_sequences(&builder, &stored, &create_table.columns);
                    sequences::spell_out_serials(
                        &column_sequences,
                        &stored,
                        &mut create_table.columns,
                    );
                    let (with_sequences, column_sequences) = sequences::create_column_sequences(
                        builder,
                        &stored,
                        column_sequences,
                        creator,
                    )?;
                    builder = with_sequences;

                    // A foreign partition is refused under a unique index
                    // before it takes the keys a partition receives.
                    if foreign_source.is_some() {
                        attach_partition::refuse_foreign_partition_under_unique_index(
                            &builder,
                            &create_table,
                        )?;
                    }

                    // PostgreSQL copies the parent's shape into the child
                    // while running this statement, so the node carries the
                    // inherited columns from here on and everything derived
                    // from it sees them. A parent has to exist by now, the
                    // way a foreign key target does, which is also what
                    // leaves the edges acyclic.
                    let case = builder.identifier_case();
                    if !matches!(dialect, SqlparserDialect::PostgreSql) {
                        refuse_not_null_conflicts(&create_table, case, dialect)?;
                    }
                    // What the child requires a value of itself stays its own,
                    // whatever a parent requires.
                    let own_not_null: Vec<Ident> = create_table
                        .columns
                        .iter()
                        .filter(|column| requires_value(&create_table, &column.name, case))
                        .map(|column| column.name.clone())
                        .collect();
                    let not_null = if matches!(dialect, SqlparserDialect::PostgreSql) {
                        create_table_transform::not_null_requirements(&create_table, case, dialect)
                    } else {
                        Vec::new()
                    };
                    let mut inherited = inheritance::apply_parents(
                        &builder,
                        &mut create_table,
                        &collation_metadata,
                        &active_postgres_catalog,
                    )?;
                    let merged = constraint_names::merge_named_copies(&builder, &mut create_table);
                    inherited.constraints.retain(|rendering| !merged.contains(rendering));
                    if matches!(dialect, SqlparserDialect::PostgreSql) {
                        refuse_unlogged_partitioned(&create_table, dialect)?;
                        if let CreateTableOptions::With(options) = &create_table.table_options {
                            storage_parameters::table(&create_table, options)?;
                        }
                        validate_distinct_columns(&create_table, case, dialect)?;
                        Self::take_over_table_shell(&mut builder, &create_table)?;
                        let table_kind = relation_kind(foreign_source.is_some());
                        validate_relation_names(
                            &builder,
                            &create_table,
                            table_kind,
                            RelationNamePhase::Table,
                        )?;
                        builder.ensure_table_lookup_invariants(&create_table)?;
                        // Judging a generation expression immutable reads the
                        // row types of relations, which typing a default skips.
                        let expression_database = if create_table.columns.iter().any(|column| {
                            crate::impls::generation_storage(column, dialect).is_some()
                        }) {
                            Some(generated_expressions::database(
                                &builder,
                                &active_postgres_catalog,
                                &type_arrays,
                            ))
                        } else {
                            (!written_defaults.is_empty()).then(|| {
                                default_types::database(
                                    &builder,
                                    &active_postgres_catalog,
                                    &type_arrays,
                                )
                            })
                        };
                        create_table_transform::expressions(
                            &builder,
                            expression_database.as_ref(),
                            &mut create_table,
                            &written_defaults,
                        )?;
                        virtual_generated_constraints::table_keys(&builder, &create_table)?;
                        inherited.column_metadata.append(&mut transformed_columns);
                    }
                    // The bound is checked against the partitions the root
                    // already has, which the parents just resolved.
                    if let (Some(root), Some(bound)) =
                        (&create_table.partition_of, &create_table.for_values)
                        && let Some(root) = builder.resolve_bound_table_name(root)?
                    {
                        stored_expressions::refuse_in_bound(&builder, bound)?;
                        partition_bounds::validate_bound(
                            &builder,
                            root,
                            &builder.dialect().stored_object_name_last(&create_table.name),
                            bound,
                        )?;
                    }
                    let partition_root = match &create_table.partition_of {
                        Some(root) => builder.resolve_bound_table_name(root)?.map(StoredTable::of),
                        None => None,
                    };
                    if matches!(dialect, SqlparserDialect::PostgreSql) {
                        stored_expressions::refuse_table_checks(&builder, &create_table)?;
                        stored_expressions::refuse_table_exclusions(&builder, &create_table)?;
                    } else {
                        refuse_no_inherit_constraints_on_partitioned(dialect, &create_table)?;
                    }
                    record_implied_not_null(&mut create_table, builder.dialect().variant(), case);
                    let bound_to_primary_key = referenced_keys::bind_noting_primary_key(
                        &mut create_table,
                        referenced_keys::table_foreign_keys,
                        |create_table| bind_foreign_key_targets(&builder, create_table),
                    )?;
                    let name = create_table.name.clone();
                    let mut metadata = TableMetadata::default();
                    metadata.set_owner(creator.owner());
                    metadata.set_owner_privileges(creator.owner_privileges(
                        DefaultPrivilegeKind::Tables,
                        qualifier_of(&name).named(),
                        builder.identifier_case(),
                    ));
                    // PostgreSQL starts only a table, a partitioned table and a
                    // materialized view at `DEFAULT`.
                    if foreign_source.is_some() {
                        metadata.set_replica_identity(StoredReplicaIdentity::Nothing);
                    }
                    metadata.set_foreign_source(foreign_source);
                    metadata.set_virtual_source(virtual_source);
                    metadata.set_hidden_column_names(declaration.hidden_column_names);
                    metadata.set_shadow_suffixes(declaration.shadow_suffixes);
                    metadata.set_inherited_not_null(
                        create_table
                            .columns
                            .iter()
                            .filter(|column| {
                                states_not_null(column)
                                    && !own_not_null
                                        .iter()
                                        .any(|own| case_idents_match(own, &column.name, case))
                                    && inheritance::requires_a_value(
                                        &builder,
                                        &create_table,
                                        &column.name,
                                    )
                            })
                            .map(|column| column.name.value.clone())
                            .collect(),
                    );
                    metadata.set_inherited_column_names(inherited.columns);
                    metadata.set_inherited_constraints(inherited.constraints);
                    metadata.set_unvalidated_constraints(inherited.unvalidated_constraints);
                    builder = Self::ingest_table_node_with_collations(
                        builder,
                        Arc::new(create_table),
                        metadata,
                        &collation_metadata,
                        &active_postgres_catalog,
                        &inherited.column_metadata,
                        TableOrigin::Declaration(TableDeclaration {
                            documentation,
                            creations,
                            declared_types,
                            primary_key_declared,
                            not_null,
                        }),
                    )?;
                    referenced_keys::record_primary_key_references(
                        &mut builder,
                        &stored,
                        &bound_to_primary_key,
                    );
                    if let Some(root) = &partition_root {
                        triggers::clone_onto_partition(&mut builder, root, &stored)?;
                        builder = partition_indexes::receive_all(builder, root, &stored)?;
                    }
                    Arc::make_mut(&mut type_arrays).create(&builder, &name);
                    sequences::own_column_sequences(&mut builder, &stored, column_sequences);
                    builder = copied.finish(builder, &stored)?;
                    builder = creator.grant(
                        builder,
                        DefaultPrivilegeKind::Tables,
                        &GrantObjects::Tables(vec![name]),
                    );
                }
                Statement::CreateSequence { temporary, if_not_exists, name, sequence_options } => {
                    let creator = Creator::session(&session_roles, &default_privileges);
                    builder = sequences::create_sequence(
                        builder,
                        temporary,
                        if_not_exists,
                        name,
                        sequence_options,
                        creator,
                        leading_comments::above_statement(source),
                    )?;
                }
                Statement::Drop {
                    object_type: sqlparser::ast::ObjectType::Sequence,
                    if_exists,
                    names,
                    cascade,
                    ..
                } => {
                    let (next_builder, removed) = sequences::drop_sequences(
                        builder,
                        &names,
                        if_exists,
                        cascade,
                        &mut type_arrays,
                    )?;
                    builder = Self::finish_drop(
                        next_builder,
                        removed,
                        &mut type_arrays,
                        &mut active_postgres_catalog,
                    )?;
                }
                Statement::CreateDomain(create_domain) => {
                    builder = domains::create_domain(
                        builder,
                        create_domain,
                        leading_comments::above_statement(source),
                        session_roles.creating_role(),
                        &collation_metadata,
                        &mut type_arrays,
                        &mut active_postgres_catalog,
                    )?;
                }
                Statement::CreateType { name, representation } => {
                    builder = user_defined_types::create_user_defined_type(
                        builder,
                        name,
                        representation,
                        leading_comments::above_statement(source),
                        session_roles.creating_role(),
                        &default_privileges,
                        &collation_metadata,
                        &mut type_arrays,
                        &mut active_postgres_catalog,
                    )?;
                }
                Statement::AlterType(alter) => {
                    builder = user_defined_types::alter_type(
                        builder,
                        alter,
                        &mut type_arrays,
                        &mut active_postgres_catalog,
                    )?;
                }
                Statement::DropDomain(DropDomain { if_exists, names, drop_behavior }) => {
                    let cascade = drop_behavior == Some(DropBehavior::Cascade);
                    // An operator or cast naming the type, its array or its
                    // domain keeps it from dropping without `CASCADE`.
                    let dependent_holding =
                        |name: &ObjectName| active_postgres_catalog.dependent_naming_type(name);
                    let (next_builder, drop) = user_defined_types::drop_types(
                        builder,
                        &names,
                        if_exists,
                        cascade,
                        domains::DropSpelling::Domain,
                        &mut type_arrays,
                        &dependent_holding,
                    )?;
                    builder = Self::finish_drop(
                        next_builder,
                        drop,
                        &mut type_arrays,
                        &mut active_postgres_catalog,
                    )?;
                }
                Statement::Drop {
                    object_type: sqlparser::ast::ObjectType::Type,
                    if_exists,
                    names,
                    cascade,
                    ..
                } => {
                    // An operator or cast naming a type, its array or a
                    // range's multirange keeps the type from dropping without
                    // `CASCADE`.
                    let dependent_holding =
                        |name: &ObjectName| active_postgres_catalog.dependent_naming_type(name);
                    let (next_builder, drop) = user_defined_types::drop_types(
                        builder,
                        &names,
                        if_exists,
                        cascade,
                        domains::DropSpelling::Type,
                        &mut type_arrays,
                        &dependent_holding,
                    )?;
                    builder = Self::finish_drop(
                        next_builder,
                        drop,
                        &mut type_arrays,
                        &mut active_postgres_catalog,
                    )?;
                }
                Statement::CreateView(create_view) => {
                    let creator = Creator::session(&session_roles, &default_privileges);
                    builder = views::create_view(
                        builder,
                        create_view,
                        leading_comments::above_statement(source),
                        creator,
                        &mut type_arrays,
                        &mut active_postgres_catalog,
                    )?;
                }
                Statement::CreatePolicy(mut policy) => {
                    require_named(&policy.table_name, crate::errors::ObjectKind::Table)?;
                    if access_resolution == AccessResolution::ClosedWorld {
                        validate_policy_roles(
                            &builder,
                            &policy.name,
                            policy.to.as_deref().unwrap_or_default(),
                        )?;
                    }
                    // PostgreSQL stores the role a keyword names when the
                    // statement runs, which no later role change moves.
                    session_roles.bind_policy_roles(policy.to.as_deref_mut().unwrap_or_default());

                    // A policy exists only on its table, so an absent one is
                    // refused outright, as the database does and as the
                    // trigger arm above already did. This is not governed by
                    // the access setting: that excuses an absent role, which a
                    // dump legitimately omits, and never an absent table.
                    let Some(table) = builder.resolve_table_object_name(&policy.table_name)? else {
                        // A view holding the name is a different complaint:
                        // the relation exists and simply cannot carry a
                        // policy, which is what the database reports.
                        if let Some(actual_kind) = views::holds_view(&builder, &policy.table_name) {
                            return Err(crate::errors::Error::RelationKindMismatch {
                                object_name: dialect.stored_object_name_last(&policy.table_name),
                                expected_kind: crate::errors::ObjectKind::Table,
                                actual_kind,
                                context: crate::errors::RelationKindContext::Statement,
                            });
                        }
                        if let Some(schema_name) =
                            missing_schema::missing_schema_name(&builder, &policy.table_name)
                        {
                            return Err(crate::errors::Error::SchemaNotFound { schema_name });
                        }
                        return Err(crate::errors::Error::TableNotFoundForPolicy {
                            table_name: builder.dialect().stored_object_name(&policy.table_name),
                            policy_name: builder.dialect().stored_name(&policy.name),
                        });
                    };
                    builder.refuse_table_kinds(
                        table,
                        &policy.table_name,
                        &[ObjectKind::ForeignTable],
                        crate::errors::RelationKindContext::Statement,
                    )?;
                    builder.bind_table_reference(&mut policy.table_name);
                    column_references::refuse_in_expressions(
                        &builder,
                        &policy.table_name,
                        &[None],
                        policy.using.iter().chain(&policy.with_check),
                    )?;

                    // A policy name is unique per table, whatever command the
                    // policy is declared `FOR`. Matched the way `DROP POLICY`
                    // and `ALTER POLICY` match, so the three agree by
                    // construction rather than by inspection.
                    if builder.policies().named(last_str(&policy.table_name)).any(
                        |(existing, _)| {
                            idents_match(&existing.name, &policy.name)
                                && target_tables_match(
                                    &existing.table_name,
                                    &policy.table_name,
                                    builder.identifier_case(),
                                )
                        },
                    ) {
                        return Err(crate::errors::Error::PolicyAlreadyExists {
                            policy_name: builder.dialect().stored_name(&policy.name),
                            table_name: builder
                                .dialect()
                                .stored_object_name_last(&policy.table_name),
                        });
                    }

                    // PostgreSQL stores each literal as this session reads it.
                    let session = policy_literals::LiteralSession::of(&session_settings);
                    let bind = |clause: Option<&mut Expr>| {
                        clause.filter(|_| matches!(dialect, SqlparserDialect::PostgreSql)).map_or(
                            ClauseLiterals::AsWritten,
                            |clause| {
                                policy_literals::bind(&builder, &policy.table_name, clause, session)
                            },
                        )
                    };
                    let using_literals = bind(policy.using.as_mut());
                    let check_literals = bind(policy.with_check.as_mut());

                    let using_calls = policy
                        .using
                        .as_ref()
                        .map_or_else(ExpressionCalls::default, |using| builder.calls_in(using));
                    let check_calls = policy
                        .with_check
                        .as_ref()
                        .map_or_else(ExpressionCalls::default, |check| builder.calls_in(check));

                    let mut metadata = PolicyMetadata::new(using_calls, check_calls);
                    metadata.set_using_literals(using_literals);
                    metadata.set_check_literals(check_literals);
                    builder = builder.add_policy(Arc::new(policy), metadata);
                }
                Statement::CreateRole(mut create_role) => {
                    // A role name is cluster-wide. Unlike the checks on a role
                    // a grant or a policy names, this one is ungated: the
                    // access setting excuses a dump that omits role creation,
                    // and this statement is the creation.
                    for role_name in &create_role.names {
                        require_named(role_name, crate::errors::ObjectKind::Role)?;
                        let Some(role_ident) = object_name_last_identifier(role_name) else {
                            continue;
                        };
                        if builder
                            .roles()
                            .any(|(existing, _)| role_matches_lookup_ident(existing, role_ident))
                        {
                            return Err(crate::errors::Error::RoleAlreadyExists {
                                role_name: builder.dialect().stored_name(role_ident),
                            });
                        }
                    }
                    let memberships = CreateRoleMemberships::take(&mut create_role);
                    memberships.validate(&builder, access_resolution, &create_role)?;
                    let created = Arc::new(create_role);
                    builder = builder.add_role(Arc::clone(&created), ());
                    memberships.record(&mut builder, &created, &role_alterations);
                }
                Statement::GrantRole(grant) => {
                    role_memberships::grant_role(
                        &mut builder,
                        &grant,
                        access_resolution,
                        &role_alterations,
                    )?;
                }
                Statement::RevokeRole(revoke) => {
                    role_memberships::revoke_role(&mut builder, &revoke, access_resolution)?;
                }
                Statement::AttachDatabase { schema_name, .. }
                    if builder.namespaces() == Namespaces::Sqlite =>
                {
                    builder = sqlite_databases::attach(builder, &schema_name)?;
                }
                Statement::CreateSchema { schema_name, if_not_exists, .. } => {
                    if let SchemaName::Simple(name) | SchemaName::NamedAuthorization(name, _) =
                        &schema_name
                    {
                        require_named(name, crate::errors::ObjectKind::Schema)?;
                    }
                    let (name, quoted, authorization) = match &schema_name {
                        SchemaName::Simple(name) => {
                            let schema_ident = object_name_last_identifier(name);
                            (
                                schema_ident.map_or_else(
                                    || last_str(name).to_string(),
                                    |ident| ident.value.clone(),
                                ),
                                schema_ident.is_some_and(|ident| ident.quote_style.is_some()),
                                None,
                            )
                        }
                        SchemaName::UnnamedAuthorization(auth) => {
                            // CREATE SCHEMA AUTHORIZATION admin creates schema
                            // named "admin"
                            (
                                auth.value.clone(),
                                auth.quote_style.is_some(),
                                Some(stored_role_name(auth)),
                            )
                        }
                        SchemaName::NamedAuthorization(name, auth) => {
                            let schema_ident = object_name_last_identifier(name);
                            (
                                schema_ident.map_or_else(
                                    || last_str(name).to_string(),
                                    |ident| ident.value.clone(),
                                ),
                                schema_ident.is_some_and(|ident| ident.quote_style.is_some()),
                                Some(stored_role_name(auth)),
                            )
                        }
                    };

                    if access_resolution == AccessResolution::ClosedWorld {
                        let authorization_ident = match &schema_name {
                            SchemaName::Simple(_) => None,
                            SchemaName::UnnamedAuthorization(auth)
                            | SchemaName::NamedAuthorization(_, auth) => Some(auth),
                        };
                        if let Some(auth) = authorization_ident {
                            validate_owner_role_ident(&builder, auth, || {
                                builder.dialect().stored_spelling(&name, quoted)
                            })?;
                        }
                    }

                    // `pg_dump -n public` writes this, so it changes nothing
                    // while `public` exists.
                    if identifiers_match(&name, quoted, "public", false)
                        && builder.has_public_schema()
                    {
                        continue;
                    }
                    let schema_exists = builder
                        .schemas()
                        .iter()
                        .any(|(s, _)| identifiers_match(s.name(), s.is_quoted(), &name, quoted));

                    if schema_exists {
                        if !if_not_exists {
                            return Err(crate::errors::Error::SchemaAlreadyExists {
                                schema_name: dialect.stored_spelling(&name, quoted),
                            });
                        }
                        // IF NOT EXISTS - skip adding duplicate
                    } else {
                        // The owner's defaults apply, the creating role's
                        // unless named.
                        let owner = authorization.as_deref().or(session_roles.creating_role());
                        let creator = Creator::new(owner, &default_privileges);
                        let granted = ObjectName::from(vec![stored_ident(&name, quoted)]);
                        let schema = match creator.owner() {
                            Some(auth) => Schema::with_authorization_and_quoted(name, auth, quoted),
                            None => Schema::with_quoted(name, quoted),
                        };
                        builder = builder.add_schema(Arc::new(schema), ());
                        builder = creator.grant(
                            builder,
                            DefaultPrivilegeKind::Schemas,
                            &GrantObjects::Schemas(vec![granted]),
                        );
                    }
                }
                Statement::Grant(mut grant) => {
                    expand_all_column_privileges(&mut grant.privileges);
                    // Every name the statement carries first, including the
                    // schemas of a blanket grant, since a grant recorded
                    // against a name nothing can read covers nothing and says
                    // so nowhere.
                    require_static_access_names(grant.objects.as_ref())?;
                    session_roles.bind_grantees(&mut grant.grantees);
                    if let Some(routines) = routine_privileges::Routines::take(&mut grant.objects) {
                        unresolved_function_grants.extend(routine_privileges::grant(
                            &mut builder,
                            routines,
                            &grant,
                            access_resolution,
                            &type_arrays,
                        )?);
                        continue;
                    }
                    if access_resolution == AccessResolution::ClosedWorld {
                        validate_access_targets_against_builder(
                            &builder,
                            &grant.grantees,
                            grant.objects.as_ref(),
                        )?;
                    }
                    validate_column_privilege_target(&grant.privileges, grant.objects.as_ref())?;

                    // One grant per object, as PostgreSQL writes one privilege
                    // list per object, each checked before any is stored. An
                    // object written twice gets its entry once.
                    let parts = {
                        // Ungated: a column list is checked whenever its table
                        // resolved, since a dump omits roles and never the
                        // table it grants on.
                        let path: Vec<(&str, bool)> = builder.search_path().collect();
                        let mut parts = Vec::new();
                        for objects in builder.per_object_targets(grant.objects.take()) {
                            let mut part = Grant { objects, ..grant.clone() };
                            crate::impls::validate_granted_columns(
                                &part.privileges,
                                part.objects.as_ref(),
                                |name| {
                                    builder.tables_named(name).map(|(table, _, _)| table.as_ref())
                                },
                                &path,
                                *builder.dialect(),
                                builder.identifier_case(),
                                |key| builder.relation_key_is_held(key, builder.identifier_case()),
                            )?;
                            builder.bind_access_targets(&mut part.objects);
                            if !parts.iter().any(|kept: &Grant| {
                                crate::impls::grant_objects_match(
                                    kept.objects.as_ref(),
                                    part.objects.as_ref(),
                                )
                            }) {
                                parts.push(part);
                            }
                        }
                        parts
                    };
                    let acting = grantors::acting_role(
                        grant.granted_by.as_ref(),
                        session_roles.creating_role(),
                        session_roles.session_role(),
                    );
                    for part in parts {
                        revocations::hand_back(&mut builder, &part);
                        // Both halves are weighed against the grants recorded
                        // before either, as PostgreSQL reads the old lists.
                        let (relation_part, column_part) =
                            crate::impls::split_by_column_scope(part);
                        let relation_part = relation_part
                            .map(|part| grantors::record(&builder, acting.as_deref(), part));
                        let column_part = column_part
                            .map(|part| grantors::record(&builder, acting.as_deref(), part));
                        if let Some(part) = relation_part {
                            builder = builder.add_table_grant(Arc::new(part), ());
                        }
                        if let Some(part) = column_part {
                            builder = builder.add_column_grant(Arc::new(part), ());
                        }
                    }
                }
                Statement::Revoke(mut revoke) => {
                    expand_all_column_privileges(&mut revoke.privileges);
                    require_static_access_names(revoke.objects.as_ref())?;
                    session_roles.bind_grantees(&mut revoke.grantees);
                    if let Some(routines) = routine_privileges::Routines::take(&mut revoke.objects)
                    {
                        routine_privileges::revoke(
                            &mut builder,
                            &routines,
                            &revoke,
                            access_resolution,
                            &type_arrays,
                        )?;
                        continue;
                    }
                    // A revoke naming no recorded grant takes nothing, as in
                    // the database, and is still kept as a revocation.
                    if access_resolution == AccessResolution::ClosedWorld {
                        validate_access_targets_against_builder(
                            &builder,
                            &revoke.grantees,
                            revoke.objects.as_ref(),
                        )?;
                    }
                    validate_column_privilege_target(&revoke.privileges, revoke.objects.as_ref())?;

                    builder.bind_access_targets(&mut revoke.objects);
                    // Each object loses the privilege on its own, whatever
                    // form granted it there.
                    let parts = {
                        let path: Vec<(&str, bool)> = builder.search_path().collect();
                        let mut parts = Vec::new();
                        for objects in builder.per_object_targets(revoke.objects.clone()) {
                            let part = sqlparser::ast::Revoke { objects, ..revoke.clone() };
                            crate::impls::validate_granted_columns(
                                &part.privileges,
                                part.objects.as_ref(),
                                |name| {
                                    builder.tables_named(name).map(|(table, _, _)| table.as_ref())
                                },
                                &path,
                                *builder.dialect(),
                                builder.identifier_case(),
                                |key| builder.relation_key_is_held(key, builder.identifier_case()),
                            )?;
                            let all_privileges = builder
                                .privilege_kind(part.objects.as_ref())
                                .map(crate::impls::PrivilegeKind::all_privileges);
                            parts.push((part, all_privileges));
                        }
                        parts
                    };
                    for (part, all_privileges) in parts {
                        let unsupported = apply_revoke_to_grant_store(
                            builder.table_grants_mut(),
                            &part,
                            all_privileges.as_deref(),
                        )
                        .or_else(|| {
                            apply_revoke_to_grant_store(
                                builder.column_grants_mut(),
                                &part,
                                all_privileges.as_deref(),
                            )
                        });
                        if let Some(reason) = unsupported {
                            return Err(crate::errors::Error::UnsupportedRevoke {
                                statement: revoke.to_string(),
                                reason: reason.to_string(),
                            });
                        }
                        revocations::record(&mut builder, &part);
                    }
                    table_owner::revoke(&mut builder, &revoke);
                    schema_usage::revoke(&mut builder, &revoke);
                }
                statement @ (Statement::Set(sqlparser::ast::Set::SingleAssignment { .. })
                | Statement::Reset(_)) => {
                    // `SET` replaces the path rather than extending it, so
                    // `public` stops being reachable unless it is listed.
                    let hex_strings_may_be_integers =
                        builder.dialect().hex_strings_may_be_integers();
                    match search_path_change(&statement, hex_strings_may_be_integers)? {
                        Some(SearchPathChange::Set(path)) => {
                            builder = builder.with_search_path(
                                path.into_iter()
                                    .map(|(schema, quoted)| (schema.into_owned(), quoted)),
                            );
                        }
                        Some(SearchPathChange::Reset) => {
                            let path = builder.default_search_path();
                            builder = builder.with_search_path(path);
                        }
                        None => {}
                    }
                }
                Statement::RenameTable(renames) => {
                    for rename in renames {
                        builder = Self::rename_table_checked(
                            builder,
                            &rename.old_name,
                            rename.new_name,
                            false,
                            &mut type_arrays,
                            &mut active_postgres_catalog,
                        )?;
                    }
                }
                Statement::AlterFunction(AlterFunction { signature, operation }) => {
                    let func_desc = match signature {
                        AlterFunctionSignature::Function(func_desc) => func_desc,
                        // `ALTER AGGREGATE` never names a function.
                        AlterFunctionSignature::Aggregate(aggregate) => {
                            let aggregate_name =
                                builder.dialect().stored_object_name_last(&aggregate.name);
                            return Err(match operation {
                                AlterFunctionOperation::OwnerTo(_) => {
                                    crate::errors::Error::AggregateOwnerUnsupported {
                                        aggregate_name,
                                    }
                                }
                                _ => {
                                    crate::errors::Error::AggregateAlterationUnsupported {
                                        aggregate_name,
                                    }
                                }
                            });
                        }
                    };
                    match operation {
                        AlterFunctionOperation::OwnerTo(new_owner) => {
                            let position =
                                Self::alter_function_target(&builder, &func_desc, &type_arrays)?;

                            // After the function, because the database reports
                            // an absent function first. The keyword owners name
                            // no role, so there is nothing to look for.
                            if access_resolution == AccessResolution::ClosedWorld
                                && let Owner::Ident(ident) = &new_owner
                            {
                                validate_owner_role_ident(&builder, ident, || {
                                    builder.dialect().stored_object_name_last(&func_desc.name)
                                })?;
                            }

                            let owner = match new_owner {
                                Owner::Ident(ident) => Some(stored_role_name(&ident)),
                                // These name whoever runs the statement, so the
                                // owner changed to one the input never spells
                                // and the model can no longer name it either.
                                Owner::CurrentRole | Owner::CurrentUser | Owner::SessionUser => {
                                    None
                                }
                            };
                            Arc::make_mut(builder.functions_mut().metadata_at_mut(position).1)
                                .set_owner(owner);
                        }
                        AlterFunctionOperation::Actions { mut actions, .. } => {
                            let tracked = actions.iter().any(|action| {
                                matches!(
                                    action,
                                    AlterFunctionAction::Behavior(_)
                                        | AlterFunctionAction::CalledOnNull(_)
                                        | AlterFunctionAction::Leakproof(_)
                                        | AlterFunctionAction::Security { .. }
                                        | AlterFunctionAction::Set(_)
                                        | AlterFunctionAction::Reset(_)
                                        | AlterFunctionAction::Rows(_)
                                )
                            });
                            if !tracked {
                                continue;
                            }

                            for action in &mut actions {
                                if let AlterFunctionAction::Set(parameter) = action {
                                    settle_search_path_parameter(parameter, &builder)?;
                                }
                            }

                            let position =
                                Self::alter_function_target(&builder, &func_desc, &type_arrays)?;
                            for action in &actions {
                                if let AlterFunctionAction::Rows(rows) = action {
                                    check_rows_estimate(&builder.functions()[position].0, rows)?;
                                }
                            }
                            let mut entry = builder.functions_mut().entry_mut(position);
                            let function_arc = &mut entry.0;
                            let stale = Arc::clone(function_arc);
                            let function = Arc::make_mut(function_arc);
                            for action in actions {
                                match action {
                                    AlterFunctionAction::Behavior(behavior) => {
                                        function.behavior = Some(behavior);
                                    }
                                    AlterFunctionAction::CalledOnNull(called_on_null) => {
                                        function.called_on_null = Some(called_on_null);
                                    }
                                    AlterFunctionAction::Leakproof(leakproof) => {
                                        function.leakproof = Some(leakproof);
                                    }
                                    AlterFunctionAction::Security { security, .. } => {
                                        function.security = Some(security);
                                    }
                                    AlterFunctionAction::Set(parameter) => {
                                        apply_configuration_parameter(
                                            &mut function.set_params,
                                            parameter,
                                        )?;
                                    }
                                    AlterFunctionAction::Reset(reset) => {
                                        match reset_parameter(&reset) {
                                            None => function.set_params.clear(),
                                            Some(name) => {
                                                role_settings::check_resettable_parameter(&name)?;
                                                function.set_params.retain(|stored| {
                                                    !parameter_names_match(&stored.name, &name)
                                                });
                                            }
                                        }
                                    }
                                    AlterFunctionAction::Rows(rows) => {
                                        function.rows = Some(rows);
                                    }
                                    _ => {}
                                }
                            }
                            let fresh = Arc::clone(function_arc);
                            drop(entry);
                            builder.repoint_function(&stale, &fresh);
                        }
                        AlterFunctionOperation::RenameTo { new_name } => {
                            let position =
                                Self::alter_function_target(&builder, &func_desc, &type_arrays)?;
                            let function = Arc::clone(&builder.functions()[position].0);
                            let mut renamed = function.name.clone();
                            renamed.0.pop();
                            renamed.0.push(ObjectNamePart::Identifier(new_name));
                            let moved_name = renamed.clone();
                            builder = Self::move_function(builder, Arc::clone(&function), renamed)?;
                            Arc::make_mut(&mut active_postgres_catalog).rename_function(
                                &type_arrays,
                                &function.name,
                                function.args.as_deref(),
                                &moved_name,
                                builder.identifier_case(),
                            );
                        }
                        AlterFunctionOperation::SetSchema { schema_name } => {
                            let position =
                                Self::alter_function_target(&builder, &func_desc, &type_arrays)?;
                            let function = Arc::clone(&builder.functions()[position].0);
                            let schema = last_str(&schema_name);
                            let quoted = object_name_last_identifier(&schema_name)
                                .is_some_and(|ident| ident.quote_style.is_some());
                            if !schema_is_declared(&builder, schema, quoted) {
                                return Err(crate::errors::Error::AlterFunctionSchemaNotFound {
                                    schema_name: builder
                                        .dialect()
                                        .stored_object_name_last(&schema_name),
                                    function_name: builder
                                        .dialect()
                                        .stored_object_name_last(&function.name),
                                });
                            }
                            // A function set into the schema it is in stays.
                            if schema_qualifiers_match(
                                builder.namespaces(),
                                qualifier_of(&function.name).named(),
                                Some((schema, quoted)),
                                builder.identifier_case(),
                            ) {
                                continue;
                            }
                            let mut moved = schema_name.clone();
                            moved.0.extend(function.name.0.last().cloned());
                            let moved_name = moved.clone();
                            builder = Self::move_function(builder, Arc::clone(&function), moved)?;
                            Arc::make_mut(&mut active_postgres_catalog).rename_function(
                                &type_arrays,
                                &function.name,
                                function.args.as_deref(),
                                &moved_name,
                                builder.identifier_case(),
                            );
                        }
                        AlterFunctionOperation::DependsOnExtension { no, extension_name } => {
                            let position =
                                Self::alter_function_target(&builder, &func_desc, &type_arrays)?;
                            extensions::set_function_dependency(
                                &mut builder,
                                position,
                                &extension_name,
                                !no,
                            )?;
                        }
                    }
                }
                Statement::AlterPolicy(AlterPolicy { name, mut table_name, operation }) => {
                    builder.bind_table_reference(&mut table_name);
                    let Some(index) = builder.policies().iter().position(|(policy, _)| {
                        idents_match(&policy.name, &name)
                            && target_tables_match(
                                &policy.table_name,
                                &table_name,
                                builder.identifier_case(),
                            )
                    }) else {
                        require_alter_schema(&builder, &table_name)?;
                        object_name_identifiers(&table_name)?;
                        match builder.relation_reached(&table_name) {
                            Some((ObjectKind::Table, _)) => {}
                            Some(_) => {
                                return Err(crate::errors::Error::AlterPolicyRelationNotTable {
                                    table_name: builder
                                        .dialect()
                                        .stored_object_name_last(&table_name),
                                });
                            }
                            None => {
                                return Err(crate::errors::Error::AlterPolicyTableNotFound {
                                    table_name: builder.dialect().stored_object_name(&table_name),
                                });
                            }
                        }
                        return Err(crate::errors::Error::AlterPolicyNotFound {
                            policy_name: builder.dialect().stored_name(&name),
                            table_name: builder.dialect().stored_object_name_last(&table_name),
                        });
                    };

                    match operation {
                        AlterPolicyOperation::Rename { new_name } => {
                            Arc::make_mut(&mut builder.policies_mut().entry_mut(index).0).name =
                                new_name;
                        }
                        AlterPolicyOperation::Apply { mut to, mut using, mut with_check } => {
                            if access_resolution == AccessResolution::ClosedWorld {
                                validate_policy_roles(
                                    &builder,
                                    &name,
                                    to.as_deref().unwrap_or_default(),
                                )?;
                            }
                            session_roles.bind_policy_roles(to.as_deref_mut().unwrap_or_default());
                            column_references::refuse_in_expressions(
                                &builder,
                                &table_name,
                                &[None],
                                using.iter().chain(&with_check),
                            )?;

                            let session = policy_literals::LiteralSession::of(&session_settings);
                            let bind = |clause: Option<&mut Expr>| {
                                clause
                                    .filter(|_| matches!(dialect, SqlparserDialect::PostgreSql))
                                    .map_or(ClauseLiterals::AsWritten, |clause| {
                                        policy_literals::bind(
                                            &builder,
                                            &table_name,
                                            clause,
                                            session,
                                        )
                                    })
                            };
                            let using_literals = bind(using.as_mut());
                            let check_literals = bind(with_check.as_mut());

                            // Calls resolve against the builder, before its
                            // store is borrowed mutably.
                            let calls = |expression: Option<&Expr>| {
                                expression.map(|expression| builder.calls_in(expression))
                            };
                            let using_calls = calls(using.as_ref());
                            let check_calls = calls(with_check.as_ref());

                            // PostgreSQL applies each clause on its own, so one
                            // the statement omits is left as it was rather than
                            // cleared.
                            let mut entry = builder.policies_mut().entry_mut(index);
                            let (policy, metadata) = &mut *entry;
                            let policy = Arc::make_mut(policy);
                            if to.is_some() {
                                policy.to = to;
                            }
                            if using.is_some() {
                                policy.using = using;
                            }
                            if with_check.is_some() {
                                policy.with_check = with_check;
                            }
                            if let Some(using_calls) = using_calls {
                                Arc::make_mut(metadata).set_using_calls(using_calls);
                                Arc::make_mut(metadata).set_using_literals(using_literals);
                            }
                            if let Some(check_calls) = check_calls {
                                Arc::make_mut(metadata).set_check_calls(check_calls);
                                Arc::make_mut(metadata).set_check_literals(check_literals);
                            }
                        }
                    }
                }
                Statement::AlterSchema(AlterSchema { name, if_exists, operations }) => {
                    // Check if schema exists
                    let resolved_schema = object_name_last_identifier(&name)
                        .and_then(|ident| builder.resolve_schema_ident(ident));

                    let Some(resolved_schema) = resolved_schema else {
                        if if_exists {
                            continue;
                        }
                        return Err(crate::errors::Error::AlterSchemaNotFound {
                            schema_name: builder.dialect().stored_object_name_last(&name),
                        });
                    };

                    let mut current_schema_name = resolved_schema.name().to_string();
                    let mut current_schema_quoted = resolved_schema.is_quoted();

                    for operation in &operations {
                        match operation {
                            AlterSchemaOperation::Rename { name: new_name } => {
                                let new_schema_ident = object_name_last_identifier(new_name);
                                let new_schema_name = new_schema_ident.map_or_else(
                                    || last_str(new_name).to_string(),
                                    |ident| ident.value.clone(),
                                );
                                let new_schema_quoted = new_schema_ident
                                    .is_some_and(|ident| ident.quote_style.is_some());
                                let schemas = builder.schemas_mut();
                                let Some(idx) = schemas.iter().position(|(schema, _)| {
                                    identifiers_match(
                                        schema.name(),
                                        schema.is_quoted(),
                                        &current_schema_name,
                                        current_schema_quoted,
                                    )
                                }) else {
                                    continue;
                                };

                                let duplicate_exists = schemas.iter().enumerate().any(
                                    |(existing_idx, (schema, _))| {
                                        existing_idx != idx
                                            && identifiers_match(
                                                schema.name(),
                                                schema.is_quoted(),
                                                &new_schema_name,
                                                new_schema_quoted,
                                            )
                                    },
                                );
                                if duplicate_exists {
                                    return Err(crate::errors::Error::SchemaAlreadyExists {
                                        schema_name: dialect
                                            .stored_spelling(&new_schema_name, new_schema_quoted),
                                    });
                                }

                                let schemas = builder.schemas_mut();
                                let (old_schema, metadata) = schemas.remove(idx);
                                let new_schema =
                                    old_schema.renamed(new_schema_name.clone(), new_schema_quoted);
                                schemas.push((Arc::new(new_schema), metadata));
                                builder = collations::follow_schema_rename(
                                    builder,
                                    (&current_schema_name, current_schema_quoted),
                                    (&new_schema_name, new_schema_quoted),
                                    &collation_metadata,
                                    &active_postgres_catalog,
                                )?;
                                rename_created_collation_schemas(
                                    &mut collation_metadata,
                                    &current_schema_name,
                                    current_schema_quoted,
                                    &new_schema_name,
                                    new_schema_quoted,
                                );
                                Arc::make_mut(&mut active_postgres_catalog).rename_schema(
                                    &current_schema_name,
                                    current_schema_quoted,
                                    &new_schema_name,
                                    new_schema_quoted,
                                );
                                extensions::follow_schema_rename(
                                    &mut builder,
                                    (&current_schema_name, current_schema_quoted),
                                    (&new_schema_name, new_schema_quoted),
                                );
                                schema_usage::rename_schema(
                                    &mut builder,
                                    (&current_schema_name, current_schema_quoted),
                                    (&new_schema_name, new_schema_quoted),
                                );
                                default_privileges.rename_schema(
                                    (&current_schema_name, current_schema_quoted),
                                    (&new_schema_name, new_schema_quoted),
                                    builder.identifier_case(),
                                );
                                builder = Self::move_schema_contents(
                                    builder,
                                    (&current_schema_name, current_schema_quoted),
                                    (&new_schema_name, new_schema_quoted),
                                    &mut type_arrays,
                                    &mut active_postgres_catalog,
                                )?;
                                builder = domains::follow_schema_rename(
                                    builder,
                                    (&current_schema_name, current_schema_quoted),
                                    (&new_schema_name, new_schema_quoted),
                                )?;
                                builder = user_defined_types::follow_schema_rename(
                                    builder,
                                    (&current_schema_name, current_schema_quoted),
                                    (&new_schema_name, new_schema_quoted),
                                )?;
                                Arc::make_mut(&mut type_arrays).rename_schema(
                                    (&current_schema_name, current_schema_quoted),
                                    (&new_schema_name, new_schema_quoted),
                                );
                                current_schema_name = new_schema_name;
                                current_schema_quoted = new_schema_quoted;
                            }
                            AlterSchemaOperation::OwnerTo { owner } => {
                                if access_resolution == AccessResolution::ClosedWorld {
                                    validate_owner_role(&builder, owner, || {
                                        builder.dialect().stored_spelling(
                                            &current_schema_name,
                                            current_schema_quoted,
                                        )
                                    })?;
                                }
                                // Update the authorization
                                let (owner_name, owner_ident) = match owner {
                                    sqlparser::ast::Owner::Ident(ident) => {
                                        (stored_role_name(ident), ident)
                                    }
                                    sqlparser::ast::Owner::CurrentRole
                                    | sqlparser::ast::Owner::CurrentUser
                                    | sqlparser::ast::Owner::SessionUser => continue,
                                };
                                let schemas = builder.schemas_mut();
                                let Some(idx) = schemas.iter().position(|(schema, _)| {
                                    identifiers_match(
                                        schema.name(),
                                        schema.is_quoted(),
                                        &current_schema_name,
                                        current_schema_quoted,
                                    )
                                }) else {
                                    continue;
                                };
                                let (old_schema, metadata) = schemas.remove(idx);
                                let previous_owner = old_schema.authorization().map(String::from);
                                schemas.push((Arc::new(old_schema.owned_by(owner_name)), metadata));
                                if let Some(previous_owner) = previous_owner {
                                    schema_usage::change_owner(
                                        &mut builder,
                                        (&current_schema_name, current_schema_quoted),
                                        &previous_owner,
                                        owner_ident,
                                    );
                                }
                            }
                            // Other operations don't affect our schema tracking
                            AlterSchemaOperation::SetDefaultCollate { .. }
                            | AlterSchemaOperation::AddReplica { .. }
                            | AlterSchemaOperation::DropReplica { .. }
                            | AlterSchemaOperation::SetOptionsParens { .. } => {}
                        }
                    }
                }
                Statement::AlterDefaultPrivileges(mut statement) => {
                    let (sqlparser::ast::AlterDefaultPrivilegesOperation::Grant {
                        privileges, ..
                    }
                    | sqlparser::ast::AlterDefaultPrivilegesOperation::Revoke {
                        privileges,
                        ..
                    }) = &mut statement.operation;
                    expand_all_column_privileges(privileges);
                    default_privileges.alter(
                        statement,
                        &session_roles,
                        &builder,
                        access_resolution,
                    )?;
                }
                Statement::Comment {
                    object_type,
                    object_name,
                    parent_name,
                    comment,
                    if_exists,
                } => {
                    builder = comment_on::comment_on(
                        builder,
                        object_type,
                        object_name,
                        parent_name,
                        comment,
                        if_exists,
                        &type_arrays,
                    )?;
                }
                Statement::Do(block) => {
                    return Err(crate::errors::Error::UnsupportedDoBlock {
                        statement: block.to_string(),
                    });
                }
                _ => {
                    // Statements this model tracks nothing for.
                }
            }
        }
        if let Some(search_path) = whole_search_path {
            builder = builder.with_search_path(search_path);
        }
        constraint_names::name_pending(&mut builder, naming_order)?;
        Ok(transactions::Catalog {
            builder,
            postgres: active_postgres_catalog,
            type_arrays,
            collations: collation_metadata,
            unresolved_function_grants,
            role_alterations,
            session_roles,
            session_settings,
            default_privileges,
        })
    }

    /// Same as [`Self::from_statements_with_dialect`] but under caller-chosen
    /// [`ParseOptions`].
    pub(crate) fn from_statements_with_options(
        dialect: &'static dyn ParserDialect<ParserDB>,
        statements: Vec<Statement>,
        catalog_name: String,
        options: ParseOptions,
    ) -> Result<Self, crate::errors::Error> {
        let ingestor = ParserDBIngestor::with_options(dialect, catalog_name, options);
        Ok(ingestor
            .apply_statements(statements.into_iter().map(|statement| (statement, None)))?
            .finish())
    }

    /// Parses SQL using the specified dialect.
    ///
    /// The dialect type parameter `D` must implement both `Dialect` and
    /// `Default`. This allows calling the method with turbofish syntax to
    /// specify the dialect.
    ///
    /// # Arguments
    ///
    /// * `sql` - The SQL string to parse.
    ///
    /// # Errors
    ///
    /// Returns an error if the SQL cannot be parsed or if there are
    /// validation errors.
    ///
    /// # Example
    ///
    /// ```rust
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    /// use sqlparser::dialect::{GenericDialect, PostgreSqlDialect};
    ///
    /// // Using GenericDialect
    /// let db = ParserDB::parse(&GenericDialect {}, "CREATE TABLE users (id INT PRIMARY KEY);")?;
    /// assert_eq!(
    ///     db.table_by_target(TargetName::new("users", false), IdentifierCase::AsWritten)?
    ///         .unwrap()
    ///         .table_name(),
    ///     "users"
    /// );
    ///
    /// // Using PostgreSqlDialect
    /// let db = ParserDB::parse(&PostgreSqlDialect {}, "CREATE ROLE admin SUPERUSER;")?;
    /// assert!(db.role("admin").unwrap().is_superuser());
    /// # Ok(())
    /// # }
    /// ```
    pub fn parse(
        dialect: &'static dyn ParserDialect<ParserDB>,
        sql: &str,
    ) -> Result<Self, crate::errors::Error> {
        Self::parse_with_options(dialect, sql, ParseOptions::default())
    }

    /// Same as [`Self::parse`] but under caller-chosen [`ParseOptions`].
    pub(crate) fn parse_with_options(
        dialect: &'static dyn ParserDialect<ParserDB>,
        sql: &str,
        options: ParseOptions,
    ) -> Result<Self, crate::errors::Error> {
        let source = ParsedSource::parse(sql, dialect)?;
        let ingestor =
            ParserDBIngestor::with_options(dialect, "unknown_catalog".to_string(), options);
        Ok(ingestor.apply_parsed(sql, source)?.finish())
    }

    /// Constructs a `ParserDB` from a git URL.
    ///
    /// # Example
    ///
    /// ```
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    /// use sqlparser::dialect::PostgreSqlDialect;
    ///
    /// # let origin = tempfile::tempdir()?;
    /// # let repository = git2::Repository::init(origin.path())?;
    /// # std::fs::write(origin.path().join("up.sql"), "CREATE TABLE samples (id INT);")?;
    /// # let mut index = repository.index()?;
    /// # index.add_path(std::path::Path::new("up.sql"))?;
    /// # let tree = repository.find_tree(index.write_tree()?)?;
    /// # let author = git2::Signature::now("author", "author@example.com")?;
    /// # repository.commit(Some("HEAD"), &author, &author, "Add samples", &tree, &[])?;
    /// # let url = origin.path().to_str().ok_or("a UTF-8 path")?;
    /// let db = ParserDB::from_git_url(&PostgreSqlDialect {}, url)?;
    /// assert_eq!(db.tables().map(TableLike::table_name).collect::<Vec<_>>(), ["samples"]);
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # Errors
    ///
    /// Returns an error if the repository cannot be cloned or if the SQL files
    /// cannot be parsed.
    #[cfg(feature = "git")]
    pub fn from_git_url(
        dialect: &'static dyn ParserDialect<ParserDB>,
        url: &str,
    ) -> Result<Self, crate::errors::Error> {
        let dir = tempfile::tempdir()?;
        Repository::clone(url, dir.path())?;
        Self::from_path(dialect, dir.path())
    }

    /// Constructs a `ParserDB` from a git URL using a specific dialect.
    ///
    /// # Errors
    ///
    /// Returns an error if the repository cannot be cloned or if the SQL files
    /// cannot be parsed.
    #[cfg(feature = "git")]
    pub fn from_git_url_with_dialect(
        dialect: &'static dyn ParserDialect<ParserDB>,
        url: &str,
    ) -> Result<Self, crate::errors::Error> {
        let dir = tempfile::tempdir()?;
        Repository::clone(url, dir.path())?;
        Self::from_path(dialect, dir.path())
    }

    /// Parses SQL from a file or directory path.
    ///
    /// If the path is a directory, all `.sql` files (except `down.sql`) will be
    /// parsed recursively.
    ///
    /// # Arguments
    ///
    /// * `path` - The path to a SQL file or directory containing SQL files.
    /// * `dialect` - The SQL dialect to use for parsing.
    ///
    /// # Errors
    ///
    /// Returns an error if the path doesn't exist, files can't be read, or
    /// parsing fails.
    ///
    /// # Example
    ///
    /// ```no_run
    /// use std::path::Path;
    ///
    /// use sql_traits::prelude::ParserDB;
    /// use sqlparser::dialect::PostgreSqlDialect;
    ///
    /// let db = ParserDB::from_path(&PostgreSqlDialect {}, Path::new("migrations/")).unwrap();
    /// ```
    #[cfg(feature = "std")]
    pub fn from_path(
        dialect: &'static dyn ParserDialect<ParserDB>,
        path: &Path,
    ) -> Result<Self, crate::errors::Error> {
        Self::from_paths(dialect, &[path])
    }

    /// Parses SQL from multiple file or directory paths.
    ///
    /// # Arguments
    ///
    /// * `paths` - A slice of paths to SQL files or directories.
    /// * `dialect` - The SQL dialect to use for parsing.
    ///
    /// # Errors
    ///
    /// Returns an error if any path doesn't exist, files can't be read, or
    /// parsing fails.
    #[cfg(feature = "std")]
    pub fn from_paths(
        dialect: &'static dyn ParserDialect<ParserDB>,
        paths: &[&Path],
    ) -> Result<Self, crate::errors::Error> {
        Self::from_paths_with_options(dialect, paths, ParseOptions::default())
    }

    /// Same as [`Self::from_paths`] but under caller-chosen [`ParseOptions`].
    #[cfg(feature = "std")]
    pub(crate) fn from_paths_with_options(
        dialect: &'static dyn ParserDialect<ParserDB>,
        paths: &[&Path],
        options: ParseOptions,
    ) -> Result<Self, crate::errors::Error> {
        let mut files = Vec::new();

        for path in paths {
            if !path.exists() {
                return Err(ParserError::TokenizerError(format!(
                    "Path does not exist: {}",
                    path.display()
                ))
                .into());
            }

            let mut sql_paths = search_sql_documents(path);
            sql_paths.sort_unstable();

            for sql_path in sql_paths {
                let sql_content = std::fs::read_to_string(&sql_path)
                    .map_err(|e| ParserError::TokenizerError(e.to_string()))
                    .map_err(|e| {
                        crate::errors::Error::SqlParserError {
                            error: e,
                            file: Some(sql_path.clone()),
                        }
                    })?;

                let source = ParsedSource::parse(&sql_content, dialect).map_err(|error| {
                    crate::errors::Error::SqlParserError { error, file: Some(sql_path.clone()) }
                })?;
                files.push((sql_content, source));
            }
        }

        let mut ingestor =
            ParserDBIngestor::with_options(dialect, "unknown_catalog".to_string(), options);
        for (sql, source) in files {
            ingestor = ingestor.apply_parsed(&sql, source)?;
        }
        Ok(ingestor.finish())
    }
}

/// The check `constraint` is, if it is one.
const fn check_constraint(constraint: &TableConstraint) -> Option<&CheckConstraint> {
    match constraint {
        TableConstraint::Check(check) => Some(check),
        _ => None,
    }
}

/// The unique key `constraint` is, if it is one.
const fn unique_constraint(constraint: &TableConstraint) -> Option<&UniqueConstraint> {
    match constraint {
        TableConstraint::Unique(unique) => Some(unique),
        _ => None,
    }
}

/// The exclusion `constraint` is, if it is one.
const fn exclude_constraint(constraint: &TableConstraint) -> Option<&ExcludeConstraint> {
    match constraint {
        TableConstraint::Exclude(exclusion) => Some(exclusion),
        _ => None,
    }
}

/// The foreign key `constraint` is, if it is one.
const fn foreign_key_constraint(constraint: &TableConstraint) -> Option<&ForeignKeyConstraint> {
    match constraint {
        TableConstraint::ForeignKey(foreign_key) => Some(foreign_key),
        _ => None,
    }
}

#[cfg(feature = "std")]
fn search_sql_documents(path: &Path) -> Vec<PathBuf> {
    let mut sql_files = Vec::new();
    if path.is_dir() {
        let Ok(entries) = std::fs::read_dir(path) else {
            return sql_files;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                sql_files.extend(search_sql_documents(&path));
            } else if let Some(extension) = path.extension()
                && extension == "sql"
                && path.file_name().is_some_and(|name| name != "down.sql")
            {
                sql_files.push(path);
            }
        }
    } else if let Some(extension) = path.extension()
        && extension == "sql"
    {
        sql_files.push(path.to_path_buf());
    }
    sql_files
}

#[cfg(test)]
mod tests {
    use sqlparser::dialect::GenericDialect;

    use super::*;
    use crate::{
        errors::{Error, LookupError},
        structs::{IdentifierCase, TargetName},
        traits::{DatabaseLike, TableLike},
    };

    /// A collation or type name built while the statement runs resolves to
    /// nothing, and is not walked along the search path as though it were
    /// unqualified.
    mod run_time_names {
        use sqlparser::ast::{Ident, ObjectName, ObjectNamePart, ObjectNamePartFunction};

        use super::*;

        fn run_time_qualified(name: &str) -> ObjectName {
            ObjectName(vec![
                ObjectNamePart::Function(ObjectNamePartFunction {
                    name: Ident::new("IDENTIFIER"),
                    args: Vec::new(),
                }),
                ObjectNamePart::Identifier(Ident::new(name)),
            ])
        }

        fn qualified(schema: &str, name: &str) -> ObjectName {
            ObjectName(vec![
                ObjectNamePart::Identifier(Ident::new(schema)),
                ObjectNamePart::Identifier(Ident::new(name)),
            ])
        }

        /// Every form a grant or a revoke can name objects in is guarded, so
        /// no form quietly records a grant against a name nothing can read.
        /// A form nobody parses today still reaches the recorder through
        /// another dialect.
        #[test]
        fn every_access_form_refuses_a_run_time_name() {
            let names = alloc::vec![run_time_qualified("c")];
            let name = run_time_qualified("c");
            let forms = alloc::vec![
                GrantObjects::AllSequencesInSchema { schemas: names.clone() },
                GrantObjects::AllTablesInSchema { schemas: names.clone() },
                GrantObjects::AllViewsInSchema { schemas: names.clone() },
                GrantObjects::AllMaterializedViewsInSchema { schemas: names.clone() },
                GrantObjects::AllExternalTablesInSchema { schemas: names.clone() },
                GrantObjects::AllFunctionsInSchema { schemas: names.clone() },
                GrantObjects::AllProceduresInSchema { schemas: names.clone() },
                GrantObjects::AllRoutinesInSchema { schemas: names.clone() },
                GrantObjects::FutureTablesInSchema { schemas: names.clone() },
                GrantObjects::FutureViewsInSchema { schemas: names.clone() },
                GrantObjects::FutureExternalTablesInSchema { schemas: names.clone() },
                GrantObjects::FutureMaterializedViewsInSchema { schemas: names.clone() },
                GrantObjects::FutureSequencesInSchema { schemas: names.clone() },
                GrantObjects::FutureSchemasInDatabase { databases: names.clone() },
                GrantObjects::Databases(names.clone()),
                GrantObjects::Schemas(names.clone()),
                GrantObjects::Sequences(names.clone()),
                GrantObjects::Tables(names.clone()),
                GrantObjects::Views(names.clone()),
                GrantObjects::Warehouses(names.clone()),
                GrantObjects::Integrations(names.clone()),
                GrantObjects::ResourceMonitors(names.clone()),
                GrantObjects::Users(names.clone()),
                GrantObjects::ComputePools(names.clone()),
                GrantObjects::Connections(names.clone()),
                GrantObjects::FailoverGroup(names.clone()),
                GrantObjects::ReplicationGroup(names.clone()),
                GrantObjects::ExternalVolumes(names.clone()),
                GrantObjects::Procedures(vec![FunctionDesc { name: name.clone(), args: None }]),
                GrantObjects::Functions(vec![FunctionDesc { name: name.clone(), args: None }]),
                GrantObjects::Routines(vec![FunctionDesc { name, args: None }]),
            ];

            for form in &forms {
                assert!(
                    require_static_access_names(Some(form)).is_err(),
                    "{form} recorded a name built at run time"
                );
            }

            // A statement naming no objects has nothing to refuse.
            assert!(require_static_access_names(None).is_ok());
            assert!(
                require_static_access_names(Some(&GrantObjects::Tables(alloc::vec![qualified(
                    "app", "docs"
                )])))
                .is_ok()
            );
        }

        /// A configuration parameter whose name is built at run time is not
        /// the same parameter as another such name, nor as a parameter called
        /// after the call that builds it.
        #[test]
        fn a_run_time_configuration_name_matches_nothing() {
            let run_time = ObjectName(vec![ObjectNamePart::Function(ObjectNamePartFunction {
                name: Ident::new("IDENTIFIER"),
                args: Vec::new(),
            })]);
            let producer_name =
                ObjectName(vec![ObjectNamePart::Identifier(Ident::new("IDENTIFIER"))]);
            let plain = ObjectName(vec![ObjectNamePart::Identifier(Ident::new("search_path"))]);

            assert!(parameter_names_match(&plain, &plain));
            assert!(!parameter_names_match(&run_time, &run_time));
            assert!(!parameter_names_match(&run_time, &producer_name));
            assert!(!parameter_names_match(&producer_name, &run_time));
        }

        #[test]
        fn a_run_time_qualifier_matches_no_collation_schema() {
            assert!(collation_schema_matches(&qualified("app", "c"), "app", false));
            assert!(!collation_schema_matches(&run_time_qualified("c"), "app", false));
            assert!(!collation_schema_matches(&run_time_qualified("c"), "public", false));
        }

        #[test]
        fn a_schema_rename_leaves_a_run_time_collation_name_alone() {
            let mut collations = vec![
                CreatedCollationMetadata {
                    name: qualified("app", "c"),
                    postgres_deterministic: None,
                },
                CreatedCollationMetadata {
                    name: run_time_qualified("c"),
                    postgres_deterministic: None,
                },
                CreatedCollationMetadata {
                    name: ObjectName(vec![ObjectNamePart::Identifier(Ident::new("bare"))]),
                    postgres_deterministic: None,
                },
            ];

            rename_created_collation_schemas(&mut collations, "app", false, "renamed", false);
            assert_eq!(collations[0].name.to_string(), "renamed.c");
            // Which schema this one will carry is unknown, so no rename of a
            // schema may claim it, and none may be inserted into it either.
            assert_eq!(collations[1].name.to_string(), "IDENTIFIER().c");

            rename_created_collation_schemas(&mut collations, "public", false, "moved", false);
            assert_eq!(collations[1].name.to_string(), "IDENTIFIER().c");
            assert_eq!(collations[2].name.to_string(), "moved.bare");
        }

        #[test]
        fn a_run_time_qualifier_resolves_to_no_collation() {
            let catalog = PostgresCatalog::default();
            let path = [("public".to_string(), false)];

            assert!(
                collation_resolution_for_name(
                    &qualified("pg_catalog", "\"en-US-x-icu\""),
                    &[],
                    &catalog,
                    &path,
                )
                .is_none(),
                "the quoted spelling is part of the stored name, so this one misses"
            );
            assert!(
                collation_resolution_for_name(&run_time_qualified("c"), &[], &catalog, &path)
                    .is_none()
            );
        }

        #[test]
        fn a_run_time_qualifier_resolves_to_no_catalog_type() {
            let catalog = PostgresCatalog::default();
            let path = [("public".to_string(), false)];

            assert!(
                catalog_type_for_name(&qualified("pg_catalog", "text"), &catalog, &path).is_some()
            );
            assert!(catalog_type_for_name(&qualified("app", "text"), &catalog, &path).is_none());
            assert!(catalog_type_for_name(&run_time_qualified("text"), &catalog, &path).is_none());
        }
    }

    mod ingestion_resumption {
        use sqlparser::{dialect::PostgreSqlDialect, parser::Parser};

        use super::*;
        use crate::traits::{ColumnCollation, ColumnLike};

        /// A builder-constructed PostgreSQL database resumes under the
        /// profile's PostgreSQL defaults, so an ICU collation the server
        /// ships resolves after resumption.
        #[test]
        fn builder_constructed_postgres_database_resumes_with_default_catalog() {
            let database: ParserDB =
                ParserDB::new("test".to_owned(), ParserDBDialect::new(&PostgreSqlDialect {}))
                    .into();

            let statements = Parser::parse_sql(
                &PostgreSqlDialect {},
                "CREATE TABLE t (name TEXT COLLATE \"en-US-x-icu\");",
            )
            .expect("SQL parses");
            let input = statements
                .into_iter()
                .try_fold(database.into_ingestor(), ParserDBIngestor::apply_statement)
                .expect("PostgreSQL default catalog resolves an ICU collation after resumption");

            let database = input.finish();
            let table = database
                .table_by_target(TargetName::new("t", false), IdentifierCase::AsWritten)
                .expect("unambiguous lookup")
                .expect("table exists");
            let column = table
                .column("name", &database, IdentifierCase::AsWritten)
                .expect("column lookup runs")
                .expect("column exists");
            let ColumnCollation::Named(collation) =
                column.collation(&database).expect("collation metadata resolves")
            else {
                panic!("expected a named collation")
            };
            assert_eq!(collation.name().name(), "en-US-x-icu");
        }

        /// The debug view names the catalog's size rather than dumping its
        /// hundreds of collations, and a non-PostgreSQL dialect starts from
        /// an empty one.
        #[test]
        fn database_debug_summarizes_ingestion_state() {
            let database: ParserDB =
                ParserDB::new("test".to_owned(), ParserDBDialect::new(&PostgreSqlDialect {}))
                    .into();
            let debug = alloc::format!("{database:?}");
            assert!(debug.contains("access_resolution"));
            assert!(
                !debug.contains("en-US-x-icu"),
                "debug output must summarize the catalog, not dump it"
            );

            let database: ParserDB =
                ParserDB::new("test".to_owned(), ParserDBDialect::default()).into();
            let debug = alloc::format!("{database:?}");
            assert!(debug.contains("catalog_collations: 0"));
        }
    }

    mod identifier_aware_lookup {
        use sqlparser::{
            ast::{Ident, ObjectName, ObjectNamePart},
            dialect::PostgreSqlDialect,
        };

        use super::*;

        fn ident(value: &str, quoted: bool) -> Ident {
            if quoted { Ident::with_quote('"', value) } else { Ident::new(value) }
        }

        fn object_name(parts: &[(&str, bool)]) -> ObjectName {
            ObjectName(
                parts
                    .iter()
                    .map(|(value, quoted)| ObjectNamePart::Identifier(ident(value, *quoted)))
                    .collect(),
            )
        }

        fn parse_postgres(sql: &str) -> ParserDB {
            ParserDB::parse(&PostgreSqlDialect {}, sql).expect("Failed to parse PostgreSQL SQL")
        }

        #[test]
        fn quoted_table_lookup_requires_exact_case() {
            let db = parse_postgres("CREATE TABLE \"Camel\" (id INT);");

            assert!(
                db.resolve_table_object_name(&object_name(&[("Camel", true)]))
                    .expect("Lookup should succeed")
                    .is_some()
            );
            assert!(
                db.resolve_table_object_name(&object_name(&[("camel", true)]))
                    .expect("Lookup should succeed")
                    .is_none()
            );
            assert!(
                db.resolve_table_object_name(&object_name(&[("camel", false)]))
                    .expect("Lookup should succeed")
                    .is_none()
            );
        }

        #[test]
        fn unquoted_table_lookup_resolves_via_folding() {
            let db = parse_postgres("CREATE TABLE Foo (id INT);");

            assert!(
                db.resolve_table_object_name(&object_name(&[("foo", false)]))
                    .expect("Lookup should succeed")
                    .is_some()
            );
            assert!(
                db.resolve_table_object_name(&object_name(&[("FOO", false)]))
                    .expect("Lookup should succeed")
                    .is_some()
            );
            assert!(
                db.resolve_table_object_name(&object_name(&[("foo", true)]))
                    .expect("Lookup should succeed")
                    .is_some()
            );
            assert!(
                db.resolve_table_object_name(&object_name(&[("Foo", true)]))
                    .expect("Lookup should succeed")
                    .is_none()
            );
        }

        #[test]
        fn schema_ident_resolution_handles_quoted_and_unquoted() {
            let db = parse_postgres(
                r#"
                CREATE SCHEMA Foo;
                CREATE SCHEMA "Bar";
                "#,
            );

            assert!(db.resolve_schema_ident(&ident("foo", false)).is_some());
            assert!(db.resolve_schema_ident(&ident("FOO", false)).is_some());
            assert!(db.resolve_schema_ident(&ident("foo", true)).is_some());
            assert!(db.resolve_schema_ident(&ident("Foo", true)).is_none());

            assert!(db.resolve_schema_ident(&ident("Bar", true)).is_some());
            assert!(db.resolve_schema_ident(&ident("bar", false)).is_none());
        }

        #[test]
        fn alter_table_rls_lookup_uses_resolver_rules() {
            let db = parse_postgres(
                r"
                CREATE TABLE Foo (id INT);
                ALTER TABLE FOO ENABLE ROW LEVEL SECURITY;
                ",
            );
            let foo = db
                .table_by_target(TargetName::new("foo", false), IdentifierCase::AsWritten)
                .expect("unambiguous lookup")
                .expect("Expected `foo` table to exist after ALTER TABLE");
            assert!(
                foo.has_row_level_security(&db).expect("rls check"),
                "Unquoted ALTER TABLE lookup should resolve via identifier folding"
            );

            let result = ParserDB::parse(
                &PostgreSqlDialect {},
                r#"
                CREATE TABLE Foo (id INT);
                ALTER TABLE "Foo" ENABLE ROW LEVEL SECURITY;
                "#,
            );
            assert!(
                matches!(
                    result,
                    Err(Error::AlterTableNotFound { table_name }) if table_name == "Foo"
                ),
                "Quoted ALTER TABLE name should not match unquoted table with different case"
            );
        }

        #[test]
        fn grant_table_lookup_uses_resolver_rules() {
            let sql = r"
                CREATE TABLE Foo (id INT);
                CREATE ROLE app_role;
                GRANT SELECT ON FOO TO app_role;
            ";
            let result = ParserDB::parse(&PostgreSqlDialect {}, sql);
            assert!(result.is_ok());

            let sql = r#"
                CREATE TABLE Foo (id INT);
                CREATE ROLE app_role;
                GRANT SELECT ON "Foo" TO app_role;
            "#;
            let result = ParserDB::parse(&PostgreSqlDialect {}, sql);
            assert!(matches!(
                result,
                Err(Error::TableNotFoundForGrant { table_name }) if table_name == "Foo"
            ));
        }

        #[test]
        fn create_index_attaches_to_correct_schema_table() {
            let db = parse_postgres(
                r"
                CREATE SCHEMA s1;
                CREATE SCHEMA s2;
                CREATE TABLE s1.t (id INT);
                CREATE TABLE s2.t (id INT);
                CREATE INDEX idx_s2_t_id ON s2.t (id);
                ",
            );

            let s1_t = db
                .resolve_table_object_name(&object_name(&[("s1", false), ("t", false)]))
                .expect("Lookup should succeed")
                .expect("Expected table s1.t to exist");
            let s2_t = db
                .resolve_table_object_name(&object_name(&[("s2", false), ("t", false)]))
                .expect("Lookup should succeed")
                .expect("Expected table s2.t to exist");

            assert_eq!(s1_t.indices(&db).expect("indices").count(), 0);
            assert_eq!(s2_t.indices(&db).expect("indices").count(), 1);
        }

        #[test]
        fn create_index_attachment_respects_quoted_schema_and_table_identity() {
            let db = parse_postgres(
                r#"
                CREATE SCHEMA s;
                CREATE SCHEMA "S";
                CREATE TABLE s.t (id INT);
                CREATE TABLE "S"."T" (id INT);
                CREATE INDEX idx_quoted_t ON "S"."T" (id);
                "#,
            );

            let unquoted = db
                .resolve_table_object_name(&object_name(&[("s", false), ("t", false)]))
                .expect("Lookup should succeed")
                .expect("Expected table s.t to exist");
            let quoted = db
                .resolve_table_object_name(&object_name(&[("S", true), ("T", true)]))
                .expect("Lookup should succeed")
                .expect("Expected table \"S\".\"T\" to exist");

            assert_eq!(unquoted.indices(&db).expect("indices").count(), 0);
            assert_eq!(quoted.indices(&db).expect("indices").count(), 1);
        }

        #[test]
        fn rename_table_lookup_uses_resolver_rules() {
            let sql = r"
                CREATE TABLE Foo (id INT);
                ALTER TABLE FOO RENAME TO bar;
            ";
            let db = parse_postgres(sql);
            assert!(
                db.table_by_target(TargetName::new("foo", false), IdentifierCase::AsWritten)
                    .expect("unambiguous lookup")
                    .is_none()
            );
            assert!(
                db.table_by_target(TargetName::new("bar", false), IdentifierCase::AsWritten)
                    .expect("unambiguous lookup")
                    .is_some()
            );

            let sql = r#"
                CREATE TABLE Foo (id INT);
                ALTER TABLE "Foo" RENAME TO bar;
            "#;
            let result = ParserDB::parse(&PostgreSqlDialect {}, sql);
            assert!(matches!(
                result,
                Err(Error::RenameTableNotFound { table_name }) if table_name == "Foo"
            ));
        }

        #[test]
        fn rename_table_statement_lookup_uses_resolver_rules() {
            let sql = r"
                CREATE TABLE Foo (id INT);
                RENAME TABLE FOO TO bar;
            ";
            let db = ParserDB::parse(&GenericDialect {}, sql)
                .expect("Expected unquoted RENAME TABLE lookup to resolve");
            assert!(
                db.table_by_target(TargetName::new("foo", false), IdentifierCase::AsWritten)
                    .expect("unambiguous lookup")
                    .is_none()
            );
            assert!(
                db.table_by_target(TargetName::new("bar", false), IdentifierCase::AsWritten)
                    .expect("unambiguous lookup")
                    .is_some()
            );

            let sql = r#"
                CREATE TABLE Foo (id INT);
                RENAME TABLE "Foo" TO bar;
            "#;
            let result = ParserDB::parse(&GenericDialect {}, sql);
            assert!(matches!(
                result,
                Err(Error::RenameTableNotFound { table_name }) if table_name == "Foo"
            ));
        }

        #[test]
        fn alter_schema_rename_rejects_semantic_duplicate() {
            let sql = r"
                CREATE SCHEMA foo;
                CREATE SCHEMA bar;
                ALTER SCHEMA bar RENAME TO FOO;
            ";

            let result = ParserDB::parse(&PostgreSqlDialect {}, sql);
            assert!(matches!(
                result,
                Err(Error::SchemaAlreadyExists { schema_name })
                    if schema_name.eq_ignore_ascii_case("foo")
            ));
        }

        #[test]
        fn alter_schema_rename_rejects_quoted_unquoted_equivalent_duplicate() {
            let sql = r#"
                CREATE SCHEMA foo;
                CREATE SCHEMA bar;
                ALTER SCHEMA bar RENAME TO "foo";
            "#;

            let result = ParserDB::parse(&PostgreSqlDialect {}, sql);
            assert!(matches!(
                result,
                Err(Error::SchemaAlreadyExists { schema_name }) if schema_name == "foo"
            ));
        }

        #[test]
        fn implicit_public_helper_handles_mixed_public_cases() {
            let db = parse_postgres(
                r#"
                CREATE TABLE public.foo (id INT);
                CREATE SCHEMA "Public";
                CREATE TABLE "Public".bar (id INT);
                "#,
            );

            let strict = db
                .resolve_table_object_name(&object_name(&[("foo", false)]))
                .expect("Lookup should succeed")
                .expect("a bare name reaches the table stored in public");
            assert_eq!(strict.table_schema(), Some("public"));

            let resolved = db
                .resolve_table_object_name_on_search_path(&object_name(&[("foo", false)]))
                .expect("Lookup should succeed");
            let resolved = resolved.expect("Expected implicit public fallback to resolve");
            assert_eq!(
                resolved.table_schema(),
                Some("public"),
                "Unqualified lookup should fallback to schema public"
            );

            assert!(
                db.resolve_table_object_name_on_search_path(&object_name(&[("bar", false)]))
                    .expect("Lookup should succeed")
                    .is_none()
            );

            assert!(
                db.resolve_table_object_name(&object_name(&[("Public", true), ("bar", false)]))
                    .expect("Lookup should succeed")
                    .is_some()
            );
        }

        #[test]
        fn invalid_object_name_is_reported() {
            let db = parse_postgres("CREATE TABLE t (id INT);");
            let invalid = object_name(&[("a", false), ("b", false), ("c", false)]);

            let result = db.resolve_table_object_name(&invalid);
            assert!(matches!(
                result,
                Err(LookupError::InvalidObjectName { object_name, .. }) if object_name == "a.b.c"
            ));
        }

        #[test]
        fn ambiguous_unqualified_and_public_tables_fail_at_build_time() {
            let sql = r"
                CREATE TABLE t (id INT);
                CREATE TABLE public.t (id INT);
            ";

            let result = ParserDB::parse(&PostgreSqlDialect {}, sql);
            assert!(matches!(
                result,
                Err(Error::IdentifierLookupError(LookupError::TableLookupConflict {
                    table,
                    conflicting_table,
                    ..
                })) if table == "t" && conflicting_table == "t"
            ));
        }
    }

    mod unnamed_object {
        use sqlparser::{
            ast::{ObjectName, SchemaName, Statement},
            dialect::{GenericDialect, PostgreSqlDialect},
            parser::Parser,
        };

        use super::*;
        use crate::errors::Error;

        fn empty_name() -> ObjectName {
            ObjectName(vec![])
        }

        fn parse_generic(sql: &str) -> Statement {
            Parser::parse_sql(&GenericDialect {}, sql).expect("parse")[0].clone()
        }

        fn parse_postgres(sql: &str) -> Statement {
            Parser::parse_sql(&PostgreSqlDialect {}, sql).expect("parse")[0].clone()
        }

        fn apply(stmt: Statement) -> Result<ParserDB, Error> {
            ParserDB::from_statements(vec![stmt], "cat".into())
        }

        #[test]
        fn create_table_with_empty_name_returns_unnamed_object() {
            let Statement::CreateTable(mut ct) = parse_generic("CREATE TABLE t (id INT);") else {
                panic!("expected CreateTable")
            };
            ct.name = empty_name();
            assert!(matches!(apply(Statement::CreateTable(ct)), Err(Error::UnnamedObject { .. })));
        }

        #[test]
        fn create_function_with_empty_name_returns_unnamed_object() {
            let Statement::CreateFunction(mut cf) =
                parse_postgres("CREATE FUNCTION f() RETURNS void LANGUAGE sql AS $$ SELECT 1 $$;")
            else {
                panic!("expected CreateFunction")
            };
            cf.name = empty_name();
            assert!(matches!(
                apply(Statement::CreateFunction(cf)),
                Err(Error::UnnamedObject { .. })
            ));
        }

        #[test]
        fn create_trigger_with_empty_name_returns_unnamed_object() {
            let Statement::CreateTrigger(mut ct) =
                parse_postgres("CREATE TRIGGER tr BEFORE INSERT ON t EXECUTE FUNCTION f();")
            else {
                panic!("expected CreateTrigger")
            };
            ct.name = empty_name();
            assert!(matches!(
                apply(Statement::CreateTrigger(ct)),
                Err(Error::UnnamedObject { .. })
            ));
        }

        /// The statement names a table the input never creates, so only the
        /// edit below can make the refusal an unnamed-object one.
        fn create_rule(edit: impl FnOnce(&mut sqlparser::ast::CreateRule)) -> Statement {
            let mut rule = Parser::new(&PostgreSqlDialect {})
                .try_with_sql("r AS ON DELETE TO t DO NOTHING")
                .and_then(|mut parser| parser.parse_create_rule(false))
                .expect("parse");
            edit(&mut rule);
            Statement::CreateRule(rule)
        }

        #[test]
        fn create_rule_with_empty_name_returns_unnamed_object() {
            let statement = create_rule(|rule| rule.name = sqlparser::ast::Ident::new(""));
            assert!(matches!(
                apply(statement),
                Err(Error::UnnamedObject { object_kind: ObjectKind::Rule })
            ));
        }

        #[test]
        fn create_rule_with_empty_relation_name_returns_unnamed_object() {
            let statement = create_rule(|rule| rule.table_name = empty_name());
            assert!(matches!(apply(statement), Err(Error::UnnamedObject { .. })));
        }

        #[test]
        fn create_policy_with_empty_table_name_returns_unnamed_object() {
            let Statement::CreatePolicy(mut cp) = parse_postgres("CREATE POLICY pol ON t;") else {
                panic!("expected CreatePolicy")
            };
            cp.table_name = empty_name();
            assert!(matches!(apply(Statement::CreatePolicy(cp)), Err(Error::UnnamedObject { .. })));
        }

        #[test]
        fn create_role_with_empty_name_returns_unnamed_object() {
            let Statement::CreateRole(mut cr) = parse_postgres("CREATE ROLE r;") else {
                panic!("expected CreateRole")
            };
            cr.names = vec![empty_name()];
            assert!(matches!(apply(Statement::CreateRole(cr)), Err(Error::UnnamedObject { .. })));
        }

        #[test]
        fn create_schema_with_empty_name_returns_unnamed_object() {
            let mut stmt = parse_postgres("CREATE SCHEMA s;");
            let Statement::CreateSchema { ref mut schema_name, .. } = stmt else {
                panic!("expected CreateSchema")
            };
            *schema_name = SchemaName::Simple(empty_name());
            assert!(matches!(apply(stmt), Err(Error::UnnamedObject { .. })));
        }

        #[test]
        fn create_index_with_empty_name_returns_unnamed_object() {
            let Statement::CreateIndex(mut ci) = parse_generic("CREATE INDEX idx ON t (id);")
            else {
                panic!("expected CreateIndex")
            };
            ci.name = Some(empty_name());
            assert!(matches!(apply(Statement::CreateIndex(ci)), Err(Error::UnnamedObject { .. })));
        }

        #[test]
        fn create_extension_with_empty_name_returns_unnamed_object() {
            let mut ce = extensions::plpgsql();
            ce.name = Ident::new("");
            assert!(matches!(
                apply(Statement::CreateExtension(ce)),
                Err(Error::UnnamedObject { object_kind: ObjectKind::Extension })
            ));
        }

        #[test]
        fn create_sequence_with_empty_name_returns_unnamed_object() {
            let stmt = Statement::CreateSequence {
                temporary: false,
                if_not_exists: false,
                name: empty_name(),
                sequence_options: Vec::new(),
            };
            assert!(matches!(apply(stmt), Err(Error::UnnamedObject { .. })));
        }

        #[test]
        fn drop_sequence_with_empty_name_returns_unnamed_object() {
            let mut stmt = parse_postgres("DROP SEQUENCE s;");
            let Statement::Drop { ref mut names, .. } = stmt else { panic!("expected Drop") };
            *names = vec![empty_name()];
            assert!(matches!(apply(stmt), Err(Error::UnnamedObject { .. })));
        }
    }

    mod parser_variant_compatibility {
        use sqlparser::dialect::{MsSqlDialect, PostgreSqlDialect};

        use super::*;

        #[test]
        fn waitfor_statement_is_ignored_without_breaking_parse() {
            let sql = "
                WAITFOR DELAY '00:00:00';
                CREATE TABLE t (id INT);
            ";
            let db = ParserDB::parse(&MsSqlDialect {}, sql).expect("WAITFOR should be ignored");
            assert!(
                db.table_by_target(TargetName::new("t", false), IdentifierCase::AsWritten)
                    .expect("unambiguous lookup")
                    .is_some()
            );
        }

        #[test]
        fn comment_on_role_statement_is_ignored_without_breaking_parse() {
            let sql = "
                CREATE ROLE app_role;
                COMMENT ON ROLE app_role IS 'Application role';
            ";
            let db =
                ParserDB::parse(&PostgreSqlDialect {}, sql).expect("COMMENT ON ROLE should parse");
            assert!(db.role("app_role").is_some());
        }
    }

    mod drop_function_errors {
        use super::*;

        #[test]
        fn test_drop_function_not_found_error_type() {
            let sql = "DROP FUNCTION nonexistent_func;";
            let result = ParserDB::parse(&GenericDialect {}, sql);

            assert!(matches!(
                result,
                Err(Error::DropFunctionNotFound { function_name, .. }) if function_name == "nonexistent_func"
            ));
        }

        #[test]
        fn test_drop_function_referenced_error_type() {
            let sql = r"
                CREATE FUNCTION is_valid(x INT) RETURNS BOOLEAN AS 'SELECT x > 0;';
                CREATE TABLE t (id INT CHECK (is_valid(id)));
                DROP FUNCTION is_valid;
            ";
            let result = ParserDB::parse(&GenericDialect {}, sql);

            assert!(matches!(
                result,
                Err(Error::FunctionReferenced { function_name, .. }) if function_name == "is_valid"
            ));
        }

        #[test]
        fn test_drop_function_if_exists_not_found_succeeds() {
            let sql = "DROP FUNCTION IF EXISTS nonexistent_func;";
            let result = ParserDB::parse(&GenericDialect {}, sql);

            assert!(result.is_ok());
        }

        #[test]
        fn test_drop_function_if_exists_referenced_still_fails() {
            let sql = r"
                CREATE FUNCTION is_valid(x INT) RETURNS BOOLEAN AS 'SELECT x > 0;';
                CREATE TABLE t (id INT CHECK (is_valid(id)));
                DROP FUNCTION IF EXISTS is_valid;
            ";
            let result = ParserDB::parse(&GenericDialect {}, sql);

            // IF EXISTS doesn't bypass the reference check
            assert!(matches!(
                result,
                Err(Error::FunctionReferenced { function_name, .. }) if function_name == "is_valid"
            ));
        }

        #[test]
        fn test_drop_quoted_function_succeeds() {
            let sql = r#"
                CREATE FUNCTION "FooBar"() RETURNS INT AS 'SELECT 1;';
                DROP FUNCTION "FooBar";
            "#;
            let db = ParserDB::parse(&GenericDialect {}, sql)
                .expect("Quoted DROP FUNCTION should match quoted CREATE FUNCTION");

            assert!(
                db.function_by_target(TargetName::new("FooBar", true), IdentifierCase::AsWritten)
                    .expect("unambiguous lookup")
                    .is_none()
            );
        }

        #[test]
        fn test_drop_unquoted_does_not_match_quoted_function() {
            let sql = r#"
                CREATE FUNCTION "FooBar"() RETURNS INT AS 'SELECT 1;';
                DROP FUNCTION foobar;
            "#;
            let result = ParserDB::parse(&GenericDialect {}, sql);

            assert!(matches!(
                result,
                Err(Error::DropFunctionNotFound { function_name, .. }) if function_name == "foobar"
            ));
        }
    }

    mod drop_table_errors {
        use sqlparser::dialect::PostgreSqlDialect;

        use super::*;
        use crate::traits::ForeignKeyLike;

        #[test]
        fn test_drop_table_not_found_error_type() {
            let sql = "DROP TABLE nonexistent_table;";
            let result = ParserDB::parse(&GenericDialect {}, sql);

            assert!(matches!(
                result,
                Err(Error::DropTableNotFound { table_name }) if table_name == "nonexistent_table"
            ));
        }

        #[test]
        fn test_drop_table_referenced_error_type() {
            let sql = r"
                CREATE TABLE parent (id INT PRIMARY KEY);
                CREATE TABLE child (id INT, parent_id INT REFERENCES parent(id));
                DROP TABLE parent;
            ";
            let result = ParserDB::parse(&GenericDialect {}, sql);

            assert!(matches!(
                result,
                Err(Error::TableReferenced { table_name, .. }) if table_name == "parent"
            ));
        }

        #[test]
        fn test_drop_table_if_exists_not_found_succeeds() {
            let sql = "DROP TABLE IF EXISTS nonexistent_table;";
            let result = ParserDB::parse(&GenericDialect {}, sql);

            assert!(result.is_ok());
        }

        #[test]
        fn test_drop_table_if_exists_referenced_still_fails() {
            let sql = r"
                CREATE TABLE parent (id INT PRIMARY KEY);
                CREATE TABLE child (id INT, parent_id INT REFERENCES parent(id));
                DROP TABLE IF EXISTS parent;
            ";
            let result = ParserDB::parse(&GenericDialect {}, sql);

            // IF EXISTS doesn't bypass the reference check
            assert!(matches!(
                result,
                Err(Error::TableReferenced { table_name, .. }) if table_name == "parent"
            ));
        }

        #[test]
        fn test_drop_table_cascade_bypasses_reference_check() {
            let sql = r"
                CREATE TABLE parent (id INT PRIMARY KEY);
                CREATE TABLE child (id INT, parent_id INT REFERENCES parent(id));
                DROP TABLE parent CASCADE;
            ";
            let result = ParserDB::parse(&GenericDialect {}, sql);

            assert!(result.is_ok());
            let db = result.unwrap();
            assert!(
                db.table_by_target(TargetName::new("parent", false), IdentifierCase::AsWritten)
                    .expect("unambiguous lookup")
                    .is_none()
            );
            assert!(
                db.table_by_target(TargetName::new("child", false), IdentifierCase::AsWritten)
                    .expect("unambiguous lookup")
                    .is_some()
            );
        }

        /// `CASCADE` takes the referencing foreign keys along, in both
        /// spellings, and leaves the referencing table and its columns.
        #[test]
        fn test_drop_table_cascade_drops_referencing_foreign_keys() {
            let sql = r"
                CREATE TABLE b (id INT PRIMARY KEY);
                CREATE TABLE a (
                    id INT PRIMARY KEY,
                    b_id INT REFERENCES b(id),
                    other_b_id INT,
                    a_id INT REFERENCES a(id),
                    FOREIGN KEY (other_b_id) REFERENCES b(id)
                );
                DROP TABLE b CASCADE;
            ";
            let db = ParserDB::parse(&GenericDialect {}, sql).expect("cascade drop parses");
            let a = db
                .table_by_target(TargetName::new("a", false), IdentifierCase::AsWritten)
                .expect("unambiguous lookup")
                .expect("a survives the drop");

            assert_eq!(a.columns(&db).expect("column lookup").count(), 4);
            let referenced: Vec<&str> = a
                .foreign_keys(&db)
                .expect("fk lookup")
                .map(|fk| fk.referenced_table(&db).expect("ref table lookup").table_name())
                .collect();
            assert_eq!(referenced, ["a"]);
        }

        /// Only the keys into the dropped table go, so a key into a table
        /// that itself lost one survives.
        #[test]
        fn test_drop_table_cascade_keeps_keys_to_surviving_tables() {
            let sql = r"
                CREATE TABLE b (id INT PRIMARY KEY);
                CREATE TABLE a (id INT PRIMARY KEY, b_id INT REFERENCES b(id));
                CREATE TABLE c (id INT PRIMARY KEY, a_id INT REFERENCES a(id));
                DROP TABLE b CASCADE;
            ";
            let db = ParserDB::parse(&GenericDialect {}, sql).expect("cascade drop parses");
            let table = |name: &str| {
                db.table_by_target(TargetName::new(name, false), IdentifierCase::AsWritten)
                    .expect("unambiguous lookup")
                    .expect("table survives the drop")
            };

            assert_eq!(table("a").foreign_keys(&db).expect("fk lookup").count(), 0);
            let c_keys: Vec<&str> = table("c")
                .foreign_keys(&db)
                .expect("fk lookup")
                .map(|fk| fk.referenced_table(&db).expect("ref table lookup").table_name())
                .collect();
            assert_eq!(c_keys, ["a"]);
        }

        /// An inheriting child leaves with its parent under `CASCADE`, and the
        /// keys into the child go with it.
        #[test]
        fn test_drop_table_cascade_drops_keys_into_removed_children() {
            let sql = r"
                CREATE TABLE p (id INT);
                CREATE TABLE k (k_id INT PRIMARY KEY) INHERITS (p);
                CREATE TABLE r (id INT PRIMARY KEY, k_id INT REFERENCES k(k_id));
                DROP TABLE p CASCADE;
            ";
            let db = ParserDB::parse(&PostgreSqlDialect {}, sql).expect("cascade drop parses");
            let r = db
                .table_by_target(TargetName::new("r", false), IdentifierCase::AsWritten)
                .expect("unambiguous lookup")
                .expect("r survives the drop");

            assert_eq!(r.columns(&db).expect("column lookup").count(), 2);
            assert_eq!(r.foreign_keys(&db).expect("fk lookup").count(), 0);
        }

        #[test]
        fn test_drop_multiple_tables() {
            let sql = r"
                CREATE TABLE t1 (id INT PRIMARY KEY);
                CREATE TABLE t2 (id INT PRIMARY KEY);
                CREATE TABLE t3 (id INT PRIMARY KEY);
                DROP TABLE t1, t2;
            ";
            let result = ParserDB::parse(&GenericDialect {}, sql);

            assert!(result.is_ok());
            let db = result.unwrap();
            assert!(
                db.table_by_target(TargetName::new("t1", false), IdentifierCase::AsWritten)
                    .expect("unambiguous lookup")
                    .is_none()
            );
            assert!(
                db.table_by_target(TargetName::new("t2", false), IdentifierCase::AsWritten)
                    .expect("unambiguous lookup")
                    .is_none()
            );
            assert!(
                db.table_by_target(TargetName::new("t3", false), IdentifierCase::AsWritten)
                    .expect("unambiguous lookup")
                    .is_some()
            );
        }

        #[test]
        fn test_drop_multiple_tables_one_referenced_fails() {
            let sql = r"
                CREATE TABLE parent (id INT PRIMARY KEY);
                CREATE TABLE child (id INT, parent_id INT REFERENCES parent(id));
                CREATE TABLE other (id INT PRIMARY KEY);
                DROP TABLE parent, other;
            ";
            let result = ParserDB::parse(&GenericDialect {}, sql);

            // Should fail because parent is referenced
            assert!(matches!(
                result,
                Err(Error::TableReferenced { table_name, .. }) if table_name == "parent"
            ));
        }

        #[test]
        fn test_drop_table_with_same_name_in_other_schema_only_removes_target() {
            let sql = r"
                CREATE SCHEMA s1;
                CREATE SCHEMA s2;
                CREATE TABLE s1.t (id INT PRIMARY KEY);
                CREATE TABLE s2.t (id INT PRIMARY KEY);
                CREATE INDEX idx_s2_t_id ON s2.t (id);
                DROP TABLE s1.t;
            ";
            let db = ParserDB::parse(&GenericDialect {}, sql).expect("Failed to parse SQL");

            assert!(
                db.table_by_target(
                    TargetName::new("t", false).with_schema("s1", false),
                    IdentifierCase::AsWritten
                )
                .expect("unambiguous lookup")
                .is_none()
            );
            let s2_t = db
                .table_by_target(
                    TargetName::new("t", false).with_schema("s2", false),
                    IdentifierCase::AsWritten,
                )
                .expect("unambiguous lookup")
                .expect("s2.t should still exist");
            assert_eq!(
                s2_t.indices(&db).expect("indices").count(),
                1,
                "Dropping s1.t must not remove indices attached to s2.t",
            );
        }

        #[test]
        fn test_drop_table_reference_check_is_schema_aware() {
            let sql = r"
                CREATE SCHEMA s1;
                CREATE SCHEMA s2;
                CREATE TABLE s1.parent (id INT PRIMARY KEY);
                CREATE TABLE s1.child (id INT, parent_id INT REFERENCES s1.parent(id));
                CREATE TABLE s2.parent (id INT PRIMARY KEY);
                DROP TABLE s2.parent;
            ";
            let db = ParserDB::parse(&GenericDialect {}, sql).expect(
                "References to s1.parent must not block dropping same-name table s2.parent",
            );

            assert!(
                db.table_by_target(
                    TargetName::new("parent", false).with_schema("s2", false),
                    IdentifierCase::AsWritten
                )
                .expect("unambiguous lookup")
                .is_none()
            );
            assert!(
                db.table_by_target(
                    TargetName::new("parent", false).with_schema("s1", false),
                    IdentifierCase::AsWritten
                )
                .expect("unambiguous lookup")
                .is_some()
            );
            assert!(
                db.table_by_target(
                    TargetName::new("child", false).with_schema("s1", false),
                    IdentifierCase::AsWritten
                )
                .expect("unambiguous lookup")
                .is_some()
            );
        }
    }

    mod is_function_used_tests {
        use super::*;

        #[test]
        fn test_is_function_used_returns_false_when_no_references() {
            // Parse SQL with a function but no references
            let sql = r"
                CREATE FUNCTION my_func() RETURNS INT AS 'SELECT 1;';
                CREATE TABLE t (id INT);
            ";
            let db = ParserDB::parse(&GenericDialect {}, sql).expect("Failed to parse");

            // The function exists but isn't used by any schema object
            assert!(
                db.function_by_target(TargetName::new("my_func", false), IdentifierCase::AsWritten)
                    .expect("unambiguous lookup")
                    .is_some()
            );
        }

        #[test]
        fn test_function_used_by_check_constraint() {
            let sql = r"
                CREATE FUNCTION is_positive(x INT) RETURNS BOOLEAN AS 'SELECT x > 0;';
                CREATE TABLE t (id INT CHECK (is_positive(id)));
            ";
            let db = ParserDB::parse(&GenericDialect {}, sql).expect("Failed to parse");

            // Function should exist and be used
            assert!(
                db.function_by_target(
                    TargetName::new("is_positive", false),
                    IdentifierCase::AsWritten
                )
                .expect("unambiguous lookup")
                .is_some()
            );

            // Verify dropping it would fail
            let drop_sql = format!("{sql}\nDROP FUNCTION is_positive;");
            let result = ParserDB::parse(&GenericDialect {}, &drop_sql);
            assert!(matches!(result, Err(Error::FunctionReferenced { .. })));
        }

        #[test]
        fn test_function_used_by_policy_using_clause() {
            let sql = r"
                CREATE FUNCTION check_access() RETURNS BOOLEAN AS 'SELECT true;';
                CREATE TABLE t (id INT);
                CREATE POLICY my_policy ON t USING (check_access());
            ";
            let db = ParserDB::parse(&GenericDialect {}, sql).expect("Failed to parse");

            // Function should exist
            assert!(
                db.function_by_target(
                    TargetName::new("check_access", false),
                    IdentifierCase::AsWritten
                )
                .expect("unambiguous lookup")
                .is_some()
            );

            // Verify dropping it would fail
            let drop_sql = format!("{sql}\nDROP FUNCTION check_access;");
            let result = ParserDB::parse(&GenericDialect {}, &drop_sql);
            assert!(matches!(result, Err(Error::FunctionReferenced { .. })));
        }

        #[test]
        fn test_function_used_by_policy_with_check_clause() {
            let sql = r"
                CREATE FUNCTION validate() RETURNS BOOLEAN AS 'SELECT true;';
                CREATE TABLE t (id INT);
                CREATE POLICY my_policy ON t WITH CHECK (validate());
            ";
            let db = ParserDB::parse(&GenericDialect {}, sql).expect("Failed to parse");

            // Function should exist
            assert!(
                db.function_by_target(
                    TargetName::new("validate", false),
                    IdentifierCase::AsWritten
                )
                .expect("unambiguous lookup")
                .is_some()
            );

            // Verify dropping it would fail
            let drop_sql = format!("{sql}\nDROP FUNCTION validate;");
            let result = ParserDB::parse(&GenericDialect {}, &drop_sql);
            assert!(matches!(result, Err(Error::FunctionReferenced { .. })));
        }

        #[test]
        fn test_function_used_by_trigger() {
            let sql = r"
                CREATE TABLE t (id INT);
                CREATE FUNCTION trigger_fn() RETURNS TRIGGER AS $$ BEGIN RETURN NEW; END; $$ LANGUAGE plpgsql;
                CREATE TRIGGER my_trigger BEFORE INSERT ON t FOR EACH ROW EXECUTE FUNCTION trigger_fn();
            ";
            let db = ParserDB::parse(&GenericDialect {}, sql).expect("Failed to parse");

            // Function should exist
            assert!(
                db.function_by_target(
                    TargetName::new("trigger_fn", false),
                    IdentifierCase::AsWritten
                )
                .expect("unambiguous lookup")
                .is_some()
            );

            // Verify dropping it would fail
            let drop_sql = format!("{sql}\nDROP FUNCTION trigger_fn;");
            let result = ParserDB::parse(&GenericDialect {}, &drop_sql);
            assert!(matches!(result, Err(Error::FunctionReferenced { .. })));
        }

        /// A qualified call reaches the function in the schema it names, which
        /// for one declared bare is `public`.
        #[test]
        fn test_function_used_by_schema_qualified_call() {
            let sql = r"
                CREATE FUNCTION check_access() RETURNS BOOLEAN AS 'SELECT true;';
                CREATE TABLE t (id INT CHECK (public.check_access()));
            ";
            let db = ParserDB::parse(&GenericDialect {}, sql).expect("Failed to parse");

            assert!(
                db.function_by_target(
                    TargetName::new("check_access", false),
                    IdentifierCase::AsWritten
                )
                .expect("unambiguous lookup")
                .is_some()
            );

            let drop_sql = format!("{sql}\nDROP FUNCTION check_access;");
            let result = ParserDB::parse(&GenericDialect {}, &drop_sql);
            assert!(matches!(result, Err(Error::FunctionReferenced { .. })));
        }

        #[test]
        fn test_quoted_function_used_by_check_constraint() {
            let sql = r#"
                CREATE FUNCTION "FooBar"(x INT) RETURNS BOOLEAN AS 'SELECT x > 0;';
                CREATE TABLE t (id INT CHECK ("FooBar"(id)));
                DROP FUNCTION "FooBar";
            "#;
            let result = ParserDB::parse(&GenericDialect {}, sql);

            assert!(matches!(
                result,
                Err(Error::FunctionReferenced { function_name, .. }) if function_name == "FooBar"
            ));
        }

        #[test]
        fn test_quoted_function_used_by_policy() {
            let sql = r#"
                CREATE FUNCTION "FooBar"() RETURNS BOOLEAN AS 'SELECT true;';
                CREATE TABLE t (id INT);
                CREATE POLICY p ON t USING ("FooBar"());
                DROP FUNCTION "FooBar";
            "#;
            let result = ParserDB::parse(&GenericDialect {}, sql);

            assert!(matches!(
                result,
                Err(Error::FunctionReferenced { function_name, .. }) if function_name == "FooBar"
            ));
        }

        #[test]
        fn test_quoted_function_used_by_trigger() {
            let sql = r#"
                CREATE TABLE t (id INT);
                CREATE FUNCTION "FooBar"() RETURNS TRIGGER AS $$ BEGIN RETURN NEW; END; $$ LANGUAGE plpgsql;
                CREATE TRIGGER my_trigger BEFORE INSERT ON t FOR EACH ROW EXECUTE FUNCTION "FooBar"();
                DROP FUNCTION "FooBar";
            "#;
            let result = ParserDB::parse(&GenericDialect {}, sql);

            assert!(matches!(
                result,
                Err(Error::FunctionReferenced { function_name, .. }) if function_name == "FooBar"
            ));
        }
    }

    mod function_lookup_identifier_semantics {
        use super::*;
        use crate::traits::DatabaseLike;

        #[test]
        fn quoted_function_lookup_requires_exact_quoted_name() {
            let sql = r#"
                CREATE FUNCTION "FooBar"() RETURNS INT AS 'SELECT 1;';
            "#;
            let db = ParserDB::parse(&GenericDialect {}, sql).expect("Failed to parse");

            assert!(
                db.function_by_target(TargetName::new("FooBar", true), IdentifierCase::AsWritten)
                    .expect("unambiguous lookup")
                    .is_some()
            );
            assert!(
                db.function_by_target(TargetName::new("foobar", false), IdentifierCase::AsWritten)
                    .expect("unambiguous lookup")
                    .is_none()
            );
            assert!(
                db.function_by_target(TargetName::new("foobar", true), IdentifierCase::AsWritten)
                    .expect("unambiguous lookup")
                    .is_none()
            );
        }

        #[test]
        fn unquoted_function_lookup_uses_identifier_folding() {
            let sql = r"
                CREATE FUNCTION foobar() RETURNS INT AS 'SELECT 1;';
            ";
            let db = ParserDB::parse(&GenericDialect {}, sql).expect("Failed to parse");

            assert!(
                db.function_by_target(TargetName::new("foobar", false), IdentifierCase::AsWritten)
                    .expect("unambiguous lookup")
                    .is_some()
            );
            assert!(
                db.function_by_target(TargetName::new("FOOBAR", false), IdentifierCase::AsWritten)
                    .expect("unambiguous lookup")
                    .is_some()
            );
            assert!(
                db.function_by_target(TargetName::new("FOOBAR", true), IdentifierCase::AsWritten)
                    .expect("unambiguous lookup")
                    .is_none()
            );
        }

        #[test]
        fn database_like_function_lookup_is_identifier_aware() {
            let sql = r#"
                CREATE FUNCTION "FooBar"() RETURNS INT AS 'SELECT 1;';
            "#;
            let db = ParserDB::parse(&GenericDialect {}, sql).expect("Failed to parse");

            let case = IdentifierCase::AsWritten;
            assert!(
                db.function_by_target(TargetName::new("FooBar", true), case)
                    .expect("unambiguous lookup")
                    .is_some()
            );
            assert!(
                db.function_by_target(TargetName::new("foobar", false), case)
                    .expect("unambiguous lookup")
                    .is_none()
            );
            assert!(
                db.function_by_target(TargetName::new("foobar", true), case)
                    .expect("unambiguous lookup")
                    .is_none()
            );
        }
    }

    mod referenced_table_drop_tests {
        use super::*;

        #[test]
        fn test_table_not_referenced() {
            let sql = r"
                CREATE TABLE standalone (id INT PRIMARY KEY);
            ";
            let db = ParserDB::parse(&GenericDialect {}, sql).expect("Failed to parse");

            // Table exists
            assert!(
                db.table_by_target(TargetName::new("standalone", false), IdentifierCase::AsWritten)
                    .expect("unambiguous lookup")
                    .is_some()
            );

            // Can be dropped
            let drop_sql = format!("{sql}\nDROP TABLE standalone;");
            let result = ParserDB::parse(&GenericDialect {}, &drop_sql);
            assert!(result.is_ok());
        }

        #[test]
        fn test_table_referenced_by_single_fk() {
            let sql = r"
                CREATE TABLE parent (id INT PRIMARY KEY);
                CREATE TABLE child (id INT, parent_id INT REFERENCES parent(id));
            ";
            let db = ParserDB::parse(&GenericDialect {}, sql).expect("Failed to parse");

            // Both tables exist
            assert!(
                db.table_by_target(TargetName::new("parent", false), IdentifierCase::AsWritten)
                    .expect("unambiguous lookup")
                    .is_some()
            );
            assert!(
                db.table_by_target(TargetName::new("child", false), IdentifierCase::AsWritten)
                    .expect("unambiguous lookup")
                    .is_some()
            );

            // Parent cannot be dropped (referenced)
            let drop_parent = format!("{sql}\nDROP TABLE parent;");
            assert!(matches!(
                ParserDB::parse(&GenericDialect {}, &drop_parent),
                Err(Error::TableReferenced { table_name, .. }) if table_name == "parent"
            ));

            // Child can be dropped (not referenced)
            let drop_child = format!("{sql}\nDROP TABLE child;");
            assert!(ParserDB::parse(&GenericDialect {}, &drop_child).is_ok());
        }

        #[test]
        fn test_table_referenced_by_multiple_fks() {
            let sql = r"
                CREATE TABLE parent (id INT PRIMARY KEY);
                CREATE TABLE child1 (id INT, parent_id INT REFERENCES parent(id));
                CREATE TABLE child2 (id INT, parent_id INT REFERENCES parent(id));
            ";
            let db = ParserDB::parse(&GenericDialect {}, sql).expect("Failed to parse");

            assert!(
                db.table_by_target(TargetName::new("parent", false), IdentifierCase::AsWritten)
                    .expect("unambiguous lookup")
                    .is_some()
            );

            // Parent cannot be dropped
            let drop_sql = format!("{sql}\nDROP TABLE parent;");
            assert!(matches!(
                ParserDB::parse(&GenericDialect {}, &drop_sql),
                Err(Error::TableReferenced { .. })
            ));
        }

        #[test]
        fn test_self_referential_table_not_blocked() {
            let sql = r"
                CREATE TABLE tree (id INT PRIMARY KEY, parent_id INT REFERENCES tree(id));
            ";
            let db = ParserDB::parse(&GenericDialect {}, sql).expect("Failed to parse");

            assert!(
                db.table_by_target(TargetName::new("tree", false), IdentifierCase::AsWritten)
                    .expect("unambiguous lookup")
                    .is_some()
            );

            // Self-referential table CAN be dropped
            let drop_sql = format!("{sql}\nDROP TABLE tree;");
            assert!(ParserDB::parse(&GenericDialect {}, &drop_sql).is_ok());
        }

        #[test]
        fn test_chain_of_references() {
            let sql = r"
                CREATE TABLE grandparent (id INT PRIMARY KEY);
                CREATE TABLE parent (id INT PRIMARY KEY, gp_id INT REFERENCES grandparent(id));
                CREATE TABLE child (id INT, parent_id INT REFERENCES parent(id));
            ";

            // Cannot drop grandparent (referenced by parent)
            let drop_gp = format!("{sql}\nDROP TABLE grandparent;");
            assert!(matches!(
                ParserDB::parse(&GenericDialect {}, &drop_gp),
                Err(Error::TableReferenced { table_name, .. }) if table_name == "grandparent"
            ));

            // Cannot drop parent (referenced by child)
            let drop_parent = format!("{sql}\nDROP TABLE parent;");
            assert!(matches!(
                ParserDB::parse(&GenericDialect {}, &drop_parent),
                Err(Error::TableReferenced { table_name, .. }) if table_name == "parent"
            ));

            // Can drop child (not referenced)
            let drop_child = format!("{sql}\nDROP TABLE child;");
            assert!(ParserDB::parse(&GenericDialect {}, &drop_child).is_ok());
        }
    }

    mod remove_table_tests {
        use super::*;
        use crate::traits::{DatabaseLike, TableLike};

        #[test]
        fn test_remove_table_removes_columns() {
            let sql = r"
                CREATE TABLE t1 (id INT PRIMARY KEY, name TEXT, age INT);
                CREATE TABLE t2 (id INT PRIMARY KEY);
                DROP TABLE t1;
            ";
            let db = ParserDB::parse(&GenericDialect {}, sql).expect("Failed to parse");

            // t1 should be gone
            assert!(
                db.table_by_target(TargetName::new("t1", false), IdentifierCase::AsWritten)
                    .expect("unambiguous lookup")
                    .is_none()
            );

            // t2 should still have its column
            let t2 = db
                .table_by_target(TargetName::new("t2", false), IdentifierCase::AsWritten)
                .expect("unambiguous lookup")
                .expect("t2 should exist");
            assert_eq!(t2.columns(&db).expect("columns").count(), 1);
        }

        #[test]
        fn test_remove_table_removes_indices() {
            let sql = r"
                CREATE TABLE t1 (id INT PRIMARY KEY, name TEXT);
                CREATE INDEX idx_name ON t1(name);
                CREATE TABLE t2 (id INT PRIMARY KEY, value TEXT);
                CREATE INDEX idx_value ON t2(value);
                DROP TABLE t1;
            ";
            let db = ParserDB::parse(&GenericDialect {}, sql).expect("Failed to parse");

            // t1's index should be gone, t2's should remain
            let t2 = db
                .table_by_target(TargetName::new("t2", false), IdentifierCase::AsWritten)
                .expect("unambiguous lookup")
                .expect("t2 should exist");
            assert_eq!(t2.indices(&db).expect("indices").count(), 1);

            // Total indices across all tables should be 1 (only t2's index)
            let total_indices: usize =
                db.tables().map(|t| t.indices(&db).expect("indices").count()).sum();
            assert_eq!(total_indices, 1);
        }

        #[test]
        fn test_remove_table_removes_foreign_keys() {
            let sql = r"
                CREATE TABLE parent (id INT PRIMARY KEY);
                CREATE TABLE child (id INT, parent_id INT REFERENCES parent(id));
                DROP TABLE child;
            ";
            let db = ParserDB::parse(&GenericDialect {}, sql).expect("Failed to parse");

            // Parent should exist with no foreign keys (parent doesn't have any
            // FKs pointing out)
            let parent = db
                .table_by_target(TargetName::new("parent", false), IdentifierCase::AsWritten)
                .expect("unambiguous lookup")
                .expect("parent should exist");
            assert_eq!(parent.foreign_keys(&db).expect("foreign keys").count(), 0);

            // No foreign keys in the database (child's FK was removed with
            // child)
            let total_fks: usize =
                db.tables().map(|t| t.foreign_keys(&db).expect("foreign keys").count()).sum();
            assert_eq!(total_fks, 0);
        }

        #[test]
        fn test_remove_table_removes_check_constraints() {
            let sql = r"
                CREATE TABLE t1 (id INT CHECK (id > 0));
                CREATE TABLE t2 (value INT CHECK (value < 100));
                DROP TABLE t1;
            ";
            let db = ParserDB::parse(&GenericDialect {}, sql).expect("Failed to parse");

            // Only t2's check constraint should remain
            let t2 = db
                .table_by_target(TargetName::new("t2", false), IdentifierCase::AsWritten)
                .expect("unambiguous lookup")
                .expect("t2 should exist");
            assert_eq!(t2.check_constraints(&db).expect("check constraints").count(), 1);
        }

        #[test]
        fn test_remove_table_removes_triggers() {
            let sql = r"
                CREATE TABLE t1 (id INT);
                CREATE TABLE t2 (id INT);
                CREATE FUNCTION fn1() RETURNS TRIGGER AS $$ BEGIN RETURN NEW; END; $$ LANGUAGE plpgsql;
                CREATE FUNCTION fn2() RETURNS TRIGGER AS $$ BEGIN RETURN NEW; END; $$ LANGUAGE plpgsql;
                CREATE TRIGGER trg1 BEFORE INSERT ON t1 FOR EACH ROW EXECUTE FUNCTION fn1();
                CREATE TRIGGER trg2 BEFORE INSERT ON t2 FOR EACH ROW EXECUTE FUNCTION fn2();
                DROP TABLE t1;
            ";
            let db = ParserDB::parse(&GenericDialect {}, sql).expect("Failed to parse");

            // Only t2's trigger should remain
            let t2 = db
                .table_by_target(TargetName::new("t2", false), IdentifierCase::AsWritten)
                .expect("unambiguous lookup")
                .expect("t2 should exist");
            assert_eq!(t2.triggers(&db).expect("triggers").count(), 1);
        }

        #[test]
        fn test_remove_table_removes_policies() {
            let sql = r"
                CREATE TABLE t1 (id INT);
                CREATE TABLE t2 (id INT);
                CREATE POLICY p1 ON t1 USING (true);
                CREATE POLICY p2 ON t2 USING (true);
                DROP TABLE t1;
            ";
            let db = ParserDB::parse(&GenericDialect {}, sql).expect("Failed to parse");

            // Only t2's policy should remain
            let t2 = db
                .table_by_target(TargetName::new("t2", false), IdentifierCase::AsWritten)
                .expect("unambiguous lookup")
                .expect("t2 should exist");
            assert_eq!(t2.policies(&db).expect("policies").count(), 1);
        }
    }

    mod drop_index_tests {
        use super::*;

        #[test]
        fn test_drop_index_basic() {
            let sql = r"
                CREATE TABLE t (id INT PRIMARY KEY, name TEXT);
                CREATE INDEX idx_name ON t(name);
                DROP INDEX idx_name;
            ";
            let db = ParserDB::parse(&GenericDialect {}, sql).expect("Failed to parse SQL");

            // Index should be removed
            let table = db
                .table_by_target(TargetName::new("t", false), IdentifierCase::AsWritten)
                .expect("unambiguous lookup")
                .expect("Table should exist");
            assert_eq!(table.indices(&db).expect("indices").count(), 0);
        }

        #[test]
        fn test_drop_index_if_exists_when_exists() {
            let sql = r"
                CREATE TABLE t (id INT PRIMARY KEY, name TEXT);
                CREATE INDEX idx_name ON t(name);
                DROP INDEX IF EXISTS idx_name;
            ";
            let db = ParserDB::parse(&GenericDialect {}, sql).expect("Failed to parse SQL");

            // Index should be removed
            let table = db
                .table_by_target(TargetName::new("t", false), IdentifierCase::AsWritten)
                .expect("unambiguous lookup")
                .expect("Table should exist");
            assert_eq!(table.indices(&db).expect("indices").count(), 0);
        }

        #[test]
        fn test_drop_index_if_exists_when_not_exists() {
            let sql = r"
                CREATE TABLE t (id INT PRIMARY KEY);
                DROP INDEX IF EXISTS nonexistent_idx;
            ";
            let db = ParserDB::parse(&GenericDialect {}, sql).expect("Failed to parse SQL");

            // Should succeed without error
            assert!(
                db.table_by_target(TargetName::new("t", false), IdentifierCase::AsWritten)
                    .expect("unambiguous lookup")
                    .is_some()
            );
        }

        #[test]
        fn test_drop_index_not_found_error_type() {
            let sql = "DROP INDEX nonexistent_idx;";
            let result = ParserDB::parse(&GenericDialect {}, sql);

            assert!(matches!(
                result,
                Err(Error::DropIndexNotFound { index_name }) if index_name == "nonexistent_idx"
            ));
        }

        #[test]
        fn test_drop_multiple_indices() {
            let sql = r"
                CREATE TABLE t (id INT PRIMARY KEY, name TEXT, age INT);
                CREATE INDEX idx_name ON t(name);
                CREATE INDEX idx_age ON t(age);
                DROP INDEX idx_name;
            ";
            let db = ParserDB::parse(&GenericDialect {}, sql).expect("Failed to parse SQL");

            // Only idx_age should remain
            let table = db
                .table_by_target(TargetName::new("t", false), IdentifierCase::AsWritten)
                .expect("unambiguous lookup")
                .expect("Table should exist");
            assert_eq!(table.indices(&db).expect("indices").count(), 1);
        }

        #[test]
        fn test_drop_index_then_recreate() {
            let sql = r"
                CREATE TABLE t (id INT PRIMARY KEY, name TEXT);
                CREATE INDEX idx_name ON t(name);
                DROP INDEX idx_name;
                CREATE INDEX idx_name ON t(name);
            ";
            let db = ParserDB::parse(&GenericDialect {}, sql).expect("Failed to parse SQL");

            // Index should exist again
            let table = db
                .table_by_target(TargetName::new("t", false), IdentifierCase::AsWritten)
                .expect("unambiguous lookup")
                .expect("Table should exist");
            assert_eq!(table.indices(&db).expect("indices").count(), 1);
        }

        #[test]
        fn test_drop_index_keeps_other_table_indices() {
            let sql = r"
                CREATE TABLE t1 (id INT PRIMARY KEY, name TEXT);
                CREATE TABLE t2 (id INT PRIMARY KEY, value TEXT);
                CREATE INDEX idx_t1_name ON t1(name);
                CREATE INDEX idx_t2_value ON t2(value);
                DROP INDEX idx_t1_name;
            ";
            let db = ParserDB::parse(&GenericDialect {}, sql).expect("Failed to parse SQL");

            // t1 should have no indices
            let t1 = db
                .table_by_target(TargetName::new("t1", false), IdentifierCase::AsWritten)
                .expect("unambiguous lookup")
                .expect("t1 should exist");
            assert_eq!(t1.indices(&db).expect("indices").count(), 0);

            // t2 should still have its index
            let t2 = db
                .table_by_target(TargetName::new("t2", false), IdentifierCase::AsWritten)
                .expect("unambiguous lookup")
                .expect("t2 should exist");
            assert_eq!(t2.indices(&db).expect("indices").count(), 1);
        }

        #[test]
        fn test_drop_index_table_still_exists() {
            let sql = r"
                CREATE TABLE t (id INT PRIMARY KEY, name TEXT, age INT);
                CREATE INDEX idx_name ON t(name);
                DROP INDEX idx_name;
            ";
            let db = ParserDB::parse(&GenericDialect {}, sql).expect("Failed to parse SQL");

            // Table should still exist with its columns
            let table = db
                .table_by_target(TargetName::new("t", false), IdentifierCase::AsWritten)
                .expect("unambiguous lookup")
                .expect("Table should exist");
            assert_eq!(table.columns(&db).expect("columns").count(), 3);
        }
    }

    mod index_enumeration_tests {
        use super::*;
        use crate::traits::IndexLike;

        #[test]
        fn test_indexes_enumerates_named_indexes() {
            let sql = r"
                CREATE TABLE t1 (id INT PRIMARY KEY, name TEXT);
                CREATE INDEX idx_name ON t1(name);
                CREATE TABLE t2 (id INT PRIMARY KEY, value TEXT);
                CREATE INDEX idx_value ON t2(value);
            ";
            let db = ParserDB::parse(&GenericDialect {}, sql).expect("Failed to parse SQL");

            let names: Vec<String> =
                db.indexes().filter_map(|i| i.name().map(ToString::to_string)).collect();
            assert_eq!(names, vec!["idx_name", "idx_value"]);
        }

        #[test]
        fn test_unnamed_index_takes_the_generated_name() {
            let sql = r"
                CREATE TABLE t (id INT PRIMARY KEY, name TEXT);
                CREATE INDEX ON t(name);
            ";
            let db = ParserDB::parse(&GenericDialect {}, sql).expect("Failed to parse SQL");

            let index = db.indexes().next().expect("index should exist");
            assert_eq!(index.name(), Some("t_name_idx"));
        }

        #[test]
        fn test_indexes_excludes_unique_constraints() {
            let sql = r"
                CREATE TABLE t (id INT PRIMARY KEY, name TEXT, UNIQUE (name));
            ";
            let db = ParserDB::parse(&GenericDialect {}, sql).expect("Failed to parse SQL");

            assert_eq!(db.indexes().count(), 0);

            // `UNIQUE (name)` declares no name, so the constraint viewed as an
            // `IndexLike` is anonymous.
            let table = db
                .table_by_target(TargetName::new("t", false), IdentifierCase::AsWritten)
                .expect("unambiguous lookup")
                .expect("table should exist");
            for ui in table.unique_indices(&db).expect("unique indices") {
                assert!(IndexLike::name(ui).is_none());
            }
        }
    }

    mod drop_trigger_tests {
        use super::*;

        #[test]
        fn test_drop_trigger_basic() {
            let sql = r"
                CREATE TABLE t (id INT);
                CREATE FUNCTION trigger_fn() RETURNS TRIGGER AS $$ BEGIN RETURN NEW; END; $$ LANGUAGE plpgsql;
                CREATE TRIGGER my_trigger BEFORE INSERT ON t FOR EACH ROW EXECUTE FUNCTION trigger_fn();
                DROP TRIGGER my_trigger ON t;
            ";
            let db = ParserDB::parse(&GenericDialect {}, sql).expect("Failed to parse SQL");

            // Trigger should be removed
            let table = db
                .table_by_target(TargetName::new("t", false), IdentifierCase::AsWritten)
                .expect("unambiguous lookup")
                .expect("Table should exist");
            assert_eq!(table.triggers(&db).expect("triggers").count(), 0);
        }

        #[test]
        fn test_drop_trigger_if_exists_when_exists() {
            let sql = r"
                CREATE TABLE t (id INT);
                CREATE FUNCTION trigger_fn() RETURNS TRIGGER AS $$ BEGIN RETURN NEW; END; $$ LANGUAGE plpgsql;
                CREATE TRIGGER my_trigger BEFORE INSERT ON t FOR EACH ROW EXECUTE FUNCTION trigger_fn();
                DROP TRIGGER IF EXISTS my_trigger ON t;
            ";
            let db = ParserDB::parse(&GenericDialect {}, sql).expect("Failed to parse SQL");

            // Trigger should be removed
            let table = db
                .table_by_target(TargetName::new("t", false), IdentifierCase::AsWritten)
                .expect("unambiguous lookup")
                .expect("Table should exist");
            assert_eq!(table.triggers(&db).expect("triggers").count(), 0);
        }

        #[test]
        fn test_drop_trigger_if_exists_when_not_exists() {
            let sql = r"
                CREATE TABLE t (id INT);
                DROP TRIGGER IF EXISTS nonexistent_trigger ON t;
            ";
            let db = ParserDB::parse(&GenericDialect {}, sql).expect("Failed to parse SQL");

            // Should succeed without error
            assert!(
                db.table_by_target(TargetName::new("t", false), IdentifierCase::AsWritten)
                    .expect("unambiguous lookup")
                    .is_some()
            );
        }

        #[test]
        fn test_drop_trigger_not_found_error_type() {
            let sql = r"
                CREATE TABLE t (id INT);
                DROP TRIGGER nonexistent_trigger ON t;
            ";
            let result = ParserDB::parse(&GenericDialect {}, sql);

            assert!(matches!(
                result,
                Err(Error::DropTriggerNotFound { trigger_name, .. }) if trigger_name == "nonexistent_trigger"
            ));
        }

        #[test]
        fn test_drop_one_of_multiple_triggers() {
            let sql = r"
                CREATE TABLE t (id INT);
                CREATE FUNCTION fn1() RETURNS TRIGGER AS $$ BEGIN RETURN NEW; END; $$ LANGUAGE plpgsql;
                CREATE FUNCTION fn2() RETURNS TRIGGER AS $$ BEGIN RETURN NEW; END; $$ LANGUAGE plpgsql;
                CREATE TRIGGER trigger1 BEFORE INSERT ON t FOR EACH ROW EXECUTE FUNCTION fn1();
                CREATE TRIGGER trigger2 BEFORE UPDATE ON t FOR EACH ROW EXECUTE FUNCTION fn2();
                DROP TRIGGER trigger1 ON t;
            ";
            let db = ParserDB::parse(&GenericDialect {}, sql).expect("Failed to parse SQL");

            // Only trigger2 should remain
            let table = db
                .table_by_target(TargetName::new("t", false), IdentifierCase::AsWritten)
                .expect("unambiguous lookup")
                .expect("Table should exist");
            assert_eq!(table.triggers(&db).expect("triggers").count(), 1);
        }

        #[test]
        fn test_drop_trigger_then_recreate() {
            let sql = r"
                CREATE TABLE t (id INT);
                CREATE FUNCTION trigger_fn() RETURNS TRIGGER AS $$ BEGIN RETURN NEW; END; $$ LANGUAGE plpgsql;
                CREATE TRIGGER my_trigger BEFORE INSERT ON t FOR EACH ROW EXECUTE FUNCTION trigger_fn();
                DROP TRIGGER my_trigger ON t;
                CREATE TRIGGER my_trigger AFTER INSERT ON t FOR EACH ROW EXECUTE FUNCTION trigger_fn();
            ";
            let db = ParserDB::parse(&GenericDialect {}, sql).expect("Failed to parse SQL");

            // Trigger should exist again
            let table = db
                .table_by_target(TargetName::new("t", false), IdentifierCase::AsWritten)
                .expect("unambiguous lookup")
                .expect("Table should exist");
            assert_eq!(table.triggers(&db).expect("triggers").count(), 1);
        }

        #[test]
        fn test_drop_trigger_keeps_other_table_triggers() {
            let sql = r"
                CREATE TABLE t1 (id INT);
                CREATE TABLE t2 (id INT);
                CREATE FUNCTION fn1() RETURNS TRIGGER AS $$ BEGIN RETURN NEW; END; $$ LANGUAGE plpgsql;
                CREATE FUNCTION fn2() RETURNS TRIGGER AS $$ BEGIN RETURN NEW; END; $$ LANGUAGE plpgsql;
                CREATE TRIGGER trigger1 BEFORE INSERT ON t1 FOR EACH ROW EXECUTE FUNCTION fn1();
                CREATE TRIGGER trigger2 BEFORE INSERT ON t2 FOR EACH ROW EXECUTE FUNCTION fn2();
                DROP TRIGGER trigger1 ON t1;
            ";
            let db = ParserDB::parse(&GenericDialect {}, sql).expect("Failed to parse SQL");

            // t1 should have no triggers
            let t1 = db
                .table_by_target(TargetName::new("t1", false), IdentifierCase::AsWritten)
                .expect("unambiguous lookup")
                .expect("t1 should exist");
            assert_eq!(t1.triggers(&db).expect("triggers").count(), 0);

            // t2 should still have its trigger
            let t2 = db
                .table_by_target(TargetName::new("t2", false), IdentifierCase::AsWritten)
                .expect("unambiguous lookup")
                .expect("t2 should exist");
            assert_eq!(t2.triggers(&db).expect("triggers").count(), 1);
        }

        #[test]
        fn test_drop_trigger_function_still_exists() {
            let sql = r"
                CREATE TABLE t (id INT);
                CREATE FUNCTION trigger_fn() RETURNS TRIGGER AS $$ BEGIN RETURN NEW; END; $$ LANGUAGE plpgsql;
                CREATE TRIGGER my_trigger BEFORE INSERT ON t FOR EACH ROW EXECUTE FUNCTION trigger_fn();
                DROP TRIGGER my_trigger ON t;
            ";
            let db = ParserDB::parse(&GenericDialect {}, sql).expect("Failed to parse SQL");

            // Function should still exist after dropping trigger
            assert!(
                db.function_by_target(
                    TargetName::new("trigger_fn", false),
                    IdentifierCase::AsWritten
                )
                .expect("unambiguous lookup")
                .is_some()
            );
        }
    }

    mod drop_policy_tests {
        use super::*;

        #[test]
        fn test_drop_policy_basic() {
            let sql = r"
                CREATE TABLE t (id INT);
                CREATE POLICY my_policy ON t USING (true);
                DROP POLICY my_policy ON t;
            ";
            let db = ParserDB::parse(&GenericDialect {}, sql).expect("Failed to parse SQL");

            // Policy should be removed
            let table = db
                .table_by_target(TargetName::new("t", false), IdentifierCase::AsWritten)
                .expect("unambiguous lookup")
                .expect("Table should exist");
            assert_eq!(table.policies(&db).expect("policies").count(), 0);
        }

        #[test]
        fn test_drop_policy_if_exists_when_exists() {
            let sql = r"
                CREATE TABLE t (id INT);
                CREATE POLICY my_policy ON t USING (true);
                DROP POLICY IF EXISTS my_policy ON t;
            ";
            let db = ParserDB::parse(&GenericDialect {}, sql).expect("Failed to parse SQL");

            // Policy should be removed
            let table = db
                .table_by_target(TargetName::new("t", false), IdentifierCase::AsWritten)
                .expect("unambiguous lookup")
                .expect("Table should exist");
            assert_eq!(table.policies(&db).expect("policies").count(), 0);
        }

        #[test]
        fn test_drop_policy_if_exists_when_not_exists() {
            let sql = r"
                CREATE TABLE t (id INT);
                DROP POLICY IF EXISTS nonexistent_policy ON t;
            ";
            let db = ParserDB::parse(&GenericDialect {}, sql).expect("Failed to parse SQL");

            // Should succeed without error
            assert!(
                db.table_by_target(TargetName::new("t", false), IdentifierCase::AsWritten)
                    .expect("unambiguous lookup")
                    .is_some()
            );
        }

        #[test]
        fn test_drop_policy_not_found_error_type() {
            let sql = r"
                CREATE TABLE t (id INT);
                DROP POLICY nonexistent_policy ON t;
            ";
            let result = ParserDB::parse(&GenericDialect {}, sql);

            assert!(matches!(
                result,
                Err(Error::DropPolicyNotFound { policy_name, .. }) if policy_name == "nonexistent_policy"
            ));
        }

        #[test]
        fn test_drop_one_of_multiple_policies() {
            let sql = r"
                CREATE TABLE t (id INT);
                CREATE POLICY policy1 ON t USING (true);
                CREATE POLICY policy2 ON t USING (false);
                DROP POLICY policy1 ON t;
            ";
            let db = ParserDB::parse(&GenericDialect {}, sql).expect("Failed to parse SQL");

            // Only policy2 should remain
            let table = db
                .table_by_target(TargetName::new("t", false), IdentifierCase::AsWritten)
                .expect("unambiguous lookup")
                .expect("Table should exist");
            assert_eq!(table.policies(&db).expect("policies").count(), 1);
        }

        #[test]
        fn test_drop_policy_then_recreate() {
            let sql = r"
                CREATE TABLE t (id INT);
                CREATE POLICY my_policy ON t USING (true);
                DROP POLICY my_policy ON t;
                CREATE POLICY my_policy ON t USING (false);
            ";
            let db = ParserDB::parse(&GenericDialect {}, sql).expect("Failed to parse SQL");

            // Policy should exist again
            let table = db
                .table_by_target(TargetName::new("t", false), IdentifierCase::AsWritten)
                .expect("unambiguous lookup")
                .expect("Table should exist");
            assert_eq!(table.policies(&db).expect("policies").count(), 1);
        }

        #[test]
        fn test_drop_policy_keeps_other_table_policies() {
            let sql = r"
                CREATE TABLE t1 (id INT);
                CREATE TABLE t2 (id INT);
                CREATE POLICY policy1 ON t1 USING (true);
                CREATE POLICY policy2 ON t2 USING (true);
                DROP POLICY policy1 ON t1;
            ";
            let db = ParserDB::parse(&GenericDialect {}, sql).expect("Failed to parse SQL");

            // t1 should have no policies
            let t1 = db
                .table_by_target(TargetName::new("t1", false), IdentifierCase::AsWritten)
                .expect("unambiguous lookup")
                .expect("t1 should exist");
            assert_eq!(t1.policies(&db).expect("policies").count(), 0);

            // t2 should still have its policy
            let t2 = db
                .table_by_target(TargetName::new("t2", false), IdentifierCase::AsWritten)
                .expect("unambiguous lookup")
                .expect("t2 should exist");
            assert_eq!(t2.policies(&db).expect("policies").count(), 1);
        }

        #[test]
        fn test_drop_policy_table_still_exists() {
            let sql = r"
                CREATE TABLE t (id INT, name TEXT);
                CREATE POLICY my_policy ON t USING (true);
                DROP POLICY my_policy ON t;
            ";
            let db = ParserDB::parse(&GenericDialect {}, sql).expect("Failed to parse SQL");

            // Table should still exist with its columns
            let table = db
                .table_by_target(TargetName::new("t", false), IdentifierCase::AsWritten)
                .expect("unambiguous lookup")
                .expect("Table should exist");
            assert_eq!(table.columns(&db).expect("columns").count(), 2);
        }
    }

    mod drop_role_tests {
        use super::*;

        #[test]
        fn test_drop_role_basic() {
            let sql = r"
                CREATE ROLE my_role;
                DROP ROLE my_role;
            ";
            let db = ParserDB::parse(&GenericDialect {}, sql).expect("Failed to parse SQL");

            // Role should be removed
            assert!(db.role("my_role").is_none());
        }

        #[test]
        fn test_drop_role_if_exists_when_exists() {
            let sql = r"
                CREATE ROLE my_role;
                DROP ROLE IF EXISTS my_role;
            ";
            let db = ParserDB::parse(&GenericDialect {}, sql).expect("Failed to parse SQL");

            // Role should be removed
            assert!(db.role("my_role").is_none());
        }

        #[test]
        fn test_drop_role_if_exists_when_not_exists() {
            let sql = r"
                DROP ROLE IF EXISTS nonexistent_role;
            ";
            let db = ParserDB::parse(&GenericDialect {}, sql).expect("Failed to parse SQL");

            // Should succeed without error
            assert_eq!(db.roles().count(), 0);
        }

        #[test]
        fn test_drop_role_not_found_error_type() {
            let sql = "DROP ROLE nonexistent_role;";
            let result = ParserDB::parse(&GenericDialect {}, sql);

            assert!(matches!(
                result,
                Err(Error::DropRoleNotFound { role_name }) if role_name == "nonexistent_role"
            ));
        }

        #[test]
        fn test_drop_role_referenced_by_grant_fails() {
            let sql = r"
                CREATE TABLE t (id INT);
                CREATE ROLE my_role;
                GRANT SELECT ON t TO my_role;
                DROP ROLE my_role;
            ";
            let result = ParserDB::parse(&GenericDialect {}, sql);

            assert!(matches!(
                result,
                Err(Error::RoleReferenced { role_name }) if role_name == "my_role"
            ));
        }

        #[test]
        fn test_drop_role_after_revoking_grant_succeeds() {
            let sql = r"
                CREATE TABLE t (id INT);
                CREATE ROLE my_role;
                GRANT SELECT ON t TO my_role;
                REVOKE SELECT ON t FROM my_role;
                DROP ROLE my_role;
            ";
            let db =
                ParserDB::parse(&GenericDialect {}, sql).expect("Should succeed after revoking");

            // Role should be removed
            assert!(db.role("my_role").is_none());
        }

        #[test]
        fn test_drop_one_of_multiple_roles() {
            let sql = r"
                CREATE ROLE role1;
                CREATE ROLE role2;
                DROP ROLE role1;
            ";
            let db = ParserDB::parse(&GenericDialect {}, sql).expect("Failed to parse SQL");

            // role1 should be removed
            assert!(db.role("role1").is_none());

            // role2 should still exist
            assert!(db.role("role2").is_some());
        }

        #[test]
        fn test_drop_role_then_recreate() {
            let sql = r"
                CREATE ROLE my_role;
                DROP ROLE my_role;
                CREATE ROLE my_role;
            ";
            let db = ParserDB::parse(&GenericDialect {}, sql).expect("Failed to parse SQL");

            // Role should exist again
            assert!(db.role("my_role").is_some());
        }
    }

    mod grant_revoke_semantics {
        use sqlparser::{
            ast::Action,
            dialect::{MySqlDialect, PostgreSqlDialect},
        };

        use super::*;
        use crate::traits::{GrantLike, TableLike};

        #[test]
        fn test_revoke_partial_privilege_preserves_other_actions() {
            let sql = r"
                CREATE TABLE t (id INT);
                CREATE ROLE my_role;
                GRANT SELECT, INSERT ON t TO my_role;
                REVOKE SELECT ON t FROM my_role;
            ";
            let db = ParserDB::parse(&GenericDialect {}, sql).expect("Failed to parse SQL");

            let grants: Vec<_> = db.table_grants().collect();
            assert_eq!(grants.len(), 1);
            let grant = grants[0];
            assert!(!grant.is_all_privileges());

            let remaining_privileges: Vec<_> = grant.privileges(&db).collect();
            assert_eq!(remaining_privileges.len(), 1);
            assert!(matches!(remaining_privileges[0], Action::Insert { .. }));

            let table = db
                .table_by_target(TargetName::new("t", false), IdentifierCase::AsWritten)
                .expect("unambiguous lookup")
                .expect("Table should exist");
            let role = db.role("my_role").expect("Role should exist");
            assert!(
                !table.privileges(role, &db).expect("privileges").select.on_table(),
                "SELECT should be revoked while INSERT remains"
            );
            assert!(table.privileges(role, &db).expect("privileges").insert.on_table());
        }

        #[test]
        fn test_revoke_grant_option_preserves_privilege() {
            let sql = r"
                CREATE TABLE t (id INT);
                CREATE ROLE r;
                GRANT SELECT ON t TO r WITH GRANT OPTION;
                REVOKE GRANT OPTION FOR SELECT ON t FROM r;
            ";
            let db = ParserDB::parse(&PostgreSqlDialect {}, sql).expect("schema parses");
            let grant = db.table_grants().next().expect("grant remains");
            let table = db
                .table_by_target(TargetName::new("t", false), IdentifierCase::AsWritten)
                .expect("unambiguous lookup")
                .expect("table exists");
            let role = db.role("r").expect("role exists");

            assert!(!grant.with_grant_option());
            assert!(table.privileges(role, &db).expect("select resolves").select.on_table());
        }

        #[test]
        fn test_revoke_grant_option_splits_actions_and_grantees() {
            let sql = r"
                CREATE TABLE t (id INT);
                CREATE ROLE a;
                CREATE ROLE b;
                GRANT SELECT, INSERT ON t TO a, b WITH GRANT OPTION;
                REVOKE GRANT OPTION FOR SELECT ON t FROM a;
            ";
            let db = ParserDB::parse(&PostgreSqlDialect {}, sql).expect("schema parses");
            let mut states = Vec::new();

            for grant in db.table_grants() {
                let has_select =
                    grant.privileges(&db).any(|action| matches!(action, Action::Select { .. }));
                let has_insert =
                    grant.privileges(&db).any(|action| matches!(action, Action::Insert { .. }));
                for grantee in grant.grantees(&db) {
                    states.push((
                        grantee.to_string(),
                        has_select,
                        has_insert,
                        grant.with_grant_option(),
                    ));
                }
            }
            states.sort();

            assert_eq!(
                states,
                vec![
                    ("a".to_string(), false, true, true),
                    ("a".to_string(), true, false, false),
                    ("b".to_string(), true, true, true),
                ]
            );
        }

        #[test]
        fn test_revoke_grant_option_splits_columns() {
            let sql = r"
                CREATE TABLE t (a INT, b INT);
                CREATE ROLE r;
                GRANT SELECT (a, b) ON t TO r WITH GRANT OPTION;
                REVOKE GRANT OPTION FOR SELECT (a) ON t FROM r;
            ";
            let db = ParserDB::parse(&PostgreSqlDialect {}, sql).expect("schema parses");
            let mut states = Vec::new();

            for grant in db.column_grants() {
                for action in grant.privileges(&db) {
                    if let Action::Select { columns: Some(columns) } = action {
                        states.extend(
                            columns
                                .iter()
                                .map(|column| (column.value.clone(), grant.with_grant_option())),
                        );
                    }
                }
            }
            states.sort();

            assert_eq!(states, vec![("a".to_string(), false), ("b".to_string(), true)]);
        }

        #[test]
        fn test_revoke_grant_option_for_all_preserves_all_privileges() {
            let sql = r"
                CREATE TABLE t (id INT);
                CREATE ROLE r;
                GRANT ALL PRIVILEGES ON t TO r WITH GRANT OPTION;
                REVOKE GRANT OPTION FOR ALL PRIVILEGES ON t FROM r;
            ";
            let db = ParserDB::parse(&PostgreSqlDialect {}, sql).expect("schema parses");
            let grant = db.table_grants().next().expect("grant remains");

            assert!(grant.is_all_privileges());
            assert!(!grant.with_grant_option());
        }

        /// Every table privilege the grants in `db` hold, in stored order,
        /// beside whether each carries the grant option.
        fn held_privileges(db: &ParserDB) -> Vec<(String, bool)> {
            db.table_grants()
                .flat_map(|grant| {
                    grant
                        .privileges(db)
                        .map(|action| (action.to_string(), grant.with_grant_option()))
                })
                .collect()
        }

        fn without_grant_option(names: &[&str]) -> Vec<(String, bool)> {
            names.iter().map(|name| ((*name).to_string(), false)).collect()
        }

        #[test]
        fn test_revoke_subset_from_all_privileges_keeps_the_rest_of_the_table_set() {
            let sql = r"
                CREATE TABLE t (id INT);
                CREATE ROLE r;
                GRANT ALL PRIVILEGES ON t TO r;
                REVOKE DELETE ON t FROM r;
            ";
            for db in [
                ParserDB::parse(&PostgreSqlDialect {}, sql),
                ParserDB::parse(&GenericDialect {}, sql),
            ] {
                let db = db.expect("schema parses");

                assert_eq!(
                    held_privileges(&db),
                    without_grant_option(&[
                        "SELECT",
                        "INSERT",
                        "UPDATE",
                        "TRUNCATE",
                        "REFERENCES",
                        "TRIGGER",
                        "MAINTAIN"
                    ])
                );
                let role = db.role("r").expect("role exists");
                let table = db
                    .table_by_target(TargetName::new("t", false), IdentifierCase::AsWritten)
                    .expect("unambiguous lookup")
                    .expect("table exists");
                let held = table.privileges(role, &db).expect("table resolves");
                assert!(!held.delete);
                assert!(held.update.on_table());
            }
        }

        #[test]
        fn test_revoke_grant_option_subset_from_all_privileges_splits_the_table_set() {
            let sql = r"
                CREATE TABLE t (id INT);
                CREATE ROLE r;
                GRANT ALL PRIVILEGES ON t TO r WITH GRANT OPTION;
                REVOKE GRANT OPTION FOR DELETE, TRIGGER ON t FROM r;
            ";
            let db = ParserDB::parse(&PostgreSqlDialect {}, sql).expect("schema parses");

            let expected: Vec<(String, bool)> = [
                ("SELECT", true),
                ("INSERT", true),
                ("UPDATE", true),
                ("TRUNCATE", true),
                ("REFERENCES", true),
                ("MAINTAIN", true),
                ("DELETE", false),
                ("TRIGGER", false),
            ]
            .into_iter()
            .map(|(name, option)| (name.to_string(), option))
            .collect();
            assert_eq!(held_privileges(&db), expected);
        }

        #[test]
        fn test_revoke_subset_from_all_privileges_on_a_sequence_keeps_the_sequence_set() {
            for sql in [
                r"
                    CREATE SEQUENCE s;
                    CREATE ROLE r;
                    GRANT ALL PRIVILEGES ON SEQUENCE s TO r;
                    REVOKE UPDATE ON SEQUENCE s FROM r;
                ",
                r"
                    CREATE SEQUENCE s;
                    CREATE ROLE r;
                    GRANT ALL PRIVILEGES ON s TO r;
                    REVOKE UPDATE ON s FROM r;
                ",
            ] {
                let db = ParserDB::parse(&PostgreSqlDialect {}, sql).expect("schema parses");

                assert_eq!(
                    held_privileges(&db),
                    without_grant_option(&["USAGE", "SELECT"]),
                    "{sql}"
                );
            }
        }

        #[test]
        fn test_revoke_subset_from_all_privileges_on_a_view_keeps_the_rest_of_the_table_set() {
            let sql = r"
                CREATE TABLE t (id INT);
                CREATE VIEW v AS SELECT id FROM t;
                CREATE ROLE r;
                GRANT ALL PRIVILEGES ON v TO r;
                REVOKE SELECT, INSERT, UPDATE, DELETE ON v FROM r;
            ";
            let db = ParserDB::parse(&PostgreSqlDialect {}, sql).expect("schema parses");

            assert_eq!(
                held_privileges(&db),
                without_grant_option(&["TRUNCATE", "REFERENCES", "TRIGGER", "MAINTAIN"])
            );
        }

        #[test]
        fn test_revoke_subset_from_all_privileges_on_a_schema_keeps_the_schema_set() {
            let sql = r"
                CREATE SCHEMA app;
                CREATE ROLE r;
                GRANT ALL PRIVILEGES ON SCHEMA app TO r;
                REVOKE CREATE ON SCHEMA app FROM r;
            ";
            let db = ParserDB::parse(&PostgreSqlDialect {}, sql).expect("schema parses");

            assert_eq!(held_privileges(&db), without_grant_option(&["USAGE"]));
        }

        #[test]
        fn test_revoke_subset_from_all_privileges_of_unknown_meaning_is_unsupported() {
            let open_world =
                || ParseOptions::default().with_access_resolution(AccessResolution::OpenWorld);
            let cases = [
                // A name the schema never creates, so its kind is unknown.
                open_world().parse(
                    &PostgreSqlDialect {},
                    r"
                    GRANT ALL PRIVILEGES ON elsewhere TO r;
                    REVOKE DELETE ON elsewhere FROM r;
                ",
                ),
                // MySQL's table `ALL` is a different set from PostgreSQL's.
                open_world().parse(
                    &MySqlDialect {},
                    r"
                    CREATE TABLE t (id INT);
                    GRANT ALL PRIVILEGES ON t TO r;
                    REVOKE DELETE ON t FROM r;
                ",
                ),
                // An index shares the relation namespace and holds no
                // privileges.
                open_world().parse(
                    &PostgreSqlDialect {},
                    r"
                    CREATE TABLE t (id INT);
                    CREATE INDEX t_idx ON t (id);
                    GRANT ALL PRIVILEGES ON t_idx TO r;
                    REVOKE DELETE ON t_idx FROM r;
                ",
                ),
                // A warehouse, a kind the generic dialect reads and PostgreSQL
                // lacks.
                open_world().parse(
                    &GenericDialect {},
                    r"
                    GRANT ALL PRIVILEGES ON WAREHOUSE w TO ROLE r;
                    REVOKE USAGE ON WAREHOUSE w FROM ROLE r;
                ",
                ),
            ];

            for result in cases {
                assert!(
                    matches!(
                        &result,
                        Err(Error::UnsupportedRevoke { reason, .. })
                            if reason.contains("subset from ALL PRIVILEGES")
                    ),
                    "got {result:?}"
                );
            }
        }

        #[test]
        fn test_revoke_of_a_privilege_the_grant_does_not_hold_keeps_the_grant() {
            let sql = r"
                CREATE TABLE t (id INT);
                CREATE ROLE r;
                GRANT SELECT ON t TO r;
                REVOKE DELETE ON t FROM r;
            ";
            let db = ParserDB::parse(&PostgreSqlDialect {}, sql).expect("schema parses");

            assert_eq!(held_privileges(&db), without_grant_option(&["SELECT"]));
        }

        /// The revocations recorded on table `t`, as privilege, column and
        /// grantee.
        fn recorded_revocations(db: &ParserDB) -> Vec<(String, Option<String>, String)> {
            let table = db
                .table_by_target(TargetName::new("t", false), IdentifierCase::AsWritten)
                .expect("unambiguous lookup")
                .expect("table exists");
            db.table_metadata(table)
                .expect("table metadata")
                .revocations()
                .iter()
                .map(|revoked| {
                    (
                        revoked.privilege().to_string(),
                        revoked.column().map(|column| column.value.clone()),
                        revoked.grantee().to_string(),
                    )
                })
                .collect()
        }

        #[test]
        fn test_revoke_column_scoped_against_all_privileges_keeps_the_grant() {
            // PostgreSQL 18.6 accepts it and changes nothing, since the
            // column's own entry is empty and the table entry is another level.
            let sql = r"
                CREATE TABLE t (id INT);
                CREATE ROLE r;
                GRANT ALL PRIVILEGES ON t TO r;
                REVOKE SELECT (id) ON t FROM r;
            ";
            let db = ParserDB::parse(&PostgreSqlDialect {}, sql).expect("schema parses");

            let grants: Vec<_> = db.table_grants().collect();
            assert_eq!(grants.len(), 1);
            assert!(grants[0].is_all_privileges());
            assert_eq!(
                recorded_revocations(&db),
                [("SELECT".to_string(), Some("id".to_string()), "r".to_string())]
            );
        }

        #[test]
        fn test_revoke_column_scoped_and_table_wide_against_table_wide_actions() {
            let sql = r"
                CREATE TABLE t (id INT);
                CREATE ROLE r;
                GRANT SELECT, DELETE ON t TO r;
                REVOKE SELECT (id), DELETE ON t FROM r;
            ";
            let db = ParserDB::parse(&PostgreSqlDialect {}, sql).expect("schema parses");

            assert_eq!(held_privileges(&db), without_grant_option(&["SELECT"]));
        }

        #[test]
        fn test_revoke_absent_grant_option_is_a_noop() {
            let sql = r"
                CREATE TABLE t (id INT);
                CREATE ROLE r;
                GRANT SELECT ON t TO r;
                REVOKE GRANT OPTION FOR SELECT ON t FROM r;
            ";
            let db = ParserDB::parse(&PostgreSqlDialect {}, sql).expect("schema parses");
            let grant = db.table_grants().next().expect("grant remains");

            assert!(!grant.with_grant_option());
            assert_eq!(db.table_grants().count(), 1);
        }

        #[test]
        fn test_revoke_column_scoped_against_table_wide_action_keeps_the_grant() {
            let sql = r"
                CREATE TABLE t (id INT, name TEXT);
                CREATE ROLE my_role;
                GRANT SELECT ON t TO my_role;
                REVOKE SELECT (id) ON t FROM my_role;
            ";
            let db = ParserDB::parse(&PostgreSqlDialect {}, sql).expect("schema parses");

            assert_eq!(held_privileges(&db), without_grant_option(&["SELECT"]));
            assert_eq!(db.column_grants().count(), 0);
            assert_eq!(
                recorded_revocations(&db),
                [("SELECT".to_string(), Some("id".to_string()), "my_role".to_string())]
            );
        }

        #[test]
        fn test_revoke_column_scoped_from_column_scoped_grant_keeps_remaining_columns() {
            let sql = r"
                CREATE TABLE t (id INT, name TEXT);
                CREATE ROLE my_role;
                GRANT SELECT (id, name) ON t TO my_role;
                REVOKE SELECT (id) ON t FROM my_role;
            ";
            let db = ParserDB::parse(&PostgreSqlDialect {}, sql).expect("Failed to parse SQL");

            let grant = db.column_grants().next().expect("Expected a remaining grant");
            let remaining_privileges: Vec<_> = grant.privileges(&db).collect();

            assert_eq!(remaining_privileges.len(), 1);
            match remaining_privileges[0] {
                Action::Select { columns: Some(columns) } => {
                    assert_eq!(columns.len(), 1);
                    assert_eq!(columns[0].value, "name");
                }
                other => panic!("Expected SELECT with one remaining column, got {other:?}"),
            }
        }

        #[test]
        fn test_revoke_from_first_grantee_keeps_second_grantee_privileges() {
            let sql = r"
                CREATE TABLE t (id INT);
                CREATE ROLE a;
                CREATE ROLE b;
                GRANT SELECT ON t TO a, b;
                REVOKE SELECT ON t FROM a;
            ";
            let db = ParserDB::parse(&GenericDialect {}, sql).expect("Failed to parse SQL");

            let table = db
                .table_by_target(TargetName::new("t", false), IdentifierCase::AsWritten)
                .expect("unambiguous lookup")
                .expect("Table should exist");
            let role_a = db.role("a").expect("Role a should exist");
            let role_b = db.role("b").expect("Role b should exist");

            assert!(
                !table.privileges(role_a, &db).expect("privileges").select.on_table(),
                "SELECT should be revoked for a"
            );
            assert!(
                table.privileges(role_b, &db).expect("privileges").select.on_table(),
                "SELECT should remain for b"
            );
        }

        #[test]
        fn test_revoke_from_second_grantee_keeps_first_grantee_privileges() {
            let sql = r"
                CREATE TABLE t (id INT);
                CREATE ROLE a;
                CREATE ROLE b;
                GRANT SELECT ON t TO a, b;
                REVOKE SELECT ON t FROM b;
            ";
            let db = ParserDB::parse(&GenericDialect {}, sql).expect("Failed to parse SQL");

            let table = db
                .table_by_target(TargetName::new("t", false), IdentifierCase::AsWritten)
                .expect("unambiguous lookup")
                .expect("Table should exist");
            let role_a = db.role("a").expect("Role a should exist");
            let role_b = db.role("b").expect("Role b should exist");

            assert!(
                table.privileges(role_a, &db).expect("privileges").select.on_table(),
                "SELECT should remain for a"
            );
            assert!(
                !table.privileges(role_b, &db).expect("privileges").select.on_table(),
                "SELECT should be revoked for b"
            );
        }

        #[test]
        fn test_revoke_partial_privilege_from_one_grantee_preserves_other_grantee_actions() {
            let sql = r"
                CREATE TABLE t (id INT);
                CREATE ROLE a;
                CREATE ROLE b;
                GRANT SELECT, INSERT ON t TO a, b;
                REVOKE SELECT ON t FROM a;
            ";
            let db = ParserDB::parse(&GenericDialect {}, sql).expect("Failed to parse SQL");

            let table = db
                .table_by_target(TargetName::new("t", false), IdentifierCase::AsWritten)
                .expect("unambiguous lookup")
                .expect("Table should exist");
            let role_a = db.role("a").expect("Role a should exist");
            let role_b = db.role("b").expect("Role b should exist");

            assert_eq!(db.table_grants().count(), 2);
            assert!(
                !table.privileges(role_a, &db).expect("privileges").select.on_table(),
                "SELECT should be revoked for a"
            );
            assert!(
                table.privileges(role_a, &db).expect("privileges").insert.on_table(),
                "INSERT should remain for a"
            );
            assert!(
                table.privileges(role_b, &db).expect("privileges").select.on_table(),
                "SELECT should remain for b"
            );
            assert!(
                table.privileges(role_b, &db).expect("privileges").insert.on_table(),
                "INSERT should remain for b"
            );
        }

        #[test]
        fn test_revoke_all_from_one_grantee_preserves_other_grantee_actions() {
            let sql = r"
                CREATE TABLE t (id INT);
                CREATE ROLE a;
                CREATE ROLE b;
                GRANT SELECT, INSERT ON t TO a, b;
                REVOKE ALL ON t FROM a;
            ";
            let db = ParserDB::parse(&GenericDialect {}, sql).expect("Failed to parse SQL");

            let table = db
                .table_by_target(TargetName::new("t", false), IdentifierCase::AsWritten)
                .expect("unambiguous lookup")
                .expect("Table should exist");
            let role_a = db.role("a").expect("Role a should exist");
            let role_b = db.role("b").expect("Role b should exist");

            assert!(
                !table.privileges(role_a, &db).expect("privileges").select.on_table(),
                "SELECT should be revoked for a"
            );
            assert!(
                !table.privileges(role_a, &db).expect("privileges").insert.on_table(),
                "INSERT should be revoked for a"
            );
            assert!(
                table.privileges(role_b, &db).expect("privileges").select.on_table(),
                "SELECT should remain for b"
            );
            assert!(
                table.privileges(role_b, &db).expect("privileges").insert.on_table(),
                "INSERT should remain for b"
            );
        }

        #[test]
        fn test_revoke_all_removes_matching_grants() {
            let sql = r"
                CREATE TABLE t (id INT);
                CREATE ROLE my_role;
                GRANT SELECT, INSERT ON t TO my_role;
                REVOKE ALL ON t FROM my_role;
            ";
            let db = ParserDB::parse(&GenericDialect {}, sql).expect("Failed to parse SQL");

            assert_eq!(db.table_grants().count(), 0);
            assert_eq!(db.column_grants().count(), 0);
        }

        #[test]
        fn test_public_grant_applies_to_non_public_role() {
            let sql = r"
                CREATE TABLE t (id INT);
                CREATE ROLE app_user;
                GRANT SELECT ON t TO PUBLIC;
            ";
            let db = ParserDB::parse(&GenericDialect {}, sql).expect("Failed to parse SQL");

            let table = db
                .table_by_target(TargetName::new("t", false), IdentifierCase::AsWritten)
                .expect("unambiguous lookup")
                .expect("Table should exist");
            let app_user = db.role("app_user").expect("Role should exist");
            assert!(table.privileges(app_user, &db).expect("privileges").select.on_table());
        }

        #[test]
        fn test_schema_qualified_grant_applies_only_to_target_table() {
            let sql = r"
                CREATE SCHEMA s1;
                CREATE SCHEMA s2;
                CREATE TABLE s1.t (id INT);
                CREATE TABLE s2.t (id INT);
                CREATE ROLE app_role;
                GRANT SELECT ON s1.t TO app_role;
            ";
            let db = ParserDB::parse(&GenericDialect {}, sql).expect("Failed to parse SQL");

            let role = db.role("app_role").expect("Role should exist");
            let s1_t = db
                .table_by_target(
                    TargetName::new("t", false).with_schema("s1", false),
                    IdentifierCase::AsWritten,
                )
                .expect("unambiguous lookup")
                .expect("s1.t should exist");
            let s2_t = db
                .table_by_target(
                    TargetName::new("t", false).with_schema("s2", false),
                    IdentifierCase::AsWritten,
                )
                .expect("unambiguous lookup")
                .expect("s2.t should exist");

            assert!(s1_t.privileges(role, &db).expect("privileges").select.on_table());
            assert!(!s2_t.privileges(role, &db).expect("privileges").select.on_table());
        }

        #[test]
        fn test_revoke_object_matching_is_case_insensitive_for_unquoted_identifiers() {
            let sql = r"
                CREATE TABLE T (id INT);
                CREATE ROLE my_role;
                GRANT SELECT ON T TO my_role;
                REVOKE SELECT ON t FROM my_role;
            ";
            let db = ParserDB::parse(&PostgreSqlDialect {}, sql).expect("Failed to parse SQL");

            let table = db
                .table_by_target(TargetName::new("t", false), IdentifierCase::AsWritten)
                .expect("unambiguous lookup")
                .expect("Table should exist");
            let role = db.role("my_role").expect("Role should exist");
            assert!(!table.privileges(role, &db).expect("privileges").select.on_table());
            assert_eq!(db.table_grants().count(), 0);
        }

        /// An unquoted `CREATE TABLE T` stores `t`, so a quoted `"T"` reaches
        /// no table at all and the database says so before it ever looks for a
        /// grant to subtract.
        #[test]
        fn test_revoke_object_matching_preserves_quoted_identifier_semantics() {
            let sql = r#"
                CREATE TABLE T (id INT);
                CREATE ROLE my_role;
                GRANT SELECT ON T TO my_role;
                REVOKE SELECT ON "T" FROM my_role;
            "#;
            let result = ParserDB::parse(&PostgreSqlDialect {}, sql);

            assert!(
                matches!(&result, Err(Error::TableNotFoundForGrant { table_name }) if table_name == "T"),
                "got {result:?}"
            );
        }

        #[test]
        fn test_revoke_object_matching_does_not_match_quoted_grant_with_unquoted_lookup() {
            let sql = r#"
                CREATE TABLE "T" (id INT);
                CREATE ROLE my_role;
                GRANT SELECT ON "T" TO my_role;
                REVOKE SELECT ON t FROM my_role;
            "#;
            let result = ParserDB::parse(&PostgreSqlDialect {}, sql);

            assert!(
                matches!(&result, Err(Error::TableNotFoundForGrant { table_name }) if table_name == "t"),
                "got {result:?}"
            );
        }

        // ----------------------------------------------------------------
        // Coverage-targeted tests for `impls/sqlparser/grant.rs`:
        // `partition_grantees_for_revoke`, `apply_revoke_to_grant`,
        // `grant_objects_inner_match`, the per-column accessor branches,
        // and the GrantObjects variants the existing tests don't reach.
        // ----------------------------------------------------------------

        /// `tables()` `GrantObjects::AllTablesInSchema` branch: a grant on
        /// `ALL TABLES IN SCHEMA` should parse and produce one entry in the
        /// `table_grants` iterator without panicking.
        #[test]
        fn test_grant_all_tables_in_schema_parses_and_is_indexed() {
            let sql = r"
                CREATE SCHEMA s;
                CREATE TABLE s.t (id INT);
                CREATE ROLE r;
                GRANT SELECT ON ALL TABLES IN SCHEMA s TO r;
            ";
            let db = ParserDB::parse(&PostgreSqlDialect {}, sql).expect("parse");
            assert_eq!(db.table_grants().count(), 1);
        }

        /// `apply_revoke_to_grant`'s object-mismatch fast-return: revoking
        /// against a different table than the grant covers must leave the
        /// original grant untouched and itself be a no-op (no error), which is
        /// what this test always said it wanted and now gets.
        #[test]
        fn test_revoke_on_different_table_leaves_original_grant_untouched() {
            let sql = r"
                CREATE TABLE t1 (id INT);
                CREATE TABLE t2 (id INT);
                CREATE ROLE r;
                GRANT SELECT ON t1 TO r;
                REVOKE SELECT ON t2 FROM r;
            ";
            let db = ParserDB::parse(&GenericDialect {}, sql).expect("Failed to parse SQL");

            assert_eq!(db.table_grants().count(), 1, "the grant on `t1` stands");
        }

        /// `partition_grantees_for_revoke` grantee-mismatch path: revoking from
        /// a role that holds no such grant subtracts nothing, and the database
        /// takes no exception to it.
        #[test]
        fn test_revoke_from_different_grantee_leaves_the_grant_alone() {
            let sql = r"
                CREATE TABLE t (id INT);
                CREATE ROLE r1;
                CREATE ROLE r2;
                GRANT SELECT ON t TO r1;
                REVOKE SELECT ON t FROM r2;
            ";
            let db = ParserDB::parse(&GenericDialect {}, sql).expect("Failed to parse SQL");

            assert_eq!(db.table_grants().count(), 1, "the grant to `r1` stands");
        }

        /// `columns()` per-column INSERT/UPDATE/REFERENCES arms: a multi-
        /// action column-scoped grant must surface column grants for each
        /// privileged action.
        #[test]
        fn test_grant_per_column_insert_update_references_creates_column_grants() {
            let sql = r"
                CREATE TABLE t (a INT, b INT);
                CREATE ROLE r;
                GRANT INSERT (a), UPDATE (b), REFERENCES (a) ON t TO r;
            ";
            let db = ParserDB::parse(&PostgreSqlDialect {}, sql).expect("parse");
            // Each per-column action creates its own column grant.
            assert!(db.column_grants().count() >= 1, "at least one column grant expected");
        }

        /// `apply_revoke_to_grant`'s "drop the whole grant when no actions
        /// remain" path: REVOKE ALL from a single-grantee grant removes
        /// the grant entirely.
        #[test]
        fn test_revoke_all_privileges_from_only_grantee_drops_grant() {
            let sql = r"
                CREATE TABLE t (id INT);
                CREATE ROLE r;
                GRANT SELECT, INSERT ON t TO r;
                REVOKE ALL PRIVILEGES ON t FROM r;
            ";
            let db = ParserDB::parse(&GenericDialect {}, sql).expect("parse");
            assert_eq!(db.table_grants().count(), 0);
        }

        /// `apply_revoke_action_to_grant_action` partial-column path: a
        /// column-scoped revoke that drops some columns but keeps others
        /// must preserve the remaining columns under the same action.
        #[test]
        fn test_revoke_subset_of_column_scoped_grant_keeps_unrevoked_columns() {
            let sql = r"
                CREATE TABLE t (a INT, b INT, c INT);
                CREATE ROLE r;
                GRANT SELECT (a, b, c) ON t TO r;
                REVOKE SELECT (b) ON t FROM r;
            ";
            let db = ParserDB::parse(&PostgreSqlDialect {}, sql).expect("parse");

            let grant = db.column_grants().next().expect("grant must remain");
            let privileges: Vec<_> = grant.privileges(&db).collect();
            assert_eq!(privileges.len(), 1);
            match privileges[0] {
                Action::Select { columns: Some(columns) } => {
                    let names: Vec<_> = columns.iter().map(|c| c.value.as_str()).collect();
                    assert_eq!(names, vec!["a", "c"], "only `b` should be revoked");
                }
                other => panic!("expected SELECT with columns, got {other:?}"),
            }
        }

        /// `partition_grantees_for_revoke` multi-grantee path: revoking
        /// from one of two grantees must keep the grant alive for the
        /// other grantee (covers the `unmatched` partition + split).
        #[test]
        fn test_revoke_select_from_one_of_two_grantees_keeps_grant_for_other() {
            let sql = r"
                CREATE TABLE t (id INT);
                CREATE ROLE r1;
                CREATE ROLE r2;
                GRANT SELECT ON t TO r1, r2;
                REVOKE SELECT ON t FROM r1;
            ";
            let db = ParserDB::parse(&GenericDialect {}, sql).expect("parse");

            let table = db
                .table_by_target(TargetName::new("t", false), IdentifierCase::AsWritten)
                .expect("unambiguous lookup")
                .unwrap();
            let r1 = db.role("r1").unwrap();
            let r2 = db.role("r2").unwrap();
            assert!(
                !table.privileges(r1, &db).expect("privileges").select.on_table(),
                "r1 should have had SELECT revoked"
            );
            assert!(
                table.privileges(r2, &db).expect("privileges").select.on_table(),
                "r2 should still have SELECT"
            );
        }

        /// `grant_objects_inner_match` schema-list arm: REVOKE on
        /// `ALL TABLES IN SCHEMA` matching a same-shape GRANT goes
        /// through the giant merged arm that covers AllSequences/
        /// AllTables/AllViews/AllMaterializedViews/... InSchema.
        #[test]
        fn test_revoke_all_tables_in_schema_matches_corresponding_grant() {
            let sql = r"
                CREATE SCHEMA s;
                CREATE TABLE s.t (id INT);
                CREATE ROLE r;
                GRANT SELECT ON ALL TABLES IN SCHEMA s TO r;
                REVOKE SELECT ON ALL TABLES IN SCHEMA s FROM r;
            ";
            let db = ParserDB::parse(&PostgreSqlDialect {}, sql).expect("parse");
            assert_eq!(db.table_grants().count(), 0, "matching revoke removes the grant");
        }

        /// `grant_objects_inner_match` Schemas object-list arm:
        /// GRANT USAGE ON SCHEMA + matching REVOKE traverses the
        /// merged ObjectName-list arm.
        #[test]
        fn test_revoke_usage_on_schema_matches_grant() {
            let sql = r"
                CREATE SCHEMA s;
                CREATE ROLE r;
                GRANT USAGE ON SCHEMA s TO r;
                REVOKE USAGE ON SCHEMA s FROM r;
            ";
            let db = ParserDB::parse(&PostgreSqlDialect {}, sql).expect("parse");
            assert_eq!(db.table_grants().count(), 0);
        }

        /// `applies_to_table` AllTablesInSchema branch: querying whether
        /// an `ALL TABLES IN SCHEMA s` grant applies to a specific table
        /// returns true iff the table's schema matches.
        #[test]
        fn test_all_tables_in_schema_grant_applies_to_matching_table() {
            use crate::traits::TableGrantLike;

            let sql = r"
                CREATE SCHEMA s;
                CREATE TABLE s.in_scope (id INT);
                CREATE TABLE out_of_scope (id INT);
                CREATE ROLE r;
                GRANT SELECT ON ALL TABLES IN SCHEMA s TO r;
            ";
            let db = ParserDB::parse(&PostgreSqlDialect {}, sql).expect("parse");
            let grant = db.table_grants().next().expect("grant");
            let in_scope = db
                .table_by_target(
                    TargetName::new("in_scope", false).with_schema("s", false),
                    IdentifierCase::AsWritten,
                )
                .expect("unambiguous lookup")
                .expect("in_scope table");
            let out_of_scope = db
                .table_by_target(TargetName::new("out_of_scope", false), IdentifierCase::AsWritten)
                .expect("unambiguous lookup")
                .expect("out_of_scope table");

            assert!(grant.applies_to_table(in_scope, &db));
            assert!(!grant.applies_to_table(out_of_scope, &db));
        }

        /// `grant_objects_inner_match` Sequences object-list arm:
        /// GRANT USAGE ON SEQUENCE + matching REVOKE traverses the
        /// merged ObjectName-list arm (covers another row of the merged
        /// pattern at lines ~239–261).
        #[test]
        fn test_revoke_usage_on_sequence_matches_grant() {
            let sql = r"
                CREATE ROLE r;
                CREATE SEQUENCE my_seq;
                GRANT USAGE ON SEQUENCE my_seq TO r;
                REVOKE USAGE ON SEQUENCE my_seq FROM r;
            ";
            let db = ParserDB::parse(&PostgreSqlDialect {}, sql).expect("parse");
            assert_eq!(db.table_grants().count(), 0);
        }

        /// `grant_objects_inner_match` All-future-tables-in-schema arm.
        #[test]
        fn test_revoke_all_sequences_in_schema_matches_grant() {
            let sql = r"
                CREATE SCHEMA s;
                CREATE ROLE r;
                GRANT USAGE ON ALL SEQUENCES IN SCHEMA s TO r;
                REVOKE USAGE ON ALL SEQUENCES IN SCHEMA s FROM r;
            ";
            let db = ParserDB::parse(&PostgreSqlDialect {}, sql).expect("parse");
            assert_eq!(db.table_grants().count(), 0);
        }

        /// `grant_objects_inner_match` fallback arm (`(left, right) =>
        /// left == right`): a GRANT and REVOKE on the same simple
        /// pseudo-object that doesn't match a specific variant goes
        /// through the structural-equality arm.
        #[test]
        fn test_revoke_on_database_object_matches_grant() {
            let sql = r"
                CREATE ROLE r;
                GRANT CREATE ON DATABASE my_db TO r;
                REVOKE CREATE ON DATABASE my_db FROM r;
            ";
            let db = ParserDB::parse(&PostgreSqlDialect {}, sql).expect("parse");
            assert_eq!(db.table_grants().count(), 0);
        }

        /// `ColumnGrantLike::columns` per-action branches: a multi-action
        /// column grant (`INSERT (a), UPDATE (b), REFERENCES (c)`) surfaces
        /// the union of columns across all three arms in `columns()`.
        #[test]
        fn test_column_grant_columns_iterator_covers_all_action_arms() {
            use crate::traits::ColumnGrantLike;

            let sql = r"
                CREATE TABLE t (a INT, b INT, c INT);
                CREATE ROLE r;
                GRANT INSERT (a), UPDATE (b), REFERENCES (c) ON t TO r;
            ";
            let db = ParserDB::parse(&PostgreSqlDialect {}, sql).expect("parse");
            let table = db
                .table_by_target(TargetName::new("t", false), IdentifierCase::AsWritten)
                .expect("unambiguous lookup")
                .expect("table");

            // Iterate every column grant and call `.columns(table, &db)`.
            // This routes through the Insert/Update/References match
            // arms in `impls/sqlparser/grant.rs::columns`.
            let mut all_cols: Vec<&str> = Vec::new();
            for cg in db.column_grants() {
                for col in cg.columns(table, &db).expect("column grant columns") {
                    all_cols.push(col.column_name());
                }
            }
            all_cols.sort_unstable();
            all_cols.dedup();
            // The three actions reference three distinct columns.
            assert!(all_cols.contains(&"a"));
            assert!(all_cols.contains(&"b"));
            assert!(all_cols.contains(&"c"));
        }
    }

    mod foreign_key_target_validation {
        use sqlparser::dialect::PostgreSqlDialect;

        use super::*;

        /// A foreign key written inline on the column and one written as a
        /// table constraint are the same constraint, so they take the same
        /// path and answer alike. The inline spelling used to skip both target
        /// checks entirely.
        #[test]
        fn both_spellings_refuse_alike() {
            let inline = "CREATE TABLE child (pid INT REFERENCES parent(id));";
            let table_level =
                "CREATE TABLE child (pid INT, FOREIGN KEY (pid) REFERENCES parent(id));";

            for sql in [inline, table_level] {
                assert!(
                    matches!(
                        ParserDB::parse(&GenericDialect {}, sql),
                        Err(Error::ReferencedTableNotFoundForForeignKey { ref referenced_table, .. })
                            if referenced_table == "parent"
                    ),
                    "both spellings must refuse an absent target: {sql}"
                );
            }
        }

        #[test]
        fn column_option_reference_to_existing_target_is_accepted() {
            let sql = "
                CREATE TABLE parent (id INT PRIMARY KEY);
                CREATE TABLE child (id INT PRIMARY KEY, parent_id INT REFERENCES parent(id));
            ";
            assert!(ParserDB::parse(&GenericDialect {}, sql).is_ok());
        }

        #[test]
        fn table_constraint_reference_to_existing_target_is_accepted() {
            let sql = "
                CREATE TABLE parent (id INT PRIMARY KEY);
                CREATE TABLE child (
                    id INT PRIMARY KEY,
                    parent_id INT,
                    FOREIGN KEY (parent_id) REFERENCES parent(id)
                );
            ";
            assert!(ParserDB::parse(&GenericDialect {}, sql).is_ok());
        }

        #[test]
        fn reference_to_missing_table_is_refused_naming_target_and_host() {
            let sql = "
                CREATE TABLE child (id INT PRIMARY KEY, parent_id INT REFERENCES orders(id));
            ";
            match ParserDB::parse(&GenericDialect {}, sql) {
                Err(Error::ReferencedTableNotFoundForForeignKey {
                    referenced_table,
                    host_table,
                }) => {
                    assert_eq!(referenced_table, "orders");
                    assert_eq!(host_table, "child");
                }
                other => panic!("expected dangling-table error, got {other:?}"),
            }
        }

        #[test]
        fn reference_to_missing_column_is_refused_naming_column() {
            let sql = "
                CREATE TABLE parent (id INT PRIMARY KEY);
                CREATE TABLE child (id INT PRIMARY KEY, parent_id INT REFERENCES parent(missing));
            ";
            match ParserDB::parse(&GenericDialect {}, sql) {
                Err(Error::ReferencedColumnNotFoundForForeignKey {
                    referenced_column,
                    referenced_table,
                    host_table,
                }) => {
                    assert_eq!(referenced_column, "missing");
                    assert_eq!(referenced_table, "parent");
                    assert_eq!(host_table, "child");
                }
                other => panic!("expected dangling-column error, got {other:?}"),
            }
        }

        #[test]
        fn bare_and_public_qualified_targets_resolve_identically() {
            let bare = "
                CREATE TABLE public.parent (id INT PRIMARY KEY);
                CREATE TABLE public.child (id INT PRIMARY KEY, parent_id INT REFERENCES parent(id));
            ";
            let qualified = "
                CREATE TABLE public.parent (id INT PRIMARY KEY);
                CREATE TABLE public.child (
                    id INT PRIMARY KEY,
                    parent_id INT REFERENCES public.parent(id)
                );
            ";
            assert!(ParserDB::parse(&PostgreSqlDialect {}, bare).is_ok());
            assert!(ParserDB::parse(&PostgreSqlDialect {}, qualified).is_ok());
        }

        /// PostgreSQL refuses a reference to a table declared later, so this
        /// crate does too. Verified against a real server.
        #[test]
        fn forward_reference_is_refused() {
            let sql = "
                CREATE TABLE child (id INT PRIMARY KEY, parent_id INT REFERENCES parent(id));
                CREATE TABLE parent (id INT PRIMARY KEY);
            ";
            assert!(matches!(
                ParserDB::parse(&GenericDialect {}, sql),
                Err(Error::ReferencedTableNotFoundForForeignKey { .. })
            ));
        }

        /// A table may reference itself, which the database accepts, so the
        /// table being created counts as present while its own constraints are
        /// resolved.
        #[test]
        fn self_referential_reference_is_accepted() {
            let sql = "
                CREATE TABLE tree (
                    id INT PRIMARY KEY,
                    parent_id INT REFERENCES tree(id)
                );
            ";
            assert!(ParserDB::parse(&GenericDialect {}, sql).is_ok());
        }

        /// The read stops at the first dangling constraint in statement order,
        /// so the error names that one and not a later one.
        #[test]
        fn the_first_dangling_constraint_in_order_is_the_one_reported() {
            let sql = "
                CREATE TABLE a (id INT PRIMARY KEY, x INT REFERENCES missing_a(id));
                CREATE TABLE b (id INT PRIMARY KEY, y INT REFERENCES missing_b(id));
            ";
            match ParserDB::parse(&GenericDialect {}, sql) {
                Err(Error::ReferencedTableNotFoundForForeignKey { referenced_table, .. }) => {
                    assert_eq!(referenced_table, "missing_a");
                }
                other => panic!("expected dangling-table error, got {other:?}"),
            }
        }

        /// Without a unique key on the far side a child row could match more
        /// than one parent. PostgreSQL, MySQL 8 and SQLite all refuse it, each
        /// verified against a running server for the first two.
        #[test]
        fn a_target_column_with_nothing_unique_behind_it_is_refused() {
            let sql = "
                CREATE TABLE parent (id INT, tag TEXT);
                CREATE TABLE child (t TEXT REFERENCES parent(tag));
            ";
            match ParserDB::parse(&GenericDialect {}, sql) {
                Err(Error::ReferencedColumnsNotUniqueForForeignKey {
                    referenced_columns,
                    referenced_table,
                    host_table,
                }) => {
                    assert_eq!(referenced_columns, "tag");
                    assert_eq!(referenced_table, "parent");
                    assert_eq!(host_table, "child");
                }
                other => panic!("expected a missing-unique-key error, got {other:?}"),
            }
        }

        #[test]
        fn every_way_of_declaring_the_key_backs_the_target() {
            let inline_unique = "
                CREATE TABLE parent (id INT, tag TEXT UNIQUE);
                CREATE TABLE child (t TEXT REFERENCES parent(tag));
            ";
            let table_unique = "
                CREATE TABLE parent (id INT, tag TEXT, UNIQUE (tag));
                CREATE TABLE child (t TEXT REFERENCES parent(tag));
            ";
            let primary_key = "
                CREATE TABLE parent (tag TEXT PRIMARY KEY);
                CREATE TABLE child (t TEXT REFERENCES parent(tag));
            ";
            // A unique index is not on the table node at all, it arrives as its
            // own statement, and the database accepts it as the backing key.
            let unique_index = "
                CREATE TABLE parent (id INT, tag TEXT);
                CREATE UNIQUE INDEX parent_tag ON parent (tag);
                CREATE TABLE child (t TEXT REFERENCES parent(tag));
            ";
            // A plain index is not enough, which is what MySQL 8 also answers.
            let plain_index = "
                CREATE TABLE parent (id INT, tag TEXT);
                CREATE INDEX parent_tag ON parent (tag);
                CREATE TABLE child (t TEXT REFERENCES parent(tag));
            ";

            for sql in [inline_unique, table_unique, primary_key, unique_index] {
                assert!(
                    ParserDB::parse(&GenericDialect {}, sql).is_ok(),
                    "should be backed: {sql}"
                );
            }
            assert!(matches!(
                ParserDB::parse(&GenericDialect {}, plain_index),
                Err(Error::ReferencedColumnsNotUniqueForForeignKey { .. })
            ));
        }

        /// A partial unique index keeps the columns unique only among the rows
        /// its predicate admits, so it backs no foreign key, while a full
        /// unique index on the same columns still does. Verified against
        /// PostgreSQL 18.
        #[test]
        fn a_partial_unique_index_does_not_back_the_target() {
            let partial = "
                CREATE TABLE parent (id INT, live BOOL);
                CREATE UNIQUE INDEX parent_live ON parent (id) WHERE live;
                CREATE TABLE child (pid INT REFERENCES parent(id));
            ";
            let partial_and_full = "
                CREATE TABLE parent (id INT, live BOOL);
                CREATE UNIQUE INDEX parent_live ON parent (id) WHERE live;
                CREATE UNIQUE INDEX parent_id ON parent (id);
                CREATE TABLE child (pid INT REFERENCES parent(id));
            ";

            assert!(matches!(
                ParserDB::parse(&PostgreSqlDialect {}, partial),
                Err(Error::ReferencedColumnsNotUniqueForForeignKey {
                    referenced_columns,
                    referenced_table,
                    host_table,
                }) if referenced_columns == "id" && referenced_table == "parent" && host_table == "child"
            ));
            assert!(ParserDB::parse(&PostgreSqlDialect {}, partial_and_full).is_ok());
        }

        #[test]
        fn a_composite_key_is_matched_whole_and_not_in_part() {
            let whole = "
                CREATE TABLE parent (id1 INT, id2 INT, PRIMARY KEY (id1, id2));
                CREATE TABLE child (a INT, b INT, FOREIGN KEY (a, b) REFERENCES parent(id1, id2));
            ";
            // Order within the key does not matter, the set does.
            let reordered = "
                CREATE TABLE parent (id1 INT, id2 INT, PRIMARY KEY (id1, id2));
                CREATE TABLE child (a INT, b INT, FOREIGN KEY (a, b) REFERENCES parent(id2, id1));
            ";
            let part = "
                CREATE TABLE parent (id1 INT, id2 INT, PRIMARY KEY (id1, id2));
                CREATE TABLE child (a INT REFERENCES parent(id1));
            ";

            assert!(ParserDB::parse(&GenericDialect {}, whole).is_ok());
            assert!(ParserDB::parse(&GenericDialect {}, reordered).is_ok());
            assert!(matches!(
                ParserDB::parse(&GenericDialect {}, part),
                Err(Error::ReferencedColumnsNotUniqueForForeignKey { .. })
            ));
        }

        /// `REFERENCES parent` with no column list points at the primary key,
        /// so the target needs one, and a unique key declared beside it plays
        /// no part. Verified against PostgreSQL 18.
        #[test]
        fn a_reference_naming_no_column_needs_a_primary_key() {
            let with_pk = "
                CREATE TABLE parent (id INT PRIMARY KEY);
                CREATE TABLE child (pid INT REFERENCES parent);
            ";
            let unique_before_pk = "
                CREATE TABLE parent (a INT, b INT, id INT, UNIQUE (a, b), PRIMARY KEY (id));
                CREATE TABLE child (pid INT REFERENCES parent);
            ";
            let without_pk = "
                CREATE TABLE parent (id INT UNIQUE);
                CREATE TABLE child (pid INT REFERENCES parent);
            ";
            let only_table_unique = "
                CREATE TABLE parent (a INT, b INT, UNIQUE (a, b));
                CREATE TABLE child (x INT, y INT, FOREIGN KEY (x, y) REFERENCES parent);
            ";

            assert!(ParserDB::parse(&GenericDialect {}, with_pk).is_ok());
            assert!(ParserDB::parse(&GenericDialect {}, unique_before_pk).is_ok());
            for sql in [without_pk, only_table_unique] {
                assert!(
                    matches!(
                        ParserDB::parse(&GenericDialect {}, sql),
                        Err(Error::ReferencedColumnsNotUniqueForForeignKey { .. })
                    ),
                    "{sql}"
                );
            }
        }

        /// PostgreSQL pairs the host columns with the referenced ones by
        /// position, so it refuses a foreign key whose two lists differ in
        /// length, including a list left out to mean the primary key and a key
        /// added later by `ALTER TABLE`. Verified against PostgreSQL 18.
        #[test]
        fn host_and_referenced_column_counts_must_agree() {
            let composite = "CREATE TABLE owners (tenant TEXT, id TEXT, PRIMARY KEY (tenant, id));";
            let single = "CREATE TABLE owners (id TEXT PRIMARY KEY);";
            let accepted = [
                "CREATE TABLE links (tenant TEXT, owner TEXT,
                    FOREIGN KEY (tenant, owner) REFERENCES owners(tenant, id));",
                "CREATE TABLE links (tenant TEXT, owner TEXT,
                    FOREIGN KEY (tenant, owner) REFERENCES owners);",
            ];
            for links in accepted {
                let sql = format!("{composite}\n{links}");
                assert!(ParserDB::parse(&PostgreSqlDialect {}, &sql).is_ok(), "{sql}");
            }

            let refused = [
                (
                    composite,
                    "CREATE TABLE links (owner TEXT,
                    FOREIGN KEY (owner) REFERENCES owners(tenant, id));",
                    1,
                    2,
                ),
                (composite, "CREATE TABLE links (owner TEXT REFERENCES owners(tenant, id));", 1, 2),
                (composite, "CREATE TABLE links (owner TEXT REFERENCES owners);", 1, 2),
                (
                    single,
                    "CREATE TABLE links (tenant TEXT, owner TEXT,
                    FOREIGN KEY (tenant, owner) REFERENCES owners(id));",
                    2,
                    1,
                ),
                (
                    single,
                    "CREATE TABLE links (tenant TEXT, owner TEXT,
                    FOREIGN KEY (tenant, owner) REFERENCES owners);",
                    2,
                    1,
                ),
                (
                    single,
                    "CREATE TABLE links (tenant TEXT, owner TEXT);
                    ALTER TABLE links ADD CONSTRAINT links_owner
                    FOREIGN KEY (tenant, owner) REFERENCES owners(id);",
                    2,
                    1,
                ),
            ];
            for (owners, links, host_count, referenced_count) in refused {
                let sql = format!("{owners}\n{links}");
                match ParserDB::parse(&PostgreSqlDialect {}, &sql) {
                    Err(Error::ForeignKeyColumnCountMismatch {
                        host_table,
                        host_columns,
                        referenced_table,
                        referenced_columns,
                    }) => {
                        assert_eq!(host_table, "links", "{sql}");
                        assert_eq!(host_columns, host_count, "{sql}");
                        assert_eq!(referenced_table, "owners", "{sql}");
                        assert_eq!(referenced_columns, referenced_count, "{sql}");
                    }
                    other => panic!("expected a column-count mismatch for {sql}, got {other:?}"),
                }
            }
        }

        /// PostgreSQL looks for the unique key before it counts the columns,
        /// so a foreign key failing both reports the missing key.
        #[test]
        fn a_missing_unique_key_is_reported_before_a_count_mismatch() {
            let sql = "
                CREATE TABLE owners (id TEXT, tag TEXT);
                CREATE TABLE links (a TEXT, b TEXT, FOREIGN KEY (a, b) REFERENCES owners(tag));
            ";
            assert!(matches!(
                ParserDB::parse(&PostgreSqlDialect {}, sql),
                Err(Error::ReferencedColumnsNotUniqueForForeignKey { .. })
            ));
        }
    }

    mod primary_key_validation {
        use super::*;
        use crate::traits::ColumnLike;

        #[test]
        fn expression_primary_key_errors_instead_of_panicking() {
            match ParserDB::parse(
                &GenericDialect {},
                "CREATE TABLE t (a INT, b INT, PRIMARY KEY (a - b));",
            ) {
                Err(Error::InvalidPrimaryKey { table_name, reason, .. }) => {
                    assert_eq!(table_name, "t");
                    assert!(
                        reason.contains("a - b"),
                        "reason should name the offending expression"
                    );
                }
                other => panic!("expected InvalidPrimaryKey, got {other:?}"),
            }
        }

        #[test]
        fn function_call_primary_key_errors() {
            assert!(matches!(
                ParserDB::parse(
                    &GenericDialect {},
                    "CREATE TABLE t (a INT, PRIMARY KEY (LOWER(a)));"
                ),
                Err(Error::InvalidPrimaryKey { .. })
            ));
        }

        #[test]
        fn plain_column_primary_key_still_parses() {
            let db = ParserDB::parse(
                &GenericDialect {},
                "CREATE TABLE t (a INT, b INT, PRIMARY KEY (a, b));",
            )
            .expect("parse");
            let table = db
                .table_by_target(TargetName::new("t", false), IdentifierCase::AsWritten)
                .expect("unambiguous lookup")
                .expect("table t");
            let pk: Vec<&str> = table
                .primary_key_columns(&db)
                .expect("pk columns")
                .map(ColumnLike::column_name)
                .collect();
            assert_eq!(pk, vec!["a", "b"]);
        }
    }

    mod alter_table_constraints {
        use sqlparser::dialect::PostgreSqlDialect;

        use super::*;
        use crate::traits::{ColumnLike, ForeignKeyLike, IndexLike, PolicyLike};

        fn parse(sql: &str) -> ParserDB {
            ParserDB::parse(&PostgreSqlDialect {}, sql).expect("parse")
        }

        fn primary_key(db: &ParserDB, table_name: &str) -> Vec<String> {
            db.table_by_target(TargetName::new(table_name, false), IdentifierCase::AsWritten)
                .expect("unambiguous lookup")
                .expect("table")
                .primary_key_columns(db)
                .expect("pk columns")
                .map(|column| column.column_name().to_string())
                .collect()
        }

        fn unique_index_count(db: &ParserDB, table_name: &str) -> usize {
            db.table_by_target(TargetName::new(table_name, false), IdentifierCase::AsWritten)
                .expect("unambiguous lookup")
                .expect("table")
                .unique_indices(db)
                .expect("unique indices")
                .count()
        }

        fn foreign_key_count(db: &ParserDB, table_name: &str) -> usize {
            db.table_by_target(TargetName::new(table_name, false), IdentifierCase::AsWritten)
                .expect("unambiguous lookup")
                .expect("table")
                .foreign_keys(db)
                .expect("foreign keys")
                .count()
        }

        #[test]
        fn added_primary_key_answers_as_the_inline_one() {
            let inline = parse("CREATE TABLE t (id uuid PRIMARY KEY, o uuid);");
            let altered = parse(
                "CREATE TABLE t (id uuid NOT NULL, o uuid);
                 ALTER TABLE ONLY t ADD CONSTRAINT t_pkey PRIMARY KEY (id);",
            );

            assert_eq!(primary_key(&inline, "t"), primary_key(&altered, "t"));
            assert_eq!(primary_key(&altered, "t"), vec!["id".to_string()]);
            assert_eq!(unique_index_count(&inline, "t"), unique_index_count(&altered, "t"));
            assert_eq!(unique_index_count(&altered, "t"), 1);
        }

        #[test]
        fn unnamed_added_primary_key_is_applied() {
            let db = parse(
                "CREATE TABLE t (id uuid NOT NULL);
                 ALTER TABLE t ADD PRIMARY KEY (id);",
            );
            assert_eq!(primary_key(&db, "t"), vec!["id".to_string()]);
        }

        #[test]
        fn added_unique_constraint_registers_a_unique_index() {
            let db = parse(
                "CREATE TABLE t (id uuid NOT NULL);
                 ALTER TABLE ONLY t ADD CONSTRAINT t_id_key UNIQUE (id);",
            );
            assert_eq!(unique_index_count(&db, "t"), 1);
            assert!(primary_key(&db, "t").is_empty(), "UNIQUE alone is not a primary key");
        }

        #[test]
        fn schema_qualified_alter_table_applies_the_constraint() {
            let db = parse(
                "CREATE TABLE public.t (id uuid NOT NULL);
                 ALTER TABLE ONLY public.t ADD CONSTRAINT t_pkey PRIMARY KEY (id);",
            );
            let table = db
                .table_by_target(
                    TargetName::new("t", false).with_schema("public", false),
                    IdentifierCase::AsWritten,
                )
                .expect("unambiguous lookup")
                .expect("table");
            let pk: Vec<&str> = table
                .primary_key_columns(&db)
                .expect("pk columns")
                .map(ColumnLike::column_name)
                .collect();
            assert_eq!(pk, vec!["id"]);
        }

        #[test]
        fn added_foreign_key_resolves_a_later_declared_target() {
            let db = parse(
                "CREATE TABLE t (id uuid NOT NULL, o uuid);
                 CREATE TABLE u (id uuid PRIMARY KEY);
                 ALTER TABLE ONLY t ADD CONSTRAINT t_o_fkey FOREIGN KEY (o) REFERENCES u(id);",
            );
            assert_eq!(foreign_key_count(&db, "t"), 1);
            let table = db
                .table_by_target(TargetName::new("t", false), IdentifierCase::AsWritten)
                .expect("unambiguous lookup")
                .expect("table");
            let foreign_key = table
                .foreign_keys(&db)
                .expect("t is in this database")
                .next()
                .expect("the added key");
            assert_eq!(foreign_key.referenced_table_name().name(), "u");
        }

        #[test]
        fn added_check_constraint_is_registered() {
            let db = parse(
                "CREATE TABLE t (id INT NOT NULL);
                 ALTER TABLE t ADD CONSTRAINT t_id_positive CHECK (id > 0);",
            );
            let table = db
                .table_by_target(TargetName::new("t", false), IdentifierCase::AsWritten)
                .expect("unambiguous lookup")
                .expect("table");
            assert_eq!(table.check_constraints(&db).expect("check constraints").count(), 1);
        }

        #[test]
        fn altering_constraints_preserves_the_rest_of_the_table() {
            let db = parse(
                "CREATE TABLE t (id uuid NOT NULL, o uuid);
                 CREATE INDEX t_o_idx ON t (o);
                 ALTER TABLE t ENABLE ROW LEVEL SECURITY;
                 ALTER TABLE t FORCE ROW LEVEL SECURITY;
                 CREATE POLICY t_all ON t USING (true);
                 ALTER TABLE ONLY t ADD CONSTRAINT t_pkey PRIMARY KEY (id);",
            );
            let table = db
                .table_by_target(TargetName::new("t", false), IdentifierCase::AsWritten)
                .expect("unambiguous lookup")
                .expect("table");

            assert!(table.has_row_level_security(&db).expect("rls"));
            assert!(table.has_forced_row_level_security(&db).expect("forced rls"));

            let columns: Vec<&str> =
                table.columns(&db).expect("columns").map(ColumnLike::column_name).collect();
            assert_eq!(columns, vec!["id", "o"]);
            for column in table.columns(&db).expect("columns") {
                assert!(
                    db.column_metadata(column).is_some(),
                    "re-seated columns must stay findable in the database"
                );
            }

            let indices: Vec<_> = table.indices(&db).expect("indices").collect();
            assert_eq!(indices.len(), 1);
            for index in indices {
                assert_eq!(index.name(), Some("t_o_idx"));
                assert!(
                    db.index_metadata(index).is_some(),
                    "re-seated indexes must stay findable in the database"
                );
            }
            for unique_index in table.unique_indices(&db).expect("unique indices") {
                assert!(
                    db.unique_index_metadata(unique_index).is_some(),
                    "unique indexes must stay findable in the database"
                );
            }

            let policy = db.policies().next().expect("policy");
            assert_eq!(
                PolicyLike::table(policy, &db).expect("policy table").table_name(),
                "t",
                "a policy must still resolve the table it guards"
            );
        }

        #[test]
        fn dropping_a_constraint_undoes_it() {
            let db = parse(
                "CREATE TABLE u (id uuid NOT NULL, PRIMARY KEY (id));
                 CREATE TABLE t (id uuid NOT NULL, o uuid);
                 ALTER TABLE t ADD CONSTRAINT t_pkey PRIMARY KEY (id);
                 ALTER TABLE t ADD CONSTRAINT t_o_key UNIQUE (o);
                 ALTER TABLE t ADD CONSTRAINT t_o_fkey FOREIGN KEY (o) REFERENCES u(id);
                 ALTER TABLE t DROP CONSTRAINT t_o_fkey;
                 ALTER TABLE t DROP CONSTRAINT t_o_key;",
            );

            assert_eq!(foreign_key_count(&db, "t"), 0);
            assert_eq!(unique_index_count(&db, "t"), 1, "the primary key index survives");
            assert_eq!(primary_key(&db, "t"), vec!["id".to_string()]);

            let dropped_pk = parse(
                "CREATE TABLE t (id uuid NOT NULL);
                 ALTER TABLE t ADD CONSTRAINT t_pkey PRIMARY KEY (id);
                 ALTER TABLE t DROP CONSTRAINT t_pkey;",
            );
            assert_eq!(primary_key(&dropped_pk, "t"), Vec::<String>::new());
            assert_eq!(unique_index_count(&dropped_pk, "t"), 0);
        }

        #[test]
        fn dropping_an_undeclared_constraint_is_reported() {
            match ParserDB::parse(
                &PostgreSqlDialect {},
                "CREATE TABLE t (id uuid NOT NULL);
                 ALTER TABLE t DROP CONSTRAINT t_pkey;",
            ) {
                Err(Error::DropConstraintNotFound { table_name, constraint_name }) => {
                    assert_eq!(table_name, "t");
                    assert_eq!(constraint_name, "t_pkey");
                }
                other => panic!("expected DropConstraintNotFound, got {other:?}"),
            }

            let tolerated = parse(
                "CREATE TABLE t (id uuid NOT NULL);
                 ALTER TABLE t DROP CONSTRAINT IF EXISTS t_pkey;",
            );
            assert_eq!(primary_key(&tolerated, "t"), Vec::<String>::new());
        }

        #[test]
        fn altering_an_absent_table_is_reported() {
            match ParserDB::parse(
                &PostgreSqlDialect {},
                "ALTER TABLE ONLY t ADD CONSTRAINT t_pkey PRIMARY KEY (id);",
            ) {
                Err(Error::AlterTableNotFound { table_name }) => assert_eq!(table_name, "t"),
                other => panic!("expected AlterTableNotFound, got {other:?}"),
            }

            let tolerated = ParserDB::parse(
                &PostgreSqlDialect {},
                "ALTER TABLE IF EXISTS t ADD CONSTRAINT t_pkey PRIMARY KEY (id);",
            )
            .expect("IF EXISTS tolerates an absent table");
            assert!(
                tolerated
                    .table_by_target(TargetName::new("t", false), IdentifierCase::AsWritten)
                    .expect("unambiguous lookup")
                    .is_none()
            );
        }

        #[test]
        fn constraints_naming_an_undeclared_column_are_reported() {
            for sql in [
                "ALTER TABLE t ADD CONSTRAINT t_pkey PRIMARY KEY (missing);",
                "ALTER TABLE t ADD CONSTRAINT t_key UNIQUE (missing);",
            ] {
                let sql = format!("CREATE TABLE t (id uuid NOT NULL);\n{sql}");
                assert!(
                    matches!(
                        ParserDB::parse(&PostgreSqlDialect {}, &sql),
                        Err(Error::IdentifierLookupError(LookupError::ColumnNotFound {
                            ref table_name,
                            ref column_name,
                            ..
                        })) if table_name == "t" && column_name == "missing"
                    ),
                    "expected ColumnNotFound for `{sql}`"
                );
            }

            assert!(matches!(
                ParserDB::parse(
                    &PostgreSqlDialect {},
                    "CREATE TABLE u (id uuid PRIMARY KEY);
                     CREATE TABLE t (id uuid NOT NULL);
                     ALTER TABLE t ADD CONSTRAINT t_fkey FOREIGN KEY (missing) REFERENCES u(id);",
                ),
                Err(Error::HostColumnNotFoundForForeignKey { .. })
            ));

            assert!(matches!(
                ParserDB::parse(
                    &PostgreSqlDialect {},
                    "CREATE TABLE t (id uuid NOT NULL, o uuid);
                     ALTER TABLE t ADD CONSTRAINT t_fkey FOREIGN KEY (o) REFERENCES u(id);",
                ),
                Err(Error::ReferencedTableNotFoundForForeignKey { .. })
            ));
        }
    }
}
