//! A catalog implemented without the SQL parser, so the bodies the traits
//! carry for implementors reach a test.
//!
//! `GenericDB` overrides the faster ones, which leaves every inherited body it
//! replaces with no caller in this repository, and the library promises those
//! bodies to anybody describing a catalog from somewhere other than a parsed
//! script. The in-memory catalog here is that second implementor: it stores
//! plain strings, answers only what a catalog must answer, and inherits
//! everything else.
#![allow(clippy::expect_used)]

extern crate alloc;

use alloc::borrow::Cow;

use sql_traits::{
    errors::LookupError,
    prelude::*,
    structs::{ForeignTableSource, TargetName},
    traits::{
        ColumnCollation, TypeMatch, UserDefinedTypeKind, UserDefinedTypeLike, grant::GrantTarget,
    },
    utils::{identifier_resolution::SearchPath, scalar_family::ScalarFamily},
};
use sqlparser::{
    ast::{
        Action, ArgMode, ConstraintReferenceMatchKind, CreatePolicyCommand, CreatePolicyType,
        CreateRuleAction, CreateRuleEvent, Expr, FunctionBehavior, FunctionCalledOnNull,
        FunctionDefinitionSetParam, FunctionSecurity, GeneratedExpressionMode, Grantee, Owner,
        Query, ReferentialAction, Statement, TriggerEvent, TriggerObjectKind, TriggerPeriod,
    },
    dialect::GenericDialect,
    parser::Parser,
};

#[derive(Debug, Clone, Default)]
struct MemoryCatalog {
    catalog_name: String,
    dialect: MemoryDialect,
    tables: Vec<MemoryTable>,
    foreign_tables: Vec<MemoryTable>,
    columns: Vec<MemoryColumn>,
    schemas: Vec<MemorySchema>,
    views: Vec<MemoryView>,
    materialized_views: Vec<MemoryView>,
    sequences: Vec<MemorySequence>,
    indexes: Vec<MemoryIndex>,
    unique_indexes: Vec<MemoryUniqueIndex>,
    foreign_keys: Vec<MemoryForeignKey>,
    check_constraints: Vec<MemoryCheckConstraint>,
    functions: Vec<MemoryFunction>,
    casts: Option<Vec<MemoryCast>>,
    operators: Option<Vec<MemoryOperator>>,
    triggers: Vec<MemoryTrigger>,
    rules: Vec<MemoryRule>,
    extensions: Vec<MemoryExtension>,
    domains: Vec<MemoryDomain>,
    user_defined_types: Vec<MemoryUserDefinedType>,
    policies: Vec<MemoryPolicy>,
    roles: Vec<MemoryRole>,
    role_memberships: Vec<MemoryRoleMembership>,
    table_grants: Vec<MemoryTableGrant>,
    column_grants: Vec<MemoryColumnGrant>,
    /// Schemas an unqualified name resolves against, in order. Empty answers
    /// `public` alone, as the inherited body does.
    search_path: Vec<(String, bool)>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct MemoryDialect;

/// The collection a relation of [`MemoryCatalog`] sits in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum MemoryRelationKind {
    Table,
    ForeignTable,
    View,
    MaterializedView,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct MemoryTable {
    schema: Option<String>,
    schema_is_quoted: bool,
    name: String,
    name_is_quoted: bool,
    /// A key column the table does not declare, which a catalog read from a
    /// live server can hand back when the key and the column list disagree.
    undeclared_key_column: Option<MemoryColumn>,
    /// The server a foreign table reads through, absent for a table.
    foreign_source: Option<ForeignTableSource>,
    /// The table it names in an `INHERITS` list.
    parent: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct MemoryColumn {
    table_schema: Option<String>,
    table_name: String,
    name: String,
    name_is_quoted: bool,
    data_type: MemoryDataType,
    nullable: bool,
    primary_key: bool,
}

/// A declared type the catalog stores as its name alone.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct MemoryDataType(String);

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct MemorySchema {
    name: String,
    name_is_quoted: bool,
}

/// Never built by these tests: a catalog with no views still has to name the
/// type its views would have.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct MemoryView {
    schema: Option<String>,
    name: String,
    materialized: bool,
    definition: Query,
    declared_column_names: Vec<(String, bool)>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct MemorySequence {
    schema: Option<String>,
    name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct MemoryIndex {
    name: Option<String>,
    schema: Option<String>,
    table_name: String,
    expression: Expr,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct MemoryUniqueIndex(MemoryIndex);

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct MemoryForeignKey {
    name: Option<String>,
    host_table_name: String,
    referenced_table_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct MemoryCheckConstraint {
    table_name: String,
    expression: Expr,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct MemoryFunction {
    name: String,
    schema: Option<String>,
    argument_types: Vec<MemoryDataType>,
    language: Option<String>,
    /// The body text, where the catalog stores one.
    body: Option<String>,
    /// The `CREATE FUNCTION` statement the catalog prints for a body bound at
    /// creation, as `pg_get_functiondef` prints it.
    bound_definition: Option<String>,
    /// The names of the functions in the default schema a bound body reached,
    /// as `pg_depend` records them.
    bound_calls: Vec<String>,
    /// The path the function pins for its body, as `proconfig` holds it.
    search_path: Option<Vec<(String, bool)>>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct MemoryTrigger {
    name: String,
    table_name: String,
    /// The name of the function in the default schema the trigger executes.
    function_name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct MemoryRule {
    name: String,
    table_name: String,
    action: CreateRuleAction,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct MemoryExtension {
    name: String,
    schema: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct MemoryDomain {
    name: String,
    schema: Option<String>,
    data_type: MemoryDataType,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct MemoryUserDefinedType {
    name: String,
    schema: Option<String>,
    kind: UserDefinedTypeKind,
    /// The labels of an enum type in their sort order, empty for every other
    /// kind.
    labels: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct MemoryPolicy {
    name: String,
    table_name: String,
    command: CreatePolicyCommand,
    mode: CreatePolicyType,
    using: Option<Expr>,
    check: Option<Expr>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct MemoryRole {
    name: String,
    name_is_quoted: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct MemoryRoleMembership {
    role_name: String,
    member_name: String,
    set: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct MemoryTableGrant {
    table_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct MemoryColumnGrant {
    table_name: String,
    column_name: String,
    /// The privilege spelled with no column list, as a live catalog keeps
    /// one entry per column, or `None` for `ALL PRIVILEGES`.
    privilege: Option<Action>,
}

impl Metadata for MemoryCatalog {
    type Meta = ();
}

macro_rules! plain_metadata {
    ($($kind:ty),+ $(,)?) => {
        $(
            impl Metadata for $kind {
                type Meta = ();
            }
        )+
    };
}

plain_metadata!(
    MemoryTable,
    MemoryColumn,
    MemorySchema,
    MemoryView,
    MemorySequence,
    MemoryIndex,
    MemoryUniqueIndex,
    MemoryForeignKey,
    MemoryCheckConstraint,
    MemoryFunction,
    MemoryTrigger,
    MemoryRule,
    MemoryExtension,
    MemoryDomain,
    MemoryUserDefinedType,
    MemoryPolicy,
    MemoryRole,
    MemoryRoleMembership,
    MemoryTableGrant,
    MemoryColumnGrant,
);

impl DatabaseLike for MemoryCatalog {
    type Table = MemoryTable;
    type View = MemoryView;
    type MaterializedView = MemoryView;
    type Sequence = MemorySequence;
    type Column = MemoryColumn;
    type DataType = MemoryDataType;
    type Index = MemoryIndex;
    type MaterializedViewIndex = sql_traits::structs::Absent<Self>;
    type ForeignKey = MemoryForeignKey;
    type Function = MemoryFunction;
    type Operator = MemoryOperator;
    type Cast = MemoryCast;
    type UniqueIndex = MemoryUniqueIndex;
    type ExclusionIndex = MemoryIndex;
    type CheckConstraint = MemoryCheckConstraint;
    type Trigger = MemoryTrigger;
    type Rule = MemoryRule;
    type Extension = MemoryExtension;
    type Domain = MemoryDomain;
    type UserDefinedType = MemoryUserDefinedType;
    type Policy = MemoryPolicy;
    type Role = MemoryRole;
    type RoleMembership = MemoryRoleMembership;
    type TableGrant = MemoryTableGrant;
    type ColumnGrant = MemoryColumnGrant;
    type Schema = MemorySchema;
    type Dialect = MemoryDialect;
    /// Which collection holds the relation, and its position there, stable
    /// because nothing in this catalog renames or drops.
    type RelationId = (MemoryRelationKind, usize);
    type ColumnId = usize;

    fn dialect(&self) -> &Self::Dialect {
        &self.dialect
    }

    fn casts(&self) -> Option<impl Iterator<Item = &Self::Cast>> {
        self.casts.as_ref().map(|casts| casts.iter())
    }

    fn operators(&self) -> Option<impl Iterator<Item = &Self::Operator>> {
        self.operators.as_ref().map(|operators| operators.iter())
    }

    fn written_data_type<'a, S: AsRef<str>>(
        &'a self,
        written: &'a sqlparser::ast::DataType,
        _search_path: &[(S, bool)],
    ) -> Cow<'a, Self::DataType> {
        Cow::Owned(MemoryDataType(written.to_string()))
    }

    fn catalog_name(&self) -> &str {
        &self.catalog_name
    }

    fn number_of_tables(&self) -> usize {
        self.tables.len()
    }

    fn search_path(&self) -> impl Iterator<Item = (&str, bool)> {
        self.search_path
            .iter()
            .map(|(name, quoted)| (name.as_str(), *quoted))
            .chain(core::iter::once(("public", false)).filter(|_| self.search_path.is_empty()))
    }

    fn tables(&self) -> impl Iterator<Item = &Self::Table> {
        self.tables.iter()
    }

    fn foreign_tables(&self) -> impl Iterator<Item = &Self::Table> {
        self.foreign_tables.iter()
    }

    fn triggers(&self) -> impl Iterator<Item = &Self::Trigger> {
        self.triggers.iter()
    }

    fn rules(&self) -> impl Iterator<Item = &Self::Rule> {
        self.rules.iter()
    }

    fn extensions(&self) -> impl Iterator<Item = &Self::Extension> {
        self.extensions.iter()
    }

    fn domains(&self) -> impl Iterator<Item = &Self::Domain> {
        self.domains.iter()
    }

    fn user_defined_types(&self) -> impl Iterator<Item = &Self::UserDefinedType> {
        self.user_defined_types.iter()
    }

    fn indexes(&self) -> impl Iterator<Item = &Self::Index> {
        self.indexes.iter()
    }

    fn materialized_view_indexes(&self) -> impl Iterator<Item = &Self::MaterializedViewIndex> {
        core::iter::empty()
    }

    fn functions(&self) -> impl Iterator<Item = &Self::Function> {
        self.functions.iter()
    }

    fn views(&self) -> impl Iterator<Item = &Self::View> {
        self.views.iter()
    }

    fn materialized_views(&self) -> impl Iterator<Item = &Self::MaterializedView> {
        self.materialized_views.iter()
    }

    fn sequences(&self) -> impl Iterator<Item = &Self::Sequence> {
        self.sequences.iter()
    }

    fn table_id(&self, table: &Self::Table) -> Option<usize> {
        self.tables.iter().position(|candidate| candidate == table)
    }

    fn table_identity(&self, table: &Self::Table) -> Option<Self::RelationId> {
        self.table_id(table).map(|position| (MemoryRelationKind::Table, position)).or_else(|| {
            self.foreign_tables
                .iter()
                .position(|candidate| candidate == table)
                .map(|position| (MemoryRelationKind::ForeignTable, position))
        })
    }

    fn view_identity(&self, view: &Self::View) -> Option<Self::RelationId> {
        self.views
            .iter()
            .position(|candidate| candidate == view)
            .map(|position| (MemoryRelationKind::View, position))
    }

    fn materialized_view_identity(
        &self,
        view: &Self::MaterializedView,
    ) -> Option<Self::RelationId> {
        self.materialized_views
            .iter()
            .position(|candidate| candidate == view)
            .map(|position| (MemoryRelationKind::MaterializedView, position))
    }

    fn column_identity(&self, column: &Self::Column) -> Option<Self::ColumnId> {
        self.columns.iter().position(|candidate| candidate == column)
    }

    fn policies(&self) -> impl Iterator<Item = &Self::Policy> {
        self.policies.iter()
    }

    fn roles(&self) -> impl Iterator<Item = &Self::Role> {
        self.roles.iter()
    }

    fn role_memberships(&self) -> impl Iterator<Item = &Self::RoleMembership> {
        self.role_memberships.iter()
    }

    fn role_settings(&self) -> impl Iterator<Item = &RoleSetting> {
        core::iter::empty()
    }

    fn table_grants(&self) -> impl Iterator<Item = &Self::TableGrant> {
        self.table_grants.iter()
    }

    fn column_grants(&self) -> impl Iterator<Item = &Self::ColumnGrant> {
        self.column_grants.iter()
    }

    fn schemas(&self) -> impl Iterator<Item = &Self::Schema> {
        self.schemas.iter()
    }
}

impl DialectLike for MemoryDialect {
    type DB = MemoryCatalog;
    type Match = TypeMatch;

    fn is_bool(&self, database: &Self::DB, column: &MemoryColumn) -> Self::Match {
        if column.data_type(database).name(database).eq_ignore_ascii_case("boolean") {
            TypeMatch::Yes
        } else {
            TypeMatch::No
        }
    }

    fn is_uuid(&self, database: &Self::DB, column: &MemoryColumn) -> Self::Match {
        if column.data_type(database).name(database).eq_ignore_ascii_case("uuid") {
            TypeMatch::Yes
        } else {
            TypeMatch::No
        }
    }

    fn sqlparser_dialect(&self) -> &dyn ParserDialect<Self::DB> {
        &GenericDialect {}
    }
}

impl DataTypeLike for MemoryDataType {
    type DB = MemoryCatalog;

    fn name<'db>(&'db self, _database: &'db Self::DB) -> Cow<'db, str> {
        Cow::Borrowed(&self.0)
    }

    fn numeric_precision(&self, _database: &Self::DB) -> Option<u64> {
        None
    }

    fn is_unsigned(&self, database: &Self::DB) -> Option<bool> {
        matches!(
            self.scalar_family(database),
            Some(ScalarFamily::Int | ScalarFamily::Float | ScalarFamily::Decimal)
        )
        .then_some(false)
    }

    fn max_binary_length(&self, _database: &Self::DB) -> Option<u64> {
        None
    }

    fn max_bit_length(&self, _database: &Self::DB) -> Option<u64> {
        None
    }

    fn character_length_unit(&self, _database: &Self::DB) -> Option<CharacterLengthUnit> {
        None
    }

    fn time_zone<'db>(&'db self, _database: &'db Self::DB) -> Option<&'db str> {
        None
    }

    fn send_function(&self, _database: &Self::DB) -> Option<bool> {
        None
    }

    fn admits_null(&self, _database: &Self::DB) -> bool {
        true
    }

    fn range_subtype<'db>(&'db self, _database: &'db Self::DB) -> Option<&'db Self> {
        None
    }

    fn structure_kind(&self, _database: &Self::DB) -> Option<StructureKind> {
        None
    }

    fn structured_fields<'db>(
        &'db self,
        _database: &'db Self::DB,
    ) -> Option<impl Iterator<Item = StructuredField<'db, Self>>> {
        None::<core::iter::Empty<StructuredField<'db, Self>>>
    }

    fn map_entry<'db>(&'db self, _database: &'db Self::DB) -> Option<MapEntry<'db, Self>> {
        None
    }

    fn enumeration<'db>(
        &'db self,
        _database: &'db Self::DB,
    ) -> Option<Enumeration<impl Iterator<Item = EnumerationMember<'db>>>> {
        None::<Enumeration<core::iter::Empty<EnumerationMember<'db>>>>
    }

    fn array_dimension_declarations<'db>(
        &'db self,
        _database: &'db Self::DB,
    ) -> Option<impl Iterator<Item = ArrayDimension>> {
        None::<core::iter::Empty<ArrayDimension>>
    }

    fn enforces_array_dimensions(&self, _database: &Self::DB) -> Option<bool> {
        None
    }
}

impl TableLike for MemoryTable {
    type DB = MemoryCatalog;

    fn table_name(&self) -> &str {
        &self.name
    }

    fn table_name_is_quoted(&self) -> bool {
        self.name_is_quoted
    }

    fn table_schema(&self) -> Option<&str> {
        self.schema.as_deref()
    }

    fn table_schema_is_quoted(&self) -> bool {
        self.schema_is_quoted
    }

    fn table_doc<'db>(&'db self, _database: &'db Self::DB) -> Result<Option<&'db str>, LookupError>
    where
        Self: 'db,
    {
        Ok(None)
    }

    fn columns<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<impl Iterator<Item = &'db MemoryColumn>, LookupError>
    where
        Self: 'db,
    {
        Ok(database
            .columns
            .iter()
            .filter(|column| column.table_name == self.name && column.table_schema == self.schema))
    }

    fn local_columns<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<impl Iterator<Item = &'db MemoryColumn>, LookupError>
    where
        Self: 'db,
    {
        self.columns(database)
    }

    fn inherits_from<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<impl Iterator<Item = &'db MemoryTable>, LookupError>
    where
        Self: 'db,
    {
        Ok(database.tables.iter().filter(|table| self.parent.as_ref() == Some(&table.name)))
    }

    fn partition_root<'db>(
        &'db self,
        _database: &'db Self::DB,
    ) -> Result<Option<&'db MemoryTable>, LookupError>
    where
        Self: 'db,
    {
        Ok(None)
    }

    fn of_type<'db>(
        &'db self,
        _database: &'db Self::DB,
    ) -> Result<Option<&'db MemoryUserDefinedType>, LookupError>
    where
        Self: 'db,
    {
        Ok(None)
    }

    fn partition_strategy(&self) -> Option<PartitionStrategy> {
        None
    }

    fn partition_bound(&self) -> Option<PartitionBound> {
        None
    }

    fn is_unlogged(&self) -> bool {
        false
    }

    fn storage_parameters(&self) -> impl Iterator<Item = (Cow<'_, str>, Cow<'_, str>)> {
        std::iter::empty()
    }

    fn toast_storage_parameters(&self) -> impl Iterator<Item = (Cow<'_, str>, Cow<'_, str>)> {
        std::iter::empty()
    }

    fn foreign_source<'db>(
        &self,
        database: &'db Self::DB,
    ) -> Result<Option<&'db ForeignTableSource>, LookupError> {
        Ok(database
            .foreign_tables
            .iter()
            .find(|candidate| *candidate == self)
            .and_then(|table| table.foreign_source.as_ref()))
    }

    fn primary_key_columns<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<impl Iterator<Item = &'db MemoryColumn>, LookupError>
    where
        Self: 'db,
    {
        Ok(self
            .columns(database)?
            .filter(|column| column.primary_key)
            .chain(self.undeclared_key_column.as_ref()))
    }

    fn check_constraints<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<impl Iterator<Item = &'db MemoryCheckConstraint>, LookupError>
    where
        Self: 'db,
    {
        Ok(database
            .check_constraints
            .iter()
            .filter(|constraint| constraint.table_name == self.name))
    }

    fn indices<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<impl Iterator<Item = &'db MemoryIndex>, LookupError>
    where
        Self: 'db,
    {
        Ok(database.indexes.iter().filter(|index| index.table_name == self.name))
    }

    fn unique_indices<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<impl Iterator<Item = &'db MemoryUniqueIndex>, LookupError>
    where
        Self: 'db,
    {
        Ok(database.unique_indexes.iter().filter(|index| index.0.table_name == self.name))
    }

    fn exclusion_indices<'db>(
        &'db self,
        _database: &'db Self::DB,
    ) -> Result<impl Iterator<Item = &'db MemoryIndex>, LookupError>
    where
        Self: 'db,
    {
        Ok(core::iter::empty())
    }

    fn foreign_keys<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<impl Iterator<Item = &'db MemoryForeignKey>, LookupError>
    where
        Self: 'db,
    {
        Ok(database.foreign_keys.iter().filter(|key| key.host_table_name == self.name))
    }

    fn has_row_level_security(&self, database: &Self::DB) -> Result<bool, LookupError> {
        Ok(database.policies.iter().any(|policy| policy.table_name == self.name))
    }

    fn has_forced_row_level_security(&self, _database: &Self::DB) -> Result<bool, LookupError> {
        Ok(false)
    }

    fn replica_identity<'db>(
        &'db self,
        _database: &'db Self::DB,
    ) -> Result<ReplicaIdentity<'db, Self::DB>, LookupError>
    where
        Self: 'db,
    {
        Ok(ReplicaIdentity::Default)
    }

    fn owner<'db>(&self, _database: &'db Self::DB) -> Result<Option<&'db str>, LookupError> {
        Ok(None)
    }

    /// This catalog records no extension membership.
    fn extension<'db>(
        &self,
        _database: &'db Self::DB,
    ) -> Result<Option<&'db MemoryExtension>, LookupError> {
        Ok(None)
    }

    fn extension_privileges<'db>(
        &'db self,
        _database: &'db Self::DB,
    ) -> Result<impl Iterator<Item = ExtensionGrant<'db>>, LookupError> {
        Ok(core::iter::empty())
    }

    /// This catalog records no owner, so no entry of the owner's is kept.
    fn owner_privileges<'db>(
        &'db self,
        _database: &'db Self::DB,
    ) -> Result<impl Iterator<Item = &'db sqlparser::ast::Action>, LookupError> {
        Ok(core::iter::empty())
    }

    /// This catalog holds every grant, so what no grant gives is withheld.
    fn possible_privileges<'db>(
        &'db self,
        role: impl Into<ActingRole<'db, <Self::DB as DatabaseLike>::Role>>,
        database: &'db Self::DB,
    ) -> Result<TablePrivileges<&'db <Self::DB as DatabaseLike>::Column>, LookupError>
    where
        Self: 'db,
    {
        self.privileges(role, database)
    }
}

impl ColumnLike for MemoryColumn {
    type DB = MemoryCatalog;

    fn column_name(&self) -> &str {
        &self.name
    }

    fn column_name_is_quoted(&self) -> bool {
        self.name_is_quoted
    }

    fn column_doc<'db>(&'db self, _database: &'db Self::DB) -> Result<Option<&'db str>, LookupError>
    where
        Self: 'db,
    {
        Ok(None)
    }

    fn data_type<'db>(&'db self, _database: &'db Self::DB) -> &'db MemoryDataType {
        &self.data_type
    }

    fn collation<'db>(
        &'db self,
        _database: &'db Self::DB,
    ) -> Result<ColumnCollation<'db>, LookupError> {
        Ok(ColumnCollation::DatabaseDefault)
    }

    fn created_from_query<'db>(
        &'db self,
        _database: &'db Self::DB,
    ) -> Option<CreatedFromQuery<'db, Self::DB>> {
        None
    }

    fn identity_generation(&self, _database: &Self::DB) -> Option<IdentityGeneration> {
        None
    }

    fn is_serial(&self, _database: &Self::DB) -> bool {
        false
    }

    fn is_nullable(&self, _database: &Self::DB) -> Result<bool, LookupError> {
        Ok(self.nullable)
    }

    /// This catalog keeps no names for its `NOT NULL` constraints.
    fn not_null_constraint_name<'db>(
        &'db self,
        _database: &'db Self::DB,
    ) -> Result<Option<Cow<'db, str>>, LookupError> {
        Ok(None)
    }

    fn not_null_constraint_doc<'db>(
        &'db self,
        _database: &'db Self::DB,
    ) -> Result<Option<&'db str>, LookupError>
    where
        Self: 'db,
    {
        Ok(None)
    }

    fn default_expression(&self) -> Option<&Expr> {
        None
    }

    /// A column of this catalog has no default, so it draws from nothing.
    fn drawn_sequences<'db>(
        &'db self,
        _database: &'db Self::DB,
    ) -> impl Iterator<Item = &'db <Self::DB as DatabaseLike>::Sequence> + 'db {
        core::iter::empty()
    }

    /// This catalog holds no sequence.
    fn identity_sequence<'db>(
        &'db self,
        _database: &'db Self::DB,
    ) -> Option<&'db <Self::DB as DatabaseLike>::Sequence> {
        None
    }

    fn generation_expression(&self) -> Option<&Expr> {
        None
    }

    fn generation_storage(&self, _database: &Self::DB) -> Option<GeneratedExpressionMode> {
        None
    }

    fn functions_reached_by<'db, 'call>(
        &'db self,
        call: impl Into<WrittenCall<'call>>,
        _database: &'db Self::DB,
    ) -> Result<impl Iterator<Item = &'db MemoryFunction> + 'db, LookupError> {
        // The column holds no expression, so no call is one of its nodes.
        Err::<core::iter::Empty<_>, _>(LookupError::CallNotInExpression {
            call: call.into().to_string(),
        })
    }

    fn foreign_options(&self) -> impl Iterator<Item = (std::borrow::Cow<'_, str>, &str)> {
        core::iter::empty()
    }

    fn table<'db>(&'db self, database: &'db Self::DB) -> &'db MemoryTable
    where
        Self: 'db,
    {
        database
            .tables
            .iter()
            .find(|table| table.name == self.table_name && table.schema == self.table_schema)
            .expect("every column of this catalog belongs to one of its tables")
    }
}

impl SchemaLike for MemorySchema {
    type DB = MemoryCatalog;

    fn name(&self) -> &str {
        &self.name
    }

    fn name_is_quoted(&self) -> bool {
        self.name_is_quoted
    }

    fn authorization(&self) -> Option<&str> {
        None
    }

    /// This catalog records no privileges, so its schemas hold only the
    /// owner's entry a created schema starts with.
    fn public_holds_usage(&self) -> bool {
        false
    }

    fn owner_holds_usage(&self) -> bool {
        true
    }
}

impl ViewLike for MemoryView {
    type DB = MemoryCatalog;

    fn view_name(&self) -> &str {
        &self.name
    }

    fn view_schema(&self) -> Option<&str> {
        self.schema.as_deref()
    }

    fn is_materialized(&self) -> bool {
        self.materialized
    }

    fn definition(&self) -> &Query {
        &self.definition
    }

    fn declared_column_names(&self) -> &[(String, bool)] {
        &self.declared_column_names
    }

    fn owner<'db>(&self, _database: &'db Self::DB) -> Result<Option<&'db str>, LookupError> {
        Ok(None)
    }

    fn view_doc<'db>(&self, _database: &'db Self::DB) -> Result<Option<&'db str>, LookupError> {
        Ok(None)
    }

    /// This catalog records no extension membership.
    fn extension<'db>(
        &self,
        _database: &'db Self::DB,
    ) -> Result<Option<&'db MemoryExtension>, LookupError> {
        Ok(None)
    }

    fn extension_privileges<'db>(
        &'db self,
        _database: &'db Self::DB,
    ) -> Result<impl Iterator<Item = ExtensionGrant<'db>>, LookupError> {
        Ok(core::iter::empty())
    }

    fn owner_privileges<'db>(
        &'db self,
        _database: &'db Self::DB,
    ) -> Result<impl Iterator<Item = &'db Action>, LookupError> {
        Ok(core::iter::empty())
    }
}

impl SequenceLike for MemorySequence {
    type DB = MemoryCatalog;

    fn sequence_name(&self) -> &str {
        &self.name
    }

    fn sequence_doc<'db>(&self, _database: &'db Self::DB) -> Result<Option<&'db str>, LookupError> {
        Ok(None)
    }

    fn sequence_schema(&self) -> Option<&str> {
        self.schema.as_deref()
    }

    /// Every sequence this catalog holds counts with PostgreSQL's defaults.
    fn parameters(&self) -> SequenceParameters {
        SequenceParameters::new(SequenceType::BigInt, 1, 1, i64::MAX, 1, 1, false)
            .expect("PostgreSQL's defaults are valid parameters")
    }

    fn owner<'db>(
        &'db self,
        _database: &'db Self::DB,
    ) -> Result<Option<SequenceOwner<'db, Self::DB>>, LookupError>
    where
        Self: 'db,
    {
        Ok(None)
    }

    fn origin(&self) -> SequenceOrigin {
        SequenceOrigin::Declared
    }

    /// This catalog records no owner, so no entry of the owner's is kept.
    fn authorization(&self) -> Option<&str> {
        None
    }

    fn authorization_privileges(&self) -> impl Iterator<Item = &Action> {
        core::iter::empty()
    }
}

impl IndexLike for MemoryIndex {
    type DB = MemoryCatalog;

    /// Memory indexes carry no documentation.
    fn index_doc<'db>(&self, _: &'db Self::DB) -> Result<Option<&'db str>, LookupError> {
        Ok(None)
    }

    fn name(&self) -> Option<&str> {
        self.name.as_deref()
    }

    /// A plain index backs no constraint.
    fn constraint_name<'db>(
        &'db self,
        _database: &'db Self::DB,
    ) -> Result<Option<Cow<'db, str>>, LookupError> {
        Ok(None)
    }

    fn constraint_doc<'db>(
        &'db self,
        _database: &'db Self::DB,
    ) -> Result<Option<&'db str>, LookupError>
    where
        Self: 'db,
    {
        Ok(None)
    }

    fn schema(&self) -> Option<&str> {
        self.schema.as_deref()
    }

    fn expression<'db>(&'db self, _database: &'db Self::DB) -> Result<&'db Expr, LookupError>
    where
        Self: 'db,
    {
        Ok(&self.expression)
    }

    fn relation<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<Relation<'db, Self::DB>, LookupError>
    where
        Self: 'db,
    {
        Ok(Relation::Table(TableIndexLike::table(self, database)))
    }

    fn is_unique(&self) -> bool {
        false
    }

    fn functions_reached_by<'db, 'call>(
        &'db self,
        call: impl Into<WrittenCall<'call>>,
        _database: &'db Self::DB,
    ) -> Result<impl Iterator<Item = &'db MemoryFunction> + 'db, LookupError> {
        // The key names a column alone, so no call is one of its nodes.
        Err::<core::iter::Empty<_>, _>(LookupError::CallNotInExpression {
            call: call.into().to_string(),
        })
    }
}

impl TableIndexLike for MemoryIndex {
    fn table<'db>(&'db self, database: &'db Self::DB) -> &'db MemoryTable
    where
        Self: 'db,
    {
        database
            .tables
            .iter()
            .find(|table| table.name == self.table_name)
            .expect("every index of this catalog belongs to one of its tables")
    }

    fn deferral(&self, _database: &Self::DB) -> ConstraintDeferral {
        ConstraintDeferral::NotDeferrable
    }
}

impl IndexLike for MemoryUniqueIndex {
    type DB = MemoryCatalog;

    /// Memory indexes carry no documentation.
    fn index_doc<'db>(&self, _: &'db Self::DB) -> Result<Option<&'db str>, LookupError> {
        Ok(None)
    }

    fn name(&self) -> Option<&str> {
        self.0.name.as_deref()
    }

    fn constraint_name<'db>(
        &'db self,
        _database: &'db Self::DB,
    ) -> Result<Option<Cow<'db, str>>, LookupError> {
        Ok(self.0.name.as_deref().map(Cow::Borrowed))
    }

    fn constraint_doc<'db>(
        &'db self,
        _database: &'db Self::DB,
    ) -> Result<Option<&'db str>, LookupError>
    where
        Self: 'db,
    {
        Ok(None)
    }

    fn schema(&self) -> Option<&str> {
        self.0.schema.as_deref()
    }

    fn expression<'db>(&'db self, database: &'db Self::DB) -> Result<&'db Expr, LookupError>
    where
        Self: 'db,
    {
        self.0.expression(database)
    }

    fn relation<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<Relation<'db, Self::DB>, LookupError>
    where
        Self: 'db,
    {
        self.0.relation(database)
    }

    fn is_unique(&self) -> bool {
        true
    }

    fn functions_reached_by<'db, 'call>(
        &'db self,
        call: impl Into<WrittenCall<'call>>,
        database: &'db Self::DB,
    ) -> Result<impl Iterator<Item = &'db MemoryFunction> + 'db, LookupError> {
        self.0.functions_reached_by(call, database)
    }
}

impl TableIndexLike for MemoryUniqueIndex {
    fn table<'db>(&'db self, database: &'db Self::DB) -> &'db MemoryTable
    where
        Self: 'db,
    {
        TableIndexLike::table(&self.0, database)
    }

    fn deferral(&self, database: &Self::DB) -> ConstraintDeferral {
        self.0.deferral(database)
    }
}

impl ForeignKeyLike for MemoryForeignKey {
    type DB = MemoryCatalog;

    fn foreign_key_name(&self) -> Option<&str> {
        self.name.as_deref()
    }

    fn constraint_name<'db>(
        &'db self,
        _database: &'db Self::DB,
    ) -> Result<Option<Cow<'db, str>>, LookupError> {
        Ok(self.name.as_deref().map(Cow::Borrowed))
    }

    fn creation_order(&self, database: &Self::DB) -> Result<u64, LookupError> {
        let position = database
            .foreign_keys
            .iter()
            .position(|key| key == self)
            .expect("the catalog holds the key");
        Ok(u64::try_from(position).expect("a position fits in 64 bits"))
    }

    fn constraint_doc<'db>(
        &'db self,
        _database: &'db Self::DB,
    ) -> Result<Option<&'db str>, LookupError>
    where
        Self: 'db,
    {
        Ok(None)
    }

    fn on_delete(&self, _database: &Self::DB) -> ReferentialAction {
        ReferentialAction::NoAction
    }

    fn on_update(&self, _database: &Self::DB) -> ReferentialAction {
        ReferentialAction::NoAction
    }

    fn host_table<'db>(&'db self, database: &'db Self::DB) -> &'db MemoryTable
    where
        Self: 'db,
    {
        database
            .tables
            .iter()
            .find(|table| table.name == self.host_table_name)
            .expect("every foreign key of this catalog is declared on one of its tables")
    }

    fn referenced_table<'db>(
        &self,
        database: &'db Self::DB,
    ) -> Result<&'db MemoryTable, LookupError> {
        database
            .tables
            .iter()
            .find(|table| table.name == self.referenced_table_name)
            .ok_or(LookupError::TableNotFound { object_name: self.referenced_table_name.clone() })
    }

    fn referenced_table_name(&self) -> TargetName<'_> {
        TargetName::new(&self.referenced_table_name, false)
    }

    fn referenced_column_names(&self) -> impl Iterator<Item = (&str, bool)> {
        core::iter::empty()
    }

    fn host_columns<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<impl Iterator<Item = &'db MemoryColumn>, LookupError>
    where
        Self: 'db,
    {
        self.host_table(database).primary_key_columns(database)
    }

    fn match_kind(&self, _database: &Self::DB) -> ConstraintReferenceMatchKind {
        ConstraintReferenceMatchKind::Simple
    }

    fn deferral(&self, _database: &Self::DB) -> ConstraintDeferral {
        ConstraintDeferral::NotDeferrable
    }

    fn referenced_columns<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<impl Iterator<Item = &'db MemoryColumn>, LookupError>
    where
        Self: 'db,
    {
        self.referenced_table(database)?.primary_key_columns(database)
    }
}

impl CheckConstraintLike for MemoryCheckConstraint {
    type DB = MemoryCatalog;

    /// This catalog keeps no names for its checks.
    fn constraint_name<'db>(
        &'db self,
        _database: &'db Self::DB,
    ) -> Result<Option<Cow<'db, str>>, LookupError> {
        Ok(None)
    }

    fn constraint_doc<'db>(
        &'db self,
        _database: &'db Self::DB,
    ) -> Result<Option<&'db str>, LookupError>
    where
        Self: 'db,
    {
        Ok(None)
    }

    fn expression<'db>(&'db self, _database: &'db Self::DB) -> &'db Expr {
        &self.expression
    }

    fn table<'db>(&'db self, database: &'db Self::DB) -> Result<&'db MemoryTable, LookupError> {
        database
            .tables
            .iter()
            .find(|table| table.name == self.table_name)
            .ok_or(LookupError::TableNotFound { object_name: self.table_name.clone() })
    }

    fn columns<'db>(
        &'db self,
        _database: &'db Self::DB,
    ) -> Result<impl Iterator<Item = &'db MemoryColumn>, LookupError> {
        Ok(core::iter::empty())
    }

    fn functions<'db>(
        &'db self,
        _database: &'db Self::DB,
    ) -> Result<impl Iterator<Item = &'db MemoryFunction> + 'db, LookupError> {
        Ok(core::iter::empty())
    }

    fn functions_reached_by<'db, 'call>(
        &'db self,
        _call: impl Into<WrittenCall<'call>>,
        _database: &'db Self::DB,
    ) -> Result<impl Iterator<Item = &'db MemoryFunction> + 'db, LookupError> {
        Ok(core::iter::empty())
    }
}

impl FunctionLike for MemoryFunction {
    type DB = MemoryCatalog;

    fn name(&self) -> &str {
        &self.name
    }

    fn target_name(&self) -> TargetName<'_> {
        let target = TargetName::new(&self.name, false);
        match self.schema.as_deref() {
            Some(schema) => target.with_schema(schema, false),
            None => target,
        }
    }

    fn argument_types<'db>(
        &'db self,
        _database: &'db Self::DB,
    ) -> impl Iterator<Item = &'db MemoryDataType> {
        self.argument_types.iter()
    }

    fn argument_names<'db>(
        &'db self,
        _database: &'db Self::DB,
    ) -> impl Iterator<Item = Option<TargetName<'db>>> {
        core::iter::empty()
    }

    fn return_type_name<'db>(&'db self, _database: &'db Self::DB) -> Option<Cow<'db, str>> {
        None
    }

    fn return_type<'db>(&'db self, _database: &'db Self::DB) -> Option<&'db MemoryDataType> {
        None
    }

    fn returns_set(&self) -> bool {
        false
    }

    fn estimated_rows(&self) -> Option<f32> {
        None
    }

    fn argument_modes(&self) -> impl Iterator<Item = ArgMode> {
        self.argument_types.iter().map(|_| ArgMode::In)
    }

    fn returned_columns<'db>(
        &'db self,
        _database: &'db Self::DB,
    ) -> impl Iterator<Item = (TargetName<'db>, &'db MemoryDataType)> {
        core::iter::empty()
    }

    fn argument_default_count(&self) -> usize {
        0
    }

    fn argument_defaults(&self) -> impl Iterator<Item = Option<&Expr>> {
        self.argument_types.iter().map(|_| None)
    }

    fn result_type_name<'db>(&'db self, _database: &'db Self::DB) -> Option<Cow<'db, str>> {
        None
    }

    /// This catalog holds only functions it declares, which are normal.
    fn kind(&self, _database: &Self::DB) -> Result<FunctionKind, LookupError> {
        Ok(FunctionKind::Normal)
    }

    /// No function this catalog declares is an aggregate.
    fn aggregate_kind(&self, _database: &Self::DB) -> Result<Option<AggregateKind>, LookupError> {
        Ok(None)
    }

    fn language(&self) -> Option<&str> {
        self.language.as_deref()
    }

    fn language_is_quoted(&self) -> bool {
        false
    }

    fn written_body(&self) -> Option<FunctionBody<'_>> {
        if let Some(definition) = &self.bound_definition {
            return Some(FunctionBody::BoundDefinition(definition));
        }
        self.body.as_deref().map(FunctionBody::Text)
    }

    fn configuration_parameters(&self) -> &[FunctionDefinitionSetParam] {
        &[]
    }

    fn search_path<'db>(
        &'db self,
        _database: &'db Self::DB,
    ) -> Result<Option<SearchPath<'db>>, LookupError> {
        Ok(self.search_path.as_ref().map(|path| {
            path.iter().map(|(schema, quoted)| (Cow::Borrowed(schema.as_str()), *quoted)).collect()
        }))
    }

    /// The functions `bound_calls` names, in the default schema.
    fn bound_body_functions<'db>(
        &self,
        database: &'db Self::DB,
    ) -> Result<impl Iterator<Item = &'db MemoryFunction> + use<'db>, LookupError>
    where
        Self: 'db,
    {
        let reached: Vec<_> = database
            .functions
            .iter()
            .filter(|function| {
                function.schema.is_none() && self.bound_calls.contains(&function.name)
            })
            .collect();
        Ok(reached.into_iter())
    }

    fn null_input_behavior(&self) -> FunctionCalledOnNull {
        FunctionCalledOnNull::CalledOnNullInput
    }

    fn returns_null_on_null_argument(&self, _database: &Self::DB, _index: usize) -> bool {
        false
    }

    fn is_leakproof(&self) -> bool {
        false
    }

    fn security_mode(&self) -> FunctionSecurity {
        FunctionSecurity::Invoker
    }

    fn owner<'db>(&self, _database: &'db Self::DB) -> Result<Option<&'db str>, LookupError> {
        Ok(None)
    }

    fn function_doc<'db>(&self, _database: &'db Self::DB) -> Result<Option<&'db str>, LookupError> {
        Ok(None)
    }

    /// This catalog records no extension membership.
    fn extension<'db>(
        &self,
        _database: &'db Self::DB,
    ) -> Result<Option<&'db MemoryExtension>, LookupError> {
        Ok(None)
    }

    fn extension_privileges<'db>(
        &'db self,
        _database: &'db Self::DB,
    ) -> Result<impl Iterator<Item = ExtensionGrant<'db>>, LookupError> {
        Ok(core::iter::empty())
    }

    /// This catalog records no grants, so every function keeps PostgreSQL's
    /// default.
    fn is_executable_by_public(&self, _database: &Self::DB) -> Result<bool, LookupError> {
        Ok(true)
    }

    fn can_execute(&self, _role: &MemoryRole, _database: &Self::DB) -> Result<bool, LookupError> {
        Ok(true)
    }

    fn execute_holders<'db>(
        &'db self,
        _database: &'db Self::DB,
    ) -> Result<impl Iterator<Item = PrivilegeHolder<'db>>, LookupError> {
        Ok(core::iter::once(PrivilegeHolder::Public))
    }

    fn can_grant_execute(
        &self,
        _role: &MemoryRole,
        _database: &Self::DB,
    ) -> Result<bool, LookupError> {
        Ok(false)
    }
}

impl TriggerLike for MemoryTrigger {
    type DB = MemoryCatalog;

    fn name(&self) -> &str {
        &self.name
    }

    fn relation<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<Relation<'db, Self::DB>, LookupError>
    where
        Self: 'db,
    {
        database
            .tables
            .iter()
            .find(|table| table.name == self.table_name)
            .map(Relation::Table)
            .ok_or_else(|| LookupError::RelationNotFound { object_name: self.table_name.clone() })
    }

    fn target_relation_name(&self) -> TargetName<'_> {
        TargetName::new(&self.table_name, false)
    }

    fn events(&self) -> &[TriggerEvent] {
        &[]
    }

    fn timing(&self) -> Option<TriggerPeriod> {
        None
    }

    fn orientation(&self) -> Option<TriggerObjectKind> {
        None
    }

    fn condition(&self) -> Option<&Expr> {
        None
    }

    fn transition_tables(&self) -> impl Iterator<Item = TransitionTable<'_>> {
        core::iter::empty()
    }

    fn parent_trigger<'db>(
        &'db self,
        _database: &'db Self::DB,
    ) -> Result<Option<&'db MemoryTrigger>, LookupError>
    where
        Self: 'db,
    {
        Ok(None)
    }

    fn enablement(&self, _database: &Self::DB) -> Result<TriggerEnablement, LookupError> {
        Ok(TriggerEnablement::Origin)
    }

    fn trigger_doc<'db>(&self, _database: &'db Self::DB) -> Result<Option<&'db str>, LookupError> {
        Ok(None)
    }

    fn deferral(&self) -> Option<ConstraintDeferral> {
        None
    }

    fn function<'db>(&'db self, database: &'db Self::DB) -> Option<&'db MemoryFunction>
    where
        Self: 'db,
    {
        let name = self.function_name.as_ref()?;
        database.functions.iter().find(|held| held.schema.is_none() && held.name == *name)
    }

    fn function_name(&self) -> Option<&str> {
        self.function_name.as_deref()
    }

    fn statements(&self) -> &[Statement] {
        &[]
    }
}

impl ExtensionLike for MemoryExtension {
    type DB = MemoryCatalog;

    fn name(&self) -> &str {
        &self.name
    }

    fn schema(&self) -> Option<&str> {
        self.schema.as_deref()
    }

    fn version(&self) -> Option<&str> {
        None
    }
}

impl DomainLike for MemoryDomain {
    type DB = MemoryCatalog;

    fn domain_doc<'db>(&self, _database: &'db Self::DB) -> Result<Option<&'db str>, LookupError> {
        Ok(None)
    }

    fn constraints<'db>(
        &'db self,
        _database: &'db Self::DB,
    ) -> Result<impl Iterator<Item = impl DomainConstraintLike<DB = Self::DB>> + 'db, LookupError>
    {
        Ok(core::iter::empty::<sql_traits::structs::Absent<Self::DB>>())
    }

    fn name(&self) -> &str {
        &self.name
    }

    fn schema(&self) -> Option<&str> {
        self.schema.as_deref()
    }

    fn data_type<'db>(&'db self, _database: &'db Self::DB) -> &'db MemoryDataType {
        &self.data_type
    }

    fn default_expression(&self) -> Option<&Expr> {
        None
    }

    fn check_expressions(&self) -> impl Iterator<Item = &Expr> {
        core::iter::empty()
    }

    fn functions_reached_by<'db, 'call>(
        &'db self,
        call: impl Into<WrittenCall<'call>>,
        _database: &'db Self::DB,
    ) -> Result<impl Iterator<Item = &'db MemoryFunction> + 'db, LookupError> {
        // The domain holds no expression, so no call is one of its nodes.
        Err::<core::iter::Empty<_>, _>(LookupError::CallNotInExpression {
            call: call.into().to_string(),
        })
    }
}

impl UserDefinedTypeLike for MemoryUserDefinedType {
    type DB = MemoryCatalog;

    fn type_doc<'db>(&self, _database: &'db Self::DB) -> Result<Option<&'db str>, LookupError> {
        Ok(None)
    }

    /// This catalog records no extension membership.
    fn extension<'db>(
        &self,
        _database: &'db Self::DB,
    ) -> Result<Option<&'db MemoryExtension>, LookupError> {
        Ok(None)
    }

    fn name(&self) -> &str {
        &self.name
    }

    fn name_is_quoted(&self) -> bool {
        false
    }

    fn schema(&self) -> Option<&str> {
        self.schema.as_deref()
    }

    fn schema_is_quoted(&self) -> bool {
        false
    }

    fn kind(&self) -> UserDefinedTypeKind {
        self.kind
    }

    fn enumeration(&self) -> Option<Enumeration<impl Iterator<Item = EnumerationMember<'_>>>> {
        (self.kind == UserDefinedTypeKind::Enum).then(|| {
            Enumeration::new(
                EnumerationKind::Enum,
                None,
                self.labels.iter().map(|label| EnumerationMember::new(label, None)),
            )
        })
    }

    fn attributes<'db>(
        &'db self,
        _: &'db MemoryCatalog,
    ) -> Option<impl Iterator<Item = StructuredField<'db, MemoryDataType>>> {
        None::<core::iter::Empty<_>>
    }
}

impl RuleLike for MemoryRule {
    type DB = MemoryCatalog;

    fn name(&self) -> &str {
        &self.name
    }

    fn target_relation_name(&self) -> TargetName<'_> {
        TargetName::new(&self.table_name, false)
    }

    fn relation<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<Relation<'db, Self::DB>, LookupError>
    where
        Self: 'db,
    {
        database
            .tables
            .iter()
            .find(|table| table.name == self.table_name)
            .map(Relation::Table)
            .ok_or(LookupError::RelationNotFound { object_name: self.table_name.clone() })
    }

    fn event(&self) -> CreateRuleEvent {
        CreateRuleEvent::Insert
    }

    fn is_instead(&self) -> bool {
        false
    }

    fn condition(&self) -> Option<&Expr> {
        None
    }

    fn action(&self) -> &CreateRuleAction {
        &self.action
    }
}

impl PolicyLike for MemoryPolicy {
    type DB = MemoryCatalog;

    fn name(&self) -> &str {
        &self.name
    }

    fn table<'db>(&'db self, database: &'db Self::DB) -> Result<&'db MemoryTable, LookupError>
    where
        Self: 'db,
    {
        database
            .tables
            .iter()
            .find(|table| table.name == self.table_name)
            .ok_or(LookupError::TableNotFound { object_name: self.table_name.clone() })
    }

    fn target_table_name(&self) -> TargetName<'_> {
        TargetName::new(&self.table_name, false)
    }

    fn command(&self) -> CreatePolicyCommand {
        self.command
    }

    fn policy_type(&self) -> CreatePolicyType {
        self.mode
    }

    fn roles<'db>(&'db self, _database: &'db Self::DB) -> impl Iterator<Item = &'db Owner>
    where
        Self: 'db,
    {
        core::iter::empty()
    }

    fn applies_to_public(&self) -> bool {
        true
    }

    fn using_clause<'db>(
        &'db self,
        _database: &'db Self::DB,
    ) -> Result<Option<PolicyExpression<'db>>, LookupError>
    where
        Self: 'db,
    {
        Ok(self.using.as_ref().map(PolicyExpression::Stored))
    }

    fn written_using<'db>(
        &'db self,
        _database: &'db Self::DB,
    ) -> Result<Option<&'db Expr>, LookupError>
    where
        Self: 'db,
    {
        Ok(None)
    }

    fn using_functions<'db>(
        &'db self,
        _database: &'db Self::DB,
    ) -> Result<impl Iterator<Item = &'db MemoryFunction>, LookupError> {
        Ok(core::iter::empty())
    }

    fn check_clause<'db>(
        &'db self,
        _database: &'db Self::DB,
    ) -> Result<Option<PolicyExpression<'db>>, LookupError>
    where
        Self: 'db,
    {
        Ok(self.check.as_ref().map(PolicyExpression::Stored))
    }

    fn written_check<'db>(
        &'db self,
        _database: &'db Self::DB,
    ) -> Result<Option<&'db Expr>, LookupError>
    where
        Self: 'db,
    {
        Ok(None)
    }

    fn check_functions<'db>(
        &'db self,
        _database: &'db Self::DB,
    ) -> Result<impl Iterator<Item = &'db MemoryFunction>, LookupError> {
        Ok(core::iter::empty())
    }

    fn functions_reached_by<'db, 'call>(
        &'db self,
        call: impl Into<WrittenCall<'call>>,
        _database: &'db Self::DB,
    ) -> Result<impl Iterator<Item = &'db MemoryFunction>, LookupError> {
        // The policy holds no expression, so no call is one of its nodes.
        Err::<core::iter::Empty<_>, _>(LookupError::CallNotInExpression {
            call: call.into().to_string(),
        })
    }
}

impl RoleLike for MemoryRole {
    type DB = MemoryCatalog;

    fn name(&self) -> &str {
        &self.name
    }

    fn name_is_quoted(&self) -> bool {
        self.name_is_quoted
    }

    fn is_superuser(&self) -> bool {
        false
    }

    fn can_create_db(&self) -> bool {
        false
    }

    fn can_create_role(&self) -> bool {
        false
    }

    fn inherits(&self) -> bool {
        true
    }

    fn can_login(&self) -> bool {
        false
    }

    fn can_bypass_rls(&self) -> bool {
        false
    }

    fn is_replication(&self) -> bool {
        false
    }

    fn connection_limit(&self) -> Option<i32> {
        None
    }

    fn policies<'db>(
        &'db self,
        _database: &'db Self::DB,
    ) -> impl Iterator<Item = &'db MemoryPolicy> {
        core::iter::empty()
    }
}

impl RoleMembershipLike for MemoryRoleMembership {
    type DB = MemoryCatalog;

    fn role_name(&self) -> &str {
        &self.role_name
    }

    fn member_name(&self) -> &str {
        &self.member_name
    }

    fn admin_option(&self) -> bool {
        false
    }

    fn inherit_option(&self) -> bool {
        true
    }

    fn set_option(&self) -> bool {
        self.set
    }
}

impl GrantLike for MemoryTableGrant {
    type DB = MemoryCatalog;

    fn privileges<'db>(&'db self, _database: &'db Self::DB) -> impl Iterator<Item = &'db Action>
    where
        Self: 'db,
    {
        core::iter::empty()
    }

    fn is_all_privileges(&self) -> bool {
        true
    }

    fn grantees<'db>(&'db self, _database: &'db Self::DB) -> impl Iterator<Item = &'db Grantee>
    where
        Self: 'db,
    {
        core::iter::empty()
    }

    fn applies_to_public(&self) -> bool {
        true
    }

    fn target(&self) -> GrantTarget<impl Iterator<Item = TargetName<'_>>> {
        GrantTarget::Tables(core::iter::once(TargetName::new(&self.table_name, false)))
    }

    fn with_grant_option(&self) -> bool {
        false
    }

    fn granted_by<'a>(&'a self, _database: &'a Self::DB) -> Option<&'a str> {
        None
    }

    fn applies_to_role(&self, _role: &MemoryRole) -> bool {
        true
    }
}

impl TableGrantLike for MemoryTableGrant {
    fn tables<'a>(&'a self, database: &'a Self::DB) -> impl Iterator<Item = &'a MemoryTable> {
        database.tables.iter().filter(|table| table.name == self.table_name)
    }

    fn relations<'a>(
        &'a self,
        _database: &'a Self::DB,
    ) -> impl Iterator<Item = Relation<'a, Self::DB>> {
        core::iter::empty()
    }

    fn applies_to_table(&self, table: &MemoryTable, _database: &Self::DB) -> bool {
        table.name == self.table_name
    }
}

impl GrantLike for MemoryColumnGrant {
    type DB = MemoryCatalog;

    fn privileges<'db>(&'db self, _database: &'db Self::DB) -> impl Iterator<Item = &'db Action>
    where
        Self: 'db,
    {
        self.privilege.iter()
    }

    fn is_all_privileges(&self) -> bool {
        self.privilege.is_none()
    }

    fn grantees<'db>(&'db self, _database: &'db Self::DB) -> impl Iterator<Item = &'db Grantee>
    where
        Self: 'db,
    {
        core::iter::empty()
    }

    fn applies_to_public(&self) -> bool {
        true
    }

    fn target(&self) -> GrantTarget<impl Iterator<Item = TargetName<'_>>> {
        GrantTarget::Tables(core::iter::once(TargetName::new(&self.table_name, false)))
    }

    fn with_grant_option(&self) -> bool {
        false
    }

    fn granted_by<'a>(&'a self, _database: &'a Self::DB) -> Option<&'a str> {
        None
    }

    fn applies_to_role(&self, _role: &MemoryRole) -> bool {
        true
    }
}

impl ColumnGrantLike for MemoryColumnGrant {
    fn columns<'a>(
        &'a self,
        table: &'a MemoryTable,
        database: &'a Self::DB,
    ) -> Result<impl Iterator<Item = &'a MemoryColumn>, LookupError> {
        Ok(table.columns(database)?.filter(move |column| column.name == self.column_name))
    }

    fn column_names(&self) -> impl Iterator<Item = (&str, bool)> {
        core::iter::once((self.column_name.as_str(), false))
    }

    fn table<'a>(&'a self, database: &'a Self::DB) -> Option<&'a MemoryTable> {
        database.tables.iter().find(|table| table.name == self.table_name)
    }

    fn relation<'a>(&'a self, database: &'a Self::DB) -> Option<Relation<'a, Self::DB>> {
        self.table(database).map(Relation::Table)
    }
}

fn table(schema: Option<&str>, name: &str) -> MemoryTable {
    MemoryTable {
        schema: schema.map(String::from),
        schema_is_quoted: false,
        name: String::from(name),
        name_is_quoted: false,
        undeclared_key_column: None,
        foreign_source: None,
        parent: None,
    }
}

fn column(table_schema: Option<&str>, table_name: &str, name: &str) -> MemoryColumn {
    MemoryColumn {
        table_schema: table_schema.map(String::from),
        table_name: String::from(table_name),
        name: String::from(name),
        name_is_quoted: false,
        data_type: MemoryDataType(String::from("INT")),
        nullable: false,
        primary_key: name == "id",
    }
}

fn function(schema: Option<&str>, name: &str, argument_types: &[&str]) -> MemoryFunction {
    MemoryFunction {
        name: String::from(name),
        schema: schema.map(String::from),
        argument_types: argument_types
            .iter()
            .map(|declared| MemoryDataType(String::from(*declared)))
            .collect(),
        language: None,
        body: None,
        bound_definition: None,
        bound_calls: Vec::new(),
        search_path: None,
    }
}

/// A relation of a view kind, defined by a projection nobody inspects here.
fn view(schema: Option<&str>, name: &str, materialized: bool) -> MemoryView {
    let statements = Parser::parse_sql(&GenericDialect {}, "SELECT id FROM docs")
        .expect("the projection parses");
    let definition = statements
        .into_iter()
        .find_map(|statement| {
            match statement {
                Statement::Query(query) => Some(*query),
                _ => None,
            }
        })
        .expect("the projection is a query");
    MemoryView {
        schema: schema.map(String::from),
        name: String::from(name),
        materialized,
        definition,
        declared_column_names: Vec::new(),
    }
}

/// Two tables named the same in two schemas, one of them the default schema
/// the inherited resolver walks.
fn catalog() -> MemoryCatalog {
    MemoryCatalog {
        catalog_name: String::from("memory"),
        tables: vec![table(None, "docs"), table(Some("app"), "docs"), table(Some("app"), "notes")],
        columns: vec![
            column(None, "docs", "id"),
            column(Some("app"), "docs", "id"),
            column(Some("app"), "docs", "body"),
            column(Some("app"), "notes", "id"),
        ],
        functions: vec![
            function(None, "touch", &[]),
            function(Some("app"), "touch", &[]),
            function(Some("audit"), "hidden", &[]),
            function(Some("app"), "overloaded", &["INT"]),
            function(Some("app"), "overloaded", &["TEXT"]),
        ],
        schemas: vec![MemorySchema { name: String::from("app"), name_is_quoted: false }],
        roles: vec![
            MemoryRole { name: String::from("reader"), name_is_quoted: false },
            MemoryRole { name: String::from("writer"), name_is_quoted: false },
            MemoryRole { name: String::from("Writer"), name_is_quoted: true },
        ],
        role_memberships: vec![
            MemoryRoleMembership {
                role_name: String::from("READER"),
                member_name: String::from("WRITER"),
                set: false,
            },
            MemoryRoleMembership {
                role_name: String::from("platform"),
                member_name: String::from("Writer"),
                set: true,
            },
            MemoryRoleMembership {
                role_name: String::from("writer"),
                member_name: String::from("reader"),
                set: true,
            },
        ],
        ..MemoryCatalog::default()
    }
}

/// The inherited membership readers fold unquoted names before comparing, so
/// a membership reaches the role its member name folds to and never the
/// quoted role spelled alike.
#[test]
fn the_inherited_membership_readers_compare_folded_names() {
    let catalog = catalog();
    let writer = catalog.role("writer").expect("the unquoted role resolves");
    let quoted_writer = catalog.role("Writer").expect("the quoted role resolves");

    let memberships: Vec<_> = writer
        .memberships(&catalog)
        .map(|membership| (membership.stored_role_name().into_owned(), membership.set_option()))
        .collect();
    assert_eq!(memberships, [(String::from("reader"), false), (String::from("platform"), true)]);
    assert_eq!(quoted_writer.memberships(&catalog).count(), 0);

    let parents: Vec<_> = writer.member_of(&catalog).map(RoleLike::name).collect();
    assert_eq!(parents, ["reader"]);

    let first = catalog.role_memberships().next().expect("one membership");
    assert_eq!(first.member(&catalog).map(RoleLike::name), Some("writer"));
    assert_eq!(first.role(&catalog).map(RoleLike::name), Some("reader"));
}

/// The inherited resolver reads an unqualified name through the default schema
/// and a qualified one exactly, which is the body `GenericDB` replaces with an
/// indexed one.
#[test]
fn the_inherited_resolver_walks_the_default_schema() -> Result<(), LookupError> {
    let catalog = catalog();

    let bare = catalog
        .resolve_target_table(TargetName::new("docs", false), IdentifierCase::AsWritten)?
        .expect("the default schema holds a table of that name");
    assert_eq!(bare.table_schema(), None);

    let qualified = catalog
        .resolve_target_table(
            TargetName::new("docs", false).with_schema("app", false),
            IdentifierCase::AsWritten,
        )?
        .expect("the qualified name resolves in its own schema");
    assert_eq!(qualified.table_schema(), Some("app"));

    // `notes` sits in a schema the path does not carry, so an unqualified
    // reference to it resolves to nothing.
    assert!(
        catalog
            .resolve_target_table(TargetName::new("notes", false), IdentifierCase::AsWritten)?
            .is_none()
    );
    assert!(
        catalog
            .resolve_target_table(TargetName::new("absent", false), IdentifierCase::AsWritten)?
            .is_none()
    );

    Ok(())
}

/// The inherited resolver walks a path the caller names in its order, in place
/// of the catalog's own, across every relation kind.
#[test]
fn the_inherited_resolver_walks_a_given_path() -> Result<(), LookupError> {
    let mut catalog = catalog();
    catalog.views = vec![view(Some("app"), "recent", false)];
    catalog.materialized_views = vec![view(Some("app"), "counted", true)];
    catalog.sequences =
        vec![MemorySequence { schema: Some(String::from("app")), name: String::from("tickets") }];
    assert_eq!(catalog.sequences[0].sequence_doc(&catalog)?, None);
    catalog.foreign_tables = vec![table(Some("app"), "remote")];
    let case = IdentifierCase::AsWritten;
    let found = |path: &[(&str, bool)], name: &str| -> Result<_, LookupError> {
        Ok(catalog.resolve_target_relation_on_path(TargetName::new(name, false), path, case)?.map(
            |relation| {
                match relation {
                    Relation::Table(table) => format!("table {:?}", table.table_schema()),
                    Relation::ForeignTable(table) => format!("foreign table {}", table.name),
                    Relation::View(view) => format!("view {}", view.name),
                    Relation::MaterializedView(view) => format!("materialized view {}", view.name),
                    Relation::Sequence(sequence) => format!("sequence {}", sequence.name),
                }
            },
        ))
    };

    let app_first = [("app", false), ("public", false)];
    assert_eq!(found(&app_first, "docs")?.as_deref(), Some("table Some(\"app\")"));
    assert_eq!(found(&[("public", false), ("app", false)], "docs")?.as_deref(), Some("table None"));
    assert_eq!(found(&app_first, "recent")?.as_deref(), Some("view recent"));
    assert_eq!(found(&app_first, "counted")?.as_deref(), Some("materialized view counted"));
    assert_eq!(found(&app_first, "tickets")?.as_deref(), Some("sequence tickets"));
    assert_eq!(found(&app_first, "remote")?.as_deref(), Some("foreign table remote"));
    assert_eq!(found(&[("public", false)], "tickets")?, None);
    // An emptied path reaches no unqualified name.
    assert_eq!(found(&[("", false)], "docs")?, None);

    Ok(())
}

/// The inherited identity lookup compares both parts as stored, so it neither
/// folds a name nor reads the absent schema as `public`, unlike the written
/// lookup right beside it.
#[test]
fn the_inherited_identity_lookup_compares_stored_parts() {
    let catalog = catalog();

    let bare = catalog
        .table_by_stored_identity(None, "docs")
        .expect("one table is stored without a schema");
    assert_eq!(bare.table_schema(), None);

    let qualified =
        catalog.table_by_stored_identity(Some("app"), "docs").expect("one is stored in `app`");
    assert_eq!(qualified.table_schema(), Some("app"));

    assert!(catalog.table_by_stored_identity(Some("public"), "docs").is_none());
    assert!(catalog.table_by_stored_identity(None, "Docs").is_none());
    assert!(catalog.table_by_stored_identity(Some("audit"), "docs").is_none());

    // The written lookup keeps folding and keeps reading both spellings of the
    // default schema as one place.
    assert!(
        catalog
            .table_by_target(
                TargetName::new("docs", false).with_schema("public", false),
                IdentifierCase::AsWritten
            )
            .expect("unambiguous lookup")
            .is_some()
    );
    assert!(
        catalog
            .table_by_target(TargetName::new("DOCS", false), IdentifierCase::AsWritten)
            .expect("unambiguous lookup")
            .is_some()
    );
}

/// The inherited function resolver reads a qualified reference in its own
/// schema, an unqualified one through the default schema, and says so when a
/// name carries several declarations.
#[test]
fn the_inherited_function_resolver_walks_the_default_schema() -> Result<(), LookupError> {
    let catalog = catalog();

    let bare = catalog
        .resolve_target_function(TargetName::new("touch", false), IdentifierCase::AsWritten)?
        .expect("the default schema holds one");
    assert_eq!(bare.target_name().schema(), None);

    let qualified = catalog
        .resolve_target_function(
            TargetName::new("touch", false).with_schema("app", false),
            IdentifierCase::AsWritten,
        )?
        .expect("the qualified reference resolves");
    assert_eq!(qualified.target_name().schema(), Some("app"));

    // `audit` is not on the path, so nothing unqualified reaches into it.
    assert!(
        catalog
            .resolve_target_function(TargetName::new("hidden", false), IdentifierCase::AsWritten)?
            .is_none()
    );
    assert!(
        catalog
            .resolve_target_function(TargetName::new("absent", false), IdentifierCase::AsWritten)?
            .is_none()
    );

    let ambiguous = TargetName::new("overloaded", false).with_schema("app", false);
    assert!(matches!(
        catalog.resolve_target_function(ambiguous, IdentifierCase::AsWritten),
        Err(LookupError::AmbiguousFunctionLookup { .. })
    ));

    Ok(())
}

#[test]
fn functions_without_volatility_metadata_report_volatile() -> Result<(), LookupError> {
    let catalog = catalog();
    let function = catalog
        .resolve_target_function(TargetName::new("touch", false), IdentifierCase::AsWritten)?
        .expect("the default schema holds one");

    assert_eq!(function.volatility(), FunctionBehavior::Volatile);
    Ok(())
}

/// An engine that records no collations names one without the facts that
/// would settle its rules.
#[test]
fn collations_without_catalog_facts_stay_unresolved() {
    let collation = sqlparser::ast::ObjectName::from(vec![sqlparser::ast::Ident::new("nocase")]);
    assert_eq!(
        catalog().collation_named(&collation),
        ColumnCollation::Named(sql_traits::traits::NamedColumnCollation::new(TargetName::new(
            "nocase", false
        )))
    );
}

/// An engine that records no aggregate state answers that no function returns
/// `NULL` over no input row or over `NULL` inputs, the answer that never hides
/// a value.
#[test]
fn functions_without_aggregate_state_report_no_null_result() -> Result<(), LookupError> {
    let catalog = catalog();
    let function = catalog
        .resolve_target_function(TargetName::new("touch", false), IdentifierCase::AsWritten)?
        .expect("the default schema holds one");

    assert!(!function.returns_null_over_no_input_row(&catalog));
    assert!(!function.returns_null_over_null_inputs(&catalog));
    Ok(())
}

/// An engine that records nowhere a function's `NULL` results answers that it
/// may return `NULL` on any input, so no call reads as never `NULL`.
#[test]
fn functions_without_null_result_records_may_return_null_on_any_input() -> Result<(), LookupError> {
    let catalog = catalog();
    let function = catalog
        .resolve_target_function(TargetName::new("touch", false), IdentifierCase::AsWritten)?
        .expect("the default schema holds one");

    assert!(!function.returns_null_only_on_null_input(&catalog));
    Ok(())
}

/// A body the catalog stores as text is parsed under the catalog's dialect
/// and read under the path the function pins, as a parsed script reads it.
#[test]
fn the_inherited_body_analysis_reads_a_stored_text_body() -> Result<(), LookupError> {
    let mut catalog = catalog();
    let mut pinned = function(None, "pinned", &[]);
    pinned.language = Some(String::from("sql"));
    pinned.search_path = Some(vec![(String::from("app"), false)]);
    pinned.body = Some(String::from("SELECT touch() FROM docs; SELECT id FROM app.notes"));
    let mut unpinned = pinned.clone();
    unpinned.name = String::from("unpinned");
    unpinned.search_path = None;
    let mut linked = function(None, "linked", &[]);
    linked.language = Some(String::from("c"));
    linked.body = Some(String::from("library"));
    let mut procedural = function(None, "procedural", &[]);
    procedural.language = Some(String::from("plpgsql"));
    procedural.body = Some(String::from("BEGIN PERFORM id FROM app.notes; END"));
    catalog.functions.extend([pinned, unpinned, linked, procedural]);

    let function = |name| {
        catalog
            .resolve_target_function(TargetName::new(name, false), IdentifierCase::AsWritten)
            .expect("unambiguous lookup")
            .expect("the function exists")
    };
    let qualified = |schema: Option<&str>, name: &str| {
        schema.map_or_else(|| name.to_string(), |schema| format!("{schema}.{name}"))
    };
    let read = |name| -> Result<Vec<String>, LookupError> {
        Ok(function(name)
            .referenced_tables(&catalog)?
            .iter()
            .map(|table| qualified(table.table_schema(), table.table_name()))
            .collect())
    };
    let called = |name| -> Result<Vec<String>, LookupError> {
        Ok(function(name)
            .referenced_functions(&catalog)?
            .iter()
            .map(|called| qualified(called.target_name().schema(), called.name()))
            .collect())
    };

    // The pinned path reaches `app` first, and `pg_catalog` holds no `touch`.
    assert_eq!(read("pinned")?, ["app.docs", "app.notes"]);
    assert_eq!(called("pinned")?, ["app.touch"]);
    // Without one, the body runs under the catalog's own path.
    assert_eq!(read("unpinned")?, ["docs", "app.notes"]);
    assert_eq!(called("unpinned")?, ["touch"]);
    assert_eq!(read("procedural")?, ["app.notes"]);

    assert!(matches!(
        function("linked").referenced_tables(&catalog),
        Err(LookupError::FunctionBodyNotSql { language, .. }) if language == "c"
    ));
    assert!(matches!(
        function("touch").referenced_functions(&catalog),
        Err(LookupError::FunctionBodyUnavailable { .. })
    ));
    Ok(())
}

/// A catalog keeping no links reads the written tables and the calls of a
/// body anew, and answers none for a body it does not hold.
#[test]
fn the_inherited_write_link_reads_the_body() {
    let mut catalog = catalog();
    let mut writer = function(None, "writer", &[]);
    writer.language = Some(String::from("sql"));
    writer.body = Some(String::from("DELETE FROM app.notes; SELECT touch()"));
    catalog.functions.push(writer);
    let function = |name| {
        catalog
            .resolve_target_function(TargetName::new(name, false), IdentifierCase::AsWritten)
            .expect("unambiguous lookup")
            .expect("the function exists")
    };

    let link = catalog.write_link(function("writer")).expect("the body reads");
    let written: Vec<_> = link.written_tables().iter().map(TableLike::table_name).collect();
    assert_eq!(written, ["notes"]);
    let started: Vec<_> = link.started_functions().map(FunctionLike::name).collect();
    assert_eq!(started, ["touch"]);
    assert!(catalog.write_link(function("touch")).is_none());
}

/// A catalog keeping no answers reads the keys behind each trigger anew, and
/// reports one it cannot read in the trigger's place.
#[test]
fn the_inherited_cascade_fired_triggers_report_a_trigger_that_cannot_be_read() {
    let mut catalog = catalog();
    let trigger = |table_name: &str| {
        MemoryTrigger {
            name: String::from("guard"),
            table_name: table_name.to_string(),
            function_name: None,
        }
    };
    catalog.triggers = vec![trigger("notes"), trigger("missing")];

    let fired: Vec<_> = catalog.cascade_fired_triggers().collect();
    assert!(
        matches!(
            fired.as_slice(),
            [Err(LookupError::RelationNotFound { object_name })] if object_name == "missing"
        ),
        "{fired:?}"
    );
}

/// A body bound at creation that the catalog holds only as the definition it
/// prints is parsed when a reader needs it, so a definition the parser cannot
/// read fails those readers for that function alone.
#[test]
fn the_inherited_body_analysis_reads_a_printed_bound_definition() -> Result<(), LookupError> {
    let mut catalog = catalog();
    let printed = |name: &str, definition: &str| {
        let mut printed = function(None, name, &[]);
        printed.language = Some(String::from("sql"));
        printed.bound_definition = Some(definition.to_string());
        printed.bound_calls = vec![String::from("touch")];
        printed
    };
    catalog.functions.extend([
        printed(
            "returned",
            "CREATE OR REPLACE FUNCTION public.returned()\n RETURNS bigint\n LANGUAGE sql\n\
             RETURN (SELECT count(*) AS count FROM app.notes)\n",
        ),
        printed(
            "atomic",
            "CREATE OR REPLACE FUNCTION public.atomic()\n RETURNS bigint\n LANGUAGE sql\n\
             BEGIN ATOMIC\n SELECT count(*) AS count\n    FROM app.docs;\nEND\n",
        ),
        printed(
            "broken",
            "CREATE OR REPLACE FUNCTION public.broken()\n RETURNS integer\n LANGUAGE sql\nRETURN 1 +\n",
        ),
        printed(
            "unbound",
            "CREATE OR REPLACE FUNCTION public.unbound()\n RETURNS integer\n LANGUAGE sql\n\
             AS $function$SELECT 1$function$\n",
        ),
        printed("select", "SELECT 1"),
    ]);

    let function = |name| {
        catalog
            .resolve_target_function(TargetName::new(name, false), IdentifierCase::AsWritten)
            .expect("unambiguous lookup")
            .expect("the function exists")
    };
    let read = |name| -> Result<Vec<String>, LookupError> {
        Ok(function(name)
            .referenced_tables(&catalog)?
            .iter()
            .map(|table| format!("{}.{}", table.table_schema().unwrap_or(""), table.table_name()))
            .collect())
    };
    let called = |name| -> Result<Vec<String>, LookupError> {
        Ok(function(name)
            .referenced_functions(&catalog)?
            .iter()
            .map(|called| called.name().to_string())
            .collect())
    };
    let statements = |name| -> Result<Option<Vec<String>>, LookupError> {
        Ok(function(name)
            .atomic_statements(&catalog)?
            .map(|statements| statements.iter().map(ToString::to_string).collect()))
    };
    let unparsable = |error: Option<LookupError>, name: &str| matches!(error, Some(LookupError::FunctionBodyUnparsable { function, .. }) if function == name);

    assert!(function("returned").body_is_bound());
    assert_eq!(function("returned").body(), None);
    assert_eq!(
        function("returned").body_expression(&catalog)?.map(|expression| expression.to_string()),
        Some(String::from("(SELECT count(*) AS count FROM app.notes)")),
    );
    assert_eq!(read("returned")?, ["app.notes"]);
    assert_eq!(called("returned")?, ["touch"]);
    assert_eq!(statements("returned")?, None);

    assert!(function("atomic").body_is_bound());
    assert_eq!(function("atomic").body_expression(&catalog)?, None);
    assert_eq!(read("atomic")?, ["app.docs"]);
    assert_eq!(
        statements("atomic")?,
        Some(vec![String::from("SELECT count(*) AS count FROM app.docs")]),
    );

    // The catalog answers the calls of a bound body without the parse.
    assert!(function("broken").body_is_bound());
    assert!(unparsable(read("broken").err(), "broken"));
    assert!(unparsable(function("broken").body_expression(&catalog).err(), "broken"));
    assert!(unparsable(function("broken").atomic_statements(&catalog).err(), "broken"));
    assert_eq!(called("broken")?, ["touch"]);

    // A definition holding no bound body is not the body it claims to be.
    for name in ["unbound", "select"] {
        assert!(unparsable(read(name).err(), name), "{name}");
        assert!(unparsable(function(name).body_expression(&catalog).err(), name), "{name}");
        assert!(unparsable(function(name).atomic_statements(&catalog).err(), name), "{name}");
    }
    Ok(())
}

/// An extension that keeps no quoting reads as unquoted, so its stored name
/// and schema fold to lowercase.
#[test]
fn extensions_without_quoting_records_store_folded_names() {
    let extension =
        MemoryExtension { name: String::from("PgCrypto"), schema: Some(String::from("Lab")) };

    assert_eq!(extension.stored_name(), "pgcrypto");
    assert_eq!(extension.stored_schema().as_deref(), Some("lab"));
}

/// A domain that keeps no quoting reads as unquoted, so its stored name and
/// schema fold to lowercase.
#[test]
fn domains_without_quoting_records_store_folded_names() {
    let domain = MemoryDomain {
        name: String::from("Span"),
        schema: Some(String::from("Units")),
        data_type: MemoryDataType(String::from("interval")),
    };

    assert_eq!(domain.stored_name(), "span");
    assert_eq!(domain.stored_schema().as_deref(), Some("units"));
}

/// A trigger that keeps no quoting reads as unquoted, so its stored name
/// folds to lowercase.
#[test]
fn triggers_without_quoting_records_store_folded_names() {
    let trigger = MemoryTrigger {
        name: String::from("Guard_Runs"),
        table_name: String::from("runs"),
        function_name: None,
    };

    assert_eq!(trigger.stored_name(), "guard_runs");
}

/// A catalog that keeps no `NOT VALID` or `NOT ENFORCED` state reports every
/// constraint enforced and validated.
#[test]
fn constraints_without_validation_records_report_enforced_and_validated() -> Result<(), LookupError>
{
    let catalog = catalog();
    let check = MemoryCheckConstraint {
        table_name: String::from("docs"),
        expression: Expr::Identifier("id".into()),
    };
    let key = MemoryForeignKey {
        name: None,
        host_table_name: String::from("notes"),
        referenced_table_name: String::from("docs"),
    };

    assert!(check.is_enforced());
    assert!(check.is_validated(&catalog)?);
    assert!(key.is_enforced(&catalog));
    assert!(key.is_validated(&catalog)?);
    Ok(())
}

/// A catalog that records no index clauses reports every index as written
/// without `USING`, `INCLUDE`, `WHERE`, `NULLS NOT DISTINCT` or key options,
/// and as no SQLite index.
#[test]
fn indexes_without_clause_records_report_none_written() -> Result<(), LookupError> {
    let catalog = catalog();
    let index = MemoryIndex {
        name: Some(String::from("docs_id")),
        schema: None,
        table_name: String::from("docs"),
        expression: Expr::Identifier("id".into()),
    };

    assert_eq!(index.access_method(), None);
    assert_eq!(index.include_columns(&catalog)?.count(), 0);
    assert_eq!(index.include_column_names().count(), 0);
    assert_eq!(index.predicate(), None);
    assert!(index.nulls_distinct());
    assert!(index.sqlite_index_columns(&catalog)?.is_none());
    let keys: Vec<_> = index.keys(&catalog)?.collect();
    assert_eq!(keys, [IndexKey::new(&Expr::Identifier("id".into()))]);
    Ok(())
}

/// The inherited function identity lookup compares both parts as stored, and
/// reports a name carrying several declarations rather than choosing one.
#[test]
fn the_inherited_function_identity_lookup_compares_stored_parts() -> Result<(), LookupError> {
    let catalog = catalog();

    assert!(catalog.function_by_stored_identity(None, "touch")?.is_some());
    assert!(catalog.function_by_stored_identity(Some("app"), "touch")?.is_some());
    assert!(catalog.function_by_stored_identity(Some("public"), "touch")?.is_none());
    assert!(catalog.function_by_stored_identity(Some("app"), "Touch")?.is_none());
    assert!(matches!(
        catalog.function_by_stored_identity(Some("app"), "overloaded"),
        Err(LookupError::AmbiguousFunctionLookup { .. })
    ));

    // The written lookup takes the qualifier apart from the name and folds it.
    assert!(
        catalog
            .function_by_target(
                TargetName::new("touch", false).with_schema("APP", false),
                IdentifierCase::AsWritten
            )?
            .is_some()
    );
    assert!(
        catalog
            .function_by_target(TargetName::new("hidden", false), IdentifierCase::AsWritten)?
            .is_none()
    );

    Ok(())
}

/// The inherited view resolvers answer nothing for a catalog holding no views,
/// rather than reaching for a table of that name.
#[test]
fn the_inherited_view_resolvers_answer_only_views() -> Result<(), LookupError> {
    let catalog = catalog();

    assert!(
        catalog
            .resolve_target_view(TargetName::new("docs", false), IdentifierCase::AsWritten)?
            .is_none()
    );
    assert!(
        catalog
            .resolve_target_materialized_view(
                TargetName::new("docs", false),
                IdentifierCase::AsWritten
            )?
            .is_none()
    );
    assert!(catalog.views().next().is_none());
    assert!(catalog.materialized_views().next().is_none());

    Ok(())
}

/// The inherited unified resolvers answer whichever kind of relation a name
/// holds, since tables, views, materialized views and sequences share one pool
/// of names.
#[test]
fn the_inherited_relation_resolvers_answer_every_kind() -> Result<(), LookupError> {
    let mut catalog = catalog();
    catalog.views = vec![view(None, "recent", false)];
    catalog.materialized_views = vec![view(None, "counted", true)];
    catalog.sequences = vec![MemorySequence { schema: None, name: String::from("tickets") }];

    let target = |name| {
        catalog.resolve_target_relation(TargetName::new(name, false), IdentifierCase::AsWritten)
    };
    assert!(matches!(
        target("docs")?,
        Some(Relation::Table(table)) if table.name == "docs"
    ));
    assert!(matches!(
        target("recent")?,
        Some(Relation::View(view)) if view.name == "recent"
    ));
    assert!(matches!(
        target("counted")?,
        Some(Relation::MaterializedView(view)) if view.name == "counted"
    ));
    assert!(matches!(
        target("tickets")?,
        Some(Relation::Sequence(sequence)) if sequence.name == "tickets"
    ));
    assert!(target("absent")?.is_none());

    // The bound reading names the same relations without a search path.
    let bound = |name| catalog.resolve_bound_relation(TargetName::new(name, false));
    assert!(matches!(
        bound("docs")?,
        Some(Relation::Table(table)) if table.name == "docs"
    ));
    assert!(matches!(
        bound("recent")?,
        Some(Relation::View(view)) if view.name == "recent"
    ));
    assert!(matches!(
        bound("counted")?,
        Some(Relation::MaterializedView(view)) if view.name == "counted"
    ));
    assert!(matches!(
        bound("tickets")?,
        Some(Relation::Sequence(sequence)) if sequence.name == "tickets"
    ));
    assert!(bound("absent")?.is_none());

    Ok(())
}

/// The inherited resolvers take the comparison from the caller, which is the
/// half of the contract a folding engine depends on and `GenericDB` answers
/// through its index instead.
#[test]
fn the_inherited_resolvers_take_the_comparison_from_the_caller() -> Result<(), LookupError> {
    let mut catalog = catalog();
    let mut quoted = table(None, "Docs");
    quoted.name_is_quoted = true;
    catalog.tables = vec![quoted, table(None, "Notes")];
    catalog.columns = vec![column(None, "Docs", "id"), column(None, "Notes", "id")];
    catalog.functions = vec![function(None, "Touch", &[])];

    let docs = || TargetName::new("docs", false);
    assert!(catalog.resolve_target_table(docs(), IdentifierCase::AsWritten)?.is_none());
    assert_eq!(
        catalog.resolve_target_table(docs(), IdentifierCase::Folded)?.map(TableLike::table_name),
        Some("Docs")
    );
    assert!(catalog.resolve_target_table(docs(), IdentifierCase::Exact)?.is_none());

    // A stored name nobody quoted folds under PostgreSQL's rule and stands as
    // written under an exact one.
    let notes = || TargetName::new("notes", false);
    assert!(catalog.resolve_target_table(notes(), IdentifierCase::AsWritten)?.is_some());
    assert!(catalog.resolve_target_table(notes(), IdentifierCase::Exact)?.is_none());
    assert!(
        catalog
            .resolve_target_table(TargetName::new("Notes", false), IdentifierCase::Exact)?
            .is_some()
    );

    let touch = || TargetName::new("touch", false);
    assert!(catalog.resolve_target_function(touch(), IdentifierCase::AsWritten)?.is_some());
    assert!(catalog.resolve_target_function(touch(), IdentifierCase::Exact)?.is_none());

    Ok(())
}

/// The inherited parts lookups consult no search path, so an unqualified name
/// is the default schema's, and they carry the comparison too.
#[test]
fn the_inherited_parts_lookups_ignore_the_search_path() -> Result<(), LookupError> {
    let mut catalog = catalog();
    catalog.views = vec![view(None, "Recent", false)];
    catalog.materialized_views = vec![view(None, "Counted", true)];

    // `docs` sits in both the default schema and `app`, and the parts lookup
    // answers only the one the target names.
    assert_eq!(
        catalog
            .table_by_target(TargetName::new("docs", false), IdentifierCase::AsWritten)?
            .and_then(TableLike::table_schema),
        None
    );
    let quoted_qualifier = || TargetName::new("docs", false).with_schema("APP", true);
    assert!(catalog.table_by_target(quoted_qualifier(), IdentifierCase::AsWritten)?.is_none());
    assert_eq!(
        catalog
            .table_by_target(quoted_qualifier(), IdentifierCase::Folded)?
            .and_then(TableLike::table_schema),
        Some("app")
    );

    let touch = || TargetName::new("TOUCH", false).with_schema("app", false);
    assert!(catalog.function_by_target(touch(), IdentifierCase::AsWritten)?.is_some());
    assert!(catalog.function_by_target(touch(), IdentifierCase::Exact)?.is_none());

    // Both view lookups thread the comparison too: a stored name nobody quoted
    // folds under PostgreSQL's rule and stands as written under an exact one.
    let recent = || TargetName::new("recent", false);
    assert!(catalog.view_by_target(recent(), IdentifierCase::AsWritten)?.is_some());
    assert!(catalog.view_by_target(recent(), IdentifierCase::Exact)?.is_none());
    assert!(
        catalog.view_by_target(TargetName::new("Recent", false), IdentifierCase::Exact)?.is_some()
    );
    let counted = || TargetName::new("counted", false);
    assert!(catalog.materialized_view_by_target(counted(), IdentifierCase::Folded)?.is_some());
    assert!(catalog.materialized_view_by_target(counted(), IdentifierCase::Exact)?.is_none());

    // Each kind answers only its own pool of names.
    assert!(catalog.view_by_target(counted(), IdentifierCase::Folded)?.is_none());
    assert!(catalog.materialized_view_by_target(recent(), IdentifierCase::Folded)?.is_none());
    assert!(
        catalog.view_by_target(TargetName::new("docs", false), IdentifierCase::Folded)?.is_none()
    );

    Ok(())
}

/// Tables, views and materialized views share one pool of names, so a schema
/// holding the name under any kind ends the walk, which is what the database
/// does and what the indexed resolver already did.
#[test]
fn the_inherited_resolver_reads_one_pool_of_names() -> Result<(), LookupError> {
    let mut catalog = catalog();
    catalog.search_path = vec![(String::from("app"), false), (String::from("public"), false)];
    catalog.tables = vec![table(None, "docs")];
    catalog.columns = vec![column(None, "docs", "id")];
    catalog.views = vec![view(Some("app"), "docs", false)];

    // `app` holds the name as a view, so the table in the default schema is
    // not reached, and asking for the view answers it.
    assert!(
        catalog
            .resolve_target_table(TargetName::new("docs", false), IdentifierCase::AsWritten)?
            .is_none()
    );
    assert!(
        catalog
            .resolve_target_view(TargetName::new("docs", false), IdentifierCase::AsWritten)?
            .is_some()
    );

    // The mirror: a table earlier on the path shadows a view later on it.
    catalog.tables = vec![table(Some("app"), "notes")];
    catalog.columns = vec![column(Some("app"), "notes", "id")];
    catalog.views = vec![view(None, "notes", false)];
    assert!(
        catalog
            .resolve_target_view(TargetName::new("notes", false), IdentifierCase::AsWritten)?
            .is_none()
    );
    assert!(
        catalog
            .resolve_target_table(TargetName::new("notes", false), IdentifierCase::AsWritten)?
            .is_some()
    );

    Ok(())
}

/// A sequence takes its name from the pool tables and views share, so the
/// inherited resolvers stop at a schema holding it, and the sequence lookups
/// answer only sequences.
#[test]
fn the_inherited_resolvers_count_sequences_in_the_pool() -> Result<(), LookupError> {
    let mut catalog = catalog();
    catalog.search_path = vec![(String::from("app"), false), (String::from("public"), false)];
    catalog.tables = vec![table(None, "docs")];
    catalog.columns = vec![column(None, "docs", "id")];
    catalog.sequences =
        vec![MemorySequence { schema: Some(String::from("app")), name: String::from("docs") }];
    let case = IdentifierCase::AsWritten;

    assert!(catalog.resolve_target_table(TargetName::new("docs", false), case)?.is_none());
    let sequence = catalog
        .resolve_target_sequence(TargetName::new("docs", false), case)?
        .expect("the path reaches the sequence in `app`");
    assert_eq!(sequence.sequence_schema(), Some("app"));
    assert!(catalog.sequence_by_target(TargetName::new("docs", false), case)?.is_none());
    assert!(
        catalog
            .sequence_by_target(TargetName::new("docs", false).with_schema("app", false), case)?
            .is_some()
    );

    // Mirrored, the table earlier on the path hides the sequence.
    catalog.tables = vec![table(Some("app"), "notes")];
    catalog.columns = vec![column(Some("app"), "notes", "id")];
    catalog.sequences = vec![MemorySequence { schema: None, name: String::from("notes") }];
    assert!(catalog.resolve_target_sequence(TargetName::new("notes", false), case)?.is_none());

    Ok(())
}

/// The rest of what a catalog inherits, answered without a parser in sight.
#[test]
fn the_inherited_accessors_answer_from_the_catalog() -> Result<(), LookupError> {
    let catalog = catalog();

    assert!(catalog.has_tables());
    assert_eq!(catalog.number_of_tables(), 3);
    assert_eq!(catalog.table_by_id(0).map(TableLike::table_name), Some("docs"));
    assert_eq!(catalog.maximum_number_of_columns()?, 2);
    assert!(catalog.schema("app").is_some());
    assert!(catalog.schema("\"App\"").is_none());
    assert!(catalog.role("reader").is_some());
    assert!(!catalog.has_policies());
    assert!(!catalog.has_table_grants());
    assert!(!catalog.has_column_grants());
    assert!(catalog.has_schemas());
    assert!(catalog.has_roles());
    assert!(!catalog.has_rls_tables()?);
    assert_eq!(catalog.number_of_rls_tables()?, 0);
    assert_eq!(catalog.table_dag().expect("the catalog has no cycles").len(), 3);
    // No table extends another here, and a table outside every extension
    // relationship is not a root.
    assert_eq!(catalog.root_tables()?.count(), 0);

    let docs = catalog
        .table_by_target(
            TargetName::new("docs", false).with_schema("app", false),
            IdentifierCase::AsWritten,
        )?
        .expect("the qualified lookup finds it");
    assert_eq!(docs.columns(&catalog)?.count(), 2);
    assert_eq!(docs.primary_key_columns(&catalog)?.count(), 1);
    let first_column = docs.columns(&catalog)?.next().expect("a column");
    assert_eq!(catalog.dialect().is_bool(&catalog, first_column), TypeMatch::No);
    let first_type = first_column.data_type(&catalog);
    assert_eq!(first_type.scalar_family(&catalog), Some(ScalarFamily::Int));
    assert_eq!(first_type.normalized_name(&catalog), "INT");
    assert!(!first_type.is_textual(&catalog));
    assert_eq!(first_type.fixed_binary_length(&catalog), None);
    assert_eq!(first_type.max_character_length(&catalog), None);
    assert_eq!(first_type.fractional_seconds_precision(&catalog), None);
    assert_eq!(first_type.numeric_scale(&catalog), None);
    assert_eq!(first_type.is_unsigned(&catalog), Some(false));
    assert_eq!(first_type.interval_fields(&catalog), None);
    assert_eq!(first_type.vector(&catalog), None);
    assert!(first_type.array_element(&catalog).is_none());
    assert_eq!(first_type.array_dimensions(&catalog), None);
    assert!(first_type.base_type(&catalog).is_none());
    assert!(first_type.domain(&catalog).is_none());

    Ok(())
}

/// A live catalog keeps one entry per column with the privilege spelled bare,
/// so the columns a column grant covers are the ones
/// `ColumnGrantLike::columns` answers, and the grant never holds on the
/// table. `ALL PRIVILEGES` on a column gives the four privileges a column can
/// carry and nothing table-wide, and a privilege no column can carry gives
/// nothing.
#[test]
fn a_column_grant_listing_no_columns_holds_on_its_own_columns() -> Result<(), LookupError> {
    let column_grant = |column_name: &str, privilege| {
        MemoryColumnGrant {
            table_name: String::from("orders"),
            column_name: String::from(column_name),
            privilege,
        }
    };
    let catalog = MemoryCatalog {
        tables: vec![table(None, "orders")],
        columns: ["id", "price", "quantity", "status"]
            .into_iter()
            .map(|name| column(None, "orders", name))
            .collect(),
        roles: vec![MemoryRole { name: String::from("anon"), name_is_quoted: false }],
        column_grants: vec![
            column_grant("id", Some(Action::Select { columns: None })),
            column_grant("quantity", Some(Action::Select { columns: None })),
            column_grant("status", None),
            column_grant("price", Some(Action::Delete)),
        ],
        ..MemoryCatalog::default()
    };
    let orders = &catalog.tables[0];
    let named = |names: &[&str]| {
        ColumnPrivilege::Columns(
            catalog.columns.iter().filter(|column| names.contains(&column.name.as_str())).collect(),
        )
    };

    let held = orders.privileges(&catalog.roles[0], &catalog)?;

    assert_eq!(held.select, named(&["id", "quantity", "status"]));
    assert_eq!(held.insert, named(&["status"]));
    assert_eq!(held.update, named(&["status"]));
    assert_eq!(held.references, named(&["status"]));
    assert!(!(held.delete || held.truncate || held.trigger || held.maintain));
    Ok(())
}

/// The inherited identity lookups find each relation in its own kind only,
/// and a column through the table that holds it.
#[test]
fn the_inherited_identity_lookups_answer_each_kind() -> Result<(), LookupError> {
    let mut catalog = catalog();
    catalog.views.push(view(Some("app"), "recent", false));
    catalog.materialized_views.push(view(Some("app"), "recent", true));

    let docs = catalog
        .table_by_target(
            TargetName::new("docs", false).with_schema("app", false),
            IdentifierCase::AsWritten,
        )?
        .expect("the qualified lookup finds it");
    let table = catalog.table_identity(docs).expect("the catalog holds the table");
    assert_eq!(catalog.table_by_identity(table), Some(docs));
    assert_eq!(catalog.view_by_identity(table), None);

    let recent = catalog.views().next().expect("a view");
    let view = catalog.view_identity(recent).expect("the catalog holds the view");
    assert_eq!(catalog.view_by_identity(view), Some(recent));
    assert_eq!(catalog.materialized_view_by_identity(view), None);
    let snapshot = catalog.materialized_views().next().expect("a materialized view");
    let materialized =
        catalog.materialized_view_identity(snapshot).expect("the catalog holds the view");
    assert_eq!(catalog.materialized_view_by_identity(materialized), Some(snapshot));
    assert_eq!(catalog.table_by_identity(materialized), None);

    let body = docs.columns(&catalog)?.nth(1).expect("a second column");
    let identity = catalog.column_identity(body).expect("the catalog holds the column");
    assert_eq!(catalog.column_by_identity(identity), Some(body));
    assert_eq!(catalog.column_identity(&column(Some("app"), "docs", "absent")), None);

    Ok(())
}

/// The inherited foreign table lookups answer from the foreign pool alone, and
/// a foreign table's column is reached by its identity.
#[test]
fn the_inherited_foreign_table_lookups_answer_only_foreign_tables() -> Result<(), LookupError> {
    let mut catalog = catalog();
    let mut remote = table(Some("app"), "remote");
    remote.foreign_source = Some(ForeignTableSource::new("warehouse", false, []));
    catalog.foreign_tables.push(remote);
    catalog.columns.push(column(Some("app"), "remote", "amount"));
    catalog.search_path = vec![(String::from("app"), false)];

    let target = || TargetName::new("remote", false);
    let reached = catalog
        .resolve_target_foreign_table(target(), IdentifierCase::AsWritten)?
        .expect("the path reaches the foreign table");
    assert_eq!(
        catalog.foreign_table_by_target(
            target().with_schema("app", false),
            IdentifierCase::AsWritten
        )?,
        Some(reached)
    );
    assert_eq!(catalog.resolve_target_table(target(), IdentifierCase::AsWritten)?, None);
    assert!(reached.is_foreign(&catalog)?);
    assert_eq!(
        reached.foreign_source(&catalog)?.map(ForeignTableSource::server_name),
        Some("warehouse")
    );
    assert_eq!(catalog.tables_and_foreign_tables().last(), Some(reached));
    assert!(matches!(
        catalog.resolve_target_relation(target(), IdentifierCase::AsWritten)?,
        Some(Relation::ForeignTable(table)) if table == reached
    ));
    assert!(matches!(
        catalog.resolve_bound_relation(target().with_schema("app", false))?,
        Some(Relation::ForeignTable(table)) if table == reached
    ));

    let identity = catalog.table_identity(reached).expect("the catalog holds it");
    assert_eq!(catalog.foreign_table_by_identity(identity), Some(reached));
    assert_eq!(catalog.table_by_identity(identity), None);
    let amount = reached.columns(&catalog)?.next().expect("a column");
    let column_identity = catalog.column_identity(amount).expect("the catalog holds it");
    assert_eq!(catalog.column_by_identity(column_identity), Some(amount));

    Ok(())
}

/// A catalog that models no virtual table answers every table as an
/// ordinary one through the inherited accessors.
#[test]
fn the_inherited_virtual_table_accessors_answer_no_virtual_table() -> Result<(), LookupError> {
    let mut catalog = catalog();
    catalog.tables.push(table(Some("app"), "notes_data"));
    let notes_data = catalog
        .table_by_target(
            TargetName::new("notes_data", false).with_schema("app", false),
            IdentifierCase::AsWritten,
        )?
        .expect("the catalog holds it");
    assert!(notes_data.virtual_source(&catalog)?.is_none());
    assert!(notes_data.shadow_owner(&catalog)?.is_none());
    let notes = catalog
        .table_by_target(
            TargetName::new("notes", false).with_schema("app", false),
            IdentifierCase::AsWritten,
        )?
        .expect("the catalog holds it");
    let id = notes.columns(&catalog)?.next().expect("a column");
    assert!(!id.is_hidden(&catalog)?);
    assert_eq!(id.declared_type_text(&catalog)?, None);
    Ok(())
}

/// A key column the table does not declare is an error, not a shorter key.
#[test]
fn an_unresolvable_key_column_stops_the_ordinals() -> Result<(), LookupError> {
    let mut catalog = catalog();
    let mut docs = table(Some("app"), "docs");
    docs.undeclared_key_column = Some(column(Some("app"), "docs", "dropped_id"));
    catalog.tables = vec![docs];
    catalog.columns = vec![
        column(Some("app"), "docs", "body"),
        column(Some("app"), "docs", "id"),
        column(Some("app"), "docs", "extra"),
    ];

    let docs = catalog
        .table_by_target(
            TargetName::new("docs", false).with_schema("app", false),
            IdentifierCase::AsWritten,
        )?
        .expect("the qualified lookup finds it");

    assert_eq!(docs.column_id_by_name("id", &catalog, IdentifierCase::AsWritten)?, Some(1));
    assert_eq!(docs.column_name_by_id(2, &catalog)?, Some("extra"));
    assert_eq!(docs.column_name_by_id(3, &catalog)?, None);
    assert_eq!(
        docs.primary_key_column_ids(&catalog),
        Err(LookupError::ColumnNotFound {
            table_name: String::from("docs"),
            column_name: String::from("dropped_id"),
            site: sql_traits::errors::ColumnLookupSite::Key,
        })
    );

    Ok(())
}

/// A key with no resolvable column at all is that same error, not an empty
/// key, and the first key column is the one named.
#[test]
fn a_wholly_unresolvable_key_names_its_first_column() {
    let mut catalog = catalog();
    let mut docs = table(Some("app"), "docs");
    docs.undeclared_key_column = Some(column(Some("app"), "docs", "dropped_id"));
    catalog.tables = vec![docs];
    catalog.columns = vec![column(Some("app"), "docs", "body")];

    let docs = catalog
        .table_by_target(
            TargetName::new("docs", false).with_schema("app", false),
            IdentifierCase::AsWritten,
        )
        .expect("unambiguous lookup")
        .expect("the qualified lookup finds it");

    assert_eq!(
        docs.primary_key_column_ids(&catalog),
        Err(LookupError::ColumnNotFound {
            table_name: String::from("docs"),
            column_name: String::from("dropped_id"),
            site: sql_traits::errors::ColumnLookupSite::Key,
        })
    );
}

#[test]
fn illegal_policy_clauses_cannot_add_runtime_terms() {
    use sqlparser::ast::Value;

    for mode in [CreatePolicyType::Permissive, CreatePolicyType::Restrictive] {
        for (command, has_using, has_check, statement) in [
            (CreatePolicyCommand::Select, true, true, RowStatement::Select),
            (CreatePolicyCommand::Select, false, true, RowStatement::Select),
            (CreatePolicyCommand::Delete, true, true, RowStatement::Delete { reads: false }),
            (CreatePolicyCommand::Delete, false, true, RowStatement::Delete { reads: false }),
            (CreatePolicyCommand::Insert, true, false, RowStatement::Insert { returning: false }),
            (CreatePolicyCommand::Insert, true, true, RowStatement::Insert { returning: false }),
        ] {
            let mut catalog = catalog();
            catalog.policies.push(MemoryPolicy {
                name: String::from("invalid"),
                table_name: String::from("docs"),
                command,
                mode,
                using: has_using.then(|| Expr::Value(Value::Boolean(true).into())),
                check: has_check.then(|| Expr::Value(Value::Boolean(true).into())),
            });
            let analysis = catalog.policies[0].clause_analysis(&catalog).expect("analysis");
            let error = if command == CreatePolicyCommand::Insert {
                sql_traits::errors::PolicyClauseError::UsingForInsert
            } else {
                sql_traits::errors::PolicyClauseError::WithCheckForSelectOrDelete
            };
            assert_eq!(analysis.invalid_clause(), Some(error));
            assert_eq!(analysis.command(), command);
            assert_eq!(analysis.mode(), mode);
            assert_eq!(analysis.clause(PolicyClause::Using).is_some(), has_using);
            assert_eq!(analysis.clause(PolicyClause::WithCheck).is_some(), has_check);
            assert_eq!(analysis.targets(PolicyClause::Using).collect::<Vec<_>>(), []);
            assert_eq!(analysis.targets(PolicyClause::WithCheck).collect::<Vec<_>>(), []);
            assert_eq!(analysis.missing_clauses().collect::<Vec<_>>(), []);
            let docs = &catalog.tables[0];
            let security =
                docs.row_security(statement, ActingRole::Public, &catalog).expect("settled");
            for gate in security.gates().expect("RLS applies") {
                assert_eq!(gate.permissive(), [], "{command:?} {mode:?}");
                assert_eq!(gate.restrictive(), [], "{command:?} {mode:?}");
            }
            catalog.policies.push(MemoryPolicy {
                name: String::from("valid"),
                table_name: String::from("docs"),
                command: CreatePolicyCommand::All,
                mode: CreatePolicyType::Permissive,
                using: Some(Expr::Value(Value::Boolean(true).into())),
                check: None,
            });
            let security = catalog.tables[0]
                .row_security(statement, ActingRole::Public, &catalog)
                .expect("settled");
            for gate in security.gates().expect("RLS applies") {
                assert_eq!(
                    gate.permissive().iter().map(|term| term.policy().name()).collect::<Vec<_>>(),
                    ["valid"],
                    "{command:?} {mode:?}"
                );
                assert_eq!(gate.restrictive(), [], "{command:?} {mode:?}");
            }
        }
    }
}

#[test]
fn legal_policy_commands_route_each_clause_and_diagnose_missing_prerequisites() {
    use PolicyTarget::{Delete, Insert, Select, UpdateCheck, UpdateUsing};
    use sqlparser::ast::Value;

    for (command, visibility, checks) in [
        (CreatePolicyCommand::All, &[Select, UpdateUsing, Delete][..], &[Insert, UpdateCheck][..]),
        (CreatePolicyCommand::Select, &[Select][..], &[][..]),
        (CreatePolicyCommand::Insert, &[][..], &[Insert][..]),
        (CreatePolicyCommand::Update, &[UpdateUsing][..], &[UpdateCheck][..]),
        (CreatePolicyCommand::Delete, &[Delete][..], &[][..]),
    ] {
        for mode in [CreatePolicyType::Permissive, CreatePolicyType::Restrictive] {
            for (has_using, has_check) in
                [(false, false), (true, false), (false, true), (true, true)]
            {
                if (has_using && visibility.is_empty()) || (has_check && checks.is_empty()) {
                    continue;
                }
                let policy = MemoryPolicy {
                    name: String::from("p"),
                    table_name: String::from("docs"),
                    command,
                    mode,
                    using: has_using.then(|| Expr::Value(Value::Boolean(false).into())),
                    check: has_check.then(|| Expr::Value(Value::Boolean(true).into())),
                };
                let catalog = catalog();
                let borrowed_policy = &policy;
                let analysis =
                    PolicyLike::clause_analysis(&borrowed_policy, &catalog).expect("analysis");
                assert_eq!(analysis.command(), command);
                assert_eq!(analysis.mode(), mode);
                assert_eq!(analysis.invalid_clause(), None);
                for target in [Select, Insert, UpdateUsing, UpdateCheck, Delete] {
                    let expected = if checks.contains(&target) && has_check {
                        Some(PolicyClause::WithCheck)
                    } else if has_using
                        && (visibility.contains(&target) || checks.contains(&target))
                    {
                        Some(PolicyClause::Using)
                    } else {
                        None
                    };
                    assert_eq!(
                        analysis.source(target),
                        expected,
                        "{command:?} {mode:?} {has_using} {has_check} {target:?}"
                    );
                    if let Some(source) = expected {
                        let expected_value =
                            if source == PolicyClause::Using { "false" } else { "true" };
                        assert_eq!(
                            analysis
                                .clause(source)
                                .expect("source exists")
                                .expression()
                                .to_string(),
                            expected_value
                        );
                    }
                }
                let mut expected_missing = Vec::new();
                if !has_using && !visibility.is_empty() {
                    expected_missing.push((
                        PolicyClause::Using,
                        visibility.iter().map(|target| target.command()).collect::<Vec<_>>(),
                    ));
                }
                if !has_using && !has_check && checks.contains(&Insert) {
                    expected_missing.push((PolicyClause::WithCheck, vec![GatedCommand::Insert]));
                }
                assert_eq!(
                    analysis
                        .missing_clauses()
                        .map(|missing| (missing.clause(), missing.commands().collect::<Vec<_>>()))
                        .collect::<Vec<_>>(),
                    expected_missing,
                    "{command:?} {mode:?} {has_using} {has_check}"
                );
            }
        }
    }
}

#[test]
fn an_engine_without_operator_or_cast_catalogs_answers_none() {
    let database = MemoryCatalog::default();
    assert!(database.operators().is_none());
    assert!(database.casts().is_none());
    assert!(database.type_facts(TargetName::new("int4", false)).is_none());
    assert_eq!(database.new_function_executable_by_public(None, "public"), None);
    assert!(database.default_privileges().is_none());
}

#[test]
fn a_catalog_without_sqlite_options_declares_neither() {
    let docs = table(Some("app"), "docs");
    assert!(!docs.is_strict());
    assert!(!docs.is_without_rowid());
}

/// A catalog storing a type as its name alone takes SQLite's affinity from that
/// name.
#[test]
fn the_inherited_sqlite_affinity_reads_the_type_name() {
    let catalog = catalog();
    let affinities = ["BIGINT", "VARCHAR(5)", "", "FLOAT", "DECIMAL(10,2)"]
        .map(|name| MemoryDataType(name.to_owned()).sqlite_affinity(&catalog));
    assert_eq!(
        affinities,
        [Affinity::Integer, Affinity::Text, Affinity::Blob, Affinity::Real, Affinity::Numeric]
    );
}

#[test]
fn unrecorded_occurrences_remain_unavailable() -> Result<(), LookupError> {
    let database = catalog();
    let column = column(None, "records", "amount");
    assert!(column.expression_bindings(&database)?.is_none());
    assert!(std::sync::Arc::new(column).expression_bindings(&database)?.is_none());
    let domain = MemoryDomain {
        name: "amount".into(),
        schema: None,
        data_type: MemoryDataType("integer".into()),
    };
    assert!(domain.expression_bindings(&database)?.is_none());
    let check = MemoryCheckConstraint {
        table_name: "records".into(),
        expression: Parser::new(&GenericDialect {})
            .try_with_sql("TRUE")
            .expect("expression tokenizes")
            .parse_expr()
            .expect("expression parses"),
    };
    assert!(check.expression_bindings(&database)?.is_none());
    let function = function(None, "amount", &[]);
    assert_eq!(function.origin(&database), CatalogOrigin::Unknown);
    Ok(())
}

#[test]
fn missing_cast_catalog_cannot_claim_a_conversion() {
    let database = catalog();
    let integer = sqlparser_expr_eval::Type::Builtin(
        sqlparser_expr_eval::builtin_type(&sqlparser::ast::DataType::Integer(None))
            .expect("integer is builtin"),
    );
    let bigint = sqlparser_expr_eval::Type::Builtin(
        sqlparser_expr_eval::builtin_type(&sqlparser::ast::DataType::BigInt(None))
            .expect("bigint is builtin"),
    );
    assert!(database.cast_between(&integer, &bigint).is_none());
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct MemoryCast {
    source: &'static str,
    target: &'static str,
}

impl Metadata for MemoryCast {
    type Meta = ();
}

impl CastLike for MemoryCast {
    type DB = MemoryCatalog;

    fn source_type<'database>(
        &'database self,
        _database: &'database Self::DB,
    ) -> TargetName<'database> {
        TargetName::new(self.source, false).with_schema("pg_catalog", false)
    }

    fn target_type<'database>(
        &'database self,
        _database: &'database Self::DB,
    ) -> TargetName<'database> {
        TargetName::new(self.target, false).with_schema("pg_catalog", false)
    }

    fn context(&self) -> CastContext {
        CastContext::Implicit
    }

    fn method(&self) -> CastMethod {
        CastMethod::Binary
    }

    fn function<'database>(
        &'database self,
        _database: &'database Self::DB,
    ) -> Option<&'database MemoryFunction> {
        None
    }
}

#[test]
fn cast_scan_matches_both_canonical_endpoints() {
    let database = MemoryCatalog {
        casts: Some(vec![
            MemoryCast { source: "int8", target: "int4" },
            MemoryCast { source: "int4", target: "int2" },
            MemoryCast { source: "int4", target: "int8" },
        ]),
        ..MemoryCatalog::default()
    };
    let integer = sqlparser_expr_eval::Type::Builtin(
        sqlparser_expr_eval::builtin_type(&sqlparser::ast::DataType::Integer(None))
            .expect("integer is builtin"),
    );
    let bigint = sqlparser_expr_eval::Type::Builtin(
        sqlparser_expr_eval::builtin_type(&sqlparser::ast::DataType::BigInt(None))
            .expect("bigint is builtin"),
    );
    let selected = database.cast_between(&integer, &bigint).expect("cast exists");
    assert_eq!(selected.source, "int4");
    assert_eq!(selected.target, "int8");
    assert_eq!(selected.origin(&database), CatalogOrigin::Unknown);
    assert!(database.cast_between(&bigint, &bigint).is_none());
}

/// A `pg_catalog` operator over built-in operand types.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct MemoryOperator {
    name: &'static str,
    left: Option<&'static str>,
    right: &'static str,
}

impl Metadata for MemoryOperator {
    type Meta = ();
}

impl OperatorLike for MemoryOperator {
    type DB = MemoryCatalog;

    fn target_name(&self) -> TargetName<'_> {
        TargetName::new(self.name, false).with_schema("pg_catalog", false)
    }

    fn kind(&self) -> OperatorKind {
        if self.left.is_some() { OperatorKind::Binary } else { OperatorKind::Prefix }
    }

    fn left_type<'db>(&'db self, _database: &'db Self::DB) -> Option<TargetName<'db>> {
        self.left.map(|left| TargetName::new(left, false).with_schema("pg_catalog", false))
    }

    fn right_type<'db>(&'db self, _database: &'db Self::DB) -> Option<TargetName<'db>> {
        Some(TargetName::new(self.right, false).with_schema("pg_catalog", false))
    }

    fn result_type<'db>(&'db self, _database: &'db Self::DB) -> Option<TargetName<'db>> {
        Some(TargetName::new("bool", false).with_schema("pg_catalog", false))
    }

    fn implementation<'db>(&'db self, _database: &'db Self::DB) -> Option<&'db MemoryFunction> {
        None
    }

    fn commutator<'db>(&'db self, _database: &'db Self::DB) -> Option<&'db Self> {
        None
    }

    fn negator<'db>(&'db self, _database: &'db Self::DB) -> Option<&'db Self> {
        None
    }

    fn can_hash(&self) -> bool {
        false
    }

    fn can_merge(&self) -> bool {
        false
    }

    fn restriction_estimator<'db>(
        &'db self,
        _database: &'db Self::DB,
    ) -> Option<&'db MemoryFunction> {
        None
    }

    fn join_estimator<'db>(&'db self, _database: &'db Self::DB) -> Option<&'db MemoryFunction> {
        None
    }
}

/// A database keeping no operator index resolves an invocation among the
/// operators of the invoked name and kind it holds.
#[test]
fn operator_resolution_without_an_index_reads_the_named_operators() {
    let database = MemoryCatalog {
        operators: Some(vec![
            MemoryOperator { name: "<", left: Some("int4"), right: "int4" },
            MemoryOperator { name: "=", left: None, right: "int4" },
            MemoryOperator { name: "=", left: Some("int8"), right: "int8" },
            MemoryOperator { name: "=", left: Some("int4"), right: "int4" },
        ]),
        ..MemoryCatalog::default()
    };
    let int4 = || OperandType::Known { type_name: TargetName::new("int4", false), typmod: None };
    let resolution = database.resolve_operator(
        TargetName::new("=", false),
        Some(int4()),
        int4(),
        IdentifierCase::AsWritten,
    );
    let declared = MemoryOperator { name: "=", left: Some("int4"), right: "int4" };
    assert!(matches!(
        resolution,
        OperatorResolution::Selected(selected) if *selected.operator() == declared
    ));
}

/// A catalog keeping no argument types reads them from the declarations, and
/// answers none for a declaration naming no type.
#[test]
fn argument_types_without_a_kept_copy_are_read_from_the_declaration() {
    let database = MemoryCatalog::default();
    let mood = TargetName::new("mood", false).with_schema("app", false);
    assert_eq!(
        *database.argument_catalog_types(&function(None, "f", &["app.mood", "not a type ("])),
        [Some(sql_traits::structs::CatalogType::new(&mood)), None]
    );
}

/// A catalog keeping no answers for the proofs over trigger functions works
/// them out from the triggers, policies and columns it holds.
#[test]
fn trigger_proof_answers_without_a_kept_copy_are_read_from_the_catalog() -> Result<(), LookupError>
{
    use sqlparser::ast::Value;

    let trigger = |name: &str, function_name: Option<&str>| {
        MemoryTrigger {
            name: String::from(name),
            table_name: String::from("docs"),
            function_name: function_name.map(String::from),
        }
    };
    let policy = |name: &str, admitted: Option<bool>| {
        MemoryPolicy {
            name: String::from(name),
            table_name: String::from("docs"),
            command: CreatePolicyCommand::All,
            mode: CreatePolicyType::Permissive,
            using: admitted.map(|value| Expr::Value(Value::Boolean(value).into())),
            check: None,
        }
    };
    let mut database = catalog();
    database.triggers = vec![
        trigger("second", Some("touch")),
        trigger("inline", None),
        trigger("first", Some("touch")),
    ];
    database.policies =
        vec![policy("open", Some(true)), policy("closed", Some(false)), policy("bare", None)];
    database.columns.push(MemoryColumn { nullable: true, ..column(None, "docs", "note") });

    let executing =
        |function| database.triggers_executing(function).map(TriggerLike::name).collect::<Vec<_>>();
    assert_eq!(executing(&database.functions[0]), ["second", "first"]);
    assert_eq!(executing(&database.functions[1]), [""; 0]);

    let admitted = database
        .policies()
        .map(|policy| database.policy_admits_every_row(policy))
        .collect::<Result<Vec<_>, _>>()?;
    assert_eq!(admitted, [true, false, false]);

    let required = database.columns.first().expect("the catalog holds columns");
    let nullable = database.columns.last().expect("the catalog holds columns");
    assert_ne!(database.stored_column_values(required)?, database.stored_column_values(nullable)?);
    Ok(())
}

/// A catalog keeping no answers follows its foreign keys afresh, from a table
/// to those it extends through another.
#[test]
fn a_catalog_without_kept_answers_reads_the_tables_extended() -> Result<(), LookupError> {
    let key = |host: &str, referenced: &str| {
        MemoryForeignKey {
            name: None,
            host_table_name: String::from(host),
            referenced_table_name: String::from(referenced),
        }
    };
    let names = ["top", "middle", "bottom"];
    let mut database = MemoryCatalog {
        tables: names.map(|name| table(None, name)).to_vec(),
        columns: names.map(|name| column(None, name, "id")).to_vec(),
        foreign_keys: vec![key("middle", "top"), key("bottom", "middle")],
        ..catalog()
    };
    assert!(database.is_extension_foreign_key(&database.foreign_keys[0])?);
    let extended = |database: &MemoryCatalog| {
        let tables = database.ancestral_extended_tables(&database.tables[2])?;
        Ok::<_, LookupError>(tables.map(|table| table.name.clone()).collect::<Vec<_>>())
    };
    assert_eq!(extended(&database)?, ["middle", "top"]);

    database.foreign_keys[0] = key("middle", "absent");
    assert_eq!(
        extended(&database),
        Err(LookupError::TableNotFound { object_name: String::from("absent") })
    );
    Ok(())
}

/// A catalog keeping no answers finds the inheritors of a table by reading
/// the parents of every table.
#[test]
fn a_catalog_without_kept_answers_reads_the_inheritors() -> Result<(), LookupError> {
    let mut database = MemoryCatalog {
        tables: ["parent", "child", "grandchild"].map(|name| table(None, name)).to_vec(),
        ..catalog()
    };
    database.tables[1].parent = Some(String::from("parent"));
    database.tables[2].parent = Some(String::from("child"));
    let inheritors = |position: usize| {
        let tables = database.tables[position].inheritors(&database)?;
        Ok::<_, LookupError>(tables.map(|table| table.name.as_str()).collect::<Vec<_>>())
    };
    assert_eq!(inheritors(0)?, ["child"]);
    assert_eq!(inheritors(1)?, ["grandchild"]);
    assert_eq!(inheritors(2)?, [""; 0]);
    Ok(())
}
