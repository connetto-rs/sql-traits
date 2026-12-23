//! A function and a table grant of a profile other than the parser's, held by
//! a `GenericDB`, which parses the body of the function once and finds the
//! metadata of the grant without comparing it with every grant.
#![allow(clippy::expect_used, clippy::panic)]

extern crate alloc;

use alloc::{borrow::Cow, sync::Arc};
use core::{
    cell::Cell,
    cmp::Ordering,
    hash::{Hash, Hasher},
    ptr,
};

use sql_traits::{
    errors::LookupError, prelude::*, structs::generic_db::GenericDBBuilder,
    traits::grant::GrantTarget, utils::identifier_resolution::SearchPath,
};
use sqlparser::ast::{
    Action, ArgMode, Expr, FunctionCalledOnNull, FunctionDefinitionSetParam, FunctionSecurity,
    Grantee,
};

use crate::operator_profile::{AlternateDialect, EmptyKinds, NoneKind, WrittenName, written_name};

/// A profile holding written functions and counted table grants.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct WrittenProfile;

impl EmptyKinds for WrittenProfile {}

type WrittenDB = GenericDB<WrittenProfile>;

impl SchemaProfile for WrittenProfile {
    type Table = NoneKind<Self>;
    type View = Absent<WrittenDB>;
    type MaterializedView = Absent<WrittenDB>;
    type Sequence = Absent<WrittenDB>;
    type Column = NoneKind<Self>;
    type DataType = WrittenName<Self>;
    type Index = NoneKind<Self>;
    type MaterializedViewIndex = Absent<WrittenDB>;
    type UniqueIndex = NoneKind<Self>;
    type ExclusionIndex = NoneKind<Self>;
    type ForeignKey = NoneKind<Self>;
    type Function = WrittenFunction;
    type Operator = Absent<WrittenDB>;
    type Cast = Absent<WrittenDB>;
    type CheckConstraint = NoneKind<Self>;
    type Trigger = NoneKind<Self>;
    type Rule = Absent<WrittenDB>;
    type Extension = Absent<WrittenDB>;
    type Domain = Absent<WrittenDB>;
    type UserDefinedType = Absent<WrittenDB>;
    type Policy = Absent<WrittenDB>;
    type Role = NoneKind<Self>;
    type RoleMembership = NoneKind<Self>;
    type Schema = NoneKind<Self>;
    type TableGrant = CountedGrant;
    type ColumnGrant = NoneKind<Self>;
    type Dialect = AlternateDialect<Self>;
    type Ingestion = ();

    fn default_ingestion(_dialect: &Self::Dialect) -> Self::Ingestion {}

    fn initial_schemas(
        _dialect: &Self::Dialect,
    ) -> impl IntoIterator<Item = (Arc<Self::Schema>, Meta<Self::Schema>)> {
        core::iter::empty::<(Arc<NoneKind<Self>>, ())>()
    }

    fn written_data_type<'a, S: AsRef<str>>(
        _database: &'a GenericDB<Self>,
        written: &'a sqlparser::ast::DataType,
        _search_path: &[(S, bool)],
    ) -> Cow<'a, Self::DataType> {
        written_name(written)
    }

    fn is_foreign_table(_metadata: &Meta<Self::Table>) -> bool {
        false
    }
}

fn builder() -> GenericDBBuilder<WrittenProfile> {
    GenericDBBuilder::new(String::from("profile"), AlternateDialect::default())
}

/// An SQL function as a catalog loaded outside the parser holds it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct WrittenFunction {
    name: &'static str,
    body: &'static str,
}

impl Metadata for WrittenFunction {
    type Meta = ();
}

impl FunctionLike for WrittenFunction {
    type DB = WrittenDB;

    fn name(&self) -> &str {
        self.name
    }

    fn target_name(&self) -> TargetName<'_> {
        TargetName::new(self.name, false)
    }

    fn argument_types<'db>(
        &'db self,
        _database: &'db Self::DB,
    ) -> impl Iterator<Item = &'db WrittenName<WrittenProfile>> {
        core::iter::empty()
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

    fn return_type<'db>(
        &'db self,
        _database: &'db Self::DB,
    ) -> Option<&'db WrittenName<WrittenProfile>> {
        None
    }

    fn returns_set(&self) -> bool {
        false
    }

    fn estimated_rows(&self) -> Option<f32> {
        None
    }

    fn argument_modes(&self) -> impl Iterator<Item = ArgMode> {
        core::iter::empty()
    }

    fn returned_columns<'db>(
        &'db self,
        _database: &'db Self::DB,
    ) -> impl Iterator<Item = (TargetName<'db>, &'db WrittenName<WrittenProfile>)> {
        core::iter::empty()
    }

    fn argument_default_count(&self) -> usize {
        0
    }

    fn argument_defaults(&self) -> impl Iterator<Item = Option<&Expr>> {
        core::iter::empty()
    }

    fn result_type_name<'db>(&'db self, _database: &'db Self::DB) -> Option<Cow<'db, str>> {
        None
    }

    fn kind(&self, _database: &Self::DB) -> Result<FunctionKind, LookupError> {
        Ok(FunctionKind::Normal)
    }

    fn aggregate_kind(&self, _database: &Self::DB) -> Result<Option<AggregateKind>, LookupError> {
        Ok(None)
    }

    fn language(&self) -> Option<&str> {
        Some("sql")
    }

    fn language_is_quoted(&self) -> bool {
        false
    }

    fn written_body(&self) -> Option<FunctionBody<'_>> {
        Some(FunctionBody::Text(self.body))
    }

    fn configuration_parameters(&self) -> &[FunctionDefinitionSetParam] {
        &[]
    }

    fn search_path<'db>(
        &'db self,
        _database: &'db Self::DB,
    ) -> Result<Option<SearchPath<'db>>, LookupError> {
        Ok(None)
    }

    fn bound_body_functions<'db>(
        &self,
        _database: &'db Self::DB,
    ) -> Result<impl Iterator<Item = &'db Self> + use<'db>, LookupError>
    where
        Self: 'db,
    {
        Ok(core::iter::empty())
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

    fn extension<'db>(
        &self,
        _database: &'db Self::DB,
    ) -> Result<Option<&'db Absent<WrittenDB>>, LookupError> {
        Ok(None)
    }

    fn extension_privileges<'db>(
        &'db self,
        _database: &'db Self::DB,
    ) -> Result<impl Iterator<Item = ExtensionGrant<'db>>, LookupError> {
        Ok(core::iter::empty())
    }

    fn is_executable_by_public(&self, _database: &Self::DB) -> Result<bool, LookupError> {
        Ok(true)
    }

    fn can_execute(
        &self,
        _role: &NoneKind<WrittenProfile>,
        _database: &Self::DB,
    ) -> Result<bool, LookupError> {
        Ok(true)
    }

    fn execute_holders<'db>(
        &'db self,
        _database: &'db Self::DB,
    ) -> Result<impl Iterator<Item = PrivilegeHolder<'db>>, LookupError> {
        Ok(core::iter::empty())
    }

    fn can_grant_execute(
        &self,
        _role: &NoneKind<WrittenProfile>,
        _database: &Self::DB,
    ) -> Result<bool, LookupError> {
        Ok(false)
    }
}

thread_local! {
    static COMPARISONS: Cell<u32> = const { Cell::new(0) };
}

/// A table grant counting on its thread every comparison made of it.
#[derive(Debug, Clone)]
struct CountedGrant {
    table: String,
}

impl CountedGrant {
    fn on(table: u32) -> Self {
        Self { table: format!("t{table:03}") }
    }
}

impl PartialEq for CountedGrant {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other).is_eq()
    }
}

impl Eq for CountedGrant {}

impl Hash for CountedGrant {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.table.hash(state);
    }
}

impl PartialOrd for CountedGrant {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for CountedGrant {
    fn cmp(&self, other: &Self) -> Ordering {
        COMPARISONS.set(COMPARISONS.get() + 1);
        self.table.cmp(&other.table)
    }
}

impl Metadata for CountedGrant {
    type Meta = u32;
}

impl GrantLike for CountedGrant {
    type DB = WrittenDB;

    fn privileges<'db>(&'db self, _database: &'db Self::DB) -> impl Iterator<Item = &'db Action>
    where
        Self: 'db,
    {
        core::iter::empty()
    }

    fn is_all_privileges(&self) -> bool {
        false
    }

    fn grantees<'db>(&'db self, _database: &'db Self::DB) -> impl Iterator<Item = &'db Grantee>
    where
        Self: 'db,
    {
        core::iter::empty()
    }

    fn applies_to_public(&self) -> bool {
        false
    }

    fn target(&self) -> GrantTarget<impl Iterator<Item = TargetName<'_>>> {
        GrantTarget::Tables(core::iter::once(TargetName::new(&self.table, false)))
    }

    fn with_grant_option(&self) -> bool {
        false
    }

    fn granted_by<'a>(&'a self, _database: &'a Self::DB) -> Option<&'a str> {
        None
    }

    fn applies_to_role(&self, _role: &NoneKind<WrittenProfile>) -> bool {
        false
    }
}

impl TableGrantLike for CountedGrant {
    fn tables<'a>(
        &'a self,
        _database: &'a Self::DB,
    ) -> impl Iterator<Item = &'a NoneKind<WrittenProfile>> {
        core::iter::empty()
    }

    fn relations<'a>(
        &'a self,
        _database: &'a Self::DB,
    ) -> impl Iterator<Item = Relation<'a, Self::DB>> {
        core::iter::empty()
    }

    fn applies_to_table(&self, _table: &NoneKind<WrittenProfile>, _database: &Self::DB) -> bool {
        false
    }
}

#[test]
fn a_held_body_of_another_function_type_is_parsed_once() {
    let database: WrittenDB = builder()
        .add_function(Arc::new(WrittenFunction { name: "one", body: "SELECT 1" }), ())
        .into();
    let one = database.functions_named("one").next().expect("function exists");
    let (Ok(ParsedBody::Statements(first)), Ok(ParsedBody::Statements(second))) =
        (one.parsed_body(&database), one.parsed_body(&database))
    else {
        panic!("an SQL body parses into statements");
    };
    assert_eq!(first[0].to_string(), "SELECT 1");
    assert!(ptr::eq(first.as_ptr(), second.as_ptr()));
}

#[test]
fn a_grant_finds_its_metadata_by_few_comparisons() {
    const GRANTS: u32 = 256;
    let database: WrittenDB = (0..GRANTS)
        .map(|table| (CountedGrant::on(table), table))
        .chain([(CountedGrant::on(7), GRANTS)])
        .fold(builder(), |builder, (grant, metadata)| {
            builder.add_table_grant(Arc::new(grant), metadata)
        })
        .into();
    assert_eq!(database.table_grant_metadata(&CountedGrant::on(GRANTS)), None);
    for table in 0..GRANTS {
        let grant = CountedGrant::on(table);
        COMPARISONS.set(0);
        assert_eq!(database.table_grant_metadata(&grant), Some(&table));
        assert!(COMPARISONS.get() <= 2 * GRANTS.ilog2(), "{}", COMPARISONS.get());
    }
}

#[test]
fn shared_metadata_is_held_without_a_copy() {
    let metadata = Arc::new(7);
    let grant = CountedGrant::on(1);
    let [first, second]: [WrittenDB; 2] = core::array::from_fn(|_| {
        builder().add_table_grant(Arc::new(grant.clone()), Arc::clone(&metadata)).into()
    });
    for database in [first, second] {
        let held = database.table_grant_metadata(&grant).expect("grant exists");
        assert!(ptr::eq(held, metadata.as_ref()));
    }
}
