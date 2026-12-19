//! The set of object kinds a [`GenericDB`] holds.
//!
//! [`GenericDB`] is generic over every kind of thing a schema contains, and
//! naming those one type parameter each made the container's parameter list
//! grow by one for every kind added, repeated at every impl block. A profile
//! carries them as associated types instead, so the container takes a single
//! parameter and a new kind costs one associated type and one field.

use alloc::{borrow::Cow, sync::Arc};

use crate::{
    structs::{DefaultPrivilege, GenericDB, TargetName, TypeFacts},
    traits::{
        CastLike, CheckConstraintLike, ColumnCollation, ColumnGrantLike, ColumnLike, DataTypeLike,
        DialectLike, DomainLike, ExtensionLike, ForeignKeyLike, FunctionLike, IndexLike, Metadata,
        OperatorLike, PolicyLike, RoleLike, RoleMembershipLike, RuleLike, SchemaLike, SequenceLike,
        TableGrantLike, TableIndexLike, TableLike, TriggerLike, UniqueIndexLike,
        UserDefinedTypeLike, ViewLike,
    },
};

/// The metadata a schema object carries.
///
/// A shorthand for the [`Metadata::Meta`] projection, which a profile's
/// associated types would otherwise spell out in full at every field and
/// signature.
pub type Meta<K> = <K as Metadata>::Meta;

/// One schema object of a kind, paired with the metadata recorded for it.
///
/// This is how every collection in a [`GenericDB`] and its builder stores a
/// kind, so an object and its metadata can never drift apart. Both halves are
/// shared, so a snapshot of the builder copies pointers, and a change to the
/// metadata copies it first only while a snapshot still holds it.
/// Crate-private: it describes storage, and no public signature names it.
pub(crate) type Stored<K> = (Arc<K>, Arc<Meta<K>>);

/// One schema object of a kind that keeps an identity, paired with its
/// metadata and that identity, shared as [`Stored`] shares them.
pub(crate) type Identified<K, I> = (Arc<K>, Arc<Meta<K>>, I);

/// The concrete types a [`GenericDB`] stores for each kind of schema object.
///
/// One implementation exists per source representation. The parser's is
/// [`SqlparserProfile`](crate::structs::SqlparserProfile), reached through the
/// [`ParserDB`](crate::structs::ParserDB) alias.
///
/// Each associated type is bound to the database it belongs to, so an
/// implementation cannot mix kinds from two different databases. A kind the
/// engine does not have is named as [`Absent`](crate::structs::Absent).
pub trait SchemaProfile: Sized + 'static {
    /// The tables the schema holds.
    type Table: TableLike<DB = GenericDB<Self>>;
    /// The plain views the schema holds.
    type View: ViewLike<DB = GenericDB<Self>>;
    /// The materialized views the schema holds.
    type MaterializedView: ViewLike<DB = GenericDB<Self>>;
    /// The sequences the schema holds.
    type Sequence: SequenceLike<DB = GenericDB<Self>>;
    /// The columns the schema holds.
    type Column: ColumnLike<DB = GenericDB<Self>>;
    /// The declared data types of the columns the schema holds.
    type DataType: DataTypeLike<DB = GenericDB<Self>> + Clone;
    /// The indexes on tables the schema holds.
    type Index: TableIndexLike<DB = GenericDB<Self>>;
    /// The indexes on materialized views the schema holds.
    type MaterializedViewIndex: IndexLike<DB = GenericDB<Self>>;
    /// The unique indexes the schema holds.
    type UniqueIndex: UniqueIndexLike<DB = GenericDB<Self>>;
    /// The indexes the exclusion constraints of the schema build.
    type ExclusionIndex: TableIndexLike<DB = GenericDB<Self>>;
    /// The foreign keys the schema holds.
    type ForeignKey: ForeignKeyLike<DB = GenericDB<Self>>;
    /// The functions the schema holds, owned so the functions an engine
    /// provides can be shared by every database of the process.
    type Function: FunctionLike<DB = GenericDB<Self>> + 'static;
    /// The operators the catalog holds.
    type Operator: OperatorLike<DB = GenericDB<Self>>;
    /// The casts the catalog holds.
    type Cast: CastLike<DB = GenericDB<Self>>;
    /// The check constraints the schema holds.
    type CheckConstraint: CheckConstraintLike<DB = GenericDB<Self>>;
    /// The triggers the schema holds.
    type Trigger: TriggerLike<DB = GenericDB<Self>>;
    /// The rewrite rules the schema holds.
    type Rule: RuleLike<DB = GenericDB<Self>>;
    /// The extensions the database holds.
    type Extension: ExtensionLike<DB = GenericDB<Self>>;
    /// The domains the schema holds.
    type Domain: DomainLike<DB = GenericDB<Self>>;
    /// The user-defined types the schema holds.
    type UserDefinedType: UserDefinedTypeLike<DB = GenericDB<Self>>;
    /// The row-security policies the schema holds.
    type Policy: PolicyLike<DB = GenericDB<Self>>;
    /// The roles the schema holds.
    type Role: RoleLike<DB = GenericDB<Self>>;
    /// The role memberships the database holds.
    type RoleMembership: RoleMembershipLike<DB = GenericDB<Self>>;
    /// The schemas the database holds.
    type Schema: SchemaLike<DB = GenericDB<Self>>;
    /// The table-level grants the schema holds.
    type TableGrant: TableGrantLike<DB = GenericDB<Self>>;
    /// The column-level grants the schema holds.
    type ColumnGrant: ColumnGrantLike<DB = GenericDB<Self>>;
    /// The SQL dialect the schema is expressed in.
    type Dialect: DialectLike<DB = GenericDB<Self>>;
    /// The state a built database carries beyond the schema objects
    /// themselves, which statement-by-statement ingestion resumes from and
    /// which holds the catalogs the profile answers, such as the operators
    /// [`Self::operators`], the casts [`Self::casts`] and the type facts
    /// [`Self::type_facts`] read.
    ///
    /// The parser profile stores its access-resolution mode, the active
    /// PostgreSQL catalog, and metadata for collations the ingested DDL
    /// created. A profile loading its catalog from a live engine stores the
    /// loaded entries and seals them in with
    /// [`GenericDBBuilder::into_database`](crate::structs::generic_db::GenericDBBuilder::into_database).
    type Ingestion: Clone + core::fmt::Debug + Send + Sync;

    /// Returns the state a fresh ingestion starts from under the given
    /// dialect, before any statement applies.
    ///
    /// Dialect-aware so a directly built database resumes under its
    /// dialect's defaults: the parser profile answers PostgreSQL with the
    /// full default catalog and every other dialect with an empty one.
    fn default_ingestion(dialect: &Self::Dialect) -> Self::Ingestion;

    /// Returns the operator catalog `ingestion` holds under `dialect`, or
    /// `None` when it is unavailable, which a loaded empty catalog is not.
    fn operators<'a>(
        _dialect: &'a Self::Dialect,
        _ingestion: &'a Self::Ingestion,
    ) -> Option<impl Iterator<Item = &'a Self::Operator>>
    where
        Self::Operator: 'a,
    {
        None::<core::iter::Empty<&'a Self::Operator>>
    }

    /// Returns the cast catalog `ingestion` holds under `dialect`, or `None`
    /// when it is unavailable, which a loaded empty catalog is not.
    fn casts<'a>(
        _dialect: &'a Self::Dialect,
        _ingestion: &'a Self::Ingestion,
    ) -> Option<impl Iterator<Item = &'a Self::Cast>>
    where
        Self::Cast: 'a,
    {
        None::<core::iter::Empty<&'a Self::Cast>>
    }

    /// Returns the conversion facts of the type `type_name` names in
    /// `database`, whose state is `ingestion`, or `None` when the profile
    /// holds no facts for it.
    fn type_facts<'a>(
        _database: &'a GenericDB<Self>,
        _ingestion: &'a Self::Ingestion,
        _type_name: TargetName<'_>,
    ) -> Option<TypeFacts<'a>> {
        None
    }

    /// Returns the type `written` names in `database` along `search_path`, as
    /// [`DatabaseLike::written_data_type`](crate::traits::DatabaseLike::written_data_type) answers.
    fn written_data_type<'a, S: AsRef<str>>(
        database: &'a GenericDB<Self>,
        written: &'a sqlparser::ast::DataType,
        search_path: &[(S, bool)],
    ) -> Cow<'a, Self::DataType>;

    /// Returns the collation `name` names in an expression of `database`,
    /// whose state is `ingestion`, with the facts the profile holds for it,
    /// as [`DatabaseLike::collation_named`](crate::traits::DatabaseLike::collation_named) answers.
    fn collation_named<'a>(
        _database: &'a GenericDB<Self>,
        _ingestion: &'a Self::Ingestion,
        name: &'a sqlparser::ast::ObjectName,
    ) -> ColumnCollation<'a> {
        ColumnCollation::unresolved(name)
    }

    /// Returns the standing defaults `ingestion` holds, or `None` when the
    /// profile does not know them.
    fn default_privileges(
        _ingestion: &Self::Ingestion,
    ) -> Option<impl Iterator<Item = DefaultPrivilege<'_>>> {
        None::<core::iter::Empty<DefaultPrivilege<'_>>>
    }

    /// Returns the schemas a database of this profile starts with under the
    /// given dialect, before any object is added, such as `public` for the
    /// parser profile.
    fn initial_schemas(
        dialect: &Self::Dialect,
    ) -> impl IntoIterator<Item = (Arc<Self::Schema>, Meta<Self::Schema>)>;

    /// Returns whether the table `metadata` describes is a foreign table, which
    /// the built database lists apart from ordinary tables.
    fn is_foreign_table(metadata: &Meta<Self::Table>) -> bool;

    /// Hands `sink` the name of every relation `object` belongs to, and its
    /// own name when it is an index, which the database files `object` under
    /// so the objects of one relation are found without walking the others.
    ///
    /// A profile handing no name has the database walk every object of the
    /// kind instead.
    fn owner_names(_object: OwnedObject<'_, Self>, _sink: &mut dyn FnMut(&str)) {}

    /// The schema and the name of the relation `object` belongs to, which the
    /// database orders the objects of a kind by, those of one relation in the
    /// order they were stored.
    ///
    /// A profile handing no relation has the database keep every object of
    /// the kind in the order it was stored.
    #[must_use]
    fn owner(_object: OwnedObject<'_, Self>) -> Option<(Option<&str>, &str)> {
        None
    }

    /// Hands `sink` every name `table` and its `metadata` refer to, the
    /// constraints it holds and the tables it inherits from, which the
    /// builder files the table under so a table referring to a name is found
    /// without walking every table.
    fn held_names(
        _table: &Self::Table,
        _metadata: &Meta<Self::Table>,
        _sink: &mut dyn FnMut(&str),
    ) {
    }
}

/// A schema object belonging to a relation, as
/// [`SchemaProfile::owner_names`] receives it.
pub enum OwnedObject<'object, P: SchemaProfile> {
    /// A column of a table.
    Column(&'object P::Column),
    /// An index on a table.
    Index(&'object P::Index),
    /// An index on a materialized view.
    MaterializedViewIndex(&'object P::MaterializedViewIndex),
    /// A primary key, unique constraint or unique index of a table.
    UniqueIndex(&'object P::UniqueIndex),
    /// The index an exclusion constraint of a table builds.
    ExclusionIndex(&'object P::ExclusionIndex),
    /// A foreign key of a table.
    ForeignKey(&'object P::ForeignKey),
    /// A check constraint of a table.
    CheckConstraint(&'object P::CheckConstraint),
    /// A grant on tables.
    TableGrant(&'object P::TableGrant),
    /// A grant on columns of a table.
    ColumnGrant(&'object P::ColumnGrant),
}
