//! Submodule defining a generic `TableMetadata` struct.

use alloc::{string::String, sync::Arc, vec::Vec};

use sqlparser::ast::{Action, ColumnDef, CreateTable, Ident, Privileges};

use super::ExpressionCalls;
use crate::{
    impls::PrivilegeKind,
    structs::{
        ForeignTableSource, KeyIdentity, RevokedPrivilege, StoredReplicaIdentity, TableAttribute,
        VirtualTableSource,
        generic_db::{ResolvedForeignKey, SqliteAutoindex},
    },
    traits::{ColumnLike, DatabaseLike, TableLike},
};

/// The stored name of an installed constraint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RecordedConstraintName {
    /// Which constraint of the table node it names, as its rendering numbered
    /// among equal renderings.
    pub(crate) slot: String,
    /// The name as PostgreSQL stores it.
    pub(crate) name: String,
    /// Whether the name is also the name of the constraint's index, which no
    /// other relation of the schema may then take.
    pub(crate) names_index: bool,
}

/// The identity a key the table holds was given when it arrived, and whether
/// its index is valid.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct KeyCreation {
    /// Which constraint of the table node it is, keyed the way
    /// [`RecordedConstraintName::slot`] is.
    pub(crate) slot: String,
    /// The identity, ordered as the keys were created.
    pub(crate) identity: KeyIdentity,
    /// Whether the key's index is valid, which the index of a key added
    /// `ONLY` to a partitioned table holding a partition is not until an
    /// index is attached for every partition. A foreign key has no index and
    /// is always valid here.
    pub(crate) valid: bool,
}

/// The documentation `COMMENT ON CONSTRAINT` gave a constraint the table
/// holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ConstraintDocumentation {
    /// Which constraint of the table node it documents, keyed the way
    /// [`RecordedConstraintName::slot`] is.
    pub(crate) slot: String,
    /// The text of the comment.
    pub(crate) text: String,
}

#[derive(Debug, Clone)]
/// Metadata about a database table.
pub struct TableMetadata<T: TableLike> {
    /// The columns of the table.
    columns: Vec<Arc<<T::DB as DatabaseLike>::Column>>,
    /// The check constraints of the table.
    check_constraints: Vec<Arc<<T::DB as DatabaseLike>::CheckConstraint>>,
    /// The indices of the table.
    indices: Vec<Arc<<T::DB as DatabaseLike>::Index>>,
    /// The unique indices of the table.
    unique_indices: Vec<Arc<<T::DB as DatabaseLike>::UniqueIndex>>,
    /// The indexes the exclusion constraints of the table build, in the order
    /// the table lists the constraints.
    exclusion_indices: Vec<Arc<<T::DB as DatabaseLike>::ExclusionIndex>>,
    /// The index SQLite builds behind each unique index of the table, in the
    /// same order, [`None`] for the rowid alias, which has none. Empty under
    /// every other dialect.
    sqlite_autoindexes: Vec<Option<SqliteAutoindex>>,
    /// The foreign keys of the table.
    foreign_keys: Vec<Arc<<T::DB as DatabaseLike>::ForeignKey>>,
    /// Resolved PostgreSQL foreign keys awaiting constraint naming.
    pending_foreign_keys: Vec<ResolvedForeignKey>,
    /// The columns composing the primary key of the table.
    primary_key: Vec<Arc<<T::DB as DatabaseLike>::Column>>,
    /// The names of the columns the table takes from a parent rather than
    /// declaring itself.
    ///
    /// Mirrors `pg_attribute.attislocal`: a column the child also declares is
    /// local and so absent here, even though it merged with a parent's. Held
    /// as names rather than handles because replacing the table node rebuilds
    /// every column, and the distinction has to survive that.
    inherited_column_names: Vec<String>,
    /// The names of the columns whose `NOT NULL` the table receives from a
    /// parent rather than stating itself.
    ///
    /// Mirrors `pg_constraint.conislocal` of a PostgreSQL 18 not-null
    /// constraint: a column that states `NOT NULL` itself keeps it when the
    /// parent drops its own.
    inherited_not_null: Vec<String>,
    /// The rendering of each table constraint the table receives from a parent
    /// rather than declaring itself.
    ///
    /// Mirrors `pg_constraint.conislocal`: a constraint the child also declares
    /// is local and so absent here, which is what spares it when the parent
    /// drops its own. How many parents still pass one down is not held, because
    /// it follows from their nodes and is read when it is asked for. Held as
    /// renderings for the same reason the columns above are held as names.
    inherited_constraints: Vec<String>,
    /// Index names paired with their immediate partition parent's index names.
    partition_indexes: Vec<(Ident, Ident)>,
    /// The rendering of each table constraint the table holds without having
    /// checked the rows it held when the constraint was added.
    ///
    /// Mirrors `pg_constraint.convalidated` being false, which is what `ADD
    /// CONSTRAINT ... NOT VALID` leaves until `VALIDATE CONSTRAINT` runs. Held
    /// as renderings for the same reason as the inherited constraints above.
    unvalidated_constraints: Vec<String>,
    /// The names reserved by constraints already installed on the table.
    recorded_constraint_names: Vec<RecordedConstraintName>,
    /// The identity each constraint-backed index and foreign key of the table
    /// was given when it arrived, which orders them as PostgreSQL's object
    /// identifiers do.
    key_creations: Vec<KeyCreation>,
    /// The slot of each foreign key the table declared naming no referenced
    /// columns, keyed the way [`RecordedConstraintName::slot`] is.
    ///
    /// Such a key depends on the primary key of the table it references
    /// whatever older key covers the same columns, while one naming its
    /// columns depends on the oldest. Held because binding the key spells its
    /// columns out the way `confkey` does.
    primary_key_references: Vec<String>,
    /// The documentation of each constraint of the table a comment gave one.
    constraint_documentation: Vec<ConstraintDocumentation>,
    /// Index documentation keyed by constraint slots, independently of
    /// constraint comments.
    index_documentation: Vec<ConstraintDocumentation>,
    /// Whether a constraint may have arrived since the names were last given.
    constraint_names_pending: bool,
    /// Whether Row Level Security is enabled for the table.
    rls_enabled: bool,
    /// Whether Row Level Security is forced for the table (applies to table
    /// owners too).
    rls_forced: bool,
    /// The replica identity `ALTER TABLE ... REPLICA IDENTITY` last set.
    replica_identity: StoredReplicaIdentity,
    /// The role the input names as the table's owner, if it names one.
    owner: Option<String>,
    /// The table-level privileges the owner's own entry holds.
    ///
    /// Mirrors the owner's item in `pg_class.relacl`, which starts with every
    /// table privilege and loses the ones a `REVOKE` naming the owner takes.
    owner_privileges: Vec<Action>,
    /// The privileges a `REVOKE` took on the table or one of its columns and
    /// no later `GRANT` at that level handed back, in the order revoked.
    revoked_privileges: Vec<RevokedPrivilege>,
    /// The documentation of the table.
    documentation: Option<String>,
    /// The server and options a foreign table reads its rows through, absent
    /// for an ordinary table.
    foreign_source: Option<ForeignTableSource>,
    /// The module and arguments a virtual table runs on, absent for any other
    /// table.
    virtual_source: Option<VirtualTableSource>,
    /// The names of the columns a virtual table's module hides from `SELECT
    /// *`, held as names for the same reason as the inherited columns above.
    hidden_column_names: Vec<String>,
    /// The suffixes of the shadow tables a virtual table's module keeps,
    /// each spelled as the module spells it.
    shadow_suffixes: Vec<String>,
    /// The calls of the partition key's expressions, bound when the table was
    /// written.
    partition_key_calls: ExpressionCalls<<T::DB as DatabaseLike>::Function>,
}

impl<T: TableLike> PartialEq for TableMetadata<T> {
    fn eq(&self, other: &Self) -> bool {
        let Self {
            columns,
            check_constraints,
            indices,
            unique_indices,
            exclusion_indices,
            sqlite_autoindexes,
            foreign_keys,
            pending_foreign_keys,
            primary_key,
            inherited_column_names,
            inherited_not_null,
            inherited_constraints,
            partition_indexes,
            unvalidated_constraints,
            recorded_constraint_names,
            key_creations,
            primary_key_references,
            constraint_documentation,
            index_documentation,
            constraint_names_pending,
            rls_enabled,
            rls_forced,
            replica_identity,
            owner,
            owner_privileges,
            revoked_privileges,
            documentation,
            foreign_source,
            virtual_source,
            hidden_column_names,
            shadow_suffixes,
            partition_key_calls,
        } = self;
        *columns == other.columns
            && *check_constraints == other.check_constraints
            && *indices == other.indices
            && *unique_indices == other.unique_indices
            && *exclusion_indices == other.exclusion_indices
            && *sqlite_autoindexes == other.sqlite_autoindexes
            && *foreign_keys == other.foreign_keys
            && *pending_foreign_keys == other.pending_foreign_keys
            && *primary_key == other.primary_key
            && *inherited_column_names == other.inherited_column_names
            && *inherited_not_null == other.inherited_not_null
            && *inherited_constraints == other.inherited_constraints
            && *partition_indexes == other.partition_indexes
            && *unvalidated_constraints == other.unvalidated_constraints
            && *recorded_constraint_names == other.recorded_constraint_names
            && *key_creations == other.key_creations
            && *primary_key_references == other.primary_key_references
            && *constraint_documentation == other.constraint_documentation
            && *index_documentation == other.index_documentation
            && *constraint_names_pending == other.constraint_names_pending
            && *rls_enabled == other.rls_enabled
            && *rls_forced == other.rls_forced
            && *replica_identity == other.replica_identity
            && *owner == other.owner
            && *owner_privileges == other.owner_privileges
            && *revoked_privileges == other.revoked_privileges
            && *documentation == other.documentation
            && *foreign_source == other.foreign_source
            && *virtual_source == other.virtual_source
            && *hidden_column_names == other.hidden_column_names
            && *shadow_suffixes == other.shadow_suffixes
            && *partition_key_calls == other.partition_key_calls
    }
}

impl<T: TableLike> Default for TableMetadata<T> {
    fn default() -> Self {
        Self {
            columns: Vec::new(),
            check_constraints: Vec::new(),
            indices: Vec::new(),
            unique_indices: Vec::new(),
            exclusion_indices: Vec::new(),
            sqlite_autoindexes: Vec::new(),
            foreign_keys: Vec::new(),
            pending_foreign_keys: Vec::new(),
            primary_key: Vec::new(),
            inherited_column_names: Vec::new(),
            inherited_not_null: Vec::new(),
            inherited_constraints: Vec::new(),
            partition_indexes: Vec::new(),
            unvalidated_constraints: Vec::new(),
            recorded_constraint_names: Vec::new(),
            key_creations: Vec::new(),
            primary_key_references: Vec::new(),
            constraint_documentation: Vec::new(),
            index_documentation: Vec::new(),
            constraint_names_pending: false,
            rls_enabled: false,
            rls_forced: false,
            replica_identity: StoredReplicaIdentity::Default,
            owner: None,
            // The owner holds every privilege on the table it creates.
            owner_privileges: PrivilegeKind::Relation.all_privileges(),
            revoked_privileges: Vec::new(),
            documentation: None,
            foreign_source: None,
            virtual_source: None,
            hidden_column_names: Vec::new(),
            shadow_suffixes: Vec::new(),
            partition_key_calls: ExpressionCalls::default(),
        }
    }
}

impl<T: TableLike> TableMetadata<T> {
    /// Returns whether Row Level Security is enabled for the table.
    #[inline]
    #[must_use]
    pub fn rls_enabled(&self) -> bool {
        self.rls_enabled
    }

    /// Sets whether Row Level Security is enabled for the table.
    ///
    /// # Arguments
    ///
    /// * `rls_enabled` - Whether Row Level Security is enabled.
    #[inline]
    pub fn set_rls_enabled(&mut self, rls_enabled: bool) {
        self.rls_enabled = rls_enabled;
    }

    /// Returns whether Row Level Security is forced for the table.
    ///
    /// When RLS is forced, the policies apply even to the table owner,
    /// unlike regular RLS where the owner bypasses policies.
    #[inline]
    #[must_use]
    pub fn rls_forced(&self) -> bool {
        self.rls_forced
    }

    /// Sets whether Row Level Security is forced for the table.
    ///
    /// # Arguments
    ///
    /// * `rls_forced` - Whether Row Level Security is forced.
    #[inline]
    pub fn set_rls_forced(&mut self, rls_forced: bool) {
        self.rls_forced = rls_forced;
    }

    /// Returns the replica identity `ALTER TABLE ... REPLICA IDENTITY` last
    /// set.
    #[inline]
    pub(crate) fn replica_identity(&self) -> &StoredReplicaIdentity {
        &self.replica_identity
    }

    /// Takes the table's replica identity, leaving `DEFAULT`.
    #[inline]
    pub(crate) fn take_replica_identity(&mut self) -> StoredReplicaIdentity {
        core::mem::take(&mut self.replica_identity)
    }

    /// Sets the table's replica identity.
    #[inline]
    pub(crate) fn set_replica_identity(&mut self, replica_identity: StoredReplicaIdentity) {
        self.replica_identity = replica_identity;
    }

    /// Returns the role the input names as the table's owner.
    #[inline]
    #[must_use]
    pub fn owner(&self) -> Option<&str> {
        self.owner.as_deref()
    }

    /// Sets the role the input names as the table's owner.
    ///
    /// # Arguments
    ///
    /// * `owner` - The owning role, or [`None`] when the input names no role.
    #[inline]
    pub fn set_owner(&mut self, owner: Option<String>) {
        self.owner = owner;
    }

    /// Returns the table-level privileges the owner's own entry holds.
    #[inline]
    pub fn owner_privileges(&self) -> impl Iterator<Item = &Action> {
        self.owner_privileges.iter()
    }

    /// Takes the owner's own entry, for a rebuilt table to carry it over.
    pub(crate) fn take_owner_privileges(&mut self) -> Vec<Action> {
        core::mem::take(&mut self.owner_privileges)
    }

    /// Replaces the owner's own entry.
    pub(crate) fn set_owner_privileges(&mut self, privileges: Vec<Action>) {
        self.owner_privileges = privileges;
    }

    /// Takes from the owner's own entry the table-level privileges a `REVOKE`
    /// names. A privilege limited to columns leaves it alone, since column
    /// privileges live in entries of their own.
    pub(crate) fn revoke_owner_privileges(&mut self, revoked: &Privileges) {
        revoke_from_owner_entry(&mut self.owner_privileges, revoked);
    }

    /// Iterates over the table-level privileges a `REVOKE` took from a
    /// grantee and no later table-level `GRANT` handed back, in the order
    /// revoked.
    ///
    /// This is the statement history of a parsed schema. The revocation is
    /// kept whether or not the `REVOKE` matched a grant the input recorded,
    /// since a schema rarely carries every privilege a role holds. Each entry
    /// names one privilege and one grantee, and `REVOKE ALL` yields one for
    /// each table privilege. A column-level `GRANT` hands back none of them,
    /// and the privileges revoked on one column are read with
    /// [`TableMetadata::column_revoked_privileges`].
    ///
    /// # Example
    ///
    /// ```rust
    /// # fn main() -> Result<(), sql_traits::errors::Error> {
    /// use sql_traits::prelude::*;
    /// use sqlparser::dialect::PostgreSqlDialect;
    ///
    /// let db = ParserDB::parse(
    ///     &PostgreSqlDialect {},
    ///     "
    /// CREATE ROLE app_user;
    /// CREATE TABLE profiles (id TEXT, display_name TEXT, is_admin BOOL);
    /// REVOKE INSERT, UPDATE ON profiles FROM app_user;
    /// GRANT UPDATE (display_name) ON profiles TO app_user;
    /// GRANT INSERT ON profiles TO app_user;
    /// ",
    /// )?;
    /// let profiles =
    ///     db.table_by_target(TargetName::new("profiles", false), IdentifierCase::AsWritten)?.unwrap();
    /// let revoked: Vec<String> = db
    ///     .table_metadata(profiles)
    ///     .unwrap()
    ///     .revoked_privileges()
    ///     .map(|revoked| revoked.privilege().to_string())
    ///     .collect();
    /// assert_eq!(revoked, ["UPDATE"]);
    /// # Ok(())
    /// # }
    /// ```
    pub fn revoked_privileges(&self) -> impl Iterator<Item = &RevokedPrivilege> {
        self.revoked_privileges.iter().filter(|revoked| revoked.column().is_none())
    }

    /// Every revocation on the table and its columns.
    pub(crate) fn revocations(&self) -> &[RevokedPrivilege] {
        &self.revoked_privileges
    }

    /// Every revocation on the table and its columns, for a statement to
    /// change.
    pub(crate) fn revocations_mut(&mut self) -> &mut Vec<RevokedPrivilege> {
        &mut self.revoked_privileges
    }

    /// Takes every revocation, for a rebuilt table to carry it over.
    pub(crate) fn take_revocations(&mut self) -> Vec<RevokedPrivilege> {
        core::mem::take(&mut self.revoked_privileges)
    }

    /// Replaces every revocation.
    pub(crate) fn set_revocations(&mut self, revocations: Vec<RevokedPrivilege>) {
        self.revoked_privileges = revocations;
    }

    /// Returns an iterator over the references of columns of the table.
    #[inline]
    pub fn columns(&self) -> impl Iterator<Item = &<T::DB as DatabaseLike>::Column> {
        self.columns.iter().map(core::convert::AsRef::as_ref)
    }

    /// Returns an iterator over the Arc of columns of the table.
    #[inline]
    pub fn column_arcs(&self) -> impl Iterator<Item = &Arc<<T::DB as DatabaseLike>::Column>> {
        self.columns.iter()
    }

    /// Returns a slice of the Arc of columns of the table.
    #[must_use]
    #[inline]
    pub fn column_arc_slice(&self) -> &[Arc<<T::DB as DatabaseLike>::Column>] {
        &self.columns
    }

    /// Returns an iterator over the columns the table declares itself.
    ///
    /// A column the table declares and a parent also declares counts as local,
    /// matching `pg_attribute.attislocal`.
    #[inline]
    pub fn local_columns(&self) -> impl Iterator<Item = &<T::DB as DatabaseLike>::Column> {
        self.columns
            .iter()
            .filter(|column| !self.is_inherited(column))
            .map(core::convert::AsRef::as_ref)
    }

    fn is_inherited(&self, column: &Arc<<T::DB as DatabaseLike>::Column>) -> bool {
        self.inherited_column_names.iter().any(|name| name == column.column_name())
    }

    /// Returns the names of the columns the table takes from a parent.
    #[must_use]
    #[inline]
    pub fn inherited_column_names(&self) -> &[String] {
        &self.inherited_column_names
    }

    /// Records the names of the columns the table takes from a parent.
    #[inline]
    pub fn set_inherited_column_names(&mut self, inherited_column_names: Vec<String>) {
        self.inherited_column_names = inherited_column_names;
    }

    /// Returns the rendering of each table constraint the table takes from a
    /// parent.
    #[must_use]
    #[inline]
    pub fn inherited_constraints(&self) -> &[String] {
        &self.inherited_constraints
    }

    /// Records the rendering of each table constraint the table takes from a
    /// parent.
    #[inline]
    pub fn set_inherited_constraints(&mut self, inherited_constraints: Vec<String>) {
        self.inherited_constraints = inherited_constraints;
    }

    /// Returns index attachments to the table's partition parent.
    pub(crate) fn partition_indexes(&self) -> &[(Ident, Ident)] {
        &self.partition_indexes
    }

    /// Returns index attachments to update during partition lifecycle changes.
    pub(crate) fn partition_indexes_mut(&mut self) -> &mut Vec<(Ident, Ident)> {
        &mut self.partition_indexes
    }

    /// Returns the rendering of each table constraint the table holds
    /// unvalidated.
    #[must_use]
    #[inline]
    pub fn unvalidated_constraints(&self) -> &[String] {
        &self.unvalidated_constraints
    }

    /// Records the rendering of each table constraint the table holds
    /// unvalidated.
    #[inline]
    pub fn set_unvalidated_constraints(&mut self, unvalidated_constraints: Vec<String>) {
        self.unvalidated_constraints = unvalidated_constraints;
    }

    /// Records whether the table holds the table constraint rendered as
    /// `rendering` validated.
    #[inline]
    pub fn set_constraint_validated(&mut self, rendering: String, validated: bool) {
        self.unvalidated_constraints.retain(|held| *held != rendering);
        if !validated {
            self.unvalidated_constraints.push(rendering);
        }
    }

    /// Returns the names of the columns whose `NOT NULL` the table receives
    /// from a parent rather than stating itself.
    #[inline]
    pub(crate) fn inherited_not_null(&self) -> &[String] {
        &self.inherited_not_null
    }

    /// Records the names of the columns whose `NOT NULL` the table receives
    /// from a parent rather than stating itself.
    #[inline]
    pub(crate) fn set_inherited_not_null(&mut self, columns: Vec<String>) {
        self.inherited_not_null = columns;
    }

    /// Returns the names reserved by installed constraints.
    #[inline]
    pub(crate) fn recorded_constraint_names(&self) -> &[RecordedConstraintName] {
        &self.recorded_constraint_names
    }

    /// Records the names reserved by installed constraints.
    #[inline]
    pub(crate) fn set_recorded_constraint_names(&mut self, names: Vec<RecordedConstraintName>) {
        self.recorded_constraint_names = names;
    }

    /// Returns the identity each key of the table was given when it arrived.
    #[inline]
    pub(crate) fn key_creations(&self) -> &[KeyCreation] {
        &self.key_creations
    }

    /// Records the identity each key of the table was given when it arrived.
    #[inline]
    pub(crate) fn set_key_creations(&mut self, creations: Vec<KeyCreation>) {
        self.key_creations = creations;
    }

    /// Marks the index of the key at `slot` valid or invalid.
    #[inline]
    pub(crate) fn set_key_validity(&mut self, slot: &str, valid: bool) {
        for creation in &mut self.key_creations {
            if creation.slot == slot {
                creation.valid = valid;
            }
        }
    }

    /// Returns the slot of each foreign key the table declared naming no
    /// referenced columns.
    #[inline]
    pub(crate) fn primary_key_references(&self) -> &[String] {
        &self.primary_key_references
    }

    /// Records the slot of each foreign key the table declared naming no
    /// referenced columns.
    #[inline]
    pub(crate) fn set_primary_key_references(&mut self, slots: Vec<String>) {
        self.primary_key_references = slots;
    }

    /// Returns the documentation of each constraint a comment gave one.
    #[inline]
    pub(crate) fn constraint_documentation(&self) -> &[ConstraintDocumentation] {
        &self.constraint_documentation
    }

    /// Records the documentation of each constraint a comment gave one.
    #[inline]
    pub(crate) fn set_constraint_documentation(
        &mut self,
        documentation: Vec<ConstraintDocumentation>,
    ) {
        self.constraint_documentation = documentation;
    }

    /// Documents the constraint at `slot`, or removes its documentation when
    /// `text` is [`None`].
    pub(crate) fn document_constraint(&mut self, slot: String, text: Option<String>) {
        self.constraint_documentation.retain(|documented| documented.slot != slot);
        if let Some(text) = text {
            self.constraint_documentation.push(ConstraintDocumentation { slot, text });
        }
    }

    /// Returns the documentation of the constraint at `slot`.
    pub(crate) fn constraint_doc(&self, slot: &str) -> Option<&str> {
        self.constraint_documentation
            .iter()
            .find(|documented| documented.slot == slot)
            .map(|documented| documented.text.as_str())
    }

    /// Returns the documentation of constraint-backed indexes.
    pub(crate) fn index_documentation(&self) -> &[ConstraintDocumentation] {
        &self.index_documentation
    }

    /// Replaces the documentation of constraint-backed indexes.
    pub(crate) fn set_index_documentation(&mut self, documentation: Vec<ConstraintDocumentation>) {
        self.index_documentation = documentation;
    }

    /// Documents the index backing the constraint at `slot`.
    pub(crate) fn document_index(&mut self, slot: String, text: Option<String>) {
        self.index_documentation.retain(|documented| documented.slot != slot);
        if let Some(text) = text {
            self.index_documentation.push(ConstraintDocumentation { slot, text });
        }
    }

    /// Returns the documentation of the index backing the constraint at `slot`.
    pub(crate) fn index_doc(&self, slot: &str) -> Option<&str> {
        self.index_documentation
            .iter()
            .find(|documented| documented.slot == slot)
            .map(|documented| documented.text.as_str())
    }

    /// Returns whether a constraint may still be waiting for its name.
    #[inline]
    pub(crate) fn constraint_names_pending(&self) -> bool {
        self.constraint_names_pending
    }

    /// Records whether a constraint may still be waiting for its name.
    #[inline]
    pub(crate) fn set_constraint_names_pending(&mut self, pending: bool) {
        self.constraint_names_pending = pending;
    }

    /// Stages a resolved PostgreSQL foreign key for naming.
    pub(crate) fn add_pending_foreign_key(&mut self, key: ResolvedForeignKey) {
        self.pending_foreign_keys.push(key);
    }

    /// Transfers the resolved PostgreSQL foreign keys to constraint naming.
    pub(crate) fn take_pending_foreign_keys(&mut self) -> Vec<ResolvedForeignKey> {
        core::mem::take(&mut self.pending_foreign_keys)
    }

    /// Returns an iterator over the check constraints of the table.
    #[inline]
    pub fn check_constraints(
        &self,
    ) -> impl Iterator<Item = &<T::DB as DatabaseLike>::CheckConstraint> {
        self.check_constraints.iter().map(core::convert::AsRef::as_ref)
    }

    /// Returns an iterator over the Arc of check constraints of the table.
    #[inline]
    pub fn check_constraint_arcs(
        &self,
    ) -> impl Iterator<Item = &Arc<<T::DB as DatabaseLike>::CheckConstraint>> {
        self.check_constraints.iter()
    }

    /// Returns an iterator over the indices of the table.
    #[inline]
    pub fn indices(&self) -> impl Iterator<Item = &<T::DB as DatabaseLike>::Index> {
        self.indices.iter().map(core::convert::AsRef::as_ref)
    }

    /// Returns an iterator over the Arc of indices of the table.
    #[inline]
    pub fn index_arcs(&self) -> impl Iterator<Item = &Arc<<T::DB as DatabaseLike>::Index>> {
        self.indices.iter()
    }

    /// Returns an iterator over the unique indices of the table.
    #[inline]
    pub fn unique_indices(&self) -> impl Iterator<Item = &<T::DB as DatabaseLike>::UniqueIndex> {
        self.unique_indices.iter().map(core::convert::AsRef::as_ref)
    }

    /// Returns an iterator over the Arc of unique indices of the table.
    #[inline]
    pub fn unique_index_arcs(
        &self,
    ) -> impl Iterator<Item = &Arc<<T::DB as DatabaseLike>::UniqueIndex>> {
        self.unique_indices.iter()
    }

    /// Returns an iterator over the indexes the exclusion constraints of the
    /// table build.
    #[inline]
    pub fn exclusion_indices(
        &self,
    ) -> impl Iterator<Item = &<T::DB as DatabaseLike>::ExclusionIndex> {
        self.exclusion_indices.iter().map(core::convert::AsRef::as_ref)
    }

    /// Returns an iterator over the Arc of the indexes the exclusion
    /// constraints of the table build.
    #[inline]
    pub fn exclusion_index_arcs(
        &self,
    ) -> impl Iterator<Item = &Arc<<T::DB as DatabaseLike>::ExclusionIndex>> {
        self.exclusion_indices.iter()
    }

    /// Returns the index SQLite builds behind `index`, a unique index of the
    /// table, found by identity, or for a value not taken from the table by
    /// equality. [`None`] for the rowid alias, which has none, and under
    /// every other dialect.
    pub(crate) fn sqlite_autoindex(
        &self,
        index: &<T::DB as DatabaseLike>::UniqueIndex,
    ) -> Option<&SqliteAutoindex> {
        let position = self
            .unique_indices
            .iter()
            .position(|held| core::ptr::eq(held.as_ref(), index))
            .or_else(|| self.unique_indices.iter().position(|held| held.as_ref() == index))?;
        self.sqlite_autoindexes.get(position)?.as_ref()
    }

    /// Returns the index SQLite builds behind the primary key of the table,
    /// [`None`] for the rowid alias, for a table with no primary key, and
    /// under every other dialect.
    pub(crate) fn sqlite_primary_key_autoindex(&self) -> Option<&SqliteAutoindex> {
        self.sqlite_autoindexes.iter().flatten().find(|autoindex| autoindex.is_primary_key())
    }

    /// Returns the unique index SQLite built `autoindex` for, whose
    /// directions it keeps.
    pub(crate) fn sqlite_autoindex_first(
        &self,
        autoindex: &SqliteAutoindex,
    ) -> Option<&<T::DB as DatabaseLike>::UniqueIndex> {
        self.unique_indices.get(autoindex.first()).map(AsRef::as_ref)
    }

    /// Sets the index SQLite builds behind each unique index of the table,
    /// in the order the table holds them.
    pub(crate) fn set_sqlite_autoindexes(&mut self, autoindexes: Vec<Option<SqliteAutoindex>>) {
        self.sqlite_autoindexes = autoindexes;
    }

    /// Returns an iterator over the foreign keys of the table.
    #[inline]
    pub fn foreign_keys(&self) -> impl Iterator<Item = &<T::DB as DatabaseLike>::ForeignKey> {
        self.foreign_keys.iter().map(core::convert::AsRef::as_ref)
    }

    /// Returns an iterator over the Arc of foreign keys of the table.
    #[inline]
    pub fn foreign_key_arcs(
        &self,
    ) -> impl Iterator<Item = &Arc<<T::DB as DatabaseLike>::ForeignKey>> {
        self.foreign_keys.iter()
    }

    /// Returns an iterator over the columns composing the primary key of the
    /// table.
    #[inline]
    pub fn primary_key_columns(&self) -> impl Iterator<Item = &<T::DB as DatabaseLike>::Column> {
        self.primary_key.iter().map(core::convert::AsRef::as_ref)
    }

    /// Returns the documentation of the table.
    #[inline]
    #[must_use]
    pub fn documentation(&self) -> Option<&str> {
        self.documentation.as_deref()
    }

    /// Sets the documentation of the table.
    #[inline]
    pub fn set_documentation(&mut self, documentation: Option<String>) {
        self.documentation = documentation;
    }

    /// Moves the documentation out, leaving the table undocumented.
    #[inline]
    pub(crate) fn take_documentation(&mut self) -> Option<String> {
        self.documentation.take()
    }

    /// Returns the server and options a foreign table reads its rows through,
    /// or [`None`] for an ordinary table.
    #[inline]
    #[must_use]
    pub fn foreign_source(&self) -> Option<&ForeignTableSource> {
        self.foreign_source.as_ref()
    }

    /// Marks the table as a foreign table reading its rows through `source`,
    /// or as an ordinary table when [`None`].
    #[inline]
    pub fn set_foreign_source(&mut self, source: Option<ForeignTableSource>) {
        self.foreign_source = source;
    }

    /// Moves the foreign source out, for a rebuild that carries it over.
    #[inline]
    pub(crate) fn take_foreign_source(&mut self) -> Option<ForeignTableSource> {
        self.foreign_source.take()
    }

    /// The foreign source, for an `ALTER` changing its options.
    #[inline]
    pub(crate) fn foreign_source_mut(&mut self) -> Option<&mut ForeignTableSource> {
        self.foreign_source.as_mut()
    }

    /// Returns the module and arguments a virtual table runs on, or [`None`]
    /// for any other table.
    #[inline]
    #[must_use]
    pub fn virtual_source(&self) -> Option<&VirtualTableSource> {
        self.virtual_source.as_ref()
    }

    /// Marks the table as a virtual table running on `source`, or as an
    /// ordinary table when [`None`].
    #[inline]
    pub fn set_virtual_source(&mut self, source: Option<VirtualTableSource>) {
        self.virtual_source = source;
    }

    /// Moves the virtual source out, for a rebuild that carries it over.
    #[inline]
    pub(crate) fn take_virtual_source(&mut self) -> Option<VirtualTableSource> {
        self.virtual_source.take()
    }

    /// Returns the names of the columns `SELECT *` leaves out.
    #[inline]
    #[must_use]
    pub fn hidden_column_names(&self) -> &[String] {
        &self.hidden_column_names
    }

    /// Records the names of the columns `SELECT *` leaves out.
    #[inline]
    pub fn set_hidden_column_names(&mut self, names: Vec<String>) {
        self.hidden_column_names = names;
    }

    /// Returns the suffixes of the shadow tables a virtual table's module
    /// keeps, each spelled as the module spells it, none for any other table.
    #[inline]
    #[must_use]
    pub fn shadow_suffixes(&self) -> &[String] {
        &self.shadow_suffixes
    }

    /// Records the suffixes of the shadow tables a virtual table's module
    /// keeps.
    #[inline]
    pub fn set_shadow_suffixes(&mut self, suffixes: Vec<String>) {
        self.shadow_suffixes = suffixes;
    }

    /// Moves the shadow suffixes out, for a rebuild that carries them over.
    #[inline]
    pub(crate) fn take_shadow_suffixes(&mut self) -> Vec<String> {
        core::mem::take(&mut self.shadow_suffixes)
    }

    /// The calls of the partition key's expressions.
    #[inline]
    pub(crate) fn partition_key_calls(
        &self,
    ) -> &ExpressionCalls<<T::DB as DatabaseLike>::Function> {
        &self.partition_key_calls
    }

    /// The calls of the partition key's expressions, for settling or
    /// re-pointing them.
    #[inline]
    pub(crate) fn partition_key_calls_mut(
        &mut self,
    ) -> &mut ExpressionCalls<<T::DB as DatabaseLike>::Function> {
        &mut self.partition_key_calls
    }

    /// Sets the calls of the partition key's expressions.
    #[inline]
    pub(crate) fn set_partition_key_calls(
        &mut self,
        calls: ExpressionCalls<<T::DB as DatabaseLike>::Function>,
    ) {
        self.partition_key_calls = calls;
    }

    /// Adds a column to the table metadata.
    ///
    /// # Arguments
    ///
    /// * `column` - The column to add.
    #[inline]
    pub fn add_column(&mut self, column: Arc<<T::DB as DatabaseLike>::Column>) {
        self.columns.push(column);
    }

    /// Adds a check constraint to the table metadata.
    ///
    /// # Arguments
    ///
    /// * `constraint` - The check constraint to add.
    #[inline]
    pub fn add_check_constraint(
        &mut self,
        constraint: Arc<<T::DB as DatabaseLike>::CheckConstraint>,
    ) {
        self.check_constraints.push(constraint);
    }

    /// Adds an index to the table metadata.
    ///
    /// # Arguments
    ///
    /// * `index` - The index to add.
    #[inline]
    pub fn add_index(&mut self, index: Arc<<T::DB as DatabaseLike>::Index>) {
        self.indices.push(index);
    }

    /// Adds a unique index to the table metadata.
    ///
    /// # Arguments
    ///
    /// * `index` - The unique index to add.
    #[inline]
    pub fn add_unique_index(&mut self, index: Arc<<T::DB as DatabaseLike>::UniqueIndex>) {
        self.unique_indices.push(index);
    }

    /// Adds the index an exclusion constraint of the table builds to the
    /// table metadata.
    ///
    /// # Arguments
    ///
    /// * `index` - The exclusion index to add.
    #[inline]
    pub fn add_exclusion_index(&mut self, index: Arc<<T::DB as DatabaseLike>::ExclusionIndex>) {
        self.exclusion_indices.push(index);
    }

    /// Adds a foreign key to the table metadata.
    ///
    /// # Arguments
    ///
    /// * `fk` - The foreign key to add.
    #[inline]
    pub fn add_foreign_key(&mut self, fk: Arc<<T::DB as DatabaseLike>::ForeignKey>) {
        self.foreign_keys.push(fk);
    }

    /// Sets the columns composing the primary key of the table.
    ///
    /// # Arguments
    ///
    /// * `pk_columns` - The columns composing the primary key.
    pub fn set_primary_key(&mut self, pk_columns: Vec<Arc<<T::DB as DatabaseLike>::Column>>) {
        self.primary_key = pk_columns;
    }

    /// Removes indices that don't match the predicate.
    ///
    /// # Arguments
    ///
    /// * `f` - A predicate function that returns `true` for indices to keep.
    pub fn retain_indices<F>(&mut self, f: F)
    where
        F: FnMut(&Arc<<T::DB as DatabaseLike>::Index>) -> bool,
    {
        self.indices.retain(f);
    }

    /// Swaps a stored index handle for another, for the parse-time rewrite
    /// that follows an `ALTER INDEX ... RENAME`.
    ///
    /// The same handle sits here and in the index store of the database, so a
    /// rename that touched only one of the two would leave the table reporting
    /// the old name.
    pub(crate) fn replace_index(
        &mut self,
        previous: &Arc<<T::DB as DatabaseLike>::Index>,
        replacement: &Arc<<T::DB as DatabaseLike>::Index>,
    ) {
        for index in &mut self.indices {
            if Arc::ptr_eq(index, previous) {
                *index = replacement.clone();
            }
        }
    }
}

impl TableMetadata<CreateTable> {
    /// Iterates over the privileges a `REVOKE` took on `column`, one of this
    /// table's columns, from a grantee and no later `GRANT` on that column
    /// handed back.
    ///
    /// A table-level `REVOKE` is read with
    /// [`TableMetadata::revoked_privileges`], and a table-level `GRANT` hands
    /// back none of the revocations on a column.
    ///
    /// # Example
    ///
    /// ```rust
    /// # fn main() -> Result<(), sql_traits::errors::Error> {
    /// use sql_traits::prelude::*;
    /// use sqlparser::dialect::PostgreSqlDialect;
    ///
    /// let db = ParserDB::parse(
    ///     &PostgreSqlDialect {},
    ///     "
    /// CREATE ROLE app_user;
    /// CREATE TABLE profiles (id TEXT, is_admin BOOL);
    /// REVOKE SELECT (is_admin), UPDATE (is_admin) ON profiles FROM app_user;
    /// GRANT SELECT ON profiles TO app_user;
    /// ",
    /// )?;
    /// let profiles =
    ///     db.table_by_target(TargetName::new("profiles", false), IdentifierCase::AsWritten)?.unwrap();
    /// let is_admin = profiles.column("is_admin", &db, IdentifierCase::AsWritten)?.unwrap();
    /// let metadata = db.table_metadata(profiles).unwrap();
    /// let revoked: Vec<String> = metadata
    ///     .column_revoked_privileges(is_admin)
    ///     .map(|revoked| revoked.privilege().to_string())
    ///     .collect();
    /// assert_eq!(revoked, ["SELECT", "UPDATE"]);
    /// assert_eq!(metadata.revoked_privileges().count(), 0);
    /// # Ok(())
    /// # }
    /// ```
    pub fn column_revoked_privileges<'a>(
        &'a self,
        column: &'a TableAttribute<CreateTable, ColumnDef>,
    ) -> impl Iterator<Item = &'a RevokedPrivilege> {
        let name = &column.attribute().name;
        self.revoked_privileges.iter().filter(move |revoked| revoked.column() == Some(name))
    }
}

/// Takes from a relation owner's own entry `held` the relation-level
/// privileges `revoked` names. A privilege limited to columns leaves it
/// alone, since column privileges live in entries of their own.
pub(crate) fn revoke_from_owner_entry(held: &mut Vec<Action>, revoked: &Privileges) {
    match revoked {
        Privileges::All { .. } => held.clear(),
        Privileges::Actions(actions) => {
            held.retain(|held| {
                !actions.iter().any(|action| {
                    is_table_wide(action)
                        && core::mem::discriminant(action) == core::mem::discriminant(held)
                })
            });
        }
    }
}

/// Returns whether `action` covers the whole table rather than some of its
/// columns.
fn is_table_wide(action: &Action) -> bool {
    match action {
        Action::Select { columns }
        | Action::Insert { columns }
        | Action::Update { columns }
        | Action::References { columns } => columns.is_none(),
        _ => true,
    }
}
