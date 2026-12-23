//! Submodule implementing the [`TableLike`] trait for `sqlparser`'s
//! [`CreateTable`] struct.

use alloc::{borrow::Cow, string::ToString, vec::Vec};

use ::sqlparser::ast::{
    Action, CreateExtension, CreateTable, CreateTableOptions, Expr, ForValues, ObjectNamePart,
    PartitionBoundValue, SqlOption, SqliteTableOption, Value, ValueWithSpan,
};

use crate::{
    errors::{LookupError, ObjectKind},
    structs::{
        ActingRole, ColumnPrivilege, ExtensionGrant, ForeignTableSource, ListDatum, ParserDB,
        PartitionBound, RangeDatum, ReplicaIdentity, ReplicaIdentityIndex, RevokedPrivilege,
        StoredReplicaIdentity, TableMetadata, TablePrivileges, VirtualTableSource,
    },
    traits::{DatabaseLike, IndexLike, Metadata, PartitionStrategy, TableLike},
    utils::{
        identifier_resolution::{
            identifiers_match, is_temporary_schema, stored_ident_name, stored_identifier,
        },
        last_str,
        object_name::{qualifier_of, resolve_bound_table, resolve_bound_table_or_foreign_table},
    },
};

impl Metadata for CreateTable {
    type Meta = TableMetadata<CreateTable>;
}

/// Resolves the metadata `database` holds for `table`.
///
/// A [`CreateTable`] node and a [`ParserDB`] are independent values, so a node
/// the database does not hold (renamed away, dropped, or parsed from different
/// input) has no metadata to report.
pub(super) fn table_metadata<'db>(
    table: &CreateTable,
    database: &'db ParserDB,
) -> Result<&'db TableMetadata<CreateTable>, LookupError> {
    database
        .table_metadata(table)
        .ok_or_else(|| ObjectKind::Table.not_in_database(&table.name.to_string()))
}

/// Whether `table` holds the table constraint rendered as `constraint`
/// validated, read from the record ingestion keeps of what it holds
/// unvalidated.
///
/// # Errors
///
/// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not hold
/// `table`.
pub(super) fn holds_validated(
    table: &CreateTable,
    constraint: &impl core::fmt::Display,
    database: &ParserDB,
) -> Result<bool, LookupError> {
    let rendered = constraint.to_string();
    Ok(!table_metadata(table, database)?.unvalidated_constraints().contains(&rendered))
}

/// Where `wanted` sits among the constraint objects `held` a table exposes,
/// found by identity, or for a value not taken from the database by equality.
pub(super) fn position_among<T: PartialEq>(held: &[&T], wanted: &T) -> Option<usize> {
    held.iter()
        .position(|candidate| core::ptr::eq(*candidate, wanted))
        .or_else(|| held.iter().position(|candidate| *candidate == wanted))
}

/// Reads the strategy off a `PARTITION BY` clause.
///
/// PostgreSQL takes one of three words there and parses the clause as a call,
/// so `RANGE (id)` arrives as a call to `RANGE`, whatever the case and quoting
/// of the word. Other dialects put an expression of their own in the same
/// field, and BigQuery's `PARTITION BY DATE(ts)` describes how one ordinary
/// table is laid out rather than a hierarchy of them, so anything else here
/// answers [`None`].
fn declared_strategy(clause: &Expr) -> Option<PartitionStrategy> {
    let Expr::Function(function) = clause else {
        return None;
    };
    let [ObjectNamePart::Identifier(strategy)] = function.name.0.as_slice() else {
        return None;
    };
    let strategy = strategy.value.as_str();
    if strategy.eq_ignore_ascii_case("range") {
        Some(PartitionStrategy::Range)
    } else if strategy.eq_ignore_ascii_case("list") {
        Some(PartitionStrategy::List)
    } else if strategy.eq_ignore_ascii_case("hash") {
        Some(PartitionStrategy::Hash)
    } else {
        None
    }
}

/// The entries of one side of a range bound, each value as written.
fn range_data(values: &[PartitionBoundValue]) -> Vec<RangeDatum> {
    values
        .iter()
        .map(|value| {
            match value {
                PartitionBoundValue::MinValue => RangeDatum::MinValue,
                PartitionBoundValue::MaxValue => RangeDatum::MaxValue,
                PartitionBoundValue::Expr(expr) => RangeDatum::Value(expr.to_string()),
            }
        })
        .collect()
}

/// Reads the text PostgreSQL keeps for a storage parameter's value.
pub(crate) fn parameter_value(value: &Expr) -> Cow<'_, str> {
    match value {
        Expr::Value(ValueWithSpan {
            value:
                Value::SingleQuotedString(text)
                | Value::EscapedStringLiteral(text)
                | Value::UnicodeStringLiteral(text)
                | Value::Number(text, _),
            ..
        }) => Cow::Borrowed(text),
        Expr::Value(ValueWithSpan { value: Value::DollarQuotedString(text), .. }) => {
            Cow::Borrowed(&text.value)
        }
        Expr::Value(ValueWithSpan { value: Value::Boolean(flag), .. }) => {
            Cow::Borrowed(if *flag { "true" } else { "false" })
        }
        Expr::Identifier(word) => stored_ident_name(word),
        other => Cow::Owned(other.to_string()),
    }
}

/// Iterates over the storage parameters `table` writes under `namespace`, or
/// under none for [`None`], by their names within it.
///
/// PostgreSQL refuses a namespace other than `toast` and a name of more than
/// two parts, so a parameter written that way is in no namespace asked for.
fn namespaced_parameters<'table>(
    table: &'table CreateTable,
    namespace: Option<&'static str>,
) -> impl Iterator<Item = (Cow<'table, str>, Cow<'table, str>)> {
    let options: &[SqlOption] = match &table.table_options {
        CreateTableOptions::With(options) => options,
        _ => &[],
    };
    options.iter().filter_map(move |option| {
        let (key, value) = match option {
            SqlOption::KeyValue { key, value } => (key, Some(value)),
            SqlOption::Ident(key) => (key, None),
            _ => return None,
        };
        let name = match (key.0.as_slice(), namespace) {
            ([ObjectNamePart::Identifier(name)], None) => name,
            (
                [ObjectNamePart::Identifier(written), ObjectNamePart::Identifier(name)],
                Some(namespace),
            ) if identifiers_match(
                namespace,
                false,
                &written.value,
                written.quote_style.is_some(),
            ) =>
            {
                name
            }
            _ => return None,
        };
        // PostgreSQL stores a parameter named without a value as `true`.
        Some((stored_ident_name(name), value.map_or(Cow::Borrowed("true"), parameter_value)))
    })
}

impl TableLike for CreateTable {
    type DB = ParserDB;

    #[inline]
    fn table_name(&self) -> &str {
        last_str(&self.name)
    }

    #[inline]
    fn table_name_is_quoted(&self) -> bool {
        self.name.0.last().is_some_and(
            |part| matches!(part, ObjectNamePart::Identifier(ident) if ident.quote_style.is_some()),
        )
    }

    #[inline]
    fn table_doc<'db>(&'db self, database: &'db Self::DB) -> Result<Option<&'db str>, LookupError>
    where
        Self: 'db,
    {
        Ok(table_metadata(self, database)?.documentation())
    }

    #[inline]
    fn table_schema(&self) -> Option<&str> {
        qualifier_of(&self.name).named().map(|(schema, _)| schema)
    }

    #[inline]
    fn table_schema_is_quoted(&self) -> bool {
        if self.name.0.len() <= 1 {
            return false;
        }
        self.name.0.first().is_some_and(
            |part| matches!(part, ObjectNamePart::Identifier(ident) if ident.quote_style.is_some()),
        )
    }

    #[inline]
    fn is_temporary(&self) -> bool {
        // Ingestion marks every table it places in the temporary schema, so
        // the flag answers for SQLite's `temp` as well as `pg_temp`.
        self.temporary
            || self
                .table_schema()
                .is_some_and(|schema| is_temporary_schema(schema, self.table_schema_is_quoted()))
    }

    #[inline]
    fn is_unlogged(&self) -> bool {
        self.unlogged
    }

    #[inline]
    fn is_strict(&self) -> bool {
        self.sqlite_table_options.options.contains(&SqliteTableOption::Strict)
    }

    #[inline]
    fn is_without_rowid(&self) -> bool {
        self.sqlite_table_options.options.contains(&SqliteTableOption::WithoutRowid)
    }

    fn storage_parameters(&self) -> impl Iterator<Item = (Cow<'_, str>, Cow<'_, str>)> {
        namespaced_parameters(self, None)
    }

    fn toast_storage_parameters(&self) -> impl Iterator<Item = (Cow<'_, str>, Cow<'_, str>)> {
        namespaced_parameters(self, Some("toast"))
    }

    #[inline]
    fn foreign_source<'db>(
        &self,
        database: &'db Self::DB,
    ) -> Result<Option<&'db ForeignTableSource>, LookupError> {
        Ok(table_metadata(self, database)?.foreign_source())
    }

    #[inline]
    fn virtual_source<'db>(
        &self,
        database: &'db Self::DB,
    ) -> Result<Option<&'db VirtualTableSource>, LookupError> {
        Ok(table_metadata(self, database)?.virtual_source())
    }

    fn shadow_owner<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<Option<&'db <Self::DB as DatabaseLike>::Table>, LookupError>
    where
        Self: 'db,
    {
        database.shadow_owner_of(self)
    }

    fn columns<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<impl Iterator<Item = &'db <Self::DB as DatabaseLike>::Column>, LookupError>
    where
        Self: 'db,
    {
        Ok(table_metadata(self, database)?.columns())
    }

    fn local_columns<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<impl Iterator<Item = &'db <Self::DB as DatabaseLike>::Column>, LookupError>
    where
        Self: 'db,
    {
        Ok(table_metadata(self, database)?.local_columns())
    }

    fn inherits_from<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<impl Iterator<Item = &'db <Self::DB as DatabaseLike>::Table>, LookupError>
    where
        Self: 'db,
    {
        // Membership is what every accessor here checks first, and the parent
        // list is read off the node rather than the metadata.
        self.require_in_database(database)?;
        let mut parents = Vec::new();
        // A parent may be a foreign table, which inheritance treats as a table.
        for name in self.inherits.iter().flatten() {
            if let Some(parent) = resolve_bound_table_or_foreign_table(name, database)? {
                parents.push(parent);
            }
        }
        Ok(parents.into_iter())
    }

    fn inheritors<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<impl Iterator<Item = &'db <Self::DB as DatabaseLike>::Table>, LookupError>
    where
        Self: 'db,
    {
        self.require_in_database(database)?;
        let schema = self.table_schema();
        let name = self.table_name();
        let mut children = Vec::new();
        for (candidate, _, _) in database.tables_holding(name) {
            let mut parents = candidate.inherits_from(database)?;
            if parents.any(|parent| parent.table_schema() == schema && parent.table_name() == name)
            {
                children.push(candidate.as_ref());
            }
        }
        Ok(children.into_iter())
    }

    fn partition_root<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<Option<&'db <Self::DB as DatabaseLike>::Table>, LookupError>
    where
        Self: 'db,
    {
        self.require_in_database(database)?;
        match &self.partition_of {
            Some(root) => resolve_bound_table(root, database),
            None => Ok(None),
        }
    }

    fn partitions<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<impl Iterator<Item = &'db <Self::DB as DatabaseLike>::Table>, LookupError>
    where
        Self: 'db,
    {
        self.require_in_database(database)?;
        let schema = self.table_schema();
        let name = self.table_name();
        let mut partitions = Vec::new();
        for (candidate, _, _) in database.tables_holding(name) {
            if candidate
                .partition_root(database)?
                .is_some_and(|root| root.table_schema() == schema && root.table_name() == name)
            {
                partitions.push(candidate.as_ref());
            }
        }
        Ok(partitions.into_iter())
    }

    fn of_type<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<Option<&'db <Self::DB as DatabaseLike>::UserDefinedType>, LookupError>
    where
        Self: 'db,
    {
        self.require_in_database(database)?;
        // Ingestion binds the name to the type it reached and repoints it on
        // every rename, so it reaches that type still.
        Ok(self.of_type.as_ref().and_then(|name| {
            super::user_defined_type::bound_user_type(
                database.user_defined_types(),
                name,
                database.identifier_case(),
            )
            .map(|(type_, _)| type_)
        }))
    }

    #[inline]
    fn partition_strategy(&self) -> Option<PartitionStrategy> {
        declared_strategy(self.partition_by.as_deref()?)
    }

    fn partition_bound(&self) -> Option<PartitionBound> {
        self.partition_of.as_ref()?;
        Some(match self.for_values.as_ref()? {
            ForValues::Default => PartitionBound::Default,
            ForValues::From { from, to } => {
                PartitionBound::Range { from: range_data(from), to: range_data(to) }
            }
            ForValues::In(values) => {
                PartitionBound::List {
                    values: values
                        .iter()
                        .map(|value| {
                            match value {
                                Expr::Value(ValueWithSpan { value: Value::Null, .. }) => {
                                    ListDatum::Null
                                }
                                other => ListDatum::Value(other.to_string()),
                            }
                        })
                        .collect(),
                }
            }
            ForValues::With { modulus, remainder } => {
                PartitionBound::Hash { modulus: *modulus, remainder: *remainder }
            }
        })
    }

    fn primary_key_columns<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<impl Iterator<Item = &'db <Self::DB as DatabaseLike>::Column>, LookupError>
    where
        Self: 'db,
    {
        Ok(table_metadata(self, database)?.primary_key_columns())
    }

    fn unique_indices<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<impl Iterator<Item = &'db <Self::DB as DatabaseLike>::UniqueIndex>, LookupError>
    where
        Self: 'db,
    {
        Ok(table_metadata(self, database)?.unique_indices())
    }

    fn exclusion_indices<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<impl Iterator<Item = &'db <Self::DB as DatabaseLike>::ExclusionIndex>, LookupError>
    where
        Self: 'db,
    {
        Ok(table_metadata(self, database)?.exclusion_indices())
    }

    fn indices<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<impl Iterator<Item = &'db <Self::DB as DatabaseLike>::Index>, LookupError>
    where
        Self: 'db,
    {
        Ok(table_metadata(self, database)?.indices())
    }

    fn check_constraints<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<impl Iterator<Item = &'db <Self::DB as DatabaseLike>::CheckConstraint>, LookupError>
    where
        Self: 'db,
    {
        Ok(table_metadata(self, database)?.check_constraints())
    }

    fn foreign_keys<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<impl Iterator<Item = &'db <Self::DB as DatabaseLike>::ForeignKey>, LookupError>
    where
        Self: 'db,
    {
        Ok(table_metadata(self, database)?.foreign_keys())
    }

    #[inline]
    fn has_row_level_security(&self, database: &Self::DB) -> Result<bool, LookupError> {
        Ok(table_metadata(self, database)?.rls_enabled())
    }

    #[inline]
    fn has_forced_row_level_security(&self, database: &Self::DB) -> Result<bool, LookupError> {
        Ok(table_metadata(self, database)?.rls_forced())
    }

    fn replica_identity<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<ReplicaIdentity<'db, Self::DB>, LookupError>
    where
        Self: 'db,
    {
        let name = match table_metadata(self, database)?.replica_identity() {
            StoredReplicaIdentity::Default => return Ok(ReplicaIdentity::Default),
            StoredReplicaIdentity::Nothing => return Ok(ReplicaIdentity::Nothing),
            StoredReplicaIdentity::Full => return Ok(ReplicaIdentity::Full),
            StoredReplicaIdentity::Index(None) => return Ok(ReplicaIdentity::Index(None)),
            StoredReplicaIdentity::Index(Some(name)) => name.as_str(),
        };
        if let Some(index) = self.indices(database)?.find(|index| {
            index.name().is_some_and(|held| stored_identifier(held, index.name_is_quoted()) == name)
        }) {
            return Ok(ReplicaIdentity::Index(Some(ReplicaIdentityIndex::Index(index))));
        }
        for key in self.unique_indices(database)? {
            if key.constraint_name(database)?.as_deref() == Some(name) {
                return Ok(ReplicaIdentity::Index(Some(ReplicaIdentityIndex::UniqueIndex(key))));
            }
        }
        Ok(ReplicaIdentity::Index(None))
    }

    #[inline]
    fn owner<'db>(&self, database: &'db Self::DB) -> Result<Option<&'db str>, LookupError> {
        Ok(table_metadata(self, database)?.owner())
    }

    #[inline]
    fn extension<'db>(
        &self,
        database: &'db Self::DB,
    ) -> Result<Option<&'db CreateExtension>, LookupError> {
        table_metadata(self, database).map(|_| None)
    }

    #[inline]
    fn extension_privileges<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<impl Iterator<Item = ExtensionGrant<'db>>, LookupError> {
        table_metadata(self, database).map(|_| core::iter::empty())
    }

    #[inline]
    fn owner_privileges<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<impl Iterator<Item = &'db sqlparser::ast::Action>, LookupError> {
        Ok(table_metadata(self, database)?.owner_privileges())
    }

    fn possible_privileges<'db>(
        &'db self,
        role: impl Into<ActingRole<'db, <Self::DB as DatabaseLike>::Role>>,
        database: &'db Self::DB,
    ) -> Result<TablePrivileges<&'db <Self::DB as DatabaseLike>::Column>, LookupError>
    where
        Self: 'db,
    {
        let role = role.into();
        let metadata = table_metadata(self, database)?;
        let owner = metadata.owner();
        let lost: Vec<&Action> = metadata
            .revoked_privileges()
            .filter(|revoked| {
                let names_role = match &role {
                    ActingRole::Declared(role) => {
                        !revoked.applies_to_public() && revoked.applies_to_role(role)
                    }
                    ActingRole::Public => revoked.applies_to_public(),
                };
                names_role && revoked.granted_by().is_none_or(|grantor| Some(grantor) == owner)
            })
            .map(RevokedPrivilege::privilege)
            .collect();
        let is_lost = |privilege: fn(&Action) -> bool| lost.iter().any(|action| privilege(action));
        let held = self.privileges(role, database)?;
        let possible =
            |privilege, held| if is_lost(privilege) { held } else { ColumnPrivilege::Table };

        Ok(TablePrivileges {
            select: possible(|action| matches!(action, Action::Select { .. }), held.select),
            insert: possible(|action| matches!(action, Action::Insert { .. }), held.insert),
            update: possible(|action| matches!(action, Action::Update { .. }), held.update),
            references: possible(
                |action| matches!(action, Action::References { .. }),
                held.references,
            ),
            delete: held.delete || !is_lost(|action| matches!(action, Action::Delete)),
            truncate: held.truncate || !is_lost(|action| matches!(action, Action::Truncate)),
            trigger: held.trigger || !is_lost(|action| matches!(action, Action::Trigger)),
            maintain: held.maintain || !is_lost(|action| matches!(action, Action::Maintain)),
        })
    }
}

#[cfg(test)]
mod tests {
    use sqlparser::ast::{
        Ident, ObjectName, ObjectNamePart, ObjectNamePartFunction,
        helpers::stmt_create_table::CreateTableBuilder,
    };

    use super::*;

    /// A qualifier some dialects spell as a call, `IDENTIFIER('app')`, names
    /// whatever the call returns when the statement runs, so no schema can be
    /// read from it. Reporting the producing call's own name recorded a table
    /// in a schema nobody wrote.
    #[test]
    fn a_run_time_qualifier_names_no_schema() {
        let name = ObjectName(vec![
            ObjectNamePart::Function(ObjectNamePartFunction {
                name: Ident::new("IDENTIFIER"),
                args: alloc::vec::Vec::new(),
            }),
            ObjectNamePart::Identifier(Ident::new("t")),
        ]);
        let create_table = CreateTableBuilder::new(name).build();
        assert_eq!(create_table.table_schema(), None);
        assert_eq!(create_table.table_name(), "t");
    }
}
