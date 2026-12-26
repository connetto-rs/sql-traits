//! Column metadata that parsed DDL keeps outside the column node.

use alloc::{string::String, sync::Arc, vec::Vec};

use sqlparser::ast::{CreateFunction, Query};

use super::ExpressionCalls;
use crate::{
    structs::{ParserDB, TargetName},
    traits::MySqlCollationPadding,
};

/// The collation a PostgreSQL `COLLATE` resolved to at parse time.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum ResolvedCollation {
    DatabaseDefault,
    Named { schema: String, schema_quoted: bool, name: String, name_quoted: bool },
}

impl ResolvedCollation {
    /// The stored schema and name, borrowed, or `None` for the database's
    /// default rule.
    pub(crate) fn target_name(&self) -> Option<TargetName<'_>> {
        match self {
            Self::Named { schema, schema_quoted, name, name_quoted } => {
                Some(TargetName::new(name, *name_quoted).with_schema(schema, *schema_quoted))
            }
            Self::DatabaseDefault => None,
        }
    }
}

/// The query of a `CREATE TABLE … AS` statement, with its output names and the
/// catalog it read, frozen as the statement saw them.
#[derive(Debug)]
pub(crate) struct CreatingQuery {
    query: Query,
    output_names: Vec<(String, bool)>,
    catalog: ParserDB,
}

impl CreatingQuery {
    pub(crate) fn new(query: Query, output_names: Vec<(String, bool)>, catalog: ParserDB) -> Self {
        Self { query, output_names, catalog }
    }
}

/// The output of a `CREATE TABLE … AS` query a column was created from.
#[derive(Debug, Clone)]
pub(crate) struct ColumnCreation {
    query: Arc<CreatingQuery>,
    ordinal: usize,
}

impl ColumnCreation {
    pub(crate) fn new(query: Arc<CreatingQuery>, ordinal: usize) -> Self {
        Self { query, ordinal }
    }

    pub(crate) fn query(&self) -> &Query {
        &self.query.query
    }

    pub(crate) fn output_names(&self) -> &[(String, bool)] {
        &self.query.output_names
    }

    pub(crate) fn catalog(&self) -> &ParserDB {
        &self.query.catalog
    }

    pub(crate) fn ordinal(&self) -> usize {
        self.ordinal
    }
}

impl PartialEq for ColumnCreation {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.query, &other.query) && self.ordinal == other.ordinal
    }
}

impl Eq for ColumnCreation {}

/// Metadata attached to a parsed column.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ColumnMetadata {
    postgres_deterministic: Option<bool>,
    postgres_collation: Option<ResolvedCollation>,
    mysql_padding: Option<MySqlCollationPadding>,
    documentation: Option<String>,
    declared_type_text: Option<String>,
    creation: Option<ColumnCreation>,
    calls: ExpressionCalls<CreateFunction>,
}

impl ColumnMetadata {
    /// Stores PostgreSQL determinism when it is known.
    #[must_use]
    pub fn with_postgres_deterministic(mut self, deterministic: Option<bool>) -> Self {
        self.postgres_deterministic = deterministic;
        self
    }

    /// Stores MySQL padding when it is known.
    #[must_use]
    pub fn with_mysql_padding(mut self, padding: Option<MySqlCollationPadding>) -> Self {
        self.mysql_padding = padding;
        self
    }

    /// Stores the documentation of the column.
    #[must_use]
    pub fn with_documentation(mut self, documentation: Option<String>) -> Self {
        self.documentation = documentation;
        self
    }

    /// Replaces the documentation of the column, as `COMMENT ON COLUMN` does.
    pub(crate) fn set_documentation(&mut self, documentation: Option<String>) {
        self.documentation = documentation;
    }

    /// Stores the declared type text the engine reports for the column.
    pub(crate) fn with_declared_type_text(mut self, declared_type_text: Option<String>) -> Self {
        self.declared_type_text = declared_type_text;
        self
    }

    /// Replaces the declared type text, for a column a later statement adds.
    pub(crate) fn set_declared_type_text(&mut self, declared_type_text: Option<String>) {
        self.declared_type_text = declared_type_text;
    }

    /// The declared type text the engine reports for the column, when known.
    pub(crate) fn declared_type_text(&self) -> Option<&str> {
        self.declared_type_text.as_deref()
    }

    pub(crate) fn with_postgres_default_collation(mut self) -> Self {
        self.postgres_collation = Some(ResolvedCollation::DatabaseDefault);
        self
    }

    pub(crate) fn with_postgres_collation(
        mut self,
        schema: (&str, bool),
        name: (&str, bool),
    ) -> Self {
        self.postgres_collation = Some(ResolvedCollation::Named {
            schema: String::from(schema.0),
            schema_quoted: schema.1,
            name: String::from(name.0),
            name_quoted: name.1,
        });
        self
    }

    /// Takes the collation facts of `other`, keeping everything else.
    pub(crate) fn with_collation_of(mut self, other: &Self) -> Self {
        self.postgres_deterministic = other.postgres_deterministic;
        self.postgres_collation.clone_from(&other.postgres_collation);
        self.mysql_padding = other.mysql_padding;
        self
    }

    pub(crate) fn with_creation(mut self, creation: ColumnCreation) -> Self {
        self.creation = Some(creation);
        self
    }

    /// The query output the column was created from, whatever type it has
    /// been declared since.
    pub(crate) fn creation(&self) -> Option<&ColumnCreation> {
        self.creation.as_ref()
    }

    pub(crate) fn postgres_collation_matches(&self, other: &Self) -> Option<bool> {
        Some(self.postgres_collation.as_ref()? == other.postgres_collation.as_ref()?)
    }

    /// The stored schema and name a PostgreSQL `COLLATE` resolved to at parse
    /// time, borrowed, or `None` for a column the database resolves to its
    /// default rule.
    pub(crate) fn postgres_resolution(&self) -> Option<TargetName<'_>> {
        self.postgres_collation.as_ref()?.target_name()
    }

    /// The collation a PostgreSQL `COLLATE` resolved to at parse time, taken
    /// out of the metadata.
    pub(crate) fn into_postgres_collation(self) -> Option<ResolvedCollation> {
        self.postgres_collation
    }

    /// Returns PostgreSQL determinism when it is known.
    #[must_use]
    pub fn postgres_deterministic(&self) -> Option<bool> {
        self.postgres_deterministic
    }

    /// Returns MySQL padding when it is known.
    #[must_use]
    pub fn mysql_padding(&self) -> Option<MySqlCollationPadding> {
        self.mysql_padding
    }

    /// Returns the documentation of the column.
    #[must_use]
    pub fn documentation(&self) -> Option<&str> {
        self.documentation.as_deref()
    }

    /// Stores the calls the column's declaration makes, its default and
    /// generation expression among them.
    pub(crate) fn with_calls(mut self, calls: ExpressionCalls<CreateFunction>) -> Self {
        self.calls = calls;
        self
    }

    /// Returns the calls the column's declaration makes.
    pub(crate) fn calls(&self) -> &ExpressionCalls<CreateFunction> {
        &self.calls
    }

    /// Returns the calls the column's declaration makes, to settle them.
    pub(crate) fn calls_mut(&mut self) -> &mut ExpressionCalls<CreateFunction> {
        &mut self.calls
    }

    /// Re-points every call reaching the function node `stale` at `fresh`.
    pub(crate) fn replace_function(
        &mut self,
        stale: &Arc<CreateFunction>,
        fresh: &Arc<CreateFunction>,
    ) {
        self.calls.replace_function(stale, fresh);
    }
}
