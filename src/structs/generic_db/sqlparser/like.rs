//! The columns a table copies from another with `LIKE`, and what the clause's
//! `INCLUDING` options copy beside them.
//!
//! `CREATE TABLE copy (LIKE original)` duplicates the original's columns at
//! the point the statement runs and links nothing, so the copy is an ordinary
//! table afterwards and a later change to the original does not reach it.
//! That is what separates it from `INHERITS`, which keeps a lasting edge.
//!
//! Measured against PostgreSQL 18.7 rather than read from documentation: the
//! copy always receives each column's name, type, collation and `NOT NULL`,
//! the one a primary key or an identity implied included. The `NOT NULL`
//! keeps the name it holds on the original, whichever table that name was
//! made for. The options add the rest.
//!
//! - `DEFAULTS` copies defaults, a serial column drawing from the original's
//!   sequence.
//! - `GENERATED` copies generation expressions.
//! - `IDENTITY` copies identities, each with a sequence of its own.
//! - `CONSTRAINTS` copies checks under the names they hold, a check not
//!   validated on the original being valid on the copy.
//! - `INDEXES` copies indexes, primary keys, unique and exclusion constraints
//!   under names generated for the copy.
//! - `COMMENTS` copies the comments of whatever is copied, except the one on a
//!   key itself, and never the table's own.
//! - `COMPRESSION`, `STATISTICS` and `STORAGE` copy what the model does not
//!   hold for the original either.
//!
//! Foreign keys always stay with the original.

use alloc::{string::String, sync::Arc, vec::Vec};
use core::ops::ControlFlow;

use sqlparser::ast::{
    ColumnDef, ColumnOption, ColumnOptionDef, CreateIndex, CreateTable, CreateTableLike,
    CreateTableLikeKind, CreateTableLikeOption, CreateTableLikeProperty, DataType, Expr, Ident,
    ObjectName, TableConstraint,
};

use super::{
    ParserDB, ParserDBBuilder, StoredTable, case_idents_match, column_copy::copy_column,
    constraint_names, create_table_transform, generated_names, partition_indexes,
    table_qualifiers::TableQualifiers,
};
use crate::{
    errors::Error,
    structs::{
        TableAttribute,
        metadata::{ColumnCreation, ColumnMetadata, TableMetadata},
    },
    utils::{
        columns_in_expression::Labels,
        is_identity,
        walk::{Walk, walk_expressions},
    },
};

/// What a `LIKE` copies beside names, types, collations and `NOT NULL`.
#[derive(Clone, Copy, Default)]
struct Included {
    comments: bool,
    constraints: bool,
    defaults: bool,
    generated: bool,
    identity: bool,
    indexes: bool,
}

impl Included {
    /// Reads the options in the order written, a later one overriding an
    /// earlier one.
    fn of(options: &[CreateTableLikeOption]) -> Self {
        let mut included = Self::default();
        for option in options {
            let (property, include) = match *option {
                CreateTableLikeOption::Including(property) => (property, true),
                CreateTableLikeOption::Excluding(property) => (property, false),
            };
            match property {
                CreateTableLikeProperty::All => {
                    included = Self {
                        comments: include,
                        constraints: include,
                        defaults: include,
                        generated: include,
                        identity: include,
                        indexes: include,
                    };
                }
                CreateTableLikeProperty::Comments => included.comments = include,
                CreateTableLikeProperty::Constraints => included.constraints = include,
                CreateTableLikeProperty::Defaults => included.defaults = include,
                CreateTableLikeProperty::Generated => included.generated = include,
                CreateTableLikeProperty::Identity => included.identity = include,
                CreateTableLikeProperty::Indexes => included.indexes = include,
                // The model holds none of these for any table.
                CreateTableLikeProperty::Compression
                | CreateTableLikeProperty::Statistics
                | CreateTableLikeProperty::Storage => {}
            }
        }
        included
    }

    /// Whether the copy of a column keeps `option`.
    ///
    /// An allow list rather than a deny list, because an unfamiliar option is
    /// far more likely to be something the original owns than something the
    /// copy should carry. Checks and keys are copied as table constraints.
    fn keeps(self, option: &ColumnOption) -> bool {
        match option {
            ColumnOption::NotNull | ColumnOption::Collation(_) | ColumnOption::CharacterSet(_) => {
                true
            }
            ColumnOption::Default(_) => self.defaults,
            ColumnOption::Generated { generation_expr: Some(_), .. } => self.generated,
            option => self.identity && is_identity(option),
        }
    }
}

/// An index to create on the copy, with its comment.
struct IndexCopy {
    definition: CreateIndex,
    comment: Option<String>,
}

/// What the `LIKE` elements of a table copy that its columns do not hold.
#[derive(Default)]
pub(super) struct Copied {
    /// The query output each column without a declared type was created from.
    pub(super) creations: Vec<(Ident, ColumnCreation)>,
    /// The comment of each copied column that has one.
    pub(super) column_comments: Vec<(Ident, String)>,
    /// Checks and keys, each key beside the comment of its index.
    constraints: Vec<(TableConstraint, Option<String>)>,
    /// The comments of copied checks and `NOT NULL` constraints, by name.
    constraint_comments: Vec<(Ident, String)>,
    /// The comments of the indexes behind copied keys, by constraint slot.
    key_comments: Vec<(String, String)>,
    indexes: Vec<IndexCopy>,
}

impl Copied {
    /// Adds the copied checks and keys to the constraints `create_table`
    /// writes, which PostgreSQL names first. `primary_key_declared` tells
    /// whether the table has a primary key, before and after.
    ///
    /// # Errors
    ///
    /// Returns [`Error::MultiplePrimaryKeys`] when a copied primary key is not
    /// the table's only one.
    pub(super) fn declare_constraints(
        &mut self,
        builder: &ParserDBBuilder,
        create_table: &mut CreateTable,
        primary_key_declared: &mut bool,
    ) -> Result<(), Error> {
        let first = create_table.constraints.len();
        let mut comments = Vec::new();
        for (constraint, comment) in self.constraints.drain(..) {
            if matches!(constraint, TableConstraint::PrimaryKey(_)) {
                create_table_transform::primary_key(builder, create_table, primary_key_declared)?;
            }
            create_table.constraints.push(constraint);
            comments.push(comment);
        }
        if comments.iter().any(Option::is_some) {
            for (slot, key) in constraint_names::keyed_slots(create_table) {
                if let constraint_names::Slot::Table(position, _) = slot
                    && let Some(comment) = position
                        .checked_sub(first)
                        .and_then(|copied| comments.get_mut(copied))
                        .and_then(Option::take)
                {
                    self.key_comments.push((key, comment));
                }
            }
        }
        Ok(())
    }

    /// Creates the copied indexes on `table`, stored by now, and documents the
    /// constraints it received.
    ///
    /// # Errors
    ///
    /// Returns what creating an index returns.
    pub(super) fn finish(
        self,
        mut builder: ParserDBBuilder,
        table: &StoredTable,
    ) -> Result<ParserDBBuilder, Error> {
        for IndexCopy { definition, comment } in self.indexes {
            (builder, _) = ParserDB::copy_index(builder, definition, table, comment)?;
        }
        let documented = !self.constraint_comments.is_empty() || !self.key_comments.is_empty();
        let Some(position) = documented.then(|| builder.stored_table_position(table)).flatten()
        else {
            return Ok(builder);
        };
        let (node, metadata, _) = &builder.table_at(position);
        let constraint_comments: Vec<(String, String)> = self
            .constraint_comments
            .into_iter()
            .filter_map(|(name, comment)| {
                constraint_names::located_key(
                    node,
                    metadata.recorded_constraint_names(),
                    &name,
                    builder.identifier_case(),
                )
                .map(|slot| (slot, comment))
            })
            .collect();
        let metadata = Arc::make_mut(builder.tables_mut().metadata_at_mut(position).1);
        for (slot, comment) in constraint_comments {
            metadata.document_constraint(slot, Some(comment));
        }
        for (slot, comment) in self.key_comments {
            metadata.document_index(slot, Some(comment));
        }
        Ok(builder)
    }
}

/// The metadata of `column`, one of the columns of the stored `table`.
fn column_metadata<'b>(
    builder: &'b ParserDBBuilder,
    table: &CreateTable,
    column: &ColumnDef,
) -> Option<&'b ColumnMetadata> {
    builder
        .columns()
        .iter()
        .find(|(held, _, _)| {
            core::ptr::eq(TableAttribute::table(held.as_ref()), table)
                && held.attribute().name == column.name
        })
        .map(|(_, metadata, _)| metadata.as_ref())
}

/// The stored table `like`, an element of `create_table`, names.
///
/// # Errors
///
/// Returns [`Error::CopiedTableNotFound`] or [`Error::SchemaNotFound`] when it
/// reaches none.
fn resolve_source<'b>(
    builder: &'b ParserDBBuilder,
    like: &CreateTableLike,
    create_table: &ObjectName,
) -> Result<&'b CreateTable, Error> {
    if let Some(copied) = builder.resolve_table_object_name(&like.name)? {
        return Ok(copied);
    }
    if let Some(schema_name) = super::missing_schema::missing_schema_name(builder, &like.name) {
        return Err(Error::SchemaNotFound { schema_name });
    }
    let object_kind = builder.relation_reached(&like.name).map(|(kind, _)| kind);
    Err(Error::CopiedTableNotFound {
        copied_table: if object_kind.is_some() {
            builder.dialect().stored_object_name_last(&like.name)
        } else {
            builder.dialect().stored_object_name(&like.name)
        },
        object_kind,
        table_name: builder.dialect().stored_object_name_last(create_table),
    })
}

/// Refuses `node`, an index or a constraint of `table` answering to `name`,
/// when it reads the whole row, which has no counterpart in the copy.
fn refuse_whole_row<N: Walk + ?Sized>(
    builder: &ParserDBBuilder,
    table: &CreateTable,
    node: &N,
    name: Option<&str>,
) -> Result<(), Error> {
    let case = builder.identifier_case();
    let table_ident = super::object_name_last_identifier(&table.name);
    let mut labels = Labels::default();
    let whole_row = walk_expressions(node, |expression| {
        labels.enter(expression);
        let reads_row = match expression {
            Expr::QualifiedWildcard(..) => true,
            Expr::Identifier(name) => {
                table_ident.is_some_and(|table| case_idents_match(table, name, case))
                    && !table
                        .columns
                        .iter()
                        .any(|column| case_idents_match(&column.name, name, case))
                    && !labels.holds(expression)
            }
            _ => false,
        };
        if reads_row { ControlFlow::Break(()) } else { ControlFlow::Continue(()) }
    });
    if whole_row.is_break() {
        return Err(Error::CopiedWholeRowReference {
            copied_table: builder.dialect().stored_object_name_last(&table.name),
            object_name: name.unwrap_or_default().into(),
        });
    }
    Ok(())
}

/// A stored table a `LIKE` copies from.
struct Source<'b> {
    builder: &'b ParserDBBuilder,
    table: &'b CreateTable,
    metadata: Option<&'b TableMetadata<CreateTable>>,
    included: Included,
    /// Each constraint of the table with the name it answers to.
    named: constraint_names::SlotNames<'b>,
    /// The key of each constraint in `named`.
    keys: Vec<String>,
    /// Drops the table's own name from the expressions copied.
    qualifiers: TableQualifiers<'b>,
}

impl<'b> Source<'b> {
    fn new(builder: &'b ParserDBBuilder, table: &'b CreateTable, included: Included) -> Self {
        let metadata = builder.stored_metadata(table);
        let (named, keys) = constraint_names::named_slots(
            table,
            metadata.map_or(&[][..], TableMetadata::recorded_constraint_names),
            builder.identifier_case(),
        );
        let qualifiers = TableQualifiers::dropped(builder, &table.name);
        Self { builder, table, metadata, included, named, keys, qualifiers }
    }

    /// The comment to copy for the constraint whose slot is `key`.
    fn constraint_comment(&self, key: &str) -> Option<String> {
        self.metadata.filter(|_| self.included.comments)?.constraint_doc(key).map(String::from)
    }

    /// Adds the copies of the table's columns to `columns` and what comes
    /// beside them to `result`.
    fn copy_columns(&self, columns: &mut Vec<ColumnDef>, result: &mut Copied) {
        let case = self.builder.identifier_case();
        for column in &self.table.columns {
            let mut copy = copy_column(column, |option| self.included.keeps(option));
            if self.included.generated {
                self.qualifiers.rewrite(&mut copy);
            }
            // A `NOT NULL` the source spells on the table states a requirement
            // the copy's column carries the way the option would.
            if self.table.constraints.iter().any(|constraint| {
                matches!(constraint, TableConstraint::NotNull(not_null)
                if case_idents_match(&not_null.column, &copy.name, case))
            }) && !copy.options.iter().any(|held| matches!(held.option, ColumnOption::NotNull))
            {
                copy.options.push(ColumnOptionDef { name: None, option: ColumnOption::NotNull });
            }
            // PostgreSQL hands the copy the name the original's `NOT NULL`
            // answers to as if the statement wrote it.
            if let Some(held) =
                copy.options.iter_mut().find(|held| matches!(held.option, ColumnOption::NotNull))
            {
                for ((slot, name), key) in self.named.iter().zip(&self.keys) {
                    if let Some(name) = name
                        && slot
                            .not_null_of()
                            .is_some_and(|required| case_idents_match(required, &copy.name, case))
                    {
                        let name = held.name.insert(Ident::with_quote('"', &**name));
                        if let Some(comment) = self.constraint_comment(key) {
                            result.constraint_comments.push((name.clone(), comment));
                        }
                    }
                }
            }
            if self.included.comments || column.data_type == DataType::Unspecified {
                let metadata = column_metadata(self.builder, self.table, column);
                if column.data_type == DataType::Unspecified
                    && let Some(creation) = metadata.and_then(ColumnMetadata::creation)
                {
                    result.creations.push((copy.name.clone(), creation.clone()));
                }
                if self.included.comments
                    && let Some(comment) = metadata.and_then(ColumnMetadata::documentation)
                {
                    result.column_comments.push((copy.name.clone(), comment.into()));
                }
            }
            columns.push(copy);
        }
    }

    /// Adds the checks and keys the options include to `result`.
    fn copy_constraints(&self, result: &mut Copied) -> Result<(), Error> {
        for ((slot, name), key) in self.named.iter().zip(&self.keys) {
            let name = name.as_deref();
            if let Some(check) = constraint_names::check_of(*slot) {
                if !self.included.constraints {
                    continue;
                }
                refuse_whole_row(self.builder, self.table, check, name)?;
                let mut check = check.clone();
                check.name = name.map(|name| generated_names::spelled(name.into()));
                self.qualifiers.rewrite(&mut check);
                if let (Some(name), Some(comment)) = (&check.name, self.constraint_comment(key)) {
                    result.constraint_comments.push((name.clone(), comment));
                }
                result.constraints.push((TableConstraint::Check(check), None));
            } else if self.included.indexes
                && let Some(constraint) = partition_indexes::constraint_form(*slot)
            {
                let mut constraint = constraint.into_owned();
                match &mut constraint {
                    TableConstraint::PrimaryKey(key) => {
                        key.name = None;
                        key.index_name = None;
                    }
                    TableConstraint::Unique(key) => {
                        key.name = None;
                        key.index_name = None;
                    }
                    TableConstraint::Exclude(exclusion) => exclusion.name = None,
                    _ => continue,
                }
                refuse_whole_row(self.builder, self.table, &constraint, name)?;
                self.qualifiers.rewrite(&mut constraint);
                let comment = self
                    .metadata
                    .filter(|_| self.included.comments)
                    .and_then(|metadata| metadata.index_doc(key))
                    .map(String::from);
                result.constraints.push((constraint, comment));
            }
        }

        Ok(())
    }

    /// Adds the standalone indexes to `result` when the options include them.
    fn copy_indexes(&self, result: &mut Copied) -> Result<(), Error> {
        if !self.included.indexes {
            return Ok(());
        }
        for index in self.metadata.into_iter().flat_map(TableMetadata::index_arcs) {
            let mut definition = index.attribute().clone();
            let name = definition
                .name
                .as_ref()
                .map(|name| self.builder.dialect().stored_object_name_last(name));
            refuse_whole_row(self.builder, self.table, &definition, name.as_deref())?;
            self.qualifiers.rewrite(&mut definition);
            let comment = self
                .builder
                .indices()
                .iter()
                .filter(|_| self.included.comments)
                .find(|(held, _)| Arc::ptr_eq(held, index))
                .and_then(|(_, metadata)| metadata.documentation())
                .map(String::from);
            result.indexes.push(IndexCopy { definition, comment });
        }
        Ok(())
    }
}

/// Gives the node the columns each of its `LIKE` elements copies, in the place
/// the element is written, answering what else they copy.
///
/// Runs while the `CREATE TABLE` statement is applied, which is when
/// PostgreSQL performs the copy. The copied columns become the table's own,
/// so a `LIKE` inside a table that also inherits contributes to the columns
/// the child declares rather than to the ones it receives from a parent. The
/// clause leaves the node, which would otherwise spell each copied column
/// twice.
///
/// # Errors
///
/// Returns [`Error::CopiedTableNotFound`] when a `LIKE` names a table the
/// input never created, which PostgreSQL refuses too, and
/// [`Error::CopiedWholeRowReference`] when something it copies reads the
/// original's whole row.
pub(super) fn apply_like(
    builder: &ParserDBBuilder,
    create_table: &mut CreateTable,
) -> Result<Copied, Error> {
    let mut result = Copied::default();
    let like = create_table.like.take();
    let elements: Vec<(usize, &CreateTableLike)> = match &like {
        None => return Ok(result),
        Some(CreateTableLikeKind::Plain(like)) => alloc::vec![(0, like)],
        Some(CreateTableLikeKind::Parenthesized(elements)) => {
            elements.iter().map(|element| (element.columns_before, &element.like)).collect()
        }
    };
    let mut written = core::mem::take(&mut create_table.columns).into_iter();
    let mut columns = Vec::with_capacity(written.len());
    let mut placed = 0;
    for (columns_before, like) in elements {
        columns.extend(written.by_ref().take(columns_before.saturating_sub(placed)));
        placed = columns_before;
        let copied = resolve_source(builder, like, &create_table.name)?;
        let source = Source::new(builder, copied, Included::of(&like.options));
        source.copy_columns(&mut columns, &mut result);
        source.copy_constraints(&mut result)?;
        source.copy_indexes(&mut result)?;
    }
    columns.extend(written);
    create_table.columns = columns;
    Ok(result)
}
