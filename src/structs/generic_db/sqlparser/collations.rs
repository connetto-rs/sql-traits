//! Binding, altering and dropping collations.
//!
//! PostgreSQL binds a `COLLATE` to the collation it reaches when the
//! statement holding it runs. A stored name is left bare for a collation of
//! `pg_catalog` or of the default schema, and is qualified for any other, so
//! it keeps naming that collation whatever search path later reads it. A body
//! written as a string is not bound and keeps its text.

use alloc::{
    format,
    string::{String, ToString},
    sync::Arc,
    vec::Vec,
};
use core::{convert::Infallible, ops::ControlFlow};

use sqlparser::ast::{
    AlterCollation, AlterCollationOperation, AlterColumnOperation, AlterTableOperation, ColumnDef,
    ColumnOption, ColumnOptionDef, CreateFunction, CreateFunctionBody, CreateTable, DataType, Expr,
    Ident, ObjectName, Statement, UserDefinedTypeRangeOption, UserDefinedTypeRepresentation,
};

use super::{
    CollationResolution, CreatedCollationMetadata, NamedColumn, ParserDB, ParserDBBuilder,
    PostgresCatalog, PreservedColumnMetadata, StoredTable, bare_collation_resolution,
    bind_reference, collation_resolution_for_name, collation_resolution_for_schema,
    collation_schema_is_declared, column_metadata_for_collations,
    missing_schema::missing_schema_name, object_name_last_identifier, stored_ident,
    type_arrays::TypeArrays, validate_owner_role,
};
use crate::{
    errors::Error,
    structs::{
        TableAttribute, TargetName, UserDefinedType,
        metadata::{ColumnMetadata, ResolvedCollation},
    },
    utils::{
        identifier_resolution::{identifiers_match, stored_identifier},
        object_name::{PG_CATALOG, Qualifier, object_name_last_part, qualifier_of},
        quote_identifier::quote_identifier,
        walk::{Walk, WalkMut, walk_expressions, walk_expressions_mut},
    },
};

/// A collation, by the schema holding it and its name.
pub(super) struct Collation {
    schema: Ident,
    name: Ident,
    /// Whether `pg_catalog` holds a collation of the name, which a bare name
    /// reaches first.
    shadowed: bool,
}

/// An identifier's text and whether it is quoted.
fn parts(ident: &Ident) -> (&str, bool) {
    (&ident.value, ident.quote_style.is_some())
}

/// Whether two identifiers name the same object.
fn same(left: &Ident, (right, quoted): (&str, bool)) -> bool {
    let (left, left_quoted) = parts(left);
    identifiers_match(left, left_quoted, right, quoted)
}

impl Collation {
    fn new(
        schema: (&str, bool),
        name: (&str, bool),
        collations: &[CreatedCollationMetadata],
        catalog: &PostgresCatalog,
    ) -> Self {
        let shadowed = !identifiers_match(schema.0, schema.1, PG_CATALOG, false)
            && collation_resolution_for_schema(name, collations, catalog, PG_CATALOG, false)
                .is_some();
        Self {
            schema: stored_ident(schema.0, schema.1),
            name: stored_ident(name.0, name.1),
            shadowed,
        }
    }

    fn of(
        resolution: CollationResolution<'_>,
        collations: &[CreatedCollationMetadata],
        catalog: &PostgresCatalog,
    ) -> Option<Self> {
        let identity = resolution.into_target_name()?;
        let schema = (identity.schema()?, identity.schema_is_quoted());
        Some(Self::new(schema, (identity.name(), identity.name_is_quoted()), collations, catalog))
    }

    fn is_in(&self, schema: (&str, bool)) -> bool {
        same(&self.schema, schema)
    }

    /// The schema a stored name of the collation spells, `None` where the bare
    /// name reaches it.
    fn qualifier(&self) -> Option<Ident> {
        let bare =
            self.is_in((PG_CATALOG, false)) || (self.is_in(("public", false)) && !self.shadowed);
        (!bare).then(|| self.schema.clone())
    }

    /// The name a stored definition gives the collation.
    fn reference(&self) -> ObjectName {
        self.qualifier().into_iter().chain([self.name.clone()]).collect::<Vec<_>>().into()
    }

    /// Whether the stored name `name` is the collation's.
    fn is_named_by(&self, name: &ObjectName) -> bool {
        object_name_last_part(name).is_some_and(|last| same(&self.name, last))
            && match qualifier_of(name) {
                Qualifier::Named(schema, quoted) => self.is_in((schema, quoted)),
                Qualifier::Absent => self.qualifier().is_none(),
                Qualifier::RunTime => false,
            }
    }

    /// Whether `target`, a name qualified with its schema, is the collation's.
    pub(super) fn is_target(&self, target: &TargetName<'_>) -> bool {
        same(&self.name, (target.name(), target.name_is_quoted()))
            && target.schema().is_some_and(|schema| self.is_in((schema, target.schema_is_quoted())))
    }

    /// Whether an expression of the stored `node` names the collation.
    pub(super) fn is_written_in<N: Walk + ?Sized>(&self, node: &N) -> bool {
        walk_expressions(node, |expression| {
            match expression {
                Expr::Collate { collation, .. } if self.is_named_by(collation) => {
                    ControlFlow::Break(())
                }
                _ => ControlFlow::Continue(()),
            }
        })
        .is_break()
    }

    /// Whether the range type `type_` orders its subtype by the collation.
    pub(super) fn orders_range(&self, type_: &UserDefinedType) -> bool {
        let Some(UserDefinedTypeRepresentation::Range { options }) = &type_.representation else {
            return false;
        };
        options.iter().any(|option| {
            matches!(option, UserDefinedTypeRangeOption::Collation(name) if self.is_named_by(name))
        })
    }

    /// The attribute of the composite `type_` declared with the collation.
    pub(super) fn attribute_of<'t>(&self, type_: &'t UserDefinedType) -> Option<&'t Ident> {
        type_.attribute_collations.iter().find_map(|resolved| {
            let target = resolved.postgres_collation.as_ref()?.target_name()?;
            self.is_target(&target).then_some(&resolved.attribute)
        })
    }

    /// The collation as PostgreSQL's refusals name it, qualified when its bare
    /// name does not reach it.
    fn described(
        &self,
        builder: &ParserDBBuilder,
        collations: &[CreatedCollationMetadata],
        catalog: &PostgresCatalog,
    ) -> String {
        let spelled = |ident: &Ident| {
            let (value, quoted) = parts(ident);
            quote_identifier(&stored_identifier(value, quoted))
        };
        let visible = bare_collation_resolution(parts(&self.name), collations, catalog, || {
            builder.search_path()
        })
        .and_then(CollationResolution::into_target_name)
        .is_some_and(|reached| self.is_target(&reached));
        if visible {
            spelled(&self.name)
        } else {
            format!("{}.{}", spelled(&self.schema), spelled(&self.name))
        }
    }
}

/// The body of `function` that PostgreSQL parses when creating it, `None` for
/// one written as a string.
pub(super) fn parsed_body(function: &CreateFunction) -> Option<&CreateFunctionBody> {
    function.function_body.as_ref().filter(|body| {
        matches!(body, CreateFunctionBody::Return(_) | CreateFunctionBody::BeginAtomic(_))
    })
}

fn search_path(builder: &ParserDBBuilder) -> Vec<(String, bool)> {
    builder.search_path().map(|(schema, quoted)| (schema.to_string(), quoted)).collect()
}

/// Hands each collation name the options of `column` write to `each`.
fn each_column_name(column: &mut ColumnDef, each: &mut impl FnMut(&mut ObjectName)) {
    for option in &mut column.options {
        if let ColumnOption::Collation(name) = &mut option.option {
            each(name);
        }
    }
}

/// Hands each collation name a type's definition writes to `each`.
fn each_type_name(
    representation: &mut UserDefinedTypeRepresentation,
    each: &mut impl FnMut(&mut ObjectName),
) {
    match representation {
        UserDefinedTypeRepresentation::Composite { attributes } => {
            attributes
                .iter_mut()
                .filter_map(|attribute| attribute.collation.as_mut())
                .for_each(each);
        }
        UserDefinedTypeRepresentation::Range { options } => {
            for option in options {
                if let UserDefinedTypeRangeOption::Collation(name) = option {
                    each(name);
                }
            }
        }
        _ => {}
    }
}

/// Hands each collation name the expressions of `node` write to `each`.
fn each_expression_name<N: WalkMut + ?Sized>(node: &mut N, each: &mut impl FnMut(&mut ObjectName)) {
    let ControlFlow::<Infallible>::Continue(()) = walk_expressions_mut(node, |expression| {
        if let Expr::Collate { collation, .. } = expression {
            each(collation);
        }
        ControlFlow::Continue(())
    });
}

/// Qualifies each bare collation name of `statement` that a stored bare name
/// would not reach.
pub(super) fn bind_statement(
    statement: &mut Statement,
    builder: &ParserDBBuilder,
    collations: &[CreatedCollationMetadata],
    catalog: &PostgresCatalog,
) {
    let mut path = None;
    let mut bind = |name: &mut ObjectName| {
        if !matches!(qualifier_of(name), Qualifier::Absent) {
            return;
        }
        let path = path.get_or_insert_with(|| search_path(builder));
        let reached = collation_resolution_for_name(name, collations, catalog, path)
            .and_then(|resolution| Collation::of(resolution, collations, catalog));
        if let Some(schema) = reached.and_then(|collation| collation.qualifier()) {
            bind_reference(name, Some(schema));
        }
    };
    each_expression_name(statement, &mut bind);
    match statement {
        Statement::CreateTable(table) => {
            for column in &mut table.columns {
                each_column_name(column, &mut bind);
            }
        }
        Statement::AlterTable(alter) => {
            for operation in &mut alter.operations {
                match operation {
                    AlterTableOperation::AddColumn { column_def, .. } => {
                        each_column_name(column_def, &mut bind);
                    }
                    AlterTableOperation::AlterColumn {
                        op: AlterColumnOperation::SetDataType { collation: Some(name), .. },
                        ..
                    } => bind(name),
                    _ => {}
                }
            }
        }
        Statement::CreateType { representation: Some(representation), .. } => {
            each_type_name(representation, &mut bind);
        }
        _ => {}
    }
}

/// The refusal of the first collation name `statement` would store that reaches
/// nothing, `None` when each reaches one or PostgreSQL skips what writes it.
///
/// A `CREATE TABLE IF NOT EXISTS` is read as creating its table. The
/// collations of columns are left to [`column_metadata_for_collations`].
pub(super) fn missing_in(
    statement: &Statement,
    builder: &ParserDBBuilder,
    collations: &[CreatedCollationMetadata],
    catalog: &PostgresCatalog,
) -> Option<Error> {
    let missing = |name: &ObjectName| reached(builder, name, collations, catalog).err();
    match statement {
        Statement::AlterTable(alter) => {
            let first = first_in_expressions(statement, missing)?;
            let table = builder.resolve_table_object_name(&alter.name).ok().flatten();
            if table.is_none() && alter.if_exists {
                return None;
            }
            let is_skipped = |operation: &AlterTableOperation| {
                let AlterTableOperation::AddColumn { if_not_exists: true, column_def, .. } =
                    operation
                else {
                    return false;
                };
                let added = NamedColumn::of(&column_def.name, builder.identifier_case());
                table
                    .is_some_and(|table| table.columns.iter().any(|held| added.matches(&held.name)))
            };
            if !alter.operations.iter().any(is_skipped) {
                return Some(first);
            }
            let mut read = alter.clone();
            read.operations.retain(|operation| !is_skipped(operation));
            first_in_expressions(&Statement::AlterTable(read), missing)
        }
        Statement::CreateDomain(domain) => {
            domain
                .collation
                .as_ref()
                .and_then(|collation| missing(&ObjectName::from(vec![collation.clone()])))
                .or_else(|| first_in_expressions(domain, missing))
        }
        Statement::CreateType { representation: Some(representation), .. } => {
            first_in_type(representation, missing)
        }
        Statement::CreateTable(_)
        | Statement::CreateIndex(_)
        | Statement::CreateView(_)
        | Statement::CreatePolicy(_)
        | Statement::AlterPolicy(_)
        | Statement::CreateFunction(_)
        | Statement::CreateTrigger(_)
        | Statement::CreateRule(_)
        | Statement::Query(_) => first_in_expressions(statement, missing),
        _ => None,
    }
}

/// The first answer `find` gives for a collation name the expressions of
/// `node` write.
fn first_in_expressions<N: Walk + ?Sized, T>(
    node: &N,
    find: impl Fn(&ObjectName) -> Option<T>,
) -> Option<T> {
    walk_expressions(node, |expression| {
        match expression {
            Expr::Collate { collation, .. } => {
                find(collation).map_or(ControlFlow::Continue(()), ControlFlow::Break)
            }
            _ => ControlFlow::Continue(()),
        }
    })
    .break_value()
}

/// The first answer `find` gives for a collation name a type's definition
/// writes.
fn first_in_type<T>(
    representation: &UserDefinedTypeRepresentation,
    find: impl Fn(&ObjectName) -> Option<T>,
) -> Option<T> {
    match representation {
        UserDefinedTypeRepresentation::Composite { attributes } => {
            attributes.iter().filter_map(|attribute| attribute.collation.as_ref()).find_map(find)
        }
        UserDefinedTypeRepresentation::Range { options } => {
            options.iter().find_map(|option| {
                match option {
                    UserDefinedTypeRangeOption::Collation(name) => find(name),
                    _ => None,
                }
            })
        }
        _ => None,
    }
}

/// The collations a statement renames or moves, each with what it becomes.
struct Moves(Vec<(Collation, Collation)>);

impl Moves {
    fn respell(&self, name: &mut ObjectName) {
        if let Some((_, to)) = self.0.iter().find(|(from, _)| from.is_named_by(name)) {
            *name = to.reference();
        }
    }

    fn target(&self, target: &TargetName<'_>) -> Option<&Collation> {
        self.0.iter().find(|(from, _)| from.is_target(target)).map(|(_, to)| to)
    }

    fn written_in<N: Walk + ?Sized>(&self, node: &N) -> bool {
        self.0.iter().any(|(from, _)| from.is_written_in(node))
    }

    /// Respells the names of `node`, answering whether it holds any.
    fn follow<N: Walk + WalkMut + Clone>(&self, node: &mut Arc<N>) -> bool {
        let written = self.written_in(node.as_ref());
        if written {
            self.respell_expressions(Arc::make_mut(node));
        }
        written
    }

    fn respell_expressions<N: WalkMut + ?Sized>(&self, node: &mut N) {
        each_expression_name(node, &mut |name| self.respell(name));
    }

    fn respell_table(&self, table: &mut CreateTable) {
        self.respell_expressions(table);
        for column in &mut table.columns {
            each_column_name(column, &mut |name| self.respell(name));
        }
    }

    fn follow_preserved(&self, preserved: &mut [PreservedColumnMetadata]) {
        for column in preserved {
            if let Some(name) = &mut column.collation {
                self.respell(name);
            }
            let moved =
                column.metadata.postgres_resolution().and_then(|target| self.target(&target));
            if let Some(to) = moved {
                column.metadata = core::mem::take(&mut column.metadata)
                    .with_postgres_collation(parts(&to.schema), parts(&to.name));
            }
        }
    }

    fn follow_type(&self, type_: &mut Arc<UserDefinedType>) {
        let held = self
            .0
            .iter()
            .any(|(from, _)| from.orders_range(type_) || from.attribute_of(type_).is_some());
        if !held {
            return;
        }
        let type_ = Arc::make_mut(type_);
        if let Some(representation) = &mut type_.representation {
            each_type_name(representation, &mut |name| self.respell(name));
        }
        for resolved in &mut type_.attribute_collations {
            let moved = resolved
                .postgres_collation
                .as_ref()
                .and_then(ResolvedCollation::target_name)
                .and_then(|target| self.target(&target));
            if let Some(to) = moved {
                let ((schema, schema_quoted), (name, name_quoted)) =
                    (parts(&to.schema), parts(&to.name));
                resolved.postgres_collation = Some(ResolvedCollation::Named {
                    schema: schema.into(),
                    schema_quoted,
                    name: name.into(),
                    name_quoted,
                });
            }
        }
    }

    /// Respells every stored name of a moved collation.
    fn apply(&self, mut builder: ParserDBBuilder) -> Result<ParserDBBuilder, Error> {
        if self.0.is_empty() {
            return Ok(builder);
        }
        let mut replaced = Vec::new();
        builder.functions_mut().edit_each(|entries| {
            for (function, _) in entries {
                if !parsed_body(function).is_some_and(|body| self.written_in(body)) {
                    continue;
                }
                let stale = Arc::clone(function);
                if let Some(body) = &mut Arc::make_mut(function).function_body {
                    self.respell_expressions(body);
                }
                replaced.push((stale, Arc::clone(function)));
            }
        });
        for (stale, fresh) in &replaced {
            builder.repoint_function(stale, fresh);
        }
        builder.policies_mut().edit_each(|entries| {
            for (policy, metadata) in entries {
                if self.follow(policy) {
                    for (written, _) in Arc::make_mut(metadata).written_clauses_mut() {
                        if let Some(written) = written {
                            self.respell_expressions(written);
                        }
                    }
                }
            }
        });
        builder.views_mut().edit_each(|entries| {
            for (view, _, _) in entries {
                if self.written_in(view.declaration().query()) {
                    self.respell_expressions(Arc::make_mut(view).declaration_mut().query_mut());
                }
            }
        });
        builder.materialized_views_mut().edit_each(|entries| {
            for (view, _, _) in entries {
                if self.written_in(view.declaration().query()) {
                    self.respell_expressions(Arc::make_mut(view).declaration_mut().query_mut());
                }
            }
        });
        builder.materialized_view_indices_mut().edit_each(|entries| {
            for (index, _) in entries {
                if self.written_in(index.index()) {
                    self.respell_expressions(Arc::make_mut(index).index_mut());
                }
            }
        });
        builder.rules_mut().edit_each(|entries| {
            for (rule, _) in entries {
                self.follow(rule);
            }
        });
        builder.triggers_mut().edit_each(|entries| {
            for (trigger, _) in entries {
                self.follow(trigger);
            }
        });
        builder.domains_mut().edit_each(|entries| {
            for (domain, metadata) in entries {
                self.follow(domain);
                let moved = metadata.collation().and_then(|target| self.target(target));
                if let Some(to) = moved {
                    Arc::make_mut(domain).collation = Some(to.name.clone());
                    let ((schema, schema_quoted), (name, name_quoted)) =
                        (parts(&to.schema), parts(&to.name));
                    let target =
                        TargetName::new(name, name_quoted).with_schema(schema, schema_quoted);
                    Arc::make_mut(metadata).set_collation(target.into_owned());
                }
            }
        });
        builder.user_defined_types_mut().edit_each(|entries| {
            for (type_, _) in entries {
                self.follow_type(type_);
            }
        });
        self.apply_to_tables(builder)
    }

    fn apply_to_tables(&self, mut builder: ParserDBBuilder) -> Result<ParserDBBuilder, Error> {
        let mut hosts: Vec<StoredTable> = Vec::new();
        let mut host = |table: &CreateTable| {
            let stored = StoredTable::of(table);
            if !hosts.contains(&stored) {
                hosts.push(stored);
            }
        };
        for (table, _, _) in builder.tables() {
            if self.written_in(table.as_ref()) {
                host(table);
            }
        }
        for (column, metadata, _) in builder.columns() {
            if metadata.postgres_resolution().is_some_and(|target| self.target(&target).is_some()) {
                host(TableAttribute::table(column.as_ref()));
            }
        }
        for (index, _) in builder.indices() {
            if self.written_in(index.attribute()) {
                host(TableAttribute::table(index.as_ref()));
            }
        }
        builder.indices_mut().edit_each(|entries| {
            for (index, _) in entries {
                if self.written_in(index.attribute()) {
                    Arc::make_mut(index).edit_attribute(|index| self.respell_expressions(index));
                }
            }
        });
        for stored in &hosts {
            builder = ParserDB::rebuild_table_node(
                builder,
                stored,
                &[],
                None,
                None,
                |preserved| self.follow_preserved(preserved),
                |_| {},
                |_, node| {
                    self.respell_table(node);
                    Ok(())
                },
            )?;
        }
        Ok(builder)
    }
}

/// The collation `ALTER COLUMN ... TYPE` leaves a column with, the one it
/// names or else the type's own.
pub(super) struct Retyped {
    option: Option<ColumnOptionDef>,
    name: Option<ObjectName>,
    facts: ColumnMetadata,
}

impl Retyped {
    /// Reads the collation `collation` names for `column`, retyped to
    /// `data_type`.
    ///
    /// # Errors
    ///
    /// Refuses a missing collation and a type taking none.
    pub(super) fn new(
        builder: &ParserDBBuilder,
        column: &ColumnDef,
        data_type: &DataType,
        collation: Option<&ObjectName>,
        (collations, catalog): (&[CreatedCollationMetadata], &PostgresCatalog),
    ) -> Result<Self, Error> {
        let name = collation.cloned();
        let option = name
            .clone()
            .map(|name| ColumnOptionDef { name: None, option: ColumnOption::Collation(name) });
        let retyped = ColumnDef {
            name: column.name.clone(),
            data_type: data_type.clone(),
            options: option.iter().cloned().collect(),
        };
        let path = search_path(builder);
        let facts =
            column_metadata_for_collations(builder, &retyped, collations, catalog, &path, &[])?;
        Ok(Self { option, name, facts })
    }

    /// Gives the declaration of the column the collation.
    pub(super) fn apply(&self, column: &mut ColumnDef) {
        column.options.retain(|option| !matches!(option.option, ColumnOption::Collation(_)));
        column.options.extend(self.option.clone());
    }

    /// Gives what a rebuild keeps of `column` the collation.
    pub(super) fn follow_preserved(
        &self,
        preserved: &mut [PreservedColumnMetadata],
        column: &NamedColumn,
    ) {
        for kept in preserved {
            if column.matches(&stored_ident(&kept.column_name, kept.column_name_quoted)) {
                kept.collation.clone_from(&self.name);
                kept.metadata = core::mem::take(&mut kept.metadata).with_collation_of(&self.facts);
            }
        }
    }
}

/// The collation `name` reaches on the session's path, with whether it is one
/// of the system's own.
///
/// # Errors
///
/// Returns an error for a name reaching none.
fn reached(
    builder: &ParserDBBuilder,
    name: &ObjectName,
    collations: &[CreatedCollationMetadata],
    catalog: &PostgresCatalog,
) -> Result<(Collation, bool), Error> {
    collation_resolution_for_name(name, collations, catalog, &search_path(builder))
        .and_then(|resolution| {
            let supplied = matches!(resolution, CollationResolution::Catalog(_));
            let collation = Collation::of(resolution, collations, catalog)?;
            let system = supplied && collation.is_in((PG_CATALOG, false));
            Some((collation, system))
        })
        .ok_or_else(|| {
            if let Some(schema_name) = missing_schema_name(builder, name) {
                return Error::SchemaNotFound { schema_name };
            }
            Error::CollationNotFound {
                collation_name: builder.dialect().stored_object_name(name).into_boxed_str(),
            }
        })
}

/// Applies an `ALTER COLLATION`, every stored definition following a renamed
/// or moved collation.
///
/// # Errors
///
/// Refuses a missing collation, schema or, when `closed_world`, owner, and a
/// name the schema already gives a collation, the collation's own included.
pub(super) fn alter(
    builder: ParserDBBuilder,
    AlterCollation { name, operation }: &AlterCollation,
    collations: &mut Vec<CreatedCollationMetadata>,
    catalog: &mut Arc<PostgresCatalog>,
    closed_world: bool,
) -> Result<ParserDBBuilder, Error> {
    let (from, _) = reached(&builder, name, collations, catalog)?;
    let to = match operation {
        AlterCollationOperation::RenameTo { new_name } => {
            Collation::new(parts(&from.schema), parts(new_name), collations, catalog)
        }
        AlterCollationOperation::SetSchema { schema_name } => {
            let schema = object_name_last_identifier(schema_name).map_or(("", false), parts);
            if !collation_schema_is_declared(&builder, schema.0, schema.1) {
                return Err(Error::SchemaNotFound {
                    schema_name: builder.dialect().stored_object_name_last(schema_name),
                });
            }
            if from.is_in(schema) {
                return Ok(builder);
            }
            Collation::new(schema, parts(&from.name), collations, catalog)
        }
        AlterCollationOperation::OwnerTo(owner) => {
            if closed_world {
                validate_owner_role(&builder, owner, || {
                    builder.dialect().stored_object_name(name)
                })?;
            }
            return Ok(builder);
        }
        AlterCollationOperation::RefreshVersion => return Ok(builder),
    };
    let (schema, schema_quoted) = parts(&to.schema);
    let taken = collation_resolution_for_schema(
        parts(&to.name),
        collations,
        catalog,
        schema,
        schema_quoted,
    );
    if taken.is_some() {
        return Err(Error::CollationAlreadyExistsInSchema {
            collation_name: builder.dialect().stored_name(&to.name).into_boxed_str(),
            schema_name: builder.dialect().stored_name(&to.schema).into_boxed_str(),
        });
    }
    let (schema, schema_quoted) = parts(&from.schema);
    let postgres_deterministic = collation_resolution_for_schema(
        parts(&from.name),
        collations,
        catalog,
        schema,
        schema_quoted,
    )
    .and_then(|resolution| resolution.into_column_metadata().postgres_deterministic());
    remove(&from, collations, catalog);
    collations.push(CreatedCollationMetadata {
        name: [to.schema.clone(), to.name.clone()].to_vec().into(),
        postgres_deterministic,
    });
    Moves([(from, to)].into()).apply(builder)
}

/// Has every stored definition follow the collations of the schema `from`,
/// which `collations` and `catalog` still hold there, to the schema `to`.
///
/// # Errors
///
/// Returns the refusals rebuilding a table meets.
pub(super) fn follow_schema_rename(
    builder: ParserDBBuilder,
    from: (&str, bool),
    to: (&str, bool),
    collations: &[CreatedCollationMetadata],
    catalog: &PostgresCatalog,
) -> Result<ParserDBBuilder, Error> {
    let moves = in_schema(from, collations, catalog)
        .into_iter()
        .map(|moved| {
            let target = Collation::new(to, parts(&moved.name), collations, catalog);
            (moved, target)
        })
        .collect();
    Moves(moves).apply(builder)
}

/// The collations `schema` holds.
pub(super) fn in_schema(
    schema: (&str, bool),
    collations: &[CreatedCollationMetadata],
    catalog: &PostgresCatalog,
) -> Vec<Collation> {
    let supplied = catalog
        .collations()
        .filter(|collation| collation.identity().schema_matches(schema.0, schema.1))
        .map(CollationResolution::Catalog);
    let created = collations.iter().map(CollationResolution::Created);
    created
        .chain(supplied)
        .filter_map(|resolution| Collation::of(resolution, collations, catalog))
        .filter(|collation| collation.is_in(schema))
        .collect()
}

/// Removes `collation` from the collations the database holds.
fn remove(
    collation: &Collation,
    collations: &mut Vec<CreatedCollationMetadata>,
    catalog: &mut Arc<PostgresCatalog>,
) {
    let held = collations.len();
    collations.retain(|created| {
        !CollationResolution::Created(created)
            .into_target_name()
            .is_some_and(|target| collation.is_target(&target))
    });
    if collations.len() == held {
        Arc::make_mut(catalog)
            .remove_collations(|supplied| collation.is_target(&supplied.identity().target_name()));
    }
}

/// Takes along everything holding a collation of `doomed`, until nothing does,
/// and removes the collations.
///
/// # Errors
///
/// Returns the errors taking an object along meets.
pub(super) fn drop_cascade(
    mut builder: ParserDBBuilder,
    doomed: &[Collation],
    collations: &mut Vec<CreatedCollationMetadata>,
    catalog: &mut Arc<PostgresCatalog>,
    arrays: &mut Arc<TypeArrays>,
) -> Result<ParserDBBuilder, Error> {
    for collation in doomed {
        while let Some(holder) = builder.collation_holder(collation) {
            let (next, taken) = ParserDB::take_holder(builder, holder, arrays)?;
            builder = ParserDB::finish_drop(next, taken, arrays, catalog)?;
        }
        remove(collation, collations, catalog);
    }
    Ok(builder)
}

/// How a `DROP COLLATION` treats a missing collation and a held one.
#[derive(Clone, Copy)]
pub(super) struct DropMode {
    pub(super) if_exists: bool,
    pub(super) cascade: bool,
}

/// Drops the collations `names` reach.
///
/// # Errors
///
/// Refuses a missing collation without `IF EXISTS`, one of the system's own,
/// and one still held without `CASCADE`.
pub(super) fn drop(
    builder: ParserDBBuilder,
    names: &[ObjectName],
    mode: DropMode,
    collations: &mut Vec<CreatedCollationMetadata>,
    catalog: &mut Arc<PostgresCatalog>,
    arrays: &mut Arc<TypeArrays>,
) -> Result<ParserDBBuilder, Error> {
    let mut doomed = Vec::with_capacity(names.len());
    for name in names {
        let (collation, system) = match reached(&builder, name, collations, catalog) {
            Ok(reached) => reached,
            Err(_) if mode.if_exists => continue,
            Err(error) => return Err(error),
        };
        if system {
            return Err(Error::CollationRequiredBySystem {
                collation_name: collation.described(&builder, collations, catalog).into_boxed_str(),
            });
        }
        doomed.push(collation);
    }
    if !mode.cascade {
        for collation in &doomed {
            if let Some(holder) = builder.collation_holder(collation) {
                let (dependent_kind, dependent_name) = holder.named;
                return Err(Error::CollationReferenced {
                    collation_name: collation
                        .described(&builder, collations, catalog)
                        .into_boxed_str(),
                    dependent_kind,
                    dependent_name,
                });
            }
        }
    }
    drop_cascade(builder, &doomed, collations, catalog, arrays)
}
