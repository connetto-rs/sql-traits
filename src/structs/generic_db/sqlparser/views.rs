//! Recording, replacing and dropping the two kinds of view.
//!
//! Every rule here was measured against PostgreSQL 18.4 in Docker rather than
//! read from documentation.
//!
//! A view shares one pool of names with tables, materialized views and
//! indexes, so creating one under a taken name is refused whichever kind holds
//! it, and the two drop spellings refuse each other's kind with the server's
//! own wording. A view may not expose one column name twice, whether its column
//! list or its definition names the two. `CREATE OR REPLACE VIEW` may only add
//! output columns on the end: renaming one and dropping one are both refused,
//! checked whenever the recorded and the replacing shapes can both be read. A
//! materialized view has no replace form at all, and a plain view has no `IF
//! NOT EXISTS` form, both of which the parser accepts and the server rejects
//! outright.
//!
//! A view whose definition reads a temporary relation is temporary whatever
//! the statement wrote, and lands in `pg_temp`. A materialized view may not
//! read one at all.
//!
//! A function whose `RETURN` body reads a relation is a dependent of that
//! relation as well, and so is a function whose bound body calls it, so the
//! same drop checks refuse a drop while a body reads it and a `CASCADE` takes
//! the functions along.

use alloc::{
    boxed::Box,
    collections::BTreeSet,
    format,
    string::{String, ToString},
    sync::Arc,
    vec::Vec,
};
use core::ops::ControlFlow;

use sqlparser::ast::{
    AlterColumnOperation, AlterTableOperation, AlterView, AlterViewOperation, CreateFunction,
    CreateView, Expr, Grant, GrantObjects, Ident, IndexColumn, ObjectName, ObjectNamePart, Owner,
    Query, RenameTableNameKind, SelectItem, SetExpr, SqlOption, Statement, TableFactor, Visitor,
    VisitorMut, WildcardAdditionalOptions,
};

use super::{
    super::profile::{Identified, Stored},
    AlterTableScope, Creator, DefaultPrivilegeKind, NamedColumn, ParserDB, ParserDBBuilder,
    SchemaQualifier, StoredTable, bind_reference, column_references, domains,
    first_repeated_column, function_bodies, materialized_view_indexes, object_name_last_identifier,
    object_name_matches_resolved_identity, place_relation,
    postgres_catalog::{CatalogDependent, PostgresCatalog},
    relation_name_holder, rename_grant_columns, require_named_in_catalog, row_types, rules,
    stored_ident, stored_view_qualifier,
    table_owner::Handover,
    triggers,
    type_arrays::TypeArrays,
    user_defined_types::{self, TypeDrop},
    view_rewrites::{self, Rename},
};
use crate::{
    errors::{Error, KeyConstraint, LookupError, ObjectKind},
    impls::{SqlparserDialect, dql::query_output_names},
    structs::{
        IdentifierCase, MaterializedView, RelationIdentity, View, ViewDeclaration,
        metadata::ViewMetadata, view::options::refuse_plain_view_options,
    },
    traits::ViewLike,
    utils::{
        identifier_resolution::identifiers_match,
        object_name::{
            Namespaces, RelationKey, qualifier_of, stored_view_key, target_key,
            target_name_from_object_name,
        },
        output_from_wildcard,
        walk::{walk, walk_mut},
        with_scopes::WithScopes,
    },
};

/// The kind a `CREATE VIEW` node declares.
fn declared_kind(node: &CreateView) -> ObjectKind {
    if node.materialized { ObjectKind::MaterializedView } else { ObjectKind::View }
}

/// The schema qualifier a view name carries, if it carries one.
fn view_schema_qualifier(name: &ObjectName) -> SchemaQualifier<'_> {
    qualifier_of(name).named()
}

/// Records a `CREATE VIEW` or `CREATE MATERIALIZED VIEW` documented by
/// `documentation`, a new one owned by the role `creator` names and under its
/// defaults. A replacement keeps the documentation it carried when
/// `documentation` is `None`.
///
/// # Errors
///
/// Refuses the spellings the parser accepts and PostgreSQL does not, a
/// relation the definition reads that the database does not hold, a column
/// reference of the definition that reaches nothing, a name another relation
/// in the schema already holds, a schema the input never creates, a temporary
/// view outside the temporary schema, a materialized view reading a temporary
/// relation, and a replacement that renames or drops an output column.
pub(super) fn create_view(
    mut builder: ParserDBBuilder,
    mut node: CreateView,
    documentation: Option<String>,
    creator: Creator<'_>,
    arrays: &mut Arc<TypeArrays>,
    catalog: &mut Arc<PostgresCatalog>,
) -> Result<ParserDBBuilder, Error> {
    let kind = declared_kind(&node);
    require_named_in_catalog(&mut node.name, kind, builder.catalog_name())?;
    if node.materialized
        && let sqlparser::ast::CreateTableOptions::With(options) = &node.options
    {
        refuse_plain_view_options(&node.name, options, builder.dialect().variant())?;
        if builder.dialect().variant() == super::SqlparserDialect::PostgreSql {
            super::storage_parameters::heap(&node.name, options)?;
        }
    }

    if node.materialized && node.or_replace {
        return Err(Error::MaterializedViewCannotBeReplaced {
            view_name: builder.dialect().stored_object_name_last(&node.name),
            written_token: "MATERIALIZED".to_string(),
        });
    }
    if node.materialized && node.temporary {
        return Err(Error::TemporaryMaterializedView {
            view_name: builder.dialect().stored_object_name_last(&node.name),
            written_token: "MATERIALIZED".to_string(),
        });
    }
    if !node.materialized && node.if_not_exists {
        return Err(Error::ViewIfNotExistsUnsupported {
            view_name: builder.dialect().stored_object_name_last(&node.name),
            written_token: "NOT".to_string(),
        });
    }

    // A view reading a temporary relation is temporary whatever it wrote.
    let temporary_read = bind_definition(&builder, &mut node.query)?;
    let promoted = temporary_read.is_some();
    column_references::refuse_in_query(&builder, &node.query)?;
    // Read before the wildcards are spelled out of the definition.
    let selects_wildcard = output_from_wildcard(&node.query);
    view_rewrites::spell_out(&builder, &mut node.query);
    if node.materialized
        && let Some(relation_name) = temporary_read
    {
        return Err(Error::MaterializedViewReadsTemporaryRelation {
            view_name: builder.dialect().stored_object_name_last(&node.name),
            relation_name,
        });
    }
    let temporary = node.temporary || promoted;
    node.temporary = place_relation(&builder, &mut node.name, temporary, kind, creator.role())?;

    let schema = view_schema_qualifier(&node.name);
    let Some(name_ident) = object_name_last_identifier(&node.name) else {
        return Err(Error::UnnamedObject { object_kind: kind });
    };

    // Removed before the name-pool check, which would see the replaced view as
    // a collision.
    if node.or_replace
        && let Some(position) = stored_view_position(&builder, &node.name)
    {
        // The replacement may read the view it replaces.
        let existing = builder.views()[position].0.as_ref();
        check_replacement(&builder, existing, (&node, name_ident), (&*catalog, &*arrays))?;
        let replaced = builder.views_mut().remove(position);
        return replace_view(builder, node, replaced, documentation, selects_wildcard);
    }

    // PostgreSQL reports a repeated column of a plain view before a taken
    // name, and a taken name of a materialized view before a repeated column.
    if !node.materialized {
        let (names, _) = exposed_by(&builder, &node)?;
        refuse_repeated_columns(&names, name_ident, &builder)?;
    }

    // A view takes a shell of its name over, filling the type name.
    user_defined_types::take_over_shell(&mut builder, name_ident, schema);

    let holder = relation_name_holder(&builder, name_ident, schema, None)
        .or_else(|| domains::domain_or_user_type_holder(&builder, name_ident, schema));

    if let Some(conflicting_kind) = holder {
        // `CREATE MATERIALIZED VIEW ... IF NOT EXISTS` skips silently when a
        // materialized view already holds the name, which is the only form
        // PostgreSQL offers this on.
        if node.if_not_exists && conflicting_kind == ObjectKind::MaterializedView {
            return Ok(builder);
        }
        return Err(Error::RelationNameAlreadyTaken {
            object_kind: kind,
            conflicting_kind,
            object_name: builder.dialect().stored_name(name_ident),
            type_collision: relation_name_holder(&builder, name_ident, schema, None).is_none(),
        });
    }
    if node.materialized {
        let (names, _) = exposed_by(&builder, &node)?;
        refuse_repeated_columns(&names, name_ident, &builder)?;
    }

    if let Some((previous, current)) = Arc::make_mut(arrays).displace(&builder, &node.name) {
        Arc::make_mut(catalog).rename_type_identity(&previous, current);
    }
    let mut metadata =
        creator.view_metadata(qualifier_of(&node.name).named(), builder.identifier_case());
    metadata.set_calls(builder.calls_in(&node.query));
    metadata.set_documentation(documentation);
    let name = node.name.clone();
    let builder = if node.materialized {
        let mut view = MaterializedView::from_node(node, builder.dialect().variant())?;
        view.declaration_mut().set_selects_wildcard(selects_wildcard);
        builder.add_materialized_view(Arc::new(view), metadata)
    } else {
        let mut view = View::from_node(node, builder.dialect().variant())?;
        view.declaration_mut().set_selects_wildcard(selects_wildcard);
        builder.add_view(Arc::new(view), metadata)
    };
    Arc::make_mut(arrays).create(&builder, &name);
    Ok(creator.grant(builder, DefaultPrivilegeKind::Tables, &GrantObjects::Tables(vec![name])))
}

/// Puts the plain view `node` declares in place of the `replaced` one,
/// keeping its identity, its stored name and its metadata, the
/// documentation included unless `documentation` documents it again.
fn replace_view(
    builder: ParserDBBuilder,
    mut node: CreateView,
    (existing, metadata, identity): Identified<View, RelationIdentity>,
    documentation: Option<String>,
    selects_wildcard: bool,
) -> Result<ParserDBBuilder, Error> {
    let mut metadata = Arc::unwrap_or_clone(metadata);
    metadata.set_calls(builder.calls_in(&node.query));
    if documentation.is_some() {
        metadata.set_documentation(documentation);
    }
    // The replacement keeps the stored name of the view it replaces,
    // whichever spelling of its schema the statement wrote.
    bind_reference(&mut node.name, stored_view_qualifier(existing.as_ref()));
    let mut view = View::from_node(node, builder.dialect().variant())?;
    view.declaration_mut().set_selects_wildcard(selects_wildcard);
    Ok(builder.add_view_with_identity(Arc::new(view), metadata, identity))
}

/// Checks that `node`, naming its view `name`, may replace `existing`, a view
/// `builder` still holds.
///
/// # Errors
///
/// Returns the refusals of [`check_replacement_columns`],
/// [`row_types::refuse_view_containing_itself`] and
/// [`refuse_repeated_columns`].
fn check_replacement(
    builder: &ParserDBBuilder,
    existing: &View,
    (node, name): (&CreateView, &Ident),
    context: (&Arc<PostgresCatalog>, &Arc<TypeArrays>),
) -> Result<(), Error> {
    let exposed = exposed_by(builder, node)?;
    let kept = check_replacement_columns(builder, existing, &exposed)?;
    let (names, _) = exposed;
    // PostgreSQL appends the columns one by one, so a repeated name is refused
    // before the type of any column after it.
    let case = builder.identifier_case();
    let mut compared = BTreeSet::new();
    let distinct = names
        .iter()
        .take_while(|(name, quoted)| compared.insert(case.compared_form(name, *quoted)))
        .count();
    if distinct > kept {
        let appended = kept..distinct;
        row_types::refuse_view_containing_itself(
            builder,
            existing,
            &node.query,
            appended,
            context,
        )?;
    }
    refuse_repeated_columns(&names, name, builder)
}

/// Checks the two rules a replacement has to keep: it may not drop an output
/// column and it may not rename one. Answers how many columns `existing`
/// outputs.
///
/// Both shapes are read as far as [`output_names`] can name them, from a column
/// list or from the definition. A position either shape leaves unnamed is not
/// compared, and a drop is concluded only when every column of the replacing
/// shape is named, which never refuses input the server accepts. A view
/// carries no declared types, so the server's third rule, that a column's type
/// may not change, needs a type for an arbitrary expression, which this crate
/// does not derive.
///
/// # Errors
///
/// Returns [`Error::ViewColumnsDroppedByReplace`],
/// [`Error::ViewColumnRenamedByReplace`], and the [`LookupError`] reading the
/// recorded definition raises.
fn check_replacement_columns(
    builder: &ParserDBBuilder,
    existing: &View,
    (after, after_enumerable): &(Vec<(String, bool)>, bool),
) -> Result<usize, Error> {
    let (before, _) = output_names(builder, existing.declaration())?;
    if *after_enumerable && after.len() < before.len() {
        return Err(Error::ViewColumnsDroppedByReplace {
            view_name: builder
                .dialect()
                .stored_spelling(existing.view_name(), existing.view_name_is_quoted()),
        });
    }
    for ((existing_name, existing_quoted), (new_name, new_quoted)) in before.iter().zip(after) {
        if !identifiers_match(existing_name, *existing_quoted, new_name, *new_quoted) {
            return Err(Error::ViewColumnRenamedByReplace {
                view_name: builder
                    .dialect()
                    .stored_spelling(existing.view_name(), existing.view_name_is_quoted()),
                existing_column: builder.dialect().stored_spelling(existing_name, *existing_quoted),
                new_column: builder.dialect().stored_spelling(new_name, *new_quoted),
            });
        }
    }
    Ok(before.len())
}

/// Refuses a view exposing one column name twice among `names`, whether the
/// column list, the definition's aliases and stored columns, or the names
/// PostgreSQL derives for unaliased outputs give the two.
///
/// # Errors
///
/// Returns [`Error::ColumnAlreadyExists`] naming the later of the two.
fn refuse_repeated_columns(
    names: &[(String, bool)],
    view_name: &Ident,
    builder: &ParserDBBuilder,
) -> Result<(), Error> {
    let names = names.iter().map(|(name, quoted)| (name.as_str(), *quoted));
    match first_repeated_column(names, builder.identifier_case()) {
        Some((column_name, quoted)) => {
            Err(Error::ColumnAlreadyExists {
                table_name: builder.dialect().stored_name(view_name),
                column_name: builder.dialect().stored_spelling(column_name, quoted),
                declaration: true,
            })
        }
        None => Ok(()),
    }
}

/// The names a `CREATE VIEW` node exposes, as [`output_names`] answers them for
/// a recorded view.
///
/// # Errors
///
/// Returns the [`LookupError`] reading the definition raises.
fn exposed_by(
    builder: &ParserDBBuilder,
    node: &CreateView,
) -> Result<(Vec<(String, bool)>, bool), Error> {
    let declared = node
        .columns
        .iter()
        .map(|column| (column.name.value.as_str(), column.name.quote_style.is_some()));
    exposed_names(builder, &node.query, declared)
}

/// The position of the plain view a written `name` resolves to.
///
/// Resolved through the search path, so a bare name reaches the view a bare
/// reference would read, exactly as the table lookup beside it does. Comparing
/// the written qualifier against the stored one instead would miss every view
/// the path placed in a schema other than the default.
pub(super) fn plain_view_position(builder: &ParserDBBuilder, name: &ObjectName) -> Option<usize> {
    let key = stored_view_key(
        builder.namespaces(),
        builder.resolve_view_object_name(name).ok()??,
        IdentifierCase::AsWritten,
    );
    builder.views().iter().position(|(view, _, _)| {
        stored_view_key(builder.namespaces(), view.as_ref(), IdentifierCase::AsWritten) == key
    })
}

/// The position of the plain view stored under exactly `name`, a bare name
/// meaning the default schema.
fn stored_view_position(builder: &ParserDBBuilder, name: &ObjectName) -> Option<usize> {
    let case = builder.identifier_case();
    let key = target_key(builder.namespaces(), &target_name_from_object_name(name)?, case);
    builder
        .views()
        .iter()
        .position(|(view, _, _)| stored_view_key(builder.namespaces(), view.as_ref(), case) == key)
}

/// Drops the views a `DROP VIEW` or `DROP MATERIALIZED VIEW` names.
///
/// PostgreSQL checks the kind rather than treating the two spellings as
/// interchangeable: `DROP VIEW` refuses a materialized view and a table, and
/// `DROP MATERIALIZED VIEW` refuses a plain view, each pointing at the right
/// spelling. A name nothing holds is refused unless the statement wrote `IF
/// EXISTS`.
///
/// Returns the builder alongside the identities and functions the drop
/// takes, each dropped row type with its stored array, every reader a
/// `CASCADE` takes along with them.
///
/// # Errors
///
/// Returns [`Error::RelationKindMismatch`] for a name held by another relation
/// kind, [`Error::RelationNotFound`] for a name nothing holds, and
/// [`Error::RelationHasDependents`] when a view reads the one being dropped or
/// an operator or cast names its row type or stored array and the statement
/// wrote no `CASCADE`.
pub(super) fn drop_views(
    mut builder: ParserDBBuilder,
    names: &[ObjectName],
    materialized: bool,
    if_exists: bool,
    cascade: bool,
    arrays: &mut Arc<TypeArrays>,
    dependent_holding: &impl Fn(&ObjectName) -> Option<CatalogDependent>,
) -> Result<(ParserDBBuilder, TypeDrop), Error> {
    let expected_kind = if materialized { ObjectKind::MaterializedView } else { ObjectKind::View };
    let mut drop = TypeDrop::default();
    for name in names {
        if object_name_last_identifier(name).is_none() {
            return Err(Error::UnnamedObject { object_kind: expected_kind });
        }

        let position = if materialized {
            materialized_view_position(&builder, name)
        } else {
            plain_view_position(&builder, name)
        };
        if let Some(position) = position {
            let key = if materialized {
                stored_view_key(
                    builder.namespaces(),
                    builder.materialized_views()[position].0.as_ref(),
                    builder.identifier_case(),
                )
            } else {
                stored_view_key(
                    builder.namespaces(),
                    builder.views()[position].0.as_ref(),
                    builder.identifier_case(),
                )
            };
            if cascade {
                let taken = remove_dependent_views(&mut builder, &key, arrays);
                drop.types.extend(taken.types);
                drop.functions.extend(taken.functions);
            } else {
                let owner = if materialized {
                    rowtype_name(builder.materialized_views()[position].0.as_ref())
                } else {
                    rowtype_name(builder.views()[position].0.as_ref())
                };
                if let Some(dependent) =
                    rowtype_identities(arrays, &owner).iter().find_map(dependent_holding)
                {
                    return Err(Error::RelationHasDependents {
                        object_kind: expected_kind,
                        object_name: key.name.clone(),
                        schema_name: relation_schema_for_error(&builder, &key),
                        dependent_kind: dependent.kind,
                        dependent_name: dependent.name,
                    });
                }
                refuse_dependent_views(&builder, &key, expected_kind, &key)?;
            }
            // Re-read the position: a cascade may have removed views ahead of
            // this one in the same collection.
            let position = if materialized {
                materialized_view_position(&builder, name)
            } else {
                plain_view_position(&builder, name)
            };
            if let Some(position) = position {
                if materialized {
                    let (view, _, _) = builder.materialized_views_mut().remove(position);
                    let dropped = GrantedView::of(view.as_ref());
                    drop.types.extend(rowtype_identities(arrays, &dropped.type_name()));
                    dropped.forget_grants(&mut builder);
                    Arc::make_mut(arrays).remove(&dropped.type_name());
                } else {
                    let (view, _, _) = builder.views_mut().remove(position);
                    ViewHost::of_view(view.as_ref()).drop_dependents(&mut builder);
                    let dropped = GrantedView::of(view.as_ref());
                    drop.types.extend(rowtype_identities(arrays, &dropped.type_name()));
                    dropped.forget_grants(&mut builder);
                    Arc::make_mut(arrays).remove(&dropped.type_name());
                }
            }
            // A sequence the view owned goes with it.
            super::sequences::drop_orphaned_sequences(&mut builder);
            materialized_view_indexes::drop_orphaned(&mut builder);
            continue;
        }

        // Nothing of the asked-for kind holds the name. Another relation kind
        // holding it is the wrong-spelling case PostgreSQL names, and a name
        // nothing holds is absent.
        match builder.relation_reached(name).map(|(kind, _)| kind) {
            Some(actual_kind) => {
                return Err(Error::RelationKindMismatch {
                    object_name: builder.dialect().stored_object_name_last(name),
                    expected_kind,
                    actual_kind,
                    context: crate::errors::RelationKindContext::Statement,
                });
            }
            None if !if_exists => {
                if let Some(schema_name) =
                    super::missing_schema::missing_schema_name(&builder, name)
                {
                    return Err(Error::SchemaNotFound { schema_name });
                }
                return Err(Error::RelationNotFound {
                    object_kind: expected_kind,
                    object_name: builder.dialect().stored_object_name_last(name),
                    drop_statement: true,
                });
            }
            None => {}
        }
    }
    Ok((builder, drop))
}

/// The position of the materialized view a written `name` resolves to,
/// through the search path.
pub(super) fn materialized_view_position(
    builder: &ParserDBBuilder,
    name: &ObjectName,
) -> Option<usize> {
    let key = stored_view_key(
        builder.namespaces(),
        builder.resolve_materialized_view_object_name(name).ok()??,
        IdentifierCase::AsWritten,
    );
    builder.materialized_views().iter().position(|(view, _, _)| {
        stored_view_key(builder.namespaces(), view.as_ref(), IdentifierCase::AsWritten) == key
    })
}

/// Refuses a `DROP TABLE` or `DROP FOREIGN TABLE` naming another relation kind
/// than `expected_kind`, as PostgreSQL does.
///
/// # Errors
///
/// Returns [`Error::RelationKindMismatch`] when a table, foreign table, view
/// or sequence of another kind holds the name.
pub(super) fn refuse_dropping_other_kind(
    builder: &ParserDBBuilder,
    name: &ObjectName,
    expected_kind: ObjectKind,
) -> Result<(), Error> {
    match builder.relation_reached(name) {
        Some((
            actual_kind @ (ObjectKind::Table
            | ObjectKind::ForeignTable
            | ObjectKind::View
            | ObjectKind::MaterializedView
            | ObjectKind::Sequence),
            _,
        )) if actual_kind != expected_kind => {
            Err(Error::RelationKindMismatch {
                object_name: builder.dialect().stored_object_name_last(name),
                expected_kind,
                actual_kind,
                context: crate::errors::RelationKindContext::Statement,
            })
        }
        _ => Ok(()),
    }
}

/// Applies an `ALTER TABLE` whose target is a view.
///
/// PostgreSQL accepts `ALTER TABLE` against a view for the actions a view
/// supports and refuses the rest naming the action. Of those the parser can
/// read, this handles renaming the view or one of its columns, changing the
/// owner, setting and resetting options, setting or dropping a plain view's
/// column default, and setting a materialized view column's storage mode.
///
/// Only called when [`holds_view`] answered, so the name is known to be a
/// view's.
///
/// # Errors
///
/// Returns [`Error::AlterActionUnsupportedOnRelation`] for an action a view
/// does not support, [`Error::RelationNameAlreadyTaken`] when a rename asks
/// for a name another relation in the schema holds, the errors of
/// [`rename_view_column`], those of [`set_view_options`], and those of
/// [`require_view_column`].
pub(super) fn alter_view(
    builder: ParserDBBuilder,
    name: &ObjectName,
    kind: ObjectKind,
    operation: &AlterTableOperation,
    arrays: &mut Arc<TypeArrays>,
    catalog: &mut Arc<PostgresCatalog>,
) -> Result<ParserDBBuilder, Error> {
    match operation {
        AlterTableOperation::SetSchema { schema_name } => {
            super::set_schema::move_relation(builder, name, schema_name, false, arrays, catalog)
        }
        AlterTableOperation::RenameTable { table_name } => {
            let (RenameTableNameKind::As(new_name) | RenameTableNameKind::To(new_name)) =
                table_name;
            rename_view(builder, name, kind, new_name, arrays, catalog)
        }
        AlterTableOperation::RenameColumn { old_column_name, new_column_name } => {
            rename_view_column(builder, name, kind, old_column_name, new_column_name)
        }
        AlterTableOperation::OwnerTo { new_owner } => {
            Ok(set_view_owner(builder, name, kind, new_owner))
        }
        AlterTableOperation::SetOptionsParens { options } => {
            set_view_options(builder, name, kind, options)
        }
        AlterTableOperation::ResetOptions { options } => {
            // A namespaced name such as `toast.security_invoker` resets a
            // TOAST table's option, which no view has.
            let own = options.iter().filter_map(|option| {
                match option.0.as_slice() {
                    [ObjectNamePart::Identifier(own)] => Some(own),
                    _ => None,
                }
            });
            Ok(reset_view_options(builder, name, kind, own))
        }
        AlterTableOperation::AlterColumn {
            column_name,
            op: AlterColumnOperation::SetDefault { .. } | AlterColumnOperation::DropDefault,
        } if kind == ObjectKind::View => require_view_column(builder, name, column_name),
        // A materialized view stores its rows, so its columns take a storage
        // mode, which the model does not record.
        AlterTableOperation::AlterColumn {
            column_name,
            op: AlterColumnOperation::SetStorage { .. },
        } if kind == ObjectKind::MaterializedView => {
            require_view_column(builder, name, column_name)
        }
        other => {
            Err(Error::AlterActionUnsupportedOnRelation {
                object_kind: kind,
                relation_name: builder.dialect().stored_object_name_last(name),
                operation: other.to_string(),
                action: alter_action(other, kind),
            })
        }
    }
}

/// Applies an `ALTER VIEW` or an `ALTER MATERIALIZED VIEW`, which PostgreSQL
/// accepts only against a view of the kind the statement spells, except that
/// either renames a column of any relation.
///
/// # Errors
///
/// Returns [`Error::RelationKindMismatch`] when another kind of relation holds
/// the name, [`Error::RelationNotFound`] when nothing does and the statement
/// wrote no `IF EXISTS`, [`Error::UnsupportedAlterTableOperation`] for view
/// replacement, [`Error::AlterActionUnsupportedOnRelation`] for
/// a materialized view's column default, the errors of [`alter_view`] for the
/// operations it shares with `ALTER TABLE`, and those of
/// [`rename_column_of_other_kind`].
pub(super) fn apply_alter_view(
    builder: ParserDBBuilder,
    statement: &AlterView,
    arrays: &mut Arc<TypeArrays>,
    catalog: &mut Arc<PostgresCatalog>,
) -> Result<ParserDBBuilder, Error> {
    let AlterView { materialized, name, if_exists, operation } = statement;
    if matches!(operation, AlterViewOperation::SetSchema { .. }) {
        super::set_schema::require_dialect(&builder)?;
    }
    let (kind, held) = if *materialized {
        (ObjectKind::MaterializedView, materialized_view_position(&builder, name))
    } else {
        (ObjectKind::View, plain_view_position(&builder, name))
    };
    if held.is_none() {
        return match builder.relation_reached(name).map(|(kind, _)| kind) {
            Some(actual_kind) => {
                match operation {
                    AlterViewOperation::RenameColumn { old_column_name, new_column_name } => {
                        rename_column_of_other_kind(
                            builder,
                            name,
                            actual_kind,
                            operation,
                            (old_column_name, new_column_name),
                        )
                    }
                    _ => {
                        Err(Error::RelationKindMismatch {
                            object_name: builder.dialect().stored_object_name_last(name),
                            expected_kind: kind,
                            actual_kind,
                            context: crate::errors::RelationKindContext::Statement,
                        })
                    }
                }
            }
            None if *if_exists => Ok(builder),
            None => {
                if let Some(schema_name) =
                    super::missing_schema::missing_schema_name(&builder, name)
                {
                    return Err(Error::SchemaNotFound { schema_name });
                }
                Err(Error::RelationNotFound {
                    object_kind: kind,
                    object_name: builder.dialect().stored_object_name(name),
                    drop_statement: false,
                })
            }
        };
    }
    match operation {
        AlterViewOperation::OwnerTo(owner) => Ok(set_view_owner(builder, name, kind, owner)),
        AlterViewOperation::SetOptions { options } => {
            set_view_options(builder, name, kind, options)
        }
        AlterViewOperation::ResetOptions { options } => {
            Ok(reset_view_options(builder, name, kind, options))
        }
        AlterViewOperation::RenameTo { new_name } => {
            rename_view(builder, name, kind, new_name, arrays, catalog)
        }
        AlterViewOperation::RenameColumn { old_column_name, new_column_name } => {
            rename_view_column(builder, name, kind, old_column_name, new_column_name)
        }
        AlterViewOperation::AlterColumn { op, .. } if *materialized => {
            Err(Error::AlterActionUnsupportedOnRelation {
                object_kind: kind,
                relation_name: builder.dialect().stored_object_name_last(name),
                operation: operation.to_string(),
                action: Some(crate::errors::RelationAlterAction::Command(column_action(op))),
            })
        }
        AlterViewOperation::AlterColumn { column_name, .. } => {
            require_view_column(builder, name, column_name)
        }
        AlterViewOperation::SetSchema { schema_name } => {
            super::set_schema::move_relation(
                builder,
                name,
                schema_name,
                *if_exists,
                arrays,
                catalog,
            )
        }
        AlterViewOperation::As { .. } => {
            Err(Error::UnsupportedAlterTableOperation {
                table_name: builder.dialect().stored_object_name(name),
                operation: operation.to_string(),
            })
        }
    }
}

/// Renames a column of a relation an `ALTER VIEW` or `ALTER MATERIALIZED VIEW`
/// names although another kind holds it, which PostgreSQL does for every kind
/// with columns and refuses for a sequence.
///
/// # Errors
///
/// Returns the errors of renaming a column of a view or of a table,
/// [`Error::AlterActionUnsupportedOnRelation`] for a sequence, and
/// [`Error::UnsupportedAlterTableOperation`] for an index, whose column names
/// the model does not carry.
fn rename_column_of_other_kind(
    builder: ParserDBBuilder,
    name: &ObjectName,
    actual_kind: ObjectKind,
    operation: &AlterViewOperation,
    (old_column_name, new_column_name): (&Ident, &Ident),
) -> Result<ParserDBBuilder, Error> {
    match actual_kind {
        ObjectKind::View | ObjectKind::MaterializedView => {
            rename_view_column(builder, name, actual_kind, old_column_name, new_column_name)
        }
        ObjectKind::Table | ObjectKind::ForeignTable => {
            ParserDB::alter_table_rename_column(
                builder,
                name,
                AlterTableScope { if_exists: false, only: false },
                old_column_name,
                new_column_name,
            )
        }
        ObjectKind::Sequence => {
            Err(Error::AlterActionUnsupportedOnRelation {
                object_kind: actual_kind,
                relation_name: builder.dialect().stored_object_name_last(name),
                operation: operation.to_string(),
                action: Some(crate::errors::RelationAlterAction::RenameColumns),
            })
        }
        _ => {
            Err(Error::UnsupportedAlterTableOperation {
                table_name: builder.dialect().stored_object_name(name),
                operation: operation.to_string(),
            })
        }
    }
}

/// The PostgreSQL action tag for a column alteration.
fn column_action(operation: &AlterColumnOperation) -> &'static str {
    match operation {
        AlterColumnOperation::SetNotNull => "ALTER COLUMN ... SET NOT NULL",
        AlterColumnOperation::DropNotNull => "ALTER COLUMN ... DROP NOT NULL",
        AlterColumnOperation::SetDefault { .. } => "ALTER COLUMN ... SET DEFAULT",
        AlterColumnOperation::DropDefault => "ALTER COLUMN ... DROP DEFAULT",
        AlterColumnOperation::SetDataType { .. } => "ALTER COLUMN ... SET DATA TYPE",
        AlterColumnOperation::AddGenerated { .. } => "ALTER COLUMN ... ADD IDENTITY",
        AlterColumnOperation::GenericOptions { .. } => "ALTER COLUMN ... OPTIONS",
        AlterColumnOperation::DropExpression { .. } => "ALTER COLUMN ... DROP EXPRESSION",
        AlterColumnOperation::SetStorage { .. } => "ALTER COLUMN ... SET STORAGE",
    }
}

/// The PostgreSQL refusal represented by an unsupported alteration.
pub(super) fn alter_action(
    operation: &AlterTableOperation,
    kind: ObjectKind,
) -> Option<crate::errors::RelationAlterAction> {
    use sqlparser::ast::TableConstraint;

    use crate::errors::RelationAlterAction;
    if kind == ObjectKind::VirtualTable {
        return None;
    }
    Some(match operation {
        AlterTableOperation::RenameColumn { .. } => RelationAlterAction::RenameColumns,
        AlterTableOperation::AddConstraint { constraint, .. }
            if kind == ObjectKind::ForeignTable =>
        {
            match constraint {
                TableConstraint::Unique(_) => {
                    RelationAlterAction::ForeignConstraint(KeyConstraint::Unique)
                }
                TableConstraint::PrimaryKey(_) => {
                    RelationAlterAction::ForeignConstraint(KeyConstraint::PrimaryKey)
                }
                TableConstraint::ForeignKey(_) => {
                    RelationAlterAction::ForeignConstraint(KeyConstraint::ForeignKey)
                }
                _ => RelationAlterAction::Command("ADD CONSTRAINT"),
            }
        }
        other => {
            RelationAlterAction::Command(match other {
                AlterTableOperation::AddConstraint { .. } => "ADD CONSTRAINT",
                AlterTableOperation::AddColumn { .. } => "ADD COLUMN",
                AlterTableOperation::DropColumn { .. } => "DROP COLUMN",
                AlterTableOperation::DropConstraint { .. } => "DROP CONSTRAINT",
                AlterTableOperation::AlterColumn { op, .. } => column_action(op),
                AlterTableOperation::EnableRowLevelSecurity => "ENABLE ROW SECURITY",
                AlterTableOperation::DisableRowLevelSecurity => "DISABLE ROW SECURITY",
                AlterTableOperation::ForceRowLevelSecurity => "FORCE ROW SECURITY",
                AlterTableOperation::NoForceRowLevelSecurity => "NO FORCE ROW SECURITY",
                AlterTableOperation::EnableTrigger { .. } => "ENABLE TRIGGER",
                AlterTableOperation::DisableTrigger { .. } => "DISABLE TRIGGER",
                AlterTableOperation::EnableAlwaysTrigger { .. } => "ENABLE ALWAYS TRIGGER",
                AlterTableOperation::EnableReplicaTrigger { .. } => "ENABLE REPLICA TRIGGER",
                AlterTableOperation::EnableRule { .. } => "ENABLE RULE",
                AlterTableOperation::DisableRule { .. } => "DISABLE RULE",
                AlterTableOperation::EnableAlwaysRule { .. } => "ENABLE ALWAYS RULE",
                AlterTableOperation::EnableReplicaRule { .. } => "ENABLE REPLICA RULE",
                AlterTableOperation::AttachPartitionOf { .. } => "ATTACH PARTITION",
                AlterTableOperation::DetachPartitionOf { .. } => "DETACH PARTITION",
                AlterTableOperation::ReplicaIdentity { .. } => "REPLICA IDENTITY",
                AlterTableOperation::Inherit { .. } => "INHERIT",
                AlterTableOperation::NoInherit { .. } => "NO INHERIT",
                AlterTableOperation::SetLogged => "SET LOGGED",
                AlterTableOperation::SetUnlogged => "SET UNLOGGED",
                AlterTableOperation::ValidateConstraint { .. } => "VALIDATE CONSTRAINT",
                AlterTableOperation::GenericOptions { .. } => "OPTIONS",
                AlterTableOperation::SetOptionsParens { .. } => "SET",
                AlterTableOperation::ResetOptions { .. } => "RESET",
                AlterTableOperation::OwnerTo { .. } => "OWNER",
                _ => return None,
            })
        }
    })
}

/// Checks that the view `name` exposes `column_name`, for a plain view's
/// column default an `ALTER ... ALTER COLUMN` sets or drops, or a materialized
/// view column's storage mode it sets.
///
/// Neither is recorded. When the model cannot name every column the view
/// exposes, a name it does not find is accepted, which never refuses input
/// the server accepts.
///
/// # Errors
///
/// Returns [`LookupError::ColumnNotFound`] when the view's columns can all be
/// named and none is `column_name`.
fn require_view_column(
    builder: ParserDBBuilder,
    name: &ObjectName,
    column_name: &Ident,
) -> Result<ParserDBBuilder, Error> {
    require_exposed_column(&builder, name, column_name)?;
    Ok(builder)
}

/// Checks that the plain or materialized view `name` reaches exposes
/// `column_name`, accepting any name when the model cannot name every column
/// the view exposes or `name` reaches no view.
///
/// # Errors
///
/// Returns [`LookupError::ColumnNotFound`] when the view's columns can all be
/// named and none is `column_name`.
pub(super) fn require_exposed_column(
    builder: &ParserDBBuilder,
    name: &ObjectName,
    column_name: &Ident,
) -> Result<(), Error> {
    let plain = || plain_view_position(builder, name).map(|at| builder.views()[at].0.declaration());
    let materialized = || {
        materialized_view_position(builder, name)
            .map(|at| builder.materialized_views()[at].0.declaration())
    };
    plain().or_else(materialized).map_or(Ok(()), |declaration| {
        require_exposed(
            builder,
            declaration,
            column_name,
            crate::errors::ColumnLookupSite::Relation,
            Some(name),
        )
    })
}

/// Checks that the plain view `name` reaches exposes each of `columns`, the
/// ones a trigger on it names, accepting any when the model cannot name every
/// column the view exposes.
///
/// # Errors
///
/// Returns [`LookupError::ColumnNotFound`] for the first one the view does
/// not expose.
pub(super) fn require_trigger_columns<'column>(
    builder: &ParserDBBuilder,
    name: &ObjectName,
    mut columns: impl Iterator<Item = &'column Ident>,
) -> Result<(), Error> {
    plain_view_position(builder, name).map_or(Ok(()), |at| {
        let declaration = builder.views()[at].0.declaration();
        columns.try_for_each(|column| {
            require_exposed(
                builder,
                declaration,
                column,
                crate::errors::ColumnLookupSite::Relation,
                None,
            )
        })
    })
}

/// Refuses `column_name` when the view `declaration` describes exposes no
/// column of that name and every column it exposes can be named.
fn require_exposed(
    builder: &ParserDBBuilder,
    declaration: &ViewDeclaration,
    column_name: &Ident,
    site: crate::errors::ColumnLookupSite,
    relation_name: Option<&ObjectName>,
) -> Result<(), Error> {
    let (names, enumerable) = output_names(builder, declaration)?;
    let exposed = names.iter().any(|(exposed, quoted)| {
        identifiers_match(exposed, *quoted, &column_name.value, column_name.quote_style.is_some())
    });
    if enumerable && !exposed {
        return Err(LookupError::ColumnNotFound {
            table_name: relation_name.map_or_else(
                || {
                    builder
                        .dialect()
                        .stored_spelling(declaration.name(), declaration.name_is_quoted())
                },
                |name| builder.dialect().stored_object_name(name),
            ),
            column_name: builder.dialect().stored_name(column_name),
            site,
        }
        .into());
    }
    Ok(())
}

/// Checks that every column an index on the materialized view at `position`
/// names, a plain key or an `INCLUDE` entry, is one the view exposes. A key
/// that is an expression names no single column and is left alone.
///
/// # Errors
///
/// Returns [`LookupError::ColumnNotFound`] for the first name the view does
/// not expose, when every column it exposes can be named.
pub(super) fn require_indexed_columns(
    builder: &ParserDBBuilder,
    position: usize,
    keys: &[IndexColumn],
    include: &[Ident],
) -> Result<(), Error> {
    let declaration = builder.materialized_views()[position].0.declaration();
    keys.iter()
        .filter_map(|key| {
            match &key.column.expr {
                Expr::Identifier(name) => Some(name),
                _ => None,
            }
        })
        .chain(include)
        .try_for_each(|name| {
            require_exposed(
                builder,
                declaration,
                name,
                crate::errors::ColumnLookupSite::Column,
                None,
            )
        })
}

/// Sets the options an `ALTER TABLE ... SET (...)` names on a view, leaving
/// the others as they are.
///
/// A materialized view takes storage parameters here, which are not recorded.
///
/// # Errors
///
/// Returns [`Error::UnrecognizedViewOption`] for a name the view's kind does
/// not take, [`Error::InvalidViewOptionValue`] for a value PostgreSQL does not
/// read as the option's type, and [`Error::RepeatedViewOption`] for an option
/// the list names twice.
fn set_view_options(
    mut builder: ParserDBBuilder,
    name: &ObjectName,
    kind: ObjectKind,
    options: &[SqlOption],
) -> Result<ParserDBBuilder, Error> {
    if kind == ObjectKind::MaterializedView {
        refuse_plain_view_options(name, options, builder.dialect().variant())?;
        if builder.dialect().variant() == super::SqlparserDialect::PostgreSql {
            super::storage_parameters::heap(name, options)?;
        }
    }
    if kind == ObjectKind::View
        && let Some(position) = plain_view_position(&builder, name)
    {
        let dialect = builder.dialect().variant();
        builder.views_mut().edit_at(position, |(view, _, _)| {
            Arc::make_mut(view).set_options(name, options, dialect)
        })?;
    }
    Ok(builder)
}

/// Turns off the options a `RESET (...)` names on a view, leaving the others
/// as they are.
///
/// PostgreSQL refuses no name here on either kind of view, and the storage
/// parameters a materialized view resets are not recorded.
fn reset_view_options<'name>(
    mut builder: ParserDBBuilder,
    name: &ObjectName,
    kind: ObjectKind,
    names: impl IntoIterator<Item = &'name Ident>,
) -> ParserDBBuilder {
    if kind == ObjectKind::View
        && let Some(position) = plain_view_position(&builder, name)
    {
        builder
            .views_mut()
            .edit_at(position, |(view, _, _)| Arc::make_mut(view).reset_options(names));
    }
    builder
}

/// The view kind a written relation name resolves to, if a view holds it.
///
/// Resolved through the search path, so a bare name naming a view the path
/// placed in another schema still answers.
pub(super) fn holds_view(builder: &ParserDBBuilder, name: &ObjectName) -> Option<ObjectKind> {
    if builder.resolve_view_object_name(name).ok().flatten().is_some() {
        return Some(ObjectKind::View);
    }
    builder
        .resolve_materialized_view_object_name(name)
        .ok()
        .flatten()
        .map(|_| ObjectKind::MaterializedView)
}

/// Renames a stored view, refusing a name another relation already holds,
/// and carries every view reading it along.
///
/// The new name is checked against the pool in the schema the view actually
/// sits in, which for a view the search path placed is not the schema the
/// statement wrote.
fn rename_view(
    builder: ParserDBBuilder,
    name: &ObjectName,
    kind: ObjectKind,
    new_name: &ObjectName,
    arrays: &mut Arc<TypeArrays>,
    catalog: &mut Arc<PostgresCatalog>,
) -> Result<ParserDBBuilder, Error> {
    let Some(new_ident) = object_name_last_identifier(new_name) else {
        return Err(Error::UnnamedObject { object_kind: kind });
    };
    let position = if kind == ObjectKind::MaterializedView {
        materialized_view_position(&builder, name)
    } else {
        plain_view_position(&builder, name)
    };
    let Some(position) = position else {
        return Ok(builder);
    };

    let current = if kind == ObjectKind::MaterializedView {
        GrantedView::of(builder.materialized_views()[position].0.as_ref())
    } else {
        GrantedView::of(builder.views()[position].0.as_ref())
    };

    // A rename to the name it already answers to changes nothing, and asking
    // the name pool first would report the view colliding with itself.
    let schema = current.schema.as_ref().map(|(value, quoted)| (value.as_str(), *quoted));
    if !crate::utils::identifier_resolution::identifiers_match(
        current.name.as_str(),
        current.quoted,
        new_ident.value.as_str(),
        new_ident.quote_style.is_some(),
    ) && let Some(conflicting_kind) =
        domains::relation_or_domain_holder(&builder, new_ident, schema)
            .or_else(|| domains::rename_type_holder(&builder, new_ident, schema))
    {
        return Err(Error::RelationNameAlreadyTaken {
            object_kind: kind,
            conflicting_kind,
            object_name: builder.dialect().stored_name(new_ident),
            type_collision: relation_name_holder(&builder, new_ident, schema, None).is_none(),
        });
    }

    let from = current.type_name();
    let mut to = from.clone();
    user_defined_types::rewrite_last_ident(&mut to, new_ident);
    let array_was_displaced = arrays.array_is_named(&from, &to);
    if let Some((previous, current)) = Arc::make_mut(arrays).displace(&builder, &to) {
        Arc::make_mut(catalog).rename_type_identity(&previous, current);
    }
    let builder = retarget_view(builder, kind, position, None, new_ident)?;
    if let Some((previous, current)) =
        Arc::make_mut(arrays).rename(&builder, &from, &to, array_was_displaced)
    {
        Arc::make_mut(catalog).rename_type_identity(&previous, current);
    }
    Arc::make_mut(catalog).rename_type_identity(&from, &to);
    Ok(builder)
}

/// Moves every view and materialized view stored in schema `from` to `to`,
/// carrying every reference to each along, as a schema rename does.
///
/// # Errors
///
/// Returns the refusals rewriting a view reading a moved one meets.
pub(super) fn move_views(
    mut builder: ParserDBBuilder,
    from: (&str, bool),
    to: (&str, bool),
) -> Result<ParserDBBuilder, Error> {
    let namespaces = builder.namespaces();
    let case = builder.identifier_case();
    let plain: Vec<(u64, Ident)> = builder
        .views()
        .iter()
        .filter(|(view, _, _)| stored_in(view.as_ref(), from, namespaces, case))
        .map(|(view, _, identity)| (identity.number(), view_ident(view.as_ref())))
        .collect();
    let materialized: Vec<(u64, Ident)> = builder
        .materialized_views()
        .iter()
        .filter(|(view, _, _)| stored_in(view.as_ref(), from, namespaces, case))
        .map(|(view, _, identity)| (identity.number(), view_ident(view.as_ref())))
        .collect();
    for (identity, ident) in plain {
        if let Some(position) = builder.views().position_of_identity(identity) {
            builder = retarget_view(builder, ObjectKind::View, position, Some(to), &ident)?;
        }
    }
    for (identity, ident) in materialized {
        if let Some(position) = builder.materialized_views().position_of_identity(identity) {
            builder =
                retarget_view(builder, ObjectKind::MaterializedView, position, Some(to), &ident)?;
        }
    }
    Ok(builder)
}

/// Drops every view and materialized view stored in `schema`, with the views
/// reading them, as `DROP SCHEMA ... CASCADE` does.
///
/// Returns the builder alongside the identities and functions the drop
/// takes, each dropped row type with its stored array, every reader a
/// `CASCADE` takes along with them.
///
/// # Errors
///
/// Returns the refusals [`drop_views`] meets.
pub(super) fn drop_views_in(
    builder: ParserDBBuilder,
    schema: (&str, bool),
    arrays: &mut Arc<TypeArrays>,
) -> Result<(ParserDBBuilder, TypeDrop), Error> {
    let namespaces = builder.namespaces();
    let case = builder.identifier_case();
    let plain: Vec<ObjectName> = builder
        .views()
        .iter()
        .filter(|(view, _, _)| stored_in(view.as_ref(), schema, namespaces, case))
        .map(|(view, _, _)| qualified_in(view.as_ref(), schema))
        .collect();
    let materialized: Vec<ObjectName> = builder
        .materialized_views()
        .iter()
        .filter(|(view, _, _)| stored_in(view.as_ref(), schema, namespaces, case))
        .map(|(view, _, _)| qualified_in(view.as_ref(), schema))
        .collect();
    // A schema cascade never refuses, so the callback the refusal consults
    // holds nothing.
    let no_dependent = |_: &ObjectName| None::<CatalogDependent>;
    let (builder, mut drop) =
        drop_views(builder, &plain, false, true, true, arrays, &no_dependent)?;
    let (builder, materialized_drop) =
        drop_views(builder, &materialized, true, true, true, arrays, &no_dependent)?;
    drop.types.extend(materialized_drop.types);
    drop.functions.extend(materialized_drop.functions);
    Ok((builder, drop))
}

/// The name of a stored view written out with `schema`, the one it sits in.
fn qualified_in<V: ViewLike>(view: &V, schema: (&str, bool)) -> ObjectName {
    ObjectName::from(vec![stored_ident(schema.0, schema.1), view_ident(view)])
}

/// The schema an object stored without a schema lives in.
const DEFAULT_SCHEMA: &str = "public";

/// The name a view's row type is held under: the schema the view sits in,
/// which a view stored without one sits in `public`, and the view's stored
/// name, each with its quoting.
fn rowtype_name<V: ViewLike>(view: &V) -> ObjectName {
    let (schema, quoted) =
        stored_schema_of(view).unwrap_or((alloc::string::String::from(DEFAULT_SCHEMA), false));
    qualified_in(view, (&schema, quoted))
}

/// The identities a dropped view's row type holds, the row type and its
/// stored array, read before the array's association is removed.
fn rowtype_identities(arrays: &TypeArrays, rowtype: &ObjectName) -> Vec<ObjectName> {
    let mut identities = vec![rowtype.clone()];
    if let Some(array) = arrays.array(rowtype) {
        identities.push(array.clone());
    }
    identities
}

/// Whether a stored view sits in `schema`, a view stored without one sitting
/// in the default schema.
fn stored_in<V: ViewLike>(
    view: &V,
    schema: (&str, bool),
    namespaces: Namespaces,
    case: IdentifierCase,
) -> bool {
    let stored = view.view_schema().map(|stored| (stored, view.view_schema_is_quoted()));
    super::schema_qualifiers_match(namespaces, stored, Some(schema), case)
}

/// The identifier a stored view is named by.
fn view_ident<V: ViewLike>(view: &V) -> Ident {
    stored_ident(view.view_name(), view.view_name_is_quoted())
}

/// Gives the view stored at `position` the name `ident`, in `schema` when the
/// view moves, and carries every view, body, rule and grant naming it along.
pub(super) fn retarget_view(
    mut builder: ParserDBBuilder,
    kind: ObjectKind,
    position: usize,
    schema: Option<(&str, bool)>,
    ident: &Ident,
) -> Result<ParserDBBuilder, Error> {
    let (current, key, identity) = if kind == ObjectKind::MaterializedView {
        let (view, _, identity) = &builder.materialized_views()[position];
        (
            GrantedView::of(view.as_ref()),
            stored_view_key(builder.namespaces(), view.as_ref(), builder.identifier_case()),
            identity.number(),
        )
    } else {
        let (view, _, identity) = &builder.views()[position];
        (
            GrantedView::of(view.as_ref()),
            stored_view_key(builder.namespaces(), view.as_ref(), builder.identifier_case()),
            identity.number(),
        )
    };
    // Only a plain view carries rules and triggers.
    let host =
        (kind == ObjectKind::View).then(|| ViewHost::of_view(builder.views()[position].0.as_ref()));

    let readers = view_rewrites::readers(&builder, &[&key]);

    let edit = |declaration: &mut ViewDeclaration| {
        declaration.set_name(ident.value.clone(), ident.quote_style.is_some());
        if let Some((schema, quoted)) = schema {
            declaration.set_schema(schema.to_string(), quoted);
        }
    };
    if kind == ObjectKind::MaterializedView {
        builder
            .materialized_views_mut()
            .edit_at(position, |(view, _, _)| edit(Arc::make_mut(view).declaration_mut()));
    } else {
        builder
            .views_mut()
            .edit_at(position, |(view, _, _)| edit(Arc::make_mut(view).declaration_mut()));
    }

    let stored_schema =
        schema.or_else(|| current.schema.as_ref().map(|(name, quoted)| (name.as_str(), *quoted)));
    let stored_name = ObjectName::from(
        stored_schema
            .map(|(schema, quoted)| stored_ident(schema, quoted))
            .into_iter()
            .chain([ident.clone()])
            .collect::<Vec<_>>(),
    );
    builder =
        user_defined_types::repoint_type_references(builder, &current.type_name(), &stored_name)?;
    if let Some(readers) = readers {
        // Within the schema every spelling keeps its qualifier, a move needs
        // the new one.
        let to = if schema.is_some() {
            stored_name.clone()
        } else {
            ObjectName(vec![ObjectNamePart::Identifier(ident.clone())])
        };
        view_rewrites::follow_renames(&mut builder, readers, &[Rename::Relation { key, to }])?;
    }
    if let Some(host) = &host {
        host.follow_rename(&mut builder, &stored_name);
    }
    current.rename_grants(&mut builder, &stored_name);
    if kind == ObjectKind::MaterializedView
        && let Some(position) = builder.materialized_views().position_of_identity(identity)
    {
        materialized_view_indexes::follow_view_rename(&mut builder, position);
    }
    Ok(builder)
}

/// Renames one output column of a stored view, as `ALTER TABLE ... RENAME
/// COLUMN` does against a view, and carries every view reading it along.
///
/// PostgreSQL keeps the column where it is and changes only the name it is
/// exposed under, in the declaration's column list when it wrote that name,
/// and otherwise as the alias of the select-list item producing it.
///
/// # Errors
///
/// Returns [`LookupError::ColumnNotFound`] when the view exposes no column of
/// the old name, [`Error::UnsupportedAlterTableOperation`] when the model
/// cannot name every column the view exposes and the declaration's own list
/// does not name the old one, [`Error::ColumnAlreadyExists`] when the view
/// already exposes a column of the new name, and
/// [`Error::FunctionBodyBlocksColumnRename`] when a function body writes to
/// the view in a statement the model could not bind.
fn rename_view_column(
    mut builder: ParserDBBuilder,
    name: &ObjectName,
    kind: ObjectKind,
    old_name: &Ident,
    new_name: &Ident,
) -> Result<ParserDBBuilder, Error> {
    let position = if kind == ObjectKind::MaterializedView {
        materialized_view_position(&builder, name)
    } else {
        plain_view_position(&builder, name)
    };
    let Some(position) = position else {
        return Ok(builder);
    };
    let (declaration, key, granted) = if kind == ObjectKind::MaterializedView {
        let view = builder.materialized_views()[position].0.as_ref();
        (
            view.declaration(),
            stored_view_key(builder.namespaces(), view, builder.identifier_case()),
            GrantedView::of(view),
        )
    } else {
        let view = builder.views()[position].0.as_ref();
        (
            view.declaration(),
            stored_view_key(builder.namespaces(), view, builder.identifier_case()),
            GrantedView::of(view),
        )
    };
    // Only a plain view carries rules and triggers.
    let host =
        (kind == ObjectKind::View).then(|| ViewHost::of_view(builder.views()[position].0.as_ref()));

    let (names, enumerable) = output_names(&builder, declaration)?;
    let same = |(name, quoted): &(String, bool), ident: &Ident| {
        identifiers_match(name, *quoted, &ident.value, ident.quote_style.is_some())
    };
    let Some(ordinal) = names.iter().position(|name| same(name, old_name)) else {
        if !enumerable {
            return Err(Error::UnsupportedAlterTableOperation {
                table_name: builder.dialect().stored_object_name(name),
                operation: format!("RENAME COLUMN {old_name} TO {new_name}"),
            });
        }
        return Err(LookupError::ColumnNotFound {
            table_name: builder
                .dialect()
                .stored_spelling(declaration.name(), declaration.name_is_quoted()),
            column_name: builder.dialect().stored_name(old_name),
            site: crate::errors::ColumnLookupSite::Column,
        }
        .into());
    };
    if !same(&names[ordinal], new_name) && names.iter().any(|name| same(name, new_name)) {
        return Err(Error::ColumnAlreadyExists {
            table_name: builder.dialect().stored_object_name_last(name),
            column_name: builder.dialect().stored_name(new_name),
            declaration: false,
        });
    }
    let columns: Vec<Ident> = names
        .iter()
        .map(|(name, quoted)| {
            if *quoted { Ident::with_quote('"', name.as_str()) } else { Ident::new(name.as_str()) }
        })
        .collect();
    let relation_name =
        builder.dialect().stored_spelling(declaration.name(), declaration.name_is_quoted());
    let readers = view_rewrites::readers(&builder, &[&key]);

    if kind == ObjectKind::MaterializedView {
        builder.materialized_views_mut().edit_at(position, |(view, _, _)| {
            rename_output(Arc::make_mut(view).declaration_mut(), ordinal, new_name, names);
        });
    } else {
        builder.views_mut().edit_at(position, |(view, _, _)| {
            rename_output(Arc::make_mut(view).declaration_mut(), ordinal, new_name, names);
        });
    }
    let renamed = NamedColumn::of(old_name, builder.identifier_case());
    let rename = |grants: &mut [Stored<Grant>]| {
        for (grant, _) in grants {
            if granted.named_by(grant) {
                rename_grant_columns(Arc::make_mut(grant), &renamed, new_name);
            }
        }
    };
    builder.table_grants_mut().edit_each(|grants| rename(grants));
    builder.column_grants_mut().edit_each(|grants| rename(grants));

    if let Some(readers) = readers {
        view_rewrites::follow_renames(
            &mut builder,
            readers,
            &[Rename::Column { key, relation_name, ordinal, to: new_name.clone(), columns }],
        )?;
    }
    if let Some(host) = &host {
        host.follow_column_rename(&mut builder, old_name, new_name);
    }
    if kind == ObjectKind::MaterializedView {
        materialized_view_indexes::follow_column_rename(&mut builder, position, old_name, new_name);
    }
    Ok(builder)
}

/// The names a view exposes, in output order, each with its quote state, and
/// whether they list every output column.
///
/// The declaration's own column list wins position by position over what the
/// definition produces. When the definition cannot be read the list holds
/// only the declared names, and the flag says it may be short.
///
/// # Errors
///
/// Returns the [`LookupError`] reading the definition raises.
pub(super) fn output_names(
    builder: &ParserDBBuilder,
    declaration: &ViewDeclaration,
) -> Result<(Vec<(String, bool)>, bool), Error> {
    let declared = declaration.columns().iter().map(|(name, quoted)| (name.as_str(), *quoted));
    exposed_names(builder, declaration.query(), declared)
}

/// The names a view defined by `query` with the column list `declared`
/// exposes, as [`output_names`] answers them.
fn exposed_names<'a>(
    builder: &ParserDBBuilder,
    query: &Query,
    declared: impl Iterator<Item = (&'a str, bool)>,
) -> Result<(Vec<(String, bool)>, bool), Error> {
    let read = view_rewrites::catalog(builder, core::iter::once(query));
    let derived = query_output_names(query, &read, builder.identifier_case())?;
    let enumerable = derived.is_some();
    let mut names = derived.unwrap_or_default();
    for (ordinal, (name, quoted)) in declared.enumerate() {
        match names.get_mut(ordinal) {
            Some((derived_name, derived_quoted)) => {
                derived_name.clear();
                derived_name.push_str(name);
                *derived_quoted = quoted;
            }
            None => names.push((name.to_string(), quoted)),
        }
    }
    Ok((names, enumerable))
}

/// Exposes output column `ordinal` of a view under `new_name`, in the
/// declaration's column list when it reaches that far, in the select-list
/// item's alias otherwise, and in `names` when no single item produces the
/// column.
fn rename_output(
    declaration: &mut ViewDeclaration,
    ordinal: usize,
    new_name: &Ident,
    mut names: Vec<(String, bool)>,
) {
    let renamed = (new_name.value.clone(), new_name.quote_style.is_some());
    if let Some(declared) = declaration.columns_mut().get_mut(ordinal) {
        *declared = renamed;
        return;
    }
    if let Some(item) = output_item(&mut declaration.query_mut().body, ordinal) {
        match item {
            SelectItem::UnnamedExpr(expression) => {
                let expr = core::mem::replace(expression, Expr::Identifier(Ident::new("")));
                *item = SelectItem::ExprWithAlias { expr, alias: new_name.clone() };
                return;
            }
            SelectItem::ExprWithAlias { alias, .. } => {
                *alias = new_name.clone();
                return;
            }
            _ => {}
        }
    }
    names[ordinal] = renamed;
    *declaration.columns_mut() = names;
}

/// The select-list item producing output column `ordinal` of a query body,
/// which the leftmost `SELECT` names, or `None` when a wildcard before it
/// leaves the position unknown.
fn output_item(body: &mut SetExpr, ordinal: usize) -> Option<&mut SelectItem> {
    match body {
        SetExpr::Select(select) => {
            let before = select.projection.get(..ordinal)?;
            if before.iter().any(|item| {
                matches!(item, SelectItem::Wildcard(_) | SelectItem::QualifiedWildcard(..))
            }) {
                return None;
            }
            select.projection.get_mut(ordinal)
        }
        SetExpr::SetOperation { left, .. } => output_item(left, ordinal),
        SetExpr::Query(query) => output_item(&mut query.body, ordinal),
        _ => None,
    }
}

/// The schema a stored view sits in, with its quote state.
fn stored_schema_of<V: ViewLike>(view: &V) -> Option<(String, bool)> {
    view.view_schema().map(|schema| (schema.to_string(), view.view_schema_is_quoted()))
}

/// The name a grant reaches a view by: its schema, its name and the name's
/// quote state.
struct GrantedView {
    schema: Option<(String, bool)>,
    name: String,
    quoted: bool,
}

impl GrantedView {
    fn of<V: ViewLike>(view: &V) -> Self {
        Self {
            schema: stored_schema_of(view),
            name: view.view_name().to_string(),
            quoted: view.view_name_is_quoted(),
        }
    }

    /// The qualified identity of the view's row type.
    fn type_name(&self) -> ObjectName {
        let (schema, quoted) = self
            .schema
            .as_ref()
            .map_or(("public", false), |(schema, quoted)| (schema.as_str(), *quoted));
        ObjectName::from(vec![stored_ident(schema, quoted), stored_ident(&self.name, self.quoted)])
    }

    /// Whether `grant` names this view.
    fn named_by(&self, grant: &Grant) -> bool {
        matches!(&grant.objects, Some(GrantObjects::Tables(names)) if names.iter().any(|name| {
            object_name_matches_resolved_identity(
                name,
                &self.name,
                self.quoted,
                self.schema.as_ref().map(|(schema, _)| schema.as_str()),
                self.schema.as_ref().is_some_and(|(_, quoted)| *quoted),
            )
        }))
    }

    /// Drops the grants naming this view, which PostgreSQL drops with it.
    fn forget_grants(&self, builder: &mut ParserDBBuilder) {
        builder.table_grants_mut().retain(|(grant, _)| !self.named_by(grant));
        builder.column_grants_mut().retain(|(grant, _)| !self.named_by(grant));
    }

    /// Points the grants naming this view at its stored name `renamed`, which
    /// PostgreSQL keeps on the view.
    fn rename_grants(&self, builder: &mut ParserDBBuilder, renamed: &ObjectName) {
        builder.table_grants_mut().edit_each(|grants| self.rename_in(grants, renamed));
        builder.column_grants_mut().edit_each(|grants| self.rename_in(grants, renamed));
    }

    /// Points each grant naming this view at `renamed`. A grant names one
    /// object, so one naming this view names it alone.
    fn rename_in(&self, grants: &mut [Stored<Grant>], renamed: &ObjectName) {
        for (grant, _) in grants {
            if self.named_by(grant) {
                Arc::make_mut(grant).objects = Some(GrantObjects::Tables(vec![renamed.clone()]));
            }
        }
    }
}

/// Records the role a view is handed to, and hands it every grant on the
/// view naming the old owner, as grantee or grantor.
///
/// `CURRENT_ROLE`, `CURRENT_USER` and `SESSION_USER` name whoever runs the
/// statement, so the owner became one the input never spells and the model
/// stops naming it too, exactly as the table path does.
fn set_view_owner(
    mut builder: ParserDBBuilder,
    name: &ObjectName,
    kind: ObjectKind,
    new_owner: &Owner,
) -> ParserDBBuilder {
    let owner = match new_owner {
        Owner::Ident(ident) => Some(super::stored_role_name(ident)),
        Owner::CurrentRole | Owner::CurrentUser | Owner::SessionUser => None,
    };
    let handed = if kind == ObjectKind::MaterializedView {
        materialized_view_position(&builder, name).and_then(|position| {
            let (view, metadata, _) = builder.materialized_views_mut().metadata_at_mut(position);
            hand_view(view.as_ref(), metadata, owner)
        })
    } else {
        plain_view_position(&builder, name).and_then(|position| {
            let (view, metadata, _) = builder.views_mut().metadata_at_mut(position);
            hand_view(view.as_ref(), metadata, owner)
        })
    };
    if let Some((view, previous)) = handed {
        let handover = Handover::new(&previous, new_owner);
        builder
            .table_grants_mut()
            .edit_each(|grants| handover.apply(grants, |grant| view.named_by(grant)));
        builder
            .column_grants_mut()
            .edit_each(|grants| handover.apply(grants, |grant| view.named_by(grant)));
    }
    if kind == ObjectKind::View
        && let Some(position) = plain_view_position(&builder, name)
    {
        let identity = builder.views()[position].2;
        super::sequences::change_owner(&mut builder, new_owner, |_, owner| {
            matches!(
                owner,
                crate::structs::StoredSequenceOwner::ViewColumn { view, .. } if view == identity
            )
        });
    }
    builder
}

/// Records `next` as the owner of `view`, returning the grants' name for the
/// view and its old owner when that hands it to another role.
fn hand_view<V: ViewLike>(
    view: &V,
    metadata: &mut Arc<ViewMetadata>,
    next: Option<String>,
) -> Option<(GrantedView, String)> {
    let previous = metadata.owner().filter(|previous| next.as_deref() != Some(*previous));
    let handed = previous.map(|previous| (GrantedView::of(view), previous.to_string()));
    Arc::make_mut(metadata).set_owner(next);
    handed
}

/// The roles the recorded views name as their owners.
pub(super) fn view_owner_names(builder: &ParserDBBuilder) -> Vec<String> {
    builder
        .views()
        .iter()
        .map(|(_, metadata, _)| metadata)
        .chain(builder.materialized_views().iter().map(|(_, metadata, _)| metadata))
        .filter_map(|metadata| metadata.owner().map(ToString::to_string))
        .collect()
}

/// The stored name of the role owning the plain or materialized view `name`
/// reaches, when the input records it.
pub(super) fn view_owner<'b>(builder: &'b ParserDBBuilder, name: &ObjectName) -> Option<&'b str> {
    if let Some(position) = plain_view_position(builder, name) {
        return builder.views()[position].1.owner();
    }
    let position = materialized_view_position(builder, name)?;
    builder.materialized_views()[position].1.owner()
}

/// Binds every stored relation a definition reads, remembering the first
/// temporary one.
struct DefinitionBinder<'builder> {
    builder: &'builder ParserDBBuilder,
    scopes: WithScopes,
    temporary_read: Option<String>,
}

impl DefinitionBinder<'_> {
    /// Binds the stored relation `name` reads, refusing under PostgreSQL a
    /// name that reaches none, one in another database left as written.
    fn bind(&mut self, name: &mut ObjectName) -> Result<(), Error> {
        let postgres = self.builder.dialect().variant() == SqlparserDialect::PostgreSql;
        if postgres
            && require_named_in_catalog(name, ObjectKind::Table, self.builder.catalog_name())
                .is_err()
        {
            return Ok(());
        }
        let Some(bound) = self.builder.bound_relation(name) else {
            return if postgres && !self.builder.may_name_system_relation(name) {
                Err(self.builder.unread_relation(name))
            } else {
                Ok(())
            };
        };
        if bound.temporary && self.temporary_read.is_none() {
            self.temporary_read = Some(self.builder.dialect().stored_object_name_last(name));
        }
        self.builder.bind_relation_reference(name, bound.qualifier);
        Ok(())
    }
}

impl VisitorMut for DefinitionBinder<'_> {
    type Break = Error;

    fn pre_visit_query(&mut self, query: &mut Query) -> ControlFlow<Self::Break> {
        select_table_queries(&mut query.body);
        self.scopes.enter(query);
        ControlFlow::Continue(())
    }

    fn post_visit_query(&mut self, query: &mut Query) -> ControlFlow<Self::Break> {
        self.scopes.leave(query);
        ControlFlow::Continue(())
    }

    fn pre_visit_table_factor(&mut self, factor: &mut TableFactor) -> ControlFlow<Self::Break> {
        if let TableFactor::Table { name, args: None, .. } = factor
            && !self.scopes.reads_item(name)
            && let Err(refusal) = self.bind(name)
        {
            return ControlFlow::Break(refusal);
        }
        ControlFlow::Continue(())
    }
}

/// Writes every `TABLE name` arm of `body` as the `SELECT * FROM name`
/// PostgreSQL defines it as, so the binder, the wildcard spelling and the
/// dependency walk read the relation it names as they read any `FROM` item.
///
/// Arms nested in a parenthesized query are left to the visit of that query.
#[cfg_attr(feature = "std", recursive::recursive)]
fn select_table_queries(body: &mut SetExpr) {
    match body {
        SetExpr::SetOperation { left, right, .. } => {
            select_table_queries(left);
            select_table_queries(right);
        }
        SetExpr::Table(table) => {
            let Some(table_name) = table.table_name.take() else {
                return;
            };
            let name = ObjectName::from(
                table.schema_name.take().into_iter().chain([table_name]).collect::<Vec<_>>(),
            );
            *body = SetExpr::Select(Box::new(function_bodies::wrapping_select(
                alloc::vec![SelectItem::Wildcard(WildcardAdditionalOptions::default())],
                alloc::vec![function_bodies::wrapping_from(name, None)],
                None,
            )));
        }
        _ => {}
    }
}

/// Binds every stored relation a stored query reads, a view definition or the
/// query of `CREATE TABLE … AS`, to the relation it reaches now, answering the
/// name of the first temporary one. A `TABLE name` arm is written as the
/// `SELECT * FROM name` it stands for before its name binds.
///
/// # Errors
///
/// Under PostgreSQL, returns [`Error::RelationNotFoundForQuery`] for a name
/// reaching no relation and [`Error::RelationKindMismatch`] for an index or a
/// composite type.
pub(super) fn bind_definition(
    builder: &ParserDBBuilder,
    query: &mut Query,
) -> Result<Option<String>, Error> {
    let mut binder =
        DefinitionBinder { builder, scopes: WithScopes::default(), temporary_read: None };
    match walk_mut(query, &mut binder) {
        ControlFlow::Continue(()) => Ok(binder.temporary_read),
        ControlFlow::Break(refusal) => Err(refusal),
    }
}

/// Collects the identity of every stored relation a bound definition reads.
struct RelationsRead<'builder, 'read> {
    /// How the dialect names schemas, which keys a bare name.
    namespaces: Namespaces,
    /// The builder the names bound against, which a block statement needs to
    /// reach a temporary relation under its temporary schema.
    builder: Option<&'builder ParserDBBuilder>,
    case: IdentifierCase,
    scopes: WithScopes,
    read: &'read mut Vec<RelationKey>,
}

impl Visitor for RelationsRead<'_, '_> {
    type Break = ();

    fn pre_visit_query(&mut self, query: &Query) -> ControlFlow<Self::Break> {
        self.scopes.enter(query);
        ControlFlow::Continue(())
    }

    fn post_visit_query(&mut self, query: &Query) -> ControlFlow<Self::Break> {
        self.scopes.leave(query);
        ControlFlow::Continue(())
    }

    fn pre_visit_table_factor(&mut self, factor: &TableFactor) -> ControlFlow<Self::Break> {
        if let TableFactor::Table { name, args: None, .. } = factor
            && !self.scopes.reads_item(name)
            && let Some(key) = bound_read_key(self.namespaces, self.builder, name, self.case)
        {
            self.read.push(key);
        }
        ControlFlow::Continue(())
    }
}

/// The identity of every relation a view reads under the catalog's case.
fn relations_read_by<V: ViewLike>(
    namespaces: Namespaces,
    view: &V,
    case: IdentifierCase,
) -> Vec<RelationKey> {
    relations_read_in(namespaces, view.definition(), case)
}

/// The identity of every relation a bound definition reads under `case`.
pub(super) fn relations_read_in(
    namespaces: Namespaces,
    definition: &Query,
    case: IdentifierCase,
) -> Vec<RelationKey> {
    let mut read = Vec::new();
    let mut visitor = RelationsRead {
        namespaces,
        builder: None,
        case,
        scopes: WithScopes::default(),
        read: &mut read,
    };
    let walked = walk(definition, &mut visitor);
    debug_assert!(walked.is_continue(), "the visitor never breaks");
    read
}

/// The key a stored name reads its relation by, the relation it bound under
/// at ingestion, which is the temporary schema for a temporary relation, or
/// the key its written parts name for a name that bound nowhere.
pub(super) fn bound_read_key(
    namespaces: Namespaces,
    builder: Option<&ParserDBBuilder>,
    name: &ObjectName,
    case: IdentifierCase,
) -> Option<RelationKey> {
    let target = target_name_from_object_name(name)?;
    match builder {
        Some(builder) => {
            Some(view_rewrites::bound_factor_key(
                namespaces,
                &builder.bound_relation(name)?,
                name,
                case,
            ))
        }
        None => Some(target_key(namespaces, &target, case)),
    }
}

/// The normalized identity of every relation a block statement reads or
/// writes, which is every relation its queries read and the target its
/// writes name.
pub(super) fn statements_read<'a>(
    builder: &ParserDBBuilder,
    statements: impl IntoIterator<Item = &'a Statement>,
) -> Vec<RelationKey> {
    let mut read = Vec::new();
    for statement in statements {
        // An `INSERT`'s target sits outside the statement's queries,
        // top-level and under a `WITH` clause alike, so it is named before
        // the statement is visited.
        if let Some(name) = insert_target(statement)
            && let Some(key) =
                bound_read_key(builder.namespaces(), Some(builder), name, builder.identifier_case())
        {
            read.push(key);
        }
        let mut visitor = RelationsRead {
            namespaces: builder.namespaces(),
            builder: Some(builder),
            case: builder.identifier_case(),
            scopes: WithScopes::default(),
            read: &mut read,
        };
        let walked = walk(statement, &mut visitor);
        debug_assert!(walked.is_continue(), "the visitor never breaks");
    }
    read
}

/// The name an `INSERT` statement writes, which sits outside its queries,
/// top-level and under a `WITH` clause alike.
fn insert_target(statement: &Statement) -> Option<&ObjectName> {
    if let Some(dml) = view_rewrites::statement_dml(statement) {
        return dml.insert_target();
    }
    match statement {
        Statement::Query(query) => {
            view_rewrites::dml_ref(&query.body).and_then(|dml| dml.insert_target())
        }
        _ => None,
    }
}

/// One object a dependency walk reaches.
#[derive(Clone, PartialEq, Eq)]
pub(super) enum Dependent {
    /// A view or a materialized view, under the catalog-case key its readers
    /// name it by, with the name its engine stores.
    Reader(ObjectKind, RelationKey, String),
    /// A function whose bound body or signature reads a relation, which is
    /// one overload alone.
    Function(Arc<CreateFunction>),
    /// A rule, which nothing reads, by its stored name on the relation stored
    /// under the key.
    Rule(RelationKey, String),
}

impl Dependent {
    /// The view or materialized view `view` as a reader, keyed under `case`
    /// and named as `dialect`'s engine stores it.
    pub(super) fn view<V: ViewLike>(
        namespaces: Namespaces,
        dialect: SqlparserDialect,
        kind: ObjectKind,
        view: &V,
        case: IdentifierCase,
    ) -> Self {
        Self::Reader(
            kind,
            stored_view_key(namespaces, view, case),
            dialect.stored_spelling(view.view_name(), view.view_name_is_quoted()),
        )
    }
    /// The kind of object reached.
    pub(super) const fn kind(&self) -> ObjectKind {
        match self {
            Self::Reader(kind, ..) => *kind,
            Self::Function(_) => ObjectKind::Function,
            Self::Rule(..) => ObjectKind::Rule,
        }
    }

    /// The key a view or a materialized view is stored under, which other
    /// objects read it by.
    pub(super) const fn reader_key(&self) -> Option<&RelationKey> {
        match self {
            Self::Reader(_, key, _) => Some(key),
            Self::Function(_) | Self::Rule(..) => None,
        }
    }

    /// The name the object is stored under in `dialect`'s engine.
    pub(super) fn stored_name(&self, dialect: SqlparserDialect) -> String {
        match self {
            Self::Reader(_, _, name) | Self::Rule(_, name) => name.clone(),
            Self::Function(function) => dialect.stored_object_name_last(&function.name),
        }
    }
}

/// Every view, function and rule reading the relation `key` names, and every
/// reader among those, transitively.
///
/// PostgreSQL refuses to drop a relation while anything reads it, and takes
/// the whole chain with it under `CASCADE`, so the walk closes over the chain
/// rather than stopping at the first level. What calls a function the walk
/// reaches holds that function, and goes with it as its dependent.
pub(super) fn dependent_views(builder: &ParserDBBuilder, key: &RelationKey) -> Vec<Dependent> {
    readers_closure(builder, alloc::vec![key.clone()], Vec::new(), Some(key))
}

/// `readers` with every view, function and rule reading one of them,
/// transitively.
///
/// This is what a `CASCADE` takes along with the readers themselves.
pub(super) fn readers_and_dependents(
    builder: &ParserDBBuilder,
    readers: Vec<Dependent>,
) -> Vec<Dependent> {
    let frontier = readers.iter().filter_map(Dependent::reader_key).cloned().collect();
    readers_closure(builder, frontier, readers, None)
}

/// `found` with every view, function and rule reading a key of `frontier` or
/// one of the readers that walk finds, transitively. An object whose own
/// relation is `dropped` goes with that relation rather than reading it.
fn readers_closure(
    builder: &ParserDBBuilder,
    mut frontier: Vec<RelationKey>,
    mut found: Vec<Dependent>,
    dropped: Option<&RelationKey>,
) -> Vec<Dependent> {
    // Each read set is derived once, not once per step of the walk, with the
    // relation the object goes away with, which a function has none of.
    let reads: Vec<(Dependent, Option<RelationKey>, Vec<RelationKey>)> = builder
        .views()
        .iter()
        .map(|(view, _, _)| {
            let reader = Dependent::view(
                builder.namespaces(),
                builder.dialect().variant(),
                ObjectKind::View,
                view.as_ref(),
                builder.identifier_case(),
            );
            let key = reader.reader_key().cloned();
            (
                reader,
                key,
                relations_read_by(builder.namespaces(), view.as_ref(), builder.identifier_case()),
            )
        })
        .chain(builder.materialized_views().iter().map(|(view, _, _)| {
            let reader = Dependent::view(
                builder.namespaces(),
                builder.dialect().variant(),
                ObjectKind::MaterializedView,
                view.as_ref(),
                builder.identifier_case(),
            );
            let key = reader.reader_key().cloned();
            (
                reader,
                key,
                relations_read_by(builder.namespaces(), view.as_ref(), builder.identifier_case()),
            )
        }))
        .chain(builder.functions().iter().map(|(function, _)| {
            (
                Dependent::Function(Arc::clone(function)),
                None,
                // A signature naming a relation's row type depends on the
                // relation as a body reading it does.
                function
                    .function_body
                    .as_ref()
                    .and_then(|body| function_bodies::relations_read(builder, body))
                    .unwrap_or_default()
                    .into_iter()
                    .chain(super::signature_types::row_type_keys(
                        builder.namespaces(),
                        function,
                        builder.identifier_case(),
                    ))
                    .collect(),
            )
        }))
        .chain(builder.rules().iter().map(|(rule, _)| {
            (
                rules::dependent(
                    builder.namespaces(),
                    builder.dialect().variant(),
                    rule,
                    builder.identifier_case(),
                ),
                Some(rules::relation_key(builder.namespaces(), rule, builder.identifier_case())),
                rules::rules_reading(builder, rule),
            )
        }))
        .collect();

    while let Some(current) = frontier.pop() {
        for (dependent, own_relation, read) in &reads {
            if !read.contains(&current) || (dropped.is_some() && own_relation.as_ref() == dropped) {
                continue;
            }
            if !found.contains(dependent) {
                // Nothing reads a function or a rule as a relation, so the
                // walk goes no further from one.
                if let Some(key) = dependent.reader_key() {
                    frontier.push(key.clone());
                }
                found.push(dependent.clone());
            }
        }
    }

    found
}

/// Refuses dropping the relation `key` names while a view or function reads it,
/// unless the dialect binds view reads on use.
///
/// # Errors
///
/// Returns [`Error::RelationHasDependents`] naming the first reader, which is
/// what PostgreSQL reports before listing the rest.
pub(super) fn refuse_dependent_views(
    builder: &ParserDBBuilder,
    key: &RelationKey,
    object_kind: ObjectKind,
    object_key: &RelationKey,
) -> Result<(), Error> {
    if builder.dialect().variant().binds_view_reads_on_use() {
        return Ok(());
    }
    if let Some(dependent) = dependent_views(builder, key).first() {
        return Err(Error::RelationHasDependents {
            object_kind,
            object_name: object_key.name.clone(),
            schema_name: relation_schema_for_error(builder, object_key),
            dependent_kind: dependent.kind(),
            dependent_name: dependent.stored_name(builder.dialect().variant()),
        });
    }
    Ok(())
}

/// The schema PostgreSQL needs to distinguish `key` from the relation path.
pub(super) fn relation_schema_for_error(
    builder: &ParserDBBuilder,
    key: &RelationKey,
) -> Option<String> {
    let name = ObjectName::from(Ident::with_quote('"', &key.name));
    let visible = builder
        .relation_reached(&name)
        .is_some_and(|(_, (schema, quoted))| identifiers_match(schema, quoted, &key.schema, true));
    (!visible).then(|| key.schema.clone())
}

/// Removes the views and functions a `CASCADE` takes along with the relation
/// `key` names.
///
/// Returns the identities the row types of the views the cascade takes are
/// held under, each with its stored array, and the functions the cascade
/// takes, whose own dependents are left for the caller to take.
pub(super) fn remove_dependent_views(
    builder: &mut ParserDBBuilder,
    key: &RelationKey,
    arrays: &mut Arc<TypeArrays>,
) -> TypeDrop {
    let doomed = dependent_views(builder, key);
    remove_readers(builder, &doomed, arrays)
}

/// Removes the views, materialized views, functions and rules `doomed` names,
/// with the grants on them, the rules and triggers on the views, and the
/// sequences they owned.
///
/// Returns the identities the row types of the removed views hold, each with
/// its stored array, and the functions the removal takes, whose own
/// dependents are left for the caller to take.
pub(super) fn remove_readers(
    builder: &mut ParserDBBuilder,
    doomed: &[Dependent],
    arrays: &mut Arc<TypeArrays>,
) -> TypeDrop {
    let case = builder.identifier_case();
    let is_doomed = |kind: ObjectKind, own_key: RelationKey| {
        doomed
            .iter()
            .any(|dependent| dependent.kind() == kind && dependent.reader_key() == Some(&own_key))
    };
    let hosts: Vec<ViewHost> = builder
        .views()
        .iter()
        .map(|(view, _, _)| view.as_ref())
        .filter(|view| {
            is_doomed(ObjectKind::View, stored_view_key(builder.namespaces(), *view, case))
        })
        .map(ViewHost::of_view)
        .collect();
    let granted: Vec<GrantedView> = builder
        .views()
        .iter()
        .map(|(view, _, _)| view.as_ref())
        .filter(|view| {
            is_doomed(ObjectKind::View, stored_view_key(builder.namespaces(), *view, case))
        })
        .map(GrantedView::of)
        .chain(
            builder
                .materialized_views()
                .iter()
                .map(|(view, _, _)| view.as_ref())
                .filter(|view| {
                    is_doomed(
                        ObjectKind::MaterializedView,
                        stored_view_key(builder.namespaces(), *view, case),
                    )
                })
                .map(GrantedView::of),
        )
        .collect();
    let mut types: Vec<ObjectName> = Vec::new();
    for view in &granted {
        types.extend(rowtype_identities(arrays, &view.type_name()));
    }
    let functions: Vec<Arc<CreateFunction>> = doomed
        .iter()
        .filter_map(|dependent| {
            match dependent {
                Dependent::Function(function) => Some(Arc::clone(function)),
                Dependent::Reader(..) | Dependent::Rule(..) => None,
            }
        })
        .collect();
    let (namespaces, dialect) = (builder.namespaces(), builder.dialect().variant());
    builder.views_mut().retain(|(view, _, _)| {
        !is_doomed(ObjectKind::View, stored_view_key(namespaces, view.as_ref(), case))
    });
    builder.materialized_views_mut().retain(|(view, _, _)| {
        !is_doomed(ObjectKind::MaterializedView, stored_view_key(namespaces, view.as_ref(), case))
    });
    for view in &granted {
        view.forget_grants(builder);
        Arc::make_mut(arrays).remove(&view.type_name());
    }
    builder
        .functions_mut()
        .retain(|(function, _)| !functions.iter().any(|doomed| Arc::ptr_eq(doomed, function)));
    builder
        .rules_mut()
        .retain(|(rule, _)| !doomed.contains(&rules::dependent(namespaces, dialect, rule, case)));
    for host in &hosts {
        host.drop_dependents(builder);
    }
    super::sequences::drop_orphaned_sequences(builder);
    materialized_view_indexes::drop_orphaned(builder);
    TypeDrop { types, functions, operators: Vec::new() }
}

/// The stored identity of a plain view whose rules and triggers a statement
/// drops or rewrites, owned so it survives the edits made to the view store.
pub(super) struct ViewHost(StoredTable);

impl ViewHost {
    pub(super) fn of_view<V: ViewLike>(view: &V) -> Self {
        Self(StoredTable::of_view(view))
    }

    /// The identity the view is stored under.
    pub(super) fn stored(&self) -> &StoredTable {
        &self.0
    }

    /// Whether `name`, the bound target of a rule or a trigger, names this
    /// view.
    pub(super) fn named_by(&self, name: &ObjectName) -> bool {
        self.0.named_by(name)
    }

    /// Drops the rules and triggers on the view, which is going away.
    fn drop_dependents(&self, builder: &mut ParserDBBuilder) {
        rules::drop_rules_on(builder, self);
        triggers::drop_on_view(builder, self);
    }

    /// Points the rules and triggers on the renamed or moved view at its
    /// stored name `new_name`.
    fn follow_rename(&self, builder: &mut ParserDBBuilder, new_name: &ObjectName) {
        rules::follow_relation_rename(builder, self, new_name);
        triggers::follow_view_rename(builder, self, new_name);
    }

    /// Carries the rename of the view's column `from` to `to` into the rules
    /// and triggers on the view.
    fn follow_column_rename(&self, builder: &mut ParserDBBuilder, from: &Ident, to: &Ident) {
        let from = NamedColumn::of(from, builder.identifier_case());
        rules::follow_column_rename(builder, self, &from, to);
        triggers::follow_view_column_rename(builder, self, &from, to);
    }
}
