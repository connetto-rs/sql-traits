//! Documentation `COMMENT ON` sets on tables, foreign tables, views,
//! materialized views, the columns and constraints of tables and foreign
//! tables, indexes, sequences, functions and procedures.
//!
//! Measured against PostgreSQL 18.6. The relation is looked up first, then
//! its kind, then the column. `COMMENT ON TABLE`, `COMMENT ON FOREIGN TABLE`,
//! `COMMENT ON VIEW`, `COMMENT ON MATERIALIZED VIEW`, `COMMENT ON INDEX` and
//! `COMMENT ON SEQUENCE` each take the kind they name and nothing else, as
//! PostgreSQL 18.7 refuses the others. `COMMENT ON COLUMN` takes a column of a
//! table, a foreign table, a view, a materialized view or a composite type, and
//! the model keeps the documentation of the first two. `COMMENT ON CONSTRAINT
//! name ON relation` takes a constraint by the name it answers to, written or
//! given by PostgreSQL, refuses an index or a composite type, which PostgreSQL
//! cannot open for it, and finds no constraint on any other relation but a
//! table or a foreign table. `COMMENT ON FUNCTION` takes a routine that is no
//! procedure and `COMMENT ON PROCEDURE` a procedure, the name reaching
//! exactly one, as PostgreSQL 18.7 refuses one reaching several. A later
//! comment replaces an earlier one, including the comment block written
//! above the declaration, and an empty text removes it as `IS NULL` does.
//!
//! Measured against PostgreSQL 18.7, `COMMENT ON TYPE` takes a user-defined
//! type or a domain, and accepts row types, array types and catalog types whose
//! documentation the model does not keep. `COMMENT ON DOMAIN` takes only a
//! domain, refusing a missing type or another kind of type. `COMMENT ON
//! CONSTRAINT name ON DOMAIN domain` takes a domain check by its written or
//! generated name, refusing a missing type, another kind of type or a
//! constraint the domain lacks. A domain and its constraints keep separate
//! documentation, while `COMMENT ON TYPE` and `COMMENT ON DOMAIN` replace the
//! same domain documentation. The other objects `COMMENT ON` names keep no
//! documentation in the model.

use alloc::{borrow::ToOwned, string::String, sync::Arc};

use sqlparser::ast::{CommentObject, FunctionDesc, ObjectName, ObjectNamePart};

use super::{
    ParserDB, ParserDBBuilder, TypeArrays, constraint_names, missing_schema,
    object_name_last_identifier,
    procedures::{self, RoutineKeyword},
    require_named_in_catalog, user_defined_types, views,
};
use crate::{
    errors::{Error, LookupError, ObjectKind, RelationKindContext},
    impls::ParserDialect,
    structs::TableAttribute,
    traits::{ColumnLike, TableLike, ViewLike},
    utils::object_name::{object_name_identifiers, require_static_object_name},
};

/// Applies a `COMMENT ON` statement to the documentation of the object it
/// names.
///
/// # Errors
///
/// Returns [`Error::RelationNotFound`] for a missing relation, including a
/// sequence or index, unless the statement wrote `IF EXISTS`,
/// [`Error::RelationKindMismatch`] for a relation of a kind the spelling does
/// not take, [`Error::UnqualifiedCommentColumn`] for a column named without its
/// relation, [`LookupError::ColumnNotFound`] for a column the relation lacks,
/// [`Error::CommentConstraintNotFound`] for a constraint the relation lacks
/// unless the statement wrote `IF EXISTS`, [`Error::CommentRoutineNotFound`]
/// and [`Error::AmbiguousCommentRoutine`] for a routine name reaching none or
/// several, [`Error::TypeNotFound`] for a missing type,
/// [`Error::TypeIsNotDomain`] for a domain target reaching another kind of
/// type, [`Error::DomainConstraintNotFound`] for a constraint the domain lacks,
/// [`Error::SchemaNotFound`] for a missing type's schema, and
/// [`LookupError::InvalidObjectName`] for a name built at run time or naming
/// another catalog.
pub(super) fn comment_on<D: ParserDialect>(
    builder: ParserDBBuilder<D>,
    object_type: CommentObject,
    name: ObjectName,
    parent_name: Option<ObjectName>,
    comment: Option<String>,
    if_exists: bool,
    arrays: &TypeArrays,
) -> Result<ParserDBBuilder<D>, Error> {
    let documentation = comment.filter(|text| !text.is_empty());
    match (object_type, parent_name) {
        (CommentObject::Table, _) => {
            comment_on_relation(builder, name, ObjectKind::Table, documentation, if_exists)
        }
        (CommentObject::ForeignTable, _) => {
            comment_on_relation(builder, name, ObjectKind::ForeignTable, documentation, if_exists)
        }
        (CommentObject::View, _) => {
            comment_on_relation(builder, name, ObjectKind::View, documentation, if_exists)
        }
        (CommentObject::MaterializedView, _) => {
            comment_on_relation(
                builder,
                name,
                ObjectKind::MaterializedView,
                documentation,
                if_exists,
            )
        }
        (CommentObject::Sequence, _) => {
            comment_on_relation(builder, name, ObjectKind::Sequence, documentation, if_exists)
        }
        (CommentObject::Index, _) => comment_on_index(builder, name, documentation, if_exists),
        (CommentObject::Column, _) => comment_on_column(builder, name, documentation, if_exists),
        (CommentObject::Constraint, Some(relation)) => {
            comment_on_constraint(builder, relation, &name, documentation, if_exists)
        }
        (CommentObject::Type, _) => comment_on_type(builder, name, documentation, false, arrays),
        (CommentObject::Domain, _) => comment_on_type(builder, name, documentation, true, arrays),
        (CommentObject::DomainConstraint, Some(domain)) => {
            comment_on_domain_constraint(builder, domain, &name, documentation, arrays)
        }
        (CommentObject::Function, _) => {
            comment_on_routine(
                builder,
                name,
                RoutineKeyword::Function,
                documentation,
                if_exists,
                arrays,
            )
        }
        (CommentObject::Procedure, _) if procedures::holds_procedures(builder.variant()) => {
            comment_on_routine(
                builder,
                name,
                RoutineKeyword::Procedure,
                documentation,
                if_exists,
                arrays,
            )
        }
        _ => Ok(builder),
    }
}

/// Resolves a type, including generated arrays and relation row types.
fn reached_type<D: ParserDialect>(
    builder: &ParserDBBuilder<D>,
    name: &ObjectName,
    arrays: &TypeArrays,
) -> Result<super::domains::Reached, Error> {
    let (schema, identifier) = object_name_identifiers(name)?;
    if arrays.element(builder, name).is_some() {
        return Ok(super::domains::Reached::Catalog);
    }
    let reached = match schema {
        Some(schema) => {
            super::domains::reach_in_schema(
                builder,
                identifier,
                (&schema.value, schema.quote_style.is_some()),
            )
        }
        None => super::domains::reach_type(builder, identifier),
    };
    if reached.is_none()
        && let Some(schema_name) = missing_schema::missing_schema_name(builder, name)
    {
        return Err(Error::SchemaNotFound { schema_name });
    }
    reached.ok_or_else(|| {
        Error::TypeNotFound { type_name: builder.variant().stored_object_name(name) }
    })
}

/// Documents a domain or the user-defined type its name reaches.
fn comment_on_type<D: ParserDialect>(
    mut builder: ParserDBBuilder<D>,
    mut name: ObjectName,
    documentation: Option<String>,
    domain_only: bool,
    arrays: &TypeArrays,
) -> Result<ParserDBBuilder<D>, Error> {
    use super::domains::Reached;
    require_named_in_catalog(&mut name, ObjectKind::Type, builder.catalog_name())?;
    match reached_type(&builder, &name, arrays)? {
        Reached::Domain(position) => {
            Arc::make_mut(builder.domains_mut().metadata_at_mut(position).1)
                .set_documentation(documentation);
        }
        _ if domain_only => {
            return Err(Error::TypeIsNotDomain {
                type_name: builder.variant().stored_object_name(&name),
            });
        }
        Reached::UserType(position, false) => {
            Arc::make_mut(builder.user_defined_types_mut().metadata_at_mut(position).1)
                .set_documentation(documentation);
        }
        Reached::UserType(_, true) | Reached::RowType(_) | Reached::Catalog => {}
    }
    Ok(builder)
}

/// Documents a named constraint of the domain its parent name reaches.
fn comment_on_domain_constraint<D: ParserDialect>(
    mut builder: ParserDBBuilder<D>,
    mut domain_name: ObjectName,
    name: &ObjectName,
    documentation: Option<String>,
    arrays: &TypeArrays,
) -> Result<ParserDBBuilder<D>, Error> {
    require_named_in_catalog(&mut domain_name, ObjectKind::Domain, builder.catalog_name())?;
    let super::domains::Reached::Domain(position) = reached_type(&builder, &domain_name, arrays)?
    else {
        return Err(Error::TypeIsNotDomain {
            type_name: builder.variant().stored_object_name(&domain_name),
        });
    };
    let (_, identifier) = object_name_identifiers(name)?;
    let constraint_name = builder.variant().stored_name(identifier);
    let domain = &builder.domains()[position].0;
    let constraint_position = super::domains::check_position(&domain.constraints, &constraint_name)
        .ok_or_else(|| {
            Error::DomainConstraintNotFound {
                domain_name: user_defined_types::diagnostic_type(&builder, &domain.name),
                constraint_name,
            }
        })?;
    Arc::make_mut(builder.domains_mut().metadata_at_mut(position).1)
        .set_constraint_documentation(constraint_position, documentation);
    Ok(builder)
}

/// Documents the relation `name` reaches under the statement's expected kind.
fn comment_on_relation<D: ParserDialect>(
    mut builder: ParserDBBuilder<D>,
    mut name: ObjectName,
    expected: ObjectKind,
    mut documentation: Option<String>,
    if_exists: bool,
) -> Result<ParserDBBuilder<D>, Error> {
    require_named_in_catalog(&mut name, expected, builder.catalog_name())?;
    let Some((kind, _)) = reached(&builder, &name, expected, if_exists)? else {
        return Ok(builder);
    };
    if kind != expected {
        return Err(kind_mismatch(&builder, &name, expected, kind));
    }
    match expected {
        ObjectKind::View => {
            let view = builder
                .resolve_view_object_name(&name)?
                .map(|view| (core::ptr::from_ref(view), view.view_name().to_owned()));
            if let Some((view, view_name)) = view {
                for (stored, metadata, _) in builder.views_mut().named_metadata_mut(&view_name) {
                    if core::ptr::eq(view, stored.as_ref()) {
                        Arc::make_mut(metadata).set_documentation(documentation.take());
                    }
                }
            }
        }
        ObjectKind::MaterializedView => {
            let view = builder
                .resolve_materialized_view_object_name(&name)?
                .map(|view| (core::ptr::from_ref(view), view.view_name().to_owned()));
            if let Some((view, view_name)) = view {
                for (stored, metadata, _) in
                    builder.materialized_views_mut().named_metadata_mut(&view_name)
                {
                    if core::ptr::eq(view, stored.as_ref()) {
                        Arc::make_mut(metadata).set_documentation(documentation.take());
                    }
                }
            }
        }
        ObjectKind::Sequence => {
            let sequence =
                super::sequences::resolve_sequence(&builder, &name)?.map(core::ptr::from_ref);
            for (stored, metadata) in builder.sequences_mut().metadata_mut() {
                if sequence == Some(core::ptr::from_ref(stored.as_ref())) {
                    Arc::make_mut(metadata).set_documentation(documentation.take());
                }
            }
        }
        _ => {
            let table = builder
                .resolve_table_object_name(&name)?
                .map(|table| (core::ptr::from_ref(table), table.table_name().to_owned()));
            if let Some((table, table_name)) = table {
                for (stored, metadata, _) in builder.tables_mut().named_metadata_mut(&table_name) {
                    if core::ptr::eq(table, stored.as_ref()) {
                        Arc::make_mut(metadata).set_documentation(documentation.take());
                    }
                }
            }
        }
    }
    Ok(builder)
}

/// Documents a standalone index or the index backing a constraint.
fn comment_on_index<D: ParserDialect>(
    mut builder: ParserDBBuilder<D>,
    mut name: ObjectName,
    mut documentation: Option<String>,
    if_exists: bool,
) -> Result<ParserDBBuilder<D>, Error> {
    require_named_in_catalog(&mut name, ObjectKind::Index, builder.catalog_name())?;
    let Some((kind, _)) = reached(&builder, &name, ObjectKind::Index, if_exists)? else {
        return Ok(builder);
    };
    if !matches!(kind, ObjectKind::Index | ObjectKind::UniqueIndex) {
        return Err(kind_mismatch(&builder, &name, ObjectKind::Index, kind));
    }
    if kind == ObjectKind::UniqueIndex {
        let constraint = object_name_last_identifier(&name);
        let owner = constraint.and_then(|constraint| {
            constraint_names::key_index_owner(&builder, &name, constraint).map(|(owner, _)| owner)
        });
        let case = builder.identifier_case();
        let owner_name = owner.as_ref().map_or("", |owner| owner.name.as_str());
        let slots = builder
            .tables_mut()
            .named_metadata_mut(owner_name)
            .filter(|(table, _, _)| owner.as_ref().is_some_and(|owner| owner.matches(table, case)))
            .filter_map(|(table, metadata, _)| {
                let slot = constraint.and_then(|constraint| {
                    constraint_names::located_key(
                        table,
                        metadata.recorded_constraint_names(),
                        constraint,
                        case,
                    )
                })?;
                Some((metadata, slot))
            });
        for (metadata, slot) in slots {
            Arc::make_mut(metadata).document_index(slot, documentation.take());
        }
    } else {
        let slot = builder.index_position(&name)?;
        match slot {
            Some(super::IndexSlot::Table(position)) => {
                Arc::make_mut(builder.indices_mut().metadata_at_mut(position).1)
                    .set_documentation(documentation.take());
            }
            Some(super::IndexSlot::MaterializedView(position)) => {
                Arc::make_mut(builder.materialized_view_indices_mut().metadata_at_mut(position).1)
                    .set_documentation(documentation.take());
            }
            None => {}
        }
    }
    Ok(builder)
}

/// Documents the column of a table or foreign table `name` reaches, and checks
/// that a view, materialized view or composite type has the column it names.
fn comment_on_column<D: ParserDialect>(
    mut builder: ParserDBBuilder<D>,
    name: ObjectName,
    documentation: Option<String>,
    if_exists: bool,
) -> Result<ParserDBBuilder<D>, Error> {
    require_static_object_name(&name)?;
    let mut relation = name;
    let column = match relation.0.pop() {
        Some(ObjectNamePart::Identifier(column)) if !relation.0.is_empty() => column,
        part => {
            return Err(Error::UnqualifiedCommentColumn {
                column_name: part
                    .as_ref()
                    .and_then(ObjectNamePart::as_ident)
                    .map(|ident| builder.variant().stored_name(ident))
                    .unwrap_or_default(),
            });
        }
    };
    require_named_in_catalog(&mut relation, ObjectKind::Table, builder.catalog_name())?;
    let Some((kind, schema)) = reached(&builder, &relation, ObjectKind::Table, if_exists)? else {
        return Ok(builder);
    };
    match kind {
        ObjectKind::Table | ObjectKind::ForeignTable => {}
        ObjectKind::View | ObjectKind::MaterializedView => {
            views::require_exposed_column(&builder, &relation, &column)?;
            return Ok(builder);
        }
        ObjectKind::Type => {
            object_name_last_identifier(&relation).map_or(Ok(()), |composite| {
                user_defined_types::require_composite_attribute(
                    &builder, composite, schema, &column, &relation,
                )
            })?;
            return Ok(builder);
        }
        other => return Err(kind_mismatch(&builder, &relation, ObjectKind::Table, other)),
    }

    let table = builder.resolve_table_object_name(&relation)?;
    let case = builder.identifier_case();
    let position = builder
        .columns()
        .iter()
        .position(|(candidate, _, _)| {
            table.is_some_and(|table| {
                core::ptr::addr_eq(TableAttribute::table(candidate.as_ref()), table)
            }) && case.identifiers_match(
                candidate.column_name(),
                candidate.column_name_is_quoted(),
                &column.value,
                column.quote_style.is_some(),
            )
        })
        .ok_or_else(|| {
            LookupError::ColumnNotFound {
                table_name: builder.variant().stored_object_name(&relation),
                column_name: builder.variant().stored_name(&column),
                site: crate::errors::ColumnLookupSite::Relation,
            }
        })?;
    Arc::make_mut(builder.columns_mut().metadata_at_mut(position).1)
        .set_documentation(documentation);
    Ok(builder)
}

/// Documents the constraint answering to `name` of the table or foreign
/// table `relation` reaches.
fn comment_on_constraint<D: ParserDialect>(
    mut builder: ParserDBBuilder<D>,
    mut relation: ObjectName,
    name: &ObjectName,
    documentation: Option<String>,
    if_exists: bool,
) -> Result<ParserDBBuilder<D>, Error> {
    require_static_object_name(name)?;
    require_named_in_catalog(&mut relation, ObjectKind::Table, builder.catalog_name())?;
    let Some((kind, _)) = reached(&builder, &relation, ObjectKind::Table, if_exists)? else {
        return Ok(builder);
    };
    if matches!(kind, ObjectKind::Index | ObjectKind::UniqueIndex | ObjectKind::Type) {
        return Err(Error::RelationKindMismatch {
            object_name: builder.variant().stored_object_name_last(&relation),
            expected_kind: ObjectKind::Table,
            actual_kind: kind,
            context: RelationKindContext::Open,
        });
    }
    let table = builder.resolve_table_object_name(&relation)?.map(core::ptr::from_ref);
    let case = builder.identifier_case();
    let constraint = object_name_last_identifier(name);
    let located = constraint.zip(table).and_then(|(constraint, table)| {
        let position = builder
            .tables()
            .position(|(stored, _, _)| core::ptr::addr_eq(stored.as_ref(), table))?;
        let (stored, metadata, _) = &builder.table_at(position);
        constraint_names::located_key(
            stored,
            metadata.recorded_constraint_names(),
            constraint,
            case,
        )
        .map(|slot| (position, slot))
    });
    let Some((position, slot)) = located else {
        if if_exists {
            return Ok(builder);
        }
        return Err(Error::CommentConstraintNotFound {
            table_name: builder.variant().stored_object_name_last(&relation),
            constraint_name: constraint
                .map(|constraint| builder.variant().stored_name(constraint))
                .unwrap_or_default(),
        });
    };
    Arc::make_mut(builder.tables_mut().metadata_at_mut(position).1)
        .document_constraint(slot, documentation);
    Ok(builder)
}

/// Documents the one routine `name` reaches among those `routine` takes.
fn comment_on_routine<D: ParserDialect>(
    mut builder: ParserDBBuilder<D>,
    mut name: ObjectName,
    routine: RoutineKeyword,
    documentation: Option<String>,
    if_exists: bool,
    arrays: &TypeArrays,
) -> Result<ParserDBBuilder<D>, Error> {
    require_named_in_catalog(&mut name, ObjectKind::Function, builder.catalog_name())?;
    let signature = FunctionDesc { name, args: None };
    let procedure = routine == RoutineKeyword::Procedure;
    let position = match ParserDB::functions_named(&builder, &signature, arrays, routine)?[..] {
        [position] => position,
        [] if if_exists => return Ok(builder),
        [] => {
            if let Some(schema_name) =
                missing_schema::missing_schema_name(&builder, &signature.name)
            {
                return Err(Error::SchemaNotFound { schema_name });
            }
            return Err(Error::CommentRoutineNotFound {
                routine_name: builder.variant().stored_object_name(&signature.name),
                procedure,
            });
        }
        _ => {
            return Err(Error::AmbiguousCommentRoutine {
                routine_name: builder.variant().stored_object_name(&signature.name),
                procedure,
            });
        }
    };
    Arc::make_mut(builder.functions_mut().metadata_at_mut(position).1)
        .set_documentation(documentation);
    Ok(builder)
}

/// The kind of relation a name reaches and the schema holding it.
type Reached<'name> = (ObjectKind, (&'name str, bool));

/// The relation `name` reaches, or `None` for a relation nothing holds under
/// `IF EXISTS`.
fn reached<'name, D: ParserDialect>(
    builder: &'name ParserDBBuilder<D>,
    name: &'name ObjectName,
    expected: ObjectKind,
    if_exists: bool,
) -> Result<Option<Reached<'name>>, Error> {
    match builder.relation_reached(name) {
        Some(reached) => Ok(Some(reached)),
        None if if_exists => Ok(None),
        None => {
            if let Some(schema_name) = super::missing_schema::missing_schema_name(builder, name) {
                return Err(Error::SchemaNotFound { schema_name });
            }
            Err(Error::RelationNotFound {
                object_kind: expected,
                object_name: builder.variant().stored_object_name(name),
                drop_statement: false,
            })
        }
    }
}

fn kind_mismatch<D: ParserDialect>(
    builder: &ParserDBBuilder<D>,
    name: &ObjectName,
    expected: ObjectKind,
    actual: ObjectKind,
) -> Error {
    Error::RelationKindMismatch {
        object_name: builder.variant().stored_object_name_last(name),
        expected_kind: expected,
        actual_kind: actual,
        context: crate::errors::RelationKindContext::Statement,
    }
}
