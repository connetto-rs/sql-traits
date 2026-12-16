//! Recording and dropping sequences.
//!
//! Every rule here was measured against PostgreSQL 18.4 in Docker rather than
//! read from documentation.
//!
//! A sequence takes its name from the pool tables, views, materialized views
//! and indexes of its schema share, and lands where a table would, in the
//! schema it names, in the first schema on the search path the input creates,
//! or in `pg_temp` when declared `TEMP`. `IF NOT EXISTS` skips whatever
//! relation holds the name, before `OWNED BY` is looked at.
//!
//! `OWNED BY` ties the sequence to a column of a table or of a plain view in
//! the sequence's own schema, and the sequence leaves when that column or its
//! relation does. The tie is kept by identity, so renaming either keeps it.
//!
//! Sequence privileges belong to the creator, independently of `OWNED BY`.
//!
//! PostgreSQL also creates a sequence for every `serial` column and every
//! identity column a statement declares, named `<table>_<column>_seq` and
//! numbered when that name is taken, in the table's schema and owned by the
//! column. A column copied from a `LIKE` source or a parent brings none. An
//! identity sequence follows its column's type and cannot be dropped on its
//! own.
//!
//! A serial column is stored the way PostgreSQL stores it, as its integer type
//! kept `NOT NULL` with a default drawing from its sequence. A column default
//! naming a sequence as a `regclass` constant, such as `nextval('s')`, is
//! bound to the sequence when created and draws from it. Dropping the
//! sequence, or whatever owns it, is refused while such a default remains,
//! and `CASCADE` removes the default.

use alloc::{
    boxed::Box,
    collections::{BTreeMap, BTreeSet},
    string::{String, ToString},
    sync::Arc,
    vec::Vec,
};
use core::ops::ControlFlow;

use sqlparser::{
    ast::{
        CastKind, ColumnDef, ColumnOption, ColumnOptionDef, CreateTable, DataType, Expr, Function,
        FunctionArg, FunctionArgExpr, FunctionArgumentList, FunctionArguments, Grant, GrantObjects,
        Ident, ObjectName, ObjectNamePart, Owner, SequenceOptions, TypedString, Value,
        ValueWithSpan,
    },
    dialect::PostgreSqlDialect,
    parser::Parser,
    tokenizer::Token,
};

use super::{
    Creator, DefaultPrivilegeKind, ParserDB, ParserDBBuilder, SchemaQualifier, StoredTable,
    domains, generated_names, object_name_last_identifier, object_name_matches_resolved_identity,
    place_relation, relation_name_holder, require_named_in_catalog, schema_qualifiers_match,
    stored_ident, table_owner::Handover, type_arrays::TypeArrays, user_defined_types::TypeDrop,
    views,
};
use crate::{
    errors::{Error, ObjectKind},
    impls::{ParserDialect, SqlparserDialect, serial_sequence_type},
    structs::{
        ColumnIdentity, Node, Sequence, SequenceParameters, SequenceType, StoredSequenceOwner,
        TableAttribute, TargetName, generic_db::Stored, metadata::SequenceMetadata,
    },
    traits::{ColumnLike, DatabaseLike, SequenceLike, SequenceOrigin},
    utils::{
        identifier_resolution::{MAX_NAME_BYTES, clipped, identifiers_match, stored_identifier},
        object_name::{
            object_name_identifiers, qualifier_of, require_static_object_name,
            resolve_sequence_on_search_path_in_iter, stored_sequence_key, stored_table_key,
            target_name_of_idents,
        },
        walk::{walk_expressions, walk_expressions_mut},
    },
};

/// Records a `CREATE SEQUENCE`, under the defaults of the role `creator`
/// names.
///
/// # Errors
///
/// Refuses a name another relation in the schema already holds unless the
/// statement wrote `IF NOT EXISTS`, a schema the input never creates, a
/// temporary sequence outside the temporary schema, parameters PostgreSQL
/// refuses with [`Error::InvalidSequenceParameters`], and every `OWNED BY`
/// the errors of [`resolve_owner`] name.
pub(super) fn create_sequence<D: ParserDialect>(
    mut builder: ParserDBBuilder<D>,
    temporary: bool,
    if_not_exists: bool,
    mut name: ObjectName,
    options: Vec<SequenceOptions>,
    creator: Creator<'_>,
    documentation: Option<String>,
) -> Result<ParserDBBuilder<D>, Error> {
    require_named_in_catalog(&mut name, ObjectKind::Sequence, builder.catalog_name())?;
    place_relation(&builder, &mut name, temporary, ObjectKind::Sequence, creator.role())?;
    // The name is known to be static and non-empty here, so it ends in an
    // identifier.
    let name_ident = object_name_last_identifier(&name)
        .ok_or(Error::UnnamedObject { object_kind: ObjectKind::Sequence })?;
    let schema = qualifier_of(&name).named();

    // A sequence takes a shell of its name over, filling the type name.
    super::user_defined_types::take_over_shell(&mut builder, name_ident, schema);

    let relation = relation_name_holder(&builder, name_ident, schema, None);
    if relation.is_some() && if_not_exists {
        return Ok(builder);
    }
    // PostgreSQL reads the options before it creates the relation, so their
    // refusal comes ahead of a name another relation holds.
    let parameters = SequenceParameters::from_options(&options).map_err(|reason| {
        Error::InvalidSequenceParameters {
            sequence_name: builder.variant().stored_name(name_ident),
            reason,
            identity: false,
        }
    })?;
    // PostgreSQL refuses a sequence a name of the type pool, `IF NOT EXISTS` or
    // not.
    if let Some(conflicting_kind) =
        relation.or_else(|| domains::domain_or_user_type_holder(&builder, name_ident, schema))
    {
        return Err(Error::RelationNameAlreadyTaken {
            object_kind: ObjectKind::Sequence,
            conflicting_kind,
            object_name: builder.variant().stored_name(name_ident),
            type_collision: relation.is_none(),
        });
    }

    let mut owner = None;
    let mut kept = Vec::with_capacity(options.len());
    for option in options {
        match option {
            SequenceOptions::OwnedBy(Some(owner_name)) => {
                owner = Some(resolve_owner(&builder, &owner_name, name_ident, schema)?);
            }
            SequenceOptions::OwnedBy(None) => {}
            other => kept.push(other),
        }
    }

    let owner_privileges = creator.owner_privileges(
        DefaultPrivilegeKind::Sequences,
        schema,
        builder.identifier_case(),
    );
    let sequence = Sequence::new(
        (name_ident.value.clone(), name_ident.quote_style.is_some()),
        schema.map(|(value, quoted)| (value.to_string(), quoted)),
        kept,
        parameters,
        owner,
        (creator.owner(), owner_privileges),
        SequenceOrigin::Declared,
    );
    let mut metadata = SequenceMetadata::default();
    metadata.set_documentation(documentation);
    let builder = builder.add_sequence(Arc::new(Node::new(sequence)), metadata);
    Ok(creator.grant(
        builder,
        DefaultPrivilegeKind::Sequences,
        &GrantObjects::Sequences(vec![name]),
    ))
}

/// Resolves the column an `OWNED BY` names, through the search path, into the
/// identity that keeps owning the sequence.
///
/// PostgreSQL looks the relation up first, then checks its kind, then that it
/// shares the sequence's schema, and only then looks for the column, which is
/// the order the refusals here come in.
///
/// # Errors
///
/// Returns [`Error::InvalidSequenceOwner`] for a name carrying no relation
/// before the column, [`Error::RelationNotFoundForSequenceOwner`] for a
/// relation nothing holds, [`Error::SequenceOwnerKindUnsupported`] for a
/// relation that is neither a table nor a plain view,
/// [`Error::SequenceOwnerInAnotherSchema`] for one outside the sequence's
/// schema, [`Error::ColumnNotFoundForSequenceOwner`] for a column the relation
/// lacks, and [`Error::UnsupportedSequenceOwner`] for a view whose columns
/// cannot be listed.
fn resolve_owner<D: ParserDialect>(
    builder: &ParserDBBuilder<D>,
    owner: &ObjectName,
    sequence: &Ident,
    sequence_schema: SchemaQualifier<'_>,
) -> Result<StoredSequenceOwner, Error> {
    require_static_object_name(owner)?;
    let sequence_name = || builder.variant().stored_name(sequence);
    // A static name ends in an identifier, so this refuses only a name with
    // no relation before the column.
    let Some((ObjectNamePart::Identifier(column), relation_parts)) =
        owner.0.split_last().filter(|(_, relation_parts)| !relation_parts.is_empty())
    else {
        return Err(Error::InvalidSequenceOwner {
            sequence_name: sequence_name(),
            owner: builder.variant().stored_object_name(owner),
        });
    };
    let mut relation = ObjectName(relation_parts.to_vec());
    require_named_in_catalog(&mut relation, ObjectKind::Table, builder.catalog_name())?;
    let relation_name = || builder.variant().stored_object_name_last(&relation);

    let Some((kind, relation_schema)) = builder.relation_reached(&relation) else {
        if let Some(schema_name) = super::missing_schema::missing_schema_name(builder, &relation) {
            return Err(Error::SchemaNotFound { schema_name });
        }
        return Err(Error::RelationNotFoundForSequenceOwner {
            relation_name: builder.variant().stored_object_name(&relation),
            sequence_name: sequence_name(),
        });
    };
    if !matches!(kind, ObjectKind::Table | ObjectKind::View) {
        return Err(Error::SequenceOwnerKindUnsupported {
            sequence_name: sequence_name(),
            relation_name: relation_name(),
            relation_kind: kind,
        });
    }
    let case = builder.identifier_case();
    if !schema_qualifiers_match(builder.namespaces(), Some(relation_schema), sequence_schema, case)
    {
        return Err(Error::SequenceOwnerInAnotherSchema {
            sequence_name: sequence_name(),
            relation_name: relation_name(),
        });
    }
    let column_not_found = || {
        Error::ColumnNotFoundForSequenceOwner {
            column_name: builder.variant().stored_name(column),
            relation_name: relation_name(),
            sequence_name: sequence_name(),
        }
    };

    if kind == ObjectKind::Table {
        return builder
            .resolve_table_object_name(&relation)?
            .and_then(|table| {
                builder.columns().iter().find(|(candidate, _, _)| {
                    core::ptr::addr_eq(TableAttribute::table(candidate.as_ref()), table)
                        && case.identifiers_match(
                            candidate.column_name(),
                            candidate.column_name_is_quoted(),
                            &column.value,
                            column.quote_style.is_some(),
                        )
                })
            })
            .map(|(_, _, identity)| StoredSequenceOwner::Column(*identity))
            .ok_or_else(column_not_found);
    }

    let (view, identity) = builder
        .resolve_view_object_name(&relation)?
        .and_then(|view| {
            builder
                .views()
                .iter()
                .find(|(candidate, _, _)| core::ptr::addr_eq(candidate.as_ref(), view))
                .map(|(candidate, _, identity)| (candidate.as_ref(), *identity))
        })
        .ok_or_else(column_not_found)?;
    let (names, enumerable) = views::output_names(builder, view.declaration())?;
    match names.iter().position(|(name, quoted)| {
        case.identifiers_match(name, *quoted, &column.value, column.quote_style.is_some())
    }) {
        Some(ordinal) => Ok(StoredSequenceOwner::ViewColumn { view: identity, ordinal }),
        None if enumerable => Err(column_not_found()),
        None => {
            Err(Error::UnsupportedSequenceOwner {
                sequence_name: sequence_name(),
                owner: builder.variant().stored_object_name(owner),
            })
        }
    }
}

/// Resolves a written sequence name through the session's path, the first
/// schema holding the name under any relation kind ending the walk.
pub(super) fn resolve_sequence<'builder, D: ParserDialect>(
    builder: &'builder ParserDBBuilder<D>,
    name: &ObjectName,
) -> Result<Option<&'builder Node<Sequence, D>>, Error> {
    let (schema_ident, name_ident) = object_name_identifiers(name)?;
    let case = builder.identifier_case();
    resolve_sequence_on_search_path_in_iter(
        builder.variant(),
        builder.namespaces(),
        builder.sequences().iter().map(|(sequence, _)| sequence.as_ref()),
        &target_name_of_idents(schema_ident, name_ident),
        || builder.search_path(),
        case,
        |key| builder.relation_key_is_held(key, case),
    )
    .map_err(Error::from)
}

/// Whether a written relation name reaches a sequence through the session's
/// path.
pub(super) fn holds_sequence<D: ParserDialect>(
    builder: &ParserDBBuilder<D>,
    name: &ObjectName,
) -> bool {
    resolve_sequence(builder, name).ok().flatten().is_some()
}

/// Returns the authorization owner of the sequence a written name reaches.
pub(super) fn authorization_owner<'b, D: ParserDialect>(
    builder: &'b ParserDBBuilder<D>,
    name: &ObjectName,
) -> Option<&'b str> {
    resolve_sequence(builder, name).ok()??.authorization_owner()
}

/// Transfers the sequences attached to a table to its authorization owner.
pub(super) fn change_table_owner<D: ParserDialect>(
    builder: &mut ParserDBBuilder<D>,
    name: &ObjectName,
    next: &Owner,
) {
    let Some(table) = builder.resolve_table_object_name(name).ok().flatten().map(StoredTable::of)
    else {
        return;
    };
    change_owner(builder, next, |builder, owner| {
        let StoredSequenceOwner::Column(identity) = owner else {
            return false;
        };
        builder.columns().iter().any(|(column, _, held)| {
            *held == identity
                && table.matches(
                    TableAttribute::<Node<CreateTable, D>, _>::table(column.as_ref()),
                    builder.identifier_case(),
                )
        })
    });
}

/// Transfers attached sequences and their grants to a relation's new owner.
pub(super) fn change_owner<D: ParserDialect>(
    builder: &mut ParserDBBuilder<D>,
    next: &Owner,
    attached: impl Fn(&ParserDBBuilder<D>, StoredSequenceOwner) -> bool,
) {
    let next_name = match next {
        Owner::Ident(ident) => Some(super::stored_role_name(ident)),
        Owner::CurrentRole | Owner::CurrentUser | Owner::SessionUser => None,
    };
    for index in 0..builder.sequences().len() {
        let sequence = &builder.sequences()[index].0;
        if sequence.authorization_owner() == next_name.as_deref()
            || !sequence.stored_owner().is_some_and(|owner| attached(builder, owner))
        {
            continue;
        }
        {
            let sequence = Arc::clone(sequence);
            if let Some(previous) = sequence.authorization_owner() {
                builder.table_grants_mut().edit_each(|grants| {
                    Handover::new(previous, next).apply(grants, |grant| {
                        matches!(
                            &grant.objects,
                            Some(GrantObjects::Tables(names) | GrantObjects::Sequences(names))
                                if names.iter().any(|name| names_sequence_identity(name, &sequence))
                        )
                    });
                });
            }
        }
        builder.sequences_mut().edit_at(index, |(sequence, _)| {
            Arc::make_mut(sequence).set_authorization_owner(next_name.clone());
        });
    }
}

/// Drops the sequences a `DROP SEQUENCE` names.
///
/// Returns the builder alongside the identities and functions the views a
/// `CASCADE` takes, each dropped row type with its stored array, read before
/// the removal.
///
/// # Errors
///
/// Returns [`Error::RelationKindMismatch`] for a name another relation kind
/// holds, [`Error::RelationNotFound`] for a name nothing holds unless the
/// statement wrote `IF EXISTS`, [`Error::SequenceRequiredByColumn`] for the
/// sequence of an identity column, and [`Error::RelationHasDependents`] when
/// a view reads the sequence and the statement wrote no `CASCADE`.
pub(super) fn drop_sequences<D: ParserDialect>(
    mut builder: ParserDBBuilder<D>,
    names: &[ObjectName],
    if_exists: bool,
    cascade: bool,
    arrays: &mut Arc<TypeArrays>,
) -> Result<(ParserDBBuilder<D>, TypeDrop<D>), Error> {
    let mut drop = TypeDrop::default();
    for name in names {
        if object_name_last_identifier(name).is_none() {
            return Err(Error::UnnamedObject { object_kind: ObjectKind::Sequence });
        }

        let doomed = resolve_sequence(&builder, name)?.and_then(|found| {
            builder
                .sequences()
                .iter()
                .map(|(stored, _)| stored)
                .find(|stored| core::ptr::addr_eq(stored.as_ref(), found))
                .cloned()
        });
        if let Some(doomed) = doomed {
            refuse_dropping_identity_sequence(&builder, &doomed)?;
            let key = stored_sequence_key(
                builder.namespaces(),
                doomed.as_ref(),
                builder.identifier_case(),
            );
            if cascade {
                let taken = views::remove_dependent_views(&mut builder, &key, arrays);
                drop.types.extend(taken.types);
                drop.functions.extend(taken.functions);
            } else {
                views::refuse_dependent_views(&builder, &key, ObjectKind::Sequence, &key)?;
            }
            forget(&mut builder, alloc::vec![doomed]);
            // A view the cascade took may have owned other sequences.
            drop_orphaned_sequences(&mut builder);
            continue;
        }

        match builder.relation_reached(name).map(|(kind, _)| kind) {
            Some(actual_kind) => {
                return Err(Error::RelationKindMismatch {
                    object_name: builder.variant().stored_object_name_last(name),
                    expected_kind: ObjectKind::Sequence,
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
                    object_kind: ObjectKind::Sequence,
                    object_name: builder.variant().stored_object_name_last(name),
                    drop_statement: true,
                });
            }
            None => {}
        }
    }
    Ok((builder, drop))
}

/// Drops every sequence stored in a schema `DROP SCHEMA ... CASCADE` drops.
pub(super) fn drop_sequences_in<D: ParserDialect>(
    builder: &mut ParserDBBuilder<D>,
    schema_name: &str,
    schema_quoted: bool,
) {
    let case = builder.identifier_case();
    let doomed: Vec<Arc<Node<Sequence, D>>> = builder
        .sequences()
        .iter()
        .map(|(sequence, _)| sequence)
        .filter(|sequence| {
            let stored = sequence
                .sequence_schema()
                .map(|stored| (stored, sequence.sequence_schema_is_quoted()));
            schema_qualifiers_match(
                builder.namespaces(),
                stored,
                Some((schema_name, schema_quoted)),
                case,
            )
        })
        .cloned()
        .collect();
    forget(builder, doomed);
}

/// Drops every sequence whose owning column or view is gone.
///
/// Called wherever a table, a column or a view leaves, after the stores are
/// back in shape, since a rebuilt table drops its columns and adds them again
/// under the identities they held.
pub(super) fn drop_orphaned_sequences<D: ParserDialect>(builder: &mut ParserDBBuilder<D>) {
    if builder.sequences().iter().all(|(sequence, _)| sequence.stored_owner().is_none()) {
        return;
    }
    let columns: BTreeSet<_> = builder.columns().iter().map(|(_, _, identity)| *identity).collect();
    let views: BTreeSet<_> = builder.views().iter().map(|(_, _, identity)| *identity).collect();
    let doomed: Vec<Arc<Node<Sequence, D>>> = builder
        .sequences()
        .iter()
        .map(|(sequence, _)| sequence)
        .filter(|sequence| {
            match sequence.stored_owner() {
                None => false,
                Some(StoredSequenceOwner::Column(column)) => !columns.contains(&column),
                Some(StoredSequenceOwner::ViewColumn { view, .. }) => !views.contains(&view),
            }
        })
        .cloned()
        .collect();
    forget(builder, doomed);
}

/// Refuses dropping the sequence of an identity column on its own, which
/// PostgreSQL refuses even under `CASCADE`.
///
/// # Errors
///
/// Returns [`Error::SequenceRequiredByColumn`] for such a sequence.
fn refuse_dropping_identity_sequence<D: ParserDialect>(
    builder: &ParserDBBuilder<D>,
    sequence: &Node<Sequence, D>,
) -> Result<(), Error> {
    if let (SequenceOrigin::Identity, Some(StoredSequenceOwner::Column(identity))) =
        (sequence.origin(), sequence.stored_owner())
        && let Some((column, _, _)) =
            builder.columns().iter().find(|(_, _, held)| *held == identity)
    {
        let table = TableAttribute::table(column.as_ref());
        return Err(Error::SequenceRequiredByColumn {
            sequence_name: builder
                .variant()
                .stored_spelling(sequence.sequence_name(), sequence.sequence_name_is_quoted())
                .into(),
            sequence_schema: sequence_schema_for_error(builder, sequence).map(Into::into),
            table_name: builder.variant().stored_object_name_last(&table.name).into(),
            table_schema: views::relation_schema_for_error(
                builder,
                &stored_table_key(builder.namespaces(), table, builder.identifier_case()),
            )
            .map(Into::into),
            column_name: builder.variant().stored_name(&column.attribute().name).into(),
        });
    }
    Ok(())
}

/// The schema PostgreSQL prints before the name of `sequence`, none when the
/// search path reaches it by its bare name.
///
/// The sequence may already be gone from the builder, so its own schema
/// reaches it wherever it stands on the path, and a schema before it holding
/// another relation of that name hides it.
fn sequence_schema_for_error<D: ParserDialect>(
    builder: &ParserDBBuilder<D>,
    sequence: &Node<Sequence, D>,
) -> Option<String> {
    let key = stored_sequence_key(builder.namespaces(), sequence, builder.identifier_case());
    let name = Ident::with_quote('"', key.name.as_str());
    let visible = builder
        .namespaces()
        .relation_search_path(|| builder.search_path())
        .find_map(|(schema, quoted)| {
            if identifiers_match(schema, quoted, &key.schema, true) {
                Some(true)
            } else {
                relation_name_holder(builder, &name, Some((schema, quoted)), None).map(|_| false)
            }
        })
        .unwrap_or(false);
    (!visible).then_some(key.schema)
}

/// Joins a table name, a column name and a label the way PostgreSQL's
/// `makeObjectName` does, cutting the longer of the two names a byte at a
/// time until the whole fits in [`MAX_NAME_BYTES`].
fn object_name(table: &str, column: &str, label: &str) -> String {
    let available = MAX_NAME_BYTES.saturating_sub(label.len() + 2);
    let (mut table_bytes, mut column_bytes) = (table.len(), column.len());
    while table_bytes + column_bytes > available {
        if table_bytes > column_bytes {
            table_bytes -= 1;
        } else {
            column_bytes -= 1;
        }
    }
    format!("{}_{}_{label}", clipped(table, table_bytes), clipped(column, column_bytes))
}

/// A sequence PostgreSQL creates for a column a statement declares, named
/// before the statement runs.
pub(super) struct ColumnSequence {
    /// The column as the statement declared it.
    column: Ident,
    /// Whether a serial type or an identity calls for the sequence.
    origin: SequenceOrigin,
    /// The `AS` type and the identity's own options.
    options: Vec<SequenceOptions>,
    /// The name chosen for it.
    name: String,
}

/// What a column declaration calls for, if PostgreSQL creates a sequence for
/// it: an identity, or else a serial type.
fn column_sequence_request(column: &ColumnDef) -> Option<(SequenceOrigin, Vec<SequenceOptions>)> {
    let identity = column.options.iter().find_map(|option| {
        match &option.option {
            ColumnOption::Generated { generation_expr: None, sequence_options, .. } => {
                Some(sequence_options)
            }
            _ => None,
        }
    });
    if let Some(sequence_options) = identity {
        let mut options = alloc::vec![SequenceOptions::DataType(column.data_type.clone())];
        options.extend(sequence_options.iter().flatten().cloned());
        return Some((SequenceOrigin::Identity, options));
    }
    let data_type = serial_sequence_type(&column.data_type)?;
    Some((SequenceOrigin::Serial, alloc::vec![SequenceOptions::DataType(data_type)]))
}

/// Names the sequences PostgreSQL creates for the columns a statement declares
/// on `table`, a `serial` type or an identity each calling for one.
///
/// PostgreSQL names each `<table>_<column>_seq`, cut to fit, and numbers the
/// label when a relation of the schema already holds the name. It names them
/// all before creating any, so two columns of one statement may arrive at the
/// same name, which [`create_column_sequences`] then refuses. Only PostgreSQL
/// creates such sequences.
pub(super) fn plan_column_sequences<'column, D: ParserDialect>(
    builder: &ParserDBBuilder<D>,
    table: &StoredTable,
    columns: impl IntoIterator<Item = &'column ColumnDef>,
) -> Vec<ColumnSequence> {
    if builder.variant() != SqlparserDialect::PostgreSql {
        return Vec::new();
    }
    let schema = table.schema.as_deref().map(|schema| (schema, table.schema_quoted));
    let table_name = stored_identifier(&table.name, table.name_quoted);
    columns
        .into_iter()
        .filter_map(|column| {
            let (origin, options) = column_sequence_request(column)?;
            let column_name =
                stored_identifier(&column.name.value, column.name.quote_style.is_some());
            let (table_name, column_name) = (table_name.as_ref(), column_name.as_ref());
            // Each pass that finds the name taken found a relation holding it,
            // so the passes end before the relations do.
            let name = (0..=builder.relation_count())
                .map(|pass| {
                    let label =
                        if pass == 0 { "seq".to_string() } else { alloc::format!("seq{pass}") };
                    object_name(table_name, column_name, &label)
                })
                .find(|candidate| {
                    relation_name_holder(
                        builder,
                        &Ident::with_quote('"', candidate.as_str()),
                        schema,
                        None,
                    )
                    .is_none()
                })?;
            Some(ColumnSequence { column: column.name.clone(), origin, options, name })
        })
        .collect()
}

/// Gives each serial column among `columns` that `planned` names a sequence
/// of `table` for the integer type and `NOT NULL` PostgreSQL stores it as,
/// with a default drawing from that sequence in place of the type.
pub(super) fn spell_out_serials<'column>(
    planned: &[ColumnSequence],
    table: &StoredTable,
    columns: impl IntoIterator<Item = &'column mut ColumnDef>,
) {
    for column in columns {
        let Some(integer) = serial_sequence_type(&column.data_type) else {
            continue;
        };
        let Some(planned) = planned.iter().find(|planned| {
            planned.origin == SequenceOrigin::Serial && planned.column == column.name
        }) else {
            continue;
        };
        let quoted = !generated_names::bare_spelling(&planned.name);
        let mut target = TargetName::new(&planned.name, quoted);
        if let Some(schema) = table.schema.as_deref() {
            target = target.with_schema(schema, table.schema_quoted);
        }
        column.data_type = integer;
        if !column.options.iter().any(|option| matches!(option.option, ColumnOption::NotNull)) {
            column.options.push(ColumnOptionDef { name: None, option: ColumnOption::NotNull });
        }
        column.options.push(ColumnOptionDef {
            name: None,
            option: ColumnOption::Default(nextval(target.to_string())),
        });
    }
}

/// Sequences created for columns of a table not stored yet, each beside its
/// column and known by the address the store holds it at.
pub(super) struct UnownedSequences(Vec<(Ident, *const Sequence)>);

/// Records the sequences [`plan_column_sequences`] named, before the columns
/// they serve land, under the defaults of the role `creator` names, handing
/// each back beside its column for [`own_column_sequences`].
///
/// # Errors
///
/// Returns [`Error::RelationNameAlreadyTaken`] when a relation took a planned
/// name meanwhile, another sequence of the same statement included, or when a
/// domain holds it, which PostgreSQL refuses rather than numbering past, and
/// [`Error::InvalidSequenceParameters`] for an identity whose column type or
/// options PostgreSQL refuses.
pub(super) fn create_column_sequences<D: ParserDialect>(
    mut builder: ParserDBBuilder<D>,
    table: &StoredTable,
    planned: Vec<ColumnSequence>,
    creator: Creator<'_>,
) -> Result<(ParserDBBuilder<D>, UnownedSequences), Error> {
    let schema = table.schema.as_ref().map(|schema| (schema.clone(), table.schema_quoted));
    let mut created = Vec::with_capacity(planned.len());
    for ColumnSequence { column, origin, options, name } in planned {
        let qualifier = schema.as_ref().map(|(schema, quoted)| (schema.as_str(), *quoted));
        if let Some(conflicting_kind) = domains::relation_or_domain_holder(
            &builder,
            &Ident::with_quote('"', name.as_str()),
            qualifier,
        ) {
            return Err(Error::RelationNameAlreadyTaken {
                object_kind: ObjectKind::Sequence,
                conflicting_kind,
                type_collision: super::relation_name_holder(
                    &builder,
                    &Ident::with_quote('"', name.as_str()),
                    qualifier,
                    None,
                )
                .is_none(),
                object_name: name,
            });
        }
        let quoted = !generated_names::bare_spelling(&name);
        let granted = ObjectName::from(
            schema
                .iter()
                .map(|(schema, quoted)| stored_ident(schema, *quoted))
                .chain([stored_ident(&name, quoted)])
                .collect::<Vec<_>>(),
        );
        let parameters = SequenceParameters::from_options(&options).map_err(|reason| {
            Error::InvalidSequenceParameters {
                sequence_name: name.clone(),
                reason,
                identity: origin == SequenceOrigin::Identity,
            }
        })?;
        let owner_privileges = creator.owner_privileges(
            DefaultPrivilegeKind::Sequences,
            qualifier,
            builder.identifier_case(),
        );
        let sequence = Arc::new(Node::new(Sequence::new(
            (name, quoted),
            schema.clone(),
            options,
            parameters,
            None,
            (creator.owner(), owner_privileges),
            origin,
        )));
        created.push((column, Arc::as_ptr(&sequence).cast()));
        builder = builder.add_sequence(sequence, SequenceMetadata::default());
        builder = creator.grant(
            builder,
            DefaultPrivilegeKind::Sequences,
            &GrantObjects::Sequences(vec![granted]),
        );
    }
    Ok((builder, UnownedSequences(created)))
}

/// Ties each sequence [`create_column_sequences`] recorded to its column of
/// `table`, which holds the columns by now.
pub(super) fn own_column_sequences<D: ParserDialect>(
    builder: &mut ParserDBBuilder<D>,
    table: &StoredTable,
    UnownedSequences(created): UnownedSequences,
) {
    if created.is_empty() {
        return;
    }
    let case = builder.identifier_case();
    let owners: Vec<(*const Sequence, ColumnIdentity)> = builder
        .columns()
        .iter()
        .filter(|(column, _, _)| {
            table.matches(TableAttribute::<Node<CreateTable, D>, _>::table(column.as_ref()), case)
        })
        .filter_map(|(column, _, identity)| {
            created
                .iter()
                .find(|(declared, _)| {
                    case.identifiers_match(
                        column.column_name(),
                        column.column_name_is_quoted(),
                        &declared.value,
                        declared.quote_style.is_some(),
                    )
                })
                .map(|(_, sequence)| (*sequence, *identity))
        })
        .collect();
    for position in 0..builder.sequences().len() {
        let address = Arc::as_ptr(&builder.sequences()[position].0);
        if let Some((_, identity)) =
            owners.iter().find(|(owned, _)| core::ptr::addr_eq(*owned, address))
        {
            builder.sequences_mut().edit_at(position, |(sequence, _)| {
                Arc::make_mut(sequence).set_owner(StoredSequenceOwner::Column(*identity));
            });
        }
    }
}

/// Gives every identity sequence the type its column holds now, which
/// PostgreSQL carries over whenever the column's type changes.
///
/// A serial sequence keeps the type it was created with.
///
/// # Errors
///
/// Returns [`Error::InvalidSequenceParameters`] when the new type is not one
/// a sequence counts in, or cannot hold a value the sequence keeps.
pub(super) fn follow_identity_types<D: ParserDialect>(
    builder: &mut ParserDBBuilder<D>,
) -> Result<(), Error> {
    if builder.sequences().iter().all(|(sequence, _)| sequence.origin() != SequenceOrigin::Identity)
    {
        return Ok(());
    }
    let types: BTreeMap<_, _> = builder
        .columns()
        .iter()
        .map(|(column, _, identity)| (*identity, &column.attribute().data_type))
        .collect();
    let changed: Vec<(usize, DataType)> = builder
        .sequences()
        .iter()
        .enumerate()
        .filter_map(|(position, (sequence, _))| {
            let (SequenceOrigin::Identity, Some(StoredSequenceOwner::Column(identity))) =
                (sequence.origin(), sequence.stored_owner())
            else {
                return None;
            };
            let data_type = *types.get(&identity)?;
            // An identity sequence is created with its `AS` type first.
            let current = matches!(
                sequence.written_options().first(),
                Some(SequenceOptions::DataType(current)) if current == data_type
            );
            (!current).then(|| (position, data_type.clone()))
        })
        .collect();
    let dialect = builder.variant();
    for (position, data_type) in changed {
        builder.sequences_mut().edit_at(position, |(sequence, _)| {
            let sequence = Arc::make_mut(sequence);
            sequence.set_data_type(data_type).map_err(|reason| {
                Error::InvalidSequenceParameters {
                    sequence_name: dialect.stored_spelling(
                        sequence.sequence_name(),
                        sequence.sequence_name_is_quoted(),
                    ),
                    reason,
                    identity: true,
                }
            })
        })?;
    }
    Ok(())
}

/// Removes the `doomed` sequences and takes them out of every grant naming
/// them, dropping a grant left naming nothing.
///
/// A grant's names were bound to the relation they reached when it ran, so a
/// name is compared against a sequence's stored identity, as a dropped table's
/// grants are.
fn forget<D: ParserDialect>(builder: &mut ParserDBBuilder<D>, doomed: Vec<Arc<Node<Sequence, D>>>) {
    if doomed.is_empty() {
        return;
    }
    builder
        .sequences_mut()
        .retain(|(sequence, _)| !doomed.iter().any(|dead| Arc::ptr_eq(dead, sequence)));

    let names_doomed =
        |name: &ObjectName| doomed.iter().any(|sequence| names_sequence_identity(name, sequence));
    let forget_in = |grants: &mut super::super::Store<Stored<Node<Grant, D>>>| {
        grants.retain_mut(|(grant, _)| {
            if let Some(GrantObjects::Sequences(names) | GrantObjects::Tables(names)) =
                &grant.objects
                && names.iter().any(names_doomed)
                && let Some(GrantObjects::Sequences(names) | GrantObjects::Tables(names)) =
                    &mut Arc::make_mut(grant).objects
            {
                names.retain(|name| !names_doomed(name));
                return !names.is_empty();
            }
            true
        });
    };
    forget_in(builder.table_grants_mut());
    forget_in(builder.column_grants_mut());
    builder.record_dropped_sequences(doomed);
}

/// Whether a name bound when it was written names `sequence`.
fn names_sequence_identity<D: ParserDialect>(
    name: &ObjectName,
    sequence: &Node<Sequence, D>,
) -> bool {
    object_name_matches_resolved_identity(
        name,
        sequence.sequence_name(),
        sequence.sequence_name_is_quoted(),
        sequence.sequence_schema(),
        sequence.sequence_schema_is_quoted(),
    )
}

/// The functions that read a bare string literal as their first argument as a
/// `regclass` constant.
const SEQUENCE_FUNCTIONS: [&str; 3] = ["nextval", "currval", "setval"];

/// Whether `name` calls one of `functions`, bare or qualified by
/// `pg_catalog`.
fn calls_catalog_function(name: &ObjectName, functions: &[&str]) -> bool {
    let is = |ident: &Ident, name: &str| {
        identifiers_match(&ident.value, ident.quote_style.is_some(), name, false)
    };
    let function = match name.0.as_slice() {
        [ObjectNamePart::Identifier(function)] => function,
        [ObjectNamePart::Identifier(schema), ObjectNamePart::Identifier(function)]
            if is(schema, "pg_catalog") =>
        {
            function
        }
        _ => return false,
    };
    functions.iter().any(|candidate| is(function, candidate))
}

/// Expands to the text of the `regclass` constant the node `$expr` itself
/// writes, bound by `ref` or `ref mut`, a `text` cast excepted since
/// PostgreSQL resolves that per call.
macro_rules! regclass_constant_in {
    ($expr:expr, $($binding:tt)+) => {{
        macro_rules! literal {
            ($place:expr) => {
                match $place {
                    Expr::Value(ValueWithSpan {
                        value: Value::SingleQuotedString($($binding)+ text),
                        ..
                    }) => Some(text),
                    _ => None,
                }
            };
        }
        match $expr {
            Expr::Cast { expr: $($binding)+ cast, data_type: DataType::Regclass, .. } => {
                literal!(**cast)
            }
            Expr::TypedString(TypedString {
                data_type: DataType::Regclass,
                value: ValueWithSpan { value: Value::SingleQuotedString($($binding)+ text), .. },
                ..
            }) => Some(text),
            Expr::Function($($binding)+ function)
                if calls_catalog_function(&function.name, &SEQUENCE_FUNCTIONS) =>
            {
                match function.args {
                    FunctionArguments::List($($binding)+ list) => match list.args[..] {
                        [FunctionArg::Unnamed(FunctionArgExpr::Expr($($binding)+ first)), ..] => {
                            literal!(*first)
                        }
                        _ => None,
                    },
                    _ => None,
                }
            }
            _ => None,
        }
    }};
}

/// The text of the `regclass` constant `expr` itself writes.
fn regclass_constant(expr: &Expr) -> Option<&str> {
    regclass_constant_in!(*expr, ref).map(String::as_str)
}

/// [`regclass_constant`], to rewrite in place.
fn regclass_constant_mut(expr: &mut Expr) -> Option<&mut String> {
    regclass_constant_in!(*expr, ref mut)
}

/// The text of the `regclass` constant the `nextval` call `expr` itself
/// writes draws from.
fn nextval_constant(expr: &Expr) -> Option<&str> {
    let Expr::Function(Function { name, args: FunctionArguments::List(list), .. }) = expr else {
        return None;
    };
    match list.args.as_slice() {
        [FunctionArg::Unnamed(FunctionArgExpr::Expr(argument))]
            if calls_catalog_function(name, &["nextval"]) =>
        {
            match argument {
                Expr::Value(ValueWithSpan { value: Value::SingleQuotedString(text), .. }) => {
                    Some(text)
                }
                Expr::Cast { .. } | Expr::TypedString(_) => regclass_constant(argument),
                _ => None,
            }
        }
        _ => None,
    }
}

/// Reads a `regclass` constant as PostgreSQL does, blanks trimmed and at most
/// this database's name before the schema.
fn regclass_name<D: ParserDialect>(
    builder: &ParserDBBuilder<D>,
    text: &str,
) -> Result<ObjectName, Vec<String>> {
    let mut parser =
        Parser::new(&PostgreSqlDialect {}).try_with_sql(text).map_err(|_| Vec::new())?;
    let mut name = parser.parse_object_name(false).map_err(|_| Vec::new())?;
    if parser.peek_token().token != Token::EOF {
        return Err(Vec::new());
    }
    require_named_in_catalog(&mut name, ObjectKind::Sequence, builder.catalog_name())
        .map_err(|_| builder.variant().stored_object_name_parts(&name))?;
    Ok(name)
}

/// The text of a `regclass` constant bound to `sequence`.
fn bound_regclass<D: ParserDialect>(sequence: &Node<Sequence, D>) -> String {
    let mut target = TargetName::new(sequence.sequence_name(), sequence.sequence_name_is_quoted());
    if let Some(schema) = sequence.sequence_schema() {
        target = target.with_schema(schema, sequence.sequence_schema_is_quoted());
    }
    target.to_string()
}

/// `nextval('<sequence>'::regclass)`, the default a serial column stands for.
fn nextval(sequence: String) -> Expr {
    let argument = Expr::Cast {
        kind: CastKind::DoubleColon,
        expr: Box::new(Expr::Value(Value::SingleQuotedString(sequence).with_empty_span())),
        data_type: DataType::Regclass,
        format: None,
    };
    Expr::Function(Function {
        name: ObjectName::from(alloc::vec![Ident::new("nextval")]),
        uses_odbc_syntax: false,
        parameters: FunctionArguments::None,
        args: FunctionArguments::List(FunctionArgumentList {
            duplicate_treatment: None,
            args: alloc::vec![FunctionArg::Unnamed(FunctionArgExpr::Expr(argument))],
            clauses: Vec::new(),
        }),
        filter: None,
        null_treatment: None,
        over: None,
        within_group: Vec::new(),
        keep: None,
    })
}

/// Binds every `regclass` constant reaching a sequence in a default to that
/// sequence, as PostgreSQL does when the default is created.
///
/// # Errors
///
/// Returns [`Error::InvalidRelationNameForDefault`] for a constant that is no
/// relation name, and [`Error::RelationNotFoundForDefault`] for one reaching
/// nothing.
pub(super) fn bind_default<D: ParserDialect>(
    builder: &ParserDBBuilder<D>,
    table_name: &StoredTable,
    column_name: &Ident,
    default: &mut Expr,
) -> Result<(), Error> {
    if builder.variant() != SqlparserDialect::PostgreSql {
        return Ok(());
    }
    let refusal = walk_expressions_mut(default, |node| {
        let Some(text) = regclass_constant_mut(node) else {
            return ControlFlow::Continue(());
        };
        let name = match regclass_name(builder, text) {
            Ok(name) => name,
            Err(name_parts) => {
                return ControlFlow::Break(Error::InvalidRelationNameForDefault {
                    relation_name: text.clone(),
                    table_name: builder
                        .variant()
                        .stored_spelling(&table_name.name, table_name.name_quoted),
                    column_name: builder.variant().stored_name(column_name),
                    name_parts,
                });
            }
        };
        match resolve_sequence(builder, &name) {
            Ok(Some(sequence)) => *text = bound_regclass(sequence),
            Ok(None) if builder.relation_reached(&name).is_some() => {}
            Ok(None) => {
                return ControlFlow::Break(Error::RelationNotFoundForDefault {
                    relation_name: builder.variant().stored_object_name(&name),
                    table_name: builder
                        .variant()
                        .stored_spelling(&table_name.name, table_name.name_quoted),
                    column_name: builder.variant().stored_name(column_name),
                });
            }
            Err(error) => return ControlFlow::Break(error),
        }
        ControlFlow::Continue(())
    });
    match refusal {
        ControlFlow::Break(error) => Err(error),
        ControlFlow::Continue(()) => Ok(()),
    }
}

/// [`bind_default`] for every default `columns` declare.
///
/// # Errors
///
/// Returns the first refusal [`bind_default`] meets.
pub(super) fn bind_column_defaults<'column, D: ParserDialect>(
    builder: &ParserDBBuilder<D>,
    table_name: &StoredTable,
    columns: impl IntoIterator<Item = &'column mut ColumnDef>,
) -> Result<(), Error> {
    for ColumnDef { name, options, .. } in columns {
        for option in options {
            if let ColumnOption::Default(default) = &mut option.option {
                bind_default(builder, table_name, name, default)?;
            }
        }
    }
    Ok(())
}

/// The sequence among `sequences` a default names through a bound `regclass`
/// constant.
fn drawn_by_default<'sequence, D: ParserDialect>(
    default: &Expr,
    sequences: &'sequence [Arc<Node<Sequence, D>>],
) -> Option<&'sequence Node<Sequence, D>> {
    let found = walk_expressions(default, |node| {
        let named = regclass_constant(node).and_then(|text| TargetName::parse(text).ok()).and_then(
            |target| sequences.iter().find(|sequence| names_by_target(&target, sequence)),
        );
        match named {
            Some(sequence) => ControlFlow::Break(sequence.as_ref()),
            None => ControlFlow::Continue(()),
        }
    });
    match found {
        ControlFlow::Break(sequence) => Some(sequence),
        ControlFlow::Continue(()) => None,
    }
}

/// Whether a bound name read back as `target` names `sequence`.
fn names_by_target<D: ParserDialect>(
    target: &TargetName<'_>,
    sequence: &Node<Sequence, D>,
) -> bool {
    identifiers_match(
        target.name(),
        target.name_is_quoted(),
        sequence.sequence_name(),
        sequence.sequence_name_is_quoted(),
    ) && match (target.schema(), sequence.sequence_schema()) {
        (None, None) => true,
        (Some(written), Some(stored)) => {
            identifiers_match(
                written,
                target.schema_is_quoted(),
                stored,
                sequence.sequence_schema_is_quoted(),
            )
        }
        _ => false,
    }
}

/// The sequence among `sequences` a default of `column` names.
fn drawn_by_column<'sequence, D: ParserDialect>(
    column: &ColumnDef,
    sequences: &'sequence [Arc<Node<Sequence, D>>],
) -> Option<&'sequence Node<Sequence, D>> {
    column.options.iter().find_map(|option| {
        match &option.option {
            ColumnOption::Default(default) => drawn_by_default(default, sequences),
            _ => None,
        }
    })
}

impl<D: ParserDialect> ParserDB<D> {
    /// Whether `column` holds an integer type and a default drawing from a
    /// sequence `column` owns, the shape PostgreSQL stores a serial column in.
    pub(crate) fn draws_from_owned_sequence(
        &self,
        column: &TableAttribute<Node<CreateTable, D>, ColumnDef>,
    ) -> bool {
        let declared = column.attribute();
        if SequenceType::of(&declared.data_type).is_none() {
            return false;
        }
        let Some(identity) = self.column_identity(column) else {
            return false;
        };
        let owned = |target: &TargetName<'_>| {
            self.sequences().any(|sequence| {
                sequence.stored_owner() == Some(StoredSequenceOwner::Column(identity))
                    && names_by_target(target, sequence)
            })
        };
        declared.options.iter().any(|option| {
            let ColumnOption::Default(default) = &option.option else {
                return false;
            };
            walk_expressions(default, |node| {
                if regclass_constant(node)
                    .and_then(|text| TargetName::parse(text).ok())
                    .is_some_and(|target| owned(&target))
                {
                    ControlFlow::Break(())
                } else {
                    ControlFlow::Continue(())
                }
            })
            .is_break()
        })
    }

    /// The sequences `default` calls `nextval` on, each once, in the order
    /// it first calls them.
    pub(crate) fn sequences_drawn_by(&self, default: &Expr) -> Vec<&Node<Sequence, D>> {
        let mut drawn: Vec<&Node<Sequence, D>> = Vec::new();
        if self.dialect().variant() != SqlparserDialect::PostgreSql {
            return drawn;
        }
        let _ = walk_expressions(default, |node| {
            if let Some(target) =
                nextval_constant(node).and_then(|text| TargetName::parse(text).ok())
                && let Some(sequence) =
                    self.sequences().find(|sequence| names_by_target(&target, sequence))
                && !drawn.iter().any(|held| core::ptr::addr_eq(*held, sequence))
            {
                drawn.push(sequence);
            }
            ControlFlow::<()>::Continue(())
        });
        drawn
    }
}

/// Refuses, or under `cascade` removes, the column defaults left drawing from
/// the sequences dropped since the last call.
///
/// # Errors
///
/// Returns [`Error::SequenceUsedByDefault`] for the first such default when
/// `cascade` is false.
pub(super) fn settle_dropped_sequences<D: ParserDialect>(
    mut builder: ParserDBBuilder<D>,
    cascade: bool,
) -> Result<ParserDBBuilder<D>, Error> {
    let dropped = builder.take_dropped_sequences();
    if dropped.is_empty() || builder.variant() != SqlparserDialect::PostgreSql {
        return Ok(builder);
    }
    let case = builder.identifier_case();
    let mut drawing: Vec<(StoredTable, Vec<Ident>)> = Vec::new();
    for (column, _, _) in builder.columns() {
        let Some(sequence) = drawn_by_column(column.attribute(), &dropped) else {
            continue;
        };
        let table = TableAttribute::table(column.as_ref());
        if !cascade {
            return Err(Error::SequenceUsedByDefault {
                sequence_name: builder
                    .variant()
                    .stored_spelling(sequence.sequence_name(), sequence.sequence_name_is_quoted()),
                sequence_schema: sequence_schema_for_error(&builder, sequence),
                table_name: builder.variant().stored_object_name_last(&table.name),
                column_name: builder.variant().stored_name(&column.attribute().name),
            });
        }
        let name = column.attribute().name.clone();
        match drawing.iter_mut().find(|(held, _)| held.matches(table, case)) {
            Some((_, columns)) => columns.push(name),
            None => drawing.push((StoredTable::of(table), alloc::vec![name])),
        }
    }
    for (table, columns) in drawing {
        builder = ParserDB::replace_table_node(builder, &table, |_, node| {
            for column in node.columns.iter_mut().filter(|column| columns.contains(&column.name)) {
                column.options.retain(|option| {
                    !matches!(
                        &option.option,
                        ColumnOption::Default(default) if drawn_by_default(default, &dropped).is_some()
                    )
                });
            }
            Ok(())
        })?;
    }
    Ok(builder)
}

/// Moves every sequence stored in schema `from` to `to`, carrying along the
/// column defaults drawing from each, the grants on each and the definitions
/// reading each, as a schema rename does.
///
/// # Errors
///
/// Returns the refusals rebuilding a table or rewriting a definition meets.
pub(super) fn move_sequences<D: ParserDialect>(
    mut builder: ParserDBBuilder<D>,
    from: (&str, bool),
    to: (&str, bool),
) -> Result<ParserDBBuilder<D>, Error> {
    let case = builder.identifier_case();
    let moving: Vec<(String, bool)> = builder
        .sequences()
        .iter()
        .filter(|(sequence, _)| {
            let stored = sequence
                .sequence_schema()
                .map(|schema| (schema, sequence.sequence_schema_is_quoted()));
            schema_qualifiers_match(builder.namespaces(), stored, Some(from), case)
        })
        .map(|(sequence, _)| {
            (sequence.sequence_name().to_string(), sequence.sequence_name_is_quoted())
        })
        .collect();
    for (name, quoted) in moving {
        if let Some(position) = stored_position(&builder, Some(from), (&name, quoted)) {
            builder = move_sequence(builder, position, to)?;
        }
    }
    Ok(builder)
}

/// The position of the sequence stored as `name` in `schema`.
pub(super) fn stored_position<D: ParserDialect>(
    builder: &ParserDBBuilder<D>,
    schema: Option<(&str, bool)>,
    name: (&str, bool),
) -> Option<usize> {
    let case = builder.identifier_case();
    let sequences = builder.sequences();
    sequences.positions_named(name.0).into_iter().find(|&position| {
        let sequence = &sequences[position].0;
        let stored =
            sequence.sequence_schema().map(|stored| (stored, sequence.sequence_schema_is_quoted()));
        case.identifiers_match(
            sequence.sequence_name(),
            sequence.sequence_name_is_quoted(),
            name.0,
            name.1,
        ) && schema_qualifiers_match(builder.namespaces(), stored, schema, case)
    })
}

/// Moves one sequence and follows its defaults, grants and readers.
pub(super) fn move_sequence<D: ParserDialect>(
    mut builder: ParserDBBuilder<D>,
    position: usize,
    to: (&str, bool),
) -> Result<ParserDBBuilder<D>, Error> {
    let previous = Arc::clone(&builder.sequences()[position].0);
    let key =
        stored_sequence_key(builder.namespaces(), previous.as_ref(), builder.identifier_case());
    let readers = super::view_rewrites::readers(&builder, &[&key]);
    let mut moved = (*previous).clone();
    moved.set_schema(to.0.to_string(), to.1);
    let bound = bound_regclass(&moved);
    let name = ObjectName::from(alloc::vec![
        stored_ident(to.0, to.1),
        stored_ident(moved.sequence_name(), moved.sequence_name_is_quoted()),
    ]);
    builder.sequences_mut().edit_at(position, |(sequence, _)| *sequence = Arc::new(moved));

    let drawing: Vec<StoredTable> = builder
            .tables()
            .map(|(table, _, _)| table.as_ref())
            .filter(|table| {
                table.columns.iter().any(|column| {
                    column.options.iter().any(|option| {
                        matches!(&option.option, ColumnOption::Default(default)
                            if drawn_by_default(default, core::slice::from_ref(&previous)).is_some())
                    })
                })
            })
            .map(StoredTable::of)
            .collect();
    for table in &drawing {
        builder = ParserDB::replace_table_node(builder, table, |_, node| {
            for column in &mut node.columns {
                for option in &mut column.options {
                    if let ColumnOption::Default(default) = &mut option.option {
                        redirect_regclass(default, &previous, &bound);
                    }
                }
            }
            Ok(())
        })?;
    }

    builder.table_grants_mut().edit_each(|grants| redirect_grants(grants, &previous, &name));
    builder.column_grants_mut().edit_each(|grants| redirect_grants(grants, &previous, &name));
    if let Some(readers) = readers {
        super::view_rewrites::follow_renames(
            &mut builder,
            readers,
            &[super::view_rewrites::Rename::Relation { key, to: name }],
        )?;
    }
    Ok(builder)
}

/// Points every `regclass` constant in `default` naming `previous` at
/// `bound`.
fn redirect_regclass<D: ParserDialect>(
    default: &mut Expr,
    previous: &Node<Sequence, D>,
    bound: &str,
) {
    let _ = walk_expressions_mut(default, |node| {
        if let Some(text) = regclass_constant_mut(node)
            && TargetName::parse(text).is_ok_and(|target| names_by_target(&target, previous))
        {
            *text = bound.to_string();
        }
        ControlFlow::<()>::Continue(())
    });
}

/// Points every grant naming `previous` at `name`. A grant names one object.
fn redirect_grants<D: ParserDialect>(
    grants: &mut [Stored<Node<Grant, D>>],
    previous: &Node<Sequence, D>,
    name: &ObjectName,
) {
    let names_previous =
        |names: &[ObjectName]| names.iter().any(|named| names_sequence_identity(named, previous));
    for (grant, _) in grants {
        let redirected = match &grant.objects {
            Some(GrantObjects::Sequences(names)) if names_previous(names) => {
                GrantObjects::Sequences(alloc::vec![name.clone()])
            }
            Some(GrantObjects::Tables(names)) if names_previous(names) => {
                GrantObjects::Tables(alloc::vec![name.clone()])
            }
            _ => continue,
        };
        Arc::make_mut(grant).objects = Some(redirected);
    }
}
