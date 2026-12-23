//! Implementation of the `UserDefinedTypeLike` trait for the stored
//! `UserDefinedType` node, and the resolver that reads a bound type name
//! back to the type it reached.

use sqlparser::ast::{CreateExtension, DataType};

use super::data_type::composite_fields;
use crate::{
    errors::{LookupError, ObjectKind},
    structs::{IdentifierCase, ParserDB, UserDefinedType, metadata::UserDefinedTypeMetadata},
    traits::{
        Enumeration, EnumerationKind, EnumerationMember, Metadata, StructuredField,
        UserDefinedTypeKind, UserDefinedTypeLike,
    },
    utils::object_name::{object_name_identifiers, object_name_last_part, qualifier_of},
};

/// The schema a user-defined type stored without a qualifier lives in.
const DEFAULT_SCHEMA: &str = "public";

/// Metadata of a user-defined type.
impl Metadata for UserDefinedType {
    type Meta = UserDefinedTypeMetadata;
}

impl UserDefinedTypeLike for UserDefinedType {
    type DB = ParserDB;

    fn type_doc<'db>(&self, database: &'db Self::DB) -> Result<Option<&'db str>, LookupError> {
        Ok(type_metadata(self, database)?.documentation())
    }

    fn extension<'db>(
        &self,
        database: &'db Self::DB,
    ) -> Result<Option<&'db CreateExtension>, LookupError> {
        type_metadata(self, database).map(|_| None)
    }

    #[inline]
    fn name(&self) -> &str {
        object_name_last_part(&self.name).map_or("", |(name, _)| name)
    }

    #[inline]
    fn name_is_quoted(&self) -> bool {
        object_name_last_part(&self.name).is_some_and(|(_, quoted)| quoted)
    }

    #[inline]
    fn schema(&self) -> Option<&str> {
        qualifier_of(&self.name).named().map(|(schema, _)| schema)
    }

    #[inline]
    fn schema_is_quoted(&self) -> bool {
        qualifier_of(&self.name).named().is_some_and(|(_, quoted)| quoted)
    }

    #[inline]
    fn kind(&self) -> UserDefinedTypeKind {
        match &self.representation {
            None => UserDefinedTypeKind::Shell,
            Some(representation) => {
                match representation {
                    sqlparser::ast::UserDefinedTypeRepresentation::Composite { .. } => {
                        UserDefinedTypeKind::Composite
                    }
                    sqlparser::ast::UserDefinedTypeRepresentation::Enum { .. } => {
                        UserDefinedTypeKind::Enum
                    }
                    sqlparser::ast::UserDefinedTypeRepresentation::Range { .. } => {
                        UserDefinedTypeKind::Range
                    }
                    sqlparser::ast::UserDefinedTypeRepresentation::SqlDefinition { .. } => {
                        UserDefinedTypeKind::Base
                    }
                }
            }
        }
    }

    #[inline]
    fn enumeration(&self) -> Option<Enumeration<impl Iterator<Item = EnumerationMember<'_>>>> {
        let labels = self.enum_labels()?;
        Some(Enumeration::new(
            EnumerationKind::Enum,
            None,
            labels.iter().map(|label| EnumerationMember::new(&label.value, None)),
        ))
    }

    #[inline]
    fn attributes<'db>(
        &'db self,
        database: &'db ParserDB,
    ) -> Option<impl Iterator<Item = StructuredField<'db, DataType>>> {
        composite_fields(self, database)
    }
}

/// The metadata `database` holds for `user_defined_type`.
fn type_metadata<'db>(
    user_defined_type: &UserDefinedType,
    database: &'db ParserDB,
) -> Result<&'db UserDefinedTypeMetadata, LookupError> {
    database
        .user_defined_type_metadata(user_defined_type)
        .ok_or_else(|| ObjectKind::Type.not_in_database(user_defined_type.name()))
}

/// Whether a stored user-defined type's own name is called `name`, under
/// `case`.
pub(crate) fn user_type_named(
    type_: &UserDefinedType,
    (name, name_quoted): (&str, bool),
    case: IdentifierCase,
) -> bool {
    case.identifiers_match(type_.name(), type_.name_is_quoted(), name, name_quoted)
}

/// Whether a stored user-defined type lives in the schema `schema` names,
/// under `case`.
pub(crate) fn user_type_in_schema(
    type_: &UserDefinedType,
    (schema, schema_quoted): (&str, bool),
    case: IdentifierCase,
) -> bool {
    object_name_in_schema(&type_.name, (schema, schema_quoted), case)
}

/// Whether a stored user-defined type holds the name `name` in the schema
/// `schema` names, under `case`, answered with whether the name is the
/// type's own or its multirange's.
pub(crate) fn user_type_holds(
    type_: &UserDefinedType,
    (name, name_quoted): (&str, bool),
    (schema, schema_quoted): (&str, bool),
    case: IdentifierCase,
) -> Option<bool> {
    if !user_type_in_schema(type_, (schema, schema_quoted), case) {
        return None;
    }
    if user_type_named(type_, (name, name_quoted), case) {
        return Some(false);
    }
    type_
        .multirange_name
        .as_ref()
        .is_some_and(|multirange| {
            object_name_named(multirange, (name, name_quoted), case)
                && object_name_in_schema(multirange, (schema, schema_quoted), case)
        })
        .then_some(true)
}

/// The user-defined type a bound type name stored in the schema names, or
/// `None` when the name reaches no stored type.
///
/// A range type is answered with its multirange flagged when the name is the
/// multirange's, since the multirange is not a type the schema lists of its
/// own. Ingestion rewrites every type name reaching a user-defined type to
/// that type's qualifier, as it does for every other stored reference, so a
/// bare name names the default schema.
pub(crate) fn bound_user_type<'a>(
    types: impl IntoIterator<Item = &'a UserDefinedType>,
    reference: &sqlparser::ast::ObjectName,
    case: IdentifierCase,
) -> Option<(&'a UserDefinedType, bool)> {
    let (schema, name) = object_name_identifiers(reference).ok()?;
    let name = (name.value.as_str(), name.quote_style.is_some());
    let schema = match schema {
        Some(schema) => (schema.value.as_str(), schema.quote_style.is_some()),
        None => (DEFAULT_SCHEMA, false),
    };
    for type_ in types {
        if !user_type_in_schema(type_, schema, case) {
            continue;
        }
        if user_type_named(type_, name, case) {
            return Some((type_, false));
        }
        if let Some(multirange) = &type_.multirange_name
            && object_name_named(multirange, name, case)
            && object_name_in_schema(multirange, schema, case)
        {
            return Some((type_, true));
        }
    }
    None
}

/// Whether the stored name `stored` is called `name`, under `case`.
fn object_name_named(
    stored: &sqlparser::ast::ObjectName,
    (name, name_quoted): (&str, bool),
    case: IdentifierCase,
) -> bool {
    object_name_last_part(stored).is_some_and(|(stored, stored_quoted)| {
        case.identifiers_match(stored, stored_quoted, name, name_quoted)
    })
}

/// Whether the stored name `stored` lives in the schema `schema` names, under
/// `case`, a stored name without a qualifier living in the default schema.
fn object_name_in_schema(
    stored: &sqlparser::ast::ObjectName,
    (schema, schema_quoted): (&str, bool),
    case: IdentifierCase,
) -> bool {
    match qualifier_of(stored).named() {
        Some((stored, stored_quoted)) => {
            case.identifiers_match(stored, stored_quoted, schema, schema_quoted)
        }
        None => case.identifiers_match(DEFAULT_SCHEMA, false, schema, schema_quoted),
    }
}
