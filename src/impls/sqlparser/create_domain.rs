//! Implementation of the `DomainLike` trait for sqlparser's `CreateDomain`
//! type.

use alloc::string::ToString;

use ref_cast::RefCast;
use sqlparser::ast::{CreateDomain, DataType, Expr, ObjectName, TableConstraint};

use crate::{
    errors::{LookupError, ObjectKind},
    impls::ParserDialect,
    structs::{IdentifierCase, Node, ParserDB, WrittenCall},
    traits::{DatabaseLike, DomainLike, Metadata},
    utils::{
        identifier_resolution::stored_identifier,
        object_name::{object_name_identifiers, object_name_last_part, qualifier_of},
        postgres_types::names_catalog_type,
    },
};

/// The schema a domain stored without a qualifier lives in.
const DEFAULT_SCHEMA: &str = "public";

impl<D: ParserDialect> Metadata for Node<CreateDomain, D> {
    /// The calls of the domain's default and checks and the collation its
    /// `COLLATE` named, bound when it was written.
    type Meta = crate::structs::metadata::DomainMetadata<D>;
}

/// Ingestion qualifies `name` with the schema the domain landed in, leaving
/// it bare for the default schema, so both parts are read as stored.
impl<D: ParserDialect> DomainLike for Node<CreateDomain, D> {
    type DB = ParserDB<D>;

    fn domain_doc<'db>(&self, database: &'db Self::DB) -> Result<Option<&'db str>, LookupError> {
        Ok(database
            .domain_metadata(self)
            .ok_or_else(|| ObjectKind::Domain.not_in_database(self.name()))?
            .documentation())
    }

    fn constraints<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<
        impl Iterator<Item = impl crate::traits::DomainConstraintLike<DB = Self::DB>> + 'db,
        LookupError,
    > {
        database
            .domain_metadata(self)
            .ok_or_else(|| ObjectKind::Domain.not_in_database(self.name()))?;
        Ok(self.constraints.iter().enumerate().filter_map(|(position, constraint)| {
            match constraint {
                TableConstraint::Check(check) => {
                    check.name.as_ref().map(|name| {
                        DomainConstraint {
                            domain: self,
                            position,
                            name: &name.value,
                            expression: &check.expr,
                        }
                    })
                }
                _ => None,
            }
        }))
    }

    fn expression_bindings<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<Option<crate::structs::ExpressionBindings<'db, Self::DB>>, LookupError> {
        let metadata = database
            .domain_metadata(self)
            .ok_or_else(|| ObjectKind::Domain.not_in_database(self.name()))?;
        let expressions = self
            .default
            .iter()
            .map(|expression| (expression, crate::structs::ExpressionScope::Empty))
            .chain(self.check_expressions().map(|expression| {
                (expression, crate::structs::ExpressionScope::DomainValue(&self.data_type))
            }));
        database
            .kept_bindings(database.domain_operations(self), || {
                database.stored_expression_bindings(self, metadata.calls(), expressions)
            })
            .map(Some)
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
    fn data_type<'db>(&'db self, _database: &'db Self::DB) -> &'db Node<DataType, D> {
        Node::ref_cast(&self.data_type)
    }

    #[inline]
    fn default_expression(&self) -> Option<&Expr> {
        self.default.as_ref()
    }

    #[inline]
    fn check_expressions(&self) -> impl Iterator<Item = &Expr> {
        self.constraints.iter().filter_map(|constraint| {
            match constraint {
                TableConstraint::Check(check) => Some(check.expr.as_ref()),
                _ => None,
            }
        })
    }

    /// The calls of the default and every check are bound in one record, so
    /// a call is counted from the start of the domain's node.
    fn functions_reached_by<'db, 'call>(
        &'db self,
        call: impl Into<WrittenCall<'call>>,
        database: &'db Self::DB,
    ) -> Result<impl Iterator<Item = &'db <Self::DB as DatabaseLike>::Function> + 'db, LookupError>
    {
        let call = call.into();
        database
            .domain_metadata(self)
            .ok_or_else(|| ObjectKind::Domain.not_in_database(self.name()))?
            .calls()
            .reached_by(self, call)
            .ok_or_else(|| LookupError::CallNotInExpression { call: call.to_string() })
    }
}

/// A named check borrowed from its domain declaration.
struct DomainConstraint<'domain, D> {
    /// The domain owning the check.
    domain: &'domain Node<CreateDomain, D>,
    /// The check's position in the domain declaration.
    position: usize,
    /// The written or PostgreSQL-generated stored name.
    name: &'domain str,
    /// The condition checked against each domain value.
    expression: &'domain Expr,
}

impl<D: ParserDialect> crate::traits::DomainConstraintLike for DomainConstraint<'_, D> {
    type DB = ParserDB<D>;

    fn name(&self) -> &str {
        self.name
    }

    fn expression(&self) -> &Expr {
        self.expression
    }

    fn constraint_doc<'db>(
        &self,
        database: &'db Self::DB,
    ) -> Result<Option<&'db str>, LookupError> {
        Ok(database
            .domain_metadata(self.domain)
            .ok_or_else(|| ObjectKind::Domain.not_in_database(self.domain.name()))?
            .constraint_documentation(self.position))
    }
}

/// Whether `domain` lives in the schema `schema` names, under `case`.
pub(crate) fn domain_in_schema<D: ParserDialect>(
    domain: &Node<CreateDomain, D>,
    (schema, schema_quoted): (&str, bool),
    case: IdentifierCase,
) -> bool {
    let (stored, stored_quoted) = domain
        .schema()
        .map_or((DEFAULT_SCHEMA, false), |stored| (stored, domain.schema_is_quoted()));
    case.identifiers_match(stored, stored_quoted, schema, schema_quoted)
}

/// Whether `domain` is called `name`, under `case`.
pub(crate) fn domain_named<D: ParserDialect>(
    domain: &Node<CreateDomain, D>,
    (name, name_quoted): (&str, bool),
    case: IdentifierCase,
) -> bool {
    case.identifiers_match(domain.name(), domain.name_is_quoted(), name, name_quoted)
}

/// The domain a type name stored in the schema names.
///
/// Ingestion rewrites every type name reaching a domain to the qualifier of
/// that domain, as it does for every other stored reference, so the name is
/// read under `case` with no search path, and a bare name names the default
/// schema. A bare name of a type `pg_catalog` holds reaches that catalog type,
/// and ingestion writes `public` out for a domain of such a name, so a bare
/// one never reaches a domain.
pub(crate) fn bound_domain<'a, D: ParserDialect>(
    domains: impl IntoIterator<Item = &'a Node<CreateDomain, D>>,
    reference: &ObjectName,
    case: IdentifierCase,
) -> Option<&'a Node<CreateDomain, D>> {
    let (schema, name) = object_name_identifiers(reference).ok()?;
    let name = (name.value.as_str(), name.quote_style.is_some());
    let schema = match schema {
        Some(schema) => (schema.value.as_str(), schema.quote_style.is_some()),
        None if names_catalog_type(&stored_identifier(name.0, name.1)) => return None,
        None => (DEFAULT_SCHEMA, false),
    };
    domains
        .into_iter()
        .find(|domain| domain_named(domain, name, case) && domain_in_schema(domain, schema, case))
}
