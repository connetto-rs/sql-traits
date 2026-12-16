//! The owner's own privilege entry on a table, view or sequence, and the
//! grants a table owner change hands over, as PostgreSQL's `aclnewowner`
//! renames the old owner on the table.

use alloc::{sync::Arc, vec, vec::Vec};

use sqlparser::ast::{
    CreateTable, Grant, GrantObjects, Grantee, GranteeName, Ident, ObjectName, ObjectNamePart,
    Owner, Revoke,
};

use super::{
    ParserDBBuilder, StoredTable, grantee_role_ident,
    grantors::grantor_ident,
    rename_grantee,
    sequences::resolve_sequence,
    stored_role_name,
    views::{materialized_view_position, plain_view_position},
};
use crate::{
    impls::{ParserDialect, grantees_match, schema_matches_table},
    structs::{Node, RevokedPrivilege, generic_db::Stored},
};

/// Takes the privileges `revoke` names from the owner's entry on each table,
/// view, materialized view and sequence it reaches that one of its grantees
/// owns.
pub(super) fn revoke<D: ParserDialect>(builder: &mut ParserDBBuilder<D>, revoke: &Revoke) {
    // Ownership confers the grant option, so the owner keeps it.
    if revoke.grant_option_for {
        return;
    }
    let names_owner = |owner: Option<&str>| {
        owner.is_some_and(|owner| revoke.grantees.iter().any(|grantee| names_role(grantee, owner)))
    };
    let reached: Vec<StoredTable> = match &revoke.objects {
        Some(GrantObjects::Tables(names)) => {
            names
                .iter()
                .filter_map(|name| builder.resolve_table_object_name(name).ok().flatten())
                .map(StoredTable::of)
                .collect()
        }
        Some(GrantObjects::AllTablesInSchema { schemas }) => {
            builder
                .tables()
                .map(|(table, _, _)| table.as_ref())
                .filter(|table| schemas.iter().any(|schema| schema_matches_table(schema, *table)))
                .map(StoredTable::of)
                .collect()
        }
        _ => Vec::new(),
    };
    for stored in &reached {
        for (_, metadata, _) in builder.stored_table_metadata_mut(stored) {
            if names_owner(metadata.owner()) {
                Arc::make_mut(metadata).revoke_owner_privileges(&revoke.privileges);
            }
        }
    }

    for objects in builder.per_object_targets(revoke.objects.clone()) {
        let (names, relation_list) = match objects {
            Some(GrantObjects::Tables(names)) => (names, true),
            Some(GrantObjects::Sequences(names)) => (names, false),
            _ => continue,
        };
        for name in &names {
            if let Some(position) = sequence_position(builder, name) {
                if names_owner(builder.sequences()[position].0.authorization_owner()) {
                    builder.sequences_mut().edit_at(position, |(sequence, _)| {
                        Arc::make_mut(sequence).revoke_owner_privileges(&revoke.privileges);
                    });
                }
                continue;
            }
            if !relation_list {
                continue;
            }
            let metadata = if let Some(position) = plain_view_position(builder, name) {
                builder.views_mut().metadata_at_mut(position).1
            } else if let Some(position) = materialized_view_position(builder, name) {
                builder.materialized_views_mut().metadata_at_mut(position).1
            } else {
                continue;
            };
            if names_owner(metadata.owner()) {
                Arc::make_mut(metadata).revoke_owner_privileges(&revoke.privileges);
            }
        }
    }
}

/// The position among the stored sequences of the one `name` reaches.
fn sequence_position<D: ParserDialect>(
    builder: &ParserDBBuilder<D>,
    name: &ObjectName,
) -> Option<usize> {
    let sequence = resolve_sequence(builder, name).ok()??;
    builder.sequences().iter().position(|(held, _)| core::ptr::addr_eq(held.as_ref(), sequence))
}

/// Hands every grant on `handed` naming `previous`, as grantee or grantor, to
/// `next`.
pub(super) fn change_owner<D: ParserDialect>(
    builder: &mut ParserDBBuilder<D>,
    handed: &Node<CreateTable, D>,
    previous: &str,
    next: &Owner,
) {
    let table = StoredTable::of(handed);
    let on_table = |grant: &Grant| {
        matches!(
            &grant.objects,
            Some(GrantObjects::Tables(names)) if names.iter().any(|name| table.named_by(name))
        )
    };
    let handover = Handover::new(previous, next);
    builder.table_grants_mut().edit_each(|grants| handover.apply(grants, on_table));
    builder.column_grants_mut().edit_each(|grants| handover.apply(grants, on_table));
}

/// Hands every revocation on a table naming its old owner `previous`, as
/// grantee or grantor, to `next`.
pub(super) fn hand_over_revocations(
    revocations: &mut Vec<RevokedPrivilege>,
    previous: &str,
    next: &Owner,
) {
    let next = owner_ident(next);
    let next_name = stored_role_name(&next);
    for revoked in revocations.iter_mut() {
        if names_role(revoked.grantee(), previous) {
            rename_grantee(revoked.grantee_mut(), &next);
        }
        let granted_by = revoked.granted_by_mut();
        if granted_by.as_deref() == Some(previous) {
            *granted_by = Some(next_name.clone());
        }
    }
    super::revocations::deduplicate(revocations);
}

/// One owner change of one object.
pub(super) struct Handover<'a> {
    /// The canonical name of the old owner.
    previous: &'a str,
    /// The new owner, as a grantee would spell it.
    next: Ident,
    /// The new owner as a grantor, `None` for a session principal, which
    /// names no role the input spells.
    next_grantor: Option<Ident>,
}

impl<'a> Handover<'a> {
    /// The change handing the object from `previous` to `next`.
    pub(super) fn new(previous: &'a str, next: &Owner) -> Self {
        let next_grantor = match next {
            Owner::Ident(ident) => Some(grantor_ident(&stored_role_name(ident))),
            Owner::CurrentUser | Owner::CurrentRole | Owner::SessionUser => None,
        };
        Self { previous, next: owner_ident(next), next_grantor }
    }

    /// Rewrites each grant of one store on the object changing hands, those
    /// `on` holds, that names the old owner. Every stored grant names one
    /// object.
    pub(super) fn apply<D: ParserDialect>(
        &self,
        grants: &mut [Stored<Node<Grant, D>>],
        on: impl Fn(&Grant) -> bool,
    ) {
        for (grant, _) in grants {
            let names_previous =
                grant.grantees.iter().any(|grantee| names_role(grantee, self.previous))
                    || grant
                        .granted_by
                        .as_ref()
                        .is_some_and(|grantor| stored_role_name(grantor) == self.previous);
            if names_previous && on(grant) {
                *grant = Arc::new(Node::new(self.handed_over(grant)));
            }
        }
    }

    /// `grant` with the old owner renamed to the new one.
    fn handed_over(&self, grant: &Grant) -> Grant {
        let mut grantees: Vec<Grantee> = Vec::with_capacity(grant.grantees.len());
        for grantee in &grant.grantees {
            let grantee = if names_role(grantee, self.previous) {
                Grantee {
                    name: Some(GranteeName::ObjectName(ObjectName(vec![
                        ObjectNamePart::Identifier(self.next.clone()),
                    ]))),
                    ..grantee.clone()
                }
            } else {
                grantee.clone()
            };
            if !grantees.iter().any(|kept| grantees_match(kept, &grantee)) {
                grantees.push(grantee);
            }
        }
        let granted_by = match &grant.granted_by {
            Some(grantor) if stored_role_name(grantor) == self.previous => {
                self.next_grantor.clone()
            }
            other => other.clone(),
        };
        Grant { grantees, granted_by, ..grant.clone() }
    }
}

/// Whether `grantee` names the role stored as `role`.
fn names_role(grantee: &Grantee, role: &str) -> bool {
    grantee_role_ident(grantee).is_some_and(|ident| stored_role_name(ident) == role)
}

/// The identifier a grant spells `owner` with. The session principals keep
/// their keyword, which names no role the schema declares.
fn owner_ident(owner: &Owner) -> Ident {
    match owner {
        Owner::Ident(ident) => ident.clone(),
        Owner::CurrentUser => Ident::new("CURRENT_USER"),
        Owner::CurrentRole => Ident::new("CURRENT_ROLE"),
        Owner::SessionUser => Ident::new("SESSION_USER"),
    }
}
