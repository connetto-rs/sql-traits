//! Role memberships, from `GRANT role TO role` and from the `IN ROLE`,
//! `IN GROUP`, `ROLE`, `USER` and `ADMIN` clauses of `CREATE ROLE`, and their
//! removal by `REVOKE role FROM role`.
//!
//! PostgreSQL keeps one membership row for each granted role, member and
//! grantor. A repeated grant from the same grantor changes only the options
//! it writes, and a new row takes `ADMIN FALSE`, `SET TRUE` and the member's
//! `INHERIT` attribute at that moment for the options it leaves out.

use alloc::{string::ToString, sync::Arc, vec::Vec};
use core::mem::take;

use sqlparser::ast::{
    CascadeOption, CreateRole, GrantRole, Grantee, GranteeName, GranteesType, Ident, RevokeRole,
    RoleGrantOption, RoleGrantOptionValue, RoleOption,
};

use super::{
    AccessResolution, ParserDBBuilder, UndeclaredRoleAlteration, grantee_role_ident, idents_match,
    object_name_last_identifier, role_matches_lookup_ident,
};
use crate::{
    errors::Error,
    impls::ParserDialect,
    structs::{Node, RoleMembership, generic_db::Stored, role_membership::MembershipGrant},
    traits::RoleLike,
    utils::identifier_resolution::{is_public_pseudo_role, stored_identifier},
};

/// One of the options a membership grant carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MembershipOption {
    Admin,
    Inherit,
    Set,
}

impl MembershipOption {
    /// Reads an option name as PostgreSQL does, refusing any other name.
    fn read(name: &Ident, dialect: crate::impls::SqlparserDialect) -> Result<Self, Error> {
        match stored_identifier(&name.value, name.quote_style.is_some()).as_ref() {
            "admin" => Ok(Self::Admin),
            "inherit" => Ok(Self::Inherit),
            "set" => Ok(Self::Set),
            _ => Err(Error::UnrecognizedRoleOption { option: dialect.stored_name(name) }),
        }
    }
}

/// The options one grant writes, each `None` when the grant leaves it out.
#[derive(Debug, Clone, Copy, Default)]
struct WrittenOptions {
    admin: Option<bool>,
    inherit: Option<bool>,
    set: Option<bool>,
}

impl WrittenOptions {
    /// The options of the `ADMIN` clause of `CREATE ROLE`.
    const ADMIN: Self = Self { admin: Some(true), inherit: None, set: None };

    /// Reads the `WITH` list of `GRANT role TO role`, a later option of a
    /// kind replacing an earlier one as it does in PostgreSQL.
    fn read(
        options: &[RoleGrantOption],
        dialect: crate::impls::SqlparserDialect,
    ) -> Result<Self, Error> {
        let mut written = Self::default();
        for option in options {
            let slot = match MembershipOption::read(&option.name, dialect)? {
                MembershipOption::Admin => &mut written.admin,
                MembershipOption::Inherit => &mut written.inherit,
                MembershipOption::Set => &mut written.set,
            };
            *slot = Some(option.value != RoleGrantOptionValue::False);
        }
        Ok(written)
    }
}

/// The membership clauses of one `CREATE ROLE`, taken out of the statement so
/// the stored role holds its attributes alone and the memberships live with
/// every other membership.
pub(super) struct CreateRoleMemberships {
    /// Roles the created role becomes a member of, from `IN ROLE` and
    /// `IN GROUP`.
    parents: Vec<Ident>,
    /// Members of the created role, from `ROLE` and `USER`.
    members: Vec<Ident>,
    /// Members of the created role holding `ADMIN`, from `ADMIN`.
    admins: Vec<Ident>,
}

impl CreateRoleMemberships {
    /// Takes the membership clauses out of `create_role`.
    pub(super) fn take(create_role: &mut CreateRole) -> Self {
        let mut parents = take(&mut create_role.in_role);
        parents.append(&mut create_role.in_group);
        let mut members = take(&mut create_role.role);
        members.append(&mut create_role.user);
        Self { parents, members, admins: take(&mut create_role.admin) }
    }

    /// Refuses a clause naming `PUBLIC`, or, under
    /// [`AccessResolution::ClosedWorld`], a role the input has not created, or
    /// a membership that would make one of `created`'s names a member of
    /// itself.
    pub(super) fn validate<D: ParserDialect>(
        &self,
        builder: &ParserDBBuilder<D>,
        access_resolution: AccessResolution,
        created: &CreateRole,
    ) -> Result<(), Error> {
        for role in self.parents.iter().chain(&self.members).chain(&self.admins) {
            refuse_public(role)?;
            require_role(builder, access_resolution, role)?;
        }
        for name in created.names.iter().filter_map(object_name_last_identifier) {
            for parent in &self.parents {
                refuse_cycle(builder, parent, name)?;
            }
            for member in self.members.iter().chain(&self.admins) {
                refuse_cycle(builder, name, member)?;
            }
        }
        Ok(())
    }

    /// Records the memberships of `created`, the role the statement stored.
    pub(super) fn record<D: ParserDialect>(
        self,
        builder: &mut ParserDBBuilder<D>,
        created: &CreateRole,
        role_alterations: &[UndeclaredRoleAlteration],
    ) {
        for name in created.names.iter().filter_map(object_name_last_identifier) {
            for parent in &self.parents {
                let inherits = member_inherits(builder, role_alterations, name);
                record(builder, parent, name, None, WrittenOptions::default(), inherits);
            }
            for (member, written) in self
                .members
                .iter()
                .map(|member| (member, WrittenOptions::default()))
                .chain(self.admins.iter().map(|admin| (admin, WrittenOptions::ADMIN)))
            {
                let inherits = member_inherits(builder, role_alterations, member);
                record(builder, name, member, None, written, inherits);
            }
        }
    }
}

/// Records `GRANT role [, ...] TO grantee [, ...]` as one membership for
/// each granted role and member.
///
/// A grantee naming the session's own role, such as `CURRENT_USER`, names no
/// role the input could declare and records nothing. The grantor is kept to
/// tell grants apart and is not required to exist, since `pg_dumpall` names
/// grantors such as `postgres` that a schema rarely creates.
pub(super) fn grant_role<D: ParserDialect>(
    builder: &mut ParserDBBuilder<D>,
    grant: &GrantRole,
    access_resolution: AccessResolution,
    role_alterations: &[UndeclaredRoleAlteration],
) -> Result<(), Error> {
    let written = WrittenOptions::read(&grant.options, builder.variant())?;
    let members = named_members(&grant.roles, &grant.grantees, builder, access_resolution)?;
    for role in &grant.roles {
        for member in &members {
            refuse_cycle(builder, role, member)?;
            let inherits = member_inherits(builder, role_alterations, member);
            record(builder, role, member, grant.granted_by.as_ref(), written, inherits);
        }
    }
    Ok(())
}

/// Applies `REVOKE [option OPTION FOR] role [, ...] FROM grantee [, ...]` to
/// the grant each named member holds from the grantor in `GRANTED BY`, or
/// from no written grantor, one role after another as PostgreSQL does.
///
/// A revoke reaching no grant changes nothing, as PostgreSQL only warns.
/// Taking away a member's last `ADMIN` option strands the grants it made,
/// which only `CASCADE` revokes.
pub(super) fn revoke_role<D: ParserDialect>(
    builder: &mut ParserDBBuilder<D>,
    revoke: &RevokeRole,
    access_resolution: AccessResolution,
) -> Result<(), Error> {
    let option = revoke
        .option_for
        .as_ref()
        .map(|name| MembershipOption::read(name, builder.variant()))
        .transpose()?;
    let members = named_members(&revoke.roles, &revoke.grantees, builder, access_resolution)?;
    let cascade = revoke.cascade == Some(CascadeOption::Cascade);
    for role in &revoke.roles {
        let memberships: Vec<_> = builder.role_memberships().cloned().collect();
        let rows = plan_revoke(
            &memberships,
            role,
            &members,
            revoke.granted_by.as_ref(),
            option,
            cascade,
            builder.variant(),
        )?;
        apply_revoke(builder, &rows);
    }
    Ok(())
}

/// What a revoke changes in one grant of the revoked role.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Change {
    Clear(MembershipOption),
    Delete,
}

/// One grant of the revoked role, by its membership's position in the
/// builder and its own position in that membership, with the change planned
/// for it, if any.
#[derive(Debug, Clone, Copy)]
struct PlannedGrant {
    membership: usize,
    grant: usize,
    change: Option<Change>,
}

/// Plans the revoke of `role` from each of `members` over every grant of
/// `role`, following PostgreSQL's `plan_single_revoke`.
fn plan_revoke<D: ParserDialect>(
    memberships: &[Stored<Node<RoleMembership, D>>],
    role: &Ident,
    members: &[&Ident],
    grantor: Option<&Ident>,
    option: Option<MembershipOption>,
    cascade: bool,
    dialect: crate::impls::SqlparserDialect,
) -> Result<Vec<PlannedGrant>, Error> {
    let mut rows: Vec<PlannedGrant> = memberships
        .iter()
        .enumerate()
        .filter(|(_, (membership, _))| idents_match(&membership.role, role))
        .flat_map(|(membership, (granted, _))| {
            (0..granted.grants.len())
                .map(move |grant| PlannedGrant { membership, grant, change: None })
        })
        .collect();
    for member in members {
        let Some(index) = rows.iter().position(|row| {
            let (membership, grant) = planned(memberships, row);
            idents_match(&membership.member, member)
                && same_grantor(grant.grantor.as_ref(), grantor)
        }) else {
            continue;
        };
        match option {
            Some(cleared @ (MembershipOption::Inherit | MembershipOption::Set)) => {
                rows[index].change = Some(Change::Clear(cleared));
            }
            Some(MembershipOption::Admin) => {
                plan_recursive_revoke(memberships, &mut rows, index, true, cascade, role, dialect)?;
            }
            None => {
                plan_recursive_revoke(
                    memberships,
                    &mut rows,
                    index,
                    false,
                    cascade,
                    role,
                    dialect,
                )?;
            }
        }
    }
    Ok(rows)
}

/// Plans taking away the grant at `index`, or only its `ADMIN` option, and
/// with it the grants its member can no longer back, following
/// PostgreSQL's `plan_recursive_revoke`.
fn plan_recursive_revoke<D: ParserDialect>(
    memberships: &[Stored<Node<RoleMembership, D>>],
    rows: &mut [PlannedGrant],
    index: usize,
    admin_only: bool,
    cascade: bool,
    role: &Ident,
    dialect: crate::impls::SqlparserDialect,
) -> Result<(), Error> {
    // A deletion is final, even where a later member's visit asks for less.
    if rows[index].change == Some(Change::Delete) {
        return Ok(());
    }
    let (membership, grant) = planned(memberships, &rows[index]);
    if !admin_only {
        rows[index].change = Some(Change::Delete);
    }
    if !grant.admin {
        return Ok(());
    }
    if admin_only {
        rows[index].change = Some(Change::Clear(MembershipOption::Admin));
    }

    let member = &membership.member;
    let still_admin = rows.iter().any(|row| {
        let (other, other_grant) = planned(memberships, row);
        row.change.is_none() && other_grant.admin && idents_match(&other.member, member)
    });
    if still_admin {
        return Ok(());
    }
    // Indexed because each recursion replans rows this loop has yet to reach.
    for dependent in 0..rows.len() {
        let (_, dependent_grant) = planned(memberships, &rows[dependent]);
        if rows[dependent].change == Some(Change::Delete)
            || !dependent_grant
                .grantor
                .as_ref()
                .is_some_and(|grantor| idents_match(grantor, member))
        {
            continue;
        }
        if !cascade {
            return Err(Error::DependentRoleMemberships {
                role_name: dialect.stored_name(role),
                member_name: dialect.stored_name(member),
            });
        }
        plan_recursive_revoke(memberships, rows, dependent, false, cascade, role, dialect)?;
    }
    Ok(())
}

/// The membership and grant a planned row stands for.
fn planned<'a, D: ParserDialect>(
    memberships: &'a [Stored<Node<RoleMembership, D>>],
    row: &PlannedGrant,
) -> (&'a RoleMembership, &'a MembershipGrant) {
    let membership = memberships[row.membership].0.as_ref();
    (membership, &membership.grants[row.grant])
}

/// Applies a planned revoke, dropping the memberships it leaves without a
/// grant.
fn apply_revoke<D: ParserDialect>(builder: &mut ParserDBBuilder<D>, rows: &[PlannedGrant]) {
    let memberships = builder.role_memberships_mut();
    let mut emptied = false;
    memberships.edit_each(|memberships| {
        // Rows run in ascending grant order within a membership, so walking
        // them backwards removes each grant before the ones ahead of it shift.
        for (row, change) in rows.iter().rev().filter_map(|row| Some((row, row.change?))) {
            let membership = Arc::make_mut(&mut memberships[row.membership].0);
            let grant = &mut membership.grants[row.grant];
            match change {
                Change::Clear(MembershipOption::Admin) => grant.admin = false,
                Change::Clear(MembershipOption::Inherit) => grant.inherit = false,
                Change::Clear(MembershipOption::Set) => grant.set = false,
                Change::Delete => {
                    membership.grants.remove(row.grant);
                    emptied |= membership.grants.is_empty();
                }
            }
        }
    });
    if emptied {
        memberships.retain(|(membership, _)| !membership.grants.is_empty());
    }
}

/// Refuses `PUBLIC` and, under [`AccessResolution::ClosedWorld`], a role the
/// input has not created, among the roles and grantees of a membership
/// statement, and returns the members the grantees name.
fn named_members<'a, D: ParserDialect>(
    roles: &[Ident],
    grantees: &'a [Grantee],
    builder: &ParserDBBuilder<D>,
    access_resolution: AccessResolution,
) -> Result<Vec<&'a Ident>, Error> {
    let mut members = Vec::with_capacity(grantees.len());
    for grantee in grantees {
        members.extend(grantee_member(grantee)?);
    }
    for role in roles.iter().chain(members.iter().copied()) {
        refuse_public(role)?;
        require_role(builder, access_resolution, role)?;
    }
    Ok(members)
}

/// Whether a grant's grantor is the one a statement names, a grant written
/// without `GRANTED BY` matching only a statement written without it.
fn same_grantor(granted_by: Option<&Ident>, grantor: Option<&Ident>) -> bool {
    match (granted_by, grantor) {
        (None, None) => true,
        (Some(granted_by), Some(grantor)) => idents_match(granted_by, grantor),
        _ => false,
    }
}

/// Repoints every membership naming `previous`, as the granted role, the
/// member or a grantor, to `replacement`.
pub(super) fn rename_role<D: ParserDialect>(
    builder: &mut ParserDBBuilder<D>,
    previous: &Ident,
    replacement: &Ident,
) {
    builder.role_memberships_mut().edit_each(|entries| {
        for (membership, _) in entries {
            if !membership_names(membership, previous) {
                continue;
            }
            let membership = Node::make_mut(membership);
            let grantors = membership.grants.iter_mut().filter_map(|grant| grant.grantor.as_mut());
            for ident in [&mut membership.role, &mut membership.member].into_iter().chain(grantors)
            {
                if idents_match(ident, previous) {
                    *ident = replacement.clone();
                }
            }
        }
    });
}

/// Removes the memberships a dropped role held and the ones granted in it,
/// which PostgreSQL removes with the role.
pub(super) fn drop_role<D: ParserDialect>(builder: &mut ParserDBBuilder<D>, removed: &Ident) {
    builder.role_memberships_mut().retain(|(membership, _)| {
        !idents_match(&membership.role, removed) && !idents_match(&membership.member, removed)
    });
}

/// Whether `grantor` granted a membership, which PostgreSQL holds against
/// dropping it.
pub(super) fn granted_by<D: ParserDialect>(builder: &ParserDBBuilder<D>, grantor: &Ident) -> bool {
    builder.role_memberships().any(|(membership, _)| {
        membership
            .grants
            .iter()
            .filter_map(|grant| grant.grantor.as_ref())
            .any(|granted_by| idents_match(granted_by, grantor))
    })
}

fn membership_names(membership: &RoleMembership, role: &Ident) -> bool {
    idents_match(&membership.role, role)
        || idents_match(&membership.member, role)
        || membership
            .grants
            .iter()
            .filter_map(|grant| grant.grantor.as_ref())
            .any(|grantor| idents_match(grantor, role))
}

/// The member a grantee names, or `None` when it names the session's own
/// role.
fn grantee_member(grantee: &Grantee) -> Result<Option<&Ident>, Error> {
    if grantee.grantee_type == GranteesType::Public {
        return Err(Error::RoleNotFoundForMembership { role_name: "public".to_string() });
    }
    if let Some(GranteeName::ObjectName(name)) = &grantee.name
        && let Some(ident) = object_name_last_identifier(name)
    {
        refuse_public(ident)?;
    }
    Ok(grantee_role_ident(grantee))
}

/// Refuses `PUBLIC`, which PostgreSQL answers with `role "public" does not
/// exist` whichever side of a membership it stands on.
fn refuse_public(role: &Ident) -> Result<(), Error> {
    if is_public_pseudo_role(&role.value, role.quote_style.is_some()) {
        return Err(Error::RoleNotFoundForMembership { role_name: "public".to_string() });
    }
    Ok(())
}

/// Enforces [`AccessResolution::ClosedWorld`] on a role a membership names.
fn require_role<D: ParserDialect>(
    builder: &ParserDBBuilder<D>,
    access_resolution: AccessResolution,
    role: &Ident,
) -> Result<(), Error> {
    if access_resolution == AccessResolution::ClosedWorld
        && !builder.roles().any(|(declared, _)| role_matches_lookup_ident(declared, role))
    {
        return Err(Error::RoleNotFoundForMembership {
            role_name: builder.variant().stored_name(role),
        });
    }
    Ok(())
}

/// Refuses granting `role` to `member` when `role` is `member` or already a
/// member of it, directly or through other memberships, since the grant would
/// make `role` a member of itself.
fn refuse_cycle<D: ParserDialect>(
    builder: &ParserDBBuilder<D>,
    role: &Ident,
    member: &Ident,
) -> Result<(), Error> {
    let mut pending = alloc::vec![role];
    let mut visited: Vec<&Ident> = Vec::new();
    while let Some(current) = pending.pop() {
        if idents_match(current, member) {
            return Err(Error::CircularRoleMembership {
                role_name: builder.variant().stored_name(role),
                member_name: builder.variant().stored_name(member),
            });
        }
        if visited.iter().any(|seen| idents_match(seen, current)) {
            continue;
        }
        visited.push(current);
        pending.extend(
            builder
                .role_memberships()
                .filter(|(membership, _)| idents_match(&membership.member, current))
                .map(|(membership, _)| &membership.role),
        );
    }
    Ok(())
}

/// The member's `INHERIT` attribute as it stands, which a new membership
/// takes for its `INHERIT` option when the grant leaves it out.
///
/// A member the input never created takes the attribute an `ALTER ROLE` kept
/// for it, and otherwise the PostgreSQL default, `INHERIT`.
fn member_inherits<D: ParserDialect>(
    builder: &ParserDBBuilder<D>,
    role_alterations: &[UndeclaredRoleAlteration],
    member: &Ident,
) -> bool {
    if let Some((role, _)) =
        builder.roles().find(|(role, _)| role_matches_lookup_ident(role, member))
    {
        return role.inherits();
    }
    role_alterations
        .iter()
        .filter(|kept| idents_match(&kept.role, member))
        .flat_map(|kept| &kept.options)
        .find_map(|option| {
            match option {
                RoleOption::Inherit(inherit) => Some(*inherit),
                _ => None,
            }
        })
        .unwrap_or(true)
}

/// Records one grant of `role` to `member` by `grantor`.
fn record<D: ParserDialect>(
    builder: &mut ParserDBBuilder<D>,
    role: &Ident,
    member: &Ident,
    grantor: Option<&Ident>,
    written: WrittenOptions,
    member_inherits: bool,
) {
    let memberships = builder.role_memberships_mut();
    let found = memberships.iter().position(|(membership, _)| {
        idents_match(&membership.role, role) && idents_match(&membership.member, member)
    });
    let position = found.unwrap_or_else(|| {
        let membership =
            RoleMembership { role: role.clone(), member: member.clone(), grants: Vec::new() };
        memberships.push((Arc::new(Node::new(membership)), Arc::new(())));
        memberships.len() - 1
    });
    let mut entry = memberships.entry_mut(position);
    let membership = Arc::make_mut(&mut entry.0);

    if let Some(grant) =
        membership.grants.iter_mut().find(|grant| same_grantor(grant.grantor.as_ref(), grantor))
    {
        if let Some(admin) = written.admin {
            grant.admin = admin;
        }
        if let Some(inherit) = written.inherit {
            grant.inherit = inherit;
        }
        if let Some(set) = written.set {
            grant.set = set;
        }
    } else {
        membership.grants.push(MembershipGrant {
            grantor: grantor.cloned(),
            admin: written.admin.unwrap_or(false),
            inherit: written.inherit.unwrap_or(member_inherits),
            set: written.set.unwrap_or(true),
        });
    }
}
