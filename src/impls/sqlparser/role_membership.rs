//! Implementation of the `RoleMembershipLike` trait for the `RoleMembership`
//! struct.

use crate::{
    impls::ParserDialect,
    structs::{Node, ParserDB, RoleMembership},
    traits::{Metadata, RoleMembershipLike},
};

impl<D: ParserDialect> Metadata for Node<RoleMembership, D> {
    type Meta = ();
}

impl<D: ParserDialect> RoleMembershipLike for Node<RoleMembership, D> {
    type DB = ParserDB<D>;

    fn role_name(&self) -> &str {
        &self.role.value
    }

    fn role_name_is_quoted(&self) -> bool {
        self.role.quote_style.is_some()
    }

    fn member_name(&self) -> &str {
        &self.member.value
    }

    fn member_name_is_quoted(&self) -> bool {
        self.member.quote_style.is_some()
    }

    fn admin_option(&self) -> bool {
        self.grants.iter().any(|grant| grant.admin)
    }

    fn inherit_option(&self) -> bool {
        self.grants.iter().any(|grant| grant.inherit)
    }

    fn set_option(&self) -> bool {
        self.grants.iter().any(|grant| grant.set)
    }
}
