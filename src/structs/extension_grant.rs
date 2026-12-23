//! The privileges one holder has on an extension's object once the extension
//! is installed.

use alloc::vec::Vec;

use sqlparser::ast::Action;

use crate::structs::PrivilegeHolder;

/// The privileges one holder has on an object an extension owns, as the
/// extension's install script left them.
///
/// A privilege on a column is an [`Action`] naming that column, and one on the
/// whole object names none.
///
/// # Example
///
/// ```rust
/// use sql_traits::prelude::*;
/// use sqlparser::ast::Action;
///
/// const SELECT: Action = Action::Select { columns: None };
/// let installed = ExtensionGrant::new(PrivilegeHolder::Public, vec![SELECT], Vec::new());
///
/// // `PUBLIC` holds `SELECT` since the installation, and `DELETE` came later.
/// assert_eq!(installed.holder(), &PrivilegeHolder::Public);
/// assert!(installed.privileges().contains(&SELECT));
/// assert!(!installed.privileges().contains(&Action::Delete));
/// assert!(installed.grantable().is_empty());
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ExtensionGrant<'a> {
    holder: PrivilegeHolder<'a>,
    privileges: Vec<Action>,
    grantable: Vec<Action>,
}

impl<'a> ExtensionGrant<'a> {
    /// Creates the grant of `privileges` to `holder`, which may grant on the
    /// ones `grantable` lists, each also in `privileges`.
    #[must_use]
    pub const fn new(
        holder: PrivilegeHolder<'a>,
        privileges: Vec<Action>,
        grantable: Vec<Action>,
    ) -> Self {
        Self { holder, privileges, grantable }
    }

    /// Returns who holds the privileges.
    #[must_use]
    pub const fn holder(&self) -> &PrivilegeHolder<'a> {
        &self.holder
    }

    /// Returns the privileges held.
    #[must_use]
    pub fn privileges(&self) -> &[Action] {
        &self.privileges
    }

    /// Returns the privileges held with grant option.
    #[must_use]
    pub fn grantable(&self) -> &[Action] {
        &self.grantable
    }
}
