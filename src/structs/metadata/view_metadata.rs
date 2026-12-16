//! Submodule defining a `ViewMetadata` struct.

use alloc::{string::String, sync::Arc, vec::Vec};

use sqlparser::ast::{Action, CreateFunction, Privileges};

use super::{ExpressionCalls, revoke_from_owner_entry};
use crate::{
    impls::{ParserDialect, PrivilegeKind},
    structs::Node,
};

#[derive(Debug, Clone, PartialEq, Eq)]
/// Metadata about a database view.
///
/// Holds what the input says about a view that the view's own declaration
/// cannot carry, which is the role owning it, the privileges the owner's own
/// entry holds, the functions its definition was bound to call and its
/// documentation.
pub struct ViewMetadata<D: ParserDialect> {
    /// The role the input names as the view's owner, if it names one.
    owner: Option<String>,
    /// The relation-level privileges the owner's own entry holds.
    ///
    /// Mirrors the owner's item in `pg_class.relacl`, which starts with every
    /// table privilege and loses the ones a `REVOKE` naming the owner takes.
    owner_privileges: Vec<Action>,
    /// The calls of the definition, bound when the view was written.
    calls: ExpressionCalls<Node<CreateFunction, D>>,
    /// The view's `pg_description` text.
    documentation: Option<String>,
}

impl<D: ParserDialect> Default for ViewMetadata<D> {
    fn default() -> Self {
        Self {
            owner: None,
            owner_privileges: PrivilegeKind::Relation.all_privileges(),
            calls: ExpressionCalls::default(),
            documentation: None,
        }
    }
}

impl<D: ParserDialect> ViewMetadata<D> {
    /// Returns the role the input names as the view's owner.
    ///
    /// # Example
    ///
    /// ```rust
    /// # fn main() -> Result<(), sql_traits::errors::Error> {
    /// use sql_traits::prelude::*;
    ///
    /// let db = ParserDB::<GenericDialect>::parse(
    ///     "CREATE ROLE app_reader;
    ///      CREATE TABLE t (id INT);
    ///      CREATE VIEW v AS SELECT id FROM t;
    ///      ALTER TABLE v OWNER TO app_reader;",
    /// )?;
    /// let view = db
    ///     .view_by_target(TargetName::new("v", false), IdentifierCase::AsWritten)?
    ///     .expect("the view is recorded");
    /// let metadata = db.view_metadata(view).expect("metadata is recorded");
    /// assert_eq!(metadata.owner(), Some("app_reader"));
    /// # Ok(())
    /// # }
    /// ```
    #[must_use]
    #[inline]
    pub fn owner(&self) -> Option<&str> {
        self.owner.as_deref()
    }

    /// Sets the role the input names as the view's owner.
    ///
    /// # Arguments
    ///
    /// * `owner` - The owning role, or [`None`] when the input names no role.
    #[inline]
    pub fn set_owner(&mut self, owner: Option<String>) {
        self.owner = owner;
    }

    /// Returns the relation-level privileges the owner's own entry holds.
    #[inline]
    pub fn owner_privileges(&self) -> impl Iterator<Item = &Action> {
        self.owner_privileges.iter()
    }

    /// Replaces the owner's own entry.
    pub(crate) fn set_owner_privileges(&mut self, privileges: Vec<Action>) {
        self.owner_privileges = privileges;
    }

    /// Takes from the owner's own entry the relation-level privileges a
    /// `REVOKE` names.
    pub(crate) fn revoke_owner_privileges(&mut self, revoked: &Privileges) {
        revoke_from_owner_entry(&mut self.owner_privileges, revoked);
    }

    /// Stores the calls of the view's definition.
    pub(crate) fn set_calls(&mut self, calls: ExpressionCalls<Node<CreateFunction, D>>) {
        self.calls = calls;
    }

    /// Returns the calls of the view's definition.
    pub(crate) fn calls(&self) -> &ExpressionCalls<Node<CreateFunction, D>> {
        &self.calls
    }

    /// Returns the calls of the view's definition, to settle them.
    pub(crate) fn calls_mut(&mut self) -> &mut ExpressionCalls<Node<CreateFunction, D>> {
        &mut self.calls
    }

    /// Returns the documentation of the view.
    #[must_use]
    #[inline]
    pub fn documentation(&self) -> Option<&str> {
        self.documentation.as_deref()
    }

    /// Sets the documentation of the view, [`None`] removing it.
    pub(crate) fn set_documentation(&mut self, documentation: Option<String>) {
        self.documentation = documentation;
    }

    /// Re-points every call reaching the function node `stale` at `fresh`.
    pub(crate) fn replace_function(
        &mut self,
        stale: &Arc<Node<CreateFunction, D>>,
        fresh: &Arc<Node<CreateFunction, D>>,
    ) {
        self.calls.replace_function(stale, fresh);
    }
}
