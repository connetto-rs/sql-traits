//! The metadata ingestion records about a trigger.

use alloc::string::String;

use sqlparser::ast::CreateFunction;

use super::ExpressionCalls;
use crate::{
    impls::ParserDialect,
    structs::{Node, TriggerEnablement},
};

/// What ingestion records about a trigger beyond its declaration.
#[derive(Debug, Clone)]
pub struct TriggerMetadata<D: ParserDialect> {
    /// The calls of the trigger's `WHEN` condition.
    calls: ExpressionCalls<Node<CreateFunction, D>>,
    /// Whether PostgreSQL created the trigger on a partition as the copy of
    /// a row trigger on the table the partition belongs to.
    cloned: bool,
    /// Which sessions the trigger fires in.
    enablement: TriggerEnablement,
    /// The trigger's `pg_description` text.
    documentation: Option<String>,
}

impl<D: ParserDialect> TriggerMetadata<D> {
    /// The metadata of a trigger a statement creates with `documentation`,
    /// which fires in the `origin` and `local` roles.
    pub(crate) fn new(
        calls: ExpressionCalls<Node<CreateFunction, D>>,
        documentation: Option<String>,
    ) -> Self {
        Self { calls, cloned: false, enablement: TriggerEnablement::Origin, documentation }
    }

    /// The metadata of the copy PostgreSQL makes of this trigger on a
    /// partition, which starts with the trigger's enablement and without
    /// documentation.
    pub(crate) fn for_clone(&self) -> Self {
        Self {
            calls: self.calls.clone(),
            cloned: true,
            enablement: self.enablement,
            documentation: None,
        }
    }

    /// Returns the documentation of the trigger.
    #[must_use]
    pub fn documentation(&self) -> Option<&str> {
        self.documentation.as_deref()
    }

    /// The documentation, consuming the metadata of a trigger going away.
    pub(crate) fn into_documentation(self) -> Option<String> {
        self.documentation
    }

    /// Returns the calls of the trigger's `WHEN` condition, bound when it was
    /// written.
    #[must_use]
    pub fn calls(&self) -> &ExpressionCalls<Node<CreateFunction, D>> {
        &self.calls
    }

    pub(crate) fn calls_mut(&mut self) -> &mut ExpressionCalls<Node<CreateFunction, D>> {
        &mut self.calls
    }

    /// Returns whether the trigger is the copy PostgreSQL keeps on a
    /// partition of a row trigger on the partitioned table above it.
    #[must_use]
    pub fn is_clone(&self) -> bool {
        self.cloned
    }

    /// Returns which sessions the trigger fires in.
    #[must_use]
    pub fn enablement(&self) -> TriggerEnablement {
        self.enablement
    }

    pub(crate) fn set_enablement(&mut self, enablement: TriggerEnablement) {
        self.enablement = enablement;
    }
}
