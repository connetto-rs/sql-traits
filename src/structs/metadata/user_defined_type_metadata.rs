//! Metadata of user-defined types.

use alloc::string::String;

use sqlparser::ast::CreateFunction;

use super::ExpressionCalls;

/// Bound calls and documentation of a user-defined type.
#[derive(Debug, Clone, Default)]
pub struct UserDefinedTypeMetadata {
    /// The calls bound when the type definition was written.
    calls: ExpressionCalls<CreateFunction>,
    /// The type's `pg_description` text.
    documentation: Option<String>,
}

impl UserDefinedTypeMetadata {
    /// Records the type definition's bound calls without documentation.
    pub(crate) fn new(calls: ExpressionCalls<CreateFunction>) -> Self {
        Self { calls, documentation: None }
    }

    /// Returns the calls bound by the type definition.
    #[must_use]
    #[inline]
    pub fn calls(&self) -> &ExpressionCalls<CreateFunction> {
        &self.calls
    }

    /// Returns the bound calls for updates to their function identities.
    pub(crate) fn calls_mut(&mut self) -> &mut ExpressionCalls<CreateFunction> {
        &mut self.calls
    }

    /// Returns the type's documentation.
    #[must_use]
    #[inline]
    pub fn documentation(&self) -> Option<&str> {
        self.documentation.as_deref()
    }

    /// Replaces the type's documentation.
    pub(crate) fn set_documentation(&mut self, documentation: Option<String>) {
        self.documentation = documentation;
    }
}
