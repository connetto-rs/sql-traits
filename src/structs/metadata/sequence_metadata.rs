//! Metadata of sequences.

use alloc::string::String;

/// Documentation of a sequence.
#[derive(Debug, Clone, Default)]
pub struct SequenceMetadata {
    /// The sequence's `pg_description` text.
    documentation: Option<String>,
}

impl SequenceMetadata {
    /// Returns the sequence's documentation.
    #[must_use]
    #[inline]
    pub fn documentation(&self) -> Option<&str> {
        self.documentation.as_deref()
    }

    /// Replaces the sequence's documentation.
    pub(crate) fn set_documentation(&mut self, documentation: Option<String>) {
        self.documentation = documentation;
    }
}
