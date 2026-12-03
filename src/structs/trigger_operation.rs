//! The operation a trigger fires on, as `TG_OP` names it.

use sqlparser::ast::TriggerEvent;

/// The operation of one firing of a trigger.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TriggerOperation {
    Insert,
    Update,
    Delete,
    Truncate,
}

impl TriggerOperation {
    /// The operation `event` fires on, whatever columns an `UPDATE OF` lists.
    pub(crate) const fn of(event: &TriggerEvent) -> Self {
        match event {
            TriggerEvent::Insert => Self::Insert,
            TriggerEvent::Update(_) => Self::Update,
            TriggerEvent::Delete => Self::Delete,
            TriggerEvent::Truncate => Self::Truncate,
        }
    }

    /// The text `TG_OP` holds in a firing on the operation.
    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::Insert => "INSERT",
            Self::Update => "UPDATE",
            Self::Delete => "DELETE",
            Self::Truncate => "TRUNCATE",
        }
    }

    /// The operations of `events`, each once, in the order they first come.
    pub(crate) fn of_events(events: &[TriggerEvent]) -> impl Iterator<Item = Self> + '_ {
        events.iter().enumerate().filter_map(|(index, event)| {
            let operation = Self::of(event);
            events[..index]
                .iter()
                .all(|earlier| Self::of(earlier) != operation)
                .then_some(operation)
        })
    }
}
