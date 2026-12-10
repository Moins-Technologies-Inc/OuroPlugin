//! Owned serial-queue messages and per-batch `Invoke(Set)` coalescing (CORE-008 Slice 2).

use std::fmt;

use crate::error::Reason;
use crate::manifest::ModuleId;
use crate::module::HostEvent;
use crate::view::{Action, NodeId};

use super::counters::HostCounters;

/// Owned `'static` representation of [`Action`] carried across bounded serial queues.
///
/// [`fmt::Debug`] deliberately redacts `Submit` and `Select` text so secret input can never leak
/// into logs.
pub(crate) enum OwnedAction {
    Toggle(bool),
    Set(f64),
    Press,
    Select(String),
    Submit(String),
}

impl OwnedAction {
    pub(crate) fn from_borrowed(action: Action<'_>) -> Self {
        match action {
            Action::Toggle(v) => Self::Toggle(v),
            Action::Set(v) => Self::Set(v),
            Action::Press => Self::Press,
            Action::Select(s) => Self::Select(s.to_owned()),
            Action::Submit(s) => Self::Submit(s.to_owned()),
        }
    }

    pub(crate) fn as_borrowed(&self) -> Action<'_> {
        match self {
            Self::Toggle(v) => Action::Toggle(*v),
            Self::Set(v) => Action::Set(*v),
            Self::Press => Action::Press,
            Self::Select(s) => Action::Select(s.as_str()),
            Self::Submit(s) => Action::Submit(s.as_str()),
        }
    }

    pub(crate) const fn kind_name(&self) -> &'static str {
        match self {
            Self::Toggle(_) => "toggle",
            Self::Set(_) => "set",
            Self::Press => "press",
            Self::Select(_) => "select",
            Self::Submit(_) => "submit",
        }
    }
}

impl fmt::Debug for OwnedAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Toggle(v) => f.debug_tuple("Toggle").field(v).finish(),
            Self::Set(v) => f.debug_tuple("Set").field(v).finish(),
            Self::Press => f.write_str("Press"),
            Self::Select(_) => f.write_str("Select(<redacted>)"),
            Self::Submit(_) => f.write_str("Submit(<redacted>)"),
        }
    }
}

/// Message dispatched through a per-module (or shared diagnosis) `Exec::serial` queue.
#[derive(Debug)]
pub(crate) enum QueueMsg {
    Start {
        module: ModuleId,
    },
    Enable {
        module: ModuleId,
    },
    Disable {
        module: ModuleId,
        reason: Reason,
    },
    Invoke {
        module: ModuleId,
        node: NodeId,
        action: OwnedAction,
    },
    Event {
        module: ModuleId,
        event: HostEvent,
    },
    BackendAvailable {
        module: ModuleId,
    },
    RetryDue {
        module: ModuleId,
    },
}

impl QueueMsg {
    pub(crate) fn module_id(&self) -> &ModuleId {
        match self {
            Self::Start { module }
            | Self::Enable { module }
            | Self::Disable { module, .. }
            | Self::Invoke { module, .. }
            | Self::Event { module, .. }
            | Self::BackendAvailable { module }
            | Self::RetryDue { module } => module,
        }
    }
}

/// Coalesce consecutive `Invoke(Set)` messages for the same `(module, node)` within one batch,
/// keeping only the latest value and counting every dropped update in `plugin.coalesced_invokes`.
pub(crate) fn coalesce_batch(msgs: Vec<QueueMsg>, counters: &HostCounters) -> Vec<QueueMsg> {
    let len = msgs.len();
    let mut keep = vec![false; len];
    let mut dropped: u64 = 0;

    for idx in 0..len {
        let Some(msg) = msgs.get(idx) else {
            continue;
        };
        if let QueueMsg::Invoke {
            module,
            node,
            action: OwnedAction::Set(_),
        } = msg
        {
            let mut superseded = false;
            for later in msgs.iter().skip(idx.saturating_add(1)) {
                match later {
                    QueueMsg::Invoke {
                        module: m2,
                        node: n2,
                        action: OwnedAction::Set(_),
                    } if m2 == module && n2 == node => {
                        superseded = true;
                        break;
                    }
                    QueueMsg::Invoke {
                        module: m2,
                        node: n2,
                        ..
                    } if m2 == module && n2 == node => {
                        break;
                    }
                    QueueMsg::Start { module: m2 }
                    | QueueMsg::Enable { module: m2 }
                    | QueueMsg::Disable { module: m2, .. }
                    | QueueMsg::RetryDue { module: m2 }
                        if m2 == module =>
                    {
                        break;
                    }
                    _ => {}
                }
            }
            if superseded {
                dropped = dropped.saturating_add(1);
                continue;
            }
        }
        if let Some(flag) = keep.get_mut(idx) {
            *flag = true;
        }
    }

    if dropped > 0 {
        counters.add_coalesced_invokes(dropped);
    }

    msgs.into_iter()
        .enumerate()
        .filter_map(|(i, m)| keep.get(i).copied().filter(|&k| k).map(|_| m))
        .collect()
}
