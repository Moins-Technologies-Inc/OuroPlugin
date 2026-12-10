//! Atomic host runtime counters (`plugin.restarts`, `plugin.coalesced_invokes`,
//! `plugin.queue_full`, and built-in over-budget counts; CORE-008 §7).

use std::sync::atomic::{AtomicU64, Ordering};

/// Point-in-time snapshot of [`crate::Host`] runtime counters.
///
/// ```
/// use ouro_plugin::HostMetricsSnapshot;
///
/// let snap = HostMetricsSnapshot::default();
/// assert_eq!(snap.restarts, 0);
/// assert_eq!(snap.coalesced_invokes, 0);
/// assert_eq!(snap.queue_full, 0);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct HostMetricsSnapshot {
    /// Total module restarts scheduled (`plugin.restarts`).
    pub restarts: u64,
    /// Total `Invoke(Set)` calls dropped via per-batch coalescing (`plugin.coalesced_invokes`).
    pub coalesced_invokes: u64,
    /// Total serial-queue overflows (`plugin.queue_full`).
    pub queue_full: u64,
    /// Total built-in calls exceeding `plugin.builtin_budget_ms`.
    pub over_budget: u64,
}

#[derive(Debug, Default)]
pub(crate) struct HostCounters {
    restarts: AtomicU64,
    coalesced_invokes: AtomicU64,
    queue_full: AtomicU64,
    over_budget: AtomicU64,
}

impl HostCounters {
    pub(crate) fn inc_restarts(&self) -> u64 {
        let total = self
            .restarts
            .fetch_add(1, Ordering::AcqRel)
            .saturating_add(1);
        tracing::trace!(counter = "plugin.restarts", total, "counter incremented");
        total
    }

    pub(crate) fn add_coalesced_invokes(&self, delta: u64) -> u64 {
        if delta == 0 {
            return self.coalesced_invokes.load(Ordering::Acquire);
        }
        let total = self
            .coalesced_invokes
            .fetch_add(delta, Ordering::AcqRel)
            .saturating_add(delta);
        tracing::trace!(
            counter = "plugin.coalesced_invokes",
            delta,
            total,
            "counter incremented"
        );
        total
    }

    pub(crate) fn inc_queue_full(&self) -> u64 {
        let total = self
            .queue_full
            .fetch_add(1, Ordering::AcqRel)
            .saturating_add(1);
        tracing::trace!(counter = "plugin.queue_full", total, "counter incremented");
        total
    }

    pub(crate) fn inc_over_budget(&self) -> u64 {
        let total = self
            .over_budget
            .fetch_add(1, Ordering::AcqRel)
            .saturating_add(1);
        tracing::trace!(counter = "plugin.over_budget", total, "counter incremented");
        total
    }

    #[must_use]
    pub(crate) fn snapshot(&self) -> HostMetricsSnapshot {
        HostMetricsSnapshot {
            restarts: self.restarts.load(Ordering::Acquire),
            coalesced_invokes: self.coalesced_invokes.load(Ordering::Acquire),
            queue_full: self.queue_full.load(Ordering::Acquire),
            over_budget: self.over_budget.load(Ordering::Acquire),
        }
    }
}
