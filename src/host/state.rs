//! Pure, deterministic host lifecycle state machine (CORE-008 Slice 2).
//!
//! Takes synthetic [`Instant`] values directly (no clock trait, no I/O, no threads) so unit and
//! property tests can drive arbitrary time progressions deterministically.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use crate::config::PluginConfig;
use crate::error::{Reason, Status};

/// Default fallback restart backoff when [`RestartPolicy::backoff_ms`] is empty.
const DEFAULT_FALLBACK_BACKOFF_MS: u32 = 1_000;

/// Restart backoff and crash-loop policy for a managed module.
///
/// ```
/// use ouro_plugin::{PluginConfig, RestartPolicy};
///
/// let policy = RestartPolicy::from_config(&PluginConfig::default());
/// assert_eq!(policy.max_restarts, 5);
/// assert_eq!(policy.restart_window.as_secs(), 600);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestartPolicy {
    /// Backoff delays in milliseconds indexed by restart attempt (clamped to the last entry).
    pub backoff_ms: Vec<u32>,
    /// Maximum restarts permitted inside [`Self::restart_window`] before entering
    /// [`Status::Disabled`] with [`Reason::CrashLoop`].
    pub max_restarts: u8,
    /// Sliding window over which restarts are counted for crash-loop detection.
    pub restart_window: Duration,
}

impl RestartPolicy {
    /// Build a [`RestartPolicy`] from a [`PluginConfig`].
    ///
    /// ```
    /// use ouro_plugin::{PluginConfig, RestartPolicy};
    ///
    /// let cfg = PluginConfig::default();
    /// let policy = RestartPolicy::from_config(&cfg);
    /// assert_eq!(policy.backoff_ms, vec![1_000, 2_000, 5_000, 15_000, 60_000]);
    /// ```
    #[must_use]
    pub fn from_config(cfg: &PluginConfig) -> Self {
        Self {
            backoff_ms: cfg.restart_backoff_ms().to_vec(),
            max_restarts: *cfg.max_restarts(),
            restart_window: Duration::from_secs(u64::from(*cfg.restart_window_s())),
        }
    }

    fn backoff_for_attempt(&self, attempt: u8) -> Duration {
        let idx = usize::from(attempt.saturating_sub(1));
        let ms = self
            .backoff_ms
            .get(idx)
            .or_else(|| self.backoff_ms.last())
            .copied()
            .unwrap_or(DEFAULT_FALLBACK_BACKOFF_MS);
        Duration::from_millis(u64::from(ms))
    }
}

impl Default for RestartPolicy {
    fn default() -> Self {
        Self::from_config(&PluginConfig::default())
    }
}

/// Input event fed into [`LifecycleMachine::apply`].
///
/// ```
/// use ouro_plugin::LifecycleEvent;
///
/// assert_eq!(LifecycleEvent::Started, LifecycleEvent::Started);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LifecycleEvent {
    /// User or host enabled the module (also resets a [`Reason::CrashLoop`]).
    Enable,
    /// User or host disabled the module for `Reason`.
    Disable(Reason),
    /// Module's `start()` and initial `view()` succeeded.
    Started,
    /// Module's `start()` failed due to an unavailable backend; enters [`Status::Degraded`].
    StartFailed(Reason),
    /// Relevant backend appeared (e.g. `NameOwnerChanged`); retries a [`Status::Degraded`] module.
    BackendAvailable,
    /// Module panicked or exited unexpectedly.
    Crashed,
    /// Scheduled restart backoff timer fired.
    RetryDue,
}

/// Side effect requested by [`LifecycleMachine::apply`].
///
/// ```
/// use ouro_plugin::LifecycleAction;
///
/// assert_eq!(LifecycleAction::Start, LifecycleAction::Start);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LifecycleAction {
    /// No runtime side effect required.
    None,
    /// Create (if needed) and start the module instance.
    Start,
    /// Stop and drop the running module instance (and cancel any pending retry timer).
    Stop,
    /// Schedule a one-shot retry timer firing at the given [`Instant`].
    ScheduleRetry(Instant),
}

/// Pure lifecycle state machine for a single managed module.
///
/// Guarantees:
/// - `live_instances()` is always `0` or `1` (never two live instances for the same id).
/// - Never schedules more than `policy.max_restarts` restarts within `policy.restart_window`.
/// - Never leaves [`Status::Disabled`] except on [`LifecycleEvent::Enable`].
///
/// ```
/// use std::time::{Duration, Instant};
/// use ouro_plugin::{
///     LifecycleAction, LifecycleEvent, LifecycleMachine, RestartPolicy, Status,
/// };
///
/// let t0 = Instant::now();
/// let mut sm = LifecycleMachine::new(RestartPolicy::default(), true);
/// assert_eq!(*sm.status(), Status::Starting);
/// assert_eq!(sm.apply(LifecycleEvent::Started, t0), LifecycleAction::None);
/// assert_eq!(*sm.status(), Status::Running);
///
/// let act = sm.apply(LifecycleEvent::Crashed, t0 + Duration::from_secs(1));
/// assert!(matches!(act, LifecycleAction::ScheduleRetry(_)));
/// assert_eq!(sm.live_instances(), 0);
/// ```
#[derive(Debug, Clone)]
pub struct LifecycleMachine {
    policy: RestartPolicy,
    status: Status,
    live_instances: u8,
    restart_timestamps: VecDeque<Instant>,
}

impl LifecycleMachine {
    /// Create a new [`LifecycleMachine`] starting either in [`Status::Starting`] (when
    /// `initially_enabled` is `true`) or [`Status::Disabled`]`(`[`Reason::UserDisabled`]`)`.
    #[must_use]
    pub fn new(policy: RestartPolicy, initially_enabled: bool) -> Self {
        let (status, live_instances) = if initially_enabled {
            (Status::Starting, 1)
        } else {
            (Status::Disabled(Reason::UserDisabled), 0)
        };
        Self {
            policy,
            status,
            live_instances,
            restart_timestamps: VecDeque::new(),
        }
    }

    /// Create a [`LifecycleMachine`] initially disabled with a specific [`Reason`] (such as
    /// [`Reason::ApiMismatch`]).
    #[must_use]
    pub fn new_disabled(policy: RestartPolicy, reason: Reason) -> Self {
        Self {
            policy,
            status: Status::Disabled(reason),
            live_instances: 0,
            restart_timestamps: VecDeque::new(),
        }
    }

    /// Borrow the current [`Status`].
    #[must_use]
    pub const fn status(&self) -> &Status {
        &self.status
    }

    /// Number of live module instances tracked by this machine (`0` or `1`).
    #[must_use]
    pub const fn live_instances(&self) -> u8 {
        self.live_instances
    }

    /// Number of restarts currently recorded in the sliding window.
    #[must_use]
    pub fn restarts_in_window(&self) -> usize {
        self.restart_timestamps.len()
    }

    /// Apply `event` at synthetic timestamp `now` and return the next [`LifecycleAction`].
    pub fn apply(&mut self, event: LifecycleEvent, now: Instant) -> LifecycleAction {
        match event {
            LifecycleEvent::Enable => self.on_enable(),
            LifecycleEvent::Disable(reason) => self.on_disable(reason),
            LifecycleEvent::Started => self.on_started(),
            LifecycleEvent::StartFailed(reason) => self.on_start_failed(reason),
            LifecycleEvent::BackendAvailable => self.on_backend_available(),
            LifecycleEvent::Crashed => self.on_crashed(now),
            LifecycleEvent::RetryDue => self.on_retry_due(now),
        }
    }

    fn on_enable(&mut self) -> LifecycleAction {
        match &self.status {
            Status::Disabled(_) => {
                self.restart_timestamps.clear();
                self.status = Status::Starting;
                self.live_instances = 1;
                LifecycleAction::Start
            }
            Status::Starting | Status::Running | Status::Degraded(_) | Status::Crashed { .. } => {
                LifecycleAction::None
            }
        }
    }

    fn on_disable(&mut self, reason: Reason) -> LifecycleAction {
        if matches!(self.status, Status::Disabled(_)) {
            return LifecycleAction::None;
        }
        let had_live = self.live_instances > 0 || matches!(self.status, Status::Crashed { .. });
        self.live_instances = 0;
        self.status = Status::Disabled(reason);
        if had_live {
            LifecycleAction::Stop
        } else {
            LifecycleAction::None
        }
    }

    fn on_started(&mut self) -> LifecycleAction {
        if matches!(self.status, Status::Starting) {
            self.status = Status::Running;
            self.live_instances = 1;
        }
        LifecycleAction::None
    }

    fn on_start_failed(&mut self, reason: Reason) -> LifecycleAction {
        if matches!(self.status, Status::Starting) {
            self.status = Status::Degraded(reason);
            self.live_instances = 0;
        }
        LifecycleAction::None
    }

    fn on_backend_available(&mut self) -> LifecycleAction {
        if matches!(self.status, Status::Degraded(_)) {
            self.status = Status::Starting;
            self.live_instances = 1;
            LifecycleAction::Start
        } else {
            LifecycleAction::None
        }
    }

    fn on_crashed(&mut self, now: Instant) -> LifecycleAction {
        if matches!(self.status, Status::Disabled(_) | Status::Crashed { .. }) {
            return LifecycleAction::None;
        }

        self.live_instances = 0;
        self.prune_window(now);

        let max_restarts = usize::from(self.policy.max_restarts);
        if self.restart_timestamps.len() >= max_restarts {
            self.status = Status::Disabled(Reason::CrashLoop);
            return LifecycleAction::None;
        }

        self.restart_timestamps.push_back(now);
        let restarts = u8::try_from(self.restart_timestamps.len()).unwrap_or(u8::MAX);
        let delay = self.policy.backoff_for_attempt(restarts);
        let due = now + delay;
        self.status = Status::Crashed {
            restarts,
            next_retry: Some(due),
        };
        LifecycleAction::ScheduleRetry(due)
    }

    fn on_retry_due(&mut self, now: Instant) -> LifecycleAction {
        match self.status {
            Status::Crashed {
                next_retry: Some(due),
                ..
            } if now >= due => {
                self.status = Status::Starting;
                self.live_instances = 1;
                LifecycleAction::Start
            }
            _ => LifecycleAction::None,
        }
    }

    fn prune_window(&mut self, now: Instant) {
        self.restart_timestamps
            .retain(|ts| now.saturating_duration_since(*ts) < self.policy.restart_window);
    }
}
