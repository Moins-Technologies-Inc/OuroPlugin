//! Bounded serial-queue runner, `catch_unwind` panic isolation, over-budget timing warnings,
//! and `HostEvent::Resync` delivery (CORE-008 Slice 2).

use std::collections::BTreeMap;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::{Duration, Instant};

use ouro_config::Store;
use ouro_ipc::Bus;
use ouro_runtime::error::Trace;
use ouro_runtime::{Batch, Exec, Serial, Timer};

use crate::error::{Reason, Status};
use crate::manifest::ModuleId;
use crate::module::{Ctx, Deps, Entry, HostEvent, Module, NoticeLevel};
use crate::view::{Node, NodeId, ViewBuilder, ViewLimits, ViewTree};

use super::counters::HostCounters;
use super::queue::{OwnedAction, QueueMsg, coalesce_batch};
use super::state::{LifecycleAction, LifecycleEvent, LifecycleMachine, RestartPolicy};
use super::updates::UpdatePublisher;

/// Minimum interval between rate-limited `"built-in queue full"` warnings per module.
const FULL_WARN_INTERVAL_MS: u64 = 60_000;

/// Shared runtime environment borrowed by every serial queue runner.
#[derive(Clone)]
pub(crate) struct RunnerEnv {
    pub(crate) exec: Exec,
    pub(crate) bus: Bus,
    pub(crate) store: Arc<Store>,
    pub(crate) publisher: UpdatePublisher,
    pub(crate) counters: Arc<HostCounters>,
    pub(crate) view_limits: ViewLimits,
    pub(crate) builtin_budget_ms: u32,
    pub(crate) dispatch: tracing::Dispatch,
}

/// Per-module state shared between [`crate::Host`] and the module's serial queue.
pub(crate) struct SharedSlot {
    pub(crate) id: ModuleId,
    pub(crate) status: Mutex<Status>,
    pub(crate) resync_pending: AtomicBool,
    pub(crate) dropped_events: AtomicU64,
    last_full_warn_ms: AtomicU64,
    epoch: Instant,
    queue_capacity: usize,
    queue_weak: OnceLock<Weak<Serial<QueueMsg>>>,
}

impl SharedSlot {
    pub(crate) fn new(id: ModuleId, initial_status: Status, queue_capacity: usize) -> Self {
        Self {
            id,
            status: Mutex::new(initial_status),
            resync_pending: AtomicBool::new(false),
            dropped_events: AtomicU64::new(0),
            last_full_warn_ms: AtomicU64::new(0),
            epoch: Instant::now(),
            queue_capacity,
            queue_weak: OnceLock::new(),
        }
    }

    pub(crate) fn bind_queue(&self, queue: &Arc<Serial<QueueMsg>>) {
        if self.queue_weak.set(Arc::downgrade(queue)).is_err() {
            tracing::warn!(module = %self.id, "serial queue handle already bound");
        }
    }

    pub(crate) fn status_snapshot(&self) -> Status {
        self.status
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    pub(crate) fn set_status(&self, next: Status) {
        let mut guard = self
            .status
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = next;
    }

    pub(crate) fn mark_event_dropped(&self) {
        let dropped = self
            .dropped_events
            .fetch_add(1, Ordering::AcqRel)
            .saturating_add(1);
        self.resync_pending.store(true, Ordering::Release);
        self.warn_queue_full_rate_limited(dropped);
    }

    pub(crate) fn warn_queue_full_rate_limited(&self, dropped_events: u64) {
        let now_ms = u64::try_from(self.epoch.elapsed().as_millis())
            .unwrap_or(u64::MAX)
            .saturating_add(1);
        let prev = self.last_full_warn_ms.load(Ordering::Relaxed);
        if (prev == 0 || now_ms.saturating_sub(prev) >= FULL_WARN_INTERVAL_MS)
            && self
                .last_full_warn_ms
                .compare_exchange(prev, now_ms, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok()
        {
            tracing::warn!(
                module = %self.id,
                capacity = self.queue_capacity,
                dropped_events,
                "built-in queue full"
            );
        }
    }
}

/// Mutable state for one built-in module, owned exclusively by its serial queue.
pub(crate) struct ModuleSlot {
    entry: &'static Entry,
    shared: Arc<SharedSlot>,
    machine: LifecycleMachine,
    instance: Option<Box<dyn Module>>,
    view_buf: Vec<Node>,
    last_tree: Arc<ViewTree>,
    retry_timer: Option<Timer>,
}

impl ModuleSlot {
    pub(crate) fn new(
        entry: &'static Entry,
        shared: Arc<SharedSlot>,
        policy: RestartPolicy,
        initially_enabled: bool,
        api_mismatch: Option<Reason>,
    ) -> Self {
        let machine = match api_mismatch {
            Some(reason) => LifecycleMachine::new_disabled(policy, reason),
            None => LifecycleMachine::new(policy, initially_enabled),
        };
        let empty_tree = Arc::new(ViewTree::empty());
        Self {
            entry,
            shared,
            machine,
            instance: None,
            view_buf: Vec::new(),
            last_tree: empty_tree,
            retry_timer: None,
        }
    }

    fn cancel_retry_timer(&mut self) {
        if let Some(timer) = self.retry_timer.take() {
            timer.cancel();
        }
    }

    fn drop_instance_safely(&mut self) {
        if let Some(inst) = self.instance.take()
            && catch_unwind(AssertUnwindSafe(move || drop(inst))).is_err()
        {
            tracing::error!(module = %self.shared.id, call = "drop", "built-in panicked during drop");
        }
    }
}

impl Drop for ModuleSlot {
    fn drop(&mut self) {
        self.cancel_retry_timer();
        if let Some(mut inst) = self.instance.take() {
            if catch_unwind(AssertUnwindSafe(|| {
                inst.stop();
            }))
            .is_err()
            {
                tracing::error!(module = %self.shared.id, call = "stop", "built-in panicked during shutdown");
            }
            if catch_unwind(AssertUnwindSafe(move || drop(inst))).is_err() {
                tracing::error!(module = %self.shared.id, call = "drop", "built-in panicked during shutdown drop");
            }
        }
    }
}

/// Queue state holding either one module (default `queue_per_module = true`) or all built-ins
/// (diagnosis mode `queue_per_module = false`).
pub(crate) struct QueueState {
    pub(crate) env: RunnerEnv,
    pub(crate) slots: BTreeMap<ModuleId, ModuleSlot>,
}

impl QueueState {
    pub(crate) fn on_batch(&mut self, batch: &mut Batch<'_, QueueMsg>) {
        let dispatch = self.env.dispatch.clone();
        tracing::dispatcher::with_default(&dispatch, || {
            let raw: Vec<QueueMsg> = batch.drain().collect();
            let coalesced = coalesce_batch(raw, &self.env.counters);

            for msg in coalesced {
                let id = msg.module_id().clone();
                if let Some(slot) = self.slots.get_mut(&id) {
                    dispatch_one(&self.env, slot, msg);
                }
            }
        });
    }
}

fn dispatch_one(env: &RunnerEnv, slot: &mut ModuleSlot, msg: QueueMsg) {
    match msg {
        QueueMsg::Start { .. } => {
            if matches!(slot.machine.status(), Status::Starting) {
                start_instance(env, slot);
            }
        }
        QueueMsg::Enable { .. } => {
            slot.cancel_retry_timer();
            let act = slot.machine.apply(LifecycleEvent::Enable, Instant::now());
            sync_status(slot);
            if act == LifecycleAction::Start {
                start_instance(env, slot);
            }
        }
        QueueMsg::Disable { reason, .. } => {
            slot.cancel_retry_timer();
            let act = slot
                .machine
                .apply(LifecycleEvent::Disable(reason), Instant::now());
            if act == LifecycleAction::Stop || slot.instance.is_some() {
                stop_instance(env, slot);
            }
            sync_and_publish(env, slot);
        }
        QueueMsg::RetryDue { .. } => {
            slot.retry_timer = None;
            let act = slot.machine.apply(LifecycleEvent::RetryDue, Instant::now());
            sync_status(slot);
            if act == LifecycleAction::Start {
                start_instance(env, slot);
            }
        }
        QueueMsg::BackendAvailable { .. } => {
            let act = slot
                .machine
                .apply(LifecycleEvent::BackendAvailable, Instant::now());
            sync_status(slot);
            if act == LifecycleAction::Start {
                start_instance(env, slot);
            }
        }
        QueueMsg::Invoke { node, action, .. } => {
            if !matches!(slot.machine.status(), Status::Running) || slot.instance.is_none() {
                return;
            }
            if !flush_resync_if_pending(env, slot) {
                return;
            }
            invoke_instance(env, slot, node, action);
        }
        QueueMsg::Event { event, .. } => {
            if !matches!(slot.machine.status(), Status::Running) || slot.instance.is_none() {
                return;
            }
            if !flush_resync_if_pending(env, slot) {
                return;
            }
            deliver_event(env, slot, &event);
        }
    }
}

fn flush_resync_if_pending(env: &RunnerEnv, slot: &mut ModuleSlot) -> bool {
    if slot.shared.resync_pending.swap(false, Ordering::AcqRel) {
        return deliver_event(env, slot, &HostEvent::Resync);
    }
    true
}

fn check_budget(env: &RunnerEnv, id: &ModuleId, call: &'static str, started: Instant) {
    let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    if elapsed_ms > u64::from(env.builtin_budget_ms) {
        env.counters.inc_over_budget();
        tracing::warn!(
            module = %id,
            call,
            elapsed_ms,
            "built-in over budget"
        );
    }
}

fn start_instance(env: &RunnerEnv, slot: &mut ModuleSlot) {
    slot.drop_instance_safely();
    let id = slot.shared.id.clone();

    // 1. Construct via Entry::make inside catch_unwind.
    let make_res = {
        let span = tracing::debug_span!("plugin.builtin.call", module = %id, call = "make");
        let _enter = span.enter();
        let started = Instant::now();
        let deps = Deps::new(&env.exec, &env.bus, &env.store);
        let res = catch_unwind(AssertUnwindSafe(|| (slot.entry.make)(&deps)));
        check_budget(env, &id, "make", started);
        res
    };

    let mut inst = match make_res {
        Ok(Ok(inst)) => inst,
        Ok(Err(err)) => {
            let reason = Reason::BackendUnavailable {
                detail: err.to_string(),
            };
            let act = slot
                .machine
                .apply(LifecycleEvent::StartFailed(reason), Instant::now());
            debug_assert_eq!(act, LifecycleAction::None);
            sync_and_publish(env, slot);
            return;
        }
        Err(_) => {
            handle_panic(env, slot, "make");
            return;
        }
    };

    // 2. Start module inside catch_unwind.
    let start_res = {
        let span = tracing::debug_span!("plugin.builtin.call", module = %id, call = "start");
        let _enter = span.enter();
        let started = Instant::now();
        let mut redraw = false;
        let mut on_redraw = || redraw = true;
        let mut on_notice = |level: NoticeLevel, _text: &str| {
            tracing::debug!(module = %id, ?level, "built-in notice emitted");
        };
        let mut ctx = Ctx::new(
            &env.exec,
            &env.bus,
            &env.store,
            &mut on_redraw,
            &mut on_notice,
        );
        let res = catch_unwind(AssertUnwindSafe(|| inst.start(&mut ctx)));
        check_budget(env, &id, "start", started);
        res
    };

    match start_res {
        Ok(Ok(())) => {}
        Ok(Err(err)) => {
            if catch_unwind(AssertUnwindSafe(move || drop(inst))).is_err() {
                tracing::error!(module = %id, call = "drop", "built-in panicked during drop");
            }
            let reason = Reason::BackendUnavailable {
                detail: err.to_string(),
            };
            let act = slot
                .machine
                .apply(LifecycleEvent::StartFailed(reason), Instant::now());
            debug_assert_eq!(act, LifecycleAction::None);
            sync_and_publish(env, slot);
            return;
        }
        Err(_) => {
            if catch_unwind(AssertUnwindSafe(move || drop(inst))).is_err() {
                tracing::error!(module = %id, call = "drop", "built-in panicked during drop");
            }
            handle_panic(env, slot, "start");
            return;
        }
    }

    // 3. Initial view() inside catch_unwind.
    if !rebuild_view(env, slot, inst.as_ref()) {
        if catch_unwind(AssertUnwindSafe(move || drop(inst))).is_err() {
            tracing::error!(module = %id, call = "drop", "built-in panicked during drop");
        }
        handle_panic(env, slot, "view");
        return;
    }

    slot.instance = Some(inst);
    let act = slot.machine.apply(LifecycleEvent::Started, Instant::now());
    debug_assert_eq!(act, LifecycleAction::None);
    tracing::info!(
        module = %id,
        transport = "builtin",
        sandboxed = false,
        "module started"
    );
    sync_and_publish(env, slot);
}

fn stop_instance(env: &RunnerEnv, slot: &mut ModuleSlot) {
    let Some(mut inst) = slot.instance.take() else {
        return;
    };
    let id = slot.shared.id.clone();
    let span = tracing::debug_span!("plugin.builtin.call", module = %id, call = "stop");
    let _enter = span.enter();
    let started = Instant::now();
    let res = catch_unwind(AssertUnwindSafe(|| inst.stop()));
    check_budget(env, &id, "stop", started);
    if res.is_err() {
        tracing::error!(
            module = %id,
            call = "stop",
            trace = ?Trace::capture(),
            "built-in panicked"
        );
    }
    if catch_unwind(AssertUnwindSafe(move || drop(inst))).is_err() {
        tracing::error!(module = %id, call = "drop", "built-in panicked during drop");
    }
    tracing::info!(module = %id, transport = "builtin", "module stopped");
}

fn invoke_instance(env: &RunnerEnv, slot: &mut ModuleSlot, node: NodeId, action: OwnedAction) {
    let id = slot.shared.id.clone();
    let action_kind = action.kind_name();
    let invoke_span = tracing::debug_span!(
        "plugin.invoke",
        module = %id,
        node = node.0,
        action = action_kind
    );
    let _invoke_enter = invoke_span.enter();
    tracing::debug!(
        module = %id,
        node = node.0,
        action = action_kind,
        "invoke dispatched"
    );

    let mut redraw = false;
    let res = {
        let Some(inst) = slot.instance.as_mut() else {
            return;
        };
        let call_span = tracing::debug_span!("plugin.builtin.call", module = %id, call = "invoke");
        let _call_enter = call_span.enter();
        let started = Instant::now();
        let mut on_redraw = || redraw = true;
        let mut on_notice = |level: NoticeLevel, _text: &str| {
            tracing::debug!(module = %id, ?level, "built-in notice emitted");
        };
        let mut ctx = Ctx::new(
            &env.exec,
            &env.bus,
            &env.store,
            &mut on_redraw,
            &mut on_notice,
        );
        let r = catch_unwind(AssertUnwindSafe(|| {
            inst.invoke(node, action.as_borrowed(), &mut ctx)
        }));
        check_budget(env, &id, "invoke", started);
        r
    };

    match res {
        Ok(Ok(())) => {
            if redraw {
                let panicked = match slot.instance.take() {
                    Some(inst) => {
                        let ok = rebuild_view(env, slot, inst.as_ref());
                        if ok {
                            slot.instance = Some(inst);
                            false
                        } else {
                            if catch_unwind(AssertUnwindSafe(move || drop(inst))).is_err() {
                                tracing::error!(module = %id, call = "drop", "built-in panicked during drop");
                            }
                            true
                        }
                    }
                    None => false,
                };
                if panicked {
                    handle_panic(env, slot, "view");
                    return;
                }
                sync_and_publish(env, slot);
            }
        }
        Ok(Err(err)) => {
            tracing::warn!(module = %id, node = node.0, error = %err, "built-in invoke failed");
        }
        Err(_) => {
            slot.drop_instance_safely();
            handle_panic(env, slot, "invoke");
        }
    }
}

fn deliver_event(env: &RunnerEnv, slot: &mut ModuleSlot, event: &HostEvent) -> bool {
    let id = slot.shared.id.clone();
    let mut redraw = false;
    let res = {
        let Some(inst) = slot.instance.as_mut() else {
            return false;
        };
        let call_span = tracing::debug_span!("plugin.builtin.call", module = %id, call = "event");
        let _call_enter = call_span.enter();
        let started = Instant::now();
        let mut on_redraw = || redraw = true;
        let mut on_notice = |level: NoticeLevel, _text: &str| {
            tracing::debug!(module = %id, ?level, "built-in notice emitted");
        };
        let mut ctx = Ctx::new(
            &env.exec,
            &env.bus,
            &env.store,
            &mut on_redraw,
            &mut on_notice,
        );
        let r = catch_unwind(AssertUnwindSafe(|| inst.event(event, &mut ctx)));
        check_budget(env, &id, "event", started);
        r
    };

    match res {
        Ok(Ok(())) => {
            if redraw {
                let panicked = match slot.instance.take() {
                    Some(inst) => {
                        let ok = rebuild_view(env, slot, inst.as_ref());
                        if ok {
                            slot.instance = Some(inst);
                            false
                        } else {
                            if catch_unwind(AssertUnwindSafe(move || drop(inst))).is_err() {
                                tracing::error!(module = %id, call = "drop", "built-in panicked during drop");
                            }
                            true
                        }
                    }
                    None => false,
                };
                if panicked {
                    handle_panic(env, slot, "view");
                    return false;
                }
                sync_and_publish(env, slot);
            }
            true
        }
        Ok(Err(err)) => {
            tracing::warn!(module = %id, error = %err, "built-in event failed");
            true
        }
        Err(_) => {
            slot.drop_instance_safely();
            handle_panic(env, slot, "event");
            false
        }
    }
}

/// Returns `false` if `Module::view` panicked.
fn rebuild_view(env: &RunnerEnv, slot: &mut ModuleSlot, inst: &dyn Module) -> bool {
    let id = slot.shared.id.clone();
    let span = tracing::debug_span!("plugin.builtin.call", module = %id, call = "view");
    let _enter = span.enter();
    let started = Instant::now();
    let res = catch_unwind(AssertUnwindSafe(|| {
        let mut vb = ViewBuilder::new(&mut slot.view_buf, env.view_limits);
        inst.view(&mut vb);
        vb.finish()
    }));
    check_budget(env, &id, "view", started);
    let elapsed_us = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);

    match res {
        Ok(Ok(tree)) => {
            tracing::debug!(
                module = %id,
                nodes = tree.nodes().len(),
                elapsed_us,
                "view pulled"
            );
            slot.last_tree = Arc::new(tree);
            true
        }
        Ok(Err(err)) => {
            tracing::warn!(module = %id, reason = %err, "built-in produced invalid view tree");
            true
        }
        Err(_) => false,
    }
}

fn handle_panic(env: &RunnerEnv, slot: &mut ModuleSlot, call: &'static str) {
    let id = slot.shared.id.clone();
    tracing::error!(
        module = %id,
        call,
        trace = ?Trace::capture(),
        "built-in panicked"
    );

    let now = Instant::now();
    let act = slot.machine.apply(LifecycleEvent::Crashed, now);
    match act {
        LifecycleAction::ScheduleRetry(due) => {
            let attempt = slot.machine.restarts_in_window();
            let delay = due.saturating_duration_since(now);
            let backoff_ms = u64::try_from(delay.as_millis()).unwrap_or(u64::MAX);
            env.counters.inc_restarts();
            tracing::warn!(
                module = %id,
                attempt,
                backoff_ms,
                "module crashed; scheduling restart"
            );
            slot.cancel_retry_timer();
            if let Some(weak) = slot.shared.queue_weak.get().cloned() {
                let mod_id = id.clone();
                let timer = env.exec.timer(
                    "plugin.restart",
                    delay.max(Duration::from_millis(1)),
                    move || {
                        if let Some(q) = weak.upgrade()
                            && let Err(err) = q.try_send(QueueMsg::RetryDue {
                                module: mod_id.clone(),
                            })
                        {
                            tracing::warn!(module = %mod_id, error = %err, "failed to enqueue retry");
                        }
                    },
                );
                slot.retry_timer = Some(timer);
            }
        }
        LifecycleAction::None => {
            if matches!(slot.machine.status(), Status::Disabled(Reason::CrashLoop)) {
                tracing::error!(
                    module = %id,
                    reason = "crash_loop",
                    restarts = slot.machine.restarts_in_window(),
                    "module disabled"
                );
            }
        }
        LifecycleAction::Start | LifecycleAction::Stop => {}
    }

    sync_and_publish(env, slot);
}

fn sync_status(slot: &ModuleSlot) {
    slot.shared.set_status(slot.machine.status().clone());
}

fn sync_and_publish(env: &RunnerEnv, slot: &ModuleSlot) {
    let status = slot.machine.status().clone();
    slot.shared.set_status(status.clone());
    env.publisher
        .publish((slot.shared.id.clone(), Arc::clone(&slot.last_tree), status));
}
