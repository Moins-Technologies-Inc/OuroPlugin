//! Unit and property tests for the pure host lifecycle state machine (CORE-008 Slice 2).

use std::time::{Duration, Instant};

use ouro_plugin::{
    LifecycleAction, LifecycleEvent, LifecycleMachine, Reason, RestartPolicy, Status,
};
use proptest::prelude::*;

fn test_policy(max_restarts: u8, window_s: u64) -> RestartPolicy {
    RestartPolicy {
        backoff_ms: vec![1_000, 2_000, 5_000, 15_000, 60_000],
        max_restarts,
        restart_window: Duration::from_secs(window_s),
    }
}

#[test]
fn happy_path_start_crash_backoff_and_restart() {
    let t0 = Instant::now();
    let mut sm = LifecycleMachine::new(test_policy(5, 600), true);
    assert_eq!(*sm.status(), Status::Starting);
    assert_eq!(sm.live_instances(), 1);

    assert_eq!(sm.apply(LifecycleEvent::Started, t0), LifecycleAction::None);
    assert_eq!(*sm.status(), Status::Running);
    assert_eq!(sm.live_instances(), 1);

    let act = sm.apply(LifecycleEvent::Crashed, t0 + Duration::from_secs(1));
    let due = t0 + Duration::from_secs(2);
    assert_eq!(act, LifecycleAction::ScheduleRetry(due));
    assert_eq!(
        *sm.status(),
        Status::Crashed {
            restarts: 1,
            next_retry: Some(due),
        }
    );
    assert_eq!(sm.live_instances(), 0);

    // Early RetryDue must be a no-op.
    assert_eq!(
        sm.apply(LifecycleEvent::RetryDue, due - Duration::from_millis(1)),
        LifecycleAction::None
    );
    assert_eq!(sm.live_instances(), 0);

    // At due instant, machine transitions to Starting and requests Start.
    assert_eq!(
        sm.apply(LifecycleEvent::RetryDue, due),
        LifecycleAction::Start
    );
    assert_eq!(*sm.status(), Status::Starting);
    assert_eq!(sm.live_instances(), 1);

    assert_eq!(
        sm.apply(LifecycleEvent::Started, due + Duration::from_millis(5)),
        LifecycleAction::None
    );
    assert_eq!(*sm.status(), Status::Running);
}

#[test]
fn crash_loop_disables_after_max_restarts_in_window_and_reenable_resets() {
    let mut now = Instant::now();
    let mut sm = LifecycleMachine::new(test_policy(5, 600), true);
    sm.apply(LifecycleEvent::Started, now);

    let expected_backoffs = [1_000u64, 2_000, 5_000, 15_000, 60_000];
    for (idx, backoff_ms) in expected_backoffs.iter().enumerate() {
        let act = sm.apply(LifecycleEvent::Crashed, now);
        let due = now + Duration::from_millis(*backoff_ms);
        assert_eq!(act, LifecycleAction::ScheduleRetry(due));
        assert_eq!(
            *sm.status(),
            Status::Crashed {
                restarts: u8::try_from(idx + 1).expect("idx fits u8"),
                next_retry: Some(due),
            }
        );
        now = due;
        assert_eq!(
            sm.apply(LifecycleEvent::RetryDue, now),
            LifecycleAction::Start
        );
        sm.apply(LifecycleEvent::Started, now);
    }

    // 6th crash inside the 600 s window exceeds max_restarts (5) -> Disabled(CrashLoop).
    assert_eq!(
        sm.apply(LifecycleEvent::Crashed, now + Duration::from_secs(1)),
        LifecycleAction::None
    );
    assert_eq!(*sm.status(), Status::Disabled(Reason::CrashLoop));
    assert_eq!(sm.live_instances(), 0);

    // Explicit re-enable clears the crash loop and starts again.
    assert_eq!(
        sm.apply(LifecycleEvent::Enable, now + Duration::from_secs(2)),
        LifecycleAction::Start
    );
    assert_eq!(*sm.status(), Status::Starting);
    assert_eq!(sm.live_instances(), 1);
    assert_eq!(sm.restarts_in_window(), 0);
}

#[test]
fn sliding_window_expiry_allows_further_restarts() {
    let mut now = Instant::now();
    let mut sm = LifecycleMachine::new(test_policy(2, 60), true);
    sm.apply(LifecycleEvent::Started, now);

    for _ in 0..2 {
        if let LifecycleAction::ScheduleRetry(due) = sm.apply(LifecycleEvent::Crashed, now) {
            now = due;
            assert_eq!(
                sm.apply(LifecycleEvent::RetryDue, now),
                LifecycleAction::Start
            );
            sm.apply(LifecycleEvent::Started, now);
        } else {
            panic!("expected ScheduleRetry");
        }
    }

    // Advance past the 60 s window; next crash must schedule a retry, not CrashLoop.
    now += Duration::from_secs(61);
    assert!(matches!(
        sm.apply(LifecycleEvent::Crashed, now),
        LifecycleAction::ScheduleRetry(_)
    ));
    assert!(matches!(*sm.status(), Status::Crashed { restarts: 1, .. }));
}

#[test]
fn degraded_start_failure_retries_on_backend_available() {
    let t0 = Instant::now();
    let mut sm = LifecycleMachine::new(test_policy(5, 600), true);
    let reason = Reason::BackendUnavailable {
        detail: "Bluetooth service not running".to_owned(),
    };
    assert_eq!(
        sm.apply(LifecycleEvent::StartFailed(reason.clone()), t0),
        LifecycleAction::None
    );
    assert_eq!(*sm.status(), Status::Degraded(reason));
    assert_eq!(sm.live_instances(), 0);

    assert_eq!(
        sm.apply(
            LifecycleEvent::BackendAvailable,
            t0 + Duration::from_secs(2)
        ),
        LifecycleAction::Start
    );
    assert_eq!(*sm.status(), Status::Starting);
    assert_eq!(sm.live_instances(), 1);
}

#[derive(Debug, Clone)]
enum StepKind {
    Enable,
    Disable,
    Started,
    StartFailed,
    BackendAvailable,
    Crashed,
    RetryDue,
}

fn step_strategy() -> impl Strategy<Value = (StepKind, u64)> {
    let kind = prop_oneof![
        Just(StepKind::Enable),
        Just(StepKind::Disable),
        Just(StepKind::Started),
        Just(StepKind::StartFailed),
        Just(StepKind::BackendAvailable),
        Just(StepKind::Crashed),
        Just(StepKind::RetryDue),
    ];
    (kind, 0u64..=120_000u64)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn prop_state_machine_invariants(
        max_restarts in 1u8..=8u8,
        window_s in 10u64..=300u64,
        initially_enabled in any::<bool>(),
        steps in prop::collection::vec(step_strategy(), 1..=80),
    ) {
        let mut now = Instant::now();
        let window = Duration::from_secs(window_s);
        let mut sm = LifecycleMachine::new(test_policy(max_restarts, window_s), initially_enabled);
        let mut scheduled_restarts: Vec<Instant> = Vec::new();

        for (kind, delta_ms) in steps {
            now += Duration::from_millis(delta_ms);
            let was_disabled = matches!(*sm.status(), Status::Disabled(_));

            let ev = match kind {
                StepKind::Enable => LifecycleEvent::Enable,
                StepKind::Disable => LifecycleEvent::Disable(Reason::UserDisabled),
                StepKind::Started => LifecycleEvent::Started,
                StepKind::StartFailed => LifecycleEvent::StartFailed(Reason::BackendUnavailable {
                    detail: "offline".to_owned(),
                }),
                StepKind::BackendAvailable => LifecycleEvent::BackendAvailable,
                StepKind::Crashed => LifecycleEvent::Crashed,
                StepKind::RetryDue => LifecycleEvent::RetryDue,
            };

            let is_enable = matches!(ev, LifecycleEvent::Enable);
            let act = sm.apply(ev, now);

            // Invariant 1: never more than 1 live instance per module.
            prop_assert!(sm.live_instances() <= 1);

            // Invariant 2: never leaves Disabled except on Enable.
            if was_disabled && !is_enable {
                prop_assert!(matches!(*sm.status(), Status::Disabled(_)));
                prop_assert_eq!(act, LifecycleAction::None);
            }

            // Invariant 3: explicit Enable clears the crash-loop history.
            if is_enable && was_disabled {
                scheduled_restarts.clear();
            }

            if matches!(act, LifecycleAction::ScheduleRetry(_)) {
                scheduled_restarts.push(now);
                let in_window = scheduled_restarts
                    .iter()
                    .filter(|ts| now.saturating_duration_since(**ts) < window)
                    .count();
                prop_assert!(
                    in_window <= usize::from(max_restarts),
                    "in_window={} exceeded max_restarts={}",
                    in_window,
                    max_restarts
                );
            }
        }
    }
}
