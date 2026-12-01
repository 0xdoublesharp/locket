//! Signal supervision for `locket run` children.
//!
//! Ctrl-C in a terminal reaches the whole foreground process group. Without
//! supervision, Locket dies alongside the child it launched and never writes
//! the `RUN_POLICY` audit row. While a supervised child runs, Locket catches
//! `SIGINT` and `SIGTERM` instead, so it can wait for the child and record
//! how the run ended.
//!
//! Supervision is opt-in per process. The real `main` enables it; in-process
//! tests leave it disabled because the handler is process-global and other
//! tests deliver signals to the test binary on purpose.
//!
//! The handler stays installed once registered: `unsafe_code` is forbidden,
//! so the original disposition cannot be reinstated. Instead, a signal that
//! arrives while no child is supervised terminates Locket with the
//! conventional `128 + signal` exit code, which emulates the default action.
//! Handlers are caught rather than ignored, so the exec'd child starts with
//! default dispositions.
//!
//! The listener is a dedicated thread blocked on `signal_hook`'s self-pipe
//! (`SignalsInfo::forever`), not a task on any async runtime, and it reads
//! the clock as soon as it wakes, before any lock or dispatch work. An
//! interrupt is timed within microseconds of delivery, however late the rest
//! of its dispatch runs.
//!
//! The listener still learns of a signal some time after it is posted. A
//! child that handles `SIGINT` can exit and be reaped in that gap, so the
//! signal handler itself also sets an atomic flag (`signal_hook::flag`, which
//! is async-signal-safe). Scoring and the pre-spawn check read that flag, so
//! an interrupt posted before the child was reaped always counts.
//!
//! On a terminal, Ctrl-C reaches the whole foreground group, child included,
//! so Locket does not forward it. A `SIGINT` addressed to Locket alone (such
//! as `kill -INT <locket-pid>` from another shell) never reaches the child by
//! itself, and the two look alike apart from their sender. The listener reads
//! the sender PID (`WithOrigin`) and forwards a `SIGINT` unless it came from
//! one of Locket's ancestors: the terminal, multiplexer, `sshd` or pty host
//! that writes the pty is an ancestor in normal setups, while another shell
//! is not. A signal with no sender (Linux reports terminal signals as sent by
//! the kernel) is not forwarded. The ancestor set is read once, on the first
//! signal that needs it. See `docs/specs/project-cli.md` for the limits.
//!
//! Windows has no supervision: the console delivers Ctrl-C to every attached
//! process and Locket keeps its default handling there.

#[cfg(unix)]
use std::collections::BTreeMap;
#[cfg(unix)]
use std::sync::atomic::AtomicU64;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Instant;

static ENABLED: AtomicBool = AtomicBool::new(false);

/// Enables child signal supervision for the rest of this process.
pub fn enable() {
    ENABLED.store(true, Ordering::SeqCst);
}

/// Signals Locket sends or forwards to a supervised child.
#[cfg_attr(not(unix), allow(dead_code))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ChildSignal {
    /// `SIGINT`, the terminal interrupt.
    Interrupt,
    /// `SIGTERM`, a polite termination request.
    Terminate,
    /// `SIGKILL`.
    Kill,
}

/// Process or process group that receives signals for a supervised child.
#[cfg_attr(not(unix), allow(dead_code))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SignalTarget {
    /// Child process ID. Also the process group ID when `group` is set.
    pub pid: u32,
    /// Whether the child leads its own process group.
    pub group: bool,
}

/// Sends `signal` to `target`. On Windows only [`ChildSignal::Kill`] has an
/// equivalent, and callers terminate the child handle directly instead.
#[cfg_attr(not(unix), allow(clippy::missing_const_for_fn))]
pub fn send_signal(target: SignalTarget, signal: ChildSignal) -> bool {
    #[cfg(unix)]
    {
        use rustix::process::{Pid, Signal, kill_process, kill_process_group};

        let Some(pid) = i32::try_from(target.pid).ok().and_then(Pid::from_raw) else {
            return false;
        };
        let signal = match signal {
            ChildSignal::Interrupt => Signal::INT,
            ChildSignal::Terminate => Signal::TERM,
            ChildSignal::Kill => Signal::KILL,
        };
        if target.group { kill_process_group(pid, signal) } else { kill_process(pid, signal) }
            .is_ok()
    }
    #[cfg(not(unix))]
    {
        let _ = (target, signal);
        false
    }
}

// Windows never constructs a watch state; the type stays for shared code.
#[cfg_attr(not(unix), allow(dead_code))]
#[derive(Default)]
struct Slot {
    target: Option<SignalTarget>,
    pending: Vec<ChildSignal>,
    finished: bool,
    /// When Locket first received `SIGINT` or `SIGTERM` during the run.
    interrupted_at: Option<Instant>,
    /// When `attach` sent the child a `SIGINT` for an interrupt the listener
    /// had not dispatched yet. That interrupt is not forwarded a second time.
    missed_sent_at: Option<Instant>,
}

/// One signal as the listener received it.
#[cfg_attr(not(unix), allow(dead_code))]
#[derive(Clone, Copy, Debug)]
struct Delivery {
    signal: ChildSignal,
    /// Read as soon as the listener woke for the signal.
    at: Instant,
    /// PID of the sending process, when the kernel reports one.
    sender: Option<u32>,
}

#[cfg_attr(not(unix), allow(dead_code))]
struct WatchState {
    interrupted: AtomicBool,
    forward_interrupt: bool,
    /// Whether a PID is one of Locket's ancestors.
    is_ancestor: fn(u32) -> bool,
    slot: Mutex<Slot>,
}

impl WatchState {
    #[cfg(unix)]
    fn new(forward_interrupt: bool, is_ancestor: fn(u32) -> bool) -> Self {
        Self {
            interrupted: AtomicBool::new(false),
            forward_interrupt,
            is_ancestor,
            slot: Mutex::new(Slot::default()),
        }
    }

    /// Whether Locket sends this signal on to the child itself.
    ///
    /// The terminal never sends SIGTERM to the foreground group, so a
    /// SIGTERM addressed to Locket is always forwarded. Otherwise
    /// `kill <locket-pid>` could not stop the run. A SIGINT is forwarded
    /// where the terminal does not deliver it (`forward_interrupt`), or when
    /// its sender is not an ancestor: the terminal did not send it.
    #[cfg(unix)]
    fn forwards(&self, delivery: Delivery) -> bool {
        delivery.signal == ChildSignal::Terminate
            || self.forward_interrupt
            || delivery.sender.is_some_and(|pid| !(self.is_ancestor)(pid))
    }

    #[cfg(unix)]
    fn receive(&self, delivery: Delivery) {
        let mut slot = self.slot.lock().unwrap_or_else(PoisonError::into_inner);
        if slot.finished {
            return;
        }
        slot.interrupted_at.get_or_insert(delivery.at);
        self.interrupted.store(true, Ordering::SeqCst);
        if !self.forwards(delivery) {
            return;
        }
        // `attach` already sent the child SIGINT for an interrupt delivered
        // before it, which the listener had not dispatched yet.
        let signal = delivery.signal;
        if signal == ChildSignal::Interrupt
            && slot.missed_sent_at.is_some_and(|sent| delivery.at <= sent)
        {
            return;
        }
        match slot.target {
            Some(target) => {
                send_signal(target, signal);
            }
            None => slot.pending.push(signal),
        }
    }
}

/// Supervises one child run. While the watch is alive, `SIGINT` and
/// `SIGTERM` mark the run interrupted instead of terminating Locket. Keep it
/// alive until the run's audit row is written.
pub struct ChildSignalWatch {
    state: Option<Arc<WatchState>>,
    #[cfg(unix)]
    id: u64,
}

impl ChildSignalWatch {
    /// Starts supervision before the child is spawned. When supervision is
    /// disabled or unavailable, the watch is inert and Locket keeps the
    /// default signal behaviour.
    ///
    /// `forward_interrupt` forwards `SIGINT` to the child, for runs where the
    /// terminal does not deliver it: stdin is not a terminal, or the child
    /// leads its own process group.
    #[must_use]
    #[cfg_attr(not(unix), allow(clippy::missing_const_for_fn))]
    pub fn begin(forward_interrupt: bool) -> Self {
        #[cfg(unix)]
        {
            if ENABLED.load(Ordering::SeqCst) && listener::ensure_running() {
                // A signal posted before this run belongs to an earlier one.
                listener::clear_posted_interrupt();
                let state = Arc::new(WatchState::new(forward_interrupt, listener::is_ancestor));
                let id = listener::register(Arc::clone(&state));
                return Self { state: Some(state), id };
            }
            Self { state: None, id: 0 }
        }
        #[cfg(not(unix))]
        {
            let _ = forward_interrupt;
            Self { state: None }
        }
    }

    /// Records the spawned child and delivers signals that arrived before it
    /// existed.
    ///
    /// On a terminal Locket does not forward Ctrl-C, because the terminal
    /// sends it to the child as well. A Ctrl-C that arrived after the
    /// pre-spawn check but before the child existed reached Locket alone, so
    /// the child gets `SIGINT` here instead of running on unsignalled.
    pub fn attach(&self, target: SignalTarget) {
        let Some(state) = &self.state else { return };
        let mut slot = state.slot.lock().unwrap_or_else(PoisonError::into_inner);
        slot.target = Some(target);
        let pending = std::mem::take(&mut slot.pending);
        let missed = !state.forward_interrupt && pending.is_empty() && self.interrupted();
        for signal in pending {
            send_signal(target, signal);
        }
        if missed {
            send_signal(target, ChildSignal::Interrupt);
            slot.missed_sent_at = Some(Instant::now());
        }
    }

    /// Stops forwarding once the child has been reaped, so a recycled PID
    /// never receives a forwarded signal.
    pub fn finish(&self) {
        let Some(state) = &self.state else { return };
        let mut slot = state.slot.lock().unwrap_or_else(PoisonError::into_inner);
        slot.target = None;
        slot.pending.clear();
        slot.finished = true;
    }

    /// Whether `SIGINT` or `SIGTERM` reached Locket during the run. This
    /// includes a signal the handler has seen but the listener has not yet
    /// dispatched.
    #[must_use]
    pub fn interrupted(&self) -> bool {
        self.state.as_ref().is_some_and(|state| {
            state.interrupted.load(Ordering::SeqCst) || listener::interrupt_posted()
        })
    }

    /// When Locket first received `SIGINT` or `SIGTERM` during the run. An
    /// interrupted run is scored by this instant rather than by how long the
    /// child took to shut down.
    #[must_use]
    pub fn interrupted_at(&self) -> Option<Instant> {
        let state = self.state.as_ref()?;
        state.slot.lock().unwrap_or_else(PoisonError::into_inner).interrupted_at
    }
}

impl Drop for ChildSignalWatch {
    fn drop(&mut self) {
        #[cfg(unix)]
        if self.state.is_some() {
            listener::unregister(self.id);
        }
    }
}

#[cfg(not(unix))]
mod listener {
    pub(super) const fn interrupt_posted() -> bool {
        false
    }
}

#[cfg(unix)]
mod listener {
    use super::{
        Arc, AtomicBool, AtomicU64, BTreeMap, ChildSignal, Delivery, Mutex, Ordering, PoisonError,
        WatchState,
    };
    use std::sync::OnceLock;
    use std::time::{Duration, Instant};

    static RUNNING: OnceLock<bool> = OnceLock::new();
    /// Set by the signal handler itself when `SIGINT` or `SIGTERM` is posted.
    static POSTED: OnceLock<Arc<AtomicBool>> = OnceLock::new();
    /// Whether the handler-time flag was registered next to the listener.
    static POSTED_REGISTERED: AtomicBool = AtomicBool::new(false);

    fn posted() -> &'static Arc<AtomicBool> {
        POSTED.get_or_init(|| Arc::new(AtomicBool::new(false)))
    }

    /// Whether the handler has seen `SIGINT` or `SIGTERM` since the last clear.
    pub(super) fn interrupt_posted() -> bool {
        POSTED_REGISTERED.load(Ordering::SeqCst) && posted().load(Ordering::SeqCst)
    }

    pub(super) fn clear_posted_interrupt() {
        posted().store(false, Ordering::SeqCst);
    }
    static NEXT_ID: AtomicU64 = AtomicU64::new(1);
    static WATCHES: Mutex<BTreeMap<u64, Arc<WatchState>>> = Mutex::new(BTreeMap::new());
    static LAST_RELEASE: Mutex<Option<Instant>> = Mutex::new(None);

    /// A signal can reach the listener after the run it interrupted has
    /// already finished. Signals this soon after the last watch ended belong
    /// to that run and are dropped instead of terminating Locket.
    const STALE_SIGNAL_WINDOW: Duration = Duration::from_secs(2);

    pub(super) fn ensure_running() -> bool {
        *RUNNING.get_or_init(start)
    }

    pub(super) fn register(state: Arc<WatchState>) -> u64 {
        let id = NEXT_ID.fetch_add(1, Ordering::SeqCst);
        WATCHES.lock().unwrap_or_else(PoisonError::into_inner).insert(id, state);
        id
    }

    pub(super) fn unregister(id: u64) {
        let mut watches = WATCHES.lock().unwrap_or_else(PoisonError::into_inner);
        watches.remove(&id);
        if watches.is_empty() {
            *LAST_RELEASE.lock().unwrap_or_else(PoisonError::into_inner) = Some(Instant::now());
        }
    }

    fn start() -> bool {
        use signal_hook::consts::{SIGINT, SIGTERM};
        use signal_hook::iterator::SignalsInfo;
        use signal_hook::iterator::exfiltrator::WithOrigin;

        // Registers the handlers now; the thread only drains the self-pipe.
        let Ok(mut signals) = SignalsInfo::<WithOrigin>::new([SIGINT, SIGTERM]) else {
            return false;
        };
        let spawned =
            std::thread::Builder::new().name("locket-run-signals".to_owned()).spawn(move || {
                for origin in signals.forever() {
                    // Read the clock before anything else, so the interrupt is
                    // timed at delivery however late the dispatch runs.
                    let at = Instant::now();
                    let signal = if origin.signal == SIGTERM {
                        ChildSignal::Terminate
                    } else {
                        ChildSignal::Interrupt
                    };
                    let sender = origin
                        .process
                        .and_then(|process| u32::try_from(process.pid).ok())
                        .filter(|pid| *pid != 0);
                    #[cfg(test)]
                    super::test_seams::delay_dispatch();
                    dispatch(Delivery { signal, at, sender });
                }
            });
        let ready = spawned.is_ok();
        if ready {
            register_posted_flag();
        }
        ready
    }

    /// Ancestors are walked at most this far up (terminal, multiplexer,
    /// shells, `sshd`, and init fit well within it).
    const MAX_ANCESTOR_DEPTH: usize = 32;
    static ANCESTORS: OnceLock<Vec<u32>> = OnceLock::new();

    /// Whether `pid` is one of Locket's ancestors. The ancestor set is read
    /// on the first signal that needs it and kept once a walk reached PID 1.
    /// A walk cut short (a parent that could not be read) is not kept, and
    /// every sender then counts as an ancestor, so Locket falls back to not
    /// forwarding rather than forwarding the terminal's own Ctrl-C.
    pub(super) fn is_ancestor(pid: u32) -> bool {
        if let Some(ancestors) = ANCESTORS.get() {
            return ancestors.contains(&pid);
        }
        let ancestors =
            locket_platform::ancestor_process_ids(std::process::id(), MAX_ANCESTOR_DEPTH);
        if ancestors.last() != Some(&1) {
            return true;
        }
        ANCESTORS.get_or_init(|| ancestors).contains(&pid)
    }

    /// Adds the handler-time flag once the listener's handlers are in place,
    /// so a failed listener never leaves signals that only set a flag. If the
    /// flag cannot be registered, supervision still works through the
    /// listener alone.
    fn register_posted_flag() {
        use signal_hook::consts::{SIGINT, SIGTERM};
        // Register both before looking at the results.
        let registered = [SIGINT, SIGTERM]
            .map(|signal| signal_hook::flag::register(signal, Arc::clone(posted())).is_ok());
        let registered = registered.contains(&true);
        POSTED_REGISTERED.store(registered, Ordering::SeqCst);
    }

    fn dispatch(delivery: Delivery) {
        let watches = WATCHES
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .values()
            .cloned()
            .collect::<Vec<_>>();
        if watches.is_empty() {
            let released = *LAST_RELEASE.lock().unwrap_or_else(PoisonError::into_inner);
            if released.is_some_and(|released| released.elapsed() < STALE_SIGNAL_WINDOW) {
                return;
            }
            // No supervised child: emulate the default terminating action.
            let code = match delivery.signal {
                ChildSignal::Interrupt => 130,
                ChildSignal::Terminate => 143,
                ChildSignal::Kill => 137,
            };
            std::process::exit(code);
        }
        for watch in watches {
            watch.receive(delivery);
        }
    }

    /// The listener's stale-signal window and default-action emulation.
    ///
    /// `dispatch` may call `process::exit`, and the listener's handler stays
    /// installed for the life of the process, so every case runs in a
    /// re-executed copy of the test binary. Nothing here touches the main test
    /// process's signal handling.
    #[cfg(test)]
    mod tests {
        use super::super::{ChildSignal, Delivery, SignalTarget, WatchState, send_signal};
        use super::{
            Instant, LAST_RELEASE, PoisonError, STALE_SIGNAL_WINDOW, WATCHES, dispatch,
            ensure_running, register, unregister,
        };
        use std::path::{Path, PathBuf};
        use std::sync::Arc;
        use std::sync::atomic::Ordering;
        use std::time::Duration;

        const FIXTURE_CASE: &str = "LOCKET_CHILD_SIGNALS_FIXTURE_CASE";
        const FIXTURE_DIR: &str = "LOCKET_CHILD_SIGNALS_FIXTURE_DIR";
        /// Written by the fixture once a case has returned instead of exiting.
        const SURVIVED: &str = "survived";

        type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

        fn watch_state(forward_interrupt: bool) -> Arc<WatchState> {
            Arc::new(WatchState::new(forward_interrupt, |_| true))
        }

        /// A signal delivered now with no reported sender.
        fn delivery(signal: ChildSignal) -> Delivery {
            Delivery { signal, at: Instant::now(), sender: None }
        }

        fn last_release() -> Option<Instant> {
            *LAST_RELEASE.lock().unwrap_or_else(PoisonError::into_inner)
        }

        fn set_last_release(at: Option<Instant>) {
            *LAST_RELEASE.lock().unwrap_or_else(PoisonError::into_inner) = at;
        }

        /// Registers and unregisters one watch, as a finished run does.
        fn release_a_run() {
            let id = register(watch_state(false));
            unregister(id);
        }

        fn signal_self(signal: ChildSignal) -> TestResult {
            let target = SignalTarget { pid: std::process::id(), group: false };
            if send_signal(target, signal) { Ok(()) } else { Err("could not signal self".into()) }
        }

        /// Runs one case. Returning means the signal did not end the process.
        fn run_case(case: &str) -> TestResult {
            match case {
                "never_released_interrupt" => dispatch(delivery(ChildSignal::Interrupt)),
                "never_released_terminate" => dispatch(delivery(ChildSignal::Terminate)),
                "never_released_kill" => dispatch(delivery(ChildSignal::Kill)),
                "fresh_release" => {
                    release_a_run();
                    if last_release().is_none() {
                        return Err("unregistering the last watch must record a release".into());
                    }
                    dispatch(delivery(ChildSignal::Interrupt));
                    dispatch(delivery(ChildSignal::Terminate));
                }
                "expired_release" => {
                    let expired = Instant::now()
                        .checked_sub(STALE_SIGNAL_WINDOW + Duration::from_millis(100))
                        .ok_or("monotonic clock too close to its origin")?;
                    set_last_release(Some(expired));
                    dispatch(delivery(ChildSignal::Interrupt));
                }
                "release_inside_window" => {
                    let recent = Instant::now()
                        .checked_sub(STALE_SIGNAL_WINDOW.saturating_sub(Duration::from_millis(500)))
                        .ok_or("monotonic clock too close to its origin")?;
                    set_last_release(Some(recent));
                    dispatch(delivery(ChildSignal::Terminate));
                }
                "only_last_unregister_releases" => {
                    let first = register(watch_state(false));
                    let second = register(watch_state(false));
                    unregister(first);
                    if last_release().is_some() {
                        return Err("a release was recorded while a watch was still live".into());
                    }
                    unregister(second);
                    if last_release().is_none() {
                        return Err("the last unregister must record a release".into());
                    }
                }
                "active_watch_absorbs_signals" => {
                    let state = watch_state(false);
                    let id = register(Arc::clone(&state));
                    dispatch(delivery(ChildSignal::Interrupt));
                    dispatch(delivery(ChildSignal::Terminate));
                    let pending =
                        state.slot.lock().unwrap_or_else(PoisonError::into_inner).pending.clone();
                    if !state.interrupted.load(Ordering::SeqCst)
                        || pending != [ChildSignal::Terminate]
                    {
                        return Err(format!("watch state after dispatch: {pending:?}").into());
                    }
                    unregister(id);
                    // A late signal for the run that just ended is dropped.
                    dispatch(delivery(ChildSignal::Interrupt));
                }
                "listener_drops_a_signal_right_after_a_run" => {
                    if !ensure_running() {
                        return Err("listener did not start".into());
                    }
                    release_a_run();
                    signal_self(ChildSignal::Interrupt)?;
                    signal_self(ChildSignal::Terminate)?;
                    std::thread::sleep(Duration::from_millis(500));
                }
                "listener_exits_on_a_signal_without_a_run" => {
                    if !ensure_running() {
                        return Err("listener did not start".into());
                    }
                    if !WATCHES.lock().unwrap_or_else(PoisonError::into_inner).is_empty() {
                        return Err("unexpected live watch".into());
                    }
                    signal_self(ChildSignal::Terminate)?;
                    std::thread::sleep(Duration::from_secs(10));
                }
                "interrupt_is_timed_at_delivery_on_a_busy_runtime" => {
                    interrupt_is_timed_at_delivery_on_a_busy_runtime()?;
                }
                other => return Err(format!("unknown fixture case {other}").into()),
            }
            Ok(())
        }

        /// Every worker of a tokio runtime spins without yielding, and the
        /// listener's dispatch is delayed, while Locket receives SIGINT. The
        /// interrupt is still timed within a few milliseconds of delivery.
        fn interrupt_is_timed_at_delivery_on_a_busy_runtime() -> TestResult {
            if !ensure_running() {
                return Err("listener did not start".into());
            }
            let state = watch_state(true);
            let id = register(Arc::clone(&state));
            let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(2).build()?;
            let busy_until = Instant::now() + Duration::from_secs(3);
            for _ in 0..4 {
                runtime.spawn(async move {
                    while Instant::now() < busy_until {
                        std::hint::spin_loop();
                    }
                });
            }
            std::thread::sleep(Duration::from_millis(100));
            let sent = Instant::now();
            signal_self(ChildSignal::Interrupt)?;
            let at = loop {
                let recorded =
                    state.slot.lock().unwrap_or_else(PoisonError::into_inner).interrupted_at;
                if let Some(at) = recorded {
                    break at;
                }
                if sent.elapsed() > Duration::from_secs(10) {
                    return Err("the listener never dispatched the interrupt".into());
                }
                std::thread::sleep(Duration::from_millis(5));
            };
            let dispatched_after = sent.elapsed();
            runtime.shutdown_background();
            unregister(id);
            let lag = at.saturating_duration_since(sent);
            if dispatched_after < Duration::from_millis(400) {
                return Err(format!("dispatch was not delayed: {dispatched_after:?}").into());
            }
            if lag > Duration::from_millis(50) {
                return Err(format!("interrupt timed {lag:?} after delivery").into());
            }
            Ok(())
        }

        /// Re-exec entry point; a no-op unless the parent test set the case.
        #[test]
        fn dispatch_fixture() -> TestResult {
            let (Some(case), Some(dir)) =
                (std::env::var_os(FIXTURE_CASE), std::env::var_os(FIXTURE_DIR))
            else {
                return Ok(());
            };
            let dir = PathBuf::from(dir);
            let case = case.into_string().map_err(|_| "non-UTF-8 fixture case")?;
            std::fs::write(dir.join("started"), &case)?;
            run_case(&case)?;
            std::fs::write(dir.join(SURVIVED), case)?;
            Ok(())
        }

        /// The fixture's libtest path, without the crate name.
        fn fixture_test_path() -> String {
            let module = module_path!();
            let local = module.split_once("::").map_or(module, |(_, rest)| rest);
            format!("{local}::dispatch_fixture")
        }

        /// Runs `case` in a child test process and returns its exit code and
        /// whether the case returned. Fails unless the fixture really ran.
        fn run_fixture(case: &str) -> TestResult<(Option<i32>, bool)> {
            run_fixture_with_env(case, &[])
        }

        fn run_fixture_with_env(
            case: &str,
            env: &[(&str, &str)],
        ) -> TestResult<(Option<i32>, bool)> {
            let dir = tempfile::tempdir()?;
            let output = std::process::Command::new(std::env::current_exe()?)
                .args(["--exact", &fixture_test_path(), "--nocapture", "--test-threads", "1"])
                .envs(env.iter().copied())
                .env(FIXTURE_CASE, case)
                .env(FIXTURE_DIR, dir.path())
                .stdin(std::process::Stdio::null())
                .output()?;
            let started = read_marker(dir.path(), "started");
            if started.as_deref() != Some(case) {
                return Err(format!(
                    "fixture {} never ran case {case}: {}\n{}",
                    fixture_test_path(),
                    String::from_utf8_lossy(&output.stdout),
                    String::from_utf8_lossy(&output.stderr),
                )
                .into());
            }
            let survived = read_marker(dir.path(), SURVIVED).as_deref() == Some(case);
            // libtest exits 101 when the fixture itself failed.
            if (survived && !output.status.success()) || output.status.code() == Some(101) {
                return Err(format!(
                    "fixture case {case} failed: {}\n{}",
                    String::from_utf8_lossy(&output.stdout),
                    String::from_utf8_lossy(&output.stderr),
                )
                .into());
            }
            Ok((output.status.code(), survived))
        }

        fn read_marker(dir: &Path, name: &str) -> Option<String> {
            std::fs::read_to_string(dir.join(name)).ok()
        }

        #[test]
        fn a_signal_with_no_run_emulates_the_default_exit_code() -> TestResult {
            for (case, code) in [
                ("never_released_interrupt", 130),
                ("never_released_terminate", 143),
                // Unreachable from a real signal: the listener only receives
                // SIGINT and SIGTERM. Pinned so the mapping stays conventional.
                ("never_released_kill", 137),
                ("expired_release", 130),
            ] {
                assert_eq!(run_fixture(case)?, (Some(code), false), "{case}");
            }
            Ok(())
        }

        #[test]
        fn signals_inside_the_stale_window_are_dropped() -> TestResult {
            for case in ["fresh_release", "release_inside_window", "active_watch_absorbs_signals"] {
                assert_eq!(run_fixture(case)?, (Some(0), true), "{case}");
            }
            Ok(())
        }

        #[test]
        fn only_the_last_unregister_starts_the_stale_window() -> TestResult {
            assert_eq!(run_fixture("only_last_unregister_releases")?, (Some(0), true));
            Ok(())
        }

        #[test]
        fn a_busy_runtime_does_not_delay_the_interrupt_timestamp() -> TestResult {
            use super::super::test_seams::DISPATCH_DELAY_MS;
            assert_eq!(
                run_fixture_with_env(
                    "interrupt_is_timed_at_delivery_on_a_busy_runtime",
                    &[(DISPATCH_DELAY_MS, "500")],
                )?,
                (Some(0), true)
            );
            Ok(())
        }

        #[test]
        fn the_real_listener_drops_late_signals_and_exits_on_unsupervised_ones() -> TestResult {
            assert_eq!(run_fixture("listener_drops_a_signal_right_after_a_run")?, (Some(0), true));
            assert_eq!(
                run_fixture("listener_exits_on_a_signal_without_a_run")?,
                (Some(143), false)
            );
            Ok(())
        }
    }
}

/// The per-run signal queue. These tests never start the listener: they drive
/// `WatchState` directly and only signal children they spawned themselves.
#[cfg(all(test, unix))]
mod tests {
    use super::{
        Arc, ChildSignal, ChildSignalWatch, Delivery, Ordering, PoisonError, SignalTarget,
        WatchState,
    };
    use std::os::unix::process::ExitStatusExt as _;
    use std::process::{Child, Command, ExitStatus};
    use std::time::{Duration, Instant};

    type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

    /// The PID the tests treat as Locket's only ancestor.
    const ANCESTOR: u32 = 1;

    fn watch_state(forward_interrupt: bool) -> Arc<WatchState> {
        Arc::new(WatchState::new(forward_interrupt, |pid| pid == ANCESTOR))
    }

    /// A signal delivered now with no reported sender, as the kernel sends
    /// a terminal's Ctrl-C on Linux.
    fn delivery(signal: ChildSignal) -> Delivery {
        Delivery { signal, at: Instant::now(), sender: None }
    }

    fn sent_by(signal: ChildSignal, sender: u32) -> Delivery {
        Delivery { signal, at: Instant::now(), sender: Some(sender) }
    }

    fn pending(state: &WatchState) -> Vec<ChildSignal> {
        state.slot.lock().unwrap_or_else(PoisonError::into_inner).pending.clone()
    }

    fn interrupted_at(state: &WatchState) -> Option<Instant> {
        state.slot.lock().unwrap_or_else(PoisonError::into_inner).interrupted_at
    }

    /// A watch around `state` that was never registered with the listener.
    fn watch(state: &Arc<WatchState>) -> ChildSignalWatch {
        ChildSignalWatch { state: Some(Arc::clone(state)), id: u64::MAX }
    }

    fn sleeper() -> TestResult<Child> {
        Ok(Command::new("/bin/sleep").arg("30").spawn()?)
    }

    fn target(child: &Child) -> SignalTarget {
        SignalTarget { pid: child.id(), group: false }
    }

    fn wait_for_exit(child: &mut Child, limit: Duration) -> TestResult<ExitStatus> {
        let start = Instant::now();
        loop {
            if let Some(status) = child.try_wait()? {
                return Ok(status);
            }
            if start.elapsed() > limit {
                let _ignored = child.kill();
                let _ignored = child.wait();
                return Err("child did not exit".into());
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn still_running_after(child: &mut Child, wait: Duration) -> TestResult<bool> {
        std::thread::sleep(wait);
        Ok(child.try_wait()?.is_none())
    }

    fn reap(mut child: Child) {
        let _ignored = child.kill();
        let _ignored = child.wait();
    }

    #[test]
    fn begin_is_inert_while_supervision_is_disabled() -> TestResult {
        // The test process never enables supervision.
        let watch = ChildSignalWatch::begin(true);
        assert!(watch.state.is_none());
        let mut child = sleeper()?;
        watch.attach(target(&child));
        watch.finish();
        assert!(!watch.interrupted());
        assert!(watch.interrupted_at().is_none());
        let running = still_running_after(&mut child, Duration::from_millis(100))?;
        reap(child);
        assert!(running, "an inert watch must not signal the child");
        Ok(())
    }

    #[test]
    fn signals_before_the_child_exists_are_queued_in_order() {
        // SIGINT is queued only when Locket must forward it itself.
        let state = watch_state(true);
        state.receive(delivery(ChildSignal::Interrupt));
        let first = interrupted_at(&state);
        assert!(first.is_some());
        state.receive(delivery(ChildSignal::Terminate));
        state.receive(delivery(ChildSignal::Interrupt));
        assert_eq!(
            pending(&state),
            [ChildSignal::Interrupt, ChildSignal::Terminate, ChildSignal::Interrupt]
        );
        assert!(state.interrupted.load(Ordering::SeqCst));
        // The run is scored from the first signal, not the last.
        assert_eq!(interrupted_at(&state), first);

        // The terminal already delivered SIGINT to the child; SIGTERM is
        // always forwarded so `kill <locket-pid>` can stop the run.
        let state = watch_state(false);
        state.receive(delivery(ChildSignal::Interrupt));
        assert_eq!(pending(&state), Vec::<ChildSignal>::new());
        assert!(state.interrupted.load(Ordering::SeqCst));
        assert!(interrupted_at(&state).is_some());
        state.receive(delivery(ChildSignal::Terminate));
        assert_eq!(pending(&state), [ChildSignal::Terminate]);
    }

    #[test]
    fn signals_after_the_run_finished_are_ignored() {
        for forward_interrupt in [false, true] {
            let state = watch_state(forward_interrupt);
            let watch = watch(&state);
            watch.finish();
            state.receive(delivery(ChildSignal::Interrupt));
            state.receive(delivery(ChildSignal::Terminate));
            assert!(!watch.interrupted(), "forward={forward_interrupt}");
            assert!(watch.interrupted_at().is_none(), "forward={forward_interrupt}");
            assert!(pending(&state).is_empty(), "forward={forward_interrupt}");
        }
    }

    #[test]
    fn finish_clears_the_queue_and_the_target() -> TestResult {
        let state = watch_state(true);
        state.receive(delivery(ChildSignal::Terminate));
        let child = sleeper()?;
        {
            let mut slot = state.slot.lock().unwrap_or_else(PoisonError::into_inner);
            slot.target = Some(target(&child));
        }
        let watch = watch(&state);
        watch.finish();
        reap(child);
        let (finished, target_cleared, pending) = {
            let slot = state.slot.lock().unwrap_or_else(PoisonError::into_inner);
            (slot.finished, slot.target.is_none(), slot.pending.clone())
        };
        assert!(finished);
        assert!(target_cleared);
        assert_eq!(pending, Vec::<ChildSignal>::new());
        Ok(())
    }

    #[test]
    fn attach_delivers_a_queued_signal_to_the_new_child() -> TestResult {
        for (signal, number) in [(ChildSignal::Terminate, 15), (ChildSignal::Interrupt, 2)] {
            let state = watch_state(true);
            state.receive(delivery(signal));
            assert_eq!(pending(&state), [signal]);
            let mut child = sleeper()?;
            let watch = watch(&state);
            watch.attach(target(&child));
            assert!(pending(&state).is_empty(), "{signal:?}");
            let status = wait_for_exit(&mut child, Duration::from_secs(10))?;
            assert_eq!(status.signal(), Some(number), "{signal:?}: {status}");
            assert!(watch.interrupted(), "{signal:?}");
            watch.finish();
        }
        Ok(())
    }

    #[test]
    fn a_signal_after_attach_goes_straight_to_the_child() -> TestResult {
        let state = watch_state(true);
        let mut child = sleeper()?;
        let watch = watch(&state);
        watch.attach(target(&child));
        state.receive(delivery(ChildSignal::Interrupt));
        assert_eq!(pending(&state), Vec::<ChildSignal>::new());
        let status = wait_for_exit(&mut child, Duration::from_secs(10))?;
        assert_eq!(status.signal(), Some(2), "{status}");
        watch.finish();
        Ok(())
    }

    #[test]
    fn on_a_terminal_only_an_interrupt_from_outside_the_ancestry_is_forwarded() {
        let state = watch_state(false);
        // The terminal (an ancestor) or the kernel sent it: not forwarded.
        state.receive(sent_by(ChildSignal::Interrupt, ANCESTOR));
        state.receive(delivery(ChildSignal::Interrupt));
        assert_eq!(pending(&state), Vec::<ChildSignal>::new());
        assert!(state.interrupted.load(Ordering::SeqCst));
        // Another process addressed Locket alone: forwarded.
        state.receive(sent_by(ChildSignal::Interrupt, 4242));
        assert_eq!(pending(&state), [ChildSignal::Interrupt]);
        // Without a terminal, every interrupt is forwarded, whoever sent it.
        let state = watch_state(true);
        state.receive(sent_by(ChildSignal::Interrupt, ANCESTOR));
        state.receive(delivery(ChildSignal::Interrupt));
        assert_eq!(pending(&state), [ChildSignal::Interrupt, ChildSignal::Interrupt]);
        // SIGTERM is always forwarded.
        let state = watch_state(false);
        state.receive(sent_by(ChildSignal::Terminate, ANCESTOR));
        assert_eq!(pending(&state), [ChildSignal::Terminate]);
    }

    #[test]
    fn the_interrupt_is_timed_at_delivery_not_at_dispatch() {
        let state = watch_state(false);
        let delivered = Instant::now();
        std::thread::sleep(Duration::from_millis(20));
        state.receive(Delivery { signal: ChildSignal::Interrupt, at: delivered, sender: None });
        assert_eq!(interrupted_at(&state), Some(delivered));
    }

    #[test]
    fn an_interrupt_attach_already_sent_is_not_forwarded_again() -> TestResult {
        let state = watch_state(false);
        let watch = watch(&state);
        // Delivered from outside the ancestry before the child existed; the
        // listener has not dispatched it yet, so only the flag knows.
        let delivered = sent_by(ChildSignal::Interrupt, 4242);
        state.interrupted.store(true, Ordering::SeqCst);
        let dir = tempfile::tempdir()?;
        let log = dir.path().join("interrupts");
        let mut child = Command::new("/bin/sh")
            .args([
                "-c",
                "trap 'echo int >> \"$0\"' INT; while :; do /bin/sleep 0.05 & wait $!; done",
            ])
            .arg(&log)
            .spawn()?;
        std::thread::sleep(Duration::from_millis(200));
        watch.attach(target(&child));
        // The late dispatch of the same interrupt is not forwarded again; a
        // later one is.
        state.receive(delivered);
        let later = sent_by(ChildSignal::Interrupt, 4242);
        std::thread::sleep(Duration::from_millis(300));
        let after_attach = std::fs::read_to_string(&log).unwrap_or_default();
        state.receive(later);
        std::thread::sleep(Duration::from_millis(300));
        let after_later = std::fs::read_to_string(&log).unwrap_or_default();
        let _ignored = child.kill();
        let _ignored = child.wait();
        assert_eq!(after_attach.lines().count(), 1, "{after_attach:?}");
        assert_eq!(after_later.lines().count(), 2, "{after_later:?}");
        watch.finish();
        Ok(())
    }

    #[test]
    fn an_unforwarded_interrupt_leaves_the_child_running() -> TestResult {
        let state = watch_state(false);
        let mut child = sleeper()?;
        let watch = watch(&state);
        watch.attach(target(&child));
        state.receive(delivery(ChildSignal::Interrupt));
        let running = still_running_after(&mut child, Duration::from_millis(200));
        if !matches!(running, Ok(true)) {
            reap(child);
            return Err(format!("SIGINT must not be forwarded: {running:?}").into());
        }
        assert!(watch.interrupted());
        // SIGTERM is still forwarded.
        state.receive(delivery(ChildSignal::Terminate));
        let status = wait_for_exit(&mut child, Duration::from_secs(10))?;
        assert_eq!(status.signal(), Some(15), "{status}");
        watch.finish();
        Ok(())
    }
}

/// Test-only timing seams, set by the signal fixture in
/// `tests/run_supervision.rs` through the environment of a child test process.
#[cfg(test)]
pub mod test_seams {
    use std::time::Duration;

    /// Delays the listener's dispatch of each signal, so a child can exit and
    /// be reaped before the listener records the interrupt.
    #[cfg(unix)]
    pub const DISPATCH_DELAY_MS: &str = "LOCKET_TEST_SIGNAL_DISPATCH_DELAY_MS";
    /// Creates this file between the pre-spawn interrupt check and the spawn,
    /// then pauses there.
    pub const PRE_SPAWN_MARKER: &str = "LOCKET_TEST_PRE_SPAWN_MARKER";
    /// Treats stdin as a terminal, so Locket does not forward Ctrl-C.
    pub const ASSUME_TERMINAL: &str = "LOCKET_TEST_ASSUME_TERMINAL";

    #[cfg(unix)]
    fn millis(name: &str) -> Option<Duration> {
        std::env::var(name).ok()?.parse().ok().map(Duration::from_millis)
    }

    #[cfg(unix)]
    pub(super) fn delay_dispatch() {
        if let Some(delay) = millis(DISPATCH_DELAY_MS) {
            std::thread::sleep(delay);
        }
    }

    /// Waits, bounded, until the signal handler has seen the parent's
    /// SIGINT, so the interrupt always lands between the check and the spawn.
    pub fn pause_before_spawn() {
        if let Some(marker) = std::env::var_os(PRE_SPAWN_MARKER) {
            let _ignored = std::fs::write(marker, b"");
            let start = std::time::Instant::now();
            while !super::listener::interrupt_posted() && start.elapsed() < Duration::from_secs(10)
            {
                std::thread::sleep(Duration::from_millis(5));
            }
        }
    }

    pub fn assume_terminal() -> bool {
        std::env::var_os(ASSUME_TERMINAL).is_some()
    }
}
