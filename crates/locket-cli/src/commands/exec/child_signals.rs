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
//! The listener thread learns of a signal some time after it is posted. A
//! child that handles `SIGINT` can exit and be reaped in that gap, so the
//! signal handler itself also sets an atomic flag (`signal_hook::flag`, which
//! is async-signal-safe). Scoring and the pre-spawn check read that flag, so
//! an interrupt posted before the child was reaped always counts.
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
}

#[cfg_attr(not(unix), allow(dead_code))]
struct WatchState {
    interrupted: AtomicBool,
    forward_interrupt: bool,
    slot: Mutex<Slot>,
}

impl WatchState {
    #[cfg(unix)]
    fn receive(&self, signal: ChildSignal) {
        let mut slot = self.slot.lock().unwrap_or_else(PoisonError::into_inner);
        if slot.finished {
            return;
        }
        slot.interrupted_at.get_or_insert_with(Instant::now);
        self.interrupted.store(true, Ordering::SeqCst);
        // The terminal never sends SIGTERM to the foreground group, so a
        // SIGTERM addressed to Locket is always forwarded. Otherwise
        // `kill <locket-pid>` could not stop the run.
        if signal != ChildSignal::Terminate && !self.forward_interrupt {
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
    pub fn begin(forward_interrupt: bool) -> Self {
        #[cfg(unix)]
        {
            if ENABLED.load(Ordering::SeqCst) && listener::ensure_running() {
                // A signal posted before this run belongs to an earlier one.
                listener::clear_posted_interrupt();
                let state = Arc::new(WatchState {
                    interrupted: AtomicBool::new(false),
                    forward_interrupt,
                    slot: Mutex::new(Slot::default()),
                });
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
        let pending = {
            let mut slot = state.slot.lock().unwrap_or_else(PoisonError::into_inner);
            slot.target = Some(target);
            std::mem::take(&mut slot.pending)
        };
        let missed = !state.forward_interrupt && pending.is_empty() && self.interrupted();
        for signal in pending {
            send_signal(target, signal);
        }
        if missed {
            send_signal(target, ChildSignal::Interrupt);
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
        Arc, AtomicBool, AtomicU64, BTreeMap, ChildSignal, Mutex, Ordering, PoisonError, WatchState,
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
        let (ready_tx, ready_rx) = std::sync::mpsc::channel();
        let spawned =
            std::thread::Builder::new().name("locket-run-signals".to_owned()).spawn(move || {
                let Ok(runtime) = tokio::runtime::Builder::new_current_thread().enable_io().build()
                else {
                    let _ignored = ready_tx.send(false);
                    return;
                };
                runtime.block_on(listen(ready_tx));
            });
        let ready = spawned.is_ok() && ready_rx.recv().unwrap_or(false);
        if ready {
            register_posted_flag();
        }
        ready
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

    async fn listen(ready: std::sync::mpsc::Sender<bool>) {
        use tokio::signal::unix::{SignalKind, signal};

        let (Ok(mut interrupt), Ok(mut terminate)) =
            (signal(SignalKind::interrupt()), signal(SignalKind::terminate()))
        else {
            let _ignored = ready.send(false);
            return;
        };
        let _ignored = ready.send(true);
        loop {
            let received = tokio::select! {
                Some(()) = interrupt.recv() => ChildSignal::Interrupt,
                Some(()) = terminate.recv() => ChildSignal::Terminate,
                else => return,
            };
            #[cfg(test)]
            super::test_seams::delay_dispatch();
            dispatch(received);
        }
    }

    fn dispatch(signal: ChildSignal) {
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
            let code = match signal {
                ChildSignal::Interrupt => 130,
                ChildSignal::Terminate => 143,
                ChildSignal::Kill => 137,
            };
            std::process::exit(code);
        }
        for watch in watches {
            watch.receive(signal);
        }
    }
}

/// Test-only timing seams, set by the signal fixture in
/// `tests/run_supervision.rs` through the environment of a child test process.
#[cfg(test)]
pub mod test_seams {
    use std::time::Duration;

    /// Delays the listener's dispatch of each signal, so a child can exit and
    /// be reaped before the listener records the interrupt.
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
