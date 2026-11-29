------------------------------ MODULE RunSupervision ------------------------------
\* Signal supervision for one `locket run <policy>` invocation.
\*
\* Rust counterparts:
\*   crates/locket-cli/src/commands/exec/child_signals.rs  (watch, listener, stale window)
\*   crates/locket-cli/src/commands/exec/run.rs            (run_policy_status,
\*       execute_runtime_child, wait_for_timed_child, classify_child_end, run_verified)
\*   crates/locket-cli/src/main.rs                         (write_runtime_policy_audit_if_available)
\*
\* Actors: the terminal (SIGINT to the foreground group, or to Locket only), a
\* non-TTY sender (SIGINT/SIGTERM to Locket, forwarded to the child), a sender
\* that is or is not one of Locket's ancestors (a SIGINT to Locket alone from a
\* non-ancestor is forwarded even on a TTY), the child
\* (exits 0/1 at any time, dies by a signal, handles SIGINT by exiting 0, or
\* ignores SIGINT), the --verify-for deadline (SIGINT, then SIGKILL after a
\* grace period), the asynchronous signal listener thread, and the audit write.
\*
\* Timing assumption: the clock does not advance while Locket has an
\* undispatched signal, while an exited child is unreaped, or while a
\* --verify-for deadline is due. Listener wake-up, waitpid return and the
\* 10 ms deadline poll are much shorter than one model tick (the threshold is
\* seconds). Races inside one instant are still explored in every order.
EXTENDS Integers

CONSTANTS
    MaxTime,             \* last clock value
    ReadyAfterDefault,   \* D1 uptime threshold for a plain run (15 s in Rust)
    VerifyForDuration,   \* --verify-for deadline, also its uptime threshold
    KillGrace,           \* VERIFY_FOR_KILL_GRACE (5 s in Rust)
    StaleWindow,         \* STALE_SIGNAL_WINDOW (2 s in Rust)
    MaxSignals,          \* user-originated signals per behaviour
    CatchSignals,        \* TRUE: main() calls child_signals::enable()
    ClassifyByStatus,    \* TRUE: is_interrupt_exit feeds classify_child_end
    SyncInterruptFlag,   \* TRUE: the signal handler sets a flag when the signal is
                         \*       posted (signal_hook::flag); FALSE: only the
                         \*       listener thread records the interrupt, later
    SessionInsertCanFail, \* TRUE: insert_runtime_session may fail after the spawn
    AncestorRule         \* TRUE: a SIGINT from a non-ancestor is forwarded on a TTY

None == -1
Signals == {"INT", "TERM"}
\* Who sent a signal: one of Locket's ancestors (the terminal or multiplexer
\* that writes the pty, or the kernel on Linux), or any other process.
Senders == {"ancestor", "other"}
Behaviors == {"default", "graceful", "ignore"}
Statuses == {"none", "exit0", "exit1", "sigint", "sigterm", "sigkill"}
Phases == {"prep", "armed", "checked", "spawned", "running",
           "reaped", "audited", "released", "exited"}
ExitReasons == {"none", "cancel130", "signal", "normal", "error", "sigdefault", "sigkill"}
EndReasons == {"none", "exit", "interrupt", "deadline"}
Times == None..MaxTime

VARIABLES
    tty,          \* stdin is a terminal
    verifyFor,    \* run has --verify-for (the child leads its own process group)
    behavior,     \* how the child reacts to SIGINT
    now,
    pc,           \* Locket's main thread
    exitReason,
    sigPending,   \* <<signal, sender>> posted to Locket and not yet dispatched
    posted,       \* handler-time interrupt flag (listener::POSTED), cleared at begin()
    sent,         \* user-originated signals so far
    watch,        \* ChildSignalWatch state (WatchState + Slot)
    lastRelease,  \* LAST_RELEASE
    child,
    killAt,       \* wait_for_timed_child kill_at
    outcome,      \* classification computed after the child is reaped
    rows,         \* RUN_POLICY rows written for this run
    lastRow,
    childIntrAt,  \* ghost: first user SIGINT/SIGTERM delivered to the child
    preSpawnIntr, \* ghost: a Ctrl-C landed while the watch was armed and no child existed
    outsideIntr   \* ghost: a non-ancestor sent SIGINT to Locket alone while the child ran

vars == <<tty, verifyFor, behavior, now, pc, exitReason, sigPending, posted, sent, watch,
          lastRelease, child, killAt, outcome, rows, lastRow, childIntrAt, preSpawnIntr,
          outsideIntr>>

\* forward_interrupt = own_process_group() || !stdin.is_terminal()
Forward == verifyFor \/ ~tty
\* ChildSupervision::own_process_group: bounded children lead their own group.
OwnGroup == verifyFor
\* ChildLimit::ready_after
ReadyAfter == IF verifyFor THEN VerifyForDuration ELSE ReadyAfterDefault
DeadlineAt == child.spawnAt + VerifyForDuration
\* The watch lives from ChildSignalWatch::begin until drop(signals) after the audit row.
WatchLive == pc \in {"armed", "checked", "spawned", "running", "reaped", "audited"}
Min(a, b) == IF a < b THEN a ELSE b

NoWatch == [interrupted |-> FALSE, intrAt |-> None, attached |-> FALSE,
            pending |-> {}, finished |-> FALSE, covered |-> {}]
NoChild == [state |-> "none", pend |-> {}, status |-> "none",
            spawnAt |-> None, exitAt |-> None, byHandler |-> FALSE]
NoOutcome == [endedBy |-> "none", uptime |-> 0, verified |-> FALSE, failed |-> FALSE]
NoRow == [status |-> "none", endedBy |-> "none", exit |-> "none",
          uptime |-> 0, readyAfter |-> 0, failure |-> FALSE]

Init ==
    /\ tty \in BOOLEAN
    /\ verifyFor \in BOOLEAN
    /\ behavior \in Behaviors
    /\ now = 0
    /\ pc = "prep"
    /\ exitReason = "none"
    /\ sigPending = {}
    /\ posted = FALSE
    /\ sent = 0
    /\ watch = NoWatch
    /\ lastRelease = None
    /\ child = NoChild
    /\ killAt = None
    /\ outcome = NoOutcome
    /\ rows = 0
    /\ lastRow = NoRow
    /\ childIntrAt = None
    /\ preSpawnIntr = FALSE
    /\ outsideIntr = FALSE

MarkInterrupted(w) ==
    [w EXCEPT !.interrupted = TRUE, !.intrAt = IF @ = None THEN now ELSE @]

\* A signal posted to Locket's process. Before begin() no handler is installed
\* (the listener starts on the first watch), so the default action ends Locket.
\* Without supervision (CatchSignals = FALSE) the default action always applies.
\* With the handler-time flag, the handler sets `posted` as the signal is posted.
LocketPost(sig, from) ==
    IF ~CatchSignals \/ pc = "prep"
    THEN /\ pc' = "exited"
         /\ exitReason' = "sigdefault"
         /\ UNCHANGED <<sigPending, posted>>
    ELSE /\ sigPending' = sigPending \cup {<<sig, from>>}
         /\ posted' = (posted \/ SyncInterruptFlag)
         /\ UNCHANGED <<pc, exitReason>>

\* ChildSignalWatch::interrupted: the listener's flag or the handler-time flag.
Interrupted == watch.interrupted \/ posted

PostToChild(sig) ==
    /\ child' = [child EXCEPT !.pend = @ \cup {sig}]
    /\ childIntrAt' = IF childIntrAt = None THEN now ELSE childIntrAt

\* Terminal Ctrl-C (or kill -INT -<pgid>): the foreground group is Locket plus
\* the child, unless the child leads its own group (--verify-for).
GroupInterrupt ==
    /\ sent < MaxSignals
    /\ pc # "exited"
    /\ sent' = sent + 1
    /\ LocketPost("INT", "ancestor")
    /\ IF ~OwnGroup /\ child.state = "alive"
       THEN PostToChild("INT")
       ELSE UNCHANGED <<child, childIntrAt>>
    /\ preSpawnIntr' = (preSpawnIntr \/ pc \in {"armed", "checked"})
    /\ UNCHANGED <<tty, verifyFor, behavior, now, watch, lastRelease, killAt, outcome, rows,
                   lastRow, outsideIntr>>

\* WatchState::forwards: SIGTERM always, SIGINT without a TTY or for a child
\* that leads its own group, or when a non-ancestor sent it.
Forwards(sig, from) == sig = "TERM" \/ Forward \/ (AncestorRule /\ from = "other")

\* kill -INT/-TERM <locket-pid>: Locket only, from an ancestor or another process.
SignalLocket(sig, from) ==
    /\ sent < MaxSignals
    /\ pc # "exited"
    /\ sent' = sent + 1
    /\ LocketPost(sig, from)
    /\ preSpawnIntr' = (preSpawnIntr \/ (pc \in {"armed", "checked"} /\ Forwards(sig, from)))
    /\ outsideIntr' = (outsideIntr \/ (sig = "INT" /\ from = "other"
                                      /\ pc \in {"spawned", "running"} /\ CatchSignals))
    /\ UNCHANGED <<tty, verifyFor, behavior, now, watch, lastRelease, child, killAt, outcome,
                   rows, lastRow, childIntrAt>>

\* listener::dispatch on the locket-run-signals thread. The listener times the
\* signal when it wakes, which this model folds into the dispatch instant (the
\* clock does not advance while a signal is pending). An interrupt `attach`
\* already sent to the child (`covered`) is not forwarded again.
Dispatch(d) ==
    /\ d \in sigPending
    /\ pc # "exited"
    /\ sigPending' = sigPending \ {d}
    /\ IF WatchLive
       THEN IF watch.finished
            \* WatchState::receive after finish(): the run already ended.
            THEN UNCHANGED <<watch, child, childIntrAt, pc, exitReason>>
            ELSE LET sig == d[1]
                     marked == [MarkInterrupted(watch) EXCEPT !.covered = @ \ {d}]
                     fwd == Forwards(sig, d[2]) /\ ~(sig = "INT" /\ d \in watch.covered)
                 IN /\ watch' = IF fwd /\ ~watch.attached
                                THEN [marked EXCEPT !.pending = @ \cup {sig}]
                                ELSE marked
                    /\ IF fwd /\ watch.attached /\ child.state = "alive"
                       THEN PostToChild(sig)
                       ELSE UNCHANGED <<child, childIntrAt>>
                    /\ UNCHANGED <<pc, exitReason>>
       \* No watch (pc = "released"): drop stale signals, otherwise emulate the default action.
       ELSE /\ IF lastRelease # None /\ now < lastRelease + StaleWindow
               THEN UNCHANGED <<pc, exitReason>>
               ELSE /\ pc' = "exited"
                    /\ exitReason' = "signal"
            /\ UNCHANGED <<watch, child, childIntrAt>>
    /\ UNCHANGED <<tty, verifyFor, behavior, now, posted, sent, lastRelease, killAt, outcome,
                   rows, lastRow, preSpawnIntr, outsideIntr>>

\* ChildSignalWatch::begin just before execute_runtime_child.
Begin ==
    /\ pc = "prep"
    /\ pc' = "armed"
    /\ UNCHANGED <<tty, verifyFor, behavior, now, exitReason, sigPending, posted, sent, watch,
                   lastRelease, child, killAt, outcome, rows, lastRow, childIntrAt, preSpawnIntr, outsideIntr>>

\* run.rs: "Ctrl-C before the child exists cancels the run" -> ChildExit(130).
CheckInterrupted ==
    /\ pc = "armed"
    /\ IF Interrupted
       THEN /\ pc' = "exited"
            /\ exitReason' = "cancel130"
       ELSE /\ pc' = "checked"
            /\ UNCHANGED exitReason
    /\ UNCHANGED <<tty, verifyFor, behavior, now, sigPending, posted, sent, watch, lastRelease,
                   child, killAt, outcome, rows, lastRow, childIntrAt, preSpawnIntr, outsideIntr>>

\* spawn_runtime_child, then attach(): signals queued before the child existed
\* are delivered. On a terminal, an interrupt that reached Locket alone between
\* the check and the spawn is sent to the child as SIGINT (`missed` in attach).
Missed == ~Forward /\ Interrupted /\ watch.pending = {}
Spawn ==
    /\ pc = "checked"
    /\ pc' = "spawned"
    /\ child' = [state |-> "alive", pend |-> IF Missed THEN {"INT"} ELSE watch.pending,
                 status |-> "none", spawnAt |-> now, exitAt |-> None, byHandler |-> FALSE]
    \* Signals still undispatched were delivered before attach sent `missed`.
    /\ watch' = [watch EXCEPT !.attached = TRUE, !.pending = {},
                              !.covered = IF Missed THEN sigPending ELSE {}]
    /\ childIntrAt' = IF (watch.pending # {} \/ Missed) /\ childIntrAt = None
                      THEN now ELSE childIntrAt
    /\ UNCHANGED <<tty, verifyFor, behavior, now, exitReason, sigPending, posted, sent, lastRelease,
                   killAt, outcome, rows, lastRow, preSpawnIntr, outsideIntr>>

RecordSession ==
    /\ pc = "spawned"
    /\ pc' = "running"
    /\ UNCHANGED <<tty, verifyFor, behavior, now, exitReason, sigPending, posted, sent, watch,
                   lastRelease, child, killAt, outcome, rows, lastRow, childIntrAt, preSpawnIntr, outsideIntr>>

\* insert_runtime_session fails: kill and reap the child, finish(), and return an
\* outcome with failure_reason = runtime_session_insert_failed, which is never
\* verified. The FAILED row is written as usual; the error is reported after it.
SessionInsertFails ==
    /\ SessionInsertCanFail
    /\ pc = "spawned"
    /\ pc' = "reaped"
    /\ child' = IF child.state = "alive"
                THEN [child EXCEPT !.state = "exited", !.status = "sigkill",
                                   !.exitAt = now, !.pend = {}]
                ELSE child
    /\ outcome' = [endedBy |-> "exit", uptime |-> now - child.spawnAt, verified |-> FALSE,
                   failed |-> TRUE]
    /\ watch' = [watch EXCEPT !.finished = TRUE, !.attached = FALSE, !.pending = {}]
    /\ UNCHANGED <<tty, verifyFor, behavior, now, exitReason, sigPending, posted, sent,
                   lastRelease, killAt, rows, lastRow, childIntrAt, preSpawnIntr, outsideIntr>>

ChildExit(code) ==
    /\ pc # "exited"
    /\ child.state = "alive"
    /\ child' = [child EXCEPT !.state = "exited", !.status = code, !.exitAt = now, !.pend = {}]
    /\ UNCHANGED <<tty, verifyFor, behavior, now, pc, exitReason, sigPending, posted, sent, watch,
                   lastRelease, killAt, outcome, rows, lastRow, childIntrAt, preSpawnIntr, outsideIntr>>

\* The child's handler runs for a delivered signal.
ChildReact(sig) ==
    /\ pc # "exited"
    /\ child.state = "alive"
    /\ sig \in child.pend
    /\ child' =
        CASE behavior = "ignore" /\ sig = "INT" ->
                [child EXCEPT !.pend = @ \ {sig}]
          [] behavior = "graceful" ->
                [child EXCEPT !.state = "exited", !.status = "exit0", !.exitAt = now,
                              !.pend = {}, !.byHandler = TRUE]
          [] OTHER ->
                [child EXCEPT !.state = "exited",
                              !.status = IF sig = "INT" THEN "sigint" ELSE "sigterm",
                              !.exitAt = now, !.pend = {}, !.byHandler = TRUE]
    /\ UNCHANGED <<tty, verifyFor, behavior, now, pc, exitReason, sigPending, posted, sent, watch,
                   lastRelease, killAt, outcome, rows, lastRow, childIntrAt, preSpawnIntr, outsideIntr>>

\* wait_for_timed_child: SIGINT to the child's group at the deadline.
DeadlineFires ==
    /\ verifyFor
    /\ pc = "running"
    /\ child.state = "alive"
    /\ killAt = None
    /\ now >= DeadlineAt
    /\ killAt' = Min(now + KillGrace, MaxTime)
    /\ child' = [child EXCEPT !.pend = @ \cup {"INT"}]
    /\ UNCHANGED <<tty, verifyFor, behavior, now, pc, exitReason, sigPending, posted, sent, watch,
                   lastRelease, outcome, rows, lastRow, childIntrAt, preSpawnIntr, outsideIntr>>

\* wait_for_timed_child: SIGKILL after the grace period.
KillFires ==
    /\ verifyFor
    /\ pc = "running"
    /\ child.state = "alive"
    /\ killAt # None
    /\ now >= killAt
    /\ child' = [child EXCEPT !.state = "exited", !.status = "sigkill",
                              !.exitAt = now, !.pend = {}]
    /\ UNCHANGED <<tty, verifyFor, behavior, now, pc, exitReason, sigPending, posted, sent, watch,
                   lastRelease, killAt, outcome, rows, lastRow, childIntrAt, preSpawnIntr, outsideIntr>>

\* wait_for_runtime_child returns; execute_runtime_child reads the handler-time
\* flag and interrupted_at, calls finish(), and classifies the end of the run.
\* A listener record later than exited_at is dropped; the handler-time flag then
\* stands in, at exited_at but never later than one tick under the uptime
\* threshold (UNRECORDED_INTERRUPT_MARGIN), so such a run is never verified by
\* uptime. Reading both here is equivalent to the Rust order.
Reap ==
    /\ pc = "running"
    /\ child.state = "exited"
    /\ LET intrAtEff == IF watch.interrupted /\ watch.intrAt <= child.exitAt
                        THEN watch.intrAt
                        ELSE IF posted THEN Min(child.exitAt, child.spawnAt + ReadyAfter - 1)
                        ELSE None
           intrSeen == /\ intrAtEff # None
                       /\ (~verifyFor \/ intrAtEff < DeadlineAt)
           limitReached == verifyFor /\ killAt # None /\ child.exitAt >= DeadlineAt
           interruptExit == ClassifyByStatus /\ child.status \in {"sigint", "sigterm"}
           ended == IF intrSeen THEN "interrupt"
                    ELSE IF limitReached THEN "deadline"
                    ELSE IF interruptExit THEN "interrupt"
                    ELSE "exit"
           endedAt == IF intrSeen THEN intrAtEff ELSE child.exitAt
           up == IF endedAt > child.spawnAt THEN endedAt - child.spawnAt ELSE 0
           ok == IF ended = "exit" THEN child.status = "exit0" ELSE up >= ReadyAfter
       IN outcome' = [endedBy |-> ended, uptime |-> up, verified |-> ok, failed |-> FALSE]
    /\ watch' = [watch EXCEPT !.finished = TRUE, !.attached = FALSE, !.pending = {}]
    /\ pc' = "reaped"
    /\ UNCHANGED <<tty, verifyFor, behavior, now, exitReason, sigPending, posted, sent, lastRelease,
                   child, killAt, rows, lastRow, childIntrAt, preSpawnIntr, outsideIntr>>

\* write_runtime_policy_audit_if_available, with the watch still alive.
WriteAudit ==
    /\ pc = "reaped"
    /\ pc' = "audited"
    /\ rows' = rows + 1
    /\ lastRow' = [status |-> IF outcome.verified THEN "SUCCESS" ELSE "FAILED",
                   endedBy |-> outcome.endedBy, exit |-> child.status,
                   uptime |-> outcome.uptime, readyAfter |-> ReadyAfter,
                   failure |-> outcome.failed]
    /\ UNCHANGED <<tty, verifyFor, behavior, now, exitReason, sigPending, posted, sent, watch,
                   lastRelease, child, killAt, outcome, childIntrAt, preSpawnIntr, outsideIntr>>

\* drop(signals): listener::unregister records LAST_RELEASE.
Release ==
    /\ pc = "audited"
    /\ pc' = "released"
    /\ lastRelease' = now
    /\ UNCHANGED <<tty, verifyFor, behavior, now, exitReason, sigPending, posted, sent, watch,
                   child, killAt, outcome, rows, lastRow, childIntrAt, preSpawnIntr, outsideIntr>>

Finish ==
    /\ pc = "released"
    /\ pc' = "exited"
    /\ exitReason' = "normal"
    /\ UNCHANGED <<tty, verifyFor, behavior, now, sigPending, posted, sent, watch, lastRelease,
                   child, killAt, outcome, rows, lastRow, childIntrAt, preSpawnIntr, outsideIntr>>

\* SIGKILL to Locket. The child, if any, is orphaned.
KillLocket ==
    /\ pc # "exited"
    /\ pc' = "exited"
    /\ exitReason' = "sigkill"
    /\ UNCHANGED <<tty, verifyFor, behavior, now, sigPending, posted, sent, watch, lastRelease,
                   child, killAt, outcome, rows, lastRow, childIntrAt, preSpawnIntr, outsideIntr>>

DeadlineDue ==
    /\ verifyFor
    /\ pc = "running"
    /\ child.state = "alive"
    /\ \/ killAt = None /\ now >= DeadlineAt
       \/ killAt # None /\ now >= killAt

Tick ==
    /\ now < MaxTime
    /\ pc \in {"running", "released"}
    /\ sigPending = {}
    /\ ~(pc = "running" /\ child.state = "exited")
    /\ ~DeadlineDue
    /\ now' = now + 1
    /\ UNCHANGED <<tty, verifyFor, behavior, pc, exitReason, sigPending, posted, sent, watch,
                   lastRelease, child, killAt, outcome, rows, lastRow, childIntrAt, preSpawnIntr, outsideIntr>>

Next ==
    \/ GroupInterrupt
    \/ \E sig \in Signals, from \in Senders : SignalLocket(sig, from)
    \/ \E d \in sigPending : Dispatch(d)
    \/ \E sig \in Signals : ChildReact(sig)
    \/ Begin \/ CheckInterrupted \/ Spawn \/ RecordSession \/ SessionInsertFails
    \/ \E code \in {"exit0", "exit1"} : ChildExit(code)
    \/ DeadlineFires \/ KillFires
    \/ Reap \/ WriteAudit \/ Release \/ Finish
    \/ KillLocket
    \/ Tick

Spec == Init /\ [][Next]_vars

-----------------------------------------------------------------------------
TypeInvariant ==
    /\ tty \in BOOLEAN /\ verifyFor \in BOOLEAN /\ behavior \in Behaviors
    /\ now \in 0..MaxTime
    /\ pc \in Phases
    /\ exitReason \in ExitReasons
    /\ sigPending \subseteq Signals \X Senders
    /\ posted \in BOOLEAN
    /\ sent \in 0..MaxSignals
    /\ watch \in [interrupted : BOOLEAN, intrAt : Times, attached : BOOLEAN,
                  pending : SUBSET Signals, finished : BOOLEAN,
                  covered : SUBSET (Signals \X Senders)]
    /\ lastRelease \in Times
    /\ child \in [state : {"none", "alive", "exited"}, pend : SUBSET Signals,
                  status : Statuses, spawnAt : Times, exitAt : Times,
                  byHandler : BOOLEAN]
    /\ killAt \in Times
    /\ outcome \in [endedBy : EndReasons, uptime : 0..MaxTime, verified : BOOLEAN,
                    failed : BOOLEAN]
    /\ rows \in 0..1
    /\ lastRow \in [status : {"none", "SUCCESS", "FAILED"}, endedBy : EndReasons,
                    exit : Statuses, uptime : 0..MaxTime, readyAfter : 0..MaxTime,
                    failure : BOOLEAN]
    /\ childIntrAt \in Times
    /\ preSpawnIntr \in BOOLEAN
    /\ outsideIntr \in BOOLEAN

\* Every spawned child yields exactly one RUN_POLICY row unless Locket is SIGKILLed.
ExactlyOneRow ==
    /\ rows <= 1
    /\ (pc = "exited" /\ exitReason # "sigkill" /\ child.state # "none") => rows = 1

NoRowWithoutSpawn == rows > 0 => child.state # "none"

\* SUCCESS => exit 0 with ended_by=exit, or ended_by in {interrupt, deadline}
\* with uptime >= threshold (as recorded in the row).
ScoringSound ==
    (rows > 0 /\ lastRow.status = "SUCCESS") =>
        \/ lastRow.exit = "exit0" /\ lastRow.endedBy = "exit"
        \/ lastRow.endedBy \in {"interrupt", "deadline"} /\ lastRow.uptime >= lastRow.readyAfter

\* Locket never exits while the child is alive, except when Locket is SIGKILLed.
ChildReaped == (pc = "exited" /\ exitReason # "sigkill") => child.state # "alive"

\* Ground-truth form of ScoringSound: the child really lived through the threshold.
ScoringSoundLifetime ==
    (rows > 0 /\ lastRow.status = "SUCCESS") =>
        \/ child.status = "exit0" /\ lastRow.endedBy = "exit"
        \/ lastRow.endedBy \in {"interrupt", "deadline"}
           /\ child.exitAt - child.spawnAt >= ReadyAfter

\* The race fixed in classify_child_end: a terminal Ctrl-C kills the child
\* before Locket's listener records the interrupt. Its status still marks the run.
\* Rows with a failure_reason are excluded: the session-insert failure path
\* records ended_by=exit for any child it reaps (see formal/README.md).
InterruptDeathNeverScoredAsExit ==
    (rows > 0 /\ ~lastRow.failure /\ child.status \in {"sigint", "sigterm"})
        => lastRow.endedBy # "exit"

\* A run whose Locket-side bookkeeping failed is never verified.
FailedRunNeverVerified == (rows > 0 /\ lastRow.failure) => lastRow.status = "FAILED"

\* Documented intent (run_verified, WP3): a child that a user interrupt ends
\* before the threshold fails the run, even when its SIGINT handler exits 0.
\* Fails without the handler-time flag (canary RunSupervisionGracefulRace.cfg).
EarlyInterruptNeverVerified ==
    (rows > 0 /\ child.byHandler /\ childIntrAt # None
        /\ childIntrAt < child.spawnAt + ReadyAfter)
        => lastRow.status = "FAILED"

\* A Ctrl-C before the spawn cancels the run, or reaches the live child once
\* the listener has drained (also in the check-to-spawn window on a terminal).
PreSpawnInterruptReachesChild ==
    (preSpawnIntr /\ child.state = "alive" /\ sigPending = {}) => childIntrAt # None
\* A SIGINT a non-ancestor sent to Locket alone while the child ran reaches the
\* child once the listener has drained, even on a terminal.
OutsideInterruptReachesChild ==
    (outsideIntr /\ child.state = "alive" /\ sigPending = {}) => childIntrAt # None
=============================================================================
