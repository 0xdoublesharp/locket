---- MODULE RunSupervisionTrace ----
EXTENDS RunSupervision, RunSupervisionTraceData, Sequences

\* Replays the RUN_POLICY rows recorded by
\* crates/locket-cli/src/tests/run_supervision.rs
\* (sigint_to_locket_run_still_writes_an_interrupt_audit_row). The fixture runs
\* `locket run serve` with supervision enabled and stdin not a terminal; the
\* parent test sends SIGINT to the whole process group or to Locket only.

VARIABLE traceIdx, scenario
replayVars == <<vars, traceIdx, scenario>>
Traces == [group |-> RecordedTrace, locketOnly |-> RejectedTrace]

Observed == [rows |-> rows,
             status |-> lastRow.status,
             endedBy |-> lastRow.endedBy,
             uptimeMet |-> rows > 0 /\ lastRow.uptime >= lastRow.readyAfter,
             childAlive |-> child.state = "alive",
             exited |-> pc = "exited"]

ReplayInit ==
    /\ scenario \in DOMAIN Traces
    /\ Len(Traces[scenario]) > 1 /\ Traces[scenario][1].action = "init"
    /\ Init
    /\ tty = Traces[scenario][1].input.tty
    /\ verifyFor = Traces[scenario][1].input.verifyFor
    /\ behavior = Traces[scenario][1].input.behavior
    /\ Observed = Traces[scenario][1].state
    /\ traceIdx = 1

Complete == traceIdx = Len(Traces[scenario]) + 1

\* One deterministic schedule per observation: the listener dispatches before
\* the child reacts, which is the order the live test exercises.
Apply(row) ==
    CASE row.action = "spawn" ->
        CASE pc = "prep" -> Begin
          [] pc = "armed" -> CheckInterrupted
          [] pc = "checked" -> Spawn
          [] pc = "spawned" -> RecordSession
          [] OTHER -> FALSE
      [] row.action = "interrupt" ->
        CASE sent = 0 -> IF row.input[1] THEN GroupInterrupt ELSE SignalLocket("INT", "ancestor")
          [] sigPending # {} -> \E sig \in sigPending : Dispatch(sig)
          [] child.state = "alive" /\ child.pend # {} -> \E sig \in child.pend : ChildReact(sig)
          [] pc = "running" /\ child.state = "exited" -> Reap
          [] pc = "reaped" -> WriteAudit
          [] pc = "audited" -> Release
          [] pc = "released" -> Finish
          [] OTHER -> FALSE
      [] OTHER -> FALSE

AtObservation(row) ==
    CASE row.action = "spawn" -> pc' = "running"
      [] row.action = "interrupt" -> pc' = "exited"
      [] OTHER -> FALSE

ReplayNext ==
    LET rows_ == Traces[scenario] IN
    /\ UNCHANGED scenario
    /\ IF traceIdx < Len(rows_)
       THEN LET row == rows_[traceIdx + 1] IN
            /\ Apply(row) /\ TRUE = Next
            /\ IF AtObservation(row)
               THEN /\ Observed' = row.state /\ traceIdx' = traceIdx + 1
               ELSE UNCHANGED traceIdx
       ELSE /\ UNCHANGED vars /\ traceIdx' = Len(rows_) + 1

TraceSpec == ReplayInit /\ [][ReplayNext]_replayVars /\ WF_replayVars(ReplayNext)
TraceCompletion == <>Complete
====
