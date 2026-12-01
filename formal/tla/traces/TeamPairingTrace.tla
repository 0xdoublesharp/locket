---- MODULE TeamPairingTrace ----
EXTENDS TeamPairing, TeamPairingTraceData

VARIABLE traceIdx
replayVars == <<vars, traceIdx>>

Observed == [status |-> owner.status,
             requested |-> joiner.request # Absent,
             resumed |-> joiner.resume # Absent,
             bound |-> owner.bound # Absent,
             shown |-> joiner.shown # Absent,
             ownerApproved |-> owner.approval # Absent,
             joinerApproved |-> joiner.approval # Absent,
             added |-> owner.addition # Absent,
             queued |-> owner.outbox # Absent,
             published |-> owner.published # {},
             pinned |-> joiner.pin # Absent]

ReplayInit ==
    /\ Len(Trace) > 1 /\ Trace[1].action = "init"
    /\ Init
    /\ Observed = Trace[1].state /\ traceIdx = 1

Apply(row) ==
    CASE row.action = "request" -> JoinerRequest
      [] row.action = "resume" -> JoinerResume
      [] row.action = "bind" -> OwnerBindAndReveal
      [] row.action = "reveal" -> JoinerReadReveal
      [] row.action = "ownerApprove" -> OwnerApprove
      [] row.action = "joinerApprove" -> JoinerApprove
      [] row.action = "finalize" -> OwnerFinalize
      [] row.action = "publish" -> OwnerPublish
      [] row.action = "pin" -> JoinerPin
      [] OTHER -> FALSE

Complete == traceIdx = Len(Trace) + 1
ReplayNext ==
    IF traceIdx < Len(Trace)
    THEN LET row == Trace[traceIdx + 1] IN
         /\ Apply(row)
         /\ Observed' = row.state
         /\ TRUE = Next
         /\ traceIdx' = traceIdx + 1
    ELSE /\ UNCHANGED vars
         /\ traceIdx' = Len(Trace) + 1

TraceSpec == ReplayInit /\ [][ReplayNext]_replayVars /\ WF_replayVars(ReplayNext)
TraceCompletion == <>Complete
====
