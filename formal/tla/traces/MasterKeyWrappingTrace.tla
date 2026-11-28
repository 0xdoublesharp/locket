---- MODULE MasterKeyWrappingTrace ----
EXTENDS MasterKeyWrapping, MasterKeyWrappingTraceData, Sequences

VARIABLE traceIdx
replayVars == <<vars, traceIdx>>
Cli == "cli"

\* Rust reads root:local-v1 and the legacy items from the mock Keychain,
\* parses the entries from master-keys.v1.json, and loads each entry through
\* the real store to see whether it unwraps under the current root. The
\* first root Rust sees is 1 and any different root is 2.
Observed ==
    [root |-> RootRead,
     legacy |-> legacy,
     wrapped |-> {q \in Projects : file[q] # 0},
     unwraps |-> {q \in Projects : file[q] # 0 /\ file[q] = RootRead},
     live |-> {q \in Projects : status[q] = "live"}]

ReplayInit ==
    /\ Len(Trace) > 1 /\ Trace[1].action = "init"
    /\ Init /\ Observed = Trace[1].state
    /\ traceIdx = 1

Complete == traceIdx = Len(Trace) + 1

Target(row) == IF row.input = <<>> THEN NoValue ELSE row.input[1]

\* Each Rust call is one whole operation. Refine it into the model's steps
\* for one process and compare the observation when the operation returns.
Apply(row) ==
    IF pc[Cli] = "idle" THEN Begin(Cli, row.action, Target(row)) ELSE Step(Cli)

\* Apply binds the primed variables. Check the model relation as a Boolean
\* expression over that candidate so TLC does not enumerate it again.
ReplayNext ==
    IF traceIdx < Len(Trace)
    THEN LET row == Trace[traceIdx + 1] IN
         /\ Apply(row) /\ TRUE = Next
         /\ IF pc'[Cli] = "idle"
            THEN /\ Observed' = row.state /\ traceIdx' = traceIdx + 1
            ELSE UNCHANGED traceIdx
    ELSE /\ UNCHANGED vars /\ traceIdx' = Len(Trace) + 1

TraceSpec == ReplayInit /\ [][ReplayNext]_replayVars /\ WF_replayVars(ReplayNext)
TraceCompletion == <>Complete
====
