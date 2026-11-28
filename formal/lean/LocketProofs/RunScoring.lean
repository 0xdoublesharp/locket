import Std

namespace LocketProofs.RunScoring

/-!
# Run scoring for `RUN_POLICY`

Models how `locket run <policy>` and `locket import --verify-policy` score a supervised
child run. The result becomes the `RUN_POLICY` audit status (`SUCCESS` or `FAILED`), which
fleet readiness counts per profile (see `FleetReadiness.lean`).

Rust correspondence, all in `crates/locket-cli/src/commands/exec/run.rs`:

* `EndedBy` mirrors `EndedBy` (`exit`, `interrupt`, `deadline`, `timeout`).
* `runVerified` mirrors `run_verified`.
* `ChildLimit` and `readyAfter` mirror `ChildLimit` and `ChildLimit::ready_after`.
* `classifyChildEnd` mirrors `classify_child_end`.
* `ChildRun.verified` mirrors `RuntimeExecutionOutcome::verified`, which also requires that
  waiting for the child returned an exit status.

Durations are whole milliseconds (`uptime_ms` in the audit row). The signal plumbing in
`child_signals.rs` decides the `interrupted` and `interruptExit` inputs; the model takes them
as observations.

`run_formal_tests.rs` (a test child module of `run.rs`) recomputes the packed vectors below
from the Rust functions and asserts the same literals, so the proofs constrain the real code.
-/

inductive EndedBy where
  | exit
  | interrupt
  | deadline
  | timeout
  deriving DecidableEq, Repr

/-- Mirrors `run_verified`: a child that exits on its own must exit 0. An interrupted or
deadline-stopped run passes only after staying up for the threshold, whatever its exit status.
A timeout never passes. -/
def runVerified (endedBy : EndedBy) (exitSuccess : Bool) (uptime : Nat)
    (readyAfter : Option Nat) : Bool :=
  match endedBy with
  | .exit => exitSuccess
  | .interrupt | .deadline =>
    match readyAfter with
    | some threshold => decide (threshold ≤ uptime)
    | none => false
  | .timeout => false

/-- Mirrors `ChildLimit`: a finite check (`--verify-timeout`) or a service check
(`--verify-for`). -/
inductive ChildLimit where
  | timeout (duration : Nat)
  | verifyFor (duration : Nat)
  deriving DecidableEq, Repr

/-- `DEFAULT_READY_AFTER` (15 s) in milliseconds. -/
def defaultReadyAfter : Nat := 15000

/-- Mirrors `ChildLimit::ready_after`: interactive runs use the default threshold,
`--verify-for` uses its own duration, and finite checks have no threshold. -/
def readyAfter : Option ChildLimit → Option Nat
  | none => some defaultReadyAfter
  | some (.verifyFor duration) => some duration
  | some (.timeout _) => none

/-- Mirrors `classify_child_end`. An interrupt Locket received before the child ended and
before any deadline wins; then a reached limit; then an interrupt-like child exit status. -/
def classifyChildEnd (limit : Option ChildLimit)
    (limitReached interrupted interruptExit : Bool) : EndedBy :=
  if interrupted then .interrupt
  else
    match limit with
    | some (.timeout _) =>
      if limitReached then .timeout else if interruptExit then .interrupt else .exit
    | some (.verifyFor _) =>
      if limitReached then .deadline else if interruptExit then .interrupt else .exit
    | none => if interruptExit then .interrupt else .exit

/-- Observations of one supervised child run. -/
structure ChildRun where
  limit : Option ChildLimit
  limitReached : Bool
  interrupted : Bool
  interruptExit : Bool
  /-- Waiting for the child returned an exit status rather than an I/O error. -/
  statusOk : Bool
  exitSuccess : Bool
  uptime : Nat

def ChildRun.endedBy (run : ChildRun) : EndedBy :=
  classifyChildEnd run.limit run.limitReached run.interrupted run.interruptExit

/-- Mirrors `RuntimeExecutionOutcome::verified` with `ChildLimit::ready_after(mode.limit)`.
`true` is written as `RUN_POLICY` status `SUCCESS`. -/
def ChildRun.verified (run : ChildRun) : Bool :=
  run.statusOk && runVerified run.endedBy run.exitSuccess run.uptime (readyAfter run.limit)

/-! ## Scoring rule -/

/-- Exact characterization of the success rule. -/
theorem runVerified_iff (endedBy : EndedBy) (exitSuccess : Bool) (uptime : Nat)
    (threshold : Option Nat) :
    runVerified endedBy exitSuccess uptime threshold = true ↔
      (endedBy = .exit ∧ exitSuccess = true) ∨
        ((endedBy = .interrupt ∨ endedBy = .deadline) ∧
          ∃ t, threshold = some t ∧ t ≤ uptime) := by
  cases endedBy <;> cases threshold <;> simp [runVerified]

/-- Success implies a clean exit, or an interrupt or deadline after the threshold. -/
theorem runVerified_sound (endedBy : EndedBy) (exitSuccess : Bool) (uptime : Nat)
    (threshold : Option Nat) (verified : runVerified endedBy exitSuccess uptime threshold = true) :
    (endedBy = .exit ∧ exitSuccess = true) ∨
      ((endedBy = .interrupt ∨ endedBy = .deadline) ∧ ∃ t, threshold = some t ∧ t ≤ uptime) :=
  (runVerified_iff endedBy exitSuccess uptime threshold).mp verified

theorem timeout_never_verified (exitSuccess : Bool) (uptime : Nat) (threshold : Option Nat) :
    runVerified .timeout exitSuccess uptime threshold = false := rfl

theorem nonzero_exit_never_verified (uptime : Nat) (threshold : Option Nat) :
    runVerified .exit false uptime threshold = false := rfl

/-- An interrupt or deadline before the threshold fails, even with exit status 0. -/
theorem early_stop_never_verified (endedBy : EndedBy)
    (stopped : endedBy = .interrupt ∨ endedBy = .deadline)
    (exitSuccess : Bool) (uptime threshold : Nat) (early : uptime < threshold) :
    runVerified endedBy exitSuccess uptime (some threshold) = false := by
  rcases stopped with rfl | rfl <;> simp [runVerified, Nat.not_le_of_lt early]

/-- After an interrupt or deadline the child's exit status is ignored: a server that exits
cleanly on an early Ctrl-C still fails, and one killed after the threshold still passes. -/
theorem stopped_run_ignores_exit_status (endedBy : EndedBy)
    (stopped : endedBy = .interrupt ∨ endedBy = .deadline)
    (uptime : Nat) (threshold : Option Nat) (a b : Bool) :
    runVerified endedBy a uptime threshold = runVerified endedBy b uptime threshold := by
  rcases stopped with rfl | rfl <;> rfl

/-- Staying up longer never turns a pass into a failure. -/
theorem runVerified_monotone_uptime (endedBy : EndedBy) (exitSuccess : Bool)
    (threshold : Option Nat) (u u' : Nat) (longer : u ≤ u')
    (verified : runVerified endedBy exitSuccess u threshold = true) :
    runVerified endedBy exitSuccess u' threshold = true := by
  cases endedBy <;> cases threshold <;> simp_all [runVerified] <;> omega

/-! ## End classification -/

theorem interrupt_wins (limit : Option ChildLimit) (limitReached interruptExit : Bool) :
    classifyChildEnd limit limitReached true interruptExit = .interrupt := rfl

theorem classify_timeout_iff (limit : Option ChildLimit)
    (limitReached interrupted interruptExit : Bool) :
    classifyChildEnd limit limitReached interrupted interruptExit = .timeout ↔
      interrupted = false ∧ limitReached = true ∧ ∃ d, limit = some (.timeout d) := by
  cases interrupted <;> cases limitReached <;> cases interruptExit <;>
    rcases limit with _ | ⟨d⟩ | ⟨d⟩ <;> simp [classifyChildEnd]

theorem classify_deadline_iff (limit : Option ChildLimit)
    (limitReached interrupted interruptExit : Bool) :
    classifyChildEnd limit limitReached interrupted interruptExit = .deadline ↔
      interrupted = false ∧ limitReached = true ∧ ∃ d, limit = some (.verifyFor d) := by
  cases interrupted <;> cases limitReached <;> cases interruptExit <;>
    rcases limit with _ | ⟨d⟩ | ⟨d⟩ <;> simp [classifyChildEnd]

/-! ## Whole-run scoring -/

/-- Success of a supervised run, stated over its observations and the threshold that
`ChildLimit::ready_after` assigns to its limit. -/
theorem verified_sound (run : ChildRun) (verified : run.verified = true) :
    run.statusOk = true ∧
      ((run.endedBy = .exit ∧ run.exitSuccess = true) ∨
        ((run.endedBy = .interrupt ∨ run.endedBy = .deadline) ∧
          ∃ t, readyAfter run.limit = some t ∧ t ≤ run.uptime)) := by
  simp only [ChildRun.verified, Bool.and_eq_true] at verified
  exact ⟨verified.1, runVerified_sound _ _ _ _ verified.2⟩

theorem timed_out_run_never_verified (run : ChildRun) (timedOut : run.endedBy = .timeout) :
    run.verified = false := by
  simp [ChildRun.verified, timedOut, runVerified]

/-- Under a finite check (`--verify-timeout`) only a clean exit passes: interrupts have no
threshold to meet. -/
theorem finite_check_passes_only_by_clean_exit (run : ChildRun) (d : Nat)
    (finite : run.limit = some (.timeout d)) (verified : run.verified = true) :
    run.endedBy = .exit ∧ run.exitSuccess = true := by
  rcases verified_sound run verified with ⟨_, clean | ⟨_, t, threshold, _⟩⟩
  · exact clean
  · simp [finite, readyAfter] at threshold

/-- An interactive Ctrl-C before `DEFAULT_READY_AFTER` fails. -/
theorem early_interactive_interrupt_never_verified (run : ChildRun) (interactive : run.limit = none)
    (interrupted : run.endedBy = .interrupt) (early : run.uptime < defaultReadyAfter) :
    run.verified = false := by
  simp [ChildRun.verified, interactive, interrupted, readyAfter, runVerified,
    Nat.not_le_of_lt early]

/-- A `--verify-for` run stopped (or interrupted) before its duration fails. -/
theorem early_verify_for_stop_never_verified (run : ChildRun) (d : Nat)
    (service : run.limit = some (.verifyFor d))
    (stopped : run.endedBy = .interrupt ∨ run.endedBy = .deadline) (early : run.uptime < d) :
    run.verified = false := by
  have h := early_stop_never_verified run.endedBy stopped run.exitSuccess run.uptime d early
  simp [ChildRun.verified, service, readyAfter, h]

theorem verified_monotone_uptime (run : ChildRun) (u' : Nat) (longer : run.uptime ≤ u')
    (verified : run.verified = true) : { run with uptime := u' }.verified = true := by
  simp only [ChildRun.verified, ChildRun.endedBy, Bool.and_eq_true] at verified ⊢
  exact ⟨verified.1, runVerified_monotone_uptime _ _ _ _ _ longer verified.2⟩

/-! ## Executable vectors pinned by `run_formal_tests.rs`

Each vector packs the model's outputs over a finite input grid, first input outermost,
most significant digit first. -/

def packDigits (base : Nat) (digits : List Nat) : Nat :=
  digits.foldl (fun acc d => base * acc + d) 0

def bitOf (b : Bool) : Nat := if b then 1 else 0

def endedByCode : EndedBy → Nat
  | .exit => 0
  | .interrupt => 1
  | .deadline => 2
  | .timeout => 3

def endedByGrid : List EndedBy := [.exit, .interrupt, .deadline, .timeout]
def boolGrid : List Bool := [false, true]
def uptimeGrid : List Nat := [0, 1, 14999, 15000, 15001, 20000]
def thresholdGrid : List (Option Nat) := [none, some 0, some 15000, some 20000]
def limitGrid : List (Option ChildLimit) := [none, some (.timeout 20000), some (.verifyFor 20000)]

/-- `run_verified` over 4 × 2 × 6 × 4 = 192 inputs, one bit each. -/
def runVerifiedVector : Nat :=
  packDigits 2 <| endedByGrid.flatMap fun e => boolGrid.flatMap fun s =>
    uptimeGrid.flatMap fun u => thresholdGrid.map fun t => bitOf (runVerified e s u t)

/-- `classify_child_end` over 3 × 2 × 2 × 2 = 24 inputs, one base-4 digit each. -/
def classifyVector : Nat :=
  packDigits 4 <| limitGrid.flatMap fun l => boolGrid.flatMap fun r =>
    boolGrid.flatMap fun i => boolGrid.map fun x => endedByCode (classifyChildEnd l r i x)

theorem runVerifiedVector_value :
    runVerifiedVector = 0x000000ffffff444667444667444667444667000000000000 := by
  decide +kernel

theorem classifyVector_value : classifyVector = 0x151515f515a5 := by
  decide +kernel

theorem readyAfter_values :
    readyAfter none = some 15000 ∧ readyAfter (some (.timeout 20000)) = none ∧
      readyAfter (some (.verifyFor 20000)) = some 20000 := by
  decide

end LocketProofs.RunScoring
