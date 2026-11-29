import LocketProofs.DotenvMetadataNonInterference

namespace LocketProofs.MigrationSafety

open DotenvMetadataNonInterference

structure ArchiveDestInput where
  isSymlink : Bool
  isDirectory : Bool
  inGitWorktree : Bool
  hasLocketConfigAbove : Bool
  -- `none` represents a failed or unavailable Git check.
  gitCheckIgnored : Option Bool

inductive ArchiveGate where
  | allow | symlink | notDirectory | gitIgnoreUnconfirmed
  deriving DecidableEq

/-- Both archive paths use the same destination observations. Worktree membership
comes from Git independently of project configuration discovery. -/
def checkArchiveDestination (input : ArchiveDestInput) : ArchiveGate :=
  if input.isSymlink then .symlink
  else if !input.isDirectory then .notDirectory
  else if input.inGitWorktree && (input.gitCheckIgnored != some true) then .gitIgnoreUnconfirmed
  else .allow

def dryRunArchiveGate (input : ArchiveDestInput) : ArchiveGate := checkArchiveDestination input

def liveArchiveGate (input : ArchiveDestInput) : ArchiveGate := checkArchiveDestination input

theorem archive_blocks_unignored_in_git_worktree (input : ArchiveDestInput)
    (inside : input.inGitWorktree = true) (unconfirmed : input.gitCheckIgnored ≠ some true) :
    checkArchiveDestination input ≠ .allow := by
  cases symlink : input.isSymlink <;> cases directory : input.isDirectory <;>
    simp [checkArchiveDestination, inside, unconfirmed, symlink, directory]

theorem archive_blocks_symlink_or_non_dir (input : ArchiveDestInput)
    (unsafePath : input.isSymlink = true ∨ input.isDirectory = false) :
    checkArchiveDestination input ≠ .allow := by
  rcases unsafePath with symlink | notDirectory
  · simp [checkArchiveDestination, symlink]
  · cases path : input.isSymlink <;> simp [checkArchiveDestination, notDirectory, path]

theorem archive_dryrun_matches_live (input : ArchiveDestInput) :
    dryRunArchiveGate input = liveArchiveGate input := rfl

inductive GitIgnoreCoverage where
  | trackedRepoGitignore | untrackedGitignore | gitInfoExclude | globalExclude | notIgnored | gitError
  deriving DecidableEq, BEq

def shouldWritePatternLocally : GitIgnoreCoverage → Bool
  | .trackedRepoGitignore => false
  | _ => true

/-- Protection is either confirmed by a tracked repository rule or supplied by a
successful local write. Source detection and write failures are outside this model. -/
def effectiveSecretProtected (cov : GitIgnoreCoverage) : Bool :=
  (cov == .trackedRepoGitignore) || shouldWritePatternLocally cov

theorem gitignore_fail_closed_protection (cov : GitIgnoreCoverage) :
    effectiveSecretProtected cov = true ∧
      (cov ≠ .trackedRepoGitignore → shouldWritePatternLocally cov = true) := by
  cases cov <;> decide

inductive IgnoreRule where
  | dotenvWildcard | unignoreExample | unignoreSample | unignoreVariantExample

-- The star in `.env.*.example` may be empty. Match the suffix only after the prefix.
private def isDotenvVariantExample (name : String) : Bool :=
  name.startsWith ".env." && ".example".toList.isSuffixOf (name.toList.drop 5)

def isRecognizedTemplate (name : String) : Bool :=
  (name == ".env.example") || (name == ".env.sample") || isDotenvVariantExample name

private def applyIgnoreRule (name : String) (ignored : Bool) : IgnoreRule → Bool
  | .dotenvWildcard => if name.startsWith ".env." then true else ignored
  | .unignoreExample => if name == ".env.example" then false else ignored
  | .unignoreSample => if name == ".env.sample" then false else ignored
  | .unignoreVariantExample => if isDotenvVariantExample name then false else ignored

/-- Evaluate a basename in rule order. Each match replaces the previous decision. -/
def isIgnored (name : String) (rules : List IgnoreRule) : Bool :=
  rules.foldl (applyIgnoreRule name) false

def dotenvIgnoreRules : List IgnoreRule :=
  [.dotenvWildcard, .unignoreExample, .unignoreSample, .unignoreVariantExample]

theorem template_unignore_after_wildcard_visible (name : String) (previous : List IgnoreRule) :
    let ignored := isIgnored name (previous ++ dotenvIgnoreRules)
    (isRecognizedTemplate name = true → ignored = false) ∧
      (isRecognizedTemplate name = false → name.startsWith ".env." = true → ignored = true) := by
  cases exampleName : name == ".env.example" <;> cases sampleName : name == ".env.sample" <;>
    cases variant : isDotenvVariantExample name <;>
    simp [isIgnored, dotenvIgnoreRules, applyIgnoreRule, List.foldl_append,
      isRecognizedTemplate, exampleName, sampleName, variant] <;>
    exact Or.inl

abbrev Selector := String
abbrev ProjectId := String

structure BatchUnlockPlan where
  selectors : List Selector
  resolve : Selector → Option ProjectId

def maxBatch : Nat := 8

/-- Keep each project's first occurrence in selector order. -/
def dedup (projects : List ProjectId) : List ProjectId := projects.eraseDups

def resolveSelectors (plan : BatchUnlockPlan) : Option (List ProjectId) :=
  plan.selectors.mapM plan.resolve

def prepareBatchUnlock (plan : BatchUnlockPlan) : Option (List ProjectId) := do
  let projects ← resolveSelectors plan
  let unique := dedup projects
  if unique.length ≤ maxBatch then some unique else none

structure BatchUnlockResult where
  attempted : List ProjectId := []
  unlocked : List ProjectId := []

private def executeBatch (authorize : ProjectId → Bool) : List ProjectId → BatchUnlockResult
  | [] => {}
  | project :: rest =>
    if authorize project then
      let result := executeBatch authorize rest
      ⟨project :: result.attempted, project :: result.unlocked⟩
    else ⟨[project], []⟩

/-- Resolution, deduplication, and the cap check finish before authorization begins. -/
def runBatchUnlock (plan : BatchUnlockPlan) (authorize : ProjectId → Bool) : BatchUnlockResult :=
  match prepareBatchUnlock plan with
  | none => {}
  | some projects => executeBatch authorize projects

private theorem resolveSelectors_none {selectors : List Selector} {resolve : Selector → Option ProjectId}
    (missing : selector ∈ selectors) (failed : resolve selector = none) :
    selectors.mapM resolve = none := by
  induction selectors with
  | nil => simp at missing
  | cons first rest ih =>
    rcases List.mem_cons.mp missing with same | later
    · subst first
      simp [failed]
    · cases resolved : resolve first <;> simp [resolved, ih later]

theorem batchUnlock_invalid_selector_zero_prompts (plan : BatchUnlockPlan)
    (authorize : ProjectId → Bool)
    (invalid : (∃ selector ∈ plan.selectors, plan.resolve selector = none) ∨
      (∃ projects, resolveSelectors plan = some projects ∧ maxBatch < (dedup projects).length)) :
    runBatchUnlock plan authorize = ⟨[], []⟩ := by
  rcases invalid with ⟨selector, requested, failed⟩ | ⟨projects, resolved, tooMany⟩
  · have unresolved : resolveSelectors plan = none := resolveSelectors_none requested failed
    simp [runBatchUnlock, prepareBatchUnlock, unresolved]
  · simp [runBatchUnlock, prepareBatchUnlock, resolved, Nat.not_le_of_lt tooMany]

private theorem dedup_nodup (projects : List ProjectId) : (dedup projects).Nodup := by
  cases projects with
  | nil => simp [dedup]
  | cons project rest =>
    rw [dedup, List.eraseDups_cons, List.nodup_cons]
    exact ⟨by simp [List.mem_eraseDups], dedup_nodup _⟩
termination_by projects.length
decreasing_by
  exact Nat.lt_succ_of_le (List.length_filter_le ..)

private theorem executeBatch_attempts_prefix (authorize : ProjectId → Bool)
    (projects : List ProjectId) :
    (executeBatch authorize projects).attempted <+: projects := by
  induction projects with
  | nil => simp [executeBatch]
  | cons project rest ih =>
    by_cases allowed : authorize project = true
    · simpa [executeBatch, allowed] using ih
    · simp [executeBatch, allowed]

theorem batchUnlock_dedup_unique_prompts (plan : BatchUnlockPlan) (authorize : ProjectId → Bool) :
    (runBatchUnlock plan authorize).attempted.Nodup := by
  cases resolved : resolveSelectors plan with
  | none => simp [runBatchUnlock, prepareBatchUnlock, resolved]
  | some projects =>
    by_cases fits : (dedup projects).length ≤ maxBatch
    · simpa [runBatchUnlock, prepareBatchUnlock, resolved, fits] using
        (dedup_nodup projects).sublist (executeBatch_attempts_prefix authorize (dedup projects)).sublist
    · simp [runBatchUnlock, prepareBatchUnlock, resolved, fits]

private theorem executeBatch_first_failure (authorize : ProjectId → Bool) (projects : List ProjectId)
    (k : Nat) (inBounds : k < projects.length)
    (attempted : k < (executeBatch authorize projects).attempted.length)
    (denied : authorize projects[k] = false) :
    (∀ project ∈ projects.take k, authorize project = true) ∧
      executeBatch authorize projects = ⟨projects.take (k + 1), projects.take k⟩ := by
  induction projects generalizing k with
  | nil => simp at inBounds
  | cons first rest ih =>
    cases k with
    | zero =>
      have firstDenied : authorize first = false := denied
      simp [executeBatch, firstDenied]
    | succ k =>
      have allowed : authorize first = true := by
        cases decision : authorize first with
        | true => rfl
        | false => simp [executeBatch, decision] at attempted
      have restBound : k < rest.length := by simpa using inBounds
      have restAttempted : k < (executeBatch authorize rest).attempted.length := by
        simpa [executeBatch, allowed] using attempted
      have restDenied : authorize rest[k] = false := denied
      obtain ⟨earlier, trace⟩ := ih k restBound restAttempted restDenied
      refine ⟨?_, by simp [executeBatch, allowed, trace]⟩
      intro project present
      rw [List.take_succ_cons] at present
      rcases List.mem_cons.mp present with same | remaining
      · simpa [same] using allowed
      · exact earlier project remaining

/-- At the first denied index, execution records the failed attempt and retains only
the individually authorized prefix as unlocked. -/
theorem batchUnlock_stop_on_first_failure (plan : BatchUnlockPlan) (authorize : ProjectId → Bool)
    (projects : List ProjectId) (prepared : prepareBatchUnlock plan = some projects)
    (k : Nat) (inBounds : k < projects.length)
    (attempted : k < (runBatchUnlock plan authorize).attempted.length)
    (denied : authorize projects[k] = false) :
    (∀ project ∈ projects.take k, authorize project = true) ∧
      runBatchUnlock plan authorize = ⟨projects.take (k + 1), projects.take k⟩ := by
  simp only [runBatchUnlock, prepared] at attempted ⊢
  exact executeBatch_first_failure authorize projects k inBounds attempted denied

/-- Apply one authorization decision to the resolved, deduplicated plan. The state
records whether each vault is unlocked. -/
def applyUnlockBatch (approved : Bool) (maxBatch : Nat) (plan : List ProjectId)
    (state : ProjectId → Bool) : ProjectId → Bool :=
  if approved = true ∧ plan.length ≤ maxBatch ∧ plan.isEmpty = false then
    fun project => if project ∈ plan then true else state project
  else state

theorem unlockBatch_cancelled_unlocks_none (maxBatch : Nat) (plan : List ProjectId)
    (state : ProjectId → Bool) : applyUnlockBatch false maxBatch plan state = state := by
  simp [applyUnlockBatch]

theorem unlockBatch_scope_bounded (approved : Bool) (maxBatch : Nat) (plan : List ProjectId)
    (state : ProjectId → Bool) (project : ProjectId) (outside : project ∉ plan) :
    applyUnlockBatch approved maxBatch plan state project = state project := by
  unfold applyUnlockBatch
  split <;> simp [outside]

/-- The Compose scanner supplies referenced keys. The overlap contains the sorted,
unique dotenv keys that Compose references. -/
def composeInterpolationOverlap (referencedKeys : List String) (doc : Document) : List String :=
  (inspectEnvKeys doc).keys.filter referencedKeys.contains

def composeInterpolationWarns (referencedKeys : List String) (doc : Document) : Bool :=
  !(composeInterpolationOverlap referencedKeys doc).isEmpty

theorem composeInterpolation_noninterference (referencedKeys : List String)
    (doc : Document) (replacement : Entry → String) :
    composeInterpolationOverlap referencedKeys (replaceValues doc replacement) =
      composeInterpolationOverlap referencedKeys doc ∧
    composeInterpolationWarns referencedKeys (replaceValues doc replacement) =
      composeInterpolationWarns referencedKeys doc := by
  simp [composeInterpolationWarns, composeInterpolationOverlap, inspectEnvKeys_noninterference]

inductive VerifyOutcome where
  | passed
  | failed (code : Nat)
  | timedOut
  | notRun
  deriving DecidableEq

structure VerifyPolicyInput where
  policyExists : Bool
  policyApproved : Bool
  vaultUnlocked : Bool
  -- `passed` means the command exited with code zero before the deadline.
  outcome : VerifyOutcome

def verifyPolicyAllowsArchive (input : VerifyPolicyInput) : Bool :=
  input.policyExists && input.policyApproved && input.vaultUnlocked &&
    decide (input.outcome = .passed)

theorem verifyPolicy_timeout_blocks_archive (input : VerifyPolicyInput)
    (timeout : input.outcome = .timedOut) :
    verifyPolicyAllowsArchive input = false := by
  simp [verifyPolicyAllowsArchive, timeout]

/-- A passing policy clears this gate. The archive destination and value-matching
checks still apply independently. -/
theorem verifyPolicy_gates_archive_on_approved_unlocked_zero_exit (input : VerifyPolicyInput) :
    verifyPolicyAllowsArchive input = true ↔
      input.policyExists = true ∧ input.policyApproved = true ∧ input.vaultUnlocked = true ∧
        input.outcome = .passed := by
  simp [verifyPolicyAllowsArchive, and_assoc]

structure FleetProgress where
  migrated : Nat
  staged : Nat
  uninitialized : Nat

/-- Discovered dotenv files contribute their project root and configuration status.
Configured roots without dotenv files count as migrated. -/
def envScanProgress (configuredProjects : List String) (workspace : List WorkspaceFile) :
    FleetProgress :=
  let projectFiles := workspace.map fun file => (file.projectRoot, file.hasConfig)
  let (stagedFiles, uninitializedFiles) := projectFiles.partition Prod.snd
  let stagedRoots := (stagedFiles.map Prod.fst).eraseDups
  let uninitializedRoots := (uninitializedFiles.map Prod.fst).eraseDups
  let migratedRoots := configuredProjects.eraseDups.filter fun root => !stagedRoots.contains root
  ⟨migratedRoots.length, stagedRoots.length, uninitializedRoots.length⟩

theorem envScanProgress_noninterference (configuredProjects : List String)
    (workspace : List WorkspaceFile) (replacement : WorkspaceFile → Entry → String) :
    envScanProgress configuredProjects (replaceWorkspaceValues workspace replacement) =
      envScanProgress configuredProjects workspace := by
  simp [envScanProgress, replaceWorkspaceValues, List.map_map, Function.comp_def]

structure PolicyApprovalState where
  sourceDigest : String
  approvedDigest : Option String
  deriving DecidableEq

/-- A CLI policy mutation updates `locket.toml` (`newDigest`), and refreshes the local
SQLite approval index only when running in an interactive human terminal (`!noPrompt ∧ stdinIsTty`). -/
def applyPolicyMutation (noPrompt stdinIsTty : Bool) (newDigest : String)
    (state : PolicyApprovalState) : PolicyApprovalState :=
  let approved := if !noPrompt && stdinIsTty then some newDigest else state.approvedDigest
  ⟨newDigest, approved⟩

def policyIsApproved (state : PolicyApprovalState) : Bool :=
  state.approvedDigest == some state.sourceDigest

/-- Non-interactive policy mutations (when `LOCKET_NO_PROMPT` is set or stdin is not a TTY)
never write or advance the approved digest, so new policies remain unapproved and modified
policies become unapproved until an explicit interactive refresh. -/
theorem noninteractive_policy_mutation_never_approves (noPrompt stdinIsTty : Bool)
    (noninteractive : noPrompt = true ∨ stdinIsTty = false)
    (newDigest : String) (state : PolicyApprovalState) :
    (applyPolicyMutation noPrompt stdinIsTty newDigest state).approvedDigest = state.approvedDigest ∧
      (state.approvedDigest ≠ some newDigest →
        policyIsApproved (applyPolicyMutation noPrompt stdinIsTty newDigest state) = false) := by
  have gateFalse : (!noPrompt && stdinIsTty) = false := by
    cases noninteractive with
    | inl h => simp [h]
    | inr h => simp [h]
  constructor
  · simp [applyPolicyMutation, gateFalse]
  · intro diff
    simp [policyIsApproved, applyPolicyMutation, gateFalse, diff]

/-!
## Archive gate for `locket import --archive`

Models when `finalize_archive_action` in `crates/locket-cli/src/commands/secrets/import.rs`
moves the dotenv source into the archive directory, and when a dry run reports
`would-archive`. Four checks must all clear:

* the destination check (`checkArchiveDestination` above: `validate_archive_directory` and
  `require_archive_git_ignore`, which the live path also runs inside `archive_env_source`);
* the value check, `ImportReport::value_blocker` (`archiveBlocker`): every key resolves at
  runtime to the file's value. A written key (imported, overwritten, linked by `--link-shared`, or
  promoted by `--promote-duplicates`) must not be shadowed by a higher-precedence source holding
  another value, link to a target holding another value, nor carry an expiry its rotation or its
  link target kept (`unserved_names`, under any archive policy); with `--archive-if-matching`
  every skipped key's effective value was compared with the file and matched. An expired
  effective value never matches;
* the consumer check, the rest of `ImportReport::archive_blocker` (`requestBlocker`): once the
  values clear, a blocking consumer warning (`ConsumerWarningKind::Blocking` in
  `consumers.rs`: a Makefile include or recipe read, a Compose `env_file` or interpolation, a
  script that reads, rewrites or recreates the file, a loader that throws when it is missing or
  reads only the file (Python `dotenv_values`), a `locket.toml` policy whose
  `external_env_sources` names the file, or an incomplete scan) not suppressed by `[import] ignore_warnings` keeps the file unless
  `--archive-despite-consumers` is given. Advisory warnings (dependency-only notes, loaders that
  tolerate a missing file) are reported and never read by the gate. Both modes, and each
  `archive --fleet` plan and pre-move re-check, run it before anything moves;
* the verification policy, when `--verify-policy` is given. The dry run only previews it
  (exists, approved, vault unlocked); the live run must also pass (`verifyPolicyAllowsArchive`).

`--archive-without-verify` conflicts with `--verify-policy` and waives only the policy run.
The value check never reads it, so a value mismatch blocks the move with or without the flag.
The flag is copied into the `ENV_ARCHIVE` record, which is written best-effort after a
successful move. The planned `locket archive --fleet` runs this per-file import path.

`KeyOutcome` splits the comparison by action. A written name that runtime would not serve
as written is `writtenMismatched`; both import paths judge it from the pre-write rows (the
local planner's `written_value_served` and its link check in `summarize`, the agent's
`SkipVerification::served` and `link_served`), so a dry run and the real import agree. A link or
promotion that would replace or hide an existing local value is skipped without `--overwrite`,
so it is a skipped name. Every other mismatched or verified-matching name is a skipped name:
the local path records that comparison only inside its `ImportAction::Skip` branch, and the
agent's `SkipVerification::check` (`crates/locket-agent/src/handlers/mutations.rs`) runs only
after the name is pushed to `skipped_names`. `archive_blocker` checks written mismatches first
and then relies on this, since it returns early when nothing was skipped.
-/

/-- `--archive` alone, or with `--archive-if-matching`. Mirrors `ArchivePolicy`. -/
inductive ImportArchivePolicy where
  | completeImport
  | verifySkipped
  deriving DecidableEq

/-- Result of importing one key of the dotenv file. -/
inductive KeyOutcome where
  /-- Imported, overwritten, linked, or promoted: runtime now serves the file's value. -/
  | written
  /-- Written, but runtime would serve another value (a higher-precedence source shadows it, or
  the link target holds another value) or refuse it as expired (`unserved_names`). -/
  | writtenMismatched
  /-- Skipped as a duplicate; its value matched the vault. -/
  | skippedMatching
  /-- Skipped as a duplicate; its value differs from the vault (`mismatched_names`). -/
  | skippedMismatched
  /-- Skipped as a duplicate and not compared with the vault. -/
  | skippedUnverified
  /-- Removed by `--only` or `--exclude`. -/
  | filtered
  deriving DecidableEq

def KeyOutcome.isSkipped : KeyOutcome → Bool
  | .skippedMatching | .skippedMismatched | .skippedUnverified => true
  | .written | .writtenMismatched | .filtered => false

inductive ArchiveBlock where
  | filteredKeys | noKeys | skippedKeys | valuesDiffer | valuesUnverified
  /-- An unignored blocking consumer warning, without `--archive-despite-consumers`. -/
  | consumers
  deriving DecidableEq

def outcomeCount (outcome : KeyOutcome) (keys : List KeyOutcome) : Nat :=
  keys.countP (· == outcome)

def skippedCount (keys : List KeyOutcome) : Nat := keys.countP KeyOutcome.isSkipped

/-- Mirrors `ImportReport::value_blocker` over the per-key outcomes that produce its
`filtered_out`, `env_names`, `skipped`, `mismatched_names`, and `verified_matching` fields. -/
def archiveBlocker (policy : ImportArchivePolicy) (keys : List KeyOutcome) :
    Option ArchiveBlock :=
  if outcomeCount .filtered keys > 0 then some .filteredKeys
  else if keys.isEmpty then some .noKeys
  else if outcomeCount .writtenMismatched keys > 0 then some .valuesDiffer
  else if skippedCount keys == 0 then none
  else
    match policy with
    | .completeImport => some .skippedKeys
    | .verifySkipped =>
      if outcomeCount .skippedMismatched keys > 0 then some .valuesDiffer
      else if outcomeCount .skippedMatching keys != skippedCount keys then some .valuesUnverified
      else none

/-- Every value in the file is the value the vault holds. -/
def AllValuesMatch (keys : List KeyOutcome) : Prop :=
  ∀ key ∈ keys, key = .written ∨ key = .skippedMatching

private theorem skipped_split (keys : List KeyOutcome) :
    skippedCount keys = outcomeCount .skippedMatching keys +
      outcomeCount .skippedMismatched keys + outcomeCount .skippedUnverified keys := by
  induction keys with
  | nil => rfl
  | cons key rest ih =>
    simp only [skippedCount, outcomeCount] at ih ⊢
    cases key <;> simp [List.countP_cons, KeyOutcome.isSkipped, ih] <;> omega

private theorem count_pos {outcome : KeyOutcome} {keys : List KeyOutcome}
    (mem : outcome ∈ keys) : 0 < outcomeCount outcome keys :=
  List.countP_pos_iff.mpr ⟨outcome, mem, beq_self_eq_true outcome⟩

private theorem count_zero {outcome : KeyOutcome} {keys : List KeyOutcome}
    (zero : outcomeCount outcome keys = 0) : outcome ∉ keys := fun mem => by
  have := count_pos mem
  omega

/-- A clear value check means the file has keys and every value matches the vault. Under
`--archive` alone no key was skipped. -/
theorem archiveBlocker_none_sound (policy : ImportArchivePolicy) (keys : List KeyOutcome)
    (clear : archiveBlocker policy keys = none) :
    keys ≠ [] ∧ AllValuesMatch keys ∧
      (policy = .completeImport → ∀ key ∈ keys, key = .written) := by
  have split := skipped_split keys
  unfold archiveBlocker at clear
  by_cases filtered : outcomeCount .filtered keys > 0
  · simp [filtered] at clear
  have noFiltered := count_zero (Nat.eq_zero_of_not_pos filtered)
  by_cases empty : keys.isEmpty = true
  · simp [filtered, empty] at clear
  have nonempty : keys ≠ [] := by simpa using empty
  by_cases unserved : outcomeCount .writtenMismatched keys > 0
  · simp [filtered, empty, unserved] at clear
  have noUnserved := count_zero (Nat.eq_zero_of_not_pos unserved)
  have notSkippedWritten : ∀ key ∈ keys, key.isSkipped = false → key = .written := by
    intro key mem notSkipped
    cases key with
    | writtenMismatched => exact absurd mem noUnserved
    | filtered => exact absurd mem noFiltered
    | _ => simp_all [KeyOutcome.isSkipped]
  by_cases noSkipped : skippedCount keys = 0
  · have allWritten : ∀ key ∈ keys, key = .written := by
      intro key mem
      apply notSkippedWritten key mem
      have := (List.countP_eq_zero.mp noSkipped) key mem
      simpa using this
    exact ⟨nonempty, fun key mem => Or.inl (allWritten key mem), fun _ => allWritten⟩
  · cases policy with
    | completeImport => simp [filtered, empty, unserved, noSkipped] at clear
    | verifySkipped =>
      by_cases differ : outcomeCount .skippedMismatched keys > 0
      · simp [filtered, empty, unserved, noSkipped, differ] at clear
      by_cases unverified : outcomeCount .skippedMatching keys = skippedCount keys
      · have noMismatch := count_zero (Nat.eq_zero_of_not_pos differ)
        have noUnverified : KeyOutcome.skippedUnverified ∉ keys :=
          count_zero (by omega)
        refine ⟨nonempty, ?_, fun h => nomatch h⟩
        intro key mem
        cases key with
        | written => exact Or.inl rfl
        | writtenMismatched => exact absurd mem noUnserved
        | skippedMatching => exact Or.inr rfl
        | skippedMismatched => exact absurd mem noMismatch
        | skippedUnverified => exact absurd mem noUnverified
        | filtered => exact absurd mem noFiltered
      · simp [filtered, empty, unserved, noSkipped, differ, unverified] at clear

theorem value_mismatch_blocks (policy : ImportArchivePolicy) (keys : List KeyOutcome)
    (mismatch : KeyOutcome.skippedMismatched ∈ keys) : archiveBlocker policy keys ≠ none := by
  intro clear
  have ⟨_, allMatch, _⟩ := archiveBlocker_none_sound policy keys clear
  rcases allMatch _ mismatch with h | h <;> cases h

/-- A written value runtime would not serve blocks the archive under either policy, so
`--overwrite --archive` never drops a file whose value a higher source shadows. -/
theorem unserved_write_blocks (policy : ImportArchivePolicy) (keys : List KeyOutcome)
    (unserved : KeyOutcome.writtenMismatched ∈ keys) : archiveBlocker policy keys ≠ none := by
  intro clear
  have ⟨_, allMatch, _⟩ := archiveBlocker_none_sound policy keys clear
  rcases allMatch _ unserved with h | h <;> cases h

/-- One archive request: the observations the gate reads plus the recorded flag. -/
structure ArchiveRequest where
  destination : ArchiveDestInput
  policy : ImportArchivePolicy
  keys : List KeyOutcome
  /-- `--verify-policy`; `none` when absent. -/
  verifyPolicy : Option VerifyPolicyInput
  /-- `--archive-without-verify`. -/
  archiveWithoutVerify : Bool
  /-- A blocking consumer warning remains after `[import] ignore_warnings`. -/
  blockingConsumerWarnings : Bool
  /-- An advisory consumer warning remains (reported, never gating). -/
  advisoryConsumerWarnings : Bool
  /-- `--archive-despite-consumers`. -/
  archiveDespiteConsumers : Bool

/-- Clap rejects `--archive-without-verify` together with `--verify-policy`. -/
def ArchiveRequest.flagsValid (request : ArchiveRequest) : Bool :=
  !(request.archiveWithoutVerify && request.verifyPolicy.isSome)

/-- Mirrors `ImportReport::archive_blocker`: the value check first, then unignored blocking
consumer warnings unless `--archive-despite-consumers`. Advisory warnings are not read. -/
def requestBlocker (request : ArchiveRequest) : Option ArchiveBlock :=
  match archiveBlocker request.policy request.keys with
  | some block => some block
  | none =>
    if request.blockingConsumerWarnings && !request.archiveDespiteConsumers then some .consumers
    else none

/-- A clear request blocker means a clear value check, and no consumer warning or the flag. -/
theorem requestBlocker_none (request : ArchiveRequest) (clear : requestBlocker request = none) :
    archiveBlocker request.policy request.keys = none ∧
      (request.blockingConsumerWarnings = false ∨ request.archiveDespiteConsumers = true) := by
  unfold requestBlocker at clear
  cases values : archiveBlocker request.policy request.keys with
  | some block => simp [values] at clear
  | none =>
    refine ⟨rfl, ?_⟩
    cases warned : request.blockingConsumerWarnings <;>
      cases flag : request.archiveDespiteConsumers <;> simp_all

/-- A value blocker is the request's blocker: the flag never waives a value check. -/
theorem requestBlocker_of_value_block (request : ArchiveRequest) (block : ArchiveBlock)
    (values : archiveBlocker request.policy request.keys = some block) :
    requestBlocker request = some block := by
  simp [requestBlocker, values]

/-- The checks both paths share. -/
def archiveGate (destination : ArchiveGate) (blocker : Option ArchiveBlock)
    (policyClear : Bool) : Bool :=
  destination == .allow && blocker.isNone && policyClear

/-- Dry run: `ArchiveVerification::preview` checks the policy without running it. -/
def policyPreviewClear : Option VerifyPolicyInput → Bool
  | none => true
  | some input => input.policyExists && input.policyApproved && input.vaultUnlocked

/-- Live run: `ArchiveVerification::run` must pass. -/
def policyRunClear : Option VerifyPolicyInput → Bool
  | none => true
  | some input => verifyPolicyAllowsArchive input

def dryRunWouldArchive (request : ArchiveRequest) : Bool :=
  archiveGate (dryRunArchiveGate request.destination)
    (requestBlocker request) (policyPreviewClear request.verifyPolicy)

def liveArchiveMoves (request : ArchiveRequest) : Bool :=
  archiveGate (liveArchiveGate request.destination)
    (requestBlocker request) (policyRunClear request.verifyPolicy)

/-- The live gate is the dry-run gate plus the policy run's outcome. -/
theorem live_archive_is_dry_run_and_policy_outcome (request : ArchiveRequest) :
    liveArchiveMoves request =
      (dryRunWouldArchive request &&
        match request.verifyPolicy with
        | none => true
        | some input => decide (input.outcome = .passed)) := by
  cases h : request.verifyPolicy with
  | none => simp [liveArchiveMoves, dryRunWouldArchive, h, policyRunClear, policyPreviewClear,
      archive_dryrun_matches_live]
  | some input =>
    simp only [liveArchiveMoves, dryRunWouldArchive, h, policyRunClear, policyPreviewClear,
      verifyPolicyAllowsArchive, archiveGate, archive_dryrun_matches_live]
    cases (liveArchiveGate request.destination == .allow) <;>
      cases (requestBlocker request).isNone <;> simp [Bool.and_assoc]

theorem archive_dryrun_matches_live_without_policy (request : ArchiveRequest)
    (noPolicy : request.verifyPolicy = none) :
    dryRunWouldArchive request = liveArchiveMoves request := by
  simp [live_archive_is_dry_run_and_policy_outcome, noPolicy]

/-- A live archive never moves a file the dry run would keep. -/
theorem live_archive_implies_dry_run (request : ArchiveRequest)
    (moves : liveArchiveMoves request = true) : dryRunWouldArchive request = true := by
  rw [live_archive_is_dry_run_and_policy_outcome] at moves
  simp only [Bool.and_eq_true] at moves
  exact moves.1

/-- A moved file passed the destination check, had keys, and every value matched the vault. -/
theorem archive_moves_only_verified_values (request : ArchiveRequest)
    (moves : liveArchiveMoves request = true) :
    checkArchiveDestination request.destination = .allow ∧ request.keys ≠ [] ∧
      AllValuesMatch request.keys := by
  simp only [liveArchiveMoves, archiveGate, liveArchiveGate, Bool.and_eq_true, beq_iff_eq,
    Option.isNone_iff_eq_none] at moves
  have ⟨nonempty, allMatch, _⟩ :=
    archiveBlocker_none_sound _ _ (requestBlocker_none request moves.1.2).1
  exact ⟨moves.1.1, nonempty, allMatch⟩

/-- A value mismatch keeps the file in place in both modes, whatever
`--archive-without-verify` says. -/
theorem value_mismatch_never_moves (request : ArchiveRequest)
    (mismatch : KeyOutcome.skippedMismatched ∈ request.keys) :
    liveArchiveMoves request = false ∧ dryRunWouldArchive request = false := by
  have blocked := value_mismatch_blocks request.policy request.keys mismatch
  have notNone : (requestBlocker request).isNone = false := by
    cases h : archiveBlocker request.policy request.keys with
    | none => exact absurd h blocked
    | some block => simp [requestBlocker_of_value_block request block h]
  simp [liveArchiveMoves, dryRunWouldArchive, archiveGate, notNone]

/-- The brief form: without the explicit flag, a mismatch never moves the file. -/
theorem value_mismatch_without_flag_never_moves (request : ArchiveRequest)
    (mismatch : KeyOutcome.skippedMismatched ∈ request.keys)
    (_noFlag : request.archiveWithoutVerify = false) : liveArchiveMoves request = false :=
  (value_mismatch_never_moves request mismatch).1

/-- The gate never reads `--archive-without-verify`. -/
theorem archive_gate_ignores_without_verify_flag (request : ArchiveRequest) (flag : Bool) :
    liveArchiveMoves { request with archiveWithoutVerify := flag } = liveArchiveMoves request ∧
      dryRunWouldArchive { request with archiveWithoutVerify := flag } =
        dryRunWouldArchive request := ⟨rfl, rfl⟩

/-- With valid flags, a move under `--archive-without-verify` ran no policy: it rests on the
destination and value checks alone. -/
theorem without_verify_moves_on_destination_and_values (request : ArchiveRequest)
    (valid : request.flagsValid = true) (flag : request.archiveWithoutVerify = true) :
    liveArchiveMoves request =
      (checkArchiveDestination request.destination == .allow &&
        (requestBlocker request).isNone) := by
  have noPolicy : request.verifyPolicy = none := by
    cases h : request.verifyPolicy
    · rfl
    · simp [ArchiveRequest.flagsValid, flag, h] at valid
  simp [liveArchiveMoves, archiveGate, liveArchiveGate, noPolicy, policyRunClear]

/-- Unignored blocking consumer warnings keep the file in both modes unless the user passes
`--archive-despite-consumers`, whatever else clears. -/
theorem consumer_warnings_never_move_without_flag (request : ArchiveRequest)
    (warned : request.blockingConsumerWarnings = true)
    (noFlag : request.archiveDespiteConsumers = false) :
    liveArchiveMoves request = false ∧ dryRunWouldArchive request = false := by
  have notNone : (requestBlocker request).isNone = false := by
    unfold requestBlocker
    cases archiveBlocker request.policy request.keys <;> simp [warned, noFlag]
  simp [liveArchiveMoves, dryRunWouldArchive, archiveGate, notNone]

/-- Advisory consumer warnings never gate the move: the gate is the same with or without them,
in both modes. -/
theorem advisory_warnings_never_block (request : ArchiveRequest) (advisory : Bool) :
    liveArchiveMoves { request with advisoryConsumerWarnings := advisory } =
        liveArchiveMoves request ∧
      dryRunWouldArchive { request with advisoryConsumerWarnings := advisory } =
        dryRunWouldArchive request := ⟨rfl, rfl⟩

/-- `--archive-despite-consumers` waives only the consumer check: with it, the gate is the gate
of the same request without blocking consumer warnings. -/
theorem despite_consumers_waives_only_consumers (request : ArchiveRequest)
    (flag : request.archiveDespiteConsumers = true) :
    liveArchiveMoves request =
        liveArchiveMoves { request with blockingConsumerWarnings := false } ∧
      dryRunWouldArchive request =
        dryRunWouldArchive { request with blockingConsumerWarnings := false } := by
  have same : requestBlocker request =
      requestBlocker { request with blockingConsumerWarnings := false } := by
    unfold requestBlocker
    cases archiveBlocker request.policy request.keys <;> simp [flag]
  exact ⟨by simp only [liveArchiveMoves, same], by simp only [dryRunWouldArchive, same]⟩

/-- The `ENV_ARCHIVE` metadata written after a move. -/
structure EnvArchiveRecord where
  verifiedPolicy : Bool
  archiveWithoutVerify : Bool
  /-- `archive_despite_consumers`, present only when the flag let the archive go ahead. -/
  archiveDespiteConsumers : Bool
  deriving DecidableEq

/-- Mirrors `EnvArchiveRecord` in `finalize_archive_action`. -/
def envArchiveRecord (request : ArchiveRequest) : EnvArchiveRecord :=
  ⟨request.verifyPolicy.isSome, request.archiveWithoutVerify,
    request.blockingConsumerWarnings && request.archiveDespiteConsumers⟩

theorem env_archive_record_carries_flag (request : ArchiveRequest) :
    (envArchiveRecord request).archiveWithoutVerify = request.archiveWithoutVerify := rfl

/-- A moved file with an unignored blocking consumer warning records that the user archived
despite it. -/
theorem moved_past_consumers_is_recorded (request : ArchiveRequest)
    (moves : liveArchiveMoves request = true) (warned : request.blockingConsumerWarnings = true) :
    (envArchiveRecord request).archiveDespiteConsumers = true := by
  cases flag : request.archiveDespiteConsumers
  · have := (consumer_warnings_never_move_without_flag request warned flag).1
    simp [this] at moves
  · simp [envArchiveRecord, warned, flag]


end LocketProofs.MigrationSafety
