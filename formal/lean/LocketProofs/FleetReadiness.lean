import Std

namespace LocketProofs.FleetReadiness

/-!
# Fleet readiness and project state order

Models the archive-readiness rules behind `locket status --fleet`, all in
`crates/locket-cli/src/commands/project/status.rs`:

* `fileReadyBy` mirrors `file_ready_by`.
* `profileRunnableLocally` mirrors `profile_runnable_locally` and
  `NON_RUNNABLE_PROFILE_NAMES`. Names are character lists; `Char.toLower` changes only
  `A`–`Z`, which matches Rust's `eq_ignore_ascii_case`.
* `classifyEnvFile` mirrors how `classify_env_file` fills a `FleetEnvFile` from the file's
  resolved target profile and the per-profile run counts of `count_policy_runs_by_profile`
  (`RUN_POLICY`/`EXEC` rows grouped by `profile_id`; `verified` counts `RUN_POLICY` rows with
  status `SUCCESS` whose `policy_digest` is the digest of the command as the live `locket.toml`
  holds it and as it was approved, so an edit or removal without a refresh stops counting;
  `envProbes` counts passing `fleet verify --env-only` rows for a current digest, which are
  neither attempts nor verified runs).
  Target-profile resolution (`env_file_profile_hint`, custom suffixes) and the key-name count
  (`count_missing_env_keys`) are inputs.
* `projectState` mirrors the state chain in `inspect_fleet_project`, including the
  `missing_root` branch taken when the trusted project root cannot be resolved.

`status_formal_tests.rs` (a test child module of `status.rs`) recomputes the packed vectors
below from the Rust functions and asserts the same literals. The state chain is inline in
`inspect_fleet_project`, so no Rust vector pins `projectState` yet.
-/

/-- Mirrors `ReadyBy`. -/
inductive ReadyBy where
  | verifiedRun
  | envProbe
  | namesMatch
  deriving DecidableEq, Repr

/-- The readiness inputs of `FleetEnvFile`. -/
structure FleetEnvFile where
  isNonDotenv : Bool
  targetProfileMissing : Bool
  /-- `none` when the file could not be read. -/
  missingKeysInProfile : Option Nat
  targetProfileVerifiedRuns : Nat
  targetProfileEnvProbes : Nat
  runnableLocally : Bool

/-- Mirrors `file_ready_by`. -/
def fileReadyBy (file : FleetEnvFile) : Option ReadyBy :=
  if file.isNonDotenv || file.targetProfileMissing || file.missingKeysInProfile != some 0 then
    none
  else if file.targetProfileVerifiedRuns > 0 then some .verifiedRun
  else if file.targetProfileEnvProbes > 0 then some .envProbe
  else if file.runnableLocally then none
  else some .namesMatch

/-- The file is a dotenv file whose target profile exists and holds every key name. -/
def FleetEnvFile.complete (file : FleetEnvFile) : Prop :=
  file.isNonDotenv = false ∧ file.targetProfileMissing = false ∧
    file.missingKeysInProfile = some 0

/-! ## File readiness -/

theorem ready_implies_complete (file : FleetEnvFile) (ready : ReadyBy)
    (isReady : fileReadyBy file = some ready) : file.complete := by
  unfold fileReadyBy at isReady
  unfold FleetEnvFile.complete
  cases h1 : file.isNonDotenv <;> cases h2 : file.targetProfileMissing <;>
    cases h3 : file.missingKeysInProfile with
    | none => simp_all
    | some n => cases n <;> simp_all

theorem readyBy_verifiedRun_iff (file : FleetEnvFile) :
    fileReadyBy file = some .verifiedRun ↔
      file.complete ∧ 0 < file.targetProfileVerifiedRuns := by
  unfold fileReadyBy FleetEnvFile.complete
  cases file.isNonDotenv <;> cases file.targetProfileMissing <;>
    cases h : file.missingKeysInProfile with
    | none => simp
    | some n =>
      cases n <;> by_cases runs : 0 < file.targetProfileVerifiedRuns <;>
        by_cases probes : 0 < file.targetProfileEnvProbes <;>
        cases file.runnableLocally <;> simp [runs, probes]

/-- An env probe makes a complete file ready only when no verified run does. -/
theorem readyBy_envProbe_iff (file : FleetEnvFile) :
    fileReadyBy file = some .envProbe ↔
      file.complete ∧ file.targetProfileVerifiedRuns = 0 ∧ 0 < file.targetProfileEnvProbes := by
  unfold fileReadyBy FleetEnvFile.complete
  cases file.isNonDotenv <;> cases file.targetProfileMissing <;>
    cases h : file.missingKeysInProfile with
    | none => simp
    | some n =>
      cases n <;> by_cases runs : 0 < file.targetProfileVerifiedRuns <;>
        by_cases probes : 0 < file.targetProfileEnvProbes <;>
        cases file.runnableLocally <;> simp [runs, probes] <;> omega

theorem readyBy_namesMatch_iff (file : FleetEnvFile) :
    fileReadyBy file = some .namesMatch ↔
      file.complete ∧ file.targetProfileVerifiedRuns = 0 ∧ file.targetProfileEnvProbes = 0 ∧
        file.runnableLocally = false := by
  unfold fileReadyBy FleetEnvFile.complete
  cases file.isNonDotenv <;> cases file.targetProfileMissing <;>
    cases h : file.missingKeysInProfile with
    | none => simp
    | some n =>
      cases n <;> by_cases runs : 0 < file.targetProfileVerifiedRuns <;>
        by_cases probes : 0 < file.targetProfileEnvProbes <;>
        cases file.runnableLocally <;> simp [runs, probes] <;> omega

/-- A file whose target profile runs locally becomes ready only through run evidence: a
verified run or a passing env probe, never a key-name match. -/
theorem runnable_file_ready_only_by_run_evidence (file : FleetEnvFile)
    (runnable : file.runnableLocally = true) (ready : ReadyBy)
    (isReady : fileReadyBy file = some ready) : ready = .verifiedRun ∨ ready = .envProbe := by
  cases ready with
  | verifiedRun => exact Or.inl rfl
  | envProbe => exact Or.inr rfl
  | namesMatch =>
    have := (readyBy_namesMatch_iff file).mp isReady
    simp [runnable] at this

/-- Without a passing env probe, a runnable file becomes ready only through a verified run. -/
theorem runnable_file_without_probe_ready_only_by_verified_run (file : FleetEnvFile)
    (runnable : file.runnableLocally = true) (noProbe : file.targetProfileEnvProbes = 0)
    (ready : ReadyBy) (isReady : fileReadyBy file = some ready) : ready = .verifiedRun := by
  cases runnable_file_ready_only_by_run_evidence file runnable ready isReady with
  | inl h => exact h
  | inr h =>
    subst h
    have := (readyBy_envProbe_iff file).mp isReady
    omega

/-! ## Local runnability -/

abbrev ProfileName := List Char

def asciiLower (name : ProfileName) : ProfileName := name.map Char.toLower

/-- Mirrors `str::eq_ignore_ascii_case`. -/
def eqIgnoreAsciiCase (a b : ProfileName) : Bool := asciiLower a == asciiLower b

/-- Mirrors `NON_RUNNABLE_PROFILE_NAMES`. -/
def nonRunnableProfileNames : List ProfileName :=
  ["prod", "production", "staging", "stage"].map String.toList

def isDeployedName (name : ProfileName) : Bool :=
  nonRunnableProfileNames.any (eqIgnoreAsciiCase name)

/-- Mirrors `profile_runnable_locally`. -/
def profileRunnableLocally (profile defaultProfile : ProfileName) (runAttempts : Nat) : Bool :=
  if eqIgnoreAsciiCase profile defaultProfile then true
  else if isDeployedName profile then false
  else decide (0 < runAttempts)

theorem isDeployedName_congr (a b : ProfileName) (same : eqIgnoreAsciiCase a b = true) :
    isDeployedName a = isDeployedName b := by
  have lower : asciiLower a = asciiLower b := by simpa [eqIgnoreAsciiCase] using same
  have sameMatcher : eqIgnoreAsciiCase a = eqIgnoreAsciiCase b := by
    funext c
    simp only [eqIgnoreAsciiCase, lower]
  simp only [isDeployedName, sameMatcher]

/-! ## Per-profile runs -/

structure RunCounts where
  attempts : Nat
  verified : Nat
  envProbes : Nat

/-- Observations of one live env file. -/
structure EnvFileObs where
  isNonDotenv : Bool
  /-- The resolved target profile name. -/
  targetProfile : ProfileName
  /-- The target profile exists in the vault. -/
  targetExists : Bool
  /-- Key names missing from the target profile; `none` when the file is unreadable. -/
  missingKeys : Option Nat

/-- Mirrors `classify_env_file` once the target profile is resolved. A missing profile has no
runs. Non-dotenv files skip the key count. -/
def classifyEnvFile (defaultProfile : ProfileName) (runs : ProfileName → RunCounts)
    (obs : EnvFileObs) : FleetEnvFile :=
  let counts : RunCounts := if obs.targetExists then runs obs.targetProfile else ⟨0, 0, 0⟩
  { isNonDotenv := obs.isNonDotenv
    targetProfileMissing := !obs.targetExists
    missingKeysInProfile := if obs.isNonDotenv then some 0 else obs.missingKeys
    targetProfileVerifiedRuns := counts.verified
    targetProfileEnvProbes := counts.envProbes
    runnableLocally := profileRunnableLocally obs.targetProfile defaultProfile counts.attempts }

def fileReady (defaultProfile : ProfileName) (runs : ProfileName → RunCounts)
    (obs : EnvFileObs) : Option ReadyBy :=
  fileReadyBy (classifyEnvFile defaultProfile runs obs)

/-- Ready means the target profile exists, holds every key name, and the file is dotenv. -/
theorem ready_file_complete (defaultProfile : ProfileName) (runs : ProfileName → RunCounts)
    (obs : EnvFileObs) (ready : ReadyBy) (isReady : fileReady defaultProfile runs obs = some ready) :
    obs.targetExists = true ∧ obs.missingKeys = some 0 ∧ obs.isNonDotenv = false := by
  have h := ready_implies_complete _ ready isReady
  unfold FleetEnvFile.complete classifyEnvFile at h
  cases nd : obs.isNonDotenv <;> cases ex : obs.targetExists <;> simp_all

/-- A file targeting the default profile becomes ready only through run evidence (a verified
run or a passing env probe), whatever the default profile is named: the default profile is what
`locket run` uses, so it is always runnable locally, even when it is named `prod`,
`production`, `staging`, or `stage`. -/
theorem default_profile_ready_only_by_run_evidence (defaultProfile : ProfileName)
    (runs : ProfileName → RunCounts) (obs : EnvFileObs)
    (targetsDefault : eqIgnoreAsciiCase obs.targetProfile defaultProfile = true)
    (ready : ReadyBy) (isReady : fileReady defaultProfile runs obs = some ready) :
    ready = .verifiedRun ∨ ready = .envProbe := by
  apply runnable_file_ready_only_by_run_evidence _ _ ready isReady
  simp [classifyEnvFile, profileRunnableLocally, targetsDefault]

/-- With default profile `prod`, a complete `.env` is not ready with no runs, is ready by an
env probe once one passes, and by a verified run once one passes, which outranks the probe.
The same file is ready by key names when `prod` is not the default profile. -/
theorem deployed_named_default_profile_ready_only_by_run_evidence :
    fileReady "prod".toList (fun _ => ⟨0, 0, 0⟩) ⟨false, "prod".toList, true, some 0⟩ = none ∧
      fileReady "prod".toList (fun _ => ⟨0, 0, 1⟩) ⟨false, "prod".toList, true, some 0⟩ =
        some .envProbe ∧
      fileReady "prod".toList (fun _ => ⟨1, 1, 1⟩) ⟨false, "prod".toList, true, some 0⟩ =
        some .verifiedRun ∧
      fileReady "dev".toList (fun _ => ⟨0, 0, 0⟩) ⟨false, "prod".toList, true, some 0⟩ =
        some .namesMatch := by
  decide +kernel

/-- Readiness of a file depends only on its own target profile's run counts. -/
theorem runs_are_per_profile (defaultProfile : ProfileName) (runs runs' : ProfileName → RunCounts)
    (obs : EnvFileObs) (sameTarget : runs' obs.targetProfile = runs obs.targetProfile) :
    fileReady defaultProfile runs' obs = fileReady defaultProfile runs obs := by
  simp [fileReady, classifyEnvFile, sameTarget]

def recordRun (runs : ProfileName → RunCounts) (profile : ProfileName) (verified : Bool) :
    ProfileName → RunCounts :=
  fun p => if p = profile then
    ⟨(runs p).attempts + 1, (runs p).verified + if verified then 1 else 0, (runs p).envProbes⟩
  else runs p

/-- A run under profile `A`, verified or not, never changes the readiness of a file that
targets a different profile. In particular it never makes that file ready. -/
theorem run_under_other_profile_preserves_readiness (defaultProfile : ProfileName)
    (runs : ProfileName → RunCounts) (obs : EnvFileObs) (profileA : ProfileName)
    (other : profileA ≠ obs.targetProfile) (verified : Bool) :
    fileReady defaultProfile (recordRun runs profileA verified) obs =
      fileReady defaultProfile runs obs := by
  apply runs_are_per_profile
  simp [recordRun, Ne.symm other]

/-! ## Project state order -/

/-- Mirrors the `state` strings of `inspect_fleet_project`. -/
inductive ProjectState where
  | brokenProfiles
  | missingRoot
  | pendingApproval
  | archived
  | needsPolicy
  | staged
  | readyToArchive
  deriving DecidableEq, Repr

structure ProjectObs where
  /-- Some profile lacks its secret or fingerprint key. -/
  brokenProfiles : Bool
  /-- `trusted_project_config` resolved the project root. -/
  rootResolved : Bool
  /-- Some policy in `locket.toml` is not approved. -/
  pendingApproval : Bool
  policiesTotal : Nat
  /-- `ready_by` of each live env file on disk. -/
  files : List (Option ReadyBy)

/-- Mirrors the state chain of `inspect_fleet_project`. -/
def projectState (obs : ProjectObs) : ProjectState :=
  if !obs.rootResolved then
    if obs.brokenProfiles then .brokenProfiles else .missingRoot
  else if obs.brokenProfiles then .brokenProfiles
  else if obs.pendingApproval then .pendingApproval
  else if obs.files.isEmpty then .archived
  else if obs.policiesTotal == 0 then .needsPolicy
  else if obs.files.any Option.isNone then .staged
  else .readyToArchive

/-- Declarative specification of each state. -/
def StateSpec : ProjectState → ProjectObs → Prop
  | .brokenProfiles, o => o.brokenProfiles = true
  | .missingRoot, o => o.brokenProfiles = false ∧ o.rootResolved = false
  | .pendingApproval, o =>
    o.brokenProfiles = false ∧ o.rootResolved = true ∧ o.pendingApproval = true
  | .archived, o =>
    o.brokenProfiles = false ∧ o.rootResolved = true ∧ o.pendingApproval = false ∧ o.files = []
  | .needsPolicy, o =>
    o.brokenProfiles = false ∧ o.rootResolved = true ∧ o.pendingApproval = false ∧
      o.files ≠ [] ∧ o.policiesTotal = 0
  | .staged, o =>
    o.brokenProfiles = false ∧ o.rootResolved = true ∧ o.pendingApproval = false ∧
      o.files ≠ [] ∧ o.policiesTotal ≠ 0 ∧ none ∈ o.files
  | .readyToArchive, o =>
    o.brokenProfiles = false ∧ o.rootResolved = true ∧ o.pendingApproval = false ∧
      o.files ≠ [] ∧ o.policiesTotal ≠ 0 ∧ none ∉ o.files

private theorem any_isNone_iff (files : List (Option ReadyBy)) :
    files.any Option.isNone = true ↔ none ∈ files := by
  induction files with
  | nil => simp
  | cons f fs ih => cases f <;> simp_all

/-- `projectState` returns exactly the state whose specification holds. -/
theorem projectState_iff (obs : ProjectObs) (state : ProjectState) :
    projectState obs = state ↔ StateSpec state obs := by
  have anyNone := any_isNone_iff obs.files
  cases broken : obs.brokenProfiles <;> cases root : obs.rootResolved <;>
    cases pending : obs.pendingApproval <;> cases files : obs.files <;>
    by_cases zero : obs.policiesTotal = 0 <;>
    by_cases none? : (obs.files.any Option.isNone = true) <;>
    cases state <;> simp_all [projectState, StateSpec]

/-- The specifications partition all observations: every project has exactly one state. -/
theorem state_classification_total_and_unique (obs : ProjectObs) :
    ∃ state, StateSpec state obs ∧ ∀ other, StateSpec other obs → other = state := by
  refine ⟨projectState obs, (projectState_iff obs _).mp rfl, ?_⟩
  intro other spec
  exact ((projectState_iff obs other).mpr spec).symm

theorem broken_profiles_win (obs : ProjectObs) (broken : obs.brokenProfiles = true) :
    projectState obs = .brokenProfiles :=
  (projectState_iff obs _).mpr broken

/-- With no broken profiles and no pending approval, a resolved project is archived exactly
when it has no live env files, whether or not it has policies. -/
theorem archived_iff_no_live_env_files (obs : ProjectObs) (root : obs.rootResolved = true)
    (notBroken : obs.brokenProfiles = false) (notPending : obs.pendingApproval = false) :
    projectState obs = .archived ↔ obs.files = [] := by
  rw [projectState_iff]
  simp [StateSpec, root, notBroken, notPending]

/-- A project with no live env files never needs a policy. -/
theorem needs_policy_has_files (obs : ProjectObs) (needs : projectState obs = .needsPolicy) :
    obs.files ≠ [] :=
  ((projectState_iff obs _).mp needs).2.2.2.1

/-- A project ready to archive has policies and every live env file is ready. -/
theorem ready_to_archive_all_files_ready (obs : ProjectObs)
    (ready : projectState obs = .readyToArchive) :
    obs.policiesTotal ≠ 0 ∧ obs.files ≠ [] ∧ ∀ file ∈ obs.files, file ≠ none := by
  obtain ⟨_, _, _, nonempty, policies, noneMissing⟩ := (projectState_iff obs _).mp ready
  exact ⟨policies, nonempty, fun file mem same => noneMissing (same ▸ mem)⟩

/-- Lifted to observations: in a project ready to archive, every live env file targets an
existing profile, holds every key name, and is dotenv. -/
theorem ready_to_archive_files_complete (defaultProfile : ProfileName)
    (runs : ProfileName → RunCounts) (envFiles : List EnvFileObs)
    (broken root pending : Bool) (policies : Nat)
    (ready : projectState ⟨broken, root, pending, policies,
      envFiles.map (fileReady defaultProfile runs)⟩ = .readyToArchive) :
    ∀ obs ∈ envFiles,
      obs.targetExists = true ∧ obs.missingKeys = some 0 ∧ obs.isNonDotenv = false := by
  intro obs mem
  have allReady := (ready_to_archive_all_files_ready _ ready).2.2
  have isReady := allReady _ (List.mem_map_of_mem mem)
  cases h : fileReady defaultProfile runs obs with
  | none => exact absurd h isReady
  | some r => exact ready_file_complete defaultProfile runs obs r h

/-! ## Executable vectors pinned by `status_formal_tests.rs`

Each vector packs the model's outputs over a finite input grid, first input outermost,
most significant digit first. -/

def packDigits (base : Nat) (digits : List Nat) : Nat :=
  digits.foldl (fun acc d => base * acc + d) 0

def readyCode : Option ReadyBy → Nat
  | none => 0
  | some .verifiedRun => 1
  | some .namesMatch => 2
  | some .envProbe => 3

def boolGrid : List Bool := [false, true]
def missingKeysGrid : List (Option Nat) := [none, some 0, some 1]
def verifiedRunsGrid : List Nat := [0, 1]
def envProbesGrid : List Nat := [0, 1]

/-- `file_ready_by` over 2 × 2 × 3 × 2 × 2 × 2 = 96 inputs, one base-4 digit each, in the order
`is_non_dotenv`, `target_profile_missing`, `missing_keys_in_profile`,
`target_profile_verified_runs`, `target_profile_env_probes`, `runnable_locally`. -/
def fileReadyByVector : Nat :=
  packDigits 4 <| boolGrid.flatMap fun nd => boolGrid.flatMap fun missing =>
    missingKeysGrid.flatMap fun keys => verifiedRunsGrid.flatMap fun runs =>
      envProbesGrid.flatMap fun probes => boolGrid.map fun runnable =>
        readyCode (fileReadyBy ⟨nd, missing, keys, runs, probes, runnable⟩)

def profileGrid : List ProfileName :=
  ["dev", "DEV", "Prod", "production", "STAGING", "stage", "admin", "preview"].map String.toList
def defaultProfileGrid : List ProfileName := ["dev", "prod"].map String.toList
def attemptsGrid : List Nat := [0, 1]

/-- `profile_runnable_locally` over 8 × 2 × 2 = 32 inputs, one bit each. -/
def profileRunnableVector : Nat :=
  packDigits 2 <| profileGrid.flatMap fun p => defaultProfileGrid.flatMap fun d =>
    attemptsGrid.map fun a => if profileRunnableLocally p d a then 1 else 0

theorem fileReadyByVector_value :
    fileReadyByVector = 0x8f550000000000000000000000000000000000000000 := by
  decide +kernel

theorem profileRunnableVector_value : profileRunnableVector = 0xdd300055 := by
  decide +kernel

end LocketProofs.FleetReadiness
