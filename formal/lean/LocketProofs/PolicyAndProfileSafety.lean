import Std
import LocketProofs.AclMatching

namespace LocketProofs.PolicyAndProfileSafety

open Locket.Acl

/-!
## 1. Command Policies with `allow_extra_args`

Models `CommandSpec`, `CommandPolicy::matches_argv`, longest-prefix policy selection,
and full-argv ACL enforcement for `locket run <policy> -- <extra>` and `locket run -- <argv>`.
-/

inductive CommandSpec where
  | argv (args : List String)
  | shell (script : String)
  deriving DecidableEq

structure PolicySpec where
  name : String
  command : CommandSpec
  allowExtraArgs : Bool
  deriving DecidableEq

/-- Mirrors `CommandPolicy::from_raw`: rejects empty argv, blank shell, and
    `allow_extra_args = true` on shell policies. -/
def parseCommandSpec (spec : CommandSpec) (allowExtraArgs : Bool) : Option PolicySpec :=
  match spec with
  | .argv args =>
    if args.isEmpty then none
    else some ⟨"cmd", .argv args, allowExtraArgs⟩
  | .shell script =>
    if allowExtraArgs || script.trimAscii.isEmpty then none
    else some ⟨"cmd", .shell script, false⟩

theorem shell_rejects_allow_extra_args (script : String) :
    parseCommandSpec (.shell script) true = none := by
  simp [parseCommandSpec]

theorem parsed_policy_shell_never_allows_extra_args (spec : CommandSpec) (allowExtra : Bool)
    (policy : PolicySpec) (parsed : parseCommandSpec spec allowExtra = some policy) :
    (∃ s, policy.command = .shell s) → policy.allowExtraArgs = false := by
  cases spec with
  | argv args =>
    by_cases hEmpty : args.isEmpty = true <;> simp [parseCommandSpec, hEmpty] at parsed
    subst parsed
    intro ⟨_, h⟩
    cases h
  | shell script =>
    by_cases hBad : (allowExtra || script.trimAscii.isEmpty) = true <;>
      simp [parseCommandSpec, hBad] at parsed
    subst parsed
    intro _
    rfl

/-- Mirrors `CommandPolicy::matches_argv`. -/
def matchesArgv (policy : PolicySpec) (argv : List String) : Bool :=
  match policy.command with
  | .shell _ => false
  | .argv prefixArgs =>
    if policy.allowExtraArgs then
      decide (prefixArgs.length ≤ argv.length) && (argv.take prefixArgs.length == prefixArgs)
    else
      argv == prefixArgs

theorem exact_policy_matches_iff_equal (name : String) (prefixArgs argv : List String) :
    matchesArgv ⟨name, .argv prefixArgs, false⟩ argv = true ↔ argv = prefixArgs := by
  simp [matchesArgv]

private theorem prefix_iff_len_and_take (xs ys : List String) :
    (xs.length ≤ ys.length ∧ ys.take xs.length = xs) ↔ xs <+: ys := by
  constructor
  · rintro ⟨_, hTake⟩
    refine ⟨ys.drop xs.length, ?_⟩
    calc
      xs ++ ys.drop xs.length = ys.take xs.length ++ ys.drop xs.length := by rw [hTake]
      _ = ys := List.take_append_drop _ _
  · rintro ⟨rest, rfl⟩
    exact ⟨by simp, by simp⟩

theorem prefix_policy_matches_iff_prefix (name : String) (prefixArgs argv : List String) :
    matchesArgv ⟨name, .argv prefixArgs, true⟩ argv = true ↔ prefixArgs <+: argv := by
  simp only [matchesArgv, ↓reduceIte, Bool.and_eq_true, decide_eq_true_eq, beq_iff_eq]
  exact prefix_iff_len_and_take prefixArgs argv

theorem shell_policy_never_matches_argv (name script : String) (allowExtra : Bool)
    (argv : List String) :
    matchesArgv ⟨name, .shell script, allowExtra⟩ argv = false := rfl

def prefixLen (policy : PolicySpec) : Nat :=
  match policy.command with
  | .argv args => args.length
  | .shell _ => 0

/-- Mirrors longest-prefix selection among `allow_extra_args` policies in `find_matching_argv_policy`. -/
def selectLongestPrefix (policies : List PolicySpec) (argv : List String) : Option PolicySpec :=
  policies.foldl (fun best policy =>
    if policy.allowExtraArgs && matchesArgv policy argv then
      match best with
      | none => some policy
      | some current => if prefixLen policy > prefixLen current then some policy else some current
    else
      best) none

private theorem foldl_selectLongestPrefix_spec (policies : List PolicySpec) (argv : List String)
    (acc : Option PolicySpec)
    (hAcc : ∀ p, acc = some p → p.allowExtraArgs = true ∧ matchesArgv p argv = true) :
    let res := policies.foldl (fun best policy =>
      if policy.allowExtraArgs && matchesArgv policy argv then
        match best with
        | none => some policy
        | some current => if prefixLen policy > prefixLen current then some policy else some current
      else best) acc
    (∀ p, res = some p → p.allowExtraArgs = true ∧ matchesArgv p argv = true) ∧
    (∀ q ∈ policies, q.allowExtraArgs = true → matchesArgv q argv = true →
      ∃ best, res = some best ∧ prefixLen q ≤ prefixLen best) ∧
    (∀ a, acc = some a → ∃ best, res = some best ∧ prefixLen a ≤ prefixLen best) := by
  induction policies generalizing acc with
  | nil =>
    refine ⟨hAcc, ?_, ?_⟩
    · intro _ hMem; simp at hMem
    · intro a hEq; exact ⟨a, hEq, Nat.le_refl _⟩
  | cons head tail ih =>
    simp only [List.foldl_cons]
    by_cases hMatch : (head.allowExtraArgs && matchesArgv head argv) = true
    · have hHeadParts : head.allowExtraArgs = true ∧ matchesArgv head argv = true := by
        simpa [Bool.and_eq_true] using hMatch
      cases acc with
      | none =>
        simp only [hMatch, ↓reduceIte]
        have ihRes := ih (some head) (by intro p h; cases h; exact hHeadParts)
        refine ⟨ihRes.1, ?_, ?_⟩
        · intro q hMem hExtra hMat
          rcases List.mem_cons.mp hMem with rfl | hTail
          · exact ihRes.2.2 q rfl
          · exact ihRes.2.1 q hTail hExtra hMat
        · intro _ h; cases h
      | some cur =>
        by_cases hGt : prefixLen head > prefixLen cur
        · simp only [hMatch, ↓reduceIte, hGt]
          have ihRes := ih (some head) (by intro p h; cases h; exact hHeadParts)
          refine ⟨ihRes.1, ?_, ?_⟩
          · intro q hMem hExtra hMat
            rcases List.mem_cons.mp hMem with rfl | hTail
            · exact ihRes.2.2 q rfl
            · exact ihRes.2.1 q hTail hExtra hMat
          · intro a hEq
            cases hEq
            obtain ⟨best, hBest, hLe⟩ := ihRes.2.2 head rfl
            exact ⟨best, hBest, Nat.le_trans (Nat.le_of_lt hGt) hLe⟩
        · simp only [hMatch, ↓reduceIte, hGt]
          have ihRes := ih (some cur) hAcc
          refine ⟨ihRes.1, ?_, ?_⟩
          · intro q hMem hExtra hMat
            rcases List.mem_cons.mp hMem with rfl | hTail
            · obtain ⟨best, hBest, hLe⟩ := ihRes.2.2 cur rfl
              exact ⟨best, hBest, Nat.le_trans (Nat.not_lt.mp hGt) hLe⟩
            · exact ihRes.2.1 q hTail hExtra hMat
          · intro a hEq
            cases hEq
            exact ihRes.2.2 cur rfl
    · simp only [hMatch, Bool.false_eq_true, ↓reduceIte]
      have ihRes := ih acc hAcc
      refine ⟨ihRes.1, ?_, ihRes.2.2⟩
      intro q hMem hExtra hMat
      rcases List.mem_cons.mp hMem with rfl | hTail
      · simp [hExtra, hMat] at hMatch
      · exact ihRes.2.1 q hTail hExtra hMat

/-- Longest-prefix matching returns a valid matching `allow_extra_args` policy whose
    prefix is at least as specific as every other matching `allow_extra_args` policy. -/
theorem selectLongestPrefix_maximal (policies : List PolicySpec) (argv : List String) :
    (∀ p, selectLongestPrefix policies argv = some p →
      p.allowExtraArgs = true ∧ matchesArgv p argv = true) ∧
    (∀ q ∈ policies, q.allowExtraArgs = true → matchesArgv q argv = true →
      ∃ best, selectLongestPrefix policies argv = some best ∧ prefixLen q ≤ prefixLen best) := by
  have h := foldl_selectLongestPrefix_spec policies argv none (by intro _ h; cases h)
  exact ⟨h.1, h.2.1⟩

/-- Evaluating the secret ACL against the full executed argv (`prefixArgs ++ extraArgs`)
    means extra arguments can never bypass an `allow_argv` rule. -/
theorem full_argv_acl_blocks_disallowed_extra_args
    (glob : String → String → Bool) (selected : List String) (secret command : String)
    (acl : Restrictions) (prefixArgs extraArgs : List String) (cwd : List PathComponent)
    (hasArgvGate : acl.argv ≠ [])
    (noPatternMatches : ∀ pattern ∈ acl.argv, argvMatchDP glob pattern (prefixArgs ++ extraArgs) = false) :
    allows glob selected secret command acl (some (prefixArgs ++ extraArgs)) cwd = false := by
  have hAnyFalse : acl.argv.any (fun pattern => argvMatchDP glob pattern (prefixArgs ++ extraArgs)) = false := by
    rw [List.any_eq_false]
    intro p hp
    simp [noPatternMatches p hp]
  have hIsEmptyFalse : acl.argv.isEmpty = false := by
    cases h : acl.argv with
    | nil => exact absurd h hasArgvGate
    | cons _ _ => rfl
  simp [allows, allowGate, hIsEmptyFalse, hAnyFalse]

/-!
## 2. Policy Secret Removal (`locket policy remove` / `revoke`)
-/

structure PolicySecretSets where
  required : List String
  optional : List String
  shared : List String
  deriving DecidableEq

def PolicySecretSets.allowed (s : PolicySecretSets) : List String :=
  s.required ++ s.optional ++ s.shared

def removePolicySecrets (sets : PolicySecretSets) (toRemove : List String) : PolicySecretSets :=
  { required := sets.required.filter (fun k => !toRemove.contains k)
    optional := sets.optional.filter (fun k => !toRemove.contains k)
    shared := sets.shared.filter (fun k => !toRemove.contains k) }

theorem policy_remove_eliminates_all_specified_keys (sets : PolicySecretSets)
    (toRemove : List String) (key : String) (hRem : key ∈ toRemove) :
    key ∉ (removePolicySecrets sets toRemove).allowed := by
  simp [PolicySecretSets.allowed, removePolicySecrets, hRem]

theorem policy_remove_preserves_other_keys (sets : PolicySecretSets)
    (toRemove : List String) (key : String) (hKeep : key ∉ toRemove) :
    (key ∈ (removePolicySecrets sets toRemove).required ↔ key ∈ sets.required) ∧
    (key ∈ (removePolicySecrets sets toRemove).optional ↔ key ∈ sets.optional) ∧
    (key ∈ (removePolicySecrets sets toRemove).shared ↔ key ∈ sets.shared) := by
  simp [removePolicySecrets, hKeep]

theorem policy_remove_idempotent (sets : PolicySecretSets) (toRemove : List String) :
    removePolicySecrets (removePolicySecrets sets toRemove) toRemove =
      removePolicySecrets sets toRemove := by
  cases sets with
  | mk req opt shr =>
    simp [removePolicySecrets, List.filter_filter]

/-!
## 3. Nested Project Overlap Classification & Non-Interference
-/

inductive OverlapClass where
  | differ
  | matched
  | unchecked
  deriving DecidableEq

structure OverlapSummary where
  differing : List String
  matching : List String
  unchecked : List String
  deriving DecidableEq

def classifyOverlapKey (bothUnlocked : Bool)
    (rootVal nestedVal : String → Option String) (key : String) : OverlapClass :=
  if !bothUnlocked then .unchecked
  else match rootVal key, nestedVal key with
    | some rv, some nv => if rv == nv then .matched else .differ
    | _, _ => .unchecked

def partitionOverlap (bothUnlocked : Bool) (rootVal nestedVal : String → Option String)
    (overlapKeys : List String) : OverlapSummary :=
  overlapKeys.foldr (fun key acc =>
    match classifyOverlapKey bothUnlocked rootVal nestedVal key with
    | .differ => { acc with differing := key :: acc.differing }
    | .matched => { acc with matching := key :: acc.matching }
    | .unchecked => { acc with unchecked := key :: acc.unchecked }) ⟨[], [], []⟩

theorem overlap_partition_conserves_count (bothUnlocked : Bool)
    (rootVal nestedVal : String → Option String) (overlapKeys : List String) :
    let s := partitionOverlap bothUnlocked rootVal nestedVal overlapKeys
    s.differing.length + s.matching.length + s.unchecked.length = overlapKeys.length := by
  induction overlapKeys with
  | nil => rfl
  | cons k ks ih =>
    simp only [partitionOverlap, List.foldr_cons] at ih ⊢
    cases classifyOverlapKey bothUnlocked rootVal nestedVal k <;> simp <;> omega

private theorem partitionOverlap_locked (r n : String → Option String) (overlapKeys : List String) :
    partitionOverlap false r n overlapKeys = ⟨[], [], overlapKeys⟩ := by
  induction overlapKeys with
  | nil => rfl
  | cons k ks ih =>
    simp only [partitionOverlap, List.foldr_cons] at ih ⊢
    rw [ih]
    rfl

/-- When either vault is locked, overlap classification never depends on secret values
    and leaves every key unchecked. -/
theorem overlap_locked_value_noninterference (r1 n1 r2 n2 : String → Option String)
    (overlapKeys : List String) :
    partitionOverlap false r1 n1 overlapKeys = partitionOverlap false r2 n2 overlapKeys ∧
    (partitionOverlap false r1 n1 overlapKeys).differing = [] ∧
    (partitionOverlap false r1 n1 overlapKeys).matching = [] := by
  simp [partitionOverlap_locked]

/-!
## 4. Atomic `profile create` & Keyless Orphan Prevention/Repair
-/

structure ProfileStore where
  profiles : List String
  profileKeys : List String
  deriving DecidableEq

/-- Mirrors `create_profile` in `crates/locket-cli/src/commands/trust/profile.rs`:
    checks key availability BEFORE inserting a profile row, and repairs legacy
    keyless orphan profiles without duplicating the profile row. -/
def createProfile (keyAvailable : Bool) (store : ProfileStore) (name : String) :
    Option ProfileStore :=
  if store.profiles.contains name && store.profileKeys.contains name then
    none -- already exists with complete keys
  else if !keyAvailable then
    none -- fail closed BEFORE mutating SQLite
  else
    let nextProfiles := if store.profiles.contains name then store.profiles else name :: store.profiles
    let nextKeys := if store.profileKeys.contains name then store.profileKeys else name :: store.profileKeys
    some ⟨nextProfiles, nextKeys⟩

theorem profile_create_inaccessible_key_never_mutates (store : ProfileStore) (name : String) :
    createProfile false store name = none := by
  unfold createProfile
  split <;> simp

theorem profile_create_preserves_no_orphans (keyAvailable : Bool) (store next : ProfileStore)
    (name : String)
    (hInv : ∀ p ∈ store.profiles, p ∈ store.profileKeys)
    (hOk : createProfile keyAvailable store name = some next) :
    ∀ p ∈ next.profiles, p ∈ next.profileKeys := by
  unfold createProfile at hOk
  split at hOk
  · cases hOk
  · split at hOk
    · cases hOk
    · cases hOk
      intro p hp
      by_cases hInP : name ∈ store.profiles <;>
        by_cases hInK : name ∈ store.profileKeys
      · simp [hInP, hInK] at hp ⊢
        exact hInv p hp
      · simp [hInP, hInK] at hp ⊢
        exact Or.inr (hInv p hp)
      · simp [hInP, hInK] at hp ⊢
        rcases hp with rfl | hOld
        · exact hInK
        · exact hInv p hOld
      · simp [hInP, hInK] at hp ⊢
        rcases hp with rfl | hOld
        · exact Or.inl rfl
        · exact Or.inr (hInv p hOld)

theorem profile_create_repairs_legacy_orphan (store : ProfileStore) (name : String)
    (hPresent : name ∈ store.profiles) (hMissingKey : name ∉ store.profileKeys) :
    ∃ next, createProfile true store name = some next ∧
      next.profiles = store.profiles ∧ name ∈ next.profileKeys := by
  refine ⟨⟨store.profiles, name :: store.profileKeys⟩, ?_, rfl, by simp⟩
  simp [createProfile, hPresent, hMissingKey]

/-!
## 5. Unambiguous Unlock Selector Resolution (`preferred_unlock_selector`)
-/

structure ProjectEntry where
  id : String
  name : String
  deriving DecidableEq

inductive SelectorResult where
  | found (id : String)
  | notFound
  | ambiguous
  deriving DecidableEq

def resolveSelector (projects : List ProjectEntry) (selector : String) : SelectorResult :=
  match projects.find? (fun p => p.id == selector) with
  | some p => .found p.id
  | none =>
    match projects.filter (fun p => p.name == selector) with
    | [p] => .found p.id
    | [] => .notFound
    | _ :: _ :: _ => .ambiguous

def preferredUnlockSelector (projects : List ProjectEntry) (projectId : String) : String :=
  match projects.find? (fun p => p.id == projectId) with
  | some p =>
    if !p.name.isEmpty && resolveSelector projects p.name == .found projectId then p.name
    else projectId
  | none => projectId

theorem preferred_selector_always_resolves_uniquely (projects : List ProjectEntry)
    (projectId : String)
    (hFoundById : projects.find? (fun p => p.id == projectId) = some entry) :
    resolveSelector projects (preferredUnlockSelector projects projectId) = .found projectId := by
  have hIdEq : entry.id = projectId := by
    have := List.find?_some hFoundById
    simpa [beq_iff_eq] using this
  unfold preferredUnlockSelector
  rw [hFoundById]
  by_cases hUseName : (!entry.name.isEmpty && resolveSelector projects entry.name == .found projectId) = true
  · simp only [hUseName, ↓reduceIte]
    have hParts : (!entry.name.isEmpty) = true ∧ resolveSelector projects entry.name = .found projectId := by
      simpa [Bool.and_eq_true, beq_iff_eq] using hUseName
    exact hParts.2
  · simp only [hUseName, Bool.false_eq_true, ↓reduceIte]
    simp [resolveSelector, hFoundById, hIdEq]

/-!
## 6. Dotenv Mode-File Classification (Excluding Templates)
-/

def isLiveDotenvChars (chars : List Char) : Bool :=
  if chars == ".env".toList then true
  else if ".env.".toList.isPrefixOf chars then
    let suffix := (chars.drop 5).map Char.toLower
    !suffix.isEmpty &&
      !(suffix == "example".toList || suffix == "sample".toList ||
        suffix == "template".toList || suffix == "schema".toList || suffix == "dist".toList)
  else false

def isLiveDotenvName (name : String) : Bool :=
  isLiveDotenvChars name.toList

theorem live_dotenv_templates_excluded :
    isLiveDotenvName ".env.example" = false ∧
    isLiveDotenvName ".env.sample" = false ∧
    isLiveDotenvName ".env.template" = false ∧
    isLiveDotenvName ".env.schema" = false ∧
    isLiveDotenvName ".env.dist" = false := by
  decide

theorem live_dotenv_environments_included :
    isLiveDotenvName ".env" = true ∧
    isLiveDotenvName ".env.production" = true ∧
    isLiveDotenvName ".env.staging" = true ∧
    isLiveDotenvName ".env.local" = true ∧
    isLiveDotenvName ".env.development" = true := by
  decide

end LocketProofs.PolicyAndProfileSafety
