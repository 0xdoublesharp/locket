import Std

namespace LocketProofs.MasterKeyPruneSafety

/-!
# Wrapped master-key store: recoverability and prune safety (sequential)

Models `WrappedMasterKeyStore` in `crates/locket-platform/src/storage/master_key.rs`:

* `entries` is `master-keys.v1.json`: one record per project, wrapped under a root KEK.
* `root` is the `root:local-v1` Keychain item. Root KEKs are named by a counter, so a freshly
  minted root never equals an earlier one.
* `legacy` holds the pre-0.3.18 per-project Keychain items.
* `created` is ghost state: the master key each live project needs.

Operations mirror `store_master_key` (`save_wrapped_entry`), the `load_master_key` legacy
fallback (lazy migration), `migrate_legacy_keys`, `delete_master_key`, `prune_verified`, and a
root mint. `Env.rootReadOk = false` models a root read that reports `MasterKeyNotFound` while
the item exists; on macOS the following `set_generic_password` would overwrite it.
`Env.writeOk = false` models a failed file write.

**Sequential model.** Every operation runs to completion before the next starts, as under a
single writer holding the store lock. Cross-process interleavings, including the lost update
on `master-keys.v1.json` recorded in the 2026-11-28 reliability assessment, are left to
`formal/tla/MasterKeyWrapping.tla`.

**Root-mint guard.** The model mints a root only when the file has no entries. On `main` at
the time of writing only `migrate_legacy_keys` has that guard; `save_wrapped_entry` mints
whenever the root read reports `MasterKeyNotFound`. `unguarded_mint_breaks_recoverability`
shows the failure the guard prevents, so these results describe the store once the guard
covers every mint path.

Abstractions: wrapping is ideal, so a record unwraps exactly under the root it was wrapped
under, to the key it was wrapped from, and AAD binding to the project id is the map key.
The keyed fingerprint is ideal too: a record's `fingerprint` is `some k` when it is marked as
migrated with the fingerprint of key `k` (a tampered fingerprint is a `k` other than the
record's key), and `none` when it is unmarked or has no fingerprint. Prune deletes a legacy
item only when the record unwraps and its fingerprint is that of the unwrapped key.
Unwrap verification inside `migrate_one` always succeeds here. Legacy-item delete failures are
omitted; a leftover legacy item only adds a recovery path. `store` is enabled for a new project
or for re-storing a project's own key (recovery restore in `vault/recovery.rs`); replacing a
live project's key with a different one is outside the model.
-/

abbrev ProjectId := String
abbrev Key := Nat
abbrev RootId := Nat

/-- A wrapped record: the root it was wrapped under, the key it unwraps to, and the key its
legacy-provenance fingerprint was computed from (`none` for a fresh, unmarked record). -/
structure Entry where
  root : RootId
  key : Key
  fingerprint : Option Key
  deriving DecidableEq, Repr

/-! ## The wrapped-key file as an association list -/

abbrev Entries := List (ProjectId × Entry)

def lookup (entries : Entries) (project : ProjectId) : Option Entry :=
  (entries.find? (·.1 == project)).map (·.2)

def eraseEntry (entries : Entries) (project : ProjectId) : Entries :=
  entries.filter (·.1 != project)

def insertEntry (entries : Entries) (project : ProjectId) (entry : Entry) : Entries :=
  (project, entry) :: eraseEntry entries project

theorem lookup_eraseEntry (entries : Entries) (project other : ProjectId) :
    lookup (eraseEntry entries project) other =
      if other = project then none else lookup entries other := by
  induction entries with
  | nil => simp [lookup, eraseEntry]
  | cons head tail ih =>
    obtain ⟨p, e⟩ := head
    by_cases same : other = project
    · subst same
      by_cases hp : p = other <;> simp_all [lookup, eraseEntry]
    · by_cases hp : p = project <;> by_cases ho : p = other <;>
        simp_all [lookup, eraseEntry]

theorem lookup_insertEntry (entries : Entries) (project other : ProjectId) (entry : Entry) :
    lookup (insertEntry entries project entry) other =
      if other = project then some entry else lookup entries other := by
  by_cases same : other = project
  · subst same; simp [insertEntry, lookup]
  · have := lookup_eraseEntry entries project other
    have ne : (project == other) = false := by simp [Ne.symm same]
    simp only [insertEntry, lookup, List.find?_cons, ne] at this ⊢
    simp [this, same]

/-! ## State and invariant -/

structure Store where
  entries : Entries
  root : Option RootId
  nextRoot : RootId
  legacy : ProjectId → Option Key
  created : ProjectId → Option Key

/-- Unwrapping succeeds exactly under the record's own root. -/
def unwrap (root : Option RootId) (entry : Entry) : Option Key :=
  if root = some entry.root then some entry.key else none

/-- The project's key can be loaded from its legacy item or its wrapped record. -/
def Recoverable (s : Store) (project : ProjectId) (key : Key) : Prop :=
  s.legacy project = some key ∨ ∃ e, lookup s.entries project = some e ∧ unwrap s.root e = some key

/-- Every created project's key is recoverable. -/
def KeyRecoverable (s : Store) : Prop :=
  ∀ project key, s.created project = some key → Recoverable s project key

/-- A record for a created project holds that project's key. -/
def EntriesAgree (s : Store) : Prop :=
  ∀ project key e, s.created project = some key → lookup s.entries project = some e → e.key = key

/-- Every record is wrapped under the current root item. -/
def WrappedUnderRoot (s : Store) : Prop :=
  ∀ project e, lookup s.entries project = some e → s.root = some e.root

def Inv (s : Store) : Prop := KeyRecoverable s ∧ EntriesAgree s ∧ WrappedUnderRoot s

/-- A store before 0.3.18: legacy items only, no file, no root. -/
def legacyOnly (legacy : ProjectId → Option Key) : Store :=
  ⟨[], none, 0, legacy, legacy⟩

theorem legacyOnly_inv (legacy : ProjectId → Option Key) : Inv (legacyOnly legacy) := by
  refine ⟨fun p k h => Or.inl h, fun p k e _ h => ?_, fun p e h => ?_⟩ <;>
    simp [legacyOnly, lookup] at h

/-! ## Operations -/

structure Env where
  rootReadOk : Bool
  writeOk : Bool

def update (f : ProjectId → Option Key) (project : ProjectId) (value : Option Key) :
    ProjectId → Option Key :=
  fun p => if p = project then value else f p

/-- `load_root_kek`. -/
def loadRoot (env : Env) (s : Store) : Option RootId :=
  if env.rootReadOk then s.root else none

/-- `load_or_create_root_kek` with the guard: mint only when the file has no entries.
Returns the (possibly updated) store and the root to wrap under. -/
def loadOrMintRoot (env : Env) (s : Store) : Option (Store × RootId) :=
  match loadRoot env s with
  | some r => some (s, r)
  | none =>
    if s.entries.isEmpty then
      some ({ s with root := some s.nextRoot, nextRoot := s.nextRoot + 1 }, s.nextRoot)
    else none

/-- `save_wrapped_entry`: wrap `key` under the loaded or minted root and write the record,
with fingerprint `fp` (`some key` for a key read from the legacy item, `none` otherwise). -/
def saveWrapped (env : Env) (s : Store) (project : ProjectId) (key : Key) (fp : Option Key) :
    Option Store :=
  match loadOrMintRoot env s with
  | none => none
  | some (s', r) =>
    if env.writeOk then some { s' with entries := insertEntry s'.entries project ⟨r, key, fp⟩ }
    else none

/-- The root may have been minted even when the write then failed. -/
def saveWrappedState (env : Env) (s : Store) (project : ProjectId) (key : Key)
    (fp : Option Key) : Store :=
  match saveWrapped env s project key fp with
  | some s' => s'
  | none =>
    match loadOrMintRoot env s with
    | some (s', _) => s'
    | none => s

/-- `store_master_key` while creating a project. On success the project exists with `key`.
Its record is never marked as migrated. -/
def storeKey (env : Env) (s : Store) (project : ProjectId) (key : Key) : Store :=
  match saveWrapped env s project key none with
  | some s' => { s' with created := update s'.created project (some key) }
  | none => saveWrappedState env s project key none

/-- `load_master_key`: a wrapped record is only read. Without one, the legacy key is loaded
and a wrapped copy is saved best-effort. -/
def lazyMigrate (env : Env) (s : Store) (project : ProjectId) : Store :=
  match lookup s.entries project with
  | some _ => s
  | none =>
    match s.legacy project with
    | none => s
    | some key => saveWrappedState env s project key (some key)

/-- `migrate_legacy_keys`' root choice: create only when the snapshot has no entries. -/
def migrateRoot (env : Env) (s : Store) : Option (Store × RootId) :=
  if s.entries.isEmpty then loadOrMintRoot env s
  else (loadRoot env s).map fun r => (s, r)

/-- `migrate_one` for each project not already wrapped in the snapshot `wrapped`. -/
def migrateEach (env : Env) (wrapped : Entries) (r : RootId) : Store → List ProjectId → Store
  | s, [] => s
  | s, project :: rest =>
    let s' :=
      match lookup wrapped project, s.legacy project with
      | none, some key =>
        if env.writeOk then { s with entries := insertEntry s.entries project ⟨r, key, some key⟩ }
        else s
      | _, _ => s
    migrateEach env wrapped r s' rest

/-- `migrate_legacy_keys`. -/
def migrate (env : Env) (s : Store) (projects : List ProjectId) : Store :=
  if projects.all (fun p => (lookup s.entries p).isSome) then s
  else
    match migrateRoot env s with
    | none => s
    | some (s', r) => migrateEach env s.entries r s' projects

/-- `delete_master_key` while deleting a project. -/
def deleteKey (env : Env) (s : Store) (project : ProjectId) : Store :=
  if env.writeOk then
    { s with entries := eraseEntry s.entries project
             legacy := update s.legacy project none
             created := update s.created project none }
  else s

/-- The record for `project` unwraps under `root` and carries the fingerprint of the key it
unwraps to. -/
def verifies (root : Option RootId) (entries : Entries) (project : ProjectId) : Bool :=
  match lookup entries project with
  | some e =>
    match unwrap root e with
    | some k => e.fingerprint == some k
    | none => false
  | none => false

/-- `prune_verified` deletes the legacy item of each project whose record unwraps and was
migrated from that key. -/
def pruneEach (root : Option RootId) (entries : Entries) :
    (ProjectId → Option Key) → List ProjectId → (ProjectId → Option Key)
  | legacy, [] => legacy
  | legacy, project :: rest =>
    let legacy' := if verifies root entries project then update legacy project none else legacy
    pruneEach root entries legacy' rest

/-- `prune_verified` (not a dry run). An empty file returns early; a failed root read
aborts before any delete. -/
def prune (env : Env) (s : Store) : Store :=
  if s.entries.isEmpty then s
  else
    match loadRoot env s with
    | none => s
    | some r => { s with legacy := pruneEach (some r) s.entries s.legacy (s.entries.map (·.1)) }

/-- A standalone root mint, under the same guard. -/
def mintRoot (env : Env) (s : Store) : Store :=
  match loadOrMintRoot env s with
  | some (s', _) => s'
  | none => s

inductive Op where
  | store (project : ProjectId) (key : Key)
  | lazyMigrate (project : ProjectId)
  | migrate (projects : List ProjectId)
  | delete (project : ProjectId)
  | prune
  | mintRoot

def step (env : Env) (s : Store) : Op → Store
  | .store p k => storeKey env s p k
  | .lazyMigrate p => lazyMigrate env s p
  | .migrate ps => migrate env s ps
  | .delete p => deleteKey env s p
  | .prune => prune env s
  | .mintRoot => mintRoot env s

/-! ## Root handling -/

theorem migrateRoot_eq_guarded_mint (env : Env) (s : Store) :
    migrateRoot env s = loadOrMintRoot env s := by
  unfold migrateRoot loadOrMintRoot
  cases loadRoot env s <;> by_cases e : s.entries.isEmpty = true <;> simp [e]

/-- A guarded mint leaves every other field alone, and keeps the root whenever the file has
entries. -/
theorem loadOrMintRoot_spec (env : Env) (s s' : Store) (r : RootId)
    (ok : loadOrMintRoot env s = some (s', r)) :
    s'.entries = s.entries ∧ s'.legacy = s.legacy ∧ s'.created = s.created ∧
      s'.root = some r ∧ (s.entries ≠ [] → s'.root = s.root) := by
  unfold loadOrMintRoot at ok
  cases read : loadRoot env s with
  | some r' =>
    simp only [read, Option.some.injEq, Prod.mk.injEq] at ok
    obtain ⟨rfl, rfl⟩ := ok
    have rootR : s.root = some r' := by
      unfold loadRoot at read
      by_cases h : env.rootReadOk = true <;> simp_all
    exact ⟨rfl, rfl, rfl, rootR, fun _ => rfl⟩
  | none =>
    simp only [read] at ok
    by_cases empty : s.entries.isEmpty = true
    · simp only [empty, ↓reduceIte, Option.some.injEq, Prod.mk.injEq] at ok
      obtain ⟨rfl, rfl⟩ := ok
      exact ⟨rfl, rfl, rfl, rfl, fun ne => absurd (List.isEmpty_iff.mp empty) ne⟩
    · simp [empty] at ok

/-! ## Preservation -/

private theorem inv_of_same_fields (s t : Store) (inv : Inv s) (entries : t.entries = s.entries)
    (root : t.root = s.root) (legacy : t.legacy = s.legacy) (created : t.created = s.created) :
    Inv t := by
  obtain ⟨rec, agree, under⟩ := inv
  refine ⟨fun p k h => ?_, fun p k e h l => ?_, fun p e l => ?_⟩
  · rw [created] at h
    rcases rec p k h with leg | ⟨e, l, u⟩
    · exact Or.inl (legacy ▸ leg)
    · exact Or.inr ⟨e, entries ▸ l, root ▸ u⟩
  · rw [created] at h; rw [entries] at l; exact agree p k e h l
  · rw [entries] at l; rw [root]; exact under p e l

/-- A guarded mint preserves the invariant: with entries present the root is unchanged, and
with none no record depends on the old root. -/
theorem loadOrMintRoot_inv (env : Env) (s s' : Store) (r : RootId) (inv : Inv s)
    (ok : loadOrMintRoot env s = some (s', r)) : Inv s' := by
  obtain ⟨entries, legacy, created, rootR, keep⟩ := loadOrMintRoot_spec env s s' r ok
  by_cases empty : s.entries = []
  · obtain ⟨rec, agree, _⟩ := inv
    refine ⟨fun p k h => ?_, fun p k e h l => ?_, fun p e l => ?_⟩
    · rw [created] at h
      rcases rec p k h with leg | ⟨e, l, _⟩
      · exact Or.inl (legacy ▸ leg)
      · simp [empty, lookup] at l
    · rw [entries, empty] at l; simp [lookup] at l
    · rw [entries, empty] at l; simp [lookup] at l
  · exact inv_of_same_fields s s' inv entries (keep empty) legacy created

/-- Writing a record for `project` under the current root, when `project` is not created or
already maps to `key`, preserves the invariant. -/
private theorem insert_inv (s : Store) (r : RootId) (project : ProjectId) (key : Key)
    (fp : Option Key) (inv : Inv s) (rootR : s.root = some r)
    (fits : ∀ k, s.created project = some k → k = key) :
    Inv { s with entries := insertEntry s.entries project ⟨r, key, fp⟩ } := by
  obtain ⟨rec, agree, under⟩ := inv
  refine ⟨fun p k h => ?_, fun p k e h l => ?_, fun p e l => ?_⟩
  · simp only at h ⊢
    by_cases same : p = project
    · subst same
      have := fits k h
      subst this
      exact Or.inr ⟨⟨r, k, fp⟩, by simp [lookup_insertEntry], by simp [unwrap, rootR]⟩
    · rcases rec p k h with leg | ⟨e, l, u⟩
      · exact Or.inl leg
      · exact Or.inr ⟨e, by simp [lookup_insertEntry, same, l], u⟩
  · simp only [lookup_insertEntry] at l h
    split at l
    · rename_i same; subst same; cases l; exact (fits k h).symm
    · exact agree p k e h l
  · simp only [lookup_insertEntry] at l ⊢
    split at l
    · cases l; exact rootR
    · exact under p e l

theorem saveWrapped_inv (env : Env) (s t : Store) (project : ProjectId) (key : Key)
    (fp : Option Key) (inv : Inv s) (fits : ∀ k, s.created project = some k → k = key)
    (ok : saveWrapped env s project key fp = some t) : Inv t := by
  unfold saveWrapped at ok
  cases mint : loadOrMintRoot env s with
  | none => simp [mint] at ok
  | some pair =>
    obtain ⟨s', r⟩ := pair
    simp only [mint] at ok
    split at ok
    · cases ok
      obtain ⟨_, _, created, rootR, _⟩ := loadOrMintRoot_spec env s s' r mint
      exact insert_inv s' r project key fp (loadOrMintRoot_inv env s s' r inv mint) rootR
        (by rw [created]; exact fits)
    · cases ok

theorem saveWrappedState_inv (env : Env) (s : Store) (project : ProjectId) (key : Key)
    (fp : Option Key) (inv : Inv s) (fits : ∀ k, s.created project = some k → k = key) :
    Inv (saveWrappedState env s project key fp) := by
  unfold saveWrappedState
  cases save : saveWrapped env s project key fp with
  | some t => exact saveWrapped_inv env s t project key fp inv fits save
  | none =>
    simp only
    cases mint : loadOrMintRoot env s with
    | none => exact inv
    | some pair => exact loadOrMintRoot_inv env s pair.1 pair.2 inv mint

theorem storeKey_inv (env : Env) (s : Store) (project : ProjectId) (key : Key)
    (inv : Inv s) (fits : ∀ k, s.created project = some k → k = key) :
    Inv (storeKey env s project key) := by
  unfold storeKey
  cases save : saveWrapped env s project key none with
  | none => simpa [save] using saveWrappedState_inv env s project key none inv fits
  | some t =>
    simp only
    have invT := saveWrapped_inv env s t project key none inv fits save
    have hasEntry : lookup t.entries project = some ⟨(t.root.getD 0), key, none⟩ ∧
        t.root.isSome := by
      unfold saveWrapped at save
      cases mint : loadOrMintRoot env s with
      | none => simp [mint] at save
      | some pair =>
        obtain ⟨s', r⟩ := pair
        obtain ⟨_, _, _, rootR, _⟩ := loadOrMintRoot_spec env s s' r mint
        simp only [mint] at save
        split at save
        · cases save; simp [lookup_insertEntry, rootR]
        · cases save
    obtain ⟨rec, agree, under⟩ := invT
    obtain ⟨entry, rootSome⟩ := hasEntry
    refine ⟨fun p k h => ?_, fun p k e h l => ?_, under⟩
    · simp only [update] at h ⊢
      split at h
      · rename_i same; subst same; cases h
        refine Or.inr ⟨_, entry, ?_⟩
        cases root : t.root with
        | none => simp [root] at rootSome
        | some r => simp [unwrap]
      · exact rec p k h
    · simp only [update] at h
      split at h
      · rename_i same; subst same; cases h; rw [entry] at l; cases l; rfl
      · exact agree p k e h l

theorem lazyMigrate_inv (env : Env) (s : Store) (project : ProjectId) (inv : Inv s) :
    Inv (lazyMigrate env s project) := by
  unfold lazyMigrate
  cases entry : lookup s.entries project with
  | some _ => exact inv
  | none =>
    simp only
    cases leg : s.legacy project with
    | none => exact inv
    | some key =>
      simp only
      apply saveWrappedState_inv env s project key (some key) inv
      intro k created
      rcases inv.1 project k created with h | ⟨e, l, _⟩
      · rw [leg] at h; cases h; rfl
      · rw [entry] at l; cases l

private theorem migrateEach_inv (env : Env) (wrapped : Entries) (r : RootId)
    (projects : List ProjectId) :
    ∀ s : Store, Inv s → s.root = some r →
      (∀ p, lookup wrapped p = none → lookup s.entries p = none ∨
        ∃ k, s.legacy p = some k ∧ lookup s.entries p = some ⟨r, k, some k⟩) →
      Inv (migrateEach env wrapped r s projects) := by
  induction projects with
  | nil => intro s inv _ _; exact inv
  | cons project rest ih =>
    intro s inv rootR fresh
    simp only [migrateEach]
    apply ih
    · split
      · rename_i key notWrapped leg
        split
        · apply insert_inv s r project key (some key) inv rootR
          intro k created
          rcases inv.1 project k created with h | ⟨e, l, u⟩
          · rw [leg] at h; cases h; rfl
          · rcases fresh project notWrapped with none' | ⟨k', leg', l'⟩
            · rw [none'] at l; cases l
            · have h1 : k' = k := inv.2.1 project k ⟨r, k', some k'⟩ created l'
              have h2 : key = k' := Option.some.inj (leg.symm.trans leg')
              rw [← h1, ← h2]
        · exact inv
      · exact inv
    · split
      · split <;> exact rootR
      · exact rootR
    · intro p notWrapped
      split
      · rename_i key _ leg
        split
        · by_cases same : p = project
          · subst same
            exact Or.inr ⟨key, leg, by simp [lookup_insertEntry]⟩
          · simp only [lookup_insertEntry, same, ↓reduceIte]
            exact fresh p notWrapped
        · exact fresh p notWrapped
      · exact fresh p notWrapped

theorem migrate_inv (env : Env) (s : Store) (projects : List ProjectId) (inv : Inv s) :
    Inv (migrate env s projects) := by
  unfold migrate
  split
  · exact inv
  · rw [migrateRoot_eq_guarded_mint]
    cases mint : loadOrMintRoot env s with
    | none => exact inv
    | some pair =>
      obtain ⟨s', r⟩ := pair
      simp only
      obtain ⟨entries, _, _, rootR, _⟩ := loadOrMintRoot_spec env s s' r mint
      apply migrateEach_inv env s.entries r projects s'
        (loadOrMintRoot_inv env s s' r inv mint) rootR
      intro p notWrapped
      exact Or.inl (entries ▸ notWrapped)

theorem deleteKey_inv (env : Env) (s : Store) (project : ProjectId) (inv : Inv s) :
    Inv (deleteKey env s project) := by
  unfold deleteKey
  split
  · obtain ⟨rec, agree, under⟩ := inv
    refine ⟨fun p k h => ?_, fun p k e h l => ?_, fun p e l => ?_⟩
    · simp only [update] at h ⊢
      split at h
      · cases h
      · rename_i same
        rcases rec p k h with leg | ⟨e, l, u⟩
        · exact Or.inl (by simp [update, same, leg])
        · exact Or.inr ⟨e, by simp [lookup_eraseEntry, same, l], u⟩
    · simp only [update, lookup_eraseEntry] at h l
      split at h
      · cases h
      · rename_i same; simp only [same, ↓reduceIte] at l; exact agree p k e h l
    · simp only [lookup_eraseEntry] at l
      split at l
      · cases l
      · exact under p e l
  · exact inv

/-- `pruneEach` deletes exactly the listed projects whose record unwraps. -/
theorem pruneEach_spec (root : Option RootId) (entries : Entries) (projects : List ProjectId) :
    ∀ (legacy : ProjectId → Option Key) (p : ProjectId),
      pruneEach root entries legacy projects p =
        if p ∈ projects ∧ verifies root entries p = true then none else legacy p := by
  induction projects with
  | nil => intro legacy p; simp [pruneEach]
  | cons project rest ih =>
    intro legacy p
    simp only [pruneEach, ih]
    by_cases same : p = project
    · subst same
      by_cases v : verifies root entries p = true <;> simp [v, update]
    · by_cases v' : verifies root entries project = true <;> simp [v', update, same]

/-- **Prune safety.** In any state, prune deletes a legacy item only when the project's
wrapped record unwraps under the root it read and carries the fingerprint of that key. -/
theorem prune_deletes_only_verified (env : Env) (s : Store) (project : ProjectId)
    (had : s.legacy project ≠ none) (gone : (prune env s).legacy project = none) :
    ∃ r e, loadRoot env s = some r ∧ lookup s.entries project = some e ∧
      unwrap (some r) e = some e.key ∧ e.fingerprint = some e.key := by
  unfold prune at gone
  split at gone
  · exact absurd gone had
  · cases read : loadRoot env s with
    | none => simp [read] at gone; exact absurd gone had
    | some r =>
      simp only [read, pruneEach_spec] at gone
      split at gone
      · rename_i cond
        obtain ⟨_, v⟩ := cond
        unfold verifies at v
        cases l : lookup s.entries project with
        | none => simp [l] at v
        | some e =>
          simp only [l] at v
          unfold unwrap at v
          by_cases eq : some r = some e.root
          · simp only [eq, ↓reduceIte, beq_iff_eq] at v
            exact ⟨r, e, rfl, rfl, by simp [unwrap, eq], v⟩
          · simp [eq] at v
      · exact absurd gone had

/-- Prune touches only legacy items. -/
theorem prune_keeps_entries_and_root (env : Env) (s : Store) :
    (prune env s).entries = s.entries ∧ (prune env s).root = s.root ∧
      (prune env s).created = s.created := by
  unfold prune
  split
  · exact ⟨rfl, rfl, rfl⟩
  · cases loadRoot env s <;> exact ⟨rfl, rfl, rfl⟩

theorem prune_legacy_cases (env : Env) (s : Store) (project : ProjectId) :
    (prune env s).legacy project = none ∨ (prune env s).legacy project = s.legacy project := by
  unfold prune
  split
  · exact Or.inr rfl
  · cases loadRoot env s with
    | none => exact Or.inr rfl
    | some r =>
      simp only [pruneEach_spec]
      split
      · exact Or.inl rfl
      · exact Or.inr rfl

theorem prune_inv (env : Env) (s : Store) (inv : Inv s) : Inv (prune env s) := by
  obtain ⟨entries, root, created⟩ := prune_keeps_entries_and_root env s
  obtain ⟨rec, agree, under⟩ := inv
  refine ⟨fun p k h => ?_, fun p k e h l => ?_, fun p e l => ?_⟩
  · rw [created] at h
    unfold Recoverable
    rw [entries, root]
    rcases rec p k h with leg | ⟨e, l, u⟩
    · by_cases gone : (prune env s).legacy p = none
      · obtain ⟨r, e, _, l, u, _⟩ :=
          prune_deletes_only_verified env s p (by rw [leg]; simp) gone
        refine Or.inr ⟨e, l, ?_⟩
        have rootE := under p e l
        have keyE := agree p k e h l
        simp [unwrap, rootE, ← keyE]
      · left
        rcases prune_legacy_cases env s p with deleted | kept
        · exact absurd deleted gone
        · rw [kept]; exact leg
    · exact Or.inr ⟨e, l, u⟩
  · rw [created] at h; rw [entries] at l; exact agree p k e h l
  · rw [entries] at l; rw [root]; exact under p e l

theorem mintRoot_inv (env : Env) (s : Store) (inv : Inv s) : Inv (mintRoot env s) := by
  unfold mintRoot
  cases mint : loadOrMintRoot env s with
  | none => exact inv
  | some pair => exact loadOrMintRoot_inv env s pair.1 pair.2 inv mint

/-- `store_master_key` creates a project or re-stores a project's own key, as recovery
restore does. Replacing a live project's key with a different one is outside the model. -/
def Op.enabled (s : Store) : Op → Prop
  | .store p key => ∀ k, s.created p = some k → k = key
  | _ => True

/-- **Key recoverability.** Under single-writer semantics every operation preserves the
invariant, for every root-read and write outcome. -/
theorem step_inv (env : Env) (s : Store) (op : Op) (inv : Inv s) (enabled : op.enabled s) :
    Inv (step env s op) := by
  cases op with
  | store p k => exact storeKey_inv env s p k inv enabled
  | lazyMigrate p => exact lazyMigrate_inv env s p inv
  | migrate ps => exact migrate_inv env s ps inv
  | delete p => exact deleteKey_inv env s p inv
  | prune => exact prune_inv env s inv
  | mintRoot => exact mintRoot_inv env s inv

/-- A run of enabled operations, each with its own environment outcome. -/
inductive Reachable : Store → Prop where
  | init (legacy : ProjectId → Option Key) : Reachable (legacyOnly legacy)
  | step (env : Env) (s : Store) (op : Op) :
      Reachable s → op.enabled s → Reachable (step env s op)

theorem reachable_inv (s : Store) (reach : Reachable s) : Inv s := by
  induction reach with
  | init legacy => exact legacyOnly_inv legacy
  | step env s op _ enabled ih => exact step_inv env s op ih enabled

/-- Every created project in a reachable store has a legacy item or a record that unwraps
under the current root. -/
theorem reachable_key_recoverable (s : Store) (reach : Reachable s) : KeyRecoverable s :=
  (reachable_inv s reach).1

/-! ## Prune never destroys a key held only by a legacy item -/

/-- A record marked as migrated from key `k` exists only while the project's legacy item is
gone or still holds `k`: migration reads `k` from that item, and legacy items are never
rewritten. -/
def FingerprintsMatchLegacy (s : Store) : Prop :=
  ∀ project e k, lookup s.entries project = some e → e.fingerprint = some k →
    s.legacy project = none ∨ s.legacy project = some k

theorem legacyOnly_fingerprints (legacy : ProjectId → Option Key) :
    FingerprintsMatchLegacy (legacyOnly legacy) := by
  intro p e k l
  simp [legacyOnly, lookup] at l

private theorem fingerprints_insert (s : Store) (r : RootId) (project : ProjectId) (key : Key)
    (fp : Option Key) (fm : FingerprintsMatchLegacy s)
    (fits : ∀ k, fp = some k → s.legacy project = some k) :
    FingerprintsMatchLegacy { s with entries := insertEntry s.entries project ⟨r, key, fp⟩ } := by
  intro p e k l f
  simp only [lookup_insertEntry] at l
  split at l
  · rename_i same; subst same; cases l; exact Or.inr (fits k f)
  · exact fm p e k l f

private theorem fingerprints_of_same (s t : Store) (fm : FingerprintsMatchLegacy s)
    (entries : t.entries = s.entries) (legacy : t.legacy = s.legacy) :
    FingerprintsMatchLegacy t := by
  intro p e k l f
  rw [entries] at l; rw [legacy]; exact fm p e k l f

theorem saveWrappedState_fingerprints (env : Env) (s : Store) (project : ProjectId) (key : Key)
    (fp : Option Key) (fm : FingerprintsMatchLegacy s)
    (fits : ∀ k, fp = some k → s.legacy project = some k) :
    FingerprintsMatchLegacy (saveWrappedState env s project key fp) ∧
      (∀ t, saveWrapped env s project key fp = some t → FingerprintsMatchLegacy t ∧
        t.legacy = s.legacy) := by
  have saved : ∀ t, saveWrapped env s project key fp = some t →
      FingerprintsMatchLegacy t ∧ t.legacy = s.legacy := by
    intro t ok
    unfold saveWrapped at ok
    cases mint : loadOrMintRoot env s with
    | none => simp [mint] at ok
    | some pair =>
      obtain ⟨s', r⟩ := pair
      obtain ⟨entries, legacy, _, _, _⟩ := loadOrMintRoot_spec env s s' r mint
      simp only [mint] at ok
      split at ok
      · cases ok
        refine ⟨fingerprints_insert s' r project key fp
          (fingerprints_of_same s s' fm entries legacy) (by rw [legacy]; exact fits), ?_⟩
        exact legacy
      · cases ok
  refine ⟨?_, saved⟩
  unfold saveWrappedState
  cases save : saveWrapped env s project key fp with
  | some t => exact (saved t save).1
  | none =>
    simp only
    cases mint : loadOrMintRoot env s with
    | none => exact fm
    | some pair =>
      obtain ⟨entries, legacy, _, _, _⟩ := loadOrMintRoot_spec env s pair.1 pair.2 mint
      exact fingerprints_of_same s pair.1 fm entries legacy

private theorem migrateEach_fingerprints (env : Env) (wrapped : Entries) (r : RootId)
    (projects : List ProjectId) :
    ∀ s : Store, FingerprintsMatchLegacy s →
      FingerprintsMatchLegacy (migrateEach env wrapped r s projects) := by
  induction projects with
  | nil => intro s fm; exact fm
  | cons project rest ih =>
    intro s fm
    simp only [migrateEach]
    apply ih
    split
    · rename_i key _ leg
      split
      · exact fingerprints_insert s r project key (some key) fm (by intro k h; cases h; exact leg)
      · exact fm
    · exact fm

theorem step_fingerprints (env : Env) (s : Store) (op : Op) (fm : FingerprintsMatchLegacy s) :
    FingerprintsMatchLegacy (step env s op) := by
  cases op with
  | store p k =>
    simp only [step, storeKey]
    have both := saveWrappedState_fingerprints env s p k none fm (by intro _ h; cases h)
    cases save : saveWrapped env s p k none with
    | none => exact both.1
    | some t =>
      obtain ⟨ft, _⟩ := both.2 t save
      exact fun q e k' l f => ft q e k' l f
  | lazyMigrate p =>
    simp only [step, lazyMigrate]
    cases lookup s.entries p with
    | some _ => exact fm
    | none =>
      simp only
      cases leg : s.legacy p with
      | none => exact fm
      | some key =>
        exact (saveWrappedState_fingerprints env s p key (some key) fm
          (by intro k h; cases h; exact leg)).1
  | migrate ps =>
    simp only [step, migrate]
    split
    · exact fm
    · cases mint : migrateRoot env s with
      | none => exact fm
      | some pair =>
        simp only
        rw [migrateRoot_eq_guarded_mint] at mint
        obtain ⟨entries, legacy, _, _, _⟩ := loadOrMintRoot_spec env s pair.1 pair.2 mint
        exact migrateEach_fingerprints env s.entries pair.2 ps pair.1
          (fingerprints_of_same s pair.1 fm entries legacy)
  | delete p =>
    simp only [step, deleteKey]
    split
    · intro q e k l f
      simp only [lookup_eraseEntry] at l
      split at l
      · cases l
      · rename_i same; simp only [update, same, ↓reduceIte]; exact fm q e k l f
    · exact fm
  | prune =>
    obtain ⟨entries, _, _⟩ := prune_keeps_entries_and_root env s
    intro q e k l f
    simp only [step] at l ⊢
    rw [entries] at l
    rcases prune_legacy_cases env s q with gone | kept
    · exact Or.inl gone
    · rw [kept]; exact fm q e k l f
  | mintRoot =>
    simp only [step, mintRoot]
    cases mint : loadOrMintRoot env s with
    | none => exact fm
    | some pair =>
      obtain ⟨entries, legacy, _, _, _⟩ := loadOrMintRoot_spec env s pair.1 pair.2 mint
      exact fingerprints_of_same s pair.1 fm entries legacy

theorem reachable_fingerprints (s : Store) (reach : Reachable s) : FingerprintsMatchLegacy s := by
  induction reach with
  | init legacy => exact legacyOnly_fingerprints legacy
  | step env s op _ _ ih => exact step_fingerprints env s op ih

/-- **Prune keeps reference copies.** In a reachable store, prune deletes a legacy item only
when the project's wrapped record holds exactly that item's key and unwraps under the current
root, so no key exists only in a deleted item, whether or not any live project needs it (a
vault rebuilt under the same project id with a new key leaves the legacy item in place). -/
theorem reachable_prune_deletes_only_copies (env : Env) (s : Store) (reach : Reachable s)
    (project : ProjectId) (key : Key) (had : s.legacy project = some key)
    (gone : (prune env s).legacy project = none) :
    ∃ e, lookup (prune env s).entries project = some e ∧
      unwrap (prune env s).root e = some key := by
  obtain ⟨r, e, read, l, u, f⟩ :=
    prune_deletes_only_verified env s project (by rw [had]; simp) gone
  obtain ⟨entries, root, _⟩ := prune_keeps_entries_and_root env s
  have same : key = e.key := by
    rcases reachable_fingerprints s reach project e e.key l f with none' | some'
    · rw [had] at none'; cases none'
    · rw [had] at some'; exact Option.some.inj some'
  have rootR : s.root = some r := by
    unfold loadRoot at read
    by_cases h : env.rootReadOk = true <;> simp_all
  refine ⟨e, by rw [entries]; exact l, ?_⟩
  rw [root, rootR, same]; exact u

/-- A record written by `store_master_key` carries no fingerprint, so prune never deletes the
project's legacy item through it. -/
theorem prune_keeps_legacy_of_unmarked (env : Env) (s : Store) (project : ProjectId) (e : Entry)
    (l : lookup s.entries project = some e) (unmarked : e.fingerprint = none) :
    (prune env s).legacy project = s.legacy project := by
  unfold prune
  split
  · rfl
  · cases loadRoot env s with
    | none => rfl
    | some r =>
      simp only [pruneEach_spec]
      have v : verifies (some r) s.entries project = false := by
        unfold verifies
        simp only [l]
        cases unwrap (some r) e <;> simp [unmarked]
      simp [v]

/-- A vault rebuilt under the project id of a legacy vault with a new key: prune keeps the
legacy item, the old store's only copy of its key. -/
theorem rebuilt_vault_keeps_reference_legacy :
    (prune ⟨true, true⟩
      (storeKey ⟨true, true⟩ (legacyOnly fun p => if p = "a" then some 7 else none) "a" 9)).legacy
        "a" = some 7 := by
  decide

/-! ## Why the guard matters -/

/-- `save_wrapped_entry` on `main`: mint whenever the root read reports not found. -/
def unguardedStoreKey (env : Env) (s : Store) (project : ProjectId) (key : Key) : Store :=
  let (s', r) := match loadRoot env s with
    | some r => (s, r)
    | none => ({ s with root := some s.nextRoot, nextRoot := s.nextRoot + 1 }, s.nextRoot)
  { s' with entries := insertEntry s'.entries project ⟨r, key, none⟩
            created := update s'.created project (some key) }

/-- Project `a` has only a wrapped record. -/
def wrappedOnly : Store :=
  ⟨[("a", ⟨0, 7, none⟩)], some 0, 1, fun _ => none, fun p => if p = "a" then some 7 else none⟩

theorem wrappedOnly_inv : Inv wrappedOnly := by
  refine ⟨fun p k h => ?_, fun p k e h l => ?_, fun p e l => ?_⟩
  · by_cases pa : p = "a"
    · subst pa
      have hk : k = 7 := by simp [wrappedOnly] at h; exact h.symm
      subst hk
      exact Or.inr ⟨⟨0, 7, none⟩, by simp [wrappedOnly, lookup], by simp [wrappedOnly, unwrap]⟩
    · simp [wrappedOnly, pa] at h
  · by_cases pa : p = "a"
    · subst pa
      have hk : k = 7 := by simp [wrappedOnly] at h; exact h.symm
      have he : e = ⟨0, 7, none⟩ := by simp [wrappedOnly, lookup] at l; exact l.symm
      subst hk he
      rfl
    · simp [wrappedOnly, pa] at h
  · by_cases pa : p = "a"
    · subst pa
      have he : e = ⟨0, 7, none⟩ := by simp [wrappedOnly, lookup] at l; exact l.symm
      subst he
      rfl
    · simp [wrappedOnly, lookup, Ne.symm pa] at l

/-- A spurious root `MasterKeyNotFound` during an unguarded store overwrites the root, and
project `a` can no longer be loaded. -/
theorem unguarded_mint_breaks_recoverability :
    ¬ KeyRecoverable (unguardedStoreKey ⟨false, true⟩ wrappedOnly "b" 9) := by
  intro rec
  have := rec "a" 7 (by decide)
  rcases this with leg | ⟨e, l, u⟩
  · simp [unguardedStoreKey, wrappedOnly, loadRoot] at leg
  · simp [unguardedStoreKey, wrappedOnly, loadRoot, lookup, insertEntry, eraseEntry] at l
    subst l
    simp [unguardedStoreKey, wrappedOnly, loadRoot, unwrap] at u

/-- The guarded store under the same spurious read refuses instead and changes nothing. -/
theorem guarded_store_refuses_on_spurious_root_miss :
    storeKey ⟨false, true⟩ wrappedOnly "b" 9 = wrappedOnly := by
  rfl

end LocketProofs.MasterKeyPruneSafety
