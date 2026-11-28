--------------------------- MODULE MasterKeyWrapping ---------------------------
\* Wrapped project master keys shared by the CLI and the agent.
\*
\* The OS Keychain holds one root:local-v1 item (the root wrapping key) and
\* optional legacy master:<project> items. Setting a Keychain item overwrites it.
\* master-keys.v1.json maps each project to its master key wrapped under one
\* root. Every write replaces the whole file (read, modify, atomic rename).
\*
\* Each process runs one operation at a time, split into its real steps so
\* that Keychain reads and sets and file reads and writes interleave:
\*   store    new vault: wrapped entry only, no legacy item
\*   load     lazy migration: read legacy item, wrap, save if still absent
\*   migrate  `locket keychain migrate`: bulk wrap of every unwrapped vault
\*   delete   remove the wrapped entry, then the legacy item
\*   prune    verify each entry unwraps under the root, then delete its legacy item
\* First-time root creation happens inside store, load and migrate.
\*
\* The steps follow the locked design: the root is read before the lock and
\* reused under it, only an absent root is re-read under the lock, and a root
\* is minted only when it is still absent and the file holds no entries.
\* CrossProcessLock = FALSE drops the cross-process lock (an in-process mutex
\* does not exclude a second process) and keeps every other step.
EXTENDS Naturals, FiniteSets, TLC

CONSTANTS
    Procs,            \* processes sharing the Keychain and the file
    Projects,         \* vault identities
    MaxRoots,         \* bound on freshly generated root keys
    InitialRoots,     \* subset of {"absent", "present", "lost"}
    CrossProcessLock, \* every read-modify-write holds master-keys.v1.lock
    ExternalRootLoss, \* root:local-v1 can disappear while processes run
    NoValue

ASSUME CrossProcessLock \in BOOLEAN /\ ExternalRootLoss \in BOOLEAN
ASSUME InitialRoots # {} /\ InitialRoots \subseteq {"absent", "present", "lost"}
ASSUME MaxRoots \in Nat /\ MaxRoots >= 1 /\ NoValue \notin Procs \cup Projects

RootIds == 0..MaxRoots   \* 0: no root key has ever been written
Ops == {"idle", "store", "load", "migrate", "delete", "prune"}
VaultStates == {"absent", "live", "deleted"}
EmptyDoc == [q \in Projects |-> 0]

LockedPhases ==
    {"saveRead", "saveReroot", "saveMint", "saveWrite",
     "migDoc", "migReroot", "migMint", "migRead2", "migWrite",
     "delRead", "delWrite", "pruneRead", "pruneLoop"}
Phases ==
    LockedPhases \cup
    {"idle", "saveRoot", "saveLock", "loadRead", "loadLegacy",
     "migRead", "migRoot", "migLock", "migLegacy", "migLock2",
     "delLock", "delLegacy", "prunePeek", "pruneRoot", "pruneLock"}
MintPhases == {"saveMint", "migMint"}

VARIABLES
    root,        \* key last written to root:local-v1 (0 = never written)
    rootPresent, \* whether root:local-v1 exists now
    minted,      \* fresh root keys generated so far (source of new keys)
    legacy,      \* projects with a legacy master:<project> item
    file,        \* master-keys.v1.json: project -> wrapping root (0 = no entry)
    status,      \* vault lifecycle
    lock,        \* holder of master-keys.v1.lock, or NoValue
    pc, op, target, kek, doc, todo, \* per-process locals
    committed,   \* entries a finished write saved that no delete has removed
    badPrune,    \* prune deleted a legacy item without a valid wrapped entry
    badRemint    \* root:local-v1 changed while wrapped entries existed

keyState == <<root, rootPresent, minted, legacy, file, status, committed, badPrune, badRemint>>
locals == <<pc, op, target, kek, doc, todo>>
vars == <<keyState, lock, locals>>

\* A Keychain read of root:local-v1, or 0 when the item is absent.
RootRead == IF rootPresent THEN root ELSE 0
HasEntries(d) == \E q \in Projects : d[q] # 0

Symmetry == Permutations(Procs) \cup Permutations(Projects)

-----------------------------------------------------------------------------
Init ==
    /\ \E start \in InitialRoots :
           /\ root = IF start = "absent" THEN 0 ELSE 1
           /\ rootPresent = (start = "present")
    /\ minted = root
    /\ status \in [Projects -> {"absent", "live"}]
    /\ legacy \in SUBSET {q \in Projects : status[q] = "live"}
    /\ file \in [Projects -> {0, root}]
    /\ \A q \in Projects :
           /\ file[q] # 0 => status[q] = "live"
           /\ status[q] = "live" => q \in legacy \/ file[q] # 0
    /\ committed = {q \in Projects : file[q] # 0}
    /\ lock = NoValue
    /\ pc = [p \in Procs |-> "idle"]
    /\ op = [p \in Procs |-> "idle"]
    /\ target = [p \in Procs |-> NoValue]
    /\ kek = [p \in Procs |-> 0]
    /\ doc = [p \in Procs |-> EmptyDoc]
    /\ todo = [p \in Procs |-> {}]
    /\ badPrune = FALSE
    /\ badRemint = FALSE

Goto(p, phase) == pc' = [pc EXCEPT ![p] = phase]

Acquire(p) ==
    IF CrossProcessLock THEN lock = NoValue /\ lock' = p ELSE UNCHANGED lock
Release == IF CrossProcessLock THEN lock' = NoValue ELSE UNCHANGED lock

\* The operation returns, successfully or with an error. Locals are cleared.
Finish(p) ==
    /\ pc' = [pc EXCEPT ![p] = "idle"]
    /\ op' = [op EXCEPT ![p] = "idle"]
    /\ target' = [target EXCEPT ![p] = NoValue]
    /\ kek' = [kek EXCEPT ![p] = 0]
    /\ doc' = [doc EXCEPT ![p] = EmptyDoc]
    /\ todo' = [todo EXCEPT ![p] = {}]

\* Generate a fresh root key and set root:local-v1, overwriting any item.
Mint(p) ==
    /\ minted < MaxRoots
    /\ minted' = minted + 1
    /\ root' = minted + 1
    /\ rootPresent' = TRUE
    /\ kek' = [kek EXCEPT ![p] = minted + 1]
    /\ badRemint' = (badRemint \/ HasEntries(file))

Start(p, operation, project, phase) ==
    /\ pc[p] = "idle"
    /\ op' = [op EXCEPT ![p] = operation]
    /\ target' = [target EXCEPT ![p] = project]
    /\ Goto(p, phase)
    /\ UNCHANGED <<kek, doc, todo>>

-----------------------------------------------------------------------------
\* save_wrapped_entry, shared by store and lazy migration.

\* The root is read before the lock because the read can raise a dialog.
SaveRoot(p) ==
    /\ pc[p] = "saveRoot"
    /\ kek' = [kek EXCEPT ![p] = RootRead]
    /\ Goto(p, "saveLock")
    /\ UNCHANGED <<keyState, lock, op, target, doc, todo>>

SaveLock(p) ==
    /\ pc[p] = "saveLock"
    /\ Acquire(p)
    /\ Goto(p, "saveRead")
    /\ UNCHANGED <<keyState, op, target, kek, doc, todo>>

\* Lazy migration keeps an entry another writer saved first.
SaveRead(p) ==
    /\ pc[p] = "saveRead"
    /\ IF op[p] = "load" /\ file[target[p]] # 0
       THEN /\ Release /\ Finish(p) /\ UNCHANGED keyState
       ELSE /\ doc' = [doc EXCEPT ![p] = file]
            /\ Goto(p, IF kek[p] # 0 THEN "saveWrite" ELSE "saveReroot")
            /\ UNCHANGED <<keyState, lock, op, target, kek, todo>>

\* Only a root found absent before the lock is read again under it.
SaveReroot(p) ==
    /\ pc[p] = "saveReroot"
    /\ IF RootRead # 0
       THEN /\ kek' = [kek EXCEPT ![p] = RootRead]
            /\ Goto(p, "saveWrite")
            /\ UNCHANGED <<keyState, lock, op, target, doc, todo>>
       ELSE IF HasEntries(doc[p])
            THEN /\ Release /\ Finish(p) /\ UNCHANGED keyState
            ELSE /\ Goto(p, "saveMint")
                 /\ UNCHANGED <<keyState, lock, op, target, kek, doc, todo>>

SaveMint(p) ==
    /\ pc[p] = "saveMint"
    /\ Mint(p)
    /\ Goto(p, "saveWrite")
    /\ UNCHANGED <<legacy, file, status, committed, badPrune, lock, op, target, doc, todo>>

SaveWrite(p) ==
    /\ pc[p] = "saveWrite"
    /\ file' = [doc[p] EXCEPT ![target[p]] = kek[p]]
    /\ committed' = committed \cup {target[p]}
    /\ status' = IF op[p] = "store" THEN [status EXCEPT ![target[p]] = "live"] ELSE status
    /\ Release
    /\ Finish(p)
    /\ UNCHANGED <<root, rootPresent, minted, legacy, badPrune, badRemint>>

-----------------------------------------------------------------------------
\* store_master_key for a new vault. Vault identities are fresh, so no two
\* processes store the same one.
BeginStore(p, q) ==
    /\ status[q] = "absent"
    /\ \A other \in Procs : ~(op[other] = "store" /\ target[other] = q)
    /\ Start(p, "store", q, "saveRoot")
    /\ UNCHANGED <<keyState, lock>>

\* load_master_key: a wrapped entry is unwrapped without writing anything.
BeginLoad(p, q) ==
    /\ status[q] = "live"
    /\ Start(p, "load", q, "loadRead")
    /\ UNCHANGED <<keyState, lock>>

LoadRead(p) ==
    /\ pc[p] = "loadRead"
    /\ IF file[target[p]] # 0
       THEN Finish(p)
       ELSE /\ Goto(p, "loadLegacy")
            /\ UNCHANGED <<op, target, kek, doc, todo>>
    /\ UNCHANGED <<keyState, lock>>

LoadLegacy(p) ==
    /\ pc[p] = "loadLegacy"
    /\ IF target[p] \in legacy
       THEN /\ Goto(p, "saveRoot")
            /\ UNCHANGED <<op, target, kek, doc, todo>>
       ELSE Finish(p)
    /\ UNCHANGED <<keyState, lock>>

-----------------------------------------------------------------------------
\* migrate_legacy_keys over every live vault.
BeginMigrate(p) ==
    /\ Start(p, "migrate", NoValue, "migRead")
    /\ UNCHANGED <<keyState, lock>>

\* Lockless snapshot of the vaults that still lack a wrapped entry.
MigRead(p) ==
    /\ pc[p] = "migRead"
    /\ LET pending == {q \in Projects : status[q] = "live" /\ file[q] = 0} IN
       IF pending = {}
       THEN Finish(p)
       ELSE /\ todo' = [todo EXCEPT ![p] = pending]
            /\ Goto(p, "migRoot")
            /\ UNCHANGED <<op, target, kek, doc>>
    /\ UNCHANGED <<keyState, lock>>

\* load_or_create_root_kek: read outside the lock, create only under it.
MigRoot(p) ==
    /\ pc[p] = "migRoot"
    /\ IF RootRead # 0
       THEN /\ kek' = [kek EXCEPT ![p] = RootRead]
            /\ Goto(p, "migLegacy")
       ELSE /\ Goto(p, "migLock")
            /\ UNCHANGED kek
    /\ UNCHANGED <<keyState, lock, op, target, doc, todo>>

MigLock(p) ==
    /\ pc[p] = "migLock"
    /\ Acquire(p)
    /\ Goto(p, "migDoc")
    /\ UNCHANGED <<keyState, op, target, kek, doc, todo>>

MigDoc(p) ==
    /\ pc[p] = "migDoc"
    /\ doc' = [doc EXCEPT ![p] = file]
    /\ Goto(p, "migReroot")
    /\ UNCHANGED <<keyState, lock, op, target, kek, todo>>

MigReroot(p) ==
    /\ pc[p] = "migReroot"
    /\ IF RootRead # 0
       THEN /\ kek' = [kek EXCEPT ![p] = RootRead]
            /\ Release
            /\ Goto(p, "migLegacy")
            /\ UNCHANGED <<keyState, op, target, doc, todo>>
       ELSE IF HasEntries(doc[p])
            THEN /\ Release /\ Finish(p) /\ UNCHANGED keyState
            ELSE /\ Goto(p, "migMint")
                 /\ UNCHANGED <<keyState, lock, op, target, kek, doc, todo>>

MigMint(p) ==
    /\ pc[p] = "migMint"
    /\ Mint(p)
    /\ Release
    /\ Goto(p, "migLegacy")
    /\ UNCHANGED <<legacy, file, status, committed, badPrune, op, target, doc, todo>>

\* Legacy reads can raise dialogs, so they run outside the lock.
MigLegacy(p) ==
    /\ pc[p] = "migLegacy"
    /\ IF todo[p] = {}
       THEN Finish(p)
       ELSE \E q \in todo[p] :
                /\ todo' = [todo EXCEPT ![p] = @ \ {q}]
                /\ IF q \in legacy
                   THEN /\ target' = [target EXCEPT ![p] = q]
                        /\ Goto(p, "migLock2")
                   ELSE UNCHANGED <<pc, target>>
                /\ UNCHANGED <<op, kek, doc>>
    /\ UNCHANGED <<keyState, lock>>

MigLock2(p) ==
    /\ pc[p] = "migLock2"
    /\ Acquire(p)
    /\ Goto(p, "migRead2")
    /\ UNCHANGED <<keyState, op, target, kek, doc, todo>>

\* migrate_one keeps an entry another writer saved first.
MigRead2(p) ==
    /\ pc[p] = "migRead2"
    /\ IF file[target[p]] # 0
       THEN /\ Release
            /\ target' = [target EXCEPT ![p] = NoValue]
            /\ Goto(p, "migLegacy")
            /\ UNCHANGED doc
       ELSE /\ doc' = [doc EXCEPT ![p] = file]
            /\ Goto(p, "migWrite")
            /\ UNCHANGED <<lock, target>>
    /\ UNCHANGED <<keyState, op, kek, todo>>

MigWrite(p) ==
    /\ pc[p] = "migWrite"
    /\ file' = [doc[p] EXCEPT ![target[p]] = kek[p]]
    /\ committed' = committed \cup {target[p]}
    /\ Release
    /\ target' = [target EXCEPT ![p] = NoValue]
    /\ Goto(p, "migLegacy")
    /\ UNCHANGED <<root, rootPresent, minted, legacy, status, badPrune, badRemint,
                   op, kek, doc, todo>>

-----------------------------------------------------------------------------
\* delete_master_key when a vault is deleted.
BeginDelete(p, q) ==
    /\ status[q] = "live"
    /\ status' = [status EXCEPT ![q] = "deleted"]
    /\ Start(p, "delete", q, "delLock")
    /\ UNCHANGED <<root, rootPresent, minted, legacy, file, committed, badPrune, badRemint, lock>>

DelLock(p) ==
    /\ pc[p] = "delLock"
    /\ Acquire(p)
    /\ Goto(p, "delRead")
    /\ UNCHANGED <<keyState, op, target, kek, doc, todo>>

DelRead(p) ==
    /\ pc[p] = "delRead"
    /\ IF file[target[p]] # 0
       THEN /\ doc' = [doc EXCEPT ![p] = file]
            /\ Goto(p, "delWrite")
            /\ UNCHANGED lock
       ELSE /\ Release
            /\ Goto(p, "delLegacy")
            /\ UNCHANGED doc
    /\ UNCHANGED <<keyState, op, target, kek, todo>>

DelWrite(p) ==
    /\ pc[p] = "delWrite"
    /\ file' = [doc[p] EXCEPT ![target[p]] = 0]
    /\ committed' = committed \ {target[p]}
    /\ Release
    /\ Goto(p, "delLegacy")
    /\ UNCHANGED <<root, rootPresent, minted, legacy, status, badPrune, badRemint,
                   op, target, kek, doc, todo>>

\* Legacy deletes can raise dialogs, so they run outside the lock.
DelLegacy(p) ==
    /\ pc[p] = "delLegacy"
    /\ legacy' = legacy \ {target[p]}
    /\ Finish(p)
    /\ UNCHANGED <<root, rootPresent, minted, file, status, committed, badPrune, badRemint, lock>>

-----------------------------------------------------------------------------
\* prune_verified_legacy_keys (not a dry run).
BeginPrune(p) ==
    /\ Start(p, "prune", NoValue, "prunePeek")
    /\ UNCHANGED <<keyState, lock>>

PrunePeek(p) ==
    /\ pc[p] = "prunePeek"
    /\ IF HasEntries(file)
       THEN /\ Goto(p, "pruneRoot")
            /\ UNCHANGED <<op, target, kek, doc, todo>>
       ELSE Finish(p)
    /\ UNCHANGED <<keyState, lock>>

PruneRoot(p) ==
    /\ pc[p] = "pruneRoot"
    /\ IF RootRead = 0
       THEN Finish(p)
       ELSE /\ kek' = [kek EXCEPT ![p] = RootRead]
            /\ Goto(p, "pruneLock")
            /\ UNCHANGED <<op, target, doc, todo>>
    /\ UNCHANGED <<keyState, lock>>

PruneLock(p) ==
    /\ pc[p] = "pruneLock"
    /\ Acquire(p)
    /\ Goto(p, "pruneRead")
    /\ UNCHANGED <<keyState, op, target, kek, doc, todo>>

PruneRead(p) ==
    /\ pc[p] = "pruneRead"
    /\ doc' = [doc EXCEPT ![p] = file]
    /\ todo' = [todo EXCEPT ![p] = {q \in Projects : file[q] # 0}]
    /\ Goto(p, "pruneLoop")
    /\ UNCHANGED <<keyState, lock, op, target, kek>>

\* Each verified entry is checked against the root read before the lock.
PruneLoop(p) ==
    /\ pc[p] = "pruneLoop"
    /\ IF todo[p] = {}
       THEN /\ Release /\ Finish(p) /\ UNCHANGED keyState
       ELSE /\ \E q \in todo[p] :
                   /\ todo' = [todo EXCEPT ![p] = @ \ {q}]
                   /\ IF doc[p][q] = kek[p]
                      THEN /\ legacy' = legacy \ {q}
                           /\ badPrune' = (badPrune \/ ~(file[q] # 0 /\ file[q] = root))
                      ELSE UNCHANGED <<legacy, badPrune>>
            /\ UNCHANGED <<root, rootPresent, minted, file, status, committed, badRemint,
                           lock, pc, op, target, kek, doc>>

-----------------------------------------------------------------------------
\* The user or another tool deletes root:local-v1.
RootLoss ==
    /\ ExternalRootLoss
    /\ rootPresent
    /\ rootPresent' = FALSE
    /\ UNCHANGED <<root, minted, legacy, file, status, committed, badPrune, badRemint,
                   lock, locals>>

Begin(p, operation, q) ==
    CASE operation = "store" -> BeginStore(p, q)
      [] operation = "load" -> BeginLoad(p, q)
      [] operation = "delete" -> BeginDelete(p, q)
      [] operation = "migrate" -> BeginMigrate(p)
      [] operation = "prune" -> BeginPrune(p)
      [] OTHER -> FALSE

Step(p) ==
    \/ SaveRoot(p) \/ SaveLock(p) \/ SaveRead(p) \/ SaveReroot(p)
    \/ SaveMint(p) \/ SaveWrite(p)
    \/ LoadRead(p) \/ LoadLegacy(p)
    \/ MigRead(p) \/ MigRoot(p) \/ MigLock(p) \/ MigDoc(p) \/ MigReroot(p)
    \/ MigMint(p) \/ MigLegacy(p) \/ MigLock2(p) \/ MigRead2(p) \/ MigWrite(p)
    \/ DelLock(p) \/ DelRead(p) \/ DelWrite(p) \/ DelLegacy(p)
    \/ PrunePeek(p) \/ PruneRoot(p) \/ PruneLock(p) \/ PruneRead(p) \/ PruneLoop(p)

Next ==
    \/ \E p \in Procs :
           \/ \E q \in Projects : BeginStore(p, q) \/ BeginLoad(p, q) \/ BeginDelete(p, q)
           \/ BeginMigrate(p) \/ BeginPrune(p)
           \/ Step(p)
    \/ RootLoss

Spec == Init /\ [][Next]_vars

-----------------------------------------------------------------------------
TypeInvariant ==
    /\ root \in RootIds /\ rootPresent \in BOOLEAN /\ minted \in RootIds
    /\ rootPresent => root # 0
    /\ legacy \subseteq Projects
    /\ file \in [Projects -> RootIds]
    /\ status \in [Projects -> VaultStates]
    /\ lock \in Procs \cup {NoValue}
    /\ pc \in [Procs -> Phases]
    /\ op \in [Procs -> Ops]
    /\ target \in [Procs -> Projects \cup {NoValue}]
    /\ kek \in [Procs -> RootIds]
    /\ doc \in [Procs -> [Projects -> RootIds]]
    /\ todo \in [Procs -> SUBSET Projects]
    /\ committed \subseteq Projects
    /\ badPrune \in BOOLEAN /\ badRemint \in BOOLEAN

\* Every live vault keeps a legacy item or an entry wrapped under the root
\* that root:local-v1 last held. An item missing since startup can be
\* restored, so its entries still count.
KeyRecoverable ==
    \A q \in Projects :
        status[q] = "live" => q \in legacy \/ (file[q] # 0 /\ file[q] = root)

NoSilentRootRemint == ~badRemint

PruneSafety == ~badPrune

\* A finished write is never undone by a concurrent writer's stale copy.
NoLostWrappedEntry == \A q \in committed : file[q] # 0

\* Every entry, including a deleted vault's stale entry, unwraps under one root.
SingleRootFile == \A q \in Projects : file[q] \in {0, root}

LockExclusive ==
    /\ lock # NoValue => pc[lock] \in LockedPhases
    /\ CrossProcessLock => \A p \in Procs : pc[p] \in LockedPhases => lock = p

\* The bound on fresh root keys never disables a mint.
RootBoundSufficient == \A p \in Procs : pc[p] \in MintPhases => minted < MaxRoots

=============================================================================
