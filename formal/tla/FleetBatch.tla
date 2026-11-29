------------------------------ MODULE FleetBatch ------------------------------
\* Fleet batch verbs chained by `locket migrate --fleet`:
\*   unlock --all -> policy setup --fleet -> fleet verify -> archive --fleet
\* (docs/superpowers/plans/2026-11-28-finish-fleet-migration-plan.md, WP7 and
\* D1-D7; crates/locket-cli/src/commands/fleet/{migrate,setup,verify,archive}.rs
\* and the archive path in commands/secrets/import.rs, as fixed on
\* t3/fix-run-audit-races at a61a4129, plus the compensating ENV_ARCHIVE
\* rollback row merged for 0.3.21 and the two-phase PENDING/terminal rows of
\* fix/run-audit-integrity).
\* `keychain migrate` and `unlock --all` are one abstract step that succeeds or
\* is declined. Each standalone verb behaves as its step in the chain.
\*
\* Two projects, each with one dev file (runnable locally) and one prod file
\* (never run locally; D2 readiness by key presence).
\*
\* "Writes" means policy files and approvals, env-file moves, and ENV_ARCHIVE
\* rows. RUN_POLICY evidence from `fleet verify` is not a write here: verify
\* needs no confirmation and runs unattended (D1, D7).
EXTENDS Naturals, FiniteSets

CONSTANTS
    Projects,
    SetupCanFail,     \* save_and_approve_policies can fail for a project
    VerifyCanFail,    \* a verification run can fail, error, or time out
    ArchiveCanFail,   \* import_and_archive_if_matching can return an error
    ArchiveRowCanFail,    \* an ENV_ARCHIVE append (PENDING or SUCCESS) can fail
    ArchiveUnlinkCanFail,    \* the copy can fail, or the source can change or fail to unlink
    ArchiveRollbackCanFail,  \* the terminal FAILED rolled_back append can fail
    ArchiveCanStop,          \* Locket can stop right after the PENDING row
    ArchiveReplyCanLose      \* a committed SUCCESS append's reply can be lost

Profiles == {"dev", "prod"}
Files == Projects \X Profiles
ProjectOf(f) == f[1]
ProfileOf(f) == f[2]
\* profile_runnable_locally
Runnable(prof) == prof = "dev"

Steps == {"unlock", "setup", "verify", "archive"}
Order == [unlock |-> 1, setup |-> 2, verify |-> 3, archive |-> 4]
Phases == {"unlock", "setup", "setup_review", "setup_apply", "verify", "verify_run",
           "archive", "archive_review", "archive_apply", "done", "stopped"}
StopReasons == {"none", "declined", "nontty", "setup_error", "interrupted"}
RunOutcomes == {"none", "passed", "failed", "interrupted"}
ArchiveOutcomes == {"none", "archived", "skipped", "failed"}
ReadyBy == {"none", "verified_run", "keys"}

VARIABLES
    tty,            \* a human can confirm at this terminal
    withoutVerify,  \* projects named with --without-verify
    valuesMatch,    \* every key in the file is new or matches the vault
    keysPresent,    \* every key name of the file is in its target profile
    detectable,     \* command detection proposes a policy
    hasPolicy, approved, approved0, hasPolicy0,
    humanConfirmed, \* ghost: projects in an interactively confirmed review
    phase, stopReason, stoppedAt, started,
    setupPlan, setupLeft, setupFailed,
    verifyPlan, verifyLeft, verifyOutcome, runs,
    readyBy,
    archivePlan, archiveLeft, archiveConfirmed, archiveOutcome,
    onDisk,
    envArchiveRows,  \* files with an ENV_ARCHIVE PENDING row
    rolledBackRows,  \* files whose PENDING row is followed by a FAILED rolled_back row
    successRows      \* files whose PENDING row is followed by a SUCCESS row

vars == <<tty, withoutVerify, valuesMatch, keysPresent, detectable, hasPolicy, approved,
          approved0, hasPolicy0, humanConfirmed, phase, stopReason, stoppedAt, started,
          setupPlan, setupLeft, setupFailed, verifyPlan, verifyLeft, verifyOutcome, runs, readyBy,
          archivePlan, archiveLeft, archiveConfirmed, archiveOutcome, onDisk, envArchiveRows,
          rolledBackRows, successRows>>

inputs == <<tty, withoutVerify, valuesMatch, keysPresent, detectable, approved0, hasPolicy0>>

FilesOf(p) == {f \in Files : ProjectOf(f) = p}

Init ==
    /\ tty \in BOOLEAN
    /\ withoutVerify \in SUBSET Projects
    /\ valuesMatch \in [Files -> BOOLEAN]
    /\ keysPresent \in [Files -> BOOLEAN]
    /\ detectable \in [Projects -> BOOLEAN]
    \* A project either needs a policy or already has an approved one.
    /\ hasPolicy \in [Projects -> BOOLEAN]
    /\ approved = hasPolicy
    /\ approved0 = approved
    /\ hasPolicy0 = hasPolicy
    /\ humanConfirmed = {p \in Projects : approved[p]}
    /\ phase = "unlock"
    /\ stopReason = "none"
    /\ stoppedAt = "none"
    /\ started = {}
    /\ setupPlan = {} /\ setupLeft = {} /\ setupFailed = {}
    /\ verifyPlan = {} /\ verifyLeft = {}
    /\ verifyOutcome = [p \in Projects |-> "none"]
    /\ runs = {}
    \* D2: a file of a profile that never runs locally is ready by key presence.
    /\ readyBy = [f \in Files |->
                    IF ~Runnable(ProfileOf(f)) /\ keysPresent[f] THEN "keys" ELSE "none"]
    /\ archivePlan = {} /\ archiveLeft = {}
    /\ archiveConfirmed = FALSE
    /\ archiveOutcome = [f \in Files |-> "none"]
    /\ onDisk = Files
    /\ envArchiveRows = {}
    /\ rolledBackRows = {}
    /\ successRows = {}

Stop(reason, step) ==
    /\ phase' = "stopped"
    /\ stopReason' = reason
    /\ stoppedAt' = step

\* ---- unlock --all (with keychain migrate) ----
Unlock(ok) ==
    /\ phase = "unlock"
    /\ started' = started \cup {"unlock"}
    /\ IF ok
       THEN /\ phase' = "setup"
            /\ UNCHANGED <<stopReason, stoppedAt>>
       ELSE Stop("declined", "unlock")
    /\ UNCHANGED <<inputs, hasPolicy, approved, humanConfirmed, setupPlan, setupLeft, setupFailed,
                   verifyPlan, verifyLeft, verifyOutcome, runs, readyBy, archivePlan,
                   archiveLeft, archiveConfirmed, archiveOutcome, onDisk, envArchiveRows,
                   rolledBackRows, successRows>>

\* ---- policy setup --fleet ----
\* plan_policy_setup: needs_policy projects with env files on disk and a detected command.
SetupPlanOf == {p \in Projects : ~hasPolicy[p] /\ FilesOf(p) \cap onDisk # {} /\ detectable[p]}

SetupStart ==
    /\ phase = "setup"
    /\ started' = started \cup {"setup"}
    /\ setupPlan' = SetupPlanOf
    /\ phase' = IF SetupPlanOf = {} THEN "verify" ELSE "setup_review"
    /\ UNCHANGED <<inputs, hasPolicy, approved, humanConfirmed, stopReason, stoppedAt,
                   setupLeft, setupFailed, verifyPlan, verifyLeft, verifyOutcome, runs, readyBy,
                   archivePlan, archiveLeft, archiveConfirmed, archiveOutcome, onDisk,
                   envArchiveRows, rolledBackRows, successRows>>

\* Review: a non-TTY run writes nothing. Otherwise the human may skip projects
\* and then types the approval phrase (three tries) or declines.
SetupNonTty ==
    /\ phase = "setup_review"
    /\ ~tty
    /\ Stop("nontty", "setup")
    /\ UNCHANGED <<inputs, hasPolicy, approved, humanConfirmed, started, setupPlan,
                   setupLeft, setupFailed, verifyPlan, verifyLeft, verifyOutcome, runs, readyBy,
                   archivePlan, archiveLeft, archiveConfirmed, archiveOutcome, onDisk,
                   envArchiveRows, rolledBackRows, successRows>>

SetupReview(skipped, confirmed) ==
    /\ phase = "setup_review"
    /\ tty
    /\ IF confirmed /\ setupPlan \ skipped # {}
       THEN /\ humanConfirmed' = humanConfirmed \cup (setupPlan \ skipped)
            /\ setupLeft' = setupPlan \ skipped
            /\ phase' = "setup_apply"
            /\ UNCHANGED <<stopReason, stoppedAt>>
       \* Every project skipped, or the phrase never matched.
       ELSE /\ Stop("declined", "setup")
            /\ UNCHANGED <<humanConfirmed, setupLeft>>
    /\ UNCHANGED <<inputs, hasPolicy, approved, started, setupPlan, setupFailed, verifyPlan,
                   verifyLeft,
                   verifyOutcome, runs, readyBy, archivePlan, archiveLeft, archiveConfirmed,
                   archiveOutcome, onDisk, envArchiveRows, rolledBackRows, successRows>>

\* save_and_approve_policies per confirmed project. A failure is recorded and
\* the remaining projects are still tried; once every confirmed project has been
\* tried, any failure stops the chain (setup exits 1, so migrate stops).
SetupApply(p, ok) ==
    /\ phase = "setup_apply"
    /\ p \in setupLeft
    /\ ok \/ SetupCanFail
    /\ hasPolicy' = IF ok THEN [hasPolicy EXCEPT ![p] = TRUE] ELSE hasPolicy
    /\ approved' = IF ok THEN [approved EXCEPT ![p] = TRUE] ELSE approved
    /\ setupLeft' = setupLeft \ {p}
    /\ setupFailed' = IF ok THEN setupFailed ELSE setupFailed \cup {p}
    /\ IF setupLeft = {p} /\ setupFailed' # {}
       THEN Stop("setup_error", "setup")
       ELSE /\ phase' = IF setupLeft = {p} THEN "verify" ELSE "setup_apply"
            /\ UNCHANGED <<stopReason, stoppedAt>>
    /\ UNCHANGED <<inputs, humanConfirmed, started, setupPlan, verifyPlan, verifyLeft,
                   verifyOutcome, runs, readyBy, archivePlan, archiveLeft, archiveConfirmed,
                   archiveOutcome, onDisk, envArchiveRows, rolledBackRows, successRows>>

\* ---- fleet verify ----
\* plan_fleet_verify: one run per staged project and runnable profile whose
\* file is not ready, has every key in its profile, and has an approved policy
\* that runs under that profile.
VerifyPlanOf == {p \in Projects :
                    /\ approved[p]
                    /\ <<p, "dev">> \in onDisk
                    /\ readyBy[<<p, "dev">>] = "none"
                    /\ keysPresent[<<p, "dev">>]}

VerifyStart ==
    /\ phase = "verify"
    /\ started' = started \cup {"verify"}
    /\ verifyPlan' = VerifyPlanOf
    /\ verifyLeft' = VerifyPlanOf
    /\ phase' = "verify_run"
    /\ UNCHANGED <<inputs, hasPolicy, approved, humanConfirmed, stopReason, stoppedAt,
                   setupPlan, setupLeft, setupFailed, verifyOutcome, runs, readyBy, archivePlan,
                   archiveLeft, archiveConfirmed, archiveOutcome, onDisk, envArchiveRows,
                   rolledBackRows, successRows>>

\* verify_one under the run's own profile. A passed run writes RUN_POLICY
\* SUCCESS for <<project, profile>>; status --fleet counts it per profile_id
\* (WP1), so only files of that profile become ready. A failure, error or
\* timeout is recorded and the batch goes on; only a Ctrl-C aborts it.
VerifyRun(p, result) ==
    /\ phase = "verify_run"
    /\ p \in verifyLeft
    /\ result \in {"passed", "interrupted"} \/ (VerifyCanFail /\ result = "failed")
    /\ verifyOutcome' = [verifyOutcome EXCEPT ![p] = result]
    /\ verifyLeft' = verifyLeft \ {p}
    /\ LET prof == "dev" IN
       IF result = "passed"
       THEN /\ runs' = runs \cup {<<p, prof>>}
            /\ readyBy' = [f \in Files |->
                            IF ProjectOf(f) = p /\ ProfileOf(f) = prof /\ Runnable(prof)
                            THEN "verified_run" ELSE readyBy[f]]
       ELSE UNCHANGED <<runs, readyBy>>
    /\ IF result = "interrupted"
       THEN Stop("interrupted", "verify")
       ELSE /\ phase' = IF verifyLeft = {p} THEN "archive" ELSE "verify_run"
            /\ UNCHANGED <<stopReason, stoppedAt>>
    /\ UNCHANGED <<inputs, hasPolicy, approved, humanConfirmed, started, setupPlan,
                   setupLeft, setupFailed, verifyPlan, archivePlan, archiveLeft, archiveConfirmed,
                   archiveOutcome, onDisk, envArchiveRows, rolledBackRows, successRows>>

VerifyEmpty ==
    /\ phase = "verify_run"
    /\ verifyLeft = {}
    /\ verifyPlan = {}
    /\ phase' = "archive"
    /\ UNCHANGED <<inputs, hasPolicy, approved, humanConfirmed, stopReason, stoppedAt, started,
                   setupPlan, setupLeft, setupFailed, verifyPlan, verifyLeft, verifyOutcome, runs, readyBy,
                   archivePlan, archiveLeft, archiveConfirmed, archiveOutcome, onDisk,
                   envArchiveRows, rolledBackRows, successRows>>

\* ---- archive --fleet ----
\* plan_fleet_archive: a file is a target when it is ready, or when its own
\* project was named with --without-verify (D6).
ArchivePlanOf == {f \in onDisk : readyBy[f] # "none" \/ ProjectOf(f) \in withoutVerify}

ArchiveStart ==
    /\ phase = "archive"
    /\ started' = started \cup {"archive"}
    /\ archivePlan' = ArchivePlanOf
    /\ phase' = IF ArchivePlanOf = {} THEN "done" ELSE "archive_review"
    /\ UNCHANGED <<inputs, hasPolicy, approved, humanConfirmed, stopReason, stoppedAt,
                   setupPlan, setupLeft, setupFailed, verifyPlan, verifyLeft, verifyOutcome, runs, readyBy,
                   archiveLeft, archiveConfirmed, archiveOutcome, onDisk, envArchiveRows,
                   rolledBackRows, successRows>>

ArchiveNonTty ==
    /\ phase = "archive_review"
    /\ ~tty
    /\ Stop("nontty", "archive")
    /\ UNCHANGED <<inputs, hasPolicy, approved, humanConfirmed, started, setupPlan, setupLeft, setupFailed,
                   verifyPlan, verifyLeft, verifyOutcome, runs, readyBy, archivePlan,
                   archiveLeft, archiveConfirmed, archiveOutcome, onDisk, envArchiveRows,
                   rolledBackRows, successRows>>

ArchiveReview(confirmed) ==
    /\ phase = "archive_review"
    /\ tty
    /\ IF confirmed
       THEN /\ archiveConfirmed' = TRUE
            /\ archiveLeft' = archivePlan
            /\ phase' = "archive_apply"
            /\ UNCHANGED <<stopReason, stoppedAt>>
       ELSE /\ Stop("declined", "archive")
            /\ UNCHANGED <<archiveConfirmed, archiveLeft>>
    /\ UNCHANGED <<inputs, hasPolicy, approved, humanConfirmed, started, setupPlan, setupLeft, setupFailed,
                   verifyPlan, verifyLeft, verifyOutcome, runs, readyBy, archivePlan,
                   archiveOutcome, onDisk, envArchiveRows, rolledBackRows, successRows>>

\* archive_one -> import_and_archive_if_matching (--archive-if-matching): a value
\* mismatch is skipped and reported, never forced, even with --without-verify.
\* finalize_archive_action acquires the row writer and appends an ENV_ARCHIVE
\* PENDING row before anything moves; a failed append moves nothing. It then
\* copies the source into the archive, re-checks the source and unlinks it,
\* and only then appends the SUCCESS row. A failed copy, a changed source or a
\* failed unlink deletes the copy, leaves the source, and ends the operation
\* with a FAILED rolled_back row. A failed SUCCESS append puts the source back
\* (the restore is assumed to succeed) and leaves the operation PENDING. A
\* SUCCESS append that committed but whose reply was lost (replyLost) looks
\* like a failure to the CLI, which reads the operation's audit state before
\* restoring: SUCCESS stands, so it keeps the archive and reports it archived.
\* Locket can also stop right after the PENDING row (stopped).
ArchiveOne(f, importOk, rowOk, stopped, unlinkOk, rollbackOk, successOk, replyLost) ==
    /\ phase = "archive_apply"
    /\ f \in archiveLeft
    /\ importOk \/ ArchiveCanFail
    /\ rowOk \/ ArchiveRowCanFail
    /\ ~stopped \/ ArchiveCanStop
    /\ unlinkOk \/ ArchiveUnlinkCanFail
    /\ rollbackOk \/ ArchiveRollbackCanFail
    /\ successOk \/ ArchiveRowCanFail
    /\ ~replyLost \/ (ArchiveReplyCanLose /\ successOk)
    /\ archiveLeft' = archiveLeft \ {f}
    /\ CASE ~importOk ->
              /\ archiveOutcome' = [archiveOutcome EXCEPT ![f] = "failed"]
              /\ UNCHANGED <<onDisk, envArchiveRows, rolledBackRows, successRows>>
         [] ~valuesMatch[f] ->
              /\ archiveOutcome' = [archiveOutcome EXCEPT ![f] = "skipped"]
              /\ UNCHANGED <<onDisk, envArchiveRows, rolledBackRows, successRows>>
         [] ~rowOk ->
              /\ archiveOutcome' = [archiveOutcome EXCEPT ![f] = "failed"]
              /\ UNCHANGED <<onDisk, envArchiveRows, rolledBackRows, successRows>>
         [] stopped \/ ~successOk ->
              /\ archiveOutcome' = [archiveOutcome EXCEPT ![f] = "failed"]
              /\ envArchiveRows' = envArchiveRows \cup {f}
              /\ UNCHANGED <<onDisk, rolledBackRows, successRows>>
         [] ~unlinkOk ->
              /\ archiveOutcome' = [archiveOutcome EXCEPT ![f] = "failed"]
              /\ envArchiveRows' = envArchiveRows \cup {f}
              /\ rolledBackRows' = IF rollbackOk THEN rolledBackRows \cup {f} ELSE rolledBackRows
              /\ UNCHANGED <<onDisk, successRows>>
         [] replyLost ->
              \* audit_operation_state reads Succeeded: reconciled, not restored.
              /\ archiveOutcome' = [archiveOutcome EXCEPT ![f] = "archived"]
              /\ onDisk' = onDisk \ {f}
              /\ envArchiveRows' = envArchiveRows \cup {f}
              /\ successRows' = successRows \cup {f}
              /\ UNCHANGED rolledBackRows
         [] OTHER ->
              /\ archiveOutcome' = [archiveOutcome EXCEPT ![f] = "archived"]
              /\ onDisk' = onDisk \ {f}
              /\ envArchiveRows' = envArchiveRows \cup {f}
              /\ successRows' = successRows \cup {f}
              /\ UNCHANGED rolledBackRows
    /\ phase' = IF archiveLeft = {f} THEN "done" ELSE "archive_apply"
    /\ UNCHANGED <<inputs, hasPolicy, approved, humanConfirmed, stopReason, stoppedAt, started,
                   setupPlan, setupLeft, setupFailed, verifyPlan, verifyLeft, verifyOutcome,
                   runs, readyBy, archivePlan, archiveConfirmed>>

Next ==
    \/ \E ok \in BOOLEAN : Unlock(ok)
    \/ SetupStart \/ SetupNonTty
    \/ \E skipped \in SUBSET Projects, confirmed \in BOOLEAN :
          skipped \subseteq setupPlan /\ SetupReview(skipped, confirmed)
    \/ \E p \in Projects, ok \in BOOLEAN : SetupApply(p, ok)
    \/ VerifyStart \/ VerifyEmpty
    \/ \E p \in Projects, result \in RunOutcomes \ {"none"} : VerifyRun(p, result)
    \/ ArchiveStart \/ ArchiveNonTty
    \/ \E confirmed \in BOOLEAN : ArchiveReview(confirmed)
    \/ \E f \in Files, importOk, rowOk, stopped, unlinkOk, rollbackOk, successOk, replyLost
            \in BOOLEAN :
          ArchiveOne(f, importOk, rowOk, stopped, unlinkOk, rollbackOk, successOk, replyLost)

Spec == Init /\ [][Next]_vars

-----------------------------------------------------------------------------
TypeInvariant ==
    /\ tty \in BOOLEAN
    /\ withoutVerify \subseteq Projects
    /\ valuesMatch \in [Files -> BOOLEAN]
    /\ keysPresent \in [Files -> BOOLEAN]
    /\ detectable \in [Projects -> BOOLEAN]
    /\ hasPolicy \in [Projects -> BOOLEAN] /\ approved \in [Projects -> BOOLEAN]
    /\ humanConfirmed \subseteq Projects
    /\ phase \in Phases
    /\ stopReason \in StopReasons
    /\ stoppedAt \in Steps \cup {"none"}
    /\ started \subseteq Steps
    /\ setupPlan \subseteq Projects /\ setupLeft \subseteq setupPlan
    /\ setupFailed \subseteq setupPlan
    /\ verifyPlan \subseteq Projects /\ verifyLeft \subseteq verifyPlan
    /\ verifyOutcome \in [Projects -> RunOutcomes]
    /\ runs \subseteq Files
    /\ readyBy \in [Files -> ReadyBy]
    /\ archivePlan \subseteq Files /\ archiveLeft \subseteq archivePlan
    /\ archiveConfirmed \in BOOLEAN
    /\ archiveOutcome \in [Files -> ArchiveOutcomes]
    /\ onDisk \subseteq Files
    /\ envArchiveRows \subseteq Files
    /\ rolledBackRows \subseteq envArchiveRows
    /\ successRows \subseteq envArchiveRows
    /\ rolledBackRows \cap successRows = {}

\* Policies become approved only after an interactive human confirmation.
ApprovalRequiresHumanConfirmation ==
    /\ \A p \in Projects : approved[p] => p \in humanConfirmed
    /\ humanConfirmed # {p \in Projects : approved0[p]} => tty

\* A non-TTY run writes nothing.
NonTtyWritesNothing ==
    ~tty => /\ approved = approved0
            /\ hasPolicy = hasPolicy0
            /\ onDisk = Files
            /\ envArchiveRows = {}
            /\ rolledBackRows = {}

\* A dev verified run never makes a prod file ready; a verified-run readiness
\* always comes from a run under the file's own, locally runnable profile.
DevRunNeverReadiesProd ==
    \A f \in Files :
        /\ ProfileOf(f) = "prod" => readyBy[f] # "verified_run"
        /\ readyBy[f] = "verified_run" =>
              /\ Runnable(ProfileOf(f))
              /\ <<ProjectOf(f), ProfileOf(f)>> \in runs

\* A file is archived only if its values match and it is ready or its own
\* project was named with --without-verify. (The brief's "ready AND (match OR
\* --without-verify)" contradicts MismatchLeavesFile, D6 and WP7; see the report.)
ArchiveRequiresMatchAndReadiness ==
    \A f \in Files \ onDisk :
        /\ valuesMatch[f]
        /\ readyBy[f] # "none" \/ ProjectOf(f) \in withoutVerify

\* One project's --without-verify never covers another project's file.
WithoutVerifyIsPerProject ==
    \A f \in Files \ onDisk :
        readyBy[f] = "none" => ProjectOf(f) \in withoutVerify

\* A mismatch leaves the file in place.
MismatchLeavesFile == \A f \in Files : ~valuesMatch[f] => f \in onDisk

\* A decline stops the chain: no later step runs, and the declined step wrote nothing.
DeclineStopsChain ==
    stopReason # "none" =>
        /\ \A s \in started : Order[s] <= Order[stoppedAt]
        /\ (stopReason = "declined" /\ stoppedAt \in {"unlock", "setup"}) =>
              /\ approved = approved0 /\ hasPolicy = hasPolicy0
              /\ onDisk = Files /\ envArchiveRows = {}
        /\ (stopReason = "declined" /\ stoppedAt = "archive") =>
              /\ onDisk = Files /\ envArchiveRows = {}

\* Per-file archive is atomic with its ENV_ARCHIVE rows: a file is moved
\* exactly when its operation has a SUCCESS row, so a SUCCESS row never stands
\* while the source remains. A PENDING row without a terminal row (Locket
\* stopped, or the SUCCESS append failed) leaves the file in place and reads
\* as no archive.
ArchiveAtomicWithRow ==
    \A f \in Files :
        /\ (f \notin onDisk) <=> (f \in successRows)
        /\ (f \in envArchiveRows \ (successRows \cup rolledBackRows)) => f \in onDisk

\* The reported outcome agrees with the audit log: a file is reported archived
\* exactly when its operation has a SUCCESS row, a lost reply included.
ArchiveReportMatchesRows ==
    \A f \in Files : (archiveOutcome[f] = "archived") <=> (f \in successRows)

\* The batch survives partial failures: setup tries every confirmed project
\* before it stops, verify stops early only on a Ctrl-C, and a completed verify
\* or archive pass has an outcome for every planned item.
BatchSurvivesPartialFailure ==
    /\ stopReason = "setup_error" =>
          /\ setupLeft = {} /\ setupFailed # {}
          /\ \A p \in humanConfirmed \ setupFailed : approved[p]
    /\ stopReason = "interrupted" => \E p \in Projects : verifyOutcome[p] = "interrupted"
    /\ phase \in {"archive", "archive_review", "archive_apply", "done"} =>
          \A p \in verifyPlan : verifyOutcome[p] # "none"
    /\ (phase = "done" /\ archiveConfirmed) =>
          \A f \in archivePlan : archiveOutcome[f] # "none"
=============================================================================
