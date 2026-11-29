# Locket formal verification

Run from the repository root.

```sh
./scripts/formal-check.sh
./scripts/formal-trace-check.sh
```

The runner uses an installed JVM, the TLC jar, and the Lean version pinned in
[lean-toolchain](lean/lean-toolchain). Set `JAVA` or `TLA2TOOLS_JAR` to override
JVM or jar discovery. The default jar path is
`~/.local/share/tla2tools/tla2tools.jar`. The runner finds Lake on `PATH` or under
`~/.elan/bin`. The Lean package builds offline once the pinned toolchain is
installed and uses only the bundled standard library.

`./scripts/formal-trace-check.sh` runs live Rust tests in
[tla_trace_conformance.rs](../crates/locket-agent/tests/tla_trace_conformance.rs)
to emit concrete transition traces and replays observations against all thirteen
trace models. The runner builds the CLI offline for the Unix process-level tests and
uses Python 3 to locate the built executable.
The negative canary removes the audit row from a real secret mutation and
requires TLC to reject the first transition.

`./scripts/formal-check.sh` also checks nine expected invariant violations.
[MasterKeyWrappingUnlocked](tla/MasterKeyWrappingUnlocked.cfg) removes the
cross-process lock, and the check fails unless TLC reports a `KeyRecoverable`
violation. The three run-supervision canaries and five pairing configurations
with expected violations are described below.

| Trace model | Observed behavior |
| --- | --- |
| AgentUnlockGrantLifecycle | Project unlock, grant scope and revocation, expiry, and native session lock. |
| AgentAuthzProtocol | Verified unlock, dangerous-profile confirmation, audit rollback, and grant cleanup on lock. |
| AutomationClientAuth | Verified registration, signed prepare, invalid signature rejection, persistent nonce replay rejection, and revocation. |
| SecretLifecycleAuditChain | Audited writes, rotation, source and version selection, purge, and tombstones. |
| EgressProxyAndRedaction | The live broker rejects both a request without credentials and an authenticated request to a screened loopback destination. |
| TeamSyncAndAuditWitness | Signed team publications, recipient updates, and audit witness persistence. |
| BackupAndRecoveryLifecycle | Bundle export and import with audit and rollback observations. |
| SharedVaultIsolation | Independent unlock and lock state, and confirmed cross-vault secret copies. |
| SharedSecretLinks | Live link and usage RPCs, dual-vault reads, stale and locked-consumer deletion refusals, atomic cascade with consumer audits, and signed Team Sync export isolation. |
| AgentDaemonLifecycle | A competing worker fails while the primary PID and socket remain live. The primary removes its endpoint on shutdown. |
| McpAndDesktopBoundary | MCP env-file inspection returns a key name from a regular file and refuses an out-of-root symlink. |
| MasterKeyWrapping | The real `WrappedMasterKeyStore` over mock Keychain items creates the first root with a new vault, lazily migrates a legacy vault, prunes legacy items only after their wrapped copies unwrap, and deletes a vault. |
| RunSupervision | A SIGINT to the whole process group and one to Locket alone each end a supervised `locket run` with exactly one `RUN_POLICY FAILED ended_by=interrupt` row. |

`./scripts/kani-check.sh` runs bounded checks of crypto framing, single-bit
tag corruption on a fixed fixture, name and URI parsing, and ACL matching.
`./scripts/miri-check.sh` interprets the crypto, core, and scanner tests on
nightly. Both runners skip when their verifier is absent. Set `STRICT=1` to
make a missing verifier fail.

TLC state, Java temporary files, and the Lake build go into a disposable
directory under `/Volumes/Scratch/locket/tmp`. The runner builds a Scratch copy
of the Lean package, checks the original Lean sources for forbidden proof
declarations and placeholders, and treats TLC and Lean warnings as failures.

## TLA+ models

| Model | Generated states | Distinct states | Checked behavior | Rust counterpart |
| --- | ---: | ---: | --- | --- |
| [AgentUnlockGrantLifecycle](tla/AgentUnlockGrantLifecycle.tla) | 2,901,926 | 33,039 | Project and native-session lock, cache expiry, grant revocation and scope, IDE session registration and use, and bounded challenge issuance and single-use authentication. | [Unlock cache](../crates/locket-agent/src/state/unlock_cache.rs), [grants](../crates/locket-agent/src/state/grant.rs), [session lock](../crates/locket-agent/src/state/session_lock.rs), [server transitions](../crates/locket-agent/src/transport/server.rs), [IDE sessions](../crates/locket-agent/src/state/ide_env_session.rs), [auth handler](../crates/locket-agent/src/handlers/auth.rs), and [persistent replay table](../crates/locket-store/src/access/runtime_session.rs). |
| [AgentAuthzProtocol](tla/AgentAuthzProtocol.tla) | 56,899 | 2,237 | Same-UID principals, split user verification, dangerous-profile confirmation, grant rollback, policy scope, and PID reuse. | [Dispatch and grant issuance](../crates/locket-agent/src/transport/server.rs), [grant binding](../crates/locket-agent/src/state/grant.rs), [PrepareExec](../crates/locket-agent/src/handlers/prepare_exec.rs), and [ResolveReference](../crates/locket-agent/src/handlers/resolve.rs). |
| [AutomationClientAuth](tla/AutomationClientAuth.tla) | 4,711,239 | 37,626 | Verified registration, bounded challenges, signed scope and freshness, revocation during authentication, and persistent nonce and audit transactions. | [Authentication](../crates/locket-agent/src/handlers/auth.rs), [client registry](../crates/locket-agent/src/handlers/clients.rs), and [storage transaction](../crates/locket-store/src/access/runtime_session.rs). |
| [SecretLifecycleAuditChain](tla/SecretLifecycleAuditChain.tla) | 245,530 | 33,714 | One current version per active source, permanent purge and tombstones, source-first version selection, atomic audited mutation, and authenticated checkpoints that preserve earlier anchors. | [Store lifecycle](../crates/locket-store/src/secret/lifecycle.rs), [CLI purge guard](../crates/locket-cli/src/commands/secrets/lifecycle.rs), [reference resolver](../crates/locket-agent/src/handlers/resolve.rs), and [audit writer and verifier](../crates/locket-store/src/auditing/audit.rs). |
| [EgressProxyAndRedaction](tla/EgressProxyAndRedaction.tla) | 168,413 | 64,181 | Proxy authentication and stripping, request framing and authority agreement, strict CONNECT policy, screened DNS addresses despite rebinding, host-scoped substitution, and split-independent response and redirect redaction. | [Proxy](../crates/locket-exec/src/egress_proxy.rs), [destination policy](../crates/locket-exec/src/egress_proxy/destination.rs), [HTTP forwarding](../crates/locket-exec/src/egress_proxy/http.rs), [substitution](../crates/locket-exec/src/egress_proxy/substitution.rs), [wire framing](../crates/locket-exec/src/egress_proxy/wire.rs), and [streaming redaction](../crates/locket-exec/src/streaming_redactor.rs). |
| [TeamSyncAndAuditWitness](tla/TeamSyncAndAuditWitness.tla) | 595,429 | 21,133 | Owner-authorized membership changes, monotonic removal preservation (no silent reinstatement), revocation and profile key rotation, stale publication drafts, recipient reconciliation, ordered witness receipts, persistence, and rollback detection at restart. | [Agent handler](../crates/locket-agent/src/handlers/team_sync.rs), [snapshot publishing and application](../crates/locket-agent/src/team_sync/snapshot.rs), [team package format](../crates/locket-core/src/formats/team_package.rs), [receipt format](../crates/locket-core/src/formats/audit_witness.rs), and [witness store](../crates/locket-store/src/auditing/witness.rs). |
| [TeamPairing](tla/TeamPairing.tla) | 6,104 | 4,280 | Signed transcript-bound decisions, first-request binding, expiry and revocation, atomic membership changes, and pinning on receipt of the signed first package. | [Proposed two-step join](../docs/superpowers/specs/2026-11-29-two-step-team-join-design.md). |
| [BackupAndRecoveryLifecycle](tla/BackupAndRecoveryLifecycle.tla) | 1,275,398 | 228,600 | Audit-first bundle export, signed vs. unsigned bundle import, dangerous-profile confirmation, atomic config-and-profile rollback, and recovery rotation/restore key continuity across store, keychain, and filesystem faults. | [Backup handler](../crates/locket-agent/src/handlers/backup.rs), [config handler](../crates/locket-agent/src/handlers/config.rs), and [recovery CLI](../crates/locket-cli/src/commands/vault/recovery.rs). |
| [SharedVaultIsolation](tla/SharedVaultIsolation.tla) | 301,244 | 8,200 | Multi-project and Global Vault (`@shared`) lock isolation, fail-closed dual-vault `locket run`/`exec`, atomic `CopySecretToShared` overwrite and dangerous-profile gates, and Docker/Compose rejection of `shared_secrets`. | [Desktop CRUD](../crates/locket-agent/src/handlers/desktop_crud.rs), [run](../crates/locket-cli/src/commands/exec/run.rs), [exec](../crates/locket-cli/src/commands/exec/exec.rs), and [docker](../crates/locket-cli/src/commands/exec/docker.rs). |
| [SharedSecretLinks](tla/SharedSecretLinks.tla) | 759,296 | 47,496 | Dual-vault linked reads, reviewed unlink-all authorization, dangerous-profile gates, atomic unlink audits, and exclusion of links and local dedup tags from Team Sync. | [Link usage RPC](../crates/locket-agent/src/handlers/shared_links.rs), [deletion handler](../crates/locket-agent/src/handlers/desktop_crud.rs), [store transaction](../crates/locket-store/src/secret/links.rs), and [Team Sync snapshot](../crates/locket-agent/src/team_sync/snapshot.rs). |
| [AgentDaemonLifecycle](tla/AgentDaemonLifecycle.tla) | 24,673 | 5,332 | Concurrent agent startup/shutdown, live PID/socket preservation against racing secondary workers, UID-checked stale-socket cleanup, terminal status-stream error disposal, and bounded-queue cancellation liveness under weak fairness. | [Agent lifecycle CLI](../crates/locket-cli/src/commands/agent.rs) and [desktop agent client](../crates/locket-app/src-tauri/src/agent_client.rs). |
| [McpAndDesktopBoundary](tla/McpAndDesktopBoundary.tla) | 55,561 | 5,033 | Trusted-root and checked-handle (`O_NOFOLLOW`) reads against concurrent symlink TOCTOU, zero-plaintext MCP/IPC metadata boundary, transactional dangerous-profile overwrite confirmation, and privacy-mode name hiding. | [MCP server](../crates/locket-cli/src/commands/mcp.rs), [dotenv discovery](../crates/locket-cli/src/commands/secrets/env_files.rs), and [dotenv import](../crates/locket-cli/src/commands/secrets/import.rs). |
| [MasterKeyWrapping](tla/MasterKeyWrapping.tla) | 336,097 | 148,677 | Two processes share `root:local-v1`, legacy `master:<project>` items, and `master-keys.v1.json` across new-vault store, lazy migration, `keychain migrate`, delete, prune, and first-time root creation. Checks key recoverability, no root re-mint over wrapped entries, prune safety, no lost wrapped entries, and cross-process lock exclusion. | [Wrapped master-key store](../crates/locket-platform/src/storage/master_key.rs). |
| [PolicyLifecycleAndExecution](tla/PolicyLifecycleAndExecution.tla) | 32,309 | 2,488 | Command policy authoring (`argv` vs `shell`), opt-in `allow_extra_args`, `policy remove`/`revoke`, non-interactive approval isolation, full-argv secret ACL gating at execution, and atomic `profile create` preventing keyless orphan profiles. | [Command policy](../crates/locket-core/src/policy/command.rs), [policy CLI](../crates/locket-cli/src/commands/policy.rs), [run executor](../crates/locket-cli/src/commands/exec/run.rs), and [profile CLI](../crates/locket-cli/src/commands/trust/profile.rs). |
| [RunSupervision](tla/RunSupervision.tla) | 555,571 | 348,063 | `locket run` signal supervision: Ctrl-C to the foreground group or to Locket only, forwarded SIGINT/SIGTERM without a TTY, a SIGINT to Locket alone forwarded on a TTY when a non-ancestor sent it, children that exit, die by a signal, exit 0 on SIGINT, or ignore it, the `--verify-for` SIGINT-then-SIGKILL deadline, the asynchronous listener and the handler-time interrupt flag, pre-spawn cancellation and post-spawn SIGINT, session-insert failure, the stale-signal window, and the `RUN_POLICY` row and its uptime scoring, with a posted interrupt the listener never timed capped just under the threshold. Three negative canaries must fail. | [Signal supervision](../crates/locket-cli/src/commands/exec/child_signals.rs), [run executor](../crates/locket-cli/src/commands/exec/run.rs), and [run audit](../crates/locket-cli/src/main.rs). |
| [FleetBatch](tla/FleetBatch.tla) | 433,369,120 | 2,574,617 | `locket migrate --fleet` chaining `unlock --all`, `policy setup --fleet`, `fleet verify`, and `archive --fleet` over two projects with a dev and a prod file each: human-confirmed approval, non-TTY runs that write nothing, per-profile readiness, value-matched archiving with per-project `--without-verify`, declines that stop the chain, two-phase archives (an `ENV_ARCHIVE` PENDING row, then copy and unlink, then SUCCESS, or a FAILED rolled-back row when the copy fails, the source changes or the unlink fails, a PENDING row alone when Locket stops or the SUCCESS append fails, and a committed SUCCESS whose lost reply is reconciled from the audit log), and setup, verify and archive batches that survive item failures. | [Fleet verbs](../crates/locket-cli/src/commands/fleet/), [dotenv import and archive](../crates/locket-cli/src/commands/secrets/import.rs), and [fleet status](../crates/locket-cli/src/commands/project/status.rs). |

### Team pairing

[TeamPairing.cfg](tla/TeamPairing.cfg) uses one project, one invite, one joiner
attempt, two private nonce symbols per honest role, two attacker nonce symbols,
and one attacker key. The attacker reads the code and every emitted file, keeps
them for replay, and chooses what each party reads. It can generate messages
under its own key and reuse learned nonces. Withholding a read models delay or
loss. Signatures, fingerprints, hashes, and commitments are symbolic. The owner
reads the joiner's signed decision at finalization or when processing a reject.
The add and invite consumption are atomic, followed by publication. The joiner
pins when it accepts the signed package for its key and invite. A shared
deadline closes an open invite and stops an unfinished join. The model covers
one process lifetime and assumes honest phrase comparison. It allows one lucky
collision per run and leaves its probability and work factor unspecified.

| Check | Property |
| --- | --- |
| `AddedDeviceConfirmed` | The added device is the honest joiner's and the joiner approved that transcript, or the counted lucky collision matches the two displays. |
| `PinnedOwnerConfirmed` | The pinned owner is the honest owner's key and the owner approved that transcript, or the counted lucky collision matches the two displays. |
| `SingleDeviceBinding` | The invite's binding history contains at most one device key. |
| `TrustRequiresApprovalEvidence` | Adding requires local owner approval and a confirmation signed by the bound key over the same transcript. Pinning requires local joiner approval and a signed package for the joiner and invite. Without a lucky collision, the add requires approval by the intended joiner and the pin requires finalization by the genuine owner. |
| `InviteActiveAtMutation` | Every bind and add records an open invite in its pre-state, before expiry, revocation, rejection, or use. |

| Expected violation | What TLC witnesses |
| --- | --- |
| [TeamPairingReachable](tla/TeamPairingReachable.cfg) | `NoHonestCompletion` fails when both humans confirm and the joiner accepts the genuine first package. This establishes reachability under honest delivery. |
| [TeamPairingNoCommitment](tla/TeamPairingNoCommitment.cfg) | `AddedDeviceConfirmed` fails with zero lucky events. Without the commitment, the attacker can select a reveal nonce for the already-known target phrase. The canary assumes successful chosen-output search without estimating its cost. |
| [TeamPairingMultipleRequests](tla/TeamPairingMultipleRequests.cfg) | `SingleDeviceBinding` fails when requests for two distinct keys bind the same invite. |
| [TeamPairingLocalConfirmation](tla/TeamPairingLocalConfirmation.cfg) | `TrustRequiresApprovalEvidence` fails when the owner adds the device on local approval alone. |
| [TeamPairingWrongConfirmationHash](tla/TeamPairingWrongConfirmationHash.cfg) | `TrustRequiresApprovalEvidence` fails when the owner accepts a signature by the bound key over a different transcript. |

### Model bounds

The [agent configuration](tla/AgentUnlockGrantLifecycle.cfg) covers two projects,
two profiles, two representative actions, two clients, and two single-use
challenge identities. It tracks one representative grant and IDE session
and uses project, client, and nonce symmetry. Within the two-tick horizon,
deadlines beyond the last tick are equivalent. Lock and expiry are modeled as
atomic authorization transitions. Process and execution binding, client
policy, and signature verification are represented by their outcomes. A
`PrepareExec` grant can satisfy a scoped `ResolveReference` request. At the
freshness boundary the challenge is still valid. The model assumes fresh
challenge identities and retains replay markers throughout its horizon.

The [authorization configuration](tla/AgentAuthzProtocol.cfg) fixes daemon
verification on and explores one project, one live grant at a time, two
profiles, and two policies. Three principal types share a UID. A reconnecting
local process can acquire the human process's PID with a different start-time
token. Verification can finish or fail after a lock, unlock TTL expiry, or native
session lock. The model invalidates unfinished ceremonies at those transitions.
`PrepareExec` and policy-scoped `ResolveReference` grants bind the policy.
The model uses one observed process binding for resolution and abstracts
store pinning, policy ACLs, and child-process handoff. Signature validity is
a Boolean outcome. The automation model checks authentication separately.

The [automation configuration](tla/AutomationClientAuth.cfg) uses one registered
key, an unrelated client identity, two challenge IDs, two nonce values, a
one-entry challenge pool, and a two-tick clock with one-tick inclusive
freshness. Challenge IDs and nonce values are symmetric. Deliberate nonce
reuse exercises durable replay checks after challenge rotation and restart.
The horizon lies within nonce retention. Signature validity is symbolic.
Authentication is split before the durable write so revocation can occur
between verification and commit. Database and audit failure leave the
nonce table, `last_used_at`, and grant issuance unchanged. The model uses
one in-flight signed request and abstracts subsequent dispatch as a grant
outcome for `PrepareExec`.

The [lifecycle configuration](tla/SecretLifecycleAuditChain.cfg) covers all three
sources for one project, profile, and name, up to three versions per source,
two ticks, and four audit rows. Grace is strict at the deadline. Explicit
source selection and unqualified precedence both select a source before trying
the version. A missing or expired pin at that source fails resolution. A
tombstone may retain a pointer to its former current version after that
version is purged. The version has state `purged`, and the source is ineligible
for resolution. Audit tags are symbolic tuples, and the model treats a
successful secret mutation and its audit row as one transaction. It replays
the authenticated event metadata to check consistency with current secret state.

The [egress configuration](tla/EgressProxyAndRedaction.cfg) checks three host
classes and every subset of four address classes. The link-local metadata class
includes `169.254.169.254`. An exact rule can authorize loopback when the
override is enabled. Public DNS answers can change after screening, but
connection uses the saved addresses. The response model covers every body up
to six bytes over a two-byte alphabet, every nonempty chunk partition, a
redirect-header echo, and two overlapping patterns of lengths two and three.
The replacement and modeled header boundary are disjoint from the pattern
alphabet. HTTP parsing, credential recognition, and the origin of broker-held
secrets are abstracted to representative outcomes. CONNECT is opaque after
authorization. Its tunnel payload is outside the redaction guarantee.

The [team and witness configuration](tla/TeamSyncAndAuditWitness.cfg) explores
the independent team and witness protocols as two scenarios. The team scenario
has a pinned owner, two recipient identities, one shared profile, and up to two
publications per recipient. The profile key epoch changes on revocation, while
the per-recipient package version advances on each publication. The modeled
administrator is the pinned owner of authenticated sync. CLI invite and
metadata-only operations have their own role rules. Publication
rechecks the roster, key epoch, and predecessor. Recipients can reconcile older
already-published snapshots without gaining a newer key. The witness scenario
has four local audit rows, three distinct nonce values, and an independently
retained external chain. It models the window between receipt issuance and
local persistence, restored local receipts, and shortened or changed audit
prefixes. Ed25519 verification and SHA-256 digests are symbolic. Restart
verification assumes access to the trusted external head and authenticated local prefix.

The [shared links configuration](tla/SharedSecretLinks.cfg) models one Global
Vault secret, one alias per consumer, and up to two unlinks per consumer.
The review stores link identities, so deleting and recreating the same alias
makes an earlier review stale. The cascade models the Desktop flow that submits
the reviewed IDs with `unlink_all`. The linked read abstracts the dual-vault
gate shared by reveal, run, and Docker resolution.

The [wrapped-key configuration](tla/MasterKeyWrapping.cfg) runs two
symmetric processes (CLI and agent), each able to run every operation, over
three symmetric vaults and at most two root keys. Startup can have no root,
a present root, or a root that went missing while wrapped entries remained.
Vaults start absent or live with a legacy item, a wrapped entry, or both.
Every Keychain read and set and every file read and write is a separate step.
The model follows the locked design: the root is read before the
`master-keys.v1.lock` lock and reused under it. A root that was absent is
read again under the lock, and a new root is minted only while the root is
still absent and the file has no entries; otherwise the operation fails.
`CrossProcessLock = FALSE` keeps those steps and drops only the lock.
`KeyRecoverable` treats a root item missing since startup as restorable.
Key bytes and AEAD are abstract: an entry records the root that wrapped it,
and it unwraps exactly under that root. Read-only loads of wrapped entries,
dry-run prune, and Keychain dialogs and failures are not modeled. Each vault
has one key, so every entry beside a legacy item holds that item's key, and
prune omits the legacy-provenance check; that check only matters when a
project id is reused with a new key, which the Lean `MasterKeyPruneSafety`
model covers.

Both master-key models describe the store of the default Locket home, with
its legacy fallback. A side-by-side `LOCKET_HOME` (one that is not the default
data directory) builds the same store with the legacy fallback off: a load
without a wrapped entry fails instead of reading and copying the legacy item,
`migrate_legacy_keys` reads nothing, and delete removes only the wrapped
entry. That drops the lazy-migration, migrate, and legacy-delete steps, so it
only shrinks the modeled behaviours, except that `KeyRecoverable`'s "loadable
from its legacy item" does not hold inside that home: such a vault stays
recoverable from the default home, and the side-by-side home reports it as
needing `locket init`. Neither model covers
`doctor --prune-legacy-keychain --include-unrelated`. It deletes the legacy
items the user confirmed, whether or not a wrapped copy exists, so
`prune_deletes_only_verified` and prune safety do not apply to it. It never
deletes a current vault's only key, and it deletes the items an
`--old-store` still needs only after a second typed confirmation that
retires that store.

The [run supervision configuration](tla/RunSupervision.cfg) explores a TTY and a
non-TTY stdin, plain and `--verify-for` runs, three child signal behaviours,
up to two user signals, session-insert failure, and a four-tick clock. The
thresholds and deadline are two ticks, the kill grace and stale-signal window
are one tick, and every run spawns at tick 0, so exits fall before, at, and
after the threshold. The clock does not advance while a signal awaits the
listener, an exited child awaits reaping, or a deadline is due. Within one
instant, every order of signal posting, listener dispatch, child reaction, and
reaping is explored. Each signal posted to Locket carries its sender, one of
Locket's ancestors (the terminal, or the kernel on Linux) or another process,
and a SIGINT a non-ancestor sends to Locket alone is forwarded even on a TTY,
as `WatchState::forwards` does. An interrupt that `attach` already sent to the
child is not forwarded again when the listener dispatches it. The listener
times a signal when it wakes; the model folds that into the dispatch instant,
since the clock does not advance while a signal is pending. The
handler-time flag (`signal_hook::flag`) is set as a
signal is posted; the listener records the interrupt later. When only the flag
is set at reaping, the interrupt is timed at the child's exit but no later
than one tick under the threshold, as `classify_reaped_child` does. The audit write is
an ordered step that succeeds. The launcher is honest, so the agent's
observed-lifetime check on uptime-based successes (`ObserveRunChild`) never
fires in the model and is not modelled; Rust tests in `locket-agent` cover it,
including a forged success with no child. The model's pending signals are a
set, so it cannot show a SIGINT delivered twice (a group signal from a
non-ancestor reaches the child directly and is forwarded too). `scripts/formal-check.sh` also runs three
negative canaries that must fail: [without signal catching](tla/RunSupervisionNoCatch.cfg)
the row is lost (`ExactlyOneRow`), [without the ancestor rule](tla/RunSupervisionNoAncestorRule.cfg)
a SIGINT another process sends to Locket alone on a TTY never reaches the child
(`OutsideInterruptReachesChild`), and [without the handler-time flag](tla/RunSupervisionGracefulRace.cfg)
a graceful child interrupted early is verified (`EarlyInterruptNeverVerified`).
[RunSupervisionTrace](tla/traces/RunSupervisionTrace.tla) replays the
interrupt rows that
[run_supervision.rs](../crates/locket-cli/src/tests/run_supervision.rs)
records. `scripts/formal-trace-check.sh` runs that `locket-cli` test separately
from the agent harness.

The [fleet configuration](tla/FleetBatch.cfg) has two projects. Each has a
dev file, which runs locally, and a prod file, which is ready only by key
presence (D2). It explores every combination of TTY, `--without-verify`
projects, value matches, key presence, command detection, and existing
approvals. Setup saves, verification runs, imports, and `ENV_ARCHIVE` appends
(PENDING or SUCCESS) can each fail, and Locket can stop right after the
PENDING row. A SUCCESS append can also commit and lose its reply
(`ArchiveReplyCanLose`); the CLI then reads the operation's audit state and
keeps the archive, and `ArchiveReportMatchesRows` requires that a file is
reported archived exactly when its operation has a SUCCESS row. The model follows WP7 and D1–D7 and the verbs as fixed on
`t3/fix-run-audit-races`. `keychain migrate` and `unlock --all` are one step
that succeeds or is declined. Here, writes are policy files, approvals,
env-file moves, and `ENV_ARCHIVE` rows. `RUN_POLICY` rows from `fleet verify`
are not writes, because verification runs unattended. The verify step is the
default real-run batch `migrate --fleet` issues: it plans files with no
readiness. `fleet verify --env-only`, the `env_probe` readiness it records
(see FleetReadiness), `--rerun`, and the real run that upgrades a file ready
only by an env probe are outside the model. An env probe only adds a
readiness reason: `archive --fleet` still archives a ready file only on a
value match, as the model checks for every ready file. A failed copy, source
change or unlink failure after the PENDING row is excluded here and checked by
the [archive row configuration](tla/FleetBatchArchiveRow.cfg) (809,358,592
generated and 3,968,576 distinct states, every FleetBatch invariant),
where the archive ends with an `ENV_ARCHIVE` FAILED row with
`rolled_back: true`. `ArchiveAtomicWithRow` requires that a file is moved
exactly when its operation has a SUCCESS row, so a SUCCESS row never stands
while the source remains, and that a PENDING row without a terminal row leaves
the file in place. A failure of the rollback append itself is not modelled
(`ArchiveRollbackCanFail = FALSE`): the operation then stays PENDING, which
reads as no archive, and the CLI reports that in its error. A failed restore
after a failed SUCCESS append is not modelled either; the restore is
all-or-nothing (a synced sibling file hard-linked into place), the CLI
reports where the file is, and since the PENDING row records the copy's path,
`locket doctor` lists every archive left PENDING whose copy still exists.

## Lean proofs

The Lean package builds sixteen proof modules.

| Module | Public theorems | All theorems | Results and correspondence |
| --- | ---: | ---: | --- |
| [AclMatching](lean/LocketProofs/AclMatching.lean) | 6 | 13 | `argvMatchDP_eq_spec` proves the table matcher implements existential suffix matching for every pattern and argument vector, with the single-token predicate supplied as a parameter. The three `pathMatch_rejects_*` theorems prove rejection of parent, root, and prefix components. `empty_policy_denies_all` and `least_privilege_monotonicity` cover the command secret allowlist and conjunctive ACL gates. Empty per-dimension ACL lists remain unconstrained. See [secret_acl.rs](../crates/locket-core/src/policy/secret_acl.rs) and [document.rs](../crates/locket-core/src/policy/document.rs). |
| [SourcePrecedence](lean/LocketProofs/SourcePrecedence.lean) | 17 | 18 | The `precedence_*` theorems prove the strict total order `team-managed < shared-link < user-local < machine-local`. Executable rank vectors check the Rust priorities. `selectWinner_iff`, `winner_unique`, and `resolveSecret_permutation` prove winner uniqueness and input-order independence under the SQL source uniqueness constraint. The source and version theorems cover shadowing, tombstones, current-only unpinned resolution, strict pinned grace, and purged versions. See [resolve.rs](../crates/locket-agent/src/handlers/resolve.rs) and [schema.rs](../crates/locket-store/src/database/schema.rs). |
| [AuditChain](lean/LocketProofs/AuditChain.lean) | 4 | 7 | `verifyChain_implies_consecutive_seq` proves sequence and predecessor linkage. `checkpoint_commits_to_prefix` and `tamper_detection` prove rejection of changed rows through the anchor and truncation below it. `key_separation_rejects_master_key` proves that verification with the audit key rejects a row signed with a distinct master key. See [audit.rs](../crates/locket-store/src/auditing/audit.rs) and the [audit specification](../docs/specs/audit.md). |
| [EnvIsolation](lean/LocketProofs/EnvIsolation.lean) | 5 | 7 | Strict and minimal parent selection, conflict rejection, Locket precedence, and first-delimiter parsing of validated env-file lines. The model uses the Rust mode names `strict`, `minimal`, `merge`, and `passthrough`, and the override names `locket`, `preserve`, and `error`. See [environment merge](../crates/locket-core/src/configuration/env.rs), [execution](../crates/locket-exec/src/lib.rs), and [env-file validation and writing](../crates/locket-exec/src/ephemeral_env_file.rs). |
| [StreamingRedaction](lean/LocketProofs/StreamingRedaction.lean) | 9 | 26 | The original single-pattern proofs cover holdback, overlapping matches, fixed markers, and clean-byte round trips. The multi-pattern proofs cover marker selection, splices, and chunk-independent output for arbitrary finite sets of nonempty patterns, including nested and overlapping matches. See [streaming redaction](../crates/locket-exec/src/streaming_redactor.rs). |
| [EgressPolicy](lean/LocketProofs/EgressPolicy.lean) | 14 | 15 | Wildcard boundaries, empty allowlists, and blocked IPv4 ranges. Parsed authority proofs cover ASCII case, trailing dots, bracketed IPv6, effective ports, and CONNECT/Host agreement. Substitution requires host and authority authorization. A validated secret and framing-safe retained bytes yield a value free of CR, LF, and NUL. See [destination policy](../crates/locket-exec/src/egress_proxy/destination.rs), [proxy entry point](../crates/locket-exec/src/egress_proxy.rs), and [HTTP forwarding](../crates/locket-exec/src/egress_proxy/http.rs). |
| [AuditWitness](lean/LocketProofs/AuditWitness.lean) | 5 | 6 | Project binding, strictly increasing sequence numbers, chain-wide nonce uniqueness, receipt-history commitment under hash injectivity, and rejection of a local tip below the anchor. Signature unforgeability relates a verified receipt to issuance by the pinned key. See [receipt verification](../crates/locket-core/src/formats/audit_witness.rs) and [receipt persistence](../crates/locket-store/src/auditing/witness.rs). |
| [CryptoDomainSeparation](lean/LocketProofs/CryptoDomainSeparation.lean) | 4 | 9 | Length-prefixed field framing injectivity, canonical secret AAD injectivity, domain separation, and strict 32-byte audit key-length enforcement. The domains include profile fingerprints and `LocalDedupTag` (`locket-local-dedup-v1`). Executable HMAC vectors check both Rust input prefixes. See [aad.rs](../crates/locket-crypto/src/aad.rs) and [lean_conformance.rs](../crates/locket-crypto/tests/lean_conformance.rs). |
| [PathScopeAndContract](lean/LocketProofs/PathScopeAndContract.lean) | 4 | 4 | Unique order-independent deepest monorepo path-scope selection, rejection of parent traversal, absolute paths, and prefix tricks, non-bypass of secret ACLs by public defaults, and fail-closed `shared_secrets` collisions. See [path_scope.rs](../crates/locket-core/src/policy/path_scope.rs) and [lean_conformance.rs](../crates/locket-core/tests/lean_conformance.rs). |
| [DotenvMetadataNonInterference](lean/LocketProofs/DotenvMetadataNonInterference.lean) | 4 | 7 | Value-replacement non-interference for `.env` key inspection and workspace shared-candidate scanning, `--only`/`--exclude` filter soundness, and exact dry-run vs. live-import partition equivalence. See [env_files.rs](../crates/locket-cli/src/commands/secrets/env_files.rs) and [formal_noninterference_conformance.rs](../crates/locket-cli/tests/formal_noninterference_conformance.rs). |
| [PrivacyModeNonInterference](lean/LocketProofs/PrivacyModeNonInterference.lean) | 4 | 9 | Kind-scoped canonical alias preimage injectivity, rendered alias injectivity under hash injectivity, and projection-first privacy non-interference preventing raw-name search oracles. See [privacy.rs](../crates/locket-core/src/configuration/privacy.rs) and [discovery.rs](../crates/locket-agent/src/handlers/discovery.rs). |
| [MigrationSafety](lean/LocketProofs/MigrationSafety.lean) | 33 | 40 | Replacing parsed dotenv values preserves the Compose interpolation overlap and warning decision, as well as the migrated, staged, and uninitialized project counts. Non-interactive policy mutations (`LOCKET_NO_PROMPT` or non-TTY stdin) leave the approved digest unchanged, so new or edited policies remain unapproved until an explicit interactive refresh. The verification gate requires an existing, approved policy to exit zero before the deadline with the vault unlocked. A timeout blocks archiving. Dry-run and live archive destination checks reject symlinks, non-directories, and unconfirmed Git ignore coverage inside worktrees regardless of Locket configuration. Secret-file protection uses tracked repository coverage or a successful local ignore write. Rule order keeps `.env.example`, `.env.sample`, and `.env.*.example` visible while ignoring other `.env.*` basenames. Batch preparation resolves every selector and caps the deduplicated plan at eight vaults before prompting. With one authorization for the batch, cancellation unlocks no vaults, and the authorization can unlock only the vaults on the plan. The per-vault authorization model attempts each vault at most once and stops at the first denial. The archive gate combines the destination check, the value check over per-key import outcomes, the consumer check, and the verification policy: `archive_moves_only_verified_values` proves a moved file had keys and every value matched the vault, `live_archive_implies_dry_run` proves the live run never moves a file the dry run would keep, `value_mismatch_never_moves` proves a mismatch keeps the file in both modes, and `unserved_write_blocks` proves a written, linked, or promoted value runtime would not serve (shadowed by a higher-precedence source, a link target holding another value, or expired) blocks the archive under either policy. `consumer_warnings_never_move_without_flag` proves an unignored blocking consumer warning (a Makefile include or recipe read, a Compose `env_file` or interpolation, a script that reads, rewrites or recreates the file, a loader that throws when it is missing or reads only the file such as Python `dotenv_values`, a `locket.toml` policy whose `external_env_sources` names the file, or an incomplete scan) keeps the file in both modes without `--archive-despite-consumers`, `advisory_warnings_never_block` proves advisory notes (dependency-only notes and loaders that tolerate a missing file) never gate the move, `despite_consumers_waives_only_consumers` proves that flag waives nothing else, and `moved_past_consumers_is_recorded` proves `ENV_ARCHIVE` records it on such a move. `--archive-without-verify` waives only the policy run; the gate never reads it (`archive_gate_ignores_without_verify_flag`), and `ENV_ARCHIVE` records it. See [policy authoring](../crates/locket-cli/src/commands/policy.rs), [dotenv import](../crates/locket-cli/src/commands/secrets/import.rs), [archive consumer detection](../crates/locket-cli/src/commands/secrets/consumers.rs), [workspace discovery](../crates/locket-cli/src/commands/secrets/env_files.rs), [secret-file ignore rules](../crates/locket-platform/src/storage/policy_file.rs), and [vault unlock](../crates/locket-cli/src/commands/vault/lock.rs). |
| [PolicyAndProfileSafety](lean/LocketProofs/PolicyAndProfileSafety.lean) | 18 | 21 | Rejects `allow_extra_args = true` on shell policies, proves exact vs. prefix matching equivalence (`exact_policy_matches_iff_equal`, `prefix_policy_matches_iff_prefix`), proves longest-prefix selection maximality (`selectLongestPrefix_maximal`), and proves full-argv ACL evaluation blocks disallowed extra arguments. Proves `policy remove`/`revoke` elimination, preservation, and idempotence. Proves nested-project overlap partition conservation and locked-vault value non-interference. Proves atomic `profile create` never leaves keyless orphans on key failure and repairs legacy orphans without duplication. Proves `preferred_unlock_selector` always resolves unambiguously and dotenv mode-file classification excludes template basenames. See [command.rs](../crates/locket-core/src/policy/command.rs), [policy.rs](../crates/locket-cli/src/commands/policy.rs), [run.rs](../crates/locket-cli/src/commands/exec/run.rs), [profile.rs](../crates/locket-cli/src/commands/trust/profile.rs), [discovery.rs](../crates/locket-cli/src/commands/discovery.rs), and [consumers.rs](../crates/locket-cli/src/commands/secrets/consumers.rs). |
| [FleetReadiness](lean/LocketProofs/FleetReadiness.lean) | 20 | 22 | `ready_file_complete` proves a ready file targets an existing profile, holds every key name, and is dotenv. `readyBy_envProbe_iff` proves a passing `fleet verify --env-only` probe makes a complete file ready only when no verified run does, and `runnable_file_ready_only_by_run_evidence` proves a runnable file is never ready on key names alone. `default_profile_ready_only_by_run_evidence` proves a default-profile file becomes ready only through a verified run or an env probe, whatever the default profile is named, and `deployed_named_default_profile_ready_only_by_run_evidence` checks that a default profile named `prod` is not ready with no runs, is ready by an env probe, by a verified run that outranks it, and that `prod` is still ready by key names when it is not the default. `run_under_other_profile_preserves_readiness` proves a run under one profile never changes readiness for a file that targets another. `projectState_iff` and `state_classification_total_and_unique` prove the seven `status --fleet` states partition all observations in the order broken profiles, missing root, pending approval, archived, needs policy, staged, ready to archive. `archived_iff_no_live_env_files` and `needs_policy_has_files` cover the archived-before-needs-policy order. Kernel-checked vectors pin `file_ready_by` and `profile_runnable_locally` through [status_formal_tests.rs](../crates/locket-cli/src/commands/project/status_formal_tests.rs). The state chain is inline in `inspect_fleet_project`, so no Rust vector pins it yet. See [status.rs](../crates/locket-cli/src/commands/project/status.rs). |
| [RunScoring](lean/LocketProofs/RunScoring.lean) | 19 | 19 | `runVerified_iff` characterizes the `RUN_POLICY` success rule: exit with code 0, or `interrupt`/`deadline` with uptime at least the threshold. `timeout_never_verified`, `early_stop_never_verified`, `stopped_run_ignores_exit_status`, and `runVerified_monotone_uptime` cover timeouts, early interrupts, exit status after a stop, and monotonicity in uptime. Whole-run theorems compose `classify_child_end` and `ChildLimit::ready_after`: an early interactive Ctrl-C or an early `--verify-for` stop fails, and a finite `--verify-timeout` check passes only by a clean exit. Kernel-checked vectors pin `run_verified`, `classify_child_end`, and `ready_after` through [run_formal_tests.rs](../crates/locket-cli/src/commands/exec/run_formal_tests.rs). See [run.rs](../crates/locket-cli/src/commands/exec/run.rs). |
| [MasterKeyPruneSafety](lean/LocketProofs/MasterKeyPruneSafety.lean) | 31 | 37 | A sequential model of the wrapped-key store: the `master-keys.v1.json` entries, the `root:local-v1` item, and legacy per-project items, with store, lazy migration, migrate, delete, prune, and a root mint that runs only when the file has no entries. Records carry an ideal legacy-provenance fingerprint: migration marks a record with the fingerprint of the legacy key it read, and `store_master_key` never marks one. `step_inv` and `reachable_key_recoverable` prove that every operation, under any root-read or write outcome, keeps each created project loadable from its legacy item or from a record that unwraps under the current root. `prune_deletes_only_verified` proves, for any state, that prune deletes a legacy item only when that project's record unwraps and carries the fingerprint of the unwrapped key. `reachable_prune_deletes_only_copies` proves, in every reachable store, that a deleted legacy item's key is still held by a record that unwraps under the current root, whether or not a live project needs it, and `prune_keeps_legacy_of_unmarked` and `rebuilt_vault_keeps_reference_legacy` show that a vault rebuilt under a legacy project id with a new key keeps the legacy item. `migrateRoot_eq_guarded_mint` proves `migrate_legacy_keys` already applies the mint guard. `unguarded_mint_breaks_recoverability` shows a spurious root miss on the unguarded store path makes a vault unopenable. See [master_key.rs](../crates/locket-platform/src/storage/master_key.rs). |

FleetReadiness note: the model's `files` are the live files that are not `empty`, because `inspect_fleet_project` skips a dotenv file that defines no keys. A nested file that shares a key with a different value with another folder's file for the same profile (`conflict`) is forced not ready after `file_ready_by`; that only removes readiness, so `ready_file_complete` still holds. A `duplicate` (every shared key has the same value) keeps the readiness `file_ready_by` gives it, so it is an ordinary file in the model. A subdirectory with its own `.git` (a submodule) is a scan boundary like a nested `locket.toml`, so its files never enter `files`. The value comparison and the boundary only choose which files are observed and which are forced not ready. Neither changes `file_ready_by` or the state chain, so the Lean model itself is unchanged.

The migration model takes Git and filesystem observations, Compose key
references, policy execution outcomes, and authorization decisions as inputs.
The non-interference proofs replace values in parsed dotenv entries while keeping
workspace discovery and Compose references fixed.

The master-key model is sequential: each operation finishes before the next
starts, as under one writer holding the store lock. Cross-process interleavings,
including the lost update on `master-keys.v1.json`, belong to the TLA+ model
`MasterKeyWrapping`. The model mints a root only when the file has no entries.
On `main` only `migrate_legacy_keys` has that guard, so its results describe the
store once `save_wrapped_entry` gets the same guard. Wrapping is ideal: a record
unwraps only under the root it was wrapped with.

The audit theorems take `MacInjective` as an explicit idealized hypothesis.
A checkpoint at the original tip protects the whole original history. Rows
after the retained anchor require a newer independently retained checkpoint
for the same rollback guarantee.

## Rust findings and model boundaries

- **Automation challenge capacity and audit keys.** `ClientHello` prunes
  stale challenges before enforcing its 1,024-entry limit. Automation
  authentication and IDE registration unwrap the project audit key before
  writing audit rows. Successful authentication records the nonce, usage
  timestamp, and audit row in one transaction. Only a duplicate nonce key
  is classified as replay.
  [Auth handler](../crates/locket-agent/src/handlers/auth.rs),
  [IDE sessions](../crates/locket-agent/src/state/ide_env_session.rs), and
  [auth transaction](../crates/locket-store/src/access/runtime_session.rs)
- **Commit-time revocation.** Both the automation model and Rust recheck
  `revoked_at IS NULL` inside the final authentication commit transaction,
  rolling back the nonce and audit write if a concurrent `RevokeClient`
  committed first. `RevokeClient` also wraps client revocation and its
  `CLIENT_REVOKE` audit row in one atomic transaction.
  [Auth handler](../crates/locket-agent/src/handlers/auth.rs),
  [client registry](../crates/locket-agent/src/handlers/clients.rs), and
  [auth transaction](../crates/locket-store/src/access/runtime_session.rs)
- **Grant and IDE authorization.** Secret-access grant issuance checks the
  cached unlock and dangerous-profile confirmation against the pinned store.
  With daemon verification enabled, it requires fresh local verification or
  approved signed automation. Verification audit failure revokes the new
  grant before releasing the grant-table lock. Explicit and native session
  locks now evict IDE sessions. IDE registrations remain project-scoped.
  [Grant and lock handlers](../crates/locket-agent/src/transport/server.rs),
  [PrepareExec](../crates/locket-agent/src/handlers/prepare_exec.rs), and
  [IDE sessions](../crates/locket-agent/src/state/ide_env_session.rs)
- **Batched grant approval is outside the authorization model.**
  `RequestGrantBatch` authorizes every item with the checks `RequestGrant`
  uses, then runs one verification for the items that need it, rechecks
  each vault under the cache and grant-table locks, and issues all grants or
  none. If an `AGENT_GRANT` append fails, every grant in the batch is revoked
  before the lock is released. `AgentAuthzProtocol` still explores one
  pending request and one live grant, so it does not model a batch. A
  faithful extension would make `pending` a set of requests whose `Finish`
  consumes one `verified` choice and applies `ConfirmProfile`, the unlock
  check, and `AuditRollback` to every member at once. An archive's
  `ENV_ARCHIVE` terminal row (SUCCESS or rollback) uses the grant that wrote
  its PENDING row: after that row, the agent holds the grant for one terminal
  row of the same archive, rebuilt from the fields and operation id it
  recorded. `FleetBatchArchiveRow` abstracts away grants.
  [Batch handler](../crates/locket-agent/src/handlers/grant_batch.rs),
  [rollback hold](../crates/locket-agent/src/state/grant.rs), and
  [CLI grant pool](../crates/locket-cli/src/runtime/grant_pool.rs)
- **Lock ordering and process binding.** Explicit and native session locks
  serialize with unlock and grant ceremonies. Idle expiry can evict the old
  cached key during verification. Grant issuance rechecks the cache, while
  verified unlock can install a fresh entry after an old entry expires.
  The authorization model requires expiry to invalidate an ongoing unlock
  refresh as well. Both `RequestGrant` and direct `PrepareExec` record the
  peer connection ID and check the live process start token at issuance and on
  subsequent use, matching the model's PID-reuse protection.
  [Dispatch](../crates/locket-agent/src/transport/server.rs),
  [PrepareExec](../crates/locket-agent/src/handlers/prepare_exec.rs), and
  [grant binding](../crates/locket-agent/src/state/grant.rs)
- **ACL matcher behavior.** Rust uses a table for argv matching, rejects
  parent, root, and prefix path components, and gives the pattern wildcard
  precedence when a value contains a literal star. The argv theorem treats
  single-token matching as a parameter.
  [Secret ACL matcher](../crates/locket-core/src/policy/secret_acl.rs)
- **Lifecycle caller obligations.** The store allows an omitted audit context
  and leaves the active-current purge guard to the CLI. The lifecycle model
  covers audited mutations through the guarded entry points.
  [Store lifecycle](../crates/locket-store/src/secret/lifecycle.rs) and
  [CLI purge guard](../crates/locket-cli/src/commands/secrets/lifecycle.rs)
- **Redaction and secret framing.** Rust selects nonempty replacement
  markers, rejects containment in either direction, and checks both
  suffix/prefix overlaps. The byte fallback relies on registered patterns
  coming from strings and their encodings. The Lean scanner uses one safe
  marker for the entire output and covers known patterns. Label selection
  and the generic detector have separate paths. The broker rejects empty
  secrets and secrets containing CR, LF, or NUL before forwarding. Lean
  models parsed authority keys and a raw splice over framing-safe retained
  bytes. Textual IPv6 parsing and substitution encoders are outside the proof.
  [Streaming redactor](../crates/locket-exec/src/streaming_redactor.rs),
  [egress proxy](../crates/locket-exec/src/egress_proxy.rs), and
  [substitution](../crates/locket-exec/src/egress_proxy/substitution.rs)
- **Which values child output matches is chosen before the redactor.** The
  CLI drops trivial values (local hosts and URLs without userinfo, booleans,
  integers up to six digits, environment names, log levels, and anything under
  four characters) unless their name classifies as sensitive, and values that
  `[variables.NAME]` declares public. URL userinfo and its password are always
  added as patterns of their own. The streaming redactor receives only the
  resulting pattern set, and the egress broker keeps matching its bound
  secrets unfiltered, so the streaming and egress models are unchanged: their
  guarantees cover the patterns they are given, not the dropped values.
  [Redaction scope](../crates/locket-exec/src/redaction_scope.rs)
- **HTTP output includes unscanned bytes.** Response status and framing bytes
  are generated locally, response header values are scanned independently, and
  CONNECT tunnels copy opaque bytes. Known-secret filtering over a response
  value does not establish a whole-wire guarantee for arbitrary secret bytes.
  [Response forwarding](../crates/locket-exec/src/egress_proxy/http.rs) and
  [CONNECT tunnel](../crates/locket-exec/src/egress_proxy.rs)
- **Strict environment isolation applies to the final command.** A declared
  Compose external source runs `docker compose config` with the supplied parent
  environment before merge. That helper sees parent variables that strict
  mode would exclude from the final command. The env-file proof covers the
  serializer's first-`=` grammar, while Docker-specific key checks and parsing
  are separate.
  [Compose source and final merge](../crates/locket-cli/src/commands/exec/run.rs)
  and [Docker injection](../crates/locket-docker/src/lib.rs)
- **Revocation protects new keys.** The owner rotates affected profile keys and
  excludes revoked recipients from new publications. Already distributed
  packages remain decryptable using a recipient's old device key. A signed
  snapshot from an established stream may also be accepted after its expiry
  when its predecessor matches, so receivers can catch up through older
  snapshots.
  [Snapshot rotation and reconciliation](../crates/locket-agent/src/team_sync/snapshot.rs)
  and [package verification](../crates/locket-core/src/formats/team_package.rs)
- **Wrapped master keys need a cross-process lock.** On `main` at
  `f9946cc3`, only an in-process mutex guards each read-modify-write of
  `master-keys.v1.json`, and both the CLI and the agent write it. With
  `CrossProcessLock = FALSE`, TLC finds a stale whole-file write by one
  process that drops another process's new wrapped entry, leaving that vault
  with no usable key. The locked design removes the counterexample in the
  gated configuration.
  [Wrapped master-key store](../crates/locket-platform/src/storage/master_key.rs)
- **A root read before the lock can be stale.** The locked design reuses a
  root read before the lock without reading it again under the lock. With
  `ExternalRootLoss = TRUE`, TLC finds this sequence: the file has no entries
  while root `r1` exists. Process A reads `r1`, then `root:local-v1` is
  deleted. Process B mints `r2` under the lock and saves its vault under it.
  A then takes the lock and saves its vault under `r1`, which no longer
  exists, so that vault cannot be unlocked. To reproduce it, set
  `ExternalRootLoss = TRUE` and `MaxRoots = 3` in
  [MasterKeyWrapping.cfg](tla/MasterKeyWrapping.cfg). TLC then reports a
  `KeyRecoverable` violation after 14 states. The gated configuration permits
  root loss only at startup. Inside a `with_cached_root_kek` scope, the
  thread-cached root extends this window across the whole batch. The model
  does not represent that cache.
  [Wrapped master-key store](../crates/locket-platform/src/storage/master_key.rs)
- **Witness verification needs an independent anchor.** The receipt parser
  compares a nonce with the immediate predecessor. Store insertion checks
  reuse across the project and verifies the receipt link, but it does not
  look up the claimed sequence or checkpoint HMAC in the local audit log.
  The local stored head alone cannot detect a restore that rolls back both
  audit rows and receipts. The modeled restart check requires the separately
  retained head and compares its checkpoint against the local prefix.
  [Receipt verification](../crates/locket-core/src/formats/audit_witness.rs)
  and [receipt persistence](../crates/locket-store/src/auditing/witness.rs)
- **`locket run` rows and interrupts (fixed).** The models found four
  divergences, fixed on `t3/fix-run-audit-races`. (1) A failed
  `insert_runtime_session` after the spawn skipped `RUN_POLICY`; the child is
  now reaped and a FAILED row with `failure_reason` is written before the error
  is reported. (2) An unregistered project or an unloadable audit key wrote no
  row; `RunAuditWriter::acquire` now refuses the run before the spawn. (3) A
  child whose SIGINT handler exits 0 could be reaped before the listener
  recorded the interrupt and be verified; the signal handler now sets a flag,
  and scoring uses it at `exited_at`. (4) On a terminal, a Ctrl-C landing
  between the pre-spawn check and the spawn never reached the child; the check
  reads the handler flag, and `attach` sends SIGINT to a child spawned after a
  missed Ctrl-C. A residual label quirk remains: the session-insert failure
  path records `ended_by=exit` even for a child a Ctrl-C killed. The row is
  FAILED with `failure_reason`, and `InterruptDeathNeverScoredAsExit` excludes
  such rows.
  [Run executor](../crates/locket-cli/src/commands/exec/run.rs),
  [signal supervision](../crates/locket-cli/src/commands/exec/child_signals.rs),
  and [run audit](../crates/locket-cli/src/commands/exec/run_audit.rs)
- **Archive value check under source precedence (fixed).** `KeyOutcome` in
  `MigrationSafety` assumes a name that already has a value takes the skipped
  path and is compared with the value runtime serves. The Rust did not match:
  both import paths treated a name as existing only when the import source had
  a row, and the agent compared against that row before the effective value.
  A `machine-local` value shadowing `user-local`, or a lone `machine-local` or
  `team-managed` row, let a stale `.env` value verify, or be imported as a
  shadowed `user-local` row and archived. Both paths now skip any name that
  `Store::resolve_effective_secret` resolves (local rows by
  `source_precedence`, or an outranking `@shared` link) and compare against
  that value, so the model's assumption holds without a model change. The
  any-source skip was later narrowed to layering (next item).
  [Dotenv import and archive](../crates/locket-cli/src/commands/secrets/import.rs),
  [agent import](../crates/locket-agent/src/handlers/mutations.rs), and
  [effective resolver](../crates/locket-store/src/secret/links.rs)
- **Import layering and the archive's effective values (fixed).** Skipping any
  name another source held stopped intended layering: `locket import
  .env.local --source machine-local` over a `user-local` value did nothing.
  Both paths now decide with `Store::import_layer_skip`: without
  `--overwrite`, a name is skipped when the target source has a row, an
  `@shared` link serves it, or a higher-precedence source holds it; otherwise
  it is written. Writing past the skip check left a gap `KeyOutcome` did not
  cover: an `--overwrite` write under a shadowing `machine-local` value, or a
  rotation that keeps a past expiry, counted as `written` although runtime
  serves another value or refuses it. Under `--archive`, both paths now judge
  every written name from the pre-write rows (`unserved_names`), and an
  expired effective value never matches. `MigrationSafety` gains the
  `writtenMismatched` outcome, which blocks under either policy, so the Lean
  gate and `archive_blocker` match again.
  [Dotenv import and archive](../crates/locket-cli/src/commands/secrets/import.rs),
  [agent import](../crates/locket-agent/src/handlers/mutations.rs), and
  [layering rule](../crates/locket-store/src/secret/links.rs)
- **Archive consumers and linked values (fixed).** The model's gate had three
  checks, and so did the Rust: a plain `locket import --archive` printed
  consumer warnings (a Makefile `include .env`, a Compose `env_file`, code
  reading `.env`) but moved the file anyway; only `archive --fleet` held it.
  `KeyOutcome.written` also covered linked and promoted names, but neither
  path checked them: a `--link-shared` target whose value differs from the
  file, or that has expired, counted as served, and a link over a name with
  only a `team-managed` value replaced it without `--overwrite`. Both paths
  now judge linked names like written ones (`unserved_names`), skip a link
  or promotion that would replace or hide any local value without
  `--overwrite`, and refuse an archive with unignored consumer warnings
  before anything moves unless `--archive-despite-consumers` is given, which
  `ENV_ARCHIVE` records. Only blocking warnings gate it, in plain archives and
  in every `archive --fleet` plan and re-check: dependency-only notes and
  loaders that tolerate a missing file (`dotenv/config`, Python
  `load_dotenv`) are advisory, since `locket run` supplies the values and
  dotenv does not override them. `MigrationSafety` gains the consumer check
  (`requestBlocker`, `ArchiveBlock.consumers`), which reads only
  `blockingConsumerWarnings`, and its theorems.
  [Dotenv import and archive](../crates/locket-cli/src/commands/secrets/import.rs),
  [archive consumer detection](../crates/locket-cli/src/commands/secrets/consumers.rs), and
  [agent import and archive rows](../crates/locket-agent/src/handlers/mutations.rs)
- **Fleet readiness and the archive apply step (fixed).** A `RUN_POLICY`
  success counted when its digest matched the approved index, so a command
  edited or removed in `locket.toml` without a refresh still read as
  `ready_by: verified_run`. A run now counts only when its digest is the
  digest of the command as the live `locket.toml` holds it and as it was
  approved. `archive --fleet` checked readiness and consumer warnings only
  when it planned, before the confirmation and each import; it now re-checks
  both right before each file's PENDING row. A lost reply to the SUCCESS
  append used to restore the source while the log said SUCCESS; the CLI now
  reads the operation's state first, and the agent answers a repeated
  terminal row with the recorded outcome (`ArchiveReplyCanLose`).
  [Fleet status](../crates/locket-cli/src/commands/project/status.rs),
  [fleet archive](../crates/locket-cli/src/commands/fleet/archive.rs), and
  [agent archive rows](../crates/locket-agent/src/handlers/mutations.rs)
- **Default profile with a deployed name (fixed).** `profile_runnable_locally`
  checked the deployed names (`prod`, `production`, `staging`, `stage`) before
  the default profile, so a project whose default profile was named `prod` had
  its default-profile files marked ready on key names alone, with no verified
  run. The default profile is what `locket run` uses, so it is now checked first
  and is always runnable. `default_profile_ready_only_by_verified_run` holds
  without a naming hypothesis, and `profileRunnableVector` pins the new order.
  [Fleet status](../crates/locket-cli/src/commands/project/status.rs)
- **Archive rows and fleet setup (fixed).** The env file used to be
  moved before a best-effort `ENV_ARCHIVE` append, so a moved file could lack
  its row. `finalize_archive_action` now copies the source, appends the row,
  re-checks the source, and only then unlinks it. A failed append deletes the
  copy. If the source changed or the unlink fails after the append, the copy is
  deleted, the source stays, and a compensating `ENV_ARCHIVE` FAILED row with
  `rolled_back: true` follows the SUCCESS row, so the pair reads as no archive
  (`FleetBatchArchiveRow.cfg`). Only a failure of that second append leaves a
  SUCCESS row without a move. On `fix/run-audit-integrity` the rows became
  two-phase: a PENDING row before anything moves, SUCCESS only after the
  unlink, so a crash or failed append can no longer leave a SUCCESS row while
  the source remains. `policy setup --fleet` used to stop at the
  first failed save. It now tries every confirmed project, reports per-project
  outcomes, and exits 1 if any project failed, which stops `migrate --fleet`.
  [Dotenv import and archive](../crates/locket-cli/src/commands/secrets/import.rs)
  and [fleet setup](../crates/locket-cli/src/commands/fleet/setup.rs)
- **Default profile outside the approved digest (fixed).** The approved
  `source_digest` hashed the command, `schema_version`, `project_id`,
  `paths`, `secrets` and `variables`, but not `default_profile`, which the
  agent read from the same `locket.toml` to pick the profile a run must use.
  Moving `default_profile` from `dev` to `prod` therefore moved every
  approved policy onto `prod` without a new approval, and readiness counted
  those runs. The digest now hashes `default_profile` and a digest version
  tag. Neither model enumerates the hashed fields: `PolicyLifecycleAndExecution`
  treats the source digest as an abstract version number (`sourceDigest`,
  `approvedDigest`) and `FleetReadiness` treats `policy_digest` as an opaque
  value, so their invariants hold unchanged; the field list is pinned by Rust
  tests instead. `policy setup --fleet` re-approves approvals made under the
  earlier digest when nothing else changed.
  [Policy digest](../crates/locket-core/src/policy/edit.rs),
  [agent approval check](../crates/locket-agent/src/handlers/resolve.rs), and
  [fleet setup](../crates/locket-cli/src/commands/fleet/setup.rs)
