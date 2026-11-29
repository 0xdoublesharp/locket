# Finish the fleet migration in one session

Date: 2026-11-28. Baseline: Locket 0.3.20 is installed. The fleet has 39 projects: 10 archived, 11 staged, 18 needs_policy, 0 ready_to_archive.

## Goal and targets

Finish the `.env` → Locket migration on this machine in **one user session** after a single release (0.3.21).

| Metric | Today | Target after the session |
|---|---|---|
| Archived projects | 10 | ≥ 33 of 39, with the rest deferred by an explicit decision |
| needs_policy (with `.env` files on disk) | 12 (18 reported) | 0 not deferred |
| Keychain dialogs per unlock after migration | unmeasured (12–16 last time) | 1, **as reported by Locket** |
| Commands the user types during the session | ~15 per-project commands | ≤ 5 batch commands |

## Why it stalled: findings from code and local state

Some of these change what the other thread told the user to do.

1. **The next unlock is a migration unlock, not a one-prompt unlock.** `doctor` reports `0 wrapped project keys in master-keys.v1.json`. The last `UNLOCK` audit rows (05:21 UTC on 11-28) came from 0.3.17, 17 minutes before 0.3.18 shipped. `load_master_key` (`crates/locket-platform/src/storage/master_key.rs:337`) migrates lazily: one legacy Keychain read per vault, the first time that vault is unlocked. `unlock` accepts at most 8 vaults. So with today's code, single-prompt unlocks arrive only after every vault has been unlocked once, across at least 5 batches. The "count the prompts, it should be 1" test would fail and look like a regression.
2. **`locket run` never counts toward readiness.** `count_policy_runs_by_profile` (`crates/locket-cli/src/commands/project/status.rs:529`) counts `EXEC` and `PREPARE_EXEC` rows, but `locket run <policy>` writes `RUN_POLICY` (`crates/locket-cli/src/main.rs:3404`). Evidence: `doublebounced` and `flyingtulip-ft` each have a `RUN_POLICY SUCCESS` row and still report `policy_runs = 0`. `PREPARE_EXEC` is written when the grant is issued, before the child runs, so it says nothing about the outcome. As a result, "run `locket run dev` once in snowyr, diesis-mpc, …" **could not have moved any project to ready**, whatever the exit code.
3. **Ctrl-C leaves no audit row at all.** `locket run` installs no SIGINT handler (`execute_runtime_child`, `crates/locket-cli/src/commands/exec/run.rs:2293`). Ctrl-C reaches the whole foreground process group, so Locket dies alongside the dev server and never writes `RUN_POLICY`. The problem is the missing handler, not how a signal exit is scored.
4. **6 of the 18 needs_policy projects are finished already.** abi-typegen, breath-in-flow-database, diesis-explorer-api, ensemble-backtesting, ft-market-contracts and remote-content-shortcode have no `.env*` on disk. `inspect_fleet_project` tests `policies_total == 0` before `env_files_on_disk.is_empty()`, so these projects show needs_policy forever. The real policy backlog is **12**.
5. **The agent fallback is keychain-first, matched on an error string, and has no end-to-end test.** `import` (`crates/locket-cli/src/commands/secrets/import.rs:368`) and `profile create` (`trust/profile.rs:147`) try the OS Keychain first and fall back to the agent only when `to_string()` contains "OS keychain requires interactive approval". In an interactive terminal, the Keychain read pops a dialog even when the agent already holds the unlock. No test covers `try_import_via_unlocked_agent` or `try_create_profile_via_unlocked_agent`.
6. **Nobody measures Keychain access.** Locket doesn't report how many Keychain items it read, so the prompt count depends on the user counting dialogs.
7. **Stray dev data.** `~/Library/Application Support/dev.0xdoublesharp.Locket-Dev/` holds a `master-keys.v1.json` with 1 entry, written 11-27 21:33 during 0.3.18 development, and a 612 KB `audit-degraded.log`. Something (a dev build or a test) wrote to real app data and probably to the real Keychain.
8. **Prod and staging files can never become ready by running a policy.** hyper-rip-rhypurr and shipkeeper are staged only on `.env.prod`, `.env.staging` or `.env.production`, and nobody runs prod commands locally. They need a readiness rule that doesn't depend on a run (decision D2).

## Decisions (answer once; the defaults are what I'd pick)

| # | Decision | Default |
|---|---|---|
| D1 | What counts as a successful dev-server run | **Option A** below |
| D2 | Readiness for prod, staging and other non-runnable profiles | Ready when every key name is in the target profile; archiving then requires `--archive-if-matching` (values match), with no run required |
| D3 | How batch work is exposed | **Option B** below |
| D4 | Unmanaged folders | 0xdiesis root (with `environments/local` as a `local` profile) and the hyper-rip root become Locket projects. `bitgem-recovery copy` and all `worktrees/coolify/*` go in a new user-level `[fleet] ignore_paths` |
| D5 | ensemble | `.env.docker` → `[import] ignore_files`. `ensemble-finance-backend/.env.staging` (9 keys) → import into a new `staging` profile |
| D6 | nftgem-contracts, portalheads, doublebot | Archive with `--archive-without-verify` (no deps installed; doublebot's `start` launches the live bot) |
| D7 | Who runs dev-server verification | The user, inside `locket fleet verify`, during the session. Docker stacks stay up afterwards; the summary lists them for `docker compose down` |

### D1: dev-server success rule

- **A. Uptime rule (recommended).** A run succeeds if the child is still alive after a threshold. Default 15 s; `[commands.<name>] ready_after` can override it, but because that changes the approval hash, prefer the flag. The rule applies to an interactive Ctrl-C after the threshold and to an explicit `locket run <policy> --verify-for 20s`, where Locket stops the child at the deadline. An exit or crash before the threshold fails. This catches startup crashes, needs no per-project configuration, and lets the batch verifier run unattended. It doesn't prove the server answers requests.
- **B. Health check.** The policy declares `health = "http://localhost:3000"` and the run succeeds when that returns 2xx. This is the strongest signal, but it needs per-project ports and configuration and changes the approval hash of every dev policy, which means a re-approval round.
- **C. No run requirement for dev.** Archive on a value match alone. This is the simplest, but "ready" stops meaning "the app works on Locket".

A lands now. B can be added later for projects that want it.

### D3: shape of the batch work

- **A. A plan/apply file.** An agent drafts a value-free `fleet-plan.toml` (policies, imports, archive targets, ignores) and the user runs `locket fleet apply` once. This needs the fewest human commands, but it adds a new file format, its validation, and partial-apply semantics.
- **B. Fleet-wide batch verbs (recommended).** Each step gets a `--fleet` form with one consolidated review: `unlock`, `policy setup`, `fleet verify`, `archive`. Each reuses the existing per-project operation and the review/confirm UX from `policy refresh --all`, so validation and authorization stay in one place. A thin `locket migrate --fleet` chains them. The session is 4–5 commands.
- **C. A per-project runbook.** This is the status quo, and it's what stalled.

Policy approval stays an interactive human confirmation under every option. The MCP server gets read-only fleet status and plan output only; it gets no fleet mutations.

## Work packages

Release them as **0.3.21**. WP1–WP6 have to land before the user session. WP7 is what turns the session into a few commands. The package list below gives the parallel lanes.

### WP1: count real run outcomes (must)
- `status.rs:529` counts `RUN_POLICY` and `EXEC` rows with `status = 'SUCCESS'` per `profile_id` and drops `PREPARE_EXEC`. Rename the field to `verified_runs` in text and JSON.
- A run counts only toward its own profile. A `dev` run never makes a prod or staging file ready (keep the existing per-profile test).
- **Regression tests (failing first):** a successful `locket run <policy>` raises that profile's count, so the project goes staged → ready_to_archive. A `RUN_POLICY FAILED` row doesn't. A `PREPARE_EXEC` row alone doesn't.

### WP2: fix the order of the fleet states (must)
- In `inspect_fleet_project`, a project with no `.env*` on disk is `archived` (no policy) before `needs_policy` is considered. Keep `broken_profiles` and `pending_approval` ahead of it.
- **Test:** a project with secrets, no policy and no env files reports `archived`. **Live check:** needs_policy 18 → 12, archived 10 → 16.

### WP3: Ctrl-C handling and service verification (must; D1 option A)
- While the child runs, `locket run` ignores SIGINT itself (the child, in the same foreground group, still gets it) and also forwards SIGINT/SIGTERM when stdin isn't a TTY. It then waits for the child and always writes `RUN_POLICY`. Files: `run.rs` (`execute_runtime_child`, `wait_for_timed_child`) and `locket-exec` if signal setup lives there.
- New audit metadata (no values): `ended_by: exit|interrupt|deadline|timeout` and `uptime_ms`. The success rule: exit 0, or `interrupt`/`deadline` with `uptime_ms ≥ threshold`.
- New flag `locket run <policy> --verify-for <dur>` (1–600 s): Locket sends SIGINT to the child at the deadline, escalates to SIGKILL after 5 s, and scores the run by the uptime rule. `import --verify-policy <name> --verify-for <dur>` reuses this path in place of the current "timed out, use a finite policy" error at `run.rs:407`.
- **Tests:** a child that sleeps until signalled under `--verify-for 2s` → SUCCESS with `ended_by=deadline`. A child that exits 1 after 0.5 s under `--verify-for 2s` → FAILED. SIGINT delivered to the `locket run` parent → the audit row is still written, with `ended_by=interrupt`. Ctrl-C before the threshold → FAILED.

### WP4: measure Keychain access and migrate in one pass (must)
- Wrap the root and legacy stores in a counting decorator with per-process counters: `root_reads`, `root_creates`, `legacy_reads` and `migrated`. `locket unlock` prints `keychain: reads=N (root=R legacy=L) migrated=M` and has matching JSON fields. The agent returns its own counters in the unlock response, so the output shows **which process** touched the Keychain.
- New `locket keychain migrate`, a one-time operation that doesn't unlock any vault. Inside one `with_cached_root_kek` scope it reads each project's legacy item once, wraps it into `master-keys.v1.json`, verifies the unwrap and reports counts. It isn't bound by the 8-vault unlock limit. Before the first dialog it prints `this will show up to K Keychain dialogs once; later unlocks need 1`. It's idempotent.
- `doctor` reports `legacy_only: K` (projects not yet wrapped) next to `master_key_wrapping`.
- `locket unlock --all` unlocks every vault with pending fleet work. Internally it sends batches of 8 inside one root-KEK scope.
- **Tests (counting mock keyring):** migrating 39 legacy projects gives `root_creates=1, legacy_reads=39`, and a second run gives `legacy_reads=0`. A batch unlock of N migrated vaults gives exactly **1** root read in total across CLI and agent, and 0 legacy reads. Assert the CLI side of `locket unlock` performs 0 reads when the agent does the unlock. Don't put a root cause in the release notes until these counters have run live.

### WP5: agent first on the migration path (must)
- Scope: `import` (including `--archive-if-matching` and non-default `--profile`), `profile create`, and every operation the WP7 verbs call. This is not all 30 `load_project_key` call sites.
- Rule: if the agent reports the vault unlocked, use the agent RPC (`RequestGrant` + `ImportDotenv`/`CreateProfile`) and don't touch the Keychain. Only when the agent is absent or the vault is locked, load from the Keychain as today.
- Replace the string match with a typed error kind (`UnlockRequired { cause: KeychainInteraction }`).
- **End-to-end tests:** a refusing keyring plus a fixture agent with the vault unlocked → `import .env.production --profile prod` succeeds with keyring reads = 0. The same flow with `--archive-if-matching` archives and writes `ENV_ARCHIVE`. With the agent vault locked → the error is a typed `UnlockRequired`.

### WP6: small fixes (should)
- The prune dry-run error names `root:local-v1` instead of the current project's vault and says it needs an interactive terminal (`diagnostics.rs`). **Test** asserts the message.
- `--scan-unmanaged` splits its count into `needs_decision` and `tracked_templates_only`. In text output, folders that only hold git-tracked templates collapse to one summary line; JSON keeps both lists.
- A user-level `[fleet] ignore_paths = [...]` in `config.toml` (glob, home-relative) applies to `--scan-unmanaged` (D4).
- When a template-like file blocks readiness (`.env.docker`, a profile missing), the fleet hint prints the exact `[import] ignore_files` line to add.
- Stray dev data: find what wrote `dev.0xdoublesharp.Locket-Dev/master-keys.v1.json`. Tests must use the mock keyring and a temporary data directory; add a guard test that fails if the real app-data directory is written. Delete that dev-only directory, and any `Locket-Dev` Keychain items, after confirming no running process owns them.

### WP7: fleet batch verbs (should; D3 option B)
- `locket policy setup --fleet`: for each needs_policy project with env files, run `detect --suggest-keys` and show one consolidated review in the `policy refresh --all` style. The user can skip projects, then types the confirmation once (3 tries on typos). Unattended use leaves policies unapproved, as today.
- `locket fleet verify [--verify-for 20s]`: for each staged project, run its verification policy for each runnable profile. Finite policies (test, build, typecheck) run with the timeout; service policies use the uptime rule. Results come per project in text and JSON, and partial failures don't stop the batch. It lists Docker stacks left running.
- `locket archive --fleet`: for every ready_to_archive file (and D6 projects, with `--archive-without-verify`), import with `--archive-if-matching` into `~/.locket-archive/<project>/` (created 0700), writing `ENV_ARCHIVE` rows. One confirmation for the whole list, with a per-file outcome; mismatches are skipped and reported, never forced.
- `locket migrate --fleet` chains `keychain migrate` → `unlock --all` → `policy setup --fleet` → `fleet verify` → `archive --fleet` and stops at the first step the user declines.
- MCP: expose `status --fleet` and a dry-run of each verb as read-only tools. No fleet mutations over MCP.
- **Tests:** a two-project fixture fleet goes from needs_policy to archived through these verbs, using the mock keyring and fixture agent. A decline at the review approves nothing. A value mismatch skips the archive and leaves the file in place.

### WP8: remove the legacy Keychain path (evergreen, after the session)
- After `doctor` shows `legacy_only: 0` and `--prune-legacy-keychain` succeeds on this machine, a follow-up release removes the legacy fallback in `master_key.rs`, the prune command and `keychain migrate`. This follows the evergreen rule: no legacy code beyond the store v6→v7 upgrade.

### Parallel lanes and checks
- **Lane 1:** WP1 + WP2 (`status.rs`). **Lane 2:** WP3 (`run.rs`, `locket-exec`). **Lane 3:** WP4 + WP5 (`locket-platform`, `key_access.rs`, `import.rs`, `profile.rs`, agent unlock response). **Lane 4:** WP6.
- WP7 starts once lanes 1–3 have merged.
- During edits, run focused per-crate tests. Once at the end: clippy `-D warnings` on the touched crates, the full `locket-cli`, `locket-agent` and `locket-platform` suites, `make docs-check`, `make distribution-check`, the UI build, and `install-local.sh --restart`.
- **Live read-only checks after install:** needs_policy = 12, archived = 16; doublebounced and flyingtulip-ft show `verified_runs ≥ 1`; `doctor` shows `legacy_only: 39`.

## The user session (after 0.3.21 is installed)

The decision table above is answered beforehand. Expect about 15–20 minutes.

1. `locket keychain migrate`: allow each dialog once (Locket prints the expected count first). This is the last time per-vault dialogs appear.
2. `locket unlock --all --ttl 3600`: **pass if the output reports `keychain: reads=1`.** This is the pass/fail check for unlock friction, measured by Locket.
3. `locket policy setup --fleet`: review the 12 proposed policies and type the confirmation once.
4. `locket fleet verify --verify-for 20s`: tests, builds and dev servers run; stacks left running are listed at the end.
5. `locket archive --fleet`: confirm once.

Meanwhile, the "Migrate from .env to Locket" agent thread uses the live unlock for the two imports that need judgment: `hyper-rip-frontend .env.production --profile prod` (11 keys, which also tests WP5 live) and the ensemble staging profile (D5). It also applies the D4 and D5 ignores and creates the D4 projects, then re-runs `status --fleet` against the targets.

Afterwards: `locket doctor --prune-legacy-keychain --dry-run`, then without `--dry-run`, then WP8.

## Out of scope
- Health-check verification (D1 option B).
- Agent-first routing for commands outside the migration path.
- Moving or deleting any `.env` that isn't part of an `--archive-if-matching` archive.

## Reliability assessment (2026-11-28, after lanes 1–4 merged)

Measured on `main` at `5c0448b4`, before WP7.

- **Line coverage is not the gap.** `cargo llvm-cov` on `locket-platform`, `locket-agent` and `locket-cli` gives 92.9% overall, and 83–94% on every file this release touches. The run doubled as a full-suite pass on merged `main`. The gaps are specific safety branches:
  - prune refusing to delete a legacy item whose wrapped copy fails to unwrap;
  - `migrate_one` verify mismatch;
  - the stale-signal window and exit emulation in `child_signals.rs`.
  - `scripts/mutation-smoke.sh` covers none of the new decision code (key wrapping, fleet readiness, run supervision).
- **Existing formal checks pass.** `scripts/formal-check.sh` passes all 12 TLC models and 13 Lean modules, and `scripts/formal-trace-check.sh` passes all 12 trace replays. None of them models the wrapped-key file.
- **Release blocker found: cross-process lost update in `master-keys.v1.json`.** Every read-modify-write is guarded only by an in-process mutex, while the CLI and the agent both write the file. A 6-process × 40-write test kept 47–52 of 240 entries over 5 runs. Vaults created since 0.3.18 keep their key only in this file, so a lost entry leaves the vault unopenable until it's recovered with its recovery code.
  - Related, from code: `load_or_create_root_kek` re-mints `root:local-v1` whenever it's missing, even with wrapped entries present, and macOS `set_generic_password` overwrites an existing item. Prune verifies a snapshot and then deletes legacy items outside any cross-process lock.
  - Fix lane L5: a cross-process file lock, a root-mint guard, prune under the lock, the regression test, and a `key_wrapping` mutation area.
- **Verdicts:**
  - **TLA+, one new model (`MasterKeyWrapping`).** Two writer processes plus the root item, legacy items and prune, with the invariant that every created vault key stays loadable. It fits the existing trace harness. It gates prune/WP8 but not 0.3.21.
  - **Run supervision: no model.** A randomized signal-timing stress test is better value.
  - **Lean: no new proofs.** Readiness and run scoring are small finite tables, so exhaustive Rust tests plus mutation testing pin the real code rather than a model of it.
- **Follow-up lane L6 (after WP7):**
  - exhaustive table tests for `file_ready_by`, `profile_runnable_locally`, the fleet state order, and run scoring;
  - tests for the `child_signals.rs` stale window;
  - a signal-timing stress loop;
  - `fleet_readiness` and `run_supervision` mutation areas;
  - the `formal/README.md` note on `unlock --all` exceeding the 8-vault cap.

## Follow-ups found during 0.3.21 (not in this release unless noted)

- **`config.toml` lost update.** The agent's `write_settings` is guarded only by the in-process `CONFIG_WRITES` mutex. The CLI's `config set`/`unset` does a plain, non-atomic `fs::write` with no lock, and an agent audit-failure rollback can overwrite a CLI edit. Fix: the same cross-process lock plus atomic replace used for `master-keys.v1.json`.
- **Recovery envelope writes.** `team/client.rs` (which prompts for the recovery code mid-write) and device replacement in `team/device.rs` rewrite `.locket/recovery/envelope.bin` without `recovery.lock`, which is private to `vault/recovery.rs`.
- **Smaller unlocked writes.** The degraded audit log and `agent.log` create and rotate without a lock. `main.rs` creates `locket.toml` with a bare `fs::write`.
- **The agent blocks a tokio worker** on synchronous `load_master_key` (Keychain dialog, and now the file lock) inside `dispatch`. Move it to `spawn_blocking`.
- **`keychain migrate` dialog notice** can undercount by one when another binary created the root (re-read under the lock).
- **Load path error.** Loading a vault that has a wrapped entry but no root returns `MasterKeyNotFound` rather than `RootWrappingKeyMissing`.
- **`scripts/mutation-smoke.sh` under cargo-steward.** The proxy forces one shared `CARGO_TARGET_DIR` across `cargo mutants --jobs N`, which makes parallel runs invalid. Run cargo-mutants with the real cargo and no target-dir override.
- **Default profile named `prod`/`staging`** (fixed in 0.3.21). It used to become ready on names alone. `profile_runnable_locally` now checks the default profile first, so its files are ready only through a verified run (flagged by the Lean, L6 and model lanes; pinned by `FleetReadiness` and the `status.rs` tables).
- **Windows** wrapped-key file path moved from Local to Roaming app data with no migration. Windows clippy lint at `locket-platform/src/lib.rs:176`.
- **Plain `locket run`** still decrypts values locally (only verification runs are agent-first). `policy setup --fleet` / `policy refresh --all` approval reads the Keychain from the CLI.
- **`RUN_POLICY` outcomes are self-reported.** The launching CLI process reports the outcome and holds a legitimate run grant, so the row is not an independent attestation that the child ran; a process holding the grant could record `SUCCESS` without running it. An independent record would need the agent (or a supervisor it trusts) to spawn and reap the child. **Narrowed on `fix/run-supervision-followups`:** the agent now observes the reported child's lifetime itself (`ObserveRunChild`), refuses an uptime-based `SUCCESS` it observed for too short a time, and stamps `observed_by_agent`; fleet readiness counts uptime successes only when observed. Exit codes stay launcher-reported, and a launcher can still keep a child of its own alive.
- **Delayed interrupt listener overstates uptime.** A listener dispatched after the 15-second threshold, while the child is still up, times the interrupt when it runs, so the row overstates uptime by the dispatch delay and the run can pass. Timing the interrupt in the signal handler itself (an async-signal-safe clock read) would close this. **Fixed on `fix/run-supervision-followups`:** the listener is a dedicated thread on signal-hook's self-pipe that reads the clock as soon as it wakes. The same branch forwards a SIGINT sent to Locket alone on a TTY unless an ancestor sent it, and spools a `RUN_POLICY` row that neither the agent nor the local key could write (`run-audit-pending/`).
- **`policy_source_digest` omits `default_profile`** (`locket-core/src/policy/edit.rs`). Changing `default_profile` in `locket.toml` moves policies to another profile without invalidating their approval. Adding it changes every digest, which invalidates every approved policy, so it needs a re-approval migration plan (for example a digest version and a one-pass `policy refresh --all`); the digest is unchanged in 0.3.21.
- **Pooled grant lifetimes (resolved in 0.3.21).** Reference grants stay capped at their policy `ttl`, so a verification batch that outlasts a short policy `ttl` asks again for the remaining runs. Import grants take the batch lifetime (at most one hour) and are revoked as each file finishes.
- **Pre-existing flaky test** `mutation_killers::egress_requires_kernel_containment_unless_explicitly_disabled` (about 1 in 10 hits its 10 s deadline). It may perform a real Keychain lookup.
- **No-keychain machines can't unlock through the agent.** `locket init` falls back to the passphrase store on any keychain error, but the agent's `resolve_master_key` (and the CLI's `unlock_agent`) only try the passphrase envelope when the keychain reports "not found". With no usable keychain the agent returns `KeychainUnavailable`. Found while fixing the egress trace fixture.
- **Remove the 0.3.21 digest formula after the re-approval release.** 0.3.22 keeps `untagged_policy_source_digest` in `fleet/setup.rs` only to label digest-only re-approvals in `policy setup --fleet`. Delete it once this machine's fleet has been re-approved (evergreen rule).
- **Version binding fails open against 0.3.20/0.3.21 agents.** 0.3.22 adds `client_version` to protected-write envelopes and agents from 0.3.22 refuse a mismatch, but older agents ignore the field. Closing it fully needs a protocol `v` bump (breaks every RPC between mismatched versions, including the status check that tells the user to restart); not done, since `install-local.sh --restart` replaces the agent. `locket run` still selects secrets through its own batch copy of the precedence rule (`policy_secret_selection_with_links`), pinned to `Store::resolve_effective_secret` by a test.
- **`device init` can mint a master key silently.** When no master key is found, `device init` generates one without the stale-recovery-envelope warning `init` now prints; a later `init` then stays silent. `doctor`'s `recovery_envelope_freshness` and plain `recovery rotate`'s refusal still catch the stale envelope. The freshness check can also flag a valid envelope when `device init` later inserts missing project key rows for the same key.
