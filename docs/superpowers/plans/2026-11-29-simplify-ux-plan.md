# Simplify Locket: fewer prompts, a small command set, two-step team join

Date: 2026-11-29. Baseline: Locket 0.3.25 (`033ee394`). Integration branch: `feat/simplify-ux`.

## Goal and targets

Keep the features (personal vaults, Global Vault, policies, compose, team sharing, CI, AI-safety tools, egress proxy, recovery codes, audit chain, backup) and cut what a person has to learn and click through.

| Metric | Today | Target |
|---|---|---|
| New project to running app | `init` + `import` + `policy` + `approve` + `run` (5+ commands) | 2 commands (`setup`, `run`), 1 approval |
| Unlock prompts in a working day | 1 per 8 h absolute, plus a hard failure when a run hits a locked vault | ≤ 1 Touch ID; a locked vault asks once in a terminal and continues |
| Commands in default `locket --help` | 68 (excluding `help`) | ≤ 17 |
| Adding a teammate (Release 3) | 7 steps, two join paths | 1 command per side plus a phrase check |
| Net Rust lines | 247k | lower after Release 2 |

Budget: Releases 1–2 in this branch; Release 3 is design, model and review only until that review passes.

## Constraints found during orientation

1. **The fleet migration is unfinished** (`locket status --fleet` still shows staged projects). `fleet`, `archive` and `migrate` stay as they are; folding them waits until the migration is done.
2. **Installed git hooks in other repos call `locket scan --staged`**, MCP client configs call `locket mcp`, and `skills/using-locket` and the desktop app call `locket exec`. Every old command name keeps working as a hidden alias. Only the help text, docs and skill change to the new names.
3. **Passkeys are also a user-verification factor** (`locket-platform/src/verification/passkey.rs`, `external_fido2.rs`), not only an unlock path. Removing a working factor violates the auth policy ("preserve working login methods until the replacement is verified"). **Change from the proposal: passkeys stay, hidden from default help.**
4. **`ci` does not depend on automation clients** (no references in `commands/ci.rs`). Deleting clients removes delegated access, which only narrows authority; existing registered clients stop working, which is the intended revocation.
5. `install-hooks` (git pre-commit hook) is not `hook` (shell integration). Only the shell integration is deleted.

## Auth decisions (ds-auth)

Profile: **Local, no online identity**. The unlock cache is a local session holding vault keys.

- **Renewing unlock.** Idle timeout 2 h, absolute maximum 12 h from the original unlock, screen lock / sleep / logout still lock immediately. The auth policy's starting point for privileged sessions is 15–30 min inactivity; **deliberate exception**: because screen lock and sleep already lock the vault, the idle timer only runs while the user is at an unlocked machine, and the earlier absolute 8 h lifetime caused mid-session lockouts that pushed users toward longer TTLs. Both values are configurable (`agent.unlock_idle`, `agent.unlock_max`). Only **successful agent-mediated delivery of at least one secret value** renews: a consumed `run`/`exec`/`compose` grant that injected values, `ResolveReference`, desktop reveal/copy (renewing every vault whose key authorized the read, including `@shared` for linked values). Grant issuance alone, unused grants, status calls, the status stream, team-sync ticks, IDE registration, MCP metadata reads and writes, and heartbeats never renew. Renewal never moves the absolute maximum, so the worst case (an agent running `locket run` in a loop) is today's absolute lifetime. The maximum is a **monotonic** deadline fixed at unlock, so a wall-clock change can't extend it; only a fresh authenticated unlock starts a new session. Default when nothing is configured: idle 2 h, maximum 12 h (today's unset default is 15 min absolute; this is the deliberate relaxation). The daemon's 24 h ceiling on any requested duration stays and applies to every caller (CLI, desktop, VS Code, batch, raw RPC). **The agent reads `agent.unlock_idle` from its own user config; callers can shorten the idle timeout or maximum for one unlock but can never disable or lengthen idle expiry over RPC.** CLI paths that decrypt locally with silently loaded keys (`exec`, `compose`, `get`, `run` when `local_keys_load_silently`) don't involve the agent's held key and therefore don't renew it; this is documented, not changed.
- **Unlock when needed.** Scope (Gemini review): only **approved `run <policy>` and `compose` on non-dangerous profiles**. `get --reveal/--copy`, ad-hoc `run -- <cmd>`/`exec` and dangerous profiles keep today's error with the command to run. A terminal test alone isn't a trust boundary: an AI harness can provide PTYs. So an automatic unlock **always requires local user verification (Touch ID) with an operation-bound reason**, which is stricter than plain `locket unlock` (verification only with `--verify-user`). Reason text names the vault, the action and the recipient, e.g. "Unlock *app (dev)* and give its secrets to `npm run dev` in ~/code/app?", or for reveal/copy "…and show `API_KEY` in the terminal" / "…copy `API_KEY` to the clipboard". The retry is bound to that exact action. If `@shared` is the locked vault, the prompt names the Global Vault and unlocks it (with the project, in one verification). If verification is unavailable or cancelled, or `LOCKET_NO_PROMPT`/`LOCKET_NO_AUTO_UNLOCK`/`CI` is set, or stdin/stderr aren't terminals, the existing `UnlockRequired` error and exit code stay unchanged, with the one-line command to run. The reveal stdout-is-a-terminal guard stays. Existing implicit unlock on a cache miss in the `require_agent` path (`exec/run.rs` `prepare_policy_sources`) goes through the same gate.
- **Passkeys** stay (constraint 3).
- **Automation clients** are deleted. The agent **explicitly** rejects every envelope carrying legacy `payload.auth` before dispatch ("automation clients were removed in 0.4"); just deleting the auth code would fail open, since request payloads don't deny unknown fields, and the `authenticated_automation` verification bypass (`transport/server.rs` `required = if authenticated_automation`) is removed. Recovery restore skips managed client private keys. A cleanup (`locket doctor --fix`, and automatically on the first agent start on 0.4) deletes `automation_clients`, nonce and private-key-ref rows and wipes the referenced Keychain items and wrapped key files; until it runs, `doctor` reports them. Remaining references to remove: `AgentUnlockGrantLifecycle.tla` challenge/auth actions, `locket-agent/src/authz_conformance.rs`, `commands/diagnostics.rs` client checks, `commands/policy.rs` (~2201), `extensions/vscode/src/agentClient.ts`. Upgrading requires an agent restart (install-local already restarts it). `AgentAuthzProtocol.tla` drops the client principal along with the standalone model.

## Release 1: fewer prompts and dead ends

### WP1 Renewing unlock (agent crate + formal)
Owner: one delegate. Files: `locket-agent/src/state/{unlock_cache,session_lock,status}.rs`, `transport/server.rs`, the handlers that deliver values, `locket-cli/src/commands/{vault/lock.rs,config/spec.rs,agent.rs}`, desktop countdown (`locket-app/src-tauri/src/agent_client.rs`), `formal/tla/AgentUnlockGrantLifecycle.*` (+ traces), affected Lean modules, docs.
- `UnlockEntry` gains a monotonic `hard_deadline` (fixed at unlock), `last_delivery_at` and `idle_timeout`; expiry = min(last_delivery + idle, hard_deadline). Expiry is checked at grant authorization and again at value delivery, and either deadline revokes outstanding grants and IDE sessions for that vault.
- Give each unlock a stable `unlock_generation`; team sync uses it (instead of comparing expiry timestamps, `handlers/team_sync.rs` ~629) to recognize the same unlock session.
- Renewal hook: one function called only from the delivery points listed under "Auth decisions"; a test enumerates RPCs and asserts which ones renew. VS Code terminal autobind's `RequestGrant(ResolveReference)` must not renew until a value is actually resolved.
- `expire_unlocks` partitions drained entries by cause (`IdleExpired` vs `TtlExpired`); `record_last_locks` dates each at its own deadline. Renewal wakes `unlock_cache.changed` and publishes a debounced status update so desktop countdowns move.
- Config: `agent.unlock_idle`/`agent.unlock_max` get a ≤ 24 h `DurationMax` in `config/spec.rs`; desktop Settings (`handlers/config.rs`, `Settings.vue`, `App.vue` default) show both, and writing either name keeps the pair consistent.
- `agent.unlock_ttl` (existing, user has `8h`) becomes the absolute maximum, so existing configs keep their meaning; `agent.unlock_max` is the new name and `agent.unlock_ttl` an alias. If both are set, `agent.unlock_max` wins and `config list`/`doctor` warn once. `--ttl` on `unlock` sets the maximum for that unlock. New `agent.unlock_idle` (default 2 h, `0`/`off` disables idle expiry).
- New `SessionLockSource::IdleExpired` (`idle_expired`) audit metadata.
- Status reports `unlock_ttl_seconds` = time until the earlier of the two deadlines (desktop countdown keeps working), plus `unlock_idle_seconds` and `unlock_max_seconds`.
- Tests: renew on value delivery, no renew on status/stream/team-sync, absolute cap holds under continuous use, idle expiry writes one `LOCK` row with `idle_expired`, config alias round-trip. TLA+ invariant: no key held past `unlocked_at + max`; liveness unchanged.

### WP3 Unlock when needed; `run` absorbs `exec`
Owner: one delegate, after WP2 merges. Files: `locket-cli/src/commands/exec/{run,exec,compose}.rs`, a shared helper next to `commands/vault/lock.rs`, `main.rs` (`RunArgs` only).
- `run`, `exec`, `compose`, `get --reveal/--copy` on a locked vault, under the gate in "Auth decisions → Unlock when needed": print "Vault <name> is locked; confirm with Touch ID to unlock it for <action>.", request the agent unlock with `verify_user=true` and the operation-bound reason, retry the same action once. A new optional `reason_detail` field on the unlock RPC carries the action text; the agent builds the final dialog text and caps its length.
- `locket run -- <cmd> [--secret X | --all]` does what `exec` does today (shared implementation, same flags). `exec` stays as a hidden alias.
- Tests with a fake TTY / injected unlocker: locked + TTY → one verified unlock + run; the unlock request has `verify_user=true` and the action in its reason; locked + no TTY → `UnlockRequired` exit code; `LOCKET_NO_PROMPT` → no prompt; verification unavailable or cancelled → clean error, child never spawned; MCP path never prompts; the `require_agent` cache-miss path obeys the same gate.

### WP4 One-step `setup` with simple-policy approval
Owner: one delegate, after WP2 merges. Files: `locket-cli/src/commands/project/{setup,init,onboarding,detect,bootstrap}.rs`, `commands/policy*.rs`, `main.rs` (`Setup`/`New`/`Init`/`Bootstrap` only).
- `locket setup` with no subcommand in an uninitialised directory: create the project (the `init` options become `setup` flags; `--template` covers `new`), import `.env*` files it finds (preview, `--keep` semantics, never overwrite), detect runnable commands (`detect.rs`), write `locket.toml` policies, then approve. In an initialised project it shows the checklist that `bootstrap` shows today and offers the next missing step. `setup status|agent|share` keep working. `new`, `init`, `bootstrap` stay as hidden aliases.
- **What approval does and doesn't cover.** A cloned repo controls `package.json` scripts, lifecycle hooks, Make recipes and Compose files, and today's approval digest covers the Locket policy, not the script body. So the short path doesn't claim more than today's approval: it trusts the repo's command the same way. What it must not do is approve anything *wider* than a plain "these variables from this vault to this command". The prompt therefore shows **what will actually run** (the resolved script body or Make recipe, not only `npm run dev`) and where values come from.
- **Simple policy** (an allowlist on the *effective* configuration; anything else uses today's full approval unchanged):
  1. the command came from `detect.rs` for this project as a package script or Make target (not Docker/Compose, which can mount host paths or run privileged containers), is `CommandSpec::Argv`, is not a migration task (`migrate`, `db:migrate`, …), and was read without following symlinks;
  2. its profile is not dangerous;
  3. every variable resolves from this project's own vault: no `@shared` links, no `lk://` references, no IDE source, no external sources;
  4. no `[paths]` scope in `locket.toml` matches the command (path scopes can add secrets or switch profiles), no ACL override, no `inherit_env`/merge/passthrough mode beyond the default;
  5. egress settings at their defaults, no `confirm`/user-verification field present;
  6. `locket.toml` did **not exist** before this `setup` run (any repo-supplied file always gets full review), and the resulting document has empty `path_scopes`, `variables`, `secret_access` and no `output_redaction` override; each command policy has `env_mode = Minimal`, empty `inherit_env`, `override_behavior = Locket`, empty `external_env_sources` and `shared_secrets`, `allow_remote_docker = false`, `allow_extra_args = false`, no `ready_when`, default `ttl`;
  7. the policy document is written by `setup` in this same invocation.
- `setup` stages the policies in memory, asks, then writes `locket.toml` and approves atomically (as `policy refresh` does today); declining writes nothing. `PolicyApprovalOperation` gains `SetupSimple` on both the local and agent paths.
- Simple policies are approved with one `y/N` confirmation that lists, per policy, the command, the resolved script body (including `pre<task>`/`post<task>` hooks for package scripts), the profile and the variable names, together in one prompt. It requires a TTY, is never reachable from MCP, the agent RPC surface or `--yes`, reuses the existing post-confirmation source recheck and audited writer (`policy_approval.rs`), and writes the same `POLICY_UPDATE` row with `approval: "setup_simple"` plus a hash of the shown script body.
- Follow-up, not in this WP: bind approval to the script body so a changed `dev` script needs re-approval. It changes every policy digest, so it needs its own re-approval plan.
- Profiles: `use` and `profile` are hidden from default help (WP2). `setup` creates one profile named `dev` unless told otherwise.
- Tests: end-to-end "fresh dir with `.env` and `package.json` → `setup` (one confirmation) → `run dev` succeeds"; one test per predicate clause showing it falls back to the full approval (including a pre-existing repo `locket.toml`, a `[paths]` scope, a compose service, an `@shared` link, a dangerous profile); the prompt shows the script body; non-TTY and `--yes` never take the short path; MCP has no path to it.

## Release 2: a small, clear command set

### WP2 Command surface and deletions
Owner: one delegate, first (it owns `main.rs`'s `Command` enum; WP3/WP4 start from its merge).
- New groups (subcommands call the existing implementations):
  - `check {scan, duplicates, parity, diff, discover}`; `check` alone runs a combined metadata-only summary.
  - `ai {mcp, context, run, redact}` (`ai run` = `ai-safe`).
  - `backup` (= `export`), `restore` (= `import-bundle`), `restore --check` (= `bundle verify`).
  - `shared {…existing…, promote, link, unlink, usages}`.
  - `get` covers `reveal` and `cp`.
- Every old name keeps working as a hidden alias with identical behaviour and output (hooks, MCP configs and agents call them).
- Default `locket --help` shows exactly: `setup run compose import set get list unlock lock status doctor shared team migrate backup check ai`. `locket help --all` (and `locket --help-all`) shows every command, grouped: Everyday, Shared, Team, Checks, AI, Backup, Migration, Advanced.
- **Delete shell integration**: `shellenv`, `hook`, `allow`, `deny`, their store records/consent code, docs and tests. Keep `install-hooks`.
- **Delete automation clients**: `client` CLI, agent `handlers/clients.rs`, transport auth for client keys, `formal/tla/AutomationClientAuth.*`, desktop/VS Code references. `doctor` reports leftover client records once.
- Update README, `docs/`, `skills/using-locket/SKILL.md`, the desktop app's suggested commands and the VS Code extension to the new names.
- Tests: snapshot of default help; snapshot of `help --all`; every old name still parses to the same command (table test); removed commands give "removed in 0.4: …" with the replacement where one exists.

### Review record

Codex (gpt-6.2-sol, xhigh) and Gemini (4 Neon, high) reviewed the auth decisions independently on 2026-11-29 and agreed: WP1 sound with changes, WP3 and WP4 unsound as first written, WP2 client deletion sound with changes. No disagreements; Gemini's narrower WP3 scope (approved policies only) was adopted. All changes above are from that review; the claims were checked against `transport/server.rs` (verification bypass), `vault/recovery.rs` (client key restore), `policy/edit.rs` (digest scope) and `vault/lock.rs` (unlock verifies only with `--verify-user`).

## Release 3: two-step team join (design first)

WP5, design only in this branch: a spec in `docs/superpowers/specs/` for `team invite <name>` → one-time code, `team join <code>`, short authentication string (commit-then-reveal so neither side can grind a matching phrase), automatic device keys, shared-folder default delivery, local-value-wins conflicts. Plus a TLA+ pairing model and an update to `TeamSyncAndAuditWitness`. Reviewed with `/ds-consult` before any protocol code is written.

## Integration and checks

- Each WP lands as its own commit series on `feat/simplify-ux`, reviewed by me before merge. No version bump, push, release or `install-local` without the user.
- Builds and tests run through `compute run` with `CARGO_TARGET_DIR=/Volumes/Scratch/locket/cargo/<worktree>`; tests never touch the real Keychain, agent socket or `~/Library/Application Support/dev.0xdoublesharp.Locket*`.
- Per WP: focused tests plus `make clippy`. Once at the end: `make ci-local`, TLC on changed models, Lean build if a proof changed.

## Status (2026-11-29)

| WP | State |
|---|---|
| WP2 command surface + deletions | merged (`135f37b0`); `hook install/status/scan-push` (Git scanner hooks, mislabelled "shell hook" in old help) restored in `1a715745` |
| WP2b legacy automation-client cleanup | merged; deletion restricted to `automation-client:<id>` Keychain accounts and `<store>/automation-clients/<id>.key` |
| WP1 renewing unlock | merged (`01c92a9a`); agent+CLI suites, clippy, TLC model/canary and all trace replays pass on the merge |
| WP3 unlock when needed; `run --` | merged; agent forces Touch ID whenever an unlock carries an action reason and labels the vault itself; old silent cache-miss unlock removed; suites (2,456) and trace replays pass on the merge |
| WP4 one-step `setup` | merged; clippy + core/store/platform/CLI/agent suites (2,449) pass on the merge; policy model TLC passes (4,840 states). Any non-simple policy sends the whole batch to full review; `setup` makes passkey registration opt-in (plain `init` unchanged) |
| WP5 team join design | done: v2 spec, verified model (`a22a79c0`), recheck applied (`d930ca8f`); gate passed |
| WP6 team join implementation (core, agent, CLI) | merged with independent-review fixes; suites (2,489) pass on the merge |
| WP6b desktop invite/approve dialog | merged; Tauri security check, desktop clippy + Rust tests, 461 UI tests, typecheck and lint pass |
| Follow-up (not scheduled) | `team sync` conflict UX (local value wins, one prompt) — orthogonal to pairing, would change `team sync now` JSON; needs its own small design |

### Branch gates (2026-11-29)

- Final HEAD (`34cdee04`+): workspace clippy and all TLA+ trace replays pass; `make test` passes except two tests in `crates/locket-cli/tests/formal_noninterference_conformance.rs` (`import` reports "the running agent did not report its version"). They fail identically on `main` (`033ee394`) when built in cargo-steward's default target directory and pass with `CARGO_TARGET_DIR=/Volumes/Scratch/locket/cargo/integrate`, so this is a pre-existing environment dependency, not a regression. Follow-up: find why the target directory changes the agent probe result.
- Store upgrade: new columns on existing tables are added with guarded `ALTER TABLE`; `upgrades_existing_team_sync_outbound_rows_to_statement_v1` covers a 0.3.25 `team_sync_outbound`.
- Size: Rust outside tests 152,642 → 156,240 lines (+3,598); all Rust +2,695. The ~9k lines removed with shell integration and automation clients are outweighed by team join, its formats and models, renewing unlock and one-step setup.

- `scripts/formal-check.sh`: all nineteen TLC configurations, twenty expected violations and all sixteen Lean modules pass.

- `make ci-local`: fmt, Tauri security, clippy, all tests, leak canary and bench policy pass. `supply-chain-local` fails on RUSTSEC-2026-0620 (`curve25519-dalek` 4.1.3 and 5.0.0, AVX-512 backend), published 2026-11-29. The lockfile entries are unchanged from `main`, so `main` fails the same check; no Locket build enables AVX-512. Follow-up: bump to `curve25519-dalek >= 5.1.0` and find the 4.1.3 dependent, in its own change.
- Environment follow-up: `compute run` resolves `bash` to `/bin/bash` 3.2, which breaks `set -u` scripts with empty arrays (`bench-smoke.sh`); run gates with Bash 5 first on `PATH`.

### Final gates & follow-up closeout (2026-12-01)

- **Follow-ups closed on `feat/simplify-ux`** (`b27d7aa5`..`39c559b3`):
  - Fixed `formal_noninterference_conformance` `sun_path` socket length failure under default `TMPDIR` (`8feec3ad`); all 5 pass under default `TMPDIR` and `TMPDIR=/Volumes/Scratch/locket/t`.
  - Fixed macOS `/bin/bash` 3.2 empty-array handling (`${arr[@]+"${arr[@]}"}`) across 11 scripts (`b591f33a`); `make bench-ci` passes with `/usr/bin:/bin` first on `PATH`.
  - Bumped `curve25519-dalek` `5.0.0 → 5.1.0` (`b591f33a`). `RUSTSEC-2026-0620` now flags only `curve25519-dalek 4.1.3` (transitively pulled by `age 0.11.5 → x25519-dalek 2.0.1`; crates.io has no patched 4.x release yet, and Locket never enables AVX-512).
  - Hardened agent pairing/outbox/UTF-8 scanning, status heartbeat expiry ordering, `CreateJoinInvite`, Desktop live unlock countdown, `TeamJoinPanel` focus/delivery-pending states, `Settings` legacy `agent.unlock_ttl` reset, CLI `setup --literal` / clean decline / static-check scoping / `--manual` folder conflict guard, and `InitRollback` device cleanup.
  - Added detailed passkey ceremony prompts (`Step 1 of 2` / `Step 2 of 2` with vault, label, and RP), `locket unlock --verify-user --reason <REASON>` (enabling foreground AI agents to trigger a verified, store-labeled OS prompt naming vault, profile, dangerous status, and purpose without silent keychain unlock), passphrase-only pre-check before Touch ID, grouped batch grant summaries, teammate + device fingerprint in join approval prompts, and updated [`skills/using-locket/SKILL.md`](../../../skills/using-locket/SKILL.md) + [`README.md`](../../../README.md).
  - Fixed Windows-target Clippy lints (`local_time.rs`, `mutations_tests.rs`) and raised the `formal` CI job in `.github/workflows/formal-and-memory.yml` to `COMPUTE_JOBS: "4"` and `timeout-minutes: 90`.
- **Verified green before merge to `main`**:
  - `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings`, `x86_64-pc-windows-gnu` Clippy on `locket-platform`.
  - Full Rust workspace suite: **2,957 passed, 0 failed** across 63 test targets (`locket-core`, `locket-crypto`, `locket-store`, `locket-platform`, `locket-scan`, `locket-exec`, `locket-docker`, `locket-agent` + `tla_trace_conformance`, `locket-desktop`, `locket-cli` + `mutation_killers` + `formal_noninterference_conformance`).
  - `scripts/formal-check.sh`: all **19** TLC configurations, **20** expected violations, and **16** Lean modules pass.
  - `scripts/formal-trace-check.sh` and `OFFLINE=1 STRICT=1 scripts/miri-check.sh` pass.
  - `make supply-chain-exceptions`, `make third-party-notices`, `make distribution-check`, `make docs-check`, `make leak-canary`, `make bench-ci` (`/bin/bash`), `make dependency-hygiene`, `scripts/mutation_smoke_test.py`, `scripts/installed_native_test.py`, `scripts/validate-local-user-auth-real-host.sh --dry-run`, `scripts/validate-packaged-os-canaries.sh --dry-run` all pass.
  - Desktop UI (`make app-ui-check` + `build`): **485/485** Vitest tests pass; VS Code extension: **164/164** tests pass; clean-home CLI walkthrough verified.
