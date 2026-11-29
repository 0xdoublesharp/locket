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

- **Renewing unlock.** Idle timeout 2 h, absolute maximum 12 h from the original unlock, screen lock / sleep / logout still lock immediately. The auth policy's starting point for privileged sessions is 15–30 min inactivity; **deliberate exception**: because screen lock and sleep already lock the vault, the idle timer only runs while the user is at an unlocked machine, and the earlier absolute 8 h lifetime caused mid-session lockouts that pushed users toward longer TTLs. Both values are configurable (`agent.unlock_idle`, `agent.unlock_max`). Only user-initiated value delivery renews: grant issuance for `run`/`exec`/`compose`, `get --reveal/--copy`, desktop reveal. Status calls, the status stream, team-sync ticks, MCP metadata reads and heartbeats never renew. Renewal never moves the absolute maximum.
- **Unlock when needed.** Only when stdin and stderr are terminals and the caller is not MCP/CI. It runs the same unlock as `locket unlock --project <this>` (same Touch ID / Keychain path, same audit row), then retries once. Without a terminal the existing `UnlockRequired` error and exit code stay unchanged, with the one-line command to run.
- **Passkeys** stay (constraint 3).
- **Automation clients** are deleted; the agent rejects their requests, and the store records stay readable only to report "N automation client records remain from before 0.4; they no longer grant access" in `doctor`.

## Release 1: fewer prompts and dead ends

### WP1 Renewing unlock (agent crate + formal)
Owner: one delegate. Files: `locket-agent/src/state/{unlock_cache,session_lock,status}.rs`, `transport/server.rs`, the handlers that deliver values, `locket-cli/src/commands/{vault/lock.rs,config/spec.rs,agent.rs}`, desktop countdown (`locket-app/src-tauri/src/agent_client.rs`), `formal/tla/AgentUnlockGrantLifecycle.*` (+ traces), affected Lean modules, docs.
- `UnlockEntry` gains `last_used_at` and `idle_timeout`; expiry = min(last_used + idle, unlocked_at + max).
- `agent.unlock_ttl` (existing, user has `8h`) becomes the absolute maximum, so existing configs keep their meaning; `agent.unlock_max` is the new name and `agent.unlock_ttl` an alias. `--ttl` on `unlock` sets the maximum for that unlock. New `agent.unlock_idle` (default 2 h, `0`/`off` disables idle expiry).
- New `SessionLockSource::IdleExpired` (`idle_expired`) audit metadata.
- Status reports `unlock_ttl_seconds` = time until the earlier of the two deadlines (desktop countdown keeps working), plus `unlock_idle_seconds` and `unlock_max_seconds`.
- Tests: renew on value delivery, no renew on status/stream/team-sync, absolute cap holds under continuous use, idle expiry writes one `LOCK` row with `idle_expired`, config alias round-trip. TLA+ invariant: no key held past `unlocked_at + max`; liveness unchanged.

### WP3 Unlock when needed; `run` absorbs `exec`
Owner: one delegate, after WP2 merges. Files: `locket-cli/src/commands/exec/{run,exec,compose}.rs`, a shared helper next to `commands/vault/lock.rs`, `main.rs` (`RunArgs` only).
- `run`, `exec`, `compose`, `get --reveal/--copy` on a locked vault: in a terminal, print "Vault <name> is locked. Unlocking…", unlock it exactly as `locket unlock --project` would, retry once. Otherwise unchanged error. `LOCKET_NO_AUTO_UNLOCK=1` disables it.
- `locket run -- <cmd> [--secret X | --all]` does what `exec` does today (shared implementation, same flags). `exec` stays as a hidden alias.
- Tests with a fake TTY / injected unlocker: locked + TTY → one unlock + run; locked + no TTY → `UnlockRequired` exit code; unlock cancelled → clean error, child never spawned; MCP path never prompts.

### WP4 One-step `setup` with simple-policy approval
Owner: one delegate, after WP2 merges. Files: `locket-cli/src/commands/project/{setup,init,onboarding,detect,bootstrap}.rs`, `commands/policy*.rs`, `main.rs` (`Setup`/`New`/`Init`/`Bootstrap` only).
- `locket setup` with no subcommand in an uninitialised directory: create the project (the `init` options become `setup` flags; `--template` covers `new`), import `.env*` files it finds (preview, `--keep` semantics, never overwrite), detect runnable commands (`detect.rs`), write `locket.toml` policies, then approve. In an initialised project it shows the checklist that `bootstrap` shows today and offers the next missing step. `setup status|agent|share` keep working. `new`, `init`, `bootstrap` stay as hidden aliases.
- **Simple policy** (all must hold; anything else uses today's approval flow unchanged):
  1. the command came from `detect.rs` for this project (package script, Makefile target, compose service), not free text;
  2. its profile is not dangerous;
  3. every variable resolves from this project's own vault: no `@shared` links, no path scopes pointing outside the project root;
  4. no egress allowance or network grant beyond the policy defaults, no `confirm` or user-verification requirement relaxed;
  5. the policy document is written by `setup` in this same invocation.
- Simple policies are approved with one `y/N` confirmation that lists command, profile and variable names, together in one prompt for all simple policies. It requires a TTY, is never reachable from MCP, the agent RPC surface or `--yes`, and writes the same `POLICY_UPDATE` audit row with `approval: "setup_simple"`.
- Profiles: `use` and `profile` are hidden from default help (WP2). `setup` creates one profile named `dev` unless told otherwise.
- Tests: end-to-end "fresh dir with `.env` and `package.json` → `setup` (one confirmation) → `run dev` succeeds", each predicate clause failing falls back to the full approval, non-TTY never auto-approves, MCP has no path to it.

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

## Release 3: two-step team join (design first)

WP5, design only in this branch: a spec in `docs/superpowers/specs/` for `team invite <name>` → one-time code, `team join <code>`, short authentication string (commit-then-reveal so neither side can grind a matching phrase), automatic device keys, shared-folder default delivery, local-value-wins conflicts. Plus a TLA+ pairing model and an update to `TeamSyncAndAuditWitness`. Reviewed with `/ds-consult` before any protocol code is written.

## Integration and checks

- Each WP lands as its own commit series on `feat/simplify-ux`, reviewed by me before merge. No version bump, push, release or `install-local` without the user.
- Builds and tests run through `compute run` with `CARGO_TARGET_DIR=/Volumes/Scratch/locket/cargo/<worktree>`; tests never touch the real Keychain, agent socket or `~/Library/Application Support/dev.0xdoublesharp.Locket*`.
- Per WP: focused tests plus `make clippy`. Once at the end: `make ci-local`, TLC on changed models, Lean build if a proof changed.
