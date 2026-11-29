# Project Resolution, CLI & Onboarding

This file is part of the normative Locket v1 specification. Start at [index.md](index.md).

## Project Resolution

Resolution algorithm:

1. Find `locket.toml` by walking upward from the current directory.
2. If not found, return `ProjectNotFound`.
3. Read `project_id` from `locket.toml`.
4. Canonicalize and hash the project root path.
5. Match `project_id` to a stored project.
6. Verify the current root hash is in the project's trusted root hashes.
7. Resolve active profile from CLI flag, environment override, project config, live shell grant, or stored default.

Default relocation policy is `fail`: a copied or moved `locket.toml` must not silently access an existing local vault. Users can intentionally trust the new path with `locket project trust-root`, which adds the current root hash to the project's trusted root set and records an audit event.

Minimal project file:

```toml
schema_version = 1
project_id = "lk_proj_..."
name = "my-app"
default_profile = "dev"
```

The project file must not contain secret values, encrypted secret blobs, wrapped keys, grant tokens, or machine-local unlock state.

Projects may also declare metadata-only path scopes for monorepos:

```toml
[commands.dev]
argv = ["pnpm", "dev"]

[paths."apps/api"]
profile = "dev"
required_secrets = ["DATABASE_URL"]
optional_secrets = ["STRIPE_SECRET_KEY"]
```

Path scopes are project-relative env sets, not secret stores. The deepest matching `[paths."..."]` entry extends the selected `[commands.<policy>]` entry for `locket run`, `locket env inspect`, Docker, and Compose execution from that subtree. A path scope may add `required_secrets`, add `optional_secrets`, and select a profile; normal policy validation, source precedence, conflict handling, and audit rules still apply.

The upward search for `locket.toml` stops at the filesystem root, at the first parent that cannot be read, or when canonicalization fails. In nested projects, the nearest `locket.toml` wins.

Directory hashes used by trusted roots, directory grants, and shell grants are `SHA-256` of the canonicalized absolute path bytes after Unicode NFC normalization. Symlinks are followed during canonicalization. On case-insensitive filesystems the on-disk casing is preserved; Locket does not lowercase paths. Two `locket.toml` files at paths that canonicalize to the same bytes hash identically.

`locket allow` operates on the project root directory, not the current working subdirectory. Running `allow` from any descendant of the project root grants the root, and any later `cd` within the same project root retains the grant. `locket allow` requires the current root hash to be trusted; if it is not, the command fails with `ProjectRootNotTrusted` before any grant is created.

## CLI Contract

This section describes the full CLI surface.

Secret names must use portable environment variable syntax by default: `^[A-Z_][A-Z0-9_]*$`. Non-portable names are rejected.

Profile names must match `^[a-z][a-z0-9_-]{0,63}$` so they appear unambiguously in `lk://profile/KEY` references and on every surface. Reserved profile names: `_default` (reserved for tool internals).

Core commands:

```bash
locket init [--name <name>] [--profile <name>] [--recovery-code]
locket identity init
locket set <KEY> [--source user-local|machine-local|team-managed] [--description <text>] [--owner <name>] [--tag <tag>] [--required]
locket get <KEY>
locket get <KEY> --reveal
locket get <KEY> --copy
locket rm <KEY> [--source user-local|machine-local|team-managed]
locket purge <KEY> [--source user-local|machine-local|team-managed] [--version N | --all-versions]
locket list [--all] [--project <PROJECT>] [--profile <name>] [--json]
locket lock
locket unlock [--project <PROJECT>] [--shared] [--ttl <SECONDS>] [--verify-user]
locket unlock --all [--ttl <SECONDS>] [--verify-user]
locket keychain migrate [--json]
locket shared unlock [--ttl <SECONDS>]
locket passkey register
locket passkey list [--all]
locket passkey remove <passkey>
```

`locket identity init` creates or verifies the machine/user-scoped local identity: OS keychain master key, local device private keys, passphrase fallback when needed, and the local recovery envelope. It displays the recovery code only when creating a new local identity. Re-running it on a machine with a valid identity is idempotent and never creates project records.

`locket init` is atomic: either `locket.toml`, local store project records, trusted root, default profile, project/profile keys, local identity bootstrap when needed, `.gitignore` changes, `.env.example` block, and audit row all succeed, or the operation rolls back every Locket-owned change it can safely remove. Default init does not force an offline recovery-code ceremony for every new project; pass `--recovery-code` to create and display one during setup, or run `locket recovery rotate` later while the vault is still accessible. If a local identity already exists, `init` reuses it and must not create a project-specific master key or project-specific recovery code. If `locket.toml` already exists and its `project_id` matches an existing local project, `init` exits successfully with a notice, writes no new rows, and never re-displays the recovery code. If a prior failed init left `locket.toml` without a matching local store project record, the next `locket init` treats that file as resumable partial state: it validates the file, completes missing store/key/profile setup, and either commits the full init or leaves the file unchanged with a typed error. When such a resumed init generates a new master key (the store has no project key rows) while `.locket/recovery/envelope.bin` exists, the envelope still holds the earlier vault key and cannot recover this vault. Init leaves the envelope unchanged and prints `warning: the existing recovery envelope (.locket/recovery/envelope.bin) belongs to a previous vault key and will not recover this vault; run \`locket recovery rotate --reseal\` ...`. Init has no JSON output.

`locket set <KEY>` creates version `1` for a selected source and fails with `SecretAlreadyExists` if that `(profile, key, source)` already exists with `SecretState::Active`. If the row exists with `SecretState::Deleted`, `set` fails with `SecretDeleted`; it must not silently reactivate tombstoned history. Reactivation requires an explicit future restore command, not v1 `set`. Secret values are collected only through a secure no-echo TTY prompt, an explicitly configured secure editor flow, or piped stdin when stdin is not a TTY. v1 has no `--value` flag and does not accept secret values through argv, environment variables, shell history-friendly prompts, or logs. If stdin is not a TTY, exactly one UTF-8 secret value is read from stdin; empty input, multiple NUL-separated values, or no input fails with `ConfigError`. If stdin is a TTY and no secure prompt/editor is available, `set` fails closed. Metadata flags populate `SecretMeta` at creation time; `--tag` may be repeated. Updating an existing active source requires `locket rotate <KEY> --source <source>`. Without `--source`, `set` targets `user-local` but refuses to proceed when the same logical key already exists in another source, forcing the user to choose an explicit override source. `team-managed` writes require an appropriate team role.

`locket get <KEY>` resolves the active source by the source precedence rules. `locket list` shows active secrets and all active sources for each logical key so overrides are visible. `locket list --all` also includes deleted sources and deprecated version counts with state labels. `--project` selects a registered vault by ID, name, trusted root, or `@shared`, and `--profile` lists that profile instead of the default one; both read metadata only. `--json` prints the profile's names with their source, version and state (and link targets), never values; tombstoned secrets are hidden from the default list and from `.env.example`.

`locket rm <KEY>` tombstones the selected source in the target profile by setting `SecretState::Deleted`, setting `SecretMeta.deleted_at = now`, and preserving encrypted history. `locket purge <KEY>` is the destructive operation: it permanently removes selected encrypted value versions and keyed fingerprints for the selected source after typed confirmation of the profile, source, secret name, and version scope. `purge --version N` on an active source may target only versions already in `SecretVersionState::Deprecated`; it must not purge the current version of an active source. `purge --version N` on a deleted source may target `Current` or `Deprecated` versions because the source is already retired. Targeting an already `Purged` version is an idempotent metadata-only no-op: it exits successfully, prints an already-purged notice, and writes no new `PURGE` row. `purge --all-versions` requires the source to already be `SecretState::Deleted`; it purges every encrypted version for the selected source and keeps metadata tombstones for audit/history. The `secrets` row remains `Deleted`; `secret_versions` rows remain present with `state = Purged` and `purged_at` set, while blobs and keyed fingerprints are removed. Purge requires Owner or Maintainer role for team-managed secrets and local ownership for user/machine-local secrets. If more than one source exists for a key, `rm` and `purge` require `--source`; they do not silently delete whichever source currently wins precedence. Audit rows remain metadata-only and record `PURGE`; no purge flow prints or logs the value.

`locket lock` clears agent-held keys and live grants. Without the agent it is a no-op that exits successfully. The `LOCK` audit records key and grant cleanup.

An agent unlock lasts for its TTL from the moment of unlock; using the vault does not extend it. `locket unlock` (single, batch and `--all`) prints `unlocked_until: <local time>`, such as `unlocked_until: 2026-11-28 22:07:33 PST`: the earliest expiry among the vaults it unlocked. `locket status` prints the project's `unlocked_until` line, and `status --json` adds `unlocked_until_unix` and `unlocked_until`, while the agent holds the vault. When the TTL elapses the agent writes a `LOCK` audit row with `source: ttl_expired` and an `agent.log` line. Prefer plain `locket unlock --all`, which uses `agent.unlock_ttl`, over a long `--ttl`.

`locket unlock` unlocks the current project in the running agent. Use `--project` to select a registered vault by ID or name, including `@shared`. Inside a project, `--shared` unlocks the project and the Global Vault through independent requests. Outside a project, it unlocks only the Global Vault, as does `locket shared unlock`. The agent caches each vault separately for `--ttl` seconds or the configured `agent.unlock_ttl` (15 minutes by default). `--verify-user` requires fresh local user verification before unlocking. `--all` unlocks every vault in the store through the agent with one OS Keychain root read and skips vaults that have no OS Keychain key. Each successful unlock ends with `keychain: reads=N (root=R legacy=L) migrated=M cli=C agent=A`, which counts the OS Keychain reads each process made (see [agent.md](agent.md)).

`locket keychain migrate` wraps every vault's legacy per-project OS Keychain key under `root:local-v1` once, without unlocking any vault, so later unlocks need one Keychain dialog. See [storage.md](storage.md#migrating-legacy-keychain-items).

Without a running agent, project unlock uses the OS keychain or passphrase fallback for the current CLI invocation. Start the agent with `locket agent start` to cache keys and unlock the Global Vault. Setting `LOCKET_NO_PROMPT=1` makes CLI passphrase and confirmation prompts fail with `TtyRequired`, including when stdin is a terminal. The values `true` and `yes` also work, case-insensitively.

`locket passkey register` registers a platform authenticator or hardware authenticator only for optional CTAP2/WebAuthn PRF key-wrapping or explicit authenticator identity flows. It requires fresh local user verification before registration, verifies the platform supports the requested PRF/hmac-secret or identity capability, stores only public credential metadata in `passkey_credentials`, records backup eligibility/state when the platform exposes it, and writes a `PASSKEY_REGISTER` audit row. If the platform cannot provide the required PRF/hmac-secret capability, registration fails with `ConfigError`; if the verification ceremony fails, registration fails with `LocalUserVerificationFailed`. Locket must not silently register a weaker approval-only credential for a key-wrapping request.

`locket passkey list` displays active registered authenticators: label, credential id prefix, transports, PRF/key-wrapping capability, backup eligibility, backup state, creation date, and last-used date. `locket passkey list --all` also includes revoked credentials with `revoked_at`. Listing never displays private key material, biometric data, raw credential payloads, or full credential ids by default.

`locket passkey remove <passkey>` accepts a passkey label or credential id prefix. It requires fresh local user verification through the configured platform prompt, hardware key, or passphrase fallback, shows the credential metadata that will be revoked, and requires typed confirmation of the label or credential id prefix. Removal is revocation, not hard deletion: Locket sets `PasskeyCredential.revoked_at = now`, excludes the credential from future approval/key-wrapping flows, preserves metadata for audit/history, and writes a `PASSKEY_REMOVE` audit row. Removing a PRF key-wrapping credential must not delete or rewrite existing recovery envelopes; recovery-code support remains mandatory. Locket refuses removal when it would leave a policy-required gate with no usable verification method and no configured recovery/passphrase fallback.

Profiles:

```bash
locket profile create dev
locket profile list
locket use dev
locket profile mark-dangerous prod
locket profile clear-dangerous prod
```

`locket profile create <name>` creates a new profile for the current project. The name must match `^[a-z][a-z0-9_-]{0,63}$` and must not already exist; attempting to create a duplicate name fails with `ConfigError`. Locket generates a new random `ProfileSecret` key and `ProfileFingerprint` key, wraps them under the master-key-derived HKDF wrapping keys, stores the wrapped material in the `keys` table, creates the `Profile` row with `dangerous = false`, and appends the profile id to the owning `Project.profiles`. It writes a `PROFILE_CHANGE` audit row with operation `create`. It does not switch the active profile unless the project has no active/default profile yet; in that first-profile case it also sets the default profile and records that in the same audit metadata.

`locket profile list` displays all profiles for the current project: name, profile id, dangerous flag, active/default indicator, creation date where available, and secret-name counts only. It does not require unlock and does not decrypt or display secret values.

Switching the active profile to a dangerous profile requires typed confirmation of the profile name on every surface, including CLI, UI, tray, shell, and VS Code. `locket use <profile>` does not require unlock; it only updates the persistent default and emits a `PROFILE_CHANGE` audit row. Switching back from a dangerous profile to a non-dangerous profile is allowed without confirmation.

`locket profile mark-dangerous <name>` requires Owner role in team projects and treats solo projects as Owner. It shows the profile name and requires typing that exact profile name before changing the flag. `locket profile clear-dangerous <name>` requires the same Owner role. It is stricter: it first shows a metadata-only summary of policies, command grants, and saved tray actions that will lose dangerous-profile gating, then requires typing `clear <profile-name>` exactly. Both commands write `PROFILE_CHANGE` audit rows with prior and new flag values.

Project maintenance:

```bash
locket
locket status
locket status --fleet [--scan-unmanaged <DIR>] [--json]
locket policy setup --fleet [--project <PROJECT>...] [--json]
locket policy refresh --all [--project <PROJECT>... | --fleet]
locket fleet verify [--verify-for <DURATION>] [--verify-timeout <SECONDS>] [--project <PROJECT>...] [--env-only] [--rerun] [--show-output] [--json]
locket archive --fleet [--archive-root <DIR>] [--without-verify <PROJECT>...] [--project <PROJECT>...] [--json]
locket migrate --fleet [--ttl <SECONDS>] [--verify-for <DURATION>] [--verify-timeout <SECONDS>] [--archive-root <DIR>] [--without-verify <PROJECT>...]
locket setup [status|agent|share]
locket new --from-template <name>
locket project trust-root
locket project list-roots
locket project untrust-root <root-hash>
locket emit-example [--replace]
locket completion <shell>
```

Bare `locket` behaves as `locket status`. It shows active project, active profile, lock state, agent state, running session count, scan warning count, trusted-root state, and one next suggested action if setup is incomplete. `locket setup` is a metadata-only guided entry point for local development: without a project it prints the exact `init`, `import`, policy, and agent setup commands to run; inside a project it prints the active project/profile, policy count, and next safe setup commands. `locket setup agent` prints the receiver/maintainer/accept command sequence for paste-friendly agent onboarding, and `locket setup share` points users to the agent invite, team invite, and sealed bundle paths. Setup guidance must not create files, start agents, modify project state, or print secret values. When `privacy.redact_names = true`, status output uses stable local aliases for project, profile, policy, and secret names while preserving counts and next-action guidance. `locket new --from-template <name>` initializes a new project from a local template at `~/.locket/templates/<name>.toml` or a packaged built-in template. Templates may define profiles, expected secret names, metadata, and command policies, but never secret values. v1 templates are local or bundled only; any future remote/community template channel must define signing, provenance, and review rules before it is enabled.

`locket status --fleet` reports `.env` migration readiness for every registered project. It reads metadata only: it compares key names in live `.env*` files against the target profile, never vault values. The only values it reads are those of two plaintext files on disk that define the same key (see `conflict` and `duplicate` below), compared in memory and never printed. Each project gets one state, checked in this order:

1. `broken_profiles`: a profile is missing its secret or fingerprint key.
2. `pending_approval`: a command policy in `locket.toml` is not approved.
3. `archived`: no live `.env*` files remain on disk, or every remaining one is `empty`. This applies whether or not the project has a policy.
4. `needs_policy`: live `.env*` files remain, but the project has no command policies.
5. `staged`: at least one live file that is not `empty` is not ready.
6. `ready_to_archive`: every live file is ready.

Each file is matched to a target profile by name (`.env.production` → `prod`, `.env.staging` → `staging`, a custom suffix → the matching profile, anything else → the default profile). A file is ready when it is dotenv-formatted, its target profile exists, Locket could read it, every key name in it is in that profile, and one of these holds:

- `ready_by: verified_run`: a run of the currently approved policy revision under that profile succeeded. Only `RUN_POLICY` rows (from `locket run` and `import --verify-policy`) with status `SUCCESS` count, each toward its own profile, and only when the row's `policy_digest` equals the `source_digest` approved for that policy now. Replacing a policy, or moving `default_profile`, and approving the new revision therefore retires every earlier success; a run of the new revision counts again. The same holds after re-approving a policy whose approval predates the current digest: runs before re-approval don't count, and `fleet verify` runs them again. A success that passed by uptime (`ended_by` `interrupt` or `deadline`) counts only when the agent observed the child's lifetime itself (`observed_by_agent: true`); a launcher-reported exit-0 success of a finite check counts either way. Service runs therefore verify only through an agent that holds the vault unlocked; rows written by the local audit key and rows from before Locket recorded observations do not count by uptime. Delayed rows (`delayed: true`, recorded later from the `run-audit-pending/` spool) never count, because any process running as the user can write that spool. `EXEC` rows run an arbitrary command with no policy or revision, so they show that a profile can run locally but never verify it. `PREPARE_EXEC` rows are not counted because they are written before the child starts. A `dev` run never makes a `prod` or `staging` file ready.
- `ready_by: env_probe`: `locket fleet verify --env-only` ran Locket's own probe child under a policy of that profile and found every required and optional name the profile's files provide arriving with the files' values. It counts like a verified run, per profile and only for the policy digest approved now, from `RUN_POLICY` rows with `verification: "env_probe"` and status `SUCCESS` (delayed rows never count), but it is weaker: the app's start was not checked. A verified run outranks it, and env probe rows are neither attempts nor verified runs. Text output labels such a file `ready by env probe, app start not verified`, and `archive --fleet` repeats the label on its confirmation line.
- `ready_by: names_match`: the profile cannot be run locally, so no run is needed. A profile cannot be run locally if it is named `prod`, `production`, `staging` or `stage`, or if it is not the default profile and has no `RUN_POLICY`/`EXEC` rows. Archiving such a file still requires `locket import --archive-if-matching`, which compares values.

Two kinds of file are never ready. A dotenv file that defines no keys (only comments or blank lines) is `empty`: it has nothing to import, so it counts neither as ready nor as staged work, and Locket suggests adding it to `[import] ignore_files` or deleting it. A nested file (one in a subfolder of the project root) is compared with every file in another folder that targets the same profile. For each key both define, Locket compares the two plaintext values in memory, in constant time, and keeps only `same` or `different`; values are never printed or logged. Files are parsed in literal mode, so expansion syntax is compared as written. If any shared key differs, the file is a `conflict`, with the differing key names in `conflict_keys`; for example `packages/database/.env` redefining the root `.env`'s `DATABASE_URL` with another value. Such a file probably belongs to its own project, so Locket prints a `next_nested_project:` line with `locket init --here` for its folder and suggests `locket parity --against <file> --profile <name>`, run from the project root, to compare it with the vault. If every shared key has the same value, the file is a `duplicate`, with those names in `duplicate_keys`. A duplicate is informational: the file keeps its own row, readiness and verification like any other file, and is ready on its own evidence. `archive --fleet` never archives a nested copy as a side effect of archiving the parent. A ready duplicate is archived only as its own target, which may be in the same batch. The check runs against the files on disk, so it clears once the other file is archived. Files in the same folder (such as `.env` and `.env.local`) never overlap with each other, and the root folder's files are never flagged.

Files under the default profile always need a verified run or an env probe. Text output tags each file with its `ready_by` or its blocker. JSON reports `verified_runs` for each project, and `target_profile_verified_runs`, `runnable_locally`, `ready`, `ready_by`, `names_checked`, `template_like`, `empty`, `conflict`, `conflict_keys`, `duplicate`, `duplicate_keys` and `overlap_comparison` (`values`) for each file. Each project also lists `archives`: one entry per successful, not rolled back `ENV_ARCHIVE` operation, newest first, with the archived `file` (a bare file name, as the audit row records it), `profile`, `archive_path`, `location_recorded` and `archived_at_unix_nanos`. Rows written before 0.3.21 carry no path, so `archive_path` is `null`, `location_recorded` is `false`, and text output says `archived before 0.3.21, location not recorded`. Text output prints an `archived:` line for each archive under an archived project. Project `locket status` prints the same `archived:` lines and an `archives` array in `--json` (paths are hidden when `privacy.redact_names = true`). If a file's target profile is missing, the command prints a `next_profile:` line with the matching `locket profile create` command. If the file also looks like a template (`.env.docker`, `.env.ci`, `.env.test` or `.env.testing`), it prints a `next_ignore:` line with the exact `[import] ignore_files = [...]` value to put in that project's `locket.toml`. That value includes any existing entries.

A subdirectory that holds its own `.git` file or directory, such as a git submodule or a nested checkout, is a boundary for the project's env scan, like a nested `locket.toml`: its env files are not attributed to the parent project, so they neither conflict with the parent's files nor hold the project back.

`--scan-unmanaged <DIR>` also walks `DIR` for folders outside registered projects that hold live `.env*` files, and for folders past a `.git` boundary inside a registered project, which are listed with `in_submodule: true` as candidates for their own project. Each listed file reports `empty` when it defines no keys; nothing is deleted automatically. Folders with at least one untracked file are listed under `needs_decision`. Folders whose `.env*` files are all git-tracked are listed under `tracked_templates_only`. Text output collapses the tracked-only folders into a single count line, and the `unmanaged_dirs` summary counts only `needs_decision`. Folders that match a user-level `fleet.ignore_paths` glob are skipped together with everything below them. The summary always carries `unmanaged_scanned`. Without `--scan-unmanaged` it is `false`, `unmanaged_dirs` and `unmanaged_tracked_templates_only` are `null`, and text output prints `unmanaged: not scanned`.

### Fleet batch commands

These commands finish the `.env` migration across every registered project with a few batch commands. Each builds a metadata-only plan from `status --fleet` and then runs the existing per-project operation from each project's root, so validation, approval, and audit rules are the same as for the per-project commands. `--project` narrows any of them to selected projects (name, id, or trusted root; repeatable). The MCP server exposes the plans read-only (`locket_fleet_status`, `locket_fleet_policy_setup_plan`, `locket_fleet_verify_plan`, `locket_fleet_archive_plan`) and offers no fleet mutation.

`locket policy setup --fleet` proposes policies for every `needs_policy` project with live env files. From the same detection as `locket policy detect --suggest-keys`, it proposes the main `dev` or `start` command and one finite check (`test`, then `build`, then `typecheck`) when detected. Each proposal lists its suggested optional secret names with the scan scope (and whether it is the broad project fallback), sensitive names left out of non-runtime checks, and names missing from the default profile. One review shows every proposed policy in the `policy refresh --all` format. The user can type project names to skip, then types `approve N policies` once (three tries). Locket then writes each policy into `locket.toml` and approves it exactly as an interactive `policy add` followed by `policy allow` would, refusing a `locket.toml` that changed during the review. Each confirmed project is saved on its own and reports `approved` or `failed` with the reason; a failure does not stop the remaining projects, and the command exits nonzero when any project failed. Declining, or skipping every project, writes nothing. Without an interactive terminal the command prints the proposal, writes nothing, and exits nonzero. `--json` prints the proposal and writes nothing.

The same review re-approves `pending_approval` projects whose `locket.toml` is unchanged since approval but whose approvals predate the current policy digest. The approved digest of a command covers the command, `schema_version`, `project_id`, `default_profile`, `paths`, `secrets` and `variables`, tagged with a digest version, so moving `default_profile` (for example from `dev` to `prod`) needs a new approval before any policy runs under the new profile. Approvals made before the digest covered `default_profile` show as `pending_approval` after the upgrade. Each such policy is listed as `re-approve (policy digest now covers default_profile; no command changes)` under its project's `default_profile`, and is counted in the same `approve N policies` confirmation. Re-approval rewrites no `locket.toml`. A project is re-approved here only when every pending policy has the same command, path scopes, secret rules and variables it was approved with; a project with real edits is listed as skipped and keeps the `policy refresh --all --project <name>` review, which shows the full command. `policy refresh --all` also re-approves either kind.

The same review also approves policies a `pending_approval` project's `locket.toml` holds but that were never approved in this store, such as every policy after the store is rebuilt. Each is listed as `approve (never approved)` followed by the full `policy refresh` review: argv or shell, secret names, `env_mode`, `override`, `default_profile`, path scopes and gates. They count in the same `approve N policies` confirmation, are approved without rewriting `locket.toml`, and report `approved: <project> (<policies>) (never approved)`. The `--json` plan lists them under `never_approved`, apart from the digest-only `reapprovals`. Every confirmed project, whether new, never approved or re-approved, shares the one grant batch requested before anything is written. `locket policy refresh --all --fleet` reviews every trusted project with pending policies, not only the current one, in the same one-confirmation `policy refresh --all` format. A project without a trusted root or with an invalid `locket.toml` is listed as `skipped` with the reason instead of stopping the review. `--fleet` needs `--all` and cannot be combined with `--project`. Runs before re-approval don't count toward readiness, because their `policy_digest` is the earlier digest; `fleet verify` runs them again. `locket migrate --fleet` gets this step through `policy setup --fleet`.

`locket fleet verify` runs one policy for each locally runnable profile of each `staged` or `ready_to_archive` project that has a file a verified run would make ready (dotenv, profile present, every key name imported). It picks a policy that `locket run` would run under that profile from the project root: the best finite check, run with `--verify-timeout` (120 seconds by default, 1 to 600), or else a service policy run with `--verify-for` (20 seconds by default) and scored by the uptime rule. A service policy with `ready_when` (see [policy.md](policy.md)) passes by uptime only if its readiness probe also succeeded before the deadline. Runs are sequential. A failed run does not stop the batch. A Ctrl-C that ends a run before it could pass stops the batch after that run's `RUN_POLICY` row is written. Files whose profile is not runnable locally (`prod`, `staging`, ...) are never run; they become ready by name and are archived only on a value match. At the end the command lists service policies that start Docker Compose stacks or containers, which stay running, so the user can run `docker compose down`.

Each run's redacted child output goes to its own log file instead of the terminal: `~/Library/Logs/Locket/verify/<YYYYMMDDTHHMMSSZ>/<project>-<policy>.log` on macOS (the development instance uses `Locket Dev`), the instance's state or local data directory under `logs/verify/` elsewhere, and `logs/verify/` beside `store.db` for a `LOCKET_HOME`. `[verify] log_dir` in the user `config.toml` overrides the location. Batch directories are `0700` and log files `0600`, and logs carry the same redaction as the terminal. After creating a batch directory, Locket deletes the oldest batch directories beyond `[verify] keep_runs` (20 by default); it only deletes directories whose names match its timestamp pattern and never follows a symlink. The terminal shows `logs: <dir>` and one progress line per run, such as `verify: api [dev] test (check) ... -> passed ended_by=exit`. A run that did not pass also shows its last 20 lines as a terminal would display them (the text after the last carriage return, so a progress bar collapses to its final state) and its log path. `--show-output` streams the redacted output to standard error as before, still writing the log; a run whose output stopped mid-line gets a newline first, so its result starts on a fresh line. A result also starts on a fresh line after a prompt or warning Locket itself wrote during the run. A bad `[verify] log_dir` fails before any grant is requested; a log file that cannot be created is reported and the run goes on without it.

By default the command skips runs whose profile is already verified for the current policy digest, so re-running it after a Ctrl-C or a fix resumes where it stopped. A file ready only by an env probe still gets a real run. `--rerun` runs everything again. The batch ends with the totals and a summary table with one row per run: project, profile, kind (`check`, `service` or `env_probe`), result, `ended_by` and counted. The result is `passed`, `passed (deadline, no readiness probe)` for a service policy without `ready_when` that passed at its deadline, `failed`, `failed (ready_when probe never succeeded)`, `timed_out`, `interrupted` or `error`; skipped runs appear as `skipped (verified for current digest)` and runs a Ctrl-C kept from starting as `not started`. Then `next:` lines point at the projects that failed: `locket fleet verify --project <name>` to retry, `locket fleet verify --env-only --project <name>` when the profile has no env probe pass for the current digest, and `locket archive --fleet --without-verify <name>`, with a note that such an archive has no readiness evidence and still requires every value to match the vault. `archive --fleet` is suggested only for projects that are now `ready_to_archive` (by name with `--project` unless every selected project is ready), and after a Ctrl-C the first `next:` line resumes the batch.

`--env-only` checks what each policy delivers without running the project's code. For each planned profile Locket spawns its own probe child, the hidden `locket internal-env-probe` subcommand, in place of the policy's command: same grant, `env_mode`, inheritance, ACLs, `external_env_sources`, profile, path scope and working directory, bounded by `--verify-timeout`. The probe writes the names of the environment it received, never values, to an anonymous temporary file rather than the redacted output path. The CLI then compares, in memory and in constant time, the value it delivered for each required, optional and `@shared` name of the policy that the profile's files provide with the file's value (files are parsed as `import` parses them). The probe passes when at least one name was checked and every checked name arrived with an equal value. A failure names the keys only: `value differs from the file: API_KEY` or `did not arrive: DATABASE_URL`; a policy that delivers none of the files' names fails with a hint to allow them. Each probe writes a `RUN_POLICY` row through the same audit writer and agent reservation as a run, with `verification: "env_probe"` and a names-only `env_probe` object (`files`, `checked`, `missing`, `mismatched`). Runs already verified or env probed for the current digest are skipped unless `--rerun` is given.

`--json` reports per-run results (`passed`, `failed`, `timed_out`, `interrupted`, or `error`) with `kind`, `ready_when`, `log`, the `tail` of a run that did not pass, and an env probe's names-only `env_probe` result; skipped files with reasons, `already_verified` runs, runs not started after an interrupt, container stacks, `summary` rows and `log_dir`. Each result also carries `counted`: whether its `RUN_POLICY` row counts toward readiness under the rules above. A service run that passed by uptime without the agent observing the child (no agent, or one that does not hold the vault unlocked) reports `passed (not counted: the agent did not observe the run; re-run with the vault unlocked in the agent)` in text and `counted: false` in JSON, and its files stay unready. The JSON outcome also reports `states`, the selected projects counted by `status --fleet` state, and `next`, the commands to run next. The read-only MCP plan lists `runs` and `already_verified` for real runs. With nothing to verify or skip the command runs nothing and says why, for example `fleet_verify: 0 staged: 21 pending approval, 12 need a policy`. It then prints `next:` lines: the multi-project `policy refresh --all --project …` command that `status --fleet` prints as `next_refresh`, then `policy setup --fleet`, and `archive --fleet` only when some project is `ready_to_archive`. The exit code is 0 when every run passed (an uncounted pass included), 130 after an interrupt, and 1 otherwise.

`locket archive --fleet` targets every file that `status --fleet` marks ready, plus every live dotenv file of projects named with `--without-verify`. Each file goes through the same path as `locket import <file> --profile <target> --archive <root>/<project>/ --archive-if-matching`, adding `--archive-without-verify` for files of `--without-verify` projects that lack a verified run or env probe, which the `ENV_ARCHIVE` row records as `archive_without_verify: true`. `--archive-root` defaults to `~/.locket-archive`, and each project gets a `0700` subdirectory named after it (with the project id appended when two names collide). Every file of a project archived in one run shares one timestamp directory there, and keeps its path relative to the project root: `<root>/<project>/<YYYYMMDD-HHMMSS>/<path>` in local time, such as `~/.locket-archive/coord-in/20261128-231502/.env.local-admin` or `~/.locket-archive/ensemble/20261128-231502/ensemble-finance-backend/.env.staging`. A timestamp directory another run already holds gets `-2`, `-3`, … appended, and one that received nothing is removed at the end of the run. One confirmation, `archive N files`, lists every file and destination. Each file then reports `archived`, `skipped` (values differ, with the differing key names, or the archive was blocked; the file stays in place), or `failed` (the import or the archive step errored, the file stays in place, and the command exits nonzero). Each archive writes two `ENV_ARCHIVE` rows that share an `operation_id`. A `PENDING` row is written before anything moves; if it cannot be written, the file stays and nothing is copied. Locket then copies the file into the archive, removes the original, and only then writes the `SUCCESS` row. If the copy fails, or the original changed or cannot be removed, Locket deletes any copy, keeps the file, and writes a `FAILED` row with `rolled_back: true` and `failure_reason` `copy_failed`, `source_changed` or `unlink_failed` instead. If the `SUCCESS` row cannot be written after the original was removed, Locket puts the file back (without replacing a file created there meanwhile) and reports the failure. A `PENDING` row with no later row, as a crash between the steps leaves, records no archive, so a `SUCCESS` row never stands while the original remains. Value mismatches are never forced, and missing profiles are never created. Without an interactive terminal the command lists the files, moves nothing, and exits nonzero. `--json` prints the list and moves nothing.

`locket migrate --fleet` runs `keychain migrate`, `unlock --all` (the configured `agent.unlock_ttl` unless `--ttl <SECONDS>` is given), `policy setup --fleet`, `fleet verify`, and `archive --fleet` in order, and stops at the first step that fails or that the user declines. A failed verification run leaves its files unready, so `archive --fleet` skips them. The chain stops at `fleet verify` after an interrupted batch, or when the agent does not hold a vault a run needs (such as one `unlock --all` skipped) and the user declines the unlock offer.

When the agent holds a vault unlocked, `locket run` reserves its `RUN_POLICY` audit row in the agent before the child starts, so recording the outcome reads no OS Keychain item and a run that outlives the unlock still records it.

A run reads its values with as little friction as it can. It first tries every vault key it needs with Keychain prompts disabled, as `LOCKET_NO_PROMPT=1` does. A `root:local-v1` item that Locket created trusts the CLI, so that read normally succeeds silently, and the run decrypts locally as it always has: no prompt and no dialog. The silent read still counts as one Keychain read in access reports. Only when a key would need a dialog, and the agent holds the project vault unlocked, does the run take every value from the agent through `ResolveReference` instead. That covers `@shared` values, both project links to the Global Vault and the policy's `shared_secrets`, while the agent also holds `@shared` unlocked; otherwise the run asks for `locket unlock --shared` before it requests a grant or reads any value. The CLI builds the child environment, output redaction and secret ACL checks exactly as for local values, and revokes the run's `ResolveReference` grant once the values are read. Verification runs (`fleet verify` and `import --verify-policy`) always take their values from an agent that holds the vault, under the batch's grants. Without such an agent, values are decrypted and the audit key is loaded locally, which may show a Keychain dialog. A run refused before its child starts still tries to write its `RUN_POLICY` denial row with a locally loaded audit key. A run refused before it needs any value (an unknown, unapproved or invalid policy, checked from metadata alone) never shows a Keychain dialog for that row: it writes the row only when the audit key loads silently, from a key the process already holds or the wrapped entry under a `root:local-v1` that reads with prompts disabled. It never reads a legacy `master:<project_id>` item or asks for the passphrase for it, and when the key would need either, it writes no row. Refusals after the policy loads (insecure argv, missing or expired secrets, a locked vault) write their row with the audit key as before.

Approving a command policy writes its index row and a `POLICY_UPDATE` audit row. That happens on `policy add`, `allow`, `require`, `remove`, `edit` and `refresh` in an interactive terminal, `policy refresh --all`, `policy setup --fleet`, and a detected command approved by `locket run`. The CLI first tries the project's audit key with Keychain prompts disabled and writes the rows itself when it loads. When the key would need a dialog and the agent holds the project vault unlocked, the CLI still shows the review and reads the typed confirmation, then requests an `ApplyPolicy` grant for the project's default profile and has the agent write the rows with `ApproveCommandPolicies`. The agent approves only the policy revisions the user reviewed. `policy refresh --all` and `policy setup --fleet` request the grants of every such project in one `RequestGrantBatch`. A declined confirmation requests no grant and writes nothing, and a declined verification writes nothing. Without such an agent, the CLI loads the audit key and writes the rows itself, which may show a Keychain dialog. `policy delete` writes its row locally.

Under daemon user verification, these commands cost:

| Command | Keys load silently | A key needs a Keychain dialog |
|---|---|---|
| `run` delivering values | 0 | 1 (`ResolveReference`) |
| `run` with no stored values | 0 | 0 |
| `run` of a policy with `lk://` argv references, an IDE env source or `require_agent` | 1 | 1 |
| `policy add`, `allow`, `require`, `remove`, `edit`, `refresh` | 0 | 1 (`ApplyPolicy`) |
| `policy refresh --all`, `policy setup --fleet` | 0 | 1 for the batch |
| `fleet verify`, `archive --fleet`, `import --archive-if-matching` | 1 for the batch | 1 for the batch |
| `migrate --fleet` | 3 (unlock, verify, archive) | 4 (unlock, setup, verify, archive) |

The `RunPolicy` launch grant never asks. No column shows a Keychain dialog.

`locket project trust-root` records the current resolved project root hash for the active project after showing the canonical path and requiring confirmation. If the current root is already trusted, it exits successfully with a notice and updates `last_seen_at` without creating a duplicate root row. `locket project list-roots` prints trusted root hashes, display paths where known, creation timestamps, and last-seen timestamps; it never prints secret values. `locket project untrust-root <root-hash>` requires typed confirmation of the root hash, removes durable trust for that root, revokes live grants bound to that root, invalidates shell/editor grants for that root, writes a `TRUST_ROOT` audit row with removal metadata, and prevents new secret access from that path. It does not terminate already spawned child processes because their environments are already outside Locket's control.

`locket init` creates a managed `.env.example` if the file is missing and preserves an existing unmanaged template byte-for-byte. `locket emit-example` refreshes the managed block using active names across profiles, including shared-link aliases. If the file has no managed block, it appends one below the existing template. The block omits keys already documented outside it, including commented-out assignments. The file keeps its existing line endings and surrounding content.

Use `locket emit-example --replace` and type `replace .env.example` to replace an unmanaged template. Duplicate or incomplete markers and symlinks outside the project root cause the command to fail. Emission requires access to the audit key before it changes the file and writes a metadata-only `EXAMPLE_EMIT` audit row after success.

Configuration:

```bash
locket config list
locket config get <key>
locket config set <key> <value>
locket config unset <key>
```

`locket config` manages non-secret preferences stored in `config.toml`. It refuses to write values that match known secret fingerprints or provider-token patterns, rejects keys outside the documented config schema, and writes `CONFIG_UPDATE` audit rows for security-relevant settings such as agent autostart, reveal TTL, update channel, and shell integration.

Execution:

```bash
locket exec --secret DATABASE_URL -- <cmd>
locket exec --all -- <cmd>
locket run api
locket run npm dev
locket run dev --verify-for 20s
locket run --report-keychain dev
locket env inspect --policy api
locket env docker --policy api -- docker run ...
locket compose run --policy api -- docker compose up
```

`locket run <policy>`, `locket env inspect --policy <policy>`, `locket env docker --policy <policy>`, and `locket compose run --policy <policy>` first resolve the project from the current directory, then merge the deepest matching path scope into the named command policy. This lets a monorepo reuse one policy name, such as `dev`, while exposing package-specific env names only inside `apps/api`, `apps/web`, or another configured subtree. Scope keys are relative to the project root and must not be absolute or contain `..`.

`locket run --report-keychain <policy>` prints one line to standard error when the run ends, on success and on failure: `keychain: reads=N (root=R legacy=L) migrated=M cli=C agent=A`, the same format `locket unlock` prints. It goes to standard error because standard output belongs to the child, and it never changes the exit status. That includes a run ended by Ctrl-C or `SIGTERM`, the usual way to stop a dev server: the line is printed after the run's `RUN_POLICY` row and the run keeps its `130` or `143` exit status. A Ctrl-C at a prompt before the child starts still ends Locket at once, without the line. `cli` counts this process's OS Keychain reads; `agent` counts the reads the agent reported for the run's unlock requests (a `require_agent` policy on a locked vault), and reads `unknown (...)` when an agent reply carried no counts. The flag is off by default. Put it before the policy or runner name; arguments after the name go to the runner.

While the child runs, `locket run` survives Ctrl-C and `SIGTERM`. The terminal still delivers Ctrl-C to the child. When stdin is not a terminal, Locket forwards `SIGINT` to the child, and it always forwards a `SIGTERM` addressed to Locket itself. Locket then waits for the child and writes the `RUN_POLICY` audit row with metadata-only `ended_by` (`exit`, `interrupt`, `deadline`, or `timeout`), `uptime_ms`, and `ready_after_ms`. A child that exits on its own succeeds only with exit code 0. An interrupted run succeeds if the child had been up for 15 seconds when Locket received the interrupt, whatever its exit status. Shutdown time after the interrupt does not count, and an interrupt before a `--verify-for` deadline scores the run as `interrupt`. Locket also treats a child that exits with code 130 or 143, or that `SIGINT` or `SIGTERM` killed, as interrupted. The signal handler itself records the interrupt, so a child that handles Ctrl-C and exits 0 before Locket's listener thread runs is still scored as interrupted. The listener is a dedicated thread woken through a self-pipe, not a task on an async runtime, and it reads the clock as soon as it wakes, so an interrupt is timed within microseconds of delivery however late the rest of its dispatch runs. If the child exits before the listener has dispatched the interrupt, the interrupt is timed at the child's exit but never later than just under the uptime threshold: such a run never passes by uptime, and an early Ctrl-C followed by a slow shutdown cannot pass. The `RUN_POLICY` outcome is reported by the launching CLI process, which holds a legitimate run grant. When the agent reserved the row, the CLI also reports the child's PID after the spawn; the agent checks that the PID is alive and is a child of the reserving CLI process, polls it every 250 ms, and refuses an uptime-based `SUCCESS` (`interrupt` or `deadline`) whose observed lifetime is more than 500 ms short of `ready_after_ms`. Such a row carries `observed_by_agent: true` and `observed_uptime_ms`; any other row carries `observed_by_agent: false`. Exit codes, and so exit-0 successes, remain launcher-reported, and a launcher holding the grant could still keep any child of its own alive for the threshold, so the observation proves that some child of the launcher lived that long, not which command it ran. On a terminal, Ctrl-C already reaches the child, so Locket forwards a `SIGINT` only when the terminal did not send it. Locket reads the sending process of each signal and forwards a `SIGINT` unless the sender is one of Locket's own ancestors. The terminal emulator, multiplexer server, `sshd` session or editor pty host that writes the pty is normally an ancestor (on macOS a terminal Ctrl-C carries that process as its sender; on Linux it carries no sender and is not forwarded), while `kill -INT <locket-pid>` from another shell is not, so that `SIGINT` reaches the child exactly once. The ancestor chain is read on the first signal that needs it, up to 32 levels (from `/proc` on Linux, `ps` on macOS), and kept once the walk reaches PID 1. If a parent cannot be read (for example, inside a PID namespace whose init's parent is outside it), Locket does not forward a `SIGINT` on a terminal, as before. The heuristic has limits. A group signal such as `kill -INT -<pgid>` sent by a process that is not an ancestor reaches the child directly and is forwarded as well, so the child sees it twice. A `SIGINT` sent to Locket alone by an ancestor (for example, the shell that started it running `kill -INT <locket-pid>`) is not forwarded. A pty writer that is not an ancestor (such as a terminal that attaches to a pty another process created) makes its Ctrl-C reach the child twice. `SIGTERM` addressed to Locket is always forwarded. A Ctrl-C before the child starts cancels the run. One that lands while the child is being spawned is sent to the child as `SIGINT`, so the child never keeps running unsignalled. The shell still sees the child's exit status, or `128 + signal` when a signal ended the child. Every spawned child leaves exactly one `RUN_POLICY` row. Locket acquires the row's writer (an agent reservation or the local audit key) before the spawn and refuses to launch when it cannot. If the agent reservation is lost while the child runs (an explicit lock or an agent restart) and the keychain then refuses the local audit key, `locket run` reports that the row could not be written and spools its metadata (never a value) to `run-audit-pending/<run_id>.json` beside `store.db`, one `0600` file per run. The next writer that holds the project's audit key appends the row with its original timestamp, `delayed: true` and `observed_by_agent: false` (a pending file is untrusted, and only `SUCCESS` or `FAILED` rows are accepted) and deletes the file: a `locket run` that loads the audit key locally, `locket doctor` when the key loads without a keychain dialog, or the agent when it next reserves a row for the project. Appending is idempotent on the run id, so a spooled run never gets a second row. `locket doctor` reports rows still waiting as the `run_audit_pending` check. If Locket's own bookkeeping fails after the spawn, such as recording the runtime session, it stops and reaps the child and writes a `FAILED` row with a metadata-only `failure_reason` (`runtime_session_insert_failed`, `runtime_session_completion_failed`, or `output_redaction_failed`). Its `ended_by` is classified like any other run's, so a child that an early Ctrl-C interrupted still records `interrupt`. Signal handling applies on macOS and Linux. On Windows, the console delivers Ctrl-C to both processes and Locket keeps its default handling.

Use `--verify-for <DURATION>` to verify a long-running command such as a dev server without watching it. The duration takes 1 to 600 seconds, written as `20s`, `2m`, or bare seconds. The child runs in its own process group with stdin detached from the terminal. At the deadline, Locket sends `SIGINT` to the group, waits 5 seconds, then sends `SIGKILL`. A child still running at the deadline records `ended_by = "deadline"` and succeeds, and `locket run` exits 0, unless the policy sets `ready_when` and its probe never succeeded before the deadline: then the run fails, the row records `ready_when: "failed"`, and Locket prints `run not verified: ... the policy's ready_when probe never succeeded before the deadline`. A child that exits first is scored by its exit code. With a runner such as `locket run --verify-for 20s npm dev`, put the flag before the runner, because arguments after the target go to the runner. On Windows, Locket terminates the child at the deadline.

`locket run <runner> <target...>` is a convenience path for common project runners. `npm`, `pnpm`, `yarn`, and `bun` insert `run` when omitted, so `locket run npm dev` executes `npm run dev`; `cargo`, `make`, `just`, `task`, and `python` pass the target directly; `poetry` and `uv` insert `run` when omitted. Runner invocations create an ephemeral command policy with a stable identity such as `npm:dev`, `cargo:test`, or `make:deploy`, then apply the same path-scope and secret-ACL rules as a saved policy.

Secret ACLs under `[secrets.<KEY>]` narrow where named secrets may be delivered. `allow_commands` matches saved policy names and runner identities. `allow_argv` matches structured argv token patterns, where `*` matches inside one token and `**` as a whole token matches the remaining argv tail. `allow_paths` matches project-relative directories or subtrees. If multiple ACL fields are present, all configured dimensions must match; otherwise execution fails closed with `InvalidPolicy` before secret resolution.

`locket env inspect` is metadata-only. It shows the names, sources, conflicts, and policy decisions that would apply to an execution, but it never prints secret values and never emits shell `export` statements. Locket must not support `eval "$(locket ...)"` as a normal delivery path because that would create a global shell export and violate process-scoped injection.

`locket env docker --policy` and `locket compose run --policy` write `RUN` audit rows because they execute a named policy through Docker/Compose delivery. v1 has no ad-hoc Docker helper without a named policy; any later ad-hoc Docker execution path must write `EXEC` using the same metadata rules as `locket exec`. Audit metadata includes delivery mode, Docker context class (`local`, `remote-tcp`, `remote-ssh`, or `unknown`), policy name, argv program, argument count, and injected secret names only.

`locket exec --secret KEY -- <cmd>` is an ad-hoc execution path, not a named policy. It requires an unlocked vault or valid execution grant for the active project/profile, injects only the named key after source resolution, writes an `EXEC` audit row with the key name and source, and fails with `SecretNotFound`, `UnlockRequired`, or `GrantRequired` as appropriate. It does not require a saved command policy.

`locket exec --all` requires an interactive summary of every active-profile secret name that will be injected, then typed confirmation of the active profile name. Dangerous profiles still require the dangerous-profile confirmation path, and policy may additionally require local user verification. Non-interactive `--all` is refused unless a saved command policy explicitly allows equivalent access; the preferred non-interactive surface is `locket run <policy>`.

Agent and shell:

```bash
locket agent start
locket agent status
locket agent restart
locket agent stop
locket agent logs
locket shellenv
locket hook
locket allow
locket deny
```

`locket agent start` is idempotent. If a trusted agent for the current user is already running, it exits successfully after printing metadata-only status. If an agent socket or pid file exists but no live trusted process owns it, Locket removes the stale endpoint and starts a fresh agent. If another live or untrusted process owns the endpoint, it fails with `AgentSocketInUse`. Starting the agent does not unlock the vault by itself.

`locket agent status` prints metadata only: running state, agent and CLI versions, pid, socket or pipe path, lock state, unlock TTL remaining when available, live grant count, active project/profile when a project context is resolved, degraded hardening flags, and last error summary. After an update, `locket agent status`, `locket status`, and `locket doctor` surface a running agent version mismatch. Locket Desktop also warns when its version differs from the running agent.

Commands that write through the agent or rewrite Keychain items refuse a running agent from another version with the hint `restart the agent first: locket agent restart`, before any prompt or write. That covers agent-routed `import` and archives, `profile create`, `keychain migrate`, `migrate --fleet`, and `doctor --prune-legacy-keychain` (with or without `--include-unrelated`). They also refuse, with the same hint, an agent socket that exists but does not answer a status request, instead of falling back to the local path beside an agent they cannot identify. `locket run` and `archive --fleet` check the agent's version before their first prompt (for `archive --fleet`, before the typed confirmation), so a mismatched agent gets the restart hint instead of a keychain fallback on every run or a failure per file. `locket run` refuses only an agent that answers with another version; an absent or unanswering agent keeps its local path. While `keychain migrate` or a prune rewrites Keychain items, the CLI holds the agent endpoint lease when it can take it, so an agent from 0.3.20 on cannot start mid-write (an agent start from another terminal fails with `AgentSocketInUse` until the command ends). Agents older than 0.3.20 do not take that lease, and the version check refuses one only if it is already running. When the lease cannot be taken (no agent directory yet, or a lock file Locket does not trust), the command proceeds with the version check alone.

`locket agent restart` stops the running agent and starts a fresh daemon using the current CLI binary. Vaults start locked. `locket agent stop` asks the running trusted agent to clear unwrapped keys, revoke live grants, close subscriptions, remove its socket/pipe and pid file, and exit. It writes `LOCK` if key material was held and `AGENT_REVOKE` audit rows for grants revoked because of stop when project context is available. `locket agent logs` prints local redacted agent logs and does not require unlock. Detailed log flags and retention live in [operations.md](operations.md).

Import and scanning:

```bash
locket import .env [--profile <name>] [--source user-local|machine-local|team-managed] [--overwrite] [--keep | --archive <DIR> [--archive-if-matching] [--verify-policy <POLICY> [--verify-timeout <SECONDS> | --verify-for <DURATION>]]]
locket env scan [path] [--depth <N>] [--remaining] [--json]
locket scan [path] [--no-gitignore] [--require-known]
locket scan --staged [--require-known]
locket redact file.log [--redact-names]
locket redact --stdin [--redact-names]
locket context [--redact-names]
locket ai-safe [--pattern-only] [--redact-names] -- <cmd>
locket ai-safe --output redacted.log [--redact-names] [--force] -- <cmd>
locket install-hooks
```

`locket import .env` imports into the active profile by default. `--profile <name>` overrides the target profile. Imported secrets are stored as `user-local` by default with `origin = Imported`; `--source <source>` overrides the target runtime source. Duplicate keys are skipped by default with a metadata-only warning. `--overwrite` rotates each duplicate key in the target source, marks the prior version `Deprecated` with no grace window, updates `SecretMeta.last_rotated_at`, and writes `ROTATE` audit rows. When `--overwrite` targets a dangerous profile, import requires typed confirmation of the dangerous profile name before any rotation begins; failure aborts the entire import before decrypting or writing values. Multiline values are rejected by default unless a future explicit multiline mode is added. Invalid names, duplicate keys, `export` prefixes, quoted values, comments, and conflicts must be handled explicitly in the import report without printing values.

Use `locket import .env --link-shared` to link entries that exactly match an indexed Global Vault value. Use `--promote-duplicates` to create a Global Vault entry and link the incoming name when its value matches another project and the name is available in the Global Vault. Both options require an initialized Global Vault and access to its fingerprint key, including during `--dry-run`. Like a normal import, neither replaces or hides an existing value without `--overwrite`: a name with any active local value (a `machine-local` or `user-local` row would shadow the link, and the link would override a `team-managed` row) is reported as skipped. The preview reports the same plan as a real import from the same starting state.

Use `--archive <DIR>` to move the plaintext input into a backup after importing every key. The backup goes to `<DIR>/<YYYYMMDD-HHMMSS>/<path relative to the project root>`, a new timestamp directory named for the local time, or UTC where the local zone is unavailable (`-2`, `-3`, … are appended when another run already holds that name), such as `backups/20261128-231502/apps/web/.env`. A file outside the project root keeps only its name. Earlier archives keep their `<project>-<seconds>-<id>-<file>` names; nothing is renamed, and `status` shows each archive at the path its `ENV_ARCHIVE` rows record. Add `--archive-if-matching` to allow skipped keys when their values match the effective vault values in the target profile. Every imported, overwritten, linked (`--link-shared`), or promoted (`--promote-duplicates`) key must also resolve at runtime to exactly the file's value; otherwise the key is reported in `unserved_names` and the file stays. In descending runtime precedence, Locket checks `machine-local`, `user-local`, `shared-link`, and `team-managed`. This applies even when the entire file was already imported. With a running agent, verification requires the project vault to be unlocked, including in a dry run. If a shared link wins, unlock the Global Vault as well with `locket unlock --shared`. Filtered keys block archiving.

`locket parity --against <FILE> [--profile <name>] [--project <PROJECT>] [--literal] [--json]` compares values without writing or archiving anything. For each name in the file it reports whether the value `locket run` would serve for the profile `matching`, `differs`, is `missing`, or has `expired`, and it lists the profile's names absent from the file as `vault_only`. Without `--profile`, the profile comes from the file name the way `status --fleet` maps it: `.env.production` targets `prod` (an error if no such profile exists), a custom suffix that names a profile targets it, and anything else targets the default profile. The file is parsed as `import` parses it, and a syntax error fails before any key is read. Values are compared in constant time and never printed. When the agent holds the vault unlocked, the CLI requests a short `ImportDotenv` grant and the agent compares through `CompareDotenv`, so the command reads the OS Keychain zero times. When the agent is running but holds the vault locked, the command refuses with `UnlockRequired`, as import's value check does: run `locket unlock` first. Without an agent the CLI compares locally, which costs the normal unlock. A name served through an `@shared` link also needs the Global Vault unlocked (`locket unlock --shared`). It exits `1` when any name differs, is missing, or has expired, and `0` when every name matches.

`locket parity --project-files [--project <PROJECT>] [--literal] [--json]` compares every live env file of the project the same way. It finds the files exactly as `status --fleet` does, with the same `[import] ignore_files`, nested scan and `.git` boundary, and maps each to its target profile. For each file it reports `matching`, `differs`, `missing` and `expired` names. For each profile it reports `vault_only`: the profile's names that no compared file targeting it defines. Computing it against the union of those files means that keys split between `.env` and `.env.local` are not vault-only. Profiles with no compared file are left out. `conflict` and `empty` files are skipped with a note, and their names do not count toward the union. Non-dotenv files are skipped as well. `duplicate` files are compared normally. A file whose target profile does not exist reports `status: profile_missing` with every name `missing`. A file that cannot be parsed reports `status: unreadable`. The command exits `1` when any name differs, is missing or has expired, or when a file is `profile_missing` or `unreadable`. It exits `2` when the only finding is `vault_only` names, and `0` otherwise; exit `1` wins over `2`. Single-file `--against` keeps `vault_only` informational and exits only `0` or `1`. Routing is the same as for `--against`. The agent is probed once. When it holds the vault unlocked, every comparison's `ImportDotenv` grant is requested in one batch (one approval), and the command reads the OS Keychain zero times. A locked agent is refused with `UnlockRequired`. `--project-files` cannot be combined with `--against`, `--profile`, `--check-plaintext` or `--max-age-days`.

`locket import --json`, `locket parity --against --json`, `locket parity --project-files --json` and `locket doctor --json` include a metadata-only `keychain` object counting the OS Keychain reads the command made: `reads` (the total), `root` (reads of `root:local-v1`), `legacy` (reads of legacy `master:<project_id>` items), `migrated` (project keys newly wrapped into `master-keys.v1.json`), `cli` (this process's reads) and `agent` (reads the agent reported for the command's unlock requests: `0` when the command sent none, `null` when an agent reply carried no counts). A read counts every load that reached an existing item, including one the user refused, because each can show a dialog. Root keys served from the per-command cache are not reads. `import` and `parity` also include it in a JSON error report.

With `--dry-run`, Locket reports `archive_directory` and checks that every existing destination component is a directory and has no symlinks. Inside a Git worktree, Locket uses Git to check that a sample timestamp directory and the backup path in it are ignored. The preview creates neither directories nor files. When the file is eligible and the destination passes, `delete_env` is `would-archive`. A blocked archive reports `delete_env: kept` and gives the reason in `archive_blocked` in text or `archive_blocked_reason` in JSON. Verification reports match counts and mismatch names without exposing values. Every dry run reports `values_compared`. It is `true` when each skipped name's value was compared with the vault (`--archive <DIR> --archive-if-matching` with the vault reachable) or nothing was skipped. It is `false` when skipped names were matched by name only, and text output then adds the note `skipped names were not compared with the vault; use locket parity --against`. A running agent that holds the vault locked still refuses `--archive-if-matching` with `UnlockRequired` rather than reporting `false`.

Add `--verify-policy <POLICY>` to run an approved `[commands]` policy from the import project's `locket.toml` after vault writes commit and archive checks pass. Verification uses the policy's effective profile and path scope, applies its secret access and confirmation rules, requires an unlocked vault, and records the run in the audit log. Verification output is redacted and goes to stderr so the import report stays on stdout.

A dry run reports the requested `verify_policy` and its `verify_policy_status` without launching the command. An approved, valid policy reports `would-run` even when another archive check fails. A missing, unapproved, or invalid policy reports `blocked` and adds an archive blocker. If the policy changed, review `locket.toml` and run `locket policy refresh <POLICY>` before retrying.

Verification waits up to 60 seconds by default. Set `--verify-timeout <SECONDS>` to a whole number from 1 to 600. Locket validates the limit during dry runs as well. Use a finite check policy such as `test`, `typecheck`, or `build`. A successful run reports `passed` and proceeds to archive. A policy error or nonzero exit reports `failed`, and a deadline expiry reports `timed-out`. In either case, Locket keeps the source and committed vault values and exits nonzero with the full import report, including `archive_error`. JSON includes `verify_policy_exit_code` when the policy exits with a nonzero code.

For a long-running policy such as a dev server, pass `--verify-for <DURATION>` instead of `--verify-timeout`. It accepts 1 to 600 seconds, written as `20s`, `2m`, or bare seconds. Verification then uses the `locket run --verify-for` rule: a policy still running at the deadline passes and the source is archived, and one that exits nonzero first reports `failed`.

Archive previews and archive runs look for dotenv consumers in the resolved source directory and up to eight ancestors. For a source inside the project, the scan stops at the enclosing Git worktree root, including in a monorepo with a subpackage `locket.toml`, and also checks Compose files in up to 64 shallow subdirectories (depth at most 2 under the source directory and depth 1 under the worktree root, up to 32 files). Outside Git it stops at the project root. For a source outside the project, it checks only the source directory. Locket reads regular config files up to 256 KiB and skips symlinks.

For a Compose file (`compose*.y{a,}ml`, `docker-compose*.y{a,}ml`, or `*.compose.y{a,}ml`) with a literal `env_file` reference, pass the needed variables through `environment` or set `required: false` if the file is optional. For a Compose file beside `.env`, Locket checks `${VAR}` and `$VAR` interpolation, including braced default, required, and alternative forms. It skips YAML comments and `$$` escapes. The warning lists up to 12 sorted key names that appear in both files. Supply those values with `locket compose run --policy <name> -- ...`.

Locket also checks `Makefile`, `makefile`, and `GNUmakefile` for literal includes. Make recipes and `package.json` scripts can warn about dotenv command arguments and literal `cp`, `mv`, or `install` destinations that may recreate the file. For package scripts, Locket checks up to 16 directly invoked local scripts within the worktree, each at most 64 KiB. This one-hop check recognizes static path assignments using `$(pwd)`, `dirname "$0"` / `dirname "${BASH_SOURCE[0]}"`, `cd ... && pwd`, `dirname "$VAR"`, and `${VAR:-default}` without executing scripts. For `.env` files, Locket also warns when the local `package.json` declares `dotenv` or `Cargo.toml` declares `dotenvy` or `dotenv`, reminding operators to run the app through `locket run <policy>` or `locket exec`. Each warning is blocking or advisory. Blocking warnings name consumers that need the file or would bring plaintext back: Makefile includes and recipe reads, Compose `env_file` references and interpolation, scripts that read, source, rewrite, or recreate the file, loaders that throw when it is missing (`process.loadEnvFile`, a direct `readFileSync`) or return only the file's values (Python `dotenv_values`, which never falls back to the process environment), a `locket.toml` policy whose `external_env_sources` lists the file as a `{ file = "..." }` entry (resolved against the project root, as `locket run` reads it), and a scan that hit its limits. They appear as `archive_warning` in text and in `archive_consumer_warnings` in JSON. Advisory warnings name consumers that keep working once `locket run` supplies the values: dependency-only notes (`dotenv`, `dotenvx`, `dotenvy`), loaders that tolerate a missing file (`dotenv/config`, `dotenv`'s `config()`, Vite's `loadEnv`, Python `load_dotenv`), and framework auto-loading. Next.js, Nuxt, Astro, SvelteKit and Create React App packages are noted for any `.env.<suffix>` file. A package that depends on `vite` or `vitest` is noted only for `.env` and `.env.local`, which Vite loads in every mode. For `.env.<mode>` and `.env.<mode>.local` (a custom suffix such as `.env.local-admin` is mode `local-admin`), Locket instead checks the `package.json` scripts it scans for a `vite` or `vitest` command with `--mode <mode>`, `--mode=<mode>` or `-m <mode>`, and notes each match by script name, for example `` `build:staging` runs vite with --mode staging, which read .env.staging; after archiving, run it through `locket run <policy>` or it builds without those values `` (scripts in another workspace package also name its folder). A command without a mode uses Vite's default: `vite build` reads `production`, `vite`, `vite dev` and `vite serve` read `development`, and `vitest`, `vitest run` and `vitest watch` read `test` (`vite preview`, `vite optimize`, `vitest bench`, `vitest init` and `vitest list` read none). Such a script is noted as, for example, `` `build` runs vite build (default mode production), which reads .env.production; after archiving, run it through `locket run <policy>` or it builds without those values ``. An explicit mode overrides the default, so `vite build --mode staging` reads `.env.staging` and not `.env.production`. With no matching script, the file gets no Vite note. They never block. Text output folds them into one `archive_advisory` line per file and kind, with a count and one example, such as `4 packages depend on dotenv (e.g. packages/api)`, `6 scripts under packages/contracts/scripts load .env.staging (e.g. deploy.ts)` or `5 prisma configs load .env (e.g. apps/api)`; a kind seen once keeps its own message, and blocking warnings are always listed one by one. JSON keeps every advisory in `archive_advisory_warnings` and adds the folded form as `archive_advisory_summary`, a list of `{kind, count, example, message}` objects whose `kind` is `dotenv_dependency`, `loader`, `vite_auto_load`, `vite_mode_script` or `framework_auto_load`. `archive_consumer_warnings` and `archive_advisory_warnings` are string arrays. Any blocking warning not suppressed by `[import] ignore_warnings` in `locket.toml` blocks the archive before anything moves, in dry runs and real runs alike: the file stays and `archive_blocked_reason` lists the warnings. `archive --fleet` applies the same rule when it plans and when it re-checks each file before the move, and lists advisory notes under each file in its review, folded the same way (`advisory_warnings` and `advisory_summary` in `--json`). Fix the consumers, list each reviewed file under `[import] ignore_warnings`, or pass `--archive-despite-consumers` to archive knowingly. That flag is reported as `archive_despite_consumers` and recorded in the `ENV_ARCHIVE` rows when it is what let the archive proceed. Review other framework loaders such as Vite, Next.js, or Prisma, and use `locket run <policy>` to supply vault values to the application.

Locket copies and syncs the file before removing the source, including across filesystems. Locket creates the timestamp directory and each directory of the relative path one level at a time, refuses a symbolic link at any of them, and never overwrites an existing backup. On Unix, new directories use `0700` and backups use `0600`. Inside a Git worktree, Git must ignore both the timestamp directory and the actual backup path: the backup keeps its dotenv name, which the project's own `.env` rule may ignore anywhere. If the archive does not complete, the directories it created are removed again. Successful archives report `delete_env: archived` and give the backup path in `archived_to`. If archiving fails after the import, the import remains in the vault and the source stays in place. The command exits nonzero and includes `archive_error` in the import report.

`locket env scan` counts migrated projects with a `locket.toml` and no dotenv files found, staged projects with a `locket.toml` and dotenv files, and uninitialized project roots with dotenv files and no Locket configuration. Counts reflect the directories visited at the selected scan depth. When a group has results, the report lists its sorted project roots under `staged_projects`, `uninitialized_projects`, or `migrated_projects` in text and `staged_project_roots`, `uninitialized_project_roots`, or `migrated_project_roots` in JSON. `--remaining` hides the migrated roots while keeping both work lists, all three counts, and the dotenv file list. The scan skips names ending in a template suffix such as `.env.local.example` or a non-dotenv extension such as `.env.schema.json`. Each file in the text report has a `locket=yes` or `locket=no` indicator. Use `locket env keys <file>` to inspect a file by path regardless of its extension.

Import skips a candidate link or promotion when it would replace an active local value or retarget a link. With `--overwrite`, it tombstones any active local source that would take precedence over the link. Use `--confirm-dangerous <PROFILE>` to confirm overwrites and links in a dangerous consuming profile, or promotion into a dangerous Global Vault profile. Promotion records `SECRET_PROMOTE` in the consuming project and the Global Vault. Other projects keep their copies. Run `locket promote <KEY> --consolidate-duplicates` to convert eligible copies to links.

Secret values for `set`, `rotate`, and import overwrite prompts must be entered through secure prompt, editor, or non-echo stdin flows only. v1 must not accept secret values as positional arguments, CLI flags, environment variables, shell history-friendly prompts, or debug logs. Metadata flags are allowed on the command line because they are metadata, but they are still validated by the metadata privacy rules in [data-model.md](data-model.md).

Rotation and history:

```bash
locket rotate <KEY> [--source user-local|machine-local|team-managed] [--description <text>] [--owner <name>] [--tag <tag>] [--required|--optional] [--grace-ttl <duration>]
locket meta <KEY> [--source user-local|machine-local|team-managed] [--description <text>] [--owner <name>] [--tag <tag>] [--required|--optional]
locket history <KEY>
locket history <KEY> --profile <profile>
locket diff <profileA> <profileB>
locket diff --since <date-or-rev>
locket copy <KEY> --from <profileA> --to <profileB> [--from-source <source>] [--to-source <source>]
```

`locket rotate <KEY>` updates the selected source by writing a new current version and marking the prior version `SecretVersionState::Deprecated`. Metadata flags update `SecretMeta` in the same transaction as the new encrypted version; omitted metadata fields keep their prior values. `--grace-ttl <duration>` sets `secret_versions.grace_until = now + duration` on the deprecated prior version. Omitting `--grace-ttl` leaves `grace_until` null, so the deprecated version is unavailable for pinned `lk://...@vN` resolution and known-value scan matching immediately after rotation. `rotation.max_grace_ttl` caps the accepted duration; rotation fails with `ConfigError` if the requested TTL exceeds the effective cap. `ROTATE` audit metadata records key name, source, prior version, new version, deprecated prior version, `deprecated_at`, `grace_until`, and metadata changes, never values. If multiple sources exist and `--source` is omitted, rotation fails with a source-selection error before prompting for a value. `locket history <KEY>` is scoped to the active profile unless `--profile` is provided and shows versions grouped by source. If the key exists but has no displayable versions after filters, history prints a metadata-only "no versions" notice and exits `0`; a missing key still fails with `SecretNotFound`. `locket diff <profileA> <profileB>` compares profiles within the same project and reports names, sources, presence/absence, version numbers, and states only. Empty profile-to-profile diffs and `diff --since` ranges with no changes print a metadata-only "no differences" notice and exit `0`. `locket diff --since <date-or-rev>` uses audit log and version history to show metadata-only changes in the active profile since an ISO 8601 date/time or a Git revision; when the argument is not a parseable ISO date, Locket resolves it as a Git revision by invoking `git log -1 --format=%ct <rev>` from the project root using a direct subprocess call with `<rev>` as a separate argument (e.g., `Command::new("git").args(["-1", "--format=%ct", rev])`); Locket must not construct a shell command string from user-provided input to prevent command injection. If not inside a Git repository or the revision cannot be resolved, the command fails with a descriptive error rather than silently using epoch zero.

`locket meta <KEY>` updates description, owner, tags, or required/optional on the selected source's `SecretMeta` without writing a new encrypted blob or `SecretVersion` row. If multiple sources exist and `--source` is omitted, it fails with a source-selection error. It applies the metadata privacy rules from [data-model.md](data-model.md) before writing and refuses control characters, terminal escapes, known secret values when known-value matching is available, and provider-shaped or high-entropy metadata unless a future typed-confirmation override is implemented. It writes a `SECRET_META_UPDATE` audit row with field names, field counts, source, profile, secret name, version, status, and failure reason when applicable; it never stores the description, owner, or tag text in audit metadata. `locket meta` does not update `updated_at` on `SecretMeta`; only `set` and `rotate` do that, since they change the encrypted content. This command exists to avoid forcing a value re-entry just to correct a description or tag.

Audit, backup, and recovery:

```bash
locket audit verify
locket export --sealed --recipient <device-descriptor> [--profile <name> | --all-profiles] [--include-audit] [--output <path>]
locket import-bundle <bundle> [--include-audit] [--accept-incoming | --accept-local]
locket bundle verify <bundle>
locket recover [--force]
locket recovery rotate
locket recovery rotate --reseal
```

`locket recovery rotate` reads the current recovery code, opens every entry of `.locket/recovery/envelope.bin`, and seals them with the current device keys under a new code. Before it writes anything, it checks that the envelope's `master_key` entry opens this vault's audit key. An envelope that holds a previous vault key (for example one a resumed `init` left behind after generating a new master key) is refused with `this envelope holds a previous vault key and cannot recover this vault; use \`locket recovery rotate --reseal\``, and no file or audit row changes.

`locket recovery rotate --reseal` replaces such an envelope without the old code. It refuses without an interactive terminal, then asks for the typed confirmation `reseal <project name>` and fresh local user verification. It loads the vault's current master key from the OS Keychain or passphrase fallback (the agent never hands raw master keys to the CLI) and checks that it opens this vault's audit key. Under `recovery.lock` it generates a new code, seals the master key and the active device's private keys, shows the code once as `rotate` does, and stages the new envelope. It then copies the previous `envelope.bin` byte for byte to `envelope.bin.replaced-<YYYYMMDDTHHMMSS>` (UTC, mode `0600`, never overwriting; a second copy in the same second gets `-2`, `-3`, ...) in the same directory, writes the `RECOVERY_ROTATE` audit row with `reseal: true` (plain rotate records `reseal: false`), and atomically renames the new envelope into place. If the audit row cannot be written, the copy is removed and the previous envelope stays. The KDF metadata is embedded in `envelope.bin`, so the copy also keeps the previous KDF; no separate `kdf.toml` exists to keep. Automation client key entries sealed under the old code cannot be opened, so they stay only in the replaced copy, and the command prints how many. The old code opens only the replaced copy.

Diagnostics:

```bash
locket doctor [--json]
locket doctor --prune-legacy-keychain [--dry-run]
locket doctor --prune-legacy-keychain --include-unrelated [--old-store <DIR>] [--dry-run]
locket agent logs [--lines N] [--since <timestamp>] [--follow]
locket debug bundle --redacted
```

`locket doctor --json` prints every check as `{name, status, critical, detail}` with `counts`, `exit_code`, a top-level `keychain` object (see the Keychain counts paragraph under `locket parity`) and `metadata_only: true`, following the `status --json` conventions. It exits with the same code as the text report. A check's `status` is `pass`, `warn`, `fail`, `skip` or `info`; `info` marks something worth knowing that is not a problem, never affects the exit code, and is counted as `counts.info` (and `info=N` at the end of the text summary). In a side-by-side `LOCKET_HOME`, both `--prune-legacy-keychain` forms delete nothing and run only with `--dry-run`; see [storage](storage.md#migrating-legacy-keychain-items).

`recovery_envelope_freshness` compares the current project's `.locket/recovery/envelope.bin` with the store, without the recovery code or any Keychain read. It warns that the envelope is stale when its `created_at_unix_nanos` is older than the earliest `created_at` of the project-scoped `project_metadata` and `audit` key rows, which are written when the master key is generated. Init stamps a new envelope with the same timestamp as those rows and `recovery rotate` stamps a later one, so a current envelope passes. Profile key rows are not compared, because a profile created later is legitimately newer. A missing envelope is reported as `info`, an unreadable one as `warn`, and a store without project key rows as `skip`. Repair a stale envelope with `locket recovery rotate --reseal`.

Team local development:

```bash
locket device init
locket device init --force
locket device pubkey
locket device add <name> --device <device-descriptor>
locket device list
locket device remove <device>
locket team init
locket setup share
locket team invite <name> --device <device-descriptor> --profile dev --role developer [--expires-in <duration>] [--output <path>]
locket team accept <invite.locket>
locket team revoke-invite <invite-id>
locket team members
locket team remove <member>
locket team revoke-device <device>
locket bootstrap
locket doctor
```

`locket device add <name> --device <device-descriptor>` registers a new trusted device for the current user's own identity: it decodes the device descriptor, verifies the combined fingerprint, creates a `Device` record with the given name, and writes a `DEVICE_ADD` audit row. The name must be unique among the member's devices. Owner and Maintainer roles are required for team projects. `locket device add` does not distribute secrets; use `locket team invite` or `locket export --sealed --recipient` to grant the new device profile access.

`locket device remove <device>` removes one of the current user's own registered devices (for example, decommissioning a personal machine). It accepts a device name, device id, or fingerprint, sets `Device.revoked_at = now`, writes a `DEVICE_REVOKE` audit row, and warns that sealed exports addressed to the revoked device sealing public key are no longer safe to distribute. Removing the currently active device of the local machine requires `--force` and re-running `locket device init` on that machine to obtain a fresh device key. For revoking a team member's device, use `locket team revoke-device`.

`locket team invite` sets `TeamInvite.expires_at` from `--expires-in` when provided, otherwise from the default 7-day TTL. The accepted range is 5 minutes through 30 days; project policy may lower the maximum but may not raise it above 30 days. Invite creation fails with `ConfigError` if the requested expiry is outside the effective range. The default invite output path is `locket-invite-<utc-timestamp>.locket-invite`; it intentionally omits the teammate name and invite id. `--output <path>` overrides the destination but Locket must warn before writing a filename that contains obvious email addresses, access tokens, or provider-token-shaped strings.

Local user-verification behavior:

- Passkey CLI behavior is defined in the core command section. Ordinary approval gates use platform local user-verification APIs; passkey registration is only for optional CTAP2/WebAuthn PRF key-wrapping or explicit authenticator identity flows.
- `locket unlock --verify-user` requires local user verification through the configured platform prompt, hardware key, or passphrase fallback before unwrapping local keys.
- Dangerous-profile actions, team invite acceptance, recovery, reveal/copy, and device registration can require local user verification by policy.
- If local user verification fails or is unavailable, Locket falls back only to explicitly configured recovery or passphrase flows; it must not silently downgrade protected actions.

Automation clients:

```bash
locket client create <name> [--storage os-keychain|wrapped-local-file] --action <action> --policy <policy>
locket client add <name> --pubkey <pubkey> --action <action> --policy <policy>
locket client list
locket client revoke <client>
```

Automation clients are optional local identities for tools that need to ask the agent for scoped actions without acting as a human shell. `client create` generates a local Ed25519 keypair and stores the private key according to the selected Locket-managed private-key storage mode; when `--storage` is omitted, the default is `os-keychain` on supported platforms and `wrapped-local-file` only after explicit confirmation. `client create` does not support external storage because Locket would have to print or write a private key outside its managed recovery rules. Tools that own their own private-key storage must generate the keypair themselves and use `client add` to register the public key. Requests use Ed25519 challenge-response over the local agent socket and still require local transport authentication, project context, policy authorization, TTL limits, and audit logging. Client identities are not API keys, do not work against a hosted service, and do not get unrestricted `get secret` access.

Client private key storage:

- `External`: produced only by `client add`; Locket stores only the public key, and the calling tool owns private-key storage and backup.
- `OsKeychain`: Locket stores the client private key in the OS keychain for user-session-local automation.
- `WrappedLocalFile`: Locket stores an encrypted private-key file under the Locket data directory, wrapped by a local keychain key. The wrapped file is not exported in ordinary sealed bundles.
- Recovery restores Locket-managed `OsKeychain` and `WrappedLocalFile` client private keys only when their wraps are included in the local recovery envelope. Externally managed client keys are never recoverable by Locket.
- A `WrappedLocalFile` or `OsKeychain` client key created after the last `locket recovery rotate` will not be present in the recovery envelope and will be silently unrecoverable from that envelope. Locket warns at `client create` time when the local recovery envelope predates the new key; running `locket recovery rotate` after creating a new Locket-managed client key is required to keep the recovery envelope current.

Automation-client action strings are kebab-case and map to `GrantAction` as follows:

| CLI action | GrantAction | v1 client support |
| --- | --- | --- |
| `run-policy` | `RunPolicy` | Allowed; requires at least one `--policy` |
| `resolve-reference` | `ResolveReference` | Allowed only for references authorized by the stored policy scope |
| `scan-known-values` | `ScanKnownValues` | Allowed for scanner integrations that never receive plaintext values |
| `redact` | `Redact` | Allowed for redaction integrations with known-value coverage |
| `prepare-exec` | `PrepareExec` | Not directly grantable; internal to `run-policy` |
| `reveal` | `Reveal` | Not grantable to automation clients in v1 |
| `copy` | `Copy` | Not grantable to automation clients in v1 |
| `export` | `Export` | Not grantable to automation clients in v1 |

For every supported v1 automation-client action, at least one `--policy` flag is required and stored in `AutomationClient.allowed_policies`. Additional `--policy` flags may be repeated; wildcard policy access is not supported. `run-policy` may invoke only the named policies. `resolve-reference`, `scan-known-values`, and `redact` may operate only inside the named command-policy scopes and still must pass the normal core policy checks for requested names. Unsupported action strings fail validation with `InvalidPolicy`.

`locket client list` displays registered automation clients: name, fingerprint (truncated), allowed actions, allowed policies, creation date, last-used date, and revocation date where applicable. Never displays private keys or secret values.

`locket client revoke <client>` accepts a client name or client id. Sets `AutomationClient.revoked_at = now`, writes a `CLIENT_REVOKE` audit row, and rejects any in-flight agent requests from that client. If the client private key was Locket-managed (`OsKeychain` or `WrappedLocalFile`), removes that key material from its live storage location where possible. It does not rewrite the recovery envelope during revoke; revoked-client entries are skipped by `locket recover` and omitted on the next `locket recovery rotate`, which is the atomic recovery-envelope rewrite operation.

Policy authoring:

```bash
locket policy add dev -- pnpm dev
locket policy allow dev DATABASE_URL
locket policy require dev DATABASE_URL
locket policy edit dev
locket policy refresh dev
locket policy delete dev
locket policy doctor
```

Command policy shape:

```toml
[commands.api]
argv = ["pnpm", "dev"]
required_secrets = ["DATABASE_URL"]
optional_secrets = ["OPENAI_API_KEY"]
env_mode = "minimal"
override = "locket"

[commands.release]
shell = "pnpm build && pnpm publish"
required_secrets = ["NPM_TOKEN"]
confirm = true
require_user_verification = true
ttl = "30m"
allow_remote_docker = false
```

The TOML table key is the policy name. The body must not contain a second `name` field; if present, it is rejected as ambiguous. In the normalized Rust model, `CommandPolicy.name` is populated from the `[commands.<name>]` key after deserialization.

Secret list semantics:

- `required_secrets = [...]` marks a subset of allowed secrets that must exist before spawn.
- `optional_secrets = [...]` marks authorized secrets that are injected only when present.
- `secrets = [...]` is not part of the v1 policy schema. Locket is a new app, so there is no shorthand compatibility form to preserve; policy files using `secrets` fail validation with `InvalidPolicy`.
- The normalized `allowed_secrets` set is `required_secrets ∪ optional_secrets`.
- A name may not appear in both required and optional sets after normalization.

Serde mapping must make the reserved TOML key explicit: the Rust field `override_behavior` serializes and deserializes as `override`, not as `override_behavior` or `override_mode`.

Policy TTL and gates:

- `allow_remote_docker` defaults to `false` when omitted. It only affects Docker/Compose helpers; ordinary `locket run` and `locket exec` ignore it. When true, Docker/Compose policies still require typed confirmation before delivering secrets to a remote Docker context.
- `ttl` controls the live agent grant duration for this policy's `RunPolicy`, `PrepareExec`, and `ResolveReference` operations. It does not change the agent unlock-cache TTL, clipboard/reveal TTL, or deprecated-version grace windows.
- If omitted, the default policy grant TTL is 15 minutes. The maximum policy TTL is 8 hours unless a project config lowers it.
- `confirm = true` requires typed confirmation of the policy name after showing a metadata-only execution summary.
- `require_user_verification = true` requires local user verification after typed confirmation and before any secret values are resolved.
- When both `confirm` and `require_user_verification` are true, both gates are required; local user verification does not satisfy typed confirmation.
- If either gate fails, execution stops before decryption, no child process is spawned, and a denied `RUN` or `EXEC` audit row is written when project context is available.

Command parsing must avoid shell expansion unless the policy explicitly uses `shell`.

## Global Vault links and duplicate values

Use a link when several projects need one personal credential under different environment variable names. Create a Global Vault entry with `locket shared set ALCHEMY_MAINNET_RPC`, then run `locket link RPC_URL @shared/ALCHEMY_MAINNET_RPC` from each consuming project. A command policy can declare `RPC_URL` in `required_secrets`. Once approved, `locket run` injects the current value under `RPC_URL` whenever the Global Vault is accessible.

```bash
locket promote RPC_URL --as ALCHEMY_MAINNET_RPC
locket promote RPC_URL --as ALCHEMY_MAINNET_RPC --consolidate-duplicates
locket link RPC_URL @shared/ALCHEMY_MAINNET_RPC
locket unlink RPC_URL
locket duplicates [--reindex]
locket shared usages ALCHEMY_MAINNET_RPC
locket shared rotate ALCHEMY_MAINNET_RPC
locket shared rm ALCHEMY_MAINNET_RPC --unlink-all
```

- `promote` copies the current value to `@shared` and creates a live link in the current profile. It retires the original `user-local` copy and preserves its encrypted history. Use `--keep-local` to copy without linking. Any existing machine-local or user-local override takes precedence over the link.
- `--consolidate-duplicates` also replaces indexed, matching `user-local` copies in accessible, non-dangerous profiles with links. Each consumer keeps its existing variable name. Review `locket duplicates` first. When a project rotation leaves indexed copies of the old value elsewhere, `locket rotate` reports where they still exist.
- `unlink` removes the current profile's pointer. The Global Vault value remains available to its other consumers. If the current profile has no link for that name, `unlink` returns `SecretNotFound`. `shared usages` shows each consumer's project, profile, and variable name. `shared rm --unlink-all` removes all of those links and tombstones the Global Vault entry in one operation. Use `--use-dangerous` to confirm a CLI write that affects a dangerous profile.
- `duplicates` groups indexed active secret versions with exactly equal values, even when the names differ. Reports contain metadata only. `--reindex` refreshes tags for current values the CLI can decrypt. Use it after unlocking vaults with values written before the index was available.

For a name in one profile, Locket resolves **machine-local**, **user-local**, **shared-link**, and then **team-managed**. A selected link reads the current Global Vault version. Unlock the Global Vault if the value is unavailable.

`secret_links` and `local_value_fingerprints` live in the local database. The duplicate index uses keyed tags derived with the Global Vault fingerprint key. Locket excludes both tables from Git-tracked configuration, Team Sync packages, sealed bundle and recovery exports, and CI packages. A CLI sealed export with explicit audit history can include metadata about link operations. Teammates and CI need a separately supplied value for variables satisfied only by a personal link.

## Onboarding Flows

Greenfield flow:

1. User runs `locket init`.
2. Locket creates `locket.toml` with a `name` defaulting to the current directory name (or the value supplied with `--name`), initializes the encrypted store, creates the default profile named `dev` (or the name supplied with `--profile`), writes safe `.gitignore` entries, and skips the recovery-code ceremony unless `--recovery-code` was requested.
3. User runs `locket set DATABASE_URL`.
4. Locket prompts securely, encrypts the value, stores the keyed fingerprint, writes an audit row, and updates `.env.example`.
5. User runs `locket exec --secret DATABASE_URL -- pnpm dev` or creates a policy and runs `locket run dev`.
6. Locket injects only the authorized secret into the child process.

Dotenv migration flow:

1. User runs `locket init`.
2. User runs `locket import .env`.
3. Locket parses the file, encrypts values, stores keyed fingerprints, writes audit rows, updates `.env.example`, and ensures `.env` is ignored.
4. Locket offers a name-level parity check comparing names in `.env` to names in the active profile. It must not run the user's application automatically because application commands can have side effects.
5. If parity is acceptable, Locket prompts the user to delete `.env`.
6. Locket never deletes `.env` without explicit confirmation.
