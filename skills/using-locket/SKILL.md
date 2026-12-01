---
name: using-locket
description: Use when working in a repository that manages secrets with Locket, or when onboarding, importing .env files, linking shared Global Vault credentials, configuring policies, or running commands with Locket-injected secrets.
---

# Using Locket

Locket stores project and Global Vault (`@shared`) secrets locally and injects them into approved commands without placing secret values in agent context, shell history, or tracked files.

## Core rules

- Keep secret values out of prompts, tool output, shell arguments, and logs. Never run `locket get --reveal`, `locket get --copy`, `cat .env`, `env`, `printenv`, `echo $VAR`, or `set -x` on secret-bearing files or shells.
- Use metadata-only commands to inspect state: `locket --version`, `locket ai context`, `locket status`, `locket list`, `locket env keys <FILE>`, `locket env scan`, `locket check parity`, `locket check duplicates`, `locket shared usages <KEY>`, and `locket policy doctor`.
- After updating Locket, check `locket agent status` for an agent version mismatch. If the running version differs, ask the user to run `locket agent restart` from their terminal. Restarting clears unlocks and live grants.
- Prefer Locket's MCP tools when the host exposes them (`locket_list_projects`, `locket_discover_secrets`, `locket_get_secret_metadata`, `locket_inspect_env_keys`, `locket_scan_env_files`, `locket_detect_commands`, `locket_import_env`, `locket_find_duplicates`, `locket_list_shared_usages`, `locket_link_secret`, `locket_unlink_secret`, `locket_list_project_policies`, `locket_generate_secret`, and the read-only fleet plans `locket_fleet_status`, `locket_fleet_policy_setup_plan`, `locket_fleet_verify_plan`, and `locket_fleet_archive_plan`). Run `locket ai mcp config` to print host configuration snippets for Claude, Codex, or generic stdio clients.
- Export `LOCKET_NO_PROMPT=1` in agent shells so interactive passphrase or confirmation prompts fail immediately instead of hanging on a PTY. Keep it set for every command except the one verified unlock described in [Handling unlock and human consent boundaries](#handling-unlock-and-human-consent-boundaries), and always keep it set in background jobs, subagents, CI, and unattended or overnight runs.
- In a foreground interactive session, answer `UnlockRequired` by running `locket unlock --verify-user --reason "<why>"` for the exact vaults needed, so the user approves one OS prompt (Touch ID, password, or Windows Hello) instead of switching terminals. Never run `locket unlock` without `--verify-user`, and never combine `--reason` with `--all`.

## Onboarding a repository

0. Before `locket setup`, preview key names with `locket env keys .env` or list workspace dotenv files with `locket env scan`. The scan skips templates and non-dotenv suffixes and prints `locket=yes` or `locket=no`. Use `locket env scan --remaining` for a migration work queue. It lists `staged_project_roots` and `uninitialized_project_roots` and keeps the counts for `migrated`, `staged`, and `uninitialized` projects. `locket import --dry-run` requires an initialized `locket.toml`.
1. Check the installed binary and repository context.

```sh
locket --version
locket ai context
```

2. Have the user run `locket setup` in their terminal to review the dotenv key names, commands, and scripts. Setup keeps the original dotenv files and existing vault values. For an initialized project, `locket setup` shows the checklist and `locket setup status` reports metadata and the next action. Setup preserves an existing unmanaged `.env.example`.
3. To adopt an existing `.env.example` later without duplicating documented keys, run `locket emit-example`. Locket appends a managed block containing only undocumented active keys and live `shared-link` aliases. Pass `--replace` only when the user explicitly asks to overwrite the file.
4. Do not run `locket setup --recovery-code` inside an agent transcript; recovery codes belong directly in the user's terminal or desktop app.
5. If `locket setup` warns that the existing recovery envelope belongs to a previous vault key, or `locket doctor --json` reports `recovery_envelope_freshness` as `warn` (stale), the envelope cannot recover this vault. Plain `locket recovery rotate` refuses such an envelope. Hand the user `locket recovery rotate --reseal` to run in their own terminal: it needs a typed confirmation and shows a new recovery code, and it keeps the old envelope as `envelope.bin.replaced-<time>`. After a side-by-side rebuild, reseal only once the new home is live. A `recovery_envelope_freshness` of `info` only means no envelope exists yet.

## Joining a team

- Ask the human owner to run `locket team invite <name>` and send the code to the teammate. Ask the human teammate to run `locket team join <code>` from the cloned project. Both compare the phrase and verify the project, team, role, and profiles on a trusted call before approving.
- After an interruption, the owner uses `locket team pending` and the teammate uses `locket team join`. For a manual exchange, the teammate imports the owner's encrypted first package with `locket team join --package <file>`.
- Pairing decisions require the people involved. Keep invite codes, paste blocks, and phrases out of agent transcripts and logs.

## Importing `.env` files and linking `@shared` secrets

- Use a local import by default. `--link-shared` links exact matches already stored in `@shared`, and `--promote-duplicates` promotes repeated values across projects into `@shared` and links them back. Run `locket shared list` first to confirm `@shared` is set up. Both flags return `SharedVaultNotInitialized` when `@shared` needs initialization. If a shared import returns `UnlockRequired`, follow [the unlock rules below](#handling-unlock-and-human-consent-boundaries) (usually `--shared` or `--project @shared`). Never silently retry a failed shared import as a local import.
- `--dry-run` uses the same classification planner as real execution and reports `would_link`, `would_promote`, `linked_names`, `promoted_names`, and `duplicate_matches`.
- To promote, link, or unlink individual secrets after import:

```sh
locket shared promote RPC_URL --as ALCHEMY_MAINNET_RPC --consolidate-duplicates
locket shared link RPC_URL ALCHEMY_MAINNET_RPC
locket shared unlink RPC_URL
locket check duplicates --reindex
locket shared usages ALCHEMY_MAINNET_RPC
```

- Shared links stay local in SQLite and never modify `locket.toml`, Team Sync packages, or CI bundles. Before removing a linked `@shared` secret, inspect `locket shared usages <KEY>` and confirm with the user before passing `--unlink-all`.

### Staged cutover

1. Preview the local import with `locket import .env --dry-run --json`. If it returns `UnlockRequired`, follow the unlock instructions below before retrying.
2. Import and keep the source with `locket import .env --keep`.
3. Run `locket policy detect` for suggested `locket policy add <name> -- <argv>` commands. Detection uses `packageManager` and parent lockfiles in monorepos and `foundry.toml` in Foundry projects. Agents may draft policies in `locket.toml` with `locket policy add` and `locket policy require <name> <KEY>...`, which leave `approval: pending` under `LOCKET_NO_PROMPT=1` or non-TTY shells. Hand the user `locket policy refresh <name>` (or Locket Desktop) so they review and approve each policy before running it. A verified unlock never approves a policy.
4. Verify the target app or command with `locket run <POLICY>` or a scoped `locket run --secret <KEY> -- <COMMAND>` invocation.
5. When the user chooses to archive, run `locket import .env --archive <PRIVATE_DIR> --archive-if-matching --dry-run --json`. Review `archive_consumer_warnings` (blocking: Compose files including shallow subdirectories, Makefiles, `package.json` scripts, directly invoked local scripts, loaders that throw when the file is missing or read only the file such as Python `dotenv_values`, and `locket.toml` policies whose `external_env_sources` name the file) and `archive_advisory_warnings` (non-blocking: `dotenv`/`dotenvy` dependencies and loaders such as `dotenv/config` or Python `load_dotenv` that tolerate a missing file; make sure the app runs through `locket run <policy>`). Compose interpolation warnings name up to 12 overlapping `.env` keys and show how many more matched. A Compose file with no matching keys produces no interpolation warning. Check framework loaders such as Vite, Next.js, and Prisma, and confirm `archive_directory`. Use a private directory outside any Git worktree or ignored by Git for the plaintext backup.
6. Unignored blocking consumer warnings block the archive (`delete_env: kept`). Fix them, or after the user reviews a file, list it under `[import] ignore_warnings` in `locket.toml`; pass `--archive-despite-consumers` only with the user's explicit approval (it is recorded in the audit log). Once the preview reports `delete_env: would-archive`, repeat the command without `--dry-run`. To require verification immediately before archiving, run `locket import .env --archive <DIR> --archive-if-matching --verify-policy <POLICY>` with an existing, human-approved policy. Choose a finite, offline check that does not download or install packages (such as `test`, `typecheck`, `build`, `pnpm --offline ...`, or a direct local binary check). Set the deadline with `--verify-timeout <SECONDS>` (60 seconds by default, up to 600). For a long-running server policy like `dev`, pass `--verify-for 20s` instead: verification passes if the server is still running after 20 seconds, and Locket then stops it. Locket runs the check with vault values and keeps `.env` in place if verification fails or times out. If archiving fails after the import commits, Locket keeps the source in place, exits nonzero, and reports `archive_error` alongside the import summary.

To compare values without importing or archiving, run `locket check parity --against .env --json`: it lists each name as `matching`, `differs`, `missing` or `expired` (names only) and exits 1 unless every name matches. To check every live env file of the project at once, run `locket check parity --project-files --json`. It finds files as `status --fleet` does, compares each with its target profile, and reports `vault_only` per profile against all of that profile's files together. It exits 1 on any difference, missing or expired name, 2 when only `vault_only` names remain, and 0 otherwise. `--against` never exits 2. A dry-run import reports `values_compared: false` when it skipped names by name only; use `locket check parity` to compare those values.

`--archive-if-matching` compares skipped values with the values the app receives under runtime precedence. Every archive also requires each written or linked value to be the one served at runtime: a higher-precedence source holding another value, a link target holding another value, or an expired secret, blocks it and names the keys. Filtered keys block archiving. `--verify-policy` must run under the import's target profile. If the preview reports `delete_env: kept`, check `archive_blocked_reason`.

### Fleet migration

To finish the migration across many projects, read `locket status --fleet --json` (or `locket_fleet_status`) and the dry-run plans, then hand the user the batch commands. They need an interactive terminal: `locket policy setup --fleet` (one review and one typed confirmation for every proposed policy, every policy in `locket.toml` that was never approved in this store, such as after a store rebuild, shown in full as `approve (never approved)`, and for re-approving policies approved before the policy digest covered `default_profile`), `locket policy refresh --all --fleet` (the same one-confirmation review of every trusted project with pending policies), `locket fleet verify --verify-for 20s` (runs one check or dev server per staged profile, writes each run's redacted output to a 0600 log under `~/Library/Logs/Locket/verify/<timestamp>/` or `[verify] log_dir`, shows one line per run plus the last 20 lines of a failure, ends with a summary table and `next:` commands for the failed projects, and lists Docker stacks left running; re-running it skips runs already verified for the current policy, so it resumes after Ctrl-C, and `--rerun` forces them; `--show-output` streams output instead; a dev-server pass the agent did not observe reports `counted: false` and does not make files ready, so have the user unlock in the agent and re-run; a dev-server pass at the deadline reads `passed (deadline, no readiness probe)` unless the policy sets `ready_when = { tcp = PORT }` or `{ http = "http://localhost:PORT/health" }`, which also must succeed and needs re-approval; with nothing staged it lists projects by state and the `next:` commands to run instead). When runs fail for repository bootstrap reasons (dependencies not installed, unbuilt workspaces, a database down), `locket fleet verify --env-only --project <NAME>` checks with Locket's own probe instead of the project's code that each policy delivers the env files' values (names only in output); files then show `ready by env probe, app start not verified` and can be archived, and a later real run upgrades them, and `locket archive --fleet` (one confirmation; archives only files whose values match the vault). `locket migrate --fleet` chains them after `keychain migrate` and `unlock --all`. Pass `--without-verify <PROJECT>` to `archive --fleet` only for projects the user named. Agents may run `--json` forms of `policy setup --fleet` and `archive --fleet`, which print the plan and write nothing; never try to approve or archive on the user's behalf. In `status --fleet --json`, a nested file is a `conflict` when a key it shares with another folder's file for the same profile has a different value. It is never ready: suggest `locket setup --here` in its folder or `locket check parity --against`. A `duplicate` (all shared values equal) is informational and stands on its own readiness. Folders with their own `.git` (submodules) are not part of the parent project. `--scan-unmanaged` lists them with `in_submodule: true`, and without that flag `unmanaged_scanned` is `false`. Each project's `archives` shows where its archived files went. `locket doctor --json` and `locket list --profile <P> --json` give machine-readable metadata. To see how many OS Keychain reads (and so possible dialogs) a command cost, read the `keychain` object in `import --json`, `parity --json` and `doctor --json` (`reads`, `root`, `legacy`, `migrated`, `cli`, `agent`; `agent` is `null` when the agent did not report), or have the user run `locket run --report-keychain <POLICY>`, which prints one `keychain:` line to stderr at exit (the flag goes before the policy name).

## Running commands safely

- Prefer a narrow saved command policy in `locket.toml` via `locket run <POLICY>`. Use `locket run --secret <KEY> -- <COMMAND>` for an ad-hoc scoped command. Both forms resolve `shared-link` aliases under the project's local variable name.
- Check `--help`, `--version`, config dumps, and startup diagnostics without secret injection (or with dummy values). CLI frameworks such as Clap can print `[env: KEY=<value>]` in help or usage errors.
- Output redaction defaults to `run.redact_output = "auto"`, which redacts known delivered secrets (8 bytes or longer and encoded variants) when stdout or stderr is captured. Trivial values (`localhost`, local URLs without userinfo, booleans, short numbers, environment names, log levels, values under 4 characters) stay visible unless the name is sensitive (`*_KEY`, `*SECRET*`, `*TOKEN*`, `*PASSWORD*` and similar), and so do `[variables.NAME]` entries classified `public`; URL userinfo is always redacted. Pass `--redact-output` (or `LOCKET_REDACT_OUTPUT=1`) for strict pattern scanning and shorter values, or wrap external commands with `locket ai run -- <CMD>`. Use `--no-redact-output` only when the user explicitly needs raw non-secret pipeline output and no `--egress-host` policy is active.

## Handling unlock and human consent boundaries

Never auto-approve policies, stop or restart the daemon, pass `--overwrite`, or move `.env` manually to bypass a lock. The only unlock an agent may run itself is the verified, reasoned unlock below, and only in a foreground session with the user present.

### On `UnlockRequired` in a foreground interactive session

Ask the user to approve an OS verification prompt rather than switching terminals:

```sh
env -u LOCKET_NO_PROMPT locket unlock --verify-user --reason "run the dev server for this project"
env -u LOCKET_NO_PROMPT locket unlock --verify-user --shared --reason "import .env and link @shared keys"
env -u LOCKET_NO_PROMPT locket unlock --verify-user --project <p1> --project <p2> --reason "compare parity across two services"
```

- Select only the vaults the failed command needs: the current project by default, `--shared` to add the Global Vault (`@shared`), `--project @shared` for the Global Vault alone, or repeated `--project <name>` flags (up to eight vaults).
- Unset `LOCKET_NO_PROMPT` for this one command only. Give the tool call a timeout above 135 seconds: the OS prompt waits up to 120 seconds for the user.
- The prompt names each vault from Locket's own store (such as `Global Vault (@shared)`, and `(DANGEROUS profile <name>)` for a dangerous profile) followed by your reason, so the user can decide whether to approve. Keep the reason short, specific, and free of secret values: it is passed on the command line and shown in the prompt.
- After a successful unlock, retry the original command once. If the user cancels, verification fails or times out, or the vault uses passphrase-only fallback with no OS Keychain key (which needs a terminal), stop and ask the user to run `locket unlock` in their own terminal or use Locket Desktop. Do not prompt again.
- Leave out `--ttl` so the configured `agent.unlock_max` applies.

Strict rules:

- **Never** run `locket unlock` without `--verify-user`. Without it, a vault whose key is in the OS Keychain can unlock silently with no human prompt.
- **Never** combine `--reason` with `--all`. Scope each unlock to the exact vaults needed.
- **Keep `LOCKET_NO_PROMPT=1`** in background jobs, subagents, CI, and unattended or overnight runs, so they fail fast instead of opening a surprise verification dialog or waiting out the 120-second timeout. In those contexts, stop and hand the unlock command to the user.

### Unlock windows and batch unlocks

Each vault has a two-hour idle timeout and a twelve-hour maximum by default. Successful agent-delivered values restart the idle timer. `--ttl` sets the maximum for one unlock, up to 86400 seconds. The legacy `agent.unlock_ttl` key still sets the configured maximum; `locket unlock` prints `unlocked_until`, and `locket agent status` shows it, or `last_lock` (such as `idle_expired` or `ttl_expired`) once the agent has locked. Complete verification and archiving within the unlock window.

For many vaults at once, such as fleet migration, hand the user `locket unlock --all` to run themselves. It unlocks every vault whose key is in the OS Keychain and skips the rest (passphrase-only vaults) with a reason. One verification prompt names up to eight vaults directly and summarizes the rest. When `fleet verify` or `import --verify-policy` refuses because the agent does not hold a vault, its message says why (such as the expiry time); hand the user `locket unlock --all`, or have them re-run verify at a terminal, where it offers one batch unlock.

### Other consent boundaries

Stop and ask the user whenever any of these are required:

- **Dangerous or privileged flags**: Policy approval, `--confirm-dangerous`, `--use-dangerous`, `--force`, `--allow-insecure-argv`, `--allow-uncontained-egress`, `--unlink-all`, `--replace`, and deleting `.env` files.
- **Interactive prompts**: Passphrases, recovery codes, team pairing (invite codes, paste blocks, and phrase comparison), and any OS verification prompt other than the verified unlock above.
