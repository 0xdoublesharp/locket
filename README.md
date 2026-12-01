<div align="center">

<img src="docs/Locket.png" alt="Locket" width="160" />

# Locket

### Your development variables, encrypted locally and ready to run.

<p>
  <img alt="local-first" src="https://img.shields.io/badge/local--first-✓-3b82f6?style=flat-square" />
  <img alt="no telemetry" src="https://img.shields.io/badge/no_telemetry-✓-10b981?style=flat-square" />
  <img alt="encrypted vault" src="https://img.shields.io/badge/encrypted_vault-✓-8b5cf6?style=flat-square" />
  <img alt="rust" src="https://img.shields.io/badge/built_with-Rust-orange?style=flat-square&logo=rust&logoColor=white" />
  <img alt="platforms" src="https://img.shields.io/badge/macOS_·_Linux_·_Windows-grey?style=flat-square" />
</p>

<em>Replace plaintext <code>.env</code> files with an encrypted vault, explicit policy,<br/>and delivery to the commands you approve.</em>

<br/>

<sub>
  🔐&nbsp;Encrypted&nbsp;&nbsp;·&nbsp;&nbsp;🎯&nbsp;Capability-scoped&nbsp;&nbsp;·&nbsp;&nbsp;🧭&nbsp;Project&nbsp;+&nbsp;Profile&nbsp;&nbsp;·&nbsp;&nbsp;🤖&nbsp;AI-safe&nbsp;local&nbsp;context&nbsp;&nbsp;·&nbsp;&nbsp;🚫&nbsp;No&nbsp;Telemetry
</sub>

</div>

<br/>

> Store API keys in your local Global Vault (`@shared`) or connect a project folder to import `.env`, approve which variables a command can use, and run it with Locket. Values stay encrypted in your local vault. Project configuration and variable names can go in Git; secret values stay out of it. Locket collects no telemetry.

---

## Desktop Companion

Start with a personal Global Vault (`@shared`) in one click, or connect any repository with `locket.toml`. Primary navigation focuses on **Secrets**, **Commands**, **Activity**, and **Settings**, with a unified vault switcher in the sidebar and `⌘K` command search.

<table>
  <tr>
    <td><img src="docs/screenshots/welcome.png" alt="Locket welcome screen offering Global Vault and project folder setup" /></td>
    <td><img src="docs/screenshots/secrets.png" alt="Locket Secrets view showing variable metadata, sources, and version status" /></td>
  </tr>
  <tr>
    <td align="center"><sub><strong>First-run Welcome</strong>: Start with Global Vault (<code>@shared</code>) or connect a project folder</sub></td>
    <td align="center"><sub><strong>Secrets</strong>: Metadata, source badges, grace windows, and gated copy/reveal</sub></td>
  </tr>
  <tr>
    <td><img src="docs/screenshots/commands.png" alt="Locket Commands view showing approved policies and configuration checks" /></td>
    <td><img src="docs/screenshots/activity.png" alt="Locket Activity view showing recorded runs and audit links" /></td>
  </tr>
  <tr>
    <td align="center"><sub><strong>Commands</strong>: Approved command policies, detail pane, and readiness checks</sub></td>
    <td align="center"><sub><strong>Activity</strong>: Recorded runs, audit chain verification, and terminal scan handoff</sub></td>
  </tr>
</table>

## Why Locket

- 🔐 **Encrypted local vault**: Your secrets stay sealed at rest. `locket lock` clears the keys the agent holds; approved local policies can still read a key from the OS Keychain unless the policy sets `require_agent = true` or the vault uses passphrase-only mode.
- 🌐 **Global Vault (`@shared`) and MCP**: Store personal API keys once, link them under each project’s variable names, and use them from terminals and AI tools via `locket ai mcp`.
- 🎯 **Capability-scoped delivery**: `locket run <policy>`, `locket run -- <cmd>` (the `exec` spelling still works), Docker, and Compose helpers inject secrets into one child process.
- 📋 **Explicit command policies**: Declare which secrets a command may receive, and Locket enforces the rule.
- 🧭 **Project and profile workflows**: Keep `dev`, `staging`, and per-machine secrets cleanly separated.
- 🛠️ **Editor, desktop, and tray integrations**: Local status, approvals, metadata history, and `lk://` reference resolution.
- 🔄 **Rotation, history, and diffs**: Rotate values safely and compare profiles without revealing plaintext.
- 🧹 **Scanner, pre-commit, redaction, and AI-safe tools**: Keep secrets out of code, logs, and prompts before sharing context with local AI agents.
- 🪪 **Recovery and device trust**: Local verification, recovery rotation, and sealed export/import without a hosted service.
- 👥 **Team sync and headless CI/CD**: Deliver signed, per-device encrypted updates through AWS S3, Cloudflare R2, Backblaze B2, MinIO, WebDAV, or a shared folder. Use `locket ci exec` to run a CI command with secrets from a verified snapshot. Both workflows use your storage and need no dedicated Locket server or SaaS account. [Team setup guide](docs/team-updates.md) · [CI/CD guide](docs/ci-cd.md)
- 🧾 **Metadata-only audit and diagnostics**: Report what happened without exposing secret values.
- 🚫 **No telemetry or analytics**: Network access is limited to opt-in update checks and user-configured encrypted delivery.

## Project Files

- `locket.toml` lives in the project and contains shareable configuration, policies, and metadata.
- Monorepos can add `[paths."<relative/path>"]` env sets to make package-specific secret names available only when commands run from that subtree.
- Secret values stay in the local encrypted vault, outside Git-tracked project files.
- `.env.example` is maintained as a names-only contract for expected variables.
- `.gitignore` protects local plaintext env files, inherits verified tracked rules in monorepos, and keeps `.env.*` templates visible to Git.

## Current Scope

The desktop app opens a personal Global Vault (`@shared`) or connects project folders, unlocks the vault, imports env files, edits durable commands, and opens approved commands in a terminal. Imports and policy edits use the unlocked agent cache, including passphrase-only vaults. Native packages bundle a matching CLI, and the editor extension version matches the app and CLI.

One pinned owner publishes shared values as signed `.lkpkg` files encrypted for each approved device. New teammates join with a one-time code and compare a four-word phrase with the owner on a trusted call. Unlocked agents publish changed shared values or apply verified updates. Delivery storage can withhold encrypted packages, so status reports the last verified update. Owner handover is unavailable, and live cloud-provider acceptance remains open. [Team updates](docs/team-updates.md)

Manual sealed export/import is also available. Sealed bundles encrypt for recipients but do **not** authenticate the issuer. Imported command proposals never grant local execution permission. Exports default to current shared values; personal overrides and history require explicit opt-in. Read [package validation](docs/distribution-validation.md) before preparing installers, because unsigned local artifacts do not establish signing or notarization.

Scanners and redaction help prepare output before sharing it. They do not isolate code or intercept an AI application's outbound requests, and any program receiving a variable can read and transmit it. Original `.env` files remain plaintext until you explicitly remove them; keep a verified recovery path before deleting them.

## Download

Prebuilt executables and desktop installers are built automatically on public GitHub Actions runners and published on [GitHub Releases](https://github.com/0xdoublesharp/locket/releases):

- **macOS (Apple Silicon)**: `Locket-<version>-arm64-unsigned.pkg` (Desktop app + bundled CLI) or `locket-<version>-aarch64-apple-darwin.tar.gz` (CLI)
- **macOS (Intel)**: `Locket-<version>-x86_64-unsigned.pkg` (Desktop app + bundled CLI) or `locket-<version>-x86_64-apple-darwin.tar.gz` (CLI)
- **Linux (x86_64)**: `locket_<version>_x86_64.deb` (Desktop app + bundled CLI) or `locket-<version>-x86_64-unknown-linux-gnu.tar.gz` (CLI)
- **Windows (x86_64)**: `Locket-<version>-AMD64.msi` (Desktop app + bundled CLI) or `locket-<version>-x86_64-pc-windows-msvc.zip` (CLI)
- **VS Code Extension**: `locket-<version>.vsix`

Every release includes `SHA256SUMS.txt` and GitHub Build Provenance attestations (`gh attestation verify <file> --repo 0xdoublesharp/locket`). Free community macOS builds are ad-hoc signed rather than Apple notarized; after verifying the checksum and provenance attestation, right-click the `.pkg` and choose **Open** (or clear quarantine with `xattr -d com.apple.quarantine <file>`).

## Install From Source

```bash
cargo install --path crates/locket-cli
```

For repository development, run the CLI without installing it:

```bash
cargo run -p locket-cli -- <command>
```

Development builds use a separate development vault. Debug builds and anything started by `cargo run`, `cargo test`, or `cargo bench` in this repository have their own data directory, configuration, keychain entries, and agent. A release binary joins the development instance when `LOCKET_INSTANCE` is set to any value. The variable cannot select the installed vault, so `cargo install` binaries keep your real secrets apart from work in progress. Run `locket agent status` to see which instance a binary uses. Project files such as `locket.toml` and `.locket/recovery` are shared, so try development builds in scratch projects.

## Quick Start

From an application folder, run:

```bash
locket setup
locket run dev
```

Setup previews dotenv files and variable names, then reviews the detected commands. A fresh project with only simple policies can approve them together after reviewing their scripts, including lifecycle hooks. Setup keeps the dotenv files and existing vault values. Replace `dev` with the command name shown in your review.

For keys you use across projects and AI agents, create a personal Global Vault (`@shared`) from any folder:

```bash
locket shared init
locket ai mcp config
```

Import validates the whole file before writing any values. It supports quoted multiline values, empty strings, comments, and `export KEY=...`; duplicate names use the last assignment with a warning. Variable expansion is rejected by default. Use `locket setup --literal` or `locket import .env --literal` only when dollar expressions should remain literal text. Nothing in the file is executed. Review skipped entries before replacing values with `--overwrite`. Removal of the original requires a separate confirmation after a complete successful import; desktop imports keep it.

To approve only specific variables instead:

```bash
locket policy add dev -- npm run dev
locket policy require dev DATABASE_URL
locket run dev
```

Inspect names and state without printing values:

```bash
locket list
locket status
locket status --scan
```

In the desktop app, pick **Start with Global Vault (`@shared`)** or **Connect a project folder** from the Welcome screen. Selecting a folder automatically detects whether `locket.toml` exists and offers one-click initialization when it does not. Once a vault or project is open, the app lands in **Secrets**, and the sidebar switcher moves between `@shared`, connected projects, environments, and project overview. The labels **Shared**, **My override**, and **This machine** describe where a value comes from. Environments such as `dev` and `staging` retain the compatible `profile` CLI syntax.

## Core Workflows

### Project Setup

```bash
locket setup [--name <name>] [--profile <profile>] [--recovery-code]
locket setup --from-template <name>
locket setup status
locket setup agent
locket setup share
locket emit-example
```

Setup creates a `dev` profile by default. It prepares the vault, updates `.gitignore`, and creates a managed `.env.example` block. In an initialized project, setup shows the project checklist and offers the next missing step. Pass `--recovery-code` to create an offline backup code during setup, or run `locket recovery rotate` later.

### Secrets And Profiles

```bash
locket set <KEY> [--source user-local|machine-local|team-managed]
locket env keys .env
locket env scan [--remaining]
locket import .env [--overwrite] [--literal] [--keep | --archive <DIR> [--archive-if-matching] [--verify-policy <POLICY> [--verify-timeout <seconds> | --verify-for <duration>]]]
locket list [--all] [--project <PROJECT>] [--profile <name>]
locket get <KEY>
locket get <KEY> --reveal
locket rotate <KEY> [--grace-ttl <duration>]
locket history <KEY>
locket check diff <profileA> <profileB>
locket profile create staging
locket use staging
```

Secret names use portable environment-variable syntax, such as `DATABASE_URL` or `STRIPE_SECRET_KEY`. For `locket set`, supply values through stdin to keep them out of shell history and process listings. Locket rejects secret values passed as arguments.

Use `locket env scan --remaining` for a migration work queue. It lists `staged_project_roots` and `uninitialized_project_roots` alongside the migrated, staged, and uninitialized project counts. With `--archive`, pass `--verify-policy <POLICY> [--verify-timeout <seconds>]` to run an approved check with vault values before archiving. Choose a command that exits, such as a test or build. The timeout defaults to 60 seconds and can be set as high as 600. Locket keeps `.env` in place if the check fails or times out. For a dev server, use `--verify-for 20s` instead: the check passes if the server is still running after 20 seconds, and Locket then stops it. `locket run dev --verify-for 20s` applies the same check outside an import.

### Share One Value Across Projects

If two projects use the same RPC credential, promote one copy to your Global Vault and link both projects to it. Initialize `@shared` once and run the remaining commands from a project that already has `RPC_URL`.

```bash
locket shared init
locket check duplicates
locket shared promote RPC_URL --as ALCHEMY_MAINNET_RPC --consolidate-duplicates
locket shared usages ALCHEMY_MAINNET_RPC
locket shared rotate ALCHEMY_MAINNET_RPC
```

Each linked project keeps its own variable name. A command policy that requires `RPC_URL` gets the current Global Vault value on its next run. Add another project with `locket shared link RPC_URL @shared/ALCHEMY_MAINNET_RPC`, or remove its link with `locket shared unlink RPC_URL`.

In the desktop app, open **Secrets** in the project environment to promote a local value or link to an existing Global Vault entry. Switch to **Global Vault** to inspect linked projects and rotate the value. Personal links and the keyed duplicate index stay on the machine where they were created. [Shared links, import options, and source precedence](docs/specs/project-cli.md#global-vault-links-and-duplicate-values)

### Policies And Execution

```bash
locket policy detect
locket policy add dev -- pnpm dev
locket policy allow dev DATABASE_URL
locket policy require dev API_TOKEN
locket policy doctor
```

`locket policy detect` prints `locket policy add <name> -- <argv>` commands you can review and approve. Use `locket policy require <name> <KEY>...` to grant the secrets each command needs.

If doctor reports an old or changed policy approval, review `locket.toml` and run
`locket policy refresh dev`. Type the policy name to approve the current command,
path scopes, and secret access rules. This updates local approval without editing
the project file.

Run a saved policy or inject explicit secrets into one child process:

```bash
locket run dev
locket run npm dev
locket run --secret DATABASE_URL -- npm run dev
locket env inspect --policy dev
locket env docker --policy dev -- docker run ...
locket compose run --policy dev -- docker compose up
```

`locket run` accepts a saved policy name, a supported runner adapter, or explicit arguments after `--`. New command access requires interactive approval; noninteractive execution uses saved authorization. For example, `locket run npm dev` expands to `npm run dev`, validates the `dev` script when `package.json` is present, and uses the command identity `npm:dev` for ACL checks and audit metadata. Other adapters include `pnpm`, `yarn`, `bun`, `cargo`, `make`, `just`, `task`, `poetry`, `uv`, and `python`.

In monorepos, path scopes extend the selected command policy by current directory:

```toml
[commands.dev]
argv = ["pnpm", "dev"]

[paths."apps/api"]
required_secrets = ["DATABASE_URL"]
optional_secrets = ["STRIPE_SECRET_KEY"]

[paths."apps/web"]
required_secrets = ["NEXT_PUBLIC_API_URL"]
```

The deepest matching `[paths."..."]` entry wins. A path scope can add `required_secrets`, add `optional_secrets`, and optionally set `profile = "dev"` for commands run from that subtree. It never stores values; it only names what the selected policy may receive. Run `locket env inspect --policy dev` from a package directory to see the active `path_scope` and final metadata-only injection plan.

Secret ACLs can further limit where an authorized secret may be delivered:

```toml
[secrets.DATABASE_URL]
allow_commands = ["dev", "npm:dev"]
allow_argv = [["npm", "run", "dev"], ["cargo", "test", "**"]]
allow_paths = ["apps/api/**"]
```

When a secret has an ACL, every configured dimension must match: command identity, structured argv pattern, and project-relative path. `*` matches inside one command or argv token; `**` is supported as a full argv token to match the remaining arguments. Plain `allow_paths` entries match that directory and its descendants, while `apps/api/**` is the explicit subtree form.

Execution commands prepare the child process environment for that invocation only. They do not export secrets into the parent shell.

### Configuration contracts

Describe required setup in `locket.toml` without committing secret values:

```toml
[variables.DATABASE_URL]
classification = "secret"
type = "url"
setup_hint = "Ask a teammate for a local development database."

[variables.NEXT_PUBLIC_API_URL]
classification = "public"
type = "url"
default = "http://localhost:3001"
```

Keep each command's approved names in its existing `required_secrets` and
`optional_secrets` lists. Contracts do not grant access. Only public variables
can have defaults, which fill missing authorized names after existing sources
and conflict rules. Types are checked before launch; errors show names, never
values. Secret `VITE_` and `NEXT_PUBLIC_` names produce a browser exposure warning.
The desktop configuration panel shows missing names, setup guidance, source
labels, and unverified sources without showing values or default strings.

For CI coverage without opening a vault, reading env values, or starting scripts:

```sh
locket env validate --policy dev --provided-name DATABASE_URL --json
```

The report is names-only and sets `values_checked` to `false`. Exit codes are 0
for complete coverage, 1 for missing required names, and 2 for invalid input or
access rules. It does not verify a live credential. See the
[contract specification](docs/specs/policy.md#variable-contracts) for all fields.

### Agent And Integrations

```bash
locket agent start
locket agent status
locket install-hooks
```

The local agent backs unlock caching, live grants, editor status, `lk://` reference resolution, and desktop and tray workflows. For onboarding, the owner and teammate use the [team pairing workflow](docs/team-updates.md#join-a-project).

### Checks And AI Tools

Run `locket check` for a metadata-only overview of local vaults, indexed duplicates, and profile parity in the current project. Use `locket help --all` to see the full command list.

```bash
locket check scan [path]
locket check scan --staged
locket check scan --require-known [path]
locket ai redact file.log
some-command | locket ai redact --stdin
locket ai context
locket ai run -- <command> [args...]
```

`check scan` reports provider-token patterns, high-entropy strings, env-file markers, and, with `--require-known`, values already stored in the local vault. `ai redact` and `ai context` help prepare logs or project metadata before sharing them.

### Access And Recovery

```bash
locket unlock [--project <PROJECT>...] [--shared] [--ttl <seconds>] [--verify-user [--reason <why>]]
locket unlock --all [--ttl <seconds>] [--verify-user]
locket lock [--project <PROJECT>...] [--shared]
locket recover
locket recovery rotate
```

`locket unlock` and `locket lock` accept repeated `--project` selectors for up to eight distinct vaults. On macOS, one Touch ID prompt names the selected vaults. `locket unlock --all` unlocks every vault whose key is in the OS Keychain in one batch and skips the others, such as passphrase-only vaults; its verification prompt names up to eight vaults directly and summarizes the rest.

Without `--verify-user`, a vault whose key is in the OS Keychain can unlock without any prompt. `locket unlock --verify-user --reason "<why>"` always asks for fresh local verification (Touch ID, password, or Windows Hello) before the agent reads the key, and the prompt shows the vault names from Locket's store, such as `Global Vault (@shared)` or `(DANGEROUS profile <name>)`, followed by the reason. A foreground AI agent can run it after `UnlockRequired` so you approve the exact vaults it named without switching terminals. `--reason` requires `--verify-user` and cannot be combined with `--all`. Background jobs and unattended agents should keep `LOCKET_NO_PROMPT=1` so they fail fast instead.

In an interactive terminal, `locket run <policy>` and `locket compose` on a locked, non-dangerous profile offer the same verified unlock automatically, then continue. Set `LOCKET_NO_AUTO_UNLOCK=1` to turn this off; the check only looks at whether the variable is set. Automatic unlock is also off when `LOCKET_NO_PROMPT` or `CI` is set, or when stdin or stderr is not a terminal.

By default, a vault locks after two hours without an agent-delivered secret or twelve hours from unlock, whichever comes first. This replaces the previous 15-minute default. Successful agent-backed execution, reference resolution, reveal, and copy restart the idle timer for the vaults that supplied the value. Screen lock and sleep still lock the vault immediately.

Set `agent.unlock_idle` to change the idle timeout or `off` to disable it. Set `agent.unlock_max` to change the maximum, or use `locket unlock --ttl <SECONDS>` for one unlock. Both limits are capped at 24 hours. Existing `agent.unlock_ttl` values, such as `8h`, still set the maximum. If both maximum keys are present, `agent.unlock_max` takes precedence.

`locket unlock` prints the earliest current `unlocked_until`. `locket agent status` shows the updated deadline while a vault is held. The audit log records `idle_expired` when the idle timer runs out and `ttl_expired` when the maximum is reached.

**Keychain approvals on macOS.** Builds signed without an Apple Team ID are allowed into each Keychain item by their exact build hash (cdhash), so every new build asks once for `root:local-v1` and once for each legacy per-project `master:<project_id>` item it reads, even with the same certificate. Click **Always Allow**: the agent runs from the same binary as the CLI, so one approval lets both read silently for that build. Plain **Allow** approves a single read, so the CLI's silent reads keep failing and each run falls back to the agent and a Touch ID prompt. Only Team ID signing keeps rebuilds silent. Locket Desktop never reads vault keys itself; the agent does. `locket keychain migrate` wraps every legacy vault under `root:local-v1` so later builds ask once; `locket doctor` counts the legacy items left, and `locket doctor --prune-legacy-keychain --include-unrelated --dry-run` lists them, orphans included. To rebuild every vault in a fresh store instead, set `LOCKET_HOME` to a new folder: that store never reads legacy items, and `locket init` beside each existing `locket.toml` keeps its project id. Device identity is per project, so `init` in the new home creates new device keys for each project; Locket copies no device identity between homes, and `locket doctor` there summarises the projects whose device differs from the default home's in one line (a warning only when Team Sync is configured; per-project ids in `locket doctor --json`). From the new home, `locket doctor` counts the legacy items the default home still uses instead of calling them orphans, and refuses to delete any; clean up only from the default home, after the swap, with `--old-store <old dir>`. See [storage](docs/specs/storage.md#migrating-legacy-keychain-items).

Use `locket backup --sealed --recipient <device> --output <file>` (get your device descriptor with `locket device pubkey`) to create a sealed bundle. Run `locket restore --check <file>` to verify it or `locket restore <file> --accept-incoming` to import it.

Recovery and verification flows are local-first. Keep each project's recovery code separately from its encrypted recovery files in `.locket/recovery` and back up both the recovery files and local vault. The encrypted files are excluded from Git; one project's recovery code does not recover other projects.

Fresh user verification uses macOS LocalAuthentication, Windows Hello, or Linux polkit. Linux requires the packaged `app.locket.verify` policy, polkit, and an active user session with an authentication agent; missing prerequisites fail closed. Each verification requires current-user authentication without authorization caching. Reading an unlocked Secret Service keyring is not proof of fresh consent.

Use `locket agent start --require-session-monitoring` to require an available native session observer. Linux uses logind; Windows uses session and power notifications. Lock and suspend events clear cached keys and live grants. See [OS host validation](docs/operations/os-host-validation.md) for installation and native acceptance checks.

External FIDO2 keys with PIN verification and hmac-secret support can wrap the project master key from an interactive macOS or Linux terminal. Install libfido2 1.17 or newer (`brew install libfido2` on macOS), connect one key, then run `locket passkey register --label security-key`. Use `locket passkey unlock security-key` for subsequent recovery of the local vault key, then `locket unlock` to unlock the running agent. Desktop and Windows external-key ceremonies are not yet supported. See [hardware acceptance checks](docs/operations/os-host-validation.md#external-fido2-key) before relying on this recovery path.

Keep your recovery code available independently of any passkey.

`locket agent status` reports whether session monitoring is active. When monitoring is unavailable, lock the vault explicitly before leaving the device; TTL expiry still applies.

### Team and Sync

```bash
# Owner, from the project directory
locket team invite Alex --profile dev

# Teammate, from the cloned project directory
locket team join '<code>'
```

Use a shared folder, an S3-compatible bucket, or a WebDAV collection. When joining from storage, Locket lists package names and downloads packages addressed to your device, along with legacy packages. The owner can run `locket team remote prune --dry-run` to preview deletions. Pruning keeps the five newest delivered epochs per active recipient by default and removes all recorded remote packages for removed or revoked recipients. [Team onboarding and recovery guide](docs/team-updates.md)

In **Team Sync**, owners can choose **Publish updates now**, and teammates can resolve held values. **Disconnect backend** stops delivery on this device and removes stored backend credentials. The owner pin and verified history stay on the device. Use `locket team sync pending` to inspect held values from the CLI.

Compare the four-word phrase on a trusted call and check the grant on both machines. Use `--manual` to exchange signed pairing messages without a writable shared folder. Manual `backup --sealed` and `restore` are available for transferring a snapshot.

### CI/CD

Run `locket ci init-device` to generate a machine identity for the owner to enroll. Save the private identity with `--output-key-file PATH`, or use `--print-private-identity` to include it in the JSON printed to stdout. The runner needs the private identity and read access to the encrypted packages. Use `locket ci verify` to check a profile and print only metadata, or `locket ci exec` to run a command with selected secrets. Both commands accept `--min-epoch EPOCH` and `--max-age-seconds SECONDS` to limit how old a snapshot the runner accepts. Use platform-native secret stores for production secret management. [CI/CD guide](docs/ci-cd.md)

### Audit And Diagnostics

```bash
locket audit verify
locket doctor
locket agent logs
locket debug bundle --redacted
```

Diagnostics are designed to report project, vault, hook, agent, policy, and bundle state without exposing secret values.

## Development

The workspace uses the repository-pinned Rust toolchain.

```bash
make ci-local
make fmt-check
make clippy
make test
make coverage
make coverage-html  # doublcov via npx (primary); set COVERAGE_HTML_TOOL=llvm-cov for the cargo llvm-cov --html fallback
make dependency-hygiene
make vet
make bench-fixtures
make perf-passphrase-unlock
make perf-recovery-envelope-unlock
make slsa-provenance
```

`make ci-local` is the default local quality gate. It uses `OFFLINE=1` by
default, sizes `CARGO_JOBS` to the host's logical CPU count, and skips optional
tools with explicit warnings instead of fetching network state.

Additional quality gates are available through the `Makefile`:

```bash
make nextest
make coverage-branch
make mutation
make leak-canary
make bench-ci
make bench-report
make supply-chain-local
make deny
make audit
make unsafe-inventory
make sbom
make third-party-notices
make supply-chain-exceptions
make fuzz-smoke
```

Release-style checks should be run explicitly when the required tools and
network-backed advisory data are available. `make ci-strict` includes the
unsafe inventory and SBOM release artifacts under `target/quality/`.

For release candidates, run the local gate plus the surfaces used by AI-agent
development:

```bash
make docs-check
make supply-chain-local
pnpm --dir extensions/vscode run test
pnpm --dir crates/locket-app/ui run test
pnpm --dir crates/locket-app/ui run build
make leak-canary
```

```bash
make ci-strict OFFLINE=0 STRICT=1
make fuzz-nightly STRICT=1
```

Quality gate scripts live in `scripts/` and are intentionally metadata-only:
they must not print, snapshot, or persist secret values. Generated reports are
written under `target/quality/` or `coverage/` and are ignored by Git. RustSec
advisory policy output is written to `target/quality/rustsec-policy.md`.
Supply-chain exceptions are tracked in `supply-chain-exceptions.json` and
validated by `make supply-chain-exceptions`. Third-party notices for MPL-2.0
covered Rust crates are generated from locked Cargo metadata at
`target/quality/THIRD_PARTY_NOTICES.md`; release artifacts must include that
file or an equivalent notice/source-availability document.

### Test isolation

Tests must never read or write the host's real Locket state: the instance
data and config directories, the agent socket directory, or the OS Keychain.
Debug builds use the dev instance, but that is still a real vault on the
developer's machine.

- Give every store, config, and socket path a temp directory. Build agent
  states with `AgentSocketState::locked` or `with_stores`. They keep master
  keys in memory and passphrase envelopes in a temp directory.
  `AgentSocketState::for_canonical_store` is for daemons only.
- Inject in-memory key stores (`MemoryMasterKeyStore`, `MockMasterKeyStore`).
  Only the `locket` and desktop binaries install the OS credential store. Real
  Keychain tests run only with `LOCKET_KEYRING_HOST_TEST=1`.
- Tests that spawn the `locket` binary set `HOME` and the XDG directories to a
  temp directory, because the CLI resolves every path from them. A test that
  starts an agent installs a drop guard that stops it before the temp
  directory goes away.
- Guard tests built on `locket_platform::test_isolation` re-run agent and
  desktop fixtures with `HOME` pointed at an empty sandbox. They fail if any
  Locket-named path appears there. When you add a module that hosts agents in
  process, add it to a guard's filter list.

Full design specs live in [`docs/specs/index.md`](docs/specs/index.md).
