# Locket developer experience product plan

Date: 2026-10-18

Status: Proposed product direction and release sequence. This is a product roadmap with acceptance criteria; each release needs a focused design and implementation plan before code changes.

## Product decision

Make Locket the easiest way to run an existing project with the right environment and bring a teammate into that project. A developer should understand projects, environments, and variables. Devices, grants, key envelopes, policy snapshots, and bundle formats belong behind those workflows.

The initial audience is individual developers and teams of 2 to 20 working on local development. Preserve offline execution, local key ownership, process-scoped delivery, and an account-free solo workflow. Keep CI and production credentials in their existing platform stores, while offering names-only configuration validation across development and CI.

The recommended promise is: **Keep secrets out of `.env` files. Run your usual commands. Give teammates the environment they need.**

## What currently undermines that promise

These findings concern the checkout reviewed on this date, including its existing uncommitted work. Source references identify the implementation reviewed. The review did not access a real vault or reproduce an attack against a deployed installation.

| Priority | Finding | Developer impact | Evidence |
| --- | --- | --- | --- |
| Blocker | Device descriptors publish bytes subsequently used as the Ed25519 signing seed. | A descriptor recipient can recreate the invite signing key. This does not disclose the separate X25519 sealing private key or establish automatic vault decryption. | `crates/locket-cli/src/commands/team/device.rs:382`, `:440`; `crates/locket-cli/src/commands/team/members.rs:1368`, `:1693` |
| Blocker | The sharing export iterates every source and available version in the selected profile, and includes profile decryption keys. | Personal and machine-local overrides can be shared with the addressed recipient. Encryption does not prevent oversharing to that recipient. | `crates/locket-cli/src/commands/team/bundle.rs:1744`, `:1847`; `crates/locket-store/src/secret/queries.rs:159` |
| Blocker | Invite acceptance requires an existing local team and pending invite row. Agent invite acceptance delegates to this same path. | The documented exchange cannot bootstrap a fresh teammate store. The invitation also lacks the secret rows needed to run the app. | `crates/locket-cli/src/commands/team/members.rs:436`, `:830`, `:42`; `crates/locket-cli/src/commands/agent.rs:148` |
| High | Desktop policy edits replace agent snapshots, while CLI execution reads `locket.toml`. | A visibly saved command policy can differ from the policy actually executed. Snapshot reconstruction also resets `require_agent` to false. | `crates/locket-app/ui/src/App.vue:960`, `:981`; `crates/locket-agent/src/handlers/policies.rs:348`; `crates/locket-cli/src/main.rs:2629` |
| High | Desktop setup/unlock routes to Settings, which has no start or unlock action. VS Code Run Policy prepares execution but does not launch the command. | Users encounter dead ends at the steps that should demonstrate the product's value. | `crates/locket-app/ui/src/dashboard/startHere.ts:50`; `crates/locket-app/ui/src/views/Settings.vue:62`; `extensions/vscode/src/commands.ts:348` |
| High | Import parsing splits input into independent lines and strips surrounding quotes. It does not implement multiline values or escape processing. The delete prompt is offered even after invalid entries. | Existing configuration can change meaning or be partially imported; accepting deletion can discard the only remaining original content. | `crates/locket-cli/src/commands/secrets/import.rs:126`, `:171`, `:207` |
| High | Health displays substitute fixed or optimistic values for actual state. | CLI status says agent unavailable and vault locked without checking live state. Desktop audit failures can still display safe. Bootstrap hardcodes solo and omits required-variable readiness. | `crates/locket-cli/src/commands/project/status.rs:71`, `:114`; `crates/locket-app/ui/src/App.vue:1134`; `crates/locket-cli/src/commands/project/bootstrap.rs:115` |
| High | Ordinary secret writes do not consult team roles; recipient export validation does not consult known revocations. Membership and revocation records are absent from the bundle payload. | The product's role and offboarding promises exceed the enforcement and synchronization implemented in these paths. | `crates/locket-cli/src/commands/secrets/set.rs:79`, `:119`; `crates/locket-cli/src/commands/team/bundle.rs:44`, `:1656`; `docs/specs/team-sync-recovery.md:97` |

The source review also found recovery scoped to project directories despite the specification's one-identity recovery model. A recovery code restores key access to surviving data; it is not by itself a lost-machine backup. See `crates/locket-cli/src/commands/vault/recovery.rs:553` and `docs/specs/team-sync-recovery.md:126`.

## The intended experience

### An individual adopts an existing project

Proposed command behavior:

```sh
locket init
locket run -- npm run dev
```

`init` discovers the project, existing env files, and likely development commands. It presents a names-only migration preview, explains file precedence, proposes a development environment, and creates local identity state only when needed. It imports only after confirming the selected files and destination. Existing files remain until migration validation succeeds and the user chooses removal.

The first run proposes the detected command and the variable names it will receive. One approval saves a durable project command. Repeated runs in the approved session require no repeated ceremony. `locket run dev` remains the convenient saved-command form. Existing runner adapters remain compatible, but the generic `run -- <command>` form becomes the documented default.

No automatic grant of every vault secret. Approval applies to a project, environment, command, and selected names. Material changes to saved permissions require review. Do not market command scoping as a sandbox for arbitrary code or an AI agent that can modify the application.

### A teammate joins

The maintainer chooses Share development access, a recipient, and an environment. The recipient pairs their device and accepts a signed, recipient-encrypted onboarding package. The package creates missing local state and includes the approved current team values, command definitions, and trust metadata in one transaction. A short fingerprint verification remains part of first-time trust.

The final screen shows the exact command to run and checks its required variables. The teammate should not need another secret bundle, a database path, a project ID, or instructions about internal formats.

For ongoing changes, show freshness, changed names, pending conflicts, and whether the maintainer has published the latest state. Preserve personal overrides. An offline peer's freshness is unknown beyond the last authenticated update; do not label it globally up to date.

## Delivery sequence

### Release 0: establish trustworthy behavior

- Correct Ed25519 public/private key handling, protected signing-key access, and consistent fingerprints. Define migration and signing-key rotation for previously issued descriptors. Get an independent review of the repaired trust path.
- Separate team sharing from personal backup. Share only team-managed current values by default. Require explicit selection for local sources or historical versions. Display names, sources, recipients, and scope before transfer.
- Centralize application authorization for secret changes, reveal, execution, policy edits, export, recovery, and automation. Enforce locally known device revocations and distribute authenticated membership/revocation state.
- Keep the promise about roles precise. A recipient who holds decryption keys can obtain already-received values outside the application. Offboarding blocks future distribution and guides provider credential rotation.
- Use one durable command-policy mutation path for CLI, desktop, and editor. Validate and save the project file atomically, preserve gates, then update agent state.
- Represent health as unchecked, checking, verified, failed, or unavailable, with scope and last verification time.

Acceptance: independent issuer and recipient stores; public descriptors contain only public keys; sharing never includes unselected local values or history; role-denied actions have no side effects; known revoked recipients are refused; policy edits survive restart and produce the same execution plan in CLI and desktop; unavailable checks never display safe.

Primary ownership: `locket-core` formats, CLI team commands, `locket-store`, agent handlers, and desktop policy actions.

### Release 1: make solo migration complete

- Turn `locket init` into the main interactive adoption workflow. Make `setup` resume it and consolidate overlapping diagnostics behind `doctor`.
- Use a documented dotenv compatibility model for multiline strings, comments, escapes, empty values, duplicates, and file precedence. Detect interpolation and either support a clearly defined form or stop with a specific explanation. Never execute shell substitutions during import.
- Parse and validate the complete migration before committing values. Show line-specific errors without values. Never suggest deleting an original with unresolved invalid or skipped content.
- Detect development scripts and generate an inspectable default command after approval. Start the local agent on demand, explain authentication only when needed, and recover from stale sockets without a manual daemon tutorial.
- Make errors lead to an action. A missing `DATABASE_URL` should show the active environment, expected source, and a direct add/request action.
- Offer one local identity setup, backup status, and a verified encrypted backup/restore path. Distinguish recovery of access from recovery of missing data.
- Supply signed prebuilt installs through normal package-manager and desktop channels. A Rust toolchain should not be a prerequisite for evaluating the product.

Acceptance: a new user imports a representative existing project and starts its development command in under two minutes of active interaction after installation. No undocumented flags, manual TOML, IDs, or database paths. Repeat runs work offline. Migration fixtures cover Next/Vite, a Python app, a Rust app, multiline credentials, and conflicting env files. A restore exercise uses a fresh store and protected key storage.

Primary ownership: CLI init/import/setup/run, runtime context, project files, platform identity/recovery, distribution documentation.

### Release 2: make desktop and editor complete the same workflow

- Default navigation to Project, Variables, Commands, and Activity. Put team administration under Team and security administration under Settings. Put history inside each variable's details.
- Replace the status-heavy first screen with Open project or Import existing environment, followed by one next action. Finish onboarding after a successful launch; inviting someone is optional.
- Implement Start agent and Unlock where those actions are requested. Use the existing modal and platform verification path. Offer precise retry and repair actions.
- Make Run launch a terminal with the selected command, correct working directory, output, exit status, and cancellation. Preparing a command does not count as executing it.
- Resolve workspace/project/environment automatically in VS Code. Prompt for a choice only for an ambiguous workspace. Keep manual paths in Advanced.
- Present one effective row per variable, with the winning source and an explanation of overrides. Describe source choices as Shared, My override, and This machine. Preserve source provenance internally.

Acceptance: complete import, unlock, edit, run, and error recovery without falling back to CLI instructions. Desktop and VS Code choose the correct monorepo package and environment. CLI and GUI produce the same metadata-only execution plan. No dead buttons, false healthy states, or endless setup checklist.

Primary ownership: desktop `App.vue`, dashboard and variable views, agent client/protocol, Tauri commands, VS Code commands and workspace resolution.

### Release 3: make a two-person team self-sufficient

- Repair fresh-store invite acceptance and deliver one onboarding package. Make retries atomic and idempotent, with expiry and replay checks.
- Introduce one user-facing Share/Join workflow. Hide agent invite, team invite, export, import-bundle, and verification-format distinctions behind it while retaining expert commands.
- Add transport-independent synchronization of encrypted updates and signed team state. Ship a user-selected shared-folder transport first. Manual exchange remains available for disconnected teams.
- Show last authenticated update, unpublished changes, conflicts, removed members, and the action needed. Preview conflicting changes by names and versions, never plaintext.
- Add a guided offboarding checklist that tracks affected credentials, provider rotation, publication of replacements, and remaining devices.

Acceptance: two clean devices complete clone, pair, accept, and run with under five minutes of active interaction and no extra artifact handoff after acceptance. Measure waiting for the maintainer separately. A third device receives membership changes; a known revoked device cannot receive new exports. Personal overrides remain local. Offline work and conflict recovery preserve data.

Primary ownership: team/device/invite/bundle formats, store membership state, shared authorization, desktop Team flow, CLI join/share commands.

### Release 4: make Locket useful beyond encryption

- Add a small configuration contract: required/optional, description, type, public/secret classification, safe public defaults, and where to obtain a missing credential. Validate before launching. Support public configuration so the user does not need a parallel `.env` system.
- Explain resolution directly, for example: `DATABASE_URL uses My override; shared value remains available`. Provide environment comparisons without revealing values.
- Warn when a secret is assigned to a browser-exposed name such as `NEXT_PUBLIC_` or `VITE_`. Support explicit public configuration without representing it as secret protection.
- Finish a small compatibility matrix across package scripts, Python, Cargo, Docker Compose, monorepos, and IDE launch/test tasks. Offer explicit temporary-file compatibility for tools that require files, with scoped permissions and lifecycle cleanup.
- Keep scanners and known-value redaction available as contextual actions: scan before sharing, copy redacted output, prepare project context. State that output redaction does not intercept an AI application's outbound requests or isolate code execution.
- Validate the names-only contract in CI without moving production credentials into a new Locket service.

Acceptance: missing and invalid variables fail with a useful repair action before the app fails; source precedence is understandable; existing tools continue to run; public build variables are treated accurately; normal warm runs have no repeated prompts. Profile launch overhead and set a release budget using the existing performance specification.

## What to hide, defer, and keep free

Hide low-level grants, key types, bundle mechanics, purge operations, and audit internals from the primary navigation and quickstart. Keep expert CLI compatibility. Use Environment in normal copy while retaining existing `profile` syntax as a compatible alias. Clarify that the background service and an AI agent are different things.

Defer SSO/SCIM, enterprise compliance promises, a plugin marketplace, dozens of provider integrations, dynamic production credentials, and a production secret-management platform until the solo and two-person workflows pass their gates. Keep cryptographic safety, reliable recovery, and core CLI/desktop/editor usability available to individual users. Team value should come from reliable collaboration rather than withholding basic safety or the desktop.

An optional encrypted relay can follow the shared-folder transport if real teams find it necessary. It can improve discovery and delivery without receiving plaintext. That adds service availability and metadata/privacy responsibilities, so it needs a separate product decision. Preserve offline execution and a user-operated transport. Fully automatic cross-machine updates require some transport; local-first should describe ownership and offline behavior accurately.

## Adoption gates and measurement

Recruit five developers unfamiliar with Locket and two small teams. Observe consented local sessions and record active time, abandoned steps, manual workarounds, and whether they can explain where values are stored and what is shared. No background telemetry is needed.

| Gate | Initial target |
| --- | --- |
| First successful local launch | Under two minutes after install on the supported fixture projects |
| Teammate first launch | Under five minutes active time, maintainer waiting reported separately |
| Routine approved launch | Zero additional prompts within the intended session |
| Disconnected operation | Existing approved local project runs without network |
| Successful migration | Exact documented parsing semantics; no unresolved entries; reversible before original removal |
| Sharing boundary | No unselected personal/machine values or historical versions |
| Restore | A tested backup restores an independent store and required key material |
| Diagnostic truthfulness | Missing or failed checks always appear unchecked/unavailable/failed |
| Usability | At least four of five unfamiliar developers finish without coaching before expanding the pilot |

Treat these as release targets to validate, not measured current performance or engineering time estimates. Publish separate solo and team readiness only after each passes its gates.

## Positioning and evidence

Replace the README's control-plane vocabulary with the concrete workflow and a short migration demonstration. Lead the quickstart with install, import, run, and an explanation of what changed. Align README, marketing, comparison, and release scope with shipped behavior.

The current comparison needs correction. Doppler documents encrypted offline fallback files, so offline execution alone is not unique to Locket. Dotenvx documents loaded-value output redaction, so the blanket claim that competitors do not offer actual-value redaction is outdated. Locket's proposed reason to choose it is the combined experience of local ownership, clear command scope, reliable offline development, and simple team exchange. That experience still needs to earn adoption in the pilot.

Sources checked on 2026-10-18: [Doppler fallback documentation](https://docs.doppler.com/docs/automatic-fallbacks), [Dotenvx official repository and CLI documentation](https://github.com/dotenvx/dotenvx).

Review validation: current CLI built successfully; the 12 existing dotenv parser property tests passed. Browser inspection verified the disconnected desktop's setup-to-Settings dead end. This was a targeted source and product review, not a complete security audit, full test run, or live multi-device usability study. Existing uncommitted work was preserved.
