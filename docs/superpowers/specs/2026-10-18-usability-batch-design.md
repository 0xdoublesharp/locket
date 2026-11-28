# Locket usability batch design

The user authorized an Opus 5.5 review followed by implementation. The completed source-backed review confirms the major product defects and adds unsafe profile-key overwrite and unsigned policy import findings. Implement a coherent local-development usability batch while preserving existing values and workflows.

## Global constraints

- Preserve existing uncommitted work; no deployment, publication, funding, actual-vault mutation, or unrelated refactoring.
- Build output, temporary files, raw evidence, and worktrees stay on /Volumes/Scratch. Use sccache with the shared Scratch cache. Remove task-owned outputs after verification; retain shared caches.
- Never publish private key material, widen secret scope implicitly, overwrite incompatible profile keys, or let imported artifacts grant command authority.
- locket.toml is the durable command authority. Database indexes and agent snapshots must be derived from it and must preserve security gates.
- Existing CLI syntax remains supported. New default flow is project detection, validated import, explicit command approval, then repeated execution.
- Unknown, unavailable, locked, and failed states never imply a successful health check.
- Frontend talks only through typed native operations. No broad shell or filesystem API, real credentials in fixtures, telemetry, or hosted dependency.

## Implementation units

1. CLI migration/run/readiness: a pure dotenv parser with safe errors and explicit literal expansion mode; atomic validated import; safe original-file removal; approved generic run and detected commands; live status probe with opt-in scan and non-spawning readiness checks.
2. Policy authority and native actions: comment-preserving atomic single-policy mutation, derived index/snapshot refresh, trusted project connection, fixed-argv CLI start/import/init actions, and actual policy launch in a terminal.
3. Signing and sharing safety: protected signing seed, correct public descriptors, explicit legacy migration preserving decryptability, narrow sharing scope in both paths, no authorization from unsigned imports, fail-closed incompatible profile handling, and independent-store tests.
4. Desktop workflow: reduced primary navigation, one next action, real unlock/start/import/run, truthful health, friendly source/environment labels, preserved advanced controls.
5. Editor workflow: read real project identity from nearest locket.toml, infer workspace/store paths, execute selected commands in a terminal, no routine ID/path prompts.
6. Integration: adversarial review of the task delta, covering tests followed by full workspace/UI/editor checks, browser inspection, safe transfer of task-only changes to the original checkout, and cleanup.

## Deliberate boundaries

Do not relax invite acceptance until signer trust and recipient replay/authorization have a separately reviewed design. Make the existing explicit export/import path safe instead. A new hosted relay, signed membership sync, enterprise identity, a general configuration schema, and publishing installers remain roadmap projects, not implied outputs of this usability batch. Local role checks cannot provide cryptographic non-disclosure once the user owns the data and keys; enforce transfer boundaries and describe the limits accurately.

## Acceptance

Existing clean baseline remains passing. New regressions demonstrate failure before fixes and cover invalid migration without partial writes, supported dotenv semantics, truthful absent/null health, persisted policies with comments/gates intact, no implicit authorization on import, default exclusion of personal values/history, legacy signing migration without loss of old bundle decryption, and real project/editor execution. Inspect the desktop disconnected and supported connected workflows without touching real user secrets. Product documentation names remaining limits precisely.
