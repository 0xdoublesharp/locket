# Remaining gap implementation review — 2026-10-18

The changes close the local engineering gaps in team delivery, passphrase-backed desktop editing, variable contracts and matching distribution artifacts. They do not establish release signing, cross-platform installation acceptance or usability with a real team.

## Behavior

- Fresh receiving devices prepare protected keys, compare full fingerprints independently and join an owner-signed encrypted checkpoint. One owner publishes shared values through an existing shared folder. Personal overrides and local command authority stay on each machine.
- Valid signed membership and profile-key changes advance even when values need dangerous-profile consent or collision resolution. The encrypted pending checkpoint is tied to the current head. Duplicate packages do not release held values; unchanged polls do not rewrite key envelopes or audit rows.
- Explicit CLI and desktop controls preserve a colliding shared value as a personal override or rename a populated local profile. IDs, ciphertext and historical source provenance survive. Existing overrides cannot be silently replaced. Empty profile collisions and remote renames of an existing ID do not unnecessarily block values.
- Publication rechecks roster, predecessor and profile content in its transaction. Pending retries follow new package processing. Stale conflict packages cannot bypass a held profile or restore removed access. Folder work runs outside the agent's cache lock; commits recheck the live unlock. Explicit desktop reconciliation also rechecks its process-bound grant at commit.
- Desktop env import and durable policy edits use the unlocked agent, including passphrase-only vaults. Imports preserve the original file, parse strictly and report metadata-only diagnostics. Policy filesystem compensation handles ordinary failures; it is not a crash journal.
- Variable contracts separate public defaults from secrets, validate simple types, describe setup and report missing names without exposing values. Offline validation needs no vault. Run, exec, Docker and Compose use the allowed final injection scope. Desktop readiness reports per-policy failures and the actual selected path scope.
- Native and editor packages share the workspace version. The desktop resolves its bundled CLI and rejects mismatched versions. Local unsigned macOS and VSIX artifacts are built and inspected, including expanded package receipts, nested CLI version and compressed content checks.

## Independent review

Claude Opus 5.5 reviewed the design, implementation and pending-value proposal. Its final focused source read found no correctness, data-loss or trust blocker in the pending core. The remaining integration finding and smaller follow-ups were then corrected: folder configuration moves filesystem/database waits to a blocking worker, locked status opens stores read-only, duplicate join reports retained holds, rename guidance explains name-based reference rebinding, pending state survives delivery diagnostics, and missing predecessors do not stop a polling pass. Regression tests cover these corrections; Opus did not execute them.

## Local verification

The final locked offline Rust run passed 1,524 tests. Workspace Clippy passed with all targets/features and warnings denied; formatting passed. UI tests passed 196, with typecheck and lint. Editor tests passed 112 and lint. Packaging logic, archive-inspector regressions, workflow actionlint and actual unsigned macOS/VSIX content checks passed. Rust reports a future-incompatibility notice for the existing proc-macro-error2 dependency; current checks pass.

Independent synthetic stores cover revocation, held rekeys, overrides and retained history, explicit reconciliation, replay, equivocation, missing predecessors, pre-join boundaries, clock retry, bounded folder scanning, corrupt outbox recovery, publication races and authorization expiry. No real vault or keychain was changed.

## Acceptance still needed

- Authorized signing/notarization and publication with release credentials.
- Actual Windows/Linux packaging CI results and clean-OS installer/runtime checks.
- Real shared-folder providers, independent multi-person fingerprint comparison and a small observed developer onboarding study.
- Owner handover and trust-fork recovery remain unsupported; identity-changing CLI actions refuse anchored teams rather than silently reset trust.
