# Locket usability review and implementation

## Product decision

Lead with one job: import development variables, approve a command's access, and run the application. The former control-plane positioning, many peer navigation items, manual IDs/paths, misleading health states, and incomplete command actions made the core value difficult to reach. Keep advanced controls available behind that workflow.

Two repository-backed Claude Opus 5.5 consultations informed this work: the initial product/trust critique and a fresh adversarial implementation review. Codex verified findings against source and regression tests. Independent native/editor reviews added integration and race checks. These are targeted engineering reviews, not an external security audit or a live usability study.

## Implemented

- Six desktop destinations and one next action; connect/init/start/unlock/import/run actions use typed native operations. Unknown or failed audit/scan state never appears verified. Environment and value-source labels explain normal development use.
- Strict, value-free dotenv diagnostics, multiline/empty support, explicit literal mode, and atomic import. Original removal requires a clean import and separate confirmation. External command files remain literal data and unrelated invalid entries do not block approved names.
- Explicit generic command approval, saved command matching, dangerous-environment confirmation on every applicable run, and path-scoped variables remaining scoped. Readiness handles fresh clones and missing local files without starting project code.
- Atomic comment-preserving command writes, actual desktop persistence, security-gate retention, and derived policy refresh. Refreshed reference-authorization indexes bind to their source file and deny after drift. Legacy indexes retain compatibility until their next local refresh.
- Actual public signing keys, protected domain-separated seeds, explicit legacy signing rotation, and recovery preserving old sealing-key access. Default exports include only current shared values; personal values and history require opt-in. Unsigned imports cannot grant command permission.
- Empty same-name import collisions archive the local profile instead of deleting it, preserving keys, audit HMACs, grants, and sessions. Populated incompatible environments remain protected; failed imports roll back.
- Editor metadata comes from the CLI's real project/store/environment records. Active/nested/multiroot context is inferred, unsafe CLI search paths rejected, and saved commands launch an interactive CLI terminal. Project sessions remain local to their terminal.
- README and comparison copy describe implemented behavior, with an import/approve/run quickstart and explicit sharing limits.

## Remaining release work

1. Finish authenticated teammate onboarding and signed membership/update distribution. Invite acceptance still needs a local pending trust record; version 1 bundles do not authenticate their issuer. Verify senders separately. There is no automatic team synchronization.
2. Unify passphrase-only desktop writes with the agent's protected key cache. Today desktop import/edit require OS-keychain access; terminal operations support passphrase fallback. Errors explain this boundary. No key-export RPC was added to hide it.
3. Package matching CLI/desktop/editor versions together and test actual platform installers and interactive terminals on macOS, Linux, and Windows. This batch uses isolated native subprocess/terminal plans and fake agent fixtures; no real vault, keychain, or live VS Code session was changed.
4. Add the configuration contract, missing-value guidance, and public/secret classification described in the product plan. Verify compatibility across representative projects, then observe five unfamiliar developers and two small teams. Adoption-time targets remain unmeasured.

Editor reveal and clipboard actions deliberately launch the CLI in an interactive terminal so its existing consent and clipboard lifetime rules apply. Revealed output can remain in terminal scrollback; the extension does not capture plaintext.

The broader [product plan](../plans/2026-10-18-developer-experience-product-plan.md) remains the roadmap. This batch completes the scoped local-development design, not every roadmap item.

## Verification

Final combined checks passed: 1,443 Rust tests across the workspace (all features, offline), 186 desktop UI tests, and 112 editor tests. UI/editor typechecks and lint, the production UI build, workspace Clippy, Rust formatting, and whitespace checks passed. Clippy still reports nonfatal style/dead-code warnings and a transitive future-compatibility notice. Browser inspection verified disconnected prerequisites and unknown audit/scan states. Regression tests cover actual independent-store decryption and audit preservation, fake native CLI/agent interactions, source-policy drift, and editor terminal plans. No live multi-device usability or actual cross-platform terminal launch was performed. Task-owned compilation, cache socket, temporary fixtures, and raw evidence stayed on Scratch. Shared sccache and unrelated checkout work are preserved.
