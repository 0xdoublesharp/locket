# Close remaining gaps implementation plan

1. Record current dirty and untracked baseline in an isolated Scratch worktree. Preserve the original checkout.
2. Review trust design with Claude Opus 5.5. Record acceptance/rejection criteria before implementation.
3. Implement independently owned subsystems with tests first:
   - Team: core wire format, schema and atomic shared service, fresh-machine join, encrypted publish, authenticated apply, shared folder and unlocked-agent polling.
   - Desktop: shared mutation services, action grants, cached-key import/policy RPCs, native adapters and selected-profile UI wiring.
   - Configuration: additive schema and validators, allowed-name default resolution, redacted readiness, offline CLI validation and synthetic compatibility cases.
   - Distribution: version checks, Scratch staging, bundled CLI, isolated VSIX packaging and real artifact inspection.
4. Integrate UI readiness/team state after service interfaces settle. Review every cross-subsystem authorization boundary.
5. Run targeted tests, fresh adversarial Opus review, then workspace/UI/editor checks and local unsigned packaging where tools permit.
6. Integrate only the task delta into the original checkout, checking baseline preservation and source parity.
7. Stop task-owned processes and remove task-owned build/temp outputs and worktree. Retain compact human-written reports and shared caches.

No commit, push, publication, real-vault mutation or signing claim is part of this task.
