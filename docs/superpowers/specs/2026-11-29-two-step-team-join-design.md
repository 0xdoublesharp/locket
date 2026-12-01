# Two-step team join

Date: 2026-11-29. Status: **design v2**. The review gate and formal model results are recorded below.

## Problem

Adding one teammate today takes seven steps across two people: `device init` on both sides, `team init`, `team join --request`, sending a 60-character `lkdev2_` descriptor, `team add` with the full fingerprint typed back, choosing a delivery backend, `team publish`, and `team join <pkg> --owner <full fingerprint>`. There are three parallel join paths (`invite`/`accept`, `join --request`/`add`, `agent invite request/create/accept`). The full-fingerprint comparisons are what makes it safe, and they are also what makes it slow.

## Target

```
owner$ locket team invite alex            # prints a one-time code to send over chat
alex$  locket team join <code>            # waits for the owner
both:  Project app (team "Acme"), Alex joins as developer with profile dev.
       Phrase: tiger-maple-seven-harbor
       Read it to your teammate on a call. Does it match? [y/N]
```

One command per side plus one phrase comparison. Device keys and the team are created on first use; recovery material is never created or shown as a side effect.

## Trust model

Unchanged from today: the owner's Ed25519 key is the trust root for a project's team; packages are signed by the owner and sealed to each device's X25519 key; the delivery backend is untrusted for confidentiality and integrity and can only delay, drop or replay.

What the pairing has to establish, in both directions:
- Alex's device pins the **real owner key**.
- The owner adds **Alex's real device key**, and only that one, with the role and profiles the owner chose.

Assumptions:
- The attacker may read **and replace** the code in transit (compromised chat), fully controls the delivery folder, can run its own devices, and can watch several pairings at once.
- **The phrase comparison channel authenticates the people**: a voice or video call, or a chat in which each person already recognises the other. This is the one thing the protocol cannot supply. If either person types `y` without really comparing, an active man in the middle wins on that side (see "Limits").

## Protocol

Notation: `O` = owner device identity (device id, Ed25519 signing key, X25519 sealing key); `D` = joiner device identity; `‖` = length-prefixed concatenation; `H(tag ‖ …)` = SHA-256 with a distinct domain tag. All signatures use `verify_strict` and a distinct domain per message type: `locket-join-req-v1\0`, `locket-join-rev-v1\0`, `locket-join-cnf-v1\0`, `locket-join-rej-v1\0` (joiner reject), `locket-join-orej-v1\0` (owner reject). Finalization evidence is the existing team package statement (`locket-team-state-v1\0`); there is no separate finalize message. Every identity is checked with `DeviceIdentity::valid()`. Malformed or badly signed files are ignored and never change invite state.

### Wire representation

A domain tag is written as the literal ASCII bytes shown, including the trailing NUL where specified for signatures. Every following tuple field is prefixed with its byte length as a little-endian unsigned 32-bit integer. Project IDs and device IDs use UTF-8. Invite IDs, nonces, and hashes are fixed-width byte strings. A device identity in a signature or transcript is the tuple of device ID, raw signing public key, and raw sealing public key. Its fingerprint is recomputed from the two keys. `H(ctx)` and `H(m)` are plain SHA-256 over the canonical context bytes and the sealed names ciphertext respectively.

The code body and message files use compact UTF-8 JSON in the field order defined by the pairing codec. Arrays of byte values use unsigned JSON integers. Profile entries are ordered by profile ID and include the dangerous-profile flag. The code body has `ctx` and `commitment`; a message has a typed `body` and an unpadded base64url `signature`. The decoder requires the canonical re-encoding. Paste blocks wrap the message bytes in unpadded base64url with the `lkjoinmsg1_` prefix. SAS indices are consecutive 11-bit values in big-endian bit order, starting with the first bit of the hash. The embedded [BIP-39 English list](https://github.com/bitcoin/bips/blob/master/bip-0039/english.txt) defines the index order.

### Invite context

`ctx = (v=1, project_id, team_id, I, fp(O), expires, delivery_hint, role, profiles)`, canonical encoding. `I` is 128 random bits from the OS CSPRNG. Everything a relay could alter is in `ctx`, so altering it changes the phrase.

### Messages

1. **Invite (owner, `team invite alex`).** Requires fresh local user verification (Touch ID or passphrase); never available over MCP. Creates the device and team if missing. Picks a 256-bit `Na`, stores `(ctx, Na, local label "alex", state=open)`; `Na` is stored encrypted under the project master key and deleted when the invite reaches a terminal state. Prints
   `lkjoin1_<base64url(ctx, c)>` with `c = H("locket-join-commit-v1" ‖ ctx ‖ Na)`.
   - Committing to `ctx ‖ Na` (not `Na` alone) stops an attacker copying the commitment into a rogue code with a different `fp(O)` or hint.
   - `delivery_hint` is non-secret (`folder`, or S3/WebDAV bucket/prefix/endpoint). Credentials are never in the code.
2. **Request (joiner, `team join <code>`).** Preflight, before touching storage or keys:
   - the code is unexpired; the current directory's `locket.toml` has the code's `project_id` (fail closed otherwise, as `team accept` does today);
   - no owner is already pinned for this project and the store has no conflicting team (fail closed; `team join --owner` remains for re-pinning by explicit fingerprint);
   - the delivery location is one the user confirms locally: for `folder`, the user picks their folder; for S3/WebDAV invites, **no storage credential is read, sent or saved before the joiner has pinned the owner**: the handshake runs in `--manual` mode (see below), and only after pinning does the joiner configure the remote, whose hint is then authenticated by the phrase.
   Then: reuses the existing device or creates one (no recovery envelope changes); picks a 256-bit `Nb` and **persists the full code `(ctx, c)` with `(project_id, I, Nb, D)`**; resuming reuses them, never a fresh `Nb`. A resume must present the same code: a code for the same `(project_id, I)` with a different hash is refused (after `Nb` is public, accepting a replacement code would let an attacker who has seen `Nb` choose its commitment after the fact). `team join` with no argument resumes the saved attempt. One open attempt per project: starting a different invite for a project with an open attempt asks to abandon the old one first. Writes `join-request-<I>-<fp8(D)>.lkreq` = `sign_D(req ‖ project_id ‖ I ‖ H(ctx) ‖ D ‖ Nb)`. No labels or names in plaintext.
3. **Reveal (owner's agent, automatic).** For a valid request on an open, unexpired invite with no binding: binds `I` to exactly that `(D, Nb)` in one transaction (first valid request wins; others are reported in `team pending` and never bind). Then writes `join-reveal-<I>.lkrev` = `m ‖ sign_O(rev ‖ project_id ‖ I ‖ H(ctx) ‖ O ‖ D ‖ Nb ‖ Na ‖ H(m))` where `m = seal_D(owner label, team name, project name)`, so the joiner can show names without leaking them to the folder and the folder can't swap them (they're covered by the owner's signature). Displayed names are sanitized (control characters stripped, length capped).
4. **Phrase (both).** Joiner checks `c` against `ctx ‖ Na`, `fp(O)` against the full `O`, the signature, and that `D`, `Nb` are its own. Before showing the prompt it checks the granted `profiles` against local profiles and refuses if a populated local profile would collide (no silent overwrite or rebinding). Both compute
   `T = H("locket-join-tx-v1" ‖ H(ctx) ‖ O ‖ D ‖ Na ‖ Nb)` and
   `phrase = four 11-bit slices of H("locket-join-sas-v1" ‖ T)`, indexing a fixed 2048-word list (BIP-39 English), 44 bits, no modulo bias. The list is deliberately different from the 4-word PGP device safety words so the two are never confused.
   Both prompts show the authenticated project, team, role and profiles next to the words. `ctx.profiles` lists profile **IDs** with names; any dangerous profile in the grant keeps today's separate dangerous-profile consent on both sides.
5. **Decisions.** Each answer is local, single-use and bound to `T`.
   - **Joiner `y`** → writes `join-confirm-<I>-<fp8(D)>.lkcnf` = `sign_D(cnf ‖ project_id ‖ I ‖ T)`. **Joiner `n`** → `join-reject-<I>-<fp8(D)>.lkrej` = `sign_D(rej ‖ project_id ‖ I ‖ T)`, records `rejected` locally, stops.
   - **Owner `y`** requires fresh local user verification bound to `(I, T)`: the agent RPC takes `(I, T)`, recomputes the phrase itself, and shows the phrase, project, role and profiles in the OS verification prompt; it never accepts a bare "approved" flag; not on MCP. **Owner `n`** or `team invite --revoke` → `join-reject-<I>-owner.lkrej` = `O ‖ sign_O(orej ‖ project_id ‖ I ‖ H(ctx))`, which a joiner can verify before any reveal (`fp(O)` from the code, `O.valid()`), so a waiting joiner stops promptly.
6. **Finalize (owner's agent).** When it holds the owner's approval for `(I, T)` and a valid joiner confirm over the same `T` from the bound `D`, **one transaction**: recheck invite open, unexpired, bound to `(D, Nb)`, the owner still authorized to grant `role`/`profiles`; add `D` as a member with join provenance `(I, T, finalized_at)`; mark the invite `used`; enqueue the first package in the existing outbox, updating `team_sync_outbox`, `team_sync_outbound` and `team_sync_publications` in the same transaction. Publishing then proceeds from the outbox (crash-safe and idempotent).
7. **Pin (joiner).** The joiner pins `O` only after its own `y` and a package that verifies under `O` in which `D` is an active, not removed, recipient whose join provenance matches `(I, T)`, with `finalized_at ≤ expires` and `issued_at ≥ finalized_at`. It selects the package by provenance, not just the highest epoch, and accepts a later epoch that still lists `D` with the same provenance. Pin and first apply are one local transaction.
   - Expiry gates finalization, not delivery: a joiner that approved keeps waiting until a hard local cutoff of `expires + 7 days`, then reports "no valid package from the owner arrived". Exact paired-first-join check (replacing the `statement.expires_at` first-join test for this path only; legacy `--owner` joins keep it): `finalized_at ≤ ctx.expires`, `issued_at ≥ finalized_at`, `now + 300 ≥ issued_at`, `now < ctx.expires + 7 days`.
   - Selection: among verified packages whose provenance matches `(I, T)`, take the highest epoch, keeping `select_join_package`'s equivocation check (two different packages for the same epoch → refuse and report).
   - **Schema:** `TeamMember` and `TeamStatement` use `deny_unknown_fields`, and every package carries the full member list, so provenance can't be added to `TeamMember` without breaking older peers. Packages that carry provenance are `TeamStatement` `v = 2` with a top-level, recipient-only `join_provenance: Option<{invite_id, transcript_hash, finalized_at}>`; the owner keeps sending `v = 1` to existing members until they run a version that accepts `v = 2` (recorded per recipient in the outbound table).
   - First use can't detect a removal the backend withholds (same as today's first join); after pinning, normal sync continues and applies newer epochs.
8. **Cleanup.** On any terminal state (`used`, `rejected`, `expired`, `revoked`) the owner deletes `Na` and prunes the pairing files for `I`; the joiner deletes `Nb` and keeps only `(I, state)`.

### Why the phrase can't be ground

A man in the middle who replaces the code and controls the folder runs two pairings: with Alex (posing as owner: `O'`, `Na'`, `ctx'`) and with the owner (posing as Alex: `D'`, `Nb'`). It wins only if `phrase(T_alex) = phrase(T_owner)`.
- Alex's side: `c'` commits to `ctx' ‖ Na'` before Alex picks `Nb`, and Alex never re-picks `Nb` for the same code.
- Owner's side: `Nb'` is bound before the owner reveals `Na`; `c` was fixed before any request existed.
Each side's phrase is uniformly random to the attacker at the last moment it could influence it, so each compared pairing is one try at 2⁻⁴⁴. Because the attacker may run several pairings, the bound is per compared pairing: the UI allows one active attempt per invite, a mismatch ends the invite, and a new attempt needs a new code.

### Limits (stated plainly)

- **A careless `y` defeats the check on that side.** If the owner approves without comparing, an attacker holding the bound key `D'` signs its own confirm and is added, even if the real joiner says no. Likewise a joiner who approves a substituted owner pins `O'`. Two-sided finalization protects against one person approving an *honest* peer's pairing early; it does not protect against an active attacker plus a careless human. Hence the prompt text and the authenticated-channel assumption.
- **Owner signing-key compromise defeats the trust root**, including backdating `finalized_at` during a joiner's grace window. Recovery is today's owner rotation: pin the replacement owner by an independent check; rotation invalidates all pending invites.
- A leaked open code allows a first-request denial of service (the owner sees the extra request in `team pending` and re-invites). A used code grants nothing.

## Delivery without a writable shared folder

Developers on S3/WebDAV have read-only credentials by design (`docs/team-updates.md`), so they can't post requests or decisions. v2 does not widen bucket permissions. Instead `team join <code> --manual` runs the handshake over chat: Locket prints the request and confirm blocks to paste to the owner and accepts the reveal block pasted back (`team invite --manual` on the owner's side). Packages can be up to 16 MiB, so the first package is not pasted: after both approvals, the joiner either fetches it from the S3/WebDAV remote (now authenticated by the phrase) with their own read credentials, or imports a `.lkpkg` file the owner sends (`team join --package <file>`). The same `--manual` mode serves teams with no shared storage at all.

## Desktop app

Invite and approval dialogs show the authenticated project, team, role, profiles and the phrase; the default button is Cancel; approval goes through the same agent RPC bound to `(I, T)` with Touch ID. Joiner-supplied text is never displayed (there is none in v2); labels shown are owner-local.

## What it replaces

| Today | After |
|---|---|
| `device init` on both sides | automatic on first `invite`/`join` (no recovery side effects) |
| `team init` | automatic on first `invite` |
| `team join --request` + send descriptor + `team add --confirm-device-fingerprint` | `team invite` + `team join <code>` + phrase |
| `team invite`/`accept`/`revoke-invite` (descriptor-first invites) | hidden; kept for one release for existing pending invites |
| `agent invite request/create/accept` | removed; agents tell the human to run `team invite` |
| `team folder` / `team remote set` before publishing | asked during `team invite` the first time (folder default) |
| `team sync pending`, `rename-local-profile`, `keep-local-value`, `resolve` | `team sync` asks; default is your local value wins, the team value is kept as a pending alternative |

## Audit

`TEAM_INVITE_CREATED`, `TEAM_JOIN_REQUESTED`, `TEAM_JOIN_APPROVED`/`REJECTED` (each side), `TEAM_JOIN_FINALIZED`, `TEAM_JOIN_PINNED`, with invite id, device fingerprint, `H(T)` and outcome. Never `Na`, `Nb` or the words.

## Formal work

[TeamPairing.tla](../../../formal/tla/TeamPairing.tla) models v2. The relay can alter every invite context field, substitute a code, and replay signed messages across two invite IDs and two projects. The model checks context binding in the commitment and transcript, one `(D, Nb)` binding per invite, and resume with the original code and nonce.

An owner addition or joiner pin must agree with the intended peer unless the approving side accepted a mismatch or the compared phrases collided. The model counts mismatched approvals separately for owner and joiner and requires local approval and signed evidence regardless of those exceptions.

The owner and joiner advance separate clocks. Finalization checks invite status, time, binding, and grant authority at the membership write and queues the first package in the same transaction. The pin checks package signer, active recipient, invite and transcript provenance, both signed times, and the joiner's hard cutoff. [TeamSyncAndAuditWitness.tla](../../../formal/tla/TeamSyncAndAuditWitness.tla) checks that the first publication comes from the enrollment outbox.

TLC exhausted the combined pairing configuration in 11 minutes 47 seconds. The focused context, replay, and timing runs and the team sync model also passed.

| Configuration | Distinct states | Depth |
|---|---:|---:|
| TeamPairing | 7,326,192 | 22 |
| TeamPairingContext | 890 | 10 |
| TeamPairingReplay | 304 | 10 |
| TeamPairingTiming | 16,884 | 21 |
| TeamSyncAndAuditWitness | 21,037 | 17 |

All 15 canaries produced their expected traces. The reachability checks covered honest completion after resume, late pinning with a later epoch, the hard cutoff, and the documented effects of mismatched approvals and phrase collisions. The mutation checks covered absent and nonce-only commitments, multiple devices and same-key rebinding, replacement codes on resume, owner-only approval, an incorrect confirmation hash, revocation and expiry during split finalization, and pinning without joiner approval.

The model uses one live exchange with signed traffic from prior exchanges in other scopes, bounded clocks and epochs, and at most one symbolic phrase collision. Hashes and signatures are abstract. Profile conflicts, storage and credential handling, encoding, and authentication UI remain implementation checks.

## History

- v1 model (WP5): TLC found the owner could add and publish before the joiner answered; fixed by two-sided finalization.
- v1.1 model (WP5b): passed with signed confirmations; found the joiner timing out on a late package; fixed by "expiry gates finalization, not delivery".
- v1 review (Codex gpt-6.2-sol xhigh, Gemini 4 Neon high): both "sound with changes". v2 adds: full context binding and commitment over `ctx ‖ Na`; per-message signature domains and strict verification; persisted `Nb`; sealed names, no plaintext labels; joiner preflight; user-verified owner invite/approval bound to `(I, T)`; atomic finalize with outbox; provenance-based package selection and pin rules; owner-signed reject; cleanup; credential-safe delivery and `--manual` mode; corrected limits.
- WP5c found no new design gap in the checked v2 model. The replacement-code canary showed why resume must compare `H(code)`. After `Nb` was published and the owner had bound the attacker's device, the replacement let the attacker choose matching phrases and obtain an unintended addition.

## Recheck (Gemini 4 Neon, 2026-11-29)

Verdict: ready with listed changes; all applied above: names in the reveal are covered by the owner's signature; owner reject has its own format and domain and verifies before a reveal; confirm/reject filenames carry the sender; S3/WebDAV credentials are never used before pinning and the first package is fetched or imported, not pasted; `v = 2` package schema with recipient-only provenance; exact first-join expiry and selection rules; full code persisted; OS prompt shows the phrase and grant. The model needed no redesign (the recheck confirmed every canary fails for the intended reason); it abstracts the reveal's names and the owner reject as already authenticated, which these changes now make true.

## Review gate

1. WP5c model update passes, with canaries.
2. One recheck of v2 + model by one reviewer (per `/ds-consult`: one round plus at most one recheck).
3. Then implementation as its own work package. **Status: gate passed 2026-11-29.**
