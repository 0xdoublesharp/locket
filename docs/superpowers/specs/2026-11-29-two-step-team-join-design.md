# Two-step team join

Date: 2026-11-29. Status: **design, not implemented**. Implementation waits for the review listed at the end.

## Problem

Adding one teammate today takes seven steps across two people: `device init` on both sides, `team init`, `team join --request`, sending a 60-character `lkdev2_` descriptor, `team add` with the full fingerprint typed back, choosing a delivery backend, `team publish`, and `team join <pkg> --owner <full fingerprint>`. There are three parallel join paths (`invite`/`accept`, `join --request`/`add`, `agent invite request/create/accept`). The full-fingerprint comparisons are what makes it safe, and they are also what makes it slow.

## Target

```
owner$ locket team invite alex            # prints a one-time code to send over chat
alex$  locket team join <code>            # waits for the owner
both:  "Phrase: tiger-maple-seven-harbor. Does your teammate see the same phrase? [y/N]"
```

One command per side plus one phrase comparison over a call or a chat both people trust. Device keys, the team and the delivery folder are created on first use.

## Trust model

Unchanged from today: the owner's Ed25519 key is the trust root for a project's team; packages are signed by the owner and sealed to each device's X25519 key; the delivery backend is untrusted for confidentiality and integrity and can only delay, drop or replay (all detected by the existing epoch chain).

What the pairing has to establish, in both directions:
- Alex's device pins the **real owner key**.
- The owner adds **Alex's real device key**, and only that one.

The out-of-band channel is the people themselves: the chat that carries the code and the call or chat where they compare the phrase. We assume an attacker may read **and replace** the code in transit (compromised chat) and fully controls the delivery folder, but cannot make both humans hear the same phrase unless the protocol lets the attacker choose it.

## Protocol

Notation: `O` owner device public keys (signing + sealing), `D` joiner device public keys, `H` SHA-256 with a domain label, `‖` length-prefixed concatenation.

1. **Invite (owner, `team invite alex`).** Creates device keys and the team if missing. Picks a fresh 256-bit nonce `Na` and invite id `I`. Stores `(I, Na, label=alex, profiles, role=developer, expires=now+24h, state=open)` locally. Prints the code:
   `lkjoin1_<base64url(v, project_id, I, fp(O), H("commit", Na), delivery_hint, expires)>`
   - `fp(O)` lets Alex pin the owner after the phrase check.
   - `H("commit", Na)` commits the owner to `Na` before seeing anything from Alex.
   - `delivery_hint` is non-secret: `folder` (Alex is asked to pick their copy of the shared folder) or the S3/WebDAV bucket/prefix/endpoint (credentials are never in the code).
   - The code contains no key that grants access. Knowing it lets someone *ask* to join; the phrase check decides.
2. **Request (joiner, `team join <code>`).** Creates device keys if missing. Picks fresh 256-bit `Nb`. Writes `join-request-<I>.lkreq` to the delivery location: `(I, D, Nb, label)` signed by `D`. Waits (polling the backend, Ctrl-C safe and resumable with the same command).
3. **Reveal (owner's agent, automatic).** On seeing a request for an open invite `I` that has not yet bound a device: binds `I` to exactly that `(D, Nb)` (first request wins; later requests for `I` are refused and reported), then writes `join-reveal-<I>.lkrev` containing `Na` and the owner's signature over `(I, fp(O), D, Nb, Na)`.
4. **Phrase (both).** Joiner verifies `H("commit", Na)` matches the code, the signature verifies under `O` with `fp(O)` from the code, and the signed `D`/`Nb` are its own. Both compute
   `phrase = words(H("locket-join-sas-v1" ‖ project_id ‖ I ‖ O ‖ D ‖ Na ‖ Nb))[0..4]` (4 words from a 2048-word list, 44 bits)
   and show it. The owner sees it in `team invite` (if still waiting), the desktop app, or `locket team pending`.
5. **Confirm (two-sided, revised after the model check).** Each `y` records a local approval only; nothing is added or pinned yet.
   - Joiner `y` → writes `join-confirm-<I>.lkcnf`: `confirm(project_id, I, H(transcript))` signed by `D`, where the transcript is `(O, D, Na, Nb)`. Joiner `n` → writes a signed `reject` instead and stops.
   - Owner `y` → records approval. The owner's agent **finalizes only when it holds both** its own approval and a valid joiner confirmation signed by the bound `D` over the same transcript hash. Finalization rechecks, atomically with the add, that the invite is still open, unexpired and bound to `D`; adds `D` (role and profiles from the invite); marks the invite `used`; then publishes.
   - The joiner pins `O` only after its own approval **and** a package signed by `O` that names `D` as a recipient and references `I` (the finalization evidence).
   - Owner `n`, a signed joiner `reject`, or expiry → invite `rejected`/`expired`, nothing is pinned or added, and the owner is told to send a new code. A joiner still waiting at expiry reports that the owner never finalized.
   - Limit: the confirmation proves that the holder of the bound key approved. Without a phrase collision that is the real joiner; with a collision (2⁻⁴⁴), an attacker holding the candidate key can sign it. The two-sided rule still means a sloppy `y` on one side can't add a device the other human rejected.

### Why the phrase can't be ground

A man in the middle who replaces the code and controls the folder runs two separate pairings: one with Alex (posing as owner, with its own `O'`, `Na'`) and one with the owner (posing as Alex, with `D'`, `Nb'`). To win it needs `phrase(O', D, Na', Nb) = phrase(O, D', Na, Nb')`.
- On Alex's side, `Na'` is committed in the code before Alex picks `Nb`, so the attacker cannot adapt `Na'` to `Nb`.
- On the owner's side, `Nb'` is sent before the owner reveals `Na`, and `Na` was committed before any request existed.
So each side's phrase is uniformly random to the attacker at the moment it could last influence it: one try, success probability 2⁻⁴⁴ per pairing attempt. The attacker can't retry silently because a mismatch makes the humans abort, and each invite binds to the first request only.

### Rules that keep it safe

- **One request per invite, one invite per code.** Codes expire (default 24 h, max 7 days) and are single-use. The owner can `team invite --revoke alex`.
- **No confirmation, no trust.** Nothing is pinned, added or published before both explicit confirmations. Phrase confirmation requires a TTY or the desktop app's confirm dialog; never MCP, never `--yes`.
- **Role ceiling.** `team invite` grants `developer` by default. `maintainer`/`owner` and dangerous profiles keep today's extra confirmations.
- **Audit.** `TEAM_INVITE_CREATED`, `TEAM_JOIN_REQUESTED`, `TEAM_JOIN_CONFIRMED`/`REJECTED`, with invite id, device fingerprint, phrase fingerprint (hash, not words) and outcome. Never `Na`/`Nb`.
- **Owner fingerprint is still available.** `team join --owner <fingerprint>` remains for people who prefer the full comparison; the phrase replaces it by default.

## What it replaces

| Today | After |
|---|---|
| `device init` on both sides | automatic on first `invite`/`join` |
| `team init` | automatic on first `invite` |
| `team join --request` + send descriptor + `team add --confirm-device-fingerprint` | `team invite` + `team join <code>` + phrase |
| `team invite`/`accept`/`revoke-invite` (descriptor-first invites) | hidden; kept for one release for existing pending invites |
| `agent invite request/create/accept` | removed; agents tell the human to run `team invite` |
| `team folder` / `team remote set` before publishing | asked during `team invite` the first time (folder default) |
| `team sync pending`, `rename-local-profile`, `keep-local-value`, `resolve` | `team sync` asks; default is your local value wins, the team value is kept as a pending alternative |

## Formal work

- New `formal/tla/TeamPairing.tla`: owner, joiner and a Dolev-Yao attacker controlling the code channel and the folder. Invariants: (a) if the owner adds device `D` then the joiner holding `D` confirmed the same phrase the owner confirmed, or the phrase collided (modelled as a bounded "lucky guess" action counted separately); (b) a joiner pins `O` only if the owner holding `O` confirmed; (c) an invite binds at most one device; (d) no state change before both confirmations.
- Update `TeamSyncAndAuditWitness.tla` for the automatic first publish.

## Model findings (resolved in step 5)

TLC found that step 5 conflicts with the rule requiring both explicit
confirmations before any trust change. The joiner submits an honest request,
the owner binds and reveals, and the joiner verifies and shows the same
phrase. The owner types `y`, adds the device, and publishes while the joiner's
answer is still pending. This trace needs neither an attacker nor a collision.
The joiner can still reject at that point.

Proposed change for review. Have each `y` record local approval only. Define how
finalization obtains evidence of both human approvals bound to the project,
invite, and full pairing transcript, and specify what happens when either
side rejects or never receives the other's approval. At finalization, recheck
the invite's status while adding the device and consuming the invite. Publish
automatically after that commit, and let the joiner pin after it verifies
finalization evidence. Because the rule also applies when phrases collide,
the confirmation mechanism needs to establish that the two real humans
approved. An attacker who controls a candidate key can sign confirmation
messages under that key.

The passing model assumes access to the actual human decisions and checks the
gate under that assumption. How the two clients obtain that evidence remains
an open design decision. The [local-confirmation canary](../../../formal/tla/TeamPairingLocalConfirmation.cfg)
checks the triggers as written.

## Open questions for review

1. 4 words / 44 bits from a 2048-word list versus the existing 4-word PGP list (32 bits). The one-try bound makes 32 bits arguably enough; 44 costs nothing.
2. Should the joiner also see the owner's name/label from the signed reveal, to catch "right key, wrong project"?
3. With S3/WebDAV the joiner needs read credentials before it can post a request. Keep a manual fallback (`team join <code> --print-request`, paste the request back over chat) for that case and for teams without a shared folder.

## Model follow-up

The passing model reads both humans' decisions directly. Before implementation, refine it so the owner learns the joiner's decision only from a `confirm`/`reject` message signed by the bound key and delivered through the attacker-controlled folder, and so the joiner learns finalization only from the owner-signed package.

## Review gate

Before implementation: `/ds-consult` council (Codex + Gemini) on this document and the TLA+ model, focused on the grinding argument, first-request binding, and failure states. Implementation is a separate work package after that.
