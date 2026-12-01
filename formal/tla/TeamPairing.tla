---- MODULE TeamPairing ----
EXTENDS Naturals, FiniteSets

CONSTANTS Absent, Capabilities, Mutant

OwnerKey == "O"
JoinerKey == "D"
AttackerKey == "M"
DeviceKeys == {JoinerKey, AttackerKey}
AttackerNonce(i) == <<"attacker nonce", i>>
AttackerNonces == {AttackerNonce(1), AttackerNonce(2)}
GroundNonce == <<"chosen preimage">>
Statuses == {"open", "expired", "revoked", "used", "rejected"}

Has(capability) == capability \in Capabilities
PrimaryProject == "app"
OtherProject == "ops"
FirstInvite == "I1"
SecondInvite == "I2"
Grace == 2
MaxTime == 5

Context(project, invite) ==
    [version |-> 1, project |-> project, team |-> "Acme", invite |-> invite,
     owner |-> OwnerKey, expires |-> 1, hint |-> "folder",
     role |-> "developer", profiles |-> {"dev"}]

PrimaryContext == Context(PrimaryProject, FirstInvite)
Contexts == {Context(p, i) : p \in {PrimaryProject, OtherProject},
                             i \in {FirstInvite, SecondInvite}}

\* Digests are free constructors. Signature verification uses the signer of
\* the entire tagged term. A receiver can only obtain terms from the relay.
ContextHash(ctx) == <<"ctx", ctx>>
Transcript(ctx, d, na, nb) ==
    [ctx |-> ContextHash(ctx), owner |-> ctx.owner, device |-> d, na |-> na, nb |-> nb]
TranscriptHash(t) == <<"transcript", t>>
NominalPhrase(t) == <<"phrase", TranscriptHash(t)>>
OwnerNonce(ctx) == <<"Na", ctx.project, ctx.invite>>
JoinerNonce(ctx) == <<"Nb", ctx.project, ctx.invite>>

Commit(ctx, na) ==
    CASE Mutant = "no-commitment" -> Absent
      [] Mutant = "nonce-only" -> <<"commit", na>>
      [] OTHER -> <<"commit", ctx, na>>

Code(ctx, commitment) == [ctx |-> ctx, commitment |-> commitment]
CodeHash(code) == <<"code", code>>
OriginalCode(ctx) == Code(ctx, Commit(ctx, OwnerNonce(ctx)))

Message(kind, signer, ctx, body) ==
    [kind |-> kind, signer |-> signer, project |-> ctx.project, invite |-> ctx.invite,
     body |-> body]

IsMessage(m, kind, signer, ctx) ==
    /\ m.kind = kind
    /\ m.signer = signer
    /\ m.project = ctx.project
    /\ m.invite = ctx.invite

Request(ctx, d, nb) ==
    Message("request", d, ctx, [ctx |-> ContextHash(ctx), device |-> d, nb |-> nb])
Reveal(ctx, t) == Message("reveal", t.owner, ctx, t)
Decision(kind, ctx, t) == Message(kind, t.device, ctx, TranscriptHash(t))

\* Owner cancellation also works before a transcript exists. The joiner
\* authenticates the owner, scope, and context of this form of reject.
OwnerCancellation(ctx) == Message("reject", ctx.owner, ctx, <<"cancel", ContextHash(ctx)>>)

Package(ctx, t, finalized, issued, epoch, active, removed) ==
    Message("finish", t.owner, ctx,
            [recipient |-> t.device, provenance |-> <<ctx.invite, TranscriptHash(t)>>,
             finalizedAt |-> finalized, issuedAt |-> issued, epoch |-> epoch,
             active |-> active, removed |-> removed])

VARIABLES owner, joiner, compared
vars == <<owner, joiner, compared>>

Init ==
    /\ \E ctx \in IF Has("replay") THEN Contexts ELSE {PrimaryContext}:
         owner = [ctx |-> ctx, now |-> 0, status |-> "open", canGrant |-> TRUE,
                  bound |-> Absent, bindings |-> {}, approval |-> Absent, reject |-> Absent,
                  checked |-> Absent, addition |-> Absent, outbox |-> Absent, published |-> {},
                  laterEpoch |-> FALSE]
    /\ joiner = [now |-> 0, code |-> Absent, savedCodeHash |-> Absent, nb |-> Absent,
                 request |-> Absent, resume |-> Absent,
                 shown |-> Absent, decision |-> Absent, approval |-> Absent,
                 stopped |-> FALSE, pin |-> Absent]
    /\ compared = [lucky |-> Absent, luckyCount |-> 0, ground |-> Absent,
                   ownerCareless |-> 0, joinerCareless |-> 0]

OpenInvite == owner.status = "open" /\ owner.now <= owner.ctx.expires
Binding(t) == <<t.device, t.nb>>
Original == OriginalCode(owner.ctx)

\* Replay uses signed terms from valid prior exchanges in other scopes and
\* retains them after cleanup. Sharing the keys (and possibly one scope field)
\* with the live exchange makes a wrong-scope signature meaningful.
ReplayContexts == IF Has("replay") THEN Contexts \ {owner.ctx} ELSE {}
PriorJoinerNonce(ctx) == <<"prior Nb", ctx.project, ctx.invite>>
ReplayTranscript(ctx) == Transcript(ctx, JoinerKey, OwnerNonce(ctx), PriorJoinerNonce(ctx))
ReplayRequests == {Request(c, JoinerKey, PriorJoinerNonce(c)) : c \in ReplayContexts}
ReplayReveals == {Reveal(c, ReplayTranscript(c)) : c \in ReplayContexts}
ReplayDecisions ==
    {Decision(kind, c, ReplayTranscript(c)) : kind \in {"confirm", "reject"},
                                              c \in ReplayContexts}
        \cup {OwnerCancellation(c) : c \in ReplayContexts}
ReplayPackages == {Package(c, ReplayTranscript(c), 0, 0, 2, TRUE, FALSE) : c \in ReplayContexts}

\* The relay retains every reveal it has seen. The symbolic commit token is
\* opaque, so it can be copied but does not teach the relay its nonce.
KnownOwnerNonces == {t.na : t \in owner.bindings} \cup {OwnerNonce(c) : c \in ReplayContexts}

ContextEdits(ctx) ==
    { [ctx EXCEPT !.version = 2],
      [ctx EXCEPT !.project = IF @ = PrimaryProject THEN OtherProject ELSE PrimaryProject],
      [ctx EXCEPT !.team = "Another team"],
      [ctx EXCEPT !.invite = IF @ = FirstInvite THEN SecondInvite ELSE FirstInvite],
      [ctx EXCEPT !.owner = AttackerKey],
      [ctx EXCEPT !.expires = 2],
      [ctx EXCEPT !.hint = "alternate endpoint"],
      [ctx EXCEPT !.role = "admin"],
      [ctx EXCEPT !.profiles = {"prod"}] }

ReadableCodes ==
    LET edits == IF Has("context") THEN ContextEdits(owner.ctx) ELSE {}
        rogue == IF Has("substitute") \lor Has("context")
                 THEN {[c EXCEPT !.owner = AttackerKey] : c \in {owner.ctx} \cup edits}
                 ELSE {}
        copied == {Code(c, Original.commitment) : c \in edits \cup rogue}
        substituted == {Code(c, Commit(c, n)) :
                        c \in rogue, n \in {AttackerNonce(1)} \cup KnownOwnerNonces}
    IN {Original} \cup copied \cup substituted \cup {OriginalCode(c) : c \in ReplayContexts}

JoinerRequest ==
    /\ joiner.code = Absent
    /\ \E code \in ReadableCodes:
         LET ctx == code.ctx
             nb == JoinerNonce(ctx)
         IN /\ ctx.version = 1
            /\ ctx.project = owner.ctx.project
            /\ joiner.now <= ctx.expires
            /\ joiner' = [joiner EXCEPT !.code = code, !.savedCodeHash = CodeHash(code), !.nb = nb,
                                        !.request = Request(ctx, JoinerKey, nb)]
    /\ UNCHANGED <<owner, compared>>

WaitingToDecide ==
    /\ joiner.code # Absent
    /\ joiner.now <= joiner.code.ctx.expires
    /\ ~joiner.stopped
    /\ joiner.decision = Absent

CanResume ==
    /\ joiner.code # Absent
    /\ joiner.resume = Absent /\ ~joiner.stopped /\ joiner.pin = Absent
    /\ joiner.now < joiner.code.ctx.expires + Grace

SameInvite(a, b) == /\ a.project = b.project /\ a.invite = b.invite

\* Both configurations receive this candidate after Nb and the owner's reveal
\* are public. Only the mutant replaces the stored code on resume.
CanChooseReplacement ==
    /\ WaitingToDecide /\ joiner.shown = Absent
    /\ OpenInvite /\ owner.bound # Absent /\ owner.bound.device = AttackerKey

ReplacementCode ==
    LET ctx == [joiner.code.ctx EXCEPT !.owner = AttackerKey]
    IN Code(ctx, Commit(ctx, GroundNonce))

ResumeInputs ==
    {Absent, joiner.code} \cup {c \in ReadableCodes : SameInvite(c.ctx, joiner.code.ctx)}
        \cup (IF CanChooseReplacement THEN {ReplacementCode} ELSE {})

JoinerResume ==
    /\ Has("resume") /\ CanResume
    /\ \E presented \in ResumeInputs:
         LET code == IF presented = Absent THEN joiner.code ELSE presented
             matches == CodeHash(code) = joiner.savedCodeHash
         IN /\ matches \/ (Mutant = "resume-replacement" /\
                            CanChooseReplacement /\ code = ReplacementCode)
            /\ joiner' = [joiner EXCEPT !.code = code,
                             !.resume = [codeHash |-> CodeHash(code), nb |-> joiner.nb],
                             !.request = Request(code.ctx, JoinerKey, joiner.nb)]
            /\ IF matches THEN UNCHANGED compared
               ELSE LET t == Transcript(code.ctx, JoinerKey, GroundNonce, joiner.nb)
                    IN compared' = [compared EXCEPT !.ground = <<owner.bound, t>>]
    /\ UNCHANGED owner

ReadableRequests ==
    ReplayRequests \cup ({joiner.request} \ {Absent})
        \cup (IF Has("bind")
              THEN {Request(owner.ctx, AttackerKey, nb) : nb \in AttackerNonces}
              ELSE {})

ValidRequest(m, ctx) ==
    /\ IsMessage(m, "request", m.signer, ctx)
    /\ m.signer \in DeviceKeys
    /\ m.body.device = m.signer
    /\ m.body.ctx = ContextHash(ctx)

OwnerBindAndReveal ==
    /\ OpenInvite
    /\ owner.approval = Absent
    /\ \E m \in ReadableRequests:
         /\ ValidRequest(m, owner.ctx)
         /\ IF owner.bound = Absent THEN TRUE
            ELSE \/ /\ Mutant = "multiple-requests"
                     /\ m.signer # owner.bound.device
                 \/ /\ Mutant = "same-device-rebind"
                     /\ m.signer = owner.bound.device
                     /\ m.body.nb # owner.bound.nb
         /\ LET t == Transcript(owner.ctx, m.signer, OwnerNonce(owner.ctx), m.body.nb)
            IN owner' = [owner EXCEPT !.bound = t, !.bindings = @ \cup {t}]
    /\ UNCHANGED <<joiner, compared>>

ValidReveal(m, code, nb) ==
    LET ctx == code.ctx
        t == m.body
    IN /\ IsMessage(m, "reveal", ctx.owner, ctx)
       /\ t = Transcript(ctx, JoinerKey, t.na, nb)
       /\ Commit(ctx, t.na) = code.commitment

ReadableReveals(ctx) ==
    {Reveal(owner.ctx, t) : t \in owner.bindings} \cup ReplayReveals
        \cup (IF ctx.owner = AttackerKey
              THEN {Reveal(ctx, Transcript(ctx, JoinerKey, na, joiner.nb)) :
                    na \in {AttackerNonce(1)} \cup KnownOwnerNonces}
              ELSE {})
        \cup (IF Mutant = "resume-replacement" /\ compared.ground # Absent
              THEN {Reveal(ctx, compared.ground[2])}
              ELSE {})

JoinerReadReveal ==
    /\ WaitingToDecide
    /\ joiner.shown = Absent
    /\ \E m \in ReadableReveals(joiner.code.ctx):
         /\ ValidReveal(m, joiner.code, joiner.nb)
         /\ joiner' = [joiner EXCEPT !.shown = m.body]
    /\ UNCHANGED <<owner, compared>>

\* Without a commitment the attacker can choose a preimage after seeing both
\* public nonce contributions. In the sound model matching distinct
\* transcripts needs a counted lucky event. Neither rule estimates its cost.
ChooseRevealPreimage ==
    /\ Mutant = "no-commitment"
    /\ WaitingToDecide
    /\ joiner.shown = Absent /\ joiner.code.ctx.owner = AttackerKey
    /\ OpenInvite /\ owner.bound # Absent /\ owner.bound.device = AttackerKey
    /\ LET t == Transcript(joiner.code.ctx, JoinerKey, GroundNonce, joiner.nb)
       IN /\ ValidReveal(Reveal(joiner.code.ctx, t), joiner.code, joiner.nb)
          /\ joiner' = [joiner EXCEPT !.shown = t]
          /\ compared' = [compared EXCEPT !.ground = <<owner.bound, t>>]
    /\ UNCHANGED owner

LuckyCollision ==
    /\ Has("collision")
    /\ compared.lucky = Absent
    /\ OpenInvite /\ owner.bound # Absent /\ owner.approval = Absent
    /\ WaitingToDecide /\ joiner.shown # Absent
    /\ owner.bound # joiner.shown
    /\ compared' = [compared EXCEPT !.lucky = <<owner.bound, joiner.shown>>,
                                    !.luckyCount = @ + 1]
    /\ UNCHANGED <<owner, joiner>>

ComparedPair == <<owner.bound, joiner.shown>>
PhrasesMatch ==
    /\ owner.bound # Absent /\ joiner.shown # Absent
    /\ \/ NominalPhrase(owner.bound) = NominalPhrase(joiner.shown)
       \/ ComparedPair \in {compared.lucky, compared.ground}

Approval(t) == [transcript |-> t, careless |-> ~PhrasesMatch,
                lucky |-> ComparedPair = compared.lucky]
Excused(a) == a.careless \/ a.lucky

OwnerApprove ==
    /\ OpenInvite /\ owner.bound # Absent /\ owner.approval = Absent
    /\ PhrasesMatch \/ Has("careless")
    /\ owner' = [owner EXCEPT !.approval = Approval(owner.bound)]
    /\ compared' = [compared EXCEPT !.ownerCareless = IF PhrasesMatch THEN 0 ELSE 1]
    /\ UNCHANGED joiner

JoinerApprove ==
    /\ WaitingToDecide /\ joiner.shown # Absent
    /\ PhrasesMatch \/ Has("careless")
    /\ joiner' = [joiner EXCEPT !.approval = Approval(joiner.shown),
                                !.decision = Decision("confirm", joiner.code.ctx, joiner.shown)]
    /\ compared' = [compared EXCEPT !.joinerCareless = IF PhrasesMatch THEN 0 ELSE 1]
    /\ UNCHANGED owner

JoinerReject ==
    /\ WaitingToDecide /\ joiner.shown # Absent
    /\ joiner' = [joiner EXCEPT !.decision = Decision("reject", joiner.code.ctx, joiner.shown),
                                !.stopped = TRUE]
    /\ UNCHANGED <<owner, compared>>

WrongTranscript(t) == [t EXCEPT !.nb = <<"different", @>>]

ReadableDecisions ==
    ReplayDecisions \cup ({joiner.decision} \ {Absent})
        \cup (IF owner.bound # Absent /\ owner.bound.device = AttackerKey
              THEN {Decision(kind, owner.ctx, t) :
                       kind \in {"confirm", "reject"},
                       t \in {owner.bound, WrongTranscript(owner.bound)}}
              ELSE {})

ValidDecision(m, kind, ctx, t) ==
    /\ IsMessage(m, kind, t.device, ctx)
    /\ ((kind # "confirm" \/ Mutant # "wrong-confirmation-hash") =>
         m.body = TranscriptHash(t))

OwnerClose(status) ==
    /\ OpenInvite
    /\ owner' = [owner EXCEPT !.status = status, !.reject = OwnerCancellation(owner.ctx)]
    /\ UNCHANGED <<joiner, compared>>

OwnerReject ==
    /\ owner.bound # Absent /\ owner.approval = Absent
    /\ OwnerClose("rejected")

OwnerReadReject ==
    /\ owner.bound # Absent
    /\ \E m \in ReadableDecisions: ValidDecision(m, "reject", owner.ctx, owner.bound)
    /\ OwnerClose("rejected")

ValidOwnerReject(m, ctx) ==
    /\ IsMessage(m, "reject", ctx.owner, ctx)
    /\ m.body = OwnerCancellation(ctx).body

JoinerReadReject ==
    /\ joiner.code # Absent /\ ~joiner.stopped /\ joiner.pin = Absent
    /\ \E m \in ReplayDecisions \cup ({owner.reject} \ {Absent}):
         ValidOwnerReject(m, joiner.code.ctx)
    /\ joiner' = [joiner EXCEPT !.stopped = TRUE]
    /\ UNCHANGED <<owner, compared>>

OwnerTick ==
    /\ Has("clocks") /\ owner.now < MaxTime
    /\ LET now == owner.now + 1
       IN owner' = [owner EXCEPT !.now = now,
                     !.status = IF @ = "open" /\ now > owner.ctx.expires THEN "expired" ELSE @]
    /\ UNCHANGED <<joiner, compared>>

JoinerTick ==
    /\ Has("clocks") /\ joiner.now < MaxTime
    /\ LET now == joiner.now + 1
       IN joiner' = [joiner EXCEPT !.now = now,
                      !.stopped = @ \/ (joiner.code # Absent /\ joiner.pin = Absent /\
                                        now >= joiner.code.ctx.expires + Grace)]
    /\ UNCHANGED <<owner, compared>>

OwnerLosesGrant ==
    /\ Has("clocks") /\ OpenInvite /\ owner.canGrant
    /\ owner' = [owner EXCEPT !.canGrant = FALSE]
    /\ UNCHANGED <<joiner, compared>>

ReadyToFinalize ==
    /\ OpenInvite /\ owner.canGrant
    /\ owner.approval # Absent
    /\ owner.approval.transcript = owner.bound

Confirmations ==
    IF Mutant = "owner-approval-only" THEN {Absent}
    ELSE {m \in ReadableDecisions : ValidDecision(m, "confirm", owner.ctx, owner.bound)}

\* Status, grant, and time are sampled at the actual membership write. The
\* split canary deliberately uses evidence from a stale check instead.
Finalize(t, m) ==
    /\ owner.addition = Absent
    /\ owner' = [owner EXCEPT !.status = "used",
                   !.addition = [transcript |-> t, confirmation |-> m,
                                 priorStatus |-> owner.status, hadGrant |-> owner.canGrant,
                                 at |-> owner.now],
                   !.outbox = Package(owner.ctx, t, owner.now, owner.now, 1, TRUE, FALSE)]
    /\ UNCHANGED <<joiner, compared>>

OwnerFinalize ==
    /\ Mutant # "split-finalize"
    /\ ReadyToFinalize
    /\ \E m \in Confirmations: Finalize(owner.bound, m)

OwnerCheckFinalize ==
    /\ Mutant = "split-finalize"
    /\ owner.checked = Absent /\ ReadyToFinalize
    /\ \E m \in Confirmations:
         owner' = [owner EXCEPT !.checked = [transcript |-> owner.bound, confirmation |-> m]]
    /\ UNCHANGED <<joiner, compared>>

OwnerApplyFinalize ==
    /\ Mutant = "split-finalize" /\ owner.checked # Absent
    /\ Finalize(owner.checked.transcript, owner.checked.confirmation)

OwnerPublish ==
    /\ owner.outbox # Absent
    /\ owner' = [owner EXCEPT !.published = @ \cup {owner.outbox}, !.outbox = Absent]
    /\ UNCHANGED <<joiner, compared>>

OwnerPublishLater ==
    /\ Has("packages") /\ owner.addition # Absent /\ ~owner.laterEpoch
    /\ owner.outbox = Absent
    /\ \E removed \in BOOLEAN:
         LET p == Package(owner.ctx, owner.addition.transcript, owner.addition.at,
                          owner.now, 2, ~removed, removed)
         IN owner' = [owner EXCEPT !.published = @ \cup {p}, !.laterEpoch = TRUE]
    /\ UNCHANGED <<joiner, compared>>

\* Signed candidate packages exercise each acceptance check independently.
\* Honest candidates outside the live publication history are either signed
\* in another scope or carry a different provenance in the current scope.
OtherProvenance(ctx, t) == Package(ctx, WrongTranscript(t), 0, 0, 3, TRUE, FALSE)
InapplicablePackages(ctx, t) ==
    LET p == Package(ctx, t, 0, 0, 3, TRUE, FALSE)
    IN { [p EXCEPT !.body.active = FALSE],
         [p EXCEPT !.body.removed = TRUE],
         [p EXCEPT !.body.recipient = AttackerKey],
         [p EXCEPT !.body.provenance[1] = "old invite"],
         [p EXCEPT !.body.finalizedAt = ctx.expires + 1, !.body.issuedAt = ctx.expires + 1],
         [p EXCEPT !.body.finalizedAt = 1],
         OtherProvenance(ctx, t) }

AttackerPackages(ctx, t) ==
    IF t.owner # AttackerKey THEN {}
    ELSE {Package(ctx, t, 0, 0, 1, TRUE, FALSE)}
         \cup (IF Has("packages") THEN InapplicablePackages(ctx, t) ELSE {})

ReadablePackages(ctx, t) ==
    owner.published \cup ReplayPackages \cup AttackerPackages(ctx, t)
        \cup (IF Has("packages") /\ t.owner = OwnerKey THEN {OtherProvenance(ctx, t)} ELSE {})

ValidPinPackage(p, ctx, t) ==
    /\ IsMessage(p, "finish", t.owner, ctx)
    /\ p.body.recipient = JoinerKey
    /\ p.body.active /\ ~p.body.removed
    /\ p.body.provenance = <<ctx.invite, TranscriptHash(t)>>
    /\ p.body.finalizedAt <= ctx.expires
    /\ p.body.issuedAt >= p.body.finalizedAt

JoinerPin ==
    /\ joiner.shown # Absent /\ joiner.pin = Absent /\ ~joiner.stopped
    /\ joiner.approval # Absent \/ Mutant = "pin-without-approval"
    /\ LET ctx == joiner.code.ctx
       IN /\ joiner.now < ctx.expires + Grace
          /\ \E p \in ReadablePackages(ctx, joiner.shown):
               /\ ValidPinPackage(p, ctx, joiner.shown)
               /\ joiner' = [joiner EXCEPT !.pin = [package |-> p, at |-> joiner.now]]
    /\ UNCHANGED <<owner, compared>>

Next ==
    \/ JoinerRequest \/ JoinerResume \/ OwnerBindAndReveal \/ JoinerReadReveal
    \/ ChooseRevealPreimage
    \/ LuckyCollision \/ OwnerApprove \/ JoinerApprove
    \/ JoinerReject \/ OwnerReject \/ OwnerReadReject \/ JoinerReadReject
    \/ OwnerClose("revoked") \/ OwnerTick \/ JoinerTick \/ OwnerLosesGrant
    \/ OwnerFinalize \/ OwnerCheckFinalize \/ OwnerApplyFinalize
    \/ OwnerPublish \/ OwnerPublishLater \/ JoinerPin

Spec == Init /\ [][Next]_vars

TypeInvariant ==
    /\ owner.ctx \in Contexts
    /\ owner.now \in 0..MaxTime /\ joiner.now \in 0..MaxTime
    /\ owner.status \in Statuses /\ owner.canGrant \in BOOLEAN
    /\ owner.bound \in owner.bindings \cup {Absent}
    /\ \A t \in owner.bindings:
         /\ t.owner = OwnerKey /\ t.device \in DeviceKeys
         /\ t.ctx = ContextHash(owner.ctx) /\ t.na = OwnerNonce(owner.ctx)
    /\ joiner.stopped \in BOOLEAN
    /\ compared.luckyCount = IF compared.lucky = Absent THEN 0 ELSE 1
    /\ compared.ownerCareless = IF owner.approval # Absent /\ owner.approval.careless THEN 1 ELSE 0
    /\ compared.joinerCareless = IF joiner.approval # Absent /\ joiner.approval.careless THEN 1 ELSE 0

PersistedRequest ==
    IF joiner.code = Absent THEN joiner.nb = Absent /\ joiner.request = Absent
    ELSE /\ CodeHash(joiner.code) = joiner.savedCodeHash
         /\ joiner.nb = JoinerNonce(joiner.code.ctx)
         /\ joiner.request = Request(joiner.code.ctx, JoinerKey, joiner.nb)
         /\ joiner.resume # Absent =>
              joiner.resume = [codeHash |-> joiner.savedCodeHash, nb |-> joiner.nb]

\* Includes the authenticated role, profiles, expiry, and delivery hint.
CopiedCommitmentBindsContext ==
    (joiner.shown # Absent /\ joiner.code.commitment = Original.commitment) =>
        joiner.code.ctx = owner.ctx

ChangedContextChangesPhrase ==
    IF Has("context") THEN
        \A ctx \in ContextEdits(owner.ctx):
            LET na == OwnerNonce(owner.ctx)
                nb == JoinerNonce(owner.ctx)
                original == Transcript(owner.ctx, JoinerKey, na, nb)
                edited == Transcript(ctx, JoinerKey, na, nb)
            IN /\ edited # original
               /\ NominalPhrase(edited) # NominalPhrase(original)
    ELSE TRUE

SingleDeviceBinding == Cardinality({Binding(t) : t \in owner.bindings}) <= 1

AddedDeviceConfirmed ==
    owner.addition # Absent =>
        LET t == owner.addition.transcript
        IN \/ Excused(owner.approval)
           \/ /\ t.device = JoinerKey
              /\ joiner.approval # Absent /\ joiner.approval.transcript = t

PinnedOwnerConfirmed ==
    joiner.pin # Absent =>
        /\ joiner.approval # Absent /\ joiner.approval.transcript = joiner.shown
        /\ ValidPinPackage(joiner.pin.package, joiner.code.ctx, joiner.shown)
        /\ \/ Excused(joiner.approval)
           \/ /\ joiner.pin.package.signer = OwnerKey
              /\ owner.approval # Absent /\ owner.approval.transcript = joiner.shown
              /\ owner.addition # Absent /\ owner.addition.transcript = joiner.shown
              /\ joiner.pin.package \in owner.published

NoUnexcusedAttackerAddition ==
    (owner.addition # Absent /\ ~Excused(owner.approval)) =>
        owner.addition.transcript.device # AttackerKey

NoUnexcusedAttackerPinning ==
    (joiner.pin # Absent /\ joiner.approval # Absent /\ ~Excused(joiner.approval)) =>
        joiner.pin.package.signer # AttackerKey

\* The exemptions for a human decision never bypass the local evidence.
TrustRequiresApprovalEvidence ==
    /\ owner.addition # Absent =>
         LET t == owner.addition.transcript
             m == Decision("confirm", owner.ctx, t)
         IN /\ owner.approval.transcript = t
            /\ owner.addition.confirmation = m /\ m \in ReadableDecisions
    /\ joiner.pin # Absent =>
         /\ joiner.approval # Absent /\ joiner.approval.transcript = joiner.shown
         /\ ValidPinPackage(joiner.pin.package, joiner.code.ctx, joiner.shown)
         /\ joiner.pin.at < joiner.code.ctx.expires + Grace

InvalidPackagesRejected ==
    (Has("packages") /\ joiner.shown # Absent) =>
        LET ctx == joiner.code.ctx
        IN \A p \in InapplicablePackages(ctx, joiner.shown):
               ~ValidPinPackage(p, ctx, joiner.shown)

JoinerCutoffRespected ==
    /\ joiner.pin # Absent => joiner.pin.at < joiner.code.ctx.expires + Grace
    /\ (joiner.code # Absent /\ joiner.pin = Absent /\
           joiner.now >= joiner.code.ctx.expires + Grace) => joiner.stopped

InviteActiveAtMutation ==
    owner.addition # Absent =>
        /\ owner.addition.priorStatus = "open"
        /\ owner.addition.hadGrant
        /\ owner.addition.at <= owner.ctx.expires
        /\ Binding(owner.addition.transcript) = Binding(owner.bound)
        /\ owner.status = "used"

FirstPackageQueuedAtomically ==
    IF owner.addition = Absent THEN owner.outbox = Absent /\ owner.published = {}
    ELSE LET a == owner.addition
             p == Package(owner.ctx, a.transcript, a.at, a.at, 1, TRUE, FALSE)
         IN \/ owner.outbox = p /\ owner.published = {}
            \/ owner.outbox = Absent /\ p \in owner.published

\* Check the actual verifier predicates against the independently signed
\* replay terms, including when scope is the only differing header field.
ForeignMessagesRejected ==
    /\ \A m \in ReplayRequests: ~ValidRequest(m, owner.ctx)
    /\ \A m \in ReplayReveals: ~ValidReveal(m, Original, m.body.nb)
    /\ \A c \in ReplayContexts:
         LET t == ReplayTranscript(c)
         IN /\ \A k \in {"confirm", "reject"}:
                 ~ValidDecision(Decision(k, c, t), k, owner.ctx, t)
            /\ ~ValidOwnerReject(OwnerCancellation(c), owner.ctx)
            /\ ~ValidPinPackage(Package(c, t, 0, 0, 2, TRUE, FALSE), owner.ctx, t)
    /\ owner.bound # Absent =>
         /\ ~ValidDecision(Decision("reject", owner.ctx, owner.bound),
                            "confirm", owner.ctx, owner.bound)
         /\ ~ValidDecision(Decision("confirm", owner.ctx, owner.bound),
                            "reject", owner.ctx, owner.bound)

HonestCompletion ==
    /\ joiner.pin # Absent /\ owner.addition # Absent
    /\ joiner.pin.package \in owner.published
    /\ owner.addition.transcript.device = JoinerKey
    /\ joiner.approval.transcript = owner.addition.transcript
    /\ compared.luckyCount = 0
    /\ compared.ownerCareless = 0 /\ compared.joinerCareless = 0

NoHonestCompletion == ~(HonestCompletion /\ joiner.resume # Absent)
NoLateCompletion ==
    ~(HonestCompletion /\ joiner.pin.at > joiner.code.ctx.expires /\
      joiner.pin.package.body.issuedAt > owner.ctx.expires /\
      joiner.pin.package.body.epoch = 2)

NoCutoffReachable ==
    ~(/\ joiner.approval # Absent /\ joiner.pin = Absent /\ joiner.stopped
      /\ joiner.now = joiner.code.ctx.expires + Grace
      /\ \E p \in owner.published: ValidPinPackage(p, joiner.code.ctx, joiner.shown))

NoCarelessCompletion ==
    ~(/\ compared.ownerCareless = 1 /\ compared.joinerCareless = 1
      /\ owner.addition # Absent /\ owner.addition.transcript.device = AttackerKey
      /\ joiner.pin # Absent /\ joiner.pin.package.signer = AttackerKey)

NoCollisionCompletion ==
    ~(/\ compared.luckyCount = 1
      /\ compared.ownerCareless = 0 /\ compared.joinerCareless = 0
      /\ owner.addition # Absent /\ owner.addition.transcript.device = AttackerKey
      /\ joiner.pin # Absent /\ joiner.pin.package.signer = AttackerKey)

InviteNotExpiredAtMutation ==
    owner.addition # Absent => owner.addition.at <= owner.ctx.expires
====
