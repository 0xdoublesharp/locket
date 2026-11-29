---- MODULE TeamPairing ----
EXTENDS Naturals, FiniteSets

CONSTANTS Absent, CommitToNa, FirstRequestOnly, RequireSignedConfirmation,
          CheckConfirmationHash

OwnerKey == "O"
JoinerKey == "D"
AttackerKey == "M"
OwnerKeys == {OwnerKey, AttackerKey}
DeviceKeys == {JoinerKey, AttackerKey}
OwnerNonces == {"na1", "na2"}
JoinerNonces == {"nb1", "nb2"}
AttackerSeeds == {"m1", "m2"}
GroundNonce == "chosen preimage"
Nonces == OwnerNonces \cup JoinerNonces \cup AttackerSeeds \cup {GroundNonce}
Statuses == {"open", "expired", "revoked", "used", "rejected"}
DecisionKinds == {"confirm", "reject"}

\* An honest key denotes its signing/sealing pair. An authenticated term's
\* signer field denotes the signing key, as checked by the receiver.
Project == "project"
Invite == "invite"
Transcript(o, d, na, nb) == <<o, d, na, nb>>
Transcripts == OwnerKeys \X DeviceKeys \X Nonces \X Nonces
TranscriptHash(t) == <<"transcript hash", t>>
Request(d, nb) == <<d, nb>>
Commit(na) == <<"commit", na>>
Code(key, commitment) == [key |-> key, commitment |-> commitment]
DecisionMessage(kind, d, hash) ==
    [kind |-> kind, signer |-> d, project |-> Project, invite |-> Invite, hash |-> hash]
DecisionMessages ==
    [kind : DecisionKinds, signer : DeviceKeys, project : {Project}, invite : {Invite},
     hash : {TranscriptHash(t) : t \in Transcripts}]
Package(o, d) == [signer |-> o, recipient |-> d, project |-> Project, invite |-> Invite]
Binding(t, status) == [transcript |-> t, priorStatus |-> status]
Finalization(t, status, confirmation) ==
    [transcript |-> t, priorStatus |-> status, confirmation |-> confirmation]

VARIABLES owner, joiner, comparison, deadlinePassed
vars == <<owner, joiner, comparison, deadlinePassed>>

Init ==
    /\ \E na \in OwnerNonces:
        owner = [na |-> na, status |-> "open", bound |-> Absent, bindings |-> {},
                 confirmed |-> Absent, addition |-> Absent, published |-> Absent]
    /\ joiner = [code |-> Absent, nb |-> Absent, shown |-> Absent,
                  decision |-> "pending", sent |-> Absent,
                  pinned |-> Absent, accepted |-> Absent]
    /\ comparison = [lucky |-> Absent, luckyCount |-> 0, ground |-> Absent]
    /\ deadlinePassed = FALSE

OpenInvite == owner.status = "open" /\ ~deadlinePassed

\* The attacker mediates all reads. Authenticated writes enter its knowledge
\* immediately and remain replayable. Choosing another readable term replaces
\* a write. Withholding a write models a dropped or delayed chat/file delivery.
\* Invalid signatures and wrong project/ID terms have no receiver effects.
OwnerReveals == {b.transcript : b \in owner.bindings}
KnownNonces ==
    AttackerSeeds \cup {t[3] : t \in OwnerReveals}
                  \cup ({joiner.nb} \ {Absent})

InitialCommit == IF CommitToNa THEN Commit(owner.na) ELSE Absent
OriginalCode == Code(OwnerKey, InitialCommit)
ReadableCodes ==
    LET commits == IF CommitToNa
                   THEN {InitialCommit} \cup {Commit(n) : n \in KnownNonces}
                   ELSE {Absent}
    IN {OriginalCode} \cup {Code(k, c) : k \in OwnerKeys, c \in commits}

ReadableRequests ==
    {Request(AttackerKey, n) : n \in KnownNonces}
        \cup (IF joiner.nb = Absent THEN {} ELSE {Request(JoinerKey, joiner.nb)})

CanReadReveal(t) ==
    t \in OwnerReveals \/ (t[1] = AttackerKey /\ t[3] \in KnownNonces)

CanReadDecision(m) == m = joiner.sent \/ m.signer = AttackerKey

ReadablePackages ==
    {Package(AttackerKey, d) : d \in DeviceKeys} \cup ({owner.published} \ {Absent})

\* The nonce is chosen only after selecting the code. The attacker cannot
\* invert a commitment or sign a new request or reveal with honest keys.
JoinerRequest ==
    /\ joiner.code = Absent
    /\ ~deadlinePassed
    /\ \E c \in ReadableCodes, nb \in JoinerNonces:
        joiner' = [joiner EXCEPT !.code = c, !.nb = nb]
    /\ UNCHANGED <<owner, comparison, deadlinePassed>>

OwnerBindAndReveal ==
    /\ OpenInvite
    /\ owner.confirmed = Absent
    /\ FirstRequestOnly => owner.bound = Absent
    /\ \E r \in ReadableRequests:
        LET t == Transcript(OwnerKey, r[1], owner.na, r[2])
        IN /\ t # owner.bound
           /\ owner' = [owner EXCEPT !.bound = t,
                          !.bindings = @ \cup {Binding(t, owner.status)}]
    /\ UNCHANGED <<joiner, comparison, deadlinePassed>>

JoinerDisplay(t) ==
    /\ joiner.code # Absent
    /\ joiner.shown = Absent
    /\ ~deadlinePassed
    /\ t = Transcript(joiner.code.key, JoinerKey, t[3], joiner.nb)
    /\ CommitToNa => Commit(t[3]) = joiner.code.commitment
    /\ joiner' = [joiner EXCEPT !.shown = t]

JoinerReadReveal ==
    /\ joiner.code # Absent
    /\ \E na \in KnownNonces:
        LET t == Transcript(joiner.code.key, JoinerKey, na, joiner.nb)
        IN /\ CanReadReveal(t)
           /\ JoinerDisplay(t)
    /\ UNCHANGED <<owner, comparison, deadlinePassed>>

\* Normal phrases are injective symbolic terms. A lucky event equates one
\* pair of displays and is counted. The no-commit canary additionally models
\* chosen-output search: after reading both public nonce contributions the
\* attacker can select a reveal preimage for the already-known owner phrase.
\* That pair represents a successful grind, with zero lucky guesses charged.
Phrase(t) ==
    IF comparison.lucky # Absent /\ t = comparison.lucky[2]
    THEN comparison.lucky[1]
    ELSE IF comparison.ground # Absent /\ t = comparison.ground[2]
         THEN comparison.ground[1]
         ELSE t

LuckyCollision ==
    /\ comparison.luckyCount = 0
    /\ comparison.ground = Absent
    /\ OpenInvite
    /\ owner.bound # Absent
    /\ joiner.shown # Absent
    /\ owner.bound # joiner.shown
    /\ owner.confirmed = Absent
    /\ joiner.decision = "pending"
    /\ comparison' = [comparison EXCEPT !.luckyCount = @ + 1,
                       !.lucky = <<owner.bound, joiner.shown>>]
    /\ UNCHANGED <<owner, joiner, deadlinePassed>>

ChooseRevealPreimage ==
    /\ ~CommitToNa
    /\ comparison.luckyCount = 0
    /\ OpenInvite
    /\ owner.bound \in OwnerReveals
    /\ owner.bound[2] = AttackerKey
    /\ joiner.code # Absent
    /\ joiner.code.key = AttackerKey
    /\ LET t == Transcript(AttackerKey, JoinerKey, GroundNonce, joiner.nb)
       IN /\ JoinerDisplay(t)
          /\ comparison' = [comparison EXCEPT !.ground = <<owner.bound, t>>]
    /\ UNCHANGED <<owner, deadlinePassed>>

PhrasesMatch ==
    /\ owner.bound # Absent
    /\ joiner.shown # Absent
    /\ Phrase(owner.bound) = Phrase(joiner.shown)

OwnerConfirm ==
    /\ OpenInvite
    /\ owner.confirmed = Absent
    /\ PhrasesMatch
    /\ owner' = [owner EXCEPT !.confirmed = owner.bound]
    /\ UNCHANGED <<joiner, comparison, deadlinePassed>>

JoinerDecide(decision, kind) ==
    /\ ~deadlinePassed
    /\ joiner.shown # Absent
    /\ joiner.decision = "pending"
    /\ joiner' = [joiner EXCEPT !.decision = decision,
                  !.sent = DecisionMessage(kind, JoinerKey, TranscriptHash(joiner.shown))]
    /\ UNCHANGED <<owner, comparison, deadlinePassed>>

JoinerConfirm ==
    /\ PhrasesMatch
    /\ JoinerDecide("confirmed", "confirm")

CloseInvite(status) ==
    /\ OpenInvite
    /\ owner' = [owner EXCEPT !.status = status]
    /\ UNCHANGED <<joiner, comparison, deadlinePassed>>

OwnerReject ==
    /\ owner.bound # Absent
    /\ owner.confirmed = Absent
    /\ CloseInvite("rejected")

JoinerReject == JoinerDecide("rejected", "reject")

OwnerReadReject ==
    /\ owner.bound # Absent
    /\ CanReadDecision(DecisionMessage("reject", owner.bound[2], TranscriptHash(owner.bound)))
    /\ CloseInvite("rejected")

\* A shared deadline closes an open owner invite and stops a waiting joiner.
\* A decision already written to the folder remains readable after expiry.
Expire ==
    /\ ~deadlinePassed
    /\ deadlinePassed' = TRUE
    /\ owner' = IF owner.status = "open" THEN [owner EXCEPT !.status = "expired"] ELSE owner
    /\ UNCHANGED <<joiner, comparison>>

ReadableConfirmations(t) ==
    IF ~RequireSignedConfirmation THEN {Absent}
    ELSE LET transcripts == IF CheckConfirmationHash THEN {t} ELSE Transcripts
             messages == {DecisionMessage("confirm", t[2], TranscriptHash(candidate)) :
                          candidate \in transcripts}
         IN {m \in messages : CanReadDecision(m)}

\* The folder read and its rechecks are part of the finalization transaction.
\* Publication follows the transaction and may be delayed independently.
OwnerFinalize ==
    /\ OpenInvite
    /\ owner.confirmed # Absent
    /\ owner.bound = owner.confirmed
    /\ \E m \in ReadableConfirmations(owner.bound):
        owner' = [owner EXCEPT !.status = "used",
                  !.addition = Finalization(owner.bound, owner.status, m)]
    /\ UNCHANGED <<joiner, comparison, deadlinePassed>>

OwnerPublish ==
    /\ owner.addition # Absent
    /\ owner.published = Absent
    /\ owner' = [owner EXCEPT !.published = Package(OwnerKey, owner.addition.transcript[2])]
    /\ UNCHANGED <<joiner, comparison, deadlinePassed>>

JoinerPin ==
    /\ ~deadlinePassed
    /\ joiner.decision = "confirmed"
    /\ joiner.pinned = Absent
    /\ LET p == Package(joiner.shown[1], JoinerKey)
       IN /\ p \in ReadablePackages
          /\ joiner' = [joiner EXCEPT !.pinned = p.signer, !.accepted = p]
    /\ UNCHANGED <<owner, comparison, deadlinePassed>>

Next ==
    \/ JoinerRequest \/ OwnerBindAndReveal \/ JoinerReadReveal
    \/ LuckyCollision \/ ChooseRevealPreimage
    \/ OwnerConfirm \/ JoinerConfirm \/ OwnerReject \/ JoinerReject \/ OwnerReadReject
    \/ Expire \/ CloseInvite("revoked")
    \/ OwnerFinalize \/ OwnerPublish \/ JoinerPin

Spec == Init /\ [][Next]_vars

TypeInvariant ==
    /\ deadlinePassed \in BOOLEAN
    /\ owner.na \in OwnerNonces
    /\ owner.status \in Statuses
    /\ owner.bound \in {Absent} \cup Transcripts
    /\ owner.bindings \subseteq [transcript : Transcripts, priorStatus : Statuses]
    /\ owner.confirmed \in {Absent} \cup OwnerReveals
    /\ owner.addition \in {Absent} \cup
        [transcript : OwnerReveals, priorStatus : Statuses,
         confirmation : {Absent} \cup DecisionMessages]
    /\ owner.published \in {Absent} \cup {Package(OwnerKey, d) : d \in DeviceKeys}
    /\ joiner.code \in {Absent} \cup
        [key : OwnerKeys, commitment : {Absent} \cup {Commit(n) : n \in Nonces}]
    /\ joiner.nb \in {Absent} \cup JoinerNonces
    /\ joiner.shown \in {Absent} \cup Transcripts
    /\ joiner.decision \in {"pending", "confirmed", "rejected"}
    /\ joiner.sent \in {Absent} \cup DecisionMessages
    /\ joiner.pinned \in {Absent} \cup OwnerKeys
    /\ joiner.accepted \in {Absent} \cup {Package(o, JoinerKey) : o \in OwnerKeys}
    /\ comparison.lucky \in {Absent} \cup (Transcripts \X Transcripts)
    /\ comparison.luckyCount = IF comparison.lucky = Absent THEN 0 ELSE 1
    /\ comparison.ground \in {Absent} \cup (Transcripts \X Transcripts)

LuckyFor(t) ==
    /\ comparison.luckyCount = 1
    /\ comparison.lucky = <<t, joiner.shown>>

JoinerApprovedTranscript(t) ==
    /\ joiner.decision = "confirmed"
    /\ t = joiner.shown
    /\ t[2] = JoinerKey

AddedDeviceConfirmed ==
    owner.addition # Absent =>
        LuckyFor(owner.addition.transcript) \/ JoinerApprovedTranscript(owner.addition.transcript)

PinnedOwnerConfirmed ==
    joiner.pinned # Absent =>
        LuckyFor(owner.bound) \/
        (/\ joiner.pinned = OwnerKey
         /\ owner.confirmed = joiner.shown)

SingleDeviceBinding ==
    Cardinality({t[2] : t \in OwnerReveals}) <= 1

\* A phrase collision can defeat peer authentication, but it never substitutes
\* for the local approval or the correctly scoped signed evidence.
TrustRequiresApprovalEvidence ==
    /\ owner.addition # Absent =>
        LET t == owner.addition.transcript
            m == DecisionMessage("confirm", t[2], TranscriptHash(t))
        IN /\ owner.confirmed = t
           /\ owner.addition.confirmation = m
           /\ CanReadDecision(m)
           /\ \/ JoinerApprovedTranscript(t)
              \/ LuckyFor(t)
    /\ owner.published # Absent =>
        /\ owner.addition # Absent
        /\ owner.published = Package(OwnerKey, owner.addition.transcript[2])
    /\ joiner.pinned # Absent =>
        /\ joiner.decision = "confirmed"
        /\ joiner.pinned = joiner.shown[1]
        /\ joiner.accepted = Package(joiner.pinned, JoinerKey)
        /\ joiner.accepted \in ReadablePackages
        /\ \/ LuckyFor(owner.bound)
           \/ /\ joiner.pinned = OwnerKey
              /\ owner.addition # Absent
              /\ owner.addition.transcript = joiner.shown
              /\ joiner.accepted = owner.published

InviteActiveAtMutation ==
    /\ \A b \in owner.bindings: b.priorStatus = "open"
    /\ owner.addition # Absent =>
        /\ owner.addition.priorStatus = "open"
        /\ owner.addition.transcript = owner.bound
        /\ owner.status = "used"

\* Expected violation witnesses the genuine package being read after pairing.
NoHonestCompletion ==
    ~( /\ owner.status = "used"
       /\ owner.published = Package(OwnerKey, JoinerKey)
       /\ joiner.accepted = owner.published
       /\ comparison.luckyCount = 0
       /\ comparison.ground = Absent )
====
