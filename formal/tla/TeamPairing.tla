---- MODULE TeamPairing ----
EXTENDS Naturals, FiniteSets

CONSTANTS Absent, CommitToNa, FirstRequestOnly, RequireBothConfirmations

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

\* One fixed project and invite ID. A key denotes its signing/sealing pair.
Transcript(o, d, na, nb) == <<o, d, na, nb>>
Transcripts == OwnerKeys \X DeviceKeys \X Nonces \X Nonces
Request(d, nb) == <<d, nb>>
Commit(na) == <<"commit", na>>
Code(key, commitment) == [key |-> key, commitment |-> commitment]
Package(o, d) == <<o, d>>
Binding(t, status) == [transcript |-> t, priorStatus |-> status]

VARIABLES owner, joiner, comparison
vars == <<owner, joiner, comparison>>

Init ==
    /\ \E na \in OwnerNonces:
        owner = [na |-> na, status |-> "open", bound |-> Absent, bindings |-> {},
                 confirmed |-> Absent, addition |-> Absent, published |-> Absent]
    /\ joiner = [code |-> Absent, nb |-> Absent, shown |-> Absent,
                  decision |-> "pending", pinned |-> Absent, accepted |-> Absent]
    /\ comparison = [lucky |-> Absent, luckyCount |-> 0, ground |-> Absent]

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

ReadablePackages ==
    {Package(AttackerKey, d) : d \in DeviceKeys} \cup ({owner.published} \ {Absent})

\* The nonce is chosen only after selecting the code. The attacker cannot
\* invert a commitment or sign a new request or reveal with honest keys.
JoinerRequest ==
    /\ joiner.code = Absent
    /\ \E c \in ReadableCodes, nb \in JoinerNonces:
        joiner' = [joiner EXCEPT !.code = c, !.nb = nb]
    /\ UNCHANGED <<owner, comparison>>

OwnerBindAndReveal ==
    /\ owner.status = "open"
    /\ owner.confirmed = Absent
    /\ FirstRequestOnly => owner.bound = Absent
    /\ \E r \in ReadableRequests:
        LET t == Transcript(OwnerKey, r[1], owner.na, r[2])
        IN /\ t # owner.bound
           /\ owner' = [owner EXCEPT !.bound = t,
                          !.bindings = @ \cup {Binding(t, owner.status)}]
    /\ UNCHANGED <<joiner, comparison>>

JoinerDisplay(t) ==
    /\ joiner.code # Absent
    /\ joiner.shown = Absent
    /\ t = Transcript(joiner.code.key, JoinerKey, t[3], joiner.nb)
    /\ CommitToNa => Commit(t[3]) = joiner.code.commitment
    /\ joiner' = [joiner EXCEPT !.shown = t]

JoinerReadReveal ==
    /\ joiner.code # Absent
    /\ \E na \in KnownNonces:
        LET t == Transcript(joiner.code.key, JoinerKey, na, joiner.nb)
        IN /\ CanReadReveal(t)
           /\ JoinerDisplay(t)
    /\ UNCHANGED <<owner, comparison>>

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
    /\ owner.status = "open"
    /\ owner.bound # Absent
    /\ joiner.shown # Absent
    /\ owner.bound # joiner.shown
    /\ owner.confirmed = Absent
    /\ joiner.decision = "pending"
    /\ comparison' = [comparison EXCEPT !.luckyCount = @ + 1,
                       !.lucky = <<owner.bound, joiner.shown>>]
    /\ UNCHANGED <<owner, joiner>>

ChooseRevealPreimage ==
    /\ ~CommitToNa
    /\ comparison.luckyCount = 0
    /\ owner.status = "open"
    /\ owner.bound \in OwnerReveals
    /\ owner.bound[2] = AttackerKey
    /\ joiner.code # Absent
    /\ joiner.code.key = AttackerKey
    /\ LET t == Transcript(AttackerKey, JoinerKey, GroundNonce, joiner.nb)
       IN /\ JoinerDisplay(t)
          /\ comparison' = [comparison EXCEPT !.ground = <<owner.bound, t>>]
    /\ UNCHANGED owner

PhrasesMatch ==
    /\ owner.bound # Absent
    /\ joiner.shown # Absent
    /\ Phrase(owner.bound) = Phrase(joiner.shown)

OwnerConfirm ==
    /\ owner.status = "open"
    /\ owner.confirmed = Absent
    /\ PhrasesMatch
    /\ owner' = [owner EXCEPT !.confirmed = owner.bound]
    /\ UNCHANGED <<joiner, comparison>>

JoinerConfirm ==
    /\ joiner.decision = "pending"
    /\ PhrasesMatch
    /\ joiner' = [joiner EXCEPT !.decision = "confirmed"]
    /\ UNCHANGED <<owner, comparison>>

CloseInvite(status) ==
    /\ owner.status = "open"
    /\ owner' = [owner EXCEPT !.status = status]
    /\ UNCHANGED <<joiner, comparison>>

OwnerReject ==
    /\ owner.bound # Absent
    /\ owner.confirmed = Absent
    /\ CloseInvite("rejected")

JoinerReject ==
    /\ joiner.shown # Absent
    /\ joiner.decision = "pending"
    /\ joiner' = [joiner EXCEPT !.decision = "rejected"]
    /\ UNCHANGED <<owner, comparison>>

BothConfirmed ==
    /\ owner.confirmed # Absent
    /\ joiner.decision = "confirmed"
    /\ Phrase(owner.confirmed) = Phrase(joiner.shown)

\* The modeled gate has access to both human decisions. Step 5 of the design
\* specifies only local decisions; the local-confirmation canary removes it.
OwnerAddAndPublish ==
    /\ owner.status = "open"
    /\ owner.confirmed # Absent
    /\ RequireBothConfirmations => BothConfirmed
    /\ owner' = [owner EXCEPT !.status = "used",
                  !.addition = Binding(owner.confirmed, owner.status),
                  !.published = Package(OwnerKey, owner.confirmed[2])]
    /\ UNCHANGED <<joiner, comparison>>

JoinerPin ==
    /\ joiner.decision = "confirmed"
    /\ joiner.pinned = Absent
    /\ RequireBothConfirmations => BothConfirmed
    /\ joiner' = [joiner EXCEPT !.pinned = joiner.shown[1]]
    /\ UNCHANGED <<owner, comparison>>

JoinerAcceptPackage ==
    /\ joiner.pinned # Absent
    /\ joiner.accepted = Absent
    /\ LET p == Package(joiner.pinned, JoinerKey)
       IN /\ p \in ReadablePackages
          /\ joiner' = [joiner EXCEPT !.accepted = p]
    /\ UNCHANGED <<owner, comparison>>

Next ==
    \/ JoinerRequest \/ OwnerBindAndReveal \/ JoinerReadReveal
    \/ LuckyCollision \/ ChooseRevealPreimage
    \/ OwnerConfirm \/ JoinerConfirm \/ OwnerReject \/ JoinerReject
    \/ CloseInvite("expired") \/ CloseInvite("revoked")
    \/ OwnerAddAndPublish \/ JoinerPin \/ JoinerAcceptPackage

Spec == Init /\ [][Next]_vars

TypeInvariant ==
    /\ owner.na \in OwnerNonces
    /\ owner.status \in Statuses
    /\ owner.bound \in {Absent} \cup Transcripts
    /\ owner.bindings \subseteq [transcript : Transcripts, priorStatus : Statuses]
    /\ owner.confirmed \in {Absent} \cup OwnerReveals
    /\ owner.addition \in {Absent} \cup owner.bindings
    /\ owner.published \in {Absent} \cup {Package(OwnerKey, d) : d \in DeviceKeys}
    /\ joiner.code \in {Absent} \cup
        [key : OwnerKeys, commitment : {Absent} \cup {Commit(n) : n \in Nonces}]
    /\ joiner.nb \in {Absent} \cup JoinerNonces
    /\ joiner.shown \in {Absent} \cup Transcripts
    /\ joiner.decision \in {"pending", "confirmed", "rejected"}
    /\ joiner.pinned \in {Absent} \cup OwnerKeys
    /\ joiner.accepted \in {Absent} \cup {Package(o, JoinerKey) : o \in OwnerKeys}
    /\ comparison.lucky \in {Absent} \cup (Transcripts \X Transcripts)
    /\ comparison.luckyCount = IF comparison.lucky = Absent THEN 0 ELSE 1
    /\ comparison.ground \in {Absent} \cup (Transcripts \X Transcripts)

LuckyForConfirmedPair ==
    /\ comparison.luckyCount = 1
    /\ comparison.lucky = <<owner.confirmed, joiner.shown>>

AddedDeviceConfirmed ==
    owner.addition # Absent =>
        LuckyForConfirmedPair \/
        (/\ joiner.decision = "confirmed"
         /\ owner.addition.transcript = joiner.shown
         /\ owner.addition.transcript[2] = JoinerKey)

PinnedOwnerConfirmed ==
    joiner.pinned # Absent =>
        LuckyForConfirmedPair \/
        (/\ joiner.pinned = OwnerKey
         /\ owner.confirmed = joiner.shown)

SingleDeviceBinding ==
    Cardinality({t[2] : t \in OwnerReveals}) <= 1

NoTrustBeforeBothConfirmations ==
    (owner.addition # Absent \/ owner.published # Absent \/ joiner.pinned # Absent)
        => BothConfirmed

InviteActiveAtMutation ==
    /\ \A b \in owner.bindings: b.priorStatus = "open"
    /\ owner.addition # Absent => owner.addition.priorStatus = "open"

\* Expected violation witnesses the genuine package being read after pairing.
NoHonestCompletion ==
    ~( /\ owner.status = "used"
       /\ owner.published = Package(OwnerKey, JoinerKey)
       /\ joiner.accepted = owner.published
       /\ comparison.luckyCount = 0
       /\ comparison.ground = Absent )
====
