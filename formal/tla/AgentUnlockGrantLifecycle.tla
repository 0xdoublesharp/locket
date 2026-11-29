----------------------- MODULE AgentUnlockGrantLifecycle -----------------------
EXTENDS Integers, FiniteSets, TLC

CONSTANTS Projects, Horizon, TTLs, IdleTimeout, MoveHardDeadlineOnDelivery

Profiles == {"normal", "dangerous"}
Actions == {"resolve", "prepare"}
Time == 0..Horizon
Deadlines == 0..(Horizon + 1)
SecretCounts == 0..1

VARIABLES now, hardDeadlines, originalCaps, lastDelivery, sessionBlocked, grants, ideSessions, badAccess, badGrant

vars == <<now, hardDeadlines, originalCaps, lastDelivery, sessionBlocked, grants, ideSessions, badAccess, badGrant>>

Init ==
    /\ now = 0
    /\ hardDeadlines = [p \in Projects |-> 0]
    /\ originalCaps = hardDeadlines
    /\ lastDelivery = [p \in Projects |-> 0]
    /\ sessionBlocked = FALSE
    /\ grants = {}
    /\ ideSessions = {}
    /\ badAccess = FALSE
    /\ badGrant = FALSE

Deadline(ttl) == IF now + ttl <= Horizon THEN now + ttl ELSE Horizon + 1
Minimum(a, b) == IF a < b THEN a ELSE b
EffectiveDeadline(hard, delivered) == Minimum(hard, delivered + IdleTimeout)
keys == [p \in Projects |-> EffectiveDeadline(hardDeadlines[p], lastDelivery[p])]
KeyLive(p) == keys[p] > now

Symmetry == Permutations(Projects)
ToOtherProjects(entries, p) == {e \in entries : e.project # p}

Unlock(S, ttl) ==
    /\ ~sessionBlocked
    /\ S # {}
    /\ hardDeadlines' = [p \in Projects |-> IF p \in S THEN Deadline(ttl) ELSE hardDeadlines[p]]
    /\ originalCaps' = [p \in Projects |-> IF p \in S THEN Deadline(ttl) ELSE originalCaps[p]]
    /\ lastDelivery' = [p \in Projects |-> IF p \in S THEN now ELSE lastDelivery[p]]
    /\ UNCHANGED <<now, sessionBlocked, grants, ideSessions, badAccess, badGrant>>

UnlockBatch(S, ttl) ==
    /\ Cardinality(S) >= 2
    /\ Unlock(S, ttl)

LockProject(p) ==
    /\ hardDeadlines' = [hardDeadlines EXCEPT ![p] = 0]
    /\ originalCaps' = [originalCaps EXCEPT ![p] = 0]
    /\ lastDelivery' = [lastDelivery EXCEPT ![p] = 0]
    /\ grants' = ToOtherProjects(grants, p)
    /\ ideSessions' = ToOtherProjects(ideSessions, p)
    /\ UNCHANGED <<now, sessionBlocked, badAccess, badGrant>>

SessionLockOrSleep ==
    /\ sessionBlocked' = TRUE
    /\ hardDeadlines' = [p \in Projects |-> 0]
    /\ originalCaps' = hardDeadlines'
    /\ lastDelivery' = [p \in Projects |-> 0]
    /\ grants' = {}
    /\ ideSessions' = {}
    /\ UNCHANGED <<now,
                   badAccess, badGrant>>

Resume ==
    /\ sessionBlocked
    /\ sessionBlocked' = FALSE
    /\ UNCHANGED <<now, hardDeadlines, originalCaps, lastDelivery, grants, ideSessions, badAccess, badGrant>>

Tick ==
    /\ now < Horizon
    /\ now' = now + 1
    /\ LET live == {p \in Projects : keys[p] > now'} IN
       /\ hardDeadlines' = [p \in Projects |-> IF p \in live THEN hardDeadlines[p] ELSE 0]
       /\ originalCaps' = [p \in Projects |-> IF p \in live THEN originalCaps[p] ELSE 0]
       /\ lastDelivery' = [p \in Projects |-> IF p \in live THEN lastDelivery[p] ELSE 0]
    /\ grants' = {g \in grants : keys'[g.project] # 0}
    /\ ideSessions' = {s \in ideSessions : keys'[s.project] # 0}
    /\ UNCHANGED <<sessionBlocked,
                   badAccess, badGrant>>

IssueGrant(p, profile, action, ttl, confirmed) ==
    /\ KeyLive(p)
    /\ ~sessionBlocked
    /\ profile # "dangerous" \/ confirmed
    /\ grants' = {[project |-> p, profile |-> profile, action |-> action,
                    deadline |-> Deadline(ttl), confirmed |-> (profile = "dangerous" /\ confirmed)]}
    /\ UNCHANGED <<now, hardDeadlines, originalCaps, lastDelivery, sessionBlocked, ideSessions, badAccess, badGrant>>

\* Resolve may use an existing PrepareExec grant within its execution context.
AllowedGrantActions(request) ==
    IF request = "resolve" THEN Actions ELSE {"prepare"}

GrantAllows(g, p, profile, request, bindingMatches) ==
    /\ KeyLive(p)
    /\ now < g.deadline
    /\ g.project = p
    /\ g.profile = profile
    /\ g.action \in AllowedGrantActions(request)
    /\ bindingMatches

Delivered(p, profile, request, bindingMatches, count) ==
    /\ count > 0
    /\ request = "resolve"
    /\ \E g \in grants : GrantAllows(g, p, profile, request, bindingMatches)

UseGrant(p, profile, request, bindingMatches, count) ==
    /\ badGrant' = badGrant \/
         (\E g \in grants :
            /\ GrantAllows(g, p, profile, request, bindingMatches)
            /\ ~(/\ g.project = p /\ g.profile = profile /\ now < g.deadline
                 /\ (g.action = request \/ (request = "resolve" /\ g.action = "prepare"))
                 /\ bindingMatches /\ (profile = "normal" \/ g.confirmed)))
    /\ badAccess' = badAccess \/
         (~KeyLive(p) /\ (\E g \in grants : GrantAllows(g, p, profile, request, bindingMatches)))
    /\ LET delivered == Delivered(p, profile, request, bindingMatches, count) IN
       /\ lastDelivery' = IF delivered THEN [lastDelivery EXCEPT ![p] = now] ELSE lastDelivery
       /\ hardDeadlines' = IF delivered /\ MoveHardDeadlineOnDelivery
                            THEN [hardDeadlines EXCEPT ![p] = @ + 1]
                            ELSE hardDeadlines
    /\ UNCHANGED <<now, originalCaps, sessionBlocked, grants, ideSessions>>

RevokeGrant ==
    /\ grants' = {}
    /\ UNCHANGED <<now, hardDeadlines, originalCaps, lastDelivery, sessionBlocked, ideSessions, badAccess, badGrant>>

RegisterIdeSession(p, profile, count, ttl) ==
    /\ KeyLive(p)
    /\ ~sessionBlocked
    /\ ideSessions' = {[project |-> p, profile |-> profile, secretCount |-> count,
                         deadline |-> Deadline(ttl)]}
    /\ UNCHANGED <<now, hardDeadlines, originalCaps, lastDelivery, sessionBlocked, grants, badAccess, badGrant>>

IdeAllows(s, p, profile) ==
    /\ KeyLive(p)
    /\ s.project = p
    /\ s.profile = profile
    /\ s.secretCount > 0
    /\ now < s.deadline

UseIdeSession(p, profile) ==
    /\ badAccess' = badAccess \/
         (~KeyLive(p) /\ (\E s \in ideSessions : IdeAllows(s, p, profile)))
    /\ UNCHANGED <<now, hardDeadlines, originalCaps, lastDelivery, sessionBlocked, grants, ideSessions, badGrant>>

Next ==
    \/ SessionLockOrSleep \/ Resume \/ Tick \/ RevokeGrant
    \/ \E S \in SUBSET Projects, ttl \in TTLs : UnlockBatch(S, ttl)
    \/ \E p \in Projects :
         \/ LockProject(p)
         \/ \E ttl \in TTLs :
              \/ Unlock({p}, ttl)
              \/ \E profile \in Profiles :
                   \/ \E action \in Actions, confirmed \in BOOLEAN :
                        IssueGrant(p, profile, action, ttl, confirmed)
                   \/ \E count \in SecretCounts : RegisterIdeSession(p, profile, count, ttl)
         \/ \E profile \in Profiles :
              \/ \E action \in Actions, bindingMatches \in BOOLEAN, count \in SecretCounts :
                   UseGrant(p, profile, action, bindingMatches, count)
              \/ UseIdeSession(p, profile)

Spec == Init /\ [][Next]_vars

TypeInvariant ==
    /\ now \in Time
    /\ hardDeadlines \in [Projects -> Deadlines]
    /\ originalCaps \in [Projects -> Deadlines]
    /\ lastDelivery \in [Projects -> Time]
    /\ sessionBlocked \in BOOLEAN
    /\ grants \subseteq [project : Projects, profile : Profiles, action : Actions,
                          deadline : Deadlines, confirmed : BOOLEAN]
    /\ Cardinality(grants) <= 1
    /\ ideSessions \subseteq [project : Projects, profile : Profiles,
                               secretCount : SecretCounts, deadline : Deadlines]
    /\ Cardinality(ideSessions) <= 1
    /\ badAccess \in BOOLEAN
    /\ badGrant \in BOOLEAN

LockedProjectFailClosed ==
    /\ ~badAccess
    /\ \A p \in Projects :
         /\ sessionBlocked => keys[p] = 0
         /\ keys[p] = 0 \/ keys[p] > now
         /\ keys[p] = 0 =>
              /\ \A g \in grants : g.project # p
              /\ \A s \in ideSessions : s.project # p

HardDeadlineImmutable ==
    /\ hardDeadlines = originalCaps
    /\ \A p \in Projects : hardDeadlines[p] = 0 \/ now < originalCaps[p]

GrantsRequireUnlock ==
    /\ \A g \in grants : KeyLive(g.project)
    /\ \A s \in ideSessions : KeyLive(s.project)

CanDeliver(p) ==
    \E profile \in Profiles :
        Delivered(p, profile, "resolve", TRUE, 1)

RenewalStep ==
    \A p \in Projects :
        (lastDelivery'[p] > lastDelivery[p]) =>
            \/ \E S \in SUBSET Projects, ttl \in TTLs : p \in S /\ Unlock(S, ttl)
            \/ CanDeliver(p)

NoRenewalWithoutDelivery == [][RenewalStep]_vars

GrantScopeAndDangerousGating ==
    /\ ~badGrant
    /\ \A g \in grants : g.profile = "dangerous" => g.confirmed

=============================================================================
