------------------------ MODULE PolicyLifecycleAndExecution ------------------------
EXTENDS Naturals, Sequences, FiniteSets

Secrets == {"S1", "S2"}
Profiles == {"dev", "prod"}
Kinds == {"argv", "shell"}
NoExec == [kind |-> "none", hadExtraArgs |-> FALSE, injected |-> {},
           aclAllowed |-> FALSE, wasApproved |-> FALSE, digestAtExec |-> 0]

\* Model bounded source digest versions to keep the state space finite and exhaustive.
MaxDigest == 4

VARIABLES kind, allowExtraArgs, grantedSecrets, sourceDigest, approvedDigest,
          vaultUnlocked, keychainAccessible, profiles, profileKeys,
          lastInteractive, lastNoPrompt, executed

vars == <<kind, allowExtraArgs, grantedSecrets, sourceDigest, approvedDigest,
          vaultUnlocked, keychainAccessible, profiles, profileKeys,
          lastInteractive, lastNoPrompt, executed>>

Init ==
    /\ kind = "argv"
    /\ allowExtraArgs = FALSE
    /\ grantedSecrets = {}
    /\ sourceDigest = 1
    /\ approvedDigest = 0
    /\ vaultUnlocked = FALSE
    /\ keychainAccessible = TRUE
    /\ profiles = {"dev"}
    /\ profileKeys = {"dev"}
    /\ lastInteractive = FALSE
    /\ lastNoPrompt = FALSE
    /\ executed = NoExec

NextDigest == IF sourceDigest < MaxDigest THEN sourceDigest + 1 ELSE sourceDigest

CanApprove(interactive, noPrompt) == interactive /\ ~noPrompt

\* Author or replace a command policy. Shell policies can never enable allowExtraArgs.
AuthorPolicy(newKind, newAllowExtra, interactive, noPrompt) ==
    /\ ~(newKind = "shell" /\ newAllowExtra)
    /\ sourceDigest < MaxDigest
    /\ kind' = newKind
    /\ allowExtraArgs' = newAllowExtra
    /\ sourceDigest' = NextDigest
    /\ approvedDigest' = IF CanApprove(interactive, noPrompt) THEN NextDigest ELSE approvedDigest
    /\ lastInteractive' = interactive
    /\ lastNoPrompt' = noPrompt
    /\ executed' = NoExec
    /\ UNCHANGED <<grantedSecrets, vaultUnlocked, keychainAccessible, profiles, profileKeys>>

\* Grant a secret to the policy (policy allow / policy require).
GrantSecret(s, interactive, noPrompt) ==
    /\ s \in Secrets \ grantedSecrets
    /\ sourceDigest < MaxDigest
    /\ grantedSecrets' = grantedSecrets \cup {s}
    /\ sourceDigest' = NextDigest
    /\ approvedDigest' = IF CanApprove(interactive, noPrompt) THEN NextDigest ELSE approvedDigest
    /\ lastInteractive' = interactive
    /\ lastNoPrompt' = noPrompt
    /\ executed' = NoExec
    /\ UNCHANGED <<kind, allowExtraArgs, vaultUnlocked, keychainAccessible, profiles, profileKeys>>

\* Remove a secret from the policy (policy remove / policy revoke).
RemoveSecret(s, interactive, noPrompt) ==
    /\ s \in grantedSecrets
    /\ sourceDigest < MaxDigest
    /\ grantedSecrets' = grantedSecrets \ {s}
    /\ sourceDigest' = NextDigest
    /\ approvedDigest' = IF CanApprove(interactive, noPrompt) THEN NextDigest ELSE approvedDigest
    /\ lastInteractive' = interactive
    /\ lastNoPrompt' = noPrompt
    /\ executed' = NoExec
    /\ UNCHANGED <<kind, allowExtraArgs, vaultUnlocked, keychainAccessible, profiles, profileKeys>>

\* Explicit interactive approval (locket policy refresh).
RefreshApproval(interactive, noPrompt) ==
    /\ CanApprove(interactive, noPrompt)
    /\ approvedDigest # sourceDigest
    /\ approvedDigest' = sourceDigest
    /\ lastInteractive' = interactive
    /\ lastNoPrompt' = noPrompt
    /\ executed' = NoExec
    /\ UNCHANGED <<kind, allowExtraArgs, grantedSecrets, sourceDigest,
                   vaultUnlocked, keychainAccessible, profiles, profileKeys>>

\* Execute the saved policy with or without trailing extra arguments.
\* Extra arguments require argv + allowExtraArgs, current approval, unlocked vault,
\* and secret ACL acceptance evaluated on the FULL argv (prefix + extra args).
ExecutePolicy(hasExtraArgs, fullArgvAclOk) ==
    /\ approvedDigest = sourceDigest
    /\ vaultUnlocked
    /\ (~hasExtraArgs \/ (kind = "argv" /\ allowExtraArgs))
    /\ fullArgvAclOk
    /\ executed' = [kind |-> kind,
                    hadExtraArgs |-> hasExtraArgs,
                    injected |-> grantedSecrets,
                    aclAllowed |-> fullArgvAclOk,
                    wasApproved |-> (approvedDigest = sourceDigest),
                    digestAtExec |-> sourceDigest]
    /\ UNCHANGED <<kind, allowExtraArgs, grantedSecrets, sourceDigest, approvedDigest,
                   vaultUnlocked, keychainAccessible, profiles, profileKeys,
                   lastInteractive, lastNoPrompt>>

\* Atomic profile creation: verifies key access BEFORE inserting the profile row.
\* If keychain is inaccessible, fails closed with no SQLite mutation.
CreateProfile(p) ==
    /\ p \in Profiles \ profiles
    /\ IF keychainAccessible THEN
           /\ profiles' = profiles \cup {p}
           /\ profileKeys' = profileKeys \cup {p}
       ELSE
           /\ UNCHANGED <<profiles, profileKeys>>
    /\ executed' = NoExec
    /\ UNCHANGED <<kind, allowExtraArgs, grantedSecrets, sourceDigest, approvedDigest,
                   vaultUnlocked, keychainAccessible, lastInteractive, lastNoPrompt>>

ToggleVaultLock ==
    /\ vaultUnlocked' = ~vaultUnlocked
    /\ executed' = NoExec
    /\ UNCHANGED <<kind, allowExtraArgs, grantedSecrets, sourceDigest, approvedDigest,
                   keychainAccessible, profiles, profileKeys, lastInteractive, lastNoPrompt>>

ToggleKeychain ==
    /\ keychainAccessible' = ~keychainAccessible
    /\ executed' = NoExec
    /\ UNCHANGED <<kind, allowExtraArgs, grantedSecrets, sourceDigest, approvedDigest,
                   vaultUnlocked, profiles, profileKeys, lastInteractive, lastNoPrompt>>

Next ==
    \/ \E k \in Kinds, extra, inter, np \in BOOLEAN : AuthorPolicy(k, extra, inter, np)
    \/ \E s \in Secrets, inter, np \in BOOLEAN : GrantSecret(s, inter, np) \/ RemoveSecret(s, inter, np)
    \/ \E inter, np \in BOOLEAN : RefreshApproval(inter, np)
    \/ \E extra, aclOk \in BOOLEAN : ExecutePolicy(extra, aclOk)
    \/ \E p \in Profiles : CreateProfile(p)
    \/ ToggleVaultLock
    \/ ToggleKeychain

Spec == Init /\ [][Next]_vars

TypeInvariant ==
    /\ kind \in Kinds
    /\ allowExtraArgs \in BOOLEAN
    /\ grantedSecrets \subseteq Secrets
    /\ sourceDigest \in 1..MaxDigest
    /\ approvedDigest \in 0..MaxDigest
    /\ vaultUnlocked \in BOOLEAN
    /\ keychainAccessible \in BOOLEAN
    /\ profiles \subseteq Profiles
    /\ profileKeys \subseteq Profiles
    /\ lastInteractive \in BOOLEAN
    /\ lastNoPrompt \in BOOLEAN
    /\ executed \in [kind : Kinds \cup {"none"}, hadExtraArgs : BOOLEAN,
                     injected : SUBSET Secrets, aclAllowed : BOOLEAN,
                     wasApproved : BOOLEAN, digestAtExec : 0..MaxDigest]

ShellNeverAllowsExtraArgs ==
    kind = "shell" => ~allowExtraArgs

ExecutionRequiresApprovalAndUnlock ==
    executed # NoExec =>
        /\ executed.wasApproved
        /\ executed.digestAtExec = approvedDigest
        /\ executed.digestAtExec = sourceDigest
        /\ vaultUnlocked

ExtraArgsRequiresArgvOptIn ==
    (executed # NoExec /\ executed.hadExtraArgs) =>
        (executed.kind = "argv" /\ allowExtraArgs)

ExecutionEnforcesFullArgvAcl ==
    executed # NoExec => executed.aclAllowed

RemovedSecretNeverInjected ==
    executed # NoExec => executed.injected \subseteq grantedSecrets

NoKeylessOrphanProfiles ==
    profiles \subseteq profileKeys

NonInteractiveApprovalAction ==
    (approvedDigest' # approvedDigest) => (lastInteractive' /\ ~lastNoPrompt')

NonInteractiveNeverApproves == [][NonInteractiveApprovalAction]_vars

=============================================================================
