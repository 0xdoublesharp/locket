#!/usr/bin/env bash
set -euo pipefail

die() {
    printf 'formal-check: %s\n' "$*" >&2
    exit 1
}

root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
scratch=/Volumes/Scratch
if mount | awk -v path="$scratch" '$2 == "on" && $3 == path { found = 1 } END { exit !found }'; then
    check_tmp="$scratch/locket/tmp"
    if [[ ${TMPDIR:-} == "$check_tmp/"* ]]; then
        check_tmp="$TMPDIR"
    fi
elif [[ ${CI:-} == true ]] || [[ $(uname -s) == Linux && -n ${RUNNER_TEMP:-${TMPDIR:-}} ]]; then
    check_tmp="${RUNNER_TEMP:-${TMPDIR:-/tmp}}/locket-check"
else
    die "$scratch is not mounted"
fi
mkdir -p -- "$check_tmp"
work=$(mktemp -d "$check_tmp/formal-check.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
export TMPDIR="$work"

jar=${TLA2TOOLS_JAR:-"$HOME/.local/share/tla2tools/tla2tools.jar"}
[[ -f "$jar" && -r "$jar" ]] || die "TLA+ tools jar unavailable at $jar"
jar=$(cd -- "$(dirname -- "$jar")" && pwd -P)/$(basename -- "$jar")

java_bin=
if [[ -n "${JAVA:-}" ]]; then
    java_bin=$(command -v "$JAVA") || die "JAVA executable unavailable at $JAVA"
    "$java_bin" -version >/dev/null 2>&1 || die "JAVA does not start a JVM at $java_bin"
else
    for candidate in java /opt/homebrew/opt/openjdk/bin/java /opt/homebrew/opt/openjdk@21/bin/java; do
        if java_bin=$(command -v "$candidate") && "$java_bin" -version >/dev/null 2>&1; then
            break
        fi
        java_bin=
    done
    [[ -n "$java_bin" ]] || die "Java unavailable. Set JAVA to an installed JVM."
fi
java_bin=$(cd -- "$(dirname -- "$java_bin")" && pwd -P)/$(basename -- "$java_bin")

if [[ -d "$HOME/.elan/bin" ]]; then
    export PATH="$HOME/.elan/bin:$PATH"
fi
command -v lake >/dev/null || die "Lake unavailable. Install the pinned Lean toolchain."

scan_status=0
LC_ALL=C grep -RnE --include='*.lean' --exclude-dir=.lake \
    '(^|[^[:alnum:]_])(sorry|admit|axiom|axioms)([^[:alnum:]_]|$)' \
    "$root/formal/lean" >&2 || scan_status=$?
case "$scan_status" in
    0) die "found a forbidden Lean proof placeholder or axiom declaration" ;;
    1) ;;
    *) die "could not scan Lean sources" ;;
esac

# Checks a model against its own configuration, or against the named one.
check_model() {
    local model=$1 config=${2:-$1}
    local log="$work/$config.log"
    local workers=${COMPUTE_JOBS:-2}
    printf 'Checking %s with TLC\n' "$config"
    cp -- "$root/formal/tla/$model.tla" "$root/formal/tla/$config.cfg" "$work/"
    if ! (
        cd -- "$work"
        "$java_bin" -Xmx512m -XX:+UseParallelGC -Djava.io.tmpdir="$work" \
            -cp "$jar" tlc2.TLC -deadlock -workers "$workers" -metadir "$work/$config-states" \
            -config "$config.cfg" "$model.tla"
    ) >"$log" 2>&1; then
        cat -- "$log" >&2
        die "$config failed"
    fi
    local counts
    counts=$(awk '/^[0-9]+ states generated, .*distinct states found, 0 states left on queue/ {
        print $1 " generated, " $4 " distinct"
    }' "$log")
    if [[ -z "$counts" ]] || ! grep -Fq 'No error has been found' "$log"; then
        cat -- "$log" >&2
        die "$config did not report an exhaustive pass"
    fi
    if grep -Eiq '(^|[[:space:]])warning:' "$log"; then
        cat -- "$log" >&2
        die "$config emitted a TLC warning"
    fi
    printf '  %s states, 0 errors, 0 warnings\n' "$counts"
}

# A negative canary must report exactly the named invariant violation. TLC
# exits nonzero on parse errors too, so the exit status alone does not count.
check_violation() {
    local model=$1 config=$2 invariant=$3
    local dir="$work/$config" log="$work/$config.log"
    printf 'Checking %s with TLC (expects %s to fail)\n' "$config" "$invariant"
    mkdir -- "$dir"
    cp -- "$root/formal/tla/$model.tla" "$root/formal/tla/$config.cfg" "$dir/"
    # One worker keeps the breadth-first counterexample deterministic.
    if (
        cd -- "$dir"
        "$java_bin" -Xmx512m -XX:+UseParallelGC -Djava.io.tmpdir="$work" \
            -cp "$jar" tlc2.TLC -deadlock -workers 1 -metadir "$dir/states" \
            -config "$config.cfg" "$model.tla"
    ) >"$log" 2>&1 ||
        ! grep -Fxq "Error: Invariant $invariant is violated." "$log" ||
        grep -Fq 'No error has been found' "$log" ||
        grep -Eiq '(^|[[:space:]])warning:' "$log"; then
        cat -- "$log" >&2
        die "$config did not report the expected $invariant violation"
    fi
    printf '  TLC found the expected %s counterexample\n' "$invariant"
}

check_model AgentUnlockGrantLifecycle
check_violation AgentUnlockGrantLifecycle AgentUnlockGrantLifecycleMovingHardDeadline HardDeadlineImmutable
check_model AgentAuthzProtocol
check_model SecretLifecycleAuditChain
check_model EgressProxyAndRedaction
check_model TeamSyncAndAuditWitness
check_model TeamPairing
check_model TeamPairing TeamPairingContext
check_model TeamPairing TeamPairingReplay
check_model TeamPairing TeamPairingTiming
check_violation TeamPairing TeamPairingReachable NoHonestCompletion
check_violation TeamPairing TeamPairingLateReachable NoLateCompletion
check_violation TeamPairing TeamPairingCutoffReachable NoCutoffReachable
check_violation TeamPairing TeamPairingCarelessReachable NoCarelessCompletion
check_violation TeamPairing TeamPairingCollisionReachable NoCollisionCompletion
check_violation TeamPairing TeamPairingNoCommitment AddedDeviceConfirmed
check_violation TeamPairing TeamPairingNonceOnlyCommitment CopiedCommitmentBindsContext
check_violation TeamPairing TeamPairingMultipleRequests SingleDeviceBinding
check_violation TeamPairing TeamPairingSameDeviceRebind SingleDeviceBinding
check_violation TeamPairing TeamPairingResumeReplacement AddedDeviceConfirmed
check_violation TeamPairing TeamPairingLocalConfirmation TrustRequiresApprovalEvidence
check_violation TeamPairing TeamPairingWrongConfirmationHash TrustRequiresApprovalEvidence
check_violation TeamPairing TeamPairingSplitFinalize InviteActiveAtMutation
check_violation TeamPairing TeamPairingSplitFinalizeExpiry InviteNotExpiredAtMutation
check_violation TeamPairing TeamPairingPinWithoutApproval PinnedOwnerConfirmed
check_model BackupAndRecoveryLifecycle
check_model SharedVaultIsolation
check_model SharedSecretLinks
check_model AgentDaemonLifecycle
check_model McpAndDesktopBoundary
check_model PolicyLifecycleAndExecution
check_model MasterKeyWrapping
# Without the cross-process lock, a stale whole-file write drops another
# process's wrapped entry and leaves a new vault without a usable key.
check_violation MasterKeyWrapping MasterKeyWrappingUnlocked KeyRecoverable
check_model RunSupervision
check_model FleetBatch
# A source change or unlink failure after the ENV_ARCHIVE row is rolled back.
check_model FleetBatch FleetBatchArchiveRow
check_violation RunSupervision RunSupervisionNoCatch ExactlyOneRow
check_violation RunSupervision RunSupervisionGracefulRace EarlyInterruptNeverVerified
check_violation RunSupervision RunSupervisionNoAncestorRule OutsideInterruptReachesChild

# Build the exact sources in the temporary directory to keep Lake's artifacts out of the checkout.
lean_project="$work/formal/lean"
mkdir -p -- "$lean_project"
cp -R -- "$root/formal/lean/"{lean-toolchain,lakefile.toml,LocketProofs.lean,LocketProofs} "$lean_project/"
printf 'Building Lean proofs\n'
(
    cd -- "$lean_project"
    lake --no-cache --wfail build
)
printf 'Formal checks passed for all nineteen TLC model configurations, twenty expected violations, and all sixteen Lean modules.\n'
