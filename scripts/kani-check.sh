#!/usr/bin/env bash
set -euo pipefail

if (( $# > 1 )) || [[ ${1:-} != '' && $1 != --ci ]]; then
    printf 'usage: %s [--ci]\n' "$0" >&2
    exit 2
fi
mode=${1:-}

if ! command -v cargo-kani >/dev/null; then
    printf '%s\n' 'Kani is unavailable. Install it with cargo install --locked kani-verifier and run cargo kani setup.' >&2
    [[ ${STRICT:-0} != 1 ]]
    exit
fi

root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
scratch=/Volumes/Scratch
if mount | awk -v path="$scratch" '$2 == "on" && $3 == path { found = 1 } END { exit !found }'; then
    export TMPDIR="$scratch/locket/tmp"
elif [[ ${CI:-} == true ]] || [[ $(uname -s) == Linux && -n ${RUNNER_TEMP:-${TMPDIR:-}} ]]; then
    export TMPDIR="${RUNNER_TEMP:-${TMPDIR:-/tmp}}/locket-check"
else
    printf 'kani-check: %s is not mounted\n' "$scratch" >&2
    exit 1
fi
mkdir -p -- "$TMPDIR"
work=$(mktemp -d "$TMPDIR/kani.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

cd -- "$root"
# Kani's Cargo invocations inherit offline mode. Check the resolved lockfile
# first because cargo kani does not forward Cargo's --locked flag.
if [[ ${OFFLINE:-1} == 0 ]]; then
    export CARGO_NET_OFFLINE=false
else
    export CARGO_NET_OFFLINE=true
fi
cargo metadata --locked --format-version 1 >/dev/null
if [[ -n ${COMPUTE_JOBS:-} ]]; then
    export CARGO_BUILD_JOBS="$COMPUTE_JOBS"
fi
# Kani cannot verify the inline assembly used for CPU feature detection or
# all of the accelerated crypto intrinsics. Check the portable Rust backends.
export RUSTFLAGS="${RUSTFLAGS:+$RUSTFLAGS }--cfg=chacha20_backend=\"soft\" --cfg=poly1305_backend=\"soft\""
# Give each proof its own CBMC budget after compilation. Build each crate once.
harness_timeout="${KANI_HARNESS_TIMEOUT:-180}"
failures=0
run_package() {
    local pkg="$1"
    shift
    printf '==> Kani %s (timeout %ss per harness)\n' "$pkg" "$harness_timeout"
    cargo kani -Z stubbing -Z unstable-options -p "$pkg" --lib --target-dir "$work" \
        --harness-timeout "${harness_timeout}s" --output-format terse -j "${COMPUTE_JOBS:-1}" "$@" \
        || failures=$((failures + 1))
}

if [[ $mode == --ci ]]; then
    # The mandatory Miri job runs the exhaustive URI and ACL fixtures and the
    # fixed AEAD fixture. Keep the corresponding Kani harnesses in the full run.
    run_package locket-crypto --exact \
        --harness kani_proofs::embedded_nonce_and_ciphertext_require_exact_lengths \
        --harness kani_proofs::canonical_field_preserves_utf8_boundaries
    run_package locket-core --exact \
        --harness kani_proofs::bounded_secret_names_match_the_ascii_grammar \
        --harness kani_proofs::bounded_acl_matching_is_panic_free \
        --harness kani_proofs::bounded_prefix_policy_matches_iff_prefix_and_rejects_shell_extra_args
else
    run_package locket-crypto
    run_package locket-core
fi

if (( failures > 0 )); then
    printf 'kani-check: verification failed in %d package(s)\n' "$failures" >&2
    exit 1
fi
