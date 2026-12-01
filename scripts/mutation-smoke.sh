#!/usr/bin/env bash
set -euo pipefail

# mutation-smoke.sh - run cargo-mutants over the security-critical *areas*
# called out in docs/specs/testing.md:43 and docs/specs/engineering.md:34.
#
# Usage: scripts/mutation-smoke.sh [area ...] [-- cargo-mutants args ...]
#
# With no arguments every area runs. MUTATION_AREAS=a,b selects areas the
# same way. Arguments after `--` go to every cargo-mutants run, for example
# `-- --iterate` to retest only what an earlier run in the same
# MUTATION_OUT_DIR did not catch. Every selected area runs even when an earlier one has missed
# mutants; the script exits with the first nonzero cargo-mutants status.
#
# The spec requires mutation coverage on policy evaluation, env merge, typed
# error mapping, and authorization boundaries before public release. Running
# `cargo mutants --package <crate>` over whole crates dilutes mutant density
# and skips locket-cli env-merge / error-mapping code that lives outside the
# security-critical libraries.
#
# Instead this script drives cargo-mutants per *area* using --file glob
# filters. Each area is a logical concern that may span multiple crates:
#
#   policy_evaluation  - crates/locket-core/src/policy/**.rs
#                        crates/locket-agent/src/handlers/policies.rs
#   env_merge          - crates/locket-cli/src/commands/exec/run.rs
#                        crates/locket-agent/src/handlers/prepare_exec.rs
#   typed_error_map    - crates/locket-core/src/error.rs
#                        crates/locket-cli/src/runtime/error.rs (error -> exit code)
#   authz_boundaries   - crates/locket-agent/src/state/grant.rs
#                        crates/locket-agent/src/team_sync/pairing/owner.rs (join approval)
#                        crates/locket-core/src/formats/team_join.rs (pairing signatures)
#   key_wrapping       - crates/locket-platform/src/storage/master_key.rs
#                        crates/locket-platform/src/storage/keychain_access.rs
#   fleet_readiness    - crates/locket-cli/src/commands/project/status.rs
#                        (archive readiness and fleet state order)
#   run_supervision    - crates/locket-cli/src/commands/exec/child_signals.rs
#                        (signal queue, stale-signal window, exit emulation)
#
# Each mutant build needs a target directory of its own. A cargo proxy that
# routes every build into one shared directory (cargo-steward's, for
# example) would make all jobs build into the same place and invalidate the
# results, so the script drops such proxies from PATH, runs the real cargo,
# and unsets CARGO_TARGET_DIR. cargo-mutants then builds each job inside its
# own copy of the tree under the scratch output directory.
#
# Environment:
#   MUTATION_AREAS     comma-separated areas (default: all, or the arguments)
#   MUTATION_OUT_DIR   output root (default: /Volumes/Scratch/locket/mutants/<run>
#                      when /Volumes/Scratch exists, else $TMPDIR/locket-mutants/<run>)
#   MUTATION_TMPDIR    where mutant copies and test temp files go (default:
#                      /Volumes/Scratch/locket/mt/<pid> when present, else $TMPDIR)
#   MUTATION_JOBS      parallel mutant jobs (default: a third of the job budget)
#   MUTATION_TIMEOUT   per-command timeout in seconds (default: cargo-mutants
#                      sets it from the baseline run)
#   MUTATION_CARGO     the real cargo to use (default: first non-proxy cargo on PATH)
#   CARGO_JOBS / COMPUTE_JOBS  total job budget (default: online CPUs)
#   CARGO_MUTANTS      command that replaces `<cargo> mutants` (tests use this)
#   OFFLINE=1          pass --offline to every cargo command (default)
#   STRICT=1           fail when cargo-mutants is not installed
#
# The fallback path (cargo-mutants not installed) still runs `cargo test` per
# package so contributors without cargo-mutants get a meaningful smoke. The
# fallback packages include locket-cli (which owns env-merge + error mapping)
# in addition to the previous library set.

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${script_dir}/cargo-jobs.sh"
offline="${OFFLINE:-1}"
strict="${STRICT:-0}"

# Areas mapped to --file glob filters. Globs are interpreted by cargo-mutants.
mutation_areas=(
  "policy_evaluation:crates/locket-core/src/policy/**/*.rs,crates/locket-agent/src/handlers/policies.rs"
  "env_merge:crates/locket-cli/src/commands/exec/run.rs,crates/locket-agent/src/handlers/prepare_exec.rs"
  "typed_error_map:crates/locket-core/src/error.rs,crates/locket-cli/src/runtime/error.rs"
  "authz_boundaries:crates/locket-agent/src/state/grant.rs,crates/locket-agent/src/team_sync/pairing/owner.rs,crates/locket-core/src/formats/team_join.rs"
  "key_wrapping:crates/locket-platform/src/storage/master_key.rs,crates/locket-platform/src/storage/keychain_access.rs"
  "fleet_readiness:crates/locket-cli/src/commands/project/status.rs"
  "run_supervision:crates/locket-cli/src/commands/exec/child_signals.rs"
)

# Fallback package set (cargo-mutants not installed). locket-cli is included
# so env-merge / error mapping coverage isn't silently skipped.
fallback_packages="${MUTATION_FALLBACK_PACKAGES:-locket-core locket-store locket-agent locket-exec locket-platform locket-cli}"

# Follows a symlink chain without GNU readlink -f.
resolve_link() {
  local path="$1" target hops=0
  while [[ -L "${path}" && "${hops}" -lt 40 ]]; do
    target="$(readlink "${path}")"
    [[ "${target}" == /* ]] || target="$(dirname "${path}")/${target}"
    path="${target}"
    hops=$((hops + 1))
  done
  printf '%s\n' "${path}"
}

# A cargo whose executable is cargo-steward routes builds into a shared
# target directory.
is_routing_cargo_proxy() {
  [[ -n "$1" && -x "$1" ]] || return 1
  [[ "$(basename "$(resolve_link "$1")")" == "cargo-steward" ]]
}

# PATH without directories whose `cargo` is a routing proxy.
path_without_cargo_proxies() {
  local entry kept=()
  local IFS=':'
  for entry in ${PATH}; do
    if [[ -n "${entry}" ]] && is_routing_cargo_proxy "${entry}/cargo"; then
      echo "mutation: dropping cargo proxy ${entry}/cargo from PATH" >&2
      continue
    fi
    kept+=("${entry}")
  done
  printf '%s\n' "${kept[*]-}"
}

select_areas() {
  local requested=() name entry found selected=()
  if [[ "$#" -gt 0 ]]; then
    requested=("$@")
  elif [[ -n "${MUTATION_AREAS:-}" ]]; then
    IFS=',' read -r -a requested <<<"${MUTATION_AREAS}"
  else
    printf '%s\n' "${mutation_areas[@]}"
    return
  fi
  for name in ${requested[@]+"${requested[@]}"}; do
    found=""
    for entry in "${mutation_areas[@]}"; do
      if [[ "${entry%%:*}" == "${name}" ]]; then
        found="${entry}"
      fi
    done
    if [[ -z "${found}" ]]; then
      echo "unknown mutation area: ${name}" >&2
      return 64
    fi
    selected+=("${found}")
  done
  printf '%s\n' ${selected[@]+"${selected[@]}"}
}

# Prints one area's outcome counts and the names of mutants that need a
# test, from cargo-mutants' per-outcome lists.
summarize_area() {
  local area="$1" results="$2/mutants.out" kind count
  [[ -d "${results}" ]] || return 0
  printf 'mutation summary: %s' "${area}"
  for kind in caught missed unviable timeout; do
    count=0
    if [[ -f "${results}/${kind}.txt" ]]; then
      count="$(grep -c . "${results}/${kind}.txt" || true)"
    fi
    printf ' %s=%s' "${kind}" "${count}"
  done
  printf '\n'
  for kind in missed timeout; do
    if [[ -s "${results}/${kind}.txt" ]]; then
      sed "s/^/mutation ${kind}: ${area}: /" "${results}/${kind}.txt"
    fi
  done
}

area_args=()
extra_args=()
while [[ "$#" -gt 0 ]]; do
  if [[ "$1" == "--" ]]; then
    shift
    extra_args=("$@")
    break
  fi
  area_args+=("$1")
  shift
done
selected_text="$(select_areas ${area_args[@]+"${area_args[@]}"})"
selected_areas=()
while IFS= read -r entry; do
  [[ -n "${entry}" ]] && selected_areas+=("${entry}")
done <<<"${selected_text}"
[[ "${#selected_areas[@]}" -gt 0 ]] || exit 64

mutants_cmd=()
if [[ -n "${CARGO_MUTANTS:-}" ]]; then
  read -r -a mutants_cmd <<<"${CARGO_MUTANTS}"
else
  PATH="$(path_without_cargo_proxies)"
  export PATH
  real_cargo="${MUTATION_CARGO:-}"
  if [[ -z "${real_cargo}" && -n "${CARGO:-}" ]] && ! is_routing_cargo_proxy "${CARGO}"; then
    real_cargo="${CARGO}"
  fi
  if [[ -z "${real_cargo}" ]]; then
    real_cargo="$(command -v cargo || true)"
  fi
  if [[ -z "${real_cargo}" ]] || is_routing_cargo_proxy "${real_cargo}"; then
    echo "mutation: no cargo outside the routing proxy; set MUTATION_CARGO" >&2
    exit 127
  fi
  export CARGO="${real_cargo}"
  mutants_cmd=("${real_cargo}" mutants)
fi

if [[ "${#mutants_cmd[@]}" -eq 0 ]] || ! "${mutants_cmd[@]}" --version >/dev/null 2>&1; then
  if [[ "${strict}" == "1" ]]; then
    echo "cargo-mutants is required for strict mutation gates" >&2
    exit 127
  fi
  offline_args=()
  if [[ "${offline}" == "1" ]]; then
    offline_args=(--offline)
  fi
  jobs="$(cargo_jobs)"
  echo "cargo-mutants is not installed; running focused package tests as a local smoke fallback" >&2
  for package in ${fallback_packages}; do
    "${CARGO:-cargo}" test -p "${package}" ${offline_args[@]+"${offline_args[@]}"} -j "${jobs}"
  done
  exit 0
fi

# A shared target directory is exactly what each mutant copy must not use.
unset CARGO_TARGET_DIR CARGO_BUILD_TARGET_DIR

budget="${CARGO_JOBS:-${COMPUTE_JOBS:-$(cargo_jobs)}}"
mutant_jobs="${MUTATION_JOBS:-$((budget / 3))}"
[[ "${mutant_jobs}" -ge 1 ]] || mutant_jobs=1
per_job=$((budget / mutant_jobs))
[[ "${per_job}" -ge 1 ]] || per_job=1
# Each concurrent build and test run gets its share of the budget, so the
# test suite's timing-sensitive cases are not starved.
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-${per_job}}"
export RUST_TEST_THREADS="${RUST_TEST_THREADS:-${per_job}}"

if [[ -n "${MUTATION_OUT_DIR:-}" ]]; then
  out_root="${MUTATION_OUT_DIR}"
elif [[ -d /Volumes/Scratch ]]; then
  out_root="/Volumes/Scratch/locket/mutants/run-$(date +%Y%m%d-%H%M%S)-$$"
else
  out_root="${TMPDIR:-/tmp}/locket-mutants/run-$(date +%Y%m%d-%H%M%S)-$$"
fi
# cargo-mutants copies the tree into TMPDIR, once per job, and the tests
# make their temporary homes there too. Keep it short: an agent socket under
# <TMPDIR>/.tmpXXXXXX/Library/Application Support/locket-dev/ must fit in
# sockaddr_un's 104 bytes, so a long TMPDIR fails the CLI tests unmutated.
if [[ -n "${MUTATION_TMPDIR:-}" ]]; then
  copy_root="${MUTATION_TMPDIR}"
elif [[ -d /Volumes/Scratch ]]; then
  copy_root="/Volumes/Scratch/locket/mt/$$"
  # cargo-mutants removes its copies; drop the per-run directory after it.
  trap 'rmdir "${copy_root}" 2>/dev/null || true' EXIT
else
  copy_root="${TMPDIR:-/tmp}"
fi
if [[ "${#copy_root}" -gt 40 ]]; then
  echo "mutation: warning: TMPDIR ${copy_root} is longer than 40 bytes; agent socket paths in the tests may not fit" >&2
fi
mkdir -p "${out_root}" "${copy_root}"
export TMPDIR="${copy_root}"

common_args=(--jobs "${mutant_jobs}" --no-shuffle --copy-target=false)
if [[ -n "${MUTATION_TIMEOUT:-}" ]]; then
  common_args+=(--timeout "${MUTATION_TIMEOUT}")
fi
if [[ "${offline}" == "1" ]]; then
  common_args+=(--cargo-arg=--offline)
fi

echo "mutation: output in ${out_root}, copies in ${copy_root} (${mutant_jobs} jobs, ${per_job} build/test threads each)"
status=0
for entry in "${selected_areas[@]}"; do
  area="${entry%%:*}"
  globs="${entry#*:}"
  file_args=()
  IFS=',' read -r -a file_list <<<"${globs}"
  for path in "${file_list[@]}"; do
    file_args+=(--file "${path}")
  done
  echo "mutation area: ${area} (${globs})"
  area_status=0
  "${mutants_cmd[@]}" \
    "${file_args[@]}" \
    "${common_args[@]}" \
    --output "${out_root}/${area}" \
    ${extra_args[@]+"${extra_args[@]}"} || area_status=$?
  summarize_area "${area}" "${out_root}/${area}"
  if [[ "${area_status}" -ne 0 && "${status}" -eq 0 ]]; then
    status="${area_status}"
  fi
done
exit "${status}"
