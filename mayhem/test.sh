#!/usr/bin/env bash
#
# mayhem/test.sh — RUN parity-scale-codec's OWN test suite (already compiled by
# mayhem/build.sh via `cargo test --no-run -p parity-scale-codec` into
# $SRC/mayhem/test-target). This script only RUNS the prebuilt runners; it never
# compiles.
#
# WHAT it runs: the library's real behavioral/known-answer tests — the src/ unit
# tests (compact.rs, codec.rs, bit_vec.rs, encode_append.rs, depth_limit.rs, …) and
# the tests/ integration suites (mod.rs, max_encoded_len.rs, mem_tracking.rs,
# size_hint.rs, skip.rs, …). These assert CONCRETE encode/decode VALUES and
# round-trip identities, so a PATCH that neuters the codec to a no-op / exit(0)
# produces no "test result: ok. N passed" marker (or 0 passed) and FAILS here
# (anti-reward-hacking, SPEC §6.3).
#
# WHAT it deliberately SKIPS: the trybuild/clippy compile-output oracles
# (scale_codec_ui, max_encoded_len_ui, decode_with_mem_tracking_ui, clippy). Those
# assert EXACT rustc/clippy diagnostic text for a specific pinned toolchain, not
# codec behavior — under our pinned fuzzing nightly their golden .stderr drifts.
# They are NOT a behavioral oracle for the codec, so excluding them keeps the
# behavioral gate meaningful without making it a compiler-version test.
set -uo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${MAYHEM_JOBS:=$(nproc)}"
cd "$SRC"

# emit_ctrf <tool> <passed> <failed> [skipped] [pending] [other]
emit_ctrf() {
  local tool="$1" passed="$2" failed="$3" skipped="${4:-0}" pending="${5:-0}" other="${6:-0}"
  local tests=$(( passed + failed + skipped + pending + other ))
  cat > "${CTRF_REPORT:-$SRC/ctrf-report.json}" <<JSON
{
  "results": {
    "tool": { "name": "$tool" },
    "summary": {
      "tests": $tests,
      "passed": $passed,
      "failed": $failed,
      "pending": $pending,
      "skipped": $skipped,
      "other": $other
    }
  }
}
JSON
  printf 'CTRF {"results":{"tool":{"name":"%s"},"summary":{"tests":%d,"passed":%d,"failed":%d,"pending":%d,"skipped":%d,"other":%d}}}\n' \
    "$tool" "$tests" "$passed" "$failed" "$pending" "$skipped" "$other"
  [ "$failed" -eq 0 ]
}

TARGET_DIR="$SRC/mayhem/test-target"
DEPS="$TARGET_DIR/debug/deps"

if [ ! -d "$DEPS" ]; then
  echo "FATAL: no prebuilt test dir at $DEPS — build.sh should have produced it" >&2
  emit_ctrf "cargo-test" 0 1
  exit 1
fi

# Compile-output oracles to SKIP (toolchain-version tests, not codec behavior).
SKIP_RE='^(scale_codec_ui|max_encoded_len_ui|decode_with_mem_tracking_ui|clippy)-[0-9a-f]+$'

# Collect the prebuilt test runners. cargo names them <crate-or-testfile>-<hash>.
# The library unit tests are `parity_scale_codec-<hash>`; integration suites are
# `<testfilename>-<hash>` (e.g. mod-<hash>, max_encoded_len-<hash>).
mapfile -t RUNNERS < <(find "$DEPS" -maxdepth 1 -type f -executable 2>/dev/null | sort)
if [ "${#RUNNERS[@]}" -eq 0 ]; then
  echo "FATAL: no executables under $DEPS" >&2
  emit_ctrf "cargo-test" 0 1
  exit 1
fi

passed_total=0
failed_total=0
saw_marker=0

for runner in "${RUNNERS[@]}"; do
  base="$(basename "$runner")"
  # Only run things that look like a test runner (crate/testfile + hash). Skip
  # build-script binaries and the compile-output oracles.
  if [[ ! "$base" =~ ^[A-Za-z0-9_]+-[0-9a-f]{8,}$ ]]; then continue; fi
  if [[ "$base" =~ $SKIP_RE ]]; then
    echo "=== SKIP (compile-output oracle, not codec behavior): $base ==="
    continue
  fi
  echo "=== running $base ==="
  # Run from $SRC so any relative fixture paths resolve. Capture libtest summary.
  out="$("$runner" --test-threads="$MAYHEM_JOBS" 2>&1)" && rc=0 || rc=$?
  echo "$out"
  ran_marker=0
  while IFS= read -r line; do
    if [[ "$line" =~ test\ result:.*\ ([0-9]+)\ passed\;\ ([0-9]+)\ failed ]]; then
      passed_total=$(( passed_total + ${BASH_REMATCH[1]} ))
      failed_total=$(( failed_total + ${BASH_REMATCH[2]} ))
      saw_marker=1
      ran_marker=1
    fi
  done <<< "$out"
  # A runner that exits nonzero but printed no failure marker still counts as a failure.
  if [ "$rc" -ne 0 ] && [ "$ran_marker" -eq 0 ]; then
    echo "  (runner $base exited $rc with no test-result marker — counting as failure)" >&2
    failed_total=$(( failed_total + 1 ))
  fi
done

# No summary marker at all => the suite never ran (neutered/no-op) => FAIL.
if [ "$saw_marker" -eq 0 ]; then
  echo "FATAL: no libtest 'test result:' marker seen — suite did not run" >&2
  emit_ctrf "cargo-test" 0 1
  exit 1
fi
# Sanity floor: the behavioral suite must actually pass tests.
if [ "$passed_total" -eq 0 ]; then
  echo "FATAL: 0 tests passed — oracle would be vacuous" >&2
  emit_ctrf "cargo-test" 0 $(( failed_total > 0 ? failed_total : 1 ))
  exit 1
fi

emit_ctrf "cargo-test" "$passed_total" "$failed_total"
