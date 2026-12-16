#!/usr/bin/env bash
#
# mayhem/test.sh — RUN this repo's OWN functional test suite (already built by mayhem/build.sh).
# exit 0 = pass. EDIT per repo. PATCH-grade oracle: after an agent patches the source, the grader
# rebuilds (build.sh) then runs this. DELETE this file if the repo has no meaningful tests.
#
# IMPORTANT:
#  * Must assert BEHAVIOR/OUTPUT, not just exit status. The oracle has to check asserted values /
#    golden-output diffs / known-answer results — so a PATCH that "fixes" a bug by making the program
#    exit(0) (or any no-op) FAILS here. Running inputs and checking only "exit 0 / didn't crash" is
#    NOT a functional test (it's trivially reward-hackable) — use the project's real assertion suite.
#  * Do NOT build here — mayhem/build.sh already compiled the test suite (with the project's normal
#    flags). This script only RUNS the pre-built tests and reports counts. If the test runner is
#    missing, that's a build.sh bug — fail loudly rather than silently rebuilding.
#  * REQUIRED OUTPUT — a CTRF (https://ctrf.io) summary so Mayhem/the PATCH grader reads the counts:
#      - writes a CTRF JSON report to ${CTRF_REPORT:-$SRC/ctrf-report.json}, and
#      - prints a one-line `CTRF {...}` marker to stdout (same JSON, compact).
#    Only `results.summary` (with tests/passed/failed/pending/skipped/other) is required.
#    Use the emit_ctrf helper below; it computes tests = passed+failed+skipped and sets the exit
#    code (0 iff failed==0). Map your framework's output to passed/failed/skipped.
set -uo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${MAYHEM_JOBS:=$(nproc)}"   # build parallelism; env-overridable, falls back to nproc (use -j"$MAYHEM_JOBS")
cd "$SRC"

# emit_ctrf <tool> <passed> <failed> [skipped] [pending] [other]
# Writes a CTRF report (file + stdout `CTRF {...}` marker) and returns non-zero iff failed>0.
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

# Upstream's own ztest suites for the fuzzed libraries (JSON, CoAP, HTTP header parsing), built by
# mayhem/build.sh for native_sim with normal flags. Each zephyr.exe runs its suites and exits; ztest
# prints one "SUITE PASS|FAIL - ...: pass = P, fail = F, skip = S" line per suite, whose counts are
# summed here, and "PROJECT EXECUTION SUCCESSFUL" only when every assertion held.
OUT="$SRC/build-mayhem"
passed=0 failed=0 skipped=0
for t in lib_json net_lib_coap net_lib_http_header_fields; do
  exe="$OUT/test-$t/zephyr/zephyr.exe"
  if [ ! -x "$exe" ]; then
    echo "missing $exe (mayhem/build.sh should have built it)" >&2
    failed=$((failed + 1)); continue
  fi
  log=$(timeout 600 "$exe" 2>&1); rc=$?
  printf '%s\n' "$log" | grep -E '^(SUITE|PROJECT|  - (PASS|FAIL))' || true
  suites=$(printf '%s\n' "$log" | grep -cE '^SUITE (PASS|FAIL)')
  if [ "$suites" -eq 0 ] || ! printf '%s\n' "$log" | grep -q 'PROJECT EXECUTION SUCCESSFUL' || [ "$rc" -ne 0 ]; then
    echo "test-$t: no successful ztest run (rc=$rc, suites=$suites)" >&2
    failed=$((failed + 1))
  fi
  while read -r p f s; do
    passed=$((passed + p)); failed=$((failed + f)); skipped=$((skipped + s))
  done < <(printf '%s\n' "$log" | sed -nE 's/^SUITE (PASS|FAIL) .*pass = ([0-9]+), fail = ([0-9]+), skip = ([0-9]+).*/\2 \3 \4/p')
done
emit_ctrf "ztest" "$passed" "$failed" "$skipped"
