#!/usr/bin/env bash
#
# mayhem/test.sh — RUN upstream's functional suite against what mayhem/build.sh built:
#  1) upstream's pgTAP suite (pgtap/**/*.pg, 544 files) the way tools/testers/pg_prove_tests.sh runs
#     it: a throwaway PostgreSQL 17 cluster (initdb + pg_ctl, unix socket in a temp dir, no TCP),
#     tools/testers/setup_db.sh loads pgTAP + the installed pgrouting extension + the fixtures,
#     then pg_prove --recurse pgtap/. Every TAP assertion is one CTRF test.
#  2) mayhem/build/pgr_oracle: known-answer checks of the same C++ drivers the fuzzers link, built
#     with the fuzzers' fake SPI layer (shortest paths, trsp with a turn restriction, dead-end
#     contraction, contraction hierarchies, pickDeliverEuclidean) — 9 checks.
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

PGBIN="$(pg_config --bindir)"
VERSION="$(sed -nE 's/^project\(PGROUTING VERSION ([0-9.]+).*/\1/p' "$SRC/CMakeLists.txt")"
passed=0; failed=0; skipped=0; other=0

# ---- 1) upstream pgTAP suite -------------------------------------------------------------------
# Excluded pgTAP files, each with its reason. None: all 544 files pass against the real extension.
EXCLUDE=()
if ! ls "$(pg_config --pkglibdir)"/libpgrouting-*.so >/dev/null 2>&1 || [ ! -x "$PGBIN/initdb" ] || ! command -v pg_prove >/dev/null; then
  echo "pgrouting extension / PostgreSQL server / pg_prove missing — mayhem/build.sh or the image is broken" >&2
  failed=$((failed + 1))
else
  PGTMP="$(mktemp -d "${TMPDIR:-/tmp}/pgr-test.XXXXXX")"
  cleanup() { "$PGBIN/pg_ctl" -D "$PGTMP/data" -m immediate stop >/dev/null 2>&1; rm -rf "$PGTMP"; }
  trap cleanup EXIT
  export PGHOST="$PGTMP" PGPORT=5432 PGUSER="$(id -un)" PGDATABASE="___pgr___test___"
  "$PGBIN/initdb" -D "$PGTMP/data" -U "$PGUSER" -A trust --no-sync >"$PGTMP/initdb.log" 2>&1 \
    && "$PGBIN/pg_ctl" -D "$PGTMP/data" -l "$PGTMP/server.log" -w -t 120 \
         -o "-c listen_addresses='' -k $PGTMP -c fsync=off -c max_locks_per_transaction=4096" start >/dev/null \
    && "$PGBIN/createdb" "$PGDATABASE" \
    && bash "$SRC/tools/testers/setup_db.sh" "$PGPORT" "$PGDATABASE" "$PGUSER" "$VERSION"
  if [ $? -ne 0 ]; then
    cat "$PGTMP/initdb.log" "$PGTMP/server.log" 2>/dev/null | tail -40 >&2
    echo "could not start the test cluster / load the extension" >&2
    failed=$((failed + 1))
  else
    mapfile -t FILES < <(cd "$SRC" && find pgtap -name '*.pg' | LC_ALL=C sort)
    RUN=()
    for f in "${FILES[@]}"; do
      skip=0; for x in "${EXCLUDE[@]}"; do [ "$f" = "$x" ] && skip=1; done
      [ "$skip" -eq 1 ] || RUN+=("$f")
    done
    echo "pg_prove: ${#RUN[@]} of ${#FILES[@]} pgTAP files (${#EXCLUDE[@]} excluded)"
    # The files UPDATE the shared fixture tables inside BEGIN/ROLLBACK, so two of them in one
    # database deadlock. Parallelize by database instead: J identical copies of the fixture database
    # (createdb -T), each running its share of the files serially, as upstream does in one database.
    J=$(( MAYHEM_JOBS < 8 ? MAYHEM_JOBS : 8 )); [ "$J" -ge 1 ] || J=1
    log="$PGTMP/pg_prove.log"; : >"$log"
    pids=()
    for k in $(seq 1 "$J"); do
      "$PGBIN/createdb" -T "$PGDATABASE" "pgr_test_$k" || { echo "createdb pgr_test_$k failed" >&2; failed=$((failed + 1)); }
      share=(); for i in "${!RUN[@]}"; do [ $(( i % J + 1 )) -eq "$k" ] && share+=("${RUN[$i]}"); done
      ( cd "$SRC" && PGOPTIONS="-c client_min_messages=WARNING" pg_prove --verbose -d "pgr_test_$k" \
          -S on_error_rollback=off -S on_error_stop=true \
          -P format=unaligned -P tuples_only=true -P pager=off "${share[@]}" ) >"$PGTMP/pg_prove.$k.log" 2>&1 &
      pids+=($!)
    done
    prc=0
    for pid in "${pids[@]}"; do wait "$pid" || prc=1; done
    for k in $(seq 1 "$J"); do cat "$PGTMP/pg_prove.$k.log" >>"$log"; done
    # failures and the summary report, not the ~10k `ok` lines
    grep -E 'ERROR:|^\s*not ok|^pgtap/.*(Dubious|Failed|Wstat|Parse errors)|^(Files=|Result:|Test Summary)|^\s+(Failed test|Parse errors|Non-zero|Bad plan)' "$log" | head -200
    tok=$(grep -cE '^\s*ok [0-9]+' "$log" || true)
    tskip=$(grep -cE '^\s*ok [0-9]+.*# ?(SKIP|skip)' "$log" || true)
    tfail=$(grep -E '^\s*not ok [0-9]+' "$log" | grep -cvE '# ?TODO' || true)
    ttodo=$(grep -E '^\s*not ok [0-9]+' "$log" | grep -cE '# ?TODO' || true)
    # a file that died part-way (backend crash, SQL error, bad plan) has assertions that never ran
    tbroken=$(grep -cE '^\s+(Parse errors|Non-zero exit status|Non-zero wait status)' "$log" || true)
    echo "pgTAP: ok=$tok (skip=$tskip) not_ok=$tfail todo=$ttodo broken_files=$tbroken pg_prove_rc=$prc"
    passed=$((passed + tok - tskip)); skipped=$((skipped + tskip)); other=$((other + ttodo)); failed=$((failed + tfail + tbroken))
    if [ "$prc" -ne 0 ] && [ $((tfail + tbroken)) -eq 0 ]; then failed=$((failed + 1)); fi
    if [ "$tok" -eq 0 ]; then failed=$((failed + 1)); fi
  fi
fi

# ---- 2) known-answer oracle of the fuzzed drivers ----------------------------------------------
ORACLE="$SRC/mayhem/build/pgr_oracle"
expected=9
if [ ! -x "$ORACLE" ]; then
  echo "missing $ORACLE — mayhem/build.sh did not build the oracle" >&2
  failed=$((failed + expected))
else
  out="$("$ORACLE" 2>&1)"; rc=$?
  echo "$out"
  op=$(printf '%s\n' "$out" | grep -c '^PASS ' || true)
  of=$(printf '%s\n' "$out" | grep -c '^FAIL ' || true)
  # a crash, a no-op binary or a missing summary line is a failure of every check not reported
  if ! printf '%s\n' "$out" | grep -q '^ORACLE passed=' || [ "$rc" -ne 0 ] || [ $((op + of)) -lt "$expected" ]; then
    missing=$(( expected - op - of )); [ "$missing" -gt 0 ] || missing=1
    of=$(( of + missing ))
  fi
  passed=$((passed + op)); failed=$((failed + of))
fi

# upstream marks 2 known-flaky assertions TODO (sloan on a disconnected graph, stoerWagner across
# Boost versions): TAP does not fail them; they are reported as `other`, not passed.
emit_ctrf "pg_prove+pgr-oracle" "$passed" "$failed" "$skipped" 0 "$other"
