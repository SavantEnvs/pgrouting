#!/usr/bin/env bash
#
# mayhem/build.sh — build pgRouting's C++ drivers (sanitized) and the libFuzzer harnesses that
# drive them through a fake SPI layer (mayhem/harnesses/fake_pg.cpp), plus the oracle runner.
#
# pgRouting is a PostgreSQL extension: each SQL function hands caller-supplied inner SQL to a
# C++ driver, which reads the result rows through SPI. The harnesses link the real drivers and
# serve fuzz-decoded result sets (column names/types/NULLs/values) instead of a live server.
set -euo pipefail

[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
: "${SRC:=/mayhem}"
export SANITIZER_FLAGS DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

cd "$SRC"
PGINC="$(pg_config --includedir-server)"
INCS=(-I"$SRC/include" -I"$PGINC")
# The drivers are compiled the way upstream's CMakeLists.txt compiles them (C++17), minus the
# PG_FUNCTION wrappers (src/*/*.c), which need a live backend.
CXXSTD=(-std=c++17)
HARN="$SRC/mayhem/harnesses"
TARGETS=(fuzz_contraction_hierarchies fuzz_vrp fuzz_shortest_path fuzz_trsp fuzz_contract_graph fuzz_astar fuzz_max_flow fuzz_spanning_tree fuzz_tsp fuzz_graph_algorithms)

# build_lib <outdir> <flags...>: compile every driver/algorithm .cpp + postgres_connection.c into
# <outdir>/libpgrouting_fuzz.a (make-driven, so a re-run only recompiles what changed).
build_lib() {
  local out="$1"; shift
  local flags="$*"
  mkdir -p "$out"
  {
    echo "CXXFLAGS := ${CXXSTD[*]} ${INCS[*]} $flags"
    echo "CFLAGS := ${INCS[*]} $flags"
    echo "OBJS :="
    # exactly the C++ sources upstream's src/*/CMakeLists.txt compile
    for cm in src/*/CMakeLists.txt; do
      { grep -oE '[A-Za-z0-9_]+\.cpp' "$cm" || true; } | sed "s#^#${cm%/CMakeLists.txt}/#"
    done | LC_ALL=C sort -u | while read -r f; do
      o="$out/obj/${f%.cpp}.o"
      echo "OBJS += $o"
      printf '%s: %s\n\t@mkdir -p $(dir $@)\n\t%s $(CXXFLAGS) -c $< -o $@\n' "$o" "$SRC/$f" "$CXX"
    done
    o="$out/obj/src/common/postgres_connection.o"
    echo "OBJS += $o"
    printf '%s: %s\n\t@mkdir -p $(dir $@)\n\t%s $(CFLAGS) -c $< -o $@\n' "$o" "$SRC/src/common/postgres_connection.c" "$CC"
    printf '%s/libpgrouting_fuzz.a: $(OBJS)\n\trm -f $@ && ar rcs $@ $(OBJS)\n' "$out"
  } > "$out/Makefile.new"
  # keep the old Makefile when unchanged so make's timestamps stay meaningful
  if ! cmp -s "$out/Makefile.new" "$out/Makefile" 2>/dev/null; then mv "$out/Makefile.new" "$out/Makefile"; else rm -f "$out/Makefile.new"; fi
  make -s -f "$out/Makefile" -j"$MAYHEM_JOBS" "$out/libpgrouting_fuzz.a"
}

# 1) the project, sanitized + DWARF 3 + coverage-instrumented (fuzzer-no-link), for the fuzzers
COV="-fsanitize=fuzzer-no-link"
build_lib "$SRC/mayhem/build/fuzz" -O1 $SANITIZER_FLAGS $DEBUG_FLAGS $COV
FLIB="$SRC/mayhem/build/fuzz/libpgrouting_fuzz.a"

$CXX "${CXXSTD[@]}" "${INCS[@]}" -O1 $SANITIZER_FLAGS $DEBUG_FLAGS $COV -c "$HARN/fake_pg.cpp" -o "$SRC/mayhem/build/fuzz/fake_pg.o"
$CXX $SANITIZER_FLAGS $DEBUG_FLAGS -c "$SRC/mayhem/lsan_off.cc" -o "$SRC/mayhem/build/fuzz/lsan_off.o"
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$SRC/mayhem/build/fuzz/standalone_main.o"

for t in "${TARGETS[@]}"; do
  $CXX "${CXXSTD[@]}" "${INCS[@]}" -O1 $SANITIZER_FLAGS $DEBUG_FLAGS $COV -c "$HARN/$t.cpp" -o "$SRC/mayhem/build/fuzz/$t.o"
  common=("$SRC/mayhem/build/fuzz/$t.o" "$SRC/mayhem/build/fuzz/fake_pg.o" "$SRC/mayhem/build/fuzz/lsan_off.o" "$FLIB")
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE "${common[@]}" -o "$SRC/$t"
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS $COV "$SRC/mayhem/build/fuzz/standalone_main.o" "${common[@]}" -o "$SRC/$t-standalone"
done

# 2) the oracle: the same drivers built with normal flags, run on known graphs by
#    mayhem/harnesses/oracle.cpp (known input -> known shortest paths / contraction / schedules).
build_lib "$SRC/mayhem/build/plain" -O2 $COVERAGE_FLAGS
$CXX "${CXXSTD[@]}" "${INCS[@]}" -O2 $COVERAGE_FLAGS "$HARN/oracle.cpp" "$HARN/fake_pg.cpp" \
  "$SRC/mayhem/build/plain/libpgrouting_fuzz.a" -o "$SRC/mayhem/build/pgr_oracle"

# 3) upstream's own pgTAP suite (mayhem/test.sh) runs against the REAL extension: build it with
#    upstream's CMake, unsanitized (a stock postgres backend must dlopen it), and install it into the
#    server's pkglibdir + extension dir (owned by the build user, see mayhem/Dockerfile). Same
#    configure as upstream's CI (.github/workflows/ubuntu.yml), Release build.
EXT="$SRC/mayhem/build/ext"
CFLAGS="$COVERAGE_FLAGS" CXXFLAGS="$COVERAGE_FLAGS" \
  cmake -S "$SRC" -B "$EXT" -DPOSTGRESQL_VERSION=17 -DCMAKE_BUILD_TYPE=Release
cmake --build "$EXT" -j"$MAYHEM_JOBS"
cmake --install "$EXT"
