// pgr_trsp(edges_sql, restrictions_sql, start_vids|combinations_sql, end_vids, directed): the
// turn-restricted shortest path driver, fed fuzz-decoded edges, restrictions (cost, path bigint[])
// and either vertex arrays or a combinations result set. The first byte's bit 2 switches to
// pgr_turnRestrictedPath (Yen's KSP under turn restrictions) on the same edges and restrictions plus
// K and flags. Its SQL wrapper takes one bigint start and end (wrapped as ARRAY[$3], ARRAY[$4]) and
// its C function always passes combinations_sql = NULL, so the harness serves exactly that.
#include <cstddef>
#include <cstdint>

#include "fuzz_input.hpp"
#include "drivers/trsp/trsp_driver.h"
#include "drivers/yen/turnRestrictedPath_driver.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    FuzzReader in(data, size);
    fake_pg_reset();
    uint8_t flags = in.u8();
    bool directed = flags & 1;
    bool turn_restricted = flags & 2;
    bool use_combinations = !turn_restricted && in.flag();
    size_t k = turn_restricted ? in.u8() % 5 : 0;  // pgr_turnRestrictedPath's K, kept small
    ArrayType *starts = nullptr;
    ArrayType *ends = nullptr;
    if (use_combinations) {
        read_table(in, "combinations", {{"source", ColKind::INTEGER}, {"target", ColKind::INTEGER}}, 16);
    } else if (turn_restricted) {
        starts = fake_pg_int_array({in.small_int()}, INT8OID);
        ends = fake_pg_int_array({in.small_int()}, INT8OID);
    } else {
        starts = read_int_array(in, 6);
        ends = read_int_array(in, 6);
    }
    read_table(in, "restrictions", {{"cost", ColKind::NUMBER}, {"path", ColKind::INT_ARRAY}}, 16);
    read_edges(in, "edges", 64);

    Path_rt *tuples = nullptr;
    size_t count = 0;
    char *log = nullptr, *notice = nullptr, *err = nullptr;
    if (turn_restricted) {
        pgr_do_turnRestrictedPath("edges", "restrictions", nullptr,
                                  starts, ends, k, directed,
                                  flags & 4 /* heap_paths */, flags & 8 /* stop_on_first */,
                                  flags & 16 /* strict */,
                                  &tuples, &count, &log, &notice, &err);
    } else {
        pgr_do_trsp("edges", "restrictions", use_combinations ? "combinations" : nullptr,
                    starts, ends, directed, &tuples, &count, &log, &notice, &err);
    }
    abort_on_assert(err);
    fake_pg_reset();
    return 0;
}
