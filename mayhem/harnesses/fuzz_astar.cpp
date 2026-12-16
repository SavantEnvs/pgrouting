// do_astar: the driver behind pgr_aStar / pgr_bdAstar and their cost/costMatrix variants, fed a
// fuzz-decoded edges result set with coordinates (x1, y1, x2, y2), vertex arrays or combinations,
// the heuristic number, factor and epsilon.
#include <cstddef>
#include <cstdint>
#include <sstream>
#include <string>

#include "fuzz_input.hpp"
#include "c_common/enums.h"
#include "drivers/astar_driver.hpp"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    FuzzReader in(data, size);
    fake_pg_reset();
    uint8_t flags = in.u8();
    Which which = (flags & 1) ? BDASTAR : ASTAR;
    bool directed = flags & 2;
    bool only_cost = flags & 4;
    bool normal = !(flags & 8);
    bool use_combinations = flags & 16;
    int heuristic = static_cast<int8_t>(in.u8());
    double factor = in.small_double();
    double epsilon = in.small_double();

    ArrayType *starts = nullptr;
    ArrayType *ends = nullptr;
    std::string combinations_sql;
    if (use_combinations) {
        combinations_sql = "combinations";
        read_table(in, combinations_sql, {{"source", ColKind::INTEGER}, {"target", ColKind::INTEGER}}, 16);
    } else {
        starts = read_int_array(in, 6);
        ends = read_int_array(in, 6);
    }
    read_table(in, "edges", {{"id", ColKind::INTEGER}, {"source", ColKind::INTEGER},
                             {"target", ColKind::INTEGER}, {"cost", ColKind::NUMBER},
                             {"reverse_cost", ColKind::NUMBER},
                             {"x1", ColKind::NUMBER}, {"y1", ColKind::NUMBER},
                             {"x2", ColKind::NUMBER}, {"y2", ColKind::NUMBER}}, 64);

    bool is_matrix = false;
    Path_rt *tuples = nullptr;
    size_t count = 0;
    std::ostringstream log, notice, err;
    pgrouting::drivers::do_astar("edges", combinations_sql, starts, ends, directed, only_cost, normal,
                                 heuristic, factor, epsilon, which, is_matrix,
                                 tuples, count, log, notice, err);
    abort_on_assert(err);
    fake_pg_reset();
    return 0;
}
