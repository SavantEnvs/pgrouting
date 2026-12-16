// do_maxFlow: the driver behind pgr_maxFlow, pgr_pushRelabel, pgr_boykovKolmogorov and
// pgr_edmondsKarp, fed a fuzz-decoded flow-edges result set (capacity, reverse_capacity), and
// source/sink arrays or a combinations result set. Bit 3 of the first byte switches to
// pgr_minCostMaxFlow / pgr_minCostMaxFlow_cost, whose edges also carry cost and reverse_cost.
#include <cstddef>
#include <cstdint>
#include <sstream>
#include <string>

#include "fuzz_input.hpp"
#include "c_common/enums.h"
#include "drivers/maxFlow_driver.hpp"
#include "drivers/max_flow/minCostMaxFlow_driver.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static const Which algos[] = {MAXFLOW, PUSHRELABEL, BOYKOV, EDMONDSKARP};
    FuzzReader in(data, size);
    fake_pg_reset();
    uint8_t flags = in.u8();
    Which which = algos[flags & 3];
    bool use_combinations = flags & 4;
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
    Flow_t *tuples = nullptr;
    size_t count = 0;
    if (flags & 8) {
        read_table(in, "edges", {{"id", ColKind::INTEGER}, {"source", ColKind::INTEGER},
                                 {"target", ColKind::INTEGER}, {"capacity", ColKind::INTEGER},
                                 {"reverse_capacity", ColKind::INTEGER}, {"cost", ColKind::NUMBER},
                                 {"reverse_cost", ColKind::NUMBER}}, 64);
        char *l = nullptr, *n = nullptr, *e = nullptr;
        pgr_do_minCostMaxFlow("edges", use_combinations ? "combinations" : nullptr, starts, ends,
                              flags & 16 /* only_cost */, &tuples, &count, &l, &n, &e);
        abort_on_assert(e);
        fake_pg_reset();
        return 0;
    }
    read_table(in, "edges", {{"id", ColKind::INTEGER}, {"source", ColKind::INTEGER},
                             {"target", ColKind::INTEGER}, {"capacity", ColKind::INTEGER},
                             {"reverse_capacity", ColKind::INTEGER}}, 64);

    std::ostringstream log, notice, err;
    pgrouting::drivers::do_maxFlow("edges", combinations_sql, starts, ends, which,
                                   tuples, count, log, notice, err);
    abort_on_assert(err);
    fake_pg_reset();
    return 0;
}
