// pgr_contraction(edges_sql, contraction_order, max_cycles, forbidden, directed): the driver behind
// the SQL function (dead-end and linear contraction), fed fuzz-decoded rows and arguments.
#include <cstddef>
#include <cstdint>

#include "fuzz_input.hpp"
#include "drivers/contraction/contractGraph_driver.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    FuzzReader in(data, size);
    fake_pg_reset();
    bool directed = in.flag();
    // The SQL wrapper rejects max_cycles < 1 before calling the driver (src/contraction/contractGraph.c).
    int64_t max_cycles = 1 + in.u8() % 3;
    ArrayType *forbidden = read_int_array(in, 8);
    ArrayType *order = read_int_array(in, 4);
    read_edges(in, "edges", 64);

    contracted_rt *tuples = nullptr;
    size_t count = 0;
    char *log = nullptr, *notice = nullptr, *err = nullptr;
    pgr_do_contractGraph("edges", forbidden, order, max_cycles, directed, &tuples, &count, &log, &notice, &err);
    abort_on_assert(err);
    fake_pg_reset();
    return 0;
}
