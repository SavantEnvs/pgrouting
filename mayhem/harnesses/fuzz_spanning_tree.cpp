// do_spanningTree: the driver behind pgr_kruskal*, pgr_prim* (DD/DFS/BFS variants),
// pgr_depthFirstSearch, pgr_breadthFirstSearch and pgr_drivingDistance, fed a fuzz-decoded edges
// result set, the roots array, directed, max_depth, distance and equicost.
#include <cstddef>
#include <cstdint>
#include <sstream>
#include <string>

#include "fuzz_input.hpp"
#include "c_common/enums.h"
#include "drivers/spanningTree_driver.hpp"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static const Which algos[] = {KRUSKAL, KRUSKALDD, KRUSKALDFS, KRUSKALBFS,
                                  PRIM, PRIMDD, PRIMDFS, PRIMBFS, DFS, BFS, DIJKSTRADD};
    FuzzReader in(data, size);
    fake_pg_reset();
    Which which = algos[in.u8() % (sizeof algos / sizeof algos[0])];
    uint8_t flags = in.u8();
    bool directed = flags & 1;
    bool equicost = flags & 2;
    int64_t max_depth = in.small_int();
    double distance = in.small_double();
    ArrayType *roots = read_int_array(in, 6);
    read_edges(in, "edges", 64);

    MST_rt *tuples = nullptr;
    size_t count = 0;
    std::ostringstream log, notice, err;
    pgrouting::drivers::do_spanningTree("edges", roots, directed, max_depth, distance, equicost, which,
                                        tuples, count, log, notice, err);
    abort_on_assert(err);
    fake_pg_reset();
    return 0;
}
