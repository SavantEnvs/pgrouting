// do_shortestPath: the one driver behind pgr_dijkstra, pgr_bdDijkstra, pgr_bellmanFord,
// pgr_edwardMoore, pgr_dagShortestPath, pgr_binaryBreadthFirstSearch, pgr_edgeDisjointPaths,
// pgr_dijkstraNear (n_goals/global), pgr_KSP (Yen), pgr_hawickCircuits / pgr_hawickUniqueCircuits
// and their cost/costMatrix variants, plus pgr_dijkstraVia (its own driver). The algorithm (`Which`),
// flags, vertex arrays or combinations result set, and the edges result set come from the input.
#include <cstddef>
#include <cstdint>
#include <sstream>
#include <string>

#include "fuzz_input.hpp"
#include "c_common/enums.h"
#include "drivers/shortestPath_driver.hpp"
#include "drivers/dijkstra/dijkstraVia_driver.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static const Which algos[] = {DIJKSTRA, BDDIJKSTRA, EDWARDMOORE, DAGSP, BELLMANFORD,
                                  EDGEDISJOINT, BINARYBFS, KSP, HAWICKCIRCUITS, HAWICKUNIQUECIRCUITS};
    static const size_t n_algos = sizeof algos / sizeof algos[0];
    FuzzReader in(data, size);
    fake_pg_reset();
    uint8_t sel = in.u8() % (n_algos + 1);
    uint8_t flags = in.u8();
    std::ostringstream log, notice, err;
    if (sel == n_algos) {
        // pgr_dijkstraVia(edges_sql, via_vertices, directed, strict, U_turn_on_edge)
        ArrayType *vias = read_int_array(in, 8);
        read_edges(in, "edges", 64);
        Routes_t *tuples = nullptr;
        size_t count = 0;
        char *l = nullptr, *n = nullptr, *e = nullptr;
        pgr_do_dijkstraVia("edges", vias, flags & 1, flags & 2, flags & 4, &tuples, &count, &l, &n, &e);
        abort_on_assert(e);
        fake_pg_reset();
        return 0;
    }
    Which which = algos[sel];
    bool circuits = which == HAWICKCIRCUITS || which == HAWICKUNIQUECIRCUITS;
    bool directed = flags & 1;
    bool only_cost = flags & 2;
    bool normal = !(flags & 4);
    bool global = flags & 8;
    bool use_combinations = flags & 16;
    int64_t n_goals = (flags & 32) ? static_cast<int8_t>(in.u8()) : 0;
    bool heap_paths = flags & 64;
    int k = which == KSP ? static_cast<int8_t>(in.u8()) % 5 : 0;  // pgr_KSP's k, kept small
    // circuits parameters: min_depth, max_depth, self_loop, u_turn_on_edge
    int64_t min_depth = circuits ? in.small_int() : 0;
    int64_t max_depth = circuits ? in.small_int() : 0;
    bool self_loop = circuits && (flags & 2);
    bool u_turn = circuits && (flags & 4);
    if (circuits) {
        // as pgr_process_circuits calls it: directed, normal, no goals, start vertices only
        directed = true;
        only_cost = false;
        normal = true;
        n_goals = -1;
        global = true;
        use_combinations = false;
    }

    ArrayType *starts = nullptr;
    ArrayType *ends = nullptr;
    std::string combinations_sql;
    if (use_combinations) {
        combinations_sql = "combinations";
        read_table(in, combinations_sql, {{"source", ColKind::INTEGER}, {"target", ColKind::INTEGER}}, 16);
    } else {
        starts = read_int_array(in, 6);
        ends = circuits ? nullptr : read_int_array(in, 6);
    }
    read_edges(in, "edges", 64);

    bool is_matrix = false;
    Path_rt *tuples = nullptr;
    size_t count = 0;
    pgrouting::drivers::do_shortestPath(
        "edges", combinations_sql, starts, ends,
        directed, only_cost, normal,
        n_goals, global,
        k, heap_paths, nullptr, nullptr,  // KSP parameters
        min_depth, max_depth, self_loop, u_turn,  // circuits parameters
        which, is_matrix,
        tuples, count, log, notice, err);
    abort_on_assert(err);
    fake_pg_reset();
    return 0;
}
