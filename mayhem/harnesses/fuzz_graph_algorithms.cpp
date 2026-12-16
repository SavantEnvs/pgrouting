// One dispatcher over the smaller Boost-wrapper families that read an edges result set:
// do_ordering (pgr_sloanOrdering, pgr_cuthillMckeeOrdering, pgr_kingOrdering, pgr_topologicalSort,
// pgr_articulationPoints, pgr_bridges, pgr_maxCardinalityMatch, pgr_maximumWeightMatching),
// do_coloring (components, coloring, pgr_makeConnected, pgr_coreNumbers, biconnected planar),
// do_allpairs (pgr_floydWarshall, pgr_johnson, pgr_betweennessCentrality, pgr_planarFaces),
// pgr_lineGraph / pgr_lineGraphFull, do_metrics (pgr_bandwidth), pgr_isPlanar,
// pgr_lengauerTarjanDominatorTree, pgr_stoerWagner, pgr_transitiveClosure and
// pgr_directedChPP / pgr_directedChPPCost. The first byte picks the function.
#include <cstddef>
#include <cstdint>
#include <sstream>
#include <string>

#include "fuzz_input.hpp"
#include "c_common/enums.h"
#include "drivers/ordering_driver.hpp"
#include "drivers/coloring_driver.hpp"
#include "drivers/allpairs_driver.hpp"
#include "drivers/lineGraph/lineGraph_driver.h"
#include "drivers/lineGraph/lineGraphFull_driver.h"
#include "drivers/metrics_driver.hpp"
#include "drivers/planar/isPlanar_driver.h"
#include "drivers/dominator/lengauerTarjanDominatorTree_driver.h"
#include "drivers/mincut/stoerWagner_driver.h"
#include "drivers/transitiveClosure/transitiveClosure_driver.h"
#include "drivers/chinese/chinesePostman_driver.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static const Which ordering[] = {SLOAN, CUTCHILL, KING, TOPOSORT, ARTICULATIONPOINTS, BRIDGES,
                                     MAXCARDINALITYMATCH, MAXWEIGHTMATCH};
    static const Which coloring[] = {STRONGCOMPONENTS, BICONNECTEDPLANAR, EDGECOLORING, BIPARTITE,
                                     SEQUENTIAL, BICONNECTEDCOMPONENTS, MAKECONNECTED,
                                     CONNECTEDCOMPONENTS, CORENUMBERS};
    static const Which allpairs[] = {FLOYD, JOHNSON, BETWEENCENTRALITY, PLANARFACES};
    FuzzReader in(data, size);
    fake_pg_reset();
    uint8_t sel = in.u8() % 29;
    bool directed = in.flag();
    std::ostringstream log, notice, err;
    if (sel < 8) {
        Which which = ordering[sel];
        if (which == MAXCARDINALITYMATCH) {
            read_table(in, "edges", {{"id", ColKind::INTEGER}, {"source", ColKind::INTEGER},
                                     {"target", ColKind::INTEGER}, {"going", ColKind::NUMBER},
                                     {"coming", ColKind::NUMBER}, {"cost", ColKind::NUMBER}}, 64);
        } else {
            read_edges(in, "edges", 64);
        }
        int64_t *tuples = nullptr;
        size_t count = 0;
        pgrouting::drivers::do_ordering("edges", directed, which, tuples, count, log, notice, err);
    } else if (sel < 17) {
        read_edges(in, "edges", 64);
        II_t_rt *tuples = nullptr;
        size_t count = 0;
        pgrouting::drivers::do_coloring("edges", directed, coloring[sel - 8], tuples, count, log, notice, err);
    } else if (sel < 21) {
        read_edges(in, "edges", 32);
        IID_t_rt *tuples = nullptr;
        size_t count = 0;
        Which which = allpairs[sel - 17];
        if (which == PLANARFACES) directed = false;  // pgr_planarFaces always passes false
        pgrouting::drivers::do_allpairs("edges", directed, which, tuples, count, log, notice, err);
    } else if (sel >= 23) {
        read_edges(in, "edges", 48);
        char *l = nullptr, *n = nullptr, *e = nullptr;
        size_t count = 0;
        switch (sel) {
            case 23:
                pgrouting::drivers::do_metrics("edges", BANDWIDTH, log, err);
                break;
            case 24:
                pgr_do_isPlanar("edges", &l, &n, &e);
                break;
            case 25: {
                int64_t root = in.small_int();
                II_t_rt *tuples = nullptr;
                pgr_do_LTDTree("edges", root, &tuples, &count, &l, &n, &e);
                break;
            }
            case 26: {
                StoerWagner_t *tuples = nullptr;
                pgr_do_stoerWagner("edges", &tuples, &count, &l, &n, &e);
                break;
            }
            case 27: {
                TransitiveClosure_rt *tuples = nullptr;
                pgr_do_transitiveClosure("edges", &tuples, &count, &l, &n, &e);
                break;
            }
            default: {
                Path_rt *tuples = nullptr;
                pgr_do_directedChPP("edges", directed /* only_cost */, &tuples, &count, &l, &n, &e);
                break;
            }
        }
        abort_on_assert(e);
    } else {
        read_edges(in, "edges", 48);
        char *l = nullptr, *n = nullptr, *e = nullptr;
        size_t count = 0;
        if (sel == 21) {
            Edge_rt *tuples = nullptr;
            pgr_do_lineGraph("edges", directed, &tuples, &count, &l, &n, &e);
        } else {
            Line_graph_full_rt *tuples = nullptr;
            pgr_do_lineGraphFull("edges", &tuples, &count, &l, &n, &e);
        }
        abort_on_assert(e);
    }
    abort_on_assert(err);
    fake_pg_reset();
    return 0;
}
