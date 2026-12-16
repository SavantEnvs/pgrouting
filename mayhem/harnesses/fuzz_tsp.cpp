// pgr_TSP (matrix cells start_vid, end_vid, agg_cost) and pgr_TSPeuclidean (id, x, y): the two TSP
// drivers, fed a fuzz-decoded result set and the start/end vertex ids.
#include <cstddef>
#include <cstdint>

#include "fuzz_input.hpp"
#include "drivers/tsp/TSP_driver.h"
#include "drivers/tsp/euclideanTSP_driver.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    FuzzReader in(data, size);
    fake_pg_reset();
    bool euclidean = in.flag();
    int64_t start_vid = in.small_int();
    int64_t end_vid = in.small_int();
    TSP_tour_rt *tuples = nullptr;
    size_t count = 0;
    char *log = nullptr, *notice = nullptr, *err = nullptr;
    if (euclidean) {
        read_table(in, "coordinates", {{"id", ColKind::INTEGER}, {"x", ColKind::NUMBER},
                                       {"y", ColKind::NUMBER}}, 24);
        pgr_do_euclideanTSP("coordinates", start_vid, end_vid, &tuples, &count, &log, &notice, &err);
    } else {
        read_table(in, "matrix", {{"start_vid", ColKind::INTEGER}, {"end_vid", ColKind::INTEGER},
                                  {"agg_cost", ColKind::NUMBER}}, 96);
        pgr_do_tsp("matrix", start_vid, end_vid, &tuples, &count, &log, &notice, &err);
    }
    abort_on_assert(err);
    fake_pg_reset();
    return 0;
}
