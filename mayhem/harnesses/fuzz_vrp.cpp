// do_vrp: the driver behind pgr_pickDeliver (orders + vehicles + cost matrix) and
// pgr_pickDeliverEuclidean (orders + vehicles with coordinates), fed fuzz-decoded result sets and
// the factor / max_cycles / initial_sol arguments. Reaches src/pickDeliver/* and
// src/cpp_common/Dmatrix.cpp (upstream fix ee66493cb9).
#include <cstddef>
#include <cstdint>
#include <sstream>
#include <string>

#include "fuzz_input.hpp"
#include "c_common/enums.h"
#include "drivers/vrp_driver.hpp"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    FuzzReader in(data, size);
    fake_pg_reset();
    uint8_t flags = in.u8();
    Which which = (flags & 1) ? PICKDELIVEREUCLIDEAN : PICKDELIVER;
    double factor = in.small_double();
    // max_cycles drives the optimization loop; kept small so one input stays fast.
    int max_cycles = static_cast<int8_t>(in.u8()) % 4;
    int initial_sol = static_cast<int8_t>(in.u8()) % 9;

    read_table(in, "orders", {
        {"id", ColKind::INTEGER}, {"demand", ColKind::NUMBER},
        {"p_x", ColKind::NUMBER}, {"p_y", ColKind::NUMBER},
        {"p_open", ColKind::NUMBER}, {"p_close", ColKind::NUMBER}, {"p_service", ColKind::NUMBER},
        {"d_x", ColKind::NUMBER}, {"d_y", ColKind::NUMBER},
        {"d_open", ColKind::NUMBER}, {"d_close", ColKind::NUMBER}, {"d_service", ColKind::NUMBER},
        {"p_node_id", ColKind::INTEGER}, {"d_node_id", ColKind::INTEGER}}, 12);
    read_table(in, "vehicles", {
        {"id", ColKind::INTEGER}, {"capacity", ColKind::NUMBER},
        {"start_x", ColKind::NUMBER}, {"start_y", ColKind::NUMBER}, {"number", ColKind::INTEGER},
        {"start_open", ColKind::NUMBER}, {"start_close", ColKind::NUMBER}, {"start_service", ColKind::NUMBER},
        {"end_x", ColKind::NUMBER}, {"end_y", ColKind::NUMBER},
        {"end_open", ColKind::NUMBER}, {"end_close", ColKind::NUMBER}, {"end_service", ColKind::NUMBER},
        {"speed", ColKind::NUMBER}, {"start_node_id", ColKind::INTEGER}, {"end_node_id", ColKind::INTEGER}}, 6);
    if (which == PICKDELIVER) {
        read_table(in, "matrix", {{"start_vid", ColKind::INTEGER}, {"end_vid", ColKind::INTEGER},
                                  {"agg_cost", ColKind::NUMBER}}, 64);
    }

    Schedule_rt *tuples = nullptr;
    size_t count = 0;
    std::ostringstream log, notice, err;
    pgrouting::drivers::do_vrp("orders", "vehicles", which == PICKDELIVER ? "matrix" : "",
                               factor, max_cycles, initial_sol, which,
                               tuples, count, log, notice, err);
    abort_on_assert(err);
    fake_pg_reset();
    return 0;
}
