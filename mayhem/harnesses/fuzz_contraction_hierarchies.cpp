// pgr_contractionHierarchies(edges_sql, forbidden, directed): the driver behind the SQL function,
// fed a fuzz-decoded edges result set, forbidden-vertices array and directed flag.
// Reaches include/contraction/contractionHierarchies.hpp (upstream fix 3ed84b00f8).
#include <cstddef>
#include <cstdint>
#include <exception>

#include "fuzz_input.hpp"
#include "drivers/contraction/contractionHierarchies_driver.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    FuzzReader in(data, size);
    fake_pg_reset();
    bool directed = in.flag();
    ArrayType *forbidden = read_int_array(in, 8);
    read_edges(in, "edges", 64);

    contractionHierarchies_rt *tuples = nullptr;
    size_t count = 0;
    char *log = nullptr, *notice = nullptr, *err = nullptr;
    pgr_contractionHierarchies("edges", forbidden, directed, &tuples, &count, &log, &notice, &err);
    abort_on_assert(err);
    fake_pg_reset();
    return 0;
}
