// Known-answer tests for the pgRouting drivers the fuzz targets reach: fixed result sets go in
// through the same fake SPI layer, and the shortest paths / contractions / schedules that come out
// are compared with values worked out by hand (and matching pgRouting's documentation semantics).
// Prints "ORACLE passed=<n> failed=<m>"; exit status is non-zero when any check fails.
#include <cmath>
#include <cstdio>
#include <set>
#include <sstream>
#include <string>
#include <vector>

#include "fake_pg.hpp"
#include "c_common/enums.h"
#include "c_types/path_rt.h"
#include "c_types/contracted_rt.h"
#include "c_types/contractionHierarchies_rt.h"
#include "c_types/schedule_rt.h"
#include "drivers/shortestPath_driver.hpp"
#include "drivers/vrp_driver.hpp"
#include "drivers/trsp/trsp_driver.h"
#include "drivers/contraction/contractGraph_driver.h"
#include "drivers/contraction/contractionHierarchies_driver.h"

extern "C" {
#include <catalog/pg_type.h>
}
// PostgreSQL's port.h maps printf to pg_printf (libpgport), which this binary does not link.
#undef printf

static int g_pass = 0, g_fail = 0;

static void check(bool ok, const std::string &what) {
    if (ok) {
        ++g_pass;
        printf("PASS %s\n", what.c_str());
    } else {
        ++g_fail;
        printf("FAIL %s\n", what.c_str());
    }
}

static FakeColumn icol(const char *name, const std::vector<int64_t> &v) {
    FakeColumn c{name, INT8OID, {}, {}};
    for (auto x : v) { c.values.push_back(Int64GetDatum(x)); c.nulls.push_back(false); }
    return c;
}
static FakeColumn fcol(const char *name, const std::vector<double> &v) {
    FakeColumn c{name, FLOAT8OID, {}, {}};
    for (auto x : v) { c.values.push_back(Float8GetDatum(x)); c.nulls.push_back(false); }
    return c;
}

// Directed graph: 1->2 (1), 2->3 (2), 1->3 (5), 3->4 (1); edge ids 1..4, no reverse edges.
static void add_sample_edges() {
    fake_pg_add_table("edges", {icol("id", {1, 2, 3, 4}), icol("source", {1, 2, 1, 3}),
                                icol("target", {2, 3, 3, 4}), fcol("cost", {1, 2, 5, 1}),
                                fcol("reverse_cost", {-1, -1, -1, -1})}, 4);
}

static std::string path_str(Path_rt *t, size_t n) {
    std::ostringstream s;
    for (size_t i = 0; i < n; ++i) s << t[i].node << ":" << t[i].edge << ":" << t[i].agg_cost << " ";
    return s.str();
}

static void test_shortest(Which which, const char *name) {
    fake_pg_reset();
    add_sample_edges();
    ArrayType *starts = fake_pg_int_array({1}, INT8OID);
    ArrayType *ends = fake_pg_int_array({4}, INT8OID);
    bool is_matrix = false;
    Path_rt *t = nullptr;
    size_t n = 0;
    std::ostringstream log, notice, err;
    pgrouting::drivers::do_shortestPath("edges", "", starts, ends, true, false, true, 0, false,
                                        0, false, nullptr, nullptr, 0, 0, false, false,
                                        which, is_matrix, t, n, log, notice, err);
    std::string got = t ? path_str(t, n) : "";
    // 1 -(e1)-> 2 -(e2)-> 3 -(e4)-> 4, total 4 (beats the direct 1->3 of cost 5)
    check(err.str().empty() && got == "1:1:0 2:2:1 3:4:3 4:-1:4 ",
          std::string(name) + " 1->4 = [" + got + "] err=" + err.str());
    fake_pg_reset();
}

static void test_trsp() {
    fake_pg_reset();
    add_sample_edges();
    // forbid the turn e1 -> e2, so the path must take the direct edge 1->3 (cost 5) then 3->4
    FakeColumn path{"path", INT8ARRAYOID, {PointerGetDatum(fake_pg_int_array({1, 2}, INT8OID))}, {false}};
    fake_pg_add_table("restrictions", {fcol("cost", {100}), path}, 1);
    ArrayType *starts = fake_pg_int_array({1}, INT8OID);
    ArrayType *ends = fake_pg_int_array({4}, INT8OID);
    Path_rt *t = nullptr;
    size_t n = 0;
    char *log = nullptr, *notice = nullptr, *err = nullptr;
    pgr_do_trsp("edges", "restrictions", nullptr, starts, ends, true, &t, &n, &log, &notice, &err);
    std::string got = t ? path_str(t, n) : "";
    check(!err && got == "1:3:0 3:4:5 4:-1:6 ", "trsp restricted 1->4 = [" + got + "]");
    fake_pg_reset();
}

static void test_contract_deadend() {
    fake_pg_reset();
    // undirected path 1 - 2 - 3 - 4 plus 2 - 4: vertices 1 and 3 ... 1 is a dead end
    fake_pg_add_table("edges", {icol("id", {1, 2, 3, 4}), icol("source", {1, 2, 3, 2}),
                                icol("target", {2, 3, 4, 4}), fcol("cost", {1, 1, 1, 1}),
                                fcol("reverse_cost", {1, 1, 1, 1})}, 4);
    ArrayType *forbidden = fake_pg_int_array({}, INT8OID);
    ArrayType *order = fake_pg_int_array({1}, INT8OID);  // 1 = dead end contraction
    contracted_rt *t = nullptr;
    size_t n = 0;
    char *log = nullptr, *notice = nullptr, *err = nullptr;
    pgr_do_contractGraph("edges", forbidden, order, 1, false, &t, &n, &log, &notice, &err);
    // vertex 1 is a dead end and is contracted into vertex 2
    bool ok = !err && n == 1 && t[0].id == 2 && t[0].contracted_vertices_size == 1
              && t[0].contracted_vertices[0] == 1;
    check(ok, "contraction dead end: n=" + std::to_string(n));
    fake_pg_reset();
}

static void test_contraction_hierarchies() {
    fake_pg_reset();
    // undirected path 1 - 2 - 3 with costs 1 and 2
    fake_pg_add_table("edges", {icol("id", {1, 2}), icol("source", {1, 2}),
                                icol("target", {2, 3}), fcol("cost", {1, 2}),
                                fcol("reverse_cost", {1, 2})}, 2);
    ArrayType *forbidden = fake_pg_int_array({}, INT8OID);
    contractionHierarchies_rt *t = nullptr;
    size_t n = 0;
    char *log = nullptr, *notice = nullptr, *err = nullptr;
    pgr_contractionHierarchies("edges", forbidden, false, &t, &n, &log, &notice, &err);
    // every vertex gets a distinct order 1..3 in the hierarchy; the original edges stay
    std::set<int64_t> orders, vertices;
    size_t edges = 0;
    for (size_t i = 0; i < n; ++i) {
        if (t[i].vertex_order > 0) { orders.insert(t[i].vertex_order); vertices.insert(t[i].id); }
        else ++edges;
    }
    std::ostringstream s;
    for (size_t i = 0; i < n; ++i) s << t[i].id << "/" << t[i].source << "/" << t[i].target << "/" << t[i].cost << "/" << t[i].vertex_order << " ";
    check(!err && vertices == std::set<int64_t>{1, 2, 3} && orders == std::set<int64_t>{1, 2, 3},
          "contraction hierarchies orders [" + s.str() + "]");
    fake_pg_reset();
}

static void test_pickdeliver_euclidean() {
    fake_pg_reset();
    // one order picked at (1,0) and delivered at (2,0); one vehicle at (0,0), capacity 10
    fake_pg_add_table("orders", {icol("id", {1}), fcol("demand", {1}),
                                 fcol("p_x", {1}), fcol("p_y", {0}), fcol("p_open", {0}), fcol("p_close", {100}),
                                 fcol("d_x", {2}), fcol("d_y", {0}), fcol("d_open", {0}), fcol("d_close", {100})}, 1);
    fake_pg_add_table("vehicles", {icol("id", {1}), fcol("capacity", {10}),
                                   fcol("start_x", {0}), fcol("start_y", {0}),
                                   fcol("start_open", {0}), fcol("start_close", {100})}, 1);
    Schedule_rt *t = nullptr;
    size_t n = 0;
    std::ostringstream log, notice, err;
    pgrouting::drivers::do_vrp("orders", "vehicles", "", 1.0, 10, 4, PICKDELIVEREUCLIDEAN,
                               t, n, log, notice, err);
    // start(0,0) -> pick(1,0) -> deliver(2,0) -> end(0,0): travel 1 + 1 + 2 = 4
    std::ostringstream s;
    for (size_t i = 0; i < n; ++i) s << t[i].stop_type << ":" << t[i].order_id << ":" << t[i].travelTime << ":" << t[i].departureTime << " ";
    bool ok = err.str().empty() && n >= 4 && std::fabs(t[n - 1].departureTime - 4) < 1e-9;
    check(ok, "pickDeliverEuclidean schedule [" + s.str() + "] err=" + err.str());
    fake_pg_reset();
}

int main() {
    test_shortest(DIJKSTRA, "dijkstra");
    test_shortest(BDDIJKSTRA, "bdDijkstra");
    test_shortest(BELLMANFORD, "bellmanFord");
    test_shortest(EDWARDMOORE, "edwardMoore");
    test_shortest(DAGSP, "dagShortestPath");
    test_trsp();
    test_contract_deadend();
    test_contraction_hierarchies();
    test_pickdeliver_euclidean();
    printf("ORACLE passed=%d failed=%d\n", g_pass, g_fail);
    return g_fail ? 1 : 0;
}
