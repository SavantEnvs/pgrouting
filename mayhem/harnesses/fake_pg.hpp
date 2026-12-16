// Fake SPI result sets for the pgRouting fuzz harnesses (see fake_pg.cpp).
#ifndef MAYHEM_HARNESSES_FAKE_PG_HPP_
#define MAYHEM_HARNESSES_FAKE_PG_HPP_

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

extern "C" {
#include <postgres.h>
#include <utils/array.h>
}

struct FakeColumn {
    std::string name;
    Oid type;
    std::vector<Datum> values;  // per row
    std::vector<bool> nulls;    // per row
};

// Forget every table and free every block palloc'd since the last reset.
void fake_pg_reset();
// Serve `nrows` rows of `cols` when a driver runs the inner query `sql`.
void fake_pg_add_table(const std::string &sql, const std::vector<FakeColumn> &cols, size_t nrows);
// A one-dimensional integer ArrayType (INT2OID / INT4OID / INT8OID elements).
ArrayType *fake_pg_int_array(const std::vector<int64_t> &vals, Oid elemtype);
// A one-character bpchar Datum.
Datum fake_pg_bpchar(char c);

#endif  // MAYHEM_HARNESSES_FAKE_PG_HPP_
