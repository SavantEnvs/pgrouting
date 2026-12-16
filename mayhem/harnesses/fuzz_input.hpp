// Decoding of fuzz bytes into the inner-query result sets and arguments a pgRouting SQL function
// receives. Every byte is data: column types, NULLs, row counts and values all come from the input,
// so the drivers' own column validation (get_check_data.cpp) is exercised too.
#ifndef MAYHEM_HARNESSES_FUZZ_INPUT_HPP_
#define MAYHEM_HARNESSES_FUZZ_INPUT_HPP_

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <sstream>
#include <string>
#include <vector>

#include "fake_pg.hpp"

extern "C" {
#include <catalog/pg_type.h>
}

// A failed pgassert (include/cpp_common/assert.hpp) throws AssertFailedException, and every driver
// catches it and turns it into its error message ("AssertFailedException: <expr> at <file>:<line>").
// Upstream compiles the asserts in; a failed one is a bug, so lift it to abort() here instead of
// letting it become an ordinary error text. Input-validation errors (other texts) stay non-fatal.
inline void abort_on_assert(const char *err) {
    if (err && std::strstr(err, "AssertFailedException")) {
        // fputs, not fprintf: PostgreSQL's port.h #defines fprintf to pg_fprintf.
        std::fputs(err, stderr);
        std::fputc('\n', stderr);
        std::abort();
    }
}
inline void abort_on_assert(const std::ostringstream &err) { abort_on_assert(err.str().c_str()); }

class FuzzReader {
 public:
    FuzzReader(const uint8_t *data, size_t size) : p_(data), n_(size) {}
    uint8_t u8() {
        if (!n_) return 0;
        --n_;
        return *p_++;
    }
    bool flag() { return u8() & 1; }
    int64_t raw64() {
        int64_t v = 0;
        for (int i = 0; i < 8; ++i) v |= static_cast<int64_t>(u8()) << (8 * i);
        return v;
    }
    // A small signed integer (most graph ids/costs), or a full 64-bit value after the escape 0x7f.
    int64_t small_int() {
        uint8_t b = u8();
        if (b == 0x7f) return raw64();
        return static_cast<int8_t>(b);
    }
    double small_double() {
        uint8_t b = u8();
        if (b == 0x7f) {
            int64_t r = raw64();
            double d;
            memcpy(&d, &r, sizeof d);
            return d;  // NaN, infinities, denormals, huge values
        }
        if (b == 0x7e) return static_cast<int8_t>(u8()) / 16.0;  // fractional values
        return static_cast<int8_t>(b);
    }
    size_t remaining() const { return n_; }

 private:
    const uint8_t *p_;
    size_t n_;
};

// What a column means to the driver; the served SQL type is fuzzed around it.
enum class ColKind { INTEGER, NUMBER, CHAR1, INT_ARRAY };

struct ColSpec {
    const char *name;
    ColKind kind;
};

// One type byte per column: mostly the types the driver accepts, sometimes a missing column or a
// wrong type (both are rejected by the driver with an error message, as from a real server).
inline Oid pick_type(ColKind kind, uint8_t b) {
    switch (kind) {
        case ColKind::INTEGER: {
            static const Oid t[8] = {INT8OID, INT4OID, INT2OID, INT8OID, INT8OID, INT8OID, InvalidOid, FLOAT8OID};
            return t[b & 7];
        }
        case ColKind::NUMBER: {
            static const Oid t[8] = {FLOAT8OID, FLOAT4OID, INT4OID, INT8OID, INT2OID, FLOAT8OID, InvalidOid, TEXTOID};
            return t[b & 7];
        }
        case ColKind::CHAR1: {
            static const Oid t[8] = {BPCHAROID, BPCHAROID, BPCHAROID, BPCHAROID, BPCHAROID, BPCHAROID, InvalidOid, INT4OID};
            return t[b & 7];
        }
        case ColKind::INT_ARRAY: {
            static const Oid t[8] = {INT8ARRAYOID, INT4ARRAYOID, INT2ARRAYOID, INT8ARRAYOID, INT8ARRAYOID, INT8ARRAYOID, InvalidOid, INT8OID};
            return t[b & 7];
        }
    }
    return InvalidOid;
}

inline Oid array_elem(Oid arrtype) {
    return arrtype == INT2ARRAYOID ? INT2OID : arrtype == INT4ARRAYOID ? INT4OID : INT8OID;
}

inline std::vector<int64_t> read_int_list(FuzzReader &in, size_t max_len) {
    size_t len = in.u8() % (max_len + 1);
    std::vector<int64_t> v;
    for (size_t i = 0; i < len; ++i) v.push_back(in.small_int());
    return v;
}

// An ArrayType argument (e.g. start_vids, forbidden vertices); element type fuzzed too.
inline ArrayType *read_int_array(FuzzReader &in, size_t max_len) {
    static const Oid t[4] = {INT8OID, INT4OID, INT2OID, INT8OID};
    Oid et = t[in.u8() & 3];
    return fake_pg_int_array(read_int_list(in, max_len), et);
}

// Register the result set of inner query `sql` with the given columns, at most max_rows rows.
inline void read_table(FuzzReader &in, const std::string &sql, const std::vector<ColSpec> &spec, size_t max_rows) {
    std::vector<FakeColumn> cols;
    for (const auto &s : spec) {
        Oid t = pick_type(s.kind, in.u8());
        if (t == InvalidOid) continue;  // column absent from the query
        cols.push_back(FakeColumn{s.name, t, {}, {}});
    }
    size_t nrows = in.u8() % (max_rows + 1);
    for (auto &c : cols) {
        c.values.resize(nrows);
        c.nulls.resize(nrows);
    }
    for (size_t r = 0; r < nrows; ++r) {
        for (auto &c : cols) {
            uint8_t tag = in.u8();
            bool is_null = tag == 0xff;  // the first byte of a cell: 0xff = SQL NULL
            c.nulls[r] = is_null;
            if (is_null) continue;
            Datum d = 0;
            switch (c.type) {
                case INT2OID: d = Int16GetDatum(static_cast<int16>(in.small_int())); break;
                case INT4OID: d = Int32GetDatum(static_cast<int32>(in.small_int())); break;
                case INT8OID: d = Int64GetDatum(in.small_int()); break;
                case FLOAT4OID: d = Float4GetDatum(static_cast<float>(in.small_double())); break;
                case FLOAT8OID: d = Float8GetDatum(in.small_double()); break;
                case BPCHAROID: d = fake_pg_bpchar(static_cast<char>(in.u8())); break;
                case INT2ARRAYOID: case INT4ARRAYOID: case INT8ARRAYOID:
                    d = PointerGetDatum(fake_pg_int_array(read_int_list(in, 8), array_elem(c.type)));
                    break;
                default: d = Int64GetDatum(in.small_int()); break;  // wrong-type column
            }
            c.values[r] = d;
        }
    }
    fake_pg_add_table(sql, cols, nrows);
}

// The edges query most pgRouting functions take: id, source, target, cost[, reverse_cost].
inline void read_edges(FuzzReader &in, const std::string &sql, size_t max_rows) {
    read_table(in, sql, {{"id", ColKind::INTEGER}, {"source", ColKind::INTEGER},
                         {"target", ColKind::INTEGER}, {"cost", ColKind::NUMBER},
                         {"reverse_cost", ColKind::NUMBER}}, max_rows);
}

#endif  // MAYHEM_HARNESSES_FUZZ_INPUT_HPP_
