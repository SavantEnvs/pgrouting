// Fake PostgreSQL backend services for the pgRouting fuzz harnesses.
//
// pgRouting's C++ drivers read the rows of the caller's inner SQL through SPI
// (src/cpp_common/pgdata_getters.cpp -> include/cpp_common/get_data.hpp) and allocate their
// results with SPI_palloc. This file provides exactly those services, serving result sets that
// the harness registered with fake_pg_add_table(): SPI_prepare(sql) looks the SQL text up,
// the first SPI_cursor_fetch returns every row, the second returns none (end of data).
//
// Memory behaves like a PostgreSQL memory context: every palloc'd block is tracked and
// fake_pg_reset() frees what the driver did not free, so each input starts from a clean state.
// ereport/elog(ERROR) throws (PostgreSQL would abort the statement); the drivers catch it like
// their own errors.
#include "fake_pg.hpp"

#include <cstdlib>
#include <cstring>
#include <map>
#include <memory>
#include <stdexcept>
#include <string>
#include <unordered_set>
#include <vector>

extern "C" {
#include <postgres.h>
#include <executor/spi.h>
#include <utils/array.h>
#include <utils/lsyscache.h>
#include <utils/builtins.h>
#include <catalog/pg_type.h>
#include <miscadmin.h>
#include <fmgr.h>
}

namespace {

struct Table {
    std::string sql;
    std::vector<FakeColumn> cols;
    size_t nrows = 0;
    bool fetched = false;
    std::vector<HeapTupleData> tuples;
    std::vector<HeapTuple> tuple_ptrs;
    TupleDescData desc;  // only its address is used: it maps back to this table
    SPITupleTable tuptable;
};

std::vector<std::unique_ptr<Table>> g_tables;
std::unordered_set<void *> g_allocs;
int g_err_level = 0;

Table *table_of_desc(TupleDesc d) {
    for (auto &t : g_tables)
        if (&t->desc == d) return t.get();
    throw std::runtime_error("fake_pg: unknown tuple descriptor");
}

Table *table_of_ptr(void *p) {
    for (auto &t : g_tables)
        if (t.get() == p) return t.get();
    throw std::runtime_error("fake_pg: unknown plan/portal");
}

void *track(void *p) {
    if (!p) throw std::bad_alloc();
    g_allocs.insert(p);
    return p;
}

}  // namespace

void fake_pg_reset() {
    g_tables.clear();
    for (void *p : g_allocs) free(p);
    g_allocs.clear();
    SPI_tuptable = nullptr;
    SPI_processed = 0;
    g_err_level = 0;
}

void fake_pg_add_table(const std::string &sql, const std::vector<FakeColumn> &cols, size_t nrows) {
    auto t = std::make_unique<Table>();
    t->sql = sql;
    t->cols = cols;
    t->nrows = nrows;
    for (auto &c : t->cols) {
        c.values.resize(nrows);
        c.nulls.resize(nrows, true);
    }
    t->tuples.resize(nrows);
    for (size_t i = 0; i < nrows; ++i) {
        memset(&t->tuples[i], 0, sizeof(HeapTupleData));
        t->tuples[i].t_len = static_cast<uint32>(i);  // row index
        t->tuple_ptrs.push_back(&t->tuples[i]);
    }
    memset(&t->desc, 0, sizeof(t->desc));
    t->desc.natts = static_cast<int>(t->cols.size());
    memset(&t->tuptable, 0, sizeof(t->tuptable));
    t->tuptable.tupdesc = &t->desc;
    g_tables.push_back(std::move(t));
}

ArrayType *fake_pg_int_array(const std::vector<int64_t> &vals, Oid elemtype) {
    int typlen = elemtype == INT2OID ? 2 : elemtype == INT4OID ? 4 : 8;
    size_t nbytes = ARR_OVERHEAD_NONULLS(1) + vals.size() * typlen;
    auto *a = static_cast<ArrayType *>(track(calloc(1, nbytes)));
    SET_VARSIZE(a, nbytes);
    a->ndim = 1;
    a->dataoffset = 0;
    a->elemtype = elemtype;
    ARR_DIMS(a)[0] = static_cast<int>(vals.size());
    ARR_LBOUND(a)[0] = 1;
    char *p = ARR_DATA_PTR(a);
    for (int64_t v : vals) {
        if (typlen == 2) { int16 x = static_cast<int16>(v); memcpy(p, &x, 2); }
        else if (typlen == 4) { int32 x = static_cast<int32>(v); memcpy(p, &x, 4); }
        else { memcpy(p, &v, 8); }
        p += typlen;
    }
    return a;
}

Datum fake_pg_bpchar(char c) {
    auto *p = static_cast<char *>(track(malloc(2)));
    SET_VARSIZE_1B(p, 2);  // one-byte varlena header + the character, as getChar() reads it
    p[1] = c;
    return PointerGetDatum(p);
}

extern "C" {

SPITupleTable *SPI_tuptable = nullptr;
uint64 SPI_processed = 0;
volatile sig_atomic_t InterruptPending = 0;

int SPI_connect(void) { return SPI_OK_CONNECT; }
int SPI_finish(void) { return SPI_OK_FINISH; }

SPIPlanPtr SPI_prepare(const char *src, int, Oid *) {
    for (auto &t : g_tables)
        if (t->sql == src) {
            t->fetched = false;
            return reinterpret_cast<SPIPlanPtr>(t.get());
        }
    return nullptr;
}

Portal SPI_cursor_open(const char *, SPIPlanPtr plan, Datum *, const char *, bool) {
    return reinterpret_cast<Portal>(table_of_ptr(plan));
}

void SPI_cursor_fetch(Portal portal, bool, long) {
    Table *t = table_of_ptr(portal);
    if (!t->fetched) {
        t->fetched = true;
        t->tuptable.vals = t->tuple_ptrs.data();
        t->tuptable.numvals = t->nrows;
        SPI_processed = t->nrows;
    } else {
        t->tuptable.vals = nullptr;
        t->tuptable.numvals = 0;
        SPI_processed = 0;
    }
    SPI_tuptable = &t->tuptable;
}

void SPI_cursor_close(Portal) {}
void SPI_freetuptable(SPITupleTable *) {}

int SPI_fnumber(TupleDesc tupdesc, const char *fname) {
    Table *t = table_of_desc(tupdesc);
    for (size_t i = 0; i < t->cols.size(); ++i)
        if (t->cols[i].name == fname) return static_cast<int>(i) + 1;
    return SPI_ERROR_NOATTRIBUTE;
}

Oid SPI_gettypeid(TupleDesc tupdesc, int fnumber) {
    Table *t = table_of_desc(tupdesc);
    if (fnumber < 1 || fnumber > static_cast<int>(t->cols.size())) return InvalidOid;
    return t->cols[fnumber - 1].type;
}

Datum SPI_getbinval(HeapTuple tuple, TupleDesc tupdesc, int fnumber, bool *isnull) {
    Table *t = table_of_desc(tupdesc);
    if (fnumber < 1 || fnumber > static_cast<int>(t->cols.size())) {
        *isnull = true;
        return 0;
    }
    const FakeColumn &c = t->cols[fnumber - 1];
    size_t row = tuple->t_len;
    *isnull = c.nulls[row];
    return c.nulls[row] ? 0 : c.values[row];
}

char *SPI_getvalue(HeapTuple tuple, TupleDesc tupdesc, int fnumber) {
    bool isnull = true;
    Datum d = SPI_getbinval(tuple, tupdesc, fnumber, &isnull);
    if (isnull) return nullptr;
    std::string s = std::to_string(static_cast<int64_t>(d));
    char *r = static_cast<char *>(track(malloc(s.size() + 1)));
    memcpy(r, s.c_str(), s.size() + 1);
    return r;
}

void *SPI_palloc(Size size) { return track(malloc(size ? size : 1)); }
void *palloc(Size size) { return track(malloc(size ? size : 1)); }
void *palloc0(Size size) { return track(calloc(1, size ? size : 1)); }

void *SPI_repalloc(void *pointer, Size size) {
    g_allocs.erase(pointer);
    return track(realloc(pointer, size ? size : 1));
}
void *repalloc(void *pointer, Size size) { return SPI_repalloc(pointer, size); }

void SPI_pfree(void *pointer) {
    if (!pointer) return;
    if (g_allocs.erase(pointer)) free(pointer);
}
void pfree(void *pointer) { SPI_pfree(pointer); }

struct varlena *pg_detoast_datum(struct varlena *datum) { return datum; }

void get_typlenbyvalalign(Oid typid, int16 *typlen, bool *typbyval, char *typalign) {
    switch (typid) {
        case INT2OID: *typlen = 2; *typbyval = true; *typalign = TYPALIGN_SHORT; break;
        case INT4OID: *typlen = 4; *typbyval = true; *typalign = TYPALIGN_INT; break;
        case INT8OID: *typlen = 8; *typbyval = true; *typalign = TYPALIGN_DOUBLE; break;
        default: throw std::runtime_error("fake_pg: unsupported array element type");
    }
}

void deconstruct_array(ArrayType *array, Oid elmtype, int elmlen, bool, char,
                       Datum **elemsp, bool **nullsp, int *nelemsp) {
    if (ARR_ELEMTYPE(array) != elmtype) throw std::runtime_error("fake_pg: array type mismatch");
    int n = ArrayGetNItems(ARR_NDIM(array), ARR_DIMS(array));
    auto *elems = static_cast<Datum *>(palloc0(sizeof(Datum) * (n > 0 ? n : 1)));
    auto *nulls = static_cast<bool *>(palloc0(sizeof(bool) * (n > 0 ? n : 1)));
    const char *p = ARR_DATA_PTR(array);
    for (int i = 0; i < n; ++i) {
        if (elmlen == 2) { int16 x; memcpy(&x, p, 2); elems[i] = Int16GetDatum(x); }
        else if (elmlen == 4) { int32 x; memcpy(&x, p, 4); elems[i] = Int32GetDatum(x); }
        else { int64 x; memcpy(&x, p, 8); elems[i] = Int64GetDatum(x); }
        p += elmlen;
    }
    *elemsp = elems;
    if (nullsp) *nullsp = nulls;
    *nelemsp = n;
}

int ArrayGetNItems(int ndim, const int *dims) {
    if (ndim <= 0) return 0;
    long n = 1;
    for (int i = 0; i < ndim; ++i) {
        if (dims[i] < 0) throw std::runtime_error("fake_pg: negative array dimension");
        n *= dims[i];
        if (n > (1 << 20)) throw std::runtime_error("fake_pg: array too large");
    }
    return static_cast<int>(n);
}

// The harnesses never serve NUMERIC columns, so this conversion is unreachable.
Datum numeric_float8_no_overflow(PG_FUNCTION_ARGS) { abort(); }
Datum DirectFunctionCall1Coll(PGFunction, Oid, Datum) { abort(); }

void ProcessInterrupts(void) {}

bool errstart(int elevel, const char *) {
    g_err_level = elevel;
    return elevel >= ERROR;  // DEBUG/LOG/NOTICE messages are dropped
}
bool errstart_cold(int elevel, const char *domain) { return errstart(elevel, domain); }
void errfinish(const char *, int, const char *) {
    if (g_err_level >= ERROR) throw std::runtime_error("ereport(ERROR)");
}
int errmsg(const char *, ...) { return 0; }
int errmsg_internal(const char *, ...) { return 0; }
int errdetail(const char *, ...) { return 0; }
int errhint(const char *, ...) { return 0; }
int errcode(int) { return 0; }

}  // extern "C"
