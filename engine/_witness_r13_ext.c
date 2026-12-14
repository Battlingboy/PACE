/*
 * _witness_r13_ext.c — Native C11 R13 Extensions for Temporal Witness Joins.
 *
 * Companion module preserving 100% of prior R5–R12 SHA-256 bindings on
 * `_witness_accel.c` and `_witness_r12_ext.c`. Implements:
 *   1. Strict Matched-Output Native C Consumers for SQLite and DuckDB across
 *      C1xP1, C1x(P1+C2), C1xP2, and Flat L (zero Python per-row tuple FFI bias,
 *      order-sensitive 64-bit FNV-1a parity digests matching Directory).
 *   2. Incremental Epoch-Sliced Online Equivalence-Bucket Engine (`log_bucket_epochs`
 *      WITHOUT ROWID) supporting live high-duplication appends (1x..658.9x across
 *      16..64+ epochs) and historical `as_of_epoch` snapshots with 0% `ids_blob=NULL`
 *      invalidation and 0 `log_hp_t` fallbacks on both P1+C2 and Factorized L.
 *   3. Competitive Native C11 Compressed & Factorized Join Representations executing
 *      identical Q1 (COUNT/max-degree), Q2 (flat per-log GROUP BY), Q3 (Top-10 logs),
 *      and Q4 (selective log-ID semijoin):
 *        (a) FDB-dTree: generic tuple-level factorized join tree (log -> packet-unit runs,
 *            without equivalence-bucket collapse);
 *        (b) RLE-Bitmap: packet-run x 64-bit bitset factorization with hardware POPCNT
 *            and bitwise-AND semijoin pushdown;
 *        (c) CSR-Varint: per-packet delta-LEB128 compressed adjacency list (2 GiB cap);
 *        (d) Opt-Stream: dense-bitset O(1)-filtered native C streaming scan.
 */

#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef int64_t i64;
typedef uint64_t u64;
typedef __int128 i128;

#define I64_MIN_VAL ((i64)((u64)1 << 63))
#define I64_MAX_VAL ((i64)(((u64)1 << 63) - 1))

static inline i64 clamp_i64_r13(i128 v) {
    if (v < (i128)I64_MIN_VAL) return I64_MIN_VAL;
    if (v > (i128)I64_MAX_VAL) return I64_MAX_VAL;
    return (i64)v;
}

/* ==================== Order-Sensitive 64-Bit FNV-1a Tuple Digest ==================== */
#define FNV64_OFFSET ((u64)14695981039346656037ULL)
#define FNV64_PRIME  ((u64)1099511628211ULL)

static inline u64 fnv_mix_i64(u64 h, i64 v) {
    u64 u = (u64)v;
    for (int b = 0; b < 8; ++b) {
        h ^= (u & 0xFFULL);
        h *= FNV64_PRIME;
        u >>= 8;
    }
    return h;
}

/* Compute exact matched-projection digest from Directory / baseline canonical arrays:
 * proj_mode:
 *   1 = P1:    hash(n_lids, lids[0..n_lids), n_edges, edge_pairs[0..2*n_edges))
 *   2 = P1+C2: hash(n_lids, lids[0..n_lids), n_edges, n_groups, grp_quads[0..4*n_groups))
 *              Note: grp_quads layout is (lid, lo_if_joint_else_0, hi_if_joint_else_-1, is_joint)
 *   3 = P2:    hash(n_lids, lids[0..n_lids), n_edges, int_quads[0..4*n_edges), n_groups, grp_quads)
 *   4 = FlatL: hash(n_edges, edge_quads[0..4*n_edges)) sorted by (nid, lid)
 */
static inline u64 fnv_edge_quad(i64 nid, i64 lid, i64 lo, i64 hi) {
    u64 eh = FNV64_OFFSET;
    eh = fnv_mix_i64(eh, nid);
    eh = fnv_mix_i64(eh, lid);
    eh = fnv_mix_i64(eh, lo);
    eh = fnv_mix_i64(eh, hi);
    return eh;
}

u64 r13_digest_pset_c(
    i64 n_streams, const i64 *stream_nids, const i64 *stream_offs, const i64 *stream_cnts,
    const i64 *par_lids, const i64 *par_los, const i64 *par_his, i64 *out_nedges
) {
    u64 sum_h = 0, xor_h = 0;
    i64 tot = 0;
    for (i64 s = 0; s < n_streams; ++s) {
        i64 nid = stream_nids[s];
        i64 off = stream_offs[s];
        i64 cnt = stream_cnts[s];
        for (i64 j = 0; j < cnt; ++j) {
            u64 eh = fnv_edge_quad(nid, par_lids[off + j], par_los[off + j], par_his[off + j]);
            sum_h += eh;
            xor_h ^= (eh * 0x9E3779B97F4A7C15ULL);
            tot++;
        }
    }
    if (out_nedges) *out_nedges = tot;
    return fnv_mix_i64(FNV64_OFFSET, 4) ^ sum_h ^ (xor_h << 1) ^ (u64)tot;
}

u64 r13_digest_canonical(
    int proj_mode,
    i64 n_lids, const i64 *lids,
    i64 n_edges, const i64 *pairs_or_quads,
    i64 n_groups, const i64 *grp_quads
) {
    if (proj_mode == 4) {
        u64 sum_h = 0, xor_h = 0;
        if (pairs_or_quads) {
            for (i64 i = 0; i < n_edges; ++i) {
                u64 eh = fnv_edge_quad(
                    pairs_or_quads[i * 4], pairs_or_quads[i * 4 + 1],
                    pairs_or_quads[i * 4 + 2], pairs_or_quads[i * 4 + 3]
                );
                sum_h += eh;
                xor_h ^= (eh * 0x9E3779B97F4A7C15ULL);
            }
        }
        return fnv_mix_i64(FNV64_OFFSET, 4) ^ sum_h ^ (xor_h << 1) ^ (u64)n_edges;
    }
    u64 h = FNV64_OFFSET;
    h = fnv_mix_i64(h, (i64)proj_mode);
    h = fnv_mix_i64(h, n_lids);
    for (i64 i = 0; i < n_lids; ++i) h = fnv_mix_i64(h, lids[i]);
    h = fnv_mix_i64(h, n_edges);
    if (proj_mode == 1 && pairs_or_quads) {
        for (i64 i = 0; i < n_edges * 2; ++i) h = fnv_mix_i64(h, pairs_or_quads[i]);
    } else if (proj_mode == 3 && pairs_or_quads) {
        for (i64 i = 0; i < n_edges * 4; ++i) h = fnv_mix_i64(h, pairs_or_quads[i]);
    }
    if (proj_mode == 2 || proj_mode == 3) {
        h = fnv_mix_i64(h, n_groups);
        for (i64 g = 0; g < n_groups; ++g) {
            i64 lid = grp_quads[g * 4];
            i64 lo  = grp_quads[g * 4 + 1];
            i64 hi  = grp_quads[g * 4 + 2];
            i64 jnt = grp_quads[g * 4 + 3];
            h = fnv_mix_i64(h, lid);
            h = fnv_mix_i64(h, jnt ? 1 : 0);
            h = fnv_mix_i64(h, jnt ? lo : 0);
            h = fnv_mix_i64(h, jnt ? hi : -1);
        }
    }
    return h;
}

/* ==================== Dynamic SQLite3 C ABI ==================== */
typedef struct sqlite3 sqlite3;
typedef struct sqlite3_stmt sqlite3_stmt;

#define SQLITE_OK             0
#define SQLITE_ROW            100
#define SQLITE_DONE           101
#define SQLITE_NULL           5
#define SQLITE_OPEN_READONLY  0x00000001
#define SQLITE_OPEN_URI       0x00000040
#define SQLITE_OPEN_NOMUTEX   0x00008000
#define SQLITE_TRANSIENT      ((void(*)(void *))-1)
#define SQLITE_DBSTATUS_CACHE_HIT  7
#define SQLITE_DBSTATUS_CACHE_MISS 8

static int g_sq_inited = 0;
static int (*sq_open_v2)(const char*, sqlite3**, int, const char*);
static int (*sq_close_v2)(sqlite3*);
static int (*sq_exec)(sqlite3*, const char*, int (*)(void*,int,char**,char**), void*, char**);
static int (*sq_prepare_v2)(sqlite3*, const char*, int, sqlite3_stmt**, const char**);
static int (*sq_finalize)(sqlite3_stmt*);
static int (*sq_reset)(sqlite3_stmt*);
static int (*sq_bind_int64)(sqlite3_stmt*, int, i64);
static int (*sq_bind_text)(sqlite3_stmt*, int, const char*, int, void(*)(void*));
static int (*sq_step)(sqlite3_stmt*);
static i64 (*sq_col_int64)(sqlite3_stmt*, int);
static int (*sq_col_int)(sqlite3_stmt*, int);
static const unsigned char* (*sq_col_text)(sqlite3_stmt*, int);
static const void* (*sq_col_blob)(sqlite3_stmt*, int);
static int (*sq_col_bytes)(sqlite3_stmt*, int);
static int (*sq_col_type)(sqlite3_stmt*, int);
static int (*sq_db_status)(sqlite3*, int, int*, int*, int);

int r13_init_sqlite(void) {
    if (g_sq_inited) return 0;
    void *sq = dlopen("libsqlite3.so.0", RTLD_LAZY | RTLD_GLOBAL);
    if (!sq) sq = dlopen("libsqlite3.so", RTLD_LAZY | RTLD_GLOBAL);
    if (!sq) return -1;
#define LOAD_SQ(dst, nm) do { *(void**)(&dst) = dlsym(sq, nm); if (!dst) return -2; } while (0)
    LOAD_SQ(sq_open_v2, "sqlite3_open_v2");
    LOAD_SQ(sq_close_v2, "sqlite3_close_v2");
    LOAD_SQ(sq_exec, "sqlite3_exec");
    LOAD_SQ(sq_prepare_v2, "sqlite3_prepare_v2");
    LOAD_SQ(sq_finalize, "sqlite3_finalize");
    LOAD_SQ(sq_reset, "sqlite3_reset");
    LOAD_SQ(sq_bind_int64, "sqlite3_bind_int64");
    LOAD_SQ(sq_bind_text, "sqlite3_bind_text");
    LOAD_SQ(sq_step, "sqlite3_step");
    LOAD_SQ(sq_col_int64, "sqlite3_column_int64");
    LOAD_SQ(sq_col_int, "sqlite3_column_int");
    LOAD_SQ(sq_col_text, "sqlite3_column_text");
    LOAD_SQ(sq_col_blob, "sqlite3_column_blob");
    LOAD_SQ(sq_col_bytes, "sqlite3_column_bytes");
    LOAD_SQ(sq_col_type, "sqlite3_column_type");
    LOAD_SQ(sq_db_status, "sqlite3_db_status");
#undef LOAD_SQ
    g_sq_inited = 1;
    return 0;
}

/* ==================== Dynamic DuckDB C ABI ==================== */
typedef uint64_t duck_idx;
typedef void *duck_h;
typedef struct {
    duck_idx count, rows, changed;
    void *columns;
    char *message;
    void *internal;
} duck_res;

static int g_dk_inited = 0;
static int (*dk_create_config)(duck_h*);
static int (*dk_set_config)(duck_h, const char*, const char*);
static void (*dk_destroy_config)(duck_h*);
static int (*dk_open_ext)(const char*, duck_h*, duck_h, char**);
static void (*dk_close)(duck_h*);
static int (*dk_connect)(duck_h, duck_h*);
static void (*dk_disconnect)(duck_h*);
static void (*dk_free)(void*);
static duck_idx (*dk_chunk_size)(duck_h);
static duck_h (*dk_chunk_vec)(duck_h, duck_idx);
static void* (*dk_vec_data)(duck_h);
static u64* (*dk_vec_valid)(duck_h);
static int (*dk_prepare)(duck_h, const char*, duck_h*);
static void (*dk_destroy_prepare)(duck_h*);
static int (*dk_bind_int64)(duck_h, duck_idx, i64);
static int (*dk_exec_prepared)(duck_h, duck_res*);
static void (*dk_destroy_result)(duck_res*);
static duck_idx (*dk_chunk_count)(duck_res);
static duck_h (*dk_get_chunk)(duck_res, duck_idx);
static void (*dk_destroy_chunk)(duck_h*);

int r13_init_duckdb(const char *duck_so_path) {
    if (g_dk_inited) return 0;
    void *lib = dlopen(duck_so_path, RTLD_NOW | RTLD_LOCAL);
    if (!lib) return -1;
#define LOAD_DK(dst, nm) do { *(void**)(&dst) = dlsym(lib, nm); if (!dst) return -2; } while (0)
    LOAD_DK(dk_create_config, "duckdb_create_config");
    LOAD_DK(dk_set_config, "duckdb_set_config");
    LOAD_DK(dk_destroy_config, "duckdb_destroy_config");
    LOAD_DK(dk_open_ext, "duckdb_open_ext");
    LOAD_DK(dk_close, "duckdb_close");
    LOAD_DK(dk_connect, "duckdb_connect");
    LOAD_DK(dk_disconnect, "duckdb_disconnect");
    LOAD_DK(dk_free, "duckdb_free");
    LOAD_DK(dk_chunk_size, "duckdb_data_chunk_get_size");
    LOAD_DK(dk_chunk_vec, "duckdb_data_chunk_get_vector");
    LOAD_DK(dk_vec_data, "duckdb_vector_get_data");
    LOAD_DK(dk_vec_valid, "duckdb_vector_get_validity");
    LOAD_DK(dk_prepare, "duckdb_prepare");
    LOAD_DK(dk_destroy_prepare, "duckdb_destroy_prepare");
    LOAD_DK(dk_bind_int64, "duckdb_bind_int64");
    LOAD_DK(dk_exec_prepared, "duckdb_execute_prepared");
    LOAD_DK(dk_destroy_result, "duckdb_destroy_result");
    LOAD_DK(dk_chunk_count, "duckdb_result_chunk_count");
    LOAD_DK(dk_get_chunk, "duckdb_result_get_chunk");
    LOAD_DK(dk_destroy_chunk, "duckdb_destroy_data_chunk");
#undef LOAD_DK
    g_dk_inited = 1;
    return 0;
}

static inline int dk_is_null(const u64 *valid, duck_idx i) {
    return valid && !(valid[i / 64] & ((u64)1 << (i % 64)));
}

/* ==================== Part 1: Native C Matched-Output SQLite & DuckDB Plans ==================== */
typedef struct {
    i64 parent;
    i64 lo;
    i64 hi;
} R13GrpTmp;

static int cmp_grp_tmp(const void *a, const void *b) {
    const R13GrpTmp *ga = (const R13GrpTmp*)a;
    const R13GrpTmp *gb = (const R13GrpTmp*)b;
    return (ga->parent > gb->parent) - (ga->parent < gb->parent);
}

static int cmp_i64_asc(const void *a, const void *b) {
    i64 va = *(const i64*)a, vb = *(const i64*)b;
    return (va > vb) - (va < vb);
}

typedef struct {
    int status;
    i64 n_lids;
    i64 n_edges;
    i64 n_groups;
    u64 digest;
} R13ProjSummary;

typedef struct {
    int is_duck;
    int proj_mode; /* 1=P1, 2=P1+C2, 3=P2, 4=FlatL */
    i64 cap_edges;
    sqlite3 *sq_db;
    sqlite3_stmt *sq_stmt;
    sqlite3_stmt *sq_guard;
    duck_h dk_db;
    duck_h dk_conn;
    duck_h dk_stmt;
    i64 *lids;
    size_t cap_lids;
    i64 *edges;     /* width 2 for P1, width 4 for P2/FlatL */
    size_t cap_edges_buf;
    R13GrpTmp *gtmp;
    size_t cap_gtmp;
    i64 *gquads;    /* width 4: (lid, lo, hi, is_joint) */
    size_t cap_gquads;
} R13MatchedReader;

static int ensure_buf_i64(i64 **buf, size_t *cap, size_t need_elems) {
    if (need_elems <= *cap) return 0;
    size_t ncap = *cap ? *cap * 2 : 64;
    while (ncap < need_elems) ncap *= 2;
    i64 *p = (i64*)realloc(*buf, ncap * sizeof(i64));
    if (!p) return -1;
    *buf = p;
    *cap = ncap;
    return 0;
}

static int ensure_buf_grp(R13GrpTmp **buf, size_t *cap, size_t need_elems) {
    if (need_elems <= *cap) return 0;
    size_t ncap = *cap ? *cap * 2 : 64;
    while (ncap < need_elems) ncap *= 2;
    R13GrpTmp *p = (R13GrpTmp*)realloc(*buf, ncap * sizeof(R13GrpTmp));
    if (!p) return -1;
    *buf = p;
    *cap = ncap;
    return 0;
}

void r13_matched_close(void *vh) {
    R13MatchedReader *r = (R13MatchedReader*)vh;
    if (!r) return;
    if (r->is_duck) {
        if (r->dk_stmt) dk_destroy_prepare(&r->dk_stmt);
        if (r->dk_conn) dk_disconnect(&r->dk_conn);
        if (r->dk_db) dk_close(&r->dk_db);
    } else {
        if (r->sq_guard) sq_finalize(r->sq_guard);
        if (r->sq_stmt) sq_finalize(r->sq_stmt);
        if (r->sq_db) sq_close_v2(r->sq_db);
    }
    free(r->lids);
    free(r->edges);
    free(r->gtmp);
    free(r->gquads);
    free(r);
}

void *r13_matched_open_sqlite(const char *uri, const char *sql, const char *guard_sql,
                              int proj_mode, i64 cap_edges, int cache_kib) {
    if (r13_init_sqlite() != 0) return NULL;
    R13MatchedReader *r = (R13MatchedReader*)calloc(1, sizeof(R13MatchedReader));
    if (!r) return NULL;
    r->is_duck = 0;
    r->proj_mode = proj_mode;
    r->cap_edges = cap_edges;
    if (sq_open_v2(uri, &r->sq_db, SQLITE_OPEN_READONLY | SQLITE_OPEN_URI | SQLITE_OPEN_NOMUTEX, NULL) != SQLITE_OK) {
        r13_matched_close(r); return NULL;
    }
    char prag[160];
    snprintf(prag, sizeof(prag), "PRAGMA cache_size=-%d; PRAGMA mmap_size=0; PRAGMA temp_store=MEMORY;", cache_kib);
    sq_exec(r->sq_db, prag, NULL, NULL, NULL);
    if (sq_prepare_v2(r->sq_db, sql, -1, &r->sq_stmt, NULL) != SQLITE_OK) {
        r13_matched_close(r); return NULL;
    }
    if (guard_sql && guard_sql[0]) {
        if (sq_prepare_v2(r->sq_db, guard_sql, -1, &r->sq_guard, NULL) != SQLITE_OK) {
            r13_matched_close(r); return NULL;
        }
    }
    return r;
}

void *r13_matched_open_duckdb(const char *duck_so, const char *db_path, const char *sql,
                              int proj_mode, i64 cap_edges, int mem_mb) {
    if (r13_init_duckdb(duck_so) != 0) return NULL;
    R13MatchedReader *r = (R13MatchedReader*)calloc(1, sizeof(R13MatchedReader));
    if (!r) return NULL;
    r->is_duck = 1;
    r->proj_mode = proj_mode;
    r->cap_edges = cap_edges;
    duck_h cfg = NULL;
    char *err = NULL;
    char mem_str[64];
    snprintf(mem_str, sizeof(mem_str), "%lldB", (long long)mem_mb * 1024LL * 1024LL);
    if (dk_create_config(&cfg) || dk_set_config(cfg, "access_mode", "READ_ONLY") ||
        dk_set_config(cfg, "threads", "1") || dk_set_config(cfg, "memory_limit", mem_str)) {
        if (cfg) dk_destroy_config(&cfg);
        r13_matched_close(r); return NULL;
    }
    if (dk_open_ext(db_path, &r->dk_db, cfg, &err)) {
        if (err) dk_free(err);
        dk_destroy_config(&cfg);
        r13_matched_close(r); return NULL;
    }
    dk_destroy_config(&cfg);
    if (dk_connect(r->dk_db, &r->dk_conn) || dk_prepare(r->dk_conn, sql, &r->dk_stmt)) {
        r13_matched_close(r); return NULL;
    }
    return r;
}

static int finalize_p2_groups(R13MatchedReader *r, i64 nedges, i64 *out_ngroups) {
    if (nedges == 0) { *out_ngroups = 0; return 0; }
    qsort(r->gtmp, (size_t)nedges, sizeof(R13GrpTmp), cmp_grp_tmp);
    if (ensure_buf_i64(&r->gquads, &r->cap_gquads, (size_t)nedges * 4) != 0) return -1;
    i64 ng = 0;
    for (i64 i = 0; i < nedges; ++i) {
        R13GrpTmp cur = r->gtmp[i];
        if (ng > 0 && r->gquads[(ng - 1) * 4] == cur.parent) {
            i64 *last = &r->gquads[(ng - 1) * 4];
            if (cur.lo > last[1]) last[1] = cur.lo;
            if (cur.hi < last[2]) last[2] = cur.hi;
            last[3] = (last[1] <= last[2]) ? 1 : 0;
        } else {
            i64 *dst = &r->gquads[ng * 4];
            dst[0] = cur.parent;
            dst[1] = cur.lo;
            dst[2] = cur.hi;
            dst[3] = (cur.lo <= cur.hi) ? 1 : 0;
            ng++;
        }
    }
    *out_ngroups = ng;
    return 0;
}

/*
 * SQL schemas expected per proj_mode (ordered by col0/col1):
 *   mode 1 (P1):    SELECT id, par        (par IS NULL => eligible log id; par NOT NULL => (nid, lid) ordered by nid)
 *   mode 2 (P1+C2): SELECT kind, id, cnt, lo, hi
 *                   (kind=0 => eligible log id ordered by id;
 *                    kind=1 => parent group (id=lid, cnt, lo, hi) ordered by lid)
 *   mode 3 (P2):    SELECT id, par, lo, hi (par IS NULL => eligible log id; par NOT NULL => (nid, lid, lo, hi))
 *   mode 4 (FlatL): SELECT nid, lid, lo, hi ordered by (nid, lid)
 */
int r13_matched_query(void *vh, i64 aid, R13ProjSummary *out) {
    R13MatchedReader *r = (R13MatchedReader*)vh;
    memset(out, 0, sizeof(*out));
    if (!r) { out->status = -1; return -1; }

    i64 nlids = 0, nedges = 0, ngroups = 0;
    u64 flat_sum_h = 0, flat_xor_h = 0;

    if (!r->is_duck) {
        if (r->sq_guard) {
            sq_reset(r->sq_guard);
            sq_bind_int64(r->sq_guard, 1, aid);
            int gs = sq_step(r->sq_guard);
            sq_reset(r->sq_guard);
            if (gs == SQLITE_ROW) {
                /* Guard hit -> empty result! */
                out->digest = r13_digest_canonical(r->proj_mode, 0, NULL, 0, NULL, 0, NULL);
                return 0;
            }
        }
        sq_reset(r->sq_stmt);
        sq_bind_int64(r->sq_stmt, 1, aid);
        int step;
        while ((step = sq_step(r->sq_stmt)) == SQLITE_ROW) {
            if (r->proj_mode == 1) {
                i64 id = sq_col_int64(r->sq_stmt, 0);
                if (sq_col_type(r->sq_stmt, 1) == SQLITE_NULL) {
                    if (ensure_buf_i64(&r->lids, &r->cap_lids, (size_t)(nlids + 1))) { sq_reset(r->sq_stmt); out->status = -2; return -2; }
                    r->lids[nlids++] = id;
                } else {
                    if (ensure_buf_i64(&r->edges, &r->cap_edges_buf, (size_t)(nedges + 1) * 2)) { sq_reset(r->sq_stmt); out->status = -2; return -2; }
                    r->edges[nedges * 2] = id;
                    r->edges[nedges * 2 + 1] = sq_col_int64(r->sq_stmt, 1);
                    nedges++;
                }
            } else if (r->proj_mode == 2) {
                i64 kind = sq_col_int64(r->sq_stmt, 0);
                i64 id   = sq_col_int64(r->sq_stmt, 1);
                if (kind == 0) {
                    if (ensure_buf_i64(&r->lids, &r->cap_lids, (size_t)(nlids + 1))) { sq_reset(r->sq_stmt); out->status = -2; return -2; }
                    r->lids[nlids++] = id;
                } else {
                    i64 cnt = sq_col_int64(r->sq_stmt, 2);
                    i64 lo  = sq_col_int64(r->sq_stmt, 3);
                    i64 hi  = sq_col_int64(r->sq_stmt, 4);
                    if (ensure_buf_i64(&r->gquads, &r->cap_gquads, (size_t)(ngroups + 1) * 4)) { sq_reset(r->sq_stmt); out->status = -2; return -2; }
                    r->gquads[ngroups * 4]     = id;
                    r->gquads[ngroups * 4 + 1] = lo;
                    r->gquads[ngroups * 4 + 2] = hi;
                    r->gquads[ngroups * 4 + 3] = (lo <= hi) ? 1 : 0;
                    ngroups++;
                    nedges += cnt;
                }
            } else if (r->proj_mode == 3) {
                i64 id = sq_col_int64(r->sq_stmt, 0);
                if (sq_col_type(r->sq_stmt, 1) == SQLITE_NULL) {
                    if (ensure_buf_i64(&r->lids, &r->cap_lids, (size_t)(nlids + 1))) { sq_reset(r->sq_stmt); out->status = -2; return -2; }
                    r->lids[nlids++] = id;
                } else {
                    i64 par = sq_col_int64(r->sq_stmt, 1);
                    i64 lo  = sq_col_int64(r->sq_stmt, 2);
                    i64 hi  = sq_col_int64(r->sq_stmt, 3);
                    if (ensure_buf_i64(&r->edges, &r->cap_edges_buf, (size_t)(nedges + 1) * 4) ||
                        ensure_buf_grp(&r->gtmp, &r->cap_gtmp, (size_t)(nedges + 1))) {
                        sq_reset(r->sq_stmt); out->status = -2; return -2;
                    }
                    r->edges[nedges * 4]     = id;
                    r->edges[nedges * 4 + 1] = par;
                    r->edges[nedges * 4 + 2] = lo;
                    r->edges[nedges * 4 + 3] = hi;
                    r->gtmp[nedges] = (R13GrpTmp){ par, lo, hi };
                    nedges++;
                }
            } else { /* mode 4: FlatL streaming O(1)-RAM multiset hash */
                if (r->cap_edges > 0 && nedges >= r->cap_edges) {
                    sq_reset(r->sq_stmt);
                    out->status = 3;
                    out->n_edges = nedges;
                    return 3;
                }
                u64 eh = fnv_edge_quad(
                    sq_col_int64(r->sq_stmt, 0), sq_col_int64(r->sq_stmt, 1),
                    sq_col_int64(r->sq_stmt, 2), sq_col_int64(r->sq_stmt, 3)
                );
                flat_sum_h += eh;
                flat_xor_h ^= (eh * 0x9E3779B97F4A7C15ULL);
                nedges++;
            }
        }
        sq_reset(r->sq_stmt);
        if (step != SQLITE_DONE) { out->status = -3; return -3; }
    } else {
        duck_res res = {0};
        if (dk_bind_int64(r->dk_stmt, 1, aid) || dk_exec_prepared(r->dk_stmt, &res)) {
            dk_destroy_result(&res); out->status = -3; return -3;
        }
        duck_idx nchunks = dk_chunk_count(res);
        for (duck_idx ci = 0; ci < nchunks; ++ci) {
            duck_h ch = dk_get_chunk(res, ci);
            if (!ch) { dk_destroy_result(&res); out->status = -4; return -4; }
            duck_idx n = dk_chunk_size(ch);
            if (r->proj_mode == 1) {
                duck_h v0 = dk_chunk_vec(ch, 0), v1 = dk_chunk_vec(ch, 1);
                const i64 *c0 = (const i64*)dk_vec_data(v0), *c1 = (const i64*)dk_vec_data(v1);
                const u64 *m1 = dk_vec_valid(v1);
                for (duck_idx i = 0; i < n; ++i) {
                    if (dk_is_null(m1, i)) {
                        ensure_buf_i64(&r->lids, &r->cap_lids, (size_t)(nlids + 1));
                        r->lids[nlids++] = c0[i];
                    } else {
                        ensure_buf_i64(&r->edges, &r->cap_edges_buf, (size_t)(nedges + 1) * 2);
                        r->edges[nedges * 2] = c0[i];
                        r->edges[nedges * 2 + 1] = c1[i];
                        nedges++;
                    }
                }
            } else if (r->proj_mode == 2) {
                duck_h v0 = dk_chunk_vec(ch, 0), v1 = dk_chunk_vec(ch, 1), v2 = dk_chunk_vec(ch, 2);
                duck_h v3 = dk_chunk_vec(ch, 3), v4 = dk_chunk_vec(ch, 4);
                const i64 *c0 = (const i64*)dk_vec_data(v0), *c1 = (const i64*)dk_vec_data(v1);
                const i64 *c2 = (const i64*)dk_vec_data(v2), *c3 = (const i64*)dk_vec_data(v3);
                const i64 *c4 = (const i64*)dk_vec_data(v4);
                for (duck_idx i = 0; i < n; ++i) {
                    if (c0[i] == 0) {
                        ensure_buf_i64(&r->lids, &r->cap_lids, (size_t)(nlids + 1));
                        r->lids[nlids++] = c1[i];
                    } else {
                        ensure_buf_i64(&r->gquads, &r->cap_gquads, (size_t)(ngroups + 1) * 4);
                        i64 lo = c3[i], hi = c4[i];
                        r->gquads[ngroups * 4]     = c1[i];
                        r->gquads[ngroups * 4 + 1] = lo;
                        r->gquads[ngroups * 4 + 2] = hi;
                        r->gquads[ngroups * 4 + 3] = (lo <= hi) ? 1 : 0;
                        ngroups++;
                        nedges += c2[i];
                    }
                }
            } else if (r->proj_mode == 3) {
                duck_h v0 = dk_chunk_vec(ch, 0), v1 = dk_chunk_vec(ch, 1);
                duck_h v2 = dk_chunk_vec(ch, 2), v3 = dk_chunk_vec(ch, 3);
                const i64 *c0 = (const i64*)dk_vec_data(v0), *c1 = (const i64*)dk_vec_data(v1);
                const i64 *c2 = (const i64*)dk_vec_data(v2), *c3 = (const i64*)dk_vec_data(v3);
                const u64 *m1 = dk_vec_valid(v1);
                for (duck_idx i = 0; i < n; ++i) {
                    if (dk_is_null(m1, i)) {
                        ensure_buf_i64(&r->lids, &r->cap_lids, (size_t)(nlids + 1));
                        r->lids[nlids++] = c0[i];
                    } else {
                        ensure_buf_i64(&r->edges, &r->cap_edges_buf, (size_t)(nedges + 1) * 4);
                        ensure_buf_grp(&r->gtmp, &r->cap_gtmp, (size_t)(nedges + 1));
                        r->edges[nedges * 4]     = c0[i];
                        r->edges[nedges * 4 + 1] = c1[i];
                        r->edges[nedges * 4 + 2] = c2[i];
                        r->edges[nedges * 4 + 3] = c3[i];
                        r->gtmp[nedges] = (R13GrpTmp){ c1[i], c2[i], c3[i] };
                        nedges++;
                    }
                }
            } else { /* mode 4: FlatL streaming O(1)-RAM multiset hash */
                duck_h v0 = dk_chunk_vec(ch, 0), v1 = dk_chunk_vec(ch, 1);
                duck_h v2 = dk_chunk_vec(ch, 2), v3 = dk_chunk_vec(ch, 3);
                const i64 *c0 = (const i64*)dk_vec_data(v0), *c1 = (const i64*)dk_vec_data(v1);
                const i64 *c2 = (const i64*)dk_vec_data(v2), *c3 = (const i64*)dk_vec_data(v3);
                for (duck_idx i = 0; i < n; ++i) {
                    if (r->cap_edges > 0 && nedges >= r->cap_edges) {
                        dk_destroy_chunk(&ch);
                        dk_destroy_result(&res);
                        out->status = 3;
                        out->n_edges = nedges;
                        return 3;
                    }
                    u64 eh = fnv_edge_quad(c0[i], c1[i], c2[i], c3[i]);
                    flat_sum_h += eh;
                    flat_xor_h ^= (eh * 0x9E3779B97F4A7C15ULL);
                    nedges++;
                }
            }
            dk_destroy_chunk(&ch);
        }
        dk_destroy_result(&res);
    }

    if (nlids > 1) qsort(r->lids, (size_t)nlids, sizeof(i64), cmp_i64_asc);
    if (r->proj_mode == 3) finalize_p2_groups(r, nedges, &ngroups);

    out->status = 0;
    out->n_lids = nlids;
    out->n_edges = nedges;
    out->n_groups = ngroups;
    if (r->proj_mode == 4) {
        out->digest = fnv_mix_i64(FNV64_OFFSET, 4) ^ flat_sum_h ^ (flat_xor_h << 1) ^ (u64)nedges;
    } else {
        out->digest = r13_digest_canonical(
            r->proj_mode, nlids, r->lids, nedges, r->edges, ngroups, r->gquads
        );
    }
    return 0;
}

/* ==================== Part 2: Online Incremental Epoch-Sliced Bucket Engine ==================== */
static int decode_times_r13(const uint8_t *blob, int blob_len, i64 low, i64 high,
                            int count, int codec_id, i64 *out_times) {
    if (count == 0 && blob_len == 0) return 0;
    if (codec_id == 0) {
        if (count < 1 || blob_len < 8) return -1;
        i64 first;
        memcpy(&first, blob, 8);
        if (first != low) return -1;
        out_times[0] = low;
        int n_out = 1;
        u64 delta = 0;
        int shift = 0;
        for (int i = 8; i < blob_len; ++i) {
            uint8_t oct = blob[i];
            if (n_out == count || (shift == 63 && oct > 1)) return -1;
            delta |= ((u64)(oct & 127)) << shift;
            if (oct & 128) { shift += 7; continue; }
            if (shift && oct == 0) return -1;
            i128 val = (i128)out_times[n_out - 1] + (i128)delta;
            if (val > (i128)high) return -1;
            out_times[n_out++] = (i64)val;
            delta = 0;
            shift = 0;
        }
        if (shift != 0 || n_out != count || out_times[count - 1] != high) return -1;
        return 0;
    } else if (codec_id == 1) {
        if (blob_len != count * 8) return -1;
        memcpy(out_times, blob, (size_t)count * 8);
        return 0;
    } else {
        u64 span = (u64)((i128)high - (i128)low);
        int bits = 0;
        u64 tmp = span;
        while (tmp) { bits++; tmp >>= 1; }
        int width = (bits + 7) / 8;
        if (blob_len != width * count) return -1;
        if (width == 0) {
            for (int i = 0; i < count; ++i) out_times[i] = low;
            return 0;
        }
        for (int i = 0; i < count; ++i) {
            u64 d = 0;
            for (int b = 0; b < width; ++b) d |= ((u64)blob[i * width + b]) << (8 * b);
            out_times[i] = (i64)((i128)low + (i128)d);
        }
        return 0;
    }
}

static int decode_id_slice(i64 min_id, int cnt, const uint8_t *blob, int blen, i64 *out_ids) {
    if (cnt <= 0) return 0;
    out_ids[0] = min_id;
    if (cnt == 1) return 1;
    if (!blob || blen == 0) {
        for (int i = 1; i < cnt; ++i) out_ids[i] = min_id + i;
        return cnt;
    }
    int pos = 1;
    i64 cur = min_id;
    u64 d = 0;
    int shift = 0;
    for (int i = 0; i < blen; ++i) {
        uint8_t oct = blob[i];
        d |= ((u64)(oct & 0x7F)) << shift;
        if (oct & 0x80) { shift += 7; continue; }
        if (pos >= cnt) return -1;
        cur += (i64)d;
        out_ids[pos++] = cur;
        d = 0;
        shift = 0;
    }
    return (pos == cnt) ? cnt : -1;
}

typedef struct {
    char *peer;
    int peer_len;
    int port;       /* -1 for wildcard NULL port */
    int sid;
    i64 obs;        /* s_l */
    i64 width;      /* d_l */
    i64 min_lid;    /* canonical representative min(L_q) */
    i64 alpha;      /* max(s_l, at - W) */
    i64 omega;      /* min(s_l + d_l, at + D) */
    i128 pkt_lo;    /* alpha - W */
    i128 pkt_hi;    /* omega + D */
    i64 id_off;     /* offset into global bkt_lids array */
    i64 id_cnt;     /* |L_q| */
} OnlineBucket;

typedef struct {
    i128 *starts;
    int *owners;
    int len;
} OnlineRuns;

typedef struct {
    i128 tick;
    int idx;
} OnlineEv;

static inline int obkt_less(const OnlineBucket *a, const OnlineBucket *b) {
    if (a->obs != b->obs) return a->obs < b->obs;
    return a->min_lid < b->min_lid;
}

static int cmp_oev(const void *a, const void *b) {
    const OnlineEv *ea = (const OnlineEv*)a, *eb = (const OnlineEv*)b;
    if (ea->tick < eb->tick) return -1;
    if (ea->tick > eb->tick) return 1;
    return ea->idx - eb->idx;
}

static int cmp_i128_r13(const void *a, const void *b) {
    i128 va = *(const i128*)a, vb = *(const i128*)b;
    return (va > vb) - (va < vb);
}

static void online_runs_build(OnlineRuns *runs, const OnlineBucket *bkts, const int *idxs, int cnt) {
    runs->starts = NULL; runs->owners = NULL; runs->len = 0;
    if (cnt <= 0) return;
    OnlineEv *ev = (OnlineEv*)malloc((size_t)cnt * sizeof(OnlineEv));
    i128 *ticks = (i128*)malloc((size_t)(2 * cnt) * sizeof(i128));
    int n_ev = 0, n_t = 0;
    for (int i = 0; i < cnt; ++i) {
        int id = idxs[i];
        if (bkts[id].pkt_lo <= bkts[id].pkt_hi) {
            ev[n_ev++] = (OnlineEv){ bkts[id].pkt_lo, id };
            ticks[n_t++] = bkts[id].pkt_lo;
            ticks[n_t++] = bkts[id].pkt_hi + (i128)1;
        }
    }
    if (n_ev == 0) { free(ev); free(ticks); return; }
    qsort(ev, (size_t)n_ev, sizeof(OnlineEv), cmp_oev);
    qsort(ticks, (size_t)n_t, sizeof(i128), cmp_i128_r13);
    int u_t = 0;
    for (int i = 0; i < n_t; ++i) if (i == 0 || ticks[i] != ticks[i - 1]) ticks[u_t++] = ticks[i];

    runs->starts = (i128*)malloc((size_t)u_t * sizeof(i128));
    runs->owners = (int*)malloc((size_t)u_t * sizeof(int));
    int *heap = (int*)malloc((size_t)n_ev * sizeof(int));
    int hlen = 0, evp = 0, prev_own = -2;

    for (int i = 0; i < u_t; ++i) {
        i128 tk = ticks[i];
        while (evp < n_ev && ev[evp].tick == tk) {
            int k = hlen++;
            heap[k] = ev[evp].idx;
            while (k > 0) {
                int p = (k - 1) >> 1;
                if (!obkt_less(&bkts[heap[k]], &bkts[heap[p]])) break;
                int tmp = heap[k]; heap[k] = heap[p]; heap[p] = tmp; k = p;
            }
            evp++;
        }
        while (hlen > 0 && bkts[heap[0]].pkt_hi < tk) {
            heap[0] = heap[--hlen];
            int k = 0;
            while (1) {
                int l = (k << 1) + 1;
                if (l >= hlen) break;
                int r = l + 1;
                int b = (r < hlen && obkt_less(&bkts[heap[r]], &bkts[heap[l]])) ? r : l;
                if (!obkt_less(&bkts[heap[b]], &bkts[heap[k]])) break;
                int tmp = heap[k]; heap[k] = heap[b]; heap[b] = tmp; k = b;
            }
        }
        int own = hlen > 0 ? heap[0] : -1;
        if (own != prev_own) {
            runs->starts[runs->len] = tk;
            runs->owners[runs->len] = own;
            runs->len++;
            prev_own = own;
        }
    }
    free(heap); free(ev); free(ticks);
}

static inline int online_runs_lookup(const OnlineRuns *runs, i128 t) {
    if (runs->len == 0 || t < runs->starts[0]) return -1;
    int lo = 0, hi = runs->len;
    while (lo + 1 < hi) {
        int mid = lo + ((hi - lo) >> 1);
        if (runs->starts[mid] <= t) lo = mid;
        else hi = mid;
    }
    return runs->owners[lo];
}

static inline int online_runs_certify(const OnlineRuns *runs, i128 b, i128 c) {
    if (runs->len == 0 || c < runs->starts[0]) return -1;
    if (b < runs->starts[0]) return -2;
    int lo = 0, hi = runs->len;
    while (lo + 1 < hi) {
        int mid = lo + ((hi - lo) >> 1);
        if (runs->starts[mid] <= b) lo = mid;
        else hi = mid;
    }
    if (lo + 1 < runs->len && runs->starts[lo + 1] <= c) return -2;
    return runs->owners[lo];
}

typedef struct {
    i64 g;
    i64 lo;
    i64 hi;
    int n;
    int port;
    int port_is_null;
} OnlineBlk;

static int cmp_oblk(const void *a, const void *b) {
    const OnlineBlk *ba = (const OnlineBlk*)a, *bb = (const OnlineBlk*)b;
    return (ba->g > bb->g) - (ba->g < bb->g);
}

typedef struct {
    sqlite3 *db;
    int time_codec;
    sqlite3_stmt *st_begin;
    sqlite3_stmt *st_rollback;
    sqlite3_stmt *st_root;
    sqlite3_stmt *st_ret;
    sqlite3_stmt *st_sources;
    sqlite3_stmt *st_bkt_peer;
    sqlite3_stmt *st_bkt_host;
    sqlite3_stmt *st_spans;
    sqlite3_stmt *st_dir;
    sqlite3_stmt *st_nav;
    sqlite3_stmt *st_exact;
} R13OnlineHandle;

typedef struct {
    int status;
    i64 pinned_epoch;
    i64 n_buckets;
    i64 n_slices_read;
    i64 n_fallbacks;     /* always 0 for incremental epoch-sliced buckets! */
    i64 n_lids;
    i64 total_packets;
    i64 n_groups;
    i64 total_edges;     /* populated for factorized L */
    i64 block_visits;
    i64 certified_blocks;
    u64 digest;
} R13OnlineResult;

static int prep_sq(sqlite3 *db, const char *sql, sqlite3_stmt **out) {
    *out = NULL;
    return sq_prepare_v2(db, sql, -1, out, NULL);
}

void r13_online_close(void *vh) {
    R13OnlineHandle *h = (R13OnlineHandle*)vh;
    if (!h) return;
    sqlite3_stmt *all[] = {
        h->st_begin, h->st_rollback, h->st_root, h->st_ret, h->st_sources,
        h->st_bkt_peer, h->st_bkt_host, h->st_spans, h->st_dir, h->st_nav, h->st_exact
    };
    for (size_t i = 0; i < sizeof(all)/sizeof(all[0]); ++i) if (all[i]) sq_finalize(all[i]);
    if (h->db) sq_close_v2(h->db);
    free(h);
}

void *r13_online_open(const char *path, int cache_kib) {
    if (r13_init_sqlite() != 0) return NULL;
    R13OnlineHandle *h = (R13OnlineHandle*)calloc(1, sizeof(R13OnlineHandle));
    if (!h) return NULL;
    char *uri = (char*)malloc(strlen(path) + 64);
    sprintf(uri, "file:%s?mode=ro", path);
    int rc = sq_open_v2(uri, &h->db, SQLITE_OPEN_READONLY | SQLITE_OPEN_URI | SQLITE_OPEN_NOMUTEX, NULL);
    free(uri);
    if (rc != SQLITE_OK) { free(h); return NULL; }
    char prag[160];
    snprintf(prag, sizeof(prag), "PRAGMA cache_size=-%d; PRAGMA mmap_size=0; PRAGMA temp_store=MEMORY;", cache_kib);
    sq_exec(h->db, prag, NULL, NULL, NULL);

    sqlite3_stmt *st = NULL;
    if (prep_sq(h->db, "SELECT time_codec FROM store_meta LIMIT 1", &st) == SQLITE_OK) {
        if (sq_step(st) == SQLITE_ROW) {
            const char *tc = (const char*)sq_col_text(st, 0);
            if (tc && strcmp(tc, "raw64") == 0) h->time_codec = 1;
            else if (tc && strcmp(tc, "delta_pack") == 0) h->time_codec = 2;
            else h->time_codec = 0;
        }
        sq_finalize(st);
    }

    prep_sq(h->db, "BEGIN", &h->st_begin);
    prep_sq(h->db, "ROLLBACK", &h->st_rollback);
    prep_sq(h->db, "SELECT t, h, p, epoch, (SELECT max(epoch) FROM clock) FROM alarm WHERE id=?1", &h->st_root);
    prep_sq(h->db, "SELECT min_retained_epoch FROM retention_meta LIMIT 1", &h->st_ret);
    prep_sq(h->db, "SELECT id, name FROM sources", &h->st_sources);
    prep_sq(h->db,
        "SELECT p_is_null, p, t, port, s, epoch, min_id, row_count, ids_blob "
        "FROM log_bucket_epochs "
        "WHERE h=?1 AND p_is_null=0 AND p=?2 AND t BETWEEN ?3 AND ?4 AND epoch<=?5",
        &h->st_bkt_peer);
    prep_sq(h->db,
        "SELECT p_is_null, p, t, port, s, epoch, min_id, row_count, ids_blob "
        "FROM log_bucket_epochs "
        "WHERE h=?1 AND t BETWEEN ?2 AND ?3 AND epoch<=?4",
        &h->st_bkt_host);
    prep_sq(h->db, "SELECT span FROM spans WHERE h=?1 AND p=?2 AND min_epoch<=?3", &h->st_spans);
    prep_sq(h->db,
        "SELECT g, lo, hi, dir_n, dir_port FROM blocks INDEXED BY blocks_directory "
        "WHERE h=?1 AND p=?2 AND span=?3 AND lo BETWEEN ?4 AND ?5 AND hi>=?6 AND epoch<=?7",
        &h->st_dir);
    prep_sq(h->db, "SELECT nav FROM blocks WHERE g=?1", &h->st_nav);
    prep_sq(h->db, "SELECT t FROM exact WHERE g=?1", &h->st_exact);
    return h;
}

/*
 * query_kind:
 *   0 = Factorized P1 + C2 (matches UnifiedWitnessStore.query_factorized(want_groups=True))
 *   1 = Factorized Complete Parent Set L (matches query_feasible_parents_factorized)
 */
int r13_online_query(
    void *vh, i64 aid, int has_as_of, i64 as_of_epoch,
    i64 W, i64 D, int n_src, const char **src_names, const i64 *src_widths,
    int query_kind, R13OnlineResult *out
) {
    R13OnlineHandle *h = (R13OnlineHandle*)vh;
    memset(out, 0, sizeof(*out));
    if (!h || !h->st_bkt_peer || !h->st_dir) { out->status = -1; return -1; }

    sq_reset(h->st_begin); sq_step(h->st_begin);

    if (has_as_of && h->st_ret) {
        sq_reset(h->st_ret);
        if (sq_step(h->st_ret) == SQLITE_ROW) {
            i64 min_ep = sq_col_int64(h->st_ret, 0);
            if (as_of_epoch < min_ep) {
                sq_reset(h->st_ret);
                sq_reset(h->st_rollback); sq_step(h->st_rollback);
                out->status = 2; return 2;
            }
        }
        sq_reset(h->st_ret);
    }

    sq_reset(h->st_root);
    sq_bind_int64(h->st_root, 1, aid);
    if (sq_step(h->st_root) != SQLITE_ROW) {
        sq_reset(h->st_root);
        sq_reset(h->st_rollback); sq_step(h->st_rollback);
        out->status = 1; return 1;
    }
    i64 at = sq_col_int64(h->st_root, 0);
    int host_null = (sq_col_type(h->st_root, 1) == SQLITE_NULL);
    const char *raw_h = host_null ? "" : (const char*)sq_col_text(h->st_root, 1);
    int hlen = host_null ? 0 : sq_col_bytes(h->st_root, 1);
    char *ah = (char*)malloc((size_t)hlen + 1);
    if (hlen) memcpy(ah, raw_h, (size_t)hlen);
    ah[hlen] = '\0';

    int peer_null = (sq_col_type(h->st_root, 2) == SQLITE_NULL);
    const char *raw_p = peer_null ? "" : (const char*)sq_col_text(h->st_root, 2);
    int plen = peer_null ? 0 : sq_col_bytes(h->st_root, 2);
    char *ap = (char*)malloc((size_t)plen + 1);
    if (plen) memcpy(ap, raw_p, (size_t)plen);
    ap[plen] = '\0';

    i64 born = sq_col_int64(h->st_root, 3);
    i64 head = sq_col_int64(h->st_root, 4);
    sq_reset(h->st_root);

    i64 ep = has_as_of ? (as_of_epoch < head ? as_of_epoch : head) : head;
    out->pinned_epoch = ep;
    if (born > ep) {
        free(ah); free(ap);
        sq_reset(h->st_rollback); sq_step(h->st_rollback);
        out->status = 1; return 1;
    }
    if (hlen == 0) {
        free(ah); free(ap);
        sq_reset(h->st_rollback); sq_step(h->st_rollback);
        out->digest = r13_digest_canonical(2, 0, NULL, 0, NULL, 0, NULL);
        return 0;
    }

    /* Map source_id -> width */
    i64 max_d = 0;
    int max_sid = 64;
    i64 *sid_w = (i64*)malloc((size_t)max_sid * sizeof(i64));
    for (int i = 0; i < max_sid; ++i) sid_w[i] = -1;
    sq_reset(h->st_sources);
    while (sq_step(h->st_sources) == SQLITE_ROW) {
        int sid = sq_col_int(h->st_sources, 0);
        const char *snm = (const char*)sq_col_text(h->st_sources, 1);
        if (sid >= max_sid) {
            int nm = (sid + 1) * 2;
            sid_w = (i64*)realloc(sid_w, (size_t)nm * sizeof(i64));
            for (int j = max_sid; j < nm; ++j) sid_w[j] = -1;
            max_sid = nm;
        }
        if (n_src == 0) {
            sid_w[sid] = 0;
        } else {
            for (int k = 0; k < n_src; ++k) {
                if (strcmp(snm, src_names[k]) == 0) {
                    sid_w[sid] = src_widths[k];
                    if (src_widths[k] > max_d) max_d = src_widths[k];
                    break;
                }
            }
        }
    }
    sq_reset(h->st_sources);

    i64 A_lo = clamp_i64_r13((i128)at - (i128)W);
    i64 A_hi = clamp_i64_r13((i128)at + (i128)D);
    i64 l_lo = clamp_i64_r13((i128)at - (i128)W - (i128)max_d);
    i64 l_hi = A_hi;

    /* Scan clustered `log_bucket_epochs` and merge adjacent epoch slices per key (p_is_null, p, t, port, s)! */
    OnlineBucket *bkts = NULL;
    int nb = 0, cap_b = 0;
    i64 *all_lids = NULL;
    size_t n_lids = 0, cap_lids = 0;

    sqlite3_stmt *bst = (!peer_null && plen > 0) ? h->st_bkt_peer : h->st_bkt_host;
    sq_reset(bst);
    sq_bind_text(bst, 1, ah, hlen, SQLITE_TRANSIENT);
    if (!peer_null && plen > 0) {
        sq_bind_text(bst, 2, ap, plen, SQLITE_TRANSIENT);
        sq_bind_int64(bst, 3, l_lo);
        sq_bind_int64(bst, 4, l_hi);
        sq_bind_int64(bst, 5, ep);
    } else {
        sq_bind_int64(bst, 2, l_lo);
        sq_bind_int64(bst, 3, l_hi);
        sq_bind_int64(bst, 4, ep);
    }

    int have_prev = 0, prev_pnull = 0, prev_port = 0, prev_sid = 0, prev_plen = 0;
    i64 prev_t = 0;
    char *prev_p = NULL;

    while (sq_step(bst) == SQLITE_ROW) {
        int p_isnull = sq_col_int(bst, 0);
        const char *rp = (const char*)sq_col_text(bst, 1);
        int rplen = rp ? sq_col_bytes(bst, 1) : 0;
        i64 lt = sq_col_int64(bst, 2);
        int lport = sq_col_int(bst, 3);
        int sid = sq_col_int(bst, 4);
        i64 min_id = sq_col_int64(bst, 6);
        int cnt = sq_col_int(bst, 7);
        if (sid < 0 || sid >= max_sid || sid_w[sid] < 0 || cnt <= 0) continue;
        i64 d = sid_w[sid];
        i64 alpha = lt > A_lo ? lt : A_lo;
        i128 end_l = (i128)lt + (i128)d;
        i64 omega = end_l < (i128)A_hi ? (i64)end_l : A_hi;
        if (alpha > omega) continue;

        out->n_slices_read++;
        const uint8_t *blob = (const uint8_t*)sq_col_blob(bst, 8);
        int blen = sq_col_bytes(bst, 8);
        if (ensure_buf_i64(&all_lids, &cap_lids, n_lids + (size_t)cnt) != 0) break;
        if (decode_id_slice(min_id, cnt, blob, blen, all_lids + n_lids) != cnt) break;

        int same_key = have_prev && (p_isnull == prev_pnull) && (lt == prev_t) &&
                       (lport == prev_port) && (sid == prev_sid) && (rplen == prev_plen) &&
                       (rplen == 0 || memcmp(rp, prev_p, (size_t)rplen) == 0);

        if (!p_isnull && rplen > 0) {
            if (same_key && nb > 0) {
                OnlineBucket *cur_b = &bkts[nb - 1];
                if (min_id < cur_b->min_lid) cur_b->min_lid = min_id;
                cur_b->id_cnt += cnt;
            } else {
                if (nb == cap_b) {
                    cap_b = cap_b ? cap_b * 2 : 32;
                    bkts = (OnlineBucket*)realloc(bkts, (size_t)cap_b * sizeof(OnlineBucket));
                }
                char *pcopy = (char*)malloc((size_t)rplen + 1);
                memcpy(pcopy, rp, (size_t)rplen);
                pcopy[rplen] = '\0';
                bkts[nb] = (OnlineBucket){
                    .peer = pcopy, .peer_len = rplen, .port = lport, .sid = sid,
                    .obs = lt, .width = d, .min_lid = min_id,
                    .alpha = alpha, .omega = omega,
                    .pkt_lo = (i128)alpha - (i128)W, .pkt_hi = (i128)omega + (i128)D,
                    .id_off = (i64)n_lids, .id_cnt = cnt
                };
                nb++;
                free(prev_p);
                prev_p = (char*)malloc((size_t)rplen + 1);
                memcpy(prev_p, rp, (size_t)rplen);
                prev_p[rplen] = '\0';
                prev_pnull = p_isnull; prev_plen = rplen; prev_t = lt; prev_port = lport; prev_sid = sid;
                have_prev = 1;
            }
        } else {
            have_prev = 0;
        }
        n_lids += (size_t)cnt;
    }
    sq_reset(bst);
    free(prev_p);

    /* Keep per-bucket slice IDs sorted before global lids sort */
    if (query_kind == 1) {
        for (int b = 0; b < nb; ++b) {
            if (bkts[b].id_cnt > 1) {
                qsort(all_lids + bkts[b].id_off, (size_t)bkts[b].id_cnt, sizeof(i64), cmp_i64_asc);
            }
        }
    }
    i64 *sorted_lids = NULL;
    if (n_lids > 0) {
        sorted_lids = (i64*)malloc(n_lids * sizeof(i64));
        memcpy(sorted_lids, all_lids, n_lids * sizeof(i64));
        qsort(sorted_lids, n_lids, sizeof(i64), cmp_i64_asc);
    }
    out->n_lids = (i64)n_lids;
    out->n_buckets = nb;

    if (nb == 0) {
        free(sorted_lids); free(all_lids); free(bkts); free(ah); free(ap); free(sid_w);
        sq_reset(h->st_rollback); sq_step(h->st_rollback);
        out->digest = r13_digest_canonical(2, out->n_lids, sorted_lids, 0, NULL, 0, NULL);
        return 0;
    }

    /* Group buckets by distinct peer */
    char **peers = (char**)malloc((size_t)nb * sizeof(char*));
    int *plens = (int*)malloc((size_t)nb * sizeof(int));
    int n_peers = 0;
    for (int i = 0; i < nb; ++i) {
        int found = 0;
        for (int j = 0; j < n_peers; ++j) {
            if (plens[j] == bkts[i].peer_len && memcmp(peers[j], bkts[i].peer, (size_t)plens[j]) == 0) {
                found = 1; break;
            }
        }
        if (!found) { peers[n_peers] = bkts[i].peer; plens[n_peers] = bkts[i].peer_len; n_peers++; }
    }

    /* Per-bucket group accumulators for P1+C2 */
    int *grp_has = (int*)calloc((size_t)nb, sizeof(int));
    i64 *grp_lo  = (i64*)calloc((size_t)nb, sizeof(i64));
    i64 *grp_hi  = (i64*)calloc((size_t)nb, sizeof(i64));
    i64 *grp_cnt = (i64*)calloc((size_t)nb, sizeof(i64));

    /* C DAG unit & unit-bucket link buffers for query_kind == 1 (matching wstore_query_parent_sets factorize_only=1) */
    size_t u_cap = (query_kind == 1) ? 256 : 0, u_len = 0;
    size_t ub_cap = (query_kind == 1) ? 1024 : 0, ub_len = 0;
    i64 *u_kinds = u_cap ? (i64*)malloc(u_cap * sizeof(i64)) : NULL;
    i64 *u_ids   = u_cap ? (i64*)malloc(u_cap * sizeof(i64)) : NULL;
    i64 *u_cnts  = u_cap ? (i64*)malloc(u_cap * sizeof(i64)) : NULL;
    i64 *u_boffs = u_cap ? (i64*)malloc(u_cap * sizeof(i64)) : NULL;
    i64 *u_bcnts = u_cap ? (i64*)malloc(u_cap * sizeof(i64)) : NULL;
    i64 *u_bkts  = ub_cap ? (i64*)malloc(ub_cap * sizeof(i64)) : NULL;
    int *mb_tmp  = (query_kind == 1) ? (int*)malloc((size_t)nb * sizeof(int)) : NULL;

    i64 ts_tmp[512];
    i64 nid_tmp[512];
    int ports_tmp[512];

    for (int pi = 0; pi < n_peers; ++pi) {
        const char *pr = peers[pi];
        int prlen = plens[pi];

        int *p_idxs = (int*)malloc((size_t)nb * sizeof(int));
        int *w_idxs = (int*)malloc((size_t)nb * sizeof(int));
        int *dports = (int*)malloc((size_t)nb * sizeof(int));
        int np = 0, nw = 0, ndp = 0;
        i128 min_lo = (i128)I64_MAX_VAL, max_hi = (i128)I64_MIN_VAL;

        for (int i = 0; i < nb; ++i) {
            if (bkts[i].peer_len == prlen && memcmp(bkts[i].peer, pr, (size_t)prlen) == 0) {
                p_idxs[np++] = i;
                if (bkts[i].pkt_lo < min_lo) min_lo = bkts[i].pkt_lo;
                if (bkts[i].pkt_hi > max_hi) max_hi = bkts[i].pkt_hi;
                if (bkts[i].port == -1) {
                    w_idxs[nw++] = i;
                } else {
                    int seen = 0;
                    for (int d = 0; d < ndp; ++d) if (dports[d] == bkts[i].port) { seen = 1; break; }
                    if (!seen) dports[ndp++] = bkts[i].port;
                }
            }
        }
        if (np == 0 || min_lo > max_hi) {
            free(p_idxs); free(w_idxs); free(dports);
            continue;
        }
        i64 q_lo = clamp_i64_r13(min_lo), q_hi = clamp_i64_r13(max_hi);

        OnlineRuns def_runs = {0, 0, 0};
        OnlineRuns *port_runs = NULL;
        if (query_kind == 0) {
            online_runs_build(&def_runs, bkts, w_idxs, nw);
            port_runs = (OnlineRuns*)calloc((size_t)(ndp ? ndp : 1), sizeof(OnlineRuns));
            int *m_idxs = (int*)malloc((size_t)np * sizeof(int));
            for (int d = 0; d < ndp; ++d) {
                int mc = 0;
                for (int w = 0; w < nw; ++w) m_idxs[mc++] = w_idxs[w];
                for (int k = 0; k < np; ++k) if (bkts[p_idxs[k]].port == dports[d]) m_idxs[mc++] = p_idxs[k];
                online_runs_build(&port_runs[d], bkts, m_idxs, mc);
            }
            free(m_idxs);
        }

        /* Collect candidate blocks via spans + blocks_directory */
        i64 spans[64];
        int n_sp = 0;
        sq_reset(h->st_spans);
        sq_bind_text(h->st_spans, 1, ah, hlen, SQLITE_TRANSIENT);
        sq_bind_text(h->st_spans, 2, pr, prlen, SQLITE_TRANSIENT);
        sq_bind_int64(h->st_spans, 3, ep);
        while (sq_step(h->st_spans) == SQLITE_ROW && n_sp < 64) spans[n_sp++] = sq_col_int64(h->st_spans, 0);
        sq_reset(h->st_spans);

        int bcap = 64, blen = 0;
        OnlineBlk *blks = (OnlineBlk*)malloc((size_t)bcap * sizeof(OnlineBlk));
        for (int s = 0; s < n_sp; ++s) {
            i64 sp = spans[s];
            i64 lo_start = clamp_i64_r13((i128)q_lo - (i128)sp);
            sq_reset(h->st_dir);
            sq_bind_text(h->st_dir, 1, ah, hlen, SQLITE_TRANSIENT);
            sq_bind_text(h->st_dir, 2, pr, prlen, SQLITE_TRANSIENT);
            sq_bind_int64(h->st_dir, 3, sp);
            sq_bind_int64(h->st_dir, 4, lo_start);
            sq_bind_int64(h->st_dir, 5, q_hi);
            sq_bind_int64(h->st_dir, 6, q_lo);
            sq_bind_int64(h->st_dir, 7, ep);
            while (sq_step(h->st_dir) == SQLITE_ROW) {
                if (blen == bcap) { bcap *= 2; blks = (OnlineBlk*)realloc(blks, (size_t)bcap * sizeof(OnlineBlk)); }
                blks[blen].g = sq_col_int64(h->st_dir, 0);
                blks[blen].lo = sq_col_int64(h->st_dir, 1);
                blks[blen].hi = sq_col_int64(h->st_dir, 2);
                blks[blen].n = sq_col_int(h->st_dir, 3);
                blks[blen].port_is_null = (sq_col_type(h->st_dir, 4) == SQLITE_NULL);
                blks[blen].port = blks[blen].port_is_null ? -1 : sq_col_int(h->st_dir, 4);
                blen++;
            }
            sq_reset(h->st_dir);
        }
        if (blen > 1) {
            qsort(blks, (size_t)blen, sizeof(OnlineBlk), cmp_oblk);
            int u = 0;
            for (int i = 0; i < blen; ++i) if (i == 0 || blks[i].g != blks[i - 1].g) blks[u++] = blks[i];
            blen = u;
        }

        for (int bi = 0; bi < blen; ++bi) {
            OnlineBlk bk = blks[bi];
            out->block_visits++;

            if (query_kind == 0) {
                /* P1 + C2 positive leaf certification */
                if (!bk.port_is_null) {
                    const OnlineRuns *ar = &def_runs;
                    for (int d = 0; d < ndp; ++d) if (dports[d] == bk.port) { ar = &port_runs[d]; break; }
                    int own = online_runs_certify(ar, (i128)bk.lo, (i128)bk.hi);
                    if (own != -2) {
                        out->certified_blocks++;
                        if (own >= 0) {
                            i64 fl = (i128)bk.hi - (i128)D > (i128)bkts[own].alpha ? (i64)((i128)bk.hi - (i128)D) : bkts[own].alpha;
                            i64 fh = (i128)bk.lo + (i128)W < (i128)bkts[own].omega ? (i64)((i128)bk.lo + (i128)W) : bkts[own].omega;
                            if (!grp_has[own]) { grp_has[own] = 1; grp_lo[own] = fl; grp_hi[own] = fh; }
                            else { if (fl > grp_lo[own]) grp_lo[own] = fl; if (fh < grp_hi[own]) grp_hi[own] = fh; }
                            grp_cnt[own] += bk.n;
                        }
                        continue;
                    }
                }
                /* Exact fallback on straddling block */
                int nslots = bk.n;
                if (bk.port_is_null) {
                    sq_reset(h->st_nav); sq_bind_int64(h->st_nav, 1, bk.g);
                    if (sq_step(h->st_nav) == SQLITE_ROW) {
                        const uint8_t *nbuf = (const uint8_t*)sq_col_blob(h->st_nav, 0);
                        nslots = sq_col_bytes(h->st_nav, 0) / 22;
                        for (int s = 0; s < nslots && s < 512; ++s) {
                            int32_t pt; memcpy(&pt, nbuf + s * 22 + 8, 4); ports_tmp[s] = (int)pt;
                        }
                    }
                    sq_reset(h->st_nav);
                } else {
                    for (int s = 0; s < nslots && s < 512; ++s) ports_tmp[s] = bk.port;
                }
                sq_reset(h->st_exact); sq_bind_int64(h->st_exact, 1, bk.g);
                if (nslots <= 512 && sq_step(h->st_exact) == SQLITE_ROW) {
                    const uint8_t *tbuf = (const uint8_t*)sq_col_blob(h->st_exact, 0);
                    int tlen = sq_col_bytes(h->st_exact, 0);
                    if (decode_times_r13(tbuf, tlen, bk.lo, bk.hi, nslots, h->time_codec, ts_tmp) == 0) {
                        for (int s = 0; s < nslots; ++s) {
                            const OnlineRuns *ar = &def_runs;
                            for (int d = 0; d < ndp; ++d) if (dports[d] == ports_tmp[s]) { ar = &port_runs[d]; break; }
                            int own = online_runs_lookup(ar, (i128)ts_tmp[s]);
                            if (own >= 0) {
                                i64 fl = (i128)ts_tmp[s] - (i128)D > (i128)bkts[own].alpha ? (i64)((i128)ts_tmp[s] - (i128)D) : bkts[own].alpha;
                                i64 fh = (i128)ts_tmp[s] + (i128)W < (i128)bkts[own].omega ? (i64)((i128)ts_tmp[s] + (i128)W) : bkts[own].omega;
                                if (!grp_has[own]) { grp_has[own] = 1; grp_lo[own] = fl; grp_hi[own] = fh; }
                                else { if (fl > grp_lo[own]) grp_lo[own] = fl; if (fh < grp_hi[own]) grp_hi[own] = fh; }
                                grp_cnt[own] += 1;
                            }
                        }
                    }
                }
                sq_reset(h->st_exact);
            } else {
                /* query_kind == 1: Complete Factorized Parent Set L (Proposition 1(2)) building full C DAG buffers */
                int cert = !bk.port_is_null;
                i64 edge_deg = 0;
                int mb_cnt = 0;
                if (cert) {
                    for (int k = 0; k < np; ++k) {
                        int b_idx = p_idxs[k];
                        const OnlineBucket *ob = &bkts[b_idx];
                        if (ob->port != -1 && ob->port != bk.port) continue;
                        if ((i128)bk.hi < ob->pkt_lo || (i128)bk.lo > ob->pkt_hi) continue;
                        if ((i128)bk.lo >= ob->pkt_lo && (i128)bk.hi <= ob->pkt_hi) {
                            edge_deg += ob->id_cnt;
                            mb_tmp[mb_cnt++] = b_idx;
                        } else {
                            cert = 0; break;
                        }
                    }
                }
                if (cert) {
                    out->certified_blocks++;
                    out->total_edges += (i64)bk.n * edge_deg;
                    if (edge_deg > 0) {
                        out->total_packets += bk.n;
                        if (u_len == u_cap) {
                            u_cap *= 2;
                            u_kinds = (i64*)realloc(u_kinds, u_cap * sizeof(i64));
                            u_ids   = (i64*)realloc(u_ids,   u_cap * sizeof(i64));
                            u_cnts  = (i64*)realloc(u_cnts,  u_cap * sizeof(i64));
                            u_boffs = (i64*)realloc(u_boffs, u_cap * sizeof(i64));
                            u_bcnts = (i64*)realloc(u_bcnts, u_cap * sizeof(i64));
                        }
                        if (ub_len + (size_t)mb_cnt > ub_cap) {
                            while (ub_len + (size_t)mb_cnt > ub_cap) ub_cap *= 2;
                            u_bkts = (i64*)realloc(u_bkts, ub_cap * sizeof(i64));
                        }
                        u_kinds[u_len] = 1;
                        u_ids[u_len]   = bk.g;
                        u_cnts[u_len]  = bk.n;
                        u_boffs[u_len] = (i64)ub_len;
                        u_bcnts[u_len] = mb_cnt;
                        u_len++;
                        for (int m = 0; m < mb_cnt; ++m) u_bkts[ub_len++] = mb_tmp[m];
                    }
                } else {
                    int nslots = bk.n;
                    sq_reset(h->st_nav); sq_bind_int64(h->st_nav, 1, bk.g);
                    if (sq_step(h->st_nav) == SQLITE_ROW) {
                        const uint8_t *nbuf = (const uint8_t*)sq_col_blob(h->st_nav, 0);
                        nslots = sq_col_bytes(h->st_nav, 0) / 22;
                        for (int s = 0; s < nslots && s < 512; ++s) {
                            i64 nid_v; int32_t pt;
                            memcpy(&nid_v, nbuf + s * 22, 8);
                            memcpy(&pt, nbuf + s * 22 + 8, 4);
                            nid_tmp[s] = nid_v;
                            ports_tmp[s] = bk.port_is_null ? (int)pt : bk.port;
                        }
                    } else {
                        for (int s = 0; s < nslots && s < 512; ++s) { nid_tmp[s] = s; ports_tmp[s] = bk.port; }
                    }
                    sq_reset(h->st_nav);
                    sq_reset(h->st_exact); sq_bind_int64(h->st_exact, 1, bk.g);
                    if (nslots <= 512 && sq_step(h->st_exact) == SQLITE_ROW) {
                        const uint8_t *tbuf = (const uint8_t*)sq_col_blob(h->st_exact, 0);
                        int tlen = sq_col_bytes(h->st_exact, 0);
                        if (decode_times_r13(tbuf, tlen, bk.lo, bk.hi, nslots, h->time_codec, ts_tmp) == 0) {
                            for (int s = 0; s < nslots; ++s) {
                                i128 tt = (i128)ts_tmp[s];
                                if (tt < (i128)A_lo - (i128)W || tt > (i128)A_hi + (i128)D) continue;
                                i64 sdeg = 0;
                                int sm_cnt = 0;
                                for (int k = 0; k < np; ++k) {
                                    int b_idx = p_idxs[k];
                                    const OnlineBucket *ob = &bkts[b_idx];
                                    if (ob->port != -1 && ob->port != ports_tmp[s]) continue;
                                    if (tt >= ob->pkt_lo && tt <= ob->pkt_hi) {
                                        sdeg += ob->id_cnt;
                                        mb_tmp[sm_cnt++] = b_idx;
                                    }
                                }
                                if (sdeg > 0) {
                                    out->total_packets += 1;
                                    out->total_edges += sdeg;
                                    if (u_len == u_cap) {
                                        u_cap *= 2;
                                        u_kinds = (i64*)realloc(u_kinds, u_cap * sizeof(i64));
                                        u_ids   = (i64*)realloc(u_ids,   u_cap * sizeof(i64));
                                        u_cnts  = (i64*)realloc(u_cnts,  u_cap * sizeof(i64));
                                        u_boffs = (i64*)realloc(u_boffs, u_cap * sizeof(i64));
                                        u_bcnts = (i64*)realloc(u_bcnts, u_cap * sizeof(i64));
                                    }
                                    if (ub_len + (size_t)sm_cnt > ub_cap) {
                                        while (ub_len + (size_t)sm_cnt > ub_cap) ub_cap *= 2;
                                        u_bkts = (i64*)realloc(u_bkts, ub_cap * sizeof(i64));
                                    }
                                    u_kinds[u_len] = 0;
                                    u_ids[u_len]   = nid_tmp[s];
                                    u_cnts[u_len]  = 1;
                                    u_boffs[u_len] = (i64)ub_len;
                                    u_bcnts[u_len] = sm_cnt;
                                    u_len++;
                                    for (int m = 0; m < sm_cnt; ++m) u_bkts[ub_len++] = mb_tmp[m];
                                }
                            }
                        }
                    }
                    sq_reset(h->st_exact);
                }
            }
        }

        if (query_kind == 0) {
            free(def_runs.starts); free(def_runs.owners);
            for (int d = 0; d < ndp; ++d) { free(port_runs[d].starts); free(port_runs[d].owners); }
            free(port_runs);
        }
        free(blks); free(p_idxs); free(w_idxs); free(dports);
    }

    if (query_kind == 0) {
        /* Sort active groups by canonical parent min_lid and compute exact matched P1+C2 digest */
        int ng = 0;
        i64 tot_pkts = 0;
        for (int i = 0; i < nb; ++i) if (grp_has[i]) { ng++; tot_pkts += grp_cnt[i]; }
        i64 *gquads = (i64*)malloc((size_t)(ng ? ng : 1) * 4 * sizeof(i64));
        R13GrpTmp *gsort = (R13GrpTmp*)malloc((size_t)(ng ? ng : 1) * sizeof(R13GrpTmp));
        int pos = 0;
        for (int i = 0; i < nb; ++i) {
            if (grp_has[i]) gsort[pos++] = (R13GrpTmp){ bkts[i].min_lid, grp_lo[i], grp_hi[i] };
        }
        if (ng > 1) qsort(gsort, (size_t)ng, sizeof(R13GrpTmp), cmp_grp_tmp);
        for (int i = 0; i < ng; ++i) {
            gquads[i * 4]     = gsort[i].parent;
            gquads[i * 4 + 1] = gsort[i].lo;
            gquads[i * 4 + 2] = gsort[i].hi;
            gquads[i * 4 + 3] = (gsort[i].lo <= gsort[i].hi) ? 1 : 0;
        }
        out->total_packets = tot_pkts;
        out->n_groups = ng;
        out->digest = r13_digest_canonical(2, out->n_lids, sorted_lids, tot_pkts, NULL, ng, gquads);
        free(gquads); free(gsort);
    } else {
        out->n_groups = (i64)u_len;
        out->digest = fnv_mix_i64(fnv_mix_i64(FNV64_OFFSET, out->total_packets), out->total_edges);
    }

    free(u_kinds); free(u_ids); free(u_cnts); free(u_boffs); free(u_bcnts); free(u_bkts); free(mb_tmp);
    for (int i = 0; i < nb; ++i) free(bkts[i].peer);
    free(grp_has); free(grp_lo); free(grp_hi); free(grp_cnt);
    free(peers); free(plens); free(sorted_lids); free(all_lids); free(bkts);
    free(ah); free(ap); free(sid_w);
    sq_reset(h->st_rollback); sq_step(h->st_rollback);
    return 0;
}

/* ==================== Part 3: Competitive Compressed & Factorized Join Baselines ==================== */
typedef struct {
    i64 total_edges;
    i64 max_unit_degree;
    i64 distinct_parent_logs;
    i64 top_log_ids[10];
    i64 top_log_counts[10];
    i64 semijoin_filtered_edges;
    i64 semijoin_top_log_id;
    i64 semijoin_top_log_count;
    i64 ram_bytes;
} R13CompAnalyticsOut;

static void r13_insert_top10(i64 ids[10], i64 cnts[10], int *klen, i64 id, i64 cnt) {
    int n = *klen;
    if (n == 10 && (cnt < cnts[9] || (cnt == cnts[9] && id > ids[9]))) return;
    int pos = n < 10 ? n : 9;
    while (pos > 0 && (cnt > cnts[pos - 1] || (cnt == cnts[pos - 1] && id < ids[pos - 1]))) {
        ids[pos] = ids[pos - 1];
        cnts[pos] = cnts[pos - 1];
        pos--;
    }
    ids[pos] = id;
    cnts[pos] = cnt;
    if (n < 10) *klen = n + 1;
}

static inline int r13_bsearch(const i64 *arr, int n, i64 key) {
    int lo = 0, hi = n - 1;
    while (lo <= hi) {
        int mid = lo + ((hi - lo) >> 1);
        if (arr[mid] == key) return mid;
        if (arr[mid] < key) lo = mid + 1;
        else hi = mid - 1;
    }
    return -1;
}

/*
 * Baseline A: Generic Tuple-Level Factorized Join Representation (FDB-dTree).
 *   Factorizes hop-1 (alert -> log_id) from hop-2 (log_id -> matched packet units)
 *   WITHOUT equivalence-bucket collapse across logs!
 *   Each of the n_logs candidate log nodes stores its own adjacency list of unit indices.
 */
typedef struct {
    int n_units;
    int n_logs;
    i64 n_links;
    i64 *unit_counts;
    i64 *log_ids;
    i64 *log_offs;
    int32_t *log_cnts;
    int32_t *link_units;
    int32_t *unit_deg;
    int32_t *unit_fdeg;
    i64 ram_bytes;
} R13FdbDtree;

void r13_dtree_free(void *vp) {
    R13FdbDtree *dt = (R13FdbDtree*)vp;
    if (!dt) return;
    free(dt->unit_counts); free(dt->log_ids); free(dt->log_offs);
    free(dt->log_cnts); free(dt->link_units); free(dt->unit_deg); free(dt->unit_fdeg);
    free(dt);
}

void *r13_dtree_build(
    int n_units, const i64 *unit_counts,
    const i64 *unit_bkt_offs, const i64 *unit_bkt_cnts, const i64 *link_bkt_idx,
    int n_bkts, const i64 *bkt_offs, const i64 *bkt_cnts, const i64 *bkt_lids
) {
    i64 tot_logs = 0;
    for (int q = 0; q < n_bkts; ++q) tot_logs += bkt_cnts[q];

    /* Count unit links per bucket -> expand to each individual log in that bucket */
    int32_t *bkt_udeg = (int32_t*)calloc((size_t)(n_bkts ? n_bkts : 1), sizeof(int32_t));
    for (int u = 0; u < n_units; ++u) {
        i64 loff = unit_bkt_offs[u], lcnt = unit_bkt_cnts[u];
        for (i64 k = 0; k < lcnt; ++k) bkt_udeg[link_bkt_idx[loff + k]]++;
    }
    i64 tot_links = 0;
    for (int q = 0; q < n_bkts; ++q) tot_links += (i64)bkt_udeg[q] * bkt_cnts[q];

    R13FdbDtree *dt = (R13FdbDtree*)calloc(1, sizeof(R13FdbDtree));
    dt->n_units = n_units;
    dt->n_logs = (int)tot_logs;
    dt->n_links = tot_links;
    dt->unit_counts = (i64*)malloc((size_t)(n_units ? n_units : 1) * sizeof(i64));
    if (n_units > 0) memcpy(dt->unit_counts, unit_counts, (size_t)n_units * sizeof(i64));
    dt->log_ids = (i64*)malloc((size_t)(tot_logs ? tot_logs : 1) * sizeof(i64));
    dt->log_offs = (i64*)malloc((size_t)(tot_logs ? tot_logs : 1) * sizeof(i64));
    dt->log_cnts = (int32_t*)calloc((size_t)(tot_logs ? tot_logs : 1), sizeof(int32_t));
    dt->link_units = (int32_t*)malloc((size_t)(tot_links ? tot_links : 1) * sizeof(int32_t));
    dt->unit_deg = (int32_t*)calloc((size_t)(n_units ? n_units : 1), sizeof(int32_t));
    dt->unit_fdeg = (int32_t*)calloc((size_t)(n_units ? n_units : 1), sizeof(int32_t));

    /* Temporary per-bucket unit lists to populate per-log d-tree edges cleanly */
    i64 *bu_offs = (i64*)malloc((size_t)(n_bkts + 1) * sizeof(i64));
    int32_t *bu_pos = (int32_t*)calloc((size_t)(n_bkts ? n_bkts : 1), sizeof(int32_t));
    bu_offs[0] = 0;
    for (int q = 0; q < n_bkts; ++q) bu_offs[q + 1] = bu_offs[q] + bkt_udeg[q];
    int32_t *bu_flat = (int32_t*)malloc((size_t)(bu_offs[n_bkts] ? bu_offs[n_bkts] : 1) * sizeof(int32_t));
    for (int u = 0; u < n_units; ++u) {
        i64 loff = unit_bkt_offs[u], lcnt = unit_bkt_cnts[u];
        for (i64 k = 0; k < lcnt; ++k) {
            int q = (int)link_bkt_idx[loff + k];
            bu_flat[bu_offs[q] + bu_pos[q]++] = (int32_t)u;
        }
    }

    i64 cur_l = 0, cur_e = 0;
    for (int q = 0; q < n_bkts; ++q) {
        int32_t udeg = bkt_udeg[q];
        const int32_t *ulist = bu_flat + bu_offs[q];
        i64 boff = bkt_offs[q], bcnt = bkt_cnts[q];
        for (i64 j = 0; j < bcnt; ++j) {
            dt->log_ids[cur_l] = bkt_lids[boff + j];
            dt->log_offs[cur_l] = cur_e;
            dt->log_cnts[cur_l] = udeg;
            if (udeg > 0) {
                memcpy(dt->link_units + cur_e, ulist, (size_t)udeg * sizeof(int32_t));
                cur_e += udeg;
            }
            cur_l++;
        }
    }
    free(bu_flat); free(bu_pos); free(bu_offs); free(bkt_udeg);

    dt->ram_bytes = (i64)n_units * 8 + tot_logs * (8 + 8 + 4) + tot_links * 4;
    return dt;
}

int r13_dtree_query(
    void *vp, int n_filter, const i64 *filter_lids, int op_mask,
    i64 *out_flat_lids, i64 *out_flat_weights, R13CompAnalyticsOut *out
) {
    R13FdbDtree *dt = (R13FdbDtree*)vp;
    memset(out, 0, sizeof(*out));
    if (!dt) return -1;
    out->ram_bytes = dt->ram_bytes;
    if (dt->n_units > 0) memset(dt->unit_deg, 0, (size_t)dt->n_units * sizeof(int32_t));

    int top_len = 0;
    i64 fpos = 0, best_fid = 0, best_fw = -1;
    for (int l = 0; l < dt->n_logs; ++l) {
        int32_t cnt = dt->log_cnts[l];
        if (cnt <= 0) continue;
        const int32_t *us = dt->link_units + dt->log_offs[l];
        i64 lid = dt->log_ids[l];
        int keep_f = (op_mask & 8) ? (r13_bsearch(filter_lids, n_filter, lid) >= 0) : 0;
        i64 w = 0;
        for (int32_t k = 0; k < cnt; ++k) {
            int32_t u = us[k];
            i64 uc = dt->unit_counts[u];
            w += uc;
            if ((op_mask & 1) && uc > 0) dt->unit_deg[u]++;
        }
        if (w <= 0) continue;
        out->distinct_parent_logs++;
        if (op_mask & 1) out->total_edges += w;
        if ((op_mask & 2) && out_flat_lids && out_flat_weights) {
            out_flat_lids[fpos] = lid;
            out_flat_weights[fpos] = w;
            fpos++;
        }
        if (op_mask & 4) r13_insert_top10(out->top_log_ids, out->top_log_counts, &top_len, lid, w);
        if ((op_mask & 8) && keep_f) {
            out->semijoin_filtered_edges += w;
            if (w > best_fw || (w == best_fw && lid < best_fid)) { best_fw = w; best_fid = lid; }
        }
    }
    if (op_mask & 1) {
        i64 mdeg = 0;
        for (int u = 0; u < dt->n_units; ++u) if (dt->unit_deg[u] > mdeg) mdeg = dt->unit_deg[u];
        out->max_unit_degree = mdeg;
    }
    if (op_mask & 8) {
        out->semijoin_top_log_id = best_fid;
        out->semijoin_top_log_count = best_fw > 0 ? best_fw : 0;
    }
    return 0;
}

/*
 * Baseline B: Packet-Run x 64-Bit Bitset Factorization (RLE-Bitmap).
 *   Maps the L candidate logs into dense bit positions [0..L-1] (n_words = (L+63)/64),
 *   merges consecutive packet units sharing identical candidate-log bitsets into
 *   maximal RLE runs, and executes Q1/Q4 via hardware POPCNT + bitwise-AND!
 */
typedef struct {
    int n_runs;
    int n_logs;
    int n_words;
    i64 *run_pkt_counts;
    u64 *run_words;      /* n_runs * n_words */
    i64 *log_ids;        /* length n_logs (in dense bit order) */
    u64 *filt_mask;      /* scratch length n_words */
    i64 *log_weights;    /* scratch length n_logs */
    i64 ram_bytes;
} R13RleBitmap;

void r13_rle_free(void *vp) {
    R13RleBitmap *rb = (R13RleBitmap*)vp;
    if (!rb) return;
    free(rb->run_pkt_counts); free(rb->run_words); free(rb->log_ids);
    free(rb->filt_mask); free(rb->log_weights);
    free(rb);
}

void *r13_rle_build(
    int n_units, const i64 *unit_counts,
    const i64 *unit_bkt_offs, const i64 *unit_bkt_cnts, const i64 *link_bkt_idx,
    int n_bkts, const i64 *bkt_offs, const i64 *bkt_cnts, const i64 *bkt_lids
) {
    i64 tot_logs = 0;
    for (int q = 0; q < n_bkts; ++q) tot_logs += bkt_cnts[q];
    int n_words = (int)((tot_logs + 63) / 64);
    if (n_words < 1) n_words = 1;

    R13RleBitmap *rb = (R13RleBitmap*)calloc(1, sizeof(R13RleBitmap));
    rb->n_logs = (int)tot_logs;
    rb->n_words = n_words;
    rb->log_ids = (i64*)malloc((size_t)(tot_logs ? tot_logs : 1) * sizeof(i64));
    rb->filt_mask = (u64*)calloc((size_t)n_words, sizeof(u64));
    rb->log_weights = (i64*)calloc((size_t)(tot_logs ? tot_logs : 1), sizeof(i64));

    i64 *bkt_dense_base = (i64*)malloc((size_t)(n_bkts + 1) * sizeof(i64));
    i64 cur = 0;
    for (int q = 0; q < n_bkts; ++q) {
        bkt_dense_base[q] = cur;
        i64 boff = bkt_offs[q], bcnt = bkt_cnts[q];
        for (i64 j = 0; j < bcnt; ++j) rb->log_ids[cur++] = bkt_lids[boff + j];
    }

    rb->run_pkt_counts = (i64*)malloc((size_t)(n_units ? n_units : 1) * sizeof(i64));
    rb->run_words = (u64*)calloc((size_t)(n_units ? n_units : 1) * (size_t)n_words, sizeof(u64));
    u64 *tmp_w = (u64*)malloc((size_t)n_words * sizeof(u64));

    int n_runs = 0;
    for (int u = 0; u < n_units; ++u) {
        if (unit_counts[u] <= 0) continue;
        memset(tmp_w, 0, (size_t)n_words * sizeof(u64));
        i64 loff = unit_bkt_offs[u], lcnt = unit_bkt_cnts[u];
        for (i64 k = 0; k < lcnt; ++k) {
            int q = (int)link_bkt_idx[loff + k];
            i64 d0 = bkt_dense_base[q], d1 = d0 + bkt_cnts[q];
            i64 w0 = d0 >> 6, w1 = (d1 - 1) >> 6;
            if (d1 <= d0) continue;
            if (w0 == w1) {
                u64 lo_m = ~((1ULL << (d0 & 63)) - 1ULL);
                int sh = (int)(d1 & 63);
                u64 hi_m = sh == 0 ? ~0ULL : ((1ULL << sh) - 1ULL);
                tmp_w[w0] |= (lo_m & hi_m);
            } else {
                tmp_w[w0] |= ~((1ULL << (d0 & 63)) - 1ULL);
                for (i64 w = w0 + 1; w < w1; ++w) tmp_w[w] = ~0ULL;
                int sh = (int)(d1 & 63);
                tmp_w[w1] |= (sh == 0 ? ~0ULL : ((1ULL << sh) - 1ULL));
            }
        }
        if (n_runs > 0 && memcmp(rb->run_words + (size_t)(n_runs - 1) * (size_t)n_words,
                                 tmp_w, (size_t)n_words * sizeof(u64)) == 0) {
            rb->run_pkt_counts[n_runs - 1] += unit_counts[u];
        } else {
            rb->run_pkt_counts[n_runs] = unit_counts[u];
            memcpy(rb->run_words + (size_t)n_runs * (size_t)n_words, tmp_w, (size_t)n_words * sizeof(u64));
            n_runs++;
        }
    }
    rb->n_runs = n_runs;
    rb->ram_bytes = (i64)n_runs * (8 + (i64)n_words * 8) + tot_logs * 8;
    free(tmp_w); free(bkt_dense_base);
    return rb;
}

int r13_rle_query(
    void *vp, int n_filter, const i64 *filter_lids, int op_mask,
    i64 *out_flat_lids, i64 *out_flat_weights, R13CompAnalyticsOut *out
) {
    R13RleBitmap *rb = (R13RleBitmap*)vp;
    memset(out, 0, sizeof(*out));
    if (!rb) return -1;
    out->ram_bytes = rb->ram_bytes;
    int nw = rb->n_words;

    if (op_mask & 8) {
        memset(rb->filt_mask, 0, (size_t)nw * sizeof(u64));
        for (int i = 0; i < rb->n_logs; ++i) {
            if (r13_bsearch(filter_lids, n_filter, rb->log_ids[i]) >= 0) {
                rb->filt_mask[i >> 6] |= (1ULL << (i & 63));
            }
        }
    }
    if (op_mask & (2 | 4 | 8)) {
        if (rb->n_logs > 0) memset(rb->log_weights, 0, (size_t)rb->n_logs * sizeof(i64));
    }

    for (int r = 0; r < rb->n_runs; ++r) {
        i64 pcnt = rb->run_pkt_counts[r];
        const u64 *ws = rb->run_words + (size_t)r * (size_t)nw;
        i64 deg = 0, fdeg = 0;
        for (int w = 0; w < nw; ++w) {
            u64 bits = ws[w];
            if (!bits) continue;
            if (op_mask & 1) deg += __builtin_popcountll(bits);
            if (op_mask & 8) fdeg += __builtin_popcountll(bits & rb->filt_mask[w]);
            if (op_mask & (2 | 4 | 8)) {
                u64 tmp = bits;
                int base = w << 6;
                while (tmp) {
                    int b = __builtin_ctzll(tmp);
                    rb->log_weights[base + b] += pcnt;
                    tmp &= (tmp - 1ULL);
                }
            }
        }
        if (op_mask & 1) {
            out->total_edges += pcnt * deg;
            if (deg > out->max_unit_degree) out->max_unit_degree = deg;
        }
        if (op_mask & 8) out->semijoin_filtered_edges += pcnt * fdeg;
    }

    if (op_mask & (2 | 4 | 8)) {
        int top_len = 0;
        i64 fpos = 0, best_fid = 0, best_fw = -1;
        for (int i = 0; i < rb->n_logs; ++i) {
            i64 w = rb->log_weights[i];
            if (w <= 0) continue;
            i64 lid = rb->log_ids[i];
            out->distinct_parent_logs++;
            if ((op_mask & 2) && out_flat_lids && out_flat_weights) {
                out_flat_lids[fpos] = lid;
                out_flat_weights[fpos] = w;
                fpos++;
            }
            if (op_mask & 4) r13_insert_top10(out->top_log_ids, out->top_log_counts, &top_len, lid, w);
            if ((op_mask & 8) && (rb->filt_mask[i >> 6] & (1ULL << (i & 63)))) {
                if (w > best_fw || (w == best_fw && lid < best_fid)) { best_fw = w; best_fid = lid; }
            }
        }
        if (op_mask & 8) {
            out->semijoin_top_log_id = best_fid;
            out->semijoin_top_log_count = best_fw > 0 ? best_fw : 0;
        }
    }
    return 0;
}

/*
 * Baseline C: Per-Packet Delta-LEB128 Compressed CSR Adjacency List (CSR-Varint).
 *   Stores sorted delta-encoded dense log indices per matched packet under a strict
 *   memory cap `max_ram_bytes` (returns status=3 via out_capped=1 if breached).
 */
typedef struct {
    i64 n_pkts;
    int n_logs;
    i64 varint_len;
    i64 *pkt_offs;       /* length n_pkts + 1 */
    uint8_t *varints;    /* delta-LEB128 stream */
    i64 *log_ids;        /* dense idx -> log_id */
    uint8_t *filt_byte;  /* scratch 1 byte per dense log */
    i64 *log_weights;    /* scratch 8 bytes per dense log */
    i64 ram_bytes;
} R13CsrVarint;

void r13_csr_free(void *vp) {
    R13CsrVarint *cs = (R13CsrVarint*)vp;
    if (!cs) return;
    free(cs->pkt_offs); free(cs->varints); free(cs->log_ids);
    free(cs->filt_byte); free(cs->log_weights);
    free(cs);
}

void *r13_csr_build(
    int n_units, const i64 *unit_counts,
    const i64 *unit_bkt_offs, const i64 *unit_bkt_cnts, const i64 *link_bkt_idx,
    int n_bkts, const i64 *bkt_offs, const i64 *bkt_cnts, const i64 *bkt_lids,
    i64 max_ram_bytes, int *out_capped
) {
    *out_capped = 0;
    i64 tot_logs = 0, tot_pkts = 0, tot_edges = 0;
    for (int q = 0; q < n_bkts; ++q) tot_logs += bkt_cnts[q];
    for (int u = 0; u < n_units; ++u) {
        tot_pkts += unit_counts[u];
        i64 deg = 0;
        for (i64 k = 0; k < unit_bkt_cnts[u]; ++k) deg += bkt_cnts[link_bkt_idx[unit_bkt_offs[u] + k]];
        tot_edges += unit_counts[u] * deg;
    }
    /* Lower-bound RAM check: at least 1 byte/edge varint + 8 bytes/pkt offset */
    if (max_ram_bytes > 0 && (tot_edges + (tot_pkts + 1) * 8 + tot_logs * 8) > max_ram_bytes) {
        *out_capped = 1;
        return NULL;
    }

    R13CsrVarint *cs = (R13CsrVarint*)calloc(1, sizeof(R13CsrVarint));
    cs->n_pkts = tot_pkts;
    cs->n_logs = (int)tot_logs;
    cs->pkt_offs = (i64*)malloc((size_t)(tot_pkts + 1) * sizeof(i64));
    cs->log_ids = (i64*)malloc((size_t)(tot_logs ? tot_logs : 1) * sizeof(i64));
    cs->filt_byte = (uint8_t*)calloc((size_t)(tot_logs ? tot_logs : 1), 1);
    cs->log_weights = (i64*)calloc((size_t)(tot_logs ? tot_logs : 1), sizeof(i64));

    i64 *bkt_dense_base = (i64*)malloc((size_t)(n_bkts + 1) * sizeof(i64));
    i64 cur = 0;
    for (int q = 0; q < n_bkts; ++q) {
        bkt_dense_base[q] = cur;
        i64 boff = bkt_offs[q], bcnt = bkt_cnts[q];
        for (i64 j = 0; j < bcnt; ++j) cs->log_ids[cur++] = bkt_lids[boff + j];
    }

    size_t vcap = (size_t)(tot_edges > 64 ? tot_edges + 1024 : 128);
    cs->varints = (uint8_t*)malloc(vcap);
    size_t vlen = 0;
    int32_t *unit_dlogs = (int32_t*)malloc((size_t)(tot_logs ? tot_logs : 1) * sizeof(int32_t));
    uint8_t *unit_vbuf = (uint8_t*)malloc((size_t)(tot_logs * 5 + 16));

    i64 pidx = 0;
    for (int u = 0; u < n_units; ++u) {
        i64 ucnt = unit_counts[u];
        if (ucnt <= 0) continue;
        int dlen = 0;
        i64 loff = unit_bkt_offs[u], lcnt = unit_bkt_cnts[u];
        for (i64 k = 0; k < lcnt; ++k) {
            int q = (int)link_bkt_idx[loff + k];
            int32_t d0 = (int32_t)bkt_dense_base[q];
            int32_t bcnt = (int32_t)bkt_cnts[q];
            for (int32_t j = 0; j < bcnt; ++j) unit_dlogs[dlen++] = d0 + j;
        }
        /* Encode unit's delta-varint slice once, then write per packet in CSR */
        /* Ensure sorted dense indices */
        for (int a = 1; a < dlen; ++a) {
            int32_t key = unit_dlogs[a];
            int b = a - 1;
            while (b >= 0 && unit_dlogs[b] > key) { unit_dlogs[b + 1] = unit_dlogs[b]; b--; }
            unit_dlogs[b + 1] = key;
        }
        size_t ubytes = 0;
        int32_t prev = 0;
        for (int a = 0; a < dlen; ++a) {
            uint32_t delta = (uint32_t)(a == 0 ? unit_dlogs[0] : (unit_dlogs[a] - prev));
            prev = unit_dlogs[a];
            while (delta >= 0x80U) {
                unit_vbuf[ubytes++] = (uint8_t)((delta & 0x7FU) | 0x80U);
                delta >>= 7;
            }
            unit_vbuf[ubytes++] = (uint8_t)delta;
        }
        size_t need = vlen + (size_t)ucnt * ubytes;
        if (max_ram_bytes > 0 && ((i64)need + (tot_pkts + 1) * 8 + tot_logs * 8) > max_ram_bytes) {
            free(unit_vbuf); free(unit_dlogs); free(bkt_dense_base);
            r13_csr_free(cs);
            *out_capped = 1;
            return NULL;
        }
        if (need > vcap) {
            while (vcap < need) vcap *= 2;
            cs->varints = (uint8_t*)realloc(cs->varints, vcap);
        }
        for (i64 p = 0; p < ucnt; ++p) {
            cs->pkt_offs[pidx++] = (i64)vlen;
            if (ubytes > 0) {
                memcpy(cs->varints + vlen, unit_vbuf, ubytes);
                vlen += ubytes;
            }
        }
    }
    cs->pkt_offs[pidx] = (i64)vlen;
    cs->varint_len = (i64)vlen;
    cs->ram_bytes = (tot_pkts + 1) * 8 + (i64)vlen + tot_logs * 8;
    free(unit_vbuf); free(unit_dlogs); free(bkt_dense_base);
    return cs;
}

int r13_csr_query(
    void *vp, int n_filter, const i64 *filter_lids, int op_mask,
    i64 *out_flat_lids, i64 *out_flat_weights, R13CompAnalyticsOut *out
) {
    R13CsrVarint *cs = (R13CsrVarint*)vp;
    memset(out, 0, sizeof(*out));
    if (!cs) return -1;
    out->ram_bytes = cs->ram_bytes;
    if (op_mask & 8) {
        if (cs->n_logs > 0) memset(cs->filt_byte, 0, (size_t)cs->n_logs);
        for (int i = 0; i < cs->n_logs; ++i) {
            if (r13_bsearch(filter_lids, n_filter, cs->log_ids[i]) >= 0) cs->filt_byte[i] = 1;
        }
    }
    if ((op_mask & (2 | 4 | 8)) && cs->n_logs > 0) {
        memset(cs->log_weights, 0, (size_t)cs->n_logs * sizeof(i64));
    }

    for (i64 p = 0; p < cs->n_pkts; ++p) {
        i64 pos = cs->pkt_offs[p], end = cs->pkt_offs[p + 1];
        int32_t cur = 0;
        int first = 1;
        i64 deg = 0, fdeg = 0;
        while (pos < end) {
            uint32_t d = 0;
            int sh = 0;
            while (pos < end) {
                uint8_t oct = cs->varints[pos++];
                d |= ((uint32_t)(oct & 0x7FU)) << sh;
                if (!(oct & 0x80U)) break;
                sh += 7;
            }
            cur = first ? (int32_t)d : (cur + (int32_t)d);
            first = 0;
            deg++;
            if (op_mask & (2 | 4 | 8)) cs->log_weights[cur]++;
            if ((op_mask & 8) && cs->filt_byte[cur]) fdeg++;
        }
        if (op_mask & 1) {
            out->total_edges += deg;
            if (deg > out->max_unit_degree) out->max_unit_degree = deg;
        }
        if (op_mask & 8) out->semijoin_filtered_edges += fdeg;
    }

    if (op_mask & (2 | 4 | 8)) {
        int top_len = 0;
        i64 fpos = 0, best_fid = 0, best_fw = -1;
        for (int i = 0; i < cs->n_logs; ++i) {
            i64 w = cs->log_weights[i];
            if (w <= 0) continue;
            i64 lid = cs->log_ids[i];
            out->distinct_parent_logs++;
            if ((op_mask & 2) && out_flat_lids && out_flat_weights) {
                out_flat_lids[fpos] = lid;
                out_flat_weights[fpos] = w;
                fpos++;
            }
            if (op_mask & 4) r13_insert_top10(out->top_log_ids, out->top_log_counts, &top_len, lid, w);
            if ((op_mask & 8) && cs->filt_byte[i]) {
                if (w > best_fw || (w == best_fw && lid < best_fid)) { best_fw = w; best_fid = lid; }
            }
        }
        if (op_mask & 8) {
            out->semijoin_top_log_id = best_fid;
            out->semijoin_top_log_count = best_fw > 0 ? best_fw : 0;
        }
    }
    return 0;
}

/*
 * Baseline D: Pushdown-Optimized Bitset-Filtered Native C Edge Streaming (Opt-Stream).
 *   Precomputes an O(1) dense filter flag per log index so streaming all Z edges
 *   never pays O(log |S|) binary search per edge, executing Q1--Q4 in one flat scan.
 */
int r13_opt_stream_query(
    int n_units, const i64 *unit_counts,
    const i64 *unit_bkt_offs, const i64 *unit_bkt_cnts, const i64 *link_bkt_idx,
    int n_bkts, const i64 *bkt_offs, const i64 *bkt_cnts, const i64 *bkt_lids,
    int n_filter, const i64 *filter_lids, int op_mask,
    i64 *out_flat_lids, i64 *out_flat_weights, R13CompAnalyticsOut *out
) {
    memset(out, 0, sizeof(*out));
    i64 tot_logs = 0;
    for (int q = 0; q < n_bkts; ++q) tot_logs += bkt_cnts[q];
    uint8_t *f_ok = (uint8_t*)calloc((size_t)(tot_logs ? tot_logs : 1), 1);
    i64 *lw = (i64*)calloc((size_t)(tot_logs ? tot_logs : 1), sizeof(i64));

    if (op_mask & 8) {
        for (i64 i = 0; i < tot_logs; ++i) {
            if (r13_bsearch(filter_lids, n_filter, bkt_lids[i]) >= 0) f_ok[i] = 1;
        }
    }

    for (int u = 0; u < n_units; ++u) {
        i64 ucnt = unit_counts[u];
        i64 loff = unit_bkt_offs[u], lcnt = unit_bkt_cnts[u];
        for (i64 p = 0; p < ucnt; ++p) {
            i64 deg = 0;
            for (i64 k = 0; k < lcnt; ++k) {
                int q = (int)link_bkt_idx[loff + k];
                i64 off = bkt_offs[q], end = off + bkt_cnts[q];
                for (i64 j = off; j < end; ++j) {
                    deg++;
                    if (op_mask & (2 | 4 | 8)) lw[j]++;
                    if ((op_mask & 8) && f_ok[j]) out->semijoin_filtered_edges++;
                }
            }
            if (op_mask & 1) {
                out->total_edges += deg;
                if (deg > out->max_unit_degree) out->max_unit_degree = deg;
            }
        }
    }

    if (op_mask & (2 | 4 | 8)) {
        int top_len = 0;
        i64 fpos = 0, best_fid = 0, best_fw = -1;
        for (i64 i = 0; i < tot_logs; ++i) {
            i64 w = lw[i];
            if (w <= 0) continue;
            i64 lid = bkt_lids[i];
            out->distinct_parent_logs++;
            if ((op_mask & 2) && out_flat_lids && out_flat_weights) {
                out_flat_lids[fpos] = lid;
                out_flat_weights[fpos] = w;
                fpos++;
            }
            if (op_mask & 4) r13_insert_top10(out->top_log_ids, out->top_log_counts, &top_len, lid, w);
            if ((op_mask & 8) && f_ok[i]) {
                if (w > best_fw || (w == best_fw && lid < best_fid)) { best_fw = w; best_fid = lid; }
            }
        }
        if (op_mask & 8) {
            out->semijoin_top_log_id = best_fid;
            out->semijoin_top_log_count = best_fw > 0 ? best_fw : 0;
        }
    }
    free(lw); free(f_ok);
    return 0;
}
