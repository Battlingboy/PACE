/*
 * _witness_r12_ext.c — Native C11 R12 Extensions for Projection-Aware Block Directories.
 *
 * Companion module loaded alongside `_witness_accel.so` (preserving 100% of prior R5-R9
 * SHA-256 provenance bindings on `_witness_accel.c`). Implements:
 *   1. General Asymmetric C2 Multi-Branch Greedy Piercing (Theorem 1 + Generalized Corollary 1)
 *      with block-level leaf certification (`flo(c) <= p_r`) for arbitrary (W1, D1, W2, D2),
 *      supporting 1, 2, 3, 5, 9+ branches with 0 interior timestamp reads on certified blocks.
 *   2. Direct Factorized DAG Analytical Operators (Q1 COUNT/Degree, Q2 GROUP BY parent log,
 *      Q3 Top-K parent logs & blocks, Q4 Selective Downstream Semijoin) executing directly over
 *      the lossless factorized DAG in O(|links| + L) time without unpacking Z edges, plus an
 *      equal-output streaming baseline for exact verification & speedup measurement.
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

static inline i64 clamp_i64(i128 v) {
    if (v < (i128)I64_MIN_VAL) return I64_MIN_VAL;
    if (v > (i128)I64_MAX_VAL) return I64_MAX_VAL;
    return (i64)v;
}

/* ==================== Minimal SQLite3 C ABI via dlopen ==================== */
typedef struct sqlite3 sqlite3;
typedef struct sqlite3_stmt sqlite3_stmt;

#define SQLITE_OK           0
#define SQLITE_ROW          100
#define SQLITE_DONE         101
#define SQLITE_NULL         5
#define SQLITE_OPEN_READONLY 0x00000001
#define SQLITE_OPEN_URI      0x00000040
#define SQLITE_OPEN_NOMUTEX  0x00008000
#define SQLITE_TRANSIENT     ((void(*)(void *))-1)

static int g_r12_inited = 0;
static int (*p_sqlite3_open_v2)(const char*, sqlite3**, int, const char*);
static int (*p_sqlite3_close_v2)(sqlite3*);
static int (*p_sqlite3_exec)(sqlite3*, const char*, int (*)(void*,int,char**,char**), void*, char**);
static int (*p_sqlite3_prepare_v2)(sqlite3*, const char*, int, sqlite3_stmt**, const char**);
static int (*p_sqlite3_finalize)(sqlite3_stmt*);
static int (*p_sqlite3_reset)(sqlite3_stmt*);
static int (*p_sqlite3_clear_bindings)(sqlite3_stmt*);
static int (*p_sqlite3_bind_int64)(sqlite3_stmt*, int, i64);
static int (*p_sqlite3_bind_text)(sqlite3_stmt*, int, const char*, int, void(*)(void*));
static int (*p_sqlite3_step)(sqlite3_stmt*);
static i64 (*p_sqlite3_column_int64)(sqlite3_stmt*, int);
static int (*p_sqlite3_column_int)(sqlite3_stmt*, int);
static const unsigned char* (*p_sqlite3_column_text)(sqlite3_stmt*, int);
static const void* (*p_sqlite3_column_blob)(sqlite3_stmt*, int);
static int (*p_sqlite3_column_bytes)(sqlite3_stmt*, int);
static int (*p_sqlite3_column_type)(sqlite3_stmt*, int);

int r12_ext_init(void) {
    if (g_r12_inited) return 0;
    void *sq = dlopen("libsqlite3.so.0", RTLD_LAZY | RTLD_GLOBAL);
    if (!sq) sq = dlopen("libsqlite3.so", RTLD_LAZY | RTLD_GLOBAL);
    if (!sq) return -1;
#define LOAD_SYM(dst, name) do { *(void**)(&dst) = dlsym(sq, name); if (!dst) return -2; } while (0)
    LOAD_SYM(p_sqlite3_open_v2, "sqlite3_open_v2");
    LOAD_SYM(p_sqlite3_close_v2, "sqlite3_close_v2");
    LOAD_SYM(p_sqlite3_exec, "sqlite3_exec");
    LOAD_SYM(p_sqlite3_prepare_v2, "sqlite3_prepare_v2");
    LOAD_SYM(p_sqlite3_finalize, "sqlite3_finalize");
    LOAD_SYM(p_sqlite3_reset, "sqlite3_reset");
    LOAD_SYM(p_sqlite3_clear_bindings, "sqlite3_clear_bindings");
    LOAD_SYM(p_sqlite3_bind_int64, "sqlite3_bind_int64");
    LOAD_SYM(p_sqlite3_bind_text, "sqlite3_bind_text");
    LOAD_SYM(p_sqlite3_step, "sqlite3_step");
    LOAD_SYM(p_sqlite3_column_int64, "sqlite3_column_int64");
    LOAD_SYM(p_sqlite3_column_int, "sqlite3_column_int");
    LOAD_SYM(p_sqlite3_column_text, "sqlite3_column_text");
    LOAD_SYM(p_sqlite3_column_blob, "sqlite3_column_blob");
    LOAD_SYM(p_sqlite3_column_bytes, "sqlite3_column_bytes");
    LOAD_SYM(p_sqlite3_column_type, "sqlite3_column_type");
#undef LOAD_SYM
    g_r12_inited = 1;
    return 0;
}

static int decode_times_r12(const uint8_t *blob, int blob_len, i64 low, i64 high,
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

/* ==================== Part 1: General Asymmetric C2 Multi-Branch Engine ==================== */
typedef struct {
    i64 lid;
    i64 obs;        /* s_l */
    i64 width;      /* d_l */
    i64 alpha;      /* max(s_l, A_lo) */
    i64 omega;      /* min(s_l + d_l, A_hi) */
    i128 pkt_lo;    /* alpha - W2 */
    i128 pkt_hi;    /* omega + D2 */
    int port;       /* -1 for wildcard */
    char *peer;
    int peer_len;
} C2Parent;

typedef struct {
    i128 tick;
    int idx;
} C2StartEv;

static inline int c2_parent_less(const C2Parent *a, const C2Parent *b) {
    if (a->obs != b->obs) return a->obs < b->obs;
    return a->lid < b->lid;
}

static int cmp_c2_start(const void *a, const void *b) {
    const C2StartEv *ea = (const C2StartEv*)a;
    const C2StartEv *eb = (const C2StartEv*)b;
    if (ea->tick < eb->tick) return -1;
    if (ea->tick > eb->tick) return 1;
    return ea->idx - eb->idx;
}

static int cmp_i128_c2(const void *a, const void *b) {
    i128 va = *(const i128*)a, vb = *(const i128*)b;
    return (va > vb) - (va < vb);
}

typedef struct {
    i128 *starts;
    int *owners;
    int len;
} C2Runs;

static void c2_runs_build(C2Runs *runs, const C2Parent *pars, const int *idxs, int cnt) {
    runs->starts = NULL;
    runs->owners = NULL;
    runs->len = 0;
    if (cnt <= 0) return;
    C2StartEv *ev = (C2StartEv*)malloc((size_t)cnt * sizeof(C2StartEv));
    i128 *ticks = (i128*)malloc((size_t)(2 * cnt) * sizeof(i128));
    int n_ev = 0, n_t = 0;
    for (int i = 0; i < cnt; ++i) {
        int id = idxs[i];
        if (pars[id].pkt_lo <= pars[id].pkt_hi) {
            ev[n_ev].tick = pars[id].pkt_lo;
            ev[n_ev].idx = id;
            n_ev++;
            ticks[n_t++] = pars[id].pkt_lo;
            ticks[n_t++] = pars[id].pkt_hi + (i128)1;
        }
    }
    if (n_ev == 0) { free(ev); free(ticks); return; }
    qsort(ev, (size_t)n_ev, sizeof(C2StartEv), cmp_c2_start);
    qsort(ticks, (size_t)n_t, sizeof(i128), cmp_i128_c2);
    int u_t = 0;
    for (int i = 0; i < n_t; ++i) if (i == 0 || ticks[i] != ticks[i-1]) ticks[u_t++] = ticks[i];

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
                if (!c2_parent_less(&pars[heap[k]], &pars[heap[p]])) break;
                int tmp = heap[k]; heap[k] = heap[p]; heap[p] = tmp; k = p;
            }
            evp++;
        }
        while (hlen > 0 && pars[heap[0]].pkt_hi < tk) {
            heap[0] = heap[--hlen];
            int k = 0;
            while (1) {
                int l = (k << 1) + 1;
                if (l >= hlen) break;
                int r = l + 1;
                int b = (r < hlen && c2_parent_less(&pars[heap[r]], &pars[heap[l]])) ? r : l;
                if (!c2_parent_less(&pars[heap[b]], &pars[heap[k]])) break;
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

static inline int c2_runs_lookup(const C2Runs *runs, i128 t) {
    if (runs->len == 0 || t < runs->starts[0]) return -1;
    int lo = 0, hi = runs->len;
    while (lo + 1 < hi) {
        int mid = lo + ((hi - lo) >> 1);
        if (runs->starts[mid] <= t) lo = mid;
        else hi = mid;
    }
    return runs->owners[lo];
}

/* Check if [b, c] lies strictly inside a single canonical run; returns owner idx (>=0 or -1 for empty), -2 if straddling */
static inline int c2_runs_certify(const C2Runs *runs, i128 b, i128 c) {
    if (runs->len == 0) return -1;
    if (c < runs->starts[0]) return -1;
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
} C2BlockMeta;

static int cmp_c2_blk(const void *a, const void *b) {
    const C2BlockMeta *ba = (const C2BlockMeta*)a;
    const C2BlockMeta *bb = (const C2BlockMeta*)b;
    if (ba->lo != bb->lo) return ba->lo < bb->lo ? -1 : 1;
    if (ba->hi != bb->hi) return ba->hi < bb->hi ? -1 : 1;
    return ba->g < bb->g ? -1 : (ba->g > bb->g ? 1 : 0);
}

/* Per-parent branch accumulator (greedy right-endpoint piercing over sorted items/blocks) */
typedef struct {
    i64 parent_id;
    i64 branch_idx;
    i64 witness_instant;  /* greedy piercing point p_r = min fhi in branch */
    i64 joint_lo;         /* max flo in branch */
    i64 joint_hi;         /* min fhi in branch */
    i64 pkt_count;
} C2BranchRow;

/* Segment assigned to a canonical parent before greedy piercing: either a whole certified block [b,c] or a single slot [t,t] */
typedef struct {
    i64 b;
    i64 c;
    i64 g;
    int cnt;
    int is_block;  /* 1 if block with exact extrema [b,c] (not yet decoded), 0 if single timestamp b==c */
} C2SpanItem;

typedef struct {
    C2SpanItem *items;
    int len;
    int cap;
} C2SpanVec;

static void span_vec_push(C2SpanVec *v, C2SpanItem it) {
    if (v->len == v->cap) {
        v->cap = v->cap ? v->cap * 2 : 16;
        v->items = (C2SpanItem*)realloc(v->items, (size_t)v->cap * sizeof(C2SpanItem));
    }
    v->items[v->len++] = it;
}

static int cmp_span_item(const void *a, const void *b) {
    const C2SpanItem *sa = (const C2SpanItem*)a;
    const C2SpanItem *sb = (const C2SpanItem*)b;
    if (sa->b != sb->b) return sa->b < sb->b ? -1 : 1;
    if (sa->c != sb->c) return sa->c < sb->c ? -1 : 1;
    return sa->g < sb->g ? -1 : (sa->g > sb->g ? 1 : 0);
}

typedef struct {
    int status;
    i64 block_visits;
    i64 certified_blocks;       /* skipped exact decoding entirely */
    i64 straddle_owner_blocks;  /* decoded because straddling ownership switch */
    i64 straddle_branch_blocks; /* decoded because straddling branch cutoff p_r + D2 */
    i64 decoded_timestamps;
    i64 total_packets;
    i64 total_groups;
    i64 total_branches;
    i64 max_branches_in_group;
    int n_rows;
    C2BranchRow *rows;
} R12C2Result;

typedef struct {
    sqlite3 *db;
    int time_codec;
    int has_dir;
    sqlite3_stmt *st_begin;
    sqlite3_stmt *st_rollback;
    sqlite3_stmt *st_root;
    sqlite3_stmt *st_sources;
    sqlite3_stmt *st_logs_peer;
    sqlite3_stmt *st_logs_host;
    sqlite3_stmt *st_spans;
    sqlite3_stmt *st_peers;
    sqlite3_stmt *st_dir;
    sqlite3_stmt *st_blk;
    sqlite3_stmt *st_nav;
    sqlite3_stmt *st_exact;
    C2BranchRow *out_buf;
    int out_cap;
} R12Handle;

static int prep(sqlite3 *db, const char *sql, sqlite3_stmt **out) {
    *out = NULL;
    return p_sqlite3_prepare_v2(db, sql, -1, out, NULL);
}

void *r12_open(const char *path, int cache_kib) {
    if (r12_ext_init() != 0) return NULL;
    R12Handle *h = (R12Handle*)calloc(1, sizeof(R12Handle));
    if (!h) return NULL;
    char *uri = (char*)malloc(strlen(path) + 64);
    sprintf(uri, "file:%s?mode=ro", path);
    int rc = p_sqlite3_open_v2(uri, &h->db, SQLITE_OPEN_READONLY | SQLITE_OPEN_URI | SQLITE_OPEN_NOMUTEX, NULL);
    free(uri);
    if (rc != SQLITE_OK) { free(h); return NULL; }
    char prag[128];
    sprintf(prag, "PRAGMA cache_size=-%d; PRAGMA mmap_size=0; PRAGMA temp_store=MEMORY;", cache_kib);
    p_sqlite3_exec(h->db, prag, NULL, NULL, NULL);

    /* Detect time codec and blocks_directory */
    sqlite3_stmt *st = NULL;
    if (prep(h->db, "SELECT time_codec FROM store_meta LIMIT 1", &st) == SQLITE_OK) {
        if (p_sqlite3_step(st) == SQLITE_ROW) {
            const char *tc = (const char*)p_sqlite3_column_text(st, 0);
            if (tc && strcmp(tc, "raw64") == 0) h->time_codec = 1;
            else if (tc && strcmp(tc, "delta_pack") == 0) h->time_codec = 2;
            else h->time_codec = 0;
        }
        p_sqlite3_finalize(st);
    }
    if (prep(h->db, "PRAGMA index_xinfo('blocks_directory')", &st) == SQLITE_OK) {
        if (p_sqlite3_step(st) == SQLITE_ROW) h->has_dir = 1;
        p_sqlite3_finalize(st);
    }

    prep(h->db, "BEGIN", &h->st_begin);
    prep(h->db, "ROLLBACK", &h->st_rollback);
    prep(h->db, "SELECT t, h, p FROM alarm WHERE id=?1", &h->st_root);
    prep(h->db, "SELECT id, name FROM sources", &h->st_sources);
    prep(h->db, "SELECT id, t, p, port, s FROM log INDEXED BY log_hp_t WHERE h=?1 AND p=?2 AND t BETWEEN ?3 AND ?4 ORDER BY t, id", &h->st_logs_peer);
    prep(h->db, "SELECT id, t, p, port, s FROM log INDEXED BY log_hp_t WHERE h=?1 AND t BETWEEN ?2 AND ?3 ORDER BY t, id", &h->st_logs_host);
    prep(h->db, "SELECT span FROM spans WHERE h=?1 AND p=?2", &h->st_spans);
    prep(h->db, "SELECT DISTINCT p FROM spans WHERE h=?1", &h->st_peers);
    if (h->has_dir) {
        prep(h->db, "SELECT g, lo, hi, dir_n, dir_port FROM blocks INDEXED BY blocks_directory "
                    "WHERE h=?1 AND p=?2 AND span=?3 AND lo BETWEEN ?4 AND ?5 AND hi>=?6", &h->st_dir);
    }
    prep(h->db, "SELECT g, lo, hi FROM blocks INDEXED BY blocks_starts "
                "WHERE h=?1 AND p=?2 AND span=?3 AND lo BETWEEN ?4 AND ?5 AND hi>=?6", &h->st_blk);
    prep(h->db, "SELECT nav FROM blocks WHERE g=?1", &h->st_nav);
    prep(h->db, "SELECT t FROM exact WHERE g=?1", &h->st_exact);
    return h;
}

void r12_close(void *vh) {
    R12Handle *h = (R12Handle*)vh;
    if (!h) return;
    sqlite3_stmt *stmts[] = {
        h->st_begin, h->st_rollback, h->st_root, h->st_sources, h->st_logs_peer,
        h->st_logs_host, h->st_spans, h->st_peers, h->st_dir, h->st_blk, h->st_nav, h->st_exact
    };
    for (size_t i = 0; i < sizeof(stmts)/sizeof(stmts[0]); ++i) if (stmts[i]) p_sqlite3_finalize(stmts[i]);
    if (h->db) p_sqlite3_close_v2(h->db);
    free(h->out_buf);
    free(h);
}

static void push_branch_row(R12Handle *h, R12C2Result *res, C2BranchRow row) {
    if (res->n_rows == h->out_cap) {
        h->out_cap = h->out_cap ? h->out_cap * 2 : 64;
        h->out_buf = (C2BranchRow*)realloc(h->out_buf, (size_t)h->out_cap * sizeof(C2BranchRow));
    }
    h->out_buf[res->n_rows++] = row;
    res->rows = h->out_buf;
}

/* Helper: decode exact timestamps for block g of count n */
static int fetch_exact_times(R12Handle *h, i64 g, i64 lo, i64 hi, int n, i64 *ts_out) {
    p_sqlite3_reset(h->st_exact);
    p_sqlite3_bind_int64(h->st_exact, 1, g);
    if (p_sqlite3_step(h->st_exact) != SQLITE_ROW) return -1;
    const uint8_t *blob = (const uint8_t*)p_sqlite3_column_blob(h->st_exact, 0);
    int blen = p_sqlite3_column_bytes(h->st_exact, 0);
    return decode_times_r12(blob, blen, lo, hi, n, h->time_codec, ts_out);
}

/* Helper: fetch nav slot ports for mixed-port block (22B per slot: id:8, port:4, sub_ix:2, sub_off:4, len:4) */
static int fetch_nav_ports(R12Handle *h, i64 g, int *n_out, int *ports_out) {
    p_sqlite3_reset(h->st_nav);
    p_sqlite3_bind_int64(h->st_nav, 1, g);
    if (p_sqlite3_step(h->st_nav) != SQLITE_ROW) return -1;
    const uint8_t *blob = (const uint8_t*)p_sqlite3_column_blob(h->st_nav, 0);
    int blen = p_sqlite3_column_bytes(h->st_nav, 0);
    int cnt = blen / 22;
    *n_out = cnt;
    for (int i = 0; i < cnt; ++i) {
        int32_t pt;
        memcpy(&pt, blob + i * 22 + 8, 4);
        ports_out[i] = (int)pt;
    }
    return 0;
}

/*
 * General Asymmetric C2 Multi-Branch Greedy Piercing.
 *   mode = 0: always_decode (decode every candidate block's interior timestamps, exact per-packet greedy piercing)
 *   mode = 1: block_certified (Generalized Corollary 1: skip decoding blocks inside one canonical run & one greedy branch!)
 *   src_names / src_widths: parallel arrays of length n_src giving uncertainty width d_l per log source.
 */
int r12_query_c2_general(
    void *vh, i64 aid, i64 W1, i64 D1, i64 W2, i64 D2,
    int n_src, const char **src_names, const i64 *src_widths,
    int mode, R12C2Result *res
) {
    R12Handle *h = (R12Handle*)vh;
    memset(res, 0, sizeof(*res));
    if (!h) { res->status = -1; return -1; }

    p_sqlite3_reset(h->st_begin);
    p_sqlite3_step(h->st_begin);

    /* 1. Read alert */
    p_sqlite3_reset(h->st_root);
    p_sqlite3_bind_int64(h->st_root, 1, aid);
    if (p_sqlite3_step(h->st_root) != SQLITE_ROW) {
        p_sqlite3_reset(h->st_rollback); p_sqlite3_step(h->st_rollback);
        res->status = 1; return 1;
    }
    i64 at = p_sqlite3_column_int64(h->st_root, 0);
    if (p_sqlite3_column_type(h->st_root, 1) == SQLITE_NULL) {
        p_sqlite3_reset(h->st_rollback); p_sqlite3_step(h->st_rollback);
        return 0;
    }
    const char *host_raw = (const char*)p_sqlite3_column_text(h->st_root, 1);
    int host_len = p_sqlite3_column_bytes(h->st_root, 1);
    char *host = (char*)malloc((size_t)host_len + 1);
    memcpy(host, host_raw, (size_t)host_len); host[host_len] = '\0';

    int has_peer = (p_sqlite3_column_type(h->st_root, 2) != SQLITE_NULL);
    char *apeer = NULL; int apeer_len = 0;
    if (has_peer) {
        const char *pr = (const char*)p_sqlite3_column_text(h->st_root, 2);
        apeer_len = p_sqlite3_column_bytes(h->st_root, 2);
        apeer = (char*)malloc((size_t)apeer_len + 1);
        memcpy(apeer, pr, (size_t)apeer_len); apeer[apeer_len] = '\0';
    }

    /* Map source_id -> uncertainty width */
    i64 max_d = 0;
    int max_sid = 256;
    i64 *sid_width = (i64*)malloc((size_t)max_sid * sizeof(i64));
    for (int i = 0; i < max_sid; ++i) sid_width[i] = -1;
    p_sqlite3_reset(h->st_sources);
    while (p_sqlite3_step(h->st_sources) == SQLITE_ROW) {
        int sid = p_sqlite3_column_int(h->st_sources, 0);
        const char *sname = (const char*)p_sqlite3_column_text(h->st_sources, 1);
        if (sid >= max_sid) {
            int ncap = sid + 64;
            sid_width = (i64*)realloc(sid_width, (size_t)ncap * sizeof(i64));
            for (int k = max_sid; k < ncap; ++k) sid_width[k] = -1;
            max_sid = ncap;
        }
        if (n_src == 0) {
            sid_width[sid] = 0;
        } else {
            for (int j = 0; j < n_src; ++j) {
                if (sname && strcmp(sname, src_names[j]) == 0) {
                    sid_width[sid] = src_widths[j];
                    if (src_widths[j] > max_d) max_d = src_widths[j];
                    break;
                }
            }
        }
    }

    i128 A_lo = (i128)at - (i128)W1;
    i128 A_hi = (i128)at + (i128)D1;
    i64 log_lo = clamp_i64(A_lo - (i128)max_d);
    i64 log_hi = clamp_i64(A_hi);

    /* 2. Fetch eligible logs and collapse duplicate (peer, port, obs, width) -> canonical representative! */
    C2Parent *pars = NULL;
    int n_pars = 0, cap_pars = 0;
    sqlite3_stmt *lst = has_peer ? h->st_logs_peer : h->st_logs_host;
    p_sqlite3_reset(lst);
    p_sqlite3_bind_text(lst, 1, host, host_len, SQLITE_TRANSIENT);
    if (has_peer) {
        p_sqlite3_bind_text(lst, 2, apeer, apeer_len, SQLITE_TRANSIENT);
        p_sqlite3_bind_int64(lst, 3, log_lo);
        p_sqlite3_bind_int64(lst, 4, log_hi);
    } else {
        p_sqlite3_bind_int64(lst, 2, log_lo);
        p_sqlite3_bind_int64(lst, 3, log_hi);
    }

    while (p_sqlite3_step(lst) == SQLITE_ROW) {
        i64 lid = p_sqlite3_column_int64(lst, 0);
        i64 lt = p_sqlite3_column_int64(lst, 1);
        int sid = p_sqlite3_column_int(lst, 4);
        if (sid < 0 || sid >= max_sid || sid_width[sid] < 0) continue;
        i64 d = sid_width[sid];
        i128 alpha = (i128)lt > A_lo ? (i128)lt : A_lo;
        i128 omega = (i128)lt + (i128)d < A_hi ? (i128)lt + (i128)d : A_hi;
        if (alpha > omega) continue;
        if (p_sqlite3_column_type(lst, 2) == SQLITE_NULL) continue;
        const char *pr = (const char*)p_sqlite3_column_text(lst, 2);
        int plen = p_sqlite3_column_bytes(lst, 2);
        int port = (p_sqlite3_column_type(lst, 3) == SQLITE_NULL) ? -1 : p_sqlite3_column_int(lst, 3);

        /* Equivalence-bucket collapse: since ordered by (t, id), first log for (peer, port, lt, d) is canonical rep! */
        int dup = 0;
        for (int k = n_pars - 1; k >= 0 && pars[k].obs == lt; --k) {
            if (pars[k].port == port && pars[k].width == d &&
                pars[k].peer_len == plen && memcmp(pars[k].peer, pr, (size_t)plen) == 0) {
                dup = 1; break;
            }
        }
        if (dup) continue;
        if (n_pars == cap_pars) {
            cap_pars = cap_pars ? cap_pars * 2 : 64;
            pars = (C2Parent*)realloc(pars, (size_t)cap_pars * sizeof(C2Parent));
        }
        C2Parent *cp = &pars[n_pars++];
        cp->lid = lid;
        cp->obs = lt;
        cp->width = d;
        cp->alpha = (i64)alpha;
        cp->omega = (i64)omega;
        cp->pkt_lo = alpha - (i128)W2;
        cp->pkt_hi = omega + (i128)D2;
        cp->port = port;
        cp->peer = (char*)malloc((size_t)plen + 1);
        memcpy(cp->peer, pr, (size_t)plen); cp->peer[plen] = '\0';
        cp->peer_len = plen;
    }

    if (n_pars == 0) {
        free(host); free(apeer); free(sid_width); free(pars);
        p_sqlite3_reset(h->st_rollback); p_sqlite3_step(h->st_rollback);
        return 0;
    }

    /* Collect distinct peers among eligible parents */
    char **peers = (char**)malloc((size_t)n_pars * sizeof(char*));
    int *peer_lens = (int*)malloc((size_t)n_pars * sizeof(int));
    int n_peers = 0;
    for (int i = 0; i < n_pars; ++i) {
        int found = 0;
        for (int j = 0; j < n_peers; ++j) {
            if (peer_lens[j] == pars[i].peer_len && memcmp(peers[j], pars[i].peer, (size_t)peer_lens[j]) == 0) {
                found = 1; break;
            }
        }
        if (!found) { peers[n_peers] = pars[i].peer; peer_lens[n_peers] = pars[i].peer_len; n_peers++; }
    }

    C2SpanVec *p_spans = (C2SpanVec*)calloc((size_t)n_pars, sizeof(C2SpanVec));
    i64 ts_tmp[512];
    int ports_tmp[512];

    /* 3. Process each peer: build canonical runs per port, scan blocks via covering directory or starts */
    for (int pi = 0; pi < n_peers; ++pi) {
        const char *peer = peers[pi];
        int plen = peer_lens[pi];

        /* Gather distinct ports in pars for this peer (-1 = wildcard) */
        int *p_ports = (int*)malloc((size_t)(n_pars + 1) * sizeof(int));
        int n_pports = 0;
        int has_wild = 0;
        i128 min_net = (i128)I64_MAX_VAL, max_net = (i128)I64_MIN_VAL;
        for (int i = 0; i < n_pars; ++i) {
            if (pars[i].peer_len != plen || memcmp(pars[i].peer, peer, (size_t)plen) != 0) continue;
            if (pars[i].pkt_lo < min_net) min_net = pars[i].pkt_lo;
            if (pars[i].pkt_hi > max_net) max_net = pars[i].pkt_hi;
            if (pars[i].port == -1) { has_wild = 1; continue; }
            int f = 0;
            for (int j = 0; j < n_pports; ++j) if (p_ports[j] == pars[i].port) { f = 1; break; }
            if (!f) p_ports[n_pports++] = pars[i].port;
        }

        /* Build wild-only runs and per-specific-port runs (port + wild) */
        int *idxs = (int*)malloc((size_t)n_pars * sizeof(int));
        C2Runs wild_runs = {NULL, NULL, 0};
        if (has_wild) {
            int cnt = 0;
            for (int i = 0; i < n_pars; ++i)
                if (pars[i].peer_len == plen && memcmp(pars[i].peer, peer, (size_t)plen) == 0 && pars[i].port == -1)
                    idxs[cnt++] = i;
            c2_runs_build(&wild_runs, pars, idxs, cnt);
        }
        C2Runs *port_runs = (C2Runs*)calloc((size_t)(n_pports ? n_pports : 1), sizeof(C2Runs));
        for (int j = 0; j < n_pports; ++j) {
            int cnt = 0;
            for (int i = 0; i < n_pars; ++i)
                if (pars[i].peer_len == plen && memcmp(pars[i].peer, peer, (size_t)plen) == 0 &&
                    (pars[i].port == p_ports[j] || pars[i].port == -1))
                    idxs[cnt++] = i;
            c2_runs_build(&port_runs[j], pars, idxs, cnt);
        }
        free(idxs);

        /* Scan spans & blocks for (host, peer) */
        i64 spans[64]; int n_sp = 0;
        p_sqlite3_reset(h->st_spans);
        p_sqlite3_bind_text(h->st_spans, 1, host, host_len, SQLITE_TRANSIENT);
        p_sqlite3_bind_text(h->st_spans, 2, peer, plen, SQLITE_TRANSIENT);
        while (p_sqlite3_step(h->st_spans) == SQLITE_ROW && n_sp < 64) {
            spans[n_sp++] = p_sqlite3_column_int64(h->st_spans, 0);
        }

        C2BlockMeta *blks = NULL; int n_blks = 0, cap_blks = 0;
        for (int si = 0; si < n_sp; ++si) {
            i64 sp = spans[si];
            i64 q_lo = clamp_i64(min_net - (i128)sp);
            i64 q_hi = clamp_i64(max_net);
            i64 q_min_hi = clamp_i64(min_net);
            sqlite3_stmt *bst = (h->has_dir && mode == 1) ? h->st_dir : h->st_blk;
            p_sqlite3_reset(bst);
            p_sqlite3_bind_text(bst, 1, host, host_len, SQLITE_TRANSIENT);
            p_sqlite3_bind_text(bst, 2, peer, plen, SQLITE_TRANSIENT);
            p_sqlite3_bind_int64(bst, 3, sp);
            p_sqlite3_bind_int64(bst, 4, q_lo);
            p_sqlite3_bind_int64(bst, 5, q_hi);
            p_sqlite3_bind_int64(bst, 6, q_min_hi);
            while (p_sqlite3_step(bst) == SQLITE_ROW) {
                if (n_blks == cap_blks) {
                    cap_blks = cap_blks ? cap_blks * 2 : 64;
                    blks = (C2BlockMeta*)realloc(blks, (size_t)cap_blks * sizeof(C2BlockMeta));
                }
                C2BlockMeta *bm = &blks[n_blks++];
                bm->g = p_sqlite3_column_int64(bst, 0);
                bm->lo = p_sqlite3_column_int64(bst, 1);
                bm->hi = p_sqlite3_column_int64(bst, 2);
                if (h->has_dir && mode == 1) {
                    bm->n = p_sqlite3_column_int(bst, 3);
                    bm->port_is_null = (p_sqlite3_column_type(bst, 4) == SQLITE_NULL);
                    bm->port = bm->port_is_null ? -1 : p_sqlite3_column_int(bst, 4);
                } else {
                    bm->n = -1;
                    bm->port_is_null = 1;
                    bm->port = -1;
                }
            }
        }
        qsort(blks, (size_t)n_blks, sizeof(C2BlockMeta), cmp_c2_blk);

        for (int bi = 0; bi < n_blks; ++bi) {
            C2BlockMeta *bm = &blks[bi];
            res->block_visits++;
            if (mode == 1 && h->has_dir && !bm->port_is_null) {
                const C2Runs *ru = NULL;
                for (int j = 0; j < n_pports; ++j) if (p_ports[j] == bm->port) { ru = &port_runs[j]; break; }
                if (!ru) ru = has_wild ? &wild_runs : NULL;
                if (!ru) {
                    res->certified_blocks++; /* empty port class */
                    continue;
                }
                int cert_own = c2_runs_certify(ru, (i128)bm->lo, (i128)bm->hi);
                if (cert_own == -1) {
                    res->certified_blocks++; /* empty gap certified at leaf! */
                    continue;
                }
                if (cert_own >= 0) {
                    /* Defer timestamp decoding until greedy branch test! */
                    C2SpanItem it = { bm->lo, bm->hi, bm->g, bm->n, 1 };
                    span_vec_push(&p_spans[cert_own], it);
                    continue;
                }
                /* Straddles canonical ownership switch -> decode exact */
                res->straddle_owner_blocks++;
                if (bm->n <= 512 && fetch_exact_times(h, bm->g, bm->lo, bm->hi, bm->n, ts_tmp) == 0) {
                    res->decoded_timestamps += bm->n;
                    for (int s = 0; s < bm->n; ++s) {
                        int own = c2_runs_lookup(ru, (i128)ts_tmp[s]);
                        if (own >= 0) {
                            C2SpanItem it = { ts_tmp[s], ts_tmp[s], bm->g, 1, 0 };
                            span_vec_push(&p_spans[own], it);
                        }
                    }
                }
            } else {
                /* always_decode or mixed-port fallback */
                int cnt = 0;
                if (fetch_nav_ports(h, bm->g, &cnt, ports_tmp) != 0 || cnt <= 0 || cnt > 512) continue;
                if (fetch_exact_times(h, bm->g, bm->lo, bm->hi, cnt, ts_tmp) != 0) continue;
                res->decoded_timestamps += cnt;
                res->straddle_owner_blocks++;
                for (int s = 0; s < cnt; ++s) {
                    const C2Runs *ru = NULL;
                    for (int j = 0; j < n_pports; ++j) if (p_ports[j] == ports_tmp[s]) { ru = &port_runs[j]; break; }
                    if (!ru) ru = has_wild ? &wild_runs : NULL;
                    if (!ru) continue;
                    int own = c2_runs_lookup(ru, (i128)ts_tmp[s]);
                    if (own >= 0) {
                        C2SpanItem it = { ts_tmp[s], ts_tmp[s], bm->g, 1, 0 };
                        span_vec_push(&p_spans[own], it);
                    }
                }
            }
        }

        free(blks);
        free(wild_runs.starts); free(wild_runs.owners);
        for (int j = 0; j < n_pports; ++j) { free(port_runs[j].starts); free(port_runs[j].owners); }
        free(port_runs); free(p_ports);
    }

    /* 4. General Multi-Branch Greedy Right-Endpoint Piercing per Canonical Parent Group! */
    for (int i = 0; i < n_pars; ++i) {
        C2SpanVec *sv = &p_spans[i];
        if (sv->len == 0) continue;
        qsort(sv->items, (size_t)sv->len, sizeof(C2SpanItem), cmp_span_item);

        /* Corollary 1(2) disjoint-block guard: if any certified block overlaps a neighbor span
         * (e.g., wildcard-port logs spanning multiple port partitions or multi-epoch late arrivals),
         * selectively decode overlapping blocks and re-sort so every remaining certified block is
         * strictly pairwise disjoint (c_j <= b_{j+1}) with zero out-of-order piercing! */
        int has_overlap = 0;
        if (sv->len > 1) {
            i64 max_c = sv->items[0].c;
            for (int k = 1; k < sv->len; ++k) {
                if (sv->items[k].b < max_c) { has_overlap = 1; break; }
                if (sv->items[k].c > max_c) max_c = sv->items[k].c;
            }
        }
        if (has_overlap) {
            int n_it = sv->len;
            i64 *pref_max_c = (i64*)malloc((size_t)n_it * sizeof(i64));
            i64 *suff_min_b = (i64*)malloc((size_t)n_it * sizeof(i64));
            pref_max_c[0] = sv->items[0].c;
            for (int k = 1; k < n_it; ++k) {
                pref_max_c[k] = sv->items[k].c > pref_max_c[k - 1] ? sv->items[k].c : pref_max_c[k - 1];
            }
            suff_min_b[n_it - 1] = sv->items[n_it - 1].b;
            for (int k = n_it - 2; k >= 0; --k) {
                suff_min_b[k] = sv->items[k].b < suff_min_b[k + 1] ? sv->items[k].b : suff_min_b[k + 1];
            }
            C2SpanVec clean = { NULL, 0, 0 };
            for (int k = 0; k < n_it; ++k) {
                C2SpanItem it = sv->items[k];
                int ov = it.is_block && (
                    (k > 0 && it.b < pref_max_c[k - 1]) ||
                    (k + 1 < n_it && it.c > suff_min_b[k + 1])
                );
                if (ov && it.cnt <= 512 && fetch_exact_times(h, it.g, it.b, it.c, it.cnt, ts_tmp) == 0) {
                    res->straddle_branch_blocks++;
                    res->decoded_timestamps += it.cnt;
                    for (int s = 0; s < it.cnt; ++s) {
                        C2SpanItem slot_it = { ts_tmp[s], ts_tmp[s], it.g, 1, 0 };
                        span_vec_push(&clean, slot_it);
                    }
                } else {
                    span_vec_push(&clean, it);
                }
            }
            free(pref_max_c);
            free(suff_min_b);
            free(sv->items);
            *sv = clean;
            qsort(sv->items, (size_t)sv->len, sizeof(C2SpanItem), cmp_span_item);
        }

        i64 alpha = pars[i].alpha;
        i64 omega = pars[i].omega;
        res->total_groups++;

        int has_cur = 0;
        i64 cur_br = 0;
        i64 cur_p = 0;       /* greedy right-endpoint piercing instant = fhi(first_pkt_in_branch) */
        i64 cur_lo = 0, cur_hi = 0;
        i64 cur_cnt = 0;

        for (int k = 0; k < sv->len; ++k) {
            C2SpanItem it = sv->items[k];
            /* Monotone endpoints flo(t) = max(alpha, t - D2), fhi(t) = min(omega, t + W2) */
            i64 flo_b = (i128)it.b - (i128)D2 > (i128)alpha ? (i64)((i128)it.b - (i128)D2) : alpha;
            i64 fhi_b = (i128)it.b + (i128)W2 < (i128)omega ? (i64)((i128)it.b + (i128)W2) : omega;
            i64 flo_c = (i128)it.c - (i128)D2 > (i128)alpha ? (i64)((i128)it.c - (i128)D2) : alpha;

            if (!it.is_block) {
                /* Single decoded slot (b == c) */
                if (!has_cur) {
                    has_cur = 1; cur_br = 0; cur_p = fhi_b; cur_lo = flo_b; cur_hi = fhi_b; cur_cnt = 1;
                } else if (flo_b <= cur_p) {
                    if (flo_b > cur_lo) cur_lo = flo_b;
                    if (fhi_b < cur_hi) cur_hi = fhi_b;
                    cur_cnt += 1;
                } else {
                    C2BranchRow br = { pars[i].lid, cur_br, cur_p, cur_lo, cur_hi, cur_cnt };
                    push_branch_row(h, res, br);
                    cur_br++; cur_p = fhi_b; cur_lo = flo_b; cur_hi = fhi_b; cur_cnt = 1;
                }
                res->total_packets += 1;
                continue;
            }

            /* Certified homogeneous block [b, c] with count it.cnt!
             * Case A: Entire block fits inside current branch (flo(c) <= cur_p) -> ZERO decoding! */
            if (has_cur && flo_c <= cur_p) {
                if (flo_c > cur_lo) cur_lo = flo_c;
                if (fhi_b < cur_hi) cur_hi = fhi_b;
                cur_cnt += it.cnt;
                res->certified_blocks++;
                res->total_packets += it.cnt;
                continue;
            }

            /* Case B: Entire block starts strictly after current branch (or first block of group),
             * AND entire block fits inside its OWN new branch (flo(c) <= fhi(b)) -> ZERO decoding! */
            if ((!has_cur || flo_b > cur_p) && flo_c <= fhi_b) {
                if (has_cur) {
                    C2BranchRow br = { pars[i].lid, cur_br, cur_p, cur_lo, cur_hi, cur_cnt };
                    push_branch_row(h, res, br);
                    cur_br++;
                } else {
                    has_cur = 1; cur_br = 0;
                }
                cur_p = fhi_b;
                cur_lo = flo_c;
                cur_hi = fhi_b;
                cur_cnt = it.cnt;
                res->certified_blocks++;
                res->total_packets += it.cnt;
                continue;
            }

            /* Case C: Block straddles a branch cutoff (p_r + D2) -> selectively decode ONLY this block! */
            res->straddle_branch_blocks++;
            if (it.cnt <= 512 && fetch_exact_times(h, it.g, it.b, it.c, it.cnt, ts_tmp) == 0) {
                res->decoded_timestamps += it.cnt;
                for (int s = 0; s < it.cnt; ++s) {
                    i64 t = ts_tmp[s];
                    i64 fl = (i128)t - (i128)D2 > (i128)alpha ? (i64)((i128)t - (i128)D2) : alpha;
                    i64 fh = (i128)t + (i128)W2 < (i128)omega ? (i64)((i128)t + (i128)W2) : omega;
                    if (!has_cur) {
                        has_cur = 1; cur_br = 0; cur_p = fh; cur_lo = fl; cur_hi = fh; cur_cnt = 1;
                    } else if (fl <= cur_p) {
                        if (fl > cur_lo) cur_lo = fl;
                        if (fh < cur_hi) cur_hi = fh;
                        cur_cnt += 1;
                    } else {
                        C2BranchRow br = { pars[i].lid, cur_br, cur_p, cur_lo, cur_hi, cur_cnt };
                        push_branch_row(h, res, br);
                        cur_br++; cur_p = fh; cur_lo = fl; cur_hi = fh; cur_cnt = 1;
                    }
                    res->total_packets += 1;
                }
            }
        }

        if (has_cur) {
            C2BranchRow br = { pars[i].lid, cur_br, cur_p, cur_lo, cur_hi, cur_cnt };
            push_branch_row(h, res, br);
            i64 nb = cur_br + 1;
            res->total_branches += nb;
            if (nb > res->max_branches_in_group) res->max_branches_in_group = nb;
        }
    }

    for (int i = 0; i < n_pars; ++i) { free(pars[i].peer); free(p_spans[i].items); }
    free(p_spans); free(peers); free(peer_lens); free(pars);
    free(host); free(apeer); free(sid_width);
    p_sqlite3_reset(h->st_rollback);
    p_sqlite3_step(h->st_rollback);
    return 0;
}

/* ==================== Part 2: Direct Factorized DAG Analytical Operators ==================== */
typedef struct {
    i64 id;
    i64 count;
} R12TopPair;

typedef struct {
    i64 total_edges;
    i64 max_unit_degree;
    i64 sum_unit_degrees;
    i64 distinct_parent_logs;
    i64 flat_group_rows;
    i64 top_log_ids[10];
    i64 top_log_counts[10];
    i64 top_unit_ids[10];
    i64 top_unit_counts[10];
    i64 semijoin_filtered_edges;
    i64 semijoin_nonempty_units;
    i64 semijoin_top_log_id;
    i64 semijoin_top_log_count;
} R12DagAnalyticsOut;

static void insert_topk10(i64 ids[10], i64 cnts[10], int *klen, i64 id, i64 cnt) {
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

static inline int bsearch_i64(const i64 *arr, int n, i64 key) {
    int lo = 0, hi = n - 1;
    while (lo <= hi) {
        int mid = lo + ((hi - lo) >> 1);
        if (arr[mid] == key) return 1;
        if (arr[mid] < key) lo = mid + 1;
        else hi = mid - 1;
    }
    return 0;
}

/*
 * Executes Q1 (COUNT/Degree), Q2 (GROUP BY parent log), Q3 (Top-10 logs & units),
 * and Q4 (Selective Downstream Semijoin against sorted `filter_lids[n_filter]`)
 * directly over the lossless factorized DAG in O(|links| + L) time without unpacking Z edges!
 */
int r12_dag_analytics(
    int n_units, const i64 *unit_ids, const i64 *unit_counts,
    const i64 *unit_bkt_offs, const i64 *unit_bkt_cnts,
    const i64 *link_bkt_idx,
    int n_bkts, const i64 *bkt_offs, const i64 *bkt_cnts,
    const i64 *bkt_lids,
    int n_filter, const i64 *filter_lids,
    int op_mask, /* bit0=Q1, bit1=Q2(bucket weights), bit2=Q3, bit3=Q4, bit4=Q2(flat per-log emit) */
    i64 *out_bkt_weights,
    i64 *out_flat_lids,
    i64 *out_flat_weights,
    R12DagAnalyticsOut *out
) {
    memset(out, 0, sizeof(*out));
    i64 *bkt_pkt_weight = out_bkt_weights ? out_bkt_weights
        : (i64*)calloc((size_t)(n_bkts ? n_bkts : 1), sizeof(i64));
    if (out_bkt_weights && n_bkts > 0) {
        memset(out_bkt_weights, 0, (size_t)n_bkts * sizeof(i64));
    }
    i64 *bkt_filt_cnt = NULL;

    /* Precompute per-bucket filtered log counts for Q4 in O(L log |S_flag|) */
    if (op_mask & 8) {
        bkt_filt_cnt = (i64*)calloc((size_t)(n_bkts ? n_bkts : 1), sizeof(i64));
        for (int q = 0; q < n_bkts; ++q) {
            i64 off = bkt_offs[q], cnt = bkt_cnts[q], hit = 0;
            for (i64 j = 0; j < cnt; ++j) {
                if (bsearch_i64(filter_lids, n_filter, bkt_lids[off + j])) hit++;
            }
            bkt_filt_cnt[q] = hit;
        }
    }

    int top_u_len = 0;
    for (int u = 0; u < n_units; ++u) {
        i64 ucnt = unit_counts[u];
        i64 loff = unit_bkt_offs[u];
        i64 lcnt = unit_bkt_cnts[u];
        i64 deg = 0;
        i64 fdeg = 0;
        for (i64 k = 0; k < lcnt; ++k) {
            int q = (int)link_bkt_idx[loff + k];
            deg += bkt_cnts[q];
            if (op_mask & (2 | 4 | 8 | 16)) bkt_pkt_weight[q] += ucnt;
            if (op_mask & 8) fdeg += bkt_filt_cnt[q];
        }
        if (op_mask & 1) {
            out->total_edges += ucnt * deg;
            out->sum_unit_degrees += deg;
            if (deg > out->max_unit_degree) out->max_unit_degree = deg;
        }
        if (op_mask & 4) {
            insert_topk10(out->top_unit_ids, out->top_unit_counts, &top_u_len, unit_ids[u], ucnt * deg);
        }
        if (op_mask & 8) {
            if (fdeg > 0) {
                out->semijoin_filtered_edges += ucnt * fdeg;
                out->semijoin_nonempty_units++;
            }
        }
    }

    /* Q2 (factorized bucket weights + optional flat per-log emit) & Q3 (Top-10 logs) */
    if (op_mask & (2 | 4 | 16)) {
        int top_l_len = 0;
        i64 total_logs = 0;
        i64 fpos = 0;
        int do_flat = (op_mask & 16) && out_flat_lids && out_flat_weights;
        for (int q = 0; q < n_bkts; ++q) {
            i64 w = bkt_pkt_weight[q];
            if (w <= 0) continue;
            i64 off = bkt_offs[q], cnt = bkt_cnts[q];
            total_logs += cnt;
            if (do_flat) {
                for (i64 j = 0; j < cnt; ++j) {
                    out_flat_lids[fpos] = bkt_lids[off + j];
                    out_flat_weights[fpos] = w;
                    fpos++;
                }
            }
            if (op_mask & 4) {
                /* All logs in bucket q share identical packet weight w; smallest 10 lid's break ties! */
                i64 lim = cnt < 10 ? cnt : 10;
                for (i64 j = 0; j < lim; ++j) {
                    insert_topk10(out->top_log_ids, out->top_log_counts, &top_l_len, bkt_lids[off + j], w);
                }
            }
        }
        out->distinct_parent_logs = total_logs;
        out->flat_group_rows = fpos;
    }

    /* Q4 top filtered log */
    if (op_mask & 8) {
        i64 best_id = 0, best_w = -1;
        for (int q = 0; q < n_bkts; ++q) {
            i64 w = bkt_pkt_weight[q];
            if (w <= 0 || bkt_filt_cnt[q] == 0) continue;
            if (w < best_w) continue;
            i64 off = bkt_offs[q], cnt = bkt_cnts[q];
            for (i64 j = 0; j < cnt; ++j) {
                i64 lid = bkt_lids[off + j];
                if (bsearch_i64(filter_lids, n_filter, lid)) {
                    if (w > best_w || (w == best_w && lid < best_id)) {
                        best_w = w; best_id = lid;
                    }
                    break; /* sorted bucket lids -> first match is smallest lid */
                }
            }
        }
        out->semijoin_top_log_id = best_id;
        out->semijoin_top_log_count = best_w > 0 ? best_w : 0;
    }

    if (!out_bkt_weights) free(bkt_pkt_weight);
    free(bkt_filt_cnt);
    return 0;
}

/*
 * Equal-output streaming baseline over all Z edges of the DAG (verifies Q1/Q4 exact parity
 * and measures unpacked edge-scanning cost for comparison against direct DAG operators).
 */
int r12_dag_stream_verify(
    int n_units, const i64 *unit_counts,
    const i64 *unit_bkt_offs, const i64 *unit_bkt_cnts,
    const i64 *link_bkt_idx,
    int n_bkts, const i64 *bkt_offs, const i64 *bkt_cnts,
    const i64 *bkt_lids,
    int n_filter, const i64 *filter_lids,
    i64 *out_total_edges, i64 *out_filt_edges
) {
    (void)n_bkts;
    i64 tot = 0, filt = 0;
    for (int u = 0; u < n_units; ++u) {
        i64 ucnt = unit_counts[u];
        i64 loff = unit_bkt_offs[u];
        i64 lcnt = unit_bkt_cnts[u];
        for (i64 p = 0; p < ucnt; ++p) {
            for (i64 k = 0; k < lcnt; ++k) {
                int q = (int)link_bkt_idx[loff + k];
                i64 off = bkt_offs[q], cnt = bkt_cnts[q];
                for (i64 j = 0; j < cnt; ++j) {
                    tot++;
                    if (n_filter > 0 && bsearch_i64(filter_lids, n_filter, bkt_lids[off + j])) filt++;
                }
            }
        }
    }
    *out_total_edges = tot;
    *out_filt_edges = filt;
    return 0;
}
