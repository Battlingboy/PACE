/* Single-thread DuckDB table function. The data paths retain the original
   directory and exact stream. An optional second layout stores one Zstd frame
   over the identical int64 timestamps of each original block. Frame construction
   and the one-bit oracle are outside the query timer.
   Modes: 0 decode all candidates, 1 ideal hit oracle (offset audit),
   2 membership changes, 3 requested output. Both interval tests additionally
   verify the witness endpoints. Never apply a membership-only rule to offsets.
*/
#define _POSIX_C_SOURCE 200809L
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

typedef uint64_t idx_t;
typedef void *duckdb_database;
typedef void *duckdb_connection;
typedef void *duckdb_prepared_statement;
typedef void *duckdb_table_function;
typedef void *duckdb_bind_info;
typedef void *duckdb_init_info;
typedef void *duckdb_function_info;
typedef void *duckdb_data_chunk;
typedef void *duckdb_vector;
typedef void *duckdb_logical_type;
typedef void *duckdb_value;
typedef void (*duckdb_delete_callback_t)(void *data);

typedef struct {
    idx_t c1, c2, c3;
    void *c4;
    char *err;
    void *inter;
} duck_res;

/* Dynamically bound DuckDB 1.5.6 C API pointers */
static duckdb_logical_type (*p_create_logical_type)(int);
static void (*p_destroy_logical_type)(duckdb_logical_type *);
static duckdb_table_function (*p_create_tf)(void);
static void (*p_destroy_tf)(duckdb_table_function *);
static void (*p_tf_set_name)(duckdb_table_function, const char *);
static void (*p_tf_add_param)(duckdb_table_function, duckdb_logical_type);
static void (*p_tf_set_bind)(duckdb_table_function, void (*)(duckdb_bind_info));
static void (*p_tf_set_init)(duckdb_table_function, void (*)(duckdb_init_info));
static void (*p_tf_set_func)(duckdb_table_function, void (*)(duckdb_function_info, duckdb_data_chunk));
static int (*p_register_tf)(duckdb_connection, duckdb_table_function);

static void (*p_bind_add_col)(duckdb_bind_info, const char *, duckdb_logical_type);
static duckdb_value (*p_bind_get_param)(duckdb_bind_info, idx_t);
static int64_t (*p_get_int64)(duckdb_value);
static void (*p_destroy_value)(duckdb_value *);
static void (*p_bind_set_data)(duckdb_bind_info, void *, duckdb_delete_callback_t);
static void *(*p_init_get_bind_data)(duckdb_init_info);
static void (*p_init_set_data)(duckdb_init_info, void *, duckdb_delete_callback_t);
static void *(*p_func_get_bind_data)(duckdb_function_info);
static void *(*p_func_get_init_data)(duckdb_function_info);

static duckdb_vector (*p_chunk_get_vec)(duckdb_data_chunk, idx_t);
static void (*p_chunk_set_size)(duckdb_data_chunk, idx_t);
static void *(*p_vec_get_data)(duckdb_vector);

static int (*p_open)(const char *, duckdb_database *);
static int (*p_connect)(duckdb_database, duckdb_connection *);
static void (*p_disconnect)(duckdb_connection *);
static void (*p_close)(duckdb_database *);
static int (*p_query)(duckdb_connection, const char *, duck_res *);
static int (*p_prepare)(duckdb_connection, const char *, duckdb_prepared_statement *);
static int (*p_bind_i64)(duckdb_prepared_statement, idx_t, int64_t);
static int (*p_exec_prep)(duckdb_prepared_statement, duck_res *);
static void (*p_destroy_prep)(duckdb_prepared_statement *);
static void (*p_destroy_res)(duck_res *);
static idx_t (*p_row_count)(duck_res *);
static void *(*p_col_data)(duck_res *,idx_t);
static int64_t (*p_val_i64)(duck_res *, idx_t, idx_t);
static char *(*p_val_str)(duck_res *, idx_t, idx_t);
static void (*p_free)(void *);

static int g_api_ready = 0;
static int g_bigint_type = 5;

static uint64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

/* ==================== Columnar Dataset Representation ==================== */

typedef struct {
    int64_t aid;
    int64_t ta;
    int32_t h_id;
    int32_t p_id; /* -1 if wildcard peer */
} AlertRow;

typedef struct {
    int32_t h_id;
    int32_t p_id;
    int32_t bkt_start;
    int32_t bkt_end;
    int32_t blk_start;
    int32_t blk_end;
} HPKey;

typedef struct {
    int32_t port; /* -1 if wildcard port */
    int32_t cnt;
    int64_t s;
    int64_t d;
    int64_t min_lid;
} LogBucketRow;

typedef struct {
    int32_t port;
    int32_t k;
    int64_t b;
    int64_t c;
    uint64_t exact_off;
    uint32_t exact_len;
    uint32_t blk_uid;
    uint64_t slot_start;
    uint64_t z_off;
    uint32_t z_len;
} EventBlockRow;

typedef struct {
    int loaded;
    int32_t n_alerts;
    int32_t n_hosts;
    int32_t n_hp;
    int32_t n_bkts;
    int32_t n_blks;
    int64_t win_w1;
    int64_t slk_d1;
    int64_t win_w2;
    int64_t slk_d2;
    int64_t beta_us;

    AlertRow *alerts;
    int32_t *host_hp_start; /* length n_hosts + 1 */
    HPKey *hp_keys;
    LogBucketRow *bkts;
    EventBlockRow *blks;
    uint8_t *exact_pool;
    uint64_t exact_pool_len;
    int64_t *event_ids;
    uint8_t *z_pool;
    int use_zstd;

    /* Precomputed zero-cost 1-bit hit bitsets (outside all timers) */
    uint64_t *pbds_c1_bits;
    uint64_t *pbds_c4_bits;
} DatasetStore;

#define MAX_DATASETS 8
static DatasetStore g_ds[MAX_DATASETS];

/* Live instrumentation counters for the most recent TABLE_SCAN execution */
typedef struct {
    uint64_t scan_cb_ns;
    int64_t candidate_k3_blocks;
    int64_t decoded_k3_blocks;
    int64_t decoded_timestamps;
    int64_t emitted_rows;
    int64_t candidate_bytes, decoded_bytes;
} ScanCounters;

static ScanCounters g_last_counters;

static inline int get_pbds_bit(const uint64_t *bits, int32_t alert_idx, int32_t n_blks, uint32_t blk_uid) {
    uint64_t bit_ix = (uint64_t)alert_idx * (uint64_t)n_blks + (uint64_t)blk_uid;
    return (int)((bits[bit_ix >> 6] >> (bit_ix & 63ULL)) & 1ULL);
}

static inline void set_pbds_bit(uint64_t *bits, int32_t alert_idx, int32_t n_blks, uint32_t blk_uid) {
    uint64_t bit_ix = (uint64_t)alert_idx * (uint64_t)n_blks + (uint64_t)blk_uid;
    bits[bit_ix >> 6] |= (1ULL << (bit_ix & 63ULL));
}

/* Lossless LEB128 exact timestamp decoder matching engine/time_varint.py */
static int decode_exact_block(const uint8_t *blob, uint32_t len, int32_t k, int64_t *out_ts) {
    if (k <= 0 || len < 8) return 0;
    int64_t cur = 0;
    memcpy(&cur, blob, sizeof(int64_t));
    out_ts[0] = cur;
    uint32_t pos = 8;
    for (int32_t i = 1; i < k; ++i) {
        uint64_t delta = 0;
        int shift = 0;
        while (pos < len) {
            uint8_t byte = blob[pos++];
            delta |= ((uint64_t)(byte & 0x7FU)) << shift;
            if ((byte & 0x80U) == 0) break;
            shift += 7;
        }
        cur += (int64_t)delta;
        out_ts[i] = cur;
    }
    return k;
}


/* Use the public single-frame Zstd API, loaded only for the second layout. */
static size_t (*z_bound)(size_t);
static size_t (*z_compress)(void *,size_t,const void *,size_t,int);
static size_t (*z_decompress)(void *,size_t,const void *,size_t);
static unsigned (*z_error)(size_t);
static unsigned (*z_version)(void);
unsigned r75_init_zstd(void) {
    void *h = dlopen("libzstd.so.1", RTLD_NOW|RTLD_LOCAL);
    if (!h) return 0;
    #define GET_Z(name,suffix) do { *(void **)(&name) = dlsym(h, "ZSTD_" suffix); if (!name) return 0; } while(0)
    GET_Z(z_bound,"compressBound");
    GET_Z(z_compress,"compress");
    GET_Z(z_decompress,"decompress");
    GET_Z(z_error,"isError");
    GET_Z(z_version,"versionNumber");
    #undef GET_Z
    return z_version();
}
int64_t r75_layout(int id, const int64_t *nids, int64_t total, int make_zstd) {
    DatasetStore *ds = &g_ds[id];
    ds->event_ids = malloc((size_t)(total+1)*sizeof(*nids));
    if (!ds->event_ids) return -1;
    if (total) memcpy(ds->event_ids, nids, total*sizeof(*nids));
    size_t zcap = 0, max_k = 1;
    int64_t rows = 0;
    for (int32_t i=0; i<ds->n_blks; i++) {
        EventBlockRow *b = ds->blks+i;
        b->slot_start = rows;
        rows += b->k;
        if (make_zstd) zcap += z_bound(sizeof(int64_t)*b->k);
        if (max_k < (size_t)b->k) max_k = b->k;
    }
    if (rows!=total) return -2;
    if (!make_zstd) return 0;
    ds->z_pool = malloc(zcap+1);
    int64_t *ts = malloc(2*max_k*sizeof(*ts));
    if (!ds->z_pool || !ts) return -3;
    size_t cursor = 0;
    for (int32_t i=0; i<ds->n_blks; i++) {
        EventBlockRow *b = ds->blks+i;
        if (decode_exact_block(ds->exact_pool+b->exact_off,b->exact_len,b->k,ts)!=b->k) return -4;
        size_t bytes = sizeof(*ts)*b->k;
        size_t n = z_compress(ds->z_pool+cursor,zcap-cursor,ts,bytes,1);
        if(z_error(n) || n>UINT32_MAX) return -5;
        if(z_decompress(ts+max_k,bytes,ds->z_pool+cursor,n)!=bytes ||
           memcmp(ts,ts+max_k,bytes)) return -6;
        b->z_off = cursor;
        b->z_len = (uint32_t)n;
        cursor += n;
    }
    free(ts);
    return (int64_t)cursor;
}
void r75_codec(int id, int zstd) {
    DatasetStore *ds = &g_ds[id];
    if (zstd && !ds->z_pool) abort();
    ds->use_zstd = zstd;
}
static inline int64_t block_bytes(const DatasetStore *ds, const EventBlockRow *b) {
    return ds->use_zstd ? b->z_len : b->exact_len;
}
static int32_t read_block(const DatasetStore *ds, const EventBlockRow *b, int64_t *ts) {
    g_last_counters.decoded_bytes += block_bytes(ds,b);
    if (!ds->use_zstd)
        return decode_exact_block(ds->exact_pool+b->exact_off,b->exact_len,b->k,ts);
    size_t bytes = sizeof(*ts)*b->k;
    size_t n = z_decompress(ts,bytes,ds->z_pool+b->z_off,b->z_len);
    if (n!=bytes) abort(); /* round-trip was already validated before timing */
    return b->k;
}
int64_t r75_bytes(int candidate) {
    return candidate ? g_last_counters.candidate_bytes : g_last_counters.decoded_bytes;
}

/* ==================== O(K log K) Projection Schedule Compiler ==================== */

typedef struct {
    int64_t w_lo;
    int64_t w_hi;
    int64_t s;
    int64_t min_lid;
    int32_t cnt;
} ActiveBkt;

typedef struct {
    int64_t tick;
    int32_t rank;
    int32_t is_add;
} TickEv;

static int cmp_active_bkt(const void *a, const void *b) {
    const ActiveBkt *x = (const ActiveBkt *)a;
    const ActiveBkt *y = (const ActiveBkt *)b;
    if (x->s != y->s) return (x->s < y->s) ? -1 : 1;
    if (x->min_lid != y->min_lid) return (x->min_lid < y->min_lid) ? -1 : 1;
    return 0;
}

static int cmp_tick_ev(const void *a, const void *b) {
    const TickEv *x = (const TickEv *)a;
    const TickEv *y = (const TickEv *)b;
    if (x->tick != y->tick) return (x->tick < y->tick) ? -1 : 1;
    return x->is_add - y->is_add;
}

typedef struct {
    int32_t nb;
    int32_t nf;
    int32_t no;
    int64_t *cuts_b;
    int64_t *cuts_f;
    int64_t *f_val;   /* length nf + 1 */
    int64_t *cuts_o;
    int32_t *own_rank;
    int64_t *own_val; /* length no + 1 (-1 = no match) */
} ProjSched;

static void heap_push(int32_t *heap, int32_t *n, int32_t val) {
    int32_t i = (*n)++;
    heap[i] = val;
    while (i > 0) {
        int32_t p = (i - 1) >> 1;
        if (heap[p] <= heap[i]) break;
        int32_t tmp = heap[p];
        heap[p] = heap[i];
        heap[i] = tmp;
        i = p;
    }
}

static void heap_pop(int32_t *heap, int32_t *n) {
    int32_t last = heap[--(*n)];
    int32_t i = 0;
    while (1) {
        int32_t l = (i << 1) + 1;
        if (l >= *n) break;
        int32_t r = l + 1;
        int32_t c = (r < *n && heap[r] < heap[l]) ? r : l;
        if (last <= heap[c]) break;
        heap[i] = heap[c];
        i = c;
    }
    if (*n > 0) heap[i] = last;
}

static void compile_sched(
    ActiveBkt *bkts, int32_t K,
    TickEv *ev_buf, int32_t *heap_buf, uint8_t *act_buf,
    ProjSched *out
) {
    out->nb = 0;
    out->nf = 0;
    out->no = 0;
    out->f_val[0] = 0;
    out->own_val[0] = -1;
    out->own_rank[0] = -1;
    if (K <= 0) return;

    qsort(bkts, (size_t)K, sizeof(ActiveBkt), cmp_active_bkt);
    int32_t nev = 0;
    for (int32_t q = 0; q < K; ++q) {
        act_buf[q] = 0;
        ev_buf[nev].tick = bkts[q].w_lo;
        ev_buf[nev].rank = q;
        ev_buf[nev].is_add = 1;
        nev++;
        ev_buf[nev].tick = bkts[q].w_hi + 1;
        ev_buf[nev].rank = q;
        ev_buf[nev].is_add = 0;
        nev++;
    }
    qsort(ev_buf, (size_t)nev, sizeof(TickEv), cmp_tick_ev);

    int32_t heap_n = 0;
    int64_t cur_f = 0;
    int64_t prev_f = 0;
    int64_t prev_own = -1;
    int32_t i = 0;
    while (i < nev) {
        int64_t t = ev_buf[i].tick;
        while (i < nev && ev_buf[i].tick == t) {
            int32_t rk = ev_buf[i].rank;
            if (ev_buf[i].is_add) {
                if (!act_buf[rk]) {
                    act_buf[rk] = 1;
                    cur_f += bkts[rk].cnt;
                    heap_push(heap_buf, &heap_n, rk);
                }
            } else {
                if (act_buf[rk]) {
                    act_buf[rk] = 0;
                    cur_f -= bkts[rk].cnt;
                }
            }
            i++;
        }
        while (heap_n > 0 && !act_buf[heap_buf[0]]) {
            heap_pop(heap_buf, &heap_n);
        }
        int64_t cur_own = (heap_n > 0) ? bkts[heap_buf[0]].min_lid : -1;

        out->cuts_b[out->nb++] = t;
        if (cur_f != prev_f) {
            out->cuts_f[out->nf] = t;
            out->f_val[out->nf + 1] = cur_f;
            out->nf++;
            prev_f = cur_f;
        }
        if (cur_own != prev_own) {
            out->cuts_o[out->no] = t;
            out->own_rank[out->no + 1] = heap_n ? heap_buf[0] : -1;
            out->own_val[out->no + 1] = cur_own;
            out->no++;
            prev_own = cur_own;
        }
    }
}

static inline int32_t upper_bound_i64(const int64_t *arr, int32_t n, int64_t x) {
    int32_t lo = 0, hi = n;
    while (lo < hi) {
        int32_t mid = lo + ((hi - lo) >> 1);
        if (arr[mid] <= x) lo = mid + 1;
        else hi = mid;
    }
    return lo;
}

/* ==================== Dataset Loading & Hit bit Precomputation ==================== */

int duck_op_free_dataset(int ds_id) {
    if (ds_id < 0 || ds_id >= MAX_DATASETS) return -1;
    DatasetStore *ds = &g_ds[ds_id];
    free(ds->alerts);
    free(ds->host_hp_start);
    free(ds->hp_keys);
    free(ds->bkts);
    free(ds->blks);
    free(ds->exact_pool);
    free(ds->event_ids);
    free(ds->z_pool);
    free(ds->pbds_c1_bits);
    free(ds->pbds_c4_bits);
    memset(ds, 0, sizeof(*ds));
    return 0;
}

typedef struct {
    int64_t lo;
    int64_t hi;
    int32_t opened;
} OffIv;

static int cmp_off_iv(const void *a, const void *b) {
    const OffIv *x = (const OffIv *)a;
    const OffIv *y = (const OffIv *)b;
    if (x->lo != y->lo) return (x->lo < y->lo) ? -1 : 1;
    return x->opened - y->opened;
}

typedef struct {
    int64_t lo;
    int64_t hi;
} IvRange;

static int cmp_iv_range(const void *a, const void *b) {
    const IvRange *x = (const IvRange *)a;
    const IvRange *y = (const IvRange *)b;
    if (x->lo != y->lo) return (x->lo < y->lo) ? -1 : 1;
    if (x->hi != y->hi) return (x->hi < y->hi) ? -1 : 1;
    return 0;
}

int duck_op_load_dataset(
    int ds_id,
    int32_t n_alerts, const int64_t *a_id, const int64_t *a_ta, const int32_t *a_h, const int32_t *a_p,
    int32_t n_hosts, const int32_t *host_hp_start,
    int32_t n_hp, const int32_t *hp_h, const int32_t *hp_p,
    const int32_t *hp_bkt_s, const int32_t *hp_bkt_e,
    const int32_t *hp_blk_s, const int32_t *hp_blk_e,
    int32_t n_bkts, const int32_t *b_port, const int32_t *b_cnt,
    const int64_t *b_s, const int64_t *b_d, const int64_t *b_min_lid,
    int32_t n_blks, const int32_t *g_port, const int32_t *g_k,
    const int64_t *g_b, const int64_t *g_c,
    const uint64_t *g_ex_off, const uint32_t *g_ex_len,
    uint64_t exact_pool_len, const uint8_t *exact_pool,
    int64_t win_w1, int64_t slk_d1, int64_t win_w2, int64_t slk_d2, int64_t beta_us
) {
    if (ds_id < 0 || ds_id >= MAX_DATASETS) return -1;
    duck_op_free_dataset(ds_id);
    DatasetStore *ds = &g_ds[ds_id];

    ds->n_alerts = n_alerts;
    ds->n_hosts = n_hosts;
    ds->n_hp = n_hp;
    ds->n_bkts = n_bkts;
    ds->n_blks = n_blks;
    ds->win_w1 = win_w1;
    ds->slk_d1 = slk_d1;
    ds->win_w2 = win_w2;
    ds->slk_d2 = slk_d2;
    ds->beta_us = beta_us;
    ds->exact_pool_len = exact_pool_len;

    ds->alerts = (AlertRow *)calloc((size_t)(n_alerts > 0 ? n_alerts : 1), sizeof(AlertRow));
    ds->host_hp_start = (int32_t *)calloc((size_t)(n_hosts + 1), sizeof(int32_t));
    ds->hp_keys = (HPKey *)calloc((size_t)(n_hp > 0 ? n_hp : 1), sizeof(HPKey));
    ds->bkts = (LogBucketRow *)calloc((size_t)(n_bkts > 0 ? n_bkts : 1), sizeof(LogBucketRow));
    ds->blks = (EventBlockRow *)calloc((size_t)(n_blks > 0 ? n_blks : 1), sizeof(EventBlockRow));
    ds->exact_pool = (uint8_t *)malloc((size_t)(exact_pool_len > 0 ? exact_pool_len : 1));

    uint64_t total_bits = (uint64_t)(n_alerts > 0 ? n_alerts : 1) * (uint64_t)(n_blks > 0 ? n_blks : 1);
    uint64_t n_words = (total_bits + 63ULL) >> 6;
    ds->pbds_c1_bits = (uint64_t *)calloc((size_t)(n_words > 0 ? n_words : 1), sizeof(uint64_t));
    ds->pbds_c4_bits = (uint64_t *)calloc((size_t)(n_words > 0 ? n_words : 1), sizeof(uint64_t));

    for (int32_t i = 0; i < n_alerts; ++i) {
        ds->alerts[i].aid = a_id[i];
        ds->alerts[i].ta = a_ta[i];
        ds->alerts[i].h_id = a_h[i];
        ds->alerts[i].p_id = a_p[i];
    }
    memcpy(ds->host_hp_start, host_hp_start, (size_t)(n_hosts + 1) * sizeof(int32_t));
    for (int32_t i = 0; i < n_hp; ++i) {
        ds->hp_keys[i].h_id = hp_h[i];
        ds->hp_keys[i].p_id = hp_p[i];
        ds->hp_keys[i].bkt_start = hp_bkt_s[i];
        ds->hp_keys[i].bkt_end = hp_bkt_e[i];
        ds->hp_keys[i].blk_start = hp_blk_s[i];
        ds->hp_keys[i].blk_end = hp_blk_e[i];
    }
    for (int32_t i = 0; i < n_bkts; ++i) {
        ds->bkts[i].port = b_port[i];
        ds->bkts[i].cnt = b_cnt[i];
        ds->bkts[i].s = b_s[i];
        ds->bkts[i].d = b_d[i];
        ds->bkts[i].min_lid = b_min_lid[i];
    }
    int32_t max_k = 64;
    for (int32_t i = 0; i < n_blks; ++i) {
        ds->blks[i].port = g_port[i];
        ds->blks[i].k = g_k[i];
        ds->blks[i].b = g_b[i];
        ds->blks[i].c = g_c[i];
        ds->blks[i].exact_off = g_ex_off[i];
        ds->blks[i].exact_len = g_ex_len[i];
        ds->blks[i].blk_uid = (uint32_t)i;
        if (g_k[i] > max_k) max_k = g_k[i];
    }
    if (exact_pool_len > 0) {
        memcpy(ds->exact_pool, exact_pool, (size_t)exact_pool_len);
    }

    /* Precompute exact 1-bit hit bitsets for C1 and C4 outside all timers */
    int64_t *ts_buf = (int64_t *)malloc((size_t)max_k * sizeof(int64_t));
    for (int32_t ai = 0; ai < n_alerts; ++ai) {
        int32_t ah = ds->alerts[ai].h_id;
        int32_t ap = ds->alerts[ai].p_id;
        if (ah < 0 || ah >= n_hosts) continue;
        int64_t ta = ds->alerts[ai].ta;
        int64_t a_lo = ta - win_w1;
        int64_t a_hi = ta + slk_d1;
        int64_t dom_lo = a_lo - win_w2;
        int64_t dom_hi = a_hi + slk_d2;

        int32_t hp_lo = ds->host_hp_start[ah];
        int32_t hp_hi = ds->host_hp_start[ah + 1];
        for (int32_t hpi = hp_lo; hpi < hp_hi; ++hpi) {
            const HPKey *hk = &ds->hp_keys[hpi];
            if (ap >= 0 && hk->p_id != ap) continue;
            if (hk->bkt_start >= hk->bkt_end || hk->blk_start >= hk->blk_end) continue;

            for (int32_t gi = hk->blk_start; gi < hk->blk_end; ++gi) {
                const EventBlockRow *blk = &ds->blks[gi];
                int32_t k = decode_exact_block(
                    ds->exact_pool + blk->exact_off, blk->exact_len, blk->k, ts_buf
                );
                int hit_c1 = 0;
                int hit_c4 = 0;
                for (int32_t bi = hk->bkt_start; bi < hk->bkt_end && (!hit_c1 || !hit_c4); ++bi) {
                    const LogBucketRow *lb = &ds->bkts[bi];
                    if (lb->port != -1 && lb->port != blk->port) continue;

                    if (!hit_c1) {
                        int64_t al = (a_lo > lb->s) ? a_lo : lb->s;
                        int64_t om = (a_hi < lb->s + lb->d) ? a_hi : (lb->s + lb->d);
                        if (al <= om) {
                            int64_t wlo = al - win_w2;
                            int64_t whi = om + slk_d2;
                            if (blk->c >= wlo && blk->b <= whi) {
                                for (int32_t ti = 0; ti < k; ++ti) {
                                    if (ts_buf[ti] >= wlo && ts_buf[ti] <= whi) {
                                        hit_c1 = 1;
                                        break;
                                    }
                                }
                            }
                        }
                    }

                    if (!hit_c4) {
                        int opened = (lb->d > 0);
                        int64_t w_us = opened ? (lb->d + 1) : 0;
                        int64_t s_min = a_lo - w_us - beta_us + (opened ? 1 : 0);
                        int64_t s_max = a_hi + beta_us;
                        if (lb->s >= s_min && lb->s <= s_max) {
                            int64_t sw_lo = lb->s - beta_us - win_w2;
                            if (sw_lo < dom_lo) sw_lo = dom_lo;
                            int64_t sw_hi = lb->s + w_us + beta_us - (opened ? 1 : 0) + slk_d2;
                            if (sw_hi > dom_hi) sw_hi = dom_hi;
                            if (sw_lo <= sw_hi && blk->c >= sw_lo && blk->b <= sw_hi) {
                                for (int32_t ti = 0; ti < k; ++ti) {
                                    if (ts_buf[ti] >= sw_lo && ts_buf[ti] <= sw_hi) {
                                        hit_c4 = 1;
                                        break;
                                    }
                                }
                            }
                        }
                    }
                }
                if (hit_c1) set_pbds_bit(ds->pbds_c1_bits, ai, n_blks, blk->blk_uid);
                if (hit_c4) set_pbds_bit(ds->pbds_c4_bits, ai, n_blks, blk->blk_uid);
            }
        }
    }
    free(ts_buf);
    ds->loaded = 1;
    return 0;
}

/* ==================== Vectorized TABLE_SCAN Execution State ==================== */

typedef struct {
    int32_t kind;        /* 1 = count_all, 2 = single_count, 3 = owner_all, 4 = c4_all, 5 = int_all */
    int32_t ds_id;
    int32_t mode;        /* 0 = ZM, 1 = ideal hit bit, 2 = Active-Set Sweep, 3 = Cert */
    int64_t single_aid;  /* used when kind == 2 */
} ScanBindData;

typedef struct {
    int64_t c0;
    int64_t c1;
    int64_t c2;
} OutRow;

typedef struct {
    int64_t aid, owner, nid, lo, hi, group_lo, group_hi;
} IntRow;

typedef struct {
    IntRow *intervals;
    OutRow *rows;
    int64_t n_rows;
    int64_t cap_rows;
    int64_t emit_pos;
    int executed;
} ScanInitState;

static void destroy_init_state(void *p) {
    if (!p) return;
    ScanInitState *st = (ScanInitState *)p;
    free(st->intervals);
    free(st->rows);
    free(st);
}

static void push_out_row(ScanInitState *st, int64_t c0, int64_t c1, int64_t c2) {
    if (st->n_rows >= st->cap_rows) {
        int64_t ncap = (st->cap_rows == 0) ? 4096 : (st->cap_rows * 2);
        st->rows = (OutRow *)realloc(st->rows, (size_t)ncap * sizeof(OutRow));
        st->cap_rows = ncap;
    }
    st->rows[st->n_rows].c0 = c0;
    st->rows[st->n_rows].c1 = c1;
    st->rows[st->n_rows].c2 = c2;
    st->n_rows++;
}

/* Reusable scratch workspace across alerts inside a single TABLE_SCAN execution */
typedef struct {
    int32_t max_bkt;
    int32_t max_k;
    ActiveBkt *abuf;
    TickEv *evbuf;
    int32_t *heapbuf;
    uint8_t *actbuf;
    int64_t *cuts_b;
    int64_t *cuts_f;
    int64_t *f_val;
    int64_t *cuts_o;
    int64_t *own_val;
    int32_t *own_rank;
    int32_t *spec_ports;
    int64_t *ts_buf;
    IvRange *rng_buf;
    OffIv *iv_buf;
    int32_t iv_cap;
} WorkScratch;

static void init_scratch(WorkScratch *ws, const DatasetStore *ds) {
    int32_t mb = 16;
    for (int32_t i = 0; i < ds->n_hp; ++i) {
        int32_t c = ds->hp_keys[i].bkt_end - ds->hp_keys[i].bkt_start;
        if (c > mb) mb = c;
    }
    int32_t mk = 64;
    for (int32_t i = 0; i < ds->n_blks; ++i) {
        if (ds->blks[i].k > mk) mk = ds->blks[i].k;
    }
    ws->max_bkt = mb;
    ws->max_k = mk;
    ws->abuf = (ActiveBkt *)malloc((size_t)mb * sizeof(ActiveBkt));
    ws->evbuf = (TickEv *)malloc((size_t)(2 * mb + 2) * sizeof(TickEv));
    ws->heapbuf = (int32_t *)malloc((size_t)mb * sizeof(int32_t));
    ws->actbuf = (uint8_t *)malloc((size_t)mb * sizeof(uint8_t));
    ws->cuts_b = (int64_t *)malloc((size_t)(2 * mb + 2) * sizeof(int64_t));
    ws->cuts_f = (int64_t *)malloc((size_t)(2 * mb + 2) * sizeof(int64_t));
    ws->f_val = (int64_t *)malloc((size_t)(2 * mb + 3) * sizeof(int64_t));
    ws->cuts_o = (int64_t *)malloc((size_t)(2 * mb + 2) * sizeof(int64_t));
    ws->own_val = (int64_t *)malloc((size_t)(2 * mb + 3) * sizeof(int64_t));
    ws->own_rank = (int32_t *)malloc((size_t)(2 * mb + 3) * sizeof(int32_t));
    ws->spec_ports = (int32_t *)malloc((size_t)(mb + 1) * sizeof(int32_t));
    ws->ts_buf = (int64_t *)malloc((size_t)mk * sizeof(int64_t));
    ws->rng_buf = (IvRange *)malloc((size_t)(mb + 1) * sizeof(IvRange));
    ws->iv_cap = 1024;
    ws->iv_buf = (OffIv *)malloc((size_t)ws->iv_cap * sizeof(OffIv));
}

static void free_scratch(WorkScratch *ws) {
    free(ws->abuf);
    free(ws->evbuf);
    free(ws->heapbuf);
    free(ws->actbuf);
    free(ws->cuts_b);
    free(ws->cuts_f);
    free(ws->f_val);
    free(ws->cuts_o);
    free(ws->own_val);
    free(ws->own_rank);
    free(ws->spec_ports);
    free(ws->ts_buf);
    free(ws->rng_buf);
    free(ws->iv_buf);
}

static inline void push_off_iv(WorkScratch *ws, int32_t *niv, int64_t lo, int64_t hi, int32_t opened) {
    if (*niv >= ws->iv_cap) {
        ws->iv_cap *= 2;
        ws->iv_buf = (OffIv *)realloc(ws->iv_buf, (size_t)ws->iv_cap * sizeof(OffIv));
    }
    ws->iv_buf[*niv].lo = lo;
    ws->iv_buf[*niv].hi = hi;
    ws->iv_buf[*niv].opened = opened;
    (*niv)++;
}


/* Per-event intervals and deterministic minimum groups, including groups
   spanning ports and peers. A group's earliest right endpoint identifies it. */
static void push_int_row(ScanInitState *st,int64_t aid,int64_t nid,
                         const ActiveBkt *a,int64_t t,const DatasetStore *ds) {
    int64_t lo = a->w_lo + ds->win_w2;
    int64_t hi = a->w_hi - ds->slk_d2;
    if (t-ds->slk_d2 > lo) lo = t-ds->slk_d2;
    if (t+ds->win_w2 < hi) hi = t+ds->win_w2;
    if (st->n_rows == st->cap_rows) {
        st->cap_rows = st->cap_rows ? st->cap_rows*2 : 4096;
        st->intervals = realloc(st->intervals, st->cap_rows*sizeof(IntRow));
        if (!st->intervals) abort();
    }
    st->intervals[st->n_rows++] = (IntRow){aid,a->min_lid,nid,lo,hi,0,0};
}
static int cmp_int_row(const void *va,const void *vb) {
    const IntRow *a=va,*b=vb;
    #define LESS(k) if(a->k != b->k) return a->k < b->k ? -1:1
    LESS(owner);
    LESS(hi);
    LESS(lo);
    LESS(nid);
    #undef LESS
    return 0;
}
static void group_alert(IntRow *rows,int64_t n) {
    qsort(rows,(size_t)n,sizeof(*rows),cmp_int_row);
    for (int64_t i=0;i<n;) {
        int64_t p=rows[i].hi;
        int64_t j=i+1;
        int64_t low=rows[i].lo;
        while (j<n && rows[j].owner==rows[i].owner && rows[j].lo<=p) {
            if (rows[j].lo>low) low=rows[j].lo;
            j++;
        }
        for (;i<j;i++) {
            rows[i].group_lo=low;
            rows[i].group_hi=p;
        }
    }
}
static void interval_block(ScanInitState *st, const DatasetStore *ds,
                           const EventBlockRow *blk, int64_t aid,
                           const ProjSched *ps, WorkScratch *ws,
                           int32_t ix, int known, int certified) {
    int64_t b=blk->b,c=blk->c;
    if (!known && certified && ps->own_rank[ix]>=0) {
        const ActiveBkt *a=ws->abuf+ps->own_rank[ix];
        /* The active owner is fixed. Test both clipped endpoints.
           F(b)=F(c) iff c-D2<=alpha and b+W2>=omega for b<c. */
        certified = c-ds->slk_d2<=a->w_lo+ds->win_w2 &&
                    b+ds->win_w2>=a->w_hi-ds->slk_d2;
    }
    if (!known && !certified) {
        g_last_counters.decoded_k3_blocks++;
        g_last_counters.decoded_timestamps += read_block(ds,blk,ws->ts_buf);
    }
    for (int32_t j=0;j<blk->k;j++) {
        const int64_t t=known ? (j ? c:b) : (certified ? b:ws->ts_buf[j]);
        while (ix<ps->no && ps->cuts_o[ix]<=t) ix++;
        if (ps->own_rank[ix]>=0)
            push_int_row(st,aid,ds->event_ids[blk->slot_start+j],ws->abuf+ps->own_rank[ix],t,ds);
    }
}

/* Execute C1 scan (kind 1 = count_all, 2 = single_count, 3 = owner_all) */
static void run_c1_scan(const ScanBindData *bd, const DatasetStore *ds, ScanInitState *st) {
    WorkScratch ws;
    init_scratch(&ws, ds);

    ProjSched ps;
    ps.cuts_b = ws.cuts_b;
    ps.cuts_f = ws.cuts_f;
    ps.f_val = ws.f_val;
    ps.cuts_o = ws.cuts_o;
    ps.own_val = ws.own_val;
    ps.own_rank = ws.own_rank;

    const int32_t mode = bd->mode;
    const int is_int = (bd->kind == 5);
    const int is_owner = (bd->kind == 3 || is_int);
    const int is_single = (bd->kind == 2);

    for (int32_t ai = 0; ai < ds->n_alerts; ++ai) {
        const AlertRow *al = &ds->alerts[ai];
        if (is_single && al->aid != bd->single_aid) continue;
        if (al->h_id < 0 || al->h_id >= ds->n_hosts) continue;

        int64_t a_lo = al->ta - ds->win_w1;
        int64_t a_hi = al->ta + ds->slk_d1;
        int32_t hp_lo = ds->host_hp_start[al->h_id];
        int32_t hp_hi = ds->host_hp_start[al->h_id + 1];
        int64_t alert_pairs = 0;
        int64_t first = st->n_rows;

        for (int32_t hpi = hp_lo; hpi < hp_hi; ++hpi) {
            const HPKey *hk = &ds->hp_keys[hpi];
            if (al->p_id >= 0 && hk->p_id != al->p_id) continue;
            if (hk->bkt_start >= hk->bkt_end || hk->blk_start >= hk->blk_end) continue;

            /* Collect distinct specific ports among active buckets of this (alert, hp) */
            int32_t n_sp = 0;
            int32_t has_wild = 0;
            for (int32_t bi = hk->bkt_start; bi < hk->bkt_end; ++bi) {
                const LogBucketRow *lb = &ds->bkts[bi];
                int64_t al_t = (a_lo > lb->s) ? a_lo : lb->s;
                int64_t om_t = (a_hi < lb->s + lb->d) ? a_hi : (lb->s + lb->d);
                if (al_t > om_t) continue;
                if (lb->port == -1) {
                    has_wild = 1;
                } else {
                    int seen = 0;
                    for (int32_t si = 0; si < n_sp; ++si) {
                        if (ws.spec_ports[si] == lb->port) { seen = 1; break; }
                    }
                    if (!seen) ws.spec_ports[n_sp++] = lb->port;
                }
            }
            if (!has_wild && n_sp == 0) continue;

            /* Iterate over schedule groups: -1 (wildcard-only blocks) plus each specific port */
            for (int32_t spi = -1; spi < n_sp; ++spi) {
                int32_t target_port = (spi == -1) ? -1 : ws.spec_ports[spi];
                if (target_port == -1 && !has_wild) continue;

                /* Build active bucket list for target_port */
                int32_t K = 0;
                for (int32_t bi = hk->bkt_start; bi < hk->bkt_end; ++bi) {
                    const LogBucketRow *lb = &ds->bkts[bi];
                    if (lb->port != -1 && lb->port != target_port) continue;
                    int64_t al_t = (a_lo > lb->s) ? a_lo : lb->s;
                    int64_t om_t = (a_hi < lb->s + lb->d) ? a_hi : (lb->s + lb->d);
                    if (al_t > om_t) continue;
                    ws.abuf[K].w_lo = al_t - ds->win_w2;
                    ws.abuf[K].w_hi = om_t + ds->slk_d2;
                    ws.abuf[K].s = lb->s;
                    ws.abuf[K].min_lid = lb->min_lid;
                    ws.abuf[K].cnt = lb->cnt;
                    K++;
                }
                if (K == 0) continue;

                compile_sched(ws.abuf, K, ws.evbuf, ws.heapbuf, ws.actbuf, &ps);

                int32_t cur_f_ix = 0;
                int32_t cur_b_ix = 0;
                int32_t cur_o_ix = 0;

                for (int32_t gi = hk->blk_start; gi < hk->blk_end; ++gi) {
                    const EventBlockRow *blk = &ds->blks[gi];
                    /* Match block port to schedule group */
                    int blk_in_spec = 0;
                    for (int32_t si = 0; si < n_sp; ++si) {
                        if (ws.spec_ports[si] == blk->port) { blk_in_spec = 1; break; }
                    }
                    int32_t sched_pt = blk_in_spec ? blk->port : -1;
                    if (sched_pt != target_port) continue;

                    int64_t b = blk->b;
                    int64_t c = blk->c;
                    int32_t k = blk->k;

                    /* Advance monotone cursors to b (blocks are sorted by increasing b) */
                    while (cur_f_ix < ps.nf && ps.cuts_f[cur_f_ix] <= b) cur_f_ix++;
                    while (cur_b_ix < ps.nb && ps.cuts_b[cur_b_ix] <= b) cur_b_ix++;
                    while (cur_o_ix < ps.no && ps.cuts_o[cur_o_ix] <= b) cur_o_ix++;

                    /* Exact multi-range Zone Map filter: skip if [b, c] is disjoint from all active windows */
                    if (ps.f_val[cur_f_ix] == 0 && (cur_f_ix >= ps.nf || ps.cuts_f[cur_f_ix] > c)) {
                        continue;
                    }

                    /* Known-endpoint blocks (k <= 2 or b == c) require zero interior timestamp decoding in all modes */
                    if (k <= 2 || b == c) {
                        if (is_int) {
                            interval_block(st,ds,blk,al->aid,&ps,&ws,cur_o_ix,1,0);
                            continue;
                        }
                        if (!is_owner) {
                            if (k == 1) {
                                alert_pairs += ps.f_val[cur_f_ix];
                            } else if (k == 2) {
                                int32_t c_ix = (c == b) ? cur_f_ix : upper_bound_i64(ps.cuts_f, ps.nf, c);
                                alert_pairs += ps.f_val[cur_f_ix] + ps.f_val[c_ix];
                            } else {
                                alert_pairs += (int64_t)k * ps.f_val[cur_f_ix];
                            }
                        } else {
                            if (k == 1 || b == c) {
                                int64_t lid = ps.own_val[cur_o_ix];
                                if (lid >= 0) push_out_row(st, al->aid, lid, (int64_t)k);
                            } else {
                                int64_t lid1 = ps.own_val[cur_o_ix];
                                int32_t c_ix = upper_bound_i64(ps.cuts_o, ps.no, c);
                                int64_t lid2 = ps.own_val[c_ix];
                                if (lid1 >= 0 && lid1 == lid2) {
                                    push_out_row(st, al->aid, lid1, 2);
                                } else {
                                    if (lid1 >= 0) push_out_row(st, al->aid, lid1, 1);
                                    if (lid2 >= 0) push_out_row(st, al->aid, lid2, 1);
                                }
                            }
                        }
                        continue;
                    }

                    /* Interior-uncertain candidate block (k >= 3 and b < c) */
                    g_last_counters.candidate_k3_blocks++;
                    g_last_counters.candidate_bytes += block_bytes(ds,blk);

                    if (mode == 1) {
                        /* ideal hit bit: zero-cost 1-bit join-provenance check */
                        if (!get_pbds_bit(ds->pbds_c1_bits, ai, ds->n_blks, blk->blk_uid)) {
                            continue;
                        }
                    }

                    int certified = 0;
                    if (mode == 2) {
                        /* Active-Set Sweep: certified iff (b, c] cap Delta_B == empty */
                        certified = (cur_b_ix >= ps.nb || ps.cuts_b[cur_b_ix] > c);
                    } else if (mode == 3) {
                        /* Projection-Aware Certification */
                        if (!is_owner) {
                            certified = (cur_f_ix >= ps.nf || ps.cuts_f[cur_f_ix] > c);
                        } else {
                            certified = (cur_o_ix >= ps.no || ps.cuts_o[cur_o_ix] > c);
                        }
                    }

                    if (is_int) {
                        interval_block(st,ds,blk,al->aid,&ps,&ws,cur_o_ix,0,certified);
                        continue;
                    }
                    if (certified) {
                        if (!is_owner) {
                            alert_pairs += (int64_t)k * ps.f_val[cur_f_ix];
                        } else {
                            int64_t lid = ps.own_val[cur_o_ix];
                            if (lid >= 0) push_out_row(st, al->aid, lid, (int64_t)k);
                        }
                    } else {
                        /* Fallback: decode LEB128 exact timestamps and evaluate via O(1) monotone cursor */
                        g_last_counters.decoded_k3_blocks++;
                        int32_t dec_k = read_block(ds,blk,ws.ts_buf);
                        g_last_counters.decoded_timestamps += dec_k;

                        if (!is_owner) {
                            int32_t t_ix = cur_f_ix;
                            for (int32_t ti = 0; ti < dec_k; ++ti) {
                                int64_t tv = ws.ts_buf[ti];
                                while (t_ix < ps.nf && ps.cuts_f[t_ix] <= tv) t_ix++;
                                alert_pairs += ps.f_val[t_ix];
                            }
                        } else {
                            int32_t t_ix = cur_o_ix;
                            int64_t run_lid = -1;
                            int64_t run_cnt = 0;
                            for (int32_t ti = 0; ti < dec_k; ++ti) {
                                int64_t tv = ws.ts_buf[ti];
                                while (t_ix < ps.no && ps.cuts_o[t_ix] <= tv) t_ix++;
                                int64_t lid = ps.own_val[t_ix];
                                if (lid < 0) continue;
                                if (lid == run_lid) {
                                    run_cnt++;
                                } else {
                                    if (run_cnt > 0) push_out_row(st, al->aid, run_lid, run_cnt);
                                    run_lid = lid;
                                    run_cnt = 1;
                                }
                            }
                            if (run_cnt > 0) push_out_row(st, al->aid, run_lid, run_cnt);
                        }
                    }
                }
            }
        }

        if (is_int && st->n_rows>first) group_alert(st->intervals+first,st->n_rows-first);
        if (!is_owner) {
            if (is_single) {
                push_out_row(st, alert_pairs, 0, 0);
            } else if (alert_pairs > 0) {
                push_out_row(st, al->aid, alert_pairs, 0);
            }
        }
    }

    free_scratch(&ws);
}

/* Helper: emit offset intervals Sigma_l(t) for one timestamp t across eligible buckets */
static void eval_c4_timestamp(
    int64_t t, int64_t a_lo, int64_t a_hi, int64_t win_w2, int64_t slk_d2, int64_t beta,
    const ActiveBkt *ebkts, int32_t K, WorkScratch *ws, int32_t *niv, int *strong_ok
) {
    int64_t dom_lo = a_lo - win_w2;
    int64_t dom_hi = a_hi + slk_d2;
    if (t < dom_lo || t > dom_hi) return;
    int64_t u = (a_lo > t - slk_d2) ? a_lo : (t - slk_d2);
    int64_t v = (a_hi < t + win_w2) ? a_hi : (t + win_w2);
    if (u > v) return;

    for (int32_t q = 0; q < K; ++q) {
        int32_t opened = (ebkts[q].cnt > 0); /* cnt stores opened flag in C4 ebkt */
        int64_t w_us = ebkts[q].min_lid;     /* min_lid stores w_us in C4 ebkt */
        int64_t lo = u - ebkts[q].s - w_us;
        int64_t hi = v - ebkts[q].s;
        if (lo > hi || (lo == hi && opened)) continue;
        push_off_iv(ws, niv, lo, hi, opened);
        if (!(*strong_ok)) {
            int ok_l = opened ? (-beta > lo) : (-beta >= lo);
            if (ok_l && beta <= hi) *strong_ok = 1;
        }
    }
}

/* Execute C4 clock-offset survival scan (kind == 4) */
static void run_c4_scan(const ScanBindData *bd, const DatasetStore *ds, ScanInitState *st) {
    WorkScratch ws;
    init_scratch(&ws, ds);
    const int32_t mode = bd->mode;
    const int64_t beta = ds->beta_us;

    for (int32_t ai = 0; ai < ds->n_alerts; ++ai) {
        const AlertRow *al = &ds->alerts[ai];
        int strong_ok = 0;
        int weak_ok = 0;
        int32_t niv = 0;

        if (al->h_id >= 0 && al->h_id < ds->n_hosts) {
            int64_t a_lo = al->ta - ds->win_w1;
            int64_t a_hi = al->ta + ds->slk_d1;
            int64_t dom_lo = a_lo - ds->win_w2;
            int64_t dom_hi = a_hi + ds->slk_d2;
            int64_t P = a_lo + ds->slk_d2;
            int64_t Q = a_hi - ds->win_w2;

            int32_t hp_lo = ds->host_hp_start[al->h_id];
            int32_t hp_hi = ds->host_hp_start[al->h_id + 1];

            for (int32_t hpi = hp_lo; hpi < hp_hi; ++hpi) {
                const HPKey *hk = &ds->hp_keys[hpi];
                if (al->p_id >= 0 && hk->p_id != al->p_id) continue;
                if (hk->bkt_start >= hk->bkt_end || hk->blk_start >= hk->blk_end) continue;

                int32_t n_sp = 0;
                int32_t has_wild = 0;
                for (int32_t bi = hk->bkt_start; bi < hk->bkt_end; ++bi) {
                    const LogBucketRow *lb = &ds->bkts[bi];
                    int opened = (lb->d > 0);
                    int64_t w_us = opened ? (lb->d + 1) : 0;
                    int64_t s_min = a_lo - w_us - beta + (opened ? 1 : 0);
                    int64_t s_max = a_hi + beta;
                    if (lb->s < s_min || lb->s > s_max) continue;
                    if (lb->port == -1) {
                        has_wild = 1;
                    } else {
                        int seen = 0;
                        for (int32_t si = 0; si < n_sp; ++si) {
                            if (ws.spec_ports[si] == lb->port) { seen = 1; break; }
                        }
                        if (!seen) ws.spec_ports[n_sp++] = lb->port;
                    }
                }
                if (!has_wild && n_sp == 0) continue;

                for (int32_t spi = -1; spi < n_sp; ++spi) {
                    int32_t target_port = (spi == -1) ? -1 : ws.spec_ports[spi];
                    if (target_port == -1 && !has_wild) continue;

                    int32_t K = 0;
                    int32_t nr = 0;
                    for (int32_t bi = hk->bkt_start; bi < hk->bkt_end; ++bi) {
                        const LogBucketRow *lb = &ds->bkts[bi];
                        if (lb->port != -1 && lb->port != target_port) continue;
                        int opened = (lb->d > 0);
                        int64_t w_us = opened ? (lb->d + 1) : 0;
                        int64_t s_min = a_lo - w_us - beta + (opened ? 1 : 0);
                        int64_t s_max = a_hi + beta;
                        if (lb->s < s_min || lb->s > s_max) continue;

                        int64_t sw_lo = lb->s - beta - ds->win_w2;
                        if (sw_lo < dom_lo) sw_lo = dom_lo;
                        int64_t sw_hi = lb->s + w_us + beta - (opened ? 1 : 0) + ds->slk_d2;
                        if (sw_hi > dom_hi) sw_hi = dom_hi;
                        if (sw_lo > sw_hi) continue;

                        ws.abuf[K].w_lo = sw_lo;
                        ws.abuf[K].w_hi = sw_hi;
                        ws.abuf[K].s = lb->s;
                        ws.abuf[K].min_lid = w_us;
                        ws.abuf[K].cnt = opened;
                        ws.rng_buf[nr].lo = sw_lo;
                        ws.rng_buf[nr].hi = sw_hi;
                        nr++;
                        K++;
                    }
                    if (K == 0) continue;

                    /* Merge shifted active windows for exact multi-range Zone Map pruning */
                    qsort(ws.rng_buf, (size_t)nr, sizeof(IvRange), cmp_iv_range);
                    int32_t nm = 0;
                    for (int32_t ri = 0; ri < nr; ++ri) {
                        if (nm > 0 && ws.rng_buf[ri].lo <= ws.rng_buf[nm - 1].hi + 1) {
                            if (ws.rng_buf[ri].hi > ws.rng_buf[nm - 1].hi) {
                                ws.rng_buf[nm - 1].hi = ws.rng_buf[ri].hi;
                            }
                        } else {
                            ws.rng_buf[nm++] = ws.rng_buf[ri];
                        }
                    }

                    int32_t r_cur = 0;
                    for (int32_t gi = hk->blk_start; gi < hk->blk_end; ++gi) {
                        const EventBlockRow *blk = &ds->blks[gi];
                        int blk_in_spec = 0;
                        for (int32_t si = 0; si < n_sp; ++si) {
                            if (ws.spec_ports[si] == blk->port) { blk_in_spec = 1; break; }
                        }
                        int32_t sched_pt = blk_in_spec ? blk->port : -1;
                        if (sched_pt != target_port) continue;

                        int64_t b = blk->b;
                        int64_t c = blk->c;
                        int32_t k = blk->k;

                        while (r_cur < nm && ws.rng_buf[r_cur].hi < b) r_cur++;
                        if (r_cur >= nm || ws.rng_buf[r_cur].lo > c) continue;

                        if (k <= 2 || b == c) {
                            eval_c4_timestamp(b, a_lo, a_hi, ds->win_w2, ds->slk_d2, beta, ws.abuf, K, &ws, &niv, &strong_ok);
                            if (k == 2 && c != b) {
                                eval_c4_timestamp(c, a_lo, a_hi, ds->win_w2, ds->slk_d2, beta, ws.abuf, K, &ws, &niv, &strong_ok);
                            }
                            continue;
                        }

                        g_last_counters.candidate_k3_blocks++;
                    g_last_counters.candidate_bytes += block_bytes(ds,blk);

                        if (mode == 1) {
                            if (!get_pbds_bit(ds->pbds_c4_bits, ai, ds->n_blks, blk->blk_uid)) {
                                continue;
                            }
                        }

                        if (mode == 3) {
                            /* Proposition 3: monotone target-inclusion certification */
                            if (c <= P && c >= dom_lo) {
                                eval_c4_timestamp(c, a_lo, a_hi, ds->win_w2, ds->slk_d2, beta, ws.abuf, K, &ws, &niv, &strong_ok);
                                continue;
                            }
                            if (b >= Q && b <= dom_hi) {
                                eval_c4_timestamp(b, a_lo, a_hi, ds->win_w2, ds->slk_d2, beta, ws.abuf, K, &ws, &niv, &strong_ok);
                                continue;
                            }
                            if (b >= dom_lo && c <= dom_hi && c - b <= 1) {
                                eval_c4_timestamp(b, a_lo, a_hi, ds->win_w2, ds->slk_d2, beta, ws.abuf, K, &ws, &niv, &strong_ok);
                                eval_c4_timestamp(c, a_lo, a_hi, ds->win_w2, ds->slk_d2, beta, ws.abuf, K, &ws, &niv, &strong_ok);
                                continue;
                            }
                        }

                        g_last_counters.decoded_k3_blocks++;
                        int32_t dec_k = read_block(ds,blk,ws.ts_buf);
                        g_last_counters.decoded_timestamps += dec_k;
                        for (int32_t ti = 0; ti < dec_k; ++ti) {
                            eval_c4_timestamp(ws.ts_buf[ti], a_lo, a_hi, ds->win_w2, ds->slk_d2, beta, ws.abuf, K, &ws, &niv, &strong_ok);
                        }
                    }
                }
            }
        }

        if (strong_ok) {
            weak_ok = 1;
        } else if (niv > 0) {
            qsort(ws.iv_buf, (size_t)niv, sizeof(OffIv), cmp_off_iv);
            int64_t cur_lo = ws.iv_buf[0].lo;
            int32_t cur_op = ws.iv_buf[0].opened;
            int64_t cur_hi = ws.iv_buf[0].hi;
            for (int32_t ii = 1; ii < niv; ++ii) {
                if (ws.iv_buf[ii].lo <= cur_hi) {
                    if (ws.iv_buf[ii].hi > cur_hi) cur_hi = ws.iv_buf[ii].hi;
                } else {
                    int ok_l = cur_op ? (-beta > cur_lo) : (-beta >= cur_lo);
                    if (ok_l && beta <= cur_hi) { weak_ok = 1; break; }
                    cur_lo = ws.iv_buf[ii].lo;
                    cur_op = ws.iv_buf[ii].opened;
                    cur_hi = ws.iv_buf[ii].hi;
                }
            }
            if (!weak_ok) {
                int ok_l = cur_op ? (-beta > cur_lo) : (-beta >= cur_lo);
                if (ok_l && beta <= cur_hi) weak_ok = 1;
            }
        }
        push_out_row(st, al->aid, (int64_t)strong_ok, (int64_t)weak_ok);
    }

    free_scratch(&ws);
}

/* ==================== DuckDB Table Function Bind / Init / Vectorized Scan ==================== */

static void add_bigint_col(duckdb_bind_info info, const char *name) {
    duckdb_logical_type lt = p_create_logical_type(g_bigint_type);
    p_bind_add_col(info, name, lt);
    p_destroy_logical_type(&lt);
}

static int64_t get_param_i64(duckdb_bind_info info, idx_t ix) {
    duckdb_value v = p_bind_get_param(info, ix);
    int64_t r = v ? p_get_int64(v) : 0;
    if (v) p_destroy_value(&v);
    return r;
}

static void tf_bind_count_all(duckdb_bind_info info) {
    ScanBindData *bd = (ScanBindData *)calloc(1, sizeof(ScanBindData));
    bd->kind = 1;
    bd->ds_id = (int32_t)get_param_i64(info, 0);
    bd->mode = (int32_t)get_param_i64(info, 1);
    p_bind_set_data(info, bd, free);
    add_bigint_col(info, "alert_id");
    add_bigint_col(info, "pair_cnt");
}

static void tf_bind_single_count(duckdb_bind_info info) {
    ScanBindData *bd = (ScanBindData *)calloc(1, sizeof(ScanBindData));
    bd->kind = 2;
    bd->single_aid = get_param_i64(info, 0);
    bd->ds_id = (int32_t)get_param_i64(info, 1);
    bd->mode = (int32_t)get_param_i64(info, 2);
    p_bind_set_data(info, bd, free);
    add_bigint_col(info, "pair_cnt");
}

static void tf_bind_owner_all(duckdb_bind_info info) {
    ScanBindData *bd = (ScanBindData *)calloc(1, sizeof(ScanBindData));
    bd->kind = 3;
    bd->ds_id = (int32_t)get_param_i64(info, 0);
    bd->mode = (int32_t)get_param_i64(info, 1);
    p_bind_set_data(info, bd, free);
    add_bigint_col(info, "alert_id");
    add_bigint_col(info, "owner_lid");
    add_bigint_col(info, "ev_cnt");
}

static void tf_bind_int_all(duckdb_bind_info info) {
    ScanBindData *bd = calloc(1,sizeof(*bd));
    bd->kind = 5;
    bd->ds_id = (int32_t)get_param_i64(info,0);
    bd->mode = (int32_t)get_param_i64(info,1);
    p_bind_set_data(info,bd,free);
    add_bigint_col(info,"alert_id");
    add_bigint_col(info,"owner_lid");
    add_bigint_col(info,"event_id");
    add_bigint_col(info,"lo");
    add_bigint_col(info,"hi");
    add_bigint_col(info,"group_lo");
    add_bigint_col(info,"group_hi");
}

static void tf_bind_c4_all(duckdb_bind_info info) {
    ScanBindData *bd = (ScanBindData *)calloc(1, sizeof(ScanBindData));
    bd->kind = 4;
    bd->ds_id = (int32_t)get_param_i64(info, 0);
    bd->mode = (int32_t)get_param_i64(info, 1);
    p_bind_set_data(info, bd, free);
    add_bigint_col(info, "alert_id");
    add_bigint_col(info, "strong_ok");
    add_bigint_col(info, "weak_ok");
}

static void tf_init_common(duckdb_init_info info) {
    (void)p_init_get_bind_data(info);
    ScanInitState *st = (ScanInitState *)calloc(1, sizeof(ScanInitState));
    p_init_set_data(info, st, destroy_init_state);
}

static void tf_scan_common(duckdb_function_info info, duckdb_data_chunk output) {
    uint64_t t0 = now_ns();
    const ScanBindData *bd = (const ScanBindData *)p_func_get_bind_data(info);
    ScanInitState *st = (ScanInitState *)p_func_get_init_data(info);

    if (!st->executed) {
        st->executed = 1;
        if (bd->ds_id >= 0 && bd->ds_id < MAX_DATASETS && g_ds[bd->ds_id].loaded) {
            if (bd->kind == 4) {
                run_c4_scan(bd, &g_ds[bd->ds_id], st);
            } else {
                run_c1_scan(bd, &g_ds[bd->ds_id], st);
            }
        }
        g_last_counters.emitted_rows += st->n_rows;
    }

    if (st->emit_pos >= st->n_rows) {
        p_chunk_set_size(output, 0);
        g_last_counters.scan_cb_ns += (now_ns() - t0);
        return;
    }

    int64_t rem = st->n_rows - st->emit_pos;
    if (rem > 2048) rem = 2048;

    if (bd->kind==5) {
        int64_t *v[7];
        for (int i=0;i<7;i++) v[i]=p_vec_get_data(p_chunk_get_vec(output,i));
        for (int64_t i=0;i<rem;i++) {
            const IntRow *row=st->intervals+st->emit_pos+i;
            v[0][i]=row->aid; v[1][i]=row->owner; v[2][i]=row->nid;
            v[3][i]=row->lo; v[4][i]=row->hi; v[5][i]=row->group_lo; v[6][i]=row->group_hi;
        }
        st->emit_pos+=rem;
        p_chunk_set_size(output,(idx_t)rem);
        g_last_counters.scan_cb_ns += now_ns()-t0;
        return;
    }
    int64_t *v0 = (int64_t *)p_vec_get_data(p_chunk_get_vec(output, 0));
    int64_t *v1 = (bd->kind != 2) ? (int64_t *)p_vec_get_data(p_chunk_get_vec(output, 1)) : NULL;
    int64_t *v2 = (bd->kind == 3 || bd->kind == 4) ? (int64_t *)p_vec_get_data(p_chunk_get_vec(output, 2)) : NULL;

    const OutRow *src = st->rows + st->emit_pos;
    for (int64_t i = 0; i < rem; ++i) {
        v0[i] = src[i].c0;
        if (v1) v1[i] = src[i].c1;
        if (v2) v2[i] = src[i].c2;
    }
    st->emit_pos += rem;
    p_chunk_set_size(output, (idx_t)rem);
    g_last_counters.scan_cb_ns += (now_ns() - t0);
}

/* ==================== Public C Harness Entry Points ==================== */

static duckdb_database g_db = NULL;
static duckdb_connection g_con = NULL;

static void register_one_tf(
    duckdb_connection con, const char *name, int n_params,
    void (*bind_fn)(duckdb_bind_info)
) {
    duckdb_table_function tf = p_create_tf();
    p_tf_set_name(tf, name);
    duckdb_logical_type lt = p_create_logical_type(g_bigint_type);
    for (int i = 0; i < n_params; ++i) p_tf_add_param(tf, lt);
    p_destroy_logical_type(&lt);
    p_tf_set_bind(tf, bind_fn);
    p_tf_set_init(tf, tf_init_common);
    p_tf_set_func(tf, tf_scan_common);
    p_register_tf(con, tf);
    p_destroy_tf(&tf);
}

int duck_op_init_session(const char *duckdb_so_path) {
    if (!g_api_ready) {
        void *h = dlopen(duckdb_so_path, RTLD_NOW | RTLD_LOCAL);
        if (!h) return -1;
        #define SYM(ptr, nm) do { *(void **)(&ptr) = dlsym(h, nm); if (!(ptr)) return -2; } while (0)
        SYM(p_create_logical_type, "duckdb_create_logical_type");
        SYM(p_destroy_logical_type, "duckdb_destroy_logical_type");
        SYM(p_create_tf, "duckdb_create_table_function");
        SYM(p_destroy_tf, "duckdb_destroy_table_function");
        SYM(p_tf_set_name, "duckdb_table_function_set_name");
        SYM(p_tf_add_param, "duckdb_table_function_add_parameter");
        SYM(p_tf_set_bind, "duckdb_table_function_set_bind");
        SYM(p_tf_set_init, "duckdb_table_function_set_init");
        SYM(p_tf_set_func, "duckdb_table_function_set_function");
        SYM(p_register_tf, "duckdb_register_table_function");
        SYM(p_bind_add_col, "duckdb_bind_add_result_column");
        SYM(p_bind_get_param, "duckdb_bind_get_parameter");
        SYM(p_get_int64, "duckdb_get_int64");
        SYM(p_destroy_value, "duckdb_destroy_value");
        SYM(p_bind_set_data, "duckdb_bind_set_bind_data");
        SYM(p_init_get_bind_data, "duckdb_init_get_bind_data");
        SYM(p_init_set_data, "duckdb_init_set_init_data");
        SYM(p_func_get_bind_data, "duckdb_function_get_bind_data");
        SYM(p_func_get_init_data, "duckdb_function_get_init_data");
        SYM(p_chunk_get_vec, "duckdb_data_chunk_get_vector");
        SYM(p_chunk_set_size, "duckdb_data_chunk_set_size");
        SYM(p_vec_get_data, "duckdb_vector_get_data");
        SYM(p_open, "duckdb_open");
        SYM(p_connect, "duckdb_connect");
        SYM(p_disconnect, "duckdb_disconnect");
        SYM(p_close, "duckdb_close");
        SYM(p_query, "duckdb_query");
        SYM(p_prepare, "duckdb_prepare");
        SYM(p_bind_i64, "duckdb_bind_int64");
        SYM(p_exec_prep, "duckdb_execute_prepared");
        SYM(p_destroy_prep, "duckdb_destroy_prepare");
        SYM(p_destroy_res, "duckdb_destroy_result");
        SYM(p_row_count, "duckdb_row_count");
        SYM(p_val_i64, "duckdb_value_int64");
        SYM(p_col_data, "duckdb_column_data");
        SYM(p_val_str, "duckdb_value_varchar");
        SYM(p_free, "duckdb_free");
        #undef SYM
        g_api_ready = 1;
    }

    if (g_con) p_disconnect(&g_con);
    if (g_db) p_close(&g_db);
    if (p_open(NULL, &g_db) != 0) return -3;
    if (p_connect(g_db, &g_con) != 0) return -4;

    duck_res r = {0};
    p_query(g_con, "SET threads=1; SET memory_limit='2GB';", &r);
    p_destroy_res(&r);

    register_one_tf(g_con, "witness_count_scan", 2, tf_bind_count_all);
    register_one_tf(g_con, "witness_single_count_scan", 3, tf_bind_single_count);
    register_one_tf(g_con, "witness_owner_scan", 2, tf_bind_owner_all);
    register_one_tf(g_con, "witness_c4_scan", 2, tf_bind_c4_all);
    register_one_tf(g_con, "witness_int_scan", 2, tf_bind_int_all);
    return 0;
}

int duck_op_close_session(void) {
    if (g_con) p_disconnect(&g_con);
    if (g_db) p_close(&g_db);
    for (int i = 0; i < MAX_DATASETS; ++i) duck_op_free_dataset(i);
    return 0;
}

int duck_op_exec_sql(const char *sql) {
    if (!g_con) return -1;
    duck_res r = {0};
    int rc = p_query(g_con, sql, &r);
    if (rc != 0 && r.err) {
        fprintf(stderr, "DuckDB SQL error: %s\n", r.err);
    }
    p_destroy_res(&r);
    return rc;
}

int duck_op_explain_json(const char *sql, char *out_buf, int32_t buf_cap) {
    if (!g_con || buf_cap <= 0) return -1;
    duck_res r = {0};
    int rc = p_query(g_con, sql, &r);
    if (rc == 0 && p_row_count(&r) > 0) {
        char *s = p_val_str(&r, 1, 0);
        if (s) {
            snprintf(out_buf, (size_t)buf_cap, "%s", s);
            p_free(s);
        }
    }
    p_destroy_res(&r);
    return rc;
}

/* Execute count, ranking, interval or clock queries and return scan counters */
int duck_op_query_rows(
    const char *sql, int n_cols,
    int64_t *out_c0, int64_t *out_c1, int64_t *out_c2, int64_t max_rows,
    int64_t *out_nrows, double *out_wall_ms, double *out_scan_ms,
    int64_t *out_cand_blks, int64_t *out_dec_blks, int64_t *out_dec_ts, int64_t *out_emitted
) {
    if (!g_con) return -1;
    memset(&g_last_counters, 0, sizeof(g_last_counters));
    uint64_t t0 = now_ns();
    duck_res r = {0};
    int rc = p_query(g_con, sql, &r);
    uint64_t dt_ns = now_ns() - t0;
    if (rc != 0) {
        if (r.err) fprintf(stderr, "DuckDB query err: %s\n", r.err);
        p_destroy_res(&r);
        return -2;
    }
    idx_t nr = p_row_count(&r);
    if (out_nrows) *out_nrows = (int64_t)nr;
    if (n_cols==7) {
        /* Validate every materialized interval row after stopping both timers. */
        if ((int64_t)nr!=max_rows) {
            fprintf(stderr,"Interval output size mismatch %lld vs %lld\n",(long long)nr,(long long)max_rows);
            p_destroy_res(&r);
            return -3;
        }
        for (idx_t j=0;j<7 && nr;j++) {
            const int64_t *got = p_col_data(&r,j);
            if (!got) { p_destroy_res(&r); return -4; }
            for (idx_t i=0;i<nr;i++) if (got[i]!=out_c0[i*7+j]) {
                fprintf(stderr,"Interval mismatch at row %llu column %llu (%lld vs %lld)\n",
                        (unsigned long long)i,(unsigned long long)j,(long long)got[i],(long long)out_c0[i*7+j]);
                p_destroy_res(&r);
                return -5;
            }
        }
    } else if (out_c0 && max_rows > 0) {
        idx_t lim = ((int64_t)nr < max_rows) ? nr : (idx_t)max_rows;
        for (idx_t i = 0; i < lim; ++i) {
            out_c0[i] = p_val_i64(&r, 0, i);
            if (n_cols >= 2 && out_c1) out_c1[i] = p_val_i64(&r, 1, i);
            if (n_cols >= 3 && out_c2) out_c2[i] = p_val_i64(&r, 2, i);
        }
    }
    p_destroy_res(&r);

    if (out_wall_ms) *out_wall_ms = (double)dt_ns / 1e6;
    if (out_scan_ms) *out_scan_ms = (double)g_last_counters.scan_cb_ns / 1e6;
    if (out_cand_blks) *out_cand_blks = g_last_counters.candidate_k3_blocks;
    if (out_dec_blks) *out_dec_blks = g_last_counters.decoded_k3_blocks;
    if (out_dec_ts) *out_dec_ts = g_last_counters.decoded_timestamps;
    if (out_emitted) *out_emitted = g_last_counters.emitted_rows;
    return 0;
}
