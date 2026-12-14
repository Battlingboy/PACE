/*
 * lit_witness.c — Native C11 Baselines for R12 Index Isolation:
 *   1. HINT^m + Equivalence Buckets (collapsing duplicate (host, peer, port, s, e) logs
 *      identically to `log_buckets` while preserving HINT^m's per-packet probing).
 *   2. LIT (Live Interval Tree, SIGMOD 2024) two-tier temporal index:
 *      - Live Buffer (LB): dynamic append-only buffer per (host, peer) partition for O(1)
 *        amortized live epoch ingestion without rebuilding static dyadic trees.
 *      - Sealed Dyadic Partitions (HINT^m chunks): lazily flushed when LB exceeds `live_cap`
 *        (or on epoch close), probed jointly with LB on every witness query.
 *      Supports both live streaming ingestion + interleaved queries and sealed cohort reads
 *      (canonical P1+C2 and complete parent sets L).
 */

#define _POSIX_C_SOURCE 200809L
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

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

static inline double now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1e3 + (double)ts.tv_nsec * 1e-6;
}

/* ==================== Interval / Bucket Entry ==================== */
typedef struct {
    i64 s;
    i64 e;
    i64 rep_id;    /* canonical minimum lid in bucket (or single lid if unbucketed) */
    int port;      /* -1 for wildcard */
    int count;     /* number of collapsed logs in bucket (1 if unbucketed) */
} LitLogItem;

typedef struct {
    i64 t;
    i64 id;
    int port;
} LitPkt;

typedef struct {
    i64 id;
    i64 t;
    int host_id;
    int peer_id;
} LitAlert;

static int cmp_lit_log_key(const void *a, const void *b) {
    const LitLogItem *x = (const LitLogItem*)a, *y = (const LitLogItem*)b;
    if (x->s != y->s) return x->s < y->s ? -1 : 1;
    if (x->e != y->e) return x->e < y->e ? -1 : 1;
    if (x->port != y->port) return x->port < y->port ? -1 : 1;
    return x->rep_id < y->rep_id ? -1 : (x->rep_id > y->rep_id ? 1 : 0);
}

static int cmp_lit_log_can(const void *a, const void *b) {
    const LitLogItem *x = (const LitLogItem*)a, *y = (const LitLogItem*)b;
    if (x->s != y->s) return x->s < y->s ? -1 : 1;
    return x->rep_id < y->rep_id ? -1 : (x->rep_id > y->rep_id ? 1 : 0);
}

static int cmp_lit_log_e_desc(const void *a, const void *b) {
    const LitLogItem *x = (const LitLogItem*)a, *y = (const LitLogItem*)b;
    if (x->e != y->e) return x->e > y->e ? -1 : 1;
    return x->rep_id < y->rep_id ? -1 : (x->rep_id > y->rep_id ? 1 : 0);
}

static int cmp_lit_pkt(const void *a, const void *b) {
    const LitPkt *x = (const LitPkt*)a, *y = (const LitPkt*)b;
    if (x->t != y->t) return x->t < y->t ? -1 : 1;
    return x->id < y->id ? -1 : (x->id > y->id ? 1 : 0);
}

static int cmp_lit_alert(const void *a, const void *b) {
    const LitAlert *x = (const LitAlert*)a, *y = (const LitAlert*)b;
    return x->id < y->id ? -1 : (x->id > y->id ? 1 : 0);
}

/* ==================== Static Dyadic Partition (CSR-packed HINT^m chunk) ==================== */
typedef struct {
    int n_parts;
    int *oin_off;
    LitLogItem *oin_data;
    int *oaft_off;
    LitLogItem *oaft_data;
    int *rin_off;
    LitLogItem *rin_data;
    int *next_nonempty;
} DyadicLevel;

typedef struct {
    int m_bits;
    int n_items;
    i64 t_min;
    i64 t_max;
    u64 span_u;
    DyadicLevel *levels;
    size_t bytes_used;
} DyadicChunk;

static inline int dyadic_coord(const DyadicChunk *dc, i128 t) {
    int max_c = (1 << dc->m_bits) - 1;
    if (t <= (i128)dc->t_min) return 0;
    if (t >= (i128)dc->t_max) return max_c;
    if (dc->span_u == 0) return 0;
    i128 num = (t - (i128)dc->t_min) * (i128)max_c;
    int c = (int)(num / (i128)dc->span_u);
    if (c < 0) c = 0;
    if (c > max_c) c = max_c;
    return c;
}

static void dyadic_free(DyadicChunk *dc) {
    if (!dc || !dc->levels) return;
    for (int l = 0; l <= dc->m_bits; ++l) {
        free(dc->levels[l].oin_off);
        free(dc->levels[l].oin_data);
        free(dc->levels[l].oaft_off);
        free(dc->levels[l].oaft_data);
        free(dc->levels[l].rin_off);
        free(dc->levels[l].rin_data);
        free(dc->levels[l].next_nonempty);
    }
    free(dc->levels);
    memset(dc, 0, sizeof(*dc));
}

static void dyadic_build(DyadicChunk *dc, const LitLogItem *items, int n, int m_bits) {
    memset(dc, 0, sizeof(*dc));
    if (n <= 0) return;
    if (m_bits < 1) m_bits = 1;
    if (m_bits > 12) m_bits = 12;
    dc->m_bits = m_bits;
    dc->n_items = n;

    i64 tmin = items[0].s, tmax = items[0].e;
    for (int i = 1; i < n; ++i) {
        if (items[i].s < tmin) tmin = items[i].s;
        if (items[i].e > tmax) tmax = items[i].e;
    }
    dc->t_min = tmin;
    dc->t_max = tmax;
    dc->span_u = (u64)((i128)tmax - (i128)tmin);
    dc->levels = (DyadicLevel*)calloc((size_t)(m_bits + 1), sizeof(DyadicLevel));
    dc->bytes_used = (size_t)(m_bits + 1) * sizeof(DyadicLevel);

    for (int l = 0; l <= m_bits; ++l) {
        int np = 1 << (m_bits - l);
        dc->levels[l].n_parts = np;
        dc->levels[l].oin_off = (int*)calloc((size_t)(np + 1), sizeof(int));
        dc->levels[l].oaft_off = (int*)calloc((size_t)(np + 1), sizeof(int));
        dc->levels[l].rin_off = (int*)calloc((size_t)(np + 1), sizeof(int));
        dc->levels[l].next_nonempty = (int*)malloc((size_t)(np + 1) * sizeof(int));
        dc->bytes_used += (size_t)(np + 1) * 4 * sizeof(int);
    }

    int *item_lvl = (int*)malloc((size_t)n * sizeof(int));
    int *item_pa  = (int*)malloc((size_t)n * sizeof(int));
    int *item_pb  = (int*)malloc((size_t)n * sizeof(int));

    for (int i = 0; i < n; ++i) {
        int a = dyadic_coord(dc, (i128)items[i].s);
        int b = dyadic_coord(dc, (i128)items[i].e);
        int orig_a = a;
        int lvl = 0;
        while (lvl < m_bits && a < b) {
            if (a & 1) {
                if (a == orig_a) dc->levels[lvl].oin_off[a + 1]++;
                else dc->levels[lvl].rin_off[a + 1]++;
                a++;
            }
            if (!(b & 1)) {
                if (b == orig_a) dc->levels[lvl].oin_off[b + 1]++;
                else dc->levels[lvl].rin_off[b + 1]++;
                b--;
            }
            a >>= 1; b >>= 1; orig_a >>= 1; lvl++;
        }
        if (a <= b) {
            if (a == orig_a) dc->levels[lvl].oin_off[a + 1]++;
            else dc->levels[lvl].rin_off[a + 1]++;
        }
        item_lvl[i] = 0; item_pa[i] = dyadic_coord(dc, (i128)items[i].s); item_pb[i] = dyadic_coord(dc, (i128)items[i].e);
    }

    int **c_oin = (int**)malloc((size_t)(m_bits + 1) * sizeof(int*));
    int **c_rin = (int**)malloc((size_t)(m_bits + 1) * sizeof(int*));
    for (int l = 0; l <= m_bits; ++l) {
        DyadicLevel *lv = &dc->levels[l];
        for (int p = 0; p < lv->n_parts; ++p) {
            lv->oin_off[p + 1] += lv->oin_off[p];
            lv->rin_off[p + 1] += lv->rin_off[p];
        }
        int n1 = lv->oin_off[lv->n_parts], n3 = lv->rin_off[lv->n_parts];
        lv->oin_data = n1 ? (LitLogItem*)malloc((size_t)n1 * sizeof(LitLogItem)) : NULL;
        lv->rin_data = n3 ? (LitLogItem*)malloc((size_t)n3 * sizeof(LitLogItem)) : NULL;
        dc->bytes_used += (size_t)(n1 + n3) * sizeof(LitLogItem);
        c_oin[l] = (int*)malloc((size_t)(lv->n_parts + 1) * sizeof(int));
        c_rin[l] = (int*)malloc((size_t)(lv->n_parts + 1) * sizeof(int));
        memcpy(c_oin[l], lv->oin_off, (size_t)(lv->n_parts + 1) * sizeof(int));
        memcpy(c_rin[l], lv->rin_off, (size_t)(lv->n_parts + 1) * sizeof(int));
        int nxt = lv->n_parts;
        lv->next_nonempty[lv->n_parts] = lv->n_parts;
        for (int p = lv->n_parts - 1; p >= 0; --p) {
            if (lv->oin_off[p + 1] > lv->oin_off[p]) nxt = p;
            lv->next_nonempty[p] = nxt;
        }
    }

    for (int i = 0; i < n; ++i) {
        int a = item_pa[i], b = item_pb[i], orig_a = a, lvl = 0;
        while (lvl < m_bits && a < b) {
            if (a & 1) {
                if (a == orig_a) dc->levels[lvl].oin_data[c_oin[lvl][a]++] = items[i];
                else dc->levels[lvl].rin_data[c_rin[lvl][a]++] = items[i];
                a++;
            }
            if (!(b & 1)) {
                if (b == orig_a) dc->levels[lvl].oin_data[c_oin[lvl][b]++] = items[i];
                else dc->levels[lvl].rin_data[c_rin[lvl][b]++] = items[i];
                b--;
            }
            a >>= 1; b >>= 1; orig_a >>= 1; lvl++;
        }
        if (a <= b) {
            if (a == orig_a) dc->levels[lvl].oin_data[c_oin[lvl][a]++] = items[i];
            else dc->levels[lvl].rin_data[c_rin[lvl][a]++] = items[i];
        }
    }

    for (int l = 0; l <= m_bits; ++l) {
        DyadicLevel *lv = &dc->levels[l];
        for (int p = 0; p < lv->n_parts; ++p) {
            int n1 = lv->oin_off[p + 1] - lv->oin_off[p];
            if (n1 > 1) qsort(lv->oin_data + lv->oin_off[p], (size_t)n1, sizeof(LitLogItem), cmp_lit_log_can);
            int n3 = lv->rin_off[p + 1] - lv->rin_off[p];
            if (n3 > 1) qsort(lv->rin_data + lv->rin_off[p], (size_t)n3, sizeof(LitLogItem), cmp_lit_log_e_desc);
        }
        free(c_oin[l]); free(c_rin[l]);
    }
    free(c_oin); free(c_rin); free(item_lvl); free(item_pa); free(item_pb);
}

static int dyadic_overlap(const DyadicChunk *dc, i128 qs, i128 qe,
                          LitLogItem **out_buf, int *out_cap, int out_len) {
    if (dc->n_items == 0 || qs > qe) return out_len;
    if (qe < (i128)dc->t_min || qs > (i128)dc->t_max) return out_len;
    int qa = dyadic_coord(dc, qs);
    int qb = dyadic_coord(dc, qe);

    #define EMIT_L(_it) do { \
        if (out_len == *out_cap) { \
            *out_cap = (*out_cap) ? (*out_cap) * 2 : 128; \
            *out_buf = (LitLogItem*)realloc(*out_buf, (size_t)(*out_cap) * sizeof(LitLogItem)); \
        } \
        (*out_buf)[out_len++] = (_it); \
    } while (0)

    for (int l = 0; l <= dc->m_bits; ++l) {
        const DyadicLevel *lv = &dc->levels[l];
        int a = qa >> l, b = qb >> l;
        if (a == b) {
            for (int k = lv->oin_off[a], ke = lv->oin_off[a + 1]; k < ke; ++k) {
                if ((i128)lv->oin_data[k].s > qe) break;
                if ((i128)lv->oin_data[k].e >= qs) EMIT_L(lv->oin_data[k]);
            }
            for (int k = lv->rin_off[a], ke = lv->rin_off[a + 1]; k < ke; ++k) {
                if ((i128)lv->rin_data[k].e < qs) break;
                EMIT_L(lv->rin_data[k]);
            }
        } else {
            for (int k = lv->oin_off[a], ke = lv->oin_off[a + 1]; k < ke; ++k) {
                if ((i128)lv->oin_data[k].e >= qs) EMIT_L(lv->oin_data[k]);
            }
            for (int k = lv->rin_off[a], ke = lv->rin_off[a + 1]; k < ke; ++k) {
                if ((i128)lv->rin_data[k].e < qs) break;
                EMIT_L(lv->rin_data[k]);
            }
            int p = lv->next_nonempty[a + 1];
            while (p < b) {
                for (int k = lv->oin_off[p], ke = lv->oin_off[p + 1]; k < ke; ++k) EMIT_L(lv->oin_data[k]);
                p = lv->next_nonempty[p + 1];
            }
            for (int k = lv->oin_off[b], ke = lv->oin_off[b + 1]; k < ke; ++k) {
                if ((i128)lv->oin_data[k].s > qe) break;
                EMIT_L(lv->oin_data[k]);
            }
        }
    }
    #undef EMIT_L
    return out_len;
}

/* ==================== LIT / Bucketed-HINT^m Multi-Partition Engine ==================== */
typedef struct {
    int host_id;
    int peer_id;
    /* LIT Tier 1: Live append-only buffer */
    LitLogItem *live_logs;
    int n_live;
    int cap_live;
    i64 live_min_s;
    i64 live_max_e;
    /* LIT Tier 2: Flushed static dyadic chunks (1 chunk for static HINT^m; multiple for streaming LIT) */
    DyadicChunk *chunks;
    int n_chunks;
    int cap_chunks;
    /* Packet array (kept sorted on query; appended live with dirty flag for streaming LIT) */
    LitPkt *pkts;
    int n_pkts;
    int cap_pkts;
    int pkts_dirty;
} LitPartition;

typedef struct {
    int bucketed;     /* 1 = collapse duplicate (host, peer, port, s, e) logs into equivalence buckets */
    int live_cap;     /* LIT flush threshold (0 = static HINT^m single chunk; >0 = LIT live buffer) */
    int m_bits;
    int n_hosts;
    /* Partition table keyed by (host_id, peer_id) via open-addressing hash */
    LitPartition *parts;
    int n_parts;
    int cap_parts;
    int *ht_keys_h;
    int *ht_keys_p;
    int *ht_vals;
    int ht_cap;
    /* Alerts */
    LitAlert *alerts;
    int n_alerts;
    int cap_alerts;
    int alerts_dirty;
    /* Scratch buffers */
    LitLogItem *scratch_logs;
    int scratch_cap;
    size_t ram_bytes;
    double total_ingest_ms;
} LitEngine;

static void lit_ht_rehash(LitEngine *e, int new_cap) {
    int *kh = (int*)malloc((size_t)new_cap * sizeof(int));
    int *kp = (int*)malloc((size_t)new_cap * sizeof(int));
    int *kv = (int*)malloc((size_t)new_cap * sizeof(int));
    for (int i = 0; i < new_cap; ++i) kv[i] = -1;
    int mask = new_cap - 1;
    for (int i = 0; i < e->ht_cap; ++i) {
        if (e->ht_vals[i] < 0) continue;
        u64 h = ((u64)(uint32_t)e->ht_keys_h[i] * 2654435761ULL) ^ ((u64)(uint32_t)e->ht_keys_p[i] * 2246822519ULL);
        int pos = (int)(h & (u64)mask);
        while (kv[pos] >= 0) pos = (pos + 1) & mask;
        kh[pos] = e->ht_keys_h[i]; kp[pos] = e->ht_keys_p[i]; kv[pos] = e->ht_vals[i];
    }
    free(e->ht_keys_h); free(e->ht_keys_p); free(e->ht_vals);
    e->ht_keys_h = kh; e->ht_keys_p = kp; e->ht_vals = kv; e->ht_cap = new_cap;
}

static int lit_get_part(LitEngine *e, int h, int p, int create) {
    if (e->ht_cap == 0) {
        if (!create) return -1;
        lit_ht_rehash(e, 1024);
    }
    if (create && (e->n_parts + 1) * 2 >= e->ht_cap) lit_ht_rehash(e, e->ht_cap * 2);
    int mask = e->ht_cap - 1;
    u64 hv = ((u64)(uint32_t)h * 2654435761ULL) ^ ((u64)(uint32_t)p * 2246822519ULL);
    int pos = (int)(hv & (u64)mask);
    while (e->ht_vals[pos] >= 0) {
        if (e->ht_keys_h[pos] == h && e->ht_keys_p[pos] == p) return e->ht_vals[pos];
        pos = (pos + 1) & mask;
    }
    if (!create) return -1;
    if (e->n_parts == e->cap_parts) {
        e->cap_parts = e->cap_parts ? e->cap_parts * 2 : 256;
        e->parts = (LitPartition*)realloc(e->parts, (size_t)e->cap_parts * sizeof(LitPartition));
    }
    int idx = e->n_parts++;
    LitPartition *pt = &e->parts[idx];
    memset(pt, 0, sizeof(*pt));
    pt->host_id = h; pt->peer_id = p;
    pt->live_min_s = I64_MAX_VAL; pt->live_max_e = I64_MIN_VAL;
    e->ht_keys_h[pos] = h; e->ht_keys_p[pos] = p; e->ht_vals[pos] = idx;
    return idx;
}

static int collapse_log_items(LitLogItem *arr, int n) {
    if (n <= 1) return n;
    qsort(arr, (size_t)n, sizeof(LitLogItem), cmp_lit_log_key);
    int out = 0;
    for (int i = 0; i < n; ++i) {
        if (out > 0 && arr[out - 1].s == arr[i].s && arr[out - 1].e == arr[i].e && arr[out - 1].port == arr[i].port) {
            arr[out - 1].count += arr[i].count;
            if (arr[i].rep_id < arr[out - 1].rep_id) arr[out - 1].rep_id = arr[i].rep_id;
        } else {
            arr[out++] = arr[i];
        }
    }
    return out;
}

static void lit_flush_partition(LitEngine *e, LitPartition *pt) {
    if (pt->n_live <= 0) return;
    int n_use = pt->n_live;
    if (e->bucketed) n_use = collapse_log_items(pt->live_logs, n_use);
    if (pt->n_chunks == pt->cap_chunks) {
        pt->cap_chunks = pt->cap_chunks ? pt->cap_chunks * 2 : 4;
        pt->chunks = (DyadicChunk*)realloc(pt->chunks, (size_t)pt->cap_chunks * sizeof(DyadicChunk));
    }
    int mb = 4;
    while (mb < e->m_bits && (1 << mb) < n_use * 2) mb++;
    dyadic_build(&pt->chunks[pt->n_chunks], pt->live_logs, n_use, mb);
    e->ram_bytes += pt->chunks[pt->n_chunks].bytes_used;
    pt->n_chunks++;
    pt->n_live = 0;
    pt->live_min_s = I64_MAX_VAL;
    pt->live_max_e = I64_MIN_VAL;
}

void *lit_create(int bucketed, int live_cap, int m_bits) {
    LitEngine *e = (LitEngine*)calloc(1, sizeof(LitEngine));
    e->bucketed = bucketed;
    e->live_cap = live_cap;
    e->m_bits = m_bits;
    e->scratch_cap = 256;
    e->scratch_logs = (LitLogItem*)malloc(256 * sizeof(LitLogItem));
    return e;
}

void lit_free(void *ve) {
    LitEngine *e = (LitEngine*)ve;
    if (!e) return;
    for (int i = 0; i < e->n_parts; ++i) {
        free(e->parts[i].live_logs);
        for (int c = 0; c < e->parts[i].n_chunks; ++c) dyadic_free(&e->parts[i].chunks[c]);
        free(e->parts[i].chunks);
        free(e->parts[i].pkts);
    }
    free(e->parts); free(e->ht_keys_h); free(e->ht_keys_p); free(e->ht_vals);
    free(e->alerts); free(e->scratch_logs);
    free(e);
}

/* Append an epoch batch of alerts, logs, and packets (live streaming mode or single-shot bulk load) */
double lit_append_batch(
    void *ve,
    int n_alerts, const i64 *a_ids, const i64 *a_ts, const int *a_hs, const int *a_ps,
    int n_logs,   const i64 *l_ids, const i64 *l_ss, const i64 *l_es, const int *l_hs, const int *l_ps, const int *l_pts,
    int n_pkts,   const i64 *p_ids, const i64 *p_ts, const int *p_hs, const int *p_ps, const int *p_pts,
    int force_seal
) {
    LitEngine *e = (LitEngine*)ve;
    double t0 = now_ms();

    for (int i = 0; i < n_alerts; ++i) {
        if (e->n_alerts == e->cap_alerts) {
            e->cap_alerts = e->cap_alerts ? e->cap_alerts * 2 : 256;
            e->alerts = (LitAlert*)realloc(e->alerts, (size_t)e->cap_alerts * sizeof(LitAlert));
        }
        e->alerts[e->n_alerts++] = (LitAlert){ a_ids[i], a_ts[i], a_hs[i], a_ps[i] };
        e->alerts_dirty = 1;
    }

    for (int i = 0; i < n_logs; ++i) {
        if (l_hs[i] < 0 || l_ps[i] < 0) continue;
        int idx = lit_get_part(e, l_hs[i], l_ps[i], 1);
        LitPartition *pt = &e->parts[idx];
        if (pt->n_live == pt->cap_live) {
            pt->cap_live = pt->cap_live ? pt->cap_live * 2 : 64;
            pt->live_logs = (LitLogItem*)realloc(pt->live_logs, (size_t)pt->cap_live * sizeof(LitLogItem));
        }
        pt->live_logs[pt->n_live++] = (LitLogItem){ l_ss[i], l_es[i], l_ids[i], l_pts[i], 1 };
        if (l_ss[i] < pt->live_min_s) pt->live_min_s = l_ss[i];
        if (l_es[i] > pt->live_max_e) pt->live_max_e = l_es[i];
        if (e->live_cap > 0 && pt->n_live >= e->live_cap) {
            lit_flush_partition(e, pt);
        }
    }

    for (int i = 0; i < n_pkts; ++i) {
        if (p_hs[i] < 0 || p_ps[i] < 0) continue;
        int idx = lit_get_part(e, p_hs[i], p_ps[i], 1);
        LitPartition *pt = &e->parts[idx];
        if (pt->n_pkts == pt->cap_pkts) {
            pt->cap_pkts = pt->cap_pkts ? pt->cap_pkts * 2 : 128;
            pt->pkts = (LitPkt*)realloc(pt->pkts, (size_t)pt->cap_pkts * sizeof(LitPkt));
        }
        pt->pkts[pt->n_pkts++] = (LitPkt){ p_ts[i], p_ids[i], p_pts[i] };
        pt->pkts_dirty = 1;
    }

    if (force_seal) {
        for (int i = 0; i < e->n_parts; ++i) {
            lit_flush_partition(e, &e->parts[i]);
            if (e->parts[i].pkts_dirty && e->parts[i].n_pkts > 1) {
                qsort(e->parts[i].pkts, (size_t)e->parts[i].n_pkts, sizeof(LitPkt), cmp_lit_pkt);
                e->parts[i].pkts_dirty = 0;
            }
        }
        if (e->alerts_dirty && e->n_alerts > 1) {
            qsort(e->alerts, (size_t)e->n_alerts, sizeof(LitAlert), cmp_lit_alert);
            e->alerts_dirty = 0;
        }
    }

    double dt = now_ms() - t0;
    e->total_ingest_ms += dt;
    return dt;
}

typedef struct {
    int status;
    i64 n_buckets;
    i64 n_canonical_edges;
    i64 n_groups;
    i64 total_set_edges;
    i64 grp_checksum; /* deterministic XOR/sum over (lid, lo, hi) for exact parity verification */
} LitQueryOut;

/*
 * Query LIT or Bucketed-HINT^m on alert `aid`:
 *   mode = 0: P1+C2 canonical groups (bucketed if e->bucketed=1; probes LB + all flushed dyadic chunks!)
 *   mode = 1: Complete parent sets L (counts total feasible edges with explicit per-packet probing; caps at max_set_edges)
 */
int lit_query(void *ve, i64 aid, i64 window, i64 slack, int mode, i64 max_set_edges, LitQueryOut *out) {
    LitEngine *e = (LitEngine*)ve;
    memset(out, 0, sizeof(*out));
    if (!e) { out->status = -1; return -1; }

    if (e->alerts_dirty && e->n_alerts > 1) {
        qsort(e->alerts, (size_t)e->n_alerts, sizeof(LitAlert), cmp_lit_alert);
        e->alerts_dirty = 0;
    }
    int lo = 0, hi = e->n_alerts - 1, aidx = -1;
    while (lo <= hi) {
        int mid = lo + ((hi - lo) >> 1);
        if (e->alerts[mid].id == aid) { aidx = mid; break; }
        if (e->alerts[mid].id < aid) lo = mid + 1; else hi = mid - 1;
    }
    if (aidx < 0) { out->status = 1; return 1; }
    LitAlert al = e->alerts[aidx];
    if (al.host_id < 0) return 0;

    i128 A_lo = (i128)al.t - (i128)window;
    i128 A_hi = (i128)al.t + (i128)slack;

    /* Iterate matching partitions (exact (host, peer) lookup in O(1) when peer>=0, else scan host) */
    int single_idx = (al.peer_id >= 0) ? lit_get_part(e, al.host_id, al.peer_id, 0) : -1;
    int p_begin = (al.peer_id >= 0) ? (single_idx >= 0 ? single_idx : 0) : 0;
    int p_end   = (al.peer_id >= 0) ? (single_idx >= 0 ? single_idx + 1 : 0) : e->n_parts;

    for (int pi = p_begin; pi < p_end; ++pi) {
        LitPartition *pt = &e->parts[pi];
        if (pt->host_id != al.host_id) continue;
        if (al.peer_id >= 0 && pt->peer_id != al.peer_id) continue;

        /* Hop 1: Probe ALL flushed dyadic chunks + live buffer LB */
        int n_cand = 0;
        for (int c = 0; c < pt->n_chunks; ++c) {
            n_cand = dyadic_overlap(&pt->chunks[c], A_lo, A_hi, &e->scratch_logs, &e->scratch_cap, n_cand);
        }
        if (pt->n_live > 0 && A_hi >= (i128)pt->live_min_s && A_lo <= (i128)pt->live_max_e) {
            for (int k = 0; k < pt->n_live; ++k) {
                if ((i128)pt->live_logs[k].s <= A_hi && (i128)pt->live_logs[k].e >= A_lo) {
                    if (n_cand == e->scratch_cap) {
                        e->scratch_cap *= 2;
                        e->scratch_logs = (LitLogItem*)realloc(e->scratch_logs, (size_t)e->scratch_cap * sizeof(LitLogItem));
                    }
                    e->scratch_logs[n_cand++] = pt->live_logs[k];
                }
            }
        }
        if (n_cand == 0 || pt->n_pkts == 0) continue;

        /* Merge duplicate buckets across chunks/LB if bucketed=1, then sort canonically */
        if (e->bucketed) {
            n_cand = collapse_log_items(e->scratch_logs, n_cand);
        }
        qsort(e->scratch_logs, (size_t)n_cand, sizeof(LitLogItem), cmp_lit_log_can);
        out->n_buckets += n_cand;

        if (pt->pkts_dirty && pt->n_pkts > 1) {
            qsort(pt->pkts, (size_t)pt->n_pkts, sizeof(LitPkt), cmp_lit_pkt);
            pt->pkts_dirty = 0;
        }

        i64 *clip_e = (i64*)malloc((size_t)n_cand * sizeof(i64));
        i64 *clip_f = (i64*)malloc((size_t)n_cand * sizeof(i64));
        i64 *w_lo   = (i64*)malloc((size_t)n_cand * sizeof(i64));
        i64 *w_hi   = (i64*)malloc((size_t)n_cand * sizeof(i64));
        i128 min_p = (i128)I64_MAX_VAL, max_p = (i128)I64_MIN_VAL;

        for (int i = 0; i < n_cand; ++i) {
            i128 el = (i128)e->scratch_logs[i].s > A_lo ? (i128)e->scratch_logs[i].s : A_lo;
            i128 fl = (i128)e->scratch_logs[i].e < A_hi ? (i128)e->scratch_logs[i].e : A_hi;
            clip_e[i] = clamp_i64(el);
            clip_f[i] = clamp_i64(fl);
            i128 pl = el - (i128)window;
            i128 ph = fl + (i128)slack;
            w_lo[i] = clamp_i64(pl);
            w_hi[i] = clamp_i64(ph);
            if (pl < min_p) min_p = pl;
            if (ph > max_p) max_p = ph;
        }

        i64 plo64 = clamp_i64(min_p), phi64 = clamp_i64(max_p);
        int blo = 0, bhi = pt->n_pkts;
        while (blo < bhi) {
            int mid = blo + ((bhi - blo) >> 1);
            if (pt->pkts[mid].t < plo64) blo = mid + 1; else bhi = mid;
        }

        if (blo < pt->n_pkts && pt->pkts[blo].t <= phi64) {
            if (mode == 0) {
                /* Per-packet canonical P1+C2 probe (same Hop-2 logic as HINT^m, now over K buckets!) */
                unsigned char *seen = (unsigned char*)calloc((size_t)n_cand, 1);
                i64 *glo = (i64*)malloc((size_t)n_cand * sizeof(i64));
                i64 *ghi = (i64*)malloc((size_t)n_cand * sizeof(i64));
                for (int k = blo; k < pt->n_pkts; ++k) {
                    i64 pt_t = pt->pkts[k].t;
                    if (pt_t > phi64) break;
                    int pport = pt->pkts[k].port;
                    int best = -1;
                    for (int i = 0; i < n_cand; ++i) {
                        int lp = e->scratch_logs[i].port;
                        if (lp != -1 && lp != pport) continue;
                        if (pt_t >= w_lo[i] && pt_t <= w_hi[i]) { best = i; break; }
                    }
                    if (best >= 0) {
                        out->n_canonical_edges++;
                        i64 fl = (i128)pt_t - (i128)slack > (i128)clip_e[best] ? (i64)((i128)pt_t - (i128)slack) : clip_e[best];
                        i64 fh = (i128)pt_t + (i128)window < (i128)clip_f[best] ? (i64)((i128)pt_t + (i128)window) : clip_f[best];
                        if (!seen[best]) { seen[best] = 1; glo[best] = fl; ghi[best] = fh; }
                        else { if (fl > glo[best]) glo[best] = fl; if (fh < ghi[best]) ghi[best] = fh; }
                    }
                }
                for (int i = 0; i < n_cand; ++i) {
                    if (seen[i]) {
                        out->n_groups++;
                        i64 lval = glo[i] <= ghi[i] ? glo[i] : -1;
                        i64 hval = glo[i] <= ghi[i] ? ghi[i] : -1;
                        out->grp_checksum ^= (e->scratch_logs[i].rep_id * 1000003LL) ^ (lval * 31LL) ^ hval;
                    }
                }
                free(seen); free(glo); free(ghi);
            } else {
                /* Mode 1: Explicit per-packet complete parent-set enumeration (even bucketed HINT^m/LIT
                 * probes every packet against all compatible buckets and expands to explicit pairs!) */
                i64 tot = 0;
                for (int k = blo; k < pt->n_pkts; ++k) {
                    i64 pt_t = pt->pkts[k].t;
                    if (pt_t > phi64) break;
                    int pport = pt->pkts[k].port;
                    for (int i = 0; i < n_cand; ++i) {
                        int lp = e->scratch_logs[i].port;
                        if (lp != -1 && lp != pport) continue;
                        if (pt_t >= w_lo[i] && pt_t <= w_hi[i]) {
                            tot += e->scratch_logs[i].count;
                            if (max_set_edges > 0 && tot > max_set_edges) {
                                out->status = 2; /* cap reached */
                                out->total_set_edges = tot;
                                free(clip_e); free(clip_f); free(w_lo); free(w_hi);
                                return 2;
                            }
                        }
                    }
                }
                out->total_set_edges += tot;
            }
        }
        free(clip_e); free(clip_f); free(w_lo); free(w_hi);
    }
    return 0;
}

size_t lit_ram_bytes(void *ve) {
    LitEngine *e = (LitEngine*)ve;
    if (!e) return 0;
    size_t b = e->ram_bytes + (size_t)e->n_alerts * sizeof(LitAlert) + (size_t)e->ht_cap * 3 * sizeof(int);
    for (int i = 0; i < e->n_parts; ++i) {
        b += (size_t)e->parts[i].n_live * sizeof(LitLogItem) + (size_t)e->parts[i].n_pkts * sizeof(LitPkt);
    }
    return b;
}
