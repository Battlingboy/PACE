/*
 * _witness_r14_ext.c: Native ISO C11 extensions for VLDB-Witness-R14.
 *
 * Strictly additive companion to `_witness_accel.c`, `_witness_r12_ext.c`,
 * and `_witness_r13_ext.c` (frozen historical binaries remain byte-identical).
 *
 * Implements three core native C11 components:
 *   1. Strictly Nested, Query-Independent 4-Tier Factorization & Q1-Q5 Engine:
 *      - Tier 1 (`Unbkt-Tuple-FDB`): Per-packet x unbucketed individual logs,
 *        Theta(Z) links (2 GiB cap).
 *      - Tier 2 (`Bkt-Tuple-FDB`): Per-packet x Proposition 1 buckets,
 *        Theta(N_c * K_bar) 4-byte links.
 *      - Tier 3a (`Bkt-Hash-FDB`): Per-packet x Proposition 1 buckets + fast
 *        64-bit word open-addressing hash deduplication; query-independent build.
 *      - Tier 3b (`Bkt-RLE-Bitmap`): Per-packet x Proposition 1 buckets + 64-bit
 *        RLE bitsets across packets; query-independent build, O(1)/run Q5 prefix.
 *      - Tier 4 (`Bucket-Block DAG`, Ours): Leaf-certified block x buckets,
 *        4-byte links, hoisted scratch buffers, zero post-certification build.
 *      All five representations count every live structural field uniformly, use
 *      4-byte links, evaluate Q5 purely at query time, and share a native C11
 *      `clock_gettime(CLOCK_MONOTONIC)` timer with full flat-Q2 output buffers.
 *   2. Unconditional Cluster-Envelope Multi-Branch C2 Certification:
 *      Merges arbitrary overlapping multi-epoch blocks into strictly disjoint span
 *      clusters C_1..C_u, leaf-certifying non-straddling clusters and checking:
 *        blocks_decoded <= (b_act - 1) + b_ov_straddled <= (m - 1) + b_ov_total.
 *   3. Configurable Native C DuckDB DataChunk Consumer:
 *      Parameterizes `threads` (1, 4, 8) and `memory_limit` (64..2048 MB) using
 *      the exact same FNV-1a tuple digests for unbiased fairness sweeps.
 *
 * Compile on Linux x86-64:
 *   gcc -O3 -std=c11 -Wall -Wextra -Werror -fPIC -shared _witness_r14_ext.c -ldl -o _witness_r14_ext.so
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

typedef int64_t i64;
typedef uint64_t u64;
typedef __int128 i128;

#define FNV64_OFFSET 14695981039346656037ULL
#define FNV64_PRIME  1099511628211ULL

static inline u64 fnv_mix_u64(u64 h, u64 v) {
    for (int b = 0; b < 8; ++b) {
        h ^= (v & 0xFFULL);
        h *= FNV64_PRIME;
        v >>= 8;
    }
    return h;
}
static inline u64 fnv_mix_i64(u64 h, i64 v) { return fnv_mix_u64(h, (u64)v); }

/* Fast word-at-a-time 64-bit SplitMix hash for Bkt-Hash-FDB (no byte-loop handicap!) */
static inline u64 fast_hash_i32_list(const int32_t *arr, int32_t cnt) {
    u64 h = 0x9e3779b97f4a7c15ULL ^ (u64)(uint32_t)cnt;
    int32_t i = 0;
    for (; i + 1 < cnt; i += 2) {
        u64 w = (u64)(uint32_t)arr[i] | ((u64)(uint32_t)arr[i + 1] << 32);
        h ^= w + 0x9e3779b97f4a7c15ULL + (h << 6) + (h >> 2);
    }
    if (i < cnt) {
        h ^= (u64)(uint32_t)arr[i] + 0x9e3779b97f4a7c15ULL + (h << 6) + (h >> 2);
    }
    h ^= h >> 30;
    h *= 0xbf58476d1ce4e5b9ULL;
    h ^= h >> 27;
    h *= 0x94d049bb133111ebULL;
    h ^= h >> 31;
    return h ? h : 1ULL;
}

static inline i64 mono_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (i64)ts.tv_sec * 1000000000LL + (i64)ts.tv_nsec;
}

static int cmp_i64_asc(const void *a, const void *b) {
    i64 va = *(const i64*)a, vb = *(const i64*)b;
    return (va > vb) - (va < vb);
}

static inline int bsearch_i64(const i64 *arr, int n, i64 key) {
    int lo = 0, hi = n - 1;
    while (lo <= hi) {
        int mid = lo + ((hi - lo) >> 1);
        if (arr[mid] == key) return mid;
        if (arr[mid] < key) lo = mid + 1;
        else hi = mid - 1;
    }
    return -1;
}

static void insert_top10(i64 ids[10], i64 cnts[10], int *klen, i64 id, i64 cnt) {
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

/* ==================== Module 1: Strictly Nested 4-Tier Factorization & Q1-Q5 Engine ==================== */
typedef struct {
    i64 total_edges;
    i64 max_unit_degree;
    i64 distinct_parent_logs;
    i64 top_log_ids[10];
    i64 top_log_counts[10];
    i64 semijoin_filtered_edges;
    i64 semijoin_top_log_id;
    i64 semijoin_top_log_count;
    i64 q5_matched_pairs;
    i64 q5_weighted_sum;
    i64 q5_distinct_logs;
    i64 q5_top_sev_tier;
    i64 q5_top_sev_sum;
    i64 ram_bytes;         /* full live struct bytes incl. shared log payload */
    i64 struct_ram_bytes;  /* structural graph bytes (excluding shared bkt_offs/cnts/lids) */
    i64 n_struct_links;
    i64 n_groups_or_runs;
} R14AnalyticsOut;

static inline void q5_finalize_tier(const i64 tier_sums[8], R14AnalyticsOut *out) {
    i64 best_s = -1, best_t = -1;
    for (int t = 0; t < 8; ++t) {
        if (tier_sums[t] > 0 && tier_sums[t] > best_s) {
            best_s = tier_sums[t];
            best_t = t;
        }
    }
    out->q5_top_sev_tier = best_t;
    out->q5_top_sev_sum = best_s > 0 ? best_s : 0;
}

/* Shared bucket-level post-pass identical across Tiers 2, 3a, 3b, and 4 */
static void finish_bucket_queries(
    int n_bkts, const i64 *bkt_offs, const i64 *bkt_cnts, const i64 *bkt_lids,
    const i64 *bkt_w, const i64 *bkt_w_q5,
    int n_filter, const i64 *filter_lids,
    int n_dim, const i64 *dim_lids, const int32_t *dim_sev, const i64 *dim_wval,
    int32_t min_sev, i64 min_cnt,
    int op_mask, i64 *out_flat_lids, i64 *out_flat_weights, R14AnalyticsOut *out
) {
    int top_len = 0;
    i64 fpos = 0, best_fid = 0, best_fw = -1;
    i64 tier_sums[8] = {0};

    for (int q = 0; q < n_bkts; ++q) {
        i64 w = bkt_w[q];
        i64 w5 = (op_mask & 16) ? bkt_w_q5[q] : 0;
        if (w <= 0 && w5 <= 0) continue;
        i64 boff = bkt_offs[q], bcnt = bkt_cnts[q];
        if (w > 0) {
            out->distinct_parent_logs += bcnt;
            if ((op_mask & 2) && out_flat_lids && out_flat_weights) {
                for (i64 j = 0; j < bcnt; ++j) {
                    out_flat_lids[fpos] = bkt_lids[boff + j];
                    out_flat_weights[fpos] = w;
                    fpos++;
                }
            }
            if (op_mask & 4) {
                i64 lim = bcnt < 10 ? bcnt : 10;
                for (i64 j = 0; j < lim; ++j)
                    insert_top10(out->top_log_ids, out->top_log_counts, &top_len, bkt_lids[boff + j], w);
            }
            if (op_mask & 8) {
                for (i64 j = 0; j < bcnt; ++j) {
                    i64 lid = bkt_lids[boff + j];
                    if (bsearch_i64(filter_lids, n_filter, lid) >= 0) {
                        out->semijoin_filtered_edges += w;
                        if (w > best_fw || (w == best_fw && lid < best_fid)) { best_fw = w; best_fid = lid; }
                    }
                }
            }
        }
        if ((op_mask & 16) && w5 >= min_cnt && w5 > 0) {
            for (i64 j = 0; j < bcnt; ++j) {
                i64 lid = bkt_lids[boff + j];
                int idx = bsearch_i64(dim_lids, n_dim, lid);
                if (idx >= 0 && dim_sev[idx] >= min_sev) {
                    int sev = dim_sev[idx] & 7;
                    i64 ws = w5 * dim_wval[idx];
                    out->q5_matched_pairs += w5;
                    out->q5_weighted_sum += ws;
                    out->q5_distinct_logs++;
                    tier_sums[sev] += ws;
                }
            }
        }
    }
    if (op_mask & 8) {
        out->semijoin_top_log_id = best_fid;
        out->semijoin_top_log_count = best_fw > 0 ? best_fw : 0;
    }
    if (op_mask & 16) q5_finalize_tier(tier_sums, out);
}

/* ---------- Tier 4 (Ours): Leaf-Certified Bucket-Block DAG (4-byte links, hoisted scratch) ---------- */
typedef struct {
    int n_units;
    int n_bkts;
    i64 n_links;
    i64 n_logs;
    i64 *unit_counts;     /* 8 B/unit */
    i64 *unit_offs;       /* 8 B/unit */
    int32_t *unit_cnts;   /* 4 B/unit */
    int32_t *link_bkts;   /* 4 B/link */
    i64 *bkt_offs;        /* shared 8 B/bkt */
    i64 *bkt_cnts;        /* shared 8 B/bkt */
    i64 *bkt_lids;        /* shared 8 B/log */
    i64 *bkt_w;           /* hoisted scratch */
    i64 *bkt_w_q5;        /* hoisted scratch */
    i64 struct_ram_bytes;
    i64 ram_bytes;
} R14BucketBlockDag;

void r14_dag_free(void *vp) {
    R14BucketBlockDag *dg = (R14BucketBlockDag*)vp;
    if (!dg) return;
    free(dg->unit_counts); free(dg->unit_offs); free(dg->unit_cnts); free(dg->link_bkts);
    free(dg->bkt_offs); free(dg->bkt_cnts); free(dg->bkt_lids);
    free(dg->bkt_w); free(dg->bkt_w_q5);
    free(dg);
}

void *r14_dag_wrap(
    int n_units, const i64 *unit_counts,
    const i64 *unit_bkt_offs, const i64 *unit_bkt_cnts, const i64 *link_bkt_idx,
    int n_bkts, const i64 *bkt_offs, const i64 *bkt_cnts, const i64 *bkt_lids
) {
    if (n_units < 0 || n_bkts < 0) return NULL;
    i64 tot_links = 0, tot_logs = 0;
    for (int u = 0; u < n_units; ++u) tot_links += unit_bkt_cnts[u];
    for (int q = 0; q < n_bkts; ++q) tot_logs += bkt_cnts[q];

    size_t nu = n_units > 0 ? (size_t)n_units : 1u;
    size_t nl = tot_links > 0 ? (size_t)tot_links : 1u;
    size_t nb = n_bkts > 0 ? (size_t)n_bkts : 1u;
    size_t ng = tot_logs > 0 ? (size_t)tot_logs : 1u;

    R14BucketBlockDag *dg = (R14BucketBlockDag*)calloc(1, sizeof(R14BucketBlockDag));
    if (!dg) return NULL;
    dg->n_units = n_units;
    dg->n_bkts = n_bkts;
    dg->n_links = tot_links;
    dg->n_logs = tot_logs;
    dg->unit_counts = (i64*)malloc(nu * sizeof(i64));
    dg->unit_offs   = (i64*)malloc(nu * sizeof(i64));
    dg->unit_cnts   = (int32_t*)malloc(nu * sizeof(int32_t));
    dg->link_bkts   = (int32_t*)malloc(nl * sizeof(int32_t));
    dg->bkt_offs    = (i64*)malloc(nb * sizeof(i64));
    dg->bkt_cnts    = (i64*)malloc(nb * sizeof(i64));
    dg->bkt_lids    = (i64*)malloc(ng * sizeof(i64));
    dg->bkt_w       = (i64*)calloc(nb, sizeof(i64));
    dg->bkt_w_q5    = (i64*)calloc(nb, sizeof(i64));
    if (!dg->unit_counts || !dg->unit_offs || !dg->unit_cnts || !dg->link_bkts ||
        !dg->bkt_offs || !dg->bkt_cnts || !dg->bkt_lids || !dg->bkt_w || !dg->bkt_w_q5) {
        r14_dag_free(dg);
        return NULL;
    }
    i64 epos = 0;
    for (int u = 0; u < n_units; ++u) {
        dg->unit_counts[u] = unit_counts[u];
        dg->unit_offs[u] = epos;
        int32_t cnt = (int32_t)unit_bkt_cnts[u];
        dg->unit_cnts[u] = cnt;
        i64 src_off = unit_bkt_offs[u];
        for (int32_t k = 0; k < cnt; ++k) dg->link_bkts[epos++] = (int32_t)link_bkt_idx[src_off + k];
    }
    if (n_bkts > 0) {
        memcpy(dg->bkt_offs, bkt_offs, (size_t)n_bkts * sizeof(i64));
        memcpy(dg->bkt_cnts, bkt_cnts, (size_t)n_bkts * sizeof(i64));
    }
    if (tot_logs > 0) memcpy(dg->bkt_lids, bkt_lids, (size_t)tot_logs * sizeof(i64));

    /* Exact live struct bytes: unit_counts(8)+unit_offs(8)+unit_cnts(4) = 20B/unit + 4B/link */
    dg->struct_ram_bytes = (i64)n_units * 20 + tot_links * 4;
    dg->ram_bytes = dg->struct_ram_bytes + (i64)n_bkts * 16 + tot_logs * 8;
    return dg;
}

int r14_dag_query_ctx(
    void *vp, const int32_t *unit_keep,
    int n_filter, const i64 *filter_lids,
    int n_dim, const i64 *dim_lids, const int32_t *dim_sev, const i64 *dim_wval,
    int32_t min_sev, i64 min_cnt,
    int op_mask, i64 *out_flat_lids, i64 *out_flat_weights, R14AnalyticsOut *out
) {
    R14BucketBlockDag *dg = (R14BucketBlockDag*)vp;
    memset(out, 0, sizeof(*out));
    if (!dg) return -1;
    out->ram_bytes = dg->ram_bytes;
    out->struct_ram_bytes = dg->struct_ram_bytes;
    out->n_struct_links = dg->n_links;
    out->n_groups_or_runs = dg->n_units;
    if (dg->n_bkts > 0) {
        memset(dg->bkt_w, 0, (size_t)dg->n_bkts * sizeof(i64));
        if (op_mask & 16) memset(dg->bkt_w_q5, 0, (size_t)dg->n_bkts * sizeof(i64));
    }

    i64 total_e = 0, max_udeg = 0;
    for (int u = 0; u < dg->n_units; ++u) {
        i64 uc = dg->unit_counts[u];
        if (uc <= 0) continue;
        int keep_u = (op_mask & 16) ? (unit_keep ? (unit_keep[u] != 0) : 1) : 0;
        const int32_t *bl = dg->link_bkts + dg->unit_offs[u];
        int32_t cnt = dg->unit_cnts[u];
        i64 udeg = 0;
        for (int32_t k = 0; k < cnt; ++k) {
            int q = bl[k];
            dg->bkt_w[q] += uc;
            if (keep_u) dg->bkt_w_q5[q] += uc;
            udeg += dg->bkt_cnts[q];
        }
        total_e += uc * udeg;
        if (udeg > max_udeg) max_udeg = udeg;
    }
    if (op_mask & 1) {
        out->total_edges = total_e;
        out->max_unit_degree = max_udeg;
    }
    finish_bucket_queries(
        dg->n_bkts, dg->bkt_offs, dg->bkt_cnts, dg->bkt_lids, dg->bkt_w, dg->bkt_w_q5,
        n_filter, filter_lids, n_dim, dim_lids, dim_sev, dim_wval, min_sev, min_cnt,
        op_mask, out_flat_lids, out_flat_weights, out
    );
    return 0;
}

/* ---------- Tier 2: Bucket-Aware Tuple FDB-dTree (`Bkt-Tuple-FDB`, query-independent build) ---------- */
typedef struct {
    i64 n_pkts;
    int n_bkts;
    i64 n_links;
    i64 n_logs;
    i64 *pkt_offs;        /* 8 B/pkt */
    int32_t *pkt_cnts;    /* 4 B/pkt */
    int32_t *link_bkts;   /* 4 B/link */
    i64 *bkt_offs;        /* shared 8 B/bkt */
    i64 *bkt_cnts;        /* shared 8 B/bkt */
    i64 *bkt_lids;        /* shared 8 B/log */
    i64 *bkt_w;
    i64 *bkt_w_q5;
    i64 struct_ram_bytes;
    i64 ram_bytes;
} R14BktTupleFdb;

void r14_bkt_tuple_fdb_free(void *vp) {
    R14BktTupleFdb *bt = (R14BktTupleFdb*)vp;
    if (!bt) return;
    free(bt->pkt_offs); free(bt->pkt_cnts); free(bt->link_bkts);
    free(bt->bkt_offs); free(bt->bkt_cnts); free(bt->bkt_lids);
    free(bt->bkt_w); free(bt->bkt_w_q5);
    free(bt);
}

void *r14_bkt_tuple_fdb_build(
    int n_units, const i64 *unit_counts,
    const i64 *unit_bkt_offs, const i64 *unit_bkt_cnts, const i64 *link_bkt_idx,
    int n_bkts, const i64 *bkt_offs, const i64 *bkt_cnts, const i64 *bkt_lids,
    i64 max_ram_bytes, int *out_capped
) {
    *out_capped = 0;
    if (n_units < 0 || n_bkts < 0) return NULL;
    i64 tot_pkts = 0, tot_links = 0, tot_logs = 0;
    for (int u = 0; u < n_units; ++u) {
        if (unit_counts[u] > 0) {
            tot_pkts += unit_counts[u];
            tot_links += unit_counts[u] * unit_bkt_cnts[u];
        }
    }
    for (int q = 0; q < n_bkts; ++q) tot_logs += bkt_cnts[q];

    i64 struct_ram = tot_pkts * 12 + tot_links * 4;
    i64 est_ram = struct_ram + (i64)n_bkts * 16 + tot_logs * 8;
    if (max_ram_bytes > 0 && est_ram > max_ram_bytes) {
        *out_capped = 1;
        return NULL;
    }

    size_t np = tot_pkts > 0 ? (size_t)tot_pkts : 1u;
    size_t nl = tot_links > 0 ? (size_t)tot_links : 1u;
    size_t nb = n_bkts > 0 ? (size_t)n_bkts : 1u;
    size_t ng = tot_logs > 0 ? (size_t)tot_logs : 1u;

    R14BktTupleFdb *bt = (R14BktTupleFdb*)calloc(1, sizeof(R14BktTupleFdb));
    if (!bt) return NULL;
    bt->n_pkts = tot_pkts;
    bt->n_bkts = n_bkts;
    bt->n_links = tot_links;
    bt->n_logs = tot_logs;
    bt->pkt_offs  = (i64*)malloc(np * sizeof(i64));
    bt->pkt_cnts  = (int32_t*)malloc(np * sizeof(int32_t));
    bt->link_bkts = (int32_t*)malloc(nl * sizeof(int32_t));
    bt->bkt_offs  = (i64*)malloc(nb * sizeof(i64));
    bt->bkt_cnts  = (i64*)malloc(nb * sizeof(i64));
    bt->bkt_lids  = (i64*)malloc(ng * sizeof(i64));
    bt->bkt_w     = (i64*)calloc(nb, sizeof(i64));
    bt->bkt_w_q5  = (i64*)calloc(nb, sizeof(i64));
    if (!bt->pkt_offs || !bt->pkt_cnts || !bt->link_bkts ||
        !bt->bkt_offs || !bt->bkt_cnts || !bt->bkt_lids || !bt->bkt_w || !bt->bkt_w_q5) {
        r14_bkt_tuple_fdb_free(bt);
        return NULL;
    }
    if (n_bkts > 0) {
        memcpy(bt->bkt_offs, bkt_offs, (size_t)n_bkts * sizeof(i64));
        memcpy(bt->bkt_cnts, bkt_cnts, (size_t)n_bkts * sizeof(i64));
    }
    if (tot_logs > 0) memcpy(bt->bkt_lids, bkt_lids, (size_t)tot_logs * sizeof(i64));

    i64 p_idx = 0, e_idx = 0;
    for (int u = 0; u < n_units; ++u) {
        i64 uc = unit_counts[u];
        if (uc <= 0) continue;
        i64 uoff = unit_bkt_offs[u];
        int32_t ucnt = (int32_t)unit_bkt_cnts[u];
        i64 first_e = e_idx;
        for (int32_t k = 0; k < ucnt; ++k) bt->link_bkts[e_idx++] = (int32_t)link_bkt_idx[uoff + k];
        bt->pkt_offs[p_idx] = first_e;
        bt->pkt_cnts[p_idx] = ucnt;
        p_idx++;
        for (i64 r = 1; r < uc; ++r) {
            bt->pkt_offs[p_idx] = e_idx;
            bt->pkt_cnts[p_idx] = ucnt;
            if (ucnt > 0) {
                memcpy(bt->link_bkts + e_idx, bt->link_bkts + first_e, (size_t)ucnt * sizeof(int32_t));
                e_idx += ucnt;
            }
            p_idx++;
        }
    }
    bt->struct_ram_bytes = struct_ram;
    bt->ram_bytes = est_ram;
    return bt;
}

int r14_bkt_tuple_fdb_query(
    void *vp, const int8_t *pkt_keep,
    int n_filter, const i64 *filter_lids,
    int n_dim, const i64 *dim_lids, const int32_t *dim_sev, const i64 *dim_wval,
    int32_t min_sev, i64 min_cnt,
    int op_mask, i64 *out_flat_lids, i64 *out_flat_weights, R14AnalyticsOut *out
) {
    R14BktTupleFdb *bt = (R14BktTupleFdb*)vp;
    memset(out, 0, sizeof(*out));
    if (!bt) return -1;
    out->ram_bytes = bt->ram_bytes;
    out->struct_ram_bytes = bt->struct_ram_bytes;
    out->n_struct_links = bt->n_links;
    out->n_groups_or_runs = bt->n_pkts;
    if (bt->n_bkts > 0) {
        memset(bt->bkt_w, 0, (size_t)bt->n_bkts * sizeof(i64));
        if (op_mask & 16) memset(bt->bkt_w_q5, 0, (size_t)bt->n_bkts * sizeof(i64));
    }

    i64 total_e = 0, max_deg = 0;
    for (i64 p = 0; p < bt->n_pkts; ++p) {
        const int32_t *bl = bt->link_bkts + bt->pkt_offs[p];
        int32_t cnt = bt->pkt_cnts[p];
        int kp = (op_mask & 16) ? (pkt_keep ? (pkt_keep[p] != 0) : 1) : 0;
        i64 deg = 0;
        for (int32_t k = 0; k < cnt; ++k) {
            int q = bl[k];
            bt->bkt_w[q]++;
            if (kp) bt->bkt_w_q5[q]++;
            deg += bt->bkt_cnts[q];
        }
        total_e += deg;
        if (deg > max_deg) max_deg = deg;
    }
    if (op_mask & 1) {
        out->total_edges = total_e;
        out->max_unit_degree = max_deg;
    }
    finish_bucket_queries(
        bt->n_bkts, bt->bkt_offs, bt->bkt_cnts, bt->bkt_lids, bt->bkt_w, bt->bkt_w_q5,
        n_filter, filter_lids, n_dim, dim_lids, dim_sev, dim_wval, min_sev, min_cnt,
        op_mask, out_flat_lids, out_flat_weights, out
    );
    return 0;
}

/* ---------- Tier 3a: Bucket-Aware Post-Hoc Hash-FDB (`Bkt-Hash-FDB`, fast 64-bit hash, query-independent) ---------- */
typedef struct {
    int n_grps;
    i64 n_pkts;
    int n_bkts;
    i64 n_links;
    i64 n_logs;
    i64 *grp_cnts;        /* 8 B/grp */
    i64 *grp_keep_cnts;   /* hoisted Q5 scratch */
    i64 *grp_offs;        /* 8 B/grp */
    int32_t *grp_lcnts;   /* 4 B/grp */
    int32_t *link_bkts;   /* 4 B/link */
    int32_t *pkt_grp_id;  /* 4 B/pkt (for arbitrary query-time Q5 packet predicate) */
    i64 *bkt_offs;        /* shared 8 B/bkt */
    i64 *bkt_cnts;        /* shared 8 B/bkt */
    i64 *bkt_lids;        /* shared 8 B/log */
    i64 *bkt_w;
    i64 *bkt_w_q5;
    i64 struct_ram_bytes; /* Q1-Q4 structural graph: ng*20 + nlinks*4 (excludes pkt_grp_id to be maximally generous!) */
    i64 ram_bytes;        /* full live RAM incl. pkt_grp_id + shared logs */
} R14BktHashFdb;

void r14_bkt_hash_fdb_free(void *vp) {
    R14BktHashFdb *bh = (R14BktHashFdb*)vp;
    if (!bh) return;
    free(bh->grp_cnts); free(bh->grp_keep_cnts); free(bh->grp_offs); free(bh->grp_lcnts);
    free(bh->link_bkts); free(bh->pkt_grp_id);
    free(bh->bkt_offs); free(bh->bkt_cnts); free(bh->bkt_lids);
    free(bh->bkt_w); free(bh->bkt_w_q5);
    free(bh);
}

void *r14_bkt_hash_fdb_build(
    int n_units, const i64 *unit_counts,
    const i64 *unit_bkt_offs, const i64 *unit_bkt_cnts, const i64 *link_bkt_idx,
    int n_bkts, const i64 *bkt_offs, const i64 *bkt_cnts, const i64 *bkt_lids
) {
    if (n_units < 0 || n_bkts < 0) return NULL;
    i64 tot_pkts = 0, tot_logs = 0;
    for (int u = 0; u < n_units; ++u) if (unit_counts[u] > 0) tot_pkts += unit_counts[u];
    for (int q = 0; q < n_bkts; ++q) tot_logs += bkt_cnts[q];

    size_t cap_g = 256, cap_l = 1024;
    i64 *g_cnts = (i64*)malloc(cap_g * sizeof(i64));
    i64 *g_offs = (i64*)malloc(cap_g * sizeof(i64));
    int32_t *g_lcnts = (int32_t*)malloc(cap_g * sizeof(int32_t));
    u64 *g_hashes = (u64*)malloc(cap_g * sizeof(u64));
    int32_t *links = (int32_t*)malloc(cap_l * sizeof(int32_t));
    int32_t *pkt_gid = (int32_t*)malloc((size_t)(tot_pkts > 0 ? tot_pkts : 1) * sizeof(int32_t));
    int ng = 0;
    i64 nlinks = 0;

    size_t hcap = 1024;
    int *htab = (int*)malloc(hcap * sizeof(int));
    for (size_t i = 0; i < hcap; ++i) htab[i] = -1;

    int32_t *tmp_b = (int32_t*)malloc((size_t)(n_bkts > 0 ? n_bkts : 1) * sizeof(int32_t));
    i64 p_idx = 0;

    /* Per-packet post-hoc hash grouping with fast 64-bit word hashing (no Q5 baking!) */
    for (int u = 0; u < n_units; ++u) {
        i64 uc = unit_counts[u];
        if (uc <= 0) continue;
        i64 uoff = unit_bkt_offs[u];
        int32_t ucnt = (int32_t)unit_bkt_cnts[u];
        const i64 *src_b = link_bkt_idx + uoff;
        for (int32_t k = 0; k < ucnt; ++k) tmp_b[k] = (int32_t)src_b[k];

        for (i64 p = 0; p < uc; ++p) {
            u64 h = fast_hash_i32_list(tmp_b, ucnt);
            size_t mask = hcap - 1;
            size_t slot = (size_t)h & mask;
            int found = -1;
            while (htab[slot] != -1) {
                int gi = htab[slot];
                if (g_hashes[gi] == h && g_lcnts[gi] == ucnt &&
                    (ucnt == 0 || memcmp(links + g_offs[gi], tmp_b, (size_t)ucnt * sizeof(int32_t)) == 0)) {
                    found = gi;
                    break;
                }
                slot = (slot + 1) & mask;
            }
            if (found >= 0) {
                g_cnts[found]++;
                pkt_gid[p_idx++] = found;
            } else {
                if ((size_t)(ng + 1) * 2 >= hcap) {
                    size_t nhcap = hcap * 2;
                    int *nhtab = (int*)malloc(nhcap * sizeof(int));
                    for (size_t i = 0; i < nhcap; ++i) nhtab[i] = -1;
                    size_t nmask = nhcap - 1;
                    for (int gi = 0; gi < ng; ++gi) {
                        size_t s = (size_t)g_hashes[gi] & nmask;
                        while (nhtab[s] != -1) s = (s + 1) & nmask;
                        nhtab[s] = gi;
                    }
                    free(htab); htab = nhtab; hcap = nhcap;
                    mask = hcap - 1;
                    slot = (size_t)h & mask;
                    while (htab[slot] != -1) slot = (slot + 1) & mask;
                }
                if ((size_t)ng >= cap_g) {
                    cap_g *= 2;
                    g_cnts = (i64*)realloc(g_cnts, cap_g * sizeof(i64));
                    g_offs = (i64*)realloc(g_offs, cap_g * sizeof(i64));
                    g_lcnts = (int32_t*)realloc(g_lcnts, cap_g * sizeof(int32_t));
                    g_hashes = (u64*)realloc(g_hashes, cap_g * sizeof(u64));
                }
                if ((size_t)(nlinks + ucnt) > cap_l) {
                    while ((size_t)(nlinks + ucnt) > cap_l) cap_l *= 2;
                    links = (int32_t*)realloc(links, cap_l * sizeof(int32_t));
                }
                g_cnts[ng] = 1;
                g_offs[ng] = nlinks;
                g_lcnts[ng] = ucnt;
                g_hashes[ng] = h;
                if (ucnt > 0) {
                    memcpy(links + nlinks, tmp_b, (size_t)ucnt * sizeof(int32_t));
                    nlinks += ucnt;
                }
                htab[slot] = ng;
                pkt_gid[p_idx++] = ng;
                ng++;
            }
        }
    }
    free(tmp_b);
    free(htab);
    free(g_hashes);

    size_t nb = n_bkts > 0 ? (size_t)n_bkts : 1u;
    size_t nl = tot_logs > 0 ? (size_t)tot_logs : 1u;
    R14BktHashFdb *bh = (R14BktHashFdb*)calloc(1, sizeof(R14BktHashFdb));
    bh->n_grps = ng;
    bh->n_pkts = tot_pkts;
    bh->n_bkts = n_bkts;
    bh->n_links = nlinks;
    bh->n_logs = tot_logs;
    bh->grp_cnts = g_cnts;
    bh->grp_keep_cnts = (i64*)calloc((size_t)(ng > 0 ? ng : 1), sizeof(i64));
    bh->grp_offs = g_offs;
    bh->grp_lcnts = g_lcnts;
    bh->link_bkts = links;
    bh->pkt_grp_id = pkt_gid;
    bh->bkt_offs = (i64*)malloc(nb * sizeof(i64));
    bh->bkt_cnts = (i64*)malloc(nb * sizeof(i64));
    bh->bkt_lids = (i64*)malloc(nl * sizeof(i64));
    bh->bkt_w    = (i64*)calloc(nb, sizeof(i64));
    bh->bkt_w_q5 = (i64*)calloc(nb, sizeof(i64));
    if (n_bkts > 0) {
        memcpy(bh->bkt_offs, bkt_offs, (size_t)n_bkts * sizeof(i64));
        memcpy(bh->bkt_cnts, bkt_cnts, (size_t)n_bkts * sizeof(i64));
    }
    if (tot_logs > 0) memcpy(bh->bkt_lids, bkt_lids, (size_t)tot_logs * sizeof(i64));
    /* Generous Q1-Q4 structural RAM: grp_cnts(8)+grp_offs(8)+grp_lcnts(4) + links(4) */
    bh->struct_ram_bytes = (i64)ng * 20 + nlinks * 4;
    bh->ram_bytes = bh->struct_ram_bytes + tot_pkts * 4 + (i64)n_bkts * 16 + tot_logs * 8;
    return bh;
}

int r14_bkt_hash_fdb_query(
    void *vp, const int8_t *pkt_keep,
    int n_filter, const i64 *filter_lids,
    int n_dim, const i64 *dim_lids, const int32_t *dim_sev, const i64 *dim_wval,
    int32_t min_sev, i64 min_cnt,
    int op_mask, i64 *out_flat_lids, i64 *out_flat_weights, R14AnalyticsOut *out
) {
    R14BktHashFdb *bh = (R14BktHashFdb*)vp;
    memset(out, 0, sizeof(*out));
    if (!bh) return -1;
    out->ram_bytes = bh->ram_bytes;
    out->struct_ram_bytes = bh->struct_ram_bytes;
    out->n_struct_links = bh->n_links;
    out->n_groups_or_runs = bh->n_grps;
    if (bh->n_bkts > 0) {
        memset(bh->bkt_w, 0, (size_t)bh->n_bkts * sizeof(i64));
        if (op_mask & 16) memset(bh->bkt_w_q5, 0, (size_t)bh->n_bkts * sizeof(i64));
    }
    if ((op_mask & 16) && bh->n_grps > 0) {
        memset(bh->grp_keep_cnts, 0, (size_t)bh->n_grps * sizeof(i64));
        if (pkt_keep) {
            for (i64 p = 0; p < bh->n_pkts; ++p) {
                if (pkt_keep[p]) bh->grp_keep_cnts[bh->pkt_grp_id[p]]++;
            }
        } else {
            memcpy(bh->grp_keep_cnts, bh->grp_cnts, (size_t)bh->n_grps * sizeof(i64));
        }
    }

    i64 total_e = 0, max_deg = 0;
    for (int g = 0; g < bh->n_grps; ++g) {
        i64 gc = bh->grp_cnts[g];
        i64 gkc = (op_mask & 16) ? bh->grp_keep_cnts[g] : 0;
        const int32_t *bl = bh->link_bkts + bh->grp_offs[g];
        int32_t lcnt = bh->grp_lcnts[g];
        i64 deg = 0;
        for (int32_t k = 0; k < lcnt; ++k) {
            int q = bl[k];
            bh->bkt_w[q] += gc;
            if (gkc > 0) bh->bkt_w_q5[q] += gkc;
            deg += bh->bkt_cnts[q];
        }
        total_e += gc * deg;
        if (deg > max_deg) max_deg = deg;
    }
    if (op_mask & 1) {
        out->total_edges = total_e;
        out->max_unit_degree = max_deg;
    }
    finish_bucket_queries(
        bh->n_bkts, bh->bkt_offs, bh->bkt_cnts, bh->bkt_lids, bh->bkt_w, bh->bkt_w_q5,
        n_filter, filter_lids, n_dim, dim_lids, dim_sev, dim_wval, min_sev, min_cnt,
        op_mask, out_flat_lids, out_flat_weights, out
    );
    return 0;
}

/* ---------- Tier 3b: Bucket-Aware RLE 64-Bit Bitset (`Bkt-RLE-Bitmap`, per-packet build, O(1)/run Q5) ---------- */
typedef struct {
    int n_runs;
    i64 n_pkts;
    int n_bkts;
    int n_words;
    i64 n_logs;
    i64 *run_starts;      /* 8 B/run */
    i64 *run_cnts;        /* 8 B/run */
    u64 *run_words;       /* 8*n_words B/run */
    i64 *bkt_offs;        /* shared 8 B/bkt */
    i64 *bkt_cnts;        /* shared 8 B/bkt */
    i64 *bkt_lids;        /* shared 8 B/log */
    i64 *bkt_w;
    i64 *bkt_w_q5;
    i64 struct_ram_bytes;
    i64 ram_bytes;
} R14BktRleBitmap;

void r14_bkt_rle_free(void *vp) {
    R14BktRleBitmap *br = (R14BktRleBitmap*)vp;
    if (!br) return;
    free(br->run_starts); free(br->run_cnts); free(br->run_words);
    free(br->bkt_offs); free(br->bkt_cnts); free(br->bkt_lids);
    free(br->bkt_w); free(br->bkt_w_q5);
    free(br);
}

void *r14_bkt_rle_build(
    int n_units, const i64 *unit_counts,
    const i64 *unit_bkt_offs, const i64 *unit_bkt_cnts, const i64 *link_bkt_idx,
    int n_bkts, const i64 *bkt_offs, const i64 *bkt_cnts, const i64 *bkt_lids
) {
    if (n_units < 0 || n_bkts < 0) return NULL;
    i64 tot_pkts = 0, tot_logs = 0;
    for (int u = 0; u < n_units; ++u) if (unit_counts[u] > 0) tot_pkts += unit_counts[u];
    for (int q = 0; q < n_bkts; ++q) tot_logs += bkt_cnts[q];
    int nw = (n_bkts + 63) / 64;
    if (nw < 1) nw = 1;

    size_t nb = n_bkts > 0 ? (size_t)n_bkts : 1u;
    size_t nu = n_units > 0 ? (size_t)n_units : 1u;
    size_t nl = tot_logs > 0 ? (size_t)tot_logs : 1u;
    R14BktRleBitmap *br = (R14BktRleBitmap*)calloc(1, sizeof(R14BktRleBitmap));
    br->n_pkts = tot_pkts;
    br->n_bkts = n_bkts;
    br->n_words = nw;
    br->n_logs = tot_logs;
    br->bkt_offs = (i64*)malloc(nb * sizeof(i64));
    br->bkt_cnts = (i64*)malloc(nb * sizeof(i64));
    br->bkt_lids = (i64*)malloc(nl * sizeof(i64));
    br->bkt_w    = (i64*)calloc(nb, sizeof(i64));
    br->bkt_w_q5 = (i64*)calloc(nb, sizeof(i64));
    if (n_bkts > 0) {
        memcpy(br->bkt_offs, bkt_offs, (size_t)n_bkts * sizeof(i64));
        memcpy(br->bkt_cnts, bkt_cnts, (size_t)n_bkts * sizeof(i64));
    }
    if (tot_logs > 0) memcpy(br->bkt_lids, bkt_lids, (size_t)tot_logs * sizeof(i64));

    br->run_starts = (i64*)malloc(nu * sizeof(i64));
    br->run_cnts   = (i64*)malloc(nu * sizeof(i64));
    br->run_words  = (u64*)calloc(nu * (size_t)nw, sizeof(u64));
    u64 *tmp = (u64*)malloc((size_t)nw * sizeof(u64));

    /* Per-packet RLE construction (strictly nested with Tiers 2 & 3a; zero Q5 baking!) */
    int nr = 0;
    i64 p_cur = 0;
    for (int u = 0; u < n_units; ++u) {
        i64 uc = unit_counts[u];
        if (uc <= 0) continue;
        i64 uoff = unit_bkt_offs[u], ucnt = unit_bkt_cnts[u];
        for (i64 p = 0; p < uc; ++p) {
            memset(tmp, 0, (size_t)nw * sizeof(u64));
            for (i64 k = 0; k < ucnt; ++k) {
                int q = (int)link_bkt_idx[uoff + k];
                tmp[q >> 6] |= (1ULL << (q & 63));
            }
            if (nr > 0 && memcmp(br->run_words + (size_t)(nr - 1) * (size_t)nw, tmp, (size_t)nw * sizeof(u64)) == 0) {
                br->run_cnts[nr - 1]++;
            } else {
                br->run_starts[nr] = p_cur;
                br->run_cnts[nr] = 1;
                memcpy(br->run_words + (size_t)nr * (size_t)nw, tmp, (size_t)nw * sizeof(u64));
                nr++;
            }
            p_cur++;
        }
    }
    free(tmp);
    br->n_runs = nr;
    br->struct_ram_bytes = (i64)nr * (16 + (i64)nw * 8);
    br->ram_bytes = br->struct_ram_bytes + (i64)n_bkts * 16 + tot_logs * 8;
    return br;
}

int r14_bkt_rle_query(
    void *vp, const i64 *pkt_keep_prefix,
    int n_filter, const i64 *filter_lids,
    int n_dim, const i64 *dim_lids, const int32_t *dim_sev, const i64 *dim_wval,
    int32_t min_sev, i64 min_cnt,
    int op_mask, i64 *out_flat_lids, i64 *out_flat_weights, R14AnalyticsOut *out
) {
    R14BktRleBitmap *br = (R14BktRleBitmap*)vp;
    memset(out, 0, sizeof(*out));
    if (!br) return -1;
    out->ram_bytes = br->ram_bytes;
    out->struct_ram_bytes = br->struct_ram_bytes;
    out->n_struct_links = (i64)br->n_runs * br->n_words;
    out->n_groups_or_runs = br->n_runs;
    int nw = br->n_words;
    if (br->n_bkts > 0) {
        memset(br->bkt_w, 0, (size_t)br->n_bkts * sizeof(i64));
        if (op_mask & 16) memset(br->bkt_w_q5, 0, (size_t)br->n_bkts * sizeof(i64));
    }

    i64 total_e = 0, max_deg = 0;
    for (int r = 0; r < br->n_runs; ++r) {
        i64 rc = br->run_cnts[r];
        i64 rkc = 0;
        if (op_mask & 16) {
            if (pkt_keep_prefix) {
                i64 st = br->run_starts[r];
                rkc = pkt_keep_prefix[st + rc] - pkt_keep_prefix[st];
            } else {
                rkc = rc;
            }
        }
        const u64 *rw = br->run_words + (size_t)r * (size_t)nw;
        i64 deg = 0;
        for (int w = 0; w < nw; ++w) {
            u64 bits = rw[w];
            int base = w << 6;
            while (bits) {
                int tz = __builtin_ctzll(bits);
                int q = base + tz;
                br->bkt_w[q] += rc;
                if (rkc > 0) br->bkt_w_q5[q] += rkc;
                deg += br->bkt_cnts[q];
                bits &= bits - 1ULL;
            }
        }
        total_e += rc * deg;
        if (deg > max_deg) max_deg = deg;
    }
    if (op_mask & 1) {
        out->total_edges = total_e;
        out->max_unit_degree = max_deg;
    }
    finish_bucket_queries(
        br->n_bkts, br->bkt_offs, br->bkt_cnts, br->bkt_lids, br->bkt_w, br->bkt_w_q5,
        n_filter, filter_lids, n_dim, dim_lids, dim_sev, dim_wval, min_sev, min_cnt,
        op_mask, out_flat_lids, out_flat_weights, out
    );
    return 0;
}

/* ---------- Tier 1: Unbucketed Per-Packet Tuple FDB-dTree (`Unbkt-Tuple-FDB`, Theta(Z) links, 2 GiB cap) ---------- */
typedef struct {
    i64 n_pkts;
    int n_logs;
    i64 n_links;          /* == Z total feasible (packet, log) pairs! */
    i64 *log_ids;         /* shared 8 B/log */
    i64 *log_offs;        /* 8 B/log */
    int32_t *log_cnts;    /* 4 B/log */
    int32_t *link_pkts;   /* 4 B/pair (Theta(Z)) */
    int32_t *pkt_deg;     /* hoisted scratch */
    i64 struct_ram_bytes;
    i64 ram_bytes;
} R14UnbktFdb;

void r14_unbkt_fdb_free(void *vp) {
    R14UnbktFdb *dt = (R14UnbktFdb*)vp;
    if (!dt) return;
    free(dt->log_ids); free(dt->log_offs); free(dt->log_cnts);
    free(dt->link_pkts); free(dt->pkt_deg);
    free(dt);
}

void *r14_unbkt_fdb_build(
    int n_units, const i64 *unit_counts,
    const i64 *unit_bkt_offs, const i64 *unit_bkt_cnts, const i64 *link_bkt_idx,
    int n_bkts, const i64 *bkt_offs, const i64 *bkt_cnts, const i64 *bkt_lids,
    i64 max_ram_bytes, int *out_capped
) {
    *out_capped = 0;
    if (n_units < 0 || n_bkts < 0) return NULL;
    i64 tot_pkts = 0, tot_logs = 0;
    for (int u = 0; u < n_units; ++u) if (unit_counts[u] > 0) tot_pkts += unit_counts[u];
    for (int q = 0; q < n_bkts; ++q) tot_logs += bkt_cnts[q];

    i64 *bkt_pdeg = (i64*)calloc((size_t)(n_bkts > 0 ? n_bkts : 1), sizeof(i64));
    for (int u = 0; u < n_units; ++u) {
        i64 uc = unit_counts[u];
        if (uc <= 0) continue;
        i64 loff = unit_bkt_offs[u], lcnt = unit_bkt_cnts[u];
        for (i64 k = 0; k < lcnt; ++k) bkt_pdeg[link_bkt_idx[loff + k]] += uc;
    }
    i64 tot_links = 0;
    for (int q = 0; q < n_bkts; ++q) tot_links += bkt_pdeg[q] * bkt_cnts[q];

    /* True per-packet unbucketed FDB RAM: log_offs(8)+log_cnts(4) + link_pkts(4*Z) + log_ids(8*L) */
    i64 struct_ram = tot_logs * 12 + tot_links * 4;
    i64 est_ram = struct_ram + tot_logs * 8;
    if (max_ram_bytes > 0 && est_ram > max_ram_bytes) {
        free(bkt_pdeg);
        *out_capped = 1;
        return NULL;
    }

    size_t np = tot_pkts > 0 ? (size_t)tot_pkts : 1u;
    size_t nl = tot_logs > 0 ? (size_t)tot_logs : 1u;
    size_t ne = tot_links > 0 ? (size_t)tot_links : 1u;

    R14UnbktFdb *dt = (R14UnbktFdb*)calloc(1, sizeof(R14UnbktFdb));
    dt->n_pkts = tot_pkts;
    dt->n_logs = (int)tot_logs;
    dt->n_links = tot_links;
    dt->log_ids   = (i64*)malloc(nl * sizeof(i64));
    dt->log_offs  = (i64*)malloc(nl * sizeof(i64));
    dt->log_cnts  = (int32_t*)calloc(nl, sizeof(int32_t));
    dt->link_pkts = (int32_t*)malloc(ne * sizeof(int32_t));
    dt->pkt_deg   = (int32_t*)calloc(np, sizeof(int32_t));
    if (!dt->log_ids || !dt->log_offs || !dt->log_cnts || !dt->link_pkts || !dt->pkt_deg) {
        free(bkt_pdeg);
        r14_unbkt_fdb_free(dt);
        *out_capped = 1;
        return NULL;
    }

    i64 *bp_offs = (i64*)malloc((size_t)(n_bkts + 1) * sizeof(i64));
    i64 *bp_pos  = (i64*)calloc((size_t)(n_bkts > 0 ? n_bkts : 1), sizeof(i64));
    bp_offs[0] = 0;
    for (int q = 0; q < n_bkts; ++q) bp_offs[q + 1] = bp_offs[q] + bkt_pdeg[q];
    int32_t *bp_flat = (int32_t*)malloc((size_t)(bp_offs[n_bkts] > 0 ? bp_offs[n_bkts] : 1) * sizeof(int32_t));

    i64 p_cur = 0;
    for (int u = 0; u < n_units; ++u) {
        i64 uc = unit_counts[u];
        if (uc <= 0) continue;
        i64 loff = unit_bkt_offs[u], lcnt = unit_bkt_cnts[u];
        for (i64 k = 0; k < lcnt; ++k) {
            int q = (int)link_bkt_idx[loff + k];
            i64 dst = bp_offs[q] + bp_pos[q];
            for (i64 r = 0; r < uc; ++r) bp_flat[dst + r] = (int32_t)(p_cur + r);
            bp_pos[q] += uc;
        }
        p_cur += uc;
    }

    i64 cur_l = 0, cur_e = 0;
    for (int q = 0; q < n_bkts; ++q) {
        i64 pdeg = bkt_pdeg[q];
        const int32_t *plist = bp_flat + bp_offs[q];
        i64 boff = bkt_offs[q], bcnt = bkt_cnts[q];
        for (i64 j = 0; j < bcnt; ++j) {
            dt->log_ids[cur_l] = bkt_lids[boff + j];
            dt->log_offs[cur_l] = cur_e;
            dt->log_cnts[cur_l] = (int32_t)pdeg;
            if (pdeg > 0) {
                memcpy(dt->link_pkts + cur_e, plist, (size_t)pdeg * sizeof(int32_t));
                cur_e += pdeg;
            }
            cur_l++;
        }
    }
    free(bp_flat); free(bp_pos); free(bp_offs); free(bkt_pdeg);
    dt->struct_ram_bytes = struct_ram;
    dt->ram_bytes = est_ram;
    return dt;
}

int r14_unbkt_fdb_query(
    void *vp, const int8_t *pkt_keep,
    int n_filter, const i64 *filter_lids,
    int n_dim, const i64 *dim_lids, const int32_t *dim_sev, const i64 *dim_wval,
    int32_t min_sev, i64 min_cnt,
    int op_mask, i64 *out_flat_lids, i64 *out_flat_weights, R14AnalyticsOut *out
) {
    R14UnbktFdb *dt = (R14UnbktFdb*)vp;
    memset(out, 0, sizeof(*out));
    if (!dt) return -1;
    out->ram_bytes = dt->ram_bytes;
    out->struct_ram_bytes = dt->struct_ram_bytes;
    out->n_struct_links = dt->n_links;
    out->n_groups_or_runs = dt->n_logs;
    if ((op_mask & 1) && dt->n_pkts > 0) memset(dt->pkt_deg, 0, (size_t)dt->n_pkts * sizeof(int32_t));

    int top_len = 0;
    i64 fpos = 0, best_fid = 0, best_fw = -1;
    i64 tier_sums[8] = {0};

    for (int l = 0; l < dt->n_logs; ++l) {
        int32_t cnt = dt->log_cnts[l];
        if (cnt <= 0) continue;
        const int32_t *ps = dt->link_pkts + dt->log_offs[l];
        i64 lid = dt->log_ids[l];
        i64 w = (i64)cnt;
        i64 w5 = 0;
        if (op_mask & 1) {
            if (op_mask & 16) {
                for (int32_t k = 0; k < cnt; ++k) {
                    int32_t p = ps[k];
                    dt->pkt_deg[p]++;
                    if (!pkt_keep || pkt_keep[p]) w5++;
                }
            } else {
                for (int32_t k = 0; k < cnt; ++k) dt->pkt_deg[ps[k]]++;
            }
        } else if (op_mask & 16) {
            if (pkt_keep) {
                for (int32_t k = 0; k < cnt; ++k) if (pkt_keep[ps[k]]) w5++;
            } else {
                w5 = w;
            }
        }
        out->distinct_parent_logs++;
        if (op_mask & 1) out->total_edges += w;
        if ((op_mask & 2) && out_flat_lids && out_flat_weights) {
            out_flat_lids[fpos] = lid;
            out_flat_weights[fpos] = w;
            fpos++;
        }
        if (op_mask & 4) insert_top10(out->top_log_ids, out->top_log_counts, &top_len, lid, w);
        if (op_mask & 8) {
            if (bsearch_i64(filter_lids, n_filter, lid) >= 0) {
                out->semijoin_filtered_edges += w;
                if (w > best_fw || (w == best_fw && lid < best_fid)) { best_fw = w; best_fid = lid; }
            }
        }
        if ((op_mask & 16) && w5 >= min_cnt && w5 > 0) {
            int idx = bsearch_i64(dim_lids, n_dim, lid);
            if (idx >= 0 && dim_sev[idx] >= min_sev) {
                int sev = dim_sev[idx] & 7;
                i64 ws = w5 * dim_wval[idx];
                out->q5_matched_pairs += w5;
                out->q5_weighted_sum += ws;
                out->q5_distinct_logs++;
                tier_sums[sev] += ws;
            }
        }
    }
    if (op_mask & 1) {
        i64 mdeg = 0;
        for (i64 p = 0; p < dt->n_pkts; ++p) if (dt->pkt_deg[p] > mdeg) mdeg = dt->pkt_deg[p];
        out->max_unit_degree = mdeg;
    }
    if (op_mask & 8) {
        out->semijoin_top_log_id = best_fid;
        out->semijoin_top_log_count = best_fw > 0 ? best_fw : 0;
    }
    if (op_mask & 16) q5_finalize_tier(tier_sums, out);
    return 0;
}

/* Native C11 zero-FFI timed query loop (executes full flat Q2 output buffers inside C11!)
 * rep_kind: 0=DAG, 1=Bkt-Tuple, 2=Bkt-Hash, 3=Bkt-RLE, 4=Unbkt-Tuple
 */
i64 r14_bench_query_ns(
    int rep_kind, void *ctx,
    const int32_t *unit_keep, const int8_t *pkt_keep, const i64 *pkt_keep_prefix,
    int n_filter, const i64 *filter_lids,
    int n_dim, const i64 *dim_lids, const int32_t *dim_sev, const i64 *dim_wval,
    int32_t min_sev, i64 min_cnt,
    int op_mask, i64 *out_flat_lids, i64 *out_flat_weights,
    int n_reps, R14AnalyticsOut *last_out
) {
    if (n_reps < 1) n_reps = 1;
    i64 *times = (i64*)malloc((size_t)n_reps * sizeof(i64));
    for (int r = 0; r < n_reps; ++r) {
        i64 t0 = mono_ns();
        if (rep_kind == 0) {
            r14_dag_query_ctx(ctx, unit_keep, n_filter, filter_lids, n_dim, dim_lids, dim_sev, dim_wval,
                              min_sev, min_cnt, op_mask, out_flat_lids, out_flat_weights, last_out);
        } else if (rep_kind == 1) {
            r14_bkt_tuple_fdb_query(ctx, pkt_keep, n_filter, filter_lids, n_dim, dim_lids, dim_sev, dim_wval,
                                    min_sev, min_cnt, op_mask, out_flat_lids, out_flat_weights, last_out);
        } else if (rep_kind == 2) {
            r14_bkt_hash_fdb_query(ctx, pkt_keep, n_filter, filter_lids, n_dim, dim_lids, dim_sev, dim_wval,
                                   min_sev, min_cnt, op_mask, out_flat_lids, out_flat_weights, last_out);
        } else if (rep_kind == 3) {
            r14_bkt_rle_query(ctx, pkt_keep_prefix, n_filter, filter_lids, n_dim, dim_lids, dim_sev, dim_wval,
                              min_sev, min_cnt, op_mask, out_flat_lids, out_flat_weights, last_out);
        } else {
            r14_unbkt_fdb_query(ctx, pkt_keep, n_filter, filter_lids, n_dim, dim_lids, dim_sev, dim_wval,
                                min_sev, min_cnt, op_mask, out_flat_lids, out_flat_weights, last_out);
        }
        times[r] = mono_ns() - t0;
    }
    if (n_reps > 1) qsort(times, (size_t)n_reps, sizeof(i64), cmp_i64_asc);
    i64 med = times[n_reps / 2];
    free(times);
    return med;
}

/* ==================== Module 2: Unconditional Cluster-Envelope C2 Kernel ==================== */
typedef struct {
    i64 b;
    i64 c;
    int orig_idx;
} C2BlkSpan;

static int cmp_c2_span(const void *a, const void *b) {
    const C2BlkSpan *sa = (const C2BlkSpan*)a, *sb = (const C2BlkSpan*)b;
    if (sa->b != sb->b) return (sa->b > sb->b) - (sa->b < sb->b);
    if (sa->c != sb->c) return (sa->c > sb->c) - (sa->c < sb->c);
    return sa->orig_idx - sb->orig_idx;
}

static inline i64 c2_flo(i64 alpha, i64 D2, i64 t) {
    i128 v = (i128)t - (i128)D2;
    return v > (i128)alpha ? (i64)v : alpha;
}
static inline i64 c2_fhi(i64 omega, i64 W2, i64 t) {
    i128 v = (i128)t + (i128)W2;
    return v < (i128)omega ? (i64)v : omega;
}

typedef struct {
    int n_branches;
    int theoretical_m_bound;
    int n_blocks_total;
    int n_clusters;
    int n_clusters_certified;
    int n_clusters_straddled;
    int n_blocks_certified;
    int n_blocks_decoded;
    int b_ov_total;
    int b_ov_straddled;
    int bound_holds;
} R14C2ClusterStats;

int r14_c2_cluster_certify(
    i64 alpha, i64 omega, i64 W2, i64 D2,
    int n_blocks, const i64 *blk_b, const i64 *blk_c,
    const i64 *blk_t_offs, const int32_t *blk_t_cnts, const i64 *all_exact_times,
    int max_branches, i64 *out_br_lo, i64 *out_br_hi,
    R14C2ClusterStats *stats
) {
    memset(stats, 0, sizeof(*stats));
    stats->n_blocks_total = n_blocks;
    i128 H = (i128)omega - (i128)alpha;
    i128 Kw = (i128)W2 + (i128)D2;
    if (H <= 0) stats->theoretical_m_bound = 1;
    else stats->theoretical_m_bound = (int)(2 + (H - 1) / (Kw + 1));

    if (n_blocks <= 0) {
        stats->bound_holds = 1;
        return 0;
    }

    C2BlkSpan *spans = (C2BlkSpan*)malloc((size_t)n_blocks * sizeof(C2BlkSpan));
    if (!spans) return -1;
    for (int i = 0; i < n_blocks; ++i) {
        spans[i].b = blk_b[i];
        spans[i].c = blk_c[i];
        spans[i].orig_idx = i;
    }
    if (n_blocks > 1) qsort(spans, (size_t)n_blocks, sizeof(C2BlkSpan), cmp_c2_span);

    int n_br = 0;
    i64 cur_lo = 0, cur_hi = 0;
    i64 *dec_buf = NULL;
    size_t dec_cap = 0;

    int i = 0;
    while (i < n_blocks) {
        i64 L = spans[i].b;
        i64 R = spans[i].c;
        int j = i + 1;
        while (j < n_blocks && spans[j].b <= R) {
            if (spans[j].c > R) R = spans[j].c;
            j++;
        }
        int csize = j - i;
        stats->n_clusters++;
        stats->b_ov_total += (csize - 1);

        i64 fL = c2_flo(alpha, D2, L);
        i64 fR = c2_flo(alpha, D2, R);
        i64 hL = c2_fhi(omega, W2, L);

        if (n_br == 0 && fR <= hL) {
            cur_lo = fR;
            cur_hi = hL;
            n_br = 1;
            if (out_br_lo && max_branches >= 1) { out_br_lo[0] = cur_lo; out_br_hi[0] = cur_hi; }
            stats->n_clusters_certified++;
            stats->n_blocks_certified += csize;
        } else if (n_br > 0 && fR <= cur_hi) {
            if (fR > cur_lo) cur_lo = fR;
            if (out_br_lo && n_br <= max_branches) { out_br_lo[n_br - 1] = cur_lo; out_br_hi[n_br - 1] = cur_hi; }
            stats->n_clusters_certified++;
            stats->n_blocks_certified += csize;
        } else if (n_br > 0 && fL > cur_hi && fR <= hL) {
            cur_lo = fR;
            cur_hi = hL;
            n_br++;
            if (out_br_lo && n_br <= max_branches) { out_br_lo[n_br - 1] = cur_lo; out_br_hi[n_br - 1] = cur_hi; }
            stats->n_clusters_certified++;
            stats->n_blocks_certified += csize;
        } else {
            stats->n_clusters_straddled++;
            stats->n_blocks_decoded += csize;
            stats->b_ov_straddled += (csize - 1);
            size_t tot_t = 0;
            for (int k = i; k < j; ++k) tot_t += (size_t)blk_t_cnts[spans[k].orig_idx];
            if (tot_t > dec_cap) {
                dec_cap = tot_t + 64;
                dec_buf = (i64*)realloc(dec_buf, dec_cap * sizeof(i64));
            }
            size_t pos = 0;
            for (int k = i; k < j; ++k) {
                int oi = spans[k].orig_idx;
                int32_t cnt = blk_t_cnts[oi];
                memcpy(dec_buf + pos, all_exact_times + blk_t_offs[oi], (size_t)cnt * sizeof(i64));
                pos += (size_t)cnt;
            }
            if (pos > 1) qsort(dec_buf, pos, sizeof(i64), cmp_i64_asc);
            for (size_t t_i = 0; t_i < pos; ++t_i) {
                i64 t = dec_buf[t_i];
                i64 fl = c2_flo(alpha, D2, t);
                i64 fh = c2_fhi(omega, W2, t);
                if (n_br == 0) {
                    cur_lo = fl; cur_hi = fh; n_br = 1;
                    if (out_br_lo && max_branches >= 1) { out_br_lo[0] = cur_lo; out_br_hi[0] = cur_hi; }
                } else if (fl <= cur_hi) {
                    if (fl > cur_lo) cur_lo = fl;
                    if (fh < cur_hi) cur_hi = fh;
                    if (out_br_lo && n_br <= max_branches) { out_br_lo[n_br - 1] = cur_lo; out_br_hi[n_br - 1] = cur_hi; }
                } else {
                    cur_lo = fl; cur_hi = fh; n_br++;
                    if (out_br_lo && n_br <= max_branches) { out_br_lo[n_br - 1] = cur_lo; out_br_hi[n_br - 1] = cur_hi; }
                }
            }
        }
        i = j;
    }

    stats->n_branches = n_br;
    int m = stats->theoretical_m_bound;
    int tight_cap = (n_br > 0 ? n_br - 1 : 0) + stats->b_ov_straddled;
    int uncond_cap = (m > 0 ? m - 1 : 0) + stats->b_ov_total;
    stats->bound_holds = (
        stats->n_clusters_straddled <= (n_br > 0 ? n_br - 1 : 0) &&
        stats->n_blocks_decoded <= tight_cap &&
        tight_cap <= uncond_cap
    ) ? 1 : 0;

    free(dec_buf);
    free(spans);
    return 0;
}

/* ==================== Module 3: Configurable Native C DuckDB Runner ==================== */
typedef int32_t duck_state;
typedef uint64_t duck_idx;
typedef void *duck_h;
typedef struct {
    duck_idx deprecated_column_count;
    duck_idx deprecated_row_count;
    duck_idx deprecated_rows_changed;
    void *deprecated_columns;
    char *deprecated_error_message;
    void *internal_data;
} duck_result_t;

static int duck_loaded = 0;
static void *duck_dl = NULL;
static duck_state (*dk_create_cfg)(duck_h*) = NULL;
static duck_state (*dk_set_cfg)(duck_h, const char*, const char*) = NULL;
static void (*dk_destroy_cfg)(duck_h*) = NULL;
static duck_state (*dk_open_ext)(const char*, duck_h*, duck_h, char**) = NULL;
static void (*dk_close)(duck_h*) = NULL;
static duck_state (*dk_connect)(duck_h, duck_h*) = NULL;
static void (*dk_disconnect)(duck_h*) = NULL;
static duck_state (*dk_query)(duck_h, const char*, duck_result_t*) = NULL;
static duck_state (*dk_prepare)(duck_h, const char*, duck_h*) = NULL;
static void (*dk_destroy_prepare)(duck_h*) = NULL;
static duck_state (*dk_bind_i64)(duck_h, duck_idx, i64) = NULL;
static duck_state (*dk_exec_prep)(duck_h, duck_result_t*) = NULL;
static duck_h (*dk_fetch_chunk)(duck_result_t) = NULL;
static duck_idx (*dk_chunk_size)(duck_h) = NULL;
static duck_h (*dk_chunk_vec)(duck_h, duck_idx) = NULL;
static void *(*dk_vec_data)(duck_h) = NULL;
static u64 *(*dk_vec_valid)(duck_h) = NULL;
static void (*dk_destroy_chunk)(duck_h*) = NULL;
static void (*dk_destroy_result)(duck_result_t*) = NULL;
static void (*dk_free)(void*) = NULL;

static int r14_init_duck(const char *lib_path) {
    if (duck_loaded) return 0;
    duck_dl = dlopen(lib_path, RTLD_NOW | RTLD_LOCAL);
    if (!duck_dl) return -1;
#define DSYM(var, name) do { *(void**)(&var) = dlsym(duck_dl, name); if (!var) return -2; } while (0)
    DSYM(dk_create_cfg, "duckdb_create_config");
    DSYM(dk_set_cfg, "duckdb_set_config");
    DSYM(dk_destroy_cfg, "duckdb_destroy_config");
    DSYM(dk_open_ext, "duckdb_open_ext");
    DSYM(dk_close, "duckdb_close");
    DSYM(dk_connect, "duckdb_connect");
    DSYM(dk_disconnect, "duckdb_disconnect");
    DSYM(dk_query, "duckdb_query");
    DSYM(dk_prepare, "duckdb_prepare");
    DSYM(dk_destroy_prepare, "duckdb_destroy_prepare");
    DSYM(dk_bind_i64, "duckdb_bind_int64");
    DSYM(dk_exec_prep, "duckdb_execute_prepared");
    DSYM(dk_fetch_chunk, "duckdb_fetch_chunk");
    DSYM(dk_chunk_size, "duckdb_data_chunk_get_size");
    DSYM(dk_chunk_vec, "duckdb_data_chunk_get_vector");
    DSYM(dk_vec_data, "duckdb_vector_get_data");
    DSYM(dk_vec_valid, "duckdb_vector_get_validity");
    DSYM(dk_destroy_chunk, "duckdb_destroy_data_chunk");
    DSYM(dk_destroy_result, "duckdb_destroy_result");
    DSYM(dk_free, "duckdb_free");
#undef DSYM
    duck_loaded = 1;
    return 0;
}

static inline int dk_is_null(const u64 *mask, duck_idx row) {
    if (!mask) return 0;
    return ((mask[row >> 6] >> (row & 63)) & 1ULL) == 0ULL;
}

typedef struct { i64 parent, lo, hi; } GrpTmp;
static int cmp_grptmp(const void *a, const void *b) {
    const GrpTmp *ga = (const GrpTmp*)a, *gb = (const GrpTmp*)b;
    return (ga->parent > gb->parent) - (ga->parent < gb->parent);
}

typedef struct {
    int status;
    i64 n_lids;
    i64 n_edges;
    i64 n_groups;
    u64 digest;
} R14DuckOut;

typedef struct {
    duck_h db;
    duck_h con;
    duck_h st;
    int proj_mode;
    i64 *lids;   size_t cap_lids;
    i64 *edges;  size_t cap_edges;
    i64 *gquads; size_t cap_gquads;
    GrpTmp *gtmp; size_t cap_gtmp;
} R14DuckRunner;

static u64 r14_digest_canonical(int proj_mode, i64 nlids, const i64 *lids,
                                i64 nedges, const i64 *edges, i64 ngroups, const i64 *gquads) {
    u64 h = FNV64_OFFSET;
    h = fnv_mix_i64(h, (i64)proj_mode);
    h = fnv_mix_i64(h, nlids);
    for (i64 i = 0; i < nlids; ++i) h = fnv_mix_i64(h, lids[i]);
    h = fnv_mix_i64(h, nedges);
    if (proj_mode == 1 && edges) {
        for (i64 i = 0; i < nedges * 2; ++i) h = fnv_mix_i64(h, edges[i]);
    } else if (proj_mode == 3 && edges) {
        for (i64 i = 0; i < nedges * 4; ++i) h = fnv_mix_i64(h, edges[i]);
    }
    if (proj_mode == 2 || proj_mode == 3) {
        h = fnv_mix_i64(h, ngroups);
        for (i64 g = 0; g < ngroups; ++g) {
            i64 lid = gquads[g * 4];
            i64 lo  = gquads[g * 4 + 1];
            i64 hi  = gquads[g * 4 + 2];
            i64 jnt = gquads[g * 4 + 3];
            h = fnv_mix_i64(h, lid);
            h = fnv_mix_i64(h, jnt ? 1 : 0);
            h = fnv_mix_i64(h, jnt ? lo : 0);
            h = fnv_mix_i64(h, jnt ? hi : -1);
        }
    }
    return h;
}

void r14_duck_close(void *vp) {
    R14DuckRunner *r = (R14DuckRunner*)vp;
    if (!r) return;
    if (r->st) dk_destroy_prepare(&r->st);
    if (r->con) dk_disconnect(&r->con);
    if (r->db) dk_close(&r->db);
    free(r->lids); free(r->edges); free(r->gquads); free(r->gtmp);
    free(r);
}

void *r14_duck_open_cfg(
    const char *lib_path, const char *db_path, const char *sql,
    int proj_mode, int threads, int memory_mb
) {
    if (r14_init_duck(lib_path) != 0) return NULL;
    R14DuckRunner *r = (R14DuckRunner*)calloc(1, sizeof(R14DuckRunner));
    if (!r) return NULL;
    r->proj_mode = proj_mode;

    duck_h cfg = NULL;
    char *err = NULL;
    if (dk_create_cfg(&cfg) != 0) { free(r); return NULL; }
    dk_set_cfg(cfg, "access_mode", "READ_ONLY");
    char tbuf[32], mbuf[32];
    snprintf(tbuf, sizeof(tbuf), "%d", threads > 0 ? threads : 1);
    snprintf(mbuf, sizeof(mbuf), "%dMB", memory_mb > 0 ? memory_mb : 64);
    dk_set_cfg(cfg, "threads", tbuf);
    dk_set_cfg(cfg, "memory_limit", mbuf);
    if (dk_open_ext(db_path, &r->db, cfg, &err) != 0) {
        if (err) dk_free(err);
        dk_destroy_cfg(&cfg);
        free(r);
        return NULL;
    }
    dk_destroy_cfg(&cfg);
    if (dk_connect(r->db, &r->con) != 0) { r14_duck_close(r); return NULL; }
    if (dk_prepare(r->con, sql, &r->st) != 0) { r14_duck_close(r); return NULL; }
    return r;
}

static void ens_i64(i64 **p, size_t *cap, size_t need) {
    if (need <= *cap) return;
    size_t nc = *cap ? *cap * 2 : 1024;
    while (nc < need) nc *= 2;
    *p = (i64*)realloc(*p, nc * sizeof(i64));
    *cap = nc;
}
static void ens_gt(GrpTmp **p, size_t *cap, size_t need) {
    if (need <= *cap) return;
    size_t nc = *cap ? *cap * 2 : 1024;
    while (nc < need) nc *= 2;
    *p = (GrpTmp*)realloc(*p, nc * sizeof(GrpTmp));
    *cap = nc;
}

int r14_duck_query_cfg(void *vp, i64 aid, R14DuckOut *out) {
    R14DuckRunner *r = (R14DuckRunner*)vp;
    memset(out, 0, sizeof(*out));
    if (!r) return -1;
    if (dk_bind_i64(r->st, 1, aid) != 0) return -2;
    duck_result_t res;
    memset(&res, 0, sizeof(res));
    if (dk_exec_prep(r->st, &res) != 0) {
        dk_destroy_result(&res);
        return -3;
    }

    i64 nlids = 0, nedges = 0, ngroups = 0;
    while (1) {
        duck_h ch = dk_fetch_chunk(res);
        if (!ch) break;
        duck_idx n = dk_chunk_size(ch);
        if (r->proj_mode == 1) {
            duck_h v0 = dk_chunk_vec(ch, 0), v1 = dk_chunk_vec(ch, 1);
            const i64 *c0 = (const i64*)dk_vec_data(v0), *c1 = (const i64*)dk_vec_data(v1);
            const u64 *m1 = dk_vec_valid(v1);
            for (duck_idx i = 0; i < n; ++i) {
                if (dk_is_null(m1, i)) {
                    ens_i64(&r->lids, &r->cap_lids, (size_t)(nlids + 1));
                    r->lids[nlids++] = c0[i];
                } else {
                    ens_i64(&r->edges, &r->cap_edges, (size_t)(nedges + 1) * 2);
                    r->edges[nedges * 2]     = c0[i];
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
                    ens_i64(&r->lids, &r->cap_lids, (size_t)(nlids + 1));
                    r->lids[nlids++] = c1[i];
                } else {
                    ens_i64(&r->gquads, &r->cap_gquads, (size_t)(ngroups + 1) * 4);
                    i64 lo = c3[i], hi = c4[i];
                    r->gquads[ngroups * 4]     = c1[i];
                    r->gquads[ngroups * 4 + 1] = lo;
                    r->gquads[ngroups * 4 + 2] = hi;
                    r->gquads[ngroups * 4 + 3] = (lo <= hi) ? 1 : 0;
                    nedges += c2[i];
                    ngroups++;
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
                    ens_i64(&r->lids, &r->cap_lids, (size_t)(nlids + 1));
                    r->lids[nlids++] = c0[i];
                } else {
                    ens_i64(&r->edges, &r->cap_edges, (size_t)(nedges + 1) * 4);
                    ens_gt(&r->gtmp, &r->cap_gtmp, (size_t)(nedges + 1));
                    r->edges[nedges * 4]     = c0[i];
                    r->edges[nedges * 4 + 1] = c1[i];
                    r->edges[nedges * 4 + 2] = c2[i];
                    r->edges[nedges * 4 + 3] = c3[i];
                    r->gtmp[nedges] = (GrpTmp){ c1[i], c2[i], c3[i] };
                    nedges++;
                }
            }
        }
        dk_destroy_chunk(&ch);
    }
    dk_destroy_result(&res);

    if (nlids > 1) qsort(r->lids, (size_t)nlids, sizeof(i64), cmp_i64_asc);
    if (r->proj_mode == 3 && nedges > 0) {
        qsort(r->gtmp, (size_t)nedges, sizeof(GrpTmp), cmp_grptmp);
        i64 i = 0;
        while (i < nedges) {
            i64 par = r->gtmp[i].parent, lo = r->gtmp[i].lo, hi = r->gtmp[i].hi;
            i++;
            while (i < nedges && r->gtmp[i].parent == par) {
                if (r->gtmp[i].lo > lo) lo = r->gtmp[i].lo;
                if (r->gtmp[i].hi < hi) hi = r->gtmp[i].hi;
                i++;
            }
            ens_i64(&r->gquads, &r->cap_gquads, (size_t)(ngroups + 1) * 4);
            r->gquads[ngroups * 4]     = par;
            r->gquads[ngroups * 4 + 1] = lo;
            r->gquads[ngroups * 4 + 2] = hi;
            r->gquads[ngroups * 4 + 3] = (lo <= hi) ? 1 : 0;
            ngroups++;
        }
    }
    out->status = 0;
    out->n_lids = nlids;
    out->n_edges = nedges;
    out->n_groups = ngroups;
    out->digest = r14_digest_canonical(r->proj_mode, nlids, r->lids, nedges, r->edges, ngroups, r->gquads);
    return 0;
}
