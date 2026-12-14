/*
 * dyadic_fdb_xeon.c: Native ISO C11 Coordinate-Compressed Dyadic Interval-Tree
 * Inequality-Join Factorization baseline (Tziavelis et al., PVLDB 2021, "Beyond
 * Equi-joins: Ranking, Enumeration and Factorization", gifted with Proposition 1
 * log-equivalence buckets for controlled structural comparison against Block DAG).
 *
 * Compiles with: gcc -O3 -std=c11 -Wall -Wextra -Werror -fPIC -shared dyadic_fdb_xeon.c -o dyadic_fdb_xeon.so
 */
#define _GNU_SOURCE
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

typedef int64_t i64;
typedef uint64_t u64;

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
    i64 ram_bytes;
    i64 struct_ram_bytes;
    i64 n_struct_links;
    i64 n_groups_or_runs;
} DyadicAnalyticsOut;

static inline i64 mono_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (i64)ts.tv_sec * 1000000000LL + (i64)ts.tv_nsec;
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

static inline void q5_finalize_tier(const i64 tier_sums[8], DyadicAnalyticsOut *out) {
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

static __attribute__((noinline)) void finish_bucket_queries(
    int n_bkts, const i64 *bkt_offs, const i64 *bkt_cnts, const i64 *bkt_lids,
    const i64 *bkt_w, const i64 *bkt_w_q5,
    int n_filter, const i64 *filter_lids,
    int n_dim, const i64 *dim_lids, const int32_t *dim_sev, const i64 *dim_wval,
    int32_t min_sev, i64 min_cnt,
    int op_mask, i64 *out_flat_lids, i64 *out_flat_weights, DyadicAnalyticsOut *out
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

/*
 * Coordinate-compressed Dyadic Interval-Tree Factorization (Tziavelis et al., PVLDB'21):
 *   - Consecutive units sharing identical active bucket sets are coalesced into M
 *     elementary active runs (coordinate cells), which are the leaves of a binary
 *     dyadic segment tree of power-of-two capacity S >= M (2*S nodes; 1 = root,
 *     S + r = leaf r).
 *   - Each bucket q's contiguous spans [l, r] over the M elementary runs are
 *     partitioned canonically into O(log M) maximal dyadic tree nodes, emitting
 *     one 4-byte `tree_node -> bucket q` link per canonical node.
 *   - Because tuple-level dyadic factorization starts from individual events rather
 *     than directory-certified blocks, each event p in 0..N_c-1 stores one 4-byte
 *     `int32_t pkt_leaf[p]` leaf index (`0 .. M-1`).
 *   - Live structural RAM charges:
 *       pkt_leaf: 4 B/event
 *       tree node CSR headers (off, cnt): 8 B/dyadic node (2*S nodes)
 *       dyadic links: 4 B/link
 */
typedef struct {
    i64 n_pkts;
    int n_runs;
    int tree_cap;          /* power of two S >= n_runs; tree has 2*S nodes */
    int n_bkts;
    i64 n_dyadic_links;
    i64 n_logs;
    int32_t *pkt_leaf;     /* 4 B/pkt: index in 0..n_runs-1 */
    int32_t *node_offs;    /* 4 B/node (2*S) */
    int32_t *node_cnts;    /* 4 B/node (2*S) */
    int32_t *link_bkts;    /* 4 B/dyadic link */
    i64 *bkt_offs;         /* shared 8 B/bkt */
    i64 *bkt_cnts;         /* shared 8 B/bkt */
    i64 *bkt_lids;         /* shared 8 B/log */
    /* Hoisted query scratch (not charged to persistent structural footprint, same as Tier 4) */
    i64 *tree_w;
    i64 *tree_w_q5;
    i64 *leaf_deg;
    i64 *bkt_w;
    i64 *bkt_w_q5;
    i64 struct_ram_bytes;
    i64 ram_bytes;
} DyadicBktFdb;

void dyadic_fdb_free(void *vp) {
    DyadicBktFdb *dy = (DyadicBktFdb*)vp;
    if (!dy) return;
    free(dy->pkt_leaf);
    free(dy->node_offs);
    free(dy->node_cnts);
    free(dy->link_bkts);
    free(dy->bkt_offs);
    free(dy->bkt_cnts);
    free(dy->bkt_lids);
    free(dy->tree_w);
    free(dy->tree_w_q5);
    free(dy->leaf_deg);
    free(dy->bkt_w);
    free(dy->bkt_w_q5);
    free(dy);
}

static int same_bkt_set(
    i64 off1, i64 cnt1, i64 off2, i64 cnt2, const i64 *links
) {
    if (cnt1 != cnt2) return 0;
    for (i64 i = 0; i < cnt1; ++i) {
        if (links[off1 + i] != links[off2 + i]) return 0;
    }
    return 1;
}

void *dyadic_fdb_build(
    int n_units, const i64 *unit_counts,
    const i64 *unit_bkt_offs, const i64 *unit_bkt_cnts, const i64 *link_bkt_idx,
    int n_bkts, const i64 *bkt_offs, const i64 *bkt_cnts, const i64 *bkt_lids
) {
    if (n_units < 0 || n_bkts < 0) return NULL;

    i64 tot_pkts = 0, tot_logs = 0;
    for (int u = 0; u < n_units; ++u) {
        if (unit_counts[u] > 0) tot_pkts += unit_counts[u];
    }
    for (int q = 0; q < n_bkts; ++q) tot_logs += bkt_cnts[q];

    /* 1. Identify the M elementary coordinate runs across the sorted candidate stream,
     *    recording cumulative event boundary `run_end_pkt[r]` so each of the N_c
     *    tuple-level events maps to its elementary leaf in O(log M) binary search
     *    (matching Tziavelis et al., PVLDB 2021 coordinate-compressed leaf assignment
     *    and the per-packet fairness protocol of Tiers 2, 3a, and 3b). */
    int *run_rep_u   = (int*)malloc((size_t)(n_units > 0 ? n_units : 1) * sizeof(int));
    i64 *run_end_pkt = (i64*)malloc((size_t)(n_units > 0 ? n_units : 1) * sizeof(i64));
    if (!run_rep_u || !run_end_pkt) { free(run_rep_u); free(run_end_pkt); return NULL; }

    int n_runs = 0;
    int prev_u = -1;
    i64 cum_pkts = 0;
    for (int u = 0; u < n_units; ++u) {
        i64 uc = unit_counts[u];
        if (uc <= 0) continue;
        cum_pkts += uc;
        if (prev_u >= 0 && same_bkt_set(
                unit_bkt_offs[prev_u], unit_bkt_cnts[prev_u],
                unit_bkt_offs[u], unit_bkt_cnts[u], link_bkt_idx)) {
            run_end_pkt[n_runs - 1] = cum_pkts;
        } else {
            run_rep_u[n_runs] = u;
            run_end_pkt[n_runs] = cum_pkts;
            n_runs++;
            prev_u = u;
        }
    }
    if (n_runs == 0) { n_runs = 1; run_end_pkt[0] = 0; }

    int S = 1;
    while (S < n_runs) S <<= 1;
    int n_nodes = 2 * S;

    /* 2. Decompose each bucket's active run spans [l, r] into canonical dyadic nodes.
     *    Track `last_run[q]` and `start_run[q]` in one linear sweep over runs 0..n_runs-1! */
    int *bkt_start = (int*)malloc((size_t)(n_bkts > 0 ? n_bkts : 1) * sizeof(int));
    int *bkt_last  = (int*)malloc((size_t)(n_bkts > 0 ? n_bkts : 1) * sizeof(int));
    int32_t *node_cnts = (int32_t*)calloc((size_t)n_nodes, sizeof(int32_t));
    if (!bkt_start || !bkt_last || !node_cnts) {
        free(run_end_pkt); free(run_rep_u); free(bkt_start); free(bkt_last); free(node_cnts);
        return NULL;
    }
    for (int q = 0; q < n_bkts; ++q) { bkt_start[q] = -1; bkt_last[q] = -2; }

    /* First pass counts canonical dyadic links per tree node; store (q, l, r) spans in a buffer */
    size_t span_cap = (size_t)(n_bkts > 0 ? n_bkts * 2 : 16);
    int32_t *span_q = (int32_t*)malloc(span_cap * sizeof(int32_t));
    int32_t *span_l = (int32_t*)malloc(span_cap * sizeof(int32_t));
    int32_t *span_r = (int32_t*)malloc(span_cap * sizeof(int32_t));
    size_t n_spans = 0;

    #define EMIT_SPAN(_q, _l, _r) do { \
        if (n_spans == span_cap) { \
            span_cap *= 2; \
            span_q = (int32_t*)realloc(span_q, span_cap * sizeof(int32_t)); \
            span_l = (int32_t*)realloc(span_l, span_cap * sizeof(int32_t)); \
            span_r = (int32_t*)realloc(span_r, span_cap * sizeof(int32_t)); \
        } \
        span_q[n_spans] = (_q); span_l[n_spans] = (_l); span_r[n_spans] = (_r); n_spans++; \
        int _a = (_l) + S, _b = (_r) + S; \
        while (_a <= _b) { \
            if (_a & 1) node_cnts[_a++]++; \
            if (!(_b & 1)) node_cnts[_b--]++; \
            _a >>= 1; _b >>= 1; \
        } \
    } while (0)

    if (tot_pkts > 0) {
        for (int r = 0; r < n_runs; ++r) {
            int u = run_rep_u[r];
            i64 off = unit_bkt_offs[u], cnt = unit_bkt_cnts[u];
            for (i64 k = 0; k < cnt; ++k) {
                int q = (int)link_bkt_idx[off + k];
                if (bkt_last[q] == r - 1) {
                    bkt_last[q] = r;
                } else {
                    if (bkt_start[q] >= 0) EMIT_SPAN(q, bkt_start[q], bkt_last[q]);
                    bkt_start[q] = r;
                    bkt_last[q] = r;
                }
            }
        }
        for (int q = 0; q < n_bkts; ++q) {
            if (bkt_start[q] >= 0) EMIT_SPAN(q, bkt_start[q], bkt_last[q]);
        }
    }
    #undef EMIT_SPAN

    int32_t *node_offs = (int32_t*)malloc((size_t)n_nodes * sizeof(int32_t));
    int32_t *node_cur  = (int32_t*)malloc((size_t)n_nodes * sizeof(int32_t));
    i64 tot_dlinks = 0;
    for (int v = 0; v < n_nodes; ++v) {
        node_offs[v] = (int32_t)tot_dlinks;
        node_cur[v]  = (int32_t)tot_dlinks;
        tot_dlinks  += node_cnts[v];
    }
    int32_t *link_bkts = (int32_t*)malloc((size_t)(tot_dlinks > 0 ? tot_dlinks : 1) * sizeof(int32_t));
    for (size_t s = 0; s < n_spans; ++s) {
        int q = span_q[s], a = span_l[s] + S, b = span_r[s] + S;
        while (a <= b) {
            if (a & 1) { link_bkts[node_cur[a]++] = q; a++; }
            if (!(b & 1)) { link_bkts[node_cur[b]++] = q; b--; }
            a >>= 1; b >>= 1;
        }
    }

    free(bkt_start); free(bkt_last); free(span_q); free(span_l); free(span_r); free(node_cur);

    /* 3. Per-event O(log M) coordinate-compressed leaf assignment (`4 B/event`) */
    int32_t *pkt_leaf = (int32_t*)malloc((size_t)(tot_pkts > 0 ? tot_pkts : 1) * sizeof(int32_t));
    for (i64 p = 0; p < tot_pkts; ++p) {
        int lo = 0, hi = n_runs - 1;
        while (lo < hi) {
            int mid = lo + ((hi - lo) >> 1);
            if (run_end_pkt[mid] <= p) lo = mid + 1;
            else hi = mid;
        }
        pkt_leaf[p] = (int32_t)lo;
    }
    free(run_end_pkt); free(run_rep_u);

    DyadicBktFdb *dy = (DyadicBktFdb*)calloc(1, sizeof(DyadicBktFdb));
    dy->n_pkts = tot_pkts;
    dy->n_runs = n_runs;
    dy->tree_cap = S;
    dy->n_bkts = n_bkts;
    dy->n_dyadic_links = tot_dlinks;
    dy->n_logs = tot_logs;
    dy->pkt_leaf = pkt_leaf;
    dy->node_offs = node_offs;
    dy->node_cnts = node_cnts;
    dy->link_bkts = link_bkts;

    size_t nb = n_bkts > 0 ? (size_t)n_bkts : 1u;
    size_t ng = tot_logs > 0 ? (size_t)tot_logs : 1u;
    dy->bkt_offs = (i64*)malloc(nb * sizeof(i64));
    dy->bkt_cnts = (i64*)malloc(nb * sizeof(i64));
    dy->bkt_lids = (i64*)malloc(ng * sizeof(i64));
    if (n_bkts > 0) {
        memcpy(dy->bkt_offs, bkt_offs, nb * sizeof(i64));
        memcpy(dy->bkt_cnts, bkt_cnts, nb * sizeof(i64));
    }
    if (tot_logs > 0) memcpy(dy->bkt_lids, bkt_lids, ng * sizeof(i64));

    dy->tree_w    = (i64*)calloc((size_t)n_nodes, sizeof(i64));
    dy->tree_w_q5 = (i64*)calloc((size_t)n_nodes, sizeof(i64));
    dy->leaf_deg  = (i64*)calloc((size_t)n_nodes, sizeof(i64));
    dy->bkt_w     = (i64*)calloc(nb, sizeof(i64));
    dy->bkt_w_q5  = (i64*)calloc(nb, sizeof(i64));

    /* Live structural bytes: 4 B/event + 8 B/tree_node (off+cnt) + 4 B/dyadic_link */
    dy->struct_ram_bytes = tot_pkts * 4 + (i64)n_nodes * 8 + tot_dlinks * 4;
    dy->ram_bytes = dy->struct_ram_bytes + (i64)n_bkts * 16 + tot_logs * 8;
    return dy;
}

int dyadic_fdb_query(
    void *vp, const int8_t *pkt_keep,
    int n_filter, const i64 *filter_lids,
    int n_dim, const i64 *dim_lids, const int32_t *dim_sev, const i64 *dim_wval,
    int32_t min_sev, i64 min_cnt,
    int op_mask, i64 *out_flat_lids, i64 *out_flat_weights, DyadicAnalyticsOut *out
) {
    DyadicBktFdb *dy = (DyadicBktFdb*)vp;
    memset(out, 0, sizeof(*out));
    if (!dy) return -1;

    int S = dy->tree_cap;
    int n_nodes = 2 * S;
    out->ram_bytes = dy->ram_bytes;
    out->struct_ram_bytes = dy->struct_ram_bytes;
    out->n_struct_links = dy->n_pkts + dy->n_dyadic_links;
    out->n_groups_or_runs = dy->n_runs;

    memset(dy->tree_w, 0, (size_t)n_nodes * sizeof(i64));
    if (op_mask & 16) memset(dy->tree_w_q5, 0, (size_t)n_nodes * sizeof(i64));
    if (dy->n_bkts > 0) {
        memset(dy->bkt_w, 0, (size_t)dy->n_bkts * sizeof(i64));
        if (op_mask & 16) memset(dy->bkt_w_q5, 0, (size_t)dy->n_bkts * sizeof(i64));
    }

    /* Root-to-leaf degree pushdown in O(tree + dyadic_links) when Q1 is active */
    if (op_mask & 1) {
        dy->leaf_deg[0] = 0;
        for (int v = 1; v < n_nodes; ++v) {
            i64 d = (v > 1) ? dy->leaf_deg[v >> 1] : 0;
            int32_t off = dy->node_offs[v], cnt = dy->node_cnts[v];
            for (int32_t k = 0; k < cnt; ++k) d += dy->bkt_cnts[dy->link_bkts[off + k]];
            dy->leaf_deg[v] = d;
        }
    }

    /* Event -> elementary leaf accumulation */
    i64 total_e = 0, max_deg = 0;
    const int32_t *pleaf = dy->pkt_leaf;
    i64 *tw = dy->tree_w;
    i64 *tw5 = dy->tree_w_q5;
    const i64 *ldeg = dy->leaf_deg + S;
    int need_q1 = (op_mask & 1) != 0;
    int need_q5 = (op_mask & 16) != 0;

    for (i64 p = 0; p < dy->n_pkts; ++p) {
        int r = pleaf[p];
        tw[S + r] += 1;
        if (need_q5 && (!pkt_keep || pkt_keep[p] != 0)) tw5[S + r] += 1;
        if (need_q1) {
            i64 d = ldeg[r];
            total_e += d;
            if (d > max_deg) max_deg = d;
        }
    }
    if (need_q1) {
        out->total_edges = total_e;
        out->max_unit_degree = max_deg;
    }

    /* Leaf -> root upward dyadic aggregation in O(S) */
    for (int v = S - 1; v >= 1; --v) {
        tw[v] = tw[v << 1] + tw[(v << 1) | 1];
    }
    if (need_q5) {
        for (int v = S - 1; v >= 1; --v) {
            tw5[v] = tw5[v << 1] + tw5[(v << 1) | 1];
        }
    }

    /* Dyadic node -> bucket scatter in O(dyadic_links) */
    for (int v = 1; v < n_nodes; ++v) {
        i64 w = tw[v];
        i64 w5 = need_q5 ? tw5[v] : 0;
        if (w <= 0 && w5 <= 0) continue;
        int32_t off = dy->node_offs[v], cnt = dy->node_cnts[v];
        for (int32_t k = 0; k < cnt; ++k) {
            int q = dy->link_bkts[off + k];
            dy->bkt_w[q] += w;
            if (need_q5) dy->bkt_w_q5[q] += w5;
        }
    }

    finish_bucket_queries(
        dy->n_bkts, dy->bkt_offs, dy->bkt_cnts, dy->bkt_lids, dy->bkt_w, dy->bkt_w_q5,
        n_filter, filter_lids, n_dim, dim_lids, dim_sev, dim_wval, min_sev, min_cnt,
        op_mask, out_flat_lids, out_flat_weights, out
    );
    return 0;
}

static int cmp_i64_asc(const void *a, const void *b) {
    i64 va = *(const i64*)a, vb = *(const i64*)b;
    return (va > vb) - (va < vb);
}

i64 dyadic_fdb_bench_ns(
    void *vp, const int8_t *pkt_keep,
    int n_filter, const i64 *filter_lids,
    int n_dim, const i64 *dim_lids, const int32_t *dim_sev, const i64 *dim_wval,
    int32_t min_sev, i64 min_cnt,
    int op_mask, i64 *out_flat_lids, i64 *out_flat_weights,
    int n_reps, DyadicAnalyticsOut *last_out
) {
    if (n_reps <= 0) n_reps = 1;
    /* 2 warmups */
    for (int w = 0; w < 2; ++w) {
        dyadic_fdb_query(vp, pkt_keep, n_filter, filter_lids, n_dim, dim_lids, dim_sev, dim_wval,
                         min_sev, min_cnt, op_mask, out_flat_lids, out_flat_weights, last_out);
    }
    i64 *samples = (i64*)malloc((size_t)n_reps * sizeof(i64));
    for (int r = 0; r < n_reps; ++r) {
        i64 t0 = mono_ns();
        dyadic_fdb_query(vp, pkt_keep, n_filter, filter_lids, n_dim, dim_lids, dim_sev, dim_wval,
                         min_sev, min_cnt, op_mask, out_flat_lids, out_flat_weights, last_out);
        samples[r] = mono_ns() - t0;
    }
    qsort(samples, (size_t)n_reps, sizeof(i64), cmp_i64_asc);
    i64 med = samples[n_reps / 2];
    free(samples);
    return med;
}

/*
 * Block-Dyadic Hybrid Factorization (`Block + dyadic`):
 *   Composes pre-decode directory block certification (collapsing N_c events into
 *   U << N_c weight-w_u certified block/slot sources WITHOUT reading interior
 *   event timestamps) with canonical dyadic segment-tree window routing (compressing
 *   dense bucket fanout into O(K log M) 4-byte dyadic links).
 *   Live structural RAM charges every byte:
 *     unit_w + unit_leaf : 8 B/unit (4 B weight + 4 B leaf index)
 *     tree node headers  : 8 B/dyadic node (2*S nodes)
 *     dyadic links       : 4 B/dyadic link
 */
typedef struct {
    int n_units;
    i64 n_pkts;
    int n_runs;
    int tree_cap;
    int n_bkts;
    i64 n_dyadic_links;
    i64 n_logs;
    int32_t *unit_w;
    int32_t *unit_leaf;
    int32_t *node_offs;
    int32_t *node_cnts;
    int32_t *link_bkts;
    i64 *bkt_offs;
    i64 *bkt_cnts;
    i64 *bkt_lids;
    i64 *tree_w;
    i64 *tree_w_q5;
    i64 *leaf_deg;
    i64 *bkt_w;
    i64 *bkt_w_q5;
    i64 struct_ram_bytes;
    i64 ram_bytes;
} BlockDyadicFdb;

void block_dyadic_free(void *vp) {
    BlockDyadicFdb *bd = (BlockDyadicFdb*)vp;
    if (!bd) return;
    free(bd->unit_w);
    free(bd->unit_leaf);
    free(bd->node_offs);
    free(bd->node_cnts);
    free(bd->link_bkts);
    free(bd->bkt_offs);
    free(bd->bkt_cnts);
    free(bd->bkt_lids);
    free(bd->tree_w);
    free(bd->tree_w_q5);
    free(bd->leaf_deg);
    free(bd->bkt_w);
    free(bd->bkt_w_q5);
    free(bd);
}

void *block_dyadic_build(
    int n_units, const i64 *unit_counts,
    const i64 *unit_bkt_offs, const i64 *unit_bkt_cnts, const i64 *link_bkt_idx,
    int n_bkts, const i64 *bkt_offs, const i64 *bkt_cnts, const i64 *bkt_lids
) {
    if (n_units < 0 || n_bkts < 0) return NULL;

    i64 tot_pkts = 0, tot_logs = 0;
    for (int u = 0; u < n_units; ++u) {
        if (unit_counts[u] > 0) tot_pkts += unit_counts[u];
    }
    for (int q = 0; q < n_bkts; ++q) tot_logs += bkt_cnts[q];

    size_t nu = n_units > 0 ? (size_t)n_units : 1u;
    int32_t *unit_w    = (int32_t*)malloc(nu * sizeof(int32_t));
    int32_t *unit_leaf = (int32_t*)malloc(nu * sizeof(int32_t));
    int *run_rep_u     = (int*)malloc(nu * sizeof(int));
    if (!unit_w || !unit_leaf || !run_rep_u) {
        free(unit_w); free(unit_leaf); free(run_rep_u);
        return NULL;
    }

    int n_runs = 0;
    int prev_u = -1;
    for (int u = 0; u < n_units; ++u) {
        i64 uc = unit_counts[u];
        if (uc <= 0) {
            unit_w[u] = 0;
            unit_leaf[u] = 0;
            continue;
        }
        unit_w[u] = (int32_t)uc;
        if (prev_u >= 0 && same_bkt_set(
                unit_bkt_offs[prev_u], unit_bkt_cnts[prev_u],
                unit_bkt_offs[u], unit_bkt_cnts[u], link_bkt_idx)) {
            unit_leaf[u] = (int32_t)(n_runs - 1);
        } else {
            run_rep_u[n_runs] = u;
            unit_leaf[u] = (int32_t)n_runs;
            n_runs++;
            prev_u = u;
        }
    }
    if (n_runs == 0) n_runs = 1;

    int S = 1;
    while (S < n_runs) S <<= 1;
    int n_nodes = 2 * S;

    int *bkt_start = (int*)malloc((size_t)(n_bkts > 0 ? n_bkts : 1) * sizeof(int));
    int *bkt_last  = (int*)malloc((size_t)(n_bkts > 0 ? n_bkts : 1) * sizeof(int));
    int32_t *node_cnts = (int32_t*)calloc((size_t)n_nodes, sizeof(int32_t));
    if (!bkt_start || !bkt_last || !node_cnts) {
        free(unit_w); free(unit_leaf); free(run_rep_u);
        free(bkt_start); free(bkt_last); free(node_cnts);
        return NULL;
    }
    for (int q = 0; q < n_bkts; ++q) { bkt_start[q] = -1; bkt_last[q] = -2; }

    size_t span_cap = (size_t)(n_bkts > 0 ? n_bkts * 2 : 16);
    int32_t *span_q = (int32_t*)malloc(span_cap * sizeof(int32_t));
    int32_t *span_l = (int32_t*)malloc(span_cap * sizeof(int32_t));
    int32_t *span_r = (int32_t*)malloc(span_cap * sizeof(int32_t));
    size_t n_spans = 0;

    #define EMIT_BD_SPAN(_q, _l, _r) do { \
        if (n_spans == span_cap) { \
            span_cap *= 2; \
            span_q = (int32_t*)realloc(span_q, span_cap * sizeof(int32_t)); \
            span_l = (int32_t*)realloc(span_l, span_cap * sizeof(int32_t)); \
            span_r = (int32_t*)realloc(span_r, span_cap * sizeof(int32_t)); \
        } \
        span_q[n_spans] = (_q); span_l[n_spans] = (_l); span_r[n_spans] = (_r); n_spans++; \
        int _a = (_l) + S, _b = (_r) + S; \
        while (_a <= _b) { \
            if (_a & 1) node_cnts[_a++]++; \
            if (!(_b & 1)) node_cnts[_b--]++; \
            _a >>= 1; _b >>= 1; \
        } \
    } while (0)

    if (tot_pkts > 0) {
        for (int r = 0; r < n_runs; ++r) {
            int u = run_rep_u[r];
            i64 off = unit_bkt_offs[u], cnt = unit_bkt_cnts[u];
            for (i64 k = 0; k < cnt; ++k) {
                int q = (int)link_bkt_idx[off + k];
                if (bkt_last[q] == r - 1) {
                    bkt_last[q] = r;
                } else {
                    if (bkt_start[q] >= 0) EMIT_BD_SPAN(q, bkt_start[q], bkt_last[q]);
                    bkt_start[q] = r;
                    bkt_last[q] = r;
                }
            }
        }
        for (int q = 0; q < n_bkts; ++q) {
            if (bkt_start[q] >= 0) EMIT_BD_SPAN(q, bkt_start[q], bkt_last[q]);
        }
    }
    #undef EMIT_BD_SPAN

    int32_t *node_offs = (int32_t*)malloc((size_t)n_nodes * sizeof(int32_t));
    int32_t *node_cur  = (int32_t*)malloc((size_t)n_nodes * sizeof(int32_t));
    i64 tot_dlinks = 0;
    for (int v = 0; v < n_nodes; ++v) {
        node_offs[v] = (int32_t)tot_dlinks;
        node_cur[v]  = (int32_t)tot_dlinks;
        tot_dlinks  += node_cnts[v];
    }
    int32_t *link_bkts = (int32_t*)malloc((size_t)(tot_dlinks > 0 ? tot_dlinks : 1) * sizeof(int32_t));
    for (size_t s = 0; s < n_spans; ++s) {
        int q = span_q[s], a = span_l[s] + S, b = span_r[s] + S;
        while (a <= b) {
            if (a & 1) { link_bkts[node_cur[a]++] = q; a++; }
            if (!(b & 1)) { link_bkts[node_cur[b]++] = q; b--; }
            a >>= 1; b >>= 1;
        }
    }
    free(run_rep_u); free(bkt_start); free(bkt_last);
    free(span_q); free(span_l); free(span_r); free(node_cur);

    BlockDyadicFdb *bd = (BlockDyadicFdb*)calloc(1, sizeof(BlockDyadicFdb));
    bd->n_units = n_units;
    bd->n_pkts = tot_pkts;
    bd->n_runs = n_runs;
    bd->tree_cap = S;
    bd->n_bkts = n_bkts;
    bd->n_dyadic_links = tot_dlinks;
    bd->n_logs = tot_logs;
    bd->unit_w = unit_w;
    bd->unit_leaf = unit_leaf;
    bd->node_offs = node_offs;
    bd->node_cnts = node_cnts;
    bd->link_bkts = link_bkts;

    size_t nb = n_bkts > 0 ? (size_t)n_bkts : 1u;
    size_t ng = tot_logs > 0 ? (size_t)tot_logs : 1u;
    bd->bkt_offs = (i64*)malloc(nb * sizeof(i64));
    bd->bkt_cnts = (i64*)malloc(nb * sizeof(i64));
    bd->bkt_lids = (i64*)malloc(ng * sizeof(i64));
    if (n_bkts > 0) {
        memcpy(bd->bkt_offs, bkt_offs, nb * sizeof(i64));
        memcpy(bd->bkt_cnts, bkt_cnts, nb * sizeof(i64));
    }
    if (tot_logs > 0) memcpy(bd->bkt_lids, bkt_lids, ng * sizeof(i64));

    bd->tree_w    = (i64*)calloc((size_t)n_nodes, sizeof(i64));
    bd->tree_w_q5 = (i64*)calloc((size_t)n_nodes, sizeof(i64));
    bd->leaf_deg  = (i64*)calloc((size_t)n_nodes, sizeof(i64));
    bd->bkt_w     = (i64*)calloc(nb, sizeof(i64));
    bd->bkt_w_q5  = (i64*)calloc(nb, sizeof(i64));

    bd->struct_ram_bytes = (i64)n_units * 8 + (i64)n_nodes * 8 + tot_dlinks * 4;
    bd->ram_bytes = bd->struct_ram_bytes + (i64)n_bkts * 16 + tot_logs * 8;
    return bd;
}

int block_dyadic_query(
    void *vp, const int32_t *unit_keep,
    int n_filter, const i64 *filter_lids,
    int n_dim, const i64 *dim_lids, const int32_t *dim_sev, const i64 *dim_wval,
    int32_t min_sev, i64 min_cnt,
    int op_mask, i64 *out_flat_lids, i64 *out_flat_weights, DyadicAnalyticsOut *out
) {
    BlockDyadicFdb *bd = (BlockDyadicFdb*)vp;
    memset(out, 0, sizeof(*out));
    if (!bd) return -1;

    int S = bd->tree_cap;
    int n_nodes = 2 * S;
    out->ram_bytes = bd->ram_bytes;
    out->struct_ram_bytes = bd->struct_ram_bytes;
    out->n_struct_links = (i64)bd->n_units + bd->n_dyadic_links;
    out->n_groups_or_runs = bd->n_runs;

    memset(bd->tree_w, 0, (size_t)n_nodes * sizeof(i64));
    if (op_mask & 16) memset(bd->tree_w_q5, 0, (size_t)n_nodes * sizeof(i64));
    if (bd->n_bkts > 0) {
        memset(bd->bkt_w, 0, (size_t)bd->n_bkts * sizeof(i64));
        if (op_mask & 16) memset(bd->bkt_w_q5, 0, (size_t)bd->n_bkts * sizeof(i64));
    }

    if (op_mask & 1) {
        bd->leaf_deg[0] = 0;
        for (int v = 1; v < n_nodes; ++v) {
            i64 d = (v > 1) ? bd->leaf_deg[v >> 1] : 0;
            int32_t off = bd->node_offs[v], cnt = bd->node_cnts[v];
            for (int32_t k = 0; k < cnt; ++k) d += bd->bkt_cnts[bd->link_bkts[off + k]];
            bd->leaf_deg[v] = d;
        }
    }

    i64 total_e = 0, max_deg = 0;
    const int32_t *uw = bd->unit_w;
    const int32_t *uleaf = bd->unit_leaf;
    i64 *tw = bd->tree_w;
    i64 *tw5 = bd->tree_w_q5;
    const i64 *ldeg = bd->leaf_deg + S;
    int need_q1 = (op_mask & 1) != 0;
    int need_q5 = (op_mask & 16) != 0;

    for (int u = 0; u < bd->n_units; ++u) {
        int32_t w = uw[u];
        if (w <= 0) continue;
        int r = uleaf[u];
        tw[S + r] += w;
        if (need_q5 && (!unit_keep || unit_keep[u] != 0)) tw5[S + r] += w;
        if (need_q1) {
            i64 d = ldeg[r];
            total_e += (i64)w * d;
            if (d > max_deg) max_deg = d;
        }
    }
    if (need_q1) {
        out->total_edges = total_e;
        out->max_unit_degree = max_deg;
    }

    for (int v = S - 1; v >= 1; --v) {
        tw[v] = tw[v << 1] + tw[(v << 1) | 1];
    }
    if (need_q5) {
        for (int v = S - 1; v >= 1; --v) {
            tw5[v] = tw5[v << 1] + tw5[(v << 1) | 1];
        }
    }

    for (int v = 1; v < n_nodes; ++v) {
        i64 w = tw[v];
        i64 w5 = need_q5 ? tw5[v] : 0;
        if (w <= 0 && w5 <= 0) continue;
        int32_t off = bd->node_offs[v], cnt = bd->node_cnts[v];
        for (int32_t k = 0; k < cnt; ++k) {
            int q = bd->link_bkts[off + k];
            bd->bkt_w[q] += w;
            if (need_q5) bd->bkt_w_q5[q] += w5;
        }
    }

    finish_bucket_queries(
        bd->n_bkts, bd->bkt_offs, bd->bkt_cnts, bd->bkt_lids, bd->bkt_w, bd->bkt_w_q5,
        n_filter, filter_lids, n_dim, dim_lids, dim_sev, dim_wval, min_sev, min_cnt,
        op_mask, out_flat_lids, out_flat_weights, out
    );
    return 0;
}

i64 block_dyadic_bench_ns(
    void *vp, const int32_t *unit_keep,
    int n_filter, const i64 *filter_lids,
    int n_dim, const i64 *dim_lids, const int32_t *dim_sev, const i64 *dim_wval,
    int32_t min_sev, i64 min_cnt,
    int op_mask, i64 *out_flat_lids, i64 *out_flat_weights,
    int n_reps, DyadicAnalyticsOut *last_out
) {
    if (n_reps <= 0) n_reps = 1;
    for (int w = 0; w < 2; ++w) {
        block_dyadic_query(vp, unit_keep, n_filter, filter_lids, n_dim, dim_lids, dim_sev, dim_wval,
                           min_sev, min_cnt, op_mask, out_flat_lids, out_flat_weights, last_out);
    }
    i64 *samples = (i64*)malloc((size_t)n_reps * sizeof(i64));
    for (int r = 0; r < n_reps; ++r) {
        i64 t0 = mono_ns();
        block_dyadic_query(vp, unit_keep, n_filter, filter_lids, n_dim, dim_lids, dim_sev, dim_wval,
                           min_sev, min_cnt, op_mask, out_flat_lids, out_flat_weights, last_out);
        samples[r] = mono_ns() - t0;
    }
    qsort(samples, (size_t)n_reps, sizeof(i64), cmp_i64_asc);
    i64 med = samples[n_reps / 2];
    free(samples);
    return med;
}
