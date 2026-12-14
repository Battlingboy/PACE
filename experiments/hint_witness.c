/*
 * hint_witness.c — Authentic C11 In-Memory HINT^m (Hierarchical Interval Index,
 * Christodoulou et al., SIGMOD 2022 / VLDBJ 2024) baseline for two-hop temporal
 * witness queries (P1 canonical, P2/C2 canonical+group intersections, and
 * set-valued complete feasible-parent sets).
 *
 * Compiled with: gcc -O3 -std=c11 -Wall -Wextra -shared -fPIC hint_witness.c -o hint_witness.so
 */

#define _GNU_SOURCE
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

typedef struct {
    i64 s;
    i64 e;
    i64 id;
    int port; /* -1 for wildcard NULL port */
} HintInterval;

static int cmp_int_by_s(const void *a, const void *b) {
    const HintInterval *ia = (const HintInterval*)a;
    const HintInterval *ib = (const HintInterval*)b;
    if (ia->s != ib->s) return (ia->s > ib->s) - (ia->s < ib->s);
    return (ia->id > ib->id) - (ia->id < ib->id);
}

static int cmp_int_by_e_desc(const void *a, const void *b) {
    const HintInterval *ia = (const HintInterval*)a;
    const HintInterval *ib = (const HintInterval*)b;
    if (ia->e != ib->e) return (ib->e > ia->e) - (ib->e < ia->e);
    return (ia->id > ib->id) - (ia->id < ib->id);
}

/* One level l in [0..m] of HINT^m with CSR-packed divisions + next-nonempty jump table */
typedef struct {
    int n_parts;
    int *oin_off;
    int *oaft_off;
    int *rin_off;
    int *next_nonempty; /* Jump pointer skipping empty interior partitions (SIGMOD'22 Sec 3.3) */
    HintInterval *oin_data;
    HintInterval *oaft_data;
    HintInterval *rin_data;
    size_t bytes_used;
} HintLevel;

typedef struct {
    int m_bits;
    int n_intervals;
    i64 t_min;
    i64 t_max;
    u64 step;
    HintLevel levels[17]; /* m_bits <= 16 */
    size_t bytes_used;
} HintTree;

static inline int hint_grid_coord(const HintTree *ht, i128 t) {
    if (ht->n_intervals == 0 || ht->m_bits == 0) return 0;
    if (t <= (i128)ht->t_min) return 0;
    int max_c = (1 << ht->m_bits) - 1;
    if (t >= (i128)ht->t_max) return max_c;
    u64 diff = (u64)(t - (i128)ht->t_min);
    u64 c = diff / ht->step;
    return (c > (u64)max_c) ? max_c : (int)c;
}

static void hint_tree_free(HintTree *ht) {
    if (!ht) return;
    for (int l = 0; l <= ht->m_bits; ++l) {
        free(ht->levels[l].oin_off);
        free(ht->levels[l].oaft_off);
        free(ht->levels[l].rin_off);
        free(ht->levels[l].next_nonempty);
        free(ht->levels[l].oin_data);
        free(ht->levels[l].oaft_data);
        free(ht->levels[l].rin_data);
    }
    memset(ht, 0, sizeof(HintTree));
}

static void hint_tree_build(HintTree *ht, const HintInterval *items, int n, int m_bits) {
    memset(ht, 0, sizeof(HintTree));
    ht->n_intervals = n;
    if (n <= 0) return;
    if (m_bits < 4) m_bits = 4;
    if (m_bits > 14) m_bits = 14;
    ht->m_bits = m_bits;

    i64 tmin = items[0].s, tmax = items[0].e;
    for (int i = 1; i < n; ++i) {
        if (items[i].s < tmin) tmin = items[i].s;
        if (items[i].e > tmax) tmax = items[i].e;
    }
    ht->t_min = tmin;
    ht->t_max = tmax;
    u64 span = (u64)((i128)tmax - (i128)tmin);
    u64 n_leaves = 1ULL << m_bits;
    ht->step = (span / n_leaves) + 1ULL;

    /* Pass 1: compute level & partition counts */
    int *item_lvl = (int*)malloc((size_t)n * sizeof(int));
    int *item_pa  = (int*)malloc((size_t)n * sizeof(int));
    int *item_pb  = (int*)malloc((size_t)n * sizeof(int));

    for (int l = 0; l <= m_bits; ++l) {
        int np = 1 << (m_bits - l);
        ht->levels[l].n_parts = np;
        ht->levels[l].oin_off  = (int*)calloc((size_t)(np + 1), sizeof(int));
        ht->levels[l].oaft_off = (int*)calloc((size_t)(np + 1), sizeof(int));
        ht->levels[l].rin_off  = (int*)calloc((size_t)(np + 1), sizeof(int));
        ht->levels[l].next_nonempty = (int*)malloc((size_t)(np + 1) * sizeof(int));
        ht->levels[l].bytes_used = (size_t)(np + 1) * 4 * sizeof(int);
    }

    for (int i = 0; i < n; ++i) {
        int a = hint_grid_coord(ht, (i128)items[i].s);
        int b = hint_grid_coord(ht, (i128)items[i].e);
        if (b < a) b = a;
        int l = 0;
        while (l < m_bits && ((b >> l) - (a >> l)) > 1) l++;
        int pa = a >> l;
        int pb = b >> l;
        item_lvl[i] = l;
        item_pa[i] = pa;
        item_pb[i] = pb;
        if (pa == pb) {
            ht->levels[l].oin_off[pa + 1]++;
        } else {
            ht->levels[l].oaft_off[pa + 1]++;
            ht->levels[l].rin_off[pb + 1]++;
        }
    }

    int **oin_cur  = (int**)malloc((size_t)(m_bits + 1) * sizeof(int*));
    int **oaft_cur = (int**)malloc((size_t)(m_bits + 1) * sizeof(int*));
    int **rin_cur  = (int**)malloc((size_t)(m_bits + 1) * sizeof(int*));

    for (int l = 0; l <= m_bits; ++l) {
        HintLevel *lv = &ht->levels[l];
        int np = lv->n_parts;
        for (int p = 0; p < np; ++p) {
            lv->oin_off[p + 1]  += lv->oin_off[p];
            lv->oaft_off[p + 1] += lv->oaft_off[p];
            lv->rin_off[p + 1]  += lv->rin_off[p];
        }
        int tot_oin  = lv->oin_off[np];
        int tot_oaft = lv->oaft_off[np];
        int tot_rin  = lv->rin_off[np];
        lv->oin_data  = tot_oin  > 0 ? (HintInterval*)malloc((size_t)tot_oin  * sizeof(HintInterval)) : NULL;
        lv->oaft_data = tot_oaft > 0 ? (HintInterval*)malloc((size_t)tot_oaft * sizeof(HintInterval)) : NULL;
        lv->rin_data  = tot_rin  > 0 ? (HintInterval*)malloc((size_t)tot_rin  * sizeof(HintInterval)) : NULL;
        lv->bytes_used += (size_t)(tot_oin + tot_oaft + tot_rin) * sizeof(HintInterval);
        ht->bytes_used += lv->bytes_used;

        oin_cur[l]  = (int*)malloc((size_t)np * sizeof(int));
        oaft_cur[l] = (int*)malloc((size_t)np * sizeof(int));
        rin_cur[l]  = (int*)malloc((size_t)np * sizeof(int));
        memcpy(oin_cur[l],  lv->oin_off,  (size_t)np * sizeof(int));
        memcpy(oaft_cur[l], lv->oaft_off, (size_t)np * sizeof(int));
        memcpy(rin_cur[l],  lv->rin_off,  (size_t)np * sizeof(int));

        /* Build next_nonempty jump table for interior (O_in U O_aft) skip */
        int nxt = np;
        lv->next_nonempty[np] = np;
        for (int p = np - 1; p >= 0; --p) {
            int has_orig = (lv->oin_off[p + 1] > lv->oin_off[p]) || (lv->oaft_off[p + 1] > lv->oaft_off[p]);
            if (has_orig) nxt = p;
            lv->next_nonempty[p] = nxt;
        }
    }

    /* Pass 2: scatter intervals and endpoint-sort each subdivision */
    for (int i = 0; i < n; ++i) {
        int l = item_lvl[i], pa = item_pa[i], pb = item_pb[i];
        HintLevel *lv = &ht->levels[l];
        if (pa == pb) {
            lv->oin_data[oin_cur[l][pa]++] = items[i];
        } else {
            lv->oaft_data[oaft_cur[l][pa]++] = items[i];
            lv->rin_data[rin_cur[l][pb]++]   = items[i];
        }
    }

    for (int l = 0; l <= m_bits; ++l) {
        HintLevel *lv = &ht->levels[l];
        for (int p = 0; p < lv->n_parts; ++p) {
            int c1 = lv->oin_off[p + 1] - lv->oin_off[p];
            if (c1 > 1) qsort(lv->oin_data + lv->oin_off[p], (size_t)c1, sizeof(HintInterval), cmp_int_by_s);
            int c2 = lv->oaft_off[p + 1] - lv->oaft_off[p];
            if (c2 > 1) qsort(lv->oaft_data + lv->oaft_off[p], (size_t)c2, sizeof(HintInterval), cmp_int_by_s);
            int c3 = lv->rin_off[p + 1] - lv->rin_off[p];
            if (c3 > 1) qsort(lv->rin_data + lv->rin_off[p], (size_t)c3, sizeof(HintInterval), cmp_int_by_e_desc);
        }
        free(oin_cur[l]);
        free(oaft_cur[l]);
        free(rin_cur[l]);
    }
    free(oin_cur); free(oaft_cur); free(rin_cur);
    free(item_lvl); free(item_pa); free(item_pb);
}

/* Query HINT^m for all intervals overlapping [qs, qe], appending to out buffer */
static int hint_tree_overlap(const HintTree *ht, i128 qs, i128 qe,
                             HintInterval **out_buf, int *out_cap, int out_len) {
    if (ht->n_intervals == 0 || qs > qe) return out_len;
    if (qe < (i128)ht->t_min || qs > (i128)ht->t_max) return out_len;

    int qa = hint_grid_coord(ht, qs);
    int qb = hint_grid_coord(ht, qe);

    #define EMIT_HINT(_it) do { \
        if (out_len == *out_cap) { \
            *out_cap *= 2; \
            *out_buf = (HintInterval*)realloc(*out_buf, (size_t)(*out_cap) * sizeof(HintInterval)); \
        } \
        (*out_buf)[out_len++] = (_it); \
    } while (0)

    for (int l = 0; l <= ht->m_bits; ++l) {
        const HintLevel *lv = &ht->levels[l];
        int a = qa >> l;
        int b = qb >> l;
        if (a == b) {
            for (int k = lv->oin_off[a], kend = lv->oin_off[a + 1]; k < kend; ++k) {
                const HintInterval *it = &lv->oin_data[k];
                if ((i128)it->s > qe) break;
                if ((i128)it->e >= qs) EMIT_HINT(*it);
            }
            for (int k = lv->oaft_off[a], kend = lv->oaft_off[a + 1]; k < kend; ++k) {
                const HintInterval *it = &lv->oaft_data[k];
                if ((i128)it->s > qe) break;
                EMIT_HINT(*it);
            }
            for (int k = lv->rin_off[a], kend = lv->rin_off[a + 1]; k < kend; ++k) {
                const HintInterval *it = &lv->rin_data[k];
                if ((i128)it->e < qs) break;
                EMIT_HINT(*it);
            }
        } else {
            /* First partition a */
            for (int k = lv->oin_off[a], kend = lv->oin_off[a + 1]; k < kend; ++k) {
                const HintInterval *it = &lv->oin_data[k];
                if ((i128)it->e >= qs) EMIT_HINT(*it);
            }
            for (int k = lv->oaft_off[a], kend = lv->oaft_off[a + 1]; k < kend; ++k) {
                EMIT_HINT(lv->oaft_data[k]); /* Zero comparisons */
            }
            for (int k = lv->rin_off[a], kend = lv->rin_off[a + 1]; k < kend; ++k) {
                const HintInterval *it = &lv->rin_data[k];
                if ((i128)it->e < qs) break;
                EMIT_HINT(*it);
            }
            /* Interior partitions a < p < b: zero comparisons + jump empty partitions */
            int p = lv->next_nonempty[a + 1];
            while (p < b) {
                for (int k = lv->oin_off[p], kend = lv->oin_off[p + 1]; k < kend; ++k) {
                    EMIT_HINT(lv->oin_data[k]);
                }
                for (int k = lv->oaft_off[p], kend = lv->oaft_off[p + 1]; k < kend; ++k) {
                    EMIT_HINT(lv->oaft_data[k]);
                }
                p = lv->next_nonempty[p + 1];
            }
            /* Last partition b */
            for (int k = lv->oin_off[b], kend = lv->oin_off[b + 1]; k < kend; ++k) {
                const HintInterval *it = &lv->oin_data[k];
                if ((i128)it->s > qe) break;
                EMIT_HINT(*it);
            }
            for (int k = lv->oaft_off[b], kend = lv->oaft_off[b + 1]; k < kend; ++k) {
                const HintInterval *it = &lv->oaft_data[k];
                if ((i128)it->s > qe) break;
                EMIT_HINT(*it);
            }
        }
    }
    #undef EMIT_HINT
    return out_len;
}

/* ==================== Witness Engine atop In-Memory HINT^m ==================== */
typedef struct {
    i64 t;
    i64 id;
    int port;
} HintPkt;

static int cmp_hint_pkt(const void *a, const void *b) {
    const HintPkt *pa = (const HintPkt*)a;
    const HintPkt *pb = (const HintPkt*)b;
    if (pa->t != pb->t) return (pa->t > pb->t) - (pa->t < pb->t);
    return (pa->id > pb->id) - (pa->id < pb->id);
}

typedef struct {
    int host_id;
    int peer_id; /* -1 for NULL-peer logs */
    HintTree log_hint;
    int n_pkts;
    HintPkt *pkts; /* Sorted by (t, id) */
} HintPartition;

typedef struct {
    i64 id;
    i64 t;
    int host_id; /* -1 for empty/NULL host */
    int peer_id; /* -1 for NULL alert peer */
} HintAlert;

static int cmp_alert_id(const void *a, const void *b) {
    const HintAlert *aa = (const HintAlert*)a;
    const HintAlert *ab = (const HintAlert*)b;
    return (aa->id > ab->id) - (aa->id < ab->id);
}

typedef struct {
    int n_hosts;
    int n_parts;
    HintPartition *parts;
    int *host_part_off;
    int *host_part_idx;
    int n_alerts;
    HintAlert *alerts;
    size_t total_ram_bytes;
    double build_ms;

    /* Reusable query scratch */
    int scratch_log_cap;
    HintInterval *scratch_logs;
    int out_lids_cap;
    i64 *out_lids;
    int out_edges_cap;
    i64 *out_edges; /* pairs (nid, lid) or quads (nid, lid, flo, fhi) */
    int out_grps_cap;
    i64 *out_grps;  /* quads (lid, glo, ghi, joint_flag) */
} HintWitnessEngine;

typedef struct {
    int status; /* 0=OK, 1=KeyError, 3=EdgeCapExceeded */
    i64 n_lids;
    i64 *lids;
    i64 n_edges;
    i64 *edges;
    i64 n_groups;
    i64 *groups;
    i64 total_set_edges;
} HintQueryOut;

static inline double hint_now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec / 1e6;
}

typedef struct {
    int host_id;
    int peer_id;
    int kind; /* 1=log, 2=pkt */
    i64 id;
    i64 s;
    i64 e;
    int port;
} RawBuildRow;

static int cmp_build_row(const void *a, const void *b) {
    const RawBuildRow *ra = (const RawBuildRow*)a;
    const RawBuildRow *rb = (const RawBuildRow*)b;
    if (ra->host_id != rb->host_id) return ra->host_id - rb->host_id;
    if (ra->peer_id != rb->peer_id) return ra->peer_id - rb->peer_id;
    return ra->kind - rb->kind;
}

HintWitnessEngine* hint_engine_build(
    int n_hosts,
    int n_alerts,
    const i64 *a_ids,
    const i64 *a_ts,
    const int *a_hosts,
    const int *a_peers,
    int n_logs,
    const i64 *l_ids,
    const i64 *l_ss,
    const i64 *l_es,
    const int *l_hosts,
    const int *l_peers,
    const int *l_ports,
    int n_pkts,
    const i64 *p_ids,
    const i64 *p_ts,
    const int *p_hosts,
    const int *p_peers,
    const int *p_ports,
    int m_bits
) {
    double t0 = hint_now_ms();
    HintWitnessEngine *eng = (HintWitnessEngine*)calloc(1, sizeof(HintWitnessEngine));
    eng->n_hosts = n_hosts;
    eng->n_alerts = n_alerts;
    eng->alerts = (HintAlert*)malloc((size_t)(n_alerts > 0 ? n_alerts : 1) * sizeof(HintAlert));
    for (int i = 0; i < n_alerts; ++i) {
        eng->alerts[i].id = a_ids[i];
        eng->alerts[i].t = a_ts[i];
        eng->alerts[i].host_id = a_hosts[i];
        eng->alerts[i].peer_id = a_peers[i];
    }
    if (n_alerts > 1) qsort(eng->alerts, (size_t)n_alerts, sizeof(HintAlert), cmp_alert_id);
    eng->total_ram_bytes += sizeof(HintWitnessEngine) + (size_t)n_alerts * sizeof(HintAlert);

    int n_raw = 0;
    RawBuildRow *raw = (RawBuildRow*)malloc((size_t)(n_logs + n_pkts + 1) * sizeof(RawBuildRow));
    for (int i = 0; i < n_logs; ++i) {
        if (l_hosts[i] < 0) continue;
        raw[n_raw].host_id = l_hosts[i];
        raw[n_raw].peer_id = l_peers[i];
        raw[n_raw].kind = 1;
        raw[n_raw].id = l_ids[i];
        raw[n_raw].s = l_ss[i];
        raw[n_raw].e = l_es[i];
        raw[n_raw].port = l_ports[i];
        n_raw++;
    }
    for (int i = 0; i < n_pkts; ++i) {
        if (p_hosts[i] < 0 || p_peers[i] < 0) continue;
        raw[n_raw].host_id = p_hosts[i];
        raw[n_raw].peer_id = p_peers[i];
        raw[n_raw].kind = 2;
        raw[n_raw].id = p_ids[i];
        raw[n_raw].s = p_ts[i];
        raw[n_raw].e = p_ts[i];
        raw[n_raw].port = p_ports[i];
        n_raw++;
    }
    if (n_raw > 1) qsort(raw, (size_t)n_raw, sizeof(RawBuildRow), cmp_build_row);

    /* Count distinct (host_id, peer_id) partitions */
    int n_parts = 0;
    for (int i = 0; i < n_raw; ++i) {
        if (i == 0 || raw[i].host_id != raw[i - 1].host_id || raw[i].peer_id != raw[i - 1].peer_id) {
            n_parts++;
        }
    }
    eng->n_parts = n_parts;
    eng->parts = (HintPartition*)calloc((size_t)(n_parts > 0 ? n_parts : 1), sizeof(HintPartition));
    eng->total_ram_bytes += (size_t)n_parts * sizeof(HintPartition);

    int pi = 0, idx = 0;
    while (idx < n_raw) {
        int hid = raw[idx].host_id;
        int pid = raw[idx].peer_id;
        int end = idx;
        int cnt_l = 0, cnt_p = 0;
        while (end < n_raw && raw[end].host_id == hid && raw[end].peer_id == pid) {
            if (raw[end].kind == 1) cnt_l++;
            else cnt_p++;
            end++;
        }
        HintPartition *hp = &eng->parts[pi++];
        hp->host_id = hid;
        hp->peer_id = pid;
        if (cnt_l > 0) {
            HintInterval *tmp_l = (HintInterval*)malloc((size_t)cnt_l * sizeof(HintInterval));
            int kl = 0;
            for (int k = idx; k < end; ++k) {
                if (raw[k].kind == 1) {
                    tmp_l[kl].s = raw[k].s;
                    tmp_l[kl].e = raw[k].e;
                    tmp_l[kl].id = raw[k].id;
                    tmp_l[kl].port = raw[k].port;
                    kl++;
                }
            }
            /* Adaptive m_bits for tiny partitions, capped by user m_bits */
            int mb = 4;
            while (mb < m_bits && (1 << mb) < cnt_l * 2) mb++;
            hint_tree_build(&hp->log_hint, tmp_l, cnt_l, mb);
            eng->total_ram_bytes += hp->log_hint.bytes_used;
            free(tmp_l);
        }
        if (cnt_p > 0) {
            hp->n_pkts = cnt_p;
            hp->pkts = (HintPkt*)malloc((size_t)cnt_p * sizeof(HintPkt));
            int kp = 0;
            for (int k = idx; k < end; ++k) {
                if (raw[k].kind == 2) {
                    hp->pkts[kp].t = raw[k].s;
                    hp->pkts[kp].id = raw[k].id;
                    hp->pkts[kp].port = raw[k].port;
                    kp++;
                }
            }
            qsort(hp->pkts, (size_t)cnt_p, sizeof(HintPkt), cmp_hint_pkt);
            eng->total_ram_bytes += (size_t)cnt_p * sizeof(HintPkt);
        }
        idx = end;
    }
    free(raw);

    /* Host -> partition offset index */
    eng->host_part_off = (int*)calloc((size_t)(n_hosts + 2), sizeof(int));
    eng->host_part_idx = (int*)malloc((size_t)(n_parts > 0 ? n_parts : 1) * sizeof(int));
    for (int i = 0; i < n_parts; ++i) {
        if (eng->parts[i].host_id >= 0 && eng->parts[i].host_id < n_hosts) {
            eng->host_part_off[eng->parts[i].host_id + 1]++;
        }
    }
    for (int h = 0; h < n_hosts; ++h) eng->host_part_off[h + 1] += eng->host_part_off[h];
    int *hcur = (int*)malloc((size_t)(n_hosts + 1) * sizeof(int));
    memcpy(hcur, eng->host_part_off, (size_t)(n_hosts + 1) * sizeof(int));
    for (int i = 0; i < n_parts; ++i) {
        int h = eng->parts[i].host_id;
        if (h >= 0 && h < n_hosts) eng->host_part_idx[hcur[h]++] = i;
    }
    free(hcur);
    eng->total_ram_bytes += (size_t)(n_hosts + 2 + n_parts) * sizeof(int);

    eng->scratch_log_cap = 256;
    eng->scratch_logs = (HintInterval*)malloc(256 * sizeof(HintInterval));
    eng->out_lids_cap = 256;
    eng->out_lids = (i64*)malloc(256 * sizeof(i64));
    eng->out_edges_cap = 1024;
    eng->out_edges = (i64*)malloc(1024 * 4 * sizeof(i64));
    eng->out_grps_cap = 256;
    eng->out_grps = (i64*)malloc(256 * 4 * sizeof(i64));

    eng->build_ms = hint_now_ms() - t0;
    return eng;
}

void hint_engine_free(HintWitnessEngine *eng) {
    if (!eng) return;
    for (int i = 0; i < eng->n_parts; ++i) {
        hint_tree_free(&eng->parts[i].log_hint);
        free(eng->parts[i].pkts);
    }
    free(eng->parts);
    free(eng->host_part_off);
    free(eng->host_part_idx);
    free(eng->alerts);
    free(eng->scratch_logs);
    free(eng->out_lids);
    free(eng->out_edges);
    free(eng->out_grps);
    free(eng);
}

size_t hint_engine_ram_bytes(const HintWitnessEngine *eng) {
    return eng ? eng->total_ram_bytes : 0;
}

double hint_engine_build_ms(const HintWitnessEngine *eng) {
    return eng ? eng->build_ms : 0.0;
}

static int cmp_i64_asc(const void *a, const void *b) {
    i64 va = *(const i64*)a, vb = *(const i64*)b;
    return (va > vb) - (va < vb);
}

typedef struct {
    i64 nid;
    i64 lid;
    i64 flo;
    i64 fhi;
} HintEdgeQuad;

static int cmp_edge_quad_nid(const void *a, const void *b) {
    const HintEdgeQuad *ea = (const HintEdgeQuad*)a;
    const HintEdgeQuad *eb = (const HintEdgeQuad*)b;
    if (ea->nid != eb->nid) return (ea->nid > eb->nid) - (ea->nid < eb->nid);
    return (ea->lid > eb->lid) - (ea->lid < eb->lid);
}

typedef struct {
    i64 lid;
    i64 glo;
    i64 ghi;
} HintGrpAcc;

static int cmp_grp_acc(const void *a, const void *b) {
    const HintGrpAcc *ga = (const HintGrpAcc*)a;
    const HintGrpAcc *gb = (const HintGrpAcc*)b;
    return (ga->lid > gb->lid) - (ga->lid < gb->lid);
}

/*
 * mode:
 *   0 = P1 (sorted eligible lids + canonical (nid, lid) pairs)
 *   1 = P2 (sorted lids + canonical (nid, lid, flo, fhi) + C2 groups (lid, glo, ghi, joint))
 *   2 = SET_VALUED (complete feasible (nid, lid) edges via per-packet induced HINT^m probe)
 *   3 = P1+C2_GROUPS (sorted lids + matched packet count + C2 groups without per-packet quad materialization)
 */
int hint_engine_query(
    HintWitnessEngine *eng,
    i64 aid,
    i64 window,
    i64 slack,
    int mode,
    i64 max_set_edges,
    HintQueryOut *out
) {
    memset(out, 0, sizeof(HintQueryOut));
    if (!eng) { out->status = -1; return -1; }

    /* Binary search alert */
    int lo = 0, hi = eng->n_alerts - 1, aidx = -1;
    while (lo <= hi) {
        int mid = lo + ((hi - lo) >> 1);
        if (eng->alerts[mid].id == aid) { aidx = mid; break; }
        if (eng->alerts[mid].id < aid) lo = mid + 1;
        else hi = mid - 1;
    }
    if (aidx < 0) { out->status = 1; return 1; }

    HintAlert al = eng->alerts[aidx];
    if (al.host_id < 0 || al.host_id >= eng->n_hosts) {
        return 0;
    }

    i128 A_lo = (i128)al.t - (i128)window;
    i128 A_hi = (i128)al.t + (i128)slack;

    int n_lids = 0;
    int n_quads = 0, cap_quads = 256;
    HintEdgeQuad *quads = (mode == 0 || mode == 1) ? (HintEdgeQuad*)malloc((size_t)cap_quads * sizeof(HintEdgeQuad)) : NULL;

    int n_grps = 0, cap_grps = 64;
    HintGrpAcc *grps = (mode == 1 || mode == 3) ? (HintGrpAcc*)malloc((size_t)cap_grps * sizeof(HintGrpAcc)) : NULL;

    i64 total_set_edges = 0;
    int n_set_pairs = 0;

    int p_start = eng->host_part_off[al.host_id];
    int p_end   = eng->host_part_off[al.host_id + 1];

    /* Scratch HINT^m built over induced packet windows [e_l - W, f_l + D] when |L_p| >= 16,
       or direct sorted-HINT probe per packet! */
    for (int pi = p_start; pi < p_end; ++pi) {
        HintPartition *hp = &eng->parts[eng->host_part_idx[pi]];
        if (al.peer_id >= 0 && hp->peer_id != al.peer_id) continue;

        /* Hop 1: Probe HINT^m on logs for A = [al.t - W, al.t + D] */
        int n_cand_logs = hint_tree_overlap(&hp->log_hint, A_lo, A_hi,
                                            &eng->scratch_logs, &eng->scratch_log_cap, 0);
        if (n_cand_logs == 0) continue;

        if (n_lids + n_cand_logs > eng->out_lids_cap) {
            while (n_lids + n_cand_logs > eng->out_lids_cap) eng->out_lids_cap *= 2;
            eng->out_lids = (i64*)realloc(eng->out_lids, (size_t)eng->out_lids_cap * sizeof(i64));
        }
        for (int i = 0; i < n_cand_logs; ++i) {
            eng->out_lids[n_lids++] = eng->scratch_logs[i].id;
        }

        if (hp->peer_id < 0 || hp->n_pkts == 0) continue;

        /* Sort candidate logs in canonical order (s_l, lid) and compute clipped [e_l, f_l] & packet windows */
        qsort(eng->scratch_logs, (size_t)n_cand_logs, sizeof(HintInterval), cmp_int_by_s);

        HintInterval *ind_win = (HintInterval*)malloc((size_t)n_cand_logs * sizeof(HintInterval));
        i64 *clip_e = (i64*)malloc((size_t)n_cand_logs * sizeof(i64));
        i64 *clip_f = (i64*)malloc((size_t)n_cand_logs * sizeof(i64));
        i128 min_plo = (i128)I64_MAX_VAL, max_phi = (i128)I64_MIN_VAL;
        for (int i = 0; i < n_cand_logs; ++i) {
            i128 el = (i128)eng->scratch_logs[i].s > A_lo ? (i128)eng->scratch_logs[i].s : A_lo;
            i128 fl = (i128)eng->scratch_logs[i].e < A_hi ? (i128)eng->scratch_logs[i].e : A_hi;
            clip_e[i] = clamp_i64(el);
            clip_f[i] = clamp_i64(fl);
            i128 plo = el - (i128)window;
            i128 phi = fl + (i128)slack;
            ind_win[i].s = clamp_i64(plo);
            ind_win[i].e = clamp_i64(phi);
            ind_win[i].id = i; /* index into sorted scratch_logs */
            ind_win[i].port = eng->scratch_logs[i].port;
            if (plo < min_plo) min_plo = plo;
            if (phi > max_phi) max_phi = phi;
        }

        /* Binary-search first packet >= min_plo in hp->pkts */
        i64 p_lo_i64 = clamp_i64(min_plo);
        i64 p_hi_i64 = clamp_i64(max_phi);
        int blo = 0, bhi = hp->n_pkts;
        while (blo < bhi) {
            int mid = blo + ((bhi - blo) >> 1);
            if (hp->pkts[mid].t < p_lo_i64) blo = mid + 1;
            else bhi = mid;
        }

        if (blo < hp->n_pkts && hp->pkts[blo].t <= p_hi_i64) {
            /* Build secondary HINT^m over induced Hop-2 windows [e_l - W, f_l + D] when beneficial;
               when n_cand_logs > 256 in canonical mode (high-multiplicity overlap), canonical-ordered
               early-exit scan avoids materializing O(L) overlapping intervals per packet. */
            HintTree hop2_hint;
            int use_hop2_hint = (mode == 2) ? (n_cand_logs >= 24) : (n_cand_logs >= 24 && n_cand_logs <= 256);
            int h2_cap = use_hop2_hint ? 128 : 0;
            HintInterval *h2_buf = use_hop2_hint ? (HintInterval*)malloc(128 * sizeof(HintInterval)) : NULL;
            if (use_hop2_hint) {
                int mb2 = 4;
                while (mb2 < 10 && (1 << mb2) < n_cand_logs * 2) mb2++;
                hint_tree_build(&hop2_hint, ind_win, n_cand_logs, mb2);
            }
            unsigned char *grp_seen = (mode == 1 || mode == 3) ? (unsigned char*)calloc((size_t)n_cand_logs, 1) : NULL;
            i64 *grp_lo = (mode == 1 || mode == 3) ? (i64*)malloc((size_t)n_cand_logs * sizeof(i64)) : NULL;
            i64 *grp_hi = (mode == 1 || mode == 3) ? (i64*)malloc((size_t)n_cand_logs * sizeof(i64)) : NULL;

            for (int k = blo; k < hp->n_pkts; ++k) {
                i64 pt = hp->pkts[k].t;
                if (pt > p_hi_i64) break;
                int pport = hp->pkts[k].port;
                i64 nid = hp->pkts[k].id;

                if (mode != 2) {
                    int best_idx = -1;
                    if (!use_hop2_hint) {
                        /* scratch_logs is already sorted by (s_l, lid), so first match wins canonical! */
                        for (int i = 0; i < n_cand_logs; ++i) {
                            if (ind_win[i].port != -1 && ind_win[i].port != pport) continue;
                            if (pt >= ind_win[i].s && pt <= ind_win[i].e) {
                                best_idx = i;
                                break;
                            }
                        }
                    } else {
                        int nh = hint_tree_overlap(&hop2_hint, (i128)pt, (i128)pt, &h2_buf, &h2_cap, 0);
                        for (int i = 0; i < nh; ++i) {
                            if (h2_buf[i].port != -1 && h2_buf[i].port != pport) continue;
                            int cidx = (int)h2_buf[i].id;
                            if (best_idx < 0 || cidx < best_idx) best_idx = cidx;
                        }
                    }
                    if (best_idx >= 0) {
                        i64 lid = eng->scratch_logs[best_idx].id;
                        i64 flo = 0, fhi = 0;
                        if (mode == 1 || mode == 3) {
                            i128 lo_f = (i128)clip_e[best_idx] > ((i128)pt - (i128)slack)
                                      ? (i128)clip_e[best_idx] : ((i128)pt - (i128)slack);
                            i128 hi_f = (i128)clip_f[best_idx] < ((i128)pt + (i128)window)
                                      ? (i128)clip_f[best_idx] : ((i128)pt + (i128)window);
                            flo = clamp_i64(lo_f);
                            fhi = clamp_i64(hi_f);
                            if (!grp_seen[best_idx]) {
                                grp_seen[best_idx] = 1;
                                grp_lo[best_idx] = flo;
                                grp_hi[best_idx] = fhi;
                            } else {
                                if (flo > grp_lo[best_idx]) grp_lo[best_idx] = flo;
                                if (fhi < grp_hi[best_idx]) grp_hi[best_idx] = fhi;
                            }
                        }
                        if (mode == 0 || mode == 1) {
                            if (n_quads == cap_quads) {
                                cap_quads *= 2;
                                quads = (HintEdgeQuad*)realloc(quads, (size_t)cap_quads * sizeof(HintEdgeQuad));
                            }
                            quads[n_quads].nid = nid;
                            quads[n_quads].lid = lid;
                            quads[n_quads].flo = flo;
                            quads[n_quads].fhi = fhi;
                        }
                        n_quads++;
                    }
                } else {
                    /* Mode 2: Set-Valued Parent Sets via HINT^m */
                    if (!use_hop2_hint) {
                        for (int i = 0; i < n_cand_logs; ++i) {
                            if (ind_win[i].port != -1 && ind_win[i].port != pport) continue;
                            if (pt >= ind_win[i].s && pt <= ind_win[i].e) {
                                total_set_edges++;
                                if (max_set_edges > 0 && total_set_edges > max_set_edges) {
                                    out->status = 3;
                                    break;
                                }
                                if ((n_set_pairs + 1) * 2 > eng->out_edges_cap * 4) {
                                    eng->out_edges_cap *= 2;
                                    eng->out_edges = (i64*)realloc(eng->out_edges, (size_t)eng->out_edges_cap * 4 * sizeof(i64));
                                }
                                eng->out_edges[n_set_pairs * 2] = nid;
                                eng->out_edges[n_set_pairs * 2 + 1] = eng->scratch_logs[i].id;
                                n_set_pairs++;
                            }
                        }
                    } else {
                        int nh = hint_tree_overlap(&hop2_hint, (i128)pt, (i128)pt, &h2_buf, &h2_cap, 0);
                        for (int i = 0; i < nh; ++i) {
                            if (h2_buf[i].port != -1 && h2_buf[i].port != pport) continue;
                            total_set_edges++;
                            if (max_set_edges > 0 && total_set_edges > max_set_edges) {
                                out->status = 3;
                                break;
                            }
                            if ((n_set_pairs + 1) * 2 > eng->out_edges_cap * 4) {
                                eng->out_edges_cap *= 2;
                                eng->out_edges = (i64*)realloc(eng->out_edges, (size_t)eng->out_edges_cap * 4 * sizeof(i64));
                            }
                            int cidx = (int)h2_buf[i].id;
                            eng->out_edges[n_set_pairs * 2] = nid;
                            eng->out_edges[n_set_pairs * 2 + 1] = eng->scratch_logs[cidx].id;
                            n_set_pairs++;
                        }
                    }
                    if (out->status == 3) break;
                }
            }
            if (grp_seen) {
                for (int i = 0; i < n_cand_logs; ++i) {
                    if (!grp_seen[i]) continue;
                    if (n_grps == cap_grps) {
                        cap_grps *= 2;
                        grps = (HintGrpAcc*)realloc(grps, (size_t)cap_grps * sizeof(HintGrpAcc));
                    }
                    grps[n_grps].lid = eng->scratch_logs[i].id;
                    grps[n_grps].glo = grp_lo[i];
                    grps[n_grps].ghi = grp_hi[i];
                    n_grps++;
                }
                free(grp_seen);
                free(grp_lo);
                free(grp_hi);
            }
            if (use_hop2_hint) {
                hint_tree_free(&hop2_hint);
                free(h2_buf);
            }
        }
        free(ind_win);
        free(clip_e);
        free(clip_f);
        if (out->status == 3) break;
    }

    if (n_lids > 1) qsort(eng->out_lids, (size_t)n_lids, sizeof(i64), cmp_i64_asc);
    out->n_lids = n_lids;
    out->lids = eng->out_lids;

    if (mode == 0 || mode == 1) {
        if (n_quads > 1) qsort(quads, (size_t)n_quads, sizeof(HintEdgeQuad), cmp_edge_quad_nid);
        if (n_quads > eng->out_edges_cap) {
            while (n_quads > eng->out_edges_cap) eng->out_edges_cap *= 2;
            eng->out_edges = (i64*)realloc(eng->out_edges, (size_t)eng->out_edges_cap * 4 * sizeof(i64));
        }
        if (mode == 0) {
            for (int i = 0; i < n_quads; ++i) {
                eng->out_edges[i * 2] = quads[i].nid;
                eng->out_edges[i * 2 + 1] = quads[i].lid;
            }
        } else {
            for (int i = 0; i < n_quads; ++i) {
                eng->out_edges[i * 4] = quads[i].nid;
                eng->out_edges[i * 4 + 1] = quads[i].lid;
                eng->out_edges[i * 4 + 2] = quads[i].flo;
                eng->out_edges[i * 4 + 3] = quads[i].fhi;
            }
        }
        out->n_edges = n_quads;
        out->edges = eng->out_edges;
    } else if (mode == 3) {
        out->n_edges = n_quads;
        out->edges = NULL;
    } else {
        out->n_edges = n_set_pairs;
        out->edges = eng->out_edges;
        out->total_set_edges = total_set_edges;
    }

    if (mode == 1 || mode == 3) {
        if (n_grps > 1) qsort(grps, (size_t)n_grps, sizeof(HintGrpAcc), cmp_grp_acc);
        if (n_grps > eng->out_grps_cap) {
            while (n_grps > eng->out_grps_cap) eng->out_grps_cap *= 2;
            eng->out_grps = (i64*)realloc(eng->out_grps, (size_t)eng->out_grps_cap * 4 * sizeof(i64));
        }
        for (int g = 0; g < n_grps; ++g) {
            int jnt = (grps[g].glo <= grps[g].ghi) ? 1 : 0;
            eng->out_grps[g * 4]     = grps[g].lid;
            eng->out_grps[g * 4 + 1] = jnt ? grps[g].glo : 0;
            eng->out_grps[g * 4 + 2] = jnt ? grps[g].ghi : 0;
            eng->out_grps[g * 4 + 3] = jnt;
        }
        out->n_groups = n_grps;
        out->groups = eng->out_grps;
    }

    free(quads);
    free(grps);
    return out->status;
}
