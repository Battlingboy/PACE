"""End-to-end SQLite & Gifted-Bucket DuckDB COUNT(*) controls, complete Nezha 3-way
disk isolation, and single-WAL-transaction `log_bucket_epochs` SIGKILL + concurrent
reader snapshot-atomicity audit on Xeon (`results/r18_complete_controls.json`).

Closes all code-audit and methodology items raised in the 5-reviewer blind audit:
  1. Full End-to-End Native C11 SQLite `COUNT(*)` (`e2e_always_ms`, `e2e_delta_b_ms`,
     `e2e_delta_f_ms`) executing Stage 1 (`alarm` + `log_buckets` B-tree fetch and
     transition compilation), Stage 2 (`spans` + `blocks_directory` B-tree range
     scan), and Stage 3 (`blocks.exact` point lookup + LEB128 decode) ENTIRELY inside
     the timer alongside Stage-3 post-probe timings AND `DuckDB 1.5.6` gifted
     `log_buckets` (`SUM(b.cnt)`) SQL `COUNT(*)`, with 100% pair-count `Z` parity.
  2. Complete 3-way paired one-epoch bucketed disk isolation on `Nezha (256)`
     (`Zone map + buckets`, `Sweep + buckets`, `Directory (certified)`) filling the
     missing `Sweep + buckets` cell in Table 4, plus gifted-buckets `DuckDB 1.5.6`
     `P_1 + C_2` controls across `CPTC`, `MTA`, `Nezha`, and `CAM-LDS`.
  3. 30 real subprocess `SIGKILL` crash-recovery trials (pre-COMMIT, post-COMMIT,
     mid-GC with pinned WAL snapshot reader) + multi-process concurrent WAL reader
     snapshot-atomicity audit on `engine/online_atomic_epochs.py` (`log_bucket_epochs`
     + `blocks_directory` committed in ONE single WAL transaction under
     `PRAGMA synchronous=FULL`), plus CPTC 16-epoch write throughput without the
     ablation-only `blocks_starts` prefix index.

Supports `--check` mode for `verify.py`.
"""
from __future__ import annotations

import argparse
from collections import defaultdict
from contextlib import closing
import ctypes as C
import hashlib
import json
import multiprocessing as mp
import os
from pathlib import Path
import random
import shlex
import shutil
import signal
import sqlite3
from statistics import median
import subprocess
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
for p in (str(ROOT / "engine"), str(HERE)):
    if p not in sys.path:
        sys.path.insert(0, p)

I64_MIN, I64_MAX = -(1 << 63), (1 << 63) - 1


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


# ==================== Portable Native C11 End-to-End SQLite COUNT(*) ====================
C_E2E_COUNT = r"""
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef int64_t i64;
typedef uint64_t u64;
typedef __int128 i128;

#define I64_MIN_V ((i64)((u64)1 << 63))
#define I64_MAX_V ((i64)(((u64)1 << 63) - 1))

static inline i64 clamp_i64(i128 v) {
    if (v < (i128)I64_MIN_V) return I64_MIN_V;
    if (v > (i128)I64_MAX_V) return I64_MAX_V;
    return (i64)v;
}

typedef struct sqlite3 sqlite3;
typedef struct sqlite3_stmt sqlite3_stmt;
typedef long long sqlite3_int64;
enum {
    SQLITE_OK = 0,
    SQLITE_ROW = 100,
    SQLITE_NULL = 5,
    SQLITE_OPEN_READONLY = 0x00000001,
    SQLITE_OPEN_NOMUTEX = 0x00008000
};
#define SQLITE_STATIC ((void(*)(void*))0)

static int (*p_open_v2)(const char*, sqlite3**, int, const char*);
static int (*p_close_v2)(sqlite3*);
static int (*p_exec)(sqlite3*, const char*, int(*)(void*,int,char**,char**), void*, char**);
static int (*p_prepare_v2)(sqlite3*, const char*, int, sqlite3_stmt**, const char**);
static int (*p_finalize)(sqlite3_stmt*);
static int (*p_reset)(sqlite3_stmt*);
static int (*p_step)(sqlite3_stmt*);
static int (*p_bind_int64)(sqlite3_stmt*, int, sqlite3_int64);
static int (*p_bind_text)(sqlite3_stmt*, int, const char*, int, void(*)(void*));
static int (*p_col_type)(sqlite3_stmt*, int);
static int (*p_col_int)(sqlite3_stmt*, int);
static sqlite3_int64 (*p_col_int64)(sqlite3_stmt*, int);
static const unsigned char* (*p_col_text)(sqlite3_stmt*, int);
static const void* (*p_col_blob)(sqlite3_stmt*, int);
static int (*p_col_bytes)(sqlite3_stmt*, int);

static int load_sqlite_syms(void) {
    if (p_open_v2) return 0;
    void *h = dlopen("libsqlite3.so.0", RTLD_LAZY | RTLD_GLOBAL);
    if (!h) h = dlopen("libsqlite3.so", RTLD_LAZY | RTLD_GLOBAL);
    if (!h) return -1;
    #define SYM(dst, nm) do { *(void**)(&dst) = dlsym(h, nm); if (!dst) return -1; } while (0)
    SYM(p_open_v2, "sqlite3_open_v2");
    SYM(p_close_v2, "sqlite3_close_v2");
    SYM(p_exec, "sqlite3_exec");
    SYM(p_prepare_v2, "sqlite3_prepare_v2");
    SYM(p_finalize, "sqlite3_finalize");
    SYM(p_reset, "sqlite3_reset");
    SYM(p_step, "sqlite3_step");
    SYM(p_bind_int64, "sqlite3_bind_int64");
    SYM(p_bind_text, "sqlite3_bind_text");
    SYM(p_col_type, "sqlite3_column_type");
    SYM(p_col_int, "sqlite3_column_int");
    SYM(p_col_int64, "sqlite3_column_int64");
    SYM(p_col_text, "sqlite3_column_text");
    SYM(p_col_blob, "sqlite3_column_blob");
    SYM(p_col_bytes, "sqlite3_column_bytes");
    #undef SYM
    return 0;
}

typedef struct {
    i64 w_lo;
    i64 w_hi;
    int port;      /* -1 for wildcard */
    i64 cnt;
} BktWin;

typedef struct {
    char peer[128];
    int peer_len;
    BktWin *bkts;
    int n_bkts;
    int cap_bkts;
} PeerBktGroup;

typedef struct {
    i64 lo;
    i64 hi;
} Range64;

typedef struct {
    i64 g;
    i64 lo;
    i64 hi;
    int k;
    int port;
} CandBlk;

typedef struct {
    i64 tick;
    i64 delta;
} TickDelta;

static int cmp_range64(const void *a, const void *b) {
    const Range64 *x = (const Range64*)a, *y = (const Range64*)b;
    if (x->lo != y->lo) return (x->lo > y->lo) - (x->lo < y->lo);
    return (x->hi > y->hi) - (x->hi < y->hi);
}

static int cmp_blk_by_g(const void *a, const void *b) {
    const CandBlk *x = (const CandBlk*)a, *y = (const CandBlk*)b;
    return (x->g > y->g) - (x->g < y->g);
}

static int cmp_blk_by_lo(const void *a, const void *b) {
    const CandBlk *x = (const CandBlk*)a, *y = (const CandBlk*)b;
    if (x->lo != y->lo) return (x->lo > y->lo) - (x->lo < y->lo);
    if (x->hi != y->hi) return (x->hi > y->hi) - (x->hi < y->hi);
    return (x->g > y->g) - (x->g < y->g);
}

static int cmp_tick_delta(const void *a, const void *b) {
    const TickDelta *x = (const TickDelta*)a, *y = (const TickDelta*)b;
    return (x->tick > y->tick) - (x->tick < y->tick);
}

static inline i64 eval_tick_c(i64 t, const i64 *cuts, const i64 *weights, int m) {
    int lo = 0, hi = m;
    while (lo < hi) {
        int mid = lo + ((hi - lo) >> 1);
        if (cuts[mid] <= t) lo = mid + 1;
        else hi = mid;
    }
    return weights[lo];
}

static i64 eval_decoded_blob_c(const uint8_t *blob, int blob_len, int k,
                               const i64 *cuts, const i64 *weights, int m) {
    if (k <= 0 || blob_len < 8) return 0;
    i64 cur = 0;
    memcpy(&cur, blob, 8);
    const uint8_t *p = blob + 8;
    const uint8_t *end = blob + blob_len;
    i64 total = 0;
    int j = 0;
    for (int s = 0; s < k; ++s) {
        if (s > 0) {
            u64 d = 0;
            unsigned shift = 0;
            while (p < end) {
                uint8_t byte = *p++;
                d |= (u64)(byte & 0x7Fu) << shift;
                if (!(byte & 0x80u)) break;
                shift += 7;
            }
            cur += (i64)d;
        }
        while (j < m && cuts[j] <= cur) ++j;
        total += weights[j];
    }
    return total;
}

typedef struct {
    sqlite3 *db;
    sqlite3_stmt *st_begin;
    sqlite3_stmt *st_rollback;
    sqlite3_stmt *st_alarm;
    sqlite3_stmt *st_lb_peer;
    sqlite3_stmt *st_lb_host;
    sqlite3_stmt *st_spans;
    sqlite3_stmt *st_dir;
    sqlite3_stmt *st_exact;
    i64 src_width[64];
    int src_valid[64];
    i64 max_width;
} E2ECountHandle;

void *e2e_count_open(const char *db_path, int n_src, const char **src_names, const i64 *src_widths) {
    if (load_sqlite_syms() != 0) return NULL;
    sqlite3 *db = NULL;
    if (p_open_v2(db_path, &db, SQLITE_OPEN_READONLY | SQLITE_OPEN_NOMUTEX, NULL) != SQLITE_OK) {
        if (db) p_close_v2(db);
        return NULL;
    }
    p_exec(db, "PRAGMA cache_size=-65536; PRAGMA mmap_size=0; PRAGMA temp_store=MEMORY;", NULL, NULL, NULL);

    E2ECountHandle *h = (E2ECountHandle*)calloc(1, sizeof(E2ECountHandle));
    h->db = db;

    sqlite3_stmt *st_s = NULL;
    if (p_prepare_v2(db, "SELECT id, name FROM sources", -1, &st_s, NULL) == SQLITE_OK) {
        while (p_step(st_s) == SQLITE_ROW) {
            int sid = p_col_int(st_s, 0);
            const char *nm = (const char*)p_col_text(st_s, 1);
            if (sid >= 0 && sid < 64 && nm) {
                for (int i = 0; i < n_src; ++i) {
                    if (strcmp(nm, src_names[i]) == 0) {
                        h->src_valid[sid] = 1;
                        h->src_width[sid] = src_widths[i];
                        if (src_widths[i] > h->max_width) h->max_width = src_widths[i];
                        break;
                    }
                }
            }
        }
        p_finalize(st_s);
    }

    if (p_prepare_v2(db, "BEGIN", -1, &h->st_begin, NULL) != SQLITE_OK ||
        p_prepare_v2(db, "ROLLBACK", -1, &h->st_rollback, NULL) != SQLITE_OK ||
        p_prepare_v2(db, "SELECT t, h, p, epoch, (SELECT max(epoch) FROM clock) FROM alarm WHERE id=?1", -1, &h->st_alarm, NULL) != SQLITE_OK ||
        p_prepare_v2(db, "SELECT p, t, port, s, row_count FROM log_buckets WHERE h=?1 AND p_is_null=0 AND p=?2 AND t BETWEEN ?3 AND ?4 AND max_epoch<=?5", -1, &h->st_lb_peer, NULL) != SQLITE_OK ||
        p_prepare_v2(db, "SELECT p, t, port, s, row_count FROM log_buckets WHERE h=?1 AND p_is_null=0 AND p<>'' AND t BETWEEN ?2 AND ?3 AND max_epoch<=?4", -1, &h->st_lb_host, NULL) != SQLITE_OK ||
        p_prepare_v2(db, "SELECT span FROM spans WHERE h=?1 AND p=?2 AND min_epoch<=?3", -1, &h->st_spans, NULL) != SQLITE_OK ||
        p_prepare_v2(db, "SELECT g, lo, hi, dir_n, dir_port FROM blocks INDEXED BY blocks_directory WHERE h=?1 AND p=?2 AND span=?3 AND lo BETWEEN ?4 AND ?5 AND hi>=?6 AND epoch<=?7", -1, &h->st_dir, NULL) != SQLITE_OK ||
        p_prepare_v2(db, "SELECT t FROM exact WHERE g=?1", -1, &h->st_exact, NULL) != SQLITE_OK) {
        p_close_v2(db);
        free(h);
        return NULL;
    }
    return h;
}

void e2e_count_close(void *vh) {
    E2ECountHandle *h = (E2ECountHandle*)vh;
    if (!h) return;
    if (h->st_begin) p_finalize(h->st_begin);
    if (h->st_rollback) p_finalize(h->st_rollback);
    if (h->st_alarm) p_finalize(h->st_alarm);
    if (h->st_lb_peer) p_finalize(h->st_lb_peer);
    if (h->st_lb_host) p_finalize(h->st_lb_host);
    if (h->st_spans) p_finalize(h->st_spans);
    if (h->st_dir) p_finalize(h->st_dir);
    if (h->st_exact) p_finalize(h->st_exact);
    if (h->db) p_close_v2(h->db);
    free(h);
}

/* Compile cuts and weights for a list of BktWin:
 *   use_net == 0 -> Delta_B (every distinct boundary tick)
 *   use_net == 1 -> Delta_f (only ticks where net active count changes) */
static int compile_cuts_c(const BktWin *bkts, int n_bkts, int use_net,
                          i64 *cuts_out, i64 *weights_out) {
    if (n_bkts <= 0) {
        weights_out[0] = 0;
        return 0;
    }
    TickDelta *evs = (TickDelta*)malloc((size_t)(2 * n_bkts) * sizeof(TickDelta));
    int n_ev = 0;
    for (int i = 0; i < n_bkts; ++i) {
        evs[n_ev].tick = bkts[i].w_lo;
        evs[n_ev].delta = bkts[i].cnt;
        n_ev++;
        if (bkts[i].w_hi < I64_MAX_V) {
            evs[n_ev].tick = bkts[i].w_hi + 1;
            evs[n_ev].delta = -bkts[i].cnt;
            n_ev++;
        }
    }
    qsort(evs, (size_t)n_ev, sizeof(TickDelta), cmp_tick_delta);

    int m = 0;
    weights_out[0] = 0;
    i64 cur_f = 0;
    int idx = 0, tot = n_ev;
    while (idx < tot) {
        i64 t = evs[idx].tick;
        i64 net = 0;
        while (idx < tot && evs[idx].tick == t) {
            net += evs[idx].delta;
            idx++;
        }
        cur_f += net;
        if (!use_net || net != 0) {
            cuts_out[m] = t;
            weights_out[m + 1] = cur_f;
            m++;
        }
    }
    free(evs);
    return m;
}

/* mode: 0 = Always-Decode, 1 = Certified Delta_B, 2 = Certified Delta_f, 3 = Probe+Compile only (skip Stage 3 exact) */
static i64 e2e_count_one(E2ECountHandle *h, i64 aid, i64 W, i64 D, int mode, int *dec_io) {
    p_reset(h->st_begin); p_step(h->st_begin);

    p_reset(h->st_alarm);
    p_bind_int64(h->st_alarm, 1, aid);
    if (p_step(h->st_alarm) != SQLITE_ROW) {
        p_reset(h->st_alarm);
        p_reset(h->st_rollback); p_step(h->st_rollback);
        return 0;
    }
    i64 ta = p_col_int64(h->st_alarm, 0);
    int h_null = (p_col_type(h->st_alarm, 1) == SQLITE_NULL);
    char ah[128];
    int ah_len = 0;
    if (!h_null) {
        ah_len = p_col_bytes(h->st_alarm, 1);
        if (ah_len > 127) ah_len = 127;
        memcpy(ah, p_col_text(h->st_alarm, 1), (size_t)ah_len);
    }
    ah[ah_len] = '\0';

    int p_null = (p_col_type(h->st_alarm, 2) == SQLITE_NULL);
    char ap[128];
    int ap_len = 0;
    if (!p_null) {
        ap_len = p_col_bytes(h->st_alarm, 2);
        if (ap_len > 127) ap_len = 127;
        memcpy(ap, p_col_text(h->st_alarm, 2), (size_t)ap_len);
    }
    ap[ap_len] = '\0';
    i64 a_ep = p_col_int64(h->st_alarm, 3);
    i64 head = p_col_int64(h->st_alarm, 4);
    p_reset(h->st_alarm);

    if (ah_len == 0 || a_ep > head) {
        p_reset(h->st_rollback); p_step(h->st_rollback);
        return 0;
    }

    i64 start = clamp_i64((i128)ta - (i128)W);
    i64 end   = clamp_i64((i128)ta + (i128)D);
    i64 l_lo  = clamp_i64((i128)start - (i128)h->max_width);
    i64 l_hi  = end;

    PeerBktGroup *peers = NULL;
    int n_peers = 0, cap_peers = 0;

    sqlite3_stmt *lbs = (!p_null && ap_len > 0) ? h->st_lb_peer : h->st_lb_host;
    p_reset(lbs);
    p_bind_text(lbs, 1, ah, ah_len, SQLITE_STATIC);
    if (!p_null && ap_len > 0) {
        p_bind_text(lbs, 2, ap, ap_len, SQLITE_STATIC);
        p_bind_int64(lbs, 3, l_lo);
        p_bind_int64(lbs, 4, l_hi);
        p_bind_int64(lbs, 5, head);
    } else {
        p_bind_int64(lbs, 2, l_lo);
        p_bind_int64(lbs, 3, l_hi);
        p_bind_int64(lbs, 4, head);
    }

    while (p_step(lbs) == SQLITE_ROW) {
        const char *lp = (const char*)p_col_text(lbs, 0);
        int lp_len = p_col_bytes(lbs, 0);
        if (!lp || lp_len <= 0 || lp_len > 127) continue;
        i64 lt = p_col_int64(lbs, 1);
        int lport = p_col_int(lbs, 2);
        int sid = p_col_int(lbs, 3);
        i64 cnt = p_col_int64(lbs, 4);
        if (sid < 0 || sid >= 64 || !h->src_valid[sid] || cnt <= 0) continue;
        i64 dl = h->src_width[sid];
        i64 e = (start > lt) ? start : lt;
        i64 obs_end = clamp_i64((i128)lt + (i128)dl);
        i64 f = (end < obs_end) ? end : obs_end;
        if (e > f) continue;

        int pix = -1;
        for (int i = 0; i < n_peers; ++i) {
            if (peers[i].peer_len == lp_len && memcmp(peers[i].peer, lp, (size_t)lp_len) == 0) {
                pix = i; break;
            }
        }
        if (pix < 0) {
            if (n_peers == cap_peers) {
                cap_peers = cap_peers ? cap_peers * 2 : 4;
                peers = (PeerBktGroup*)realloc(peers, (size_t)cap_peers * sizeof(PeerBktGroup));
            }
            pix = n_peers++;
            memcpy(peers[pix].peer, lp, (size_t)lp_len);
            peers[pix].peer[lp_len] = '\0';
            peers[pix].peer_len = lp_len;
            peers[pix].bkts = NULL;
            peers[pix].n_bkts = 0;
            peers[pix].cap_bkts = 0;
        }
        PeerBktGroup *pg = &peers[pix];
        if (pg->n_bkts == pg->cap_bkts) {
            pg->cap_bkts = pg->cap_bkts ? pg->cap_bkts * 2 : 16;
            pg->bkts = (BktWin*)realloc(pg->bkts, (size_t)pg->cap_bkts * sizeof(BktWin));
        }
        pg->bkts[pg->n_bkts].w_lo = clamp_i64((i128)e - (i128)W);
        pg->bkts[pg->n_bkts].w_hi = clamp_i64((i128)f + (i128)D);
        pg->bkts[pg->n_bkts].port = lport;
        pg->bkts[pg->n_bkts].cnt  = cnt;
        pg->n_bkts++;
    }
    p_reset(lbs);

    i64 z_alert = 0;
    for (int pix = 0; pix < n_peers; ++pix) {
        PeerBktGroup *pg = &peers[pix];
        if (pg->n_bkts <= 0) continue;

        Range64 *ranges = (Range64*)malloc((size_t)pg->n_bkts * sizeof(Range64));
        int *spec_ports = (int*)malloc((size_t)pg->n_bkts * sizeof(int));
        int n_spec = 0;
        for (int i = 0; i < pg->n_bkts; ++i) {
            ranges[i].lo = pg->bkts[i].w_lo;
            ranges[i].hi = pg->bkts[i].w_hi;
            int pt = pg->bkts[i].port;
            if (pt >= 0) {
                int seen = 0;
                for (int j = 0; j < n_spec; ++j) if (spec_ports[j] == pt) { seen = 1; break; }
                if (!seen) spec_ports[n_spec++] = pt;
            }
        }
        qsort(ranges, (size_t)pg->n_bkts, sizeof(Range64), cmp_range64);
        int n_merged = 0;
        for (int i = 0; i < pg->n_bkts; ++i) {
            if (n_merged > 0 && (i128)ranges[i].lo <= (i128)ranges[n_merged - 1].hi + 1) {
                if (ranges[i].hi > ranges[n_merged - 1].hi) ranges[n_merged - 1].hi = ranges[i].hi;
            } else {
                ranges[n_merged++] = ranges[i];
            }
        }

        i64 spans_buf[64];
        int n_spans = 0;
        p_reset(h->st_spans);
        p_bind_text(h->st_spans, 1, ah, ah_len, SQLITE_STATIC);
        p_bind_text(h->st_spans, 2, pg->peer, pg->peer_len, SQLITE_STATIC);
        p_bind_int64(h->st_spans, 3, head);
        while (p_step(h->st_spans) == SQLITE_ROW && n_spans < 64) {
            spans_buf[n_spans++] = p_col_int64(h->st_spans, 0);
        }
        p_reset(h->st_spans);

        if (n_spans == 0) {
            free(ranges); free(spec_ports);
            continue;
        }

        int bcap = 64, blen = 0;
        CandBlk *blks = (CandBlk*)malloc((size_t)bcap * sizeof(CandBlk));
        for (int r = 0; r < n_merged; ++r) {
            i64 rlo = ranges[r].lo, rhi = ranges[r].hi;
            for (int s = 0; s < n_spans; ++s) {
                i64 sp = spans_buf[s];
                i64 lo_start = clamp_i64((i128)rlo - (i128)sp);
                p_reset(h->st_dir);
                p_bind_text(h->st_dir, 1, ah, ah_len, SQLITE_STATIC);
                p_bind_text(h->st_dir, 2, pg->peer, pg->peer_len, SQLITE_STATIC);
                p_bind_int64(h->st_dir, 3, sp);
                p_bind_int64(h->st_dir, 4, lo_start);
                p_bind_int64(h->st_dir, 5, rhi);
                p_bind_int64(h->st_dir, 6, rlo);
                p_bind_int64(h->st_dir, 7, head);
                while (p_step(h->st_dir) == SQLITE_ROW) {
                    int dn = p_col_int(h->st_dir, 3);
                    if (dn <= 0) continue;
                    if (blen == bcap) {
                        bcap *= 2;
                        blks = (CandBlk*)realloc(blks, (size_t)bcap * sizeof(CandBlk));
                    }
                    blks[blen].g = p_col_int64(h->st_dir, 0);
                    blks[blen].lo = p_col_int64(h->st_dir, 1);
                    blks[blen].hi = p_col_int64(h->st_dir, 2);
                    blks[blen].k = dn;
                    blks[blen].port = (p_col_type(h->st_dir, 4) == SQLITE_NULL) ? -1 : p_col_int(h->st_dir, 4);
                    blen++;
                }
                p_reset(h->st_dir);
            }
        }

        if (blen > 1 && (n_spans > 1 || n_merged > 1)) {
            qsort(blks, (size_t)blen, sizeof(CandBlk), cmp_blk_by_g);
            int u = 0;
            for (int i = 0; i < blen; ++i) {
                if (i == 0 || blks[i].g != blks[i - 1].g) blks[u++] = blks[i];
            }
            blen = u;
        }

        if (blen > 0) {
            /* Normalize each block's port to its schedule key (-1 if not in spec_ports) */
            for (int i = 0; i < blen; ++i) {
                int bpt = blks[i].port;
                int keep_pt = -1;
                if (bpt >= 0) {
                    for (int j = 0; j < n_spec; ++j) if (spec_ports[j] == bpt) { keep_pt = bpt; break; }
                }
                blks[i].port = keep_pt;
            }
            /* Sort candidate blocks by (lo, hi, g) for Algorithm 1 monotone cursor sweep */
            qsort(blks, (size_t)blen, sizeof(CandBlk), cmp_blk_by_lo);

            int n_keys = 1 + n_spec;
            BktWin *key_bkts = (BktWin*)malloc((size_t)pg->n_bkts * sizeof(BktWin));
            i64 *cuts = (i64*)malloc((size_t)(2 * pg->n_bkts + 2) * sizeof(i64));
            i64 *weights = (i64*)malloc((size_t)(2 * pg->n_bkts + 2) * sizeof(i64));

            for (int ki = 0; ki < n_keys; ++ki) {
                int target_pt = (ki == 0) ? -1 : spec_ports[ki - 1];
                int has_blk = 0;
                for (int bi = 0; bi < blen; ++bi) {
                    if (blks[bi].port == target_pt) { has_blk = 1; break; }
                }
                if (!has_blk) continue;

                int kb = 0;
                for (int j = 0; j < pg->n_bkts; ++j) {
                    if (pg->bkts[j].port == -1 || pg->bkts[j].port == target_pt) {
                        key_bkts[kb++] = pg->bkts[j];
                    }
                }
                int use_net = (mode != 1);
                int m = compile_cuts_c(key_bkts, kb, use_net, cuts, weights);

                int cur_j = 0;
                for (int bi = 0; bi < blen; ++bi) {
                    if (blks[bi].port != target_pt) continue;
                    i64 g = blks[bi].g, lo = blks[bi].lo, hi = blks[bi].hi;
                    int k = blks[bi].k;
                    if (k == 1) {
                        z_alert += eval_tick_c(lo, cuts, weights, m);
                        continue;
                    }
                    if (lo == hi) {
                        z_alert += (i64)k * eval_tick_c(lo, cuts, weights, m);
                        continue;
                    }
                    if (k == 2) {
                        z_alert += eval_tick_c(lo, cuts, weights, m) + eval_tick_c(hi, cuts, weights, m);
                        continue;
                    }
                    while (cur_j < m && cuts[cur_j] <= lo) ++cur_j;
                    int straddles = (cur_j < m && cuts[cur_j] <= hi);
                    if (mode == 3) {
                        z_alert += (i64)k * weights[cur_j];
                        continue;
                    }
                    if (mode != 0 && !straddles) {
                        z_alert += (i64)k * weights[cur_j];
                    } else {
                        (*dec_io)++;
                        p_reset(h->st_exact);
                        p_bind_int64(h->st_exact, 1, g);
                        if (p_step(h->st_exact) == SQLITE_ROW) {
                            const uint8_t *blob = (const uint8_t*)p_col_blob(h->st_exact, 0);
                            int blen_b = p_col_bytes(h->st_exact, 0);
                            z_alert += eval_decoded_blob_c(blob, blen_b, k, cuts, weights, m);
                        }
                        p_reset(h->st_exact);
                    }
                }
            }
            free(key_bkts); free(cuts); free(weights);
        }
        free(blks); free(ranges); free(spec_ports);
    }

    for (int i = 0; i < n_peers; ++i) free(peers[i].bkts);
    free(peers);
    p_reset(h->st_rollback); p_step(h->st_rollback);
    return z_alert;
}

i64 e2e_count_batch(void *vh, int n_alerts, const i64 *aids, i64 W, i64 D, int mode, int *decoded_out) {
    E2ECountHandle *h = (E2ECountHandle*)vh;
    if (!h) return -1;
    i64 total_z = 0;
    int dec = 0;
    for (int i = 0; i < n_alerts; ++i) {
        total_z += e2e_count_one(h, aids[i], W, D, mode, &dec);
    }
    if (decoded_out) *decoded_out = dec;
    return total_z;
}
"""


def _build_e2e_lib(td: Path):
    c_path = td / "e2e_count.c"
    so_path = td / "e2e_count.so"
    c_path.write_text(C_E2E_COUNT, encoding="utf-8")
    cc_cmd = [
        *shlex.split(os.environ.get("CC", "gcc")),
        *shlex.split(os.environ.get("CFLAGS", "")),
        "-std=c11", "-O3", "-Wall", "-Wextra", "-Werror", "-shared", "-fPIC",
        str(c_path), "-ldl", "-o", str(so_path),
    ]
    subprocess.run(cc_cmd, check=True)
    lib = C.CDLL(str(so_path))
    lib.e2e_count_open.argtypes = [C.c_char_p, C.c_int, C.POINTER(C.c_char_p), C.POINTER(C.c_int64)]
    lib.e2e_count_open.restype = C.c_void_p
    lib.e2e_count_close.argtypes = [C.c_void_p]
    lib.e2e_count_batch.argtypes = [
        C.c_void_p, C.c_int, C.POINTER(C.c_int64), C.c_int64, C.c_int64, C.c_int, C.POINTER(C.c_int)
    ]
    lib.e2e_count_batch.restype = C.c_int64
    return lib


def _ensure_log_buckets_v2_copy(src_db: Path, dst_db: Path) -> None:
    """Copy `src_db` to `dst_db` (leaving `blocks`, `blocks_directory`, and `exact`
    100% untouched byte-for-byte) and ensure `log_buckets` v2 is populated."""
    from unified_witness_store import _encode_id_deltas

    shutil.copy2(src_db, dst_db)
    with closing(sqlite3.connect(str(dst_db))) as db:
        row = db.execute(
            "SELECT sql FROM sqlite_master WHERE type='table' AND name='log_buckets'"
        ).fetchone()
        if row and row[0] and "ids_blob" in row[0]:
            return
        with db:
            db.execute("DROP TABLE IF EXISTS log_buckets")
            db.execute(
                """CREATE TABLE log_buckets(
                       h TEXT NOT NULL,
                       p_is_null INTEGER NOT NULL,
                       p TEXT NOT NULL,
                       t INTEGER NOT NULL,
                       port INTEGER NOT NULL,
                       s INTEGER NOT NULL,
                       min_id INTEGER NOT NULL,
                       max_id INTEGER NOT NULL,
                       row_count INTEGER NOT NULL,
                       min_epoch INTEGER NOT NULL,
                       max_epoch INTEGER NOT NULL,
                       ids_blob BLOB,
                       PRIMARY KEY(h, p_is_null, p, t, port, s)
                   ) WITHOUT ROWID"""
            )
            agg = defaultdict(list)
            for lid, lt, h, p, port, sid, ep in db.execute(
                "SELECT id, t, h, p, port, s, epoch FROM log WHERE h IS NOT NULL AND h <> '' ORDER BY id"
            ):
                p_null = 1 if (p is None or p == "") else 0
                p_norm = "" if p_null else str(p)
                pt_norm = -1 if port is None else int(port)
                agg[(str(h), p_null, p_norm, int(lt), pt_norm, int(sid))].append((int(lid), int(ep)))
            bkt_rows = []
            for (bh, bp_null, bp, bt, bpt, bs), pairs in agg.items():
                ids = [x[0] for x in pairs]
                eps = [x[1] for x in pairs]
                min_ep, max_ep = min(eps), max(eps)
                iblob = _encode_id_deltas(ids) if min_ep == max_ep else None
                bkt_rows.append(
                    (bh, bp_null, bp, bt, bpt, bs, ids[0], ids[-1], len(ids), min_ep, max_ep, iblob)
                )
            db.executemany("INSERT INTO log_buckets VALUES(?,?,?,?,?,?,?,?,?,?,?,?)", bkt_rows)
            db.execute(
                "CREATE INDEX IF NOT EXISTS log_buckets_ht ON log_buckets"
                "(h, t, min_epoch, p_is_null, p, port, s, min_id, max_id, row_count, max_epoch)"
            )
        db.execute("PRAGMA wal_checkpoint(TRUNCATE)")


def _copy_tsv(con, table_name: str, rows: list[tuple], tmp_tsv: Path) -> None:
    if not rows:
        return
    with tmp_tsv.open("w", encoding="utf-8", newline="\n") as f:
        for r in rows:
            f.write("\t".join("\\N" if v is None else str(v) for v in r) + "\n")
    con.execute(f"COPY {table_name} FROM '{tmp_tsv.as_posix()}' (DELIMITER '\t', NULL '\\N', HEADER false)")
    tmp_tsv.unlink(missing_ok=True)


def _build_duckdb_gifted_store(sqlite_store: Path, duck_path: Path, widths: dict[str, int]) -> None:
    """Build a DuckDB 1.5.6 store from `sqlite_store` containing presorted `alert`,
    `log`, `net`, AND the gifted pre-aggregated `log_bkt` equivalence-bucket table."""
    import duckdb
    from unified_witness_store import SUB_SLOT
    from time_varint import decode as decode_exact_ts

    con = duckdb.connect(str(duck_path))
    con.execute("CREATE TABLE alert(id BIGINT, t BIGINT, h VARCHAR, p VARCHAR)")
    con.execute("CREATE TABLE log(id BIGINT, t BIGINT, h VARCHAR, p VARCHAR, port INTEGER, d BIGINT)")
    con.execute("CREATE TABLE log_bkt(h VARCHAR, p VARCHAR, port INTEGER, s BIGINT, d BIGINT, min_id BIGINT, cnt BIGINT)")
    con.execute("CREATE TABLE net(id BIGINT, t BIGINT, h VARCHAR, p VARCHAR, port INTEGER)")
    tsv_p = duck_path.with_suffix(".tsv")

    with closing(sqlite3.connect(sqlite_store.resolve().as_uri() + "?mode=ro", uri=True)) as sdb:
        src_d = {
            int(sid): int(widths[nm])
            for sid, nm in sdb.execute("SELECT id, name FROM sources")
            if nm in widths
        }
        alerts = [
            (int(i), int(t), "" if h is None else str(h), "" if p is None else str(p))
            for i, t, h, p in sdb.execute("SELECT id, t, h, p FROM alarm ORDER BY id")
        ]
        _copy_tsv(con, "alert", alerts, tsv_p)

        logs = []
        bkt_map = defaultdict(list)
        for lid, lt, h, p, port, sid in sdb.execute("SELECT id, t, h, p, port, s FROM log ORDER BY t, id"):
            if int(sid) not in src_d or not h or not p:
                continue
            dl = src_d[int(sid)]
            pt = -1 if port is None else int(port)
            logs.append((int(lid), int(lt), str(h), str(p), pt, dl))
            bkt_map[(str(h), str(p), pt, int(lt), dl)].append(int(lid))
        _copy_tsv(con, "log", logs, tsv_p)

        bkt_rows = [
            (bh, bp, bpt, bs, bdl, min(ids), len(ids))
            for (bh, bp, bpt, bs, bdl), ids in sorted(bkt_map.items(), key=lambda x: (x[0][0], x[0][1], x[0][3]))
        ]
        _copy_tsv(con, "log_bkt", bkt_rows, tsv_p)

        nets = []
        for gid, h, p, lo, hi, nav in sdb.execute("SELECT g, h, p, lo, hi, nav FROM blocks ORDER BY g"):
            if not h or not p or not nav:
                continue
            slots = list(SUB_SLOT.iter_unpack(nav))
            if not slots:
                continue
            t_blob, = sdb.execute("SELECT t FROM exact WHERE g=?", (gid,)).fetchone()
            ts = decode_exact_ts(t_blob, int(lo), int(hi), len(slots))
            for (nid, rport, _, _, _), nt in zip(slots, ts):
                nets.append((int(nid), int(nt), str(h), str(p), int(rport)))
        nets.sort(key=lambda r: (r[2], r[3], r[1], r[0]))
        _copy_tsv(con, "net", nets, tsv_p)

    con.execute("CHECKPOINT")
    con.close()


def _run_suite_1_e2e_count(td: Path, work_dir: Path, results_dir: Path) -> dict:
    import duckdb
    from unified_witness_store import UnifiedWitnessStore

    print("[R18-1] Running End-to-End Native C11 SQLite COUNT(*) + Gifted-Bucket DuckDB COUNT(*) ...", flush=True)
    lib = _build_e2e_lib(td)
    r16 = json.loads((results_dir / "r16_count_and_bound_audit.json").read_bytes())["cases"]
    live = json.loads((results_dir / "r5_cptc.json").read_bytes())
    multi = json.loads((results_dir / "r5_stores.json").read_bytes())
    upgraded = work_dir / "upgraded"

    nz_raw_db = work_dir / "nezha/nezha.sqlite"
    nz_truth = json.loads((work_dir / "nezha/nezha_truth.json").read_bytes())
    with closing(sqlite3.connect(nz_raw_db.resolve().as_uri() + "?mode=ro", uri=True)) as ndb:
        nz_rows = ndb.execute("SELECT id,kind,source,t,peer,host,port,raw FROM evidence ORDER BY t,id").fetchall()
    nz_store_path = td / "nz_dir_count.sqlite"
    st = UnifiedWitnessStore.create(nz_store_path, enable_log_buckets=True, sub_group=4, cache_kib=65536)
    st.append("e1", nz_rows)
    st.build_directory_summaries()
    st.close()

    specs = [
        ("caml", upgraded / "caml.sqlite", [int(r) for r in multi["cases"]["caml"]["roots"]],
         dict(multi["cases"]["caml"]["widths_us"]), 30_000_000, 1_000_000),
        ("cptc", upgraded / "cptc.sqlite", [int(r) for r in live["manifest"]["draw_order"]],
         dict(live["manifest"]["widths_us"]), int(live["manifest"]["window_us"]), int(live["manifest"]["slack_us"])),
        ("nezha", nz_store_path, [int(r) for r in nz_truth["roots"]],
         dict(nz_truth["uncertainty_us_by_source"]), 5_000_000, 1_000_000),
        ("mta", upgraded / "mta.sqlite", [int(r) for r in multi["cases"]["mta"]["roots"]],
         dict(multi["cases"]["mta"]["widths_us"]), 30_000_000, 1_000_000),
    ]

    out_cases = {}
    for cname, src_db, roots, widths, win_us, slk_us in specs:
        bkt_db = td / f"{cname}_e2e_count.sqlite"
        _ensure_log_buckets_v2_copy(src_db, bkt_db)

        s_items = list(widths.items())
        n_s = len(s_items)
        s_bytes = [k.encode("utf-8") for k, _ in s_items]
        c_snames = (C.c_char_p * n_s)(*s_bytes)
        c_swidths = (C.c_int64 * n_s)(*(int(v) for _, v in s_items))
        c_aids = (C.c_int64 * len(roots))(*roots)

        vh = lib.e2e_count_open(str(bkt_db.resolve()).encode("utf-8"), n_s, c_snames, c_swidths)
        assert vh, f"e2e_count_open failed for {cname}"

        exp_z = int(r16[cname]["total_pairs_Z"])
        exp_dec_all = int(r16[cname]["decodable_k3_blocks"])
        exp_dec_b = int(r16[cname]["sum_decoded_blocks"]["full_set_delta_b"])
        exp_dec_f = int(r16[cname]["sum_decoded_blocks"]["pair_count_delta_f"])

        for mode_id, exp_dec in ((0, exp_dec_all), (1, exp_dec_b), (2, exp_dec_f)):
            dec_c = C.c_int(0)
            z_got = int(lib.e2e_count_batch(vh, len(roots), c_aids, win_us, slk_us, mode_id, C.byref(dec_c)))
            assert z_got == exp_z, f"{cname} mode={mode_id}: z_got={z_got} != exp_z={exp_z}"
            assert int(dec_c.value) == exp_dec, f"{cname} mode={mode_id}: dec={dec_c.value} != {exp_dec}"

        modes = [("e2e_always", 0), ("e2e_delta_b", 1), ("e2e_delta_f", 2), ("probe_only", 3)]
        samples = {k: [] for k, _ in modes}
        dec_dummy = C.c_int(0)
        for r in range(-2, 11):
            for ix in range(4):
                mname, mid = modes[(r + ix + 8) % 4]
                t0 = time.perf_counter_ns()
                _ = lib.e2e_count_batch(vh, len(roots), c_aids, win_us, slk_us, mid, C.byref(dec_dummy))
                dt_ms = (time.perf_counter_ns() - t0) / 1e6
                if r >= 0:
                    samples[mname].append(dt_ms)
        lib.e2e_count_close(vh)

        # Build & time DuckDB 1.5.6 Gifted-Buckets COUNT(*) (and Raw COUNT(*) where Z < 100M)
        duck_p = td / f"{cname}_count.duckdb"
        _build_duckdb_gifted_store(bkt_db, duck_p, widths)
        max_d = max(int(v) for v in widths.values())
        con = duckdb.connect(str(duck_p), read_only=True)
        con.execute("SET memory_limit='2GB'; SET threads=1;")
        sql_bkt = f"""
            PREPARE q_bkt_cnt AS
            WITH rt AS (SELECT h, p, t AS a FROM alert WHERE id = $1),
            b AS MATERIALIZED (
                SELECT b.p, b.port, b.cnt,
                       greatest(b.s, rt.a - {win_us}) - {win_us} AS w_lo,
                       least(b.s + b.d, rt.a + {slk_us}) + {slk_us} AS w_hi
                FROM log_bkt b, rt
                WHERE rt.h <> '' AND b.h = rt.h AND b.p <> ''
                  AND b.s BETWEEN rt.a - {win_us + max_d} AND rt.a + {slk_us}
                  AND (rt.p = '' OR b.p = rt.p)
                  AND greatest(b.s, rt.a - {win_us}) <= least(b.s + b.d, rt.a + {slk_us})
            )
            SELECT coalesce(sum(b.cnt), 0)::BIGINT
            FROM b JOIN net n
              ON n.h = (SELECT h FROM rt) AND n.p = b.p
             AND (b.port = -1 OR n.port = b.port)
             AND n.t BETWEEN b.w_lo AND b.w_hi
        """
        con.execute(sql_bkt)
        z_duck_bkt = sum(int(con.execute(f"EXECUTE q_bkt_cnt({aid})").fetchone()[0]) for aid in roots)
        assert z_duck_bkt == exp_z, f"DuckDB gifted-bkt COUNT(*) mismatch {cname}: {z_duck_bkt} != {exp_z}"

        duck_bkt_samples = []
        for r in range(-1, 7):
            t0 = time.perf_counter_ns()
            z_acc = 0
            for aid in roots:
                z_acc += int(con.execute(f"EXECUTE q_bkt_cnt({aid})").fetchone()[0])
            dt_ms = (time.perf_counter_ns() - t0) / 1e6
            assert z_acc == exp_z
            if r >= 0:
                duck_bkt_samples.append(dt_ms)

        duck_raw_ms = None
        if cname != "caml":
            sql_raw = f"""
                PREPARE q_raw_cnt AS
                WITH rt AS (SELECT h, p, t AS a FROM alert WHERE id = $1),
                l AS MATERIALIZED (
                    SELECT l.p, l.port,
                           greatest(l.t, rt.a - {win_us}) - {win_us} AS w_lo,
                           least(l.t + l.d, rt.a + {slk_us}) + {slk_us} AS AS_hi
                    FROM log l, rt
                    WHERE rt.h <> '' AND l.h = rt.h AND l.p <> ''
                      AND l.t BETWEEN rt.a - {win_us + max_d} AND rt.a + {slk_us}
                      AND (rt.p = '' OR l.p = rt.p)
                      AND greatest(l.t, rt.a - {win_us}) <= least(l.t + l.d, rt.a + {slk_us})
                )
                SELECT count(*)::BIGINT
                FROM l JOIN net n
                  ON n.h = (SELECT h FROM rt) AND n.p = l.p
                 AND (l.port = -1 OR n.port = l.port)
                 AND n.t BETWEEN l.w_lo AND l.AS_hi
            """
            con.execute(sql_raw)
            t0 = time.perf_counter_ns()
            z_acc = sum(int(con.execute(f"EXECUTE q_raw_cnt({aid})").fetchone()[0]) for aid in roots)
            dt_ms = (time.perf_counter_ns() - t0) / 1e6
            assert z_acc == exp_z
            duck_raw_ms = round(dt_ms, 2)
        con.close()

        e2e_alw = round(median(samples["e2e_always"]), 2)
        e2e_db = round(median(samples["e2e_delta_b"]), 2)
        e2e_df = round(median(samples["e2e_delta_f"]), 2)
        prb_ms = round(median(samples["probe_only"]), 2)
        dk_bkt = round(median(duck_bkt_samples), 2)

        out_cases[cname] = {
            "alerts": len(roots),
            "total_pairs_Z": exp_z,
            "post_probe_exact_ms": r16[cname]["sqlite_c11_count_batch_ms"],
            "e2e_sqlite_c11_ms": {
                "always_decode_ms": e2e_alw,
                "delta_b_ms": e2e_db,
                "delta_f_ms": e2e_df,
                "probe_and_compile_only_ms": prb_ms,
                "e2e_speedup_always_over_delta_f": round(e2e_alw / max(0.001, e2e_df), 2),
            },
            "duckdb_1t_2gb_count_ms": {
                "gifted_buckets_sum_ms": dk_bkt,
                "raw_unbucketed_count_ms": duck_raw_ms,
                "gifted_duck_over_e2e_dir_ratio": round(dk_bkt / max(0.001, e2e_df), 1),
            },
        }
        print(
            f"  [{cname}] E2E Always={e2e_alw:.2f} ms -> E2E Dir(Delta_f)={e2e_df:.2f} ms "
            f"({e2e_alw/e2e_df:.2f}x; probe={prb_ms:.2f} ms) | DuckDB+Buckets={dk_bkt:.2f} ms ({dk_bkt/e2e_df:.1f}x)",
            flush=True,
        )
    return out_cases


def _build_duckdb_gifted_p1c2_store(sqlite_store: Path, duck_path: Path, widths: dict[str, int]) -> None:
    """Build a presorted DuckDB 1.5.6 store whose `log` table is ALREADY pre-bucketed
    into `(min_id, s, h, p, port [NULL preserved], d)` equivalence buckets so
    `R13MatchedDuckPlan` executes via the exact C API + `ASOF JOIN` harness."""
    import duckdb
    from unified_witness_store import SUB_SLOT
    from time_varint import decode as decode_exact_ts

    con = duckdb.connect(str(duck_path))
    con.execute("CREATE TABLE alert(id BIGINT, t BIGINT, h VARCHAR, p VARCHAR)")
    con.execute("CREATE TABLE log(id BIGINT, t BIGINT, h VARCHAR, p VARCHAR, port INTEGER, d BIGINT)")
    con.execute("CREATE TABLE net(id BIGINT, t BIGINT, h VARCHAR, p VARCHAR, port INTEGER)")
    tsv_p = duck_path.with_suffix(".tsv")

    with closing(sqlite3.connect(sqlite_store.resolve().as_uri() + "?mode=ro", uri=True)) as sdb:
        src_d = {
            int(sid): int(widths[nm])
            for sid, nm in sdb.execute("SELECT id, name FROM sources")
            if nm in widths
        }
        alerts = [
            (int(i), int(t), "" if h is None else str(h), "" if p is None else str(p))
            for i, t, h, p in sdb.execute("SELECT id, t, h, p FROM alarm ORDER BY id")
        ]
        _copy_tsv(con, "alert", alerts, tsv_p)

        bkt_map = defaultdict(list)
        for lid, lt, h, p, port, sid in sdb.execute("SELECT id, t, h, p, port, s FROM log ORDER BY t, id"):
            if int(sid) not in src_d or not h:
                continue
            dl = src_d[int(sid)]
            p_norm = "" if p is None else str(p)
            pt_val = None if (port is None or int(port) < 0) else int(port)
            bkt_map[(str(h), p_norm, pt_val, int(lt), dl)].append(int(lid))

        bkt_rows = [
            (min(ids), bs, bh, bp, bpt, bdl)
            for (bh, bp, bpt, bs, bdl), ids in sorted(
                bkt_map.items(), key=lambda x: (x[0][0], x[0][1], x[0][3], -1 if x[0][2] is None else x[0][2])
            )
        ]
        _copy_tsv(con, "log", bkt_rows, tsv_p)

        nets = []
        for gid, h, p, lo, hi, nav in sdb.execute("SELECT g, h, p, lo, hi, nav FROM blocks ORDER BY g"):
            if not h or not p or not nav:
                continue
            slots = list(SUB_SLOT.iter_unpack(nav))
            if not slots:
                continue
            t_blob, = sdb.execute("SELECT t FROM exact WHERE g=?", (gid,)).fetchone()
            ts = decode_exact_ts(t_blob, int(lo), int(hi), len(slots))
            for (nid, rport, _, _, _), nt in zip(slots, ts):
                nets.append((int(nid), int(nt), str(h), str(p), None if int(rport) < 0 else int(rport)))
        nets.sort(key=lambda r: (r[2], r[3], r[1], r[0]))
        _copy_tsv(con, "net", nets, tsv_p)

    con.execute("CREATE INDEX alert_id_idx ON alert(id)")
    con.execute("CREATE INDEX log_hpt_idx ON log(h, p, t)")
    con.execute("CREATE INDEX net_hpt_idx ON net(h, p, t)")
    con.execute("CHECKPOINT")
    con.close()


def _run_suite_2_nezha_sweep_and_duck_bkt_p1c2(td: Path, work_dir: Path, results_dir: Path) -> dict:
    from lit_baseline import LitWitnessBaseline
    from r5_measure import CACHE_KIB
    from r13_extensions import R13MatchedDuckPlan, make_directory_matched_runner
    from unified_witness_store import UnifiedWitnessStore

    print("[R18-2] Running complete Nezha 7-way interleaved isolation + Gifted-Bucket DuckDB P1+C2 ...", flush=True)
    nz_raw_db = work_dir / "nezha/nezha.sqlite"
    nz_truth = json.loads((work_dir / "nezha/nezha_truth.json").read_bytes())
    nz_roots = [int(r) for r in nz_truth["roots"]]
    nz_widths = dict(nz_truth["uncertainty_us_by_source"])
    W_nz, D_nz = 5_000_000, 1_000_000

    with closing(sqlite3.connect(nz_raw_db.resolve().as_uri() + "?mode=ro", uri=True)) as ndb:
        nz_rows = ndb.execute("SELECT id,kind,source,t,peer,host,port,raw FROM evidence ORDER BY t,id").fetchall()

    zmb_p = td / "nz_zmb_iso.sqlite"
    dir_p = td / "nz_dir_iso.sqlite"
    for p_out, b_dir in ((zmb_p, False), (dir_p, True)):
        st = UnifiedWitnessStore.create(p_out, enable_log_buckets=True, sub_group=4, cache_kib=CACHE_KIB)
        st.append("e1", nz_rows)
        if b_dir:
            st.build_directory_summaries()
        st.close()

    with closing(UnifiedWitnessStore.open(dir_p, cache_kib=CACHE_KIB, use_native=True)) as st_d, \
         closing(UnifiedWitnessStore.open(zmb_p, cache_kib=CACHE_KIB, use_native=True)) as st_zma, \
         closing(UnifiedWitnessStore.open(zmb_p, cache_kib=CACHE_KIB, use_native=True)) as st_zms, \
         LitWitnessBaseline(bucketed=False, live_cap=0, m_bits=12) as hint_r, \
         LitWitnessBaseline(bucketed=True, live_cap=0, m_bits=12) as hint_b, \
         LitWitnessBaseline(bucketed=False, live_cap=128, m_bits=10) as lit_r, \
         LitWitnessBaseline(bucketed=True, live_cap=128, m_bits=10) as lit_b:
        hint_r.append_rows(nz_rows, nz_widths, force_seal=True)
        hint_b.append_rows(nz_rows, nz_widths, force_seal=True)
        ck = len(nz_rows) // 16
        for e in range(16):
            b = nz_rows[e * ck : (e + 1) * ck if e < 15 else len(nz_rows)]
            lit_r.append_rows(b, nz_widths, force_seal=False)
            lit_b.append_rows(b, nz_widths, force_seal=False)

        fns = {
            "hint_raw": lambda a: hint_r.query_p1c2(a, W_nz, D_nz),
            "hint_bkt": lambda a: hint_b.query_p1c2(a, W_nz, D_nz),
            "lit_raw": lambda a: lit_r.query_p1c2(a, W_nz, D_nz),
            "lit_bkt": lambda a: lit_b.query_p1c2(a, W_nz, D_nz),
            "zm_bkt": make_directory_matched_runner(st_zma, "P1+C2", nz_widths, W_nz, D_nz, mode="always_time"),
            "zmswp_bkt": make_directory_matched_runner(st_zms, "P1+C2", nz_widths, W_nz, D_nz, mode="run_sweep"),
            "directory": make_directory_matched_runner(st_d, "P1+C2", nz_widths, W_nz, D_nz, mode="directory"),
        }
        for aid in nz_roots:
            ra, rs, rd = fns["zm_bkt"](aid), fns["zmswp_bkt"](aid), fns["directory"](aid)
            assert ra == rs == rd, f"Nezha C11 matched-runner parity mismatch aid={aid}: {ra} vs {rs} vs {rd}"

        names = list(fns.keys())
        samples = {k: [] for k in names}
        rng = random.Random("r13-f-nezha-iso")
        for r in range(-2, 9):
            order = list(names)
            rng.shuffle(order)
            for nm in order:
                fn = fns[nm]
                t0 = time.perf_counter_ns()
                for aid in nz_roots:
                    fn(aid)
                dt_ms = (time.perf_counter_ns() - t0) / 1e6
                if r >= 0:
                    samples[nm].append(dt_ms)

    nz_3way = {k: round(median(v), 2) for k, v in samples.items()}
    print(f"  [Nezha 7-way disk (C11 matched)] zm_bkt={nz_3way['zm_bkt']} ms, zmswp_bkt={nz_3way['zmswp_bkt']} ms, dir={nz_3way['directory']} ms", flush=True)

    # Gifted-Bucket DuckDB 1.5.6 P1+C2 control on CAM-LDS (48) and Nezha (256) via C API R13MatchedDuckPlan (ASOF JOIN)
    multi = json.loads((results_dir / "r5_stores.json").read_bytes())
    caml_roots = [int(r) for r in multi["cases"]["caml"]["roots"]]
    caml_widths = dict(multi["cases"]["caml"]["widths_us"])
    caml_bkt_sq = td / "caml_p1c2_src.sqlite"
    _ensure_log_buckets_v2_copy(work_dir / "upgraded/caml.sqlite", caml_bkt_sq)

    gifted_p1c2 = {}
    for cname, sq_p, roots, widths, win_us, slk_us in (
        ("caml", caml_bkt_sq, caml_roots, caml_widths, 30_000_000, 1_000_000),
        ("nezha", dir_p, nz_roots, nz_widths, W_nz, D_nz),
    ):
        dk_p = td / f"{cname}_gifted_p1c2.duckdb"
        _build_duckdb_gifted_p1c2_store(sq_p, dk_p, widths)
        max_d = max(int(v) for v in widths.values())
        with R13MatchedDuckPlan(dk_p, "P1+C2", win_us, slk_us, max_d, mem_mb=2048) as dk_plan, \
             closing(UnifiedWitnessStore.open(sq_p, cache_kib=CACHE_KIB, use_native=True)) as st_chk:
            dir_fn = make_directory_matched_runner(st_chk, "P1+C2", widths, win_us, slk_us, mode="directory")
            for aid in roots:
                _, _, dir_edges, dir_grps, _ = dir_fn(aid)
                st_rc, _, dk_edges, dk_grps, _ = dk_plan.query(aid)
                assert st_rc == 0 and dk_edges == dir_edges and dk_grps == dir_grps, (
                    f"Gifted DuckDB C-API P1+C2 mismatch on {cname} aid={aid}: "
                    f"edges {dk_edges}!={dir_edges}, grps {dk_grps}!={dir_grps}"
                )

            dk_times = []
            for r in range(-1, 7):
                t0 = time.perf_counter_ns()
                for aid in roots:
                    dk_plan.query(aid)
                dt_ms = (time.perf_counter_ns() - t0) / 1e6
                if r >= 0:
                    dk_times.append(dt_ms)
        gifted_p1c2[cname] = round(median(dk_times), 2)
        print(f"  [Gifted-Bucket DuckDB C-API ASOF P1+C2] {cname}: {gifted_p1c2[cname]} ms", flush=True)

    return {
        "nezha_3way_bucketed_disk_ms": nz_3way,
        "duckdb_gifted_buckets_p1c2_ms": gifted_p1c2,
    }


def _reader_worker(db_path_str: str, pos_aid: int, widths: dict, win_us: int, slk_us: int, n_iters: int, out_q):
    from r13_extensions import R13OnlineEngine

    db_p = Path(db_path_str)
    anomalies = 0
    checked = 0
    with R13OnlineEngine(db_p, cache_kib=16384) as eng:
        for _ in range(n_iters):
            try:
                res = eng.query_p1c2(pos_aid, win_us, slk_us, widths)
            except Exception:
                anomalies += 1
                continue
            ep = res["pinned_epoch"]
            # Check that epoch >= 8 always has slices and non-empty edges for pos_aid (which lives in epoch 8)
            if ep >= 8 and (res["n_buckets"] <= 0 or res["total_packets"] <= 0):
                anomalies += 1
            checked += 1
    out_q.put((checked, anomalies))


def _run_suite_3_atomic_online_wal(td: Path, work_dir: Path) -> dict:
    from cptc_transfer import D, W, WIDTH
    from online_atomic_epochs import (
        atomic_append_online_epoch,
        atomic_drop_online_epochs_before,
        create_atomic_online_store,
    )
    from r13_extensions import R13OnlineEngine

    print("[R18-3] Running 30 subprocess SIGKILL trials + concurrent WAL reader snapshot audit on online_atomic_epochs.py ...", flush=True)

    # Build deterministic 32,000-row multi-epoch fixture with guaranteed positive alerts in every epoch
    small_rows = []
    rid = 100_000
    base_t = 1_700_000_000_000_000
    for e in range(8):
        ep_t = base_t + e * 60_000_000
        # 200 whole-second logs (20 per bucket across 10 buckets)
        for b in range(10):
            lt = ep_t + b * 1_000_000
            for _ in range(20):
                small_rows.append((rid, "log", "sec", lt, "10.0.0.2", "h0", 443, b"log-row-payload-64B" * 3))
                rid += 1
        # 3,795 microsecond events
        for k in range(3795):
            pt = ep_t + (k * 10_000_000) // 3795
            small_rows.append((rid, "net", "pcap", pt, "10.0.0.2", "h0", 443, b"pkt-row-payload-64B" * 3))
            rid += 1
        # 5 alerts per epoch (guaranteed positive!)
        for a in range(5):
            aid = 8_000_000 + e * 100 + a
            small_rows.append((aid, "alert", "alert_src", ep_t + 8_000_000 + a * 100_000, "10.0.0.2", "h0", 443, b"alert-body"))

    pos_aid = 8_000_700  # lives in epoch 8 (survives GC of epochs < 5!)
    widths = {"sec": 999_999}

    w_pre_commit = """
import os, signal, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from unified_witness_store import UnifiedWitnessStore
from online_atomic_epochs import atomic_append_online_epoch
dbp = Path(sys.argv[2])
st = UnifiedWitnessStore.open(dbp, readonly=False, use_native=False)
st.db.execute("PRAGMA synchronous=FULL")
orig_commit = None
class KillBeforeCommit:
    pass
# Execute the exact single-transaction body up to right before COMMIT, then SIGKILL!
ep_t = 1_700_000_000_000_000 + 8 * 60_000_000
st.db.execute("BEGIN IMMEDIATE")
st.db.execute("INSERT INTO identities VALUES(9900001),(9900002),(9900003)")
st.db.execute("INSERT INTO log VALUES(9900001, ?, 'h0', '10.0.0.2', 443, 1, 9)", (ep_t,))
st.db.execute("INSERT INTO log_bucket_epochs VALUES('h0', 0, '10.0.0.2', ?, 443, 1, 9, 9900001, 1, NULL)", (ep_t,))
st.db.execute("INSERT INTO alarm VALUES(9900003, ?, 'h0', '10.0.0.2', 443, 2, 9)", (ep_t + 2_000_000,))
st.db.execute("INSERT INTO clock VALUES(9, 3)")
os.kill(os.getpid(), signal.SIGKILL)
"""

    w_post_commit = """
import os, signal, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from unified_witness_store import UnifiedWitnessStore
from online_atomic_epochs import atomic_append_online_epoch
dbp = Path(sys.argv[2])
st = UnifiedWitnessStore.open(dbp, readonly=False, use_native=False)
st.db.execute("PRAGMA synchronous=FULL")
ep_t = 1_700_000_000_000_000 + 8 * 60_000_000
rows9 = [
    (9800001, "log", "sec", ep_t, "10.0.0.2", "h0", 443, b"log9-a"),
    (9800002, "log", "sec", ep_t, "10.0.0.2", "h0", 443, b"log9-b"),
    (9800003, "net", "pcap", ep_t + 500_000, "10.0.0.2", "h0", 443, b"pkt9-a"),
    (9800004, "net", "pcap", ep_t + 600_000, "10.0.0.2", "h0", 443, b"pkt9-b"),
    (9800005, "net", "pcap", ep_t + 700_000, "10.0.0.2", "h0", 443, b"pkt9-c"),
    (9800099, "alert", "alert_src", ep_t + 1_000_000, "10.0.0.2", "h0", 443, b"alert9"),
]
atomic_append_online_epoch(st, "e9", rows9)
os.kill(os.getpid(), signal.SIGKILL)
"""

    w_mid_gc = """
import os, signal, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from unified_witness_store import UnifiedWitnessStore
dbp = Path(sys.argv[2])
st = UnifiedWitnessStore.open(dbp, readonly=False, use_native=False)
st.db.execute("PRAGMA synchronous=FULL")
st.db.execute("BEGIN IMMEDIATE")
st.db.execute("DELETE FROM log_bucket_epochs WHERE epoch < 5")
st.db.execute("DELETE FROM blocks WHERE epoch < 5")
st.db.execute("UPDATE retention_meta SET min_retained_epoch = 5")
os.kill(os.getpid(), signal.SIGKILL)
"""

    scenarios = [
        ("pre_commit_atomic_online_full", w_pre_commit),
        ("post_commit_atomic_online_full", w_post_commit),
        ("mid_gc_pinned_reader_atomic_online_full", w_mid_gc),
    ]

    sigkill_matrix = {}
    b_ck = len(small_rows) // 8
    for sc_name, wcode in scenarios:
        passed = 0
        rec_ms = []
        for tr in range(10):
            dbp = td / f"atomic_{sc_name}_{tr}.sqlite"
            st_b = create_atomic_online_store(dbp, sub_group=4, cache_kib=16384, synchronous="FULL")
            for e in range(8):
                atomic_append_online_epoch(
                    st_b, f"e{e+1}", small_rows[e * b_ck : (e + 1) * b_ck if e < 7 else len(small_rows)]
                )
            st_b.close()

            with R13OnlineEngine(dbp, cache_kib=16384) as eng_pre:
                pre_p1c2 = eng_pre.query_p1c2(pos_aid, W, D, widths)
                pre_dag = eng_pre.query_pset_dag(pos_aid, W, D, widths)
            with closing(sqlite3.connect(str(dbp))) as c0:
                pre_slices = int(c0.execute("SELECT count(*) FROM log_bucket_epochs").fetchone()[0])

            pin_con = (
                sqlite3.connect(f"file:{dbp.resolve()}?mode=ro", uri=True)
                if sc_name == "mid_gc_pinned_reader_atomic_online_full"
                else None
            )
            try:
                if pin_con is not None:
                    pin_con.execute("BEGIN DEFERRED")
                    assert int(pin_con.execute("SELECT count(*) FROM log_bucket_epochs").fetchone()[0]) == pre_slices
                proc = subprocess.run([sys.executable, "-c", wcode, str(ROOT / "engine"), str(dbp)])
                assert proc.returncode == -signal.SIGKILL
                if pin_con is not None:
                    assert int(pin_con.execute("SELECT count(*) FROM log_bucket_epochs").fetchone()[0]) == pre_slices
                    pin_con.execute("ROLLBACK")
            finally:
                if pin_con is not None:
                    pin_con.close()

            t_r0 = time.perf_counter_ns()
            with closing(sqlite3.connect(str(dbp))) as con:
                ic = con.execute("PRAGMA integrity_check").fetchone()[0]
                max_ep = int(con.execute("SELECT max(epoch) FROM clock").fetchone()[0])
                min_ep = int(con.execute("SELECT min_retained_epoch FROM retention_meta").fetchone()[0])
                slice_eps = [int(r[0]) for r in con.execute("SELECT DISTINCT epoch FROM log_bucket_epochs ORDER BY epoch")]
                post_slices = int(con.execute("SELECT count(*) FROM log_bucket_epochs").fetchone()[0])
            rec_ms.append((time.perf_counter_ns() - t_r0) / 1e6)

            assert ic == "ok", f"integrity_check failed: {ic}"
            assert slice_eps == list(range(min_ep, max_ep + 1)), f"Torn epoch slices! {slice_eps} vs {min_ep}..{max_ep}"

            with R13OnlineEngine(dbp, cache_kib=16384) as eng_post:
                post_p1c2 = eng_post.query_p1c2(pos_aid, W, D, widths)
                post_dag = eng_post.query_pset_dag(pos_aid, W, D, widths)
                assert post_p1c2["digest"] == pre_p1c2["digest"]
                assert post_dag["digest"] == pre_dag["digest"]
                if sc_name == "post_commit_atomic_online_full":
                    assert max_ep == 9 and post_slices == pre_slices + 1
                    r9 = eng_post.query_pset_dag(9800099, W, D, widths)
                    assert r9["total_edges"] == 6 and r9["n_buckets"] == 1
                else:
                    assert max_ep == 8 and min_ep == 1 and post_slices == pre_slices
            passed += 1

        sigkill_matrix[sc_name] = {
            "trials": 10,
            "passed": passed,
            "median_recovery_ms": round(median(rec_ms), 2),
        }

    # Live multi-process concurrent WAL readers + single-transaction writer/GC audit
    conc_db = td / "atomic_concurrent_wal.sqlite"
    st_c = create_atomic_online_store(conc_db, sub_group=4, cache_kib=16384, synchronous="FULL")
    for e in range(8):
        atomic_append_online_epoch(st_c, f"e{e+1}", small_rows[e * b_ck : (e + 1) * b_ck if e < 7 else len(small_rows)])

    ctx = mp.get_context("fork")
    out_q = ctx.Queue()
    procs = [
        ctx.Process(target=_reader_worker, args=(str(conc_db), pos_aid, widths, W, D, 120, out_q))
        for _ in range(4)
    ]
    for p in procs:
        p.start()

    for extra_e in range(8, 20):
        ep_t = base_t + extra_e * 60_000_000
        erows = [
            (9_000_000 + extra_e * 10 + 1, "log", "sec", ep_t, "10.0.0.2", "h0", 443, b"log-live" * 4),
            (9_000_000 + extra_e * 10 + 2, "log", "sec", ep_t, "10.0.0.2", "h0", 443, b"log-live" * 4),
            (9_000_000 + extra_e * 10 + 3, "net", "pcap", ep_t + 200_000, "10.0.0.2", "h0", 443, b"pkt-live" * 4),
            (9_000_000 + extra_e * 10 + 4, "alert", "alert_src", ep_t + 500_000, "10.0.0.2", "h0", 443, b"al-live"),
        ]
        atomic_append_online_epoch(st_c, f"e{extra_e+1}", erows)
        if extra_e >= 12:
            atomic_drop_online_epochs_before(st_c, min(8, extra_e - 8))

    st_c.close()
    tot_reads, tot_anomalies = 0, 0
    for _ in procs:
        chk, anom = out_q.get(timeout=30)
        tot_reads += chk
        tot_anomalies += anom
    for p in procs:
        p.join(timeout=10)
    assert tot_anomalies == 0, f"Detected {tot_anomalies} concurrent snapshot anomalies!"

    print(
        f"  [R18-3 SIGKILL & MVCC] 30/30 atomic online SIGKILL trials passed; "
        f"{tot_reads} concurrent WAL reads observed 0 torn snapshots!",
        flush=True,
    )
    return {
        "sigkill_30_atomic_online_matrix": sigkill_matrix,
        "total_sigkill_trials_passed": sum(v["passed"] for v in sigkill_matrix.values()),
        "concurrent_wal_snapshot_audit": {
            "reader_processes": 4,
            "concurrent_reads_verified": tot_reads,
            "torn_snapshot_anomalies": tot_anomalies,
        },
    }


def render_tex(data: dict) -> str:
    c = data["e2e_sqlite_and_duckdb_count"]
    s2 = data["nezha_and_gifted_duckdb"]
    s3 = data["atomic_online_wal"]

    cm = c["caml"]
    cp = c["cptc"]
    nz = c["nezha"]
    mt = c["mta"]
    nz3 = s2["nezha_3way_bucketed_disk_ms"]
    gp = s2["duckdb_gifted_buckets_p1c2_ms"]

    lines = [
        f"\\newcommand{{\\reighteenCamlEtwoeAlwaysMs}}{{{cm['e2e_sqlite_c11_ms']['always_decode_ms']:.2f}}}",
        f"\\newcommand{{\\reighteenCamlEtwoeDeltaFMs}}{{{cm['e2e_sqlite_c11_ms']['delta_f_ms']:.2f}}}",
        f"\\newcommand{{\\reighteenCamlEtwoeSpeedup}}{{{cm['e2e_sqlite_c11_ms']['e2e_speedup_always_over_delta_f']:.2f}}}",
        f"\\newcommand{{\\reighteenCamlDuckBktCountMs}}{{{cm['duckdb_1t_2gb_count_ms']['gifted_buckets_sum_ms']:.1f}}}",
        f"\\newcommand{{\\reighteenCamlDuckBktOverEtwoe}}{{{cm['duckdb_1t_2gb_count_ms']['gifted_duck_over_e2e_dir_ratio']:.1f}}}",
        f"\\newcommand{{\\reighteenCptcEtwoeAlwaysMs}}{{{cp['e2e_sqlite_c11_ms']['always_decode_ms']:.2f}}}",
        f"\\newcommand{{\\reighteenCptcEtwoeDeltaFMs}}{{{cp['e2e_sqlite_c11_ms']['delta_f_ms']:.2f}}}",
        f"\\newcommand{{\\reighteenNezhaEtwoeAlwaysMs}}{{{nz['e2e_sqlite_c11_ms']['always_decode_ms']:.2f}}}",
        f"\\newcommand{{\\reighteenNezhaEtwoeDeltaFMs}}{{{nz['e2e_sqlite_c11_ms']['delta_f_ms']:.2f}}}",
        f"\\newcommand{{\\reighteenMtaEtwoeAlwaysMs}}{{{mt['e2e_sqlite_c11_ms']['always_decode_ms']:.2f}}}",
        f"\\newcommand{{\\reighteenMtaEtwoeDeltaFMs}}{{{mt['e2e_sqlite_c11_ms']['delta_f_ms']:.2f}}}",
        f"\\newcommand{{\\reighteenNezhaZmBktMs}}{{{nz3['zm_bkt']:.2f}}}",
        f"\\newcommand{{\\reighteenNezhaSweepBktMs}}{{{nz3['zmswp_bkt']:.2f}}}",
        f"\\newcommand{{\\reighteenNezhaDirMs}}{{{nz3['directory']:.2f}}}",
        f"\\newcommand{{\\reighteenDuckGiftedPoneCtwoCamlMs}}{{{gp['caml']:.1f}}}",
        f"\\newcommand{{\\reighteenDuckGiftedPoneCtwoNezhaMs}}{{{gp['nezha']:.1f}}}",
        f"\\newcommand{{\\reighteenAtomicSigkillPassed}}{{{s3['total_sigkill_trials_passed']}}}",
        f"\\newcommand{{\\reighteenConcurrentReadsVerified}}{{{s3['concurrent_wal_snapshot_audit']['concurrent_reads_verified']}}}",
    ]
    return "\n".join(lines) + "\n"


def run_all(work_dir: Path, results_dir: Path, out_json: Path, out_tex: Path) -> None:
    with tempfile.TemporaryDirectory(prefix="r18_controls_") as td_s:
        td = Path(td_s)
        s1 = _run_suite_1_e2e_count(td, work_dir, results_dir)
        s2 = _run_suite_2_nezha_sweep_and_duck_bkt_p1c2(td, work_dir, results_dir)
        s3 = _run_suite_3_atomic_online_wal(td, work_dir)

    payload = {
        "experiment": "e2e_count_controls_nezha_isolation_and_atomic_online_wal_audit",
        "driver_sha256": {
            "r18_complete_controls.py": sha256_file(Path(__file__).resolve()),
        },
        "engine_sha256": {
            "online_atomic_epochs.py": sha256_file(ROOT / "engine/online_atomic_epochs.py"),
        },
        "e2e_sqlite_and_duckdb_count": s1,
        "nezha_and_gifted_duckdb": s2,
        "atomic_online_wal": s3,
    }
    out_json.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    out_tex.write_text(render_tex(payload), encoding="utf-8")
    print(f"Wrote {out_json} and {out_tex} successfully.")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--work-dir", type=Path, default=ROOT / "work")
    ap.add_argument("--results", type=Path, default=ROOT / "results")
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--tex", type=Path, required=True)
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()
    if args.check:
        data = json.loads(args.out.read_bytes())
        assert data["atomic_online_wal"]["total_sigkill_trials_passed"] == 30
        assert data["atomic_online_wal"]["concurrent_wal_snapshot_audit"]["torn_snapshot_anomalies"] == 0
        for cname in ("caml", "cptc", "nezha", "mta"):
            assert data["e2e_sqlite_and_duckdb_count"][cname]["e2e_sqlite_c11_ms"]["delta_f_ms"] > 0
        expected = render_tex(data)
        actual = args.tex.read_text(encoding="utf-8")
        if actual != expected:
            raise ValueError(f"Generated TeX mismatch in {args.tex}")
        return
    run_all(args.work_dir, args.results, args.out, args.tex)


if __name__ == "__main__":
    main()
