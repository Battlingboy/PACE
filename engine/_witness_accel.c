/*
 * _witness_accel.c — Native C11 execution kernel for UnifiedWitnessStore (R7 / ABI v7).
 *
 * Key R7 mechanisms:
 *   1. Zero-copy SQLite B-tree cursor scans via libsqlite3.so.0 (dlopen ABI)
 *   2. Exact 128-bit overflow-safe timestamp arithmetic (__int128)
 *   3. Temporal Equivalence Bucket aggregation over covering `log_guard_hpt` / `log_hp_t`
 *      indexes (collapsing O(m) same-(peer, port, t, width) logs to O(B) buckets before
 *      min-heap Run-Sweep construction while retaining all eligible log IDs)
 *   4. Full covering `blocks_directory` scan with inline `dir_ids` (zero `blocks` table probes
 *      on certified blocks) and port-homogeneous block certification
 *   5. Persistent OpenSSL EVP_MD_CTX + persistent raw-DEFLATE (`wbits=-15`) preset-dictionary
 *      `textbody(id, codec, raw)` inflater + range-batched `textbody` & `blockchunk` cursors
 *   6. Native C11 parent-group intersection (`C2` groups), factorized block-certificate runs,
 *      and C11 Set-Valued Block-Certified & Materialized Complete Feasible-Parent Sets
 */

#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <zlib.h>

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

static inline u64 abs_diff_u64(i64 a, i64 b) {
    i128 d = (i128)a - (i128)b;
    if (d < 0) d = -d;
    return (u64)d;
}

/* ==================== Minimal SQLite3 C ABI via dlopen ==================== */
typedef struct sqlite3 sqlite3;
typedef struct sqlite3_stmt sqlite3_stmt;

#define SQLITE_OK         0
#define SQLITE_ROW        100
#define SQLITE_DONE       101
#define SQLITE_NULL       5
#define SQLITE_OPEN_READONLY 0x00000001
#define SQLITE_OPEN_URI      0x00000040
#define SQLITE_OPEN_NOMUTEX  0x00008000
#define SQLITE_STATIC     ((void(*)(void *))0)
#define SQLITE_TRANSIENT  ((void(*)(void *))-1)
#define SQLITE_DBSTATUS_CACHE_HIT  7
#define SQLITE_DBSTATUS_CACHE_MISS 8

static int (*p_sqlite3_open_v2)(const char*, sqlite3**, int, const char*);
static int (*p_sqlite3_close_v2)(sqlite3*);
static int (*p_sqlite3_exec)(sqlite3*, const char*, int (*)(void*,int,char**,char**), void*, char**);
static const char* (*p_sqlite3_errmsg)(sqlite3*);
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
static int (*p_sqlite3_db_status)(sqlite3*, int, int*, int*, int);

int waccel_version(void) { return 10; }

static char *column_text_copy(sqlite3_stmt *st, int column, int *length) {
    if (p_sqlite3_column_type(st, column) == SQLITE_NULL) {
        *length = 0;
        return NULL;
    }
    const char *value = (const char*)p_sqlite3_column_text(st, column);
    *length = p_sqlite3_column_bytes(st, column);
    if (!value) {
        *length = 0;
        return NULL;
    }
    char *copy = (char*)malloc((size_t)*length + 1);
    if (*length > 0) memcpy(copy, value, (size_t)*length);
    copy[*length] = '\0';
    return copy;
}

/* ==================== OpenSSL EVP SHA-256 + Built-in Fallback ==================== */
typedef struct evp_md_ctx_st EVP_MD_CTX;
typedef struct evp_md_st EVP_MD;
static EVP_MD_CTX* (*p_EVP_MD_CTX_new)(void);
static void (*p_EVP_MD_CTX_free)(EVP_MD_CTX*);
static const EVP_MD* (*p_EVP_sha256)(void);
static int (*p_EVP_DigestInit_ex)(EVP_MD_CTX*, const EVP_MD*, void*);
static int (*p_EVP_DigestUpdate)(EVP_MD_CTX*, const void*, size_t);
static int (*p_EVP_DigestFinal_ex)(EVP_MD_CTX*, unsigned char*, unsigned int*);
static const EVP_MD *g_evp_sha256 = NULL;
static int g_has_evp = 0;

/* Optional ZSTD dictionary decompression via dlopen("libzstd.so.1") */
static unsigned (*p_ZSTD_isError)(size_t);
static void* (*p_ZSTD_createDCtx)(void);
static size_t (*p_ZSTD_freeDCtx)(void*);
static void* (*p_ZSTD_createDDict)(const void*, size_t);
static size_t (*p_ZSTD_freeDDict)(void*);
static size_t (*p_ZSTD_decompress_usingDDict)(void*, void*, size_t, const void*, size_t, const void*);
static size_t (*p_ZSTD_decompressDCtx)(void*, void*, size_t, const void*, size_t);
static unsigned long long (*p_ZSTD_getFrameContentSize)(const void*, size_t);
static int g_has_zstd = 0;

static int g_inited = 0;

typedef struct {
    uint32_t state[8];
    uint64_t bitcount;
    uint8_t buffer[64];
} Sha256Fallback;

static const uint32_t K256[64] = {
    0x428a2f98UL,0x71374491UL,0xb5c0fbcfUL,0xe9b5dba5UL,0x3956c25bUL,0x59f111f1UL,0x923f82a4UL,0xab1c5ed5UL,
    0xd807aa98UL,0x12835b01UL,0x243185beUL,0x550c7dc3UL,0x72be5d74UL,0x80deb1feUL,0x9bdc06a7UL,0xc19bf174UL,
    0xe49b69c1UL,0xefbe4786UL,0x0fc19dc6UL,0x240ca1ccUL,0x2de92c6fUL,0x4a7484aaUL,0x5cb0a9dcUL,0x76f988daUL,
    0x983e5152UL,0xa831c66dUL,0xb00327c8UL,0xbf597fc7UL,0xc6e00bf3UL,0xd5a79147UL,0x06ca6351UL,0x14292967UL,
    0x27b70a85UL,0x2e1b2138UL,0x4d2c6dfcUL,0x53380d13UL,0x650a7354UL,0x766a0abbUL,0x81c2c92eUL,0x92722c85UL,
    0xa2bfe8a1UL,0xa81a664bUL,0xc24b8b70UL,0xc76c51a3UL,0xd192e819UL,0xd6990624UL,0xf40e3585UL,0x106aa070UL,
    0x19a4c116UL,0x1e376c08UL,0x2748774cUL,0x34b0bcb5UL,0x391c0cb3UL,0x4ed8aa4aUL,0x5b9cca4fUL,0x682e6ff3UL,
    0x748f82eeUL,0x78a5636fUL,0x84c87814UL,0x8cc70208UL,0x90befffaUL,0xa4506cebUL,0xbef9a3f7UL,0xc67178f2UL
};

static inline uint32_t rotr32(uint32_t x, uint32_t n) { return (x >> n) | (x << (32 - n)); }

static void sha256_transform(Sha256Fallback *ctx, const uint8_t data[64]) {
    uint32_t w[64];
    for (int i = 0; i < 16; ++i) {
        w[i] = ((uint32_t)data[i*4] << 24) | ((uint32_t)data[i*4+1] << 16) |
               ((uint32_t)data[i*4+2] << 8) | (uint32_t)data[i*4+3];
    }
    for (int i = 16; i < 64; ++i) {
        uint32_t s0 = rotr32(w[i-15], 7) ^ rotr32(w[i-15], 18) ^ (w[i-15] >> 3);
        uint32_t s1 = rotr32(w[i-2], 17) ^ rotr32(w[i-2], 19) ^ (w[i-2] >> 10);
        w[i] = w[i-16] + s0 + w[i-7] + s1;
    }
    uint32_t a = ctx->state[0], b = ctx->state[1], c = ctx->state[2], d = ctx->state[3];
    uint32_t e = ctx->state[4], f = ctx->state[5], g = ctx->state[6], h = ctx->state[7];
    for (int i = 0; i < 64; ++i) {
        uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t temp1 = h + S1 + ch + K256[i] + w[i];
        uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t temp2 = S0 + maj;
        h = g; g = f; f = e; e = d + temp1;
        d = c; c = b; b = a; a = temp1 + temp2;
    }
    ctx->state[0] += a; ctx->state[1] += b; ctx->state[2] += c; ctx->state[3] += d;
    ctx->state[4] += e; ctx->state[5] += f; ctx->state[6] += g; ctx->state[7] += h;
}

typedef struct {
    EVP_MD_CTX *evp;
    int owns_evp;
    Sha256Fallback fb;
} Hasher;

static void hasher_init_reuse(Hasher *h, EVP_MD_CTX *shared_ctx) {
    memset(h, 0, sizeof(*h));
    if (g_has_evp) {
        if (shared_ctx) {
            h->evp = shared_ctx;
            h->owns_evp = 0;
        } else {
            h->evp = p_EVP_MD_CTX_new();
            h->owns_evp = 1;
        }
        if (h->evp) {
            p_EVP_DigestInit_ex(h->evp, g_evp_sha256, NULL);
            return;
        }
    }
    h->evp = NULL;
    h->owns_evp = 0;
    h->fb.state[0] = 0x6a09e667UL; h->fb.state[1] = 0xbb67ae85UL;
    h->fb.state[2] = 0x3c6ef372UL; h->fb.state[3] = 0xa54ff53aUL;
    h->fb.state[4] = 0x510e527fUL; h->fb.state[5] = 0x9b05688cUL;
    h->fb.state[6] = 0x1f83d9abUL; h->fb.state[7] = 0x5be0cd19UL;
    h->fb.bitcount = 0;
}

static inline void hasher_update(Hasher *h, const void *data, size_t len) {
    if (!len) return;
    if (h->evp) {
        p_EVP_DigestUpdate(h->evp, data, len);
        return;
    }
    const uint8_t *p = (const uint8_t*)data;
    size_t idx = (size_t)((h->fb.bitcount >> 3) & 63);
    h->fb.bitcount += (uint64_t)len << 3;
    if (idx) {
        size_t fill = 64 - idx;
        if (len < fill) {
            memcpy(h->fb.buffer + idx, p, len);
            return;
        }
        memcpy(h->fb.buffer + idx, p, fill);
        sha256_transform(&h->fb, h->fb.buffer);
        p += fill;
        len -= fill;
    }
    while (len >= 64) {
        sha256_transform(&h->fb, p);
        p += 64;
        len -= 64;
    }
    if (len) memcpy(h->fb.buffer, p, len);
}

static void hasher_final_hex(Hasher *h, char out_hex[65]) {
    uint8_t dig[32];
    if (h->evp) {
        unsigned int dlen = 0;
        p_EVP_DigestFinal_ex(h->evp, dig, &dlen);
        if (h->owns_evp) {
            p_EVP_MD_CTX_free(h->evp);
        }
        h->evp = NULL;
    } else {
        size_t idx = (size_t)((h->fb.bitcount >> 3) & 63);
        h->fb.buffer[idx++] = 0x80;
        if (idx > 56) {
            memset(h->fb.buffer + idx, 0, 64 - idx);
            sha256_transform(&h->fb, h->fb.buffer);
            idx = 0;
        }
        memset(h->fb.buffer + idx, 0, 56 - idx);
        for (int i = 0; i < 8; ++i) {
            h->fb.buffer[56 + i] = (uint8_t)(h->fb.bitcount >> (56 - 8 * i));
        }
        sha256_transform(&h->fb, h->fb.buffer);
        for (int i = 0; i < 8; ++i) {
            dig[i*4]   = (uint8_t)(h->fb.state[i] >> 24);
            dig[i*4+1] = (uint8_t)(h->fb.state[i] >> 16);
            dig[i*4+2] = (uint8_t)(h->fb.state[i] >> 8);
            dig[i*4+3] = (uint8_t)(h->fb.state[i]);
        }
    }
    static const char hex[] = "0123456789abcdef";
    for (int i = 0; i < 32; ++i) {
        out_hex[i*2]   = hex[dig[i] >> 4];
        out_hex[i*2+1] = hex[dig[i] & 15];
    }
    out_hex[64] = '\0';
}

int waccel_init(void) {
    if (g_inited) return 0;
    void *sq = dlopen("libsqlite3.so.0", RTLD_LAZY | RTLD_GLOBAL);
    if (!sq) sq = dlopen("libsqlite3.so", RTLD_LAZY | RTLD_GLOBAL);
    if (!sq) return -1;

#define LOAD_SYM(dst, name) do { \
    *(void**)(&dst) = dlsym(sq, name); \
    if (!dst) return -2; \
} while (0)

    LOAD_SYM(p_sqlite3_open_v2, "sqlite3_open_v2");
    LOAD_SYM(p_sqlite3_close_v2, "sqlite3_close_v2");
    LOAD_SYM(p_sqlite3_exec, "sqlite3_exec");
    LOAD_SYM(p_sqlite3_errmsg, "sqlite3_errmsg");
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
    LOAD_SYM(p_sqlite3_db_status, "sqlite3_db_status");
#undef LOAD_SYM

    void *cr = dlopen("libcrypto.so.3", RTLD_LAZY);
    if (!cr) cr = dlopen("libcrypto.so.1.1", RTLD_LAZY);
    if (cr) {
        *(void**)(&p_EVP_MD_CTX_new) = dlsym(cr, "EVP_MD_CTX_new");
        *(void**)(&p_EVP_MD_CTX_free) = dlsym(cr, "EVP_MD_CTX_free");
        *(void**)(&p_EVP_sha256) = dlsym(cr, "EVP_sha256");
        *(void**)(&p_EVP_DigestInit_ex) = dlsym(cr, "EVP_DigestInit_ex");
        *(void**)(&p_EVP_DigestUpdate) = dlsym(cr, "EVP_DigestUpdate");
        *(void**)(&p_EVP_DigestFinal_ex) = dlsym(cr, "EVP_DigestFinal_ex");
        if (p_EVP_MD_CTX_new && p_EVP_MD_CTX_free && p_EVP_sha256 &&
            p_EVP_DigestInit_ex && p_EVP_DigestUpdate && p_EVP_DigestFinal_ex) {
            g_evp_sha256 = p_EVP_sha256();
            if (g_evp_sha256) g_has_evp = 1;
        }
    }

    void *zs = dlopen("libzstd.so.1", RTLD_LAZY);
    if (!zs) zs = dlopen("libzstd.so", RTLD_LAZY);
    if (zs) {
        *(void**)(&p_ZSTD_isError) = dlsym(zs, "ZSTD_isError");
        *(void**)(&p_ZSTD_createDCtx) = dlsym(zs, "ZSTD_createDCtx");
        *(void**)(&p_ZSTD_freeDCtx) = dlsym(zs, "ZSTD_freeDCtx");
        *(void**)(&p_ZSTD_createDDict) = dlsym(zs, "ZSTD_createDDict");
        *(void**)(&p_ZSTD_freeDDict) = dlsym(zs, "ZSTD_freeDDict");
        *(void**)(&p_ZSTD_decompress_usingDDict) = dlsym(zs, "ZSTD_decompress_usingDDict");
        *(void**)(&p_ZSTD_decompressDCtx) = dlsym(zs, "ZSTD_decompressDCtx");
        *(void**)(&p_ZSTD_getFrameContentSize) = dlsym(zs, "ZSTD_getFrameContentSize");
        if (p_ZSTD_isError && p_ZSTD_createDCtx && p_ZSTD_freeDCtx &&
            p_ZSTD_createDDict && p_ZSTD_freeDDict &&
            p_ZSTD_decompress_usingDDict && p_ZSTD_decompressDCtx && p_ZSTD_getFrameContentSize) {
            g_has_zstd = 1;
        }
    }
    g_inited = 1;
    return 0;
}

/* ==================== Core Data Structures ==================== */
typedef struct {
    i64 observed;
    i64 record_id;
    i128 earliest;
    i128 latest;
    i128 pkt_lo;
    i128 pkt_hi;
    i64 window;
    i64 slack;
} ParentEntry;

static inline int parent_less(const ParentEntry *a, const ParentEntry *b) {
    if (a->observed != b->observed) return a->observed < b->observed;
    return a->record_id < b->record_id;
}

static inline void parent_feasible(const ParentEntry *p, i128 pkt_t, i64 *out_lo, i64 *out_hi) {
    i128 lo = p->earliest;
    i128 t_minus = pkt_t - (i128)p->slack;
    if (t_minus > lo) lo = t_minus;

    i128 hi = p->latest;
    i128 t_plus = pkt_t + (i128)p->window;
    if (t_plus < hi) hi = t_plus;

    *out_lo = clamp_i64(lo);
    *out_hi = clamp_i64(hi);
}

typedef struct {
    i128 *starts;
    int  *owners;
    int   len;
    int   cap;
} ParentRunsC;

typedef struct {
    i128 tick;
    int  entry_idx;
} StartEvent;

static int cmp_start_event(const void *a, const void *b) {
    const StartEvent *ea = (const StartEvent*)a;
    const StartEvent *eb = (const StartEvent*)b;
    if (ea->tick < eb->tick) return -1;
    if (ea->tick > eb->tick) return 1;
    return ea->entry_idx - eb->entry_idx;
}

static int cmp_i128(const void *a, const void *b) {
    i128 va = *(const i128*)a;
    i128 vb = *(const i128*)b;
    return (va > vb) - (va < vb);
}

typedef struct {
    int *data;
    int len;
    int cap;
} RunHeap;

static inline void heap_push(RunHeap *h, int idx, const ParentEntry *entries) {
    if (h->len == h->cap) {
        h->cap = h->cap ? h->cap * 2 : 32;
        h->data = (int*)realloc(h->data, (size_t)h->cap * sizeof(int));
    }
    int i = h->len++;
    while (i > 0) {
        int p = (i - 1) >> 1;
        if (!parent_less(&entries[idx], &entries[h->data[p]])) break;
        h->data[i] = h->data[p];
        i = p;
    }
    h->data[i] = idx;
}

static inline void heap_pop(RunHeap *h, const ParentEntry *entries) {
    int last = h->data[--h->len];
    int i = 0;
    while (1) {
        int l = (i << 1) + 1;
        if (l >= h->len) break;
        int r = l + 1;
        int best = (r < h->len && parent_less(&entries[h->data[r]], &entries[h->data[l]])) ? r : l;
        if (!parent_less(&entries[h->data[best]], &entries[last])) break;
        h->data[i] = h->data[best];
        i = best;
    }
    if (h->len > 0) h->data[i] = last;
}

static void runs_init(ParentRunsC *runs, const ParentEntry *entries, const int *indices, int count) {
    runs->starts = NULL;
    runs->owners = NULL;
    runs->len = 0;
    runs->cap = 0;
    if (count <= 0) return;

    StartEvent *ev = (StartEvent*)malloc((size_t)count * sizeof(StartEvent));
    i128 *ticks = (i128*)malloc((size_t)(2 * count) * sizeof(i128));
    int n_ev = 0, n_ticks = 0;
    for (int i = 0; i < count; ++i) {
        int idx = indices[i];
        if (entries[idx].pkt_lo <= entries[idx].pkt_hi) {
            ev[n_ev].tick = entries[idx].pkt_lo;
            ev[n_ev].entry_idx = idx;
            n_ev++;
            ticks[n_ticks++] = entries[idx].pkt_lo;
            ticks[n_ticks++] = entries[idx].pkt_hi + (i128)1;
        }
    }
    if (n_ev == 0) {
        free(ev);
        free(ticks);
        return;
    }
    qsort(ev, (size_t)n_ev, sizeof(StartEvent), cmp_start_event);
    qsort(ticks, (size_t)n_ticks, sizeof(i128), cmp_i128);

    int u_ticks = 0;
    for (int i = 0; i < n_ticks; ++i) {
        if (i == 0 || ticks[i] != ticks[i-1]) ticks[u_ticks++] = ticks[i];
    }

    runs->cap = u_ticks;
    runs->starts = (i128*)malloc((size_t)u_ticks * sizeof(i128));
    runs->owners = (int*)malloc((size_t)u_ticks * sizeof(int));

    RunHeap heap = {NULL, 0, 0};
    int ev_pos = 0;
    int prev_owner = -2;
    for (int i = 0; i < u_ticks; ++i) {
        i128 tick = ticks[i];
        while (ev_pos < n_ev && ev[ev_pos].tick == tick) {
            heap_push(&heap, ev[ev_pos].entry_idx, entries);
            ev_pos++;
        }
        while (heap.len > 0 && entries[heap.data[0]].pkt_hi < tick) {
            heap_pop(&heap, entries);
        }
        int cur_owner = (heap.len > 0) ? heap.data[0] : -1;
        if (i == 0 && cur_owner == -1) {
            prev_owner = -1;
            continue;
        }
        if (cur_owner != prev_owner) {
            runs->starts[runs->len] = tick;
            runs->owners[runs->len] = cur_owner;
            runs->len++;
            prev_owner = cur_owner;
        }
    }
    free(heap.data);
    free(ev);
    free(ticks);
}

static void runs_free(ParentRunsC *r) {
    free(r->starts);
    free(r->owners);
    r->starts = NULL;
    r->owners = NULL;
    r->len = r->cap = 0;
}

static inline int runs_position(const ParentRunsC *r, i128 tick) {
    int lo = 0, hi = r->len;
    while (lo < hi) {
        int mid = (lo + hi) >> 1;
        if (r->starts[mid] <= tick) lo = mid + 1;
        else hi = mid;
    }
    return lo - 1;
}

static inline int runs_at(const ParentRunsC *r, i128 tick) {
    int ix = runs_position(r, tick);
    return (ix >= 0) ? r->owners[ix] : -1;
}

static inline int runs_certify(const ParentRunsC *r, const ParentEntry *entries,
                               i128 low, i128 high, int cert_mode,
                               int *out_owner, i64 *out_flo, i64 *out_fhi) {
    int ix = runs_position(r, low);
    if (ix + 1 < r->len && r->starts[ix + 1] <= high) {
        return 0;
    }
    int owner = (ix >= 0) ? r->owners[ix] : -1;
    i64 flo = 0, fhi = 0;
    if (owner >= 0 && cert_mode == 1) {
        i64 hi_flo = 0, hi_fhi = 0;
        parent_feasible(&entries[owner], low, &flo, &fhi);
        parent_feasible(&entries[owner], high, &hi_flo, &hi_fhi);
        if (flo != hi_flo || fhi != hi_fhi) return 0;
    } else if (owner >= 0 && cert_mode == 2) {
        i128 branch_pivot = entries[owner].earliest + (i128)entries[owner].slack;
        if (low <= branch_pivot && high > branch_pivot) return 0;
        i64 dummy_hi = 0, dummy_lo = 0;
        parent_feasible(&entries[owner], high, &flo, &dummy_hi);
        parent_feasible(&entries[owner], low, &dummy_lo, &fhi);
    }
    *out_owner = owner;
    *out_flo = flo;
    *out_fhi = fhi;
    return 1;
}

/* ==================== Timestamp Decoder ==================== */
static int decode_times_c(const uint8_t *blob, int blob_len, i64 low, i64 high,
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
            if (oct & 128) {
                shift += 7;
                continue;
            }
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
            for (int b = 0; b < width; ++b) {
                d |= ((u64)blob[i * width + b]) << (8 * b);
            }
            out_times[i] = (i64)((i128)low + (i128)d);
        }
        return 0;
    }
}

/* ==================== Persistent Store Handle ==================== */
typedef struct {
    sqlite3 *db;
    int time_codec;
    int sub_group;
    int has_blockchunk;  /* 0=no, 1=(g,sub_ix), 2=packed chunk_id=(g<<8)|sub_ix */
    int has_blockbody;
    int has_cov_meta;
    int has_dict_meta;
    int has_text_codec;
    int has_log_buckets_v2;
    int dir_has_inline_ids;
    int is_immutable;
    i64 immutable_head_epoch;
    int has_pcap_fmt;
    int pcap_be;
    uint32_t pcap_div;

    sqlite3_stmt *st_begin;
    sqlite3_stmt *st_rollback;
    sqlite3_stmt *st_retention;
    sqlite3_stmt *st_root;
    sqlite3_stmt *st_sources;
    sqlite3_stmt *st_dict;
    sqlite3_stmt *st_logs_peer;
    sqlite3_stmt *st_logs_host;
    sqlite3_stmt *st_lb_peer;
    sqlite3_stmt *st_lb_host;
    sqlite3_stmt *st_lb_fallback;
    sqlite3_stmt *st_spans;
    sqlite3_stmt *st_distinct_peers;
    sqlite3_stmt *st_null_peer_blocks;
    sqlite3_stmt *st_blocks;
    sqlite3_stmt *st_directory;
    sqlite3_stmt *st_directory_ids;
    sqlite3_stmt *st_empty;
    sqlite3_stmt *st_nav;
    sqlite3_stmt *st_exact;
    sqlite3_stmt *st_chunk;
    sqlite3_stmt *st_chunk_block;
    sqlite3_stmt *st_body;
    sqlite3_stmt *st_text;
    sqlite3_stmt *st_text_range;
    sqlite3_stmt *st_cov_check;
    sqlite3_stmt *st_cov_meta;
    sqlite3_stmt *st_schema_ver;
    sqlite3_stmt *st_cov_noport;
    sqlite3_stmt *st_cov_port;

    i64 cached_schema_ver;
    i64 cached_cov_prefix;

    /* Cached sources table (sid -> name, len) */
    char **src_names;
    int   *src_lens;
    int    src_cap;

    /* Preset raw-DEFLATE (1..2) & pre-digested ZSTD (4..5) dictionaries */
    uint8_t *zdict[4];
    int      zdict_len[4];
    z_stream z_raw;
    int      z_raw_inited;
    void    *zstd_dctx;
    void    *zstd_ddict[8];
    uint8_t *text_decomp_buf;
    size_t   text_decomp_cap;

    /* Persistent OpenSSL context */
    EVP_MD_CTX *evp_ctx;

    /* Reusable scratch buffers */
    uint8_t *decomp_buf;
    size_t   decomp_cap;
    uint8_t *arena_buf;
    size_t   arena_cap;
    uint8_t *dir_ids_buf;
    size_t   dir_ids_cap;
    uint8_t  nav_scratch[8192];

    /* Pre-configured fast query parameters (for 2-arg wstore_query_fast) */
    int    fast_configured;
    int    fast_n_uncert;
    char **fast_uncert_names;
    i64   *fast_uncert_vals;
    int    fast_has_uncert_dict;
    int    fast_clock_id;
    int    fast_want_intervals;
    int    fast_want_raw;
    int    fast_want_groups;
    int    fast_want_factorized;
    int    fast_want_stats;
    int    fast_mode_id;
    i64    fast_window;
    i64    fast_slack;
    double fast_router[4];
    sqlite3_stmt *st_empty_fast;

    /* Reusable FFI output buffers (eliminates per-query malloc/free and wresult_free) */
    i64     *out_lids;
    size_t   cap_out_lids;
    i64     *out_pairs;
    size_t   cap_out_pairs;
    i64     *out_quads;
    size_t   cap_out_quads;
    i64     *out_grps;
    size_t   cap_out_grps;
    i64     *out_bruns;
    size_t   cap_out_bruns;
    void    *res_slot;
} WStore;

static inline i64 parse_pcap_time_c(const uint8_t *buf, size_t ulen, uint32_t off, uint32_t pkt_len, int be, uint32_t div) {
    if ((size_t)off + 16 > ulen || (size_t)off + (size_t)pkt_len > ulen) return I64_MIN_VAL;
    const uint8_t *p = buf + off;
    uint32_t sec, sub, caplen;
    if (!be) {
        memcpy(&sec, p, 4);
        memcpy(&sub, p + 4, 4);
        memcpy(&caplen, p + 8, 4);
    } else {
        sec = ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
        sub = ((uint32_t)p[4] << 24) | ((uint32_t)p[5] << 16) | ((uint32_t)p[6] << 8) | (uint32_t)p[7];
        caplen = ((uint32_t)p[8] << 24) | ((uint32_t)p[9] << 16) | ((uint32_t)p[10] << 8) | (uint32_t)p[11];
    }
    if (caplen + 16 != pkt_len) return I64_MIN_VAL;
    return (i64)sec * 1000000LL + (i64)(sub / div);
}

static int prep_opt(sqlite3 *db, const char *sql, sqlite3_stmt **out) {
    *out = NULL;
    return p_sqlite3_prepare_v2(db, sql, -1, out, NULL);
}

static void refresh_sources_cache(WStore *ws) {
    if (!ws->st_sources) return;
    p_sqlite3_reset(ws->st_sources);
    while (p_sqlite3_step(ws->st_sources) == SQLITE_ROW) {
        int sid = p_sqlite3_column_int(ws->st_sources, 0);
        if (sid < 0) continue;
        if (sid >= ws->src_cap) {
            int old = ws->src_cap;
            int ncap = old ? old : 16;
            while (ncap <= sid) ncap *= 2;
            ws->src_names = (char**)realloc(ws->src_names, (size_t)ncap * sizeof(char*));
            ws->src_lens  = (int*)realloc(ws->src_lens, (size_t)ncap * sizeof(int));
            for (int k = old; k < ncap; ++k) {
                ws->src_names[k] = NULL;
                ws->src_lens[k] = 0;
            }
            ws->src_cap = ncap;
        }
        if (!ws->src_names[sid]) {
            int nlen = 0;
            ws->src_names[sid] = column_text_copy(ws->st_sources, 1, &nlen);
            ws->src_lens[sid] = nlen;
        }
    }
    p_sqlite3_reset(ws->st_sources);
}

static void load_zdict_c(WStore *ws, int kind_id) {
    if (!ws->st_dict) return;
    if (!((kind_id >= 1 && kind_id <= 2) || (kind_id >= 4 && kind_id <= 5))) return;
    p_sqlite3_reset(ws->st_dict);
    p_sqlite3_bind_int64(ws->st_dict, 1, kind_id);
    if (p_sqlite3_step(ws->st_dict) == SQLITE_ROW) {
        int blen = p_sqlite3_column_bytes(ws->st_dict, 0);
        const void *bptr = p_sqlite3_column_blob(ws->st_dict, 0);
        if (bptr && blen > 0) {
            if (kind_id <= 2) {
                free(ws->zdict[kind_id]);
                ws->zdict[kind_id] = (uint8_t*)malloc((size_t)blen);
                memcpy(ws->zdict[kind_id], bptr, (size_t)blen);
                ws->zdict_len[kind_id] = blen;
            } else if (g_has_zstd) {
                if (ws->zstd_ddict[kind_id]) p_ZSTD_freeDDict(ws->zstd_ddict[kind_id]);
                ws->zstd_ddict[kind_id] = p_ZSTD_createDDict(bptr, (size_t)blen);
            }
        }
    }
    p_sqlite3_reset(ws->st_dict);
}

static int inflate_text_c(WStore *ws, int codec, const void *src, int src_len,
                          const uint8_t **out_ptr, uint32_t *out_len) {
    if (codec == 0) {
        *out_ptr = (const uint8_t*)src;
        *out_len = (uint32_t)(src_len > 0 ? src_len : 0);
        return 0;
    }
    if (src_len <= 0 || !src) return -1;
    if (codec >= 4 && codec <= 6) {
        if (!g_has_zstd || !ws->zstd_dctx) return -1;
        void *ddict = NULL;
        if (codec == 4 || codec == 5) {
            if (!ws->zstd_ddict[codec]) load_zdict_c(ws, codec);
            ddict = ws->zstd_ddict[codec];
            if (!ddict) return -1;
        }
        /* Fast single-call path when payload fits inside existing text_decomp_buf (64 KiB+) */
        if (ws->text_decomp_cap >= 16384) {
            size_t dsz0 = ddict
                ? p_ZSTD_decompress_usingDDict(ws->zstd_dctx, ws->text_decomp_buf, ws->text_decomp_cap,
                                               src, (size_t)src_len, ddict)
                : p_ZSTD_decompressDCtx(ws->zstd_dctx, ws->text_decomp_buf, ws->text_decomp_cap,
                                        src, (size_t)src_len);
            if (!p_ZSTD_isError(dsz0)) {
                *out_ptr = ws->text_decomp_buf;
                *out_len = (uint32_t)dsz0;
                return 0;
            }
        }
        unsigned long long fcs = p_ZSTD_getFrameContentSize(src, (size_t)src_len);
        int known_fcs = (fcs != ~0ULL && fcs != (~0ULL - 1ULL) && fcs <= (1ULL << 28));
        size_t need = known_fcs
            ? (size_t)fcs
            : ((size_t)src_len * 8 > ws->text_decomp_cap * 2 ? (size_t)src_len * 8 : ws->text_decomp_cap * 2);
        for (;;) {
            if (need + 16 > ws->text_decomp_cap) {
                size_t ncap = ws->text_decomp_cap ? ws->text_decomp_cap : 65536;
                while (ncap < need + 16) ncap *= 2;
                ws->text_decomp_buf = (uint8_t*)realloc(ws->text_decomp_buf, ncap);
                ws->text_decomp_cap = ncap;
            }
            size_t dsz = ddict
                ? p_ZSTD_decompress_usingDDict(ws->zstd_dctx, ws->text_decomp_buf, ws->text_decomp_cap,
                                               src, (size_t)src_len, ddict)
                : p_ZSTD_decompressDCtx(ws->zstd_dctx, ws->text_decomp_buf, ws->text_decomp_cap,
                                        src, (size_t)src_len);
            if (!p_ZSTD_isError(dsz)) {
                *out_ptr = ws->text_decomp_buf;
                *out_len = (uint32_t)dsz;
                return 0;
            }
            if (known_fcs || ws->text_decomp_cap >= (1ULL << 28)) return -1;
            need = ws->text_decomp_cap * 2;
        }
    }
    if (!ws->z_raw_inited) return -1;
    inflateReset(&ws->z_raw);
    if (codec == 1 || codec == 2) {
        if (!ws->zdict[codec]) load_zdict_c(ws, codec);
        if (!ws->zdict[codec]) return -1;
        if (inflateSetDictionary(&ws->z_raw, ws->zdict[codec], (uInt)ws->zdict_len[codec]) != Z_OK) {
            return -1;
        }
    } else if (codec != 3) {
        return -1;
    }
    ws->z_raw.next_in = (Bytef*)src;
    ws->z_raw.avail_in = (uInt)src_len;
    size_t out_off = 0;
    for (;;) {
        if (out_off + 4096 > ws->text_decomp_cap) {
            size_t ncap = ws->text_decomp_cap ? ws->text_decomp_cap * 2 : 65536;
            ws->text_decomp_buf = (uint8_t*)realloc(ws->text_decomp_buf, ncap);
            ws->text_decomp_cap = ncap;
        }
        uInt space = (uInt)(ws->text_decomp_cap - out_off);
        ws->z_raw.next_out = ws->text_decomp_buf + out_off;
        ws->z_raw.avail_out = space;
        int zrc = inflate(&ws->z_raw, Z_NO_FLUSH);
        out_off += (size_t)(space - ws->z_raw.avail_out);
        if (zrc == Z_STREAM_END) break;
        if (zrc != Z_OK) return -1;
        if (ws->z_raw.avail_out != 0 && ws->z_raw.avail_in == 0) return -1;
    }
    *out_ptr = ws->text_decomp_buf;
    *out_len = (uint32_t)out_off;
    return 0;
}

WStore* wstore_open(const char *path, int cache_kib) {
    if (waccel_init() != 0) return NULL;
    sqlite3 *db = NULL;
    int flags = SQLITE_OPEN_READONLY | SQLITE_OPEN_NOMUTEX;
    if (strncmp(path, "file:", 5) == 0) flags |= SQLITE_OPEN_URI;
    if (p_sqlite3_open_v2(path, &db, flags, NULL) != SQLITE_OK) {
        if (db) p_sqlite3_close_v2(db);
        return NULL;
    }
    char pragma_sql[256];
    snprintf(pragma_sql, sizeof(pragma_sql),
             "PRAGMA cache_size=-%d; PRAGMA mmap_size=0; PRAGMA temp_store=MEMORY;",
             cache_kib > 0 ? cache_kib : 2048);
    p_sqlite3_exec(db, pragma_sql, NULL, NULL, NULL);

    WStore *ws = (WStore*)calloc(1, sizeof(WStore));
    ws->db = db;
    ws->is_immutable = (strstr(path, "immutable=1") != NULL) ? 1 : 0;
    ws->cached_schema_ver = -1;
    ws->cached_cov_prefix = -1;
    ws->decomp_cap = 256 * 1024;
    ws->decomp_buf = (uint8_t*)malloc(ws->decomp_cap);
    ws->arena_cap = 1024 * 1024;
    ws->arena_buf = (uint8_t*)malloc(ws->arena_cap);
    ws->dir_ids_cap = 65536;
    ws->dir_ids_buf = (uint8_t*)malloc(ws->dir_ids_cap);
    ws->text_decomp_cap = 65536;
    ws->text_decomp_buf = (uint8_t*)malloc(ws->text_decomp_cap);
    if (g_has_evp) ws->evp_ctx = p_EVP_MD_CTX_new();
    if (g_has_zstd) ws->zstd_dctx = p_ZSTD_createDCtx();
    memset(&ws->z_raw, 0, sizeof(ws->z_raw));
    if (inflateInit2(&ws->z_raw, -15) == Z_OK) ws->z_raw_inited = 1;

    sqlite3_stmt *st = NULL;
    if (prep_opt(db, "SELECT header, time_codec, sub_group FROM store_meta LIMIT 1", &st) == SQLITE_OK) {
        if (p_sqlite3_step(st) == SQLITE_ROW) {
            int hlen = p_sqlite3_column_bytes(st, 0);
            const uint8_t *hdr = (const uint8_t*)p_sqlite3_column_blob(st, 0);
            if (hdr && hlen >= 4) {
                if (hdr[0] == 0xd4 && hdr[1] == 0xc3 && hdr[2] == 0xb2 && hdr[3] == 0xa1) {
                    ws->has_pcap_fmt = 1; ws->pcap_be = 0; ws->pcap_div = 1;
                } else if (hdr[0] == 0xa1 && hdr[1] == 0xb2 && hdr[2] == 0xc3 && hdr[3] == 0xd4) {
                    ws->has_pcap_fmt = 1; ws->pcap_be = 1; ws->pcap_div = 1;
                } else if (hdr[0] == 0x4d && hdr[1] == 0x3c && hdr[2] == 0xb2 && hdr[3] == 0xa1) {
                    ws->has_pcap_fmt = 1; ws->pcap_be = 0; ws->pcap_div = 1000;
                } else if (hdr[0] == 0xa1 && hdr[1] == 0xb2 && hdr[2] == 0x3c && hdr[3] == 0x4d) {
                    ws->has_pcap_fmt = 1; ws->pcap_be = 1; ws->pcap_div = 1000;
                }
            }
            const char *tc = (const char*)p_sqlite3_column_text(st, 1);
            if (tc && strcmp(tc, "absolute") == 0) ws->time_codec = 1;
            else if (tc && strcmp(tc, "delta") == 0) ws->time_codec = 2;
            else ws->time_codec = 0;
            ws->sub_group = p_sqlite3_column_int(st, 2);
        }
        p_sqlite3_finalize(st);
    }

    if (ws->is_immutable) {
        if (prep_opt(db, "SELECT coalesce(max(epoch), 0) FROM clock", &st) == SQLITE_OK) {
            if (p_sqlite3_step(st) == SQLITE_ROW) {
                ws->immutable_head_epoch = p_sqlite3_column_int64(st, 0);
            }
            p_sqlite3_finalize(st);
        }
    }

    int has_ret = 0;
    if (prep_opt(db, "SELECT name, sql FROM sqlite_master WHERE type='table'", &st) == SQLITE_OK) {
        while (p_sqlite3_step(st) == SQLITE_ROW) {
            const char *nm = (const char*)p_sqlite3_column_text(st, 0);
            const char *sq = (const char*)p_sqlite3_column_text(st, 1);
            if (!nm) continue;
            if (strcmp(nm, "blockchunk") == 0) {
                ws->has_blockchunk = (sq && strstr(sq, "chunk_id") != NULL) ? 2 : 1;
            } else if (strcmp(nm, "blockbody") == 0) ws->has_blockbody = 1;
            else if (strcmp(nm, "cov_meta") == 0) ws->has_cov_meta = 1;
            else if (strcmp(nm, "retention_meta") == 0) has_ret = 1;
            else if (strcmp(nm, "dict_meta") == 0) ws->has_dict_meta = 1;
            else if (strcmp(nm, "log_buckets") == 0) {
                ws->has_log_buckets_v2 = (sq && strstr(sq, "ids_blob") != NULL) ? 1 : 0;
            }
            else if (strcmp(nm, "textbody") == 0) {
                ws->has_text_codec = (sq && strstr(sq, "codec") != NULL) ? 1 : 0;
            }
        }
        p_sqlite3_finalize(st);
    }

    /* Check whether blocks_directory includes inline dir_ids */
    if (prep_opt(db, "PRAGMA index_xinfo('blocks_directory')", &st) == SQLITE_OK) {
        while (p_sqlite3_step(st) == SQLITE_ROW) {
            const char *cn = (const char*)p_sqlite3_column_text(st, 2);
            if (cn && strcmp(cn, "dir_ids") == 0) {
                ws->dir_has_inline_ids = 1;
                break;
            }
        }
        p_sqlite3_finalize(st);
    }

    prep_opt(db, "BEGIN", &ws->st_begin);
    prep_opt(db, "ROLLBACK", &ws->st_rollback);
    if (has_ret) {
        prep_opt(db, "SELECT min_retained_epoch FROM retention_meta LIMIT 1", &ws->st_retention);
    }
    prep_opt(db, "SELECT t, h, p, epoch, (SELECT max(epoch) FROM clock) FROM alarm WHERE id=?1", &ws->st_root);
    prep_opt(db, "SELECT id, name FROM sources", &ws->st_sources);
    refresh_sources_cache(ws);

    if (ws->has_dict_meta) {
        prep_opt(db, "SELECT zdict FROM dict_meta WHERE kind_id=?1", &ws->st_dict);
        load_zdict_c(ws, 1);
        load_zdict_c(ws, 2);
        load_zdict_c(ws, 4);
        load_zdict_c(ws, 5);
    }

    /* Prefer covering log_guard_hpt for exact-peer log queries when installed */
    if (prep_opt(db, "SELECT id, t, p, port, s FROM log INDEXED BY log_guard_hpt "
                     "WHERE h=?1 AND p=?4 AND t BETWEEN ?2 AND ?3 AND epoch<=?5", &ws->st_logs_peer) != SQLITE_OK) {
        prep_opt(db, "SELECT id, t, p, port, s FROM log "
                     "WHERE h=?1 AND t BETWEEN ?2 AND ?3 AND p=?4 AND epoch<=?5", &ws->st_logs_peer);
    }
    prep_opt(db, "SELECT id, t, p, port, s FROM log WHERE h=?1 AND t BETWEEN ?2 AND ?3 AND epoch<=?4", &ws->st_logs_host);
    if (ws->has_log_buckets_v2) {
        prep_opt(db, "SELECT t, port, s, min_id, max_id, row_count, min_epoch, max_epoch, ids_blob "
                     "FROM log_buckets WHERE h=?1 AND p_is_null=0 AND p=?4 AND t BETWEEN ?2 AND ?3 AND min_epoch<=?5",
                 &ws->st_lb_peer);
        if (prep_opt(db, "SELECT t, p_is_null, p, port, s, min_id, max_id, row_count, min_epoch, max_epoch, ids_blob "
                         "FROM log_buckets INDEXED BY log_buckets_ht WHERE h=?1 AND t BETWEEN ?2 AND ?3 AND min_epoch<=?4",
                     &ws->st_lb_host) != SQLITE_OK) {
            prep_opt(db, "SELECT t, p_is_null, p, port, s, min_id, max_id, row_count, min_epoch, max_epoch, ids_blob "
                         "FROM log_buckets WHERE h=?1 AND t BETWEEN ?2 AND ?3 AND min_epoch<=?4",
                     &ws->st_lb_host);
        }
        prep_opt(db, "SELECT id FROM log INDEXED BY log_hp_t "
                     "WHERE h=?1 AND t=?2 AND ((?3=1 AND p IS NULL) OR (?3=0 AND p=?4)) "
                     "AND ((?5=-1 AND port IS NULL) OR (?5!=-1 AND port=?5)) AND s=?6 AND epoch<=?7",
                 &ws->st_lb_fallback);
    }
    prep_opt(db, "SELECT span FROM spans WHERE h=?1 AND p=?2 AND min_epoch<=?3", &ws->st_spans);
    prep_opt(db, "SELECT DISTINCT p FROM spans WHERE h=?1 AND min_epoch<=?2", &ws->st_distinct_peers);
    prep_opt(db, "SELECT g, lo, hi FROM blocks INDEXED BY blocks_starts "
                 "WHERE h=?1 AND p IS NULL AND hi>=?2 AND lo<=?3 AND epoch<=?4", &ws->st_null_peer_blocks);
    prep_opt(db, "SELECT g, lo, hi FROM blocks INDEXED BY blocks_starts "
                 "WHERE h=?1 AND p=?2 AND span=?3 AND lo BETWEEN ?4 AND ?5 AND hi>=?6 AND epoch<=?7", &ws->st_blocks);

    if (ws->dir_has_inline_ids) {
        prep_opt(db, "SELECT g,lo,hi,dir_n,dir_base,dir_port,dir_width,dir_ids FROM blocks INDEXED BY blocks_directory "
                     "WHERE h=?1 AND p=?2 AND span=?3 AND lo BETWEEN ?4 AND ?5 AND hi>=?6 AND epoch<=?7", &ws->st_directory);
    } else {
        prep_opt(db, "SELECT g,lo,hi,dir_n,dir_base,dir_port,dir_width FROM blocks INDEXED BY blocks_directory "
                     "WHERE h=?1 AND p=?2 AND span=?3 AND lo BETWEEN ?4 AND ?5 AND hi>=?6 AND epoch<=?7", &ws->st_directory);
    }
    prep_opt(db, "SELECT dir_ids FROM blocks WHERE g=?1", &ws->st_directory_ids);

    if (ws->has_text_codec) {
        prep_opt(db, "SELECT b.codec, b.raw, (SELECT max(epoch) FROM clock) FROM ("
                     "SELECT a.id FROM alarm a WHERE a.id=?1 "
                     "AND coalesce(instr(a.h,char(0)),0)=0 AND coalesce(instr(a.p,char(0)),0)=0 "
                     "AND CASE WHEN a.h IS NULL OR a.h='' THEN 1 "
                     "WHEN a.p IS NULL THEN NOT EXISTS (SELECT 1 FROM log l INDEXED BY log_hp_t "
                     "WHERE l.h=a.h AND l.t BETWEEN CAST(a.t-?2-?3 AS INTEGER) AND CAST(a.t+?4 AS INTEGER)) "
                     "ELSE NOT EXISTS (SELECT 1 FROM log l INDEXED BY log_guard_hpt WHERE l.h=a.h AND l.p=a.p "
                     "AND l.t BETWEEN CAST(a.t-?2-?3 AS INTEGER) AND CAST(a.t+?4 AS INTEGER)) END"
                     ") q CROSS JOIN textbody b WHERE b.id=q.id", &ws->st_empty);
        prep_opt(db, "SELECT codec, raw FROM textbody WHERE id=?1", &ws->st_text);
        prep_opt(db, "SELECT id, codec, raw FROM textbody WHERE id BETWEEN ?1 AND ?2", &ws->st_text_range);
    } else {
        prep_opt(db, "SELECT 0, b.raw, (SELECT max(epoch) FROM clock) FROM ("
                     "SELECT a.id FROM alarm a WHERE a.id=?1 "
                     "AND coalesce(instr(a.h,char(0)),0)=0 AND coalesce(instr(a.p,char(0)),0)=0 "
                     "AND CASE WHEN a.h IS NULL OR a.h='' THEN 1 "
                     "WHEN a.p IS NULL THEN NOT EXISTS (SELECT 1 FROM log l INDEXED BY log_hp_t "
                     "WHERE l.h=a.h AND l.t BETWEEN CAST(a.t-?2-?3 AS INTEGER) AND CAST(a.t+?4 AS INTEGER)) "
                     "ELSE NOT EXISTS (SELECT 1 FROM log l INDEXED BY log_guard_hpt WHERE l.h=a.h AND l.p=a.p "
                     "AND l.t BETWEEN CAST(a.t-?2-?3 AS INTEGER) AND CAST(a.t+?4 AS INTEGER)) END"
                     ") q CROSS JOIN textbody b WHERE b.id=q.id", &ws->st_empty);
        prep_opt(db, "SELECT 0, raw FROM textbody WHERE id=?1", &ws->st_text);
        prep_opt(db, "SELECT id, 0, raw FROM textbody WHERE id BETWEEN ?1 AND ?2", &ws->st_text_range);
    }

    prep_opt(db, "SELECT nav FROM blocks WHERE g=?1", &ws->st_nav);
    prep_opt(db, "SELECT t FROM exact WHERE g=?1", &ws->st_exact);
    if (ws->has_blockchunk == 2) {
        prep_opt(db, "SELECT codec, body FROM blockchunk WHERE chunk_id=?1", &ws->st_chunk);
        prep_opt(db, "SELECT chunk_id & 255, codec, body FROM blockchunk WHERE chunk_id BETWEEN ?1 AND ?2", &ws->st_chunk_block);
    } else if (ws->has_blockchunk == 1) {
        prep_opt(db, "SELECT codec, body FROM blockchunk WHERE g=?1 AND sub_ix=?2", &ws->st_chunk);
        prep_opt(db, "SELECT sub_ix, codec, body FROM blockchunk WHERE g=?1", &ws->st_chunk_block);
    }
    if (ws->has_blockbody) {
        prep_opt(db, "SELECT body FROM blockbody WHERE g=?1", &ws->st_body);
    }
    prep_opt(db, "SELECT sql FROM sqlite_master WHERE type='table' AND name='pkt_cov'", &ws->st_cov_check);
    if (ws->has_cov_meta) {
        prep_opt(db, "SELECT covered_epoch FROM cov_meta LIMIT 1", &ws->st_cov_meta);
    }
    prep_opt(db, "PRAGMA schema_version", &ws->st_schema_ver);
    prep_opt(db, "SELECT t, id, g, sub_ix, sub_off, length FROM pkt_cov WHERE h=?1 AND p=?2 AND t BETWEEN ?3 AND ?4 AND epoch<=?5", &ws->st_cov_noport);
    prep_opt(db, "SELECT t, port, id, g, sub_ix, sub_off, length FROM pkt_cov WHERE h=?1 AND p=?2 AND t BETWEEN ?3 AND ?4 AND epoch<=?5", &ws->st_cov_port);

    return ws;
}

static void free_fast_config(WStore *ws) {
    if (ws->st_empty_fast) {
        p_sqlite3_finalize(ws->st_empty_fast);
        ws->st_empty_fast = NULL;
    }
    if (ws->fast_uncert_names) {
        for (int i = 0; i < ws->fast_n_uncert; ++i) free(ws->fast_uncert_names[i]);
        free(ws->fast_uncert_names);
        ws->fast_uncert_names = NULL;
    }
    free(ws->fast_uncert_vals);
    ws->fast_uncert_vals = NULL;
    ws->fast_n_uncert = 0;
    ws->fast_configured = 0;
}

void wstore_close(WStore *ws) {
    if (!ws) return;
    sqlite3_stmt *stmts[] = {
        ws->st_begin, ws->st_rollback, ws->st_retention, ws->st_root, ws->st_sources, ws->st_dict,
        ws->st_logs_peer, ws->st_logs_host, ws->st_lb_peer, ws->st_lb_host, ws->st_lb_fallback,
        ws->st_spans, ws->st_distinct_peers, ws->st_null_peer_blocks,
        ws->st_blocks, ws->st_directory, ws->st_directory_ids, ws->st_empty,
        ws->st_nav, ws->st_exact, ws->st_chunk, ws->st_chunk_block, ws->st_body,
        ws->st_text, ws->st_text_range, ws->st_cov_check, ws->st_cov_meta, ws->st_schema_ver,
        ws->st_cov_noport, ws->st_cov_port
    };
    for (size_t i = 0; i < sizeof(stmts)/sizeof(stmts[0]); ++i) {
        if (stmts[i]) p_sqlite3_finalize(stmts[i]);
    }
    if (ws->db) p_sqlite3_close_v2(ws->db);
    for (int i = 0; i < ws->src_cap; ++i) free(ws->src_names[i]);
    free(ws->src_names);
    free(ws->src_lens);
    for (int i = 0; i < 4; ++i) free(ws->zdict[i]);
    if (g_has_zstd) {
        for (int i = 0; i < 8; ++i) {
            if (ws->zstd_ddict[i]) p_ZSTD_freeDDict(ws->zstd_ddict[i]);
        }
        if (ws->zstd_dctx) p_ZSTD_freeDCtx(ws->zstd_dctx);
    }
    if (ws->z_raw_inited) inflateEnd(&ws->z_raw);
    if (ws->evp_ctx) p_EVP_MD_CTX_free(ws->evp_ctx);
    free_fast_config(ws);
    free(ws->text_decomp_buf);
    free(ws->decomp_buf);
    free(ws->arena_buf);
    free(ws->dir_ids_buf);
    free(ws->out_lids);
    free(ws->out_pairs);
    free(ws->out_quads);
    free(ws->out_grps);
    free(ws->out_bruns);
    free(ws->res_slot);
    free(ws);
}

void wstore_reset_pager_stats(WStore *ws) {
    int cur = 0, peak = 0;
    p_sqlite3_db_status(ws->db, SQLITE_DBSTATUS_CACHE_MISS, &cur, &peak, 1);
    p_sqlite3_db_status(ws->db, SQLITE_DBSTATUS_CACHE_HIT, &cur, &peak, 1);
}

static i64 get_covering_prefix(WStore *ws, i64 head) {
    i64 schema_ver = 0;
    if (ws->st_schema_ver) {
        p_sqlite3_reset(ws->st_schema_ver);
        if (p_sqlite3_step(ws->st_schema_ver) == SQLITE_ROW) {
            schema_ver = p_sqlite3_column_int64(ws->st_schema_ver, 0);
        }
        p_sqlite3_reset(ws->st_schema_ver);
    }
    if (schema_ver != ws->cached_schema_ver) {
        if (ws->st_cov_meta) { p_sqlite3_finalize(ws->st_cov_meta); ws->st_cov_meta = NULL; }
        if (ws->st_cov_noport) { p_sqlite3_finalize(ws->st_cov_noport); ws->st_cov_noport = NULL; }
        if (ws->st_cov_port) { p_sqlite3_finalize(ws->st_cov_port); ws->st_cov_port = NULL; }

        if (prep_opt(ws->db, "SELECT covered_epoch FROM cov_meta LIMIT 1", &ws->st_cov_meta) == SQLITE_OK && ws->st_cov_meta) {
            ws->has_cov_meta = 1;
        } else {
            ws->has_cov_meta = 0;
        }
        p_sqlite3_reset(ws->st_cov_check);
        if (p_sqlite3_step(ws->st_cov_check) != SQLITE_ROW) {
            p_sqlite3_reset(ws->st_cov_check);
            ws->cached_schema_ver = schema_ver;
            ws->cached_cov_prefix = -1;
            return -1;
        }
        const char *sql = (const char*)p_sqlite3_column_text(ws->st_cov_check, 0);
        i64 cov = -1;
        if (sql) {
            const char *tag = "CONSTRAINT covering_prefix CHECK(epoch <= ";
            const char *pos = strstr(sql, tag);
            if (pos) cov = strtoll(pos + strlen(tag), NULL, 10);
        }
        p_sqlite3_reset(ws->st_cov_check);
        prep_opt(ws->db, "SELECT t, id, g, sub_ix, sub_off, length FROM pkt_cov WHERE h=?1 AND p=?2 AND t BETWEEN ?3 AND ?4 AND epoch<=?5", &ws->st_cov_noport);
        prep_opt(ws->db, "SELECT t, port, id, g, sub_ix, sub_off, length FROM pkt_cov WHERE h=?1 AND p=?2 AND t BETWEEN ?3 AND ?4 AND epoch<=?5", &ws->st_cov_port);

        if (!ws->has_cov_meta && cov < 0) {
            sqlite3_stmt *st1 = NULL, *st2 = NULL;
            i64 indexed = 0;
            if (prep_opt(ws->db, "SELECT coalesce(max(epoch),0) FROM pkt_cov", &st1) == SQLITE_OK) {
                if (p_sqlite3_step(st1) == SQLITE_ROW) indexed = p_sqlite3_column_int64(st1, 0);
                p_sqlite3_finalize(st1);
            }
            if (prep_opt(ws->db, "SELECT min(epoch) FROM blocks WHERE epoch>?1 AND h IS NOT NULL AND p IS NOT NULL", &st2) == SQLITE_OK) {
                p_sqlite3_bind_int64(st2, 1, indexed);
                if (p_sqlite3_step(st2) == SQLITE_ROW && p_sqlite3_column_type(st2, 0) != SQLITE_NULL) {
                    cov = p_sqlite3_column_int64(st2, 0) - 1;
                } else {
                    cov = head;
                }
                p_sqlite3_finalize(st2);
            }
        }
        ws->cached_schema_ver = schema_ver;
        ws->cached_cov_prefix = cov;
    }
    if (ws->has_cov_meta && ws->st_cov_meta) {
        p_sqlite3_reset(ws->st_cov_meta);
        if (p_sqlite3_step(ws->st_cov_meta) == SQLITE_ROW) {
            i64 ep = p_sqlite3_column_int64(ws->st_cov_meta, 0);
            p_sqlite3_reset(ws->st_cov_meta);
            ws->cached_cov_prefix = ep;
            return ep;
        }
        p_sqlite3_reset(ws->st_cov_meta);
        return -1;
    }
    return ws->cached_cov_prefix;
}

static void map_source_widths(WStore *ws, int clock_id, int has_uncert_dict,
                              int n_uncert, const char **uncert_names, const i64 *uncert_vals,
                              i64 **out_src_d, int *out_cap) {
    int cap = ws->src_cap > 32 ? ws->src_cap : 32;
    i64 *src_d = (i64*)malloc((size_t)cap * sizeof(i64));
    i64 def_val = (clock_id == 0 || !has_uncert_dict) ? 0 : -1;
    for (int i = 0; i < cap; ++i) src_d[i] = def_val;

    for (int sid = 0; sid < ws->src_cap; ++sid) {
        if (!ws->src_names[sid]) continue;
        if (clock_id == 0 || !has_uncert_dict) {
            src_d[sid] = 0;
        } else {
            i64 found_d = -1;
            int slen = ws->src_lens[sid];
            const char *sname = ws->src_names[sid];
            for (int u = 0; u < n_uncert; ++u) {
                size_t ulen = strlen(uncert_names[u]);
                if ((size_t)slen == ulen && memcmp(sname, uncert_names[u], ulen) == 0) {
                    found_d = uncert_vals[u];
                    break;
                }
            }
            src_d[sid] = found_d;
        }
    }
    *out_src_d = src_d;
    *out_cap = cap;
}

/* ==================== Temporal Equivalence Bucket Hash Table ==================== */
typedef struct {
    i64 lt;
    i64 d;
    int port;
    int entry_idx; /* -1 = empty slot */
} BktSlot;

static inline u64 hash_bkt_key(i64 lt, int port, i64 d) {
    u64 h = (u64)lt * 0x9e3779b97f4a7c15ULL;
    h ^= ((u64)(uint32_t)port + 0x517cc1b727220a95ULL);
    h = (h ^ (h >> 30)) * 0xbf58476d1ce4e5b9ULL;
    h ^= (u64)d;
    return h ^ (h >> 27);
}

/* ==================== Query Result & Execution ==================== */
typedef struct {
    i64 nid;
    i64 obs;
    i64 lid;
    i64 flo;
    i64 fhi;
    i64 gid;
    uint32_t sub_ix;
    uint32_t sub_off;
    uint32_t length;
} Hit;

static int cmp_hit_nid(const void *a, const void *b) {
    const Hit *ha = (const Hit*)a;
    const Hit *hb = (const Hit*)b;
    if (ha->nid != hb->nid) return (ha->nid > hb->nid) - (ha->nid < hb->nid);
    if (ha->obs != hb->obs) return (ha->obs > hb->obs) - (ha->obs < hb->obs);
    return (ha->lid > hb->lid) - (ha->lid < hb->lid);
}

typedef struct {
    i64 base_nid;
    i64 count;
    i64 lid;
    i64 flo;
    i64 fhi;
} BlockRunC;

typedef struct {
    i64 lid;
    i64 lo;
    i64 hi;
    int used;
} GroupSlot;

static int cmp_group_slot(const void *a, const void *b) {
    const GroupSlot *ga = (const GroupSlot*)a;
    const GroupSlot *gb = (const GroupSlot*)b;
    return (ga->lid > gb->lid) - (ga->lid < gb->lid);
}

typedef struct {
    GroupSlot *tab;
    int cap;
    int count;
} GroupMap;

static void gmap_init(GroupMap *gm, int init_cap) {
    gm->cap = init_cap;
    gm->count = 0;
    gm->tab = (GroupSlot*)calloc((size_t)init_cap, sizeof(GroupSlot));
}

static void gmap_grow(GroupMap *gm) {
    int old_cap = gm->cap;
    GroupSlot *old_tab = gm->tab;
    gm->cap = old_cap * 2;
    gm->tab = (GroupSlot*)calloc((size_t)gm->cap, sizeof(GroupSlot));
    int mask = gm->cap - 1;
    for (int i = 0; i < old_cap; ++i) {
        if (old_tab[i].used) {
            int pos = (int)(((u64)old_tab[i].lid * 0x9e3779b97f4a7c15ULL) >> 32) & mask;
            while (gm->tab[pos].used) pos = (pos + 1) & mask;
            gm->tab[pos] = old_tab[i];
        }
    }
    free(old_tab);
}

static inline void gmap_update(GroupMap *gm, i64 lid, i64 flo, i64 fhi) {
    if ((gm->count + 1) * 2 >= gm->cap) gmap_grow(gm);
    int mask = gm->cap - 1;
    int pos = (int)(((u64)lid * 0x9e3779b97f4a7c15ULL) >> 32) & mask;
    while (gm->tab[pos].used) {
        if (gm->tab[pos].lid == lid) {
            if (flo > gm->tab[pos].lo) gm->tab[pos].lo = flo;
            if (fhi < gm->tab[pos].hi) gm->tab[pos].hi = fhi;
            return;
        }
        pos = (pos + 1) & mask;
    }
    gm->tab[pos].used = 1;
    gm->tab[pos].lid = lid;
    gm->tab[pos].lo = flo;
    gm->tab[pos].hi = fhi;
    gm->count++;
}

typedef struct {
    i64 gid;
    uint32_t sub_ix;
    int hit_idx;
} ChunkReq;

static int cmp_chunk_req(const void *a, const void *b) {
    const ChunkReq *ca = (const ChunkReq*)a;
    const ChunkReq *cb = (const ChunkReq*)b;
    if (ca->gid != cb->gid) return (ca->gid > cb->gid) - (ca->gid < cb->gid);
    if (ca->sub_ix != cb->sub_ix) return (ca->sub_ix > cb->sub_ix) - (ca->sub_ix < cb->sub_ix);
    return ca->hit_idx - cb->hit_idx;
}

typedef struct {
    i64 id;
    size_t arena_off;
    uint32_t len;
} RawRec;

static int cmp_i64(const void *a, const void *b) {
    i64 va = *(const i64*)a;
    i64 vb = *(const i64*)b;
    return (va > vb) - (va < vb);
}

typedef struct {
    i128 lo;
    i128 hi;
} Range128;

static int cmp_range128(const void *a, const void *b) {
    const Range128 *ra = (const Range128*)a;
    const Range128 *rb = (const Range128*)b;
    if (ra->lo != rb->lo) return (ra->lo > rb->lo) - (ra->lo < rb->lo);
    return (ra->hi > rb->hi) - (ra->hi < rb->hi);
}

typedef struct {
    i64 gid;
    i64 lo;
    i64 hi;
    i64 id_base;
    int slot_count;
    int same_port;
    int mixed_ports;
    int id_width;
    int has_inline_ids;
    size_t ids_off;
} BlockCand;

static int cmp_block_cand(const void *a, const void *b) {
    const BlockCand *ba = (const BlockCand*)a;
    const BlockCand *bb = (const BlockCand*)b;
    return (ba->gid > bb->gid) - (ba->gid < bb->gid);
}

/* Output container stored on WStore (zero per-query malloc/free across FFI) */
typedef struct {
    int status;
    i64 pinned_epoch;
    i64 n_lids;
    i64 *lids;
    i64 n_edges;
    i64 *edge_pairs;     /* 2 * n_edges: (nid, lid) when !want_intervals */
    i64 *int_quads;      /* 4 * n_edges: (nid, lid, flo, fhi) when want_intervals */
    i64 n_groups;
    i64 *grp_quads;      /* 4 * n_groups: (lid, lo, hi, is_joint) */
    i64 n_bruns;
    i64 *brun_quints;    /* 5 * n_bruns: (base_nid, count, lid, flo, fhi) */
    i64 out_bytes;
    char digest[65];

    double dir_probe_us;
    i64 used_covering;
    i64 b_dir;
    i64 b_uncert;
    i64 block_visits;
    i64 skipped_blocks;
    i64 exact_blocks;
    i64 exact_bytes;
    i64 nav_bytes;
    i64 body_blocks;
    i64 subchunks_read;
    i64 comp_bytes_decompressed;
    i64 uncomp_bytes_decompressed;
    i64 pager_misses;
    i64 pager_hits;
    i64 nav_certified_blocks;
    i64 directory_id_bytes;
    i64 empty_shortcuts;
    i64 equiv_buckets;
} WResult;

void wresult_free(WResult *res) {
    (void)res; /* Managed by WStore reusable buffers */
}

typedef struct {
    char *peer;
    int peer_len;
    int *entry_indices;
    int count;
    int cap;
    BktSlot *bkt_tab;
    int bkt_cap;
    int bkt_used;
} PeerGroup;

static void pg_bkt_init(PeerGroup *pg) {
    pg->bkt_cap = 64;
    pg->bkt_used = 0;
    pg->bkt_tab = (BktSlot*)malloc((size_t)pg->bkt_cap * sizeof(BktSlot));
    for (int i = 0; i < pg->bkt_cap; ++i) pg->bkt_tab[i].entry_idx = -1;
}

static void pg_bkt_grow(PeerGroup *pg) {
    int old_cap = pg->bkt_cap;
    BktSlot *old_tab = pg->bkt_tab;
    pg->bkt_cap = old_cap * 2;
    pg->bkt_tab = (BktSlot*)malloc((size_t)pg->bkt_cap * sizeof(BktSlot));
    for (int i = 0; i < pg->bkt_cap; ++i) pg->bkt_tab[i].entry_idx = -1;
    int mask = pg->bkt_cap - 1;
    for (int i = 0; i < old_cap; ++i) {
        if (old_tab[i].entry_idx >= 0) {
            int pos = (int)hash_bkt_key(old_tab[i].lt, old_tab[i].port, old_tab[i].d) & mask;
            while (pg->bkt_tab[pos].entry_idx >= 0) pos = (pos + 1) & mask;
            pg->bkt_tab[pos] = old_tab[i];
        }
    }
    free(old_tab);
}

typedef struct {
    int has_port;
    int port;
    ParentRunsC run;
} PortRun;

static uint8_t* ensure_decomp(WStore *ws, size_t needed) {
    if (needed > ws->decomp_cap) {
        size_t ncap = ws->decomp_cap ? ws->decomp_cap : 65536;
        while (ncap < needed) ncap *= 2;
        ws->decomp_buf = (uint8_t*)realloc(ws->decomp_buf, ncap);
        ws->decomp_cap = ncap;
    }
    return ws->decomp_buf;
}

static size_t arena_alloc_copy(WStore *ws, size_t *used, const void *src, uint32_t len) {
    size_t off = *used;
    size_t need = off + (size_t)len;
    if (need > ws->arena_cap) {
        size_t ncap = ws->arena_cap ? ws->arena_cap : (1024 * 1024);
        while (ncap < need) ncap *= 2;
        ws->arena_buf = (uint8_t*)realloc(ws->arena_buf, ncap);
        ws->arena_cap = ncap;
    }
    if (len > 0) memcpy(ws->arena_buf + off, src, len);
    *used = need;
    return off;
}

static size_t dir_ids_alloc_copy(WStore *ws, size_t *used, const void *src, size_t len) {
    size_t off = *used;
    size_t need = off + len;
    if (need > ws->dir_ids_cap) {
        size_t ncap = ws->dir_ids_cap ? ws->dir_ids_cap : 65536;
        while (ncap < need) ncap *= 2;
        ws->dir_ids_buf = (uint8_t*)realloc(ws->dir_ids_buf, ncap);
        ws->dir_ids_cap = ncap;
    }
    if (len > 0) memcpy(ws->dir_ids_buf + off, src, len);
    *used = need;
    return off;
}

static i64* ensure_i64_buf(i64 **buf, size_t *cap, size_t needed) {
    if (needed > *cap) {
        size_t ncap = *cap ? *cap : 128;
        while (ncap < needed) ncap *= 2;
        *buf = (i64*)realloc(*buf, ncap * sizeof(i64));
        *cap = ncap;
    }
    return *buf;
}

static inline void pack_prefix_le(uint8_t out[12], i64 id, uint32_t len) {
    u64 uid = (u64)id;
    for (int b = 0; b < 8; ++b) out[b] = (uint8_t)((uid >> (8 * b)) & 0xFFU);
    for (int b = 0; b < 4; ++b) out[8 + b] = (uint8_t)((len >> (8 * b)) & 0xFFU);
}

static void finalize_groups_to_res(WStore *ws, GroupMap *gm, const ParentEntry *entries, int ent_len, WResult *res) {
    if (gm->count <= 0) {
        res->n_groups = 0;
        res->grp_quads = NULL;
        return;
    }
    GroupSlot stack_arr[64];
    GroupSlot *arr = (gm->count <= 64) ? stack_arr : (GroupSlot*)malloc((size_t)gm->count * sizeof(GroupSlot));
    int n = 0;
    for (int i = 0; i < gm->cap; ++i) {
        if (gm->tab[i].used) arr[n++] = gm->tab[i];
    }
    qsort(arr, (size_t)n, sizeof(GroupSlot), cmp_group_slot);
    res->n_groups = n;
    i64 *gq = ensure_i64_buf(&ws->out_grps, &ws->cap_out_grps, (size_t)n * 4);
    res->grp_quads = gq;
    for (int i = 0; i < n; ++i) {
        gq[i * 4] = arr[i].lid;
        if (arr[i].lo <= arr[i].hi) {
            gq[i * 4 + 1] = arr[i].lo;
            gq[i * 4 + 2] = arr[i].hi;
            gq[i * 4 + 3] = 1;
        } else {
            i64 el = 0, fl = 0;
            for (int k = 0; k < ent_len; ++k) {
                if (entries[k].record_id == arr[i].lid) {
                    el = clamp_i64(entries[k].earliest);
                    fl = clamp_i64(entries[k].latest);
                    break;
                }
            }
            gq[i * 4 + 1] = el;
            gq[i * 4 + 2] = fl;
            gq[i * 4 + 3] = 0;
        }
    }
    if (arr != stack_arr) free(arr);
}

static int decode_bucket_ids_c(
    WStore *ws,
    const char *ah, int ah_len,
    int lp_null, const char *lp, int lp_len,
    i64 lt, int lport, int sid,
    i64 min_id, i64 max_id, i64 row_count,
    i64 max_epoch, i64 ep_bound,
    const uint8_t *iblob, int ilen,
    i64 *stack_buf, int stack_cap,
    i64 **io_heap_buf, int *io_heap_cap,
    i64 **out_ptr, i64 *out_min_lid
) {
    #define GET_BKT_BUF(_need) ( \
        ((_need) <= stack_cap) ? stack_buf : ( \
            ((_need) > *io_heap_cap) ? ( \
                *io_heap_cap = (*io_heap_cap ? *io_heap_cap * 2 : 512), \
                (*io_heap_cap < (_need) ? (*io_heap_cap = (_need)) : 0), \
                *io_heap_buf = (i64*)realloc(*io_heap_buf, (size_t)(*io_heap_cap) * sizeof(i64)) \
            ) : *io_heap_buf \
        ) \
    )

    if (max_epoch <= ep_bound && row_count > 0 && row_count <= (1LL << 26)) {
        if (row_count == 1) {
            stack_buf[0] = min_id;
            *out_ptr = stack_buf;
            *out_min_lid = min_id;
            return 1;
        }
        int cnt = (int)row_count;
        if (((u64)max_id - (u64)min_id) == (u64)(row_count - 1)) {
            i64 *dst = GET_BKT_BUF(cnt);
            for (int k = 0; k < cnt; ++k) {
                dst[k] = (i64)((u64)min_id + (u64)k);
            }
            *out_ptr = dst;
            *out_min_lid = min_id;
            return cnt;
        }
        if (iblob && ilen > 0) {
            i64 *dst = GET_BKT_BUF(cnt);
            dst[0] = min_id;
            int n = 1;
            u64 cur = (u64)min_id;
            u64 delta = 0;
            int shift = 0;
            int ok = 1;
            for (int b = 0; b < ilen; ++b) {
                uint8_t oct = iblob[b];
                if (n >= cnt || (shift == 63 && oct > 1)) { ok = 0; break; }
                delta |= ((u64)(oct & 127)) << shift;
                if (oct & 128) {
                    shift += 7;
                } else {
                    cur += delta;
                    dst[n++] = (i64)cur;
                    delta = 0;
                    shift = 0;
                }
            }
            if (ok && shift == 0 && n == cnt) {
                *out_ptr = dst;
                *out_min_lid = min_id;
                return cnt;
            }
        }
    }

    if (!ws->st_lb_fallback) return 0;
    sqlite3_stmt *fb = ws->st_lb_fallback;
    p_sqlite3_reset(fb);
    p_sqlite3_bind_text(fb, 1, ah, ah_len, SQLITE_STATIC);
    p_sqlite3_bind_int64(fb, 2, lt);
    p_sqlite3_bind_int64(fb, 3, lp_null ? 1 : 0);
    p_sqlite3_bind_text(fb, 4, lp_null ? "" : lp, lp_null ? 0 : lp_len, SQLITE_STATIC);
    p_sqlite3_bind_int64(fb, 5, lport);
    p_sqlite3_bind_int64(fb, 6, sid);
    p_sqlite3_bind_int64(fb, 7, ep_bound);
    int n = 0;
    i64 min_found = I64_MAX_VAL;
    i64 *dst = stack_buf;
    while (p_sqlite3_step(fb) == SQLITE_ROW) {
        i64 id = p_sqlite3_column_int64(fb, 0);
        if (n == stack_cap && dst == stack_buf) {
            i64 *hdst = GET_BKT_BUF(stack_cap * 2);
            memcpy(hdst, stack_buf, (size_t)stack_cap * sizeof(i64));
            dst = hdst;
        } else if (dst != stack_buf && n >= *io_heap_cap) {
            dst = GET_BKT_BUF(n + 1);
        }
        dst[n++] = id;
        if (n == 1 || id < min_found) min_found = id;
    }
    p_sqlite3_reset(fb);
    *out_ptr = dst;
    *out_min_lid = min_found;
    #undef GET_BKT_BUF
    return n;
}

static WResult* wstore_query_ex(
    WStore *ws,
    i64 aid,
    int has_as_of,
    i64 as_of_epoch,
    int n_uncert,
    const char **uncert_names,
    const i64 *uncert_vals,
    int has_uncert_dict,
    int clock_id,
    int want_intervals,
    int want_raw,
    int want_groups,
    int want_factorized,
    int mode_id,
    i64 window,
    i64 slack,
    const double *router_params,
    int skip_empty_probe,
    int want_pager_stats
) {
    if (!ws->res_slot) ws->res_slot = calloc(1, sizeof(WResult));
    WResult *res = (WResult*)ws->res_slot;
    memset(res, 0, sizeof(WResult));

    int miss_before = 0, hit_before = 0, peak_dummy = 0;
    if (want_pager_stats) {
        p_sqlite3_db_status(ws->db, SQLITE_DBSTATUS_CACHE_MISS, &miss_before, &peak_dummy, 0);
        p_sqlite3_db_status(ws->db, SQLITE_DBSTATUS_CACHE_HIT, &hit_before, &peak_dummy, 0);
    }

    /* Fast single-statement empty anti-probe with persistent EVP + dictionary inflate */
    if (!skip_empty_probe && mode_id == 5 && want_raw && !want_factorized && !has_as_of && ws->st_empty) {
        i64 guard_width = 0;
        if (clock_id != 0) {
            for (int i = 0; i < n_uncert; ++i)
                if (uncert_vals[i] > guard_width) guard_width = uncert_vals[i];
        }
        sqlite3_stmt *st = ws->st_empty;
        p_sqlite3_bind_int64(st, 1, aid);
        p_sqlite3_bind_int64(st, 2, window);
        p_sqlite3_bind_int64(st, 3, guard_width);
        p_sqlite3_bind_int64(st, 4, slack);
        if (p_sqlite3_step(st) == SQLITE_ROW) {
            int codec = p_sqlite3_column_int(st, 0);
            const void *cblob = p_sqlite3_column_blob(st, 1);
            int clen = p_sqlite3_column_bytes(st, 1);
            const uint8_t *raw_ptr = NULL;
            uint32_t raw_len = 0;
            if (inflate_text_c(ws, codec, cblob, clen, &raw_ptr, &raw_len) != 0) {
                p_sqlite3_reset(st);
                res->status = -6;
                return res;
            }
            Hasher hasher;
            hasher_init_reuse(&hasher, ws->evp_ctx);
            uint8_t prefix[12];
            pack_prefix_le(prefix, aid, raw_len);
            hasher_update(&hasher, prefix, sizeof(prefix));
            if (raw_len) hasher_update(&hasher, raw_ptr, raw_len);
            hasher_final_hex(&hasher, res->digest);
            res->out_bytes = raw_len;
            res->pinned_epoch = p_sqlite3_column_int64(st, 2);
            res->empty_shortcuts = 1;
            p_sqlite3_reset(st);
            if (want_pager_stats) {
                int misses, hits;
                p_sqlite3_db_status(ws->db, SQLITE_DBSTATUS_CACHE_MISS, &misses, &peak_dummy, 0);
                p_sqlite3_db_status(ws->db, SQLITE_DBSTATUS_CACHE_HIT, &hits, &peak_dummy, 0);
                res->pager_misses = misses - miss_before;
                res->pager_hits = hits - hit_before;
            }
            return res;
        }
        p_sqlite3_reset(st);
    }

    p_sqlite3_reset(ws->st_begin);
    p_sqlite3_step(ws->st_begin);
    p_sqlite3_reset(ws->st_begin);

    if (has_as_of && ws->st_retention) {
        p_sqlite3_reset(ws->st_retention);
        if (p_sqlite3_step(ws->st_retention) == SQLITE_ROW) {
            i64 min_ret = p_sqlite3_column_int64(ws->st_retention, 0);
            if (as_of_epoch < min_ret) {
                p_sqlite3_reset(ws->st_retention);
                p_sqlite3_reset(ws->st_rollback);
                p_sqlite3_step(ws->st_rollback);
                p_sqlite3_reset(ws->st_rollback);
                res->status = 2;
                return res;
            }
        }
        p_sqlite3_reset(ws->st_retention);
    }

    p_sqlite3_reset(ws->st_root);
    p_sqlite3_bind_int64(ws->st_root, 1, aid);
    if (p_sqlite3_step(ws->st_root) != SQLITE_ROW) {
        p_sqlite3_reset(ws->st_root);
        p_sqlite3_reset(ws->st_rollback);
        p_sqlite3_step(ws->st_rollback);
        p_sqlite3_reset(ws->st_rollback);
        res->status = 1;
        return res;
    }
    i64 at = p_sqlite3_column_int64(ws->st_root, 0);
    int ah_len = 0, ap_len = 0;
    char *ah = column_text_copy(ws->st_root, 1, &ah_len);
    char *ap = column_text_copy(ws->st_root, 2, &ap_len);
    i64 root_epoch = p_sqlite3_column_int64(ws->st_root, 3);
    i64 head = p_sqlite3_column_int64(ws->st_root, 4);
    p_sqlite3_reset(ws->st_root);

    i64 ep_bound = has_as_of ? (as_of_epoch < head ? as_of_epoch : head) : head;
    if (root_epoch > ep_bound) {
        free(ah); free(ap);
        p_sqlite3_reset(ws->st_rollback);
        p_sqlite3_step(ws->st_rollback);
        p_sqlite3_reset(ws->st_rollback);
        res->status = 1;
        return res;
    }
    res->pinned_epoch = ep_bound;

    i64 cov_prefix = -1;
    if (mode_id == 2 || mode_id == 3) {
        cov_prefix = get_covering_prefix(ws, head);
        if (ep_bound > cov_prefix) {
            mode_id = 0;
        }
    }

    i64 max_d = 0;
    if (clock_id != 0 && has_uncert_dict) {
        for (int i = 0; i < n_uncert; ++i) {
            if (uncert_vals[i] > max_d) max_d = uncert_vals[i];
        }
    }
    int src_cap = 0;
    i64 *src_d = NULL;
    map_source_widths(ws, clock_id, has_uncert_dict, n_uncert, uncert_names, uncert_vals, &src_d, &src_cap);

    /* 2. Query eligible logs & collapse into Temporal Equivalence Buckets */
    i64 l_lo = clamp_i64((i128)at - (i128)window - (i128)max_d);
    i64 l_hi = clamp_i64((i128)at + (i128)slack);

    int lids_cap = 64, lids_len = 0, lids_sorted = 1;
    i64 *lids = (i64*)malloc((size_t)lids_cap * sizeof(i64));

    int ent_cap = 64, ent_len = 0;
    ParentEntry *entries = (ParentEntry*)malloc((size_t)ent_cap * sizeof(ParentEntry));
    int *ent_ports = (int*)malloc((size_t)ent_cap * sizeof(int));

    int pg_cap = 16, pg_len = 0;
    PeerGroup *peers = (PeerGroup*)malloc((size_t)pg_cap * sizeof(PeerGroup));

    if (ah_len > 0 && ws->has_log_buckets_v2 && (ap ? ws->st_lb_peer : ws->st_lb_host) != NULL) {
        sqlite3_stmt *bst = ap ? ws->st_lb_peer : ws->st_lb_host;
        p_sqlite3_reset(bst);
        p_sqlite3_bind_text(bst, 1, ah, ah_len, SQLITE_STATIC);
        p_sqlite3_bind_int64(bst, 2, l_lo);
        p_sqlite3_bind_int64(bst, 3, l_hi);
        if (ap) {
            p_sqlite3_bind_text(bst, 4, ap, ap_len, SQLITE_STATIC);
            p_sqlite3_bind_int64(bst, 5, ep_bound);
        } else {
            p_sqlite3_bind_int64(bst, 4, ep_bound);
        }
        i64 bkt_stack[256];
        i64 *bkt_heap = NULL;
        int bkt_heap_cap = 0;
        while (p_sqlite3_step(bst) == SQLITE_ROW) {
            i64 lt;
            int lp_null;
            const char *lp;
            int lp_len;
            int lport, sid;
            i64 min_id, max_id, row_count, max_epoch;
            const uint8_t *iblob;
            int ilen;
            if (ap) {
                lt = p_sqlite3_column_int64(bst, 0);
                lp_null = 0;
                lp = ap;
                lp_len = ap_len;
                lport = p_sqlite3_column_int(bst, 1);
                sid = p_sqlite3_column_int(bst, 2);
                min_id = p_sqlite3_column_int64(bst, 3);
                max_id = p_sqlite3_column_int64(bst, 4);
                row_count = p_sqlite3_column_int64(bst, 5);
                max_epoch = p_sqlite3_column_int64(bst, 7);
                ilen = (p_sqlite3_column_type(bst, 8) == SQLITE_NULL) ? 0 : p_sqlite3_column_bytes(bst, 8);
                iblob = ilen > 0 ? (const uint8_t*)p_sqlite3_column_blob(bst, 8) : NULL;
            } else {
                lt = p_sqlite3_column_int64(bst, 0);
                lp_null = p_sqlite3_column_int(bst, 1);
                lp = lp_null ? NULL : (const char*)p_sqlite3_column_text(bst, 2);
                lp_len = lp_null ? 0 : p_sqlite3_column_bytes(bst, 2);
                lport = p_sqlite3_column_int(bst, 3);
                sid = p_sqlite3_column_int(bst, 4);
                min_id = p_sqlite3_column_int64(bst, 5);
                max_id = p_sqlite3_column_int64(bst, 6);
                row_count = p_sqlite3_column_int64(bst, 7);
                max_epoch = p_sqlite3_column_int64(bst, 9);
                ilen = (p_sqlite3_column_type(bst, 10) == SQLITE_NULL) ? 0 : p_sqlite3_column_bytes(bst, 10);
                iblob = ilen > 0 ? (const uint8_t*)p_sqlite3_column_blob(bst, 10) : NULL;
            }

            if (sid >= ws->src_cap || (sid >= 0 && !ws->src_names[sid])) {
                free(src_d);
                refresh_sources_cache(ws);
                map_source_widths(ws, clock_id, has_uncert_dict, n_uncert, uncert_names, uncert_vals, &src_d, &src_cap);
            }
            i64 d = (sid >= 0 && sid < src_cap) ? src_d[sid] : -1;
            if (d < 0) continue;

            i128 end = (i128)lt + (i128)d;
            i128 earliest = (i128)lt;
            if ((i128)at - (i128)window > earliest) earliest = (i128)at - (i128)window;
            i128 latest = end;
            if ((i128)at + (i128)slack < latest) latest = (i128)at + (i128)slack;
            if (earliest > latest) continue;

            i128 pkt_lo, pkt_hi;
            if (clock_id == 2) {
                if (earliest != (i128)lt || latest != end) continue;
                pkt_lo = end - (i128)window;
                pkt_hi = (i128)lt + (i128)slack;
            } else {
                pkt_lo = earliest - (i128)window;
                pkt_hi = latest + (i128)slack;
            }

            i64 *decoded_ids = NULL;
            i64 actual_min_lid = min_id;
            int n_dec = decode_bucket_ids_c(
                ws, ah, ah_len, lp_null, lp, lp_len, lt, lport, sid,
                min_id, max_id, row_count, max_epoch, ep_bound, iblob, ilen,
                bkt_stack, 256, &bkt_heap, &bkt_heap_cap, &decoded_ids, &actual_min_lid
            );
            if (n_dec <= 0) continue;

            if (lids_len + n_dec > lids_cap) {
                while (lids_len + n_dec > lids_cap) lids_cap *= 2;
                lids = (i64*)realloc(lids, (size_t)lids_cap * sizeof(i64));
            }
            if (lids_len > 0 && decoded_ids[0] < lids[lids_len - 1]) lids_sorted = 0;
            for (int k = 0; k < n_dec; ++k) {
                if (k > 0 && decoded_ids[k] < decoded_ids[k - 1]) lids_sorted = 0;
                lids[lids_len++] = decoded_ids[k];
            }

            if (!lp_null && lp_len > 0) {
                int pidx = -1;
                for (int k = 0; k < pg_len; ++k) {
                    if (peers[k].peer_len == lp_len && memcmp(peers[k].peer, lp, (size_t)lp_len) == 0) {
                        pidx = k; break;
                    }
                }
                if (pidx < 0) {
                    if (pg_len == pg_cap) {
                        pg_cap *= 2;
                        peers = (PeerGroup*)realloc(peers, (size_t)pg_cap * sizeof(PeerGroup));
                    }
                    pidx = pg_len++;
                    peers[pidx].peer = (char*)malloc((size_t)lp_len + 1);
                    memcpy(peers[pidx].peer, lp, (size_t)lp_len);
                    peers[pidx].peer[lp_len] = '\0';
                    peers[pidx].peer_len = lp_len;
                    peers[pidx].cap = 16;
                    peers[pidx].count = 0;
                    peers[pidx].entry_indices = (int*)malloc(16 * sizeof(int));
                    pg_bkt_init(&peers[pidx]);
                }
                PeerGroup *pg = &peers[pidx];
                if ((pg->bkt_used + 1) * 2 >= pg->bkt_cap) pg_bkt_grow(pg);
                int mask = pg->bkt_cap - 1;
                int pos = (int)hash_bkt_key(lt, lport, d) & mask;
                int found_eidx = -1;
                while (pg->bkt_tab[pos].entry_idx >= 0) {
                    if (pg->bkt_tab[pos].lt == lt && pg->bkt_tab[pos].port == lport && pg->bkt_tab[pos].d == d) {
                        found_eidx = pg->bkt_tab[pos].entry_idx;
                        break;
                    }
                    pos = (pos + 1) & mask;
                }
                if (found_eidx >= 0) {
                    if (actual_min_lid < entries[found_eidx].record_id) {
                        entries[found_eidx].record_id = actual_min_lid;
                    }
                } else {
                    if (ent_len == ent_cap) {
                        ent_cap *= 2;
                        entries = (ParentEntry*)realloc(entries, (size_t)ent_cap * sizeof(ParentEntry));
                        ent_ports = (int*)realloc(ent_ports, (size_t)ent_cap * sizeof(int));
                    }
                    int eidx = ent_len++;
                    entries[eidx].observed = lt;
                    entries[eidx].record_id = actual_min_lid;
                    entries[eidx].earliest = earliest;
                    entries[eidx].latest = latest;
                    entries[eidx].pkt_lo = pkt_lo;
                    entries[eidx].pkt_hi = pkt_hi;
                    entries[eidx].window = window;
                    entries[eidx].slack = slack;
                    ent_ports[eidx] = lport;

                    pg->bkt_tab[pos].lt = lt;
                    pg->bkt_tab[pos].port = lport;
                    pg->bkt_tab[pos].d = d;
                    pg->bkt_tab[pos].entry_idx = eidx;
                    pg->bkt_used++;

                    if (pg->count == pg->cap) {
                        pg->cap *= 2;
                        pg->entry_indices = (int*)realloc(pg->entry_indices, (size_t)pg->cap * sizeof(int));
                    }
                    pg->entry_indices[pg->count++] = eidx;
                }
            }
        }
        free(bkt_heap);
        p_sqlite3_reset(bst);
    } else if (ah_len > 0) {
        sqlite3_stmt *lst = ap ? ws->st_logs_peer : ws->st_logs_host;
        p_sqlite3_reset(lst);
        p_sqlite3_bind_text(lst, 1, ah, ah_len, SQLITE_STATIC);
        p_sqlite3_bind_int64(lst, 2, l_lo);
        p_sqlite3_bind_int64(lst, 3, l_hi);
        if (ap) {
            p_sqlite3_bind_text(lst, 4, ap, ap_len, SQLITE_STATIC);
            p_sqlite3_bind_int64(lst, 5, ep_bound);
        } else {
            p_sqlite3_bind_int64(lst, 4, ep_bound);
        }
        while (p_sqlite3_step(lst) == SQLITE_ROW) {
            i64 lid = p_sqlite3_column_int64(lst, 0);
            i64 lt  = p_sqlite3_column_int64(lst, 1);
            int lp_null = (p_sqlite3_column_type(lst, 2) == SQLITE_NULL);
            const char *lp = lp_null ? NULL : (const char*)p_sqlite3_column_text(lst, 2);
            int lp_len = lp_null ? 0 : p_sqlite3_column_bytes(lst, 2);
            int lport = (p_sqlite3_column_type(lst, 3) == SQLITE_NULL) ? -1 : p_sqlite3_column_int(lst, 3);
            int sid = p_sqlite3_column_int(lst, 4);

            if (sid >= ws->src_cap || (sid >= 0 && !ws->src_names[sid])) {
                free(src_d);
                refresh_sources_cache(ws);
                map_source_widths(ws, clock_id, has_uncert_dict, n_uncert, uncert_names, uncert_vals, &src_d, &src_cap);
            }
            i64 d = (sid >= 0 && sid < src_cap) ? src_d[sid] : -1;
            if (d < 0) continue;

            i128 end = (i128)lt + (i128)d;
            i128 earliest = (i128)lt;
            if ((i128)at - (i128)window > earliest) earliest = (i128)at - (i128)window;
            i128 latest = end;
            if ((i128)at + (i128)slack < latest) latest = (i128)at + (i128)slack;
            if (earliest > latest) continue;

            i128 pkt_lo, pkt_hi;
            if (clock_id == 2) {
                if (earliest != (i128)lt || latest != end) continue;
                pkt_lo = end - (i128)window;
                pkt_hi = (i128)lt + (i128)slack;
            } else {
                pkt_lo = earliest - (i128)window;
                pkt_hi = latest + (i128)slack;
            }

            if (lids_len == lids_cap) {
                lids_cap *= 2;
                lids = (i64*)realloc(lids, (size_t)lids_cap * sizeof(i64));
            }
            if (lids_len > 0 && lid < lids[lids_len - 1]) lids_sorted = 0;
            lids[lids_len++] = lid;

            if (lp_len > 0) {
                int pidx = -1;
                for (int k = 0; k < pg_len; ++k) {
                    if (peers[k].peer_len == lp_len && memcmp(peers[k].peer, lp, (size_t)lp_len) == 0) {
                        pidx = k; break;
                    }
                }
                if (pidx < 0) {
                    if (pg_len == pg_cap) {
                        pg_cap *= 2;
                        peers = (PeerGroup*)realloc(peers, (size_t)pg_cap * sizeof(PeerGroup));
                    }
                    pidx = pg_len++;
                    peers[pidx].peer = column_text_copy(lst, 2, &peers[pidx].peer_len);
                    peers[pidx].cap = 16;
                    peers[pidx].count = 0;
                    peers[pidx].entry_indices = (int*)malloc(16 * sizeof(int));
                    pg_bkt_init(&peers[pidx]);
                }
                PeerGroup *pg = &peers[pidx];
                if ((pg->bkt_used + 1) * 2 >= pg->bkt_cap) pg_bkt_grow(pg);
                int mask = pg->bkt_cap - 1;
                int pos = (int)hash_bkt_key(lt, lport, d) & mask;
                int found_eidx = -1;
                while (pg->bkt_tab[pos].entry_idx >= 0) {
                    if (pg->bkt_tab[pos].lt == lt && pg->bkt_tab[pos].port == lport && pg->bkt_tab[pos].d == d) {
                        found_eidx = pg->bkt_tab[pos].entry_idx;
                        break;
                    }
                    pos = (pos + 1) & mask;
                }
                if (found_eidx >= 0) {
                    if (lid < entries[found_eidx].record_id) {
                        entries[found_eidx].record_id = lid;
                    }
                } else {
                    if (ent_len == ent_cap) {
                        ent_cap *= 2;
                        entries = (ParentEntry*)realloc(entries, (size_t)ent_cap * sizeof(ParentEntry));
                        ent_ports = (int*)realloc(ent_ports, (size_t)ent_cap * sizeof(int));
                    }
                    int eidx = ent_len++;
                    entries[eidx].observed = lt;
                    entries[eidx].record_id = lid;
                    entries[eidx].earliest = earliest;
                    entries[eidx].latest = latest;
                    entries[eidx].pkt_lo = pkt_lo;
                    entries[eidx].pkt_hi = pkt_hi;
                    entries[eidx].window = window;
                    entries[eidx].slack = slack;
                    ent_ports[eidx] = lport;

                    pg->bkt_tab[pos].lt = lt;
                    pg->bkt_tab[pos].port = lport;
                    pg->bkt_tab[pos].d = d;
                    pg->bkt_tab[pos].entry_idx = eidx;
                    pg->bkt_used++;

                    if (pg->count == pg->cap) {
                        pg->cap *= 2;
                        pg->entry_indices = (int*)realloc(pg->entry_indices, (size_t)pg->cap * sizeof(int));
                    }
                    pg->entry_indices[pg->count++] = eidx;
                }
            }
        }
        p_sqlite3_reset(lst);
    }
    free(src_d);
    if (!lids_sorted && lids_len > 1) {
        qsort(lids, (size_t)lids_len, sizeof(i64), cmp_i64);
    }
    res->equiv_buckets = ent_len;

    /* 3. Build per-peer ParentRuns over Temporal Equivalence Buckets */
    typedef struct {
        ParentRunsC default_run;
        PortRun *spec_runs;
        int n_spec;
        Range128 *ranges;
        int n_ranges;
        BlockCand *blocks;
        int n_blocks;
    } PeerPlan;

    PeerPlan *plans = (PeerPlan*)calloc((size_t)(pg_len > 0 ? pg_len : 1), sizeof(PeerPlan));
    for (int p = 0; p < pg_len; ++p) {
        PeerGroup *pg = &peers[p];
        int *wild_idx = (int*)malloc((size_t)pg->count * sizeof(int));
        int n_wild = 0;
        int *ports = (int*)malloc((size_t)pg->count * sizeof(int));
        int n_ports = 0;
        Range128 *raw_r = (Range128*)malloc((size_t)pg->count * sizeof(Range128));
        int n_raw_r = 0;

        for (int i = 0; i < pg->count; ++i) {
            int eidx = pg->entry_indices[i];
            int pt = ent_ports[eidx];
            if (pt < 0) {
                wild_idx[n_wild++] = eidx;
            } else {
                int seen = 0;
                for (int k = 0; k < n_ports; ++k) if (ports[k] == pt) { seen = 1; break; }
                if (!seen) ports[n_ports++] = pt;
            }
            if (entries[eidx].pkt_lo <= entries[eidx].pkt_hi) {
                raw_r[n_raw_r].lo = entries[eidx].pkt_lo;
                raw_r[n_raw_r].hi = entries[eidx].pkt_hi;
                n_raw_r++;
            }
        }
        runs_init(&plans[p].default_run, entries, wild_idx, n_wild);

        if (n_ports > 0) {
            plans[p].spec_runs = (PortRun*)calloc((size_t)n_ports, sizeof(PortRun));
            plans[p].n_spec = n_ports;
            int *comb = (int*)malloc((size_t)pg->count * sizeof(int));
            for (int k = 0; k < n_ports; ++k) {
                int pt = ports[k];
                int n_comb = 0;
                for (int w = 0; w < n_wild; ++w) comb[n_comb++] = wild_idx[w];
                for (int i = 0; i < pg->count; ++i) {
                    int eidx = pg->entry_indices[i];
                    if (ent_ports[eidx] == pt) comb[n_comb++] = eidx;
                }
                plans[p].spec_runs[k].has_port = 1;
                plans[p].spec_runs[k].port = pt;
                runs_init(&plans[p].spec_runs[k].run, entries, comb, n_comb);
            }
            free(comb);
        }

        if (n_raw_r > 0) {
            qsort(raw_r, (size_t)n_raw_r, sizeof(Range128), cmp_range128);
            int m = 0;
            for (int i = 0; i < n_raw_r; ++i) {
                if (m > 0 && raw_r[i].lo <= raw_r[m-1].hi + (i128)1) {
                    if (raw_r[i].hi > raw_r[m-1].hi) raw_r[m-1].hi = raw_r[i].hi;
                } else {
                    raw_r[m++] = raw_r[i];
                }
            }
            plans[p].ranges = (Range128*)malloc((size_t)m * sizeof(Range128));
            int nr = 0;
            for (int i = 0; i < m; ++i) {
                if (raw_r[i].lo <= (i128)I64_MAX_VAL && raw_r[i].hi >= (i128)I64_MIN_VAL) {
                    i128 clo = raw_r[i].lo < (i128)I64_MIN_VAL ? (i128)I64_MIN_VAL : raw_r[i].lo;
                    i128 chi = raw_r[i].hi > (i128)I64_MAX_VAL ? (i128)I64_MAX_VAL : raw_r[i].hi;
                    plans[p].ranges[nr].lo = clo;
                    plans[p].ranges[nr].hi = chi;
                    nr++;
                }
            }
            plans[p].n_ranges = nr;
        }
        free(wild_idx);
        free(ports);
        free(raw_r);
    }

    /* 4. Directory probe + Cost-Model Router */
    struct timespec ts0, ts1;
    clock_gettime(CLOCK_MONOTONIC, &ts0);

    i64 b_dir = 0;
    i64 b_uncert = 0;
    i64 b_hit = 0;
    size_t dir_ids_used = 0;
    int use_directory = (mode_id == 5 && ws->st_directory != NULL && (ws->dir_has_inline_ids || ws->st_directory_ids != NULL));
    sqlite3_stmt *block_stmt = use_directory ? ws->st_directory : ws->st_blocks;

    if (mode_id != 2) {
        for (int p = 0; p < pg_len; ++p) {
            if (plans[p].n_ranges == 0) continue;
            i64 spans_buf[64];
            int n_spans = 0;
            p_sqlite3_reset(ws->st_spans);
            p_sqlite3_bind_text(ws->st_spans, 1, ah, ah_len, SQLITE_STATIC);
            p_sqlite3_bind_text(ws->st_spans, 2, peers[p].peer, peers[p].peer_len, SQLITE_STATIC);
            p_sqlite3_bind_int64(ws->st_spans, 3, ep_bound);
            while (p_sqlite3_step(ws->st_spans) == SQLITE_ROW && n_spans < 64) {
                spans_buf[n_spans++] = p_sqlite3_column_int64(ws->st_spans, 0);
            }
            p_sqlite3_reset(ws->st_spans);
            if (n_spans == 0) continue;

            int bcap = 32, blen = 0;
            BlockCand *bc = (BlockCand*)malloc((size_t)bcap * sizeof(BlockCand));
            for (int r = 0; r < plans[p].n_ranges; ++r) {
                i64 low = (i64)plans[p].ranges[r].lo;
                i64 high = (i64)plans[p].ranges[r].hi;
                for (int s = 0; s < n_spans; ++s) {
                    i64 sp = spans_buf[s];
                    i64 lo_start = clamp_i64((i128)low - (i128)sp);
                    p_sqlite3_reset(block_stmt);
                    p_sqlite3_bind_text(block_stmt, 1, ah, ah_len, SQLITE_STATIC);
                    p_sqlite3_bind_text(block_stmt, 2, peers[p].peer, peers[p].peer_len, SQLITE_STATIC);
                    p_sqlite3_bind_int64(block_stmt, 3, sp);
                    p_sqlite3_bind_int64(block_stmt, 4, lo_start);
                    p_sqlite3_bind_int64(block_stmt, 5, high);
                    p_sqlite3_bind_int64(block_stmt, 6, low);
                    p_sqlite3_bind_int64(block_stmt, 7, ep_bound);
                    while (p_sqlite3_step(block_stmt) == SQLITE_ROW) {
                        if (blen == bcap) {
                            bcap *= 2;
                            bc = (BlockCand*)realloc(bc, (size_t)bcap * sizeof(BlockCand));
                        }
                        bc[blen].gid = p_sqlite3_column_int64(block_stmt, 0);
                        bc[blen].lo  = p_sqlite3_column_int64(block_stmt, 1);
                        bc[blen].hi  = p_sqlite3_column_int64(block_stmt, 2);
                        bc[blen].has_inline_ids = 0;
                        bc[blen].ids_off = 0;
                        if (use_directory) {
                            bc[blen].slot_count = p_sqlite3_column_int(block_stmt, 3);
                            bc[blen].id_base = p_sqlite3_column_int64(block_stmt, 4);
                            bc[blen].mixed_ports = p_sqlite3_column_type(block_stmt, 5) == SQLITE_NULL;
                            bc[blen].same_port = p_sqlite3_column_int(block_stmt, 5);
                            bc[blen].id_width = p_sqlite3_column_int(block_stmt, 6);
                            if (ws->dir_has_inline_ids && !want_raw && want_factorized != 2 && bc[blen].id_width > 0
                                    && bc[blen].slot_count > 0 && bc[blen].slot_count <= 256) {
                                int ibytes = p_sqlite3_column_bytes(block_stmt, 7);
                                const void *iblob = p_sqlite3_column_blob(block_stmt, 7);
                                if (iblob && ibytes == bc[blen].id_width * bc[blen].slot_count) {
                                    bc[blen].ids_off = dir_ids_alloc_copy(ws, &dir_ids_used, iblob, (size_t)ibytes);
                                    bc[blen].has_inline_ids = 1;
                                }
                            }
                        }
                        blen++;
                    }
                    p_sqlite3_reset(block_stmt);
                }
            }
            if (blen > 0) {
                if (plans[p].n_ranges > 1 || n_spans > 1) {
                    qsort(bc, (size_t)blen, sizeof(BlockCand), cmp_block_cand);
                    int u = 0;
                    for (int i = 0; i < blen; ++i) {
                        if (i == 0 || bc[i].gid != bc[i-1].gid) bc[u++] = bc[i];
                    }
                    blen = u;
                } else {
                    qsort(bc, (size_t)blen, sizeof(BlockCand), cmp_block_cand);
                }
                plans[p].blocks = bc;
                plans[p].n_blocks = blen;
                b_dir += blen;
            } else {
                free(bc);
            }
        }
    }

    int cert_mode = want_intervals ? 1 : (want_groups ? 2 : 0);
    int need_feas = (want_intervals || want_groups);
    int use_covering = (mode_id == 2);
    if (mode_id == 3 && cov_prefix >= ep_bound && b_dir > 0) {
        double est_cov_blocks = 0.0;
        for (int p = 0; p < pg_len; ++p) {
            for (int b = 0; b < plans[p].n_blocks; ++b) {
                i128 blo = (i128)plans[p].blocks[b].lo;
                i128 bhi = (i128)plans[p].blocks[b].hi;
                int owner = -1; i64 flo = 0, fhi = 0;
                int cert = runs_certify(&plans[p].default_run, entries, blo, bhi, cert_mode, &owner, &flo, &fhi);
                int any_nonnull = (owner >= 0);
                for (int s = 0; s < plans[p].n_spec && cert; ++s) {
                    int so = -1; i64 sflo = 0, sfhi = 0;
                    if (!runs_certify(&plans[p].spec_runs[s].run, entries, blo, bhi, cert_mode, &so, &sflo, &sfhi)) {
                        cert = 0;
                    } else if (so >= 0) {
                        any_nonnull = 1;
                    }
                }
                if (!cert) {
                    b_uncert++;
                    b_hit++;
                    i128 span = (bhi > blo) ? (bhi - blo) : 1;
                    i128 ov = 0;
                    for (int r = 0; r < plans[p].n_ranges; ++r) {
                        i128 left = blo > plans[p].ranges[r].lo ? blo : plans[p].ranges[r].lo;
                        i128 right = bhi < plans[p].ranges[r].hi ? bhi : plans[p].ranges[r].hi;
                        if (right >= left) ov += (right - left) + 1;
                    }
                    double frac = (double)ov / (double)(span + 1);
                    if (frac > 1.0) frac = 1.0;
                    est_cov_blocks += frac;
                } else if (any_nonnull) {
                    b_hit++;
                    est_cov_blocks += 1.0;
                }
            }
        }
        double a_nav   = router_params ? router_params[0] : 1.8;
        double a_exact = router_params ? router_params[1] : 6.0;
        double b_base  = router_params ? router_params[2] : 4.0;
        double b_row   = router_params ? router_params[3] : 0.25;
        double c_sweep_rem = a_nav * (double)b_hit + a_exact * (double)b_uncert;
        double c_cov       = b_base + b_row * (est_cov_blocks * 64.0);
        use_covering = (b_uncert > 0 && c_cov < c_sweep_rem);
    }

    clock_gettime(CLOCK_MONOTONIC, &ts1);
    res->dir_probe_us = (double)(ts1.tv_sec - ts0.tv_sec) * 1e6 + (double)(ts1.tv_nsec - ts0.tv_nsec) / 1e3;
    res->used_covering = use_covering;
    res->b_dir = b_dir;

    /* 5. Scan candidate packets */
    int hits_cap = 256, hits_len = 0;
    Hit *hits = want_factorized ? NULL : (Hit*)malloc((size_t)hits_cap * sizeof(Hit));

    int bruns_cap = want_factorized ? 128 : 0, bruns_len = 0;
    BlockRunC *bruns = want_factorized ? (BlockRunC*)malloc((size_t)bruns_cap * sizeof(BlockRunC)) : NULL;
    i64 fac_total_edges = 0;
    GroupMap fac_gmap = {NULL, 0, 0};
    if (want_factorized && want_groups) gmap_init(&fac_gmap, 64);

    i64 times_buf[256];

    #define PUSH_BRUN(_base, _cnt, _lid, _flo, _fhi) do { \
        if ((_cnt) > 0 && bruns_len > 0) { \
            BlockRunC *_prev = &bruns[bruns_len - 1]; \
            if (_prev->count > 0 && _prev->lid == (_lid) && _prev->flo == (_flo) && _prev->fhi == (_fhi) \
                    && _prev->base_nid + _prev->count == (_base)) { \
                _prev->count += (_cnt); \
            } else { \
                if (bruns_len == bruns_cap) { \
                    bruns_cap *= 2; \
                    bruns = (BlockRunC*)realloc(bruns, (size_t)bruns_cap * sizeof(BlockRunC)); \
                } \
                BlockRunC *_br = &bruns[bruns_len++]; \
                _br->base_nid = (_base); _br->count = (_cnt); _br->lid = (_lid); \
                _br->flo = (_flo); _br->fhi = (_fhi); \
            } \
        } else { \
            if (bruns_len == bruns_cap) { \
                bruns_cap *= 2; \
                bruns = (BlockRunC*)realloc(bruns, (size_t)bruns_cap * sizeof(BlockRunC)); \
            } \
            BlockRunC *_br = &bruns[bruns_len++]; \
            _br->base_nid = (_base); _br->count = (_cnt); _br->lid = (_lid); \
            _br->flo = (_flo); _br->fhi = (_fhi); \
        } \
        fac_total_edges += ((_cnt) < 0 ? -(_cnt) : (_cnt)); \
        if (want_groups) gmap_update(&fac_gmap, (_lid), (_flo), (_fhi)); \
    } while (0)

    #define PUSH_HIT(_nid, _obs, _lid, _flo, _fhi, _gid, _six, _soff, _len) do { \
        if (want_factorized) { \
            PUSH_BRUN((_nid), 1, (_lid), (_flo), (_fhi)); \
        } else { \
            if (hits_len == hits_cap) { \
                hits_cap *= 2; \
                hits = (Hit*)realloc(hits, (size_t)hits_cap * sizeof(Hit)); \
            } \
            Hit *_h = &hits[hits_len++]; \
            _h->nid = (_nid); _h->obs = (_obs); _h->lid = (_lid); \
            _h->flo = (_flo); _h->fhi = (_fhi); _h->gid = (_gid); \
            _h->sub_ix = (_six); _h->sub_off = (_soff); _h->length = (_len); \
        } \
    } while (0)

    if (use_covering) {
        for (int p = 0; p < pg_len; ++p) {
            if (plans[p].n_spec == 0) {
                for (int r = 0; r < plans[p].n_ranges; ++r) {
                    p_sqlite3_reset(ws->st_cov_noport);
                    p_sqlite3_bind_text(ws->st_cov_noport, 1, ah, ah_len, SQLITE_STATIC);
                    p_sqlite3_bind_text(ws->st_cov_noport, 2, peers[p].peer, peers[p].peer_len, SQLITE_STATIC);
                    p_sqlite3_bind_int64(ws->st_cov_noport, 3, (i64)plans[p].ranges[r].lo);
                    p_sqlite3_bind_int64(ws->st_cov_noport, 4, (i64)plans[p].ranges[r].hi);
                    p_sqlite3_bind_int64(ws->st_cov_noport, 5, ep_bound);
                    while (p_sqlite3_step(ws->st_cov_noport) == SQLITE_ROW) {
                        i64 pkt_t = p_sqlite3_column_int64(ws->st_cov_noport, 0);
                        int owner = runs_at(&plans[p].default_run, (i128)pkt_t);
                        if (owner < 0) continue;
                        i64 nid = p_sqlite3_column_int64(ws->st_cov_noport, 1);
                        i64 gid = p_sqlite3_column_int64(ws->st_cov_noport, 2);
                        uint32_t six = (uint32_t)p_sqlite3_column_int(ws->st_cov_noport, 3);
                        uint32_t soff = (uint32_t)p_sqlite3_column_int(ws->st_cov_noport, 4);
                        uint32_t len = (uint32_t)p_sqlite3_column_int(ws->st_cov_noport, 5);
                        i64 flo = 0, fhi = 0;
                        if (need_feas) parent_feasible(&entries[owner], (i128)pkt_t, &flo, &fhi);
                        PUSH_HIT(nid, entries[owner].observed, entries[owner].record_id, flo, fhi, gid, six, soff, len);
                    }
                    p_sqlite3_reset(ws->st_cov_noport);
                }
            } else {
                for (int r = 0; r < plans[p].n_ranges; ++r) {
                    p_sqlite3_reset(ws->st_cov_port);
                    p_sqlite3_bind_text(ws->st_cov_port, 1, ah, ah_len, SQLITE_STATIC);
                    p_sqlite3_bind_text(ws->st_cov_port, 2, peers[p].peer, peers[p].peer_len, SQLITE_STATIC);
                    p_sqlite3_bind_int64(ws->st_cov_port, 3, (i64)plans[p].ranges[r].lo);
                    p_sqlite3_bind_int64(ws->st_cov_port, 4, (i64)plans[p].ranges[r].hi);
                    p_sqlite3_bind_int64(ws->st_cov_port, 5, ep_bound);
                    while (p_sqlite3_step(ws->st_cov_port) == SQLITE_ROW) {
                        i64 pkt_t = p_sqlite3_column_int64(ws->st_cov_port, 0);
                        int port = p_sqlite3_column_int(ws->st_cov_port, 1);
                        const ParentRunsC *arun = &plans[p].default_run;
                        if (port != -1) {
                            for (int s = 0; s < plans[p].n_spec; ++s) {
                                if (plans[p].spec_runs[s].port == port) { arun = &plans[p].spec_runs[s].run; break; }
                            }
                        }
                        int owner = runs_at(arun, (i128)pkt_t);
                        if (owner < 0) continue;
                        i64 nid = p_sqlite3_column_int64(ws->st_cov_port, 2);
                        i64 gid = p_sqlite3_column_int64(ws->st_cov_port, 3);
                        uint32_t six = (uint32_t)p_sqlite3_column_int(ws->st_cov_port, 4);
                        uint32_t soff = (uint32_t)p_sqlite3_column_int(ws->st_cov_port, 5);
                        uint32_t len = (uint32_t)p_sqlite3_column_int(ws->st_cov_port, 6);
                        i64 flo = 0, fhi = 0;
                        if (need_feas) parent_feasible(&entries[owner], (i128)pkt_t, &flo, &fhi);
                        PUSH_HIT(nid, entries[owner].observed, entries[owner].record_id, flo, fhi, gid, six, soff, len);
                    }
                    p_sqlite3_reset(ws->st_cov_port);
                }
            }
        }
    } else if (mode_id == 4 && ws->has_pcap_fmt) {
        for (int p = 0; p < pg_len; ++p) {
            int n_spec = plans[p].n_spec;
            for (int b = 0; b < plans[p].n_blocks; ++b) {
                i64 gid = plans[p].blocks[b].gid;
                res->block_visits++;
                p_sqlite3_reset(ws->st_nav);
                p_sqlite3_bind_int64(ws->st_nav, 1, gid);
                if (p_sqlite3_step(ws->st_nav) != SQLITE_ROW) {
                    p_sqlite3_reset(ws->st_nav);
                    continue;
                }
                int nbytes = p_sqlite3_column_bytes(ws->st_nav, 0);
                int nslots = nbytes / 22;
                uint8_t *nav_copy = ((size_t)nbytes <= sizeof(ws->nav_scratch))
                    ? ws->nav_scratch
                    : (uint8_t*)malloc((size_t)nbytes);
                if (nbytes > 0) memcpy(nav_copy, p_sqlite3_column_blob(ws->st_nav, 0), (size_t)nbytes);
                p_sqlite3_reset(ws->st_nav);
                res->nav_bytes += nbytes;

                size_t sub_off_map[256];
                size_t sub_len_map[256];
                memset(sub_len_map, 0, sizeof(sub_len_map));
                size_t h_arena_used = 0;
                res->body_blocks++;

                if (ws->has_blockchunk && ws->st_chunk_block) {
                    p_sqlite3_reset(ws->st_chunk_block);
                    if (ws->has_blockchunk == 2) {
                        p_sqlite3_bind_int64(ws->st_chunk_block, 1, (gid << 8));
                        p_sqlite3_bind_int64(ws->st_chunk_block, 2, (gid << 8) | 255);
                    } else {
                        p_sqlite3_bind_int64(ws->st_chunk_block, 1, gid);
                    }
                    while (p_sqlite3_step(ws->st_chunk_block) == SQLITE_ROW) {
                        int six = p_sqlite3_column_int(ws->st_chunk_block, 0);
                        int codec = p_sqlite3_column_int(ws->st_chunk_block, 1);
                        const uint8_t *cblob = (const uint8_t*)p_sqlite3_column_blob(ws->st_chunk_block, 2);
                        int clen = p_sqlite3_column_bytes(ws->st_chunk_block, 2);
                        if (six < 0 || six >= 256) continue;
                        res->subchunks_read++;
                        res->comp_bytes_decompressed += clen;
                        if (codec == 0) {
                            sub_off_map[six] = arena_alloc_copy(ws, &h_arena_used, cblob, (uint32_t)clen);
                            sub_len_map[six] = (size_t)clen;
                            res->uncomp_bytes_decompressed += clen;
                        } else {
                            uLongf dest_len = (uLongf)ws->decomp_cap;
                            uint8_t *dbuf = ws->decomp_buf;
                            int zrc;
                            while ((zrc = uncompress(dbuf, &dest_len, cblob, (uLong)clen)) == Z_BUF_ERROR) {
                                dest_len = (uLongf)(ws->decomp_cap * 2);
                                dbuf = ensure_decomp(ws, (size_t)dest_len);
                            }
                            if (zrc == Z_OK) {
                                sub_off_map[six] = arena_alloc_copy(ws, &h_arena_used, dbuf, (uint32_t)dest_len);
                                sub_len_map[six] = (size_t)dest_len;
                                res->uncomp_bytes_decompressed += (i64)dest_len;
                            }
                        }
                    }
                    p_sqlite3_reset(ws->st_chunk_block);
                }

                for (int i = 0; i < nslots; ++i) {
                    const uint8_t *sp = nav_copy + i * 22;
                    i64 nid; int32_t rport; uint16_t six; uint32_t soff, len;
                    memcpy(&nid, sp, 8);
                    memcpy(&rport, sp + 8, 4);
                    memcpy(&six, sp + 12, 2);
                    memcpy(&soff, sp + 14, 4);
                    memcpy(&len, sp + 18, 4);
                    if (six >= 256 || sub_len_map[six] == 0) continue;
                    i64 pkt_t = parse_pcap_time_c(ws->arena_buf + sub_off_map[six], sub_len_map[six],
                                                  soff, len, ws->pcap_be, ws->pcap_div);
                    const ParentRunsC *arun = &plans[p].default_run;
                    if (n_spec > 0 && rport != -1) {
                        for (int s = 0; s < n_spec; ++s) {
                            if (plans[p].spec_runs[s].port == rport) { arun = &plans[p].spec_runs[s].run; break; }
                        }
                    }
                    int owner = runs_at(arun, (i128)pkt_t);
                    if (owner < 0) continue;
                    i64 flo = 0, fhi = 0;
                    if (need_feas) parent_feasible(&entries[owner], (i128)pkt_t, &flo, &fhi);
                    PUSH_HIT(nid, entries[owner].observed, entries[owner].record_id, flo, fhi, gid, six, soff, len);
                }
                if (nav_copy != ws->nav_scratch) free(nav_copy);
            }
        }
        b_uncert = res->block_visits;
    } else {
        int always_read = (mode_id == 1);
        i64 uncert_cnt = 0;
        for (int p = 0; p < pg_len; ++p) {
            int n_spec = plans[p].n_spec;
            int *port_cert = n_spec ? (int*)malloc((size_t)n_spec * sizeof(int)) : NULL;
            int *port_owner = n_spec ? (int*)malloc((size_t)n_spec * sizeof(int)) : NULL;
            i64 *port_flo = n_spec ? (i64*)malloc((size_t)n_spec * sizeof(i64)) : NULL;
            i64 *port_fhi = n_spec ? (i64*)malloc((size_t)n_spec * sizeof(i64)) : NULL;

            for (int b = 0; b < plans[p].n_blocks; ++b) {
                i64 gid = plans[p].blocks[b].gid;
                i64 blo = plans[p].blocks[b].lo;
                i64 bhi = plans[p].blocks[b].hi;
                res->block_visits++;

                const BlockCand *block = &plans[p].blocks[b];
                if (use_directory && block->slot_count > 0 && block->slot_count <= 256
                        && (n_spec == 0 || !block->mixed_ports)) {
                    const ParentRunsC *run = &plans[p].default_run;
                    if (block->same_port != -1) {
                        for (int s = 0; s < n_spec; ++s) {
                            if (plans[p].spec_runs[s].port == block->same_port) {
                                run = &plans[p].spec_runs[s].run;
                                break;
                            }
                        }
                    }
                    int owner; i64 flo, fhi;
                    if (runs_certify(run, entries, blo, bhi, cert_mode, &owner, &flo, &fhi)
                            && (owner < 0 || !want_raw)) {
                        const uint8_t *offsets = NULL;
                        int width = block->id_width;
                        int need_reset_ids = 0;
                        int ready = (owner < 0 || want_factorized == 2 || width == 0);
                        if (!ready && width > 0 && width <= 8) {
                            if (block->has_inline_ids) {
                                offsets = ws->dir_ids_buf + block->ids_off;
                                ready = 1;
                                res->directory_id_bytes += width * block->slot_count;
                            } else if (ws->st_directory_ids) {
                                p_sqlite3_bind_int64(ws->st_directory_ids, 1, gid);
                                need_reset_ids = 1;
                                if (p_sqlite3_step(ws->st_directory_ids) == SQLITE_ROW
                                        && p_sqlite3_column_bytes(ws->st_directory_ids, 0) == width * block->slot_count) {
                                    offsets = (const uint8_t*)p_sqlite3_column_blob(ws->st_directory_ids, 0);
                                    ready = (offsets != NULL);
                                    if (ready) res->directory_id_bytes += width * block->slot_count;
                                }
                            }
                        }
                        if (ready && owner >= 0) {
                            i64 olid = entries[owner].record_id;
                            i64 oobs = entries[owner].observed;
                            if (want_factorized == 2) {
                                PUSH_BRUN(gid, -(i64)block->slot_count, olid, flo, fhi);
                            } else if (want_factorized && width == 0) {
                                PUSH_BRUN(block->id_base, block->slot_count, olid, flo, fhi);
                            } else if (width == 0) {
                                for (int i = 0; i < block->slot_count; ++i) {
                                    PUSH_HIT(block->id_base + (i64)i, oobs, olid, flo, fhi, gid, 0, 0, 0);
                                }
                            } else {
                                for (int i = 0; i < block->slot_count; ++i) {
                                    u64 delta = 0;
                                    for (int j = 0; j < width; ++j)
                                        delta |= (u64)offsets[i * width + j] << (8 * j);
                                    i64 nid = (i64)((i128)block->id_base + (i128)delta);
                                    PUSH_HIT(nid, oobs, olid, flo, fhi, gid, 0, 0, 0);
                                }
                            }
                        }
                        if (need_reset_ids) p_sqlite3_reset(ws->st_directory_ids);
                        if (ready) {
                            res->nav_certified_blocks++;
                            res->skipped_blocks++;
                            continue;
                        }
                    }
                }

                if (n_spec == 0) {
                    if (!always_read) {
                        int owner = -1; i64 flo = 0, fhi = 0;
                        if (runs_certify(&plans[p].default_run, entries, (i128)blo, (i128)bhi, cert_mode, &owner, &flo, &fhi)) {
                            res->skipped_blocks++;
                            if (owner < 0) continue;
                            p_sqlite3_reset(ws->st_nav);
                            p_sqlite3_bind_int64(ws->st_nav, 1, gid);
                            if (p_sqlite3_step(ws->st_nav) == SQLITE_ROW) {
                                const uint8_t *nav = (const uint8_t*)p_sqlite3_column_blob(ws->st_nav, 0);
                                int nbytes = p_sqlite3_column_bytes(ws->st_nav, 0);
                                res->nav_bytes += nbytes;
                                int nslots = nbytes / 22;
                                i64 obs = entries[owner].observed;
                                i64 lid = entries[owner].record_id;
                                for (int i = 0; i < nslots; ++i) {
                                    const uint8_t *sp = nav + i * 22;
                                    i64 nid; uint16_t six; uint32_t soff, len;
                                    memcpy(&nid, sp, 8);
                                    memcpy(&six, sp + 12, 2);
                                    memcpy(&soff, sp + 14, 4);
                                    memcpy(&len, sp + 18, 4);
                                    PUSH_HIT(nid, obs, lid, flo, fhi, gid, six, soff, len);
                                }
                            }
                            p_sqlite3_reset(ws->st_nav);
                            continue;
                        }
                        uncert_cnt++;
                    }
                    p_sqlite3_reset(ws->st_nav);
                    p_sqlite3_bind_int64(ws->st_nav, 1, gid);
                    if (p_sqlite3_step(ws->st_nav) == SQLITE_ROW) {
                        int nbytes = p_sqlite3_column_bytes(ws->st_nav, 0);
                        int nslots = nbytes / 22;
                        uint8_t *nav_copy = ((size_t)nbytes <= sizeof(ws->nav_scratch))
                            ? ws->nav_scratch
                            : (uint8_t*)malloc((size_t)nbytes);
                        if (nbytes > 0) memcpy(nav_copy, p_sqlite3_column_blob(ws->st_nav, 0), (size_t)nbytes);
                        p_sqlite3_reset(ws->st_nav);
                        res->nav_bytes += nbytes;

                        p_sqlite3_reset(ws->st_exact);
                        p_sqlite3_bind_int64(ws->st_exact, 1, gid);
                        if (p_sqlite3_step(ws->st_exact) == SQLITE_ROW) {
                            const uint8_t *tblob = (const uint8_t*)p_sqlite3_column_blob(ws->st_exact, 0);
                            int tlen = p_sqlite3_column_bytes(ws->st_exact, 0);
                            res->exact_blocks++;
                            res->exact_bytes += tlen;
                            i64 *tarr = (nslots <= 256) ? times_buf : (i64*)malloc((size_t)nslots * sizeof(i64));
                            if (decode_times_c(tblob, tlen, blo, bhi, nslots, ws->time_codec, tarr) == 0) {
                                for (int i = 0; i < nslots; ++i) {
                                    int owner = runs_at(&plans[p].default_run, (i128)tarr[i]);
                                    if (owner < 0) continue;
                                    const uint8_t *sp = nav_copy + i * 22;
                                    i64 nid; uint16_t six; uint32_t soff, len;
                                    memcpy(&nid, sp, 8);
                                    memcpy(&six, sp + 12, 2);
                                    memcpy(&soff, sp + 14, 4);
                                    memcpy(&len, sp + 18, 4);
                                    i64 flo = 0, fhi = 0;
                                    if (need_feas) parent_feasible(&entries[owner], (i128)tarr[i], &flo, &fhi);
                                    PUSH_HIT(nid, entries[owner].observed, entries[owner].record_id, flo, fhi, gid, six, soff, len);
                                }
                            }
                            if (tarr != times_buf) free(tarr);
                        }
                        p_sqlite3_reset(ws->st_exact);
                        if (nav_copy != ws->nav_scratch) free(nav_copy);
                    } else {
                        p_sqlite3_reset(ws->st_nav);
                    }
                } else {
                    int def_cert = 0, def_owner = -1; i64 def_flo = 0, def_fhi = 0;
                    int all_c = 0;
                    if (!always_read) {
                        def_cert = runs_certify(&plans[p].default_run, entries, (i128)blo, (i128)bhi, cert_mode, &def_owner, &def_flo, &def_fhi);
                        all_c = def_cert;
                        for (int s = 0; s < n_spec; ++s) {
                            port_cert[s] = runs_certify(&plans[p].spec_runs[s].run, entries, (i128)blo, (i128)bhi, cert_mode,
                                                        &port_owner[s], &port_flo[s], &port_fhi[s]);
                            if (!port_cert[s]) all_c = 0;
                        }
                        if (all_c) {
                            res->skipped_blocks++;
                            int any_owner = (def_owner >= 0);
                            for (int s = 0; s < n_spec && !any_owner; ++s) if (port_owner[s] >= 0) any_owner = 1;
                            if (!any_owner) continue;

                            p_sqlite3_reset(ws->st_nav);
                            p_sqlite3_bind_int64(ws->st_nav, 1, gid);
                            if (p_sqlite3_step(ws->st_nav) == SQLITE_ROW) {
                                const uint8_t *nav = (const uint8_t*)p_sqlite3_column_blob(ws->st_nav, 0);
                                int nbytes = p_sqlite3_column_bytes(ws->st_nav, 0);
                                res->nav_bytes += nbytes;
                                int nslots = nbytes / 22;
                                for (int i = 0; i < nslots; ++i) {
                                    const uint8_t *sp = nav + i * 22;
                                    i64 nid; int32_t rport; uint16_t six; uint32_t soff, len;
                                    memcpy(&nid, sp, 8);
                                    memcpy(&rport, sp + 8, 4);
                                    memcpy(&six, sp + 12, 2);
                                    memcpy(&soff, sp + 14, 4);
                                    memcpy(&len, sp + 18, 4);
                                    int owner = def_owner; i64 flo = def_flo, fhi = def_fhi;
                                    if (rport != -1) {
                                        for (int s = 0; s < n_spec; ++s) {
                                            if (plans[p].spec_runs[s].port == rport) {
                                                owner = port_owner[s]; flo = port_flo[s]; fhi = port_fhi[s];
                                                break;
                                            }
                                        }
                                    }
                                    if (owner < 0) continue;
                                    PUSH_HIT(nid, entries[owner].observed, entries[owner].record_id, flo, fhi, gid, six, soff, len);
                                }
                            }
                            p_sqlite3_reset(ws->st_nav);
                            continue;
                        }
                        uncert_cnt++;
                    }
                    p_sqlite3_reset(ws->st_nav);
                    p_sqlite3_bind_int64(ws->st_nav, 1, gid);
                    if (p_sqlite3_step(ws->st_nav) == SQLITE_ROW) {
                        int nbytes = p_sqlite3_column_bytes(ws->st_nav, 0);
                        int nslots = nbytes / 22;
                        uint8_t *nav_copy = ((size_t)nbytes <= sizeof(ws->nav_scratch))
                            ? ws->nav_scratch
                            : (uint8_t*)malloc((size_t)(nbytes > 0 ? nbytes : 1));
                        if (nbytes > 0) memcpy(nav_copy, p_sqlite3_column_blob(ws->st_nav, 0), (size_t)nbytes);
                        p_sqlite3_reset(ws->st_nav);
                        res->nav_bytes += nbytes;

                        int have_times = 0;
                        i64 *tarr = (nslots <= 256) ? times_buf : (i64*)malloc((size_t)nslots * sizeof(i64));
                        for (int i = 0; i < nslots; ++i) {
                            const uint8_t *sp = nav_copy + i * 22;
                            i64 nid; int32_t rport; uint16_t six; uint32_t soff, len;
                            memcpy(&nid, sp, 8);
                            memcpy(&rport, sp + 8, 4);
                            memcpy(&six, sp + 12, 2);
                            memcpy(&soff, sp + 14, 4);
                            memcpy(&len, sp + 18, 4);

                            int proof = 0, owner = -1; i64 flo = 0, fhi = 0;
                            const ParentRunsC *arun = &plans[p].default_run;
                            if (rport != -1) {
                                int matched_s = -1;
                                for (int s = 0; s < n_spec; ++s) {
                                    if (plans[p].spec_runs[s].port == rport) { matched_s = s; break; }
                                }
                                if (matched_s >= 0) {
                                    arun = &plans[p].spec_runs[matched_s].run;
                                    if (!always_read) {
                                        proof = port_cert[matched_s];
                                        owner = port_owner[matched_s];
                                        flo = port_flo[matched_s];
                                        fhi = port_fhi[matched_s];
                                    }
                                } else if (!always_read) {
                                    proof = def_cert; owner = def_owner; flo = def_flo; fhi = def_fhi;
                                }
                            } else if (!always_read) {
                                proof = def_cert; owner = def_owner; flo = def_flo; fhi = def_fhi;
                            }

                            if (!proof) {
                                if (!have_times) {
                                    p_sqlite3_reset(ws->st_exact);
                                    p_sqlite3_bind_int64(ws->st_exact, 1, gid);
                                    if (p_sqlite3_step(ws->st_exact) == SQLITE_ROW) {
                                        const uint8_t *tblob = (const uint8_t*)p_sqlite3_column_blob(ws->st_exact, 0);
                                        int tlen = p_sqlite3_column_bytes(ws->st_exact, 0);
                                        res->exact_blocks++;
                                        res->exact_bytes += tlen;
                                        decode_times_c(tblob, tlen, blo, bhi, nslots, ws->time_codec, tarr);
                                    }
                                    p_sqlite3_reset(ws->st_exact);
                                    have_times = 1;
                                }
                                owner = runs_at(arun, (i128)tarr[i]);
                                if (owner >= 0 && need_feas) {
                                    parent_feasible(&entries[owner], (i128)tarr[i], &flo, &fhi);
                                }
                            }
                            if (owner < 0) continue;
                            PUSH_HIT(nid, entries[owner].observed, entries[owner].record_id, flo, fhi, gid, six, soff, len);
                        }
                        if (!have_times) res->skipped_blocks++;
                        if (tarr != times_buf) free(tarr);
                        if (nav_copy != ws->nav_scratch) free(nav_copy);
                    } else {
                        p_sqlite3_reset(ws->st_nav);
                    }
                }
            }
            free(port_cert); free(port_owner); free(port_flo); free(port_fhi);
        }
        if (mode_id != 3) b_uncert = uncert_cnt;
    }
    #undef PUSH_HIT
    #undef PUSH_BRUN
    res->b_uncert = b_uncert;

    res->n_lids = lids_len;
    if (lids_len > 0) {
        i64 *ol = ensure_i64_buf(&ws->out_lids, &ws->cap_out_lids, (size_t)lids_len);
        memcpy(ol, lids, (size_t)lids_len * sizeof(i64));
        res->lids = ol;
    }

    if (want_factorized) {
        res->n_edges = fac_total_edges;
        res->n_bruns = bruns_len;
        if (bruns_len > 0) {
            i64 *bq = ensure_i64_buf(&ws->out_bruns, &ws->cap_out_bruns, (size_t)bruns_len * 5);
            res->brun_quints = bq;
            for (int i = 0; i < bruns_len; ++i) {
                bq[i * 5]     = bruns[i].base_nid;
                bq[i * 5 + 1] = bruns[i].count;
                bq[i * 5 + 2] = bruns[i].lid;
                bq[i * 5 + 3] = need_feas ? bruns[i].flo : 0;
                bq[i * 5 + 4] = need_feas ? bruns[i].fhi : 0;
            }
        }
        if (want_groups) {
            finalize_groups_to_res(ws, &fac_gmap, entries, ent_len, res);
            free(fac_gmap.tab);
        }
        free(bruns);
    } else {
        /* 6. Fast ascending check + deduplicate hits by nid */
        int n_unique = 0;
        if (hits_len > 0) {
            int strictly_asc = 1;
            for (int i = 1; i < hits_len; ++i) {
                if (hits[i].nid <= hits[i-1].nid) {
                    strictly_asc = 0;
                    break;
                }
            }
            if (strictly_asc) {
                n_unique = hits_len;
            } else {
                qsort(hits, (size_t)hits_len, sizeof(Hit), cmp_hit_nid);
                for (int i = 0; i < hits_len; ++i) {
                    if (i == 0 || hits[i].nid != hits[i-1].nid) {
                        hits[n_unique++] = hits[i];
                    }
                }
            }
        }

        res->n_edges = n_unique;
        GroupMap gmap = {NULL, 0, 0};
        if (want_groups && n_unique > 0) gmap_init(&gmap, 64);

        if (n_unique > 0) {
            if (want_intervals) {
                i64 *iq = ensure_i64_buf(&ws->out_quads, &ws->cap_out_quads, (size_t)n_unique * 4);
                res->int_quads = iq;
                for (int i = 0; i < n_unique; ++i) {
                    iq[i * 4]     = hits[i].nid;
                    iq[i * 4 + 1] = hits[i].lid;
                    iq[i * 4 + 2] = hits[i].flo;
                    iq[i * 4 + 3] = hits[i].fhi;
                    if (want_groups) gmap_update(&gmap, hits[i].lid, hits[i].flo, hits[i].fhi);
                }
            } else {
                i64 *ep = ensure_i64_buf(&ws->out_pairs, &ws->cap_out_pairs, (size_t)n_unique * 2);
                res->edge_pairs = ep;
                for (int i = 0; i < n_unique; ++i) {
                    ep[i * 2]     = hits[i].nid;
                    ep[i * 2 + 1] = hits[i].lid;
                    if (want_groups) gmap_update(&gmap, hits[i].lid, hits[i].flo, hits[i].fhi);
                }
            }
        }
        if (want_groups && n_unique > 0) {
            finalize_groups_to_res(ws, &gmap, entries, ent_len, res);
            free(gmap.tab);
        }

        /* 7. Raw Evidence Materialization & Streaming SHA-256 */
        if (want_raw) {
            int n_tids = lids_len + 1;
            i64 *tids = (i64*)malloc((size_t)n_tids * sizeof(i64));
            memcpy(tids, lids, (size_t)lids_len * sizeof(i64));
            tids[lids_len] = aid;
            qsort(tids, (size_t)n_tids, sizeof(i64), cmp_i64);
            int u_tids = 0;
            for (int i = 0; i < n_tids; ++i) {
                if (i == 0 || tids[i] != tids[i-1]) tids[u_tids++] = tids[i];
            }

            size_t arena_used = 0;
            RawRec *pkt_recs = (RawRec*)calloc((size_t)(n_unique > 0 ? n_unique : 1), sizeof(RawRec));
            if (n_unique > 0) {
                size_t est_bytes = 0;
                for (int i = 0; i < n_unique; ++i) est_bytes += hits[i].length;
                if (est_bytes > ws->arena_cap) {
                    size_t ncap = ws->arena_cap ? ws->arena_cap : (1024 * 1024);
                    while (ncap < est_bytes) ncap *= 2;
                    ws->arena_buf = (uint8_t*)realloc(ws->arena_buf, ncap);
                    ws->arena_cap = ncap;
                }

                ChunkReq *creqs = (ChunkReq*)malloc((size_t)n_unique * sizeof(ChunkReq));
                int creq_sorted = 1;
                for (int i = 0; i < n_unique; ++i) {
                    creqs[i].gid = hits[i].gid;
                    creqs[i].sub_ix = hits[i].sub_ix;
                    creqs[i].hit_idx = i;
                    if (i > 0 && (creqs[i].gid < creqs[i-1].gid
                                  || (creqs[i].gid == creqs[i-1].gid && creqs[i].sub_ix < creqs[i-1].sub_ix))) {
                        creq_sorted = 0;
                    }
                }
                if (!creq_sorted) qsort(creqs, (size_t)n_unique, sizeof(ChunkReq), cmp_chunk_req);

                if (ws->has_blockchunk && ws->st_chunk) {
                    int i = 0;
                    while (i < n_unique) {
                        i64 gid = creqs[i].gid;
                        res->body_blocks++;
                        /* Count distinct subchunks requested in this block */
                        int g_end = i;
                        int n_subs_gid = 0;
                        uint32_t prev_s = UINT32_MAX;
                        uint32_t first_s = creqs[i].sub_ix, last_s = creqs[i].sub_ix;
                        while (g_end < n_unique && creqs[g_end].gid == gid) {
                            if (creqs[g_end].sub_ix != prev_s) {
                                n_subs_gid++;
                                prev_s = creqs[g_end].sub_ix;
                                last_s = prev_s;
                            }
                            g_end++;
                        }

                        if (ws->has_blockchunk == 2 && ws->st_chunk_block && n_subs_gid >= 4
                                && (last_s - first_s + 1) <= (uint32_t)(n_subs_gid + 2)) {
                            /* Sequential B-tree range scan across subchunks of gid */
                            p_sqlite3_reset(ws->st_chunk_block);
                            p_sqlite3_bind_int64(ws->st_chunk_block, 1, (gid << 8) | (i64)first_s);
                            p_sqlite3_bind_int64(ws->st_chunk_block, 2, (gid << 8) | (i64)last_s);
                            int cur_i = i;
                            while (p_sqlite3_step(ws->st_chunk_block) == SQLITE_ROW && cur_i < g_end) {
                                uint32_t six = (uint32_t)p_sqlite3_column_int(ws->st_chunk_block, 0);
                                while (cur_i < g_end && creqs[cur_i].sub_ix < six) cur_i++;
                                if (cur_i >= g_end || creqs[cur_i].sub_ix != six) continue;

                                int codec = p_sqlite3_column_int(ws->st_chunk_block, 1);
                                const uint8_t *cblob = (const uint8_t*)p_sqlite3_column_blob(ws->st_chunk_block, 2);
                                int clen = p_sqlite3_column_bytes(ws->st_chunk_block, 2);
                                res->subchunks_read++;
                                res->comp_bytes_decompressed += clen;

                                const uint8_t *ubuf = NULL;
                                size_t ulen = 0;
                                int z_ok = 1;
                                if (codec == 0) {
                                    ubuf = cblob;
                                    ulen = (size_t)clen;
                                } else {
                                    uint32_t max_end = 0;
                                    for (int j = cur_i; j < g_end && creqs[j].sub_ix == six; ++j) {
                                        Hit *hh = &hits[creqs[j].hit_idx];
                                        if (hh->sub_off + hh->length > max_end) max_end = hh->sub_off + hh->length;
                                    }
                                    uLongf dest_len = (uLongf)(max_end > 262144 ? max_end * 2 : 262144);
                                    uint8_t *dbuf = ensure_decomp(ws, (size_t)dest_len);
                                    int zrc;
                                    while ((zrc = uncompress(dbuf, &dest_len, cblob, (uLong)clen)) == Z_BUF_ERROR) {
                                        dest_len = (uLongf)(ws->decomp_cap * 2);
                                        dbuf = ensure_decomp(ws, (size_t)dest_len);
                                    }
                                    if (zrc != Z_OK) z_ok = 0;
                                    ubuf = dbuf;
                                    ulen = (size_t)dest_len;
                                }
                                res->uncomp_bytes_decompressed += (i64)ulen;
                                while (cur_i < g_end && creqs[cur_i].sub_ix == six) {
                                    int hidx = creqs[cur_i].hit_idx;
                                    Hit *hh = &hits[hidx];
                                    if (!z_ok || (size_t)hh->sub_off + (size_t)hh->length > ulen) {
                                        res->status = -5;
                                    } else {
                                        pkt_recs[hidx].id = hh->nid;
                                        pkt_recs[hidx].len = hh->length;
                                        pkt_recs[hidx].arena_off = arena_alloc_copy(ws, &arena_used, ubuf + hh->sub_off, hh->length);
                                    }
                                    cur_i++;
                                }
                            }
                            p_sqlite3_reset(ws->st_chunk_block);
                            i = g_end;
                        } else {
                            /* Selective sub-chunk point probes */
                            while (i < g_end) {
                                uint32_t six = creqs[i].sub_ix;
                                res->subchunks_read++;
                                p_sqlite3_reset(ws->st_chunk);
                                if (ws->has_blockchunk == 2) {
                                    p_sqlite3_bind_int64(ws->st_chunk, 1, (gid << 8) | (i64)six);
                                } else {
                                    p_sqlite3_bind_int64(ws->st_chunk, 1, gid);
                                    p_sqlite3_bind_int64(ws->st_chunk, 2, (i64)six);
                                }
                                if (p_sqlite3_step(ws->st_chunk) == SQLITE_ROW) {
                                    int codec = p_sqlite3_column_int(ws->st_chunk, 0);
                                    const uint8_t *cblob = (const uint8_t*)p_sqlite3_column_blob(ws->st_chunk, 1);
                                    int clen = p_sqlite3_column_bytes(ws->st_chunk, 1);
                                    res->comp_bytes_decompressed += clen;

                                    const uint8_t *ubuf = NULL;
                                    size_t ulen = 0;
                                    int z_ok = 1;
                                    if (codec == 0) {
                                        ubuf = cblob;
                                        ulen = (size_t)clen;
                                    } else {
                                        uint32_t max_end = 0;
                                        for (int j = i; j < g_end && creqs[j].sub_ix == six; ++j) {
                                            Hit *hh = &hits[creqs[j].hit_idx];
                                            if (hh->sub_off + hh->length > max_end) max_end = hh->sub_off + hh->length;
                                        }
                                        uLongf dest_len = (uLongf)(max_end > 262144 ? max_end * 2 : 262144);
                                        uint8_t *dbuf = ensure_decomp(ws, (size_t)dest_len);
                                        int zrc;
                                        while ((zrc = uncompress(dbuf, &dest_len, cblob, (uLong)clen)) == Z_BUF_ERROR) {
                                            dest_len = (uLongf)(ws->decomp_cap * 2);
                                            dbuf = ensure_decomp(ws, (size_t)dest_len);
                                        }
                                        if (zrc != Z_OK) z_ok = 0;
                                        ubuf = dbuf;
                                        ulen = (size_t)dest_len;
                                    }
                                    res->uncomp_bytes_decompressed += (i64)ulen;
                                    while (i < g_end && creqs[i].sub_ix == six) {
                                        int hidx = creqs[i].hit_idx;
                                        Hit *hh = &hits[hidx];
                                        if (!z_ok || (size_t)hh->sub_off + (size_t)hh->length > ulen) {
                                            res->status = -5;
                                        } else {
                                            pkt_recs[hidx].id = hh->nid;
                                            pkt_recs[hidx].len = hh->length;
                                            pkt_recs[hidx].arena_off = arena_alloc_copy(ws, &arena_used, ubuf + hh->sub_off, hh->length);
                                        }
                                        i++;
                                    }
                                } else {
                                    while (i < g_end && creqs[i].sub_ix == six) i++;
                                }
                                p_sqlite3_reset(ws->st_chunk);
                            }
                        }
                    }
                } else if (ws->has_blockbody && ws->st_body) {
                    int i = 0;
                    while (i < n_unique) {
                        i64 gid = creqs[i].gid;
                        res->body_blocks++;
                        p_sqlite3_reset(ws->st_body);
                        p_sqlite3_bind_int64(ws->st_body, 1, gid);
                        if (p_sqlite3_step(ws->st_body) == SQLITE_ROW) {
                            const uint8_t *blob = (const uint8_t*)p_sqlite3_column_blob(ws->st_body, 0);
                            int blen = p_sqlite3_column_bytes(ws->st_body, 0);
                            uint16_t k = 0;
                            if (blen >= 2) memcpy(&k, blob, 2);
                            int hdr_end = 2 + 5 * (int)k;
                            while (i < n_unique && creqs[i].gid == gid) {
                                uint32_t six = creqs[i].sub_ix;
                                res->subchunks_read++;
                                uint32_t prev_end = 0;
                                if (six > 0) memcpy(&prev_end, blob + 2 + 5 * ((int)six - 1) + 1, 4);
                                uint8_t flag = blob[2 + 5 * (int)six];
                                uint32_t cur_end = 0;
                                memcpy(&cur_end, blob + 2 + 5 * (int)six + 1, 4);
                                const uint8_t *part = blob + hdr_end + prev_end;
                                uint32_t plen = cur_end - prev_end;
                                res->comp_bytes_decompressed += plen;

                                const uint8_t *ubuf = NULL;
                                size_t ulen = 0;
                                int z_ok = 1;
                                if (!flag) {
                                    ubuf = part;
                                    ulen = plen;
                                } else {
                                    uLongf dest_len = (uLongf)ws->decomp_cap;
                                    uint8_t *dbuf = ws->decomp_buf;
                                    int zrc;
                                    while ((zrc = uncompress(dbuf, &dest_len, part, (uLong)plen)) == Z_BUF_ERROR) {
                                        dest_len = (uLongf)(ws->decomp_cap * 2);
                                        dbuf = ensure_decomp(ws, (size_t)dest_len);
                                    }
                                    if (zrc != Z_OK) z_ok = 0;
                                    ubuf = dbuf;
                                    ulen = (size_t)dest_len;
                                }
                                res->uncomp_bytes_decompressed += (i64)ulen;
                                while (i < n_unique && creqs[i].gid == gid && creqs[i].sub_ix == six) {
                                    int hidx = creqs[i].hit_idx;
                                    Hit *hh = &hits[hidx];
                                    if (!z_ok || (size_t)hh->sub_off + (size_t)hh->length > ulen) {
                                        res->status = -5;
                                    } else {
                                        pkt_recs[hidx].id = hh->nid;
                                        pkt_recs[hidx].len = hh->length;
                                        pkt_recs[hidx].arena_off = arena_alloc_copy(ws, &arena_used, ubuf + hh->sub_off, hh->length);
                                    }
                                    i++;
                                }
                            }
                        } else {
                            while (i < n_unique && creqs[i].gid == gid) i++;
                        }
                        p_sqlite3_reset(ws->st_body);
                    }
                }
                free(creqs);
            }

            /* Merge-stream sorted textbody IDs (range-batched on dense runs!) and packet IDs into SHA-256 */
            Hasher hasher;
            hasher_init_reuse(&hasher, ws->evp_ctx);
            i64 total_raw = 0;
            int ti = 0, pi = 0;
            uint8_t prefix[12];

            while (ti < u_tids || pi < n_unique) {
                int take_text = 0;
                if (ti < u_tids && pi < n_unique) {
                    take_text = (tids[ti] <= pkt_recs[pi].id);
                } else if (ti < u_tids) {
                    take_text = 1;
                }
                if (take_text) {
                    i64 pkt_bound = (pi < n_unique) ? pkt_recs[pi].id : I64_MAX_VAL;
                    int ti_end = ti;
                    while (ti_end + 1 < u_tids && tids[ti_end + 1] < pkt_bound
                           && ((i128)tids[ti_end + 1] - (i128)tids[ti_end]) <= 8) {
                        ti_end++;
                    }
                    if (ti_end - ti >= 3 && ws->st_text_range) {
                        p_sqlite3_reset(ws->st_text_range);
                        p_sqlite3_bind_int64(ws->st_text_range, 1, tids[ti]);
                        p_sqlite3_bind_int64(ws->st_text_range, 2, tids[ti_end]);
                        while (p_sqlite3_step(ws->st_text_range) == SQLITE_ROW && ti <= ti_end) {
                            i64 db_id = p_sqlite3_column_int64(ws->st_text_range, 0);
                            while (ti <= ti_end && tids[ti] < db_id) ti++;
                            if (ti > ti_end || tids[ti] != db_id) continue;
                            if (pi < n_unique && pkt_recs[pi].id == db_id) pi++;
                            int codec = p_sqlite3_column_int(ws->st_text_range, 1);
                            const void *cblob = p_sqlite3_column_blob(ws->st_text_range, 2);
                            int clen = p_sqlite3_column_bytes(ws->st_text_range, 2);
                            const uint8_t *raw_ptr = NULL;
                            uint32_t rlen = 0;
                            if (inflate_text_c(ws, codec, cblob, clen, &raw_ptr, &rlen) != 0) {
                                res->status = -6;
                            } else {
                                pack_prefix_le(prefix, db_id, rlen);
                                hasher_update(&hasher, prefix, 12);
                                if (rlen > 0) hasher_update(&hasher, raw_ptr, rlen);
                                total_raw += rlen;
                            }
                            ti++;
                        }
                        p_sqlite3_reset(ws->st_text_range);
                        if (ti <= ti_end) ti = ti_end + 1;
                    } else {
                        i64 rid = tids[ti++];
                        if (pi < n_unique && pkt_recs[pi].id == rid) pi++;
                        p_sqlite3_reset(ws->st_text);
                        p_sqlite3_bind_int64(ws->st_text, 1, rid);
                        if (p_sqlite3_step(ws->st_text) == SQLITE_ROW) {
                            int codec = p_sqlite3_column_int(ws->st_text, 0);
                            const void *cblob = p_sqlite3_column_blob(ws->st_text, 1);
                            int clen = p_sqlite3_column_bytes(ws->st_text, 1);
                            const uint8_t *raw_ptr = NULL;
                            uint32_t rlen = 0;
                            if (inflate_text_c(ws, codec, cblob, clen, &raw_ptr, &rlen) != 0) {
                                res->status = -6;
                            } else {
                                pack_prefix_le(prefix, rid, rlen);
                                hasher_update(&hasher, prefix, 12);
                                if (rlen > 0) hasher_update(&hasher, raw_ptr, rlen);
                                total_raw += rlen;
                            }
                        }
                        p_sqlite3_reset(ws->st_text);
                    }
                } else {
                    RawRec *pr = &pkt_recs[pi++];
                    pack_prefix_le(prefix, pr->id, pr->len);
                    hasher_update(&hasher, prefix, 12);
                    if (pr->len > 0) hasher_update(&hasher, ws->arena_buf + pr->arena_off, pr->len);
                    total_raw += pr->len;
                }
            }
            hasher_final_hex(&hasher, res->digest);
            res->out_bytes = total_raw;

            free(pkt_recs);
            free(tids);
        }
        free(hits);
    }

    p_sqlite3_reset(ws->st_rollback);
    p_sqlite3_step(ws->st_rollback);
    p_sqlite3_reset(ws->st_rollback);

    if (want_pager_stats) {
        int miss_after = 0, hit_after = 0;
        p_sqlite3_db_status(ws->db, SQLITE_DBSTATUS_CACHE_MISS, &miss_after, &peak_dummy, 0);
        p_sqlite3_db_status(ws->db, SQLITE_DBSTATUS_CACHE_HIT, &hit_after, &peak_dummy, 0);
        res->pager_misses = (i64)(miss_after - miss_before);
        res->pager_hits   = (i64)(hit_after - hit_before);
    }

    for (int p = 0; p < pg_len; ++p) {
        runs_free(&plans[p].default_run);
        for (int s = 0; s < plans[p].n_spec; ++s) runs_free(&plans[p].spec_runs[s].run);
        free(plans[p].spec_runs);
        free(plans[p].ranges);
        free(plans[p].blocks);
        free(peers[p].peer);
        free(peers[p].entry_indices);
        free(peers[p].bkt_tab);
    }
    free(plans);
    free(peers);
    free(entries);
    free(ent_ports);
    free(lids);
    free(ah);
    free(ap);

    if (res->status >= 0) res->status = 0;
    return res;
}

WResult* wstore_query(
    WStore *ws,
    i64 aid,
    int has_as_of,
    i64 as_of_epoch,
    int n_uncert,
    const char **uncert_names,
    const i64 *uncert_vals,
    int has_uncert_dict,
    int clock_id,
    int want_intervals,
    int want_raw,
    int want_groups,
    int want_factorized,
    int mode_id,
    i64 window,
    i64 slack,
    const double *router_params
) {
    return wstore_query_ex(
        ws, aid, has_as_of, as_of_epoch, n_uncert, uncert_names, uncert_vals,
        has_uncert_dict, clock_id, want_intervals, want_raw, want_groups,
        want_factorized, mode_id, window, slack, router_params, 0, 1
    );
}

int wstore_configure_fast(
    WStore *ws,
    int n_uncert,
    const char **uncert_names,
    const i64 *uncert_vals,
    int has_uncert_dict,
    int clock_id,
    int want_intervals,
    int want_raw,
    int want_groups,
    int want_factorized,
    int want_stats,
    int mode_id,
    i64 window,
    i64 slack,
    const double *router_params
) {
    if (!ws) return -1;
    free_fast_config(ws);
    ws->fast_n_uncert = n_uncert > 0 ? n_uncert : 0;
    if (ws->fast_n_uncert > 0 && uncert_names && uncert_vals) {
        ws->fast_uncert_names = (char**)calloc((size_t)ws->fast_n_uncert, sizeof(char*));
        ws->fast_uncert_vals  = (i64*)malloc((size_t)ws->fast_n_uncert * sizeof(i64));
        for (int i = 0; i < ws->fast_n_uncert; ++i) {
            size_t len = strlen(uncert_names[i]);
            ws->fast_uncert_names[i] = (char*)malloc(len + 1);
            memcpy(ws->fast_uncert_names[i], uncert_names[i], len + 1);
            ws->fast_uncert_vals[i] = uncert_vals[i];
        }
    }
    ws->fast_has_uncert_dict = has_uncert_dict;
    ws->fast_clock_id = clock_id;
    ws->fast_want_intervals = want_intervals;
    ws->fast_want_raw = want_raw;
    ws->fast_want_groups = want_groups;
    ws->fast_want_factorized = want_factorized;
    ws->fast_want_stats = want_stats;
    ws->fast_mode_id = mode_id;
    ws->fast_window = window;
    ws->fast_slack = slack;
    if (router_params) {
        for (int i = 0; i < 4; ++i) ws->fast_router[i] = router_params[i];
    } else {
        ws->fast_router[0] = 1.8; ws->fast_router[1] = 6.0;
        ws->fast_router[2] = 4.0; ws->fast_router[3] = 0.25;
    }

    /* Prepare 1-parameter constant-folded empty probe when mode==directory & want_raw */
    if (mode_id == 5 && want_raw && !want_factorized) {
        i64 guard_width = 0;
        if (clock_id != 0 && has_uncert_dict) {
            for (int i = 0; i < ws->fast_n_uncert; ++i) {
                if (ws->fast_uncert_vals[i] > guard_width) guard_width = ws->fast_uncert_vals[i];
            }
        }
        long long w_span = (long long)window;
        long long gw_span = (long long)guard_width;
        long long hi_span = (long long)slack;
        const char *codec_col = ws->has_text_codec ? "b.codec" : "0";
        const char *ep_col = ws->is_immutable ? "" : ", (SELECT max(epoch) FROM clock)";
        char sql_buf[1024];
        if (ws->has_log_buckets_v2 && ws->st_lb_peer && ws->st_lb_host) {
            snprintf(sql_buf, sizeof(sql_buf),
                     "SELECT %s, b.raw%s FROM alarm a CROSS JOIN textbody b "
                     "WHERE a.id=?1 AND b.id=a.id "
                     "AND coalesce(instr(a.h,char(0)),0)=0 AND coalesce(instr(a.p,char(0)),0)=0 "
                     "AND CASE WHEN a.h IS NULL OR a.h='' THEN 1 "
                     "WHEN a.p IS NULL THEN NOT EXISTS (SELECT 1 FROM log_buckets lb INDEXED BY log_buckets_ht "
                     "WHERE lb.h=a.h AND lb.t BETWEEN CAST(a.t-%lld-%lld AS INTEGER) AND CAST(a.t+%lld AS INTEGER)) "
                     "ELSE NOT EXISTS (SELECT 1 FROM log_buckets lb "
                     "WHERE lb.h=a.h AND lb.p_is_null=0 AND lb.p=a.p "
                     "AND lb.t BETWEEN CAST(a.t-%lld-%lld AS INTEGER) AND CAST(a.t+%lld AS INTEGER)) END",
                     codec_col, ep_col, w_span, gw_span, hi_span, w_span, gw_span, hi_span);
            if (prep_opt(ws->db, sql_buf, &ws->st_empty_fast) != SQLITE_OK) {
                ws->st_empty_fast = NULL;
            }
        }
        if (!ws->st_empty_fast) {
            snprintf(sql_buf, sizeof(sql_buf),
                     "SELECT %s, b.raw%s FROM alarm a CROSS JOIN textbody b "
                     "WHERE a.id=?1 AND b.id=a.id "
                     "AND coalesce(instr(a.h,char(0)),0)=0 AND coalesce(instr(a.p,char(0)),0)=0 "
                     "AND CASE WHEN a.h IS NULL OR a.h='' THEN 1 "
                     "WHEN a.p IS NULL THEN NOT EXISTS (SELECT 1 FROM log l INDEXED BY log_hp_t "
                     "WHERE l.h=a.h AND l.t BETWEEN CAST(a.t-%lld-%lld AS INTEGER) AND CAST(a.t+%lld AS INTEGER)) "
                     "ELSE NOT EXISTS (SELECT 1 FROM log l INDEXED BY log_guard_hpt "
                     "WHERE l.h=a.h AND l.p=a.p "
                     "AND l.t BETWEEN CAST(a.t-%lld-%lld AS INTEGER) AND CAST(a.t+%lld AS INTEGER)) END",
                     codec_col, ep_col, w_span, gw_span, hi_span, w_span, gw_span, hi_span);
            prep_opt(ws->db, sql_buf, &ws->st_empty_fast);
        }
    }

    ws->fast_configured = 1;
    return 0;
}

WResult* wstore_query_fast(WStore *ws, i64 aid) {
    if (ws->st_empty_fast) {
        sqlite3_stmt *st = ws->st_empty_fast;
        p_sqlite3_bind_int64(st, 1, aid);
        if (p_sqlite3_step(st) == SQLITE_ROW) {
            if (!ws->res_slot) ws->res_slot = calloc(1, sizeof(WResult));
            WResult *res = (WResult*)ws->res_slot;
            memset(res, 0, sizeof(WResult));
            int codec = p_sqlite3_column_int(st, 0);
            const void *cblob = p_sqlite3_column_blob(st, 1);
            int clen = p_sqlite3_column_bytes(st, 1);
            const uint8_t *raw_ptr = NULL;
            uint32_t raw_len = 0;
            if (inflate_text_c(ws, codec, cblob, clen, &raw_ptr, &raw_len) != 0) {
                p_sqlite3_reset(st);
                res->status = -6;
                return res;
            }
            Hasher hasher;
            hasher_init_reuse(&hasher, ws->evp_ctx);
            uint8_t prefix[12];
            pack_prefix_le(prefix, aid, raw_len);
            hasher_update(&hasher, prefix, sizeof(prefix));
            if (raw_len) hasher_update(&hasher, raw_ptr, raw_len);
            hasher_final_hex(&hasher, res->digest);
            res->out_bytes = raw_len;
            res->pinned_epoch = ws->is_immutable ? ws->immutable_head_epoch : p_sqlite3_column_int64(st, 2);
            res->empty_shortcuts = 1;
            p_sqlite3_reset(st);
            return res;
        }
        p_sqlite3_reset(st);
        return wstore_query_ex(
            ws,
            aid,
            0,
            0,
            ws->fast_n_uncert,
            (const char**)ws->fast_uncert_names,
            ws->fast_uncert_vals,
            ws->fast_has_uncert_dict,
            ws->fast_clock_id,
            ws->fast_want_intervals,
            ws->fast_want_raw,
            ws->fast_want_groups,
            ws->fast_want_factorized,
            ws->fast_mode_id,
            ws->fast_window,
            ws->fast_slack,
            ws->fast_router,
            1,
            ws->fast_want_stats
        );
    }
    return wstore_query_ex(
        ws,
        aid,
        0,
        0,
        ws->fast_n_uncert,
        (const char**)ws->fast_uncert_names,
        ws->fast_uncert_vals,
        ws->fast_has_uncert_dict,
        ws->fast_clock_id,
        ws->fast_want_intervals,
        ws->fast_want_raw,
        ws->fast_want_groups,
        ws->fast_want_factorized,
        ws->fast_mode_id,
        ws->fast_window,
        ws->fast_slack,
        ws->fast_router,
        0,
        ws->fast_want_stats
    );
}

/* ==================== Set-Valued & Factorized Complete Feasible-Parent Sets ==================== */
typedef struct {
    int status;          /* 0=OK, 1=KeyError, 2=EpochDropped, 3=EdgeCapExceeded */
    i64 pinned_epoch;
    i64 total_streams;
    i64 total_edges;
    i64 n_buckets;
    i64 block_visits;
    i64 certified_blocks;
    i64 exact_blocks;

    /* Materialized output (when factorize_only == 0) */
    i64  n_streams;
    i64 *stream_nids;
    i64 *stream_times;
    i64 *stream_offs;
    i64 *stream_cnts;
    i64  n_parents;
    i64 *par_lids;
    i64 *par_sids;
    i64 *par_obs;
    i64 *par_los;
    i64 *par_his;

    /* Factorized DAG output (when factorize_only == 1) */
    i64  n_cert_units;
    i64 *unit_kinds;     /* 1 = certified block (id=gid, count=dir_n), 0 = individual stream (id=nid, count=1) */
    i64 *unit_ids;
    i64 *unit_counts;
    i64 *unit_bkt_offs;
    i64 *unit_bkt_cnts;
    i64  n_unit_bkts;
    i64 *unit_bkts;
    i64 *bkt_obs;
    i64 *bkt_log_offs;
    i64 *bkt_log_cnts;
    i64  n_bkt_logs;
    i64 *bkt_log_lids;
} WParentSetResult;

void wpset_free(WParentSetResult *r) {
    if (!r) return;
    free(r->stream_nids);
    free(r->stream_times);
    free(r->stream_offs);
    free(r->stream_cnts);
    free(r->par_lids);
    free(r->par_sids);
    free(r->par_obs);
    free(r->par_los);
    free(r->par_his);
    free(r->unit_kinds);
    free(r->unit_ids);
    free(r->unit_counts);
    free(r->unit_bkt_offs);
    free(r->unit_bkt_cnts);
    free(r->unit_bkts);
    free(r->bkt_obs);
    free(r->bkt_log_offs);
    free(r->bkt_log_cnts);
    free(r->bkt_log_lids);
    free(r);
}

typedef struct {
    i64 lid;
    int sid;
    int bkt_idx;
} RawBktMember;

static int cmp_bkt_member(const void *a, const void *b) {
    const RawBktMember *ma = (const RawBktMember*)a;
    const RawBktMember *mb = (const RawBktMember*)b;
    if (ma->bkt_idx != mb->bkt_idx) return ma->bkt_idx - mb->bkt_idx;
    return (ma->lid > mb->lid) - (ma->lid < mb->lid);
}

typedef struct {
    int peer_idx;
    int port;
    i64 observed;
    i64 width;
    i128 e_b;
    i128 f_b;
    i128 pkt_lo;
    i128 pkt_hi;
    int mem_off;
    int mem_cnt;
    i64 min_lid;
} EquivBucket;

static _Thread_local int g_sort_bkt_ctx_valid = 0;
static _Thread_local const EquivBucket *g_sort_bkts = NULL;

static int cmp_bkt_idx_order(const void *a, const void *b) {
    int ia = *(const int*)a;
    int ib = *(const int*)b;
    const EquivBucket *ba = &g_sort_bkts[ia];
    const EquivBucket *bb = &g_sort_bkts[ib];
    if (ba->observed != bb->observed) return (ba->observed > bb->observed) - (ba->observed < bb->observed);
    return (ba->min_lid > bb->min_lid) - (ba->min_lid < bb->min_lid);
}

typedef struct {
    i64 nid;
    i64 pkt_t;
    u64 dist;
    int peer_idx; /* -1 for NULL/unmatched peer in left policy */
    int port;
} StreamCand;

static int cmp_stream_cand(const void *a, const void *b) {
    const StreamCand *sa = (const StreamCand*)a;
    const StreamCand *sb = (const StreamCand*)b;
    if (sa->dist != sb->dist) return (sa->dist > sb->dist) - (sa->dist < sb->dist);
    return (sa->nid > sb->nid) - (sa->nid < sb->nid);
}

typedef struct {
    i64 lid;
    int sid;
    i64 obs;
    i64 lo;
    i64 hi;
} MatParent;

static int cmp_mat_parent(const void *a, const void *b) {
    const MatParent *pa = (const MatParent*)a;
    const MatParent *pb = (const MatParent*)b;
    if (pa->obs != pb->obs) return (pa->obs > pb->obs) - (pa->obs < pb->obs);
    return (pa->lid > pb->lid) - (pa->lid < pb->lid);
}

WParentSetResult* wstore_query_parent_sets(
    WStore *ws,
    i64 aid,
    int has_as_of,
    i64 as_of_epoch,
    int n_uncert,
    const char **uncert_names,
    const i64 *uncert_vals,
    int has_uncert_dict,
    i64 window,
    i64 slack,
    int policy_is_left,
    int has_net_port,
    i64 net_port,
    int factorize_only,
    i64 max_materialized_edges
) {
    WParentSetResult *res = (WParentSetResult*)calloc(1, sizeof(WParentSetResult));

    p_sqlite3_reset(ws->st_begin);
    p_sqlite3_step(ws->st_begin);
    p_sqlite3_reset(ws->st_begin);

    if (has_as_of && ws->st_retention) {
        p_sqlite3_reset(ws->st_retention);
        if (p_sqlite3_step(ws->st_retention) == SQLITE_ROW) {
            i64 min_ret = p_sqlite3_column_int64(ws->st_retention, 0);
            if (as_of_epoch < min_ret) {
                p_sqlite3_reset(ws->st_retention);
                p_sqlite3_reset(ws->st_rollback);
                p_sqlite3_step(ws->st_rollback);
                p_sqlite3_reset(ws->st_rollback);
                res->status = 2;
                return res;
            }
        }
        p_sqlite3_reset(ws->st_retention);
    }

    p_sqlite3_reset(ws->st_root);
    p_sqlite3_bind_int64(ws->st_root, 1, aid);
    if (p_sqlite3_step(ws->st_root) != SQLITE_ROW) {
        p_sqlite3_reset(ws->st_root);
        p_sqlite3_reset(ws->st_rollback);
        p_sqlite3_step(ws->st_rollback);
        p_sqlite3_reset(ws->st_rollback);
        res->status = 1;
        return res;
    }
    i64 at = p_sqlite3_column_int64(ws->st_root, 0);
    int ah_len = 0, ap_len = 0;
    char *ah = column_text_copy(ws->st_root, 1, &ah_len);
    char *ap = column_text_copy(ws->st_root, 2, &ap_len);
    i64 born = p_sqlite3_column_int64(ws->st_root, 3);
    i64 head = p_sqlite3_column_int64(ws->st_root, 4);
    p_sqlite3_reset(ws->st_root);

    i64 ep_bound = has_as_of ? (as_of_epoch < head ? as_of_epoch : head) : head;
    if (born > ep_bound) {
        free(ah); free(ap);
        p_sqlite3_reset(ws->st_rollback);
        p_sqlite3_step(ws->st_rollback);
        p_sqlite3_reset(ws->st_rollback);
        res->status = 1;
        return res;
    }
    res->pinned_epoch = ep_bound;
    if (ah_len == 0) {
        free(ah); free(ap);
        p_sqlite3_reset(ws->st_rollback);
        p_sqlite3_step(ws->st_rollback);
        p_sqlite3_reset(ws->st_rollback);
        return res;
    }

    i64 max_d = 0;
    if (has_uncert_dict) {
        for (int i = 0; i < n_uncert; ++i)
            if (uncert_vals[i] > max_d) max_d = uncert_vals[i];
    }
    int src_cap = 0;
    i64 *src_d = NULL;
    map_source_widths(ws, 1, has_uncert_dict, n_uncert, uncert_names, uncert_vals, &src_d, &src_cap);

    i128 al = (i128)at - (i128)window;
    i128 au = (i128)at + (i128)slack;
    i64 l_lo = clamp_i64(al - (i128)max_d);
    i64 l_hi = clamp_i64(au);

    int pg_cap = 16, pg_len = 0;
    PeerGroup *peers = (PeerGroup*)malloc((size_t)pg_cap * sizeof(PeerGroup));
    i128 *peer_lo = (i128*)malloc((size_t)pg_cap * sizeof(i128));
    i128 *peer_hi = (i128*)malloc((size_t)pg_cap * sizeof(i128));

    int bkt_cap = 64, bkt_len = 0;
    EquivBucket *bkts = (EquivBucket*)malloc((size_t)bkt_cap * sizeof(EquivBucket));

    int mem_cap = 128, mem_len = 0;
    RawBktMember *members = (RawBktMember*)malloc((size_t)mem_cap * sizeof(RawBktMember));

    if (ws->has_log_buckets_v2 && (ap ? ws->st_lb_peer : ws->st_lb_host) != NULL) {
        sqlite3_stmt *bst = ap ? ws->st_lb_peer : ws->st_lb_host;
        p_sqlite3_reset(bst);
        p_sqlite3_bind_text(bst, 1, ah, ah_len, SQLITE_STATIC);
        p_sqlite3_bind_int64(bst, 2, l_lo);
        p_sqlite3_bind_int64(bst, 3, l_hi);
        if (ap) {
            p_sqlite3_bind_text(bst, 4, ap, ap_len, SQLITE_STATIC);
            p_sqlite3_bind_int64(bst, 5, ep_bound);
        } else {
            p_sqlite3_bind_int64(bst, 4, ep_bound);
        }
        i64 bkt_stack[256];
        i64 *bkt_heap = NULL;
        int bkt_heap_cap = 0;
        while (p_sqlite3_step(bst) == SQLITE_ROW) {
            i64 lt;
            int lp_null;
            const char *lp;
            int lp_len;
            int lport, sid;
            i64 min_id, max_id, row_count, max_epoch;
            const uint8_t *iblob;
            int ilen;
            if (ap) {
                lt = p_sqlite3_column_int64(bst, 0);
                lp_null = 0;
                lp = ap;
                lp_len = ap_len;
                lport = p_sqlite3_column_int(bst, 1);
                sid = p_sqlite3_column_int(bst, 2);
                min_id = p_sqlite3_column_int64(bst, 3);
                max_id = p_sqlite3_column_int64(bst, 4);
                row_count = p_sqlite3_column_int64(bst, 5);
                max_epoch = p_sqlite3_column_int64(bst, 7);
                ilen = (p_sqlite3_column_type(bst, 8) == SQLITE_NULL) ? 0 : p_sqlite3_column_bytes(bst, 8);
                iblob = ilen > 0 ? (const uint8_t*)p_sqlite3_column_blob(bst, 8) : NULL;
            } else {
                lt = p_sqlite3_column_int64(bst, 0);
                lp_null = p_sqlite3_column_int(bst, 1);
                lp = lp_null ? NULL : (const char*)p_sqlite3_column_text(bst, 2);
                lp_len = lp_null ? 0 : p_sqlite3_column_bytes(bst, 2);
                lport = p_sqlite3_column_int(bst, 3);
                sid = p_sqlite3_column_int(bst, 4);
                min_id = p_sqlite3_column_int64(bst, 5);
                max_id = p_sqlite3_column_int64(bst, 6);
                row_count = p_sqlite3_column_int64(bst, 7);
                max_epoch = p_sqlite3_column_int64(bst, 9);
                ilen = (p_sqlite3_column_type(bst, 10) == SQLITE_NULL) ? 0 : p_sqlite3_column_bytes(bst, 10);
                iblob = ilen > 0 ? (const uint8_t*)p_sqlite3_column_blob(bst, 10) : NULL;
            }

            if (lp_null || lp_len == 0) continue;
            if (has_net_port && lport != -1 && (i64)lport != net_port) continue;
            if (sid >= ws->src_cap || (sid >= 0 && !ws->src_names[sid])) {
                free(src_d);
                refresh_sources_cache(ws);
                map_source_widths(ws, 1, has_uncert_dict, n_uncert, uncert_names, uncert_vals, &src_d, &src_cap);
            }
            i64 d = has_uncert_dict ? ((sid >= 0 && sid < src_cap) ? src_d[sid] : -1) : 0;
            if (d < 0) continue;
            if ((i128)lt + (i128)d < al) continue;

            i128 eb = (i128)lt > al ? (i128)lt : al;
            i128 fb = ((i128)lt + (i128)d) < au ? ((i128)lt + (i128)d) : au;
            if (eb > fb) continue;
            i128 plo = eb - (i128)window;
            i128 phi = fb + (i128)slack;

            i64 *decoded_ids = NULL;
            i64 actual_min_lid = min_id;
            int n_dec = decode_bucket_ids_c(
                ws, ah, ah_len, lp_null, lp, lp_len, lt, lport, sid,
                min_id, max_id, row_count, max_epoch, ep_bound, iblob, ilen,
                bkt_stack, 256, &bkt_heap, &bkt_heap_cap, &decoded_ids, &actual_min_lid
            );
            if (n_dec <= 0) continue;

            int pidx = -1;
            for (int k = 0; k < pg_len; ++k) {
                if (peers[k].peer_len == lp_len && memcmp(peers[k].peer, lp, (size_t)lp_len) == 0) {
                    pidx = k; break;
                }
            }
            if (pidx < 0) {
                if (pg_len == pg_cap) {
                    pg_cap *= 2;
                    peers = (PeerGroup*)realloc(peers, (size_t)pg_cap * sizeof(PeerGroup));
                    peer_lo = (i128*)realloc(peer_lo, (size_t)pg_cap * sizeof(i128));
                    peer_hi = (i128*)realloc(peer_hi, (size_t)pg_cap * sizeof(i128));
                }
                pidx = pg_len++;
                peers[pidx].peer = (char*)malloc((size_t)lp_len + 1);
                memcpy(peers[pidx].peer, lp, (size_t)lp_len);
                peers[pidx].peer[lp_len] = '\0';
                peers[pidx].peer_len = lp_len;
                peers[pidx].cap = 16;
                peers[pidx].count = 0;
                peers[pidx].entry_indices = (int*)malloc(16 * sizeof(int));
                pg_bkt_init(&peers[pidx]);
                peer_lo[pidx] = plo;
                peer_hi[pidx] = phi;
            } else {
                if (plo < peer_lo[pidx]) peer_lo[pidx] = plo;
                if (phi > peer_hi[pidx]) peer_hi[pidx] = phi;
            }

            PeerGroup *pg = &peers[pidx];
            if ((pg->bkt_used + 1) * 2 >= pg->bkt_cap) pg_bkt_grow(pg);
            int mask = pg->bkt_cap - 1;
            int pos = (int)hash_bkt_key(lt, lport, d) & mask;
            int bidx = -1;
            while (pg->bkt_tab[pos].entry_idx >= 0) {
                if (pg->bkt_tab[pos].lt == lt && pg->bkt_tab[pos].port == lport && pg->bkt_tab[pos].d == d) {
                    bidx = pg->bkt_tab[pos].entry_idx;
                    break;
                }
                pos = (pos + 1) & mask;
            }
            if (bidx < 0) {
                if (bkt_len == bkt_cap) {
                    bkt_cap *= 2;
                    bkts = (EquivBucket*)realloc(bkts, (size_t)bkt_cap * sizeof(EquivBucket));
                }
                bidx = bkt_len++;
                bkts[bidx].peer_idx = pidx;
                bkts[bidx].port = lport;
                bkts[bidx].observed = lt;
                bkts[bidx].width = d;
                bkts[bidx].e_b = eb;
                bkts[bidx].f_b = fb;
                bkts[bidx].pkt_lo = plo;
                bkts[bidx].pkt_hi = phi;
                bkts[bidx].mem_off = 0;
                bkts[bidx].mem_cnt = 0;
                bkts[bidx].min_lid = actual_min_lid;

                pg->bkt_tab[pos].lt = lt;
                pg->bkt_tab[pos].port = lport;
                pg->bkt_tab[pos].d = d;
                pg->bkt_tab[pos].entry_idx = bidx;
                pg->bkt_used++;

                if (pg->count == pg->cap) {
                    pg->cap *= 2;
                    pg->entry_indices = (int*)realloc(pg->entry_indices, (size_t)pg->cap * sizeof(int));
                }
                pg->entry_indices[pg->count++] = bidx;
            } else {
                if (actual_min_lid < bkts[bidx].min_lid) bkts[bidx].min_lid = actual_min_lid;
            }

            if (mem_len + n_dec > mem_cap) {
                while (mem_len + n_dec > mem_cap) mem_cap *= 2;
                members = (RawBktMember*)realloc(members, (size_t)mem_cap * sizeof(RawBktMember));
            }
            for (int k = 0; k < n_dec; ++k) {
                members[mem_len].lid = decoded_ids[k];
                members[mem_len].sid = sid;
                members[mem_len].bkt_idx = bidx;
                mem_len++;
            }
        }
        free(bkt_heap);
        p_sqlite3_reset(bst);
    } else {
        sqlite3_stmt *lst = ap ? ws->st_logs_peer : ws->st_logs_host;
        p_sqlite3_reset(lst);
        p_sqlite3_bind_text(lst, 1, ah, ah_len, SQLITE_STATIC);
        p_sqlite3_bind_int64(lst, 2, l_lo);
        p_sqlite3_bind_int64(lst, 3, l_hi);
        if (ap) {
            p_sqlite3_bind_text(lst, 4, ap, ap_len, SQLITE_STATIC);
            p_sqlite3_bind_int64(lst, 5, ep_bound);
        } else {
            p_sqlite3_bind_int64(lst, 4, ep_bound);
        }
        while (p_sqlite3_step(lst) == SQLITE_ROW) {
            i64 lid = p_sqlite3_column_int64(lst, 0);
            i64 lt  = p_sqlite3_column_int64(lst, 1);
            int lp_null = (p_sqlite3_column_type(lst, 2) == SQLITE_NULL);
            const char *lp = lp_null ? NULL : (const char*)p_sqlite3_column_text(lst, 2);
            int lp_len = lp_null ? 0 : p_sqlite3_column_bytes(lst, 2);
            int lport = (p_sqlite3_column_type(lst, 3) == SQLITE_NULL) ? -1 : p_sqlite3_column_int(lst, 3);
            int sid = p_sqlite3_column_int(lst, 4);

            if (lp_len == 0) continue;
            if (has_net_port && lport != -1 && (i64)lport != net_port) continue;
            if (sid >= ws->src_cap || (sid >= 0 && !ws->src_names[sid])) {
                free(src_d);
                refresh_sources_cache(ws);
                map_source_widths(ws, 1, has_uncert_dict, n_uncert, uncert_names, uncert_vals, &src_d, &src_cap);
            }
            i64 d = has_uncert_dict ? ((sid >= 0 && sid < src_cap) ? src_d[sid] : -1) : 0;
            if (d < 0) continue;
            if ((i128)lt + (i128)d < al) continue;

            i128 eb = (i128)lt > al ? (i128)lt : al;
            i128 fb = ((i128)lt + (i128)d) < au ? ((i128)lt + (i128)d) : au;
            if (eb > fb) continue;
            i128 plo = eb - (i128)window;
            i128 phi = fb + (i128)slack;

            int pidx = -1;
            for (int k = 0; k < pg_len; ++k) {
                if (peers[k].peer_len == lp_len && memcmp(peers[k].peer, lp, (size_t)lp_len) == 0) {
                    pidx = k; break;
                }
            }
            if (pidx < 0) {
                if (pg_len == pg_cap) {
                    pg_cap *= 2;
                    peers = (PeerGroup*)realloc(peers, (size_t)pg_cap * sizeof(PeerGroup));
                    peer_lo = (i128*)realloc(peer_lo, (size_t)pg_cap * sizeof(i128));
                    peer_hi = (i128*)realloc(peer_hi, (size_t)pg_cap * sizeof(i128));
                }
                pidx = pg_len++;
                peers[pidx].peer = column_text_copy(lst, 2, &peers[pidx].peer_len);
                peers[pidx].cap = 16;
                peers[pidx].count = 0;
                peers[pidx].entry_indices = (int*)malloc(16 * sizeof(int));
                pg_bkt_init(&peers[pidx]);
                peer_lo[pidx] = plo;
                peer_hi[pidx] = phi;
            } else {
                if (plo < peer_lo[pidx]) peer_lo[pidx] = plo;
                if (phi > peer_hi[pidx]) peer_hi[pidx] = phi;
            }

            PeerGroup *pg = &peers[pidx];
            if ((pg->bkt_used + 1) * 2 >= pg->bkt_cap) pg_bkt_grow(pg);
            int mask = pg->bkt_cap - 1;
            int pos = (int)hash_bkt_key(lt, lport, d) & mask;
            int bidx = -1;
            while (pg->bkt_tab[pos].entry_idx >= 0) {
                if (pg->bkt_tab[pos].lt == lt && pg->bkt_tab[pos].port == lport && pg->bkt_tab[pos].d == d) {
                    bidx = pg->bkt_tab[pos].entry_idx;
                    break;
                }
                pos = (pos + 1) & mask;
            }
            if (bidx < 0) {
                if (bkt_len == bkt_cap) {
                    bkt_cap *= 2;
                    bkts = (EquivBucket*)realloc(bkts, (size_t)bkt_cap * sizeof(EquivBucket));
                }
                bidx = bkt_len++;
                bkts[bidx].peer_idx = pidx;
                bkts[bidx].port = lport;
                bkts[bidx].observed = lt;
                bkts[bidx].width = d;
                bkts[bidx].e_b = eb;
                bkts[bidx].f_b = fb;
                bkts[bidx].pkt_lo = plo;
                bkts[bidx].pkt_hi = phi;
                bkts[bidx].mem_off = 0;
                bkts[bidx].mem_cnt = 0;
                bkts[bidx].min_lid = lid;

                pg->bkt_tab[pos].lt = lt;
                pg->bkt_tab[pos].port = lport;
                pg->bkt_tab[pos].d = d;
                pg->bkt_tab[pos].entry_idx = bidx;
                pg->bkt_used++;

                if (pg->count == pg->cap) {
                    pg->cap *= 2;
                    pg->entry_indices = (int*)realloc(pg->entry_indices, (size_t)pg->cap * sizeof(int));
                }
                pg->entry_indices[pg->count++] = bidx;
            } else {
                if (lid < bkts[bidx].min_lid) bkts[bidx].min_lid = lid;
            }

            if (mem_len == mem_cap) {
                mem_cap *= 2;
                members = (RawBktMember*)realloc(members, (size_t)mem_cap * sizeof(RawBktMember));
            }
            members[mem_len].lid = lid;
            members[mem_len].sid = sid;
            members[mem_len].bkt_idx = bidx;
            mem_len++;
        }
        p_sqlite3_reset(lst);
    }
    free(src_d);

    /* Group members contiguously by bucket and sort each bucket's members by lid */
    if (mem_len > 0) {
        qsort(members, (size_t)mem_len, sizeof(RawBktMember), cmp_bkt_member);
        int i = 0;
        while (i < mem_len) {
            int bidx = members[i].bkt_idx;
            int start = i;
            while (i < mem_len && members[i].bkt_idx == bidx) i++;
            bkts[bidx].mem_off = start;
            bkts[bidx].mem_cnt = i - start;
        }
    }
    /* Sort each peer's bucket list by (observed, min_lid) for canonical projection order */
    g_sort_bkts = bkts;
    g_sort_bkt_ctx_valid = 1;
    for (int p = 0; p < pg_len; ++p) {
        if (peers[p].count > 1) {
            qsort(peers[p].entry_indices, (size_t)peers[p].count, sizeof(int), cmp_bkt_idx_order);
        }
    }
    g_sort_bkt_ctx_valid = 0;
    res->n_buckets = bkt_len;

    i128 nl = policy_is_left ? al : (al - (i128)window);
    i128 nu = policy_is_left ? au : (au + (i128)slack);

    /* Export bucket metadata for factorize_only */
    if (factorize_only && bkt_len > 0) {
        res->bkt_obs = (i64*)malloc((size_t)bkt_len * sizeof(i64));
        res->bkt_log_offs = (i64*)malloc((size_t)bkt_len * sizeof(i64));
        res->bkt_log_cnts = (i64*)malloc((size_t)bkt_len * sizeof(i64));
        res->n_bkt_logs = mem_len;
        res->bkt_log_lids = (i64*)malloc((size_t)(mem_len > 0 ? mem_len : 1) * sizeof(i64));
        for (int i = 0; i < mem_len; ++i) res->bkt_log_lids[i] = members[i].lid;
        for (int b = 0; b < bkt_len; ++b) {
            res->bkt_obs[b] = bkts[b].observed;
            res->bkt_log_offs[b] = bkts[b].mem_off;
            res->bkt_log_cnts[b] = bkts[b].mem_cnt;
        }
    }

    int use_dir = (ws->st_directory != NULL);
    sqlite3_stmt *bst = use_dir ? ws->st_directory : ws->st_blocks;

    /* Candidate streams (materialized) or factorized units */
    int sc_cap = factorize_only ? 0 : 256, sc_len = 0;
    StreamCand *scands = factorize_only ? NULL : (StreamCand*)malloc((size_t)sc_cap * sizeof(StreamCand));

    int u_cap = factorize_only ? 128 : 0, u_len = 0;
    i64 *u_kinds = factorize_only ? (i64*)malloc((size_t)u_cap * sizeof(i64)) : NULL;
    i64 *u_ids   = factorize_only ? (i64*)malloc((size_t)u_cap * sizeof(i64)) : NULL;
    i64 *u_cnts  = factorize_only ? (i64*)malloc((size_t)u_cap * sizeof(i64)) : NULL;
    i64 *u_boffs = factorize_only ? (i64*)malloc((size_t)u_cap * sizeof(i64)) : NULL;
    i64 *u_bcnts = factorize_only ? (i64*)malloc((size_t)u_cap * sizeof(i64)) : NULL;
    int ub_cap = factorize_only ? 256 : 0, ub_len = 0;
    i64 *u_bkts  = factorize_only ? (i64*)malloc((size_t)ub_cap * sizeof(i64)) : NULL;

    #define PUSH_UNIT(_kind, _id, _cnt, _bptr, _bcnt) do { \
        if (u_len == u_cap) { \
            u_cap *= 2; \
            u_kinds = (i64*)realloc(u_kinds, (size_t)u_cap * sizeof(i64)); \
            u_ids   = (i64*)realloc(u_ids, (size_t)u_cap * sizeof(i64)); \
            u_cnts  = (i64*)realloc(u_cnts, (size_t)u_cap * sizeof(i64)); \
            u_boffs = (i64*)realloc(u_boffs, (size_t)u_cap * sizeof(i64)); \
            u_bcnts = (i64*)realloc(u_bcnts, (size_t)u_cap * sizeof(i64)); \
        } \
        while (ub_len + (_bcnt) > ub_cap) { \
            ub_cap *= 2; \
            u_bkts = (i64*)realloc(u_bkts, (size_t)ub_cap * sizeof(i64)); \
        } \
        u_kinds[u_len] = (_kind); \
        u_ids[u_len]   = (_id); \
        u_cnts[u_len]  = (_cnt); \
        u_boffs[u_len] = ub_len; \
        u_bcnts[u_len] = (_bcnt); \
        for (int _k = 0; _k < (_bcnt); ++_k) u_bkts[ub_len++] = (_bptr)[_k]; \
        u_len++; \
    } while (0)

    /* Build list of peers to scan */
    typedef struct {
        const char *peer;
        int peer_len;
        int pidx; /* >=0 if has eligible logs, -1 if log-less peer in left policy */
        i64 q_lo;
        i64 q_hi;
    } ScanPeer;

    int sp_cap = pg_len + 16, sp_len = 0;
    ScanPeer *scan_peers = (ScanPeer*)malloc((size_t)sp_cap * sizeof(ScanPeer));
    char **extra_peers = NULL;
    int n_extra_peers = 0, cap_extra_peers = 0;

    if (!policy_is_left) {
        for (int p = 0; p < pg_len; ++p) {
            if (peer_lo[p] > (i128)I64_MAX_VAL || peer_hi[p] < (i128)I64_MIN_VAL) continue;
            scan_peers[sp_len].peer = peers[p].peer;
            scan_peers[sp_len].peer_len = peers[p].peer_len;
            scan_peers[sp_len].pidx = p;
            scan_peers[sp_len].q_lo = clamp_i64(peer_lo[p]);
            scan_peers[sp_len].q_hi = clamp_i64(peer_hi[p]);
            sp_len++;
        }
    } else if (ap != NULL) {
        if (nl <= (i128)I64_MAX_VAL && nu >= (i128)I64_MIN_VAL) {
            int pidx = -1;
            for (int p = 0; p < pg_len; ++p) {
                if (peers[p].peer_len == ap_len && memcmp(peers[p].peer, ap, (size_t)ap_len) == 0) {
                    pidx = p; break;
                }
            }
            scan_peers[sp_len].peer = ap;
            scan_peers[sp_len].peer_len = ap_len;
            scan_peers[sp_len].pidx = pidx;
            scan_peers[sp_len].q_lo = clamp_i64(nl);
            scan_peers[sp_len].q_hi = clamp_i64(nu);
            sp_len++;
        }
    } else if (nl <= (i128)I64_MAX_VAL && nu >= (i128)I64_MIN_VAL && ws->st_distinct_peers) {
        p_sqlite3_reset(ws->st_distinct_peers);
        p_sqlite3_bind_text(ws->st_distinct_peers, 1, ah, ah_len, SQLITE_STATIC);
        p_sqlite3_bind_int64(ws->st_distinct_peers, 2, ep_bound);
        while (p_sqlite3_step(ws->st_distinct_peers) == SQLITE_ROW) {
            int dlen = 0;
            char *dp = column_text_copy(ws->st_distinct_peers, 0, &dlen);
            if (!dp) continue;
            int pidx = -1;
            for (int p = 0; p < pg_len; ++p) {
                if (peers[p].peer_len == dlen && memcmp(peers[p].peer, dp, (size_t)dlen) == 0) {
                    pidx = p; break;
                }
            }
            if (n_extra_peers == cap_extra_peers) {
                cap_extra_peers = cap_extra_peers ? cap_extra_peers * 2 : 16;
                extra_peers = (char**)realloc(extra_peers, (size_t)cap_extra_peers * sizeof(char*));
            }
            extra_peers[n_extra_peers++] = dp;
            if (sp_len == sp_cap) {
                sp_cap *= 2;
                scan_peers = (ScanPeer*)realloc(scan_peers, (size_t)sp_cap * sizeof(ScanPeer));
            }
            scan_peers[sp_len].peer = dp;
            scan_peers[sp_len].peer_len = dlen;
            scan_peers[sp_len].pidx = pidx;
            scan_peers[sp_len].q_lo = clamp_i64(nl);
            scan_peers[sp_len].q_hi = clamp_i64(nu);
            sp_len++;
        }
        p_sqlite3_reset(ws->st_distinct_peers);
    }

    i64 *cov_bkts_scratch = (i64*)malloc((size_t)(bkt_len > 0 ? bkt_len : 1) * sizeof(i64));
    i64 times_buf[256];

    for (int s = 0; s < sp_len; ++s) {
        ScanPeer *sp = &scan_peers[s];
        i64 spans_buf[64];
        int n_spans = 0;
        p_sqlite3_reset(ws->st_spans);
        p_sqlite3_bind_text(ws->st_spans, 1, ah, ah_len, SQLITE_STATIC);
        p_sqlite3_bind_text(ws->st_spans, 2, sp->peer, sp->peer_len, SQLITE_STATIC);
        p_sqlite3_bind_int64(ws->st_spans, 3, ep_bound);
        while (p_sqlite3_step(ws->st_spans) == SQLITE_ROW && n_spans < 64) {
            spans_buf[n_spans++] = p_sqlite3_column_int64(ws->st_spans, 0);
        }
        p_sqlite3_reset(ws->st_spans);
        if (n_spans == 0) continue;

        int bcap = 32, blen = 0;
        BlockCand *bc = (BlockCand*)malloc((size_t)bcap * sizeof(BlockCand));
        for (int k = 0; k < n_spans; ++k) {
            i64 span_val = spans_buf[k];
            i64 lo_start = clamp_i64((i128)sp->q_lo - (i128)span_val);
            p_sqlite3_reset(bst);
            p_sqlite3_bind_text(bst, 1, ah, ah_len, SQLITE_STATIC);
            p_sqlite3_bind_text(bst, 2, sp->peer, sp->peer_len, SQLITE_STATIC);
            p_sqlite3_bind_int64(bst, 3, span_val);
            p_sqlite3_bind_int64(bst, 4, lo_start);
            p_sqlite3_bind_int64(bst, 5, sp->q_hi);
            p_sqlite3_bind_int64(bst, 6, sp->q_lo);
            p_sqlite3_bind_int64(bst, 7, ep_bound);
            while (p_sqlite3_step(bst) == SQLITE_ROW) {
                if (blen == bcap) {
                    bcap *= 2;
                    bc = (BlockCand*)realloc(bc, (size_t)bcap * sizeof(BlockCand));
                }
                bc[blen].gid = p_sqlite3_column_int64(bst, 0);
                bc[blen].lo  = p_sqlite3_column_int64(bst, 1);
                bc[blen].hi  = p_sqlite3_column_int64(bst, 2);
                if (use_dir) {
                    bc[blen].slot_count  = p_sqlite3_column_int(bst, 3);
                    bc[blen].id_base     = p_sqlite3_column_int64(bst, 4);
                    bc[blen].mixed_ports = (p_sqlite3_column_type(bst, 5) == SQLITE_NULL);
                    bc[blen].same_port   = p_sqlite3_column_int(bst, 5);
                    bc[blen].id_width    = p_sqlite3_column_int(bst, 6);
                } else {
                    bc[blen].slot_count = 0;
                    bc[blen].mixed_ports = 1;
                }
                blen++;
            }
            p_sqlite3_reset(bst);
        }
        if (blen == 0) {
            free(bc);
            continue;
        }
        qsort(bc, (size_t)blen, sizeof(BlockCand), cmp_block_cand);
        int u = 0;
        for (int i = 0; i < blen; ++i) {
            if (i == 0 || bc[i].gid != bc[i-1].gid) bc[u++] = bc[i];
        }
        blen = u;

        for (int b = 0; b < blen; ++b) {
            BlockCand *blk = &bc[b];
            res->block_visits++;
            i128 blo = (i128)blk->lo;
            i128 bhi = (i128)blk->hi;

            if (use_dir && !blk->mixed_ports && blk->slot_count > 0 && blk->slot_count <= 256) {
                if (has_net_port && (i64)blk->same_port != net_port) {
                    res->certified_blocks++;
                    continue;
                }
                if (bhi < nl || blo > nu) {
                    res->certified_blocks++;
                    continue;
                }
                int n_ov = 0, all_uniform = 1;
                i64 bkt_edges_per_pkt = 0;
                if (sp->pidx >= 0) {
                    PeerGroup *pg = &peers[sp->pidx];
                    for (int i = 0; i < pg->count; ++i) {
                        int bidx = pg->entry_indices[i];
                        EquivBucket *eb = &bkts[bidx];
                        if (eb->port != -1 && eb->port != blk->same_port) continue;
                        if (bhi < eb->pkt_lo || blo > eb->pkt_hi) continue;
                        if (blo >= eb->pkt_lo && bhi <= eb->pkt_hi) {
                            cov_bkts_scratch[n_ov++] = bidx;
                            bkt_edges_per_pkt += eb->mem_cnt;
                        } else {
                            all_uniform = 0;
                            n_ov++;
                            break;
                        }
                    }
                }
                /* Gap-certified under inner policy: skips nav + exact in BOTH materialized & factorized! */
                if (!policy_is_left && n_ov == 0) {
                    res->certified_blocks++;
                    continue;
                }
                /* Set-certified positive/left block in factorize_only mode: skips nav + exact! */
                if (factorize_only && all_uniform && (!policy_is_left || (blo >= nl && bhi <= nu))) {
                    res->certified_blocks++;
                    if (!policy_is_left && n_ov == 0) continue;
                    res->total_streams += blk->slot_count;
                    res->total_edges   += (i64)blk->slot_count * bkt_edges_per_pkt;
                    PUSH_UNIT(1, blk->gid, blk->slot_count, cov_bkts_scratch, n_ov);
                    continue;
                }
            }

            /* Uncertified block (or materialized stream time required): decode nav + exact */
            p_sqlite3_reset(ws->st_nav);
            p_sqlite3_bind_int64(ws->st_nav, 1, blk->gid);
            if (p_sqlite3_step(ws->st_nav) != SQLITE_ROW) {
                p_sqlite3_reset(ws->st_nav);
                continue;
            }
            int nbytes = p_sqlite3_column_bytes(ws->st_nav, 0);
            int nslots = nbytes / 22;
            uint8_t *nav_copy = ((size_t)nbytes <= sizeof(ws->nav_scratch))
                ? ws->nav_scratch
                : (uint8_t*)malloc((size_t)(nbytes > 0 ? nbytes : 1));
            if (nbytes > 0) memcpy(nav_copy, p_sqlite3_column_blob(ws->st_nav, 0), (size_t)nbytes);
            p_sqlite3_reset(ws->st_nav);

            p_sqlite3_reset(ws->st_exact);
            p_sqlite3_bind_int64(ws->st_exact, 1, blk->gid);
            if (p_sqlite3_step(ws->st_exact) == SQLITE_ROW) {
                const uint8_t *tblob = (const uint8_t*)p_sqlite3_column_blob(ws->st_exact, 0);
                int tlen = p_sqlite3_column_bytes(ws->st_exact, 0);
                res->exact_blocks++;
                i64 *tarr = (nslots <= 256) ? times_buf : (i64*)malloc((size_t)nslots * sizeof(i64));
                if (decode_times_c(tblob, tlen, blk->lo, blk->hi, nslots, ws->time_codec, tarr) == 0) {
                    for (int i = 0; i < nslots; ++i) {
                        i64 pt = tarr[i];
                        if ((i128)pt < nl || (i128)pt > nu) continue;
                        const uint8_t *sl = nav_copy + i * 22;
                        i64 nid; int32_t rport;
                        memcpy(&nid, sl, 8);
                        memcpy(&rport, sl + 8, 4);
                        if (has_net_port && (i64)rport != net_port) continue;

                        if (factorize_only) {
                            int n_m = 0;
                            i64 e_cnt = 0;
                            if (sp->pidx >= 0) {
                                PeerGroup *pg = &peers[sp->pidx];
                                for (int j = 0; j < pg->count; ++j) {
                                    int bidx = pg->entry_indices[j];
                                    EquivBucket *eb = &bkts[bidx];
                                    if (eb->port != -1 && eb->port != rport) continue;
                                    if ((i128)pt >= eb->pkt_lo && (i128)pt <= eb->pkt_hi) {
                                        cov_bkts_scratch[n_m++] = bidx;
                                        e_cnt += eb->mem_cnt;
                                    }
                                }
                            }
                            if (n_m > 0 || policy_is_left) {
                                res->total_streams++;
                                res->total_edges += e_cnt;
                                PUSH_UNIT(0, nid, 1, cov_bkts_scratch, n_m);
                            }
                        } else {
                            if (sc_len == sc_cap) {
                                sc_cap *= 2;
                                scands = (StreamCand*)realloc(scands, (size_t)sc_cap * sizeof(StreamCand));
                            }
                            scands[sc_len].nid = nid;
                            scands[sc_len].pkt_t = pt;
                            scands[sc_len].dist = abs_diff_u64(pt, at);
                            scands[sc_len].peer_idx = sp->pidx;
                            scands[sc_len].port = rport;
                            sc_len++;
                        }
                    }
                }
                if (tarr != times_buf) free(tarr);
            }
            p_sqlite3_reset(ws->st_exact);
            if (nav_copy != ws->nav_scratch) free(nav_copy);
        }
        free(bc);
    }

    /* Left lookup with unbound root_peer: also check NULL-peer blocks */
    if (policy_is_left && ap == NULL && nl <= (i128)I64_MAX_VAL && nu >= (i128)I64_MIN_VAL && ws->st_null_peer_blocks) {
        p_sqlite3_reset(ws->st_null_peer_blocks);
        p_sqlite3_bind_text(ws->st_null_peer_blocks, 1, ah, ah_len, SQLITE_STATIC);
        p_sqlite3_bind_int64(ws->st_null_peer_blocks, 2, clamp_i64(nl));
        p_sqlite3_bind_int64(ws->st_null_peer_blocks, 3, clamp_i64(nu));
        p_sqlite3_bind_int64(ws->st_null_peer_blocks, 4, ep_bound);
        int nb_cap = 16, nb_len = 0;
        BlockCand *nbc = (BlockCand*)malloc((size_t)nb_cap * sizeof(BlockCand));
        while (p_sqlite3_step(ws->st_null_peer_blocks) == SQLITE_ROW) {
            if (nb_len == nb_cap) {
                nb_cap *= 2;
                nbc = (BlockCand*)realloc(nbc, (size_t)nb_cap * sizeof(BlockCand));
            }
            nbc[nb_len].gid = p_sqlite3_column_int64(ws->st_null_peer_blocks, 0);
            nbc[nb_len].lo  = p_sqlite3_column_int64(ws->st_null_peer_blocks, 1);
            nbc[nb_len].hi  = p_sqlite3_column_int64(ws->st_null_peer_blocks, 2);
            nb_len++;
        }
        p_sqlite3_reset(ws->st_null_peer_blocks);
        for (int b = 0; b < nb_len; ++b) {
            res->block_visits++;
            p_sqlite3_reset(ws->st_nav);
            p_sqlite3_bind_int64(ws->st_nav, 1, nbc[b].gid);
            if (p_sqlite3_step(ws->st_nav) != SQLITE_ROW) {
                p_sqlite3_reset(ws->st_nav);
                continue;
            }
            int nbytes = p_sqlite3_column_bytes(ws->st_nav, 0);
            int nslots = nbytes / 22;
            uint8_t *nav_copy = ((size_t)nbytes <= sizeof(ws->nav_scratch))
                ? ws->nav_scratch
                : (uint8_t*)malloc((size_t)(nbytes > 0 ? nbytes : 1));
            if (nbytes > 0) memcpy(nav_copy, p_sqlite3_column_blob(ws->st_nav, 0), (size_t)nbytes);
            p_sqlite3_reset(ws->st_nav);

            p_sqlite3_reset(ws->st_exact);
            p_sqlite3_bind_int64(ws->st_exact, 1, nbc[b].gid);
            if (p_sqlite3_step(ws->st_exact) == SQLITE_ROW) {
                const uint8_t *tblob = (const uint8_t*)p_sqlite3_column_blob(ws->st_exact, 0);
                int tlen = p_sqlite3_column_bytes(ws->st_exact, 0);
                res->exact_blocks++;
                i64 *tarr = (nslots <= 256) ? times_buf : (i64*)malloc((size_t)nslots * sizeof(i64));
                if (decode_times_c(tblob, tlen, nbc[b].lo, nbc[b].hi, nslots, ws->time_codec, tarr) == 0) {
                    for (int i = 0; i < nslots; ++i) {
                        i64 pt = tarr[i];
                        if ((i128)pt < nl || (i128)pt > nu) continue;
                        const uint8_t *sl = nav_copy + i * 22;
                        i64 nid; int32_t rport;
                        memcpy(&nid, sl, 8);
                        memcpy(&rport, sl + 8, 4);
                        if (has_net_port && (i64)rport != net_port) continue;
                        if (factorize_only) {
                            res->total_streams++;
                            PUSH_UNIT(0, nid, 1, cov_bkts_scratch, 0);
                        } else {
                            if (sc_len == sc_cap) {
                                sc_cap *= 2;
                                scands = (StreamCand*)realloc(scands, (size_t)sc_cap * sizeof(StreamCand));
                            }
                            scands[sc_len].nid = nid;
                            scands[sc_len].pkt_t = pt;
                            scands[sc_len].dist = abs_diff_u64(pt, at);
                            scands[sc_len].peer_idx = -1;
                            scands[sc_len].port = rport;
                            sc_len++;
                        }
                    }
                }
                if (tarr != times_buf) free(tarr);
            }
            p_sqlite3_reset(ws->st_exact);
            if (nav_copy != ws->nav_scratch) free(nav_copy);
        }
        free(nbc);
    }
    #undef PUSH_UNIT

    if (factorize_only) {
        res->n_cert_units = u_len;
        res->unit_kinds = u_kinds;
        res->unit_ids = u_ids;
        res->unit_counts = u_cnts;
        res->unit_bkt_offs = u_boffs;
        res->unit_bkt_cnts = u_bcnts;
        res->n_unit_bkts = ub_len;
        res->unit_bkts = u_bkts;
    } else if (sc_len > 0) {
        qsort(scands, (size_t)sc_len, sizeof(StreamCand), cmp_stream_cand);

        int out_s_cap = sc_len, out_s_len = 0;
        res->stream_nids  = (i64*)malloc((size_t)out_s_cap * sizeof(i64));
        res->stream_times = (i64*)malloc((size_t)out_s_cap * sizeof(i64));
        res->stream_offs  = (i64*)malloc((size_t)out_s_cap * sizeof(i64));
        res->stream_cnts  = (i64*)malloc((size_t)out_s_cap * sizeof(i64));

        i64 par_cap = 256, par_len = 0;
        res->par_lids = (i64*)malloc((size_t)par_cap * sizeof(i64));
        res->par_sids = (i64*)malloc((size_t)par_cap * sizeof(i64));
        res->par_obs  = (i64*)malloc((size_t)par_cap * sizeof(i64));
        res->par_los  = (i64*)malloc((size_t)par_cap * sizeof(i64));
        res->par_his  = (i64*)malloc((size_t)par_cap * sizeof(i64));

        int mp_cap = 128;
        MatParent *mp_buf = (MatParent*)malloc((size_t)mp_cap * sizeof(MatParent));

        for (int i = 0; i < sc_len; ++i) {
            StreamCand *sc = &scands[i];
            i128 low = al > ((i128)sc->pkt_t - (i128)slack) ? al : ((i128)sc->pkt_t - (i128)slack);
            i128 high = au < ((i128)sc->pkt_t + (i128)window) ? au : ((i128)sc->pkt_t + (i128)window);
            int mp_len = 0;
            if (low <= high && sc->peer_idx >= 0) {
                PeerGroup *pg = &peers[sc->peer_idx];
                for (int j = 0; j < pg->count; ++j) {
                    int bidx = pg->entry_indices[j];
                    EquivBucket *eb = &bkts[bidx];
                    if (eb->port != -1 && eb->port != sc->port) continue;
                    if ((i128)sc->pkt_t < eb->pkt_lo || (i128)sc->pkt_t > eb->pkt_hi) continue;
                    i128 plo = low > (i128)eb->observed ? low : (i128)eb->observed;
                    i128 phi = high < ((i128)eb->observed + (i128)eb->width) ? high : ((i128)eb->observed + (i128)eb->width);
                    if (plo > phi) continue;
                    i64 clo = clamp_i64(plo);
                    i64 chi = clamp_i64(phi);
                    if (mp_len + eb->mem_cnt > mp_cap) {
                        while (mp_len + eb->mem_cnt > mp_cap) mp_cap *= 2;
                        mp_buf = (MatParent*)realloc(mp_buf, (size_t)mp_cap * sizeof(MatParent));
                    }
                    for (int m = 0; m < eb->mem_cnt; ++m) {
                        RawBktMember *rm = &members[eb->mem_off + m];
                        mp_buf[mp_len].lid = rm->lid;
                        mp_buf[mp_len].sid = rm->sid;
                        mp_buf[mp_len].obs = eb->observed;
                        mp_buf[mp_len].lo  = clo;
                        mp_buf[mp_len].hi  = chi;
                        mp_len++;
                    }
                }
                if (mp_len > 1) {
                    qsort(mp_buf, (size_t)mp_len, sizeof(MatParent), cmp_mat_parent);
                }
            }
            if (mp_len > 0 || policy_is_left) {
                if (max_materialized_edges > 0 && par_len + mp_len > max_materialized_edges) {
                    res->status = 3;
                    break;
                }
                if (par_len + mp_len > par_cap) {
                    while (par_len + mp_len > par_cap) par_cap *= 2;
                    res->par_lids = (i64*)realloc(res->par_lids, (size_t)par_cap * sizeof(i64));
                    res->par_sids = (i64*)realloc(res->par_sids, (size_t)par_cap * sizeof(i64));
                    res->par_obs  = (i64*)realloc(res->par_obs, (size_t)par_cap * sizeof(i64));
                    res->par_los  = (i64*)realloc(res->par_los, (size_t)par_cap * sizeof(i64));
                    res->par_his  = (i64*)realloc(res->par_his, (size_t)par_cap * sizeof(i64));
                }
                res->stream_nids[out_s_len]  = sc->nid;
                res->stream_times[out_s_len] = sc->pkt_t;
                res->stream_offs[out_s_len]  = par_len;
                res->stream_cnts[out_s_len]  = mp_len;
                out_s_len++;
                for (int m = 0; m < mp_len; ++m) {
                    res->par_lids[par_len] = mp_buf[m].lid;
                    res->par_sids[par_len] = mp_buf[m].sid;
                    res->par_obs[par_len]  = mp_buf[m].obs;
                    res->par_los[par_len]  = mp_buf[m].lo;
                    res->par_his[par_len]  = mp_buf[m].hi;
                    par_len++;
                }
            }
        }
        free(mp_buf);
        res->n_streams = out_s_len;
        res->total_streams = out_s_len;
        res->n_parents = par_len;
        res->total_edges = par_len;
    }

    p_sqlite3_reset(ws->st_rollback);
    p_sqlite3_step(ws->st_rollback);
    p_sqlite3_reset(ws->st_rollback);

    free(scands);
    free(cov_bkts_scratch);
    for (int i = 0; i < n_extra_peers; ++i) free(extra_peers[i]);
    free(extra_peers);
    free(scan_peers);
    free(members);
    free(bkts);
    for (int p = 0; p < pg_len; ++p) {
        free(peers[p].peer);
        free(peers[p].entry_indices);
        free(peers[p].bkt_tab);
    }
    free(peers);
    free(peer_lo);
    free(peer_hi);
    free(ah);
    free(ap);

    return res;
}

/* ==================== R8: Factorized Parent-Set Output Footprint & Streaming Consumer ==================== */
typedef struct {
    int status;
    i64 total_streams;
    i64 total_edges;
    i64 n_buckets;
    i64 n_bkt_logs;
    i64 n_cert_units;
    i64 n_unit_bkts;
    i64 factorized_ram_bytes;
    i64 explicit_pair_bytes;
    double cert_ms;
    double degree_agg_ms;
    i64 unpacked_sample_edges;
    double unpack_sample_ms;
    u64 unpack_checksum;
} WFactorizedMetrics;

static inline double monotonic_ms_c(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec / 1e6;
}

int wstore_factorized_ps_metrics(
    WStore *ws,
    i64 aid,
    int n_uncert,
    const char **uncert_names,
    const i64 *uncert_vals,
    int has_uncert_dict,
    i64 window,
    i64 slack,
    i64 unpack_edge_cap,
    WFactorizedMetrics *out
) {
    if (!ws || !out) return -1;
    memset(out, 0, sizeof(WFactorizedMetrics));

    double t0 = monotonic_ms_c();
    WParentSetResult *r = wstore_query_parent_sets(
        ws, aid, 0, 0, n_uncert, uncert_names, uncert_vals, has_uncert_dict,
        window, slack, 0, 0, 0, 1, 0
    );
    double t1 = monotonic_ms_c();
    if (!r) {
        out->status = -1;
        return -1;
    }
    if (r->status != 0) {
        out->status = r->status;
        wpset_free(r);
        return r->status;
    }
    out->status = 0;
    out->cert_ms = t1 - t0;
    out->total_streams = r->total_streams;
    out->total_edges = r->total_edges;
    out->n_buckets = r->n_buckets;
    out->n_bkt_logs = r->n_bkt_logs;
    out->n_cert_units = r->n_cert_units;
    out->n_unit_bkts = r->n_unit_bkts;
    out->explicit_pair_bytes = r->total_edges * 16; /* (stream_id:8, parent_id:8) */

    /* Base factorized arrays: units (5 x i64), unit_bkts (i64), buckets (3 x i64), bkt_log_lids (i64) */
    i64 ram_bytes = (i64)sizeof(WParentSetResult)
                  + r->n_cert_units * 5 * 8
                  + r->n_unit_bkts * 8
                  + r->n_buckets * 3 * 8
                  + r->n_bkt_logs * 8;

    /* 1. Downstream factorized aggregation: exact per-parent edge degree across all edges */
    double td0 = monotonic_ms_c();
    i64 *bkt_deg = (i64*)calloc((size_t)(r->n_buckets > 0 ? r->n_buckets : 1), sizeof(i64));
    for (i64 u = 0; u < r->n_cert_units; ++u) {
        i64 cnt = r->unit_counts[u];
        i64 boff = r->unit_bkt_offs[u];
        i64 bcnt = r->unit_bkt_cnts[u];
        for (i64 k = 0; k < bcnt; ++k) {
            bkt_deg[r->unit_bkts[boff + k]] += cnt;
        }
    }
    u64 deg_acc = 0;
    for (i64 b = 0; b < r->n_buckets; ++b) {
        i64 d = bkt_deg[b];
        if (d == 0) continue;
        i64 loff = r->bkt_log_offs[b];
        i64 lcnt = r->bkt_log_cnts[b];
        for (i64 m = 0; m < lcnt; ++m) {
            deg_acc ^= ((u64)r->bkt_log_lids[loff + m] * 0x9e3779b97f4a7c15ULL) + (u64)d;
        }
    }
    free(bkt_deg);
    double td1 = monotonic_ms_c();
    out->degree_agg_ms = td1 - td0;

    /* 2. Streaming explicit-edge unpacker (reconstructing stream IDs from block headers) */
    sqlite3_stmt *st_bmeta = NULL;
    p_sqlite3_prepare_v2(ws->db,
        "SELECT dir_n, dir_base, dir_width, dir_ids, nav FROM blocks WHERE g=?1",
        -1, &st_bmeta, NULL);

    /* Also account for any non-contiguous dir_ids bytes needed for stream-ID reconstruction */
    if (st_bmeta) {
        p_sqlite3_reset(ws->st_begin);
        p_sqlite3_step(ws->st_begin);
        p_sqlite3_reset(ws->st_begin);
        for (i64 u = 0; u < r->n_cert_units; ++u) {
            if (r->unit_kinds[u] == 1) {
                p_sqlite3_reset(st_bmeta);
                p_sqlite3_bind_int64(st_bmeta, 1, r->unit_ids[u]);
                if (p_sqlite3_step(st_bmeta) == SQLITE_ROW) {
                    int idbytes = (p_sqlite3_column_type(st_bmeta, 3) == SQLITE_NULL)
                        ? 0 : p_sqlite3_column_bytes(st_bmeta, 3);
                    ram_bytes += 16 + idbytes; /* (dir_base:8, dir_n/width:8) + inline deltas */
                }
                p_sqlite3_reset(st_bmeta);
            }
        }
        p_sqlite3_reset(ws->st_rollback);
        p_sqlite3_step(ws->st_rollback);
        p_sqlite3_reset(ws->st_rollback);
    }
    out->factorized_ram_bytes = ram_bytes;

    if (unpack_edge_cap > 0 && st_bmeta) {
        double tu0 = monotonic_ms_c();
        p_sqlite3_reset(ws->st_begin);
        p_sqlite3_step(ws->st_begin);
        p_sqlite3_reset(ws->st_begin);

        i64 unpacked = 0;
        u64 acc = deg_acc;
        i64 sids_buf[256];
        for (i64 u = 0; u < r->n_cert_units && unpacked < unpack_edge_cap; ++u) {
            int n_s = 0;
            if (r->unit_kinds[u] == 0) {
                sids_buf[0] = r->unit_ids[u];
                n_s = 1;
            } else {
                p_sqlite3_reset(st_bmeta);
                p_sqlite3_bind_int64(st_bmeta, 1, r->unit_ids[u]);
                if (p_sqlite3_step(st_bmeta) == SQLITE_ROW) {
                    int dn = p_sqlite3_column_int(st_bmeta, 0);
                    if (dn > 0 && dn <= 256 && p_sqlite3_column_type(st_bmeta, 1) != SQLITE_NULL) {
                        i64 dbase = p_sqlite3_column_int64(st_bmeta, 1);
                        int dw = p_sqlite3_column_int(st_bmeta, 2);
                        if (dw == 0 || p_sqlite3_column_type(st_bmeta, 3) == SQLITE_NULL) {
                            for (int i = 0; i < dn; ++i) sids_buf[i] = dbase + i;
                            n_s = dn;
                        } else {
                            const uint8_t *dbuf = (const uint8_t*)p_sqlite3_column_blob(st_bmeta, 3);
                            int dlen = p_sqlite3_column_bytes(st_bmeta, 3);
                            if (dbuf && dlen >= dn * dw) {
                                for (int i = 0; i < dn; ++i) {
                                    u64 off = 0;
                                    for (int b = 0; b < dw; ++b) off |= ((u64)dbuf[i * dw + b]) << (8 * b);
                                    sids_buf[i] = (i64)((u64)dbase + off);
                                }
                                n_s = dn;
                            }
                        }
                    } else {
                        const uint8_t *nv = (const uint8_t*)p_sqlite3_column_blob(st_bmeta, 4);
                        int nvlen = p_sqlite3_column_bytes(st_bmeta, 4);
                        int nsl = nvlen / 22;
                        if (nv && nsl > 0 && nsl <= 256) {
                            for (int i = 0; i < nsl; ++i) memcpy(&sids_buf[i], nv + i * 22, 8);
                            n_s = nsl;
                        }
                    }
                }
                p_sqlite3_reset(st_bmeta);
            }
            i64 boff = r->unit_bkt_offs[u];
            i64 bcnt = r->unit_bkt_cnts[u];
            for (int si = 0; si < n_s && unpacked < unpack_edge_cap; ++si) {
                u64 sn = (u64)sids_buf[si] * 0x9e3779b97f4a7c15ULL;
                for (i64 k = 0; k < bcnt && unpacked < unpack_edge_cap; ++k) {
                    i64 bidx = r->unit_bkts[boff + k];
                    i64 loff = r->bkt_log_offs[bidx];
                    i64 lcnt = r->bkt_log_cnts[bidx];
                    const i64 *lptr = r->bkt_log_lids + loff;
                    i64 rem = unpack_edge_cap - unpacked;
                    i64 take = lcnt < rem ? lcnt : rem;
                    for (i64 m = 0; m < take; ++m) {
                        acc ^= sn + (u64)lptr[m];
                    }
                    unpacked += take;
                }
            }
        }
        p_sqlite3_reset(ws->st_rollback);
        p_sqlite3_step(ws->st_rollback);
        p_sqlite3_reset(ws->st_rollback);
        double tu1 = monotonic_ms_c();
        out->unpacked_sample_edges = unpacked;
        out->unpack_sample_ms = tu1 - tu0;
        out->unpack_checksum = acc;
    }
    if (st_bmeta) p_sqlite3_finalize(st_bmeta);
    wpset_free(r);
    return 0;
}

/* ==================== R8: Contract C4 Native Kernel (3 Modes + P<Q General Windows) ==================== */
typedef struct {
    int status;              /* 0=OK, 1=KeyError, 2=EpochDropped */
    i64 pinned_epoch;
    int weak_survives;
    int strong_survives;
    double max_strong_budget_us;
    int has_max_strong;
    int max_strong_attained;
    double max_weak_budget_us;
    int has_max_weak;
    int max_weak_attained;
    i64 candidate_blocks;
    i64 visited_blocks;
    i64 certified_blocks;
    i64 decoded_blocks;
    i64 decoded_timestamps;
    i64 metadata_bytes;
    i64 log_units;
} WC4Result;

void wc4_free(WC4Result *r) {
    free(r);
}

typedef struct {
    double lo;
    double hi;
    int lo_open;
} C4SurvInt;

static int cmp_c4_surv(const void *a, const void *b) {
    const C4SurvInt *sa = (const C4SurvInt*)a;
    const C4SurvInt *sb = (const C4SurvInt*)b;
    if (sa->lo < sb->lo) return -1;
    if (sa->lo > sb->lo) return 1;
    /* Closed (0) precedes open (1) at equal left endpoint */
    return sa->lo_open - sb->lo_open;
}

typedef struct {
    i64 s_l;
    int port;
    i64 w_us;
    int left_open;
} C4LogBkt;

static int cmp_c4_logbkt(const void *a, const void *b) {
    const C4LogBkt *la = (const C4LogBkt*)a;
    const C4LogBkt *lb = (const C4LogBkt*)b;
    if (la->s_l != lb->s_l) return (la->s_l > lb->s_l) - (la->s_l < lb->s_l);
    if (la->port != lb->port) return (la->port > lb->port) - (la->port < lb->port);
    if (la->w_us != lb->w_us) return (la->w_us > lb->w_us) - (la->w_us < lb->w_us);
    return la->left_open - lb->left_open;
}

typedef struct {
    i64 nt;
    int port;
} C4PktObs;

static int cmp_c4_pktobs(const void *a, const void *b) {
    const C4PktObs *pa = (const C4PktObs*)a;
    const C4PktObs *pb = (const C4PktObs*)b;
    if (pa->port != pb->port) return (pa->port > pb->port) - (pa->port < pb->port);
    return (pa->nt > pb->nt) - (pa->nt < pb->nt);
}

typedef struct {
    int idx;
    i64 key1;
    i64 key2;
} C4BlkOrder;

static int cmp_c4_left_desc(const void *a, const void *b) {
    const C4BlkOrder *oa = (const C4BlkOrder*)a;
    const C4BlkOrder *ob = (const C4BlkOrder*)b;
    if (oa->key1 != ob->key1) return (ob->key1 > oa->key1) - (ob->key1 < oa->key1);
    return (ob->key2 > oa->key2) - (ob->key2 < oa->key2);
}

static int cmp_c4_right_asc(const void *a, const void *b) {
    const C4BlkOrder *oa = (const C4BlkOrder*)a;
    const C4BlkOrder *ob = (const C4BlkOrder*)b;
    if (oa->key1 != ob->key1) return (oa->key1 > ob->key1) - (oa->key1 < ob->key1);
    return (oa->key2 > ob->key2) - (oa->key2 < ob->key2);
}

typedef struct {
    char *peer;
    int peer_len;
    int bkt_cap;
    int bkt_len;
    C4LogBkt *bkts;
    int pkt_cached;
    int pkt_cap;
    int pkt_len;
    C4PktObs *pkts;
    int ports_cap;
    int ports_len;
    int *cached_ports;
} C4PeerCtx;

static inline i64 ceil_pos_double_i64(double x) {
    if (x <= 0.0) return 0;
    if (x >= (double)(1LL << 61)) return (1LL << 61);
    i64 k = (i64)x;
    return ((double)k < x) ? (k + 1) : k;
}

/*
 * c4_mode:
 *   0 = PACKET_SCAN (decode nav+exact of all candidate blocks; evaluate all packets)
 *   1 = BLOCK_SCAN  (decode nav+exact of all candidate blocks; reduce via Proposition 2(1) probes)
 *   2 = TWO_PROBE_DIR (Proposition 2(1)+(2): covering directory extremal skipping + early bound stop)
 */
WC4Result* wstore_query_c4(
    WStore *ws,
    i64 aid,
    int has_as_of,
    i64 as_of_epoch,
    int n_uncert,
    const char **uncert_names,
    const i64 *uncert_vals,
    int has_uncert_dict,
    double skew_budget_us,
    int domain_is_continuous,
    i64 w1,
    i64 d1,
    i64 w2,
    i64 d2,
    int compute_max_budget,
    int c4_mode,
    int use_buckets
) {
    WC4Result *res = (WC4Result*)calloc(1, sizeof(WC4Result));
    if (!ws) {
        res->status = -1;
        return res;
    }

    p_sqlite3_reset(ws->st_begin);
    p_sqlite3_step(ws->st_begin);
    p_sqlite3_reset(ws->st_begin);

    if (has_as_of && ws->st_retention) {
        p_sqlite3_reset(ws->st_retention);
        if (p_sqlite3_step(ws->st_retention) == SQLITE_ROW) {
            i64 min_ret = p_sqlite3_column_int64(ws->st_retention, 0);
            if (as_of_epoch < min_ret) {
                p_sqlite3_reset(ws->st_retention);
                p_sqlite3_reset(ws->st_rollback);
                p_sqlite3_step(ws->st_rollback);
                p_sqlite3_reset(ws->st_rollback);
                res->status = 2;
                return res;
            }
        }
        p_sqlite3_reset(ws->st_retention);
    }

    p_sqlite3_reset(ws->st_root);
    p_sqlite3_bind_int64(ws->st_root, 1, aid);
    if (p_sqlite3_step(ws->st_root) != SQLITE_ROW) {
        p_sqlite3_reset(ws->st_root);
        p_sqlite3_reset(ws->st_rollback);
        p_sqlite3_step(ws->st_rollback);
        p_sqlite3_reset(ws->st_rollback);
        res->status = 1;
        return res;
    }
    i64 at = p_sqlite3_column_int64(ws->st_root, 0);
    int ah_len = 0, ap_len = 0;
    char *ah = column_text_copy(ws->st_root, 1, &ah_len);
    char *ap = column_text_copy(ws->st_root, 2, &ap_len);
    i64 born = p_sqlite3_column_int64(ws->st_root, 3);
    i64 head = p_sqlite3_column_int64(ws->st_root, 4);
    p_sqlite3_reset(ws->st_root);

    i64 ep_bound = has_as_of ? (as_of_epoch < head ? as_of_epoch : head) : head;
    if (born > ep_bound) {
        free(ah); free(ap);
        p_sqlite3_reset(ws->st_rollback);
        p_sqlite3_step(ws->st_rollback);
        p_sqlite3_reset(ws->st_rollback);
        res->status = 1;
        return res;
    }
    res->pinned_epoch = ep_bound;
    if (ah_len == 0) {
        free(ah); free(ap);
        p_sqlite3_reset(ws->st_rollback);
        p_sqlite3_step(ws->st_rollback);
        p_sqlite3_reset(ws->st_rollback);
        return res;
    }

    int src_cap = 0;
    i64 *src_d = NULL;
    map_source_widths(ws, 1, has_uncert_dict, n_uncert, uncert_names, uncert_vals, &src_d, &src_cap);
    i64 max_w = 0;
    if (has_uncert_dict) {
        for (int i = 0; i < n_uncert; ++i) {
            i64 d = uncert_vals[i];
            if (d < 0) continue;
            i64 w_us = (domain_is_continuous && d > 0) ? (d + 1) : d;
            if (w_us > max_w) max_w = w_us;
        }
    }

    i128 L_a = (i128)at - (i128)w1;
    i128 U_a = (i128)at + (i128)d1;
    i128 P_piv = L_a + (i128)d2;
    i128 Q_piv = U_a - (i128)w2;
    i128 R_cut = (P_piv >= Q_piv) ? (P_piv + 1) : Q_piv;
    int has_interior_band = (P_piv + 1 < Q_piv);
    i128 pkt_lo_128 = L_a - (i128)w2;
    i128 pkt_hi_128 = U_a + (i128)d2;

    if (pkt_lo_128 > (i128)I64_MAX_VAL || pkt_hi_128 < (i128)I64_MIN_VAL) {
        free(src_d); free(ah); free(ap);
        p_sqlite3_reset(ws->st_rollback);
        p_sqlite3_step(ws->st_rollback);
        p_sqlite3_reset(ws->st_rollback);
        return res;
    }
    i64 pkt_lo = clamp_i64(pkt_lo_128);
    i64 pkt_hi = clamp_i64(pkt_hi_128);

    double B = skew_budget_us;
    i64 margin_lo = ceil_pos_double_i64(B) + 2;
    i64 margin_hi = ceil_pos_double_i64(B) + 2;

    int peer_cap = 16, peer_len = 0;
    C4PeerCtx *pctx = (C4PeerCtx*)calloc((size_t)peer_cap, sizeof(C4PeerCtx));

    int surv_cap = 256, surv_len = 0;
    C4SurvInt *survs = (C4SurvInt*)malloc((size_t)surv_cap * sizeof(C4SurvInt));
    int mrg_cap = 256, mrg_len = 0;
    C4SurvInt *merged = (C4SurvInt*)malloc((size_t)mrg_cap * sizeof(C4SurvInt));

    double best_strong_b = -1.0;
    int best_strong_att = 0;
    int has_best_strong = 0;
    int has_zero_comp = 0;
    C4SurvInt zero_comp = {0.0, 0.0, 0};
    int fixed_strong_hit = 0;

    i64 times_buf[256];
    int can_use_bkt = (use_buckets && ws->has_log_buckets_v2 && (ap ? ws->st_lb_peer : ws->st_lb_host) != NULL);

    for (;;) {
        i64 l_lo = clamp_i64(L_a - (i128)max_w - (i128)margin_lo);
        i64 l_hi = clamp_i64(U_a + (i128)margin_hi);

        for (int p = 0; p < peer_len; ++p) pctx[p].bkt_len = 0;
        i64 pass_log_units = 0;

        if (can_use_bkt) {
            sqlite3_stmt *bst = ap ? ws->st_lb_peer : ws->st_lb_host;
            p_sqlite3_reset(bst);
            p_sqlite3_bind_text(bst, 1, ah, ah_len, SQLITE_STATIC);
            p_sqlite3_bind_int64(bst, 2, l_lo);
            p_sqlite3_bind_int64(bst, 3, l_hi);
            if (ap) {
                p_sqlite3_bind_text(bst, 4, ap, ap_len, SQLITE_STATIC);
                p_sqlite3_bind_int64(bst, 5, ep_bound);
            } else {
                p_sqlite3_bind_int64(bst, 4, ep_bound);
            }
            while (p_sqlite3_step(bst) == SQLITE_ROW) {
                i64 lt;
                int lp_null, lp_len, lport, sid;
                const char *lp;
                if (ap) {
                    lt = p_sqlite3_column_int64(bst, 0);
                    lp_null = 0; lp = ap; lp_len = ap_len;
                    lport = p_sqlite3_column_int(bst, 1);
                    sid = p_sqlite3_column_int(bst, 2);
                } else {
                    lt = p_sqlite3_column_int64(bst, 0);
                    lp_null = p_sqlite3_column_int(bst, 1);
                    lp = lp_null ? NULL : (const char*)p_sqlite3_column_text(bst, 2);
                    lp_len = lp_null ? 0 : p_sqlite3_column_bytes(bst, 2);
                    lport = p_sqlite3_column_int(bst, 3);
                    sid = p_sqlite3_column_int(bst, 4);
                }
                if (lp_null || lp_len == 0) continue;
                if (sid >= ws->src_cap || (sid >= 0 && !ws->src_names[sid])) {
                    free(src_d);
                    refresh_sources_cache(ws);
                    map_source_widths(ws, 1, has_uncert_dict, n_uncert, uncert_names, uncert_vals, &src_d, &src_cap);
                }
                i64 d = has_uncert_dict ? ((sid >= 0 && sid < src_cap) ? src_d[sid] : -1) : 0;
                if (d < 0) continue;
                int lo_op = (domain_is_continuous && d > 0) ? 1 : 0;
                i64 w_us = lo_op ? (d + 1) : d;
                pass_log_units++;

                int pidx = -1;
                for (int k = 0; k < peer_len; ++k) {
                    if (pctx[k].peer_len == lp_len && memcmp(pctx[k].peer, lp, (size_t)lp_len) == 0) {
                        pidx = k; break;
                    }
                }
                if (pidx < 0) {
                    if (peer_len == peer_cap) {
                        int old = peer_cap;
                        peer_cap *= 2;
                        pctx = (C4PeerCtx*)realloc(pctx, (size_t)peer_cap * sizeof(C4PeerCtx));
                        memset(pctx + old, 0, (size_t)(peer_cap - old) * sizeof(C4PeerCtx));
                    }
                    pidx = peer_len++;
                    pctx[pidx].peer = (char*)malloc((size_t)lp_len + 1);
                    memcpy(pctx[pidx].peer, lp, (size_t)lp_len);
                    pctx[pidx].peer[lp_len] = '\0';
                    pctx[pidx].peer_len = lp_len;
                    pctx[pidx].bkt_cap = 32;
                    pctx[pidx].bkts = (C4LogBkt*)malloc(32 * sizeof(C4LogBkt));
                }
                C4PeerCtx *pc = &pctx[pidx];
                if (pc->bkt_len == pc->bkt_cap) {
                    pc->bkt_cap *= 2;
                    pc->bkts = (C4LogBkt*)realloc(pc->bkts, (size_t)pc->bkt_cap * sizeof(C4LogBkt));
                }
                pc->bkts[pc->bkt_len].s_l = lt;
                pc->bkts[pc->bkt_len].port = lport;
                pc->bkts[pc->bkt_len].w_us = w_us;
                pc->bkts[pc->bkt_len].left_open = lo_op;
                pc->bkt_len++;
            }
            p_sqlite3_reset(bst);
        } else {
            sqlite3_stmt *lst = ap ? ws->st_logs_peer : ws->st_logs_host;
            p_sqlite3_reset(lst);
            p_sqlite3_bind_text(lst, 1, ah, ah_len, SQLITE_STATIC);
            p_sqlite3_bind_int64(lst, 2, l_lo);
            p_sqlite3_bind_int64(lst, 3, l_hi);
            if (ap) {
                p_sqlite3_bind_text(lst, 4, ap, ap_len, SQLITE_STATIC);
                p_sqlite3_bind_int64(lst, 5, ep_bound);
            } else {
                p_sqlite3_bind_int64(lst, 4, ep_bound);
            }
            while (p_sqlite3_step(lst) == SQLITE_ROW) {
                i64 lt = p_sqlite3_column_int64(lst, 1);
                if (p_sqlite3_column_type(lst, 2) == SQLITE_NULL) continue;
                const char *lp = (const char*)p_sqlite3_column_text(lst, 2);
                int lp_len = p_sqlite3_column_bytes(lst, 2);
                if (!lp || lp_len == 0) continue;
                int lport = (p_sqlite3_column_type(lst, 3) == SQLITE_NULL) ? -1 : p_sqlite3_column_int(lst, 3);
                int sid = p_sqlite3_column_int(lst, 4);
                if (sid >= ws->src_cap || (sid >= 0 && !ws->src_names[sid])) {
                    free(src_d);
                    refresh_sources_cache(ws);
                    map_source_widths(ws, 1, has_uncert_dict, n_uncert, uncert_names, uncert_vals, &src_d, &src_cap);
                }
                i64 d = has_uncert_dict ? ((sid >= 0 && sid < src_cap) ? src_d[sid] : -1) : 0;
                if (d < 0) continue;
                int lo_op = (domain_is_continuous && d > 0) ? 1 : 0;
                i64 w_us = lo_op ? (d + 1) : d;
                pass_log_units++;

                int pidx = -1;
                for (int k = 0; k < peer_len; ++k) {
                    if (pctx[k].peer_len == lp_len && memcmp(pctx[k].peer, lp, (size_t)lp_len) == 0) {
                        pidx = k; break;
                    }
                }
                if (pidx < 0) {
                    if (peer_len == peer_cap) {
                        int old = peer_cap;
                        peer_cap *= 2;
                        pctx = (C4PeerCtx*)realloc(pctx, (size_t)peer_cap * sizeof(C4PeerCtx));
                        memset(pctx + old, 0, (size_t)(peer_cap - old) * sizeof(C4PeerCtx));
                    }
                    pidx = peer_len++;
                    pctx[pidx].peer = (char*)malloc((size_t)lp_len + 1);
                    memcpy(pctx[pidx].peer, lp, (size_t)lp_len);
                    pctx[pidx].peer[lp_len] = '\0';
                    pctx[pidx].peer_len = lp_len;
                    pctx[pidx].bkt_cap = 32;
                    pctx[pidx].bkts = (C4LogBkt*)malloc(32 * sizeof(C4LogBkt));
                }
                C4PeerCtx *pc = &pctx[pidx];
                if (pc->bkt_len == pc->bkt_cap) {
                    pc->bkt_cap *= 2;
                    pc->bkts = (C4LogBkt*)realloc(pc->bkts, (size_t)pc->bkt_cap * sizeof(C4LogBkt));
                }
                pc->bkts[pc->bkt_len].s_l = lt;
                pc->bkts[pc->bkt_len].port = lport;
                pc->bkts[pc->bkt_len].w_us = w_us;
                pc->bkts[pc->bkt_len].left_open = lo_op;
                pc->bkt_len++;
            }
            p_sqlite3_reset(lst);
        }
        res->log_units = pass_log_units;

        surv_len = 0;
        has_best_strong = 0;
        best_strong_b = -1.0;
        best_strong_att = 0;
        fixed_strong_hit = 0;

        for (int p = 0; p < peer_len; ++p) {
            C4PeerCtx *pc = &pctx[p];
            if (pc->bkt_len == 0) continue;

            /* Deduplicate (s_l, port, w_us, left_open) buckets */
            qsort(pc->bkts, (size_t)pc->bkt_len, sizeof(C4LogBkt), cmp_c4_logbkt);
            int ub = 0;
            for (int i = 0; i < pc->bkt_len; ++i) {
                if (i == 0 || cmp_c4_logbkt(&pc->bkts[i], &pc->bkts[i - 1]) != 0) {
                    pc->bkts[ub++] = pc->bkts[i];
                }
            }
            pc->bkt_len = ub;

            /* Collect distinct needed ports for this peer */
            int n_need = 0;
            int need_stack[64];
            int *need_ports = need_stack;
            int need_cap = 64;
            int need_wild = 0;
            for (int i = 0; i < pc->bkt_len; ++i) {
                int pt = pc->bkts[i].port;
                if (pt == -1) need_wild = 1;
                int found = 0;
                for (int j = 0; j < n_need; ++j) {
                    if (need_ports[j] == pt) { found = 1; break; }
                }
                if (!found) {
                    if (n_need == need_cap) {
                        int *np = (int*)malloc((size_t)(need_cap * 2) * sizeof(int));
                        memcpy(np, need_ports, (size_t)need_cap * sizeof(int));
                        if (need_ports != need_stack) free(need_ports);
                        need_ports = np;
                        need_cap *= 2;
                    }
                    need_ports[n_need++] = pt;
                }
            }

            /* Check whether packet observations for all needed_ports are already cached */
            int all_ports_cached = pc->pkt_cached;
            if (all_ports_cached && c4_mode != 0) {
                for (int i = 0; i < n_need; ++i) {
                    int pt = need_ports[i], ok = 0;
                    for (int j = 0; j < pc->ports_len; ++j) {
                        if (pc->cached_ports[j] == pt) { ok = 1; break; }
                    }
                    if (!ok) { all_ports_cached = 0; break; }
                }
            }

            if (!all_ports_cached) {
                /* Union needed_ports with any previously cached ports */
                for (int j = 0; j < pc->ports_len; ++j) {
                    int pt = pc->cached_ports[j], found = 0;
                    if (pt == -1) need_wild = 1;
                    for (int i = 0; i < n_need; ++i) {
                        if (need_ports[i] == pt) { found = 1; break; }
                    }
                    if (!found) {
                        if (n_need == need_cap) {
                            int *np = (int*)malloc((size_t)(need_cap * 2) * sizeof(int));
                            memcpy(np, need_ports, (size_t)need_cap * sizeof(int));
                            if (need_ports != need_stack) free(need_ports);
                            need_ports = np;
                            need_cap *= 2;
                        }
                        need_ports[n_need++] = pt;
                    }
                }
                free(pc->cached_ports);
                pc->cached_ports = (int*)malloc((size_t)(n_need > 0 ? n_need : 1) * sizeof(int));
                memcpy(pc->cached_ports, need_ports, (size_t)n_need * sizeof(int));
                pc->ports_len = n_need;
                pc->pkt_cached = 1;
                if (!pc->pkts) {
                    pc->pkt_cap = 64;
                    pc->pkts = (C4PktObs*)malloc(64 * sizeof(C4PktObs));
                }
                pc->pkt_len = 0;

                /* Enumerate candidate blocks for (ah, pc->peer) in [pkt_lo, pkt_hi] */
                i64 spans_buf[128];
                int n_spans = 0;
                p_sqlite3_reset(ws->st_spans);
                p_sqlite3_bind_text(ws->st_spans, 1, ah, ah_len, SQLITE_STATIC);
                p_sqlite3_bind_text(ws->st_spans, 2, pc->peer, pc->peer_len, SQLITE_STATIC);
                p_sqlite3_bind_int64(ws->st_spans, 3, ep_bound);
                while (p_sqlite3_step(ws->st_spans) == SQLITE_ROW && n_spans < 128) {
                    spans_buf[n_spans++] = p_sqlite3_column_int64(ws->st_spans, 0);
                }
                p_sqlite3_reset(ws->st_spans);

                int use_dir = (c4_mode == 2 && ws->st_directory != NULL);
                sqlite3_stmt *bst_blk = use_dir ? ws->st_directory : ws->st_blocks;
                int bcap = 32, blen = 0;
                BlockCand *bc = (BlockCand*)malloc((size_t)bcap * sizeof(BlockCand));
                for (int k = 0; k < n_spans; ++k) {
                    i64 sp = spans_buf[k];
                    i64 lo_start = clamp_i64((i128)pkt_lo - (i128)sp);
                    p_sqlite3_reset(bst_blk);
                    p_sqlite3_bind_text(bst_blk, 1, ah, ah_len, SQLITE_STATIC);
                    p_sqlite3_bind_text(bst_blk, 2, pc->peer, pc->peer_len, SQLITE_STATIC);
                    p_sqlite3_bind_int64(bst_blk, 3, sp);
                    p_sqlite3_bind_int64(bst_blk, 4, lo_start);
                    p_sqlite3_bind_int64(bst_blk, 5, pkt_hi);
                    p_sqlite3_bind_int64(bst_blk, 6, pkt_lo);
                    p_sqlite3_bind_int64(bst_blk, 7, ep_bound);
                    while (p_sqlite3_step(bst_blk) == SQLITE_ROW) {
                        if (blen == bcap) {
                            bcap *= 2;
                            bc = (BlockCand*)realloc(bc, (size_t)bcap * sizeof(BlockCand));
                        }
                        bc[blen].gid = p_sqlite3_column_int64(bst_blk, 0);
                        bc[blen].lo  = p_sqlite3_column_int64(bst_blk, 1);
                        bc[blen].hi  = p_sqlite3_column_int64(bst_blk, 2);
                        if (use_dir) {
                            bc[blen].slot_count  = p_sqlite3_column_int(bst_blk, 3);
                            bc[blen].mixed_ports = (p_sqlite3_column_type(bst_blk, 5) == SQLITE_NULL);
                            bc[blen].same_port   = p_sqlite3_column_int(bst_blk, 5);
                            res->metadata_bytes += 28; /* (g, lo, hi, dir_port) from index leaf */
                        } else {
                            bc[blen].slot_count = 0;
                            bc[blen].mixed_ports = 1;
                            res->metadata_bytes += 24; /* (g, lo, hi) from blocks_starts */
                        }
                        blen++;
                    }
                    p_sqlite3_reset(bst_blk);
                }
                if (blen > 0) {
                    qsort(bc, (size_t)blen, sizeof(BlockCand), cmp_block_cand);
                    int u = 0;
                    for (int i = 0; i < blen; ++i) {
                        if (i == 0 || bc[i].gid != bc[i - 1].gid) bc[u++] = bc[i];
                    }
                    blen = u;
                }
                res->candidate_blocks += blen;

                if (c4_mode == 0) {
                    /* Mode 0: Full candidate Packet-Scan */
                    for (int b = 0; b < blen; ++b) {
                        res->visited_blocks++;
                        p_sqlite3_reset(ws->st_nav);
                        p_sqlite3_bind_int64(ws->st_nav, 1, bc[b].gid);
                        if (p_sqlite3_step(ws->st_nav) != SQLITE_ROW) {
                            p_sqlite3_reset(ws->st_nav);
                            continue;
                        }
                        int nbytes = p_sqlite3_column_bytes(ws->st_nav, 0);
                        int nslots = nbytes / 22;
                        uint8_t *nav_copy = ((size_t)nbytes <= sizeof(ws->nav_scratch))
                            ? ws->nav_scratch : (uint8_t*)malloc((size_t)(nbytes > 0 ? nbytes : 1));
                        if (nbytes > 0) memcpy(nav_copy, p_sqlite3_column_blob(ws->st_nav, 0), (size_t)nbytes);
                        p_sqlite3_reset(ws->st_nav);

                        p_sqlite3_reset(ws->st_exact);
                        p_sqlite3_bind_int64(ws->st_exact, 1, bc[b].gid);
                        if (p_sqlite3_step(ws->st_exact) == SQLITE_ROW) {
                            const uint8_t *tblob = (const uint8_t*)p_sqlite3_column_blob(ws->st_exact, 0);
                            int tlen = p_sqlite3_column_bytes(ws->st_exact, 0);
                            res->decoded_blocks++;
                            res->decoded_timestamps += nslots;
                            res->metadata_bytes += nbytes + tlen;
                            i64 *tarr = (nslots <= 256) ? times_buf : (i64*)malloc((size_t)nslots * sizeof(i64));
                            if (decode_times_c(tblob, tlen, bc[b].lo, bc[b].hi, nslots, ws->time_codec, tarr) == 0) {
                                for (int i = 0; i < nslots; ++i) {
                                    i64 nt = tarr[i];
                                    if ((i128)nt < pkt_lo_128 || (i128)nt > pkt_hi_128) continue;
                                    int32_t rport;
                                    memcpy(&rport, nav_copy + i * 22 + 8, 4);
                                    if (pc->pkt_len == pc->pkt_cap) {
                                        pc->pkt_cap *= 2;
                                        pc->pkts = (C4PktObs*)realloc(pc->pkts, (size_t)pc->pkt_cap * sizeof(C4PktObs));
                                    }
                                    pc->pkts[pc->pkt_len].nt = nt;
                                    pc->pkts[pc->pkt_len].port = (int)rport;
                                    pc->pkt_len++;
                                }
                            }
                            if (tarr != times_buf) free(tarr);
                        }
                        p_sqlite3_reset(ws->st_exact);
                        if (nav_copy != ws->nav_scratch) free(nav_copy);
                    }
                } else {
                    /* Modes 1 & 2: Two-Probe extremal reduction (+ interior (P,Q) if P + 1 < Q) */
                    int *has_l = (int*)calloc((size_t)(n_need > 0 ? n_need : 1), sizeof(int));
                    int *has_r = (int*)calloc((size_t)(n_need > 0 ? n_need : 1), sizeof(int));
                    i64 *val_l = (i64*)calloc((size_t)(n_need > 0 ? n_need : 1), sizeof(i64));
                    i64 *val_r = (i64*)calloc((size_t)(n_need > 0 ? n_need : 1), sizeof(i64));

                    if (c4_mode == 1 || !use_dir) {
                        /* Mode 1: Block-Scan decodes every candidate block, reducing to extremal probes */
                        for (int b = 0; b < blen; ++b) {
                            res->visited_blocks++;
                            p_sqlite3_reset(ws->st_nav);
                            p_sqlite3_bind_int64(ws->st_nav, 1, bc[b].gid);
                            if (p_sqlite3_step(ws->st_nav) != SQLITE_ROW) {
                                p_sqlite3_reset(ws->st_nav);
                                continue;
                            }
                            int nbytes = p_sqlite3_column_bytes(ws->st_nav, 0);
                            int nslots = nbytes / 22;
                            uint8_t *nav_copy = ((size_t)nbytes <= sizeof(ws->nav_scratch))
                                ? ws->nav_scratch : (uint8_t*)malloc((size_t)(nbytes > 0 ? nbytes : 1));
                            if (nbytes > 0) memcpy(nav_copy, p_sqlite3_column_blob(ws->st_nav, 0), (size_t)nbytes);
                            p_sqlite3_reset(ws->st_nav);

                            p_sqlite3_reset(ws->st_exact);
                            p_sqlite3_bind_int64(ws->st_exact, 1, bc[b].gid);
                            if (p_sqlite3_step(ws->st_exact) == SQLITE_ROW) {
                                const uint8_t *tblob = (const uint8_t*)p_sqlite3_column_blob(ws->st_exact, 0);
                                int tlen = p_sqlite3_column_bytes(ws->st_exact, 0);
                                res->decoded_blocks++;
                                res->decoded_timestamps += nslots;
                                res->metadata_bytes += nbytes + tlen;
                                i64 *tarr = (nslots <= 256) ? times_buf : (i64*)malloc((size_t)nslots * sizeof(i64));
                                if (decode_times_c(tblob, tlen, bc[b].lo, bc[b].hi, nslots, ws->time_codec, tarr) == 0) {
                                    for (int i = 0; i < nslots; ++i) {
                                        i64 nt = tarr[i];
                                        if ((i128)nt < pkt_lo_128 || (i128)nt > pkt_hi_128) continue;
                                        int32_t rport;
                                        memcpy(&rport, nav_copy + i * 22 + 8, 4);
                                        if ((i128)nt <= P_piv) {
                                            for (int j = 0; j < n_need; ++j) {
                                                if (need_ports[j] == -1 || need_ports[j] == (int)rport) {
                                                    if (!has_l[j] || nt > val_l[j]) { has_l[j] = 1; val_l[j] = nt; }
                                                }
                                            }
                                        } else if ((i128)nt >= R_cut) {
                                            for (int j = 0; j < n_need; ++j) {
                                                if (need_ports[j] == -1 || need_ports[j] == (int)rport) {
                                                    if (!has_r[j] || nt < val_r[j]) { has_r[j] = 1; val_r[j] = nt; }
                                                }
                                            }
                                        } else {
                                            if (pc->pkt_len == pc->pkt_cap) {
                                                pc->pkt_cap *= 2;
                                                pc->pkts = (C4PktObs*)realloc(pc->pkts, (size_t)pc->pkt_cap * sizeof(C4PktObs));
                                            }
                                            pc->pkts[pc->pkt_len].nt = nt;
                                            pc->pkts[pc->pkt_len].port = (int)rport;
                                            pc->pkt_len++;
                                        }
                                    }
                                }
                                if (tarr != times_buf) free(tarr);
                            }
                            p_sqlite3_reset(ws->st_exact);
                            if (nav_copy != ws->nav_scratch) free(nav_copy);
                        }
                    } else {
                        /* Mode 2: Proposition 2 Two-Probe + Port-Homogeneous Directory Skipping */
                        uint8_t *blk_decoded = (uint8_t*)calloc((size_t)(blen > 0 ? blen : 1), 1);
                        uint8_t *blk_visited = (uint8_t*)calloc((size_t)(blen > 0 ? blen : 1), 1);

                        #define DECODE_C4_BLK(_bi) do { \
                            if (!blk_decoded[_bi]) { \
                                blk_decoded[_bi] = 1; \
                                p_sqlite3_reset(ws->st_nav); \
                                p_sqlite3_bind_int64(ws->st_nav, 1, bc[_bi].gid); \
                                if (p_sqlite3_step(ws->st_nav) == SQLITE_ROW) { \
                                    int _nb = p_sqlite3_column_bytes(ws->st_nav, 0); \
                                    int _ns = _nb / 22; \
                                    uint8_t *_nc = ((size_t)_nb <= sizeof(ws->nav_scratch)) \
                                        ? ws->nav_scratch : (uint8_t*)malloc((size_t)(_nb > 0 ? _nb : 1)); \
                                    if (_nb > 0) memcpy(_nc, p_sqlite3_column_blob(ws->st_nav, 0), (size_t)_nb); \
                                    p_sqlite3_reset(ws->st_nav); \
                                    p_sqlite3_reset(ws->st_exact); \
                                    p_sqlite3_bind_int64(ws->st_exact, 1, bc[_bi].gid); \
                                    if (p_sqlite3_step(ws->st_exact) == SQLITE_ROW) { \
                                        const uint8_t *_tb = (const uint8_t*)p_sqlite3_column_blob(ws->st_exact, 0); \
                                        int _tl = p_sqlite3_column_bytes(ws->st_exact, 0); \
                                        res->decoded_blocks++; \
                                        res->decoded_timestamps += _ns; \
                                        res->metadata_bytes += _nb + _tl; \
                                        i64 *_ta = (_ns <= 256) ? times_buf : (i64*)malloc((size_t)_ns * sizeof(i64)); \
                                        if (decode_times_c(_tb, _tl, bc[_bi].lo, bc[_bi].hi, _ns, ws->time_codec, _ta) == 0) { \
                                            for (int _i = 0; _i < _ns; ++_i) { \
                                                i64 _nt = _ta[_i]; \
                                                if ((i128)_nt < pkt_lo_128 || (i128)_nt > pkt_hi_128) continue; \
                                                int32_t _rp; memcpy(&_rp, _nc + _i * 22 + 8, 4); \
                                                if ((i128)_nt <= P_piv) { \
                                                    for (int _j = 0; _j < n_need; ++_j) { \
                                                        if (need_ports[_j] == -1 || need_ports[_j] == (int)_rp) { \
                                                            if (!has_l[_j] || _nt > val_l[_j]) { has_l[_j] = 1; val_l[_j] = _nt; } \
                                                        } \
                                                    } \
                                                } else if ((i128)_nt >= R_cut) { \
                                                    for (int _j = 0; _j < n_need; ++_j) { \
                                                        if (need_ports[_j] == -1 || need_ports[_j] == (int)_rp) { \
                                                            if (!has_r[_j] || _nt < val_r[_j]) { has_r[_j] = 1; val_r[_j] = _nt; } \
                                                        } \
                                                    } \
                                                } else { \
                                                    if (pc->pkt_len == pc->pkt_cap) { \
                                                        pc->pkt_cap *= 2; \
                                                        pc->pkts = (C4PktObs*)realloc(pc->pkts, (size_t)pc->pkt_cap * sizeof(C4PktObs)); \
                                                    } \
                                                    pc->pkts[pc->pkt_len].nt = _nt; \
                                                    pc->pkts[pc->pkt_len].port = (int)_rp; \
                                                    pc->pkt_len++; \
                                                } \
                                            } \
                                        } \
                                        if (_ta != times_buf) free(_ta); \
                                    } \
                                    p_sqlite3_reset(ws->st_exact); \
                                    if (_nc != ws->nav_scratch) free(_nc); \
                                } else { \
                                    p_sqlite3_reset(ws->st_nav); \
                                } \
                            } \
                        } while (0)

                        /* Step 1: When P + 1 < Q, decode only blocks overlapping interior (P, Q) */
                        if (has_interior_band) {
                            for (int b = 0; b < blen; ++b) {
                                if ((i128)bc[b].hi > P_piv && (i128)bc[b].lo < Q_piv) {
                                    if (!bc[b].mixed_ports && !need_wild) {
                                        int compat = 0;
                                        for (int j = 0; j < n_need; ++j) {
                                            if (need_ports[j] == bc[b].same_port) { compat = 1; break; }
                                        }
                                        if (!compat) continue;
                                    }
                                    blk_visited[b] = 1;
                                    DECODE_C4_BLK(b);
                                }
                            }
                        }

                        /* Step 2: Left probe (blocks with lo <= P_piv, ordered by min(hi, P_piv) DESC) */
                        C4BlkOrder *ord = (C4BlkOrder*)malloc((size_t)(blen > 0 ? blen : 1) * sizeof(C4BlkOrder));
                        int n_ord = 0;
                        for (int b = 0; b < blen; ++b) {
                            if ((i128)bc[b].lo <= P_piv) {
                                i64 ub_k = ((i128)bc[b].hi <= P_piv) ? bc[b].hi : clamp_i64(P_piv);
                                ord[n_ord].idx = b;
                                ord[n_ord].key1 = ub_k;
                                ord[n_ord].key2 = bc[b].lo;
                                n_ord++;
                            }
                        }
                        if (n_ord > 1) qsort(ord, (size_t)n_ord, sizeof(C4BlkOrder), cmp_c4_left_desc);
                        for (int oi = 0; oi < n_ord; ++oi) {
                            int b = ord[oi].idx;
                            i64 ub_k = ord[oi].key1;
                            int any_pend = 0;
                            for (int j = 0; j < n_need; ++j) {
                                if (!has_l[j] || val_l[j] < ub_k) { any_pend = 1; break; }
                            }
                            if (!any_pend) break;
                            if (!bc[b].mixed_ports) {
                                int bpt = bc[b].same_port;
                                int rel = 0;
                                for (int j = 0; j < n_need; ++j) {
                                    if ((need_ports[j] == -1 || need_ports[j] == bpt) && (!has_l[j] || val_l[j] < ub_k)) {
                                        rel = 1;
                                        break;
                                    }
                                }
                                if (!rel) continue;
                                blk_visited[b] = 1;
                                if ((i128)bc[b].hi <= P_piv) {
                                    for (int j = 0; j < n_need; ++j) {
                                        if (need_ports[j] == -1 || need_ports[j] == bpt) {
                                            if (!has_l[j] || bc[b].hi > val_l[j]) { has_l[j] = 1; val_l[j] = bc[b].hi; }
                                        }
                                    }
                                    continue;
                                }
                            } else {
                                blk_visited[b] = 1;
                            }
                            DECODE_C4_BLK(b);
                        }

                        /* Step 3: Right probe (blocks with hi >= R_cut, ordered by max(lo, R_cut) ASC) */
                        n_ord = 0;
                        for (int b = 0; b < blen; ++b) {
                            if ((i128)bc[b].hi >= R_cut) {
                                i64 lb_k = ((i128)bc[b].lo >= R_cut) ? bc[b].lo : clamp_i64(R_cut);
                                ord[n_ord].idx = b;
                                ord[n_ord].key1 = lb_k;
                                ord[n_ord].key2 = bc[b].hi;
                                n_ord++;
                            }
                        }
                        if (n_ord > 1) qsort(ord, (size_t)n_ord, sizeof(C4BlkOrder), cmp_c4_right_asc);
                        for (int oi = 0; oi < n_ord; ++oi) {
                            int b = ord[oi].idx;
                            i64 lb_k = ord[oi].key1;
                            int any_pend = 0;
                            for (int j = 0; j < n_need; ++j) {
                                if (!has_r[j] || val_r[j] > lb_k) { any_pend = 1; break; }
                            }
                            if (!any_pend) break;
                            if (!bc[b].mixed_ports) {
                                int bpt = bc[b].same_port;
                                int rel = 0;
                                for (int j = 0; j < n_need; ++j) {
                                    if ((need_ports[j] == -1 || need_ports[j] == bpt) && (!has_r[j] || val_r[j] > lb_k)) {
                                        rel = 1;
                                        break;
                                    }
                                }
                                if (!rel) continue;
                                blk_visited[b] = 1;
                                if ((i128)bc[b].lo >= R_cut) {
                                    for (int j = 0; j < n_need; ++j) {
                                        if (need_ports[j] == -1 || need_ports[j] == bpt) {
                                            if (!has_r[j] || bc[b].lo < val_r[j]) { has_r[j] = 1; val_r[j] = bc[b].lo; }
                                        }
                                    }
                                    continue;
                                }
                            } else {
                                blk_visited[b] = 1;
                            }
                            DECODE_C4_BLK(b);
                        }
                        #undef DECODE_C4_BLK

                        for (int b = 0; b < blen; ++b) {
                            if (blk_visited[b]) res->visited_blocks++;
                            if (!blk_decoded[b]) res->certified_blocks++;
                        }
                        free(ord);
                        free(blk_visited);
                        free(blk_decoded);
                    }

                    /* Emit up to 2 extremal probe observations per needed port */
                    for (int j = 0; j < n_need; ++j) {
                        if (has_l[j]) {
                            if (pc->pkt_len == pc->pkt_cap) {
                                pc->pkt_cap *= 2;
                                pc->pkts = (C4PktObs*)realloc(pc->pkts, (size_t)pc->pkt_cap * sizeof(C4PktObs));
                            }
                            pc->pkts[pc->pkt_len].nt = val_l[j];
                            pc->pkts[pc->pkt_len].port = need_ports[j];
                            pc->pkt_len++;
                        }
                        if (has_r[j]) {
                            if (pc->pkt_len == pc->pkt_cap) {
                                pc->pkt_cap *= 2;
                                pc->pkts = (C4PktObs*)realloc(pc->pkts, (size_t)pc->pkt_cap * sizeof(C4PktObs));
                            }
                            pc->pkts[pc->pkt_len].nt = val_r[j];
                            pc->pkts[pc->pkt_len].port = need_ports[j];
                            pc->pkt_len++;
                        }
                    }
                    free(has_l); free(has_r); free(val_l); free(val_r);
                }

                /* Deduplicate (port, nt) observations for fast binary-search / scan */
                if (pc->pkt_len > 1) {
                    qsort(pc->pkts, (size_t)pc->pkt_len, sizeof(C4PktObs), cmp_c4_pktobs);
                    int up = 0;
                    for (int i = 0; i < pc->pkt_len; ++i) {
                        if (i == 0 || cmp_c4_pktobs(&pc->pkts[i], &pc->pkts[i - 1]) != 0) {
                            pc->pkts[up++] = pc->pkts[i];
                        }
                    }
                    pc->pkt_len = up;
                }
                free(bc);
            }
            if (need_ports != need_stack) free(need_ports);

            if (pc->pkt_len == 0) continue;

            /* Evaluate log buckets against representative packet timestamps */
            for (int bi = 0; bi < pc->bkt_len; ++bi) {
                C4LogBkt *lb = &pc->bkts[bi];
                for (int pi = 0; pi < pc->pkt_len; ++pi) {
                    int ppt = pc->pkts[pi].port;
                    if (c4_mode == 0) {
                        /* Mode 0 stores raw packet ports; wildcard log (-1) matches any packet port */
                        if (lb->port != -1 && lb->port != ppt) continue;
                    } else {
                        /* Modes 1 & 2 store probe entries keyed by needed_port (-1 or exact port),
                           plus any raw interior (P,Q) packet ports */
                        if (ppt == -1) {
                            if (lb->port != -1) continue;
                        } else {
                            if (lb->port != -1 && lb->port != ppt) continue;
                        }
                    }
                    i64 nt = pc->pkts[pi].nt;
                    i128 u_b = L_a > ((i128)nt - (i128)d2) ? L_a : ((i128)nt - (i128)d2);
                    i128 v_b = U_a < ((i128)nt + (i128)w2) ? U_a : ((i128)nt + (i128)w2);
                    if (u_b > v_b) continue;
                    double d_lo = (double)(u_b - (i128)lb->s_l - (i128)lb->w_us);
                    double d_hi = (double)(v_b - (i128)lb->s_l);
                    if (d_lo > d_hi || (d_lo == d_hi && lb->left_open)) continue;

                    if (surv_len == surv_cap) {
                        surv_cap *= 2;
                        survs = (C4SurvInt*)realloc(survs, (size_t)surv_cap * sizeof(C4SurvInt));
                    }
                    survs[surv_len].lo = d_lo;
                    survs[surv_len].hi = d_hi;
                    survs[surv_len].lo_open = lb->left_open;
                    surv_len++;

                    int ok_neg_b = lb->left_open ? (-B > d_lo) : (-B >= d_lo);
                    if (ok_neg_b && B <= d_hi) fixed_strong_hit = 1;

                    int has_zero = (lb->left_open ? (0.0 > d_lo) : (0.0 >= d_lo)) && (0.0 <= d_hi);
                    if (has_zero) {
                        double cand_b = (-d_lo < d_hi) ? (-d_lo) : d_hi;
                        int cand_att = !(lb->left_open && (-d_lo <= d_hi));
                        if (!has_best_strong || cand_b > best_strong_b ||
                            (cand_b == best_strong_b && cand_att > best_strong_att)) {
                            has_best_strong = 1;
                            best_strong_b = cand_b;
                            best_strong_att = cand_att;
                        }
                    }
                }
            }
        }

        /* Merge survival intervals across all (log, packet) pairs */
        mrg_len = 0;
        if (surv_len > 0) {
            qsort(survs, (size_t)surv_len, sizeof(C4SurvInt), cmp_c4_surv);
            for (int i = 0; i < surv_len; ++i) {
                if (mrg_len == 0) {
                    if (mrg_len == mrg_cap) {
                        mrg_cap *= 2;
                        merged = (C4SurvInt*)realloc(merged, (size_t)mrg_cap * sizeof(C4SurvInt));
                    }
                    merged[mrg_len++] = survs[i];
                } else {
                    C4SurvInt *cur = &merged[mrg_len - 1];
                    /* Right endpoint of cur is always closed, so lo <= cur->hi forms a connected union */
                    if (survs[i].lo <= cur->hi) {
                        if (survs[i].hi > cur->hi) cur->hi = survs[i].hi;
                    } else {
                        if (mrg_len == mrg_cap) {
                            mrg_cap *= 2;
                            merged = (C4SurvInt*)realloc(merged, (size_t)mrg_cap * sizeof(C4SurvInt));
                        }
                        merged[mrg_len++] = survs[i];
                    }
                }
            }
        }

        has_zero_comp = 0;
        for (int i = 0; i < mrg_len; ++i) {
            int c0 = (merged[i].lo < 0.0 || (merged[i].lo == 0.0 && !merged[i].lo_open)) && (merged[i].hi >= 0.0);
            if (c0) {
                has_zero_comp = 1;
                zero_comp = merged[i];
                break;
            }
        }

        if (!compute_max_budget || !has_zero_comp) break;
        i64 req_lo = ceil_pos_double_i64(zero_comp.hi) + 2;
        i64 req_hi = ceil_pos_double_i64(-zero_comp.lo) + 2;
        int more_lo = (req_lo > margin_lo && l_lo > I64_MIN_VAL);
        int more_hi = (req_hi > margin_hi && l_hi < I64_MAX_VAL);
        if (!more_lo && !more_hi) break;
        if (more_lo) {
            i64 m1 = req_lo + 4, m2 = (margin_lo < (1LL << 60)) ? (margin_lo * 2) : (1LL << 61);
            margin_lo = m1 > m2 ? m1 : m2;
        }
        if (more_hi) {
            i64 m1 = req_hi + 4, m2 = (margin_hi < (1LL << 60)) ? (margin_hi * 2) : (1LL << 61);
            margin_hi = m1 > m2 ? m1 : m2;
        }
    }

    int weak_surv = 0;
    for (int i = 0; i < mrg_len; ++i) {
        int cov_m = merged[i].lo_open ? (-B > merged[i].lo) : (-B >= merged[i].lo);
        int cov_p = (B <= merged[i].hi);
        if (cov_m && cov_p) { weak_surv = 1; break; }
    }
    res->weak_survives = weak_surv;
    res->strong_survives = fixed_strong_hit;
    res->has_max_strong = has_best_strong;
    if (has_best_strong) {
        res->max_strong_budget_us = best_strong_b;
        res->max_strong_attained = best_strong_att;
    }
    res->has_max_weak = has_zero_comp;
    if (has_zero_comp) {
        double mw = (-zero_comp.lo < zero_comp.hi) ? (-zero_comp.lo) : zero_comp.hi;
        int strict_l = zero_comp.lo_open && (-zero_comp.lo <= zero_comp.hi);
        res->max_weak_budget_us = mw;
        res->max_weak_attained = !strict_l;
    }

    p_sqlite3_reset(ws->st_rollback);
    p_sqlite3_step(ws->st_rollback);
    p_sqlite3_reset(ws->st_rollback);

    for (int p = 0; p < peer_len; ++p) {
        free(pctx[p].peer);
        free(pctx[p].bkts);
        free(pctx[p].pkts);
        free(pctx[p].cached_ports);
    }
    free(pctx);
    free(survs);
    free(merged);
    free(src_d);
    free(ah);
    free(ap);
    return res;
}
