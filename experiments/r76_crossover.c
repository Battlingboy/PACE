/* C11 Cost-Based Adaptive Scan Crossover Benchmark on Xeon hardware.
 * Extends runs_xeon.c across three physical encodings of N = 2^20 sorted
 * 64-bit timestamps (B = 16,384 blocks of C = 64 events):
 *   1. Uncompressed 8 MiB array : scan, gallop, directory, adapt_arr
 *   2. 1.11 MiB LEB128 deltas   : scan_leb, dir_leb, adapt_leb
 *   3. Level-1 Zstandard frames : scan_zstd, dir_zstd, adapt_zstd
 *
 * Pre-scan O(1) cost-based adaptive policy (included inside timed execution):
 *   Given m = |Delta_psi| relevant change ticks across B blocks, estimate
 *   the fraction of unresolved blocks via occupancy:
 *       p_hat = 1 - exp(- (double)m / (double)B ).
 *   Certify iff expected skip share (1 - p_hat) exceeds codec test-to-decode
 *   ratio gamma_codec (0.20 array, 0.05 LEB128, 0.01 Zstd); on uncompressed
 *   arrays, use galloping search when m * log2(N / max(1, m)) < 0.5 * B.
 */
#define _POSIX_C_SOURCE 200809L
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* Exact occupancy survival (1 - 1/B)^m via O(log m) binary exponentiation (no libm needed). */
static inline double survival_prob(int m, int n_blocks) {
  double base = 1.0 - 1.0 / (double)n_blocks;
  double acc = 1.0;
  unsigned int e = (m > 0) ? (unsigned int)m : 0u;
  while (e > 0u) {
    if (e & 1u) acc *= base;
    base *= base;
    e >>= 1u;
  }
  return acc;
}

static double now_sec(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}

enum { N = 1 << 20, C = 64, B = N / C, KMAX = 1 << 17, TRIALS = 15, NMETHODS = 10 };
typedef struct { uint64_t t; int32_t q, delta; } Edge;
typedef struct { uint64_t b, c; } Bounds;

static size_t (*p_zstd_compress)(void *, size_t, const void *, size_t, int);
static size_t (*p_zstd_decompress)(void *, size_t, const void *, size_t);
static unsigned (*p_zstd_is_error)(size_t);

static _Alignas(64) Edge edges[2 * KMAX];
static _Alignas(64) Bounds bounds[B];
static _Alignas(64) uint64_t events[N], cuts[2 * KMAX + 1];
static _Alignas(64) uint8_t leb_stream[N * 10];
static _Alignas(64) uint32_t leb_off[B];
static _Alignas(64) uint8_t zstd_stream[N * 12];
static _Alignas(64) uint32_t zstd_off[B], zstd_len[B];
static _Alignas(64) int weight[2 * KMAX + 1];
static _Alignas(64) int output[2 * KMAX + 1], expected[2 * KMAX + 1];
static _Alignas(64) unsigned char used[8 * N + 1];
static uint32_t seed;

static int init_zstd(void) {
  void *h = dlopen("libzstd.so.1", RTLD_NOW | RTLD_LOCAL);
  if (!h) h = dlopen("libzstd.so", RTLD_NOW | RTLD_LOCAL);
  if (!h) { fprintf(stderr, "Cannot dlopen libzstd\n"); return -1; }
  p_zstd_compress = (size_t (*)(void *, size_t, const void *, size_t, int))dlsym(h, "ZSTD_compress");
  p_zstd_decompress = (size_t (*)(void *, size_t, const void *, size_t))dlsym(h, "ZSTD_decompress");
  p_zstd_is_error = (unsigned (*)(size_t))dlsym(h, "ZSTD_isError");
  return (p_zstd_compress && p_zstd_decompress && p_zstd_is_error) ? 0 : -1;
}

static uint32_t rng(void) {
  seed ^= seed << 13;
  seed ^= seed >> 17;
  seed ^= seed << 5;
  return seed;
}

static int cmp_edge(const void *a, const void *b) {
  uint64_t x = ((const Edge *)a)->t, y = ((const Edge *)b)->t;
  return (x > y) - (x < y);
}

static uint32_t build_leb_blocks(void) {
  uint32_t pos = 0;
  for (int blk = 0; blk < B; ++blk) {
    leb_off[blk] = pos;
    uint64_t prev = events[blk * C];
    for (int s = 1; s < C; ++s) {
      uint64_t d = events[blk * C + s] - prev;
      prev = events[blk * C + s];
      do {
        uint8_t byte = (uint8_t)(d & 0x7Fu);
        d >>= 7;
        if (d != 0) byte |= 0x80u;
        leb_stream[pos++] = byte;
      } while (d != 0);
    }
  }
  return pos + (uint32_t)(B * sizeof(uint64_t));
}

static uint32_t build_zstd_blocks(void) {
  uint32_t pos = 0;
  uint64_t check[C];
  for (int blk = 0; blk < B; ++blk) {
    zstd_off[blk] = pos;
    size_t cap = sizeof(zstd_stream) - pos;
    size_t csz = p_zstd_compress(zstd_stream + pos, cap, &events[blk * C], C * sizeof(uint64_t), 1);
    if (p_zstd_is_error(csz)) abort();
    zstd_len[blk] = (uint32_t)csz;
    size_t dsz = p_zstd_decompress(check, sizeof(check), zstd_stream + pos, csz);
    if (dsz != C * sizeof(uint64_t) || memcmp(check, &events[blk * C], sizeof(check)) != 0) abort();
    pos += (uint32_t)csz;
  }
  return pos;
}

static inline void decode_leb_block(int blk, uint64_t *buf) {
  uint64_t cur = bounds[blk].b;
  buf[0] = cur;
  const uint8_t *p = leb_stream + leb_off[blk];
  for (int s = 1; s < C; ++s) {
    uint64_t b0 = *p++;
    if (b0 < 0x80u) {
      cur += b0;
    } else {
      uint64_t d = b0 & 0x7Fu;
      unsigned shift = 7;
      uint8_t bn;
      do {
        bn = *p++;
        d |= (uint64_t)(bn & 0x7Fu) << shift;
        shift += 7;
      } while (bn & 0x80u);
      cur += d;
    }
    buf[s] = cur;
  }
}

static inline void decode_zstd_block(int blk, uint64_t *buf) {
  size_t dsz = p_zstd_decompress(buf, C * sizeof(uint64_t), zstd_stream + zstd_off[blk], zstd_len[blk]);
  if (dsz != C * sizeof(uint64_t)) abort();
}

static int setup(int K, int s, uint32_t *leb_bytes_out, uint32_t *zstd_bytes_out) {
  seed = (uint32_t)s;
  uint64_t t = 0;
  for (int i = 0; i < N; i++) events[i] = (t += 1 + (rng() >> 29));
  for (int i = 0; i < B; i++) bounds[i] = (Bounds){events[C * i], events[C * i + C - 1]};
  *leb_bytes_out = build_leb_blocks();
  *zstd_bytes_out = build_zstd_blocks();

  memset(used, 0, sizeof(used));
  for (int i = 0; i < K; i++) {
    int w = 1 + (rng() >> 27);
    uint64_t left;
    do { left = rng() % t; } while (used[left]);
    used[left] = 1;
    uint64_t right = left + 8 * t / (uint64_t)K;
    edges[2 * i] = (Edge){left, i, w};
    edges[2 * i + 1] = (Edge){right, i, -w};
  }
  qsort(edges, (size_t)(2 * K), sizeof(Edge), cmp_edge);
  int j = 0;
  weight[0] = 0;
  for (int i = 0; i < 2 * K;) {
    uint64_t time = edges[i].t;
    int z = weight[j];
    do { z += edges[i++].delta; } while (i < 2 * K && edges[i].t == time);
    cuts[j++] = time;
    weight[j] = z;
  }
  cuts[j] = UINT64_MAX;
  if (weight[j] != 0) abort();
  return j;
}

static uint64_t run_scan(int m) {
  int i = 0;
  uint64_t z = 0;
  for (int j = 0; j <= m; j++) {
    int start = i;
    while (i < N && events[i] < cuts[j]) ++i;
    output[j] = i;
    z += (uint64_t)(i - start) * (uint64_t)weight[j];
  }
  return z;
}

static uint64_t run_gallop(int m) {
  int i = 0;
  uint64_t z = 0;
  for (int j = 0; j <= m; j++) {
    int start = i, step = 1;
    while (i + step - 1 < N && events[i + step - 1] < cuts[j]) {
      i += step;
      step *= 2;
    }
    int hi = i + step - 1;
    if (hi > N) hi = N;
    while (i < hi) {
      int mid = i + (hi - i) / 2;
      if (events[mid] < cuts[j]) i = mid + 1;
      else hi = mid;
    }
    output[j] = i;
    z += (uint64_t)(i - start) * (uint64_t)weight[j];
  }
  return z;
}

static uint64_t run_directory(int m) {
  int i = 0;
  uint64_t z = 0;
  for (int j = 0; j <= m; j++) {
    int start = i;
    int block = i / C;
    while (block < B && bounds[block].c < cuts[j]) ++block;
    if (i < block * C) i = block * C;
    if (block < B && bounds[block].b < cuts[j]) {
      while (events[i] < cuts[j]) ++i;
    }
    output[j] = i;
    z += (uint64_t)(i - start) * (uint64_t)weight[j];
  }
  return z;
}

static uint64_t run_adapt_arr(int m) {
  unsigned int m_eff = (m > 1) ? (unsigned int)m : 1u;
  unsigned int ratio = (unsigned int)N / m_eff;
  unsigned int lg = (ratio > 1u) ? (31u - (unsigned int)__builtin_clz(ratio)) : 1u;
  if ((uint64_t)m_eff * (uint64_t)lg < (uint64_t)(B / 2)) return run_gallop(m);
  return (survival_prob(m, B) > 0.20) ? run_directory(m) : run_scan(m);
}

static uint64_t run_scan_leb(int m) {
  uint64_t buf[C];
  int decoded_blk = -1, i = 0;
  uint64_t z = 0;
  for (int j = 0; j <= m; j++) {
    int start = i;
    uint64_t cut = cuts[j];
    while (i < N) {
      int blk = i / C;
      if (blk != decoded_blk) { decode_leb_block(blk, buf); decoded_blk = blk; }
      int off = i & (C - 1);
      while (off < C && buf[off] < cut) ++off;
      i = blk * C + off;
      if (off < C) break;
    }
    output[j] = i;
    z += (uint64_t)(i - start) * (uint64_t)weight[j];
  }
  return z;
}

static uint64_t run_dir_leb(int m) {
  uint64_t buf[C];
  int decoded_blk = -1, i = 0;
  uint64_t z = 0;
  for (int j = 0; j <= m; j++) {
    int start = i;
    uint64_t cut = cuts[j];
    int block = i / C;
    while (block < B && bounds[block].c < cut) ++block;
    if (i < block * C) i = block * C;
    if (block < B && bounds[block].b < cut) {
      if (decoded_blk != block) { decode_leb_block(block, buf); decoded_blk = block; }
      int off = i - block * C;
      while (buf[off] < cut) ++off;
      i = block * C + off;
    }
    output[j] = i;
    z += (uint64_t)(i - start) * (uint64_t)weight[j];
  }
  return z;
}

static uint64_t run_adapt_leb(int m) {
  return (survival_prob(m, B) > 0.05) ? run_dir_leb(m) : run_scan_leb(m);
}

static uint64_t run_scan_zstd(int m) {
  uint64_t buf[C];
  int decoded_blk = -1, i = 0;
  uint64_t z = 0;
  for (int j = 0; j <= m; j++) {
    int start = i;
    uint64_t cut = cuts[j];
    while (i < N) {
      int blk = i / C;
      if (blk != decoded_blk) { decode_zstd_block(blk, buf); decoded_blk = blk; }
      int off = i & (C - 1);
      while (off < C && buf[off] < cut) ++off;
      i = blk * C + off;
      if (off < C) break;
    }
    output[j] = i;
    z += (uint64_t)(i - start) * (uint64_t)weight[j];
  }
  return z;
}

static uint64_t run_dir_zstd(int m) {
  uint64_t buf[C];
  int decoded_blk = -1, i = 0;
  uint64_t z = 0;
  for (int j = 0; j <= m; j++) {
    int start = i;
    uint64_t cut = cuts[j];
    int block = i / C;
    while (block < B && bounds[block].c < cut) ++block;
    if (i < block * C) i = block * C;
    if (block < B && bounds[block].b < cut) {
      if (decoded_blk != block) { decode_zstd_block(block, buf); decoded_blk = block; }
      int off = i - block * C;
      while (buf[off] < cut) ++off;
      i = block * C + off;
    }
    output[j] = i;
    z += (uint64_t)(i - start) * (uint64_t)weight[j];
  }
  return z;
}

static uint64_t run_adapt_zstd(int m) {
  return (survival_prob(m, B) > 0.01) ? run_dir_zstd(m) : run_scan_zstd(m);
}

static uint64_t oracle_and_stats(int m, int *split_out) {
  uint64_t z = 0;
  int prev = 0;
  int blk_cuts[B];
  memset(blk_cuts, 0, sizeof(blk_cuts));
  for (int j = 0; j <= m; j++) {
    int l = 0, r = N;
    while (l < r) {
      int x = l + (r - l) / 2;
      if (events[x] < cuts[j]) l = x + 1;
      else r = x;
    }
    if ((l % C) != 0 && l < N) blk_cuts[l / C]++;
    expected[j] = l;
    z += (uint64_t)(l - prev) * (uint64_t)weight[j];
    prev = l;
  }
  int sp = 0;
  for (int blk = 0; blk < B; ++blk) if (blk_cuts[blk] > 0) sp++;
  *split_out = sp;
  return z;
}

int main(void) {
  if (init_zstd() != 0) return 1;
  const int ks[] = {64, 512, 4096, 32768, 131072};
  uint64_t (*methods[NMETHODS])(int) = {
    run_scan, run_gallop, run_directory, run_adapt_arr,
    run_scan_leb, run_dir_leb, run_adapt_leb,
    run_scan_zstd, run_dir_zstd, run_adapt_zstd
  };
  const char *names[NMETHODS] = {
    "scan", "gallop", "directory", "adapt_arr",
    "scan_leb", "dir_leb", "adapt_leb",
    "scan_zstd", "dir_zstd", "adapt_zstd"
  };
  for (int s = 1; s <= 5; s++) {
    for (int p = 0; p < 5; p++) {
      uint32_t leb_bytes = 0, zstd_bytes = 0;
      int k = ks[p], m = setup(k, s, &leb_bytes, &zstd_bytes);
      int split = 0;
      uint64_t ref = oracle_and_stats(m, &split);
      double p_hat = 1.0 - survival_prob(m, B);
      for (int r = -3; r < TRIALS; r++) {
        for (int a = 0; a < NMETHODS; a++) {
          int h = (s + p + r + a + NMETHODS * 4) % NMETHODS;
          double t0 = now_sec();
          uint64_t z = methods[h](m);
          double us = (now_sec() - t0) * 1e6;
          if (z != ref || memcmp(expected, output, sizeof(int) * (size_t)(m + 1)) != 0) {
            fprintf(stderr, "Oracle mismatch: seed=%d K=%d method=%s\n", s, k, names[h]);
            return 1;
          }
          if (r >= 0) {
            printf("ADAPT_CROSS,%d,%d,%d,%d,%.6f,%u,%u,%d,%s,%llu,%.4f\n",
                   s, k, m, split, p_hat, leb_bytes, zstd_bytes, r, names[h],
                   (unsigned long long)z, us);
          }
        }
      }
    }
  }
  return 0;
}
