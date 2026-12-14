/* Standalone C11 benchmark on unified Xeon hardware:
 *   Part 1 (mode "crossover" or default):
 *     Maps sorted bucket-membership transitions onto N = 2^20 sorted 64-bit
 *     event timestamps (B = 16,384 blocks of C = 64) and counts weighted pairs,
 *     comparing five kernels across K in {64, 512, 4096, 32768, 131072},
 *     5 PRNG seeds x (3 warmups + 15 order-rotated trials):
 *       1. scan      : sequential scan on uncompressed 8 MiB array
 *       2. gallop    : exponential galloping + binary search on 8 MiB array
 *       3. directory : 256 KiB extrema skip + interior scan on split blocks
 *       4. scan_leb  : sequential scan decoding unsigned LEB128 delta blocks
 *       5. dir_leb   : extrema skip + on-demand LEB128 decode on split blocks
 *     Also outputs exact cut-per-block distribution (0, 1, >=2 cuts) and
 *     exact slot comparisons executed by `directory` vs. N = 2^20.
 *
 *   Part 2 (mode "count_ablation" or "--all"):
 *     Isolates scalar COUNT(*) (no per-run end-index materialization),
 *     comparing full-membership transitions (Delta_B) vs. nonzero net-count
 *     transitions (Delta_f) vs. sequential scan on both uncompressed arrays
 *     and LEB128 delta blocks across three multiplicity/alignment regimes.
 *
 * Compile: gcc -std=c11 -O3 experiments/runs_xeon.c -o runs_xeon
 */
#define _POSIX_C_SOURCE 200809L
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static double now_sec(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}

enum { N = 1 << 20, C = 64, B = N / C, KMAX = 1 << 17, TRIALS = 15, NMETHODS = 5 };
typedef struct { uint64_t t; int32_t q, delta; } Edge;
typedef struct { uint64_t b, c; } Bounds;

static _Alignas(64) Edge edges[2 * KMAX];
static _Alignas(64) Bounds bounds[B];
static _Alignas(64) uint64_t events[N], cuts[2 * KMAX + 1], cuts_net[2 * KMAX + 1], cuts_run[2 * KMAX + 1];
static _Alignas(64) uint8_t leb_stream[N * 10];
static _Alignas(64) uint32_t leb_off[B];
static _Alignas(64) int weight[2 * KMAX + 1], weight_net[2 * KMAX + 1], weight_run[2 * KMAX + 1];
static _Alignas(64) int output[2 * KMAX + 1], expected[2 * KMAX + 1];
static _Alignas(64) unsigned char used[8 * N + 1];
static uint32_t seed;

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

static int setup(int K, int s, uint32_t *leb_bytes_out) {
  seed = (uint32_t)s;
  uint64_t t = 0;
  for (int i = 0; i < N; i++) events[i] = (t += 1 + (rng() >> 29));
  for (int i = 0; i < B; i++) bounds[i] = (Bounds){events[C * i], events[C * i + C - 1]};
  *leb_bytes_out = build_leb_blocks();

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

static uint64_t run_scan_leb(int m) {
  uint64_t buf[C];
  int decoded_blk = -1;
  int i = 0;
  uint64_t z = 0;
  for (int j = 0; j <= m; j++) {
    int start = i;
    uint64_t cut = cuts[j];
    while (i < N) {
      int blk = i / C;
      if (blk != decoded_blk) {
        decode_leb_block(blk, buf);
        decoded_blk = blk;
      }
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
  int decoded_blk = -1;
  int i = 0;
  uint64_t z = 0;
  for (int j = 0; j <= m; j++) {
    int start = i;
    uint64_t cut = cuts[j];
    int block = i / C;
    while (block < B && bounds[block].c < cut) ++block;
    if (i < block * C) i = block * C;
    if (block < B && bounds[block].b < cut) {
      if (decoded_blk != block) {
        decode_leb_block(block, buf);
        decoded_blk = block;
      }
      int off = i - block * C;
      while (buf[off] < cut) ++off;
      i = block * C + off;
    }
    output[j] = i;
    z += (uint64_t)(i - start) * (uint64_t)weight[j];
  }
  return z;
}

/* Outside the timing loop: verify exact ranges and measure cut distribution &
 * exact slot comparisons performed by `run_directory`. */
static uint64_t oracle_and_stats(int m, int *split_out, int *b1_out,
                                 int *b2_out, int *dir_slots_out) {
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
    /* An interior change in (b_blk, c_blk] splits block `l / C` with `l % C != 0`. */
    if ((l % C) != 0 && l < N) {
      blk_cuts[l / C]++;
    }
    expected[j] = l;
    z += (uint64_t)(l - prev) * (uint64_t)weight[j];
    prev = l;
  }
  int sp = 0, b1 = 0, b2 = 0;
  for (int blk = 0; blk < B; ++blk) {
    if (blk_cuts[blk] > 0) {
      sp++;
      if (blk_cuts[blk] == 1) b1++;
      else b2++;
    }
  }
  /* Count exact `events[i] < cuts[j]` evaluations inside `run_directory`. */
  int i = 0, slots_checked = 0;
  for (int j = 0; j <= m; j++) {
    int block = i / C;
    while (block < B && bounds[block].c < cuts[j]) ++block;
    if (i < block * C) i = block * C;
    if (block < B && bounds[block].b < cuts[j]) {
      while (events[i] < cuts[j]) {
        ++slots_checked;
        ++i;
      }
      ++slots_checked; /* terminal failed comparison */
    }
  }
  *split_out = sp;
  *b1_out = b1;
  *b2_out = b2;
  *dir_slots_out = slots_checked;
  return z;
}

/* Scalar COUNT(*)-only kernels (no output[] range writes), isolating
 * full-membership cuts (Delta_B) vs. nonzero net-multiplicity cuts (Delta_f). */
static uint64_t count_dir_arr(const uint64_t *c_arr, const int *w_arr, int m) {
  int i = 0;
  uint64_t z = 0;
  for (int j = 0; j <= m; j++) {
    int start = i;
    uint64_t cut = c_arr[j];
    int block = i / C;
    while (block < B && bounds[block].c < cut) ++block;
    if (i < block * C) i = block * C;
    if (block < B && bounds[block].b < cut) {
      while (events[i] < cut) ++i;
    }
    z += (uint64_t)(i - start) * (uint64_t)w_arr[j];
  }
  return z;
}

static uint64_t count_dir_leb(const uint64_t *c_arr, const int *w_arr, int m,
                              int *decoded_blocks_out) {
  uint64_t buf[C];
  int decoded_blk = -1, dec_cnt = 0;
  int i = 0;
  uint64_t z = 0;
  for (int j = 0; j <= m; j++) {
    int start = i;
    uint64_t cut = c_arr[j];
    int block = i / C;
    while (block < B && bounds[block].c < cut) ++block;
    if (i < block * C) i = block * C;
    if (block < B && bounds[block].b < cut) {
      if (decoded_blk != block) {
        decode_leb_block(block, buf);
        decoded_blk = block;
        dec_cnt++;
      }
      int off = i - block * C;
      while (buf[off] < cut) ++off;
      i = block * C + off;
    }
    z += (uint64_t)(i - start) * (uint64_t)w_arr[j];
  }
  if (decoded_blocks_out) *decoded_blocks_out = dec_cnt;
  return z;
}

static uint64_t count_scan_arr(const uint64_t *c_arr, const int *w_arr, int m) {
  int i = 0;
  uint64_t z = 0;
  for (int j = 0; j <= m; j++) {
    int start = i;
    uint64_t cut = c_arr[j];
    while (i < N && events[i] < cut) ++i;
    z += (uint64_t)(i - start) * (uint64_t)w_arr[j];
  }
  return z;
}

/* Setup for scalar COUNT(*) ablation across four regimes:
 *   regime 0: arbitrary start ticks, random weights 1..32 (K = 4096)
 *   regime 1: 1024-grid coarse ticks, random starts, weights in {1,2,4} (K = 4096)
 *   regime 2: 1024-grid coarse ticks, random starts, uniform weight w = 4 (K = 4096)
 *   regime 3: 1024-grid periodic steady stream (1 bucket of w = 4 per grid tick, K = 1024)
 * Builds BOTH:
 *   - `cuts[0..m_b]` / `weight[0..m_b]`: every tick where any bucket enters or leaves (Delta_B)
 *   - `cuts_net[0..m_f]` / `weight_net[0..m_f]`: only ticks where net active count f(t) changes (Delta_f)
 */
static void setup_count_regime(int regime, int s, int *k_out, int *m_b_out, int *m_f_out) {
  const int K = (regime == 3) ? 1024 : 4096;
  *k_out = K;
  seed = (uint32_t)(100 + s);
  uint64_t t = 0;
  for (int i = 0; i < N; i++) events[i] = (t += 1 + (rng() >> 29));
  for (int i = 0; i < B; i++) bounds[i] = (Bounds){events[C * i], events[C * i + C - 1]};
  (void)build_leb_blocks();

  uint64_t step = t / 1032;
  if (step == 0) step = 1;
  uint64_t width = (regime == 0) ? (8 * t / (uint64_t)K) : (8 * step);
  for (int i = 0; i < K; i++) {
    int w;
    if (regime == 0) w = 1 + (rng() >> 27);
    else if (regime == 1) {
      static const int ws[3] = {1, 2, 4};
      w = ws[rng() % 3];
    } else {
      w = 4;
    }
    uint64_t left;
    if (regime == 0) {
      left = rng() % t;
    } else if (regime == 3) {
      left = (uint64_t)i * step;
    } else {
      left = (rng() % 1024) * step;
    }
    edges[2 * i] = (Edge){left, i, w};
    edges[2 * i + 1] = (Edge){left + width, i, -w};
  }
  qsort(edges, (size_t)(2 * K), sizeof(Edge), cmp_edge);

  /* Delta_B: emit a cut at every distinct tick present in `edges` (membership change). */
  int jb = 0;
  weight[0] = 0;
  for (int i = 0; i < 2 * K;) {
    uint64_t time = edges[i].t;
    int z = weight[jb];
    do { z += edges[i++].delta; } while (i < 2 * K && edges[i].t == time);
    cuts[jb++] = time;
    weight[jb] = z;
  }
  cuts[jb] = UINT64_MAX;
  if (weight[jb] != 0) abort();

  /* Delta_f: collapse boundaries where net multiplicity `z` equals previous run's weight! */
  int jf = 0;
  weight_net[0] = 0;
  for (int j = 0; j < jb; ++j) {
    int next_w = weight[j + 1];
    if (next_w != weight_net[jf]) {
      cuts_net[jf++] = cuts[j];
      weight_net[jf] = next_w;
    }
  }
  cuts_net[jf] = UINT64_MAX;
  if (weight_net[jf] != 0) abort();
  *m_b_out = jb;
  *m_f_out = jf;
}

static int run_crossover_suite(void) {
  const int ks[] = {64, 512, 4096, 32768, 131072};
  uint64_t (*methods[NMETHODS])(int) = {
    run_scan, run_gallop, run_directory, run_scan_leb, run_dir_leb
  };
  const char *names[NMETHODS] = {
    "scan", "gallop", "directory", "scan_leb", "dir_leb"
  };
  for (int s = 1; s <= 5; s++) {
    for (int p = 0; p < 5; p++) {
      uint32_t leb_bytes = 0;
      int k = ks[p], m = setup(k, s, &leb_bytes);
      int split = 0, b1 = 0, b2 = 0, dir_slots = 0;
      uint64_t ref = oracle_and_stats(m, &split, &b1, &b2, &dir_slots);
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
            printf("CROSS,%d,%d,%d,%d,%d,%d,%d,%u,%d,%s,%llu,%.4f\n",
                   s, k, m, split, b1, b2, dir_slots, leb_bytes, r, names[h],
                   (unsigned long long)z, us);
          }
        }
      }
    }
  }
  return 0;
}

static int run_count_ablation_suite(void) {
  const char *rnames[4] = {
    "random_ticks_w1_32", "coarse_grid_w124", "coarse_grid_random_w4", "periodic_steady_w4"
  };
  const char *mnames[5] = {"dir_b_arr", "dir_f_arr", "scan_arr", "dir_b_leb", "dir_f_leb"};
  for (int reg = 0; reg < 4; ++reg) {
    for (int s = 1; s <= 5; ++s) {
      int k_reg = 0, mb = 0, mf = 0;
      setup_count_regime(reg, s, &k_reg, &mb, &mf);
      int dec_b = 0, dec_f = 0;
      uint64_t ref = count_scan_arr(cuts, weight, mb);
      if (count_dir_leb(cuts, weight, mb, &dec_b) != ref) return 2;
      if (count_dir_leb(cuts_net, weight_net, mf, &dec_f) != ref) return 3;
      for (int r = -3; r < TRIALS; ++r) {
        for (int a = 0; a < 5; ++a) {
          int h = (s + reg + r + a + 20) % 5;
          int use_net = (h == 1 || h == 2 || h == 4);
          int m_cur = use_net ? mf : mb;
          memcpy(cuts_run, use_net ? cuts_net : cuts, sizeof(uint64_t) * (size_t)(m_cur + 1));
          memcpy(weight_run, use_net ? weight_net : weight, sizeof(int) * (size_t)(m_cur + 1));
          double t0 = now_sec();
          uint64_t z = 0;
          if (h == 0 || h == 1) z = count_dir_arr(cuts_run, weight_run, m_cur);
          else if (h == 2) z = count_scan_arr(cuts_run, weight_run, m_cur);
          else z = count_dir_leb(cuts_run, weight_run, m_cur, NULL);
          double us = (now_sec() - t0) * 1e6;
          if (z != ref) {
            fprintf(stderr, "Count mismatch: reg=%d seed=%d m=%s\n", reg, s, mnames[h]);
            return 4;
          }
          if (r >= 0) {
            printf("COUNT,%s,%d,%d,%d,%d,%d,%d,%d,%s,%llu,%.4f\n",
                   rnames[reg], k_reg, s, mb, mf, dec_b, dec_f, r, mnames[h],
                   (unsigned long long)z, us);
          }
        }
      }
    }
  }
  return 0;
}

int main(int argc, char **argv) {
  int do_cross = 1, do_count = 1;
  if (argc > 1) {
    if (strcmp(argv[1], "--crossover-only") == 0) do_count = 0;
    else if (strcmp(argv[1], "--count-only") == 0) do_cross = 0;
  }
  if (do_cross && run_crossover_suite() != 0) return 1;
  if (do_count && run_count_ablation_suite() != 0) return 1;
  return 0;
}
