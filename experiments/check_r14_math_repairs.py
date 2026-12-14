"""Exhaustive finite-domain verification of C1/C3 windows, L_left scope boundaries,
3-block overlap bounds, width-0/width-3 C4 strong/weak skew tightness, Page-1 through
Stage-2 running example, Theorem 1 slot-vector certificates, Theorem 2 pair-count bounds
(Z_g^-, Z_g^+) and non-subsumption, and ID-order descent domains [b+d_i, c-d_k+d_i]."""
from collections import Counter, defaultdict
from itertools import combinations, combinations_with_replacement, permutations, product
import json


def _unique(vals) -> bool:
    return len(set(vals)) == 1


def main():
    ct = Counter()
    # 1. Exhaustive C1 (W_q^pos) vs. C3 (W_q^cert) window compilation + odd/even C4 strong skew
    for lo, hi, W, D in product(range(-3, 1), range(1, 5), range(1, 5), range(4)):
        for s, end in combinations_with_replacement(range(-4, 6), 2):
            x, y = max(lo, s), min(hi, end)
            for t in range(-10, 11):
                parent = set(range(s, end + 1))
                target = set(range(lo, hi + 1)) & set(range(t - D, t + W + 1))
                assert bool(target & parent) == (x <= y and x - W <= t <= y + D)
                assert (parent <= target) == (lo <= s <= end <= hi and end - W <= t <= s + D)
                ct["c1_c3_window_cases"] += 1
        P, Q = lo + D, hi - W
        u = lambda t, lo=lo, D=D: max(t - D, lo)
        v = lambda t, hi=hi, W=W: min(t + W, hi)
        for b, c in combinations(range(lo - W, hi + D + 1), 2):
            if not (b < Q and c > P and c >= b + 2):
                continue
            tin = P if b < P else min(b + 1, Q)
            M = u(tin) + v(tin)
            width = 3 if (M % 2) else 0  # d_l = 2 (Delta=3) for odd M; d_l = 0 (Delta=0) for even M
            s = (M - width) // 2

            def sup_budget(t):
                lower = u(t) - s - width
                upper = v(t) - s
                return min(-lower, upper) if (lower < 0 or lower == width == 0) and upper >= 0 else float("-inf")

            assert b < tin < c and sup_budget(tin) > max(sup_budget(b), sup_budget(c))
            ct[f"c4_strong_width_{width}"] += 1

    # Explicit C3 counterexample A = I = [0, 2], W2 = 2, D2 = 0 on block [-1, 1]
    w_pos = (-2, 2)
    w_cert = (0, 0)
    assert w_pos == (0 - 2, 2 + 0) and w_cert == (2 - 2, 0 + 0)

    # 2. Page-1 (10, ?, 13) + Stage-2 ([13, 16], [18, 19, 21, 22]) + non-subsumption of owner vs. pair count
    def F(t, log_s):
        return set(range(14, 23)) & set(range(t - 2, t + 7)) & set(range(log_s, log_s + 7))

    def matches(t):
        return [lid for lid, ls in ((50, 12), (51, 12), (60, 18)) if F(t, ls)]

    assert not F(7, 12) and F(8, 12) == {14}
    for hidden, exp_pairs in ((11, 7), (12, 8)):
        slots = [10, hidden, 13]
        assert sum(len(matches(t)) for t in slots) == exp_pairs
        assert {matches(t)[0] for t in slots} == {50}
        assert set.intersection(*(F(t, 12) for t in slots)) == {14, 15, 16}
    assert [matches(t)[0] for t in (18, 19, 21, 22)] == [50, 50, 60, 60]
    assert set.intersection(*(F(t, 12) for t in (13, 16, 18, 19))) == {17, 18}
    # Reverse non-subsumption witness: bucket {50,51} on [10,11] swaps with {60,61} on [12,13]
    swap_bkt = {10: (50, 51), 11: (50, 51), 12: (60, 61), 13: (60, 61)}
    assert {sum(len(swap_bkt[t]) for t in (10, mid, 13)) for mid in (11, 12)} == {6}
    assert {tuple(swap_bkt[t][0] for t in (10, mid, 13)) for mid in (11, 12)} == {(50, 50, 60), (50, 60, 60)}
    # Exact Figure 1 / Section 3.2 manuscript parameters: W1=W2=6, D1=D2=2, t_a=20 (A=[14,22]),
    # logs {50,51} with I=[16,21] -> J^pos=[10,23], log 60 with I=[18,24] -> J^pos=[12,24]
    A_fig = set(range(14, 23))
    I_50 = set(range(16, 22))
    I_60 = set(range(18, 25))
    F_fig = lambda t, iv: iv & A_fig & set(range(t - 2, t + 7))
    assert [t for t in range(5, 30) if F_fig(t, I_50)] == list(range(10, 24))
    assert [t for t in range(5, 30) if F_fig(t, I_60)] == list(range(12, 25))
    assert F_fig(10, I_50) == {16} and F_fig(13, I_50) == {16, 17, 18, 19}
    for mid, exp_z in ((11, 7), (12, 8)):
        assert sum((2 if F_fig(t, I_50) else 0) + (1 if F_fig(t, I_60) else 0) for t in (10, mid, 13)) == exp_z

    # 3. Interval saturation plateau, Helly group piercing, and 3-block overlap decode bound
    for h, W, D in product(range(8), range(1, 5), range(4)):
        ts = list(range(-W, h + D + 1))
        spans = {t: set(range(h + 1)) & set(range(t - D, t + W + 1)) for t in ts}
        m = 1 if h == 0 else 2 + (h - 1) // (W + D + 1)
        g_star = [-W, h + D] + [1 + D + j * (W + D + 1) for j in range(m - 2)]

        def greedy(grp):
            pts = []
            for t in grp:
                if not pts or pts[-1] not in spans[t]:
                    pts.append(max(spans[t]))
            return len(pts)

        assert greedy(g_star) == m == greedy(ts)
        for b, c in combinations_with_replacement(ts, 2):
            rng = range(b, c + 1)
            joint = set.intersection(*(spans[t] for t in rng))
            assert joint == (spans[b] & spans[c])
            assert bool(joint) == (c - b <= W + D)
            assert (len({tuple(sorted(spans[t])) for t in rng}) == 1) == (b == c or (b >= h - W and c <= D))
            ct["plateau_and_group_checks"] += 1

    intervals = list(combinations_with_replacement(range(5), 2))
    for wins in combinations(intervals, 2):
        sets = [tuple(i for i, (a, b) in enumerate(wins) if a <= t <= b) for t in range(5)]
        owners = [s[0] if s else None for s in sets]
        changes = lambda vals: {i for i in range(1, 5) if vals[i] != vals[i - 1]}
        assert changes(owners) <= changes(sets)
        for vals in (owners, sets):
            cuts = changes(vals)
            fail = {(a, b) for a, b in intervals if any(a < r <= b for r in cuts)}
            for a, b in intervals:
                assert ((a, b) in fail) == (len({(vals[a], vals[t], vals[b]) for t in range(a, b + 1)}) > 1)
            for blks in combinations(intervals, 3):
                right, excess = -1, 0
                for a, b in blks:
                    if a <= right:
                        excess += 1
                    right = max(right, b)
                assert sum(sp in fail for sp in blks) <= len(cuts) + excess
                ct["three_block_overlap_checks"] += 1

    # 4. Weak-skew necessity constructions
    for lo, hi, W, D in product(range(-3, 1), range(1, 5), range(1, 5), range(4)):
        P, Q = lo + D, hi - W
        u = lambda t, lo=lo, D=D: max(lo, t - D)
        v = lambda t, hi=hi, W=W: min(hi, t + W)
        for b, c in combinations(range(lo - W, hi + D + 1), 2):
            if not (b < Q and c > P and c - b > W + D):
                continue
            if u(b) < v(b):
                logs, x = [v(b)], b + 1
            elif u(c) < v(c):
                logs, x = [u(c)], c - 1
            else:
                logs, x = [v(b), v(b) + 1], b + 1

            def covered(ts):
                return all(any(2 * u(t) <= 2 * s + d <= 2 * v(t) for t in ts for s in logs) for d in (-1, 0, 1))

            assert not covered([b, c]) and covered([b, x, c])
            ct["c4_weak_checks"] += 1

    base_tot = sum(ct.values())
    assert base_tot == 404076, f"Expected 404076 base checks, got {base_tot}"

    # 5. Exhaustive slot-vector (Theorem 1), pair-count extrema (Theorem 2), and ID-order descent checks
    ticks = range(5)
    all_funcs = list(product(range(3), repeat=5))
    for k in range(1, 6):
        grouped = defaultdict(list)
        for ts in combinations_with_replacement(ticks, k):
            grouped[ts[0], ts[-1]].append(ts)
        for (b, c), sequences in grouped.items():
            for f in all_funcs:
                slot_vectors = [tuple(f[t] for t in s) for s in sequences]
                totals = [sum(v) for v in slot_vectors]
                fixed = (k <= 2 or _unique(f[b : c + 1]))
                assert _unique(slot_vectors) == fixed == _unique(totals)
                if k >= 3:
                    assert min(totals) == f[b] + f[c] + (k - 2) * min(f[b : c + 1])
                    assert max(totals) == f[b] + f[c] + (k - 2) * max(f[b : c + 1])
                ct["slot_and_count_summary_checks"] += 1
            for ids in permutations(range(k)):
                completions = [s for s in sequences if sorted(zip(s, ids)) == list(zip(s, ids))]
                if not completions:
                    continue
                d = [0]
                for x_id, y_id in zip(ids, ids[1:]):
                    d.append(d[-1] + int(x_id > y_id))
                domains = [range(b + d[i], c - d[-1] + d[i] + 1) for i in range(1, k - 1)]
                for i, dom in enumerate(domains, 1):
                    assert {s[i] for s in completions} == set(dom)
                for f in all_funcs:
                    vectors = [tuple(f[t] for t in s) for s in completions]
                    analytical = all(_unique([f[t] for t in dom]) for dom in domains)
                    assert analytical == _unique(vectors) == _unique([sum(v) for v in vectors])
                    ct["id_order_descent_checks"] += 1

    assert ct["slot_and_count_summary_checks"] == 15795
    assert ct["id_order_descent_checks"] == 251505
    tot = sum(ct.values())
    assert tot == 671376, f"Expected 671376 checks, got {tot}"
    print(json.dumps({"total_finite_math_checks": tot, **dict(ct), "status": "pass"}))


if __name__ == "__main__":
    main()
