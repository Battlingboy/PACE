"""Bounded exhaustive checks for C1-C4 semantics, 5x5 contract implications,
multi-log separation, Generalized Proposition 2 (D >= 0, continuous & discrete),
and Theorem 2(1)-(3) Soundness & Block-Local Optimality (Necessity).

Run with python experiments/check_contracts.py. Uses only the standard library.
"""
from collections import Counter, defaultdict
from heapq import heappop, heappush
from itertools import combinations, product


def direct_feasible(log, packet, window, slack):
    """Enumerate admissible integer log instants at alert time a = 0."""
    start, _, precision = log
    return frozenset(
        instant for instant in range(start, start + precision + 1)
        if -window <= instant <= slack and packet - slack <= instant <= packet + window
    )


def verify_groups(counts):
    """Verify Theorem 1 (C2 joint feasibility & 2-branch split) for all d >= 0, including d > W + D."""
    for window, slack, start, precision in product(range(1, 4), range(3), range(-4, 4), range(8)):
        log = (start, 0, precision)
        e = max(start, -window)
        f = min(start + precision, slack)
        if e > f:
            continue
        # Alert clipping guarantees f - e <= W + D unconditionally, even when precision > W + D.
        assert f - e <= window + slack
        feasible = {}
        for packet in range(-2 * window - 1, 2 * slack + 2):
            instants = direct_feasible(log, packet, window, slack)
            if instants:
                feasible[packet] = instants
        for size in range(1, min(len(feasible), 6) + 1):
            for group in combinations(feasible, size):
                common = frozenset.intersection(*(feasible[n] for n in group))
                joint = max(group) - min(group) <= window + slack
                assert bool(common) == joint, (log, group, window, slack)
                counts["packet_groups"] += 1
                if joint:
                    continue
                # Test the O(|G_l|) interval-only branch rule flo_n == e vs flo_n > e:
                early = [n for n in group if max(e, n - slack) == e]
                late = [n for n in group if max(e, n - slack) > e]
                assert early == [n for n in group if n <= e + slack]
                assert late == [n for n in group if n > e + slack]
                assert early and late
                assert all(e in feasible[n] for n in early)
                assert all(f in feasible[n] for n in late)
                counts["conflicting_groups"] += 1
                if precision > window + slack:
                    counts["conflicts_d_gt_W_plus_D"] += 1
                if slack > 0:
                    counts["conflicts_positive_slack"] += 1


def swept_runs(logs, window, slack, certain, lo, hi):
    """Construct maximal canonical ownership runs on [lo, hi]."""
    starts = defaultdict(list)
    changes = {lo, hi + 1}
    clipped = {}
    for log in logs:
        s, _, d = log
        e, f = max(s, -window), min(s + d, slack)
        if e > f or (certain and (e != s or f != s + d)):
            continue
        left, right = (f - window, e + slack) if certain else (e - window, f + slack)
        left, right = max(lo, left), min(hi, right)
        if left <= right:
            starts[left].append((log, right))
            changes.update((left, right + 1))
            clipped[log] = (e, f)
    runs = []
    active = []
    boundaries = sorted(changes)
    for left, stop in zip(boundaries, boundaries[1:]):
        for entry in starts[left]:
            heappush(active, entry)
        while active and active[0][1] < left:
            heappop(active)
        owner = active[0][0] if active else None
        if runs and runs[-1][2] == owner:
            runs[-1] = (runs[-1][0], stop - 1, owner)
        else:
            runs.append((left, stop - 1, owner))
    return runs, clipped


def verify_runs_and_optimality(counts):
    """Verify Theorem 2(1)-(2) soundness AND Theorem 2(3) block-local optimality (necessity)
    across up to m = 4 concurrent logs with heterogeneous precisions and ties."""
    lo, hi = -6, 5
    # Test m = 1..4 logs (including nontrivial multi-log overlaps, ties, and mixed d_i)
    base_opts = [(-3, 0), (-2, 3), (-1, 2), (0, 0), (0, 3), (1, 2)]
    for window, slack in product((1, 2), (0, 1, 2)):
        for m in range(0, 5):
            for chosen in combinations(range(len(base_opts) + 1), m):
                # Map indices (allowing a duplicated timestamp tie when index == len(base_opts))
                logs = []
                for idx_pos, opt_ix in enumerate(chosen):
                    s, d = base_opts[opt_ix] if opt_ix < len(base_opts) else (-1, 2)
                    logs.append((s, idx_pos, d))
                for certain in (False, True):
                    runs, clipped = swept_runs(logs, window, slack, certain, lo, hi)
                    direct = {}
                    for n in range(lo, hi + 1):
                        eligible = {}
                        for log in logs:
                            feasible = direct_feasible(log, n, window, slack)
                            if feasible and (not certain or len(feasible) == log[2] + 1):
                                eligible[log] = (min(feasible), max(feasible))
                        owner = min(eligible, default=None)
                        direct[n] = (owner, eligible.get(owner))
                    counts["sweep_configurations"] += 1
                    has_nonnull = any(owner is not None for _, _, owner in runs)
                    if has_nonnull and len(logs) >= 2:
                        counts["nontrivial_multilog_configs"] += 1
                    if has_nonnull and len(logs) == 4:
                        counts["nontrivial_m4_configs"] += 1

                    # Map tick -> run index to test ALL pairs (b, c) in [lo, hi]
                    run_of = {}
                    for r_ix, (first, last, owner) in enumerate(runs):
                        assert all(direct[n][0] == owner for n in range(first, last + 1))
                        assert last == hi or direct[last + 1][0] != owner
                        for n in range(first, last + 1):
                            run_of[n] = r_ix

                    for b in range(lo, hi + 1):
                        for c in range(b, hi + 1):
                            cert_id = (run_of[b] == run_of[c])
                            owner = runs[run_of[b]][2]
                            if cert_id:
                                counts["parent_or_gap_skips"] += 1
                                # Soundness: every n in [b, c] has identical canonical owner
                                assert all(direct[n][0] == owner for n in range(b, c + 1))
                                if owner is not None:
                                    e, f = clipped[owner]
                                    at_b = (max(e, b - slack), min(f, b + window))
                                    at_c = (max(e, c - slack), min(f, c + window))
                                    cert_tight = (at_b == at_c)
                                    if cert_tight:
                                        counts["tight_interval_skips"] += 1
                                        assert all(direct[n][1] == at_b for n in range(b, c + 1))
                                    else:
                                        # Theorem 2(3)(b) Necessity for P2 (k = 3 slots, b < c):
                                        assert b < c
                                        t_vec1 = (b, b, c)
                                        t_vec2 = (b, c, c)
                                        ans1 = [direct[t][1] for t in t_vec1]
                                        ans2 = [direct[t][1] for t in t_vec2]
                                        assert ans1 != ans2
                                        counts["optimality_tight_witnesses"] += 1
                            else:
                                # Theorem 2(3)(a) Necessity for P1 (k = 3 slots, b < c):
                                assert b < c
                                next_start = runs[run_of[b] + 1][0]
                                assert b < next_start <= c
                                t_vec1 = (b, b, c)
                                t_vec2 = (b, next_start, c)
                                ans1 = [direct[t][0] for t in t_vec1]
                                ans2 = [direct[t][0] for t in t_vec2]
                                assert ans1 != ans2
                                counts["optimality_parent_witnesses"] += 1


def verify_prop2_and_matrix(counts):
    """Verify Generalized Proposition 2 (D >= 0, continuous half-open [s, s+Delta)_R including fractional B),
    multi-log splice separation, and all 5x5 = 25 cells of the Contract Implication & Separation Matrix."""
    # 1. Generalized Proposition 2 over continuous real offsets delta in [-B, B]_R
    a = 10
    for W, D in product((3, 5), (0, 2, 6)):
        pivot = a - W + D
        for s in range(0, 16):
            for Delta, left_open in ((0, False), (4, True), (4, False)):
                for n in range(a - 2 * W - 1, a + 2 * D + 2):
                    u_all = max(a - W, n - D)
                    v_all = min(a + D, n + W)
                    for B in (0.0, 0.4, 1.0, 1.5, 2.0, 3.0):
                        if u_all > v_all:
                            exact = False
                        else:
                            d_lo = u_all - s - Delta
                            d_hi = v_all - s
                            if d_lo > d_hi or (d_lo == d_hi and left_open):
                                exact = False
                            else:
                                exact = ((-B > d_lo) if left_open else (-B >= d_lo)) and (B <= d_hi)

                        if not (a - 2 * W <= n <= a + 2 * D):
                            prop2 = False
                        elif n <= pivot:
                            ok_lo = (s + Delta - B > a - W) if left_open else (s + Delta - B >= a - W)
                            ok_hi = (s + B <= n + W)
                            prop2 = ok_lo and ok_hi
                        else:
                            ok_lo = (s + Delta - B > n - D) if left_open else (s + Delta - B >= n - D)
                            ok_hi = (s + B <= a + D)
                            prop2 = ok_lo and ok_hi
                        assert prop2 == exact, (W, D, s, Delta, left_open, n, B, prop2, exact)
                        counts["prop2_continuous_checks"] += 1

    # 2. Multi-log existential splice separation + tight interval clipping separation:
    # (a) Decoupled existential hops `(\exists l1: hop1(a, l1)) & (\exists l2: hop2(l2, n)) & n in [a-2W, a+2D]`
    #     splice incompatible logs l1 != l2 when |L| >= 2:
    a, W, D = 10, 8, 0
    logs_2port = [(80, 4, 0), (443, -1, 0)]  # (port, s, d)
    pkt_n = (443, -6)                        # (port, t), with -6 in [a - 2W, a + 2D] = [-6, 10]
    hop1_exists = any(max(s, a - W) <= min(s + d, a + D) for _, s, d in logs_2port)
    hop2_exists = any((pt == pkt_n[0]) and (max(s, pkt_n[1] - D) <= min(s + d, pkt_n[1] + W))
                      for pt, s, d in logs_2port)
    in_coupled_range = (a - 2 * W <= pkt_n[1] <= a + 2 * D)
    joint_same_log = any(
        (pt == pkt_n[0]) and (max(s, a - W, pkt_n[1] - D) <= min(s + d, a + D, pkt_n[1] + W))
        for pt, s, d in logs_2port
    )
    assert hop1_exists and hop2_exists and in_coupled_range and (not joint_same_log)

    # (b) Even on a single key, tight F_l(n) is strictly tighter than unclipped [u(n), v(n)]:
    a, W, D = 10, 10, 0
    s_l, d_l, n_t = 6, 2, 0
    f_l_n = (max(s_l, a - W, n_t - D), min(s_l + d_l, a + D, n_t + W))
    unclipped = (max(a - W, n_t - D), min(a + D, n_t + W))
    assert f_l_n == (6, 8) and unclipped == (0, 10) and (f_l_n[1] - f_l_n[0]) < (unclipped[1] - unclipped[0])
    counts["structural_separations_verified"] += 2

    # 3. Complete 5x5 = 25-Cell Contract Implication & Separation Matrix (Table 2, B > 0):
    # Evaluate all 5 predicates (C1, C2_joint, C3, C4_weak, C4_strong) on a group G_l attached to primary log l_0
    # (plus optional auxiliary logs for alert-level C4_weak), using continuous half-open U^R_Delta(s) when d > 0.
    def eval_predicates(a_t, W_t, D_t, B_t, primary_log, group_pkts, extra_logs=()):
        assert B_t > 0 and len(group_pkts) >= 1
        s0, d0 = primary_log

        def f_int(s, d, n):
            lo = max(s, a_t - W_t, n - D_t)
            hi = min(s + d, a_t + D_t, n + W_t)
            return (lo, hi) if lo <= hi else None

        def surv_int(s, d, n):
            u = max(a_t - W_t, n - D_t)
            v = min(a_t + D_t, n + W_t)
            if u > v:
                return None
            left_open = (d > 0)
            Delta = (d + 1) if left_open else 0
            lo = float(u - s - Delta)
            hi = float(v - s)
            if lo > hi or (lo == hi and left_open):
                return None
            return (lo, left_open, hi)

        def covers_B(iv):
            if iv is None:
                return False
            lo, left_open, hi = iv
            return ((-B_t > lo) if left_open else (-B_t >= lo)) and (B_t <= hi)

        f_list = [f_int(s0, d0, n) for n in group_pkts]
        c1_all = all(iv is not None for iv in f_list)
        c2_joint = c1_all and (max(iv[0] for iv in f_list) <= min(iv[1] for iv in f_list))
        c3_all = all(
            (max(a_t - W_t, n - D_t) <= s0) and (s0 + d0 <= min(a_t + D_t, n + W_t))
            for n in group_pkts
        )
        c4_strong_all = all(covers_B(surv_int(s0, d0, n)) for n in group_pkts)

        all_logs = [primary_log, *extra_logs]
        all_surv = [
            iv for (s, d) in all_logs for n in group_pkts
            for iv in (surv_int(s, d, n),) if iv is not None
        ]
        # Exact topological cover check of [-B_t, B_t]
        probes = {-float(B_t), 0.0, float(B_t)}
        eps = 1e-5
        for lo, _, hi in all_surv:
            for x in (lo - eps, lo, lo + eps, hi - eps, hi, hi + eps):
                if -B_t <= x <= B_t:
                    probes.add(x)
        c4_weak = bool(all_surv) and all(
            any(((p > lo) if lop else (p >= lo)) and (p <= hi) for lo, lop, hi in all_surv)
            for p in probes
        )
        # Note: for C4_weak => C1* (alert-level non-emptiness C1(a) != empty at delta = 0),
        # track both group-level C1 on l0 and alert-level C1_any across all_logs!
        c1_any = any(f_int(s, d, n) is not None for (s, d) in all_logs for n in group_pkts)
        c4_strong_any = any(covers_B(surv_int(s, d, n)) for (s, d) in all_logs for n in group_pkts)
        return {
            "C1": c1_all,
            "C1_any": c1_any,
            "C2_joint": c2_joint,
            "C3": c3_all,
            "C4_weak": c4_weak,
            "C4_strong": c4_strong_all,
            "C4_strong_any": c4_strong_any,
        }

    EXPECTED_IMPLICATIONS = {
        ("C1", "C1"): True,
        ("C1", "C2_joint"): False,
        ("C1", "C3"): False,
        ("C1", "C4_weak"): False,
        ("C1", "C4_strong"): False,
        ("C2_joint", "C1"): True,
        ("C2_joint", "C2_joint"): True,
        ("C2_joint", "C3"): False,
        ("C2_joint", "C4_weak"): False,
        ("C2_joint", "C4_strong"): False,
        ("C3", "C1"): True,
        ("C3", "C2_joint"): True,
        ("C3", "C3"): True,
        ("C3", "C4_weak"): False,
        ("C3", "C4_strong"): False,
        ("C4_weak", "C1"): True,      # Table 2 asterisk: guarantees alert-level C1_any != empty at delta=0
        ("C4_weak", "C2_joint"): False,
        ("C4_weak", "C3"): False,
        ("C4_weak", "C4_weak"): True,
        ("C4_weak", "C4_strong"): False,
        ("C4_strong", "C1"): True,
        ("C4_strong", "C2_joint"): False,
        ("C4_strong", "C3"): False,
        ("C4_strong", "C4_weak"): True,
        ("C4_strong", "C4_strong"): True,
    }
    assert len(EXPECTED_IMPLICATIONS) == 25

    # 3a. Exhaustively verify all 11 positive implications across bounded configurations
    grid_configs = []
    for W_t, D_t, B_t in ((4, 0, 1.0), (4, 1, 2.0), (3, 0, 4.0)):
        for s0, d0 in ((-1, 0), (0, 2), (2, 3)):
            for g_pkts in ((-2,), (0,), (-2, 1), (-3, 0)):
                grid_configs.append(eval_predicates(2, W_t, D_t, B_t, (s0, d0), g_pkts, extra_logs=((-2, 2),)))

    for (prem, targ), holds in EXPECTED_IMPLICATIONS.items():
        if holds:
            t_key = "C1_any" if (prem == "C4_weak" and targ == "C1") else targ
            for ev in grid_configs:
                if ev[prem]:
                    assert ev[t_key], f"Implication {prem} => {t_key} failed on {ev}"
            counts["contract_matrix_cells_verified"] += 1

    # 3b. Concrete executable witness counterexamples for ALL 14 non-implications (False cells)
    # Also explicitly verify both point (d=0, any B>0) and coarse (d>=1, B>d) C3 !=> C4_strong separations!
    ev_c3_point = eval_predicates(10, 5, 0, 0.1, (5, 0), (5,))       # d=0 touching u(n)=5=s -> fails for every B>0
    ev_c3_coarse = eval_predicates(10, 10, 0, 3.0, (5, 2), (5,))     # d=2 in [5, 10], fails for B=3 > d=2
    assert ev_c3_point["C3"] and (not ev_c3_point["C4_strong"])
    assert ev_c3_coarse["C3"] and (not ev_c3_coarse["C4_strong"])

    COUNTEREXAMPLES_14 = {
        # C1 row (4 False cells):
        ("C1", "C2_joint"): eval_predicates(109, 20, 0, 1.0, (100, 9), (80, 109)),
        ("C1", "C3"): eval_predicates(10, 5, 0, 1.0, (8, 4), (9,)),
        ("C1", "C4_weak"): eval_predicates(10, 5, 0, 2.0, (5, 0), (5,)),
        ("C1", "C4_strong"): eval_predicates(10, 5, 0, 2.0, (5, 0), (5,)),
        # C2_joint row (3 False cells):
        ("C2_joint", "C3"): eval_predicates(10, 5, 0, 1.0, (8, 4), (8, 9)),
        ("C2_joint", "C4_weak"): eval_predicates(10, 5, 0, 2.0, (5, 0), (4, 5)),
        ("C2_joint", "C4_strong"): eval_predicates(10, 5, 0, 2.0, (5, 0), (4, 5)),
        # C3 row (2 False cells):
        ("C3", "C4_weak"): ev_c3_point,
        ("C3", "C4_strong"): ev_c3_point,
        # C4_weak row (3 False cells — staggered logs covering [-2, 0] and [0, 2] around C1 conflict):
        ("C4_weak", "C2_joint"): eval_predicates(100, 20, 0, 2.0, (90, 9), (73, 96)),
        ("C4_weak", "C3"): eval_predicates(10, 5, 0, 1.0, (8, 5), (9,)),
        ("C4_weak", "C4_strong"): eval_predicates(10, 5, 0, 2.0, (7, 2), (8,), extra_logs=((9, 2),)),
        # C4_strong row (2 False cells — every n in G_l={73,96} satisfies C4_strong at B=2 under SAME l=(90,9), yet span=23>20!):
        ("C4_strong", "C2_joint"): eval_predicates(100, 20, 0, 2.0, (90, 9), (73, 96)),
        ("C4_strong", "C3"): eval_predicates(10, 5, 0, 1.0, (8, 5), (9,)),
    }
    assert len(COUNTEREXAMPLES_14) == 14
    for (prem, targ), ev in COUNTEREXAMPLES_14.items():
        assert EXPECTED_IMPLICATIONS[(prem, targ)] is False
        not_targ = (not ev["C4_strong_any"]) if targ == "C4_strong" else (not ev[targ])
        assert ev[prem] and not_targ, f"Counterexample for {prem} !=> {targ} invalid: {ev}"
        counts["contract_matrix_cells_verified"] += 1
    assert counts["contract_matrix_cells_verified"] == 25


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Run with assertions enabled")
    counts = Counter()
    verify_groups(counts)
    verify_runs_and_optimality(counts)
    verify_prop2_and_matrix(counts)
    for name, count in counts.items():
        print(f"{name}={count}")
