"""Shared paired measurement and rebuild accounting for the R5 experiments."""
from contextlib import closing
from functools import partial
import gc
import json
import math
import os
from pathlib import Path
import random
import shutil
from statistics import mean, median, stdev
import time

from cptc_transfer import hash_file
from matched_plans import group_intersections, readonly, receipt


CACHE_KIB = 65536
MODES = ("always_time", "run_sweep", "directory")
COUNTERS = ("native_kernel", "pinned_epoch", "block_visits", "exact_blocks", "exact_bytes",
            "nav_bytes", "body_blocks", "subchunks_read", "comp_bytes_decompressed",
            "uncomp_bytes_decompressed", "empty_shortcuts", "nav_certified_blocks", "directory_id_bytes")


def save(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(data, separators=(",", ":")) + "\n", encoding="utf-8")
    tmp.replace(path)


def freeze(path, data):
    if path.exists():
        if json.loads(path.read_bytes()) != data:
            raise ValueError(f"Frozen manifest differs at {path}")
    else:
        save(path, data)


def layout(path):
    with closing(readonly(path)) as db:
        pages = db.execute("PRAGMA page_count").fetchone()[0]
        page_size = db.execute("PRAGMA page_size").fetchone()[0]
        allocated = dict(db.execute("SELECT name,sum(pgsize) FROM dbstat GROUP BY name"))
        return {"bytes": path.stat().st_size, "pages": pages, "page_size": page_size,
                "allocated_bytes_by_object": allocated}


def ensure_copy(original, target, engine_dir, store_type):
    """Cold inputs are checkpointed artifact databases. Only modify the experiment copy."""
    target.parent.mkdir(parents=True, exist_ok=True)
    if original.resolve() == target.resolve():
        raise ValueError("Upgrade needs a private target")
    if Path(str(original) + "-wal").exists() and Path(str(original) + "-wal").stat().st_size:
        raise ValueError("Input has uncheckpointed WAL records")
    marker = target.with_suffix(".build.json")
    signature = {"original_sha256": hash_file(original),
                 "engine_sha256": hash_file(engine_dir / "unified_witness_store.py")}
    if marker.exists() and target.exists():
        data = json.loads(marker.read_bytes())
        if all(data[key] == value for key, value in signature.items()) and data["upgraded_sha256"] == hash_file(target):
            return data
        raise ValueError(f"Build marker conflicts with {target}. Use a fresh target directory.")
    stage = target.with_suffix(".building.sqlite")
    if stage.exists() or target.exists():
        raise FileExistsError(f"Unfinished or untracked copy: {stage} or {target}")
    before = layout(original)
    shutil.copyfile(original, stage)
    with closing(store_type.open(stage, readonly=False, cache_kib=CACHE_KIB, use_native=False)) as st:
        begin = time.perf_counter_ns()
        st.build_directory_summaries()
        st.checkpoint_truncate()
        elapsed = time.perf_counter_ns() - begin
    after = layout(stage)
    if Path(str(stage) + "-wal").exists() and Path(str(stage) + "-wal").stat().st_size:
        raise ValueError("Uncheckpointed upgraded copy")
    stage.replace(target)
    build = {**signature, "before": before, "after": after, "delta_bytes": after["bytes"] - before["bytes"],
             "build_and_checkpoint_ns": elapsed, "upgraded_sha256": hash_file(target)}
    save(marker, build)
    return build


def native_query(store, projection, mode, widths, aid):
    full = projection == "P3"
    if full:
        logs, edges, intervals, size, sha, groups, stats = store.query(
            aid, clock="possible", uncertainty_us=widths, window=30_000_000, response_slack_us=1_000_000,
            want_raw=True, want_intervals=True, want_groups=True, mode=mode)
        return (logs, edges, intervals, size, sha, groups), stats
    logs, edges, intervals, size, sha, stats = store.query(
        aid, clock="possible", uncertainty_us=widths, window=30_000_000, response_slack_us=1_000_000,
        want_raw=False, want_intervals=False, mode=mode)
    return (logs, edges, intervals, size, sha, []), stats


def native_plans(stack, store_type, path, widths):
    execute, projection = {}, {}
    for proj in ("P1", "P3"):
        for mode in MODES:
            name = proj + "_" + mode
            st = stack.enter_context(closing(store_type.open(path, readonly=True, cache_kib=CACHE_KIB, use_native=True)))
            if not st.native_enabled or st.db.execute("PRAGMA cache_size").fetchone() != (-CACHE_KIB,):
                raise RuntimeError("Expected the C11 kernel and a 64 MiB pager budget")
            execute[name] = st.make_fast_plan(proj, mode, widths)
            projection[name] = proj
    return execute, projection


def schedule(roots, plans, reps, seed):
    rng = random.Random(seed)
    result = []
    for _ in range(reps + 1):
        epoch = list(roots)
        rng.shuffle(epoch)
        rows = []
        for aid in epoch:
            order = list(plans)
            rng.shuffle(order)
            rows.append([aid, order])
        result.append(rows)
    return result


def warm(roots, execute, projections, truth, schedule_rows, audit, *, collect_cpu=False):
    timings = {str(i): {p: [] for p in execute} for i in roots}
    cpu = {str(i): {p: [] for p in execute} for i in roots} if collect_cpu else {}
    counters = {str(i): {} for i in roots}
    masks = []
    unknown = set()
    gc_enabled = gc.isenabled()
    try:
        gc.disable()
        for rep, rows in enumerate(schedule_rows):
            for aid, plans in rows:
                for name in plans:
                    call = execute[name]
                    if collect_cpu:
                        cpu_start = time.process_time_ns()
                    begin = time.perf_counter_ns()
                    answer, stats = call(aid)
                    elapsed = time.perf_counter_ns() - begin
                    if collect_cpu:
                        cpu_ns = time.process_time_ns() - cpu_start
                    key = str(aid)
                    if receipt(answer, projections[name]) != truth[projections[name]][key]:
                        raise ValueError(f"Source receipt mismatch: {aid}/{name}/{rep}")
                    if stats is not None:
                        if stats.get("native_kernel") != 1:
                            raise RuntimeError(f"Native query unavailable: {aid}/{name}/{rep}")
                        logical = {k: stats[k] for k in COUNTERS}
                        unknown.update(set(stats) - set(COUNTERS))
                        if rep == 0:
                            counters[key][name] = logical
                        elif counters[key][name] != logical:
                            raise ValueError(f"Logical counters changed: {aid}/{name}/{rep}")
                    if rep:
                        timings[key][name].append(elapsed)
                        if collect_cpu:
                            cpu[key][name].append(cpu_ns)
                    del answer, stats
            masks.append(audit())
            print(f"checked round {rep}/{len(schedule_rows)-1}", flush=True)
    finally:
        if gc_enabled:
            gc.enable()
    return {"times_ns": timings, "process_cpu_ns": cpu, "logical_counters": counters, "other_counter_names": sorted(unknown),
            "thread_masks": masks}


def compare(times, roots, competitors, target, population=None):
    """SQL oracle selects separately in each matched root/round. Report two distinct estimands."""
    sums_x, sums_y, means_x, means_y, root_ratio = [], [], [], [], []
    for aid in roots:
        t = times[str(aid)]
        x = [min(d) for d in zip(*(t[p] for p in competitors))]
        y = t[target]
        means_x.append(mean(x))
        means_y.append(mean(y))
        root_ratio.append(median(a / b for a, b in zip(x, y)))
        sums_x.append(x)
        sums_y.append(y)
    batch_x = list(map(sum, zip(*sums_x)))
    batch_y = list(map(sum, zip(*sums_y)))
    ratios = [x / y for x, y in zip(batch_x, batch_y)]
    ratio = sum(means_x) / sum(means_y)
    report = {"target": target, "competitors": list(competitors), "roots": len(roots),
              "comparator_batch_ns": batch_x, "target_batch_ns": batch_y, "paired_batch_ratios": ratios,
              "batch_median": median(ratios), "root_median_ratio": median(root_ratio),
              "root_wins": sum(r > 1 for r in root_ratio), "root_ties": sum(r == 1 for r in root_ratio),
              "pooled_ratio": ratio}
    if population is not None:
        # Taylor-linearized variance of a ratio of sample means under SRS without replacement.
        residual = [x - ratio * y for x, y in zip(means_x, means_y)]
        se = math.sqrt((1-len(roots)/population)/len(roots)) * stdev(residual) / mean(means_y)
        report["srs_ratio_95_normal"] = [ratio - 1.96 * se, ratio + 1.96 * se]
    return report


def counters_summary(counters, roots):
    result = {}
    for name in counters[str(roots[0])]:
        rows = [counters[str(aid)][name] for aid in roots]
        totals = {k: sum(row[k] for row in rows) for k in COUNTERS if k not in ("native_kernel", "pinned_epoch")}
        totals["exact_nav_and_id_bytes"] = totals["nav_bytes"] + totals["directory_id_bytes"] + totals["exact_bytes"]
        result[name] = totals
    return result


def absolute_batches(times, roots):
    return {p: list(map(sum, zip(*(times[str(a)][p] for a in roots)))) for p in times[str(roots[0])]}
