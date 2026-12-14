"""Generate the paper's vector plot from root-level R5 counters and paired timings."""
import argparse
from hashlib import sha256
import json
import math
from pathlib import Path
from statistics import median
import subprocess

from reportlab.lib.colors import HexColor
from reportlab.pdfgen.canvas import Canvas


CASES = (("ait_fox", "Fox window"), ("ait_rm", "RM window"), ("mta", "MTA"),
         ("ait_fox_full", "Fox full"), ("ait_rm_full", "RM full"), ("caml", "CAM-LDS"))
TEAL, PURPLE, BLACK, GRAY, GRID = "#007F73", "#7850A1", "#1D2631", "#4C5762", "#D6DCE1"
WIDTH, HEIGHT = 526, 173


def positive_row(data, keys, sql, name):
    roots = [str(i) for i in keys if data["receipts"]["P3"][str(i)]["packets"] > 0]
    if not roots:
        raise ValueError(f"{name}: no eligible positive roots")
    stats = data["logical_counters"]
    times = data["times_ns"]
    byte_names = ("exact_bytes", "nav_bytes", "directory_id_bytes")
    row = {"name": name, "roots": len(roots)}
    for proj in ("P1", "P3"):
        def metadata_bytes(plan):
            return sum(stats[i][plan][k] for i in roots for k in byte_names)
        old, new = proj + "_run_sweep", proj + "_directory"
        old_bytes = metadata_bytes(old)
        if old_bytes <= 0:
            raise ValueError(f"{name}/{proj}: ratio to zero exact+navigation bytes")
        row[proj + "_retained_pct"] = 100 * metadata_bytes(new) / old_bytes
        ratios = []
        for r in range(9):
            num = sum(times[i][old][r] for i in roots)
            den = sum(times[i][new][r] for i in roots)
            ratios.append(num / den)
        row[proj + "_samefile"] = median(ratios)
    paired = []
    for r in range(9):
        num = sum(min(times[i][p][r] for p in sql) for i in roots)
        den = sum(times[i]["P3_directory"][r] for i in roots)
        paired.append(num / den)
    row["P3_sql"] = [min(paired), median(paired), max(paired)]
    return row


def read_values(cptc, stores):
    sql = ("range_join", "index_first", "guarded_range_join", "guarded_index_first", "separated", "inline")
    values = [positive_row(cptc, cptc["manifest"]["draw_order"], sql, "CPTC")]
    for name, label in CASES:
        record = stores["cases"][name]
        values.append(positive_row(record, record["roots"], ("separate_1", "inline_1"), label))
    return values


def text(c, x, y, value, size=7.5, *, bold=False, align="left", color=BLACK):
    c.setFillColor(HexColor(color))
    c.setFont("Times-Bold" if bold else "Times-Roman", size)
    fn = {"left": c.drawString, "right": c.drawRightString, "center": c.drawCentredString}[align]
    fn(x, y, value)


def line(c, x1, y1, x2, y2, color=GRID, width=0.45, dashed=False):
    c.saveState()
    c.setLineWidth(width)
    c.setStrokeColor(HexColor(color))
    if dashed:
        c.setDash(1.9, 1.5)
    c.line(x1, y1, x2, y2)
    c.restoreState()


def mark(c, x, y, proj):
    c.setFillColor(HexColor(TEAL if proj == "P1" else PURPLE))
    if proj == "P1":
        c.circle(x, y, 2.3, fill=1, stroke=0)
    else:
        c.rect(x - 2.2, y - 2.2, 4.4, 4.4, fill=1, stroke=0)


def log_scale(x0, x1, values):
    if not values or min(values) <= 0:
        raise ValueError("Time ratios must be positive")
    lo = min(0, min(math.log2(v) for v in values))
    hi = max(0, max(math.log2(v) for v in values))
    step = next((step for step in (0.25, 0.5, 1, 2, 4, 8) if (hi-lo)/step <= 3.5), 16)
    a = math.floor(lo/step)
    b = math.ceil(hi/step)
    if a == b:
        a, b = a - 1, b + 1
    ticks = [2**(j*step) for j in range(a, b+1)]
    def place(v):
        return x0 + (x1-x0)*(math.log2(v)/step - a)/(b-a)
    return place, ticks


def ticks_and_grid(c, x, ticks, label, equality):
    for v in ticks:
        reference = math.isclose(v, equality)
        line(c, x(v), 28, x(v), 137, GRAY if reference else GRID, 0.8 if reference else 0.4,
             dashed=reference)
        text(c, x(v), 17, label(v), 6.9, align="center", color=GRAY)


def chart(values, out):
    # Store the data signature in metadata for semantic verification across PDF writer versions.
    fingerprint = sha256(json.dumps(values, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    c = Canvas(str(out), pagesize=(WIDTH, HEIGHT), invariant=1, pageCompression=1)
    c.setTitle("Metadata reads and elapsed time for witnessed alerts")
    c.setAuthor("Anonymous authors")
    c.setSubject("R5-plot-data " + fingerprint)
    titles = [(76, "(a) Metadata bytes retained"), (235, "(b) Sweep / directory time"),
              (391, "(c) Best SQL / directory")]
    for x, title in titles:
        text(c, x, 158, title, 8.9, bold=True)
    text(c, 0, 143, "Store (positive roots)", 7.0, color=GRAY)
    text(c, 76, 143, "% of same-file sweep", 7.0, color=GRAY)
    text(c, 235, 143, "Median paired batch ratio", 7.0, color=GRAY)
    text(c, 391, 143, "P3, one core, nine rounds", 7.0, color=GRAY)
    end_pct = max(100, 25 * math.ceil(max(r[p+"_retained_pct"] for r in values for p in ("P1", "P3"))/25))
    pctx = lambda pct: 79 + 127 * pct/end_pct
    pticks = sorted({0, end_pct/2, 100, end_pct})
    ticks_and_grid(c, pctx, pticks, lambda v: f"{v:g}", 100)
    timex, tt = log_scale(239, 364, [r[p+"_samefile"] for r in values for p in ("P1", "P3")])
    sqlx, st = log_scale(397, 515, [v for r in values for v in r["P3_sql"]])
    fmt = lambda v: f"{v:.2g}" if v < 10 else f"{v:g}"
    ticks_and_grid(c, timex, tt, fmt, 1)
    ticks_and_grid(c, sqlx, st, fmt, 1)
    for idx, row in enumerate(values):
        y = 130 - 15.6 * idx
        text(c, 0, y-2.2, f'{row["name"]} ({row["roots"]})', 7.5)
        if idx == 0:
            line(c, 0, y-7.8, WIDTH-2, y-7.8, GRID, 0.4)
        for proj, dy in (("P1", 2.8), ("P3", -2.8)):
            mark(c, pctx(row[proj+"_retained_pct"]), y+dy, proj)
            mark(c, timex(row[proj+"_samefile"]), y+dy, proj)
        low, midpoint, high = row["P3_sql"]
        line(c, sqlx(low), y, sqlx(high), y, PURPLE, 1.05)
        for v in (low, high):
            line(c, sqlx(v), y-1.8, sqlx(v), y+1.8, PURPLE, 0.85)
        mark(c, sqlx(midpoint), y, "P3")
    mark(c, 80, 5, "P1")
    text(c, 86, 2.8, "P1  parent IDs", 7.0)
    mark(c, 161, 5, "P3")
    text(c, 167, 2.8, "P3  full evidence", 7.0)
    text(c, 393, 2.8, "Range shows measured rounds", 7.0, color=GRAY)
    c.showPage()
    c.save()
    return fingerprint


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    for key in ("cptc", "stores", "out"):
        ap.add_argument("--" + key, required=True, type=Path)
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()
    values = read_values(json.loads(args.cptc.read_bytes()), json.loads(args.stores.read_bytes()))
    if args.check:
        signature = sha256(json.dumps(values, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        metadata = subprocess.check_output(["pdfinfo", str(args.out)], text=True)
        if "R5-plot-data " + signature not in metadata:
            raise ValueError("Figure metadata differs from the raw root counters and timings")
        extracted = subprocess.check_output(["pdftotext", "-layout", str(args.out), "-"], text=True)
        for r in values:
            if f'{r["name"]} ({r["roots"]})' not in extracted:
                raise ValueError(f"Figure lacks measured cohort {r['name']}")
    else:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        chart(values, args.out)


if __name__ == "__main__":
    main()
