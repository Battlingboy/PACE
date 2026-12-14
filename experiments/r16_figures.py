"""Generate the five academic-style vector figures for the R26 manuscript.

  1. fig_r26_example.pdf   : two completions of one block summary (single column).
  2. fig_r26_overview.pdf  : system overview / framework figure (full text width).
  3. fig_r26_skew.pdf      : feasible log-time band under a shared clock offset (single column).
  4. fig_r26_crossover.pdf : scan-vs.-directory crossover curves & same-predicate output decodes (full width).
  5. fig_r26_costs.pdf     : block DAG vs. bucketed tuples on CAM-LDS (single column).

Figures are drawn at their final print width (240 pt per column, 504 pt full width),
so the point sizes below are the sizes that appear on the page.  Text uses the
paper's own Linux Biolinum / Libertine faces when available.

Supports `--check` mode for `verify.py` (file presence and PDF header only, so the
clean-room check needs no plotting library).
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

NAMES = (
    "fig_r26_example.pdf",
    "fig_r26_overview.pdf",
    "fig_r26_skew.pdf",
    "fig_r26_crossover.pdf",
    "fig_r26_costs.pdf",
)

TEXT = "#1F2A33"
GREY = "#5B6670"
LINE = "#9AA5AF"
PANEL = "#F4F6F8"
BLUE = "#2F5D8A"
BLUE_L = "#E6EEF6"
ORANGE = "#C0662B"
ORANGE_L = "#FAEBDF"
GREEN = "#2F7F62"
GREEN_L = "#E3F1EA"
BAR_GREY = "#B7C0C8"

FS = 7.6      # body label size (pt)
FS_S = 7.0    # secondary label size (pt)
FS_T = 8.0    # panel title size (pt)


def _setup(font_dir: Path | None = None):
    """Arial (TrueType, embedded as Type 42) for labels and STIX for math symbols."""
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    plt.rcParams.update({
        "pdf.fonttype": 42,
        "font.family": "sans-serif",
        "font.sans-serif": ["Arial", "Helvetica", "Liberation Sans", "DejaVu Sans"],
        "mathtext.fontset": "stix",
        "axes.linewidth": 0.6,
        "text.color": TEXT,
    })
    return plt


class Canvas:
    """Top-down point coordinates on a figure of the final printed size."""

    def __init__(self, plt, w, h):
        self.plt = plt
        self.fig = plt.figure(figsize=(w / 72.0, h / 72.0))
        self.ax = self.fig.add_axes([0, 0, 1, 1])
        self.ax.set_xlim(0, w)
        self.ax.set_ylim(h, 0)
        self.ax.axis("off")
        self.r = self.fig.canvas.get_renderer()

    def text(self, x, y, s, size=FS, color=TEXT, ha="left", va="center", weight="normal", style="normal", **kw):
        return self.ax.text(x, y, s, fontsize=size, color=color, ha=ha, va=va,
                            fontweight=weight, fontstyle=style, **kw)

    def width(self, t):
        bb = t.get_window_extent(self.r)
        return bb.width * 72.0 / self.fig.dpi

    def runs(self, x, y, parts, size=FS):
        """Draw consecutive (text, color) runs on one baseline."""
        for s, c in parts:
            t = self.text(x, y, s, size=size, color=c)
            x += self.width(t)
        return x

    def line(self, xs, ys, color=LINE, lw=0.7, ls="solid", z=2):
        self.ax.plot(xs, ys, color=color, lw=lw, ls=ls, zorder=z, solid_capstyle="butt")

    def rect(self, x, y, w, h, fc, ec="none", lw=0.7, ls="solid", r=0.0, z=1):
        from matplotlib.patches import FancyBboxPatch
        style = f"round,pad=0,rounding_size={r}" if r else "square,pad=0"
        self.ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle=style, fc=fc, ec=ec,
                                         lw=lw, ls=ls, zorder=z))

    def arrow(self, x0, y0, x1, y1, color=GREY, lw=0.8, ls="solid"):
        from matplotlib.patches import FancyArrowPatch
        self.ax.add_patch(FancyArrowPatch((x0, y0), (x1, y1), arrowstyle="-|>", mutation_scale=6,
                                          color=color, lw=lw, ls=ls, shrinkA=0, shrinkB=0, zorder=4))

    def badge(self, x, y, n, color=BLUE):
        from matplotlib.patches import Circle
        self.ax.add_patch(Circle((x, y), 4.6, fc=color, ec="none", zorder=5))
        self.text(x, y + 0.2, str(n), size=6.8, color="white", ha="center", weight="bold", zorder=6)

    def save(self, path: Path, png_dir: Path | None):
        self.fig.savefig(path, format="pdf", metadata={"Creator": None, "Producer": None, "CreationDate": None})
        if png_dir:
            self.fig.savefig(png_dir / (path.stem + ".png"), format="png", dpi=300)
        self.plt.close(self.fig)


# ---------------------------------------------------------------- Figure 1
def draw_example(plt, out: Path, png: Path | None):
    c = Canvas(plt, 240, 122)
    c.text(2, 8, r"Block summary:  $b=10$,  $c=13$,  $k=3$", size=FS)
    x_of = lambda t: 92 + (t - 10) * 46
    c.text(2, 24, "event time", size=FS_S, color=GREY)
    for t in range(10, 14):
        c.text(x_of(t), 24, str(t), size=FS_S, color=GREY, ha="center")
        c.line([x_of(t), x_of(t)], [30, 64], color="#D5DBE0", lw=0.5, ls=(0, (2, 2)), z=1)
    for y, lab, t0, col in ((39, "logs 50, 51", 10, BLUE), (55, "log 60", 12, ORANGE)):
        c.text(2, y, lab, size=FS, color=col)
        c.line([x_of(t0), x_of(13)], [y, y], color=col, lw=1.4, z=3)
        c.ax.scatter([x_of(t) for t in range(t0, 14)], [y] * (14 - t0), s=9, color=col, zorder=4, lw=0)
    # booktabs-style table
    c.line([0, 240], [72, 72], color=TEXT, lw=0.7)
    c.text(2, 81, "event times", size=FS_S, color=GREY)
    c.text(122, 81, "first match per event", size=FS_S, color=GREY, ha="center")
    c.text(238, 81, "pairs", size=FS_S, color=GREY, ha="right")
    c.line([0, 240], [87, 87], color=TEXT, lw=0.4)
    for y, mid, pairs in ((97, "11", "2 + 2 + 3 = 7"), (110, "12", "2 + 3 + 3 = 8")):
        c.runs(2, y, [("10, ", TEXT), (mid, ORANGE), (", 13", TEXT)])
        c.text(122, y, "50, 50, 50", ha="center", color=BLUE)
        c.text(238, y, pairs, ha="right")
    c.line([0, 240], [118, 118], color=TEXT, lw=0.7)
    c.save(out, png)


# ---------------------------------------------------------------- Figure 2 (overview)
def _panel(c, x, w, n, title, top=18, h=106):
    c.rect(x, top, w, h, fc=PANEL, ec=LINE, lw=0.6, ls=(0, (2.2, 1.6)), r=3)
    c.badge(x + 9, top + 10, n)
    c.text(x + 17, top + 10.3, title, size=FS_T, weight="bold")


def _doc_icon(c, x, y, col=BLUE):
    from matplotlib.patches import Polygon
    c.ax.add_patch(Polygon([(x, y), (x + 7, y), (x + 10, y + 3), (x + 10, y + 13), (x, y + 13)],
                           closed=True, fc="white", ec=col, lw=0.7, zorder=4))
    for k in range(3):
        c.line([x + 2, x + 8], [y + 5.5 + 2.4 * k, y + 5.5 + 2.4 * k], color=col, lw=0.5, z=5)


def _alert_icon(c, x, y, col=ORANGE):
    from matplotlib.patches import Polygon
    c.ax.add_patch(Polygon([(x + 5.5, y), (x + 11, y + 11), (x, y + 11)], closed=True,
                           fc="white", ec=col, lw=0.8, zorder=4))
    c.text(x + 5.5, y + 7.2, "!", size=6.5, color=col, ha="center", weight="bold", zorder=5)


def _packet_icon(c, x, y, col=GREY):
    for k in range(3):
        c.rect(x + 4 * k, y + 2 + (k % 2) * 3, 3, 7, fc="white", ec=col, lw=0.6, z=4)


def draw_overview(plt, out: Path, png: Path | None):
    W, H = 504, 150
    c = Canvas(plt, W, H)

    # time-of-use annotations (when each stage runs)
    def bracket(x0, x1, label):
        c.line([x0, x0, x1, x1], [12, 9, 9, 12], color=LINE, lw=0.6)
        c.text((x0 + x1) / 2, 4.5, label, size=FS_S, color=GREY, ha="center")

    bracket(70, 180, "PACE ingestion, per epoch")
    bracket(190, 424, "PACE query execution, per alert and event key")

    # inputs
    c.text(31, 24, "Input tables", size=FS_T, weight="bold", ha="center")
    items = ((40, _alert_icon, "probe / alert", r"$\mu$s clock"),
             (64, _doc_icon, "coarse logs", "1 s clock"),
             (88, _packet_icon, "fine events", r"$\mu$s clock"))
    for y, icon, a, b in items:
        icon(c, 1, y - 6)
        c.text(15, y - 2.5, a, size=FS_S)
        c.text(15, y + 5.0, b, size=FS_S, color=GREY)
    c.text(31, 110, "no shared\njoin ID", size=FS_S, color=ORANGE, ha="center", linespacing=1.05)
    c.arrow(61, 71, 69.5, 71)

    # (1) ingest and layout
    x1, w1 = 70, 110
    _panel(c, x1, w1, 1, "Ingest and layout")
    c.text(x1 + 7, 40, r"log buckets $L_q$", size=FS_S)
    for k in range(3):
        c.rect(x1 + 8 + 4 * k, 46 + 3 * k, 48, 6, fc="white", ec=BLUE, lw=0.6, z=3 + k)
    c.text(x1 + 70, 52.5, "one slice\nper epoch", size=FS_S, color=GREY, va="center", linespacing=1.05)
    c.text(x1 + 7, 72, "event blocks, time order", size=FS_S)
    c.rect(x1 + 8, 78, 94, 11, fc="white", ec=BLUE, lw=0.7, z=3)
    c.text(x1 + 55, 83.7, r"directory: $b,\ c,\ k$, IDs", size=FS_S, ha="center", zorder=4)
    for k, lab in enumerate(("times", "slots", "payload")):
        xx = x1 + 8 + k * 32
        c.rect(xx, 95, 30, 10, fc=BLUE_L, ec="none", z=3)
        c.text(xx + 15, 100.2, lab, size=FS_S, color=BLUE, ha="center", zorder=4)
    c.text(x1 + 55, 115, "separate streams", size=FS_S, color=GREY, ha="center")
    c.arrow(x1 + w1, 71, 189.5, 71)

    # (2) compile output changes
    x2, w2 = 190, 122
    _panel(c, x2, w2, 2, "Compile changes")
    ax0, ax1 = x2 + 20, x2 + w2 - 8
    bars = ((ax0 + 4, ax0 + 54, 41), (ax0 + 28, ax0 + 80, 49), (ax0 + 48, ax0 + 90, 57))
    for i, (a, b, y) in enumerate(bars, 1):
        c.text(x2 + 7, y, rf"$J_{i}$", size=FS_S, color=BLUE)
        c.line([a, b], [y, y], color=BLUE, lw=2.0, z=3)
    ticks = sorted({a for a, _, _ in bars} | {b for _, b, _ in bars})
    for t in ticks:
        c.line([t, t], [36, 64], color=ORANGE, lw=0.6, ls=(0, (1.6, 1.4)), z=2)
    c.line([ax0, ax1], [64, 64], color=GREY, lw=0.6)
    c.text((ax0 + ax1) / 2, 72, r"change ticks $\Delta_\psi$", size=FS_S, color=ORANGE, ha="center")
    c.line([x2 + 7, x2 + w2 - 7], [80, 80], color=LINE, lw=0.5, ls=(0, (2, 1.5)))
    for k, (lab, sym) in enumerate((("first match", r"$\Delta_{\mathrm{owner}}$"),
                                    ("pair count", r"$\Delta_f$"),
                                    ("all matches", r"$\Delta_{\mathcal{B}}$"))):
        y = 89 + 11 * k
        c.text(x2 + 9, y, lab, size=FS_S)
        c.text(x2 + w2 - 9, y, sym, size=FS, ha="right")
    c.arrow(x2 + w2, 71, 321.5, 71)

    # (3) certify blocks
    x3, w3 = 322, 102
    _panel(c, x3, w3, 3, "Certify blocks")
    ya = 62
    c.line([x3 + 8, x3 + w3 - 8], [ya, ya], color=GREY, lw=0.6)
    tick = x3 + 58
    c.line([tick, tick], [46, ya + 11], color=ORANGE, lw=0.8, ls=(0, (1.6, 1.4)), z=5)
    c.text(tick, 41, "change", size=FS_S, color=ORANGE, ha="center")
    c.rect(x3 + 8, ya - 7, 36, 14, fc=GREEN_L, ec=GREEN, lw=0.8, z=3)
    c.text(x3 + 26, ya, "block A", size=FS_S, color=GREEN, ha="center", zorder=4)
    c.rect(x3 + 50, ya - 7, 44, 14, fc=ORANGE_L, ec=ORANGE, lw=0.8, z=3)
    c.text(x3 + 76, ya, "block B", size=FS_S, color=ORANGE, ha="center", zorder=6)
    c.text(x3 + 26, 83, "answer from\nsummary", size=FS_S, color=GREEN, ha="center", linespacing=1.05)
    c.text(x3 + 75, 83, "decode\ntimestamps", size=FS_S, color=ORANGE, ha="center", linespacing=1.05)
    c.text(x3 + w3 / 2, 103, r"$(b, c] \cap \Delta_\psi = \emptyset$ ?", size=FS, ha="center")
    c.text(x3 + w3 / 2, 115, r"$P_1, Z, \mathcal{L}_{\mathrm{in}}:\ \leq 2K + B_{\mathrm{ov}}$", size=FS_S, color=GREY, ha="center")
    c.arrow(x3 + w3, 71, 433.5, 71)

    # (4) results
    x4, w4 = 434, 70
    _panel(c, x4, w4, 4, "Results")
    outs = ("first matches", "pair counts", "group intervals", "match graph")
    for k, s in enumerate(outs):
        y = 41 + 12 * k
        c.rect(x4 + 7, y - 2.2, 4.4, 4.4, fc=BLUE, ec="none", z=3)
        c.text(x4 + 15, y, s, size=FS_S)
    c.line([x4 + 7, x4 + w4 - 7], [93, 93], color=LINE, lw=0.5, ls=(0, (2, 1.5)))
    c.rect(x4 + 7, 103 - 2.2, 4.4, 4.4, fc="white", ec=GREY, lw=0.6, z=3)
    c.text(x4 + 15, 103, "raw bytes", size=FS_S, color=GREY)
    c.text(x4 + 15, 112, "on request", size=FS_S, color=GREY)

    # persistent substrate
    c.rect(70, 131, 434, 15, fc="white", ec=LINE, lw=0.6, r=2)
    c.text(287, 138.7, "SQLite B-trees and write-ahead log: one writer, snapshot readers, "
                       "epoch-based retention", size=FS_S, color=GREY, ha="center")
    c.line([125, 125], [124, 131], color=LINE, lw=0.6)
    c.save(out, png)


# ---------------------------------------------------------------- Figure 3 (skew)
def draw_skew(plt, out: Path, png: Path | None):
    from matplotlib.patches import Polygon
    c = Canvas(plt, 240, 118)
    left, pp, qq, end = 34, 92, 170, 232
    top, bt = 22, 88
    c.ax.add_patch(Polygon([(left, bt), (pp, bt), (end, top), (qq, top)], closed=True,
                           fc=BLUE_L, ec="none", zorder=1))
    for y in (top, bt):
        c.line([left, end], [y, y], color="#D5DBE0", lw=0.5)
    c.text(left - 4, top, r"$a_+$", size=FS, ha="right")
    c.text(left - 4, bt, r"$a_-$", size=FS, ha="right")
    for x, n in ((pp, "P"), (qq, "Q")):
        c.line([x, x], [12, 97], color=GREY, lw=0.6, ls=(0, (2, 2)))
        c.text(x, 104, rf"${n}$", size=FS, ha="center")
    c.line([left, qq, end], [bt, top, top], color=BLUE, lw=1.2, z=3)
    c.line([left, pp, end], [bt, bt, top], color=ORANGE, lw=1.2, z=3)
    c.text(70, 47, r"$v(t)$", size=FS, color=BLUE, ha="center")
    c.text(206, 60, r"$u(t)$", size=FS, color=ORANGE, ha="center")
    for x0, x1, s in ((left, pp, "expands"), (pp, qq, "shifts"), (qq, end, "contracts")):
        c.text((x0 + x1) / 2, 8, s, size=FS_S, color=GREY, ha="center")
    sx = 124
    v = bt + (top - bt) * (sx - left) / (qq - left)
    u = bt + (top - bt) * (sx - pp) / (end - pp)
    c.line([sx, sx], [v, u], color=TEXT, lw=1.0, z=4)
    c.ax.scatter([sx, sx], [v, u], s=8, color=TEXT, zorder=5, lw=0)
    c.text(sx + 4, (u + v) / 2 + 2, r"$A \cap B(t)$", size=FS_S, zorder=5)
    c.arrow(left, 97, end + 4, 97, color=GREY, lw=0.6)
    c.text((left + end) / 2, 113, r"event time $t$", size=FS_S, color=GREY, ha="center")
    c.save(out, png)


# ---------------------------------------------------------------- Figure 4 (crossover & output ladder)
def draw_crossover(plt, results_dir: Path, out: Path, png: Path | None):
    r15 = json.loads((results_dir / "r15_scan_crossover.json").read_bytes())["summary_by_k"]
    r17 = json.loads((results_dir / "r17_novelty_controls.json").read_bytes())["projection_ladder"]["cases"]

    fig = plt.figure(figsize=(504 / 72.0, 142 / 72.0))
    xs = list(range(len(r15)))
    xtick_labs = [
        f"{r['K'] // 1024}K\n({r['split_pct_median']:.0f}%)" if r["K"] >= 1024
        else f"{r['K']}\n({r['split_pct_median']:.1f}%)"
        for r in r15
    ]

    # (a) Uncompressed array crossover
    ax1 = fig.add_axes([0.062, 0.25, 0.255, 0.59])
    y_dir = [r["methods"]["directory"]["median_us"] for r in r15]
    y_scn = [r["methods"]["scan"]["median_us"] for r in r15]
    y_gal = [r["methods"]["gallop"]["median_us"] for r in r15]
    ax1.plot(xs, y_dir, "-o", color=BLUE, lw=1.3, ms=3.5, label="PACE (certified)")
    ax1.plot(xs, y_scn, "--s", color=GREY, lw=1.1, ms=3.2, label="Sequential scan")
    ax1.plot(xs, y_gal, ":^", color=ORANGE, lw=1.1, ms=3.5, label="Gallop search")
    ax1.set_yscale("log")
    ax1.set_ylim(9, 10500)
    ax1.set_xticks(xs)
    ax1.set_xticklabels(xtick_labs, fontsize=6.5, color=TEXT)
    ax1.tick_params(axis="both", labelsize=6.7, length=2.2, color=GREY)
    ax1.set_ylabel("Latency (\u03bcs, log scale)", fontsize=FS_S, color=TEXT, labelpad=2)
    ax1.set_xlabel("Buckets $K$ (split blocks %)", fontsize=FS_S, color=TEXT, labelpad=2)
    ax1.set_title("(a) Uncompressed array ($2^{20}$ events)", fontsize=FS, fontweight="bold", pad=5, color=TEXT)
    for sp in ("top", "right"):
        ax1.spines[sp].set_visible(False)
    for sp in ("left", "bottom"):
        ax1.spines[sp].set_color(LINE)
    ax1.grid(axis="y", color="#E6EAEE", lw=0.5)
    ax1.legend(loc="lower right", frameon=False, fontsize=6.5, handlelength=1.8, labelspacing=0.22)
    ax1.annotate("scan overtakes\n(16 cuts/block)", xy=(4, y_scn[4]), xytext=(2.15, 4500),
                 fontsize=6.3, color=GREY, arrowprops=dict(arrowstyle="->", color=LINE, lw=0.6))

    # (b) Compressed LEB128 delta stream crossover
    ax2 = fig.add_axes([0.382, 0.25, 0.255, 0.59])
    yl_dir = [r["methods"]["dir_leb"]["median_us"] for r in r15]
    yl_scn = [r["methods"]["scan_leb"]["median_us"] for r in r15]
    ax2.plot(xs, yl_dir, "-o", color=BLUE, lw=1.3, ms=3.5, label="PACE-LEB")
    ax2.plot(xs, yl_scn, "--s", color=GREY, lw=1.1, ms=3.2, label="Scan-LEB")
    ax2.set_yscale("log")
    ax2.set_ylim(9, 10500)
    ax2.set_xticks(xs)
    ax2.set_xticklabels(xtick_labs, fontsize=6.5, color=TEXT)
    ax2.tick_params(axis="both", labelsize=6.7, length=2.2, color=GREY)
    ax2.set_xlabel("Buckets $K$ (split blocks %)", fontsize=FS_S, color=TEXT, labelpad=2)
    ax2.set_title("(b) LEB128 delta stream ($2^{20}$ events)", fontsize=FS, fontweight="bold", pad=5, color=TEXT)
    for sp in ("top", "right"):
        ax2.spines[sp].set_visible(False)
    for sp in ("left", "bottom"):
        ax2.spines[sp].set_color(LINE)
    ax2.grid(axis="y", color="#E6EAEE", lw=0.5)
    ax2.legend(loc="lower right", frameon=False, fontsize=6.5, handlelength=1.8, labelspacing=0.22)
    ax2.annotate("50\u00d7 faster\n(21 vs. 1,069 \u03bcs)", xy=(0, yl_dir[0]), xytext=(0.62, 13.5),
                 fontsize=6.3, color=BLUE, arrowprops=dict(arrowstyle="->", color=BLUE, lw=0.6))
    ax2.annotate("crossover\n(98% split)", xy=(3, yl_scn[3]), xytext=(1.55, 3400),
                 fontsize=6.3, color=GREY, arrowprops=dict(arrowstyle="->", color=LINE, lw=0.6))

    # (c) Same-predicate output-projection decode share on SQLite stores
    ax3 = fig.add_axes([0.695, 0.25, 0.292, 0.59])
    cohorts = [("CAM-LDS", "caml"), ("CPTC D1", "cptc"), ("Nezha", "nezha")]
    p2_pct, all_pct, own_pct = [], [], []
    for _lbl, key in cohorts:
        d = r17[key]["decoded_blocks_by_projection"]
        tot = max(1, d["predicate_only_zonemap"])
        p2_pct.append(100.0 * d["owner_intervals_c1_p2"] / tot)
        all_pct.append(100.0 * d["all_matches_delta_b"] / tot)
        own_pct.append(100.0 * d["first_match_p1_delta_owner"] / tot)

    gx = [0.0, 1.15, 2.30]
    bw = 0.28
    ax3.axhline(100.0, color=LINE, lw=0.8, ls=(0, (2.2, 1.6)), zorder=1)
    ax3.text(-0.46, 102.2, "Zone map / predicate-only (100%)", fontsize=6.0, color=GREY)
    b1 = ax3.bar([g - bw for g in gx], p2_pct, width=bw * 0.92, color=ORANGE, label=r"Intervals ($P_2$)", zorder=3)
    b2 = ax3.bar(gx, all_pct, width=bw * 0.92, color=GREEN, label=r"All matches ($\Delta_{\mathcal{B}}$)", zorder=3)
    b3 = ax3.bar([g + bw for g in gx], own_pct, width=bw * 0.92, color=BLUE, label=r"First match ($P_1$)", zorder=3)
    for bars in (b1, b2, b3):
        for bar in bars:
            h = bar.get_height()
            txt = f"{h:.1f}" if h < 25.0 else f"{h:.0f}"
            ax3.text(bar.get_x() + bar.get_width() / 2, h + 2.0, txt,
                     ha="center", va="bottom", fontsize=5.3, color=TEXT)
    ax3.set_xlim(-0.52, 2.82)
    ax3.set_ylim(0, 122)
    ax3.set_yticks([0, 25, 50, 75, 100])
    ax3.set_xticks(gx)
    ax3.set_xticklabels([c[0] for c in cohorts], fontsize=FS_S, color=TEXT)
    ax3.tick_params(axis="y", labelsize=6.7, length=2.2, color=GREY)
    ax3.tick_params(axis="x", length=0, pad=3)
    ax3.set_ylabel("Blocks decoded (%)", fontsize=FS_S, color=TEXT, labelpad=1)
    ax3.set_title("(c) PACE decodes by SELECT output", fontsize=FS, fontweight="bold", pad=5, color=TEXT)
    for sp in ("top", "right"):
        ax3.spines[sp].set_visible(False)
    for sp in ("left", "bottom"):
        ax3.spines[sp].set_color(LINE)
    ax3.legend(loc="upper center", bbox_to_anchor=(0.48, 0.80), frameon=False,
               fontsize=6.0, handlelength=1.0, labelspacing=0.18)

    fig.savefig(out, format="pdf", metadata={"Creator": None, "Producer": None, "CreationDate": None})
    if png:
        fig.savefig(png / (out.stem + ".png"), format="png", dpi=300)
    plt.close(fig)


# ---------------------------------------------------------------- Figure 5 (costs)
def draw_costs(plt, out: Path, png: Path | None):
    fig = plt.figure(figsize=(240 / 72.0, 92 / 72.0))
    specs = (("structural memory", "MiB", 0.49, 20.26, "0.49", "20.26", "41.1\u00d7 less"),
             ("structural queries", "ms", 0.050, 2.344, "0.050", "2.344", "47\u00d7 faster"),
             ("full workload", "ms", 60.22, 66.83, "60.22", "66.83", "1.11\u00d7 faster"))
    lefts = (0.03, 0.36, 0.69)
    for (title, unit, dag, tup, f_dag, f_tup, ratio), lx in zip(specs, lefts):
        ax = fig.add_axes([lx, 0.20, 0.28, 0.58])
        ax.bar([0, 1], [dag, tup], width=0.62, color=[BLUE, BAR_GREY], edgecolor="none")
        top = max(dag, tup)
        ax.set_ylim(0, top * 1.32)
        for x, v, lab in ((0, dag, f_dag), (1, tup, f_tup)):
            ax.text(x, v + top * 0.05, lab, ha="center", va="bottom", fontsize=FS_S, color=TEXT)
        ax.set_xticks([0, 1])
        ax.set_xticklabels(["PACE", "tuples"], fontsize=FS_S, color=TEXT)
        ax.tick_params(axis="x", length=0, pad=2)
        ax.set_yticks([])
        for s in ("left", "right", "top"):
            ax.spines[s].set_visible(False)
        ax.spines["bottom"].set_color(GREY)
        ax.set_xlim(-0.6, 1.6)
        fig.text(lx + 0.14, 0.93, f"{title} ({unit})", ha="center", va="center", fontsize=FS_S, color=TEXT)
        fig.text(lx + 0.14, 0.835, ratio, ha="center", va="center", fontsize=FS_S, color=GREY)
    fig.savefig(out, format="pdf", metadata={"Creator": None, "Producer": None, "CreationDate": None})
    if png:
        fig.savefig(png / (out.stem + ".png"), format="png", dpi=300)
    plt.close(fig)


def generate_all(paper_dir: Path, png_dir: Path | None, font_dir: Path | None):
    plt = _setup(font_dir)
    results_dir = paper_dir.resolve().parent / "results"
    draw_example(plt, paper_dir / NAMES[0], png_dir)
    draw_overview(plt, paper_dir / NAMES[1], png_dir)
    draw_skew(plt, paper_dir / NAMES[2], png_dir)
    draw_crossover(plt, results_dir, paper_dir / NAMES[3], png_dir)
    draw_costs(plt, paper_dir / NAMES[4], png_dir)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--paper-dir", type=Path, required=True)
    ap.add_argument("--png-dir", type=Path, default=None)
    ap.add_argument("--font-dir", type=Path, default=None)
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()
    if args.check:
        for nm in NAMES:
            p = args.paper_dir / nm
            if not p.is_file() or p.stat().st_size < 1024 or not p.read_bytes().startswith(b"%PDF-"):
                raise ValueError(f"Missing or invalid figure: {p}")
        return
    generate_all(args.paper_dir, args.png_dir, args.font_dir)
    print(f"Generated {len(NAMES)} figures in {args.paper_dir}")


if __name__ == "__main__":
    main()
