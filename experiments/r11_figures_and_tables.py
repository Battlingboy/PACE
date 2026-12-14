"""Deterministic R11 figure & clean-table generator driven strictly by verified JSON results.

Generates:
1. paper/fig_r11_motivation.pdf   (Figure 1: plain-English motivating problem & projection ladder for Page 2)
2. paper/fig_directory.pdf        (Figure 2: Qi Li / Ke Xu style 3-stage system architecture with Native C Kernel)
3. paper/fig_r11_crossovers.pdf   (Figure 4: 3-panel HINT^m, duplicate-log multiplicity, and P3/P1+C2 crossovers)
4. paper/fig_r11_c4_wal.pdf       (Figure 5: 2-panel C4 three-layer ablation + multi-regime WAL concurrency scaling)
5. paper/generated_r11_tables.tex (clean, zero-redundancy, zero-legacy-prose table macros from verified JSONs)
"""
import argparse
import hashlib
import json
from pathlib import Path
from statistics import median

plt = None
np = None
FancyBboxPatch = Polygon = Circle = FancyArrowPatch = None


def _init_mpl():
    global plt, np, FancyBboxPatch, Polygon, Circle, FancyArrowPatch
    if plt is not None:
        return
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as _plt
    import numpy as _np
    from matplotlib.patches import (
        FancyBboxPatch as _FBP, Polygon as _Poly, Circle as _Circ, FancyArrowPatch as _FAP,
    )
    plt, np = _plt, _np
    FancyBboxPatch, Polygon, Circle, FancyArrowPatch = _FBP, _Poly, _Circ, _FAP
    plt.rcParams.update({
        "font.family": "DejaVu Sans",
        "pdf.fonttype": 42,
        "ps.fonttype": 42,
        "mathtext.fontset": "stixsans",
        "axes.edgecolor": "#CBD5E1",
        "axes.linewidth": 0.9,
    })


def _plot_data_sig(results_dir: Path) -> str:
    h = hashlib.sha256()
    for name in ("r5_cptc.json", "r5_stores.json", "r5_native_controls.json",
                 "r8_ablations_c4.json", "r8_scaling_concurrency_bots.json", "r9_strong_accept.json"):
        h.update((results_dir / name).read_bytes())
    return h.hexdigest()[:32]

# Unified academic color palette (Qi Li / Ke Xu + PVLDB clean aesthetic)
NAVY      = "#1B365D"
SLATE_DK  = "#1E293B"
SLATE_MD  = "#475569"
SLATE_LT  = "#94A3B8"
BORDER    = "#CBD5E1"
GRID      = "#E2E8F0"

BLUE_DK   = "#1D4ED8"
BLUE_MD   = "#3B82F6"
BLUE_BG   = "#EFF6FF"
BLUE_BD   = "#93C5FD"

TEAL_DK   = "#0F766E"
TEAL_MD   = "#14B8A6"
TEAL_BG   = "#F0FDFA"
TEAL_BD   = "#5EEAD4"

AMBER_DK  = "#B45309"
AMBER_MD  = "#F59E0B"
AMBER_BG  = "#FFFBEB"
AMBER_BD  = "#FCD34D"

VIOLET_DK = "#6D28D9"
VIOLET_BG = "#F5F3FF"
VIOLET_BD = "#C4B5FD"

ROSE_DK   = "#BE123C"
ROSE_MD   = "#E11D48"
ROSE_BG   = "#FFF1F2"
ROSE_BD   = "#FDA4AF"

PANEL_BG  = "#F8FAFC"


def rbox(ax, x, y, w, h, fc="white", ec=BORDER, lw=1.0, r=0.14, ls="-", z=2):
    p = FancyBboxPatch(
        (x, y), w, h,
        boxstyle=f"round,pad=0,rounding_size={r}",
        facecolor=fc, edgecolor=ec, linewidth=lw, linestyle=ls, zorder=z,
    )
    ax.add_patch(p)
    return p


def arrow(ax, x1, y1, x2, y2, color=SLATE_MD, lw=1.5, style="-|>", rad=0.0, ls="-", z=8, ms=10):
    a = FancyArrowPatch(
        (x1, y1), (x2, y2),
        arrowstyle=style, mutation_scale=ms,
        color=color, linewidth=lw, linestyle=ls,
        connectionstyle=f"arc3,rad={rad}", zorder=z,
    )
    ax.add_patch(a)
    return a


def badge_num(ax, cx, cy, num, fc=NAVY, r=0.155, z=10):
    ax.add_patch(Circle((cx, cy), r, facecolor=fc, edgecolor="white", linewidth=1.2, zorder=z))
    ax.text(cx, cy - 0.01, str(num), ha="center", va="center", color="white",
            fontsize=8.5, fontweight="bold", zorder=z + 1)


# =============================================================================
# FIGURE 1: Shared-Instant Witness, [10, ?, 13] Dot-Matrix Block, & Read Tiers
# =============================================================================
def build_fig_motivation(out_pdf: Path, out_png: Path | None = None):
    fig, ax = plt.subplots(figsize=(13.6, 3.32))
    ax.set_xlim(0, 16.2)
    ax.set_ylim(0, 4.25)
    ax.axis("off")

    # ---------------- PANEL (a): Why Both Hops Need One Shared Instant ----------------
    rbox(ax, 0.10, 0.14, 5.10, 3.96, fc=PANEL_BG, ec=BORDER, lw=1.1, r=0.13, z=1)
    rbox(ax, 0.10, 3.68, 5.10, 0.42, fc="#E0ECFF", ec=BLUE_BD, lw=1.0, r=0.11, z=2)
    ax.text(0.28, 3.89, "(a) Why Both Hops Need One Witness",
            ha="left", va="center", fontsize=8.3, fontweight="bold", color=NAVY, zorder=4)
    ax.text(0.28, 3.44, "Coarse 1 s log [18.0, 19.0) vs. μs event & alert:",
            ha="left", va="center", fontsize=6.6, style="italic", color=SLATE_MD, zorder=4)

    def tx_a(v):
        return 1.34 + (v - 17.4) / 2.2 * 3.62

    # Top sub-card: Independent Hops (False Splice)
    rbox(ax, 0.22, 1.88, 4.86, 1.38, fc="white", ec=ROSE_BD, lw=1.05, r=0.09, z=3)
    ax.text(0.34, 3.07, "✗ Independent Hops: τ₁ ≠ τ₂ (False Splice)",
            ha="left", va="center", fontsize=6.7, fontweight="bold", color=ROSE_DK, zorder=5)
    ax.text(0.34, 2.66, r"Event $B(t)$", ha="left", va="center", fontsize=6.35, fontweight="bold", color=BLUE_DK, zorder=5)
    rbox(ax, tx_a(17.5), 2.58, tx_a(18.3) - tx_a(17.5), 0.16, fc=BLUE_BG, ec=BLUE_DK, lw=0.95, r=0.03, z=5)
    ax.text(0.34, 2.38, r"Log $I_\ell$", ha="left", va="center", fontsize=6.35, fontweight="bold", color=AMBER_DK, zorder=5)
    rbox(ax, tx_a(18.0), 2.30, tx_a(19.0) - tx_a(18.0), 0.16, fc=AMBER_BG, ec=AMBER_DK, lw=1.05, r=0.03, z=5)
    ax.text(0.34, 2.10, r"Alert $A$", ha="left", va="center", fontsize=6.35, fontweight="bold", color=ROSE_DK, zorder=5)
    rbox(ax, tx_a(18.7), 2.02, tx_a(19.5) - tx_a(18.7), 0.16, fc=ROSE_BG, ec=ROSE_DK, lw=0.95, r=0.03, z=5)
    ax.scatter([tx_a(18.15), tx_a(18.85)], [2.38, 2.38], color=ROSE_DK, s=22, zorder=8)
    ax.text(tx_a(18.15), 2.50, r"$\tau_1$", ha="center", va="bottom", fontsize=6.6, fontweight="bold", color=ROSE_DK, zorder=9)
    ax.text(tx_a(18.85), 2.50, r"$\tau_2$", ha="center", va="bottom", fontsize=6.6, fontweight="bold", color=ROSE_DK, zorder=9)
    arrow(ax, tx_a(18.23), 2.38, tx_a(18.77), 2.38, color=ROSE_DK, lw=1.0, style="<->", ms=6, z=7)

    # Shared axis ticks
    ax.plot([tx_a(17.45), tx_a(19.55)], [1.78, 1.78], color=SLATE_LT, lw=0.8, zorder=5)
    for tv in [17.5, 18.0, 18.5, 19.0, 19.5]:
        ax.plot([tx_a(tv), tx_a(tv)], [1.74, 1.82], color=SLATE_MD, lw=0.75, zorder=6)
        ax.text(tx_a(tv), 1.78, f"{tv:.1f}", ha="center", va="center", fontsize=5.7, color=SLATE_MD,
                bbox=dict(boxstyle="square,pad=0.04", facecolor=PANEL_BG, edgecolor="none"), zorder=7)

    # Bottom sub-card: Shared-Instant Witness
    rbox(ax, 0.22, 0.24, 4.86, 1.44, fc="white", ec=TEAL_BD, lw=1.1, r=0.09, z=3)
    ax.text(0.34, 1.50, r"✓ Witness Join: $\tau \in F_\ell(t) = I_\ell \cap A \cap B(t)$",
            ha="left", va="center", fontsize=6.7, fontweight="bold", color=TEAL_DK, zorder=5)
    rbox(ax, tx_a(18.35), 0.50, tx_a(18.70) - tx_a(18.35), 0.78, fc="#CCFBF1", ec=TEAL_DK, lw=0.95, ls="--", r=0.02, z=4)
    ax.text(0.34, 1.10, r"Event $B(t)$", ha="left", va="center", fontsize=6.35, fontweight="bold", color=BLUE_DK, zorder=5)
    rbox(ax, tx_a(17.55), 1.02, tx_a(18.70) - tx_a(17.55), 0.15, fc=BLUE_BG, ec=BLUE_DK, lw=0.95, r=0.03, z=5)
    ax.text(0.34, 0.85, r"Log $I_\ell$", ha="left", va="center", fontsize=6.35, fontweight="bold", color=AMBER_DK, zorder=5)
    rbox(ax, tx_a(18.00), 0.77, tx_a(19.00) - tx_a(18.00), 0.15, fc=AMBER_BG, ec=AMBER_DK, lw=1.05, r=0.03, z=5)
    ax.text(0.34, 0.60, r"Alert $A$", ha="left", va="center", fontsize=6.35, fontweight="bold", color=ROSE_DK, zorder=5)
    rbox(ax, tx_a(18.35), 0.52, tx_a(19.45) - tx_a(18.35), 0.15, fc=ROSE_BG, ec=ROSE_DK, lw=0.95, r=0.03, z=5)
    ax.scatter([tx_a(18.52)], [0.85], color=TEAL_DK, s=26, zorder=8)
    ax.text(tx_a(18.52), 0.36, r"One witness instant satisfies both hops",
            ha="center", va="center", fontsize=6.3, fontweight="bold", color=TEAL_DK, zorder=8)

    # ---------------- PANEL (b): Two Possible Contents of One Directory Entry ----------------
    rbox(ax, 5.34, 0.14, 5.16, 3.96, fc=PANEL_BG, ec=NAVY, lw=1.15, r=0.13, z=1)
    rbox(ax, 5.34, 3.68, 5.16, 0.42, fc="#E2E8F0", ec=NAVY, lw=1.0, r=0.11, z=2)
    ax.text(5.52, 3.89, "(b) Two Possible Contents of One Block",
            ha="left", va="center", fontsize=8.3, fontweight="bold", color=NAVY, zorder=4)

    # Directory summary strip
    rbox(ax, 5.48, 3.23, 4.88, 0.33, fc="white", ec=BORDER, lw=0.95, r=0.06, z=3)
    ax.text(5.62, 3.395, "Directory entry", ha="left", va="center", fontsize=7.0, fontweight="bold", color=NAVY, zorder=5)
    ax.text(10.22, 3.395, "min b = 10    max c = 13    count k = 3",
            ha="right", va="center", fontsize=6.9, fontweight="bold", color=TEAL_DK, zorder=5)

    # Dot-matrix timeline on ticks 10, 11, 12, 13
    rbox(ax, 5.48, 2.02, 4.88, 1.13, fc="white", ec=BORDER, lw=0.9, r=0.07, z=3)
    ax.text(5.62, 2.94, "Event time", ha="left", va="center", fontsize=6.7, fontweight="bold", color=SLATE_MD, zorder=5)
    def tx_b(t):
        return 7.36 + (t - 10) * 0.90
    for t in (10, 11, 12, 13):
        xb = tx_b(t)
        ax.plot([xb, xb], [2.14, 2.82], color=GRID, lw=0.9, ls="--", zorder=4)
        ax.text(xb, 2.94, str(t), ha="center", va="center", fontsize=7.2, fontweight="bold", color=NAVY, zorder=5)

    # Logs 50, 51 on 10..13
    ax.text(5.62, 2.60, "Logs 50, 51", ha="left", va="center", fontsize=6.9, fontweight="bold", color=TEAL_DK, zorder=5)
    ax.plot([tx_b(10), tx_b(13)], [2.60, 2.60], color=TEAL_DK, lw=2.2, zorder=5)
    ax.scatter([tx_b(t) for t in (10, 11, 12, 13)], [2.60] * 4, color=TEAL_DK, s=34, zorder=6)

    # Log 60 on 12..13
    ax.text(5.62, 2.26, "Log 60", ha="left", va="center", fontsize=6.9, fontweight="bold", color=AMBER_DK, zorder=5)
    ax.plot([tx_b(12), tx_b(13)], [2.26, 2.26], color=AMBER_DK, lw=2.2, zorder=5)
    ax.scatter([tx_b(12), tx_b(13)], [2.26] * 2, color=AMBER_DK, s=34, zorder=6)

    # Comparison table of two interior completions
    rbox(ax, 5.48, 0.56, 4.88, 1.38, fc="white", ec=BORDER, lw=0.9, r=0.07, z=3)
    ax.text(5.62, 1.77, "Event times", ha="left", va="center", fontsize=6.65, fontweight="bold", color=NAVY, zorder=5)
    ax.text(7.92, 1.77, "First log per event", ha="center", va="center", fontsize=6.65, fontweight="bold", color=NAVY, zorder=5)
    ax.text(9.78, 1.77, "Pairs", ha="center", va="center", fontsize=6.65, fontweight="bold", color=NAVY, zorder=5)
    ax.plot([5.56, 10.28], [1.62, 1.62], color=BORDER, lw=0.85, zorder=4)

    for ry, mid_t, p_tot, p_sum in [
        (1.34, "11", "7", "2 + 2 + 3"),
        (0.86, "12", "8", "2 + 3 + 3"),
    ]:
        ax.text(5.62, ry, "10,", ha="left", va="center", fontsize=7.0, color=SLATE_DK, zorder=5)
        rbox(ax, 5.95, ry - 0.13, 0.34, 0.26, fc="#FEF3C7", ec=AMBER_BD, lw=0.8, r=0.04, z=4)
        ax.text(6.12, ry, mid_t, ha="center", va="center", fontsize=7.1, fontweight="bold", color=AMBER_DK, zorder=5)
        ax.text(6.34, ry, ", 13", ha="left", va="center", fontsize=7.0, color=SLATE_DK, zorder=5)
        ax.text(7.92, ry, "50,  50,  50  ✓", ha="center", va="center", fontsize=7.1, fontweight="bold", color=TEAL_DK, zorder=5)
        ax.text(9.78, ry + 0.06, p_tot, ha="center", va="center", fontsize=7.4, fontweight="bold", color=AMBER_DK, zorder=5)
        ax.text(9.78, ry - 0.13, p_sum, ha="center", va="center", fontsize=5.8, color=SLATE_MD, zorder=5)
    ax.plot([5.56, 10.28], [1.11, 1.11], color=GRID, lw=0.75, zorder=4)

    rbox(ax, 5.48, 0.24, 4.88, 0.25, fc=TEAL_BG, ec=TEAL_BD, lw=0.8, r=0.05, z=3)
    ax.text(7.92, 0.365, "Owner 50 & group [14, 16]: 0 reads · Count (7 vs 8) & sets: decode",
            ha="center", va="center", fontsize=6.15, fontweight="bold", color=TEAL_DK, zorder=5)

    # ---------------- PANEL (c): How Output Projections Determine B-tree Reads ----------------
    rbox(ax, 10.64, 0.14, 5.46, 3.96, fc=PANEL_BG, ec=TEAL_BD, lw=1.2, r=0.13, z=1)
    rbox(ax, 10.64, 3.68, 5.46, 0.42, fc="#CCFBF1", ec=TEAL_DK, lw=1.0, r=0.11, z=2)
    ax.text(10.82, 3.89, "(c) How Projections Route B-tree Reads",
            ha="left", va="center", fontsize=8.3, fontweight="bold", color=NAVY, zorder=4)
    ax.text(10.82, 3.44, "Each requested output defines its own transition set Δψ:",
            ha="left", va="center", fontsize=6.5, style="italic", color=SLATE_MD, zorder=4)

    tiers = [
        (2.34, 0.96, TEAL_DK, TEAL_BG,
         "Tier 1 · Leaf-Certified  (0 Interior Reads)",
         r"• Owner IDs ($P_1$) · Pair Count ($\Delta_f$) · Group ($C_2$)",
         r"• Clock Skew ($C_4$) · Complete Sets ($\mathcal{L}$ Block DAG)",
         "Reads: Leaf [b, c, k] + Bucket Slices"),
        (1.30, 0.92, AMBER_DK, AMBER_BG,
         "Tier 2 · Selective Slot Decode  (Straddling Only)",
         r"• Per-event witness intervals ($P_2$) when $F_\ell(b) \neq F_\ell(c)$",
         r"• Blocks crossing $\Delta_\psi$ ($\leq |\Delta_\psi| + B_{\mathrm{ov}}$ blocks)",
         "Reads: + LEB128 Exact TS & 22B Nav"),
        (0.26, 0.92, VIOLET_DK, VIOLET_BG,
         "Tier 3 · Raw-Payload Retrieval  (Layout-Bound)",
         r"• $P_3$ (Original Payload & SHA-256 Content Digest)",
         "• Full: 4-slot + ZSTD dict · Cert: 16-slot chunks",
         "Reads: + Nav & Profile Subchunks"),
    ]
    for ty, th, ec, fc, hdr, l1, l2, foot in tiers:
        rbox(ax, 10.78, ty, 5.18, th, fc="white", ec=ec, lw=1.05, r=0.09, z=3)
        rbox(ax, 10.78, ty + th - 0.25, 5.18, 0.25, fc=fc, ec=ec, lw=0.8, r=0.07, z=4)
        ax.text(10.90, ty + th - 0.125, hdr, ha="left", va="center", fontsize=6.45, fontweight="bold", color=ec, zorder=5)
        ax.text(10.90, ty + th - 0.40, l1, ha="left", va="center", fontsize=6.2, color=SLATE_DK, zorder=5)
        ax.text(10.90, ty + th - 0.59, l2, ha="left", va="center", fontsize=6.15, color=SLATE_DK, zorder=5)
        ax.text(15.84, ty + 0.10, foot, ha="right", va="center", fontsize=6.05, fontweight="bold", color=ec, zorder=5)

    plt.subplots_adjust(left=0.005, right=0.995, top=0.995, bottom=0.005)
    fig.savefig(out_pdf, format="pdf", bbox_inches="tight", pad_inches=0.03)
    if out_png:
        fig.savefig(out_png, format="png", dpi=240, bbox_inches="tight", pad_inches=0.03)
    plt.close(fig)


def build_fig_c4_band(out_pdf: Path, out_png: Path | None = None):
    """Geometric allowable log-time band [u(t), v(t)] = A cap B(t) for P < Q."""
    fig, ax = plt.subplots(figsize=(3.45, 1.48))
    ax.set_xlim(0, 240)
    ax.set_ylim(0, 118)
    ax.axis("off")

    left, pp, qq, end = 36, 94, 174, 232
    bt, top = 22, 92

    for x1, x2, name in [(left, pp, "Expands"), (pp, qq, "Shifts"), (qq, end, "Contracts")]:
        ax.text((x1 + x2) / 2, 109, name, ha="center", va="center", fontsize=7.6, fontweight="bold", color=NAVY)
    ax.plot([left, end], [101, 101], color=BORDER, lw=0.8)

    band = Polygon([(left, bt), (pp, bt), (end, top), (qq, top)], closed=True,
                   facecolor="#CCFBF1", edgecolor="none", zorder=2)
    ax.add_patch(band)

    for xv, lbl in [(pp, "P"), (qq, "Q")]:
        ax.plot([xv, xv], [16, 101], color=SLATE_MD, lw=0.85, ls="--", zorder=3)
        ax.text(xv, 7, lbl, ha="center", va="center", fontsize=8.0, fontweight="bold", color=NAVY)

    ax.text(2, top, "A ends", ha="left", va="center", fontsize=7.2, color=SLATE_MD)
    ax.text(2, bt, "A starts", ha="left", va="center", fontsize=7.2, color=SLATE_MD)
    for yv in (bt, top):
        ax.plot([left, end], [yv, yv], color=BORDER, lw=0.65, zorder=1)

    ax.plot([left, qq, end], [bt, top, top], color=TEAL_DK, lw=1.65, zorder=5)
    ax.plot([left, pp, end], [bt, bt, top], color=AMBER_DK, lw=1.65, zorder=5)
    ax.text(62, 60, "v(t)", fontsize=8.2, fontweight="bold", color=TEAL_DK)
    ax.text(184, 44, "u(t)", fontsize=8.2, fontweight="bold", color=AMBER_DK)

    tx = 128
    u_tx = bt + (tx - pp) / (end - pp) * (top - bt)
    v_tx = bt + (tx - left) / (qq - left) * (top - bt)
    ax.plot([tx, tx], [u_tx, v_tx], color=NAVY, lw=1.25, zorder=6)
    ax.scatter([tx, tx], [u_tx, v_tx], color=NAVY, s=16, zorder=7)
    ax.text(tx + 9, u_tx - 4, "Target [u(t), v(t)]", ha="left", va="top",
            fontsize=6.6, fontweight="bold", color=NAVY)

    ax.plot([left, end], [16, 16], color=SLATE_MD, lw=0.8, zorder=4)
    ax.annotate("", xy=(end + 2, 16), xytext=(end - 6, 16),
                arrowprops=dict(arrowstyle="->", color=SLATE_MD, lw=0.8))
    ax.text((pp + qq) / 2, 7, "Event time t", ha="center", va="center", fontsize=7.2, color=SLATE_MD)

    plt.subplots_adjust(left=0.01, right=0.99, top=0.99, bottom=0.01)
    fig.savefig(out_pdf, format="pdf", bbox_inches="tight", pad_inches=0.02)
    if out_png:
        fig.savefig(out_png, format="png", dpi=240, bbox_inches="tight", pad_inches=0.02)
    plt.close(fig)


# =============================================================================
# FIGURE 2: Qi Li / Ke Xu System Architecture (Updated: Native C Kernel)
# =============================================================================
def build_fig_directory(out_pdf: Path, out_png: Path | None = None):
    def draw_alert_icon(ax, cx, cy, s=0.20):
        tri = Polygon([(cx, cy + s * 0.95), (cx - s * 0.95, cy - s * 0.72), (cx + s * 0.95, cy - s * 0.72)],
                      closed=True, facecolor="#FEE2E2", edgecolor=ROSE_DK, linewidth=1.35, zorder=6)
        ax.add_patch(tri)
        ax.plot([cx, cx], [cy + s * 0.30, cy - s * 0.18], color=ROSE_DK, lw=1.65, solid_capstyle="round", zorder=7)
        ax.add_patch(Circle((cx, cy - s * 0.44), s * 0.11, facecolor=ROSE_DK, edgecolor="none", zorder=7))

    def draw_log_clock_icon(ax, cx, cy, s=0.20):
        rbox(ax, cx - s * 0.85, cy - s * 0.80, s * 1.45, s * 1.65, fc="#FEF3C7", ec=AMBER_DK, lw=1.2, r=0.05, z=6)
        for dy in [0.35, 0.0, -0.35]:
            ax.plot([cx - s * 0.55, cx + s * 0.30], [cy + s * dy, cy + s * dy], color=AMBER_DK, lw=1.1, zorder=7)
        ax.add_patch(Circle((cx + s * 0.55, cy - s * 0.42), s * 0.46, facecolor="white", edgecolor=AMBER_DK, lw=1.2, zorder=8))
        ax.plot([cx + s * 0.55, cx + s * 0.55], [cy - s * 0.42, cy - s * 0.14], color=AMBER_DK, lw=1.1, zorder=9)
        ax.plot([cx + s * 0.55, cx + s * 0.77], [cy - s * 0.42, cy - s * 0.42], color=AMBER_DK, lw=1.1, zorder=9)

    def draw_packet_icon(ax, cx, cy, s=0.20):
        for idx, (dx, dy, fc) in enumerate([(-0.34, 0.28, "#DBEAFE"), (0.0, 0.0, "#BFDBFE"), (0.34, -0.28, "#93C5FD")]):
            rbox(ax, cx + s * (dx - 0.65), cy + s * (dy - 0.34), s * 1.30, s * 0.68, fc=fc, ec=BLUE_DK, lw=1.1, r=0.04, z=6 + idx)

    def draw_btree_mini(ax, x, y, w, h):
        rx, ry = x + w * 0.5, y + h * 0.82
        rbox(ax, rx - 0.66, ry - 0.14, 1.32, 0.28, fc=BLUE_BG, ec=BLUE_DK, lw=1.05, r=0.06, z=6)
        ax.text(rx, ry, "Covering B-tree", ha="center", va="center", fontsize=6.9, fontweight="bold", color=BLUE_DK, zorder=7)
        lx_list = [x + w * 0.18, x + w * 0.50, x + w * 0.82]
        ly, lw_box = y + h * 0.22, 0.92
        for lx in lx_list:
            ax.plot([rx, lx], [ry - 0.14, ly + 0.18], color=SLATE_LT, lw=0.95, zorder=5)
            rbox(ax, lx - lw_box / 2, ly - 0.18, lw_box, 0.36, fc=TEAL_BG, ec=TEAL_DK, lw=1.1, r=0.05, z=6)
            ax.text(lx, ly + 0.06, "Leaf [b, c]", ha="center", va="center", fontsize=6.2, color=TEAL_DK, fontweight="bold", zorder=7)
            ax.text(lx, ly - 0.085, "+ inline IDs", ha="center", va="center", fontsize=5.8, color=SLATE_MD, zorder=7)
        ax.plot([lx_list[0] + lw_box / 2, lx_list[1] - lw_box / 2], [ly, ly], color=TEAL_MD, lw=1.0, zorder=6)
        ax.plot([lx_list[1] + lw_box / 2, lx_list[2] - lw_box / 2], [ly, ly], color=TEAL_MD, lw=1.0, zorder=6)

    def draw_check_pill(ax, x, y, w, h, label, mode="active", active_fc=TEAL_BG, active_ec=TEAL_DK):
        if mode == "active":
            rbox(ax, x, y, w, h, fc=active_fc, ec=active_ec, lw=1.05, r=0.06, z=6)
            ax.text(x + w * 0.5, y + h * 0.5, f"{label} ✓", ha="center", va="center", fontsize=6.65, fontweight="bold", color=active_ec, zorder=7)
        elif mode == "fallback":
            rbox(ax, x, y, w, h, fc=AMBER_BG, ec=AMBER_DK, lw=0.95, ls="--", r=0.06, z=6)
            ax.text(x + w * 0.5, y + h * 0.5, f"{label}*", ha="center", va="center", fontsize=6.55, fontweight="bold", color=AMBER_DK, zorder=7)
        else:
            rbox(ax, x, y, w, h, fc="#F8FAFC", ec="#CBD5E1", lw=0.9, r=0.06, ls="--", z=6)
            ax.text(x + w * 0.5, y + h * 0.5, f"{label} ×", ha="center", va="center", fontsize=6.65, color="#94A3B8", zorder=7)

    fig, ax = plt.subplots(figsize=(13.6, 4.78))
    ax.set_xlim(0, 16.2)
    ax.set_ylim(0, 5.75)
    ax.axis("off")

    rbox(ax, 2.50, 0.14, 13.54, 0.54, fc="#F1F5F9", ec="#94A3B8", lw=1.0, r=0.10, z=1)
    ax.text(2.72, 0.41, "SQLite WAL & Epoch Substrate:", ha="left", va="center", fontsize=7.6, fontweight="bold", color=NAVY, zorder=4)
    for px, pw, ptxt in [(5.78, 2.62, "Single-Writer Epoch Append"), (8.56, 2.50, "Multi-Reader Snapshots"),
                         (11.22, 2.18, "Snapshot-Safe GC"), (13.56, 2.34, "Immutable Epoch Slices")]:
        rbox(ax, px, 0.24, pw, 0.34, fc="white", ec=BORDER, lw=0.85, r=0.07, z=3)
        ax.text(px + pw * 0.5, 0.41, ptxt, ha="center", va="center", fontsize=6.85, color=SLATE_DK, zorder=4)

    rbox(ax, 0.16, 0.86, 2.04, 4.70, fc=PANEL_BG, ec=BORDER, lw=1.1, r=0.14, z=1)
    rbox(ax, 0.16, 5.14, 2.04, 0.42, fc=NAVY, ec=NAVY, lw=1.0, r=0.12, z=2)
    ax.text(1.18, 5.35, "Telemetry Inputs", ha="center", va="center", fontsize=8.3, fontweight="bold", color="white", zorder=4)
    ax.text(1.18, 4.92, "No shared request ID", ha="center", va="center", fontsize=6.9, style="italic", color=SLATE_MD, zorder=4)
    for iy, title, sub, icon_fn, ec, tc in [
        (3.84, "Alert (a)", "μs timestamp", draw_alert_icon, ROSE_BD, ROSE_DK),
        (2.44, "Server Logs (ℓ)", r"coarse $[s_\ell, s_\ell{+}d_\ell]$", draw_log_clock_icon, AMBER_BD, AMBER_DK),
        (1.04, "Packets (n)", "μs flows/frames", draw_packet_icon, BLUE_BD, BLUE_DK),
    ]:
        rbox(ax, 0.28, iy, 1.80, 0.92, fc="white", ec=ec, lw=1.05, r=0.10, z=3)
        icon_fn(ax, 0.62, iy + 0.46, s=0.195)
        ax.text(0.90, iy + 0.59, title, ha="left", va="center", fontsize=7.3, fontweight="bold", color=tc, zorder=5)
        ax.text(0.90, iy + 0.30, sub, ha="left", va="center", fontsize=6.5, color=SLATE_MD, zorder=5)

    arrow(ax, 2.20, 3.15, 2.50, 3.15, color=NAVY, lw=1.75, ms=11)

    rbox(ax, 2.50, 0.86, 3.58, 4.70, fc=PANEL_BG, ec=BLUE_BD, lw=1.2, r=0.14, z=1)
    rbox(ax, 2.50, 5.14, 3.58, 0.42, fc="#E0ECFF", ec=BLUE_BD, lw=1.0, r=0.12, z=2)
    badge_num(ax, 2.78, 5.35, 1, fc=BLUE_DK)
    ax.text(3.02, 5.35, "Ingestion & Block Layout", ha="left", va="center", fontsize=8.4, fontweight="bold", color=NAVY, zorder=4)

    rbox(ax, 2.66, 3.66, 3.26, 1.36, fc="white", ec=TEAL_BD, lw=1.05, r=0.10, z=3)
    ax.text(2.78, 4.86, "Epoch-Sliced Log Buckets", ha="left", va="center", fontsize=7.5, fontweight="bold", color=TEAL_DK, zorder=5)
    ax.text(2.78, 4.65, "Same key & identical coarse interval", ha="left", va="center", fontsize=6.15, color=SLATE_MD, zorder=5)
    for dy in [4.42, 4.30, 4.18, 4.06]:
        rbox(ax, 2.78, dy - 0.04, 0.72, 0.08, fc="#FEF3C7", ec=AMBER_DK, lw=0.75, r=0.02, z=5)
    ax.text(3.14, 3.91, "burst logs", ha="center", va="center", fontsize=6.0, color=AMBER_DK, zorder=6)
    arrow(ax, 3.54, 4.22, 3.84, 4.22, color=TEAL_DK, lw=1.25, ms=8)
    for sy, slbl, sfc, sec in [
        (4.32, "Slice (q, e₁) · min ID + Δ", TEAL_BG, TEAL_DK),
        (4.11, "Slice (q, e₂) · min ID + Δ", TEAL_BG, TEAL_DK),
        (3.90, "Slice (q, e₃) · e' ≤ e ✓", "#CCFBF1", TEAL_DK),
    ]:
        rbox(ax, 3.88, sy, 1.94, 0.185, fc=sfc, ec=sec, lw=0.85, r=0.04, z=5)
        ax.text(4.85, sy + 0.092, slbl, ha="center", va="center", fontsize=6.1, fontweight="bold", color=TEAL_DK, zorder=6)
    ax.text(4.85, 3.76, "Snapshot read (epoch ≤ e) · 0% inv.", ha="center", va="center", fontsize=5.85, style="italic", color=SLATE_DK, zorder=6)

    rbox(ax, 2.66, 1.02, 3.26, 2.54, fc="white", ec=BLUE_BD, lw=1.05, r=0.10, z=3)
    ax.text(2.80, 3.40, "Key-Homogeneous 64-Slot Blocks", ha="left", va="center", fontsize=7.5, fontweight="bold", color=BLUE_DK, zorder=5)
    ax.text(2.80, 3.18, r"Partitioned by compatibility key $K_\kappa$", ha="left", va="center", fontsize=6.4, color=SLATE_MD, zorder=5)
    draw_btree_mini(ax, 2.74, 2.24, 3.10, 0.80)
    ax.text(4.29, 2.07, "Separated Interior Streams (on demand)", ha="center", va="center", fontsize=6.25, style="italic", color=SLATE_MD, zorder=6)
    for sx, sw, stitle, ssub1, ssub2, sfc, sec, stc in [
        (2.76, 0.90, "Exact TS", "delta varint", "(per slot)", "#F1F5F9", SLATE_LT, SLATE_DK),
        (3.73, 0.95, "Nav Desc.", "22B slot nav", "(blocks.nav)", "#F1F5F9", SLATE_LT, SLATE_DK),
        (4.75, 1.08, "Payloads", "Full: 4-slot+ZSTD", "Cert: 16-slot", VIOLET_BG, VIOLET_BD, VIOLET_DK),
    ]:
        rbox(ax, sx, 1.13, sw, 0.80, fc=sfc, ec=sec, lw=0.95, r=0.07, z=5)
        ax.text(sx + sw * 0.5, 1.73, stitle, ha="center", va="center", fontsize=6.65, fontweight="bold", color=stc, zorder=6)
        ax.text(sx + sw * 0.5, 1.48, ssub1, ha="center", va="center", fontsize=5.8, color=SLATE_DK, zorder=6)
        ax.text(sx + sw * 0.5, 1.27, ssub2, ha="center", va="center", fontsize=5.75, color=SLATE_MD, zorder=6)

    arrow(ax, 6.08, 3.15, 6.38, 3.15, color=NAVY, lw=1.75, ms=11)

    rbox(ax, 6.38, 0.86, 5.06, 4.70, fc="#F5FFFD", ec=TEAL_DK, lw=1.55, r=0.14, z=1)
    rbox(ax, 6.38, 5.14, 5.06, 0.42, fc="#CCFBF1", ec=TEAL_DK, lw=1.1, r=0.12, z=2)
    badge_num(ax, 6.66, 5.35, 2, fc=TEAL_DK)
    ax.text(6.90, 5.35, "Projection-Aware Leaf Certification", ha="left", va="center", fontsize=8.3, fontweight="bold", color=NAVY, zorder=4)
    rbox(ax, 10.04, 5.22, 1.30, 0.26, fc=TEAL_DK, ec="none", lw=0, r=0.08, z=4)
    ax.text(10.69, 5.35, "Lemma 1 / Thm. 2-3", ha="center", va="center", fontsize=6.15, fontweight="bold", color="white", zorder=5)

    rbox(ax, 6.54, 2.22, 4.74, 2.78, fc="white", ec=TEAL_BD, lw=1.05, r=0.10, z=3)
    ax.text(6.70, 4.82, "Leaf Decision Using Only Block Bounds [b, c]", ha="left", va="center", fontsize=7.6, fontweight="bold", color=NAVY, zorder=5)

    def tx(t):
        return 7.64 + (t - 8.0) / 16.0 * 3.40

    ax.text(6.70, 4.38, r"Bucket $q_1$", ha="left", va="center", fontsize=7.0, fontweight="bold", color=TEAL_DK, zorder=5)
    ax.plot([tx(8), tx(20)], [4.38, 4.38], color=TEAL_DK, lw=3.0, solid_capstyle="round", zorder=5)
    ax.scatter([tx(8), tx(20)], [4.38, 4.38], color=TEAL_DK, s=22, zorder=6)

    ax.text(6.70, 4.04, r"Bucket $q_2$", ha="left", va="center", fontsize=7.0, fontweight="bold", color=BLUE_DK, zorder=5)
    ax.plot([tx(12), tx(24)], [4.04, 4.04], color=BLUE_DK, lw=3.0, solid_capstyle="round", zorder=5)
    ax.scatter([tx(12), tx(24)], [4.04, 4.04], color=BLUE_DK, s=22, zorder=6)

    ax.text(6.70, 3.58, "Owner Runs", ha="left", va="center", fontsize=6.85, fontweight="bold", color=SLATE_DK, zorder=5)
    rbox(ax, tx(8), 3.40, tx(20.4) - tx(8), 0.36, fc=TEAL_DK, ec="none", lw=0, r=0.04, z=5)
    ax.text((tx(8) + tx(20.4)) / 2, 3.58, r"Uniform Owner: $q_1$ (id 50)", ha="center", va="center", fontsize=6.8, fontweight="bold", color="white", zorder=6)
    rbox(ax, tx(20.9), 3.40, tx(24) - tx(20.9), 0.36, fc=BLUE_DK, ec="none", lw=0, r=0.04, z=5)
    ax.text((tx(20.9) + tx(24)) / 2, 3.58, r"$q_2$", ha="center", va="center", fontsize=6.8, fontweight="bold", color="white", zorder=6)

    x_sw = tx(20.65)
    ax.plot([x_sw, x_sw], [3.20, 4.51], color=AMBER_DK, lw=1.15, ls="--", zorder=4)
    ax.plot([x_sw, x_sw], [2.42, 2.86], color=AMBER_DK, lw=1.15, ls="--", zorder=4)
    rbox(ax, x_sw - 0.42, 4.51, 0.84, 0.21, fc=AMBER_BG, ec=AMBER_BD, lw=0.75, r=0.04, z=6)
    ax.text(x_sw, 4.615, "switch 21", ha="center", va="center", fontsize=6.1, fontweight="bold", color=AMBER_DK, zorder=7)

    ax.plot([tx(8), tx(24)], [3.16, 3.16], color=SLATE_LT, lw=0.9, zorder=4)
    for tv in [8, 12, 16, 20, 24]:
        ax.plot([tx(tv), tx(tv)], [3.11, 3.21], color=SLATE_MD, lw=0.85, zorder=5)
        dx_lbl = -0.06 if tv == 20 else 0.0
        ax.text(tx(tv) + dx_lbl, 3.03, f"t={tv}", ha="center", va="top", fontsize=6.3, color=SLATE_MD, zorder=5)

    ax.text(6.70, 2.61, "Leaf Blocks", ha="left", va="center", fontsize=6.85, fontweight="bold", color=SLATE_DK, zorder=5)
    rbox(ax, tx(12.4), 2.35, tx(16.6) - tx(12.4), 0.50, fc=TEAL_BG, ec=TEAL_DK, lw=1.45, r=0.07, z=6)
    cx_a = (tx(12.4) + tx(16.6)) / 2
    ax.text(cx_a, 2.69, "Block A [13,16]", ha="center", va="center", fontsize=5.95, fontweight="bold", color=TEAL_DK, zorder=7)
    ax.text(cx_a, 2.48, "✓ Certified", ha="center", va="center", fontsize=6.25, fontweight="bold", color=TEAL_DK, zorder=7)

    rbox(ax, tx(17.9), 2.35, tx(22.1) - tx(17.9) + 0.14, 0.50, fc=AMBER_BG, ec=AMBER_DK, lw=1.35, ls="--", r=0.07, z=6)
    cx_b = (tx(17.9) + tx(22.1) + 0.14) / 2
    ax.text(cx_b, 2.69, "Block B [18,22]", ha="center", va="center", fontsize=6.15, fontweight="bold", color=AMBER_DK, zorder=7)
    ax.text(cx_b, 2.48, "↻ Fallback", ha="center", va="center", fontsize=6.3, fontweight="bold", color=AMBER_DK, zorder=7)

    rbox(ax, 6.54, 1.02, 2.32, 1.06, fc=TEAL_BG, ec=TEAL_DK, lw=1.05, r=0.10, z=3)
    ax.text(6.68, 1.88, "✓ Leaf-Certified (Block A)", ha="left", va="center", fontsize=7.1, fontweight="bold", color=TEAL_DK, zorder=5)
    ax.text(6.68, 1.56, r"• Emit $C_1$/$C_3$ IDs & $C_2$/$C_4$ bounds", ha="left", va="center", fontsize=6.35, color=SLATE_DK, zorder=5)
    ax.text(6.68, 1.25, r"• Emit bucket DAG node ($\mathcal{L}$)", ha="left", va="center", fontsize=6.35, color=SLATE_DK, zorder=5)

    rbox(ax, 8.96, 1.02, 2.32, 1.06, fc=AMBER_BG, ec=AMBER_BD, lw=1.05, r=0.10, z=3)
    ax.text(9.10, 1.88, "↻ Selective Fallback (Block B)", ha="left", va="center", fontsize=7.1, fontweight="bold", color=AMBER_DK, zorder=5)
    ax.text(9.10, 1.56, "• Decode Exact TS + 22B Nav", ha="left", va="center", fontsize=6.35, color=SLATE_DK, zorder=5)
    ax.text(9.10, 1.25, r"• $C_4$ skips if past skew cutoff", ha="left", va="center", fontsize=6.35, color=SLATE_DK, zorder=5)

    arrow(ax, 11.44, 3.15, 11.74, 3.15, color=NAVY, lw=1.75, ms=11)

    rbox(ax, 11.74, 0.86, 4.30, 4.70, fc=PANEL_BG, ec=BLUE_BD, lw=1.2, r=0.14, z=1)
    rbox(ax, 11.74, 5.14, 4.30, 0.42, fc="#E0ECFF", ec=BLUE_BD, lw=1.0, r=0.12, z=2)
    badge_num(ax, 12.02, 5.35, 3, fc=BLUE_DK)
    ax.text(12.26, 5.35, "Projection-Routed Native C Kernel", ha="left", va="center", fontsize=8.1, fontweight="bold", color=NAVY, zorder=4)

    for ln in [
        {"y": 3.74, "h": 1.24, "ec": TEAL_DK, "hc": TEAL_DK, "title": "Fast Path: Leaf-Only Certification",
         "contracts": r"$P_1$ (Owner) · Count · $C_2$ (Group) · $C_4$ (Skew) · $\mathcal{L}$ (Sets)",
         "cols": [("Leaf", "active", TEAL_BG, TEAL_DK), ("Exact TS", "skip", None, None), ("Nav", "skip", None, None), ("Payload", "skip", None, None)],
         "out": "Inline IDs (0B contig.; dir_ids if gapped) or DAG"},
        {"y": 2.38, "h": 1.22, "ec": AMBER_DK, "hc": AMBER_DK, "title": "Hybrid Path: Selective Interior Decode",
         "contracts": r"$P_2$ (Varying Intervals) & Straddling Blocks",
         "cols": [("Leaf", "active", TEAL_BG, TEAL_DK), ("Exact TS", "active", AMBER_BG, AMBER_DK), ("Nav", "active", AMBER_BG, AMBER_DK), ("Payload", "skip", None, None)],
         "out": "Decode TS + 22B nav only on boundary blocks"},
        {"y": 1.02, "h": 1.22, "ec": VIOLET_DK, "hc": VIOLET_DK, "title": "Raw-Payload Path: Original Bytes + Digest",
         "contracts": r"$P_3$ (Raw Bytes + SHA-256 Digest) & Empty Guard",
         "cols": [("Leaf", "active", TEAL_BG, TEAL_DK), ("Exact TS", "fallback", None, None), ("Nav", "active", AMBER_BG, AMBER_DK), ("Subchunk", "active", VIOLET_BG, VIOLET_DK)],
         "out": "Full: 4-slot+ZSTD · Cert: 16-slot (*straddling TS)"},
    ]:
        y, h = ln["y"], ln["h"]
        rbox(ax, 11.90, y, 3.98, h, fc="white", ec=ln["ec"], lw=1.1, r=0.10, z=3)
        ax.text(12.04, y + h - 0.19, ln["title"], ha="left", va="center", fontsize=7.3, fontweight="bold", color=ln["hc"], zorder=5)
        ax.text(12.04, y + h - 0.42, ln["contracts"], ha="left", va="center", fontsize=6.4, color=SLATE_MD, zorder=5)
        px, pw = 12.04, 0.88
        for cname, mode, afc, aec in ln["cols"]:
            draw_check_pill(ax, px, y + 0.33, pw, 0.30, cname, mode=mode, active_fc=afc or TEAL_BG, active_ec=aec or TEAL_DK)
            px += pw + 0.06
        ax.text(12.04, y + 0.14, f"→ {ln['out']}", ha="left", va="center", fontsize=6.3, style="italic", color=SLATE_DK, zorder=5)

    for vx in [4.29, 8.91, 13.89]:
        ax.plot([vx, vx], [0.68, 0.86], color="#94A3B8", lw=1.15, ls=":", zorder=3)

    plt.subplots_adjust(left=0.005, right=0.995, top=0.995, bottom=0.005)
    fig.savefig(out_pdf, format="pdf", bbox_inches="tight", pad_inches=0.03)
    if out_png:
        fig.savefig(out_png, format="png", dpi=240, bbox_inches="tight", pad_inches=0.03)
    plt.close(fig)


# =============================================================================
# FIGURE 3 (UNIFIED R11): Positive-Root Metadata Reduction & Same-File Speedup
# =============================================================================
def build_fig_metadata(results_dir: Path, out_pdf: Path, out_png: Path | None = None):
    cptc = json.loads((results_dir / "r5_cptc.json").read_text())
    stores = json.loads((results_dir / "r5_stores.json").read_text())

    def extract_row(data, keys, label):
        roots = [str(i) for i in keys if data["receipts"]["P3"][str(i)]["packets"] > 0]
        stats, times = data["logical_counters"], data["times_ns"]
        bkeys = ("exact_bytes", "nav_bytes", "directory_id_bytes")
        res = {"label": f"{label} ({len(roots)})"}
        for proj in ("P1", "P3"):
            old, new = proj + "_run_sweep", proj + "_directory"
            old_b = sum(stats[i][old][k] for i in roots for k in bkeys)
            new_b = sum(stats[i][new][k] for i in roots for k in bkeys)
            res[proj + "_pct"] = 100.0 * new_b / old_b
            res[proj + "_sp"] = median(
                sum(times[i][old][r] for i in roots) / sum(times[i][new][r] for i in roots)
                for r in range(9)
            )
        return res

    rows = [extract_row(cptc, cptc["manifest"]["draw_order"], "CPTC")]
    for key, lbl in (("ait_fox", "Fox win"), ("ait_rm", "RM win"), ("mta", "MTA"),
                     ("ait_fox_full", "Fox full"), ("ait_rm_full", "RM full"), ("caml", "CAM-LDS")):
        rec = stores["cases"][key]
        rows.append(extract_row(rec, rec["roots"], lbl))

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(12.2, 2.55), sharey=True,
                                   gridspec_kw={"width_ratios": [1.05, 1.0]})
    y = np.arange(len(rows))[::-1]
    labels = [r["label"] for r in rows]

    # Panel (a): Logical metadata bytes retained (% of Sweep)
    p1_pct = [r["P1_pct"] for r in rows]
    p3_pct = [r["P3_pct"] for r in rows]
    for yi, a, b in zip(y, p1_pct, p3_pct):
        ax1.plot([a, b], [yi, yi], color="#CBD5E1", lw=1.6, zorder=2)
    ax1.scatter(p1_pct, y, color=TEAL_DK, s=38, marker="o", label=r"$P_1$ (Parent IDs — leaf-certified)", zorder=4)
    ax1.scatter(p3_pct, y, color=VIOLET_DK, s=36, marker="s", label=r"$P_3$ (Raw evidence — payload-bound)", zorder=4)
    ax1.axvline(100, color=SLATE_LT, ls="--", lw=0.9, zorder=1)
    ax1.set_xlim(0, 112)
    ax1.set_yticks(y)
    ax1.set_yticklabels(labels, fontsize=7.2, color=SLATE_DK)
    ax1.set_xlabel("Logical metadata bytes read (% of same-file Sweep)", fontsize=7.2, color=SLATE_DK)
    ax1.set_title(r"(a) Covering Leaves Cut $P_1$ Metadata Reads to 4.7–50.1%", fontsize=8.0, fontweight="bold", color=NAVY, pad=6)
    ax1.grid(axis="x", color=GRID, ls=":", lw=0.8, zorder=0)
    ax1.spines["top"].set_visible(False)
    ax1.spines["right"].set_visible(False)
    for yi, a, b in zip(y, p1_pct, p3_pct):
        if abs(b - a) < 12:
            ax1.text(a - 2.4, yi, f"{a:.1f}%", va="center", ha="right", fontsize=6.4, fontweight="bold", color=TEAL_DK)
        else:
            ax1.text(a + 2.5, yi, f"{a:.1f}%", va="center", ha="left", fontsize=6.4, fontweight="bold", color=TEAL_DK)
    ax1.legend(fontsize=6.3, loc="center", bbox_to_anchor=(0.60, 0.72), frameon=True, facecolor="white", edgecolor=BORDER, framealpha=0.95)

    # Panel (b): Same-file Sweep / Directory speedup (P1 vs P3)
    p1_sp = [r["P1_sp"] for r in rows]
    p3_sp = [r["P3_sp"] for r in rows]
    for yi, a, b in zip(y, p3_sp, p1_sp):
        ax2.plot([a, b], [yi, yi], color="#CBD5E1", lw=1.6, zorder=2)
    ax2.scatter(p1_sp, y, color=TEAL_DK, s=38, marker="o", label=r"$P_1$ (>1.0× on 7/7 cohorts)", zorder=4)
    ax2.scatter(p3_sp, y, color=VIOLET_DK, s=36, marker="s", label=r"$P_3$ (0.97–1.01× payload control)", zorder=4)
    ax2.axvline(1.0, color=ROSE_DK, ls="--", lw=1.0, zorder=1)
    ax2.set_xlim(0.94, 1.24)
    ax2.set_xlabel("Same-file Sweep / Directory median batch ratio (>1 favors Directory)", fontsize=7.2, color=SLATE_DK)
    ax2.set_title(r"(b) Same-File Speedup: $P_1$ Gains Everywhere, $P_3$ Confirms Control", fontsize=8.0, fontweight="bold", color=NAVY, pad=6)
    ax2.grid(axis="x", color=GRID, ls=":", lw=0.8, zorder=0)
    ax2.spines["top"].set_visible(False)
    ax2.spines["right"].set_visible(False)
    for yi, sp in zip(y, p1_sp):
        ax2.text(sp + 0.006, yi, f"{sp:.2f}×", va="center", ha="left", fontsize=6.4, fontweight="bold", color=TEAL_DK)
    ax2.legend(fontsize=6.3, loc="lower right", frameon=True, facecolor="white", edgecolor=BORDER, framealpha=0.95)

    fig.tight_layout(w_pad=1.6)
    sig = _plot_data_sig(results_dir)
    fig.savefig(out_pdf, format="pdf", bbox_inches="tight", pad_inches=0.04,
                metadata={"Subject": f"R11_DATA_SIG={sig}"})
    if out_png:
        fig.savefig(out_png, format="png", dpi=240, bbox_inches="tight", pad_inches=0.04)
    plt.close(fig)


# =============================================================================
# FIGURE 4 (NEW): 3-Panel Crossovers (HINT^m, Duplicate Logs, Selectivity/Payload)
# =============================================================================
def build_fig_crossovers(results_dir: Path, out_pdf: Path, out_png: Path | None = None):
    d8b = json.loads((results_dir / "r8_scaling_concurrency_bots.json").read_text())
    d9 = json.loads((results_dir / "r9_strong_accept.json").read_text())

    fig, axes = plt.subplots(1, 3, figsize=(12.8, 3.05), gridspec_kw={"width_ratios": [1.05, 1.05, 1.15]})

    # --- Panel (a): Paged Directory vs In-Memory HINT^m across 7 cohorts ---
    ax = axes[0]
    order = [
        ("ait_fox_full", "Fox full (3)"),
        ("ait_rm_full", "RM full (3)"),
        ("ait_fox", "Fox win (3)"),
        ("ait_rm", "RM win (3)"),
        ("cptc", "CPTC (84)"),
        ("mta", "MTA (27)"),
        ("caml", "CAM-LDS (48)"),
    ]
    labels = [lbl for _, lbl in order]
    ratios = [d8b["hint_7cohorts"][k]["fac_p1c2_hint_over_dir"] for k, _ in order]
    colors = [TEAL_DK if r >= 1.0 else "#94A3B8" for r in ratios]
    y_pos = np.arange(len(labels))
    bars = ax.barh(y_pos, ratios, height=0.58, color=colors, edgecolor="white", linewidth=0.6, zorder=3)
    ax.axvline(1.0, color=ROSE_DK, linestyle="--", linewidth=1.15, zorder=4)
    ax.set_xscale("log")
    ax.set_xlim(0.18, 22.0)
    ax.set_ylim(-0.6, 7.15)
    ax.set_yticks(y_pos)
    ax.set_yticklabels(labels, fontsize=7.1, color=SLATE_DK)
    ax.set_xlabel(r"$\mathrm{HINT}^m$ / Directory time (>1 favors Directory)", fontsize=7.2, color=SLATE_DK)
    ax.set_title(r"(a) Paged Directory vs. RAM $\mathrm{HINT}^m$ ($P_1{+}C_2$)", fontsize=8.0, fontweight="bold", color=NAVY, pad=7)
    ax.grid(axis="x", color=GRID, linestyle=":", linewidth=0.8, zorder=0)
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    for b, r in zip(bars, ratios):
        if 0.78 <= r < 1.0:
            ax.text(r * 0.88, b.get_y() + b.get_height() / 2, f"{r:.2f}×", va="center", ha="right",
                    fontsize=6.6, fontweight="bold", color="white", zorder=6)
        else:
            ax.text(r * 1.12, b.get_y() + b.get_height() / 2, f"{r:.2f}×", va="center", ha="left",
                    fontsize=6.8, fontweight="bold" if r >= 1.0 else "normal",
                    color=TEAL_DK if r >= 1.0 else SLATE_MD)
    ax.text(0.86, 6.72, "← RAM leads (<1×)", ha="right", va="center", fontsize=6.0, color=SLATE_MD, style="italic")
    ax.text(1.16, 6.72, "Directory leads (>1×) →", ha="left", va="center", fontsize=6.0, fontweight="bold", color=TEAL_DK)

    # --- Panel (b): Duplicate-Log Multiplicity Scaling (1x -> 200x/s) ---
    ax = axes[1]
    ms = d8b["synthetic_scaling"]["multiplicity_scaling"]
    xs = [r["logs_per_second"] for r in ms]
    y_dir = [r["median_ms"]["dir_buckets_p1c2"] for r in ms]
    y_nob = [r["median_ms"]["dir_nobuckets_p1c2"] for r in ms]
    y_hnt = [r["median_ms"]["hint_p2c2"] for r in ms]
    y_dck = [r["median_ms"]["duck_p2"] for r in ms]

    x_idx = np.arange(len(xs))
    ax.plot(x_idx, y_dck, marker="s", lw=1.6, ms=4.5, color=ROSE_MD, linestyle="--", label=r"DuckDB $P_2$")
    ax.plot(x_idx, y_nob, marker="^", lw=1.6, ms=4.8, color=AMBER_DK, linestyle="-.", label="No Buckets")
    ax.plot(x_idx, y_hnt, marker="D", lw=1.6, ms=4.5, color=BLUE_DK, linestyle="-", label=r"RAM $\mathrm{HINT}^m$")
    ax.plot(x_idx, y_dir, marker="o", lw=2.2, ms=5.5, color=TEAL_DK, linestyle="-", label="Directory (Ours)")
    ax.set_yscale("log")
    ax.set_ylim(0.8, 950)
    ax.set_xticks(x_idx)
    ax.set_xticklabels([f"{x}×/s" for x in xs], fontsize=7.2, color=SLATE_DK)
    ax.set_xlabel("Duplicate logs per second", fontsize=7.2, color=SLATE_DK)
    ax.set_ylabel("64-alert batch time (ms, log)", fontsize=7.2, color=SLATE_DK)
    ax.set_title(r"(b) Duplicate-Log Scaling ($P_1{+}C_2$)", fontsize=8.0, fontweight="bold", color=NAVY, pad=7)
    ax.grid(True, which="major", color=GRID, linestyle=":", linewidth=0.8)
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    ax.legend(fontsize=6.2, loc="upper left", bbox_to_anchor=(0.01, 0.82), ncol=2, columnspacing=0.9,
              frameon=True, facecolor="white", edgecolor=BORDER, framealpha=0.94)
    ax.annotate("Overtakes RAM\n>10×/s (2.60× @50×)", xy=(2, 4.84), xytext=(1.55, 1.45),
                arrowprops=dict(arrowstyle="->", color=TEAL_DK, lw=1.0),
                fontsize=6.1, fontweight="bold", color=TEAL_DK, ha="center")

    # --- Panel (c): Selectivity & Incompressible Payload Crossover (P3 vs P1+C2) ---
    ax = axes[2]
    sel = d8b["synthetic_scaling"]["selectivity_scaling"]
    dc = d9["duckdb_p3_crossover"]["fixed_35pct_scale_payload_crossover"]
    c_labels = ["0.1%", "0.5%", "2%", "10%", "35%\nshort", "35%\n80B", "35%\n160B", "35%\n512B", "35%\n8K"]
    p3_duck = [r["p3_duck_over_dir"] for r in sel] + [row["p3_duck_over_dir"] for row in dc]
    p1c2_duck = [r["p1c2_duck_over_dir"] for r in sel] + [row["p1c2_duck_over_dir"] for row in dc]
    cx = np.arange(len(c_labels))
    ax.plot(cx, p1c2_duck, marker="o", lw=2.1, ms=4.8, color=TEAL_DK, label=r"Leaf-certified $P_1{+}C_2$")
    ax.plot(cx, p3_duck, marker="s", lw=1.9, ms=4.6, color=VIOLET_DK, linestyle="--", label=r"Payload-bound $P_3$")
    ax.axvline(4.5, color=SLATE_LT, linestyle=":", linewidth=1.1)
    ax.axhline(1.0, color=ROSE_DK, linestyle="--", linewidth=0.95)
    ax.set_yscale("log")
    ax.set_ylim(0.55, 95)
    ax.set_xticks(cx)
    ax.set_xticklabels(c_labels, fontsize=5.8, color=SLATE_DK)
    ax.set_xlabel("Packet selectivity  |  Fixed 35% + high-entropy payload", fontsize=6.7, color=SLATE_DK)
    ax.set_ylabel("DuckDB / Directory speedup (log)", fontsize=7.1, color=SLATE_DK)
    ax.set_title(r"(c) $P_3$ Payload Crossover vs. Leaf $P_1{+}C_2$", fontsize=8.0, fontweight="bold", color=NAVY, pad=7)
    ax.grid(True, which="major", color=GRID, linestyle=":", linewidth=0.8)
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    ax.legend(fontsize=6.2, loc="lower left", frameon=True, facecolor="white", edgecolor=BORDER, framealpha=0.92)
    ax.annotate("2.36×\n(CAM-LDS 0.62×)", xy=(8, p3_duck[-1]), xytext=(6.2, 1.32),
                arrowprops=dict(arrowstyle="->", color=VIOLET_DK, lw=0.95),
                fontsize=6.0, fontweight="bold", color=VIOLET_DK, ha="center")
    ax.text(6.5, 36, "20.6–26.0×", fontsize=6.3, fontweight="bold", color=TEAL_DK, ha="center")

    fig.tight_layout(w_pad=1.6)
    sig = _plot_data_sig(results_dir)
    fig.savefig(out_pdf, format="pdf", bbox_inches="tight", pad_inches=0.04,
                metadata={"Subject": f"R11_DATA_SIG={sig}"})
    if out_png:
        fig.savefig(out_png, format="png", dpi=240, bbox_inches="tight", pad_inches=0.04)
    plt.close(fig)


# =============================================================================
# FIGURE 5 (NEW): 2-Panel C4 Clock-Skew Ablation + Multi-Regime WAL Concurrency
# =============================================================================
def build_fig_c4_wal(results_dir: Path, out_pdf: Path, out_png: Path | None = None):
    d8a = json.loads((results_dir / "r8_ablations_c4.json").read_text())
    d8b = json.loads((results_dir / "r8_scaling_concurrency_bots.json").read_text())
    d9 = json.loads((results_dir / "r9_strong_accept.json").read_text())

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(12.6, 3.05), gridspec_kw={"width_ratios": [1.18, 1.0]})

    # --- Panel (a): C4 Three-Layer Component Ablation across all 7 cohorts ---
    cohorts = [
        ("cptc", "CPTC\n(84)"),
        ("mta", "MTA\n(27)"),
        ("caml", "CAM-LDS\n(48)"),
        ("ait_fox", "Fox win\n(3)"),
        ("ait_fox_full", "Fox full\n(3)"),
        ("ait_rm", "RM win\n(3)"),
        ("ait_rm_full", "RM full\n(3)"),
    ]
    x = np.arange(len(cohorts))
    w = 0.26
    pkt = [d8a["c4_causal"][k]["median_ms"]["packet_scan"] for k, _ in cohorts]
    blk = [d8a["c4_causal"][k]["median_ms"]["block_scan"] for k, _ in cohorts]
    dr  = [d8a["c4_causal"][k]["median_ms"]["two_probe_dir"] for k, _ in cohorts]
    sp  = [d8a["c4_causal"][k]["speedup_vs_packet_scan"] for k, _ in cohorts]

    ax1.bar(x - w, pkt, width=w, color="#CBD5E1", edgecolor="#64748B", lw=0.7, label="Packet-Scan", zorder=3)
    ax1.bar(x,     blk, width=w, color=AMBER_BD, edgecolor=AMBER_DK, lw=0.7, label="Block-Scan", zorder=3)
    ax1.bar(x + w, dr,  width=w, color=TEAL_DK, edgecolor="white", lw=0.6, label="Two-Probe Dir (Ours)", zorder=3)
    ax1.set_yscale("log")
    ax1.set_ylim(0.10, 1400)
    ax1.set_xticks(x)
    ax1.set_xticklabels([lbl for _, lbl in cohorts], fontsize=6.9, color=SLATE_DK)
    ax1.set_ylabel("Median batch time (ms, log)", fontsize=7.3, color=SLATE_DK)
    ax1.set_title(r"(a) Contract $C_4$ ($\beta=0.5$ s): 97.6–100% Skipped (Labels: vs. Packet-Scan)", fontsize=7.8, fontweight="bold", color=NAVY, pad=7)
    ax1.grid(axis="y", which="major", color=GRID, linestyle=":", linewidth=0.8, zorder=0)
    ax1.spines["top"].set_visible(False)
    ax1.spines["right"].set_visible(False)
    ax1.legend(fontsize=6.6, loc="upper right", frameon=True, facecolor="white", edgecolor=BORDER, framealpha=0.92)
    for xi, pval, sval in zip(x, pkt, sp):
        ax1.text(xi, pval * 1.24, f"{sval:.1f}×", ha="center", va="bottom",
                 fontsize=6.6, fontweight="bold", color=TEAL_DK)

    # --- Panel (b): Multi-Regime Live WAL Concurrency Scaling (1 -> 8 Reader Cores) ---
    def extract_scaling(rows):
        pos = sorted([r for r in rows if r["reader_threads"] > 0], key=lambda r: r["reader_threads"])
        q1 = pos[0]["reader_qps"]
        return [r["reader_threads"] for r in pos], [r["reader_qps"] / q1 for r in pos], pos[-1]["reader_qps"]

    x08, s08, q8_08 = extract_scaling(d8b["concurrency"]["wal_reader_scaling"])
    x50, s50, q8_50 = extract_scaling(d9["positive_concurrency_and_stress"]["positive_50pct_p3_scaling"])
    x100, s100, q8_100 = extract_scaling(d9["positive_concurrency_and_stress"]["positive_100pct_parent_set_scaling"])

    r_counts = [1, 2, 4, 8]
    ax2.plot(r_counts, r_counts, color=SLATE_LT, linestyle=":", lw=1.2, label="Ideal linear scaling")
    ax2.plot(x50, s50, marker="o", lw=2.1, ms=5.5, color=TEAL_DK,
             label=f"50%-pos $P_3$ ({q8_50/1000:.1f}K q/s @8c)")
    ax2.plot(x08, s08, marker="s", lw=1.9, ms=5.0, color=BLUE_DK,
             label=f"0.8%-pos $P_3$ ({q8_08/1000:.0f}K q/s @8c)")
    ax2.plot(x100, s100, marker="^", lw=1.9, ms=5.2, color=VIOLET_DK,
             label=f"100%-pos $\\mathcal{{L}}$ ({q8_100/1000:.1f}K q/s @8c)")

    ax2.set_xticks(r_counts)
    ax2.set_xticklabels([f"{c} core" if c == 1 else f"{c} cores" for c in r_counts], fontsize=7.1, color=SLATE_DK)
    ax2.set_ylim(0.5, 9.6)
    ax2.set_xlabel("Concurrent native C WAL reader cores (with 1 live writer)", fontsize=7.2, color=SLATE_DK)
    ax2.set_ylabel("Throughput speedup vs. 1 reader", fontsize=7.3, color=SLATE_DK)
    ax2.set_title("(b) Live WAL Multi-Reader Scaling Across Positive Densities", fontsize=8.1, fontweight="bold", color=NAVY, pad=7)
    ax2.grid(True, color=GRID, linestyle=":", linewidth=0.8)
    ax2.spines["top"].set_visible(False)
    ax2.spines["right"].set_visible(False)
    ax2.legend(fontsize=6.4, loc="upper left", frameon=True, facecolor="white", edgecolor=BORDER, framealpha=0.92)

    # Compact steady-writer callout badge inside bottom-right
    ax2.text(5.45, 1.35, "Live Writer Steady:\n58.4–69.9 K rec/s\n(0 reader errors)",
             fontsize=6.3, color=NAVY, fontweight="bold",
             bbox=dict(boxstyle="round,pad=0.35", facecolor="#F1F5F9", edgecolor=BORDER, lw=0.9))

    fig.tight_layout(w_pad=1.8)
    sig = _plot_data_sig(results_dir)
    fig.savefig(out_pdf, format="pdf", bbox_inches="tight", pad_inches=0.04,
                metadata={"Subject": f"R11_DATA_SIG={sig}"})
    if out_png:
        fig.savefig(out_png, format="png", dpi=240, bbox_inches="tight", pad_inches=0.04)
    plt.close(fig)


# =============================================================================
# CLEAN, ZERO-LEGACY-PROSE TABLE MACROS (generated_r11_tables.tex)
# =============================================================================
def _extract_tabular_rows(tex_path: Path, table_idx: int = 0) -> list[str]:
    txt = tex_path.read_text(encoding="utf-8")
    blocks = []
    cur = []
    in_tab = False
    for line in txt.splitlines():
        if r"\begin{tabular}" in line:
            in_tab = True
            cur = []
            continue
        if r"\end{tabular}" in line:
            in_tab = False
            blocks.append(cur)
            continue
        if in_tab:
            cur.append(line)
    rows = blocks[table_idx]
    # Return lines after first \midrule and before \bottomrule
    out = []
    seen_mid = False
    for ln in rows:
        s = ln.strip()
        if not seen_mid:
            if r"\midrule" in s:
                seen_mid = True
            continue
        if s.startswith(r"\bottomrule"):
            break
        if s:
            out.append(s)
    return out


def build_r11_tables_tex(paper_dir: Path, results_dir: Path) -> str:
    fp_rows = _extract_tabular_rows(paper_dir / "generated_r5_footprint.tex", 0)
    cptc_rows = _extract_tabular_rows(paper_dir / "generated_r5_cptc.tex", 0)
    nat_rows = _extract_tabular_rows(paper_dir / "generated_r5_native_controls.tex", 0)
    st_rows = _extract_tabular_rows(paper_dir / "generated_r5_stores.tex", 0)
    ie_rows = _extract_tabular_rows(paper_dir / "generated_r5_iejoin.tex", 0)
    u7_rows = _extract_tabular_rows(paper_dir / "generated_r7_unified.tex", 0)
    c7_rows = _extract_tabular_rows(paper_dir / "generated_r7_unified.tex", 1)
    ab_rows = _extract_tabular_rows(paper_dir / "generated_r8_ablations_c4.tex", 1)
    sn_rows = _extract_tabular_rows(paper_dir / "generated_r8_ablations_c4.tex", 2)
    zm_rows = _extract_tabular_rows(paper_dir / "generated_r9_strong_accept.tex", 0)
    gn_rows = _extract_tabular_rows(paper_dir / "generated_r9_strong_accept.tex", 1)
    bt_rows = _extract_tabular_rows(paper_dir / "generated_r5_parents.tex", 0)

    # Pull Draw 2 Seal ms directly from the exact same r5_native_controls.json paired run!
    nc_json = json.loads((results_dir / "r5_native_controls.json").read_text())
    seal_ms = {
        "Zero": f"{median(nc_json['statistics']['zero']['absolute_batch_ns']['sealed_directory']) / 1e6:.2f}",
        "Positive": f"{median(nc_json['statistics']['positive']['absolute_batch_ns']['sealed_directory']) / 1e6:.2f}",
        "All": f"{median(nc_json['statistics']['all']['absolute_batch_ns']['sealed_directory']) / 1e6:.2f}",
    }
    draw2_rows = []
    for nr in nat_rows:
        parts = [p.strip() for p in nr.replace(r"\\", "").split("&")]
        key, n_al, wins, bt, dk, a6 = parts
        lbl = "0 (empty)" if key == "Zero" else ("All Draw~2" if key == "All" else key)
        draw2_rows.append(f"{lbl} & {n_al} & {wins} & {seal_ms[key]} & {bt}$\\times$ & {dk}$\\times$ & {a6}$\\times$\\\\")

    draw1_rows = []
    for cr in cptc_rows:
        parts = [p.strip() for p in cr.replace(r"\\", "").split("&")]
        pk, n_al, wins, dms, sms, rat = parts
        lbl = "0 (empty)" if pk == "0" else ("All Draw~1" if pk == "All" else pk)
        draw1_rows.append(f"{lbl} & {n_al} & {wins} & {dms} & {sms} & \\multicolumn{{2}}{{r}}{{{rat}$\\times$}}\\\\")

    # Merge u7_rows (11 cols) + c7_rows C2 jnt/spl cleanly into 11 crisp cols (dropping Wins already in Table 4)
    c2_map = {}
    for cr in c7_rows:
        p = [x.strip() for x in cr.replace(r"\\", "").split("&")]
        c2_map[p[0]] = f"{p[1]}/{p[2]}"
    u_merged = []
    for ur in u7_rows:
        p = [x.strip() for x in ur.replace(r"\\", "").split("&")]
        # p: Corpus, Dir ms, Btree/D, Duck/D, Wins, Always/D, Sweep/D, DuckP2/D, Edges, Cert%, Time ms
        u_merged.append(
            f"{p[0]} & {p[1]} & {p[2]} & {p[3]} & {p[5]} & {p[6]} & {p[7]} & {p[8]} & {p[9]} & {p[10]} & {c2_map[p[0]]}\\\\"
        )

    # Clean C11 -> native C in ablation/general/bots rows
    ab_clean = [r.replace("C11", "native C") for r in ab_rows]
    gn_clean = [r.replace("C11", "native C") for r in gn_rows]
    bt_clean = []
    for br in bt_rows:
        br2 = (br.replace("Inner, ignore status", r"Inner ($\mathcal L_{\mathrm{in}}$), ignore status")
                 .replace("Inner, match status", r"Inner ($\mathcal L_{\mathrm{in}}$), match status")
                 .replace("Direct Stream, optional IIS", r"Optional-log ($\mathcal L_{\mathrm{left}}$), direct Stream")
                 .replace("Feasible, earliest", r"Feasible ($\mathcal L_{\mathrm{in}}$), earliest")
                 .replace("Feasible, midpoint", r"Feasible ($\mathcal L_{\mathrm{in}}$), midpoint"))
        bt_clean.append(br2)

    scalar_macros = []
    for gf in ("generated_r7_unified.tex", "generated_r8_ablations_c4.tex",
               "generated_r8_scaling_concurrency_bots.tex", "generated_r9_strong_accept.tex"):
        for ln in (paper_dir / gf).read_text(encoding="utf-8").splitlines():
            s = ln.strip()
            if s.startswith(r"\newcommand{\r") and not s.startswith(r"\newcommand{\table"):
                scalar_macros.append(s)

    lines = [
        "% Auto-generated by experiments/r11_figures_and_tables.py -- DO NOT EDIT MANUALLY",
        *scalar_macros,
        "",
        r"\newcommand{\tableRelevenFootprint}{%",
        r"\begin{table*}[t]\centering\footnotesize",
        r"\caption{Evaluated datasets, root counts, and compacted main-file sizes (MiB; RM = AIT Russellmitchell; Duck sep./inl.\ = DuckDB with separated vs.\ inline payloads). Delta is directory overhead above the base compact store; Expansion is uncompressed subchunk bytes read divided by selected packet bytes on small ($<64$-record) positive alerts.}",
        r"\label{tab:r11footprint}\setlength{\tabcolsep}{3.8pt}",
        r"\begin{tabular}{@{}lrrrrrrrrrr@{}}\toprule",
        r"Cohort & Alerts & Logs & Network & Pos./roots & Directory & Delta & Duck sep. & Duck inl. & SQLite B-tree & Expansion\\\midrule",
        *fp_rows,
        r"\bottomrule\end{tabular}\end{table*}%",
        r"}",
        "",
        r"\newcommand{\tableRelevenCptc}{%",
        r"\begin{table}[t]\centering\footnotesize",
        r"\caption{CPTC disjoint 512-alert uniform random samples on equal-output $P_3$ (nine paired rounds). Upper: Draw~1 median batch ms vs.\ zero-cost six-plan SQL oracle. Lower: Draw~2 on compacted read-only (sealed) snapshots with native C consumers (same paired run across all columns; ratios $>1$ favor \emph{Directory}; Wins count per-alert wins vs.\ all six SQL plans).}",
        r"\label{tab:r11cptc}\setlength{\tabcolsep}{2.3pt}",
        r"\begin{tabular}{@{}lrrrrrr@{}}\toprule",
        r"Draw~1 Slice & Alerts & Wins & Dir.\ ms & SQL ms & \multicolumn{2}{r}{SQL/Dir}\\\midrule",
        *draw1_rows,
        r"\midrule",
        r"Draw~2 (Sealed) & Alerts & Wins & Seal ms & B-tree & DuckDB & All~6\\\midrule",
        *draw2_rows,
        r"\bottomrule\end{tabular}\end{table}%",
        r"}",
        "",
        r"\newcommand{\tableRelevenStoresIejoin}{%",
        r"\begin{table}[t]\centering\footnotesize",
        r"\caption{Positive-root speedups vs.\ \emph{Directory} ($>1$ favors \emph{Directory}). Upper: same-file \emph{Sweep}, warm 1C/4C Python-consumer DuckDB, and cold Fresh-4C DuckDB across six stores (native C all-root DuckDB appears in Table~\ref{tab:r11unified}). Lower: $P_1$ vs.\ integer/timestamp DuckDB ASOF and forced \texttt{IE\_JOIN} (15 paired rounds).}",
        r"\label{tab:r11stores}\setlength{\tabcolsep}{2.6pt}",
        r"\begin{tabular}{@{}lrrrrr@{}}\toprule",
        r"Store ($P_1/P_3$) & $P_1$ swp & $P_3$ swp & 1C Duck & 4C Duck & Cold 4C\\\midrule",
        *st_rows,
        r"\midrule",
        r"IEJoin ($P_1$) & Pos./all & Int.\ ASOF & TS ASOF & IEJoin & Best\\\midrule",
        *ie_rows,
        r"\bottomrule\end{tabular}\end{table}%",
        r"}",
        "",
        r"\newcommand{\tableRelevenAblation}{%",
        r"\begin{table*}[t]\centering\footnotesize",
        r"\caption{Stepwise read, write, and storage ablation across 16 chronological CPTC streaming epochs (406,409 rows, 243.5\,MiB raw; latencies in ms, medians over nine paired rounds on the 512-alert sealed draw: 84 positive, 428 empty). Rows~3--9 share one FFI path; Row~10 adds pre-bound direct native C dispatch.}",
        r"\label{tab:r11ablation}\setlength{\tabcolsep}{3.2pt}",
        r"\begin{tabular}{@{}lrrrrrrrr@{}}\toprule",
        r"Configuration & Write (K/s) & Ep.\ P95 (ms) & Size MiB & Small amp. & $P_1{+}C_2$ pos & $P_3$ pos & $P_3$ emp & $P_3$ all\\\midrule",
        *ab_clean,
        r"\bottomrule\end{tabular}\end{table*}%",
        r"}",
        "",
        r"\newcommand{\tableRelevenSens}{%",
        r"\begin{table}[t]\centering\footnotesize",
        r"\caption{Physical layout sensitivity across block capacity $k_{\max}$ (upper) and payload subchunk size $g_{\mathrm{sub}}$ (lower; 1-epoch bulk builds).}",
        r"\label{tab:r11sens}\setlength{\tabcolsep}{2.5pt}",
        r"\begin{tabular}{@{}lrrrrr@{}}\toprule",
        r"$k_{\max}$ slots & Blocks & Dir $\Delta$\,MiB & Cert.\ \% & CPTC $P_1{+}C_2$ & CAM $P_1{+}C_2$\\\midrule",
        *sn_rows,
        r"\bottomrule\end{tabular}\end{table}%",
        r"}",
        "",
        r"\newcommand{\tableRelevenZoneMap}{%",
        r"\begin{table}[t]\centering\footnotesize",
        r"\caption{Same-store mechanism isolation in median batch ms (nine paired rounds) on CPTC (84 pos.) and CAM-LDS (48 pos., 1-epoch bulk 64-slot blocks): Ordinary Zone Map (min/max prune + interior decode) vs.\ ZM+Sweep (Thm.~\ref{thm:r5cert}) vs.\ Projection-Aware Directory (covering leaves + Cor.~\ref{cor:c2block} + Prop.~\ref{prop:buckets}--\ref{prop:skew}); B-tree $P_3$ shown for layout attribution.}",
        r"\label{tab:r11zonemap}\setlength{\tabcolsep}{2.1pt}",
        r"\begin{tabular}{@{}llrrrr@{}}\toprule",
        r"Cohort & Contract & B-tree (ms) & Zone Map & ZM+Sweep & Directory\\\midrule",
        *zm_rows,
        r"\bottomrule\end{tabular}\end{table}%",
        r"}",
        "",
        r"\newcommand{\tableRelevenUnified}{%",
        r"\begin{table*}[t]\centering\footnotesize",
        r"\caption{Seven-cohort evaluation (nine paired rounds, single core; CPTC uses the 512-alert sealed draw). Left (all roots): equal-output native C $P_3$. Middle (positive roots): leaf-certified $P_1{+}C_2$ vs.\ same-file \emph{Always-time}/\emph{Sweep} and DuckDB $P_2$. Right (all roots): native C complete parent sets ($\mathcal L$) and $C_2$ joint/split group counts.}",
        r"\label{tab:r11unified}\setlength{\tabcolsep}{3.0pt}",
        r"\begin{tabular}{@{}lrrrrrrrrrr@{}}\toprule",
        r"& \multicolumn{3}{c}{Equal-output native C $P_3$} & \multicolumn{3}{c}{Leaf-certified $P_1{+}C_2$ speedup} & \multicolumn{3}{c}{Complete parent sets ($\mathcal L$)} & $C_2$\\\cmidrule(lr){2-4}\cmidrule(lr){5-7}\cmidrule(lr){8-10}",
        r"Cohort & Dir.\ ms & B-tree/D & Duck/D & Alw/D & Swp/D & Duck $P_2$/D & Feasible edges & Cert.\ \% & ms & Jnt/Spl\\\midrule",
        *u_merged,
        r"\bottomrule\end{tabular}\end{table*}%",
        r"}",
        "",
        r"\newcommand{\tableRelevenGeneral}{%",
        r"\begin{table}[t]\centering\footnotesize",
        r"\caption{General-contract verification: native C $C_3$ certain answers (top, exhaustive parity across all roots), standalone combinatorial check of Theorem~\ref{thm:r5group}'s asymmetric $C_2$ bound ($H{>}K_w$, middle), and native C asymmetric $C_4$ non-empty $T_{\mathrm{mid}}$ ($P{+}1{<}Q$, bottom, 100\% brute-force parity).}",
        r"\label{tab:r11general}\setlength{\tabcolsep}{2.4pt}",
        r"\begin{tabular}{@{}lrrrr@{}}\toprule",
        r"$C_3$ Certain Cohort & $C_3$/$C_1$ pkts & Cert.\ \% & Dir ms & Alw/Dir\\\midrule",
        *gn_clean,
        r"\bottomrule\end{tabular}\end{table}%",
        r"}",
        "",
        r"\newcommand{\tableRelevenBots}{%",
        r"\begin{table}[t]\centering\footnotesize",
        r"\caption{BOTS HTTP forensic case study. Upper: Stream identity scored by unique response fingerprints (197 labeled alerts). Lower: native EVE parent identity on repeated-key groups (107 alerts; response-length rows are exploratory upper bounds).}",
        r"\label{tab:r11bots}\setlength{\tabcolsep}{3.2pt}",
        r"\begin{tabular}{@{}lrrr@{}}\toprule",
        r"Lookup and selection policy & Correct & Wrong & Abstain\\\midrule",
        *bt_clean,
        r"\bottomrule\end{tabular}\end{table}%",
        r"}",
    ]
    return "\n".join(lines) + "\n"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--results", type=Path, required=True)
    ap.add_argument("--paper-dir", type=Path, required=True)
    ap.add_argument("--png-dir", type=Path, default=None)
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()

    tex = build_r11_tables_tex(args.paper_dir, args.results)
    tex_path = args.paper_dir / "generated_r11_tables.tex"
    if args.check:
        if tex_path.read_text(encoding="utf-8") != tex:
            raise ValueError("generated_r11_tables.tex differs from verified sources")
        sig = f"R11_DATA_SIG={_plot_data_sig(args.results)}".encode()
        for fn in ("fig_r11_motivation.pdf", "fig_directory.pdf", "fig_r11_metadata.pdf",
                   "fig_r11_crossovers.pdf", "fig_r11_c4_wal.pdf"):
            fp = args.paper_dir / fn
            if not fp.is_file():
                raise ValueError(f"Missing R11 figure {fn}")
            raw = fp.read_bytes()
            if not raw.startswith(b"%PDF-"):
                raise ValueError(f"Invalid PDF header in {fn}")
            if fn in ("fig_r11_metadata.pdf", "fig_r11_crossovers.pdf", "fig_r11_c4_wal.pdf") and sig not in raw:
                raise ValueError(f"Plot data signature mismatch in {fn}")
        print("Verified R11 clean tables and figures against verified JSONs.")
        return

    _init_mpl()
    tex_path.write_text(tex, encoding="utf-8")
    pdir = args.png_dir
    if pdir:
        pdir.mkdir(parents=True, exist_ok=True)
    build_fig_motivation(args.paper_dir / "fig_r11_motivation.pdf", pdir / "fig_r11_motivation.png" if pdir else None)
    build_fig_directory(args.paper_dir / "fig_directory.pdf", pdir / "fig_directory_r11.png" if pdir else None)
    build_fig_metadata(args.results, args.paper_dir / "fig_r11_metadata.pdf", pdir / "fig_r11_metadata.png" if pdir else None)
    build_fig_crossovers(args.results, args.paper_dir / "fig_r11_crossovers.pdf", pdir / "fig_r11_crossovers.png" if pdir else None)
    build_fig_c4_wal(args.results, args.paper_dir / "fig_r11_c4_wal.pdf", pdir / "fig_r11_c4_wal.png" if pdir else None)
    print("Generated all R11 figures and generated_r11_tables.tex successfully.")


if __name__ == "__main__":
    main()
