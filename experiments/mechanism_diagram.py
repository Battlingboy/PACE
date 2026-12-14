"""Generate the unified R8 PVLDB architecture and block-certificate mechanism figure (fig_directory.pdf)."""
import argparse
from pathlib import Path

from reportlab.lib.colors import HexColor
from reportlab.pdfgen.canvas import Canvas


def draw(path: Path):
    W_PT, H_PT = 526, 198
    c = Canvas(str(path), pagesize=(W_PT, H_PT), invariant=1, pageCompression=1)
    c.setTitle("Unified Witness Store Architecture and Projection-Aware Block Certificates")
    c.setAuthor("Anonymous authors")

    # Harmonious academic vector palette
    NAVY      = HexColor("#1E293B")
    SLATE     = HexColor("#475569")
    MUTED     = HexColor("#64748B")
    BORDER    = HexColor("#CBD5E1")
    PANEL_BG  = HexColor("#F8FAFC")

    TEAL      = HexColor("#0F766E")
    TEAL_BG   = HexColor("#F0FDFA")
    TEAL_BD   = HexColor("#99F6E4")

    BLUE      = HexColor("#1D4ED8")
    BLUE_MID  = HexColor("#2563EB")
    BLUE_BG   = HexColor("#EFF6FF")
    BLUE_BD   = HexColor("#BFDBFE")

    AMBER     = HexColor("#B45309")
    AMBER_BG  = HexColor("#FFFBEB")
    AMBER_BD  = HexColor("#FDE68A")

    PURPLE    = HexColor("#6D28D9")
    PURPLE_BG = HexColor("#F5F3FF")
    PURPLE_BD = HexColor("#DDD6FE")

    WHITE     = HexColor("#FFFFFF")

    def rrect(x, y, w, h, r=4, fill=WHITE, stroke=BORDER, sw=0.65, dashed=False):
        c.saveState()
        c.setFillColor(fill)
        c.setStrokeColor(stroke)
        c.setLineWidth(sw)
        if dashed:
            c.setDash(2.2, 1.6)
        c.roundRect(x, y, w, h, r, stroke=1 if stroke else 0, fill=1 if fill else 0)
        c.restoreState()

    def txt(x, y, s, size=7.2, bold=False, color=NAVY, align="left"):
        c.saveState()
        c.setFillColor(color)
        c.setFont("Helvetica-Bold" if bold else "Helvetica", size)
        if align == "center":
            c.drawCentredString(x, y, s)
        elif align == "right":
            c.drawRightString(x, y, s)
        else:
            c.drawString(x, y, s)
        c.restoreState()

    def arrow_h(x1, y, x2, color=SLATE, lw=1.0):
        c.saveState()
        c.setStrokeColor(color)
        c.setFillColor(color)
        c.setLineWidth(lw)
        c.line(x1, y, x2 - 3.2, y)
        p = c.beginPath()
        p.moveTo(x2, y)
        p.lineTo(x2 - 4.2, y + 2.2)
        p.lineTo(x2 - 4.2, y - 2.2)
        p.close()
        c.drawPath(p, stroke=0, fill=1)
        c.restoreState()

    def badge(x, y, num_str, title_str, accent):
        c.saveState()
        c.setFillColor(accent)
        c.roundRect(x, y - 1, 12, 11, 2.5, stroke=0, fill=1)
        c.setFillColor(WHITE)
        c.setFont("Helvetica-Bold", 7.0)
        c.drawCentredString(x + 6, y + 1.8, num_str)
        c.restoreState()
        txt(x + 15.5, y + 1.6, title_str, size=8.0, bold=True, color=NAVY)

    def icon_db(cx, cy, color):
        c.saveState()
        c.setStrokeColor(color)
        c.setFillColor(WHITE)
        c.setLineWidth(0.75)
        c.roundRect(cx - 4.5, cy - 4.5, 9, 9, 1.8, stroke=1, fill=1)
        c.line(cx - 4.5, cy + 1.2, cx + 4.5, cy + 1.2)
        c.line(cx - 4.5, cy - 1.6, cx + 4.5, cy - 1.6)
        c.restoreState()

    def icon_shield(cx, cy, color):
        c.saveState()
        c.setStrokeColor(color)
        c.setFillColor(WHITE)
        c.setLineWidth(0.8)
        p = c.beginPath()
        p.moveTo(cx, cy + 5.0)
        p.lineTo(cx + 4.4, cy + 3.2)
        p.lineTo(cx + 3.8, cy - 1.6)
        p.lineTo(cx, cy - 4.8)
        p.lineTo(cx - 3.8, cy - 1.6)
        p.lineTo(cx - 4.4, cy + 3.2)
        p.close()
        c.drawPath(p, stroke=1, fill=1)
        c.line(cx - 1.8, cy - 0.2, cx - 0.3, cy - 1.7)
        c.line(cx - 0.3, cy - 1.7, cx + 2.2, cy + 1.5)
        c.restoreState()

    # ==================== STAGE 1: COMPACT EPOCH LAYOUT ====================
    rrect(2, 4, 152, 190, r=5, fill=PANEL_BG, stroke=BORDER, sw=0.75)
    badge(8, 179, "1", "Epoch Ingestion & Layout", NAVY)
    txt(8, 170, "Alerts + Coarse Logs + Packet Streams", size=6.4, color=MUTED)

    cards_s1 = [
        (134, TEAL_BG, TEAL_BD, TEAL, "Equivalence Buckets",
         "Group by q = (h, p, s, port, d)", "Up to 659x log collapse + delta IDs"),
        (93, BLUE_BG, BLUE_BD, BLUE, "Port-Homogeneous Directory",
         "64-slot (h, p, port) blocks; 0% mixed", "Covering extrema + inline dir_ids"),
        (52, PURPLE_BG, PURPLE_BD, PURPLE, "4-Slot Adaptive Subchunks",
         "1 KiB targeted PCAP frame slices", "1.00x-1.12x small-query expansion"),
        (11, AMBER_BG, AMBER_BD, AMBER, "Pre-Digested ZSTD Text",
         "Per-role trained DDict (23.3 KiB)", "0-FFI DDict inflate; 90.1 MiB on CPTC"),
    ]
    for cy, bg, bd, acc, head, l1, l2 in cards_s1:
        rrect(8, cy, 140, 35, r=3.5, fill=bg, stroke=bd, sw=0.7)
        icon_db(16, cy + 25.5, acc)
        txt(24, cy + 23.2, head, size=7.1, bold=True, color=acc)
        txt(11, cy + 13.0, l1, size=6.2, color=NAVY)
        txt(11, cy + 4.2, l2, size=6.0, bold=True, color=SLATE)

    # Connector Stage 1 -> Stage 2
    arrow_h(154, 100, 165, color=SLATE, lw=1.1)

    # ==================== STAGE 2: UNIFIED BLOCK CERTIFICATES ====================
    rrect(165, 4, 206, 190, r=5, fill=PANEL_BG, stroke=BORDER, sw=0.75)
    badge(171, 179, "2", "Projection-Aware Block Certificates", TEAL)
    txt(171, 170, "B-tree leaf decision over homogeneous block extrema [b, c]", size=6.4, color=MUTED)

    # Worked Ownership Timeline Box (Section 4 Example: q1 [8,20], q2 [12,24], switch at 21, C4 pivot P=16, R=17)
    rrect(171, 91, 194, 75, r=4, fill=WHITE, stroke=BORDER, sw=0.65)
    t_x0 = 223.0
    t_scale = 8.10  # ticks 8..24 -> 16 * 8.10 = 129.6 pt (ends at 352.6 < 365)

    def tx(val):
        return t_x0 + (val - 8.0) * t_scale

    txt(174.5, 155, "q1: [8, 20]", size=6.2, bold=True, color=TEAL)
    c.saveState()
    c.setStrokeColor(TEAL)
    c.setFillColor(TEAL)
    c.setLineWidth(2.2)
    c.line(tx(8), 157.5, tx(20), 157.5)
    c.circle(tx(8), 157.5, 1.9, stroke=0, fill=1)
    c.circle(tx(20), 157.5, 1.9, stroke=0, fill=1)
    c.restoreState()

    txt(174.5, 144, "q2: [12, 24]", size=6.2, bold=True, color=BLUE_MID)
    c.saveState()
    c.setStrokeColor(BLUE_MID)
    c.setFillColor(BLUE_MID)
    c.setLineWidth(2.2)
    c.line(tx(12), 146.5, tx(24), 146.5)
    c.circle(tx(12), 146.5, 1.9, stroke=0, fill=1)
    c.circle(tx(24), 146.5, 1.9, stroke=0, fill=1)
    c.restoreState()

    # Coalesced Run-Sweep Ownership Bar
    txt(174.5, 130.5, "Canonical", size=6.0, bold=True, color=NAVY)
    txt(174.5, 123.5, "Runs", size=6.0, bold=True, color=NAVY)
    c.saveState()
    c.setFillColor(TEAL)
    c.rect(tx(8), 124.5, tx(21) - tx(8), 11, stroke=0, fill=1)
    c.setFillColor(BLUE_MID)
    c.rect(tx(21), 124.5, tx(24) - tx(21), 11, stroke=0, fill=1)
    c.setFillColor(WHITE)
    c.setFont("Helvetica-Bold", 6.3)
    c.drawCentredString((tx(8) + tx(21)) / 2, 127.8, "Owner: q1 (id 50)")
    c.drawCentredString((tx(21) + tx(24)) / 2, 127.8, "q2")
    c.restoreState()

    # Axis ticks (including C4 pivot P=16, R=17 and canonical switch 21)
    c.saveState()
    c.setStrokeColor(MUTED)
    c.setLineWidth(0.45)
    c.line(tx(8), 117, tx(24), 117)
    for tv in (8, 12, 13, 16, 18, 21, 22, 24):
        c.line(tx(tv), 115.2, tx(tv), 118.8)
        txt(tx(tv), 109.2, str(tv), size=5.6, color=SLATE, align="center")
    # Dashed C4 boundary at P=16 / R=17
    c.setStrokeColor(PURPLE)
    c.setLineWidth(0.65)
    c.setDash(1.6, 1.4)
    c.line(tx(16.5), 94, tx(16.5), 162)
    c.restoreState()
    txt(tx(16.5), 161.2, "P=16|R=17", size=5.2, bold=True, color=PURPLE, align="center")

    # Block A [13,16] (Certified across P1/C2/L/C4!) & Block B [18,22] (P1 split at 21; C4 leaf-cert. b=18>=R!)
    rrect(tx(13), 94.8, tx(16) - tx(13), 11.5, r=2, fill=TEAL_BG, stroke=TEAL, sw=0.85)
    txt((tx(13) + tx(16)) / 2, 98.3, "A", size=6.2, bold=True, color=TEAL, align="center")
    txt(174.5, 98.0, "Block A [13,16]", size=5.9, bold=True, color=TEAL)

    rrect(tx(18), 94.8, tx(22) - tx(18), 11.5, r=2, fill=AMBER_BG, stroke=AMBER, sw=0.85, dashed=True)
    txt((tx(18) + tx(22)) / 2, 98.3, "B [18,22]", size=5.7, bold=True, color=AMBER, align="center")

    # Two Certificate Decision Rules inside Stage 2
    rrect(171, 51, 194, 35, r=3.5, fill=TEAL_BG, stroke=TEAL_BD, sw=0.7)
    icon_shield(179, 75, TEAL)
    txt(187, 73.2, "Leaf-Certified Blocks (Block A [13,16])", size=6.8, bold=True, color=TEAL)
    txt(175, 63.2, "P1/C2: emit 100..103 & [flo(c), fhi(b)] (0 nav/exact)", size=5.9, color=NAVY)
    txt(175, 54.8, "Set L & C4: attach {q1, q2} (12 edges); left probe c=16<=P", size=5.85, color=SLATE)

    rrect(171, 11, 194, 35, r=3.5, fill=AMBER_BG, stroke=AMBER_BD, sw=0.7)
    txt(175, 34.5, "Projection-Dependent Fallback (Block B [18,22])", size=6.8, bold=True, color=AMBER)
    txt(175, 24.5, "P1/L straddle switch 21 -> decode exact; C4 cert. b=18>=R", size=5.85, color=NAVY)
    txt(175, 15.8, "Empty First-Hop Guard: 1-probe anti-join + DDict SHA-256", size=5.85, color=SLATE)

    # Connector Stage 2 -> Stage 3
    arrow_h(371, 100, 382, color=SLATE, lw=1.1)

    # ==================== STAGE 3: PROJECTION-DRIVEN PHYSICAL ACCESS ====================
    rrect(382, 4, 142, 190, r=5, fill=PANEL_BG, stroke=BORDER, sw=0.75)
    badge(388, 179, "3", "Projection-Routed Access", BLUE)
    txt(388, 170, "Projection -> Minimal Physical Columns", size=6.2, color=MUTED)

    cards_s3 = [
        (117, BLUE_BG, BLUE_BD, BLUE, "Complete Parent Sets (L)",
         "Read: dir leaf + log_buckets only",
         "Skip: nav, exact, blockchunk, text",
         "15.85B edges / 8.5 MiB / 198 ms"),
        (64, TEAL_BG, TEAL_BD, TEAL, "Canonical & Quantifiers",
         "P1/C2/C4: leaf extrema [b, c] cert.",
         "Fallback exact on straddling only",
         "C4: 97.6%-100% leaf skip (7x-90x)"),
        (11, PURPLE_BG, PURPLE_BD, PURPLE, "Raw Evidence Receipt (P3)",
         "Read: needed 4-slots + DDict text",
         "Framed C11 OpenSSL EVP SHA-256",
         "1.00x-1.12x small-query read amp."),
    ]
    for cy, bg, bd, acc, head, l1, l2, l3 in cards_s3:
        rrect(388, cy, 130, 47, r=3.5, fill=bg, stroke=bd, sw=0.7)
        txt(393, cy + 36.5, head, size=7.1, bold=True, color=acc)
        txt(393, cy + 26.2, l1, size=6.05, color=NAVY)
        txt(393, cy + 16.8, l2, size=6.05, color=NAVY)
        txt(393, cy + 6.8, l3, size=5.95, bold=True, color=SLATE)

    c.showPage()
    c.save()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", required=True, type=Path)
    out_path = parser.parse_args().out
    out_path.parent.mkdir(parents=True, exist_ok=True)
    draw(out_path)
