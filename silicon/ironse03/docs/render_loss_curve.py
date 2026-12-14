#!/usr/bin/env python3
"""Render high-res 4-panel dark-theme IronSE-03 Silicon Optimization Loss Curve PNG (Rev 3.4 -> Wave 8 d=2)."""
import sys
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

OUT = sys.argv[1] if len(sys.argv) > 1 else "silicon_loss_curve.png"

waves = ["Rev 3.4", "W1", "W2", "W3", "W4A", "W4BC", "W5AB", "W5C", "W6", "W7\n(d=1)", "W8\n(d=2)", "W8.1", "W9F", "W10C\n(<100k!)"]
areas = [3.179, 2.997, 2.936, 2.933, 2.828, 2.697, 2.620, 2.625, 2.381, 2.161, 2.435, 2.505, 2.306, 2.213]
cells = [147.956, 137.800, 134.100, 133.800, 126.446, 118.679, 116.391, 116.690, 105.256, 98.928, 110.904, 113.859, 103.085, 99.771]
seqs  = [1.095, 1.092, 1.087, 1.071, 1.025, 1.005, 0.948, 0.949, 0.795, 0.697, 0.781, 0.796, 0.790, 0.772]

mods = ["vault_lockstep", "sha256 (d=1→d=2)", "bch255", "2048x PUF ROs", "spi_slave", "hmac_masked", "efuse_ctrl", "antifuse_ctrl"]
old_m = [1.458, 0.610, 0.345, 0.229, 0.170, 0.102, 0.114, 0.018]
new_m = [0.875, 0.557, 0.192, 0.148, 0.122, 0.106, 0.074, 0.030]

plt.rcParams.update({
    "figure.facecolor": "#070b14",
    "axes.facecolor": "#0f1626",
    "axes.edgecolor": "#22304d",
    "axes.labelcolor": "#cbd5e1",
    "xtick.color": "#94a3b8",
    "ytick.color": "#94a3b8",
    "text.color": "#e6eefc",
    "grid.color": "#1c2a46",
    "font.family": "DejaVu Sans",
})

fig, axes = plt.subplots(2, 2, figsize=(15.5, 9.4), dpi=180)
fig.suptitle(
    "IronSE-03 Silicon Optimization Loss Curve  (GF180MCU 5V Liberty · Rev 3.4 → Wave 10C Sub-100k Pure 3-Share d=2!)",
    fontsize=15.0, fontweight="bold", color="#f8fafc", y=0.975
)
fig.text(
    0.5, 0.942,
    "46/46 Unit · 32/32 E2E · 27/27 Bitwuzla Formal (30-Target Laser FI + 2-SNI!) · 73.1T Gate Glitch TVLA (<4.5 PASS!) · 17/17 Analog",
    ha="center", fontsize=9.6, color="#34d399", fontweight="bold"
)

x = np.arange(len(waves))

# Panel 1: Digital Core Area
ax = axes[0, 0]
ax.plot(x, areas, marker="o", linewidth=2.8, markersize=7, color="#38bdf8")
ax.fill_between(x, areas, 1.95, color="#38bdf8", alpha=0.14)
ax.axhline(areas[0], color="#fb7185", linestyle="--", alpha=0.5, linewidth=1.2)
ax.scatter([x[-5]], [areas[-5]], s=100, color="#fbbf24", zorder=5, label="W7 d=1 Floor (2.161 mm²)")
ax.scatter([x[-1]], [areas[-1]], s=125, color="#34d399", zorder=6, label="W10C Sub-100k d=2 (2.213 mm²)")
for i, v in enumerate(areas):
    dy = 0.055 if i not in (6, 9, 10, 12, 13) else -0.095
    col = "#34d399" if i == len(areas) - 1 else ("#fbbf24" if i == len(areas) - 5 else "#e2e8f0")
    ax.text(i, v + dy, f"{v:.3f}", ha="center", fontsize=7.3, fontweight="bold", color=col)
ax.set_title("Total Digital Core Area (mm²) — W10C d=2 ↓30.4% vs Rev 3.4 d=1!", fontsize=11.5, fontweight="bold", color="#38bdf8", pad=10)
ax.set_xticks(x); ax.set_xticklabels(waves, fontsize=8.3)
ax.set_ylim(1.95, 3.35); ax.grid(True, linestyle="--", alpha=0.5)
ax.legend(loc="lower left", frameon=True, facecolor="#0a1020", edgecolor="#22304d", fontsize=8.0)

# Panel 2: GF180MCU Standard Cells (k)
ax = axes[0, 1]
ax.plot(x, cells, marker="s", linewidth=2.8, markersize=6.8, color="#34d399")
ax.fill_between(x, cells, 88, color="#34d399", alpha=0.14)
ax.axhline(100.0, color="#fbbf24", linestyle=":", alpha=0.85, linewidth=1.6, label="100k Cell Barrier (W10C d=2: 99.8k!)")
ax.scatter([x[-5]], [cells[-5]], s=100, color="#fbbf24", zorder=5)
ax.scatter([x[-1]], [cells[-1]], s=125, color="#34d399", zorder=6)
for i, v in enumerate(cells):
    dy = 2.6 if i not in (6, 9, 10, 12, 13) else -4.8
    col = "#34d399" if i == len(cells) - 1 else ("#fbbf24" if i == len(cells) - 5 else "#e2e8f0")
    ax.text(i, v + dy, f"{v:.1f}k", ha="center", fontsize=7.3, fontweight="bold", color=col)
ax.set_title("GF180MCU Standard Cells (×1,000) — W10C 99.8k (SUB-100K Pure d=2!)", fontsize=11.5, fontweight="bold", color="#34d399", pad=10)
ax.set_xticks(x); ax.set_xticklabels(waves, fontsize=8.3)
ax.set_ylim(88, 158); ax.grid(True, linestyle="--", alpha=0.5)
ax.legend(loc="upper right", frameon=True, facecolor="#0a1020", edgecolor="#22304d", fontsize=8.0)

# Panel 3: Sequential Flip-Flop Area (mm²)
ax = axes[1, 0]
ax.plot(x, seqs, marker="^", linewidth=2.8, markersize=7.2, color="#a78bfa")
ax.fill_between(x, seqs, 0.62, color="#a78bfa", alpha=0.15)
ax.scatter([x[-5]], [seqs[-5]], s=100, color="#fbbf24", zorder=5)
ax.scatter([x[-1]], [seqs[-1]], s=125, color="#34d399", zorder=6)
for i, v in enumerate(seqs):
    dy = 0.024 if i not in (6, 9, 10, 12, 13) else -0.044
    col = "#34d399" if i == len(seqs) - 1 else ("#fbbf24" if i == len(seqs) - 5 else "#e2e8f0")
    ax.text(i, v + dy, f"{v:.3f}", ha="center", fontsize=7.3, fontweight="bold", color=col)
ax.set_title("Sequential Flip-Flop Area (mm²) — W10C ↓29.5% (12,130 FFs, Pure 3-Share!)", fontsize=11.5, fontweight="bold", color="#a78bfa", pad=10)
ax.set_xticks(x); ax.set_xticklabels(waves, fontsize=8.3)
ax.set_ylim(0.62, 1.17); ax.grid(True, linestyle="--", alpha=0.5)

# Panel 4: Per-Module Compaction (Rev 3.4 vs Wave 8 d=2)
ax = axes[1, 1]
y = np.arange(len(mods))[::-1]
ax.barh(y + 0.17, old_m, height=0.32, color="#64748b", alpha=0.55, label="Rev 3.4 Baseline (d=1)")
ax.barh(y - 0.17, new_m, height=0.32, color="#38bdf8", alpha=0.92, label="Rev 3.6 Wave 10C (Sub-100k d=2!)")
for idx, (o, n) in enumerate(zip(old_m, new_m)):
    yi = y[idx]
    pct = (n - o) / o * 100.0
    col = "#34d399" if pct <= 0 else "#fbbf24"
    if idx == 1:
        lbl = "-8.7% (d=2 < old d=1!)"
    elif idx == 7:
        lbl = "+0.012 (819×)"
    else:
        lbl = f"{pct:+.1f}%"
    ax.text(max(o, n) + 0.03, yi, lbl, va="center", fontsize=8.5, fontweight="bold", color=col)
ax.set_title("Per-Module Area (mm² · Rev 3.4 d=1 vs Wave 10C Sub-100k d=2!)", fontsize=11.5, fontweight="bold", color="#fbbf24", pad=10)
ax.set_yticks(y); ax.set_yticklabels(mods, fontsize=8.8)
ax.set_xlim(0, 1.85); ax.grid(True, axis="x", linestyle="--", alpha=0.5)
ax.legend(loc="lower right", frameon=True, facecolor="#0a1020", edgecolor="#22304d", fontsize=8.5)

plt.tight_layout(rect=[0.01, 0.01, 0.99, 0.925])
plt.savefig(OUT, dpi=180, facecolor=fig.get_facecolor())
print("Saved", OUT)
