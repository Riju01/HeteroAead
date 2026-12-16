#!/usr/bin/env python3
"""Plot Figure 2 (Scaling Behavior) directly from benchmark_results_*.json with ±1 SD error bars."""

import glob
import json
import numpy as np
import matplotlib.pyplot as plt

files = sorted(glob.glob("benchmark_results_*.json"))
if not files:
    raise FileNotFoundError("Run run_benchmarks.py first to generate benchmark_results_*.json")

with open(files[0]) as f:
    res = json.load(f)

scaling = res["scaling"]

plt.rcParams.update({
    "font.size": 10,
    "axes.labelsize": 11,
    "axes.titlesize": 12,
    "xtick.labelsize": 9,
    "ytick.labelsize": 9,
    "legend.fontsize": 9,
    "figure.dpi": 300,
    "savefig.dpi": 300,
    "figure.figsize": (7.2, 4.2),  # Compact aspect ratio for 10-page limit
    "font.family": "serif",
})

fig, ax = plt.subplots()

styles = {
    "Baseline AES-GCM":      ("#4C72B0", "o", "-"),
    "All-AES-GCM-3MK":       ("#DD8452", "s", "-"),
    "Hybrid-3MK (Serial)":   ("#55A868", "D", "-"),
    "Hybrid-3MK (Parallel)": ("#C44E52", "^", "--"),
}

for name, (color, marker, ls) in styles.items():
    if name not in scaling:
        continue
    x = np.array(scaling[name]["sizes"]) / 1024.0  # KB
    y = np.array(scaling[name]["mean_ms"])
    yerr = np.array(scaling[name]["std_ms"])
    # Clip lower error bar on log scale so y - yerr stays positive
    yerr_low = np.minimum(yerr, y * 0.9)
    ax.errorbar(
        x, y, yerr=[yerr_low, yerr],
        label=name, color=color, marker=marker, linestyle=ls,
        linewidth=1.5, markersize=5.5, capsize=3, capthick=1.0,
        markeredgecolor="white", markeredgewidth=0.6,
    )

first_key = next(iter(scaling))
x_ticks = np.array(scaling[first_key]["sizes"]) / 1024.0
ax.set_xscale("log", base=10)
ax.set_yscale("log", base=10)
ax.set_xticks(x_ticks)
ax.set_xticklabels(scaling[first_key]["labels"])
ax.set_xlabel("Data Size")
ax.set_ylabel("Encryption Time (ms)")
ax.set_title("Scaling Behavior (Mean ± 1 SD, n = 100)")
ax.grid(True, which="both", linestyle="--", alpha=0.3, linewidth=0.5)
ax.set_axisbelow(True)

ax.legend(loc="upper center", bbox_to_anchor=(0.5, -0.16), ncol=2, frameon=False)
plt.tight_layout()
plt.savefig("fig02_scaling_behavior.pdf", bbox_inches="tight")
plt.savefig("fig02_scaling_behavior.png", bbox_inches="tight")
print(f"Saved fig02_scaling_behavior.pdf/.png from {files[0]}")