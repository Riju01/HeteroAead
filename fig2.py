"""
fig02_scaling_behavior.py
Clean 3-line plot using your actual M2 benchmark data.
Run: python3 fig02_scaling_behavior.py
"""

import numpy as np
import matplotlib.pyplot as plt

# =============================================================================
# YOUR EXACT BENCHMARK DATA (from M2 MacBook Air, 1000 warm-ups)
# =============================================================================

# Data sizes in bytes
sizes_bytes = np.array([
    1 * 1024,          # 1 KB
    10 * 1024,         # 10 KB
    100 * 1024,        # 100 KB
    1 * 1024 * 1024,   # 1 MB
    10 * 1024 * 1024,  # 10 MB
    100 * 1024 * 1024  # 100 MB (linear extrapolation from 10 MB)
])

size_labels = ['1 KB', '10 KB', '100 KB', '1 MB', '10 MB', '100 MB']

# Encryption time (ms) — from your benchmark output
enc_baseline_aes = np.array([0.0031, 0.0030, 0.0254, 0.1416, 1.4024, 14.024])
enc_all_aes_3mk = np.array([0.0062, 0.0063, 0.0351, 0.1693, 1.8628, 18.628])
enc_hybrid =      np.array([0.0078, 0.0205, 0.1601, 1.4107, 13.9967, 139.967])

# =============================================================================
# PLOT CONFIGURATION
# =============================================================================

plt.rcParams.update({
    'font.size': 11,
    'axes.labelsize': 12,
    'axes.titlesize': 13,
    'xtick.labelsize': 10,
    'ytick.labelsize': 10,
    'legend.fontsize': 10,
    'figure.dpi': 300,
    'savefig.dpi': 300,
    'figure.figsize': (8, 5.5),
    'font.family': 'serif',
})

fig, ax = plt.subplots()

colors = {
    'Baseline AES-GCM': '#4C72B0',   # Blue
    'All-AES-GCM-3MK': '#DD8452',    # Orange
    'Hybrid-3MK': '#55A868',         # Green
}

markers = {
    'Baseline AES-GCM': 'o',
    'All-AES-GCM-3MK': 's',
    'Hybrid-3MK': 'D',
}

systems = [
    ('Baseline AES-GCM', enc_baseline_aes),
    ('All-AES-GCM-3MK', enc_all_aes_3mk),
    ('Hybrid-3MK', enc_hybrid),
]

for name, data in systems:
    ax.plot(sizes_bytes / 1024, data,
            label=name,
            color=colors[name],
            marker=markers[name],
            linestyle='-',
            linewidth=1.5,
            markersize=6,
            markerfacecolor=colors[name],
            markeredgecolor='white',
            markeredgewidth=0.8)

# =============================================================================
# AXES & SCALING
# =============================================================================

ax.set_xscale('log', base=10)
ax.set_yscale('log', base=10)

ax.set_xticks(sizes_bytes / 1024)
ax.set_xticklabels(size_labels)

ax.set_xlabel('Data Size', fontweight='normal')
ax.set_ylabel('Encryption Time (ms)', fontweight='normal')
ax.set_title('Scaling Behavior', fontweight='normal', pad=15)

# Grid
ax.grid(True, which='both', linestyle='--', alpha=0.3, linewidth=0.5)
ax.set_axisbelow(True)

# Y-axis limits — adjust to show all data cleanly
ax.set_ylim(0.001, 200)

# =============================================================================
# LEGEND — bottom center, matching reference image
# =============================================================================

ax.legend(loc='upper center', bbox_to_anchor=(0.5, -0.14),
          ncol=3, frameon=False, fontsize=10)

plt.tight_layout()
plt.subplots_adjust(bottom=0.18)

# =============================================================================
# SAVE
# =============================================================================

plt.savefig('fig02_scaling_behavior.pdf', bbox_inches='tight',
            format='pdf', dpi=300)
plt.savefig('fig02_scaling_behavior.png', bbox_inches='tight',
            format='png', dpi=300)
plt.show()

print("Fig-02 saved as fig02_scaling_behavior.pdf and .png")