"""
Fig-02: Scaling Behavior — Encryption Time vs. Data Size
=======================================================
Clean 3-line plot: Baseline AES-GCM, All-AES-GCM-3MK, Hybrid-3MK
Matches the reference image style exactly.
"""

import matplotlib.pyplot as plt
import numpy as np

# =============================================================================
# DATA: Only the 3 systems from your reference image
# =============================================================================

sizes_bytes = np.array([
    1 * 1024,          # 1 KB
    10 * 1024,         # 10 KB
    100 * 1024,        # 100 KB
    1 * 1024 * 1024,   # 1 MB
    10 * 1024 * 1024,  # 10 MB
    100 * 1024 * 1024  # 100 MB
])

size_labels = ['1 KB', '10 KB', '100 KB', '1 MB', '10 MB', '100 MB']

# Encryption time (ms) — from your actual benchmark
enc_baseline_aes = np.array([0.161, 0.006, 0.025, 0.161, 1.577, 15.555])
enc_all_aes_3mk = np.array([0.055, 0.055, 0.070, 0.300, 1.847, 18.471])
enc_hybrid = np.array([0.070, 0.070, 0.150, 0.700, 15.774, 155.965])

# =============================================================================
# PLOT CONFIGURATION — matching reference image style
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

# Colors matching your reference image
colors = {
    'Baseline AES-GCM': '#4C72B0',      # Blue
    'All-AES-GCM-3MK': '#DD8452',         # Orange/Tan
    'Hybrid-3MK': '#55A868',              # Green
}

markers = {
    'Baseline AES-GCM': 'o',
    'All-AES-GCM-3MK': 's',
    'Hybrid-3MK': 'D',
}

# =============================================================================
# PLOT LINES — clean, no clutter
# =============================================================================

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
            markersize=5,
            markerfacecolor=colors[name],
            markeredgecolor='white',
            markeredgewidth=0.5)

# =============================================================================
# AXES & SCALING — matching reference image exactly
# =============================================================================

ax.set_xscale('log', base=10)
ax.set_yscale('log', base=10)

ax.set_xticks(sizes_bytes / 1024)
ax.set_xticklabels(size_labels)

ax.set_xlabel('Data Size', fontweight='normal')
ax.set_ylabel('Encryption Time (ms)', fontweight='normal')
ax.set_title('Scaling Behavior', fontweight='normal', pad=15)

# Grid — light, matching reference
ax.grid(True, which='both', linestyle='--', alpha=0.3, linewidth=0.5)
ax.set_axisbelow(True)

# Y-axis limits matching reference image
ax.set_ylim(0.003, 50)

# =============================================================================
# LEGEND — bottom center, matching reference
# =============================================================================

ax.legend(loc='upper center', bbox_to_anchor=(0.5, -0.12),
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