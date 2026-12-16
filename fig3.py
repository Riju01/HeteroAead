"""
Fig-03: Ciphertext Entropy
==========================
Publication-style bar chart. 3 systems.
"""

import os
import math
import numpy as np
import matplotlib.pyplot as plt

from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305, AESGCMSIV


def shannon_entropy(data):
    if not data: return 0
    entropy = 0
    for x in range(256):
        p_x = float(data.count(bytes([x]))) / len(data)
        if p_x > 0:
            entropy += - p_x * math.log(p_x, 2)
    return entropy


plaintext = os.urandom(10 * 1024 * 1024)

# Baseline AES-GCM
key = os.urandom(32)
nonce = os.urandom(12)
ct_aes = AESGCM(key).encrypt(nonce, plaintext, b"test")
ent_aes = shannon_entropy(ct_aes)

# All-AES-GCM-3MK
n = len(plaintext) // 3
chunks = [plaintext[:n], plaintext[n:2*n], plaintext[2*n:]]
ct_all = b""
for i, chunk in enumerate(chunks):
    k = os.urandom(32)
    nce = os.urandom(12)
    ct_all += AESGCM(k).encrypt(nce, chunk, f"p{i}".encode())
ent_all = shannon_entropy(ct_all)

# Hybrid-3MK — using AES-GCM-SIV (matching paper architecture)
ct_hyb = b""
for i, (chunk, algo) in enumerate(zip(chunks, ["AES-GCM", "ChaCha20", "AES-GCM-SIV"])):
    k = os.urandom(32)
    if algo == "AES-GCM":
        nce = os.urandom(12)
        ct_hyb += AESGCM(k).encrypt(nce, chunk, f"p{i}".encode())
    elif algo == "ChaCha20":
        nce = os.urandom(12)
        ct_hyb += ChaCha20Poly1305(k).encrypt(nce, chunk, f"p{i}".encode())
    else:  # AES-GCM-SIV
        nce = os.urandom(12)
        ct_hyb += AESGCMSIV(k).encrypt(nce, chunk, f"p{i}".encode())
ent_hyb = shannon_entropy(ct_hyb)


plt.rcParams.update({
    'font.size': 9,
    'axes.labelsize': 10,
    'axes.titlesize': 11,
    'xtick.labelsize': 9,
    'ytick.labelsize': 9,
    'figure.dpi': 600,
    'savefig.dpi': 600,
    'figure.figsize': (5.5, 4.2),
    'font.family': 'serif',
})

fig, ax = plt.subplots()

systems = ['Baseline\nAES-GCM', 'All-AES-GCM\n-3MK', 'Hybrid-3MK']
entropy_vals = [ent_aes, ent_all, ent_hyb]
colors = ['#4C72B0', '#DD8452', '#55A868']

bars = ax.bar(systems, entropy_vals, color=colors, edgecolor='black',
              linewidth=0.6, width=0.55)

ax.set_ylabel('Shannon Entropy (bits/byte)', fontsize=10)
ax.set_title('Ciphertext Entropy', fontsize=11, pad=10)
ax.set_ylim(7.98, 8.005)

for bar, val in zip(bars, entropy_vals):
    ax.text(bar.get_x() + bar.get_width()/2., bar.get_height() + 0.0005,
            f'{val:.5f}', ha='center', va='bottom', fontsize=8)

ax.grid(True, axis='y', linestyle='--', linewidth=0.5, alpha=0.15)
ax.set_axisbelow(True)

plt.tight_layout()
plt.savefig('fig03_entropy.pdf', bbox_inches='tight', format='pdf', dpi=600)
plt.savefig('fig03_entropy.png', bbox_inches='tight', format='png', dpi=600)
plt.show()