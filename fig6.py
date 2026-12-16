"""
Fig-04: Avalanche Effect
========================
Publication-style bar chart. 3 systems.
"""

import os
import numpy as np
import matplotlib.pyplot as plt

from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305, AESGCMSIV


def bit_flip(data, idx=0, bit=0):
    b = bytearray(data)
    b[idx] ^= (1 << bit)
    return bytes(b)


def avalanche(a, b):
    min_len = min(len(a), len(b))
    changed = sum(bin(x ^ y).count("1") for x, y in zip(a[:min_len], b[:min_len]))
    return changed / (min_len * 8)


# 10 MB plaintext
plaintext = os.urandom(10 * 1024 * 1024)
flipped = bit_flip(plaintext)

# Baseline AES-GCM
key = os.urandom(32)
nonce1 = os.urandom(12)
nonce2 = os.urandom(12)
ct1 = AESGCM(key).encrypt(nonce1, plaintext, b"avalanche")
ct2 = AESGCM(key).encrypt(nonce2, flipped, b"avalanche")
av_aes = avalanche(ct1, ct2)

# All-AES-GCM-3MK
n = len(plaintext) // 3
chunks1 = [plaintext[:n], plaintext[n:2*n], plaintext[2*n:]]
chunks2 = [flipped[:n], flipped[n:2*n], flipped[2*n:]]
ct_all1 = b""
ct_all2 = b""
for i, (c1, c2) in enumerate(zip(chunks1, chunks2)):
    k = os.urandom(32)
    nce1 = os.urandom(12)
    nce2 = os.urandom(12)
    ct_all1 += AESGCM(k).encrypt(nce1, c1, f"p{i}".encode())
    ct_all2 += AESGCM(k).encrypt(nce2, c2, f"p{i}".encode())
av_all = avalanche(ct_all1, ct_all2)

# Hybrid-3MK — using AES-GCM-SIV (matching paper architecture)
ct_hyb1 = b""
ct_hyb2 = b""
for i, (c1, c2, algo) in enumerate(zip(chunks1, chunks2, ["AES-GCM", "ChaCha20", "AES-GCM-SIV"])):
    k = os.urandom(32)
    if algo == "AES-GCM":
        nce1 = os.urandom(12)
        nce2 = os.urandom(12)
        ct_hyb1 += AESGCM(k).encrypt(nce1, c1, f"p{i}".encode())
        ct_hyb2 += AESGCM(k).encrypt(nce2, c2, f"p{i}".encode())
    elif algo == "ChaCha20":
        nce1 = os.urandom(12)
        nce2 = os.urandom(12)
        ct_hyb1 += ChaCha20Poly1305(k).encrypt(nce1, c1, f"p{i}".encode())
        ct_hyb2 += ChaCha20Poly1305(k).encrypt(nce2, c2, f"p{i}".encode())
    else:  # AES-GCM-SIV
        nce1 = os.urandom(12)
        nce2 = os.urandom(12)
        ct_hyb1 += AESGCMSIV(k).encrypt(nce1, c1, f"p{i}".encode())
        ct_hyb2 += AESGCMSIV(k).encrypt(nce2, c2, f"p{i}".encode())
av_hyb = avalanche(ct_hyb1, ct_hyb2)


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
avalanche_vals = [av_aes, av_all, av_hyb]
colors = ['#4C72B0', '#DD8452', '#55A868']

bars = ax.bar(systems, avalanche_vals, color=colors, edgecolor='black',
              linewidth=0.6, width=0.55)

ax.set_ylabel('Bit Difference Ratio', fontsize=10)
ax.set_title('Avalanche Effect', fontsize=11, pad=10)
ax.set_ylim(0.48, 0.52)

for bar, val in zip(bars, avalanche_vals):
    ax.text(bar.get_x() + bar.get_width()/2., bar.get_height() + 0.002,
            f'{val:.5f}', ha='center', va='bottom', fontsize=8)

ax.grid(True, axis='y', linestyle='--', linewidth=0.5, alpha=0.15)
ax.set_axisbelow(True)

plt.tight_layout()
plt.savefig('fig04_avalanche.pdf', bbox_inches='tight', format='pdf', dpi=600)
plt.savefig('fig04_avalanche.png', bbox_inches='tight', format='png', dpi=600)
plt.show()