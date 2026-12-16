#!/usr/bin/env python3
"""
Direct cryptography benchmark — no numpy, no custom bridge, no ctypes.
"""
import time
import os
import statistics
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, AESGCMSIV

WARMUP = 10
ITERATIONS = 100
SIZE = 10 * 1024 * 1024  # 10 MB

def time_it(func, *args):
    for _ in range(WARMUP):
        func(*args)
    times = []
    for _ in range(ITERATIONS):
        start = time.perf_counter()
        func(*args)
        times.append(time.perf_counter() - start)
    mean = sum(times) / len(times)
    std = statistics.stdev(times) if len(times) > 1 else 0.0
    return mean, std

key = os.urandom(32)
nonce = os.urandom(12)
data = os.urandom(SIZE)
ad = b"benchmark"

print("=" * 70)
print("DIRECT CRYPTOGRAPHY BENCHMARK (no numpy, no custom bridge)")
print("=" * 70)

# AES-GCM
aes_gcm = AESGCM(key)
ct_gcm = aes_gcm.encrypt(nonce, data, ad)
t_enc_gcm, s_enc_gcm = time_it(aes_gcm.encrypt, nonce, data, ad)
t_dec_gcm, s_dec_gcm = time_it(aes_gcm.decrypt, nonce, ct_gcm, ad)

# AES-GCM-SIV
aes_siv = AESGCMSIV(key)
ct_siv = aes_siv.encrypt(nonce, data, ad)
t_enc_siv, s_enc_siv = time_it(aes_siv.encrypt, nonce, data, ad)
t_dec_siv, s_dec_siv = time_it(aes_siv.decrypt, nonce, ct_siv, ad)

tp_gcm = (SIZE / (1024*1024)) / t_enc_gcm
tp_siv = (SIZE / (1024*1024)) / t_enc_siv

print(f"\nAES-256-GCM:")
print(f"  Enc: {t_enc_gcm*1000:.4f} ± {s_enc_gcm*1000:.4f} ms")
print(f"  Dec: {t_dec_gcm*1000:.4f} ± {s_dec_gcm*1000:.4f} ms")
print(f"  Throughput: {tp_gcm:.2f} MB/s")

print(f"\nAES-256-GCM-SIV:")
print(f"  Enc: {t_enc_siv*1000:.4f} ± {s_enc_siv*1000:.4f} ms")
print(f"  Dec: {t_dec_siv*1000:.4f} ± {s_dec_siv*1000:.4f} ms")
print(f"  Throughput: {tp_siv:.2f} MB/s")

print(f"\nRatio (GCM / GCM-SIV throughput): {tp_gcm/tp_siv:.2f}x")
print(f"Ratio (GCM-SIV time / GCM time):   {t_enc_siv/t_enc_gcm:.2f}x")
print("=" * 70)