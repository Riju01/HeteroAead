#!/usr/bin/env python3
"""
Complete benchmark script for the paper.
Uses LINE's optimized C library for hardware-accelerated AES-GCM-SIV when available.

SETUP:
    1. Build LINE aes-gcm-siv library (see build instructions above)
    2. Place the .dylib in the same directory or update LIB_PATH below
    3. Run: python3 benchmark_final.py

Dependencies:
    pip install cryptography numpy
"""

import os
import time
import numpy as np
import ctypes
from ctypes import c_int, c_size_t, c_uint8, POINTER, byref
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305, AESGCMSIV

# =============================================================================
# AES-GCM-SIV Backend Selection
# =============================================================================
POSSIBLE_LIB_PATHS = [
    "./libaes_gcm_siv.dylib",
    "./aes-gcm-siv/build/libaes_gcm_siv.dylib",
    "../aes-gcm-siv/build/libaes_gcm_siv.dylib",
    "/usr/local/lib/libaes_gcm_siv.dylib",
    "/opt/homebrew/lib/libaes_gcm_siv.dylib",
    "./libaes_gcm_siv.so",
    "./aes-gcm-siv/build/libaes_gcm_siv.so",
]

LIB_PATH = None
for path in POSSIBLE_LIB_PATHS:
    if os.path.exists(path):
        LIB_PATH = path
        break

USING_HARDWARE = False
GCM_SIV_BACKEND = "cryptography (software fallback)"

if LIB_PATH:
    try:
        lib = ctypes.CDLL(LIB_PATH)
        
        # LINE library C API (based on their header structure)
        # These are educated guesses based on typical C AEAD APIs
        # Adjust if the actual API differs after building
        
        try:
            # Try context-based API first
            lib.aes_gcm_siv_new.argtypes = [POINTER(c_uint8), c_size_t]
            lib.aes_gcm_siv_new.restype = ctypes.c_void_p
            
            lib.aes_gcm_siv_encrypt.argtypes = [
                ctypes.c_void_p,  # ctx
                POINTER(c_uint8), c_size_t,  # nonce
                POINTER(c_uint8), c_size_t,  # aad
                POINTER(c_uint8), c_size_t,  # plaintext
                POINTER(c_uint8), POINTER(c_size_t)  # ciphertext, ct_len
            ]
            lib.aes_gcm_siv_encrypt.restype = c_int
            
            lib.aes_gcm_siv_decrypt.argtypes = [
                ctypes.c_void_p,  # ctx
                POINTER(c_uint8), c_size_t,  # nonce
                POINTER(c_uint8), c_size_t,  # aad
                POINTER(c_uint8), c_size_t,  # ciphertext
                POINTER(c_uint8), POINTER(c_size_t)  # plaintext, pt_len
            ]
            lib.aes_gcm_siv_decrypt.restype = c_int
            
            lib.aes_gcm_siv_free.argtypes = [ctypes.c_void_p]
            lib.aes_gcm_siv_free.restype = None
            
            class AESGCMSIV_HW:
                def __init__(self, key):
                    self.key = key
                    key_arr = (c_uint8 * len(key)).from_buffer_copy(key)
                    self.ctx = lib.aes_gcm_siv_new(key_arr, len(key))
                    if not self.ctx:
                        raise ValueError("Failed to create AES-GCM-SIV context")
                
                def encrypt(self, nonce, plaintext, aad=b""):
                    nonce_arr = (c_uint8 * len(nonce)).from_buffer_copy(nonce)
                    pt_arr = (c_uint8 * len(plaintext)).from_buffer_copy(plaintext)
                    aad_arr = (c_uint8 * len(aad)).from_buffer_copy(aad) if aad else None
                    aad_len = len(aad) if aad else 0
                    
                    ct_buf = (c_uint8 * (len(plaintext) + 16))()
                    ct_len = c_size_t(0)
                    
                    ret = lib.aes_gcm_siv_encrypt(
                        self.ctx,
                        nonce_arr, len(nonce),
                        aad_arr, aad_len,
                        pt_arr, len(plaintext),
                        ct_buf, byref(ct_len)
                    )
                    if ret != 0:
                        raise ValueError(f"Encryption failed: {ret}")
                    return bytes(ct_buf[:ct_len.value])
                
                def decrypt(self, nonce, ciphertext, aad=b""):
                    nonce_arr = (c_uint8 * len(nonce)).from_buffer_copy(nonce)
                    ct_arr = (c_uint8 * len(ciphertext)).from_buffer_copy(ciphertext)
                    aad_arr = (c_uint8 * len(aad)).from_buffer_copy(aad) if aad else None
                    aad_len = len(aad) if aad else 0
                    
                    pt_buf = (c_uint8 * (len(ciphertext) - 16))()
                    pt_len = c_size_t(0)
                    
                    ret = lib.aes_gcm_siv_decrypt(
                        self.ctx,
                        nonce_arr, len(nonce),
                        aad_arr, aad_len,
                        ct_arr, len(ciphertext),
                        pt_buf, byref(pt_len)
                    )
                    if ret != 0:
                        raise ValueError(f"Decryption failed: {ret} (auth failure?)")
                    return bytes(pt_buf[:pt_len.value])
                
                def __del__(self):
                    if hasattr(self, 'ctx') and self.ctx:
                        lib.aes_gcm_siv_free(self.ctx)
            
            def enc_gcm_siv(key, plaintext, ad):
                nonce = os.urandom(12)
                cipher = AESGCMSIV_HW(key)
                ct = cipher.encrypt(nonce, plaintext, ad)
                return nonce, ct
            
            def dec_gcm_siv(key, nonce, ciphertext, ad):
                cipher = AESGCMSIV_HW(key)
                return cipher.decrypt(nonce, ciphertext, ad)
            
            USING_HARDWARE = True
            GCM_SIV_BACKEND = f"LINE Hardware-Accelerated ({LIB_PATH})"
            
        except AttributeError:
            # Try direct key-inlined API
            try:
                lib.aes_gcm_siv_encrypt.argtypes = [
                    POINTER(c_uint8), c_size_t,  # key
                    POINTER(c_uint8), c_size_t,  # nonce
                    POINTER(c_uint8), c_size_t,  # aad
                    POINTER(c_uint8), c_size_t,  # plaintext
                    POINTER(c_uint8), POINTER(c_size_t)  # ciphertext, ct_len
                ]
                lib.aes_gcm_siv_encrypt.restype = c_int
                
                lib.aes_gcm_siv_decrypt.argtypes = [
                    POINTER(c_uint8), c_size_t,  # key
                    POINTER(c_uint8), c_size_t,  # nonce
                    POINTER(c_uint8), c_size_t,  # aad
                    POINTER(c_uint8), c_size_t,  # ciphertext
                    POINTER(c_uint8), POINTER(c_size_t)  # plaintext, pt_len
                ]
                lib.aes_gcm_siv_decrypt.restype = c_int
                
                def enc_gcm_siv(key, plaintext, ad):
                    nonce = os.urandom(12)
                    key_arr = (c_uint8 * len(key)).from_buffer_copy(key)
                    nonce_arr = (c_uint8 * len(nonce)).from_buffer_copy(nonce)
                    pt_arr = (c_uint8 * len(plaintext)).from_buffer_copy(plaintext)
                    aad_arr = (c_uint8 * len(ad)).from_buffer_copy(ad) if ad else None
                    aad_len = len(ad) if ad else 0
                    
                    ct_buf = (c_uint8 * (len(plaintext) + 16))()
                    ct_len = c_size_t(0)
                    
                    ret = lib.aes_gcm_siv_encrypt(
                        key_arr, len(key),
                        nonce_arr, len(nonce),
                        aad_arr, aad_len,
                        pt_arr, len(plaintext),
                        ct_buf, byref(ct_len)
                    )
                    if ret != 0:
                        raise ValueError(f"Encryption failed: {ret}")
                    return nonce, bytes(ct_buf[:ct_len.value])
                
                def dec_gcm_siv(key, nonce, ciphertext, ad):
                    key_arr = (c_uint8 * len(key)).from_buffer_copy(key)
                    nonce_arr = (c_uint8 * len(nonce)).from_buffer_copy(nonce)
                    ct_arr = (c_uint8 * len(ciphertext)).from_buffer_copy(ciphertext)
                    aad_arr = (c_uint8 * len(ad)).from_buffer_copy(ad) if ad else None
                    aad_len = len(ad) if ad else 0
                    
                    pt_buf = (c_uint8 * (len(ciphertext) - 16))()
                    pt_len = c_size_t(0)
                    
                    ret = lib.aes_gcm_siv_decrypt(
                        key_arr, len(key),
                        nonce_arr, len(nonce),
                        aad_arr, aad_len,
                        ct_arr, len(ciphertext),
                        pt_buf, byref(pt_len)
                    )
                    if ret != 0:
                        raise ValueError(f"Decryption failed: {ret}")
                    return bytes(pt_buf[:pt_len.value])
                
                USING_HARDWARE = True
                GCM_SIV_BACKEND = f"LINE Hardware-Accelerated ({LIB_PATH})"
                
            except AttributeError as e2:
                print(f"WARNING: Library found but API mismatch: {e2}")
                raise
                
    except (OSError, ValueError, AttributeError) as e:
        print(f"WARNING: Could not load LINE library: {e}")
        print("Falling back to cryptography AESGCMSIV")
        USING_HARDWARE = False

if not USING_HARDWARE:
    def enc_gcm_siv(key, plaintext, ad):
        nonce = os.urandom(12)
        return nonce, AESGCMSIV(key).encrypt(nonce, plaintext, ad)
    
    def dec_gcm_siv(key, nonce, ciphertext, ad):
        return AESGCMSIV(key).decrypt(nonce, ciphertext, ad)

# -------------------------
# Configuration
# -------------------------
WARMUP = 10
ITERATIONS = 100
DEFAULT_SIZE = 10 * 1024 * 1024   # 10 MB

# -------------------------
# Low-level primitives
# -------------------------
def gen_key(): 
    return os.urandom(32)

def derive(master_key, salt, context, length=32):
    hkdf = HKDF(algorithm=hashes.SHA256(), length=length, salt=salt, info=context.encode())
    return hkdf.derive(master_key)

def enc_aes_gcm(key, plaintext, ad):
    nonce = os.urandom(12)
    return nonce, AESGCM(key).encrypt(nonce, plaintext, ad)

def dec_aes_gcm(key, nonce, ciphertext, ad):
    return AESGCM(key).decrypt(nonce, ciphertext, ad)

def enc_chacha(key, plaintext, ad):
    nonce = os.urandom(12)
    return nonce, ChaCha20Poly1305(key).encrypt(nonce, plaintext, ad)

def dec_chacha(key, nonce, ciphertext, ad):
    return ChaCha20Poly1305(key).decrypt(nonce, ciphertext, ad)

# -------------------------
# System implementations
# -------------------------
def ks_single_aes_gcm():
    return os.urandom(32)

def pure_enc_single_aes_gcm(key, data):
    return enc_aes_gcm(key, data, b"baseline")

def pure_dec_single_aes_gcm(key, package):
    nonce, ct = package
    return dec_aes_gcm(key, nonce, ct, b"baseline")

def full_enc_single_aes_gcm(data):
    key = ks_single_aes_gcm()
    package = pure_enc_single_aes_gcm(key, data)
    return key, package

def full_dec_single_aes_gcm(keys_package):
    key, package = keys_package
    return pure_dec_single_aes_gcm(key, package)

def ks_single_chacha():
    return os.urandom(32)

def pure_enc_single_chacha(key, data):
    return enc_chacha(key, data, b"baseline")

def pure_dec_single_chacha(key, package):
    nonce, ct = package
    return dec_chacha(key, nonce, ct, b"baseline")

def full_enc_single_chacha(data):
    key = ks_single_chacha()
    package = pure_enc_single_chacha(key, data)
    return key, package

def full_dec_single_chacha(keys_package):
    key, package = keys_package
    return pure_dec_single_chacha(key, package)

def ks_single_gcm_siv():
    return gen_key()

def pure_enc_single_gcm_siv(key, data):
    return enc_gcm_siv(key, data, b"baseline")

def pure_dec_single_gcm_siv(key, package):
    nonce, ct = package
    return dec_gcm_siv(key, nonce, ct, b"baseline")

def full_enc_single_gcm_siv(data):
    key = ks_single_gcm_siv()
    package = pure_enc_single_gcm_siv(key, data)
    return key, package

def full_dec_single_gcm_siv(keys_package):
    key, package = keys_package
    return pure_dec_single_gcm_siv(key, package)

def ks_hybrid():
    m1, m2, m3 = gen_key(), gen_key(), gen_key()
    salt = os.urandom(16)
    s1 = derive(m1, salt, "AES-GCM")
    s2 = derive(m2, salt, "ChaCha20")
    s3 = derive(m3, salt, "AES-GCM-SIV")
    return (m1, m2, m3, salt, s1, s2, s3)

def pure_enc_hybrid(keys, data):
    _, _, _, _, s1, s2, s3 = keys
    chunk = len(data) // 3
    c1 = data[:chunk]
    c2 = data[chunk:2*chunk]
    c3 = data[2*chunk:]
    ad1 = b"partition_id=1|offset=0"
    ad2 = f"partition_id=2|offset={chunk}".encode()
    ad3 = f"partition_id=3|offset={2*chunk}".encode()
    p1 = enc_aes_gcm(s1, c1, ad1)
    p2 = enc_chacha(s2, c2, ad2)
    p3 = enc_gcm_siv(s3, c3, ad3)
    return (p1, p2, p3, ad1, ad2, ad3)

def pure_dec_hybrid(keys, package):
    _, _, _, _, s1, s2, s3 = keys
    (n1, ct1), (n2, ct2), (n3, ct3), ad1, ad2, ad3 = package
    m1 = dec_aes_gcm(s1, n1, ct1, ad1)
    m2 = dec_chacha(s2, n2, ct2, ad2)
    m3 = dec_gcm_siv(s3, n3, ct3, ad3)
    return m1 + m2 + m3

def full_enc_hybrid(data):
    keys = ks_hybrid()
    package = pure_enc_hybrid(keys, data)
    return keys, package

def full_dec_hybrid(keys_package):
    keys, package = keys_package
    return pure_dec_hybrid(keys, package)

def ks_all_aes_gcm_3mk():
    m1, m2, m3 = gen_key(), gen_key(), gen_key()
    salt = os.urandom(16)
    s1 = derive(m1, salt, "AES-GCM-Chunk1")
    s2 = derive(m2, salt, "AES-GCM-Chunk2")
    s3 = derive(m3, salt, "AES-GCM-Chunk3")
    return (m1, m2, m3, salt, s1, s2, s3)

def pure_enc_all_aes_gcm_3mk(keys, data):
    _, _, _, _, s1, s2, s3 = keys
    chunk = len(data) // 3
    c1 = data[:chunk]
    c2 = data[chunk:2*chunk]
    c3 = data[2*chunk:]
    ad1 = b"partition_id=1|offset=0|cipher=AES-GCM"
    ad2 = f"partition_id=2|offset={chunk}|cipher=AES-GCM".encode()
    ad3 = f"partition_id=3|offset={2*chunk}|cipher=AES-GCM".encode()
    return (enc_aes_gcm(s1, c1, ad1), enc_aes_gcm(s2, c2, ad2), enc_aes_gcm(s3, c3, ad3), ad1, ad2, ad3)

def pure_dec_all_aes_gcm_3mk(keys, package):
    _, _, _, _, s1, s2, s3 = keys
    (n1, ct1), (n2, ct2), (n3, ct3), ad1, ad2, ad3 = package
    m1 = dec_aes_gcm(s1, n1, ct1, ad1)
    m2 = dec_aes_gcm(s2, n2, ct2, ad2)
    m3 = dec_aes_gcm(s3, n3, ct3, ad3)
    return m1 + m2 + m3

def full_enc_all_aes_gcm_3mk(data):
    keys = ks_all_aes_gcm_3mk()
    package = pure_enc_all_aes_gcm_3mk(keys, data)
    return keys, package

def full_dec_all_aes_gcm_3mk(keys_package):
    keys, package = keys_package
    return pure_dec_all_aes_gcm_3mk(keys, package)

# -------------------------
# Benchmark utilities
# -------------------------
def time_it(func, *args, warmup=WARMUP, iterations=ITERATIONS):
    for _ in range(warmup):
        func(*args)
    times = []
    for _ in range(iterations):
        start = time.perf_counter()
        func(*args)
        times.append(time.perf_counter() - start)
    return np.mean(times), np.std(times)

# -------------------------
# Main benchmark
# -------------------------
if __name__ == "__main__":
    print(f"{'='*80}")
    print(f"AES-GCM-SIV Backend: {GCM_SIV_BACKEND}")
    if USING_HARDWARE:
        print("✓ Hardware acceleration ENABLED")
    else:
        print("✗ Hardware acceleration DISABLED")
    print(f"{'='*80}")
    
    data = os.urandom(DEFAULT_SIZE)
    
    print("\n" + "=" * 80)
    print("TABLE 4: Serial Algorithmic Performance (10 MB, mean ± σ)")
    print("=" * 80)
    
    systems = [
        ("Baseline AES-GCM", ks_single_aes_gcm, pure_enc_single_aes_gcm, pure_dec_single_aes_gcm, full_enc_single_aes_gcm, full_dec_single_aes_gcm),
        ("Baseline ChaCha20", ks_single_chacha, pure_enc_single_chacha, pure_dec_single_chacha, full_enc_single_chacha, full_dec_single_chacha),
        ("Baseline AES-GCM-SIV", ks_single_gcm_siv, pure_enc_single_gcm_siv, pure_dec_single_gcm_siv, full_enc_single_gcm_siv, full_dec_single_gcm_siv),
        ("Hybrid-3MK (proposed)", ks_hybrid, pure_enc_hybrid, pure_dec_hybrid, full_enc_hybrid, full_dec_hybrid),
        ("All-AES-GCM-3MK", ks_all_aes_gcm_3mk, pure_enc_all_aes_gcm_3mk, pure_dec_all_aes_gcm_3mk, full_enc_all_aes_gcm_3mk, full_dec_all_aes_gcm_3mk),
    ]
    
    table3 = []
    for name, ks_fn, pe_fn, pd_fn, fe_fn, fd_fn in systems:
        ks_mean, ks_std = time_it(ks_fn)
        keys_package_example = fe_fn(data)
        keys = ks_fn()
        ct = pe_fn(keys, data)
        pe_mean, pe_std = time_it(pe_fn, keys, data)
        pd_mean, pd_std = time_it(pd_fn, keys, ct)
        fe_mean, fe_std = time_it(fe_fn, data)
        fd_mean, fd_std = time_it(fd_fn, keys_package_example)
        throughput = (DEFAULT_SIZE / (1024 * 1024)) / fe_mean
        
        table3.append({
            "name": name, "ks": (ks_mean, ks_std), "fe": (fe_mean, fe_std),
            "fd": (fd_mean, fd_std), "pe": (pe_mean, pe_std),
            "pd": (pd_mean, pd_std), "tp": throughput
        })
        
        print(f"\n{name}:")
        print(f"  Key Setup:  {ks_mean*1000:.4f} ± {ks_std*1000:.4f} ms")
        print(f"  Full Enc:   {fe_mean*1000:.4f} ± {fe_std*1000:.4f} ms")
        print(f"  Full Dec:   {fd_mean*1000:.4f} ± {fd_std*1000:.4f} ms")
        print(f"  Pure Enc:   {pe_mean*1000:.4f} ± {pe_std*1000:.4f} ms")
        print(f"  Pure Dec:   {pd_mean*1000:.4f} ± {pd_std*1000:.4f} ms")
        print(f"  Throughput: {throughput:.2f} MB/s")

    print("\n" + "=" * 80)
    print("TABLE 5: Per-Primitive Microbenchmarks (3.33 MB chunks, mean ± σ)")
    print("=" * 80)
    
    chunk = os.urandom(DEFAULT_SIZE // 3)
    ad = b"test_ad"
    
    k_aes = gen_key()
    ct_aes = enc_aes_gcm(k_aes, chunk, ad)
    te_aes, se_aes = time_it(enc_aes_gcm, k_aes, chunk, ad)
    td_aes, sd_aes = time_it(dec_aes_gcm, k_aes, ct_aes[0], ct_aes[1], ad)
    
    k_cha = gen_key()
    ct_cha = enc_chacha(k_cha, chunk, ad)
    te_cha, se_cha = time_it(enc_chacha, k_cha, chunk, ad)
    td_cha, sd_cha = time_it(dec_chacha, k_cha, ct_cha[0], ct_cha[1], ad)
    
    k_siv = gen_key()
    ct_siv = enc_gcm_siv(k_siv, chunk, ad)
    te_siv, se_siv = time_it(enc_gcm_siv, k_siv, chunk, ad)
    td_siv, sd_siv = time_it(dec_gcm_siv, k_siv, ct_siv[0], ct_siv[1], ad)
    
    print(f"\nAES-GCM:      Enc={te_aes*1000:.4f} ± {se_aes*1000:.4f}  Dec={td_aes*1000:.4f} ± {sd_aes*1000:.4f}  Sum={(te_aes+td_aes)*1000:.4f}")
    print(f"ChaCha20:     Enc={te_cha*1000:.4f} ± {se_cha*1000:.4f}  Dec={td_cha*1000:.4f} ± {sd_cha*1000:.4f}  Sum={(te_cha+td_cha)*1000:.4f}")
    print(f"AES-GCM-SIV:  Enc={te_siv*1000:.4f} ± {se_siv*1000:.4f}  Dec={td_siv*1000:.4f} ± {sd_siv*1000:.4f}  Sum={(te_siv+td_siv)*1000:.4f}")

    print("\n" + "=" * 80)
    print("ANALYSIS NUMBERS")
    print("=" * 80)
    
    hybrid_pe = [r["pe"][0] for r in table3 if "Hybrid" in r["name"]][0] * 1000
    all_aes_pe = [r["pe"][0] for r in table3 if "All-AES" in r["name"]][0] * 1000
    baseline_aes_tp = [r["tp"] for r in table3 if r["name"] == "Baseline AES-GCM"][0]
    hybrid_tp = [r["tp"] for r in table3 if "Hybrid" in r["name"]][0]
    sum_chunks = (te_aes + te_cha + te_siv) * 1000
    
    print(f"\nHybrid pure enc time:        {hybrid_pe:.4f} ms")
    print(f"Sum of 3 chunk enc times:    {sum_chunks:.4f} ms")
    print(f"Overhead:                    {((hybrid_pe - sum_chunks) / sum_chunks * 100):.2f}%")
    print(f"Hybrid / All-AES-GCM-3MK:    {hybrid_pe / all_aes_pe:.3f}x")
    print(f"Baseline AES-GCM throughput: {baseline_aes_tp:.2f} MB/s")
    print(f"Hybrid throughput:           {hybrid_tp:.2f} MB/s")
    print(f"Slowdown factor (Baseline/Hybrid): {baseline_aes_tp / hybrid_tp:.3f}x")

    print("\n" + "=" * 80)
    print("SCALING BENCHMARK: Full Encryption / Decryption Across Data Sizes")
    print("=" * 80)
    print(f"\n{'Size':>6s} | {'System':<30s} | {'Full Enc (ms)':>14s} | {'Full Dec (ms)':>14s} | {'Throughput (MB/s)':>18s}")
    print("-" * 95)
    
    scaling_sizes = [1, 10, 50, 100]  # MB
    for size_mb in scaling_sizes:
        size = size_mb * 1024 * 1024
        data = os.urandom(size)
        
        for name, ks_fn, pe_fn, pd_fn, fe_fn, fd_fn in systems:
            keys_package_example = fe_fn(data)
            fe_mean, _ = time_it(fe_fn, data)
            fd_mean, _ = time_it(fd_fn, keys_package_example)
            throughput = (size / (1024 * 1024)) / fe_mean
            print(f"{size_mb:5d}MB | {name:<30s} | {fe_mean*1000:14.3f} | {fd_mean*1000:14.3f} | {throughput:18.2f}")

    print("\n" + "=" * 80)
    print("TABLE 6: Security and Resilience Metrics")
    print("=" * 80)
    
    def shannon_entropy(data):
        arr = np.frombuffer(data, dtype=np.uint8)
        probs = np.bincount(arr, minlength=256) / len(arr)
        probs = probs[probs > 0]
        return float(-np.sum(probs * np.log2(probs)))
    
    def bit_flip(data, idx=0, bit=0):
        b = bytearray(data)
        b[idx] ^= (1 << bit)
        return bytes(b)
    
    def avalanche(a, b):
        min_len = min(len(a), len(b))
        changed = sum(bin(x ^ y).count("1") for x, y in zip(a[:min_len], b[:min_len]))
        return changed / (min_len * 8)
    
    # Entropy
    print("\n--- Entropy ---")
    k = gen_key()
    _, ct = enc_aes_gcm(k, data, b"entropy")
    ent_aes = shannon_entropy(ct)
    print(f"Baseline AES-GCM:  {ent_aes:.5f}")
    
    keys = ks_all_aes_gcm_3mk()
    pkg = pure_enc_all_aes_gcm_3mk(keys, data)
    ct_all = pkg[0][1] + pkg[1][1] + pkg[2][1]
    ent_all = shannon_entropy(ct_all)
    print(f"All-AES-GCM-3MK:   {ent_all:.5f}")
    
    keys = ks_hybrid()
    pkg = pure_enc_hybrid(keys, data)
    ct_hyb = pkg[0][1] + pkg[1][1] + pkg[2][1]
    ent_hyb = shannon_entropy(ct_hyb)
    print(f"Hybrid-3MK:        {ent_hyb:.5f}")
    
    # Avalanche
    print("\n--- Avalanche ---")
    d1 = os.urandom(DEFAULT_SIZE)
    d2 = bit_flip(d1)
    
    k = gen_key()
    p1 = enc_aes_gcm(k, d1, b"avalanche")
    p2 = enc_aes_gcm(k, d2, b"avalanche")
    av_aes = avalanche(p1[1], p2[1])
    print(f"Baseline AES-GCM:  {av_aes:.5f}")
    
    keys = ks_all_aes_gcm_3mk()
    pkg1 = pure_enc_all_aes_gcm_3mk(keys, d1)
    pkg2 = pure_enc_all_aes_gcm_3mk(keys, d2)
    ct1 = pkg1[0][1] + pkg1[1][1] + pkg1[2][1]
    ct2 = pkg2[0][1] + pkg2[1][1] + pkg2[2][1]
    av_all = avalanche(ct1, ct2)
    print(f"All-AES-GCM-3MK:   {av_all:.5f}")
    
    keys = ks_hybrid()
    pkg1 = pure_enc_hybrid(keys, d1)
    pkg2 = pure_enc_hybrid(keys, d2)
    ct1 = pkg1[0][1] + pkg1[1][1] + pkg1[2][1]
    ct2 = pkg2[0][1] + pkg2[1][1] + pkg2[2][1]
    av_hyb = avalanche(ct1, ct2)
    print(f"Hybrid-3MK:        {av_hyb:.5f}")

    print("\n" + "=" * 80)
    print("PLATFORM INFO NEEDED:")
    print("  - Exact chip (Apple M1 / M2 / M3 / Intel?)")
    print("  - RAM amount")
    print("  - macOS version")
    print(f"  - AES-GCM-SIV Backend: {GCM_SIV_BACKEND}")
    print("=" * 80)