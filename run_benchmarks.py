#!/usr/bin/env python3
"""
Reproducible benchmark suite for Hybrid-3MK (ICMC 2027 Revision).
- Fixes Table 3 timing via split timestamps inside each end-to-end iteration + GC control.
- Adds persistent 3-worker ThreadPoolExecutor for real parallel wall-clock measurements.
- Measures all scaling sizes (1 KB to 100 MB) with mean ± SD (no extrapolation).
- Exports results to benchmark_results.json for plotting Figure 2 with error bars.

Run: python3 run_benchmarks.py
"""

import gc
import json
import os
import platform
import time
from concurrent.futures import ThreadPoolExecutor

import numpy as np
from cryptography.hazmat.backends.openssl import backend as openssl_backend
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, AESGCMSIV, ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

WARMUP = 10
ITERATIONS = 100
DEFAULT_SIZE = 10 * 1024 * 1024  # 10 MB

# Fixed public per-partition salts (matches Section 4.4)
SALT_1 = b"Hybrid3MK-Salt-1"
SALT_2 = b"Hybrid3MK-Salt-2"
SALT_3 = b"Hybrid3MK-Salt-3"

# Persistent 3-worker pool created OUTSIDE timed loops
EXECUTOR = ThreadPoolExecutor(max_workers=3)


def derive_subkey(master_key: bytes, salt: bytes, context: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=context).derive(master_key)


def split_three(data: bytes):
    """Exact partitioning rule: |M1|=|M2|=floor(|M|/3), |M3|=|M|-2*floor(|M|/3)."""
    q = len(data) // 3
    return data[:q], data[q : 2 * q], data[2 * q :], q


def make_ads(msg_id: bytes, c1_len: int, c2_len: int, c3_len: int, algs):
    """Eq. (4): AD_i = (message_id, partition_id, alg_id, key_id, offset, length)."""
    o1, o2, o3 = 0, c1_len, c1_len + c2_len
    ad1 = f"{msg_id.hex()}|1|{algs[0]}|k1|{o1}|{c1_len}".encode()
    ad2 = f"{msg_id.hex()}|2|{algs[1]}|k2|{o2}|{c2_len}".encode()
    ad3 = f"{msg_id.hex()}|3|{algs[2]}|k3|{o3}|{c3_len}".encode()
    meta = ((1, o1, c1_len), (2, o2, c2_len), (3, o3, c3_len))
    return (ad1, ad2, ad3), meta


def validate_meta(meta, total_len: int) -> bool:
    """Section 4.6 mutual consistency check."""
    if len(meta) != 3:
        return False
    (p1, o1, l1), (p2, o2, l2), (p3, o3, l3) = meta
    return (p1, p2, p3) == (1, 2, 3) and o1 == 0 and o2 == l1 and o3 == l1 + l2 and (l1 + l2 + l3) == total_len


# =============================================================================
# Split-Timestamp Benchmark Harness (guarantees Pure <= Full on every run)
# =============================================================================
def bench_single(cipher_cls, data: bytes, warmup=WARMUP, iterations=ITERATIONS):
    ks_t, pe_t, fe_t, pd_t, fd_t = [], [], [], [], []
    ad = b"baseline|0|" + str(len(data)).encode()

    for i in range(warmup + iterations):
        gc.collect()
        gc.disable()
        try:
            # --- Encryption ---
            t0 = time.perf_counter()
            key = os.urandom(32)
            cipher = cipher_cls(key)
            t1 = time.perf_counter()
            nonce = os.urandom(12)
            ct = cipher.encrypt(nonce, data, ad)
            t2 = time.perf_counter()

            # --- Decryption ---
            t3 = time.perf_counter()
            _ = len(ad) > 0  # minimal header check
            t4 = time.perf_counter()
            pt = cipher.decrypt(nonce, ct, ad)
            t5 = time.perf_counter()
        finally:
            gc.enable()

        assert len(pt) == len(data)
        if i >= warmup:
            ks_t.append((t1 - t0) * 1000)
            pe_t.append((t2 - t1) * 1000)
            fe_t.append((t2 - t0) * 1000)
            pd_t.append((t5 - t4) * 1000)
            fd_t.append((t5 - t3) * 1000)

    return _summarize(ks_t, pe_t, fe_t, pd_t, fd_t, len(data))


def bench_partitioned(ciphers, algs, data: bytes, parallel=False, warmup=WARMUP, iterations=ITERATIONS):
    ks_t, pe_t, fe_t, pd_t, fd_t = [], [], [], [], []
    c1_cls, c2_cls, c3_cls = ciphers

    for i in range(warmup + iterations):
        gc.collect()
        gc.disable()
        try:
            # --- Key Setup + Encryption ---
            t0 = time.perf_counter()
            m1, m2, m3 = os.urandom(32), os.urandom(32), os.urandom(32)
            s1 = derive_subkey(m1, SALT_1, algs[0].encode())
            s2 = derive_subkey(m2, SALT_2, algs[1].encode())
            s3 = derive_subkey(m3, SALT_3, algs[2].encode())
            obj1, obj2, obj3 = c1_cls(s1), c2_cls(s2), c3_cls(s3)
            t1 = time.perf_counter()

            # Partitioning + AD construction (included in Full Enc, excluded from Pure Enc)
            c1, c2, c3, _ = split_three(data)
            msg_id = os.urandom(16)
            (ad1, ad2, ad3), meta = make_ads(msg_id, len(c1), len(c2), len(c3), algs)
            n1, n2, n3 = os.urandom(12), os.urandom(12), os.urandom(12)

            t_pe0 = time.perf_counter()
            if parallel:
                f1 = EXECUTOR.submit(obj1.encrypt, n1, c1, ad1)
                f2 = EXECUTOR.submit(obj2.encrypt, n2, c2, ad2)
                f3 = EXECUTOR.submit(obj3.encrypt, n3, c3, ad3)
                ct1, ct2, ct3 = f1.result(), f2.result(), f3.result()
            else:
                ct1 = obj1.encrypt(n1, c1, ad1)
                ct2 = obj2.encrypt(n2, c2, ad2)
                ct3 = obj3.encrypt(n3, c3, ad3)
            t2 = time.perf_counter()

            # --- Decryption ---
            t3 = time.perf_counter()
            if not validate_meta(meta, len(data)):
                raise ValueError("AD consistency check failed")
            t_pd0 = time.perf_counter()
            if parallel:
                f1 = EXECUTOR.submit(obj1.decrypt, n1, ct1, ad1)
                f2 = EXECUTOR.submit(obj2.decrypt, n2, ct2, ad2)
                f3 = EXECUTOR.submit(obj3.decrypt, n3, ct3, ad3)
                p1, p2, p3 = f1.result(), f2.result(), f3.result()
            else:
                p1 = obj1.decrypt(n1, ct1, ad1)
                p2 = obj2.decrypt(n2, ct2, ad2)
                p3 = obj3.decrypt(n3, ct3, ad3)
            t_pd1 = time.perf_counter()
            pt = p1 + p2 + p3
            t4 = time.perf_counter()
        finally:
            gc.enable()

        assert len(pt) == len(data)
        if i >= warmup:
            ks_t.append((t1 - t0) * 1000)
            pe_t.append((t2 - t_pe0) * 1000)
            fe_t.append((t2 - t0) * 1000)
            pd_t.append((t_pd1 - t_pd0) * 1000)
            fd_t.append((t4 - t3) * 1000)

    return _summarize(ks_t, pe_t, fe_t, pd_t, fd_t, len(data))


def _summarize(ks_t, pe_t, fe_t, pd_t, fd_t, nbytes):
    fe_mean = float(np.mean(fe_t))
    mb = nbytes / (1024 * 1024)
    return {
        "ks_mean": float(np.mean(ks_t)), "ks_std": float(np.std(ks_t)),
        "fe_mean": fe_mean,              "fe_std": float(np.std(fe_t)),
        "fd_mean": float(np.mean(fd_t)), "fd_std": float(np.std(fd_t)),
        "pe_mean": float(np.mean(pe_t)), "pe_std": float(np.std(pe_t)),
        "pd_mean": float(np.mean(pd_t)), "pd_std": float(np.std(pd_t)),
        "mb_per_s": mb / (fe_mean / 1000.0),
    }


def main():
    meta_info = {
        "platform": platform.platform(),
        "machine": platform.machine(),
        "processor": platform.processor(),
        "python": platform.python_version(),
        "openssl": openssl_backend.openssl_version_text(),
        "warmup": WARMUP,
        "iterations": ITERATIONS,
    }
    print("=== Platform Info ===")
    for k, v in meta_info.items():
        print(f"  {k}: {v}")

    # -------------------------------------------------------------------------
    # 1. Table 3: 10 MB Full vs. Pure + Real Parallel
    # -------------------------------------------------------------------------
    print("\n=== TABLE 3: 10 MB Performance (mean ± std in ms) ===")
    data_10mb = os.urandom(DEFAULT_SIZE)
    configs = [
        ("Single AES-GCM",         lambda d: bench_single(AESGCM, d)),
        ("Single ChaCha20",        lambda d: bench_single(ChaCha20Poly1305, d)),
        ("Single GCM-SIV",         lambda d: bench_single(AESGCMSIV, d)),
        ("All-AES-GCM-3MK",        lambda d: bench_partitioned((AESGCM, AESGCM, AESGCM), ("AES-GCM", "AES-GCM", "AES-GCM"), d, parallel=False)),
        ("Hybrid-3MK (Serial)",    lambda d: bench_partitioned((AESGCM, ChaCha20Poly1305, AESGCMSIV), ("AES-GCM", "ChaCha20", "AES-GCM-SIV"), d, parallel=False)),
        ("Hybrid-3MK (Parallel)",  lambda d: bench_partitioned((AESGCM, ChaCha20Poly1305, AESGCMSIV), ("AES-GCM", "ChaCha20", "AES-GCM-SIV"), d, parallel=True)),
    ]

    table3 = {}
    print(f"{'System':<24} | {'Key':>7} | {'Enc':>13} | {'Dec':>13} | {'P.Enc':>13} | {'P.Dec':>13} | {'MB/s':>7}")
    print("-" * 105)
    for name, fn in configs:
        r = fn(data_10mb)
        table3[name] = r
        print(
            f"{name:<24} | {r['ks_mean']:7.3f} | "
            f"{r['fe_mean']:6.2f}±{r['fe_std']:5.2f} | {r['fd_mean']:6.2f}±{r['fd_std']:5.2f} | "
            f"{r['pe_mean']:6.2f}±{r['pe_std']:5.2f} | {r['pd_mean']:6.2f}±{r['pd_std']:5.2f} | "
            f"{r['mb_per_s']:7.1f}"
        )

    # -------------------------------------------------------------------------
    # 2. Figure 2 Scaling Data (1 KB to 100 MB, real measurements with SD)
    # -------------------------------------------------------------------------
    print("\n=== SCALING BENCHMARK (1 KB to 100 MB, Full Enc mean ± std in ms) ===")
    sizes = [
        ("1 KB",   1 * 1024),
        ("10 KB",  10 * 1024),
        ("100 KB", 100 * 1024),
        ("1 MB",   1 * 1024 * 1024),
        ("10 MB",  10 * 1024 * 1024),
        ("100 MB", 100 * 1024 * 1024),
    ]
    scaling_systems = [
        ("Baseline AES-GCM",      lambda d: bench_single(AESGCM, d)),
        ("All-AES-GCM-3MK",       lambda d: bench_partitioned((AESGCM, AESGCM, AESGCM), ("AES-GCM", "AES-GCM", "AES-GCM"), d, parallel=False)),
        ("Hybrid-3MK (Serial)",   lambda d: bench_partitioned((AESGCM, ChaCha20Poly1305, AESGCMSIV), ("AES-GCM", "ChaCha20", "AES-GCM-SIV"), d, parallel=False)),
        ("Hybrid-3MK (Parallel)", lambda d: bench_partitioned((AESGCM, ChaCha20Poly1305, AESGCMSIV), ("AES-GCM", "ChaCha20", "AES-GCM-SIV"), d, parallel=True)),
    ]

    scaling = {name: {"sizes": [], "labels": [], "mean_ms": [], "std_ms": []} for name, _ in scaling_systems}
    for label, nbytes in sizes:
        buf = os.urandom(nbytes)
        print(f"\nSize: {label}")
        for name, fn in scaling_systems:
            r = fn(buf)
            scaling[name]["sizes"].append(nbytes)
            scaling[name]["labels"].append(label)
            scaling[name]["mean_ms"].append(r["fe_mean"])
            scaling[name]["std_ms"].append(r["fe_std"])
            print(f"  {name:<24}: {r['fe_mean']:.4f} ± {r['fe_std']:.4f} ms  ({r['mb_per_s']:.1f} MB/s)")

    out_file = f"benchmark_results_{platform.machine()}.json"
    with open(out_file, "w") as f:
        json.dump({"platform": meta_info, "table3_10mb": table3, "scaling": scaling}, f, indent=2)
    print(f"\nSaved results to {out_file}")
    EXECUTOR.shutdown(wait=True)


if __name__ == "__main__":
    main()