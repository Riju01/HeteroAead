# Hybrid-3MK: Heterogeneous AEAD Framework for Partial Compromise Resilience

Reference implementation, cross-platform benchmark suite, and semantic exposure / hidden-partition inference scripts for **Hybrid-3MK**.

## Repository Contents
- `run_benchmarks.py` — 10 MB split-timestamp performance benchmarks (serial & 3-worker parallel) and 1 KB–100 MB scaling evaluation (10 warm-ups, 100 timed runs).
- `figure2.py` — Generates Figure 2 (`fig02_scaling_behavior.pdf/.png`) with ±1 SD error bars from the benchmark JSON output.
- `semantic_exposure.py` — Reproduces rule-based hidden-partition inference on JSON, email, and CSV payloads.
- `benchmark_results_arm64.json` — Raw benchmark measurements (including `P.Enc` and `P.Dec`) on Apple M2 (ARM64, OpenSSL 4.1.1).
- `benchmark_results_x86_64.json` — Raw benchmark measurements on Intel Xeon 2.20 GHz (x86-64, 2 vCPUs, OpenSSL 4.1.1).

## Reproduction
Run the following commands inside a Python 3 virtual environment:

    python3 -m venv venv
    source venv/bin/activate
    pip install -r requirements.txt
    python3 run_benchmarks.py
    python3 figure2.py
    python3 semantic_exposure.py
