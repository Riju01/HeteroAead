#!/usr/bin/env python3
"""
Diagnostic script: AES-GCM vs AES-GCM-SIV on macOS ARM64
Determines whether your 25x slowdown is:
  (A) An old OpenSSL linked into your Python cryptography wheel, OR
  (B) A genuine gap in current ARM64 AES-GCM-SIV optimization

Run: python3 diagnose_aes_gcm_siv.py
"""

import subprocess
import sys
import os
import re

# ANSI colors
GREEN = "\033[92m"
YELLOW = "\033[93m"
RED = "\033[91m"
CYAN = "\033[96m"
BOLD = "\033[1m"
RESET = "\033[0m"

def run(cmd, shell=True, timeout=60):
    """Run a shell command and return (stdout, stderr, returncode)."""
    try:
        result = subprocess.run(
            cmd, shell=shell, capture_output=True, text=True, timeout=timeout
        )
        return result.stdout, result.stderr, result.returncode
    except subprocess.TimeoutExpired:
        return "", "TIMEOUT", -1
    except Exception as e:
        return "", str(e), -1

def section(title):
    print(f"\n{BOLD}{'='*70}{RESET}")
    print(f"{BOLD}{title}{RESET}")
    print(f"{BOLD}{'='*70}{RESET}")

def subsection(title):
    print(f"\n{CYAN}▶ {title}{RESET}")

def ok(msg):
    print(f"  {GREEN}✓{RESET} {msg}")

def warn(msg):
    print(f"  {YELLOW}⚠{RESET} {msg}")

def fail(msg):
    print(f"  {RED}✗{RESET} {msg}")

def info(msg):
    print(f"  {CYAN}ℹ{RESET} {msg}")

def main():
    print(f"{BOLD}AES-GCM-SIV Diagnostic Tool for macOS ARM64{RESET}")
    print("This will check your Python cryptography wheel, system OpenSSL,")
    print("and run native speed benchmarks to isolate the bottleneck.")

    # =====================================================================
    # 1. Python cryptography diagnostics
    # =====================================================================
    section("1. Python cryptography diagnostics")

    try:
        import cryptography
        from cryptography.hazmat.backends.openssl.backend import backend

        ok(f"cryptography package found: {cryptography.__version__}")

        # Check if AES-GCM-SIV is available (added in 42.0.0)
        try:
            from cryptography.hazmat.primitives.ciphers.aead import AESGCMSIV
            ok("AESGCMSIV class is importable (added in cryptography >= 42.0.0)")
        except ImportError:
            fail("AESGCMSIV class NOT found. You need cryptography >= 42.0.0")
            print(f"\n{RED}FIX: pip install -U 'cryptography>=42.0.0'{RESET}")
            return

        openssl_text = backend.openssl_version_text()
        info(f"Linked OpenSSL: {openssl_text}")

        # Extract version number
        m = re.search(r"OpenSSL\s+([0-9]+\.[0-9]+\.[0-9]+[a-z]*)", openssl_text)
        if m:
            openssl_ver = m.group(1)
            info(f"Parsed OpenSSL version: {openssl_ver}")

            major, minor = int(openssl_ver.split('.')[0]), int(openssl_ver.split('.')[1])
            if major < 3 or (major == 3 and minor < 2):
                warn(f"OpenSSL {openssl_ver} is below 3.2.0 — AES-GCM-SIV support may be missing or unoptimized")
                print(f"\n{YELLOW}FIX: Upgrade cryptography wheel or use Homebrew OpenSSL{RESET}")
            else:
                ok(f"OpenSSL {openssl_ver} >= 3.2.0 — AES-GCM-SIV should be present")
        else:
            warn("Could not parse OpenSSL version from string")

    except ImportError as e:
        fail(f"cryptography package not found: {e}")
        return
    except Exception as e:
        warn(f"Could not inspect cryptography backend: {e}")

    # =====================================================================
    # 2. Check for Homebrew OpenSSL
    # =====================================================================
    section("2. System OpenSSL availability")

    homebrew_openssl_paths = [
        "/opt/homebrew/opt/openssl@3/bin/openssl",
        "/opt/homebrew/opt/openssl@3.4/bin/openssl",
        "/opt/homebrew/opt/openssl@3.3/bin/openssl",
        "/opt/homebrew/opt/openssl@3.2/bin/openssl",
        "/usr/local/opt/openssl@3/bin/openssl",
    ]

    found_brew_ssl = None
    for path in homebrew_openssl_paths:
        if os.path.exists(path):
            ok(f"Homebrew OpenSSL found: {path}")
            found_brew_ssl = path
            break

    if not found_brew_ssl:
        warn("No Homebrew OpenSSL found in expected locations")
        info("Install with: brew install openssl")

    # Check system openssl (usually old LibreSSL on macOS)
    out, err, rc = run("openssl version")
    if rc == 0:
        info(f"System 'openssl' command: {out.strip()}")
        if "LibreSSL" in out:
            warn("macOS ships LibreSSL, which does NOT support AES-GCM-SIV")
        elif "OpenSSL" in out and "3." in out:
            ok("System OpenSSL 3.x detected")
    else:
        warn("Could not run 'openssl version'")

    # =====================================================================
    # 3. Native OpenSSL speed benchmarks
    # =====================================================================
    section("3. Native OpenSSL speed benchmarks")

    openssl_cmd = found_brew_ssl or "openssl"

    # Check if AES-GCM-SIV is supported by this OpenSSL
    out, err, rc = run(f"{openssl_cmd} list -cipher-algorithms | grep -i gcm-siv")
    if rc == 0 and out.strip():
        ok(f"AES-GCM-SIV cipher algorithms available in {openssl_cmd}")
    else:
        warn(f"AES-GCM-SIV not listed in {openssl_cmd} cipher algorithms")
        info("This OpenSSL build may lack AES-GCM-SIV support")

    print(f"\n{BOLD}Running benchmarks (10 seconds each)...{RESET}")
    print("  (This measures raw OpenSSL performance, bypassing Python entirely)")

    # Benchmark AES-256-GCM
    subsection("AES-256-GCM benchmark")
    out, err, rc = run(f"{openssl_cmd} speed -evp aes-256-gcm -bytes 10485760 -seconds 5", timeout=30)
    if rc == 0:
        print(out)
        gcm_speed = parse_openssl_speed(out)
        if gcm_speed:
            info(f"Parsed AES-256-GCM throughput: {gcm_speed:.2f} MB/s")
    else:
        fail(f"Benchmark failed: {err}")
        gcm_speed = None

    # Benchmark AES-256-GCM-SIV
    subsection("AES-256-GCM-SIV benchmark")
    out, err, rc = run(f"{openssl_cmd} speed -evp aes-256-gcm-siv -bytes 10485760 -seconds 5", timeout=30)
    if rc == 0:
        print(out)
        siv_speed = parse_openssl_speed(out)
        if siv_speed:
            info(f"Parsed AES-256-GCM-SIV throughput: {siv_speed:.2f} MB/s")
    else:
        fail(f"Benchmark failed: {err}")
        siv_speed = None

    # =====================================================================
    # 4. Verdict
    # =====================================================================
    section("4. VERDICT")

    if gcm_speed and siv_speed:
        ratio = gcm_speed / siv_speed
        print(f"\n{BOLD}Native OpenSSL ratio (GCM / GCM-SIV): {ratio:.2f}x{RESET}")

        if ratio < 3:
            print(f"\n{GREEN}✓ GOOD NEWS:{RESET} The native OpenSSL gap is only ~{ratio:.1f}x.")
            print("   This is close to the expected ~2x literature value on ARM64.")
            print(f"\n{YELLOW}→ Your 25x Python slowdown is caused by:{RESET}")
            print("   1. The cryptography wheel being linked against an old/unoptimized OpenSSL")
            print("   2. Or Python overhead + ctypes fallback inefficiency")
            print(f"\n{CYAN}FIX:{RESET} Reinstall cryptography against Homebrew OpenSSL:")
            print("   export LDFLAGS="-L/opt/homebrew/opt/openssl@3/lib"")
            print("   export CPPFLAGS="-I/opt/homebrew/opt/openssl@3/include"")
            print("   pip install --no-binary :all: cryptography")

        elif ratio < 10:
            print(f"\n{YELLOW}⚠ MODERATE GAP:{RESET} Native ratio is ~{ratio:.1f}x.")
            print("   This is larger than the ~2x expected but not catastrophic.")
            print("   OpenSSL's ARM64 AES-GCM-SIV may genuinely need more optimization.")
            print(f"\n{CYAN}ACTION:{RESET} Report the native ratio with a caveat about ARM64.")

        else:
            print(f"\n{RED}✗ LARGE GAP:{RESET} Native ratio is ~{ratio:.1f}x.")
            print("   This confirms OpenSSL's ARM64 AES-GCM-SIV is genuinely unoptimized.")
            print("   This is NOT a bug in your code — it's a library/platform gap.")
            print(f"\n{CYAN}ACTION:{RESET} Report this as a real finding in your paper.")

    elif gcm_speed and not siv_speed:
        print(f"\n{YELLOW}⚠ AES-GCM-SIV benchmark failed.{RESET}")
        print("   Your OpenSSL build doesn't support AES-GCM-SIV at all.")
        print("   This explains the fallback to pure Python/slow software.")

    else:
        print(f"\n{RED}✗ Could not run benchmarks.{RESET}")
        print("   Try manually: openssl speed -evp aes-256-gcm")
        print("                 openssl speed -evp aes-256-gcm-siv")

def parse_openssl_speed(output):
    """Extract the 'bytes/sec' or 'MB/s' value from openssl speed output."""
    # Look for patterns like "aes-256-gcm     10485760 bytes  12345.67k  12345.67k/s"
    # or "The 'numbers' are in 1000s of bytes per second processed."
    lines = output.split('\n')
    for line in lines:
        # Try to find a numeric throughput value
        # Pattern: cipher_name ... number k/s or number MB/s
        parts = line.split()
        if len(parts) >= 3:
            # Look for k/s or MB/s at the end
            if parts[-1].endswith('k/s') or parts[-1].endswith('K/s'):
                try:
                    val = float(parts[-1].replace('k/s', '').replace('K/s', ''))
                    return val / 1024  # Convert to MB/s
                except:
                    pass
            # Sometimes the format is: cipher  bytes  count  count  count  count  count  count
            # where the last number is the one we want
            if len(parts) >= 4 and parts[0].startswith('aes'):
                try:
                    # The last numeric field before k/s or similar
                    for p in reversed(parts):
                        p_clean = p.replace(',', '').replace('k/s', '').replace('K/s', '')
                        try:
                            val = float(p_clean)
                            if val > 1000:  # Likely kB/s
                                return val / 1024
                            elif val > 1:  # Could be MB/s already
                                return val
                        except:
                            continue
                except:
                    pass
    return None

if __name__ == "__main__":
    main()