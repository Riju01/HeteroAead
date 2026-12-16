#!/bin/bash
# build_aes_gcm_siv_arm64.sh
# Build LINE's AES-GCM-Siv with ARM64 ONLY (no x86_64 fat binary)
# This ensures ARM NEON optimizations are used on Apple M2

set -e

echo "=== Building AES-GCM-SIV ARM64 Only ==="
echo ""

cd ~/CryptoResearch/aes-gcm-siv

# Clean and rebuild
rm -rf build
mkdir build
cd build

# Configure for ARM64 ONLY - force ARM NEON paths
# Disable x86_64 completely to avoid generic fallback paths
cmake .. \
    -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_OSX_ARCHITECTURES=arm64 \
    -DCMAKE_C_FLAGS="-O3 -arch arm64 -march=armv8.4-a+crypto+fp16" \
    -DCMAKE_CXX_FLAGS="-O3 -arch arm64 -march=armv8.4-a+crypto+fp16" \
    -DCMAKE_ASM_FLAGS="-O3 -arch arm64" \
    -DBUILD_SHARED_LIBS=OFF

# Build with verbose output
make VERBOSE=1 2>&1 | tee build.log

echo ""
echo "=== Build Complete ==="
echo ""

# Verify ARM64 files were compiled
echo "=== Verifying ARM64 compilation ==="
if grep -q "aes_arm64.c" build.log; then
    echo "✓ ARM64 AES implementation compiled"
else
    echo "✗ WARNING: ARM64 AES not found"
fi

if grep -q "polyval_arm64.c" build.log; then
    echo "✓ ARM64 POLYVAL implementation compiled"
else
    echo "✗ WARNING: ARM64 POLYVAL not found"
fi

if grep -q "aes_generic.c" build.log; then
    echo "⚠ Generic AES fallback was compiled (may be used as backup)"
fi

echo ""
echo "=== Library location ==="
find . -name "libaes_gcmsiv.a" -o -name "*.dylib"

echo ""
echo "=== Next step: Build Python bridge ==="
echo "cd ~/CryptoResearch"
echo "clang -O3 -shared -fPIC -arch arm64 -Iaes-gcm-siv/lib/include -o aes_gcm_siv_bridge.dylib aes_gcm_siv_bridge.c aes-gcm-siv/build/lib/libaes_gcmsiv.a"