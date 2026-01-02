#!/bin/bash
# Enhanced Test script for DONGCHA

set -e

echo "=========================================="
echo "DONGCHA Enhanced Test Suite"
echo "=========================================="

# Build test binary
echo ""
echo "[*] Building enhanced test binary..."
cd test
make clean
make
cd ..

# Create test_binaries directory
mkdir -p test_binaries
cp test/test_binary test_binaries/

echo "[+] Test binary created: test_binaries/test_binary"
echo "[*] Binary size: $(stat -f%z test_binaries/test_binary 2>/dev/null || stat -c%s test_binaries/test_binary 2>/dev/null) bytes"

# Test DONGCHA detection
echo ""
echo "[*] Running DONGCHA analysis..."
export PATH="/usr/local/bin:$PATH"

if ! command -v r2 &> /dev/null; then
    echo "[!] Warning: r2 not found in PATH, trying to locate..."
    R2_PATH=$(find /usr -name r2 -type f 2>/dev/null | head -1)
    if [ -n "$R2_PATH" ]; then
        export PATH="$(dirname $R2_PATH):$PATH"
        echo "[+] Found r2 at: $R2_PATH"
    else
        echo "[!] Error: r2 not found"
        exit 1
    fi
fi

dongcha detect test_binaries/test_binary \
    --output /app/test_report.json \
    --format json

# Also copy to test_binaries for easier access
if [ -f /app/test_report.json ]; then
    cp /app/test_report.json test_binaries/test_report.json 2>/dev/null || true
fi

echo ""
echo "[*] Checking results..."
if [ -f test_report.json ]; then
    echo "[+] Report generated: test_report.json"
    
    if [ -s test_report.json ]; then
        echo "[+] Report is not empty"
        
        # Show detailed summary
        echo ""
        echo "============================================================"
        echo "DETAILED REPORT SUMMARY"
        echo "============================================================"
        python3 << 'PYTHON_SCRIPT'
import json
with open('test_report.json') as f:
    data = json.load(f)
    
print(f"Binary: {data.get('binary', 'N/A')}")
print(f"Architecture: {data.get('architecture', 'N/A')}")
print(f"Timestamp: {data.get('summary', {}).get('timestamp', 'N/A')}")
print()

detected_count = 0
not_detected = []

for name, result in data.get('results', {}).items():
    if result.get('detected'):
        detected_count += 1
        print(f"✅ {name.upper()}: DETECTED")
        print(f"   Score: {result.get('score', 0):.2%}")
        print(f"   Confidence: {result.get('confidence', 0):.2%}")
        print(f"   Functions affected: {len(result.get('targets', []))}")
        if result.get('evidence'):
            print(f"   Evidence items: {len(result.get('evidence', []))}")
        print()
    else:
        not_detected.append(name.upper())

print(f"\n📊 Summary: {detected_count}/{len(data.get('results', {}))} techniques detected")
if not_detected:
    print(f"\n❌ Not detected: {', '.join(not_detected)}")
PYTHON_SCRIPT
    else
        echo "[!] Report is empty"
        exit 1
    fi
else
    echo "[!] Report not generated"
    exit 1
fi

echo ""
echo "[+] All tests completed!"
