#!/bin/bash
# Full DONGCHA Test Script
# Stops containers, rebuilds images, and runs tests

set -e

echo "=========================================="
echo "DONGCHA Full Test Suite"
echo "=========================================="
echo ""

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

# Step 1: Stop and remove containers
echo -e "${BLUE}[1/6] Stopping and removing containers...${NC}"
docker ps -a --filter "name=dongcha" --format "{{.Names}}" | xargs -r docker stop 2>/dev/null || true
docker ps -a --filter "name=dongcha" --format "{{.Names}}" | xargs -r docker rm 2>/dev/null || true
echo -e "${GREEN}✓ Containers stopped${NC}"
echo ""

# Step 2: Remove old images
echo -e "${BLUE}[2/6] Removing old images...${NC}"
docker rmi dongcha-test dongcha:latest 2>/dev/null || true
echo -e "${GREEN}✓ Old images removed${NC}"
echo ""

# Step 3: Build test binary locally first
echo -e "${BLUE}[3/6] Building test binary...${NC}"
cd "$(dirname "$0")"
make clean > /dev/null 2>&1 || true
make > /dev/null 2>&1
if [ -f test_binary ]; then
    mkdir -p ../test_binaries
    cp test_binary ../test_binaries/
    echo -e "${GREEN}✓ Test binary built: $(stat -f%z ../test_binaries/test_binary 2>/dev/null || stat -c%s ../test_binaries/test_binary 2>/dev/null) bytes${NC}"
else
    echo -e "${RED}✗ Failed to build test binary${NC}"
    exit 1
fi
cd ..
echo ""

# Step 4: Build Docker images
echo -e "${BLUE}[4/6] Building Docker images...${NC}"
echo "  Building main image..."
docker build -t dongcha:latest . > /tmp/dongcha_build.log 2>&1
if [ $? -eq 0 ]; then
    echo -e "${GREEN}✓ Main image built${NC}"
else
    echo -e "${RED}✗ Failed to build main image${NC}"
    cat /tmp/dongcha_build.log | tail -20
    exit 1
fi

echo "  Building test image..."
docker build -f test/Dockerfile.test -t dongcha-test . > /tmp/dongcha_test_build.log 2>&1
if [ $? -eq 0 ]; then
    echo -e "${GREEN}✓ Test image built${NC}"
else
    echo -e "${RED}✗ Failed to build test image${NC}"
    cat /tmp/dongcha_test_build.log | tail -20
    exit 1
fi
echo ""

# Step 5: Run debug script first
echo -e "${BLUE}[5/7] Running debug analysis...${NC}"
docker run --rm \
    --name dongcha-debug \
    -v "$(pwd)/test_binaries:/app/test_binaries" \
    dongcha-test \
    python3 /app/test/debug_backend.py \
    > /tmp/dongcha_debug.log 2>&1

echo "  Debug output:"
cat /tmp/dongcha_debug.log | head -40
echo ""

# Step 6: Run tests
echo -e "${BLUE}[6/7] Running DONGCHA analysis...${NC}"
docker run --rm \
    --name dongcha-test-run \
    -v "$(pwd)/test_binaries:/app/test_binaries" \
    dongcha-test \
    > /tmp/dongcha_test_output.log 2>&1

TEST_EXIT_CODE=$?
echo ""

# Step 7: Display results
echo -e "${BLUE}[7/7] Test Results${NC}"
echo "=========================================="
echo ""

if [ $TEST_EXIT_CODE -eq 0 ]; then
    echo -e "${GREEN}✓ Test execution completed${NC}"
else
    echo -e "${RED}✗ Test execution failed (exit code: $TEST_EXIT_CODE)${NC}"
fi
echo ""

# Parse and display results
# Check multiple possible locations
REPORT_FILE=""
for loc in "test_binaries/test_report.json" "test_report.json" "/app/test_report.json" "/app/test_binaries/test_report.json"; do
    if [ -f "$loc" ]; then
        REPORT_FILE="$loc"
        break
    fi
done

if [ -n "$REPORT_FILE" ]; then
    echo -e "${GREEN}✓ Found report at: $REPORT_FILE${NC}"
    echo ""
    echo -e "${YELLOW}📊 Detection Summary:${NC}"
    echo ""
    
    # Use Python to parse JSON and show results
    REPORT_FILE="$REPORT_FILE" python3 << 'PYTHON_SCRIPT'
import json
import sys
import os

try:
    report_file = os.environ.get('REPORT_FILE', 'test_binaries/test_report.json')
    # Try multiple locations
    possible_locations = [
        report_file,
        'test_binaries/test_report.json',
        'test_report.json',
        '/app/test_report.json',
        '/app/test_binaries/test_report.json'
    ]
    
    data = None
    for loc in possible_locations:
        if os.path.exists(loc):
            with open(loc, 'r') as f:
                data = json.load(f)
            break
    
    if not data:
        print("Report file not found in any location")
        sys.exit(1)
    
    results = data.get('results', {})
    detected = []
    not_detected = []
    
    for name, result in results.items():
        if result.get('detected', False):
            detected.append((name.upper(), result))
        else:
            not_detected.append((name.upper(), result))
    
    print(f"✅ DETECTED: {len(detected)}/{len(results)}")
    print("")
    
    if detected:
        for name, result in detected:
            score = result.get('score', 0) * 100
            conf = result.get('confidence', 0) * 100
            funcs = len(result.get('targets', []))
            evidence = len(result.get('evidence', []))
            print(f"  🟢 {name}")
            print(f"     Score: {score:.1f}% | Confidence: {conf:.1f}%")
            print(f"     Functions: {funcs} | Evidence: {evidence}")
            print("")
    else:
        print("  (none)")
        print("")
    
    print(f"❌ NOT DETECTED: {len(not_detected)}/{len(results)}")
    print("")
    
    if not_detected:
        for name, _ in not_detected[:5]:
            print(f"  🔴 {name}")
        if len(not_detected) > 5:
            print(f"  ... and {len(not_detected) - 5} more")
        print("")
    
    # Show detailed info for debugging
    print("=" * 50)
    print("DEBUG INFO")
    print("=" * 50)
    
    # Check if functions were found
    backend_info = []
    for name, result in results.items():
        targets = result.get('targets', [])
        if targets:
            backend_info.append(f"{name}: {len(targets)} functions analyzed")
    
    if backend_info:
        print("Functions analyzed:")
        for info in backend_info:
            print(f"  - {info}")
    else:
        print("⚠️  WARNING: No functions were analyzed!")
        print("   This suggests the backend may not be extracting functions correctly.")
    
except Exception as e:
    print(f"Error parsing results: {e}")
    import traceback
    traceback.print_exc()
    sys.exit(1)
PYTHON_SCRIPT

else
    echo -e "${RED}✗ Report file not found${NC}"
    echo ""
    echo "Searched locations:"
    echo "  - test_binaries/test_report.json"
    echo "  - test_report.json"
    echo "  - /app/test_report.json"
    echo "  - /app/test_binaries/test_report.json"
    echo ""
    echo "Last 50 lines of output:"
    tail -50 /tmp/dongcha_test_output.log
    echo ""
    echo "Checking Docker container for report:"
    docker run --rm -v "$(pwd)/test_binaries:/app/test_binaries" dongcha-test \
        bash -c "ls -la /app/*.json /app/test_binaries/*.json 2>/dev/null || echo 'No JSON files found'"
fi

echo ""
echo "=========================================="
echo -e "${BLUE}Full output saved to: /tmp/dongcha_test_output.log${NC}"
echo "=========================================="

