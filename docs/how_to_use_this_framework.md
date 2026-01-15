# How to Use DONGCHA Framework

Complete guide to using the DONGCHA binary obfuscation detection and deobfuscation framework.

## Table of Contents

1. [Quick Start](#quick-start)
2. [Installation](#installation)
3. [Basic Detection](#basic-detection)
4. [Deobfuscation with IDALib](#deobfuscation-with-idalib)
5. [Advanced Usage](#advanced-usage)
6. [Configuration](#configuration)
7. [Docker Usage](#docker-usage)
8. [GAMBA++ Integration](#gamba-integration)
9. [Output Formats](#output-formats)
10. [Python API](#python-api)
11. [Troubleshooting](#troubleshooting)
12. [Examples](#examples)

## Quick Start

### Using Docker (Recommended)

```bash
# Build image
docker build -t dongcha:latest .

# Analyze a binary
docker run --rm -v $(pwd):/app dongcha:latest detect /app/binary.so --output /app/report.json

# View results
cat report.json | python3 -m json.tool
```

### Using CLI (Local Installation)

```bash
# Install
pip install -r requirements.txt
pip install -e .

# Analyze
dongcha detect binary.so --output report.json
```

### Using IDALib for Deobfuscation

```python
import idapro
import ida_auto
from dongcha.backends.ida import IDABackend
from dongcha.core.engine import AnalysisEngine
from dongcha.deobfuscation import remove_cff, simplify_mba

# Open IDA database
idapro.open_database("binary.i64", False)
ida_auto.auto_wait()

# Detect and deobfuscate
backend = IDABackend()
engine = AnalysisEngine(backend)
report = engine.analyze(func_addr=0x401000)

if report.results.get("cff", {}).detected:
    remove_cff(0x401000, arch="arm64")

idapro.close_database()
```

## Installation

### Prerequisites

- Python 3.8 or higher
- Radare2 (for Radare2 backend)
- IDA Pro with IDALib license (for deobfuscation)
- Git (for GAMBA++ integration)

### Option 1: Docker Installation (Recommended)

Docker is the easiest way to use DONGCHA as it includes all dependencies:

```bash
# Clone repository
git clone <repository-url>
cd DONGCHA

# Build Docker image
docker build -t dongcha:latest .

# Verify installation
docker run --rm dongcha:latest --help
```

**Benefits:**
- No need to install Radare2 manually
- Consistent environment across systems
- Isolated from host system
- Easy CI/CD integration

### Option 2: Local Installation

```bash
# Install system dependencies (Ubuntu/Debian)
sudo apt-get update
sudo apt-get install -y python3 python3-pip build-essential git

# Install Radare2
git clone --depth 1 https://github.com/radareorg/radare2.git /tmp/radare2
cd /tmp/radare2
./configure --prefix=/usr/local
make -j$(nproc)
sudo make install
sudo ldconfig

# Install DONGCHA
cd /path/to/DONGCHA
pip install -r requirements.txt
pip install -e .

# Verify installation
dongcha --help
```

### Option 3: IDALib Setup

For deobfuscation capabilities, you need IDA Pro with IDALib:

```bash
# Install DONGCHA (as above)
pip install -e .

# Verify IDALib is available
python3 -c "import idapro; print('IDALib available')"
```

**Note:** IDALib requires a valid IDA Pro license with headless support.

## Basic Detection

### Detect All Techniques

```bash
dongcha detect binary.so --output report.json
```

This will:
- Analyze all functions in the binary
- Run all 10 detection techniques
- Generate a JSON report with results

### Detect Specific Techniques

```bash
dongcha detect binary.so --techniques cff --techniques mba --output report.json
```

### Use Configuration Profile

```bash
# Mobile/Android binaries
dongcha detect app.so --profile mobile --output android_report.json

# Windows malware
dongcha detect malware.exe --profile windows --output windows_report.json
```

### Analyze Specific Function

```bash
# Analyze function at address 0x401000
dongcha detect binary.so --function 0x401000 --output func_report.json
```

### Generate Different Output Formats

```bash
# JSON (default)
dongcha detect binary.so --output report.json

# Markdown
dongcha detect binary.so --format md --output report.md

# HTML
dongcha detect binary.so --format html --output report.html

# SARIF (for CI/CD)
dongcha detect binary.so --format sarif --output security_scan.sarif

# Bundle (ZIP with all formats)
dongcha detect binary.so --format bundle --output report_bundle.zip
```

## Deobfuscation with IDALib

DONGCHA provides a complete deobfuscation framework using IDALib for binary modification. The deobfuscation module offers helper functions that you combine to create custom deobfuscation scripts.

### Setup IDALib

```python
import idapro
import ida_auto

# Open database (headless mode)
idapro.open_database("path/to/binary.i64", False)

# Wait for auto-analysis to complete
ida_auto.auto_wait()

# ... your deobfuscation code ...

# Close and save database
idapro.close_database()
```

### Detection with IDA Backend

```python
import idapro
import ida_auto
from dongcha.backends.ida import IDABackend
from dongcha.core.engine import AnalysisEngine

# Open database
idapro.open_database("binary.i64", False)
ida_auto.auto_wait()

# Initialize backend
backend = IDABackend()
engine = AnalysisEngine(backend)

# Detect in specific function
report = engine.analyze(func_addr=0x401000)

# Check results
for name, result in report.results.items():
    if result.detected:
        print(f"{name}: score={result.score:.2%}, confidence={result.confidence:.2%}")

# Close
idapro.close_database()
```

### Patching Helpers

Low-level binary modification functions:

```python
from dongcha.deobfuscation import (
    nop_instruction,
    nop_range,
    patch_branch,
    patch_conditional_branch,
    patch_call,
    patch_return
)

# NOP single instruction
nop_instruction(0x401000, arch="arm64")

# NOP range of instructions
count = nop_range(block_start, block_end, arch="arm64")
print(f"NOPed {count} instructions")

# Patch unconditional branch
patch_branch(0x401000, 0x402000, arch="arm64")

# Patch conditional branch
patch_conditional_branch(0x401000, 0x402000, "eq", arch="arm64")

# Patch function call
patch_call(0x401000, 0x402000, arch="arm64")

# Patch with return instruction
patch_return(0x401000, arch="arm64")
```

### Analysis Helpers

CFG and block analysis utilities:

```python
from dongcha.deobfuscation import (
    find_dispatcher_block,
    find_entry_block,
    find_return_blocks,
    find_blocks_with_call,
    get_block_sequence,
    is_block_reachable,
    get_unreachable_blocks,
    get_all_blocks
)

# Find CFF dispatcher block
dispatcher = find_dispatcher_block(func_addr, min_predecessors=5)
if dispatcher:
    print(f"Dispatcher at {hex(dispatcher.start)}")
    print(f"  Predecessors: {len(dispatcher.predecessors)}")
    print(f"  Successors: {len(dispatcher.successors)}")

# Find entry and exit blocks
entry = find_entry_block(func_addr)
returns = find_return_blocks(func_addr)

# Find blocks calling specific function
mba_blocks = find_blocks_with_call(func_addr, "mba_compute")
for block in mba_blocks:
    print(f"Block at {hex(block.start)} calls mba_compute")

# Check block reachability
if not is_block_reachable(func_addr, block_addr):
    print("Block is dead code - can be removed")

# Get all unreachable blocks
dead_blocks = get_unreachable_blocks(func_addr)
for block in dead_blocks:
    print(f"Dead block: {hex(block.start)}")
    nop_range(block.start, block.end, "arm64")
```

### Removing Control Flow Flattening (CFF)

CFF transforms structured code into a state machine. Here's how to remove it:

```python
import idapro
import ida_auto
from dongcha.backends.ida import IDABackend
from dongcha.core.engine import AnalysisEngine
from dongcha.deobfuscation import (
    find_dispatcher_block,
    classify_blocks,
    nop_range,
    find_entry_block,
    find_return_blocks,
    get_block_sequence,
    reconstruct_control_flow
)

def remove_cff_from_function(func_addr, arch="arm64"):
    """Remove CFF from a function."""
    # Step 1: Find dispatcher (block with most predecessors)
    dispatcher = find_dispatcher_block(func_addr, min_predecessors=5)
    if not dispatcher:
        print("[!] No dispatcher found - CFF may not be present")
        return False
    
    print(f"[+] Dispatcher found at {hex(dispatcher.start)}")
    
    # Step 2: Classify blocks as real or fake
    real_blocks, fake_blocks = classify_blocks(func_addr, dispatcher)
    print(f"[+] Classified: {len(real_blocks)} real, {len(fake_blocks)} fake blocks")
    
    # Step 3: NOP all fake blocks
    nopped = 0
    for block in fake_blocks:
        nopped += nop_range(block.start, block.end, arch)
    print(f"[+] NOPed {nopped} instructions in fake blocks")
    
    # Step 4: NOP dispatcher
    dispatcher_nopped = nop_range(dispatcher.start, dispatcher.end, arch)
    print(f"[+] NOPed {dispatcher_nopped} instructions in dispatcher")
    
    # Step 5: Reconstruct control flow
    entry = find_entry_block(func_addr)
    returns = find_return_blocks(func_addr)
    
    if not entry or not returns:
        print("[!] Could not find entry or return blocks")
        return False
    
    # Build execution sequence
    sequence = [entry]
    for block in sorted(real_blocks, key=lambda b: b.start):
        if block.start != entry.start and block not in returns:
            sequence.append(block)
    sequence.extend(returns)
    
    # Patch branches to connect real blocks
    patched = reconstruct_control_flow(func_addr, sequence, arch)
    print(f"[+] Reconstructed {patched} branches")
    
    return True

# Usage
idapro.open_database("binary.i64", False)
ida_auto.auto_wait()

remove_cff_from_function(0x401000, "arm64")

idapro.close_database()
```

### Simplifying MBA Expressions

MBA replaces simple operations with complex equivalents. Simplify using GAMBA++:

```python
import idapro
import ida_auto
from dongcha.deobfuscation import (
    extract_mba_expression,
    simplify_mba,
    patch_mba_with_simplified
)

def simplify_mba_in_function(func_addr, arch="arm64"):
    """Simplify MBA expression in function."""
    # Extract MBA expression
    expr = extract_mba_expression(func_addr)
    if not expr:
        print("[!] No MBA expression found")
        return False
    
    print(f"[+] MBA expression: {expr}")
    
    # Simplify using GAMBA++ or known patterns
    simplified = simplify_mba(expr, bitwidth=32)
    print(f"[+] Simplified: {simplified}")
    
    if simplified == expr:
        print("[!] Expression could not be simplified")
        return False
    
    # Patch with simplified code
    success = patch_mba_with_simplified(func_addr, simplified, arch)
    if success:
        print("[+] MBA simplified and patched")
    
    return success

# Usage
idapro.open_database("binary.i64", False)
ida_auto.auto_wait()

simplify_mba_in_function(0x4007d8, "arm64")

idapro.close_database()
```

### Removing Bogus Control Flow (BCF)

BCF adds fake branches based on always-true/false conditions:

```python
import idapro
import ida_auto
from dongcha.deobfuscation import (
    find_bss_guards,
    find_opaque_predicates,
    remove_bss_comparisons,
    convert_conditional_to_unconditional,
    remove_bcf
)

def remove_bcf_from_function(func_addr, arch="arm64"):
    """Remove BCF from a function."""
    # Find .bss guard variables
    guards = find_bss_guards(func_addr)
    print(f"[+] Found {len(guards)} .bss guards")
    
    # Find opaque predicates
    predicates = find_opaque_predicates(func_addr)
    print(f"[+] Found {len(predicates)} opaque predicates")
    
    for pred in predicates:
        print(f"  - {hex(pred.address)}: always_true={pred.always_true}")
    
    # Remove bogus comparisons
    nopped = remove_bss_comparisons(func_addr)
    print(f"[+] NOPed {nopped} bogus comparison instructions")
    
    # Fix conditional branches
    fixed = 0
    for pred in predicates:
        target = pred.taken_target if pred.always_true else pred.not_taken_target
        if target != 0xFFFFFFFFFFFFFFFF:  # BADADDR
            if convert_conditional_to_unconditional(pred.branch_addr, target, arch):
                fixed += 1
    
    print(f"[+] Fixed {fixed} conditional branches")
    return nopped > 0 or fixed > 0

# Or use high-level function
idapro.open_database("binary.i64", False)
ida_auto.auto_wait()

remove_bcf(0x401000, "arm64")

idapro.close_database()
```

### Simplifying String Decryption

String obfuscation often uses redundant XOR operations:

```python
import idapro
import ida_auto
from dongcha.deobfuscation import (
    find_xor_loops,
    identify_redundant_xors,
    simplify_xor_chain,
    decrypt_string_at,
    nop_instruction
)

def simplify_string_decryption(func_addr, arch="arm64"):
    """Simplify string decryption function."""
    # Find XOR loops
    loops = find_xor_loops(func_addr)
    print(f"[+] Found {len(loops)} XOR loops")
    
    for loop in loops:
        print(f"  - Loop at {hex(loop.loop_start)} with {len(loop.xor_instructions)} XORs")
    
    # Find redundant XORs (pairs that cancel out)
    redundant = identify_redundant_xors(func_addr)
    print(f"[+] Found {len(redundant)} redundant XORs")
    
    # NOP redundant XORs
    for addr in redundant:
        nop_instruction(addr, arch)
    
    # Or simplify entire XOR chain
    if loops:
        for loop in loops:
            nopped = simplify_xor_chain(loop.xor_instructions, arch)
            print(f"[+] Simplified {nopped} XORs in loop")
    
    return len(redundant) > 0

# Usage
idapro.open_database("binary.i64", False)
ida_auto.auto_wait()

simplify_string_decryption(0x4006d4, "arm64")

idapro.close_database()
```

### Complete Deobfuscation Workflow

Full example combining detection and deobfuscation:

```python
#!/usr/bin/env python3
"""
Complete deobfuscation workflow using DONGCHA and IDALib.
"""

import idapro
import ida_auto
from dongcha.backends.ida import IDABackend
from dongcha.core.engine import AnalysisEngine
from dongcha.deobfuscation import (
    find_dispatcher_block,
    classify_blocks,
    nop_range,
    reconstruct_control_flow,
    find_entry_block,
    find_return_blocks,
    get_block_sequence,
    extract_mba_expression,
    simplify_mba,
    patch_mba_with_simplified,
    identify_redundant_xors,
    nop_instruction,
    remove_bcf,
)

def deobfuscate_binary(db_path, target_functions, arch="arm64"):
    """
    Complete deobfuscation workflow.
    
    Args:
        db_path: Path to IDA database (.i64 file)
        target_functions: Dict of {name: address} for functions to process
        arch: Target architecture
    """
    # Open database
    print(f"[*] Opening database: {db_path}")
    idapro.open_database(db_path, False)
    ida_auto.auto_wait()
    print("[+] Auto-analysis complete")
    
    # Initialize backend and engine
    backend = IDABackend()
    engine = AnalysisEngine(backend)
    
    for func_name, func_addr in target_functions.items():
        print(f"\n{'='*70}")
        print(f"[*] Processing {func_name} @ {hex(func_addr)}")
        print(f"{'='*70}")
        
        # Step 1: Detect obfuscation techniques
        print("\n[1] Detecting obfuscation techniques...")
        report = engine.analyze(func_addr=func_addr)
        
        detected = []
        for name, result in report.results.items():
            if result.detected:
                detected.append(name)
                print(f"  [+] {name.upper()}: score={result.score:.2%}, "
                      f"confidence={result.confidence:.2%}")
        
        if not detected:
            print("  [!] No obfuscation techniques detected")
            continue
        
        # Step 2: Remove CFF
        if "cff" in detected:
            print("\n[2] Removing Control Flow Flattening...")
            dispatcher = find_dispatcher_block(func_addr, min_predecessors=5)
            if dispatcher:
                real, fake = classify_blocks(func_addr, dispatcher)
                
                # NOP fake blocks
                for block in fake:
                    nop_range(block.start, block.end, arch)
                
                # NOP dispatcher
                nop_range(dispatcher.start, dispatcher.end, arch)
                
                # Reconstruct control flow
                entry = find_entry_block(func_addr)
                returns = find_return_blocks(func_addr)
                if entry and returns:
                    sequence = get_block_sequence(real, entry, returns[0])
                    reconstruct_control_flow(func_addr, sequence, arch)
                print("  [+] CFF removed")
        
        # Step 3: Simplify MBA
        if "mba" in detected:
            print("\n[3] Simplifying MBA expressions...")
            expr = extract_mba_expression(func_addr)
            if expr:
                simplified = simplify_mba(expr, bitwidth=32)
                if simplified != expr:
                    patch_mba_with_simplified(func_addr, simplified, arch)
                    print(f"  [+] MBA simplified: {expr} -> {simplified}")
                else:
                    print(f"  [!] Could not simplify: {expr}")
        
        # Step 4: Remove BCF
        if "bcf" in detected or "opaque" in detected:
            print("\n[4] Removing Bogus Control Flow...")
            remove_bcf(func_addr, arch)
            print("  [+] BCF removed")
        
        # Step 5: Simplify string decryption
        if "string_encryption" in detected:
            print("\n[5] Simplifying string decryption...")
            redundant = identify_redundant_xors(func_addr)
            for addr in redundant:
                nop_instruction(addr, arch)
            print(f"  [+] Removed {len(redundant)} redundant XORs")
        
        print(f"\n[+] {func_name} deobfuscation complete")
    
    # Save and close
    print(f"\n{'='*70}")
    print("[*] Saving database...")
    idapro.close_database()
    print("[+] Database saved successfully!")
    print(f"{'='*70}")

# Usage example
if __name__ == "__main__":
    target_functions = {
        "protected_computation": 0x40082c,
        "mba_compute": 0x4007d8,
        "decrypt_string": 0x4006d4,
    }
    
    deobfuscate_binary("binary.i64", target_functions, arch="arm64")
```

## Advanced Usage

### Batch Processing

Process multiple binaries in parallel:

```bash
dongcha batch samples/ --workers 8 --output batch_results/
```

This will:
- Find all `.exe`, `.so`, and `.dll` files in `samples/`
- Process them in parallel (8 workers)
- Save individual reports to `batch_results/`

### Using Different Backends

```bash
# Radare2 (default, fully implemented)
dongcha detect binary.so --backend radare2

# IDA Pro (requires IDALib)
dongcha detect binary.so --backend ida
```

### Disable Caching

```bash
dongcha detect binary.so --no-cache --output report.json
```

## Configuration

### Configuration Profiles

DONGCHA uses TOML configuration files in `profiles/`. The default profile is `profiles/default.toml`.

#### Available Profiles

- **default**: General-purpose settings
- **mobile**: Optimized for Android/iOS binaries (lower thresholds)
- **windows**: Windows-specific malware analysis
- **iot**: IoT device binaries

#### Profile Structure

```toml
[general]
max_function_size = 0x100000
min_function_size = 0x20
timeout_per_function = 60
parallel_workers = 4

[cff]
min_dispatcher_predecessors = 5
min_blocks_for_detection = 10

[mba]
bitwise_density_threshold = 0.15
min_expression_complexity = 10

[opaque]
bss_comparison_threshold = 3
```

#### Using Custom Profile

```bash
# Create custom profile
cp profiles/default.toml profiles/custom.toml
# Edit custom.toml with your settings

# Use custom profile
dongcha detect binary.so --profile custom
```

## Docker Usage

### Build Image

```bash
docker build -t dongcha:latest .
```

### Run Analysis

```bash
# Mount current directory and analyze a binary
docker run --rm -v $(pwd):/app dongcha:latest detect /app/binary.so --output /app/report.json
```

### Using Docker Compose

```yaml
# Edit docker-compose.yml
services:
  dongcha:
    volumes:
      - ./your_binaries:/app/binaries
    command: dongcha detect /app/binaries/target.so --output /app/report.json
```

Then run:
```bash
docker-compose run dongcha
```

### Testing with Docker

The test Dockerfile includes a test binary with obfuscation patterns:

```bash
docker build -f test/Dockerfile.test -t dongcha-test .
docker run --rm dongcha-test
```

This will:
1. Compile a test C binary with obfuscation patterns
2. Run DONGCHA analysis
3. Display results

### Volume Mounting

Mount your binaries directory:

```bash
docker run --rm \
  -v /path/to/binaries:/app/binaries \
  -v /path/to/output:/app/output \
  dongcha:latest detect /app/binaries/target.so --output /app/output/report.json
```

### CI/CD Integration

Example GitHub Actions workflow:

```yaml
name: DONGCHA Analysis
on: [push]
jobs:
  analyze:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v2
      - name: Build DONGCHA
        run: docker build -t dongcha .
      - name: Run Analysis
        run: |
          docker run --rm \
            -v ${{ github.workspace }}:/app \
            dongcha detect /app/binary.so \
            --format sarif \
            --output /app/security_scan.sarif
      - name: Upload SARIF
        uses: github/codeql-action/upload-sarif@v2
        with:
          sarif_file: security_scan.sarif
```

## GAMBA++ Integration

### Setup

DONGCHA automatically detects GAMBA++ if it's located at `../GAMBAplusplus` relative to DONGCHA, or if `GAMBA_PATH` environment variable is set.

```bash
# Set GAMBA_PATH if needed
export GAMBA_PATH=/path/to/GAMBAplusplus
```

### Using GAMBA++ for MBA Simplification

GAMBA++ is used automatically when simplifying MBA expressions:

```python
from dongcha.deobfuscation import simplify_mba

# Simplify MBA expression
expr = "(x ^ y) + 2 * (x & y)"
simplified = simplify_mba(expr, bitwidth=32)
print(simplified)  # "x + y"
```

## Output Formats

### JSON Format

Machine-readable structured output:

```json
{
  "binary": "binary.so",
  "architecture": "arm64",
  "timestamp": "2025-12-31T12:00:00",
  "summary": {
    "techniques_detected": ["cff", "mba", "opaque"],
    "techniques_detected_count": 3,
    "total_affected_functions": 5
  },
  "results": {
    "cff": {
      "detected": true,
      "score": 0.75,
      "confidence": 0.80,
      "targets": [...],
      "evidence": [...]
    }
  }
}
```

### Markdown Format

Human-readable text report with sections for each technique.

### HTML Format

Visual report with formatting, charts, and interactive elements.

### SARIF Format

For CI/CD pipeline integration (GitHub Security, Azure DevOps, etc.).

### Bundle Format

ZIP archive containing:
- JSON report
- Markdown report
- HTML report
- SARIF report
- Artifacts (CFG graphs, patches, etc.)

## Python API

### Basic Analysis

```python
from dongcha.core.engine import AnalysisEngine
from dongcha.reporting import get_reporter

# Create engine
engine = AnalysisEngine(
    backend_name='radare2',
    binary_path='binary.so',
    profile='default'
)

# Run analysis
report = engine.analyze()

# Generate report
reporter = get_reporter('markdown')
reporter.generate(report, 'report.md')

# Print summary
report.print_summary()

# Close engine
engine.close()
```

### Analyze Specific Function

```python
engine = AnalysisEngine(backend_name='radare2', binary_path='binary.so')

# Analyze function at 0x401000
report = engine.analyze(func_addr=0x401000)

# Get specific technique result
cff_result = report.results.get('cff')
if cff_result and cff_result.detected:
    print(f"CFF detected with score: {cff_result.score:.2%}")
    print(f"Affected functions: {len(cff_result.targets)}")

engine.close()
```

### Access Backend Directly

```python
from dongcha.backends.radare2 import Radare2Backend

backend = Radare2Backend('binary.so')

# Get all functions
functions = backend.get_functions()
print(f"Found {len(functions)} functions")

# Get CFG for a function
cfg = backend.get_cfg(functions[0].address)
print(f"CFG has {len(cfg.nodes)} nodes and {len(cfg.edges)} edges")

backend.close()
```

## Troubleshooting

### No Functions Detected

**Problem**: Framework reports "No functions found"

**Solutions**:
1. Check if binary is valid: `file binary.so`
2. Verify Radare2 can analyze it: `r2 -A binary.so`
3. Check if binary has symbols: `r2 -c 'afl' binary.so`
4. Try with `--no-cache` flag

### Techniques Not Detected

**Problem**: Expected techniques not being detected

**Solutions**:
1. Check thresholds in `profiles/default.toml` - may be too high
2. Verify binary actually contains obfuscation patterns
3. Use debug script: `python3 test/validate_all_detectors.py`
4. Check function extraction: `python3 test/debug_backend.py`

### Radare2 Not Found

**Problem**: "Cannot find radare2 in PATH"

**Solutions**:
1. Install Radare2: See installation section
2. Verify installation: `r2 -v`
3. Use Docker instead (includes Radare2)
4. Add to PATH: `export PATH=/usr/local/bin:$PATH`

### IDALib Not Available

**Problem**: "IDA Python modules not available"

**Solutions**:
1. Ensure IDA Pro is installed with IDALib license
2. Verify IDALib is in Python path
3. Check IDA Pro installation: `python3 -c "import idapro"`
4. For headless mode, ensure IDALib license is valid

### GAMBA++ Not Found

**Problem**: "GAMBA++ not found"

**Solutions**:
1. Clone GAMBA++: `git clone <gamba-repo> ../GAMBAplusplus`
2. Set environment variable: `export GAMBA_PATH=/path/to/GAMBAplusplus`
3. GAMBA++ is optional - framework works without it

### Docker Issues

**Problem**: Docker build or run fails

**Solutions**:
1. Check Docker is running: `docker ps`
2. Rebuild from scratch: `docker build --no-cache -t dongcha:latest .`
3. Check disk space: `df -h`
4. Use full test script: `./test/full_test.sh` (handles cleanup)

## Examples

### Example 1: Analyze Android Library

```bash
# Analyze Android native library
dongcha detect libnative.so \
    --profile mobile \
    --format bundle \
    --output android_analysis.zip

# Extract and view
unzip android_analysis.zip
cat report.md
```

### Example 2: Batch Analysis

```bash
# Analyze all samples in directory
dongcha batch malware_samples/ \
    --workers 4 \
    --output analysis_results/

# Process results
for report in analysis_results/*.json; do
    echo "=== $(basename $report) ==="
    python3 -c "import json; d=json.load(open('$report')); print(f\"Detected: {d['summary']['techniques_detected_count']}/10\")"
done
```

### Example 3: Complete IDALib Workflow

```python
#!/usr/bin/env python3
"""
Complete workflow: Detection + Deobfuscation with IDALib
"""

import idapro
import ida_auto
from dongcha.backends.ida import IDABackend
from dongcha.core.engine import AnalysisEngine
from dongcha.deobfuscation import (
    remove_cff,
    simplify_mba,
    extract_mba_expression,
    patch_mba_with_simplified,
    remove_bcf,
    identify_redundant_xors,
    nop_instruction,
)

def main():
    db_path = "binary.i64"
    
    # Open database
    print(f"[*] Opening {db_path}...")
    idapro.open_database(db_path, False)
    ida_auto.auto_wait()
    print("[+] Auto-analysis complete")
    
    # Initialize
    backend = IDABackend()
    engine = AnalysisEngine(backend)
    
    # Target functions
    targets = {
        "protected_computation": 0x40082c,
        "mba_compute": 0x4007d8,
        "decrypt_string": 0x4006d4,
    }
    
    # Process each function
    for name, addr in targets.items():
        print(f"\n[*] Processing {name} @ {hex(addr)}")
        
        # Detect
        report = engine.analyze(func_addr=addr)
        detected = [n for n, r in report.results.items() if r.detected]
        print(f"  Detected: {', '.join(detected) if detected else 'None'}")
        
        # Deobfuscate
        if "cff" in detected:
            print("  [+] Removing CFF...")
            remove_cff(addr, arch="arm64")
        
        if "mba" in detected:
            print("  [+] Simplifying MBA...")
            expr = extract_mba_expression(addr)
            if expr:
                simplified = simplify_mba(expr)
                if simplified != expr:
                    patch_mba_with_simplified(addr, simplified, "arm64")
        
        if "bcf" in detected or "opaque" in detected:
            print("  [+] Removing BCF...")
            remove_bcf(addr, arch="arm64")
        
        if "string_encryption" in detected:
            print("  [+] Simplifying string decryption...")
            redundant = identify_redundant_xors(addr)
            for r_addr in redundant:
                nop_instruction(r_addr, "arm64")
    
    # Save
    print("\n[*] Saving database...")
    idapro.close_database()
    print("[+] Done!")

if __name__ == "__main__":
    main()
```

### Example 4: Python Script with Radare2

```python
#!/usr/bin/env python3
"""Analyze binary and generate report"""

from dongcha.core.engine import AnalysisEngine
from dongcha.reporting import get_reporter
import sys

def analyze_binary(binary_path, output_path):
    # Create engine
    engine = AnalysisEngine(
        backend_name='radare2',
        binary_path=binary_path,
        profile='default'
    )
    
    # Run analysis
    print(f"[*] Analyzing {binary_path}...")
    report = engine.analyze()
    
    # Generate reports
    json_reporter = get_reporter('json')
    json_reporter.generate(report, f"{output_path}.json")
    
    md_reporter = get_reporter('markdown')
    md_reporter.generate(report, f"{output_path}.md")
    
    # Print summary
    print("\n" + "="*60)
    print("ANALYSIS SUMMARY")
    print("="*60)
    report.print_summary()
    
    # Close
    engine.close()
    print(f"\n[+] Reports saved: {output_path}.json, {output_path}.md")

if __name__ == '__main__':
    if len(sys.argv) < 2:
        print("Usage: python analyze.py <binary> [output]")
        sys.exit(1)
    
    binary = sys.argv[1]
    output = sys.argv[2] if len(sys.argv) > 2 else "report"
    analyze_binary(binary, output)
```

## Best Practices

1. **Use Docker**: Simplifies setup and ensures consistency
2. **Start with default profile**: Adjust thresholds only if needed
3. **Use batch processing**: For multiple binaries, use `batch` command
4. **Generate multiple formats**: Use `bundle` format for complete analysis
5. **Backup IDA databases**: Always backup `.i64` files before deobfuscation
6. **Test deobfuscation**: Verify binary still works after patching
7. **Use appropriate profiles**: `mobile` for Android/iOS, `windows` for Windows malware
8. **Check GAMBA++ updates**: Run `dongcha update-gamba` regularly
9. **Validate results**: Manually verify high-confidence detections

## Getting Help

- Check [README.md](../README.md) for overview
- Review technique-specific documentation in `dongcha/techniques/`
- Run test suite: `./test/full_test.sh` to verify installation
- Check API reference in code documentation

## Next Steps

- Learn about adding custom techniques
- Explore Python API for advanced usage
- Review architecture documentation for framework design
- Check examples in `examples/` directory
