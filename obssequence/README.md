# Obfuscation Sequence Framework

A comprehensive framework for detecting and deobfuscating common obfuscation techniques in binary analysis.

## Overview

This framework provides automated tools for:
1. **Detection**: Identify which obfuscation techniques are present in a binary
2. **Analysis**: Understand the scope and impact of each technique
3. **Deobfuscation**: Remove or simplify obfuscation layers

## Obfuscation Sequence

Most OLLVM-based obfuscators apply techniques in this order:

```
+-------------------------------------------------------------------+
|                    OBFUSCATION PIPELINE                            |
+-------------------------------------------------------------------+
|                                                                    |
|   Original Code                                                    |
|        |                                                           |
|        v                                                           |
|   [1] Control Flow Flattening (CFF/FLA)                           |
|        |   - Transforms control flow to state machine              |
|        |   - Adds dispatcher block                                 |
|        |   - Hides natural program structure                       |
|        v                                                           |
|   [2] Bogus Control Flow (BCF)                                    |
|        |   - Adds fake basic blocks                                |
|        |   - Inserts opaque predicates                             |
|        |   - Pollutes control flow graph                           |
|        v                                                           |
|   [3] Opaque Predicates                                           |
|        |   - Uses .bss variables for conditions                    |
|        |   - Creates always-true/false branches                    |
|        |   - Confuses static analysis                              |
|        v                                                           |
|   [4] Dead Code / Junk Code                                       |
|        |   - Unreachable blocks                                    |
|        |   - Never executed paths                                  |
|        |   - Increases analysis complexity                         |
|        v                                                           |
|   [5] Instruction Substitution (SUB)                              |
|        |   - Mixed Boolean-Arithmetic (MBA)                        |
|        |   - Complex expressions for simple ops                    |
|        |   - Requires algebraic simplification                     |
|        v                                                           |
|   Obfuscated Binary                                               |
|                                                                    |
+-------------------------------------------------------------------+
```

## Deobfuscation Order

Reverse the obfuscation order for best results:

```
Obfuscated Binary
      |
      v
[1] Detect all techniques present
      |
      v
[2] Remove Opaque Predicates (patch .bss)
      |
      v
[3] Remove Dead Code / Fake Blocks (NOP)
      |
      v
[4] Remove Bogus Control Flow (symbolic execution)
      |
      v
[5] Deobfuscate Control Flow Flattening (rebuild CFG)
      |
      v
[6] Simplify MBA expressions (GAMBA++)
      |
      v
Clean Binary
```

## Directory Structure

```
obssequence/
|-- README.md                          # This file
|-- framework/
|   |-- __init__.py
|   |-- detector.py                    # Main detection engine
|   |-- config.py                      # Configuration
|   |-- utils.py                       # Utilities
|   |-- reporters/
|   |   |-- __init__.py
|   |   |-- json_reporter.py
|   |   |-- markdown_reporter.py
|   |   |-- html_reporter.py
|   |-- analyzers/
|       |-- __init__.py
|       |-- base_analyzer.py
|       |-- cff_analyzer.py            # Control Flow Flattening
|       |-- bcf_analyzer.py            # Bogus Control Flow
|       |-- opaque_analyzer.py         # Opaque Predicates
|       |-- deadcode_analyzer.py       # Dead Code
|       |-- mba_analyzer.py            # MBA expressions
|-- detection/
|   |-- ida/
|   |   |-- detect_all.py              # Run all detectors in IDA
|   |   |-- detect_cff.py              # Detect CFF in IDA
|   |   |-- detect_bcf.py              # Detect BCF in IDA
|   |   |-- detect_opaque.py           # Detect Opaque Predicates
|   |   |-- detect_deadcode.py         # Detect Dead Code
|   |   |-- detect_mba.py              # Detect MBA
|   |-- radare2/
|   |   |-- detect_all.py              # Run all detectors in r2
|   |   |-- detect_cff.py              # Detect CFF in r2
|   |   |-- detect_bcf.py              # Detect BCF in r2
|   |   |-- detect_opaque.py           # Detect Opaque Predicates
|   |-- angr/
|       |-- symbolic_analyzer.py       # angr-based analysis
|       |-- path_explorer.py           # Path exploration
|-- deobfuscation/
|   |-- ida/
|   |   |-- deobfuscate_all.py         # Run all deobfuscators
|   |   |-- remove_cff.py              # Remove CFF
|   |   |-- remove_bcf.py              # Remove BCF
|   |   |-- patch_opaque.py            # Patch opaque predicates
|   |   |-- remove_deadcode.py         # Remove dead code
|   |-- radare2/
|   |   |-- deobfuscate_all.py
|   |   |-- remove_cff.py
|   |   |-- remove_bcf.py
|   |-- angr/
|       |-- deobfuscate_cff.py         # angr-based CFF removal
|       |-- deobfuscate_bcf.py         # angr-based BCF removal
|-- techniques/
|   |-- control_flow_flattening/
|   |   |-- README.md
|   |   |-- patterns.md
|   |   |-- scripts/
|   |-- bogus_control_flow/
|   |   |-- README.md
|   |   |-- patterns.md
|   |   |-- scripts/
|   |-- opaque_predicates/
|   |   |-- README.md
|   |   |-- patterns.md
|   |   |-- scripts/
|   |-- dead_code/
|   |   |-- README.md
|   |   |-- patterns.md
|   |   |-- scripts/
|   |-- mba_expressions/
|       |-- README.md
|       |-- patterns.md
|       |-- scripts/
|-- examples/
|   |-- sample_analysis.py             # Example usage
|   |-- batch_analysis.py              # Batch processing
|-- results/                           # Analysis results
|-- docs/
    |-- QUICK_START.md
    |-- API_REFERENCE.md
    |-- CONTRIBUTING.md
```

## Quick Start

### 1. Detection (IDA Pro)

```python
# In IDA Python console
exec(open('obssequence/detection/ida/detect_all.py').read())
```

### 2. Detection (Radare2)

```bash
r2 -i obssequence/detection/radare2/detect_all.py binary.so
```

### 3. Detection (angr)

```python
from obssequence.framework.detector import ObfuscationDetector

detector = ObfuscationDetector("binary.so")
report = detector.analyze()
report.save("analysis_report.json")
```

## Detection Thresholds

| Technique | Detection Method | Threshold |
|-----------|-----------------|-----------|
| CFF | Dispatcher predecessors | > 10 predecessors |
| BCF | Fake block ratio | > 50% fake blocks |
| Opaque | .bss variable usage | > 5 .bss comparisons |
| Dead Code | Unreachable blocks | > 20% unreachable |
| MBA | Bitwise operation density | > 30% XOR/AND/OR |

## Supported Architectures

- x86/x64 (primary support)
- ARM32/ARM64 (secondary support)

## Tool Integration

### IDA Pro

- IDAPython scripts for detection and deobfuscation
- Integration with D-810 plugin
- Microcode analysis support

### Radare2

- r2pipe scripts for detection
- ESIL emulation for analysis
- Batch processing support

### angr

- Symbolic execution for path analysis
- CFG recovery
- Automated deobfuscation

### GAMBA++

- MBA expression simplification
- Integration with this framework
- See: `../GAMBAplusplus/`

## Usage Examples

### Detect All Techniques

```python
from obssequence.framework.detector import ObfuscationDetector

detector = ObfuscationDetector("target.so")
results = detector.detect_all()

print(f"CFF detected: {results['cff']['detected']}")
print(f"BCF detected: {results['bcf']['detected']}")
print(f"Opaque detected: {results['opaque']['detected']}")
print(f"Dead code detected: {results['deadcode']['detected']}")
print(f"MBA detected: {results['mba']['detected']}")
```

### Detect Specific Technique

```python
from obssequence.framework.analyzers import CFFAnalyzer

analyzer = CFFAnalyzer("target.so")
functions = analyzer.find_flattened_functions()

for func in functions:
    print(f"Function: {func['name']} at {func['address']:#x}")
    print(f"  Dispatcher: {func['dispatcher']:#x}")
    print(f"  Real blocks: {func['real_blocks']}")
    print(f"  Fake blocks: {func['fake_blocks']}")
```

### Deobfuscate Function

```python
from obssequence.framework.detector import ObfuscationDetector
from obssequence.deobfuscation.angr import CFFDeobfuscator

detector = ObfuscationDetector("target.so")
results = detector.detect_cff(func_addr=0x401000)

if results['detected']:
    deob = CFFDeobfuscator("target.so")
    deob.deobfuscate_function(0x401000)
    deob.save("target_deobfuscated.so")
```

## Configuration

Edit `framework/config.py` to customize:

```python
CONFIG = {
    'cff': {
        'min_dispatcher_predecessors': 10,
        'min_blocks_for_detection': 20,
    },
    'bcf': {
        'fake_block_threshold': 0.5,
        'opaque_predicate_patterns': [...],
    },
    'mba': {
        'bitwise_density_threshold': 0.3,
        'min_expression_complexity': 5,
    },
}
```

## References

- OLLVM Knowledge Base: `.cursor/my-knowledge/obfuscation/OLLVM/`
- GAMBA++: `../GAMBAplusplus/`
- D-810: `.cursor/my-knowledge/obfuscation/OLLVM/Tools/d810/`

## License

MIT License
