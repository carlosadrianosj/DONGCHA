#!/usr/bin/env python3
"""
Example: Complete Obfuscation Analysis Pipeline

This example demonstrates how to use the obssequence framework
for detecting and analyzing obfuscation in a binary.
"""

import sys
import json
from pathlib import Path

# Add framework to path
sys.path.insert(0, str(Path(__file__).parent.parent))


def run_detection_example(binary_path: str):
    """
    Example: Run detection using the framework
    """
    print("="*60)
    print("EXAMPLE: Obfuscation Detection")
    print("="*60)
    
    # Method 1: Using the framework detector
    try:
        from framework.detector import ObfuscationDetector
        
        print(f"\n[*] Analyzing: {binary_path}")
        detector = ObfuscationDetector(binary_path, backend='angr')
        
        report = detector.analyze()
        report.print_summary()
        
        # Save report
        output_path = Path(binary_path).parent / "framework_analysis.json"
        report.save(str(output_path))
        print(f"\n[+] Report saved to: {output_path}")
        
    except Exception as e:
        print(f"[!] Framework error: {e}")
        print("[*] Falling back to standalone scripts...")


def run_ida_detection_example():
    """
    Example: Detection in IDA Pro
    (Run this in IDA Python console)
    """
    script = '''
# In IDA Python console:

# Full detection
exec(open('obssequence/detection/ida/detect_all.py').read())

# Or specific technique:
exec(open('obssequence/detection/ida/detect_cff.py').read())
exec(open('obssequence/detection/ida/detect_mba.py').read())
'''
    print("\n" + "="*60)
    print("EXAMPLE: IDA Pro Detection")
    print("="*60)
    print(script)


def run_deobfuscation_example():
    """
    Example: Deobfuscation workflow
    """
    workflow = '''
# Deobfuscation Workflow

## Step 1: Detection (choose one)

```bash
# Using angr
python obssequence/detection/angr/symbolic_analyzer.py binary.so

# Using Radare2
python obssequence/detection/radare2/detect_all.py binary.so
```

## Step 2: Review Results

Check the generated JSON files:
- angr_obfuscation_analysis.json
- r2_obfuscation_analysis.json

## Step 3: Deobfuscation (in IDA Pro)

```python
# Patch opaque predicates first
exec(open('obssequence/deobfuscation/ida/patch_opaque.py').read())

# Then run full deobfuscation
exec(open('obssequence/deobfuscation/ida/deobfuscate_all.py').read())
```

## Step 4: CFF Analysis (if detected)

```bash
# Analyze specific function
python obssequence/deobfuscation/angr/deobfuscate_cff.py binary.so 0x401000
```

## Step 5: MBA Simplification

```python
# Use GAMBA++ for MBA expressions
from GAMBAplusplus.gamba import GeneralSimplifier

simplifier = GeneralSimplifier(32)
result = simplifier.simplify("(x ^ y) + 2*(x & y)")
print(result)  # x + y
```
'''
    print("\n" + "="*60)
    print("EXAMPLE: Deobfuscation Workflow")
    print("="*60)
    print(workflow)


def analyze_specific_function_example():
    """
    Example: Analyze a specific function
    """
    print("\n" + "="*60)
    print("EXAMPLE: Analyze Specific Function")
    print("="*60)
    
    example_code = '''
# For CFF-obfuscated function

import angr

proj = angr.Project("binary.so", auto_load_libs=False)
cfg = proj.analyses.CFGFast(normalize=True)

func_addr = 0x401000
func = cfg.kb.functions.get(func_addr)

# Find dispatcher
blocks = list(func.blocks)
max_preds = 0
dispatcher = None

for block in blocks:
    pred_count = len(list(func.graph.predecessors(block)))
    if pred_count > max_preds:
        max_preds = pred_count
        dispatcher = block.addr

print(f"Function: {func.name}")
print(f"Blocks: {len(blocks)}")
print(f"Dispatcher: 0x{dispatcher:x} ({max_preds} predecessors)")

# Symbolic execution to find real blocks
state = proj.factory.blank_state(addr=func_addr)
simgr = proj.factory.simgr(state)

reachable = set()
for _ in range(500):
    if not simgr.active:
        break
    simgr.step()
    for s in simgr.active:
        reachable.add(s.addr)
    if len(simgr.active) > 50:
        simgr.active = simgr.active[:25]

all_blocks = {b.addr for b in blocks}
fake_blocks = all_blocks - reachable

print(f"Real blocks: {len(reachable)}")
print(f"Fake blocks: {len(fake_blocks)}")
print(f"Fake ratio: {len(fake_blocks)/len(all_blocks):.1%}")
'''
    print(example_code)


def main():
    print("="*60)
    print("OBFUSCATION SEQUENCE FRAMEWORK - EXAMPLES")
    print("="*60)
    
    if len(sys.argv) > 1:
        binary_path = sys.argv[1]
        run_detection_example(binary_path)
    else:
        print("\nUsage: python sample_analysis.py <binary>")
        print("\nOr run specific examples:")
        
        run_ida_detection_example()
        run_deobfuscation_example()
        analyze_specific_function_example()


if __name__ == "__main__":
    main()


