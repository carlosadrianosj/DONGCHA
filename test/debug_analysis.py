#!/usr/bin/env python3
"""
Debug script to understand why detections are failing
"""

import sys
sys.path.insert(0, '/app')

from dongcha.backends.radare2 import Radare2Backend
from dongcha.core.engine import AnalysisEngine

binary_path = '/app/test_binaries/test_binary'

print("=" * 60)
print("DONGCHA DEBUG ANALYSIS")
print("=" * 60)

# Initialize backend
backend = Radare2Backend(binary_path)

print(f"\n[1] Backend initialized")
print(f"    Architecture: {backend.arch}")
print(f"    Bits: {backend.bits}")

# Get functions
functions = backend.get_functions()
print(f"\n[2] Functions found: {len(functions)}")
for i, func in enumerate(functions[:10]):
    print(f"    {i+1}. {func.name} @ {func.address:x} (size: {func.size})")

if not functions:
    print("    ❌ NO FUNCTIONS FOUND!")
    sys.exit(1)

# Test one function
test_func = functions[0]
print(f"\n[3] Testing function: {test_func.name} @ {test_func.address:x}")

# Get basic blocks
blocks = backend.get_basic_blocks(test_func.address)
print(f"    Basic blocks: {len(blocks)}")
for i, block in enumerate(blocks[:5]):
    print(f"      Block {i+1}: @ {block.address:x} (size: {block.size})")

# Get CFG
cfg = backend.get_cfg(test_func.address)
print(f"    CFG nodes: {len(cfg.nodes)}")
print(f"    CFG edges: {len(cfg.edges)}")

# Get instructions
instructions = backend.get_instructions(test_func.start, test_func.end)
print(f"    Instructions: {len(instructions)}")
for i, insn in enumerate(instructions[:10]):
    print(f"      {i+1}. {insn.mnemonic} {insn.operands} @ {insn.address:x}")

# Get segments
segments = backend.get_segments()
print(f"\n[4] Segments found: {len(segments)}")
for seg in segments:
    print(f"    {seg.name} @ {seg.address:x} (size: {seg.size})")

bss_seg = next((s for s in segments if '.bss' in s.name.lower()), None)
if bss_seg:
    print(f"    ✅ .bss segment: @ {bss_seg.address:x} (size: {bss_seg.size})")
else:
    print(f"    ❌ NO .bss SEGMENT FOUND!")

# Test CFF detection on test function
print(f"\n[5] Testing CFF detection on {test_func.name}:")
cfg = backend.get_cfg(test_func.address)
if cfg and cfg.nodes:
    print(f"    CFG has {len(cfg.nodes)} nodes")
    max_preds = 0
    for block in cfg.nodes:
        pred_count = cfg.get_predecessor_count(block.address)
        if pred_count > max_preds:
            max_preds = pred_count
    print(f"    Max predecessors: {max_preds}")
    print(f"    Threshold: 10")
    print(f"    Would detect: {'YES' if max_preds >= 10 else 'NO'}")
else:
    print(f"    ❌ CFG is empty or invalid")

# Test MBA detection
print(f"\n[6] Testing MBA detection on {test_func.name}:")
instructions = backend.get_instructions(test_func.start, test_func.end)
if instructions:
    bitwise_ops = ['xor', 'and', 'or', 'not', 'shl', 'shr', 'sar', 'rol', 'ror', 'eor', 'bic', 'mvn']
    bitwise_count = sum(1 for insn in instructions if any(op in insn.mnemonic.lower() for op in bitwise_ops))
    density = bitwise_count / len(instructions) if instructions else 0
    print(f"    Total instructions: {len(instructions)}")
    print(f"    Bitwise operations: {bitwise_count}")
    print(f"    Density: {density:.2%}")
    print(f"    Threshold: 30% density, 20 min instructions")
    print(f"    Would detect: {'YES' if len(instructions) >= 20 and density >= 0.3 else 'NO'}")

# Test Opaque detection
print(f"\n[7] Testing Opaque detection:")
if bss_seg:
    opaque_count = 0
    for func in functions[:3]:
        instructions = backend.get_instructions(func.start, func.end)
        for insn in instructions:
            if insn.mnemonic.lower() in ['cmp', 'test', 'beq', 'bne']:
                xrefs = backend.get_xrefs(insn.address)
                for xref in xrefs:
                    if bss_seg.address <= xref < bss_seg.address + bss_seg.size:
                        opaque_count += 1
                        break
    print(f"    Opaque comparisons found: {opaque_count}")
    print(f"    Threshold: 5")
    print(f"    Would detect: {'YES' if opaque_count >= 5 else 'NO'}")
else:
    print(f"    ❌ Cannot test without .bss segment")

backend.close()

