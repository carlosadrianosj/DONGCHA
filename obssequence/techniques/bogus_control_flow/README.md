# Bogus Control Flow (BCF)

## Overview

Bogus Control Flow adds fake basic blocks and unreachable code paths to confuse static analysis. These blocks are never executed at runtime but make the control flow graph much more complex.

## How It Works

```
+---------------------------------------------------------------+
|                    BOGUS CONTROL FLOW PATTERN                  |
+---------------------------------------------------------------+
|                                                                |
|   // Original block                                            |
|   Block A:                                                     |
|       instruction_1                                            |
|       instruction_2                                            |
|       instruction_3                                            |
|                                                                |
|   // After BCF                                                 |
|   Block A_pre:                                                 |
|       instruction_1                                            |
|       [opaque_predicate]                                       |
|       if (false) goto Fake_Block                               |
|       goto A_real                                              |
|                                                                |
|   Fake_Block: (NEVER EXECUTED)                                 |
|       junk_instruction_1                                       |
|       junk_instruction_2                                       |
|       junk_instruction_3                                       |
|       goto somewhere_else                                      |
|                                                                |
|   A_real:                                                      |
|       instruction_2                                            |
|       instruction_3                                            |
|                                                                |
+---------------------------------------------------------------+
```

## Detection Patterns

### High Fake Block Ratio

BCF typically adds 50-97% fake blocks:

```
Original function: 15 blocks
After BCF: 500+ blocks
Ratio: ~97% fake blocks
```

### Block Splitting

Original blocks are split into multiple parts with opaque predicates between them.

### Unreachable Code

Fake blocks are never reached from function entry during execution.

## Detection Methods

### Method 1: Symbolic Execution (Best)

Use angr to find reachable blocks:

```python
# All blocks reachable via symbolic execution = real blocks
# All other blocks = fake blocks (BCF)
```

### Method 2: Static Analysis

Look for patterns:
- Blocks with only .bss-based conditions
- Blocks that only lead to dispatcher
- Blocks with suspicious instruction patterns

## Detection Script Usage

### angr (Recommended)

```bash
python obssequence/detection/angr/symbolic_analyzer.py binary.so
```

Output includes:
- `real_blocks`: Reachable via symbolic execution
- `fake_blocks`: Never reached
- `fake_ratio`: Percentage of fake blocks

### IDA Pro

```python
exec(open('obssequence/detection/ida/detect_all.py').read())
```

Checks for .bss references that indicate BCF.

## Deobfuscation Strategy

### Step 1: Identify Fake Blocks

Use angr symbolic execution:

```python
# symbolic_analyzer.py output
{
    "bcf_detected": [
        {
            "address": "0x401000",
            "total_blocks": 500,
            "real_blocks": 15,
            "fake_blocks": 485,
            "fake_ratio": 0.97
        }
    ]
}
```

### Step 2: NOP Fake Blocks

```python
# In IDA Python
for fake_addr in fake_blocks:
    for ea in range(fake_addr, fake_end):
        ida_bytes.patch_byte(ea, 0x90)  # NOP
```

### Step 3: Rebuild CFG

After NOPing fake blocks:
1. Reanalyze function in IDA
2. CFG should be much simpler
3. Decompiler output should be cleaner

## Statistics from Real Analysis

From the analyzed Linux binary:

| Function | Original Blocks | Real Blocks | Fake Blocks | Fake Ratio |
|----------|-----------------|-------------|-------------|------------|
| sub_71CD30 | 570 | 47 | 523 | 91.7% |
| sub_714F80 | 534 | 15 | 519 | 97.2% |
| sub_7174D0 | 551 | 33 | 518 | 94.0% |

## Tools

- **angr**: Symbolic execution for fake block detection
- **IDA Pro scripts**: NOP fake blocks
- **D-810**: Has BCF detection

## Code Example: NOP Fake Blocks

```python
import ida_bytes
import ida_gdl
import ida_funcs

def nop_fake_blocks(func_addr, fake_block_addrs):
    """NOP out fake blocks in function"""
    func = ida_funcs.get_func(func_addr)
    flowchart = ida_gdl.FlowChart(func)
    
    for block in flowchart:
        if block.start_ea in fake_block_addrs:
            for ea in range(block.start_ea, block.end_ea):
                ida_bytes.patch_byte(ea, 0x90)
    
    print(f"NOPed {len(fake_block_addrs)} fake blocks")
```

## References

- OLLVM Knowledge Base: `.cursor/my-knowledge/obfuscation/OLLVM/02_TECHNIQUES/BOGUS_CONTROL_FLOW.md`
- angr documentation for symbolic execution


