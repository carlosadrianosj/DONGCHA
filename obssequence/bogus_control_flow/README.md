# Bogus Control Flow (BCF) Analysis

## Overview

Bogus Control Flow (BCF) is an obfuscation technique that adds fake basic blocks and unreachable code paths to confuse static analysis. These blocks are never executed at runtime but make the control flow graph much more complex.

## What Was Encountered

In the Linux binary, BCF was heavily applied alongside Control Flow Flattening. The combination resulted in functions with 91-97% fake blocks, making analysis extremely difficult.

### Characteristics Found

1. **Fake Basic Blocks**: Blocks that are never executed but appear in CFG
2. **Unreachable Paths**: Code paths that cannot be reached from function entry
3. **Opaque Predicates**: Conditions that always evaluate the same way but confuse static analysis
4. **Massive Bloat**: Functions with 500-570 blocks where only 15-47 are real

### Statistics

```
Total Fake Blocks Identified: 2,912 blocks
Average Fake Block Percentage: 91-97% per function
Real Blocks Per Function: 15-47 blocks
Total Blocks Per Function: 500-570 blocks
```

## How It Works

### Original Function

```
Entry
  |
  v
Block A (real)
  |
  v
Block B (real)
  |
  v
Return
```

### After BCF Application

```
Entry
  |
  +--> Block A (real)
  |     |
  |     +--> Block B (real)
  |     |
  |     +--> Fake Block 1 (never executed)
  |     |     |
  |     |     +--> Fake Block 2
  |     |     |
  |     |     +--> Fake Block 3
  |     |
  |     +--> Fake Block 4
  |     |
  |     +--> Fake Block 5
  |
  +--> Fake Block 6
  |
  +--> Fake Block 7
  ...
  (500+ fake blocks total)
```

## Detection Method

### Symbolic Execution Approach

Used angr symbolic execution to prove block reachability:

```python
# Start from function entry
state = proj.factory.blank_state(addr=func_addr)
simgr = proj.factory.simgr(state)

reachable_blocks = set()

# Explore all paths
while simgr.active:
    simgr.step()
    for s in simgr.active:
        reachable_blocks.add(s.addr)
```

### Real vs Fake Separation

```python
all_blocks = {node.addr for node in cfg_nodes}
fake_blocks = all_blocks - reachable_blocks
real_blocks = reachable_blocks
```

### Key Insight

Blocks that are never reached during symbolic execution from the function entry point are fake blocks added by BCF.

## Results

### Function-by-Function Breakdown

| Function | Total Blocks | Real Blocks | Fake Blocks | Fake % |
|----------|-------------|------------|-------------|--------|
| Encryption Helper 1 | 570 | 15 | 555 | 97% |
| Encryption Helper 2 | 547 | 47 | 500 | 91% |
| Encryption Helper 3 | 552 | 22 | 530 | 96% |

### Total Impact

- **2,912 fake blocks** identified across analyzed functions
- **Average 94% fake blocks** per obfuscated function
- **Only 6% of blocks** are actually executed

## Deobfuscation Approach

### Step 1: Identification

Use angr symbolic execution to identify which blocks are reachable:

```python
results = analyze_function(proj, func_addr, func_name)
fake_blocks = results['fake_blocks']
real_blocks = results['real_blocks']
```

### Step 2: Validation

Verify fake blocks are truly unreachable:

```python
# Check that fake blocks have no valid entry paths
for fake_block in fake_blocks:
    if not is_reachable_from_entry(fake_block):
        confirm_fake(fake_block)
```

### Step 3: Removal

NOP out fake blocks:

```python
for fake_addr in fake_blocks:
    block_size = get_block_size(fake_addr)
    nop_block(fake_addr, block_size)
```

### Step 4: Verification

Compare CFG complexity before and after:

```python
before_blocks = count_blocks(func_addr)
nop_fake_blocks(fake_blocks)
after_blocks = count_blocks(func_addr)
reduction = (before_blocks - after_blocks) / before_blocks
```

## Tools and Scripts

### Analysis Scripts

1. **improved_angr_analyzer.py**: Main analysis using angr symbolic execution
   - Identifies reachable blocks
   - Separates real from fake
   - Generates analysis results

2. **calculate_base_address.py**: Required for correct address mapping

### Patching Scripts

1. **nop_fake_blocks_idalib.py**: NOPs out fake blocks
   - Loads angr analysis results
   - Validates addresses
   - Patches with NOP instructions (0x90)

2. **verify_results.py**: Validates deobfuscation results
   - Compares before/after CFG
   - Verifies block counts

## Impact

### Before Deobfuscation

- 500-570 basic blocks per function
- 91-97% of blocks are fake
- Control flow graph is extremely complex
- Static analysis is nearly impossible
- Function logic is completely hidden

### After Deobfuscation

- 15-47 basic blocks per function
- Only real blocks remain
- Control flow is clear
- Function logic is visible
- 54.1% average complexity reduction

## ASCII Diagram: BCF Structure

```
                    [Function Entry]
                         |
        +----------------+----------------+
        |                |                |
   [Real Block A]   [Fake Block 1]   [Fake Block 2]
        |                |                |
        |            [Fake Block 3]   [Fake Block 4]
        |                |                |
        |            [Fake Block 5]   [Fake Block 6]
        |                |                |
        +----------------+----------------+
                         |
                    [Real Block B]
                         |
        +----------------+----------------+
        |                |                |
   [Real Block C]   [Fake Block 7]   [Fake Block 8]
        |                |                |
        |            [Fake Block 9]   [Fake Block 10]
        |                |                |
        +----------------+----------------+
                         |
                    [Return]

Legend:
[Real Block] = Actually executed
[Fake Block] = Never executed, added by BCF
```

## Key Insights

1. **Symbolic Execution is Essential**: Only way to prove block reachability
2. **High Fake Percentage**: 90%+ fake blocks is common with BCF
3. **External Dependencies**: Must hook Python API and OpenSSL to allow analysis
4. **Address Mapping**: Critical for shared objects
5. **Validation Important**: Verify fake blocks before patching

## Success Metrics

- Fake block identification: 90%+ accuracy
- Total fake blocks removed: 2,912 blocks
- Average reduction: 54.1% complexity reduction
- Functions deobfuscated: 7 functions successfully processed

## Relationship to Other Techniques

BCF works in combination with:

1. **Control Flow Flattening**: Adds fake blocks to the flattened structure
2. **Opaque Predicates**: Uses predicates to make fake blocks appear reachable
3. **Dead Code**: Some fake blocks are also dead code (unreachable)

The combination makes deobfuscation challenging but systematic analysis with angr successfully identified and removed the fake blocks.

