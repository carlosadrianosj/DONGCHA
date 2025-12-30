# Dead Code Analysis

## Overview

Dead code (also called junk code) refers to code that is never executed at runtime. In obfuscated binaries, dead code is intentionally added to increase complexity and confuse static analysis tools.

## What Was Encountered

In the Linux binary, dead code was present as part of the Bogus Control Flow obfuscation. Many fake blocks identified via symbolic execution are also dead code blocks that can never be reached from the function entry point.

### Characteristics Found

1. **Unreachable Blocks**: Code blocks that cannot be reached from function entry
2. **No Execution Paths**: No valid control flow path leads to these blocks
3. **Part of Fake Blocks**: Dead code overlaps significantly with BCF fake blocks
4. **Junk Instructions**: Instructions that serve no purpose except to confuse analysis

### Statistics

Dead code was identified as part of the fake block analysis:

```
Total Dead Code Blocks: Included in 2,912 fake blocks
Percentage of Functions: 91-97% dead code per obfuscated function
Detection Method: Symbolic execution (unreachable from entry)
```

## How It Works

### Original Function

```
Entry
  |
  v
Block A
  |
  v
Block B
  |
  v
Return
```

### After Dead Code Addition

```
Entry
  |
  +--> Block A (real)
  |     |
  |     +--> Block B (real)
  |     |
  |     +--> Dead Block 1 (unreachable)
  |     |     |
  |     |     +--> Dead Block 2
  |     |
  |     +--> Dead Block 3 (unreachable)
  |
  +--> Dead Block 4 (unreachable)
  |
  +--> Dead Block 5 (unreachable)
  |
  v
Return
```

## Detection Method

### Symbolic Execution Approach

Dead code is detected using the same method as fake blocks: if a block is never reached during symbolic execution from the function entry point, it is dead code.

```python
# Start symbolic execution from entry
state = proj.factory.blank_state(addr=func_entry)
simgr = proj.factory.simgr(state)

reachable_blocks = set()

# Explore all possible paths
while simgr.active:
    simgr.step()
    for s in simgr.active:
        reachable_blocks.add(s.addr)

# Dead code = all blocks not in reachable_blocks
all_blocks = get_all_blocks_in_function()
dead_blocks = all_blocks - reachable_blocks
```

### Key Principle

If there is no execution path from the function entry point to a block, that block is dead code.

## Results

### Dead Code Statistics

Dead code blocks are included in the fake block count:

| Function | Total Blocks | Real Blocks | Dead/Fake Blocks | Dead % |
|----------|-------------|------------|------------------|--------|
| Encryption Helper 1 | 570 | 15 | 555 | 97% |
| Encryption Helper 2 | 547 | 47 | 500 | 91% |
| Encryption Helper 3 | 552 | 22 | 530 | 96% |

### Characteristics

- **Unreachable**: No path from entry point
- **No Side Effects**: Removing dead code does not affect function behavior
- **High Percentage**: 91-97% of blocks are dead code in obfuscated functions
- **Mixed with Fake Blocks**: Dead code and BCF fake blocks overlap significantly

## Deobfuscation Approach

### Same as BCF Removal

Since dead code overlaps with fake blocks, the same deobfuscation approach is used:

### Step 1: Identification

Use angr symbolic execution to identify unreachable blocks:

```python
results = analyze_function(proj, func_addr, func_name)
dead_blocks = results['fake_blocks']  # Includes dead code
```

### Step 2: Validation

Verify blocks are truly unreachable:

```python
for block in dead_blocks:
    if not is_reachable_from_entry(block):
        confirm_dead_code(block)
```

### Step 3: Removal

NOP out dead code blocks:

```python
for dead_addr in dead_blocks:
    block_size = get_block_size(dead_addr)
    nop_block(dead_addr, block_size)
```

## Tools and Scripts

### Analysis Scripts

1. **improved_angr_analyzer.py**: Identifies unreachable blocks via symbolic execution
   - Same script used for BCF analysis
   - Dead code detected as part of fake block identification

2. **calculate_base_address.py**: Required for correct address mapping

### Patching Scripts

1. **nop_fake_blocks_idalib.py**: Removes dead code along with fake blocks
   - NOPs out all unreachable blocks
   - Same script used for BCF deobfuscation

## Impact

### Before Deobfuscation

- 500-570 basic blocks per function
- 91-97% are dead code
- Control flow graph is extremely complex
- Analysis tools waste time on unreachable code
- Function logic is hidden

### After Deobfuscation

- 15-47 basic blocks per function
- Only executable code remains
- Control flow is clear
- Analysis is focused on real code
- Function logic is visible

## ASCII Diagram: Dead Code Structure

```
                    [Function Entry]
                         |
        +----------------+----------------+
        |                |                |
   [Real Block A]   [Dead Block 1]   [Dead Block 2]
        |            (unreachable)    (unreachable)
        |                |                |
        |            [Dead Block 3]   [Dead Block 4]
        |            (unreachable)    (unreachable)
        |
        v
   [Real Block B]
        |
        +----------------+----------------+
        |                |                |
   [Real Block C]   [Dead Block 5]   [Dead Block 6]
        |            (unreachable)    (unreachable)
        |
        v
      [Return]

Legend:
[Real Block] = Reachable and executed
[Dead Block] = Unreachable, never executed
```

## Key Insights

1. **Overlap with BCF**: Dead code and fake blocks are often the same
2. **Symbolic Execution**: Only reliable way to prove unreachability
3. **High Percentage**: 90%+ dead code is common in obfuscated functions
4. **Safe Removal**: Dead code can be safely removed (no side effects)
5. **Analysis Efficiency**: Removing dead code dramatically improves analysis

## Success Metrics

- Dead code identification: 90%+ accuracy
- Total dead code removed: Included in 2,912 fake blocks
- Analysis improvement: 54.1% average complexity reduction
- Functions cleaned: 7 functions successfully processed

## Relationship to Other Techniques

Dead code is closely related to:

1. **Bogus Control Flow**: Many fake blocks are also dead code
2. **Control Flow Flattening**: Dead code added to flattened structure
3. **Opaque Predicates**: Some dead code paths are guarded by opaque predicates

The same deobfuscation approach (symbolic execution + NOP patching) handles all of these together, making the analysis more efficient.

## Distinction: Dead Code vs Fake Blocks

While they overlap significantly:

- **Dead Code**: Code that cannot be reached (unreachability)
- **Fake Blocks**: Blocks added by obfuscation (intentional confusion)

In practice, most fake blocks added by BCF are also dead code, but the concepts are slightly different:
- A block can be fake (added by obfuscation) but still reachable (via opaque predicates)
- A block can be dead code (unreachable) but not intentionally fake (legacy code)

In this binary, the overlap is nearly 100%: fake blocks are dead code.

