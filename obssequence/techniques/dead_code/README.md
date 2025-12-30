# Dead Code Analysis

## Overview

Dead code (junk code) refers to code that is never executed at runtime. In obfuscated binaries, dead code is intentionally added to increase complexity and confuse static analysis.

## Relationship with BCF

Dead code overlaps significantly with Bogus Control Flow:
- BCF fake blocks are a type of dead code
- Dead code can also exist independently
- Both are detected via reachability analysis

```
+---------------------------------------------------------------+
|                    DEAD CODE CLASSIFICATION                    |
+---------------------------------------------------------------+
|                                                                |
|   Dead Code                                                    |
|   +----------------------------------------------------------+ |
|   |                                                          | |
|   |   BCF Fake Blocks (opaque predicate protected)           | |
|   |   +----------------------------------------------------+ | |
|   |   | Block protected by always-false condition          | | |
|   |   | Never reached from function entry                  | | |
|   |   +----------------------------------------------------+ | |
|   |                                                          | |
|   |   Unreachable Code (no path from entry)                  | |
|   |   +----------------------------------------------------+ | |
|   |   | Code with no incoming edges                        | | |
|   |   | Code after unconditional jumps                     | | |
|   |   +----------------------------------------------------+ | |
|   |                                                          | |
|   |   Junk Instructions (semantic NOPs)                      | |
|   |   +----------------------------------------------------+ | |
|   |   | Instructions with no effect                        | | |
|   |   | Overwritten computations                           | | |
|   |   +----------------------------------------------------+ | |
|   |                                                          | |
|   +----------------------------------------------------------+ |
|                                                                |
+---------------------------------------------------------------+
```

## Detection Method

### Primary: Symbolic Execution

The same method used for BCF detection:

```python
# Symbolic execution from function entry
# Blocks never visited = dead code
```

### Secondary: Static Reachability

Build CFG and check path existence:

```python
def is_unreachable(block_addr, entry_addr, cfg_edges):
    reachable = set()
    worklist = [entry_addr]
    
    while worklist:
        current = worklist.pop()
        if current in reachable:
            continue
        reachable.add(current)
        
        for src, dst in cfg_edges:
            if src == current and dst not in reachable:
                worklist.append(dst)
    
    return block_addr not in reachable
```

## Detection Script Usage

Dead code detection uses the same tools as BCF:

```bash
# angr (recommended)
python obssequence/detection/angr/symbolic_analyzer.py binary.so
```

Results are combined with BCF detection.

## Deobfuscation Strategy

### Step 1: Identify Dead Blocks

Use symbolic execution results from BCF analysis.

### Step 2: NOP or Remove

```python
# Option A: NOP (safe, preserves addresses)
for ea in range(block_start, block_end):
    ida_bytes.patch_byte(ea, 0x90)

# Option B: Remove (may break references)
# Generally not recommended
```

### Step 3: Simplify CFG

After NOPing dead code:
1. IDA can re-analyze
2. Function reconstruction may improve
3. Decompiler output cleaner

## Junk Instruction Patterns

### Semantic NOPs (x86/x64)

```asm
; These instructions have no effect
mov eax, eax        ; Self-move
xchg eax, eax       ; NOP alias
lea eax, [eax]      ; Load same address
add eax, 0          ; Add zero
sub eax, 0          ; Subtract zero
xor eax, 0          ; XOR with zero
```

### Overwritten Results

```asm
; Result is never used
mov eax, 12345
mov eax, 67890      ; Overwrites previous
```

### ARM Equivalent

```asm
; ARM semantic NOPs
mov r0, r0          ; Self-move
add r0, r0, #0      ; Add zero
eor r0, r0, #0      ; XOR with zero
```

## Statistics

From real analysis, dead code comprises:
- 91-97% of total blocks in heavily obfuscated functions
- Primarily from BCF fake blocks
- Some additional junk from instruction substitution

## Tools

- **angr**: Primary tool for dead code detection
- **IDA scripts**: NOP dead blocks
- **D-810**: Can identify some dead code patterns

## References

- Same techniques as BCF
- See `bogus_control_flow/README.md`


