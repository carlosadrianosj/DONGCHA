# Opaque Predicates

## Overview

Opaque predicates are conditional statements that always evaluate to the same value (true or false) at runtime but are difficult for static analysis tools to determine. They are used to add fake control flow paths.

## How It Works

```
+---------------------------------------------------------------+
|                    OPAQUE PREDICATE PATTERN                    |
+---------------------------------------------------------------+
|                                                                |
|   // Original code                                             |
|   real_code();                                                 |
|                                                                |
|   // After obfuscation                                         |
|   int x = .bss_var;  // Uninitialized (but constant at runtime)|
|   if ((x * x + x) % 2 == 0) {  // Always true for integers    |
|       real_code();             // Real path                    |
|   } else {                                                     |
|       fake_code();             // Never executed               |
|   }                                                            |
|                                                                |
+---------------------------------------------------------------+
```

## Detection Patterns

### .bss Variable Comparisons

Look for comparisons involving .bss segment variables:

**x86/x64:**
```asm
mov eax, [.bss:var]
cmp eax, 10
jge fake_path        ; Opaque predicate
; real path
```

**ARM64:**
```asm
ldr w0, [.bss:var]
cmp w0, #10
bge fake_path        ; Opaque predicate
; real path
```

### Mathematical Identities

Common patterns that always evaluate to the same value:

```
(x * x + x) % 2 == 0    ; Always true for integers
(x + y) * (x + y) >= 0  ; Always true (squared values)
x ^ x == 0              ; Always true
```

## Detection Script Usage

### IDA Pro

```python
exec(open('obssequence/detection/ida/detect_all.py').read())
```

Check for functions with many .bss references in comparisons.

## Deobfuscation Strategy

### Method 1: Patch .bss Variables

Set all .bss variables to a known constant value (2 works for most OLLVM patterns):

```python
# In IDA Python
exec(open('obssequence/deobfuscation/ida/patch_opaque.py').read())
```

### Method 2: Symbolic Execution

Use angr to prove which branches are always taken:

```python
# Proves which paths are feasible
state = proj.factory.blank_state(addr=func_addr)
simgr = proj.factory.simgr(state)
# ... symbolic execution
```

### Method 3: Pattern Matching

Replace known opaque predicate patterns with constants:

```python
# Replace: cmp eax, [.bss_var]
# With: cmp eax, 2 (constant)
```

## Tools

- **IDA Pro**: patch_opaque.py script
- **D-810**: Has opaque predicate detection
- **angr**: Prove branch feasibility

## Example: Patching in IDA

```python
import ida_segment
import ida_bytes

# Patch .bss to constants
seg = ida_segment.get_segm_by_name('.bss')
for ea in range(seg.start_ea, seg.end_ea, 4):
    ida_bytes.patch_dword(ea, 2)

# Set read-only to trigger constant propagation
seg.perm = 0b100  # R--
ida_segment.update_segm(seg)
```

## References

- OLLVM Knowledge Base: `.cursor/my-knowledge/obfuscation/OLLVM/02_TECHNIQUES/BOGUS_CONTROL_FLOW.md`
- Research papers on opaque predicate analysis


