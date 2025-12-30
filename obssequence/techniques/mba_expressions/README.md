# Mixed Boolean-Arithmetic (MBA) Expressions

## Overview

MBA (Mixed Boolean-Arithmetic) expressions combine bitwise and arithmetic operations to obfuscate simple computations. They make code harder to understand by replacing simple operations with complex but semantically equivalent expressions.

## How It Works

```
+---------------------------------------------------------------+
|                    MBA OBFUSCATION EXAMPLE                     |
+---------------------------------------------------------------+
|                                                                |
|   Original:                                                    |
|       x + y                                                    |
|                                                                |
|   After MBA:                                                   |
|       (x ^ y) + 2*(x & y)                                      |
|                                                                |
|   Both are mathematically equivalent!                          |
|                                                                |
+---------------------------------------------------------------+

+---------------------------------------------------------------+
|                    COMMON MBA IDENTITIES                       |
+---------------------------------------------------------------+
|                                                                |
|   x + y = (x ^ y) + 2*(x & y)                                 |
|   x - y = (x ^ ~y) + 2*(x & ~y) + 1                           |
|   x * 2 = x << 1                                              |
|   -x = ~x + 1                                                 |
|   x & y = (x + y - (x | y))                                   |
|   x | y = x + y - (x & y)                                     |
|   x ^ y = (x | y) - (x & y)                                   |
|                                                                |
+---------------------------------------------------------------+
```

## Detection Patterns

### High Bitwise Density

MBA-obfuscated functions have high ratio of bitwise operations:

```
Normal function: 5-10% bitwise operations
MBA-obfuscated: 25-50%+ bitwise operations
```

### Operation Sequences

Look for alternating bitwise and arithmetic:

```asm
; MBA pattern
xor eax, ebx
mov ecx, eax
and eax, ebx
shl eax, 1
add eax, ecx
```

### Complex Expression Chains

Long chains of operations for simple results.

## Detection Script Usage

### IDA Pro

```python
exec(open('obssequence/detection/ida/detect_mba.py').read())
```

Detects functions with high bitwise density.

### angr/Radare2

```bash
python obssequence/detection/radare2/detect_all.py binary.so
python obssequence/detection/angr/symbolic_analyzer.py binary.so
```

## Deobfuscation Strategy

### Use GAMBA++

GAMBA++ is a specialized tool for MBA simplification:

```python
from GAMBAplusplus.gamba import GeneralSimplifier

simplifier = GeneralSimplifier(32)  # 32-bit
result = simplifier.simplify("(x ^ y) + 2*(x & y)")
# Result: x + y
```

### Integration with Assembly

For assembly analysis:

```python
# Extract MBA expression from assembly
# Simplify with GAMBA++
# Replace in binary
```

## Assembly Examples

### x86/x64

```asm
; MBA obfuscated: x + y
mov eax, [x]
mov ecx, [y]
mov edx, eax
xor edx, ecx      ; edx = x ^ y
and eax, ecx      ; eax = x & y
shl eax, 1        ; eax = 2*(x & y)
add eax, edx      ; result = (x^y) + 2*(x&y) = x+y
```

### ARM64

```asm
; MBA obfuscated: x + y
ldr w0, [x]
ldr w1, [y]
eor w2, w0, w1    ; w2 = x ^ y
and w3, w0, w1    ; w3 = x & y
lsl w3, w3, #1    ; w3 = 2*(x & y)
add w0, w2, w3    ; result = x + y
```

## Tools

### GAMBA++

Primary tool for MBA simplification. See `../GAMBAplusplus/`

Features:
- Linear MBA simplification
- Polynomial MBA simplification
- Assembly interpretation
- x86/x64 and ARM support

### D-810

IDA Pro plugin with MBA simplification support.

### Z3 Solver

Can prove expression equivalence:

```python
from z3 import *

x = BitVec('x', 32)
y = BitVec('y', 32)

original = x + y
obfuscated = (x ^ y) + 2*(x & y)

solver = Solver()
solver.add(original != obfuscated)
print(solver.check())  # unsat = expressions are equivalent
```

## Workflow

1. **Detect** MBA-heavy functions
2. **Extract** expressions from assembly
3. **Simplify** with GAMBA++
4. **Verify** with Z3
5. **Patch** binary (optional)

## Statistics

From real analysis:
- MBA typically combined with other techniques
- Bitwise density threshold: 25-30%
- Functions with >30% bitwise ops likely MBA-obfuscated

## References

- GAMBA++: `../GAMBAplusplus/`
- OLLVM Knowledge Base: `.cursor/my-knowledge/obfuscation/OLLVM/02_TECHNIQUES/MBA_EXPRESSIONS.md`
- Original GAMBA paper and slides


