# Control Flow Flattening (CFF/FLA)

## Overview

Control Flow Flattening transforms the natural control flow of a function into a state machine with a central dispatcher block. This is one of the most effective obfuscation techniques implemented in OLLVM.

## How It Works

```
+---------------------------------------------------------------+
|                    ORIGINAL CONTROL FLOW                       |
+---------------------------------------------------------------+
|                                                                |
|   Entry --> Block A --> [condition] --> Block B --> Exit       |
|                              |                                 |
|                              +--> Block C --> Block D --> Exit |
|                                                                |
+---------------------------------------------------------------+

                            |
                            | CFF Applied
                            v

+---------------------------------------------------------------+
|                    FLATTENED CONTROL FLOW                      |
+---------------------------------------------------------------+
|                                                                |
|   Entry --> Init state=1 --> Dispatcher                        |
|                                  |                             |
|             +--------------------+--------------------+        |
|             |         |          |          |         |        |
|             v         v          v          v         v        |
|         state=1   state=2    state=3    state=4   state=5      |
|         Block A   Block B    Block C    Block D    Exit        |
|             |         |          |          |                  |
|             v         v          v          v                  |
|         set state  set state  set state  set state             |
|             |         |          |          |                  |
|             +--------------------+--------------------+        |
|                                  |                             |
|                                  v                             |
|                             Dispatcher                         |
|                                                                |
+---------------------------------------------------------------+
```

## Detection Patterns

### Dispatcher Identification

The dispatcher block has significantly more predecessors than normal blocks:

```
Normal block: 1-3 predecessors
Dispatcher block: 10-50+ predecessors
```

### State Variable

Look for state variable patterns:

**x86/x64:**
```asm
mov dword ptr [rbp-0x10], 1    ; Initialize state
...
mov dword ptr [rbp-0x10], 2    ; Update state
jmp dispatcher                  ; Jump back to dispatcher
```

**ARM64:**
```asm
mov w9, #1                     ; Initialize state
str w9, [sp, #0x10]            ; Store state
...
mov w9, #2                     ; Update state
str w9, [sp, #0x10]
b dispatcher                   ; Jump back
```

### Jump Table

**x86/x64:**
```asm
mov eax, [state_var]
lea rcx, [jump_table]
jmp qword ptr [rcx+rax*8]
```

**ARM64:**
```asm
ldr w9, [sp, #state_offset]
adr x10, jump_table
ldr x11, [x10, w9, lsl #3]
br x11
```

## Detection Script Usage

### IDA Pro

```python
exec(open('obssequence/detection/ida/detect_cff.py').read())
```

### angr

```bash
python obssequence/detection/angr/symbolic_analyzer.py binary.so
```

## Deobfuscation Strategy

1. **Identify Dispatcher**: Find block with most predecessors
2. **Symbolic Execution**: Find reachable (real) blocks
3. **State Transition Analysis**: Build state transition graph
4. **Patch Jumps**: Replace dispatcher jumps with direct jumps
5. **Remove Fake Blocks**: NOP unreachable blocks

## Tools

- **D-810**: IDA Pro plugin with CFF support
- **ollvm-unflattener**: Miasm-based tool
- **angr**: Symbolic execution for analysis
- **Custom scripts**: See `scripts/` directory

## References

- OLLVM Knowledge Base: `.cursor/my-knowledge/obfuscation/OLLVM/02_TECHNIQUES/CONTROL_FLOW_FLATTENING.md`
- Research papers on control flow deobfuscation


