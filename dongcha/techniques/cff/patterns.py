#!/usr/bin/env python3
"""
CFF Detection Patterns

Patterns and heuristics for detecting Control Flow Flattening.
"""

# State variable update patterns
STATE_UPDATE_PATTERNS = {
    'x86': [
        r'mov\s+\[rbp[+-]\w+\],\s*\d+',
        r'mov\s+dword\s+ptr\s+\[.*\],\s*\d+',
    ],
    'x64': [
        r'mov\s+\[rbp[+-]\w+\],\s*\d+',
        r'mov\s+qword\s+ptr\s+\[.*\],\s*\d+',
    ],
    'arm': [
        r'str\s+w\d+,\s*\[sp,\s*#\d+\]',
        r'mov\s+w\d+,\s*#\d+',
    ],
}

# Dispatcher jump patterns
DISPATCHER_PATTERNS = {
    'x86': [
        r'jmp\s+dword\s+ptr\s+\[.*\+.*\*4\]',
    ],
    'x64': [
        r'jmp\s+qword\s+ptr\s+\[.*\+.*\*8\]',
    ],
    'arm': [
        r'br\s+x\d+',
        r'ldr\s+x\d+,\s*\[.*\]',
    ],
}

