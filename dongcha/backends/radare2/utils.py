#!/usr/bin/env python3
"""
Radare2 backend utilities

Helper functions for Radare2 backend operations.
"""

from typing import List, Dict, Optional


def get_function_by_name(r2, name: str) -> Optional[Dict]:
    """Get function JSON by name"""
    try:
        funcs = r2.cmdj('aflj')
        if funcs:
            for func in funcs:
                if func.get('name') == name:
                    return func
    except Exception:
        pass
    return None


def get_block_by_address(r2, addr: int) -> Optional[Dict]:
    """Get basic block JSON by address"""
    try:
        blocks = r2.cmdj(f'afbj @ {addr}')
        if blocks:
            for block in blocks:
                if block.get('addr') == addr:
                    return block
    except Exception:
        pass
    return None


def get_disassembly(r2, addr: int, size: int) -> str:
    """Get disassembly for address range"""
    try:
        return r2.cmd(f'pd {size} @ {addr}')
    except Exception:
        return ""


def calculate_entropy(data: bytes) -> float:
    """Calculate Shannon entropy of data"""
    if not data:
        return 0.0
    
    import math
    entropy = 0
    for x in range(256):
        p_x = float(data.count(bytes([x]))) / len(data)
        if p_x > 0:
            entropy += - p_x * math.log2(p_x)
    return entropy

