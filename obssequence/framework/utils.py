#!/usr/bin/env python3
"""
Utility functions for obfuscation analysis
"""

import re
import json
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple, Any


def hex_to_int(value: str) -> int:
    """Convert hex string to integer"""
    if isinstance(value, int):
        return value
    if value.startswith('0x'):
        return int(value, 16)
    return int(value)


def int_to_hex(value: int) -> str:
    """Convert integer to hex string"""
    return f"0x{value:X}"


def format_address(addr: int, bits: int = 64) -> str:
    """Format address with proper width"""
    if bits == 64:
        return f"0x{addr:016X}"
    return f"0x{addr:08X}"


def calculate_block_density(instructions: List[str], pattern_type: str) -> float:
    """Calculate density of specific instruction patterns"""
    if not instructions:
        return 0.0
    
    patterns = {
        'bitwise': [r'\b(xor|and|or|not|shl|shr|sar|rol|ror)\b'],
        'arithmetic': [r'\b(add|sub|mul|div|imul|idiv)\b'],
        'comparison': [r'\b(cmp|test)\b'],
        'jump': [r'\b(jmp|je|jne|jz|jnz|jg|jl|jge|jle|ja|jb|jae|jbe)\b'],
    }
    
    if pattern_type not in patterns:
        return 0.0
    
    count = 0
    for insn in instructions:
        for pattern in patterns[pattern_type]:
            if re.search(pattern, insn, re.IGNORECASE):
                count += 1
                break
    
    return count / len(instructions)


def find_bss_references(instructions: List[str]) -> List[Tuple[int, str]]:
    """Find references to .bss segment"""
    bss_refs = []
    bss_pattern = r'\[.*\.bss.*\]|\[.*bss.*\]'
    
    for idx, insn in enumerate(instructions):
        if re.search(bss_pattern, insn, re.IGNORECASE):
            bss_refs.append((idx, insn))
    
    return bss_refs


def count_predecessors(cfg_edges: List[Tuple[int, int]], block_addr: int) -> int:
    """Count predecessors of a basic block"""
    return sum(1 for src, dst in cfg_edges if dst == block_addr)


def count_successors(cfg_edges: List[Tuple[int, int]], block_addr: int) -> int:
    """Count successors of a basic block"""
    return sum(1 for src, dst in cfg_edges if src == block_addr)


def find_dispatcher_candidates(cfg_edges: List[Tuple[int, int]], threshold: int = 10) -> List[int]:
    """Find potential dispatcher blocks based on predecessor count"""
    block_preds = {}
    for src, dst in cfg_edges:
        block_preds[dst] = block_preds.get(dst, 0) + 1
    
    return [addr for addr, count in block_preds.items() if count >= threshold]


def is_unreachable(block_addr: int, entry_addr: int, cfg_edges: List[Tuple[int, int]]) -> bool:
    """Check if block is unreachable from entry"""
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


def extract_state_updates(instructions: List[str], arch: str = 'x64') -> List[Tuple[int, int]]:
    """Extract state variable updates (index, value)"""
    updates = []
    
    if arch in ['x86', 'x64']:
        pattern = r'mov\s+(?:dword\s+ptr\s+)?\[.*\],\s*(\d+)'
    else:  # ARM
        pattern = r'mov\s+w\d+,\s*#(\d+)'
    
    for idx, insn in enumerate(instructions):
        match = re.search(pattern, insn, re.IGNORECASE)
        if match:
            try:
                value = int(match.group(1))
                updates.append((idx, value))
            except ValueError:
                pass
    
    return updates


def detect_jump_table(instructions: List[str], arch: str = 'x64') -> Optional[Dict]:
    """Detect jump table patterns"""
    if arch in ['x86', 'x64']:
        patterns = [
            r'jmp\s+(?:qword|dword)\s+ptr\s+\[(.*)\+(.*)\*(\d+)\]',
            r'lea\s+(\w+),\s*\[.*\].*jmp\s+\[\1\+.*\]',
        ]
    else:  # ARM
        patterns = [
            r'ldr\s+(?:x|w)\d+,\s*\[(.*),\s*(.*),\s*(?:lsl|LSL)\s*#(\d+)\]',
            r'br\s+x\d+',
        ]
    
    for idx, insn in enumerate(instructions):
        for pattern in patterns:
            match = re.search(pattern, insn, re.IGNORECASE)
            if match:
                return {
                    'index': idx,
                    'instruction': insn,
                    'pattern': pattern,
                }
    
    return None


def save_json(data: Any, filepath: str) -> None:
    """Save data to JSON file"""
    path = Path(filepath)
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, 'w') as f:
        json.dump(data, f, indent=2, default=str)


def load_json(filepath: str) -> Any:
    """Load data from JSON file"""
    with open(filepath, 'r') as f:
        return json.load(f)


def merge_results(results: List[Dict]) -> Dict:
    """Merge multiple analysis results"""
    merged = {
        'functions_analyzed': 0,
        'cff_detected': [],
        'bcf_detected': [],
        'opaque_detected': [],
        'deadcode_detected': [],
        'mba_detected': [],
        'summary': {},
    }
    
    for result in results:
        merged['functions_analyzed'] += result.get('functions_analyzed', 0)
        merged['cff_detected'].extend(result.get('cff_detected', []))
        merged['bcf_detected'].extend(result.get('bcf_detected', []))
        merged['opaque_detected'].extend(result.get('opaque_detected', []))
        merged['deadcode_detected'].extend(result.get('deadcode_detected', []))
        merged['mba_detected'].extend(result.get('mba_detected', []))
    
    merged['summary'] = {
        'total_functions': merged['functions_analyzed'],
        'cff_count': len(merged['cff_detected']),
        'bcf_count': len(merged['bcf_detected']),
        'opaque_count': len(merged['opaque_detected']),
        'deadcode_count': len(merged['deadcode_detected']),
        'mba_count': len(merged['mba_detected']),
    }
    
    return merged


