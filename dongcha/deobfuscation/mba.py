"""
MBA (Mixed Boolean-Arithmetic) simplification helpers.

This module provides functions for:
- Extracting MBA expressions from assembly
- Simplifying expressions using GAMBA++
- Patching simplified code back into binary

MBA obfuscation replaces simple expressions with complex equivalents:
    x + y  ->  (x ^ y) + 2 * (x & y)
    x - y  ->  (x ^ y) - 2 * (~x & y)
    
The deobfuscation process:
1. Identify MBA patterns (sequences of XOR, AND, OR, shifts)
2. Extract mathematical expression
3. Simplify using GAMBA++ or algebraic rules
4. Patch binary with simplified code

Requires IDA Python modules and optionally GAMBA++ for advanced simplification.
"""

from typing import List, Optional, Dict, Tuple
from dataclasses import dataclass
import sys
from pathlib import Path

try:
    import idc
    import idautils
    import ida_funcs
    import ida_bytes
    import ida_auto
    IDA_AVAILABLE = True
    BADADDR = idc.BADADDR
except ImportError:
    IDA_AVAILABLE = False
    BADADDR = 0xFFFFFFFFFFFFFFFF

# Try to import GAMBA++
GAMBA_AVAILABLE = False
try:
    # Try common GAMBA++ locations
    gamba_paths = [
        Path(__file__).parent.parent.parent.parent / "GAMBAplusplus",
        Path.home() / "GAMBAplusplus",
    ]
    for gamba_path in gamba_paths:
        if gamba_path.exists():
            sys.path.insert(0, str(gamba_path))
            break
    
    from gamba.simplify_general import GeneralSimplifier
    GAMBA_AVAILABLE = True
except ImportError:
    pass

from dongcha.deobfuscation.patching import nop_instruction


@dataclass
class MBABlock:
    """Information about an MBA expression block."""
    start_addr: int
    end_addr: int
    instructions: List[int]
    expression: str
    simplified: Optional[str] = None


# Common MBA patterns and their simplified forms
MBA_PATTERNS = {
    "(x ^ y) + 2 * (x & y)": "x + y",
    "((x ^ y) + 2 * (x & y))": "x + y",
    "(x ^ y) - 2 * (~x & y)": "x - y",
    "(x | y) - (x & y)": "x ^ y",
    "(x & y) + (x | y)": "x + y",
    "(x ^ y) + (x & y) * 2": "x + y",
    "2 * (x & y) + (x ^ y)": "x + y",
    "(~x | y) + x + 1": "y",
    "(x | ~y) + y + 1": "x",
}


def extract_mba_expression(func_addr: int) -> str:
    """
    Extract MBA expression from function assembly.
    
    Analyzes instruction sequence to build mathematical expression.
    
    Args:
        func_addr: Function address
        
    Returns:
        String representation of MBA expression.
        
    Example:
        expr = extract_mba_expression(0x401000)
        print(f"MBA expression: {expr}")
        # Output: "(x ^ y) + 2 * (x & y)"
    """
    if not IDA_AVAILABLE:
        raise RuntimeError("IDA Python modules not available")
    
    func = ida_funcs.get_func(func_addr)
    if not func:
        return ""
    
    # Track operations
    operations = []
    
    for head in idautils.FuncItems(func_addr):
        mnem = idc.print_insn_mnem(head)
        if not mnem:
            continue
        
        mnem_upper = mnem.upper()
        
        # Record relevant operations
        if mnem_upper in ['EOR', 'XOR']:
            operations.append('^')
        elif mnem_upper == 'AND':
            operations.append('&')
        elif mnem_upper in ['ORR', 'OR']:
            operations.append('|')
        elif mnem_upper == 'ADD':
            operations.append('+')
        elif mnem_upper == 'SUB':
            operations.append('-')
        elif mnem_upper in ['LSL', 'SHL']:
            # Shift left by 1 = multiply by 2
            operations.append('* 2')
        elif mnem_upper == 'MUL':
            operations.append('*')
        elif mnem_upper == 'MVN':
            operations.append('~')
    
    # Try to reconstruct expression
    if '^' in operations and '&' in operations and '+ * 2' in ' '.join(operations):
        return "(x ^ y) + 2 * (x & y)"
    elif '^' in operations and '&' in operations:
        return "(x ^ y) + (x & y)"
    
    return ' '.join(operations)


def simplify_mba(expression: str, bitwidth: int = 32) -> str:
    """
    Simplify MBA expression using GAMBA++ or known patterns.
    
    Args:
        expression: MBA expression string
        bitwidth: Bit width for simplification (32 or 64)
        
    Returns:
        Simplified expression string.
        
    Example:
        simplified = simplify_mba("(x ^ y) + 2 * (x & y)")
        print(simplified)  # "x + y"
    """
    # First check known patterns
    normalized = expression.replace(" ", "").lower()
    for pattern, simplified in MBA_PATTERNS.items():
        if pattern.replace(" ", "").lower() == normalized:
            return simplified
    
    # Try GAMBA++ if available
    if GAMBA_AVAILABLE:
        try:
            simplifier = GeneralSimplifier(bitwidth, False, None)
            result = simplifier.simplify(expression)
            if result:
                return result
        except Exception as e:
            print(f"[!] GAMBA++ simplification failed: {e}")
    
    # Fallback: return original
    return expression


def find_mba_instructions(func_addr: int) -> List[int]:
    """
    Find instruction addresses that are part of MBA expressions.
    
    MBA patterns typically include:
    - XOR (EOR) operations
    - AND operations
    - Shifts (LSL)
    - ADD operations combining results
    
    Args:
        func_addr: Function address
        
    Returns:
        List of instruction addresses in MBA sequences.
        
    Example:
        mba_insns = find_mba_instructions(0x401000)
        print(f"Found {len(mba_insns)} MBA instructions")
    """
    if not IDA_AVAILABLE:
        raise RuntimeError("IDA Python modules not available")
    
    func = ida_funcs.get_func(func_addr)
    if not func:
        return []
    
    mba_mnemonics = {'EOR', 'XOR', 'AND', 'ORR', 'OR', 'LSL', 'LSR', 
                    'SHL', 'SHR', 'MVN', 'NOT'}
    
    instructions = []
    in_mba_sequence = False
    sequence_start = None
    
    for head in idautils.FuncItems(func_addr):
        mnem = idc.print_insn_mnem(head)
        if not mnem:
            continue
        
        mnem_upper = mnem.upper()
        
        if mnem_upper in mba_mnemonics:
            if not in_mba_sequence:
                in_mba_sequence = True
                sequence_start = head
            instructions.append(head)
        elif in_mba_sequence:
            # Check if this is part of MBA (ADD combining results)
            if mnem_upper == 'ADD':
                instructions.append(head)
            else:
                in_mba_sequence = False
    
    return instructions


def patch_mba_with_simplified(
    func_addr: int,
    simplified_expr: str,
    arch: str = "arm64"
) -> bool:
    """
    Patch MBA function with simplified expression.
    
    Replaces complex MBA instructions with simplified equivalent.
    For "x + y", generates ADD instruction.
    
    Args:
        func_addr: Function address
        simplified_expr: Simplified expression (e.g., "x + y")
        arch: Target architecture
        
    Returns:
        True if patching succeeded.
        
    Example:
        expr = extract_mba_expression(0x401000)
        simplified = simplify_mba(expr)
        if simplified != expr:
            patch_mba_with_simplified(0x401000, simplified)
    """
    if not IDA_AVAILABLE:
        raise RuntimeError("IDA Python modules not available")
    
    func = ida_funcs.get_func(func_addr)
    if not func:
        return False
    
    # Find MBA instructions
    mba_insns = find_mba_instructions(func_addr)
    if not mba_insns:
        return False
    
    print(f"[*] Found {len(mba_insns)} MBA instructions to patch")
    
    # Determine simplified operation
    simplified_lower = simplified_expr.lower().replace(" ", "")
    
    patched = 0
    
    if arch.lower() == "arm64":
        if simplified_lower in ["x+y", "a+b"]:
            # ADD W0, W0, W1 (or equivalent)
            # NOP all MBA instructions except first
            # Patch first with ADD
            
            first_mba = mba_insns[0]
            
            # NOP subsequent MBA instructions
            for insn in mba_insns[1:]:
                if nop_instruction(insn, arch):
                    patched += 1
            
            # Patch first instruction with ADD W0, W0, W1
            # ADD (shifted register): 0x0b000000 | Rm | shift | Rn | Rd
            # ADD W0, W0, W1: 0x0b010000
            add_opcode = 0x0b000000 | (1 << 16) | (0 << 5) | 0  # ADD W0, W0, W1
            ida_bytes.patch_bytes(first_mba, add_opcode.to_bytes(4, 'little'))
            patched += 1
            
        elif simplified_lower in ["x-y", "a-b"]:
            # SUB W0, W0, W1
            first_mba = mba_insns[0]
            
            for insn in mba_insns[1:]:
                if nop_instruction(insn, arch):
                    patched += 1
            
            # SUB W0, W0, W1: 0x4b010000
            sub_opcode = 0x4b000000 | (1 << 16) | (0 << 5) | 0
            ida_bytes.patch_bytes(first_mba, sub_opcode.to_bytes(4, 'little'))
            patched += 1
            
        elif simplified_lower in ["x^y", "a^b"]:
            # EOR W0, W0, W1
            first_mba = mba_insns[0]
            
            for insn in mba_insns[1:]:
                if nop_instruction(insn, arch):
                    patched += 1
            
            # EOR W0, W0, W1: 0x4a010000
            eor_opcode = 0x4a000000 | (1 << 16) | (0 << 5) | 0
            ida_bytes.patch_bytes(first_mba, eor_opcode.to_bytes(4, 'little'))
            patched += 1
        else:
            # Unknown simplification, just NOP MBA instructions
            for insn in mba_insns:
                if nop_instruction(insn, arch):
                    patched += 1
    
    elif arch.lower() in ["x86", "x64"]:
        # x86/x64 patching
        if simplified_lower in ["x+y", "a+b"]:
            # ADD EAX, ECX (or similar)
            first_mba = mba_insns[0]
            
            for insn in mba_insns[1:]:
                if nop_instruction(insn, arch):
                    patched += 1
            
            # ADD EAX, ECX: 01 C8
            ida_bytes.patch_bytes(first_mba, b'\x01\xc8')
            patched += 1
    
    if patched > 0:
        ida_auto.auto_wait()
        print(f"[+] Patched {patched} instructions")
    
    return patched > 0


def detect_mba_functions(binary_threshold: float = 0.3) -> List[int]:
    """
    Detect functions likely containing MBA obfuscation.
    
    Functions with high ratio of boolean operations (XOR, AND, OR)
    to total instructions are likely MBA-obfuscated.
    
    Args:
        binary_threshold: Minimum ratio of boolean ops to flag as MBA
        
    Returns:
        List of function addresses likely containing MBA.
        
    Example:
        mba_funcs = detect_mba_functions(0.3)
        for func in mba_funcs:
            print(f"MBA candidate: {hex(func)}")
    """
    if not IDA_AVAILABLE:
        raise RuntimeError("IDA Python modules not available")
    
    mba_candidates = []
    boolean_ops = {'EOR', 'XOR', 'AND', 'ORR', 'OR', 'NOT', 'MVN'}
    
    for func_addr in idautils.Functions():
        total_insns = 0
        boolean_insns = 0
        
        for head in idautils.FuncItems(func_addr):
            mnem = idc.print_insn_mnem(head)
            if mnem:
                total_insns += 1
                if mnem.upper() in boolean_ops:
                    boolean_insns += 1
        
        if total_insns > 0:
            ratio = boolean_insns / total_insns
            if ratio >= binary_threshold:
                mba_candidates.append(func_addr)
    
    return mba_candidates


def is_gamba_available() -> bool:
    """Check if GAMBA++ is available for advanced simplification."""
    return GAMBA_AVAILABLE
