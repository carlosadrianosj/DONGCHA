"""
Bogus Control Flow (BCF) and Opaque Predicate removal helpers.

This module provides functions for:
- Finding .bss guard variables
- Identifying opaque predicates
- Removing bogus comparisons
- Converting conditional branches to unconditional

BCF obfuscation adds fake branches based on variables that are:
- Always true or always false at runtime
- Located in .bss segment (initialized to zero)
- Never modified by the program

Example of BCF:
    if (bss_guard1 >= 0) {  // Always true
        real_code();
    } else {
        fake_code();  // Never executed
    }

Requires IDA Python modules to be available.
"""

from typing import List, Optional, Tuple, Dict
from dataclasses import dataclass

try:
    import idc
    import idautils
    import ida_funcs
    import ida_gdl
    import ida_bytes
    import ida_auto
    import ida_segment
    IDA_AVAILABLE = True
    BADADDR = idc.BADADDR
except ImportError:
    IDA_AVAILABLE = False
    BADADDR = 0xFFFFFFFFFFFFFFFF

from dongcha.deobfuscation.patching import (
    nop_instruction,
    patch_branch,
)


@dataclass
class OpaquePredicate:
    """Information about an opaque predicate."""
    address: int
    compare_addr: int
    branch_addr: int
    guard_addr: int
    always_true: bool
    taken_target: int
    not_taken_target: int


def get_bss_range() -> Optional[Tuple[int, int]]:
    """
    Get the address range of .bss segment.
    
    Returns:
        Tuple of (start, end) addresses, or None if not found.
    """
    if not IDA_AVAILABLE:
        raise RuntimeError("IDA Python modules not available")
    
    for seg_ea in idautils.Segments():
        seg_name = idc.get_segm_name(seg_ea)
        if '.bss' in seg_name.lower():
            return (idc.get_segm_start(seg_ea), idc.get_segm_end(seg_ea))
    
    return None


def find_bss_guards(func_addr: int) -> List[int]:
    """
    Find addresses of .bss variables used as guards in function.
    
    Guards are typically:
    - Variables in .bss segment
    - Used in comparisons
    - Named 'guard' or similar
    
    Args:
        func_addr: Function address
        
    Returns:
        List of guard variable addresses.
        
    Example:
        guards = find_bss_guards(0x401000)
        for guard in guards:
            print(f"Guard variable at {hex(guard)}")
    """
    if not IDA_AVAILABLE:
        raise RuntimeError("IDA Python modules not available")
    
    bss_range = get_bss_range()
    if not bss_range:
        return []
    
    bss_start, bss_end = bss_range
    guards = set()
    
    func = ida_funcs.get_func(func_addr)
    if not func:
        return []
    
    # Look for references to .bss in function
    for head in idautils.FuncItems(func_addr):
        for xref in idautils.XrefsFrom(head):
            if bss_start <= xref.to < bss_end:
                guards.add(xref.to)
    
    return list(guards)


def find_opaque_predicates(func_addr: int) -> List[OpaquePredicate]:
    """
    Find opaque predicates in function.
    
    Looks for patterns like:
    - Load from .bss
    - Compare with constant
    - Conditional branch
    
    Args:
        func_addr: Function address
        
    Returns:
        List of OpaquePredicate objects.
        
    Example:
        predicates = find_opaque_predicates(0x401000)
        for pred in predicates:
            if pred.always_true:
                print(f"Always-true predicate at {hex(pred.address)}")
    """
    if not IDA_AVAILABLE:
        raise RuntimeError("IDA Python modules not available")
    
    bss_range = get_bss_range()
    if not bss_range:
        return []
    
    bss_start, bss_end = bss_range
    predicates = []
    
    func = ida_funcs.get_func(func_addr)
    if not func:
        return []
    
    flowchart = ida_gdl.FlowChart(func)
    
    for block in flowchart:
        ea = block.start_ea
        compare_addr = None
        guard_addr = None
        
        while ea < block.end_ea:
            mnem = idc.print_insn_mnem(ea)
            if not mnem:
                ea = idc.next_head(ea)
                continue
            
            mnem_upper = mnem.upper()
            disasm = idc.GetDisasm(ea)
            
            # Check for load from .bss
            if mnem_upper in ['LDR', 'LDRB', 'MOV']:
                for xref in idautils.XrefsFrom(ea):
                    if bss_start <= xref.to < bss_end:
                        guard_addr = xref.to
            
            # Check for comparison
            if mnem_upper in ['CMP', 'TST', 'CBNZ', 'CBZ']:
                if guard_addr or 'guard' in disasm.lower():
                    compare_addr = ea
            
            # Check for conditional branch
            if mnem_upper.startswith('B.') or mnem_upper in ['BEQ', 'BNE', 'BGT', 'BLT', 'BGE', 'BLE']:
                if compare_addr:
                    # Determine if always true or false
                    # .bss is zero-initialized
                    # Comparisons like "x >= 0" are always true for unsigned
                    always_true = True
                    if 'LT' in mnem_upper or 'MI' in mnem_upper:
                        always_true = False
                    
                    # Get branch targets
                    taken = BADADDR
                    not_taken = BADADDR
                    
                    for xref in idautils.XrefsFrom(ea):
                        if xref.to != idc.next_head(ea):
                            taken = xref.to
                        else:
                            not_taken = xref.to
                    
                    if taken == BADADDR:
                        # Try next instruction as not-taken
                        not_taken = idc.next_head(ea)
                        # Get taken from operand
                        op0 = idc.print_operand(ea, 0)
                        try:
                            taken = int(op0, 0)
                        except:
                            pass
                    
                    predicates.append(OpaquePredicate(
                        address=ea,
                        compare_addr=compare_addr,
                        branch_addr=ea,
                        guard_addr=guard_addr if guard_addr else 0,
                        always_true=always_true,
                        taken_target=taken,
                        not_taken_target=not_taken
                    ))
                    
                    compare_addr = None
                    guard_addr = None
            
            ea = idc.next_head(ea)
            if ea == BADADDR:
                break
    
    return predicates


def remove_bss_comparisons(
    func_addr: int,
    bss_range: Optional[Tuple[int, int]] = None
) -> int:
    """
    Remove comparisons based on .bss guard variables.
    
    NOPs comparison and conditional branch instructions that use
    .bss variables as guards.
    
    Args:
        func_addr: Function address
        bss_range: Optional (start, end) of .bss segment
        
    Returns:
        Number of instructions NOPed.
        
    Example:
        count = remove_bss_comparisons(0x401000)
        print(f"Removed {count} bogus comparisons")
    """
    if not IDA_AVAILABLE:
        raise RuntimeError("IDA Python modules not available")
    
    if bss_range is None:
        bss_range = get_bss_range()
    
    if not bss_range:
        return 0
    
    bss_start, bss_end = bss_range
    nopped = 0
    
    func = ida_funcs.get_func(func_addr)
    if not func:
        return 0
    
    flowchart = ida_gdl.FlowChart(func)
    
    for block in flowchart:
        ea = block.start_ea
        has_bss_ref = False
        
        while ea < block.end_ea:
            mnem = idc.print_insn_mnem(ea)
            if not mnem:
                ea = idc.next_head(ea)
                continue
            
            mnem_upper = mnem.upper()
            disasm = idc.GetDisasm(ea)
            
            # Check for .bss reference
            for xref in idautils.XrefsFrom(ea):
                if bss_start <= xref.to < bss_end:
                    has_bss_ref = True
            
            # Also check by name
            if 'guard' in disasm.lower():
                has_bss_ref = True
            
            # NOP comparison if it uses .bss
            if has_bss_ref and mnem_upper in ['CMP', 'TST']:
                if nop_instruction(ea):
                    nopped += 1
                
                # Also NOP following conditional branch
                next_ea = idc.next_head(ea)
                if next_ea != BADADDR:
                    next_mnem = idc.print_insn_mnem(next_ea)
                    if next_mnem and (next_mnem.upper().startswith('B.') or 
                                      next_mnem.upper() in ['BEQ', 'BNE', 'BGT', 'BLT']):
                        if nop_instruction(next_ea):
                            nopped += 1
                
                has_bss_ref = False
            
            ea = idc.next_head(ea)
            if ea == BADADDR:
                break
    
    if nopped > 0:
        ida_auto.auto_wait()
    
    return nopped


def convert_conditional_to_unconditional(
    branch_addr: int,
    target: int,
    arch: str = "arm64"
) -> bool:
    """
    Convert conditional branch to unconditional.
    
    Used when opaque predicate analysis determines the branch
    is always taken or never taken.
    
    Args:
        branch_addr: Address of conditional branch
        target: Target address to jump to
        arch: Target architecture
        
    Returns:
        True if conversion succeeded.
        
    Example:
        pred = find_opaque_predicates(0x401000)[0]
        if pred.always_true:
            convert_conditional_to_unconditional(
                pred.branch_addr,
                pred.taken_target
            )
    """
    return patch_branch(branch_addr, target, arch)


def remove_bcf(func_addr: int, arch: str = "arm64") -> bool:
    """
    High-level function to remove Bogus Control Flow.
    
    Finds and removes BCF patterns:
    1. Find .bss guards
    2. Identify opaque predicates
    3. Remove bogus comparisons
    4. Fix control flow
    
    Args:
        func_addr: Function address
        arch: Target architecture
        
    Returns:
        True if BCF was successfully removed.
        
    Example:
        if remove_bcf(0x401000):
            print("BCF removed")
    """
    if not IDA_AVAILABLE:
        raise RuntimeError("IDA Python modules not available")
    
    bss_range = get_bss_range()
    if not bss_range:
        print("[!] No .bss segment found")
        return False
    
    print(f"[+] .bss segment: {hex(bss_range[0])} - {hex(bss_range[1])}")
    
    # Find guards
    guards = find_bss_guards(func_addr)
    print(f"[+] Found {len(guards)} .bss guards")
    
    # Find opaque predicates
    predicates = find_opaque_predicates(func_addr)
    print(f"[+] Found {len(predicates)} opaque predicates")
    
    # Remove bogus comparisons
    nopped = remove_bss_comparisons(func_addr, bss_range)
    print(f"[+] NOPed {nopped} bogus comparison instructions")
    
    # Fix control flow for remaining predicates
    fixed = 0
    for pred in predicates:
        target = pred.taken_target if pred.always_true else pred.not_taken_target
        if target != BADADDR:
            if convert_conditional_to_unconditional(pred.branch_addr, target, arch):
                fixed += 1
    
    print(f"[+] Fixed {fixed} conditional branches")
    
    ida_auto.auto_wait()
    return nopped > 0 or fixed > 0


def remove_opaque_predicates(func_addr: int, arch: str = "arm64") -> bool:
    """
    Alias for remove_bcf, as opaque predicates are the core of BCF.
    
    Args:
        func_addr: Function address
        arch: Target architecture
        
    Returns:
        True if opaque predicates were removed.
    """
    return remove_bcf(func_addr, arch)
