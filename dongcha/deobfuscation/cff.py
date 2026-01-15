"""
Control Flow Flattening (CFF) removal helpers.

This module provides functions for:
- Identifying state variables
- Analyzing state transitions
- Classifying real vs fake blocks
- Reconstructing natural control flow

CFF obfuscation transforms structured code into a state machine:
    while (true) {
        switch (state) {
            case 0: ... state = 1; break;
            case 1: ... state = 2; break;
            ...
        }
    }

The deobfuscation process:
1. Find the dispatcher block (switch)
2. Identify real blocks (actual logic) vs fake blocks
3. Analyze state transitions to determine execution order
4. Reconstruct direct branches between real blocks
5. NOP fake blocks and dispatcher

Requires IDA Python modules to be available.
"""

from typing import List, Optional, Dict, Tuple
from dataclasses import dataclass

try:
    import idc
    import idautils
    import ida_funcs
    import ida_gdl
    import ida_bytes
    import ida_auto
    IDA_AVAILABLE = True
    BADADDR = idc.BADADDR
except ImportError:
    IDA_AVAILABLE = False
    BADADDR = 0xFFFFFFFFFFFFFFFF

from dongcha.deobfuscation.analysis import (
    BlockInfo,
    find_dispatcher_block,
    find_entry_block,
    find_return_blocks,
    find_blocks_with_call,
    get_all_blocks,
)
from dongcha.deobfuscation.patching import (
    nop_instruction,
    nop_range,
    patch_branch,
)


@dataclass
class StateTransition:
    """Represents a state transition in CFF."""
    from_state: int
    to_state: int
    block_addr: int
    condition: Optional[str] = None


def identify_state_variable(func_addr: int) -> Optional[int]:
    """
    Identify the state variable address used in CFF.
    
    The state variable is typically:
    - A stack variable loaded/stored frequently
    - Used in comparisons before dispatcher jumps
    
    Args:
        func_addr: Function address
        
    Returns:
        Stack offset of state variable, or None if not found.
        
    Example:
        state_var = identify_state_variable(0x401000)
        if state_var:
            print(f"State variable at stack offset: {state_var}")
    """
    if not IDA_AVAILABLE:
        raise RuntimeError("IDA Python modules not available")
    
    func = ida_funcs.get_func(func_addr)
    if not func:
        return None
    
    # Count store operations to stack variables
    store_counts: Dict[str, int] = {}
    
    for head in idautils.FuncItems(func_addr):
        mnem = idc.print_insn_mnem(head)
        if mnem and mnem.upper() in ['STR', 'MOV', 'STRB', 'STRH']:
            # Check if storing to stack
            disasm = idc.GetDisasm(head)
            if 'SP' in disasm.upper() or 'state' in disasm.lower():
                op1 = idc.print_operand(head, 1)
                if op1:
                    store_counts[op1] = store_counts.get(op1, 0) + 1
    
    # State variable is likely the one with most stores
    if store_counts:
        max_var = max(store_counts, key=store_counts.get)
        # Extract offset if possible
        try:
            if '+' in max_var:
                offset_str = max_var.split('+')[-1].strip(']')
                return int(offset_str, 16)
        except:
            pass
    
    return None


def analyze_state_transitions(
    func_addr: int,
    dispatcher: BlockInfo
) -> Dict[int, List[StateTransition]]:
    """
    Analyze state transitions in CFF obfuscated function.
    
    Examines each block to determine:
    - What state value(s) lead to this block
    - What state value this block transitions to
    
    Args:
        func_addr: Function address
        dispatcher: Dispatcher block info
        
    Returns:
        Dictionary mapping block addresses to their state transitions.
        
    Example:
        dispatcher = find_dispatcher_block(0x401000)
        transitions = analyze_state_transitions(0x401000, dispatcher)
        for block_addr, trans in transitions.items():
            print(f"Block {hex(block_addr)}:")
            for t in trans:
                print(f"  State {t.from_state} -> {t.to_state}")
    """
    if not IDA_AVAILABLE:
        raise RuntimeError("IDA Python modules not available")
    
    func = ida_funcs.get_func(func_addr)
    if not func:
        return {}
    
    transitions: Dict[int, List[StateTransition]] = {}
    flowchart = ida_gdl.FlowChart(func)
    
    for block in flowchart:
        if block.start_ea == dispatcher.start:
            continue
        
        block_transitions = []
        
        # Look for state assignments (MOV immediate to state var)
        ea = block.start_ea
        while ea < block.end_ea:
            mnem = idc.print_insn_mnem(ea)
            disasm = idc.GetDisasm(ea)
            
            if mnem and mnem.upper() == 'MOV':
                # Check for immediate value assignment
                op1 = idc.print_operand(ea, 1)
                if op1 and op1.startswith('#'):
                    try:
                        value = int(op1[1:], 0)
                        block_transitions.append(StateTransition(
                            from_state=-1,  # Unknown
                            to_state=value,
                            block_addr=block.start_ea
                        ))
                    except:
                        pass
            
            ea = idc.next_head(ea)
            if ea == BADADDR:
                break
        
        if block_transitions:
            transitions[block.start_ea] = block_transitions
    
    return transitions


def classify_blocks(
    func_addr: int,
    dispatcher: BlockInfo
) -> Tuple[List[BlockInfo], List[BlockInfo]]:
    """
    Classify blocks as real (containing actual logic) or fake (bogus).
    
    Real blocks typically:
    - Contain the function entry point
    - Contain return instructions
    - Contain calls to other functions
    - Have meaningful computation
    
    Fake blocks typically:
    - Only modify state variable and jump to dispatcher
    - Contain opaque predicate checks
    
    Args:
        func_addr: Function address
        dispatcher: Dispatcher block info
        
    Returns:
        Tuple of (real_blocks, fake_blocks).
        
    Example:
        dispatcher = find_dispatcher_block(0x401000)
        real, fake = classify_blocks(0x401000, dispatcher)
        
        print(f"Real blocks: {len(real)}")
        print(f"Fake blocks: {len(fake)}")
        
        # NOP all fake blocks
        for block in fake:
            nop_range(block.start, block.end)
    """
    if not IDA_AVAILABLE:
        raise RuntimeError("IDA Python modules not available")
    
    func = ida_funcs.get_func(func_addr)
    if not func:
        return [], []
    
    all_blocks = get_all_blocks(func_addr)
    real_blocks = []
    fake_blocks = []
    
    for block in all_blocks:
        # Skip dispatcher
        if block.start == dispatcher.start:
            continue
        
        is_real = False
        
        # Entry block is real
        if block.start == func.start_ea:
            is_real = True
        
        # Blocks with RET are real
        if block.instructions:
            last_ea = block.instructions[-1]
            mnem = idc.print_insn_mnem(last_ea)
            if mnem and mnem.upper() in ['RET', 'RETN', 'BX']:
                is_real = True
        
        # Blocks with function calls are likely real
        for ea in block.instructions:
            mnem = idc.print_insn_mnem(ea)
            if mnem and mnem.upper() in ['BL', 'CALL', 'BLX']:
                is_real = True
                break
        
        # Check for meaningful computation (not just state updates)
        meaningful_ops = 0
        for ea in block.instructions:
            mnem = idc.print_insn_mnem(ea)
            if mnem:
                mnem_upper = mnem.upper()
                # Skip state-related operations
                disasm = idc.GetDisasm(ea)
                if 'state' in disasm.lower():
                    continue
                # Count arithmetic/logic operations
                if mnem_upper in ['ADD', 'SUB', 'MUL', 'DIV', 'AND', 'OR', 
                                  'XOR', 'EOR', 'LSL', 'LSR', 'ASR']:
                    meaningful_ops += 1
        
        if meaningful_ops >= 2:
            is_real = True
        
        if is_real:
            real_blocks.append(block)
        else:
            fake_blocks.append(block)
    
    return real_blocks, fake_blocks


def reconstruct_control_flow(
    func_addr: int,
    sequence: List[BlockInfo],
    arch: str = "arm64"
) -> int:
    """
    Reconstruct natural control flow between real blocks.
    
    Patches branch instructions at the end of each block to jump
    directly to the next real block, bypassing the dispatcher.
    
    Args:
        func_addr: Function address
        sequence: Ordered list of real blocks
        arch: Target architecture
        
    Returns:
        Number of branches patched.
        
    Example:
        dispatcher = find_dispatcher_block(0x401000)
        real, fake = classify_blocks(0x401000, dispatcher)
        entry = find_entry_block(0x401000)
        returns = find_return_blocks(0x401000)
        
        # Build sequence: entry -> ... -> return
        sequence = [entry] + [b for b in real if b != entry and b not in returns] + returns
        
        patched = reconstruct_control_flow(0x401000, sequence, "arm64")
        print(f"Patched {patched} branches")
    """
    if not IDA_AVAILABLE:
        raise RuntimeError("IDA Python modules not available")
    
    if len(sequence) < 2:
        return 0
    
    patched = 0
    
    for i in range(len(sequence) - 1):
        current = sequence[i]
        next_block = sequence[i + 1]
        
        # Find last instruction (branch or otherwise)
        if current.instructions:
            last_ea = current.instructions[-1]
            mnem = idc.print_insn_mnem(last_ea)
            
            # Skip if already pointing to correct target
            if mnem and mnem.upper() in ['B', 'JMP']:
                # Check current target
                for xref in idautils.XrefsFrom(last_ea):
                    if xref.to == next_block.start:
                        continue  # Already correct
                
                # Patch to point to next block
                if patch_branch(last_ea, next_block.start, arch):
                    patched += 1
            
            # If no branch, might need to add one
            elif mnem and mnem.upper() not in ['RET', 'RETN', 'BX']:
                # Instruction before end might be the branch point
                if len(current.instructions) >= 2:
                    branch_ea = current.instructions[-1]
                    if patch_branch(branch_ea, next_block.start, arch):
                        patched += 1
    
    if patched > 0:
        ida_auto.auto_wait()
    
    return patched


def remove_cff(
    func_addr: int,
    arch: str = "arm64",
    min_predecessors: int = 5
) -> bool:
    """
    High-level function to remove Control Flow Flattening.
    
    Performs complete CFF removal:
    1. Find dispatcher
    2. Classify blocks
    3. NOP fake blocks
    4. NOP dispatcher
    5. Reconstruct control flow
    
    Args:
        func_addr: Function address
        arch: Target architecture
        min_predecessors: Minimum predecessors for dispatcher detection
        
    Returns:
        True if CFF was successfully removed.
        
    Example:
        if remove_cff(0x401000, "arm64"):
            print("CFF removed successfully")
        else:
            print("CFF removal failed or not present")
    """
    if not IDA_AVAILABLE:
        raise RuntimeError("IDA Python modules not available")
    
    # Find dispatcher
    dispatcher = find_dispatcher_block(func_addr, min_predecessors)
    if not dispatcher:
        print(f"[!] No dispatcher found (min_predecessors={min_predecessors})")
        return False
    
    print(f"[+] Dispatcher at {hex(dispatcher.start)} "
          f"with {len(dispatcher.predecessors)} predecessors")
    
    # Classify blocks
    real_blocks, fake_blocks = classify_blocks(func_addr, dispatcher)
    print(f"[+] Classified: {len(real_blocks)} real, {len(fake_blocks)} fake blocks")
    
    if not real_blocks:
        print("[!] No real blocks identified")
        return False
    
    # NOP fake blocks
    nopped = 0
    for block in fake_blocks:
        nopped += nop_range(block.start, block.end, arch)
    print(f"[+] NOPed {nopped} instructions in fake blocks")
    
    # NOP dispatcher
    dispatcher_nopped = nop_range(dispatcher.start, dispatcher.end, arch)
    print(f"[+] NOPed {dispatcher_nopped} instructions in dispatcher")
    
    # Build sequence and reconstruct control flow
    entry = find_entry_block(func_addr)
    returns = find_return_blocks(func_addr)
    
    if not entry or not returns:
        print("[!] Could not find entry or return blocks")
        return False
    
    # Build sequence
    sequence = [entry]
    
    # Add intermediate real blocks
    for block in sorted(real_blocks, key=lambda b: b.start):
        if block.start != entry.start and block not in returns:
            sequence.append(block)
    
    # Add return blocks at end
    sequence.extend(returns)
    
    # Reconstruct
    patched = reconstruct_control_flow(func_addr, sequence, arch)
    print(f"[+] Reconstructed {patched} branches")
    
    ida_auto.auto_wait()
    return True
