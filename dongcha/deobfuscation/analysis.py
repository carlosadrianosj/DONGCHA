"""
CFG and block analysis utilities for deobfuscation.

This module provides functions for:
- Finding dispatcher blocks (CFF)
- Identifying entry/exit blocks
- Block reachability analysis
- Call site detection

Requires IDA Python modules to be available.
"""

from typing import List, Optional, Set, Tuple
from collections import deque
from dataclasses import dataclass

try:
    import idc
    import idautils
    import ida_funcs
    import ida_gdl
    IDA_AVAILABLE = True
    BADADDR = idc.BADADDR
except ImportError:
    IDA_AVAILABLE = False
    BADADDR = 0xFFFFFFFFFFFFFFFF


@dataclass
class BlockInfo:
    """Information about a basic block."""
    start: int
    end: int
    predecessors: List[int]
    successors: List[int]
    instructions: List[int]
    
    @property
    def size(self) -> int:
        return self.end - self.start


def _get_flowchart(func_addr: int):
    """Get FlowChart for function."""
    if not IDA_AVAILABLE:
        raise RuntimeError("IDA Python modules not available")
    
    func = ida_funcs.get_func(func_addr)
    if not func:
        return None
    return ida_gdl.FlowChart(func)


def find_dispatcher_block(
    func_addr: int,
    min_predecessors: int = 5
) -> Optional[BlockInfo]:
    """
    Find the dispatcher block in a CFF-obfuscated function.
    
    The dispatcher is identified as the block with the most predecessors,
    which is characteristic of Control Flow Flattening.
    
    Args:
        func_addr: Function address to analyze
        min_predecessors: Minimum predecessors to consider as dispatcher
        
    Returns:
        BlockInfo for dispatcher block, or None if not found.
        
    Example:
        dispatcher = find_dispatcher_block(0x401000, min_predecessors=5)
        if dispatcher:
            print(f"Dispatcher at {hex(dispatcher.start)}")
    """
    flowchart = _get_flowchart(func_addr)
    if not flowchart:
        return None
    
    max_preds = 0
    dispatcher = None
    
    for block in flowchart:
        preds = list(block.preds())
        pred_count = len(preds)
        
        if pred_count > max_preds:
            max_preds = pred_count
            
            # Get instructions in block
            instructions = []
            ea = block.start_ea
            while ea < block.end_ea:
                instructions.append(ea)
                ea = idc.next_head(ea)
                if ea == BADADDR:
                    break
            
            dispatcher = BlockInfo(
                start=block.start_ea,
                end=block.end_ea,
                predecessors=[p.start_ea for p in preds],
                successors=[s.start_ea for s in block.succs()],
                instructions=instructions
            )
    
    if max_preds >= min_predecessors:
        return dispatcher
    return None


def find_entry_block(func_addr: int) -> Optional[BlockInfo]:
    """
    Find the entry block of a function.
    
    Args:
        func_addr: Function address
        
    Returns:
        BlockInfo for entry block, or None if not found.
        
    Example:
        entry = find_entry_block(0x401000)
        if entry:
            print(f"Entry block: {hex(entry.start)}")
    """
    func = ida_funcs.get_func(func_addr)
    if not func:
        return None
    
    flowchart = ida_gdl.FlowChart(func)
    
    for block in flowchart:
        if block.start_ea == func.start_ea:
            instructions = []
            ea = block.start_ea
            while ea < block.end_ea:
                instructions.append(ea)
                ea = idc.next_head(ea)
                if ea == BADADDR:
                    break
            
            return BlockInfo(
                start=block.start_ea,
                end=block.end_ea,
                predecessors=[p.start_ea for p in block.preds()],
                successors=[s.start_ea for s in block.succs()],
                instructions=instructions
            )
    
    return None


def find_return_blocks(func_addr: int) -> List[BlockInfo]:
    """
    Find all blocks that contain return instructions.
    
    Args:
        func_addr: Function address
        
    Returns:
        List of BlockInfo for blocks with return instructions.
        
    Example:
        returns = find_return_blocks(0x401000)
        for ret in returns:
            print(f"Return block: {hex(ret.start)}")
    """
    flowchart = _get_flowchart(func_addr)
    if not flowchart:
        return []
    
    return_blocks = []
    
    for block in flowchart:
        # Check last instruction for return
        last_ea = block.end_ea - 4  # Approximate for most architectures
        if last_ea >= block.start_ea:
            mnem = idc.print_insn_mnem(last_ea)
            if mnem and mnem.upper() in ['RET', 'RETN', 'BX']:
                instructions = []
                ea = block.start_ea
                while ea < block.end_ea:
                    instructions.append(ea)
                    ea = idc.next_head(ea)
                    if ea == BADADDR:
                        break
                
                return_blocks.append(BlockInfo(
                    start=block.start_ea,
                    end=block.end_ea,
                    predecessors=[p.start_ea for p in block.preds()],
                    successors=[s.start_ea for s in block.succs()],
                    instructions=instructions
                ))
    
    return return_blocks


def find_blocks_with_call(
    func_addr: int,
    target_name: str
) -> List[BlockInfo]:
    """
    Find blocks that contain a call to specified function.
    
    Args:
        func_addr: Function address to search in
        target_name: Name of called function (partial match)
        
    Returns:
        List of BlockInfo for blocks with matching calls.
        
    Example:
        # Find blocks that call mba_compute
        blocks = find_blocks_with_call(0x401000, "mba_compute")
        for block in blocks:
            print(f"Block calls target: {hex(block.start)}")
    """
    flowchart = _get_flowchart(func_addr)
    if not flowchart:
        return []
    
    # Find target function address
    target_addr = None
    for addr in idautils.Functions():
        name = idc.get_func_name(addr)
        if target_name.lower() in name.lower():
            target_addr = addr
            break
    
    if not target_addr:
        return []
    
    result = []
    
    for block in flowchart:
        ea = block.start_ea
        while ea < block.end_ea:
            mnem = idc.print_insn_mnem(ea)
            if mnem and mnem.upper() in ['BL', 'CALL', 'BLX']:
                for xref in idautils.XrefsFrom(ea):
                    if xref.to == target_addr:
                        instructions = []
                        tmp_ea = block.start_ea
                        while tmp_ea < block.end_ea:
                            instructions.append(tmp_ea)
                            tmp_ea = idc.next_head(tmp_ea)
                            if tmp_ea == BADADDR:
                                break
                        
                        result.append(BlockInfo(
                            start=block.start_ea,
                            end=block.end_ea,
                            predecessors=[p.start_ea for p in block.preds()],
                            successors=[s.start_ea for s in block.succs()],
                            instructions=instructions
                        ))
                        break
            
            ea = idc.next_head(ea)
            if ea == BADADDR:
                break
    
    return result


def get_block_sequence(
    real_blocks: List[BlockInfo],
    entry: BlockInfo,
    exit_block: BlockInfo
) -> List[BlockInfo]:
    """
    Order real blocks into execution sequence.
    
    Args:
        real_blocks: List of real (non-fake) blocks
        entry: Entry block
        exit_block: Exit/return block
        
    Returns:
        Ordered list of blocks from entry to exit.
        
    Example:
        sequence = get_block_sequence(real_blocks, entry, return_block)
        for i, block in enumerate(sequence):
            print(f"{i}: {hex(block.start)}")
    """
    if not real_blocks:
        return []
    
    # Start with entry
    sequence = [entry]
    
    # Add intermediate blocks sorted by address
    intermediate = [
        b for b in real_blocks
        if b.start != entry.start and b.start != exit_block.start
    ]
    intermediate.sort(key=lambda b: b.start)
    sequence.extend(intermediate)
    
    # End with exit
    if exit_block.start != entry.start:
        sequence.append(exit_block)
    
    return sequence


def is_block_reachable(func_addr: int, block_addr: int) -> bool:
    """
    Check if block is reachable from function entry.
    
    Args:
        func_addr: Function address
        block_addr: Block address to check
        
    Returns:
        True if block is reachable from entry.
        
    Example:
        if not is_block_reachable(0x401000, 0x401100):
            print("Block is dead code")
    """
    reachable = get_reachable_blocks(func_addr)
    return block_addr in reachable


def get_reachable_blocks(func_addr: int) -> Set[int]:
    """
    Get all blocks reachable from function entry.
    
    Uses BFS traversal from entry block.
    
    Args:
        func_addr: Function address
        
    Returns:
        Set of reachable block start addresses.
    """
    func = ida_funcs.get_func(func_addr)
    if not func:
        return set()
    
    flowchart = ida_gdl.FlowChart(func)
    
    # Find entry block
    entry_addr = func.start_ea
    
    # BFS from entry
    reachable = set()
    queue = deque([entry_addr])
    reachable.add(entry_addr)
    
    # Build block map
    block_map = {}
    for block in flowchart:
        block_map[block.start_ea] = block
    
    while queue:
        current = queue.popleft()
        if current in block_map:
            for succ in block_map[current].succs():
                if succ.start_ea not in reachable:
                    reachable.add(succ.start_ea)
                    queue.append(succ.start_ea)
    
    return reachable


def get_unreachable_blocks(func_addr: int) -> List[BlockInfo]:
    """
    Get all unreachable (dead) blocks in function.
    
    Args:
        func_addr: Function address
        
    Returns:
        List of BlockInfo for unreachable blocks.
        
    Example:
        dead = get_unreachable_blocks(0x401000)
        for block in dead:
            print(f"Dead block: {hex(block.start)}")
            nop_range(block.start, block.end)
    """
    flowchart = _get_flowchart(func_addr)
    if not flowchart:
        return []
    
    reachable = get_reachable_blocks(func_addr)
    unreachable = []
    
    for block in flowchart:
        if block.start_ea not in reachable:
            instructions = []
            ea = block.start_ea
            while ea < block.end_ea:
                instructions.append(ea)
                ea = idc.next_head(ea)
                if ea == BADADDR:
                    break
            
            unreachable.append(BlockInfo(
                start=block.start_ea,
                end=block.end_ea,
                predecessors=[p.start_ea for p in block.preds()],
                successors=[s.start_ea for s in block.succs()],
                instructions=instructions
            ))
    
    return unreachable


def get_block_predecessors(func_addr: int, block_addr: int) -> List[int]:
    """
    Get predecessor block addresses.
    
    Args:
        func_addr: Function address
        block_addr: Block address
        
    Returns:
        List of predecessor block start addresses.
    """
    flowchart = _get_flowchart(func_addr)
    if not flowchart:
        return []
    
    for block in flowchart:
        if block.start_ea == block_addr:
            return [p.start_ea for p in block.preds()]
    
    return []


def get_block_successors(func_addr: int, block_addr: int) -> List[int]:
    """
    Get successor block addresses.
    
    Args:
        func_addr: Function address
        block_addr: Block address
        
    Returns:
        List of successor block start addresses.
    """
    flowchart = _get_flowchart(func_addr)
    if not flowchart:
        return []
    
    for block in flowchart:
        if block.start_ea == block_addr:
            return [s.start_ea for s in block.succs()]
    
    return []


def get_all_blocks(func_addr: int) -> List[BlockInfo]:
    """
    Get all basic blocks in function.
    
    Args:
        func_addr: Function address
        
    Returns:
        List of BlockInfo for all blocks.
    """
    flowchart = _get_flowchart(func_addr)
    if not flowchart:
        return []
    
    blocks = []
    
    for block in flowchart:
        instructions = []
        ea = block.start_ea
        while ea < block.end_ea:
            instructions.append(ea)
            ea = idc.next_head(ea)
            if ea == BADADDR:
                break
        
        blocks.append(BlockInfo(
            start=block.start_ea,
            end=block.end_ea,
            predecessors=[p.start_ea for p in block.preds()],
            successors=[s.start_ea for s in block.succs()],
            instructions=instructions
        ))
    
    return blocks


def get_block_at(func_addr: int, addr: int) -> Optional[BlockInfo]:
    """
    Get block containing address.
    
    Args:
        func_addr: Function address
        addr: Address within block
        
    Returns:
        BlockInfo or None.
    """
    flowchart = _get_flowchart(func_addr)
    if not flowchart:
        return None
    
    for block in flowchart:
        if block.start_ea <= addr < block.end_ea:
            instructions = []
            ea = block.start_ea
            while ea < block.end_ea:
                instructions.append(ea)
                ea = idc.next_head(ea)
                if ea == BADADDR:
                    break
            
            return BlockInfo(
                start=block.start_ea,
                end=block.end_ea,
                predecessors=[p.start_ea for p in block.preds()],
                successors=[s.start_ea for s in block.succs()],
                instructions=instructions
            )
    
    return None
