#!/usr/bin/env python3
"""
IDA Pro Backend Implementation

Provides full IDALib/IDAPython integration for DONGCHA.
Supports both headless (IDALib) and interactive (IDAPython) modes.

Requirements:
- IDA Pro with IDALib license for headless mode
- IDAPython for interactive mode
"""

from typing import List, Optional, Tuple
from dongcha.backends.base import (
    Backend, Function, BasicBlock, Instruction, CFG, String, Segment
)

try:
    import idc
    import idaapi
    import idautils
    import ida_funcs
    import ida_gdl
    import ida_segment
    import ida_bytes
    import ida_xref
    import ida_auto
    import ida_ida
    IDA_AVAILABLE = True
except ImportError:
    IDA_AVAILABLE = False


class IDABackend(Backend):
    """
    IDA Pro backend implementation using IDALib/IDAPython.
    
    This backend provides full integration with IDA Pro for:
    - Function enumeration and analysis
    - Basic block and CFG extraction
    - Instruction parsing
    - Binary patching
    - Cross-reference analysis
    
    Can be used in two modes:
    1. Headless mode with IDALib (idapro.open_database)
    2. Interactive mode within IDA Pro (IDAPython)
    """
    
    def __init__(self, binary_path: Optional[str] = None):
        """
        Initialize IDA backend.
        
        Args:
            binary_path: Path to binary or .i64 database.
                         If None, assumes running inside IDA with open database.
        """
        if not IDA_AVAILABLE:
            raise ImportError(
                "IDA Python modules not available. "
                "Run this inside IDA Pro or with IDALib configured."
            )
        
        if binary_path is None:
            try:
                binary_path = idc.get_input_file_path()
            except:
                binary_path = "current_ida_database"
        
        super().__init__(binary_path)
        self._detect_architecture()
    
    def _detect_architecture(self):
        """Detect binary architecture from IDA."""
        try:
            info = ida_ida.inf_get_procname()
            
            if "ARM" in info.upper():
                if ida_ida.inf_is_64bit():
                    self.arch = "arm64"
                    self.bits = 64
                else:
                    self.arch = "arm"
                    self.bits = 32
            elif "MIPS" in info.upper():
                self.arch = "mips64" if ida_ida.inf_is_64bit() else "mips"
                self.bits = 64 if ida_ida.inf_is_64bit() else 32
            else:
                if ida_ida.inf_is_64bit():
                    self.arch = "x64"
                    self.bits = 64
                else:
                    self.arch = "x86"
                    self.bits = 32
        except:
            self.arch = "unknown"
            self.bits = 64
    
    def get_functions(self) -> List[Function]:
        """
        Get all functions in the binary.
        
        Returns:
            List of Function objects with address, name, size, start, end.
        """
        functions = []
        
        for func_addr in idautils.Functions():
            func = ida_funcs.get_func(func_addr)
            if func:
                func_name = idc.get_func_name(func_addr)
                functions.append(Function(
                    address=func_addr,
                    name=func_name,
                    size=func.end_ea - func.start_ea,
                    start=func.start_ea,
                    end=func.end_ea
                ))
        
        return functions
    
    def get_function_at(self, addr: int) -> Optional[Function]:
        """
        Get function containing an address.
        
        Args:
            addr: Address within function
            
        Returns:
            Function object or None if not found.
        """
        func = ida_funcs.get_func(addr)
        if func:
            return Function(
                address=func.start_ea,
                name=idc.get_func_name(func.start_ea),
                size=func.end_ea - func.start_ea,
                start=func.start_ea,
                end=func.end_ea
            )
        return None
    
    def get_function_by_name(self, name: str) -> Optional[int]:
        """
        Get function address by name.
        
        Args:
            name: Function name (partial match supported)
            
        Returns:
            Function address or None if not found.
        """
        for func_addr in idautils.Functions():
            func_name = idc.get_func_name(func_addr)
            if name.lower() in func_name.lower():
                return func_addr
        return None
    
    def get_basic_blocks(self, func_addr: int) -> List[BasicBlock]:
        """
        Get basic blocks for a function.
        
        Args:
            func_addr: Function address
            
        Returns:
            List of BasicBlock objects.
        """
        func = ida_funcs.get_func(func_addr)
        if not func:
            return []
        
        blocks = []
        flowchart = ida_gdl.FlowChart(func)
        
        for block in flowchart:
            instructions = []
            ea = block.start_ea
            while ea < block.end_ea:
                instructions.append(ea)
                ea = idc.next_head(ea)
                if ea == idc.BADADDR:
                    break
            
            blocks.append(BasicBlock(
                address=block.start_ea,
                size=block.end_ea - block.start_ea,
                start=block.start_ea,
                end=block.end_ea,
                instructions=instructions
            ))
        
        return blocks
    
    def get_instructions(self, start: int, end: int) -> List[Instruction]:
        """
        Get instructions in an address range.
        
        Args:
            start: Start address
            end: End address
            
        Returns:
            List of Instruction objects.
        """
        instructions = []
        ea = start
        
        while ea < end:
            mnem = idc.print_insn_mnem(ea)
            if mnem:
                operands = []
                for i in range(3):
                    op = idc.print_operand(ea, i)
                    if op:
                        operands.append(op)
                
                insn_bytes = idc.get_bytes(ea, idc.get_item_size(ea))
                
                instructions.append(Instruction(
                    address=ea,
                    mnemonic=mnem,
                    operands=operands,
                    bytes=insn_bytes if insn_bytes else b'',
                    size=idc.get_item_size(ea)
                ))
            
            ea = idc.next_head(ea)
            if ea == idc.BADADDR:
                break
        
        return instructions
    
    def get_cfg(self, func_addr: int) -> CFG:
        """
        Get Control Flow Graph for a function.
        
        Args:
            func_addr: Function address
            
        Returns:
            CFG object with nodes (BasicBlocks) and edges.
        """
        func = ida_funcs.get_func(func_addr)
        if not func:
            return CFG(nodes=[], edges=[])
        
        nodes = []
        edges = []
        flowchart = ida_gdl.FlowChart(func)
        
        for block in flowchart:
            instructions = []
            ea = block.start_ea
            while ea < block.end_ea:
                instructions.append(ea)
                ea = idc.next_head(ea)
                if ea == idc.BADADDR:
                    break
            
            nodes.append(BasicBlock(
                address=block.start_ea,
                size=block.end_ea - block.start_ea,
                start=block.start_ea,
                end=block.end_ea,
                instructions=instructions
            ))
            
            for succ in block.succs():
                edges.append((block.start_ea, succ.start_ea))
        
        return CFG(nodes=nodes, edges=edges)
    
    def get_xrefs(self, addr: int) -> List[int]:
        """
        Get cross-references to an address.
        
        Args:
            addr: Address to get xrefs for
            
        Returns:
            List of referencing addresses.
        """
        xrefs = []
        for xref in idautils.XrefsTo(addr):
            xrefs.append(xref.frm)
        return xrefs
    
    def get_xrefs_from(self, addr: int) -> List[int]:
        """
        Get cross-references from an address.
        
        Args:
            addr: Address to get xrefs from
            
        Returns:
            List of target addresses.
        """
        xrefs = []
        for xref in idautils.XrefsFrom(addr):
            xrefs.append(xref.to)
        return xrefs
    
    def get_strings(self) -> List[String]:
        """
        Get all strings in the binary.
        
        Returns:
            List of String objects.
        """
        strings = []
        for s in idautils.Strings():
            try:
                strings.append(String(
                    address=s.ea,
                    value=str(s),
                    length=s.length,
                    encoding="utf-8"
                ))
            except:
                continue
        return strings
    
    def get_segments(self) -> List[Segment]:
        """
        Get all segments/sections in the binary.
        
        Returns:
            List of Segment objects.
        """
        segments = []
        
        for seg_ea in idautils.Segments():
            seg_name = idc.get_segm_name(seg_ea)
            seg_start = idc.get_segm_start(seg_ea)
            seg_end = idc.get_segm_end(seg_ea)
            
            try:
                seg = ida_segment.getseg(seg_ea)
                flags = ""
                if seg:
                    flags = (
                        f"{'r' if seg.perm & 4 else '-'}"
                        f"{'w' if seg.perm & 2 else '-'}"
                        f"{'x' if seg.perm & 1 else '-'}"
                    )
            except:
                flags = "rwx"
            
            segments.append(Segment(
                name=seg_name,
                address=seg_start,
                size=seg_end - seg_start,
                flags=flags
            ))
        
        return segments
    
    def get_segment_by_name(self, name: str) -> Optional[Tuple[int, int]]:
        """
        Get segment address range by name.
        
        Args:
            name: Segment name (e.g., '.bss', '.text')
            
        Returns:
            Tuple of (start, end) addresses or None.
        """
        for seg_ea in idautils.Segments():
            seg_name = idc.get_segm_name(seg_ea)
            if name.lower() in seg_name.lower():
                return (idc.get_segm_start(seg_ea), idc.get_segm_end(seg_ea))
        return None
    
    def read_bytes(self, addr: int, size: int) -> bytes:
        """
        Read bytes from the binary.
        
        Args:
            addr: Address to read from
            size: Number of bytes to read
            
        Returns:
            Bytes read from the binary.
        """
        data = idc.get_bytes(addr, size)
        return data if data else b''
    
    def patch_bytes(self, addr: int, data: bytes) -> bool:
        """
        Patch bytes in the binary.
        
        Args:
            addr: Address to patch
            data: Bytes to write
            
        Returns:
            True if patching succeeded.
        """
        try:
            ida_bytes.patch_bytes(addr, data)
            return True
        except Exception as e:
            print(f"[!] Patch failed at {hex(addr)}: {e}")
            return False
    
    def get_disasm(self, addr: int) -> str:
        """
        Get disassembly string at address.
        
        Args:
            addr: Address to disassemble
            
        Returns:
            Disassembly string.
        """
        return idc.GetDisasm(addr)
    
    def get_mnemonic(self, addr: int) -> str:
        """
        Get instruction mnemonic at address.
        
        Args:
            addr: Address of instruction
            
        Returns:
            Mnemonic string.
        """
        return idc.print_insn_mnem(addr)
    
    def get_operand(self, addr: int, n: int) -> str:
        """
        Get instruction operand at address.
        
        Args:
            addr: Address of instruction
            n: Operand index (0, 1, 2)
            
        Returns:
            Operand string.
        """
        return idc.print_operand(addr, n)
    
    def get_item_size(self, addr: int) -> int:
        """
        Get size of item (instruction/data) at address.
        
        Args:
            addr: Address of item
            
        Returns:
            Size in bytes.
        """
        return idc.get_item_size(addr)
    
    def next_head(self, addr: int) -> int:
        """
        Get next instruction/data address.
        
        Args:
            addr: Current address
            
        Returns:
            Next address or BADADDR.
        """
        return idc.next_head(addr)
    
    def prev_head(self, addr: int) -> int:
        """
        Get previous instruction/data address.
        
        Args:
            addr: Current address
            
        Returns:
            Previous address or BADADDR.
        """
        return idc.prev_head(addr)
    
    def wait_for_analysis(self):
        """Wait for IDA auto-analysis to complete."""
        ida_auto.auto_wait()
    
    def set_comment(self, addr: int, comment: str, repeatable: bool = False):
        """
        Set comment at address.
        
        Args:
            addr: Address for comment
            comment: Comment text
            repeatable: If True, comment appears at all xrefs
        """
        if repeatable:
            idc.set_cmt(addr, comment, 1)
        else:
            idc.set_cmt(addr, comment, 0)
    
    def rename_function(self, addr: int, name: str) -> bool:
        """
        Rename function at address.
        
        Args:
            addr: Function address
            name: New function name
            
        Returns:
            True if renaming succeeded.
        """
        return idc.set_name(addr, name)
    
    def close(self):
        """Close backend (no-op for IDA, database managed externally)."""
        pass


def is_ida_available() -> bool:
    """Check if IDA Python modules are available."""
    return IDA_AVAILABLE