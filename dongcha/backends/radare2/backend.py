#!/usr/bin/env python3
"""
Radare2 Backend Implementation

Full implementation of Backend interface using r2pipe.
"""

import r2pipe
from typing import List, Optional, Any
from pathlib import Path

from dongcha.backends.base import (
    Backend,
    Function,
    BasicBlock,
    Instruction,
    CFG,
    String,
    Segment,
)
from dongcha.backends.radare2.models import (
    parse_function,
    parse_basic_block,
    parse_instruction,
    parse_string,
    parse_segment,
    build_cfg_from_blocks,
)


class Radare2Backend(Backend):
    """Radare2 backend implementation"""
    
    def __init__(self, binary_path: Optional[str] = None, r2_instance: Optional[Any] = None):
        """
        Initialize Radare2 backend.
        
        Args:
            binary_path: Path to binary (required if r2_instance not provided)
            r2_instance: Existing r2pipe instance (optional)
        """
        if r2_instance:
            self.r2 = r2_instance
            self._own_r2 = False
        elif binary_path:
            self.r2 = r2pipe.open(binary_path)
            self._own_r2 = True
            # Run initial analysis
            self.r2.cmd('aaa')
        else:
            raise ValueError("Either binary_path or r2_instance must be provided")
        
        super().__init__(binary_path)
        self._detect_architecture()
    
    def _detect_architecture(self):
        """Detect binary architecture"""
        try:
            info = self.r2.cmdj('ij')
            if info:
                bin_info = info.get('bin', {})
                arch = bin_info.get('arch', 'unknown')
                bits = bin_info.get('bits', 64)
                
                self.arch = arch
                self.bits = bits
                
                # Normalize architecture name
                if arch == 'x86':
                    self.arch = 'x64' if bits == 64 else 'x86'
                elif arch == 'arm':
                    self.arch = 'arm64' if bits == 64 else 'arm32'
        except Exception:
            self.arch = 'unknown'
            self.bits = 64
    
    def get_functions(self) -> List[Function]:
        """Get all functions in the binary"""
        try:
            funcs_json = self.r2.cmdj('aflj')
            if not funcs_json:
                return []
            
            return [parse_function(f) for f in funcs_json]
        except Exception as e:
            print(f"[!] Error getting functions: {e}")
            return []
    
    def get_basic_blocks(self, func_addr: int) -> List[BasicBlock]:
        """Get basic blocks for a function"""
        try:
            if func_addr == 0:
                return []
            
            blocks_json = self.r2.cmdj(f'afbj @ {func_addr}')
            if not blocks_json:
                return []
            
            blocks = [parse_basic_block(b) for b in blocks_json if b.get('addr', 0) != 0]
            
            # Fill instruction addresses for each block
            for block in blocks:
                try:
                    if block.address == 0:
                        continue
                    ops_json = self.r2.cmdj(f'pdfj @ {func_addr}')
                    if ops_json and 'ops' in ops_json:
                        # Filter out 0 addresses
                        block.instructions = [
                            op.get('offset', 0) 
                            for op in ops_json['ops'] 
                            if op.get('offset', 0) != 0 and block.start <= op.get('offset', 0) < block.end
                        ]
                except Exception:
                    pass
            
            return blocks
        except Exception as e:
            print(f"[!] Error getting basic blocks: {e}")
            return []
    
    def get_instructions(self, start: int, end: int) -> List[Instruction]:
        """Get instructions in an address range"""
        try:
            if start == 0 or end == 0 or start >= end:
                return []
            
            ops_json = self.r2.cmdj(f'pdfj @ {start}')
            if not ops_json or 'ops' not in ops_json:
                return []
            
            instructions = []
            for op in ops_json['ops']:
                op_addr = op.get('offset', 0)
                if op_addr == 0:
                    continue
                if start <= op_addr < end:
                    instructions.append(parse_instruction(op))
            
            return instructions
        except Exception as e:
            print(f"[!] Error getting instructions: {e}")
            return []
    
    def get_cfg(self, func_addr: int) -> CFG:
        """Get Control Flow Graph for a function"""
        try:
            if func_addr == 0:
                return CFG(nodes=[], edges=[])
            
            blocks = self.get_basic_blocks(func_addr)
            if not blocks:
                return CFG(nodes=[], edges=[])
            
            # Get edges from r2
            edges = []
            for block in blocks:
                try:
                    if block.address == 0:
                        continue
                    # Get block info with edges
                    block_info_list = self.r2.cmdj(f'afbj @ {func_addr}')
                    if block_info_list:
                        for b in block_info_list:
                            if b.get('addr') == block.address:
                                # Get jump targets (filter out 0 addresses)
                                jump = b.get('jump', 0)
                                fail = b.get('fail', 0)
                                
                                if jump and jump != 0:
                                    edges.append((block.address, jump))
                                if fail and fail != 0:
                                    edges.append((block.address, fail))
                except Exception:
                    pass
            
            return build_cfg_from_blocks(blocks, edges)
        except Exception as e:
            print(f"[!] Error getting CFG: {e}")
            return CFG(nodes=[], edges=[])
    
    def get_xrefs(self, addr: int) -> List[int]:
        """Get cross-references to an address"""
        try:
            if addr == 0:
                return []
            xrefs_json = self.r2.cmdj(f'axtj @ {addr}')
            if not xrefs_json:
                return []
            
            # Filter out invalid addresses (0x0)
            return [
                xref.get('from', 0) 
                for xref in xrefs_json 
                if xref.get('type') == 'CODE' and xref.get('from', 0) != 0
            ]
        except Exception as e:
            print(f"[!] Error getting xrefs: {e}")
            return []
    
    def get_strings(self) -> List[String]:
        """Get all strings in the binary"""
        try:
            strings_json = self.r2.cmdj('izj')
            if not strings_json:
                return []
            
            return [parse_string(s) for s in strings_json]
        except Exception as e:
            print(f"[!] Error getting strings: {e}")
            return []
    
    def get_segments(self) -> List[Segment]:
        """Get all segments/sections in the binary"""
        try:
            segments_json = self.r2.cmdj('iSj')
            if not segments_json:
                return []
            
            return [parse_segment(s) for s in segments_json]
        except Exception as e:
            print(f"[!] Error getting segments: {e}")
            return []
    
    def read_bytes(self, addr: int, size: int) -> bytes:
        """Read bytes from the binary"""
        try:
            # Use pxj for JSON output which is easier to parse
            hex_data = self.r2.cmd(f'pxj {size} @ {addr}')
            if hex_data:
                # pxj returns array of byte values
                import json
                byte_array = json.loads(hex_data)
                return bytes(byte_array)
            return b''
        except Exception:
            # Fallback to px command
            try:
                hex_bytes = self.r2.cmd(f'px {size} @ {addr}')
                # Parse hex output
                lines = hex_bytes.strip().split('\n')
                byte_data = b''
                for line in lines[1:]:  # Skip header
                    parts = line.split()
                    if len(parts) > 1:
                        hex_part = ''.join(parts[1:17])  # First 16 bytes
                        byte_data += bytes.fromhex(hex_part.replace(' ', ''))
                
                return byte_data[:size]
            except Exception as e:
                print(f"[!] Error reading bytes: {e}")
                return b''
    
    def patch_bytes(self, addr: int, data: bytes) -> bool:
        """Patch bytes in the binary"""
        try:
            hex_data = data.hex()
            self.r2.cmd(f'wx {hex_data} @ {addr}')
            return True
        except Exception as e:
            print(f"[!] Error patching bytes: {e}")
            return False
    
    def close(self):
        """Close r2pipe connection"""
        if self._own_r2 and self.r2:
            self.r2.quit()

