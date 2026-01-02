#!/usr/bin/env python3
"""
Radare2 data models

Converts r2 JSON outputs to DONGCHA framework models.
"""

from typing import List, Dict, Any, Optional
from dongcha.backends.base import (
    Function,
    BasicBlock,
    Instruction,
    CFG,
    String,
    Segment,
)


def parse_function(r2_func: Dict) -> Function:
    """Parse r2 function JSON to Function object"""
    # Radare2 uses 'addr' or 'offset' for function address
    # Also check 'minaddr' as fallback
    addr = r2_func.get("addr") or r2_func.get("offset") or r2_func.get("minaddr", 0)
    size = r2_func.get("size", 0)
    
    return Function(
        address=addr,
        name=r2_func.get("name", f"fcn_{addr:x}"),
        size=size,
        start=addr,
        end=addr + size,
    )


def parse_basic_block(r2_block: Dict) -> BasicBlock:
    """Parse r2 basic block JSON to BasicBlock object"""
    return BasicBlock(
        address=r2_block.get("addr", 0),
        size=r2_block.get("size", 0),
        start=r2_block.get("addr", 0),
        end=r2_block.get("addr", 0) + r2_block.get("size", 0),
        instructions=[],  # Will be filled separately
    )


def parse_instruction(r2_op: Dict) -> Instruction:
    """Parse r2 instruction JSON to Instruction object"""
    opcode = r2_op.get("opcode", "")
    if opcode:
        parts = opcode.split(None, 1)  # Split only on first space
        mnemonic = parts[0] if parts else ""
        operands_str = parts[1] if len(parts) > 1 else ""
        # Convert operands string to list
        operands = [op.strip() for op in operands_str.split(',')] if operands_str else []
    else:
        mnemonic = ""
        operands = []
    
    # Radare2 uses 'offset' or 'addr' for instruction address
    insn_addr = r2_op.get("offset") or r2_op.get("addr", 0)
    
    return Instruction(
        address=insn_addr,
        mnemonic=mnemonic,
        operands=operands,
        bytes=bytes.fromhex(r2_op.get("bytes", "")) if r2_op.get("bytes") else b"",
        size=r2_op.get("size", 0),
    )


def parse_string(r2_string: Dict) -> String:
    """Parse r2 string JSON to String object"""
    return String(
        address=r2_string.get("vaddr", 0),
        value=r2_string.get("string", ""),
        length=r2_string.get("length", 0),
        encoding="utf-8",
    )


def parse_segment(r2_seg: Dict) -> Segment:
    """Parse r2 segment JSON to Segment object"""
    return Segment(
        name=r2_seg.get("name", ""),
        address=r2_seg.get("vaddr", 0),
        size=r2_seg.get("vsize", 0),
        flags=r2_seg.get("perm", ""),
    )


def build_cfg_from_blocks(blocks: List[BasicBlock], edges: List[tuple]) -> CFG:
    """Build CFG from blocks and edges"""
    return CFG(
        nodes=blocks,
        edges=edges,
    )

