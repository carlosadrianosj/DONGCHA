#!/usr/bin/env python3
"""
Base Backend Interface

Defines the contract that all backends must implement.
This abstraction allows DONGCHA to work with different RE tools.
"""

from abc import ABC, abstractmethod
from typing import List, Optional, Dict, Any
from dataclasses import dataclass


@dataclass
class Function:
    """Represents a function in the binary"""
    address: int
    name: str
    size: int
    start: int
    end: int


@dataclass
class BasicBlock:
    """Represents a basic block"""
    address: int
    size: int
    start: int
    end: int
    instructions: List[int]  # Instruction addresses


@dataclass
class Instruction:
    """Represents a single instruction"""
    address: int
    mnemonic: str
    operands: List[str]
    bytes: bytes
    size: int


@dataclass
class CFG:
    """Control Flow Graph"""
    nodes: List[BasicBlock]
    edges: List[tuple]  # (from_addr, to_addr)
    
    def get_predecessors(self, block_addr: int) -> List[int]:
        """Get predecessor block addresses"""
        return [src for src, dst in self.edges if dst == block_addr]
    
    def get_successors(self, block_addr: int) -> List[int]:
        """Get successor block addresses"""
        return [dst for src, dst in self.edges if src == block_addr]
    
    def get_predecessor_count(self, block_addr: int) -> int:
        """Count predecessors of a block"""
        return len(self.get_predecessors(block_addr))
    
    def get_successor_count(self, block_addr: int) -> int:
        """Count successors of a block"""
        return len(self.get_successors(block_addr))


@dataclass
class String:
    """Represents a string in the binary"""
    address: int
    value: str
    length: int
    encoding: str = "utf-8"


@dataclass
class Segment:
    """Represents a segment/section"""
    name: str
    address: int
    size: int
    flags: str  # rwx permissions


class Backend(ABC):
    """
    Abstract base class for all backends.
    
    All backends must implement this interface to work with DONGCHA.
    This allows the framework to work with IDA Pro, Ghidra, Radare2, etc.
    """
    
    def __init__(self, binary_path: Optional[str] = None):
        """
        Initialize backend.
        
        Args:
            binary_path: Path to binary (optional, some backends work on open files)
        """
        self.binary_path = binary_path
        self.arch: Optional[str] = None
        self.bits: Optional[int] = None
    
    @abstractmethod
    def get_functions(self) -> List[Function]:
        """
        Get all functions in the binary.
        
        Returns:
            List of Function objects
        """
        pass
    
    @abstractmethod
    def get_basic_blocks(self, func_addr: int) -> List[BasicBlock]:
        """
        Get basic blocks for a function.
        
        Args:
            func_addr: Function address
            
        Returns:
            List of BasicBlock objects
        """
        pass
    
    @abstractmethod
    def get_instructions(self, start: int, end: int) -> List[Instruction]:
        """
        Get instructions in an address range.
        
        Args:
            start: Start address
            end: End address
            
        Returns:
            List of Instruction objects
        """
        pass
    
    @abstractmethod
    def get_cfg(self, func_addr: int) -> CFG:
        """
        Get Control Flow Graph for a function.
        
        Args:
            func_addr: Function address
            
        Returns:
            CFG object
        """
        pass
    
    @abstractmethod
    def get_xrefs(self, addr: int) -> List[int]:
        """
        Get cross-references to an address.
        
        Args:
            addr: Address to get xrefs for
            
        Returns:
            List of referencing addresses
        """
        pass
    
    @abstractmethod
    def get_strings(self) -> List[String]:
        """
        Get all strings in the binary.
        
        Returns:
            List of String objects
        """
        pass
    
    @abstractmethod
    def get_segments(self) -> List[Segment]:
        """
        Get all segments/sections in the binary.
        
        Returns:
            List of Segment objects
        """
        pass
    
    @abstractmethod
    def read_bytes(self, addr: int, size: int) -> bytes:
        """
        Read bytes from the binary.
        
        Args:
            addr: Address to read from
            size: Number of bytes to read
            
        Returns:
            Bytes read
        """
        pass
    
    def patch_bytes(self, addr: int, data: bytes) -> bool:
        """
        Patch bytes in the binary (optional).
        
        Args:
            addr: Address to patch
            data: Bytes to write
            
        Returns:
            True if patching succeeded, False otherwise
        """
        return False
    
    def get_function_at(self, addr: int) -> Optional[Function]:
        """
        Get function containing an address.
        
        Args:
            addr: Address within function
            
        Returns:
            Function object or None
        """
        if addr == 0:
            return None
        for func in self.get_functions():
            if func and func.start <= addr < func.end:
                return func
        return None
    
    def get_function_name(self, addr: int) -> Optional[str]:
        """
        Get function name by address.
        
        Args:
            addr: Function address
            
        Returns:
            Function name or None
        """
        func = self.get_function_at(addr)
        if func and func.address == addr:
            return func.name
        return None
    
    def close(self):
        """
        Close backend connection (if needed).
        Override in subclasses that need cleanup.
        """
        pass

