#!/usr/bin/env python3
"""
Feature Extractor

Extracts standardized features from functions for obfuscation analysis.
"""

from dataclasses import dataclass, field
from typing import List, Dict, Any
from dongcha.backends.base import Backend, Function, CFG


@dataclass
class FunctionFeatures:
    """Features extracted from a function"""
    func_addr: int
    func_name: str
    
    # CFG features
    num_blocks: int = 0
    num_edges: int = 0
    num_back_edges: int = 0
    cyclomatic_complexity: int = 0
    max_predecessors: int = 0
    max_successors: int = 0
    
    # Instruction features
    total_instructions: int = 0
    bitwise_density: float = 0.0
    jump_density: float = 0.0
    call_density: float = 0.0
    
    # Data features
    string_refs: int = 0
    bss_refs: int = 0
    rodata_refs: int = 0
    
    # Call features
    fan_in: int = 0
    fan_out: int = 0
    api_calls: List[str] = field(default_factory=list)
    
    # Patterns
    suspicious_patterns: List[str] = field(default_factory=list)


class FeatureExtractor:
    """Extract features from functions"""
    
    def __init__(self, backend: Backend):
        """Initialize feature extractor"""
        self.backend = backend
        self._bitwise_ops = ['xor', 'and', 'or', 'not', 'shl', 'shr', 'sar', 'rol', 'ror', 'eor', 'bic', 'mvn']
        self._jump_ops = ['jmp', 'je', 'jne', 'jz', 'jnz', 'jg', 'jl', 'jge', 'jle', 'ja', 'jb', 'jae', 'jbe', 'br', 'b', 'bl']
        self._call_ops = ['call', 'bl', 'blr']
    
    def extract(self, func: Function) -> FunctionFeatures:
        """Extract features from a function"""
        features = FunctionFeatures(
            func_addr=func.address,
            func_name=func.name,
        )
        
        # Get CFG
        cfg = self.backend.get_cfg(func.address)
        features.num_blocks = len(cfg.nodes)
        features.num_edges = len(cfg.edges)
        
        # Calculate cyclomatic complexity
        features.cyclomatic_complexity = features.num_edges - features.num_blocks + 2
        
        # Find max predecessors/successors
        for block in cfg.nodes:
            pred_count = cfg.get_predecessor_count(block.address)
            succ_count = cfg.get_successor_count(block.address)
            
            if pred_count > features.max_predecessors:
                features.max_predecessors = pred_count
            if succ_count > features.max_successors:
                features.max_successors = succ_count
        
        # Get instructions
        instructions = self.backend.get_instructions(func.start, func.end)
        features.total_instructions = len(instructions)
        
        if instructions:
            # Calculate densities
            bitwise_count = 0
            jump_count = 0
            call_count = 0
            
            for insn in instructions:
                mnemonic_lower = insn.mnemonic.lower()
                
                if any(op in mnemonic_lower for op in self._bitwise_ops):
                    bitwise_count += 1
                if any(op in mnemonic_lower for op in self._jump_ops):
                    jump_count += 1
                if any(op in mnemonic_lower for op in self._call_ops):
                    call_count += 1
            
            features.bitwise_density = bitwise_count / len(instructions)
            features.jump_density = jump_count / len(instructions)
            features.call_density = call_count / len(instructions)
        
        # Get segments for data reference counting
        segments = self.backend.get_segments()
        bss_seg = next((s for s in segments if '.bss' in s.name.lower()), None)
        rodata_seg = next((s for s in segments if '.rodata' in s.name.lower() or '.data' in s.name.lower()), None)
        
        # Count data references
        for insn in instructions:
            if bss_seg and bss_seg.address <= insn.address < bss_seg.address + bss_seg.size:
                features.bss_refs += 1
            if rodata_seg and rodata_seg.address <= insn.address < rodata_seg.address + rodata_seg.size:
                features.rodata_refs += 1
        
        # Get strings
        strings = self.backend.get_strings()
        features.string_refs = len([s for s in strings if func.start <= s.address < func.end])
        
        # Get xrefs for fan-in
        features.fan_in = len(self.backend.get_xrefs(func.address))
        
        # Count calls for fan-out
        for insn in instructions:
            if any(op in insn.mnemonic.lower() for op in self._call_ops):
                features.fan_out += 1
        
        return features
    
    def extract_all(self, functions: List[Function]) -> Dict[int, FunctionFeatures]:
        """Extract features from multiple functions"""
        return {func.address: self.extract(func) for func in functions}

