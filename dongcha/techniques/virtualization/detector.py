#!/usr/bin/env python3
"""
Virtualization (VM-based) Obfuscation Detection
"""

from typing import List, Optional
from dongcha.techniques.base import ObfuscationTechnique
from dongcha.core.models import DetectionResult, Evidence, EvidenceType
from dongcha.backends.base import Backend


class VirtualizationTechnique(ObfuscationTechnique):
    """VM-based obfuscation detection"""
    
    name = "virtualization"
    description = "Virtualization (VM-based Obfuscation)"
    version = "1.0.0"
    
    def detect(self, backend: Backend, func_addr: Optional[int] = None) -> DetectionResult:
        """Detect VM-based obfuscation"""
        dispatcher_threshold = self.get_config('dispatcher_threshold', 15)
        handler_table_min_size = self.get_config('handler_table_min_size', 10)
        
        evidence_list: List[Evidence] = []
        affected_functions = []
        
        # Get functions to analyze
        if func_addr:
            func = backend.get_function_at(func_addr)
            functions = [func] if func else []
        else:
            functions = backend.get_functions()
        
        for func in functions:
            if not func or func.address == 0:
                continue
            
            cfg = backend.get_cfg(func.address)
            instructions = backend.get_instructions(func.start, func.end)
            
            # Heuristics for VM-based obfuscation:
            # 1. High density of indirect jumps/calls
            # 2. Dispatcher-like pattern
            # 3. Handler table patterns
            
            indirect_jumps = 0
            indirect_calls = 0
            
            for insn in instructions:
                mnemonic_lower = insn.mnemonic.lower()
                # Check for indirect jumps/calls
                if any(op in ' '.join(insn.operands) for op in ['[', 'ptr']):
                    if 'jmp' in mnemonic_lower or 'br' in mnemonic_lower:
                        indirect_jumps += 1
                    elif 'call' in mnemonic_lower or 'bl' in mnemonic_lower:
                        indirect_calls += 1
            
            # Calculate indirect jump/call density
            total_insns = len(instructions)
            if total_insns == 0:
                continue
            
            indirect_density = (indirect_jumps + indirect_calls) / total_insns
            
            # Check for dispatcher pattern (similar to CFF but different characteristics)
            max_preds = 0
            for block in cfg.nodes:
                pred_count = cfg.get_predecessor_count(block.address)
                if pred_count > max_preds:
                    max_preds = pred_count
            
            # VM obfuscation indicators
            vm_score = 0.0
            if indirect_density > 0.2:
                vm_score += 0.4
            if max_preds >= dispatcher_threshold:
                vm_score += 0.3
            if indirect_jumps > 10:
                vm_score += 0.3
            
            if vm_score >= 0.5:
                affected_functions.append({
                    'address': func.address,
                    'name': func.name,
                    'indirect_jumps': indirect_jumps,
                    'indirect_calls': indirect_calls,
                    'indirect_density': indirect_density,
                    'max_predecessors': max_preds,
                })
                
                evidence_list.append(Evidence(
                    type=EvidenceType.PATTERN,
                    address=func.address,
                    score=vm_score,
                    confidence=min(0.7, vm_score),  # Lower confidence for VM detection
                    description=f"Potential VM-based obfuscation (indirect density: {indirect_density:.2%})",
                    details={
                        'indirect_jumps': indirect_jumps,
                        'indirect_calls': indirect_calls,
                        'indirect_density': indirect_density,
                        'max_predecessors': max_preds,
                    },
                ))
        
        detected = len(affected_functions) > 0
        if detected:
            avg_score = sum(e.score for e in evidence_list) / len(evidence_list) if evidence_list else 0.0
            avg_confidence = sum(e.confidence for e in evidence_list) / len(evidence_list) if evidence_list else 0.0
        else:
            avg_score = 0.0
            avg_confidence = 0.0
        
        return DetectionResult(
            technique=self.name,
            detected=detected,
            score=avg_score,
            confidence=avg_confidence,
            targets=affected_functions,
            evidence=evidence_list,
        )

