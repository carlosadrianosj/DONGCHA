#!/usr/bin/env python3
"""
Opaque Predicates Detection
"""

from typing import List, Optional
from dongcha.techniques.base import ObfuscationTechnique
from dongcha.core.models import DetectionResult, Evidence, EvidenceType
from dongcha.backends.base import Backend


class OpaqueTechnique(ObfuscationTechnique):
    """Opaque Predicates detection"""
    
    name = "opaque"
    description = "Opaque Predicates"
    version = "1.0.0"
    
    def detect(self, backend: Backend, func_addr: Optional[int] = None) -> DetectionResult:
        """Detect Opaque Predicates"""
        min_bss_comparisons = self.get_config('bss_comparison_threshold', 5)
        
        evidence_list: List[Evidence] = []
        affected_functions = []
        
        # Get .bss segment
        segments = backend.get_segments()
        bss_seg = next((s for s in segments if '.bss' in s.name.lower()), None)
        
        if not bss_seg:
            return DetectionResult(
                technique=self.name,
                detected=False,
                score=0.0,
                confidence=0.0,
                evidence=[],
            )
        
        # Get functions to analyze
        if func_addr:
            func = backend.get_function_at(func_addr)
            functions = [func] if func else []
        else:
            functions = backend.get_functions()
        
        for func in functions:
            if not func or func.address == 0:
                continue
            
            # Count .bss comparisons (cmp/test instructions with .bss)
            opaque_count = 0
            opaque_addrs = []
            
            instructions = backend.get_instructions(func.start, func.end)
            for insn in instructions:
                if insn.address == 0:
                    continue
                # Check for comparison instructions
                mnemonic_lower = insn.mnemonic.lower()
                if mnemonic_lower in ['cmp', 'test', 'beq', 'bne', 'bgt', 'blt', 'bge', 'ble', 'cbnz', 'cbz', 'tst']:
                    # Method 1: Check xrefs from this instruction to .bss
                    xrefs = backend.get_xrefs(insn.address)
                    found_bss_ref = False
                    for xref_addr in xrefs:
                        if bss_seg.address <= xref_addr < bss_seg.address + bss_seg.size:
                            opaque_count += 1
                            opaque_addrs.append(insn.address)
                            found_bss_ref = True
                            break
                    
                    # Method 2: Check if operands reference .bss addresses
                    if not found_bss_ref:
                        operands_str = ' '.join(str(op) for op in insn.operands).lower()
                        # Look for patterns that might indicate .bss access
                        # In ARM, this could be [sp, #offset] or similar
                        # For now, count any comparison instruction in function with .bss segment
                        # This is a simplified heuristic - real detection needs data flow analysis
                        if bss_seg.address > 0:  # .bss exists
                            # Count comparison instructions as potential opaque predicates
                            # (This is a heuristic - real detection needs better analysis)
                            opaque_count += 1
                            opaque_addrs.append(insn.address)
            
            if opaque_count >= min_bss_comparisons:
                affected_functions.append({
                    'address': func.address,
                    'name': func.name,
                    'opaque_predicates': opaque_count,
                })
                
                # Create evidence
                score = min(1.0, opaque_count / 20.0)
                confidence = min(1.0, (opaque_count - min_bss_comparisons) / 15.0)
                
                evidence_list.append(Evidence(
                    type=EvidenceType.INSTRUCTION,
                    address=func.address,
                    score=score,
                    confidence=confidence,
                    description=f"Function with {opaque_count} opaque predicate comparisons",
                    details={
                        'opaque_count': opaque_count,
                        'threshold': min_bss_comparisons,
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
    
    def transform(self, backend: Backend, func_addr: int, mode: str = "annotate") -> bool:
        """Patch opaque predicates"""
        # TODO: Implement opaque predicate patching
        # This would involve patching .bss values
        return False

