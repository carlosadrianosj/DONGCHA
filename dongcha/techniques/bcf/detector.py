#!/usr/bin/env python3
"""
Bogus Control Flow Detection
"""

from typing import List, Optional
from dongcha.techniques.base import ObfuscationTechnique
from dongcha.core.models import DetectionResult, Evidence, EvidenceType
from dongcha.backends.base import Backend


class BCFTechnique(ObfuscationTechnique):
    """Bogus Control Flow detection"""
    
    name = "bcf"
    description = "Bogus Control Flow"
    version = "1.0.0"
    
    def detect(self, backend: Backend, func_addr: Optional[int] = None) -> DetectionResult:
        """Detect Bogus Control Flow"""
        min_bss_refs = self.get_config('min_fake_blocks', 10)
        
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
            
            # Count .bss references in function
            bss_refs = 0
            bss_ref_addrs = []
            
            # Get instructions and check for .bss references
            instructions = backend.get_instructions(func.start, func.end)
            for insn in instructions:
                # Check operands for .bss references
                for operand in insn.operands:
                    # Simple heuristic: check if operand might reference .bss
                    # In real implementation, would parse operand properly
                    try:
                        # Try to extract address from operand
                        if 'bss' in str(operand).lower():
                            bss_refs += 1
                            bss_ref_addrs.append(insn.address)
                            break
                    except Exception:
                        pass
            
            if bss_refs >= min_bss_refs:
                affected_functions.append({
                    'address': func.address,
                    'name': func.name,
                    'bss_references': bss_refs,
                })
                
                # Create evidence
                score = min(1.0, bss_refs / 50.0)
                confidence = min(1.0, (bss_refs - min_bss_refs) / 20.0)
                
                evidence_list.append(Evidence(
                    type=EvidenceType.DATA_REF,
                    address=func.address,
                    score=score,
                    confidence=confidence,
                    description=f"Function with {bss_refs} .bss references",
                    details={
                        'bss_references': bss_refs,
                        'threshold': min_bss_refs,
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

