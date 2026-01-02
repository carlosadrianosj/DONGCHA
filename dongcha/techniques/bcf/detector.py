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
            # BCF uses fake branches based on .bss variables (similar to opaque predicates)
            # Use same approach as OPAQUE detector (which works)
            bss_refs = 0
            bss_ref_addrs = []
            conditional_branches = 0
            
            # Get instructions and check for .bss references
            instructions = backend.get_instructions(func.start, func.end)
            
            for insn in instructions:
                if insn.address == 0:
                    continue
                
                # Check for comparison/branch instructions that might use .bss
                mnemonic_lower = insn.mnemonic.lower()
                if mnemonic_lower in ['cmp', 'test', 'beq', 'bne', 'bgt', 'blt', 'bge', 'ble', 'cbnz', 'cbz', 'tst']:
                    # Method 1: Check xrefs from this instruction to .bss (same as OPAQUE)
                    xrefs = backend.get_xrefs(insn.address)
                    found_bss_ref = False
                    for xref_addr in xrefs:
                        if bss_seg.address <= xref_addr < bss_seg.address + bss_seg.size:
                            bss_refs += 1
                            bss_ref_addrs.append(insn.address)
                            found_bss_ref = True
                            # Count as conditional branch if it's a branch instruction
                            if any(branch in mnemonic_lower for branch in ['b.', 'bne', 'beq', 'bgt', 'blt', 'bge', 'ble', 'cbz', 'cbnz']):
                                conditional_branches += 1
                            break
                    
                    # Method 2: Check if operands reference .bss addresses (same as OPAQUE)
                    if not found_bss_ref:
                        operands_str = ' '.join(str(op) for op in insn.operands).lower()
                        # Look for patterns that might indicate .bss access
                        # In ARM, this could be [sp, #offset] or similar
                        # For now, count any comparison instruction in function with .bss segment
                        # This is a simplified heuristic - real detection needs data flow analysis
                        if bss_seg.address > 0:  # .bss exists
                            # Count comparison instructions as potential BCF indicators
                            # (This is a heuristic - real detection needs better analysis)
                            bss_refs += 1
                            bss_ref_addrs.append(insn.address)
                            if any(branch in mnemonic_lower for branch in ['b.', 'bne', 'beq', 'bgt', 'blt', 'bge', 'ble', 'cbz', 'cbnz']):
                                conditional_branches += 1
            
            # BCF uses many fake conditional branches
            total_bcf_indicators = bss_refs + conditional_branches
            
            # Lower threshold - BCF can have fewer but more significant patterns
            min_bss_refs = self.get_config('min_fake_blocks', 5)  # Lowered from 10
            
            if total_bcf_indicators >= min_bss_refs:
                affected_functions.append({
                    'address': func.address,
                    'name': func.name,
                    'bss_references': bss_refs,
                    'conditional_branches': conditional_branches,
                    'total_indicators': total_bcf_indicators,
                })
                
                # Create evidence
                score = min(1.0, total_bcf_indicators / 30.0)
                confidence = min(1.0, (total_bcf_indicators - min_bss_refs) / 15.0)
                
                evidence_list.append(Evidence(
                    type=EvidenceType.DATA_REF,
                    address=func.address,
                    score=score,
                    confidence=confidence,
                    description=f"Function with {total_bcf_indicators} BCF indicators ({bss_refs} .bss refs, {conditional_branches} conditional branches)",
                    details={
                        'bss_references': bss_refs,
                        'conditional_branches': conditional_branches,
                        'total_indicators': total_bcf_indicators,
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

