#!/usr/bin/env python3
"""
Instruction Substitution Detection
"""

from typing import List, Optional
from dongcha.techniques.base import ObfuscationTechnique
from dongcha.core.models import DetectionResult, Evidence, EvidenceType
from dongcha.backends.base import Backend


class InstructionSubTechnique(ObfuscationTechnique):
    """Instruction substitution detection"""
    
    name = "instruction_sub"
    description = "Instruction Substitution (SUB)"
    version = "1.0.0"
    
    def detect(self, backend: Backend, func_addr: Optional[int] = None) -> DetectionResult:
        """Detect instruction substitution"""
        # Instruction substitution often involves:
        # - Complex sequences replacing simple operations
        # - MBA-like patterns
        # - Unusual instruction combinations
        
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
            
            instructions = backend.get_instructions(func.start, func.end)
            
            # Heuristic: look for complex instruction sequences
            # that could be simplified (indicates substitution)
            complex_sequences = 0
            
            if len(instructions) < 4:
                continue
            
            # Check for patterns like: mov + add + xor + and (could be simple add)
            # ARM64: mov, add, sub, eor, and, orr, lsl, lsr, asr
            for i in range(len(instructions) - 3):
                seq = instructions[i:i+4]
                mnemonics = [insn.mnemonic.lower() for insn in seq]
                
                # Pattern: multiple arithmetic/bitwise ops in sequence
                arith_ops = ['add', 'sub', 'xor', 'and', 'or', 'shl', 'shr', 'eor', 'orr', 'bic', 'mvn', 'lsl', 'lsr', 'asr', 'mov']
                if sum(1 for m in mnemonics if any(op in m for op in arith_ops)) >= 3:
                    complex_sequences += 1
            
            # Lower threshold - even 3+ complex sequences is suspicious
            if complex_sequences >= 3:
                affected_functions.append({
                    'address': func.address,
                    'name': func.name,
                    'complex_sequences': complex_sequences,
                })
                
                score = min(1.0, complex_sequences / 20.0)
                confidence = 0.6  # Moderate confidence
                
                evidence_list.append(Evidence(
                    type=EvidenceType.PATTERN,
                    address=func.address,
                    score=score,
                    confidence=confidence,
                    description=f"Function with {complex_sequences} complex instruction sequences",
                    details={
                        'complex_sequences': complex_sequences,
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
        """Simplify substituted instructions using GAMBA++"""
        # TODO: Integrate with GAMBA++ for simplification
        return False

