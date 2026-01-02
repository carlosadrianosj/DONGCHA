#!/usr/bin/env python3
"""
MBA Expression Detection
"""

from typing import List, Optional
from dongcha.techniques.base import ObfuscationTechnique
from dongcha.core.models import DetectionResult, Evidence, EvidenceType
from dongcha.backends.base import Backend


class MBATechnique(ObfuscationTechnique):
    """MBA expression detection"""
    
    name = "mba"
    description = "Mixed Boolean-Arithmetic (MBA) Expressions"
    version = "1.0.0"
    
    def detect(self, backend: Backend, func_addr: Optional[int] = None) -> DetectionResult:
        """Detect MBA expressions"""
        bitwise_threshold = self.get_config('bitwise_density_threshold', 0.3)
        min_instructions = self.get_config('min_expression_complexity', 20)  # Reduced from 50
        
        # ARM64 bitwise operations
        bitwise_ops = [
            'xor', 'and', 'or', 'not', 'shl', 'shr', 'sar', 'rol', 'ror',
            'eor', 'bic', 'mvn', 'lsl', 'lsr', 'asr', 'ror',
            'and', 'orr', 'orn', 'eor', 'bic', 'mvn',
            'tst', 'teq',  # Test operations (bitwise)
        ]
        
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
            
            # Get instructions
            instructions = backend.get_instructions(func.start, func.end)
            
            # Skip if too few instructions
            if len(instructions) < 5:
                continue
            
            # Count bitwise operations
            bitwise_count = 0
            bitwise_addrs = []
            
            for insn in instructions:
                mnemonic_lower = insn.mnemonic.lower()
                # Check if mnemonic contains any bitwise operation
                if any(op in mnemonic_lower for op in bitwise_ops):
                    bitwise_count += 1
                    bitwise_addrs.append(insn.address)
            
            # Calculate density
            density = bitwise_count / len(instructions) if instructions else 0.0
            
            # Adaptive threshold based on function size
            effective_threshold = bitwise_threshold
            if len(instructions) < 20:
                effective_threshold = bitwise_threshold * 0.7  # 30% lower for small functions
            elif len(instructions) < 30:
                effective_threshold = bitwise_threshold * 0.85  # 15% lower for medium functions
            
            # Also check absolute count for very dense functions
            has_high_bitwise_count = bitwise_count >= 10  # At least 10 bitwise ops
            
            if density >= effective_threshold or has_high_bitwise_count:
                affected_functions.append({
                    'address': func.address,
                    'name': func.name,
                    'bitwise_density': density,
                    'bitwise_count': bitwise_count,
                    'total_instructions': len(instructions),
                })
                
                # Create evidence
                score = min(1.0, density / 0.5)  # Normalize
                confidence = min(1.0, (density - bitwise_threshold) / 0.2)
                
                evidence_list.append(Evidence(
                    type=EvidenceType.PATTERN,
                    address=func.address,
                    score=score,
                    confidence=confidence,
                    description=f"High bitwise operation density: {density:.2%}",
                    details={
                        'bitwise_density': density,
                        'bitwise_count': bitwise_count,
                        'total_instructions': len(instructions),
                        'threshold': bitwise_threshold,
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
        """Simplify MBA expressions using GAMBA++"""
        # TODO: Integrate with GAMBA++ for simplification
        return False

