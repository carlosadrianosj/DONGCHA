#!/usr/bin/env python3
"""
String Encryption Detection
"""

from typing import List, Optional, Dict
import math
from dongcha.techniques.base import ObfuscationTechnique
from dongcha.core.models import DetectionResult, Evidence, EvidenceType
from dongcha.backends.base import Backend


def calculate_entropy(data: bytes) -> float:
    """Calculate Shannon entropy of data"""
    if not data:
        return 0.0
    
    entropy = 0
    for x in range(256):
        p_x = float(data.count(bytes([x]))) / len(data)
        if p_x > 0:
            entropy += - p_x * math.log2(p_x)
    return entropy


class StringEncryptionTechnique(ObfuscationTechnique):
    """String encryption detection"""
    
    name = "string_encryption"
    description = "String Encryption"
    version = "1.0.0"
    
    def detect(self, backend: Backend, func_addr: Optional[int] = None) -> DetectionResult:
        """Detect string encryption"""
        entropy_threshold = self.get_config('entropy_threshold', 7.5)
        min_string_length = self.get_config('min_string_length', 4)
        
        evidence_list: List[Evidence] = []
        affected_functions = []
        
        # Get .rodata segment (where encrypted strings might be)
        segments = backend.get_segments()
        rodata_seg = next((s for s in segments if '.rodata' in s.name.lower() or '.data' in s.name.lower()), None)
        
        if not rodata_seg:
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
            
            # Look for decrypt loops and high entropy data references
            instructions = backend.get_instructions(func.start, func.end)
            
            # Check for patterns indicating decryption
            decrypt_indicators = 0
            high_entropy_refs = []
            
            # Simple heuristic: look for loops with XOR operations
            xor_count = 0
            loop_indicators = 0
            
            for insn in instructions:
                mnemonic_lower = insn.mnemonic.lower()
                if 'xor' in mnemonic_lower or 'eor' in mnemonic_lower:
                    xor_count += 1
                if mnemonic_lower in ['loop', 'jne', 'jnz', 'jz']:
                    loop_indicators += 1
                
                # Check for references to .rodata with high entropy
                if rodata_seg.address <= insn.address < rodata_seg.address + rodata_seg.size:
                    # Read data at referenced address
                    try:
                        data = backend.read_bytes(insn.address, 32)
                        if len(data) >= min_string_length:
                            entropy = calculate_entropy(data)
                            if entropy >= entropy_threshold:
                                high_entropy_refs.append(insn.address)
                                decrypt_indicators += 1
                    except Exception:
                        pass
            
            # Heuristic: function with XOR operations in loops and high entropy data
            if xor_count > 5 and loop_indicators > 2 and decrypt_indicators > 0:
                affected_functions.append({
                    'address': func.address,
                    'name': func.name,
                    'xor_operations': xor_count,
                    'loop_indicators': loop_indicators,
                    'high_entropy_refs': len(high_entropy_refs),
                })
                
                # Create evidence
                score = min(1.0, (decrypt_indicators + xor_count / 10.0) / 2.0)
                confidence = min(1.0, decrypt_indicators / 5.0)
                
                evidence_list.append(Evidence(
                    type=EvidenceType.PATTERN,
                    address=func.address,
                    score=score,
                    confidence=confidence,
                    description=f"Potential string decryption function with {xor_count} XOR ops and {len(high_entropy_refs)} high-entropy refs",
                    details={
                        'xor_count': xor_count,
                        'loop_indicators': loop_indicators,
                        'high_entropy_refs': len(high_entropy_refs),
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
    
    def extract_strings(self, backend: Backend, func_addr: int) -> Dict[int, str]:
        """Extract decrypted strings from function"""
        # TODO: Implement string extraction via emulation
        return {}

