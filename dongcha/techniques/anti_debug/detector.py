#!/usr/bin/env python3
"""
Anti-Debug / Anti-Analysis Detection
"""

from typing import List, Optional
from dongcha.techniques.base import ObfuscationTechnique
from dongcha.core.models import DetectionResult, Evidence, EvidenceType
from dongcha.backends.base import Backend


class AntiDebugTechnique(ObfuscationTechnique):
    """Anti-debug and anti-analysis detection"""
    
    name = "anti_debug"
    description = "Anti-Debug / Anti-Analysis"
    version = "1.0.0"
    
    # Common anti-debug patterns
    ANTIDEBUG_PATTERNS = {
        'ptrace': ['ptrace', 'PTRACE'],
        'isdebuggerpresent': ['IsDebuggerPresent', 'isdebuggerpresent'],
        'checkremotedebuggerpresent': ['CheckRemoteDebuggerPresent'],
        'ntqueryinformationprocess': ['NtQueryInformationProcess', 'ZwQueryInformationProcess'],
        'timing': ['rdtsc', 'cpuid'],
        'frida': ['frida', 'gumjs'],
        'hook': ['substrate', 'xposed'],
    }
    
    def detect(self, backend: Backend, func_addr: Optional[int] = None) -> DetectionResult:
        """Detect anti-debug techniques"""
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
            strings = backend.get_strings()
            
            # Check for anti-debug patterns
            detected_patterns = []
            pattern_addrs = []
            
            # Check instruction patterns
            for insn in instructions:
                mnemonic_lower = insn.mnemonic.lower()
                operands_str = ' '.join(insn.operands).lower()
                
                # Check for timing checks (ARM64: mrs for system registers)
                if mnemonic_lower in ['rdtsc', 'cpuid', 'mrs']:
                    detected_patterns.append('timing')
                    pattern_addrs.append(insn.address)
            
            # Check for imports/calls to anti-debug APIs
            # Look for function names in the function
            func_name_lower = func.name.lower()
            for pattern_name, patterns in self.ANTIDEBUG_PATTERNS.items():
                if any(p.lower() in func_name_lower for p in patterns):
                    if pattern_name not in detected_patterns:
                        detected_patterns.append(pattern_name)
            
            # Check string references for API names
            for string in strings:
                str_lower = string.value.lower()
                for pattern_name, patterns in self.ANTIDEBUG_PATTERNS.items():
                    if any(p.lower() in str_lower for p in patterns):
                        if pattern_name not in detected_patterns:
                            detected_patterns.append(pattern_name)
            
            # Check for ptrace in function name (common pattern)
            if 'ptrace' in func_name_lower or 'anti' in func_name_lower or 'debug' in func_name_lower:
                if 'ptrace' not in detected_patterns:
                    detected_patterns.append('ptrace')
            
            if detected_patterns:
                affected_functions.append({
                    'address': func.address,
                    'name': func.name,
                    'patterns': detected_patterns,
                })
                
                # Create evidence
                score = min(1.0, len(detected_patterns) / 3.0)
                confidence = 0.8 if len(detected_patterns) > 1 else 0.6
                
                evidence_list.append(Evidence(
                    type=EvidenceType.PATTERN,
                    address=func.address,
                    score=score,
                    confidence=confidence,
                    description=f"Anti-debug patterns detected: {', '.join(detected_patterns)}",
                    details={
                        'patterns': detected_patterns,
                        'pattern_count': len(detected_patterns),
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

