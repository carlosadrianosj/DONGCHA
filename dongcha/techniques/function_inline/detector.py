#!/usr/bin/env python3
"""
Function Inlining/Outlining Detection
"""

from typing import List, Optional
from dongcha.techniques.base import ObfuscationTechnique
from dongcha.core.models import DetectionResult, Evidence, EvidenceType
from dongcha.backends.base import Backend


class FunctionInlineTechnique(ObfuscationTechnique):
    """Function inlining/outlining detection"""
    
    name = "function_inline"
    description = "Function Inlining/Outlining"
    version = "1.0.0"
    
    def detect(self, backend: Backend, func_addr: Optional[int] = None) -> DetectionResult:
        """Detect function inlining/outlining"""
        # Inlining: function with unusually high complexity
        # Outlining: function split into multiple small functions
        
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
            
            # Calculate complexity metrics
            num_blocks = len(cfg.nodes)
            num_instructions = len(instructions)
            num_edges = len(cfg.edges)
            
            # Cyclomatic complexity approximation
            cyclomatic = num_edges - num_blocks + 2
            
            # Heuristic: unusually high complexity might indicate inlining
            # Or unusually low complexity with many small functions might indicate outlining
            avg_func_size = sum(f.size for f in backend.get_functions()) / len(backend.get_functions()) if backend.get_functions() else 0
            
            is_suspicious = False
            reason = ""
            
            if num_blocks > 100 and cyclomatic > 50:
                is_suspicious = True
                reason = "High complexity (possible inlining)"
            elif func.size < avg_func_size * 0.3 and num_blocks < 5:
                is_suspicious = True
                reason = "Unusually small function (possible outlining)"
            
            if is_suspicious:
                affected_functions.append({
                    'address': func.address,
                    'name': func.name,
                    'complexity': cyclomatic,
                    'blocks': num_blocks,
                    'instructions': num_instructions,
                })
                
                score = min(1.0, cyclomatic / 100.0) if cyclomatic > 50 else 0.6
                confidence = 0.5  # Lower confidence for heuristics
                
                evidence_list.append(Evidence(
                    type=EvidenceType.FEATURE,
                    address=func.address,
                    score=score,
                    confidence=confidence,
                    description=f"{reason}: {cyclomatic} complexity, {num_blocks} blocks",
                    details={
                        'complexity': cyclomatic,
                        'blocks': num_blocks,
                        'instructions': num_instructions,
                        'reason': reason,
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

