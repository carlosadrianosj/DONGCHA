#!/usr/bin/env python3
"""
Dead Code Detection
"""

from typing import List, Optional
from dongcha.techniques.base import ObfuscationTechnique
from dongcha.core.models import DetectionResult, Evidence, EvidenceType
from dongcha.backends.base import Backend


class DeadCodeTechnique(ObfuscationTechnique):
    """Dead Code detection"""
    
    name = "dead_code"
    description = "Dead Code / Unreachable Blocks"
    version = "1.0.0"
    
    def detect(self, backend: Backend, func_addr: Optional[int] = None) -> DetectionResult:
        """Detect Dead Code"""
        # Note: Accurate dead code detection requires symbolic execution
        # This is a simplified heuristic-based detection
        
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
            
            # Get CFG
            cfg = backend.get_cfg(func.address)
            
            # Find blocks with no predecessors (except entry)
            # Also check for blocks that are never reached from entry
            unreachable = []
            entry_addr = func.address
            
            # BFS from entry to find reachable blocks
            reachable = set()
            queue = [entry_addr]
            
            while queue:
                current = queue.pop(0)
                if current in reachable:
                    continue
                reachable.add(current)
                
                succs = cfg.get_successors(current)
                for succ in succs:
                    if succ not in reachable:
                        queue.append(succ)
            
            # Blocks not in reachable set are unreachable
            for block in cfg.nodes:
                if block.address == entry_addr:
                    continue
                
                if block.address not in reachable:
                    unreachable.append(block.address)
                else:
                    # Also check if block has no predecessors (except entry)
                    preds = cfg.get_predecessors(block.address)
                    if not preds:
                        unreachable.append(block.address)
            
            # Lower threshold - even 1 unreachable block is suspicious
            if unreachable:
                affected_functions.append({
                    'address': func.address,
                    'name': func.name,
                    'unreachable_blocks': len(unreachable),
                    'total_blocks': len(cfg.nodes),
                })
                
                # Create evidence
                ratio = len(unreachable) / len(cfg.nodes) if cfg.nodes else 0.0
                score = min(1.0, ratio)
                confidence = 0.5  # Lower confidence for heuristic detection
                
                evidence_list.append(Evidence(
                    type=EvidenceType.BLOCK,
                    address=func.address,
                    score=score,
                    confidence=confidence,
                    description=f"Function with {len(unreachable)} potentially unreachable blocks",
                    details={
                        'unreachable_count': len(unreachable),
                        'total_blocks': len(cfg.nodes),
                        'ratio': ratio,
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

