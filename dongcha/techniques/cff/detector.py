#!/usr/bin/env python3
"""
Control Flow Flattening Detection

Detects CFF by identifying dispatcher blocks with high predecessor counts.
"""

from typing import List, Optional
from dongcha.techniques.base import ObfuscationTechnique, TransformMode
from dongcha.core.models import DetectionResult, Evidence, EvidenceType, Metrics
from dongcha.backends.base import Backend


class CFFTechnique(ObfuscationTechnique):
    """Control Flow Flattening detection and deobfuscation"""
    
    name = "cff"
    description = "Control Flow Flattening (CFF/FLA)"
    version = "1.0.0"
    
    def detect(self, backend: Backend, func_addr: Optional[int] = None) -> DetectionResult:
        """Detect Control Flow Flattening"""
        min_dispatcher_predecessors = self.get_config('min_dispatcher_predecessors', 5)  # Lowered threshold
        min_blocks = self.get_config('min_blocks_for_detection', 10)  # Lowered threshold
        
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
            if not cfg:
                continue
            if len(cfg.nodes) < min_blocks:
                # Debug: log why function was skipped
                if len(cfg.nodes) > 0:
                    pass  # Too few blocks, skip silently
                continue
            
            # Find dispatcher (block with most predecessors)
            # Also check for blocks with many successors (switch dispatcher)
            max_preds = 0
            max_succs = 0
            dispatcher_addr = None
            
            for block in cfg.nodes:
                if block.address == 0:
                    continue
                pred_count = cfg.get_predecessor_count(block.address)
                succ_count = cfg.get_successor_count(block.address)
                
                if pred_count > max_preds:
                    max_preds = pred_count
                    dispatcher_addr = block.address
                
                if succ_count > max_succs:
                    max_succs = succ_count
                    if not dispatcher_addr:
                        dispatcher_addr = block.address
            
            # CFF pattern: dispatcher with many predecessors OR many successors (switch table)
            # Lowered threshold and added alternative check
            if max_preds >= min_dispatcher_predecessors or (max_succs >= 5 and len(cfg.nodes) >= min_blocks):
                # CFF detected
                # Use max_preds or max_succs for score calculation
                max_connections = max(max_preds, max_succs)
                
                affected_functions.append({
                    'address': func.address,
                    'name': func.name,
                    'dispatcher': dispatcher_addr,
                    'dispatcher_predecessors': max_preds,
                    'dispatcher_successors': max_succs,
                    'total_blocks': len(cfg.nodes),
                })
                
                # Create evidence
                score = min(1.0, max_connections / 30.0)  # Normalize to 0-1
                confidence = min(1.0, (max_connections - min_dispatcher_predecessors) / 15.0)
                
                evidence_list.append(Evidence(
                    type=EvidenceType.BLOCK,
                    address=dispatcher_addr or func.address,
                    score=score,
                    confidence=confidence,
                    description=f"Dispatcher block with {max_preds} predecessors",
                    details={
                        'predecessor_count': max_preds,
                        'total_blocks': len(cfg.nodes),
                        'threshold': min_dispatcher_predecessors,
                    },
                ))
        
        # Calculate aggregated scores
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
    
    def transform(
        self,
        backend: Backend,
        func_addr: int,
        mode: str = "annotate"
    ) -> bool:
        """Deobfuscate CFF"""
        # TODO: Implement CFF deobfuscation
        # This would involve:
        # 1. Identifying state transitions
        # 2. Rebuilding natural control flow
        # 3. Removing dispatcher jumps
        return False

