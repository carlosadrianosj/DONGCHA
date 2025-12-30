#!/usr/bin/env python3
"""
Core data models for DONGCHA framework

Defines Evidence, DetectionResult, AnalysisReport, and Metrics classes
that form the foundation of the detection and reporting system.
"""

from dataclasses import dataclass, field
from typing import Dict, List, Optional, Any
from enum import Enum
from datetime import datetime
import json
from pathlib import Path


class EvidenceType(Enum):
    """Types of evidence for obfuscation detection"""
    BLOCK = "block"
    INSTRUCTION = "instruction"
    PATTERN = "pattern"
    FEATURE = "feature"
    CALL = "call"
    DATA_REF = "data_ref"
    STRING = "string"
    SEGMENT = "segment"


class TransformMode(Enum):
    """Modes for obfuscation transformation"""
    ANNOTATE = "annotate"      # Only mark/comment
    NORMALIZE = "normalize"    # Normalize without modifying binary
    PATCH = "patch"           # Modify binary directly


@dataclass
class Evidence:
    """Evidence of obfuscation technique"""
    type: EvidenceType
    address: int
    score: float              # 0.0 to 1.0
    confidence: float         # 0.0 to 1.0
    description: str
    details: Dict[str, Any] = field(default_factory=dict)
    snippet: Optional[str] = None  # Code snippet if available
    
    def to_dict(self) -> Dict:
        """Convert to dictionary"""
        return {
            "type": self.type.value,
            "address": hex(self.address),
            "score": self.score,
            "confidence": self.confidence,
            "description": self.description,
            "details": self.details,
            "snippet": self.snippet,
        }


@dataclass
class Metrics:
    """Metrics for before/after comparison"""
    before: Dict[str, Any] = field(default_factory=dict)
    after: Dict[str, Any] = field(default_factory=dict)
    
    def to_dict(self) -> Dict:
        """Convert to dictionary"""
        return {
            "before": self.before,
            "after": self.after,
        }
    
    def get_delta(self, key: str) -> Optional[Any]:
        """Get delta (after - before) for a metric"""
        if key in self.before and key in self.after:
            before_val = self.before[key]
            after_val = self.after[key]
            if isinstance(before_val, (int, float)) and isinstance(after_val, (int, float)):
                return after_val - before_val
        return None


@dataclass
class DetectionResult:
    """Result of obfuscation detection"""
    technique: str
    detected: bool
    score: float              # Aggregated score (0.0 to 1.0)
    confidence: float         # Aggregated confidence (0.0 to 1.0)
    targets: List[Dict] = field(default_factory=list)  # Affected functions
    evidence: List[Evidence] = field(default_factory=list)  # Evidence list
    metrics: Metrics = field(default_factory=Metrics)  # Before/after metrics
    artifacts: List[str] = field(default_factory=list)  # Generated file paths
    
    def get_top_evidence(self, n: int = 5) -> List[Evidence]:
        """Return top N evidence by score"""
        sorted_evidence = sorted(
            self.evidence,
            key=lambda e: e.score,
            reverse=True
        )
        return sorted_evidence[:n]
    
    def to_dict(self) -> Dict:
        """Convert to dictionary"""
        return {
            "technique": self.technique,
            "detected": self.detected,
            "score": self.score,
            "confidence": self.confidence,
            "targets_count": len(self.targets),
            "targets": self.targets,
            "evidence_count": len(self.evidence),
            "top_evidence": [e.to_dict() for e in self.get_top_evidence(5)],
            "all_evidence": [e.to_dict() for e in self.evidence],
            "metrics": self.metrics.to_dict(),
            "artifacts": self.artifacts,
        }


@dataclass
class AnalysisReport:
    """Complete analysis report"""
    binary_path: str
    architecture: str
    timestamp: datetime = field(default_factory=datetime.now)
    results: Dict[str, DetectionResult] = field(default_factory=dict)
    summary: Dict[str, Any] = field(default_factory=dict)
    
    def add_result(self, result: DetectionResult):
        """Add a detection result"""
        self.results[result.technique] = result
        self._update_summary()
    
    def _update_summary(self):
        """Update summary statistics"""
        detected_techniques = [
            name for name, result in self.results.items()
            if result.detected
        ]
        
        total_affected = sum(
            len(result.targets)
            for result in self.results.values()
            if result.detected
        )
        
        self.summary = {
            "binary": self.binary_path,
            "architecture": self.architecture,
            "timestamp": self.timestamp.isoformat(),
            "techniques_detected": detected_techniques,
            "techniques_total": len(self.results),
            "techniques_detected_count": len(detected_techniques),
            "total_affected_functions": total_affected,
        }
    
    def to_dict(self) -> Dict:
        """Convert to dictionary"""
        return {
            "binary": self.binary_path,
            "architecture": self.architecture,
            "timestamp": self.timestamp.isoformat(),
            "summary": self.summary,
            "results": {
                name: result.to_dict()
                for name, result in self.results.items()
            },
        }
    
    def save(self, filepath: str):
        """Save report to JSON file"""
        path = Path(filepath)
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, 'w') as f:
            json.dump(self.to_dict(), f, indent=2, default=str)
    
    def print_summary(self):
        """Print summary to console"""
        print("\n" + "="*60)
        print("DONGCHA ANALYSIS REPORT")
        print("="*60)
        print(f"\nBinary: {self.binary_path}")
        print(f"Architecture: {self.architecture}")
        print(f"Timestamp: {self.timestamp.strftime('%Y-%m-%d %H:%M:%S')}")
        print(f"\nTechniques Detected: {self.summary.get('techniques_detected_count', 0)}/{self.summary.get('techniques_total', 0)}")
        
        for name, result in self.results.items():
            status = "DETECTED" if result.detected else "not detected"
            print(f"\n  [{status}] {name.upper()}")
            if result.detected:
                print(f"      Score: {result.score:.2%}")
                print(f"      Confidence: {result.confidence:.2%}")
                print(f"      Functions affected: {len(result.targets)}")
                if result.evidence:
                    print(f"      Evidence: {len(result.evidence)} items")
                    top_ev = result.get_top_evidence(3)
                    for ev in top_ev:
                        print(f"        - @ {ev.address:#x}: {ev.description} (score: {ev.score:.2%})")

