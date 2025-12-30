"""
DONGCHA - Binary Obfuscation Analysis Framework

DONGCHA ("see clearly" in Chinese) is a comprehensive framework for detecting
and deobfuscating obfuscation techniques in binary files.
"""

__version__ = "1.0.0"
__author__ = "DONGCHA Contributors"

from dongcha.core.models import (
    Evidence,
    DetectionResult,
    AnalysisReport,
    Metrics,
)
from dongcha.core.engine import AnalysisEngine
from dongcha.core.config import Config, load_profile

__all__ = [
    "Evidence",
    "DetectionResult",
    "AnalysisReport",
    "Metrics",
    "AnalysisEngine",
    "Config",
    "load_profile",
]

