"""
DONGCHA Core Framework

Core components for obfuscation detection and analysis.
"""

from dongcha.core.models import (
    Evidence,
    EvidenceType,
    DetectionResult,
    AnalysisReport,
    Metrics,
)
from dongcha.core.engine import AnalysisEngine
from dongcha.core.config import Config, load_profile
from dongcha.core.registry import Registry, get_registry
from dongcha.core.cache import AnalysisCache

# Auto-register backends and techniques
def _register_defaults():
    """Register default backends and techniques"""
    registry = get_registry()
    
    # Register backends
    try:
        from dongcha.backends.radare2 import Radare2Backend
        registry.register_backend("radare2", Radare2Backend)
    except ImportError:
        pass
    
    # Register techniques
    try:
        from dongcha.techniques.cff import CFFTechnique
        registry.register_technique("cff", CFFTechnique)
    except ImportError:
        pass
    
    try:
        from dongcha.techniques.bcf import BCFTechnique
        registry.register_technique("bcf", BCFTechnique)
    except ImportError:
        pass
    
    try:
        from dongcha.techniques.opaque import OpaqueTechnique
        registry.register_technique("opaque", OpaqueTechnique)
    except ImportError:
        pass
    
    try:
        from dongcha.techniques.dead_code import DeadCodeTechnique
        registry.register_technique("dead_code", DeadCodeTechnique)
    except ImportError:
        pass
    
    try:
        from dongcha.techniques.mba import MBATechnique
        registry.register_technique("mba", MBATechnique)
    except ImportError:
        pass
    
    try:
        from dongcha.techniques.string_encryption import StringEncryptionTechnique
        registry.register_technique("string_encryption", StringEncryptionTechnique)
    except ImportError:
        pass
    
    try:
        from dongcha.techniques.anti_debug import AntiDebugTechnique
        registry.register_technique("anti_debug", AntiDebugTechnique)
    except ImportError:
        pass
    
    try:
        from dongcha.techniques.virtualization import VirtualizationTechnique
        registry.register_technique("virtualization", VirtualizationTechnique)
    except ImportError:
        pass
    
    try:
        from dongcha.techniques.instruction_sub import InstructionSubTechnique
        registry.register_technique("instruction_sub", InstructionSubTechnique)
    except ImportError:
        pass
    
    try:
        from dongcha.techniques.function_inline import FunctionInlineTechnique
        registry.register_technique("function_inline", FunctionInlineTechnique)
    except ImportError:
        pass

# Auto-register on import
_register_defaults()

__all__ = [
    "Evidence",
    "EvidenceType",
    "DetectionResult",
    "AnalysisReport",
    "Metrics",
    "AnalysisEngine",
    "Config",
    "load_profile",
    "Registry",
    "get_registry",
    "AnalysisCache",
]
