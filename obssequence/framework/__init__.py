# Obfuscation Sequence Framework
# Detection and deobfuscation tools for binary analysis

from .detector import ObfuscationDetector
from .config import CONFIG

__version__ = "1.0.0"
__all__ = ["ObfuscationDetector", "CONFIG"]


