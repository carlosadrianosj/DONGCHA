#!/usr/bin/env python3
"""
Base Obfuscation Technique Class

Abstract base class that all obfuscation techniques must implement.
"""

from abc import ABC, abstractmethod
from typing import List, Optional, Any
from enum import Enum

from dongcha.core.models import DetectionResult
from dongcha.backends.base import Backend


class TransformMode(Enum):
    """Modes for obfuscation transformation"""
    ANNOTATE = "annotate"      # Only mark/comment
    NORMALIZE = "normalize"    # Normalize without modifying binary
    PATCH = "patch"           # Modify binary directly


class ObfuscationTechnique(ABC):
    """
    Abstract base class for obfuscation techniques.
    
    All techniques must implement detect() and optionally transform().
    """
    
    name: str = ""
    description: str = ""
    version: str = "1.0.0"
    
    @abstractmethod
    def detect(self, backend: Backend, func_addr: Optional[int] = None) -> DetectionResult:
        """
        Detect this obfuscation technique.
        
        Args:
            backend: Backend instance
            func_addr: Optional specific function address
            
        Returns:
            DetectionResult with evidence and scores
        """
        pass
    
    def transform(
        self,
        backend: Backend,
        func_addr: int,
        mode: str = "annotate"
    ) -> bool:
        """
        Transform/deobfuscate this technique.
        
        Args:
            backend: Backend instance
            func_addr: Function address to transform
            mode: Transformation mode (annotate, normalize, patch)
            
        Returns:
            True if transformation succeeded
        """
        # Default: not implemented
        return False
    
    def get_features_required(self) -> List[str]:
        """
        List features required for detection.
        
        Returns:
            List of feature names
        """
        return []
    
    def get_config(self, key: str, default: Any = None) -> Any:
        """
        Get configuration value for this technique.
        
        Args:
            key: Configuration key
            default: Default value
            
        Returns:
            Configuration value
        """
        # This will be set by the engine
        if hasattr(self, '_config') and self._config:
            # Try to get from technique-specific section first
            tech_config = self._config.get(self.name, {})
            if key in tech_config:
                return tech_config[key]
            # Fallback to default
        return default

