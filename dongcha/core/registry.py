#!/usr/bin/env python3
"""
Plugin Registry for DONGCHA

Manages registration and discovery of techniques, backends, and reporters.
"""

from typing import Dict, Type, Optional, List, Any
from dongcha.backends.base import Backend
from dongcha.techniques.base import ObfuscationTechnique


class Registry:
    """Central registry for plugins"""
    
    def __init__(self):
        """Initialize registry"""
        self._backends: Dict[str, Type[Backend]] = {}
        self._techniques: Dict[str, Type[ObfuscationTechnique]] = {}
        self._reporters: Dict[str, Type] = {}
    
    def register_backend(self, name: str, backend_class: Type[Backend]):
        """
        Register a backend.
        
        Args:
            name: Backend name (e.g., 'radare2', 'ida', 'ghidra')
            backend_class: Backend class
        """
        self._backends[name] = backend_class
    
    def register_technique(self, name: str, technique_class: Type[ObfuscationTechnique]):
        """
        Register an obfuscation technique.
        
        Args:
            name: Technique name (e.g., 'cff', 'mba')
            technique_class: Technique class
        """
        self._techniques[name] = technique_class
    
    def register_reporter(self, name: str, reporter_class: Type):
        """
        Register a report generator.
        
        Args:
            name: Reporter name (e.g., 'json', 'markdown')
            reporter_class: Reporter class
        """
        self._reporters[name] = reporter_class
    
    def get_backend(self, name: str) -> Optional[Type[Backend]]:
        """Get backend class by name"""
        return self._backends.get(name)
    
    def get_technique(self, name: str) -> Optional[Type[ObfuscationTechnique]]:
        """Get technique class by name"""
        return self._techniques.get(name)
    
    def get_reporter(self, name: str) -> Optional[Type]:
        """Get reporter class by name"""
        return self._reporters.get(name)
    
    def list_backends(self) -> List[str]:
        """List all registered backend names"""
        return list(self._backends.keys())
    
    def list_techniques(self) -> List[str]:
        """List all registered technique names"""
        return list(self._techniques.keys())
    
    def list_reporters(self) -> List[str]:
        """List all registered reporter names"""
        return list(self._reporters.keys())
    
    def create_backend(self, name: str, binary_path: Optional[str] = None) -> Optional[Backend]:
        """
        Create a backend instance.
        
        Args:
            name: Backend name
            binary_path: Path to binary
            
        Returns:
            Backend instance or None
        """
        backend_class = self.get_backend(name)
        if backend_class:
            return backend_class(binary_path)
        return None
    
    def create_technique(self, name: str) -> Optional[ObfuscationTechnique]:
        """
        Create a technique instance.
        
        Args:
            name: Technique name
            
        Returns:
            Technique instance or None
        """
        technique_class = self.get_technique(name)
        if technique_class:
            return technique_class()
        return None
    
    def create_reporter(self, name: str) -> Optional[Any]:
        """
        Create a reporter instance.
        
        Args:
            name: Reporter name
            
        Returns:
            Reporter instance or None
        """
        reporter_class = self.get_reporter(name)
        if reporter_class:
            return reporter_class()
        return None


# Global registry instance
_registry = Registry()


def get_registry() -> Registry:
    """Get global registry instance"""
    return _registry

