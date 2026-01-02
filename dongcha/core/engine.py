#!/usr/bin/env python3
"""
Analysis Engine

Main orchestrator for obfuscation detection and deobfuscation.
"""

from typing import List, Optional, Dict, Any
from pathlib import Path

from dongcha.core.models import AnalysisReport, DetectionResult
from dongcha.core.config import Config
from dongcha.core.registry import get_registry
from dongcha.core.cache import AnalysisCache
from dongcha.backends.base import Backend
from dongcha.integrations.gamba import GAMBAAdapter


class AnalysisEngine:
    """Main analysis orchestrator"""
    
    def __init__(
        self,
        backend: Optional[Backend] = None,
        backend_name: str = "radare2",
        binary_path: Optional[str] = None,
        profile: str = "default",
        use_cache: bool = True,
    ):
        """
        Initialize analysis engine.
        
        Args:
            backend: Backend instance (if None, will create from backend_name)
            backend_name: Name of backend to use
            binary_path: Path to binary (required if backend not provided)
            profile: Configuration profile name
            use_cache: Enable caching
        """
        self.registry = get_registry()
        self.config = Config(profile=profile)
        self.use_cache = use_cache
        self.cache = AnalysisCache() if use_cache else None
        
        # Initialize GAMBA++ adapter (if available)
        self.gamba = None
        try:
            self.gamba = GAMBAAdapter()
            # Check for updates on initialization
            if self.gamba.check_for_updates():
                print("[*] GAMBA++ updates available. Use 'dongcha update-gamba' to update.")
        except Exception:
            # GAMBA++ not available, continue without it
            pass
        
        if backend:
            self.backend = backend
        else:
            if not binary_path:
                raise ValueError("Either backend or binary_path must be provided")
            backend_class = self.registry.get_backend(backend_name)
            if not backend_class:
                raise ValueError(f"Backend '{backend_name}' not found")
            self.backend = backend_class(binary_path)
    
    def analyze(
        self,
        binary_path: Optional[str] = None,
        func_addr: Optional[int] = None,
        techniques: Optional[List[str]] = None,
    ) -> AnalysisReport:
        """
        Run complete analysis.
        
        Args:
            binary_path: Path to binary (if different from engine's)
            func_addr: Optional specific function address
            techniques: Optional list of technique names to detect
            
        Returns:
            AnalysisReport with all results
        """
        if binary_path:
            binary_path_obj = Path(binary_path)
        else:
            binary_path_obj = Path(self.backend.binary_path) if self.backend.binary_path else None
        
        if not binary_path_obj:
            raise ValueError("Binary path required")
        
        # Create report
        report = AnalysisReport(
            binary_path=str(binary_path_obj),
            architecture=self.backend.arch or "unknown",
        )
        
        # Get techniques to run
        if techniques:
            tech_names = techniques
        else:
            tech_names = self.registry.list_techniques()
        
        # Run detection for each technique
        for tech_name in tech_names:
            try:
                result = self._detect_technique(tech_name, func_addr, binary_path_obj)
                if result:
                    report.add_result(result)
                    # Debug output
                    if result.detected:
                        print(f"[+] {tech_name.upper()}: DETECTED (score: {result.score:.2%}, confidence: {result.confidence:.2%})")
                    else:
                        print(f"[-] {tech_name.upper()}: not detected")
            except Exception as e:
                print(f"[!] Error detecting {tech_name}: {e}")
                import traceback
                traceback.print_exc()
        
        return report
    
    def _detect_technique(
        self,
        tech_name: str,
        func_addr: Optional[int],
        binary_path: Path,
    ) -> Optional[DetectionResult]:
        """Detect a specific technique"""
        # Check cache
        if self.cache and func_addr is None:
            cached = self.cache.get(binary_path, tech_name)
            if cached:
                # Reconstruct DetectionResult from cache
                # (simplified - in practice would need full deserialization)
                pass
        
        # Get technique
        technique = self.registry.create_technique(tech_name)
        if not technique:
            print(f"[!] Technique '{tech_name}' not found in registry")
            return None
        
        # Set configuration on technique
        # Pass full config so technique can access its section
        technique._config = self.config._config
        
        # Debug: Check if functions are available
        if func_addr is None:
            functions = self.backend.get_functions()
            if not functions:
                print(f"[!] WARNING: No functions found for {tech_name}")
            else:
                print(f"[*] Analyzing {len(functions)} functions for {tech_name}")
                # Show function names for debugging
                func_names = [f.name for f in functions[:5]]
                if len(functions) > 5:
                    func_names.append(f"... and {len(functions) - 5} more")
                print(f"    Functions: {', '.join(func_names)}")
        
        # Run detection
        result = technique.detect(self.backend, func_addr)
        
        # Cache result
        if self.cache and func_addr is None:
            self.cache.set(binary_path, tech_name, result.to_dict())
        
        return result
    
    def deobfuscate(
        self,
        func_addr: int,
        technique: Optional[str] = None,
        mode: str = "annotate",
    ) -> bool:
        """
        Deobfuscate a function.
        
        Args:
            func_addr: Function address
            technique: Specific technique (if None, deobfuscates all detected)
            mode: Transformation mode (annotate, normalize, patch)
            
        Returns:
            True if successful
        """
        if technique:
            techniques = [technique]
        else:
            # Detect first, then deobfuscate
            report = self.analyze(func_addr=func_addr)
            techniques = [
                name for name, result in report.results.items()
                if result.detected
            ]
        
        success = True
        for tech_name in techniques:
            tech = self.registry.create_technique(tech_name)
            if tech:
                try:
                    result = tech.transform(self.backend, func_addr, mode)
                    if not result:
                        success = False
                except Exception as e:
                    print(f"[!] Error deobfuscating {tech_name}: {e}")
                    success = False
        
        return success
    
    def close(self):
        """Close backend connection"""
        if self.backend:
            self.backend.close()

