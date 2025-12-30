#!/usr/bin/env python3
"""
Caching system for DONGCHA

Provides hash-based caching of analysis results to enable incremental analysis.
"""

import hashlib
import json
from pathlib import Path
from typing import Dict, Optional, Any
from datetime import datetime


class AnalysisCache:
    """Hash-based cache for analysis results"""
    
    def __init__(self, cache_dir: Optional[Path] = None):
        """
        Initialize cache.
        
        Args:
            cache_dir: Cache directory (default: ~/.dongcha/cache)
        """
        if cache_dir is None:
            cache_dir = Path.home() / ".dongcha" / "cache"
        self.cache_dir = Path(cache_dir)
        self.cache_dir.mkdir(parents=True, exist_ok=True)
    
    def _get_binary_hash(self, binary_path: Path) -> str:
        """Calculate SHA256 hash of binary"""
        sha256 = hashlib.sha256()
        with open(binary_path, 'rb') as f:
            for chunk in iter(lambda: f.read(4096), b""):
                sha256.update(chunk)
        return sha256.hexdigest()
    
    def _make_key(self, binary_path: Path, technique: str, func_addr: Optional[int] = None) -> str:
        """Create cache key"""
        binary_hash = self._get_binary_hash(binary_path)
        key_parts = [binary_hash, technique]
        if func_addr is not None:
            key_parts.append(hex(func_addr))
        return "_".join(key_parts)
    
    def get(self, binary_path: Path, technique: str, func_addr: Optional[int] = None) -> Optional[Dict]:
        """
        Get cached result.
        
        Args:
            binary_path: Path to binary
            technique: Technique name
            func_addr: Optional function address
            
        Returns:
            Cached result or None
        """
        key = self._make_key(binary_path, technique, func_addr)
        cache_file = self.cache_dir / f"{key}.json"
        
        if cache_file.exists():
            try:
                with open(cache_file) as f:
                    data = json.load(f)
                    # Check if cache is still valid (optional: add TTL)
                    return data.get("result")
            except Exception:
                pass
        return None
    
    def set(self, binary_path: Path, technique: str, result: Dict, func_addr: Optional[int] = None):
        """
        Cache analysis result.
        
        Args:
            binary_path: Path to binary
            technique: Technique name
            result: Result dictionary
            func_addr: Optional function address
        """
        key = self._make_key(binary_path, technique, func_addr)
        cache_file = self.cache_dir / f"{key}.json"
        
        cache_data = {
            "binary_path": str(binary_path),
            "technique": technique,
            "func_addr": func_addr,
            "timestamp": datetime.now().isoformat(),
            "result": result,
        }
        
        try:
            with open(cache_file, 'w') as f:
                json.dump(cache_data, f, indent=2)
        except Exception as e:
            print(f"[!] Warning: Could not cache result: {e}")
    
    def clear(self, binary_path: Optional[Path] = None):
        """
        Clear cache.
        
        Args:
            binary_path: If provided, clear only cache for this binary
        """
        if binary_path:
            binary_hash = self._get_binary_hash(binary_path)
            for cache_file in self.cache_dir.glob(f"{binary_hash}_*.json"):
                cache_file.unlink()
        else:
            for cache_file in self.cache_dir.glob("*.json"):
                cache_file.unlink()
    
    def get_cache_size(self) -> int:
        """Get total cache size in bytes"""
        total = 0
        for cache_file in self.cache_dir.glob("*.json"):
            total += cache_file.stat().st_size
        return total

