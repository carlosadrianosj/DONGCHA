#!/usr/bin/env python3
"""
Configuration system for DONGCHA

Supports loading configuration from TOML profile files.
"""

from typing import Dict, Any, Optional
from pathlib import Path
import json

try:
    import toml
    TOML_AVAILABLE = True
except ImportError:
    TOML_AVAILABLE = False


class Config:
    """Configuration manager"""
    
    def __init__(self, profile: str = "default"):
        """
        Initialize configuration.
        
        Args:
            profile: Profile name (default, mobile, windows, iot)
        """
        self.profile = profile
        self._config: Dict[str, Any] = {}
        self._load_defaults()
        self._load_profile(profile)
    
    def _load_defaults(self):
        """Load default configuration"""
        self._config = {
            "general": {
                "max_function_size": 0x100000,
                "min_function_size": 0x20,
                "timeout_per_function": 60,
                "parallel_workers": 4,
            },
            "cff": {
                "min_dispatcher_predecessors": 10,
                "min_blocks_for_detection": 20,
            },
            "bcf": {
                "fake_block_threshold": 0.5,
                "min_fake_blocks": 10,
            },
            "opaque": {
                "bss_comparison_threshold": 5,
            },
            "dead_code": {
                "unreachable_threshold": 0.2,
                "min_dead_blocks": 5,
            },
            "mba": {
                "bitwise_density_threshold": 0.3,
                "min_expression_complexity": 5,
            },
            "string_encryption": {
                "entropy_threshold": 7.5,
                "min_string_length": 4,
            },
            "anti_debug": {
                "ptrace_patterns": True,
                "timing_checks": True,
            },
            "virtualization": {
                "dispatcher_threshold": 15,
                "handler_table_min_size": 10,
            },
            "arch": {
                "x86": {"ptr_size": 4, "jump_table_scale": 4},
                "x64": {"ptr_size": 8, "jump_table_scale": 8},
                "arm32": {"ptr_size": 4, "jump_table_scale": 4},
                "arm64": {"ptr_size": 8, "jump_table_scale": 8},
            },
        }
    
    def _load_profile(self, profile: str):
        """Load profile from TOML file"""
        if not TOML_AVAILABLE:
            return
        
        profile_path = Path(__file__).parent.parent.parent / "profiles" / f"{profile}.toml"
        if profile_path.exists():
            try:
                profile_config = toml.load(profile_path)
                # Merge profile config into defaults
                self._merge_config(self._config, profile_config)
            except Exception as e:
                print(f"[!] Warning: Could not load profile {profile}: {e}")
    
    def _merge_config(self, base: Dict, override: Dict):
        """Recursively merge configuration dictionaries"""
        for key, value in override.items():
            if key in base and isinstance(base[key], dict) and isinstance(value, dict):
                self._merge_config(base[key], value)
            else:
                base[key] = value
    
    def get(self, section: Optional[str] = None, key: Optional[str] = None) -> Any:
        """
        Get configuration value.
        
        Args:
            section: Configuration section (e.g., 'cff')
            key: Configuration key within section
            
        Returns:
            Configuration value
        """
        if section is None:
            return self._config
        if key is None:
            return self._config.get(section, {})
        return self._config.get(section, {}).get(key)
    
    def set(self, section: str, key: str, value: Any):
        """Set configuration value"""
        if section not in self._config:
            self._config[section] = {}
        self._config[section][key] = value


def load_profile(profile: str = "default") -> Config:
    """
    Load a configuration profile.
    
    Args:
        profile: Profile name
        
    Returns:
        Config object
    """
    return Config(profile=profile)

