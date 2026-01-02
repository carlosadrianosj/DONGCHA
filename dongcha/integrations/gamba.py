#!/usr/bin/env python3
"""
GAMBA++ Integration

Adapter for integrating with GAMBA++ MBA simplification framework.
"""

import os
import sys
import subprocess
from pathlib import Path
from typing import Optional, Dict, List
import json


class GAMBAAdapter:
    """Adapter for GAMBA++ integration"""
    
    def __init__(self, gamba_path: Optional[Path] = None):
        """
        Initialize GAMBA adapter.
        
        Args:
            gamba_path: Path to GAMBA++ directory (auto-detected if None)
        """
        self.gamba_path = gamba_path or self._find_gamba()
        self.version = self._check_version()
    
    def _find_gamba(self) -> Path:
        """Find GAMBA++ installation"""
        # 1. Check workspace (same parent as DONGCHA)
        workspace = Path(__file__).parent.parent.parent.parent
        gamba_path = workspace / "GAMBAplusplus"
        if gamba_path.exists():
            return gamba_path
        
        # 2. Check environment variable
        env_path = os.getenv("GAMBA_PATH")
        if env_path:
            path = Path(env_path)
            if path.exists():
                return path
        
        # 3. Try to import as package
        try:
            import GAMBAplusplus
            return Path(GAMBAplusplus.__file__).parent
        except ImportError:
            pass
        
        raise RuntimeError(
            "GAMBA++ not found. Install it or set GAMBA_PATH environment variable. "
            "Expected location: ../GAMBAplusplus relative to DONGCHA"
        )
    
    def _check_version(self) -> str:
        """Check GAMBA++ version"""
        try:
            # Try to get version from git
            if (self.gamba_path / ".git").exists():
                result = subprocess.run(
                    ["git", "-C", str(self.gamba_path), "rev-parse", "HEAD"],
                    capture_output=True,
                    text=True,
                    timeout=5,
                )
                if result.returncode == 0:
                    return result.stdout.strip()[:8]
        except Exception:
            pass
        
        # Fallback: check if key files exist
        if (self.gamba_path / "gamba" / "simplify.py").exists():
            return "installed"
        
        return "unknown"
    
    def check_for_updates(self) -> bool:
        """Check if GAMBA++ updates are available"""
        if not (self.gamba_path / ".git").exists():
            return False
        
        try:
            # Fetch latest from remote
            subprocess.run(
                ["git", "-C", str(self.gamba_path), "fetch", "origin"],
                capture_output=True,
                timeout=10,
            )
            
            # Check if we're behind origin/main or origin/master
            for branch in ["origin/main", "origin/master"]:
                result = subprocess.run(
                    ["git", "-C", str(self.gamba_path), "rev-list", "--count", f"HEAD..{branch}"],
                    capture_output=True,
                    text=True,
                    timeout=5,
                )
                
                if result.returncode == 0:
                    count = int(result.stdout.strip())
                    if count > 0:
                        return True
        except Exception as e:
            print(f"[!] Error checking for GAMBA++ updates: {e}")
        
        return False
    
    def update(self, auto: bool = False) -> bool:
        """
        Update GAMBA++ to latest version
        
        Args:
            auto: If True, update automatically without checking first
        
        Returns:
            True if update was successful
        """
        if not auto and not self.check_for_updates():
            return False
        
        try:
            print("[*] Updating GAMBA++ to latest version...")
            
            # Determine which branch to pull
            result = subprocess.run(
                ["git", "-C", str(self.gamba_path), "branch", "-r"],
                capture_output=True,
                text=True,
                timeout=5,
            )
            
            branch = "main"
            if "origin/master" in result.stdout:
                branch = "master"
            elif "origin/main" in result.stdout:
                branch = "main"
            
            # Pull latest changes
            pull_result = subprocess.run(
                ["git", "-C", str(self.gamba_path), "pull", "origin", branch],
                check=True,
                capture_output=True,
                text=True,
                timeout=60,
            )
            
            self.version = self._check_version()
            print(f"[+] GAMBA++ updated successfully (version: {self.version})")
            return True
        except subprocess.CalledProcessError as e:
            print(f"[!] Error updating GAMBA++: {e.stderr}")
            return False
        except Exception as e:
            print(f"[!] Error updating GAMBA++: {e}")
            return False
    
    def simplify_mba(self, expression: str, bitcount: int = 32) -> Optional[str]:
        """
        Simplify MBA expression using GAMBA++.
        
        Args:
            expression: MBA expression string
            bitcount: Bit width (32 or 64)
            
        Returns:
            Simplified expression or None
        """
        try:
            # Add GAMBA++ to path
            sys.path.insert(0, str(self.gamba_path))
            
            from optimization.batch_advanced import process_expressions_batch_advanced
            
            results = process_expressions_batch_advanced(
                expressions=[expression],
                bitcount=bitcount,
                max_workers=1,
                use_cache=True,
                show_progress=False,
            )
            
            if results and results[0].get("success"):
                return results[0].get("simplified")
        except Exception as e:
            print(f"[!] GAMBA++ error: {e}")
        finally:
            # Remove from path
            if str(self.gamba_path) in sys.path:
                sys.path.remove(str(self.gamba_path))
        
        return None

