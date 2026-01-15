"""
IDA Pro Backend

Provides full IDALib/IDAPython integration for DONGCHA.
Supports both headless (IDALib) and interactive (IDAPython) modes.
"""

from dongcha.backends.ida.backend import IDABackend, is_ida_available

__all__ = ["IDABackend", "is_ida_available"]
