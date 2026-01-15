"""
Low-level patching primitives for binary modification.

This module provides architecture-aware functions for:
- NOPing instructions
- Patching branches (unconditional and conditional)
- Assembling simple instructions

Supported architectures:
- ARM64 (AArch64)
- ARM32
- x86_64
- x86

Requires IDA Python modules to be available.
"""

from typing import Optional, Dict

try:
    import idc
    import ida_bytes
    import ida_auto
    IDA_AVAILABLE = True
    BADADDR = idc.BADADDR
except ImportError:
    IDA_AVAILABLE = False
    BADADDR = 0xFFFFFFFFFFFFFFFF


# Architecture-specific NOP bytes
NOP_BYTES: Dict[str, bytes] = {
    "arm64": b'\x1f\x20\x03\xd5',   # NOP (hint #0)
    "arm": b'\x00\xf0\x20\xe3',     # NOP (mov r0, r0)
    "x64": b'\x90',                  # NOP
    "x86": b'\x90',                  # NOP
}

# Instruction sizes per architecture
INSN_SIZE: Dict[str, int] = {
    "arm64": 4,
    "arm": 4,
    "x64": 1,  # Variable, but NOP is 1 byte
    "x86": 1,
}


def get_nop_bytes(arch: str = "arm64") -> bytes:
    """
    Get NOP instruction bytes for architecture.
    
    Args:
        arch: Architecture name (arm64, arm, x64, x86)
        
    Returns:
        NOP instruction bytes.
    """
    return NOP_BYTES.get(arch.lower(), NOP_BYTES["arm64"])


def nop_instruction(ea: int, arch: str = "arm64") -> bool:
    """
    Replace instruction at address with NOP.
    
    Args:
        ea: Address of instruction to NOP
        arch: Target architecture
        
    Returns:
        True if patching succeeded.
        
    Example:
        # NOP a single ARM64 instruction
        nop_instruction(0x401000, "arm64")
    """
    if not IDA_AVAILABLE:
        raise RuntimeError("IDA Python modules not available")
    
    try:
        size = idc.get_item_size(ea)
        nop = get_nop_bytes(arch)
        
        # For fixed-size instruction architectures
        if arch.lower() in ["arm64", "arm"]:
            if size == len(nop):
                ida_bytes.patch_bytes(ea, nop)
                return True
            return False
        
        # For variable-size (x86/x64), fill with NOPs
        nop_fill = nop * size
        ida_bytes.patch_bytes(ea, nop_fill)
        return True
        
    except Exception as e:
        print(f"[!] Failed to NOP at {hex(ea)}: {e}")
        return False


def nop_range(start: int, end: int, arch: str = "arm64") -> int:
    """
    NOP all instructions in address range.
    
    Args:
        start: Start address (inclusive)
        end: End address (exclusive)
        arch: Target architecture
        
    Returns:
        Number of instructions NOPed.
        
    Example:
        # NOP entire basic block
        count = nop_range(block.start, block.end, "arm64")
        print(f"NOPed {count} instructions")
    """
    if not IDA_AVAILABLE:
        raise RuntimeError("IDA Python modules not available")
    
    count = 0
    ea = start
    
    while ea < end:
        if nop_instruction(ea, arch):
            count += 1
        ea = idc.next_head(ea)
        if ea == BADADDR:
            break
    
    return count


def patch_branch(ea: int, target: int, arch: str = "arm64") -> bool:
    """
    Patch unconditional branch at address to jump to target.
    
    Args:
        ea: Address of branch instruction
        target: Target address to jump to
        arch: Target architecture
        
    Returns:
        True if patching succeeded.
        
    Example:
        # Redirect branch to new target
        patch_branch(0x401000, 0x402000, "arm64")
    """
    if not IDA_AVAILABLE:
        raise RuntimeError("IDA Python modules not available")
    
    try:
        if arch.lower() == "arm64":
            return _patch_branch_arm64(ea, target)
        elif arch.lower() == "arm":
            return _patch_branch_arm(ea, target)
        elif arch.lower() in ["x64", "x86"]:
            return _patch_branch_x86(ea, target)
        else:
            print(f"[!] Unsupported architecture: {arch}")
            return False
    except Exception as e:
        print(f"[!] Failed to patch branch at {hex(ea)}: {e}")
        return False


def _patch_branch_arm64(ea: int, target: int) -> bool:
    """Patch ARM64 unconditional branch (B instruction)."""
    offset = (target - ea) // 4
    
    # B instruction range: +/- 128MB
    if not (-0x2000000 <= offset <= 0x1FFFFFF):
        print(f"[!] Branch offset out of range: {offset}")
        return False
    
    # B opcode: 0x14000000 | (imm26)
    opcode = 0x14000000 | (offset & 0x3FFFFFF)
    ida_bytes.patch_bytes(ea, opcode.to_bytes(4, 'little'))
    return True


def _patch_branch_arm(ea: int, target: int) -> bool:
    """Patch ARM32 unconditional branch (B instruction)."""
    offset = ((target - ea - 8) // 4) & 0xFFFFFF
    
    # B opcode: 0xEA000000 | (imm24)
    opcode = 0xEA000000 | offset
    ida_bytes.patch_bytes(ea, opcode.to_bytes(4, 'little'))
    return True


def _patch_branch_x86(ea: int, target: int) -> bool:
    """Patch x86/x64 unconditional jump (JMP rel32)."""
    # JMP rel32: E9 xx xx xx xx
    offset = target - ea - 5  # 5 = size of JMP rel32
    
    if not (-0x80000000 <= offset <= 0x7FFFFFFF):
        print(f"[!] Jump offset out of range: {offset}")
        return False
    
    opcode = b'\xE9' + offset.to_bytes(4, 'little', signed=True)
    ida_bytes.patch_bytes(ea, opcode)
    return True


def patch_conditional_branch(
    ea: int,
    target: int,
    condition: str,
    arch: str = "arm64"
) -> bool:
    """
    Patch conditional branch at address.
    
    Args:
        ea: Address of branch instruction
        target: Target address to jump to
        condition: Condition code (e.g., "eq", "ne", "gt", "lt")
        arch: Target architecture
        
    Returns:
        True if patching succeeded.
        
    Example:
        # Patch conditional branch
        patch_conditional_branch(0x401000, 0x402000, "eq", "arm64")
    """
    if not IDA_AVAILABLE:
        raise RuntimeError("IDA Python modules not available")
    
    try:
        if arch.lower() == "arm64":
            return _patch_cond_branch_arm64(ea, target, condition)
        elif arch.lower() in ["x64", "x86"]:
            return _patch_cond_branch_x86(ea, target, condition)
        else:
            print(f"[!] Conditional branch not implemented for: {arch}")
            return False
    except Exception as e:
        print(f"[!] Failed to patch conditional branch at {hex(ea)}: {e}")
        return False


def _patch_cond_branch_arm64(ea: int, target: int, condition: str) -> bool:
    """Patch ARM64 conditional branch (B.cond instruction)."""
    # Condition codes
    cond_codes = {
        "eq": 0x0, "ne": 0x1, "cs": 0x2, "hs": 0x2,
        "cc": 0x3, "lo": 0x3, "mi": 0x4, "pl": 0x5,
        "vs": 0x6, "vc": 0x7, "hi": 0x8, "ls": 0x9,
        "ge": 0xA, "lt": 0xB, "gt": 0xC, "le": 0xD,
        "al": 0xE,
    }
    
    cond = cond_codes.get(condition.lower())
    if cond is None:
        print(f"[!] Unknown condition: {condition}")
        return False
    
    offset = (target - ea) // 4
    
    # B.cond range: +/- 1MB
    if not (-0x40000 <= offset <= 0x3FFFF):
        print(f"[!] Conditional branch offset out of range: {offset}")
        return False
    
    # B.cond opcode: 0x54000000 | (imm19 << 5) | cond
    opcode = 0x54000000 | ((offset & 0x7FFFF) << 5) | cond
    ida_bytes.patch_bytes(ea, opcode.to_bytes(4, 'little'))
    return True


def _patch_cond_branch_x86(ea: int, target: int, condition: str) -> bool:
    """Patch x86/x64 conditional jump (Jcc rel32)."""
    # Condition opcodes (0F 8x xx xx xx xx)
    cond_opcodes = {
        "o": 0x80, "no": 0x81, "b": 0x82, "c": 0x82, "nae": 0x82,
        "nb": 0x83, "nc": 0x83, "ae": 0x83, "e": 0x84, "z": 0x84,
        "ne": 0x85, "nz": 0x85, "be": 0x86, "na": 0x86,
        "a": 0x87, "nbe": 0x87, "s": 0x88, "ns": 0x89,
        "p": 0x8A, "pe": 0x8A, "np": 0x8B, "po": 0x8B,
        "l": 0x8C, "nge": 0x8C, "ge": 0x8D, "nl": 0x8D,
        "le": 0x8E, "ng": 0x8E, "g": 0x8F, "nle": 0x8F,
        "eq": 0x84, "ne": 0x85, "gt": 0x8F, "lt": 0x8C,
    }
    
    opcode_byte = cond_opcodes.get(condition.lower())
    if opcode_byte is None:
        print(f"[!] Unknown condition: {condition}")
        return False
    
    offset = target - ea - 6  # 6 = size of Jcc rel32
    
    if not (-0x80000000 <= offset <= 0x7FFFFFFF):
        print(f"[!] Conditional jump offset out of range: {offset}")
        return False
    
    opcode = b'\x0F' + bytes([opcode_byte]) + offset.to_bytes(4, 'little', signed=True)
    ida_bytes.patch_bytes(ea, opcode)
    return True


def patch_call(ea: int, target: int, arch: str = "arm64") -> bool:
    """
    Patch call instruction at address to call target.
    
    Args:
        ea: Address of call instruction
        target: Target function address
        arch: Target architecture
        
    Returns:
        True if patching succeeded.
        
    Example:
        # Redirect function call
        patch_call(0x401000, 0x402000, "arm64")
    """
    if not IDA_AVAILABLE:
        raise RuntimeError("IDA Python modules not available")
    
    try:
        if arch.lower() == "arm64":
            return _patch_call_arm64(ea, target)
        elif arch.lower() in ["x64", "x86"]:
            return _patch_call_x86(ea, target)
        else:
            print(f"[!] Call patch not implemented for: {arch}")
            return False
    except Exception as e:
        print(f"[!] Failed to patch call at {hex(ea)}: {e}")
        return False


def _patch_call_arm64(ea: int, target: int) -> bool:
    """Patch ARM64 call (BL instruction)."""
    offset = (target - ea) // 4
    
    if not (-0x2000000 <= offset <= 0x1FFFFFF):
        print(f"[!] Call offset out of range: {offset}")
        return False
    
    # BL opcode: 0x94000000 | (imm26)
    opcode = 0x94000000 | (offset & 0x3FFFFFF)
    ida_bytes.patch_bytes(ea, opcode.to_bytes(4, 'little'))
    return True


def _patch_call_x86(ea: int, target: int) -> bool:
    """Patch x86/x64 call (CALL rel32)."""
    offset = target - ea - 5  # 5 = size of CALL rel32
    
    if not (-0x80000000 <= offset <= 0x7FFFFFFF):
        print(f"[!] Call offset out of range: {offset}")
        return False
    
    opcode = b'\xE8' + offset.to_bytes(4, 'little', signed=True)
    ida_bytes.patch_bytes(ea, opcode)
    return True


def patch_return(ea: int, arch: str = "arm64") -> bool:
    """
    Patch instruction at address with return instruction.
    
    Args:
        ea: Address to patch
        arch: Target architecture
        
    Returns:
        True if patching succeeded.
        
    Example:
        # Make function return immediately
        patch_return(func_start, "arm64")
    """
    if not IDA_AVAILABLE:
        raise RuntimeError("IDA Python modules not available")
    
    try:
        if arch.lower() == "arm64":
            # RET opcode
            ida_bytes.patch_bytes(ea, b'\xc0\x03\x5f\xd6')
            return True
        elif arch.lower() == "arm":
            # BX LR opcode
            ida_bytes.patch_bytes(ea, b'\x1e\xff\x2f\xe1')
            return True
        elif arch.lower() in ["x64", "x86"]:
            # RET opcode
            ida_bytes.patch_bytes(ea, b'\xc3')
            return True
        else:
            print(f"[!] Return patch not implemented for: {arch}")
            return False
    except Exception as e:
        print(f"[!] Failed to patch return at {hex(ea)}: {e}")
        return False


def wait_for_analysis():
    """Wait for IDA auto-analysis to complete after patching."""
    if IDA_AVAILABLE:
        ida_auto.auto_wait()
