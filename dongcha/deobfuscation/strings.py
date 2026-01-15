"""
String deobfuscation helpers.

This module provides functions for:
- Finding XOR-based string decryption loops
- Identifying redundant XOR operations
- Simplifying XOR chains
- Decrypting strings at runtime

Common string obfuscation patterns:
    data[i] ^= key1;
    data[i] ^= key2;
    data[i] ^= key1;  // Redundant, cancels first XOR
    
Simplification removes redundant operations:
    data[i] ^= key2;  // Only effective operation

Requires IDA Python modules to be available.
"""

from typing import List, Optional, Dict, Tuple
from dataclasses import dataclass

try:
    import idc
    import idautils
    import ida_funcs
    import ida_bytes
    import ida_auto
    IDA_AVAILABLE = True
    BADADDR = idc.BADADDR
except ImportError:
    IDA_AVAILABLE = False
    BADADDR = 0xFFFFFFFFFFFFFFFF

from dongcha.deobfuscation.patching import nop_instruction


@dataclass
class XORLoop:
    """Information about a XOR-based decryption loop."""
    func_addr: int
    loop_start: int
    loop_end: int
    xor_instructions: List[int]
    key_values: List[int]
    is_redundant: bool = False


@dataclass
class XORInfo:
    """Information about a single XOR instruction."""
    address: int
    operand: str
    key_value: Optional[int]
    is_constant: bool


def find_xor_loops(func_addr: int) -> List[XORLoop]:
    """
    Find XOR-based decryption loops in function.
    
    Looks for patterns:
    - Loop structure (branch back)
    - Multiple XOR operations inside loop
    - XORs with constants or variables
    
    Args:
        func_addr: Function address
        
    Returns:
        List of XORLoop objects.
        
    Example:
        loops = find_xor_loops(0x401000)
        for loop in loops:
            print(f"XOR loop at {hex(loop.loop_start)}")
            print(f"  {len(loop.xor_instructions)} XOR operations")
    """
    if not IDA_AVAILABLE:
        raise RuntimeError("IDA Python modules not available")
    
    func = ida_funcs.get_func(func_addr)
    if not func:
        return []
    
    loops = []
    xor_insns = []
    key_values = []
    loop_start = None
    
    for head in idautils.FuncItems(func_addr):
        mnem = idc.print_insn_mnem(head)
        if not mnem:
            continue
        
        mnem_upper = mnem.upper()
        
        # Track XOR instructions
        if mnem_upper in ['EOR', 'XOR']:
            if loop_start is None:
                loop_start = head
            
            xor_insns.append(head)
            
            # Try to extract key value
            op1 = idc.print_operand(head, 1)
            op2 = idc.print_operand(head, 2) if idc.print_operand(head, 2) else None
            
            key = None
            for op in [op1, op2]:
                if op and op.startswith('#'):
                    try:
                        key = int(op[1:], 0)
                        break
                    except:
                        pass
            key_values.append(key)
        
        # Check for loop back (branch to earlier address)
        if mnem_upper in ['B', 'BNE', 'BEQ', 'BLT', 'BGT', 'CBNZ', 'CBZ', 'JMP', 'JNE', 'JE']:
            # Get branch target
            for xref in idautils.XrefsFrom(head):
                if xref.to < head and xor_insns:
                    # Found loop with XORs
                    loops.append(XORLoop(
                        func_addr=func_addr,
                        loop_start=loop_start if loop_start else xor_insns[0],
                        loop_end=head,
                        xor_instructions=xor_insns.copy(),
                        key_values=key_values.copy()
                    ))
                    xor_insns = []
                    key_values = []
                    loop_start = None
                    break
    
    return loops


def identify_redundant_xors(func_addr: int) -> List[int]:
    """
    Identify redundant XOR operations that cancel out.
    
    XOR properties:
    - x ^ x = 0
    - x ^ 0 = x
    - x ^ a ^ a = x (redundant pair)
    
    Args:
        func_addr: Function address
        
    Returns:
        List of addresses of redundant XOR instructions.
        
    Example:
        redundant = identify_redundant_xors(0x401000)
        for addr in redundant:
            print(f"Redundant XOR at {hex(addr)}")
            nop_instruction(addr)
    """
    if not IDA_AVAILABLE:
        raise RuntimeError("IDA Python modules not available")
    
    func = ida_funcs.get_func(func_addr)
    if not func:
        return []
    
    # Track XORs by their key operand
    xor_by_key: Dict[str, List[int]] = {}
    
    for head in idautils.FuncItems(func_addr):
        mnem = idc.print_insn_mnem(head)
        if not mnem or mnem.upper() not in ['EOR', 'XOR']:
            continue
        
        # Get the key operand (usually second or third)
        key_op = None
        for i in range(3):
            op = idc.print_operand(head, i)
            if op:
                # Look for register or immediate that represents key
                disasm = idc.GetDisasm(head).lower()
                if 'key' in disasm:
                    key_op = 'key'
                    break
                elif op.startswith('#'):
                    key_op = op
                    break
        
        if key_op:
            if key_op not in xor_by_key:
                xor_by_key[key_op] = []
            xor_by_key[key_op].append(head)
    
    # Find redundant pairs (same key XORed twice)
    redundant = []
    for key, addrs in xor_by_key.items():
        if len(addrs) >= 2:
            # XORing with same value twice cancels out
            # Mark all but one as redundant
            redundant.extend(addrs[::2])  # Every other one
    
    return redundant


def simplify_xor_chain(xor_addresses: List[int], arch: str = "arm64") -> int:
    """
    Simplify chain of XOR operations by removing redundant ones.
    
    Given a sequence of XORs, identifies which ones cancel out
    and NOPs them.
    
    Args:
        xor_addresses: List of XOR instruction addresses
        arch: Target architecture
        
    Returns:
        Number of instructions NOPed.
        
    Example:
        # XOR chain: data ^= key; data ^= 0xAA; data ^= key;
        # Simplifies to: data ^= 0xAA;
        xors = [0x401000, 0x401004, 0x401008]
        nopped = simplify_xor_chain(xors)
        print(f"Removed {nopped} redundant XORs")
    """
    if not IDA_AVAILABLE:
        raise RuntimeError("IDA Python modules not available")
    
    if not xor_addresses:
        return 0
    
    # Analyze XORs
    xor_info: Dict[str, List[int]] = {}
    
    for addr in xor_addresses:
        disasm = idc.GetDisasm(addr).lower()
        
        # Identify key used
        key = None
        if 'key' in disasm:
            key = 'key'
        else:
            # Look for immediate value
            for i in range(3):
                op = idc.print_operand(addr, i)
                if op and op.startswith('#'):
                    key = op
                    break
        
        if key:
            if key not in xor_info:
                xor_info[key] = []
            xor_info[key].append(addr)
    
    # NOP redundant XORs (pairs that cancel)
    nopped = 0
    
    for key, addrs in xor_info.items():
        if len(addrs) >= 2:
            # Keep only one if count is odd, remove pairs
            pairs = len(addrs) // 2
            for i in range(pairs * 2):
                if i % 2 == 0:  # NOP first of each pair
                    if nop_instruction(addrs[i], arch):
                        nopped += 1
                else:  # NOP second of each pair
                    if nop_instruction(addrs[i], arch):
                        nopped += 1
    
    if nopped > 0:
        ida_auto.auto_wait()
    
    return nopped


def decrypt_string_at(
    addr: int,
    key: int,
    length: int,
    encoding: str = "utf-8"
) -> str:
    """
    Decrypt string at address using XOR key.
    
    Reads encrypted bytes and XORs with key to get plaintext.
    
    Args:
        addr: Address of encrypted string
        key: XOR key (single byte or word)
        length: Length of string
        encoding: String encoding
        
    Returns:
        Decrypted string.
        
    Example:
        plaintext = decrypt_string_at(0x402000, 0xAA, 10)
        print(f"Decrypted: {plaintext}")
    """
    if not IDA_AVAILABLE:
        raise RuntimeError("IDA Python modules not available")
    
    encrypted = idc.get_bytes(addr, length)
    if not encrypted:
        return ""
    
    # Handle different key sizes
    if key <= 0xFF:
        # Single byte key
        decrypted = bytes([b ^ key for b in encrypted])
    else:
        # Multi-byte key
        key_bytes = key.to_bytes((key.bit_length() + 7) // 8, 'little')
        key_len = len(key_bytes)
        decrypted = bytes([encrypted[i] ^ key_bytes[i % key_len] 
                          for i in range(len(encrypted))])
    
    try:
        return decrypted.decode(encoding)
    except:
        return decrypted.decode(encoding, errors='replace')


def find_decrypt_functions() -> List[int]:
    """
    Find functions that appear to be string decryption routines.
    
    Identifies functions with:
    - XOR loops
    - String-like parameters
    - Names containing 'decrypt', 'decode', etc.
    
    Returns:
        List of function addresses.
        
    Example:
        decrypt_funcs = find_decrypt_functions()
        for func in decrypt_funcs:
            name = idc.get_func_name(func)
            print(f"Decrypt function: {name} @ {hex(func)}")
    """
    if not IDA_AVAILABLE:
        raise RuntimeError("IDA Python modules not available")
    
    candidates = []
    decrypt_names = ['decrypt', 'decode', 'deobfuscate', 'unpack', 'xor']
    
    for func_addr in idautils.Functions():
        func_name = idc.get_func_name(func_addr)
        
        # Check name
        if any(n in func_name.lower() for n in decrypt_names):
            candidates.append(func_addr)
            continue
        
        # Check for XOR loops
        xor_count = 0
        has_loop = False
        
        for head in idautils.FuncItems(func_addr):
            mnem = idc.print_insn_mnem(head)
            if not mnem:
                continue
            
            mnem_upper = mnem.upper()
            
            if mnem_upper in ['EOR', 'XOR']:
                xor_count += 1
            
            # Check for backward branch (loop)
            if mnem_upper in ['B', 'BNE', 'BEQ', 'CBNZ', 'CBZ', 'JNE', 'JE', 'JMP']:
                for xref in idautils.XrefsFrom(head):
                    if xref.to < head:
                        has_loop = True
                        break
        
        # Function with XOR in loop is likely decrypt function
        if xor_count >= 1 and has_loop:
            candidates.append(func_addr)
    
    return candidates


def analyze_string_encryption(func_addr: int) -> Dict:
    """
    Analyze string encryption in a decrypt function.
    
    Determines:
    - Key value(s) used
    - XOR pattern
    - Redundant operations
    
    Args:
        func_addr: Function address
        
    Returns:
        Dictionary with analysis results.
        
    Example:
        analysis = analyze_string_encryption(0x401000)
        print(f"Keys used: {analysis['keys']}")
        print(f"Redundant XORs: {len(analysis['redundant'])}")
    """
    if not IDA_AVAILABLE:
        raise RuntimeError("IDA Python modules not available")
    
    result = {
        'func_addr': func_addr,
        'func_name': idc.get_func_name(func_addr),
        'xor_count': 0,
        'keys': [],
        'redundant': [],
        'effective_xors': [],
    }
    
    func = ida_funcs.get_func(func_addr)
    if not func:
        return result
    
    xor_keys: Dict[str, List[int]] = {}
    
    for head in idautils.FuncItems(func_addr):
        mnem = idc.print_insn_mnem(head)
        if not mnem or mnem.upper() not in ['EOR', 'XOR']:
            continue
        
        result['xor_count'] += 1
        disasm = idc.GetDisasm(head)
        
        # Extract key
        key = None
        for i in range(3):
            op = idc.print_operand(head, i)
            if op and op.startswith('#'):
                try:
                    key = int(op[1:], 0)
                    result['keys'].append(key)
                except:
                    pass
                break
        
        # Track for redundancy
        key_str = str(key) if key else 'var'
        if key_str not in xor_keys:
            xor_keys[key_str] = []
        xor_keys[key_str].append(head)
    
    # Identify redundant XORs
    for key, addrs in xor_keys.items():
        if len(addrs) >= 2:
            # Pairs cancel out
            pairs = len(addrs) // 2
            for i in range(pairs):
                result['redundant'].append(addrs[i * 2])
                result['redundant'].append(addrs[i * 2 + 1])
            # Keep odd one
            if len(addrs) % 2 == 1:
                result['effective_xors'].append(addrs[-1])
        else:
            result['effective_xors'].append(addrs[0])
    
    # Remove duplicates from keys
    result['keys'] = list(set(result['keys']))
    
    return result
