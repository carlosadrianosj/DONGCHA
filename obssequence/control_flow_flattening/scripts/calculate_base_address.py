#!/usr/bin/env python3
"""
Calculate Base Address for Shared Objects
Determines correct base address for static analysis tools
"""

import struct
from pathlib import Path

def get_base_address(binary_path):
    """Calculate base address from ELF headers"""
    
    with open(binary_path, 'rb') as f:
        # Read ELF header
        elf_header = f.read(64)
        
        # Check ELF magic
        if elf_header[:4] != b'\x7fELF':
            raise ValueError("Not an ELF file")
        
        # Get ELF class (32 or 64 bit)
        elf_class = elf_header[4]
        if elf_class == 1:  # 32-bit
            raise ValueError("32-bit ELF not supported")
        
        # Get entry point
        entry_point = struct.unpack('<Q', elf_header[24:32])[0]
        
        # Read program headers
        phoff = struct.unpack('<Q', elf_header[32:40])[0]
        phentsize = struct.unpack('<H', elf_header[54:56])[0]
        phnum = struct.unpack('<H', elf_header[56:58])[0]
        
        f.seek(phoff)
        
        min_vaddr = None
        
        # Find minimum LOAD segment vaddr
        for i in range(phnum):
            ph = f.read(phentsize)
            p_type = struct.unpack('<I', ph[0:4])[0]
            
            if p_type == 1:  # PT_LOAD
                vaddr = struct.unpack('<Q', ph[8:16])[0]
                if min_vaddr is None or vaddr < min_vaddr:
                    min_vaddr = vaddr
        
        # For shared objects, base is typically 0, but we use min_vaddr
        # When loaded, loader adds ASLR offset
        # For static analysis, we use a reasonable base
        if min_vaddr == 0:
            # Shared object - use typical load address
            base_addr = 0x7f0000000000  # Typical shared library base
        else:
            base_addr = min_vaddr
        
        return {
            'base_address': base_addr,
            'entry_point': entry_point,
            'min_vaddr': min_vaddr,
            'is_shared_object': min_vaddr == 0
        }

def adjust_function_address(file_offset, base_info):
    """Adjust function address from file offset to load address"""
    
    if base_info['is_shared_object']:
        # For shared objects, file offsets are already relative
        # We add the base address
        return file_offset + base_info['base_address']
    else:
        # For executables, addresses might already be absolute
        return file_offset

if __name__ == "__main__":
    binary_path = Path("wcprobe/wcprobe.so")
    
    if not binary_path.exists():
        print(f"[!] Binary not found: {binary_path}")
        exit(1)
    
    print(f"[*] Analyzing: {binary_path}")
    
    base_info = get_base_address(binary_path)
    
    print(f"\n[+] Base Address Information:")
    print(f"    Base address (for analysis): 0x{base_info['base_address']:X}")
    print(f"    Entry point: 0x{base_info['entry_point']:X}")
    print(f"    Min vaddr: 0x{base_info['min_vaddr']:X}")
    print(f"    Is shared object: {base_info['is_shared_object']}")
    
    # Test with known function addresses
    test_functions = {
        "WC_Helper_Encrypt_71CD30": 0x71CD30,
        "WC_Helper_Encrypt_714F80": 0x714F80,
        "WC_Helper_Encrypt_7174D0": 0x7174D0,
        "WC_DeviceInfo_Build": 0xB09790,
    }
    
    print(f"\n[+] Adjusted Function Addresses:")
    for name, file_offset in test_functions.items():
        adjusted = adjust_function_address(file_offset, base_info)
        print(f"    {name}:")
        print(f"      File offset: 0x{file_offset:X}")
        print(f"      Load address: 0x{adjusted:X}")
    
    # Save to file
    output_file = Path("wcprobe/analysis/base_address.json")
    import json
    output_file.parent.mkdir(parents=True, exist_ok=True)
    
    with open(output_file, 'w') as f:
        json.dump({
            'base_address': hex(base_info['base_address']),
            'entry_point': hex(base_info['entry_point']),
            'min_vaddr': hex(base_info['min_vaddr']),
            'is_shared_object': base_info['is_shared_object'],
            'adjusted_functions': {
                name: hex(adjust_function_address(offset, base_info))
                for name, offset in test_functions.items()
            }
        }, f, indent=2)
    
    print(f"\n[+] Saved to: {output_file}")

