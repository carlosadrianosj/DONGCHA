#!/usr/bin/env python3
"""
IDA Pro Script: Patch Opaque Predicates
Patches .bss segment variables to remove opaque predicate obfuscation
"""

import ida_segment
import ida_bytes
import ida_idaapi
import idc


CONFIG = {
    'patch_value': 2,
    'verbose': True,
}


def find_bss_segment():
    """Find .bss segment"""
    seg = ida_segment.get_segm_by_name('.bss')
    if seg:
        return seg
    
    # Try alternative names
    for name in ['.BSS', 'bss', 'BSS']:
        seg = ida_segment.get_segm_by_name(name)
        if seg:
            return seg
    
    return None


def patch_bss_variables(patch_value: int = 2):
    """Patch all .bss variables to constant value"""
    print("[*] Searching for .bss segment...")
    
    seg = find_bss_segment()
    if not seg:
        print("[!] No .bss segment found")
        print("[*] Available segments:")
        for i in range(ida_segment.get_segm_qty()):
            s = ida_segment.getnseg(i)
            if s:
                name = ida_segment.get_segm_name(s)
                print(f"    {name}: 0x{s.start_ea:X} - 0x{s.end_ea:X}")
        return False
    
    print(f"[+] Found .bss at 0x{seg.start_ea:X} - 0x{seg.end_ea:X}")
    print(f"[*] Patching with value: {patch_value}")
    
    count = 0
    for ea in range(seg.start_ea, seg.end_ea, 4):
        if ea == ida_idaapi.BADADDR:
            continue
        
        old_val = ida_bytes.get_dword(ea)
        ida_bytes.patch_dword(ea, patch_value)
        count += 1
        
        if CONFIG['verbose'] and count <= 5:
            print(f"    0x{ea:X}: {old_val} -> {patch_value}")
    
    if count > 5:
        print(f"    ... and {count - 5} more addresses")
    
    print(f"[+] Patched {count} dwords")
    
    # Set segment to read-only
    print("[*] Setting segment to read-only...")
    seg.perm = 0b100  # R--
    ida_segment.update_segm(seg)
    
    print("[+] Segment permissions updated")
    return True


def set_bss_to_constant(value: int):
    """Alternative function with custom value"""
    return patch_bss_variables(value)


def main():
    print("="*60)
    print("Opaque Predicate Removal: Patch .bss Variables")
    print("="*60)
    
    if patch_bss_variables(CONFIG['patch_value']):
        print("\n[+] Patching completed successfully!")
        print("[!] Save database to apply changes")
    else:
        print("\n[!] Patching failed")


if __name__ == "__main__":
    main()
else:
    main()


