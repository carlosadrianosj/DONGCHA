#!/usr/bin/env python3
"""
IDAPython Script: Patch .bss Variables
Patches .bss segment variables to constants to remove opaque predicates
"""

import ida_segment
import ida_bytes
import ida_idaapi

def patch_bss_in_binary():
    """Patch .bss variables to constants in binary"""
    
    print("[*] Searching for .bss segment...")
    
    seg = ida_segment.get_segm_by_name('.bss')
    if not seg:
        print("[!] .bss segment not found")
        print("[*] Available segments:")
        for i in range(ida_segment.get_segm_qty()):
            seg_obj = ida_segment.getnseg(i)
            if seg_obj:
                seg_name = ida_segment.get_segm_name(seg_obj)
                print(f"  - {seg_name}: 0x{seg_obj.start_ea:X} - 0x{seg_obj.end_ea:X}")
        return False
    
    print(f"[+] Found .bss segment at [0x{seg.start_ea:X} - 0x{seg.end_ea:X}]")
    
    # Patch all dwords to constant value 2
    # Value 2 works well for most OLLVM opaque predicate patterns
    count = 0
    patched_addresses = []
    
    for ea in range(seg.start_ea, seg.end_ea, 4):
        # Check if address is valid
        if ida_idaapi.BADADDR <= ea < ida_idaapi.BADADDR + 0x1000000:
            continue
        
        # Patch dword
        ida_bytes.patch_dword(ea, 2)
        patched_addresses.append(hex(ea))
        count += 1
        
        # Limit output
        if count <= 10:
            print(f"  [*] Patched 0x{ea:X} = 2")
    
    if count > 10:
        print(f"  ... and {count - 10} more addresses")
    
    print(f"[+] Patched {count} dwords in .bss segment")
    
    # Set segment to read-only (triggers constant propagation in IDA)
    print("[*] Setting segment to read-only...")
    seg.perm = 0b100  # R-- (Read-only)
    ida_segment.update_segm(seg)
    
    print("[+] Segment permissions updated")
    print("[!] IMPORTANT: Save database with File > Produce file > Create DIF file")
    print("[!] Then reload the database to see effects")
    
    return True


if __name__ == "__main__":
    print("="*60)
    print("OLLVM BCF Removal: Patch .bss Variables")
    print("="*60)
    
    if patch_bss_in_binary():
        print("\n[+] BSS patching completed successfully!")
    else:
        print("\n[!] BSS patching failed")

