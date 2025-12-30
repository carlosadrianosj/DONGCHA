#!/usr/bin/env python3
"""
IDA Pro Script: Deobfuscate All Techniques
Run this in IDA Python console after running detection
"""

import json
import time
from pathlib import Path
from typing import Dict, List, Optional

import idautils
import idc
import ida_funcs
import ida_gdl
import ida_segment
import ida_bytes
import ida_idaapi


def patch_bss_for_opaque_predicates():
    """
    Patch .bss segment to remove opaque predicates
    Sets all .bss variables to constant value 2
    """
    print("\n[*] Patching .bss segment for opaque predicates...")
    
    seg = ida_segment.get_segm_by_name('.bss')
    if not seg:
        print("[!] No .bss segment found")
        return False
    
    print(f"[+] Found .bss at 0x{seg.start_ea:X} - 0x{seg.end_ea:X}")
    
    count = 0
    for ea in range(seg.start_ea, seg.end_ea, 4):
        if ea == ida_idaapi.BADADDR:
            continue
        ida_bytes.patch_dword(ea, 2)
        count += 1
    
    # Set segment to read-only
    seg.perm = 0b100  # R--
    ida_segment.update_segm(seg)
    
    print(f"[+] Patched {count} dwords in .bss")
    return True


def nop_fake_blocks(fake_blocks: List[int]):
    """
    NOP out fake blocks identified by analysis
    """
    print(f"\n[*] NOPing {len(fake_blocks)} fake blocks...")
    
    nopped = 0
    for block_addr in fake_blocks:
        try:
            func = ida_funcs.get_func(block_addr)
            if not func:
                continue
            
            # Find block end
            flowchart = ida_gdl.FlowChart(func)
            block_end = None
            
            for block in flowchart:
                if block.start_ea == block_addr:
                    block_end = block.end_ea
                    break
            
            if block_end is None:
                block_end = block_addr + 16
            
            # NOP the block
            for ea in range(block_addr, min(block_end, block_addr + 512)):
                ida_bytes.patch_byte(ea, 0x90)
            
            nopped += 1
        except Exception as e:
            pass
    
    print(f"[+] NOPed {nopped} blocks")
    return nopped


def fix_dispatcher_jumps(func_addr: int, dispatcher_addr: int, real_blocks: List[int]):
    """
    Fix dispatcher jumps to direct jumps
    """
    print(f"\n[*] Fixing dispatcher jumps for function at 0x{func_addr:X}...")
    
    func = ida_funcs.get_func(func_addr)
    if not func:
        print("[!] Function not found")
        return 0
    
    patched = 0
    
    for head in idautils.Heads(func.start_ea, func.end_ea):
        mnem = idc.print_insn_mnem(head)
        if mnem in ['jmp', 'je', 'jne', 'jz', 'jnz']:
            target = idc.get_operand_value(head, 0)
            if target == dispatcher_addr:
                # Find next real block
                next_block = None
                for rb in sorted(real_blocks):
                    if rb > head:
                        next_block = rb
                        break
                
                if next_block:
                    # Patch to direct jump
                    rel = next_block - (head + 5)
                    if -0x80000000 <= rel <= 0x7FFFFFFF:
                        ida_bytes.patch_byte(head, 0xE9)
                        ida_bytes.patch_dword(head + 1, rel & 0xFFFFFFFF)
                        patched += 1
    
    print(f"[+] Patched {patched} jumps")
    return patched


def run_deobfuscation(detection_results: Optional[Dict] = None):
    """
    Run deobfuscation based on detection results
    """
    print("="*60)
    print("DEOBFUSCATION - IDA Pro")
    print("="*60)
    
    start_time = time.time()
    
    # Try to load detection results
    if detection_results is None:
        try:
            results_path = Path(idc.get_input_file_path()).parent / "obfuscation_analysis.json"
            with open(results_path, 'r') as f:
                detection_results = json.load(f)
            print(f"[+] Loaded detection results from: {results_path}")
        except Exception as e:
            print(f"[!] Could not load detection results: {e}")
            print("[*] Running with default settings...")
            detection_results = {'techniques': {}}
    
    results = {
        'opaque_patched': False,
        'fake_blocks_nopped': 0,
        'jumps_fixed': 0,
    }
    
    # Step 1: Patch opaque predicates
    print("\n" + "-"*40)
    print("Step 1: Patch Opaque Predicates")
    print("-"*40)
    
    opaque_data = detection_results.get('techniques', {}).get('opaque', {})
    if opaque_data.get('detected', False):
        results['opaque_patched'] = patch_bss_for_opaque_predicates()
    else:
        print("[*] No opaque predicates detected, patching anyway for safety")
        results['opaque_patched'] = patch_bss_for_opaque_predicates()
    
    # Step 2: NOP fake blocks (requires angr analysis)
    print("\n" + "-"*40)
    print("Step 2: Remove Fake Blocks")
    print("-"*40)
    
    try:
        angr_path = Path(idc.get_input_file_path()).parent / "angr_obfuscation_analysis.json"
        with open(angr_path, 'r') as f:
            angr_results = json.load(f)
        
        for func_data in angr_results.get('bcf_detected', []):
            if 'fake_blocks' in func_data:
                fake_blocks = [int(b, 16) for b in func_data['fake_blocks']]
                results['fake_blocks_nopped'] += nop_fake_blocks(fake_blocks)
    except Exception as e:
        print(f"[!] Could not load angr results: {e}")
        print("[*] Run symbolic_analyzer.py first for fake block detection")
    
    # Step 3: Fix dispatcher jumps
    print("\n" + "-"*40)
    print("Step 3: Fix Dispatcher Jumps")
    print("-"*40)
    
    cff_data = detection_results.get('techniques', {}).get('cff', {})
    if cff_data.get('detected', False):
        for func in cff_data.get('functions', []):
            func_addr = int(func['address'], 16)
            dispatcher = func.get('dispatcher')
            
            if dispatcher:
                dispatcher_addr = int(dispatcher, 16)
                # Get real blocks from angr if available
                real_blocks = []
                results['jumps_fixed'] += fix_dispatcher_jumps(func_addr, dispatcher_addr, real_blocks)
    else:
        print("[*] No CFF detected, skipping jump fixing")
    
    elapsed = time.time() - start_time
    
    # Summary
    print("\n" + "="*60)
    print("DEOBFUSCATION SUMMARY")
    print("="*60)
    print(f"\n  Opaque predicates patched: {results['opaque_patched']}")
    print(f"  Fake blocks NOPed: {results['fake_blocks_nopped']}")
    print(f"  Dispatcher jumps fixed: {results['jumps_fixed']}")
    print(f"\n  Total time: {elapsed:.2f} seconds")
    
    print("\n[!] IMPORTANT: Save the database to apply changes")
    print("[*] File > Produce file > Create DIF file")
    
    return results


if __name__ == "__main__":
    run_deobfuscation()
else:
    run_deobfuscation()


