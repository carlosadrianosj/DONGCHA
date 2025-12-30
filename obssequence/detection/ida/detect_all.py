#!/usr/bin/env python3
"""
IDA Pro Script: Detect All Obfuscation Techniques
Run this script in IDA Python console to analyze the current binary
"""

import json
import time
from pathlib import Path
from datetime import datetime
from typing import Dict, List, Optional

# IDA imports
import idautils
import idc
import ida_funcs
import ida_gdl
import ida_segment
import ida_ida
import ida_bytes


# Configuration
CONFIG = {
    'cff': {
        'min_dispatcher_predecessors': 10,
        'min_blocks': 20,
    },
    'bcf': {
        'min_bss_refs': 5,
    },
    'opaque': {
        'min_bss_comparisons': 3,
    },
    'mba': {
        'bitwise_threshold': 0.25,
    },
}


def get_architecture():
    """Detect binary architecture"""
    info = ida_ida.get_inf_structure()
    if info.is_64bit():
        return 'x64'
    elif info.is_32bit():
        return 'x86'
    return 'unknown'


def detect_cff() -> Dict:
    """Detect Control Flow Flattening"""
    print("\n[*] Detecting Control Flow Flattening...")
    
    config = CONFIG['cff']
    affected = []
    
    for func_ea in idautils.Functions():
        func = ida_funcs.get_func(func_ea)
        if not func:
            continue
        
        try:
            flowchart = ida_gdl.FlowChart(func)
            blocks = list(flowchart)
            
            if len(blocks) < config['min_blocks']:
                continue
            
            # Find dispatcher
            max_preds = 0
            dispatcher = None
            
            for block in blocks:
                pred_count = sum(1 for _ in block.preds())
                if pred_count > max_preds:
                    max_preds = pred_count
                    dispatcher = block
            
            if max_preds >= config['min_dispatcher_predecessors']:
                affected.append({
                    'address': hex(func_ea),
                    'name': idc.get_func_name(func_ea),
                    'dispatcher': hex(dispatcher.start_ea) if dispatcher else None,
                    'predecessors': max_preds,
                    'blocks': len(blocks),
                })
        except Exception as e:
            pass
    
    print(f"[+] CFF: Found {len(affected)} affected functions")
    return {
        'detected': len(affected) > 0,
        'count': len(affected),
        'functions': affected,
    }


def detect_bcf() -> Dict:
    """Detect Bogus Control Flow"""
    print("\n[*] Detecting Bogus Control Flow...")
    
    config = CONFIG['bcf']
    affected = []
    
    bss_seg = ida_segment.get_segm_by_name('.bss')
    if not bss_seg:
        print("[!] No .bss segment found")
        return {'detected': False, 'count': 0, 'functions': [], 'error': 'No .bss segment'}
    
    for func_ea in idautils.Functions():
        func = ida_funcs.get_func(func_ea)
        if not func:
            continue
        
        bss_refs = 0
        
        for head in idautils.Heads(func.start_ea, func.end_ea):
            for ref in idautils.DataRefsFrom(head):
                if bss_seg.start_ea <= ref < bss_seg.end_ea:
                    bss_refs += 1
        
        if bss_refs >= config['min_bss_refs']:
            affected.append({
                'address': hex(func_ea),
                'name': idc.get_func_name(func_ea),
                'bss_references': bss_refs,
            })
    
    print(f"[+] BCF: Found {len(affected)} affected functions")
    return {
        'detected': len(affected) > 0,
        'count': len(affected),
        'functions': affected,
    }


def detect_opaque() -> Dict:
    """Detect Opaque Predicates"""
    print("\n[*] Detecting Opaque Predicates...")
    
    config = CONFIG['opaque']
    affected = []
    
    bss_seg = ida_segment.get_segm_by_name('.bss')
    if not bss_seg:
        print("[!] No .bss segment found")
        return {'detected': False, 'count': 0, 'functions': [], 'error': 'No .bss segment'}
    
    for func_ea in idautils.Functions():
        func = ida_funcs.get_func(func_ea)
        if not func:
            continue
        
        opaque_count = 0
        
        for head in idautils.Heads(func.start_ea, func.end_ea):
            mnem = idc.print_insn_mnem(head)
            if mnem in ['cmp', 'test']:
                for ref in idautils.DataRefsFrom(head):
                    if bss_seg.start_ea <= ref < bss_seg.end_ea:
                        opaque_count += 1
        
        if opaque_count >= config['min_bss_comparisons']:
            affected.append({
                'address': hex(func_ea),
                'name': idc.get_func_name(func_ea),
                'opaque_predicates': opaque_count,
            })
    
    print(f"[+] Opaque: Found {len(affected)} affected functions")
    return {
        'detected': len(affected) > 0,
        'count': len(affected),
        'functions': affected,
    }


def detect_mba() -> Dict:
    """Detect MBA Expressions"""
    print("\n[*] Detecting MBA Expressions...")
    
    config = CONFIG['mba']
    affected = []
    
    bitwise_ops = ['xor', 'and', 'or', 'not', 'shl', 'shr', 'sar', 'rol', 'ror']
    
    for func_ea in idautils.Functions():
        func = ida_funcs.get_func(func_ea)
        if not func:
            continue
        
        total_insns = 0
        bitwise_count = 0
        
        for head in idautils.Heads(func.start_ea, func.end_ea):
            if idc.is_code(idc.get_full_flags(head)):
                total_insns += 1
                mnem = idc.print_insn_mnem(head).lower()
                if mnem in bitwise_ops:
                    bitwise_count += 1
        
        if total_insns > 50:
            density = bitwise_count / total_insns
            if density >= config['bitwise_threshold']:
                affected.append({
                    'address': hex(func_ea),
                    'name': idc.get_func_name(func_ea),
                    'bitwise_density': round(density, 3),
                    'bitwise_count': bitwise_count,
                    'total_instructions': total_insns,
                })
    
    print(f"[+] MBA: Found {len(affected)} affected functions")
    return {
        'detected': len(affected) > 0,
        'count': len(affected),
        'functions': affected,
    }


def run_detection():
    """Run all detection algorithms"""
    print("="*60)
    print("OBFUSCATION DETECTION - IDA Pro")
    print("="*60)
    
    start_time = time.time()
    
    binary_name = idc.get_input_file_path()
    arch = get_architecture()
    
    print(f"\nBinary: {binary_name}")
    print(f"Architecture: {arch}")
    print(f"Functions: {len(list(idautils.Functions()))}")
    
    results = {
        'binary': binary_name,
        'architecture': arch,
        'timestamp': datetime.now().isoformat(),
        'techniques': {},
    }
    
    # Run detectors
    results['techniques']['cff'] = detect_cff()
    results['techniques']['bcf'] = detect_bcf()
    results['techniques']['opaque'] = detect_opaque()
    results['techniques']['mba'] = detect_mba()
    
    elapsed = time.time() - start_time
    
    # Summary
    print("\n" + "="*60)
    print("DETECTION SUMMARY")
    print("="*60)
    
    detected_techniques = []
    for name, data in results['techniques'].items():
        if data.get('detected', False):
            detected_techniques.append(name.upper())
            print(f"\n[DETECTED] {name.upper()}")
            print(f"  Functions affected: {data['count']}")
            if data['functions']:
                print(f"  Examples:")
                for func in data['functions'][:3]:
                    print(f"    - {func['name']} at {func['address']}")
        else:
            print(f"\n[  ---   ] {name.upper()} - Not detected")
    
    print(f"\n\nTotal techniques detected: {len(detected_techniques)}")
    print(f"Analysis time: {elapsed:.2f} seconds")
    
    results['summary'] = {
        'detected_techniques': detected_techniques,
        'total_detected': len(detected_techniques),
        'analysis_time': elapsed,
    }
    
    # Save results
    try:
        output_path = Path(idc.get_input_file_path()).parent / "obfuscation_analysis.json"
        with open(output_path, 'w') as f:
            json.dump(results, f, indent=2)
        print(f"\n[+] Results saved to: {output_path}")
    except Exception as e:
        print(f"\n[!] Could not save results: {e}")
    
    return results


# Run when executed
if __name__ == "__main__":
    run_detection()
else:
    # When imported or exec'd in IDA
    run_detection()


