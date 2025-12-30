#!/usr/bin/env python3
"""
IDA Pro Script: Detect MBA Expressions
Identifies functions with Mixed Boolean-Arithmetic obfuscation
"""

import json
from pathlib import Path
from typing import Dict, List, Optional

import idautils
import idc
import ida_funcs


CONFIG = {
    'bitwise_threshold': 0.25,
    'min_instructions': 50,
    'verbose': True,
}

BITWISE_OPS = ['xor', 'and', 'or', 'not', 'shl', 'shr', 'sar', 'rol', 'ror']


def analyze_function(func_ea: int) -> Optional[Dict]:
    """Analyze single function for MBA patterns"""
    func = ida_funcs.get_func(func_ea)
    if not func:
        return None
    
    total_insns = 0
    bitwise_count = 0
    xor_count = 0
    and_count = 0
    or_count = 0
    
    bitwise_locations = []
    
    for head in idautils.Heads(func.start_ea, func.end_ea):
        if not idc.is_code(idc.get_full_flags(head)):
            continue
        
        total_insns += 1
        mnem = idc.print_insn_mnem(head).lower()
        
        if mnem in BITWISE_OPS:
            bitwise_count += 1
            
            if mnem == 'xor':
                xor_count += 1
            elif mnem == 'and':
                and_count += 1
            elif mnem == 'or':
                or_count += 1
            
            if len(bitwise_locations) < 20:
                bitwise_locations.append({
                    'address': hex(head),
                    'instruction': idc.GetDisasm(head),
                })
    
    if total_insns < CONFIG['min_instructions']:
        return None
    
    density = bitwise_count / total_insns
    
    if density < CONFIG['bitwise_threshold']:
        return None
    
    return {
        'address': hex(func_ea),
        'name': idc.get_func_name(func_ea),
        'size': func.end_ea - func.start_ea,
        'total_instructions': total_insns,
        'bitwise_operations': {
            'total': bitwise_count,
            'xor': xor_count,
            'and': and_count,
            'or': or_count,
        },
        'density': round(density, 4),
        'sample_locations': bitwise_locations[:10],
        'confidence': min(1.0, density / 0.5),
    }


def detect_mba_functions() -> List[Dict]:
    """Find all functions with MBA obfuscation"""
    print("[*] Scanning for MBA Expressions...")
    
    affected = []
    total = len(list(idautils.Functions()))
    
    for idx, func_ea in enumerate(idautils.Functions()):
        if CONFIG['verbose'] and idx % 100 == 0:
            print(f"[*] Progress: {idx}/{total} functions...")
        
        result = analyze_function(func_ea)
        if result:
            affected.append(result)
            if CONFIG['verbose']:
                print(f"[+] Found: {result['name']} at {result['address']} "
                      f"(density: {result['density']:.1%})")
    
    return affected


def main():
    print("="*60)
    print("MBA Expression Detection")
    print("="*60)
    
    functions = detect_mba_functions()
    
    print(f"\n[+] Found {len(functions)} MBA-obfuscated functions")
    
    if functions:
        print("\nTop affected functions (by bitwise density):")
        sorted_funcs = sorted(functions, key=lambda x: x['density'], reverse=True)
        
        for func in sorted_funcs[:10]:
            print(f"\n  {func['name']}")
            print(f"    Address: {func['address']}")
            print(f"    Bitwise density: {func['density']:.1%}")
            print(f"    Bitwise ops: {func['bitwise_operations']['total']}")
            print(f"      XOR: {func['bitwise_operations']['xor']}")
            print(f"      AND: {func['bitwise_operations']['and']}")
            print(f"      OR: {func['bitwise_operations']['or']}")
            print(f"    Confidence: {func['confidence']:.1%}")
    
    # Save results
    try:
        output_path = Path(idc.get_input_file_path()).parent / "mba_detection.json"
        with open(output_path, 'w') as f:
            json.dump({
                'technique': 'Mixed Boolean-Arithmetic',
                'detected': len(functions) > 0,
                'count': len(functions),
                'functions': functions,
            }, f, indent=2)
        print(f"\n[+] Results saved to: {output_path}")
    except Exception as e:
        print(f"\n[!] Could not save results: {e}")
    
    return functions


if __name__ == "__main__":
    main()
else:
    main()


