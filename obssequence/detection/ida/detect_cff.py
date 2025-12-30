#!/usr/bin/env python3
"""
IDA Pro Script: Detect Control Flow Flattening
Identifies functions with CFF/FLA obfuscation
"""

import json
from pathlib import Path
from typing import Dict, List, Optional

import idautils
import idc
import ida_funcs
import ida_gdl


CONFIG = {
    'min_dispatcher_predecessors': 10,
    'min_blocks': 20,
    'verbose': True,
}


def analyze_function(func_ea: int) -> Optional[Dict]:
    """Analyze single function for CFF patterns"""
    func = ida_funcs.get_func(func_ea)
    if not func:
        return None
    
    try:
        flowchart = ida_gdl.FlowChart(func)
        blocks = list(flowchart)
        
        if len(blocks) < CONFIG['min_blocks']:
            return None
        
        # Find dispatcher (block with most predecessors)
        max_preds = 0
        dispatcher = None
        dispatcher_addr = None
        
        block_info = []
        for block in blocks:
            pred_count = sum(1 for _ in block.preds())
            succ_count = sum(1 for _ in block.succs())
            
            block_info.append({
                'start': block.start_ea,
                'end': block.end_ea,
                'predecessors': pred_count,
                'successors': succ_count,
            })
            
            if pred_count > max_preds:
                max_preds = pred_count
                dispatcher = block
                dispatcher_addr = block.start_ea
        
        # Check if this looks like CFF
        if max_preds < CONFIG['min_dispatcher_predecessors']:
            return None
        
        # Find state variable updates
        state_updates = []
        for head in idautils.Heads(func.start_ea, func.end_ea):
            mnem = idc.print_insn_mnem(head)
            if mnem == 'mov':
                disasm = idc.GetDisasm(head)
                # Look for state variable pattern: mov [rbp+xxx], imm
                if '[rbp' in disasm or '[rsp' in disasm:
                    op2 = idc.get_operand_value(head, 1)
                    if 0 <= op2 <= 1000:
                        state_updates.append({
                            'address': hex(head),
                            'instruction': disasm,
                            'value': op2,
                        })
        
        return {
            'address': hex(func_ea),
            'name': idc.get_func_name(func_ea),
            'size': func.end_ea - func.start_ea,
            'total_blocks': len(blocks),
            'dispatcher': {
                'address': hex(dispatcher_addr),
                'predecessors': max_preds,
            },
            'state_updates': state_updates[:20],
            'confidence': min(1.0, max_preds / 30),
        }
    except Exception as e:
        return None


def detect_cff_functions() -> List[Dict]:
    """Find all functions with CFF obfuscation"""
    print("[*] Scanning for Control Flow Flattening...")
    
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
                      f"(dispatcher: {result['dispatcher']['predecessors']} preds)")
    
    return affected


def main():
    print("="*60)
    print("Control Flow Flattening Detection")
    print("="*60)
    
    functions = detect_cff_functions()
    
    print(f"\n[+] Found {len(functions)} CFF-obfuscated functions")
    
    if functions:
        print("\nTop affected functions:")
        # Sort by dispatcher predecessor count
        sorted_funcs = sorted(functions, 
                             key=lambda x: x['dispatcher']['predecessors'], 
                             reverse=True)
        for func in sorted_funcs[:10]:
            print(f"  {func['name']}")
            print(f"    Address: {func['address']}")
            print(f"    Dispatcher predecessors: {func['dispatcher']['predecessors']}")
            print(f"    Total blocks: {func['total_blocks']}")
            print(f"    Confidence: {func['confidence']:.1%}")
    
    # Save results
    try:
        output_path = Path(idc.get_input_file_path()).parent / "cff_detection.json"
        with open(output_path, 'w') as f:
            json.dump({
                'technique': 'Control Flow Flattening',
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


