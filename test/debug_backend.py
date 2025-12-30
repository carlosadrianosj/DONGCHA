#!/usr/bin/env python3
"""
Debug script to check what Radare2 is actually returning
"""

import sys
sys.path.insert(0, '/app')

try:
    import r2pipe
    from dongcha.backends.radare2 import Radare2Backend
    
    binary_path = '/app/test_binaries/test_binary'
    
    print("=" * 60)
    print("RADARE2 BACKEND DEBUG")
    print("=" * 60)
    
    # Test direct r2pipe
    print("\n[1] Direct r2pipe test:")
    r2 = r2pipe.open(binary_path)
    r2.cmd('aaa')
    
    funcs_json = r2.cmdj('aflj')
    print(f"    Functions from aflj: {len(funcs_json) if funcs_json else 0}")
    
    if funcs_json:
        print("\n    First 5 functions:")
        for i, f in enumerate(funcs_json[:5]):
            print(f"      {i+1}. {f.get('name', 'N/A')} @ {f.get('offset', 0):x} (size: {f.get('size', 0)})")
    
    # Test backend
    print("\n[2] Backend test:")
    backend = Radare2Backend(binary_path)
    functions = backend.get_functions()
    print(f"    Backend.get_functions(): {len(functions)}")
    
    if functions:
        print("\n    First 5 functions from backend:")
        for i, f in enumerate(functions[:5]):
            print(f"      {i+1}. {f.name} @ {f.address:x} (size: {f.size}, start: {f.start:x}, end: {f.end:x})")
        
        # Test one function
        test_func = functions[0]
        print(f"\n[3] Testing function: {test_func.name}")
        
        blocks = backend.get_basic_blocks(test_func.address)
        print(f"    Basic blocks: {len(blocks)}")
        
        cfg = backend.get_cfg(test_func.address)
        print(f"    CFG nodes: {len(cfg.nodes)}")
        print(f"    CFG edges: {len(cfg.edges)}")
        
        instructions = backend.get_instructions(test_func.start, test_func.end)
        print(f"    Instructions: {len(instructions)}")
        
        if instructions:
            print("\n    First 10 instructions:")
            for i, insn in enumerate(instructions[:10]):
                print(f"      {i+1}. {insn.mnemonic} {insn.operands} @ {insn.address:x}")
    else:
        print("    ❌ NO FUNCTIONS FOUND!")
    
    # Test segments
    print("\n[4] Segments:")
    segments = backend.get_segments()
    print(f"    Total segments: {len(segments)}")
    for seg in segments:
        print(f"      - {seg.name} @ {seg.address:x} (size: {seg.size})")
    
    r2.quit()
    backend.close()
    
except Exception as e:
    print(f"ERROR: {e}")
    import traceback
    traceback.print_exc()
    sys.exit(1)

