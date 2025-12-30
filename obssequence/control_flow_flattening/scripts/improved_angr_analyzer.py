#!/usr/bin/env python3
"""
Improved angr Analyzer with Better Dependency Handling
Handles external dependencies (Python API, OpenSSL) more gracefully
Identifies Control Flow Flattening dispatchers and real/fake blocks
"""

import json
import sys
from pathlib import Path

try:
    import angr
except ImportError:
    print("[!] Missing dependency: angr")
    print("[!] Install with: pip install angr")
    sys.exit(1)

TARGET_FUNCS = {
    "WC_Helper_Encrypt_71CD30": 0x71CD30,
    "WC_Helper_Encrypt_714F80": 0x714F80,
    "WC_Helper_Encrypt_7174D0": 0x7174D0,
    "WC_DeviceInfo_Build": 0xB09790,
}

BINARY_PATH = Path("wcprobe/wcprobe.so")


class PythonAPIHook(angr.SimProcedure):
    """Hook Python API calls to return unconstrained values"""
    def run(self):
        # Return a symbolic value
        return self.state.solver.BVS('python_retval', 64)


class OpenSSLHook(angr.SimProcedure):
    """Hook OpenSSL calls to return unconstrained values"""
    def run(self):
        # Return a symbolic value
        return self.state.solver.BVS('openssl_retval', 64)


def hook_python_api(state):
    """Hook Python API calls"""
    state.regs.rax = state.solver.BVS('python_retval', 64)
    return state


def hook_openssl(state):
    """Hook OpenSSL calls"""
    state.regs.rax = state.solver.BVS('openssl_retval', 64)
    return state


def analyze_function(proj, func_addr, func_name):
    """Analyze single function for FLA components with better dependency handling"""
    print(f"\n[*] Analyzing {func_name} at 0x{func_addr:X}")
    
    try:
        # Get the main object
        main_obj = proj.loader.main_object
        
        # For shared objects, angr uses file offsets
        # The loader maps them correctly
        base_addr = main_obj.min_addr
        load_addr = base_addr + func_addr
        
        print(f"[*] Base address: 0x{base_addr:X}")
        print(f"[*] Function load address: 0x{load_addr:X}")
        
        # Hook common external dependencies
        # Find Python API functions
        python_funcs = [
            'PyBytes_AsStringAndSize',
            'PyBytes_FromStringAndSize',
            'PyObject_CallObject',
            'PyObject_GetAttrString',
        ]
        
        for func_name_py in python_funcs:
            try:
                func_sym = proj.loader.find_symbol(func_name_py)
                if func_sym:
                    proj.hook(func_sym.rebased_addr, PythonAPIHook, length=5)
                    print(f"[*] Hooked: {func_name_py}")
            except:
                pass
        
        # Hook OpenSSL functions
        openssl_funcs = [
            'EVP_EncryptInit_ex',
            'EVP_EncryptUpdate',
            'EVP_EncryptFinal_ex',
            'RSA_public_encrypt',
        ]
        
        for func_name_ssl in openssl_funcs:
            try:
                func_sym = proj.loader.find_symbol(func_name_ssl)
                if func_sym:
                    proj.hook(func_sym.rebased_addr, OpenSSLHook, length=5)
                    print(f"[*] Hooked: {func_name_ssl}")
            except:
                pass
        
        # Get CFG for function region
        # Use appropriate region size based on function
        # WC_DeviceInfo_Build is 5121 bytes (0x1401), others are smaller
        if func_name == "WC_DeviceInfo_Build":
            region_size = 0x1500  # 5121 bytes + padding
        else:
            region_size = 0x5000  # Larger region for other functions
        
        print("[*] Building CFG...")
        cfg = proj.analyses.CFGFast(
            regions=[(load_addr, load_addr + region_size)],
            normalize=True,
            force_complete_scan=False
        )
        
        # Identify dispatcher (block with most predecessors)
        dispatcher = None
        max_preds = 0
        
        func_nodes = []
        # Iterate over CFG graph nodes
        for node in cfg.graph.nodes():
            # Check if node is in function range (using load address)
            if load_addr <= node.addr < load_addr + 0x5000:
                func_nodes.append(node)
                preds = list(cfg.graph.predecessors(node))
                if len(preds) > max_preds:
                    max_preds = len(preds)
                    dispatcher = node
        
        print(f"[+] Found {len(func_nodes)} basic blocks")
        if dispatcher:
            print(f"[+] Dispatcher identified at 0x{dispatcher.addr:X} ({max_preds} predecessors)")
        
        # Symbolic execution to find real paths
        print("[*] Running symbolic execution...")
        state = proj.factory.blank_state(addr=load_addr)
        
        # Setup initial state
        # Set up stack
        state.regs.rsp = 0x7fffffff0000
        state.regs.rbp = 0x7fffffff0000
        
        # Set function arguments (unconstrained symbolic values)
        state.regs.rdi = state.solver.BVS("arg1", 64)
        state.regs.rsi = state.solver.BVS("arg2", 64)
        state.regs.rdx = state.solver.BVS("arg3", 64)
        
        simgr = proj.factory.simgr(state)
        
        reachable_blocks = set()
        max_steps = 2000  # Increased for obfuscated code
        step_count = 0
        
        while simgr.active and step_count < max_steps:
            simgr.step()
            step_count += 1
            
            # Track all active states
            for s in simgr.active:
                reachable_blocks.add(s.addr)
            
            # Limit active states to prevent explosion
            if len(simgr.active) > 100:
                # Keep only first 50 most promising states
                simgr.active = simgr.active[:50]
        
        print(f"[+] Explored {step_count} steps")
        print(f"[+] Found {len(reachable_blocks)} reachable blocks")
        
        # Blocks NOT in reachable_blocks are likely fake
        all_blocks = {node.addr for node in func_nodes}
        fake_blocks = all_blocks - reachable_blocks
        
        print(f"[+] Identified {len(fake_blocks)} fake blocks")
        
        # Identify real blocks (those that jump to dispatcher)
        real_blocks_that_jump_to_dispatcher = []
        if dispatcher:
            for node in func_nodes:
                succs = list(cfg.graph.successors(node))
                if any(succ.addr == dispatcher.addr for succ in succs):
                    if node.addr in reachable_blocks:
                        real_blocks_that_jump_to_dispatcher.append(node.addr)
        
        return {
            "function_name": func_name,
            "function_address": hex(func_addr),
            "load_address": hex(load_addr),
            "base_address": hex(base_addr),
            "dispatcher": hex(dispatcher.addr) if dispatcher else None,
            "dispatcher_predecessors": max_preds,
            "total_blocks": len(all_blocks),
            "real_blocks": sorted([hex(b) for b in reachable_blocks]),
            "fake_blocks": sorted([hex(b) for b in fake_blocks]),
            "real_blocks_count": len(reachable_blocks),
            "fake_blocks_count": len(fake_blocks),
            "blocks_jumping_to_dispatcher": sorted([hex(b) for b in real_blocks_that_jump_to_dispatcher]),
            "steps_explored": step_count,
        }
        
    except Exception as e:
        print(f"[!] Error analyzing {func_name}: {e}")
        import traceback
        traceback.print_exc()
        return {
            "function_name": func_name,
            "function_address": hex(func_addr),
            "error": str(e)
        }


def main():
    """Main execution"""
    if not BINARY_PATH.exists():
        print(f"[!] Binary not found: {BINARY_PATH}")
        print("[!] Please ensure wcprobe.so is in wcprobe/ directory")
        return
    
    print(f"[*] Loading binary: {BINARY_PATH}")
    # Load with auto_load_libs=True to resolve dependencies
    proj = angr.Project(str(BINARY_PATH), auto_load_libs=True, load_debug_info=False)
    print("[+] Binary loaded")
    
    # Print loader information
    main_obj = proj.loader.main_object
    print(f"[*] Main object: {main_obj}")
    print(f"[*] Base address: 0x{main_obj.min_addr:X}")
    
    results = {}
    
    for name, addr in TARGET_FUNCS.items():
        print(f"\n{'='*60}")
        result = analyze_function(proj, addr, name)
        results[name] = result
    
    # Save results
    output_file = Path("wcprobe/analysis/angr_analysis_improved.json")
    output_file.parent.mkdir(parents=True, exist_ok=True)
    
    with open(output_file, "w") as f:
        json.dump(results, f, indent=2)
    
    print(f"\n[+] Results saved to {output_file}")
    
    # Print summary
    print("\n" + "="*60)
    print("SUMMARY")
    print("="*60)
    for name, data in results.items():
        if "error" not in data:
            print(f"\n{name}:")
            print(f"  Total blocks: {data['total_blocks']}")
            print(f"  Real blocks: {data['real_blocks_count']}")
            print(f"  Fake blocks: {data['fake_blocks_count']}")
            print(f"  Steps explored: {data.get('steps_explored', 0)}")
            if data.get("dispatcher"):
                print(f"  Dispatcher: {data['dispatcher']}")


if __name__ == "__main__":
    main()

