#!/usr/bin/env python3
"""
angr-based Control Flow Flattening Deobfuscation
Uses symbolic execution to rebuild original control flow
"""

import sys
import json
import time
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple
from dataclasses import dataclass

try:
    import angr
except ImportError:
    print("[!] angr not installed. Install with: pip install angr")
    sys.exit(1)


@dataclass
class StateTransition:
    from_block: int
    to_block: int
    state_value: Optional[int] = None


class CFFDeobfuscator:
    """Control Flow Flattening deobfuscator using angr"""
    
    def __init__(self, binary_path: str):
        self.binary_path = binary_path
        self.project = None
        self.cfg = None
    
    def load(self):
        """Load binary"""
        print(f"[*] Loading: {self.binary_path}")
        self.project = angr.Project(
            self.binary_path,
            auto_load_libs=False,
        )
        
        print("[*] Building CFG...")
        self.cfg = self.project.analyses.CFGFast(normalize=True)
        print(f"[+] CFG built")
    
    def analyze_function(self, func_addr: int, max_steps: int = 1000) -> Dict:
        """
        Analyze a CFF-obfuscated function
        Returns state transition graph and real blocks
        """
        print(f"\n[*] Analyzing function at 0x{func_addr:X}")
        
        func = self.cfg.kb.functions.get(func_addr)
        if func is None:
            return {'error': 'Function not found'}
        
        blocks = list(func.blocks)
        print(f"[+] Total blocks: {len(blocks)}")
        
        # Find dispatcher
        dispatcher = None
        max_preds = 0
        
        for block in blocks:
            try:
                pred_count = len(list(func.graph.predecessors(block)))
                if pred_count > max_preds:
                    max_preds = pred_count
                    dispatcher = block.addr
            except:
                pass
        
        if dispatcher:
            print(f"[+] Dispatcher at 0x{dispatcher:X} ({max_preds} predecessors)")
        
        # Symbolic execution to find state transitions
        all_blocks = {b.addr for b in blocks}
        reachable = set()
        transitions = []
        
        try:
            state = self.project.factory.blank_state(addr=func_addr)
            state.regs.rdi = state.solver.BVS("arg1", 64)
            state.regs.rsi = state.solver.BVS("arg2", 64)
            state.regs.rdx = state.solver.BVS("arg3", 64)
            
            simgr = self.project.factory.simgr(state)
            
            prev_blocks = {}
            steps = 0
            
            while simgr.active and steps < max_steps:
                simgr.step()
                steps += 1
                
                for s in simgr.active:
                    current = s.addr
                    
                    if current in all_blocks:
                        reachable.add(current)
                        
                        # Track transitions
                        prev = prev_blocks.get(id(s))
                        if prev and prev != current:
                            transitions.append(StateTransition(prev, current))
                        
                        prev_blocks[id(s)] = current
                
                if len(simgr.active) > 50:
                    simgr.active = simgr.active[:25]
        except Exception as e:
            print(f"[!] Symbolic execution error: {e}")
        
        unreachable = all_blocks - reachable
        
        print(f"[+] Reachable blocks: {len(reachable)}")
        print(f"[+] Unreachable blocks: {len(unreachable)}")
        print(f"[+] State transitions: {len(transitions)}")
        
        # Build transition graph
        transition_graph = {}
        for t in transitions:
            if t.from_block not in transition_graph:
                transition_graph[t.from_block] = set()
            transition_graph[t.from_block].add(t.to_block)
        
        return {
            'function': hex(func_addr),
            'dispatcher': hex(dispatcher) if dispatcher else None,
            'total_blocks': len(blocks),
            'real_blocks': sorted([hex(b) for b in reachable]),
            'fake_blocks': sorted([hex(b) for b in unreachable]),
            'transition_graph': {
                hex(k): [hex(v) for v in vals]
                for k, vals in transition_graph.items()
            },
            'real_block_count': len(reachable),
            'fake_block_count': len(unreachable),
        }
    
    def generate_patches(self, analysis: Dict) -> List[Dict]:
        """
        Generate patches to remove CFF
        """
        patches = []
        
        # Patch 1: NOP fake blocks
        for fake_block in analysis.get('fake_blocks', []):
            patches.append({
                'type': 'nop',
                'address': fake_block,
                'description': 'NOP fake block',
            })
        
        # Patch 2: Fix dispatcher jumps
        dispatcher = analysis.get('dispatcher')
        if dispatcher:
            for from_block, to_blocks in analysis.get('transition_graph', {}).items():
                if len(to_blocks) == 1:
                    patches.append({
                        'type': 'jump',
                        'from': from_block,
                        'to': to_blocks[0],
                        'description': 'Direct jump (bypass dispatcher)',
                    })
        
        return patches
    
    def save_analysis(self, analysis: Dict, output_path: str = None):
        """Save analysis to JSON"""
        if output_path is None:
            output_path = Path(self.binary_path).parent / f"cff_analysis_{analysis['function']}.json"
        
        with open(output_path, 'w') as f:
            json.dump(analysis, f, indent=2)
        
        print(f"[+] Analysis saved to: {output_path}")


def main():
    if len(sys.argv) < 3:
        print("Usage: python deobfuscate_cff.py <binary> <function_address>")
        print("Example: python deobfuscate_cff.py binary.so 0x401000")
        sys.exit(1)
    
    binary_path = sys.argv[1]
    func_addr = int(sys.argv[2], 16) if sys.argv[2].startswith('0x') else int(sys.argv[2])
    
    print("="*60)
    print("CFF DEOBFUSCATION - angr")
    print("="*60)
    
    deob = CFFDeobfuscator(binary_path)
    deob.load()
    
    analysis = deob.analyze_function(func_addr)
    
    if 'error' not in analysis:
        deob.save_analysis(analysis)
        
        patches = deob.generate_patches(analysis)
        
        print("\n" + "="*60)
        print("DEOBFUSCATION SUMMARY")
        print("="*60)
        print(f"\n  Function: {analysis['function']}")
        print(f"  Dispatcher: {analysis['dispatcher']}")
        print(f"  Real blocks: {analysis['real_block_count']}")
        print(f"  Fake blocks: {analysis['fake_block_count']}")
        print(f"  Patches generated: {len(patches)}")
        
        # Save patches
        patches_path = Path(binary_path).parent / f"cff_patches_{analysis['function']}.json"
        with open(patches_path, 'w') as f:
            json.dump(patches, f, indent=2)
        print(f"\n[+] Patches saved to: {patches_path}")
    else:
        print(f"\n[!] Error: {analysis['error']}")


if __name__ == "__main__":
    main()


