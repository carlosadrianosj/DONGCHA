#!/usr/bin/env python3
"""
angr-based Symbolic Analyzer for Obfuscation Detection
Uses symbolic execution to identify fake blocks and dead code
"""

import sys
import json
import time
from pathlib import Path
from datetime import datetime
from typing import Dict, List, Optional, Set
from dataclasses import dataclass, field

try:
    import angr
except ImportError:
    print("[!] angr not installed. Install with: pip install angr")
    sys.exit(1)


@dataclass
class FunctionAnalysis:
    address: int
    name: str
    total_blocks: int
    reachable_blocks: int
    unreachable_blocks: int
    dispatcher: Optional[int] = None
    dispatcher_predecessors: int = 0
    cff_detected: bool = False
    bcf_detected: bool = False
    fake_ratio: float = 0.0


class SymbolicAnalyzer:
    """angr-based symbolic analyzer for obfuscation detection"""
    
    def __init__(self, binary_path: str):
        self.binary_path = binary_path
        self.project = None
        self.cfg = None
        self.arch = None
    
    def load(self):
        """Load binary with angr"""
        print(f"[*] Loading: {self.binary_path}")
        self.project = angr.Project(
            self.binary_path,
            auto_load_libs=False,
            load_debug_info=False
        )
        
        arch_name = self.project.arch.name.lower()
        if 'amd64' in arch_name or 'x86_64' in arch_name:
            self.arch = 'x64'
        elif 'x86' in arch_name or 'i386' in arch_name:
            self.arch = 'x86'
        elif 'aarch64' in arch_name:
            self.arch = 'arm64'
        elif 'arm' in arch_name:
            self.arch = 'arm32'
        else:
            self.arch = arch_name
        
        print(f"[+] Architecture: {self.arch}")
        
        print("[*] Building CFG...")
        self.cfg = self.project.analyses.CFGFast(normalize=True)
        print(f"[+] CFG built: {len(self.cfg.kb.functions)} functions")
    
    def analyze_function(self, func_addr: int, max_steps: int = 500) -> Optional[FunctionAnalysis]:
        """Analyze single function with symbolic execution"""
        func = self.cfg.kb.functions.get(func_addr)
        if func is None:
            return None
        
        blocks = list(func.blocks)
        if len(blocks) < 10:
            return None
        
        all_block_addrs = {b.addr for b in blocks}
        
        # Find dispatcher
        max_preds = 0
        dispatcher = None
        
        for block in blocks:
            try:
                pred_count = len(list(func.graph.predecessors(block)))
                if pred_count > max_preds:
                    max_preds = pred_count
                    dispatcher = block.addr
            except Exception:
                pass
        
        # Symbolic execution to find reachable blocks
        reachable = set()
        
        try:
            state = self.project.factory.blank_state(addr=func_addr)
            
            # Set up symbolic arguments
            state.regs.rdi = state.solver.BVS("arg1", 64)
            state.regs.rsi = state.solver.BVS("arg2", 64)
            state.regs.rdx = state.solver.BVS("arg3", 64)
            
            simgr = self.project.factory.simgr(state)
            
            steps = 0
            while simgr.active and steps < max_steps:
                simgr.step()
                steps += 1
                
                for s in simgr.active:
                    if s.addr in all_block_addrs:
                        reachable.add(s.addr)
                
                # Limit state explosion
                if len(simgr.active) > 50:
                    simgr.active = simgr.active[:25]
        except Exception as e:
            pass
        
        unreachable = all_block_addrs - reachable
        fake_ratio = len(unreachable) / len(all_block_addrs) if all_block_addrs else 0
        
        # Determine obfuscation types
        cff_detected = max_preds >= 10
        bcf_detected = fake_ratio >= 0.5
        
        return FunctionAnalysis(
            address=func_addr,
            name=func.name or f'sub_{func_addr:x}',
            total_blocks=len(blocks),
            reachable_blocks=len(reachable),
            unreachable_blocks=len(unreachable),
            dispatcher=dispatcher,
            dispatcher_predecessors=max_preds,
            cff_detected=cff_detected,
            bcf_detected=bcf_detected,
            fake_ratio=fake_ratio,
        )
    
    def analyze_all(self, limit: int = 50) -> Dict:
        """Analyze all functions"""
        print(f"\n[*] Analyzing functions (limit: {limit})...")
        
        start_time = time.time()
        
        results = {
            'binary': self.binary_path,
            'architecture': self.arch,
            'timestamp': datetime.now().isoformat(),
            'functions_analyzed': 0,
            'cff_detected': [],
            'bcf_detected': [],
            'summary': {},
        }
        
        # Get functions with significant size
        funcs = [
            (addr, func) for addr, func in self.cfg.kb.functions.items()
            if len(list(func.blocks)) > 20
        ][:limit]
        
        for idx, (addr, func) in enumerate(funcs):
            if idx % 10 == 0:
                print(f"[*] Progress: {idx}/{len(funcs)} functions...")
            
            analysis = self.analyze_function(addr)
            if analysis:
                results['functions_analyzed'] += 1
                
                if analysis.cff_detected:
                    results['cff_detected'].append({
                        'address': hex(analysis.address),
                        'name': analysis.name,
                        'dispatcher': hex(analysis.dispatcher) if analysis.dispatcher else None,
                        'dispatcher_predecessors': analysis.dispatcher_predecessors,
                        'total_blocks': analysis.total_blocks,
                    })
                
                if analysis.bcf_detected:
                    results['bcf_detected'].append({
                        'address': hex(analysis.address),
                        'name': analysis.name,
                        'total_blocks': analysis.total_blocks,
                        'reachable_blocks': analysis.reachable_blocks,
                        'unreachable_blocks': analysis.unreachable_blocks,
                        'fake_ratio': round(analysis.fake_ratio, 3),
                    })
        
        elapsed = time.time() - start_time
        
        results['summary'] = {
            'functions_analyzed': results['functions_analyzed'],
            'cff_count': len(results['cff_detected']),
            'bcf_count': len(results['bcf_detected']),
            'analysis_time': elapsed,
        }
        
        print(f"\n[+] Analysis complete in {elapsed:.2f} seconds")
        print(f"    Functions analyzed: {results['functions_analyzed']}")
        print(f"    CFF detected: {len(results['cff_detected'])}")
        print(f"    BCF detected: {len(results['bcf_detected'])}")
        
        return results
    
    def save_results(self, results: Dict, output_path: str = None):
        """Save results to JSON"""
        if output_path is None:
            output_path = Path(self.binary_path).parent / "angr_obfuscation_analysis.json"
        
        with open(output_path, 'w') as f:
            json.dump(results, f, indent=2)
        
        print(f"[+] Results saved to: {output_path}")


def main():
    if len(sys.argv) < 2:
        print("Usage: python symbolic_analyzer.py <binary> [function_limit]")
        sys.exit(1)
    
    binary_path = sys.argv[1]
    limit = int(sys.argv[2]) if len(sys.argv) > 2 else 50
    
    print("="*60)
    print("SYMBOLIC OBFUSCATION ANALYZER - angr")
    print("="*60)
    
    analyzer = SymbolicAnalyzer(binary_path)
    analyzer.load()
    
    results = analyzer.analyze_all(limit=limit)
    analyzer.save_results(results)
    
    # Print summary
    print("\n" + "="*60)
    print("DETECTION SUMMARY")
    print("="*60)
    
    if results['cff_detected']:
        print(f"\n[DETECTED] CFF - {len(results['cff_detected'])} functions")
        for func in results['cff_detected'][:5]:
            print(f"    {func['name']} at {func['address']}")
            print(f"      Dispatcher predecessors: {func['dispatcher_predecessors']}")
    
    if results['bcf_detected']:
        print(f"\n[DETECTED] BCF - {len(results['bcf_detected'])} functions")
        for func in results['bcf_detected'][:5]:
            print(f"    {func['name']} at {func['address']}")
            print(f"      Fake block ratio: {func['fake_ratio']:.1%}")


if __name__ == "__main__":
    main()


