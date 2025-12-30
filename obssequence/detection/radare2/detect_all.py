#!/usr/bin/env python3
"""
Radare2 Script: Detect All Obfuscation Techniques
Run with: r2 -i detect_all.py binary
Or: python detect_all.py binary
"""

import sys
import json
import time
from pathlib import Path
from datetime import datetime
from typing import Dict, List, Optional

try:
    import r2pipe
except ImportError:
    print("[!] r2pipe not installed. Install with: pip install r2pipe")
    sys.exit(1)


CONFIG = {
    'cff': {
        'min_dispatcher_predecessors': 10,
        'min_blocks': 20,
    },
    'opaque': {
        'min_bss_comparisons': 3,
    },
    'mba': {
        'bitwise_threshold': 0.25,
        'min_instructions': 50,
    },
}

BITWISE_OPS = ['xor', 'and', 'or', 'not', 'shl', 'shr', 'sar', 'rol', 'ror']


class R2Detector:
    def __init__(self, binary_path: str):
        self.binary_path = binary_path
        self.r2 = None
        self.arch = None
        self.bits = None
    
    def connect(self):
        """Connect to radare2"""
        print(f"[*] Opening: {self.binary_path}")
        self.r2 = r2pipe.open(self.binary_path)
        
        print("[*] Analyzing binary...")
        self.r2.cmd('aaa')
        
        info = self.r2.cmdj('ij')
        self.arch = info.get('bin', {}).get('arch', 'unknown')
        self.bits = info.get('bin', {}).get('bits', 64)
        
        print(f"[+] Architecture: {self.arch} ({self.bits}-bit)")
    
    def close(self):
        """Close radare2 connection"""
        if self.r2:
            self.r2.quit()
    
    def get_functions(self) -> List[Dict]:
        """Get all functions"""
        return self.r2.cmdj('aflj') or []
    
    def detect_cff(self) -> Dict:
        """Detect Control Flow Flattening"""
        print("\n[*] Detecting Control Flow Flattening...")
        
        config = CONFIG['cff']
        affected = []
        funcs = self.get_functions()
        
        for func in funcs:
            func_addr = func.get('offset', 0)
            func_name = func.get('name', f'fcn_{func_addr:x}')
            
            # Get basic blocks
            blocks = self.r2.cmdj(f'afbj {func_addr}') or []
            
            if len(blocks) < config['min_blocks']:
                continue
            
            # Find dispatcher
            max_preds = 0
            dispatcher = None
            
            for block in blocks:
                block_addr = block.get('addr', 0)
                
                # Count incoming references
                xrefs = self.r2.cmdj(f'axtj {block_addr}') or []
                pred_count = len([x for x in xrefs if x.get('type') == 'CODE'])
                
                if pred_count > max_preds:
                    max_preds = pred_count
                    dispatcher = block_addr
            
            if max_preds >= config['min_dispatcher_predecessors']:
                affected.append({
                    'address': hex(func_addr),
                    'name': func_name,
                    'dispatcher': hex(dispatcher) if dispatcher else None,
                    'predecessors': max_preds,
                    'blocks': len(blocks),
                })
        
        print(f"[+] CFF: Found {len(affected)} affected functions")
        return {
            'detected': len(affected) > 0,
            'count': len(affected),
            'functions': affected,
        }
    
    def detect_opaque(self) -> Dict:
        """Detect Opaque Predicates"""
        print("\n[*] Detecting Opaque Predicates...")
        
        config = CONFIG['opaque']
        affected = []
        
        # Get sections
        sections = self.r2.cmdj('iSj') or []
        bss_section = next((s for s in sections if '.bss' in s.get('name', '')), None)
        
        if not bss_section:
            print("[!] No .bss section found")
            return {'detected': False, 'count': 0, 'functions': [], 'error': 'No .bss section'}
        
        funcs = self.get_functions()
        
        for func in funcs:
            func_addr = func.get('offset', 0)
            func_name = func.get('name', f'fcn_{func_addr:x}')
            
            # Disassemble function
            disasm = self.r2.cmd(f'pdf @ {func_addr}') or ''
            
            # Count .bss comparisons
            opaque_count = 0
            for line in disasm.split('\n'):
                line_lower = line.lower()
                if any(op in line_lower for op in ['cmp', 'test']):
                    if 'bss' in line_lower:
                        opaque_count += 1
            
            if opaque_count >= config['min_bss_comparisons']:
                affected.append({
                    'address': hex(func_addr),
                    'name': func_name,
                    'opaque_predicates': opaque_count,
                })
        
        print(f"[+] Opaque: Found {len(affected)} affected functions")
        return {
            'detected': len(affected) > 0,
            'count': len(affected),
            'functions': affected,
        }
    
    def detect_mba(self) -> Dict:
        """Detect MBA Expressions"""
        print("\n[*] Detecting MBA Expressions...")
        
        config = CONFIG['mba']
        affected = []
        funcs = self.get_functions()
        
        for func in funcs:
            func_addr = func.get('offset', 0)
            func_name = func.get('name', f'fcn_{func_addr:x}')
            
            # Disassemble function
            disasm_json = self.r2.cmdj(f'pdfj @ {func_addr}') or {}
            ops = disasm_json.get('ops', [])
            
            if len(ops) < config['min_instructions']:
                continue
            
            bitwise_count = 0
            for op in ops:
                opcode = op.get('opcode', '').split()[0].lower()
                if opcode in BITWISE_OPS:
                    bitwise_count += 1
            
            density = bitwise_count / len(ops)
            
            if density >= config['bitwise_threshold']:
                affected.append({
                    'address': hex(func_addr),
                    'name': func_name,
                    'bitwise_density': round(density, 4),
                    'bitwise_count': bitwise_count,
                    'total_instructions': len(ops),
                })
        
        print(f"[+] MBA: Found {len(affected)} affected functions")
        return {
            'detected': len(affected) > 0,
            'count': len(affected),
            'functions': affected,
        }
    
    def run_detection(self) -> Dict:
        """Run all detection algorithms"""
        print("="*60)
        print("OBFUSCATION DETECTION - Radare2")
        print("="*60)
        
        start_time = time.time()
        
        self.connect()
        
        funcs = self.get_functions()
        print(f"\nBinary: {self.binary_path}")
        print(f"Architecture: {self.arch} ({self.bits}-bit)")
        print(f"Functions: {len(funcs)}")
        
        results = {
            'binary': self.binary_path,
            'architecture': f'{self.arch}_{self.bits}',
            'timestamp': datetime.now().isoformat(),
            'techniques': {},
        }
        
        # Run detectors
        results['techniques']['cff'] = self.detect_cff()
        results['techniques']['opaque'] = self.detect_opaque()
        results['techniques']['mba'] = self.detect_mba()
        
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
            else:
                print(f"\n[  ---   ] {name.upper()} - Not detected")
        
        print(f"\n\nTotal techniques detected: {len(detected_techniques)}")
        print(f"Analysis time: {elapsed:.2f} seconds")
        
        results['summary'] = {
            'detected_techniques': detected_techniques,
            'total_detected': len(detected_techniques),
            'analysis_time': elapsed,
        }
        
        self.close()
        
        # Save results
        output_path = Path(self.binary_path).parent / "r2_obfuscation_analysis.json"
        with open(output_path, 'w') as f:
            json.dump(results, f, indent=2)
        print(f"\n[+] Results saved to: {output_path}")
        
        return results


def main():
    if len(sys.argv) < 2:
        print("Usage: python detect_all.py <binary>")
        print("   or: r2 -i detect_all.py <binary>")
        sys.exit(1)
    
    binary_path = sys.argv[1]
    detector = R2Detector(binary_path)
    detector.run_detection()


if __name__ == "__main__":
    main()


