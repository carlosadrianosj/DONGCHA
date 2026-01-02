#!/usr/bin/env python3
"""
Validation script to test individual detectors
"""

import sys
sys.path.insert(0, '/app')

from dongcha.backends.radare2 import Radare2Backend
from dongcha.techniques.mba import MBATechnique
from dongcha.techniques.opaque import OpaqueTechnique
from dongcha.techniques.cff import CFFTechnique
from dongcha.core.config import Config

def test_mba():
    print("=" * 60)
    print("TESTING MBA DETECTOR")
    print("=" * 60)
    
    backend = Radare2Backend('/app/test_binaries/test_binary')
    functions = backend.get_functions()
    
    print(f"\nFound {len(functions)} functions")
    for f in functions:
        if 'mba' in f.name.lower():
            print(f"\nTesting function: {f.name} @ {f.address:x}")
            
            instructions = backend.get_instructions(f.start, f.end)
            print(f"  Instructions: {len(instructions)}")
            
            bitwise_count = 0
            for insn in instructions[:20]:
                mnemonic = insn.mnemonic.lower()
                is_bitwise = any(op in mnemonic for op in ['xor', 'and', 'or', 'eor', 'bic', 'mvn', 'lsl', 'lsr', 'asr'])
                if is_bitwise:
                    bitwise_count += 1
                print(f"    {insn.address:x}: {insn.mnemonic} {', '.join(insn.operands)} {'[BITWISE]' if is_bitwise else ''}")
            
            density = bitwise_count / len(instructions) if instructions else 0
            print(f"\n  Bitwise density: {density:.2%} ({bitwise_count}/{len(instructions)})")
            
            # Test detector
            config = Config()
            detector = MBATechnique()
            detector._config = config._config
            
            result = detector.detect(backend, None)
            print(f"\n  Detector result: {result.detected}")
            if result.detected:
                print(f"    Score: {result.score:.2%}")
                print(f"    Confidence: {result.confidence:.2%}")
                print(f"    Functions: {len(result.targets)}")
            break
    
    backend.close()

def test_opaque():
    print("\n" + "=" * 60)
    print("TESTING OPAQUE DETECTOR")
    print("=" * 60)
    
    backend = Radare2Backend('/app/test_binaries/test_binary')
    functions = backend.get_functions()
    
    for f in functions:
        if 'opaque' in f.name.lower():
            print(f"\nTesting function: {f.name} @ {f.address:x}")
            
            instructions = backend.get_instructions(f.start, f.end)
            print(f"  Instructions: {len(instructions)}")
            
            # Check for .bss references
            segments = backend.get_segments()
            bss_seg = None
            for seg in segments:
                if seg.name == '.bss':
                    bss_seg = seg
                    break
            
            if bss_seg:
                print(f"  .bss segment: {bss_seg.address:x} - {bss_seg.address + bss_seg.size:x}")
            
            # Test detector
            config = Config()
            detector = OpaqueTechnique()
            detector._config = config._config
            
            result = detector.detect(backend, None)
            print(f"\n  Detector result: {result.detected}")
            if result.detected:
                print(f"    Score: {result.score:.2%}")
                print(f"    Functions: {len(result.targets)}")
            break
    
    backend.close()

if __name__ == '__main__':
    test_mba()
    test_opaque()

