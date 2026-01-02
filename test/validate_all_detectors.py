#!/usr/bin/env python3
"""
Comprehensive validation script for all detectors
"""

import sys
sys.path.insert(0, '/app')

from dongcha.backends.radare2 import Radare2Backend
from dongcha.techniques.cff import CFFTechnique
from dongcha.techniques.string_encryption import StringEncryptionTechnique
from dongcha.techniques.dead_code import DeadCodeTechnique
from dongcha.techniques.anti_debug import AntiDebugTechnique
from dongcha.techniques.mba import MBATechnique
from dongcha.techniques.opaque import OpaqueTechnique
from dongcha.core.config import Config

def test_detector(name, detector_class, backend, config):
    print(f"\n{'='*60}")
    print(f"TESTING {name.upper()}")
    print('='*60)
    
    detector = detector_class()
    detector._config = config._config
    
    result = detector.detect(backend, None)
    
    print(f"\nResult: {'✅ DETECTED' if result.detected else '❌ NOT DETECTED'}")
    if result.detected:
        print(f"  Score: {result.score:.2%}")
        print(f"  Confidence: {result.confidence:.2%}")
        print(f"  Functions: {len(result.targets)}")
        print(f"  Evidence: {len(result.evidence)}")
        
        if result.targets:
            print("\n  Affected functions:")
            for target in result.targets[:3]:
                print(f"    - {target.get('name', 'N/A')} @ {target.get('address', 0):x}")
    else:
        print("  No functions detected")
        # Debug: check why
        functions = backend.get_functions()
        print(f"\n  Debug: Found {len(functions)} functions")
        if functions:
            test_func = None
            for f in functions:
                if name.lower() in f.name.lower():
                    test_func = f
                    break
            
            if test_func:
                print(f"  Found test function: {test_func.name} @ {test_func.address:x}")
                cfg = backend.get_cfg(test_func.address)
                print(f"    CFG nodes: {len(cfg.nodes)}")
                print(f"    CFG edges: {len(cfg.edges)}")
                
                if name == 'cff':
                    # Check dispatcher pattern
                    max_preds = 0
                    for block in cfg.nodes:
                        preds = cfg.get_predecessor_count(block.address)
                        if preds > max_preds:
                            max_preds = preds
                    print(f"    Max predecessors: {max_preds}")
                    print(f"    Threshold: {detector.get_config('min_dispatcher_predecessors', 10)}")
                    print(f"    Min blocks: {detector.get_config('min_blocks_for_detection', 20)}")
    
    return result

def main():
    binary_path = '/app/test_binaries/test_binary'
    
    print("="*60)
    print("DONGCHA DETECTOR VALIDATION")
    print("="*60)
    
    backend = Radare2Backend(binary_path)
    config = Config()
    
    functions = backend.get_functions()
    print(f"\nTotal functions found: {len(functions)}")
    for f in functions:
        print(f"  - {f.name} @ {f.address:x} (size: {f.size})")
    
    # Test each detector
    results = {}
    
    results['cff'] = test_detector('cff', CFFTechnique, backend, config)
    results['string_encryption'] = test_detector('string_encryption', StringEncryptionTechnique, backend, config)
    results['dead_code'] = test_detector('dead_code', DeadCodeTechnique, backend, config)
    results['anti_debug'] = test_detector('anti_debug', AntiDebugTechnique, backend, config)
    results['mba'] = test_detector('mba', MBATechnique, backend, config)
    results['opaque'] = test_detector('opaque', OpaqueTechnique, backend, config)
    
    # Summary
    print(f"\n{'='*60}")
    print("SUMMARY")
    print('='*60)
    
    detected = [name for name, result in results.items() if result.detected]
    not_detected = [name for name, result in results.items() if not result.detected]
    
    print(f"\n✅ Detected: {len(detected)}/{len(results)}")
    for name in detected:
        print(f"  - {name}")
    
    print(f"\n❌ Not detected: {len(not_detected)}/{len(results)}")
    for name in not_detected:
        print(f"  - {name}")
    
    backend.close()

if __name__ == '__main__':
    main()

