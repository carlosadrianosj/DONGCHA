#!/usr/bin/env python3
"""
Main obfuscation detection engine
Supports IDA, Radare2, and angr backends
"""

import sys
from pathlib import Path
from typing import Dict, List, Optional, Any
from dataclasses import dataclass, field

from .config import CONFIG, get_config
from .utils import save_json, merge_results


@dataclass
class DetectionResult:
    """Result of obfuscation detection"""
    technique: str
    detected: bool
    confidence: float
    functions: List[Dict] = field(default_factory=list)
    details: Dict = field(default_factory=dict)
    
    def to_dict(self) -> Dict:
        return {
            'technique': self.technique,
            'detected': self.detected,
            'confidence': self.confidence,
            'functions_affected': len(self.functions),
            'functions': self.functions,
            'details': self.details,
        }


@dataclass
class AnalysisReport:
    """Complete analysis report"""
    binary_path: str
    arch: str
    results: Dict[str, DetectionResult] = field(default_factory=dict)
    summary: Dict = field(default_factory=dict)
    
    def add_result(self, result: DetectionResult):
        self.results[result.technique] = result
        self._update_summary()
    
    def _update_summary(self):
        self.summary = {
            'binary': self.binary_path,
            'architecture': self.arch,
            'techniques_detected': [
                name for name, result in self.results.items() if result.detected
            ],
            'total_affected_functions': sum(
                len(result.functions) for result in self.results.values() if result.detected
            ),
        }
    
    def to_dict(self) -> Dict:
        return {
            'binary': self.binary_path,
            'architecture': self.arch,
            'summary': self.summary,
            'results': {
                name: result.to_dict() for name, result in self.results.items()
            },
        }
    
    def save(self, filepath: str):
        save_json(self.to_dict(), filepath)
    
    def print_summary(self):
        print("\n" + "="*60)
        print("OBFUSCATION DETECTION REPORT")
        print("="*60)
        print(f"\nBinary: {self.binary_path}")
        print(f"Architecture: {self.arch}")
        print(f"\nTechniques Detected: {len(self.summary.get('techniques_detected', []))}")
        
        for name, result in self.results.items():
            status = "DETECTED" if result.detected else "not detected"
            print(f"\n  [{status}] {name.upper()}")
            if result.detected:
                print(f"      Confidence: {result.confidence:.1%}")
                print(f"      Functions affected: {len(result.functions)}")


class ObfuscationDetector:
    """Main detector class"""
    
    def __init__(self, binary_path: str, backend: str = 'auto'):
        self.binary_path = binary_path
        self.backend = self._detect_backend(backend)
        self.arch = None
        self.project = None
        self.report = None
        
    def _detect_backend(self, backend: str) -> str:
        """Detect available backend"""
        if backend != 'auto':
            return backend
        
        # Try to detect available backend
        try:
            import ida_funcs
            return 'ida'
        except ImportError:
            pass
        
        try:
            import r2pipe
            return 'radare2'
        except ImportError:
            pass
        
        try:
            import angr
            return 'angr'
        except ImportError:
            pass
        
        raise RuntimeError("No supported backend found. Install ida, r2pipe, or angr.")
    
    def _init_backend(self):
        """Initialize the selected backend"""
        if self.backend == 'ida':
            self._init_ida()
        elif self.backend == 'radare2':
            self._init_radare2()
        elif self.backend == 'angr':
            self._init_angr()
    
    def _init_ida(self):
        """Initialize IDA backend"""
        import idautils
        import idc
        import ida_ida
        
        info = ida_ida.get_inf_structure()
        if info.is_64bit():
            self.arch = 'x64'
        elif info.is_32bit():
            self.arch = 'x86'
        else:
            self.arch = 'unknown'
    
    def _init_radare2(self):
        """Initialize Radare2 backend"""
        import r2pipe
        
        self.project = r2pipe.open(self.binary_path)
        self.project.cmd('aaa')
        
        info = self.project.cmdj('ij')
        arch = info.get('bin', {}).get('arch', 'unknown')
        bits = info.get('bin', {}).get('bits', 64)
        
        if arch == 'x86':
            self.arch = 'x64' if bits == 64 else 'x86'
        elif arch == 'arm':
            self.arch = 'arm64' if bits == 64 else 'arm32'
        else:
            self.arch = arch
    
    def _init_angr(self):
        """Initialize angr backend"""
        import angr
        
        self.project = angr.Project(self.binary_path, auto_load_libs=False)
        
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
    
    def analyze(self) -> AnalysisReport:
        """Run complete analysis"""
        self._init_backend()
        self.report = AnalysisReport(self.binary_path, self.arch)
        
        # Detect all techniques
        self.report.add_result(self.detect_cff())
        self.report.add_result(self.detect_bcf())
        self.report.add_result(self.detect_opaque())
        self.report.add_result(self.detect_deadcode())
        self.report.add_result(self.detect_mba())
        
        return self.report
    
    def detect_cff(self, func_addr: Optional[int] = None) -> DetectionResult:
        """Detect Control Flow Flattening"""
        if self.backend == 'ida':
            return self._detect_cff_ida(func_addr)
        elif self.backend == 'radare2':
            return self._detect_cff_radare2(func_addr)
        elif self.backend == 'angr':
            return self._detect_cff_angr(func_addr)
    
    def detect_bcf(self, func_addr: Optional[int] = None) -> DetectionResult:
        """Detect Bogus Control Flow"""
        if self.backend == 'ida':
            return self._detect_bcf_ida(func_addr)
        elif self.backend == 'radare2':
            return self._detect_bcf_radare2(func_addr)
        elif self.backend == 'angr':
            return self._detect_bcf_angr(func_addr)
    
    def detect_opaque(self, func_addr: Optional[int] = None) -> DetectionResult:
        """Detect Opaque Predicates"""
        if self.backend == 'ida':
            return self._detect_opaque_ida(func_addr)
        elif self.backend == 'radare2':
            return self._detect_opaque_radare2(func_addr)
        elif self.backend == 'angr':
            return self._detect_opaque_angr(func_addr)
    
    def detect_deadcode(self, func_addr: Optional[int] = None) -> DetectionResult:
        """Detect Dead Code"""
        if self.backend == 'ida':
            return self._detect_deadcode_ida(func_addr)
        elif self.backend == 'radare2':
            return self._detect_deadcode_radare2(func_addr)
        elif self.backend == 'angr':
            return self._detect_deadcode_angr(func_addr)
    
    def detect_mba(self, func_addr: Optional[int] = None) -> DetectionResult:
        """Detect MBA expressions"""
        if self.backend == 'ida':
            return self._detect_mba_ida(func_addr)
        elif self.backend == 'radare2':
            return self._detect_mba_radare2(func_addr)
        elif self.backend == 'angr':
            return self._detect_mba_angr(func_addr)
    
    # IDA implementations
    def _detect_cff_ida(self, func_addr: Optional[int]) -> DetectionResult:
        """Detect CFF using IDA"""
        import idautils
        import idc
        import ida_funcs
        import ida_gdl
        
        config = get_config('cff')
        affected_functions = []
        
        if func_addr:
            func_addrs = [func_addr]
        else:
            func_addrs = list(idautils.Functions())
        
        for func_ea in func_addrs:
            func = ida_funcs.get_func(func_ea)
            if not func:
                continue
            
            # Count basic blocks and their predecessors
            flowchart = ida_gdl.FlowChart(func)
            blocks = list(flowchart)
            
            if len(blocks) < config['min_blocks_for_detection']:
                continue
            
            # Find dispatcher (block with most predecessors)
            max_preds = 0
            dispatcher = None
            
            for block in blocks:
                pred_count = sum(1 for _ in block.preds())
                if pred_count > max_preds:
                    max_preds = pred_count
                    dispatcher = block
            
            if max_preds >= config['min_dispatcher_predecessors']:
                affected_functions.append({
                    'address': func_ea,
                    'name': idc.get_func_name(func_ea),
                    'dispatcher': dispatcher.start_ea if dispatcher else None,
                    'dispatcher_predecessors': max_preds,
                    'total_blocks': len(blocks),
                })
        
        detected = len(affected_functions) > 0
        confidence = min(1.0, len(affected_functions) / 10) if detected else 0.0
        
        return DetectionResult(
            technique='cff',
            detected=detected,
            confidence=confidence,
            functions=affected_functions,
            details={'threshold': config['min_dispatcher_predecessors']},
        )
    
    def _detect_bcf_ida(self, func_addr: Optional[int]) -> DetectionResult:
        """Detect BCF using IDA"""
        import idautils
        import idc
        import ida_funcs
        import ida_gdl
        import ida_segment
        
        config = get_config('bcf')
        affected_functions = []
        
        bss_seg = ida_segment.get_segm_by_name('.bss')
        
        if func_addr:
            func_addrs = [func_addr]
        else:
            func_addrs = list(idautils.Functions())
        
        for func_ea in func_addrs:
            func = ida_funcs.get_func(func_ea)
            if not func:
                continue
            
            bss_refs = 0
            
            for head in idautils.Heads(func.start_ea, func.end_ea):
                if bss_seg:
                    for ref in idautils.DataRefsFrom(head):
                        if bss_seg.start_ea <= ref < bss_seg.end_ea:
                            bss_refs += 1
            
            if bss_refs >= config.get('min_fake_blocks', 10):
                affected_functions.append({
                    'address': func_ea,
                    'name': idc.get_func_name(func_ea),
                    'bss_references': bss_refs,
                })
        
        detected = len(affected_functions) > 0
        confidence = min(1.0, len(affected_functions) / 5) if detected else 0.0
        
        return DetectionResult(
            technique='bcf',
            detected=detected,
            confidence=confidence,
            functions=affected_functions,
        )
    
    def _detect_opaque_ida(self, func_addr: Optional[int]) -> DetectionResult:
        """Detect opaque predicates using IDA"""
        import idautils
        import idc
        import ida_funcs
        import ida_segment
        
        config = get_config('opaque')
        affected_functions = []
        
        bss_seg = ida_segment.get_segm_by_name('.bss')
        if not bss_seg:
            return DetectionResult(
                technique='opaque',
                detected=False,
                confidence=0.0,
                details={'error': 'No .bss segment found'},
            )
        
        if func_addr:
            func_addrs = [func_addr]
        else:
            func_addrs = list(idautils.Functions())
        
        for func_ea in func_addrs:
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
            
            if opaque_count >= config['bss_comparison_threshold']:
                affected_functions.append({
                    'address': func_ea,
                    'name': idc.get_func_name(func_ea),
                    'opaque_predicates': opaque_count,
                })
        
        detected = len(affected_functions) > 0
        confidence = min(1.0, len(affected_functions) / 5) if detected else 0.0
        
        return DetectionResult(
            technique='opaque',
            detected=detected,
            confidence=confidence,
            functions=affected_functions,
        )
    
    def _detect_deadcode_ida(self, func_addr: Optional[int]) -> DetectionResult:
        """Detect dead code using IDA"""
        return DetectionResult(
            technique='deadcode',
            detected=False,
            confidence=0.0,
            details={'note': 'Requires symbolic execution for accurate detection'},
        )
    
    def _detect_mba_ida(self, func_addr: Optional[int]) -> DetectionResult:
        """Detect MBA expressions using IDA"""
        import idautils
        import idc
        import ida_funcs
        
        config = get_config('mba')
        affected_functions = []
        
        bitwise_ops = ['xor', 'and', 'or', 'not', 'shl', 'shr', 'sar', 'rol', 'ror']
        
        if func_addr:
            func_addrs = [func_addr]
        else:
            func_addrs = list(idautils.Functions())
        
        for func_ea in func_addrs:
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
            
            if total_insns > 0:
                density = bitwise_count / total_insns
                if density >= config['bitwise_density_threshold']:
                    affected_functions.append({
                        'address': func_ea,
                        'name': idc.get_func_name(func_ea),
                        'bitwise_density': density,
                        'bitwise_count': bitwise_count,
                        'total_instructions': total_insns,
                    })
        
        detected = len(affected_functions) > 0
        confidence = min(1.0, len(affected_functions) / 3) if detected else 0.0
        
        return DetectionResult(
            technique='mba',
            detected=detected,
            confidence=confidence,
            functions=affected_functions,
            details={'threshold': config['bitwise_density_threshold']},
        )
    
    # Radare2 implementations
    def _detect_cff_radare2(self, func_addr: Optional[int]) -> DetectionResult:
        """Detect CFF using Radare2"""
        config = get_config('cff')
        affected_functions = []
        
        if func_addr:
            funcs = [self.project.cmdj(f'afij {func_addr}')]
        else:
            funcs = self.project.cmdj('aflj') or []
        
        for func in funcs:
            if not func:
                continue
            
            func_addr = func.get('offset', 0)
            
            # Get basic blocks
            blocks = self.project.cmdj(f'afbj {func_addr}') or []
            
            if len(blocks) < config['min_blocks_for_detection']:
                continue
            
            # Find dispatcher
            max_preds = 0
            dispatcher = None
            
            for block in blocks:
                # Count incoming edges
                xrefs = self.project.cmdj(f'axtj {block["addr"]}') or []
                pred_count = len([x for x in xrefs if x.get('type') == 'CODE'])
                
                if pred_count > max_preds:
                    max_preds = pred_count
                    dispatcher = block
            
            if max_preds >= config['min_dispatcher_predecessors']:
                affected_functions.append({
                    'address': func_addr,
                    'name': func.get('name', f'fcn_{func_addr:x}'),
                    'dispatcher': dispatcher['addr'] if dispatcher else None,
                    'dispatcher_predecessors': max_preds,
                    'total_blocks': len(blocks),
                })
        
        detected = len(affected_functions) > 0
        confidence = min(1.0, len(affected_functions) / 10) if detected else 0.0
        
        return DetectionResult(
            technique='cff',
            detected=detected,
            confidence=confidence,
            functions=affected_functions,
        )
    
    def _detect_bcf_radare2(self, func_addr: Optional[int]) -> DetectionResult:
        """Detect BCF using Radare2"""
        return DetectionResult(
            technique='bcf',
            detected=False,
            confidence=0.0,
            details={'note': 'BCF detection requires symbolic execution'},
        )
    
    def _detect_opaque_radare2(self, func_addr: Optional[int]) -> DetectionResult:
        """Detect opaque predicates using Radare2"""
        config = get_config('opaque')
        affected_functions = []
        
        # Get .bss section
        sections = self.project.cmdj('iSj') or []
        bss_section = next((s for s in sections if '.bss' in s.get('name', '')), None)
        
        if not bss_section:
            return DetectionResult(
                technique='opaque',
                detected=False,
                confidence=0.0,
                details={'error': 'No .bss section found'},
            )
        
        if func_addr:
            funcs = [{'offset': func_addr}]
        else:
            funcs = self.project.cmdj('aflj') or []
        
        for func in funcs:
            func_addr = func.get('offset', 0)
            
            # Disassemble function
            disasm = self.project.cmd(f'pdf @ {func_addr}') or ''
            
            # Count .bss references in comparisons
            opaque_count = 0
            for line in disasm.split('\n'):
                if any(op in line.lower() for op in ['cmp', 'test']):
                    if 'bss' in line.lower():
                        opaque_count += 1
            
            if opaque_count >= config['bss_comparison_threshold']:
                affected_functions.append({
                    'address': func_addr,
                    'name': func.get('name', f'fcn_{func_addr:x}'),
                    'opaque_predicates': opaque_count,
                })
        
        detected = len(affected_functions) > 0
        confidence = min(1.0, len(affected_functions) / 5) if detected else 0.0
        
        return DetectionResult(
            technique='opaque',
            detected=detected,
            confidence=confidence,
            functions=affected_functions,
        )
    
    def _detect_deadcode_radare2(self, func_addr: Optional[int]) -> DetectionResult:
        """Detect dead code using Radare2"""
        return DetectionResult(
            technique='deadcode',
            detected=False,
            confidence=0.0,
            details={'note': 'Requires symbolic execution for accurate detection'},
        )
    
    def _detect_mba_radare2(self, func_addr: Optional[int]) -> DetectionResult:
        """Detect MBA expressions using Radare2"""
        config = get_config('mba')
        affected_functions = []
        
        bitwise_ops = ['xor', 'and', 'or', 'not', 'shl', 'shr', 'sar', 'rol', 'ror']
        
        if func_addr:
            funcs = [{'offset': func_addr}]
        else:
            funcs = self.project.cmdj('aflj') or []
        
        for func in funcs:
            func_addr = func.get('offset', 0)
            
            # Disassemble function
            disasm = self.project.cmdj(f'pdfj @ {func_addr}') or {}
            ops = disasm.get('ops', [])
            
            if not ops:
                continue
            
            bitwise_count = 0
            for op in ops:
                mnem = op.get('opcode', '').split()[0].lower()
                if mnem in bitwise_ops:
                    bitwise_count += 1
            
            if len(ops) > 0:
                density = bitwise_count / len(ops)
                if density >= config['bitwise_density_threshold']:
                    affected_functions.append({
                        'address': func_addr,
                        'name': func.get('name', f'fcn_{func_addr:x}'),
                        'bitwise_density': density,
                        'bitwise_count': bitwise_count,
                        'total_instructions': len(ops),
                    })
        
        detected = len(affected_functions) > 0
        confidence = min(1.0, len(affected_functions) / 3) if detected else 0.0
        
        return DetectionResult(
            technique='mba',
            detected=detected,
            confidence=confidence,
            functions=affected_functions,
        )
    
    # angr implementations
    def _detect_cff_angr(self, func_addr: Optional[int]) -> DetectionResult:
        """Detect CFF using angr"""
        config = get_config('cff')
        affected_functions = []
        
        # Build CFG
        cfg = self.project.analyses.CFGFast(normalize=True)
        
        if func_addr:
            funcs = [cfg.kb.functions.get(func_addr)]
        else:
            funcs = list(cfg.kb.functions.values())
        
        for func in funcs:
            if func is None:
                continue
            
            blocks = list(func.blocks)
            
            if len(blocks) < config['min_blocks_for_detection']:
                continue
            
            # Find dispatcher
            max_preds = 0
            dispatcher = None
            
            for block in blocks:
                pred_count = len(list(func.graph.predecessors(block)))
                if pred_count > max_preds:
                    max_preds = pred_count
                    dispatcher = block
            
            if max_preds >= config['min_dispatcher_predecessors']:
                affected_functions.append({
                    'address': func.addr,
                    'name': func.name or f'sub_{func.addr:x}',
                    'dispatcher': dispatcher.addr if dispatcher else None,
                    'dispatcher_predecessors': max_preds,
                    'total_blocks': len(blocks),
                })
        
        detected = len(affected_functions) > 0
        confidence = min(1.0, len(affected_functions) / 10) if detected else 0.0
        
        return DetectionResult(
            technique='cff',
            detected=detected,
            confidence=confidence,
            functions=affected_functions,
        )
    
    def _detect_bcf_angr(self, func_addr: Optional[int]) -> DetectionResult:
        """Detect BCF using angr symbolic execution"""
        config = get_config('bcf')
        affected_functions = []
        
        cfg = self.project.analyses.CFGFast(normalize=True)
        
        if func_addr:
            funcs = [cfg.kb.functions.get(func_addr)]
        else:
            # Limit to functions with significant blocks
            funcs = [f for f in cfg.kb.functions.values() if len(list(f.blocks)) > 20][:10]
        
        for func in funcs:
            if func is None:
                continue
            
            try:
                # Use symbolic execution to find reachable blocks
                state = self.project.factory.blank_state(addr=func.addr)
                simgr = self.project.factory.simgr(state)
                
                reachable = set()
                steps = 0
                max_steps = 500
                
                while simgr.active and steps < max_steps:
                    simgr.step()
                    steps += 1
                    for s in simgr.active:
                        reachable.add(s.addr)
                    if len(simgr.active) > 50:
                        simgr.active = simgr.active[:25]
                
                all_blocks = {b.addr for b in func.blocks}
                fake_blocks = all_blocks - reachable
                
                fake_ratio = len(fake_blocks) / len(all_blocks) if all_blocks else 0
                
                if fake_ratio >= config['fake_block_threshold']:
                    affected_functions.append({
                        'address': func.addr,
                        'name': func.name or f'sub_{func.addr:x}',
                        'total_blocks': len(all_blocks),
                        'real_blocks': len(reachable),
                        'fake_blocks': len(fake_blocks),
                        'fake_ratio': fake_ratio,
                    })
            except Exception:
                pass
        
        detected = len(affected_functions) > 0
        confidence = min(1.0, len(affected_functions) / 5) if detected else 0.0
        
        return DetectionResult(
            technique='bcf',
            detected=detected,
            confidence=confidence,
            functions=affected_functions,
        )
    
    def _detect_opaque_angr(self, func_addr: Optional[int]) -> DetectionResult:
        """Detect opaque predicates using angr"""
        return DetectionResult(
            technique='opaque',
            detected=False,
            confidence=0.0,
            details={'note': 'Use IDA or Radare2 for opaque predicate detection'},
        )
    
    def _detect_deadcode_angr(self, func_addr: Optional[int]) -> DetectionResult:
        """Detect dead code using angr"""
        # BCF detection already identifies dead code
        bcf_result = self._detect_bcf_angr(func_addr)
        
        affected_functions = []
        for func in bcf_result.functions:
            if func.get('fake_blocks', 0) > 0:
                affected_functions.append({
                    'address': func['address'],
                    'name': func['name'],
                    'dead_blocks': func['fake_blocks'],
                    'total_blocks': func['total_blocks'],
                })
        
        detected = len(affected_functions) > 0
        confidence = bcf_result.confidence
        
        return DetectionResult(
            technique='deadcode',
            detected=detected,
            confidence=confidence,
            functions=affected_functions,
        )
    
    def _detect_mba_angr(self, func_addr: Optional[int]) -> DetectionResult:
        """Detect MBA expressions using angr"""
        config = get_config('mba')
        affected_functions = []
        
        cfg = self.project.analyses.CFGFast(normalize=True)
        
        if func_addr:
            funcs = [cfg.kb.functions.get(func_addr)]
        else:
            funcs = list(cfg.kb.functions.values())[:50]
        
        bitwise_ops = {'Xor', 'And', 'Or', 'Not', 'LShR', 'SHL'}
        
        for func in funcs:
            if func is None:
                continue
            
            try:
                total_ops = 0
                bitwise_count = 0
                
                for block in func.blocks:
                    try:
                        vex = block.vex
                        for stmt in vex.statements:
                            total_ops += 1
                            stmt_str = str(stmt)
                            for op in bitwise_ops:
                                if op in stmt_str:
                                    bitwise_count += 1
                                    break
                    except Exception:
                        pass
                
                if total_ops > 0:
                    density = bitwise_count / total_ops
                    if density >= config['bitwise_density_threshold']:
                        affected_functions.append({
                            'address': func.addr,
                            'name': func.name or f'sub_{func.addr:x}',
                            'bitwise_density': density,
                            'bitwise_count': bitwise_count,
                            'total_ops': total_ops,
                        })
            except Exception:
                pass
        
        detected = len(affected_functions) > 0
        confidence = min(1.0, len(affected_functions) / 3) if detected else 0.0
        
        return DetectionResult(
            technique='mba',
            detected=detected,
            confidence=confidence,
            functions=affected_functions,
        )


