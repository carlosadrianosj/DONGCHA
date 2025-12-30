#!/usr/bin/env python3
"""
Configuration for obfuscation detection and deobfuscation
"""

CONFIG = {
    # Control Flow Flattening detection
    'cff': {
        'min_dispatcher_predecessors': 10,
        'min_blocks_for_detection': 20,
        'state_variable_patterns': [
            r'mov\s+\[rbp[+-]\w+\],\s*\d+',  # x86-64
            r'mov\s+dword\s+ptr\s+\[.*\],\s*\d+',  # x86
            r'str\s+w\d+,\s*\[sp,\s*#\d+\]',  # ARM64
        ],
        'dispatcher_patterns': [
            r'jmp\s+qword\s+ptr\s+\[.*\+.*\*8\]',  # x86-64 jump table
            r'br\s+x\d+',  # ARM64 indirect branch
        ],
    },
    
    # Bogus Control Flow detection
    'bcf': {
        'fake_block_threshold': 0.5,
        'min_fake_blocks': 10,
        'opaque_predicate_patterns': [
            r'cmp.*\[\.bss.*\]',  # .bss comparison
            r'test.*\[\.bss.*\]',  # .bss test
            r'and.*,\s*1\s*$',  # Modulo 2 check
        ],
    },
    
    # Opaque Predicates detection
    'opaque': {
        'bss_comparison_threshold': 5,
        'common_patterns': [
            r'\(.*\*.*\+.*\)\s*%\s*2',  # (x*x + x) % 2
            r'.*\s*>=\s*0',  # Always true for unsigned
        ],
        'patch_value': 2,
    },
    
    # Dead Code detection
    'deadcode': {
        'unreachable_threshold': 0.2,
        'min_dead_blocks': 5,
    },
    
    # MBA (Mixed Boolean-Arithmetic) detection
    'mba': {
        'bitwise_density_threshold': 0.3,
        'min_expression_complexity': 5,
        'bitwise_ops': ['xor', 'and', 'or', 'not', 'shl', 'shr'],
    },
    
    # General settings
    'general': {
        'max_function_size': 0x100000,
        'min_function_size': 0x20,
        'timeout_per_function': 60,
        'parallel_workers': 4,
    },
    
    # Architecture-specific settings
    'arch': {
        'x86': {
            'ptr_size': 4,
            'jump_table_scale': 4,
        },
        'x64': {
            'ptr_size': 8,
            'jump_table_scale': 8,
        },
        'arm32': {
            'ptr_size': 4,
            'jump_table_scale': 4,
        },
        'arm64': {
            'ptr_size': 8,
            'jump_table_scale': 8,
        },
    },
    
    # Output settings
    'output': {
        'report_format': 'json',
        'verbose': True,
        'save_intermediate': False,
    },
}


def get_config(section=None, key=None):
    """Get configuration value"""
    if section is None:
        return CONFIG
    if key is None:
        return CONFIG.get(section, {})
    return CONFIG.get(section, {}).get(key)


def set_config(section, key, value):
    """Set configuration value"""
    if section not in CONFIG:
        CONFIG[section] = {}
    CONFIG[section][key] = value


