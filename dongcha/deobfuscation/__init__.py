"""
DONGCHA Deobfuscation Helpers

This module provides pre-built functions for binary deobfuscation.
Users can combine these helpers to create custom deobfuscation scripts
for specific binaries they analyze.

Submodules:
    patching    - Low-level patching primitives (NOP, branch, etc.)
    analysis    - CFG and block analysis utilities
    cff         - Control Flow Flattening removal helpers
    bcf         - Bogus Control Flow and opaque predicate helpers
    mba         - MBA expression simplification (GAMBA++ integration)
    strings     - String deobfuscation helpers

Example usage:
    from dongcha.deobfuscation import (
        nop_instruction,
        nop_range,
        patch_branch,
        find_dispatcher_block,
        classify_blocks,
        simplify_mba
    )
    
    # Find and remove CFF
    dispatcher = find_dispatcher_block(func_addr)
    real, fake = classify_blocks(func_addr, dispatcher)
    
    for block in fake:
        nop_range(block.start, block.end)
"""

from dongcha.deobfuscation.patching import (
    nop_instruction,
    nop_range,
    patch_branch,
    patch_conditional_branch,
    get_nop_bytes,
    BADADDR,
)

from dongcha.deobfuscation.analysis import (
    find_dispatcher_block,
    find_entry_block,
    find_return_blocks,
    find_blocks_with_call,
    get_block_sequence,
    is_block_reachable,
    get_unreachable_blocks,
    get_block_predecessors,
    get_block_successors,
)

from dongcha.deobfuscation.cff import (
    identify_state_variable,
    analyze_state_transitions,
    classify_blocks,
    reconstruct_control_flow,
    remove_cff,
)

from dongcha.deobfuscation.bcf import (
    find_bss_guards,
    find_opaque_predicates,
    remove_bss_comparisons,
    convert_conditional_to_unconditional,
    remove_bcf,
    remove_opaque_predicates,
)

from dongcha.deobfuscation.mba import (
    extract_mba_expression,
    simplify_mba,
    find_mba_instructions,
    patch_mba_with_simplified,
)

from dongcha.deobfuscation.strings import (
    find_xor_loops,
    identify_redundant_xors,
    simplify_xor_chain,
    decrypt_string_at,
)

__all__ = [
    # Patching
    "nop_instruction",
    "nop_range",
    "patch_branch",
    "patch_conditional_branch",
    "get_nop_bytes",
    "BADADDR",
    # Analysis
    "find_dispatcher_block",
    "find_entry_block",
    "find_return_blocks",
    "find_blocks_with_call",
    "get_block_sequence",
    "is_block_reachable",
    "get_unreachable_blocks",
    "get_block_predecessors",
    "get_block_successors",
    # CFF
    "identify_state_variable",
    "analyze_state_transitions",
    "classify_blocks",
    "reconstruct_control_flow",
    "remove_cff",
    # BCF
    "find_bss_guards",
    "find_opaque_predicates",
    "remove_bss_comparisons",
    "convert_conditional_to_unconditional",
    "remove_bcf",
    "remove_opaque_predicates",
    # MBA
    "extract_mba_expression",
    "simplify_mba",
    "find_mba_instructions",
    "patch_mba_with_simplified",
    # Strings
    "find_xor_loops",
    "identify_redundant_xors",
    "simplify_xor_chain",
    "decrypt_string_at",
]
