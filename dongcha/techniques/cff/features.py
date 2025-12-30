#!/usr/bin/env python3
"""
CFF-specific Feature Extraction

Features that help identify Control Flow Flattening.
"""

from typing import Dict, List
from dongcha.backends.base import CFG, BasicBlock


def extract_cff_features(cfg: CFG) -> Dict:
    """
    Extract CFF-specific features from CFG.
    
    Args:
        cfg: Control Flow Graph
        
    Returns:
        Dictionary of features
    """
    features = {
        'num_blocks': len(cfg.nodes),
        'num_edges': len(cfg.edges),
        'max_predecessors': 0,
        'max_successors': 0,
        'avg_predecessors': 0.0,
        'dispatcher_candidates': [],
    }
    
    if not cfg.nodes:
        return features
    
    pred_counts = []
    succ_counts = []
    
    for block in cfg.nodes:
        pred_count = cfg.get_predecessor_count(block.address)
        succ_count = cfg.get_successor_count(block.address)
        
        pred_counts.append(pred_count)
        succ_counts.append(succ_count)
        
        if pred_count > features['max_predecessors']:
            features['max_predecessors'] = pred_count
            features['dispatcher_candidates'].append({
                'address': block.address,
                'predecessors': pred_count,
            })
        
        if succ_count > features['max_successors']:
            features['max_successors'] = succ_count
    
    if pred_counts:
        features['avg_predecessors'] = sum(pred_counts) / len(pred_counts)
    
    # Sort dispatcher candidates by predecessor count
    features['dispatcher_candidates'].sort(
        key=lambda x: x['predecessors'],
        reverse=True
    )
    
    return features

