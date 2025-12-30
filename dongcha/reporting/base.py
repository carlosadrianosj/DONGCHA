#!/usr/bin/env python3
"""
Base Report Generator

Abstract base class for all report generators.
"""

from abc import ABC, abstractmethod
from pathlib import Path
from dongcha.core.models import AnalysisReport


class ReportGenerator(ABC):
    """Abstract base class for report generators"""
    
    @abstractmethod
    def generate(self, report: AnalysisReport, output_path: str):
        """
        Generate report.
        
        Args:
            report: AnalysisReport to generate report from
            output_path: Path to save report
        """
        pass

