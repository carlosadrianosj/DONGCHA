#!/usr/bin/env python3
"""
JSON Report Generator
"""

from dongcha.reporting.base import ReportGenerator
from dongcha.core.models import AnalysisReport


class JSONReporter(ReportGenerator):
    """JSON format reporter"""
    
    def generate(self, report: AnalysisReport, output_path: str):
        """Generate JSON report"""
        report.save(output_path)

