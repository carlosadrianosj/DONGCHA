#!/usr/bin/env python3
"""
SARIF Report Generator

Generates SARIF format for CI/CD pipeline integration.
"""

from pathlib import Path
from dongcha.reporting.base import ReportGenerator
from dongcha.core.models import AnalysisReport
from dongcha import __version__


class SARIFReporter(ReportGenerator):
    """SARIF format reporter"""
    
    def generate(self, report: AnalysisReport, output_path: str):
        """Generate SARIF report"""
        path = Path(output_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        
        results = []
        for tech_name, result in report.results.items():
            if not result.detected:
                continue
            
            for ev in result.get_top_evidence(3):
                results.append({
                    "ruleId": tech_name,
                    "level": "warning",
                    "message": {
                        "text": f"{tech_name.upper()} detected: {ev.description}"
                    },
                    "locations": [{
                        "physicalLocation": {
                            "artifactLocation": {
                                "uri": Path(report.binary_path).name
                            },
                            "region": {
                                "startLine": ev.address
                            }
                        }
                    }],
                    "properties": {
                        "score": ev.score,
                        "confidence": ev.confidence,
                    }
                })
        
        sarif = {
            "version": "2.1.0",
            "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
            "runs": [{
                "tool": {
                    "driver": {
                        "name": "DONGCHA",
                        "version": __version__,
                        "informationUri": "https://github.com/yourusername/DONGCHA"
                    }
                },
                "results": results
            }]
        }
        
        import json
        with open(path, 'w') as f:
            json.dump(sarif, f, indent=2)

