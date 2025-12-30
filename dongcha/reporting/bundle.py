#!/usr/bin/env python3
"""
Evidence Bundle Reporter

Creates a ZIP bundle with report and artifacts.
"""

import zipfile
from pathlib import Path
from dongcha.reporting.base import ReportGenerator
from dongcha.core.models import AnalysisReport
from dongcha.reporting.json import JSONReporter
from dongcha.reporting.markdown import MarkdownReporter


class BundleReporter(ReportGenerator):
    """Evidence bundle reporter (ZIP with artifacts)"""
    
    def generate(self, report: AnalysisReport, output_path: str):
        """Generate evidence bundle"""
        path = Path(output_path)
        if not path.suffix == '.zip':
            path = path.with_suffix('.zip')
        
        path.parent.mkdir(parents=True, exist_ok=True)
        
        with zipfile.ZipFile(path, 'w', zipfile.ZIP_DEFLATED) as zipf:
            # Add JSON report
            json_path = path.with_suffix('.json')
            JSONReporter().generate(report, str(json_path))
            zipf.write(json_path, 'report.json')
            json_path.unlink()
            
            # Add Markdown report
            md_path = path.with_suffix('.md')
            MarkdownReporter().generate(report, str(md_path))
            zipf.write(md_path, 'report.md')
            md_path.unlink()
            
            # Add artifacts if any
            for artifact_path in report.results.values():
                for art in artifact_path.artifacts:
                    art_path = Path(art)
                    if art_path.exists():
                        zipf.write(art_path, f"artifacts/{art_path.name}")

