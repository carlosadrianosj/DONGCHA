#!/usr/bin/env python3
"""
Markdown Report Generator
"""

from pathlib import Path
from dongcha.reporting.base import ReportGenerator
from dongcha.core.models import AnalysisReport


class MarkdownReporter(ReportGenerator):
    """Markdown format reporter"""
    
    def generate(self, report: AnalysisReport, output_path: str):
        """Generate Markdown report"""
        path = Path(output_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        
        with open(path, 'w') as f:
            f.write("# DONGCHA Analysis Report\n\n")
            f.write(f"**Binary:** {report.binary_path}\n")
            f.write(f"**Architecture:** {report.architecture}\n")
            f.write(f"**Timestamp:** {report.timestamp.strftime('%Y-%m-%d %H:%M:%S')}\n\n")
            
            f.write("## Summary\n\n")
            f.write(f"- **Techniques Detected:** {report.summary.get('techniques_detected_count', 0)}/{report.summary.get('techniques_total', 0)}\n")
            f.write(f"- **Total Affected Functions:** {report.summary.get('total_affected_functions', 0)}\n\n")
            
            f.write("## Results\n\n")
            for name, result in report.results.items():
                status = "✓ DETECTED" if result.detected else "✗ Not detected"
                f.write(f"### {name.upper()} - {status}\n\n")
                
                if result.detected:
                    f.write(f"- **Score:** {result.score:.2%}\n")
                    f.write(f"- **Confidence:** {result.confidence:.2%}\n")
                    f.write(f"- **Functions Affected:** {len(result.targets)}\n")
                    
                    if result.targets:
                        f.write("\n**Affected Functions:**\n")
                        for func in result.targets[:10]:  # Top 10
                            f.write(f"- `{func.get('name', 'unknown')}` @ {func.get('address', 0):#x}\n")
                    
                    if result.evidence:
                        f.write("\n**Top Evidence:**\n")
                        for ev in result.get_top_evidence(5):
                            f.write(f"- @ {ev.address:#x}: {ev.description} (score: {ev.score:.2%})\n")
                
                f.write("\n")

