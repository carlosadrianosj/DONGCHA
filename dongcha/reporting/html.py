#!/usr/bin/env python3
"""
HTML Report Generator
"""

from pathlib import Path
from dongcha.reporting.base import ReportGenerator
from dongcha.core.models import AnalysisReport


class HTMLReporter(ReportGenerator):
    """HTML format reporter with visualizations"""
    
    def generate(self, report: AnalysisReport, output_path: str):
        """Generate HTML report"""
        path = Path(output_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        
        html = f"""<!DOCTYPE html>
<html>
<head>
    <title>DONGCHA Analysis Report</title>
    <style>
        body {{ font-family: Arial, sans-serif; margin: 20px; }}
        h1 {{ color: #333; }}
        .summary {{ background: #f5f5f5; padding: 15px; border-radius: 5px; }}
        .technique {{ margin: 20px 0; padding: 15px; border-left: 4px solid #007bff; }}
        .detected {{ border-left-color: #28a745; }}
        .not-detected {{ border-left-color: #dc3545; }}
        .evidence {{ margin-left: 20px; font-size: 0.9em; color: #666; }}
        table {{ border-collapse: collapse; width: 100%; }}
        th, td {{ border: 1px solid #ddd; padding: 8px; text-align: left; }}
        th {{ background-color: #f2f2f2; }}
    </style>
</head>
<body>
    <h1>DONGCHA Analysis Report</h1>
    
    <div class="summary">
        <h2>Summary</h2>
        <p><strong>Binary:</strong> {report.binary_path}</p>
        <p><strong>Architecture:</strong> {report.architecture}</p>
        <p><strong>Timestamp:</strong> {report.timestamp.strftime('%Y-%m-%d %H:%M:%S')}</p>
        <p><strong>Techniques Detected:</strong> {report.summary.get('techniques_detected_count', 0)}/{report.summary.get('techniques_total', 0)}</p>
        <p><strong>Total Affected Functions:</strong> {report.summary.get('total_affected_functions', 0)}</p>
    </div>
    
    <h2>Results</h2>
"""
        
        for name, result in report.results.items():
            status_class = "detected" if result.detected else "not-detected"
            status_text = "✓ DETECTED" if result.detected else "✗ Not detected"
            
            html += f"""
    <div class="technique {status_class}">
        <h3>{name.upper()} - {status_text}</h3>
"""
            
            if result.detected:
                html += f"""
        <p><strong>Score:</strong> {result.score:.2%}</p>
        <p><strong>Confidence:</strong> {result.confidence:.2%}</p>
        <p><strong>Functions Affected:</strong> {len(result.targets)}</p>
        
        <h4>Affected Functions</h4>
        <table>
            <tr><th>Name</th><th>Address</th></tr>
"""
                for func in result.targets[:20]:
                    html += f"            <tr><td>{func.get('name', 'unknown')}</td><td>{func.get('address', 0):#x}</td></tr>\n"
                
                html += "        </table>\n"
                
                if result.evidence:
                    html += "        <h4>Top Evidence</h4>\n        <div class=\"evidence\">\n"
                    for ev in result.get_top_evidence(5):
                        html += f"            <p>@ {ev.address:#x}: {ev.description} (score: {ev.score:.2%})</p>\n"
                    html += "        </div>\n"
            
            html += "    </div>\n"
        
        html += """
</body>
</html>
"""
        
        with open(path, 'w') as f:
            f.write(html)

