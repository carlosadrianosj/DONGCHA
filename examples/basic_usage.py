#!/usr/bin/env python3
"""
Basic Usage Example

Demonstrates basic obfuscation detection using DONGCHA.
"""

from dongcha.core.engine import AnalysisEngine
from dongcha.reporting import get_reporter


def main():
    """Basic detection example"""
    binary_path = "example_binary.so"
    
    print(f"[*] Analyzing: {binary_path}")
    
    # Create engine
    engine = AnalysisEngine(
        backend_name='radare2',
        binary_path=binary_path,
        profile='default',
    )
    
    # Run analysis
    report = engine.analyze()
    
    # Print summary
    report.print_summary()
    
    # Generate reports
    json_reporter = get_reporter('json')
    json_reporter.generate(report, 'basic_report.json')
    
    md_reporter = get_reporter('markdown')
    md_reporter.generate(report, 'basic_report.md')
    
    print("\n[+] Reports generated:")
    print("    - basic_report.json")
    print("    - basic_report.md")
    
    engine.close()


if __name__ == '__main__':
    main()

