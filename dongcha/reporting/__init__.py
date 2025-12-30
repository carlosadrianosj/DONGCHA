"""
Reporting System

Report generators for different output formats.
"""

from dongcha.reporting.base import ReportGenerator
from dongcha.reporting.json import JSONReporter
from dongcha.reporting.markdown import MarkdownReporter

__all__ = ["ReportGenerator", "JSONReporter", "MarkdownReporter", "get_reporter"]


def get_reporter(format_name: str) -> ReportGenerator:
    """Get reporter by format name"""
    if format_name == "json":
        return JSONReporter()
    elif format_name == "markdown" or format_name == "md":
        return MarkdownReporter()
    elif format_name == "html":
        from dongcha.reporting.html import HTMLReporter
        return HTMLReporter()
    elif format_name == "sarif":
        from dongcha.reporting.sarif import SARIFReporter
        return SARIFReporter()
    elif format_name == "bundle":
        from dongcha.reporting.bundle import BundleReporter
        return BundleReporter()
    else:
        return JSONReporter()  # Default

