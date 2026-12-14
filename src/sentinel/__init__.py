"""SentinelLite cross-platform endpoint log analysis.

The legacy parser is re-exported to preserve existing src.sentinel imports.
"""
__version__ = "2.0.0"
from .legacy import analyse_lines, parse_line

__all__ = ["__version__", "analyse_lines", "parse_line"]
