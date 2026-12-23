"""ApkVerdict — should you install this APK?

Local static analysis with a plain-language verdict and danger story,
in English and Persian. The APK never leaves your computer.
"""

from .analyzer import Analysis, AnalysisError, analyze_bytes, analyze_file
from .compare import compare

__version__ = "1.0.0"
__all__ = [
    "Analysis",
    "AnalysisError",
    "analyze_bytes",
    "analyze_file",
    "compare",
    "__version__",
]
