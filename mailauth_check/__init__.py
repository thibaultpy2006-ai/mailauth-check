"""mailauth-check : contrôle passif de SPF, DMARC et DKIM."""
from .checks import CheckResult, Finding, analyze

__version__ = "0.1.0"
__all__ = ["CheckResult", "Finding", "analyze", "__version__"]
