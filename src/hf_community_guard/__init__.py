"""HF Community Guard.

A community firewall for malicious PRs and abusive organization association
in the Hugging Face community.

The tool is intentionally conservative: it never auto-reports, exposes, or
attacks anyone. Every decision is explainable, configurable, and advisory.
Final judgement always belongs to a human maintainer.
"""

__version__ = "0.1.0"

from .models import Decision, Finding, GateResult, Severity

__all__ = ["Decision", "Finding", "GateResult", "Severity", "__version__"]
