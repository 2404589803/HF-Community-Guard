"""Core data models shared across scanners, the gate engine, and reports.

Design principle: a Finding describes *evidence*, never a verdict about a
person. The gate engine aggregates findings into an advisory Decision that a
human maintainer can override.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Optional


class Severity(str, Enum):
    """How strongly a single finding should pull the overall decision.

    Ordered from least to most severe. Kept as a small, fixed vocabulary so
    policies and reports stay easy to reason about.
    """

    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return _SEVERITY_RANK[self]


_SEVERITY_RANK = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


class Decision(str, Enum):
    """Advisory gate outcome.

    Four tiers instead of a binary pass/fail so a maintainer gets a signal
    about *how much attention* a change needs, not a black-and-white verdict.
    """

    ALLOW = "allow"
    WARN = "warn"
    QUARANTINE = "quarantine"
    BLOCK = "block"

    @property
    def rank(self) -> int:
        return _DECISION_RANK[self]


_DECISION_RANK = {
    Decision.ALLOW: 0,
    Decision.WARN: 1,
    Decision.QUARANTINE: 2,
    Decision.BLOCK: 3,
}


@dataclass
class Finding:
    """A single piece of reviewable evidence.

    Attributes:
        rule_id: Stable identifier, e.g. "dep.new-dependency".
        severity: Strength of the signal.
        title: Short human-readable summary.
        detail: Why this was flagged and what it means.
        path: File the evidence came from, if any.
        line: 1-based line number, if applicable.
        evidence: The exact snippet/value that triggered the rule.
        remediation: Concrete, non-accusatory suggestion for the maintainer.
    """

    rule_id: str
    severity: Severity
    title: str
    detail: str
    path: Optional[str] = None
    line: Optional[int] = None
    evidence: Optional[str] = None
    remediation: Optional[str] = None

    def to_dict(self) -> dict:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity.value,
            "title": self.title,
            "detail": self.detail,
            "path": self.path,
            "line": self.line,
            "evidence": self.evidence,
            "remediation": self.remediation,
        }


@dataclass
class GateResult:
    """Aggregated, advisory outcome for a scanned target."""

    decision: Decision
    findings: list[Finding] = field(default_factory=list)
    summary: str = ""
    target: Optional[str] = None

    @property
    def highest_severity(self) -> Optional[Severity]:
        if not self.findings:
            return None
        return max((f.severity for f in self.findings), key=lambda s: s.rank)

    def counts_by_severity(self) -> dict[str, int]:
        counts = {s.value: 0 for s in Severity}
        for f in self.findings:
            counts[f.severity.value] += 1
        return counts

    def to_dict(self) -> dict:
        return {
            "target": self.target,
            "decision": self.decision.value,
            "summary": self.summary,
            "highest_severity": (
                self.highest_severity.value if self.highest_severity else None
            ),
            "counts": self.counts_by_severity(),
            "findings": [f.to_dict() for f in self.findings],
            "disclaimer": (
                "Advisory only. HF Community Guard is not an official Hugging "
                "Face moderation system. A human maintainer makes the final "
                "decision."
            ),
        }
