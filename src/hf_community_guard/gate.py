"""Gate engine for advisory allow/warn/quarantine/block decisions."""

from __future__ import annotations

from .config import GuardConfig, apply_config
from .models import Decision, Finding, GateResult, Severity
from .scanners import (
    scan_community_text,
    scan_dependencies,
    scan_dockerfiles,
    scan_org_association,
    scan_python_code,
    scan_shell_code,
)
from .sources import FileChange


def run_pr_gate(
    changes: list[FileChange],
    *,
    target: str | None = None,
    org: str | None = None,
    config: GuardConfig | None = None,
) -> GateResult:
    """Run all MVP scanners and return an advisory gate result."""

    findings: list[Finding] = []
    findings.extend(scan_community_text(changes))
    findings.extend(scan_dependencies(changes))
    findings.extend(scan_dockerfiles(changes))
    findings.extend(scan_python_code(changes))
    findings.extend(scan_shell_code(changes))
    findings.extend(scan_org_association(changes, org=org))
    if config:
        findings = apply_config(findings, config)

    decision = decide(findings)
    return GateResult(
        decision=decision,
        findings=sorted(findings, key=_finding_sort_key, reverse=True),
        summary=_summary(decision, findings),
        target=target,
    )


def run_org_gate(
    changes: list[FileChange],
    *,
    target: str | None = None,
    org: str | None = None,
    config: GuardConfig | None = None,
) -> GateResult:
    """Run only organization-association checks."""

    findings = scan_org_association(changes, org=org)
    if config:
        findings = apply_config(findings, config)
    decision = decide(findings)
    return GateResult(
        decision=decision,
        findings=sorted(findings, key=_finding_sort_key, reverse=True),
        summary=_summary(decision, findings),
        target=target,
    )


def decide(findings: list[Finding]) -> Decision:
    """Convert evidence into a four-tier maintainer attention signal.

    BLOCK is intentionally conservative and advisory. It means "do not let this
    automated path proceed without human security review", not "the contributor
    is malicious".
    """

    critical = _count(findings, Severity.CRITICAL)
    high = _count(findings, Severity.HIGH)
    medium = _count(findings, Severity.MEDIUM)
    low = _count(findings, Severity.LOW)

    if critical >= 1:
        return Decision.BLOCK
    if high >= 2:
        return Decision.BLOCK
    if high == 1 or medium >= 2:
        return Decision.QUARANTINE
    if medium == 1 or low >= 1:
        return Decision.WARN
    return Decision.ALLOW


def _count(findings: list[Finding], severity: Severity) -> int:
    return sum(1 for f in findings if f.severity == severity)


def _finding_sort_key(finding: Finding) -> tuple[int, str]:
    return (finding.severity.rank, finding.rule_id)


def _summary(decision: Decision, findings: list[Finding]) -> str:
    if not findings:
        return "No gate findings. This does not guarantee safety; it only means the MVP rules did not match."
    counts = {s: _count(findings, s) for s in Severity}
    return (
        f"Decision {decision.value}: "
        f"{counts[Severity.CRITICAL]} critical, "
        f"{counts[Severity.HIGH]} high, "
        f"{counts[Severity.MEDIUM]} medium, "
        f"{counts[Severity.LOW]} low, "
        f"{counts[Severity.INFO]} info findings."
    )
