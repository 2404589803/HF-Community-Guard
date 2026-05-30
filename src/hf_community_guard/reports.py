"""Report renderers for CLI and CI output."""

from __future__ import annotations

import json

from .models import GateResult


def render_json(result: GateResult) -> str:
    """Render a stable JSON payload for machines and CI integrations."""

    return json.dumps(result.to_dict(), indent=2, sort_keys=True)


def render_sarif(result: GateResult) -> str:
    """Render SARIF 2.1.0 for GitHub code scanning style integrations."""

    rules = {}
    results = []
    for finding in result.findings:
        rules[finding.rule_id] = {
            "id": finding.rule_id,
            "name": finding.title,
            "shortDescription": {"text": finding.title},
            "fullDescription": {"text": finding.detail},
            "help": {"text": finding.remediation or finding.detail},
        }
        result_entry = {
            "ruleId": finding.rule_id,
            "level": _sarif_level(finding.severity.value),
            "message": {"text": finding.detail},
        }
        if finding.path:
            result_entry["locations"] = [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": finding.path},
                        "region": {"startLine": finding.line or 1},
                    }
                }
            ]
        results.append(result_entry)

    sarif = {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "HF Community Guard",
                        "informationUri": "https://github.com/your-org/hf-community-guard",
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
                "properties": {
                    "decision": result.decision.value,
                    "summary": result.summary,
                },
            }
        ],
    }
    return json.dumps(sarif, indent=2, sort_keys=True)


def render_markdown(result: GateResult) -> str:
    """Render a maintainer-friendly Markdown report."""

    lines: list[str] = []
    lines.append("# HF Community Guard Report")
    lines.append("")
    if result.target:
        lines.append(f"**Target:** `{result.target}`")
    lines.append(f"**Decision:** `{result.decision.value}`")
    lines.append(f"**Summary:** {result.summary}")
    lines.append("")
    lines.append(
        "> Advisory only. HF Community Guard is not an official Hugging Face "
        "moderation system. A human maintainer makes the final decision."
    )
    lines.append("")

    if not result.findings:
        lines.append("No findings matched the current MVP rules.")
        return "\n".join(lines)

    lines.append("## Findings")
    lines.append("")
    for idx, finding in enumerate(result.findings, start=1):
        location = finding.path or "unknown"
        if finding.line:
            location = f"{location}:{finding.line}"
        lines.append(f"### {idx}. {finding.title}")
        lines.append("")
        lines.append(f"- **Rule:** `{finding.rule_id}`")
        lines.append(f"- **Severity:** `{finding.severity.value}`")
        lines.append(f"- **Location:** `{location}`")
        lines.append(f"- **Detail:** {finding.detail}")
        if finding.evidence:
            lines.append(f"- **Evidence:** `{_one_line(finding.evidence)}`")
        if finding.remediation:
            lines.append(f"- **Maintainer action:** {finding.remediation}")
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def _one_line(text: str) -> str:
    return " ".join(text.strip().split())


def _sarif_level(severity: str) -> str:
    if severity in {"critical", "high"}:
        return "error"
    if severity == "medium":
        return "warning"
    return "note"
