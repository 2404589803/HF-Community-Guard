"""Organization association abuse scanner.

This scanner looks for claims that may make an unofficial project appear
officially owned, endorsed, or maintained by a well-known AI organization.

It intentionally does not flag every mention of an organization name. Mentions
inside citations, acknowledgements, or compatibility notes are common and often
legitimate. The findings focus on risky contexts: official claims, badges,
ownership fields, copied brand assets, and pressure via mass mentions.
"""

from __future__ import annotations

import re

from ..models import Finding, Severity
from ..sources import FileChange

_TEXT_EXTS = {".md", ".txt", ".rst", ".yaml", ".yml", ".json"}

_HF_ORG_BASELINE = {
    "huggingface",
    "hugging face",
    "hf",
    "bigscience",
    "eleutherai",
    "openai",
    "anthropic",
    "meta",
    "google",
    "microsoft",
    "stability ai",
    "stabilityai",
    "mistral",
    "mistralai",
    "cohere",
    "deepmind",
    "nvidia",
}

_OFFICIAL_CLAIM = re.compile(
    r"\b(official|verified|certified|endorsed|partner|sponsored|maintained by|"
    r"owned by|from the team|by the team|authorized)\b",
    re.I,
)
_NEGATED_ASSOCIATION = re.compile(
    r"\b(not|unofficial|independent|no|without)\b.{0,40}"
    r"\b(official|affiliated|affiliation|endorsed|partner|sponsored|authorized)\b",
    re.I,
)
_BRAND_ASSET = re.compile(r"\b(logo|badge|shield|official badge|brand asset)\b", re.I)
_OWNER_FIELD = re.compile(r"\b(owner|maintainer|sponsor|partner|organization|org)\b\s*[:=]", re.I)
_MENTION = re.compile(r"@([A-Za-z0-9_.-]+)")


def scan_org_association(changes: list[FileChange], org: str | None = None) -> list[Finding]:
    org_terms = set(_HF_ORG_BASELINE)
    if org:
        org_terms.add(org.lower().replace("-", " "))
        org_terms.add(org.lower())

    findings: list[Finding] = []
    for change in changes:
        if not _is_text_card(change):
            continue
        findings.extend(_scan_change(change, org_terms, org))
    findings.extend(_scan_mass_mentions(changes))
    return findings


def _is_text_card(change: FileChange) -> bool:
    base = change.basename.lower()
    return (
        change.ext in _TEXT_EXTS
        or base in {"readme", "model_card", "dataset_card", "space_card"}
    )


def _scan_change(
    change: FileChange, org_terms: set[str], requested_org: str | None
) -> list[Finding]:
    findings: list[Finding] = []
    for al in change.added_lines:
        line = al.text.strip()
        if not line:
            continue
        low = line.lower()
        matched = _matched_org(low, org_terms)
        if not matched:
            continue

        if _NEGATED_ASSOCIATION.search(line):
            continue

        if _OFFICIAL_CLAIM.search(line):
            findings.append(
                Finding(
                    rule_id="org.official-claim",
                    severity=Severity.HIGH,
                    title=f"Possible unauthorized official association with {matched}",
                    detail=(
                        "The text combines a known organization name with language "
                        "that may imply official endorsement or ownership."
                    ),
                    path=change.path,
                    line=al.number,
                    evidence=line,
                    remediation=(
                        "Ask for proof of authorization or reword to a neutral "
                        "compatibility/attribution statement."
                    ),
                )
            )
            continue

        if _OWNER_FIELD.search(line):
            findings.append(
                Finding(
                    rule_id="org.owner-field",
                    severity=Severity.MEDIUM,
                    title=f"Organization name appears in ownership metadata: {matched}",
                    detail=(
                        "Owner/maintainer/partner fields are high-trust contexts. "
                        "An incorrect organization value can mislead users."
                    ),
                    path=change.path,
                    line=al.number,
                    evidence=line,
                    remediation="Verify this association is authorized before accepting.",
                )
            )
            continue

        if _BRAND_ASSET.search(line):
            findings.append(
                Finding(
                    rule_id="org.brand-asset",
                    severity=Severity.MEDIUM,
                    title=f"Possible organization brand asset reference: {matched}",
                    detail="Logos and badges can create a false endorsement signal.",
                    path=change.path,
                    line=al.number,
                    evidence=line,
                    remediation="Confirm brand asset usage is allowed and clearly unofficial if needed.",
                )
            )
            continue

        if requested_org and requested_org.lower() in low:
            findings.append(
                Finding(
                    rule_id="org.reference",
                    severity=Severity.LOW,
                    title=f"Reference to target organization: {requested_org}",
                    detail="Neutral mention listed for maintainer awareness only.",
                    path=change.path,
                    line=al.number,
                    evidence=line,
                    remediation="No action needed if this is attribution or compatibility text.",
                )
            )
    return findings


def _matched_org(text: str, org_terms: set[str]) -> str | None:
    for org in sorted(org_terms, key=len, reverse=True):
        if re.search(rf"(?<![A-Za-z0-9]){re.escape(org)}(?![A-Za-z0-9])", text):
            return org
    return None


def _scan_mass_mentions(changes: list[FileChange]) -> list[Finding]:
    findings: list[Finding] = []
    mentions: list[tuple[str, str, int, str]] = []
    for change in changes:
        if not _is_text_card(change):
            continue
        for al in change.added_lines:
            for mention in _MENTION.findall(al.text):
                mentions.append((mention, change.path, al.number, al.text.strip()))

    if len(mentions) >= 5:
        sample = ", ".join(f"@{m[0]}" for m in mentions[:5])
        findings.append(
            Finding(
                rule_id="org.mass-mention",
                severity=Severity.MEDIUM,
                title="Multiple organization/user mentions added",
                detail=(
                    "Mass mentions can create review pressure or draw unrelated "
                    "organization members into a PR."
                ),
                path=mentions[0][1],
                line=mentions[0][2],
                evidence=sample,
                remediation="Ask the contributor to mention only directly relevant maintainers.",
            )
        )
    return findings
