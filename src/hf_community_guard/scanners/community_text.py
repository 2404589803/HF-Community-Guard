"""Community discussion scanner.

This scanner covers abuse that is not code: off-topic posts, spam-like support
threads, and discussion content that creates moderation pressure in official
community spaces. It is deliberately evidence-based and advisory.
"""

from __future__ import annotations

import re

from ..models import Finding, Severity
from ..sources import FileChange

_HF_OFFICIAL_SUPPORT = re.compile(
    r"https?://huggingface\.co/spaces/huggingface/InferenceSupport/discussions/",
    re.I,
)
_OFF_TOPIC_MARKER = re.compile(r"\bmarked as off-topic\b|\boff-topic\b", re.I)
_SUPPORT_TERMS = re.compile(
    r"\b(inference|api|model|dataset|space|spaces|endpoint|error|bug|token|"
    r"billing|quota|rate limit|deploy|gradio|transformers|huggingface|hf)\b",
    re.I,
)
_OFF_TOPIC_TERMS = re.compile(
    r"\b(politics|political|religion|religious|atheism|ideology|essay|"
    r"crypto giveaway|airdrop|casino|betting|loan|seo)\b|"
    r"(الكهنوت|الإلحاد|مقاول المواقف|سياسة|ديني|إلحاد)",
    re.I,
)


def scan_community_text(changes: list[FileChange]) -> list[Finding]:
    findings: list[Finding] = []
    for change in changes:
        text = change.added_text
        if not _is_community_target(change):
            continue

        marker_line = _first_matching_line(change, _OFF_TOPIC_MARKER)
        if marker_line:
            findings.append(
                Finding(
                    rule_id="community.platform-offtopic-marker",
                    severity=Severity.MEDIUM,
                    title="Platform page indicates off-topic discussion content",
                    detail=(
                        "The page contains an off-topic moderation marker. "
                        "Treat this as community-abuse evidence for maintainer triage."
                    ),
                    path=change.path,
                    line=marker_line[0],
                    evidence=marker_line[1],
                    remediation="Quarantine from normal support flow and review as community moderation noise.",
                )
            )

        off_topic_line = _first_matching_line(change, _OFF_TOPIC_TERMS)
        if off_topic_line and _HF_OFFICIAL_SUPPORT.search(change.path):
            findings.append(
                Finding(
                    rule_id="community.official-support-offtopic",
                    severity=Severity.HIGH,
                    title="Likely off-topic post in official support space",
                    detail=(
                        "The discussion appears in Hugging Face InferenceSupport "
                        "but contains topics unrelated to inference, models, Spaces, "
                        "or support workflows."
                    ),
                    path=change.path,
                    line=off_topic_line[0],
                    evidence=off_topic_line[1],
                    remediation=(
                        "Keep it out of normal technical support triage. A human "
                        "moderator should decide whether to close, hide, or redirect."
                    ),
                )
            )

        if _HF_OFFICIAL_SUPPORT.search(change.path) and not _SUPPORT_TERMS.search(text):
            findings.append(
                Finding(
                    rule_id="community.support-context-mismatch",
                    severity=Severity.MEDIUM,
                    title="Discussion does not look like a technical support request",
                    detail=(
                        "Official support spaces should mostly contain support, "
                        "inference, model, dataset, Space, endpoint, billing, or "
                        "deployment context. This text lacks those signals."
                    ),
                    path=change.path,
                    evidence=_short_sample(text),
                    remediation="Ask for technical support context or route to moderation.",
                )
            )
    return findings


def _is_community_target(change: FileChange) -> bool:
    path = change.path.lower()
    return (
        "huggingface.co/" in path
        and ("/discussions/" in path or "/posts/" in path or "/community/" in path)
    )


def _first_matching_line(
    change: FileChange, pattern: re.Pattern[str]
) -> tuple[int, str] | None:
    for line in change.added_lines:
        if pattern.search(line.text):
            return line.number, line.text.strip()
    return None


def _short_sample(text: str) -> str:
    return " ".join(text.split())[:240]
