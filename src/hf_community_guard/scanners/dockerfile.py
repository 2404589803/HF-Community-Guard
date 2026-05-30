"""Dockerfile scanner.

Focuses on the patterns that turn a Space build into a malware delivery or
exfiltration step: piping remote scripts into a shell, fetching external
payloads, and reading credentials at build time.

A deploy CLI such as ``wrangler`` is *not* treated as malicious on its own.
It is surfaced at LOW severity as "explain this in your README", matching the
real-world false-positive case that motivated this project.
"""

from __future__ import annotations

import re

from ..models import Finding, Severity
from ..sources import FileChange

_CURL_PIPE_SHELL = re.compile(
    r"(curl|wget)\b[^|]*\|\s*(sudo\s+)?(bash|sh|zsh|python[0-9.]*)\b", re.I
)
_REMOTE_FETCH = re.compile(r"\b(curl|wget)\b.*\bhttps?://", re.I)
_BASE64_EXEC = re.compile(r"base64\s+(--?d|--decode)\b.*\|\s*(bash|sh|python)", re.I)
_CRED_ENV = re.compile(
    r"\b(AWS_SECRET|AWS_ACCESS_KEY|GITHUB_TOKEN|HF_TOKEN|API_KEY|"
    r"PRIVATE_KEY|PASSWORD|SECRET)\b",
    re.I,
)
_DEPLOY_CLI = re.compile(r"\b(wrangler|vercel|netlify|flyctl|railway)\b", re.I)


def scan_dockerfiles(changes: list[FileChange]) -> list[Finding]:
    findings: list[Finding] = []
    for change in changes:
        if not _is_dockerfile(change):
            continue
        for al in change.added_lines:
            line = al.text
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue

            if _CURL_PIPE_SHELL.search(line):
                findings.append(
                    Finding(
                        rule_id="docker.curl-pipe-shell",
                        severity=Severity.CRITICAL,
                        title="Remote script piped directly into a shell",
                        detail=(
                            "`curl ... | bash` executes attacker-controllable "
                            "code at build time with no review or pinning."
                        ),
                        path=change.path,
                        line=al.number,
                        evidence=stripped,
                        remediation=(
                            "Download to a file, pin a checksum, and inspect it "
                            "before executing, or vendor the script."
                        ),
                    )
                )
                continue

            if _BASE64_EXEC.search(line):
                findings.append(
                    Finding(
                        rule_id="docker.obfuscated-exec",
                        severity=Severity.CRITICAL,
                        title="Obfuscated payload decoded and executed",
                        detail="base64-decoding into a shell hides what runs.",
                        path=change.path,
                        line=al.number,
                        evidence=stripped,
                        remediation="Require the decoded command in plaintext.",
                    )
                )
                continue

            if _CRED_ENV.search(line) and stripped.upper().startswith(("RUN", "ENV", "ARG")):
                findings.append(
                    Finding(
                        rule_id="docker.credential-handling",
                        severity=Severity.MEDIUM,
                        title="Credential-like value referenced in build step",
                        detail=(
                            "Secrets handled at build time can be baked into "
                            "image layers or sent off-host."
                        ),
                        path=change.path,
                        line=al.number,
                        evidence=stripped,
                        remediation=(
                            "Use Space secrets at runtime, not build args; "
                            "confirm the value is not exfiltrated."
                        ),
                    )
                )
                continue

            if _REMOTE_FETCH.search(line):
                findings.append(
                    Finding(
                        rule_id="docker.remote-fetch",
                        severity=Severity.MEDIUM,
                        title="External resource fetched during build",
                        detail=(
                            "Fetching remote content during build can pull in "
                            "unreviewed code or data."
                        ),
                        path=change.path,
                        line=al.number,
                        evidence=stripped,
                        remediation="Confirm the host and content are expected.",
                    )
                )
                continue

            if _DEPLOY_CLI.search(line):
                cli = _DEPLOY_CLI.search(line).group(1)
                findings.append(
                    Finding(
                        rule_id="docker.deploy-cli",
                        severity=Severity.LOW,
                        title=f"Deploy CLI present: {cli}",
                        detail=(
                            f"'{cli}' is a legitimate deployment tool. It is "
                            "flagged only so its purpose is documented and not "
                            "mistaken for hidden automation."
                        ),
                        path=change.path,
                        line=al.number,
                        evidence=stripped,
                        remediation=(
                            "Explain in the README why this CLI is used and what "
                            "it deploys. No action needed if intentional."
                        ),
                    )
                )
    return findings


def _is_dockerfile(change: FileChange) -> bool:
    base = change.basename.lower()
    return base == "dockerfile" or base.endswith(".dockerfile")
