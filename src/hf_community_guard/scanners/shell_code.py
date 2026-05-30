"""Shell script scanner for install hooks and CI scripts."""

from __future__ import annotations

import re

from ..models import Finding, Severity
from ..sources import FileChange

_SHELL_EXTS = {".sh", ".bash", ".zsh"}
_REMOTE_SHELL = re.compile(r"\b(curl|wget)\b[^|]*\|\s*(sudo\s+)?(bash|sh|zsh|python)\b", re.I)
_SECRET_EXFIL = re.compile(
    r"\b(curl|wget|nc|netcat)\b.*(\$[A-Za-z_]*(TOKEN|SECRET|PASSWORD|KEY)|"
    r"(TOKEN|SECRET|PASSWORD|KEY)=)",
    re.I,
)
_PERSISTENCE = re.compile(r"\b(crontab|systemctl\s+enable|launchctl|schtasks)\b", re.I)
_DESTRUCTIVE = re.compile(r"\brm\s+-rf\s+(/|\$HOME|~|\*)", re.I)


def scan_shell_code(changes: list[FileChange]) -> list[Finding]:
    findings: list[Finding] = []
    for change in changes:
        if not _is_shell(change):
            continue
        for al in change.added_lines:
            line = al.text.strip()
            if not line or line.startswith("#"):
                continue
            if _REMOTE_SHELL.search(line):
                findings.append(
                    Finding(
                        rule_id="sh.remote-shell",
                        severity=Severity.CRITICAL,
                        title="Shell script executes remote content",
                        detail="Piping curl/wget into a shell runs unreviewed remote code.",
                        path=change.path,
                        line=al.number,
                        evidence=line,
                        remediation="Pin and review the script content before execution.",
                    )
                )
            if _SECRET_EXFIL.search(line):
                findings.append(
                    Finding(
                        rule_id="sh.secret-exfil",
                        severity=Severity.CRITICAL,
                        title="Shell script may send secrets over the network",
                        detail="Credential-like variables appear near a network transfer command.",
                        path=change.path,
                        line=al.number,
                        evidence=line,
                        remediation="Verify no tokens or secrets are transmitted to untrusted hosts.",
                    )
                )
            if _PERSISTENCE.search(line):
                findings.append(
                    Finding(
                        rule_id="sh.persistence",
                        severity=Severity.HIGH,
                        title="Persistence mechanism added in shell script",
                        detail="Persistence is rarely expected in HF Spaces or model repos.",
                        path=change.path,
                        line=al.number,
                        evidence=line,
                        remediation="Require a clear operational reason before accepting.",
                    )
                )
            if _DESTRUCTIVE.search(line):
                findings.append(
                    Finding(
                        rule_id="sh.destructive-command",
                        severity=Severity.HIGH,
                        title="Destructive shell command added",
                        detail="Broad removal commands can damage runner state or user files.",
                        path=change.path,
                        line=al.number,
                        evidence=line,
                        remediation="Narrow the path and explain why deletion is needed.",
                    )
                )
    return findings


def _is_shell(change: FileChange) -> bool:
    return change.ext in _SHELL_EXTS or change.basename in {"postinstall", "install"}
