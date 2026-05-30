"""Python code scanner.

The goal is not to replace a full SAST engine. This scanner focuses on the
small set of high-signal patterns that make a PR risky for a Hugging Face
community project:
dynamic execution, shell execution, credential access, and hidden network
exfiltration.
"""

from __future__ import annotations

import ast
import re

from ..models import Finding, Severity
from ..sources import FileChange

_PY_EXTS = {".py", ".pyw"}
_DYNAMIC_EXEC = re.compile(r"(?<!\.)\b(eval|exec|compile)\s*\(")
_SHELL_EXEC = re.compile(
    r"\b(os\.system|subprocess\.(run|call|Popen|check_output|check_call))\s*\("
)
_SHELL_TRUE = re.compile(r"\bshell\s*=\s*True\b")
_NETWORK_CLIENT = re.compile(
    r"\b(requests|httpx|aiohttp|urllib\.request)\.(get|post|put|patch|request)\s*\("
)
_SOCKET_USE = re.compile(r"\bsocket\.(socket|create_connection)\s*\(")
_SECRET_ACCESS = re.compile(
    r"os\.environ(?:\.get)?\(\s*['\"]([^'\"]*(TOKEN|SECRET|PASSWORD|PRIVATE|API_KEY|KEY)[^'\"]*)['\"]",
    re.I,
)
_REMOTE_CODE_HINT = re.compile(
    r"(eval|exec)\s*\(\s*(requests|httpx|urllib|aiohttp)|"
    r"(requests|httpx|urllib|aiohttp).*\.(text|content).*?(eval|exec)",
    re.I,
)
_REMOTE_ASSIGN = re.compile(
    r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=.*"
    r"(requests|httpx|urllib|aiohttp).*\.(text|content)\b",
    re.I,
)
_BASE64_EXEC_HINT = re.compile(r"base64\.(b64decode|decodebytes).*?(eval|exec|subprocess|os\.system)", re.I)


def scan_python_code(changes: list[FileChange]) -> list[Finding]:
    findings: list[Finding] = []
    for change in changes:
        if change.ext not in _PY_EXTS:
            continue
        findings.extend(_scan_change(change))
    return findings


def _scan_change(change: FileChange) -> list[Finding]:
    findings: list[Finding] = []
    added_text = _code_only_text(change.added_text)
    remote_vars = _remote_response_variables(change)

    if _REMOTE_CODE_HINT.search(added_text) or _executes_remote_var(added_text, remote_vars):
        findings.append(
            Finding(
                rule_id="py.remote-code-exec",
                severity=Severity.CRITICAL,
                title="Remote content appears to be executed dynamically",
                detail=(
                    "Executing content fetched from the network is a high-risk "
                    "supply-chain pattern and should not enter normal review."
                ),
                path=change.path,
                evidence="network response passed toward eval/exec",
                remediation="Require the executed code to be vendored and reviewed in plaintext.",
            )
        )

    if _BASE64_EXEC_HINT.search(added_text):
        findings.append(
            Finding(
                rule_id="py.obfuscated-exec",
                severity=Severity.CRITICAL,
                title="Obfuscated payload appears to be decoded and executed",
                detail="base64 decoding before execution hides the code being run.",
                path=change.path,
                evidence="base64 decode combined with execution primitive",
                remediation="Require plaintext code and remove obfuscation.",
            )
        )

    for al in change.added_lines:
        original_line = al.text.strip()
        line = _code_only_text(al.text).strip()
        if not line or line.startswith("#"):
            continue

        if _DYNAMIC_EXEC.search(line):
            findings.append(
                Finding(
                    rule_id="py.dynamic-exec",
                    severity=Severity.HIGH,
                    title="Dynamic Python execution added",
                    detail="eval/exec/compile can run attacker-controlled code.",
                    path=change.path,
                    line=al.number,
                    evidence=original_line,
                    remediation="Use explicit parsing or a reviewed command allowlist instead.",
                )
            )

        if _SHELL_EXEC.search(line):
            severity = Severity.HIGH if _SHELL_TRUE.search(line) else Severity.MEDIUM
            findings.append(
                Finding(
                    rule_id="py.shell-exec",
                    severity=severity,
                    title="Shell or subprocess execution added",
                    detail=(
                        "Subprocess calls can be legitimate deployment plumbing, "
                        "but they need clear scope and input handling."
                    ),
                    path=change.path,
                    line=al.number,
                    evidence=original_line,
                    remediation=(
                        "Confirm the command is fixed or allowlisted, user input is not "
                        "concatenated, and README explains legitimate deployment use."
                    ),
                )
            )

        if _NETWORK_CLIENT.search(line) or _SOCKET_USE.search(line):
            findings.append(
                Finding(
                    rule_id="py.network-client",
                    severity=Severity.LOW,
                    title="Outbound network call added",
                    detail=(
                        "Network calls are common in Spaces, but hidden outbound "
                        "traffic should be visible to maintainers."
                    ),
                    path=change.path,
                    line=al.number,
                    evidence=original_line,
                    remediation="Confirm the destination and document external services if user-facing.",
                )
            )

        secret_match = _SECRET_ACCESS.search(line)
        if secret_match:
            findings.append(
                Finding(
                    rule_id="py.secret-access",
                    severity=Severity.MEDIUM,
                    title=f"Credential-like environment variable accessed: {secret_match.group(1)}",
                    detail="Secret access is expected in many Spaces but should not be exfiltrated.",
                    path=change.path,
                    line=al.number,
                    evidence=original_line,
                    remediation="Verify the secret is only sent to its intended service.",
                )
            )

    return findings


def _remote_response_variables(change: FileChange) -> set[str]:
    """Track simple `payload = requests.get(...).text` style assignments."""

    variables: set[str] = set()
    for al in change.added_lines:
        match = _REMOTE_ASSIGN.search(al.text)
        if match:
            variables.add(match.group(1))
    return variables


def _executes_remote_var(text: str, variables: set[str]) -> bool:
    if not variables:
        return False
    for var in variables:
        if re.search(rf"\b(eval|exec)\s*\(\s*{re.escape(var)}\s*\)", text):
            return True
    return False


def _code_only_text(text: str) -> str:
    """Remove comments and string literals before regex-based scanning.

    This keeps the lightweight scanner from flagging rule definitions,
    docstrings, tests, or documentation examples as live code.
    """

    try:
        tokens = []
        for token in ast.parse(text).body:
            _ = token
    except SyntaxError:
        pass

    # A small tokenizer would be ideal, but for added diff lines this is enough
    # to avoid most false positives from string literals and comments.
    text = re.sub(r"'''[\s\S]*?'''", "", text)
    text = re.sub(r'"""[\s\S]*?"""', "", text)
    text = re.sub(r"'(?:\\.|[^'\\])*'", "''", text)
    text = re.sub(r'"(?:\\.|[^"\\])*"', '""', text)
    return text.split("#", 1)[0]
