"""Dependency change analysis for ``requirements.txt`` / ``pyproject.toml``.

This is the highest-signal scanner: most supply-chain attacks on Hugging Face
community repositories
arrive as a new or redirected dependency. We focus on *source trust* rather
than just "a package was added":

* Installs from arbitrary URLs / VCS / local index mirrors.
* Packages pulled from a non-PyPI index.
* Likely typosquats of well-known AI/ML packages.

Newly added well-known packages are reported only as INFO so maintainers
still see the dependency delta without noise.
"""

from __future__ import annotations

import re

from ..models import Finding, Severity
from ..sources import AddedLine, FileChange

_REQ_FILES = {"requirements.txt", "requirements-dev.txt", "constraints.txt"}

# A deliberately small, high-confidence set of popular AI/ML + infra packages.
# Used both to suppress noise (known = INFO) and to detect typosquats.
_KNOWN_PACKAGES = {
    "torch", "torchvision", "torchaudio", "tensorflow", "transformers",
    "diffusers", "accelerate", "datasets", "huggingface-hub", "tokenizers",
    "safetensors", "numpy", "scipy", "pandas", "scikit-learn", "sklearn",
    "requests", "httpx", "aiohttp", "flask", "fastapi", "uvicorn", "gradio",
    "streamlit", "pillow", "opencv-python", "matplotlib", "pydantic", "tqdm",
    "sentencepiece", "peft", "trl", "vllm", "openai", "anthropic", "langchain",
    "pytest",
}

# Tokens that mean "install from somewhere other than the default PyPI index".
_URL_INSTALL = re.compile(r"(?:@\s*)?(https?://|git\+|svn\+|hg\+|bzr\+|file://)", re.I)
_LOCAL_PATH_INSTALL = re.compile(r"^\s*(\.|/|\.\./)")
_PIP_INDEX_FLAGS = re.compile(
    r"^\s*(--index-url|--extra-index-url|-i|--find-links|-f)\b", re.I
)


def scan_dependencies(changes: list[FileChange]) -> list[Finding]:
    findings: list[Finding] = []
    for change in changes:
        if change.basename in _REQ_FILES:
            findings.extend(_scan_requirements(change))
        elif change.basename == "pyproject.toml":
            findings.extend(_scan_pyproject(change))
        elif change.basename == "package.json":
            findings.extend(_scan_package_json(change))
    return findings


def _normalize_name(raw: str) -> str:
    return re.split(r"[<>=!~\[ ;]", raw.strip(), maxsplit=1)[0].strip().lower()


def _scan_requirements(change: FileChange) -> list[Finding]:
    findings: list[Finding] = []
    for al in change.added_lines:
        line = al.text.strip()
        if not line or line.startswith("#"):
            continue
        if line in {"-e .", "--editable ."}:
            continue

        if _PIP_INDEX_FLAGS.match(line):
            findings.append(
                Finding(
                    rule_id="dep.custom-index",
                    severity=Severity.HIGH,
                    title="Dependency installed from a custom package index",
                    detail=(
                        "An alternate index / find-links source can redirect a "
                        "trusted-looking package name to attacker-controlled code."
                    ),
                    path=change.path,
                    line=al.number,
                    evidence=line,
                    remediation=(
                        "Confirm the index host is expected for this project. "
                        "If not, ask the contributor why the default PyPI index "
                        "is being bypassed."
                    ),
                )
            )
            continue

        if _URL_INSTALL.search(line) or _LOCAL_PATH_INSTALL.match(line):
            findings.append(
                Finding(
                    rule_id="dep.url-install",
                    severity=Severity.HIGH,
                    title="Dependency installed from a URL/VCS/local source",
                    detail=(
                        "Installing directly from a URL or VCS bypasses PyPI "
                        "review and version pinning, a common malware delivery path."
                    ),
                    path=change.path,
                    line=al.number,
                    evidence=line,
                    remediation=(
                        "Verify the source is trustworthy and pinned to an "
                        "immutable ref before merging."
                    ),
                )
            )
            continue

        name = _normalize_name(line)
        if not name:
            continue
        findings.extend(_classify_package(name, change.path, al))
    return findings


def _classify_package(name: str, path: str, al: AddedLine) -> list[Finding]:
    if name in _KNOWN_PACKAGES:
        return [
            Finding(
                rule_id="dep.new-dependency",
                severity=Severity.INFO,
                title=f"New well-known dependency: {name}",
                detail="Recognized package; listed for the dependency delta only.",
                path=path,
                line=al.number,
                evidence=al.text.strip(),
            )
        ]

    typo_target = _closest_typosquat(name)
    if typo_target:
        return [
            Finding(
                rule_id="dep.possible-typosquat",
                severity=Severity.CRITICAL,
                title=f"Possible typosquat of '{typo_target}'",
                detail=(
                    f"'{name}' is one edit away from the popular package "
                    f"'{typo_target}'. Typosquatting is a primary malware vector."
                ),
                path=path,
                line=al.number,
                evidence=al.text.strip(),
                remediation=(
                    f"Confirm whether '{typo_target}' was intended. Treat "
                    "as suspicious until the contributor explains the package."
                ),
            )
        ]

    return [
        Finding(
            rule_id="dep.unknown-dependency",
            severity=Severity.LOW,
            title=f"New unrecognized dependency: {name}",
            detail=(
                "Not in the known-package baseline. Not inherently bad, but "
                "worth a quick provenance check."
            ),
            path=path,
            line=al.number,
            evidence=al.text.strip(),
            remediation="Sanity-check the package on PyPI (author, age, downloads).",
        )
    ]


def _closest_typosquat(name: str) -> str | None:
    """Return a known package if ``name`` is a near-miss (edit distance 1).

    Skips exact matches and very short names where 1 edit is too noisy.
    """

    if len(name) < 4 or name in _KNOWN_PACKAGES:
        return None
    for known in _KNOWN_PACKAGES:
        if abs(len(known) - len(name)) > 1:
            continue
        if _edit_distance_le_1(name, known) and name != known:
            return known
    return None


def _edit_distance_le_1(a: str, b: str) -> bool:
    if a == b:
        return True
    la, lb = len(a), len(b)
    if abs(la - lb) > 1:
        return False
    if la == lb:
        return sum(c1 != c2 for c1, c2 in zip(a, b)) == 1
    # One insertion/deletion: ensure shorter is subsequence with single gap.
    if la > lb:
        a, b = b, a
        la, lb = lb, la
    i = j = 0
    edited = False
    while i < la and j < lb:
        if a[i] == b[j]:
            i += 1
            j += 1
        else:
            if edited:
                return False
            edited = True
            j += 1
    return True


def _scan_pyproject(change: FileChange) -> list[Finding]:
    findings: list[Finding] = []
    dep_line = re.compile(r'["\']([A-Za-z0-9_.\-]+)\s*(?:[<>=!~\[].*)?["\']')
    in_dependency_block = False
    for al in change.added_lines:
        line = al.text.strip()
        if line.startswith("["):
            in_dependency_block = line in {
                "[project.optional-dependencies]",
                "[tool.poetry.dependencies]",
                "[tool.poetry.group.dev.dependencies]",
            }
        if line.startswith("dependencies"):
            in_dependency_block = True

        if not in_dependency_block:
            continue

        if _URL_INSTALL.search(line) and ("git+" in line or "http" in line):
            findings.append(
                Finding(
                    rule_id="dep.url-install",
                    severity=Severity.HIGH,
                    title="pyproject dependency from URL/VCS source",
                    detail="Direct URL/VCS dependency bypasses index review.",
                    path=change.path,
                    line=al.number,
                    evidence=line,
                    remediation="Confirm the source ref is trusted and pinned.",
                )
            )
            continue
        m = dep_line.search(line)
        if m and _looks_like_dependency_line(line):
            name = _normalize_name(m.group(1))
            if name and not name.startswith(("python", "tool", "build")):
                findings.extend(_classify_package(name, change.path, al))
    return findings


def _looks_like_dependency_line(line: str) -> bool:
    return (
        line.startswith(("dependencies", "dev", "optional"))
        or re.match(r'^[A-Za-z0-9_.\-]+\s*=', line) is not None
        or line.startswith(("\"", "'"))
    )


def _scan_package_json(change: FileChange) -> list[Finding]:
    """Lightweight npm check: URL/git deps and lifecycle scripts."""

    findings: list[Finding] = []
    in_scripts = False
    for al in change.added_lines:
        line = al.text.strip()
        if '"scripts"' in line:
            in_scripts = True
        if re.search(r'"(preinstall|postinstall|install)"\s*:', line):
            findings.append(
                Finding(
                    rule_id="dep.npm-lifecycle-script",
                    severity=Severity.HIGH,
                    title="npm install lifecycle script added",
                    detail=(
                        "install/preinstall/postinstall scripts run automatically "
                        "and are a common npm malware execution point."
                    ),
                    path=change.path,
                    line=al.number,
                    evidence=line,
                    remediation="Review exactly what the script executes.",
                )
            )
        if re.search(r":\s*\"(?:git\+|https?://|file:)", line):
            findings.append(
                Finding(
                    rule_id="dep.url-install",
                    severity=Severity.MEDIUM,
                    title="npm dependency from URL/VCS source",
                    detail="Non-registry dependency source.",
                    path=change.path,
                    line=al.number,
                    evidence=line,
                    remediation="Confirm the source is expected and trusted.",
                )
            )
    _ = in_scripts
    return findings
