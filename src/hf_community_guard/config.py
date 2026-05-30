"""Project configuration for HF Community Guard.

The parser intentionally supports a small YAML subset so the CLI stays
dependency-free. Supported forms:

key: value
key:
  - item
severity_overrides:
  rule.id: high
"""

from __future__ import annotations

import os
import re
import fnmatch
from dataclasses import dataclass, field
from pathlib import Path

from .models import Finding, Severity

_CONFIG_NAMES = (".hf-guard.yaml", ".hf-guard.yml")
_URL_HOST = re.compile(r"https?://([^/\s\"'`]+)", re.I)


@dataclass
class GuardConfig:
    """Runtime policy overrides for a repository."""

    ignore_rules: set[str] = field(default_factory=set)
    allowed_deploy_clis: set[str] = field(default_factory=set)
    allowed_domains: set[str] = field(default_factory=set)
    trusted_orgs: set[str] = field(default_factory=set)
    ignored_paths: set[str] = field(default_factory=set)
    severity_overrides: dict[str, Severity] = field(default_factory=dict)
    fail_on: str | None = None

    @classmethod
    def empty(cls) -> "GuardConfig":
        return cls()


def load_config(path: str | None, target: str | None = None) -> GuardConfig:
    """Load config from an explicit path or nearest repository config."""

    config_path = Path(path) if path else discover_config(target)
    if not config_path:
        return GuardConfig.empty()
    return parse_config(config_path.read_text(encoding="utf-8"))


def discover_config(target: str | None) -> Path | None:
    """Find a config file near the scan target or current working directory."""

    start = Path.cwd()
    if target:
        candidate = Path(target)
        if candidate.exists():
            start = candidate if candidate.is_dir() else candidate.parent
    for directory in (start, *start.parents):
        for name in _CONFIG_NAMES:
            path = directory / name
            if path.exists():
                return path
    return None


def parse_config(text: str) -> GuardConfig:
    """Parse the supported YAML subset into GuardConfig."""

    raw = _parse_yaml_subset(text)
    severity_overrides: dict[str, Severity] = {}
    for rule_id, severity in raw.get("severity_overrides", {}).items():
        try:
            severity_overrides[str(rule_id)] = Severity(str(severity).lower())
        except ValueError:
            continue

    return GuardConfig(
        ignore_rules=set(_as_list(raw.get("ignore_rules"))),
        allowed_deploy_clis={v.lower() for v in _as_list(raw.get("allowed_deploy_clis"))},
        allowed_domains={_normalize_host(v) for v in _as_list(raw.get("allowed_domains"))},
        trusted_orgs={v.lower() for v in _as_list(raw.get("trusted_orgs"))},
        ignored_paths=set(_as_list(raw.get("ignored_paths"))),
        severity_overrides=severity_overrides,
        fail_on=str(raw.get("fail_on")).lower() if raw.get("fail_on") else None,
    )


def apply_config(findings: list[Finding], config: GuardConfig) -> list[Finding]:
    """Apply repository policy without hiding evidence unexpectedly."""

    filtered: list[Finding] = []
    for finding in findings:
        if finding.rule_id in config.ignore_rules:
            continue
        if _is_ignored_path(finding, config):
            continue
        if _is_allowed_deploy_cli(finding, config):
            continue
        if _is_allowed_domain_finding(finding, config):
            finding.severity = min(finding.severity, Severity.INFO, key=lambda s: s.rank)
            finding.detail = f"{finding.detail} Domain is listed in project allowlist."
        if finding.rule_id in config.severity_overrides:
            finding.severity = config.severity_overrides[finding.rule_id]
        filtered.append(finding)
    return filtered


def _parse_yaml_subset(text: str) -> dict:
    data: dict[str, object] = {}
    current_key: str | None = None
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].rstrip()
        if not line.strip():
            continue
        if not line.startswith(" ") and ":" in line:
            key, value = line.split(":", 1)
            current_key = key.strip()
            value = value.strip()
            if value:
                data[current_key] = _parse_scalar(value)
            else:
                data[current_key] = []
            continue
        if current_key and line.lstrip().startswith("- "):
            existing = data.setdefault(current_key, [])
            if isinstance(existing, list):
                existing.append(_parse_scalar(line.lstrip()[2:].strip()))
            continue
        if current_key and isinstance(data.get(current_key), list) and ":" in line:
            key, value = line.strip().split(":", 1)
            if not isinstance(data[current_key], dict):
                data[current_key] = {}
            data[current_key][key.strip()] = _parse_scalar(value.strip())
    return data


def _parse_scalar(value: str) -> object:
    value = value.strip().strip("\"'")
    if value.lower() in {"true", "false"}:
        return value.lower() == "true"
    return value


def _as_list(value: object) -> list[str]:
    if value is None:
        return []
    if isinstance(value, list):
        return [str(v) for v in value]
    return [str(value)]


def _normalize_host(value: str) -> str:
    host = value.lower().strip()
    if "://" in host:
        match = _URL_HOST.search(host)
        if match:
            host = match.group(1)
    return host.split("/", 1)[0]


def _is_allowed_deploy_cli(finding: Finding, config: GuardConfig) -> bool:
    if finding.rule_id != "docker.deploy-cli":
        return False
    evidence = (finding.evidence or "").lower()
    return any(cli in evidence for cli in config.allowed_deploy_clis)


def _is_allowed_domain_finding(finding: Finding, config: GuardConfig) -> bool:
    if not config.allowed_domains or not finding.evidence:
        return False
    hosts = {_normalize_host(match.group(1)) for match in _URL_HOST.finditer(finding.evidence)}
    return bool(hosts & config.allowed_domains)


def _is_ignored_path(finding: Finding, config: GuardConfig) -> bool:
    if not finding.path:
        return False
    normalized = finding.path.replace(os.sep, "/")
    return any(fnmatch.fnmatch(normalized, pattern) for pattern in config.ignored_paths)
