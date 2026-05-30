"""Command line interface for HF Community Guard."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .config import load_config
from .gate import run_org_gate, run_pr_gate
from .reports import render_json, render_markdown, render_sarif
from .sources import load_from_git_diff, load_target


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if args.command == "git-diff":
            changes = load_from_git_diff(args.base)
            target = f"git diff {args.base}"
        else:
            changes = load_target(args.target)
            target = args.target
    except (OSError, RuntimeError) as exc:
        print(f"hf-guard: {exc}", file=sys.stderr)
        return 2

    config = load_config(args.config, target if args.command != "git-diff" else None)
    fail_on = args.fail_on or config.fail_on

    if args.command == "check-org-association":
        result = run_org_gate(changes, target=target, org=args.org, config=config)
    else:
        result = run_pr_gate(
            changes,
            target=target,
            org=getattr(args, "org", None),
            config=config,
        )

    output = _render(result, args.format)

    if args.output:
        Path(args.output).write_text(output, encoding="utf-8")
    else:
        print(output)

    if fail_on and _should_fail(result.decision.value, fail_on):
        return 1
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="hf-guard",
        description=(
            "Advisory community firewall for malicious PRs and abusive "
            "organization association in the Hugging Face community."
        ),
    )
    sub = parser.add_subparsers(dest="command", required=True)

    _add_scan_command(
        sub.add_parser(
            "check-pr",
            help="Scan a local repo, file, or patch/diff as an incoming contribution.",
        )
    )
    _add_scan_command(
        sub.add_parser(
            "gate",
            help="Run all MVP gate checks and emit allow/warn/quarantine/block.",
        )
    )
    _add_scan_command(
        sub.add_parser(
            "make-maintainer-note",
            help="Generate a Markdown maintainer review note for a target.",
        )
    )
    git_diff = sub.add_parser(
        "git-diff",
        help="Scan local `git diff` output, useful for CI and pre-push checks.",
    )
    _add_git_diff_args(git_diff)

    org = sub.add_parser(
        "check-org-association",
        help="Scan README/card metadata for abusive organization association.",
    )
    _add_common_args(org)
    org.add_argument(
        "--org",
        default=None,
        help="Organization name to pay special attention to, e.g. huggingface.",
    )
    return parser


def _add_scan_command(parser: argparse.ArgumentParser) -> None:
    _add_common_args(parser)
    parser.add_argument(
        "--org",
        default=None,
        help="Optional organization name for association checks.",
    )


def _add_common_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "target",
        help="Path to a repo directory, single file, .patch, or .diff.",
    )
    parser.add_argument(
        "--format",
        choices=("markdown", "json", "sarif"),
        default="markdown",
        help="Output format.",
    )
    parser.add_argument(
        "--output",
        default=None,
        help="Write report to a file instead of stdout.",
    )
    parser.add_argument(
        "--fail-on",
        choices=("warn", "quarantine", "block"),
        default=None,
        help="Return exit code 1 when decision is at least this severe.",
    )
    parser.add_argument(
        "--config",
        default=None,
        help="Path to .hf-guard.yaml. Defaults to nearest config discovery.",
    )


def _add_git_diff_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--base",
        default="HEAD",
        help="Base ref for `git diff --unified=0 BASE`.",
    )
    parser.add_argument(
        "--org",
        default=None,
        help="Optional organization name for association checks.",
    )
    parser.add_argument(
        "--format",
        choices=("markdown", "json", "sarif"),
        default="markdown",
        help="Output format.",
    )
    parser.add_argument(
        "--output",
        default=None,
        help="Write report to a file instead of stdout.",
    )
    parser.add_argument(
        "--fail-on",
        choices=("warn", "quarantine", "block"),
        default=None,
        help="Return exit code 1 when decision is at least this severe.",
    )
    parser.add_argument(
        "--config",
        default=None,
        help="Path to .hf-guard.yaml. Defaults to nearest config discovery.",
    )


def _should_fail(decision: str, threshold: str) -> bool:
    order = {"allow": 0, "warn": 1, "quarantine": 2, "block": 3}
    return order[decision] >= order[threshold]


def _render(result, fmt: str) -> str:
    if fmt == "json":
        return render_json(result)
    if fmt == "sarif":
        return render_sarif(result)
    return render_markdown(result)


if __name__ == "__main__":
    raise SystemExit(main())
