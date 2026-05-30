# HF Community Guard

[Root README](../README.md) | [简体中文](README.zh-CN.md) | [繁體中文](i18n/README.zh-TW.md) | [All languages](i18n/README.md)

<p align="center">
  <img src="../assets/hf-community-guard-icon.png" alt="HF Community Guard icon" width="220">
</p>

A community firewall for malicious PRs and abusive organization association in
the Hugging Face community.

HF Community Guard is a local CLI that helps maintainers triage incoming
contributions before they enter normal review. It focuses on high-signal,
explainable evidence:

- suspicious dependency changes in `requirements.txt`, `pyproject.toml`, and
  `package.json`
- risky Dockerfile patterns such as `curl | bash`
- Python dynamic execution, shell execution, secret access, and hidden network
  calls
- shell scripts that may execute remote content or exfiltrate secrets
- abusive organization association claims in README/card metadata

It does **not** report users, expose contributors, or replace maintainer
judgement. Every decision is advisory and should be reviewable by a human.

## Install for Development

```bash
python -m pip install -e ".[dev]"
```

## Usage

Scan a patch or diff:

```bash
hf-guard check-pr incoming.patch
```

Scan the current local git diff:

```bash
hf-guard git-diff --base HEAD --fail-on quarantine
```

Scan a local repository directory:

```bash
hf-guard gate ./some-space --format markdown
```

Scan a public Hugging Face repo or discussion URL. Discussion URLs are expanded
to the parent repository and the visible discussion page:

```bash
hf-guard gate https://huggingface.co/spaces/huggingface/InferenceSupport/discussions/10045
```

Check organization-association abuse:

```bash
hf-guard check-org-association ./some-space --org huggingface
```

Use in CI:

```bash
hf-guard git-diff --base origin/main --format sarif --output hf-community-guard.sarif --fail-on quarantine
```

The repository includes a ready-to-adapt workflow at
[`../.github/workflows/hf-community-guard.yml`](../.github/workflows/hf-community-guard.yml).

## Configuration

Create [`.hf-guard.yaml`](../.hf-guard.yaml) in your repository:

```yaml
fail_on: quarantine

allowed_deploy_clis:
  - wrangler

allowed_domains:
  - huggingface.co
  - hf.co
  - api.groq.com

trusted_orgs:
  - huggingface
  - bigscience

ignored_paths:
  - tests/**

ignore_rules:
  # - docker.deploy-cli

severity_overrides:
  docker.deploy-cli: low
```

Supported policy controls:

- `fail_on`: default CI failure threshold: `warn`, `quarantine`, or `block`
- `allowed_deploy_clis`: suppress expected deployment CLIs such as `wrangler`
- `allowed_domains`: reduce severity for expected outbound service domains
- `trusted_orgs`: organization names your project may legitimately reference
- `ignored_paths`: glob patterns excluded from findings, useful for tests/fixtures
- `ignore_rules`: explicit rule IDs to hide for this project
- `severity_overrides`: per-rule severity tuning

## Decisions

- `allow`: no MVP rule matched
- `warn`: low or moderate evidence; maintainer should skim
- `quarantine`: do not route through normal automated review; human attention needed
- `block`: advisory security stop; human security review required before proceeding

`block` never means "this contributor is malicious." It means the automated path
should not proceed without a maintainer reviewing the evidence.

## Governance Boundaries

- This is not an official Hugging Face moderation system.
- The tool never auto-reports, doxxes, tracks, or attacks anyone.
- Rules must produce evidence, not accusations.
- False positives are expected; maintainers remain the final decision makers.
- Organization association checks should be used to prevent user confusion, not
  to suppress legitimate attribution, compatibility notes, or research citations.

## Current Scope

The tool is intentionally local-first. It does not require `HF_TOKEN`, network
access, or Hugging Face API permissions. That keeps installation simple and
keeps the trust boundary clear.

## Professional Operating Model

Recommended rollout:

1. Run in report-only mode on a few PRs: `--format markdown`.
2. Add [`.hf-guard.yaml`](../.hf-guard.yaml) for known deploy tools and allowed domains.
3. Enable CI with `--fail-on block`.
4. After tuning false positives, move to `--fail-on quarantine`.

Avoid using `--fail-on warn` in public repos until the policy is mature; it can
block normal contributions too aggressively.

## More

- [Root README](../README.md)
- [简体中文文档](README.zh-CN.md)
- [Real-world rollout guide](REALWORLD.md)
