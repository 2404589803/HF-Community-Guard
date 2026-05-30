# Real-World Rollout Guide

[Root README](../README.md) | [English docs](README.en.md) | [简体中文](README.zh-CN.md) | [All languages](i18n/README.md)

This guide describes how to use HF Community Guard in a real repository without
over-blocking legitimate contributors.

## Recommended Rollout

1. **Report-only trial**

   ```bash
   hf-guard git-diff --base origin/main --format markdown
   ```

   Run this on several PRs and collect false positives before failing CI.

2. **Block only critical findings**

   ```bash
   hf-guard git-diff --base origin/main --fail-on block
   ```

   This catches strong signals such as typosquat dependencies, remote shell
   execution, and possible secret exfiltration.

3. **Tune `.hf-guard.yaml`**

   Add expected deploy CLIs, allowed service domains, ignored test fixtures, and
   project-specific severity overrides.

4. **Move to quarantine gate**

   ```bash
   hf-guard git-diff --base origin/main --fail-on quarantine
   ```

   Use this only after maintainers are comfortable with the false positive rate.

## Practical Defaults

Use this starting policy:

```yaml
fail_on: block

allowed_deploy_clis:
  - wrangler

allowed_domains:
  - huggingface.co
  - hf.co

ignored_paths:
  - tests/**
  - fixtures/**
```

## What Counts as a Real Stop

Treat these as strong CI stops:

- new dependency that looks like a typosquat of a popular AI/ML package
- `curl` or `wget` piped into a shell
- shell script sending token-like environment variables over the network
- remote Python content passed to `eval` or `exec`
- npm `preinstall`, `install`, or `postinstall` scripts added without explanation

## What Should Stay Advisory

These are signals for maintainer attention, not automatic rejection:

- legitimate deploy tools such as `wrangler`
- fixed `subprocess.run([...])` calls without `shell=True`
- documented outbound API calls
- organization names used for attribution or compatibility notes

## Maintainer Response Template

```markdown
HF Community Guard flagged this PR for human review.

This is not an accusation. The tool only found evidence that needs maintainer
attention before automated review continues.

Please clarify:

- why the flagged dependency or command is needed
- whether the network destination is expected
- whether secrets can be exposed
- whether any organization association is authorized
```

## Current Maturity

HF Community Guard is ready for:

- local review assistance
- report-only PR checks
- CI gates with `--fail-on block`
- SARIF upload for security dashboards

Use `--fail-on quarantine` after local tuning. Avoid `--fail-on warn` in public
repositories unless your policy is mature.
