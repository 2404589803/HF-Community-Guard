---
title: HF Community Guard
emoji: 🛡️
colorFrom: blue
colorTo: yellow
sdk: gradio
app_file: app.py
pinned: false
license: apache-2.0
---

# HF Community Guard

<p align="center">
  <img src="assets/hf-community-guard-icon.png" alt="HF Community Guard icon" width="220">
</p>

A community firewall for malicious PRs and abusive organization association in
the Hugging Face community.

HF Community Guard is a local-first CLI that helps maintainers triage incoming
contributions before they enter normal review. It focuses on high-signal,
explainable evidence and produces advisory `allow / warn / quarantine / block`
decisions.

## Languages

- [English documentation](docs/README.en.md)
- [简体中文文档](docs/README.zh-CN.md)
- [繁體中文文檔](docs/i18n/README.zh-TW.md)
- [All languages / i18n index](docs/i18n/README.md)
- [Español](docs/i18n/README.es.md)
- [Français](docs/i18n/README.fr.md)
- [Deutsch](docs/i18n/README.de.md)
- [日本語](docs/i18n/README.ja.md)
- [한국어](docs/i18n/README.ko.md)
- [Português](docs/i18n/README.pt-BR.md)
- [Русский](docs/i18n/README.ru.md)
- [العربية](docs/i18n/README.ar.md)
- [हिन्दी](docs/i18n/README.hi.md)

## Quick Start

```bash
python -m pip install -e ".[dev]"
hf-guard check-pr incoming.patch
hf-guard git-diff --base HEAD --fail-on quarantine
hf-guard gate https://huggingface.co/spaces/huggingface/InferenceSupport/discussions/10045
```

## Documentation Map

- [All languages / i18n index](docs/i18n/README.md)
- [Real-world rollout guide](docs/REALWORLD.md)
- [Usage and configuration](docs/README.en.md#usage)
- [Governance boundaries](docs/README.en.md#governance-boundaries)
- [中文：使用方式](docs/README.zh-CN.md#使用方式)
- [中文：治理边界](docs/README.zh-CN.md#治理边界)

## Status

This project is in early professional-preview stage. It is ready for
report-only trials and advisory CI gates, but every decision remains human
reviewable.
