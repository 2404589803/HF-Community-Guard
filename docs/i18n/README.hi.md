# HF Community Guard

[i18n index](README.md) | [Root README](../../README.md) | [English](../README.en.md) | [简体中文](../README.zh-CN.md)

HF Community Guard Hugging Face community में malicious PRs और organization association abuse से बचाने वाला community firewall है।

यह maintainers को normal review से पहले incoming contributions की जांच करने में मदद करता है। यह explainable evidence और advisory decisions देता है: `allow`, `warn`, `quarantine`, `block`.

## Quick Start

```bash
python -m pip install -e ".[dev]"
hf-guard check-pr incoming.patch
hf-guard git-diff --base HEAD --fail-on quarantine
```

## क्या Detect करता है

- Dependencies में suspicious changes
- `Dockerfile` में risky patterns, जैसे `curl | bash`
- Python में `eval`, `exec`, subprocess, secret access, network calls
- Shell scripts जो remote content execute कर सकते हैं या secrets leak कर सकते हैं
- Organization के साथ झूठे official association claims

## Governance Boundaries

यह tool users को automatically report नहीं करता, contributors को expose नहीं करता, और maintainer judgement को replace नहीं करता। `block` का मतलब है कि automated path रुकना चाहिए ताकि human review हो सके।

## Full Documentation

- [English full documentation](../README.en.md)
- [简体中文完整文档](../README.zh-CN.md)
