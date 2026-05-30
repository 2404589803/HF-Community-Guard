# HF Community Guard

[i18n-Index](README.md) | [Root README](../../README.md) | [English](../README.en.md) | [简体中文](../README.zh-CN.md)

HF Community Guard ist eine Community-Firewall gegen bösartige PRs und missbräuchliche Organisationszuordnung in der Hugging Face Community.

Das Tool hilft Maintainerinnen und Maintainern, eingehende Beiträge vor dem normalen Review zu prüfen. Es liefert erklärbare Evidenz und beratende Entscheidungen: `allow`, `warn`, `quarantine`, `block`.

## Schnellstart

```bash
python -m pip install -e ".[dev]"
hf-guard check-pr incoming.patch
hf-guard git-diff --base HEAD --fail-on quarantine
```

## Erkennung

- Verdächtige Änderungen an Abhängigkeiten
- Riskante `Dockerfile`-Muster wie `curl | bash`
- `eval`, `exec`, subprocess, Secret-Zugriff und Netzwerkaufrufe in Python
- Shell-Skripte, die entfernte Inhalte ausführen oder Secrets exfiltrieren
- Falsche offizielle Organisationszuordnung

## Governance-Grenzen

Das Tool meldet keine Nutzer automatisch, stellt keine Beitragenden bloß und ersetzt nicht die Entscheidung der Maintainer. `block` bedeutet: die automatisierte Route sollte für menschliche Prüfung angehalten werden.

## Vollständige Dokumentation

- [English full documentation](../README.en.md)
- [简体中文完整文档](../README.zh-CN.md)
