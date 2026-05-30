# HF Community Guard

[Index i18n](README.md) | [README racine](../../README.md) | [English](../README.en.md) | [简体中文](../README.zh-CN.md)

HF Community Guard est un pare-feu communautaire contre les PR malveillantes et les abus d'association avec des organisations dans la communauté Hugging Face.

Il aide les mainteneurs à trier les contributions avant leur revue normale. Il produit des preuves explicables et des décisions consultatives : `allow`, `warn`, `quarantine`, `block`.

## Démarrage Rapide

```bash
python -m pip install -e ".[dev]"
hf-guard check-pr incoming.patch
hf-guard git-diff --base HEAD --fail-on quarantine
```

## Ce Qui Est Détecté

- Changements suspects de dépendances
- Motifs risqués dans `Dockerfile`, comme `curl | bash`
- `eval`, `exec`, subprocess, accès aux secrets et appels réseau en Python
- Scripts shell qui exécutent du contenu distant ou exfiltrent des secrets
- Fausses revendications d'association officielle avec une organisation

## Limites de Gouvernance

L'outil ne signale pas automatiquement les utilisateurs, n'expose pas les contributeurs et ne remplace pas le jugement des mainteneurs. `block` signifie qu'une revue humaine est requise avant de continuer.

## Documentation Complète

- [English full documentation](../README.en.md)
- [简体中文完整文档](../README.zh-CN.md)
