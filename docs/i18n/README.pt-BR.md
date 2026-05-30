# HF Community Guard

[Índice i18n](README.md) | [README raiz](../../README.md) | [English](../README.en.md) | [简体中文](../README.zh-CN.md)

HF Community Guard é um firewall comunitário contra PRs maliciosos e abuso de associação com organizações na comunidade Hugging Face.

Ele ajuda mantenedores a revisar contribuições antes do fluxo normal de review. O resultado é evidência explicável e decisões consultivas: `allow`, `warn`, `quarantine`, `block`.

## Início Rápido

```bash
python -m pip install -e ".[dev]"
hf-guard check-pr incoming.patch
hf-guard git-diff --base HEAD --fail-on quarantine
```

## O Que Detecta

- Mudanças suspeitas em dependências
- Padrões arriscados em `Dockerfile`, como `curl | bash`
- `eval`, `exec`, subprocess, acesso a secrets e chamadas de rede em Python
- Scripts shell que executam conteúdo remoto ou podem exfiltrar secrets
- Falsas alegações de associação oficial com organizações

## Limites de Governança

A ferramenta não denuncia usuários automaticamente, não expõe contribuidores e não substitui o julgamento dos mantenedores. `block` significa que o caminho automatizado deve parar para revisão humana.

## Documentação Completa

- [English full documentation](../README.en.md)
- [简体中文完整文档](../README.zh-CN.md)
