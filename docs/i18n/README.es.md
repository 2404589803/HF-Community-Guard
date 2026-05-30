# HF Community Guard

[Índice i18n](README.md) | [README raíz](../../README.md) | [English](../README.en.md) | [简体中文](../README.zh-CN.md)

HF Community Guard es un firewall comunitario para PR maliciosos y abuso de asociación con organizaciones en la comunidad de Hugging Face.

Ayuda a mantenedores a revisar contribuciones antes de que entren al flujo normal de review. Produce evidencia explicable y decisiones consultivas: `allow`, `warn`, `quarantine`, `block`.

## Inicio Rápido

```bash
python -m pip install -e ".[dev]"
hf-guard check-pr incoming.patch
hf-guard git-diff --base HEAD --fail-on quarantine
```

## Qué Detecta

- Cambios sospechosos en dependencias
- Patrones de riesgo en `Dockerfile`, como `curl | bash`
- `eval`, `exec`, subprocess, acceso a secretos y llamadas de red en Python
- Scripts shell que ejecutan contenido remoto o filtran secretos
- Reclamos falsos de asociación oficial con organizaciones

## Límites de Gobernanza

La herramienta no reporta usuarios, no expone contribuidores y no reemplaza el juicio de mantenedores. `block` significa que la ruta automatizada debe detenerse para revisión humana, no que una persona sea maliciosa.

## Más Documentación

- [English full documentation](../README.en.md)
- [简体中文完整文档](../README.zh-CN.md)
