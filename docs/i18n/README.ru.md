# HF Community Guard

[i18n index](README.md) | [Root README](../../README.md) | [English](../README.en.md) | [简体中文](../README.zh-CN.md)

HF Community Guard — это community firewall для защиты от вредоносных PR и злоупотребления связью с организациями в сообществе Hugging Face.

Инструмент помогает мейнтейнерам проверять входящие изменения до обычного review. Он выдает объяснимые сигналы и рекомендательные решения: `allow`, `warn`, `quarantine`, `block`.

## Быстрый Старт

```bash
python -m pip install -e ".[dev]"
hf-guard check-pr incoming.patch
hf-guard git-diff --base HEAD --fail-on quarantine
```

## Что Проверяется

- Подозрительные изменения зависимостей
- Рискованные шаблоны в `Dockerfile`, например `curl | bash`
- `eval`, `exec`, subprocess, доступ к secret и сетевые вызовы в Python
- Shell-скрипты, которые выполняют удаленный код или могут утекать secrets
- Ложные заявления об официальной связи с организациями

## Границы Управления

Инструмент не отправляет автоматические жалобы, не раскрывает участников и не заменяет решение мейнтейнера. `block` означает, что автоматический путь нужно остановить до человеческой проверки.

## Полная Документация

- [English full documentation](../README.en.md)
- [简体中文完整文档](../README.zh-CN.md)
