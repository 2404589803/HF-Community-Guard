# HF Community Guard

[i18n index](README.md) | [Root README](../../README.md) | [English](../README.en.md) | [简体中文](../README.zh-CN.md)

HF Community Guard は、Hugging Face コミュニティにおける悪意ある PR と組織関連付けの悪用を防ぐためのコミュニティ向けファイアウォールです。

メンテナーが通常のレビューに入る前に貢献を確認できるよう、説明可能な証拠と `allow`、`warn`、`quarantine`、`block` の助言的な判定を出します。

## クイックスタート

```bash
python -m pip install -e ".[dev]"
hf-guard check-pr incoming.patch
hf-guard git-diff --base HEAD --fail-on quarantine
```

## 検出対象

- 依存関係の不審な変更
- `curl | bash` などの危険な `Dockerfile` パターン
- Python の `eval`、`exec`、subprocess、secret アクセス、ネットワーク呼び出し
- リモートコンテンツ実行や secret 漏えいの可能性がある shell スクリプト
- 組織の公式関係を誤認させる記述

## ガバナンス境界

このツールはユーザーを自動通報せず、貢献者を晒さず、メンテナーの判断を置き換えません。`block` は「自動処理を止めて人間が確認するべき」という意味です。

## 詳細ドキュメント

- [English full documentation](../README.en.md)
- [简体中文完整文档](../README.zh-CN.md)
