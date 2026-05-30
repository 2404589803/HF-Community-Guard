# HF Community Guard

[i18n 索引](README.md) | [根 README](../../README.md) | [English](../README.en.md) | [简体中文](../README.zh-CN.md)

<p align="center">
  <img src="../../assets/hf-community-guard-icon.png" alt="HF Community Guard 圖示" width="220">
</p>

HF Community Guard 是一個面向 Hugging Face 社群的貢獻入口防火牆，用來協助維護者攔截惡意 PR、低品質自動化貢獻，以及濫用組織關聯標記的內容。

它是一個本地優先的 CLI 工具，會在貢獻進入正常 review 前提供可解釋證據，並輸出建議性的 `allow`、`warn`、`quarantine`、`block` 決策。

## 快速開始

```bash
python -m pip install -e ".[dev]"
hf-guard check-pr incoming.patch
hf-guard git-diff --base HEAD --fail-on quarantine
```

## 偵測內容

- `requirements.txt`、`pyproject.toml`、`package.json` 中的可疑依賴變更
- `Dockerfile` 中的 `curl | bash` 等高風險建置行為
- Python 裡的 `eval`、`exec`、subprocess、secret 存取和網路呼叫
- 可能執行遠端內容或外洩 secrets 的 shell scripts
- README/card metadata 中濫用組織名稱、官方背書、badge、owner/partner 欄位的行為

## 治理邊界

這個工具不會自動檢舉使用者、不會曝光貢獻者，也不會取代維護者判斷。`block` 不代表「貢獻者是惡意的」，只表示自動化流程應先暫停，由人類維護者檢視證據。

## 完整文檔

- [English full documentation](../README.en.md)
- [简体中文完整文档](../README.zh-CN.md)
- [全部語言](README.md)
