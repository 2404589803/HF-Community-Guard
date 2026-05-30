# HF Community Guard

[根 README](../README.md) | [English](README.en.md) | [繁體中文](i18n/README.zh-TW.md) | [全部语言](i18n/README.md)

<p align="center">
  <img src="../assets/hf-community-guard-icon.png" alt="HF Community Guard 图标" width="220">
</p>

HF Community Guard 是一个面向 Hugging Face 社区的贡献入口防火墙，用来帮助维护者拦截恶意 PR、低质量自动化贡献，以及滥用组织关联标记的内容。

它是一个本地优先的 CLI 工具，会在贡献进入正常 review 前给出可解释证据，并输出建议性的 `allow / warn / quarantine / block` 决策。

它重点关注：

- `requirements.txt`、`pyproject.toml`、`package.json` 中可疑依赖变更
- `Dockerfile` 中的 `curl | bash` 等高风险构建行为
- Python 里的动态执行、shell 执行、secret 访问和隐藏网络请求
- shell 脚本中的远程执行、secret 外传、持久化行为
- README/card metadata 中滥用组织名、官方背书、badge、owner/partner 字段的行为

它**不会**自动举报用户、曝光贡献者，也不会替代维护者判断。所有结论都只是建议，最终决策权属于人类维护者。

## 开发安装

```bash
python -m pip install -e ".[dev]"
```

## 使用方式

扫描 patch 或 diff：

```bash
hf-guard check-pr incoming.patch
```

扫描当前本地 git diff：

```bash
hf-guard git-diff --base HEAD --fail-on quarantine
```

扫描本地仓库目录：

```bash
hf-guard gate ./some-space --format markdown
```

扫描公开 Hugging Face 仓库或 discussion 链接。discussion 链接会自动展开到父仓库，并同时扫描可见 discussion 页面：

```bash
hf-guard gate https://huggingface.co/spaces/huggingface/InferenceSupport/discussions/10045
```

检查组织关联滥用：

```bash
hf-guard check-org-association ./some-space --org huggingface
```

在 CI 中使用：

```bash
hf-guard git-diff --base origin/main --format sarif --output hf-community-guard.sarif --fail-on quarantine
```

仓库里已经提供可改造的 GitHub Actions 示例：
[`../.github/workflows/hf-community-guard.yml`](../.github/workflows/hf-community-guard.yml)。

## 配置文件

在仓库中创建 [`.hf-guard.yaml`](../.hf-guard.yaml)：

```yaml
fail_on: quarantine

allowed_deploy_clis:
  - wrangler

allowed_domains:
  - huggingface.co
  - hf.co
  - api.groq.com

trusted_orgs:
  - huggingface
  - bigscience

ignored_paths:
  - tests/**

ignore_rules:
  # - docker.deploy-cli

severity_overrides:
  docker.deploy-cli: low
```

支持的策略项：

- `fail_on`：CI 默认失败阈值，可选 `warn`、`quarantine`、`block`
- `allowed_deploy_clis`：允许的部署 CLI，例如 `wrangler`
- `allowed_domains`：允许的外部服务域名，用来降低误报
- `trusted_orgs`：项目可以合法引用的组织名
- `ignored_paths`：忽略的路径 glob，例如测试和 fixtures
- `ignore_rules`：明确忽略的规则 ID
- `severity_overrides`：按规则调整严重度

## 决策等级

- `allow`：当前规则没有匹配到风险
- `warn`：有低到中等信号，维护者应快速浏览
- `quarantine`：不建议进入正常自动化 review，需要人工关注
- `block`：建议性的安全停止，需要人工安全复核后再继续

`block` 不代表“贡献者是恶意的”。它只表示自动化路径不应该继续，维护者需要先看证据。

## 治理边界

- 这不是 Hugging Face 官方审核系统。
- 工具不会自动举报、曝光、追踪或攻击任何用户。
- 规则必须输出证据，而不是给人贴标签。
- 误报是正常现象，最终判断属于维护者。
- 组织关联检查用于减少用户混淆，不应用来压制合法致谢、兼容性说明或研究引用。

## 当前范围

工具刻意保持本地优先。它不需要 `HF_TOKEN`、网络访问或 Hugging Face API 权限，因此安装简单，信任边界清晰。

## 专业使用建议

推荐上线节奏：

1. 先在 report-only 模式跑几个 PR：`--format markdown`
2. 配置 [`.hf-guard.yaml`](../.hf-guard.yaml)，加入已知部署工具和允许域名
3. CI 先用 `--fail-on block`
4. 调整误报后再升级到 `--fail-on quarantine`

不建议一开始就在公开仓库使用 `--fail-on warn`，这可能过度阻塞正常贡献。

## 更多

- [根 README](../README.md)
- [English documentation](README.en.md)
- [实战上线指南](REALWORLD.md)
