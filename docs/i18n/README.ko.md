# HF Community Guard

[i18n index](README.md) | [Root README](../../README.md) | [English](../README.en.md) | [简体中文](../README.zh-CN.md)

HF Community Guard는 Hugging Face 커뮤니티에서 악성 PR과 조직 연관성 남용을 막기 위한 커뮤니티 방화벽입니다.

유지관리자가 일반 리뷰 전에 기여를 점검할 수 있도록 설명 가능한 증거와 `allow`, `warn`, `quarantine`, `block` 권고 결정을 제공합니다.

## 빠른 시작

```bash
python -m pip install -e ".[dev]"
hf-guard check-pr incoming.patch
hf-guard git-diff --base HEAD --fail-on quarantine
```

## 탐지 항목

- 의심스러운 의존성 변경
- `curl | bash` 같은 위험한 `Dockerfile` 패턴
- Python의 `eval`, `exec`, subprocess, secret 접근, 네트워크 호출
- 원격 콘텐츠 실행 또는 secret 유출 가능성이 있는 shell script
- 조직의 공식 승인처럼 보이게 하는 허위 연관성 주장

## 거버넌스 경계

이 도구는 사용자를 자동 신고하지 않고, 기여자를 노출하지 않으며, 유지관리자의 판단을 대체하지 않습니다. `block`은 자동 경로를 멈추고 사람이 증거를 검토해야 한다는 뜻입니다.

## 전체 문서

- [English full documentation](../README.en.md)
- [简体中文完整文档](../README.zh-CN.md)
