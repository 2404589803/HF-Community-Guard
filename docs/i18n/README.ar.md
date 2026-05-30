# HF Community Guard

[فهرس i18n](README.md) | [README الرئيسي](../../README.md) | [English](../README.en.md) | [简体中文](../README.zh-CN.md)

HF Community Guard هو جدار حماية مجتمعي ضد طلبات PR الخبيثة وإساءة استخدام الارتباط بالمنظمات في مراكز الذكاء الاصطناعي المفتوحة.

يساعد الأداة المشرفين على فحص المساهمات قبل دخولها إلى المراجعة العادية. وتنتج أدلة قابلة للتفسير وقرارات إرشادية: `allow` و `warn` و `quarantine` و `block`.

## البدء السريع

```bash
python -m pip install -e ".[dev]"
hf-guard check-pr incoming.patch
hf-guard git-diff --base HEAD --fail-on quarantine
```

## ما الذي يتم اكتشافه

- تغييرات مشبوهة في الاعتماديات
- أنماط خطرة في `Dockerfile` مثل `curl | bash`
- استخدام `eval` و `exec` و subprocess والوصول إلى secrets واستدعاءات الشبكة في Python
- سكربتات shell قد تنفذ محتوى بعيدا أو تسرب secrets
- ادعاءات مضللة بوجود ارتباط رسمي مع منظمة

## حدود الحوكمة

الأداة لا تبلغ عن المستخدمين تلقائيا، ولا تكشف المساهمين، ولا تستبدل حكم المشرفين. `block` يعني إيقاف المسار الآلي إلى أن يراجع إنسان الأدلة.

## الوثائق الكاملة

- [English full documentation](../README.en.md)
- [简体中文完整文档](../README.zh-CN.md)
