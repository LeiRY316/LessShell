# Security Policy

Less Shell 处理敏感真值与脱敏边界，安全问题请**不要**开公开 issue、PR 或讨论帖。

## 报告渠道

请通过 GitHub 私密漏洞报告提交：

https://github.com/LeiRY316/LessShell/security/advisories/new

（仓库 Security 页 → Report a vulnerability；仅仓库维护者可见。）

## 请提供

- 受影响的版本 / 提交（如 `v0.2.0`、commit hash）与运行形态（CLI / gateway / MCP / 本地 M）；
- 复现步骤或最小样例，以及实际影响（如真值泄漏、符号解析越权、审计绕过）；
- 如方便，附修复建议。

## 范围说明

- 支持范围：Linux + DSH 运行时；macOS / Windows 尚未作为正式支持目标。
- 模型权重（mDeBERTa-v3-base 微调）来自 GitHub Releases，请一并注明版本与 SHA-256。

收到报告后维护者会在私有 advisory 里确认与跟进，并在修复发布后再公开致谢（如报告者同意）。
