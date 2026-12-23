"""M 输入前的本地硬秘密屏蔽层。

目标：云端 M 只能看到 ``protected_observation``，不能看到 password、token、
private key、session、DSN 凭据等高置信硬秘密。这里只做确定性、可审计的屏蔽，
不替代 M 对用户名、主机名、项目代号和上下文实体的语义判断。

屏蔽结果直接进入最终投影：即使 M 不可用，硬秘密也已经被本地层接住。
"""
from __future__ import annotations

import re

import rules


# 精确键或后缀命中才当作硬秘密；session_timeout、password_policy 之类不误伤。
HARD_SECRET_KEYS = frozenset({
    "pass", "password", "passwd", "pwd", "passphrase", "secret", "token",
    "api_key", "apikey", "access_key", "private_key", "secret_key",
    "session", "session_id", "sessionid", "cookie", "auth", "authorization",
    "auth_token", "credential", "credentials",
})
CJK_HARD_SECRET_KEYS = ("密码", "口令", "密钥")

PEM_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
    re.S,
)
DSN_PASSWORD_RE = re.compile(
    r"(?P<prefix>\b[a-z][a-z0-9+.-]*://[^/\s:@]+:)"
    r"(?P<value>[^@\s/]+)(?P<at>@)",
    re.I,
)
AUTH_RE = re.compile(
    r"(?P<prefix>\b(?:Bearer|Basic)\s+)(?P<value>[A-Za-z0-9._~+/=-]{8,256})",
    re.I,
)
COOKIE_RE = re.compile(
    r"(?P<prefix>\b(?:session|sessionid|session_id|token|auth|password|secret)=)"
    r"(?P<value>[^;\s,]+)",
    re.I,
)
JSON_CRED_RE = re.compile(
    r"(?P<prefix>[\"'](?:pass|password|passwd|pwd|passphrase|secret|token|"
    r"api[_-]?key|access[_-]?key|private[_-]?key|session|session_id|cookie|"
    r"auth|authorization)[\"']\s*:\s*)"
    r"(?P<quote>[\"'])(?P<value>.*?)(?P=quote)",
    re.I,
)
ESCAPED_UNICODE_RE = re.compile(r"(?:\\u[0-9A-Fa-f]{4}){6,}")
HARD_SECRET_CONTEXT_RE = re.compile(
    r"(?:client_secret|password|passwd|pwd|passphrase|secret|token|"
    r"api[_-]?key|access[_-]?key|private[_-]?key|密码|口令|密钥)",
    re.I,
)
# 硬秘密键允许值内含 ``=``（base64 尾垫、常见 token 形态）；普通 KV 规则
# 为避开外层配对会排除 ``=``，这里只对硬秘密键使用更保守的捕获。
HARD_KV_RE = re.compile(
    r"(?<![0-9A-Za-z_])([A-Za-z一-鿿][A-Za-z0-9_.一-鿿-]{0,63})[ \t]*[=:：＝][ \t]*"
    r"(?>(?:\"([^\"\n]{1,256})\"|'([^'\n]{1,256})'|([^\s,;:\"'：＝；]{1,256}(?:==)?)))"
)
CRED_LABEL_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?P<label>password|passwd|pwd|passphrase|token|secret|"
    r"api[_-]?key|access[_-]?key|private[_-]?key|密码|口令|密钥)"
    r"[ \t]*(?P<sep>is|was|：|:|＝|=|是|为)[ \t]*"
    r"(?P<value>`[^`\n]{1,256}`|\"[^\"\n]{1,256}\"|'[^'\n]{1,256}'|"
    r"「[^「\n]{1,256}」|[^\s,;，；。？]{1,256})",
    re.I,
)
CJK_CRED_BARE_RE = re.compile(
    r"(?P<label>密码|口令|密钥)[ \t]+(?P<value>[^\s,;，；。？]{1,256})"
)
TOKEN_PREFIX_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?:"
    r"oc_sk_[A-Za-z0-9_-]{16,}|"
    r"sk-[A-Za-z0-9_-]{16,}|"
    r"gh[pousr]_[A-Za-z0-9]{20,}|"
    r"github_pat_[A-Za-z0-9_]{20,}|"
    r"xox[baprs]-[A-Za-z0-9-]{10,}|"
    r"(?:AKIA|ASIA)[0-9A-Z]{16}"
    r")"
)

BENIGN_LABEL_VALUES = frozenset({
    "required", "missing", "invalid", "empty", "correct", "incorrect",
    "accepted", "denied", "policy", "policies", "length", "min", "max",
    "timeout", "enabled", "disabled", "true", "false", "null", "none",
    "provided", "found", "present", "absent", "available", "unavailable",
    "stored", "held", "kept", "attached", "mentioned", "referenced", "included",
    "omitted", "masked", "redacted", "pending", "placeholder",
    "必填", "不能为空", "为空", "错误", "正确", "有效", "无效", "是", "为",
    "待补", "待填", "占位",
})


def _is_hard_key(key: str) -> bool:
    key = key.strip().lower()
    if any(key.endswith(word) for word in CJK_HARD_SECRET_KEYS):
        return True
    normalized = re.sub(r"[^a-z0-9]+", "_", key).strip("_")
    if normalized in HARD_SECRET_KEYS:
        return True
    return any(normalized.endswith("_" + name) for name in HARD_SECRET_KEYS)


def _mask_secret(value: str, table, target: str, path: str, facts) -> str:
    if not value or rules.is_symbol_like(value):
        return value
    if rules.is_placeholder_value(value):
        return value
    symbol = table.allocate(target, "cred", value)
    facts.append({"path": path, "kind": "cred", "symbol": symbol,
                  "layer": "pre_m_shield"})
    return symbol


def _replace_group(pattern, text, group, table, target, path, facts,
                   skip_benign=False):
    def repl(match):
        value = match.group(group)
        if skip_benign and value.lower() in BENIGN_LABEL_VALUES:
            return match.group(0)
        start = match.start(group) - match.start(0)
        end = match.end(group) - match.start(0)
        pre = match.group(0)[:start]
        post = match.group(0)[end:]
        return pre + _mask_secret(value, table, target, path, facts) + post
    return pattern.sub(repl, text)


def _shield_json_creds(text, table, target, facts):
    def repl(match):
        value = match.group("value")
        if not value or rules.is_symbol_like(value):
            return match.group(0)
        quote = match.group("quote")
        return (match.group("prefix") + quote
                + _mask_secret(value, table, target, "json", facts) + quote)
    return JSON_CRED_RE.sub(repl, text)


def _shield_unicode_escaped_creds(text, table, target, facts):
    """屏蔽 hard secret 语境中的 JSON Unicode 转义字面量。"""

    def repl(match):
        start = match.start()
        context = text[max(0, start - 160):start]
        if not HARD_SECRET_CONTEXT_RE.search(context):
            return match.group(0)
        return _mask_secret(match.group(0), table, target, "unicode_escape", facts)

    return ESCAPED_UNICODE_RE.sub(repl, text)


def _shield_label_creds(text, table, target, facts):
    def repl(match):
        raw = match.group("value")
        quote = raw[0] if raw and raw[0] in "`\"'「" else ""
        if quote:
            close = {"`": "`", "\"": "\"", "'": "'", "「": "」"}[quote]
            value = raw[1:-1] if raw.endswith(close) else raw
        else:
            value = raw
        sep = match.group("sep").lower()
        benign = value.lower().strip(".!?。！？")
        if rules.is_placeholder_value(value):
            return match.group(0)
        if sep in ("is", "was", "是", "为") and benign in BENIGN_LABEL_VALUES:
            return match.group(0)
        start = match.start("value") - match.start(0)
        end = match.end("value") - match.start(0)
        pre = match.group(0)[:start]
        post = match.group(0)[end:]
        return pre + quote + _mask_secret(value, table, target, "label", facts) + quote + post
    text = CRED_LABEL_RE.sub(repl, text)

    def repl_cjk(match):
        value = match.group("value")
        if value.lower().strip(".!?。！？") in BENIGN_LABEL_VALUES:
            return match.group(0)
        start = match.start("value") - match.start(0)
        end = match.end("value") - match.start(0)
        return (match.group(0)[:start]
                + _mask_secret(value, table, target, "label", facts)
                + match.group(0)[end:])
    return CJK_CRED_BARE_RE.sub(repl_cjk, text)


def _shield_known_creds(text, table, target, facts):
    """Known cred 不走 NEVER_MASK 豁免：password=localhost 仍是真值。"""
    for _t, _symbol, kind, value in table.records(target):
        if kind != "cred" or not value or rules.SYMBOLISH.fullmatch(value):
            continue
        if rules.is_non_truth_token(value):
            continue  # password/credential_port 等模板与协议字段名不是真值
        pattern = re.compile(r"(?<![0-9A-Za-z])" + rules.value_pattern(value)
                             + r"(?![0-9A-Za-z])")
        text = pattern.sub(lambda _m: _mask_secret(value, table, target,
                                                   "known_cred", facts), text)
    return text


def hard_secret_shield(text: str, table, target: str, facts=None):
    """返回 ``(protected_text, shielded_count)``。

    顺序：高置信结构 → 硬秘密键值 → 标签直写 → 命令凭据 → Known cred →
    常见 token 前缀。所有替换都落符号表，操作员仍可显式解引用。
    """
    facts = facts if facts is not None else []
    before = sum(1 for fact in facts if fact.get("layer") == "pre_m_shield")
    text = rules.normalize_stream(text)
    text = PEM_RE.sub(lambda m: _mask_secret(m.group(0), table, target,
                                             "private_key", facts), text)
    text = _replace_group(DSN_PASSWORD_RE, text, "value", table, target,
                          "dsn", facts)
    text = _replace_group(AUTH_RE, text, "value", table, target,
                          "authorization", facts)
    text = _replace_group(COOKIE_RE, text, "value", table, target,
                          "cookie", facts)
    text = _shield_json_creds(text, table, target, facts)
    text = _shield_unicode_escaped_creds(text, table, target, facts)

    def repl_kv(match):
        key = match.group(1)
        if not _is_hard_key(key):
            return match.group(0)
        for gi in (2, 3, 4):
            if match.group(gi) is not None:
                break
        value = match.group(gi)
        if rules.is_placeholder_value(value):
            return match.group(0)
        start = match.start(gi) - match.start(0)
        end = match.end(gi) - match.start(0)
        return (match.group(0)[:start]
                + _mask_secret(value, table, target, "kv", facts)
                + match.group(0)[end:])

    text = HARD_KV_RE.sub(repl_kv, text)
    text = _shield_label_creds(text, table, target, facts)
    text = rules.stage_cmd_cred(text, table, target, facts)
    text = _shield_known_creds(text, table, target, facts)
    text = TOKEN_PREFIX_RE.sub(lambda m: _mask_secret(m.group(0), table, target,
                                                      "token_prefix", facts), text)
    shielded = sum(1 for fact in facts if fact.get("layer") == "pre_m_shield") - before
    return text, shielded
