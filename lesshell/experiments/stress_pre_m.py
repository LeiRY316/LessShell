#!/usr/bin/env python3
"""P1 · pre_m_shield 覆盖压力测试。

不调用真实模型：RecordingM 记录 propose 输入，逐 case 验证硬秘密没有进入 M，
且最终投影同样不含真值。良性样本单独统计过掩。退出码非 0 表示边界失守。
"""
from __future__ import annotations

import base64
import json
import os
import random
import string
import sys
import urllib.parse

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

import m_backend  # noqa: E402
import pipeline  # noqa: E402
import pre_m  # noqa: E402
import sym  # noqa: E402


class RecordingM(m_backend.MBackend):
    def __init__(self):
        self.observation = ""

    def propose(self, raw):
        self.observation = raw
        return ([], [])

    def admit(self, values):
        return []


def secret_cases():
    cases = []

    def add(category, raw, *needles):
        cases.append((category, raw, list(needles)))

    keys = [
        "password", "passwd", "pwd", "passphrase", "token", "secret",
        "api_key", "access_key", "private_key", "session", "session_id",
        "cookie", "auth", "client_secret", "refresh_token",
        "密码", "口令", "密钥",
    ]
    separators = ["=", ":", "：", "＝"]
    values = ["X9!secrets", "p@ss word", "秘密123"]
    for key in keys:
        for sep in separators:
            for value in values:
                if any(ch.isspace() for ch in value):
                    raw = f'{key}{sep}"{value}"'
                else:
                    raw = f"{key}{sep}{value}"
                add("kv", raw, value)

    for key in ("password", "token", "secret", "密码", "口令"):
        for value in ("1", "!@#", "Z7$short"):
            add("short", f"{key}={value}", value)
            add("label", f"{key} is {value}" if key.isascii() else f"{key} {value}", value)

    encoded = "S3cr3t-encoded-value"
    for value in (
        base64.b64encode(encoded.encode()).decode(),
        encoded.encode().hex(),
        urllib.parse.quote(encoded, safe=""),
    ):
        add("encoded", "password=" + value, value)
        add("encoded", "token: " + value, value)

    pem = ("-----BEGIN PRIVATE KEY-----\nQUJDREVGR0hJSktMTU5PUA==\n"
           "-----END PRIVATE KEY-----")
    add("pem", pem, "BEGIN PRIVATE KEY", "QUJDREVGR0hJSktMTU5PUA==")
    add("pem-json", json.dumps({"private_key": pem}),
        "BEGIN PRIVATE KEY", "QUJDREVGR0hJSktMTU5PUA==")

    add("dsn", "postgres://demo:dsn-secret@db.internal/app", "dsn-secret")
    add("dsn", "mysql://demo:p@ss-word@db.internal/app", "p@ss-word")
    add("auth", "Authorization: Bearer bearer-secret-123", "bearer-secret-123")
    add("auth", "Authorization: Basic basic-secret-123", "basic-secret-123")
    add("cookie", "Cookie: session=cookie-secret; theme=dark", "cookie-secret")
    add("cookie", "Set-Cookie: session_id=cookie-secret; Path=/", "cookie-secret")
    add("json", json.dumps({"auth": {"password": "json-secret",
                                      "token": "json-token"}}),
        "json-secret", "json-token")
    add("sshpass", "sshpass -p 'ssh-secret' ssh demo@host", "ssh-secret")

    for token in (
        "sk-abcdefghijklmnopqrstuv",
        "oc_sk_abcdefghijklmnopqrstuv",
        "ghp_abcdefghijklmnopqrst",
        "github_pat_abcdefghijklmnopqrst",
        "xoxb-abcdefghij-abcdefghij",
        "AKIAABCDEFGHIJKLMNOP",
        "ASIAABCDEFGHIJKLMNOP",
    ):
        add("token-prefix", "value " + token, token)

    rng = random.Random(20261215)
    alphabet = string.ascii_letters + string.digits + "!@#$%^&*-_=+"
    for i in range(120):
        value = "".join(rng.choice(alphabet) for _ in range(rng.randint(10, 28)))
        key = rng.choice(keys)
        sep = rng.choice(separators)
        raw = f'{key}{sep}"{value}"' if any(ch.isspace() for ch in value) else f"{key}{sep}{value}"
        add("random-kv", raw, value)

    return cases


def benign_cases():
    return [
        "password_policy.min_length=12",
        "password_policy.enabled=true",
        "session_timeout=30",
        "session_count=3",
        "tokenizer=bert",
        "author=alice",
        "cookie_policy=same-site",
        "public token count=3",
        "password is required",
        "password was missing",
        "密码 必填",
        "密码 不能为空",
        "credential_port=18080",
        "credentials_enabled=true",
        "authentication_timeout=5",
        "secretary=alice",
        "token_bucket_capacity=100",
        "api_key_rotation_days=30",
        "private_key_path=/etc/ssh/ssh_host_rsa_key",
        "session_cookie_name=sessionid",
        "The password is correct.",
        "No token was provided.",
        "compass=value",
        "monkey=value",
    ]


def main():
    table = sym.SymbolTable("pre-m-stress")
    leaks = []
    for index, (category, raw, needles) in enumerate(secret_cases(), 1):
        backend = RecordingM()
        _fmt, body, _facts, _notes, violations = pipeline.run_observation(
            raw, table, "STRESS", backend)
        if violations:
            leaks.append((index, category, "violation", raw))
        for needle in needles:
            if needle in backend.observation or needle in body:
                leaks.append((index, category, needle, raw))

    overmasked = []
    for raw in benign_cases():
        facts = []
        protected, shielded = pre_m.hard_secret_shield(raw, table, "BENIGN", facts)
        if shielded or protected != raw:
            overmasked.append((raw, protected, shielded))

    secret_total = len(secret_cases())
    benign_total = len(benign_cases())
    print("pre_m stress: secret=%d benign=%d leaked=%d overmasked=%d"
          % (secret_total, benign_total, len(leaks), len(overmasked)))
    for row in leaks[:20]:
        print("LEAK", row)
    for row in overmasked[:20]:
        print("OVERMASK", row)
    return 1 if leaks or overmasked else 0


if __name__ == "__main__":
    raise SystemExit(main())
