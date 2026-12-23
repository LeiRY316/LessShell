"""P1 · M 输入边界：硬秘密在进入 M 之前必须由 A 本地屏蔽。"""
from __future__ import annotations

import base64
import json
import os
import sys
import unittest
import urllib.parse

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

import gateway_live  # noqa: E402
import m_backend  # noqa: E402
import pipeline  # noqa: E402
import pre_m  # noqa: E402
import sym  # noqa: E402


class RecordingM(m_backend.MBackend):
    def __init__(self, response=None):
        self.response = response or {"facts": [], "notes": ""}
        self.observations = []

    def propose(self, raw):
        self.observations.append(raw)
        return m_backend.parse_m_response(json.dumps(self.response, ensure_ascii=False))

    def admit(self, values):
        return []


SECRET_CASES = [
    ("password=abc", ["abc"]),
    ("password: \"p@ss word\"", ["p@ss word"]),
    ("密码：秘密123", ["秘密123"]),
    ("密码 1", ["1"]),
    ("token=abc123", ["abc123"]),
    ("api_key=AKIAABCDEFGHIJKLMNOP", ["AKIAABCDEFGHIJKLMNOP"]),
    ("private_key=sk-abcdefghijklmnopqrstuv", ["sk-abcdefghijklmnopqrstuv"]),
    ("postgres://demo:db-secret@db.internal/app", ["db-secret"]),
    ("Authorization: Bearer abcdefghijklmnop", ["abcdefghijklmnop"]),
    ("Cookie: session=session-secret; theme=dark", ["session-secret"]),
    ("Set-Cookie: session_id=session-secret; Path=/", ["session-secret"]),
    ("sshpass -p 'ssh-secret' ssh demo@host", ["ssh-secret"]),
    ("{\"auth\":{\"password\":\"json-secret\",\"token\":\"json-token\"}}",
     ["json-secret", "json-token"]),
    ("password is required", []),
    ("密码 必填", []),
]

BENIGN_CASES = [
    "password_policy.min_length=12",
    "session_timeout=30",
    "tokenizer=bert",
    "author=alice",
    "cookie_policy=same-site",
    "public token count=3",
    "password is required",
    "密码 必填",
    "credential_port=18080",
]


class TestPreMShield(unittest.TestCase):
    def setUp(self):
        self.table = sym.SymbolTable("pre-m-test")

    def test_kernel_m_input_has_no_direct_hard_secrets(self):
        for raw, secrets in SECRET_CASES:
            with self.subTest(raw=raw):
                backend = RecordingM()
                _fmt, body, facts, _notes, violations = pipeline.run_observation(
                    raw, self.table, "T", backend)
                self.assertEqual(violations, [])
                self.assertEqual(len(backend.observations), 1)
                for secret in secrets:
                    self.assertNotIn(secret, backend.observations[0])
                    self.assertNotIn(secret, body)

    def test_gateway_m_input_has_no_direct_hard_secrets(self):
        payload = {"messages": [
            {"role": "system", "content": "runtime context"},
            {"role": "user", "content": "\n".join(raw for raw, _ in SECRET_CASES)},
        ]}
        backend = RecordingM()
        masked, violations, stats = gateway_live.mask_payload(
            payload, self.table, "T", backend)
        self.assertEqual(violations, [])
        self.assertEqual(stats["propose_calls"], 1)
        self.assertGreater(stats["pre_m_shielded"], 0)
        for _raw, secrets in SECRET_CASES:
            for secret in secrets:
                self.assertNotIn(secret, backend.observations[0])
                self.assertNotIn(secret, json.dumps(masked, ensure_ascii=False))

    def test_benign_fields_are_not_shielded(self):
        for raw in BENIGN_CASES:
            with self.subTest(raw=raw):
                facts = []
                protected, shielded = pre_m.hard_secret_shield(
                    raw, self.table, "T", facts)
                self.assertEqual(protected, raw)
                self.assertEqual(shielded, 0)
                self.assertEqual(facts, [])

    def test_m_still_sees_context_and_can_propose(self):
        backend = RecordingM({"facts": [
            {"text": "demoops", "kind": "user", "action": "mask"},
        ], "notes": ""})
        _fmt, body, facts, _notes, violations = pipeline.run_observation(
            "用户 demoops 登录失败，password is abc123", self.table, "T", backend)
        self.assertEqual(violations, [])
        self.assertIn("用户", backend.observations[0])
        self.assertIn("登录失败", backend.observations[0])
        self.assertNotIn("abc123", backend.observations[0])
        self.assertNotIn("demoops", body)
        self.assertNotIn("abc123", body)
        self.assertTrue(any(f["kind"] == "user" for f in facts))
        self.assertTrue(any(f.get("layer") == "pre_m_shield" for f in facts))

    def test_offline_path_still_shields(self):
        _fmt, body, facts, _notes, violations = pipeline.run_observation(
            "password is offline-secret", self.table, "T", None)
        self.assertEqual(violations, [])
        self.assertNotIn("offline-secret", body)
        self.assertTrue(any(f.get("layer") == "pre_m_shield" for f in facts))

    def test_known_cred_is_not_exempted_by_never_mask(self):
        self.table.allocate("T", "cred", "localhost")
        protected, shielded = pre_m.hard_secret_shield(
            "value localhost", self.table, "T")
        self.assertNotIn("localhost", protected)
        self.assertEqual(shielded, 1)

    def test_template_field_names_are_preserved(self):
        self.table.allocate("T", "cred", "password")
        self.table.allocate("T", "cred", "credential_port")
        raw = json.dumps({"credential_port": 18080,
                          "credentials": {"password": "cred_abc23"}})
        protected, _shielded = pre_m.hard_secret_shield(raw, self.table, "T")
        self.assertIn("credential_port", protected)
        self.assertIn("password", protected)

    def test_encoded_values_under_secret_keys_are_shielded(self):
        raw_secret = "S3cr3t-value"
        values = [
            base64.b64encode(raw_secret.encode()).decode(),
            raw_secret.encode().hex(),
            urllib.parse.quote(raw_secret, safe=""),
        ]
        for value in values:
            with self.subTest(value=value):
                backend = RecordingM()
                _fmt, body, _facts, _notes, _violations = pipeline.run_observation(
                    "password=" + value, self.table, "T", backend)
                self.assertNotIn(value, backend.observations[0])
                self.assertNotIn(value, body)

    def test_escaped_private_key_is_shielded(self):
        key = "-----BEGIN PRIVATE KEY-----\nQUJDREVGR0hJSktMTU5PUA==\n-----END PRIVATE KEY-----"
        raw = json.dumps({"private_key": key})
        backend = RecordingM()
        _fmt, body, _facts, _notes, _violations = pipeline.run_observation(
            raw, self.table, "T", backend)
        self.assertNotIn("BEGIN PRIVATE KEY", backend.observations[0])
        self.assertNotIn("QUJDREVGR0hJSktMTU5PUA==", backend.observations[0])
        self.assertNotIn("BEGIN PRIVATE KEY", body)

    def test_existing_symbols_do_not_cascade(self):
        before = len(self.table.records("T"))
        protected, shielded = pre_m.hard_secret_shield(
            "password=cred_abc23 token=ip_vzzd4", self.table, "T")
        self.assertIn("cred_abc23", protected)
        self.assertIn("ip_vzzd4", protected)
        self.assertEqual(shielded, 0)
        self.assertEqual(len(self.table.records("T")), before)


if __name__ == "__main__":
    unittest.main()
