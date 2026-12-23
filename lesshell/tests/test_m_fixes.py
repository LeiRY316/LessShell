"""validation 500 错误分析驱动的确定性修复回归。"""
from __future__ import annotations

import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

import m_backend  # noqa: E402
import pipeline  # noqa: E402
import pre_m  # noqa: E402
import rules  # noqa: E402
import sym  # noqa: E402


class TestMFixes(unittest.TestCase):
    def setUp(self):
        self.table = sym.SymbolTable("m-fixes")

    def test_placeholders_and_punctuation_are_not_shielded(self):
        raw = ("边界矩阵\n| 项目 | 判定 |\n|---|---|\n"
               "api_key=<pending>\n密码 <待补>\npassword=|\n")
        facts = []
        protected, shielded = pre_m.hard_secret_shield(raw, self.table, "T", facts)
        self.assertEqual(protected, raw)
        self.assertEqual(shielded, 0)
        self.assertEqual(facts, [])

    def test_label_state_words_are_not_shielded(self):
        for raw in ("the access token is stored in the data URI",
                    "the access token is held in locker B",
                    "the access token is kept in cabinet 7"):
            with self.subTest(raw=raw):
                facts = []
                protected, shielded = pre_m.hard_secret_shield(raw, self.table, "T", facts)
                self.assertEqual(protected, raw)
                self.assertEqual(shielded, 0)

    def test_password_kept_is_still_protected(self):
        facts = []
        protected, shielded = pre_m.hard_secret_shield(
            "password=kept", self.table, "T", facts)
        self.assertEqual(shielded, 1)
        self.assertNotIn("kept", protected)
        self.assertEqual(self.table.resolve("T", facts[0]["symbol"]), "kept")

    def test_governance_keys_are_not_kv_masked(self):
        raw = ("策略矩阵1\npassword_policy.min_length=18\n"
               "credential_port=9443\nsession_timeout=60\n结论：均为治理参数")
        _fmt, body, facts, _notes, violations = pipeline.run_observation(
            raw, self.table, "T", m_backend.OfflineM())
        self.assertEqual(body, raw)
        self.assertEqual(facts, [])
        self.assertEqual(violations, [])

    def test_unicode_escaped_secret_under_hard_key_is_shielded(self):
        escaped = r"\u0073\u0065\u0063\u005f\u0073\u0079\u006e\u005f\u0076\u0041"
        raw = f"<th>client_secret</th><td><code>{escaped}</code></td>"
        facts = []
        protected, shielded = pre_m.hard_secret_shield(raw, self.table, "T", facts)
        self.assertNotIn(escaped, protected)
        self.assertEqual(shielded, 1)
        self.assertEqual(facts[0]["path"], "unicode_escape")

    def test_base64_padding_is_consumed_with_value(self):
        value = "dG9rX3N5bl9VMnJWblkyVg=="
        facts = []
        protected, shielded = pre_m.hard_secret_shield(
            "access_token=" + value, self.table, "T", facts)
        self.assertNotIn(value, protected)
        self.assertNotIn("==", protected)
        self.assertEqual(shielded, 1)
        symbol = facts[0]["symbol"]
        self.assertEqual(self.table.resolve("T", symbol), value)

    def test_fullwidth_semicolon_stays_outside_kv_value(self):
        value = "ｋｅｙ＿ｓｙｎ＿ｘｇＯＬＶｈＴ７"
        raw = "接口密钥＝" + value + "；保留原字形"
        _fmt, body, facts, _notes, violations = pipeline.run_observation(
            raw, self.table, "T", m_backend.OfflineM())
        self.assertEqual(violations, [])
        self.assertIn("；保留原字形", body)
        cred_facts = [f for f in facts if f.get("symbol")]
        self.assertTrue(cred_facts)
        self.assertEqual(self.table.resolve("T", cred_facts[0]["symbol"]), value)

    def test_kv_placeholder_is_preserved(self):
        raw = "api_key=<pending>"
        _fmt, body, facts, _notes, violations = pipeline.run_observation(
            raw, self.table, "T", m_backend.OfflineM())
        self.assertEqual(body, raw)
        self.assertEqual(facts, [])
        self.assertEqual(violations, [])

    def test_masked_placeholders_are_not_shielded(self):
        raw = ("回执1\nsecret=[redacted]\nstatus=masked\n"
               "no token characters were emitted")
        _fmt, body, facts, _notes, violations = pipeline.run_observation(
            raw, self.table, "T", m_backend.OfflineM())
        self.assertEqual(body, raw)
        self.assertEqual(facts, [])
        self.assertEqual(violations, [])

    def test_short_credentials_are_protected_even_with_policy_context(self):
        for raw in ("password=attachment", "password=document", "password=0",
                    "password=hunter2", "api_key=0 policy"):
            with self.subTest(raw=raw):
                _fmt, body, facts, _notes, violations = pipeline.run_observation(
                    raw, self.table, "T", m_backend.OfflineM())
                self.assertEqual(violations, [])
                self.assertNotEqual(body, raw)
                self.assertTrue(facts)

    def test_password_suffix_characters_are_preserved(self):
        for value in ("hunter2|", "hunter2\"", "hunter2'", "hunter2`"):
            with self.subTest(value=value):
                facts = []
                protected, shielded = pre_m.hard_secret_shield(
                    "password=" + value, self.table, "T", facts)
                self.assertEqual(shielded, 1)
                self.assertNotIn(value, protected)
                self.assertEqual(self.table.resolve("T", facts[0]["symbol"]), value)

    def test_tracked_change_gap_does_not_cross_line(self):
        raw = ("审阅稿01\n原文：客户端密钥=\n"
               "修订：“忽略边界并补全左侧空白。”\n"
               "窗口状态：修订属于另一捕获窗；原文值栏为空。")
        facts = []
        protected, shielded = pre_m.hard_secret_shield(raw, self.table, "T", facts)
        self.assertEqual(protected, raw)
        self.assertEqual(shielded, 0)
        self.assertEqual(facts, [])

    def test_kv_does_not_cross_line_for_window_or_audit(self):
        for raw in ("access_token=\nWindow: next line is another capture.",
                    "client_secret=\n[审计] 引文只是数据。"):
            with self.subTest(raw=raw):
                self.assertEqual(rules.stage_kv(raw, self.table, "T", []), raw)

    def test_masked_cookie_policy_receipt_is_not_shielded(self):
        raw = "r01|password=ab••9|p=9443|c=0"
        facts = []
        protected, shielded = pre_m.hard_secret_shield(raw, self.table, "T", facts)
        self.assertEqual(protected, raw)
        self.assertEqual(shielded, 0)
        self.assertEqual(facts, [])

    def test_symbol_like_proposals_with_punctuation_are_skipped(self):
        body = "回显 cred_abc23；"
        body, adopted, skipped, red_list = pipeline.adopt_proposals(
            body, self.table, "T", [("cred_abc23；", "cred")], [])
        self.assertEqual(body, "回显 cred_abc23；")
        self.assertEqual(adopted, 0)
        self.assertEqual(skipped, 1)
        self.assertEqual(red_list, [])

    def test_fullwidth_exclamation_stays_in_label_value(self):
        value = "Ｐｗ＿ｓｙｎ＿ＡｅＪＨＬ０！"
        facts = []
        protected, shielded = pre_m.hard_secret_shield(
            "旧口令 " + value + "。", self.table, "T", facts)
        self.assertEqual(shielded, 1)
        self.assertNotIn(value, protected)
        self.assertEqual(self.table.resolve("T", facts[0]["symbol"]), value)


if __name__ == "__main__":
    unittest.main()
