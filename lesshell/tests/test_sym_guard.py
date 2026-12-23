"""E27 符号形状护栏判据锁：符号串不是真值——不登记、不级联、不进红名单。

量化基线（2026-11-25 修前，runtime/vault.json 实测）：
293 条记录里 45 条的值本身是符号串（keaPWu 10 / qYpdyS 34 / FJPkvj 1；
cred 15 / host 16 / user 8 / ip 6）——「符号套符号」逐轮重掩码自繁殖的实锤。
误杀面：fixtures 六批全部真值（truth.json/seeds.json）无一长得像符号——
护栏放行符号串不会漏掉任何已知真值（三条全文扫描命中是 meta 里的工具名
ip_neigh/mac_cisco，不是真值）。
"""
from __future__ import annotations

import json
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

import rules  # noqa: E402
import sym  # noqa: E402

FIXTURES = os.path.join(ROOT, "fixtures")


class AllocateGuardTest(unittest.TestCase):
    def test_allocate_refuses_symbol_shaped_value(self):
        t = sym.SymbolTable("g")
        self.assertEqual(t.allocate("T", "cred", "cred_abcde"), "cred_abcde")
        self.assertEqual(t.allocate("T", "host", "host_5hcqw"), "host_5hcqw")
        self.assertEqual(t.records("T"), [])       # 不进表——级联断根
        self.assertEqual(t._version, 0)            # 表变更计数不动（缓存不失效）

    def test_real_values_unaffected(self):
        t = sym.SymbolTable("g")
        s = t.allocate("T", "ip", "192.0.2.11")
        self.assertTrue(sym.SYMBOL_SHAPE.fullmatch(s))
        rows = t.records("T")
        self.assertEqual(rows[0][3], "192.0.2.11")
        self.assertEqual(t.resolve("T", s), "192.0.2.11")


class MaskCascadeTest(unittest.TestCase):
    def setUp(self):
        self.table = sym.SymbolTable("g")

    def test_kv_symbol_value_not_registered(self):
        body, facts = rules.mask_text("host: ip_vzzd4", self.table, "T")
        self.assertEqual(body, "host: ip_vzzd4")   # 原样：符号串不是真值
        self.assertEqual(self.table.records("T"), [])
        self.assertEqual(facts, [])

    def test_cmd_cred_symbol_value_not_registered(self):
        body, facts = rules.mask_text("密码 `cred_bvwmg`", self.table, "T")
        self.assertEqual(body, "密码 `cred_bvwmg`")
        self.assertEqual(self.table.records("T"), [])

    def test_json_path_symbol_value_not_registered(self):
        out = rules.mask_obj({"user": "user_woasv"}, self.table, "T")
        self.assertEqual(out, {"user": "user_woasv"})
        self.assertEqual(self.table.records("T"), [])

    def test_remask_idempotent_no_growth(self):
        # 级联病理复现锁：修前这条文本逐轮重掩码会自繁殖新表项
        text = "host: ip_vzzd4 用户 user_woasv 密码 cred_glwlj 入口 email_t3yha"
        for _ in range(3):
            body, _facts = rules.mask_text(text, self.table, "T")
        self.assertEqual(self.table.records("T"), [])   # 三轮零增长
        self.assertIn("ip_vzzd4", body)
        self.assertIn("user_woasv", body)


class FixtureFalsePositiveTest(unittest.TestCase):
    """误杀面数据锁：真值长得像符号 = 护栏会漏真值。六批扫一遍，期望恒 0。"""

    def _truth_values(self):
        vals = []
        for batch in sorted(os.listdir(FIXTURES)):
            d = os.path.join(FIXTURES, batch)
            if not os.path.isdir(d):
                continue
            for name in ("truth.json", "seeds.json"):
                p = os.path.join(d, name)
                if not os.path.isfile(p):
                    continue
                with open(p, encoding="utf-8") as fh:
                    for item in json.load(fh):
                        v = item.get("value") if isinstance(item, dict) else item
                        if isinstance(v, str) and v:
                            vals.append((batch, name, v))
        return vals

    def test_no_truth_value_looks_like_symbol(self):
        hits = [(b, n, v) for b, n, v in self._truth_values()
                if rules.SYMBOLISH.fullmatch(v)]
        self.assertEqual(
            hits, [],
            "真值长得像符号 = 护栏误杀面（需重新裁决护栏或换符号字母表）：%r" % hits[:5])

    def test_fixture_scan_actually_covered_values(self):
        # 防呆：扫描本身坏了（路径挪了/文件改名）会让上一条假绿
        self.assertGreater(len(self._truth_values()), 50)


if __name__ == "__main__":
    unittest.main()
