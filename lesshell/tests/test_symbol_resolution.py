"""嵌套符号递归解引用回归锁。

模型会把 user 符号和 ip 符号拼成 user@ip_symbol；旧实现只解一层，
SSH 把 ip_symbol 当主机名。递归必须解到真值，并对循环/超深 fail-closed。
"""
from __future__ import annotations

import os
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

import kernel  # noqa: E402
import sym  # noqa: E402


class TestRecursiveSymbolResolution(unittest.TestCase):
    def setUp(self):
        self.table = sym.SymbolTable("nested-symbol")
        self.tmp = tempfile.TemporaryDirectory()
        self.core = kernel.Kernel(self.table, self.tmp.name, m_backend=None)

    def tearDown(self):
        self.tmp.cleanup()

    def test_nested_user_at_ip_symbol_resolves_to_real_value(self):
        ip = self.table.allocate("T", "ip", "192.0.2.10")
        user = self.table.allocate("T", "user", "demoops@" + ip)
        value, hits = self.core._resolve_token("T", user)
        self.assertEqual(value, "demoops@192.0.2.10")
        self.assertEqual(len(hits), 2)

    def test_nested_symbol_inside_remote_command_resolves(self):
        user = self.table.allocate("T", "user", "demoops")
        command = "cat /home/%s/logs/agent-session.log" % user
        value, hits = self.core._resolve_token("T", command)
        self.assertEqual(value, "cat /home/demoops/logs/agent-session.log")
        self.assertEqual(len(hits), 1)

    def test_cross_target_nested_symbol_still_refused(self):
        ip = self.table.allocate("OTHER", "ip", "192.0.2.10")
        user = self.table.allocate("T", "user", "demoops@" + ip)
        with self.assertRaises(sym.CrossTargetSymbol):
            self.core._resolve_token("T", user)

    def test_symbol_cycle_fails_closed(self):
        values = {"user_aaaaa": "user_bbbbb", "user_bbbbb": "user_aaaaa"}
        with mock.patch.object(self.table, "resolve",
                               side_effect=lambda _target, symbol: values[symbol]):
            with self.assertRaises(sym.UnknownSymbol):
                self.core._resolve_token("T", "user_aaaaa")


if __name__ == "__main__":
    unittest.main()
