"""命令名保护回归锁。

真实事故：表里误登记了 cred("sshpass")，known 层把命令头掩成 cred_xxxxx，
Kernel 把符号当可执行文件，导致 sshpass 永远 tool_not_found。
命令名是工具协议标识，不是真值；M/L4 也不得把已安装命令名登记成真值。
"""
from __future__ import annotations

import os
import shutil
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

import kernel  # noqa: E402
import pipeline  # noqa: E402
import rules  # noqa: E402
import sym  # noqa: E402


class TestCommandNameGuard(unittest.TestCase):
    def test_known_sshpass_is_not_masked_in_command_position(self):
        table = sym.SymbolTable("cmd-guard")
        table.allocate("T", "cred", "sshpass")
        out, _facts = rules.mask_text(
            "sshpass -p Secret123 ssh demoops@host 'cat /tmp/demo.log'", table, "T")
        self.assertTrue(out.startswith("sshpass -p "))
        self.assertNotIn("Secret123", out)
        self.assertNotIn("cred_", out.split()[0])

    def test_known_command_name_after_sudo_is_not_masked(self):
        table = sym.SymbolTable("cmd-guard")
        table.allocate("T", "cred", "sshpass")
        out, _facts = rules.mask_text("sudo sshpass -V", table, "T")
        self.assertEqual(out, "sudo sshpass -V")

    def test_m_proposal_for_executable_is_not_adopted(self):
        table = sym.SymbolTable("cmd-guard")
        body, adopted, skipped, red_list = pipeline.adopt_proposals(
            "sshpass -V", table, "T", [("sshpass", "cred")], [])
        self.assertEqual(body, "sshpass -V")
        self.assertEqual(adopted, 0)
        self.assertEqual(skipped, 1)
        self.assertEqual(red_list, [])
        self.assertEqual(table.records("T"), [])

    def test_l4_admit_for_executable_is_refused(self):
        table = sym.SymbolTable("cmd-guard")
        body, granted = pipeline.apply_admits(
            "sshpass -V", table, "T", [("sshpass", "cred", "high")],
            ["sshpass"], [])
        self.assertEqual(body, "sshpass -V")
        self.assertEqual(granted, 0)
        self.assertEqual(table.records("T"), [])

    @unittest.skipUnless(shutil.which("sshpass"), "需要系统 sshpass")
    def test_kernel_executes_sshpass_even_if_registered_as_truth(self):
        table = sym.SymbolTable("cmd-guard")
        table.allocate("T", "cred", "sshpass")
        with tempfile.TemporaryDirectory() as tmp:
            core = kernel.Kernel(table, tmp)
            obs = core.run("T", "sshpass -V")
        self.assertEqual(obs.exit, 0)
        self.assertEqual(obs.tool, "sshpass")


if __name__ == "__main__":
    unittest.main()
